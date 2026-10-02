//! `[Map Local]` mock responses for the HTTP engine.

use crate::profile::{Entry, Profile};
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use regex::Regex;
use std::path::{Path, PathBuf};

const MAX_REGEX_SIZE: usize = 64 * 1024;
const MAX_MAP_LOCAL_BYTES: usize = 1024 * 1024;

const TINY_GIF: &[u8] = b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff!\xf9\x04\x01\0\0\0\0,\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0;";

#[derive(Debug, Clone)]
enum MapLocalData {
    Text(String),
    TinyGif,
    Base64(Vec<u8>),
    File(PathBuf),
    RemoteUrl(String),
    Remote { body: Vec<u8>, mime: String },
}

#[derive(Debug, Clone)]
struct MapLocalRule {
    url_pattern: Regex,
    data: MapLocalData,
    status: u16,
    headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct MapLocalRules {
    rules: Vec<MapLocalRule>,
}

#[derive(Debug)]
pub(crate) struct MappedResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl MappedResponse {
    pub(crate) fn bytes(&self) -> Vec<u8> {
        let reason = if self.status == 200 { "OK" } else { "Mapped" };
        let mut out = format!("HTTP/1.1 {} {reason}\r\n", self.status);
        for (name, value) in &self.headers {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            out.push_str("\r\n");
        }
        out.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            self.body.len()
        ));
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(&self.body);
        bytes
    }
}

impl MapLocalRules {
    pub(crate) fn local_files(
        profile: &Profile,
        base_dir: &Path,
        relocating: bool,
    ) -> Result<Vec<PathBuf>> {
        for section in profile.sections_named("Map Local") {
            for entry in &section.entries {
                if let Entry::List { value, .. } = entry {
                    let tokens = tokenize_map_local(value);
                    let params: Vec<_> = tokens
                        .iter()
                        .skip(1)
                        .filter_map(|token| token.split_once('='))
                        .collect();
                    let data_type = params
                        .iter()
                        .rev()
                        .find(|(key, _)| key.eq_ignore_ascii_case("data-type"))
                        .map(|(_, value)| *value)
                        .unwrap_or("file");
                    if relocating
                        && data_type == "file"
                        && let Some((_, value)) = params
                            .iter()
                            .rev()
                            .find(|(key, _)| key.eq_ignore_ascii_case("data"))
                        && Path::new(unquote(value)).is_absolute()
                    {
                        bail!("absolute Map Local paths cannot be relocated during import");
                    }
                }
            }
        }
        Ok(Self::from_profile(profile, base_dir)?
            .rules
            .into_iter()
            .filter_map(|rule| {
                if let MapLocalData::File(path) = rule.data {
                    Some(path)
                } else {
                    None
                }
            })
            .collect())
    }

    pub(crate) fn from_profile(profile: &Profile, base_dir: &Path) -> Result<Self> {
        let mut rules = Vec::new();
        for section in profile.sections_named("Map Local") {
            for entry in &section.entries {
                let Entry::List { value, .. } = entry else {
                    continue;
                };
                if value.trim().is_empty() {
                    continue;
                }
                rules.push(parse_map_local(value, base_dir)?);
            }
        }
        Ok(Self { rules })
    }

    pub(crate) async fn fetch_remote_files(
        &mut self,
        cache_opts: &crate::runtime::provider::remote_cache::RemoteCacheOptions,
        fetch_policy: &crate::runtime::provider::remote_cache::RemoteFetchPolicy,
    ) -> Result<()> {
        let mut opts = cache_opts.clone();
        opts.max_bytes = MAX_MAP_LOCAL_BYTES;
        for rule in &mut self.rules {
            let MapLocalData::RemoteUrl(url) = &rule.data else {
                continue;
            };
            let (body, _) = crate::runtime::provider::remote_cache::load_bytes_with_policy(
                url,
                Path::new("."),
                "map-local",
                "map-local",
                std::time::Duration::from_secs(86_400),
                &opts,
                fetch_policy,
            )
            .await
            .with_context(|| {
                format!(
                    "fetch Map Local {}",
                    crate::runtime::display_remote_resource(url)
                )
            })?;
            if body.len() > MAX_MAP_LOCAL_BYTES {
                bail!(
                    "Map Local {} exceeds the {MAX_MAP_LOCAL_BYTES} byte limit",
                    crate::runtime::display_remote_resource(url)
                );
            }
            let mime = url_mime(url).unwrap_or("application/octet-stream");
            rule.data = MapLocalData::Remote {
                body,
                mime: mime.to_string(),
            };
        }
        Ok(())
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub(crate) async fn resolve(&self, url: &str) -> Result<Option<MappedResponse>> {
        for rule in &self.rules {
            if !rule.url_pattern.is_match(url) {
                continue;
            }
            return Ok(Some(rule.render().await?));
        }
        Ok(None)
    }
}

impl MapLocalRule {
    async fn render(&self) -> Result<MappedResponse> {
        let (body, default_type) = match &self.data {
            MapLocalData::Text(text) => (text.as_bytes().to_vec(), "text/plain"),
            MapLocalData::TinyGif => (TINY_GIF.to_vec(), "image/gif"),
            MapLocalData::Base64(bytes) => (bytes.clone(), "application/octet-stream"),
            MapLocalData::File(path) => {
                let bytes = tokio::fs::read(path).await.with_context(|| {
                    format!("Map Local file `{}` is unreadable", path.display())
                })?;
                if bytes.len() > MAX_MAP_LOCAL_BYTES {
                    bail!(
                        "Map Local file `{}` exceeds the {} byte limit",
                        path.display(),
                        MAX_MAP_LOCAL_BYTES
                    );
                }
                let mime = path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .and_then(mime_from_extension)
                    .unwrap_or("application/octet-stream");
                (bytes, mime)
            }
            MapLocalData::RemoteUrl(url) => {
                bail!(
                    "Map Local remote file {} was not fetched",
                    crate::runtime::display_remote_resource(url)
                );
            }
            MapLocalData::Remote { body, mime } => (body.clone(), mime.as_str()),
        };
        let mut headers = self.headers.clone();
        if !headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        {
            headers.push(("Content-Type".into(), default_type.into()));
        }
        Ok(MappedResponse {
            status: self.status,
            headers,
            body,
        })
    }
}

fn parse_map_local(line: &str, base_dir: &Path) -> Result<MapLocalRule> {
    let tokens = tokenize_map_local(line);
    if tokens.is_empty() {
        bail!("empty Map Local rule");
    }
    let url_pattern = regex::RegexBuilder::new(&tokens[0])
        .size_limit(MAX_REGEX_SIZE)
        .dfa_size_limit(MAX_REGEX_SIZE)
        .build()
        .with_context(|| format!("invalid Map Local URL pattern `{}`", tokens[0]))?;
    let mut data_type = "file";
    let mut data = None;
    let mut status = 200u16;
    let mut headers = Vec::new();
    for token in &tokens[1..] {
        let Some((key, value)) = token.split_once('=') else {
            bail!("Map Local parameter `{token}` must be key=value");
        };
        match key.to_ascii_lowercase().as_str() {
            "data-type" => data_type = value,
            "data" => data = Some(unquote(value).to_string()),
            "status-code" => {
                status = value
                    .parse()
                    .ok()
                    .filter(|code| (200..=999).contains(code))
                    .with_context(|| format!("invalid Map Local status-code `{value}`"))?;
            }
            "header" => headers = parse_mapped_headers(unquote(value))?,
            other => bail!("unknown Map Local parameter `{other}`"),
        }
    }
    let payload = data.as_deref().unwrap_or("");
    let data = match data_type {
        "text" => MapLocalData::Text(payload.to_string()),
        "tiny-gif" => MapLocalData::TinyGif,
        "base64" => {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(payload.trim())
                .context("Map Local base64 data is invalid")?;
            if bytes.len() > MAX_MAP_LOCAL_BYTES {
                bail!("Map Local base64 data exceeds the {MAX_MAP_LOCAL_BYTES} byte limit");
            }
            MapLocalData::Base64(bytes)
        }
        "file" => {
            if payload.starts_with("http://") || payload.starts_with("https://") {
                MapLocalData::RemoteUrl(payload.to_string())
            } else if payload.is_empty() {
                bail!("Map Local file data is missing a path");
            } else {
                let path = Path::new(payload);
                let path = if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    base_dir.join(path)
                };
                MapLocalData::File(path)
            }
        }
        other => bail!("unknown Map Local data-type `{other}`"),
    };
    Ok(MapLocalRule {
        url_pattern,
        data,
        status,
        headers,
    })
}

fn parse_mapped_headers(raw: &str) -> Result<Vec<(String, String)>> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if raw.contains(':') {
        let mut headers = Vec::new();
        for part in raw.split('|') {
            let (name, value) = part
                .split_once(':')
                .with_context(|| format!("invalid Map Local header `{part}`"))?;
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
        return Ok(headers);
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(raw)
        .context("Map Local header is not `Name: value` or base64")?;
    let text = String::from_utf8(decoded).context("Map Local header base64 is not UTF-8")?;
    let mut headers = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .with_context(|| format!("invalid Map Local header line `{line}`"))?;
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    Ok(headers)
}

pub(crate) fn tokenize_map_local(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                while let Some(inner) = chars.next() {
                    if inner == '"' {
                        break;
                    }
                    if inner == '\\' {
                        if let Some(escaped) = chars.next() {
                            current.push(escaped);
                        }
                    } else {
                        current.push(inner);
                    }
                }
            }
            c if c.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            other => current.push(other),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

pub(super) fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(value)
}

fn url_mime(url: &str) -> Option<&'static str> {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let ext = Path::new(path).extension()?.to_str()?;
    mime_from_extension(ext)
}

fn mime_from_extension(ext: &str) -> Option<&'static str> {
    match ext.to_ascii_lowercase().as_str() {
        "json" => Some("application/json"),
        "html" | "htm" => Some("text/html"),
        "txt" => Some("text/plain"),
        "gif" => Some("image/gif"),
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "js" => Some("text/javascript"),
        "css" => Some("text/css"),
        "xml" => Some("application/xml"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn text_rule_renders_status_and_default_type() {
        let rules =
            MapLocalRules {
                rules: vec![parse_map_local(
                r#"^http://mock.example.test/json data-type=text data="{}" status-code=500"#,
                Path::new("."),
            )
            .unwrap()],
            };
        let mapped = rules
            .resolve("http://mock.example.test/json")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(mapped.status, 500);
        assert_eq!(mapped.body, b"{}");
        let response = String::from_utf8(mapped.bytes()).unwrap();
        assert!(response.starts_with("HTTP/1.1 500 "));
        assert!(response.contains("Content-Type: text/plain"));
    }

    #[tokio::test]
    async fn accepts_remote_file_urls() {
        let rule = parse_map_local(
            r#"^http://mock.example.test/ data-type=file data="https://example.test/a.json""#,
            Path::new("."),
        )
        .unwrap();
        assert!(
            matches!(rule.data, MapLocalData::RemoteUrl(ref url) if url == "https://example.test/a.json")
        );
        let error = rule.render().await.unwrap_err().to_string();
        assert!(error.contains("was not fetched"), "{error}");
        assert!(error.contains("example.test/a.json"), "{error}");
    }

    #[tokio::test]
    async fn fetches_remote_file_and_renders_body() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0; 1024];
            let _ = tokio::io::AsyncReadExt::read(&mut socket, &mut buf).await;
            let body = br#"{"mapped":true}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = tokio::io::AsyncWriteExt::write_all(&mut socket, response.as_bytes()).await;
            let _ = tokio::io::AsyncWriteExt::write_all(&mut socket, body).await;
        });
        let mut rules = MapLocalRules {
            rules: vec![parse_map_local(
                &format!(
                    r#"^http://mock.example.test/json data-type=file data="http://127.0.0.1:{}/a.json""#,
                    address.port()
                ),
                Path::new("."),
            )
            .unwrap()],
        };
        let cache_dir = std::env::temp_dir().join(format!(
            "spike-map-local-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        rules
            .fetch_remote_files(
                &crate::runtime::provider::remote_cache::RemoteCacheOptions {
                    cache_dir: cache_dir.clone(),
                    allow_stale_on_error: false,
                    ..crate::runtime::provider::remote_cache::RemoteCacheOptions::default()
                },
                &crate::runtime::provider::remote_cache::RemoteFetchPolicy::default(),
            )
            .await
            .unwrap();
        origin.await.unwrap();
        let mapped = rules
            .resolve("http://mock.example.test/json")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(mapped.status, 200);
        assert_eq!(mapped.body, br#"{"mapped":true}"#);
        assert!(
            mapped
                .headers
                .iter()
                .any(|(name, value)| name.eq_ignore_ascii_case("content-type")
                    && value == "application/json")
        );
        let _ = std::fs::remove_dir_all(cache_dir);
    }

    #[tokio::test]
    async fn reads_local_file_without_blocking_the_runtime_thread() {
        let path = std::env::temp_dir().join(format!(
            "spike-map-local-file-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        tokio::fs::write(&path, b"mapped").await.unwrap();
        let rules = MapLocalRules {
            rules: vec![
                parse_map_local(
                    &format!(
                        r#"^http://mock.example.test/file data-type=file data="{}""#,
                        path.display()
                    ),
                    Path::new("."),
                )
                .unwrap(),
            ],
        };
        let mapped = rules
            .resolve("http://mock.example.test/file")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(mapped.body, b"mapped");
        let _ = tokio::fs::remove_file(path).await;
    }
}
