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

    pub(crate) fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub(crate) fn resolve(&self, url: &str) -> Result<Option<MappedResponse>> {
        for rule in &self.rules {
            if !rule.url_pattern.is_match(url) {
                continue;
            }
            return Ok(Some(rule.render()?));
        }
        Ok(None)
    }
}

impl MapLocalRule {
    fn render(&self) -> Result<MappedResponse> {
        let (body, default_type) = match &self.data {
            MapLocalData::Text(text) => (text.as_bytes().to_vec(), "text/plain"),
            MapLocalData::TinyGif => (TINY_GIF.to_vec(), "image/gif"),
            MapLocalData::Base64(bytes) => (bytes.clone(), "application/octet-stream"),
            MapLocalData::File(path) => {
                let bytes = std::fs::read(path).with_context(|| {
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
                bail!("Map Local file data must be a local path, not a remote URL");
            }
            if payload.is_empty() {
                bail!("Map Local file data is missing a path");
            }
            let path = Path::new(payload);
            let path = if path.is_absolute() {
                path.to_path_buf()
            } else {
                base_dir.join(path)
            };
            MapLocalData::File(path)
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

fn tokenize_map_local(line: &str) -> Vec<String> {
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

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(value)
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

    #[test]
    fn text_rule_renders_status_and_default_type() {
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
            .unwrap()
            .unwrap();
        assert_eq!(mapped.status, 500);
        assert_eq!(mapped.body, b"{}");
        let response = String::from_utf8(mapped.bytes()).unwrap();
        assert!(response.starts_with("HTTP/1.1 500 "));
        assert!(response.contains("Content-Type: text/plain"));
    }

    #[test]
    fn rejects_remote_file_urls() {
        let error = parse_map_local(
            r#"^http://mock.example.test/ data-type=file data="https://example.test/a.json""#,
            Path::new("."),
        )
        .unwrap_err();
        assert!(error.to_string().contains("local path"));
    }
}
