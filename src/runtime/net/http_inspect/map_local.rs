//! `[Map Local]` mock responses for the HTTP engine.

use crate::profile::{Entry, Profile};
use crate::runtime::provider::refresh::{
    DEFAULT_MAP_LOCAL_UPDATE_INTERVAL, MapLocalResource, map_local_update_intervals,
};
use crate::runtime::url_pattern::UrlPattern;
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MAX_REGEX_SIZE: usize = 64 * 1024;
pub(crate) const MAX_MAP_LOCAL_BYTES: usize = 15 * 1024 * 1024;
/// Cache freshness used when automatic updates are disabled: a cached file is
/// kept, while a missing one is still downloaded once.
const DISABLED_UPDATE_FRESHNESS: Duration = Duration::from_secs(u64::MAX / 4);

const TINY_GIF: &[u8] = b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff!\xf9\x04\x01\0\0\0\0,\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0;";

#[derive(Debug, Clone)]
enum MapLocalData {
    Text(String),
    TinyGif,
    Base64(Vec<u8>),
    /// `root` confines a path declared by a module or remote include to the
    /// profile directory, including through symbolic links.
    File {
        path: PathBuf,
        root: Option<PathBuf>,
    },
    EditorFile {
        source: PathBuf,
        canonical: PathBuf,
        body: Vec<u8>,
        mime: String,
    },
    RemoteUrl(String),
    Remote {
        body: Vec<u8>,
        mime: String,
    },
}

#[derive(Debug, Clone)]
struct MapLocalRule {
    url_pattern: UrlPattern,
    data: MapLocalData,
    status: u16,
    headers: Vec<(String, String)>,
    /// Source and refresh period of remote file data, kept after loading.
    remote: Option<MapLocalResource>,
}

#[derive(Debug, Clone, Default)]
pub struct MapLocalRules {
    rules: Vec<MapLocalRule>,
}

#[derive(Debug)]
pub struct MappedResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl MappedResponse {
    pub(crate) fn body_for_method(&self, method: &str) -> &[u8] {
        if method.eq_ignore_ascii_case("HEAD") {
            &[]
        } else {
            &self.body
        }
    }

    pub(crate) fn bytes(&self, method: &str) -> Vec<u8> {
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
        bytes.extend_from_slice(self.body_for_method(method));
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
                if let MapLocalData::File { path, .. } = rule.data {
                    Some(path)
                } else {
                    None
                }
            })
            .collect())
    }

    pub(crate) fn from_profile(profile: &Profile, base_dir: &Path) -> Result<Self> {
        Self::from_profile_inner(profile, base_dir, false)
    }

    fn from_profile_inner(profile: &Profile, base_dir: &Path, editor: bool) -> Result<Self> {
        let mut rules = Vec::new();
        for section in profile.sections_named("Map Local") {
            for entry in &section.entries {
                let Entry::List {
                    value,
                    module,
                    file,
                    ..
                } = entry
                else {
                    continue;
                };
                if value.trim().is_empty() {
                    continue;
                }
                if editor && rules.len() >= 512 {
                    bail!("Editor mappings exceed the count limit");
                }
                // Modules and remote includes are not authored with the
                // profile, so they cannot map arbitrary local files.
                let confined = module.is_some()
                    || file.as_deref().is_some_and(|file| {
                        crate::runtime::provider::remote_cache::looks_like_url(
                            &file.to_string_lossy(),
                        )
                    });
                let mut rule = parse_map_local(value, base_dir, confined)?;
                if let Some(remote) = &mut rule.remote {
                    remote.module = module.clone();
                }
                rules.push(rule);
            }
        }
        Ok(Self { rules })
    }

    pub(crate) async fn fetch_remote_files(
        &mut self,
        cache_opts: &crate::runtime::provider::remote_cache::RemoteCacheOptions,
        fetch_policy: &crate::runtime::provider::remote_cache::RemoteFetchPolicy,
    ) -> Result<()> {
        self.load_contents(cache_opts, fetch_policy, false).await
    }

    pub(crate) async fn load_for_editor(
        profile: &Profile,
        base_dir: &Path,
        cache_opts: &crate::runtime::provider::remote_cache::RemoteCacheOptions,
        fetch_policy: &crate::runtime::provider::remote_cache::RemoteFetchPolicy,
    ) -> Result<Self> {
        anyhow::ensure!(
            cache_opts.cache_only && !cache_opts.cache_writes && !cache_opts.force_refresh,
            "Editor mappings require cache-only loading"
        );
        let mut rules = if crate::runtime::general::GeneralSettings::from_profile(profile)
            .http_rewrite_enabled
        {
            Self::from_profile_inner(profile, base_dir, true)?
        } else {
            Self::default()
        };
        rules.load_contents(cache_opts, fetch_policy, true).await?;
        Ok(rules)
    }

    async fn load_contents(
        &mut self,
        cache_opts: &crate::runtime::provider::remote_cache::RemoteCacheOptions,
        fetch_policy: &crate::runtime::provider::remote_cache::RemoteFetchPolicy,
        editor: bool,
    ) -> Result<()> {
        let mut opts = cache_opts.clone();
        opts.max_bytes = MAX_MAP_LOCAL_BYTES;
        // Rules sharing a URL judge its cache by the same shortest enabled
        // interval as the refresh plan, and one load reads or downloads it once,
        // so every rule in a snapshot serves the same content.
        let resources = self.remote_resources();
        let intervals = map_local_update_intervals(&resources);
        let mut loaded = HashMap::<String, Vec<u8>>::new();
        let mut total = 0usize;
        for rule in &mut self.rules {
            if let MapLocalData::RemoteUrl(url) = &rule.data {
                let body = if let Some(body) = loaded.get(url) {
                    body.clone()
                } else {
                    let freshness = intervals
                        .get(url.as_str())
                        .copied()
                        .unwrap_or(Some(DEFAULT_MAP_LOCAL_UPDATE_INTERVAL))
                        .unwrap_or(DISABLED_UPDATE_FRESHNESS);
                    let (body, _) = crate::runtime::provider::remote_cache::load_bytes_with_policy(
                        url,
                        Path::new("."),
                        "map-local",
                        "map-local",
                        freshness,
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
                    loaded.insert(url.clone(), body.clone());
                    body
                };
                let mime = url_mime(url).unwrap_or("application/octet-stream");
                rule.data = MapLocalData::Remote {
                    body,
                    mime: mime.to_string(),
                };
            }
            if editor {
                if let MapLocalData::File { path: source, root } = &rule.data {
                    let source = source.clone();
                    let path = source.clone();
                    let root = root.clone();
                    let (canonical, body) = tokio::task::spawn_blocking(move || {
                        read_bounded_file(&path, root.as_deref())
                    })
                    .await??;
                    let mime = source
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .and_then(mime_from_extension)
                        .unwrap_or("application/octet-stream")
                        .to_owned();
                    rule.data = MapLocalData::EditorFile {
                        source,
                        canonical,
                        body,
                        mime,
                    };
                }
                let bytes = match &rule.data {
                    MapLocalData::Text(text) => text.len(),
                    MapLocalData::TinyGif => TINY_GIF.len(),
                    MapLocalData::Base64(body)
                    | MapLocalData::Remote { body, .. }
                    | MapLocalData::EditorFile { body, .. } => body.len(),
                    _ => bail!("Editor mapping content is unavailable"),
                };
                anyhow::ensure!(
                    bytes <= MAX_MAP_LOCAL_BYTES,
                    "Editor mapping exceeds the size limit"
                );
                total = total.saturating_add(bytes);
                anyhow::ensure!(
                    total <= 64 * 1024 * 1024,
                    "Editor mappings exceed the total size limit"
                );
            }
        }
        Ok(())
    }

    pub fn editor_content_binding(&self) -> Result<blake3::Hash> {
        let mut hash = blake3::Hasher::new();
        hash.update(b"spike-editor-mappings-v1");
        hash.update(&(self.rules.len() as u64).to_le_bytes());
        let field = |hash: &mut blake3::Hasher, bytes: &[u8]| {
            hash.update(&(bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        };
        for rule in &self.rules {
            field(&mut hash, rule.url_pattern.as_str().as_bytes());
            hash.update(&rule.status.to_le_bytes());
            hash.update(&(rule.headers.len() as u64).to_le_bytes());
            for (key, value) in &rule.headers {
                field(&mut hash, key.as_bytes());
                field(&mut hash, value.as_bytes());
            }
            let (kind, body, mime, paths) = match &rule.data {
                MapLocalData::Text(text) => (0, text.as_bytes(), "text/plain", None),
                MapLocalData::TinyGif => (1, TINY_GIF, "image/gif", None),
                MapLocalData::Base64(body) => {
                    (2, body.as_slice(), "application/octet-stream", None)
                }
                MapLocalData::Remote { body, mime } => (3, body.as_slice(), mime.as_str(), None),
                MapLocalData::EditorFile {
                    source,
                    canonical,
                    body,
                    mime,
                } => (4, body.as_slice(), mime.as_str(), Some((source, canonical))),
                _ => bail!("Editor mapping content is unavailable"),
            };
            hash.update(&[kind]);
            if let Some((source, canonical)) = paths {
                field(&mut hash, source.as_os_str().as_encoded_bytes());
                field(&mut hash, canonical.as_os_str().as_encoded_bytes());
            }
            field(&mut hash, mime.as_bytes());
            field(&mut hash, body);
        }
        Ok(hash.finalize())
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Remote file sources in declaration order, for refresh scheduling and
    /// the provider inventory.
    pub(crate) fn remote_resources(&self) -> Vec<MapLocalResource> {
        self.rules
            .iter()
            .filter_map(|rule| rule.remote.clone())
            .collect()
    }

    pub async fn resolve(&self, url: &str) -> Result<Option<MappedResponse>> {
        for rule in &self.rules {
            if !rule.url_pattern.is_match(url) {
                continue;
            }
            return Ok(Some(rule.render().await?));
        }
        Ok(None)
    }
}

fn read_bounded_file(path: &Path, root: Option<&Path>) -> Result<(PathBuf, Vec<u8>)> {
    use std::io::Read;
    let canonical = path.canonicalize()?;
    if let Some(root) = root {
        anyhow::ensure!(
            canonical.starts_with(root.canonicalize()?),
            "Map Local file resolves outside the profile directory"
        );
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = options.open(&canonical)?;
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.is_file() && metadata.len() <= MAX_MAP_LOCAL_BYTES as u64,
        "Map Local file is not a regular file or exceeds the size limit"
    );
    let mut body = Vec::with_capacity(64 * 1024);
    file.take(MAX_MAP_LOCAL_BYTES as u64 + 1)
        .read_to_end(&mut body)?;
    anyhow::ensure!(
        body.len() <= MAX_MAP_LOCAL_BYTES && path.canonicalize()? == canonical,
        "Map Local file changed or exceeds the size limit"
    );
    Ok((canonical, body))
}

pub async fn read_editor_map_local_binding(
    profile: &Profile,
    base_dir: &Path,
    cache_root: &Path,
) -> Result<blake3::Hash> {
    let unavailable =
        || anyhow::anyhow!("Editor mapping sources are unavailable or invalid; reload the sources");
    let lease = crate::runtime::provider::cache_generation::CacheRead::open(cache_root)
        .await
        .map_err(|_| unavailable())?;
    let opts = crate::runtime::provider::remote_cache::RemoteCacheOptions {
        cache_dir: lease.root.clone(),
        cache_only: true,
        cache_writes: false,
        allow_stale_on_error: false,
        redact_resource_urls: true,
        ..Default::default()
    };
    let mut policy = crate::runtime::provider::remote_cache::RemoteFetchPolicy::default();
    policy.pinned_cache = true;
    let first = MapLocalRules::load_for_editor(profile, base_dir, &opts, &policy)
        .await
        .map_err(|_| unavailable())?
        .editor_content_binding()?;
    let second = MapLocalRules::load_for_editor(profile, base_dir, &opts, &policy)
        .await
        .map_err(|_| unavailable())?
        .editor_content_binding()?;
    anyhow::ensure!(
        first == second,
        "Editor mapping sources changed; reload the sources"
    );
    Ok(first)
}

impl MapLocalRule {
    async fn render(&self) -> Result<MappedResponse> {
        let (body, default_type) = match &self.data {
            MapLocalData::Text(text) => (text.as_bytes().to_vec(), "text/plain"),
            MapLocalData::TinyGif => (TINY_GIF.to_vec(), "image/gif"),
            MapLocalData::Base64(bytes) => (bytes.clone(), "application/octet-stream"),
            MapLocalData::File { path, root } => {
                let (file, root) = (path.clone(), root.clone());
                let (_, bytes) =
                    tokio::task::spawn_blocking(move || read_bounded_file(&file, root.as_deref()))
                        .await?
                        .with_context(|| {
                            format!("Map Local file `{}` is unreadable", path.display())
                        })?;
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
            MapLocalData::EditorFile { body, mime, .. } => (body.clone(), mime.as_str()),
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

fn parse_map_local(line: &str, base_dir: &Path, confined: bool) -> Result<MapLocalRule> {
    let tokens = tokenize_map_local(line);
    if tokens.is_empty() {
        bail!("empty Map Local rule");
    }
    let url_pattern = regex::RegexBuilder::new(&tokens[0])
        .size_limit(MAX_REGEX_SIZE)
        .dfa_size_limit(MAX_REGEX_SIZE)
        .build()
        .with_context(|| format!("invalid Map Local URL pattern `{}`", tokens[0]))
        .map(UrlPattern::new)?;
    let mut data_type = "file";
    let mut data = None;
    let mut status = 200u16;
    let mut headers = Vec::new();
    let mut update_interval = Some(DEFAULT_MAP_LOCAL_UPDATE_INTERVAL);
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
            "update-interval" => update_interval = parse_update_interval(unquote(value))?,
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
                if confined
                    && !path
                        .components()
                        .all(|part| matches!(part, std::path::Component::Normal(_)))
                {
                    bail!(
                        "Map Local file paths from modules and remote includes must stay inside the profile directory"
                    );
                }
                let path = if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    base_dir.join(path)
                };
                MapLocalData::File {
                    path,
                    root: confined.then(|| base_dir.to_path_buf()),
                }
            }
        }
        other => bail!("unknown Map Local data-type `{other}`"),
    };
    // Local and inline data are reread on reload, so the period only applies
    // to remote files.
    let remote = match &data {
        MapLocalData::RemoteUrl(url) => Some(MapLocalResource {
            source: url.clone(),
            module: None,
            update_interval,
        }),
        _ => None,
    };
    Ok(MapLocalRule {
        url_pattern,
        data,
        status,
        headers,
        remote,
    })
}

/// `0` keeps the default period and a negative value disables automatic
/// updates, matching rule set resources.
fn parse_update_interval(value: &str) -> Result<Option<Duration>> {
    let seconds: i64 = value
        .trim()
        .parse()
        .with_context(|| format!("invalid Map Local update-interval `{value}`"))?;
    Ok(match seconds {
        0 => Some(DEFAULT_MAP_LOCAL_UPDATE_INTERVAL),
        1.. => Some(Duration::from_secs(seconds.unsigned_abs())),
        _ => None,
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

pub fn tokenize_map_local(line: &str) -> Vec<String> {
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

    struct EditorFixture(PathBuf);
    impl EditorFixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "spike-editor-mappings-{:032x}",
                rand::random::<u128>()
            ));
            crate::runtime::directories::ensure_private_directory(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for EditorFixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[tokio::test]
    async fn editor_mapping_limits_cover_count_retained_bytes_and_disabled_rewrite() {
        let fixture = EditorFixture::new();
        let cache = fixture.0.join("cache");
        let opts = crate::runtime::provider::remote_cache::RemoteCacheOptions {
            cache_dir: cache.clone(),
            cache_only: true,
            cache_writes: false,
            ..Default::default()
        };
        let policy = crate::runtime::provider::remote_cache::RemoteFetchPolicy::default();
        let declarations = (0..513)
            .map(|index| format!("^http://mock.example.test/{index} data-type=text data=mock\n"))
            .collect::<String>();
        let profile =
            crate::profile::parse_str(&format!("[Map Local]\n{declarations}"), &Default::default())
                .unwrap();
        assert!(
            MapLocalRules::load_for_editor(&profile, &fixture.0, &opts, &policy)
                .await
                .err()
                .unwrap()
                .to_string()
                .contains("count limit")
        );
        assert_eq!(
            MapLocalRules::from_profile(&profile, &fixture.0)
                .unwrap()
                .rules
                .len(),
            513
        );
        let url = "https://mappings.example.test/body.bin?token=mock-secret";
        std::fs::create_dir_all(cache.join("map-local")).unwrap();
        let path = crate::runtime::provider::remote_cache::cache_file(&cache, "map-local", url);
        let body = vec![0xff; MAX_MAP_LOCAL_BYTES];
        std::fs::write(&path, &body).unwrap();
        let declarations = (0..65)
            .map(|index| format!("^http://mock.example.test/{index} data={url}\n"))
            .collect::<String>();
        let profile =
            crate::profile::parse_str(&format!("[Map Local]\n{declarations}"), &Default::default())
                .unwrap();
        assert!(
            MapLocalRules::load_for_editor(&profile, &fixture.0, &opts, &policy)
                .await
                .err()
                .unwrap()
                .to_string()
                .contains("total size limit")
        );
        assert_eq!(std::fs::read(&path).unwrap(), body);
        let disabled = crate::profile::parse_str("[General]\nhttp-rewrite-enabled=false\n[Map Local]\n^http://mock.example.test/ data=Missing.bin\n", &Default::default()).unwrap();
        let loaded = MapLocalRules::load_for_editor(&disabled, &fixture.0, &opts, &policy)
            .await
            .unwrap();
        assert!(loaded.is_empty());
        assert_eq!(
            loaded.editor_content_binding().unwrap(),
            MapLocalRules::default().editor_content_binding().unwrap()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_mapping_files_freeze_binary_responses_and_bind_symlink_targets() {
        let fixture = EditorFixture::new();
        let first = fixture.0.join("First.json");
        let second = fixture.0.join("Second.json");
        let alias = fixture.0.join("Alias.json");
        let original = b"\0\xffmock-body";
        std::fs::write(&first, original).unwrap();
        std::fs::write(&second, original).unwrap();
        std::os::unix::fs::symlink(&first, &alias).unwrap();
        let profile = crate::profile::parse_str(
            "[Map Local]\n^http://mock.example.test/ data=Alias.json status-code=201\n",
            &Default::default(),
        )
        .unwrap();
        let opts = crate::runtime::provider::remote_cache::RemoteCacheOptions {
            cache_dir: fixture.0.join("cache"),
            cache_only: true,
            cache_writes: false,
            ..Default::default()
        };
        let policy = crate::runtime::provider::remote_cache::RemoteFetchPolicy::default();
        let frozen = MapLocalRules::load_for_editor(&profile, &fixture.0, &opts, &policy)
            .await
            .unwrap();
        let binding = frozen.editor_content_binding().unwrap();
        std::fs::write(&first, b"changed").unwrap();
        let response = frozen
            .resolve("http://mock.example.test/a")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.body, original);
        assert_eq!(response.status, 201);
        assert!(
            response
                .headers
                .iter()
                .any(|(key, value)| key == "Content-Type" && value == "application/json")
        );
        let ordinary = MapLocalRules::from_profile(&profile, &fixture.0).unwrap();
        assert_eq!(
            ordinary
                .resolve("http://mock.example.test/a")
                .await
                .unwrap()
                .unwrap()
                .body,
            b"changed"
        );
        std::fs::write(&first, original).unwrap();
        std::fs::remove_file(&alias).unwrap();
        std::os::unix::fs::symlink(&second, &alias).unwrap();
        assert_ne!(
            MapLocalRules::load_for_editor(&profile, &fixture.0, &opts, &policy)
                .await
                .unwrap()
                .editor_content_binding()
                .unwrap(),
            binding
        );
        std::fs::remove_file(&alias).unwrap();
        std::os::unix::fs::symlink(fixture.0.join("Missing.bin"), &alias).unwrap();
        assert!(
            MapLocalRules::load_for_editor(&profile, &fixture.0, &opts, &policy)
                .await
                .is_err()
        );
        assert!(read_bounded_file(&fixture.0, None).is_err());
        let fifo = fixture.0.join("Pipe.bin");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        assert!(read_bounded_file(&fifo, None).is_err());
        let large = fixture.0.join("Large.bin");
        std::fs::File::create(&large)
            .unwrap()
            .set_len(MAX_MAP_LOCAL_BYTES as u64 + 1)
            .unwrap();
        assert!(read_bounded_file(&large, None).is_err());
        assert!(!fixture.0.join("cache").exists());
    }

    #[test]
    fn mapped_head_preserves_representation_length_without_body() {
        let mapped = MappedResponse {
            status: 200,
            headers: vec![("Content-Type".into(), "text/plain".into())],
            body: b"mock-body".to_vec(),
        };
        let get = mapped.bytes("GET");
        for method in ["HEAD", "head"] {
            let head = mapped.bytes(method);
            assert!(head.ends_with(b"\r\n\r\n"));
            assert!(String::from_utf8_lossy(&head).contains("Content-Length: 9\r\n"));
            assert_eq!(&get[..head.len()], head);
            assert_eq!(&get[head.len()..], b"mock-body");
        }
    }

    #[tokio::test]
    async fn text_rule_renders_status_and_default_type() {
        let rules =
            MapLocalRules {
                rules: vec![parse_map_local(
                r#"^http://mock.example.test/json data-type=text data="{}" status-code=500"#,
                Path::new("."),
                false,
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
        let response = String::from_utf8(mapped.bytes("GET")).unwrap();
        assert!(response.starts_with("HTTP/1.1 500 "));
        assert!(response.contains("Content-Type: text/plain"));
    }

    #[tokio::test]
    async fn accepts_remote_file_urls() {
        let rule = parse_map_local(
            r#"^http://mock.example.test/ data-type=file data="https://example.test/a.json""#,
            Path::new("."),
            false,
        )
        .unwrap();
        assert!(
            matches!(rule.data, MapLocalData::RemoteUrl(ref url) if url == "https://example.test/a.json")
        );
        let error = rule.render().await.unwrap_err().to_string();
        assert!(error.contains("was not fetched"), "{error}");
        assert!(error.contains("example.test/a.json"), "{error}");
    }

    #[test]
    fn remote_update_interval_follows_rule_set_semantics() {
        let rule = |suffix: &str| {
            parse_map_local(
                &format!(
                    r#"^http://mock.example.test/ data-type=file data="https://example.test/a.json"{suffix}"#
                ),
                Path::new("."),
                false,
            )
        };
        let interval = |suffix: &str| rule(suffix).unwrap().remote.unwrap().update_interval;
        assert_eq!(interval(""), Some(DEFAULT_MAP_LOCAL_UPDATE_INTERVAL));
        assert_eq!(
            interval(" update-interval=0"),
            Some(DEFAULT_MAP_LOCAL_UPDATE_INTERVAL)
        );
        assert_eq!(
            interval(" update-interval=600"),
            Some(Duration::from_secs(600))
        );
        assert_eq!(interval(r#" UPDATE-INTERVAL="-1""#), None);
        let error = rule(" update-interval=daily").unwrap_err().to_string();
        assert!(
            error.contains("invalid Map Local update-interval"),
            "{error}"
        );
        let text = parse_map_local(
            "^http://mock.example.test/ data-type=text data=mock update-interval=60",
            Path::new("."),
            false,
        )
        .unwrap();
        assert!(text.remote.is_none());
    }

    #[test]
    fn remote_resources_keep_module_origin_and_declaration_order() {
        let profile = crate::profile::parse_str(
            "[General]\n[Map Local]\n^http://mock.example.test/a data=https://example.test/a.json update-interval=-1\n^http://mock.example.test/text data-type=text data=mock\n^http://mock.example.test/b data=https://example.test/b.json\n",
            &crate::profile::ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let resources = MapLocalRules::from_profile(&profile, Path::new("."))
            .unwrap()
            .remote_resources();
        assert_eq!(
            resources,
            [
                MapLocalResource {
                    source: "https://example.test/a.json".into(),
                    module: None,
                    update_interval: None,
                },
                MapLocalResource {
                    source: "https://example.test/b.json".into(),
                    module: None,
                    update_interval: Some(DEFAULT_MAP_LOCAL_UPDATE_INTERVAL),
                },
            ]
        );
    }

    #[tokio::test]
    async fn disabled_update_interval_keeps_an_old_cache_without_fetching() {
        let cache_dir = std::env::temp_dir().join(format!(
            "spike-map-local-disabled-{:032x}",
            rand::random::<u128>()
        ));
        // Nothing listens on the discard port, so any fetch attempt fails.
        let url = "http://127.0.0.1:9/a.json";
        let cache =
            crate::runtime::provider::remote_cache::cache_file(&cache_dir, "map-local", url);
        std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
        std::fs::write(&cache, b"cached").unwrap();
        let old = std::time::SystemTime::now() - Duration::from_secs(400 * 24 * 60 * 60);
        std::fs::File::options()
            .write(true)
            .open(&cache)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let opts = crate::runtime::provider::remote_cache::RemoteCacheOptions {
            cache_dir: cache_dir.clone(),
            allow_stale_on_error: false,
            ..crate::runtime::provider::remote_cache::RemoteCacheOptions::default()
        };
        let load = |suffix: &str| {
            let line = format!("^http://mock.example.test/ data={url}{suffix}");
            let opts = opts.clone();
            async move {
                let mut rules = MapLocalRules {
                    rules: vec![parse_map_local(&line, Path::new("."), false).unwrap()],
                };
                rules
                    .fetch_remote_files(
                        &opts,
                        &crate::runtime::provider::remote_cache::RemoteFetchPolicy::default(),
                    )
                    .await
                    .map(|()| rules)
            }
        };
        let rules = load(" update-interval=-1").await.unwrap();
        let mapped = rules
            .resolve("http://mock.example.test/")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(mapped.body, b"cached");
        // A positive interval treats the same cache as stale and refetches.
        assert!(load(" update-interval=3600").await.is_err());
        let _ = std::fs::remove_dir_all(cache_dir);
    }

    #[tokio::test]
    async fn shared_remote_url_loads_once_with_the_shortest_enabled_interval() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let url = format!("http://{}/shared.bin", listener.local_addr().unwrap());
        let requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let served = std::sync::Arc::clone(&requests);
        let origin = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                served.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = vec![0; 1024];
                let _ = tokio::io::AsyncReadExt::read(&mut socket, &mut buf).await;
                let response =
                    "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nnew";
                let _ = tokio::io::AsyncWriteExt::write_all(&mut socket, response.as_bytes()).await;
            }
        });
        let cache_dir = std::env::temp_dir().join(format!(
            "spike-map-local-shared-{:032x}",
            rand::random::<u128>()
        ));
        // Stale for the 600 s rule but fresh for the 3600 s rule declared first.
        let cache =
            crate::runtime::provider::remote_cache::cache_file(&cache_dir, "map-local", &url);
        std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
        std::fs::write(&cache, b"old").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&cache)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(1200))
            .unwrap();
        let rules = || MapLocalRules {
            rules: ["a update-interval=3600", "b update-interval=600"]
                .iter()
                .map(|rule| {
                    let (path, interval) = rule.split_once(' ').unwrap();
                    parse_map_local(
                        &format!("^http://mock.example.test/{path} data={url} {interval}"),
                        Path::new("."),
                        false,
                    )
                    .unwrap()
                })
                .collect(),
        };
        let opts = crate::runtime::provider::remote_cache::RemoteCacheOptions {
            cache_dir: cache_dir.clone(),
            allow_stale_on_error: false,
            ..crate::runtime::provider::remote_cache::RemoteCacheOptions::default()
        };
        let policy = crate::runtime::provider::remote_cache::RemoteFetchPolicy::default();
        let mut loaded = rules();
        loaded.fetch_remote_files(&opts, &policy).await.unwrap();
        for path in ["a", "b"] {
            let mapped = loaded
                .resolve(&format!("http://mock.example.test/{path}"))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(mapped.body, b"new", "{path}");
        }
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 1);

        // A forced load downloads the shared URL once, not once per rule.
        let mut forced = rules();
        forced
            .fetch_remote_files(
                &crate::runtime::provider::remote_cache::RemoteCacheOptions {
                    force_refresh: true,
                    ..opts.clone()
                },
                &policy,
            )
            .await
            .unwrap();
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 2);
        origin.abort();
        let _ = std::fs::remove_dir_all(cache_dir);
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
                false,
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
                        path.display().to_string().replace('\\', "\\\\")
                    ),
                    Path::new("."),
                    false,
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

    #[tokio::test]
    async fn module_and_remote_mappings_stay_inside_the_profile_directory() {
        let fixture = EditorFixture::new();
        let root = fixture.0.join("profile");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("inside.json"), b"inside").unwrap();
        std::fs::write(fixture.0.join("outside.json"), b"outside").unwrap();
        let outside = fixture.0.join("outside.json");
        for data in [outside.display().to_string(), "../outside.json".into()] {
            let line = format!(r#"^http://mock.example.test/ data-type=file data="{data}""#);
            let error = parse_map_local(&line, &root, true).unwrap_err().to_string();
            assert!(error.contains("inside the profile directory"), "{error}");
            assert!(parse_map_local(&line, &root, false).is_ok());
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, root.join("link.json")).unwrap();
            let rule = parse_map_local(
                r#"^http://mock.example.test/ data-type=file data="link.json""#,
                &root,
                true,
            )
            .unwrap();
            let error = format!("{:#}", rule.render().await.unwrap_err());
            assert!(error.contains("outside the profile directory"), "{error}");
        }
        let rule = parse_map_local(
            r#"^http://mock.example.test/ data-type=file data="inside.json""#,
            &root,
            true,
        )
        .unwrap();
        assert_eq!(rule.render().await.unwrap().body, b"inside");

        let profile = crate::profile::parse_str(
            "[Map Local]\n^http://mock.example.test/ data-type=file data=\"inside.json\"\n",
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        let mut remote = profile.clone();
        let Entry::List { file, .. } = &mut remote.sections[0].entries[0] else {
            unreachable!();
        };
        *file = Some("https://example.test/remote.conf".into());
        let mut module = profile;
        let Entry::List { module: owner, .. } = &mut module.sections[0].entries[0] else {
            unreachable!();
        };
        *owner = Some("Mock".into());
        for profile in [remote, module] {
            let rules = MapLocalRules::from_profile(&profile, &root).unwrap();
            assert!(matches!(
                rules.rules[0].data,
                MapLocalData::File { root: Some(_), .. }
            ));
        }
    }
}
