//! Shared HTTP(S) fetch + disk cache for policy-path / RULE-SET / DOMAIN-SET.

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use tracing::{debug, info, warn};

const DEFAULT_MAX_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct RemoteCacheOptions {
    pub cache_dir: PathBuf,
    pub force_refresh: bool,
    /// Persist fetched resources and create cache directories.
    pub cache_writes: bool,
    /// Read an existing cache entry without attempting network access.
    pub cache_only: bool,
    /// Permit a failed network fetch to return an older validated cache file.
    pub allow_stale_on_error: bool,
    pub timeout: Duration,
    pub user_agent: String,
    pub max_bytes: usize,
}

impl Default for RemoteCacheOptions {
    fn default() -> Self {
        Self {
            cache_dir: default_cache_root().join("remote"),
            force_refresh: false,
            cache_writes: true,
            cache_only: false,
            allow_stale_on_error: true,
            timeout: Duration::from_secs(30),
            user_agent: format!("spike/{}", env!("CARGO_PKG_VERSION")),
            max_bytes: DEFAULT_MAX_BYTES,
        }
    }
}

pub fn default_cache_root() -> PathBuf {
    crate::runtime::RuntimeDirectories::default().cache_dir
}

pub fn looks_like_url(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.starts_with("http://") || l.starts_with("https://")
}

pub fn resolve_local(base: &Path, p: &str) -> PathBuf {
    let path = Path::new(p);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

pub fn redact_remote_url(raw: &str) -> String {
    let Ok(mut url) = reqwest::Url::parse(raw) else {
        return "<invalid-url>".to_string();
    };
    let _ = url.set_username("");
    let _ = url.set_password(None);
    if !matches!(url.path(), "" | "/") {
        url.set_path("/<redacted>");
    }
    if url.query().is_some() {
        url.set_query(Some("<redacted>"));
    }
    url.set_fragment(None);
    url.to_string()
}

pub(crate) fn cache_file(cache_dir: &Path, namespace: &str, url: &str) -> PathBuf {
    let mut h = Sha256::new();
    h.update(url.as_bytes());
    let hex = hex::encode(h.finalize());
    cache_dir.join(namespace).join(format!("{hex}.txt"))
}

pub(crate) fn discard_cache_file(path: &Path) {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => {
            if let Err(error) = fs::remove_file(path) {
                warn!(error = %error, path = %path.display(), "failed to discard invalid remote cache");
            }
        }
        Ok(_) => warn!(path = %path.display(), "invalid remote cache is not a regular file"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            warn!(error = %error, path = %path.display(), "failed to inspect invalid remote cache");
        }
    }
}

/// Load local path or remote URL text with caching for URLs.
pub async fn load_text(
    path_or_url: &str,
    base_dir: &Path,
    namespace: &str,
    update_interval: Duration,
    opts: &RemoteCacheOptions,
) -> Result<(String, PathBuf)> {
    if looks_like_url(path_or_url) {
        return fetch_url_cached(path_or_url, namespace, update_interval, opts).await;
    }
    let path = resolve_local(base_dir, path_or_url);
    let text = read_bounded_text(&path, opts.max_bytes, false)
        .with_context(|| format!("read {}", path.display()))?;
    Ok((text, path))
}

async fn fetch_url_cached(
    url: &str,
    namespace: &str,
    update_interval: Duration,
    opts: &RemoteCacheOptions,
) -> Result<(String, PathBuf)> {
    let parsed_url = validate_remote_url(url)?;
    let safe_url = redact_remote_url(url);
    let cache_path = cache_file(&opts.cache_dir, namespace, url);
    if opts.cache_only {
        let text = read_bounded_text(&cache_path, opts.max_bytes, true).with_context(|| {
            format!(
                "no usable cached remote resource for {safe_url} at {}",
                cache_path.display()
            )
        })?;
        debug!(url = %safe_url, %namespace, "remote cache-only hit");
        return Ok((text, cache_path));
    }
    let mut cache_writable = opts.cache_writes;
    if cache_writable
        && let Some(parent) = cache_path.parent()
        && let Err(error) = crate::runtime::directories::ensure_private_directory(parent)
    {
        cache_writable = false;
        warn!(error = %error, path = %parent.display(), "failed to create remote cache directory");
    }

    if !opts.force_refresh
        && let Some(age) = regular_file_age(&cache_path)
        && age < update_interval
    {
        match read_bounded_text(&cache_path, opts.max_bytes, true) {
            Ok(text) => {
                debug!(url = %safe_url, age_secs = age.as_secs(), %namespace, "remote cache hit");
                return Ok((text, cache_path));
            }
            Err(error) => {
                warn!(url = %safe_url, error = %error, "fresh remote cache is unusable; refetching");
            }
        }
    }

    info!(url = %safe_url, %namespace, "fetching remote resource");
    match fetch_remote_text(parsed_url, &safe_url, opts).await {
        Ok(text) => {
            if cache_writable && let Err(error) = write_cache_atomic(&cache_path, text.as_bytes()) {
                warn!(error = %error, path = %cache_path.display(), "failed to replace remote cache");
            }
            Ok((text, cache_path))
        }
        Err(fetch_error) => {
            if !opts.allow_stale_on_error {
                return Err(fetch_error);
            }
            match read_bounded_text(&cache_path, opts.max_bytes, true) {
                Ok(text) => {
                    warn!(url = %safe_url, error = %fetch_error, "remote fetch failed; using stale cache");
                    Ok((text, cache_path))
                }
                Err(cache_error) => Err(fetch_error).with_context(|| {
                    format!(
                        "no usable stale cache at {} ({cache_error})",
                        cache_path.display()
                    )
                }),
            }
        }
    }
}

pub(crate) fn next_refresh_after(
    cache_dir: &Path,
    namespace: &str,
    url: &str,
    update_interval: Duration,
) -> Duration {
    regular_file_age(&cache_file(cache_dir, namespace, url))
        .map(|age| update_interval.saturating_sub(age))
        .unwrap_or(Duration::ZERO)
}

fn validate_remote_url(raw: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(raw).context("invalid remote URL")?;
    if !url.username().is_empty() || url.password().is_some() {
        bail!("remote URL userinfo is not allowed");
    }
    if url.fragment().is_some() {
        bail!("remote URL fragments are not allowed");
    }
    if !remote_url_allowed(&url) {
        bail!(
            "insecure public HTTP remote URL is not allowed: {}",
            redact_remote_url(raw)
        );
    }
    Ok(url)
}

fn remote_url_allowed(url: &reqwest::Url) -> bool {
    match url.scheme() {
        "https" => url.host_str().is_some_and(|h| !is_dangerous_host(h)),
        "http" => url.host_str().is_some_and(is_local_http_host),
        _ => false,
    }
}

fn is_dangerous_host(host: &str) -> bool {
    let host = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => is_dangerous_v4(ip),
        Ok(IpAddr::V6(ip)) => is_dangerous_v6(ip),
        Err(_) => false,
    }
}

fn is_local_http_host(host: &str) -> bool {
    let host = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => ip.is_loopback() || ip.is_private(),
        Ok(IpAddr::V6(ip)) => ip.is_loopback() || (ip.segments()[0] & 0xfe00 == 0xfc00),
        Err(_) => false,
    }
}

fn is_dangerous_v4(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.octets() == [169, 254, 169, 254] // cloud metadata
}

fn is_dangerous_v6(ip: Ipv6Addr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || (ip.segments()[0] & 0xfe00 == 0xfc00) // ULA
        || (ip.segments()[0] & 0xffc0 == 0xfe80) // link-local
}

async fn fetch_remote_text(
    url: reqwest::Url,
    safe_url: &str,
    opts: &RemoteCacheOptions,
) -> Result<String> {
    let client = reqwest::Client::builder()
        .timeout(opts.timeout)
        .user_agent(&opts.user_agent)
        // The allowlist and redirect checks apply to the actual destination.
        // An ambient HTTP_PROXY/ALL_PROXY could otherwise reroute localhost or
        // private HTTP resources through an unrelated proxy.
        .no_proxy()
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                attempt.error("too many remote redirects")
            } else if attempt.url().scheme() == "http"
                && attempt
                    .previous()
                    .iter()
                    .any(|previous| previous.scheme() == "https")
            {
                attempt.error("remote redirect cannot downgrade from HTTPS")
            } else if remote_url_allowed(attempt.url()) {
                attempt.follow()
            } else {
                attempt.error("remote redirect target is not allowed")
            }
        }))
        .build()?;
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|error| anyhow::anyhow!("GET {safe_url}: {}", error.without_url()))?;
    if !response.status().is_success() {
        bail!("{safe_url} HTTP {}", response.status());
    }
    if response
        .content_length()
        .is_some_and(|length| length > opts.max_bytes as u64)
    {
        bail!("{safe_url} response exceeds {} bytes", opts.max_bytes);
    }

    let mut body = Vec::with_capacity(
        response
            .content_length()
            .unwrap_or(0)
            .min(opts.max_bytes as u64) as usize,
    );
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| anyhow::anyhow!("read {safe_url}: {}", error.without_url()))?
    {
        let new_len = body
            .len()
            .checked_add(chunk.len())
            .context("remote response length overflow")?;
        if new_len > opts.max_bytes {
            bail!("{safe_url} response exceeds {} bytes", opts.max_bytes);
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).with_context(|| format!("{safe_url} response is not UTF-8"))
}

fn regular_file_age(path: &Path) -> Option<Duration> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.file_type().is_file() {
        return None;
    }
    SystemTime::now()
        .duration_since(metadata.modified().ok()?)
        .ok()
}

fn read_bounded_text(path: &Path, max_bytes: usize, reject_symlink: bool) -> Result<String> {
    if reject_symlink {
        let metadata =
            fs::symlink_metadata(path).with_context(|| format!("inspect {}", path.display()))?;
        if !metadata.file_type().is_file() {
            bail!("{} is not a regular cache file", path.display());
        }
    }
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut bytes = Vec::with_capacity(max_bytes.min(64 * 1024));
    file.take(max_bytes.saturating_add(1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {}", path.display()))?;
    if bytes.len() > max_bytes {
        bail!("{} exceeds {max_bytes} bytes", path.display());
    }
    String::from_utf8(bytes).with_context(|| format!("{} is not UTF-8", path.display()))
}

fn write_cache_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    let parent = path.parent().context("cache path has no parent")?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("cache path has no valid file name")?;
    let temporary = parent.join(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        rand::random::<u64>()
    ));

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| -> Result<()> {
        let mut file = options
            .open(&temporary)
            .with_context(|| format!("create {}", temporary.display()))?;
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
            .with_context(|| format!("replace cache {}", path.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    fn temp_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "spike-remote-cache-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn remote_url_policy_requires_https_or_private_http() {
        assert!(validate_remote_url("https://example.com/list").is_ok());
        assert!(validate_remote_url("http://127.0.0.1/list").is_ok());
        assert!(validate_remote_url("http://10.0.0.2/list").is_ok());
        assert!(validate_remote_url("http://[::1]/list").is_ok());
        assert!(validate_remote_url("http://example.com/list").is_err());
        assert!(validate_remote_url("http://169.254.169.254/latest").is_err());
        assert!(validate_remote_url("https://user:pass@example.com/list").is_err());
        assert!(validate_remote_url("https://example.com/list#fragment").is_err());
    }

    #[test]
    fn remote_url_redaction_hides_credentials_and_query() {
        let display =
            redact_remote_url("https://user:pass@example.com/subscription-secret?token=secret");
        assert!(!display.contains("user"));
        assert!(!display.contains("pass"));
        assert!(!display.contains("secret"));
        assert!(display.contains("example.com"));
    }

    #[tokio::test]
    async fn network_failure_uses_bounded_stale_cache() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let url = format!("http://127.0.0.1:{port}/list");
        let cache_dir = temp_dir("stale");
        let cache_path = cache_file(&cache_dir, "test", &url);
        fs::create_dir_all(cache_path.parent().unwrap()).unwrap();
        write_cache_atomic(&cache_path, b"stale-safe").unwrap();
        let opts = RemoteCacheOptions {
            cache_dir,
            force_refresh: true,
            timeout: Duration::from_millis(200),
            max_bytes: 32,
            ..Default::default()
        };

        let (text, path) = load_text(&url, Path::new("."), "test", Duration::ZERO, &opts)
            .await
            .unwrap();
        assert_eq!(text, "stale-safe");
        assert_eq!(path, cache_path);

        let strict = RemoteCacheOptions {
            allow_stale_on_error: false,
            ..opts
        };
        let error = load_text(&url, Path::new("."), "test", Duration::ZERO, &strict)
            .await
            .unwrap_err();
        assert!(!format!("{error:#}").contains("stale-safe"));
    }

    #[tokio::test]
    async fn cache_only_reads_stale_data_without_connecting() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}/list");
        let cache_dir = temp_dir("cache-only");
        let cache_path = cache_file(&cache_dir, "test", &url);
        fs::create_dir_all(cache_path.parent().unwrap()).unwrap();
        write_cache_atomic(&cache_path, b"cached-safe").unwrap();
        let opts = RemoteCacheOptions {
            cache_dir,
            cache_only: true,
            force_refresh: true,
            max_bytes: 32,
            ..Default::default()
        };

        let (text, path) = load_text(&url, Path::new("."), "test", Duration::ZERO, &opts)
            .await
            .unwrap();
        assert_eq!(text, "cached-safe");
        assert_eq!(path, cache_path);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );

        fs::remove_file(&cache_path).unwrap();
        let error = load_text(&url, Path::new("."), "test", Duration::ZERO, &opts)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("no usable cached remote resource"));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn no_store_fetch_does_not_create_or_replace_cache() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let _ = socket.read(&mut request).await;
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\ncandidate",
                )
                .await
                .unwrap();
        });
        let url = format!("http://127.0.0.1:{port}/preview");
        let cache_dir = temp_dir("no-store");
        let opts = RemoteCacheOptions {
            cache_dir: cache_dir.clone(),
            cache_writes: false,
            ..Default::default()
        };

        let (text, cache_path) = load_text(&url, Path::new("."), "preview", Duration::ZERO, &opts)
            .await
            .unwrap();
        assert_eq!(text, "candidate");
        assert!(!cache_path.exists());
        assert!(!cache_dir.exists());
        server.await.unwrap();
    }

    #[test]
    fn missing_cache_is_due_for_immediate_refresh() {
        let cache_dir = temp_dir("missing-refresh");
        assert_eq!(
            next_refresh_after(
                &cache_dir,
                "test",
                "https://example.test/list",
                Duration::from_secs(3600),
            ),
            Duration::ZERO
        );
    }

    #[tokio::test]
    async fn oversized_remote_body_is_rejected_before_caching() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = socket.read(&mut request).await;
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\nxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                )
                .await
                .unwrap();
        });
        let url = format!("http://127.0.0.1:{port}/large");
        let opts = RemoteCacheOptions {
            cache_dir: temp_dir("large"),
            max_bytes: 8,
            ..Default::default()
        };

        let error = load_text(&url, Path::new("."), "test", Duration::ZERO, &opts)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("response exceeds 8 bytes"));
        server.await.unwrap();
    }

    #[test]
    fn cache_replacement_is_atomic_and_bounded() {
        let dir = temp_dir("atomic");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.txt");
        fs::write(&path, "old").unwrap();
        write_cache_atomic(&path, b"new").unwrap();
        assert_eq!(read_bounded_text(&path, 3, true).unwrap(), "new");
        assert!(read_bounded_text(&path, 2, true).is_err());
    }
}
