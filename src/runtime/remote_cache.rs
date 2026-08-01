//! Shared HTTP(S) fetch + disk cache for policy-path / RULE-SET / DOMAIN-SET.

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use tracing::{debug, info, warn};

#[derive(Debug, Clone)]
pub struct RemoteCacheOptions {
    pub cache_dir: PathBuf,
    pub force_refresh: bool,
    pub timeout: Duration,
    pub user_agent: String,
}

impl Default for RemoteCacheOptions {
    fn default() -> Self {
        Self {
            cache_dir: default_cache_root().join("remote"),
            force_refresh: false,
            timeout: Duration::from_secs(30),
            user_agent: format!("spike/{}", env!("CARGO_PKG_VERSION")),
        }
    }
}

pub fn default_cache_root() -> PathBuf {
    if let Some(proj) = directories::ProjectDirs::from("dev", "spike", "spike") {
        return proj.cache_dir().to_path_buf();
    }
    std::env::temp_dir().join("spike-cache")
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

fn cache_file(cache_dir: &Path, namespace: &str, url: &str) -> PathBuf {
    let mut h = Sha256::new();
    h.update(url.as_bytes());
    let hex = hex::encode(h.finalize());
    cache_dir.join(namespace).join(format!("{hex}.txt"))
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
    let text = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    Ok((text, path))
}

async fn fetch_url_cached(
    url: &str,
    namespace: &str,
    update_interval: Duration,
    opts: &RemoteCacheOptions,
) -> Result<(String, PathBuf)> {
    let cache_path = cache_file(&opts.cache_dir, namespace, url);
    if let Some(parent) = cache_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("create cache dir {}", parent.display()))?;
    }

    if !opts.force_refresh && cache_path.is_file() {
        if let Ok(meta) = fs::metadata(&cache_path) {
            if let Ok(modified) = meta.modified() {
                if let Ok(age) = SystemTime::now().duration_since(modified) {
                    if age < update_interval {
                        debug!(%url, age_secs = age.as_secs(), %namespace, "remote cache hit");
                        let text = fs::read_to_string(&cache_path)?;
                        return Ok((text, cache_path));
                    }
                }
            }
        }
    }

    info!(%url, %namespace, "fetching remote resource");
    let client = reqwest::Client::builder()
        .timeout(opts.timeout)
        .user_agent(&opts.user_agent)
        .build()?;
    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    if !resp.status().is_success() {
        if cache_path.is_file() {
            warn!(
                %url,
                status = %resp.status(),
                "fetch failed; using stale cache"
            );
            let text = fs::read_to_string(&cache_path)?;
            return Ok((text, cache_path));
        }
        bail!("{url} HTTP {}", resp.status());
    }
    let text = resp
        .text()
        .await
        .with_context(|| format!("read body {url}"))?;
    if let Err(e) = fs::write(&cache_path, &text) {
        warn!(error = %e, path = %cache_path.display(), "failed to write cache");
    }
    Ok((text, cache_path))
}
