//! Load Surge `policy-path` external proxy lists (local file or HTTP(S) URL).
//!
//! File format is one proxy per line (same as `[Proxy]` entries):
//! ```text
//! Name = type, server, port, …
//! Name=type,server,port,…
//! ```
//! A full profile with a `[Proxy]` section is also accepted.

use crate::profile::{is_full_line_comment, parse_str, strip_inline_comment, ParseOptions};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use tracing::{debug, info, warn};

#[derive(Debug, Clone)]
pub struct PolicyPathLoadOptions {
    /// Profile directory for relative local paths.
    pub base_dir: PathBuf,
    /// Cache directory for remote URLs.
    pub cache_dir: PathBuf,
    /// Ignore cache mtime and re-fetch.
    pub force_refresh: bool,
    /// HTTP timeout.
    pub timeout: Duration,
}

impl Default for PolicyPathLoadOptions {
    fn default() -> Self {
        Self {
            base_dir: PathBuf::from("."),
            cache_dir: default_cache_dir(),
            force_refresh: false,
            timeout: Duration::from_secs(30),
        }
    }
}

fn default_cache_dir() -> PathBuf {
    if let Some(proj) = directories::ProjectDirs::from("dev", "spike", "spike") {
        return proj.cache_dir().join("policy-path");
    }
    std::env::temp_dir().join("spike-policy-path")
}

/// One proxy line extracted from a policy list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalProxy {
    pub name: String,
    pub body: String,
}

/// Parse policy-path text into proxy definitions.
pub fn parse_policy_list(text: &str) -> Vec<ExternalProxy> {
    // Full profile with [Proxy]?
    if text.contains("[Proxy]") || text.contains("[proxy]") {
        if let Ok(profile) = parse_str(
            text,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        ) {
            let mut out = Vec::new();
            for section in profile.sections_named("Proxy") {
                for entry in &section.entries {
                    if let crate::profile::Entry::Named { name, body, .. } = entry {
                        out.push(ExternalProxy {
                            name: name.clone(),
                            body: body.clone(),
                        });
                    }
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }

    let mut out = Vec::new();
    for raw in text.lines() {
        let trimmed = raw.trim();
        if is_full_line_comment(trimmed) {
            continue;
        }
        if trimmed.is_empty() {
            continue;
        }
        // Skip section headers
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            continue;
        }
        // Do NOT strip `#` on the full line first — node names often contain `#2`.
        // Only strip trailing comments on the body after the first `=`.
        if let Some((name, body)) = split_proxy_line(trimmed) {
            let (body, _) = strip_inline_comment(&body);
            let body = body.trim();
            if body.is_empty() {
                continue;
            }
            out.push(ExternalProxy {
                name,
                body: body.to_string(),
            });
        }
    }
    out
}

/// Split `Name = body` / `Name=body` on the first `=`.
fn split_proxy_line(line: &str) -> Option<(String, String)> {
    let eq = line.find('=')?;
    let name = line[..eq].trim();
    let body = line[eq + 1..].trim();
    if name.is_empty() || body.is_empty() {
        return None;
    }
    // Require body to look like a proxy type token first
    let ptype = body.split(',').next()?.trim();
    if ptype.is_empty() {
        return None;
    }
    Some((name.to_string(), body.to_string()))
}

/// Apply optional name prefix and external-policy-modifier to a proxy body.
pub fn apply_external_modifiers(
    name: &str,
    body: &str,
    name_prefix: Option<&str>,
    modifier: Option<&str>,
) -> (String, String) {
    let mut name = name.to_string();
    if let Some(p) = name_prefix {
        if !p.is_empty() {
            name = format!("{p}{name}");
        }
    }
    let mut body = body.to_string();
    if let Some(m) = modifier {
        let m = m.trim().trim_matches('"').trim();
        if !m.is_empty() {
            if body.ends_with(',') || m.starts_with(',') {
                body.push_str(m.trim_start_matches(','));
            } else {
                body.push(',');
                body.push_str(m);
            }
        }
    }
    (name, body)
}

/// Filter by simple regex-ish pattern (same subset as policy-regex-filter).
pub fn name_matches_filter(name: &str, filter: Option<&str>) -> bool {
    let Some(p) = filter.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    simple_match(p, name)
}

fn simple_match(pattern: &str, text: &str) -> bool {
    if pattern == ".*" || pattern == "*" {
        return true;
    }
    // alternation A|B|C
    if pattern.contains('|') {
        return pattern.split('|').any(|alt| simple_match(alt.trim(), text));
    }
    let p = pattern;
    if let Some(inner) = p.strip_prefix('^').and_then(|s| s.strip_suffix('$')) {
        return text.eq_ignore_ascii_case(inner);
    }
    if let Some(inner) = p.strip_prefix('^') {
        return text
            .to_ascii_lowercase()
            .starts_with(&inner.to_ascii_lowercase());
    }
    if let Some(inner) = p.strip_suffix('$') {
        return text
            .to_ascii_lowercase()
            .ends_with(&inner.to_ascii_lowercase());
    }
    text.to_ascii_lowercase()
        .contains(&p.to_ascii_lowercase())
}

/// Load text from local path or remote URL, with disk cache for URLs.
pub async fn load_policy_path_text(
    path_or_url: &str,
    update_interval: Duration,
    opts: &PolicyPathLoadOptions,
) -> Result<(String, PathBuf)> {
    if looks_like_url(path_or_url) {
        return fetch_url_cached(path_or_url, update_interval, opts).await;
    }
    let path = resolve_local(&opts.base_dir, path_or_url);
    let text = fs::read_to_string(&path)
        .with_context(|| format!("read policy-path {}", path.display()))?;
    Ok((text, path))
}

fn looks_like_url(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.starts_with("http://") || l.starts_with("https://")
}

fn resolve_local(base: &Path, p: &str) -> PathBuf {
    let path = Path::new(p);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn cache_file_for_url(cache_dir: &Path, url: &str) -> PathBuf {
    let mut h = Sha256::new();
    h.update(url.as_bytes());
    let hex = hex::encode(h.finalize());
    cache_dir.join(format!("{hex}.txt"))
}

async fn fetch_url_cached(
    url: &str,
    update_interval: Duration,
    opts: &PolicyPathLoadOptions,
) -> Result<(String, PathBuf)> {
    fs::create_dir_all(&opts.cache_dir)
        .with_context(|| format!("create cache dir {}", opts.cache_dir.display()))?;
    let cache_path = cache_file_for_url(&opts.cache_dir, url);

    if !opts.force_refresh && cache_path.is_file() {
        if let Ok(meta) = fs::metadata(&cache_path) {
            if let Ok(modified) = meta.modified() {
                if let Ok(age) = SystemTime::now().duration_since(modified) {
                    if age < update_interval {
                        debug!(%url, age_secs = age.as_secs(), "policy-path cache hit");
                        let text = fs::read_to_string(&cache_path)?;
                        return Ok((text, cache_path));
                    }
                }
            }
        }
    }

    info!(%url, "fetching policy-path");
    let client = reqwest::Client::builder()
        .timeout(opts.timeout)
        .user_agent(format!("spike/{}", env!("CARGO_PKG_VERSION")))
        .build()?;
    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    if !resp.status().is_success() {
        // Fall back to stale cache on HTTP error
        if cache_path.is_file() {
            warn!(
                %url,
                status = %resp.status(),
                "policy-path fetch failed; using stale cache"
            );
            let text = fs::read_to_string(&cache_path)?;
            return Ok((text, cache_path));
        }
        bail!("policy-path {url} HTTP {}", resp.status());
    }
    let text = resp
        .text()
        .await
        .with_context(|| format!("read body {url}"))?;
    if let Err(e) = fs::write(&cache_path, &text) {
        warn!(error = %e, path = %cache_path.display(), "failed to write policy-path cache");
    }
    Ok((text, cache_path))
}

/// Unique leaf name if collision.
pub fn uniquify_name(base: &str, existing: &impl Fn(&str) -> bool) -> String {
    if !existing(base) {
        return base.to_string();
    }
    for i in 2..10_000 {
        let candidate = format!("{base} #{i}");
        if !existing(&candidate) {
            return candidate;
        }
    }
    format!("{base} #{}", uuid_like())
}

fn uuid_like() -> u32 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_spp_style_lines() {
        // Synthetic list only — no real hosts/credentials.
        let text = "\
Mock Region #2=https,proxy.example.test,8443,mock-user,mock-pass,tfo=true,skip-cert-verify=true
# comment
HK Node = ss, 203.0.113.10, 8388, encrypt-method=aes-128-gcm, password=mock-secret
";
        let list = parse_policy_list(text);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "Mock Region #2");
        assert!(list[0].body.starts_with("https,proxy.example.test,"));
        assert_eq!(list[1].name, "HK Node");
        assert!(list[1].body.starts_with("ss,"));
        assert!(list[1].body.contains("password=mock-secret"));
    }

    #[test]
    fn parse_full_profile_proxy_section() {
        let text = r#"
[General]
loglevel = notify
[Proxy]
A = http, 1.1.1.1, 80
B = socks5, 1.1.1.1, 1080
[Rule]
FINAL,A
"#;
        let list = parse_policy_list(text);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "A");
        assert_eq!(list[1].name, "B");
    }

    #[test]
    fn modifiers_and_filter() {
        let (n, b) = apply_external_modifiers(
            "Node",
            "http,1.1.1.1,80",
            Some("A-"),
            Some("tfo=true,test-url=http://x/"),
        );
        assert_eq!(n, "A-Node");
        assert!(b.contains("tfo=true"));
        assert!(name_matches_filter("香港节点", Some("香港|HK")));
        assert!(!name_matches_filter("东京", Some("香港|HK")));
    }
}
