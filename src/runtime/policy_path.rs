//! Load Surge `policy-path` external proxy lists (local file or HTTP(S) URL).
//!
//! File format is one proxy per line (same as `[Proxy]` entries):
//! ```text
//! Name = type, server, port, …
//! Name=type,server,port,…
//! ```
//! A full profile with a `[Proxy]` section is also accepted.

use crate::profile::{ParseOptions, is_full_line_comment, parse_str, strip_inline_comment};
use crate::runtime::remote_cache::{self, RemoteCacheOptions};
use anyhow::Result;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct PolicyPathLoadOptions {
    /// Profile directory for relative local paths.
    pub base_dir: PathBuf,
    /// Cache directory for remote URLs.
    pub cache_dir: PathBuf,
    /// Ignore cache mtime and re-fetch.
    pub force_refresh: bool,
    /// For remote URLs, use an existing cache entry without network access.
    pub cache_only: bool,
    /// Permit a failed network fetch to return an older cache file.
    pub allow_stale_on_error: bool,
    /// HTTP timeout.
    pub timeout: Duration,
    /// Maximum local or remote list size.
    pub max_bytes: usize,
}

impl Default for PolicyPathLoadOptions {
    fn default() -> Self {
        Self {
            base_dir: PathBuf::from("."),
            cache_dir: remote_cache::default_cache_root().join("policy-path"),
            force_refresh: false,
            cache_only: false,
            allow_stale_on_error: true,
            timeout: Duration::from_secs(30),
            max_bytes: RemoteCacheOptions::default().max_bytes,
        }
    }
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
    if (text.contains("[Proxy]") || text.contains("[proxy]"))
        && let Ok(profile) = parse_str(
            text,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
    {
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
    if let Some(p) = name_prefix
        && !p.is_empty()
    {
        name = format!("{p}{name}");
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

/// Match a policy name against Surge `policy-regex-filter`.
///
/// Surge uses a PCRE/ICU-style filter. Spike compiles a normalized form with
/// the `regex` crate (Unicode property support, no look-around). Patterns that
/// fail to compile fall back to the historical simple subset (`*`, `^…$`,
/// `A|B`, substring).
pub fn name_matches_filter(name: &str, filter: Option<&str>) -> bool {
    let Some(pattern) = filter.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    if pattern == ".*" || pattern == "*" {
        return true;
    }
    let normalized = normalize_surge_regex(pattern);
    match regex::Regex::new(&normalized) {
        Ok(re) => re.is_match(name),
        Err(_) => simple_match(pattern, name),
    }
}

/// Surge writes Unicode escapes as `\x{1F1E6}`; Rust's `regex` expects `\u{…}`.
fn normalize_surge_regex(pattern: &str) -> String {
    static HEX_ESCAPE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let hex = HEX_ESCAPE.get_or_init(|| {
        regex::Regex::new(r"\\x\{([0-9A-Fa-f]+)\}").expect("hex escape pattern")
    });
    hex.replace_all(pattern, r"\u{$1}").into_owned()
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
    text.to_ascii_lowercase().contains(&p.to_ascii_lowercase())
}

pub(crate) async fn load_policy_path_text_with_policy(
    path_or_url: &str,
    update_interval: Duration,
    opts: &PolicyPathLoadOptions,
    fetch_policy: &remote_cache::RemoteFetchPolicy,
) -> Result<(String, PathBuf)> {
    let remote_opts = RemoteCacheOptions {
        cache_dir: opts.cache_dir.clone(),
        force_refresh: opts.force_refresh,
        cache_only: opts.cache_only,
        allow_stale_on_error: opts.allow_stale_on_error,
        timeout: opts.timeout,
        max_bytes: opts.max_bytes,
        ..Default::default()
    };
    remote_cache::load_text_with_policy(
        path_or_url,
        &opts.base_dir,
        "",
        "policy-path",
        update_interval,
        &remote_opts,
        fetch_policy,
    )
    .await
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

    #[test]
    fn policy_regex_filter_supports_surge_unicode_and_classes() {
        // Two regional-indicator codepoints, no parentheses in the name.
        let flag_pair = r"^[\x{1F1E6}-\x{1F1FF}]{2}[^\(\)]+$";
        assert!(name_matches_filter("🇭🇰 Hong Kong 01", Some(flag_pair)));
        assert!(name_matches_filter("🇺🇸 USA Seattle 01", Some(flag_pair)));
        assert!(name_matches_filter(
            "🇭🇰 Hong Kong 20 [Premium]",
            Some(flag_pair)
        ));
        assert!(!name_matches_filter("HK Node (直连)", Some(flag_pair)));
        assert!(!name_matches_filter("plain-node", Some(flag_pair)));

        // Regional aggregator: flag prefix, no bare '(' after.
        let hk = r"🇭🇰[^\(]+$";
        assert!(name_matches_filter("🇭🇰 Hong Kong 01", Some(hk)));
        assert!(!name_matches_filter("🇺🇸 USA Seattle 01", Some(hk)));
        assert!(!name_matches_filter("🇭🇰 Foo (bar)", Some(hk)));

        assert_eq!(
            normalize_surge_regex(r"[\x{1F1E6}-\x{1F1FF}]"),
            r"[\u{1F1E6}-\u{1F1FF}]"
        );
    }
}
