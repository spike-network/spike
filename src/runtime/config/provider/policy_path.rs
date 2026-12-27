//! Load Surge `policy-path` external proxy lists (local file or HTTP(S) URL).
//!
//! File format is one proxy per line (same as `[Proxy]` entries):
//! ```text
//! Name = type, server, port, …
//! Name=type,server,port,…
//! ```
//! A full profile with a `[Proxy]` section, and a YAML configuration's
//! `proxies` list, are also accepted.

use crate::profile::{
    DialerProxy, ParseOptions, YamlProxyList, is_full_line_comment, parse_str,
    strip_inline_comment, yaml_proxy_list,
};
use crate::runtime::provider::remote_cache::{self, RemoteCacheOptions};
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
    /// Why a YAML entry has no definition; such a proxy is skipped.
    pub error: Option<String>,
    /// Options of a YAML entry that were ignored.
    pub notes: Vec<String>,
}

impl ExternalProxy {
    fn new(name: String, body: String) -> Self {
        Self {
            name,
            body,
            error: None,
            notes: Vec::new(),
        }
    }
}

/// A policy list's YAML `proxies`, or `None` for other lists. A
/// `dialer-proxy` is rejected, as the group may rename the proxy it names.
fn yaml_policy_list(text: &str) -> Option<Result<Vec<ExternalProxy>, ()>> {
    match yaml_proxy_list(text, DialerProxy::Reject) {
        YamlProxyList::NotYaml => None,
        YamlProxyList::Invalid { .. } => Some(Err(())),
        YamlProxyList::Proxies(list) => Some(Ok(list
            .into_iter()
            .map(|listed| {
                let (body, error) = match listed.definition {
                    Ok(body) => (body, None),
                    Err(error) => (String::new(), Some(error)),
                };
                ExternalProxy {
                    name: listed.name,
                    body,
                    error,
                    notes: listed.notes,
                }
            })
            .collect())),
    }
}

/// Returns only the `[Proxy]` sections of a complete profile, so other
/// sections (often large rule sets) are neither parsed nor kept in memory.
fn proxy_sections(text: &str) -> Option<String> {
    if !text.contains('[') {
        return None;
    }
    let mut out = String::new();
    let mut inside = false;
    for line in text.lines() {
        let trimmed = strip_inline_comment(line.trim()).0.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            inside = trimmed[1..trimmed.len() - 1]
                .trim()
                .eq_ignore_ascii_case("proxy");
            if !inside {
                continue;
            }
        }
        if inside {
            out.push_str(line);
            out.push('\n');
        }
    }
    (!out.is_empty()).then_some(out)
}

fn parse_proxy_sections(
    text: &str,
) -> Option<Result<crate::profile::Profile, crate::profile::ParseError>> {
    proxy_sections(text).map(|sections| {
        parse_str(
            &sections,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
    })
}

/// Parse policy-path text into proxy definitions.
#[cfg(test)]
fn parse_policy_list(text: &str) -> Vec<ExternalProxy> {
    checked_policy_list(text).proxies
}

#[derive(Default)]
pub(crate) struct ParsedList {
    pub proxies: Vec<ExternalProxy>,
    pub malformed: bool,
}

/// Keep the format verdict and the definitions from the same parse. In
/// particular, a bad YAML document differs from a valid, empty proxy list
/// and from a list containing individual unsupported entries.
pub(crate) fn checked_policy_list(text: &str) -> ParsedList {
    let mut list = ParsedList::default();
    if let Some(yaml) = yaml_policy_list(text) {
        list.malformed = yaml.is_err();
        list.proxies = yaml.unwrap_or_default();
        return list;
    }
    if let Some(profile) = parse_proxy_sections(text) {
        let Ok(profile) = profile else {
            list.malformed = true;
            return list;
        };
        for section in profile.sections_named("Proxy") {
            for entry in &section.entries {
                match entry {
                    crate::profile::Entry::Named { name, body, .. } => {
                        list.proxies
                            .push(ExternalProxy::new(name.clone(), body.clone()));
                    }
                    crate::profile::Entry::Comment { .. } => {}
                    _ => list.malformed = true,
                }
            }
        }
        return list;
    }

    for raw in text.lines() {
        let trimmed = raw.trim();
        if is_full_line_comment(trimmed)
            || trimmed.is_empty()
            || (trimmed.starts_with('[') && trimmed.ends_with(']'))
        {
            continue;
        }
        // Node names often contain `#2`. Only strip comments after the first `=`.
        if let Some((name, body)) = split_proxy_line(trimmed) {
            let (body, _) = strip_inline_comment(&body);
            let body = body.trim();
            if !body.is_empty() {
                list.proxies
                    .push(ExternalProxy::new(name, body.to_string()));
            }
        } else {
            list.malformed = true;
        }
    }
    list
}

/// Blank and comment-only lists are valid empty providers.
pub(crate) fn policy_list_is_malformed(text: &str) -> bool {
    checked_policy_list(text).malformed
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
/// Surge Mac applies filters with `NSRegularExpression` (ICU): partial match,
/// default case-sensitive, look-around and `\x{…}` Unicode escapes supported.
/// Spike uses `fancy-regex` for the same feature set so common profile filters
/// (flag classes, negative lookahead, `(?i)`) agree with Surge.
///
/// An empty / missing filter matches everything. `*` and `.*` remain explicit
/// match-all shortcuts. Patterns that fail to compile match nothing (same as a
/// non-matching filter), rather than silently falling back to substring rules.
/// The profile parser already trims unquoted values, so whitespace kept inside
/// a quoted filter is part of the pattern.
pub fn name_matches_filter(name: &str, filter: Option<&str>) -> bool {
    let Some(pattern) = filter.filter(|s| !s.is_empty()) else {
        return true;
    };
    if pattern == ".*" || pattern == "*" {
        return true;
    }
    let Some(re) = compiled_policy_filter(pattern) else {
        return false;
    };
    re.is_match(name).unwrap_or(false)
}

const MAX_COMPILED_POLICY_FILTERS: usize = 256;

#[derive(Default)]
struct PolicyFilterCache {
    entries: std::collections::HashMap<String, Option<std::sync::Arc<fancy_regex::Regex>>>,
    order: std::collections::VecDeque<String>,
}

fn policy_filter_cache() -> &'static std::sync::Mutex<PolicyFilterCache> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<PolicyFilterCache>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(PolicyFilterCache::default()))
}

fn compiled_policy_filter(pattern: &str) -> Option<std::sync::Arc<fancy_regex::Regex>> {
    let mut cache = policy_filter_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(entry) = cache.entries.get(pattern) {
        return entry.clone();
    }
    // ICU/NSRegularExpression accepts `\x{1F1E6}`; fancy-regex/onig-style
    // engines do too. Keep the pattern byte-identical to the profile string.
    let compiled = fancy_regex::Regex::new(pattern)
        .ok()
        .map(std::sync::Arc::new);
    if cache.entries.len() >= MAX_COMPILED_POLICY_FILTERS
        && let Some(oldest) = cache.order.pop_front()
    {
        cache.entries.remove(&oldest);
    }
    cache.order.push_back(pattern.to_string());
    cache.entries.insert(pattern.to_string(), compiled.clone());
    compiled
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
pub fn uniquify_name(
    base: &str,
    existing: &impl Fn(&str) -> bool,
    next_suffixes: &mut std::collections::HashMap<String, usize>,
) -> String {
    if !existing(base) {
        return base.to_string();
    }
    let next = next_suffixes.entry(base.to_ascii_lowercase()).or_insert(2);
    loop {
        let candidate = format!("{base} #{}", *next);
        *next = next.saturating_add(1);
        if !existing(&candidate) {
            return candidate;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn editor_policy_lists_bound_count_and_aggregate_text_without_changing_normal_loading() {
        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let fixture = Fixture(std::env::temp_dir().join(format!(
            "spike-policy-binding-{:032x}",
            rand::random::<u128>()
        )));
        crate::runtime::directories::ensure_private_directory(&fixture.0).unwrap();
        let path = fixture.0.join("List.txt");
        std::fs::write(&path, "# empty provider\n").unwrap();
        let opts = PolicyPathLoadOptions {
            base_dir: fixture.0.clone(),
            cache_dir: fixture.0.join("cache/policy-path"),
            cache_only: true,
            allow_stale_on_error: false,
            ..Default::default()
        };
        let policy = remote_cache::RemoteFetchPolicy::default();
        let declarations = (0..513)
            .map(|index| format!("Group{index} = select, policy-path=List.txt\n"))
            .collect::<String>();
        let profile = parse_str(
            &format!("[Proxy Group]\n{declarations}"),
            &Default::default(),
        )
        .unwrap();
        let mut table = crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap();
        assert!(
            table
                .load_editor_policy_paths(opts.clone(), &policy)
                .await
                .err()
                .unwrap()
                .to_string()
                .contains("count limit")
        );
        let report = table
            .load_policy_paths_with_policy(&profile, opts.clone(), &policy, None)
            .await
            .unwrap();
        assert!(report.ok());
        assert_eq!(report.groups_loaded, 513);
        let content = " ".repeat(8 * 1024 * 1024);
        std::fs::write(&path, &content).unwrap();
        let declarations = (0..9)
            .map(|index| format!("Group{index} = select, policy-path=List.txt\n"))
            .collect::<String>();
        let profile = parse_str(
            &format!("[Proxy Group]\n{declarations}"),
            &Default::default(),
        )
        .unwrap();
        let mut table = crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap();
        assert!(
            table
                .load_editor_policy_paths(opts, &policy)
                .await
                .err()
                .unwrap()
                .to_string()
                .contains("size limit")
        );
        assert_eq!(std::fs::read(&path).unwrap(), content.as_bytes());
        assert!(!fixture.0.join("cache").exists());
    }

    #[test]
    fn complete_profile_reads_only_proxy_sections() {
        let text = "[General]\nloglevel = notify\n\n[Proxy]\nNode A = http, 192.0.2.10, 8080\n\
                    [Rule]\nTHIS IS NOT A RULE\n[ proxy ]\nNode B = socks5, 192.0.2.11, 1080\n\
                    [URL Rewrite]\n^http://example.test/ http://example.test/x 302\n";
        let section = proxy_sections(text).unwrap();
        assert!(!section.contains("[Rule]"));
        assert!(!section.contains("loglevel"));
        assert!(!policy_list_is_malformed(text));
        let names = parse_policy_list(text)
            .into_iter()
            .map(|proxy| proxy.name)
            .collect::<Vec<_>>();
        assert_eq!(names, ["Node A", "Node B"]);
        assert!(policy_list_is_malformed(
            "[Rule]\nFINAL,DIRECT\n[Proxy]\nnot a proxy line\n"
        ));
    }

    #[test]
    fn checked_lists_do_not_reinterpret_other_sections_or_discard_good_items() {
        let empty = checked_policy_list("[General]\nloglevel = notify\n[Proxy]\n# empty\n");
        assert!(!empty.malformed);
        assert!(empty.proxies.is_empty());

        let mixed = checked_policy_list("bad line\nMock = http, 192.0.2.1, 8080\n");
        assert!(mixed.malformed);
        assert_eq!(mixed.proxies.len(), 1);

        let bad = checked_policy_list("proxies: [\nMock = http, 192.0.2.1, 8080\n");
        assert!(bad.malformed);
        assert!(bad.proxies.is_empty());
    }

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
    fn distinguishes_empty_lists_from_malformed_bodies() {
        assert!(!policy_list_is_malformed("\n# no nodes\n[Proxy]\n"));
        assert!(policy_list_is_malformed(
            "[Proxy]\nunexpected response body\n"
        ));
        assert!(!policy_list_is_malformed(
            "Mock = http, proxy.example.test, 8080\n"
        ));
        assert!(policy_list_is_malformed("unexpected response body\n"));
    }

    #[test]
    fn yaml_lists_keep_each_proxy_with_its_outcome() {
        let text = "\
mixed-port: 7890
proxies:
  - {name: Mock A, type: ss, server: 192.0.2.1, port: 8388, cipher: aes-128-gcm, password: mock-pass}
  - {name: Mock B, type: trojan, server: proxy.example.test, port: 443, password: mock-pass, dialer-proxy: Mock A}
  - {name: Mock C, type: http, server: 192.0.2.3, port: 8080, smux: {enabled: true}}
rules:
  - MATCH,DIRECT
";
        assert!(!policy_list_is_malformed(text));
        let list = parse_policy_list(text);
        let names = list
            .iter()
            .map(|proxy| proxy.name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(names, ["Mock A", "Mock B", "Mock C"]);
        assert_eq!(list[0].error, None);
        assert!(
            list[0].body.starts_with("ss, 192.0.2.1, 8388"),
            "{}",
            list[0].body
        );
        assert!(list[1].error.as_deref().unwrap().contains("`dialer-proxy`"));
        assert_eq!(list[2].error, None);
        assert_eq!(list[2].notes.len(), 1, "{:?}", list[2].notes);
    }

    #[test]
    fn yaml_lists_are_malformed_only_when_unreadable() {
        assert!(!policy_list_is_malformed("proxies: []\n"));
        assert!(!policy_list_is_malformed("proxies:\n"));
        assert!(parse_policy_list("proxies:\n").is_empty());
        assert!(policy_list_is_malformed("proxies:\n  - {name: a\n"));
        assert!(policy_list_is_malformed("proxies: none\n"));
        assert!(parse_policy_list("proxies: none\n").is_empty());
        // A configuration without its own proxies is not a policy list.
        assert!(policy_list_is_malformed(
            "mixed-port: 7890\nproxy-providers: {}\n"
        ));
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
    fn quoted_filter_whitespace_is_part_of_the_pattern() {
        assert!(name_matches_filter("Node HK", Some(" HK")));
        assert!(!name_matches_filter("NodeHK", Some(" HK")));
        assert!(!name_matches_filter("NodeHK", Some(" ")));
        assert!(!name_matches_filter("NodeHK", Some(" .* ")));
        assert!(name_matches_filter("NodeHK", Some("")));
        assert!(name_matches_filter("NodeHK", None));
    }

    #[test]
    fn policy_regex_filter_matches_nsregular_expression_semantics() {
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

        // Negative lookahead (common "exclude region flags" filters).
        let no_flags = r"^(?![^ \n]*(🇭🇰|🇺🇸|🇯🇵|🇸🇬|🇨🇳)).+$";
        assert!(name_matches_filter("🇩🇪 Germany 01", Some(no_flags)));
        assert!(!name_matches_filter("🇭🇰 Hong Kong 01", Some(no_flags)));

        // Inline case-folding; default remains case-sensitive.
        assert!(name_matches_filter("HK Node", Some("(?i)hk")));
        assert!(!name_matches_filter("HK Node", Some("hk")));

        // Alternation / substring (partial match, not full-string only).
        assert!(name_matches_filter("香港节点", Some("香港|HK")));
        assert!(!name_matches_filter("东京", Some("香港|HK")));

        // Invalid pattern matches nothing (no silent substring fallback).
        assert!(!name_matches_filter("anything", Some("(")));
    }

    #[test]
    fn policy_regex_cache_is_bounded() {
        for index in 0..(MAX_COMPILED_POLICY_FILTERS + 32) {
            assert!(name_matches_filter(
                &format!("node-{index}"),
                Some(&format!("^node-{index}$"))
            ));
        }
        assert!(
            policy_filter_cache()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .entries
                .len()
                <= MAX_COMPILED_POLICY_FILTERS
        );
    }

    #[test]
    fn duplicate_names_advance_a_deterministic_suffix_cursor() {
        let existing = std::cell::RefCell::new(
            ["Provider/Node", "Provider/Node #2", "Provider/Node #3"]
                .into_iter()
                .map(str::to_string)
                .collect::<std::collections::HashSet<_>>(),
        );
        let mut next_suffixes = std::collections::HashMap::new();
        let exists = |name: &str| existing.borrow().contains(name);

        let first = uniquify_name("Provider/Node", &exists, &mut next_suffixes);
        assert_eq!(first, "Provider/Node #4");
        existing.borrow_mut().insert(first);
        assert_eq!(
            uniquify_name("Provider/Node", &exists, &mut next_suffixes),
            "Provider/Node #5"
        );
    }

    #[test]
    fn proxy_sections_strip_inline_comments_on_section_headers() {
        let profile = "\
[General] # header comment
loglevel = info

[Proxy] # primary nodes
Node-A = http, 192.0.2.1, 8080

[Rule] # trailing rules
FINAL,DIRECT
";
        let proxies = parse_policy_list(profile);
        assert_eq!(proxies.len(), 1);
        assert_eq!(proxies[0].name, "Node-A");
        assert_eq!(proxies[0].body, "http, 192.0.2.1, 8080");
    }
}
