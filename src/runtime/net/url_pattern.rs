//! URL patterns with a literal-host prefilter.
//!
//! Large modules carry many URL patterns of the form `^https?://host/...`.
//! When every match of a pattern must start with `scheme://host` followed by
//! `/` or `:`, requests to other hosts are rejected by a string comparison
//! before the regular expression runs, so its lazy automaton is never built
//! for unrelated traffic.

use regex::Regex;
use regex_syntax::hir::Look;
use regex_syntax::hir::literal::{ExtractKind, Extractor};
use std::ops::Deref;

pub fn looks_like_url(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.starts_with("http://") || l.starts_with("https://")
}

pub fn redact_remote_url(raw: &str) -> String {
    let Ok(mut url) = reqwest::Url::parse(raw) else {
        return "<invalid-url>".to_string();
    };
    let _ = url.set_username("");
    let _ = url.set_password(None);
    if !matches!(url.path(), "" | "/") {
        url.set_path("/REDACTED");
    }
    if url.query().is_some() {
        url.set_query(Some("REDACTED"));
    }
    url.set_fragment(None);
    url.to_string()
}

/// Remote resource identity shown to operators and control clients.
///
/// Resource sources are configuration data, so retain their complete URL,
/// including path and query parameters. Credential and endpoint redaction use
/// `redact_remote_url` separately at their own security boundaries.
pub fn display_remote_resource(raw: &str) -> String {
    raw.to_string()
}

pub(crate) struct ProbeUrl {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) path: String,
    pub(crate) authority: String,
    pub(crate) absolute: String,
    pub(crate) https: bool,
}

impl ProbeUrl {
    pub(crate) fn parse(input: &str) -> anyhow::Result<Self> {
        use anyhow::{Context, ensure};
        let input = input.trim();
        ensure!(
            !input
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '\\'),
            "probe URL contains whitespace, a control character or a backslash"
        );
        let (_, rest) = input
            .split_once("://")
            .context("probe URL must be absolute")?;
        ensure!(
            !rest.is_empty() && !rest.starts_with(['/', '?', '#']),
            "probe URL is missing its authority"
        );
        // Do not include the input in errors: it may contain credentials.
        let mut url = reqwest::Url::parse(input).context("invalid probe URL")?;
        ensure!(
            matches!(url.scheme(), "http" | "https"),
            "probe URL must use HTTP or HTTPS"
        );
        ensure!(
            url.username().is_empty() && url.password().is_none(),
            "probe URL must not contain credentials"
        );
        let https = url.scheme() == "https";
        let raw_host = url.host_str().context("probe URL is missing its host")?;
        let host = raw_host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let port = url
            .port_or_known_default()
            .context("probe URL is missing its port")?;
        ensure!(port != 0, "probe URL port must be nonzero");
        let mut authority = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        if port != if https { 443 } else { 80 } {
            authority.push_str(&format!(":{port}"));
        }
        let mut path = url.path().to_string();
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        url.set_fragment(None);
        Ok(Self {
            host,
            port,
            path,
            authority,
            absolute: url.to_string(),
            https,
        })
    }
}

pub(crate) fn validate_probe_url(url: &str) -> anyhow::Result<()> {
    ProbeUrl::parse(url).map(|_| ())
}

#[derive(Debug, Clone)]
pub struct UrlPattern {
    regex: Regex,
    /// Lowercase hosts one of which every matching URL must carry, or `None`
    /// when the pattern does not pin its host.
    hosts: Option<Box<[Box<str>]>>,
}

impl UrlPattern {
    pub(crate) fn new(regex: Regex) -> Self {
        let hosts = literal_hosts(regex.as_str());
        Self { regex, hosts }
    }

    /// Same result as [`Regex::is_match`], skipping the regex for URLs whose
    /// host cannot match.
    pub(crate) fn is_match(&self, url: &str) -> bool {
        self.host_may_match(url) && self.regex.is_match(url)
    }

    fn host_may_match(&self, url: &str) -> bool {
        let Some(hosts) = &self.hosts else {
            return true;
        };
        let Some((_, rest)) = url.split_once("://") else {
            return false;
        };
        let host = &rest[..rest.find(['/', ':', '?', '#']).unwrap_or(rest.len())];
        // Unicode case folding (for example the Kelvin sign) can make a
        // case-insensitive pattern match non-ASCII text; leave those to the
        // regex.
        !host.is_ascii() || hosts.iter().any(|known| known.eq_ignore_ascii_case(host))
    }
}

impl Deref for UrlPattern {
    type Target = Regex;

    fn deref(&self) -> &Regex {
        &self.regex
    }
}

fn literal_hosts(pattern: &str) -> Option<Box<[Box<str>]>> {
    // Parsed case-sensitively: the prefilter compares hosts ignoring ASCII
    // case, which covers patterns compiled or flagged case-insensitive.
    let hir = regex_syntax::Parser::new().parse(pattern).ok()?;
    if !hir.properties().look_set_prefix().contains(Look::Start) {
        return None;
    }
    let mut extractor = Extractor::new();
    extractor.kind(ExtractKind::Prefix);
    let prefixes = extractor.extract(&hir);
    let literals = prefixes.literals()?;
    if literals.is_empty() {
        return None;
    }
    let mut hosts: Vec<Box<str>> = Vec::with_capacity(literals.len());
    for literal in literals {
        let text = std::str::from_utf8(literal.as_bytes()).ok()?;
        let (_, rest) = text.split_once("://")?;
        let host = &rest[..rest.find(['/', ':'])?];
        if host.is_empty()
            || !host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
        {
            return None;
        }
        let host = host.to_ascii_lowercase().into_boxed_str();
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    Some(hosts.into_boxed_slice())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(text: &str) -> UrlPattern {
        UrlPattern::new(Regex::new(text).unwrap())
    }

    #[test]
    fn probe_urls_keep_the_request_target_and_authority() {
        let url =
            ProbeUrl::parse("http://probe.example.test:8080/a%2Fb/c%20d?x=1&y=%2F#frag").unwrap();
        assert_eq!(url.path, "/a%2Fb/c%20d?x=1&y=%2F");
        assert_eq!(url.authority, "probe.example.test:8080");
        assert_eq!(url.host, "probe.example.test");
        assert_eq!(url.port, 8080);

        let url = ProbeUrl::parse("https://[2001:db8::1]:8443/probe?check=1").unwrap();
        assert_eq!(url.host, "2001:db8::1");
        assert_eq!(url.authority, "[2001:db8::1]:8443");
        assert_eq!(url.path, "/probe?check=1");

        let url = ProbeUrl::parse("http://[2001:db8::1]/").unwrap();
        assert_eq!(url.authority, "[2001:db8::1]");
        let url = ProbeUrl::parse("https://probe.example.test:443/").unwrap();
        assert_eq!(url.authority, "probe.example.test");
    }

    #[test]
    fn host_prefixed_patterns_skip_other_hosts() {
        let rule = pattern(r"^https?://api\.example\.test/v1/");
        assert_eq!(
            rule.hosts.as_deref().map(|hosts| hosts.len()),
            Some(1),
            "{rule:?}"
        );
        assert!(rule.is_match("https://api.example.test/v1/items"));
        assert!(rule.is_match("http://api.example.test/v1/items"));
        assert!(!rule.is_match("https://other.example.test/v1/items"));
        assert!(!rule.is_match("https://api.example.test.evil.test/v1/"));

        let alternatives = pattern(r"^https://(a|b)\.example\.test(:\d+)?/");
        assert_eq!(alternatives.hosts.as_deref().map(<[_]>::len), Some(2));
        assert!(alternatives.is_match("https://b.example.test:8443/x"));
        assert!(!alternatives.is_match("https://c.example.test/x"));
        let branches = pattern(r"^https://api\.example\.test/|^http://other\.test/");
        assert_eq!(branches.hosts.as_deref().map(<[_]>::len), Some(2));
        assert!(branches.is_match("http://other.test/"));
    }

    #[test]
    fn patterns_without_a_pinned_host_use_the_regex() {
        for text in [
            r"https://api\.example\.test/",
            r"^https://api\.example\.test/|http://other\.test/",
            r"^https://.*\.example\.test/",
            r"^https://api\.example\.test",
            r"^https://api.example.test/",
            r"^https://[a-z]+\.example\.test/",
            r"(?m)^https://api\.example\.test/",
            r"^.*",
        ] {
            assert!(pattern(text).hosts.is_none(), "{text}");
        }
        let anywhere = pattern(r"https://api\.example\.test/");
        assert!(anywhere.is_match("https://other.test/?next=https://api.example.test/"));
    }

    #[test]
    fn case_insensitive_patterns_still_match_folded_hosts() {
        let rule = pattern(r"(?i)^https://kit\.example\.test/");
        assert!(rule.is_match("HTTPS://KIT.EXAMPLE.TEST/"));
        assert!(rule.is_match("https://\u{212a}it.example.test/"));
        assert!(!rule.is_match("https://kat.example.test/"));
    }
}
