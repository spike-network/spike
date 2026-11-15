//! URL Rewrite and Header Rewrite parse + apply.

use crate::profile::{Entry, Profile};
use crate::runtime::url_pattern::UrlPattern;
use anyhow::{Context, Result, bail};
use regex::Regex;
use std::fmt;

const MAX_REGEX_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UrlRewriteKind {
    Header,
    Redirect302,
    Redirect307,
    Reject,
}

#[derive(Debug, Clone)]
pub(crate) struct UrlRewriteRule {
    pub pattern: UrlPattern,
    pub replacement: String,
    pub kind: UrlRewriteKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeaderDirection {
    Request,
    Response,
}

#[derive(Debug, Clone)]
pub(crate) enum HeaderAction {
    Add {
        name: String,
        value: String,
    },
    Delete {
        name: String,
    },
    Replace {
        name: String,
        value: String,
    },
    ReplaceRegex {
        name: String,
        pattern: Regex,
        template: String,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct HeaderRewriteRule {
    pub direction: HeaderDirection,
    pub url_pattern: UrlPattern,
    pub action: HeaderAction,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct RewriteRules {
    pub url: Vec<UrlRewriteRule>,
    pub headers: Vec<HeaderRewriteRule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UrlRewriteOutcome {
    Unchanged,
    Header { url: String },
    Redirect { status: u16, location: String },
    Reject,
}

impl RewriteRules {
    pub(crate) fn from_profile(profile: &Profile) -> Result<Self> {
        let mut rules = Self::default();
        for section in profile.sections_named("URL Rewrite") {
            for entry in &section.entries {
                let Entry::List { value, .. } = entry else {
                    continue;
                };
                if value.trim().is_empty() {
                    continue;
                }
                rules.url.push(parse_url_rewrite(value)?);
            }
        }
        for section in profile.sections_named("Header Rewrite") {
            for entry in &section.entries {
                let Entry::List { value, .. } = entry else {
                    continue;
                };
                if value.trim().is_empty() {
                    continue;
                }
                rules.headers.push(parse_header_rewrite(value)?);
            }
        }
        Ok(rules)
    }

    pub(crate) fn apply_request_headers(
        &self,
        url: &str,
        fields: &mut Vec<(String, String)>,
    ) -> Result<()> {
        apply_header_rewrites(&self.headers, HeaderDirection::Request, url, fields)
    }

    pub(crate) fn apply_response_headers(
        &self,
        url: &str,
        fields: &mut Vec<(String, String)>,
    ) -> Result<()> {
        apply_header_rewrites(&self.headers, HeaderDirection::Response, url, fields)
    }

    pub(crate) fn apply_url_rewrite(
        &self,
        url: &str,
        host_header: Option<&str>,
        connection_host: Option<&str>,
    ) -> UrlRewriteOutcome {
        let candidates = url_match_candidates(url, host_header, connection_host);
        for rule in &self.url {
            if !candidates
                .iter()
                .any(|candidate| rule.pattern.is_match(candidate))
            {
                continue;
            }
            return match rule.kind {
                UrlRewriteKind::Reject => UrlRewriteOutcome::Reject,
                UrlRewriteKind::Redirect302 => UrlRewriteOutcome::Redirect {
                    status: 302,
                    location: expand_replacement(&rule.pattern, url, &rule.replacement),
                },
                UrlRewriteKind::Redirect307 => UrlRewriteOutcome::Redirect {
                    status: 307,
                    location: expand_replacement(&rule.pattern, url, &rule.replacement),
                },
                UrlRewriteKind::Header => {
                    let rewritten = expand_replacement(&rule.pattern, url, &rule.replacement);
                    if is_supported_rewrite_url(&rewritten) {
                        UrlRewriteOutcome::Header { url: rewritten }
                    } else {
                        UrlRewriteOutcome::Unchanged
                    }
                }
            };
        }
        UrlRewriteOutcome::Unchanged
    }
}

fn compile_regex(pattern: &str) -> Result<Regex> {
    regex::RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_SIZE)
        .dfa_size_limit(MAX_REGEX_SIZE)
        .build()
        .with_context(|| format!("invalid rewrite regular expression `{pattern}`"))
}

pub(super) fn parse_url_rewrite(line: &str) -> Result<UrlRewriteRule> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 2 {
        bail!("URL rewrite requires a pattern and replacement: `{line}`");
    }
    let (kind, replacement_end) = match tokens.last().copied() {
        Some("header") => (UrlRewriteKind::Header, tokens.len() - 1),
        Some("302") => (UrlRewriteKind::Redirect302, tokens.len() - 1),
        Some("307") => (UrlRewriteKind::Redirect307, tokens.len() - 1),
        Some("reject") => (UrlRewriteKind::Reject, tokens.len() - 1),
        _ => (UrlRewriteKind::Header, tokens.len()),
    };
    if replacement_end < 2 {
        bail!("URL rewrite requires a pattern and replacement: `{line}`");
    }
    Ok(UrlRewriteRule {
        pattern: UrlPattern::new(compile_regex(tokens[0])?),
        replacement: tokens[1..replacement_end].join(" "),
        kind,
    })
}

pub(super) fn parse_header_rewrite(line: &str) -> Result<HeaderRewriteRule> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.is_empty() {
        bail!("empty header rewrite");
    }
    let (direction, rest) = match tokens[0] {
        "http-request" => (HeaderDirection::Request, &tokens[1..]),
        "http-response" => (HeaderDirection::Response, &tokens[1..]),
        _ => (HeaderDirection::Request, tokens.as_slice()),
    };
    if rest.len() < 3 {
        bail!("header rewrite requires a URL pattern, action, and header name: `{line}`");
    }
    let url_pattern = UrlPattern::new(compile_regex(rest[0])?);
    let action_name = rest[1];
    let header_name = rest[2].to_string();
    if header_name.is_empty() {
        bail!("header rewrite is missing a header name");
    }
    let remainder = rest[3..].to_vec();
    let action = match action_name {
        "header-add" => {
            if remainder.is_empty() {
                bail!("header-add requires a value");
            }
            HeaderAction::Add {
                name: header_name,
                value: remainder.join(" "),
            }
        }
        "header-del" => HeaderAction::Delete { name: header_name },
        "header-replace" => {
            if remainder.is_empty() {
                bail!("header-replace requires a value");
            }
            HeaderAction::Replace {
                name: header_name,
                value: remainder.join(" "),
            }
        }
        "header-replace-regex" => {
            if remainder.len() < 2 {
                bail!("header-replace-regex requires a pattern and replacement");
            }
            HeaderAction::ReplaceRegex {
                name: header_name,
                pattern: compile_regex(remainder[0])?,
                template: remainder[1..].join(" "),
            }
        }
        other => bail!("unknown header rewrite action `{other}`"),
    };
    Ok(HeaderRewriteRule {
        direction,
        url_pattern,
        action,
    })
}

fn apply_header_rewrites(
    rules: &[HeaderRewriteRule],
    direction: HeaderDirection,
    url: &str,
    fields: &mut Vec<(String, String)>,
) -> Result<()> {
    for rule in rules {
        if rule.direction != direction || !rule.url_pattern.is_match(url) {
            continue;
        }
        match &rule.action {
            HeaderAction::Add { name, value } => {
                fields.push((name.clone(), value.clone()));
            }
            HeaderAction::Delete { name } => {
                fields.retain(|(existing, _)| !existing.eq_ignore_ascii_case(name));
            }
            HeaderAction::Replace { name, value } => {
                for (existing, current) in fields.iter_mut() {
                    if existing.eq_ignore_ascii_case(name) {
                        *current = value.clone();
                    }
                }
            }
            HeaderAction::ReplaceRegex {
                name,
                pattern,
                template,
            } => {
                for (existing, current) in fields.iter_mut() {
                    if existing.eq_ignore_ascii_case(name) {
                        *current = pattern.replace_all(current, template.as_str()).into_owned();
                    }
                }
            }
        }
        reject_framing_header_change(&rule.action, fields)?;
    }
    Ok(())
}

fn reject_framing_header_change(action: &HeaderAction, fields: &[(String, String)]) -> Result<()> {
    let name = match action {
        HeaderAction::Add { name, .. }
        | HeaderAction::Delete { name }
        | HeaderAction::Replace { name, .. }
        | HeaderAction::ReplaceRegex { name, .. } => name,
    };
    if name.eq_ignore_ascii_case("content-length") || name.eq_ignore_ascii_case("transfer-encoding")
    {
        bail!("header rewrite cannot change Content-Length or Transfer-Encoding");
    }
    let _ = fields;
    Ok(())
}

fn url_match_candidates(
    url: &str,
    host_header: Option<&str>,
    connection_host: Option<&str>,
) -> Vec<String> {
    let mut candidates = vec![url.to_string()];
    if let Some(rebuilt) = rebuild_url_with_host(url, host_header)
        && rebuilt != url
    {
        candidates.push(rebuilt);
    }
    if let Some(rebuilt) = rebuild_url_with_host(url, connection_host)
        && !candidates.iter().any(|candidate| candidate == &rebuilt)
    {
        candidates.push(rebuilt);
    }
    candidates
}

fn rebuild_url_with_host(url: &str, host: Option<&str>) -> Option<String> {
    let host = host?.trim();
    if host.is_empty() {
        return None;
    }
    let parsed = reqwest::Url::parse(url).ok()?;
    let mut rebuilt = parsed;
    rebuilt.set_host(Some(host.split(':').next()?)).ok()?;
    Some(rebuilt.to_string())
}

fn expand_replacement(pattern: &Regex, url: &str, replacement: &str) -> String {
    pattern.replace(url, replacement).into_owned()
}

fn is_supported_rewrite_url(url: &str) -> bool {
    reqwest::Url::parse(url)
        .ok()
        .is_some_and(|parsed| matches!(parsed.scheme(), "http" | "https" | "ws"))
}

impl fmt::Display for UrlRewriteKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Header => "header",
            Self::Redirect302 => "302",
            Self::Redirect307 => "307",
            Self::Reject => "reject",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    fn rules(profile: &str) -> RewriteRules {
        let parsed = parse_str(profile, &ParseOptions::default()).unwrap();
        RewriteRules::from_profile(&parsed).unwrap()
    }

    #[test]
    fn url_header_rewrite_applies_first_match_and_supports_captures() {
        let rules = rules(
            "[URL Rewrite]\n\
             ^http://www\\.google\\.cn http://www.google.com header\n\
             ^http://ad\\.example.test/.* _ reject\n",
        );
        assert_eq!(
            rules.apply_url_rewrite("http://www.google.cn/search", None, None),
            UrlRewriteOutcome::Header {
                url: "http://www.google.com/search".into(),
            }
        );
        assert_eq!(
            rules.apply_url_rewrite("http://ad.example.test/banner.png", None, None),
            UrlRewriteOutcome::Reject
        );
        assert_eq!(
            rules.apply_url_rewrite("http://other.example.test/", None, None),
            UrlRewriteOutcome::Unchanged
        );
    }

    #[test]
    fn url_rewrite_redirect_expands_query_capture() {
        let rules = rules(
            "[URL Rewrite]\n\
             ^https://.+\\.search\\.example\\.test/search\\?(.*)$ https://www.google.example.test/search?$1 302\n",
        );
        assert_eq!(
            rules.apply_url_rewrite("https://cn.search.example.test/search?q=asf", None, None),
            UrlRewriteOutcome::Redirect {
                status: 302,
                location: "https://www.google.example.test/search?q=asf".into(),
            }
        );
    }

    #[test]
    fn url_rewrite_matches_rebuilt_host_header_url() {
        let rules = rules("[URL Rewrite]\n^http://cdn.example.test/img _ reject\n");
        assert_eq!(
            rules.apply_url_rewrite(
                "http://origin.example.test/img",
                Some("cdn.example.test"),
                None
            ),
            UrlRewriteOutcome::Reject
        );
    }

    #[test]
    fn header_add_replace_delete_and_regex() {
        let rules = rules(
            "[Header Rewrite]\n\
             http-request ^http://example.com header-add DNT 1\n\
             http-request ^http://example.com header-replace User-Agent Unknown\n\
             http-request ^http://example.com header-del Cookie\n\
             http-response ^http://example.com header-replace-regex Date 2022 2023\n",
        );
        let mut request = vec![
            ("Host".into(), "example.com".into()),
            ("User-Agent".into(), "Safari".into()),
            ("Cookie".into(), "a=1".into()),
        ];
        rules
            .apply_request_headers("http://example.com/", &mut request)
            .unwrap();
        assert!(
            request
                .iter()
                .any(|(name, value)| name == "DNT" && value == "1")
        );
        assert_eq!(
            request
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
                .map(|(_, value)| value.as_str()),
            Some("Unknown")
        );
        assert!(
            request
                .iter()
                .all(|(name, _)| !name.eq_ignore_ascii_case("cookie"))
        );

        let mut response = vec![("Date".into(), "Wed, 01 Jan 2022 00:00:00 GMT".into())];
        rules
            .apply_response_headers("http://example.com/", &mut response)
            .unwrap();
        assert_eq!(response[0].1, "Wed, 01 Jan 2023 00:00:00 GMT");
    }

    #[test]
    fn header_rewrite_rejects_framing_header_changes() {
        let rules =
            rules("[Header Rewrite]\nhttp-request ^http://example.com header-del Content-Length\n");
        let mut fields = vec![("Content-Length".into(), "4".into())];
        let error = rules
            .apply_request_headers("http://example.com/", &mut fields)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("cannot change Content-Length or Transfer-Encoding")
        );
    }
}
