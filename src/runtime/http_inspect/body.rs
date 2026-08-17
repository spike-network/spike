//! Bounded `[Body Rewrite]` regex transforms.

use crate::profile::{Entry, Profile};
use anyhow::{Context, Result, bail};
use regex::Regex;

const MAX_REGEX_SIZE: usize = 64 * 1024;
pub(crate) const MAX_REWRITE_BODY: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyDirection {
    Request,
    Response,
}

#[derive(Debug, Clone)]
pub(crate) struct BodyReplace {
    pub pattern: Regex,
    pub replacement: String,
}

#[derive(Debug, Clone)]
pub(crate) enum BodyRewriteKind {
    Regex { replacements: Vec<BodyReplace> },
    Jq,
}

#[derive(Debug, Clone)]
pub(crate) struct BodyRewriteRule {
    pub direction: BodyDirection,
    pub url_pattern: Regex,
    pub kind: BodyRewriteKind,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct BodyRewriteRules {
    pub rules: Vec<BodyRewriteRule>,
}

impl BodyRewriteRules {
    pub(crate) fn from_profile(profile: &Profile) -> Result<Self> {
        let mut rules = Vec::new();
        for section in profile.sections_named("Body Rewrite") {
            for entry in &section.entries {
                let Entry::List { value, .. } = entry else {
                    continue;
                };
                if value.trim().is_empty() {
                    continue;
                }
                rules.push(parse_body_rewrite(value)?);
            }
        }
        Ok(Self { rules })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub(crate) fn wants(&self, direction: BodyDirection, url: &str) -> bool {
        self.rules.iter().any(|rule| {
            rule.direction == direction
                && matches!(rule.kind, BodyRewriteKind::Regex { .. })
                && rule.url_pattern.is_match(url)
        })
    }

    pub(crate) fn apply(&self, direction: BodyDirection, url: &str, body: &mut Vec<u8>) -> bool {
        let Ok(text) = std::str::from_utf8(body) else {
            return false;
        };
        let mut current = text.to_string();
        let mut changed = false;
        for rule in &self.rules {
            if rule.direction != direction || !rule.url_pattern.is_match(url) {
                continue;
            }
            let BodyRewriteKind::Regex { replacements } = &rule.kind else {
                continue;
            };
            for pair in replacements {
                let next = pair
                    .pattern
                    .replace_all(&current, pair.replacement.as_str());
                if next.as_ref() != current {
                    current = next.into_owned();
                    changed = true;
                }
            }
        }
        if changed {
            *body = current.into_bytes();
        }
        changed
    }
}

fn compile_body_regex(pattern: &str) -> Result<Regex> {
    regex::RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_SIZE)
        .dfa_size_limit(MAX_REGEX_SIZE)
        .multi_line(true)
        .build()
        .with_context(|| format!("invalid body rewrite regular expression `{pattern}`"))
}

fn parse_body_rewrite(line: &str) -> Result<BodyRewriteRule> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 2 {
        bail!("body rewrite requires a direction and URL pattern: `{line}`");
    }
    let (direction, kind_jq, rest) = match tokens[0] {
        "http-request" => (BodyDirection::Request, false, &tokens[1..]),
        "http-response" => (BodyDirection::Response, false, &tokens[1..]),
        "http-request-jq" => (BodyDirection::Request, true, &tokens[1..]),
        "http-response-jq" => (BodyDirection::Response, true, &tokens[1..]),
        other => bail!("unknown body rewrite directive `{other}`"),
    };
    if rest.is_empty() {
        bail!("body rewrite is missing a URL pattern: `{line}`");
    }
    let url_pattern = compile_body_regex(rest[0])?;
    let kind = if kind_jq {
        if rest.len() < 2 {
            bail!("jq body rewrite requires an expression: `{line}`");
        }
        BodyRewriteKind::Jq
    } else {
        if rest.len() < 3 || (rest.len() - 1) % 2 != 0 {
            bail!("body rewrite requires regex/replacement pairs: `{line}`");
        }
        let mut replacements = Vec::new();
        let mut pairs = rest[1..].chunks_exact(2);
        for pair in &mut pairs {
            replacements.push(BodyReplace {
                pattern: compile_body_regex(pair[0])?,
                replacement: pair[1].to_string(),
            });
        }
        BodyRewriteKind::Regex { replacements }
    };
    Ok(BodyRewriteRule {
        direction,
        url_pattern,
        kind,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regex_pairs_rewrite_multiline_utf8() {
        let rules = BodyRewriteRules {
            rules: vec![
                parse_body_rewrite(r"http-response ^https://app.example.test/ documents Surge")
                    .unwrap(),
            ],
        };
        let mut body = b"see the documents\nand more documents".to_vec();
        assert!(rules.apply(
            BodyDirection::Response,
            "https://app.example.test/",
            &mut body
        ));
        assert_eq!(body, b"see the Surge\nand more Surge");
    }

    #[test]
    fn skips_non_utf8_and_jq_rules() {
        let rules = BodyRewriteRules {
            rules: vec![
                parse_body_rewrite(r"http-response-jq ^https://app.example.test/ .foo").unwrap(),
                parse_body_rewrite(r"http-response ^https://app.example.test/ a b").unwrap(),
            ],
        };
        let mut body = vec![0xff, 0xfe];
        assert!(!rules.apply(
            BodyDirection::Response,
            "https://app.example.test/",
            &mut body
        ));
        assert_eq!(body, vec![0xff, 0xfe]);
        assert!(rules.wants(BodyDirection::Response, "https://app.example.test/"));
        let mut text = b"aa".to_vec();
        assert!(rules.apply(
            BodyDirection::Response,
            "https://app.example.test/",
            &mut text
        ));
        assert_eq!(text, b"bb");
    }
}
