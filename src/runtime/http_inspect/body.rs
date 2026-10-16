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
    Regex {
        replacements: Vec<BodyReplace>,
    },
    #[cfg(feature = "jq-rewrite")]
    Jq {
        expression: String,
        filter: CompiledJq,
    },
}

/// A jq program compiled once when the profile loads, so syntax errors fail
/// validation and requests skip the standard library compile.
#[cfg(feature = "jq-rewrite")]
#[derive(Clone)]
pub(crate) struct CompiledJq(
    std::sync::Arc<jaq_core::Filter<jaq_core::data::JustLut<jaq_json::Val>>>,
);

#[cfg(feature = "jq-rewrite")]
impl std::fmt::Debug for CompiledJq {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CompiledJq")
    }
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
        self.rules
            .iter()
            .any(|rule| rule.direction == direction && rule.url_pattern.is_match(url))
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
            match &rule.kind {
                BodyRewriteKind::Regex { replacements } => {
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
                #[cfg(feature = "jq-rewrite")]
                BodyRewriteKind::Jq { filter, .. } => match apply_jq(filter, &current) {
                    Ok(Some(next)) if next != current => {
                        current = next;
                        changed = true;
                    }
                    Ok(_) => {}
                    Err(error) => {
                        tracing::warn!(
                            url,
                            error = %error,
                            "jq body rewrite skipped"
                        );
                    }
                },
            }
        }
        if changed {
            *body = current.into_bytes();
        }
        changed
    }
}

#[cfg(feature = "jq-rewrite")]
fn compile_jq(expression: &str) -> Result<CompiledJq> {
    use jaq_core::Compiler;
    use jaq_core::load::{Arena, File, Loader};

    let program = File {
        code: expression,
        path: (),
    };
    let loader = Loader::new(
        jaq_core::defs()
            .chain(jaq_std::defs())
            .chain(jaq_json::defs()),
    );
    let arena = Arena::default();
    let modules = loader
        .load(&arena, program)
        .map_err(|error| anyhow::anyhow!("invalid jq expression: {error:?}"))?;
    let filter = Compiler::default()
        .with_funs(
            jaq_core::funs()
                .chain(jaq_std::funs())
                .chain(jaq_json::funs()),
        )
        .compile(modules)
        .map_err(|error| anyhow::anyhow!("invalid jq expression: {error:?}"))?;
    Ok(CompiledJq(std::sync::Arc::new(filter)))
}

#[cfg(feature = "jq-rewrite")]
fn apply_jq(filter: &CompiledJq, body: &str) -> Result<Option<String>> {
    use jaq_core::{Ctx, Vars, data, unwrap_valr};
    use jaq_json::read;

    let Ok(input) = read::parse_single(body.as_bytes()) else {
        return Ok(None);
    };
    let filter = &filter.0;
    let ctx = Ctx::<data::JustLut<jaq_json::Val>>::new(&filter.lut, Vars::new([]));
    let mut outputs = Vec::new();
    for result in filter.id.run((ctx, input)).map(unwrap_valr) {
        let value = result.map_err(|error| anyhow::anyhow!("jq evaluation failed: {error}"))?;
        outputs.push(value.to_string());
    }
    if outputs.is_empty() {
        return Ok(None);
    }
    if outputs.len() == 1 {
        return Ok(Some(outputs.remove(0)));
    }
    Ok(Some(format!("[{}]", outputs.join(","))))
}

/// The text after the first `count` whitespace-separated tokens.
#[cfg(feature = "jq-rewrite")]
fn text_after_tokens(line: &str, count: usize) -> &str {
    let mut rest = line.trim_start();
    for _ in 0..count {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        rest = rest[end..].trim_start();
    }
    rest.trim_end()
}

/// Profiles may wrap a jq program in single quotes; jq itself has no
/// single-quoted strings, so the quotes are never part of the program.
#[cfg(feature = "jq-rewrite")]
fn jq_program(expression: &str) -> &str {
    expression
        .strip_prefix('\'')
        .and_then(|inner| inner.strip_suffix('\''))
        .unwrap_or(expression)
}

fn compile_body_regex(pattern: &str) -> Result<Regex> {
    regex::RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_SIZE)
        .dfa_size_limit(MAX_REGEX_SIZE)
        .multi_line(true)
        .build()
        .with_context(|| format!("invalid body rewrite regular expression `{pattern}`"))
}

pub(super) fn parse_body_rewrite(line: &str) -> Result<BodyRewriteRule> {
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
        #[cfg(not(feature = "jq-rewrite"))]
        {
            bail!("jq body rewrite support is disabled in this build");
        }
        #[cfg(feature = "jq-rewrite")]
        {
            if rest.len() < 2 {
                bail!("jq body rewrite requires an expression: `{line}`");
            }
            // Keep the expression as written, spacing included, for the editor.
            let expression = text_after_tokens(line, 2).to_string();
            let filter = compile_jq(jq_program(&expression))?;
            BodyRewriteKind::Jq { expression, filter }
        }
    } else {
        if rest.len() < 3 || (rest.len() - 1) % 2 != 0 {
            bail!("body rewrite requires regex/replacement pairs: `{line}`");
        }
        let mut replacements = Vec::new();
        for pair in rest[1..].as_chunks::<2>().0 {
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

    #[cfg(feature = "jq-rewrite")]
    #[test]
    fn skips_non_utf8_and_applies_jq() {
        let jq = BodyRewriteRules {
            rules: vec![
                parse_body_rewrite(r"http-response-jq ^https://app.example.test/ .foo").unwrap(),
            ],
        };
        let regex = BodyRewriteRules {
            rules: vec![
                parse_body_rewrite(r"http-response ^https://app.example.test/ a b").unwrap(),
            ],
        };
        let mut body = vec![0xff, 0xfe];
        assert!(!jq.apply(
            BodyDirection::Response,
            "https://app.example.test/",
            &mut body
        ));
        assert_eq!(body, vec![0xff, 0xfe]);
        assert!(jq.wants(BodyDirection::Response, "https://app.example.test/"));
        let mut text = br#"{"foo":"bar"}"#.to_vec();
        assert!(jq.apply(
            BodyDirection::Response,
            "https://app.example.test/",
            &mut text
        ));
        assert_eq!(text, br#""bar""#);
        let mut invalid = b"aa".to_vec();
        assert!(regex.apply(
            BodyDirection::Response,
            "https://app.example.test/",
            &mut invalid
        ));
        assert_eq!(invalid, b"bb");
    }

    #[cfg(feature = "jq-rewrite")]
    #[test]
    fn jq_keeps_original_body_when_output_is_empty() {
        let rules = BodyRewriteRules {
            rules: vec![
                parse_body_rewrite(r"http-response-jq ^https://app.example.test/ empty").unwrap(),
            ],
        };
        let mut body = br#"{"foo":1}"#.to_vec();
        assert!(!rules.apply(
            BodyDirection::Response,
            "https://app.example.test/",
            &mut body
        ));
        assert_eq!(body, br#"{"foo":1}"#);
    }

    #[cfg(feature = "jq-rewrite")]
    #[test]
    fn quoted_jq_keeps_its_spacing_and_runs_without_the_quotes() {
        let line = r#"http-response-jq ^https://app.example.test/ '.note = "a  b"'"#;
        let rule = parse_body_rewrite(line).unwrap();
        let BodyRewriteKind::Jq { expression, .. } = &rule.kind else {
            panic!("expected a jq rule");
        };
        assert_eq!(expression, r#"'.note = "a  b"'"#);
        let rules = BodyRewriteRules { rules: vec![rule] };
        let mut body = br#"{"note":"x"}"#.to_vec();
        assert!(rules.apply(
            BodyDirection::Response,
            "https://app.example.test/",
            &mut body
        ));
        assert_eq!(body, br#"{"note":"a  b"}"#);
    }

    #[cfg(feature = "jq-rewrite")]
    #[test]
    fn invalid_jq_fails_when_the_rule_loads() {
        let error =
            parse_body_rewrite(r"http-response-jq ^https://app.example.test/ .foo |").unwrap_err();
        assert!(error.to_string().contains("invalid jq expression"));
    }

    #[cfg(not(feature = "jq-rewrite"))]
    #[test]
    fn rejects_jq_rules_when_support_is_disabled() {
        let error =
            parse_body_rewrite(r"http-response-jq ^https://app.example.test/ .foo").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("jq body rewrite support is disabled")
        );
    }
}
