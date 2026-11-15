//! Bounded `[Body Rewrite]` regex transforms.

use crate::profile::{Entry, Profile};
use crate::runtime::url_pattern::UrlPattern;
use anyhow::{Context, Result, bail};
use regex::Regex;

const MAX_REGEX_SIZE: usize = 64 * 1024;
const MAX_REPLACEMENT: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyDirection {
    Request,
    Response,
}

impl BodyDirection {
    /// Bounds both the body a rewrite reads and the body it may produce:
    /// 32 MiB for requests and 10 MiB for responses.
    pub(crate) const fn rewrite_limit(self) -> usize {
        match self {
            Self::Request => 32 * 1024 * 1024,
            Self::Response => 10 * 1024 * 1024,
        }
    }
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
    pub url_pattern: UrlPattern,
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
        let limit = direction.rewrite_limit();
        let mut current = text.to_string();
        let mut changed = false;
        for rule in &self.rules {
            if rule.direction != direction || !rule.url_pattern.is_match(url) {
                continue;
            }
            match &rule.kind {
                BodyRewriteKind::Regex { replacements } => {
                    for pair in replacements {
                        match bounded_replace(pair, &current, limit) {
                            Some(next) if next != current => {
                                current = next;
                                changed = true;
                            }
                            Some(_) => {}
                            None => tracing::warn!(
                                url,
                                limit,
                                "body rewrite skipped: the result exceeds the size limit"
                            ),
                        }
                    }
                }
                #[cfg(feature = "jq-rewrite")]
                BodyRewriteKind::Jq { filter, .. } => match apply_jq(filter, &current, limit) {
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

/// `replace_all` with the result capped at `limit`; `None` once the output
/// would grow past it.
fn bounded_replace(pair: &BodyReplace, text: &str, limit: usize) -> Option<String> {
    let mut output = String::with_capacity(text.len());
    let mut last = 0;
    for captures in pair.pattern.captures_iter(text) {
        let matched = captures.get(0).expect("group 0 always participates");
        output.push_str(&text[last..matched.start()]);
        captures.expand(&pair.replacement, &mut output);
        last = matched.end();
        if output.len() > limit {
            return None;
        }
    }
    output.push_str(&text[last..]);
    (output.len() <= limit).then_some(output)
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
fn apply_jq(filter: &CompiledJq, body: &str, limit: usize) -> Result<Option<String>> {
    use jaq_core::{Ctx, Vars, data, unwrap_valr};
    use jaq_json::read;

    let Ok(input) = read::parse_single(body.as_bytes()) else {
        return Ok(None);
    };
    let filter = &filter.0;
    let ctx = Ctx::<data::JustLut<jaq_json::Val>>::new(&filter.lut, Vars::new([]));
    let mut outputs = Vec::new();
    let mut size = 0;
    for result in filter.id.run((ctx, input)).map(unwrap_valr) {
        let value = result.map_err(|error| anyhow::anyhow!("jq evaluation failed: {error}"))?;
        let value = value.to_string();
        size += value.len() + 1;
        if size > limit {
            bail!("jq output exceeds {limit} bytes");
        }
        outputs.push(value);
    }
    if outputs.is_empty() {
        return Ok(None);
    }
    if outputs.len() == 1 {
        return Ok(Some(outputs.remove(0)));
    }
    Ok(Some(format!("[{}]", outputs.join(","))))
}

/// Splits a rule into whitespace-separated tokens. A token starting with `"`
/// or `'`, or a `"` inside a token, quotes up to the matching character, and
/// within `"` the pairs `\\` and `\"` do not end the quote.
fn split_body_tokens(line: &str) -> Vec<String> {
    enum State {
        Between,
        Bare,
        Quoted(char),
        AfterQuote,
    }
    let mut tokens = Vec::new();
    let mut state = State::Between;
    let mut start = 0;
    let mut chars = line.char_indices().peekable();
    while let Some((index, ch)) = chars.next() {
        state = match state {
            State::Between if ch.is_whitespace() => State::Between,
            State::Between => {
                start = index;
                if matches!(ch, '"' | '\'') {
                    State::Quoted(ch)
                } else {
                    State::Bare
                }
            }
            State::Bare | State::AfterQuote if ch.is_whitespace() => {
                tokens.push(unquote_body_token(&line[start..index]));
                State::Between
            }
            State::Bare if ch == '"' => State::Quoted('"'),
            State::Bare | State::AfterQuote => State::Bare,
            State::Quoted('"') if ch == '\\' && matches!(chars.peek(), Some((_, '\\' | '"'))) => {
                chars.next();
                State::Quoted('"')
            }
            State::Quoted(quote) if ch == quote => State::AfterQuote,
            quoted @ State::Quoted(_) => quoted,
        };
    }
    if !matches!(state, State::Between) {
        tokens.push(unquote_body_token(&line[start..]));
    }
    tokens
}

/// Strips one pair of surrounding quotes. Inside `"` only `\\` and `\"` are
/// escapes, so regex escapes such as `\d` stay as written; `'` has none.
fn unquote_body_token(token: &str) -> String {
    let token = token.trim();
    if let Some(inner) = token
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    {
        let mut unescaped = String::with_capacity(inner.len());
        let mut chars = inner.chars().peekable();
        while let Some(ch) = chars.next() {
            match (ch, chars.peek()) {
                ('\\', Some(&next @ ('\\' | '"'))) => {
                    unescaped.push(next);
                    chars.next();
                }
                _ => unescaped.push(ch),
            }
        }
        return unescaped;
    }
    token
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
        .unwrap_or(token)
        .to_string()
}

/// Quotes a value so `split_body_tokens` reads it back as one token.
pub(super) fn quote_body_token(value: &str) -> String {
    if value.is_empty() || value.contains(|ch: char| ch.is_whitespace() || matches!(ch, '"' | '\''))
    {
        format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        value.to_string()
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

/// A pattern that can match nothing would insert its replacement between
/// every character, so it is refused.
fn compile_replacement_regex(pattern: &str) -> Result<Regex> {
    let regex = compile_body_regex(pattern)?;
    let hir = regex_syntax::ParserBuilder::new()
        .multi_line(true)
        .build()
        .parse(pattern)
        .with_context(|| format!("invalid body rewrite regular expression `{pattern}`"))?;
    if hir.properties().minimum_len() == Some(0) {
        bail!("body rewrite regular expression `{pattern}` can match empty text");
    }
    Ok(regex)
}

pub(super) fn parse_body_rewrite(line: &str) -> Result<BodyRewriteRule> {
    let tokens = split_body_tokens(line);
    if tokens.len() < 2 {
        bail!("body rewrite requires a direction and URL pattern: `{line}`");
    }
    let (direction, kind_jq, rest) = match tokens[0].as_str() {
        "http-request" => (BodyDirection::Request, false, &tokens[1..]),
        "http-response" => (BodyDirection::Response, false, &tokens[1..]),
        "http-request-jq" => (BodyDirection::Request, true, &tokens[1..]),
        "http-response-jq" => (BodyDirection::Response, true, &tokens[1..]),
        other => bail!("unknown body rewrite directive `{other}`"),
    };
    if rest.is_empty() {
        bail!("body rewrite is missing a URL pattern: `{line}`");
    }
    let url_pattern = UrlPattern::new(compile_body_regex(&rest[0])?);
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
            // The expression is a single token; anything after it would be
            // dropped, so an unquoted expression with spaces is an error.
            if rest.len() > 2 {
                bail!("jq body rewrite expression must be quoted as one token: `{line}`");
            }
            let expression = rest[1].clone();
            let filter = compile_jq(&expression)?;
            BodyRewriteKind::Jq { expression, filter }
        }
    } else {
        if rest.len() < 3 || (rest.len() - 1) % 2 != 0 {
            bail!("body rewrite requires regex/replacement pairs: `{line}`");
        }
        let mut replacements = Vec::new();
        for pair in rest[1..].as_chunks::<2>().0 {
            replacements.push(BodyReplace {
                pattern: compile_replacement_regex(&pair[0])?,
                replacement: pair[1].clone(),
            });
            if pair[1].len() > MAX_REPLACEMENT {
                bail!("body rewrite replacement exceeds {MAX_REPLACEMENT} bytes");
            }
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
    fn rewrites_refuse_empty_matches_large_replacements_and_oversized_results() {
        for pattern in ["x*", "^", r"\b", "(?:)", "a|"] {
            let error = parse_body_rewrite(&format!(
                "http-response ^https://app.example.test/ {pattern} y"
            ))
            .unwrap_err();
            assert!(format!("{error:#}").contains("empty text"), "{pattern}");
        }
        let large = "y".repeat(MAX_REPLACEMENT + 1);
        let error = parse_body_rewrite(&format!(
            "http-response ^https://app.example.test/ a {large}"
        ))
        .unwrap_err();
        assert!(format!("{error:#}").contains("replacement exceeds"));

        let replacement = "y".repeat(MAX_REPLACEMENT);
        let rules = BodyRewriteRules {
            rules: vec![
                parse_body_rewrite(&format!(
                    "http-response ^https://app.example.test/ a {replacement} b c"
                ))
                .unwrap(),
            ],
        };
        // One copy past the response limit, so only the second pair applies.
        let copies = BodyDirection::Response.rewrite_limit() / MAX_REPLACEMENT + 1;
        let mut body = format!("{}b", "a".repeat(copies)).into_bytes();
        assert!(rules.apply(
            BodyDirection::Response,
            "https://app.example.test/",
            &mut body
        ));
        assert_eq!(body, format!("{}c", "a".repeat(copies)).into_bytes());
    }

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
        assert_eq!(expression, r#".note = "a  b""#);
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
        let error = parse_body_rewrite(r#"http-response-jq ^https://app.example.test/ ".foo |""#)
            .unwrap_err();
        assert!(error.to_string().contains("invalid jq expression"));
    }

    #[cfg(feature = "jq-rewrite")]
    #[test]
    fn unquoted_jq_with_spaces_is_rejected_instead_of_truncated() {
        let error =
            parse_body_rewrite(r"http-response-jq ^https://app.example.test/ .a = 1").unwrap_err();
        assert!(error.to_string().contains("must be quoted"));
    }

    #[cfg(feature = "jq-rewrite")]
    #[test]
    fn double_quoted_jq_unescapes_only_backslash_and_quote() {
        let line = r#"http-response-jq ^https://app.example.test/ ".note = \"a\\\\b\" | .n = 1""#;
        let rule = parse_body_rewrite(line).unwrap();
        let BodyRewriteKind::Jq { expression, .. } = &rule.kind else {
            panic!("expected a jq rule");
        };
        assert_eq!(expression, r#".note = "a\\b" | .n = 1"#);
        let rules = BodyRewriteRules { rules: vec![rule] };
        let mut body = br#"{"note":"x"}"#.to_vec();
        assert!(rules.apply(
            BodyDirection::Response,
            "https://app.example.test/",
            &mut body
        ));
        assert_eq!(body, br#"{"note":"a\\b","n":1}"#);
    }

    #[test]
    fn tokens_follow_profile_quoting() {
        assert_eq!(
            split_body_tokens(r#"  a  "b c"  'd "e'  "\d+"  'x\'  "q\"q"  "s\\"  "#),
            ["a", "b c", r#"d "e"#, r"\d+", r"x\", r#"q"q"#, r"s\"]
        );
        assert_eq!(split_body_tokens(r#"k="v w" it's"#), [r#"k="v w""#, "it's"]);
        assert_eq!(split_body_tokens(r#""open end"#), [r#""open end"#]);
        for value in [
            "",
            "plain",
            "two words",
            r#"say "hi""#,
            "it's",
            r"\d+",
            r"end\",
        ] {
            assert_eq!(split_body_tokens(&quote_body_token(value)), [value]);
        }
    }

    #[test]
    fn quoted_regex_pairs_keep_spaces_and_regex_escapes() {
        let rules = BodyRewriteRules {
            rules: vec![
                parse_body_rewrite(
                    r#"http-response ^https://app.example.test/ "id: \d+" "id: 0" 'a b' "c d""#,
                )
                .unwrap(),
            ],
        };
        let mut body = b"id: 42, a b".to_vec();
        assert!(rules.apply(
            BodyDirection::Response,
            "https://app.example.test/",
            &mut body
        ));
        assert_eq!(body, b"id: 0, c d");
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
