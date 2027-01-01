//! Case-insensitive wildcard matching shared by domain rules and host maps.

use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DomainWildcardPattern {
    Exact(Box<str>),
    Subdomains(Box<str>),
    Glob(Glob),
}

impl DomainWildcardPattern {
    pub(crate) fn new(pattern: &str) -> Self {
        let pattern = pattern.to_ascii_lowercase();
        if !pattern.contains(['*', '?', '[']) {
            return Self::Exact(pattern.into_boxed_str());
        }
        if let Some(suffix) = pattern.strip_prefix("*.")
            && !suffix.contains(['*', '?', '['])
        {
            return Self::Subdomains(suffix.into());
        }
        Self::Glob(Glob::new(&pattern))
    }

    pub(crate) fn is_match(&self, host: &str) -> bool {
        match self {
            Self::Exact(name) => host.eq_ignore_ascii_case(name),
            Self::Subdomains(suffix) => {
                host.len() > suffix.len()
                    && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
                    && host.as_bytes()[host.len() - suffix.len()..]
                        .eq_ignore_ascii_case(suffix.as_bytes())
            }
            Self::Glob(glob) => glob.is_match(host),
        }
    }

    pub(crate) fn key(&self) -> Option<DomainKey<'_>> {
        match self {
            Self::Exact(name) => Some(DomainKey::Exact(name)),
            Self::Subdomains(suffix) => Some(DomainKey::Subdomains(suffix)),
            Self::Glob(_) => None,
        }
    }
}

/// Both callers provide ASCII-lowercased patterns and query names.
pub(crate) enum DomainKey<'a> {
    Exact(&'a str),
    Suffix(&'a str),
    Subdomains(&'a str),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DomainIndex {
    exact: HashMap<Box<str>, usize>,
    // Flat storage keeps clone and drop independent of pattern depth.
    suffixes: Vec<SuffixNode>,
}

// Each node keeps the first rule for the suffix itself separately from the
// first rule for its descendants. A leading "*." never matches the apex.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SuffixNode {
    children: HashMap<Box<str>, usize>,
    apex: usize,
    descendants: usize,
}

impl Default for SuffixNode {
    fn default() -> Self {
        Self {
            children: HashMap::new(),
            apex: usize::MAX,
            descendants: usize::MAX,
        }
    }
}

impl DomainIndex {
    pub(crate) fn insert(&mut self, key: DomainKey<'_>, index: usize) {
        let (suffix, include_apex) = match key {
            DomainKey::Exact(name) => {
                let first = self.exact.entry(name.into()).or_insert(index);
                *first = (*first).min(index);
                return;
            }
            DomainKey::Suffix(name) => (name, true),
            DomainKey::Subdomains(name) => (name, false),
        };
        if self.suffixes.is_empty() {
            self.suffixes.push(SuffixNode::default());
        }
        let mut current = 0;
        // Keep empty labels: the original matchers also check literal dots.
        for label in suffix.rsplit('.') {
            current = if let Some(&next) = self.suffixes[current].children.get(label) {
                next
            } else {
                let next = self.suffixes.len();
                self.suffixes[current].children.insert(label.into(), next);
                self.suffixes.push(SuffixNode::default());
                next
            };
        }
        let node = &mut self.suffixes[current];
        if include_apex {
            node.apex = node.apex.min(index);
        }
        node.descendants = node.descendants.min(index);
    }

    pub(crate) fn shrink_to_fit(&mut self) {
        self.exact.shrink_to_fit();
        self.suffixes.shrink_to_fit();
    }

    pub(crate) fn first_match(&self, host: &str) -> Option<usize> {
        let exact = self.exact.get(host).copied();
        let Some(mut node) = self.suffixes.first() else {
            return exact;
        };
        let mut best = exact.unwrap_or(usize::MAX);
        for label in host.rsplit('.') {
            best = best.min(node.descendants);
            let Some(next) = node.children.get(label) else {
                return (best != usize::MAX).then_some(best);
            };
            node = &self.suffixes[*next];
        }
        best = best.min(node.apex);
        (best != usize::MAX).then_some(best)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Glob {
    tokens: Box<[Token]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Literal(u8),
    Any,
    Star,
    Class {
        negated: bool,
        ranges: Vec<(u8, u8)>,
    },
}

impl Glob {
    fn new(pattern: &str) -> Self {
        let bytes = pattern.as_bytes();
        let mut tokens = Vec::with_capacity(bytes.len());
        let mut index = 0;
        while index < bytes.len() {
            match bytes[index] {
                b'*' => {
                    if !matches!(tokens.last(), Some(Token::Star)) {
                        tokens.push(Token::Star);
                    }
                    index += 1;
                }
                b'?' => {
                    tokens.push(Token::Any);
                    index += 1;
                }
                b'[' => {
                    if let Some((token, consumed)) = parse_class(&bytes[index..]) {
                        tokens.push(token);
                        index += consumed;
                    } else {
                        tokens.push(Token::Literal(b'['));
                        index += 1;
                    }
                }
                byte => {
                    tokens.push(Token::Literal(byte));
                    index += 1;
                }
            }
        }
        Self {
            tokens: tokens.into_boxed_slice(),
        }
    }

    fn is_match(&self, host: &str) -> bool {
        let host = host.as_bytes();
        let (mut token_index, mut host_index) = (0, 0);
        let mut star: Option<(usize, usize)> = None;

        while host_index < host.len() {
            let matched = match self.tokens.get(token_index) {
                Some(Token::Literal(expected)) => {
                    host[host_index].to_ascii_lowercase() == *expected
                }
                Some(Token::Any) => true,
                Some(Token::Class { negated, ranges }) => {
                    let byte = host[host_index].to_ascii_lowercase();
                    let contained = ranges
                        .iter()
                        .any(|(start, end)| *start <= byte && byte <= *end);
                    contained != *negated
                }
                Some(Token::Star) => {
                    star = Some((token_index + 1, host_index));
                    token_index += 1;
                    continue;
                }
                None => false,
            };

            if matched {
                token_index += 1;
                host_index += 1;
            } else if let Some((after_star, previous_host_index)) = star.as_mut() {
                *previous_host_index += 1;
                host_index = *previous_host_index;
                token_index = *after_star;
            } else {
                return false;
            }
        }

        self.tokens[token_index..]
            .iter()
            .all(|token| matches!(token, Token::Star))
    }
}

fn parse_class(input: &[u8]) -> Option<(Token, usize)> {
    let close = input.get(1..)?.iter().position(|byte| *byte == b']')? + 1;
    let mut body = &input[1..close];
    if body.is_empty() {
        return None;
    }
    let negated = matches!(body.first(), Some(b'!' | b'^'));
    if negated {
        body = &body[1..];
    }
    if body.is_empty() {
        return None;
    }

    let mut ranges = Vec::new();
    let mut index = 0;
    while index < body.len() {
        let start = body[index].to_ascii_lowercase();
        if index + 2 < body.len() && body[index + 1] == b'-' {
            let end = body[index + 2].to_ascii_lowercase();
            ranges.push((start.min(end), start.max(end)));
            index += 3;
        } else {
            ranges.push((start, start));
            index += 1;
        }
    }
    Some((Token::Class { negated, ranges }, close + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_patterns_agree_with_the_full_wildcard_matcher() {
        for pattern in [
            "*",
            "*.",
            "*.example.test",
            "*.a..example.test",
            "a.example.test",
            "??.example.test",
            "a[.example.test",
            "*.数据.example.test",
            "**.example.test",
        ] {
            let compiled = DomainWildcardPattern::new(pattern);
            let original = Glob::new(pattern);
            for host in [
                "",
                ".",
                "example.test",
                ".example.test",
                "A.EXAMPLE.TEST",
                "a..example.test",
                "x.a..example.test",
                "x.y.example.test",
                "a[.example.test",
                "数据.example.test",
                "a.数据.example.test",
                "a.notexample.test",
            ] {
                assert_eq!(
                    compiled.is_match(host),
                    original.is_match(host),
                    "{pattern}, {host}"
                );
            }
        }
    }

    #[test]
    fn wildcard_tokens_match_whole_hosts_case_insensitively() {
        assert!(DomainWildcardPattern::new("api-*.example.test").is_match("API-v2.example.test"));
        assert!(DomainWildcardPattern::new("*.example.test").is_match("a.b.example.test"));
        assert!(!DomainWildcardPattern::new("*.example.test").is_match("example.test"));
        assert!(DomainWildcardPattern::new("cdn?.example.test").is_match("cdn7.example.test"));
        assert!(!DomainWildcardPattern::new("cdn?.example.test").is_match("cdn12.example.test"));
    }

    #[test]
    fn wildcard_character_classes_support_ranges_and_negation() {
        assert!(DomainWildcardPattern::new("cdn[1-3].example.test").is_match("cdn2.example.test"));
        assert!(!DomainWildcardPattern::new("cdn[1-3].example.test").is_match("cdn4.example.test"));
        assert!(DomainWildcardPattern::new("cdn[!0].example.test").is_match("cdn7.example.test"));
        assert!(!DomainWildcardPattern::new("cdn[^0].example.test").is_match("cdn0.example.test"));
    }

    #[test]
    fn malformed_character_class_is_literal() {
        assert!(DomainWildcardPattern::new("api[.example.test").is_match("api[.example.test"));
    }
}
