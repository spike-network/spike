//! Case-insensitive wildcard matching shared by domain rules and host maps.

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DomainWildcardPattern {
    tokens: Vec<Token>,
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

impl DomainWildcardPattern {
    pub(crate) fn new(pattern: &str) -> Self {
        let pattern = pattern.to_ascii_lowercase();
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
        Self { tokens }
    }

    pub(crate) fn is_match(&self, host: &str) -> bool {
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
