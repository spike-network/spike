//! Reads a rule set written as a YAML `payload` list, the form the rule
//! providers of YAML configurations load.
//!
//! Each item reads as the profile rule with the same meaning: a domain, an
//! address range, or a rule without its target. An item without such a rule
//! is left out with its reason.

use super::rule;
use super::yaml::{self, Node, YamlError};
use crate::profile::rule_schema::quote_rule_value;
use std::net::IpAddr;

/// One item of a payload list.
pub(crate) struct Member {
    pub line: usize,
    /// The rule set line, `TYPE,VALUE[,no-resolve]`, or why the item is left out.
    pub body: Result<String, String>,
}

/// Whether `text` is a payload list: its first line that is not blank or a
/// comment is the `payload` key. No rule set line reads that way.
pub fn is_payload(text: &str) -> bool {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    for line in text.lines() {
        let content = line.trim();
        if content.is_empty() || content.starts_with('#') || content == "---" {
            continue;
        }
        return line
            .strip_prefix("payload:")
            .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t']));
    }
    false
}

/// The items of a payload list, in order.
pub(crate) fn members(text: &str) -> Result<Vec<Member>, YamlError> {
    let root = yaml::load(text)?.ok_or_else(|| YamlError {
        line: 1,
        message: "the list is empty".into(),
    })?;
    let Some(payload) = root.get("payload") else {
        return Err(YamlError {
            line: root.line,
            message: "`payload` is missing".into(),
        });
    };
    items(payload)
}

/// The items of a payload list written one per line, the text form of a rule
/// provider. Each line is trimmed; blank lines and lines that start with `#`
/// or `//` are comments.
pub(crate) fn text_members(text: &str) -> Vec<Member> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    text.lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let item = line.trim();
            (!item.is_empty() && !item.starts_with('#') && !item.starts_with("//")).then(|| {
                Member {
                    line: index + 1,
                    body: member(item),
                }
            })
        })
        .collect()
}

/// The items of a `payload` value: a list, or null for none.
pub(super) fn items(payload: &Node) -> Result<Vec<Member>, YamlError> {
    if payload.is_null() {
        return Ok(Vec::new());
    }
    let items = payload.items().ok_or_else(|| YamlError {
        line: payload.line,
        message: format!("`payload` must be a list, not {}", payload.kind_name()),
    })?;
    Ok(items
        .iter()
        .filter(|item| !item.is_null())
        .map(|item| Member {
            line: item.line,
            body: match item.text() {
                Some(text) => member(text.trim()),
                None => Err(format!(
                    "an item must be a string, not {}",
                    item.kind_name()
                )),
            },
        })
        .collect())
}

fn member(text: &str) -> Result<String, String> {
    if text.is_empty() {
        return Err("the item is empty".into());
    }
    if text.contains(',') {
        return rule::member(text);
    }
    if let Some(range) = address_range(text) {
        return range;
    }
    domain(text)
}

/// An address or an address range.
fn address_range(text: &str) -> Option<Result<String, String>> {
    let (address, prefix) = match text.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (text, None),
    };
    let address: IpAddr = address.parse().ok()?;
    let (kind, bits) = match address {
        IpAddr::V4(_) => ("IP-CIDR", 32),
        IpAddr::V6(_) => ("IP-CIDR6", 128),
    };
    let prefix = match prefix {
        None => bits,
        Some(prefix) => match prefix.parse::<u8>() {
            Ok(prefix) if prefix <= bits => prefix,
            _ => return Some(Err(format!("`{text}` is not an address range"))),
        },
    };
    Some(Ok(format!("{kind},{address}/{prefix}")))
}

/// A domain: `+.` adds the domain and its subdomains, `.` its subdomains
/// alone, and a plain name the name itself.
fn domain(text: &str) -> Result<String, String> {
    let (kind, name) = if let Some(name) = text.strip_prefix("+.") {
        ("DOMAIN-SUFFIX", name)
    } else if let Some(name) = text.strip_prefix('.') {
        ("DOMAIN-WILDCARD", name)
    } else {
        ("DOMAIN", text)
    };
    if name.is_empty() || name.contains(['+', '*']) {
        // `*` stands for one label, which no profile rule matches exactly.
        return Err(format!("`{text}` is not supported"));
    }
    // A port, a quote or a key such as `payload:` would make a rule that
    // never matches.
    if !name
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!("`{text}` is not a domain"));
    }
    Ok(match kind {
        "DOMAIN-WILDCARD" => format!("DOMAIN-WILDCARD,*.{name}"),
        _ => format!("{kind},{}", quote_rule_value(name)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_payload_lists_by_their_first_line() {
        assert!(is_payload("payload:\n  - example.test\n"));
        assert!(is_payload("\u{feff}# mock list\n\n---\npayload: []\n"));
        assert!(!is_payload("DOMAIN,example.test\npayload:\n"));
        assert!(!is_payload("  payload:\n"));
        assert!(!is_payload("payloads:\n"));
        assert!(!is_payload(""));
    }

    #[test]
    fn reads_each_item_as_the_rule_with_its_meaning() {
        let text = "payload:\n\
                    \x20 - example.test\n\
                    \x20 - '+.suffix.example.test'\n\
                    \x20 - .sub.example.test\n\
                    \x20 - '*.one.example.test'\n\
                    \x20 - 192.0.2.0/24\n\
                    \x20 - 192.0.2.7\n\
                    \x20 - 2001:db8::/32\n\
                    \x20 - 192.0.2.0/40\n\
                    \x20 - DOMAIN-SUFFIX,example.test\n\
                    \x20 - IP-CIDR,203.0.113.0/24,no-resolve\n\
                    \x20 - DST-PORT,80/443\n\
                    \x20 - GEOIP,LAN\n\
                    \x20 - GEOSITE,mock\n\
                    \x20 - [nested]\n\
                    \x20 - example.test:443\n\
                    \x20 - xn--mock-test_1.example.test.\n\
                    \x20 -\n";
        let members: Vec<_> = members(text)
            .unwrap()
            .into_iter()
            .map(|member| (member.line, member.body))
            .collect();
        let ok = |line, body: &str| (line, Ok(body.to_string()));
        assert_eq!(members[0], ok(2, "DOMAIN,example.test"));
        assert_eq!(members[1], ok(3, "DOMAIN-SUFFIX,suffix.example.test"));
        assert_eq!(members[2], ok(4, "DOMAIN-WILDCARD,*.sub.example.test"));
        assert!(members[3].1.is_err());
        assert_eq!(members[4], ok(6, "IP-CIDR,192.0.2.0/24"));
        assert_eq!(members[5], ok(7, "IP-CIDR,192.0.2.7/32"));
        assert_eq!(members[6], ok(8, "IP-CIDR6,2001:db8::/32"));
        assert!(members[7].1.is_err());
        assert_eq!(members[8], ok(10, "DOMAIN-SUFFIX,example.test"));
        assert_eq!(members[9], ok(11, "IP-CIDR,203.0.113.0/24,no-resolve"));
        assert_eq!(members[10], ok(12, "OR,((DEST-PORT,80),(DEST-PORT,443))"));
        assert!(members[11].1.is_err());
        assert_eq!(members[12], ok(14, "GEOSITE,mock"));
        assert_eq!(members[13].0, 15);
        assert!(members[13].1.is_err());
        assert_eq!(
            members[14],
            (16, Err("`example.test:443` is not a domain".to_string()))
        );
        assert_eq!(members[15], ok(17, "DOMAIN,xn--mock-test_1.example.test."));
        assert_eq!(members.len(), 16);
    }

    #[test]
    fn reads_text_lists_one_item_per_line() {
        let text = "\u{feff}# mock list\r\n\
                    +.suffix.example.test\r\n\
                    \n\
                    \x20 example.test \n\
                    // another comment\n\
                    192.0.2.0/24\n\
                    DOMAIN-KEYWORD,mock\n\
                    DST-PORT,8080\n\
                    '+.quoted.example.test'\n\
                    payload:\n\
                    example.test # trailing\n";
        let members: Vec<_> = text_members(text)
            .into_iter()
            .map(|member| (member.line, member.body))
            .collect();
        let ok = |line, body: &str| (line, Ok(body.to_string()));
        assert_eq!(members[0], ok(2, "DOMAIN-SUFFIX,suffix.example.test"));
        assert_eq!(members[1], ok(4, "DOMAIN,example.test"));
        assert_eq!(members[2], ok(6, "IP-CIDR,192.0.2.0/24"));
        assert_eq!(members[3], ok(7, "DOMAIN-KEYWORD,mock"));
        assert_eq!(members[4], ok(8, "DEST-PORT,8080"));
        // Text items are not quoted, and lines carry no trailing comments.
        for (index, line) in [(5, 9), (6, 10), (7, 11)] {
            assert_eq!(members[index].0, line);
            assert!(members[index].1.is_err(), "{:?}", members[index]);
        }
        assert_eq!(members.len(), 8);
        assert!(text_members("").is_empty());
    }

    #[test]
    fn rejects_documents_that_are_not_lists() {
        assert!(members("payload: example.test\n").is_err());
        assert!(members("payload:\n").unwrap().is_empty());
        assert!(members("payload:\n  - [unclosed\n").is_err());
    }
}
