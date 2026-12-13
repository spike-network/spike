//! Lossless edits of plain DOMAIN-SET resources; no policy or profile sections.

use serde::{Deserialize, Serialize};

const MAX_BYTES: usize = crate::profile::ruleset::DEFAULT_MAX_RULESET_SOURCE_BYTES;

#[derive(Debug, Serialize)]
pub struct RuleResourceEntry {
    pub line: usize,
    pub raw_line: String,
    pub value: String,
    pub rule_type: Option<String>,
    pub error: Option<String>,
    pub definition: Option<crate::profile::RulesetDefinition>,
    /// Inline comment text without its delimiter; rule set members only.
    pub comment: Option<String>,
}

pub type DomainSetEntry = RuleResourceEntry;

#[derive(Debug, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum DomainSetMutation {
    Add {
        value: String,
        before_line: Option<usize>,
        expected_raw_line: Option<String>,
    },
    Update {
        line: usize,
        expected_raw_line: String,
        value: String,
    },
    Delete {
        line: usize,
        expected_raw_line: String,
    },
    Move {
        line: usize,
        expected_raw_line: String,
        direction: i32,
    },
}

fn check_size(source: &str) -> Result<(), String> {
    if source.len() > MAX_BYTES || source.contains('\0') {
        return Err("domain set exceeds the size limit or contains NUL bytes".into());
    }
    Ok(())
}

fn rule_type(value: &str) -> Result<String, String> {
    if value.is_empty()
        || value
            .chars()
            .any(|c| c.is_whitespace() || ",=;#\"'\\".contains(c))
    {
        return Err("enter one domain or CIDR without comments or rule fields".into());
    }
    if let Some((address, prefix)) = value.split_once('/') {
        let address: std::net::IpAddr = address.parse().map_err(|_| "invalid domain set CIDR")?;
        let prefix: u8 = prefix.parse().map_err(|_| "invalid domain set CIDR")?;
        if prefix > if address.is_ipv4() { 32 } else { 128 } {
            return Err("invalid domain set CIDR".into());
        }
    } else {
        let host = value.strip_prefix('.').unwrap_or(value);
        if host.is_empty() || host.starts_with('.') || host.contains(['/', ':', '*', '?', '[', ']'])
        {
            return Err("invalid domain set hostname".into());
        }
        url::Host::parse(host).map_err(|_| "invalid domain set hostname")?;
    }
    let body = crate::profile::ruleset::domain_set_line_to_rule(value);
    Ok(body
        .split_once(',')
        .ok_or("invalid domain set entry")?
        .0
        .to_string())
}

pub fn domain_set_entries(source: &str) -> Result<Vec<DomainSetEntry>, String> {
    check_size(source)?;
    let mut entries = Vec::new();
    for (index, raw_line) in source.split_inclusive('\n').enumerate() {
        let value = raw_line.trim();
        if value.is_empty() || value.starts_with(['#', ';']) || value.starts_with("//") {
            continue;
        }
        let parsed = rule_type(value);
        entries.push(DomainSetEntry {
            line: index + 1,
            raw_line: raw_line.into(),
            value: value.into(),
            definition: parsed.as_ref().ok().and_then(|_| {
                crate::profile::parse_ruleset_definition(
                    &crate::profile::ruleset::domain_set_line_to_rule(value),
                )
                .ok()
            }),
            rule_type: parsed.as_ref().ok().cloned(),
            error: parsed.err(),
            comment: None,
        });
    }
    Ok(entries)
}

pub fn serialize_domain_set_definition(
    definition: &crate::profile::RulesetDefinition,
) -> Result<String, String> {
    if !definition.modifiers.is_empty() {
        return Err("domain set entries do not accept rule modifiers".into());
    }
    let value = definition
        .value
        .as_deref()
        .ok_or("enter a domain set value")?;
    let body = match definition.rule_type.as_str() {
        "DOMAIN" | "IP-CIDR" | "IP-CIDR6" => value.to_string(),
        "DOMAIN-SUFFIX" => format!(".{value}"),
        _ => return Err("unsupported domain set entry type".into()),
    };
    if rule_type(&body)? != definition.rule_type {
        return Err("domain set fields cannot change their match type".into());
    }
    Ok(body)
}

pub fn edit_domain_set_entry(source: &str, mutation: DomainSetMutation) -> Result<String, String> {
    use crate::profile::line_ops::{detect_newline, split_line_ending, swap_physical_lines};
    let entries = domain_set_entries(source)?;
    let mut lines: Vec<String> = source.split_inclusive('\n').map(str::to_string).collect();
    let newline = detect_newline(source);
    let checked_line = |line: usize, expected: &str| -> Result<usize, String> {
        entries
            .iter()
            .position(|entry| entry.line == line && entry.raw_line == expected)
            .ok_or_else(|| "domain set entry changed; reopen the editor".into())
    };
    let result = match mutation {
        DomainSetMutation::Add {
            value,
            before_line,
            expected_raw_line,
        } => {
            rule_type(&value)?;
            let index = match (before_line, expected_raw_line) {
                (Some(line), Some(raw)) => {
                    checked_line(line, &raw)?;
                    line - 1
                }
                (None, None) => lines.len(),
                _ => return Err("domain set insertion needs a matching anchor".into()),
            };
            if index == lines.len()
                && let Some(last) = lines.last_mut()
                && !last.ends_with('\n')
            {
                last.push_str(newline);
            }
            lines.insert(index, format!("{value}{newline}"));
            lines.concat()
        }
        DomainSetMutation::Update {
            line,
            expected_raw_line,
            value,
        } => {
            checked_line(line, &expected_raw_line)?;
            rule_type(&value)?;
            let old = &lines[line - 1];
            let (_, ending) = split_line_ending(old);
            let indentation: String = old
                .chars()
                .take_while(|c| matches!(c, ' ' | '\t'))
                .collect();
            lines[line - 1] = format!("{indentation}{value}{ending}");
            lines.concat()
        }
        DomainSetMutation::Delete {
            line,
            expected_raw_line,
        } => {
            checked_line(line, &expected_raw_line)?;
            lines.remove(line - 1);
            lines.concat()
        }
        DomainSetMutation::Move {
            line,
            expected_raw_line,
            direction,
        } => {
            let index = checked_line(line, &expected_raw_line)?;
            if !matches!(direction, -1 | 1) {
                return Err("invalid domain set move direction".into());
            }
            let other = index
                .checked_add_signed(direction as isize)
                .filter(|other| *other < entries.len())
                .ok_or("domain set move is out of bounds")?;
            swap_physical_lines(source, line, entries[other].line)
        }
    };
    domain_set_entries(&result)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_preserve_comments_crlf_invalid_rows_and_eof() {
        let source = "# list\r\n  one.example.test\r\n; retained\r\n.two.example.test\r\ninvalid,rule\r\n203.0.113.0/24";
        let entries = domain_set_entries(source).unwrap();
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.rule_type.as_deref())
                .collect::<Vec<_>>(),
            [Some("DOMAIN"), Some("DOMAIN-SUFFIX"), None, Some("IP-CIDR")]
        );
        let updated = edit_domain_set_entry(
            source,
            DomainSetMutation::Update {
                line: 2,
                expected_raw_line: entries[0].raw_line.clone(),
                value: "new.example.test".into(),
            },
        )
        .unwrap();
        assert_eq!(
            updated,
            source.replace("one.example.test", "new.example.test")
        );
        let moved = edit_domain_set_entry(
            source,
            DomainSetMutation::Move {
                line: 6,
                expected_raw_line: entries[3].raw_line.clone(),
                direction: -1,
            },
        )
        .unwrap();
        assert!(moved.ends_with("203.0.113.0/24\r\ninvalid,rule"));
        let appended = edit_domain_set_entry(
            source,
            DomainSetMutation::Add {
                value: ".new.example.test".into(),
                before_line: None,
                expected_raw_line: None,
            },
        )
        .unwrap();
        assert!(appended.ends_with("203.0.113.0/24\r\n.new.example.test\r\n"));
    }

    #[test]
    fn rejects_stale_lines_injection_and_invalid_cidr() {
        for value in [
            "",
            ".",
            "bad\nentry",
            "DOMAIN,example.test",
            "host # comment",
            "203.0.113.0/33",
            "2001:db8::/129",
            "*.example.test",
        ] {
            assert!(
                edit_domain_set_entry(
                    "example.test\n",
                    DomainSetMutation::Add {
                        value: value.into(),
                        before_line: None,
                        expected_raw_line: None
                    }
                )
                .is_err()
            );
        }
        assert!(
            edit_domain_set_entry(
                "example.test\n",
                DomainSetMutation::Delete {
                    line: 1,
                    expected_raw_line: "old.example.test\n".into()
                }
            )
            .is_err()
        );
        assert_eq!(
            domain_set_entries("2001:db8::/32\n").unwrap()[0]
                .rule_type
                .as_deref(),
            Some("IP-CIDR6")
        );
        assert!(domain_set_entries(&"a".repeat(MAX_BYTES + 1)).is_err());
    }
}
