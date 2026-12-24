//! Converts the `rules` of a YAML configuration.

use super::fields::Fields;
use super::group::{Names, Target};
use super::output::{Output, RULE, fits_line, line_of};
use super::yaml::{Node, YamlError};
use crate::profile::rule_schema::domain_regex_error;

/// Rule types whose condition reads the same in a profile.
const SAME: &[&str] = &[
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-ASN",
    "GEOIP",
    "PROCESS-NAME",
    "PROCESS-PATH",
];

/// Rule types that match an IP address and accept `no-resolve`.
const RESOLVING: &[&str] = &["IP-CIDR", "IP-CIDR6", "IP-ASN", "GEOIP"];

/// What a `RULE-SET` rule converts to.
pub(super) enum SetUse {
    /// The rule's condition, and the parameters that follow its policy.
    Rule { condition: String, params: String },
    /// The set matches no connection, so the rule never applies.
    Never,
}

/// Finds the rule set a `RULE-SET` rule names.
pub(super) type SetLookup<'a> = &'a dyn Fn(&str) -> Result<SetUse, String>;

pub(super) fn convert(
    top: &mut Fields<'_>,
    root: &Node,
    names: &Names,
    rule_sets: SetLookup<'_>,
    out: &mut Output,
) -> Result<(), YamlError> {
    let rules = match top.get("rules") {
        None => &[][..],
        Some(node) => node.items().ok_or_else(|| YamlError {
            line: node.line,
            message: format!("`rules` must be a list, not {}", node.kind_name()),
        })?,
    };
    let mut matched = false;
    for item in rules.iter().filter(|item| !item.is_null()) {
        if matched {
            out.note(
                item.line,
                RULE,
                "rules after `MATCH` never apply and are left out",
            );
            break;
        }
        let Some(text) = item.text() else {
            out.note(
                item.line,
                RULE,
                format!(
                    "a rule must be a string, not {}; it is left out",
                    item.kind_name()
                ),
            );
            continue;
        };
        match rule(text.trim(), names, rule_sets) {
            Ok(Converted::Rule { line, note }) => {
                if let Some(note) = note {
                    out.note(item.line, RULE, format!("rule `{text}`: {note}"));
                }
                if fits_line(&line) {
                    matched = line.starts_with("FINAL,");
                    out.push(RULE, item.line, line);
                } else {
                    out.note(
                        item.line,
                        RULE,
                        format!(
                            "the rule `{text}` cannot be written to a profile line and is left out"
                        ),
                    );
                }
            }
            Ok(Converted::Never) => {}
            Err(reason) => out.note(
                item.line,
                RULE,
                format!("the rule `{text}` is left out: {reason}"),
            ),
        }
    }
    if !matched {
        // Connections that match no rule go direct.
        out.push(RULE, line_of(root, "rules"), "FINAL,DIRECT".into());
    }
    Ok(())
}

enum Converted {
    Rule {
        line: String,
        /// What changed, such as a target that is not available.
        note: Option<String>,
    },
    /// The rule targets `PASS` or an empty rule set, so it never decides a
    /// connection.
    Never,
}

fn rule(text: &str, names: &Names, rule_sets: SetLookup<'_>) -> Result<Converted, String> {
    let fields = split(text);
    let kind = fields[0].trim().to_ascii_uppercase();
    let (matcher, target, options) = match kind.as_str() {
        "MATCH" => {
            let target = fields.get(1).ok_or("the target is missing")?;
            (None, *target, &fields[2..])
        }
        _ => {
            if fields.len() < 3 {
                return Err("the target is missing".into());
            }
            (
                Some((kind.as_str(), fields[1].trim())),
                fields[2],
                &fields[3..],
            )
        }
    };
    let no_resolve = no_resolve(options)?;
    let (policy, note) = match names.target(target) {
        Target::Policy(policy) => (policy, None),
        Target::Pass => return Ok(Converted::Never),
        Target::Missing => (
            "REJECT".to_string(),
            Some(format!(
                "the target `{}` is not available; the rule rejects",
                target.trim()
            )),
        ),
    };
    let Some((kind, payload)) = matcher else {
        return Ok(Converted::Rule {
            line: format!("FINAL,{policy}"),
            note,
        });
    };
    let (condition, params) = if kind == "GEOIP" && payload.eq_ignore_ascii_case("LAN") {
        // Private and local addresses, as the configuration's `LAN` means.
        ("RULE-SET,LAN".to_string(), String::new())
    } else if kind == "RULE-SET" {
        match rule_sets(payload)? {
            SetUse::Rule { condition, params } => (condition, params),
            SetUse::Never => return Ok(Converted::Never),
        }
    } else {
        (condition(kind, payload)?, String::new())
    };
    let resolving = RESOLVING.contains(&kind) || kind == "RULE-SET";
    let line = if no_resolve && resolving {
        format!("{condition},{policy}{params},no-resolve")
    } else {
        format!("{condition},{policy}{params}")
    };
    Ok(Converted::Rule { line, note })
}

/// Whether a rule's options ask for `no-resolve`; any other option but an
/// empty one is not supported.
fn no_resolve(options: &[&str]) -> Result<bool, String> {
    let mut no_resolve = false;
    for option in options.iter().map(|option| option.trim()) {
        match option.to_ascii_lowercase().as_str() {
            "no-resolve" => no_resolve = true,
            "src" => return Err("the `src` option is not supported".into()),
            "" => {}
            other => return Err(format!("the `{other}` option is not supported")),
        }
    }
    Ok(no_resolve)
}

/// A rule set item written as a rule without its target,
/// `TYPE,VALUE[,no-resolve]`, as the rule set line it reads as.
pub(super) fn member(text: &str) -> Result<String, String> {
    let fields = split(text);
    let kind = fields[0].trim().to_ascii_uppercase();
    let payload = fields.get(1).map_or("", |payload| payload.trim());
    let no_resolve = no_resolve(fields.get(2..).unwrap_or_default())?;
    let condition = condition(&kind, payload)?;
    Ok(if no_resolve && RESOLVING.contains(&kind.as_str()) {
        format!("{condition},no-resolve")
    } else {
        condition
    })
}

/// The profile condition of one rule, without its target.
fn condition(kind: &str, payload: &str) -> Result<String, String> {
    if payload.is_empty() {
        return Err("the value is missing".into());
    }
    if kind == "GEOIP" && payload.eq_ignore_ascii_case("LAN") {
        // A rule of its own becomes `RULE-SET,LAN`, which cannot be nested.
        return Err("`GEOIP,LAN` is supported only as a rule of its own".into());
    }
    if SAME.contains(&kind) {
        return Ok(format!("{kind},{payload}"));
    }
    match kind {
        "SRC-IP-CIDR" => Ok(format!("SRC-IP,{payload}")),
        "DST-PORT" => ports("DEST-PORT", payload),
        "SRC-PORT" | "IN-PORT" => ports(kind, payload),
        "NETWORK" => match payload.to_ascii_lowercase().as_str() {
            "tcp" => Ok("PROTOCOL,TCP".into()),
            "udp" => Ok("PROTOCOL,UDP".into()),
            other => Err(format!("unknown network `{other}`")),
        },
        "DOMAIN-REGEX" => domain_regex(payload),
        "AND" | "OR" | "NOT" => logical(kind, payload),
        "RULE-SET" => Err("`RULE-SET` is supported only as a rule of its own".into()),
        other => Err(format!("`{other}` rules are not supported")),
    }
}

/// A `DOMAIN-REGEX` condition. The pattern is quoted when it holds a
/// character that would split it into fields or read as a parameter.
fn domain_regex(pattern: &str) -> Result<String, String> {
    if let Some(error) = domain_regex_error(pattern) {
        return Err(error);
    }
    let pattern = if !pattern.contains([',', '(', ')', '=', '"', '\'']) {
        pattern.to_owned()
    } else if !pattern.contains('\'') {
        format!("'{pattern}'")
    } else {
        let escaped = pattern.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    };
    Ok(format!("DOMAIN-REGEX,{pattern}"))
}

/// Port lists separated by `/`; each item is a port or a range.
fn ports(kind: &str, payload: &str) -> Result<String, String> {
    let items: Vec<&str> = payload.split('/').map(str::trim).collect();
    for item in &items {
        let valid = match item.split_once('-') {
            Some((start, end)) => {
                start.trim().parse::<u16>().is_ok() && end.trim().parse::<u16>().is_ok()
            }
            None => item.parse::<u16>().is_ok(),
        };
        if !valid {
            return Err(format!("`{item}` is not a port or a port range"));
        }
    }
    if let [item] = items.as_slice() {
        return Ok(format!("{kind},{item}"));
    }
    let parts: Vec<String> = items
        .iter()
        .map(|item| format!("({kind},{item})"))
        .collect();
    Ok(format!("OR,({})", parts.join(",")))
}

/// `AND`, `OR` and `NOT` over parenthesized rules.
fn logical(kind: &str, payload: &str) -> Result<String, String> {
    let inner = payload
        .strip_prefix('(')
        .and_then(|rest| rest.strip_suffix(')'))
        .ok_or("the rules must be in parentheses")?;
    let mut parts = Vec::new();
    for part in split(inner) {
        let part = part
            .trim()
            .strip_prefix('(')
            .and_then(|rest| rest.strip_suffix(')'))
            .ok_or("each rule must be in parentheses")?;
        let fields = split(part);
        let sub_kind = fields[0].trim().to_ascii_uppercase();
        let payload = fields.get(1).map_or("", |payload| payload.trim());
        let mut condition = condition(&sub_kind, payload)?;
        for option in &fields[2.min(fields.len())..] {
            match option.trim().to_ascii_lowercase().as_str() {
                "no-resolve" if RESOLVING.contains(&sub_kind.as_str()) => {
                    condition.push_str(",no-resolve")
                }
                "no-resolve" | "" => {}
                other => return Err(format!("the `{other}` option is not supported")),
            }
        }
        parts.push(format!("({condition})"));
    }
    if parts.is_empty() || (kind == "NOT" && parts.len() != 1) {
        return Err(format!("`{kind}` has the wrong number of rules"));
    }
    Ok(format!("{kind},({})", parts.join(",")))
}

/// Splits on commas outside parentheses.
fn split(text: &str) -> Vec<&str> {
    let mut fields = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    for (index, c) in text.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                fields.push(&text[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    fields.push(&text[start..]);
    fields
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_conditions() {
        assert_eq!(condition("DST-PORT", "443").unwrap(), "DEST-PORT,443");
        assert_eq!(
            condition("DST-PORT", "80/8000-8080").unwrap(),
            "OR,((DEST-PORT,80),(DEST-PORT,8000-8080))"
        );
        assert_eq!(condition("NETWORK", "udp").unwrap(), "PROTOCOL,UDP");
        assert!(condition("AND", "((GEOIP,lan),(NETWORK,UDP))").is_err());
        assert_eq!(
            condition("SRC-IP-CIDR", "192.0.2.0/24").unwrap(),
            "SRC-IP,192.0.2.0/24"
        );
        assert_eq!(
            condition(
                "AND",
                "((DOMAIN-SUFFIX,example.test),(NETWORK,UDP),(NOT,((DST-PORT,443))))"
            )
            .unwrap(),
            "AND,((DOMAIN-SUFFIX,example.test),(PROTOCOL,UDP),(NOT,((DEST-PORT,443))))"
        );
        assert_eq!(
            condition(
                "OR",
                "((IP-CIDR,192.0.2.0/24,no-resolve),(DOMAIN,example.test))"
            )
            .unwrap(),
            "OR,((IP-CIDR,192.0.2.0/24,no-resolve),(DOMAIN,example.test))"
        );
        assert_eq!(
            condition("DOMAIN-REGEX", r"^ad\d+\.example\.test$").unwrap(),
            r"DOMAIN-REGEX,^ad\d+\.example\.test$"
        );
        assert_eq!(
            condition("DOMAIN-REGEX", r"^[a=b]+\.example\.test$").unwrap(),
            r"DOMAIN-REGEX,'^[a=b]+\.example\.test$'"
        );
        assert_eq!(
            condition("DOMAIN-REGEX", r#"^["']\.example\.test$"#).unwrap(),
            r#"DOMAIN-REGEX,"^[\"']\\.example\\.test$""#
        );
        assert!(condition("DOMAIN-REGEX", "^(unclosed").is_err());
        assert!(condition("GEOSITE", "example").is_err());
        assert!(condition("AND", "((GEOSITE,example),(NETWORK,UDP))").is_err());
        assert!(condition("AND", "((RULE-SET,ads),(NETWORK,UDP))").is_err());
        assert!(condition("DST-PORT", "http").is_err());
    }
}
