//! Converts the `rules` and `sub-rules` of a YAML configuration.

use std::collections::{HashMap, HashSet};

use super::fields::Fields;
use super::group::{Names, Target};
use super::output::{Output, RULE, SUB_RULE, fits_line, line_of, section_name};
use super::yaml::{Node, YamlError};
use crate::profile::rule_schema::{domain_regex_error, geosite_category, quote_rule_value};

// Match the logical-rule validation depth. YAML nesting limits do not
// cover expressions packed into a single scalar or text-provider line.
const MAX_LOGICAL_DEPTH: usize = 16;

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
    let lists = sub_rule_lists(top, out)?;
    let context = Context {
        names,
        rule_sets,
        lists: &lists.names,
    };
    for (name, section, items) in &lists.lists {
        out.check()?;
        let target = List {
            section: &format!("{SUB_RULE} {section}"),
            notes: SUB_RULE,
            prefix: &format!("sub-rule list `{name}`: "),
        };
        rules(items, &target, &context, out);
    }
    let items = match top.get("rules") {
        None => &[][..],
        Some(node) => node.items().ok_or_else(|| YamlError {
            line: node.line,
            message: format!("`rules` must be a list, not {}", node.kind_name()),
        })?,
    };
    let target = List {
        section: RULE,
        notes: RULE,
        prefix: "",
    };
    if !rules(items, &target, &context, out) {
        // Connections that match no rule go direct.
        out.push(RULE, line_of(root, "rules"), "FINAL,DIRECT".into());
    }
    Ok(())
}

/// What a rule refers to while it is converted.
struct Context<'a> {
    names: &'a Names,
    rule_sets: SetLookup<'a>,
    /// The `[Sub Rule]` name of each YAML sub-rule list.
    lists: &'a HashMap<String, String>,
}

/// Where converted rules are written.
struct List<'a> {
    section: &'a str,
    /// The section notes belong to.
    notes: &'static str,
    /// What each note starts with.
    prefix: &'a str,
}

/// Converts a list of rules and reports whether it ends with `MATCH`.
fn rules(items: &[Node], list: &List<'_>, context: &Context<'_>, out: &mut Output) -> bool {
    let List {
        section,
        notes,
        prefix,
    } = *list;
    for (index, item) in items.iter().enumerate() {
        if out.check().is_err() {
            break;
        }
        if item.is_null() {
            continue;
        }
        let Some(text) = item.text() else {
            out.note(
                item.line,
                notes,
                format!(
                    "{prefix}a rule must be a string, not {}; it is left out",
                    item.kind_name()
                ),
            );
            continue;
        };
        match rule(text.trim(), context) {
            Ok(Converted::Rule { line, note }) => {
                if let Some(note) = note {
                    out.note(item.line, notes, format!("{prefix}rule `{text}`: {note}"));
                }
                if !fits_line(&line) {
                    out.note(
                        item.line,
                        notes,
                        format!(
                            "{prefix}the rule `{text}` cannot be written to a profile line and is left out"
                        ),
                    );
                    continue;
                }
                let matched = line.starts_with("FINAL,");
                out.push(section, item.line, line);
                if matched {
                    if let Some(next) = items[index + 1..].iter().find(|next| !next.is_null()) {
                        out.note(
                            next.line,
                            notes,
                            format!("{prefix}rules after `MATCH` never apply and are left out"),
                        );
                    }
                    return true;
                }
            }
            Ok(Converted::Never) => {}
            Err(reason) => out.note(
                item.line,
                notes,
                format!("{prefix}the rule `{text}` is left out: {reason}"),
            ),
        }
    }
    false
}

/// The YAML sub-rule lists, each with its `[Sub Rule]` name.
#[derive(Default)]
struct SubRuleLists<'a> {
    names: HashMap<String, String>,
    lists: Vec<(&'a str, String, &'a [Node])>,
}

/// Reads `sub-rules` and opens a `[Sub Rule]` section for each list, so a
/// list whose rules are all left out still exists.
fn sub_rule_lists<'a>(
    top: &mut Fields<'a>,
    out: &mut Output,
) -> Result<SubRuleLists<'a>, YamlError> {
    let entries = match top.get("sub-rules") {
        None => &[][..],
        Some(node) => node.entries().ok_or_else(|| YamlError {
            line: node.line,
            message: format!("`sub-rules` must be a mapping, not {}", node.kind_name()),
        })?,
    };
    let mut lists = SubRuleLists::default();
    let mut taken = HashSet::new();
    for (key, value) in entries {
        let Some(name) = key.text().map(str::trim).filter(|name| !name.is_empty()) else {
            out.note(
                key.line,
                SUB_RULE,
                "a sub-rule list without a name is left out",
            );
            continue;
        };
        let items = if value.is_null() {
            &[][..]
        } else if let Some(items) = value.items() {
            items
        } else {
            out.note(
                key.line,
                SUB_RULE,
                format!(
                    "the sub-rule list `{name}` must be a list, not {}; it is left out",
                    value.kind_name()
                ),
            );
            continue;
        };
        let section = section_name(name, "sub-rule", &[], &mut taken);
        out.open(&format!("{SUB_RULE} {section}"), key.line);
        lists.names.insert(name.to_string(), section.clone());
        lists.lists.push((name, section, items));
    }
    Ok(lists)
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

fn rule(text: &str, context: &Context<'_>) -> Result<Converted, String> {
    let fields = split(text);
    let kind = fields[0].trim().to_ascii_uppercase();
    if kind == "SUB-RULE" {
        return sub_rule(&fields, context.lists);
    }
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
    let (policy, note) = match context.names.target(target) {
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
    let policy = quote_rule_value(&policy);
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
        match (context.rule_sets)(payload)? {
            SetUse::Rule { condition, params } => (condition, params),
            SetUse::Never => return Ok(Converted::Never),
        }
    } else if kind == "GEOSITE" {
        (geosite(payload)?, String::new())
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

/// `SUB-RULE,(CONDITION),LIST`: the list's rules apply to connections the
/// condition matches.
fn sub_rule(fields: &[&str], lists: &HashMap<String, String>) -> Result<Converted, String> {
    let [_, payload, name, options @ ..] = fields else {
        return Err("the sub-rule list is missing".into());
    };
    no_resolve(options)?;
    let name = name.trim();
    let list = lists
        .get(name)
        .ok_or_else(|| format!("the sub-rule list `{name}` is not defined"))?;
    let condition = payload
        .trim()
        .strip_prefix('(')
        .and_then(|rest| rest.strip_suffix(')'))
        .ok_or("the condition must be in parentheses")?;
    Ok(Converted::Rule {
        line: format!(
            "SUB-RULE,({}),{}",
            nested(condition, MAX_LOGICAL_DEPTH)?,
            quote_rule_value(list)
        ),
        note: None,
    })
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
    if kind == "GEOSITE" {
        return geosite(payload);
    }
    let condition = condition(&kind, payload)?;
    Ok(if no_resolve && RESOLVING.contains(&kind.as_str()) {
        format!("{condition},no-resolve")
    } else {
        condition
    })
}

/// `GEOSITE,CATEGORY[@ATTRIBUTE...]` reads the same in a profile, as a rule or
/// a rule set item of its own; a profile cannot negate a category.
fn geosite(payload: &str) -> Result<String, String> {
    if payload.starts_with('!') {
        return Err("negated `GEOSITE` categories are not supported".into());
    }
    geosite_category(payload)?;
    Ok(format!("GEOSITE,{}", quote_rule_value(payload)))
}

/// The profile condition of one rule, without its target.
fn condition(kind: &str, payload: &str) -> Result<String, String> {
    condition_at(kind, payload, MAX_LOGICAL_DEPTH)
}

fn condition_at(kind: &str, payload: &str, remaining: usize) -> Result<String, String> {
    if payload.is_empty() {
        return Err("the value is missing".into());
    }
    if kind == "GEOIP" && payload.eq_ignore_ascii_case("LAN") {
        // A rule of its own becomes `RULE-SET,LAN`, which cannot be nested.
        return Err("`GEOIP,LAN` is supported only as a rule of its own".into());
    }
    if SAME.contains(&kind) {
        return Ok(format!("{kind},{}", quote_rule_value(payload)));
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
        "AND" | "OR" | "NOT" => logical(kind, payload, remaining),
        "RULE-SET" | "GEOSITE" => Err(format!("`{kind}` is supported only as a rule of its own")),
        other => Err(format!("`{other}` rules are not supported")),
    }
}

/// A `DOMAIN-REGEX` condition. The pattern is quoted when it holds a
/// character that would split it into fields or read as a parameter.
fn domain_regex(pattern: &str) -> Result<String, String> {
    if let Some(error) = domain_regex_error(pattern) {
        return Err(error);
    }
    Ok(format!("DOMAIN-REGEX,{}", quote_rule_value(pattern)))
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
fn logical(kind: &str, payload: &str, remaining: usize) -> Result<String, String> {
    if remaining == 0 {
        return Err(format!(
            "logical rules may nest at most {MAX_LOGICAL_DEPTH} levels"
        ));
    }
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
        parts.push(format!("({})", nested(part, remaining - 1)?));
    }
    if parts.is_empty() || (kind == "NOT" && parts.len() != 1) {
        return Err(format!("`{kind}` has the wrong number of rules"));
    }
    Ok(format!("{kind},({})", parts.join(",")))
}

/// A rule without its target inside a logical rule or a `SUB-RULE`
/// condition, written without its parentheses.
fn nested(part: &str, remaining: usize) -> Result<String, String> {
    let fields = split(part);
    let kind = fields[0].trim().to_ascii_uppercase();
    let payload = fields.get(1).map_or("", |payload| payload.trim());
    let mut condition = condition_at(&kind, payload, remaining)?;
    for option in &fields[2.min(fields.len())..] {
        match option.trim().to_ascii_lowercase().as_str() {
            "no-resolve" if RESOLVING.contains(&kind.as_str()) => condition.push_str(",no-resolve"),
            "no-resolve" | "" => {}
            other => return Err(format!("the `{other}` option is not supported")),
        }
    }
    Ok(condition)
}

/// Splits on commas outside parentheses. A DOMAIN-REGEX value may also
/// contain commas in a quantifier or character class, or escaped as text.
fn split(text: &str) -> Vec<&str> {
    let mut fields = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    let mut pattern = false;
    let mut escaped = false;
    let mut class = 0usize;
    let mut repeat = false;
    for (index, c) in text.char_indices() {
        if pattern {
            if escaped {
                escaped = false;
                continue;
            }
            match c {
                '\\' => {
                    escaped = true;
                    continue;
                }
                '[' => class += 1,
                ']' => class = class.saturating_sub(1),
                _ if class > 0 => continue,
                '{' => repeat = true,
                '}' => repeat = false,
                ',' if repeat => continue,
                _ => {}
            }
        }
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let field = &text[start..index];
                pattern = fields.is_empty() && field.trim().eq_ignore_ascii_case("DOMAIN-REGEX");
                fields.push(field);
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
    fn regex_commas_stay_in_the_pattern_in_rules_and_providers() {
        let yaml = r#"rule-providers:
  patterns:
    type: inline
    behavior: classical
    payload:
      - 'DOMAIN-REGEX,^img[0-9]{1,3}\.example\.test$'
rules:
  - 'DOMAIN-REGEX,^ad[,0-9]{1,}\.example\.test$,REJECT'
  - 'AND,((DOMAIN-REGEX,^cdn[0-9]{2,4}\.example\.test$),(NETWORK,UDP)),DIRECT'
  - RULE-SET,patterns,REJECT
  - MATCH,DIRECT
"#;
        let profile = crate::profile::parse_str(
            yaml,
            &crate::profile::ParseOptions {
                yaml_config: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            profile.conversion_notes.is_empty(),
            "{:?}",
            profile.conversion_notes
        );
        let report = crate::profile::expand_profile_rules(&profile, &Default::default());
        assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
        let actual: Vec<_> = report
            .rules
            .iter()
            .map(|r| (r.rule.value.as_deref(), r.rule.policy.as_deref()))
            .collect();
        assert_eq!(
            actual,
            [
                (Some(r"^ad[,0-9]{1,}\.example\.test$"), Some("REJECT")),
                (
                    Some(r"((DOMAIN-REGEX,'^cdn[0-9]{2,4}\.example\.test$'),(PROTOCOL,UDP))"),
                    Some("DIRECT")
                ),
                (Some(r"^img[0-9]{1,3}\.example\.test$"), Some("REJECT")),
                (None, Some("DIRECT"))
            ]
        );
    }

    #[test]
    fn nested_logical_rules_have_a_limit_even_for_scalar_payloads() {
        let mut line = "DOMAIN,example.test".to_string();
        for _ in 0..MAX_LOGICAL_DEPTH {
            line = format!("NOT,(({line}))");
        }
        assert_eq!(member(&line).unwrap(), line);
        let deep = format!("NOT,(({line}))");
        assert!(member(&deep).unwrap_err().contains("nest at most"));
        let text = format!("rules:\n  - {deep},REJECT\n  - MATCH,DIRECT\n");
        let converted = super::super::convert_config(&text).unwrap();
        assert_eq!(converted.text, "[Rule]\nFINAL,DIRECT\n");
        assert_eq!(converted.notes.len(), 1);
        assert!(converted.notes[0].message.contains("nest at most"));
    }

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
