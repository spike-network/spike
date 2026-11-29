//! `[Rule]` line schema: types, arity, and modifiers.
//!
//! Sources: https://manual.nssurge.com/rule.html and subpages.
//! GEOIP/IP-ASN values also accept case-insensitive UNKNOWN for empty database results.

use crate::profile::ast::{Entry, Profile, is_builtin_reject_policy};
use crate::profile::diag::{Diagnostic, DiagnosticSite, SchemaStrictness, Severity};
use std::collections::BTreeSet;
use std::path::PathBuf;

/// How many non-policy, non-modifier fields a rule type expects after TYPE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleArity {
    /// FINAL[,POLICY]
    Final,
    /// TYPE, POLICY  (no value) — rare
    PolicyOnly,
    /// TYPE, VALUE, POLICY
    ValuePolicy,
    /// TYPE, ((…)), POLICY — logical
    Logical,
    /// TYPE, path-or-name, POLICY — RULE-SET / DOMAIN-SET
    SetRef,
}

#[derive(Debug, Clone, Copy)]
pub struct RuleTypeSchema {
    pub name: &'static str,
    pub arity: RuleArity,
    /// Modifiers commonly valid on this type.
    pub modifiers: &'static [&'static str],
}

/// Flag-style modifiers (no `=`).
pub const FLAG_MODIFIERS: &[&str] = &[
    "no-resolve",
    "extended-matching",
    "requires-resolve",
    "force-remote-dns", // community / occasional
    "dns-failed",       // FINAL,POLICY,dns-failed — permit FINAL after DNS failure
    "pre-matching",     // evaluate before DNS / early in the rule pipeline
    "include-children", // PROCESS-NAME: also match processes working for the app
];

pub static RULE_TYPES: &[RuleTypeSchema] = &[
    RuleTypeSchema {
        name: "DOMAIN",
        arity: RuleArity::ValuePolicy,
        modifiers: &["extended-matching"],
    },
    RuleTypeSchema {
        name: "DOMAIN-SUFFIX",
        arity: RuleArity::ValuePolicy,
        modifiers: &["extended-matching"],
    },
    RuleTypeSchema {
        name: "DOMAIN-KEYWORD",
        arity: RuleArity::ValuePolicy,
        modifiers: &["extended-matching"],
    },
    RuleTypeSchema {
        name: "DOMAIN-WILDCARD",
        arity: RuleArity::ValuePolicy,
        modifiers: &["extended-matching"],
    },
    RuleTypeSchema {
        name: "DOMAIN-SET",
        arity: RuleArity::SetRef,
        modifiers: &["extended-matching", "no-resolve"],
    },
    RuleTypeSchema {
        name: "IP-CIDR",
        arity: RuleArity::ValuePolicy,
        modifiers: &["no-resolve"],
    },
    RuleTypeSchema {
        name: "IP-CIDR6",
        arity: RuleArity::ValuePolicy,
        modifiers: &["no-resolve"],
    },
    RuleTypeSchema {
        name: "GEOIP",
        arity: RuleArity::ValuePolicy,
        modifiers: &["no-resolve"],
    },
    RuleTypeSchema {
        name: "IP-ASN",
        arity: RuleArity::ValuePolicy,
        modifiers: &["no-resolve"],
    },
    RuleTypeSchema {
        name: "USER-AGENT",
        arity: RuleArity::ValuePolicy,
        modifiers: &[],
    },
    RuleTypeSchema {
        name: "URL-REGEX",
        arity: RuleArity::ValuePolicy,
        modifiers: &["extended-matching"],
    },
    RuleTypeSchema {
        name: "PROCESS-NAME",
        arity: RuleArity::ValuePolicy,
        modifiers: &["include-children"],
    },
    RuleTypeSchema {
        name: "PROCESS-PATH",
        arity: RuleArity::ValuePolicy,
        modifiers: &[],
    },
    RuleTypeSchema {
        name: "PROCESS-CGROUP",
        arity: RuleArity::ValuePolicy,
        modifiers: &[],
    },
    RuleTypeSchema {
        name: "MAC-ADDRESS",
        arity: RuleArity::ValuePolicy,
        modifiers: &[],
    },
    RuleTypeSchema {
        name: "DEVICE-NAME",
        arity: RuleArity::ValuePolicy,
        modifiers: &[],
    },
    RuleTypeSchema {
        name: "SRC-IP",
        arity: RuleArity::ValuePolicy,
        modifiers: &[],
    },
    RuleTypeSchema {
        name: "SRC-PORT",
        arity: RuleArity::ValuePolicy,
        modifiers: &[],
    },
    RuleTypeSchema {
        name: "IN-PORT",
        arity: RuleArity::ValuePolicy,
        modifiers: &[],
    },
    RuleTypeSchema {
        name: "DEST-PORT",
        arity: RuleArity::ValuePolicy,
        modifiers: &[],
    },
    RuleTypeSchema {
        name: "PROTOCOL",
        arity: RuleArity::ValuePolicy,
        modifiers: &[],
    },
    RuleTypeSchema {
        name: "HOSTNAME-TYPE",
        arity: RuleArity::ValuePolicy,
        modifiers: &[],
    },
    RuleTypeSchema {
        name: "CELLULAR-RADIO",
        arity: RuleArity::ValuePolicy,
        modifiers: &[],
    },
    RuleTypeSchema {
        name: "CELLULAR-CARRIER",
        arity: RuleArity::ValuePolicy,
        modifiers: &[],
    },
    RuleTypeSchema {
        name: "SUBNET",
        arity: RuleArity::ValuePolicy,
        modifiers: &[],
    },
    RuleTypeSchema {
        name: "SCRIPT",
        arity: RuleArity::ValuePolicy,
        modifiers: &["requires-resolve"],
    },
    RuleTypeSchema {
        name: "RULE-SET",
        arity: RuleArity::SetRef,
        modifiers: &["no-resolve", "extended-matching"],
    },
    RuleTypeSchema {
        name: "AND",
        arity: RuleArity::Logical,
        modifiers: &[],
    },
    RuleTypeSchema {
        name: "OR",
        arity: RuleArity::Logical,
        modifiers: &[],
    },
    RuleTypeSchema {
        name: "NOT",
        arity: RuleArity::Logical,
        modifiers: &[],
    },
    RuleTypeSchema {
        name: "FINAL",
        arity: RuleArity::Final,
        modifiers: &["dns-failed"],
    },
];

/// Parsed rule line for validation / later matching.
#[derive(Debug, Clone)]
pub struct ParsedRule {
    pub rtype: String,
    pub value: Option<String>,
    pub policy: Option<String>,
    pub flags: Vec<String>,
    pub params: Vec<(String, String)>,
    pub raw: String,
}

pub fn lookup_rule_type(name: &str) -> Option<&'static RuleTypeSchema> {
    RULE_TYPES
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case(name))
}

const PRE_MATCHING_RULE_TYPES: &[&str] = &[
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD",
    "DOMAIN-SET",
    "IP-CIDR",
    "IP-CIDR6",
    "GEOIP",
    "IP-ASN",
    "SRC-IP",
    "SRC-PORT",
    "DEST-PORT",
    "CELLULAR-RADIO",
    "CELLULAR-CARRIER",
    "SUBNET",
    "RULE-SET",
    "AND",
    "OR",
    "NOT",
];

pub fn supports_pre_matching(rule_type: &str) -> bool {
    PRE_MATCHING_RULE_TYPES
        .iter()
        .any(|supported| supported.eq_ignore_ascii_case(rule_type))
}

/// Split on commas outside parentheses and quoted fields.
pub fn split_rule_csv(value: &str) -> Result<Vec<&str>, String> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut depth = 0i32;
    let mut quote = None;
    let mut escaped = false;
    let bytes = value.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if let Some(delimiter) = quote {
            if b == b'\\' && delimiter == b'"' {
                escaped = true;
            } else if b == delimiter {
                quote = None;
            }
            continue;
        }
        match b {
            b'"' | b'\''
                if {
                    let prefix = value[start..i].trim();
                    prefix.is_empty() || prefix.ends_with('=')
                } =>
            {
                quote = Some(b);
            }
            b'(' => depth += 1,
            b')' => depth -= 1,
            b',' if depth == 0 => {
                out.push(value[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    if let Some(delimiter) = quote {
        return Err(format!(
            "unterminated {}-quoted rule value",
            if delimiter == b'"' {
                "double"
            } else {
                "single"
            }
        ));
    }
    out.push(value[start..].trim());
    Ok(out)
}

fn is_flag_modifier(token: &str) -> bool {
    FLAG_MODIFIERS.iter().any(|m| m.eq_ignore_ascii_case(token))
}

/// Strip surrounding quotes and decode the profile's double-quote escapes.
pub fn unquote_token(s: &str) -> String {
    let t = s.trim();
    if t.len() < 2 {
        return t.to_string();
    }
    let delimiter = t.as_bytes()[0];
    if !matches!(delimiter, b'"' | b'\'') || t.as_bytes()[t.len() - 1] != delimiter {
        return t.to_string();
    }
    let inner = &t[1..t.len() - 1];
    if delimiter == b'\'' {
        return inner.to_string();
    }
    let mut decoded = String::with_capacity(inner.len());
    let mut chars = inner.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' && matches!(chars.peek(), Some('"' | '\\')) {
            decoded.push(chars.next().expect("peeked escaped character"));
        } else {
            decoded.push(ch);
        }
    }
    decoded
}

/// Parse a rule line into structured form.
pub fn parse_rule_line(raw: &str) -> Result<ParsedRule, String> {
    let raw_trim = raw.trim();
    if raw_trim.is_empty() {
        return Err("empty rule".into());
    }
    let parts = split_rule_csv(raw_trim)?;
    if parts.is_empty() || parts[0].is_empty() {
        return Err("missing rule type".into());
    }

    let rtype = parts[0].to_string();
    let schema = lookup_rule_type(&rtype);

    let mut flags = Vec::new();
    let mut params = Vec::new();
    let mut core: Vec<&str> = Vec::new();

    for part in parts.iter().skip(1) {
        let port_comparison =
            matches!(
                rtype.to_ascii_uppercase().as_str(),
                "SRC-PORT" | "IN-PORT" | "DEST-PORT"
            ) && matches!(part.trim().as_bytes(), [b'>', b'=', ..] | [b'<', b'=', ..]);
        if port_comparison {
            core.push(part);
        } else if let Some((k, v)) = part.split_once('=')
            && valid_parameter_key(k)
        {
            // Could be modifier k=v or mistaken — treat as param
            params.push((k.trim().to_string(), unquote_token(v)));
        } else if is_flag_modifier(part) {
            flags.push((*part).to_string());
        } else {
            core.push(part);
        }
    }

    // Fields are positional: VALUE and POLICY (or just POLICY for FINAL) come first and every
    // later field is a parameter. Unrecognized parameters are kept as flags so validation and the
    // compatibility report can show them, without shifting the value or policy.
    let arity = schema.map(|s| s.arity).unwrap_or(RuleArity::ValuePolicy);
    let positional = match arity {
        RuleArity::Final | RuleArity::PolicyOnly => 1,
        RuleArity::ValuePolicy | RuleArity::SetRef | RuleArity::Logical => 2,
    };
    if core.len() > positional {
        flags.extend(core.drain(positional..).map(str::to_string));
    }
    let (value, policy) = match arity {
        RuleArity::Final | RuleArity::PolicyOnly => (None, core.first().map(|s| unquote_token(s))),
        RuleArity::ValuePolicy | RuleArity::SetRef | RuleArity::Logical => {
            let Some(value) = core.first() else {
                return Err(if arity == RuleArity::Logical {
                    format!("{rtype} requires expression and POLICY")
                } else {
                    format!("{rtype} requires VALUE and POLICY")
                });
            };
            // A missing policy is reported by validation.
            (
                Some(unquote_token(value)),
                core.get(1).map(|s| unquote_token(s)),
            )
        }
    };

    Ok(ParsedRule {
        rtype,
        value,
        policy,
        flags,
        params,
        raw: raw_trim.to_string(),
    })
}

/// Validate one runtime-supplied rule against the active policy inventory.
pub fn validate_rule_line(raw: &str, policies: &BTreeSet<String>) -> Result<ParsedRule, String> {
    let rule = parse_rule_line(raw)?;
    let mut diagnostics = Vec::new();
    validate_parsed_rule(
        &rule,
        DiagnosticSite {
            line: 0,
            file: &None,
        },
        policies,
        true,
        SchemaStrictness {
            unknown_type_as_error: true,
            schema_as_error: true,
        },
        &mut diagnostics,
    );
    let errors = diagnostics
        .into_iter()
        .filter(|diagnostic| diagnostic.severity == Severity::Error)
        .map(|diagnostic| diagnostic.message)
        .collect::<Vec<_>>();
    if errors.is_empty() {
        Ok(rule)
    } else {
        Err(errors.join("; "))
    }
}

fn policy_exists(policies: &BTreeSet<String>, name: &str) -> bool {
    policies.contains(name)
}

/// Validate all `[Rule]` entries.
pub fn validate_rules(
    profile: &Profile,
    policies: &BTreeSet<String>,
    check_policies: bool,
    unknown_type_as_error: bool,
    schema_as_error: bool,
) -> (Vec<Diagnostic>, bool /* saw_final */) {
    let mut diags = Vec::new();
    let mut saw_final = false;

    for section in profile.sections_named("Rule") {
        for entry in &section.entries {
            match entry {
                Entry::List {
                    value, line, file, ..
                } => match parse_rule_line(value) {
                    Ok(rule) => {
                        if rule.rtype.eq_ignore_ascii_case("FINAL") {
                            saw_final = true;
                        }
                        validate_parsed_rule(
                            &rule,
                            DiagnosticSite { line: *line, file },
                            policies,
                            check_policies,
                            SchemaStrictness {
                                unknown_type_as_error,
                                schema_as_error,
                            },
                            &mut diags,
                        );
                    }
                    Err(msg) => {
                        diags.push(Diagnostic {
                            severity: Severity::Error,
                            message: format!("invalid rule: {msg} ({value})"),
                            line: Some(*line),
                            file: file.clone(),
                            section: Some("Rule".into()),
                        });
                    }
                },
                Entry::Include {
                    paths, line, file, ..
                } => {
                    for p in paths {
                        if p.starts_with("http://") || p.starts_with("https://") {
                            diags.push(Diagnostic {
                                severity: Severity::Info,
                                message: format!("remote include not expanded during parse: {p}"),
                                line: Some(*line),
                                file: file.clone(),
                                section: Some("Rule".into()),
                            });
                        }
                    }
                }
                _ => {}
            }
        }
    }

    (diags, saw_final)
}

fn validate_parsed_rule(
    rule: &ParsedRule,
    site: DiagnosticSite<'_>,
    policies: &BTreeSet<String>,
    check_policies: bool,
    strictness: SchemaStrictness,
    diags: &mut Vec<Diagnostic>,
) {
    let DiagnosticSite { line, file } = site;
    let SchemaStrictness {
        unknown_type_as_error,
        schema_as_error,
    } = strictness;
    let sev = |strict: bool| {
        if strict {
            Severity::Error
        } else {
            Severity::Warning
        }
    };

    let Some(schema) = lookup_rule_type(&rule.rtype) else {
        diags.push(Diagnostic {
            severity: sev(unknown_type_as_error),
            message: format!("unknown rule type `{}`", rule.rtype),
            line: Some(line),
            file: file.clone(),
            section: Some("Rule".into()),
        });
        if check_policies
            && let Some(p) = &rule.policy
            && !policy_exists(policies, p)
        {
            diags.push(Diagnostic {
                severity: Severity::Error,
                message: format!("rule references undefined policy `{p}`"),
                line: Some(line),
                file: file.clone(),
                section: Some("Rule".into()),
            });
        }
        return;
    };

    // Required fields
    match schema.arity {
        RuleArity::Final => {
            // policy optional in syntax but recommended
            if rule.policy.is_none() {
                diags.push(Diagnostic {
                    severity: Severity::Warning,
                    message: "FINAL rule without policy (defaults to ambiguous behavior)".into(),
                    line: Some(line),
                    file: file.clone(),
                    section: Some("Rule".into()),
                });
            }
        }
        RuleArity::ValuePolicy | RuleArity::SetRef | RuleArity::Logical => {
            if rule.value.as_ref().map(|s| s.is_empty()).unwrap_or(true) {
                diags.push(Diagnostic {
                    severity: sev(schema_as_error),
                    message: format!("rule `{}` missing value", schema.name),
                    line: Some(line),
                    file: file.clone(),
                    section: Some("Rule".into()),
                });
            }
            if rule.policy.is_none() {
                diags.push(Diagnostic {
                    severity: sev(schema_as_error),
                    message: format!("rule `{}` missing policy", schema.name),
                    line: Some(line),
                    file: file.clone(),
                    section: Some("Rule".into()),
                });
            }
        }
        RuleArity::PolicyOnly => {}
    }

    // Light value checks
    if let Some(val) = &rule.value {
        match schema.name {
            "IP-CIDR" | "IP-CIDR6" => {
                if !val.contains('/') {
                    diags.push(Diagnostic {
                        severity: Severity::Warning,
                        message: format!(
                            "{} value `{val}` does not look like CIDR (missing /prefix)",
                            schema.name
                        ),
                        line: Some(line),
                        file: file.clone(),
                        section: Some("Rule".into()),
                    });
                }
            }
            "IN-PORT" | "DEST-PORT" | "SRC-PORT" => {
                if !valid_port_expression(val) {
                    diags.push(Diagnostic {
                        severity: sev(schema_as_error),
                        message: format!(
                            "{} value `{val}` is not a valid port expression",
                            schema.name
                        ),
                        line: Some(line),
                        file: file.clone(),
                        section: Some("Rule".into()),
                    });
                }
            }
            "PROTOCOL" => {
                let ok = [
                    "tcp", "udp", "http", "https", "quic", "stun", "doh", "doh3", "dot", "doq",
                    "dns", "mtproto",
                ]
                .iter()
                .any(|protocol| protocol.eq_ignore_ascii_case(val));
                if !ok {
                    diags.push(Diagnostic {
                        severity: Severity::Info,
                        message: format!("PROTOCOL value `{val}` is non-standard"),
                        line: Some(line),
                        file: file.clone(),
                        section: Some("Rule".into()),
                    });
                }
            }
            "HOSTNAME-TYPE" if !matches!(val.as_str(), "IPv4" | "IPv6" | "DOMAIN" | "SIMPLE") => {
                diags.push(Diagnostic {
                    severity: sev(schema_as_error),
                    message: format!(
                        "HOSTNAME-TYPE value `{val}` must be one of IPv4, IPv6, DOMAIN, SIMPLE"
                    ),
                    line: Some(line),
                    file: file.clone(),
                    section: Some("Rule".into()),
                });
            }
            "CELLULAR-RADIO"
                if !matches!(
                    val.as_str(),
                    "GPRS"
                        | "Edge"
                        | "WCDMA"
                        | "HSDPA"
                        | "HSUPA"
                        | "CDMA1x"
                        | "CDMAEVDORev0"
                        | "CDMAEVDORevA"
                        | "CDMAEVDORevB"
                        | "eHRPD"
                        | "HRPD"
                        | "LTE"
                        | "NRNSA"
                        | "NR"
                ) =>
            {
                diags.push(Diagnostic {
                    severity: sev(schema_as_error),
                    message: format!("CELLULAR-RADIO value `{val}` is not a recognized radio type"),
                    line: Some(line),
                    file: file.clone(),
                    section: Some("Rule".into()),
                });
            }
            "CELLULAR-CARRIER"
                if val.is_empty() || !val.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                diags.push(Diagnostic {
                    severity: sev(schema_as_error),
                    message: format!("CELLULAR-CARRIER value `{val}` must contain MCC+MNC digits"),
                    line: Some(line),
                    file: file.clone(),
                    section: Some("Rule".into()),
                });
            }
            "MAC-ADDRESS" if crate::profile::normalize_mac_address(val).is_none() => {
                diags.push(Diagnostic {
                    severity: sev(schema_as_error),
                    message: format!(
                        "MAC-ADDRESS value `{val}` must contain six colon-separated hexadecimal octets"
                    ),
                    line: Some(line),
                    file: file.clone(),
                    section: Some("Rule".into()),
                });
            }
            _ => {}
        }
    }

    // Modifiers: flags
    for flag in &rule.flags {
        let known_global = is_flag_modifier(flag);
        let known_type = schema
            .modifiers
            .iter()
            .any(|m| m.eq_ignore_ascii_case(flag));
        if !known_global {
            // Unknown parameters are ignored, like unknown `key=value` parameters.
            diags.push(Diagnostic {
                severity: Severity::Warning,
                message: format!("unknown rule modifier `{flag}` is ignored"),
                line: Some(line),
                file: file.clone(),
                section: Some("Rule".into()),
            });
        } else if !known_type && flag.eq_ignore_ascii_case("no-resolve") {
            // no-resolve on pure domain rules is unusual
            if matches!(
                schema.name,
                "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-WILDCARD"
            ) {
                diags.push(Diagnostic {
                    severity: Severity::Info,
                    message: format!(
                        "`no-resolve` on {} has no effect for domain matching",
                        schema.name
                    ),
                    line: Some(line),
                    file: file.clone(),
                    section: Some("Rule".into()),
                });
            }
        }
    }

    for (key, value) in &rule.params {
        if key.eq_ignore_ascii_case("update-interval")
            && matches!(schema.name, "RULE-SET" | "DOMAIN-SET")
            && value.trim().parse::<i64>().is_err()
        {
            diags.push(Diagnostic {
                severity: sev(schema_as_error),
                message: format!(
                    "{} update-interval `{value}` must be an integer number of seconds",
                    schema.name
                ),
                line: Some(line),
                file: file.clone(),
                section: Some("Rule".into()),
            });
        } else if key.eq_ignore_ascii_case("notification-interval")
            && value.trim().parse::<u64>().is_err()
        {
            diags.push(Diagnostic {
                severity: sev(schema_as_error),
                message: "notification-interval must be a non-negative integer number of seconds"
                    .into(),
                line: Some(line),
                file: file.clone(),
                section: Some("Rule".into()),
            });
        } else if key.eq_ignore_ascii_case("always-capture") && value.trim().is_empty() {
            diags.push(Diagnostic {
                severity: sev(schema_as_error),
                message: "always-capture requires a non-empty session name".into(),
                line: Some(line),
                file: file.clone(),
                section: Some("Rule".into()),
            });
        }
    }

    if rule
        .flags
        .iter()
        .any(|flag| flag.eq_ignore_ascii_case("pre-matching"))
    {
        for unsupported in unsupported_pre_matching_types(rule) {
            diags.push(Diagnostic {
                severity: sev(schema_as_error),
                message: format!("`pre-matching` is not supported on rule type `{unsupported}`"),
                line: Some(line),
                file: file.clone(),
                section: Some("Rule".into()),
            });
        }
        if !rule.policy.as_deref().is_some_and(is_builtin_reject_policy) {
            diags.push(Diagnostic {
                severity: sev(schema_as_error),
                message: "`pre-matching` requires a REJECT-family policy".into(),
                line: Some(line),
                file: file.clone(),
                section: Some("Rule".into()),
            });
        }
    }

    // Preserve unknown key=value parameters, but report them so compatibility
    // checks do not imply runtime semantics that are not implemented.
    for (k, _) in &rule.params {
        if k.eq_ignore_ascii_case("notification-text")
            || k.eq_ignore_ascii_case("notification-interval")
        {
            continue;
        }
        if k.eq_ignore_ascii_case("update-interval")
            && matches!(schema.name, "RULE-SET" | "DOMAIN-SET")
        {
            continue;
        }
        diags.push(Diagnostic {
            severity: Severity::Warning,
            message: format!("unrecognized rule parameter `{k}=...`"),
            line: Some(line),
            file: file.clone(),
            section: Some("Rule".into()),
        });
    }

    if check_policies
        && let Some(p) = &rule.policy
        && !policy_exists(policies, p)
    {
        diags.push(Diagnostic {
            severity: Severity::Error,
            message: format!("rule references undefined policy `{p}`"),
            line: Some(line),
            file: file.clone(),
            section: Some("Rule".into()),
        });
    }
}

fn valid_parameter_key(key: &str) -> bool {
    let key = key.trim();
    !key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn valid_port_expression(value: &str) -> bool {
    let value = value.trim();
    let (operator, value) = [">=", "<=", ">", "<"]
        .into_iter()
        .find_map(|operator| {
            value
                .strip_prefix(operator)
                .map(|value| (Some(operator), value))
        })
        .unwrap_or((None, value));
    let value = value.trim();
    if let Ok(port) = value.parse::<u16>() {
        return match operator {
            Some(">") => port < u16::MAX,
            Some("<") => port > 0,
            _ => true,
        };
    }
    if operator.is_some() {
        return false;
    }
    let Some((start, end)) = value.split_once('-') else {
        return false;
    };
    start.trim().parse::<u16>().is_ok() && end.trim().parse::<u16>().is_ok()
}

/// Validate `pre-matching` after RULE-SET / DOMAIN-SET expansion so every
/// inherited child type is checked, not just the top-level set reference.
pub fn validate_expanded_pre_matching_rule(
    rule: &ParsedRule,
    line: Option<usize>,
    file: Option<PathBuf>,
) -> Vec<Diagnostic> {
    if !rule
        .flags
        .iter()
        .any(|flag| flag.eq_ignore_ascii_case("pre-matching"))
    {
        return Vec::new();
    }
    let mut diagnostics = Vec::new();
    for unsupported in unsupported_pre_matching_types(rule) {
        diagnostics.push(Diagnostic {
            severity: Severity::Error,
            message: format!("`pre-matching` set contains unsupported rule type `{unsupported}`"),
            line,
            file: file.clone(),
            section: Some("Rule".into()),
        });
    }
    if !rule.policy.as_deref().is_some_and(is_builtin_reject_policy) {
        diagnostics.push(Diagnostic {
            severity: Severity::Error,
            message: "`pre-matching` requires a REJECT-family policy".into(),
            line,
            file,
            section: Some("Rule".into()),
        });
    }
    diagnostics
}

fn unsupported_pre_matching_types(rule: &ParsedRule) -> BTreeSet<String> {
    let mut unsupported = BTreeSet::new();
    collect_unsupported_pre_matching_types(&rule.rtype, rule.value.as_deref(), 0, &mut unsupported);
    unsupported
}

fn collect_unsupported_pre_matching_types(
    rule_type: &str,
    value: Option<&str>,
    depth: usize,
    unsupported: &mut BTreeSet<String>,
) {
    if !supports_pre_matching(rule_type) {
        unsupported.insert(rule_type.to_ascii_uppercase());
    }
    if depth >= 16
        || !matches!(
            rule_type.to_ascii_uppercase().as_str(),
            "AND" | "OR" | "NOT"
        )
    {
        return;
    }
    let Some(value) = value else {
        return;
    };
    for child in split_logical_children(value) {
        let child = strip_logical_outer_parens(child);
        let Ok(parts) = split_rule_csv(child) else {
            continue;
        };
        let Some(child_type) = parts.first().copied().filter(|part| !part.is_empty()) else {
            continue;
        };
        collect_unsupported_pre_matching_types(
            child_type,
            parts.get(1).copied(),
            depth + 1,
            unsupported,
        );
    }
}

fn split_logical_children(value: &str) -> Vec<&str> {
    let value = strip_logical_outer_parens(value);
    split_rule_csv(value).unwrap_or_default()
}

fn strip_logical_outer_parens(value: &str) -> &str {
    let value = value.trim();
    if !value.starts_with('(') || !value.ends_with(')') {
        return value;
    }
    let mut depth = 0i32;
    let mut quote = None;
    let mut escaped = false;
    for (index, byte) in value.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if let Some(delimiter) = quote {
            if byte == b'\\' && delimiter == b'"' {
                escaped = true;
            } else if byte == delimiter {
                quote = None;
            }
            continue;
        }
        match byte {
            b'"' | b'\'' => quote = Some(byte),
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 && index + 1 != value.len() {
                    return value;
                }
            }
            _ => {}
        }
    }
    if depth == 0 {
        value[1..value.len() - 1].trim()
    } else {
        value
    }
}

/// Inspect SCRIPT references, including bounded nested logical rules.
pub fn referenced_rule_scripts(rule: &ParsedRule) -> Result<BTreeSet<String>, String> {
    let mut names = BTreeSet::new();
    let mut pending = vec![(rule.rtype.clone(), rule.value.clone(), 0)];
    while let Some((kind, value, depth)) = pending.pop() {
        if kind.eq_ignore_ascii_case("SCRIPT") {
            if let Some(value) = value {
                names.insert(unquote_token(&value));
            }
        } else if matches!(kind.to_ascii_uppercase().as_str(), "AND" | "OR" | "NOT") {
            if depth >= 32 {
                return Err("script reference inspection exceeds the logical nesting limit".into());
            }
            for child in split_logical_children(value.as_deref().unwrap_or("")) {
                let parts = split_rule_csv(strip_logical_outer_parens(child))?;
                if let Some(kind) = parts.first() {
                    pending.push((
                        (*kind).to_string(),
                        parts.get(1).map(|value| (*value).to_string()),
                        depth + 1,
                    ));
                }
            }
        }
    }
    Ok(names)
}

/// Collect parsed rules from profile (non-include lines only).
pub fn collect_rules(profile: &Profile) -> Vec<(ParsedRule, usize, Option<PathBuf>)> {
    let mut out = Vec::new();
    for section in profile.sections_named("Rule") {
        for entry in &section.entries {
            if let Entry::List {
                value, line, file, ..
            } = entry
                && let Ok(rule) = parse_rule_line(value)
            {
                out.push((rule, *line, file.clone()));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_rule_notification_parameters() {
        let policies = BTreeSet::from(["DIRECT".into()]);
        for interval in ["0", "300", "600"] {
            validate_rule_line(
                &format!("FINAL,DIRECT,notification-text=Matched,notification-interval={interval}"),
                &policies,
            )
            .unwrap();
        }
        for interval in ["-1", "0.5", "invalid", "18446744073709551616"] {
            assert!(
                validate_rule_line(
                    &format!(
                        "FINAL,DIRECT,notification-text=Matched,notification-interval={interval}"
                    ),
                    &policies,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn validates_unknown_database_rule_values() {
        for kind in ["GEOIP", "IP-ASN"] {
            for value in ["UNKNOWN", "unknown", "UnKnOwN"] {
                let rule = validate_rule_line(
                    &format!("{kind},{value},DIRECT,no-resolve"),
                    &BTreeSet::from(["DIRECT".into()]),
                )
                .unwrap();
                assert_eq!(rule.value.as_deref(), Some(value));
                let ruleset = parse_rule_line(&format!("{kind},{value}")).unwrap();
                assert_eq!(ruleset.value.as_deref(), Some(value));
                assert!(ruleset.policy.is_none());
            }
        }
    }

    #[test]
    fn script_references_include_nested_and_quoted_names() {
        let rule = parse_rule_line(
            "AND,((SCRIPT,\"Check, One\"),(OR,((SCRIPT,Other),(DOMAIN,example.test)))),DIRECT",
        )
        .unwrap();
        assert_eq!(
            referenced_rule_scripts(&rule).unwrap(),
            BTreeSet::from(["Check, One".into(), "Other".into()])
        );
        let mut value = "((SCRIPT,Example))".to_string();
        for _ in 0..34 {
            value = format!("((NOT,{value}))");
        }
        let mut rule = parse_rule_line("NOT,((SCRIPT,Example)),DIRECT").unwrap();
        rule.value = Some(value);
        assert!(referenced_rule_scripts(&rule).is_err());
    }

    #[test]
    fn parse_domain_suffix() {
        let r = parse_rule_line("DOMAIN-SUFFIX,example.com,Proxy").unwrap();
        assert_eq!(r.rtype, "DOMAIN-SUFFIX");
        assert_eq!(r.value.as_deref(), Some("example.com"));
        assert_eq!(r.policy.as_deref(), Some("Proxy"));
    }

    #[test]
    fn parse_domain_wildcard_with_flags() {
        let rule = parse_rule_line(
            "DOMAIN-WILDCARD,cdn[1-3]-*.example.test,REJECT,extended-matching,pre-matching",
        )
        .unwrap();
        assert_eq!(rule.rtype, "DOMAIN-WILDCARD");
        assert_eq!(rule.value.as_deref(), Some("cdn[1-3]-*.example.test"));
        assert_eq!(rule.policy.as_deref(), Some("REJECT"));
        assert!(rule.flags.iter().any(|flag| flag == "extended-matching"));
        assert!(rule.flags.iter().any(|flag| flag == "pre-matching"));
        assert!(supports_pre_matching(&rule.rtype));
    }

    #[test]
    fn parse_ip_no_resolve() {
        let r = parse_rule_line("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve").unwrap();
        assert!(r.flags.iter().any(|f| f.eq_ignore_ascii_case("no-resolve")));
        assert_eq!(r.policy.as_deref(), Some("DIRECT"));
    }

    #[test]
    fn parse_script_requires_resolve() {
        let r = parse_rule_line("SCRIPT,route-check,Proxy,requires-resolve").unwrap();
        assert_eq!(r.value.as_deref(), Some("route-check"));
        assert_eq!(r.policy.as_deref(), Some("Proxy"));
        assert!(
            r.flags
                .iter()
                .any(|flag| flag.eq_ignore_ascii_case("requires-resolve"))
        );
    }

    #[test]
    fn parse_quoted_rule_fields_with_commas_and_escapes() {
        let double =
            parse_rule_line(r#"URL-REGEX,"^https://example\.test/(a|b),?label=\"one\"",Proxy"#)
                .unwrap();
        assert_eq!(
            double.value.as_deref(),
            Some(r#"^https://example\.test/(a|b),?label="one""#)
        );
        assert_eq!(double.policy.as_deref(), Some("Proxy"));

        let single = parse_rule_line("URL-REGEX,'^https://example\\.test/a,b$',Proxy").unwrap();
        assert_eq!(
            single.value.as_deref(),
            Some(r"^https://example\.test/a,b$")
        );

        let parameter =
            parse_rule_line(r#"DOMAIN,example.test,DIRECT,notification-text="one, two""#).unwrap();
        assert_eq!(
            parameter.params,
            vec![("notification-text".into(), "one, two".into())]
        );

        let apostrophe =
            parse_rule_line("URL-REGEX,^https://example\\.test/users/alice's-page$,Proxy").unwrap();
        assert_eq!(
            apostrophe.value.as_deref(),
            Some(r"^https://example\.test/users/alice's-page$")
        );
    }

    #[test]
    fn reject_unterminated_quoted_rule_field() {
        let error = parse_rule_line(r#"URL-REGEX,"^https://example\.test/a,b$,Proxy"#)
            .expect_err("unterminated quote must fail");
        assert!(error.contains("unterminated double-quoted rule value"));
    }

    #[test]
    fn validates_port_comparison_expressions() {
        for value in ["443", "10000-20000", ">50000", "<1024", ">=49152", "<=53"] {
            assert!(
                valid_port_expression(value),
                "rejected valid expression {value}"
            );
        }
        for value in ["", ">", ">65535", "<=65536", "10-", "one"] {
            assert!(
                !valid_port_expression(value),
                "accepted invalid expression {value}"
            );
        }
    }

    #[test]
    fn validates_mac_address_values() {
        let valid = crate::profile::parse_str(
            "[Rule]\nMAC-ADDRESS,02:00:00:00:00:10,DIRECT\n",
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        let (diagnostics, _) = validate_rules(&valid, &valid.all_policy_names(), true, true, true);
        assert!(diagnostics.is_empty(), "{diagnostics:?}");

        let invalid = crate::profile::parse_str(
            "[Rule]\nMAC-ADDRESS,02:00:00:00:00,DIRECT\n",
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        let (diagnostics, _) =
            validate_rules(&invalid, &invalid.all_policy_names(), true, true, true);
        assert!(diagnostics.iter().any(|diagnostic| {
            diagnostic
                .message
                .contains("six colon-separated hexadecimal octets")
        }));
    }

    #[test]
    fn validates_hostname_type_with_exact_case() {
        for value in ["IPv4", "IPv6", "DOMAIN", "SIMPLE"] {
            let profile = crate::profile::parse_str(
                &format!("[Rule]\nHOSTNAME-TYPE,{value},DIRECT\n"),
                &crate::profile::ParseOptions::default(),
            )
            .unwrap();
            let (diagnostics, _) =
                validate_rules(&profile, &profile.all_policy_names(), true, true, true);
            assert!(diagnostics.is_empty(), "rejected {value}: {diagnostics:?}");
        }

        for value in ["IPV4", "ipv6", "domain", "simple", "HOST"] {
            let profile = crate::profile::parse_str(
                &format!("[Rule]\nHOSTNAME-TYPE,{value},DIRECT\n"),
                &crate::profile::ParseOptions::default(),
            )
            .unwrap();
            let (diagnostics, _) =
                validate_rules(&profile, &profile.all_policy_names(), true, true, true);
            assert!(
                diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.message.contains("must be one of")),
                "accepted {value}"
            );
        }
    }

    #[test]
    fn accepts_quic_and_stun_protocol_values() {
        for value in ["QUIC", "STUN", "UDP"] {
            let profile = crate::profile::parse_str(
                &format!("[Rule]\nPROTOCOL,{value},DIRECT\n"),
                &crate::profile::ParseOptions::default(),
            )
            .unwrap();
            let (diagnostics, _) =
                validate_rules(&profile, &profile.all_policy_names(), true, true, true);
            assert!(diagnostics.is_empty(), "rejected {value}: {diagnostics:?}");
        }
    }

    #[test]
    fn validates_cellular_rule_values() {
        let profile = crate::profile::parse_str(
            "[Rule]\nCELLULAR-RADIO,LTE,DIRECT\nCELLULAR-RADIO,Edge,DIRECT\nCELLULAR-CARRIER,310260,DIRECT\n",
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        let (diagnostics, _) =
            validate_rules(&profile, &profile.all_policy_names(), true, true, true);
        assert!(diagnostics.is_empty(), "{diagnostics:?}");

        let invalid = crate::profile::parse_str(
            "[Rule]\nCELLULAR-RADIO,lte,DIRECT\nCELLULAR-CARRIER,carrier,DIRECT\n",
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        let (diagnostics, _) =
            validate_rules(&invalid, &invalid.all_policy_names(), true, true, true);
        assert_eq!(
            diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.severity == Severity::Error)
                .count(),
            2
        );
    }

    #[test]
    fn validates_remote_set_update_intervals() {
        let profile = crate::profile::parse_str(
            "[Rule]\n\
             RULE-SET,https://sets.example.test/rules.list,DIRECT,update-interval=60\n\
             DOMAIN-SET,https://sets.example.test/domains.list,DIRECT,update-interval=-1\n",
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        let (diagnostics, _) =
            validate_rules(&profile, &profile.all_policy_names(), true, true, true);
        assert!(diagnostics.is_empty(), "{diagnostics:?}");

        let invalid = crate::profile::parse_str(
            "[Rule]\n\
             RULE-SET,https://sets.example.test/rules.list,DIRECT,update-interval=daily\n",
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        let (diagnostics, _) =
            validate_rules(&invalid, &invalid.all_policy_names(), true, true, true);
        assert!(diagnostics.iter().any(|diagnostic| {
            diagnostic.severity == Severity::Error
                && diagnostic.message.contains("must be an integer")
        }));
    }

    #[test]
    fn parse_builtin_ruleset_references() {
        let system = parse_rule_line("RULE-SET,SYSTEM,DIRECT").unwrap();
        assert_eq!(system.rtype, "RULE-SET");
        assert_eq!(system.value.as_deref(), Some("SYSTEM"));
        assert_eq!(system.policy.as_deref(), Some("DIRECT"));

        let lan = parse_rule_line("RULE-SET,lan,Private,no-resolve").unwrap();
        assert_eq!(lan.value.as_deref(), Some("lan"));
        assert_eq!(lan.policy.as_deref(), Some("Private"));
        assert!(
            lan.flags
                .iter()
                .any(|flag| flag.eq_ignore_ascii_case("no-resolve"))
        );
    }

    #[test]
    fn parse_final() {
        let r = parse_rule_line("FINAL,Proxy").unwrap();
        assert_eq!(r.rtype, "FINAL");
        assert_eq!(r.policy.as_deref(), Some("Proxy"));
    }

    #[test]
    fn parse_final_dns_failed() {
        let r = parse_rule_line("FINAL,Proxy,dns-failed").unwrap();
        assert_eq!(r.policy.as_deref(), Some("Proxy"));
        assert!(r.flags.iter().any(|f| f.eq_ignore_ascii_case("dns-failed")));
    }

    #[test]
    fn fields_after_the_policy_are_parameters() {
        let rule =
            parse_rule_line("DOMAIN,a.example.test,Proxy,extended-routing,no-resolve").unwrap();
        assert_eq!(rule.value.as_deref(), Some("a.example.test"));
        assert_eq!(rule.policy.as_deref(), Some("Proxy"));
        assert_eq!(rule.flags, ["no-resolve", "extended-routing"]);

        let logical =
            parse_rule_line("AND,((DOMAIN,a.example.test),(DEST-PORT,443)),Proxy,mock-unknown")
                .unwrap();
        assert_eq!(
            logical.value.as_deref(),
            Some("((DOMAIN,a.example.test),(DEST-PORT,443))")
        );
        assert_eq!(logical.policy.as_deref(), Some("Proxy"));
        assert_eq!(logical.flags, ["mock-unknown"]);

        let last = parse_rule_line("FINAL,Proxy,mock-unknown,dns-failed").unwrap();
        assert_eq!(last.policy.as_deref(), Some("Proxy"));
        assert_eq!(last.flags, ["dns-failed", "mock-unknown"]);

        // Unknown parameters are ignored with a warning, even under strict schema checks.
        let policies = BTreeSet::from(["Proxy".to_string()]);
        let rule =
            validate_rule_line("DOMAIN,a.example.test,Proxy,extended-routing", &policies).unwrap();
        assert_eq!(rule.policy.as_deref(), Some("Proxy"));
        let mut diagnostics = Vec::new();
        validate_parsed_rule(
            &rule,
            DiagnosticSite {
                line: 1,
                file: &None,
            },
            &policies,
            true,
            SchemaStrictness {
                unknown_type_as_error: true,
                schema_as_error: true,
            },
            &mut diagnostics,
        );
        assert!(diagnostics.iter().any(|diagnostic| {
            diagnostic.severity == Severity::Warning
                && diagnostic.message.contains("`extended-routing` is ignored")
        }));
    }

    #[test]
    fn parse_pre_matching_flag() {
        let r = parse_rule_line("IP-CIDR,10.0.0.0/8,REJECT-DROP,pre-matching,no-resolve").unwrap();
        assert_eq!(r.policy.as_deref(), Some("REJECT-DROP"));
        assert!(
            r.flags
                .iter()
                .any(|f| f.eq_ignore_ascii_case("pre-matching"))
        );
        assert!(r.flags.iter().any(|f| f.eq_ignore_ascii_case("no-resolve")));
    }

    #[test]
    fn parse_quoted_policy_name() {
        let r = parse_rule_line(r#"DOMAIN,example.com,"🇭🇰 OIXC""#).unwrap();
        assert_eq!(r.policy.as_deref(), Some("🇭🇰 OIXC"));
    }

    #[test]
    fn parse_reject_no_drop() {
        let r = parse_rule_line("AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT-NO-DROP").unwrap();
        assert_eq!(r.policy.as_deref(), Some("REJECT-NO-DROP"));
    }

    #[test]
    fn parse_logical() {
        let r =
            parse_rule_line("AND,((SRC-IP,192.168.1.110), (DOMAIN, example.com)),DIRECT").unwrap();
        assert_eq!(r.rtype, "AND");
        assert_eq!(r.policy.as_deref(), Some("DIRECT"));
        assert!(r.value.as_ref().unwrap().contains("SRC-IP"));
    }

    #[test]
    fn pre_matching_rejects_unsupported_types_and_non_reject_policies() {
        let profile = crate::profile::parse_str(
            "[Rule]\nPROTOCOL,TCP,REJECT,pre-matching\nDOMAIN,blocked.example.test,DIRECT,pre-matching\nFINAL,DIRECT\n",
            &crate::profile::ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let policies = profile.all_policy_names();
        let (diagnostics, _) = validate_rules(&profile, &policies, true, true, true);
        assert!(
            diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message.contains("not supported on rule type"))
        );
        assert!(
            diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message.contains("requires a REJECT-family"))
        );
    }

    #[test]
    fn pre_matching_rejects_unsupported_nested_logical_types() {
        let profile = crate::profile::parse_str(
            "[Rule]\n\
             AND,((DOMAIN,blocked.example.test),(OR,((DEST-PORT,443),(PROTOCOL,TCP)))),REJECT,pre-matching\n\
             FINAL,DIRECT\n",
            &crate::profile::ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let policies = profile.all_policy_names();
        let (diagnostics, _) = validate_rules(&profile, &policies, true, true, true);
        assert!(diagnostics.iter().any(|diagnostic| {
            diagnostic.severity == Severity::Error
                && diagnostic
                    .message
                    .contains("not supported on rule type `PROTOCOL`")
        }));
    }
}
