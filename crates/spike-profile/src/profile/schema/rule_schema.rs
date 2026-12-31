//! `[Rule]` line schema: types, arity, and modifiers.
//!
//! Sources: https://manual.nssurge.com/rule.html and subpages.
//! GEOIP/IP-ASN values also accept case-insensitive UNKNOWN for empty database results.

use crate::profile::ast::{Entry, Profile, is_builtin_reject_policy};
use crate::profile::diag::{Diagnostic, DiagnosticSite, SchemaStrictness, Severity};
use std::borrow::Cow;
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

impl RuleTypeSchema {
    const fn new(name: &'static str, arity: RuleArity, modifiers: &'static [&'static str]) -> Self {
        Self {
            name,
            arity,
            modifiers,
        }
    }

    const fn value_policy(name: &'static str, modifiers: &'static [&'static str]) -> Self {
        Self::new(name, RuleArity::ValuePolicy, modifiers)
    }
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
    RuleTypeSchema::value_policy("DOMAIN", &["extended-matching"]),
    RuleTypeSchema::value_policy("DOMAIN-SUFFIX", &["extended-matching"]),
    RuleTypeSchema::value_policy("DOMAIN-KEYWORD", &["extended-matching"]),
    RuleTypeSchema::value_policy("DOMAIN-WILDCARD", &["extended-matching"]),
    RuleTypeSchema::value_policy("DOMAIN-REGEX", &["extended-matching"]),
    // GEOSITE,CATEGORY[@ATTRIBUTE...],POLICY — a category of the
    // `geosite-url` database, expanded into domain rules.
    RuleTypeSchema::value_policy("GEOSITE", &["extended-matching"]),
    RuleTypeSchema::new(
        "DOMAIN-SET",
        RuleArity::SetRef,
        &["extended-matching", "no-resolve"],
    ),
    RuleTypeSchema::value_policy("IP-CIDR", &["no-resolve"]),
    RuleTypeSchema::value_policy("IP-CIDR6", &["no-resolve"]),
    RuleTypeSchema::value_policy("GEOIP", &["no-resolve"]),
    RuleTypeSchema::value_policy("IP-ASN", &["no-resolve"]),
    RuleTypeSchema::value_policy("USER-AGENT", &[]),
    RuleTypeSchema::value_policy("URL-REGEX", &["extended-matching"]),
    RuleTypeSchema::value_policy("PROCESS-NAME", &["include-children"]),
    RuleTypeSchema::value_policy("PROCESS-PATH", &[]),
    RuleTypeSchema::value_policy("PROCESS-CGROUP", &[]),
    RuleTypeSchema::value_policy("MAC-ADDRESS", &[]),
    RuleTypeSchema::value_policy("DEVICE-NAME", &[]),
    RuleTypeSchema::value_policy("SRC-IP", &[]),
    RuleTypeSchema::value_policy("SRC-PORT", &[]),
    RuleTypeSchema::value_policy("IN-PORT", &[]),
    RuleTypeSchema::value_policy("DEST-PORT", &[]),
    RuleTypeSchema::value_policy("PROTOCOL", &[]),
    RuleTypeSchema::value_policy("HOSTNAME-TYPE", &[]),
    RuleTypeSchema::value_policy("CELLULAR-RADIO", &[]),
    RuleTypeSchema::value_policy("CELLULAR-CARRIER", &[]),
    RuleTypeSchema::value_policy("SUBNET", &[]),
    RuleTypeSchema::value_policy("SCRIPT", &["requires-resolve"]),
    RuleTypeSchema::new(
        "RULE-SET",
        RuleArity::SetRef,
        &["no-resolve", "extended-matching"],
    ),
    RuleTypeSchema::new("AND", RuleArity::Logical, &[]),
    RuleTypeSchema::new("OR", RuleArity::Logical, &[]),
    RuleTypeSchema::new("NOT", RuleArity::Logical, &[]),
    // SUB-RULE,(CONDITION),LIST — the policy field names a `[Sub Rule LIST]`.
    RuleTypeSchema::new("SUB-RULE", RuleArity::Logical, &[]),
    RuleTypeSchema::new("FINAL", RuleArity::Final, &["dns-failed"]),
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
    "DOMAIN-REGEX",
    "GEOSITE",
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

/// Position of the first byte in `"`..=`,`, the range holding every byte that
/// `split_rule_csv` acts on outside quotes. Rule lines are mostly names and
/// addresses without such bytes, so eight are tested at a time.
fn find_rule_delimiter(bytes: &[u8]) -> Option<usize> {
    const ONES: u64 = u64::MAX / 0xff;
    const HIGH_BITS: u64 = ONES << 7;
    let (words, tail) = bytes.as_chunks::<8>();
    for (index, word) in words.iter().enumerate() {
        let word = u64::from_le_bytes(*word);
        // With the high bits cleared the sums cannot carry into the next byte.
        let low_bits = word & !HIGH_BITS;
        let from_first = low_bits + ONES * (0x80 - b'"' as u64);
        let past_last = low_bits + ONES * (0x7f - b',' as u64);
        let found = from_first & !past_last & !word & HIGH_BITS;
        if found != 0 {
            return Some(index * 8 + found.trailing_zeros() as usize / 8);
        }
    }
    tail.iter()
        .position(|byte| (b'"'..=b',').contains(byte))
        .map(|index| words.len() * 8 + index)
}

/// Position just past the quote closing a field whose content starts at `from`.
fn quoted_field_end(bytes: &[u8], from: usize, delimiter: u8) -> Option<usize> {
    let mut at = from;
    while let Some(&byte) = bytes.get(at) {
        at += 1;
        if byte == delimiter {
            return Some(at);
        }
        if byte == b'\\' && delimiter == b'"' {
            at += 1;
        }
    }
    None
}

/// Split on commas outside parentheses and quoted fields.
pub fn split_rule_csv(value: &str) -> Result<Vec<&str>, String> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut depth = 0i32;
    let bytes = value.as_bytes();
    let mut next = 0;
    while let Some(offset) = find_rule_delimiter(&bytes[next..]) {
        let i = next + offset;
        next = i + 1;
        match bytes[i] {
            delimiter @ (b'"' | b'\'')
                if {
                    let prefix = value[start..i].trim();
                    prefix.is_empty() || prefix.ends_with('=')
                } =>
            {
                next = quoted_field_end(bytes, next, delimiter).ok_or_else(|| {
                    format!(
                        "unterminated {}-quoted rule value",
                        if delimiter == b'"' {
                            "double"
                        } else {
                            "single"
                        }
                    )
                })?;
            }
            b'(' => depth += 1,
            b')' => depth -= 1,
            b',' if depth == 0 => {
                out.push(value[start..i].trim());
                start = next;
            }
            _ => {}
        }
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
        let port_comparison = matches!(part.trim().as_bytes(), [b'>', b'=', ..] | [b'<', b'=', ..])
            && matches!(
                rtype.to_ascii_uppercase().as_str(),
                "SRC-PORT" | "IN-PORT" | "DEST-PORT"
            );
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
        "Rule",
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

/// Validate all `[Rule]` and `[Sub Rule NAME]` entries. Only a `[Rule]`
/// FINAL counts as the profile's final rule.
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
                            "Rule",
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
                        diags.push(Diagnostic::error(
                            format!("invalid rule: {msg} ({value})"),
                            Some(*line),
                            file.clone(),
                            Some("Rule"),
                        ));
                    }
                },
                Entry::Include {
                    paths, line, file, ..
                } => {
                    for p in paths {
                        if p.starts_with("http://") || p.starts_with("https://") {
                            diags.push(Diagnostic::info(
                                format!("remote include not expanded during parse: {p}"),
                                Some(*line),
                                file.clone(),
                                Some("Rule"),
                            ));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let strictness = SchemaStrictness {
        unknown_type_as_error,
        schema_as_error,
    };
    validate_sub_rule_sections(profile, policies, check_policies, strictness, &mut diags);

    (diags, saw_final)
}

/// Validate the rules of every `[Sub Rule NAME]` list. A list is only entered
/// through `SUB-RULE`, so its rules cannot run before DNS resolution.
fn validate_sub_rule_sections(
    profile: &Profile,
    policies: &BTreeSet<String>,
    check_policies: bool,
    strictness: SchemaStrictness,
    diags: &mut Vec<Diagnostic>,
) {
    let mut names = BTreeSet::new();
    for section in profile.sections_named("Sub Rule") {
        let name = section.arg.as_deref().unwrap_or("").trim();
        if name.is_empty() {
            diags.push(Diagnostic::error(
                "[Sub Rule] section requires a list name, as in [Sub Rule NAME]",
                Some(section.line),
                section.file.clone(),
                Some("Sub Rule"),
            ));
        } else if !names.insert(name.to_ascii_lowercase()) {
            diags.push(Diagnostic::error(
                format!("sub-rule list `{name}` is declared more than once"),
                Some(section.line),
                section.file.clone(),
                Some("Sub Rule"),
            ));
        }
        for entry in &section.entries {
            let Entry::List {
                value, line, file, ..
            } = entry
            else {
                continue;
            };
            let site = DiagnosticSite { line: *line, file };
            let rule = match parse_rule_line(value) {
                Ok(rule) => rule,
                Err(msg) => {
                    diags.push(site.diag(
                        Severity::Error,
                        "Sub Rule",
                        format!("invalid rule: {msg} ({value})"),
                    ));
                    continue;
                }
            };
            if rule
                .flags
                .iter()
                .any(|flag| flag.eq_ignore_ascii_case("pre-matching"))
            {
                diags.push(site.diag(
                    Severity::Error,
                    "Sub Rule",
                    "`pre-matching` is not supported in sub-rule lists",
                ));
            }
            validate_parsed_rule(
                &rule,
                site,
                "Sub Rule",
                policies,
                check_policies,
                strictness,
                diags,
            );
        }
    }
}

/// The condition of a `SUB-RULE` line, parsed as a rule, or why it is not
/// one parenthesized rule that can be evaluated on its own.
pub(crate) fn sub_rule_condition(rule: &ParsedRule) -> Result<ParsedRule, String> {
    let value = rule.value.as_deref().unwrap_or("").trim();
    let inner = strip_logical_outer_parens(value);
    if inner.len() == value.len() || inner.is_empty() {
        return Err(format!(
            "SUB-RULE condition `{value}` must be one rule in parentheses, as in (DOMAIN-SUFFIX,example.test)"
        ));
    }
    let parts = split_rule_csv(inner)?;
    let kind = parts.first().copied().unwrap_or_default();
    if matches!(
        kind.to_ascii_uppercase().as_str(),
        "RULE-SET" | "DOMAIN-SET" | "GEOSITE" | "FINAL" | "MATCH" | "SUB-RULE"
    ) {
        return Err(format!("SUB-RULE condition cannot be a {kind} rule"));
    }
    // A condition has no policy of its own; give it one so it parses as a rule.
    let mut condition = parse_rule_line(&format!("{inner},DIRECT"))?;
    condition.policy = None;
    condition.raw = inner.to_string();
    Ok(condition)
}

fn validate_parsed_rule(
    rule: &ParsedRule,
    site: DiagnosticSite<'_>,
    section: &str,
    policies: &BTreeSet<String>,
    check_policies: bool,
    strictness: SchemaStrictness,
    diags: &mut Vec<Diagnostic>,
) {
    let SchemaStrictness {
        unknown_type_as_error,
        schema_as_error,
    } = strictness;
    let schema_sev = SchemaStrictness::severity(schema_as_error);
    let push = |diags: &mut Vec<Diagnostic>, severity: Severity, message: String| {
        diags.push(site.diag(severity, section, message));
    };

    let Some(schema) = lookup_rule_type(&rule.rtype) else {
        push(
            diags,
            SchemaStrictness::severity(unknown_type_as_error),
            format!("unknown rule type `{}`", rule.rtype),
        );
        if check_policies
            && let Some(p) = &rule.policy
            && !policy_exists(policies, p)
        {
            push(
                diags,
                Severity::Error,
                format!("rule references undefined policy `{p}`"),
            );
        }
        return;
    };

    if schema.name == "SUB-RULE" {
        validate_sub_rule_line(rule, site, section, policies, strictness, diags);
        return;
    }

    // Required fields
    match schema.arity {
        RuleArity::Final => {
            // policy optional in syntax but recommended
            if rule.policy.is_none() {
                push(
                    diags,
                    Severity::Warning,
                    "FINAL rule without policy (defaults to ambiguous behavior)".into(),
                );
            }
        }
        RuleArity::ValuePolicy | RuleArity::SetRef | RuleArity::Logical => {
            if rule.value.as_ref().map(|s| s.is_empty()).unwrap_or(true) {
                push(
                    diags,
                    schema_sev,
                    format!("rule `{}` missing value", schema.name),
                );
            }
            if rule.policy.is_none() {
                push(
                    diags,
                    schema_sev,
                    format!("rule `{}` missing policy", schema.name),
                );
            }
        }
        RuleArity::PolicyOnly => {}
    }

    // Light value checks
    if let Some(val) = &rule.value {
        match schema.name {
            "IP-CIDR" | "IP-CIDR6" => {
                if !val.contains('/') {
                    push(
                        diags,
                        Severity::Warning,
                        format!(
                            "{} value `{val}` does not look like CIDR (missing /prefix)",
                            schema.name
                        ),
                    );
                }
            }
            "IN-PORT" | "DEST-PORT" | "SRC-PORT" => {
                if !valid_port_expression(val) {
                    push(
                        diags,
                        schema_sev,
                        format!(
                            "{} value `{val}` is not a valid port expression",
                            schema.name
                        ),
                    );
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
                    push(
                        diags,
                        Severity::Info,
                        format!("PROTOCOL value `{val}` is non-standard"),
                    );
                }
            }
            "HOSTNAME-TYPE" if !matches!(val.as_str(), "IPv4" | "IPv6" | "DOMAIN" | "SIMPLE") => {
                push(
                    diags,
                    schema_sev,
                    format!(
                        "HOSTNAME-TYPE value `{val}` must be one of IPv4, IPv6, DOMAIN, SIMPLE"
                    ),
                );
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
                push(
                    diags,
                    schema_sev,
                    format!("CELLULAR-RADIO value `{val}` is not a recognized radio type"),
                );
            }
            "CELLULAR-CARRIER"
                if val.is_empty() || !val.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                push(
                    diags,
                    schema_sev,
                    format!("CELLULAR-CARRIER value `{val}` must contain MCC+MNC digits"),
                );
            }
            "MAC-ADDRESS" if crate::profile::normalize_mac_address(val).is_none() => {
                push(
                    diags,
                    schema_sev,
                    format!(
                        "MAC-ADDRESS value `{val}` must contain six colon-separated hexadecimal octets"
                    ),
                );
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
            push(
                diags,
                Severity::Warning,
                format!("unknown rule modifier `{flag}` is ignored"),
            );
        } else if !known_type && flag.eq_ignore_ascii_case("no-resolve") {
            // no-resolve on pure domain rules is unusual
            if matches!(
                schema.name,
                "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-WILDCARD" | "DOMAIN-REGEX"
            ) {
                push(
                    diags,
                    Severity::Info,
                    format!(
                        "`no-resolve` on {} has no effect for domain matching",
                        schema.name
                    ),
                );
            }
        }
    }

    for (key, value) in &rule.params {
        if key.eq_ignore_ascii_case("update-interval")
            && matches!(schema.name, "RULE-SET" | "DOMAIN-SET")
            && value.trim().parse::<i64>().is_err()
        {
            push(
                diags,
                schema_sev,
                format!(
                    "{} update-interval `{value}` must be an integer number of seconds",
                    schema.name
                ),
            );
        } else if key.eq_ignore_ascii_case("payload-format")
            && schema.name == "RULE-SET"
            && !value.trim().eq_ignore_ascii_case("text")
        {
            push(
                diags,
                schema_sev,
                format!("RULE-SET payload-format `{value}` must be `text`"),
            );
        } else if key.eq_ignore_ascii_case("notification-interval")
            && value.trim().parse::<u64>().is_err()
        {
            push(
                diags,
                schema_sev,
                "notification-interval must be a non-negative integer number of seconds".into(),
            );
        } else if key.eq_ignore_ascii_case("always-capture") && value.trim().is_empty() {
            push(
                diags,
                schema_sev,
                "always-capture requires a non-empty session name".into(),
            );
        }
    }

    for message in invalid_patterns(rule) {
        push(diags, Severity::Error, message);
    }

    if rule
        .flags
        .iter()
        .any(|flag| flag.eq_ignore_ascii_case("pre-matching"))
    {
        for unsupported in unsupported_pre_matching_types(rule) {
            push(
                diags,
                schema_sev,
                format!("`pre-matching` is not supported on rule type `{unsupported}`"),
            );
        }
        if !rule.policy.as_deref().is_some_and(is_builtin_reject_policy) {
            push(
                diags,
                schema_sev,
                "`pre-matching` requires a REJECT-family policy".into(),
            );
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
        if k.eq_ignore_ascii_case("payload-format") && schema.name == "RULE-SET" {
            continue;
        }
        push(
            diags,
            Severity::Warning,
            format!("unrecognized rule parameter `{k}=...`"),
        );
    }

    if check_policies
        && let Some(p) = &rule.policy
        && !policy_exists(policies, p)
    {
        push(
            diags,
            Severity::Error,
            format!("rule references undefined policy `{p}`"),
        );
    }
}

/// Check a `SUB-RULE` line: its condition is validated as a rule without a
/// policy, and its policy field names a list rather than a policy.
fn validate_sub_rule_line(
    rule: &ParsedRule,
    site: DiagnosticSite<'_>,
    section: &str,
    policies: &BTreeSet<String>,
    strictness: SchemaStrictness,
    diags: &mut Vec<Diagnostic>,
) {
    let schema_sev = SchemaStrictness::severity(strictness.schema_as_error);
    if rule
        .policy
        .as_deref()
        .is_none_or(|name| name.trim().is_empty())
    {
        diags.push(site.diag(
            schema_sev,
            section,
            "SUB-RULE requires the name of a [Sub Rule NAME] list",
        ));
    }
    for flag in &rule.flags {
        diags.push(site.diag(
            Severity::Warning,
            section,
            format!("SUB-RULE does not take modifier `{flag}`; it is ignored"),
        ));
    }
    for (key, _) in &rule.params {
        diags.push(site.diag(
            Severity::Warning,
            section,
            format!("unrecognized rule parameter `{key}=...`"),
        ));
    }
    match sub_rule_condition(rule) {
        Ok(mut condition) => {
            // A condition has no policy; a placeholder keeps the arity check quiet.
            condition.policy = Some("DIRECT".into());
            validate_parsed_rule(
                &condition, site, section, policies, false, strictness, diags,
            );
        }
        Err(message) => diags.push(site.diag(Severity::Error, section, message)),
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
        diagnostics.push(Diagnostic::error(
            format!("`pre-matching` set contains unsupported rule type `{unsupported}`"),
            line,
            file.clone(),
            Some("Rule"),
        ));
    }
    if !rule.policy.as_deref().is_some_and(is_builtin_reject_policy) {
        diagnostics.push(Diagnostic::error(
            "`pre-matching` requires a REJECT-family policy",
            line,
            file,
            Some("Rule"),
        ));
    }
    diagnostics
}

/// Why the pattern of a `DOMAIN-REGEX` rule cannot be compiled, if it cannot.
pub fn domain_regex_error(pattern: &str) -> Option<String> {
    let error = regex::Regex::new(pattern).err()?.to_string();
    // Syntax errors span several lines and end with the reason.
    let reason = error.lines().last().unwrap_or_default();
    let reason = reason.trim().trim_start_matches("error: ");
    Some(format!(
        "DOMAIN-REGEX pattern `{pattern}` is not a valid regular expression: {reason}"
    ))
}

/// The category and attributes of a `GEOSITE` value written as
/// `CATEGORY[@ATTRIBUTE...]`, lowercased. Empty attributes are dropped.
pub fn geosite_category(value: &str) -> Result<(String, Vec<String>), String> {
    let value = value.trim();
    if value.starts_with('!') {
        return Err(format!(
            "GEOSITE `{value}`: negated categories are not supported"
        ));
    }
    let mut parts = value.split('@');
    let category = parts.next().unwrap_or_default().trim().to_ascii_lowercase();
    if category.is_empty() {
        return Err(format!("GEOSITE `{value}` has no category"));
    }
    let attributes = parts
        .map(|attribute| attribute.trim().to_ascii_lowercase())
        .filter(|attribute| !attribute.is_empty())
        .collect();
    Ok((category, attributes))
}

/// A rule value as written in a rule line: quoted when it holds a character
/// that would split it into fields or read as a parameter.
pub fn quote_rule_value(value: &str) -> Cow<'_, str> {
    if !value.contains([',', '(', ')', '=', '"', '\'']) && !is_flag_modifier(value) {
        Cow::Borrowed(value)
    } else if !value.contains('\'') {
        Cow::Owned(format!("'{value}'"))
    } else {
        let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
        Cow::Owned(format!("\"{escaped}\""))
    }
}

/// Patterns in a rule, including the rules nested in `AND`, `OR` and `NOT`,
/// that cannot be compiled and would never match.
pub fn invalid_patterns(rule: &ParsedRule) -> Vec<String> {
    let mut messages = Vec::new();
    collect_invalid_patterns(&rule.rtype, rule.value.as_deref(), 0, &mut messages);
    messages
}

fn collect_invalid_patterns(
    rule_type: &str,
    value: Option<&str>,
    depth: usize,
    messages: &mut Vec<String>,
) {
    let Some(value) = value else {
        return;
    };
    let is_type = |name: &str| rule_type.eq_ignore_ascii_case(name);
    if is_type("DOMAIN-REGEX") {
        messages.extend(domain_regex_error(value));
        return;
    }
    if is_type("GEOSITE") {
        if depth > 0 {
            messages.push("GEOSITE cannot be used inside AND, OR or NOT".into());
        } else if let Err(message) = geosite_category(value) {
            messages.push(message);
        }
        return;
    }
    if depth >= 16 || !["AND", "OR", "NOT"].into_iter().any(is_type) {
        return;
    }
    for child in split_logical_children(value) {
        let Ok(parts) = split_rule_csv(strip_logical_outer_parens(child)) else {
            continue;
        };
        if let Some(child_type) = parts.first().copied().filter(|part| !part.is_empty()) {
            let child_value = parts.get(1).map(|value| unquote_token(value));
            collect_invalid_patterns(child_type, child_value.as_deref(), depth + 1, messages);
        }
    }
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
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    #[test]
    fn delimiter_scan_finds_every_byte_in_range_at_every_offset() {
        for byte in 0..=u8::MAX {
            for offset in 0..20 {
                for tail in 0..10 {
                    let mut bytes = vec![b'a'; offset];
                    bytes.push(byte);
                    bytes.resize(offset + 1 + tail, 0xff);
                    let expected = (b'"'..=b',').contains(&byte).then_some(offset);
                    assert_eq!(find_rule_delimiter(&bytes), expected, "{bytes:?}");
                }
            }
        }
    }

    /// The split as one state machine over single bytes.
    fn split_rule_csv_bytewise(value: &str) -> Option<Vec<&str>> {
        let mut out = Vec::new();
        let (mut start, mut depth, mut quote, mut escaped) = (0, 0, None, false);
        for (i, byte) in value.bytes().enumerate() {
            if escaped {
                escaped = false;
            } else if let Some(delimiter) = quote {
                escaped = byte == b'\\' && delimiter == b'"';
                if byte == delimiter {
                    quote = None;
                }
            } else {
                match byte {
                    b'"' | b'\'' => {
                        let prefix = value[start..i].trim();
                        if prefix.is_empty() || prefix.ends_with('=') {
                            quote = Some(byte);
                        }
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
        }
        out.push(value[start..].trim());
        quote.is_none().then_some(out)
    }

    #[test]
    fn csv_split_matches_the_bytewise_state_machine() {
        const PIECES: [&str; 16] = [
            ",",
            ",",
            "(",
            ")",
            "\"",
            "\"",
            "'",
            "\\",
            "=",
            " ",
            "#",
            "*",
            "a",
            "é",
            "example",
            "192.0.2.0/24",
        ];
        let mut rng = StdRng::seed_from_u64(1);
        let mut unterminated = 0;
        for _ in 0..100_000 {
            let value: String = (0..rng.random_range(0..16))
                .map(|_| PIECES[rng.random_range(0..PIECES.len())])
                .collect();
            let expected = split_rule_csv_bytewise(&value);
            unterminated += usize::from(expected.is_none());
            assert_eq!(split_rule_csv(&value).ok(), expected, "{value:?}");
        }
        assert!((1_000..99_000).contains(&unterminated));
    }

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
    fn domain_regex_patterns_must_compile() {
        let policies = BTreeSet::from(["Proxy".to_string(), "REJECT".to_string()]);
        let rule = validate_rule_line(
            r"DOMAIN-REGEX,'^(www|api)\.example\.test$',Proxy,extended-matching",
            &policies,
        )
        .unwrap();
        assert_eq!(rule.value.as_deref(), Some(r"^(www|api)\.example\.test$"));
        assert!(
            validate_rule_line(
                r"DOMAIN-REGEX,^blocked\.example\.test$,REJECT,pre-matching",
                &policies
            )
            .is_ok()
        );
        for (line, pattern) in [
            ("DOMAIN-REGEX,(?<=a)b,Proxy", "(?<=a)b"),
            (
                "AND,((DEST-PORT,443),(NOT,((DOMAIN-REGEX,^[unclosed)))),Proxy",
                "^[unclosed",
            ),
        ] {
            let error = validate_rule_line(line, &policies).unwrap_err();
            assert!(
                error.starts_with(&format!(
                    "DOMAIN-REGEX pattern `{pattern}` is not a valid regular expression: "
                )),
                "{error}"
            );
            assert!(!error.contains('\n'), "{error}");
        }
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
    fn validates_rule_set_payload_formats() {
        let profile = crate::profile::parse_str(
            "[Rule]\n\
             RULE-SET,https://sets.example.test/rules.list,DIRECT,update-interval=60,payload-format=text\n\
             RULE-SET,rules.list,DIRECT,payload-format=TEXT\n",
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        let (diagnostics, _) =
            validate_rules(&profile, &profile.all_policy_names(), true, true, true);
        assert!(diagnostics.is_empty(), "{diagnostics:?}");

        let invalid = crate::profile::parse_str(
            "[Rule]\n\
             RULE-SET,rules.list,DIRECT,payload-format=mrs\n\
             DOMAIN-SET,domains.list,DIRECT,payload-format=text\n",
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        let (diagnostics, _) =
            validate_rules(&invalid, &invalid.all_policy_names(), true, true, true);
        let messages: Vec<_> = diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.severity, diagnostic.message.as_str()))
            .collect();
        assert_eq!(
            messages,
            [
                (
                    Severity::Error,
                    "RULE-SET payload-format `mrs` must be `text`"
                ),
                (
                    Severity::Warning,
                    "unrecognized rule parameter `payload-format=...`"
                ),
            ]
        );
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
            "Rule",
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
        let profile = crate::profile::parse_physical_str(
            "[Rule]\nPROTOCOL,TCP,REJECT,pre-matching\nDOMAIN,blocked.example.test,DIRECT,pre-matching\nFINAL,DIRECT\n",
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
        let profile = crate::profile::parse_physical_str(
            "[Rule]\n\
             AND,((DOMAIN,blocked.example.test),(OR,((DEST-PORT,443),(PROTOCOL,TCP)))),REJECT,pre-matching\n\
             FINAL,DIRECT\n",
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

    #[test]
    fn sub_rule_lines_and_lists_are_validated() {
        let profile = crate::profile::parse_physical_str(
            "[Proxy]\n\
             Proxy = direct\n\
             [Sub Rule media]\n\
             DOMAIN,a.example.test,Missing\n\
             DOMAIN,b.example.test,REJECT,pre-matching\n\
             FINAL,Proxy\n\
             [Sub Rule]\n\
             DOMAIN,c.example.test,Proxy\n\
             [Sub Rule MEDIA]\n\
             [Rule]\n\
             SUB-RULE,(AND,((DOMAIN-SUFFIX,example.test),(DEST-PORT,443))),media\n\
             SUB-RULE,(IP-CIDR,192.0.2.0/24,no-resolve),media\n\
             SUB-RULE,(DEST-PORT,not-a-port),media\n\
             SUB-RULE,(SUB-RULE,(DOMAIN,d.example.test),media),media\n\
             SUB-RULE,(DOMAIN,e.example.test)\n\
             SUB-RULE,(DOMAIN,f.example.test),media,no-resolve\n",
        )
        .unwrap();
        let policies = profile.all_policy_names();
        let (diagnostics, saw_final) = validate_rules(&profile, &policies, true, true, true);
        // Only a [Rule] FINAL ends the profile's rules.
        assert!(!saw_final);
        let found: Vec<_> = diagnostics
            .iter()
            .map(|diagnostic| {
                (
                    diagnostic.line,
                    diagnostic.section.as_deref(),
                    diagnostic.message.as_str(),
                )
            })
            .collect();
        let expected = [
            (
                Some(13),
                Some("Rule"),
                "DEST-PORT value `not-a-port` is not a valid port expression",
            ),
            (
                Some(14),
                Some("Rule"),
                "SUB-RULE condition cannot be a SUB-RULE rule",
            ),
            (
                Some(15),
                Some("Rule"),
                "SUB-RULE requires the name of a [Sub Rule NAME] list",
            ),
            (
                Some(16),
                Some("Rule"),
                "SUB-RULE does not take modifier `no-resolve`; it is ignored",
            ),
            (
                Some(4),
                Some("Sub Rule"),
                "rule references undefined policy `Missing`",
            ),
            (
                Some(5),
                Some("Sub Rule"),
                "`pre-matching` is not supported in sub-rule lists",
            ),
            (
                Some(7),
                Some("Sub Rule"),
                "[Sub Rule] section requires a list name, as in [Sub Rule NAME]",
            ),
            (
                Some(9),
                Some("Sub Rule"),
                "sub-rule list `MEDIA` is declared more than once",
            ),
        ];
        for item in expected {
            assert!(found.contains(&item), "missing {item:?} in {found:?}");
        }
        assert!(
            !found
                .iter()
                .any(|(line, _, _)| matches!(line, Some(11 | 12))),
            "{found:?}"
        );
        // A single line can only be checked on its own; the list is
        // resolved when the profile's rules are expanded.
        assert!(
            validate_rule_line("SUB-RULE,(DOMAIN,a.example.test),media", &BTreeSet::new()).is_ok()
        );
        assert!(validate_rule_line("SUB-RULE,(RULE-SET,Example),media", &BTreeSet::new()).is_err());
    }
}
