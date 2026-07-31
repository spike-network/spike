//! Structural validation for parsed Surge profiles.

use crate::profile::ast::{Entry, Profile, SectionKind};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Diagnostic severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

/// One validation finding.
#[derive(Debug, Clone, Serialize)]
pub struct Diagnostic {
    pub severity: Severity,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
}

/// Validation result.
#[derive(Debug, Clone, Serialize)]
pub struct ValidationReport {
    pub diagnostics: Vec<Diagnostic>,
    pub error_count: usize,
    pub warning_count: usize,
}

impl ValidationReport {
    pub fn ok(&self) -> bool {
        self.error_count == 0
    }
}

/// Options for validation strictness.
#[derive(Debug, Clone)]
pub struct ValidateOptions {
    /// Unknown sections are errors instead of warnings.
    pub strict_unknown_sections: bool,
    /// Missing FINAL rule is an error (default: warning).
    pub require_final: bool,
    /// Duplicate proxy/group names are errors (default: true).
    pub unique_policy_names: bool,
    /// Rule policy references must resolve (default: true).
    pub check_rule_policies: bool,
    /// Proxy group member references must resolve (default: true).
    pub check_group_members: bool,
}

impl Default for ValidateOptions {
    fn default() -> Self {
        Self {
            strict_unknown_sections: false,
            require_final: false,
            unique_policy_names: true,
            check_rule_policies: true,
            check_group_members: true,
        }
    }
}

/// Validate a profile and return diagnostics.
pub fn validate(profile: &Profile, options: &ValidateOptions) -> ValidationReport {
    let mut diags = Vec::new();

    // Unknown sections
    for section in &profile.sections {
        if section.kind == SectionKind::Unknown {
            let sev = if options.strict_unknown_sections {
                Severity::Error
            } else {
                Severity::Warning
            };
            diags.push(Diagnostic {
                severity: sev,
                message: format!("unknown section [{}]", section.raw_name),
                line: Some(section.line),
                file: section.file.clone(),
                section: Some(section.name.clone()),
            });
        }
    }

    // Duplicate proxy / group names
    if options.unique_policy_names {
        check_unique_named(&mut diags, profile, "Proxy");
        check_unique_named(&mut diags, profile, "Proxy Group");
    }

    // Collect policy universe
    let policies = profile.all_policy_names();

    // Rules
    let mut saw_rule_section = false;
    let mut saw_final = false;
    for section in profile.sections_named("Rule") {
        saw_rule_section = true;
        for entry in &section.entries {
            match entry {
                Entry::List { value, line, file, .. } => {
                    if let Some(rule) = parse_rule_line(value) {
                        if rule.rtype.eq_ignore_ascii_case("FINAL") {
                            saw_final = true;
                        }
                        if options.check_rule_policies {
                            if let Some(policy) = rule.policy {
                                if !policy_exists(&policies, policy) {
                                    diags.push(Diagnostic {
                                        severity: Severity::Error,
                                        message: format!(
                                            "rule references undefined policy `{policy}`"
                                        ),
                                        line: Some(*line),
                                        file: file.clone(),
                                        section: Some("Rule".into()),
                                    });
                                }
                            }
                        }
                        // Basic type sanity
                        if rule.rtype.is_empty() {
                            diags.push(Diagnostic {
                                severity: Severity::Error,
                                message: format!("invalid rule line: {value}"),
                                line: Some(*line),
                                file: file.clone(),
                                section: Some("Rule".into()),
                            });
                        }
                    }
                }
                Entry::Include { paths, line, file, .. } => {
                    for p in paths {
                        if p.starts_with("http://") || p.starts_with("https://") {
                            diags.push(Diagnostic {
                                severity: Severity::Info,
                                message: format!(
                                    "remote include not expanded during parse: {p}"
                                ),
                                line: Some(*line),
                                file: file.clone(),
                                section: Some("Rule".into()),
                            });
                        }
                    }
                }
                Entry::Named { .. } | Entry::KeyValue { .. } | Entry::Comment { .. } => {}
            }
        }
    }

    if saw_rule_section && !saw_final {
        let sev = if options.require_final {
            Severity::Error
        } else {
            Severity::Warning
        };
        diags.push(Diagnostic {
            severity: sev,
            message: "[Rule] section has no FINAL rule (Surge requires a FINAL rule)"
                .into(),
            line: profile.first_section("Rule").map(|s| s.line),
            file: profile
                .first_section("Rule")
                .and_then(|s| s.file.clone())
                .or_else(|| profile.path.clone()),
            section: Some("Rule".into()),
        });
    }

    // Proxy groups: type + member refs
    if options.check_group_members {
        for section in profile.sections_named("Proxy Group") {
            for entry in &section.entries {
                if let Entry::Named {
                    name,
                    body,
                    line,
                    file,
                    ..
                } = entry
                {
                    check_group_body(&mut diags, name, body, *line, file, &policies);
                }
            }
        }
    }

    // Proxy lines: must have a type token
    for section in profile.sections_named("Proxy") {
        for entry in &section.entries {
            if let Entry::Named {
                name,
                body,
                line,
                file,
                ..
            } = entry
            {
                if body.trim().is_empty() {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        message: format!("proxy `{name}` has empty definition"),
                        line: Some(*line),
                        file: file.clone(),
                        section: Some("Proxy".into()),
                    });
                    continue;
                }
                let ptype = body.split(',').next().unwrap_or("").trim();
                if ptype.is_empty() {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        message: format!("proxy `{name}` missing type"),
                        line: Some(*line),
                        file: file.clone(),
                        section: Some("Proxy".into()),
                    });
                }
            }
        }
    }

    // WireGuard cross-ref: section-name=
    let wg_sections: BTreeSet<String> = profile
        .sections_named("WireGuard")
        .filter_map(|s| s.arg.clone())
        .collect();
    for section in profile.sections_named("Proxy") {
        for entry in &section.entries {
            if let Entry::Named {
                name,
                body,
                line,
                file,
                ..
            } = entry
            {
                let ptype = body.split(',').next().unwrap_or("").trim();
                if ptype.eq_ignore_ascii_case("wireguard") {
                    if let Some(sec_name) = find_param(body, "section-name") {
                        if !wg_sections.contains(sec_name) {
                            diags.push(Diagnostic {
                                severity: Severity::Error,
                                message: format!(
                                    "proxy `{name}` references missing [WireGuard {sec_name}]"
                                ),
                                line: Some(*line),
                                file: file.clone(),
                                section: Some("Proxy".into()),
                            });
                        }
                    } else {
                        diags.push(Diagnostic {
                            severity: Severity::Warning,
                            message: format!(
                                "wireguard proxy `{name}` missing section-name= parameter"
                            ),
                            line: Some(*line),
                            file: file.clone(),
                            section: Some("Proxy".into()),
                        });
                    }
                }
            }
        }
    }

    // Empty profile info
    if profile.sections.is_empty() && profile.meta.is_empty() {
        diags.push(Diagnostic {
            severity: Severity::Warning,
            message: "profile is empty".into(),
            line: None,
            file: profile.path.clone(),
            section: None,
        });
    }

    let error_count = diags
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .count();
    let warning_count = diags
        .iter()
        .filter(|d| d.severity == Severity::Warning)
        .count();

    ValidationReport {
        diagnostics: diags,
        error_count,
        warning_count,
    }
}

fn check_unique_named(diags: &mut Vec<Diagnostic>, profile: &Profile, section_name: &str) {
    let mut seen: BTreeMap<String, (usize, Option<PathBuf>)> = BTreeMap::new();
    for section in profile.sections_named(section_name) {
        for entry in &section.entries {
            if let Entry::Named {
                name, line, file, ..
            } = entry
            {
                if let Some((prev_line, prev_file)) = seen.get(name) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        message: format!(
                            "duplicate {section_name} name `{name}` (first at line {prev_line}{})",
                            prev_file
                                .as_ref()
                                .map(|f| format!(" in {}", f.display()))
                                .unwrap_or_default()
                        ),
                        line: Some(*line),
                        file: file.clone(),
                        section: Some(section_name.into()),
                    });
                } else {
                    seen.insert(name.clone(), (*line, file.clone()));
                }
            }
        }
    }
}

fn policy_exists(policies: &BTreeSet<String>, name: &str) -> bool {
    policies.contains(name)
        || policies
            .iter()
            .any(|p| p.eq_ignore_ascii_case(name))
}

struct RuleLine<'a> {
    rtype: &'a str,
    policy: Option<&'a str>,
}

/// Best-effort rule line parse for validation (not a full rule engine).
fn parse_rule_line(value: &str) -> Option<RuleLine<'_>> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    // FINAL,POLICY or FINAL,POLICY,extra
    let parts = split_rule_csv(value);
    if parts.is_empty() {
        return None;
    }
    let rtype = parts[0];
    if rtype.eq_ignore_ascii_case("FINAL") {
        let policy = parts.get(1).copied();
        return Some(RuleLine { rtype, policy });
    }
    // TYPE, value, POLICY [, params...]
    // Logical rules: AND,((...)),POLICY — policy is last top-level comma segment
    // that doesn't look like key=value, with heuristic:
    let policy = infer_policy_token(&parts);
    Some(RuleLine { rtype, policy })
}

fn split_rule_csv(value: &str) -> Vec<&str> {
    // Split on commas not inside parentheses.
    let mut out = Vec::new();
    let mut start = 0;
    let mut depth = 0i32;
    let bytes = value.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => depth -= 1,
            b',' if depth == 0 => {
                out.push(value[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(value[start..].trim());
    out
}

fn infer_policy_token<'a>(parts: &[&'a str]) -> Option<&'a str> {
    if parts.len() < 2 {
        return None;
    }
    // Walk from the end: skip key=value parameters; first non-param is policy.
    for part in parts.iter().skip(1).rev() {
        if part.contains('=') {
            continue;
        }
        if part.is_empty() {
            continue;
        }
        // Skip pure values that are clearly not policies? We can't know.
        return Some(*part);
    }
    None
}

fn check_group_body(
    diags: &mut Vec<Diagnostic>,
    name: &str,
    body: &str,
    line: usize,
    file: &Option<PathBuf>,
    policies: &BTreeSet<String>,
) {
    let parts: Vec<&str> = body.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        diags.push(Diagnostic {
            severity: Severity::Error,
            message: format!("proxy group `{name}` has empty definition"),
            line: Some(line),
            file: file.clone(),
            section: Some("Proxy Group".into()),
        });
        return;
    }
    let gtype = parts[0];
    let known = [
        "select",
        "url-test",
        "fallback",
        "load-balance",
        "subnet",
        "ssid",
        "smart",
        "url", // legacy alias seen in requirement docs
    ];
    if !known.iter().any(|k| gtype.eq_ignore_ascii_case(k)) {
        diags.push(Diagnostic {
            severity: Severity::Warning,
            message: format!("proxy group `{name}` has unknown type `{gtype}`"),
            line: Some(line),
            file: file.clone(),
            section: Some("Proxy Group".into()),
        });
    }

    // Members are tokens after type that are not key=value and not include-* flags
    for part in parts.iter().skip(1) {
        if part.contains('=') {
            continue;
        }
        // Nested group / proxy reference
        if !policy_exists(policies, part) {
            // Could be include-all-proxies style without '=' — rare
            if part.eq_ignore_ascii_case("include-all-proxies")
                || part.eq_ignore_ascii_case("include-other-group")
            {
                continue;
            }
            diags.push(Diagnostic {
                severity: Severity::Error,
                message: format!(
                    "proxy group `{name}` references undefined policy `{part}`"
                ),
                line: Some(line),
                file: file.clone(),
                section: Some("Proxy Group".into()),
            });
        }
    }
}

fn find_param<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    for part in body.split(',') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            if k.trim().eq_ignore_ascii_case(key) {
                return Some(v.trim());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::parse::{parse_str, ParseOptions};

    #[test]
    fn missing_policy_is_error() {
        let p = parse_str(
            "[Proxy]\nA = http, 1.2.3.4, 80\n[Rule]\nDOMAIN-SUFFIX,x.com,Missing\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let report = validate(&p, &ValidateOptions::default());
        assert!(!report.ok());
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.message.contains("undefined policy")));
    }

    #[test]
    fn duplicate_proxy() {
        let p = parse_str(
            "[Proxy]\nA = http, 1.1.1.1, 80\nA = socks5, 1.1.1.1, 1080\n[Rule]\nFINAL,A\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let report = validate(&p, &ValidateOptions::default());
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.message.contains("duplicate")));
    }
}
