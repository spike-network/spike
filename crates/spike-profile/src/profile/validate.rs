//! Structural validation for parsed Surge profiles.

use crate::profile::ast::{Entry, Profile, SectionKind};
use crate::profile::diag::{Diagnostic, Severity, ValidationReport};
use std::collections::BTreeMap;
use std::path::PathBuf;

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
    /// Validate `[General]` keys against the whitelist (default: true).
    pub check_general_keys: bool,
    /// Unknown General keys are errors instead of warnings.
    pub strict_general_keys: bool,
    /// Invalid General values are errors instead of warnings.
    pub strict_general_values: bool,
    /// Validate `[Proxy]` entries against protocol schemas (default: true).
    pub check_proxy_schema: bool,
    /// Unknown proxy types are errors instead of warnings.
    pub strict_proxy_types: bool,
    /// Proxy schema violations (missing required, unknown params) are errors.
    /// Default: true for required/layout errors via schema_errors_as_error flag —
    /// we use warning for unknown params unless strict.
    pub strict_proxy_schema: bool,
    /// Validate `[Proxy Group]` against group type schema (default: true).
    pub check_group_schema: bool,
    /// Unknown group types are errors.
    pub strict_group_types: bool,
    /// Group schema violations (such as unknown parameters) are errors.
    pub strict_group_schema: bool,
    /// Validate rule types / modifiers (default: true).
    pub check_rule_schema: bool,
    /// Unknown rule types are errors.
    pub strict_rule_types: bool,
    /// Rule schema violations (missing value/policy) are errors.
    pub strict_rule_schema: bool,
    /// Expand and validate local RULE-SET / DOMAIN-SET (default: true).
    pub check_rulesets: bool,
    /// Base directory for ruleset relative paths (optional).
    pub ruleset_base_dir: Option<std::path::PathBuf>,
}

impl Default for ValidateOptions {
    fn default() -> Self {
        Self {
            strict_unknown_sections: false,
            require_final: false,
            unique_policy_names: true,
            check_rule_policies: true,
            check_group_members: true,
            check_general_keys: true,
            strict_general_keys: false,
            strict_general_values: false,
            check_proxy_schema: true,
            strict_proxy_types: false,
            // Required params / bad port etc. should fail check by default.
            strict_proxy_schema: true,
            check_group_schema: true,
            strict_group_types: false,
            strict_group_schema: true,
            check_rule_schema: true,
            strict_rule_types: false,
            strict_rule_schema: true,
            check_rulesets: true,
            ruleset_base_dir: None,
        }
    }
}

/// Validate a profile and return diagnostics.
pub fn validate(profile: &Profile, options: &ValidateOptions) -> ValidationReport {
    let mut diags = Vec::new();

    for section in &profile.sections {
        for entry in &section.entries {
            if entry.include_has_no_matching_section() {
                diags.push(Diagnostic {
                    severity: Severity::Warning,
                    message: format!(
                        "included document has no matching [{}] section",
                        section.name
                    ),
                    line: Some(entry.line()),
                    file: entry.file().cloned(),
                    section: Some(section.name.clone()),
                });
            }
        }
    }

    // [General] key whitelist + value shape
    if options.check_general_keys {
        diags.extend(crate::profile::general::validate_general_keys(
            profile,
            options.strict_general_keys,
            options.strict_general_values,
        ));
    }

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

    if let Err(error) = crate::profile::TestingConfig::from_profile(profile) {
        diags.push(Diagnostic {
            severity: Severity::Error,
            message: error.to_string(),
            line: profile.first_section("Testing").map(|section| section.line),
            file: profile
                .first_section("Testing")
                .and_then(|section| section.file.clone()),
            section: Some("Testing".into()),
        });
    }

    diags.extend(super::ip_rewrite::validate_ip_rewrite(profile));
    diags.extend(super::panel::validate_panels(profile));
    diags.extend(super::ssid_setting::validate_ssid_settings(profile));

    // Duplicate proxy / group names
    if options.unique_policy_names {
        check_unique_named(&mut diags, profile, "Proxy");
        check_unique_named(&mut diags, profile, "Proxy Group");
        check_policy_name_collisions(&mut diags, profile);
    }

    // Collect policy universe
    let policies = profile.all_policy_names();

    // Rules: type schema + policy refs + FINAL
    let saw_rule_section = profile.first_section("Rule").is_some();
    let mut saw_final = false;
    if options.check_rule_schema || options.check_rule_policies {
        let (rule_diags, has_final) = crate::profile::rule_schema::validate_rules(
            profile,
            &policies,
            options.check_rule_policies,
            options.strict_rule_types,
            options.strict_rule_schema,
        );
        diags.extend(rule_diags);
        saw_final = has_final;
    }

    if saw_rule_section && !saw_final {
        let sev = if options.require_final {
            Severity::Error
        } else {
            Severity::Warning
        };
        diags.push(Diagnostic {
            severity: sev,
            message: "[Rule] section has no FINAL rule (Surge requires a FINAL rule)".into(),
            line: profile.first_section("Rule").map(|s| s.line),
            file: profile
                .first_section("Rule")
                .and_then(|s| s.file.clone())
                .or_else(|| profile.path.clone()),
            section: Some("Rule".into()),
        });
    }

    // Proxy groups: schema + member refs
    if options.check_group_schema || options.check_group_members {
        diags.extend(crate::profile::group_schema::validate_groups(
            profile,
            &policies,
            options.strict_group_types,
            options.strict_group_schema,
            options.check_group_members,
        ));
    }

    // Proxy protocol schema (type, required params, allowed params, WG refs)
    if options.check_proxy_schema {
        diags.extend(crate::profile::proxy_schema::validate_proxies(
            profile,
            options.strict_proxy_types,
            options.strict_proxy_schema,
        ));
    }

    if let Err(error) = crate::profile::parse_port_forwarding(profile) {
        diags.push(Diagnostic {
            severity: Severity::Error,
            message: error.to_string(),
            line: None,
            file: profile.path.clone(),
            section: Some("Port Forwarding".into()),
        });
    }

    if let Err(error) = crate::profile::parse_devices(profile) {
        diags.push(Diagnostic {
            severity: Severity::Error,
            message: error.to_string(),
            line: profile.first_section("Device").map(|section| section.line),
            file: profile
                .first_section("Device")
                .and_then(|section| section.file.clone())
                .or_else(|| profile.path.clone()),
            section: Some("Device".into()),
        });
    }

    // Local RULE-SET / DOMAIN-SET expansion
    if options.check_rulesets {
        let base = options
            .ruleset_base_dir
            .clone()
            .or_else(|| {
                profile
                    .path
                    .as_ref()
                    .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            })
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let expand_opts = crate::profile::ruleset::ExpandOptions {
            base_dir: base,
            expand_local: true,
            max_depth: 16,
            ..Default::default()
        };
        diags.extend(crate::profile::ruleset::validate_rulesets(
            profile,
            &expand_opts,
        ));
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

    ValidationReport::from_diagnostics(diags)
}

fn check_unique_named(diags: &mut Vec<Diagnostic>, profile: &Profile, section_name: &str) {
    // (line, file, has_requirement)
    let mut seen: BTreeMap<String, (usize, Option<PathBuf>, bool)> = BTreeMap::new();
    for section in profile.sections_named(section_name) {
        for entry in &section.entries {
            if let Entry::Named {
                name,
                line,
                file,
                requirement,
                ..
            } = entry
            {
                let has_req = requirement.is_some();
                if let Some((prev_line, prev_file, prev_req)) = seen.get(name) {
                    // Platform-conditional redefinitions via #!REQUIREMENT are valid
                    // (e.g. macOS vs !macOS variants of the same group name).
                    if *prev_req && has_req {
                        diags.push(Diagnostic {
                            severity: Severity::Info,
                            message: format!(
                                "platform-conditional {section_name} name `{name}` (also at line {prev_line}{}); both have #!REQUIREMENT",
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
                    }
                } else {
                    seen.insert(name.clone(), (*line, file.clone(), has_req));
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PolicyNameKind {
    Builtin,
    Proxy,
    Group,
}

impl PolicyNameKind {
    fn description(self) -> &'static str {
        match self {
            Self::Builtin => "built-in policy",
            Self::Proxy => "[Proxy] entry",
            Self::Group => "[Proxy Group] entry",
        }
    }
}

struct SeenPolicyName {
    kind: PolicyNameKind,
    line: Option<usize>,
    file: Option<PathBuf>,
}

/// Policy names are compared exactly, so `Proxy` and `proxy` are distinct
/// policies. A `[Proxy]` entry named exactly `DIRECT` is ignored in favor of
/// the built-in policy; any other built-in name is a collision.
fn check_policy_name_collisions(diags: &mut Vec<Diagnostic>, profile: &Profile) {
    let mut seen = BTreeMap::<&str, SeenPolicyName>::new();
    for builtin in crate::profile::BUILTIN_POLICIES {
        seen.insert(
            builtin,
            SeenPolicyName {
                kind: PolicyNameKind::Builtin,
                line: None,
                file: None,
            },
        );
    }

    for (section_name, kind) in [
        ("Proxy", PolicyNameKind::Proxy),
        ("Proxy Group", PolicyNameKind::Group),
    ] {
        for section in profile.sections_named(section_name) {
            for entry in &section.entries {
                let Entry::Named {
                    name, line, file, ..
                } = entry
                else {
                    continue;
                };
                if kind == PolicyNameKind::Proxy && name == "DIRECT" {
                    continue;
                }
                let Some(existing) = seen.get(name.as_str()) else {
                    seen.insert(
                        name,
                        SeenPolicyName {
                            kind,
                            line: Some(*line),
                            file: file.clone(),
                        },
                    );
                    continue;
                };

                // Repeated definitions in one section are handled by
                // `check_unique_named`, including its requirement semantics.
                if existing.kind == kind {
                    continue;
                }

                let first_location = existing.line.map_or_else(String::new, |line| {
                    format!(
                        " (first at line {line}{})",
                        existing
                            .file
                            .as_ref()
                            .map(|path| format!(" in {}", path.display()))
                            .unwrap_or_default()
                    )
                });
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    message: format!(
                        "policy name collision: {} `{name}` conflicts with {} `{name}`{first_location}",
                        kind.description(),
                        existing.kind.description(),
                    ),
                    line: Some(*line),
                    file: file.clone(),
                    section: Some(section_name.into()),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::parse::{ParseOptions, parse_str};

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
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.message.contains("undefined policy"))
        );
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
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.message.contains("duplicate"))
        );
    }

    #[test]
    fn policy_name_collisions_are_validation_errors() {
        for source in [
            "[Proxy]\nShared = http, 127.0.0.1, 8000\n[Proxy Group]\nShared = select, DIRECT\n",
            "[Proxy]\nREJECT = http, 127.0.0.1, 8000\n",
            "[Proxy Group]\nDIRECT = select, REJECT\n",
            "[Proxy Group]\nREJECT-TINYGIF = select, DIRECT\n",
        ] {
            let report = validate(&parse_without_includes(source), &ValidateOptions::default());
            assert!(
                report.diagnostics.iter().any(|diagnostic| {
                    diagnostic.severity == Severity::Error
                        && diagnostic.message.contains("policy name collision")
                }),
                "missing collision diagnostic for {source:?}: {:?}",
                report.diagnostics
            );
            assert!(
                report
                    .diagnostics
                    .iter()
                    .all(|diagnostic| !diagnostic.message.contains("case-insensitive")),
                "{:?}",
                report.diagnostics
            );
        }
    }

    #[test]
    fn policy_names_are_case_sensitive() {
        for source in [
            "[Proxy]\nShared = http, 127.0.0.1, 8000\n[Proxy Group]\nshared = select, DIRECT\n",
            "[Proxy]\nNode = http, 127.0.0.1, 8000\nnode = http, 127.0.0.1, 8001\n",
            "[Proxy Group]\nProxy = select, DIRECT\nproxy = select, REJECT\n",
            "[Proxy]\ndirect = http, 127.0.0.1, 8000\nDirect = http, 127.0.0.1, 8001\n",
            "[Proxy Group]\nreject = select, DIRECT\n",
        ] {
            let report = validate(&parse_without_includes(source), &ValidateOptions::default());
            assert!(report.ok(), "{source:?}: {:?}", report.diagnostics);
        }
    }

    #[test]
    fn proxy_entry_named_direct_is_not_a_collision() {
        let report = validate(
            &parse_without_includes("[Proxy]\nDIRECT = direct\n[Rule]\nFINAL,DIRECT\n"),
            &ValidateOptions::default(),
        );
        assert!(report.ok(), "{:?}", report.diagnostics);
        assert!(
            report
                .diagnostics
                .iter()
                .all(|diagnostic| !diagnostic.message.contains("policy name collision")),
            "{:?}",
            report.diagnostics
        );
    }

    fn parse_without_includes(source: &str) -> Profile {
        parse_str(
            source,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn requirement_conditional_duplicate_group_ok() {
        let p = parse_str(
            r#"[Proxy]
A = http, 1.1.1.1, 80
[Proxy Group]
G = select, A #!REQUIREMENT SYSTEM=="macOS"
G = select, A #!REQUIREMENT SYSTEM!="macOS"
[Rule]
FINAL,G
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let report = validate(&p, &ValidateOptions::default());
        assert!(report.ok(), "expected OK, got: {:?}", report.diagnostics);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.message.contains("platform-conditional"))
        );
    }

    #[test]
    fn reject_no_drop_and_quoted_policy_ok() {
        let p = parse_str(
            r#"[Proxy]
HK-Node = http, 1.1.1.1, 80
[Proxy Group]
Media = select, "HK-Node"
[Rule]
IP-CIDR,10.0.0.0/8,REJECT-DROP,pre-matching,no-resolve
AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT-NO-DROP
DOMAIN,example.com,"HK-Node"
FINAL,Media
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let report = validate(&p, &ValidateOptions::default());
        assert!(report.ok(), "expected OK, got: {:?}", report.diagnostics);
    }

    #[test]
    fn every_builtin_reject_is_valid_in_rules_and_groups() {
        let members = crate::profile::BUILTIN_REJECT_POLICIES.join(", ");
        let rules = crate::profile::BUILTIN_REJECT_POLICIES
            .iter()
            .enumerate()
            .map(|(index, policy)| format!("DOMAIN,reject-{index}.test,{policy}\n"))
            .collect::<String>();
        let profile = parse_str(
            &format!("[Proxy Group]\nRejects = select, {members}\n[Rule]\n{rules}FINAL,DIRECT\n"),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let report = validate(&profile, &ValidateOptions::default());
        assert!(report.ok(), "expected OK, got: {:?}", report.diagnostics);
    }

    #[test]
    fn mtproto_section_known() {
        let p = parse_str(
            "[MTProto]\ninterface = 127.0.0.1\nport = 5753\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let report = validate(&p, &ValidateOptions::default());
        assert!(
            !report
                .diagnostics
                .iter()
                .any(|d| d.message.contains("unknown section")),
            "unexpected: {:?}",
            report.diagnostics
        );
    }

    #[test]
    fn proxy_schema_missing_required() {
        let p = parse_str(
            "[Proxy]\nBad = trojan, example.com, 443\n[Rule]\nFINAL,Bad\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let report = validate(&p, &ValidateOptions::default());
        assert!(!report.ok());
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.message.contains("password"))
        );
    }

    #[test]
    fn unmatched_include_section_is_reported_without_source_contents() {
        let mut profile = parse_str(
            "[Proxy]\nLeaf = http, 203.0.113.1, 80\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        profile.sections[0].entries.push(Entry::Include {
            module: None,
            paths: vec!["https://provider.example.test/private?token=mock-secret".into()],
            line: 2,
            file: None,
            raw: "#!include https://provider.example.test/redacted  # warning: no matching [Proxy] section in included document https://provider.example.test/redacted".into(),
        });

        let report = validate(&profile, &ValidateOptions::default());
        let diagnostic = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.message.contains("no matching [Proxy] section"))
            .expect("unmatched include must be visible to validation");
        assert_eq!(diagnostic.severity, Severity::Warning);
        assert!(!diagnostic.message.contains("provider.example.test"));
        assert!(!diagnostic.message.contains("mock-secret"));
    }
}
