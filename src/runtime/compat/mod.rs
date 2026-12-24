//! Effective Surge profile capability classification.

use crate::profile::{
    COMMON_GROUP_PARAMS, COMMON_PROXY_PARAMS, Entry, Profile, SectionKind, lookup_general_key,
    lookup_group_type, lookup_proxy_type, lookup_rule_type, parse_group_body, parse_proxy_body,
    parse_rule_line,
};
use crate::runtime::policy::{outbound_from_proxy_body, outbound_from_proxy_body_with_profile};
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::Path;

/// Version of the machine-readable compatibility report shape.
mod classify;
#[cfg(test)]
mod tests;

use classify::*;
pub const COMPAT_REPORT_SCHEMA_VERSION: u32 = 2;

/// Kind of profile capability found in the user's effective profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CapabilityCategory {
    Directive,
    Section,
    GeneralKey,
    Rule,
    RuleModifier,
    Group,
    GroupParameter,
    ProxyType,
    ProxyParameter,
}

/// Runtime effect of a parsed profile capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CapabilityStatus {
    Active,
    Partial,
    ParseOnly,
    Unsupported,
}

/// One actual capability use in a parsed profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapabilityFinding {
    pub category: CapabilityCategory,
    pub name: String,
    pub status: CapabilityStatus,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}

/// One schema capability and its declared runtime classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CapabilityInventoryEntry {
    pub category: CapabilityCategory,
    pub name: &'static str,
    pub status: CapabilityStatus,
    pub reason: &'static str,
}

/// Counts capability uses, rather than unique capability names.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct CapabilitySummary {
    pub total: usize,
    pub active: usize,
    pub partial: usize,
    pub parse_only: usize,
    pub unsupported: usize,
}

impl CapabilitySummary {
    fn from_findings(findings: &[CapabilityFinding]) -> Self {
        let mut summary = Self {
            total: findings.len(),
            ..Self::default()
        };
        for finding in findings {
            match finding.status {
                CapabilityStatus::Active => summary.active += 1,
                CapabilityStatus::Partial => summary.partial += 1,
                CapabilityStatus::ParseOnly => summary.parse_only += 1,
                CapabilityStatus::Unsupported => summary.unsupported += 1,
            }
        }
        summary
    }
}

/// Compatibility report for `spike check --compat`.
#[derive(Debug, Serialize)]
pub struct CompatReport {
    pub schema_version: u32,
    pub profile: String,
    pub parsed: bool,
    pub summary: CapabilitySummary,
    pub capabilities: Vec<CapabilityFinding>,
    // Legacy summary fields retained while consumers move to `capabilities`.
    pub runtime_supported_proxies: usize,
    pub runtime_unsupported_proxies: Vec<String>,
    pub rule_types: Vec<String>,
    pub skipped_rule_types: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Clone, Copy)]
struct Classification {
    status: CapabilityStatus,
    reason: &'static str,
}

#[derive(Clone, Copy)]
struct CapabilitySpec {
    names: &'static [&'static str],
    status: CapabilityStatus,
    reason: &'static str,
}

const fn classified(status: CapabilityStatus, reason: &'static str) -> Classification {
    Classification { status, reason }
}

const fn active(reason: &'static str) -> Classification {
    classified(CapabilityStatus::Active, reason)
}

const fn partial(reason: &'static str) -> Classification {
    classified(CapabilityStatus::Partial, reason)
}

const fn parse_only(reason: &'static str) -> Classification {
    classified(CapabilityStatus::ParseOnly, reason)
}

const fn unsupported(reason: &'static str) -> Classification {
    classified(CapabilityStatus::Unsupported, reason)
}

const fn spec(
    names: &'static [&'static str],
    status: CapabilityStatus,
    reason: &'static str,
) -> CapabilitySpec {
    CapabilitySpec {
        names,
        status,
        reason,
    }
}

const MISSING_REGISTRY_ENTRY: &str =
    "known schema item is missing an explicit capability registry entry";

/// Return the complete schema-backed capability inventory used by documentation guards.
pub fn capability_inventory() -> Vec<CapabilityInventoryEntry> {
    let tables = [
        (CapabilityCategory::GeneralKey, GENERAL_SPECS),
        (CapabilityCategory::Rule, RULE_SPECS),
        (CapabilityCategory::RuleModifier, RULE_MODIFIER_SPECS),
        (CapabilityCategory::Group, GROUP_SPECS),
        (CapabilityCategory::GroupParameter, GROUP_PARAMETER_SPECS),
        (CapabilityCategory::ProxyType, PROXY_SPECS),
        (CapabilityCategory::ProxyParameter, PROXY_PARAMETER_SPECS),
    ];
    let total = tables
        .iter()
        .flat_map(|(_, specs)| specs.iter())
        .map(|spec| spec.names.len())
        .sum();
    let mut inventory = Vec::with_capacity(total);
    for (category, specs) in tables {
        for spec in specs {
            for &name in spec.names {
                inventory.push(CapabilityInventoryEntry {
                    category,
                    name,
                    status: spec.status,
                    reason: spec.reason,
                });
            }
        }
    }
    inventory
}

/// Scan only capabilities that are present in the effective parsed profile.
pub fn capability_registry(profile: &Profile) -> Vec<CapabilityFinding> {
    let mut findings = Vec::new();

    for include in &profile.include_requirements {
        push_requirement_finding(
            &mut findings,
            &include.requirement,
            Some(display_path(&include.file)),
            include.line,
        );
    }

    for meta in &profile.meta {
        let managed = meta.key.eq_ignore_ascii_case("MANAGED-CONFIG");
        findings.push(CapabilityFinding {
            category: CapabilityCategory::Directive,
            name: format!("#!{}", meta.key),
            status: if managed {
                CapabilityStatus::Active
            } else {
                CapabilityStatus::ParseOnly
            },
            reason: if managed {
                "managed profile URL is parsed and scheduled for bounded background refresh".into()
            } else {
                "module metadata is preserved but does not drive installation or merging".into()
            },
            subject: None,
            source: meta.file.as_ref().map(display_path),
            line: Some(meta.line),
        });
    }

    for include in &profile.expanded_includes {
        let include = display_path(include);
        let remote = looks_like_url(&include);
        findings.push(CapabilityFinding {
            category: CapabilityCategory::Directive,
            name: if remote {
                "#!include (remote)".into()
            } else {
                "#!include (local)".into()
            },
            status: CapabilityStatus::Active,
            reason: if remote {
                "remote include was safely fetched and expanded into the effective profile"
            } else {
                "local include was expanded into the effective profile"
            }
            .into(),
            subject: Some(include),
            source: None,
            line: None,
        });
    }

    for section in &profile.sections {
        push_classified(
            &mut findings,
            CapabilityCategory::Section,
            section.name.clone(),
            section_classification(&section.name, section.kind),
            Some(section.raw_name.clone()),
            section.file.as_ref().map(display_path),
            Some(section.line),
        );

        for entry in &section.entries {
            if let Some(requirement) = entry.requirement() {
                push_requirement_finding(
                    &mut findings,
                    requirement,
                    entry.file().map(display_path),
                    entry.line(),
                );
            }

            if let Entry::Include { paths, .. } = entry {
                let unmatched_section = entry.include_has_no_matching_section();
                for path in paths {
                    let remote = looks_like_url(path);
                    findings.push(CapabilityFinding {
                        category: CapabilityCategory::Directive,
                        name: if remote {
                            "#!include (remote)".into()
                        } else {
                            "#!include (local)".into()
                        },
                        status: if unmatched_section {
                            CapabilityStatus::Partial
                        } else {
                            CapabilityStatus::Active
                        },
                        reason: if unmatched_section {
                            format!(
                                "included document has no matching [{}] section",
                                section.name
                            )
                        } else if remote {
                            "remote include is supported but was preserved because include expansion is disabled"
                                .into()
                        } else {
                            "local include is supported and expands when include loading is enabled"
                                .into()
                        }
                        ,
                        subject: Some(if remote {
                            crate::runtime::url_pattern::display_remote_resource(path)
                        } else {
                            path.clone()
                        }),
                        source: entry.file().map(display_path),
                        line: Some(entry.line()),
                    });
                }
                continue;
            }

            match section.name.to_ascii_lowercase().as_str() {
                "general" => scan_general_entry(&mut findings, entry),
                "proxy" => scan_proxy_entry(&mut findings, entry, profile),
                "proxy group" => scan_group_entry(&mut findings, entry),
                "rule" | "sub rule" => scan_rule_entry(&mut findings, entry),
                _ => {}
            }
        }
    }

    findings
}

fn push_requirement_finding(
    findings: &mut Vec<CapabilityFinding>,
    requirement: &str,
    source: Option<String>,
    line: usize,
) {
    let platform_only = !requirement
        .to_ascii_lowercase()
        .starts_with("#!requirement");
    let (name, status, reason) = if platform_only {
        (
            requirement.to_ascii_uppercase(),
            CapabilityStatus::Active,
            "platform-only marker is evaluated; runtime parsing skips lines for other platforms",
        )
    } else {
        (
            "#!REQUIREMENT".to_string(),
            CapabilityStatus::ParseOnly,
            "condition is preserved but runtime evaluation is intentionally frozen",
        )
    };
    findings.push(CapabilityFinding {
        category: CapabilityCategory::Directive,
        name,
        status,
        reason: reason.into(),
        subject: None,
        source,
        line: Some(line),
    });
}

/// Build the machine-readable report and legacy summary from one registry scan.
pub fn compat_report(profile: &Profile, path: &Path) -> CompatReport {
    let capabilities = capability_registry(profile);
    let summary = CapabilitySummary::from_findings(&capabilities);

    let runtime_supported_proxies = capabilities
        .iter()
        .filter(|finding| finding.category == CapabilityCategory::ProxyType)
        .filter(|finding| {
            matches!(
                finding.status,
                CapabilityStatus::Active | CapabilityStatus::Partial
            )
        })
        .count();
    let runtime_unsupported_proxies = capabilities
        .iter()
        .filter(|finding| finding.category == CapabilityCategory::ProxyType)
        .filter(|finding| {
            matches!(
                finding.status,
                CapabilityStatus::ParseOnly | CapabilityStatus::Unsupported
            )
        })
        .map(|finding| {
            let subject = finding.subject.as_deref().unwrap_or(&finding.name);
            format!("{subject} ({}): {}", finding.name, finding.reason)
        })
        .collect();

    let rule_types: BTreeSet<String> = capabilities
        .iter()
        .filter(|finding| finding.category == CapabilityCategory::Rule)
        .map(|finding| finding.name.clone())
        .collect();
    let skipped_rule_types: BTreeSet<String> = capabilities
        .iter()
        .filter(|finding| finding.category == CapabilityCategory::Rule)
        .filter(|finding| finding.status == CapabilityStatus::Unsupported)
        .map(|finding| finding.name.clone())
        .collect();

    CompatReport {
        schema_version: COMPAT_REPORT_SCHEMA_VERSION,
        profile: path.display().to_string(),
        parsed: true,
        summary,
        capabilities,
        runtime_supported_proxies,
        runtime_unsupported_proxies,
        rule_types: rule_types.into_iter().collect(),
        skipped_rule_types: skipped_rule_types.into_iter().collect(),
        notes: vec![
            "Counts describe capability uses in this profile, not unique names".into(),
            "GEOIP and IP-ASN require compatible MaxMind databases".into(),
            "Listener addresses still require a process restart to change".into(),
            "Linux TUN routes require --tun-auto-route; TUN and TPROXY capture local and admitted forwarded IPv4/IPv6 TCP/UDP; MITM decrypts matching HTTP CONNECT, SOCKS CONNECT, and peeked transparent TCP hostnames over HTTP/1.1 or optional HTTP/2".into(),
        ],
    }
}

fn scan_general_entry(findings: &mut Vec<CapabilityFinding>, entry: &Entry) {
    let Entry::KeyValue { key, .. } = entry else {
        return;
    };
    push_classified(
        findings,
        CapabilityCategory::GeneralKey,
        key.to_ascii_lowercase(),
        general_key_classification(key),
        None,
        entry.file().map(display_path),
        Some(entry.line()),
    );
}

fn scan_proxy_entry(findings: &mut Vec<CapabilityFinding>, entry: &Entry, profile: &Profile) {
    let Entry::Named { name, body, .. } = entry else {
        return;
    };
    let parsed = match parse_proxy_body(body) {
        Ok(parsed) => parsed,
        Err(error) => {
            push_dynamic(
                findings,
                CapabilityCategory::ProxyType,
                body.split(',').next().unwrap_or("").trim(),
                CapabilityStatus::Unsupported,
                format!("invalid proxy definition: {error}"),
                Some(name.clone()),
                entry,
            );
            return;
        }
    };
    let type_name = parsed.type_name.to_ascii_lowercase();
    let base = if type_name == "snell"
        && proxy_obfs_mode(&parsed).is_some_and(|value| value.eq_ignore_ascii_case("ech-tls"))
    {
        partial(
            "v4 ECH-TLS is implemented and tested offline; external interoperability is not qualified",
        )
    } else {
        proxy_type_classification(&type_name)
    };
    let mut type_was_reported = false;
    let runtime_result = if parsed.type_name.eq_ignore_ascii_case("wireguard")
        || parsed.type_name.eq_ignore_ascii_case("tailscale")
        || parsed.params.iter().any(|(parameter, _)| {
            parameter.eq_ignore_ascii_case("client-cert")
                || parameter.eq_ignore_ascii_case("private-key")
        }) {
        outbound_from_proxy_body_with_profile(body, profile)
    } else {
        outbound_from_proxy_body(body)
    };
    if matches!(
        base.status,
        CapabilityStatus::Active | CapabilityStatus::Partial
    ) && let Err(error) = runtime_result
    {
        push_dynamic(
            findings,
            CapabilityCategory::ProxyType,
            type_name.clone(),
            CapabilityStatus::Unsupported,
            format!("runtime rejected definition: {error}"),
            Some(name.clone()),
            entry,
        );
        type_was_reported = true;
    }
    if !type_was_reported {
        push_classified(
            findings,
            CapabilityCategory::ProxyType,
            type_name.clone(),
            base,
            Some(name.clone()),
            entry.file().map(display_path),
            Some(entry.line()),
        );
    }
    for (parameter, value) in &parsed.params {
        let parameter = parameter.to_ascii_lowercase();
        push_classified(
            findings,
            CapabilityCategory::ProxyParameter,
            parameter.clone(),
            proxy_parameter_classification(&parsed, &parameter, value),
            Some(name.clone()),
            entry.file().map(display_path),
            Some(entry.line()),
        );
    }
}

fn scan_group_entry(findings: &mut Vec<CapabilityFinding>, entry: &Entry) {
    let Entry::Named { name, body, .. } = entry else {
        return;
    };
    match parse_group_body(body) {
        Ok(group) => {
            let type_name = group.type_name.to_ascii_lowercase();
            push_classified(
                findings,
                CapabilityCategory::Group,
                type_name.clone(),
                group_classification(&type_name),
                Some(name.clone()),
                entry.file().map(display_path),
                Some(entry.line()),
            );
            for (parameter, value) in &group.params {
                let parameter = parameter.to_ascii_lowercase();
                push_classified(
                    findings,
                    CapabilityCategory::GroupParameter,
                    parameter.clone(),
                    group_parameter_classification(&group, &parameter, value),
                    Some(name.clone()),
                    entry.file().map(display_path),
                    Some(entry.line()),
                );
            }
        }
        Err(error) => push_dynamic(
            findings,
            CapabilityCategory::Group,
            body.split(',').next().unwrap_or("").trim(),
            CapabilityStatus::Unsupported,
            format!("invalid proxy group definition: {error}"),
            Some(name.clone()),
            entry,
        ),
    }
}

fn scan_rule_entry(findings: &mut Vec<CapabilityFinding>, entry: &Entry) {
    let Entry::List { value, .. } = entry else {
        return;
    };
    match parse_rule_line(value) {
        Ok(rule) => {
            let rule_type = rule.rtype.to_ascii_uppercase();
            let builtin = if rule.rtype.eq_ignore_ascii_case("RULE-SET") {
                rule.value.as_deref().and_then(|name| {
                    if name.eq_ignore_ascii_case("LAN") {
                        Some(active(
                            "built-in LAN rules expand to .local and the published IPv4/IPv6 local ranges",
                        ))
                    } else if name.eq_ignore_ascii_case("SYSTEM") {
                        Some(partial(
                            "built-in SYSTEM rules expand to the published domain and process rules; process rules require same-host metadata",
                        ))
                    } else {
                        None
                    }
                })
            } else {
                None
            };
            push_classified(
                findings,
                CapabilityCategory::Rule,
                rule_type.clone(),
                builtin.unwrap_or_else(|| rule_classification(&rule.rtype)),
                builtin.and_then(|_| rule.value.clone()),
                entry.file().map(display_path),
                Some(entry.line()),
            );
            for modifier in &rule.flags {
                let modifier = modifier.to_ascii_lowercase();
                push_classified(
                    findings,
                    CapabilityCategory::RuleModifier,
                    modifier.clone(),
                    rule_modifier_classification(&rule_type, &modifier),
                    Some(rule_type.clone()),
                    entry.file().map(display_path),
                    Some(entry.line()),
                );
            }
            for (parameter, value) in &rule.params {
                let parameter = parameter.to_ascii_lowercase();
                push_classified(
                    findings,
                    CapabilityCategory::RuleModifier,
                    parameter.clone(),
                    rule_parameter_classification(&rule_type, &parameter, value),
                    Some(rule_type.clone()),
                    entry.file().map(display_path),
                    Some(entry.line()),
                );
            }
        }
        Err(error) => push_dynamic(
            findings,
            CapabilityCategory::Rule,
            value.split(',').next().unwrap_or("").trim(),
            CapabilityStatus::Unsupported,
            format!("invalid rule definition: {error}"),
            None,
            entry,
        ),
    }
}

fn rule_parameter_classification(rule_type: &str, name: &str, value: &str) -> Classification {
    if name == "update-interval" && matches!(rule_type, "RULE-SET" | "DOMAIN-SET") {
        return match value.trim().parse::<i64>() {
            Ok(seconds) if seconds < 0 => active(
                "negative interval disables automatic refresh while retaining manual refresh",
            ),
            Ok(_) => active("parameter configures the cached remote set refresh interval"),
            Err(_) => {
                unsupported("remote set update interval must be an integer number of seconds")
            }
        };
    }
    if name == "payload-format" && rule_type == "RULE-SET" {
        return if value.trim().eq_ignore_ascii_case("text") {
            active(
                "file and remote sets are read one payload item per line, each item as the rule with its meaning",
            )
        } else {
            unsupported("payload-format accepts only `text`")
        };
    }
    if matches!(name, "notification-text" | "notification-interval") {
        if name == "notification-interval" && value.trim().parse::<u64>().is_err() {
            return unsupported(
                "notification interval must be a non-negative integer number of seconds",
            );
        }
        return active(
            "used rules publish throttled rule.notification events and notification script events; macOS host clients deliver system notifications",
        );
    }
    if name == "always-capture" {
        if value.trim().is_empty() {
            return unsupported("always-capture requires a non-empty session name");
        }
        return active(
            "matched HTTP requests are captured under the named session even when global capture is disabled",
        );
    }
    unsupported("key=value rule parameter is preserved but has no registered runtime semantics")
}

fn push_classified(
    findings: &mut Vec<CapabilityFinding>,
    category: CapabilityCategory,
    name: String,
    classification: Classification,
    subject: Option<String>,
    source: Option<String>,
    line: Option<usize>,
) {
    findings.push(CapabilityFinding {
        category,
        name,
        status: classification.status,
        reason: classification.reason.into(),
        subject,
        source,
        line,
    });
}

fn push_dynamic(
    findings: &mut Vec<CapabilityFinding>,
    category: CapabilityCategory,
    name: impl Into<String>,
    status: CapabilityStatus,
    reason: String,
    subject: Option<String>,
    entry: &Entry,
) {
    findings.push(CapabilityFinding {
        category,
        name: name.into(),
        status,
        reason,
        subject,
        source: entry.file().map(display_path),
        line: Some(entry.line()),
    });
}

fn looks_like_url(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

fn display_path(path: impl AsRef<Path>) -> String {
    path.as_ref().display().to_string()
}
