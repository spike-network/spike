//! Effective Surge profile capability classification.

use crate::profile::{
    Entry, Profile, SectionKind, lookup_general_key, lookup_group_type, lookup_proxy_type,
    lookup_rule_type, parse_group_body, parse_proxy_body, parse_rule_line,
};
use crate::runtime::policy::outbound_from_proxy_body;
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::Path;

/// Version of the machine-readable compatibility report shape.
pub const COMPAT_REPORT_SCHEMA_VERSION: u32 = 1;

/// Kind of profile capability found in the user's effective profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CapabilityCategory {
    Directive,
    Section,
    GeneralKey,
    Rule,
    Group,
    ProxyType,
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
struct CapabilityRegistration {
    name: &'static str,
    status: CapabilityStatus,
}

const fn registered(name: &'static str, status: CapabilityStatus) -> CapabilityRegistration {
    CapabilityRegistration { name, status }
}

const GENERAL_CAPABILITIES: &[CapabilityRegistration] = &[
    registered("loglevel", CapabilityStatus::Active),
    registered("ipv6", CapabilityStatus::Active),
    registered("ipv6-vif", CapabilityStatus::ParseOnly),
    registered("dns-server", CapabilityStatus::Active),
    registered("encrypted-dns-server", CapabilityStatus::Active),
    registered(
        "encrypted-dns-skip-cert-verification",
        CapabilityStatus::Active,
    ),
    registered(
        "encrypted-dns-follow-outbound-mode",
        CapabilityStatus::Active,
    ),
    registered("hijack-dns", CapabilityStatus::Active),
    registered("always-real-ip", CapabilityStatus::Active),
    registered("allow-dns-svcb", CapabilityStatus::ParseOnly),
    registered("use-local-host-item-for-proxy", CapabilityStatus::ParseOnly),
    registered("skip-proxy", CapabilityStatus::Active),
    registered("exclude-simple-hostnames", CapabilityStatus::Active),
    registered("bypass-system", CapabilityStatus::ParseOnly),
    registered("bypass-tun", CapabilityStatus::Partial),
    registered("tun-excluded-routes", CapabilityStatus::Partial),
    registered("tun-included-routes", CapabilityStatus::Partial),
    registered("replica", CapabilityStatus::ParseOnly),
    registered("force-http-engine-hosts", CapabilityStatus::Partial),
    registered("always-raw-tcp-hosts", CapabilityStatus::Partial),
    registered("always-raw-tcp-keywords", CapabilityStatus::Partial),
    registered("internet-test-url", CapabilityStatus::Active),
    registered("proxy-test-url", CapabilityStatus::Active),
    registered("test-timeout", CapabilityStatus::Active),
    registered("proxy-test-udp", CapabilityStatus::ParseOnly),
    registered("external-controller-access", CapabilityStatus::Active),
    registered("http-api", CapabilityStatus::Active),
    registered("http-api-tls", CapabilityStatus::ParseOnly),
    registered("http-api-web-dashboard", CapabilityStatus::Active),
    registered("show-error-page", CapabilityStatus::Active),
    registered("show-error-page-for-reject", CapabilityStatus::Active),
    registered("full-header-mode", CapabilityStatus::Partial),
    registered("geoip-maxmind-url", CapabilityStatus::Active),
    registered("disable-geoip-db-auto-update", CapabilityStatus::Active),
    registered(
        "udp-policy-not-supported-behaviour",
        CapabilityStatus::ParseOnly,
    ),
    registered("udp-priority", CapabilityStatus::ParseOnly),
    registered("block-quic", CapabilityStatus::ParseOnly),
    registered("icmp-forwarding", CapabilityStatus::ParseOnly),
    registered("proxy-restricted-to-lan", CapabilityStatus::Active),
    registered("gateway-restricted-to-lan", CapabilityStatus::Active),
    registered("allow-wifi-access", CapabilityStatus::Active),
    registered("wifi-access-http-port", CapabilityStatus::Active),
    registered("wifi-access-socks5-port", CapabilityStatus::Active),
    registered("wifi-access-http-auth", CapabilityStatus::Active),
    registered("wifi-assist", CapabilityStatus::ParseOnly),
    registered("all-networks", CapabilityStatus::ParseOnly),
    registered("compatibility-mode", CapabilityStatus::ParseOnly),
    registered("auto-suspend", CapabilityStatus::ParseOnly),
    registered(
        "use-default-policy-if-wifi-not-primary",
        CapabilityStatus::ParseOnly,
    ),
    registered(
        "show-primary-interface-changed-notification",
        CapabilityStatus::ParseOnly,
    ),
    registered("proxy-settings-interface", CapabilityStatus::ParseOnly),
    registered("network-framework", CapabilityStatus::ParseOnly),
    registered("read-etc-hosts", CapabilityStatus::Active),
    registered("http-listen", CapabilityStatus::Active),
    registered("socks5-listen", CapabilityStatus::Active),
    registered("port", CapabilityStatus::Active),
    registered("socks-port", CapabilityStatus::Active),
    registered("http-port", CapabilityStatus::Active),
    registered("socks5-port", CapabilityStatus::Active),
    registered("debug-cpu-usage", CapabilityStatus::ParseOnly),
    registered("debug-memory-usage", CapabilityStatus::ParseOnly),
    registered("mixed-port", CapabilityStatus::Active),
    registered("http-listen-port", CapabilityStatus::Active),
    registered("socks-listen-port", CapabilityStatus::Active),
    registered("dns-failed-server", CapabilityStatus::ParseOnly),
    registered("doh-server", CapabilityStatus::Active),
    registered("include-all-networks", CapabilityStatus::ParseOnly),
    registered("include-local-networks", CapabilityStatus::ParseOnly),
    registered("include-apns", CapabilityStatus::ParseOnly),
    registered("include-cellular-services", CapabilityStatus::ParseOnly),
    registered("hide-vpn-icon", CapabilityStatus::ParseOnly),
];

const RULE_CAPABILITIES: &[CapabilityRegistration] = &[
    registered("DOMAIN", CapabilityStatus::Active),
    registered("DOMAIN-SUFFIX", CapabilityStatus::Active),
    registered("DOMAIN-KEYWORD", CapabilityStatus::Active),
    registered("DOMAIN-SET", CapabilityStatus::Partial),
    registered("IP-CIDR", CapabilityStatus::Active),
    registered("IP-CIDR6", CapabilityStatus::Active),
    registered("GEOIP", CapabilityStatus::Partial),
    registered("IP-ASN", CapabilityStatus::Partial),
    registered("USER-AGENT", CapabilityStatus::Partial),
    registered("URL-REGEX", CapabilityStatus::Partial),
    registered("PROCESS-NAME", CapabilityStatus::ParseOnly),
    registered("PROCESS-PATH", CapabilityStatus::ParseOnly),
    registered("SRC-IP", CapabilityStatus::Active),
    registered("IN-PORT", CapabilityStatus::Active),
    registered("DEST-PORT", CapabilityStatus::Active),
    registered("PROTOCOL", CapabilityStatus::Active),
    registered("SUBNET", CapabilityStatus::Partial),
    registered("SCRIPT", CapabilityStatus::Partial),
    registered("RULE-SET", CapabilityStatus::Partial),
    registered("AND", CapabilityStatus::Active),
    registered("OR", CapabilityStatus::Active),
    registered("NOT", CapabilityStatus::Active),
    registered("FINAL", CapabilityStatus::Active),
];

const GROUP_CAPABILITIES: &[CapabilityRegistration] = &[
    registered("select", CapabilityStatus::Active),
    registered("url-test", CapabilityStatus::Partial),
    registered("fallback", CapabilityStatus::Partial),
    registered("load-balance", CapabilityStatus::Partial),
    registered("subnet", CapabilityStatus::ParseOnly),
    registered("ssid", CapabilityStatus::ParseOnly),
    registered("smart", CapabilityStatus::Partial),
    registered("url", CapabilityStatus::Partial),
];

const PROXY_CAPABILITIES: &[CapabilityRegistration] = &[
    registered("http", CapabilityStatus::Partial),
    registered("https", CapabilityStatus::Partial),
    registered("h2-connect", CapabilityStatus::Partial),
    registered("socks5", CapabilityStatus::Partial),
    registered("socks5-tls", CapabilityStatus::Partial),
    registered("ss", CapabilityStatus::Partial),
    registered("snell", CapabilityStatus::Partial),
    registered("vmess", CapabilityStatus::Partial),
    registered("trojan", CapabilityStatus::Partial),
    registered("tuic", CapabilityStatus::Partial),
    registered("tuic-v5", CapabilityStatus::Partial),
    registered("hysteria2", CapabilityStatus::Partial),
    registered("anytls", CapabilityStatus::Partial),
    registered("trust-tunnel", CapabilityStatus::Partial),
    registered("ssh", CapabilityStatus::ParseOnly),
    registered("wireguard", CapabilityStatus::ParseOnly),
    registered("tailscale", CapabilityStatus::ParseOnly),
    registered("direct", CapabilityStatus::Active),
    registered("external", CapabilityStatus::ParseOnly),
];

const fn classified(status: CapabilityStatus, reason: &'static str) -> Classification {
    Classification { status, reason }
}

const MISSING_REGISTRY_ENTRY: &str =
    "known schema item is missing an explicit capability registry entry";
const REGISTRY_STATUS_MISMATCH: &str =
    "capability registry status does not match the runtime classifier";

/// Return the complete schema-backed capability inventory used by documentation guards.
pub fn capability_inventory() -> Vec<CapabilityInventoryEntry> {
    let mut inventory = Vec::with_capacity(
        GENERAL_CAPABILITIES.len()
            + RULE_CAPABILITIES.len()
            + GROUP_CAPABILITIES.len()
            + PROXY_CAPABILITIES.len(),
    );
    inventory.extend(GENERAL_CAPABILITIES.iter().map(|registration| {
        inventory_entry(
            CapabilityCategory::GeneralKey,
            *registration,
            general_key_classification(registration.name),
        )
    }));
    inventory.extend(RULE_CAPABILITIES.iter().map(|registration| {
        inventory_entry(
            CapabilityCategory::Rule,
            *registration,
            rule_classification(registration.name),
        )
    }));
    inventory.extend(GROUP_CAPABILITIES.iter().map(|registration| {
        inventory_entry(
            CapabilityCategory::Group,
            *registration,
            group_classification(registration.name),
        )
    }));
    inventory.extend(PROXY_CAPABILITIES.iter().map(|registration| {
        inventory_entry(
            CapabilityCategory::ProxyType,
            *registration,
            proxy_type_classification(registration.name),
        )
    }));
    inventory
}

fn inventory_entry(
    category: CapabilityCategory,
    registration: CapabilityRegistration,
    classification: Classification,
) -> CapabilityInventoryEntry {
    CapabilityInventoryEntry {
        category,
        name: registration.name,
        status: registration.status,
        reason: if registration.status == classification.status {
            classification.reason
        } else {
            REGISTRY_STATUS_MISMATCH
        },
    }
}

/// Scan only capabilities that are present in the effective parsed profile.
pub fn capability_registry(profile: &Profile) -> Vec<CapabilityFinding> {
    let mut findings = Vec::new();

    for meta in &profile.meta {
        findings.push(CapabilityFinding {
            category: CapabilityCategory::Directive,
            name: format!("#!{}", meta.key),
            status: CapabilityStatus::ParseOnly,
            reason: "module metadata is preserved but does not drive installation or merging"
                .into(),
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
                let name = if requirement
                    .to_ascii_lowercase()
                    .starts_with("#!requirement")
                {
                    "#!REQUIREMENT".to_string()
                } else {
                    requirement.to_ascii_uppercase()
                };
                findings.push(CapabilityFinding {
                    category: CapabilityCategory::Directive,
                    name,
                    status: CapabilityStatus::ParseOnly,
                    reason: "condition is preserved but runtime evaluation is intentionally frozen"
                        .into(),
                    subject: None,
                    source: entry.file().map(display_path),
                    line: Some(entry.line()),
                });
            }

            if let Entry::Include { paths, .. } = entry {
                for path in paths {
                    let remote = looks_like_url(path);
                    findings.push(CapabilityFinding {
                        category: CapabilityCategory::Directive,
                        name: if remote {
                            "#!include (remote)".into()
                        } else {
                            "#!include (local)".into()
                        },
                        status: CapabilityStatus::Active,
                        reason: if remote {
                            "remote include is supported but was preserved because include expansion is disabled"
                        } else {
                            "local include is supported and expands when include loading is enabled"
                        }
                        .into(),
                        subject: Some(if remote {
                            super::remote_cache::redact_remote_url(path)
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
                "proxy" => scan_proxy_entry(&mut findings, entry),
                "proxy group" => scan_group_entry(&mut findings, entry),
                "rule" => scan_rule_entry(&mut findings, entry),
                _ => {}
            }
        }
    }

    findings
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
            "Linux TUN routes require --tun-auto-route; IPv4 TUN/TPROXY gateway admission supports explicit interface/CIDR boundaries; IPv6 capture and MITM are absent".into(),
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

fn scan_proxy_entry(findings: &mut Vec<CapabilityFinding>, entry: &Entry) {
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
    let base = proxy_type_classification(&type_name);
    if matches!(
        base.status,
        CapabilityStatus::Active | CapabilityStatus::Partial
    ) && let Err(error) = outbound_from_proxy_body(body)
    {
        push_dynamic(
            findings,
            CapabilityCategory::ProxyType,
            type_name,
            CapabilityStatus::Unsupported,
            format!("runtime rejected definition: {error}"),
            Some(name.clone()),
            entry,
        );
        return;
    }
    push_classified(
        findings,
        CapabilityCategory::ProxyType,
        type_name,
        base,
        Some(name.clone()),
        entry.file().map(display_path),
        Some(entry.line()),
    );
}

fn scan_group_entry(findings: &mut Vec<CapabilityFinding>, entry: &Entry) {
    let Entry::Named { name, body, .. } = entry else {
        return;
    };
    match parse_group_body(body) {
        Ok(group) => push_classified(
            findings,
            CapabilityCategory::Group,
            group.type_name.to_ascii_lowercase(),
            group_classification(&group.type_name),
            Some(name.clone()),
            entry.file().map(display_path),
            Some(entry.line()),
        ),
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
            let builtin = if rule.rtype.eq_ignore_ascii_case("RULE-SET") {
                rule.value.as_deref().and_then(|name| {
                    if name.eq_ignore_ascii_case("LAN") {
                        Some(classified(
                            CapabilityStatus::Active,
                            "built-in LAN rules expand to .local and the published IPv4/IPv6 local ranges",
                        ))
                    } else if name.eq_ignore_ascii_case("SYSTEM") {
                        Some(classified(
                            CapabilityStatus::Partial,
                            "built-in SYSTEM rules expand to the published domain, user-agent, and process rules; explicit inbounds lack process metadata",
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
                rule.rtype.to_ascii_uppercase(),
                builtin.unwrap_or_else(|| rule_classification(&rule.rtype)),
                builtin.and(rule.value),
                entry.file().map(display_path),
                Some(entry.line()),
            );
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

#[allow(clippy::too_many_arguments)]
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

fn section_classification(name: &str, kind: SectionKind) -> Classification {
    match name.to_ascii_lowercase().as_str() {
        "general" => classified(
            CapabilityStatus::Partial,
            "only the documented runtime key subset affects execution",
        ),
        "proxy" => classified(
            CapabilityStatus::Partial,
            "runtime support depends on each proxy type and its parameters",
        ),
        "proxy group" => classified(
            CapabilityStatus::Partial,
            "core group types run while advanced groups and parameters degrade",
        ),
        "rule" => classified(
            CapabilityStatus::Partial,
            "rule behavior depends on metadata available from the current inbound",
        ),
        "host" => classified(
            CapabilityStatus::Partial,
            "static addresses and per-domain DNS servers are implemented",
        ),
        "ruleset" => classified(
            CapabilityStatus::Active,
            "inline rulesets are expanded when referenced by a rule",
        ),
        "script" => classified(
            CapabilityStatus::Partial,
            "only the minimal SCRIPT rule evaluator runs; JavaScript does not",
        ),
        "url rewrite" | "header rewrite" | "body rewrite" | "map local" | "mitm" | "panel"
        | "keystore" | "wireguard" | "ssid setting" | "replica" | "mtproto" => classified(
            CapabilityStatus::ParseOnly,
            "section is preserved but has no runtime executor",
        ),
        _ if kind == SectionKind::Unknown => classified(
            CapabilityStatus::ParseOnly,
            "unknown section is preserved for diagnostics and ignored at runtime",
        ),
        _ => classified(
            CapabilityStatus::Unsupported,
            "section has no registered runtime capability",
        ),
    }
}

fn general_key_classification(name: &str) -> Classification {
    match name.to_ascii_lowercase().as_str() {
        "mixed-port" | "port" | "http-port" | "http-listen" | "http-listen-port" | "socks-port"
        | "socks5-port" | "socks5-listen" | "socks-listen-port" => classified(
            CapabilityStatus::Active,
            "configures an explicit proxy listener at process start",
        ),
        "loglevel" => classified(
            CapabilityStatus::Active,
            "sets the logging filter when the process starts",
        ),
        "ipv6" => classified(
            CapabilityStatus::Active,
            "controls IPv6 use in DNS and outbound connection resolution",
        ),
        "dns-server" => classified(
            CapabilityStatus::Active,
            "configures plain UDP DNS upstreams",
        ),
        "encrypted-dns-server" | "doh-server" => {
            classified(CapabilityStatus::Active, "configures DoH or DoT upstreams")
        }
        "encrypted-dns-skip-cert-verification" => classified(
            CapabilityStatus::Active,
            "controls certificate verification for encrypted DNS",
        ),
        "encrypted-dns-follow-outbound-mode" => classified(
            CapabilityStatus::Active,
            "routes DoH and DoT endpoint connections through ordered rules and policies",
        ),
        "always-real-ip" => classified(
            CapabilityStatus::Active,
            "excludes matching domains from fake-IP allocation",
        ),
        "skip-proxy" | "exclude-simple-hostnames" => classified(
            CapabilityStatus::Active,
            "selects DIRECT before ordered rule matching",
        ),
        "proxy-test-url" | "internet-test-url" | "test-timeout" => classified(
            CapabilityStatus::Active,
            "configures proxy-group health probes",
        ),
        "http-api" | "external-controller-access" | "http-api-web-dashboard" => classified(
            CapabilityStatus::Active,
            "configures the opt-in control API at process start",
        ),
        "proxy-restricted-to-lan" => classified(
            CapabilityStatus::Active,
            "restricts explicit proxy clients to loopback and private networks",
        ),
        "show-error-page" | "show-error-page-for-reject" => classified(
            CapabilityStatus::Active,
            "controls explicit HTTP proxy error bodies",
        ),
        "geoip-maxmind-url" | "disable-geoip-db-auto-update" => classified(
            CapabilityStatus::Active,
            "configures MaxMind database loading",
        ),
        "allow-wifi-access"
        | "wifi-access-http-port"
        | "wifi-access-socks5-port"
        | "wifi-access-http-auth" => classified(
            CapabilityStatus::Active,
            "configures extra LAN-facing explicit proxy listeners",
        ),
        "read-etc-hosts" => classified(
            CapabilityStatus::Active,
            "consults the operating system hosts file during resolution",
        ),
        "hijack-dns" => classified(
            CapabilityStatus::Active,
            "serves bounded UDP/TCP DNS and intercepts matching IPv4 TUN/TPROXY destinations",
        ),
        "gateway-restricted-to-lan" => classified(
            CapabilityStatus::Active,
            "defaults transparent gateway interfaces to LAN source CIDRs; explicit proxy listeners use proxy-restricted-to-lan instead",
        ),
        "full-header-mode" => classified(
            CapabilityStatus::Partial,
            "affects plain absolute-form HTTP only",
        ),
        "always-raw-tcp-hosts" | "always-raw-tcp-keywords" | "force-http-engine-hosts" => {
            classified(
                CapabilityStatus::Partial,
                "only affects the existing explicit HTTP path without TUN or MITM semantics",
            )
        }
        "bypass-tun" | "tun-excluded-routes" | "tun-included-routes" => classified(
            CapabilityStatus::Partial,
            "applies to opt-in IPv4 policy routes under --tun-auto-route and to manual/managed TPROXY nftables plans, both with effective-UID loop exclusion",
        ),
        "block-quic"
        | "udp-policy-not-supported-behaviour"
        | "proxy-test-udp"
        | "replica"
        | "http-api-tls"
        | "ipv6-vif"
        | "allow-dns-svcb"
        | "use-local-host-item-for-proxy"
        | "dns-failed-server"
        | "icmp-forwarding"
        | "udp-priority"
        | "bypass-system"
        | "proxy-settings-interface"
        | "show-primary-interface-changed-notification"
        | "network-framework"
        | "use-default-policy-if-wifi-not-primary"
        | "wifi-assist"
        | "all-networks"
        | "compatibility-mode"
        | "auto-suspend"
        | "include-all-networks"
        | "include-local-networks"
        | "include-apns"
        | "include-cellular-services"
        | "hide-vpn-icon"
        | "debug-cpu-usage"
        | "debug-memory-usage" => classified(
            CapabilityStatus::ParseOnly,
            "known schema key is accepted but not consumed by the runtime",
        ),
        _ if lookup_general_key(name).is_some() => {
            classified(CapabilityStatus::Unsupported, MISSING_REGISTRY_ENTRY)
        }
        _ => classified(
            CapabilityStatus::Unsupported,
            "unknown General key is ignored by the runtime",
        ),
    }
}

fn rule_classification(name: &str) -> Classification {
    match name.to_ascii_uppercase().as_str() {
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "IP-CIDR" | "IP-CIDR6" | "SRC-IP"
        | "DEST-PORT" | "PROTOCOL" | "AND" | "OR" | "NOT" | "FINAL" => classified(
            CapabilityStatus::Active,
            "matched by the current ordered router",
        ),
        "GEOIP" | "IP-ASN" => classified(
            CapabilityStatus::Partial,
            "matcher is active but requires a compatible MaxMind database",
        ),
        "USER-AGENT" | "URL-REGEX" => classified(
            CapabilityStatus::Partial,
            "full metadata is available only for explicit HTTP requests",
        ),
        "SUBNET" => classified(
            CapabilityStatus::Partial,
            "supports local interface CIDRs and optional SPIKE_SSID but not all network metadata",
        ),
        "SCRIPT" => classified(
            CapabilityStatus::Partial,
            "uses the minimal built-in evaluator rather than JavaScript",
        ),
        "RULE-SET" | "DOMAIN-SET" => classified(
            CapabilityStatus::Partial,
            "inline, local, and cached remote sets load at startup or reload only",
        ),
        "PROCESS-NAME" | "PROCESS-PATH" => classified(
            CapabilityStatus::ParseOnly,
            "current explicit inbounds do not collect process metadata",
        ),
        "IN-PORT" => classified(
            CapabilityStatus::Active,
            "matches the local HTTP, SOCKS5, mixed, or LAN listener port",
        ),
        _ if lookup_rule_type(name).is_some() => {
            classified(CapabilityStatus::Unsupported, MISSING_REGISTRY_ENTRY)
        }
        _ => classified(
            CapabilityStatus::Unsupported,
            "unknown rule type is skipped by the runtime",
        ),
    }
}

fn group_classification(name: &str) -> Classification {
    match name.to_ascii_lowercase().as_str() {
        "select" => classified(
            CapabilityStatus::Active,
            "selects the configured or first available member",
        ),
        "url-test" | "url" => classified(
            CapabilityStatus::Partial,
            "HTTP HEAD health selection is implemented without persistent health state",
        ),
        "fallback" => classified(
            CapabilityStatus::Partial,
            "ordered health fallback is implemented without persistent health state",
        ),
        "load-balance" => classified(
            CapabilityStatus::Partial,
            "round-robin and bounded host persistence are implemented",
        ),
        "smart" => classified(
            CapabilityStatus::Partial,
            "real-traffic scoring, site affinity, adaptive backup connectors, policy priority, and sparse probes are implemented without persistent runtime history",
        ),
        "subnet" | "ssid" => classified(
            CapabilityStatus::ParseOnly,
            "advanced group currently degrades to its default or first member",
        ),
        _ if lookup_group_type(name).is_some() => {
            classified(CapabilityStatus::Unsupported, MISSING_REGISTRY_ENTRY)
        }
        _ => classified(
            CapabilityStatus::Unsupported,
            "unknown group type has no runtime selector",
        ),
    }
}

fn proxy_type_classification(name: &str) -> Classification {
    match name.to_ascii_lowercase().as_str() {
        "direct" => classified(
            CapabilityStatus::Active,
            "direct TCP and UDP forwarding are implemented",
        ),
        "http" | "https" | "socks5" | "socks5-tls" | "ss" | "trojan" | "snell" | "anytls"
        | "hysteria2" | "tuic" | "tuic-v5" | "vmess" | "h2-connect" | "trust-tunnel" => classified(
            CapabilityStatus::Partial,
            "runtime dialer exists with documented protocol and parameter limits",
        ),
        "ssh" | "wireguard" | "tailscale" | "external" => classified(
            CapabilityStatus::ParseOnly,
            "proxy schema is accepted but no runtime dialer exists",
        ),
        _ if lookup_proxy_type(name).is_some() => {
            classified(CapabilityStatus::Unsupported, MISSING_REGISTRY_ENTRY)
        }
        _ => classified(
            CapabilityStatus::Unsupported,
            "unknown proxy type has no runtime dialer",
        ),
    }
}

fn looks_like_url(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

fn display_path(path: impl AsRef<Path>) -> String {
    path.as_ref().display().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    #[test]
    fn compatibility_report_matches_snapshot() {
        let profile = parse_str(
            r#"#!name=Compatibility fixture
[General]
#!include local.conf, https://token@example.test/general.conf?secret=value
mixed-port = 6152 #!REQUIREMENT CORE_VERSION>=22
hijack-dns = *:53
block-quic = all
future-key = value
[Proxy]
Local = direct
Upstream = http, 127.0.0.1, 8080
Shell = ssh, host.example, 22, username=root, password=secret
Future = future-proxy, host.example, 443
[Proxy Group]
Default = select, Local
Adaptive = smart, Local
[Rule]
DOMAIN,example.com,Default
GEOIP,US,Default
PROCESS-NAME,curl,Default
FUTURE-RULE,value,Default #!MACOS-ONLY
[MITM]
enabled = true
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

        let report = compat_report(&profile, Path::new("compat-fixture.conf"));
        let actual = serde_json::to_string_pretty(&report).unwrap();
        let expected = include_str!("../../testdata/snapshots/compat-report.json").trim();
        assert_eq!(actual, expected);
    }

    #[test]
    fn invalid_runnable_proxy_is_reported_as_unsupported() {
        let profile = parse_str(
            "[Proxy]\nBad = ss, 127.0.0.1, 8388, encrypt-method=none, password=x\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let findings = capability_registry(&profile);
        let proxy = findings
            .iter()
            .find(|finding| finding.category == CapabilityCategory::ProxyType)
            .unwrap();
        assert_eq!(proxy.name, "ss");
        assert_eq!(proxy.status, CapabilityStatus::Unsupported);
        assert!(proxy.reason.contains("unsupported shadowsocks method"));
    }

    #[test]
    fn tun_route_keys_are_partial_for_opt_in_ipv4_routing() {
        let profile = parse_str(
            "[General]\n\
             bypass-tun = 10.0.0.0/8\n\
             tun-excluded-routes = 192.168.0.0/16\n\
             tun-included-routes = 192.168.1.0/24\n\
             ipv6-vif = off\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let findings = capability_registry(&profile);

        for key in ["bypass-tun", "tun-excluded-routes", "tun-included-routes"] {
            let finding = findings.iter().find(|finding| finding.name == key).unwrap();
            assert_eq!(finding.status, CapabilityStatus::Partial);
            assert!(finding.reason.contains("--tun-auto-route"));
        }
        let ipv6 = findings
            .iter()
            .find(|finding| finding.name == "ipv6-vif")
            .unwrap();
        assert_eq!(ipv6.status, CapabilityStatus::ParseOnly);
    }

    #[test]
    fn builtin_rulesets_report_their_runtime_limits() {
        let profile = parse_str(
            "[Rule]\nRULE-SET,LAN,DIRECT\nRULE-SET,SYSTEM,DIRECT\nFINAL,DIRECT\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let findings = capability_registry(&profile);
        let rulesets: Vec<_> = findings
            .iter()
            .filter(|finding| finding.name == "RULE-SET")
            .collect();

        assert_eq!(rulesets.len(), 2);
        assert_eq!(rulesets[0].subject.as_deref(), Some("LAN"));
        assert_eq!(rulesets[0].status, CapabilityStatus::Active);
        assert!(rulesets[0].reason.contains("IPv4/IPv6 local ranges"));
        assert_eq!(rulesets[1].subject.as_deref(), Some("SYSTEM"));
        assert_eq!(rulesets[1].status, CapabilityStatus::Partial);
        assert!(rulesets[1].reason.contains("lack process metadata"));
    }
}
