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
struct CapabilityRegistration {
    name: &'static str,
    status: CapabilityStatus,
}

const fn registered(name: &'static str, status: CapabilityStatus) -> CapabilityRegistration {
    CapabilityRegistration { name, status }
}

const GENERAL_CAPABILITIES: &[CapabilityRegistration] = &[
    registered("loglevel", CapabilityStatus::Active),
    registered("log-file-size-limit", CapabilityStatus::Active),
    registered("ipv6", CapabilityStatus::Active),
    registered("ipv6-vif", CapabilityStatus::Active),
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
    registered("allow-dns-svcb", CapabilityStatus::Active),
    registered("use-local-host-item-for-proxy", CapabilityStatus::Active),
    registered("skip-proxy", CapabilityStatus::Active),
    registered("exclude-simple-hostnames", CapabilityStatus::Active),
    registered("bypass-system", CapabilityStatus::ParseOnly),
    registered("bypass-tun", CapabilityStatus::Partial),
    registered("tun-excluded-routes", CapabilityStatus::Partial),
    registered("tun-included-routes", CapabilityStatus::Partial),
    registered("replica", CapabilityStatus::ParseOnly),
    registered("force-http-engine-hosts", CapabilityStatus::Active),
    registered("always-raw-tcp-hosts", CapabilityStatus::Active),
    registered("always-raw-tcp-keywords", CapabilityStatus::Active),
    registered("http-rewrite-enabled", CapabilityStatus::Active),
    registered("internet-test-url", CapabilityStatus::Active),
    registered("proxy-test-url", CapabilityStatus::Active),
    registered("test-timeout", CapabilityStatus::Active),
    registered("proxy-test-udp", CapabilityStatus::Active),
    registered("external-controller-access", CapabilityStatus::Active),
    registered("http-api", CapabilityStatus::Active),
    registered("http-api-tls", CapabilityStatus::Active),
    registered("http-api-web-dashboard", CapabilityStatus::Active),
    registered("show-error-page", CapabilityStatus::Active),
    registered("show-error-page-for-reject", CapabilityStatus::Active),
    registered("full-header-mode", CapabilityStatus::Active),
    registered("geoip-maxmind-url", CapabilityStatus::Active),
    registered("asn-maxmind-url", CapabilityStatus::Active),
    registered("disable-geoip-db-auto-update", CapabilityStatus::Active),
    registered(
        "udp-policy-not-supported-behaviour",
        CapabilityStatus::Active,
    ),
    registered("udp-priority", CapabilityStatus::Active),
    registered("block-quic", CapabilityStatus::Active),
    registered("icmp-forwarding", CapabilityStatus::Active),
    registered("proxy-restricted-to-lan", CapabilityStatus::Active),
    registered("gateway-restricted-to-lan", CapabilityStatus::Active),
    registered("allow-wifi-access", CapabilityStatus::Active),
    registered("allow-hotspot-access", CapabilityStatus::ParseOnly),
    registered("wifi-access-http-port", CapabilityStatus::Active),
    registered("wifi-access-socks5-port", CapabilityStatus::Active),
    registered("wifi-access-http-auth", CapabilityStatus::Active),
    registered("wifi-assist", CapabilityStatus::ParseOnly),
    registered("all-networks", CapabilityStatus::ParseOnly),
    registered("all-hybrid", CapabilityStatus::ParseOnly),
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
    registered("set-system-socks-proxy", CapabilityStatus::ParseOnly),
    registered("subnet-exp-wifi-always-match", CapabilityStatus::ParseOnly),
    registered("http-listen", CapabilityStatus::Active),
    registered("interface", CapabilityStatus::Active),
    registered("socks-interface", CapabilityStatus::Active),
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
    registered("dns-failed-server", CapabilityStatus::Active),
    registered("doh-server", CapabilityStatus::Active),
    registered("doh-skip-cert-verification", CapabilityStatus::Active),
    registered("doh-follow-outbound-mode", CapabilityStatus::Active),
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
    registered("DOMAIN-WILDCARD", CapabilityStatus::Active),
    registered("DOMAIN-SET", CapabilityStatus::Active),
    registered("IP-CIDR", CapabilityStatus::Active),
    registered("IP-CIDR6", CapabilityStatus::Active),
    registered("GEOIP", CapabilityStatus::Active),
    registered("IP-ASN", CapabilityStatus::Active),
    registered("USER-AGENT", CapabilityStatus::Active),
    registered("URL-REGEX", CapabilityStatus::Active),
    registered("PROCESS-NAME", CapabilityStatus::Active),
    registered("PROCESS-PATH", CapabilityStatus::Active),
    registered("PROCESS-CGROUP", CapabilityStatus::Active),
    registered("MAC-ADDRESS", CapabilityStatus::Active),
    registered("DEVICE-NAME", CapabilityStatus::Active),
    registered("SRC-IP", CapabilityStatus::Active),
    registered("SRC-PORT", CapabilityStatus::Active),
    registered("IN-PORT", CapabilityStatus::Active),
    registered("DEST-PORT", CapabilityStatus::Active),
    registered("PROTOCOL", CapabilityStatus::Active),
    registered("HOSTNAME-TYPE", CapabilityStatus::Active),
    registered("CELLULAR-RADIO", CapabilityStatus::Active),
    registered("CELLULAR-CARRIER", CapabilityStatus::Active),
    registered("SUBNET", CapabilityStatus::Active),
    registered("SCRIPT", CapabilityStatus::Active),
    registered("RULE-SET", CapabilityStatus::Active),
    registered("AND", CapabilityStatus::Active),
    registered("OR", CapabilityStatus::Active),
    registered("NOT", CapabilityStatus::Active),
    registered("FINAL", CapabilityStatus::Active),
];

const GROUP_CAPABILITIES: &[CapabilityRegistration] = &[
    registered("select", CapabilityStatus::Active),
    registered("url-test", CapabilityStatus::Active),
    registered("fallback", CapabilityStatus::Active),
    registered("load-balance", CapabilityStatus::Active),
    registered("subnet", CapabilityStatus::Active),
    registered("ssid", CapabilityStatus::Active),
    registered("smart", CapabilityStatus::Active),
    registered("url", CapabilityStatus::Active),
];

const PROXY_CAPABILITIES: &[CapabilityRegistration] = &[
    registered("http", CapabilityStatus::Active),
    registered("https", CapabilityStatus::Active),
    registered("h2-connect", CapabilityStatus::Active),
    registered("masque", CapabilityStatus::Active),
    registered("socks5", CapabilityStatus::Active),
    registered("socks5-tls", CapabilityStatus::Active),
    registered("ss", CapabilityStatus::Active),
    registered("snell", CapabilityStatus::Active),
    registered("vmess", CapabilityStatus::Active),
    registered("vless", CapabilityStatus::Partial),
    registered("trojan", CapabilityStatus::Active),
    registered("tuic", CapabilityStatus::Active),
    registered("tuic-v5", CapabilityStatus::Active),
    registered("hysteria2", CapabilityStatus::Active),
    registered("anytls", CapabilityStatus::Active),
    registered("trust-tunnel", CapabilityStatus::Active),
    registered("ssh", CapabilityStatus::Active),
    registered("wireguard", CapabilityStatus::Active),
    registered("tailscale", CapabilityStatus::Active),
    registered("direct", CapabilityStatus::Active),
    registered("reject", CapabilityStatus::Active),
    registered("reject-drop", CapabilityStatus::Active),
    registered("reject-no-drop", CapabilityStatus::Active),
    registered("reject-tinygif", CapabilityStatus::Active),
    registered("external", CapabilityStatus::Active),
];

const PROXY_PARAMETER_CAPABILITIES: &[CapabilityRegistration] = &[
    registered("interface", CapabilityStatus::Active),
    registered("allow-other-interface", CapabilityStatus::Active),
    registered("dns-follow-interface", CapabilityStatus::Active),
    registered("no-error-alert", CapabilityStatus::ParseOnly),
    registered("ip-version", CapabilityStatus::Active),
    registered("hybrid", CapabilityStatus::ParseOnly),
    registered("tfo", CapabilityStatus::Active),
    registered("tos", CapabilityStatus::Active),
    registered("ecn", CapabilityStatus::Partial),
    registered("block-quic", CapabilityStatus::Active),
    registered("test-url", CapabilityStatus::Active),
    registered("test-timeout", CapabilityStatus::Active),
    registered("test-udp", CapabilityStatus::Active),
    registered("underlying-proxy", CapabilityStatus::Active),
    registered("skip-cert-verify", CapabilityStatus::Partial),
    registered("skip-server-cert-verify", CapabilityStatus::Partial),
    registered("sni", CapabilityStatus::Partial),
    registered("server-cert-fingerprint-sha256", CapabilityStatus::Partial),
    registered("server-cert-verify-name", CapabilityStatus::Active),
    registered("alpn", CapabilityStatus::Partial),
    registered("client-cert", CapabilityStatus::Partial),
    registered("shadow-tls-password", CapabilityStatus::Partial),
    registered("shadow-tls-sni", CapabilityStatus::Partial),
    registered("shadow-tls-version", CapabilityStatus::Partial),
    registered("always-use-connect", CapabilityStatus::Active),
    registered("headers", CapabilityStatus::Active),
    registered("max-streams", CapabilityStatus::Active),
    registered("udp-relay", CapabilityStatus::Partial),
    registered("skip-common-name-verify", CapabilityStatus::Active),
    registered("encrypt-method", CapabilityStatus::Partial),
    registered("password", CapabilityStatus::Active),
    registered("obfs", CapabilityStatus::Partial),
    registered("ech-config", CapabilityStatus::Partial),
    registered("obfs-host", CapabilityStatus::Active),
    registered("obfs-uri", CapabilityStatus::Active),
    registered("plugin", CapabilityStatus::Active),
    registered("plugin-opts", CapabilityStatus::Active),
    registered("udp-port", CapabilityStatus::Active),
    registered("psk", CapabilityStatus::Active),
    registered("version", CapabilityStatus::Partial),
    registered("reuse", CapabilityStatus::Active),
    registered("mode", CapabilityStatus::Active),
    registered("user-key", CapabilityStatus::Active),
    registered("username", CapabilityStatus::Active),
    registered("ws", CapabilityStatus::Active),
    registered("ws-path", CapabilityStatus::Active),
    registered("ws-headers", CapabilityStatus::Active),
    registered("ws-http-upgrade", CapabilityStatus::Active),
    registered("vmess-aead", CapabilityStatus::Partial),
    registered("encryption", CapabilityStatus::Partial),
    registered("tls", CapabilityStatus::Active),
    registered("reality-public-key", CapabilityStatus::Active),
    registered("reality-mldsa65-verify", CapabilityStatus::Active),
    registered("reality-short-id", CapabilityStatus::Active),
    registered("client-fingerprint", CapabilityStatus::Active),
    registered("h3", CapabilityStatus::Active),
    registered("client-random-auth-key", CapabilityStatus::Active),
    registered("client-random-prefix", CapabilityStatus::Active),
    registered("token", CapabilityStatus::Active),
    registered("port-hopping", CapabilityStatus::Active),
    registered("port-hopping-interval", CapabilityStatus::Active),
    registered("uuid", CapabilityStatus::Active),
    registered("download-bandwidth", CapabilityStatus::Active),
    registered("upload-bandwidth", CapabilityStatus::Active),
    registered("salamander-password", CapabilityStatus::Active),
    registered("gecko-password", CapabilityStatus::Active),
    registered("private-key", CapabilityStatus::Active),
    registered("idle-timeout", CapabilityStatus::Active),
    registered("server-fingerprint", CapabilityStatus::Active),
    registered("section-name", CapabilityStatus::Partial),
    registered("exec", CapabilityStatus::Active),
    registered("local-port", CapabilityStatus::Active),
    registered("addresses", CapabilityStatus::Active),
    registered("args", CapabilityStatus::Active),
];

const GROUP_PARAMETER_CAPABILITIES: &[CapabilityRegistration] = &[
    registered("include-all-proxies", CapabilityStatus::Active),
    registered("include-other-group", CapabilityStatus::Active),
    registered("policy-regex-filter", CapabilityStatus::Active),
    registered("policy-path", CapabilityStatus::Active),
    registered("policy-path-regex-filter", CapabilityStatus::Active),
    registered("external-policy-modifier", CapabilityStatus::Active),
    registered("external-policy-name-prefix", CapabilityStatus::Active),
    registered("update-interval", CapabilityStatus::Active),
    registered("hidden", CapabilityStatus::Active),
    registered("category", CapabilityStatus::Active),
    registered("no-alert", CapabilityStatus::ParseOnly),
    registered("icon-url", CapabilityStatus::ParseOnly),
    registered("url", CapabilityStatus::ParseOnly),
    registered("interval", CapabilityStatus::Active),
    registered("timeout", CapabilityStatus::Active),
    registered("evaluate-before-use", CapabilityStatus::Active),
    registered("underlying-proxy", CapabilityStatus::Active),
    registered("tolerance", CapabilityStatus::Active),
    registered("persistent", CapabilityStatus::Active),
    registered("default", CapabilityStatus::Active),
    registered("cellular", CapabilityStatus::Active),
    registered("policy-priority", CapabilityStatus::Active),
];

const RULE_MODIFIER_CAPABILITIES: &[CapabilityRegistration] = &[
    registered("no-resolve", CapabilityStatus::Active),
    registered("extended-matching", CapabilityStatus::Active),
    registered("requires-resolve", CapabilityStatus::Partial),
    registered("force-remote-dns", CapabilityStatus::ParseOnly),
    registered("dns-failed", CapabilityStatus::Active),
    registered("pre-matching", CapabilityStatus::Active),
    // Processes working for an app are known on macOS and Linux, not Windows.
    registered("include-children", CapabilityStatus::Active),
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
            + RULE_MODIFIER_CAPABILITIES.len()
            + GROUP_CAPABILITIES.len()
            + GROUP_PARAMETER_CAPABILITIES.len()
            + PROXY_CAPABILITIES.len()
            + PROXY_PARAMETER_CAPABILITIES.len(),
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
    inventory.extend(RULE_MODIFIER_CAPABILITIES.iter().map(|registration| {
        inventory_entry(
            CapabilityCategory::RuleModifier,
            *registration,
            rule_modifier_inventory_classification(registration.name),
        )
    }));
    inventory.extend(GROUP_CAPABILITIES.iter().map(|registration| {
        inventory_entry(
            CapabilityCategory::Group,
            *registration,
            group_classification(registration.name),
        )
    }));
    inventory.extend(GROUP_PARAMETER_CAPABILITIES.iter().map(|registration| {
        inventory_entry(
            CapabilityCategory::GroupParameter,
            *registration,
            group_parameter_inventory_classification(registration.name),
        )
    }));
    inventory.extend(PROXY_CAPABILITIES.iter().map(|registration| {
        inventory_entry(
            CapabilityCategory::ProxyType,
            *registration,
            proxy_type_classification(registration.name),
        )
    }));
    inventory.extend(PROXY_PARAMETER_CAPABILITIES.iter().map(|registration| {
        inventory_entry(
            CapabilityCategory::ProxyParameter,
            *registration,
            proxy_parameter_inventory_classification(registration.name),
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
                "rule" => scan_rule_entry(&mut findings, entry),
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
        classified(
            CapabilityStatus::Partial,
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
                        Some(classified(
                            CapabilityStatus::Active,
                            "built-in LAN rules expand to .local and the published IPv4/IPv6 local ranges",
                        ))
                    } else if name.eq_ignore_ascii_case("SYSTEM") {
                        Some(classified(
                            CapabilityStatus::Partial,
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
            Ok(seconds) if seconds < 0 => classified(
                CapabilityStatus::Active,
                "negative interval disables automatic refresh while retaining manual refresh",
            ),
            Ok(_) => classified(
                CapabilityStatus::Active,
                "parameter configures the cached remote set refresh interval",
            ),
            Err(_) => classified(
                CapabilityStatus::Unsupported,
                "remote set update interval must be an integer number of seconds",
            ),
        };
    }
    if matches!(name, "notification-text" | "notification-interval") {
        if name == "notification-interval" && value.trim().parse::<u64>().is_err() {
            return classified(
                CapabilityStatus::Unsupported,
                "notification interval must be a non-negative integer number of seconds",
            );
        }
        return classified(
            CapabilityStatus::Active,
            "used rules publish throttled rule.notification events and notification script events; macOS host clients deliver system notifications",
        );
    }
    if name == "always-capture" {
        if value.trim().is_empty() {
            return classified(
                CapabilityStatus::Unsupported,
                "always-capture requires a non-empty session name",
            );
        }
        return classified(
            CapabilityStatus::Active,
            "matched HTTP requests are captured under the named session even when global capture is disabled",
        );
    }
    classified(
        CapabilityStatus::Unsupported,
        "key=value rule parameter is preserved but has no registered runtime semantics",
    )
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
