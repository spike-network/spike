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
    registered("reality-short-id", CapabilityStatus::Active),
    registered("client-fingerprint", CapabilityStatus::Partial),
    registered("h3", CapabilityStatus::Active),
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
    registered("extended-routing", CapabilityStatus::ParseOnly),
    registered("pre-matching", CapabilityStatus::Active),
    // Processes working for an app are known on macOS and Linux, not Windows.
    registered("include-children", CapabilityStatus::Partial),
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
                            crate::runtime::provider::remote_cache::display_remote_resource(path)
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
            CapabilityStatus::Active,
            "ordered static/server mappings and domain-only RULE-SET or DOMAIN-SET bindings are implemented; set bindings support addresses, aliases (including `target, server:dns`) or resolvers, not scripts; with scripting enabled, ordinary/wildcard DNS script actions share bounded singleflight dispatch for cold queries and cache refreshes",
        ),
        "device" => classified(
            CapabilityStatus::Active,
            "static MAC-keyed gateway device names are active on Linux transparent traffic and macOS/Windows IPv4 managed TUN gateways; persistent overrides are available through the Control API",
        ),
        "ruleset" => classified(
            CapabilityStatus::Active,
            "inline rulesets are expanded when referenced by a rule; wildcard detached includes import named sections with physical origins and reject duplicate names",
        ),
        "script" => classified(
            CapabilityStatus::Active,
            "JavaScript runs in a bounded QuickJS-NG sandbox with network-changed, engine-started, profile-reloaded and notification events; file-backed scripts support individual, batch and scheduled resource refreshes; notification handlers cannot post notifications; $httpAPI invokes the in-process Surge-compatible control surface without network credentials; the Apple-only engine choice is parsed and a single engine runs on every platform",
        ),
        "module" => classified(
            CapabilityStatus::Partial,
            "local and catalog-enabled .sgmodule overlays are applied before validation; MTProto and parse-only Snell Server replace their entire sections, without inheriting earlier keys; IP Rewrite lines are prepended in module declaration order; declared case-sensitive parameters support name:default with triple-brace placeholders and legacy query-string defaults with percent placeholders; undeclared placeholders remain literal; the Control API exposes arguments-desc and supports installed module management, source-scoped local enable states and persistent parameters, and transactional local source imports and edits; runtime loads skip modules whose #!system lists only other platforms; requirement metadata is retained without evaluation",
        ),
        "mtproto" => classified(
            CapabilityStatus::Active,
            "Telegram MTProxy inbound: secret auth, DC map, PROTOCOL,MTProto, AES-CTR relay",
        ),
        "port forwarding" => classified(
            CapabilityStatus::Active,
            "raw TCP listeners forward through a fixed policy or normal rule matching",
        ),
        "keystore" => classified(
            CapabilityStatus::Active,
            "PKCS#12 entries provide TLS client certificates and the MITM signing CA, and OpenSSH keys authenticate SSH policies",
        ),
        "wireguard" => classified(
            CapabilityStatus::Active,
            "WireGuard sections configure the userspace TCP/UDP policy runtime; wildcard detached includes import named sections with physical origins and reject duplicate names",
        ),
        "tailscale" => classified(
            CapabilityStatus::Active,
            "Tailscale sections configure an isolated official userspace daemon for TCP/UDP policies; wildcard detached includes import named sections with physical origins and reject duplicate names",
        ),
        "mitm" => classified(
            CapabilityStatus::Active,
            "decrypts matching HTTP CONNECT, SOCKS CONNECT, and peeked transparent TCP hostnames; HTTP/1.1 and optional HTTP/2 MITM apply URL/Header/Body Rewrite and Map Local and route each decrypted request by URL and User-Agent; auto-quic-block drops matching dest-host or QUIC Initial SNI",
        ),
        "url rewrite" => classified(
            CapabilityStatus::Active,
            "rewrites, redirects, or rejects HTTP-engine URLs, including MITM-decrypted HTTPS",
        ),
        "ip rewrite" => classified(
            CapabilityStatus::Active,
            "ordered IPv4/IPv6 reflect, reject and drop actions run at TUN ingress before flow creation; only destinations routed into TUN are affected, not explicit proxy or TPROXY traffic; process-local action counters survive reload but reset on engine restart",
        ),
        "header rewrite" => classified(
            CapabilityStatus::Active,
            "adds, deletes, or replaces HTTP request and response headers on the HTTP engine path",
        ),
        "body rewrite" => classified(
            CapabilityStatus::Active,
            "regex and jq request/response rewrites apply on the HTTP engine path with 32 MiB request and 10 MiB response bounds",
        ),
        "map local" => classified(
            CapabilityStatus::Active,
            "returns text, tiny-gif, base64, local file, or cached remote file responses on the HTTP engine path",
        ),
        "panel" => classified(
            CapabilityStatus::Partial,
            "static content and on-demand generic script results are available through the native Control API and embedded commands; refresh intervals are checked on request, with cached content retained on failure; the macOS host supplies a Panels submenu, while headless clients render their own presentation",
        ),
        "ssid setting" => classified(
            CapabilityStatus::Active,
            "ordered per-network DNS and TFO overrides apply at startup, reload, Core network events and identity updates; TFO covers policy TCP and owned DNS TCP/DoT/direct DoH, UDP truncation retries and bound/captured connector bootstrap views, but not all unowned bootstrap paths; status reports requested values, not negotiated TFO; Mac Wi-Fi identifiers require OS authorization; the Mac host suspends and restores system proxy/capture without stopping explicit listeners, preserving user preferences; cellular-fallback applies only on iOS",
        ),
        "replica" => classified(
            CapabilityStatus::ParseOnly,
            "legacy HTTP capture configuration is preserved but is not a current compatibility target",
        ),
        "ponte" => classified(
            CapabilityStatus::ParseOnly,
            "the app- and iCloud-managed device mesh is outside the CLI/API product shape",
        ),
        "testing" => classified(
            CapabilityStatus::Active,
            "bounded download/upload throughput tasks are available through the CLI and Control API",
        ),
        "dhcp" => classified(
            CapabilityStatus::ParseOnly,
            "the desktop gateway DHCP service is delegated to Linux service infrastructure",
        ),
        "snell server" => classified(
            CapabilityStatus::ParseOnly,
            "the built-in inbound Snell server is not implemented in the current runtime scope",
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
        "interface" | "socks-interface" => classified(
            CapabilityStatus::Active,
            "sets the IP literal for the corresponding legacy HTTP or SOCKS proxy port; startup host overrides still apply",
        ),
        "http-listen" => classified(
            CapabilityStatus::Active,
            "configures HTTP IP listeners with optional per-listener Basic credentials; explicit shared proxy authentication takes precedence",
        ),
        "socks5-listen" => classified(
            CapabilityStatus::Active,
            "configures a protocol-specific comma-separated IP listener list; per-listener credentials are unsupported, use shared proxy authentication",
        ),
        "mixed-port" | "port" | "http-port" | "http-listen-port" | "socks-port" | "socks5-port"
        | "socks-listen-port" => classified(
            CapabilityStatus::Active,
            "configures an explicit proxy listener at process start",
        ),
        "loglevel" => classified(
            CapabilityStatus::Active,
            "sets the logging filter when the process starts",
        ),
        "log-file-size-limit" => classified(
            CapabilityStatus::Active,
            "caps the runtime log file in MB for every log level; applied at start and on reload",
        ),
        "ipv6" => classified(
            CapabilityStatus::Active,
            "controls IPv6 use in DNS and outbound connection resolution",
        ),
        "ipv6-vif" => classified(
            CapabilityStatus::Active,
            "configures Linux TUN IPv6 addressing and TPROXY IPv6 listeners plus TCP/UDP/DNS, fake IPs, fragments, ICMPv6, family-scoped policy routing, and fail-closed forwarded-client admission in disabled/off, auto, or always mode; the macOS traditional TUN plan uses the same mode for its IPv6 address and routes; privileged three-namespace tests cover forwarded IPv4 and IPv6 clients",
        ),
        "dns-server" => classified(
            CapabilityStatus::Active,
            "configures plain UDP endpoints or persistent tcp:// DNS upstreams for destinations and snapshot-bound proxy endpoints, following ordered Host overrides",
        ),
        "encrypted-dns-server" | "doh-server" => classified(
            CapabilityStatus::Active,
            "configures TCP DNS, DoH, DoH3, DoT, or DoQ upstreams for destinations and snapshot-bound proxy endpoints without a Host override",
        ),
        "encrypted-dns-skip-cert-verification" | "doh-skip-cert-verification" => classified(
            CapabilityStatus::Active,
            "controls certificate verification for encrypted DNS",
        ),
        "encrypted-dns-follow-outbound-mode" | "doh-follow-outbound-mode" => classified(
            CapabilityStatus::Active,
            "routes TCP DNS, DoH, DoH3, DoT, and DoQ endpoint connections through ordered rules and policies",
        ),
        "always-real-ip" => classified(
            CapabilityStatus::Active,
            "excludes matching domains from fake-IP allocation",
        ),
        "allow-dns-svcb" => classified(
            CapabilityStatus::Active,
            "permits SVCB/HTTPS type 65 relay; the default DNS responder returns NOTIMP",
        ),
        "skip-proxy" => classified(
            CapabilityStatus::Active,
            "bypasses ordered policy rules with DIRECT; run --disable-skip-proxy disables the bypass",
        ),
        "exclude-simple-hostnames" => classified(
            CapabilityStatus::Active,
            "the macOS and Windows hosts apply the active profile value to the system proxy; defaults to false; Linux has no desktop system-proxy integration and policy routing is unchanged",
        ),
        "proxy-test-url" | "internet-test-url" | "test-timeout" => classified(
            CapabilityStatus::Active,
            "configures proxy-group health probes",
        ),
        "proxy-test-udp" => classified(
            CapabilityStatus::Active,
            "configures policy UDP relay health checks using a DNS round-trip",
        ),
        "http-api" | "external-controller-access" | "http-api-web-dashboard" => classified(
            CapabilityStatus::Active,
            "configures the opt-in control API at process start, including native and compatible active-database GeoIP lookups",
        ),
        "proxy-restricted-to-lan" => classified(
            CapabilityStatus::Active,
            "restricts explicit proxy clients to loopback and private networks",
        ),
        "show-error-page" | "show-error-page-for-reject" => classified(
            CapabilityStatus::Active,
            "controls explicit HTTP proxy error bodies",
        ),
        "geoip-maxmind-url" | "asn-maxmind-url" | "disable-geoip-db-auto-update" => classified(
            CapabilityStatus::Active,
            "configures MaxMind database loading, provider inventory, explicit updates and weekly automatic refresh",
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
        "use-local-host-item-for-proxy" => classified(
            CapabilityStatus::Active,
            "encodes a randomly selected direct [Host] IP mapping as the final proxy target while preserving the original hostname for routing",
        ),
        "dns-failed-server" => classified(
            CapabilityStatus::Active,
            "tries configured plain UDP/TCP fallback endpoints only after the normal resolver chain fails, while dedicated encrypted DNS remains fail closed",
        ),
        "hijack-dns" => classified(
            CapabilityStatus::Active,
            "serves bounded UDP/TCP DNS and intercepts matching IPv4/IPv6 TUN and TPROXY destinations; Fake-IP leases share one allocator across live generations, and flushed addresses remain reserved until lease expiry",
        ),
        "http-api-tls" => classified(
            CapabilityStatus::Active,
            "serves the TCP control API over TLS with an address certificate signed by the configured [MITM] CA",
        ),
        "gateway-restricted-to-lan" => classified(
            CapabilityStatus::Active,
            "defaults transparent gateway interfaces to LAN source CIDRs; explicit proxy listeners use proxy-restricted-to-lan instead",
        ),
        "full-header-mode" => classified(
            CapabilityStatus::Active,
            "legacy key that preserves hop-by-hop headers on plain absolute-form HTTP only",
        ),
        "always-raw-tcp-hosts" | "always-raw-tcp-keywords" => classified(
            CapabilityStatus::Active,
            "skips MITM and the HTTP engine on matching hosts, including SOCKS and transparent peek",
        ),
        "force-http-engine-hosts" => classified(
            CapabilityStatus::Active,
            "forces matching cleartext TCP through the HTTP engine on explicit HTTP, SOCKS, and transparent peek; never decrypts TLS",
        ),
        "http-rewrite-enabled" => classified(
            CapabilityStatus::Active,
            "enables or disables URL, header, body, and Map Local processing without changing MITM decryption",
        ),
        "bypass-tun" | "tun-excluded-routes" | "tun-included-routes" => classified(
            CapabilityStatus::Partial,
            "applies to opt-in IPv4/IPv6 policy routes under --tun-auto-route and to manual/managed TPROXY nftables plans, both with effective-UID loop exclusion",
        ),
        "udp-policy-not-supported-behaviour" => classified(
            CapabilityStatus::Active,
            "uses REJECT (the safe default) or DIRECT when SOCKS5, TUN, TPROXY, DNS follow-outbound, or a recursive datagram chain resolves to a policy without UDP relay",
        ),
        "udp-priority" => classified(
            CapabilityStatus::Active,
            "uses a bounded 8:1 UDP/TCP scheduler on the shared Linux TUN egress writer",
        ),
        "block-quic" => classified(
            CapabilityStatus::Active,
            "drops classified QUIC datagrams on transparent TUN and TPROXY paths according to the global and resolved leaf policy modes",
        ),
        "icmp-forwarding" => classified(
            CapabilityStatus::Active,
            "forwards IPv4 and IPv6 echo requests captured by Linux or macOS TUN through family-specific direct ping sockets; ICMP does not traverse proxy policies",
        ),
        "replica" => classified(
            CapabilityStatus::ParseOnly,
            "legacy HTTP capture configuration is preserved but is not a current compatibility target",
        ),
        "bypass-system"
        | "all-networks"
        | "proxy-settings-interface"
        | "show-primary-interface-changed-notification"
        | "network-framework"
        | "use-default-policy-if-wifi-not-primary" => classified(
            CapabilityStatus::ParseOnly,
            "legacy Apple-platform setting is accepted for older shared profiles but has no Linux runtime effect",
        ),
        "wifi-assist"
        | "all-hybrid"
        | "allow-hotspot-access"
        | "compatibility-mode"
        | "auto-suspend"
        | "include-all-networks"
        | "include-local-networks"
        | "include-apns"
        | "include-cellular-services"
        | "hide-vpn-icon" => classified(
            CapabilityStatus::ParseOnly,
            "iOS Network Extension or cellular behavior has no Linux runtime equivalent",
        ),
        "set-system-socks-proxy" => classified(
            CapabilityStatus::ParseOnly,
            "parsed for the macOS host system-proxy settings; the Linux headless runtime does not manage system proxies",
        ),
        "subnet-exp-wifi-always-match" => classified(
            CapabilityStatus::ParseOnly,
            "macOS system-proxy or primary-Wi-Fi integration is not part of the Linux headless runtime",
        ),
        "debug-cpu-usage" | "debug-memory-usage" => classified(
            CapabilityStatus::ParseOnly,
            "client support diagnostics are replaced by standard headless metrics and profiling tools",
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
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-WILDCARD" | "IP-CIDR"
        | "IP-CIDR6" | "SRC-IP" | "SRC-PORT" | "DEST-PORT" | "PROTOCOL" | "HOSTNAME-TYPE"
        | "AND" | "OR" | "NOT" | "FINAL" => classified(
            CapabilityStatus::Active,
            "matched by the current ordered router",
        ),
        "GEOIP" | "IP-ASN" => classified(
            CapabilityStatus::Active,
            "matcher supports UNKNOWN for empty results from a loaded compatible MaxMind database; unresolved domains still follow DNS and no-resolve semantics",
        ),
        "USER-AGENT" | "URL-REGEX" => classified(
            CapabilityStatus::Active,
            "full metadata is available for explicit HTTP and HTTP-engine requests, including MITM-decrypted HTTPS; other SOCKS, transparent TCP, and UDP flows have none",
        ),
        "SUBNET" => classified(
            CapabilityStatus::Active,
            "uses the current Linux interface snapshot plus optional injected Wi-Fi and cellular metadata; Windows reads the Wi-Fi SSID/BSSID subject to location permission",
        ),
        "CELLULAR-RADIO" | "CELLULAR-CARRIER" => classified(
            CapabilityStatus::Active,
            "matches injected Linux cellular metadata and does not fabricate unavailable platform state",
        ),
        "SCRIPT" => classified(
            CapabilityStatus::Active,
            "evaluates the named JavaScript rule script; failure is treated as a non-match",
        ),
        "RULE-SET" | "DOMAIN-SET" => classified(
            CapabilityStatus::Active,
            "inline, local and cached remote sets load through validated snapshots; provider inventory preserves actual reference types and nested or Host-only sources",
        ),
        "PROCESS-NAME" | "PROCESS-PATH" | "PROCESS-CGROUP" => classified(
            CapabilityStatus::Active,
            "same-host Linux, macOS and Windows TCP/UDP flows receive bounded best-effort process metadata; forwarded clients and PROCESS-CGROUP outside Linux stay unknown",
        ),
        "MAC-ADDRESS" => classified(
            CapabilityStatus::Active,
            "Linux transparent and macOS/Windows IPv4 managed TUN gateway traffic receives bounded same-L2 neighbor metadata; local, routed, and unavailable neighbors do not match",
        ),
        "DEVICE-NAME" => classified(
            CapabilityStatus::Active,
            "gateway traffic can match case-sensitive device-name globs after same-L2 MAC resolution and profile/API mapping; macOS/Windows managed TUN gateways support IPv4 only",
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
            CapabilityStatus::Active,
            "HTTP HEAD health selection and bounded persistent health state are implemented",
        ),
        "fallback" => classified(
            CapabilityStatus::Active,
            "ordered health fallback and bounded persistent health state are implemented",
        ),
        "load-balance" => classified(
            CapabilityStatus::Active,
            "uniform random selection among healthy members and bounded host persistence are implemented",
        ),
        "smart" => classified(
            CapabilityStatus::Active,
            "real-traffic scoring, site affinity, adaptive backup connectors, policy priority, fixed-schedule sparse probes, and bounded persistent runtime history are implemented; undisclosed upstream scoring internals are approximated",
        ),
        "subnet" | "ssid" => classified(
            CapabilityStatus::Active,
            "ordered SSID/BSSID/router/type/carrier matching and temporary manual override are implemented",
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
        "reject" | "reject-drop" | "reject-no-drop" | "reject-tinygif" => classified(
            CapabilityStatus::Active,
            "built-in REJECT alias preserves its response and drop semantics",
        ),
        "trojan" => classified(
            CapabilityStatus::Active,
            "TLS, TCP, UDP, WebSocket, chaining, and recovery paths are qualified",
        ),
        "anytls" => classified(
            CapabilityStatus::Active,
            "plain TLS, multiplexed TCP, UoT UDP, chaining and recovery are qualified; the opt-in CDN carrier is experimental with local wire tests only",
        ),
        "hysteria2" => classified(
            CapabilityStatus::Active,
            "QUIC TCP/UDP, authentication, chaining, recovery, and impaired-network paths are qualified",
        ),
        "tuic" | "tuic-v5" => classified(
            CapabilityStatus::Active,
            "QUIC TCP/UDP, authentication, session reuse, chaining, recovery, hopping, impaired-network, and endurance paths are qualified",
        ),
        "vmess" => classified(
            CapabilityStatus::Active,
            "AEAD and legacy TCP/UDP, TLS, WebSocket, chaining, recovery, and impaired-network paths are qualified",
        ),
        "vless" => classified(
            CapabilityStatus::Partial,
            "TCP and per-destination UDP support plain TCP, TLS, WebSocket, HTTPUpgrade and chaining; REALITY uses authenticated TLS 1.3 and a frozen Chrome 133 ClientHello; Vision, gRPC and XHTTP are rejected",
        ),
        "snell" => classified(
            CapabilityStatus::Active,
            "v1-v6 TCP, v3-v6 UDP, obfuscation, reuse, chaining, recovery, and impaired-network paths are qualified",
        ),
        "wireguard" => classified(
            CapabilityStatus::Active,
            "userspace TCP/UDP, DNS, fragmentation, chaining, endpoint migration, and recovery paths are qualified",
        ),
        "tailscale" => classified(
            CapabilityStatus::Active,
            "userspace TCP/UDP, MagicDNS, relay-only and exit-node routing, persistent identity, daemon and idle recovery, cleanup, and endurance paths are qualified",
        ),
        "h2-connect" => classified(
            CapabilityStatus::Active,
            "multiplexed TCP and CONNECT-UDP, authentication, chaining, recovery, backpressure, and endurance paths are qualified",
        ),
        "masque" => classified(
            CapabilityStatus::Active,
            "HTTP/3 CONNECT TCP/UDP, authentication, chaining, hopping, recovery, impaired-network, and endurance paths are qualified",
        ),
        "ssh" => classified(
            CapabilityStatus::Active,
            "multiplexed channels, password and key authentication, host pinning, chaining, idle lifecycle, recovery, and endurance paths are qualified",
        ),
        "http" | "https" | "socks5" | "socks5-tls" => classified(
            CapabilityStatus::Active,
            "TCP, authentication, TLS, chaining, UDP relay, idle lifecycle, recovery, and endurance paths are qualified",
        ),
        "ss" => classified(
            CapabilityStatus::Active,
            "2017/2022 and legacy TCP/UDP, obfuscation, plugins, chaining, recovery, and endurance paths are qualified",
        ),
        "external" => classified(
            CapabilityStatus::Active,
            "supervised TCP/UDP, restart recovery, conflict rejection, process-group cleanup, and endurance paths are qualified",
        ),
        "trust-tunnel" => classified(
            CapabilityStatus::Active,
            "HTTP/2 and HTTP/3 authentication, capacity, direct and chained transports, restart recovery, and endurance paths are qualified",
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

fn proxy_parameter_inventory_classification(name: &str) -> Classification {
    registration_classification(
        PROXY_PARAMETER_CAPABILITIES,
        name,
        "parameter is consumed by at least one supported proxy runtime path",
        "parameter is consumed only for the documented proxy types or value subset",
        "parameter is accepted by the proxy schema but not consumed by the runtime",
        "parameter requests a feature that the runtime rejects instead of silently ignoring",
    )
}

fn proxy_parameter_classification(
    proxy: &crate::profile::ParsedProxy,
    name: &str,
    value: &str,
) -> Classification {
    let proxy_type = proxy.type_name.to_ascii_lowercase();
    let proxy_type = proxy_type.as_str();
    let registered = proxy_parameter_inventory_classification(name);
    if registered.reason == MISSING_REGISTRY_ENTRY {
        return classified(
            CapabilityStatus::Unsupported,
            "unknown proxy parameter has no registered runtime semantics",
        );
    }
    if registered.status == CapabilityStatus::Unsupported {
        return registered;
    }

    if !proxy_parameter_allowed_for_type(proxy_type, name) {
        return classified(
            CapabilityStatus::Unsupported,
            "parameter is not valid for this proxy type",
        );
    }

    let proxy_type_status = proxy_type_classification(proxy_type);
    if proxy_type_status.status == CapabilityStatus::Unsupported {
        return classified(
            CapabilityStatus::Unsupported,
            "parameter belongs to a proxy type without a registered runtime dialer",
        );
    }
    if proxy_type_status.status == CapabilityStatus::ParseOnly {
        return classified(
            CapabilityStatus::ParseOnly,
            "parameter is accepted, but its proxy type has no runtime dialer",
        );
    }

    match name {
        "url" => classified(
            CapabilityStatus::ParseOnly,
            "legacy group url is ignored; use per-policy test-url or General proxy-test-url",
        ),
        "interface" if proxy_type == "wireguard" => classified(
            CapabilityStatus::Unsupported,
            "userspace layer-3 policies do not bind their transport to a host interface",
        ),
        "interface" if proxy_type == "tailscale" => classified(
            CapabilityStatus::Active,
            "routes control and DERP connections through the interface; peer traffic is relayed over DERP",
        ),
        "interface" => classified(
            CapabilityStatus::Active,
            "binds physical TCP and UDP sockets created by this policy leaf",
        ),
        "allow-other-interface" | "dns-follow-interface"
            if !proxy_param_nonempty(proxy, "interface") =>
        {
            classified(
                CapabilityStatus::Unsupported,
                "parameter requires a non-empty interface setting",
            )
        }
        "allow-other-interface" => classified(
            CapabilityStatus::Active,
            "allows the default route only when the configured interface is unavailable",
        ),
        "dns-follow-interface" => classified(
            CapabilityStatus::Active,
            "binds proxy endpoint DNS queries, including configured encrypted DNS, to the policy interface",
        ),
        "ip-version" if proxy_param_nonempty(proxy, "underlying-proxy") => classified(
            CapabilityStatus::Active,
            "accepted but intentionally inactive because the underlying policy owns endpoint resolution",
        ),
        "ip-version" => classified(
            CapabilityStatus::Active,
            "controls address-family filtering and preferred-family connection racing for this policy",
        ),
        "tfo" => classified(
            CapabilityStatus::Active,
            "enables client TCP Fast Open on physical TCP sockets created by this policy on Linux and macOS, while Windows connects with a regular handshake; the handshake can be deferred until I/O and still depends on OS and peer support",
        ),
        "tos" => classified(
            CapabilityStatus::Active,
            "sets the IPv4 TOS or IPv6 traffic-class byte on physical TCP and UDP sockets",
        ),
        "ecn"
            if matches!(
                proxy_type,
                "hysteria2" | "tuic" | "tuic-v5" | "masque" | "trust-tunnel"
            ) =>
        {
            classified(
                CapabilityStatus::Active,
                "enables Quinn ECN validation with automatic path fallback, or removes ECN metadata when disabled",
            )
        }
        "ecn" if proxy_type == "wireguard" => classified(
            CapabilityStatus::Partial,
            "preserves or clears tunneled IP ECN markings; the embedded TCP stack does not yet negotiate TCP ECN",
        ),
        "ecn" if proxy_type == "tailscale" => classified(
            CapabilityStatus::Partial,
            "the isolated userspace daemon keeps ECN disabled; an explicit enable request emits a fallback diagnostic",
        ),
        "ecn" if cfg!(target_os = "macos") => classified(
            CapabilityStatus::Active,
            "turns TCP ECN on or off for physical TCP sockets created by this policy; auto keeps the system setting",
        ),
        "ecn" => classified(
            CapabilityStatus::Partial,
            "this platform only has a system-wide TCP ECN setting, so the per-policy value has no effect on TCP sockets",
        ),
        "block-quic" => classified(
            CapabilityStatus::Active,
            "controls classified QUIC datagrams after this policy is resolved on transparent UDP paths",
        ),
        "test-udp" => match crate::runtime::general::UdpProbeTarget::parse(value) {
            Ok(_) => classified(
                CapabilityStatus::Active,
                "overrides the UDP DNS round-trip endpoint for this policy",
            ),
            Err(_) => classified(
                CapabilityStatus::Unsupported,
                "UDP probe target must use hostname@IPv4 syntax",
            ),
        },
        "no-error-alert" => classified(
            CapabilityStatus::ParseOnly,
            "client alert presentation is not part of the CLI/API product shape",
        ),
        "hybrid" => classified(
            CapabilityStatus::ParseOnly,
            "iOS simultaneous Wi-Fi and cellular dialing has no Linux runtime equivalent",
        ),
        "test-url" => classified(
            CapabilityStatus::Active,
            "configures an HTTP or HTTPS probe URL, including for WireGuard and Tailscale; origin TLS is verified independently and excluded from HTTP RTT",
        ),
        "test-timeout" => classified(
            CapabilityStatus::Active,
            "configures health probing for this proxy policy",
        ),
        "section-name" if proxy_type == "wireguard" => classified(
            CapabilityStatus::Active,
            "selects the [WireGuard name] section used by the userspace tunnel",
        ),
        "section-name" if proxy_type == "tailscale" => classified(
            CapabilityStatus::Active,
            "selects the [Tailscale name] section used by the isolated userspace daemon",
        ),
        "exec" | "local-port" | "args" if proxy_type == "external" => classified(
            CapabilityStatus::Active,
            "configures the policy-scoped external SOCKS5 process lifecycle",
        ),
        "addresses" if proxy_type == "external" => classified(
            CapabilityStatus::Active,
            "adds exact IPv4/IPv6 bypass routes to the Linux capture plan",
        ),
        "underlying-proxy" if proxy_type == "external" => classified(
            CapabilityStatus::Unsupported,
            "external processes always originate outside the recursive policy chain",
        ),
        "underlying-proxy" if proxy_type == "direct" || value.trim().is_empty() => classified(
            CapabilityStatus::Unsupported,
            "DIRECT cannot wrap an underlying policy and an empty chain target has no runtime meaning",
        ),
        "underlying-proxy"
            if matches!(proxy_type, "hysteria2" | "tuic" | "tuic-v5" | "masque")
                && proxy_param_nonempty(proxy, "port-hopping") =>
        {
            classified(
                CapabilityStatus::Unsupported,
                "Surge forbids combining QUIC port hopping with an underlying proxy",
            )
        }
        "underlying-proxy" => classified(
            CapabilityStatus::Active,
            "builds the recursive TCP and datagram policy chain",
        ),
        "skip-cert-verify" | "skip-server-cert-verify" | "server-cert-verify-name"
            if proxy_uses_tls_parameter(proxy, name)
                && proxy_param_nonempty(proxy, "server-cert-fingerprint-sha256") =>
        {
            classified(
                CapabilityStatus::Partial,
                "certificate fingerprint pinning takes precedence, so this parameter does not affect certificate verification",
            )
        }
        "server-cert-fingerprint-sha256" if proxy_uses_tls_parameter(proxy, name) => classified(
            CapabilityStatus::Active,
            "pins the leaf certificate SHA-256 fingerprint instead of performing standard X.509 name and chain validation",
        ),
        "skip-cert-verify"
        | "skip-server-cert-verify"
        | "sni"
        | "server-cert-fingerprint-sha256"
        | "server-cert-verify-name"
        | "alpn" => {
            if proxy_uses_tls_parameter(proxy, name) {
                classified(
                    CapabilityStatus::Active,
                    "parameter is consumed by this TLS-capable proxy dialer",
                )
            } else {
                classified(
                    CapabilityStatus::ParseOnly,
                    "parameter is accepted but this proxy type has no matching TLS wrapper",
                )
            }
        }
        "client-cert" if value.trim().is_empty() => classified(
            CapabilityStatus::Unsupported,
            "client-cert must name a PKCS#12 item from [Keystore]",
        ),
        "client-cert" => {
            if proxy_uses_tls_parameter(proxy, name) {
                classified(
                    CapabilityStatus::Active,
                    "loads a PKCS#12 identity from [Keystore] for mutual TLS",
                )
            } else {
                classified(
                    CapabilityStatus::Unsupported,
                    "client-cert is valid only for a TLS- or QUIC-capable proxy",
                )
            }
        }
        "shadow-tls-password" | "shadow-tls-sni" | "shadow-tls-version" => classified(
            CapabilityStatus::Active,
            "configures the ShadowTLS v2/v3 wrapper for this TCP proxy policy",
        ),
        "username" => {
            if matches!(
                proxy_type,
                "http"
                    | "https"
                    | "h2-connect"
                    | "masque"
                    | "socks5"
                    | "socks5-tls"
                    | "vmess"
                    | "vless"
                    | "trust-tunnel"
                    | "tuic-v5"
                    | "ssh"
            ) {
                registered
            } else {
                classified(
                    CapabilityStatus::ParseOnly,
                    "credential parameter is accepted but not read by this proxy dialer",
                )
            }
        }
        "password" => {
            if matches!(
                proxy_type,
                "http"
                    | "https"
                    | "h2-connect"
                    | "masque"
                    | "socks5"
                    | "socks5-tls"
                    | "ss"
                    | "trojan"
                    | "anytls"
                    | "hysteria2"
                    | "trust-tunnel"
                    | "tuic-v5"
                    | "ssh"
            ) || (proxy_type == "tuic"
                && proxy_param_nonempty(proxy, "uuid")
                && !proxy_param_nonempty(proxy, "token"))
            {
                registered
            } else {
                classified(
                    CapabilityStatus::ParseOnly,
                    "credential parameter is accepted but not read by this proxy dialer",
                )
            }
        }
        "tls" if proxy_type == "anytls" => match proxy.validate_anytls_tls() {
            Ok(()) => classified(CapabilityStatus::Active, "AnyTLS always uses TLS"),
            Err(message) => classified(CapabilityStatus::Unsupported, message),
        },
        "udp-relay" => {
            if proxy_type == "ss" && proxy_param_nonempty(proxy, "plugin") {
                classified(
                    CapabilityStatus::Unsupported,
                    "classic SIP003 plugins carry TCP only",
                )
            } else if matches!(
                proxy_type,
                "socks5" | "socks5-tls" | "ss" | "external" | "h2-connect" | "anytls"
            ) || (proxy_type == "snell" && proxy_param(proxy, "version") != Some("6"))
            {
                classified(
                    CapabilityStatus::Active,
                    "flag enables this proxy dialer's datagram relay path",
                )
            } else {
                classified(
                    CapabilityStatus::ParseOnly,
                    "proxy datagram support is selected by the runtime capability, not this flag",
                )
            }
        }
        "encrypt-method" => encrypt_method_classification(proxy_type, value),
        "obfs" => obfs_classification(proxy, value),
        "ech-config" => classified(
            CapabilityStatus::Partial,
            "selects an ECHConfigList for experimental Snell v4 ECH-TLS",
        ),
        "obfs-host" => {
            if proxy_has_active_obfs(proxy) {
                classified(
                    CapabilityStatus::Active,
                    "configures the host used by the selected obfuscation transport",
                )
            } else {
                classified(
                    CapabilityStatus::ParseOnly,
                    "obfs-host is not consumed without an active obfuscation transport",
                )
            }
        }
        "obfs-uri" => {
            if proxy_has_http_obfs(proxy) || proxy_has_anytls_cdn(proxy) {
                classified(
                    CapabilityStatus::Active,
                    "configures the request path used by the HTTP or WebSocket carrier",
                )
            } else {
                classified(
                    CapabilityStatus::ParseOnly,
                    "obfs-uri is only consumed when obfs=http",
                )
            }
        }
        "plugin" => classified(
            CapabilityStatus::Active,
            "starts the configured SIP003 executable and tunnels Shadowsocks TCP through it",
        ),
        "plugin-opts" => {
            if proxy_param_nonempty(proxy, "plugin") {
                classified(
                    CapabilityStatus::Active,
                    "passes the opaque option string through SS_PLUGIN_OPTIONS",
                )
            } else {
                classified(
                    CapabilityStatus::Unsupported,
                    "plugin-opts has no effect without a SIP003 plugin executable",
                )
            }
        }
        "ws-path" | "ws-headers" | "ws-http-upgrade" => {
            if proxy_param_truthy(proxy, "ws") {
                classified(
                    CapabilityStatus::Active,
                    "parameter configures the enabled WebSocket transport",
                )
            } else {
                classified(
                    CapabilityStatus::ParseOnly,
                    "WebSocket transport parameter is not consumed unless ws is enabled",
                )
            }
        }
        "port-hopping" if proxy_param_nonempty(proxy, "underlying-proxy") => classified(
            CapabilityStatus::Unsupported,
            "Surge forbids combining QUIC port hopping with an underlying proxy",
        ),
        "port-hopping-interval"
            if proxy_param_nonempty(proxy, "port-hopping")
                && proxy_param_nonempty(proxy, "underlying-proxy") =>
        {
            classified(
                CapabilityStatus::Unsupported,
                "the configured port-hopping schedule belongs to an invalid underlying-proxy combination",
            )
        }
        "port-hopping-interval" => {
            if proxy_param_nonempty(proxy, "port-hopping") {
                classified(
                    CapabilityStatus::Active,
                    "configures the enabled port-hopping schedule",
                )
            } else {
                classified(
                    CapabilityStatus::ParseOnly,
                    "port-hopping-interval is not consumed without port-hopping",
                )
            }
        }
        "udp-port" => {
            if proxy_type == "snell"
                && proxy_param(proxy, "version")
                    .is_some_and(|version| matches!(version, "3" | "4" | "5" | "6"))
            {
                classified(
                    CapabilityStatus::Active,
                    "overrides the Snell UDP relay server port",
                )
            } else if proxy_type == "ss" && proxy_param_truthy(proxy, "udp-relay") {
                classified(
                    CapabilityStatus::Active,
                    "overrides the enabled Shadowsocks UDP relay server port",
                )
            } else if proxy_type == "snell" {
                classified(
                    CapabilityStatus::Unsupported,
                    "Snell versions 1 and 2 do not support UDP relay",
                )
            } else {
                classified(
                    CapabilityStatus::ParseOnly,
                    "udp-port is not consumed while UDP relay is disabled",
                )
            }
        }
        "version" => {
            if proxy_type == "snell" && matches!(value.trim(), "1" | "2" | "3" | "4" | "5" | "6") {
                classified(
                    CapabilityStatus::Active,
                    "selects an implemented Snell wire version",
                )
            } else {
                classified(
                    CapabilityStatus::Unsupported,
                    "requested Snell version has no compatible runtime wire implementation",
                )
            }
        }
        "reality-public-key" | "reality-short-id" if proxy_type == "vless" => classified(
            CapabilityStatus::Active,
            "authenticates REALITY TLS; ordinary TLS certificate fallback is rejected",
        ),
        "client-fingerprint" if proxy_type == "vless" => classified(
            if proxy_param(proxy, "reality-public-key").is_some()
                && matches!(
                    value.to_ascii_lowercase().as_str(),
                    "chrome" | "chrome133" | "chrome-133"
                )
            {
                CapabilityStatus::Active
            } else {
                CapabilityStatus::Unsupported
            },
            "REALITY supports the frozen Chrome 133 ClientHello profile",
        ),
        "reality-public-key" | "reality-short-id" | "client-fingerprint" => classified(
            CapabilityStatus::Unsupported,
            "REALITY authentication parameters require a VLESS policy",
        ),
        "encryption" => {
            if value.trim().eq_ignore_ascii_case("none") {
                classified(
                    CapabilityStatus::Active,
                    "keeps the plain VLESS request the dialer implements",
                )
            } else {
                classified(
                    CapabilityStatus::Unsupported,
                    "VLESS Encryption is not implemented; only none is accepted",
                )
            }
        }
        "vmess-aead" => match value.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => classified(
                CapabilityStatus::Active,
                "selects the implemented VMess AEAD wire format",
            ),
            "false" | "0" | "no" | "off" => classified(
                CapabilityStatus::Active,
                "selects the implemented legacy VMess MD5/AES-CFB wire format",
            ),
            _ => classified(
                CapabilityStatus::Unsupported,
                "VMess AEAD selection is not a recognized boolean",
            ),
        },
        "h3" => match value.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => classified(
                CapabilityStatus::Active,
                "selects the implemented HTTP/3 TrustTunnel transport",
            ),
            "false" | "0" | "no" | "off" => classified(
                CapabilityStatus::Active,
                "keeps the default HTTP/2 TrustTunnel transport",
            ),
            _ => classified(
                CapabilityStatus::Unsupported,
                "TrustTunnel HTTP/3 selection is not a recognized boolean",
            ),
        },
        _ => registered,
    }
}

fn encrypt_method_classification(proxy_type: &str, value: &str) -> Classification {
    let value = value.trim().to_ascii_lowercase();
    let active = match proxy_type {
        "ss" => matches!(
            value.as_str(),
            "aes-128-gcm"
                | "aes-192-gcm"
                | "aes-256-gcm"
                | "chacha20-ietf-poly1305"
                | "chacha20-poly1305"
                | "xchacha20-ietf-poly1305"
                | "xchacha20-poly1305"
                | "2022-blake3-aes-128-gcm"
                | "2022-blake3-aes-256-gcm"
                | "2022-blake3-chacha20-poly1305"
                | "rc4"
                | "rc4-md5"
                | "aes-128-cfb"
                | "aes-192-cfb"
                | "aes-256-cfb"
                | "aes-128-ctr"
                | "aes-192-ctr"
                | "aes-256-ctr"
                | "salsa20"
                | "chacha20"
                | "chacha20-ietf"
                | "none"
        ),
        "vmess" => matches!(
            value.as_str(),
            "auto" | "aes-128-gcm" | "chacha20-poly1305" | "chacha20-ietf-poly1305" | "chacha20"
        ),
        _ => false,
    };
    if active {
        classified(
            CapabilityStatus::Active,
            "selects a cipher implemented by this proxy dialer",
        )
    } else {
        classified(
            CapabilityStatus::Unsupported,
            "requested cipher is not implemented by this proxy dialer",
        )
    }
}

fn obfs_classification(proxy: &crate::profile::ParsedProxy, value: &str) -> Classification {
    let proxy_type = proxy.type_name.to_ascii_lowercase();
    let value = value.trim().to_ascii_lowercase();
    if proxy_type == "anytls" && value == "wss-tls" {
        return classified(
            CapabilityStatus::Active,
            "opt-in CDN extension: verified outer TLS, WebSocket and inner TLS before AnyTLS",
        );
    }
    if proxy_type == "snell" && value == "ech-tls" {
        return classified(
            CapabilityStatus::Partial,
            "v4 ECH-TLS is implemented; stock TLS exposes the application ALPN in the outer hello",
        );
    }
    let snell_legacy_tls = proxy_type == "snell"
        && value == "tls"
        && proxy_param(proxy, "version").is_some_and(|version| matches!(version, "1" | "2" | "3"));
    if (proxy_type == "ss" && matches!(value.as_str(), "http" | "tls"))
        || (proxy_type == "snell" && value == "http")
        || snell_legacy_tls
    {
        classified(
            CapabilityStatus::Active,
            "selects an obfuscation mode implemented by this proxy dialer",
        )
    } else {
        classified(
            CapabilityStatus::Unsupported,
            "requested obfuscation mode is not implemented by this proxy dialer",
        )
    }
}

fn proxy_parameter_allowed_for_type(proxy_type: &str, name: &str) -> bool {
    if COMMON_PROXY_PARAMS
        .iter()
        .any(|parameter| parameter.eq_ignore_ascii_case(name))
        || matches!(name, "username" | "password")
    {
        return true;
    }
    lookup_proxy_type(proxy_type).is_some_and(|schema| {
        schema
            .required_params
            .iter()
            .chain(schema.optional_params.iter())
            .any(|parameter| parameter.eq_ignore_ascii_case(name))
    })
}

fn proxy_uses_tls_parameter(proxy: &crate::profile::ParsedProxy, name: &str) -> bool {
    let proxy_type = proxy.type_name.to_ascii_lowercase();
    let proxy_type = proxy_type.as_str();
    if proxy_type == "snell" {
        return proxy_obfs_mode(proxy).is_some_and(|value| value.eq_ignore_ascii_case("ech-tls"))
            && matches!(
                name,
                "skip-cert-verify" | "skip-server-cert-verify" | "server-cert-fingerprint-sha256"
            );
    }
    if name == "skip-server-cert-verify" && proxy_type == "socks5-tls" {
        return false;
    }
    if matches!(proxy_type, "vmess" | "vless") {
        return name == "sni"
            || proxy_param(proxy, "sni").is_some()
            || proxy_param_truthy(proxy, "tls");
    }
    matches!(
        proxy_type,
        "https"
            | "h2-connect"
            | "masque"
            | "socks5-tls"
            | "trojan"
            | "vmess"
            | "anytls"
            | "hysteria2"
            | "tuic"
            | "tuic-v5"
            | "trust-tunnel"
    )
}

fn proxy_param<'a>(proxy: &'a crate::profile::ParsedProxy, name: &str) -> Option<&'a str> {
    proxy
        .params
        .iter()
        .find(|(parameter, _)| parameter.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn proxy_param_truthy(proxy: &crate::profile::ParsedProxy, name: &str) -> bool {
    proxy_param(proxy, name).is_some_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "true" | "1" | "yes" | "on"
        )
    })
}

fn proxy_param_nonempty(proxy: &crate::profile::ParsedProxy, name: &str) -> bool {
    proxy_param(proxy, name).is_some_and(|value| !value.trim().is_empty())
}

fn proxy_obfs_mode(proxy: &crate::profile::ParsedProxy) -> Option<&str> {
    proxy_param(proxy, "obfs")
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn proxy_has_active_obfs(proxy: &crate::profile::ParsedProxy) -> bool {
    if proxy_has_anytls_cdn(proxy) {
        return true;
    }
    let proxy_type = proxy.type_name.to_ascii_lowercase();
    proxy_obfs_mode(proxy).is_some_and(|mode| {
        (proxy_type == "ss" && matches!(mode.to_ascii_lowercase().as_str(), "http" | "tls"))
            || (proxy_type == "snell"
                && matches!(mode.to_ascii_lowercase().as_str(), "http" | "ech-tls"))
    })
}

fn proxy_has_anytls_cdn(proxy: &crate::profile::ParsedProxy) -> bool {
    proxy.type_name.eq_ignore_ascii_case("anytls")
        && proxy_obfs_mode(proxy).is_some_and(|mode| mode.eq_ignore_ascii_case("wss-tls"))
}

fn proxy_has_http_obfs(proxy: &crate::profile::ParsedProxy) -> bool {
    matches!(
        proxy.type_name.to_ascii_lowercase().as_str(),
        "ss" | "snell"
    ) && proxy_obfs_mode(proxy).is_some_and(|mode| mode.eq_ignore_ascii_case("http"))
}

fn group_parameter_inventory_classification(name: &str) -> Classification {
    registration_classification(
        GROUP_PARAMETER_CAPABILITIES,
        name,
        "parameter is consumed by the current proxy-group runtime",
        "parameter is consumed with documented matching or provider limitations",
        "parameter is accepted by the proxy-group schema but not consumed by the runtime",
        "parameter has no usable proxy-group runtime semantics",
    )
}

fn group_parameter_classification(
    group: &crate::profile::ParsedGroup,
    name: &str,
    value: &str,
) -> Classification {
    let group_type = group.type_name.to_ascii_lowercase();
    let group_type = group_type.as_str();
    let parameter = name.to_ascii_lowercase();
    if matches!(group_type, "subnet" | "ssid")
        && !matches!(
            parameter.as_str(),
            "default" | "cellular" | "hidden" | "category" | "icon-url"
        )
    {
        return classified(
            CapabilityStatus::Active,
            "network condition is evaluated in declaration order against the current network snapshot",
        );
    }
    if name.contains(':') {
        return classified(
            CapabilityStatus::ParseOnly,
            "network condition mapping is preserved but advanced group selection is not implemented",
        );
    }

    let registered = group_parameter_inventory_classification(name);
    if registered.reason == MISSING_REGISTRY_ENTRY {
        return classified(
            CapabilityStatus::Unsupported,
            "unknown proxy-group parameter has no registered runtime semantics",
        );
    }
    if !group_parameter_allowed_for_type(group_type, name) {
        return classified(
            CapabilityStatus::Unsupported,
            "parameter is not valid for this proxy-group type",
        );
    }
    if group_classification(group_type).status == CapabilityStatus::Unsupported {
        return classified(
            CapabilityStatus::Unsupported,
            "parameter belongs to an unknown proxy-group type",
        );
    }

    match name {
        "no-alert" | "icon-url" => classified(
            CapabilityStatus::ParseOnly,
            "client notification and icon presentation are not part of the CLI/API product shape",
        ),
        "url" => classified(
            CapabilityStatus::ParseOnly,
            "legacy group-level test URL is preserved; current probes use per-policy or General test URLs",
        ),
        "underlying-proxy" if value.trim().is_empty() => classified(
            CapabilityStatus::Unsupported,
            "empty underlying-proxy cannot identify an underlying policy",
        ),
        "underlying-proxy" => classified(
            CapabilityStatus::Active,
            "applies the underlying policy to concrete proxy members selected through this group",
        ),
        "evaluate-before-use" if matches!(group_type, "url-test" | "url" | "smart") => classified(
            CapabilityStatus::Active,
            "controls synchronous first-use probing for this automatic group",
        ),
        "evaluate-before-use" => classified(
            CapabilityStatus::ParseOnly,
            "parameter is conditionally inapplicable because this group type has no first-use probe semantics",
        ),
        "interval"
            if matches!(group_type, "fallback" | "load-balance")
                && group_param_truthy(group, "evaluate-before-use") =>
        {
            classified(
                CapabilityStatus::ParseOnly,
                "parameter combination is conditionally inactive because this group has no synchronous first-use probe path",
            )
        }
        "interval" if group_type == "smart" => classified(
            CapabilityStatus::ParseOnly,
            "parameter is not part of Smart scheduling; Smart groups use a fixed five-minute schedule",
        ),
        "interval" if matches!(group_type, "url-test" | "url" | "fallback" | "load-balance") => {
            classified(
                CapabilityStatus::Active,
                "configures this automatic group's background or first-use probe interval",
            )
        }
        "interval" => classified(
            CapabilityStatus::ParseOnly,
            "parameter is conditionally inapplicable because this group type does not schedule probes",
        ),
        "policy-path" if value.trim().is_empty() => classified(
            CapabilityStatus::Unsupported,
            "empty policy-path cannot load a provider",
        ),
        "policy-path" if looks_like_url(value) => classified(
            CapabilityStatus::Partial,
            "remote provider loading is cache-first; asynchronous refresh publishes validated cache generations and preserves last-good data on failure",
        ),
        "policy-path" => classified(
            CapabilityStatus::Active,
            "local provider file is loaded when the policy table is built",
        ),
        "policy-regex-filter" => {
            if group_param_truthy(group, "include-all-proxies")
                || group_has_policy_path(group)
                || group_has_include_other_group(group)
            {
                registered
            } else {
                classified(
                    CapabilityStatus::ParseOnly,
                    "filter is conditionally inactive without include-all-proxies, include-other-group, or policy-path",
                )
            }
        }
        "policy-path-regex-filter" if group_param(group, "policy-regex-filter").is_some() => {
            classified(
                CapabilityStatus::ParseOnly,
                "parameter is conditionally shadowed by policy-regex-filter",
            )
        }
        "policy-path-regex-filter" => provider_parameter_classification(
            group,
            CapabilityStatus::Active,
            "provider filter uses NSRegularExpression-compatible matching",
        ),
        "external-policy-modifier" | "external-policy-name-prefix" => {
            provider_parameter_classification(
                group,
                CapabilityStatus::Active,
                "parameter transforms entries imported from policy-path",
            )
        }
        "update-interval" => {
            if group_remote_policy_path(group) {
                classified(
                    CapabilityStatus::Active,
                    "configures remote policy-path cache freshness and refresh scheduling",
                )
            } else {
                classified(
                    CapabilityStatus::ParseOnly,
                    "parameter is conditionally inactive without a remote policy-path",
                )
            }
        }
        "include-other-group" if value.trim().trim_matches('"').trim().is_empty() => classified(
            CapabilityStatus::ParseOnly,
            "empty include-other-group is accepted but imports no members",
        ),
        _ => registered,
    }
}

fn group_parameter_allowed_for_type(group_type: &str, name: &str) -> bool {
    if COMMON_GROUP_PARAMS
        .iter()
        .any(|parameter| parameter.eq_ignore_ascii_case(name))
    {
        return true;
    }
    lookup_group_type(group_type).is_some_and(|schema| {
        schema
            .params
            .iter()
            .any(|parameter| parameter.eq_ignore_ascii_case(name))
    })
}

fn group_param<'a>(group: &'a crate::profile::ParsedGroup, name: &str) -> Option<&'a str> {
    group
        .params
        .iter()
        .find(|(parameter, _)| parameter.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn group_param_truthy(group: &crate::profile::ParsedGroup, name: &str) -> bool {
    group_param(group, name).is_some_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "true" | "1" | "yes" | "on"
        )
    })
}

fn group_has_policy_path(group: &crate::profile::ParsedGroup) -> bool {
    group_param(group, "policy-path").is_some_and(|value| !value.trim().is_empty())
}

fn group_has_include_other_group(group: &crate::profile::ParsedGroup) -> bool {
    group_param(group, "include-other-group").is_some_and(|value| {
        value
            .trim()
            .trim_matches('"')
            .split(',')
            .any(|name| !name.trim().trim_matches('"').trim().is_empty())
    })
}

fn group_remote_policy_path(group: &crate::profile::ParsedGroup) -> bool {
    group_param(group, "policy-path").is_some_and(looks_like_url)
}

fn provider_parameter_classification(
    group: &crate::profile::ParsedGroup,
    active_status: CapabilityStatus,
    active_reason: &'static str,
) -> Classification {
    if group_has_policy_path(group) {
        classified(active_status, active_reason)
    } else {
        classified(
            CapabilityStatus::ParseOnly,
            "provider parameter is conditionally inactive without policy-path",
        )
    }
}

fn rule_modifier_inventory_classification(name: &str) -> Classification {
    registration_classification(
        RULE_MODIFIER_CAPABILITIES,
        name,
        "modifier is consumed by the ordered router for supported rule types",
        "modifier is consumed with documented rule-context limitations",
        "modifier is parsed but not consumed by the ordered router",
        "modifier has no registered rule runtime semantics",
    )
}

fn rule_modifier_classification(rule_type: &str, name: &str) -> Classification {
    let registered = rule_modifier_inventory_classification(name);
    if registered.reason == MISSING_REGISTRY_ENTRY {
        return classified(
            CapabilityStatus::Unsupported,
            "unknown rule modifier has no registered runtime semantics",
        );
    }
    match name {
        "no-resolve" | "extended-matching" if matches!(rule_type, "DOMAIN-SET" | "RULE-SET") => {
            classified(
                CapabilityStatus::Partial,
                "modifier is propagated to expanded set entries and only affects compatible child rules",
            )
        }
        "no-resolve" if matches!(rule_type, "IP-CIDR" | "IP-CIDR6" | "GEOIP" | "IP-ASN") => {
            registered
        }
        "extended-matching"
            if matches!(
                rule_type,
                "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-WILDCARD" | "URL-REGEX"
            ) =>
        {
            registered
        }
        "dns-failed" if rule_type == "FINAL" => registered,
        "include-children" if rule_type == "PROCESS-NAME" => registered,
        "pre-matching"
            if matches!(
                rule_type,
                "DOMAIN"
                    | "DOMAIN-SUFFIX"
                    | "DOMAIN-KEYWORD"
                    | "DOMAIN-WILDCARD"
                    | "IP-CIDR"
                    | "IP-CIDR6"
                    | "GEOIP"
                    | "IP-ASN"
                    | "SRC-IP"
                    | "SRC-PORT"
                    | "DEST-PORT"
                    | "SUBNET"
                    | "RULE-SET"
                    | "DOMAIN-SET"
                    | "AND"
                    | "OR"
                    | "NOT"
            ) =>
        {
            registered
        }
        "force-remote-dns" => classified(
            CapabilityStatus::ParseOnly,
            "legacy fake-IP routing modifier is preserved but is not a current compatibility target",
        ),
        "extended-routing" => classified(
            CapabilityStatus::ParseOnly,
            "non-current extension is preserved but has no registered routing semantics",
        ),
        _ => classified(
            CapabilityStatus::ParseOnly,
            "modifier is accepted on this rule line but has no runtime effect in this context",
        ),
    }
}

fn registration_classification(
    registrations: &[CapabilityRegistration],
    name: &str,
    active_reason: &'static str,
    partial_reason: &'static str,
    parse_only_reason: &'static str,
    unsupported_reason: &'static str,
) -> Classification {
    let Some(registration) = registrations
        .iter()
        .find(|registration| registration.name.eq_ignore_ascii_case(name))
    else {
        return classified(CapabilityStatus::Unsupported, MISSING_REGISTRY_ENTRY);
    };
    let reason = match registration.status {
        CapabilityStatus::Active => active_reason,
        CapabilityStatus::Partial => partial_reason,
        CapabilityStatus::ParseOnly => parse_only_reason,
        CapabilityStatus::Unsupported => unsupported_reason,
    };
    classified(registration.status, reason)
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
    fn include_conditions_are_reported_without_exposing_expressions() {
        let directory = std::env::temp_dir().join(format!(
            "spike-include-condition-report-{}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        let root = directory.join("root.conf");
        let child = directory.join("child.conf");
        let source = "[Rule]\n#!include child.conf #!REQUIREMENT mock-secret<0\nFINAL,DIRECT\n";
        std::fs::write(&root, source).unwrap();
        std::fs::write(&child, "[Rule]\nDOMAIN,child.example.test,REJECT\n").unwrap();
        for expand_includes in [false, true] {
            let profile = crate::profile::parse_file_with_local_sources(
                &root,
                &ParseOptions {
                    expand_includes,
                    ..Default::default()
                },
                std::collections::HashMap::from([
                    (root.clone(), source.into()),
                    (
                        child.clone(),
                        "[Rule]\nDOMAIN,child.example.test,REJECT\n".into(),
                    ),
                ]),
            )
            .unwrap();
            let findings = capability_registry(&profile);
            assert!(
                serde_json::to_value(&profile)
                    .unwrap()
                    .get("include_requirements")
                    .is_none()
            );
            let conditions: Vec<_> = findings
                .iter()
                .filter(|f| f.name == "#!REQUIREMENT")
                .collect();
            assert_eq!(conditions.len(), 1);
            assert_eq!(conditions[0].status, CapabilityStatus::ParseOnly);
            assert_eq!(conditions[0].source, Some(display_path(&root)));
            assert_eq!(conditions[0].line, Some(2));
            assert!(conditions[0].subject.is_none());
            assert!(
                !serde_json::to_string(&findings)
                    .unwrap()
                    .contains("mock-secret")
            );
            if expand_includes {
                assert_eq!(profile.sections[0].entries.len(), 2);
            }
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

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
            "[Proxy]\nBad = ss, 127.0.0.1, 8388, encrypt-method=aes-256-cfb8, password=x\n",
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
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "encrypt-method",
            "Bad",
            CapabilityStatus::Unsupported,
        );
    }

    #[test]
    fn implemented_proxy_variants_are_reported_as_active() {
        let profile = parse_str(
            "[Proxy]\n\
             Aes192 = ss, proxy.example.test, 8388, encrypt-method=aes-192-gcm, password=mock-secret\n\
             Xchacha = ss, proxy.example.test, 8389, encrypt-method=xchacha20-ietf-poly1305, password=mock-secret\n\
             Plain = ss, proxy.example.test, 8390, encrypt-method=none, password=mock-secret\n\
             Legacy = ss, proxy.example.test, 8391, encrypt-method=chacha20-ietf, password=mock-secret\n\
             Snell1 = snell, proxy.example.test, 442, psk=mock-secret, version=1, obfs=tls\n\
             Snell6 = snell, proxy.example.test, 443, psk=mock-secret, version=6\n\
             VmessLegacy = vmess, proxy.example.test, 443, username=0233d11c-15a4-47d3-ade3-48ffca0ce119, vmess-aead=false\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let findings = capability_registry(&profile);

        for subject in ["Aes192", "Xchacha", "Plain", "Legacy"] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::ProxyParameter,
                "encrypt-method",
                subject,
                CapabilityStatus::Active,
            );
        }
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "version",
            "Snell1",
            CapabilityStatus::Active,
        );
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "obfs",
            "Snell1",
            CapabilityStatus::Active,
        );
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "version",
            "Snell6",
            CapabilityStatus::Active,
        );
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "vmess-aead",
            "VmessLegacy",
            CapabilityStatus::Active,
        );
    }

    #[test]
    fn snell_ech_capabilities_remain_experimental_and_fixed_tls_options_are_visible() {
        let config = include_str!("../../testdata/mock-snell-ech-config.txt").trim();
        let profile = parse_str(
            &format!(
                "[Proxy]\nMock = snell, example.test, 443, psk=mock-secret, version=4, obfs=ech-tls, obfs-host=front.example.test, ech-config={config}, skip-cert-verify=true, udp-relay=false, sni=ignored.example.test, alpn=mock-alpn\n"
            ),
            &ParseOptions::default(),
        )
        .unwrap();
        let findings = capability_registry(&profile);
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyType,
            "snell",
            "Mock",
            CapabilityStatus::Partial,
        );
        for (name, status) in [
            ("obfs", CapabilityStatus::Partial),
            ("ech-config", CapabilityStatus::Partial),
            ("obfs-host", CapabilityStatus::Active),
            ("skip-cert-verify", CapabilityStatus::Active),
            ("udp-relay", CapabilityStatus::Active),
            ("sni", CapabilityStatus::ParseOnly),
            ("alpn", CapabilityStatus::ParseOnly),
        ] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::ProxyParameter,
                name,
                "Mock",
                status,
            );
        }
        assert!(
            !findings
                .iter()
                .any(|finding| finding.status == CapabilityStatus::Unsupported)
        );
    }

    #[test]
    fn client_certificate_capabilities_use_keystore_context() {
        let encoded = crate::runtime::policy::test_client_pkcs12("mock-pass");
        let profile = parse_str(
            &format!(
                "[Proxy]\nMtls = https, proxy.example.test, 443, skip-cert-verify=true, client-cert=Client\n\
                 [Keystore]\nClient = type=p12, base64={encoded}, password=mock-pass\n"
            ),
            &ParseOptions::default(),
        )
        .unwrap();
        let findings = capability_registry(&profile);

        assert_subject_finding_status(
            &findings,
            CapabilityCategory::Section,
            "Keystore",
            "Keystore",
            CapabilityStatus::Active,
        );
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyType,
            "https",
            "Mtls",
            CapabilityStatus::Active,
        );
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "client-cert",
            "Mtls",
            CapabilityStatus::Active,
        );
    }

    #[test]
    fn shadow_tls_parameters_are_reported_as_active() {
        let profile = parse_str(
            "[Proxy]\nShadow = snell, proxy.example.test, 443, psk=mock-secret, version=4, shadow-tls-password=mock-shadow-secret, shadow-tls-version=3, shadow-tls-sni=camouflage.example.test\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let findings = capability_registry(&profile);

        for parameter in [
            "shadow-tls-password",
            "shadow-tls-version",
            "shadow-tls-sni",
        ] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::ProxyParameter,
                parameter,
                "Shadow",
                CapabilityStatus::Active,
            );
        }
    }

    #[test]
    fn sip003_parameters_are_reported_as_active() {
        let profile = parse_str(
            "[Proxy]\nPlugin = ss, proxy.example.test, 8388, encrypt-method=aes-128-gcm, password=mock-secret, plugin=mock-plugin, plugin-opts=mode=ws\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let findings = capability_registry(&profile);
        for parameter in ["plugin", "plugin-opts"] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::ProxyParameter,
                parameter,
                "Plugin",
                CapabilityStatus::Active,
            );
        }
    }

    #[test]
    fn unmatched_include_section_is_reported_as_partial() {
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

        let findings = capability_registry(&profile);
        let finding = findings
            .iter()
            .find(|finding| {
                finding.category == CapabilityCategory::Directive
                    && finding.name == "#!include (remote)"
            })
            .expect("unmatched include must remain visible in compatibility output");
        assert_eq!(finding.status, CapabilityStatus::Partial);
        assert!(finding.reason.contains("no matching [Proxy] section"));
        assert_eq!(
            finding.subject.as_deref(),
            Some("https://provider.example.test/private?token=mock-secret")
        );
    }

    #[test]
    fn rule_notification_parameters_are_active_and_invalid_intervals_are_visible() {
        for rule_type in ["DOMAIN", "RULE-SET", "DOMAIN-SET", "FINAL"] {
            assert_eq!(
                rule_parameter_classification(rule_type, "notification-text", "Matched").status,
                CapabilityStatus::Active
            );
            for interval in ["0", "300"] {
                assert_eq!(
                    rule_parameter_classification(rule_type, "notification-interval", interval)
                        .status,
                    CapabilityStatus::Active
                );
            }
            for interval in ["-1", "invalid"] {
                assert_eq!(
                    rule_parameter_classification(rule_type, "notification-interval", interval)
                        .status,
                    CapabilityStatus::Unsupported
                );
            }
        }
    }

    #[test]
    fn parameter_and_modifier_capabilities_are_reported_per_occurrence() {
        let profile = parse_str(
            "[Proxy]\n\
             Edge = http, proxy.example, 8080, interface=en0, ip-version=prefer-v4, tfo=true, tos=16, ecn=true, block-quic=on, test-udp=probe.example.test@203.0.113.53, test-url=https://example.com/generate_204, underlying-proxy=DIRECT\n\
             [Proxy Group]\n\
             Auto = url-test, Edge, include-all-proxies=true, policy-regex-filter=^Edge$, hidden=true, no-alert=true\n\
             [Rule]\n\
             IP-CIDR,10.0.0.0/8,Auto,no-resolve,pre-matching,force-remote-dns,extended-routing\n\
             FINAL,Auto,dns-failed\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let findings = capability_registry(&profile);

        assert_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "block-quic",
            CapabilityStatus::Active,
        );
        assert_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "ecn",
            if cfg!(target_os = "macos") {
                CapabilityStatus::Active
            } else {
                CapabilityStatus::Partial
            },
        );
        assert_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "test-udp",
            CapabilityStatus::Active,
        );
        assert_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "interface",
            CapabilityStatus::Active,
        );
        for parameter in ["tfo", "tos"] {
            assert_finding_status(
                &findings,
                CapabilityCategory::ProxyParameter,
                parameter,
                CapabilityStatus::Active,
            );
        }
        assert_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "ip-version",
            CapabilityStatus::Active,
        );
        for parameter in ["test-url", "underlying-proxy"] {
            assert_finding_status(
                &findings,
                CapabilityCategory::ProxyParameter,
                parameter,
                CapabilityStatus::Active,
            );
        }

        assert_finding_status(
            &findings,
            CapabilityCategory::GroupParameter,
            "policy-regex-filter",
            CapabilityStatus::Active,
        );
        assert_finding_status(
            &findings,
            CapabilityCategory::GroupParameter,
            "hidden",
            CapabilityStatus::Active,
        );
        assert_finding_status(
            &findings,
            CapabilityCategory::GroupParameter,
            "no-alert",
            CapabilityStatus::ParseOnly,
        );

        assert_finding_status(
            &findings,
            CapabilityCategory::RuleModifier,
            "pre-matching",
            CapabilityStatus::Active,
        );
        for modifier in ["force-remote-dns", "extended-routing"] {
            assert_finding_status(
                &findings,
                CapabilityCategory::RuleModifier,
                modifier,
                CapabilityStatus::ParseOnly,
            );
        }
        for modifier in ["no-resolve", "dns-failed"] {
            assert_finding_status(
                &findings,
                CapabilityCategory::RuleModifier,
                modifier,
                CapabilityStatus::Active,
            );
        }
    }

    #[test]
    fn remote_set_update_intervals_are_reported_per_occurrence() {
        let profile = parse_str(
            "[Rule]\n\
             RULE-SET,https://sets.example.test/rules.list,DIRECT,update-interval=60\n\
             DOMAIN-SET,https://sets.example.test/domains.list,DIRECT,update-interval=-1\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let findings = capability_registry(&profile);
        let matches = findings
            .iter()
            .filter(|finding| {
                finding.category == CapabilityCategory::RuleModifier
                    && finding.name == "update-interval"
            })
            .collect::<Vec<_>>();
        assert_eq!(matches.len(), 2);
        assert!(
            matches
                .iter()
                .all(|finding| finding.status == CapabilityStatus::Active)
        );
        assert!(
            matches
                .iter()
                .any(|finding| finding.reason.contains("disables automatic refresh"))
        );
    }

    #[test]
    fn vless_reports_its_transports_and_rejects_unimplemented_features() {
        let profile = parse_str(
            "[Proxy]\n\
             Vless = vless, proxy.example.test, 443, username=00000000-0000-4000-8000-000000000001, sni=cover.example.test, ws=true, ws-path=/up, ws-http-upgrade=true, encryption=none\n\
             VlessPlain = vless, proxy.example.test, 80, uuid=00000000-0000-4000-8000-000000000001, alpn=h2, ws-path=/unused\n\
             VlessVision = vless, proxy.example.test, 443, username=00000000-0000-4000-8000-000000000001, tls=true, flow=xtls-rprx-vision, encryption=mlkem768x25519plus\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let findings = capability_registry(&profile);
        for (parameter, subject) in [
            ("username", "Vless"),
            ("sni", "Vless"),
            ("ws-path", "Vless"),
            ("ws-http-upgrade", "Vless"),
            ("encryption", "Vless"),
            ("uuid", "VlessPlain"),
        ] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::ProxyParameter,
                parameter,
                subject,
                CapabilityStatus::Active,
            );
        }
        for parameter in ["alpn", "ws-path"] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::ProxyParameter,
                parameter,
                "VlessPlain",
                CapabilityStatus::ParseOnly,
            );
        }
        for parameter in ["flow", "encryption"] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::ProxyParameter,
                parameter,
                "VlessVision",
                CapabilityStatus::Unsupported,
            );
        }
    }

    #[test]
    fn reality_authentication_parameters_are_active() {
        let profile = parse_str(
            "[Proxy]\nMock = vless, 192.0.2.1, 443, username=mock-user, sni=cover.example.test, reality-public-key=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk, reality-short-id=0102, client-fingerprint=chrome\n",
            &ParseOptions::default(),
        ).unwrap();
        let findings = capability_registry(&profile);
        for parameter in [
            "reality-public-key",
            "reality-short-id",
            "client-fingerprint",
        ] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::ProxyParameter,
                parameter,
                "Mock",
                CapabilityStatus::Active,
            );
        }
    }

    #[test]
    fn context_sensitive_proxy_parameters_report_effective_runtime_status() {
        let profile = parse_str(
            "[Proxy]\n\
             Tls = https, proxy.example, 443, sni=proxy.example, skip-cert-verify=true, skip-server-cert-verify=true, server-cert-fingerprint-sha256=0000000000000000000000000000000000000000000000000000000000000000, server-cert-verify-name=origin.example, alpn=h2\n\
             Socks = socks5, proxy.example, 1080, udp-relay=true\n\
             H2Udp = h2-connect, proxy.example, 443, udp-relay=true\n\
             SocksTls = socks5-tls, proxy.example, 1081, skip-server-cert-verify=true\n\
             Ss = ss, proxy.example, 8388, encrypt-method=aes-128-gcm, password=secret, udp-relay=true, udp-port=8389\n\
             SsNoUdp = ss, proxy.example, 8388, encrypt-method=aes-128-gcm, password=secret, udp-port=8389\n\
             SsNoObfs = ss, proxy.example, 8388, encrypt-method=aes-128-gcm, password=secret, obfs-host=unused.example, obfs-uri=/unused\n\
             SsTlsObfs = ss, proxy.example, 8388, encrypt-method=aes-128-gcm, password=secret, obfs=tls, obfs-host=tls.example, obfs-uri=/unused\n\
             SsHttpObfs = ss, proxy.example, 8388, encrypt-method=aes-128-gcm, password=secret, obfs=http, obfs-host=http.example, obfs-uri=/active\n\
             Trojan = trojan, proxy.example, 443, password=secret, udp-relay=true, ws-path=/unused, ws-headers=Host:unused.example, ws-http-upgrade=true\n\
             TrojanWs = trojan, proxy.example, 443, password=secret, ws=true, ws-path=/active, ws-headers=Host:active.example, ws-http-upgrade=true\n\
             Snell = snell, proxy.example, 443, psk=secret, version=4, obfs=http, udp-port=444\n\
             Vmess = vmess, proxy.example, 443, username=0233d11c-15a4-47d3-ade3-48ffca0ce119, encrypt-method=auto, vmess-aead=true\n\
             VmessPlain = vmess, proxy.example, 443, username=0233d11c-15a4-47d3-ade3-48ffca0ce119, skip-cert-verify=true, server-cert-fingerprint-sha256=0000000000000000000000000000000000000000000000000000000000000000, alpn=h2, ws-path=/unused, ws-headers=Host:unused.example\n\
             VmessTls = vmess, proxy.example, 443, username=0233d11c-15a4-47d3-ade3-48ffca0ce119, tls=true, skip-cert-verify=true, server-cert-fingerprint-sha256=0000000000000000000000000000000000000000000000000000000000000000, alpn=h2\n\
             VmessWs = vmess, proxy.example, 443, username=0233d11c-15a4-47d3-ade3-48ffca0ce119, ws=true, ws-path=/active, ws-headers=Host:active.example\n\
             HyNoHop = hysteria2, proxy.example, 443, password=secret, port-hopping-interval=15\n\
             HyHop = hysteria2, proxy.example, 443, password=secret, port-hopping=28000;29000, port-hopping-interval=15\n\
             HyHopChain = hysteria2, proxy.example, 443, password=secret, port-hopping=28000;29000, port-hopping-interval=15, underlying-proxy=Tls\n\
             TuicHopChain = tuic, proxy.example, 443, token=secret, port-hopping=28000;29000, underlying-proxy=Tls\n\
             MasqueHopChain = masque, proxy.example, 443, port-hopping=28000;29000, underlying-proxy=Tls\n\
             Shell = ssh, proxy.example, 22, username=root, password=secret, token=invalid\n\
             Plain = direct, sni=unused.example, server-cert-verify-name=unused.example, underlying-proxy=Tls\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let findings = capability_registry(&profile);

        for parameter in ["sni", "server-cert-fingerprint-sha256", "alpn"] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::ProxyParameter,
                parameter,
                "Tls",
                CapabilityStatus::Active,
            );
        }
        for parameter in [
            "skip-cert-verify",
            "skip-server-cert-verify",
            "server-cert-verify-name",
        ] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::ProxyParameter,
                parameter,
                "Tls",
                CapabilityStatus::Partial,
            );
            assert!(findings.iter().any(|finding| {
                finding.category == CapabilityCategory::ProxyParameter
                    && finding.name == parameter
                    && finding.subject.as_deref() == Some("Tls")
                    && finding
                        .reason
                        .contains("fingerprint pinning takes precedence")
            }));
        }
        for subject in ["Socks", "Ss", "H2Udp"] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::ProxyParameter,
                "udp-relay",
                subject,
                CapabilityStatus::Active,
            );
        }
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "udp-relay",
            "Trojan",
            CapabilityStatus::ParseOnly,
        );
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "sni",
            "Plain",
            CapabilityStatus::ParseOnly,
        );
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "server-cert-verify-name",
            "Plain",
            CapabilityStatus::ParseOnly,
        );
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "underlying-proxy",
            "Plain",
            CapabilityStatus::Unsupported,
        );
        for subject in ["HyHopChain", "TuicHopChain", "MasqueHopChain"] {
            for parameter in ["port-hopping", "underlying-proxy"] {
                assert_subject_finding_status(
                    &findings,
                    CapabilityCategory::ProxyParameter,
                    parameter,
                    subject,
                    CapabilityStatus::Unsupported,
                );
            }
        }
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "port-hopping-interval",
            "HyHopChain",
            CapabilityStatus::Unsupported,
        );
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "skip-server-cert-verify",
            "SocksTls",
            CapabilityStatus::ParseOnly,
        );
        for (parameter, subject) in [
            ("encrypt-method", "Ss"),
            ("version", "Snell"),
            ("obfs", "Snell"),
            ("encrypt-method", "Vmess"),
            ("vmess-aead", "Vmess"),
        ] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::ProxyParameter,
                parameter,
                subject,
                CapabilityStatus::Active,
            );
        }
        for (parameter, subject) in [
            ("skip-cert-verify", "VmessPlain"),
            ("server-cert-fingerprint-sha256", "VmessPlain"),
            ("alpn", "VmessPlain"),
            ("ws-path", "VmessPlain"),
            ("ws-headers", "VmessPlain"),
            ("ws-path", "Trojan"),
            ("ws-headers", "Trojan"),
            ("ws-http-upgrade", "Trojan"),
            ("obfs-host", "SsNoObfs"),
            ("obfs-uri", "SsNoObfs"),
            ("obfs-uri", "SsTlsObfs"),
            ("port-hopping-interval", "HyNoHop"),
            ("udp-port", "SsNoUdp"),
        ] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::ProxyParameter,
                parameter,
                subject,
                CapabilityStatus::ParseOnly,
            );
        }
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "skip-cert-verify",
            "VmessTls",
            CapabilityStatus::Partial,
        );
        for (parameter, subject) in [
            ("server-cert-fingerprint-sha256", "VmessTls"),
            ("alpn", "VmessTls"),
            ("ws-path", "VmessWs"),
            ("ws-headers", "VmessWs"),
            ("ws-path", "TrojanWs"),
            ("ws-headers", "TrojanWs"),
            ("ws-http-upgrade", "TrojanWs"),
            ("obfs-host", "SsTlsObfs"),
            ("obfs-host", "SsHttpObfs"),
            ("obfs-uri", "SsHttpObfs"),
            ("port-hopping-interval", "HyHop"),
            ("udp-port", "Ss"),
            ("udp-port", "Snell"),
        ] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::ProxyParameter,
                parameter,
                subject,
                CapabilityStatus::Active,
            );
        }
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "token",
            "Shell",
            CapabilityStatus::Unsupported,
        );
    }

    #[test]
    fn context_sensitive_group_parameters_follow_runtime_consumers() {
        let profile = parse_str(
            "[Proxy]\n\
             Leaf = direct\n\
             [Proxy Group]\n\
             Manual = select, Leaf, interval=60, evaluate-before-use=true, url=https://example.com/generate_204, timeout=3, update-interval=120, external-policy-name-prefix=Remote-, external-policy-modifier=password=secret, policy-path-regex-filter=^HK$\n\
             Auto = url-test, Leaf, interval=60, evaluate-before-use=true\n\
             FallbackBlocked = fallback, Leaf, interval=60, evaluate-before-use=true\n\
             LoadBalanceBlocked = load-balance, Leaf, interval=60, evaluate-before-use=true\n\
             Remote = select, Leaf, policy-path=https://provider.example/list, update-interval=120, external-policy-name-prefix=Remote-, external-policy-modifier=password=secret, policy-path-regex-filter=^HK$\n\
             Shadowed = select, Leaf, policy-path=https://provider.example/list, policy-regex-filter=^Preferred$, policy-path-regex-filter=^Ignored$\n\
             Local = select, Leaf, policy-path=local.list, update-interval=120\n\
             Included = select, Leaf, include-all-proxies=true, policy-regex-filter=^Leaf$\n\
             Source = select, Leaf\n\
             Imported = select, Leaf, include-other-group=Source, policy-regex-filter=^Leaf$\n\
             EmptyImport = select, Leaf, include-other-group=\"\", policy-regex-filter=^Leaf$\n\
             UnusedFilter = select, Leaf, policy-regex-filter=^Leaf$\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let findings = capability_registry(&profile);

        for parameter in [
            "interval",
            "evaluate-before-use",
            "update-interval",
            "external-policy-name-prefix",
            "external-policy-modifier",
            "policy-path-regex-filter",
        ] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::GroupParameter,
                parameter,
                "Manual",
                CapabilityStatus::ParseOnly,
            );
        }
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::GroupParameter,
            "url",
            "Manual",
            CapabilityStatus::ParseOnly,
        );
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::GroupParameter,
            "timeout",
            "Manual",
            CapabilityStatus::Active,
        );
        for parameter in ["interval", "evaluate-before-use"] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::GroupParameter,
                parameter,
                "Auto",
                CapabilityStatus::Active,
            );
        }
        for subject in ["FallbackBlocked", "LoadBalanceBlocked"] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::GroupParameter,
                "interval",
                subject,
                CapabilityStatus::ParseOnly,
            );
        }
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::GroupParameter,
            "policy-path",
            "Remote",
            CapabilityStatus::Partial,
        );
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::GroupParameter,
            "policy-path-regex-filter",
            "Remote",
            CapabilityStatus::Active,
        );
        for parameter in [
            "update-interval",
            "external-policy-name-prefix",
            "external-policy-modifier",
        ] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::GroupParameter,
                parameter,
                "Remote",
                CapabilityStatus::Active,
            );
        }
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::GroupParameter,
            "policy-path",
            "Local",
            CapabilityStatus::Active,
        );
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::GroupParameter,
            "update-interval",
            "Local",
            CapabilityStatus::ParseOnly,
        );
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::GroupParameter,
            "policy-regex-filter",
            "Included",
            CapabilityStatus::Active,
        );
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::GroupParameter,
            "policy-regex-filter",
            "Imported",
            CapabilityStatus::Active,
        );
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::GroupParameter,
            "policy-regex-filter",
            "EmptyImport",
            CapabilityStatus::ParseOnly,
        );
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::GroupParameter,
            "policy-regex-filter",
            "UnusedFilter",
            CapabilityStatus::ParseOnly,
        );
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::GroupParameter,
            "policy-regex-filter",
            "Shadowed",
            CapabilityStatus::Active,
        );
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::GroupParameter,
            "policy-path-regex-filter",
            "Shadowed",
            CapabilityStatus::ParseOnly,
        );
    }

    #[test]
    fn subnet_conditions_and_cellular_fallback_are_reported_active() {
        let profile = parse_str(
            "[Proxy]\nFallback = direct\nMobile = direct\nWifi = direct\n[Proxy Group]\nNetwork = subnet, default=Fallback, cellular=Mobile, TYPE:WIFI=Wifi, Office-*=Wifi\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let findings = capability_registry(&profile);

        for parameter in ["cellular", "type:wifi", "office-*"] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::GroupParameter,
                parameter,
                "Network",
                CapabilityStatus::Active,
            );
        }
    }

    #[test]
    fn set_rule_modifiers_are_partial_until_child_rules_are_known() {
        let profile = parse_str(
            "[Rule]\n\
             RULE-SET,Remote,DIRECT,no-resolve,extended-matching\n\
             DOMAIN-SET,Domains,DIRECT,no-resolve,extended-matching\n\
             IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n\
             DOMAIN-SUFFIX,example.com,DIRECT,extended-matching\n\
             DOMAIN-KEYWORD,edge,DIRECT,extended-matching\n\
             URL-REGEX,^https://example\\.com,DIRECT,extended-matching\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let findings = capability_registry(&profile);

        for subject in ["RULE-SET", "DOMAIN-SET"] {
            for modifier in ["no-resolve", "extended-matching"] {
                assert_subject_finding_status(
                    &findings,
                    CapabilityCategory::RuleModifier,
                    modifier,
                    subject,
                    CapabilityStatus::Partial,
                );
            }
        }
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::RuleModifier,
            "no-resolve",
            "IP-CIDR",
            CapabilityStatus::Active,
        );
        for subject in ["DOMAIN-KEYWORD", "URL-REGEX"] {
            assert_subject_finding_status(
                &findings,
                CapabilityCategory::RuleModifier,
                "extended-matching",
                subject,
                CapabilityStatus::Active,
            );
        }
        assert_subject_finding_status(
            &findings,
            CapabilityCategory::RuleModifier,
            "extended-matching",
            "DOMAIN-SUFFIX",
            CapabilityStatus::Active,
        );
    }

    #[test]
    fn unknown_parameters_are_reported_as_unsupported() {
        let profile = parse_str(
            "[Proxy]\nEdge = direct, future-option=true\n\
             [Proxy Group]\nDefault = select, Edge, future-group-option=true\n\
             [Rule]\nDOMAIN,example.com,Default,future-rule-option=true\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let findings = capability_registry(&profile);

        assert_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "future-option",
            CapabilityStatus::Unsupported,
        );
        assert_finding_status(
            &findings,
            CapabilityCategory::GroupParameter,
            "future-group-option",
            CapabilityStatus::Unsupported,
        );
        assert_finding_status(
            &findings,
            CapabilityCategory::RuleModifier,
            "future-rule-option",
            CapabilityStatus::Unsupported,
        );
    }

    #[test]
    fn current_platform_settings_are_reported_parse_only() {
        let profile = parse_str(
            "[General]\nallow-hotspot-access=true\nall-hybrid=true\nset-system-socks-proxy=false\nsubnet-exp-wifi-always-match=true\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let findings = capability_registry(&profile);

        for key in [
            "allow-hotspot-access",
            "all-hybrid",
            "set-system-socks-proxy",
            "subnet-exp-wifi-always-match",
        ] {
            let finding = findings
                .iter()
                .find(|finding| {
                    finding.category == CapabilityCategory::GeneralKey && finding.name == key
                })
                .unwrap_or_else(|| panic!("missing platform capability `{key}`"));
            assert_eq!(finding.status, CapabilityStatus::ParseOnly);
            assert!(
                finding.reason.contains("iOS") || finding.reason.contains("macOS"),
                "parse-only platform reason must identify the platform boundary: {finding:?}"
            );
        }
    }

    #[test]
    fn section_capabilities_report_their_runtime_scope() {
        let profile = parse_str(
            "[Testing]\ndownload-concurrency = 4\n\
             [IP Rewrite]\n192.0.2.1 = reflect\n\
             [Panel]\nStatus = title=Static,content=Text\n\
             [Snell Server]\nport = 6160\n\
             [Ponte]\nclient-proxy-name = DIRECT\n\
             [DHCP]\nmax-lease-time = 86400\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let findings = capability_registry(&profile);

        let testing = findings
            .iter()
            .find(|finding| {
                finding.category == CapabilityCategory::Section && finding.name == "Testing"
            })
            .expect("missing Testing section capability");
        assert_eq!(testing.status, CapabilityStatus::Active);

        let ip_rewrite = findings
            .iter()
            .find(|finding| {
                finding.category == CapabilityCategory::Section && finding.name == "IP Rewrite"
            })
            .unwrap();
        assert_eq!(ip_rewrite.status, CapabilityStatus::Active);
        assert!(ip_rewrite.reason.contains("before flow creation"));

        let panel = findings
            .iter()
            .find(|finding| {
                finding.category == CapabilityCategory::Section && finding.name == "Panel"
            })
            .unwrap();
        assert_eq!(panel.status, CapabilityStatus::Partial);
        assert!(panel.reason.contains("on-demand generic script"));
        assert!(
            panel
                .reason
                .contains("macOS host supplies a Panels submenu")
        );

        for (name, reason_fragment) in [
            (
                "Snell Server",
                "not implemented in the current runtime scope",
            ),
            ("Ponte", "outside the CLI/API product shape"),
            ("DHCP", "delegated to Linux service infrastructure"),
        ] {
            let finding = findings
                .iter()
                .find(|finding| {
                    finding.category == CapabilityCategory::Section && finding.name == name
                })
                .unwrap_or_else(|| panic!("missing section capability `{name}`"));
            assert_eq!(finding.status, CapabilityStatus::ParseOnly);
            assert!(
                finding.reason.contains(reason_fragment),
                "section reason must identify its disposition: {finding:?}"
            );
        }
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
        assert_eq!(ipv6.status, CapabilityStatus::Active);
        assert!(ipv6.reason.contains("TUN IPv6 address"));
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
        assert!(rulesets[1].reason.contains("same-host metadata"));
    }

    fn assert_finding_status(
        findings: &[CapabilityFinding],
        category: CapabilityCategory,
        name: &str,
        status: CapabilityStatus,
    ) {
        let finding = findings
            .iter()
            .find(|finding| finding.category == category && finding.name == name)
            .unwrap_or_else(|| panic!("missing {category:?} capability `{name}`"));
        assert_eq!(finding.status, status, "unexpected finding: {finding:?}");
    }

    pub(super) fn assert_subject_finding_status(
        findings: &[CapabilityFinding],
        category: CapabilityCategory,
        name: &str,
        subject: &str,
        status: CapabilityStatus,
    ) {
        let finding = findings
            .iter()
            .find(|finding| {
                finding.category == category
                    && finding.name == name
                    && finding.subject.as_deref() == Some(subject)
            })
            .unwrap_or_else(|| panic!("missing {category:?} capability `{name}` for `{subject}`"));
        assert_eq!(finding.status, status, "unexpected finding: {finding:?}");
    }
}

#[cfg(test)]
mod anytls_cdn_contract_tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    #[test]
    fn anytls_tls_capability_reports_only_enabled_flags_as_supported() {
        let profile = parse_str(
            "[Proxy]\n\
             Enabled = anytls, 192.0.2.1, 443, password=mock-secret, tls=true\n\
             Disabled = anytls, 192.0.2.2, 443, password=mock-secret, tls=false\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let findings = capability_registry(&profile);
        for (subject, status) in [
            ("Enabled", CapabilityStatus::Active),
            ("Disabled", CapabilityStatus::Unsupported),
        ] {
            tests::assert_subject_finding_status(
                &findings,
                CapabilityCategory::ProxyParameter,
                "tls",
                subject,
                status,
            );
        }
    }

    #[test]
    fn anytls_cdn_raw_contract_is_active_without_claiming_reference_interop() {
        let raw = include_str!(
            "../../crates/spike-profile/src/profile/proxy_schema/anytls-raw-provider.txt"
        );
        let profile = parse_str(&format!("[Proxy]\n{raw}"), &ParseOptions::default()).unwrap();
        let findings = capability_registry(&profile);
        for parameter in ["obfs", "obfs-host", "obfs-uri", "reuse", "udp-relay", "sni"] {
            tests::assert_subject_finding_status(
                &findings,
                CapabilityCategory::ProxyParameter,
                parameter,
                "CDN AnyTLS",
                CapabilityStatus::Active,
            );
        }
        tests::assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyType,
            "anytls",
            "CDN AnyTLS",
            CapabilityStatus::Active,
        );
    }

    #[test]
    fn inferred_tuic_v5_marks_password_as_active_while_v4_remains_parse_only() {
        let profile = parse_str(
            "[Proxy]\n\
             InferredV5 = tuic, 192.0.2.1, 443, uuid=00000000-0000-4000-8000-000000000001, password=mock-pass\n\
             V4 = tuic, 192.0.2.2, 443, token=mock-token, password=mock-pass\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let findings = capability_registry(&profile);
        tests::assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "password",
            "InferredV5",
            CapabilityStatus::Active,
        );
        tests::assert_subject_finding_status(
            &findings,
            CapabilityCategory::ProxyParameter,
            "password",
            "V4",
            CapabilityStatus::ParseOnly,
        );
    }
}
