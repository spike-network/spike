//! `[General]` key whitelist and light value checks.
//!
//! Key inventory is based on the official manual:
//! https://manual.nssurge.com/others/misc-options.html
//!
//! The in-app Profile Syntax help is the ultimate source of truth and changes
//! frequently; unknown keys are reported as warnings by default so newer
//! Surge keys do not hard-break validation.

use crate::profile::ast::{Entry, Profile};
use crate::profile::diag::{Diagnostic, Severity};
use std::collections::HashMap;
use std::sync::OnceLock;

/// Expected value shape for a General key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeneralValueKind {
    /// `true` / `false` (case-insensitive).
    Bool,
    /// Free-form string / list / host-list / URL / number as text.
    String,
    /// Integer (optional sign).
    Integer,
    /// One of the listed values (case-insensitive).
    Enum(&'static [&'static str]),
}

/// Platform availability hint (informational for now).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeneralPlatform {
    All,
    Ios,
    Mac,
}

/// One known `[General]` key.
#[derive(Debug, Clone, Copy)]
pub struct GeneralKeySpec {
    pub name: &'static str,
    pub kind: GeneralValueKind,
    pub platform: GeneralPlatform,
}

/// Full whitelist compiled from the Surge manual (misc options + common keys).
pub static GENERAL_KEYS: &[GeneralKeySpec] = &[
    // --- Logging / IP ---
    GeneralKeySpec {
        name: "loglevel",
        kind: GeneralValueKind::Enum(&["verbose", "info", "notify", "warning"]),
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "log-file-size-limit",
        kind: GeneralValueKind::Integer,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "ipv6",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "ipv6-vif",
        kind: GeneralValueKind::Enum(&["disabled", "off", "auto", "always"]),
        platform: GeneralPlatform::All,
    },
    // --- DNS ---
    GeneralKeySpec {
        name: "dns-server",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "encrypted-dns-server",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "encrypted-dns-skip-cert-verification",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "encrypted-dns-follow-outbound-mode",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "hijack-dns",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "always-real-ip",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "allow-dns-svcb",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "use-local-host-item-for-proxy",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::All,
    },
    // --- Proxy / VIF routing ---
    GeneralKeySpec {
        name: "skip-proxy",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "exclude-simple-hostnames",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "bypass-system",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::Ios,
    },
    GeneralKeySpec {
        name: "bypass-tun",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::Ios,
    },
    GeneralKeySpec {
        name: "tun-excluded-routes",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "tun-included-routes",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "replica",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "force-http-engine-hosts",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "always-raw-tcp-hosts",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "always-raw-tcp-keywords",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::Mac,
    },
    GeneralKeySpec {
        name: "http-rewrite-enabled",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::All,
    },
    // --- Testing ---
    GeneralKeySpec {
        name: "internet-test-url",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "proxy-test-url",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "test-timeout",
        kind: GeneralValueKind::Integer,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "proxy-test-udp",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::All,
    },
    // --- Controller / API ---
    GeneralKeySpec {
        name: "external-controller-access",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "http-api",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "http-api-tls",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "http-api-web-dashboard",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::All,
    },
    // --- Error pages / HTTP ---
    GeneralKeySpec {
        name: "show-error-page",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::Mac,
    },
    GeneralKeySpec {
        name: "show-error-page-for-reject",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "full-header-mode",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::All,
    },
    // --- GeoIP ---
    GeneralKeySpec {
        name: "geoip-maxmind-url",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "asn-maxmind-url",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "disable-geoip-db-auto-update",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::All,
    },
    // --- UDP / QUIC / ICMP ---
    GeneralKeySpec {
        name: "udp-policy-not-supported-behaviour",
        kind: GeneralValueKind::Enum(&["direct", "reject"]),
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "udp-priority",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "block-quic",
        kind: GeneralValueKind::Enum(&["per-policy", "all-proxy", "all", "always-allow"]),
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "icmp-forwarding",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::All,
    },
    // --- Access restriction ---
    GeneralKeySpec {
        name: "proxy-restricted-to-lan",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "gateway-restricted-to-lan",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::All,
    },
    // --- iOS-only ---
    GeneralKeySpec {
        name: "allow-wifi-access",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::Ios,
    },
    GeneralKeySpec {
        name: "allow-hotspot-access",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::Ios,
    },
    GeneralKeySpec {
        name: "wifi-access-http-port",
        kind: GeneralValueKind::Integer,
        platform: GeneralPlatform::Ios,
    },
    GeneralKeySpec {
        name: "wifi-access-socks5-port",
        kind: GeneralValueKind::Integer,
        platform: GeneralPlatform::Ios,
    },
    GeneralKeySpec {
        name: "wifi-access-http-auth",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::Ios,
    },
    GeneralKeySpec {
        name: "wifi-assist",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::Ios,
    },
    GeneralKeySpec {
        name: "all-networks",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::Ios,
    },
    GeneralKeySpec {
        name: "all-hybrid",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::Ios,
    },
    GeneralKeySpec {
        name: "compatibility-mode",
        kind: GeneralValueKind::Integer,
        platform: GeneralPlatform::Ios,
    },
    GeneralKeySpec {
        name: "auto-suspend",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::Ios,
    },
    // --- Mac-only ---
    GeneralKeySpec {
        name: "use-default-policy-if-wifi-not-primary",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::Mac,
    },
    GeneralKeySpec {
        name: "show-primary-interface-changed-notification",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::Mac,
    },
    GeneralKeySpec {
        name: "proxy-settings-interface",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::Mac,
    },
    GeneralKeySpec {
        name: "network-framework",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::Mac,
    },
    GeneralKeySpec {
        name: "read-etc-hosts",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::Mac,
    },
    GeneralKeySpec {
        name: "set-system-socks-proxy",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::Mac,
    },
    GeneralKeySpec {
        name: "subnet-exp-wifi-always-match",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::Mac,
    },
    GeneralKeySpec {
        name: "http-listen",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::Mac,
    },
    GeneralKeySpec {
        name: "socks5-listen",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::Mac,
    },
    // Common listen ports (widely used in real profiles / older docs)
    GeneralKeySpec {
        name: "interface",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::Mac,
    },
    GeneralKeySpec {
        name: "socks-interface",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::Mac,
    },
    GeneralKeySpec {
        name: "port",
        kind: GeneralValueKind::Integer,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "socks-port",
        kind: GeneralValueKind::Integer,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "http-port",
        kind: GeneralValueKind::Integer,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "socks5-port",
        kind: GeneralValueKind::Integer,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "debug-cpu-usage",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::Mac,
    },
    GeneralKeySpec {
        name: "debug-memory-usage",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::Mac,
    },
    // --- Keys commonly present in real profiles / modules (not always in misc page) ---
    GeneralKeySpec {
        name: "mixed-port",
        kind: GeneralValueKind::Integer,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "http-listen-port",
        kind: GeneralValueKind::Integer,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "socks-listen-port",
        kind: GeneralValueKind::Integer,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "dns-failed-server",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "doh-server",
        kind: GeneralValueKind::String,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "doh-skip-cert-verification",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "doh-follow-outbound-mode",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "include-all-networks",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "include-local-networks",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::All,
    },
    GeneralKeySpec {
        name: "include-apns",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::Ios,
    },
    GeneralKeySpec {
        name: "include-cellular-services",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::Ios,
    },
    GeneralKeySpec {
        name: "hide-vpn-icon",
        kind: GeneralValueKind::Bool,
        platform: GeneralPlatform::Ios,
    },
];

fn key_index() -> &'static HashMap<&'static str, &'static GeneralKeySpec> {
    static INDEX: OnceLock<HashMap<&'static str, &'static GeneralKeySpec>> = OnceLock::new();
    INDEX.get_or_init(|| {
        let mut m = HashMap::new();
        for spec in GENERAL_KEYS {
            // Last write wins for accidental duplicates in the table.
            m.insert(spec.name, spec);
        }
        m
    })
}

/// Look up a General key by name (case-insensitive).
pub fn lookup_general_key(name: &str) -> Option<&'static GeneralKeySpec> {
    let lower = name.to_ascii_lowercase();
    key_index().get(lower.as_str()).copied().or_else(|| {
        // keys are stored lowercase already
        GENERAL_KEYS
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
    })
}

/// Whether `name` is in the whitelist.
pub fn is_known_general_key(name: &str) -> bool {
    lookup_general_key(name).is_some()
}

/// Validate a single General value against its spec.
/// Returns `None` if OK, or an error message fragment.
pub fn check_general_value(spec: &GeneralKeySpec, value: &str) -> Option<String> {
    let value = value.trim();
    if matches!(spec.name, "interface" | "socks-interface") {
        let address = value
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .unwrap_or(value);
        return address
            .parse::<std::net::IpAddr>()
            .err()
            .map(|_| format!("key `{}` expects an IP literal without a port", spec.name));
    }
    if matches!(spec.name, "http-listen" | "socks5-listen") {
        let error = if spec.name == "http-listen" {
            crate::profile::proxy_listen::parse_http_proxy_listeners(value).err()
        } else {
            crate::profile::proxy_listen::parse_proxy_listen_addresses(value, 6153).err()
        };
        return error.map(|error| format!("key `{}`: {error}", spec.name));
    }
    match spec.kind {
        GeneralValueKind::Bool => {
            if is_bool(value) {
                None
            } else {
                Some(format!(
                    "key `{}` expects boolean (true/false), got `{value}`",
                    spec.name
                ))
            }
        }
        GeneralValueKind::Integer => {
            if value.parse::<i64>().is_ok() {
                None
            } else {
                Some(format!(
                    "key `{}` expects integer, got `{value}`",
                    spec.name
                ))
            }
        }
        GeneralValueKind::Enum(allowed) => {
            if allowed.iter().any(|a| a.eq_ignore_ascii_case(value)) {
                None
            } else {
                Some(format!(
                    "key `{}` expects one of [{}], got `{value}`",
                    spec.name,
                    allowed.join("|")
                ))
            }
        }
        GeneralValueKind::String => {
            if value.is_empty() {
                Some(format!("key `{}` has empty value", spec.name))
            } else {
                None
            }
        }
    }
}

fn is_bool(v: &str) -> bool {
    matches!(
        v.to_ascii_lowercase().as_str(),
        "true" | "false" | "yes" | "no" | "on" | "off" | "1" | "0"
    )
}

/// Emit diagnostics for all `[General]` keys in the profile.
pub fn validate_general_keys(
    profile: &Profile,
    unknown_as_error: bool,
    invalid_value_as_error: bool,
) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    for section in profile.sections_named("General") {
        for entry in &section.entries {
            let (key, value, line, file) = match entry {
                Entry::KeyValue {
                    key,
                    value,
                    line,
                    file,
                    ..
                } => (key.as_str(), value.as_str(), *line, file.clone()),
                Entry::Named {
                    name,
                    body,
                    line,
                    file,
                    ..
                } => (name.as_str(), body.as_str(), *line, file.clone()),
                Entry::List {
                    value, line, file, ..
                } => {
                    diags.push(Diagnostic {
                        severity: Severity::Warning,
                        message: format!(
                            "[General] unexpected bare line (expected key = value): {value}"
                        ),
                        line: Some(*line),
                        file: file.clone(),
                        section: Some("General".into()),
                    });
                    continue;
                }
                Entry::Include { .. } | Entry::Comment { .. } => continue,
            };

            match lookup_general_key(key) {
                None => {
                    let sev = if unknown_as_error {
                        Severity::Error
                    } else {
                        Severity::Warning
                    };
                    diags.push(Diagnostic {
                        severity: sev,
                        message: format!("unknown [General] key `{key}`"),
                        line: Some(line),
                        file,
                        section: Some("General".into()),
                    });
                }
                Some(spec) => {
                    if let Some(msg) = check_general_value(spec, value) {
                        let sev = if invalid_value_as_error {
                            Severity::Error
                        } else {
                            Severity::Warning
                        };
                        diags.push(Diagnostic {
                            severity: sev,
                            message: msg,
                            line: Some(line),
                            file,
                            section: Some("General".into()),
                        });
                    }
                }
            }
        }
    }
    diags
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::parse::{ParseOptions, parse_str};

    #[test]
    fn known_keys() {
        assert!(is_known_general_key("loglevel"));
        assert!(is_known_general_key("DNS-Server"));
        assert!(is_known_general_key("doh-follow-outbound-mode"));
        assert!(is_known_general_key("doh-skip-cert-verification"));
        assert!(is_known_general_key("block-quic"));
        for key in [
            "allow-hotspot-access",
            "all-hybrid",
            "set-system-socks-proxy",
            "subnet-exp-wifi-always-match",
        ] {
            assert!(
                is_known_general_key(key),
                "missing current platform key {key}"
            );
        }
        assert!(!is_known_general_key("not-a-real-key-xyz"));
    }

    #[test]
    fn enum_and_bool_values() {
        let log = lookup_general_key("loglevel").unwrap();
        assert!(check_general_value(log, "notify").is_none());
        assert!(check_general_value(log, "nope").is_some());

        let ipv6 = lookup_general_key("ipv6").unwrap();
        assert!(check_general_value(ipv6, "true").is_none());
        assert!(check_general_value(ipv6, "maybe").is_some());
    }

    #[test]
    fn validate_unknown_key() {
        let p = parse_str(
            "[General]\nloglevel = info\nfrobnicate = yes\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let diags = validate_general_keys(&p, false, false);
        assert!(diags.iter().any(|d| d.message.contains("frobnicate")));
        assert!(!diags.iter().any(|d| d.message.contains("loglevel")));
    }

    #[test]
    fn validate_bad_enum() {
        let p = parse_str(
            "[General]\nloglevel = super-loud\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let diags = validate_general_keys(&p, false, true);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].severity, Severity::Error);
    }

    #[test]
    fn legacy_proxy_interfaces_require_ip_literals_without_ports() {
        for key in ["interface", "socks-interface"] {
            let spec = lookup_general_key(key).unwrap();
            for value in ["127.0.0.1", "0.0.0.0", "::1", "[::1]", "[::]"] {
                assert!(check_general_value(spec, value).is_none(), "{key}={value}");
            }
            for value in [
                "",
                "en0",
                "proxy.example.test",
                "127.0.0.1:18080",
                "[::1]:18080",
                "127.0.0.1,::1",
            ] {
                assert!(check_general_value(spec, value).is_some(), "{key}={value}");
            }
        }
    }

    #[test]
    fn listen_lists_validate_all_members_without_echoing_credentials() {
        for key in ["http-listen", "socks5-listen"] {
            let spec = lookup_general_key(key).unwrap();
            assert!(check_general_value(spec, "127.0.0.1:18080,[::1]:18081").is_none());
            assert!(
                check_general_value(spec, "127.0.0.1:18080,proxy.example.test:18081").is_some()
            );
            let error = check_general_value(spec, "mock-secret@proxy.example.test:18080").unwrap();
            assert!(!error.contains("mock-secret"));
        }
        assert!(
            check_general_value(
                lookup_general_key("http-listen").unwrap(),
                "mock-user:mock-pass@127.0.0.1:18080"
            )
            .is_none()
        );
        assert!(
            check_general_value(
                lookup_general_key("socks5-listen").unwrap(),
                "mock-user:mock-pass@127.0.0.1:18080"
            )
            .is_some()
        );
        let profile = parse_str(
            "[General]\nHTTP-LISTEN=127.0.0.1:18080,\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let diagnostics = validate_general_keys(&profile, false, true);
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].severity, Severity::Error);
        assert_eq!(diagnostics[0].line, Some(2));
    }
}
