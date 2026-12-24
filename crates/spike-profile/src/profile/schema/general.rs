//! `[General]` key whitelist and light value checks.
//!
//! Key inventory is based on the official manual:
//! https://manual.nssurge.com/others/misc-options.html
//!
//! The in-app Profile Syntax help is the ultimate source of truth and changes
//! frequently; unknown keys are reported as warnings by default so newer
//! Surge keys do not hard-break validation.

use crate::profile::ast::{Entry, Profile};
use crate::profile::diag::{Diagnostic, SchemaStrictness};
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

impl GeneralKeySpec {
    const fn new(name: &'static str, kind: GeneralValueKind, platform: GeneralPlatform) -> Self {
        Self {
            name,
            kind,
            platform,
        }
    }

    const fn all(name: &'static str, kind: GeneralValueKind) -> Self {
        Self::new(name, kind, GeneralPlatform::All)
    }

    const fn ios(name: &'static str, kind: GeneralValueKind) -> Self {
        Self::new(name, kind, GeneralPlatform::Ios)
    }

    const fn mac(name: &'static str, kind: GeneralValueKind) -> Self {
        Self::new(name, kind, GeneralPlatform::Mac)
    }
}

/// Full whitelist compiled from the Surge manual (misc options + common keys).
pub static GENERAL_KEYS: &[GeneralKeySpec] = &[
    // --- Logging / IP ---
    GeneralKeySpec::all(
        "loglevel",
        GeneralValueKind::Enum(&["verbose", "info", "notify", "warning"]),
    ),
    GeneralKeySpec::all("log-file-size-limit", GeneralValueKind::Integer),
    GeneralKeySpec::all("ipv6", GeneralValueKind::Bool),
    GeneralKeySpec::all(
        "ipv6-vif",
        GeneralValueKind::Enum(&["disabled", "off", "auto", "always"]),
    ),
    // --- DNS ---
    GeneralKeySpec::all("dns-server", GeneralValueKind::String),
    GeneralKeySpec::all("encrypted-dns-server", GeneralValueKind::String),
    GeneralKeySpec::all(
        "encrypted-dns-skip-cert-verification",
        GeneralValueKind::Bool,
    ),
    GeneralKeySpec::all("encrypted-dns-follow-outbound-mode", GeneralValueKind::Bool),
    GeneralKeySpec::all("hijack-dns", GeneralValueKind::String),
    GeneralKeySpec::all("always-real-ip", GeneralValueKind::String),
    GeneralKeySpec::all("allow-dns-svcb", GeneralValueKind::Bool),
    GeneralKeySpec::all("use-local-host-item-for-proxy", GeneralValueKind::Bool),
    // --- Proxy / VIF routing ---
    GeneralKeySpec::all("skip-proxy", GeneralValueKind::String),
    GeneralKeySpec::all("exclude-simple-hostnames", GeneralValueKind::Bool),
    GeneralKeySpec::ios("bypass-system", GeneralValueKind::Bool),
    GeneralKeySpec::ios("bypass-tun", GeneralValueKind::String),
    GeneralKeySpec::all("tun-excluded-routes", GeneralValueKind::String),
    GeneralKeySpec::all("tun-included-routes", GeneralValueKind::String),
    GeneralKeySpec::all("replica", GeneralValueKind::Bool),
    GeneralKeySpec::all("force-http-engine-hosts", GeneralValueKind::String),
    GeneralKeySpec::all("always-raw-tcp-hosts", GeneralValueKind::String),
    GeneralKeySpec::mac("always-raw-tcp-keywords", GeneralValueKind::String),
    GeneralKeySpec::all("http-rewrite-enabled", GeneralValueKind::Bool),
    // --- Testing ---
    GeneralKeySpec::all("internet-test-url", GeneralValueKind::String),
    GeneralKeySpec::all("proxy-test-url", GeneralValueKind::String),
    GeneralKeySpec::all("test-timeout", GeneralValueKind::Integer),
    GeneralKeySpec::all("proxy-test-udp", GeneralValueKind::String),
    // --- Controller / API ---
    GeneralKeySpec::all("external-controller-access", GeneralValueKind::String),
    GeneralKeySpec::all("http-api", GeneralValueKind::String),
    GeneralKeySpec::all("http-api-tls", GeneralValueKind::Bool),
    GeneralKeySpec::all("http-api-web-dashboard", GeneralValueKind::Bool),
    // --- Error pages / HTTP ---
    GeneralKeySpec::mac("show-error-page", GeneralValueKind::Bool),
    GeneralKeySpec::all("show-error-page-for-reject", GeneralValueKind::Bool),
    GeneralKeySpec::all("full-header-mode", GeneralValueKind::Bool),
    // --- GeoIP ---
    GeneralKeySpec::all("geoip-maxmind-url", GeneralValueKind::String),
    GeneralKeySpec::all("asn-maxmind-url", GeneralValueKind::String),
    // Spike extension: the domain database GEOSITE rules expand from.
    GeneralKeySpec::all("geosite-url", GeneralValueKind::String),
    GeneralKeySpec::all("disable-geoip-db-auto-update", GeneralValueKind::Bool),
    // --- UDP / QUIC / ICMP ---
    GeneralKeySpec::all(
        "udp-policy-not-supported-behaviour",
        GeneralValueKind::Enum(&["direct", "reject"]),
    ),
    GeneralKeySpec::all("udp-priority", GeneralValueKind::Bool),
    GeneralKeySpec::all(
        "block-quic",
        GeneralValueKind::Enum(&["per-policy", "all-proxy", "all", "always-allow"]),
    ),
    GeneralKeySpec::all("icmp-forwarding", GeneralValueKind::Bool),
    // --- Access restriction ---
    GeneralKeySpec::all("proxy-restricted-to-lan", GeneralValueKind::Bool),
    GeneralKeySpec::all("gateway-restricted-to-lan", GeneralValueKind::Bool),
    // --- iOS-only ---
    GeneralKeySpec::ios("allow-wifi-access", GeneralValueKind::Bool),
    GeneralKeySpec::ios("allow-hotspot-access", GeneralValueKind::Bool),
    GeneralKeySpec::ios("wifi-access-http-port", GeneralValueKind::Integer),
    GeneralKeySpec::ios("wifi-access-socks5-port", GeneralValueKind::Integer),
    GeneralKeySpec::ios("wifi-access-http-auth", GeneralValueKind::String),
    GeneralKeySpec::ios("wifi-assist", GeneralValueKind::Bool),
    GeneralKeySpec::ios("all-networks", GeneralValueKind::Bool),
    GeneralKeySpec::ios("all-hybrid", GeneralValueKind::Bool),
    GeneralKeySpec::ios("compatibility-mode", GeneralValueKind::Integer),
    GeneralKeySpec::ios("auto-suspend", GeneralValueKind::Bool),
    // --- Mac-only ---
    GeneralKeySpec::mac(
        "use-default-policy-if-wifi-not-primary",
        GeneralValueKind::Bool,
    ),
    GeneralKeySpec::mac(
        "show-primary-interface-changed-notification",
        GeneralValueKind::Bool,
    ),
    GeneralKeySpec::mac("proxy-settings-interface", GeneralValueKind::String),
    GeneralKeySpec::mac("network-framework", GeneralValueKind::Bool),
    GeneralKeySpec::mac("read-etc-hosts", GeneralValueKind::Bool),
    GeneralKeySpec::mac("set-system-socks-proxy", GeneralValueKind::Bool),
    GeneralKeySpec::mac("subnet-exp-wifi-always-match", GeneralValueKind::Bool),
    GeneralKeySpec::mac("http-listen", GeneralValueKind::String),
    GeneralKeySpec::mac("socks5-listen", GeneralValueKind::String),
    // Common listen ports (widely used in real profiles / older docs)
    GeneralKeySpec::mac("interface", GeneralValueKind::String),
    GeneralKeySpec::mac("socks-interface", GeneralValueKind::String),
    GeneralKeySpec::all("port", GeneralValueKind::Integer),
    GeneralKeySpec::all("socks-port", GeneralValueKind::Integer),
    GeneralKeySpec::all("http-port", GeneralValueKind::Integer),
    GeneralKeySpec::all("socks5-port", GeneralValueKind::Integer),
    GeneralKeySpec::mac("debug-cpu-usage", GeneralValueKind::Bool),
    GeneralKeySpec::mac("debug-memory-usage", GeneralValueKind::Bool),
    // --- Keys commonly present in real profiles / modules (not always in misc page) ---
    GeneralKeySpec::all("mixed-port", GeneralValueKind::Integer),
    GeneralKeySpec::all("http-listen-port", GeneralValueKind::Integer),
    GeneralKeySpec::all("socks-listen-port", GeneralValueKind::Integer),
    GeneralKeySpec::all("dns-failed-server", GeneralValueKind::String),
    GeneralKeySpec::all("doh-server", GeneralValueKind::String),
    GeneralKeySpec::all("doh-skip-cert-verification", GeneralValueKind::Bool),
    GeneralKeySpec::all("doh-follow-outbound-mode", GeneralValueKind::Bool),
    GeneralKeySpec::all("include-all-networks", GeneralValueKind::Bool),
    GeneralKeySpec::all("include-local-networks", GeneralValueKind::Bool),
    GeneralKeySpec::ios("include-apns", GeneralValueKind::Bool),
    GeneralKeySpec::ios("include-cellular-services", GeneralValueKind::Bool),
    GeneralKeySpec::ios("hide-vpn-icon", GeneralValueKind::Bool),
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
            let Some((key, value)) = entry.kv_or_named() else {
                if let Entry::List {
                    value, line, file, ..
                } = entry
                {
                    diags.push(Diagnostic::warning(
                        format!("[General] unexpected bare line (expected key = value): {value}"),
                        Some(*line),
                        file.clone(),
                        Some("General"),
                    ));
                }
                continue;
            };
            let line = entry.line();
            let file = entry.file().cloned();

            match lookup_general_key(key) {
                None => diags.push(Diagnostic::new(
                    SchemaStrictness::severity(unknown_as_error),
                    format!("unknown [General] key `{key}`"),
                    Some(line),
                    file,
                    Some("General"),
                )),
                Some(spec) => {
                    if let Some(msg) = check_general_value(spec, value) {
                        diags.push(Diagnostic::new(
                            SchemaStrictness::severity(invalid_value_as_error),
                            msg,
                            Some(line),
                            file,
                            Some("General"),
                        ));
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
    use crate::profile::diag::Severity;
    use crate::profile::parse::{ParseOptions, parse_physical_str, parse_str};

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
        let p = parse_physical_str("[General]\nloglevel = info\nfrobnicate = yes\n").unwrap();
        let diags = validate_general_keys(&p, false, false);
        assert!(diags.iter().any(|d| d.message.contains("frobnicate")));
        assert!(!diags.iter().any(|d| d.message.contains("loglevel")));
    }

    #[test]
    fn validate_bad_enum() {
        let p = parse_physical_str("[General]\nloglevel = super-loud\n").unwrap();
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
