//! `[Proxy]` protocol schema: type inventory, required params, allowed params.
//!
//! Sources:
//! - https://manual.nssurge.com/policy/proxy.html
//! - https://manual.nssurge.com/policy/parameters.html
//! - https://manual.nssurge.com/policy/ssh.html
//! - https://manual.nssurge.com/policy/wireguard.html

use crate::profile::ast::{Entry, Profile};
use crate::profile::diag::{Diagnostic, Severity};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// How the proxy line is laid out after `type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyLayout {
    /// `type, server, port [, user, pass] [, k=v…]`
    ServerPort,
    /// `type, section-name=…` (and other kv only) — WireGuard / Tailscale style.
    ParamsOnly,
    /// `type [, k=v…]` — e.g. `direct, interface=en0`
    TypeOnly,
}

/// Schema for one proxy protocol type.
#[derive(Debug, Clone)]
pub struct ProxyTypeSchema {
    pub name: &'static str,
    pub layout: ProxyLayout,
    /// Required `key=value` parameters.
    pub required_params: &'static [&'static str],
    /// Optional parameters specific to this protocol (plus common params).
    pub optional_params: &'static [&'static str],
    /// Whether UDP relay is meaningful for this type.
    pub supports_udp_flag: bool,
}

/// Common policy parameters (egress + testing + shadow-tls + chaining).
/// Allowed on essentially all proxy policies.
pub const COMMON_PROXY_PARAMS: &[&str] = &[
    // Egress
    "interface",
    "allow-other-interface",
    "dns-follow-interface",
    "no-error-alert",
    "ip-version",
    "hybrid",
    "tfo",
    "tos",
    "ecn",
    "block-quic",
    // Testing
    "test-url",
    "test-timeout",
    "test-udp",
    // Chaining / TLS common
    "underlying-proxy",
    "skip-cert-verify",
    "sni",
    "server-cert-fingerprint-sha256",
    "alpn",
    "client-cert",
    // Shadow TLS
    "shadow-tls-password",
    "shadow-tls-sni",
    "shadow-tls-version",
];

/// Enum-like allowed values for selected params.
fn param_enum_values(key: &str) -> Option<&'static [&'static str]> {
    match key.to_ascii_lowercase().as_str() {
        "ip-version" => Some(&["dual", "v4-only", "v6-only", "prefer-v4", "prefer-v6"]),
        "block-quic" => Some(&["auto", "on", "off"]),
        "obfs" => Some(&["http", "tls"]),
        "encrypt-method" => Some(&[
            "chacha20-ietf-poly1305",
            "aes-128-gcm",
            "aes-256-gcm",
            "2022-blake3-aes-128-gcm",
            "2022-blake3-aes-256-gcm",
            "2022-blake3-chacha20-poly1305",
            // legacy / still seen
            "aes-128-cfb",
            "aes-256-cfb",
            "chacha20-ietf",
            "rc4-md5",
            "none",
            "auto",
        ]),
        "shadow-tls-version" => Some(&["2", "3"]),
        _ => None,
    }
}

/// Known proxy protocol schemas.
pub static PROXY_TYPES: &[ProxyTypeSchema] = &[
    ProxyTypeSchema {
        name: "http",
        layout: ProxyLayout::ServerPort,
        required_params: &[],
        optional_params: &["always-use-connect", "headers"],
        supports_udp_flag: false,
    },
    ProxyTypeSchema {
        name: "https",
        layout: ProxyLayout::ServerPort,
        required_params: &[],
        optional_params: &["always-use-connect", "headers"],
        supports_udp_flag: false,
    },
    ProxyTypeSchema {
        name: "h2-connect",
        layout: ProxyLayout::ServerPort,
        required_params: &[],
        optional_params: &["headers", "max-streams"],
        supports_udp_flag: false,
    },
    ProxyTypeSchema {
        name: "socks5",
        layout: ProxyLayout::ServerPort,
        required_params: &[],
        optional_params: &["udp-relay"],
        supports_udp_flag: true,
    },
    ProxyTypeSchema {
        name: "socks5-tls",
        layout: ProxyLayout::ServerPort,
        required_params: &[],
        optional_params: &["udp-relay", "skip-common-name-verify"],
        supports_udp_flag: true,
    },
    ProxyTypeSchema {
        name: "ss",
        layout: ProxyLayout::ServerPort,
        required_params: &["encrypt-method", "password"],
        optional_params: &["udp-relay", "obfs", "obfs-host", "obfs-uri", "udp-port"],
        supports_udp_flag: true,
    },
    ProxyTypeSchema {
        name: "snell",
        layout: ProxyLayout::ServerPort,
        required_params: &["psk", "version"],
        optional_params: &["reuse", "obfs", "obfs-host", "obfs-uri"],
        supports_udp_flag: true,
    },
    ProxyTypeSchema {
        name: "vmess",
        layout: ProxyLayout::ServerPort,
        required_params: &["username"],
        optional_params: &[
            "ws",
            "ws-path",
            "ws-headers",
            "encrypt-method",
            "vmess-aead",
        ],
        supports_udp_flag: false,
    },
    ProxyTypeSchema {
        name: "trojan",
        layout: ProxyLayout::ServerPort,
        required_params: &["password"],
        optional_params: &["ws", "ws-path", "ws-headers", "udp-relay"],
        supports_udp_flag: true,
    },
    ProxyTypeSchema {
        name: "tuic",
        layout: ProxyLayout::ServerPort,
        // token (v4) OR uuid+password (v5); validated lightly at runtime
        required_params: &[],
        optional_params: &[
            "token",
            "uuid",
            "password",
            "username",
            "alpn",
            "port-hopping",
            "port-hopping-interval",
        ],
        supports_udp_flag: true,
    },
    ProxyTypeSchema {
        name: "hysteria2",
        layout: ProxyLayout::ServerPort,
        required_params: &["password"],
        optional_params: &[
            "download-bandwidth",
            "port-hopping",
            "port-hopping-interval",
            "salamander-password",
            "gecko-password",
        ],
        supports_udp_flag: true,
    },
    ProxyTypeSchema {
        name: "anytls",
        layout: ProxyLayout::ServerPort,
        required_params: &["password"],
        optional_params: &["reuse"],
        supports_udp_flag: false,
    },
    ProxyTypeSchema {
        name: "trust-tunnel",
        layout: ProxyLayout::ServerPort,
        required_params: &[],
        optional_params: &["username", "password", "headers", "max-streams"],
        supports_udp_flag: false,
    },
    ProxyTypeSchema {
        name: "ssh",
        layout: ProxyLayout::ServerPort,
        required_params: &["username"],
        optional_params: &[
            "password",
            "private-key",
            "idle-timeout",
            "server-fingerprint",
        ],
        supports_udp_flag: false,
    },
    ProxyTypeSchema {
        name: "wireguard",
        layout: ProxyLayout::ParamsOnly,
        required_params: &["section-name"],
        optional_params: &[],
        supports_udp_flag: true,
    },
    ProxyTypeSchema {
        name: "tailscale",
        layout: ProxyLayout::ParamsOnly,
        required_params: &["section-name"],
        optional_params: &[],
        supports_udp_flag: true,
    },
    ProxyTypeSchema {
        name: "direct",
        layout: ProxyLayout::TypeOnly,
        required_params: &[],
        optional_params: &[],
        supports_udp_flag: false,
    },
    ProxyTypeSchema {
        name: "external",
        layout: ProxyLayout::ParamsOnly,
        required_params: &["exec"],
        optional_params: &["local-port", "addresses", "args"],
        supports_udp_flag: false,
    },
];

/// Parsed proxy definition (structural, not fully typed).
#[derive(Debug, Clone)]
pub struct ParsedProxy {
    pub type_name: String,
    pub server: Option<String>,
    pub port: Option<u16>,
    /// Positional username/password when not written as k=v.
    pub positional: Vec<String>,
    pub params: BTreeMap<String, String>,
}

/// Look up protocol schema (case-insensitive).
pub fn lookup_proxy_type(name: &str) -> Option<&'static ProxyTypeSchema> {
    PROXY_TYPES
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case(name))
}

/// Parse a proxy body string into structured parts.
pub fn parse_proxy_body(body: &str) -> Result<ParsedProxy, String> {
    let parts = split_proxy_csv(body);
    if parts.is_empty() {
        return Err("empty proxy definition".into());
    }

    let type_name = parts[0].clone();
    let schema = lookup_proxy_type(&type_name);

    let mut idx = 1;
    let mut server = None;
    let mut port = None;
    let mut positional = Vec::new();
    let mut params = BTreeMap::new();

    let layout = schema.map(|s| s.layout).unwrap_or(ProxyLayout::ServerPort);

    match layout {
        ProxyLayout::ServerPort => {
            if idx < parts.len() && !parts[idx].contains('=') {
                server = Some(parts[idx].clone());
                idx += 1;
            }
            if idx < parts.len() && !parts[idx].contains('=') {
                let p = &parts[idx];
                port = Some(
                    p.parse::<u16>()
                        .map_err(|_| format!("invalid port `{p}`"))?,
                );
                idx += 1;
            }
            // Positional user/pass until first k=v
            while idx < parts.len() && !parts[idx].contains('=') {
                positional.push(parts[idx].clone());
                idx += 1;
            }
        }
        ProxyLayout::ParamsOnly | ProxyLayout::TypeOnly => {
            // optional positional tokens rare; treat non-kv as positional
            while idx < parts.len() && !parts[idx].contains('=') {
                positional.push(parts[idx].clone());
                idx += 1;
            }
        }
    }

    while idx < parts.len() {
        let part = &parts[idx];
        if let Some((k, v)) = part.split_once('=') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.is_empty() {
                return Err(format!("empty parameter name in `{part}`"));
            }
            params.insert(key, val);
        } else {
            // stray positional after kv — keep as positional for diagnostics
            positional.push(part.clone());
        }
        idx += 1;
    }

    // Promote positional credentials into logical params for required checks
    // without mutating original when already present as k=v.
    if let Some(schema) = schema {
        promote_positionals(&type_name, schema, &positional, &mut params);
    }

    Ok(ParsedProxy {
        type_name,
        server,
        port,
        positional,
        params,
    })
}

fn promote_positionals(
    type_name: &str,
    schema: &ProxyTypeSchema,
    positional: &[String],
    params: &mut BTreeMap<String, String>,
) {
    // HTTP/HTTPS/SOCKS: user, pass positional
    if matches!(
        type_name.to_ascii_lowercase().as_str(),
        "http" | "https" | "socks5" | "socks5-tls" | "trust-tunnel"
    ) {
        if positional.len() >= 1 && !params.contains_key("username") {
            params.insert("username".into(), positional[0].clone());
        }
        if positional.len() >= 2 && !params.contains_key("password") {
            params.insert("password".into(), positional[1].clone());
        }
        return;
    }

    // For types that require password/username only via kv, don't invent.
    let _ = schema;
}

/// Split proxy body on commas; trim parts. No nested paren awareness needed
/// for typical proxy lines (headers use `;` not nested commas for structure).
fn split_proxy_csv(body: &str) -> Vec<String> {
    body.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn allowed_param_set(schema: &ProxyTypeSchema) -> BTreeSet<String> {
    let mut set: BTreeSet<String> = COMMON_PROXY_PARAMS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for p in schema.required_params {
        set.insert((*p).to_string());
    }
    for p in schema.optional_params {
        set.insert((*p).to_string());
    }
    // username/password often positional for HTTP family
    set.insert("username".into());
    set.insert("password".into());
    set
}

/// Validate all `[Proxy]` entries.
pub fn validate_proxies(
    profile: &Profile,
    unknown_type_as_error: bool,
    schema_errors_as_error: bool,
) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    let wg_sections: BTreeSet<String> = profile
        .sections_named("WireGuard")
        .filter_map(|s| s.arg.clone())
        .collect();

    for section in profile.sections_named("Proxy") {
        for entry in &section.entries {
            match entry {
                Entry::Named {
                    name,
                    body,
                    line,
                    file,
                    ..
                } => {
                    validate_one_proxy(
                        name,
                        body,
                        *line,
                        file,
                        &wg_sections,
                        unknown_type_as_error,
                        schema_errors_as_error,
                        &mut diags,
                    );
                }
                Entry::List {
                    value,
                    line,
                    file,
                    ..
                } => {
                    diags.push(Diagnostic {
                        severity: Severity::Warning,
                        message: format!(
                            "[Proxy] unexpected bare line (expected name = definition): {value}"
                        ),
                        line: Some(*line),
                        file: file.clone(),
                        section: Some("Proxy".into()),
                    });
                }
                Entry::Include { .. } | Entry::Comment { .. } | Entry::KeyValue { .. } => {}
            }
        }
    }
    diags
}

#[allow(clippy::too_many_arguments)]
fn validate_one_proxy(
    name: &str,
    body: &str,
    line: usize,
    file: &Option<PathBuf>,
    wg_sections: &BTreeSet<String>,
    unknown_type_as_error: bool,
    schema_errors_as_error: bool,
    diags: &mut Vec<Diagnostic>,
) {
    if body.trim().is_empty() {
        diags.push(Diagnostic {
            severity: Severity::Error,
            message: format!("proxy `{name}` has empty definition"),
            line: Some(line),
            file: file.clone(),
            section: Some("Proxy".into()),
        });
        return;
    }

    let parsed = match parse_proxy_body(body) {
        Ok(p) => p,
        Err(msg) => {
            diags.push(Diagnostic {
                severity: Severity::Error,
                message: format!("proxy `{name}`: {msg}"),
                line: Some(line),
                file: file.clone(),
                section: Some("Proxy".into()),
            });
            return;
        }
    };

    let Some(schema) = lookup_proxy_type(&parsed.type_name) else {
        let sev = if unknown_type_as_error {
            Severity::Error
        } else {
            Severity::Warning
        };
        diags.push(Diagnostic {
            severity: sev,
            message: format!(
                "proxy `{name}` has unknown type `{}`",
                parsed.type_name
            ),
            line: Some(line),
            file: file.clone(),
            section: Some("Proxy".into()),
        });
        return;
    };

    let err = |msg: String| -> Diagnostic {
        Diagnostic {
            severity: if schema_errors_as_error {
                Severity::Error
            } else {
                Severity::Warning
            },
            message: msg,
            line: Some(line),
            file: file.clone(),
            section: Some("Proxy".into()),
        }
    };

    // Layout checks
    match schema.layout {
        ProxyLayout::ServerPort => {
            if parsed.server.is_none() {
                diags.push(err(format!(
                    "proxy `{name}` ({}): missing server",
                    schema.name
                )));
            }
            if parsed.port.is_none() {
                diags.push(err(format!(
                    "proxy `{name}` ({}): missing port",
                    schema.name
                )));
            }
        }
        ProxyLayout::ParamsOnly | ProxyLayout::TypeOnly => {}
    }

    // Required params
    for req in schema.required_params {
        if !parsed
            .params
            .keys()
            .any(|k| k.eq_ignore_ascii_case(req))
        {
            // ssh: username required but password OR private-key
            if schema.name == "ssh" && *req == "username" {
                // still required
            }
            diags.push(err(format!(
                "proxy `{name}` ({}): missing required parameter `{req}`",
                schema.name
            )));
        }
    }

    // ssh special: need password or private-key
    if schema.name == "ssh" {
        let has_pw = parsed.params.keys().any(|k| k.eq_ignore_ascii_case("password"));
        let has_key = parsed
            .params
            .keys()
            .any(|k| k.eq_ignore_ascii_case("private-key"));
        if !has_pw && !has_key {
            diags.push(err(format!(
                "proxy `{name}` (ssh): need `password` or `private-key`"
            )));
        }
    }

    // Allowed params
    let allowed = allowed_param_set(schema);
    for key in parsed.params.keys() {
        if !allowed.iter().any(|a| a.eq_ignore_ascii_case(key)) {
            diags.push(err(format!(
                "proxy `{name}` ({}): unknown parameter `{key}`",
                schema.name
            )));
        } else if let Some(vals) = param_enum_values(key) {
            let v = parsed.params.get(key).map(|s| s.as_str()).unwrap_or("");
            if !vals.iter().any(|a| a.eq_ignore_ascii_case(v)) {
                diags.push(err(format!(
                    "proxy `{name}`: parameter `{key}` expects one of [{}], got `{v}`",
                    vals.join("|")
                )));
            }
        }
    }

    // WireGuard section cross-ref
    if schema.name == "wireguard" {
        if let Some(sec) = parsed
            .params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("section-name"))
            .map(|(_, v)| v.as_str())
        {
            if !wg_sections.contains(sec) {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    message: format!(
                        "proxy `{name}` references missing [WireGuard {sec}]"
                    ),
                    line: Some(line),
                    file: file.clone(),
                    section: Some("Proxy".into()),
                });
            }
        }
    }

    // Bool-like flags light check
    for flag in ["udp-relay", "reuse", "ws", "vmess-aead", "always-use-connect"] {
        if let Some(v) = parsed
            .params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(flag))
            .map(|(_, v)| v.as_str())
        {
            if !is_boolish(v) {
                diags.push(err(format!(
                    "proxy `{name}`: parameter `{flag}` expects boolean, got `{v}`"
                )));
            }
        }
    }
}

fn is_boolish(v: &str) -> bool {
    matches!(
        v.to_ascii_lowercase().as_str(),
        "true" | "false" | "yes" | "no" | "on" | "off" | "1" | "0"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::parse::{parse_str, ParseOptions};

    #[test]
    fn parse_http_positional() {
        let p = parse_proxy_body("http, 1.2.3.4, 443, username, password").unwrap();
        assert_eq!(p.type_name, "http");
        assert_eq!(p.server.as_deref(), Some("1.2.3.4"));
        assert_eq!(p.port, Some(443));
        assert_eq!(p.params.get("username").map(String::as_str), Some("username"));
    }

    #[test]
    fn parse_ss_required() {
        let p = parse_proxy_body(
            "ss, 1.2.3.4, 8000, encrypt-method=chacha20-ietf-poly1305, password=abcd",
        )
        .unwrap();
        assert_eq!(p.params.get("password").map(String::as_str), Some("abcd"));
        let schema = lookup_proxy_type("ss").unwrap();
        for req in schema.required_params {
            assert!(p.params.contains_key(*req) || p.params.keys().any(|k| k.eq_ignore_ascii_case(req)));
        }
    }

    #[test]
    fn parse_wireguard() {
        let p = parse_proxy_body("wireguard, section-name=office-wg").unwrap();
        assert_eq!(
            p.params.get("section-name").map(String::as_str),
            Some("office-wg")
        );
        assert!(p.server.is_none());
    }

    #[test]
    fn validate_missing_ss_password() {
        let profile = parse_str(
            "[Proxy]\nBad = ss, 1.2.3.4, 8000, encrypt-method=aes-128-gcm\n[Rule]\nFINAL,Bad\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let diags = validate_proxies(&profile, false, true);
        assert!(diags.iter().any(|d| d.message.contains("password")));
    }

    #[test]
    fn validate_unknown_param() {
        let profile = parse_str(
            "[Proxy]\nA = http, 1.2.3.4, 80, not-a-real-param=1\n[Rule]\nFINAL,A\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let diags = validate_proxies(&profile, false, true);
        assert!(diags.iter().any(|d| d.message.contains("not-a-real-param")));
    }
}
