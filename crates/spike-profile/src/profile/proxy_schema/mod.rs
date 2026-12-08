//! `[Proxy]` protocol schema: type inventory, required params, allowed params.
//!
//! Sources:
//! - https://manual.nssurge.com/policy/proxy.html
//! - https://manual.nssurge.com/policy/parameters.html
//! - https://manual.nssurge.com/policy/ssh.html
//! - https://manual.nssurge.com/policy/wireguard.html

use crate::profile::ast::{Entry, Profile};
use crate::profile::diag::{Diagnostic, DiagnosticSite, SchemaStrictness, Severity};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Editable proxy parts. Ordered parameters retain duplicate declarations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyDefinition {
    pub protocol: String,
    pub server: Option<String>,
    pub port: Option<u16>,
    pub positional: Vec<String>,
    pub parameters: Vec<(String, String)>,
}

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
    "skip-server-cert-verify",
    "sni",
    "server-cert-verify-name",
    "server-cert-fingerprint-sha256",
    "alpn",
    "client-cert",
    "client-fingerprint",
    // Shadow TLS
    "shadow-tls-password",
    "shadow-tls-sni",
    "shadow-tls-version",
];

/// Enum-like allowed values for selected params.
fn param_enum_values(key: &str) -> Option<&'static [&'static str]> {
    match key.to_ascii_lowercase().as_str() {
        "ip-version" => Some(&["dual", "v4-only", "v6-only", "prefer-v4", "prefer-v6"]),
        "ecn" => Some(&["auto", "on", "off", "true", "false"]),
        "client-fingerprint" => Some(&[
            "auto",
            "none",
            "apple-26",
            "chromium-155",
            // Earlier spellings of chromium-155.
            "chrome",
            "chrome133",
            "chrome-133",
        ]),
        "block-quic" => Some(&["auto", "on", "off", "adaptive"]),
        "obfs" => Some(&["http", "tls"]),
        "encrypt-method" => Some(&[
            "chacha20-ietf-poly1305",
            "xchacha20-ietf-poly1305",
            "aes-128-gcm",
            "aes-192-gcm",
            "aes-256-gcm",
            "2022-blake3-aes-128-gcm",
            "2022-blake3-aes-256-gcm",
            "2022-blake3-chacha20-poly1305",
            // legacy / still seen
            "rc4",
            "salsa20",
            "chacha20",
            "aes-128-cfb",
            "aes-192-cfb",
            "aes-256-cfb",
            "aes-128-ctr",
            "aes-192-ctr",
            "aes-256-ctr",
            "chacha20-ietf",
            "rc4-md5",
            "none",
            "auto",
        ]),
        "shadow-tls-version" => Some(&["2", "3"]),
        _ => None,
    }
}

const BOOLEAN_PROXY_PARAMS: &[&str] = &[
    "no-error-alert",
    "udp-relay",
    "reuse",
    "ws",
    "ws-http-upgrade",
    "vmess-aead",
    "always-use-connect",
    "h3",
];

/// Preferred editor choices. Existing alternative boolean spellings remain valid.
pub fn proxy_parameter_choices(key: &str) -> Option<&'static [&'static str]> {
    if key.eq_ignore_ascii_case("client-fingerprint") {
        // Browser templates first, then native TLS, as in the reference editor.
        return Some(&["auto", "apple-26", "chromium-155", "none"]);
    }
    param_enum_values(key).or_else(|| {
        let runtime_flag = matches!(
            key.to_ascii_lowercase().as_str(),
            "allow-other-interface"
                | "dns-follow-interface"
                | "tfo"
                | "tls"
                | "skip-cert-verify"
                | "skip-server-cert-verify"
                | "skip-common-name-verify"
        );
        (runtime_flag
            || BOOLEAN_PROXY_PARAMS
                .iter()
                .any(|candidate| candidate.eq_ignore_ascii_case(key)))
        .then_some(&["true", "false"][..])
    })
}

/// Preferred protocol-specific editor choices; parser acceptance is unchanged.
pub fn proxy_editor_parameter_choices(name: &str, key: &str) -> Option<&'static [&'static str]> {
    let schema = lookup_proxy_type(name)?;
    if schema.name == "anytls" && key.eq_ignore_ascii_case("obfs") {
        return Some(&["wss-tls"]);
    }
    if schema.name == "vmess" && key.eq_ignore_ascii_case("encrypt-method") {
        return Some(&["aes-128-gcm", "chacha20-ietf-poly1305"]);
    }
    if schema.name == "snell" {
        if key.eq_ignore_ascii_case("obfs") {
            return Some(&["http", "tls", "ech-tls"]);
        }
        if key.eq_ignore_ascii_case("version") {
            return Some(&["1", "2", "3", "4", "5", "6"]);
        }
        if key.eq_ignore_ascii_case("mode") {
            return Some(&["default", "unshaped", "unsafe-raw"]);
        }
    }
    let choices = proxy_parameter_choices(key)?;
    // The shared list ends with VMess's `auto`; it is not an SS cipher.
    Some(
        if schema.name == "ss" && key.eq_ignore_ascii_case("encrypt-method") {
            choices.strip_suffix(&["auto"]).unwrap_or(choices)
        } else {
            choices
        },
    )
}

/// Protocol-specific presentation fields based on the documented parameters.
/// This does not narrow parser acceptance or runtime capabilities.
pub fn proxy_editor_parameters(name: &str) -> Option<(Vec<&'static str>, Vec<&'static str>)> {
    let schema = lookup_proxy_type(name)?;
    if matches!(
        schema.name,
        "direct" | "reject" | "reject-drop" | "reject-no-drop" | "reject-tinygif"
    ) {
        return Some((
            vec![
                "interface",
                "allow-other-interface",
                "dns-follow-interface",
                "ip-version",
                "tfo",
                "tos",
                "block-quic",
                "test-url",
                "test-timeout",
                "test-udp",
            ],
            Vec::new(),
        ));
    }
    if !matches!(
        schema.name,
        "http"
            | "https"
            | "h2-connect"
            | "trust-tunnel"
            | "masque"
            | "external"
            | "wireguard"
            | "tailscale"
            | "vmess"
            | "vless"
            | "socks5"
            | "socks5-tls"
            | "trojan"
            | "anytls"
            | "ss"
            | "snell"
            | "ssh"
            | "tuic"
            | "tuic-v5"
            | "hysteria2"
    ) {
        return None;
    }
    let mut fields = schema.required_params.to_vec();
    let mut advanced = Vec::new();
    fields.extend(schema.optional_params.iter().copied().filter(|key| {
        if schema.name == "masque" && matches!(*key, "port-hopping" | "port-hopping-interval") {
            advanced.push(*key);
            return false;
        }
        if schema.name == "trust-tunnel" && *key == "h3" {
            advanced.push(*key);
            return false;
        }
        if schema.name == "h2-connect" && *key == "udp-relay" {
            advanced.push(*key);
            return false;
        }
        if schema.name == "hysteria2" && *key == "upload-bandwidth" {
            advanced.push(*key);
            return false;
        }
        if schema.name == "ss" && matches!(*key, "plugin" | "plugin-opts") {
            advanced.push(*key);
            return false;
        }
        !matches!(
            (schema.name, *key),
            ("trojan", "udp-relay") | ("tuic", "uuid") | ("anytls", "tls")
        )
    }));
    if schema.name == "external" {
        fields.push("udp-relay");
    }
    if matches!(
        schema.name,
        "http" | "https" | "h2-connect" | "masque" | "socks5" | "socks5-tls"
    ) {
        fields.extend_from_slice(&["username", "password"]);
    }
    for &key in COMMON_PROXY_PARAMS {
        if fields.contains(&key) {
            continue;
        }
        if matches!(schema.name, "http" | "ssh")
            && matches!(key, "test-timeout" | "test-udp" | "hybrid" | "ecn")
        {
            advanced.push(key);
            continue;
        }
        if schema.name == "wireguard"
            && matches!(
                key,
                "interface" | "allow-other-interface" | "dns-follow-interface"
            )
        {
            continue;
        }
        if key.starts_with("shadow-tls-") {
            if !matches!(
                schema.name,
                "ssh"
                    | "tuic"
                    | "tuic-v5"
                    | "hysteria2"
                    | "masque"
                    | "external"
                    | "wireguard"
                    | "tailscale"
            ) {
                advanced.push(key);
            }
        } else if matches!(
            key,
            "skip-cert-verify"
                | "skip-server-cert-verify"
                | "sni"
                | "server-cert-verify-name"
                | "server-cert-fingerprint-sha256"
                | "alpn"
                | "client-cert"
                | "client-fingerprint"
        ) {
            if !matches!(
                schema.name,
                "http" | "socks5" | "ss" | "snell" | "ssh" | "external" | "wireguard" | "tailscale"
            ) && !(schema.name == "socks5-tls" && key == "skip-server-cert-verify")
                // QUIC handshakes keep the native ClientHello.
                && !(key == "client-fingerprint"
                    && matches!(schema.name, "tuic" | "tuic-v5" | "hysteria2" | "masque"))
            {
                fields.push(key);
            }
        } else {
            fields.push(key);
        }
    }
    Some((fields, advanced))
}

#[derive(Debug, serde::Serialize)]
pub struct ProxyEditorPresentation {
    pub editor_parameters: Option<Vec<&'static str>>,
    pub advanced_editor_parameters: Option<Vec<&'static str>>,
    pub parameter_choices: BTreeMap<&'static str, &'static [&'static str]>,
    pub default_values: BTreeMap<&'static str, &'static str>,
    pub optional_credentials: Vec<&'static str>,
    pub refresh_parameters: Vec<&'static str>,
    pub repeatable_parameters: Vec<&'static str>,
    pub effective_section_name: Option<String>,
}

/// Read-only form metadata for partial drafts; no validation or runtime startup.
pub fn proxy_editor_presentation(definition: &ProxyDefinition) -> Option<ProxyEditorPresentation> {
    let schema = lookup_proxy_type(&definition.protocol)?;
    let fields = proxy_editor_parameters(schema.name);
    // Match runtime's map: last exact duplicate wins, then first spelling in
    // case-sensitive map order wins among case-insensitive matches.
    let parameters = definition
        .parameters
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect::<BTreeMap<_, _>>();
    let mut presentation = ProxyEditorPresentation {
        editor_parameters: fields.as_ref().map(|(fields, _)| fields.clone()),
        advanced_editor_parameters: fields.map(|(_, fields)| fields),
        parameter_choices: schema
            .required_params
            .iter()
            .chain(schema.optional_params.iter())
            .chain(COMMON_PROXY_PARAMS.iter())
            .filter_map(|key| {
                proxy_editor_parameter_choices(schema.name, key).map(|choices| (*key, choices))
            })
            .collect(),
        default_values: BTreeMap::new(),
        optional_credentials: match schema.name {
            "http" | "https" | "h2-connect" | "masque" | "socks5" | "socks5-tls" => {
                vec!["username", "password"]
            }
            "ssh" => vec!["password"],
            _ => Vec::new(),
        },
        refresh_parameters: Vec::new(),
        repeatable_parameters: if schema.name == "external" {
            vec!["args", "addresses"]
        } else {
            Vec::new()
        },
        effective_section_name: if matches!(schema.name, "wireguard" | "tailscale") {
            parameters
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case("section-name"))
                .map(|(_, value)| *value)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        } else {
            None
        },
    };
    if presentation
        .editor_parameters
        .as_ref()
        .is_some_and(|fields| fields.contains(&"ip-version"))
    {
        presentation.default_values.insert("ip-version", "dual");
    }
    if matches!(schema.name, "tuic" | "tuic-v5" | "hysteria2") {
        presentation.default_values.insert("alpn", "h3");
        presentation
            .default_values
            .insert("port-hopping-interval", "30");
    }
    if presentation
        .editor_parameters
        .as_ref()
        .is_some_and(|fields| fields.contains(&"client-fingerprint"))
    {
        presentation
            .default_values
            .insert("client-fingerprint", "auto");
    }
    if matches!(schema.name, "h2-connect" | "trust-tunnel") {
        presentation.default_values.insert("max-streams", "3");
    }
    if schema.name == "ssh" {
        presentation.default_values.insert("idle-timeout", "180");
    }
    if schema.name == "anytls" {
        presentation.default_values.insert("reuse", "true");
        presentation.default_values.insert("udp-relay", "true");
    }
    if schema.name == "masque" {
        presentation
            .default_values
            .insert("port-hopping-interval", "30");
    }
    if schema.name != "snell" {
        return Some(presentation);
    }

    let declared = parameters
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("version"));
    let version = declared
        .map_or(Some(1), |(_, value)| value.parse::<u8>().ok())
        .filter(|version| (1..=6).contains(version));
    let ech = parameters.iter().any(|(key, value)| {
        key.eq_ignore_ascii_case("obfs") && value.eq_ignore_ascii_case("ech-tls")
    });
    let enabled = |key: &&str| match *key {
        "obfs" | "obfs-host" => matches!(version, Some(1..=5)),
        "obfs-uri" => matches!(version, Some(1..=5)) && !ech,
        "ech-config" => version == Some(4) && ech,
        "udp-relay" => matches!(version, Some(3..=5)),
        "reuse" => matches!(version, Some(4..=6)),
        "udp-port" => matches!(version, Some(3..=6)),
        "mode" | "user-key" => version == Some(6),
        _ => true,
    };
    if let Some(fields) = presentation.editor_parameters.as_mut() {
        fields.retain(enabled);
    }
    presentation.parameter_choices.insert(
        "obfs",
        match version {
            Some(1..=3) => &["http", "tls"],
            Some(4) => &["http", "ech-tls"],
            Some(5) => &["http"],
            _ => &[],
        },
    );
    if !matches!(version, Some(4..=6)) {
        presentation.parameter_choices.insert("reuse", &[]);
    }
    if version != Some(6) {
        presentation.parameter_choices.insert("mode", &[]);
    }
    presentation.default_values.insert("version", "1");
    presentation.refresh_parameters.push("version");
    presentation.refresh_parameters.push("obfs");
    Some(presentation)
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
        optional_params: &["headers", "max-streams", "udp-relay"],
        supports_udp_flag: true,
    },
    ProxyTypeSchema {
        name: "masque",
        layout: ProxyLayout::ServerPort,
        required_params: &[],
        optional_params: &["port-hopping", "port-hopping-interval"],
        supports_udp_flag: true,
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
        required_params: &["encrypt-method"],
        optional_params: &[
            "password",
            "udp-relay",
            "obfs",
            "obfs-host",
            "obfs-uri",
            "plugin",
            "plugin-opts",
            "udp-port",
        ],
        supports_udp_flag: true,
    },
    ProxyTypeSchema {
        name: "snell",
        layout: ProxyLayout::ServerPort,
        required_params: &["psk"],
        optional_params: &[
            "version",
            "reuse",
            "obfs",
            "obfs-host",
            "obfs-uri",
            "udp-port",
            "mode",
            "user-key",
            "ech-config",
            "udp-relay",
        ],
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
            "ws-http-upgrade",
            "encrypt-method",
            "vmess-aead",
            "tls",
        ],
        supports_udp_flag: false,
    },
    ProxyTypeSchema {
        // The user id is also accepted as `uuid`, so neither key is required.
        name: "vless",
        layout: ProxyLayout::ServerPort,
        required_params: &[],
        optional_params: &[
            "username",
            "uuid",
            "ws",
            "ws-path",
            "ws-headers",
            "ws-http-upgrade",
            "encryption",
            "tls",
            "reality-public-key",
            "reality-short-id",
            "reality-mldsa65-verify",
        ],
        supports_udp_flag: false,
    },
    ProxyTypeSchema {
        name: "trojan",
        layout: ProxyLayout::ServerPort,
        required_params: &["password"],
        optional_params: &[
            "ws",
            "ws-path",
            "ws-headers",
            "ws-http-upgrade",
            "udp-relay",
        ],
        supports_udp_flag: true,
    },
    ProxyTypeSchema {
        // `token` selects v4; `uuid` and `password` without a token select v5.
        name: "tuic",
        layout: ProxyLayout::ServerPort,
        required_params: &["token"],
        optional_params: &["uuid", "alpn", "port-hopping", "port-hopping-interval"],
        supports_udp_flag: true,
    },
    ProxyTypeSchema {
        // Surge's official TUIC v5 policy type uses UUID/password auth.
        name: "tuic-v5",
        layout: ProxyLayout::ServerPort,
        required_params: &["uuid", "password"],
        optional_params: &["alpn", "port-hopping", "port-hopping-interval"],
        supports_udp_flag: true,
    },
    ProxyTypeSchema {
        name: "hysteria2",
        layout: ProxyLayout::ServerPort,
        required_params: &["password"],
        optional_params: &[
            "download-bandwidth",
            "upload-bandwidth",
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
        optional_params: &["reuse", "udp-relay", "obfs", "obfs-host", "obfs-uri", "tls"],
        supports_udp_flag: true,
    },
    ProxyTypeSchema {
        name: "trust-tunnel",
        layout: ProxyLayout::ServerPort,
        required_params: &["username", "password"],
        optional_params: &[
            "headers",
            "max-streams",
            "h3",
            "client-random-auth-key",
            "client-random-prefix",
        ],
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
        name: "reject",
        layout: ProxyLayout::TypeOnly,
        required_params: &[],
        optional_params: &[],
        supports_udp_flag: false,
    },
    ProxyTypeSchema {
        name: "reject-drop",
        layout: ProxyLayout::TypeOnly,
        required_params: &[],
        optional_params: &[],
        supports_udp_flag: false,
    },
    ProxyTypeSchema {
        name: "reject-no-drop",
        layout: ProxyLayout::TypeOnly,
        required_params: &[],
        optional_params: &[],
        supports_udp_flag: false,
    },
    ProxyTypeSchema {
        name: "reject-tinygif",
        layout: ProxyLayout::TypeOnly,
        required_params: &[],
        optional_params: &[],
        supports_udp_flag: false,
    },
    ProxyTypeSchema {
        name: "external",
        layout: ProxyLayout::ParamsOnly,
        required_params: &["exec", "local-port"],
        optional_params: &["addresses", "args"],
        supports_udp_flag: true,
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
    /// Every explicit `key=value` parameter in declaration order. Unlike
    /// `params`, this preserves repeated fields such as external `args`.
    pub ordered_params: Vec<(String, String)>,
    pub params: BTreeMap<String, String>,
}

impl ParsedProxy {
    /// Check an explicit TLS flag on an AnyTLS definition, where TLS is mandatory.
    pub fn validate_anytls_tls(&self) -> Result<(), &'static str> {
        for (key, value) in &self.ordered_params {
            if key.eq_ignore_ascii_case("tls") {
                match value.to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" | "on" => {}
                    "false" | "0" | "no" | "off" => {
                        return Err("AnyTLS requires TLS; omit `tls` or set `tls=true`");
                    }
                    _ => return Err("AnyTLS expects a boolean for `tls`"),
                }
            }
        }
        Ok(())
    }
}

/// Look up protocol schema (case-insensitive).
pub fn lookup_proxy_type(name: &str) -> Option<&'static ProxyTypeSchema> {
    PROXY_TYPES
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case(name))
}

/// Parse a proxy body string into structured parts.
pub fn parse_proxy_body(body: &str) -> Result<ParsedProxy, String> {
    let parts = split_proxy_csv(body)?;
    if parts.is_empty() {
        return Err("empty proxy definition".into());
    }

    let type_name = decode_proxy_token(&parts[0])?;
    let schema = lookup_proxy_type(&type_name);

    let mut idx = 1;
    let mut server = None;
    let mut port = None;
    let mut positional = Vec::new();
    let mut ordered_params = Vec::new();
    let mut params = BTreeMap::new();

    let layout = schema.map(|s| s.layout).unwrap_or(ProxyLayout::ServerPort);

    match layout {
        ProxyLayout::ServerPort => {
            if idx < parts.len() && split_proxy_param(&parts[idx]).is_none() {
                server = Some(decode_proxy_token(&parts[idx])?);
                idx += 1;
            }
            if idx < parts.len() && split_proxy_param(&parts[idx]).is_none() {
                let p = decode_proxy_token(&parts[idx])?;
                port = Some(
                    p.parse::<u16>()
                        .map_err(|_| format!("invalid port `{p}`"))?,
                );
                idx += 1;
            }
            // Positional user/pass until first k=v
            while idx < parts.len() && split_proxy_param(&parts[idx]).is_none() {
                positional.push(decode_proxy_token(&parts[idx])?);
                idx += 1;
            }
        }
        ProxyLayout::ParamsOnly | ProxyLayout::TypeOnly => {
            // optional positional tokens rare; treat non-kv as positional
            while idx < parts.len() && split_proxy_param(&parts[idx]).is_none() {
                positional.push(decode_proxy_token(&parts[idx])?);
                idx += 1;
            }
        }
    }

    while idx < parts.len() {
        let part = &parts[idx];
        if let Some((k, v)) = split_proxy_param(part) {
            let key = decode_proxy_token(k)?;
            let val = decode_proxy_token(v)?;
            if key.is_empty() {
                return Err(format!("empty parameter name in `{part}`"));
            }
            ordered_params.push((key.clone(), val.clone()));
            params.insert(key, val);
        } else {
            // stray positional after kv — keep as positional for diagnostics
            positional.push(decode_proxy_token(part)?);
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
        ordered_params,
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
        if !positional.is_empty() && !params.contains_key("username") {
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

/// Split a proxy body on commas outside double-quoted values.
fn split_proxy_csv(body: &str) -> Result<Vec<String>, String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;

    for character in body.chars() {
        if escaped {
            current.push(character);
            escaped = false;
            continue;
        }
        match character {
            '\\' if in_quotes => {
                current.push(character);
                escaped = true;
            }
            '"' => {
                current.push(character);
                in_quotes = !in_quotes;
            }
            ',' if !in_quotes => {
                let part = current.trim();
                if !part.is_empty() {
                    parts.push(part.to_string());
                }
                current.clear();
            }
            _ => current.push(character),
        }
    }
    if in_quotes {
        return Err("unterminated quoted proxy value".into());
    }
    let part = current.trim();
    if !part.is_empty() {
        parts.push(part.to_string());
    }
    Ok(parts)
}

/// Find the first key/value separator outside a quoted token.
fn split_proxy_param(part: &str) -> Option<(&str, &str)> {
    let mut in_quotes = false;
    let mut escaped = false;
    for (index, character) in part.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '=' if !in_quotes => return Some((&part[..index], &part[index + 1..])),
            _ => {}
        }
    }
    None
}

/// Remove one pair of surrounding quotes and decode supported escapes.
fn decode_proxy_token(raw: &str) -> Result<String, String> {
    let token = raw.trim();
    let starts_quoted = token.starts_with('"');
    let ends_quoted = token.ends_with('"');
    if !starts_quoted && !ends_quoted {
        return Ok(token.to_string());
    }
    if !starts_quoted || !ends_quoted || token.len() < 2 {
        return Err(format!("unbalanced quoted proxy value `{token}`"));
    }

    let mut decoded = String::new();
    let mut characters = token[1..token.len() - 1].chars();
    while let Some(character) = characters.next() {
        if character != '\\' {
            decoded.push(character);
            continue;
        }
        match characters.next() {
            Some(next @ ('"' | '\\' | ',' | '=')) => decoded.push(next),
            Some(next) => {
                decoded.push('\\');
                decoded.push(next);
            }
            None => decoded.push('\\'),
        }
    }
    Ok(decoded)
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
    let tailscale_sections: BTreeSet<String> = profile
        .sections_named("Tailscale")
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
                        DiagnosticSite { line: *line, file },
                        &wg_sections,
                        &tailscale_sections,
                        SchemaStrictness {
                            unknown_type_as_error,
                            schema_as_error: schema_errors_as_error,
                        },
                        &mut diags,
                    );
                }
                Entry::List {
                    value, line, file, ..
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

fn validate_one_proxy(
    name: &str,
    body: &str,
    site: DiagnosticSite<'_>,
    wg_sections: &BTreeSet<String>,
    tailscale_sections: &BTreeSet<String>,
    strictness: SchemaStrictness,
    diags: &mut Vec<Diagnostic>,
) {
    let DiagnosticSite { line, file } = site;
    let SchemaStrictness {
        unknown_type_as_error,
        schema_as_error: schema_errors_as_error,
    } = strictness;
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
            message: format!("proxy `{name}` has unknown type `{}`", parsed.type_name),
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
    let has_param = |key: &str| parsed.params.keys().any(|k| k.eq_ignore_ascii_case(key));
    let tuic_v5_auth = schema.name == "tuic" && has_param("uuid") && !has_param("token");
    if tuic_v5_auth && !has_param("password") {
        diags.push(err(format!(
            "proxy `{name}` (tuic): `uuid` without `token` selects TUIC v5 and requires `password`"
        )));
    }
    for req in schema.required_params {
        if tuic_v5_auth && *req == "token" {
            continue;
        }
        if !parsed.params.keys().any(|k| k.eq_ignore_ascii_case(req)) {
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
        let has_pw = parsed
            .params
            .keys()
            .any(|k| k.eq_ignore_ascii_case("password"));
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

    if schema.name == "trust-tunnel" {
        for credential in ["username", "password"] {
            if parsed
                .params
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(credential))
                .is_some_and(|(_, value)| value.is_empty())
            {
                diags.push(err(format!(
                    "proxy `{name}` (trust-tunnel): required parameter `{credential}` must not be empty"
                )));
            }
        }
        let has = |parameter: &str| {
            parsed
                .params
                .iter()
                .any(|(key, _)| key.eq_ignore_ascii_case(parameter))
        };
        if has("client-random-auth-key") && has("client-random-prefix") {
            diags.push(err(format!(
                "proxy `{name}` (trust-tunnel): client-random-prefix and client-random-auth-key \
                 cannot be used together. The server ignores the prefix when it checks an auth \
                 key, so set only the one that matches the server's rules."
            )));
        }
    }

    if schema.name == "h2-connect" {
        let enabled = |parameter: &str| {
            parsed
                .params
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(parameter))
                .is_some_and(|(_, value)| {
                    matches!(
                        value.to_ascii_lowercase().as_str(),
                        "true" | "yes" | "on" | "1"
                    )
                })
        };
        if enabled("udp-relay")
            && parsed.params.keys().any(|key| {
                matches!(
                    key.to_ascii_lowercase().as_str(),
                    "shadow-tls-password" | "shadow-tls-sni" | "shadow-tls-version"
                )
            })
        {
            diags.push(err(format!(
                "proxy `{name}` (h2-connect): `udp-relay` cannot be combined with ShadowTLS"
            )));
        }
    }

    if schema.name == "external" {
        for scalar in ["exec", "local-port", "udp-relay"] {
            if parsed
                .ordered_params
                .iter()
                .filter(|(key, _)| key.eq_ignore_ascii_case(scalar))
                .count()
                > 1
            {
                diags.push(err(format!(
                    "proxy `{name}` (external): parameter `{scalar}` cannot be repeated"
                )));
            }
        }
        if let Some(value) = parsed
            .params
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("local-port"))
            .map(|(_, value)| value)
            && value
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .is_none()
        {
            diags.push(err(format!(
                "proxy `{name}` (external): `local-port` must be an integer from 1 to 65535"
            )));
        }
        for (_, value) in parsed
            .ordered_params
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case("addresses"))
        {
            if value.parse::<std::net::IpAddr>().is_err() {
                diags.push(err(format!(
                    "proxy `{name}` (external): `addresses` expects an IPv4 or IPv6 address, got `{value}`"
                )));
            }
        }
    }

    if schema.name == "hysteria2" {
        let has_parameter = |name: &str| {
            parsed
                .params
                .keys()
                .any(|key| key.eq_ignore_ascii_case(name))
        };
        if has_parameter("salamander-password") && has_parameter("gecko-password") {
            diags.push(err(format!(
                "proxy `{name}` (hysteria2): `salamander-password` and `gecko-password` are mutually exclusive"
            )));
        }
    }

    if matches!(schema.name, "hysteria2" | "tuic" | "tuic-v5" | "masque") {
        let nonempty_parameter = |name: &str| {
            parsed
                .params
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .is_some_and(|(_, value)| !value.trim().is_empty())
        };
        if nonempty_parameter("port-hopping") && nonempty_parameter("underlying-proxy") {
            diags.push(err(format!(
                "proxy `{name}` ({}): `port-hopping` cannot be combined with `underlying-proxy`",
                schema.name
            )));
        }
    }

    // Surge permits an omitted password only for the plaintext `none`
    // method. All encrypted Shadowsocks methods still require it.
    if schema.name == "ss" {
        let value = |name: &str| {
            parsed
                .params
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
        };
        let method = parsed
            .params
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("encrypt-method"))
            .map(|(_, value)| value.as_str());
        let has_password = parsed
            .params
            .keys()
            .any(|key| key.eq_ignore_ascii_case("password"));
        if method.is_some_and(|value| !value.eq_ignore_ascii_case("none")) && !has_password {
            diags.push(err(format!(
                "proxy `{name}` (ss): missing required parameter `password`"
            )));
        }
        let plugin = value("plugin");
        if plugin.is_some_and(|executable| executable.trim().is_empty()) {
            diags.push(err(format!(
                "proxy `{name}` (ss): `plugin` executable must not be empty"
            )));
        }
        if value("plugin-opts").is_some() && plugin.is_none() {
            diags.push(err(format!(
                "proxy `{name}` (ss): `plugin-opts` requires `plugin`"
            )));
        }
        if plugin.is_some() && value("obfs").is_some() {
            diags.push(err(format!(
                "proxy `{name}` (ss): SIP003 `plugin` cannot be combined with built-in `obfs`"
            )));
        }
        if plugin.is_some()
            && value("udp-relay").is_some_and(|enabled| {
                matches!(
                    enabled.trim().to_ascii_lowercase().as_str(),
                    "true" | "1" | "yes" | "on"
                )
            })
        {
            diags.push(err(format!(
                "proxy `{name}` (ss): classic SIP003 plugins carry TCP only and cannot enable `udp-relay`"
            )));
        }
    }

    if schema.name == "snell" {
        validate_snell_parameters(name, &parsed, &err, diags);
    }
    if schema.name == "anytls" {
        if let Err(message) = parsed.validate_anytls_tls() {
            diags.push(err(format!("proxy `{name}`: {message}")));
        }
        let value = |key: &str| {
            parsed
                .params
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(key))
                .map(|(_, value)| value.as_str())
        };
        if let Err(message) =
            super::AnyTlsCdn::parse(value("obfs"), value("obfs-host"), value("obfs-uri"))
        {
            diags.push(err(format!("proxy `{name}`: {message}")));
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
        } else if let Some(vals) = if schema.name == "anytls" && key.eq_ignore_ascii_case("obfs") {
            // The carrier validator reports invalid values without echoing them.
            None
        } else if schema.name == "snell" && key.eq_ignore_ascii_case("obfs") {
            proxy_editor_parameter_choices(schema.name, "obfs")
        } else {
            param_enum_values(key)
        } {
            let v = parsed.params.get(key).map(|s| s.as_str()).unwrap_or("");
            if !vals.iter().any(|a| a.eq_ignore_ascii_case(v)) {
                diags.push(err(format!(
                    "proxy `{name}`: parameter `{key}` expects one of [{}], got `{v}`",
                    vals.join("|")
                )));
            }
        }
    }

    // Validate handshake fields without exposing their configured values.
    if schema.name == "vless" {
        let params: std::collections::BTreeMap<_, _> = parsed
            .params
            .iter()
            .map(|(key, value)| (key.to_ascii_lowercase(), value.as_str()))
            .collect();
        let enabled = |value: &&str| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "true" | "1" | "yes" | "on"
            )
        };
        if let Some(key) = params.get("reality-public-key") {
            use base64::Engine as _;
            let decoded =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(key.trim_end_matches('='));
            if !(key.len() == 43 || key.len() == 44 && key.ends_with('='))
                || !matches!(decoded, Ok(ref bytes) if bytes.len() == 32 && bytes.iter().any(|v| *v != 0))
            {
                diags.push(err(format!(
                    "proxy `{name}`: REALITY requires a 32-byte base64url public key"
                )));
            }
            if params.get("sni").is_none_or(|v| {
                v.is_empty()
                    || v.eq_ignore_ascii_case("off")
                    || v.parse::<std::net::IpAddr>().is_ok()
            }) {
                diags.push(err(format!(
                    "proxy `{name}`: REALITY requires a DNS server name in sni"
                )));
            }
            if params.get("reality-short-id").is_some_and(|v| {
                v.len() > 16
                    || !v.len().is_multiple_of(2)
                    || !v.bytes().all(|b| b.is_ascii_hexdigit())
            }) {
                diags.push(err(format!("proxy `{name}`: REALITY short id must contain at most 16 even hexadecimal digits")));
            }
            if params.get("reality-mldsa65-verify").is_some_and(|value| {
                !matches!(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(value.trim_end_matches('=')), Ok(bytes) if bytes.len() == 1952)
            }) {
                diags.push(err(format!("proxy `{name}`: REALITY ML-DSA-65 public key must contain 1952 base64url-encoded bytes")));
            }
            if params.get("ws").is_some_and(enabled)
                || params.get("tls").is_some_and(|v| !enabled(v))
            {
                diags.push(err(format!(
                    "proxy `{name}`: REALITY requires TLS over TCP without WebSocket"
                )));
            }
            if ["skip-cert-verify", "skip-server-cert-verify"]
                .iter()
                .any(|k| params.get(*k).is_some_and(enabled))
                || [
                    "server-cert-fingerprint-sha256",
                    "server-cert-verify-name",
                    "client-cert",
                ]
                .iter()
                .any(|k| params.contains_key(*k))
            {
                diags.push(err(format!("proxy `{name}`: REALITY cannot be combined with ordinary TLS verification options")));
            }
            if params.get("alpn").is_some_and(|value| {
                value
                    .split([',', ';', '|'])
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .collect::<Vec<_>>()
                    != ["h2", "http/1.1"]
            }) {
                diags.push(err(format!(
                    "proxy `{name}`: REALITY requires alpn=h2,http/1.1"
                )));
            }
        } else if params.contains_key("reality-short-id")
            || params.contains_key("reality-mldsa65-verify")
        {
            diags.push(err(format!(
                "proxy `{name}`: REALITY parameters require reality-public-key"
            )));
        }
    }
    if matches!(schema.name, "trojan" | "vmess" | "vless") {
        for (key, value) in &parsed.params {
            if key.eq_ignore_ascii_case("ws-headers")
                && let Err(message) = super::parse_websocket_headers(value)
            {
                diags.push(err(format!("proxy `{name}`: {message}")));
            }
        }
    }

    // WireGuard section cross-ref
    if schema.name == "wireguard"
        && let Some(sec) = parsed
            .params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("section-name"))
            .map(|(_, v)| v.as_str())
        && !wg_sections.contains(sec)
    {
        diags.push(Diagnostic {
            severity: Severity::Error,
            message: format!("proxy `{name}` references missing [WireGuard {sec}]"),
            line: Some(line),
            file: file.clone(),
            section: Some("Proxy".into()),
        });
    }

    if schema.name == "tailscale"
        && let Some(sec) = parsed
            .params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("section-name"))
            .map(|(_, v)| v.as_str())
        && !tailscale_sections.contains(sec)
    {
        diags.push(Diagnostic {
            severity: Severity::Error,
            message: format!("proxy `{name}` references missing [Tailscale {sec}]"),
            line: Some(line),
            file: file.clone(),
            section: Some("Proxy".into()),
        });
    }

    // Bool-like flags light check
    for &flag in BOOLEAN_PROXY_PARAMS {
        if let Some(v) = parsed
            .params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(flag))
            .map(|(_, v)| v.as_str())
            && !is_boolish(v)
        {
            diags.push(err(format!(
                "proxy `{name}`: parameter `{flag}` expects boolean, got `{v}`"
            )));
        }
    }
}

fn validate_snell_parameters(
    name: &str,
    parsed: &ParsedProxy,
    err: &impl Fn(String) -> Diagnostic,
    diags: &mut Vec<Diagnostic>,
) {
    // Spike supports Snell TCP v1-v6. Versions 1-3 use the legacy AEAD-2017
    // framing, v4/v5 use the shared padded framing, and v6 uses its own
    // PSK-derived profile plus `mode` transport selection.
    let version_value = parsed
        .params
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("version"))
        .map(|(_, value)| value.as_str())
        .unwrap_or("1");
    let Ok(version) = version_value.parse::<u8>() else {
        diags.push(err(format!(
            "proxy `{name}` (snell): invalid version `{version_value}`"
        )));
        return;
    };
    if !(1..=6).contains(&version) {
        diags.push(err(format!(
            "proxy `{name}` (snell): version {version} is unsupported by Spike; supported TCP versions are 1 through 6"
        )));
        return;
    }

    let parameter = |key: &str| {
        parsed
            .params
            .iter()
            .find(|(candidate, _)| candidate.eq_ignore_ascii_case(key))
            .map(|(_, value)| value.as_str())
    };

    let ech = parameter("obfs").is_some_and(|value| value.eq_ignore_ascii_case("ech-tls"));
    if ech {
        if version != 4 {
            diags.push(err(format!(
                "proxy `{name}` (snell): ech-tls requires version=4"
            )));
        }
        if parameter("obfs-uri").is_some() {
            diags.push(err(format!(
                "proxy `{name}` (snell): ech-tls does not support obfs-uri"
            )));
        }
        use base64::Engine as _;
        let valid = parameter("ech-config")
            .filter(|value| value.len() <= 87384)
            .and_then(|value| base64::engine::general_purpose::STANDARD.decode(value).ok())
            .is_some_and(|bytes| {
                (4..=65536).contains(&bytes.len())
                    && usize::from(u16::from_be_bytes([bytes[0], bytes[1]])) == bytes.len() - 2
            });
        if !valid {
            diags.push(err(format!(
                "proxy `{name}` (snell): ech-tls requires a valid standard Base64 ECHConfigList"
            )));
        }
    } else if parameter("ech-config").is_some() {
        diags.push(err(format!(
            "proxy `{name}` (snell): ech-config requires obfs=ech-tls"
        )));
    }

    // Surge allows HTTP/TLS obfuscating on v1-v3. Versions 4/5 reject TLS
    // obfuscating but still accept HTTP, while v6 has no obfs parameters.
    if version == 6 {
        if let Some(mode) = parameter("mode")
            && !matches!(
                mode.to_ascii_lowercase().as_str(),
                "default" | "unshaped" | "unsafe-raw"
            )
        {
            diags.push(err(format!(
                "proxy `{name}` (snell): v6 mode must be `default`, `unshaped` or `unsafe-raw`, got `{mode}`"
            )));
        }
        if ["obfs", "obfs-host", "obfs-uri"]
            .iter()
            .any(|key| parameter(key).is_some())
        {
            diags.push(err(format!(
                "proxy `{name}` (snell): Snell v6 does not support obfuscation parameters"
            )));
        }
    } else if parameter("mode").is_some() {
        diags.push(err(format!(
            "proxy `{name}` (snell): `mode` is only supported by Snell v6, not version {version}"
        )));
    } else if let Some(obfs) = parameter("obfs").filter(|_| !ech) {
        if version <= 3 {
            if !matches!(obfs.to_ascii_lowercase().as_str(), "http" | "tls") {
                diags.push(err(format!(
                    "proxy `{name}` (snell): v1-v3 obfs expects `http` or `tls`, got `{obfs}`"
                )));
            }
        } else if obfs.eq_ignore_ascii_case("tls") {
            diags.push(err(format!(
                "proxy `{name}` (snell): version {version} does not support TLS obfuscating (Surge rejects obfs=tls on v4/v5)"
            )));
        } else if !obfs.eq_ignore_ascii_case("http") {
            diags.push(err(format!(
                "proxy `{name}` (snell): obfs only supports `http`, got `{obfs}`"
            )));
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
mod anytls_tests;
#[cfg(test)]
mod ech_tests;

#[cfg(test)]
mod tests;
