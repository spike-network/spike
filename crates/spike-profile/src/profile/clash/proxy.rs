//! Converts one proxy mapping of a YAML configuration into a proxy definition.
//!
//! An option either keeps its meaning, is reported as ignored when it only
//! tunes the client, or rejects the proxy with the reason. Options that would
//! change what reaches the server, or weaken its authentication, are never
//! dropped.

use std::collections::HashSet;

use super::yaml::Node;
use crate::profile::definition::{Definition, client_fingerprint, vmess_cipher};

/// A converted proxy.
pub(crate) struct Proxy {
    pub definition: Definition,
    /// The `dialer-proxy` name as written.
    pub dialer: Option<String>,
    /// Ignored options.
    pub notes: Vec<String>,
}

/// The proxy's name, when it has one.
pub(crate) fn proxy_name(node: &Node) -> Option<&str> {
    node.get("name")?
        .text()
        .map(str::trim)
        .filter(|name| !name.is_empty())
}

pub(crate) fn convert(node: &Node) -> Result<Proxy, String> {
    let mut fields = Fields::new(node, "")?;
    fields.require("name")?;
    let kind = fields.require("type")?.trim().to_ascii_lowercase();
    let mut notes = Vec::new();
    let definition = match kind.as_str() {
        "wireguard" => {
            return Err(
                "a WireGuard proxy needs its own profile section and cannot be imported as a single proxy"
                    .into(),
            );
        }
        "direct" => return Err("`direct` is not a proxy server".into()),
        other => {
            let server = fields.require("server")?.trim();
            let port = match (fields.port("port")?, kind.as_str()) {
                (Some(port), _) => port,
                (None, "hysteria2") => first_hop_port(&mut fields)?,
                (None, _) => return Err("`port` is required".into()),
            };
            let mut definition = match other {
                "ss" => shadowsocks(&mut fields, server, port, &mut notes)?,
                "vmess" => vmess(&mut fields, server, port, &mut notes)?,
                "vless" => vless(&mut fields, server, port, &mut notes)?,
                "trojan" => trojan(&mut fields, server, port, &mut notes)?,
                "snell" => snell(&mut fields, server, port, &mut notes)?,
                "http" => http(&mut fields, server, port)?,
                "socks5" => socks5(&mut fields, server, port)?,
                "hysteria2" => hysteria2(&mut fields, server, port, &mut notes)?,
                "tuic" => tuic(&mut fields, server, port, &mut notes)?,
                "anytls" => anytls(&mut fields, server, port, &mut notes)?,
                "ssh" => ssh(&mut fields, server, port)?,
                other => return Err(format!("the `{other}` proxy type is not supported")),
            };
            common(&mut fields, &mut definition, &mut notes)?;
            definition
        }
    };
    let dialer = fields
        .nonempty("dialer-proxy")?
        .map(|name| name.to_string());
    fields.finish(&mut notes);
    Ok(Proxy {
        definition,
        dialer,
        notes,
    })
}

/// Reads fields of one mapping and remembers which were read.
struct Fields<'a> {
    node: &'a Node,
    prefix: &'static str,
    used: HashSet<&'static str>,
}

impl<'a> Fields<'a> {
    fn new(node: &'a Node, prefix: &'static str) -> Result<Self, String> {
        if node.entries().is_none() {
            return Err(format!(
                "{} must be a mapping, not {}",
                if prefix.is_empty() {
                    "a proxy"
                } else {
                    prefix.trim_end_matches('.')
                },
                node.kind_name()
            ));
        }
        Ok(Self {
            node,
            prefix,
            used: HashSet::new(),
        })
    }

    fn get(&mut self, key: &'static str) -> Option<&'a Node> {
        self.used.insert(key);
        self.peek(key)
    }

    /// A field's value, without counting it as read.
    fn peek(&self, key: &str) -> Option<&'a Node> {
        self.node.get(key).filter(|value| !value.is_null())
    }

    /// Counts fields as read: options that have no effect on the definition.
    fn ignore(&mut self, keys: impl IntoIterator<Item = &'static str>) {
        self.used.extend(keys);
    }

    fn label(&self, key: &str) -> String {
        format!("`{}{key}`", self.prefix)
    }

    fn str(&mut self, key: &'static str) -> Result<Option<&'a str>, String> {
        match self.get(key) {
            None => Ok(None),
            Some(value) => value.scalar().map(Some).ok_or_else(|| {
                format!(
                    "{} must be a string, not {}",
                    self.label(key),
                    value.kind_name()
                )
            }),
        }
    }

    fn nonempty(&mut self, key: &'static str) -> Result<Option<&'a str>, String> {
        Ok(self.str(key)?.filter(|value| !value.trim().is_empty()))
    }

    fn require(&mut self, key: &'static str) -> Result<&'a str, String> {
        self.nonempty(key)?
            .ok_or_else(|| format!("{} is required", self.label(key)))
    }

    fn bool(&mut self, key: &'static str) -> Result<Option<bool>, String> {
        match self.get(key) {
            None => Ok(None),
            Some(value) => value
                .as_bool()
                .map(Some)
                .ok_or_else(|| format!("{} must be true or false", self.label(key))),
        }
    }

    fn flag(&mut self, key: &'static str) -> Result<bool, String> {
        Ok(self.bool(key)?.unwrap_or(false))
    }

    fn port(&mut self, key: &'static str) -> Result<Option<u16>, String> {
        match self.get(key) {
            None => Ok(None),
            Some(value) => value
                .as_u16()
                .filter(|port| *port != 0)
                .map(Some)
                .ok_or_else(|| format!("{} must be a port number", self.label(key))),
        }
    }

    fn number(&mut self, key: &'static str) -> Result<Option<u64>, String> {
        match self.get(key) {
            None => Ok(None),
            Some(value) => value
                .as_u64()
                .map(Some)
                .ok_or_else(|| format!("{} must be a whole number", self.label(key))),
        }
    }

    /// A list of strings; a single string is read as a comma-separated list.
    fn list(&mut self, key: &'static str) -> Result<Vec<&'a str>, String> {
        match self.get(key) {
            None => Ok(Vec::new()),
            Some(value) => match value.items() {
                Some(items) => items
                    .iter()
                    .filter(|item| !item.is_null())
                    .map(|item| {
                        item.scalar()
                            .map(str::trim)
                            .ok_or_else(|| format!("{} must be a list of strings", self.label(key)))
                    })
                    .collect(),
                None => Ok(value
                    .scalar()
                    .ok_or_else(|| format!("{} must be a list of strings", self.label(key)))?
                    .split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .collect()),
            },
        }
    }

    fn map(&mut self, key: &'static str, prefix: &'static str) -> Result<Option<Self>, String> {
        self.get(key)
            .map(|value| Fields::new(value, prefix))
            .transpose()
    }

    /// Reports every field that was not read.
    fn finish(self, notes: &mut Vec<String>) {
        for (key, value) in self.node.entries().unwrap_or_default() {
            let Some(key) = key.scalar() else { continue };
            // An option switched off is the same as one left out.
            if !self.used.contains(key) && !value.is_null() && value.as_bool() != Some(false) {
                notes.push(format!(
                    "the `{}{key}` option is not supported and is ignored",
                    self.prefix
                ));
            }
        }
    }
}

/// Options every proxy type shares.
fn common(
    fields: &mut Fields<'_>,
    definition: &mut Definition,
    notes: &mut Vec<String>,
) -> Result<(), String> {
    if fields.flag("tfo")? {
        definition.param("tfo", "true")?;
    }
    if fields.flag("mptcp")? {
        notes.push("Multipath TCP (`mptcp`) is not supported; plain TCP is used".into());
    }
    definition.optional("interface", fields.nonempty("interface-name")?)?;
    if fields.get("routing-mark").is_some() {
        return Err("`routing-mark` is not supported".into());
    }
    if let Some(version) = fields.nonempty("ip-version")? {
        let mapped = match version.trim().to_ascii_lowercase().as_str() {
            "dual" => "dual",
            "ipv4" => "v4-only",
            "ipv6" => "v6-only",
            "ipv4-prefer" => "prefer-v4",
            "ipv6-prefer" => "prefer-v6",
            other => return Err(format!("unknown `ip-version` `{other}`")),
        };
        definition.param("ip-version", mapped)?;
    }
    if let Some(mut smux) = fields.map("smux", "smux.")? {
        if smux.flag("enabled")? {
            notes.push(
                "multiplexing (`smux`) is not supported; each connection uses its own stream"
                    .into(),
            );
        }
        // Once multiplexing is reported, its tuning is moot.
        smux.ignore(SMUX_KEYS.iter().copied());
        smux.finish(notes);
    }
    Ok(())
}

/// Every `smux` option besides `enabled`.
const SMUX_KEYS: &[&str] = &[
    "protocol",
    "max-connections",
    "min-streams",
    "max-streams",
    "padding",
    "statistic",
    "only-tcp",
    "brutal-opts",
];

/// Which TLS client options a protocol accepts.
#[derive(Clone, Copy)]
struct TlsKeys {
    /// Keys holding the TLS server name, in order of preference.
    sni: &'static [&'static str],
    /// Whether a browser TLS fingerprint applies (TLS over TCP).
    client_fingerprint: bool,
}

const TCP_TLS: TlsKeys = TlsKeys {
    sni: &["sni", "servername"],
    client_fingerprint: true,
};
const QUIC_TLS: TlsKeys = TlsKeys {
    sni: &["sni"],
    client_fingerprint: false,
};

fn tls(fields: &mut Fields<'_>, definition: &mut Definition, keys: TlsKeys) -> Result<(), String> {
    let mut sni = None;
    for key in keys.sni {
        if let Some(value) = fields.nonempty(key)?
            && sni.is_none()
        {
            sni = Some(value.trim().to_string());
        }
    }
    if let Some(sni) = sni {
        definition.param("sni", &sni)?;
    }
    if fields.flag("skip-cert-verify")? {
        definition.param("skip-cert-verify", "true")?;
    }
    let alpn = fields.list("alpn")?;
    if !alpn.is_empty() {
        definition.param("alpn", &alpn.join(","))?;
    }
    if let Some(fingerprint) = fields.nonempty("fingerprint")? {
        definition.param("server-cert-fingerprint-sha256", fingerprint.trim())?;
    }
    if keys.client_fingerprint
        && let Some(value) = fields.nonempty("client-fingerprint")?
    {
        client_fingerprint(definition, Some(value))
            .map_err(|_| format!("unknown `client-fingerprint` `{}`", value.trim()))?;
    }
    for key in ["ca", "ca-str", "certificate", "private-key"] {
        if fields.nonempty(key)?.is_some() {
            return Err(format!(
                "`{key}`: custom certificate authorities and client certificates are not supported"
            ));
        }
    }
    if let Some(mut ech) = fields.map("ech-opts", "ech-opts.")?
        && ech.flag("enable")?
    {
        return Err("Encrypted Client Hello (`ech-opts`) is not supported".into());
    }
    Ok(())
}

/// The `udp` switch as an explicit `udp-relay`, for types whose own default
/// differs from the format's default of off.
fn explicit_udp(fields: &mut Fields<'_>, definition: &mut Definition) -> Result<(), String> {
    let udp = fields.flag("udp")?;
    definition.param("udp-relay", if udp { "true" } else { "false" })
}

/// `udp-relay=true` for types whose UDP is off unless enabled.
fn udp_when_enabled(fields: &mut Fields<'_>, definition: &mut Definition) -> Result<(), String> {
    if fields.flag("udp")? {
        definition.param("udp-relay", "true")?;
    }
    Ok(())
}

fn shadowsocks(
    fields: &mut Fields<'_>,
    server: &str,
    port: u16,
    notes: &mut Vec<String>,
) -> Result<Definition, String> {
    let mut definition = Definition::new("ss", server, port)?;
    definition.param(
        "encrypt-method",
        &fields.require("cipher")?.trim().to_ascii_lowercase(),
    )?;
    definition.param("password", fields.str("password")?.unwrap_or_default())?;
    if fields.flag("udp-over-tcp")? {
        return Err("UDP over TCP (`udp-over-tcp`) is not supported".into());
    }
    fields.ignore(["udp-over-tcp-version"]);
    udp_when_enabled(fields, &mut definition)?;
    let plugin = fields
        .nonempty("plugin")?
        .map(|plugin| plugin.trim().to_ascii_lowercase());
    let options = fields.map("plugin-opts", "plugin-opts.")?;
    match (plugin.as_deref(), options) {
        (None, None) => {}
        (None, Some(_)) => return Err("`plugin-opts` requires `plugin`".into()),
        (Some("obfs"), options) => {
            let Some(mut options) = options else {
                return Err("the obfs plugin requires `plugin-opts`".into());
            };
            let mode = options.require("mode")?.trim().to_ascii_lowercase();
            if !matches!(mode.as_str(), "http" | "tls") {
                return Err(format!("the obfs mode `{mode}` is not supported"));
            }
            definition.param("obfs", &mode)?;
            definition.optional("obfs-host", options.nonempty("host")?)?;
            options.finish(notes);
        }
        (Some("shadow-tls"), options) => {
            let Some(mut options) = options else {
                return Err("the shadow-tls plugin requires `plugin-opts`".into());
            };
            let version = options.number("version")?.unwrap_or(2);
            if !matches!(version, 2 | 3) {
                return Err(format!("shadow-tls version {version} is not supported"));
            }
            definition.param("shadow-tls-password", options.require("password")?)?;
            definition.optional("shadow-tls-sni", options.nonempty("host")?)?;
            definition.param("shadow-tls-version", &version.to_string())?;
            // The wrapper's TLS options are the proxy's own.
            if options.flag("skip-cert-verify")? {
                definition.param("skip-cert-verify", "true")?;
            }
            definition.optional(
                "server-cert-fingerprint-sha256",
                options.nonempty("fingerprint")?.map(str::trim),
            )?;
            let alpn = options.list("alpn")?;
            if !alpn.is_empty() {
                definition.param("alpn", &alpn.join(","))?;
            }
            options.finish(notes);
        }
        (Some(other), _) => return Err(format!("the ss plugin `{other}` is not supported")),
    }
    Ok(definition)
}

/// WebSocket transport options.
fn websocket(
    fields: &mut Fields<'_>,
    definition: &mut Definition,
    notes: &mut Vec<String>,
) -> Result<(), String> {
    definition.param("ws", "true")?;
    let mut headers = Vec::new();
    let mut path = None;
    let mut upgrade = false;
    if let Some(mut options) = fields.map("ws-opts", "ws-opts.")? {
        path = options.nonempty("path")?.map(str::to_string);
        if let Some(map) = options.get("headers") {
            headers = header_pairs(map, "ws-opts.headers")?;
        }
        upgrade = options.flag("v2ray-http-upgrade")?;
        if options
            .number("max-early-data")?
            .is_some_and(|size| size > 0)
        {
            notes.push("WebSocket early data is not supported; the handshake waits".into());
        }
        options.ignore(["early-data-header-name", "v2ray-http-upgrade-fast-open"]);
        options.finish(notes);
    }
    // The older top-level spelling.
    if path.is_none() {
        path = fields.nonempty("ws-path")?.map(str::to_string);
    }
    if headers.is_empty()
        && let Some(map) = fields.get("ws-headers")
    {
        headers = header_pairs(map, "ws-headers")?;
    }
    definition.optional("ws-path", path.as_deref())?;
    if !headers.is_empty() {
        let joined = headers
            .iter()
            .map(|(name, value)| {
                if name.contains('|') || value.contains('|') {
                    Err(format!("the WebSocket header `{name}` cannot contain `|`"))
                } else {
                    Ok(format!("{name}: {value}"))
                }
            })
            .collect::<Result<Vec<_>, _>>()?
            .join("|");
        definition.param("ws-headers", &joined)?;
    }
    if upgrade {
        definition.param("ws-http-upgrade", "true")?;
    }
    Ok(())
}

fn header_pairs(node: &Node, label: &str) -> Result<Vec<(String, String)>, String> {
    let entries = node
        .entries()
        .ok_or_else(|| format!("`{label}` must be a mapping"))?;
    entries
        .iter()
        .map(|(name, value)| {
            let name = name
                .scalar()
                .ok_or_else(|| format!("`{label}` must map names to strings"))?;
            // A list holds repeated values; the first is sent.
            let value = match value.items() {
                Some(items) => items.first().and_then(Node::scalar),
                None => value.scalar(),
            }
            .ok_or_else(|| format!("`{label}.{name}` must be a string"))?;
            Ok((name.trim().to_string(), value.trim().to_string()))
        })
        .collect()
}

/// The `network` transport of VMess, VLESS and Trojan.
fn transport(
    fields: &mut Fields<'_>,
    definition: &mut Definition,
    notes: &mut Vec<String>,
) -> Result<(), String> {
    let network = fields
        .nonempty("network")?
        .map(|network| network.trim().to_ascii_lowercase());
    match network.as_deref() {
        None | Some("tcp") => Ok(()),
        Some("ws") => websocket(fields, definition, notes),
        Some(other) => Err(format!("the `{other}` transport is not supported")),
    }
}

fn vmess(
    fields: &mut Fields<'_>,
    server: &str,
    port: u16,
    notes: &mut Vec<String>,
) -> Result<Definition, String> {
    let mut definition = Definition::new("vmess", server, port)?;
    definition.param("username", fields.require("uuid")?.trim())?;
    let cipher = fields
        .nonempty("cipher")?
        .map(|cipher| cipher.trim().to_ascii_lowercase());
    vmess_cipher(&mut definition, cipher.as_deref())?;
    let legacy = fields.number("alterId")?.is_some_and(|id| id > 0);
    definition.param("vmess-aead", if legacy { "false" } else { "true" })?;
    if fields.flag("authenticated-length")? {
        return Err("`authenticated-length` is not supported".into());
    }
    fields.ignore([
        "udp",
        "packet-encoding",
        "xudp",
        "packet-addr",
        "global-padding",
    ]);
    transport(fields, &mut definition, notes)?;
    if fields.flag("tls")? {
        definition.param("tls", "true")?;
        tls(fields, &mut definition, TCP_TLS)?;
    }
    Ok(definition)
}

fn vless(
    fields: &mut Fields<'_>,
    server: &str,
    port: u16,
    notes: &mut Vec<String>,
) -> Result<Definition, String> {
    let mut definition = Definition::new("vless", server, port)?;
    definition.param("username", fields.require("uuid")?.trim())?;
    if let Some(flow) = fields.nonempty("flow")? {
        return Err(format!("the vless flow `{}` is not supported", flow.trim()));
    }
    if let Some(encryption) = fields.nonempty("encryption")?
        && !encryption.trim().eq_ignore_ascii_case("none")
    {
        return Err(format!(
            "the vless encryption `{}` is not supported",
            encryption.trim()
        ));
    }
    fields.ignore(["udp", "packet-encoding", "xudp", "packet-addr"]);
    let reality = fields.map("reality-opts", "reality-opts.")?;
    let tls_enabled = fields.flag("tls")?;
    if let Some(mut reality) = reality {
        if !tls_enabled {
            return Err("`reality-opts` requires `tls: true`".into());
        }
        if fields
            .nonempty("network")?
            .is_some_and(|network| !network.trim().eq_ignore_ascii_case("tcp"))
        {
            return Err("REALITY requires the TCP transport".into());
        }
        if fields.flag("skip-cert-verify")? {
            return Err("REALITY cannot disable server authentication".into());
        }
        let name = fields
            .nonempty("servername")?
            .or(fields.nonempty("sni")?)
            .ok_or("REALITY requires `servername`")?;
        definition.param("tls", "true")?;
        definition.param("sni", name.trim())?;
        definition.param("reality-public-key", reality.require("public-key")?.trim())?;
        definition.param(
            "reality-short-id",
            reality.str("short-id")?.unwrap_or_default().trim(),
        )?;
        reality.ignore(["support-x25519mlkem768"]);
        reality.finish(notes);
        if let Some(value) = fields.nonempty("client-fingerprint")? {
            client_fingerprint(&mut definition, Some(value))
                .map_err(|_| format!("unknown `client-fingerprint` `{}`", value.trim()))?;
        }
        // REALITY fixes ALPN, as for share links.
        fields.ignore(["alpn"]);
        return Ok(definition);
    }
    transport(fields, &mut definition, notes)?;
    if tls_enabled {
        definition.param("tls", "true")?;
        tls(fields, &mut definition, TCP_TLS)?;
    }
    Ok(definition)
}

fn trojan(
    fields: &mut Fields<'_>,
    server: &str,
    port: u16,
    notes: &mut Vec<String>,
) -> Result<Definition, String> {
    let mut definition = Definition::new("trojan", server, port)?;
    definition.param("password", fields.require("password")?)?;
    if fields.get("reality-opts").is_some() {
        return Err("REALITY is not supported for trojan".into());
    }
    if let Some(mut options) = fields.map("ss-opts", "ss-opts.")?
        && options.flag("enabled")?
    {
        return Err("Shadowsocks inside trojan (`ss-opts`) is not supported".into());
    }
    fields.ignore(["udp"]);
    transport(fields, &mut definition, notes)?;
    tls(fields, &mut definition, TCP_TLS)?;
    Ok(definition)
}

fn snell(
    fields: &mut Fields<'_>,
    server: &str,
    port: u16,
    notes: &mut Vec<String>,
) -> Result<Definition, String> {
    let mut definition = Definition::new("snell", server, port)?;
    definition.param("psk", fields.require("psk")?)?;
    let version = fields.number("version")?.unwrap_or(1);
    if !(1..=5).contains(&version) {
        return Err(format!("snell version {version} is not supported"));
    }
    definition.param("version", &version.to_string())?;
    if let Some(mut options) = fields.map("obfs-opts", "obfs-opts.")? {
        if let Some(mode) = options.nonempty("mode")? {
            let mode = mode.trim().to_ascii_lowercase();
            match mode.as_str() {
                "none" => {}
                "http" | "tls" => {
                    definition.param("obfs", &mode)?;
                    definition.optional("obfs-host", options.nonempty("host")?)?;
                }
                other => return Err(format!("the snell obfs mode `{other}` is not supported")),
            }
        }
        options.ignore(["host"]);
        options.finish(notes);
    }
    if version >= 3 {
        explicit_udp(fields, &mut definition)?;
    } else if fields.flag("udp")? {
        return Err(format!("snell version {version} cannot relay UDP"));
    }
    Ok(definition)
}

fn http(fields: &mut Fields<'_>, server: &str, port: u16) -> Result<Definition, String> {
    let secure = fields.flag("tls")?;
    let mut definition = Definition::new(if secure { "https" } else { "http" }, server, port)?;
    definition.optional("username", fields.str("username")?)?;
    definition.optional("password", fields.str("password")?)?;
    if let Some(map) = fields.get("headers") {
        let headers = header_pairs(map, "headers")?
            .into_iter()
            .map(|(name, value)| {
                if value.contains(';') {
                    Err(format!("the header `{name}` cannot contain `;`"))
                } else {
                    Ok(format!("{name}: {value}"))
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        if !headers.is_empty() {
            definition.param("headers", &headers.join(";"))?;
        }
    }
    if secure {
        tls(fields, &mut definition, TCP_TLS)?;
    }
    Ok(definition)
}

fn socks5(fields: &mut Fields<'_>, server: &str, port: u16) -> Result<Definition, String> {
    let secure = fields.flag("tls")?;
    let mut definition =
        Definition::new(if secure { "socks5-tls" } else { "socks5" }, server, port)?;
    definition.optional("username", fields.str("username")?)?;
    definition.optional("password", fields.str("password")?)?;
    udp_when_enabled(fields, &mut definition)?;
    if secure {
        tls(
            fields,
            &mut definition,
            TlsKeys {
                sni: &["sni"],
                client_fingerprint: false,
            },
        )?;
    }
    Ok(definition)
}

/// The first port of `ports`, for a proxy that gives only a hopping range.
fn first_hop_port(fields: &mut Fields<'_>) -> Result<u16, String> {
    let ports = fields
        .peek("ports")
        .and_then(Node::text)
        .ok_or("`port` is required")?;
    ports
        .split([',', '-'])
        .next()
        .and_then(|port| port.trim().parse::<u16>().ok())
        .filter(|port| *port != 0)
        .ok_or_else(|| "`ports` must list port numbers".into())
}

fn hysteria2(
    fields: &mut Fields<'_>,
    server: &str,
    port: u16,
    notes: &mut Vec<String>,
) -> Result<Definition, String> {
    let mut definition = Definition::new("hysteria2", server, port)?;
    definition.param("password", fields.require("password")?)?;
    if let Some(ports) = fields.nonempty("ports")? {
        let ports = ports.trim();
        if !ports
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, ',' | '-' | ' '))
        {
            return Err(format!("`ports` `{ports}` must list ports and ranges"));
        }
        definition.param("port-hopping", &ports.replace(' ', "").replace(',', ";"))?;
        if let Some(interval) = fields.number("hop-interval")? {
            definition.param("port-hopping-interval", &interval.to_string())?;
        }
    }
    for (key, param) in [("up", "upload-bandwidth"), ("down", "download-bandwidth")] {
        if let Some(value) = fields.nonempty(key)? {
            definition.param(param, value.trim())?;
        }
    }
    match fields
        .nonempty("obfs")?
        .map(|obfs| obfs.trim().to_ascii_lowercase())
        .as_deref()
    {
        None => {}
        Some("salamander") => {
            definition.param("salamander-password", fields.require("obfs-password")?)?;
        }
        Some(other) => return Err(format!("the hysteria2 obfs `{other}` is not supported")),
    }
    fields.ignore(["udp"]);
    tls(fields, &mut definition, QUIC_TLS)?;
    for key in [
        "cwnd",
        "udp-mtu",
        "initial-stream-receive-window",
        "max-stream-receive-window",
        "initial-connection-receive-window",
        "max-connection-receive-window",
    ] {
        if fields.get(key).is_some() {
            notes.push(format!("the QUIC tuning option `{key}` is ignored"));
        }
    }
    Ok(definition)
}

fn tuic(
    fields: &mut Fields<'_>,
    server: &str,
    port: u16,
    notes: &mut Vec<String>,
) -> Result<Definition, String> {
    // `ip` is the address to dial; the server name stays the TLS name.
    let (dial, implied_sni) = match fields.nonempty("ip")? {
        Some(ip) => {
            let has_sni = fields
                .peek("sni")
                .and_then(Node::text)
                .is_some_and(|sni| !sni.trim().is_empty());
            (ip.trim(), (!has_sni).then_some(server))
        }
        None => (server, None),
    };
    let mut definition = if let Some(token) = fields.nonempty("token")? {
        let mut definition = Definition::new("tuic", dial, port)?;
        definition.param("token", token)?;
        definition
    } else {
        let mut definition = Definition::new("tuic-v5", dial, port)?;
        definition.param("uuid", fields.require("uuid")?.trim())?;
        definition.param("password", fields.require("password")?)?;
        definition
    };
    if fields.flag("disable-sni")? {
        return Err("`disable-sni` is not supported".into());
    }
    if let Some(mode) = fields.nonempty("udp-relay-mode")?
        && !mode.trim().eq_ignore_ascii_case("native")
    {
        return Err(format!(
            "the TUIC UDP relay mode `{}` is not supported",
            mode.trim()
        ));
    }
    fields.ignore(["udp"]);
    definition.optional("sni", implied_sni)?;
    tls(fields, &mut definition, QUIC_TLS)?;
    for key in [
        "congestion-controller",
        "reduce-rtt",
        "fast-open",
        "heartbeat-interval",
        "request-timeout",
        "max-udp-relay-packet-size",
        "max-open-streams",
        "cwnd",
        "recv-window-conn",
        "recv-window",
        "disable-mtu-discovery",
        "max-datagram-frame-size",
    ] {
        if fields.get(key).is_some() {
            notes.push(format!("the TUIC tuning option `{key}` is ignored"));
        }
    }
    Ok(definition)
}

fn anytls(
    fields: &mut Fields<'_>,
    server: &str,
    port: u16,
    notes: &mut Vec<String>,
) -> Result<Definition, String> {
    let mut definition = Definition::new("anytls", server, port)?;
    definition.param("password", fields.require("password")?)?;
    explicit_udp(fields, &mut definition)?;
    tls(fields, &mut definition, TCP_TLS)?;
    for key in [
        "idle-session-check-interval",
        "idle-session-timeout",
        "min-idle-session",
    ] {
        if fields.get(key).is_some() {
            notes.push(format!("the AnyTLS session option `{key}` is ignored"));
        }
    }
    Ok(definition)
}

fn ssh(fields: &mut Fields<'_>, server: &str, port: u16) -> Result<Definition, String> {
    let mut definition = Definition::new("ssh", server, port)?;
    definition.param("username", fields.require("username")?.trim())?;
    definition.optional("password", fields.str("password")?)?;
    if fields.nonempty("private-key")?.is_some() {
        return Err("SSH `private-key` cannot be converted; store the key in the keystore".into());
    }
    if !fields.list("host-key")?.is_empty() {
        return Err("SSH `host-key` cannot be converted; set `server-fingerprint` instead".into());
    }
    fields.ignore(["private-key-passphrase", "host-key-algorithms"]);
    Ok(definition)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::clash::yaml::load;

    const ID: &str = "00000000-0000-4000-8000-000000000001";

    fn convert_yaml(text: &str) -> Result<Proxy, String> {
        convert(&load(text).unwrap().unwrap())
    }

    fn body(text: &str) -> (String, Vec<String>) {
        let proxy = convert_yaml(text).unwrap();
        (proxy.definition.body(), proxy.notes)
    }

    #[test]
    fn shadowsocks_maps_cipher_udp_and_built_in_plugins() {
        let (definition, notes) = body(
            "{name: a, type: ss, server: 192.0.2.1, port: 8388, cipher: AES-128-GCM, password: 0123, udp: true, plugin: obfs, plugin-opts: {mode: tls, host: cover.example.test}}",
        );
        assert_eq!(
            definition,
            "ss, 192.0.2.1, 8388, encrypt-method=aes-128-gcm, password=0123, udp-relay=true, obfs=tls, obfs-host=cover.example.test"
        );
        assert!(notes.is_empty(), "{notes:?}");
        let (definition, _) = body(
            "{name: a, type: ss, server: 192.0.2.1, port: 8388, cipher: aes-256-gcm, password: mock-pass, plugin: shadow-tls, plugin-opts: {host: cover.example.test, password: mock-secret, version: 3}}",
        );
        assert!(definition.ends_with(
            "shadow-tls-password=mock-secret, shadow-tls-sni=cover.example.test, shadow-tls-version=3"
        ));
        for (yaml, reason) in [
            (
                "plugin: v2ray-plugin, plugin-opts: {mode: websocket}",
                "v2ray-plugin",
            ),
            ("udp-over-tcp: true", "udp-over-tcp"),
            (
                "plugin: shadow-tls, plugin-opts: {password: x, version: 1}",
                "version 1",
            ),
            ("routing-mark: 6666", "routing-mark"),
        ] {
            let error = convert_yaml(&format!(
                "{{name: a, type: ss, server: 192.0.2.1, port: 1, cipher: aes-128-gcm, password: p, {yaml}}}"
            ))
            .err()
            .unwrap();
            assert!(error.contains(reason), "{error}");
        }
    }

    #[test]
    fn vmess_and_vless_keep_tls_transport_and_reject_unsupported_flows() {
        let (definition, notes) = body(&format!(
            "{{name: a, type: vmess, server: vm.example.test, port: 443, uuid: {ID}, alterId: 0, cipher: auto, tls: true, servername: sni.example.test, skip-cert-verify: true, network: ws, ws-opts: {{path: /ws, headers: {{Host: cdn.example.test}}, max-early-data: 2048}}, client-fingerprint: chrome, udp: true}}"
        ));
        assert_eq!(
            definition,
            format!(
                "vmess, vm.example.test, 443, username={ID}, vmess-aead=true, ws=true, ws-path=/ws, ws-headers=Host: cdn.example.test, tls=true, sni=sni.example.test, skip-cert-verify=true, client-fingerprint=chromium-155"
            )
        );
        assert_eq!(notes.len(), 1, "{notes:?}");
        // Without TLS the server name must not switch TLS on.
        let (definition, notes) = body(&format!(
            "{{name: a, type: vmess, server: vm.example.test, port: 80, uuid: {ID}, alterId: 64, cipher: auto, servername: sni.example.test}}"
        ));
        assert!(definition.ends_with("vmess-aead=false"), "{definition}");
        assert!(notes.iter().any(|note| note.contains("servername")));

        let (definition, _) = body(&format!(
            "{{name: a, type: vless, server: vl.example.test, port: 443, uuid: {ID}, tls: true, servername: cover.example.test, reality-opts: {{public-key: CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk, short-id: '0102'}}, client-fingerprint: safari}}"
        ));
        assert!(definition.contains("tls=true, sni=cover.example.test, reality-public-key=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk, reality-short-id=0102, client-fingerprint=apple-26"), "{definition}");
        for (yaml, reason) in [
            ("flow: xtls-rprx-vision, tls: true", "flow"),
            ("network: grpc, tls: true", "grpc"),
            (
                "tls: true, ech-opts: {enable: true}",
                "Encrypted Client Hello",
            ),
            ("tls: true, ca: /path/ca.pem", "custom certificate"),
            (
                "tls: true, client-fingerprint: mystery",
                "client-fingerprint",
            ),
        ] {
            let error = convert_yaml(&format!(
                "{{name: a, type: vless, server: vl.example.test, port: 443, uuid: {ID}, {yaml}}}"
            ))
            .err()
            .unwrap();
            assert!(error.contains(reason), "{error}");
        }
    }

    #[test]
    fn quic_and_other_types_map_their_own_options() {
        let (definition, notes) = body(
            "{name: a, type: hysteria2, server: hy.example.test, port: 443, ports: '443, 8000-9000', hop-interval: 30, password: mock-pass, up: '30 Mbps', down: 200, obfs: salamander, obfs-password: mock-secret, sni: sni.example.test, alpn: [h3], cwnd: 16}",
        );
        assert_eq!(
            definition,
            "hysteria2, hy.example.test, 443, password=mock-pass, port-hopping=\"443;8000-9000\", port-hopping-interval=30, upload-bandwidth=30 Mbps, download-bandwidth=200, salamander-password=mock-secret, sni=sni.example.test, alpn=h3"
        );
        assert_eq!(notes.len(), 1);
        let (definition, _) = body(&format!(
            "{{name: a, type: tuic, server: tu.example.test, ip: 203.0.113.9, port: 443, uuid: {ID}, password: mock-pass, congestion-controller: bbr}}"
        ));
        assert_eq!(
            definition,
            format!(
                "tuic-v5, 203.0.113.9, 443, uuid={ID}, password=mock-pass, sni=tu.example.test"
            )
        );
        let (definition, _) = body(
            "{name: a, type: snell, server: 192.0.2.1, port: 1, psk: mock-secret, version: 4, obfs-opts: {mode: http, host: cover.example.test}}",
        );
        assert_eq!(
            definition,
            "snell, 192.0.2.1, 1, psk=mock-secret, version=4, obfs=http, obfs-host=cover.example.test, udp-relay=false"
        );
        let (definition, _) = body(
            "{name: a, type: anytls, server: 192.0.2.1, port: 443, password: mock-pass, udp: true, ip-version: ipv6-prefer, interface-name: en0, tfo: true}",
        );
        assert_eq!(
            definition,
            "anytls, 192.0.2.1, 443, password=mock-pass, udp-relay=true, tfo=true, interface=en0, ip-version=prefer-v6"
        );
        let (definition, _) = body(
            "{name: a, type: http, server: 192.0.2.1, port: 443, username: mock-user, password: mock-pass, tls: true, headers: {X-Mock: one}}",
        );
        assert_eq!(
            definition,
            "https, 192.0.2.1, 443, username=mock-user, password=mock-pass, headers=X-Mock: one"
        );
        let (definition, _) =
            body("{name: a, type: socks5, server: 192.0.2.1, port: 1080, udp: true}");
        assert_eq!(definition, "socks5, 192.0.2.1, 1080, udp-relay=true");
        let error = convert_yaml("{name: a, type: ssr, server: 192.0.2.1, port: 1}")
            .err()
            .unwrap();
        assert!(error.contains("`ssr`"), "{error}");
    }
}
