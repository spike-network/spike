//! Converts `ss://`, `vmess://`, `trojan://` and `vless://` share links, and
//! pasted `[Proxy]` lines, into proxy definitions.
//!
//! A link either becomes a definition every runtime parameter of which keeps
//! the link's meaning, or it is rejected with the reason; transports and
//! features the dialers do not implement are never dropped silently.

use base64::Engine as _;
use serde::Serialize;

use crate::profile::base::encode_token;

/// One imported proxy: `name = definition` in a `[Proxy]` section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ImportedProxy {
    pub name: String,
    pub definition: String,
}

/// The outcome for one non-empty input line, numbered from 1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ShareLinkImport {
    pub line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ImportedProxy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Imports every link in `text`, one per line. Text without any link is
/// tried as a Base64 subscription body holding the links.
pub fn import_share_links(text: &str) -> Vec<ShareLinkImport> {
    let decoded;
    let text = if text.contains("://") {
        text
    } else {
        match decode_base64(text.trim()).and_then(|bytes| String::from_utf8(bytes).ok()) {
            Some(body) if body.contains("://") => {
                decoded = body;
                decoded.as_str()
            }
            _ => text,
        }
    };
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| match import_share_link(line) {
            Ok(proxy) => ShareLinkImport {
                line: index + 1,
                proxy: Some(proxy),
                error: None,
            },
            Err(error) => ShareLinkImport {
                line: index + 1,
                proxy: None,
                error: Some(error),
            },
        })
        .collect()
}

/// Imports one share link, or a `name = body` line from a `[Proxy]` section.
pub fn import_share_link(link: &str) -> Result<ImportedProxy, String> {
    let link = link.trim();
    let scheme = link
        .split_once("://")
        .map(|(scheme, _)| scheme)
        .filter(|scheme| {
            !scheme.is_empty()
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        });
    let Some(scheme) = scheme else {
        return crate::profile::import_proxy_line(link);
    };
    match scheme.to_ascii_lowercase().as_str() {
        "ss" => shadowsocks(link),
        "vmess" => vmess(link),
        "trojan" => trojan(link),
        "vless" => vless(link),
        other => Err(format!("`{other}://` links are not supported")),
    }
}

/// A parsed `scheme://user@host:port?query#name` link.
struct Link {
    user: String,
    host: String,
    port: u16,
    query: Vec<(String, String)>,
    name: String,
}

impl Link {
    fn parse(link: &str) -> Result<Self, String> {
        let url = url::Url::parse(link).map_err(|error| format!("invalid link: {error}"))?;
        let host = url
            .host_str()
            .filter(|host| !host.is_empty())
            .ok_or_else(|| "the link has no server".to_string())?;
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        let port = url
            .port()
            .ok_or_else(|| "the link has no server port".to_string())?;
        Ok(Self {
            user: percent_decode(url.username()),
            host: percent_decode(host),
            port,
            query: url
                .query_pairs()
                .map(|(key, value)| (key.into_owned(), value.into_owned()))
                .collect(),
            name: url.fragment().map(percent_decode).unwrap_or_default(),
        })
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(key))
            .map(|(_, value)| value.as_str())
            .filter(|value| !value.is_empty())
    }

    /// `fp`, or a `clientFingerprint` spelled with any case or separators.
    fn fingerprint(&self) -> Option<&str> {
        self.query
            .iter()
            .find(|(name, _)| {
                let name: String = name
                    .chars()
                    .filter(|c| !matches!(c, '-' | '_'))
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
                matches!(name.as_str(), "fp" | "clientfingerprint")
            })
            .map(|(_, value)| value.as_str())
            .filter(|value| !value.is_empty())
    }

    fn flag(&self, key: &str) -> bool {
        self.get(key)
            .is_some_and(|value| matches!(value.to_ascii_lowercase().as_str(), "1" | "true"))
    }

    fn require_user(&self, missing_error: &str) -> Result<&str, String> {
        if self.user.is_empty() {
            return Err(missing_error.into());
        }
        Ok(&self.user)
    }
}

/// Builds `type, server, port, key=value, ...` with each field encoded.
struct Definition {
    fields: Vec<String>,
}

impl Definition {
    fn new(kind: &str, host: &str, port: u16) -> Result<Self, String> {
        Ok(Self {
            fields: vec![kind.into(), encode_token(host)?, port.to_string()],
        })
    }

    fn param(&mut self, key: &str, value: &str) -> Result<(), String> {
        self.fields.push(format!("{key}={}", encode_token(value)?));
        Ok(())
    }

    fn optional(&mut self, key: &str, value: Option<&str>) -> Result<(), String> {
        match value {
            Some(value) => self.param(key, value),
            None => Ok(()),
        }
    }

    fn finish(self, name: &str, host: &str, port: u16) -> ImportedProxy {
        ImportedProxy {
            name: proxy_name(name, host, port),
            definition: self.fields.join(", "),
        }
    }
}

/// Proxy names end at the first `=`, so it and control characters are replaced.
fn proxy_name(name: &str, host: &str, port: u16) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| if c == '=' || c.is_control() { ' ' } else { c })
        .collect();
    let cleaned = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.is_empty() {
        if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        }
    } else {
        cleaned
    }
}

fn decode_base64(value: &str) -> Option<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    let value: String = value.chars().filter(|c| !c.is_whitespace()).collect();
    [STANDARD, URL_SAFE, STANDARD_NO_PAD, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|engine| engine.decode(&value).ok())
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && let Some(byte) = bytes
                .get(index + 1..index + 3)
                .and_then(|hex| std::str::from_utf8(hex).ok())
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
        {
            out.push(byte);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `ss://base64(method:password)@host:port` (SIP002), the same with plain
/// userinfo, or the legacy `ss://base64(method:password@host:port)`.
fn shadowsocks(link: &str) -> Result<ImportedProxy, String> {
    let rest = &link[link.find("://").unwrap_or(0) + 3..];
    let (body, name) = match rest.split_once('#') {
        Some((body, name)) => (body, percent_decode(name)),
        None => (rest, String::new()),
    };
    let link = if body.contains('@') {
        format!("ss://{body}")
    } else {
        // Standard Base64 may hold `/`, so only `?` ends the encoded part.
        let (encoded, query) = match body.split_once('?') {
            Some((encoded, query)) => (encoded.trim_end_matches('/'), format!("/?{query}")),
            None => (body.trim_end_matches('/'), String::new()),
        };
        let decoded = decode_base64(encoded)
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .ok_or_else(|| "the ss link body is not valid Base64".to_string())?;
        let (credentials, server) = decoded
            .rsplit_once('@')
            .ok_or_else(|| "the ss link has no server".to_string())?;
        format!(
            "ss://{}@{server}{query}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(credentials)
        )
    };
    let parsed = Link::parse(&link)?;
    let url = url::Url::parse(&link).map_err(|error| format!("invalid link: {error}"))?;
    let credentials = match url.password() {
        // SIP002 allows plain, percent-encoded userinfo (used by 2022 ciphers).
        Some(password) => format!("{}:{}", parsed.user, percent_decode(password)),
        None => decode_base64(&parsed.user)
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .ok_or_else(|| "the ss link credentials are not valid Base64".to_string())?,
    };
    let (method, password) = credentials
        .split_once(':')
        .filter(|(method, _)| !method.is_empty())
        .ok_or_else(|| "the ss link has no cipher and password".to_string())?;
    let mut definition = Definition::new("ss", &parsed.host, parsed.port)?;
    definition.param("encrypt-method", &method.to_ascii_lowercase())?;
    definition.param("password", password)?;
    if let Some(plugin) = parsed.get("plugin") {
        let mut parts = plugin.split(';');
        let program = parts.next().unwrap_or_default();
        if !matches!(program, "obfs-local" | "simple-obfs") {
            return Err(format!("the ss plugin `{program}` is not supported"));
        }
        for option in parts {
            match option.split_once('=') {
                Some(("obfs", mode @ ("http" | "tls"))) => definition.param("obfs", mode)?,
                Some(("obfs-host", host)) => definition.param("obfs-host", host)?,
                Some(("obfs-uri", uri)) => definition.param("obfs-uri", uri)?,
                _ => return Err(format!("the ss plugin option `{option}` is not supported")),
            }
        }
    }
    Ok(definition.finish(&name, &parsed.host, parsed.port))
}

/// Transport fields shared by the URI forms of VMess, Trojan and VLESS.
struct Transport<'a> {
    network: &'a str,
    host: Option<&'a str>,
    path: Option<&'a str>,
}

impl Transport<'_> {
    fn apply(&self, definition: &mut Definition) -> Result<(), String> {
        match self.network.to_ascii_lowercase().as_str() {
            "" | "tcp" | "raw" => Ok(()),
            network @ ("ws" | "httpupgrade") => {
                definition.param("ws", "true")?;
                definition.optional("ws-path", self.path)?;
                if let Some(host) = self.host {
                    definition.param("ws-headers", &format!("Host:{host}"))?;
                }
                if network == "httpupgrade" {
                    definition.param("ws-http-upgrade", "true")?;
                }
                Ok(())
            }
            other => Err(format!("the `{other}` transport is not supported")),
        }
    }
}

fn tls_params(
    definition: &mut Definition,
    sni: Option<&str>,
    alpn: Option<&str>,
    insecure: bool,
    fingerprint: Option<&str>,
) -> Result<(), String> {
    definition.optional("sni", sni)?;
    definition.optional("alpn", alpn)?;
    if insecure {
        definition.param("skip-cert-verify", "true")?;
    }
    client_fingerprint(definition, fingerprint)
}

/// Maps a link's `fp` to `client-fingerprint`: an exact profile value, or a
/// browser family after an optional `hello` prefix and before the first `_`
/// (`HelloChrome_Auto` is Chromium). `auto` is the default and is omitted.
fn client_fingerprint(definition: &mut Definition, value: Option<&str>) -> Result<(), String> {
    let Some(value) = value.map(|value| value.trim().to_ascii_lowercase()) else {
        return Ok(());
    };
    let mapped = match value.as_str() {
        exact @ ("auto" | "none" | "apple-26" | "chromium-155") => exact,
        // Older profile spellings of the Chromium template.
        "chrome133" | "chrome-133" => "chromium-155",
        _ => {
            let family = value.strip_prefix("hello").unwrap_or(&value);
            match family.split('_').next().unwrap_or_default() {
                "360" | "android" | "chrome" | "edge" | "qq" => "chromium-155",
                "ios" | "safari" => "apple-26",
                "firefox" | "golang" | "random" | "randomized" | "randomizedalpn"
                | "randomizednoalpn" | "unsafe" => "auto",
                _ => {
                    return Err(format!(
                        "unknown TLS client fingerprint `{value}` in the link"
                    ));
                }
            }
        }
    };
    if mapped != "auto" {
        definition.param("client-fingerprint", mapped)?;
    }
    Ok(())
}

/// `vmess://base64(JSON)` as most clients share it, or the URI form.
fn vmess(link: &str) -> Result<ImportedProxy, String> {
    let body = &link[link.find("://").unwrap_or(0) + 3..];
    let Some(json) = decode_base64(body.split('#').next().unwrap_or_default())
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
    else {
        return vmess_uri(link);
    };
    let field = |key: &str| -> Option<String> {
        match json.get(key)? {
            serde_json::Value::String(value) => Some(value.trim().to_string()),
            serde_json::Value::Number(value) => Some(value.to_string()),
            _ => None,
        }
        .filter(|value| !value.is_empty())
    };
    let host = field("add").ok_or_else(|| "the vmess link has no server".to_string())?;
    let port = field("port")
        .and_then(|port| port.parse::<u16>().ok())
        .ok_or_else(|| "the vmess link has no valid port".to_string())?;
    let id = field("id").ok_or_else(|| "the vmess link has no user id".to_string())?;
    let mut definition = Definition::new("vmess", &host, port)?;
    definition.param("username", &id)?;
    vmess_cipher(&mut definition, field("scy").as_deref())?;
    let legacy = field("aid").is_some_and(|aid| aid != "0");
    definition.param("vmess-aead", if legacy { "false" } else { "true" })?;
    let network = field("net").unwrap_or_default();
    if network.eq_ignore_ascii_case("tcp")
        && field("type").is_some_and(|kind| !kind.eq_ignore_ascii_case("none"))
    {
        return Err("the vmess TCP header obfuscation is not supported".into());
    }
    let ws_host = field("host");
    Transport {
        network: &network,
        host: ws_host.as_deref(),
        path: field("path").as_deref(),
    }
    .apply(&mut definition)?;
    match field("tls")
        .map(|value| value.to_ascii_lowercase())
        .as_deref()
    {
        None | Some("none") => {}
        Some("tls") => {
            definition.param("tls", "true")?;
            let sni = field("sni").or(ws_host);
            tls_params(
                &mut definition,
                sni.as_deref(),
                field("alpn").as_deref(),
                false,
                field("fp").as_deref(),
            )?;
        }
        Some(other) => return Err(format!("the vmess `{other}` security is not supported")),
    }
    Ok(definition.finish(&field("ps").unwrap_or_default(), &host, port))
}

fn vmess_uri(link: &str) -> Result<ImportedProxy, String> {
    let parsed = Link::parse(link)?;
    let user =
        parsed.require_user("the vmess link is neither Base64 JSON nor a URI with a user id")?;
    let mut definition = Definition::new("vmess", &parsed.host, parsed.port)?;
    definition.param("username", user)?;
    vmess_cipher(&mut definition, parsed.get("encryption"))?;
    definition.param("vmess-aead", "true")?;
    transport_and_security(&parsed, &mut definition, true)?;
    Ok(definition.finish(&parsed.name, &parsed.host, parsed.port))
}

fn vmess_cipher(definition: &mut Definition, cipher: Option<&str>) -> Result<(), String> {
    match cipher.map(str::to_ascii_lowercase).as_deref() {
        None | Some("auto") => Ok(()),
        Some(cipher @ ("aes-128-gcm" | "chacha20-poly1305" | "chacha20-ietf-poly1305")) => {
            definition.param("encrypt-method", cipher)
        }
        Some(other) => Err(format!("the vmess `{other}` cipher is not supported")),
    }
}

/// Applies `type`/`host`/`path` and `security`/`sni`/`alpn`/`allowInsecure`.
fn transport_and_security(
    link: &Link,
    definition: &mut Definition,
    explicit_tls: bool,
) -> Result<(), String> {
    Transport {
        network: link.get("type").unwrap_or_default(),
        host: link.get("host"),
        path: link.get("path"),
    }
    .apply(definition)?;
    match link.get("security").map(str::to_ascii_lowercase).as_deref() {
        None | Some("none") => Ok(()),
        Some("tls") => {
            if explicit_tls {
                definition.param("tls", "true")?;
            }
            tls_params(
                definition,
                link.get("sni")
                    .or_else(|| link.get("peer"))
                    .or_else(|| link.get("host")),
                link.get("alpn"),
                link.flag("allowInsecure") || link.flag("insecure"),
                link.fingerprint(),
            )
        }
        Some("reality") => Err("REALITY links are not supported yet".into()),
        Some(other) => Err(format!("the `{other}` security is not supported")),
    }
}

/// `trojan://password@host:port?sni=...#name`; Trojan always runs over TLS.
fn trojan(link: &str) -> Result<ImportedProxy, String> {
    let parsed = Link::parse(link)?;
    let password = parsed.require_user("the trojan link has no password")?;
    match parsed
        .get("security")
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("tls") => {}
        Some("none") => return Err("trojan without TLS is not supported".into()),
        Some("reality") => return Err("REALITY links are not supported yet".into()),
        Some(other) => return Err(format!("the trojan `{other}` security is not supported")),
    }
    let mut definition = Definition::new("trojan", &parsed.host, parsed.port)?;
    definition.param("password", password)?;
    Transport {
        network: parsed.get("type").unwrap_or_default(),
        host: parsed.get("host"),
        path: parsed.get("path"),
    }
    .apply(&mut definition)?;
    tls_params(
        &mut definition,
        parsed.get("sni").or_else(|| parsed.get("peer")),
        parsed.get("alpn"),
        parsed.flag("allowInsecure") || parsed.flag("insecure"),
        parsed.fingerprint(),
    )?;
    Ok(definition.finish(&parsed.name, &parsed.host, parsed.port))
}

/// `vless://uuid@host:port?security=tls&type=ws...#name`.
fn vless(link: &str) -> Result<ImportedProxy, String> {
    let parsed = Link::parse(link)?;
    let user = parsed.require_user("the vless link has no user id")?;
    if let Some(flow) = parsed.get("flow") {
        return Err(format!("the vless flow `{flow}` is not supported"));
    }
    if let Some(encryption) = parsed.get("encryption")
        && !encryption.eq_ignore_ascii_case("none")
    {
        return Err(format!(
            "the vless encryption `{encryption}` is not supported"
        ));
    }
    let mut definition = Definition::new("vless", &parsed.host, parsed.port)?;
    definition.param("username", user)?;
    if parsed
        .get("security")
        .is_some_and(|s| s.eq_ignore_ascii_case("reality"))
    {
        if !matches!(
            parsed.get("type").map(str::to_ascii_lowercase).as_deref(),
            None | Some("" | "tcp" | "raw")
        ) {
            return Err("REALITY requires the TCP transport".into());
        }
        if parsed.flag("allowInsecure") || parsed.flag("insecure") {
            return Err("REALITY cannot disable server authentication".into());
        }
        let name = parsed
            .get("sni")
            .or_else(|| parsed.get("serverName"))
            .ok_or("REALITY requires sni")?;
        let key = parsed
            .get("pbk")
            .ok_or("REALITY requires a public key (pbk)")?;
        definition.param("tls", "true")?;
        definition.param("sni", name)?;
        definition.param("reality-public-key", key)?;
        definition.param("reality-short-id", parsed.get("sid").unwrap_or(""))?;
        if let Some(key) = parsed.get("pqv") {
            definition.param("reality-mldsa65-verify", key)?;
        }
        // REALITY fixes ALPN to h2,http/1.1, and the reference client
        // ignores a link's alpn for REALITY, so it is not carried over.
        client_fingerprint(&mut definition, parsed.fingerprint())?;
    } else {
        if parsed.get("pqv").is_some() {
            return Err("pqv requires REALITY security".into());
        }
        transport_and_security(&parsed, &mut definition, true)?;
    }
    Ok(definition.finish(&parsed.name, &parsed.host, parsed.port))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "00000000-0000-4000-8000-000000000001";

    #[test]
    fn reality_links_keep_authentication_and_chrome_profile() {
        let key = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk";
        let proxy = import(&format!(
            "vless://{ID}@192.0.2.1:443?security=reality&sni=cover.example.test&pbk={key}&sid=0102&fp=HelloChrome_Auto&pqv=mock-verify-key"
        ));
        for expected in [
            "tls=true",
            "sni=cover.example.test",
            &format!("reality-public-key={key}"),
            "reality-short-id=0102",
            "reality-mldsa65-verify=mock-verify-key",
            "client-fingerprint=chromium-155",
        ] {
            assert!(proxy.definition.contains(expected));
        }
        assert!(rejected(&format!("vless://{ID}@192.0.2.1:443?security=reality&sni=cover.example.test&pbk={key}&fp=mock-browser")).contains("fingerprint"));
        let omitted = import(&format!(
            "vless://{ID}@192.0.2.1:443?security=reality&sni=cover.example.test&pbk={key}"
        ));
        let parsed = crate::profile::parse_proxy_body(&omitted.definition).unwrap();
        assert_eq!(parsed.params["reality-short-id"], "");
        assert!(!parsed.params.contains_key("client-fingerprint"));
        let raw = import(&format!(
            "vless://{ID}@192.0.2.1:443?security=reality&type=raw&sni=cover.example.test&pbk={key}&alpn=h2"
        ));
        let parsed = crate::profile::parse_proxy_body(&raw.definition).unwrap();
        assert!(!parsed.params.contains_key("alpn"));
        assert!(rejected(&format!("vless://{ID}@192.0.2.1:443?security=reality&type=ws&sni=cover.example.test&pbk={key}")).contains("TCP"));
    }

    fn import(link: &str) -> ImportedProxy {
        import_share_link(link).unwrap_or_else(|error| panic!("{link}: {error}"))
    }

    fn rejected(link: &str) -> String {
        import_share_link(link).unwrap_err()
    }

    fn b64(value: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(value)
    }

    #[test]
    fn shadowsocks_links_cover_sip002_plain_userinfo_legacy_and_obfs() {
        let sip002 = format!(
            "ss://{}@192.0.2.1:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcover.example.test#Mock%20SS",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("aes-128-gcm:mock-pass")
        );
        assert_eq!(
            import(&sip002),
            ImportedProxy {
                name: "Mock SS".into(),
                definition: "ss, 192.0.2.1, 8388, encrypt-method=aes-128-gcm, password=mock-pass, obfs=http, obfs-host=cover.example.test".into(),
            }
        );
        assert_eq!(
            import("ss://2022-blake3-aes-128-gcm:mock%2Bsecret%3D@[2001:db8::1]:443").definition,
            "ss, 2001:db8::1, 443, encrypt-method=2022-blake3-aes-128-gcm, password=\"mock+secret=\""
        );
        let legacy = import(&format!(
            "ss://{}#Legacy",
            b64("chacha20-ietf-poly1305:mock-pass@proxy.example.test:8389")
        ));
        assert_eq!(legacy.name, "Legacy");
        assert_eq!(
            legacy.definition,
            "ss, proxy.example.test, 8389, encrypt-method=chacha20-ietf-poly1305, password=mock-pass"
        );
        assert!(
            rejected(&format!(
                "ss://{}@192.0.2.1:8388/?plugin=v2ray-plugin",
                b64("aes-128-gcm:p")
            ))
            .contains("v2ray-plugin")
        );
    }

    #[test]
    fn vmess_json_links_map_transport_tls_and_legacy_ids() {
        let link = format!(
            "vmess://{}",
            b64(&format!(
                r#"{{"v":"2","ps":"Mock = VMess","add":"proxy.example.test","port":"443","id":"{ID}","aid":0,"scy":"aes-128-gcm","net":"httpupgrade","host":"cover.example.test","path":"/up","tls":"tls"}}"#
            ))
        );
        assert_eq!(
            import(&link),
            ImportedProxy {
                name: "Mock VMess".into(),
                definition: format!(
                    "vmess, proxy.example.test, 443, username={ID}, encrypt-method=aes-128-gcm, vmess-aead=true, ws=true, ws-path=/up, ws-headers=Host:cover.example.test, ws-http-upgrade=true, tls=true, sni=cover.example.test"
                ),
            }
        );
        let legacy = format!(
            "vmess://{}",
            b64(&format!(
                r#"{{"add":"192.0.2.1","port":80,"id":"{ID}","aid":"64","net":"tcp","type":"none"}}"#
            ))
        );
        assert_eq!(
            import(&legacy).definition,
            format!("vmess, 192.0.2.1, 80, username={ID}, vmess-aead=false")
        );
        assert_eq!(import(&legacy).name, "192.0.2.1:80");
        for (net, expected) in [("grpc", "`grpc` transport"), ("kcp", "`kcp` transport")] {
            let link = format!(
                "vmess://{}",
                b64(&format!(
                    r#"{{"add":"192.0.2.1","port":80,"id":"{ID}","net":"{net}"}}"#
                ))
            );
            assert!(rejected(&link).contains(expected));
        }
        let uri = import(&format!(
            "vmess://{ID}@proxy.example.test:443?encryption=auto&security=tls&type=ws&path=%2Fws&sni=cover.example.test#URI"
        ));
        assert_eq!(
            uri.definition,
            format!(
                "vmess, proxy.example.test, 443, username={ID}, vmess-aead=true, ws=true, ws-path=/ws, tls=true, sni=cover.example.test"
            )
        );
    }

    #[test]
    fn trojan_and_vless_links_map_httpupgrade_and_tls_options() {
        assert_eq!(
            import("trojan://mock-pass@proxy.example.test:443?sni=cover.example.test&type=httpupgrade&host=cover.example.test&path=%2Fup&allowInsecure=1#Mock%20Trojan"),
            ImportedProxy {
                name: "Mock Trojan".into(),
                definition: "trojan, proxy.example.test, 443, password=mock-pass, ws=true, ws-path=/up, ws-headers=Host:cover.example.test, ws-http-upgrade=true, sni=cover.example.test, skip-cert-verify=true".into(),
            }
        );
        assert_eq!(
            import(&format!("vless://{ID}@192.0.2.1:443?encryption=none&security=tls&sni=cover.example.test&alpn=h2%2Chttp%2F1.1&type=ws&path=%2Fws#Mock%20VLESS")).definition,
            format!("vless, 192.0.2.1, 443, username={ID}, ws=true, ws-path=/ws, tls=true, sni=cover.example.test, alpn=\"h2,http/1.1\"")
        );
        assert_eq!(
            import(&format!("vless://{ID}@192.0.2.1:80?type=tcp")).definition,
            format!("vless, 192.0.2.1, 80, username={ID}")
        );
        for (link, expected) in [
            (
                format!("vless://{ID}@192.0.2.1:443?flow=xtls-rprx-vision&security=tls"),
                "flow",
            ),
            (
                format!("vless://{ID}@192.0.2.1:443?security=reality&pbk=mock&sid=01"),
                "REALITY",
            ),
            (
                format!("vless://{ID}@192.0.2.1:443?type=grpc"),
                "`grpc` transport",
            ),
            (
                format!("vless://{ID}@192.0.2.1:443?encryption=mlkem768x25519plus"),
                "encryption",
            ),
            ("vless://192.0.2.1:443".into(), "user id"),
            (format!("vless://{ID}@192.0.2.1"), "port"),
            (
                "trojan://mock-pass@192.0.2.1:443?security=none".into(),
                "without TLS",
            ),
            ("hysteria2://mock@192.0.2.1:443".into(), "not supported"),
        ] {
            assert!(rejected(&link).contains(expected), "{link}");
        }
    }

    #[test]
    fn tls_links_map_client_fingerprints_like_the_reference_client() {
        for (fp, expected) in [
            ("chrome", Some("chromium-155")),
            ("chrome133", Some("chromium-155")),
            ("Chrome-133", Some("chromium-155")),
            ("HelloEdge_106", Some("chromium-155")),
            ("360", Some("chromium-155")),
            ("qq", Some("chromium-155")),
            ("android", Some("chromium-155")),
            ("Safari", Some("apple-26")),
            ("HelloIOS_Auto", Some("apple-26")),
            ("apple-26", Some("apple-26")),
            ("Chromium-155", Some("chromium-155")),
            ("none", Some("none")),
            ("auto", None),
            ("firefox", None),
            ("randomizednoalpn", None),
            ("golang", None),
            ("unsafe", None),
        ] {
            let link = format!("trojan://mock-pass@192.0.2.1:443?fp={fp}");
            let parsed = crate::profile::parse_proxy_body(&import(&link).definition).unwrap();
            assert_eq!(
                parsed.params.get("client-fingerprint").map(String::as_str),
                expected,
                "{fp}"
            );
        }
        assert!(
            import(&format!(
                "vless://{ID}@192.0.2.1:443?security=tls&client-fingerprint=safari"
            ))
            .definition
            .ends_with("client-fingerprint=apple-26")
        );
        assert!(
            import(&format!(
                "vmess://{ID}@192.0.2.1:443?security=tls&clientFingerprint=chrome"
            ))
            .definition
            .ends_with("client-fingerprint=chromium-155")
        );
        let vmess = format!(
            "vmess://{}",
            b64(&format!(
                r#"{{"add":"192.0.2.1","port":"443","id":"{ID}","tls":"tls","fp":"ios"}}"#
            ))
        );
        assert!(
            import(&vmess)
                .definition
                .ends_with("client-fingerprint=apple-26")
        );
        // Plain links have no TLS handshake to shape.
        assert!(
            !import(&format!("vless://{ID}@192.0.2.1:80?fp=chrome"))
                .definition
                .contains("client-fingerprint")
        );
        for fp in ["chromium-133", "mock-browser", "hello"] {
            assert!(
                rejected(&format!("trojan://mock-pass@192.0.2.1:443?fp={fp}"))
                    .contains("unknown TLS client fingerprint"),
                "{fp}"
            );
        }
    }

    #[test]
    fn batches_report_each_line_and_accept_base64_subscription_bodies() {
        let body = format!(
            "trojan://mock-pass@proxy.example.test:443#One\n\nvless://{ID}@192.0.2.1:443?flow=x#Two\n"
        );
        let results = import_share_links(&b64(&body));
        assert_eq!(results.len(), 2);
        assert_eq!(
            (
                results[0].line,
                results[0].proxy.as_ref().unwrap().name.as_str()
            ),
            (1, "One")
        );
        assert_eq!(results[1].line, 3);
        assert!(results[1].error.as_deref().unwrap().contains("flow"));
        assert_eq!(import_share_links(&body), results);
    }

    #[test]
    fn share_links_handle_case_insensitive_security_and_transport_and_reject_unknown_trojan_security()
     {
        let vmess_tcp_http = format!(
            "vmess://{}",
            b64(&format!(
                r#"{{"add":"proxy.example.test","port":"443","id":"{ID}","net":"TCP","type":"HTTP","tls":"TLS"}}"#
            ))
        );
        assert!(rejected(&vmess_tcp_http).contains("TCP header obfuscation"));

        let vmess_tcp_none = format!(
            "vmess://{}",
            b64(&format!(
                r#"{{"add":"proxy.example.test","port":"443","id":"{ID}","net":"TCP","type":"NONE","tls":"TLS","sni":"cover.example.test"}}"#
            ))
        );
        assert!(import(&vmess_tcp_none).definition.contains("tls=true"));

        assert!(rejected("trojan://mock-pass@192.0.2.1:443?security=NONE").contains("without TLS"));
        assert!(rejected("trojan://mock-pass@192.0.2.1:443?security=REALITY").contains("REALITY"));
        assert!(
            rejected("trojan://mock-pass@192.0.2.1:443?security=xtls")
                .contains("security is not supported")
        );
        assert!(
            import("trojan://mock-pass@192.0.2.1:443?security=TLS")
                .definition
                .starts_with("trojan, 192.0.2.1, 443")
        );

        let vless_reality_upper_tcp = format!(
            "vless://{ID}@192.0.2.1:443?security=REALITY&type=TCP&sni=cover.example.test&pbk=mock-pubkey&sid=01"
        );
        assert!(
            import(&vless_reality_upper_tcp)
                .definition
                .contains("reality-public-key=mock-pubkey")
        );
    }
}
