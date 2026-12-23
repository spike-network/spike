//! Builds the proxy definitions that imported share links and YAML proxy
//! lists become.

/// Builds `type, server, port, key=value, ...` with each field encoded.
pub(in crate::profile) struct Definition {
    fields: Vec<String>,
}

impl Definition {
    pub(in crate::profile) fn new(kind: &str, host: &str, port: u16) -> Result<Self, String> {
        Ok(Self {
            fields: vec![kind.into(), encode_token(host)?, port.to_string()],
        })
    }

    /// `kind, key=value, ...`, for a definition without a server.
    pub(in crate::profile) fn bare(kind: &str) -> Self {
        Self {
            fields: vec![kind.into()],
        }
    }

    pub(in crate::profile) fn param(&mut self, key: &str, value: &str) -> Result<(), String> {
        self.fields.push(format!("{key}={}", encode_token(value)?));
        Ok(())
    }

    pub(in crate::profile) fn optional(
        &mut self,
        key: &str,
        value: Option<&str>,
    ) -> Result<(), String> {
        match value {
            Some(value) => self.param(key, value),
            None => Ok(()),
        }
    }

    pub(in crate::profile) fn body(self) -> String {
        self.fields.join(", ")
    }
}

/// Proxy names end at the first `=`, so it and control characters are
/// replaced, and runs of whitespace become one space.
pub(in crate::profile) fn clean_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| if c == '=' || c.is_control() { ' ' } else { c })
        .collect();
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Maps a client fingerprint to `client-fingerprint`: an exact profile
/// value, or a browser family after an optional `hello` prefix and before the
/// first `_` (`HelloChrome_Auto` is Chromium). `auto` is the default and is
/// omitted.
pub(in crate::profile) fn client_fingerprint(
    definition: &mut Definition,
    value: Option<&str>,
) -> Result<(), String> {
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
                _ => return Err(format!("unknown TLS client fingerprint `{value}`")),
            }
        }
    };
    if mapped != "auto" {
        definition.param("client-fingerprint", mapped)?;
    }
    Ok(())
}

pub(in crate::profile) fn vmess_cipher(
    definition: &mut Definition,
    cipher: Option<&str>,
) -> Result<(), String> {
    match cipher.map(str::to_ascii_lowercase).as_deref() {
        None | Some("auto") => Ok(()),
        Some(cipher @ ("aes-128-gcm" | "chacha20-poly1305" | "chacha20-ietf-poly1305")) => {
            definition.param("encrypt-method", cipher)
        }
        Some(other) => Err(format!("the vmess `{other}` cipher is not supported")),
    }
}

/// A profile field as written: quoted when it holds a separator, a quote or
/// edge spaces, and refused when it spans lines.
pub fn encode_token(value: &str) -> Result<String, String> {
    if value.contains(['\r', '\n', '\0']) {
        return Err("proxy fields must be single-line text without NUL bytes".into());
    }
    if value.is_empty()
        || value.trim() != value
        || value.contains([',', '=', '"', '\'', '\\', '#', ';'])
    {
        Ok(format!(
            "\"{}\"",
            value.replace('\\', "\\\\").replace('"', "\\\"")
        ))
    } else {
        Ok(value.to_string())
    }
}
