//! Lossless structural proxy editing shared by native clients.

use super::{ProxyLayout, lookup_proxy_type, parse_proxy_body};
use serde::{Deserialize, Serialize};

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

pub fn parse_proxy_definition(body: &str) -> Result<ProxyDefinition, String> {
    let parsed = parse_proxy_body(body)?;
    Ok(ProxyDefinition {
        protocol: parsed.type_name,
        server: parsed.server,
        port: parsed.port,
        positional: parsed.positional,
        parameters: parsed.ordered_params,
    })
}

/// Render using the parser's quoting rules, without discarding unknown params.
/// This checks structural fidelity; full profile validation remains separate.
pub fn serialize_proxy_definition(definition: &ProxyDefinition) -> Result<String, String> {
    let layout = lookup_proxy_type(&definition.protocol)
        .map_or(ProxyLayout::ServerPort, |schema| schema.layout);
    if definition.protocol.trim().is_empty() {
        return Err("proxy protocol must not be empty".into());
    }
    if definition.port.is_some() && definition.server.is_none() {
        return Err("proxy port requires a server".into());
    }
    if layout != ProxyLayout::ServerPort
        && (definition.server.is_some() || definition.port.is_some())
    {
        return Err("this proxy protocol does not use server/port fields".into());
    }
    let mut tokens = vec![encode_token(&definition.protocol)?];
    if let Some(server) = &definition.server {
        tokens.push(encode_token(server)?);
    }
    if let Some(port) = definition.port {
        tokens.push(port.to_string());
    }
    for positional in &definition.positional {
        tokens.push(encode_token(positional)?);
    }
    for (key, value) in &definition.parameters {
        if key.is_empty() {
            return Err("proxy parameter name must not be empty".into());
        }
        tokens.push(format!("{}={}", encode_token(key)?, encode_token(value)?));
    }
    let body = tokens.join(", ");
    if parse_proxy_definition(&body)? != *definition {
        return Err("proxy fields cannot be represented without changing their meaning".into());
    }
    Ok(body)
}

fn encode_token(value: &str) -> Result<String, String> {
    if value.contains(['\r', '\n', '\0']) {
        return Err("proxy fields must be single-line text without NUL bytes".into());
    }
    if value.is_empty() || value.trim() != value || value.contains([',', '=', '"', '\\', '#', ';'])
    {
        Ok(format!(
            "\"{}\"",
            value.replace('\\', "\\\\").replace('"', "\\\"")
        ))
    } else {
        Ok(value.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{Entry, ParseOptions, parse_str};

    #[test]
    fn edits_preserve_quotes_positionals_and_duplicate_parameters() {
        for source in [
            r#"http, proxy.example.test, 8080, "mock,user", "mock=pass", headers="X-Test: one,two""#,
            r#"external, exec="/opt/mock tool", local-port=8080, args="one,two", args="three=four""#,
            r#"snell, proxy.example.test, 443, psk="mock\\secret\"quoted", version=6"#,
            "wireguard, section-name=Example, test-timeout=5",
            "direct, interface=en0",
        ] {
            let parsed = parse_proxy_definition(source).unwrap();
            let rendered = serialize_proxy_definition(&parsed).unwrap();
            assert_eq!(parse_proxy_definition(&rendered).unwrap(), parsed);
        }
        let mut parsed = parse_proxy_definition(
            "http, old.example.test, 8080, mock-user, mock-pass, custom=keep",
        )
        .unwrap();
        parsed.server = Some("new.example.test".into());
        parsed.port = Some(8888);
        let rendered = serialize_proxy_definition(&parsed).unwrap();
        assert_eq!(
            rendered,
            "http, new.example.test, 8888, mock-user, mock-pass, custom=keep"
        );
    }

    #[test]
    fn quoted_comment_characters_survive_full_profile_parsing() {
        let definition = ProxyDefinition {
            protocol: "http".into(),
            server: Some("proxy.example.test".into()),
            port: Some(8080),
            positional: vec!["".into(), "mock#pass;word".into()],
            parameters: vec![("headers".into(), " X-Test: mock,value ".into())],
        };
        let body = serialize_proxy_definition(&definition).unwrap();
        let profile = parse_str(
            &format!("[Proxy]\nExample = {body}\n"),
            &ParseOptions::default(),
        )
        .unwrap();
        let entry = &profile.sections[0].entries[0];
        let Entry::Named { body, .. } = entry else {
            panic!("expected proxy entry")
        };
        assert_eq!(parse_proxy_definition(body).unwrap(), definition);
    }

    #[test]
    fn rejects_injection_and_ambiguous_layout_without_silently_dropping_fields() {
        let original = parse_proxy_definition("http, proxy.example.test, 8080").unwrap();
        let mut definition = original.clone();
        definition
            .parameters
            .push(("password".into(), "mock\n[Rule]\nFINAL,REJECT".into()));
        assert!(serialize_proxy_definition(&definition).is_err());
        definition = original.clone();
        definition.server = None;
        assert!(serialize_proxy_definition(&definition).is_err());
        definition = original.clone();
        definition.protocol = "wireguard".into();
        assert!(serialize_proxy_definition(&definition).is_err());
        definition = original;
        definition.port = None;
        definition.positional.push("443".into());
        assert!(serialize_proxy_definition(&definition).is_err());
    }
}
