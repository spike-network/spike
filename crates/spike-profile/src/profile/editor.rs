//! Lossless structural proxy editing shared by native clients.

use super::{Entry, ParseOptions, ProxyLayout, lookup_proxy_type, parse_proxy_body, parse_str};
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProxyProfileEntry {
    pub line: usize,
    pub name: String,
    pub body: String,
    pub raw_line: String,
    pub requirement: Option<String>,
    pub definition: Option<ProxyDefinition>,
    pub error: Option<String>,
}

/// Read only declarations in this source. Includes are retained, never opened.
pub fn proxy_profile_entries(source: &str) -> Result<Vec<ProxyProfileEntry>, String> {
    let profile = parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|error| error.to_string())?;
    let lines: Vec<_> = source.split_inclusive('\n').collect();
    let mut entries = Vec::new();
    for section in profile
        .sections
        .iter()
        .filter(|section| section.name == "Proxy")
    {
        for entry in &section.entries {
            if let Entry::Named {
                name,
                body,
                requirement,
                line,
                ..
            } = entry
            {
                let parsed = parse_proxy_definition(body);
                let (definition, error) = match parsed {
                    Ok(definition) => (Some(definition), None),
                    Err(error) => (None, Some(error)),
                };
                entries.push(ProxyProfileEntry {
                    line: *line,
                    name: name.clone(),
                    body: body.clone(),
                    raw_line: lines
                        .get(line - 1)
                        .ok_or("proxy source line is missing")?
                        .to_string(),
                    requirement: requirement.clone(),
                    definition,
                    error,
                });
            }
        }
    }
    Ok(entries)
}

/// Replace one declaration while preserving its name, annotations and line ending.
/// The raw-line precondition prevents overwriting an edit made outside the editor.
pub fn update_proxy_profile_entry(
    source: &str,
    line: usize,
    expected_raw_line: &str,
    definition: &ProxyDefinition,
) -> Result<String, String> {
    let entries = proxy_profile_entries(source)?;
    let selected = entries
        .iter()
        .find(|entry| entry.line == line)
        .ok_or("proxy declaration moved or was removed; reopen the editor")?;
    if selected.raw_line != expected_raw_line {
        return Err("proxy declaration changed outside the editor; reopen the editor".into());
    }
    if selected.definition.as_ref() == Some(definition) {
        return Ok(source.to_string());
    }
    let body = serialize_proxy_definition(definition)?;
    let offset: usize = source
        .split_inclusive('\n')
        .take(line - 1)
        .map(str::len)
        .sum();
    // A short body may also occur in the name or an annotation. Reparse each
    // candidate to prove that only the selected definition changed meaning.
    for (start, _) in selected.raw_line.match_indices(&selected.body) {
        let mut candidate = source.to_string();
        candidate.replace_range(offset + start..offset + start + selected.body.len(), &body);
        let Ok(updated) = proxy_profile_entries(&candidate) else {
            continue;
        };
        if updated.len() == entries.len()
            && updated.iter().zip(&entries).all(|(new, old)| {
                if old.line == line {
                    new.line == old.line
                        && new.name == old.name
                        && new.requirement == old.requirement
                        && new.definition.as_ref() == Some(definition)
                } else {
                    new == old
                }
            })
        {
            return Ok(candidate);
        }
    }
    Err("proxy source cannot be edited without changing its annotations".into())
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
    fn source_edit_preserves_conditional_duplicates_comments_and_crlf() {
        let source = "# note\r\n[Proxy]\r\n  Example = http, proxy.example.test, 8080 # keep me\r\nExample = http, other.example.test, 8080 #!MACOS-ONLY\r\n#!REQUIREMENT CORE_VERSION>=22 Conditional = direct\r\n[Rule]\r\nFINAL,Example\r\n";
        let entries = proxy_profile_entries(source).unwrap();
        assert_eq!(entries.len(), 3);
        let mut definition = entries[1].definition.clone().unwrap();
        definition.port = Some(8888);
        let updated =
            update_proxy_profile_entry(source, entries[1].line, &entries[1].raw_line, &definition)
                .unwrap();
        assert_eq!(
            updated,
            source.replace("other.example.test, 8080", "other.example.test, 8888")
        );
        let mut conditional = entries[2].definition.clone().unwrap();
        conditional
            .parameters
            .push(("interface".into(), "en0".into()));
        let updated =
            update_proxy_profile_entry(source, entries[2].line, &entries[2].raw_line, &conditional)
                .unwrap();
        assert_eq!(
            updated,
            source.replace(
                "Conditional = direct",
                "Conditional = direct, interface=en0"
            )
        );
    }

    #[test]
    fn source_edit_ignores_includes_and_rejects_conflicts() {
        let source =
            "[Proxy]\n#!include /missing/mock.conf\nExample = direct\n[Rule]\nFINAL,Example\n";
        let entries = proxy_profile_entries(source).unwrap();
        assert_eq!(entries.len(), 1);
        let mut definition = entries[0].definition.clone().unwrap();
        definition
            .parameters
            .push(("interface".into(), "en0".into()));
        assert!(
            update_proxy_profile_entry(source, entries[0].line, "Example = reject\n", &definition)
                .is_err()
        );
        let changed = source.replace("Example = direct", "Example = reject");
        assert!(
            update_proxy_profile_entry(
                &changed,
                entries[0].line,
                &entries[0].raw_line,
                &definition
            )
            .is_err()
        );
    }

    #[test]
    fn source_edit_does_not_replace_a_short_body_inside_the_name() {
        let source = "[Proxy]\ndirect-node = direct # direct note";
        let entry = proxy_profile_entries(source).unwrap().remove(0);
        let mut definition = entry.definition.unwrap();
        definition.protocol = "reject".into();
        assert_eq!(
            update_proxy_profile_entry(source, entry.line, &entry.raw_line, &definition).unwrap(),
            "[Proxy]\ndirect-node = reject # direct note"
        );
    }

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
