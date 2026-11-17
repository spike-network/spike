//! Source-only per-network settings; no network-change overrides are applied.

use super::{RewriteProfileEntry, RewriteProfileMutation};
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsidSettingDefinition {
    pub expression: String,
    pub parameters: Vec<(String, String)>,
}

impl std::fmt::Debug for SsidSettingDefinition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsidSettingDefinition")
            .field("expression_bytes", &self.expression.len())
            .field("parameters", &self.parameters.len())
            .finish()
    }
}

#[derive(Serialize)]
pub struct SsidSettingEditorField {
    pub key: &'static str,
    pub kind: &'static str,
    pub platform: &'static str,
    pub choices: Option<&'static [&'static str]>,
}

pub fn ssid_setting_editor_fields() -> Vec<SsidSettingEditorField> {
    vec![
        SsidSettingEditorField {
            key: "expression",
            kind: "string",
            platform: "all",
            choices: None,
        },
        SsidSettingEditorField {
            key: "suspend",
            kind: "bool",
            platform: "all",
            choices: Some(&["true", "false"]),
        },
        SsidSettingEditorField {
            key: "cellular-mode",
            kind: "bool",
            platform: "macos",
            choices: Some(&["true", "false"]),
        },
        SsidSettingEditorField {
            key: "cellular-fallback",
            kind: "enum",
            platform: "ios",
            choices: Some(&["default", "off", "wifi-assist", "hybrid"]),
        },
        SsidSettingEditorField {
            key: "tfo-behaviour",
            kind: "enum",
            platform: "all",
            choices: Some(&["auto", "force-enabled", "force-disabled"]),
        },
        SsidSettingEditorField {
            key: "dns-server",
            kind: "string",
            platform: "all",
            choices: None,
        },
        SsidSettingEditorField {
            key: "encrypted-dns-server",
            kind: "string",
            platform: "all",
            choices: None,
        },
    ]
}

fn key_value(token: &str) -> Option<(&str, &str)> {
    let (key, value) = token.split_once('=')?;
    let key = key.trim();
    (!key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')))
    .then_some((key, value.trim()))
}

fn split_expression(body: &str) -> Result<(&str, &str), String> {
    let mut quote = None;
    let mut escaped = false;
    for (offset, ch) in body.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if let Some(delimiter) = quote {
            if ch == '\\' && delimiter == '"' {
                escaped = true;
            } else if ch == delimiter {
                quote = None;
            }
        } else if offset == 0 && matches!(ch, '\'' | '"') {
            quote = Some(ch);
        } else if ch.is_ascii_whitespace() {
            let parameters = body[offset..].trim();
            if !parameters.is_empty() {
                return Ok((&body[..offset], parameters));
            }
            break;
        }
    }
    Err("Subnet setting requires a network expression and parameters".into())
}

fn validate_parameter(key: &str, value: &str) -> Result<(), String> {
    let decoded = super::rule_schema::unquote_token(value);
    let valid = match key.to_ascii_lowercase().as_str() {
        "suspend" | "cellular-mode" => matches!(decoded.as_str(), "true" | "false"),
        "cellular-fallback" => matches!(
            decoded.as_str(),
            "default" | "off" | "wifi-assist" | "hybrid"
        ),
        "tfo-behaviour" => matches!(
            decoded.as_str(),
            "auto" | "force-enabled" | "force-disabled"
        ),
        "dns-server" => super::rule_schema::split_rule_csv(value).is_ok_and(|tokens| {
            tokens.into_iter().all(|token| {
                let value = super::rule_schema::unquote_token(token);
                value == "system" || value.parse::<std::net::IpAddr>().is_ok()
            })
        }),
        "encrypted-dns-server" if decoded == "off" => true,
        "encrypted-dns-server" => super::rule_schema::split_rule_csv(value).is_ok_and(|tokens| {
            tokens.into_iter().all(|token| {
                url::Url::parse(&super::rule_schema::unquote_token(token)).is_ok_and(|url| {
                    matches!(url.scheme(), "https" | "h3" | "quic" | "tls" | "tcp")
                        && url.host_str().is_some()
                        && (url.scheme() != "tcp"
                            || (matches!(url.path(), "" | "/")
                                && url.query().is_none()
                                && url.fragment().is_none()))
                })
            })
        }),
        _ => true,
    };
    if valid {
        Ok(())
    } else {
        Err("Invalid subnet setting parameter".into())
    }
}

pub fn parse_ssid_setting_definition(body: &str) -> Result<SsidSettingDefinition, String> {
    if body.is_empty() || body.trim() != body || body.contains(['\r', '\n', '\0']) {
        return Err("Invalid subnet setting declaration".into());
    }
    let (expression, fields) = split_expression(body)?;
    let expression = super::rule_schema::unquote_token(expression);
    if !super::group_schema::valid_subnet_expression(&expression)
        && expression.parse::<std::net::IpAddr>().is_err()
        && super::normalize_mac_address(&expression).is_none()
    {
        return Err("Invalid subnet setting network expression".into());
    }
    let mut parameters: Vec<(String, String)> = Vec::new();
    for token in super::rule_schema::split_rule_csv(fields)
        .map_err(|_| "Invalid subnet setting parameters")?
    {
        if let Some((key, value)) = key_value(token) {
            parameters.push((key.to_string(), value.to_string()));
        } else if let Some((_, value)) = parameters.last_mut() {
            value.push_str(", ");
            value.push_str(token);
        } else {
            return Err("Invalid subnet setting parameters".into());
        }
    }
    for (key, value) in &parameters {
        validate_parameter(key, value)?;
    }
    Ok(SsidSettingDefinition {
        expression,
        parameters,
    })
}

pub fn serialize_ssid_setting_definition(
    definition: &SsidSettingDefinition,
) -> Result<String, String> {
    if definition.expression.contains(['\r', '\n', '\0']) || definition.parameters.is_empty() {
        return Err("Invalid subnet setting declaration".into());
    }
    let encoded = super::editor::encode_token(&definition.expression)
        .map_err(|_| "Invalid subnet setting network expression")?;
    let expression = if encoded == definition.expression && encoded.chars().any(char::is_whitespace)
    {
        format!("\"{encoded}\"")
    } else {
        encoded
    };
    let mut fields = Vec::new();
    for (key, value) in &definition.parameters {
        if value.contains(['\r', '\n', '\0']) || key_value(&format!("{key}={value}")).is_none() {
            return Err("Invalid subnet setting parameter".into());
        }
        fields.push(format!("{key}={value}"));
    }
    let body = format!("{expression} {}", fields.join(", "));
    if parse_ssid_setting_definition(&body)? != *definition {
        return Err("Subnet setting fields cannot be represented safely".into());
    }
    let entries = super::rewrite_editor::ordered_profile_entries(
        &format!("[SSID Setting]\n{body}\n"),
        "SSID Setting",
    )?;
    if entries.len() != 1 || entries[0].body != body || entries[0].requirement.is_some() {
        return Err("Subnet setting fields cannot introduce annotations".into());
    }
    Ok(body)
}

#[derive(Serialize)]
pub struct SsidSettingProfileEntry {
    #[serde(flatten)]
    pub declaration: RewriteProfileEntry,
    pub definition: Option<SsidSettingDefinition>,
    pub error: Option<String>,
}

pub fn ssid_setting_profile_entries(source: &str) -> Result<Vec<SsidSettingProfileEntry>, String> {
    super::rewrite_editor::ordered_profile_entries(source, "SSID Setting")?
        .into_iter()
        .map(|declaration| {
            let (definition, error) = match parse_ssid_setting_definition(&declaration.body) {
                Ok(definition) => (Some(definition), None),
                Err(error) => (None, Some(error)),
            };
            Ok(SsidSettingProfileEntry {
                declaration,
                definition,
                error,
            })
        })
        .collect()
}

pub fn validate_ssid_setting_source_edit(original: &str, source: &str) -> Result<(), String> {
    super::validate_profile_source_edit(original, source)?;
    let mut previous = std::collections::BTreeMap::<String, usize>::new();
    for entry in ssid_setting_profile_entries(original)? {
        if entry.error.is_some() {
            *previous.entry(entry.declaration.body).or_default() += 1;
        }
    }
    for entry in ssid_setting_profile_entries(source)? {
        if entry.error.is_some() {
            let remaining = previous.entry(entry.declaration.body).or_default();
            if *remaining == 0 {
                return Err("Invalid subnet setting declaration".into());
            }
            *remaining -= 1;
        }
    }
    Ok(())
}

pub fn edit_ssid_setting_profile_entry(
    source: &str,
    mutation: &RewriteProfileMutation,
) -> Result<String, String> {
    match mutation {
        RewriteProfileMutation::Add { body, .. }
        | RewriteProfileMutation::Update { body, .. }
        | RewriteProfileMutation::Duplicate {
            body: Some(body), ..
        } => {
            parse_ssid_setting_definition(body)?;
        }
        _ => {}
    }
    let updated =
        super::rewrite_editor::edit_ordered_profile_entry(source, "SSID Setting", mutation)?;
    validate_ssid_setting_source_edit(source, &updated)?;
    Ok(updated)
}

#[derive(Serialize)]
pub struct SsidSettingFormValue {
    pub key: String,
    pub index: Option<usize>,
    pub value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SsidSettingFormChange {
    pub key: String,
    pub index: Option<usize>,
    pub expected_value: String,
    pub value: Option<String>,
}

pub fn ssid_setting_form_values(definition: &SsidSettingDefinition) -> Vec<SsidSettingFormValue> {
    let mut values = vec![SsidSettingFormValue {
        key: "expression".into(),
        index: None,
        value: definition.expression.clone(),
    }];
    for field in ssid_setting_editor_fields()
        .into_iter()
        .filter(|field| field.key != "expression")
    {
        let mut present = false;
        for (index, (key, value)) in definition.parameters.iter().enumerate() {
            if key.eq_ignore_ascii_case(field.key) {
                values.push(SsidSettingFormValue {
                    key: field.key.into(),
                    index: Some(index),
                    value: value.clone(),
                });
                present = true;
            }
        }
        if !present {
            values.push(SsidSettingFormValue {
                key: field.key.into(),
                index: None,
                value: String::new(),
            });
        }
    }
    values
}

pub fn update_ssid_setting_form_values(
    definition: &SsidSettingDefinition,
    changes: &[SsidSettingFormChange],
) -> Result<SsidSettingDefinition, String> {
    let mut result = definition.clone();
    let mut indexes = std::collections::BTreeSet::new();
    let mut absent = std::collections::BTreeSet::new();
    let fields = ssid_setting_editor_fields();
    for change in changes {
        if !fields.iter().any(|field| field.key == change.key) {
            return Err("Unknown subnet setting field".into());
        }
        if change.key == "expression" {
            if change.index.is_some()
                || change.expected_value != definition.expression
                || !absent.insert(change.key.clone())
            {
                return Err("Invalid or stale subnet setting field edit".into());
            }
            result.expression = change
                .value
                .clone()
                .ok_or("Subnet setting requires a network expression")?;
        } else if let Some(index) = change.index {
            if !indexes.insert(index)
                || !definition
                    .parameters
                    .get(index)
                    .is_some_and(|(key, value)| {
                        key.eq_ignore_ascii_case(&change.key) && value == &change.expected_value
                    })
            {
                return Err("Invalid or stale subnet setting field edit".into());
            }
        } else if !absent.insert(change.key.clone())
            || !change.expected_value.is_empty()
            || definition
                .parameters
                .iter()
                .any(|(key, _)| key.eq_ignore_ascii_case(&change.key))
        {
            return Err("Invalid or stale subnet setting field edit".into());
        }
    }
    for index in indexes.into_iter().rev() {
        let change = changes
            .iter()
            .find(|change| change.index == Some(index))
            .ok_or("Invalid subnet setting field edit")?;
        if let Some(value) = &change.value {
            result.parameters[index].1 = value.clone();
        } else {
            result.parameters.remove(index);
        }
    }
    for change in changes
        .iter()
        .filter(|change| change.index.is_none() && change.key != "expression")
    {
        if let Some(value) = &change.value {
            result.parameters.push((change.key.clone(), value.clone()));
        }
    }
    serialize_ssid_setting_definition(&result)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_fields_preserve_lists_duplicates_unknown_values_and_platform_options() {
        let body = "\"SSID:Mock Network\" suspend=true, dns-server=192.0.2.53, system, encrypted-dns-server=https://dns.example.test/query?mock=value, tls://dns.example.test, future=retained, suspend=false";
        let definition = parse_ssid_setting_definition(body).unwrap();
        assert_eq!(definition.expression, "SSID:Mock Network");
        let encoded = serialize_ssid_setting_definition(&definition).unwrap();
        assert_eq!(parse_ssid_setting_definition(&encoded).unwrap(), definition);
        let rows = ssid_setting_form_values(&definition);
        assert_eq!(rows.iter().filter(|row| row.key == "suspend").count(), 2);
        let row = rows.iter().find(|row| row.key == "dns-server").unwrap();
        let changed = update_ssid_setting_form_values(
            &definition,
            &[SsidSettingFormChange {
                key: row.key.clone(),
                index: row.index,
                expected_value: row.value.clone(),
                value: Some("system".into()),
            }],
        )
        .unwrap();
        assert!(
            changed
                .parameters
                .contains(&("future".into(), "retained".into()))
        );
        assert_eq!(
            changed
                .parameters
                .iter()
                .filter(|(key, _)| key == "suspend")
                .count(),
            2
        );
        assert_eq!(
            ssid_setting_editor_fields()
                .iter()
                .find(|field| field.key == "cellular-fallback")
                .unwrap()
                .platform,
            "ios"
        );
    }

    #[test]
    fn source_mutations_preserve_annotations_and_reject_include_crossing() {
        let source = "# keep\r\n[SSID Setting]\r\nSSID:Mock suspend=true #!MACOS-ONLY # note\r\n#!include Extra.dconf\r\nTYPE:WIRED cellular-mode=false\r\n[Rule]\r\nFINAL,DIRECT";
        let row = ssid_setting_profile_entries(source)
            .unwrap()
            .remove(0)
            .declaration;
        let update = RewriteProfileMutation::Update {
            line: row.line,
            expected_raw_line: row.raw_line.clone(),
            body: "SSID:Mock suspend=false".into(),
            comment: None,
        };
        assert_eq!(
            edit_ssid_setting_profile_entry(source, &update).unwrap(),
            source.replace("suspend=true", "suspend=false")
        );
        assert!(
            edit_ssid_setting_profile_entry(
                source,
                &RewriteProfileMutation::Move {
                    line: row.line,
                    expected_raw_line: row.raw_line.clone(),
                    direction: 1
                }
            )
            .is_err()
        );
        assert!(
            edit_ssid_setting_profile_entry(
                source,
                &RewriteProfileMutation::Delete {
                    line: row.line,
                    expected_raw_line: "stale".into()
                }
            )
            .is_err()
        );
        let duplicate = edit_ssid_setting_profile_entry(
            source,
            &RewriteProfileMutation::Duplicate {
                line: row.line,
                expected_raw_line: row.raw_line.clone(),
                body: None,
                comment: None,
            },
        )
        .unwrap();
        assert_eq!(duplicate.matches("#!MACOS-ONLY # note").count(), 2);
        assert!(
            edit_ssid_setting_profile_entry(
                &format!("#!MANAGED-CONFIG https://profiles.example.test/profile\n{source}"),
                &update
            )
            .is_err()
        );
        assert_eq!(
            super::super::classify_section("SSID Setting"),
            super::super::SectionKind::Ordered
        );
    }

    #[test]
    fn invalid_fields_fail_without_echoing_private_values_and_old_rows_can_be_removed() {
        for body in [
            "ROUTER:mock-secret suspend=true",
            "TYPE:UNKNOWN suspend=true",
            "SSID:Mock suspend=mock-secret",
            "SSID:Mock dns-server=mock-secret",
            "SSID:Mock encrypted-dns-server=http://mock-secret.example.test",
            "SSID:Mock tfo-behaviour=mock-secret",
            "SSID:Mock cellular-fallback=mock-secret",
        ] {
            let error = parse_ssid_setting_definition(body).unwrap_err();
            assert!(!error.contains("mock-secret"));
        }
        let source = "[SSID Setting]\ninvalid\nSSID:Mock suspend=true\n";
        let row = ssid_setting_profile_entries(source).unwrap().remove(0);
        assert!(row.error.is_some());
        assert!(validate_ssid_setting_source_edit(source, source).is_ok());
        assert!(
            validate_ssid_setting_source_edit(
                source,
                "[SSID Setting]\nSSID:Mock suspend=true\ninvalid\n"
            )
            .is_ok()
        );
        assert!(
            edit_ssid_setting_profile_entry(
                source,
                &RewriteProfileMutation::Duplicate {
                    line: row.declaration.line,
                    expected_raw_line: row.declaration.raw_line.clone(),
                    body: None,
                    comment: None,
                }
            )
            .is_err()
        );
        assert_eq!(
            edit_ssid_setting_profile_entry(
                source,
                &RewriteProfileMutation::Delete {
                    line: row.declaration.line,
                    expected_raw_line: row.declaration.raw_line
                }
            )
            .unwrap(),
            "[SSID Setting]\nSSID:Mock suspend=true\n"
        );
    }
}
