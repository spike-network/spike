//! Structured editor fields over the same parsers used by HTTP inspection.

use super::body::{BodyDirection, BodyRewriteKind};
use super::rewrite::{HeaderAction, HeaderDirection, UrlRewriteKind};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RewriteFormDefinition {
    pub values: BTreeMap<String, String>,
    #[serde(default)]
    pub pairs: Vec<[String; 2]>,
    #[serde(default)]
    pub parameters: Vec<[String; 2]>,
}

#[derive(Serialize)]
pub struct RewriteFormField {
    pub key: &'static str,
    pub title: &'static str,
    pub kind: &'static str,
    pub choices: Vec<&'static str>,
    pub default_value: &'static str,
    pub visible_when: BTreeMap<&'static str, Vec<&'static str>>,
}

fn field(key: &'static str, title: &'static str) -> RewriteFormField {
    RewriteFormField {
        key,
        title,
        kind: "text",
        choices: Vec::new(),
        default_value: "",
        visible_when: BTreeMap::new(),
    }
}

fn choice(key: &'static str, title: &'static str, choices: &[&'static str]) -> RewriteFormField {
    RewriteFormField {
        kind: "choice",
        choices: choices.to_vec(),
        default_value: choices[0],
        ..field(key, title)
    }
}

fn when(
    mut field: RewriteFormField,
    key: &'static str,
    choices: &[&'static str],
) -> RewriteFormField {
    field.visible_when.insert(key, choices.to_vec());
    field
}

pub fn rewrite_form_schema(section: &str) -> Result<Vec<RewriteFormField>> {
    let pattern = || field("url_pattern", "URL Pattern");
    let direction = || choice("direction", "Direction", &["http-request", "http-response"]);
    Ok(match section {
        "IP Rewrite" => vec![
            field("destination", "Destination Address"),
            choice("action", "Action", &["reflect", "reject", "drop"]),
        ],
        "URL Rewrite" => vec![
            pattern(),
            choice("mode", "Rewrite Mode", &["header", "302", "307", "reject"]),
            when(
                field("replacement", "Replacement"),
                "mode",
                &["header", "302", "307"],
            ),
        ],
        "Header Rewrite" => vec![
            direction(),
            pattern(),
            choice(
                "action",
                "Header Action",
                &[
                    "header-add",
                    "header-del",
                    "header-replace",
                    "header-replace-regex",
                ],
            ),
            field("header", "Header Name"),
            when(
                field("replace_pattern", "Replacement Pattern"),
                "action",
                &["header-replace-regex"],
            ),
            when(
                field("value", "Header Value"),
                "action",
                &["header-add", "header-replace", "header-replace-regex"],
            ),
        ],
        "Body Rewrite" => {
            let mut modes = vec!["regex"];
            if cfg!(feature = "jq-rewrite") {
                modes.push("jq");
            }
            vec![
                direction(),
                pattern(),
                choice("mode", "Body Rewrite Mode", &modes),
                when(
                    RewriteFormField {
                        kind: "pairs",
                        ..field("pairs", "Replacements")
                    },
                    "mode",
                    &["regex"],
                ),
                when(field("expression", "JQ Expression"), "mode", &["jq"]),
            ]
        }
        "Map Local" => vec![
            pattern(),
            choice(
                "data-type",
                "Response Data Type",
                &["file", "text", "tiny-gif", "base64"],
            ),
            when(
                RewriteFormField {
                    kind: "file_or_url",
                    ..field("data", "Response Data")
                },
                "data-type",
                &["file", "text", "base64"],
            ),
            RewriteFormField {
                kind: "number",
                default_value: "200",
                ..field("status-code", "Status Code")
            },
            field("header", "Response Headers"),
            // Applies to remote file data; empty keeps the 24-hour default.
            when(
                RewriteFormField {
                    kind: "number",
                    ..field("update-interval", "Update Interval")
                },
                "data-type",
                &["file"],
            ),
        ],
        "Port Forwarding" => vec![
            field("listen", "Listen Address"),
            field("target", "Target Address"),
            RewriteFormField {
                kind: "policy",
                ..field("policy", "Policy")
            },
        ],
        _ => anyhow::bail!("unsupported rewrite editor section"),
    })
}

pub fn new_rewrite_form_definition(section: &str) -> Result<RewriteFormDefinition> {
    Ok(RewriteFormDefinition {
        values: rewrite_form_schema(section)?
            .into_iter()
            .filter(|field| field.kind != "pairs")
            .map(|field| (field.key.to_string(), field.default_value.to_string()))
            .collect(),
        pairs: Vec::new(),
        parameters: Vec::new(),
    })
}

pub fn parse_rewrite_form_definition(section: &str, body: &str) -> Result<RewriteFormDefinition> {
    super::editor::validate_rewrite_editor_body(section, body)?;
    let mut definition = new_rewrite_form_definition(section)?;
    let mut set = |key: &str, value: String| {
        definition.values.insert(key.into(), value);
    };
    match section {
        "IP Rewrite" => {
            let (destination, action) = body
                .split_once('=')
                .context("missing IP Rewrite assignment")?;
            set("destination", destination.trim().into());
            set("action", action.trim().to_ascii_lowercase());
        }
        "URL Rewrite" => {
            let rule = super::rewrite::parse_url_rewrite(body)?;
            set("url_pattern", rule.pattern.as_str().into());
            set("replacement", rule.replacement);
            set(
                "mode",
                match rule.kind {
                    UrlRewriteKind::Header => "header",
                    UrlRewriteKind::Redirect302 => "302",
                    UrlRewriteKind::Redirect307 => "307",
                    UrlRewriteKind::Reject => "reject",
                }
                .into(),
            );
        }
        "Header Rewrite" => {
            let rule = super::rewrite::parse_header_rewrite(body)?;
            set(
                "direction",
                match rule.direction {
                    HeaderDirection::Request => "http-request",
                    HeaderDirection::Response => "http-response",
                }
                .into(),
            );
            set("url_pattern", rule.url_pattern.as_str().into());
            match rule.action {
                HeaderAction::Add { name, value } => {
                    set("action", "header-add".into());
                    set("header", name);
                    set("value", value);
                }
                HeaderAction::Delete { name } => {
                    set("action", "header-del".into());
                    set("header", name);
                }
                HeaderAction::Replace { name, value } => {
                    set("action", "header-replace".into());
                    set("header", name);
                    set("value", value);
                }
                HeaderAction::ReplaceRegex {
                    name,
                    pattern,
                    template,
                } => {
                    set("action", "header-replace-regex".into());
                    set("header", name);
                    set("replace_pattern", pattern.as_str().into());
                    set("value", template);
                }
            }
        }
        "Body Rewrite" => {
            let rule = super::body::parse_body_rewrite(body)?;
            set(
                "direction",
                match rule.direction {
                    BodyDirection::Request => "http-request",
                    BodyDirection::Response => "http-response",
                }
                .into(),
            );
            set("url_pattern", rule.url_pattern.as_str().into());
            match rule.kind {
                BodyRewriteKind::Regex { replacements } => {
                    definition.pairs = replacements
                        .into_iter()
                        .map(|pair| [pair.pattern.as_str().into(), pair.replacement])
                        .collect();
                }
                #[cfg(feature = "jq-rewrite")]
                BodyRewriteKind::Jq { expression, .. } => {
                    set("mode", "jq".into());
                    set("expression", expression);
                }
            }
        }
        "Map Local" => {
            let tokens = super::map_local::tokenize_map_local(body);
            set("url_pattern", tokens[0].clone());
            for token in &tokens[1..] {
                let (key, value) = token
                    .split_once('=')
                    .context("Map Local parameter is missing '='")?;
                let normalized = key.to_ascii_lowercase();
                set(
                    &normalized,
                    if matches!(normalized.as_str(), "data" | "header" | "update-interval") {
                        super::map_local::unquote(value).into()
                    } else {
                        value.into()
                    },
                );
                definition.parameters.push([key.into(), value.into()]);
            }
        }
        "Port Forwarding" => {
            let rule = crate::profile::parse_port_forwarding_definition(body)?;
            set("listen", rule.listen.to_string());
            set(
                "target",
                body.split_whitespace()
                    .nth(1)
                    .context("missing target address")?
                    .into(),
            );
            set("policy", rule.policy.unwrap_or_default());
        }
        _ => unreachable!(),
    }
    Ok(definition)
}

fn quote_map_token(value: &str) -> String {
    if value.chars().any(char::is_whitespace) || value.contains('"') {
        format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        value.to_string()
    }
}

pub fn serialize_rewrite_form_definition(
    section: &str,
    definition: &RewriteFormDefinition,
) -> Result<String> {
    let schema = rewrite_form_schema(section)?;
    ensure!(
        section == "Map Local" || definition.parameters.is_empty(),
        "parameters are only supported by Map Local forms"
    );
    ensure!(
        section == "Body Rewrite" || definition.pairs.is_empty(),
        "replacement pairs are only supported by Body Rewrite forms"
    );
    ensure!(
        definition.values.keys().all(|key| schema
            .iter()
            .any(|field| field.key == key && field.kind != "pairs")),
        "unknown rewrite form field"
    );
    let value = |key: &str| definition.values.get(key).map(String::as_str).unwrap_or("");
    for field in &schema {
        if field.kind == "choice" {
            ensure!(
                field.choices.contains(&value(field.key)),
                "invalid choice for {}",
                field.key
            );
        }
    }
    let body = match section {
        "IP Rewrite" => format!("{} = {}", value("destination"), value("action")),
        "URL Rewrite" => format!(
            "{} {} {}",
            value("url_pattern"),
            if value("mode") == "reject" && value("replacement").is_empty() {
                "_"
            } else {
                value("replacement")
            },
            value("mode")
        ),
        "Header Rewrite" => {
            let mut parts = vec![
                value("direction"),
                value("url_pattern"),
                value("action"),
                value("header"),
            ];
            if value("action") == "header-replace-regex" {
                parts.push(value("replace_pattern"));
            }
            if value("action") != "header-del" {
                parts.push(value("value"));
            }
            parts.join(" ")
        }
        "Body Rewrite" => {
            let quote = super::body::quote_body_token;
            if value("mode") == "jq" {
                format!(
                    "{}-jq {} {}",
                    value("direction"),
                    quote(value("url_pattern")),
                    quote(value("expression"))
                )
            } else {
                // An empty pattern would match at every position of the body.
                ensure!(
                    definition.pairs.iter().all(|pair| !pair[0].is_empty()),
                    "replacement pattern cannot be empty"
                );
                let pairs = definition
                    .pairs
                    .iter()
                    .flat_map(|pair| pair.iter().map(|token| quote(token)))
                    .collect::<Vec<_>>()
                    .join(" ");
                format!(
                    "{} {} {}",
                    value("direction"),
                    quote(value("url_pattern")),
                    pairs
                )
            }
        }
        "Map Local" => {
            let mut parameters = definition.parameters.clone();
            for field in schema.iter().filter(|field| field.key != "url_pattern") {
                let previous = parameters
                    .iter()
                    .rev()
                    .find(|pair| pair[0].eq_ignore_ascii_case(field.key))
                    .map(|pair| {
                        if matches!(field.key, "data" | "header" | "update-interval") {
                            super::map_local::unquote(&pair[1])
                        } else {
                            pair[1].as_str()
                        }
                    })
                    .unwrap_or(field.default_value);
                if previous == value(field.key) {
                    continue;
                }
                // An emptied interval returns to the default instead of writing
                // an invalid `update-interval=`.
                if field.key == "update-interval" && value(field.key).is_empty() {
                    parameters.retain(|pair| !pair[0].eq_ignore_ascii_case(field.key));
                    continue;
                }
                if let Some(pair) = parameters
                    .iter_mut()
                    .rev()
                    .find(|pair| pair[0].eq_ignore_ascii_case(field.key))
                {
                    pair[1] = value(field.key).into();
                } else {
                    parameters.push([field.key.into(), value(field.key).into()]);
                }
            }
            format!(
                "{} {}",
                quote_map_token(value("url_pattern")),
                parameters
                    .iter()
                    .map(|pair| format!("{}={}", pair[0], quote_map_token(&pair[1])))
                    .collect::<Vec<_>>()
                    .join(" ")
            )
            .trim_end()
            .into()
        }
        "Port Forwarding" => format!(
            "{} {}{}",
            value("listen"),
            value("target"),
            if value("policy").is_empty() {
                String::new()
            } else {
                format!(" policy={}", value("policy"))
            }
        ),
        _ => unreachable!(),
    };
    ensure!(
        !body.contains(['\r', '\n', '\0']),
        "rewrite fields must be single-line text"
    );
    let parsed = parse_rewrite_form_definition(section, &body)?;
    for field in schema.iter().filter(|field| {
        field.kind != "pairs"
            && field
                .visible_when
                .iter()
                .all(|(key, choices)| choices.contains(&value(key)))
    }) {
        let parsed_value = parsed
            .values
            .get(field.key)
            .map(String::as_str)
            .unwrap_or("");
        let same = if section == "Port Forwarding" && field.key == "listen" {
            parsed_value.parse::<std::net::SocketAddr>().ok()
                == value(field.key).parse::<std::net::SocketAddr>().ok()
        } else {
            parsed_value == value(field.key)
        };
        ensure!(
            same,
            "{} cannot be represented without changing its meaning",
            field.key
        );
    }
    if section == "Body Rewrite" && value("mode") == "regex" {
        ensure!(
            parsed.pairs == definition.pairs,
            "replacement pairs cannot be represented without changing their meaning"
        );
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_round_trip_runtime_modes_and_ordered_parameters() {
        for (section, body) in [
            ("IP Rewrite", "192.0.2.1 = reflect"),
            ("IP Rewrite", "2001:db8::/32 = reject"),
            (
                "URL Rewrite",
                "^https://example.test https://other.example.test",
            ),
            ("URL Rewrite", "^https://example.test _ reject"),
            ("Header Rewrite", "^https://example.test header-del Cookie"),
            (
                "Header Rewrite",
                "http-response ^https://example.test header-replace-regex Server old new value",
            ),
            (
                "Body Rewrite",
                "http-response ^https://example.test a b c d",
            ),
            (
                "Map Local",
                r#"^https://example\.test data-type=text data="{\"a\":1}" status-code=201 status-code=503 header="X-Mock:yes|Content-Type:application/json""#,
            ),
            ("Map Local", "^https://example.test data-type=tiny-gif"),
            (
                "Map Local",
                r#"^https://example.test data-type=file data="https://mock.example.test/a.json" update-interval=-1"#,
            ),
            (
                "Port Forwarding",
                "[::1]:12345 [2001:db8::1]:443 policy=Mock",
            ),
        ] {
            let definition = parse_rewrite_form_definition(section, body).unwrap();
            let encoded = serialize_rewrite_form_definition(section, &definition).unwrap();
            let parsed = parse_rewrite_form_definition(section, &encoded).unwrap();
            assert_eq!(definition.values, parsed.values);
            assert_eq!(definition.pairs, parsed.pairs);
            assert_eq!(definition.parameters, parsed.parameters);
        }
    }

    #[test]
    fn rejects_field_injection_and_unrepresentable_token_boundaries() {
        let mut definition =
            parse_rewrite_form_definition("URL Rewrite", "^https://example.test _ reject").unwrap();
        definition
            .values
            .insert("url_pattern".into(), "pattern with spaces".into());
        assert!(serialize_rewrite_form_definition("URL Rewrite", &definition).is_err());
        definition
            .values
            .insert("url_pattern".into(), "^https://example.test\n[Rule]".into());
        assert!(serialize_rewrite_form_definition("URL Rewrite", &definition).is_err());
        definition
            .values
            .insert("url_pattern".into(), "^https://example.test".into());
        definition
            .parameters
            .push(["data".into(), "ignored".into()]);
        assert!(serialize_rewrite_form_definition("URL Rewrite", &definition).is_err());
        definition.parameters.clear();
        definition.pairs.push(["a".into(), "b".into()]);
        assert!(serialize_rewrite_form_definition("URL Rewrite", &definition).is_err());
        let mut definition = parse_rewrite_form_definition(
            "Body Rewrite",
            "http-response ^https://example.test a b",
        )
        .unwrap();
        definition.pairs[0][1] = "two words".into();
        let encoded = serialize_rewrite_form_definition("Body Rewrite", &definition).unwrap();
        assert_eq!(
            encoded,
            r#"http-response ^https://example.test a "two words""#
        );
        assert_eq!(
            parse_rewrite_form_definition("Body Rewrite", &encoded)
                .unwrap()
                .pairs,
            definition.pairs
        );
        definition.pairs.push(["".into(), "".into()]);
        let error = serialize_rewrite_form_definition("Body Rewrite", &definition).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("replacement pattern cannot be empty")
        );
        definition.pairs[1] = ["b".into(), "".into()];
        let encoded = serialize_rewrite_form_definition("Body Rewrite", &definition).unwrap();
        assert!(encoded.ends_with(r#" b """#));
        let mut definition = parse_rewrite_form_definition(
            "Map Local",
            "^https://example.test data-type=text data=old data=last",
        )
        .unwrap();
        definition.values.insert("data".into(), "new value".into());
        let encoded = serialize_rewrite_form_definition("Map Local", &definition).unwrap();
        let parsed = parse_rewrite_form_definition("Map Local", &encoded).unwrap();
        assert_eq!(parsed.parameters[1], ["data", "old"]);
        assert_eq!(parsed.values["data"], "new value");
    }

    #[test]
    fn map_local_update_interval_is_a_form_field_and_survives_saves() {
        let mut definition = parse_rewrite_form_definition(
            "Map Local",
            "^https://example.test data-type=file data=https://mock.example.test/a.json",
        )
        .unwrap();
        assert_eq!(definition.values["update-interval"], "");
        assert_eq!(
            serialize_rewrite_form_definition("Map Local", &definition).unwrap(),
            "^https://example.test data-type=file data=https://mock.example.test/a.json"
        );
        definition
            .values
            .insert("update-interval".into(), "3600".into());
        let encoded = serialize_rewrite_form_definition("Map Local", &definition).unwrap();
        assert_eq!(
            encoded,
            "^https://example.test data-type=file data=https://mock.example.test/a.json update-interval=3600"
        );
        let mut parsed = parse_rewrite_form_definition("Map Local", &encoded).unwrap();
        assert_eq!(parsed.values["update-interval"], "3600");
        parsed.values.insert("status-code".into(), "201".into());
        let saved = serialize_rewrite_form_definition("Map Local", &parsed).unwrap();
        assert!(saved.contains("update-interval=3600"), "{saved}");
        // Emptying the field drops every declaration and restores the default.
        let mut cleared =
            parse_rewrite_form_definition("Map Local", &format!("{saved} UPDATE-INTERVAL=\"-1\""))
                .unwrap();
        assert_eq!(cleared.values["update-interval"], "-1");
        cleared
            .values
            .insert("update-interval".into(), String::new());
        let restored = serialize_rewrite_form_definition("Map Local", &cleared).unwrap();
        assert!(
            !restored.to_ascii_lowercase().contains("update-interval"),
            "{restored}"
        );
        assert!(restored.contains("status-code=201"), "{restored}");
        definition
            .values
            .insert("update-interval".into(), "soon".into());
        assert!(serialize_rewrite_form_definition("Map Local", &definition).is_err());
    }

    #[cfg(feature = "jq-rewrite")]
    #[test]
    fn jq_forms_preserve_expression_without_evaluating_it() {
        let body = r#"http-response-jq ^https://example.test ".items |= map(. + {mock: \"a b\"})""#;
        let definition = parse_rewrite_form_definition("Body Rewrite", body).unwrap();
        assert_eq!(definition.values["mode"], "jq");
        assert_eq!(
            definition.values["expression"],
            r#".items |= map(. + {mock: "a b"})"#
        );
        assert_eq!(
            serialize_rewrite_form_definition("Body Rewrite", &definition).unwrap(),
            body
        );
        let quoted = "http-response-jq ^https://example.test '.items |= map(. + {mock: true})'";
        let definition = parse_rewrite_form_definition("Body Rewrite", quoted).unwrap();
        assert_eq!(
            definition.values["expression"],
            ".items |= map(. + {mock: true})"
        );
    }
}
