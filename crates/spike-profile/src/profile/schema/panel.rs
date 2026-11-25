//! Static panel content and optional on-demand script declarations.

use crate::profile::{Diagnostic, Entry, Profile, Severity};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PanelStyle {
    Good,
    Info,
    Alert,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanelContent {
    pub title: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub style: Option<PanelStyle>,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default, alias = "icon-color")]
    pub icon_color: Option<String>,
}

impl PanelContent {
    pub fn validate(&self) -> Result<(), String> {
        if let Some(color) = &self.icon_color {
            let hex = color.strip_prefix('#').unwrap_or(color);
            if !matches!(hex.len(), 3 | 6 | 8) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("panel icon-color must be a HEX color".into());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PanelDefinition {
    pub name: String,
    pub content: PanelContent,
    pub script_name: Option<String>,
    pub update_interval: Option<u64>,
}

impl PanelDefinition {
    pub fn parse(name: &str, body: &str) -> Result<Self, String> {
        if name.trim().is_empty() {
            return Err("panel name is required".into());
        }
        let mut definition = Self {
            name: name.into(),
            content: PanelContent {
                title: name.into(),
                content: String::new(),
                style: None,
                icon: None,
                icon_color: None,
            },
            script_name: None,
            update_interval: None,
        };
        for token in crate::profile::rule_schema::split_rule_csv(body)? {
            let (key, raw) = token
                .split_once('=')
                .ok_or("panel parameters must be key=value")?;
            let value = panel_text(raw);
            match key.trim().to_ascii_lowercase().as_str() {
                "title" => definition.content.title = value,
                "content" => definition.content.content = value,
                "style" => {
                    definition.content.style = Some(match value.to_ascii_lowercase().as_str() {
                        "good" => PanelStyle::Good,
                        "info" => PanelStyle::Info,
                        "alert" => PanelStyle::Alert,
                        "error" => PanelStyle::Error,
                        _ => return Err("panel style must be good, info, alert or error".into()),
                    });
                }
                "icon" => definition.content.icon = Some(value),
                "icon-color" => definition.content.icon_color = Some(value),
                "script-name" => {
                    if value.trim().is_empty() {
                        return Err("panel script-name must not be empty".into());
                    }
                    definition.script_name = Some(value);
                }
                "update-interval" => {
                    definition.update_interval =
                        Some(value.parse().map_err(
                            |_| "panel update-interval must be nonnegative whole seconds",
                        )?);
                }
                _ => return Err("unknown panel parameter".into()),
            }
        }
        definition.content.validate()?;
        Ok(definition)
    }

    pub fn from_profile(profile: &Profile) -> Result<Vec<Self>, String> {
        let mut definitions = Vec::new();
        let mut names = HashSet::new();
        for section in profile.sections_named("Panel") {
            for entry in &section.entries {
                if let Entry::Named { name, body, .. } = entry {
                    if !names.insert(name) {
                        return Err("duplicate panel name".into());
                    }
                    definitions.push(Self::parse(name, body)?);
                }
            }
        }
        Ok(definitions)
    }
}

fn panel_text(raw: &str) -> String {
    let raw = raw.trim();
    if !(raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2) {
        return crate::profile::rule_schema::unquote_token(raw);
    }
    let mut out = String::new();
    let mut chars = raw[1..raw.len() - 1].chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some(next @ ('"' | '\\')) => out.push(next),
            Some(next) => {
                out.push('\\');
                out.push(next);
            }
            None => out.push('\\'),
        }
    }
    out
}

pub(in crate::profile) fn strip_panel_comment(line: &str) -> (&str, Option<&str>) {
    let mut quote = None;
    let mut escaped = false;
    let bytes = line.as_bytes();
    for (offset, &byte) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
        } else if let Some(delimiter) = quote {
            if byte == b'\\' && delimiter == b'"' {
                escaped = true;
            } else if byte == delimiter {
                quote = None;
            }
        } else if matches!(byte, b'"' | b'\'') && {
            let prefix = line[..offset].trim_end();
            prefix.ends_with('=') || prefix.ends_with(',')
        } {
            quote = Some(byte);
        } else if offset > 0 && matches!(bytes[offset - 1], b' ' | b'\t') {
            let tail = &line[offset..];
            let comment = (byte == b'#' && !tail.starts_with("#!"))
                || byte == b';'
                || (tail.starts_with("//")
                    && !tail.to_ascii_lowercase().starts_with("//!requirement"));
            if comment {
                return (line[..offset].trim_end(), Some(tail.trim()));
            }
        }
    }
    (line, None)
}

pub(in crate::profile) fn validate_panels(profile: &Profile) -> Vec<Diagnostic> {
    let mut names = HashSet::new();
    profile
        .sections_named("Panel")
        .flat_map(|section| &section.entries)
        .filter_map(|entry| {
            let Entry::Named { name, body, .. } = entry else {
                return None;
            };
            let result = if names.insert(name) {
                PanelDefinition::parse(name, body).map(|_| ())
            } else {
                Err("duplicate panel name".into())
            };
            result.err().map(|message| Diagnostic {
                severity: Severity::Error,
                message,
                line: Some(entry.line()),
                file: entry.file().cloned(),
                section: Some("Panel".into()),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, ValidateOptions, parse_str, validate};

    #[test]
    fn panel_fields_preserve_quoted_text_and_decode_newlines_once() {
        let panel = PanelDefinition::parse(
            "Status",
            r##"title="Panel, title",content="First\nSecond\\nLiteral\"quote",style=Info,icon=bolt.fill,icon-color="#A0b1C2",script-name=report,update-interval=60"##,
        )
        .unwrap();
        assert_eq!(panel.content.title, "Panel, title");
        assert_eq!(panel.content.content, "First\nSecond\\nLiteral\"quote");
        assert_eq!(panel.content.style, Some(PanelStyle::Info));
        assert_eq!(panel.content.icon_color.as_deref(), Some("#A0b1C2"));
        assert_eq!(panel.script_name.as_deref(), Some("report"));
        assert_eq!(panel.update_interval, Some(60));
        let default = PanelDefinition::parse("Status", "script-name=report").unwrap();
        assert_eq!(default.content.title, "Status");
        assert_eq!(default.content.style, None);
        assert_eq!(default.update_interval, None);
    }

    #[test]
    fn full_profile_keeps_comment_markers_inside_panel_text() {
        let profile = parse_str(
            r##"[Panel]
Status = title="Title # text",content="One ; two // three\nFour",icon-color="#AABBCC" # outside
"##,
            &ParseOptions::default(),
        )
        .unwrap();
        let panels = PanelDefinition::from_profile(&profile).unwrap();
        assert_eq!(panels[0].content.title, "Title # text");
        assert_eq!(panels[0].content.content, "One ; two // three\nFour");
        assert_eq!(panels[0].content.icon_color.as_deref(), Some("#AABBCC"));
        let Entry::Named { body, .. } = &profile.sections[0].entries[0] else {
            panic!("expected panel declaration")
        };
        assert!(!body.contains("# outside"));
    }

    #[test]
    fn invalid_fields_and_duplicate_names_have_physical_diagnostics() {
        for body in [
            "title",
            "title=\"unterminated",
            "style=unknown",
            "icon-color=nope",
            "script-name=",
            "update-interval=-1",
            "update-interval=0.5",
            "unknown=value",
        ] {
            assert!(PanelDefinition::parse("Status", body).is_err(), "{body}");
        }
        let profile = parse_str(
            "[Panel]\nStatus = title=First\n[Panel]\nStatus = title=Second\nBroken = style=bad\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let report = validate(&profile, &ValidateOptions::default());
        assert!(!report.ok());
        assert_eq!(validate_panels(&profile).len(), 2);
        assert_eq!(validate_panels(&profile)[0].line, Some(4));
        assert!(PanelDefinition::from_profile(&profile).is_err());
    }

    #[test]
    fn declaration_order_and_conditions_remain_unevaluated() {
        let profile = parse_str("[Panel]\nFirst = title=One #!IOS-ONLY\nSecond = title=Two #!REQUIREMENT CORE_VERSION>=99999\n", &ParseOptions::default()).unwrap();
        let definitions = PanelDefinition::from_profile(&profile).unwrap();
        assert_eq!(
            definitions
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            ["First", "Second"]
        );
        assert!(validate_panels(&profile).is_empty());
    }
}
