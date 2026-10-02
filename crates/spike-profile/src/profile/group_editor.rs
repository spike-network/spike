//! Offline, annotation-preserving policy group editing for native clients.

use super::{Entry, ParseOptions, parse_group_body, parse_str};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupDefinition {
    pub group_type: String,
    pub members: Vec<String>,
    pub parameters: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GroupProfileEntry {
    pub line: usize,
    pub name: String,
    pub body: String,
    pub raw_line: String,
    pub requirement: Option<String>,
    pub definition: Option<GroupDefinition>,
    pub error: Option<String>,
}

pub fn parse_group_definition(body: &str) -> Result<GroupDefinition, String> {
    let parsed = parse_group_body(body)?;
    Ok(GroupDefinition {
        group_type: parsed.type_name,
        members: parsed.members,
        parameters: parsed.ordered_params,
    })
}

pub fn group_profile_entries(source: &str) -> Result<Vec<GroupProfileEntry>, String> {
    let profile = parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|error| error.to_string())?;
    let lines: Vec<_> = source.split_inclusive('\n').collect();
    let mut result = Vec::new();
    for section in profile.sections_named("Proxy Group") {
        for entry in &section.entries {
            if let Entry::Named {
                name,
                body,
                requirement,
                line,
                ..
            } = entry
            {
                let (definition, error) = match parse_group_definition(body) {
                    Ok(definition) => (Some(definition), None),
                    Err(error) => (None, Some(error)),
                };
                result.push(GroupProfileEntry {
                    line: *line,
                    name: name.clone(),
                    body: body.clone(),
                    raw_line: lines
                        .get(line - 1)
                        .ok_or("group source line is missing")?
                        .to_string(),
                    requirement: requirement.clone(),
                    definition,
                    error,
                });
            }
        }
    }
    Ok(result)
}

pub fn serialize_group_definition(definition: &GroupDefinition) -> Result<String, String> {
    fn token(value: &str) -> Result<String, String> {
        if value.contains(['\r', '\n', '\0', '"']) {
            return Err("group fields cannot contain line breaks, NUL bytes or quotes".into());
        }
        if value.is_empty() || value.trim() != value || value.contains([',', '=', '#', ';']) {
            Ok(format!("\"{value}\""))
        } else {
            Ok(value.to_string())
        }
    }
    if definition.group_type.trim().is_empty() {
        return Err("group type must not be empty".into());
    }
    let mut parts = vec![token(&definition.group_type)?];
    for member in &definition.members {
        if member.trim().is_empty() {
            return Err("group member must not be empty".into());
        }
        parts.push(token(member)?);
    }
    for (key, value) in &definition.parameters {
        if key.is_empty()
            || key.trim() != key
            || key.contains([',', '=', '#', ';', '"', '\r', '\n', '\0'])
        {
            return Err("group parameter name is invalid".into());
        }
        parts.push(format!("{key}={}", token(value)?));
    }
    let body = parts.join(", ");
    if parse_group_definition(&body)? != *definition {
        return Err("group fields cannot be represented without changing their meaning".into());
    }
    // Check the full profile parser too, since it handles inline comments.
    let rows = group_profile_entries(&format!("[Proxy Group]\nExample = {body}\n"))?;
    if rows.len() != 1 || rows[0].definition.as_ref() != Some(definition) {
        return Err("group fields cannot be represented without changing their annotations".into());
    }
    Ok(body)
}

pub fn update_group_profile_entry(
    source: &str,
    line: usize,
    expected_raw_line: &str,
    definition: &GroupDefinition,
) -> Result<String, String> {
    let entries = group_profile_entries(source)?;
    let selected = entries
        .iter()
        .find(|entry| entry.line == line)
        .ok_or("group declaration moved or was removed; reopen the editor")?;
    if selected.raw_line != expected_raw_line {
        return Err("group declaration changed outside the editor; reopen the editor".into());
    }
    if selected.definition.as_ref() == Some(definition) {
        return Ok(source.to_string());
    }
    let body = serialize_group_definition(definition)?;
    let offset: usize = source
        .split_inclusive('\n')
        .take(line - 1)
        .map(str::len)
        .sum();
    for (start, _) in selected.raw_line.match_indices(&selected.body) {
        let mut candidate = source.to_string();
        candidate.replace_range(offset + start..offset + start + selected.body.len(), &body);
        let Ok(updated) = group_profile_entries(&candidate) else {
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
            let options = ParseOptions {
                expand_includes: false,
                ..Default::default()
            };
            let original = parse_str(source, &options).map_err(|error| error.to_string())?;
            let profile = parse_str(&candidate, &options).map_err(|error| error.to_string())?;
            super::editor::validate_local_edit(&original, &profile)?;
            return Ok(candidate);
        }
    }
    Err("group source cannot be edited without changing its annotations".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec_preserves_order_repeated_parameters_and_quoted_members() {
        let definition = parse_group_definition(r#"subnet, "A=B", default=DIRECT, SSID:Office=Primary, SSID:Office=Backup, include-other-group="One,Two""#).unwrap();
        assert_eq!(definition.members, ["A=B"]);
        assert_eq!(definition.parameters[1].1, "Primary");
        assert_eq!(definition.parameters[2].1, "Backup");
        let body = serialize_group_definition(&definition).unwrap();
        assert_eq!(parse_group_definition(&body).unwrap(), definition);
    }

    #[test]
    fn source_updates_preserve_conditions_comments_and_physical_duplicates() {
        let source = "[Proxy Group]\r\nGroup = select, DIRECT # keep\r\nGroup = fallback, DIRECT #!MACOS-ONLY\r\n#!REQUIREMENT CORE_VERSION>=22 Other = select, DIRECT\r\n[Rule]\r\nFINAL,Group\r\n";
        let rows = group_profile_entries(source).unwrap();
        let mut definition = rows[1].definition.clone().unwrap();
        definition.members.push("REJECT".into());
        let updated =
            update_group_profile_entry(source, rows[1].line, &rows[1].raw_line, &definition)
                .unwrap();
        assert_eq!(
            updated,
            source.replace("fallback, DIRECT", "fallback, DIRECT, REJECT")
        );
        assert!(update_group_profile_entry(source, rows[1].line, "changed", &definition).is_err());
    }

    #[test]
    fn invalid_members_are_rejected_before_source_is_updated() {
        let source = "[Proxy Group]\nGroup = select, DIRECT\n[Rule]\nFINAL,Group\n";
        let row = group_profile_entries(source).unwrap().remove(0);
        let mut definition = row.definition.clone().unwrap();
        definition.members.push("Missing".into());
        assert!(update_group_profile_entry(source, row.line, &row.raw_line, &definition).is_err());
    }

    #[test]
    fn includes_are_not_opened_and_unsafe_serialization_fails_visibly() {
        let source = "[Proxy Group]\n#!include missing.example.test\nGroup = select, DIRECT\n";
        assert_eq!(group_profile_entries(source).unwrap().len(), 1);
        let mut definition = parse_group_definition("select, DIRECT").unwrap();
        for member in ["bad\nname", "bad\0name", "bad\"name", "", " padded "] {
            definition.members = vec![member.into()];
            assert!(serialize_group_definition(&definition).is_err());
        }
    }
}
