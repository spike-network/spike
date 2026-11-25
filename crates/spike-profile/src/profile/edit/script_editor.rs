//! Lossless physical-line Script edits. Declaration validation belongs to Core.

use crate::profile::{Entry, ParseOptions, parse_str};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptSourceDefinition {
    pub name: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScriptProfileEntry {
    pub line: usize,
    pub section_line: usize,
    pub section: String,
    pub raw_line: String,
    pub requirement: Option<String>,
    pub definition: ScriptSourceDefinition,
}

pub fn script_profile_entries(source: &str) -> Result<Vec<ScriptProfileEntry>, String> {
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
        .filter(|section| matches!(section.name.as_str(), "Script" | "Scripting"))
    {
        for entry in &section.entries {
            let (name, value, line, requirement) = match entry {
                Entry::KeyValue {
                    key,
                    value,
                    line,
                    requirement,
                    ..
                } => (key, value, line, requirement),
                Entry::Named {
                    name,
                    body,
                    line,
                    requirement,
                    ..
                } => (name, body, line, requirement),
                _ => continue,
            };
            entries.push(ScriptProfileEntry {
                line: *line,
                section_line: section.line,
                section: section.name.clone(),
                raw_line: lines
                    .get(line - 1)
                    .ok_or("Script source line is missing")?
                    .to_string(),
                requirement: requirement.clone(),
                definition: ScriptSourceDefinition {
                    name: name.clone(),
                    body: value.clone(),
                },
            });
        }
    }
    Ok(entries)
}

pub fn serialize_script_source_definition(
    definition: &ScriptSourceDefinition,
) -> Result<String, String> {
    if definition.name.trim().is_empty()
        || definition.body.trim().is_empty()
        || definition.name.contains(['\r', '\n', '\0'])
        || definition.body.contains(['\r', '\n', '\0'])
    {
        return Err("Script name and value must be nonempty single-line text".into());
    }
    let body = format!("{} = {}", definition.name, definition.body);
    let entries = script_profile_entries(&format!("[Script]\n{body}\n"))?;
    if entries.len() != 1
        || entries[0].definition != *definition
        || entries[0].requirement.is_some()
    {
        return Err(
            "Script fields cannot introduce comments, conditions or other declarations".into(),
        );
    }
    Ok(body)
}

fn selected<'a>(
    entries: &'a [ScriptProfileEntry],
    line: usize,
    raw: &str,
) -> Result<&'a ScriptProfileEntry, String> {
    entries
        .iter()
        .find(|entry| entry.line == line && entry.raw_line == raw)
        .ok_or_else(|| "Script entry changed outside the editor; reopen the editor".into())
}

fn checked(source: String) -> Result<String, String> {
    if source.len() > crate::profile::parse::MAX_PROFILE_DOCUMENT_BYTES {
        return Err("edited profile exceeds the document size limit".into());
    }
    script_profile_entries(&source)?;
    Ok(source)
}

pub fn update_script_profile_entry(
    source: &str,
    line: usize,
    raw: &str,
    definition: &ScriptSourceDefinition,
) -> Result<String, String> {
    crate::profile::validate_profile_source_edit(source, source)?;
    serialize_script_source_definition(definition)?;
    let entries = script_profile_entries(source)?;
    let entry = selected(&entries, line, raw)?;
    if entry.definition == *definition {
        return Ok(source.into());
    }
    let content = raw.trim_end_matches(['\r', '\n']);
    let code = crate::profile::strip_inline_comment(content).0.trim();
    let (declaration, _) = crate::profile::comment::split_requirement(code);
    let declaration_start = if code.starts_with(&declaration) {
        0
    } else if code.ends_with(&declaration) {
        code.len() - declaration.len()
    } else {
        return Err("Script declaration moved outside the editor".into());
    };
    let offset = code.as_ptr() as usize - content.as_ptr() as usize + declaration_start;
    let equals = declaration
        .find('=')
        .ok_or("Script declaration is missing '='")?;
    let name_start = offset
        + declaration[..equals]
            .find(&entry.definition.name)
            .ok_or("Script name moved outside the editor")?;
    let value_start = offset
        + equals
        + 1
        + declaration[equals + 1..]
            .find(&entry.definition.body)
            .ok_or("Script value moved outside the editor")?;
    let mut updated_line = raw.to_string();
    updated_line.replace_range(
        value_start..value_start + entry.definition.body.len(),
        &definition.body,
    );
    updated_line.replace_range(
        name_start..name_start + entry.definition.name.len(),
        &definition.name,
    );
    let mut lines: Vec<_> = source.split_inclusive('\n').map(str::to_string).collect();
    lines[line - 1] = updated_line;
    let result = checked(lines.concat())?;
    let updated = script_profile_entries(&result)?;
    if updated.len() != entries.len()
        || !updated.iter().zip(&entries).all(|(new, old)| {
            if old.line == line {
                new.line == old.line
                    && new.section_line == old.section_line
                    && new.requirement == old.requirement
                    && new.definition == *definition
            } else {
                new == old
            }
        })
    {
        return Err("Script edit would change annotations or other declarations".into());
    }
    Ok(result)
}

pub fn add_script_profile_entry(
    source: &str,
    definition: &ScriptSourceDefinition,
    section: &str,
    before: Option<(usize, &str)>,
) -> Result<String, String> {
    if !matches!(section, "Script" | "Scripting") {
        return Err("unknown script section".into());
    }
    crate::profile::validate_profile_source_edit(source, source)?;
    let body = serialize_script_source_definition(definition)?;
    let newline = if source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let declaration = format!("{body}{newline}");
    let result = if let Some((line, raw)) = before {
        let entries = script_profile_entries(source)?;
        if selected(&entries, line, raw)?.section != section {
            return Err("script insertion anchor belongs to another section".into());
        }
        let offset: usize = source
            .split_inclusive('\n')
            .take(line - 1)
            .map(str::len)
            .sum();
        let mut result = source.to_string();
        result.insert_str(offset, &declaration);
        result
    } else {
        crate::profile::base::insert_profile_declaration(source, section, &declaration)?
    };
    checked(result)
}

pub fn delete_script_profile_entry(source: &str, line: usize, raw: &str) -> Result<String, String> {
    crate::profile::validate_profile_source_edit(source, source)?;
    let entries = script_profile_entries(source)?;
    selected(&entries, line, raw)?;
    checked(
        source
            .split_inclusive('\n')
            .enumerate()
            .filter(|(index, _)| index + 1 != line)
            .map(|(_, raw)| raw)
            .collect(),
    )
}

pub fn move_script_profile_entry(
    source: &str,
    line: usize,
    raw: &str,
    direction: i32,
) -> Result<String, String> {
    crate::profile::validate_profile_source_edit(source, source)?;
    if !matches!(direction, -1 | 1) {
        return Err("Script move direction must be -1 or 1".into());
    }
    let entries = script_profile_entries(source)?;
    let entry = selected(&entries, line, raw)?;
    let index = entries
        .iter()
        .position(|candidate| candidate.line == line)
        .ok_or("Script entry is missing")?;
    let target = index
        .checked_add_signed(direction as isize)
        .and_then(|index| entries.get(index))
        .filter(|target| target.section_line == entry.section_line)
        .ok_or("Script entries cannot be moved across section boundaries")?;
    let mut lines: Vec<_> = source.split_inclusive('\n').map(str::to_string).collect();
    let content = |raw: &str| raw.trim_end_matches(['\r', '\n']).to_string();
    lines[entry.line - 1] = format!(
        "{}{}",
        content(&target.raw_line),
        &entry.raw_line[content(&entry.raw_line).len()..]
    );
    lines[target.line - 1] = format!(
        "{}{}",
        content(&entry.raw_line),
        &target.raw_line[content(&target.raw_line).len()..]
    );
    checked(lines.concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn physical_script_edits_preserve_alias_sections_conditions_and_annotations() {
        let source = "# keep\r\n[Script]\r\n  Resolver\t= type=dns,script-path=resolver.js  #!MACOS-ONLY # note\r\n# stationary\r\nResolver = type=rule,script-path=rule.js //!REQUIREMENT VERSION >= 5\r\n[Scripting]\r\nLegacy = http-request ^https://example.test script-path=request.js\r\n[Rule]\r\nFINAL,DIRECT";
        let entries = script_profile_entries(source).unwrap();
        assert_eq!(entries[2].section, "Scripting");
        let definition = ScriptSourceDefinition {
            name: "Resolver".into(),
            body: "type=dns,script-path=updated.js".into(),
        };
        let updated =
            update_script_profile_entry(source, entries[0].line, &entries[0].raw_line, &definition)
                .unwrap();
        assert_eq!(
            updated,
            source.replace("script-path=resolver.js", "script-path=updated.js")
        );
        assert!(
            update_script_profile_entry(
                &updated,
                entries[0].line,
                &entries[0].raw_line,
                &definition
            )
            .is_err()
        );
        let moved =
            move_script_profile_entry(source, entries[0].line, &entries[0].raw_line, 1).unwrap();
        assert!(moved.contains("VERSION >= 5\r\n# stationary\r\n  Resolver"));
        assert!(
            move_script_profile_entry(source, entries[1].line, &entries[1].raw_line, 1).is_err()
        );
        assert!(
            add_script_profile_entry(
                source,
                &definition,
                "Scripting",
                Some((entries[0].line, &entries[0].raw_line))
            )
            .is_err()
        );
        assert!(
            add_script_profile_entry("", &definition, "Scripting", None)
                .unwrap()
                .starts_with("[Scripting]")
        );
        assert!(
            delete_script_profile_entry(source, entries[0].line, &entries[0].raw_line)
                .unwrap()
                .contains("# stationary\r\nResolver = type=rule")
        );
        let bad = ScriptSourceDefinition {
            name: "Example".into(),
            body: "type=dns,script-path=x.js # annotation".into(),
        };
        assert!(serialize_script_source_definition(&bad).is_err());
        assert!(
            add_script_profile_entry(
                "#!MANAGED-CONFIG https://config.example.test/profile\n[Script]\n",
                &definition,
                "Script",
                None
            )
            .is_err()
        );
    }
}
