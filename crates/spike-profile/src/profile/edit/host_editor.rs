//! Lossless physical-line Host edits. Runtime mapping validation belongs to Core.

use crate::profile::{Entry, ParseOptions, parse_str};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDefinition {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostProfileEntry {
    pub line: usize,
    pub section_line: usize,
    pub raw_line: String,
    pub requirement: Option<String>,
    pub definition: HostDefinition,
}

pub fn host_profile_entries(source: &str) -> Result<Vec<HostProfileEntry>, String> {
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
    for section in profile.sections_named("Host") {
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
            entries.push(HostProfileEntry {
                line: *line,
                section_line: section.line,
                raw_line: lines
                    .get(line - 1)
                    .ok_or("Host source line is missing")?
                    .to_string(),
                requirement: requirement.clone(),
                definition: HostDefinition {
                    name: name.clone(),
                    value: value.clone(),
                },
            });
        }
    }
    Ok(entries)
}

pub fn serialize_host_definition(definition: &HostDefinition) -> Result<String, String> {
    if definition.name.trim().is_empty()
        || definition.value.trim().is_empty()
        || definition.name.contains(['\r', '\n', '\0'])
        || definition.value.contains(['\r', '\n', '\0'])
    {
        return Err("Host name and value must be nonempty single-line text".into());
    }
    let body = format!("{} = {}", definition.name, definition.value);
    let entries = host_profile_entries(&format!("[Host]\n{body}\n"))?;
    if entries.len() != 1
        || entries[0].definition != *definition
        || entries[0].requirement.is_some()
    {
        return Err(
            "Host fields cannot introduce comments, conditions or other declarations".into(),
        );
    }
    Ok(body)
}

fn selected<'a>(
    entries: &'a [HostProfileEntry],
    line: usize,
    raw: &str,
) -> Result<&'a HostProfileEntry, String> {
    entries
        .iter()
        .find(|entry| entry.line == line && entry.raw_line == raw)
        .ok_or_else(|| "Host entry changed outside the editor; reopen the editor".into())
}

fn checked(source: String) -> Result<String, String> {
    if source.len() > crate::profile::parse::MAX_PROFILE_DOCUMENT_BYTES {
        return Err("edited profile exceeds the document size limit".into());
    }
    host_profile_entries(&source)?;
    Ok(source)
}

pub fn update_host_profile_entry(
    source: &str,
    line: usize,
    raw: &str,
    definition: &HostDefinition,
) -> Result<String, String> {
    crate::profile::validate_profile_source_edit(source, source)?;
    serialize_host_definition(definition)?;
    let entries = host_profile_entries(source)?;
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
        return Err("Host declaration moved outside the editor".into());
    };
    let offset = code.as_ptr() as usize - content.as_ptr() as usize + declaration_start;
    let equals = crate::profile::parse::host_mapping_equals(&declaration)
        .ok_or("Host declaration is missing '='")?;
    let name_start = offset
        + declaration[..equals]
            .find(&entry.definition.name)
            .ok_or("Host name moved outside the editor")?;
    let value_start = offset
        + equals
        + 1
        + declaration[equals + 1..]
            .find(&entry.definition.value)
            .ok_or("Host value moved outside the editor")?;
    let mut updated_line = raw.to_string();
    updated_line.replace_range(
        value_start..value_start + entry.definition.value.len(),
        &definition.value,
    );
    updated_line.replace_range(
        name_start..name_start + entry.definition.name.len(),
        &definition.name,
    );
    let mut lines: Vec<_> = source.split_inclusive('\n').map(str::to_string).collect();
    lines[line - 1] = updated_line;
    let result = checked(lines.concat())?;
    let updated = host_profile_entries(&result)?;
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
        return Err("Host edit would change annotations or other declarations".into());
    }
    Ok(result)
}

pub fn add_host_profile_entry(
    source: &str,
    definition: &HostDefinition,
    before: Option<(usize, &str)>,
) -> Result<String, String> {
    crate::profile::validate_profile_source_edit(source, source)?;
    let body = serialize_host_definition(definition)?;
    let newline = if source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let declaration = format!("{body}{newline}");
    let result = if let Some((line, raw)) = before {
        let entries = host_profile_entries(source)?;
        selected(&entries, line, raw)?;
        let offset: usize = source
            .split_inclusive('\n')
            .take(line - 1)
            .map(str::len)
            .sum();
        let mut result = source.to_string();
        result.insert_str(offset, &declaration);
        result
    } else {
        crate::profile::base::insert_profile_declaration(source, "Host", &declaration)?
    };
    checked(result)
}

pub fn delete_host_profile_entry(source: &str, line: usize, raw: &str) -> Result<String, String> {
    crate::profile::validate_profile_source_edit(source, source)?;
    let entries = host_profile_entries(source)?;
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

pub fn move_host_profile_entry(
    source: &str,
    line: usize,
    raw: &str,
    direction: i32,
) -> Result<String, String> {
    crate::profile::validate_profile_source_edit(source, source)?;
    if !matches!(direction, -1 | 1) {
        return Err("Host move direction must be -1 or 1".into());
    }
    let entries = host_profile_entries(source)?;
    let entry = selected(&entries, line, raw)?;
    let index = entries
        .iter()
        .position(|candidate| candidate.line == line)
        .ok_or("Host entry is missing")?;
    let target = index
        .checked_add_signed(direction as isize)
        .and_then(|index| entries.get(index))
        .filter(|target| target.section_line == entry.section_line)
        .ok_or("Host entries cannot be moved across section boundaries")?;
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
    fn resource_url_queries_preserve_assignment_and_lossless_updates() {
        for (kind, space) in [
            ("RULE-SET", ""),
            ("DOMAIN-SET", ""),
            ("RULE-SET", " "),
            ("DOMAIN-SET", " "),
        ] {
            let name = format!(
                "{kind}:{space}https://resource.example.test/list?token=mock-secret&format=plain"
            );
            let source = format!("[Host]\r\n  {name}\t= server:system #!MACOS-ONLY # retained\r\n");
            let entry = host_profile_entries(&source).unwrap().remove(0);
            assert_eq!(entry.definition.name, name);
            assert_eq!(entry.definition.value, "server:system");
            let updated = HostDefinition {
                name: name.clone(),
                value: "192.0.2.1".into(),
            };
            assert_eq!(
                serialize_host_definition(&updated).unwrap(),
                format!("{name} = 192.0.2.1")
            );
            assert_eq!(
                update_host_profile_entry(&source, entry.line, &entry.raw_line, &updated).unwrap(),
                source.replace("server:system", "192.0.2.1")
            );
            let renamed = HostDefinition {
                name: name.replace("format=plain", "format=text"),
                value: entry.definition.value.clone(),
            };
            assert_eq!(
                update_host_profile_entry(&source, entry.line, &entry.raw_line, &renamed).unwrap(),
                source.replace("format=plain", "format=text")
            );
        }
    }

    #[test]
    fn source_edits_preserve_duplicate_names_conditions_comments_and_crlf() {
        let source = "# keep\r\n[Host]\r\n  example.test\t= 192.0.2.1  #!MACOS-ONLY # note\r\n# stationary\r\nexample.test = server:system //!REQUIREMENT VERSION >= 5\r\n[Rule]\r\nFINAL,DIRECT";
        let entries = host_profile_entries(source).unwrap();
        let definition = HostDefinition {
            name: "*.example.test".into(),
            value: "192.0.2.2, 2001:db8::1".into(),
        };
        let updated =
            update_host_profile_entry(source, entries[0].line, &entries[0].raw_line, &definition)
                .unwrap();
        assert_eq!(
            updated,
            source
                .replacen("example.test", "*.example.test", 1)
                .replacen("192.0.2.1", "192.0.2.2, 2001:db8::1", 1)
        );
        assert!(
            update_host_profile_entry(&updated, entries[0].line, &entries[0].raw_line, &definition)
                .is_err()
        );
        let moved =
            move_host_profile_entry(source, entries[0].line, &entries[0].raw_line, 1).unwrap();
        assert!(moved.contains(
            "server:system //!REQUIREMENT VERSION >= 5\r\n# stationary\r\n  example.test"
        ));
        assert!(
            delete_host_profile_entry(source, entries[0].line, &entries[0].raw_line)
                .unwrap()
                .contains("# stationary\r\nexample.test = server:system")
        );
        assert!(
            add_host_profile_entry(
                source,
                &definition,
                Some((entries[0].line, &entries[0].raw_line))
            )
            .unwrap()
            .contains("[Host]\r\n*.example.test = 192.0.2.2, 2001:db8::1\r\n  example.test")
        );
        let leading = "[Host]\n#!REQUIREMENT VERSION >= 5 example.test = 192.0.2.1\n";
        let entry = &host_profile_entries(leading).unwrap()[0];
        assert!(
            update_host_profile_entry(leading, entry.line, &entry.raw_line, &definition)
                .unwrap()
                .contains("VERSION >= 5 *.example.test = 192.0.2.2")
        );
    }

    #[test]
    fn serialization_injection_managed_and_move_boundaries_are_guarded() {
        for definition in [
            HostDefinition {
                name: "example.test\n[Rule]".into(),
                value: "192.0.2.1".into(),
            },
            HostDefinition {
                name: "example.test".into(),
                value: "192.0.2.1 # note".into(),
            },
        ] {
            assert!(serialize_host_definition(&definition).is_err());
        }
        let definition = HostDefinition {
            name: "example.test".into(),
            value: "server:system".into(),
        };
        assert!(
            add_host_profile_entry(
                "#!MANAGED-CONFIG https://config.example.test/profile\n[Host]\n",
                &definition,
                None
            )
            .is_err()
        );
        let source =
            "[Host]\nfirst.example.test = 192.0.2.1\n[Host]\nlast.example.test = 192.0.2.2";
        let entries = host_profile_entries(source).unwrap();
        assert!(move_host_profile_entry(source, entries[0].line, &entries[0].raw_line, 1).is_err());
        assert!(
            add_host_profile_entry("", &definition, None)
                .unwrap()
                .contains("[Host]\nexample.test = server:system\n")
        );
    }
}
