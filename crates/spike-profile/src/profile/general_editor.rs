//! Physical-line General edits for native forms, without expanding other files.

use super::{Entry, ParseOptions, check_general_value, lookup_general_key, parse_str};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize)]
pub struct GeneralProfileEntry {
    pub key: String,
    pub value: String,
    pub line: usize,
    pub raw_line: String,
    pub requirement: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneralValueChange {
    pub key: String,
    /// Empty also represents an absent field in the flat form.
    pub expected_value: String,
    /// None removes the declaration, retaining any inline comment.
    pub value: Option<String>,
}

pub fn general_profile_entries(source: &str) -> Result<Vec<GeneralProfileEntry>, String> {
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
        .filter(|section| section.name == "General")
    {
        for entry in &section.entries {
            if let Entry::KeyValue {
                key,
                value,
                line,
                requirement,
                ..
            } = entry
            {
                entries.push(GeneralProfileEntry {
                    key: key.clone(),
                    value: value.clone(),
                    line: *line,
                    raw_line: lines
                        .get(line - 1)
                        .ok_or("General source line is missing")?
                        .to_string(),
                    requirement: requirement.clone(),
                });
            }
        }
    }
    Ok(entries)
}

pub fn update_general_profile_values(
    source: &str,
    changes: &[GeneralValueChange],
) -> Result<String, String> {
    let entries = general_profile_entries(source)?;
    let mut keys = BTreeSet::new();
    let mut lines: Vec<String> = source.split_inclusive('\n').map(str::to_string).collect();
    let mut additions = Vec::new();
    let mut result_bytes = source.len();
    for change in changes {
        let key = change.key.to_ascii_lowercase();
        if !keys.insert(key.clone()) {
            return Err("General edit contains the same key more than once".into());
        }
        let spec =
            lookup_general_key(&key).ok_or_else(|| format!("unknown General key `{key}`"))?;
        if let Some(value) = &change.value {
            if value.contains(['\r', '\n', '\0']) {
                return Err("General values must be single-line text".into());
            }
            if let Some(error) = check_general_value(spec, value) {
                return Err(error);
            }
        }
        let matches: Vec<_> = entries
            .iter()
            .filter(|entry| entry.key.eq_ignore_ascii_case(&key))
            .collect();
        if matches.len() > 1 || matches.iter().any(|entry| entry.requirement.is_some()) {
            return Err(format!(
                "General key `{key}` has conditional or repeated declarations; edit these declarations in the text editor"
            ));
        }
        if matches.first().map_or("", |entry| entry.value.as_str()) != change.expected_value {
            return Err(format!(
                "General key `{key}` changed outside the editor; reopen the editor"
            ));
        }
        if let Some(entry) = matches.first() {
            if let Some(value) = &change.value
                && value != &entry.value
            {
                let extra = usize::from(
                    entry.value.is_empty()
                        && super::strip_inline_comment(
                            entry.raw_line.trim_end_matches(['\r', '\n']),
                        )
                        .1
                        .is_some(),
                );
                reserve_size(
                    &mut result_bytes,
                    entry.value.len(),
                    value.len().saturating_add(extra),
                )?;
            }
            let updated = match &change.value {
                Some(value) if value == &entry.value => entry.raw_line.clone(),
                Some(value) => replace_value(entry, value)?,
                None => retained_comment(&entry.raw_line),
            };
            if change.value.is_none() {
                reserve_size(&mut result_bytes, entry.raw_line.len(), updated.len())?;
            }
            lines[entry.line - 1] = updated;
        } else if let Some(value) = &change.value {
            reserve_size(
                &mut result_bytes,
                0,
                key.len().saturating_add(value.len()).saturating_add(20),
            )?;
            additions.push(format!("{key} = {value}"));
        }
    }
    let mut result = lines.concat();
    let newline = if source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    for addition in additions {
        result = super::editor::insert_profile_declaration(
            &result,
            "General",
            &format!("{addition}{newline}"),
        )?;
    }
    if result.len() > super::parse::MAX_PROFILE_DOCUMENT_BYTES {
        return Err("edited profile exceeds the document size limit".into());
    }
    // Verify every requested logical value: comments or directives in a value
    // must not silently change how the new declaration is interpreted.
    let updated_entries = general_profile_entries(&result)?;
    for change in changes {
        let matches: Vec<_> = updated_entries
            .iter()
            .filter(|entry| entry.key.eq_ignore_ascii_case(&change.key))
            .collect();
        match &change.value {
            Some(value)
                if matches.len() == 1
                    && matches[0].value == *value
                    && matches[0].requirement.is_none() => {}
            None if matches.is_empty() => {}
            _ => {
                return Err(
                    "General edit cannot be represented without changing its meaning".into(),
                );
            }
        }
    }
    super::editor::validate_profile_source_edit(source, &result)?;
    Ok(result)
}

fn reserve_size(bytes: &mut usize, old: usize, new: usize) -> Result<(), String> {
    *bytes = bytes
        .checked_sub(old)
        .and_then(|bytes| bytes.checked_add(new))
        .filter(|bytes| *bytes <= super::parse::MAX_PROFILE_DOCUMENT_BYTES)
        .ok_or("edited profile exceeds the document size limit")?;
    Ok(())
}

fn replace_value(entry: &GeneralProfileEntry, value: &str) -> Result<String, String> {
    let after_equals = entry
        .raw_line
        .find('=')
        .ok_or("General declaration is missing '='")?
        + 1;
    let start = if entry.value.is_empty() {
        after_equals
            + entry.raw_line[after_equals..]
                .bytes()
                .take_while(|byte| matches!(byte, b' ' | b'\t'))
                .count()
    } else {
        after_equals
            + entry.raw_line[after_equals..]
                .find(&entry.value)
                .ok_or("General value moved outside the editor")?
    };
    let mut result = entry.raw_line.clone();
    let replacement = if entry.value.is_empty()
        && super::strip_inline_comment(entry.raw_line.trim_end_matches(['\r', '\n']))
            .1
            .is_some()
    {
        format!("{value} ")
    } else {
        value.to_string()
    };
    result.replace_range(start..start + entry.value.len(), &replacement);
    let entries = general_profile_entries(&format!("[General]\n{result}"))?;
    if entries.len() != 1
        || entries[0].key != entry.key
        || entries[0].value != value
        || entries[0].requirement != entry.requirement
    {
        return Err("General value cannot be changed without altering its annotations".into());
    }
    Ok(result)
}

fn retained_comment(raw: &str) -> String {
    let content = raw.trim_end_matches(['\r', '\n']);
    let Some(comment) = super::strip_inline_comment(content).1 else {
        return String::new();
    };
    let start = comment.as_ptr() as usize - content.as_ptr() as usize;
    let indent = content.len() - content.trim_start().len();
    format!(
        "{}{}{}",
        &content[..indent],
        &content[start..],
        &raw[content.len()..]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(key: &str, expected: &str, value: Option<&str>) -> GeneralValueChange {
        GeneralValueChange {
            key: key.into(),
            expected_value: expected.into(),
            value: value.map(str::to_string),
        }
    }

    #[test]
    fn updates_only_values_and_preserves_case_spacing_comments_and_line_endings() {
        let source = "# keep\r\n[General]\r\n  IPV6\t= false  # keep this note  \r\nloglevel = info\r\n[Rule]\r\nFINAL,DIRECT";
        let updated =
            update_general_profile_values(source, &[change("ipv6", "false", Some("true"))])
                .unwrap();
        assert_eq!(updated, source.replacen("false", "true", 1));
        let removed =
            update_general_profile_values(source, &[change("ipv6", "false", None)]).unwrap();
        assert_eq!(
            removed,
            source.replace(
                "  IPV6\t= false  # keep this note  \r\n",
                "  # keep this note  \r\n"
            )
        );
        assert_eq!(update_general_profile_values(source, &[]).unwrap(), source);
    }

    #[test]
    fn inserts_into_missing_or_existing_sections_and_preserves_other_changes() {
        let source = "[Rule]\r\nFINAL,DIRECT";
        let updated =
            update_general_profile_values(source, &[change("ipv6", "", Some("false"))]).unwrap();
        assert!(updated.ends_with("[General]\r\nipv6 = false\r\n"));
        let source = "[General]\ntest-timeout = 10 # edited elsewhere\n[Rule]\nFINAL,DIRECT\n";
        let updated =
            update_general_profile_values(source, &[change("ipv6", "", Some("true"))]).unwrap();
        assert!(updated.contains("test-timeout = 10 # edited elsewhere\n"));
        assert!(updated.contains("ipv6 = true\n[Rule]"));
        let source = "[General]\ndns-server = # default\n";
        assert_eq!(
            update_general_profile_values(source, &[change("dns-server", "", Some("system"))])
                .unwrap(),
            "[General]\ndns-server = system # default\n"
        );
    }

    #[test]
    fn rejects_conflicts_ambiguous_edits_and_syntax_injection_without_returning_source() {
        let source = "[General]\nipv6 = false\ntest-timeout = 5\n";
        assert!(
            update_general_profile_values(
                source,
                &[
                    change("ipv6", "false", Some("true")),
                    change("test-timeout", "old", Some("10"))
                ]
            )
            .is_err()
        );
        assert!(
            update_general_profile_values(source, &[change("ipv6", "false", Some("invalid"))])
                .is_err()
        );
        assert!(
            update_general_profile_values(
                source,
                &[change("dns-server", "", Some("system\n[Rule]"))]
            )
            .is_err()
        );
        assert!(
            update_general_profile_values(
                source,
                &[change("dns-server", "", Some("system # not a value"))]
            )
            .is_err()
        );
        assert!(
            update_general_profile_values(
                source,
                &[
                    change("ipv6", "false", Some("true")),
                    change("IPV6", "false", None)
                ]
            )
            .is_err()
        );
        for source in [
            "[General]\nipv6 = false #!MACOS-ONLY\n",
            "[General]\nipv6 = false\nIPV6 = true\n",
        ] {
            assert!(
                update_general_profile_values(source, &[change("ipv6", "false", Some("true"))])
                    .is_err()
            );
        }
    }
}
