//! Physical-line rule editing; policy references are validated by the complete-profile caller.

use crate::profile::rule_schema::unquote_token;
use crate::profile::{Entry, ParseOptions, RuleArity, parse_rule_line, parse_str, split_rule_csv};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDefinition {
    pub rule_type: String,
    pub value: Option<String>,
    pub policy: Option<String>,
    pub modifiers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleProfileEntry {
    pub line: usize,
    pub section_line: usize,
    pub body: String,
    pub raw_line: String,
    pub requirement: Option<String>,
    pub definition: Option<RuleDefinition>,
    pub error: Option<String>,
}

/// A full-line comment, or a blank line between rules, in a `[Rule]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleProfileNote {
    pub line: usize,
    pub section_line: usize,
    pub raw_line: String,
    pub text: String,
    /// Rule kept behind `#`; enabling removes the marker in place.
    pub disabled: Option<RuleDefinition>,
}

/// Validate local rule syntax; callers must validate the expanded file's policy graph.
pub fn validate_rule_source_edit(original: &str, source: &str) -> Result<(), String> {
    crate::profile::base::validate_source_edit(original, source, false, false)?;
    // Apply the editor's serialization checks to changed bodies without
    // evaluating their conditions or rejecting unchanged legacy declarations.
    let previous = rule_profile_entries(original)?;
    for entry in rule_profile_entries(source)? {
        if !previous.iter().any(|old| old.body == entry.body) {
            let definition = entry.definition.ok_or_else(|| {
                entry
                    .error
                    .unwrap_or_else(|| "invalid rule declaration".into())
            })?;
            serialize_rule_definition(&definition)?;
        }
    }
    Ok(())
}

pub fn parse_rule_definition(body: &str) -> Result<RuleDefinition, String> {
    let parsed = parse_rule_line(body)?;
    crate::profile::lookup_rule_type(&parsed.rtype)
        .ok_or("unknown rule types must be edited as text")?;
    let modifiers = split_rule_csv(body)?
        .into_iter()
        .skip(1)
        .filter(|token| {
            parsed
                .flags
                .iter()
                .any(|flag| flag.eq_ignore_ascii_case(token))
                || token.split_once('=').is_some_and(|(key, value)| {
                    parsed
                        .params
                        .iter()
                        .any(|(k, v)| k == key.trim() && *v == unquote_token(value))
                })
        })
        .map(str::to_string)
        .collect();
    Ok(RuleDefinition {
        rule_type: parsed.rtype,
        value: parsed.value,
        policy: parsed.policy,
        modifiers,
    })
}

pub fn parse_rule_modifiers(body: &str) -> Result<Vec<String>, String> {
    if body.trim().is_empty() {
        return Ok(Vec::new());
    }
    Ok(split_rule_csv(body)?
        .into_iter()
        .map(str::to_string)
        .collect())
}

pub fn serialize_rule_definition(definition: &RuleDefinition) -> Result<String, String> {
    let schema =
        crate::profile::lookup_rule_type(&definition.rule_type).ok_or("unknown rule type")?;
    let mut fields = vec![definition.rule_type.clone()];
    match schema.arity {
        RuleArity::Final | RuleArity::PolicyOnly => {
            if definition.value.is_some() {
                return Err("this rule type does not accept a value".into());
            }
        }
        RuleArity::Logical => {
            fields.push(definition.value.clone().ok_or("enter a rule expression")?)
        }
        _ => fields.push(crate::profile::base::encode_token(
            definition.value.as_deref().ok_or("enter a rule value")?,
        )?),
    }
    if let Some(policy) = &definition.policy {
        fields.push(crate::profile::base::encode_token(policy)?);
    }
    fields.extend(definition.modifiers.iter().cloned());
    let body = fields.join(",");
    if body.contains(['\r', '\n', '\0']) {
        return Err("rule fields must be single-line text".into());
    }
    if parse_rule_definition(&body)? != *definition {
        return Err("rule fields cannot be represented without changing their meaning".into());
    }
    let policies: BTreeSet<_> = crate::profile::BUILTIN_POLICIES
        .iter()
        .map(|name| (*name).to_string())
        .chain(definition.policy.iter().cloned())
        .collect();
    crate::profile::validate_rule_line(&body, &policies)?;
    let entries = rule_profile_entries(&format!("[Rule]\n{body}\n"))?;
    if entries.len() != 1
        || entries[0].definition.as_ref() != Some(definition)
        || entries[0].requirement.is_some()
    {
        return Err("rule fields cannot introduce comments or conditions".into());
    }
    Ok(body)
}

pub fn rule_profile_entries(source: &str) -> Result<Vec<RuleProfileEntry>, String> {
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
    for section in profile.sections_named("Rule") {
        for entry in &section.entries {
            if let Entry::List {
                value,
                line,
                requirement,
                ..
            } = entry
            {
                let (definition, error) = match parse_rule_definition(value) {
                    Ok(definition) => (Some(definition), None),
                    Err(error) => (None, Some(error)),
                };
                entries.push(RuleProfileEntry {
                    line: *line,
                    section_line: section.line,
                    body: value.clone(),
                    raw_line: lines
                        .get(line - 1)
                        .ok_or("rule source line is missing")?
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

pub fn rule_profile_notes(source: &str) -> Result<Vec<RuleProfileNote>, String> {
    let profile = parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            keep_comments: true,
            ..Default::default()
        },
    )
    .map_err(|error| error.to_string())?;
    let lines: Vec<_> = source.split_inclusive('\n').collect();
    let mut notes = Vec::new();
    for section in profile.sections_named("Rule") {
        let start = notes.len();
        for entry in &section.entries {
            if let Entry::Comment { text, line, .. } = entry {
                notes.push(RuleProfileNote {
                    line: *line,
                    section_line: section.line,
                    raw_line: lines
                        .get(line - 1)
                        .ok_or("rule source line is missing")?
                        .to_string(),
                    text: text.clone(),
                    disabled: disabled_rule(text),
                });
            }
        }
        // Blank lines between entries separate groups of rules.
        let entry_lines = section.entries.iter().map(Entry::line);
        if let (Some(first), Some(last)) = (entry_lines.clone().min(), entry_lines.max()) {
            for line in first + 1..last {
                let raw = lines.get(line - 1).ok_or("rule source line is missing")?;
                if raw.trim().is_empty() {
                    notes.push(RuleProfileNote {
                        line,
                        section_line: section.line,
                        raw_line: raw.to_string(),
                        text: String::new(),
                        disabled: None,
                    });
                }
            }
        }
        notes[start..].sort_by_key(|note| note.line);
    }
    Ok(notes)
}

fn disabled_rule(text: &str) -> Option<RuleDefinition> {
    let body = text.strip_prefix('#')?;
    match rule_profile_entries(&format!("[Rule]\n{body}\n"))
        .ok()?
        .as_slice()
    {
        [entry] if entry.requirement.is_none() => entry.definition.clone(),
        _ => None,
    }
}

fn selected<'a>(
    entries: &'a [RuleProfileEntry],
    line: usize,
    raw: &str,
) -> Result<&'a RuleProfileEntry, String> {
    entries
        .iter()
        .find(|entry| entry.line == line && entry.raw_line == raw)
        .ok_or_else(|| "rule changed outside the editor; reopen the editor".into())
}

fn checked(source: String) -> Result<String, String> {
    if source.len() > crate::profile::parse::MAX_PROFILE_DOCUMENT_BYTES {
        return Err("edited profile exceeds the document size limit".into());
    }
    rule_profile_entries(&source)?;
    Ok(source)
}

pub fn update_rule_profile_entry(
    source: &str,
    line: usize,
    raw: &str,
    definition: &RuleDefinition,
) -> Result<String, String> {
    crate::profile::validate_profile_source_edit(source, source)?;
    let entries = rule_profile_entries(source)?;
    let entry = selected(&entries, line, raw)?;
    if entry.definition.as_ref() == Some(definition) {
        return Ok(source.into());
    }
    let body = serialize_rule_definition(definition)?;
    let offset: usize = source
        .split_inclusive('\n')
        .take(line - 1)
        .map(str::len)
        .sum();
    for (start, _) in raw.match_indices(&entry.body) {
        let mut result = source.to_string();
        result.replace_range(offset + start..offset + start + entry.body.len(), &body);
        let Ok(updated) = rule_profile_entries(&result) else {
            continue;
        };
        if updated.len() == entries.len()
            && updated.iter().zip(&entries).all(|(new, old)| {
                if old.line == line {
                    new.line == old.line
                        && new.section_line == old.section_line
                        && new.requirement == old.requirement
                        && new.definition.as_ref() == Some(definition)
                } else {
                    new == old
                }
            })
        {
            return checked(result);
        }
    }
    Err("rule cannot be changed without altering its annotations".into())
}

pub fn add_rule_profile_entry(
    source: &str,
    definition: &RuleDefinition,
    before: Option<(usize, &str)>,
    comment: Option<&str>,
) -> Result<String, String> {
    crate::profile::validate_profile_source_edit(source, source)?;
    let body = crate::profile::base::with_inline_comment(
        &serialize_rule_definition(definition)?,
        comment,
    )?;
    let entries = rule_profile_entries(source)?;
    let entry = if let Some((line, raw)) = before {
        Some(selected(&entries, line, raw)?)
    } else {
        entries.iter().find(|entry| {
            entry
                .definition
                .as_ref()
                .is_some_and(|definition| definition.rule_type.eq_ignore_ascii_case("FINAL"))
        })
    };
    let newline = if source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let declaration = format!("{body}{newline}");
    let result = if let Some(entry) = entry {
        let offset: usize = source
            .split_inclusive('\n')
            .take(entry.line - 1)
            .map(str::len)
            .sum();
        let mut result = source.to_string();
        result.insert_str(offset, &declaration);
        result
    } else {
        crate::profile::base::insert_profile_declaration(source, "Rule", &declaration)?
    };
    checked(result)
}

/// Deletes a rule or a comment line from a `[Rule]` section.
pub fn delete_rule_profile_entry(source: &str, line: usize, raw: &str) -> Result<String, String> {
    crate::profile::validate_profile_source_edit(source, source)?;
    let entries = rule_profile_entries(source)?;
    if selected(&entries, line, raw).is_err() {
        rule_profile_notes(source)?
            .iter()
            .find(|note| note.line == line && note.raw_line == raw)
            .ok_or("rule changed outside the editor; reopen the editor")?;
    }
    let offset = line_offset(source, line);
    let mut result = source.to_string();
    result.replace_range(offset..offset + raw.len(), "");
    checked(result)
}

/// Comments a rule out with `#`, or restores a rule disabled that way.
pub fn set_rule_profile_entry_enabled(
    source: &str,
    line: usize,
    raw: &str,
    enabled: bool,
) -> Result<String, String> {
    crate::profile::validate_profile_source_edit(source, source)?;
    let entries = rule_profile_entries(source)?;
    let notes = rule_profile_notes(source)?;
    let offset = line_offset(source, line);
    let mut result = source.to_string();
    let definition = if enabled {
        let note = notes
            .iter()
            .find(|note| note.line == line && note.raw_line == raw)
            .ok_or("rule changed outside the editor; reopen the editor")?;
        let definition = note
            .disabled
            .clone()
            .ok_or("this comment is not a disabled rule")?;
        let marker = raw.find('#').ok_or("this comment is not a disabled rule")?;
        let body = &raw[marker + 1..];
        let end = marker + 1 + body.len() - body.trim_start_matches([' ', '\t']).len();
        result.replace_range(offset + marker..offset + end, "");
        definition
    } else {
        let entry = selected(&entries, line, raw)?;
        if entry.requirement.is_some() {
            return Err("rules with conditions cannot be disabled".into());
        }
        let definition = entry
            .definition
            .clone()
            .ok_or("unknown rule types cannot be disabled")?;
        result.insert(offset + raw.len() - raw.trim_start().len(), '#');
        definition
    };
    let updated_entries = rule_profile_entries(&result)?;
    let updated_notes = rule_profile_notes(&result)?;
    let toggled = if enabled {
        updated_entries.iter().any(|entry| {
            entry.line == line
                && entry.requirement.is_none()
                && entry.definition.as_ref() == Some(&definition)
        })
    } else {
        updated_notes
            .iter()
            .any(|note| note.line == line && note.disabled.as_ref() == Some(&definition))
    };
    let unchanged = updated_entries
        .iter()
        .filter(|entry| entry.line != line)
        .eq(entries.iter().filter(|entry| entry.line != line))
        && updated_notes
            .iter()
            .filter(|note| note.line != line)
            .eq(notes.iter().filter(|note| note.line != line));
    if !toggled || !unchanged {
        return Err("rule cannot be toggled without altering its annotations".into());
    }
    checked(result)
}

fn line_offset(source: &str, line: usize) -> usize {
    source
        .split_inclusive('\n')
        .take(line - 1)
        .map(str::len)
        .sum()
}

pub fn move_rule_profile_entry(
    source: &str,
    line: usize,
    raw: &str,
    direction: i32,
) -> Result<String, String> {
    crate::profile::validate_profile_source_edit(source, source)?;
    if direction != -1 && direction != 1 {
        return Err("rule move direction must be -1 or 1".into());
    }
    let entries = rule_profile_entries(source)?;
    let entry = selected(&entries, line, raw)?;
    let index = entries
        .iter()
        .position(|candidate| candidate.line == line)
        .ok_or("rule is missing")?;
    let target_index = index
        .checked_add_signed(direction as isize)
        .ok_or("rule is already at the boundary")?;
    let target = entries
        .get(target_index)
        .filter(|target| target.section_line == entry.section_line)
        .ok_or("rules cannot be moved across section boundaries")?;
    let mut lines: Vec<String> = source.split_inclusive('\n').map(str::to_string).collect();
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
    fn codec_retains_logical_expressions_quoted_values_and_modifier_order() {
        for body in [
            "AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT-NO-DROP",
            "URL-REGEX,\"^https://example.test/a,b$\",\"Group With Space\",no-resolve,notification-text=\"one, two\",extended-matching",
            "DEST-PORT,>=49152,DIRECT",
            "FINAL,DIRECT,dns-failed",
            "PROCESS-NAME,MockApp,DIRECT,include-children",
        ] {
            let definition = parse_rule_definition(body).unwrap();
            let encoded = serialize_rule_definition(&definition).unwrap();
            assert_eq!(parse_rule_definition(&encoded).unwrap(), definition);
        }
        assert_eq!(
            parse_rule_modifiers("no-resolve,notification-text=\"one, two\",extended-matching")
                .unwrap(),
            [
                "no-resolve",
                "notification-text=\"one, two\"",
                "extended-matching"
            ]
        );
        assert!(parse_rule_modifiers("key=\"unterminated").is_err());
        let mut definition = parse_rule_definition("DOMAIN,example.test,DIRECT").unwrap();
        definition.value = Some("example.test\n[Proxy]".into());
        assert!(serialize_rule_definition(&definition).is_err());
        definition.value = Some("example.test #!MACOS-ONLY".into());
        assert!(serialize_rule_definition(&definition).is_err());
    }

    #[test]
    fn edits_preserve_conditions_comments_and_insert_before_final() {
        let source = "# keep\r\n[Rule]\r\n  DOMAIN,example.test,DIRECT  #!MACOS-ONLY # note\r\n# unchanged\r\nFINAL,DIRECT\r\n[Host]\r\nlocal.example.test = 192.0.2.1";
        let entries = rule_profile_entries(source).unwrap();
        let definition = parse_rule_definition("DOMAIN,example.test,REJECT").unwrap();
        let updated =
            update_rule_profile_entry(source, entries[0].line, &entries[0].raw_line, &definition)
                .unwrap();
        assert_eq!(
            updated,
            source.replace("DOMAIN,example.test,DIRECT", "DOMAIN,example.test,REJECT")
        );
        assert!(
            update_rule_profile_entry(source, entries[0].line, "changed", &definition).is_err()
        );
        let added = add_rule_profile_entry(source, &definition, None, None).unwrap();
        assert!(added.contains("DOMAIN,example.test,REJECT\r\nFINAL,DIRECT"));
        let noted =
            add_rule_profile_entry(source, &definition, None, Some(" note #!MACOS-ONLY ")).unwrap();
        assert!(noted.contains("DOMAIN,example.test,REJECT // note #!MACOS-ONLY\r\nFINAL,DIRECT"));
        let noted_entries = rule_profile_entries(&noted).unwrap();
        assert!(
            noted_entries
                .iter()
                .any(|entry| entry.body == "DOMAIN,example.test,REJECT"
                    && entry.requirement.is_none()
                    && entry.definition.as_ref() == Some(&definition))
        );
        assert!(add_rule_profile_entry(source, &definition, None, Some("a\nb")).is_err());
        assert!(added.ends_with("[Host]\r\nlocal.example.test = 192.0.2.1"));
        let deleted =
            delete_rule_profile_entry(source, entries[0].line, &entries[0].raw_line).unwrap();
        assert_eq!(deleted, source.replace(&entries[0].raw_line, ""));
        assert!(
            add_rule_profile_entry(
                source,
                &definition,
                Some((entries[0].line, "changed")),
                None
            )
            .is_err()
        );
        let managed = format!("#!MANAGED-CONFIG https://config.example.test/profile\r\n{source}");
        assert!(add_rule_profile_entry(&managed, &definition, None, None).is_err());
    }

    #[test]
    fn moves_keep_inline_annotations_and_eof_while_preserving_section_boundaries() {
        let source = "[Rule]\r\nDOMAIN,example.test,DIRECT #!MACOS-ONLY\r\n# positional comment\r\nFINAL,REJECT";
        let entries = rule_profile_entries(source).unwrap();
        let moved =
            move_rule_profile_entry(source, entries[0].line, &entries[0].raw_line, 1).unwrap();
        assert_eq!(
            moved,
            "[Rule]\r\nFINAL,REJECT\r\n# positional comment\r\nDOMAIN,example.test,DIRECT #!MACOS-ONLY"
        );
        let new = rule_profile_entries(&moved).unwrap();
        assert_eq!(
            move_rule_profile_entry(&moved, new[1].line, &new[1].raw_line, -1).unwrap(),
            source
        );
        let split = "[Rule]\nDOMAIN,example.test,DIRECT\n[Rule]\nFINAL,REJECT\n";
        let first = &rule_profile_entries(split).unwrap()[0];
        assert!(move_rule_profile_entry(split, first.line, &first.raw_line, 1).is_err());
        assert!(move_rule_profile_entry(split, first.line, &first.raw_line, -1).is_err());
        assert!(move_rule_profile_entry(split, first.line, &first.raw_line, 2).is_err());
    }

    #[test]
    fn notes_identify_disabled_rules_that_toggle_and_delete_in_place() {
        let source = "[Rule]\r\n# Example services\r\n  # DOMAIN-SUFFIX,example.test,DIRECT,no-resolve\r\nDOMAIN,a.example.test,REJECT\r\nDOMAIN,b.example.test,DIRECT #!MACOS-ONLY\r\n#DOMAIN,c.example.test,DIRECT #!MACOS-ONLY\r\nFINAL,DIRECT";
        let notes = rule_profile_notes(source).unwrap();
        assert_eq!(
            notes
                .iter()
                .map(|note| (note.line, note.text.as_str(), note.disabled.is_some()))
                .collect::<Vec<_>>(),
            [
                (2, "# Example services", false),
                (3, "# DOMAIN-SUFFIX,example.test,DIRECT,no-resolve", true),
                (6, "#DOMAIN,c.example.test,DIRECT #!MACOS-ONLY", false),
            ]
        );
        assert_eq!(
            notes[1].disabled.as_ref().unwrap().modifiers,
            ["no-resolve"]
        );
        let enabled = set_rule_profile_entry_enabled(source, 3, &notes[1].raw_line, true).unwrap();
        assert_eq!(
            enabled,
            source.replace("  # DOMAIN-SUFFIX", "  DOMAIN-SUFFIX")
        );
        let entries = rule_profile_entries(source).unwrap();
        let disabled =
            set_rule_profile_entry_enabled(source, entries[0].line, &entries[0].raw_line, false)
                .unwrap();
        assert_eq!(
            disabled,
            source.replace("\nDOMAIN,a.example", "\n#DOMAIN,a.example")
        );
        assert_eq!(
            set_rule_profile_entry_enabled(&disabled, 4, "#DOMAIN,a.example.test,REJECT\r\n", true)
                .unwrap(),
            source
        );
        for (line, raw, enabled) in [
            (entries[1].line, entries[1].raw_line.as_str(), false),
            (2, notes[0].raw_line.as_str(), true),
            (6, notes[2].raw_line.as_str(), true),
            (3, "changed", true),
        ] {
            assert!(set_rule_profile_entry_enabled(source, line, raw, enabled).is_err());
        }
        assert_eq!(
            delete_rule_profile_entry(source, 2, &notes[0].raw_line).unwrap(),
            source.replace("# Example services\r\n", "")
        );
        assert!(delete_rule_profile_entry(source, 2, "changed").is_err());

        let grouped =
            "[Rule]\n\nDOMAIN,a.example.test,DIRECT\n \n# tail\nFINAL,DIRECT\n\n[General]\n";
        let notes = rule_profile_notes(grouped).unwrap();
        assert_eq!(
            notes
                .iter()
                .map(|note| (note.line, note.raw_line.as_str(), note.text.as_str()))
                .collect::<Vec<_>>(),
            [(4, " \n", ""), (5, "# tail\n", "# tail")]
        );
        assert_eq!(
            delete_rule_profile_entry(grouped, 4, " \n").unwrap(),
            grouped.replace("\n \n", "\n")
        );
        let entries = rule_profile_entries(grouped).unwrap();
        assert!(
            set_rule_profile_entry_enabled(grouped, entries[0].line, &entries[0].raw_line, false)
                .is_ok()
        );
    }
}
