//! Ordered physical Ruleset edits. Expanded reference validation belongs to the publisher.

use crate::profile::{Entry, ParseOptions, RuleArity, RuleDefinition, parse_str};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesetDefinition {
    pub rule_type: String,
    pub value: Option<String>,
    pub modifiers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RulesetProfileEntry {
    pub line: usize,
    pub section_line: usize,
    pub body: String,
    pub raw_line: String,
    pub requirement: Option<String>,
    pub definition: Option<RulesetDefinition>,
    pub error: Option<String>,
    /// Inline comment text without its delimiter.
    pub comment: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum RulesetProfileMutation {
    Add {
        definition: RulesetDefinition,
        before_line: Option<usize>,
        expected_raw_line: Option<String>,
        /// Inline comment written after the declaration as ` // …`.
        #[serde(default)]
        comment: Option<String>,
    },
    Update {
        line: usize,
        expected_raw_line: String,
        definition: RulesetDefinition,
        /// Absent or null keeps the current comment; `""` removes it. A new
        /// comment keeps the line's delimiter.
        #[serde(default)]
        comment: Option<String>,
    },
    Delete {
        line: usize,
        expected_raw_line: String,
    },
    Move {
        line: usize,
        expected_raw_line: String,
        direction: i32,
    },
}

pub fn parse_ruleset_definition(body: &str) -> Result<RulesetDefinition, String> {
    let rule = crate::profile::parse_rule_definition(body)
        .map_err(|_| "invalid ruleset member; edit unknown declarations as text")?;
    let schema =
        crate::profile::lookup_rule_type(&rule.rule_type).ok_or("unknown ruleset rule type")?;
    if matches!(schema.arity, RuleArity::Final | RuleArity::PolicyOnly) {
        return Err("this rule type is not allowed inside a ruleset".into());
    }
    if rule.policy.is_some() {
        return Err("ruleset members inherit policy from their reference".into());
    }
    if rule
        .modifiers
        .iter()
        .any(|flag| flag.eq_ignore_ascii_case("pre-matching"))
    {
        return Err("pre-matching belongs on the ruleset reference".into());
    }
    Ok(RulesetDefinition {
        rule_type: rule.rule_type,
        value: rule.value,
        modifiers: rule.modifiers,
    })
}

pub fn serialize_ruleset_definition(definition: &RulesetDefinition) -> Result<String, String> {
    let schema = crate::profile::lookup_rule_type(&definition.rule_type)
        .ok_or("unknown ruleset rule type")?;
    let value = definition.value.as_deref().ok_or("enter a ruleset value")?;
    let value = if matches!(schema.arity, RuleArity::Logical) {
        value.to_string()
    } else {
        crate::profile::base::encode_token(value).map_err(|_| "invalid ruleset value")?
    };
    let mut fields = vec![definition.rule_type.clone(), value];
    fields.extend(definition.modifiers.iter().cloned());
    let body = fields.join(",");
    if body.contains(['\r', '\n', '\0']) || parse_ruleset_definition(&body)? != *definition {
        return Err("ruleset fields cannot change their meaning".into());
    }
    // Use the same policy injection as runtime expansion, then the ordinary
    // rule validator for values, expressions, and modifier applicability.
    let expanded = crate::profile::parse_rule_definition(&format!("{body},DIRECT"))
        .map_err(|_| "invalid ruleset member")?;
    if expanded
        != (RuleDefinition {
            rule_type: definition.rule_type.clone(),
            value: definition.value.clone(),
            policy: Some("DIRECT".into()),
            modifiers: definition.modifiers.clone(),
        })
    {
        return Err("ruleset fields cannot change their meaning".into());
    }
    crate::profile::serialize_rule_definition(&expanded)
        .map_err(|_| "invalid ruleset member fields")?;
    let entries = ruleset_profile_entries(&format!("[Ruleset Editor]\n{body}\n"), "Editor")?;
    if entries.len() != 1
        || entries[0].definition.as_ref() != Some(definition)
        || entries[0].requirement.is_some()
    {
        return Err("ruleset fields cannot introduce comments or conditions".into());
    }
    Ok(body)
}

fn checked_profile(source: &str, name: &str) -> Result<crate::profile::Profile, String> {
    crate::profile::section_keys::check_named_editor_target(source, "Ruleset", name, true)?;
    let profile = parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|_| "invalid ruleset source syntax")?;
    let matching: Vec<_> = profile
        .sections_named("Ruleset")
        .filter(|section| {
            section
                .arg
                .as_deref()
                .is_some_and(|arg| arg.eq_ignore_ascii_case(name))
        })
        .collect();
    if matching.len() > 1
        || matching
            .first()
            .is_some_and(|section| section.arg.as_deref() != Some(name))
    {
        return Err("ruleset names collide ignoring case; edit the configuration text".into());
    }
    Ok(profile)
}

pub fn ruleset_profile_entries(
    source: &str,
    name: &str,
) -> Result<Vec<RulesetProfileEntry>, String> {
    let profile = checked_profile(source, name)?;
    let lines: Vec<_> = source.split_inclusive('\n').collect();
    let mut entries = Vec::new();
    for section in profile
        .sections_named("Ruleset")
        .filter(|section| section.arg.as_deref() == Some(name))
    {
        for entry in &section.entries {
            if let Entry::List {
                value,
                line,
                requirement,
                ..
            } = entry
            {
                let (definition, error) = match parse_ruleset_definition(value) {
                    Ok(definition) => (Some(definition), None),
                    Err(error) => (None, Some(error)),
                };
                let raw_line = lines.get(line - 1).ok_or("ruleset line is missing")?;
                entries.push(RulesetProfileEntry {
                    line: *line,
                    section_line: section.line,
                    body: value.clone(),
                    raw_line: raw_line.to_string(),
                    requirement: requirement.clone(),
                    definition,
                    error,
                    comment: crate::profile::base::line_comment(
                        raw_line.trim_end_matches(['\r', '\n']),
                    )
                    .0,
                });
            }
        }
    }
    Ok(entries)
}

pub fn validate_ruleset_source_edit(
    original: &str,
    source: &str,
    name: &str,
) -> Result<(), String> {
    let previous = ruleset_profile_entries(original, name)?;
    for entry in ruleset_profile_entries(source, name)? {
        if !previous.iter().any(|old| old.body == entry.body) {
            serialize_ruleset_definition(&entry.definition.ok_or("Invalid Ruleset member")?)?;
        }
    }
    let outside = |text: &str| -> Result<(String, Vec<(String, String)>), String> {
        let profile = checked_profile(text, name)?;
        let lines: Vec<_> = text.split_inclusive('\n').collect();
        let mut result = String::new();
        let first = profile
            .sections
            .first()
            .map_or(lines.len(), |section| section.line - 1);
        result.extend(lines[..first].iter().copied());
        for (index, block) in profile.sections.iter().enumerate() {
            if block.name == "Ruleset" && block.arg.as_deref() == Some(name) {
                continue;
            }
            let end = profile
                .sections
                .get(index + 1)
                .map_or(lines.len(), |next| next.line - 1);
            result.extend(lines[block.line - 1..end].iter().copied());
        }
        Ok((
            result,
            profile
                .meta
                .iter()
                .map(|meta| (meta.key.clone(), meta.value.clone()))
                .collect(),
        ))
    };
    let before = outside(original)?;
    let after = outside(source)?;
    let delimiter = before.0 == original
        && !original.is_empty()
        && !original.ends_with('\n')
        && before.1 == after.1
        && (after.0 == format!("{original}\n") || after.0 == format!("{original}\r\n"));
    if before != after && !delimiter {
        return Err("section edit would change other sections or profile metadata".into());
    }
    crate::profile::validate_profile_source_edit(original, source)
}

/// Validate the expanded named set without network access or runtime startup.
pub fn validate_ruleset_file(
    path: &Path,
    name: &str,
    installed_dir: Option<&Path>,
) -> Result<(), String> {
    checked_profile("", name)?;
    let profile = crate::profile::parse_file(path, &ParseOptions::default())
        .map_err(|_| "cannot resolve ruleset configuration sources")?;
    let profile = crate::profile::apply_profile_modules_with_sources(
        profile,
        path,
        &ParseOptions::default(),
        installed_dir,
        &Default::default(),
        &Default::default(),
        &Default::default(),
    )
    .map_err(|_| "cannot resolve ruleset module sources")?;
    validate_ruleset_profile(
        &profile,
        path,
        name,
        &crate::profile::ExpandOptions {
            base_dir: path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf(),
            ..Default::default()
        },
    )
}

/// Validate a named set against a caller-owned, fully resolved namespace.
pub fn validate_ruleset_profile(
    profile: &crate::profile::Profile,
    path: &Path,
    name: &str,
    options: &crate::profile::ExpandOptions,
) -> Result<(), String> {
    checked_profile("", name)?;
    let sections: Vec<_> = profile
        .sections_named("Ruleset")
        .filter(|section| {
            section
                .arg
                .as_deref()
                .is_some_and(|arg| arg.eq_ignore_ascii_case(name))
        })
        .collect();
    if sections.len() != 1 || sections[0].arg.as_deref() != Some(name) {
        return Err("ruleset section is missing or has colliding headers".into());
    }
    validate_named_members(profile, name)?;
    if crate::profile::BUILTIN_RULESETS
        .iter()
        .any(|builtin| builtin.eq_ignore_ascii_case(name))
    {
        return Err("ruleset name is reserved for a built-in set".into());
    }
    let report = crate::profile::expand_set_reference(
        profile,
        "RULE-SET",
        name,
        sections[0].line,
        Some(path),
        options,
    );
    if report
        .diagnostics
        .iter()
        .chain(crate::profile::validate_rulesets(profile, options).iter())
        .any(|diagnostic| diagnostic.severity == crate::profile::Severity::Error)
    {
        return Err("ruleset expansion failed; check references, cycles, and source limits".into());
    }
    for expanded in report.rules {
        // Resolve syntax and values even for otherwise unreferenced local sets.
        let mut definition = crate::profile::parse_rule_definition(&expanded.rule.raw)
            .map_err(|_| "invalid expanded ruleset member")?;
        if crate::profile::lookup_rule_type(&definition.rule_type)
            .is_some_and(|schema| matches!(schema.arity, RuleArity::Final | RuleArity::PolicyOnly))
        {
            return Err("this rule type is not allowed inside a ruleset".into());
        }
        definition.policy = Some("DIRECT".into());
        crate::profile::serialize_rule_definition(&definition)
            .map_err(|_| "invalid expanded ruleset member fields")?;
    }
    Ok(())
}

fn validate_named_members(profile: &crate::profile::Profile, name: &str) -> Result<(), String> {
    let mut pending = vec![name.to_string()];
    let mut visited = BTreeSet::new();
    while let Some(name) = pending.pop() {
        if !visited.insert(name.to_ascii_lowercase()) {
            continue;
        }
        let sections: Vec<_> = profile
            .sections_named("Ruleset")
            .filter(|section| {
                section
                    .arg
                    .as_deref()
                    .is_some_and(|arg| arg.eq_ignore_ascii_case(&name))
            })
            .collect();
        if sections.len() != 1 {
            return Err("ruleset section is missing or has colliding headers".into());
        }
        for entry in &sections[0].entries {
            let Entry::List { value, .. } = entry else {
                return Err("ruleset has unresolved or unsupported source declarations".into());
            };
            let definition = parse_ruleset_definition(value)?;
            serialize_ruleset_definition(&definition)?;
            if definition.rule_type.eq_ignore_ascii_case("RULE-SET")
                && let Some(reference) = definition.value
                && !crate::profile::BUILTIN_RULESETS
                    .iter()
                    .any(|builtin| builtin.eq_ignore_ascii_case(&reference))
                && profile.sections_named("Ruleset").any(|section| {
                    section
                        .arg
                        .as_deref()
                        .is_some_and(|arg| arg.eq_ignore_ascii_case(&reference))
                })
            {
                pending.push(reference);
            }
        }
    }
    Ok(())
}

fn selected<'a>(
    entries: &'a [RulesetProfileEntry],
    line: usize,
    raw: &str,
) -> Result<&'a RulesetProfileEntry, String> {
    entries
        .iter()
        .find(|entry| entry.line == line && entry.raw_line == raw)
        .ok_or_else(|| "ruleset source changed; reload before editing".into())
}

fn offset(source: &str, line: usize) -> usize {
    source
        .split_inclusive('\n')
        .take(line - 1)
        .map(str::len)
        .sum()
}

/// Replace the declaration of `entry`, keeping its comment and annotations.
fn replace_member(
    source: &str,
    name: &str,
    entries: &[RulesetProfileEntry],
    entry: &RulesetProfileEntry,
    definition: &RulesetDefinition,
) -> Result<String, String> {
    let body = serialize_ruleset_definition(definition)?;
    let start = offset(source, entry.line);
    for (position, _) in entry.raw_line.match_indices(&entry.body) {
        let mut candidate = source.to_string();
        candidate.replace_range(start + position..start + position + entry.body.len(), &body);
        let updated = ruleset_profile_entries(&candidate, name)?;
        if updated.len() == entries.len()
            && updated.iter().zip(entries).all(|(new, old)| {
                if old.line == entry.line {
                    new.line == old.line
                        && new.section_line == old.section_line
                        && new.requirement == old.requirement
                        && new.comment == old.comment
                        && new.definition.as_ref() == Some(definition)
                } else {
                    new == old
                }
            })
        {
            return Ok(candidate);
        }
    }
    Err("ruleset edit would alter annotations".into())
}

/// Set or remove (`""`) the inline comment of the member on `line`, keeping
/// its declaration and annotations.
fn replace_member_comment(
    source: &str,
    name: &str,
    line: usize,
    comment: &str,
) -> Result<String, String> {
    let before = ruleset_profile_entries(source, name)?;
    let mut lines: Vec<_> = source.split_inclusive('\n').map(str::to_string).collect();
    let raw = lines.get(line - 1).ok_or("ruleset line is missing")?;
    let content = raw.trim_end_matches(['\r', '\n']);
    lines[line - 1] = format!(
        "{}{}",
        crate::profile::base::replace_inline_comment(content, comment)?,
        &raw[content.len()..]
    );
    let result = lines.concat();
    let after = ruleset_profile_entries(&result, name)?;
    let expected = Some(comment.trim()).filter(|comment| !comment.is_empty());
    let kept = before.len() == after.len()
        && before.iter().zip(&after).all(|(old, new)| {
            if old.line == line {
                new.line == old.line
                    && new.section_line == old.section_line
                    && new.body == old.body
                    && new.requirement == old.requirement
                    && new.definition == old.definition
                    && new.comment.as_deref() == expected
            } else {
                new == old
            }
        });
    if !kept {
        return Err("comment cannot be kept after this declaration".into());
    }
    Ok(result)
}

pub fn edit_ruleset_profile_entry(
    source: &str,
    name: &str,
    mutation: &RulesetProfileMutation,
) -> Result<String, String> {
    crate::profile::validate_profile_source_edit(source, source)?;
    let entries = ruleset_profile_entries(source, name)?;
    let mut result = source.to_string();
    match mutation {
        RulesetProfileMutation::Add {
            definition,
            before_line,
            expected_raw_line,
            comment,
        } => {
            let body = crate::profile::base::with_inline_comment(
                &serialize_ruleset_definition(definition)?,
                comment.as_deref(),
            )?;
            let newline = if source.contains("\r\n") {
                "\r\n"
            } else {
                "\n"
            };
            let declaration = format!("{body}{newline}");
            match (before_line, expected_raw_line) {
                (Some(line), Some(raw)) => {
                    let entry = selected(&entries, *line, raw)?;
                    result.insert_str(offset(source, entry.line), &declaration);
                }
                (None, None) => {
                    result = crate::profile::base::insert_named_profile_declaration(
                        source,
                        "Ruleset",
                        Some(name),
                        &declaration,
                    )?;
                }
                _ => {
                    return Err(
                        "ruleset insertion requires both line and source precondition".into(),
                    );
                }
            }
        }
        RulesetProfileMutation::Update {
            line,
            expected_raw_line,
            definition,
            comment,
        } => {
            let entry = selected(&entries, *line, expected_raw_line)?;
            let comment =
                crate::profile::base::comment_change(comment.as_deref(), entry.comment.as_deref());
            if entry.definition.as_ref() != Some(definition) {
                result = replace_member(source, name, &entries, entry, definition)?;
            }
            if let Some(comment) = comment {
                result = replace_member_comment(&result, name, *line, comment)?;
            }
        }
        RulesetProfileMutation::Delete {
            line,
            expected_raw_line,
        } => {
            let entry = selected(&entries, *line, expected_raw_line)?;
            let start = offset(source, *line);
            result.replace_range(start..start + entry.raw_line.len(), "");
        }
        RulesetProfileMutation::Move {
            line,
            expected_raw_line,
            direction,
        } => {
            if !matches!(direction, -1 | 1) {
                return Err("ruleset move direction must be -1 or 1".into());
            }
            let entry = selected(&entries, *line, expected_raw_line)?;
            let index = entries
                .iter()
                .position(|candidate| candidate.line == entry.line)
                .ok_or("ruleset member is missing")?;
            let target = index
                .checked_add_signed(*direction as isize)
                .and_then(|index| entries.get(index))
                .ok_or("ruleset member is at the boundary")?;
            let profile = checked_profile(source, name)?;
            if profile.sections_named("Ruleset").flat_map(|section| &section.entries)
                .any(|candidate| matches!(candidate, Entry::Include { line: include_line, .. }
                    if *include_line > entry.line.min(target.line) && *include_line < entry.line.max(target.line)))
            {
                return Err("ruleset members cannot be moved across includes".into());
            }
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
            result = lines.concat();
        }
    }
    if result.len() > crate::profile::parse::MAX_PROFILE_DOCUMENT_BYTES {
        return Err("edited profile exceeds the document size limit".into());
    }
    ruleset_profile_entries(&result, name)?;
    crate::profile::validate_profile_source_edit(source, &result)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ExpandOptions, expand_profile_rules};

    #[test]
    fn scoped_named_edits_preserve_other_sections_metadata_and_initial_delimiters() {
        let source = "#!name=Example\r\n[Rule]\r\nFINAL,DIRECT\r\n[Ruleset First]\r\nDOMAIN,example.test #!MACOS-ONLY\r\n[Ruleset Second]\r\nDOMAIN,other.example.test\r\n";
        let candidate = source.replace("DOMAIN,example.test", "DOMAIN,new.example.test");
        validate_ruleset_source_edit(source, &candidate, "First").unwrap();
        for invalid in [
            candidate.replace("FINAL,DIRECT", "FINAL,REJECT"),
            candidate.replace("other.example.test", "changed.example.test"),
            candidate.replace("#!name=Example", "#!name=Changed"),
            candidate.replace("DOMAIN,new.example.test", "UNKNOWN,new"),
        ] {
            assert!(validate_ruleset_source_edit(source, &invalid, "First").is_err());
        }
        validate_ruleset_source_edit(
            "# retained",
            "# retained\r\n[Ruleset First]\r\nDOMAIN,example.test\r\n",
            "First",
        )
        .unwrap();
        assert!(validate_ruleset_source_edit(source, &candidate, "first").is_err());
    }

    #[test]
    fn members_inherit_policy_and_validate_with_runtime_grammar() {
        for body in [
            "DOMAIN,example.test,extended-matching",
            "IP-CIDR,192.0.2.0/24,no-resolve",
            "DEST-PORT,>=49152",
            "AND,((PROTOCOL,UDP),(DEST-PORT,443))",
            "RULE-SET,Nested",
            "DOMAIN-SET,Domains",
            "URL-REGEX,\"^https://example.test/a,b$\"",
        ] {
            let definition = parse_ruleset_definition(body).unwrap();
            assert_eq!(
                parse_ruleset_definition(&serialize_ruleset_definition(&definition).unwrap())
                    .unwrap(),
                definition
            );
        }
        for body in [
            "FINAL",
            "FINAL,DIRECT",
            "DOMAIN,example.test,DIRECT",
            "DOMAIN,example.test,pre-matching",
        ] {
            assert!(parse_ruleset_definition(body).is_err(), "{body}");
        }
        let invalid = parse_ruleset_definition("DEST-PORT,invalid").unwrap();
        assert!(serialize_ruleset_definition(&invalid).is_err());
        let injection = RulesetDefinition {
            rule_type: "DOMAIN".into(),
            value: Some("example.test #!MACOS-ONLY".into()),
            modifiers: vec![],
        };
        assert!(serialize_ruleset_definition(&injection).is_err());
    }

    #[test]
    fn scoped_edits_preserve_annotations_conditions_and_newlines() {
        let source = "# keep\r\n[Ruleset First]\r\n  DOMAIN,one.example.test #!MACOS-ONLY # note\r\nDOMAIN,two.example.test\r\n[Ruleset Second]\r\nDOMAIN,other.example.test\r\n[Rule]\r\nRULE-SET,First,REJECT\r\nFINAL,DIRECT";
        let entries = ruleset_profile_entries(source, "First").unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].requirement.as_deref(), Some("#!MACOS-ONLY"));
        let definition = parse_ruleset_definition("DOMAIN,changed.example.test").unwrap();
        let updated = edit_ruleset_profile_entry(
            source,
            "First",
            &RulesetProfileMutation::Update {
                line: entries[0].line,
                expected_raw_line: entries[0].raw_line.clone(),
                definition: definition.clone(),
                comment: None,
            },
        )
        .unwrap();
        assert_eq!(
            updated,
            source.replace("DOMAIN,one.example.test", "DOMAIN,changed.example.test")
        );
        let inserted = edit_ruleset_profile_entry(
            source,
            "First",
            &RulesetProfileMutation::Add {
                definition,
                before_line: None,
                expected_raw_line: None,
                comment: None,
            },
        )
        .unwrap();
        assert_eq!(
            inserted,
            source.replace(
                "[Ruleset Second]",
                "DOMAIN,changed.example.test\r\n[Ruleset Second]"
            )
        );
        let noted = edit_ruleset_profile_entry(
            source,
            "Second",
            &RulesetProfileMutation::Add {
                definition: parse_ruleset_definition("DOMAIN,noted.example.test").unwrap(),
                before_line: None,
                expected_raw_line: None,
                comment: Some(" from browser ".into()),
            },
        )
        .unwrap();
        assert!(noted.contains("DOMAIN,noted.example.test // from browser\r\n[Rule]"));
        assert_eq!(ruleset_profile_entries(&noted, "Second").unwrap().len(), 2);
        let deleted = edit_ruleset_profile_entry(
            source,
            "First",
            &RulesetProfileMutation::Delete {
                line: entries[0].line,
                expected_raw_line: entries[0].raw_line.clone(),
            },
        )
        .unwrap();
        assert_eq!(deleted, source.replace(&entries[0].raw_line, ""));
        let profile = parse_str(&updated, &ParseOptions::default()).unwrap();
        let report = expand_profile_rules(
            &profile,
            &ExpandOptions {
                expand_local: true,
                ..Default::default()
            },
        );
        assert!(report.rules.iter().any(|entry| entry.rule.value.as_deref()
            == Some("changed.example.test")
            && entry.rule.policy.as_deref() == Some("REJECT")));
    }

    #[test]
    fn guards_reject_stale_managed_colliding_and_injected_targets() {
        let source = "[Ruleset First]\nDOMAIN,example.test\n";
        let mutation = RulesetProfileMutation::Delete {
            line: 2,
            expected_raw_line: "stale".into(),
        };
        assert!(edit_ruleset_profile_entry(source, "First", &mutation).is_err());
        for name in ["", " First", "First\n[Rule]", "First]", "first"] {
            assert!(ruleset_profile_entries(source, name).is_err());
        }
        assert!(
            ruleset_profile_entries(
                &format!("{source}[Ruleset FIRST]\nDOMAIN,other.example.test\n"),
                "First"
            )
            .is_err()
        );
        assert!(ruleset_profile_entries(&format!("{source}{source}"), "First").is_err());
        let entry = &ruleset_profile_entries(source, "First").unwrap()[0];
        let mutation = RulesetProfileMutation::Delete {
            line: entry.line + 1,
            expected_raw_line: entry.raw_line.clone(),
        };
        let managed = format!("#!MANAGED-CONFIG https://config.example.test/profile\n{source}");
        assert!(edit_ruleset_profile_entry(&managed, "First", &mutation).is_err());
    }

    #[test]
    fn ordering_preserves_eof_and_never_crosses_include_sources() {
        let source = "[Ruleset First]\r\nDOMAIN,one.example.test # note\r\n# positional\r\nDOMAIN,two.example.test";
        let first = &ruleset_profile_entries(source, "First").unwrap()[0];
        let moved = edit_ruleset_profile_entry(
            source,
            "First",
            &RulesetProfileMutation::Move {
                line: first.line,
                expected_raw_line: first.raw_line.clone(),
                direction: 1,
            },
        )
        .unwrap();
        assert_eq!(
            moved,
            "[Ruleset First]\r\nDOMAIN,two.example.test\r\n# positional\r\nDOMAIN,one.example.test # note"
        );
        let included = source.replace("# positional", "#!include child.list");
        let first = &ruleset_profile_entries(&included, "First").unwrap()[0];
        assert!(
            edit_ruleset_profile_entry(
                &included,
                "First",
                &RulesetProfileMutation::Move {
                    line: first.line,
                    expected_raw_line: first.raw_line.clone(),
                    direction: 1,
                }
            )
            .is_err()
        );
        let definition = parse_ruleset_definition("DOMAIN,new.example.test").unwrap();
        let added = edit_ruleset_profile_entry(
            &included,
            "First",
            &RulesetProfileMutation::Add {
                definition,
                before_line: None,
                expected_raw_line: None,
                comment: None,
            },
        )
        .unwrap();
        assert!(added.contains("#!include child.list\r\n"));
        assert!(added.ends_with("DOMAIN,two.example.test\r\nDOMAIN,new.example.test\r\n"));
    }

    #[test]
    fn member_comments_are_listed_and_edited_with_their_delimiter() {
        let source = "[Ruleset Mock]\nDOMAIN,one.example.test // one\nDOMAIN,two.example.test #!MACOS-ONLY # two\nDOMAIN,three.example.test\nDOMAIN,four.example.test //\n[Rule]\nRULE-SET,Mock,REJECT\nFINAL,DIRECT\n";
        let entries = ruleset_profile_entries(source, "Mock").unwrap();
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.comment.as_deref())
                .collect::<Vec<_>>(),
            [Some("one"), Some("two"), None, Some("")]
        );
        let update = |index: usize, definition: &str, comment: Option<&str>| {
            edit_ruleset_profile_entry(
                source,
                "Mock",
                &RulesetProfileMutation::Update {
                    line: entries[index].line,
                    expected_raw_line: entries[index].raw_line.clone(),
                    definition: parse_ruleset_definition(definition).unwrap(),
                    comment: comment.map(str::to_owned),
                },
            )
        };
        for (index, definition, comment, from, to) in [
            (
                0,
                "DOMAIN,one.example.test",
                Some("changed"),
                "// one",
                "// changed",
            ),
            (0, "DOMAIN,one.example.test", Some(""), " // one", ""),
            (0, "DOMAIN,one.example.test", Some("one"), "", ""),
            (
                0,
                "DOMAIN,new.example.test",
                None,
                "one.example.test",
                "new.example.test",
            ),
            (
                1,
                "DOMAIN,two.example.test",
                Some("changed"),
                "# two",
                "# changed",
            ),
            (
                2,
                "DOMAIN,four.example.test",
                Some("added"),
                "DOMAIN,three.example.test",
                "DOMAIN,four.example.test // added",
            ),
            // A delimiter left without text is still removed.
            (
                3,
                "DOMAIN,four.example.test",
                Some(""),
                "DOMAIN,four.example.test //",
                "DOMAIN,four.example.test",
            ),
        ] {
            let updated = update(index, definition, comment).unwrap();
            assert_eq!(
                updated,
                source.replacen(from, to, 1),
                "{definition} {comment:?}"
            );
            let entry = &ruleset_profile_entries(&updated, "Mock").unwrap()[index];
            assert_eq!(entry.requirement, entries[index].requirement);
        }
        assert!(update(0, "DOMAIN,one.example.test", Some("two\nlines")).is_err());
    }
}
