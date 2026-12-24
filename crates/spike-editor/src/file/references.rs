//! Lossless physical file-reference edits for configuration rename transactions.
//! Resolution and graph validation belong to the transaction planner. This
//! layer only identifies structured fields and changes one verified occurrence.

use crate::profile::{self, Entry};
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAX_DOCUMENT_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileReferenceKind {
    Include,
    RuleSet,
    DomainSet,
    PolicyPath,
    ScriptPath,
    MapLocalData,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileProfileReference {
    pub line: usize,
    pub kind: FileReferenceKind,
    pub value: String,
    /// Identifies duplicate path fields on the same physical line.
    pub field: String,
}

struct LineShape {
    value: Value,
    references: Vec<FileProfileReference>,
}

fn shape(section: &str, entry: &Entry) -> Result<LineShape> {
    let mut value = serde_json::to_value(entry)?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| anyhow!("Invalid source entry"))?;
    for key in ["raw", "line", "file"] {
        object.remove(key);
    }
    let mut references = Vec::new();
    let mut add = |kind, reference: &str, field: String| {
        if !crate::runtime::provider::remote_cache::looks_like_url(reference) {
            references.push(FileProfileReference {
                line: entry.line(),
                kind,
                value: reference.to_string(),
                field,
            });
        }
    };
    match entry {
        Entry::Include { paths, .. } => {
            for (index, path) in paths.iter().enumerate() {
                add(FileReferenceKind::Include, path, format!("/paths/{index}"));
            }
        }
        Entry::List { value: body, .. } if matches!(section, "Rule" | "Sub Rule" | "Ruleset") => {
            let rule = profile::parse_rule_line(body)
                .map_err(|_| anyhow!("Cannot inspect rule file references"))?;
            if matches!(
                rule.rtype.to_ascii_uppercase().as_str(),
                "RULE-SET" | "DOMAIN-SET"
            ) {
                if let Some(reference) = &rule.value {
                    let kind = if rule.rtype.eq_ignore_ascii_case("RULE-SET") {
                        FileReferenceKind::RuleSet
                    } else {
                        FileReferenceKind::DomainSet
                    };
                    add(kind, reference, "/value/value".into());
                }
                object.insert(
                    "value".into(),
                    json!({
                        "type": rule.rtype, "value": rule.value, "policy": rule.policy,
                        "flags": rule.flags, "parameters": rule.params,
                    }),
                );
            }
        }
        Entry::Named { name, .. } if section == "Host" => {
            if let Some((kind, reference)) = profile::host_set_reference(name) {
                add(
                    if kind == "RULE-SET" {
                        FileReferenceKind::RuleSet
                    } else {
                        FileReferenceKind::DomainSet
                    },
                    reference,
                    "/name/reference".into(),
                );
                object.insert(
                    "name".into(),
                    json!({
                        "prefix": name.split_once(':').unwrap().0,
                        "reference": reference,
                    }),
                );
            }
        }
        Entry::Named { body, .. } if section == "Proxy Group" => {
            let definition = profile::parse_group_definition(body)
                .map_err(|_| anyhow!("Cannot inspect group file references"))?;
            for (index, (key, reference)) in definition.parameters.iter().enumerate() {
                if key.eq_ignore_ascii_case("policy-path") {
                    add(
                        FileReferenceKind::PolicyPath,
                        reference,
                        format!("/body/parameters/{index}/1"),
                    );
                }
            }
            object.insert("body".into(), serde_json::to_value(definition)?);
        }
        Entry::Named { body, .. } if matches!(section, "Script" | "Scripting") => {
            let inspection = crate::runtime::inspect_script_declaration(body)
                .map_err(|_| anyhow!("Cannot inspect script file references"))?;
            for (index, [key, reference]) in inspection.definition.parameters.iter().enumerate() {
                if key.eq_ignore_ascii_case("script-path") {
                    add(
                        FileReferenceKind::ScriptPath,
                        reference,
                        format!("/body/parameters/{index}/1"),
                    );
                }
            }
            object.insert("body".into(), serde_json::to_value(inspection.definition)?);
        }
        Entry::List { value: body, .. } if section == "Map Local" => {
            let tokens = crate::runtime::http_inspect::map_local::tokenize_map_local(body);
            let parameters: Vec<_> = tokens
                .iter()
                .enumerate()
                .skip(1)
                .filter_map(|(index, token)| {
                    token.split_once('=').map(|(key, val)| (index, key, val))
                })
                .collect();
            let data_type = parameters
                .iter()
                .rev()
                .find(|(_, key, _)| key.eq_ignore_ascii_case("data-type"))
                .map(|(_, _, val)| *val)
                .unwrap_or("file");
            if data_type == "file"
                && let Some((index, _, reference)) = parameters
                    .iter()
                    .rev()
                    .find(|(_, key, _)| key.eq_ignore_ascii_case("data"))
            {
                // Keep the parameter key in the shape, rather than treating the
                // whole data token as a path that could replace another option.
                add(
                    FileReferenceKind::MapLocalData,
                    reference,
                    format!("/value/{index}/1"),
                );
            }
            object.insert(
                "value".into(),
                Value::Array(
                    tokens
                        .into_iter()
                        .map(|token| {
                            if let Some((key, val)) = token.split_once('=') {
                                json!([key, val])
                            } else {
                                json!(token)
                            }
                        })
                        .collect(),
                ),
            );
        }
        _ => {}
    }
    Ok(LineShape { value, references })
}

/// Lists syntactic local paths, including built-in/named ruleset tokens. The
/// graph planner must distinguish those tokens from physical file references.
/// Module argument expansion and nested resources require graph-level context.
pub fn file_profile_references(source: &str) -> Result<Vec<FileProfileReference>> {
    ensure!(
        source.len() <= MAX_DOCUMENT_BYTES,
        "Configuration source exceeds the size limit"
    );
    // A YAML configuration is not written back, so it offers no reference to
    // rewrite; the files it names still count as its dependencies.
    if profile::is_yaml_config(source) {
        return Ok(Vec::new());
    }
    let profile = profile::parse_physical_str(source)
        .map_err(|_| anyhow!("Cannot inspect configuration file references"))?;
    let mut references = Vec::new();
    for section in &profile.sections {
        for entry in &section.entries {
            references.extend(shape(&section.name, entry)?.references);
        }
    }
    Ok(references)
}

/// Compare physical configuration semantics after shared rename proposals are
/// combined. Module arguments are checked through their expanded instances by
/// the graph planner, rather than as unrelated declaration text here.
pub(crate) fn rename_configuration_shape(source: &str) -> Result<Value> {
    ensure!(
        source.len() <= MAX_DOCUMENT_BYTES,
        "Configuration source exceeds the size limit"
    );
    if profile::is_yaml_config(source) {
        return Ok(Value::String(source.to_string()));
    }
    let parsed = profile::parse_physical_str(source)
        .map_err(|_| anyhow!("Cannot inspect configuration file references"))?;
    let mut sections = Vec::new();
    for section in &parsed.sections {
        let mut entries = Vec::new();
        for entry in &section.entries {
            if matches!(entry, Entry::Comment { .. }) {
                continue;
            }
            let mut value = shape(&section.name, entry)?.value;
            if section.name == "Module"
                && let Entry::Named { body, .. } = entry
            {
                let fields = profile::split_rule_csv(body)
                    .map_err(|_| anyhow!("Could not verify module sources"))?;
                value["body"] = json!(fields.first().copied().unwrap_or_default());
            }
            entries.push(value);
        }
        sections.push(json!({"header":section.raw_name, "entries":entries}));
    }
    let metadata: Vec<_> = parsed
        .meta
        .iter()
        .filter(|meta| !meta.key.eq_ignore_ascii_case("arguments"))
        .map(|meta| json!({"key":meta.key, "value":meta.value}))
        .collect();
    Ok(json!({"sections":sections, "metadata":metadata}))
}

/// Inspect a physical ruleset without introducing section headers into its
/// stored content. Line numbers remain relative to the original resource.
/// A YAML payload list names no files: its items cannot be rule sets.
pub fn ruleset_file_references(source: &str) -> Result<Vec<FileProfileReference>> {
    if profile::is_payload_list(source) {
        return Ok(Vec::new());
    }
    let wrapped = format!("[Ruleset]\n{source}");
    let mut references = file_profile_references(&wrapped)?;
    for reference in &mut references {
        reference.line -= 1;
    }
    Ok(references)
}

pub fn update_ruleset_file_reference(
    source: &str,
    selected: &FileProfileReference,
    expected_raw_line: &str,
    replacement: &str,
) -> Result<String> {
    let mut selected = selected.clone();
    selected.line = selected
        .line
        .checked_add(1)
        .ok_or_else(|| anyhow!("Invalid ruleset reference line"))?;
    let updated = update_file_profile_reference(
        &format!("[Ruleset]\n{source}"),
        &selected,
        expected_raw_line,
        replacement,
    )?;
    Ok(updated
        .strip_prefix("[Ruleset]\n")
        .ok_or_else(|| anyhow!("Ruleset header changed"))?
        .to_string())
}

/// Changes one bound path token without changing other fields, requirements,
/// comments, spacing, or line endings. Does not read, move, or create files.
pub fn update_file_profile_reference(
    source: &str,
    selected: &FileProfileReference,
    expected_raw_line: &str,
    replacement: &str,
) -> Result<String> {
    ensure!(
        source.len() <= MAX_DOCUMENT_BYTES,
        "Configuration source exceeds the size limit"
    );
    ensure!(
        !replacement.is_empty() && !replacement.contains(['\r', '\n', '\0']),
        "File reference must be nonempty single-line text"
    );
    ensure!(
        replacement.len() <= MAX_DOCUMENT_BYTES
            && !replacement.contains("#!")
            && !replacement.contains("//!")
            && !crate::runtime::provider::remote_cache::looks_like_url(replacement),
        "File reference cannot introduce directives or remote sources"
    );
    let original = profile::parse_physical_str(source)
        .map_err(|_| anyhow!("Cannot inspect configuration file references"))?;
    ensure!(
        !original
            .meta
            .iter()
            .any(|meta| meta.key.eq_ignore_ascii_case("MANAGED-CONFIG")),
        "Managed configuration sources are read-only"
    );
    let mut lines: Vec<_> = source.split_inclusive('\n').collect();
    let index = selected
        .line
        .checked_sub(1)
        .ok_or_else(|| anyhow!("File reference moved; reopen the file action"))?;
    ensure!(
        lines.get(index).copied() == Some(expected_raw_line),
        "Configuration source changed; reopen the file action"
    );
    let (section, entry) = original
        .sections
        .iter()
        .find_map(|section| {
            section
                .entries
                .iter()
                .find(|entry| entry.line() == selected.line)
                .map(|entry| (section, entry))
        })
        .ok_or_else(|| anyhow!("File reference moved; reopen the file action"))?;
    let mut expected = shape(&section.name, entry)?;
    ensure!(
        expected.references.contains(selected),
        "File reference changed; reopen the file action"
    );
    if selected.value == replacement {
        return Ok(source.to_string());
    }
    *expected
        .value
        .pointer_mut(&selected.field)
        .ok_or_else(|| anyhow!("Invalid file reference field"))? = json!(replacement);
    // Quoted values store `\` and `"` escaped, as Windows paths usually are.
    let escape = |value: &str| value.replace('\\', "\\\\").replace('"', "\\\"");
    let mut spellings = vec![(selected.value.clone(), replacement.to_owned())];
    if escape(&selected.value) != selected.value || escape(replacement) != replacement {
        spellings.push((escape(&selected.value), escape(replacement)));
    }
    let candidates = spellings.iter().flat_map(|(old, new)| {
        expected_raw_line
            .match_indices(old.as_str())
            .map(move |(start, _)| {
                let mut candidate = expected_raw_line.to_string();
                candidate.replace_range(start..start + old.len(), new);
                candidate
            })
    });
    for candidate in candidates {
        let single = format!("[{}]\n{candidate}", section.raw_name);
        let Ok(parsed) = profile::parse_physical_str(&single) else {
            continue;
        };
        let entries: Vec<_> = parsed
            .sections
            .iter()
            .flat_map(|section| &section.entries)
            .collect();
        if entries.len() == 1
            && shape(&section.name, entries[0]).is_ok_and(|actual| actual.value == expected.value)
        {
            ensure!(
                source.len() - expected_raw_line.len() + candidate.len() <= MAX_DOCUMENT_BYTES,
                "Edited configuration exceeds the size limit"
            );
            lines[index] = &candidate;
            return Ok(lines.concat());
        }
    }
    Err(anyhow!(
        "File reference cannot be updated without changing other fields or annotations"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edit(source: &str, kind: FileReferenceKind, old: &str, new: &str) -> String {
        let selected = file_profile_references(source)
            .unwrap()
            .into_iter()
            .find(|item| item.kind == kind && item.value == old)
            .unwrap();
        let raw = source.split_inclusive('\n').nth(selected.line - 1).unwrap();
        update_file_profile_reference(source, &selected, raw, new).unwrap()
    }

    #[test]
    fn keeps_includes_comments_crlf_and_unparsed_requirement_text() {
        let source = "# Old.conf\r\n[Rule]\r\n  #!include Old.conf, Other.conf  # Old.conf\r\n#!REQUIREMENT VERSION>=5 #!include Old.conf\r\nFINAL,DIRECT";
        let updated = edit(source, FileReferenceKind::Include, "Old.conf", "New.conf");
        assert_eq!(
            updated,
            source.replacen("#!include Old.conf", "#!include New.conf", 1)
        );
        // A leading requirement is a line condition, so its include remains a
        // separate reference and is not rewritten with the selected field.
        let references = file_profile_references(&updated).unwrap();
        assert_eq!(references.len(), 3);
        assert_eq!(
            (references[2].line, references[2].value.as_str()),
            (4, "Old.conf")
        );
    }

    #[test]
    fn duplicate_include_fields_are_individually_bound() {
        let source = "[Rule]\n#!include Old.conf, Old.conf\n";
        let refs = file_profile_references(source).unwrap();
        assert_eq!(refs.len(), 2);
        let updated = update_file_profile_reference(
            source,
            &refs[1],
            "#!include Old.conf, Old.conf\n",
            "New.conf",
        )
        .unwrap();
        assert_eq!(updated, "[Rule]\n#!include Old.conf, New.conf\n");
    }

    #[test]
    fn rules_keep_policy_modifiers_and_annotations_with_matching_text() {
        let source = "[Rule]\n  RULE-SET, Old.conf, Old.conf, no-resolve #!MACOS-ONLY # Old.conf\n[Ruleset nested]\nDOMAIN-SET,Old.conf\n";
        let updated = edit(source, FileReferenceKind::RuleSet, "Old.conf", "New.conf");
        assert_eq!(
            updated,
            source.replacen("RULE-SET, Old.conf", "RULE-SET, New.conf", 1)
        );
        assert_eq!(file_profile_references(source).unwrap().len(), 2);
    }

    #[test]
    fn host_names_keep_mapping_and_condition() {
        let source = "[Host]\nRULE-SET: Old.conf = server:system #!MACOS-ONLY # Old.conf\n";
        assert_eq!(
            edit(source, FileReferenceKind::RuleSet, "Old.conf", "New.conf"),
            source.replacen("RULE-SET: Old.conf", "RULE-SET: New.conf", 1)
        );
    }

    #[test]
    fn groups_preserve_same_named_members_and_parameter_order() {
        let source = "[Proxy Group]\nOld.conf = select, Old.conf, policy-path=Old.conf, policy-path=Other.conf # Old.conf\n";
        assert_eq!(
            edit(
                source,
                FileReferenceKind::PolicyPath,
                "Old.conf",
                "New.conf"
            ),
            source.replacen("policy-path=Old.conf", "policy-path=New.conf", 1)
        );
    }

    #[test]
    fn scripts_preserve_legacy_and_modern_syntax() {
        for body in [
            "type=http-request,pattern=^https://example.test/Old.conf,script-path=Old.conf,timeout=3",
            "http-request ^https://example.test/Old.conf script-path=Old.conf,timeout=3",
        ] {
            let source = format!("[Scripting]\nOld.conf = {body} # Old.conf\n");
            assert_eq!(
                edit(
                    &source,
                    FileReferenceKind::ScriptPath,
                    "Old.conf",
                    "New.conf"
                ),
                source.replacen("script-path=Old.conf", "script-path=New.conf", 1)
            );
        }
    }

    #[test]
    fn map_local_only_edits_effective_file_data_and_keeps_quotes() {
        let source = "[Map Local]\n^https://example.test/Old.conf data=Unused.conf data=\"Old.conf\" status-code=200 # Old.conf\n^https://example.test/text data=Old.conf data-type=text\n";
        let refs = file_profile_references(source).unwrap();
        assert_eq!(refs.len(), 1);
        assert_eq!(
            edit(
                source,
                FileReferenceKind::MapLocalData,
                "Old.conf",
                "New.conf"
            ),
            source.replacen("data=\"Old.conf\"", "data=\"New.conf\"", 1)
        );
    }

    #[test]
    fn quoted_references_keep_their_escapes() {
        let source = "[Map Local]\n^https://example.test/file data=\"C:\\\\Data\\\\Old.conf\"\n";
        assert_eq!(
            edit(
                source,
                FileReferenceKind::MapLocalData,
                "C:\\Data\\Old.conf",
                "C:\\Data\\New.conf"
            ),
            source.replace("Old.conf", "New.conf")
        );
    }

    #[test]
    fn rejects_stale_fields_managed_sources_and_injected_declarations() {
        let source = "[Rule]\n#!include Old.conf\n";
        let mut selected = file_profile_references(source).unwrap().remove(0);
        for replacement in [
            "New.conf, Extra.conf",
            "New.conf #!MACOS-ONLY",
            "New.conf\n[Host]",
        ] {
            assert!(
                update_file_profile_reference(
                    source,
                    &selected,
                    "#!include Old.conf\n",
                    replacement
                )
                .is_err()
            );
        }
        assert!(
            update_file_profile_reference(source, &selected, "#!include Other.conf\n", "New.conf")
                .is_err()
        );
        selected.field = "/paths/99".into();
        assert!(
            update_file_profile_reference(source, &selected, "#!include Old.conf\n", "New.conf")
                .is_err()
        );
        let source = "#!MANAGED-CONFIG https://config.example.test/profile?token=mock-secret\n[Rule]\n#!include Old.conf\n";
        let selected = file_profile_references(source).unwrap().remove(0);
        let error =
            update_file_profile_reference(source, &selected, "#!include Old.conf\n", "New.conf")
                .unwrap_err()
                .to_string();
        assert!(!error.contains("mock-secret"));
        assert!(error.contains("read-only"));
    }

    #[test]
    fn remote_and_unrelated_values_are_not_file_references() {
        let source = "[Rule]\nRULE-SET,https://config.example.test/rules,DIRECT\nDOMAIN,Old.conf,DIRECT\n[Host]\nOld.conf = 203.0.113.1\n[Script]\nInline = true\n[Unknown]\nValue = Old.conf\n";
        assert!(file_profile_references(source).unwrap().is_empty());
    }

    #[test]
    fn payload_lists_have_no_file_references() {
        let source = "payload:\n  - '+.example.test'\n  - DOMAIN,Old.conf\n";
        assert!(ruleset_file_references(source).unwrap().is_empty());
    }

    #[test]
    fn nested_rulesets_preserve_physical_lines_and_no_final_newline() {
        let source = "# Old.conf\r\nRULE-SET,Old.conf,DIRECT # Old.conf\r\nDOMAIN,example.test";
        let selected = ruleset_file_references(source).unwrap().remove(0);
        assert_eq!(selected.line, 2);
        let updated = update_ruleset_file_reference(
            source,
            &selected,
            source.split_inclusive('\n').nth(1).unwrap(),
            "New.conf",
        )
        .unwrap();
        assert_eq!(
            updated,
            source.replacen("RULE-SET,Old.conf", "RULE-SET,New.conf", 1)
        );
    }
}
