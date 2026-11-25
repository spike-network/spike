//! Source-only relay policy settings; no device discovery or mesh service.

use crate::profile::section_keys::PONTE_EDITOR_KEYS;
use crate::profile::{ParseOptions, ProfileEntryValueChange, ProfileValueChange};
use serde::Serialize;
use std::path::Path;

#[derive(Serialize)]
pub struct PonteEditorField {
    pub key: &'static str,
    pub kind: &'static str,
    pub sensitive: bool,
    pub default_value: Option<&'static str>,
}

pub fn ponte_editor_fields() -> Vec<PonteEditorField> {
    PONTE_EDITOR_KEYS
        .iter()
        .map(|&key| PonteEditorField {
            key,
            kind: "string",
            sensitive: false,
            default_value: None,
        })
        .collect()
}

fn policies(key: &str, value: &str) -> Result<Vec<String>, String> {
    let tokens = crate::profile::rule_schema::split_rule_csv(value)
        .map_err(|_| "Invalid Ponte policy field")?;
    if key.eq_ignore_ascii_case("client-proxy-name") && tokens.len() != 1 {
        return Err("Ponte client policy requires one policy name".into());
    }
    let names: Vec<_> = tokens
        .into_iter()
        .map(crate::profile::rule_schema::unquote_token)
        .collect();
    if names.iter().any(|name| name.is_empty()) {
        return Err("Invalid Ponte policy field".into());
    }
    Ok(names)
}

pub(in crate::profile) fn references_policy(
    profile: &crate::profile::Profile,
    policy: &str,
) -> bool {
    profile.sections_named("Ponte").any(|section| {
        section.entries.iter().any(|entry| {
            let (key, value) = match entry {
                crate::profile::Entry::Named { name, body, .. } => (name, body),
                crate::profile::Entry::KeyValue { key, value, .. } => (key, value),
                _ => return false,
            };
            // Malformed fields retain their existing syntax error; only valid
            // fields can gain a missing-policy error after this edit.
            PONTE_EDITOR_KEYS
                .iter()
                .any(|known| key.eq_ignore_ascii_case(known))
                && policies(key, value).is_ok_and(|names| names.iter().any(|name| name == policy))
        })
    })
}

fn validate_source(source: &str) -> Result<(), String> {
    for entry in crate::profile::ponte_profile_entries(source)
        .map_err(|_| "Invalid Ponte source declarations")?
    {
        if PONTE_EDITOR_KEYS
            .iter()
            .any(|key| key.eq_ignore_ascii_case(&entry.key))
        {
            policies(&entry.key, &entry.value)?;
        }
    }
    Ok(())
}

pub fn validate_ponte_editor_file(path: &Path) -> Result<(), String> {
    let profile = crate::profile::parse_file(path, &ParseOptions::default())
        .map_err(|_| "Invalid Ponte profile sources")?;
    validate_ponte_editor_profile(&profile)
}

pub fn validate_ponte_editor_profile(profile: &crate::profile::Profile) -> Result<(), String> {
    let source = crate::profile::profile_section_view_source(profile, "Ponte", None, None)?;
    validate_source(&source)?;
    let names = profile.all_policy_names();
    for entry in crate::profile::ponte_profile_entries(&source)
        .map_err(|_| "Invalid Ponte source declarations")?
    {
        if !PONTE_EDITOR_KEYS
            .iter()
            .any(|key| key.eq_ignore_ascii_case(&entry.key))
        {
            continue;
        }
        for policy in policies(&entry.key, &entry.value)? {
            if !names.iter().any(|name| name == &policy) {
                return Err("Ponte references an undefined policy".into());
            }
        }
    }
    Ok(())
}

pub fn update_ponte_editor_source(
    source: &str,
    changes: &[ProfileValueChange],
    declarations: &[ProfileEntryValueChange],
) -> Result<String, String> {
    let entries = crate::profile::ponte_profile_entries(source)
        .map_err(|_| "Invalid Ponte source declarations")?;
    if changes.iter().any(|change| {
        declarations.iter().any(|declaration| {
            entries.iter().any(|entry| {
                entry.line == declaration.line && entry.key.eq_ignore_ascii_case(&change.key)
            })
        })
    }) {
        return Err("Ponte field cannot be edited in both forms at once".into());
    }
    let updated =
        crate::profile::general_editor::update_ponte_profile_entry_values(source, declarations)
            .map_err(|_| "Invalid or stale Ponte declaration edit")?;
    let updated = crate::profile::general_editor::update_ponte_profile_values(&updated, changes)
        .map_err(|_| "Invalid or stale Ponte field edit")?;
    validate_source(&updated)?;
    Ok(updated)
}

pub(in crate::profile) fn remove_policy_references(
    source: &str,
    old: &str,
    selected_lines: Option<&std::collections::BTreeSet<usize>>,
) -> Result<(String, usize), String> {
    let entries = crate::profile::ponte_profile_entries(source)
        .map_err(|_| "Invalid Ponte source declarations")?;
    let mut lines: Vec<String> = source.split_inclusive('\n').map(str::to_string).collect();
    let mut changed = 0;
    for entry in entries {
        if selected_lines.is_some_and(|selected| !selected.contains(&entry.line))
            || !PONTE_EDITOR_KEYS
                .iter()
                .any(|key| key.eq_ignore_ascii_case(&entry.key))
        {
            continue;
        }
        let names = policies(&entry.key, &entry.value)?;
        if !names.iter().any(|name| name == old) {
            continue;
        }
        let tokens = crate::profile::rule_schema::split_rule_csv(&entry.value)
            .map_err(|_| "Invalid Ponte policy field")?;
        let remaining: Vec<_> = tokens
            .into_iter()
            .filter(|token| !crate::profile::rule_schema::unquote_token(token).eq(old))
            .collect();
        let raw = &lines[entry.line - 1];
        let updated = if remaining.is_empty() {
            let comment = crate::profile::general_editor::retained_comment(raw);
            if comment.is_empty() {
                raw[raw.trim_end_matches(['\r', '\n']).len()..].to_string()
            } else {
                comment
            }
        } else {
            crate::profile::base::replace_line_value(
                "Ponte",
                raw,
                &entry.value,
                &remaining.join(", "),
                Some(&entry.key),
                entry.requirement.as_deref(),
            )?
        };
        lines[entry.line - 1] = updated;
        changed += 1;
    }
    let updated = lines.concat();
    if updated.len() > crate::profile::parse::MAX_PROFILE_DOCUMENT_BYTES {
        return Err("Ponte cleanup exceeds the document size limit".into());
    }
    Ok((updated, changed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{
        SectionKind, classify_section, delete_group_profile_entry, delete_proxy_profile_entry,
        ponte_profile_entries,
    };

    #[test]
    fn offline_node_and_group_deletion_remove_empty_fields_and_preserve_comments() {
        let source = "[Proxy]\nOld = direct\n[Ponte]\nclient-proxy-name = Old #!MACOS-ONLY # retained\nserver-proxy-name = Old, \"Old\" // retained server\nfuture = Old\n[Rule]\nFINAL,DIRECT\n";
        let node = delete_proxy_profile_entry(source, 2, "Old = direct\n").unwrap();
        assert!(!node.contains("client-proxy-name"));
        assert!(!node.contains("server-proxy-name"));
        assert!(node.contains("# retained\n// retained server\nfuture = Old\n"));
        assert!(!node.contains("#!MACOS-ONLY"));
        let group_source = source.replacen(
            "[Proxy]\nOld = direct",
            "[Proxy Group]\nOld = select,DIRECT",
            1,
        );
        let group = delete_group_profile_entry(&group_source, 2, "Old = select,DIRECT\n").unwrap();
        assert!(!group.contains("client-proxy-name"));
        assert!(!group.contains("server-proxy-name"));
    }

    #[test]
    fn edits_preserve_source_and_do_not_evaluate_conditions() {
        let source = "# keep\r\n[ponte]\r\nclient-proxy-name = Old #!MACOS-ONLY # keep\r\nfuture = retained\r\n[Rule]\r\nFINAL,DIRECT";
        let entry = ponte_profile_entries(source).unwrap().remove(0);
        let edit = ProfileEntryValueChange {
            line: entry.line,
            expected_raw_line: entry.raw_line,
            value: "\"New, Name\"".into(),
        };
        assert_eq!(
            update_ponte_editor_source(source, &[], &[edit]).unwrap(),
            source.replace("= Old", "= \"New, Name\"")
        );
        assert_eq!(classify_section("Ponte"), SectionKind::Unknown);
        assert_eq!(ponte_editor_fields().len(), 2);
        for value in ["", "Old,Other", "\"mock-secret", "Old,"] {
            assert!(policies("client-proxy-name", value).is_err());
        }
        assert_eq!(
            policies("server-proxy-name", "DIRECT, \"New, Name\"").unwrap(),
            ["DIRECT", "New, Name"]
        );
        assert!(
            update_ponte_editor_source(
                "",
                &[ProfileValueChange {
                    key: "server-proxy-name".into(),
                    expected_value: String::new(),
                    value: Some("Old,".into())
                }],
                &[]
            )
            .is_err()
        );
        assert_eq!(update_ponte_editor_source("", &[], &[]).unwrap(), "");
    }

    #[test]
    fn complete_file_checks_policy_references_across_sources() {
        let directory =
            std::env::temp_dir().join(format!("spike-ponte-editor-{}", rand::random::<u64>()));
        std::fs::create_dir(&directory).unwrap();
        let root = directory.join("Example.conf");
        let child = directory.join("Ponte.dconf");
        std::fs::write(
            &root,
            "[Proxy]\nRelay = direct\n[Ponte]\n#!include Ponte.dconf\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        std::fs::write(
            &child,
            "[Ponte]\nclient-proxy-name = Relay #!MACOS-ONLY\nserver-proxy-name = DIRECT, Relay\n",
        )
        .unwrap();
        validate_ponte_editor_file(&root).unwrap();
        std::fs::write(&child, "[Ponte]\nclient-proxy-name = mock-secret-policy\n").unwrap();
        let error = validate_ponte_editor_file(&root).unwrap_err();
        assert!(!error.contains("mock-secret-policy"));
        std::fs::remove_file(&child).unwrap();
        assert!(validate_ponte_editor_file(&root).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }
}
