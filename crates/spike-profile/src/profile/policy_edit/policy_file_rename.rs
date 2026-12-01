//! Plan policy renames across writable sources in a complete profile namespace.

use crate::profile::{Entry, ParseOptions, PolicyFileEdit, Profile, parse_file, parse_str};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const MAX_RENAME_FILES: usize = 128;
const MAX_RENAME_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy)]
enum RenameKind {
    Policy,
    Keystore,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyFileRenamePlan {
    /// Includes unchanged source snapshots for conflict checking before writes.
    pub documents: Vec<PolicyFileEdit>,
    pub external_references: bool,
    pub declarations_changed: usize,
    pub references_changed: usize,
}

pub fn plan_file_policy_rename(
    profile_path: &Path,
    selected_path: &Path,
    line: usize,
    expected_raw_line: &str,
    name: &str,
) -> Result<PolicyFileRenamePlan, String> {
    plan_file_rename(
        profile_path,
        selected_path,
        line,
        expected_raw_line,
        name,
        RenameKind::Policy,
    )
}

pub fn plan_file_keystore_rename(
    profile_path: &Path,
    selected_path: &Path,
    line: usize,
    expected_raw_line: &str,
    name: &str,
) -> Result<PolicyFileRenamePlan, String> {
    plan_file_rename(
        profile_path,
        selected_path,
        line,
        expected_raw_line,
        name,
        RenameKind::Keystore,
    )
}

/// Remove one declaration and its Ponte references only when no declaration of
/// the same policy remains. The plan contains all local snapshots and never writes.
pub fn plan_file_policy_delete(
    profile_path: &Path,
    selected_path: &Path,
    line: usize,
    expected_raw_line: &str,
) -> Result<PolicyFileRenamePlan, String> {
    let local_source = crate::profile::parse::read_bounded_text(
        selected_path,
        crate::profile::parse::MAX_PROFILE_DOCUMENT_BYTES,
    )
    .map_err(|error| error.to_string())?;
    let local = parse_str(
        &local_source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|error| error.to_string())?;
    let name = local
        .sections
        .iter()
        .filter(|section| matches!(section.name.as_str(), "Proxy" | "Proxy Group"))
        .flat_map(|section| &section.entries)
        .find_map(|entry| match entry {
            Entry::Named {
                name,
                line: entry_line,
                ..
            } if *entry_line == line => Some(name.as_str()),
            _ => None,
        })
        .ok_or("policy declaration moved or was removed; reopen the editor")?;
    if local
        .meta
        .iter()
        .any(|meta| meta.key.eq_ignore_ascii_case("MANAGED-CONFIG"))
    {
        return Err("managed profiles are read-only; create a local copy first".into());
    }
    // A no-op rename uses the same bounded source discovery and declaration
    // binding checks as rename, without rewriting any source bytes.
    let mut plan =
        plan_file_policy_rename(profile_path, selected_path, line, expected_raw_line, name)?;
    let selected_path = selected_path
        .canonicalize()
        .map_err(|error| error.to_string())?;
    let sources = |documents: &[PolicyFileEdit]| {
        documents
            .iter()
            .map(|document| (document.path.clone(), document.source.clone()))
            .collect()
    };
    let original = crate::profile::parse_file_with_local_sources(
        profile_path,
        &ParseOptions::default(),
        sources(&plan.documents),
    )
    .map_err(|error| error.to_string())?;
    let document = plan
        .documents
        .iter_mut()
        .find(|document| document.path == selected_path)
        .ok_or("selected declaration is not part of this profile")?;
    let mut lines: Vec<_> = document
        .source
        .split_inclusive('\n')
        .map(str::to_string)
        .collect();
    let selected = lines
        .get_mut(line.saturating_sub(1))
        .ok_or("policy source line is missing")?;
    if selected != expected_raw_line {
        return Err("policy declaration changed outside the editor; reopen the editor".into());
    }
    // Keep a blank line so the used-source line bindings stay stable during cleanup.
    *selected = selected[selected.trim_end_matches(['\r', '\n']).len()..].to_string();
    document.source = lines.concat();
    let candidate = crate::profile::parse_file_with_local_sources(
        profile_path,
        &ParseOptions::default(),
        sources(&plan.documents),
    )
    .map_err(|error| error.to_string())?;
    if !candidate
        .all_policy_names()
        .iter()
        .any(|remaining| remaining == name)
    {
        let mut used_lines: BTreeMap<PathBuf, BTreeSet<usize>> = BTreeMap::new();
        for section in original.sections_named("Ponte") {
            for entry in &section.entries {
                let path = entry
                    .file()
                    .ok_or("profile entry has no source file")?
                    .canonicalize()
                    .map_err(|error| error.to_string())?;
                used_lines.entry(path).or_default().insert(entry.line());
            }
        }
        for document in &mut plan.documents {
            if let Some(lines) = used_lines.get(&document.path) {
                let (source, changed) = crate::profile::ponte_editor::remove_policy_references(
                    &document.source,
                    name,
                    Some(lines),
                )?;
                if changed > 0 {
                    let profile = parse_str(
                        &document.original,
                        &ParseOptions {
                            expand_includes: false,
                            ..Default::default()
                        },
                    )
                    .map_err(|error| error.to_string())?;
                    if profile
                        .meta
                        .iter()
                        .any(|meta| meta.key.eq_ignore_ascii_case("MANAGED-CONFIG"))
                    {
                        return Err(
                            "deleting would modify a managed profile; create a local copy first"
                                .into(),
                        );
                    }
                }
                document.source = source;
                plan.references_changed += changed;
            }
        }
    }
    let candidate = crate::profile::parse_file_with_local_sources(
        profile_path,
        &ParseOptions::default(),
        sources(&plan.documents),
    )
    .map_err(|error| error.to_string())?;
    crate::profile::base::validate_local_edit(&original, &candidate)?;
    validate_ponte_references_after_removal(&candidate, name)?;
    if crate::profile::parse_port_forwarding(&original).is_ok() {
        crate::profile::parse_port_forwarding(&candidate).map_err(|error| error.to_string())?;
    }
    plan.declarations_changed = 1;
    if plan
        .documents
        .iter()
        .try_fold(0usize, |total, document| {
            total.checked_add(document.source.len())
        })
        .is_none_or(|bytes| bytes > MAX_RENAME_BYTES)
    {
        return Err("deleted profile sources exceed the size limit".into());
    }
    Ok(plan)
}

fn plan_file_rename(
    profile_path: &Path,
    selected_path: &Path,
    line: usize,
    expected_raw_line: &str,
    name: &str,
    kind: RenameKind,
) -> Result<PolicyFileRenamePlan, String> {
    let options = ParseOptions::default();
    let discovery = parse_file(profile_path, &options).map_err(|error| error.to_string())?;
    let paths = source_paths(profile_path, &discovery)?;
    let mut snapshots = BTreeMap::new();
    let mut total = 0usize;
    for path in &paths {
        let source = crate::profile::parse::read_bounded_text(
            path,
            crate::profile::parse::MAX_PROFILE_DOCUMENT_BYTES,
        )
        .map_err(|error| error.to_string())?;
        total = total
            .checked_add(source.len())
            .filter(|size| *size <= MAX_RENAME_BYTES)
            .ok_or("profile rename sources exceed the size limit")?;
        snapshots.insert(path.clone(), source);
    }
    // Reparse after discovery and verify the exact source snapshots. A changed
    // include graph must not produce a plan against unrelated file contents.
    let original = parse_file(profile_path, &options).map_err(|error| error.to_string())?;
    if original
        .meta
        .iter()
        .any(|meta| meta.key.eq_ignore_ascii_case("MANAGED-CONFIG"))
    {
        return Err("managed profiles are read-only; create a local copy first".into());
    }
    if source_paths(profile_path, &original)? != paths {
        return Err("profile sources changed while preparing the rename; reopen the editor".into());
    }
    for (path, source) in &snapshots {
        let current = crate::profile::parse::read_bounded_text(
            path,
            crate::profile::parse::MAX_PROFILE_DOCUMENT_BYTES,
        )
        .map_err(|error| error.to_string())?;
        if &current != source {
            return Err(
                "profile sources changed while preparing the rename; reopen the editor".into(),
            );
        }
    }
    plan_resolved_rename(
        &original,
        snapshots,
        selected_path,
        line,
        expected_raw_line,
        name,
        kind,
    )
}

/// Plan edits against a caller-bound namespace. Only supplied local documents
/// are writable; remote and module declarations remain in collision/reference checks.
/// The caller must bind the resolved profile to these snapshots and recheck its
/// dependencies before applying the returned plan. This function never writes.
pub fn plan_resolved_file_entry_rename(
    original: &Profile,
    snapshots: BTreeMap<PathBuf, String>,
    selected_path: &Path,
    line: usize,
    expected_raw_line: &str,
    name: &str,
    keystore: bool,
) -> Result<PolicyFileRenamePlan, String> {
    plan_resolved_rename(
        original,
        snapshots,
        selected_path,
        line,
        expected_raw_line,
        name,
        if keystore {
            RenameKind::Keystore
        } else {
            RenameKind::Policy
        },
    )
}

/// Remove one physical declaration from a bound namespace. Read-only declarations
/// participate in reference checks but only supplied snapshots may be changed.
pub fn plan_resolved_file_policy_delete(
    original: &Profile,
    snapshots: BTreeMap<PathBuf, String>,
    selected_path: &Path,
    line: usize,
    expected_raw_line: &str,
) -> Result<PolicyFileRenamePlan, String> {
    let selected_path = selected_path
        .canonicalize()
        .map_err(|error| error.to_string())?;
    let origin = |entry: &Entry| -> Result<PathBuf, String> {
        let path = entry.file().ok_or("profile entry has no source file")?;
        Ok(path.canonicalize().unwrap_or_else(|_| path.clone()))
    };
    let name = original
        .sections
        .iter()
        .filter(|section| matches!(section.name.as_str(), "Proxy" | "Proxy Group"))
        .flat_map(|section| &section.entries)
        .find_map(|entry| match entry {
            Entry::Named { name, .. }
                if entry.line() == line
                    && origin(entry).is_ok_and(|path| path == selected_path) =>
            {
                Some(name.as_str())
            }
            _ => None,
        })
        .ok_or("policy declaration moved or was removed; reopen the editor")?;
    let mut plan = plan_resolved_file_entry_rename(
        original,
        snapshots,
        &selected_path,
        line,
        expected_raw_line,
        name,
        false,
    )?;
    let document = plan
        .documents
        .iter_mut()
        .find(|document| document.path == selected_path)
        .ok_or("selected declaration is not part of this profile")?;
    let local_options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    let local = parse_str(&document.original, &local_options).map_err(|error| error.to_string())?;
    if local
        .meta
        .iter()
        .any(|meta| meta.key.eq_ignore_ascii_case("MANAGED-CONFIG"))
    {
        return Err("managed profiles are read-only; create a local copy first".into());
    }
    let mut lines: Vec<_> = document
        .source
        .split_inclusive('\n')
        .map(str::to_string)
        .collect();
    let selected = lines
        .get_mut(line.checked_sub(1).ok_or("policy source line is missing")?)
        .ok_or("policy source line is missing")?;
    *selected = selected[selected.trim_end_matches(['\r', '\n']).len()..].to_string();
    document.source = lines.concat();
    let mut candidate = original.clone();
    for section in &mut candidate.sections {
        let mut entries = Vec::new();
        for entry in std::mem::take(&mut section.entries) {
            if origin(&entry)? != selected_path || entry.line() != line {
                entries.push(entry);
            }
        }
        section.entries = entries;
    }
    if !candidate
        .all_policy_names()
        .iter()
        .any(|remaining| remaining == name)
    {
        let mut used_lines: BTreeMap<PathBuf, BTreeSet<usize>> = BTreeMap::new();
        for section in original.sections_named("Ponte") {
            for entry in &section.entries {
                used_lines
                    .entry(origin(entry)?)
                    .or_default()
                    .insert(entry.line());
            }
        }
        for document in &mut plan.documents {
            if let Some(lines) = used_lines.get(&document.path) {
                let (source, changed) = crate::profile::ponte_editor::remove_policy_references(
                    &document.source,
                    name,
                    Some(lines),
                )?;
                if changed == 0 {
                    continue;
                }
                let local = parse_str(&document.original, &local_options)
                    .map_err(|error| error.to_string())?;
                if local
                    .meta
                    .iter()
                    .any(|meta| meta.key.eq_ignore_ascii_case("MANAGED-CONFIG"))
                {
                    return Err(
                        "deleting would modify a managed profile; create a local copy first".into(),
                    );
                }
                let updated =
                    parse_str(&source, &local_options).map_err(|error| error.to_string())?;
                let replacements: BTreeMap<_, _> = updated
                    .sections_named("Ponte")
                    .flat_map(|section| &section.entries)
                    .map(|entry| (entry.line(), entry))
                    .collect();
                for section in candidate
                    .sections
                    .iter_mut()
                    .filter(|section| section.name == "Ponte")
                {
                    let mut entries = Vec::new();
                    for mut entry in std::mem::take(&mut section.entries) {
                        if origin(&entry)? == document.path {
                            let Some(replacement) = replacements.get(&entry.line()) else {
                                continue;
                            };
                            let file = entry.file().cloned();
                            entry = (*replacement).clone();
                            match &mut entry {
                                Entry::KeyValue { file: target, .. }
                                | Entry::Named { file: target, .. }
                                | Entry::List { file: target, .. }
                                | Entry::Include { file: target, .. }
                                | Entry::Comment { file: target, .. } => *target = file,
                            }
                        }
                        entries.push(entry);
                    }
                    section.entries = entries;
                }
                document.source = source;
                plan.references_changed += changed;
            }
        }
    }
    crate::profile::base::validate_local_edit(original, &candidate)?;
    validate_ponte_references_after_removal(&candidate, name)?;
    if crate::profile::parse_port_forwarding(original).is_ok() {
        crate::profile::parse_port_forwarding(&candidate).map_err(|error| error.to_string())?;
    }
    if plan
        .documents
        .iter()
        .try_fold(0usize, |total, document| {
            total.checked_add(document.source.len())
        })
        .is_none_or(|bytes| bytes > MAX_RENAME_BYTES)
    {
        return Err("deleted profile sources exceed the size limit".into());
    }
    plan.declarations_changed = 1;
    Ok(plan)
}

fn plan_resolved_rename(
    original: &Profile,
    snapshots: BTreeMap<PathBuf, String>,
    selected_path: &Path,
    line: usize,
    expected_raw_line: &str,
    name: &str,
    kind: RenameKind,
) -> Result<PolicyFileRenamePlan, String> {
    if original
        .meta
        .iter()
        .any(|meta| meta.key.eq_ignore_ascii_case("MANAGED-CONFIG"))
    {
        return Err("managed profiles are read-only; create a local copy first".into());
    }
    if snapshots.len() > MAX_RENAME_FILES
        || snapshots
            .values()
            .try_fold(0usize, |total, source| total.checked_add(source.len()))
            .is_none_or(|bytes| bytes > MAX_RENAME_BYTES)
    {
        return Err("profile rename sources exceed the size limit".into());
    }
    if line == 0 {
        return Err("declaration moved or was removed; reopen the editor".into());
    }
    let mut canonical_snapshots = BTreeMap::new();
    for (path, source) in snapshots {
        let path = path.canonicalize().map_err(|error| error.to_string())?;
        if canonical_snapshots.insert(path, source).is_some() {
            return Err("profile rename sources contain duplicate file aliases".into());
        }
    }
    let snapshots = canonical_snapshots;
    let selected_path = selected_path
        .canonicalize()
        .map_err(|error| error.to_string())?;
    let selected_source = snapshots
        .get(&selected_path)
        .ok_or("selected declaration is not part of this profile")?;
    if selected_source
        .split_inclusive('\n')
        .nth(line.saturating_sub(1))
        != Some(expected_raw_line)
    {
        return Err("declaration changed outside the editor; reopen the editor".into());
    }
    let mut origins = BTreeMap::new();
    for section in &original.sections {
        for entry in &section.entries {
            let path = entry.file().ok_or("profile entry has no source file")?;
            if let std::collections::btree_map::Entry::Vacant(slot) = origins.entry(path.clone()) {
                slot.insert(path.canonicalize().unwrap_or_else(|_| path.clone()));
            }
        }
    }
    let mut used_lines: BTreeMap<PathBuf, BTreeSet<usize>> = BTreeMap::new();
    let mut selected = None;
    for section in &original.sections {
        for entry in &section.entries {
            let path = origins
                .get(entry.file().ok_or("profile entry has no source file")?)
                .ok_or("profile source path is missing")?;
            used_lines
                .entry(path.clone())
                .or_default()
                .insert(entry.line());
            if path == &selected_path
                && entry.line() == line
                && match kind {
                    RenameKind::Policy => matches!(section.name.as_str(), "Proxy" | "Proxy Group"),
                    RenameKind::Keystore => section.name == "Keystore",
                }
                && let Entry::Named { name, .. } = entry
            {
                selected = Some((section.name.as_str(), name.as_str()));
            }
        }
    }
    let (selected_section, old) =
        selected.ok_or("declaration moved or was removed; reopen the editor")?;
    match kind {
        RenameKind::Policy => {
            crate::profile::base::validate_policy_name(original, name, Some(old))?
        }
        RenameKind::Keystore => {
            crate::profile::keystore_editor::validate_keystore_name(original, name, old)?
        }
    }
    let local_options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    let mut plan = PolicyFileRenamePlan {
        documents: Vec::new(),
        external_references: crate::profile::policy_rename::has_external_references(original),
        declarations_changed: 0,
        references_changed: 0,
    };
    let mut replacements: BTreeMap<PathBuf, BTreeMap<usize, Entry>> = BTreeMap::new();
    for (path, source) in snapshots {
        let document = parse_str(&source, &local_options).map_err(|error| error.to_string())?;
        let empty = BTreeSet::new();
        let lines = used_lines.get(&path).unwrap_or(&empty);
        let result = match kind {
            RenameKind::Policy => crate::profile::policy_rename::rename_policy_source(
                &source,
                &document,
                selected_section,
                old,
                name,
                Some(lines),
            )?,
            RenameKind::Keystore => crate::profile::keystore_rename::rename_keystore_source(
                &source, &document, old, name, lines,
            )?,
        };
        if result.source != source {
            if document
                .meta
                .iter()
                .any(|meta| meta.key.eq_ignore_ascii_case("MANAGED-CONFIG"))
            {
                return Err(
                    "renaming would modify a managed profile; create a local copy first".into(),
                );
            }
            let updated =
                parse_str(&result.source, &local_options).map_err(|error| error.to_string())?;
            replacements.insert(
                path.clone(),
                updated
                    .sections
                    .into_iter()
                    .flat_map(|section| section.entries)
                    .map(|entry| (entry.line(), entry))
                    .collect(),
            );
        }
        plan.declarations_changed += result.declarations_changed;
        plan.references_changed += result.references_changed;
        plan.documents.push(PolicyFileEdit {
            path,
            original: source,
            source: result.source,
        });
    }
    let mut candidate = original.clone();
    for section in &mut candidate.sections {
        for entry in &mut section.entries {
            let path = origins
                .get(entry.file().ok_or("profile entry has no source file")?)
                .ok_or("profile source path is missing")?;
            if let Some(replacement) = replacements
                .get(path)
                .and_then(|entries| entries.get(&entry.line()))
            {
                *entry = replacement.clone();
            }
        }
    }
    crate::profile::base::validate_local_edit(original, &candidate)?;
    if matches!(kind, RenameKind::Policy) {
        validate_ponte_references_after_removal(&candidate, old)?;
    }
    if matches!(kind, RenameKind::Keystore) {
        let previous = crate::profile::keystore_reference_errors(original);
        if crate::profile::keystore_reference_errors(&candidate)
            .iter()
            .any(|error| !previous.contains(error))
        {
            return Err("Keystore rename would introduce invalid references".into());
        }
    }
    if crate::profile::parse_port_forwarding(original).is_ok() {
        crate::profile::parse_port_forwarding(&candidate).map_err(|error| error.to_string())?;
    }
    let updated_bytes = plan.documents.iter().try_fold(0usize, |total, document| {
        total.checked_add(document.source.len())
    });
    if updated_bytes.is_none_or(|bytes| bytes > MAX_RENAME_BYTES) {
        return Err("renamed profile sources exceed the size limit".into());
    }
    Ok(plan)
}

fn validate_ponte_references_after_removal(
    candidate: &Profile,
    removed: &str,
) -> Result<(), String> {
    if !candidate
        .all_policy_names()
        .iter()
        .any(|name| name == removed)
        && crate::profile::ponte_editor::references_policy(candidate, removed)
    {
        return Err("policy edit would leave invalid Ponte references".into());
    }
    Ok(())
}

fn source_paths(root: &Path, profile: &Profile) -> Result<BTreeSet<PathBuf>, String> {
    let mut paths = BTreeSet::from([root.canonicalize().map_err(|error| error.to_string())?]);
    for path in &profile.expanded_includes {
        paths.insert(path.canonicalize().map_err(|error| error.to_string())?);
        if paths.len() > MAX_RENAME_FILES {
            return Err("profile rename has too many source files".into());
        }
    }
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{
        RemoteIncludeDocument, parse_file_with_remote_includes, parse_proxy_body,
    };

    fn with_readonly_source(root: &Path, source: &str) -> Profile {
        let url = "https://profiles.example.test/readonly.conf";
        parse_file_with_remote_includes(
            root,
            &ParseOptions::default(),
            std::collections::HashMap::from([(
                url.into(),
                RemoteIncludeDocument {
                    source: PathBuf::from(url),
                    text: source.into(),
                },
            )]),
        )
        .unwrap()
    }

    #[test]
    fn resolved_delete_preserves_references_to_readonly_same_name_declarations() {
        let fixture = Fixture::new();
        let source = "[Proxy]\r\nOld = direct #!MACOS-ONLY\r\n#!include https://profiles.example.test/readonly.conf\r\n[Ponte]\r\nclient-proxy-name = Old\r\n";
        let root = fixture.write("Example.conf", source);
        let profile = with_readonly_source(&root, "[Proxy]\nOld = reject #!IOS-ONLY\n");
        let plan = plan_resolved_file_policy_delete(
            &profile,
            BTreeMap::from([(root.clone(), source.into())]),
            &root,
            2,
            "Old = direct #!MACOS-ONLY\r\n",
        )
        .unwrap();
        assert_eq!(plan.declarations_changed, 1);
        assert_eq!(plan.references_changed, 0);
        assert!(plan.documents[0].source.starts_with("[Proxy]\r\n\r\n"));
        assert!(
            plan.documents[0]
                .source
                .contains("client-proxy-name = Old\r\n")
        );
        assert_eq!(std::fs::read_to_string(&root).unwrap(), source);
    }

    #[test]
    fn resolved_delete_cleans_only_writable_relay_references() {
        let fixture = Fixture::new();
        let source = "[Proxy]\nOld = direct\n#!include https://profiles.example.test/readonly.conf\n[Proxy Group]\n#!include https://profiles.example.test/readonly.conf\n[Ponte]\nclient-proxy-name = Old\nserver-proxy-name = DIRECT,Old\n#!include https://profiles.example.test/readonly.conf\n";
        let root = fixture.write("Example.conf", source);
        let profile = with_readonly_source(&root, "[Proxy]\nRemote = reject\n");
        let plan = plan_resolved_file_policy_delete(
            &profile,
            BTreeMap::from([(root.clone(), source.into())]),
            &root,
            2,
            "Old = direct\n",
        )
        .unwrap();
        assert_eq!(plan.references_changed, 2);
        assert!(!plan.documents[0].source.contains("= Old"));
        assert!(
            plan.documents[0]
                .source
                .contains("server-proxy-name = DIRECT")
        );
        for remote in [
            "[Ponte]\nclient-proxy-name = Old\n",
            "[Ponte]\nserver-proxy-name = DIRECT,Old\n",
            "[Proxy Group]\nRemote = select,Old\n",
        ] {
            let profile = with_readonly_source(&root, remote);
            assert!(
                plan_resolved_file_policy_delete(
                    &profile,
                    BTreeMap::from([(root.clone(), source.into())]),
                    &root,
                    2,
                    "Old = direct\n"
                )
                .is_err()
            );
        }
        assert_eq!(std::fs::read_to_string(&root).unwrap(), source);
    }

    #[test]
    fn resolved_delete_rejects_unbound_or_managed_sources() {
        let fixture = Fixture::new();
        let source =
            "#!MANAGED-CONFIG https://profiles.example.test/managed.conf\n[Proxy]\nOld = direct\n";
        let root = fixture.write("Example.conf", source);
        let profile = parse_file(&root, &ParseOptions::default()).unwrap();
        assert!(
            plan_resolved_file_policy_delete(
                &profile,
                BTreeMap::from([(root.clone(), source.into())]),
                &root,
                3,
                "Old = direct\n"
            )
            .is_err()
        );
        let source = "[Proxy]\nOld = direct\n";
        std::fs::write(&root, source).unwrap();
        let profile = parse_file(&root, &ParseOptions::default()).unwrap();
        for (line, raw) in [(0, "Old = direct\n"), (2, "stale\n")] {
            assert!(
                plan_resolved_file_policy_delete(
                    &profile,
                    BTreeMap::from([(root.clone(), source.into())]),
                    &root,
                    line,
                    raw
                )
                .is_err()
            );
        }
        assert!(
            plan_resolved_file_policy_delete(&profile, BTreeMap::new(), &root, 2, "Old = direct\n")
                .is_err()
        );
    }

    #[test]
    fn resolved_rename_preserves_readonly_namespace_and_local_formatting() {
        let fixture = Fixture::new();
        let source = "[Proxy]\r\nOld = direct # keep\r\n#!include https://profiles.example.test/readonly.conf\r\n[Proxy Group]\r\nGroup = select,Old,Remote\r\n[Rule]\r\nFINAL,Old\r\n";
        let root = fixture.write("Example.conf", source);
        let profile = with_readonly_source(&root, "[Proxy]\nRemote = reject\n");
        let plan = plan_resolved_file_entry_rename(
            &profile,
            BTreeMap::from([(root.clone(), source.into())]),
            &root,
            2,
            "Old = direct # keep\r\n",
            "New",
            false,
        )
        .unwrap();
        assert_eq!(plan.documents.len(), 1);
        assert_eq!(plan.declarations_changed, 1);
        assert_eq!(plan.references_changed, 2);
        assert!(plan.documents[0].source.contains("New = direct # keep\r\n"));
        assert!(
            plan.documents[0]
                .source
                .contains("Group = select, New, Remote\r\n")
        );
        assert!(plan.documents[0].source.contains("FINAL,\"New\"\r\n"));
        assert_eq!(std::fs::read_to_string(&root).unwrap(), source);
    }

    #[test]
    fn resolved_rename_keeps_ponte_references_when_a_readonly_policy_remains() {
        let fixture = Fixture::new();
        let source = "[Proxy]\nOld = direct #!MACOS-ONLY\n#!include https://profiles.example.test/readonly.conf\n[Ponte]\n#!include https://profiles.example.test/readonly.conf\n";
        let root = fixture.write("Example.conf", source);
        let profile = with_readonly_source(
            &root,
            "[Proxy]\nOld = reject #!IOS-ONLY\n[Ponte]\nclient-proxy-name = Old\n",
        );
        let plan = plan_resolved_file_entry_rename(
            &profile,
            BTreeMap::from([(root.clone(), source.into())]),
            &root,
            2,
            "Old = direct #!MACOS-ONLY\n",
            "New",
            false,
        )
        .unwrap();
        assert_eq!(plan.declarations_changed, 1);
        assert!(
            plan.documents[0]
                .source
                .contains("New = direct #!MACOS-ONLY\n")
        );
        assert_eq!(std::fs::read_to_string(&root).unwrap(), source);
    }

    #[test]
    fn resolved_rename_rejects_readonly_collisions_and_dangling_references() {
        let fixture = Fixture::new();
        let source = "[Proxy]\nOld = direct\n#!include https://profiles.example.test/readonly.conf\n[Proxy Group]\n#!include https://profiles.example.test/readonly.conf\n[Rule]\n#!include https://profiles.example.test/readonly.conf\n";
        let root = fixture.write("Example.conf", source);
        for remote in [
            "[Proxy]\nNew = reject\n",
            "[Proxy Group]\nRemote = select,Old\n",
            "[Rule]\nFINAL,Old\n",
        ] {
            let profile = with_readonly_source(&root, remote);
            assert!(
                plan_resolved_file_entry_rename(
                    &profile,
                    BTreeMap::from([(root.clone(), source.into())]),
                    &root,
                    2,
                    "Old = direct\n",
                    "New",
                    false,
                )
                .is_err()
            );
            assert_eq!(std::fs::read_to_string(&root).unwrap(), source);
        }
    }

    #[test]
    fn resolved_rename_guards_readonly_ponte_fields_without_rejecting_old_errors() {
        let fixture = Fixture::new();
        let source = "[Proxy]\nOld = direct\n[Ponte]\n#!include https://profiles.example.test/readonly.conf\n";
        let root = fixture.write("Example.conf", source);
        for remote in [
            "[Ponte]\nclient-proxy-name = Old #!MACOS-ONLY\n",
            "[Ponte]\nserver-proxy-name = DIRECT, \"Old\"\n",
            "[Ponte]\nclient-proxy-name = Missing\nserver-proxy-name = Old\n",
        ] {
            let profile = with_readonly_source(&root, remote);
            let error = plan_resolved_file_entry_rename(
                &profile,
                BTreeMap::from([(root.clone(), source.into())]),
                &root,
                2,
                "Old = direct\n",
                "New",
                false,
            )
            .unwrap_err();
            assert!(error.contains("Ponte references"));
        }
        let profile = with_readonly_source(
            &root,
            "[Ponte]\nclient-proxy-name = Missing\nfuture = Old\n",
        );
        let plan = plan_resolved_file_entry_rename(
            &profile,
            BTreeMap::from([(root.clone(), source.into())]),
            &root,
            2,
            "Old = direct\n",
            "New",
            false,
        )
        .unwrap();
        assert_eq!(plan.declarations_changed, 1);
        assert_eq!(plan.references_changed, 0);
        assert_eq!(std::fs::read_to_string(&root).unwrap(), source);
    }

    #[test]
    fn resolved_keystore_rename_checks_readonly_cert_references() {
        let fixture = Fixture::new();
        let source = "[Keystore]\nKey = type=p12, base64=bW9jaw==, password=mock-pass\n#!include https://profiles.example.test/readonly.conf\n[Proxy]\n#!include https://profiles.example.test/readonly.conf\n";
        let root = fixture.write("Example.conf", source);
        for remote in [
            "[Keystore]\nNew = type=p12, base64=bW9jaw==, password=mock-pass\n",
            "[Proxy]\nRemote = https, tls.example.test, 443, client-cert=Key\n",
        ] {
            let profile = with_readonly_source(&root, remote);
            assert!(
                plan_resolved_file_entry_rename(
                    &profile,
                    BTreeMap::from([(root.clone(), source.into())]),
                    &root,
                    2,
                    "Key = type=p12, base64=bW9jaw==, password=mock-pass\n",
                    "New",
                    true,
                )
                .is_err()
            );
        }
        assert_eq!(std::fs::read_to_string(&root).unwrap(), source);
    }

    #[test]
    fn resolved_rename_rejects_unbound_selection_and_zero_line() {
        let fixture = Fixture::new();
        let source = "[Proxy]\nOld = direct\n";
        let root = fixture.write("Example.conf", source);
        let other = fixture.write("Other.conf", source);
        let profile = parse_file(&root, &ParseOptions::default()).unwrap();
        for (selection, line, raw) in [
            (&other, 2, "Old = direct\n"),
            (&root, 0, "[Proxy]\n"),
            (&root, 2, "Old = reject\n"),
        ] {
            assert!(
                plan_resolved_file_entry_rename(
                    &profile,
                    BTreeMap::from([(root.clone(), source.into())]),
                    selection,
                    line,
                    raw,
                    "New",
                    false,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn resolved_rename_keeps_local_module_sources_immutable() {
        let fixture = Fixture::new();
        let source = "[Proxy]\nOld = direct\n";
        let root = fixture.write("Example.conf", source);
        let module_source = "[Proxy Group]\nModule Group = select,Old\n";
        let module = fixture.write("Module.sgmodule", module_source);
        let mut profile = parse_file(&root, &ParseOptions::default()).unwrap();
        profile.sections.extend(
            parse_file(&module, &ParseOptions::default())
                .unwrap()
                .sections,
        );
        assert!(
            plan_resolved_file_entry_rename(
                &profile,
                BTreeMap::from([(root.clone(), source.into())]),
                &root,
                2,
                "Old = direct\n",
                "New",
                false,
            )
            .is_err()
        );
        assert_eq!(std::fs::read_to_string(&root).unwrap(), source);
        assert_eq!(std::fs::read_to_string(&module).unwrap(), module_source);
    }

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let directory = std::env::temp_dir().join(format!(
                "spike-file-rename-{}-{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::create_dir(&directory).unwrap();
            Self(directory)
        }
        fn write(&self, name: &str, source: &str) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, source).unwrap();
            path
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn keystore_rename_updates_only_used_static_references_without_writes() {
        let fixture = Fixture::new();
        let root_source = "[Keystore]\r\n#!include Keys.dconf\r\n[Proxy]\r\nTls = https, tls.example.test, 443, client-cert=Key, password=Key # Key note\r\nShell = ssh, ssh.example.test, 22, private-key=Key\r\nTunnel = wireguard, section-name=Key, private-key=Key\r\n[MITM]\r\nca-keystore-name = Key # keep Key\r\nserver-certificates = a.example.test: key , b.example.test:Other\r\n";
        let root = fixture.write("Example.conf", root_source);
        let key_source = "[Keystore]\r\nKey = type=p12, base64=bW9jaw==, password=mock-pass # keep\r\nKey = type=p12, base64=bW9jaw==, password=mock-pass\r\n[Proxy]\r\nUnused = https, unused.example.test, 443, client-cert=Key\r\n";
        let key = fixture.write("Keys.dconf", key_source);
        let plan = plan_file_keystore_rename(
            &root,
            &key,
            2,
            "Key = type=p12, base64=bW9jaw==, password=mock-pass # keep\r\n",
            "New Key",
        )
        .unwrap();
        assert_eq!(plan.declarations_changed, 2);
        assert_eq!(plan.references_changed, 4);
        for document in &plan.documents {
            assert_eq!(
                std::fs::read_to_string(&document.path).unwrap(),
                document.original
            );
            assert!(!format!("{document:?}").contains("mock-pass"));
            if document.path == key.canonicalize().unwrap() {
                assert!(document.source.contains(
                    "New Key = type=p12, base64=bW9jaw==, password=mock-pass # keep\r\n"
                ));
                assert!(
                    document
                        .source
                        .contains("Unused = https, unused.example.test, 443, client-cert=Key")
                );
            } else {
                let parsed = parse_str(
                    &document.source,
                    &ParseOptions {
                        expand_includes: false,
                        ..Default::default()
                    },
                )
                .unwrap();
                let proxies = &parsed.sections_named("Proxy").next().unwrap().entries;
                for (index, parameter) in [(0, "client-cert"), (1, "private-key")] {
                    let Entry::Named { body, .. } = &proxies[index] else {
                        panic!("expected proxy")
                    };
                    assert_eq!(parse_proxy_body(body).unwrap().params[parameter], "New Key");
                }
                assert!(document.source.contains("password=Key # Key note\r\n"));
                assert!(
                    document
                        .source
                        .contains("Tunnel = wireguard, section-name=Key, private-key=Key\r\n")
                );
                assert!(
                    document
                        .source
                        .contains("ca-keystore-name = New Key # keep Key\r\n")
                );
                assert!(document.source.contains(
                    "server-certificates = a.example.test: New Key , b.example.test:Other\r\n"
                ));
            }
        }
    }

    #[test]
    fn keystore_rename_updates_wireguard_private_key_keystore_names() {
        let fixture = Fixture::new();
        let key = "01".repeat(32);
        let source = format!(
            "[Keystore]\r\nKey = type=wireguard-private-key, base64={key}\r\n[WireGuard mock-tunnel]\r\nprivate-key-keystore-name = key # keep Key\r\nprivate-key-keystore-name = KEY //!REQUIREMENT mock-condition\r\nself-ip = 192.0.2.2\r\n[WireGuard other]\r\nprivate-key-keystore-name = Other\r\nprivate-key = Key\r\n"
        );
        let root = fixture.write("Example.conf", &source);
        let raw = format!("Key = type=wireguard-private-key, base64={key}\r\n");
        let plan = plan_file_keystore_rename(&root, &root, 2, &raw, "Tunnel Key").unwrap();
        assert_eq!(plan.declarations_changed, 1);
        assert_eq!(plan.references_changed, 2);
        assert_eq!(
            plan.documents[0].source,
            source
                .replacen("Key = type", "Tunnel Key = type", 1)
                .replace("= key # keep Key", "= Tunnel Key # keep Key")
                .replace("= KEY //!", "= Tunnel Key //!")
        );
    }

    #[test]
    fn keystore_rename_guards_collisions_preconditions_conditions_and_noops() {
        let fixture = Fixture::new();
        let source = "[Keystore]\nKey = type=p12, base64=bW9jaw==, password=mock-pass //!REQUIREMENT mock-condition\nOther = type=p12, base64=bW9jaw==, password=mock-pass\n[Proxy]\nTls = https, tls.example.test, 443, client-cert=KEY, CLIENT-CERT=Key\n[Module]\nhttps://module.example.test/mock\n";
        let root = fixture.write("Example.conf", source);
        let raw = source.split_inclusive('\n').nth(1).unwrap();
        assert!(plan_file_keystore_rename(&root, &root, 2, raw, "OTHER").is_err());
        assert!(plan_file_keystore_rename(&root, &root, 2, "changed\n", "New").is_err());
        assert!(plan_file_keystore_rename(&root, &root, 2, raw, "New\nInjected").is_err());
        let noop = plan_file_keystore_rename(&root, &root, 2, raw, "Key").unwrap();
        assert_eq!(noop.documents[0].source, source);
        assert_eq!(noop.declarations_changed, 0);
        let plan = plan_file_keystore_rename(&root, &root, 2, raw, "key").unwrap();
        assert!(plan.external_references);
        assert_eq!(plan.references_changed, 1);
        assert!(
            plan.documents[0]
                .source
                .contains("//!REQUIREMENT mock-condition")
        );
        assert!(
            plan.documents[0]
                .source
                .contains("client-cert=key, CLIENT-CERT=key")
        );
        let managed = "#!MANAGED-CONFIG https://config.example.test/profile\n[Keystore]\nKey = base64=bW9jaw==\n";
        fixture.write("Example.conf", managed);
        assert!(
            plan_file_keystore_rename(&root, &root, 3, "Key = base64=bW9jaw==\n", "New")
                .unwrap_err()
                .contains("read-only")
        );
    }

    #[test]
    fn deletion_cleans_only_used_ponte_references_across_sources_without_writes() {
        let fixture = Fixture::new();
        let root = fixture.write("Example.conf", "[Proxy]\n#!include Nodes.dconf\n[Ponte]\n#!include Ponte.dconf\n[Rule]\nFINAL,DIRECT\n");
        let node_source =
            "[Proxy]\r\nOld = direct # keep\r\n[Ponte]\r\nclient-proxy-name = Old\r\n";
        let node = fixture.write("Nodes.dconf", node_source);
        let ponte_source = "[Ponte]\r\nclient-proxy-name = Old #!MACOS-ONLY # client note\r\nserver-proxy-name = Old, DIRECT, \"Old\" #!IOS-ONLY // server note\r\nfuture = Old\r\n";
        fixture.write("Ponte.dconf", ponte_source);
        let plan = plan_file_policy_delete(&root, &node, 2, "Old = direct # keep\r\n").unwrap();
        assert_eq!(plan.declarations_changed, 1);
        assert_eq!(plan.references_changed, 2);
        let nodes = plan
            .documents
            .iter()
            .find(|document| document.path.ends_with("Nodes.dconf"))
            .unwrap();
        assert_eq!(
            nodes.source,
            "[Proxy]\r\n\r\n[Ponte]\r\nclient-proxy-name = Old\r\n"
        );
        let ponte = plan
            .documents
            .iter()
            .find(|document| document.path.ends_with("Ponte.dconf"))
            .unwrap();
        assert_eq!(
            ponte.source,
            "[Ponte]\r\n# client note\r\nserver-proxy-name = DIRECT #!IOS-ONLY // server note\r\nfuture = Old\r\n"
        );
        for document in &plan.documents {
            assert_eq!(
                std::fs::read_to_string(&document.path).unwrap(),
                document.original
            );
        }
    }

    #[test]
    fn deletion_preserves_references_while_another_conditional_declaration_remains() {
        let fixture = Fixture::new();
        let root = fixture.write("Example.conf", "[Proxy]\nOld = direct #!MACOS-ONLY\n#!include Nodes.dconf\n[Ponte]\nclient-proxy-name = Old\n[Rule]\nFINAL,DIRECT\n");
        fixture.write("Nodes.dconf", "[Proxy]\nOld = reject #!IOS-ONLY\n");
        let plan = plan_file_policy_delete(&root, &root, 2, "Old = direct #!MACOS-ONLY\n").unwrap();
        assert_eq!(plan.references_changed, 0);
        assert!(
            plan.documents
                .iter()
                .find(|document| document.path == root.canonicalize().unwrap())
                .unwrap()
                .source
                .contains("client-proxy-name = Old\n")
        );
    }

    #[test]
    fn deletion_rejects_remaining_routing_references_stale_lines_and_managed_sources() {
        let fixture = Fixture::new();
        let root = fixture.write("Example.conf", "[Proxy Group]\nOld = select,DIRECT\n[Ponte]\nserver-proxy-name = Old\n[Rule]\nFINAL,Old\n");
        assert!(plan_file_policy_delete(&root, &root, 2, "Old = select,DIRECT\n").is_err());
        assert!(plan_file_policy_delete(&root, &root, 2, "stale\n").is_err());
        fixture.write(
            "Example.conf",
            "[Proxy]\nOld = direct\n[Ponte]\n#!include Ponte.dconf\n[Rule]\nFINAL,DIRECT\n",
        );
        fixture.write("Ponte.dconf", "#!MANAGED-CONFIG https://profiles.example.test/relay.conf\n[Ponte]\nclient-proxy-name = Old\n");
        assert!(plan_file_policy_delete(&root, &root, 2, "Old = direct\n").is_err());
    }

    #[test]
    fn plans_ponte_references_across_local_sources_without_writing() {
        let fixture = Fixture::new();
        let root = fixture.write(
            "Example.conf",
            "[Proxy]\n#!include Nodes.dconf\n[Ponte]\n#!include Ponte.dconf\n",
        );
        let node = fixture.write("Nodes.dconf", "[Proxy]\nOld = direct\n");
        let ponte_source = "[Ponte]\nclient-proxy-name = Old # keep\nserver-proxy-name = DIRECT, Old #!MACOS-ONLY\n[Proxy]\nUnused = direct\n";
        fixture.write("Ponte.dconf", ponte_source);
        let plan = plan_file_policy_rename(&root, &node, 2, "Old = direct\n", "New").unwrap();
        assert_eq!(plan.declarations_changed, 1);
        assert_eq!(plan.references_changed, 2);
        let ponte = plan
            .documents
            .iter()
            .find(|document| document.path.ends_with("Ponte.dconf"))
            .unwrap();
        assert_eq!(
            ponte.source,
            "[Ponte]\nclient-proxy-name = New # keep\nserver-proxy-name = DIRECT, New #!MACOS-ONLY\n[Proxy]\nUnused = direct\n"
        );
        assert_eq!(std::fs::read_to_string(&ponte.path).unwrap(), ponte_source);
    }

    #[test]
    fn plans_used_local_sections_and_preserves_unused_sections_and_source_bytes() {
        let fixture = Fixture::new();
        let root_source = "# keep\r\n[General]\r\nipv6 = false\r\n[Proxy]\r\n#!include Nodes.dconf\r\n[Proxy Group]\r\n#!include Groups.dconf\r\n[Rule]\r\n#!include Rules.dconf";
        let root = fixture.write("Example.conf", root_source);
        let node_source = "[Proxy]\r\n  Leaf = direct # Leaf note\r\n[Rule]\r\nFINAL,Leaf\r\n";
        let node = fixture.write("Nodes.dconf", node_source);
        fixture.write(
            "Groups.dconf",
            "[Proxy Group]\nGroup = select,Leaf,DIRECT\n[Proxy]\nRenamed = direct\n",
        );
        fixture.write(
            "Rules.dconf",
            "[Rule]\nDOMAIN,leaf.example.test,Leaf # keep Leaf\nFINAL,Group\n",
        );
        let plan = plan_file_policy_rename(
            &root,
            &node,
            2,
            "  Leaf = direct # Leaf note\r\n",
            "Renamed",
        )
        .unwrap();
        assert_eq!(plan.declarations_changed, 1);
        assert_eq!(plan.references_changed, 2);
        assert!(!plan.external_references);
        assert_eq!(plan.documents.len(), 4);
        for document in &plan.documents {
            assert_eq!(
                std::fs::read_to_string(&document.path).unwrap(),
                document.original
            );
            match document.path.file_name().unwrap().to_str().unwrap() {
                "Example.conf" => assert_eq!(document.source, root_source),
                "Nodes.dconf" => assert_eq!(
                    document.source,
                    node_source.replacen("Leaf = direct", "Renamed = direct", 1)
                ),
                "Groups.dconf" => assert_eq!(
                    document.source,
                    "[Proxy Group]\nGroup = select, Renamed, DIRECT\n[Proxy]\nRenamed = direct\n"
                ),
                "Rules.dconf" => assert_eq!(
                    document.source,
                    "[Rule]\nDOMAIN,leaf.example.test,\"Renamed\" # keep Leaf\nFINAL,Group\n"
                ),
                _ => panic!("unexpected source"),
            }
        }
        for document in &plan.documents {
            std::fs::write(&document.path, &document.source).unwrap();
        }
        let profile = parse_file(&root, &ParseOptions::default()).unwrap();
        assert!(profile.all_policy_names().contains("Renamed"));
        assert!(!profile.all_policy_names().contains("Leaf"));
    }

    #[test]
    fn rejects_cross_file_collisions_changed_declarations_and_managed_references() {
        let fixture = Fixture::new();
        let root = fixture.write("Example.conf", "[Proxy]\nOther = direct\n#!include Nodes.dconf\n[Proxy Group]\n#!include Groups.dconf\n[Rule]\nFINAL,Group\n");
        let node = fixture.write("Nodes.dconf", "[Proxy]\nLeaf = direct\n");
        fixture.write("Groups.dconf", "[Proxy Group]\nGroup = select,Leaf\n");
        assert!(plan_file_policy_rename(&root, &node, 2, "Leaf = direct\n", "Other").is_err());
        assert!(plan_file_policy_rename(&root, &node, 2, "changed\n", "New").is_err());
        fixture.write("Groups.dconf", "#!MANAGED-CONFIG https://config.example.test/profile\n[Proxy Group]\nGroup = select,Leaf\n");
        assert!(plan_file_policy_rename(&root, &node, 2, "Leaf = direct\n", "New").is_err());
        assert_eq!(
            std::fs::read_to_string(&node).unwrap(),
            "[Proxy]\nLeaf = direct\n"
        );
        fixture.write("Groups.dconf", "[Proxy Group]\nGroup = select,Leaf\n");
        let source = std::fs::read_to_string(&root).unwrap();
        fixture.write(
            "Example.conf",
            &format!("#!MANAGED-CONFIG https://config.example.test/profile\n{source}"),
        );
        assert!(
            plan_file_policy_rename(&root, &node, 2, "Leaf = direct\n", "New")
                .unwrap_err()
                .contains("managed")
        );
    }

    #[test]
    fn preserves_conditional_declarations_and_reports_uninspected_remote_sources() {
        let fixture = Fixture::new();
        let root = fixture.write("Example.conf", "[Proxy]\n#!include Nodes.dconf\n[Rule]\n#!include https://config.example.test/rules\nFINAL,Leaf\n");
        let node = fixture.write(
            "Nodes.dconf",
            "[Proxy]\nLeaf = direct #!IOS-ONLY\nLeaf = reject #!MACOS-ONLY\n",
        );
        let plan =
            plan_file_policy_rename(&root, &node, 2, "Leaf = direct #!IOS-ONLY\n", "New").unwrap();
        assert!(plan.external_references);
        assert_eq!(plan.declarations_changed, 2);
        assert!(plan.documents.iter().any(|document| {
            document
                .source
                .contains("New = direct #!IOS-ONLY\nNew = reject #!MACOS-ONLY")
        }));
        let unchanged =
            plan_file_policy_rename(&root, &node, 2, "Leaf = direct #!IOS-ONLY\n", "Leaf").unwrap();
        assert_eq!(unchanged.declarations_changed, 0);
        assert!(
            unchanged
                .documents
                .iter()
                .all(|document| document.source == document.original)
        );
    }
}
