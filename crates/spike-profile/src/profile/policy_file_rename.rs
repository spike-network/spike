//! Plan policy renames across the local sections used by one profile.

use super::{Entry, ParseOptions, Profile, parse_file, parse_str};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const MAX_RENAME_FILES: usize = 128;
const MAX_RENAME_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct PolicyFileEdit {
    pub path: PathBuf,
    pub original: String,
    pub source: String,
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
    let options = ParseOptions::default();
    let discovery = parse_file(profile_path, &options).map_err(|error| error.to_string())?;
    let paths = source_paths(profile_path, &discovery)?;
    let mut snapshots = BTreeMap::new();
    let mut total = 0usize;
    for path in &paths {
        let source =
            super::parse::read_bounded_text(path, super::parse::MAX_PROFILE_DOCUMENT_BYTES)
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
        let current =
            super::parse::read_bounded_text(path, super::parse::MAX_PROFILE_DOCUMENT_BYTES)
                .map_err(|error| error.to_string())?;
        if &current != source {
            return Err(
                "profile sources changed while preparing the rename; reopen the editor".into(),
            );
        }
    }
    let selected_path = selected_path
        .canonicalize()
        .map_err(|error| error.to_string())?;
    let selected_source = snapshots
        .get(&selected_path)
        .ok_or("selected policy is not part of this profile")?;
    if selected_source
        .split_inclusive('\n')
        .nth(line.saturating_sub(1))
        != Some(expected_raw_line)
    {
        return Err("policy declaration changed outside the editor; reopen the editor".into());
    }
    let mut origins = BTreeMap::new();
    for section in &original.sections {
        for entry in &section.entries {
            let path = entry.file().ok_or("profile entry has no source file")?;
            if let std::collections::btree_map::Entry::Vacant(slot) = origins.entry(path.clone()) {
                slot.insert(path.canonicalize().map_err(|error| error.to_string())?);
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
                && matches!(section.name.as_str(), "Proxy" | "Proxy Group")
                && let Entry::Named { name, .. } = entry
            {
                selected = Some((section.name.as_str(), name.as_str()));
            }
        }
    }
    let (selected_section, old) =
        selected.ok_or("policy declaration moved or was removed; reopen the editor")?;
    super::editor::validate_policy_name(&original, name, Some(old))?;
    let local_options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    let mut plan = PolicyFileRenamePlan {
        documents: Vec::new(),
        external_references: super::policy_rename::has_external_references(&original),
        declarations_changed: 0,
        references_changed: 0,
    };
    let mut replacements: BTreeMap<PathBuf, BTreeMap<usize, Entry>> = BTreeMap::new();
    for (path, source) in snapshots {
        let document = parse_str(&source, &local_options).map_err(|error| error.to_string())?;
        let empty = BTreeSet::new();
        let lines = used_lines.get(&path).unwrap_or(&empty);
        let result = super::policy_rename::rename_policy_source(
            &source,
            &document,
            selected_section,
            old,
            name,
            Some(lines),
        )?;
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
    super::editor::validate_local_edit(&original, &candidate)?;
    if super::parse_port_forwarding(&original).is_ok() {
        super::parse_port_forwarding(&candidate).map_err(|error| error.to_string())?;
    }
    let updated_bytes = plan.documents.iter().try_fold(0usize, |total, document| {
        total.checked_add(document.source.len())
    });
    if updated_bytes.is_none_or(|bytes| bytes > MAX_RENAME_BYTES) {
        return Err("renamed profile sources exceed the size limit".into());
    }
    Ok(plan)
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
