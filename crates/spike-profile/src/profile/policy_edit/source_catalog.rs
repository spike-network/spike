//! Local physical sources for structured section editors, without network I/O.

use crate::profile::{Entry, ParseOptions, parse_str};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Names in configuration order from an authoritative expanded profile.
/// Exact duplicates appear once; case collisions remain visible to editors.
pub fn profile_named_section_names(
    profile: &crate::profile::Profile,
    section: &str,
) -> Result<Vec<String>, String> {
    if !matches!(section, "WireGuard" | "Tailscale" | "Ruleset") {
        return Err("unsupported named configuration section".into());
    }
    let mut seen = BTreeSet::new();
    let mut names = Vec::new();
    let mut bytes = 0usize;
    for block in profile.sections_named(section) {
        if block.is_named_wildcard() {
            continue;
        }
        let name = block
            .arg
            .as_deref()
            .filter(|name| !name.is_empty())
            .ok_or("named configuration section has no name")?;
        if seen.insert(name.to_string()) {
            bytes = bytes.saturating_add(name.len());
            if names.len() >= 4096 || bytes > 1024 * 1024 {
                return Err("named configuration list exceeds the size limit".into());
            }
            names.push(name.to_string());
        }
    }
    Ok(names)
}

#[derive(Debug, Serialize)]
pub struct ProfileSectionSourceCatalog {
    pub sources: Vec<ProfileSectionPhysicalSource>,
    pub has_remote_sources: bool,
    pub documents: Vec<crate::profile::PolicyFileEdit>,
    /// Root ownership permits requesting an unlink plan; preparation still
    /// validates annotations, cached content and all publication dependencies.
    pub can_unlink: bool,
}

#[derive(Debug, Serialize)]
pub struct ProfileSectionPhysicalSource {
    pub path: PathBuf,
    pub display_path: PathBuf,
    pub read_only: bool,
    pub local_declarations: usize,
    pub has_section: bool,
}

pub fn profile_section_source_catalog(
    path: &Path,
    section: &str,
    arg: Option<&str>,
) -> Result<ProfileSectionSourceCatalog, String> {
    validate_section(section, arg)?;
    let logical_root = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| error.to_string())?
            .join(path)
    };
    let base = logical_root
        .parent()
        .ok_or("profile has no parent directory")?;
    let boundary = base.canonicalize().map_err(|error| error.to_string())?;
    let mut visitor = Visitor {
        base,
        boundary,
        section,
        arg,
        sources: Vec::new(),
        snapshots: BTreeMap::new(),
        stack: BTreeSet::new(),
        visited: BTreeSet::new(),
        total_bytes: 0,
        has_remote_sources: false,
        can_unlink: false,
        logical_bindings: BTreeMap::new(),
    };
    visitor.visit(&logical_root, false, 0, false)?;
    for (logical, canonical) in &visitor.logical_bindings {
        if logical.canonicalize().map_err(|error| error.to_string())? != *canonical {
            return Err("profile source path changed; reopen the editor".into());
        }
    }
    for (path, source) in &visitor.snapshots {
        let current = crate::profile::parse::read_bounded_text(
            path,
            crate::profile::parse::MAX_PROFILE_DOCUMENT_BYTES,
        )
        .map_err(|error| error.to_string())?;
        if &current != source {
            return Err("profile sources changed; reopen the editor".into());
        }
    }
    Ok(ProfileSectionSourceCatalog {
        can_unlink: visitor.can_unlink,
        sources: visitor.sources,
        has_remote_sources: visitor.has_remote_sources,
        documents: visitor
            .snapshots
            .into_iter()
            .map(|(path, original)| crate::profile::PolicyFileEdit {
                path,
                source: original.clone(),
                original,
            })
            .collect(),
    })
}

fn validate_section(section: &str, arg: Option<&str>) -> Result<(), String> {
    if !matches!(
        section,
        "General"
            | "Proxy"
            | "Proxy Group"
            | "Rule"
            | "Host"
            | "Script"
            | "Scripting"
            | "MITM"
            | "MTProto"
            | "Testing"
            | "DHCP"
            | "Snell Server"
            | "Ponte"
            | "SSID Setting"
            | "Keystore"
            | "URL Rewrite"
            | "IP Rewrite"
            | "Header Rewrite"
            | "Body Rewrite"
            | "Map Local"
            | "Port Forwarding"
            | "WireGuard"
            | "Tailscale"
            | "Ruleset"
    ) {
        return Err("unsupported section for structured viewing".into());
    }
    if !matches!(section, "WireGuard" | "Tailscale" | "Ruleset") && arg.is_some() {
        return Err("only named section sources accept a section name".into());
    }
    if section == "WireGuard" {
        crate::profile::wireguard_profile_entries(
            "",
            arg.ok_or("WireGuard sources require a section name")?,
        )?;
    }
    if section == "Tailscale" {
        crate::profile::tailscale_profile_entries(
            "",
            arg.ok_or("Tailscale sources require a section name")?,
        )?;
    }
    if section == "Ruleset" {
        crate::profile::ruleset_profile_entries(
            "",
            arg.ok_or("Ruleset sources require a section name")?,
        )?;
    }
    Ok(())
}

/// Read-only projection of an already parsed section. This does not open files,
/// fetch includes, or evaluate requirement directives.
pub fn profile_section_view_source(
    profile: &crate::profile::Profile,
    section: &str,
    arg: Option<&str>,
    origin: Option<&Path>,
) -> Result<String, String> {
    validate_section(section, arg)?;
    let header = arg.map_or_else(|| section.to_string(), |arg| format!("{section} {arg}"));
    let mut source = format!("[{header}]\n");
    let mut blocks = 0;
    for block in profile
        .sections_named(section)
        .filter(|block| block.arg.as_deref() == arg)
    {
        let entries: Vec<_> = block
            .entries
            .iter()
            .filter(|entry| {
                origin.is_none_or(|path| entry.file().map(PathBuf::as_path) == Some(path))
            })
            .collect();
        if origin.is_some() && entries.is_empty() {
            continue;
        }
        // Repeated blocks are meaningful to these section editors. Keep the
        // boundaries used by the existing expanded file view.
        if blocks > 0
            && (matches!(
                section,
                "MITM"
                    | "Keystore"
                    | "WireGuard"
                    | "Tailscale"
                    | "Testing"
                    | "Ruleset"
                    | "DHCP"
                    | "Snell Server"
                    | "Ponte"
                    | "SSID Setting"
            ) || crate::profile::REWRITE_EDITOR_SECTIONS.contains(&section))
        {
            source.push_str(&format!("[{header}]\n"));
        }
        blocks += 1;
        for entry in entries {
            match entry {
                Entry::KeyValue { raw, .. }
                | Entry::Named { raw, .. }
                | Entry::List { raw, .. } => {
                    source.push_str(raw);
                    source.push('\n');
                }
                Entry::Include { .. } => {
                    return Err("this section has unresolved or missing include content".into());
                }
                Entry::Comment { .. } => {}
            }
        }
    }
    Ok(source)
}

struct Visitor<'a> {
    base: &'a Path,
    boundary: PathBuf,
    section: &'a str,
    arg: Option<&'a str>,
    sources: Vec<ProfileSectionPhysicalSource>,
    snapshots: BTreeMap<PathBuf, String>,
    stack: BTreeSet<PathBuf>,
    visited: BTreeSet<(PathBuf, bool, bool)>,
    total_bytes: usize,
    has_remote_sources: bool,
    can_unlink: bool,
    logical_bindings: BTreeMap<PathBuf, PathBuf>,
}

impl Visitor<'_> {
    fn visit(
        &mut self,
        logical: &Path,
        inherited_read_only: bool,
        depth: usize,
        optional_match: bool,
    ) -> Result<(), String> {
        if depth > ParseOptions::default().max_include_depth {
            return Err("section include depth limit exceeded".into());
        }
        let path = logical.canonicalize().map_err(|error| error.to_string())?;
        if self
            .logical_bindings
            .insert(logical.to_path_buf(), path.clone())
            .is_some_and(|old| old != path)
        {
            return Err("profile source path changed; reopen the editor".into());
        }
        if !path.starts_with(&self.boundary) {
            return Err("section source is outside the profile folder".into());
        }
        if !self.stack.insert(path.clone()) {
            return Err("section includes contain a circular reference".into());
        }
        if self.visited.len() >= 1024 {
            return Err("section source traversal exceeds the visit limit".into());
        }
        if !self
            .visited
            .insert((logical.to_path_buf(), inherited_read_only, optional_match))
        {
            self.stack.remove(&path);
            return Ok(());
        }
        let source = crate::profile::parse::read_bounded_text(
            &path,
            crate::profile::parse::MAX_PROFILE_DOCUMENT_BYTES,
        )
        .map_err(|error| error.to_string())?;
        if !self.snapshots.contains_key(&path) {
            self.total_bytes = self
                .total_bytes
                .checked_add(source.len())
                .filter(|size| *size <= 32 * 1024 * 1024)
                .ok_or("section source documents exceed the size limit")?;
            if self.snapshots.len() >= 128 {
                return Err("section source documents exceed the file limit".into());
            }
            self.snapshots.insert(path.clone(), source.clone());
        } else if self.snapshots.get(&path) != Some(&source) {
            return Err("profile sources changed; reopen the editor".into());
        }
        let profile = parse_str(
            &source,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .map_err(|error| error.to_string())?;
        let read_only = inherited_read_only
            || profile
                .meta
                .iter()
                .any(|meta| meta.key.eq_ignore_ascii_case("MANAGED-CONFIG"));
        let sections: Vec<_> = profile
            .sections
            .iter()
            .filter(|block| {
                block.name == self.section
                    && (block.arg.as_deref() == self.arg
                        || ((depth == 0 || optional_match) && block.is_named_wildcard()))
            })
            .collect();
        if depth == 0 {
            self.can_unlink = !read_only
                && sections
                    .iter()
                    .filter(|block| !block.is_named_wildcard())
                    .flat_map(|block| &block.entries)
                    .any(|entry| matches!(entry, Entry::Include { .. }));
        }
        if depth > 0 && sections.is_empty() {
            if optional_match {
                self.stack.remove(&path);
                return Ok(());
            }
            return Err("included document does not contain the requested section".into());
        }
        let local_declarations = sections
            .iter()
            .flat_map(|block| &block.entries)
            .filter(|entry| {
                matches!(
                    entry,
                    Entry::KeyValue { .. } | Entry::Named { .. } | Entry::List { .. }
                )
            })
            .count();
        if let Some(existing) = self.sources.iter_mut().find(|item| item.path == path) {
            existing.read_only |= read_only;
        } else {
            self.sources.push(ProfileSectionPhysicalSource {
                display_path: path
                    .strip_prefix(&self.boundary)
                    .map_err(|error| error.to_string())?
                    .to_path_buf(),
                path: path.clone(),
                read_only,
                local_declarations,
                has_section: sections
                    .iter()
                    .any(|block| block.arg.as_deref() == self.arg),
            });
        }
        for (block, entry) in sections
            .iter()
            .flat_map(|block| block.entries.iter().map(move |entry| (block, entry)))
        {
            if let Entry::Include { paths, .. } = entry {
                for include in paths {
                    if crate::profile::parse::looks_like_url(include) {
                        self.has_remote_sources = true;
                        continue;
                    }
                    let child =
                        crate::profile::parse::resolve_include_path(self.base, logical, include);
                    self.visit(&child, read_only, depth + 1, block.is_named_wildcard())?;
                }
            }
        }
        self.stack.remove(&path);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_named_sections_are_distinct_from_sources_without_the_target() {
        let fixture = Fixture::new();
        let root = fixture.write("Root.conf", "[Ruleset *]\n#!include Shared.dconf\n");
        fixture.write("Shared.dconf", "[Ruleset Empty]\n");
        let catalog = profile_section_source_catalog(&root, "Ruleset", Some("Empty")).unwrap();
        assert_eq!(catalog.sources.len(), 2);
        assert!(!catalog.sources[0].has_section);
        assert!(catalog.sources[1].has_section);
        assert!(
            catalog
                .sources
                .iter()
                .all(|source| source.local_declarations == 0)
        );
    }

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let directory = std::env::temp_dir().join(format!(
                "spike-section-sources-{}-{}",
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
    fn unlink_availability_follows_root_ownership_and_exact_section_identity() {
        let fixture = Fixture::new();
        fixture.write(
            "Original.conf",
            "[Proxy]\nOne = direct\n[WireGuard first]\nmtu = 1280\n",
        );
        let root = fixture.write("Linked.conf", "[Proxy]\n#!include Original.conf\n[Rule]\nFINAL,One\n[WireGuard first]\n#!include Original.conf\n[WireGuard second]\nmtu = 1300\n");
        assert!(
            profile_section_source_catalog(&root, "Proxy", None)
                .unwrap()
                .can_unlink
        );
        assert!(
            !profile_section_source_catalog(&root, "Rule", None)
                .unwrap()
                .can_unlink
        );
        assert!(
            profile_section_source_catalog(&root, "WireGuard", Some("first"))
                .unwrap()
                .can_unlink
        );
        assert!(
            !profile_section_source_catalog(&root, "WireGuard", Some("second"))
                .unwrap()
                .can_unlink
        );
        let managed = fixture.write(
            "Managed.conf",
            "#!MANAGED-CONFIG https://config.example.test/mock\n[Proxy]\n#!include Original.conf\n",
        );
        assert!(
            !profile_section_source_catalog(&managed, "Proxy", None)
                .unwrap()
                .can_unlink
        );
        let remote = fixture.write(
            "Remote.conf",
            "[Proxy]\n#!include https://config.example.test/mock\n",
        );
        assert!(
            profile_section_source_catalog(&remote, "Proxy", None)
                .unwrap()
                .can_unlink
        );
    }

    #[test]
    fn catalogs_physical_sources_in_order_with_snapshots_and_no_remote_reads() {
        let fixture = Fixture::new();
        let root = fixture.write("Example.conf", "[Script]\nLocal = true\n#!include First.dconf, Second.dconf, First.dconf\n#!include https://config.example.test/source?token=mock-secret\n[Host]\n#!include Missing.dconf\n");
        let first = fixture.write(
            "First.dconf",
            "[Script]\nFirst = false #!MACOS-ONLY\n[Host]\nlocal.example.test = 192.0.2.1\n",
        );
        let second = fixture.write("Second.dconf", "[Script]\nSecond = true\n");
        let catalog = profile_section_source_catalog(&root, "Script", None).unwrap();
        assert_eq!(
            catalog
                .sources
                .iter()
                .map(|item| &item.path)
                .collect::<Vec<_>>(),
            [&root, &first, &second]
                .map(|path| path.canonicalize().unwrap())
                .iter()
                .collect::<Vec<_>>()
        );
        assert_eq!(
            catalog
                .sources
                .iter()
                .map(|item| item.local_declarations)
                .collect::<Vec<_>>(),
            [1, 1, 1]
        );
        assert!(catalog.sources.iter().all(|item| !item.read_only));
        assert!(catalog.has_remote_sources);
        assert_eq!(catalog.documents.len(), 3);
        assert!(
            catalog
                .documents
                .iter()
                .all(|document| document.original == document.source)
        );
        assert!(!format!("{catalog:?}").contains("mock-secret"));
        assert_eq!(
            catalog.sources[1].display_path,
            PathBuf::from("First.dconf")
        );
    }

    #[test]
    fn managed_ancestors_protect_their_descendants_and_named_sections_are_exact() {
        let fixture = Fixture::new();
        let root = fixture.write(
            "Example.conf",
            "[Script]\n#!include Protected.dconf, Editable.dconf\n",
        );
        fixture.write("Protected.dconf", "#!MANAGED-CONFIG https://config.example.test/profile\n[Script]\n#!include Leaf.dconf\n");
        fixture.write("Leaf.dconf", "[Script]\nLeaf = true\n");
        fixture.write("Editable.dconf", "[Script]\nEditable = false\n");
        let catalog = profile_section_source_catalog(&root, "Script", None).unwrap();
        assert_eq!(
            catalog
                .sources
                .iter()
                .map(|item| item.read_only)
                .collect::<Vec<_>>(),
            [false, true, true, false]
        );
        fixture.write("Example.conf", "[WireGuard first]\n#!include First.dconf\n[WireGuard second]\n#!include Second.dconf\n");
        fixture.write(
            "First.dconf",
            "[WireGuard first]\nprivate-key = mock-secret\n",
        );
        fixture.write(
            "Second.dconf",
            "[WireGuard second]\nprivate-key = mock-secret\n",
        );
        let catalog = profile_section_source_catalog(&root, "WireGuard", Some("second")).unwrap();
        assert_eq!(catalog.sources.len(), 2);
        assert_eq!(
            catalog.sources[1].display_path,
            PathBuf::from("Second.dconf")
        );
        assert!(profile_section_source_catalog(&root, "WireGuard", None).is_err());
        assert!(profile_section_source_catalog(&root, "Script", Some("first")).is_err());
    }

    #[test]
    fn cycles_missing_sections_and_excessive_file_graphs_fail_visibly() {
        let fixture = Fixture::new();
        let root = fixture.write("Example.conf", "[Script]\n#!include Child.dconf\n");
        fixture.write("Child.dconf", "[Script]\n#!include Example.conf\n");
        assert!(profile_section_source_catalog(&root, "Script", None).is_err());
        fixture.write("Child.dconf", "[Host]\nlocal.example.test = 192.0.2.1\n");
        assert!(profile_section_source_catalog(&root, "Script", None).is_err());
        let mut source = "[Script]\n".to_string();
        for index in 0..128 {
            let name = format!("Child{index}.dconf");
            fixture.write(&name, "[Script]\nExample = true\n");
            source.push_str(&format!("#!include {name}\n"));
        }
        fixture.write("Example.conf", &source);
        assert!(
            profile_section_source_catalog(&root, "Script", None)
                .unwrap_err()
                .contains("file limit")
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_includes_use_logical_parent_and_reject_external_files() {
        let fixture = Fixture::new();
        let external = Fixture::new();
        std::fs::create_dir(fixture.0.join("physical")).unwrap();
        let root = fixture.write("Example.conf", "[Script]\n#!include Alias.dconf\n");
        let parent = fixture.write("physical/Parent.dconf", "[Script]\n#!include Leaf.dconf\n");
        fixture.write("Leaf.dconf", "[Script]\nExample = true\n");
        std::os::unix::fs::symlink(parent, fixture.0.join("Alias.dconf")).unwrap();
        let catalog = profile_section_source_catalog(&root, "Script", None).unwrap();
        assert_eq!(catalog.sources[2].display_path, PathBuf::from("Leaf.dconf"));
        std::fs::remove_file(fixture.0.join("Alias.dconf")).unwrap();
        let outside = external.write("Outside.dconf", "[Script]\nExample = true\n");
        std::os::unix::fs::symlink(outside, fixture.0.join("Alias.dconf")).unwrap();
        assert!(
            profile_section_source_catalog(&root, "Script", None)
                .unwrap_err()
                .contains("outside")
        );
    }
}
#[test]
fn named_section_inventory_preserves_order_exact_names_and_size_bounds() {
    let profile = parse_str("[Ruleset Zeta]\nDOMAIN,example.test\n[Ruleset Alpha]\n[Ruleset Zeta]\n[Ruleset alpha]\n[Tailscale Tail]\nauth-key = mock-secret\n", &ParseOptions { expand_includes: false, ..Default::default() }).unwrap();
    assert_eq!(
        profile_named_section_names(&profile, "Ruleset").unwrap(),
        ["Zeta", "Alpha", "alpha"]
    );
    assert_eq!(
        profile_named_section_names(&profile, "Tailscale").unwrap(),
        ["Tail"]
    );
    assert!(profile_named_section_names(&profile, "General").is_err());
    let unnamed = parse_str("[Ruleset]\n", &ParseOptions::default()).unwrap();
    assert!(profile_named_section_names(&unnamed, "Ruleset").is_err());
    let mut huge = profile.clone();
    let template = huge.sections[0].clone();
    huge.sections = (0..4097)
        .map(|index| {
            let mut section = template.clone();
            section.arg = Some(format!("Set{index}"));
            section
        })
        .collect();
    assert!(profile_named_section_names(&huge, "Ruleset").is_err());
}
