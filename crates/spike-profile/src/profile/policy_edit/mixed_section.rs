//! `[Proxy]` and `[Proxy Group]` sections that mix their own declarations with
//! local `#!include` files, edited as one list.
//!
//! Such a section is editable when every file it draws from is local, writable
//! and not managed. An edited or deleted entry changes the file it came from;
//! a new or duplicated entry goes to the main profile. Each file keeps its own
//! comments and annotations. Plans are validated against the whole expanded
//! profile and never write files.

use crate::profile::{
    Entry, GroupDefinition, GroupProfileEntry, ParseOptions, PolicyFileEdit, Profile,
    ProfileSectionSourceCatalog, ProxyDefinition, ProxyProfileEntry,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// The entries of a mixed section in configuration order.
#[derive(Debug, Serialize)]
pub struct MixedSectionEntries {
    /// Whether the entries can be edited in place.
    pub editable: bool,
    /// Why they cannot, when they cannot.
    pub reason: Option<String>,
    /// The main profile file, which receives new entries.
    pub root: PathBuf,
    pub entries: Vec<MixedSectionEntry>,
}

/// One declaration and the file that holds it. `line` and `raw_line` refer to
/// that file.
#[derive(Debug, Serialize)]
pub struct MixedSectionEntry {
    pub path: PathBuf,
    pub display_path: PathBuf,
    #[serde(flatten)]
    pub entry: SectionEntry,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum SectionEntry {
    Proxy(ProxyProfileEntry),
    Group(GroupProfileEntry),
}

impl SectionEntry {
    fn line(&self) -> usize {
        match self {
            Self::Proxy(entry) => entry.line,
            Self::Group(entry) => entry.line,
        }
    }
}

/// A policy definition for either section.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum PolicyDefinition {
    Proxy(ProxyDefinition),
    Group(GroupDefinition),
}

/// One change to a mixed section. `path` names the file an existing entry
/// came from, as listed by [`mixed_section_entries`].
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MixedSectionMutation {
    Update {
        path: PathBuf,
        line: usize,
        expected_raw_line: String,
        definition: PolicyDefinition,
    },
    Add {
        name: String,
        definition: PolicyDefinition,
    },
    Duplicate {
        path: PathBuf,
        line: usize,
        expected_raw_line: String,
        name: String,
        definition: PolicyDefinition,
    },
    Delete {
        path: PathBuf,
        line: usize,
        expected_raw_line: String,
    },
}

/// Planned file contents. `documents` holds every source of the section,
/// unchanged ones included, so a caller can check none changed before writing.
#[derive(Debug, Serialize)]
pub struct MixedSectionEditPlan {
    pub documents: Vec<PolicyFileEdit>,
}

/// Lists the entries of `section` (`Proxy` or `Proxy Group`) across the
/// profile's local sources.
pub fn mixed_section_entries(
    catalog: &ProfileSectionSourceCatalog,
    profile_path: &Path,
    section: &str,
) -> Result<MixedSectionEntries, String> {
    let kind = Kind::parse(section)?;
    let root = root_path(catalog)?;
    if let Some(reason) = not_editable_reason(catalog) {
        return Ok(MixedSectionEntries {
            editable: false,
            reason: Some(reason),
            root,
            entries: Vec::new(),
        });
    }
    let profile = expand(profile_path, &catalog.documents)?;
    let mut by_file: HashMap<PathBuf, Vec<SectionEntry>> = HashMap::new();
    for document in &catalog.documents {
        by_file.insert(document.path.clone(), kind.entries(&document.source)?);
    }
    let mut entries = Vec::new();
    for entry in profile
        .sections_named(kind.section())
        .flat_map(|section| &section.entries)
    {
        let Entry::Named { line, .. } = entry else {
            continue;
        };
        let path = entry_path(entry, &root)?;
        let source = catalog
            .sources
            .iter()
            .find(|source| source.path == path)
            .ok_or("a section entry comes from an unlisted file; reopen the editor")?;
        let found = by_file
            .get_mut(&path)
            .and_then(|list| {
                list.iter()
                    .position(|candidate| candidate.line() == *line)
                    .map(|index| list.remove(index))
            })
            .ok_or("profile sources changed; reopen the editor")?;
        entries.push(MixedSectionEntry {
            path,
            display_path: source.display_path.clone(),
            entry: found,
        });
    }
    Ok(MixedSectionEntries {
        editable: true,
        reason: None,
        root,
        entries,
    })
}

/// Plans one change to a mixed section.
pub fn plan_mixed_section_edit(
    catalog: &ProfileSectionSourceCatalog,
    profile_path: &Path,
    section: &str,
    mutation: &MixedSectionMutation,
) -> Result<MixedSectionEditPlan, String> {
    let kind = Kind::parse(section)?;
    if let Some(reason) = not_editable_reason(catalog) {
        return Err(reason);
    }
    let root = root_path(catalog)?;
    let mut documents = catalog.documents.clone();
    let original = expand(profile_path, &documents)?;
    match mutation {
        MixedSectionMutation::Update {
            path,
            line,
            expected_raw_line,
            definition,
        } => {
            let document = document_mut(&mut documents, path)?;
            document.source =
                kind.update(&document.source, *line, expected_raw_line, definition)?;
        }
        MixedSectionMutation::Add { name, definition } => {
            check_new_name(&original, name)?;
            let document = document_mut(&mut documents, &root)?;
            document.source = kind.add(&document.source, name, definition)?;
        }
        MixedSectionMutation::Duplicate {
            path,
            line,
            expected_raw_line,
            name,
            definition,
        } => {
            check_new_name(&original, name)?;
            let source = document_mut(&mut documents, path)?;
            let same_file = source.path == root;
            if !same_file {
                kind.check_entry(&source.source, *line, expected_raw_line)?;
            }
            let document = document_mut(&mut documents, &root)?;
            document.source = if same_file {
                kind.duplicate(&document.source, *line, expected_raw_line, name, definition)?
            } else {
                kind.add(&document.source, name, definition)?
            };
        }
        MixedSectionMutation::Delete {
            path,
            line,
            expected_raw_line,
        } => {
            let path = document_mut(&mut documents, path)?.path.clone();
            let plan = crate::profile::plan_file_policy_delete(
                profile_path,
                &path,
                *line,
                expected_raw_line,
            )?;
            for planned in plan.documents {
                if planned.source == planned.original {
                    continue;
                }
                // Removing references can reach files outside this section.
                match documents
                    .iter_mut()
                    .find(|document| document.path == planned.path)
                {
                    Some(document) if document.original != planned.original => {
                        return Err("profile sources changed; reopen the editor".into());
                    }
                    Some(document) => document.source = planned.source,
                    None => documents.push(planned),
                }
            }
        }
    }
    let candidate = expand(profile_path, &documents)?;
    crate::profile::line_ops::validate_local_edit(&original, &candidate)?;
    Ok(MixedSectionEditPlan { documents })
}

fn not_editable_reason(catalog: &ProfileSectionSourceCatalog) -> Option<String> {
    if catalog.has_remote_sources {
        return Some("the section includes a remote file".into());
    }
    for source in &catalog.sources {
        if source.read_only {
            return Some(format!(
                "{} is a managed profile",
                source.display_path.display()
            ));
        }
        match std::fs::metadata(&source.path) {
            Ok(metadata) if !metadata.permissions().readonly() => {}
            Ok(_) => {
                return Some(format!("{} is not writable", source.display_path.display()));
            }
            Err(error) => return Some(format!("{}: {error}", source.display_path.display())),
        }
    }
    None
}

fn root_path(catalog: &ProfileSectionSourceCatalog) -> Result<PathBuf, String> {
    catalog
        .sources
        .first()
        .map(|source| source.path.clone())
        .ok_or_else(|| "the profile has no sources".into())
}

fn entry_path(entry: &Entry, root: &Path) -> Result<PathBuf, String> {
    match entry.file() {
        Some(path) => path.canonicalize().map_err(|error| error.to_string()),
        None => Ok(root.to_path_buf()),
    }
}

fn expand(profile_path: &Path, documents: &[PolicyFileEdit]) -> Result<Profile, String> {
    crate::profile::parse_file_with_local_sources(
        profile_path,
        &ParseOptions::default(),
        documents
            .iter()
            .map(|document| (document.path.clone(), document.source.clone()))
            .collect(),
    )
    .map_err(|error| error.to_string())
}

fn document_mut<'a>(
    documents: &'a mut [PolicyFileEdit],
    path: &Path,
) -> Result<&'a mut PolicyFileEdit, String> {
    let path = path.canonicalize().map_err(|error| error.to_string())?;
    documents
        .iter_mut()
        .find(|document| document.path == path)
        .ok_or_else(|| "the entry's file is not a source of this section".into())
}

/// A new name must be unique in the whole profile, not only in its file.
fn check_new_name(profile: &Profile, name: &str) -> Result<(), String> {
    crate::profile::base::validate_policy_name(profile, name, None)
}

#[derive(Clone, Copy)]
enum Kind {
    Proxy,
    Group,
}

impl Kind {
    fn parse(section: &str) -> Result<Self, String> {
        match section {
            "Proxy" => Ok(Self::Proxy),
            "Proxy Group" => Ok(Self::Group),
            _ => Err("only [Proxy] and [Proxy Group] are edited across files".into()),
        }
    }

    fn section(self) -> &'static str {
        match self {
            Self::Proxy => "Proxy",
            Self::Group => "Proxy Group",
        }
    }

    fn entries(self, source: &str) -> Result<Vec<SectionEntry>, String> {
        Ok(match self {
            Self::Proxy => crate::profile::proxy_profile_entries(source)?
                .into_iter()
                .map(SectionEntry::Proxy)
                .collect(),
            Self::Group => crate::profile::group_profile_entries(source)?
                .into_iter()
                .map(SectionEntry::Group)
                .collect(),
        })
    }

    fn check_entry(self, source: &str, line: usize, expected_raw_line: &str) -> Result<(), String> {
        let found = self.entries(source)?.into_iter().find_map(|entry| {
            let raw = match &entry {
                SectionEntry::Proxy(entry) => &entry.raw_line,
                SectionEntry::Group(entry) => &entry.raw_line,
            };
            (entry.line() == line).then(|| raw == expected_raw_line)
        });
        match found {
            Some(true) => Ok(()),
            Some(false) => {
                Err("policy declaration changed outside the editor; reopen the editor".into())
            }
            None => Err("policy declaration moved or was removed; reopen the editor".into()),
        }
    }

    fn update(
        self,
        source: &str,
        line: usize,
        expected_raw_line: &str,
        definition: &PolicyDefinition,
    ) -> Result<String, String> {
        match (self, definition) {
            (Self::Proxy, PolicyDefinition::Proxy(definition)) => {
                crate::profile::update_proxy_profile_entry(
                    source,
                    line,
                    expected_raw_line,
                    definition,
                )
            }
            (Self::Group, PolicyDefinition::Group(definition)) => {
                crate::profile::update_group_profile_entry(
                    source,
                    line,
                    expected_raw_line,
                    definition,
                )
            }
            _ => Err(self.mismatch()),
        }
    }

    fn add(
        self,
        source: &str,
        name: &str,
        definition: &PolicyDefinition,
    ) -> Result<String, String> {
        match (self, definition) {
            (Self::Proxy, PolicyDefinition::Proxy(definition)) => {
                crate::profile::add_proxy_profile_entry(source, name, definition)
            }
            (Self::Group, PolicyDefinition::Group(definition)) => {
                crate::profile::add_group_profile_entry(source, name, definition)
            }
            _ => Err(self.mismatch()),
        }
    }

    fn duplicate(
        self,
        source: &str,
        line: usize,
        expected_raw_line: &str,
        name: &str,
        definition: &PolicyDefinition,
    ) -> Result<String, String> {
        match (self, definition) {
            (Self::Proxy, PolicyDefinition::Proxy(definition)) => {
                crate::profile::duplicate_proxy_profile_entry(
                    source,
                    line,
                    expected_raw_line,
                    name,
                    definition,
                )
            }
            (Self::Group, PolicyDefinition::Group(definition)) => {
                crate::profile::duplicate_group_profile_entry(
                    source,
                    line,
                    expected_raw_line,
                    name,
                    definition,
                )
            }
            _ => Err(self.mismatch()),
        }
    }

    fn mismatch(self) -> String {
        format!("the definition does not belong in [{}]", self.section())
    }
}

#[cfg(test)]
#[path = "mixed_section_tests.rs"]
mod tests;
