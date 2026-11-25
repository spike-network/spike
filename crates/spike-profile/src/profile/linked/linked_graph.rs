//! Source-only section graph copying. Binding, resource relocation and publication
//! belong to the caller; an include target supplied here is not a trusted receipt.

use crate::profile::{Entry, LinkedProfileSection, ParseOptions, PolicyFileEdit, parse_str};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[doc(hidden)]
pub struct LinkedSectionGraphReference {
    pub source: PathBuf,
    pub line: usize,
    pub expected_paths: Vec<String>,
    pub targets: Vec<PathBuf>,
}

#[doc(hidden)]
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedLinkedSectionDocument {
    pub origin: PathBuf,
    pub path: PathBuf,
    pub source: String,
}

#[doc(hidden)]
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkedSectionGraphPlan {
    pub root: PolicyFileEdit,
    pub new_documents: Vec<PlannedLinkedSectionDocument>,
}

/// Prepare an independent named tunnel without flattening include conditions.
/// This is source-only: the caller still owns namespace binding, resource
/// relocation, candidate validation and transactional publication.
#[doc(hidden)]
pub fn plan_named_tunnel_copy_graph(
    root: &Path,
    target: &LinkedProfileSection,
    new_name: &str,
    documents: &[PolicyFileEdit],
    references: &[LinkedSectionGraphReference],
    destinations: &BTreeMap<PathBuf, PathBuf>,
) -> Result<LinkedSectionGraphPlan, String> {
    plan_named_tunnel_copy_graph_at(
        root,
        target,
        new_name,
        documents,
        references,
        destinations,
        None,
    )
}

/// Copy a module's selected named tunnel graph into independent documents.
/// The root is created at `destination`, not appended to the original module.
#[doc(hidden)]
pub fn plan_named_tunnel_module_copy_graph(
    root: &Path,
    destination: &Path,
    target: &LinkedProfileSection,
    new_name: &str,
    documents: &[PolicyFileEdit],
    references: &[LinkedSectionGraphReference],
    destinations: &BTreeMap<PathBuf, PathBuf>,
) -> Result<Vec<PlannedLinkedSectionDocument>, String> {
    let mut plan = plan_named_tunnel_copy_graph_at(
        root,
        target,
        new_name,
        documents,
        references,
        destinations,
        Some(destination),
    )?;
    plan.new_documents.push(PlannedLinkedSectionDocument {
        origin: root.into(),
        path: destination.into(),
        source: plan.root.source,
    });
    Ok(plan.new_documents)
}

fn plan_named_tunnel_copy_graph_at(
    root: &Path,
    target: &LinkedProfileSection,
    new_name: &str,
    documents: &[PolicyFileEdit],
    references: &[LinkedSectionGraphReference],
    destinations: &BTreeMap<PathBuf, PathBuf>,
    detached_root: Option<&Path>,
) -> Result<LinkedSectionGraphPlan, String> {
    use crate::profile::section_keys::check_named_editor_target;
    use crate::profile::wireguard_editor::copy_named_profile_graph_fragment;

    if !matches!(target.name.as_str(), "WireGuard" | "Tailscale") {
        return Err("Named tunnel graph requires a supported tunnel section".into());
    }
    let original_name = target
        .arg
        .as_deref()
        .ok_or("Named tunnel section is missing")?;
    check_named_editor_target("", &target.name, original_name, true)?;
    check_named_editor_target("", &target.name, new_name, true)?;
    if original_name.eq_ignore_ascii_case(new_name) {
        return Err("Named tunnel copy requires an independent section name".into());
    }
    let folder = detached_root
        .unwrap_or(root)
        .parent()
        .ok_or("Section graph folder is unavailable")?;
    if let Some(destination) = detached_root
        && (!destination.is_absolute()
            || documents
                .iter()
                .any(|document| document.path == destination)
            || destinations.values().any(|path| path == destination))
    {
        return Err("Detached module destination conflicts with the graph".into());
    }
    let mut plan = plan_linked_section_graph_at(
        root,
        target,
        documents,
        references,
        destinations,
        folder,
        false,
    )?;
    let options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    for document in documents {
        let parsed = parse_str(&document.original, &options)
            .map_err(|_| "Cannot inspect named tunnel graph namespace")?;
        if parsed.sections_named(&target.name).any(|section| {
            section
                .arg
                .as_ref()
                .is_some_and(|name| name.eq_ignore_ascii_case(new_name))
        }) {
            return Err("Named tunnel copy section name is already in use".into());
        }
    }
    let fragment = copy_named_profile_graph_fragment(
        &plan.root.source,
        &target.name,
        original_name,
        new_name,
    )?;
    if detached_root.is_some() {
        plan.root.source = fragment;
    } else {
        plan.root.source = plan.root.original.clone();
        if !plan.root.source.ends_with('\n') {
            plan.root.source.push('\n');
        }
        plan.root.source.push_str(&fragment);
    }
    for document in &mut plan.new_documents {
        document.source = copy_named_profile_graph_fragment(
            &document.source,
            &target.name,
            original_name,
            new_name,
        )?;
    }
    let bytes = plan
        .new_documents
        .iter()
        .fold(plan.root.source.len(), |size, document| {
            size.saturating_add(document.source.len())
        });
    if plan.root.source.len() > 8 * 1024 * 1024 || bytes > 32 * 1024 * 1024 {
        return Err("Named tunnel copy graph exceeds the size limit".into());
    }
    Ok(plan)
}

/// Combine section-scoped retargeting without changing physical row order.
/// Each input must be prepared from the same original root document.
#[doc(hidden)]
pub fn merge_linked_section_graphs(
    plans: Vec<LinkedSectionGraphPlan>,
) -> Result<LinkedSectionGraphPlan, String> {
    if plans.is_empty() || plans.len() > 128 {
        return Err("Section graph composition requires bounded plans".into());
    }
    let root = &plans[0].root;
    let path = root.path.clone();
    let original = root.original.clone();
    let rows: Vec<_> = original.split_inclusive('\n').collect();
    let mut combined: Vec<_> = rows.iter().map(|row| row.to_string()).collect();
    let mut new_documents = Vec::new();
    let mut paths = BTreeSet::new();
    for plan in plans {
        if plan.root.path != path || plan.root.original != original {
            return Err("Section graph composition requires the same original root".into());
        }
        let candidate: Vec<_> = plan.root.source.split_inclusive('\n').collect();
        if candidate.len() != rows.len() {
            return Err("Section graph composition must preserve physical rows".into());
        }
        for ((current, original), candidate) in combined.iter_mut().zip(&rows).zip(candidate) {
            if candidate != *original {
                if current.as_str() != *original && current.as_str() != candidate {
                    return Err("Section graph root edits conflict".into());
                }
                *current = candidate.into();
            }
        }
        for document in plan.new_documents {
            if !paths.insert(document.path.clone()) {
                return Err("Section graph copy paths conflict".into());
            }
            new_documents.push(document);
        }
    }
    let source = combined.concat();
    let bytes = new_documents.iter().fold(source.len(), |size, document| {
        size.saturating_add(document.source.len())
    });
    if source.len() > 8 * 1024 * 1024 || bytes > 32 * 1024 * 1024 {
        return Err("Combined section graph exceeds the size limit".into());
    }
    Ok(LinkedSectionGraphPlan {
        root: PolicyFileEdit {
            path,
            original,
            source,
        },
        new_documents,
    })
}

/// Copy only the selected section's reachable physical graph. References must
/// already be resolved by the caller using the original local/remote namespace.
/// All destinations are in the root folder; existing-file checks, resource-path
/// relocation and expanded-candidate validation are required before publication.
#[doc(hidden)]
pub fn plan_linked_section_graph(
    root: &Path,
    target: &LinkedProfileSection,
    documents: &[PolicyFileEdit],
    references: &[LinkedSectionGraphReference],
    destinations: &BTreeMap<PathBuf, PathBuf>,
) -> Result<LinkedSectionGraphPlan, String> {
    let folder = root.parent().ok_or("Section graph folder is unavailable")?;
    plan_linked_section_graph_at(
        root,
        target,
        documents,
        references,
        destinations,
        folder,
        true,
    )
}

fn plan_linked_section_graph_at(
    root: &Path,
    target: &LinkedProfileSection,
    documents: &[PolicyFileEdit],
    references: &[LinkedSectionGraphReference],
    destinations: &BTreeMap<PathBuf, PathBuf>,
    folder: &Path,
    require_root_include: bool,
) -> Result<LinkedSectionGraphPlan, String> {
    if !root.is_absolute() || documents.len() > 128 {
        return Err("Section graph requires an absolute root and bounded sources".into());
    }
    let mut sources = BTreeMap::new();
    let mut bytes = 0usize;
    for document in documents {
        bytes = bytes.saturating_add(document.original.len());
        if document.original.len() > 8 * 1024 * 1024
            || bytes > 32 * 1024 * 1024
            || sources
                .insert(document.path.clone(), &document.original)
                .is_some()
        {
            return Err("Section graph requires unique bounded sources".into());
        }
    }
    let mut edges = BTreeMap::new();
    for reference in references {
        if edges
            .insert((reference.source.clone(), reference.line), reference)
            .is_some()
        {
            return Err("Section graph references must be unique".into());
        }
    }
    let mut graph = Graph {
        root,
        require_root_include,
        folder,
        target,
        sources,
        edges,
        destinations,
        visiting: BTreeSet::new(),
        copied: BTreeMap::new(),
        heights: BTreeMap::new(),
        paths: BTreeSet::new(),
    };
    graph.copy(root, 0)?;
    if graph.copied.values().map(String::len).sum::<usize>() > 32 * 1024 * 1024 {
        return Err("Copied section graph exceeds the aggregate size limit".into());
    }
    let original = graph.sources[root].to_string();
    let source = graph
        .copied
        .remove(root)
        .ok_or("Section graph root is missing")?;
    let new_documents = graph
        .copied
        .into_iter()
        .map(|(origin, source)| PlannedLinkedSectionDocument {
            path: destinations[&origin].clone(),
            origin,
            source,
        })
        .collect();
    Ok(LinkedSectionGraphPlan {
        root: PolicyFileEdit {
            path: root.into(),
            original,
            source,
        },
        new_documents,
    })
}

struct Graph<'a> {
    root: &'a Path,
    require_root_include: bool,
    folder: &'a Path,
    target: &'a LinkedProfileSection,
    sources: BTreeMap<PathBuf, &'a String>,
    edges: BTreeMap<(PathBuf, usize), &'a LinkedSectionGraphReference>,
    destinations: &'a BTreeMap<PathBuf, PathBuf>,
    visiting: BTreeSet<PathBuf>,
    copied: BTreeMap<PathBuf, String>,
    heights: BTreeMap<PathBuf, usize>,
    paths: BTreeSet<PathBuf>,
}

impl Graph<'_> {
    fn copy(&mut self, origin: &Path, depth: usize) -> Result<usize, String> {
        if self.visiting.contains(origin) || depth > ParseOptions::default().max_include_depth {
            return Err("Section graph contains a cycle or exceeds include depth".into());
        }
        if self.copied.contains_key(origin) {
            let height = self.heights[origin];
            if depth + height > ParseOptions::default().max_include_depth {
                return Err("Section graph exceeds include depth".into());
            }
            return Ok(height);
        }
        self.visiting.insert(origin.into());
        let source = *self
            .sources
            .get(origin)
            .ok_or("Section graph source is not bound")?;
        let parsed = parse_str(
            source,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .map_err(|_| "Section graph source is invalid")?;
        let mut lines: Vec<String> = source.split_inclusive('\n').map(str::to_string).collect();
        let selected: Vec<_> = parsed
            .sections
            .iter()
            .enumerate()
            .filter(|(_, block)| block.name == self.target.name && block.arg == self.target.arg)
            .collect();
        if origin == self.root
            && self.require_root_include
            && !selected.iter().any(|(_, block)| {
                block
                    .entries
                    .iter()
                    .any(|entry| matches!(entry, Entry::Include { .. }))
            })
        {
            return Err("The selected section is no longer synchronized".into());
        }
        let mut height = 0;
        for (_, block) in &selected {
            for entry in &block.entries {
                let Entry::Include { paths, line, .. } = entry else {
                    continue;
                };
                let reference = *self
                    .edges
                    .get(&(origin.into(), *line))
                    .ok_or("Section graph include is not bound")?;
                if reference.expected_paths != *paths || reference.targets.len() != paths.len() {
                    return Err("Section graph include changed".into());
                }
                let mut replacements = Vec::new();
                for child in &reference.targets {
                    let destination = self
                        .destinations
                        .get(child)
                        .ok_or("Section graph destination is missing")?;
                    if destination.parent() != Some(self.folder)
                        || !destination.is_absolute()
                        || self.sources.contains_key(destination)
                    {
                        return Err(
                            "Section graph destinations must be new files in the root folder"
                                .into(),
                        );
                    }
                    if !self.copied.contains_key(child)
                        && !self.visiting.contains(child)
                        && !self.paths.insert(destination.clone())
                    {
                        return Err("Section graph destinations must be distinct".into());
                    }
                    let filename = destination
                        .file_name()
                        .and_then(|name| name.to_str())
                        .ok_or("Section graph destination cannot be represented")?;
                    replacements.push(filename.to_string());
                    height = height.max(self.copy(child, depth + 1)? + 1);
                }
                lines[*line - 1] = retarget(&lines[*line - 1], paths, &replacements)?;
            }
        }
        let result = if origin == self.root {
            lines.concat()
        } else {
            let mut result = String::new();
            for (index, block) in selected {
                let end = parsed
                    .sections
                    .get(index + 1)
                    .map_or(lines.len(), |next| next.line - 1);
                for line in &lines[block.line - 1..end] {
                    result.push_str(line);
                }
            }
            result
        };
        if result.len() > 8 * 1024 * 1024 {
            return Err("Copied section graph document exceeds the size limit".into());
        }
        self.visiting.remove(origin);
        self.heights.insert(origin.into(), height);
        self.copied.insert(origin.into(), result);
        Ok(height)
    }
}

fn retarget(raw: &str, expected: &[String], replacements: &[String]) -> Result<String, String> {
    if expected.is_empty() && replacements.is_empty() {
        return Ok(raw.into());
    }
    let (logical, _) = crate::profile::strip_inline_comment(raw.trim());
    let (code, _) = crate::profile::comment::split_requirement(logical);
    let tail = &code["#!include".len()..];
    let paths = tail.trim();
    let start = raw
        .find(&code)
        .ok_or("Include is not bound to its physical row")?
        + "#!include".len()
        + tail.len()
        - tail.trim_start().len();
    let mut updated = raw.to_string();
    updated.replace_range(start..start + paths.len(), &replacements.join(","));
    let parse = |line: &str| {
        parse_str(
            &format!("[Rule]\n{line}"),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .map_err(|_| "Include reference cannot be represented")
    };
    let before = parse(raw)?;
    let after = parse(&updated)?;
    if !matches!(before.sections[0].entries.as_slice(), [Entry::Include { paths, .. }] if paths == expected)
        || !matches!(after.sections[0].entries.as_slice(), [Entry::Include { paths, .. }] if paths == replacements)
        || before
            .include_requirements
            .iter()
            .map(|scope| &scope.requirement)
            .collect::<Vec<_>>()
            != after
                .include_requirements
                .iter()
                .map(|scope| &scope.requirement)
                .collect::<Vec<_>>()
    {
        return Err("Include retargeting changed its condition or structure".into());
    }
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{Profile, parse_file, parse_planned_profile, wireguard_editor};
    use std::collections::HashMap;

    // Windows paths need a drive to be absolute.
    fn abs(path: &str) -> PathBuf {
        PathBuf::from(if cfg!(windows) {
            format!("C:{path}")
        } else {
            path.to_owned()
        })
    }

    fn target() -> LinkedProfileSection {
        LinkedProfileSection {
            name: "Proxy".into(),
            arg: None,
        }
    }
    fn document(path: &Path, text: &str) -> PolicyFileEdit {
        PolicyFileEdit {
            path: path.into(),
            original: text.into(),
            source: text.into(),
        }
    }
    fn edge(
        source: &Path,
        line: usize,
        paths: &[&str],
        targets: &[PathBuf],
    ) -> LinkedSectionGraphReference {
        LinkedSectionGraphReference {
            source: source.into(),
            line,
            expected_paths: paths.iter().map(|path| (*path).into()).collect(),
            targets: targets.to_vec(),
        }
    }

    #[test]
    fn named_tunnel_inline_copy_does_not_relax_unlink_admission() {
        let root = std::env::temp_dir().join("spike-inline-copy.conf");
        for section in ["WireGuard", "Tailscale"] {
            let source = format!(
                "# retained\r\n[{section} Original] # declaration\r\nmtu = 1280 #!IOS-ONLY\r\n[General]\r\nloglevel = info"
            );
            let documents = [document(&root, &source)];
            let target = LinkedProfileSection {
                name: section.into(),
                arg: Some("Original".into()),
            };
            let plan = plan_named_tunnel_copy_graph(
                &root,
                &target,
                "Independent",
                &documents,
                &[],
                &BTreeMap::new(),
            )
            .unwrap();
            assert_eq!(plan.root.original, source);
            assert!(plan.root.source.starts_with(&source));
            assert!(plan.root.source.contains(&format!(
                "[{section} Independent] # declaration\r\nmtu = 1280 #!IOS-ONLY\r\n"
            )));
            assert!(plan.new_documents.is_empty());
            assert!(
                plan_linked_section_graph(&root, &target, &documents, &[], &BTreeMap::new())
                    .is_err()
            );
            let duplicate = [document(
                &root,
                &format!("{source}\n[{section} Independent]\n"),
            )];
            assert!(
                plan_named_tunnel_copy_graph(
                    &root,
                    &target,
                    "Independent",
                    &duplicate,
                    &[],
                    &BTreeMap::new()
                )
                .is_err()
            );
        }
    }

    #[test]
    fn named_tunnel_copy_graph_keeps_originals_and_nested_conditions() {
        let folder =
            std::env::temp_dir().join(format!("spike-named-copy-{:x}", rand::random::<u64>()));
        std::fs::create_dir(&folder).unwrap();
        let folder = folder.canonicalize().unwrap();
        let root = folder.join("Root.conf");
        let child = folder.join("Child.conf");
        let leaf = folder.join("Leaf.conf");
        for protocol in ["WireGuard", "Tailscale"] {
            let original = format!(
                "# root\r\n[{protocol} Original]\r\n#!include Child.conf,Child.conf #!MACOS-ONLY # pair\r\n[General]\r\nloglevel = info"
            );
            let child_source = format!(
                "[{protocol} Original]\r\n#!REQUIREMENT CORE_VERSION<0 #!include Leaf.conf ; nested\r\n[Rule]\r\nFINAL,DIRECT\r\n"
            );
            let leaf_source = format!(
                "[{protocol} Original] # first\r\nmtu = 1280 #!IOS-ONLY\r\n[{protocol} Original]\r\n"
            );
            let documents = [
                document(&root, &original),
                document(&child, &child_source),
                document(&leaf, &leaf_source),
            ];
            let references = [
                edge(
                    &root,
                    3,
                    &["Child.conf", "Child.conf"],
                    &[child.clone(), child.clone()],
                ),
                edge(&child, 2, &["Leaf.conf"], std::slice::from_ref(&leaf)),
            ];
            let destinations = BTreeMap::from([
                (child.clone(), folder.join("CopyChild.conf")),
                (leaf.clone(), folder.join("CopyLeaf.conf")),
            ]);
            let target = LinkedProfileSection {
                name: protocol.into(),
                arg: Some("Original".into()),
            };
            let plan = plan_named_tunnel_copy_graph(
                &root,
                &target,
                "Independent",
                &documents,
                &references,
                &destinations,
            )
            .unwrap();
            assert_eq!(plan.root.original, original);
            assert_eq!(
                plan.root.source,
                format!(
                    "{original}\n[{protocol} Independent]\r\n#!include CopyChild.conf,CopyChild.conf #!MACOS-ONLY # pair\r\n"
                )
            );
            assert_eq!(plan.new_documents.len(), 2);
            assert_eq!(
                plan.new_documents[0].source,
                format!(
                    "[{protocol} Independent]\r\n#!REQUIREMENT CORE_VERSION<0 #!include CopyLeaf.conf ; nested\r\n"
                )
            );
            assert_eq!(
                plan.new_documents[1].source,
                leaf_source.replace(
                    &format!("[{protocol} Original]"),
                    &format!("[{protocol} Independent]")
                )
            );
            assert_eq!(documents[0].original, original);
            assert_eq!(documents[1].original, child_source);
            assert_eq!(documents[2].original, leaf_source);
            let mut sources: HashMap<_, _> = documents
                .iter()
                .map(|doc| (doc.path.clone(), doc.original.clone()))
                .collect();
            sources.insert(root.clone(), plan.root.source.clone());
            sources.extend(
                plan.new_documents
                    .iter()
                    .map(|doc| (doc.path.clone(), doc.source.clone())),
            );
            let expanded =
                parse_planned_profile(&root, &ParseOptions::default(), sources, HashMap::new())
                    .unwrap();
            let entries = |name| {
                expanded
                    .sections_named(protocol)
                    .filter(|section| section.arg.as_deref() == Some(name))
                    .flat_map(|section| section.entries.iter())
                    .map(|entry| {
                        let Entry::KeyValue {
                            key,
                            value,
                            requirement,
                            ..
                        } = entry
                        else {
                            panic!("unexpected tunnel entry")
                        };
                        (key.clone(), value.clone(), requirement.clone())
                    })
                    .collect::<Vec<_>>()
            };
            assert_eq!(entries("Original"), entries("Independent"));
            assert!(!entries("Independent").is_empty());
            let conditions = |name| {
                expanded
                    .include_requirements
                    .iter()
                    .filter(|scope| scope.section_arg.as_deref() == Some(name))
                    .map(|scope| {
                        (
                            scope.requirement.clone(),
                            scope.parent.is_some(),
                            scope.entries.len(),
                        )
                    })
                    .collect::<Vec<_>>()
            };
            assert_eq!(conditions("Original"), conditions("Independent"));
            assert_eq!(conditions("Independent").len(), 3);
            assert!(
                wireguard_editor::copy_named_profile_fragment(
                    &original,
                    protocol,
                    "Original",
                    "Independent",
                )
                .is_err()
            );

            for new_name in ["original", "bad\nname"] {
                assert!(
                    plan_named_tunnel_copy_graph(
                        &root,
                        &target,
                        new_name,
                        &documents,
                        &references,
                        &destinations,
                    )
                    .is_err()
                );
            }
            let mut colliding = documents.to_vec();
            colliding[2]
                .original
                .push_str(&format!("[{protocol} INDEPENDENT]\n"));
            assert!(
                plan_named_tunnel_copy_graph(
                    &root,
                    &target,
                    "Independent",
                    &colliding,
                    &references,
                    &destinations,
                )
                .is_err()
            );
            assert!(
                plan_named_tunnel_copy_graph(
                    &root,
                    &target,
                    "Independent",
                    &documents,
                    &[],
                    &destinations,
                )
                .is_err()
            );
        }
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
        std::fs::remove_dir(folder).unwrap();
    }

    #[test]
    fn graph_composition_keeps_conditions_and_separates_shared_section_copies() {
        let root = abs("/profiles/Root.conf");
        let child = abs("/profiles/Child.dconf");
        let original = "# root\r\n[General]\r\nloglevel = info\r\n[Proxy]\r\n#!include Child.dconf #!MACOS-ONLY\r\n[Rule]\r\n#!include Child.dconf //!REQUIREMENT CORE_VERSION<0\r\n";
        let documents = [
            document(&root, original),
            document(
                &child,
                "[Proxy]\r\nLeaf = direct\r\n[Rule]\r\nFINAL,Leaf\r\n",
            ),
        ];
        let references = [
            edge(&root, 5, &["Child.dconf"], std::slice::from_ref(&child)),
            edge(&root, 7, &["Child.dconf"], std::slice::from_ref(&child)),
        ];
        for conflict in [false, true] {
            let proxy_path = abs("/profiles/Proxy.dconf");
            let rule_path = if conflict {
                proxy_path.clone()
            } else {
                abs("/profiles/Rule.dconf")
            };
            let proxy = plan_linked_section_graph(
                &root,
                &target(),
                &documents,
                &references,
                &BTreeMap::from([(child.clone(), proxy_path)]),
            )
            .unwrap();
            let rule = plan_linked_section_graph(
                &root,
                &LinkedProfileSection {
                    name: "Rule".into(),
                    arg: None,
                },
                &documents,
                &references,
                &BTreeMap::from([(child.clone(), rule_path)]),
            )
            .unwrap();
            let merged = merge_linked_section_graphs(vec![proxy, rule]);
            if conflict {
                assert!(merged.is_err());
            } else {
                let merged = merged.unwrap();
                assert_eq!(merged.root.original, original);
                assert_eq!(
                    merged.root.source,
                    original.replacen("Child.dconf", "Proxy.dconf", 1).replacen(
                        "Child.dconf",
                        "Rule.dconf",
                        1
                    )
                );
                assert_eq!(merged.new_documents.len(), 2);
                assert_eq!(
                    merged.new_documents[0].source,
                    "[Proxy]\r\nLeaf = direct\r\n"
                );
                assert_eq!(merged.new_documents[1].source, "[Rule]\r\nFINAL,Leaf\r\n");
            }
        }
    }

    #[test]
    fn graph_keeps_nested_conditions_duplicates_and_unselected_root_bytes_without_writes() {
        let folder =
            std::env::temp_dir().join(format!("spike-linked-graph-{:x}", rand::random::<u64>()));
        std::fs::create_dir(&folder).unwrap();
        let folder = folder.canonicalize().unwrap();
        let root = folder.join("Root.conf");
        let child = folder.join("Child.conf");
        let leaf = folder.join("Leaf.conf");
        let texts = [
            (
                &root,
                "# root\r\n[Proxy]\r\n  #!include Child.conf,Child.conf  #!MACOS-ONLY # pair\r\nLocal = direct\r\n[Rule]\r\nFINAL,DIRECT # unchanged\r\n",
            ),
            (
                &child,
                "[Proxy]\r\n#!REQUIREMENT CORE_VERSION<0 #!include Leaf.conf ; child\r\n[Rule]\r\n#!include Missing.conf\r\n",
            ),
            (
                &leaf,
                "[Proxy]\r\n\r\n[Proxy]\r\nLeaf = direct #!IOS-ONLY\r\n",
            ),
        ];
        let documents: Vec<_> = texts
            .iter()
            .map(|(path, text)| {
                std::fs::write(path, text).unwrap();
                document(path, text)
            })
            .collect();
        let references = [
            edge(
                &root,
                3,
                &["Child.conf", "Child.conf"],
                &[child.clone(), child.clone()],
            ),
            edge(&child, 2, &["Leaf.conf"], std::slice::from_ref(&leaf)),
        ];
        let destinations = BTreeMap::from([
            (child.clone(), folder.join("Copy-1.conf")),
            (leaf.clone(), folder.join("Copy-2.conf")),
        ]);
        let plan =
            plan_linked_section_graph(&root, &target(), &documents, &references, &destinations)
                .unwrap();
        assert_eq!(plan.new_documents.len(), 2);
        assert_eq!(
            plan.root.source,
            texts[0]
                .1
                .replace("Child.conf,Child.conf", "Copy-1.conf,Copy-1.conf")
        );
        assert_eq!(
            plan.new_documents
                .iter()
                .find(|doc| doc.origin == child)
                .unwrap()
                .source,
            "[Proxy]\r\n#!REQUIREMENT CORE_VERSION<0 #!include Copy-2.conf ; child\r\n"
        );
        assert_eq!(
            plan.new_documents
                .iter()
                .find(|doc| doc.origin == leaf)
                .unwrap()
                .source,
            texts[2].1
        );
        let options = ParseOptions::default();
        let original = parse_file(&root, &options).unwrap();
        let mut sources = HashMap::from([(root.clone(), plan.root.source)]);
        sources.extend(
            plan.new_documents
                .into_iter()
                .map(|doc| (doc.path, doc.source)),
        );
        let candidate = parse_planned_profile(&root, &options, sources, HashMap::new()).unwrap();
        let names = |profile: &Profile| {
            profile.sections[0]
                .entries
                .iter()
                .map(|entry| {
                    let Entry::Named {
                        name,
                        body,
                        requirement,
                        ..
                    } = entry
                    else {
                        panic!("unexpected entry")
                    };
                    (name.clone(), body.clone(), requirement.clone())
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&original), names(&candidate));
        let conditions = |profile: &Profile| {
            profile
                .include_requirements
                .iter()
                .map(|scope| (scope.requirement.clone(), scope.parent, scope.entries.len()))
                .collect::<Vec<_>>()
        };
        assert_eq!(conditions(&original), conditions(&candidate));
        assert_eq!(
            original.expanded_includes.len(),
            candidate.expanded_includes.len()
        );
        for (path, text) in texts {
            assert_eq!(std::fs::read_to_string(path).unwrap(), text);
        }
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 3);
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn graph_uses_bound_remote_targets_and_retains_empty_named_sections() {
        let root = abs("/mock/Root.conf");
        let remote = PathBuf::from("https://config.example.test/parent.conf");
        let leaf = PathBuf::from("https://config.example.test/leaf.conf");
        let target = LinkedProfileSection {
            name: "WireGuard".into(),
            arg: Some("Mock".into()),
        };
        let docs = [
            document(
                &root,
                "[WireGuard Mock]\n#!include https://config.example.test/parent.conf //!REQUIREMENT CORE_VERSION<0\n",
            ),
            document(
                &remote,
                "[WireGuard Other]\nmtu=1280\n[WireGuard Mock]\n#!include leaf.conf #!MACOS-ONLY\n",
            ),
            document(&leaf, "[WireGuard Mock]\n"),
        ];
        let edges = [
            edge(
                &root,
                2,
                &["https://config.example.test/parent.conf"],
                std::slice::from_ref(&remote),
            ),
            edge(&remote, 4, &["leaf.conf"], std::slice::from_ref(&leaf)),
        ];
        let destinations = BTreeMap::from([
            (remote.clone(), abs("/mock/Copy-1.conf")),
            (leaf.clone(), abs("/mock/Copy-2.conf")),
        ]);
        let plan = plan_linked_section_graph(&root, &target, &docs, &edges, &destinations).unwrap();
        assert_eq!(
            plan.root.source,
            "[WireGuard Mock]\n#!include Copy-1.conf //!REQUIREMENT CORE_VERSION<0\n"
        );
        assert_eq!(
            plan.new_documents
                .iter()
                .find(|doc| doc.origin == remote)
                .unwrap()
                .source,
            "[WireGuard Mock]\n#!include Copy-2.conf #!MACOS-ONLY\n"
        );
        assert_eq!(
            plan.new_documents
                .iter()
                .find(|doc| doc.origin == leaf)
                .unwrap()
                .source,
            "[WireGuard Mock]\n"
        );
    }

    #[test]
    fn graph_rejects_stale_missing_cyclic_and_colliding_inputs() {
        let root = abs("/mock/Root.conf");
        let child = abs("/mock/Child.conf");
        let leaf = abs("/mock/Leaf.conf");
        let docs = [
            document(&root, "[Proxy]\n#!include Child.conf,Leaf.conf\n"),
            document(&child, "[Proxy]\n"),
            document(&leaf, "[Proxy]\n"),
        ];
        let destinations = BTreeMap::from([
            (child.clone(), abs("/mock/Copy.conf")),
            (leaf.clone(), abs("/mock/Copy.conf")),
        ]);
        let edges = [edge(
            &root,
            2,
            &["Child.conf", "Leaf.conf"],
            &[child.clone(), leaf.clone()],
        )];
        assert!(
            plan_linked_section_graph(&root, &target(), &docs, &edges, &destinations)
                .err()
                .unwrap()
                .contains("distinct")
        );
        assert!(plan_linked_section_graph(&root, &target(), &docs, &[], &destinations).is_err());
        let stale = [edge(
            &root,
            2,
            &["Other.conf", "Leaf.conf"],
            &[child.clone(), leaf],
        )];
        assert!(plan_linked_section_graph(&root, &target(), &docs, &stale, &destinations).is_err());
        let cyclic = [
            document(&root, "[Proxy]\n#!include Child.conf\n"),
            document(&child, "[Proxy]\n#!include Child.conf\n"),
        ];
        let edges = [
            edge(&root, 2, &["Child.conf"], std::slice::from_ref(&child)),
            edge(&child, 2, &["Child.conf"], std::slice::from_ref(&child)),
        ];
        assert!(
            plan_linked_section_graph(&root, &target(), &cyclic, &edges, &destinations).is_err()
        );
    }

    #[test]
    fn shared_graph_still_checks_the_longest_include_path() {
        let root = abs("/mock/Root.conf");
        let shared = abs("/mock/Shared.conf");
        let leaf = abs("/mock/Leaf.conf");
        let chain: Vec<_> = (0..31)
            .map(|index| abs(&format!("/mock/Chain{index}.conf")))
            .collect();
        let mut docs = vec![
            document(&root, "[Proxy]\n#!include Shared.conf,Chain0.conf\n"),
            document(&shared, "[Proxy]\n#!include Leaf.conf\n"),
            document(&leaf, "[Proxy]\n"),
        ];
        let mut edges = vec![
            edge(
                &root,
                2,
                &["Shared.conf", "Chain0.conf"],
                &[shared.clone(), chain[0].clone()],
            ),
            edge(&shared, 2, &["Leaf.conf"], std::slice::from_ref(&leaf)),
        ];
        for (index, path) in chain.iter().enumerate() {
            let next = chain.get(index + 1).unwrap_or(&shared);
            let name = next.file_name().unwrap().to_str().unwrap();
            docs.push(document(path, &format!("[Proxy]\n#!include {name}\n")));
            edges.push(edge(path, 2, &[name], std::slice::from_ref(next)));
        }
        let destinations = docs
            .iter()
            .filter(|doc| doc.path != root)
            .enumerate()
            .map(|(index, doc)| (doc.path.clone(), abs(&format!("/mock/Copy{index}.conf"))))
            .collect();
        let error = plan_linked_section_graph(&root, &target(), &docs, &edges, &destinations)
            .err()
            .unwrap();
        assert!(error.contains("depth"), "{error}");
    }
}
