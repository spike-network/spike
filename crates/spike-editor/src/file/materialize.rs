//! Materialization for unlink plans. Publication requires a bound transaction.

use crate::profile::{self, Entry, LinkedProfileSection, ParseOptions, PolicyFileEdit, Profile};
use anyhow::{Result, anyhow, ensure};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Resolve references using the same local and remote rules as the profile
/// parser. Sources must come from a previously bound, expanded include graph.
/// This prepares texts only; resource relocation and publication are separate.
#[doc(hidden)]
pub fn plan_unlinked_section_graph(
    root: &Path,
    documents: &[PolicyFileEdit],
    target: &LinkedProfileSection,
    destinations: &BTreeMap<PathBuf, PathBuf>,
) -> Result<profile::LinkedSectionGraphPlan> {
    let references = resolve_section_graph_references(root, documents, target)?;
    profile::plan_linked_section_graph(root, target, documents, &references, destinations)
        .map_err(anyhow::Error::msg)
}

/// Plan an independent named tunnel using the parser's local/remote resolution.
/// Documents must belong to a complete bound source snapshot; this operation
/// neither downloads sources nor grants permission to publish new files.
#[doc(hidden)]
pub fn plan_copied_named_tunnel_graph(
    root: &Path,
    documents: &[PolicyFileEdit],
    target: &LinkedProfileSection,
    new_name: &str,
    destinations: &BTreeMap<PathBuf, PathBuf>,
) -> Result<profile::LinkedSectionGraphPlan> {
    let references = resolve_section_graph_references(root, documents, target)?;
    profile::plan_named_tunnel_copy_graph(
        root,
        target,
        new_name,
        documents,
        &references,
        destinations,
    )
    .map_err(anyhow::Error::msg)
}

pub(crate) fn resolve_section_graph_references(
    root: &Path,
    documents: &[PolicyFileEdit],
    target: &LinkedProfileSection,
) -> Result<Vec<profile::LinkedSectionGraphReference>> {
    let base = root
        .parent()
        .ok_or_else(|| anyhow!("Configuration folder is unavailable"))?;
    let sources: BTreeMap<_, _> = documents
        .iter()
        .map(|document| (&document.path, &document.original))
        .collect();
    ensure!(
        sources.len() == documents.len() && sources.len() <= 128,
        "Section graph sources must be unique and bounded"
    );
    let mut pending = vec![root.to_path_buf()];
    let mut visited = BTreeSet::new();
    let mut references = Vec::new();
    while let Some(path) = pending.pop() {
        if !visited.insert(path.clone()) {
            continue;
        }
        let source = sources
            .get(&path)
            .ok_or_else(|| anyhow!("Section graph source is unavailable"))?;
        let physical = profile::parse_str(
            source,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .map_err(|_| anyhow!("Section graph source is invalid"))?;
        let parent = path.to_string_lossy();
        let remote_parent = crate::runtime::provider::remote_cache::looks_like_url(&parent)
            .then_some(parent.as_ref());
        for block in physical
            .sections
            .iter()
            .filter(|block| block.name == target.name && block.arg == target.arg)
        {
            for entry in &block.entries {
                let Entry::Include { paths, line, .. } = entry else {
                    continue;
                };
                let mut targets = Vec::new();
                for reference in paths {
                    let target = if remote_parent.is_some()
                        || crate::runtime::provider::remote_cache::looks_like_url(reference)
                    {
                        PathBuf::from(
                            profile::resolve_remote_include_url(remote_parent, reference).map_err(
                                |_| anyhow!("Section graph remote reference is invalid"),
                            )?,
                        )
                    } else {
                        profile::resolve_include_path(base, &path, reference)
                    };
                    ensure!(
                        sources.contains_key(&target),
                        "Section graph include target is unavailable"
                    );
                    pending.push(target.clone());
                    targets.push(target);
                }
                references.push(profile::LinkedSectionGraphReference {
                    source: path.clone(),
                    line: *line,
                    expected_paths: paths.clone(),
                    targets,
                });
            }
        }
    }
    Ok(references)
}

/// Materialize include content while retaining the current local rule resources.
/// The caller supplies the original include graph, before module overlays, with
/// comments retained. This reads path metadata but neither fetches nor writes.
/// Resource bytes and file identities still need binding around publication.
#[doc(hidden)]
pub fn materialize_unlinked_section(
    original: &Profile,
    documents: &[PolicyFileEdit],
    target: &LinkedProfileSection,
    root: &Path,
) -> Result<String> {
    ensure!(
        root.is_absolute() && original.path.as_deref() == Some(root),
        "Unlinking requires the original configuration location"
    );
    let fragment = profile::materialize_linked_profile_section(original, documents, target)
        .map_err(anyhow::Error::msg)?;
    relocate_section_resources(original, original, target, root, &fragment, None)
}

/// Relocate physical copied rows using the same resource rules as flattened
/// unlinking. Include rows and their conditions are not changed here.
pub(crate) fn relocate_section_resources(
    namespace: &Profile,
    original: &Profile,
    target: &LinkedProfileSection,
    root: &Path,
    fragment: &str,
    physical_origin: Option<&Path>,
) -> Result<String> {
    if !matches!(target.name.as_str(), "Rule" | "Host" | "Ruleset") {
        return Ok(fragment.into());
    }
    let parsed = profile::parse_str(
        fragment,
        &ParseOptions {
            expand_includes: false,
            keep_comments: true,
            ..Default::default()
        },
    )
    .map_err(|_| anyhow!("Materialized section is invalid"))?;
    let original_blocks: Vec<_> = original
        .sections
        .iter()
        .filter(|block| block.name == target.name && block.arg == target.arg)
        .collect();
    ensure!(
        original_blocks.len() == parsed.sections.len(),
        "Materialized section structure changed"
    );
    let mut lines: Vec<_> = fragment.split_inclusive('\n').map(str::to_string).collect();
    for (before, after) in original_blocks.iter().zip(&parsed.sections) {
        ensure!(
            before.entries.len() == after.entries.len(),
            "Materialized section structure changed"
        );
        let header = lines[after.line - 1].clone();
        for (origin, entry) in before.entries.iter().zip(&after.entries) {
            let origin_file = physical_origin
                .or_else(|| origin.file().map(PathBuf::as_path))
                .ok_or_else(|| anyhow!("Rule resource origin is unavailable"))?;
            let index = entry.line() - 1;
            let source = format!("{header}{}", lines[index]);
            let updated = match (target.name.as_str(), entry) {
                ("Rule", Entry::List { .. }) => {
                    let entries = profile::rule_profile_entries(&source)
                        .map_err(|_| anyhow!("Unlinked rule is invalid"))?;
                    let selected = entries
                        .first()
                        .filter(|_| entries.len() == 1)
                        .ok_or_else(|| anyhow!("Unlinked rule is invalid"))?;
                    let mut definition = selected
                        .definition
                        .clone()
                        .ok_or_else(|| anyhow!("Unlinked rule is invalid"))?;
                    if !is_set(&definition.rule_type) {
                        continue;
                    }
                    let reference = definition
                        .value
                        .as_deref()
                        .ok_or_else(|| anyhow!("Unlinked rule resource is invalid"))?;
                    let Some(replacement) =
                        relocate_reference(namespace, root, origin_file, reference)?
                    else {
                        continue;
                    };
                    definition.value = Some(replacement);
                    profile::update_rule_profile_entry(
                        &source,
                        selected.line,
                        &selected.raw_line,
                        &definition,
                    )
                }
                ("Ruleset", Entry::List { .. }) => {
                    let name = target
                        .arg
                        .as_deref()
                        .ok_or_else(|| anyhow!("Unlinked ruleset name is missing"))?;
                    let entries = profile::ruleset_profile_entries(&source, name)
                        .map_err(|_| anyhow!("Unlinked ruleset member is invalid"))?;
                    let selected = entries
                        .first()
                        .filter(|_| entries.len() == 1)
                        .ok_or_else(|| anyhow!("Unlinked ruleset member is invalid"))?;
                    let mut definition = selected
                        .definition
                        .clone()
                        .ok_or_else(|| anyhow!("Unlinked ruleset member is invalid"))?;
                    if !is_set(&definition.rule_type) {
                        continue;
                    }
                    let reference = definition
                        .value
                        .as_deref()
                        .ok_or_else(|| anyhow!("Unlinked ruleset resource is invalid"))?;
                    let Some(replacement) =
                        relocate_reference(namespace, root, origin_file, reference)?
                    else {
                        continue;
                    };
                    definition.value = Some(replacement);
                    profile::edit_ruleset_profile_entry(
                        &source,
                        name,
                        &profile::RulesetProfileMutation::Update {
                            line: selected.line,
                            expected_raw_line: selected.raw_line.clone(),
                            definition,
                            comment: None,
                        },
                    )
                }
                ("Host", Entry::KeyValue { .. } | Entry::Named { .. }) => {
                    let entries = profile::host_profile_entries(&source)
                        .map_err(|_| anyhow!("Unlinked host mapping is invalid"))?;
                    let selected = entries
                        .first()
                        .filter(|_| entries.len() == 1)
                        .ok_or_else(|| anyhow!("Unlinked host mapping is invalid"))?;
                    let mut definition = selected.definition.clone();
                    let Some((_, reference)) = profile::host_set_reference(&definition.name) else {
                        continue;
                    };
                    let Some(replacement) =
                        relocate_reference(namespace, root, origin_file, reference)?
                    else {
                        continue;
                    };
                    let (prefix, _) = definition
                        .name
                        .split_once(':')
                        .ok_or_else(|| anyhow!("Unlinked host resource is invalid"))?;
                    definition.name = format!("{prefix}:{replacement}");
                    profile::update_host_profile_entry(
                        &source,
                        selected.line,
                        &selected.raw_line,
                        &definition,
                    )
                }
                _ => continue,
            }
            .map_err(|_| {
                anyhow!("Rule resource path cannot be relocated without changing its declaration")
            })?;
            let (_, row) = updated
                .split_once('\n')
                .ok_or_else(|| anyhow!("Relocated resource declaration is missing"))?;
            ensure!(
                row.split_inclusive('\n').count() == 1,
                "Relocated resource declaration changed its structure"
            );
            lines[index] = row.into();
        }
    }
    let result = lines.concat();
    ensure!(
        result.len() <= 8 * 1024 * 1024,
        "Unlinked section exceeds the size limit"
    );
    Ok(result)
}

fn is_set(kind: &str) -> bool {
    kind.eq_ignore_ascii_case("RULE-SET") || kind.eq_ignore_ascii_case("DOMAIN-SET")
}

fn relocate_reference(
    profile: &Profile,
    root: &Path,
    source: &Path,
    reference: &str,
) -> Result<Option<String>> {
    if crate::runtime::provider::remote_cache::looks_like_url(reference)
        || profile::builtin_ruleset(reference).is_some()
        || profile.sections_named("Ruleset").any(|block| {
            block
                .arg
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case(reference))
        })
        || Path::new(reference).is_absolute()
    {
        return Ok(None);
    }
    let base = root
        .parent()
        .ok_or_else(|| anyhow!("Configuration folder is unavailable"))?;
    let before = profile::resolve_ruleset_local_path(base, Some(source), reference);
    let after = profile::resolve_ruleset_local_path(base, Some(root), reference);
    if before == after {
        return Ok(None);
    }
    ensure!(
        before.is_absolute() && before.is_file(),
        "Original rule resource is unavailable"
    );
    // Retain the logical path, including symlinks: unlinking the configuration
    // must not implicitly freeze unrelated resource links to their targets.
    let relocated = before.strip_prefix(base).unwrap_or(&before);
    let path = relocated
        .to_str()
        .ok_or_else(|| anyhow!("Rule resource path cannot be represented in configuration text"))?;
    // Profiles move between hosts; every platform reads `/` separators.
    let path = if relocated.is_relative() {
        path.replace(std::path::MAIN_SEPARATOR, "/")
    } else {
        path.to_owned()
    };
    let path = path.as_str();
    ensure!(
        !profile.sections_named("Ruleset").any(|block| block
            .arg
            .as_deref()
            .is_some_and(|name| name.eq_ignore_ascii_case(path))),
        "Relocated resource path conflicts with a named ruleset"
    );
    Ok(Some(path.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    type RuleSignature = (String, Option<String>, Option<String>, Vec<String>);

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "spike-unlink-resources-{:x}",
                rand::random::<u64>()
            ));
            std::fs::create_dir(&root).unwrap();
            Self(root.canonicalize().unwrap())
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn target(name: &str, arg: Option<&str>) -> LinkedProfileSection {
        LinkedProfileSection {
            name: name.into(),
            arg: arg.map(str::to_string),
        }
    }

    #[test]
    fn named_tunnel_graph_resolves_nested_local_and_remote_sources_without_io() {
        let fixture = Fixture::new();
        let root = fixture.0.join("Root.conf");
        let nested = fixture.0.join("nested");
        std::fs::create_dir(&nested).unwrap();
        let child = nested.join("Child.conf");
        let remote = PathBuf::from("https://config.example.test/tunnels/Parent.conf");
        let leaf = PathBuf::from("https://config.example.test/tunnels/Leaf.conf");
        let target = target("Tailscale", Some("Original"));
        let texts = [
            (
                &root,
                "[Tailscale Original]\n#!include nested/Child.conf #!MACOS-ONLY\n",
            ),
            (
                &child,
                "[Tailscale Original]\n#!include https://config.example.test/tunnels/Parent.conf\n",
            ),
            (
                &remote,
                "[Tailscale Original]\n#!REQUIREMENT CORE_VERSION<0 #!include Leaf.conf,Leaf.conf\n",
            ),
            (
                &leaf,
                "[Tailscale Original]\nhostname = mock-host #!IOS-ONLY\n",
            ),
        ];
        let documents: Vec<_> = texts
            .iter()
            .map(|(path, text)| PolicyFileEdit {
                path: (*path).clone(),
                original: (*text).into(),
                source: (*text).into(),
            })
            .collect();
        let destinations = BTreeMap::from([
            (child.clone(), fixture.0.join("Child-copy.conf")),
            (remote.clone(), fixture.0.join("Parent-copy.conf")),
            (leaf.clone(), fixture.0.join("Leaf-copy.conf")),
        ]);
        let graph = plan_copied_named_tunnel_graph(
            &root,
            &documents,
            &target,
            "Independent",
            &destinations,
        )
        .unwrap();
        assert_eq!(graph.root.original, texts[0].1);
        assert_eq!(
            graph.root.source,
            format!(
                "{}[Tailscale Independent]\n#!include Child-copy.conf #!MACOS-ONLY\n",
                texts[0].1,
            )
        );
        let source = |origin: &Path| {
            graph
                .new_documents
                .iter()
                .find(|document| document.origin == origin)
                .unwrap()
                .source
                .as_str()
        };
        assert_eq!(
            source(&child),
            "[Tailscale Independent]\n#!include Parent-copy.conf\n"
        );
        assert_eq!(
            source(&remote),
            "[Tailscale Independent]\n#!REQUIREMENT CORE_VERSION<0 #!include Leaf-copy.conf,Leaf-copy.conf\n"
        );
        assert_eq!(
            source(&leaf),
            "[Tailscale Independent]\nhostname = mock-host #!IOS-ONLY\n"
        );
        let original_graph =
            plan_unlinked_section_graph(&root, &documents, &target, &destinations).unwrap();
        assert_eq!(
            original_graph.root.source,
            "[Tailscale Original]\n#!include Child-copy.conf #!MACOS-ONLY\n"
        );
        assert_eq!(
            original_graph.new_documents.len(),
            graph.new_documents.len()
        );
        assert!(
            plan_copied_named_tunnel_graph(
                &root,
                &documents[..3],
                &target,
                "Independent",
                &destinations,
            )
            .is_err()
        );
        let mut cycling = documents.clone();
        cycling[3].original = "[Tailscale Original]\n#!include Parent.conf\n".into();
        assert!(
            plan_copied_named_tunnel_graph(&root, &cycling, &target, "Independent", &destinations,)
                .is_err()
        );
        assert_eq!(std::fs::read_dir(&fixture.0).unwrap().count(), 1);
        assert_eq!(std::fs::read_dir(&nested).unwrap().count(), 0);
    }
    fn documents(profile: &Profile) -> Vec<PolicyFileEdit> {
        let mut documents = BTreeMap::new();
        for block in &profile.sections {
            for path in block
                .file
                .iter()
                .chain(block.entries.iter().filter_map(Entry::file))
            {
                documents.entry(path.clone()).or_insert_with(|| {
                    let original = std::fs::read_to_string(path).unwrap();
                    PolicyFileEdit {
                        path: path.clone(),
                        source: original.clone(),
                        original,
                    }
                });
            }
        }
        documents.into_values().collect()
    }
    fn rules(profile: &Profile, base: &Path) -> Vec<RuleSignature> {
        let report = profile::expand_profile_rules(
            profile,
            &profile::ExpandOptions {
                base_dir: base.into(),
                ..Default::default()
            },
        );
        assert!(
            !report
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.severity == profile::Severity::Error)
        );
        report
            .rules
            .into_iter()
            .map(|entry| {
                (
                    entry.rule.rtype,
                    entry.rule.value,
                    entry.rule.policy,
                    entry.rule.flags,
                )
            })
            .collect()
    }

    #[test]
    fn unlink_relocates_rules_host_and_inline_members_without_changing_expansion() {
        let fixture = Fixture::new();
        let nested = fixture.0.join("Nested Folder");
        std::fs::create_dir(&nested).unwrap();
        std::fs::write(nested.join("rules.list"), "DOMAIN,nested.example.test\n").unwrap();
        std::fs::write(fixture.0.join("rules.list"), "DOMAIN,wrong.example.test\n").unwrap();
        std::fs::write(nested.join("domains.list"), "nested.example.test\n").unwrap();
        std::fs::write(fixture.0.join("domains.list"), "wrong.example.test\n").unwrap();
        let inherited = "[Rule]\nRULE-SET,rules.list,REJECT #!MACOS-ONLY # keep\n[Host]\nDOMAIN-SET:domains.list = server:127.0.0.1 # keep host\n[Ruleset Inline]\nRULE-SET,rules.list # keep member\n";
        std::fs::write(nested.join("Original.conf"), inherited).unwrap();
        let path = fixture.0.join("Linked.conf");
        let source = "[Rule]\n#!include Nested Folder/Original.conf\nRULE-SET,Inline,DIRECT\nFINAL,DIRECT\n[Host]\n#!include Nested Folder/Original.conf\n[Ruleset Inline]\n#!include Nested Folder/Original.conf\n";
        std::fs::write(&path, source).unwrap();
        let options = ParseOptions {
            keep_comments: true,
            ..Default::default()
        };
        let original = profile::parse_file(&path, &options).unwrap();
        let bound = documents(&original);
        let mut candidate = source.to_string();
        for target in [
            target("Rule", None),
            target("Host", None),
            target("Ruleset", Some("Inline")),
        ] {
            let fragment = materialize_unlinked_section(&original, &bound, &target, &path).unwrap();
            candidate =
                profile::unlink_materialized_profile_section(&candidate, &target, &fragment)
                    .unwrap();
        }
        assert!(candidate.contains("#!MACOS-ONLY # keep"));
        assert!(candidate.contains("# keep host"));
        assert!(candidate.contains("# keep member"));
        assert!(candidate.contains("RULE-SET,Inline,DIRECT"));
        assert!(candidate.contains("Nested Folder/rules.list"));
        assert!(!candidate.contains(fixture.0.to_str().unwrap()));
        let after = profile::parse_file_with_bound_sources(
            &path,
            &options,
            std::collections::HashMap::from([(path.clone(), candidate)]),
            Default::default(),
        )
        .unwrap();
        assert!(after.expanded_includes.is_empty());
        assert_eq!(rules(&original, &fixture.0), rules(&after, &fixture.0));
        let before_host = profile::expand_set_reference(
            &original,
            "DOMAIN-SET",
            "domains.list",
            1,
            Some(&nested.join("Original.conf")),
            &profile::ExpandOptions {
                base_dir: fixture.0.clone(),
                ..Default::default()
            },
        );
        let host = profile::profile_section_view_source(&after, "Host", None, None).unwrap();
        let definition = &profile::host_profile_entries(&host).unwrap()[0].definition;
        let (_, reference) = profile::host_set_reference(&definition.name).unwrap();
        let after_host = profile::expand_set_reference(
            &after,
            "DOMAIN-SET",
            reference,
            1,
            Some(&path),
            &profile::ExpandOptions {
                base_dir: fixture.0.clone(),
                ..Default::default()
            },
        );
        assert_eq!(
            before_host.rules[0].rule.value,
            after_host.rules[0].rule.value
        );
    }

    #[test]
    fn fallback_builtin_named_and_remote_references_remain_unchanged() {
        let fixture = Fixture::new();
        let nested = fixture.0.join("Nested");
        std::fs::create_dir(&nested).unwrap();
        std::fs::write(
            fixture.0.join("fallback.list"),
            "DOMAIN,mock.example.test\n",
        )
        .unwrap();
        let inherited = "[Rule]\nRULE-SET,fallback.list,DIRECT\nRULE-SET,SYSTEM,DIRECT\nRULE-SET,Inline,DIRECT\nRULE-SET,https://sets.example.test/mock-secret,DIRECT\n";
        std::fs::write(nested.join("Original.conf"), inherited).unwrap();
        let path = fixture.0.join("Linked.conf");
        std::fs::write(
            &path,
            "[Rule]\n#!include Nested/Original.conf\n[Ruleset Inline]\nDOMAIN,mock.example.test\n",
        )
        .unwrap();
        let original = profile::parse_file(
            &path,
            &ParseOptions {
                keep_comments: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            materialize_unlinked_section(
                &original,
                &documents(&original),
                &target("Rule", None),
                &path
            )
            .unwrap(),
            inherited
        );
        let error = materialize_unlinked_section(
            &original,
            &documents(&original),
            &target("Rule", None),
            Path::new("Other.conf"),
        )
        .unwrap_err();
        assert!(!error.to_string().contains("mock-secret"));
    }

    #[cfg(unix)]
    #[test]
    fn inherited_resource_symlink_keeps_its_logical_path() {
        let fixture = Fixture::new();
        let nested = fixture.0.join("Nested");
        std::fs::create_dir(&nested).unwrap();
        std::fs::write(nested.join("Actual.list"), "DOMAIN,mock.example.test\n").unwrap();
        std::os::unix::fs::symlink("Actual.list", nested.join("Alias.list")).unwrap();
        std::fs::write(
            nested.join("Original.conf"),
            "[Rule]\nRULE-SET,Alias.list,DIRECT\n",
        )
        .unwrap();
        let path = fixture.0.join("Linked.conf");
        std::fs::write(&path, "[Rule]\n#!include Nested/Original.conf\n").unwrap();
        let original = profile::parse_file(
            &path,
            &ParseOptions {
                keep_comments: true,
                ..Default::default()
            },
        )
        .unwrap();
        let fragment = materialize_unlinked_section(
            &original,
            &documents(&original),
            &target("Rule", None),
            &path,
        )
        .unwrap();
        assert!(fragment.contains("Nested/Alias.list"));
        assert!(!fragment.contains("Actual.list"));
    }

    #[test]
    fn relocated_path_must_not_be_reinterpreted_as_a_named_ruleset() {
        let fixture = Fixture::new();
        let nested = fixture.0.join("Nested");
        std::fs::create_dir(&nested).unwrap();
        let resource = nested.join("rules.list");
        std::fs::write(&resource, "DOMAIN,original.example.test\n").unwrap();
        std::fs::write(
            nested.join("Original.conf"),
            "[Rule]\nRULE-SET,rules.list,DIRECT\n",
        )
        .unwrap();
        let path = fixture.0.join("Linked.conf");
        std::fs::write(
            &path,
            format!(
                "[Rule]\n#!include Nested/Original.conf\n[Ruleset {}]\nDOMAIN,wrong.example.test\n",
                "Nested/rules.list"
            ),
        )
        .unwrap();
        let original = profile::parse_file(
            &path,
            &ParseOptions {
                keep_comments: true,
                ..Default::default()
            },
        )
        .unwrap();
        let error = materialize_unlinked_section(
            &original,
            &documents(&original),
            &target("Rule", None),
            &path,
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Relocated resource path conflicts with a named ruleset"
        );
    }
}
