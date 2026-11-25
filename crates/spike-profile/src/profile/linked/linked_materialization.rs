//! Source-bound materialization before publishing a section unlink transaction.

use crate::profile::{
    Entry, LinkedProfileSection, ParseOptions, PolicyFileEdit, Profile, parse_str,
};
use std::collections::{BTreeMap, BTreeSet};

/// Materialize a fully expanded section from bound original document texts.
/// The profile must be parsed with comments retained, before module overlays.
/// This does not relocate resources or authorize publishing the result; callers
/// must check those semantics and revalidate every dependency around the write.
pub fn materialize_linked_profile_section(
    profile: &Profile,
    documents: &[PolicyFileEdit],
    target: &LinkedProfileSection,
) -> Result<String, String> {
    const LIMIT: usize = 8 * 1024 * 1024;
    if documents.len() > 128
        || documents.iter().fold(0usize, |size, document| {
            size.saturating_add(document.original.len())
        }) > 32 * 1024 * 1024
    {
        return Err("Section materialization sources exceed the size limit".into());
    }
    let mut sources = BTreeMap::new();
    for document in documents {
        if document.original.len() > LIMIT
            || sources
                .insert(
                    &document.path,
                    document.original.split_inclusive('\n').collect::<Vec<_>>(),
                )
                .is_some()
        {
            return Err("Section materialization requires unique bounded source documents".into());
        }
    }
    let options = ParseOptions {
        expand_includes: false,
        keep_comments: true,
        ..Default::default()
    };
    let blocks: Vec<_> = profile
        .sections
        .iter()
        .filter(|block| block.name == target.name && block.arg == target.arg)
        .collect();
    if blocks.is_empty() || blocks.len() > 128 {
        return Err("Section materialization requires an existing bounded section".into());
    }
    if profile
        .include_requirements
        .iter()
        .any(|scope| scope.section == target.name && scope.section_arg == target.arg)
    {
        return Err(
            "Unlinking conditional include directives requires preserving their source conditions"
                .into(),
        );
    }
    let selected_sources: BTreeSet<_> = blocks
        .iter()
        .flat_map(|block| {
            block
                .file
                .iter()
                .chain(block.entries.iter().filter_map(Entry::file))
        })
        .collect();
    // Expansion removes include-site annotations from the AST. Do not discard
    // their meaning when converting the expanded declarations to local rows.
    for document in documents
        .iter()
        .filter(|document| selected_sources.contains(&document.path))
    {
        let physical = parse_str(&document.original, &options)
            .map_err(|_| "Section materialization source is invalid")?;
        for block in physical
            .sections
            .iter()
            .filter(|block| block.name == target.name && block.arg == target.arg)
        {
            for entry in &block.entries {
                if let Entry::Include { line, .. } = entry {
                    let raw = sources[&document.path]
                        .get(line.saturating_sub(1))
                        .ok_or("Include annotation is not bound to its source")?;
                    let (_, requirement) = crate::profile::comment::split_requirement(raw);
                    if requirement.is_some() {
                        return Err("Unlinking conditional include directives requires preserving their source conditions".into());
                    }
                }
            }
        }
    }
    let mut output = String::new();
    let mut append = |raw: &str| -> Result<(), String> {
        if output.len().saturating_add(raw.len()).saturating_add(1) > LIMIT {
            return Err("Materialized section exceeds the size limit".into());
        }
        output.push_str(raw);
        if !output.ends_with('\n') {
            output.push('\n');
        }
        Ok(())
    };
    for block in &blocks {
        let header = block
            .file
            .as_ref()
            .and_then(|file| sources.get(file))
            .and_then(|lines| block.line.checked_sub(1).and_then(|line| lines.get(line)))
            .ok_or("Section header is not bound to its original document")?;
        let parsed = parse_str(header, &options)
            .map_err(|_| "Section header no longer matches its source")?;
        if !parsed.meta.is_empty()
            || parsed.sections.len() != 1
            || parsed.sections[0].name != target.name
            || parsed.sections[0].arg != target.arg
            || !parsed.sections[0].entries.is_empty()
        {
            return Err("Section header no longer matches its source".into());
        }
        append(header)?;
        for entry in &block.entries {
            if matches!(entry, Entry::Include { .. }) {
                return Err("Section materialization requires fully resolved references".into());
            }
            let lines = entry
                .file()
                .and_then(|file| sources.get(file))
                .ok_or("Section declaration is not bound to its original document")?;
            let index = entry
                .line()
                .checked_sub(1)
                .filter(|index| *index < lines.len())
                .ok_or("Section declaration is not bound to its original document")?;
            let raw = lines[index];
            // Expanded include comments retain the include's physical location.
            // Serialize only the bound annotation, never the removed directive.
            let annotation = if let Entry::Comment { text, .. } = entry {
                let physical = parse_str(&format!("{header}{raw}"), &options)
                    .map_err(|_| "Section declaration no longer matches its source")?;
                if physical.sections.len() == 1
                    && matches!(
                        physical.sections[0].entries.as_slice(),
                        [Entry::Include { .. }]
                    )
                {
                    let (_, comment) = crate::profile::strip_inline_comment(raw.trim());
                    if comment != Some(text.as_str()) {
                        return Err("Include annotation is not bound to its source".into());
                    }
                    Some(format!(
                        "{text}{}",
                        if raw.ends_with("\r\n") { "\r\n" } else { "\n" }
                    ))
                } else {
                    None
                }
            } else {
                None
            };
            let raw = annotation.as_deref().unwrap_or(raw);
            let row = parse_str(&format!("{header}{raw}"), &options)
                .map_err(|_| "Section declaration no longer matches its source")?;
            if row.sections.len() != 1
                || row.sections[0].entries.len() != 1
                || !same_entry(entry, &row.sections[0].entries[0])
            {
                return Err("Section declaration no longer matches its source".into());
            }
            let start = lines[..index]
                .iter()
                .rposition(|line| !line.trim().is_empty())
                .map_or(0, |index| index + 1);
            for blank in &lines[start..index] {
                append(blank)?;
            }
            append(raw)?;
        }
        if let Some(last) = block.entries.last()
            && let Some(lines) = last.file().and_then(|file| sources.get(file))
        {
            for blank in lines
                .iter()
                .skip(last.line())
                .take_while(|line| line.trim().is_empty())
            {
                append(blank)?;
            }
        }
    }
    let materialized = parse_str(&output, &options)
        .map_err(|_| "Materialized section could not be serialized safely")?;
    if materialized.sections.len() != blocks.len()
        || blocks
            .iter()
            .zip(&materialized.sections)
            .any(|(expected, actual)| {
                expected.name != actual.name
                    || expected.arg != actual.arg
                    || expected.entries.len() != actual.entries.len()
                    || expected
                        .entries
                        .iter()
                        .zip(&actual.entries)
                        .any(|(a, b)| !same_entry(a, b))
            })
    {
        return Err("Materialized section declarations changed".into());
    }
    Ok(output)
}

fn same_entry(a: &Entry, b: &Entry) -> bool {
    match (a, b) {
        (
            Entry::KeyValue {
                key: ak,
                value: av,
                requirement: ar,
                raw: ax,
                ..
            },
            Entry::KeyValue {
                key: bk,
                value: bv,
                requirement: br,
                raw: bx,
                ..
            },
        ) => (ak, av, ar, ax) == (bk, bv, br, bx),
        (
            Entry::Named {
                name: an,
                body: ab,
                requirement: ar,
                raw: ax,
                ..
            },
            Entry::Named {
                name: bn,
                body: bb,
                requirement: br,
                raw: bx,
                ..
            },
        ) => (an, ab, ar, ax) == (bn, bb, br, bx),
        (
            Entry::List {
                value: av,
                requirement: ar,
                raw: ax,
                ..
            },
            Entry::List {
                value: bv,
                requirement: br,
                raw: bx,
                ..
            },
        ) => (av, ar, ax) == (bv, br, bx),
        (Entry::Comment { text: a, .. }, Entry::Comment { text: b, .. }) => a == b,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{
        RemoteIncludeDocument, parse_file, parse_file_with_bound_sources,
        unlink_materialized_profile_section,
    };
    use std::collections::HashMap;

    fn target(name: &str) -> LinkedProfileSection {
        LinkedProfileSection {
            name: name.into(),
            arg: None,
        }
    }

    #[test]
    fn bound_nested_sources_keep_annotations_comments_and_local_overrides() {
        let root =
            std::env::temp_dir().join(format!("spike-materialization-{:x}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("Linked.conf");
        let original = root.join("Original.conf");
        let nested = root.join("Nested.conf");
        let texts = [
            (
                &path,
                "# root\r\n[Rule]\r\n# local before\r\n#!include Original.conf\r\n\r\nFINAL,DIRECT # local fallback\r\n[Proxy]\r\nOne = direct\r\n",
            ),
            (
                &original,
                "[Rule]\r\n# upstream\r\nDOMAIN,mock.example.test,DIRECT #!MACOS-ONLY # keep inline\r\n#!include Nested.conf\r\n[Host]\r\nmock.example.test = 127.0.0.1\r\n",
            ),
            (
                &nested,
                "[Rule]\r\n\r\n; nested\r\nDOMAIN-SUFFIX,example.test,REJECT\r\n",
            ),
        ];
        for (path, text) in &texts {
            std::fs::write(path, text).unwrap();
        }
        let documents: Vec<_> = texts
            .iter()
            .map(|(path, text)| PolicyFileEdit {
                path: (*path).clone(),
                original: (*text).into(),
                source: (*text).into(),
            })
            .collect();
        let options = ParseOptions {
            keep_comments: true,
            ..Default::default()
        };
        let profile = parse_file(&path, &options).unwrap();
        let fragment =
            materialize_linked_profile_section(&profile, &documents, &target("Rule")).unwrap();
        assert_eq!(
            fragment,
            "[Rule]\r\n# local before\r\n# upstream\r\nDOMAIN,mock.example.test,DIRECT #!MACOS-ONLY # keep inline\r\n\r\n; nested\r\nDOMAIN-SUFFIX,example.test,REJECT\r\n\r\nFINAL,DIRECT # local fallback\r\n"
        );
        let unlinked =
            unlink_materialized_profile_section(texts[0].1, &target("Rule"), &fragment).unwrap();
        let candidate = parse_file_with_bound_sources(
            &path,
            &options,
            HashMap::from([(path.canonicalize().unwrap(), unlinked)]),
            HashMap::new(),
        )
        .unwrap();
        assert!(candidate.expanded_includes.is_empty());
        for (before, after) in profile.sections.iter().zip(&candidate.sections) {
            assert_eq!(before.entries.len(), after.entries.len());
            assert!(
                before
                    .entries
                    .iter()
                    .zip(&after.entries)
                    .all(|(a, b)| same_entry(a, b))
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stale_or_unbound_sources_and_unresolved_references_fail_without_values() {
        let source =
            "[Proxy]\nOne = http,proxy.example.test,8080,password=mock-secret # annotation\n";
        let profile = parse_str(
            source,
            &ParseOptions {
                keep_comments: true,
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let document = |text: &str| PolicyFileEdit {
            path: "<string>".into(),
            original: text.into(),
            source: text.into(),
        };
        let exact = document(source);
        assert_eq!(
            materialize_linked_profile_section(&profile, &[exact], &target("Proxy")).unwrap(),
            source
        );
        for documents in [
            vec![],
            vec![document("[Proxy]\nOne = direct\n")],
            vec![document(source), document(source)],
        ] {
            let error = materialize_linked_profile_section(&profile, &documents, &target("Proxy"))
                .unwrap_err();
            assert!(!error.contains("mock-secret"));
        }
        let unresolved = "[Rule]\n#!include https://config.example.test/mock-secret\n";
        let profile = parse_str(
            unresolved,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            materialize_linked_profile_section(&profile, &[document(unresolved)], &target("Rule"))
                .is_err()
        );
    }

    #[test]
    fn repeated_empty_and_named_blocks_remain_distinct() {
        let source =
            "[WireGuard first]\n# first\n[WireGuard second]\nmtu = 1280\n[WireGuard first]";
        let profile = parse_str(
            source,
            &ParseOptions {
                keep_comments: true,
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let document = PolicyFileEdit {
            path: "<string>".into(),
            original: source.into(),
            source: source.into(),
        };
        let target = LinkedProfileSection {
            name: "WireGuard".into(),
            arg: Some("first".into()),
        };
        assert_eq!(
            materialize_linked_profile_section(&profile, &[document], &target).unwrap(),
            "[WireGuard first]\n# first\n[WireGuard first]\n"
        );
    }

    #[test]
    fn each_declaration_kind_preserves_raw_spelling_and_conditions() {
        for (section, declaration) in [
            ("General", "  ipv6 = true #!MACOS-ONLY # annotation"),
            ("Proxy", "One = direct #!REQUIREMENT os=macos"),
            ("Rule", "DOMAIN,mock.example.test,DIRECT # annotation"),
            ("Host", "mock.example.test = 127.0.0.1"),
            ("Script", "Example = type=generic,script-path=script.js"),
            ("Map Local", "^http://mock.example.test/ data=response.json"),
        ] {
            let source = format!("[{section}] # header\n\n; annotation\n{declaration}");
            let profile = parse_str(
                &source,
                &ParseOptions {
                    keep_comments: true,
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .unwrap();
            let document = PolicyFileEdit {
                path: "<string>".into(),
                original: source.clone(),
                source: source.clone(),
            };
            assert_eq!(
                materialize_linked_profile_section(&profile, &[document], &target(section))
                    .unwrap(),
                format!("{source}\n")
            );
        }
    }

    #[test]
    fn include_comments_keep_nested_repeated_empty_and_multi_path_boundaries() {
        let root = std::env::temp_dir().join(format!(
            "spike-include-comments-{:x}",
            rand::random::<u64>()
        ));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("Root.conf");
        let texts = [
            (
                path.clone(),
                "[Rule]\r\n#!include Empty.conf # empty\r\n#!include Child.conf, Empty.conf ; pair\r\n#!include Child.conf // repeated\r\nFINAL,DIRECT\r\n",
            ),
            (root.join("Empty.conf"), "[Rule]\r\n"),
            (
                root.join("Child.conf"),
                "[Rule]\r\n#!include Leaf.conf # nested\r\nDOMAIN,child.example.test,DIRECT\r\n",
            ),
            (
                root.join("Leaf.conf"),
                "[Rule]\r\nDOMAIN,leaf.example.test,REJECT\r\n",
            ),
        ];
        let documents = texts
            .iter()
            .map(|(path, text)| {
                std::fs::write(path, text).unwrap();
                PolicyFileEdit {
                    path: path.clone(),
                    original: (*text).into(),
                    source: (*text).into(),
                }
            })
            .collect::<Vec<_>>();
        let options = ParseOptions {
            keep_comments: true,
            ..Default::default()
        };
        let profile = parse_file(&path, &options).unwrap();
        let fragment =
            materialize_linked_profile_section(&profile, &documents, &target("Rule")).unwrap();
        assert_eq!(
            fragment,
            "[Rule]\r\n# empty\r\n; pair\r\n# nested\r\nDOMAIN,leaf.example.test,REJECT\r\nDOMAIN,child.example.test,DIRECT\r\n// repeated\r\n# nested\r\nDOMAIN,leaf.example.test,REJECT\r\nDOMAIN,child.example.test,DIRECT\r\nFINAL,DIRECT\r\n"
        );
        let without_comments = parse_file(&path, &ParseOptions::default()).unwrap();
        assert_eq!(without_comments.sections[0].entries.len(), 5);
        assert!(
            without_comments.sections[0]
                .entries
                .iter()
                .all(|entry| !matches!(entry, Entry::Comment { .. }))
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn remote_include_annotation_is_bound_to_cached_original_text() {
        let root =
            std::env::temp_dir().join(format!("spike-remote-comments-{:x}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("Root.conf");
        let cached = root.join("Cached.conf");
        let original = "[Rule]\n#!include https://config.example.test/base.conf # remote source\nFINAL,DIRECT\n";
        let remote = "[Rule]\nDOMAIN,remote.example.test,REJECT\n";
        std::fs::write(&path, original).unwrap();
        let profile = parse_file_with_bound_sources(
            &path,
            &ParseOptions {
                keep_comments: true,
                ..Default::default()
            },
            HashMap::new(),
            HashMap::from([(
                "https://config.example.test/base.conf".into(),
                RemoteIncludeDocument {
                    source: cached.clone(),
                    text: remote.into(),
                },
            )]),
        )
        .unwrap();
        let mut documents = vec![
            PolicyFileEdit {
                path,
                original: original.into(),
                source: original.into(),
            },
            PolicyFileEdit {
                path: cached,
                original: remote.into(),
                source: remote.into(),
            },
        ];
        assert_eq!(
            materialize_linked_profile_section(&profile, &documents, &target("Rule")).unwrap(),
            "[Rule]\n# remote source\nDOMAIN,remote.example.test,REJECT\nFINAL,DIRECT\n"
        );
        documents[0].original = original.replace("# remote source", "# changed source");
        assert!(materialize_linked_profile_section(&profile, &documents, &target("Rule")).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn include_site_annotations_are_rejected_even_when_expansion_removed_them() {
        let profile = parse_str(
            "[Proxy]\nOne = direct\n",
            &ParseOptions {
                keep_comments: true,
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        for annotation in ["#!MACOS-ONLY", "#!REQUIREMENT CORE_VERSION>=22"] {
            let source = format!("[Proxy]\n#!include Original.conf {annotation}\n");
            let document = PolicyFileEdit {
                path: "<string>".into(),
                original: source.clone(),
                source,
            };
            let error = materialize_linked_profile_section(&profile, &[document], &target("Proxy"))
                .unwrap_err();
            assert!(error.contains("conditional include"), "{error}");
        }
    }

    #[test]
    fn expanded_conditional_includes_still_require_source_condition_preservation() {
        let root = std::env::temp_dir().join(format!(
            "spike-conditional-materialization-{:x}",
            rand::random::<u64>()
        ));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("Root.conf");
        let child = root.join("Child.conf");
        let included = "[Proxy]\nOne = direct\n";
        std::fs::write(&child, included).unwrap();
        for directive in [
            "#!include Child.conf #!MACOS-ONLY",
            "#!include Child.conf //!REQUIREMENT CORE_VERSION<0",
            "#!REQUIREMENT CORE_VERSION<0 #!include Child.conf",
        ] {
            let source = format!("[Proxy]\n{directive}\n");
            std::fs::write(&path, &source).unwrap();
            let profile = parse_file(
                &path,
                &ParseOptions {
                    keep_comments: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert!(matches!(
                profile.sections[0].entries.as_slice(),
                [Entry::Named { .. }]
            ));
            let documents =
                [(&path, source.as_str()), (&child, included)].map(|(path, text)| PolicyFileEdit {
                    path: path.clone(),
                    original: text.into(),
                    source: text.into(),
                });
            let error = materialize_linked_profile_section(&profile, &documents, &target("Proxy"))
                .unwrap_err();
            assert!(error.contains("conditional include"), "{error}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unrelated_section_sources_do_not_block_materialization() {
        let directory = std::env::temp_dir().join(format!(
            "spike-selected-materialization-{:x}",
            rand::random::<u64>()
        ));
        std::fs::create_dir(&directory).unwrap();
        let root = directory.join("Root.conf");
        let child = directory.join("Child.conf");
        let root_source = "[General]\n#!include Child.conf\n[Proxy]\nOne = direct\n";
        let child_source =
            "[General]\nloglevel=warning\n[Proxy]\n#!include missing.conf #!MACOS-ONLY\n";
        std::fs::write(&root, root_source).unwrap();
        std::fs::write(&child, child_source).unwrap();
        let profile = parse_file(
            &root,
            &ParseOptions {
                keep_comments: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(profile.include_requirements.is_empty());
        let documents =
            [(&root, root_source), (&child, child_source)].map(|(path, text)| PolicyFileEdit {
                path: path.clone(),
                original: text.into(),
                source: text.into(),
            });
        assert_eq!(
            materialize_linked_profile_section(&profile, &documents, &target("Proxy")).unwrap(),
            "[Proxy]\nOne = direct\n"
        );
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn empty_conditional_ancestor_remains_a_materialization_constraint() {
        let directory = std::env::temp_dir().join(format!(
            "spike-empty-condition-materialization-{:x}",
            rand::random::<u64>()
        ));
        std::fs::create_dir(&directory).unwrap();
        let root = directory.join("Root.conf");
        let child = directory.join("Child.conf");
        let leaf = directory.join("Leaf.conf");
        let root_source = "[Proxy]\n#!include Child.conf\nOne = direct\n";
        let child_source = "[Proxy]\n#!include Leaf.conf #!MACOS-ONLY\n";
        std::fs::write(&root, root_source).unwrap();
        std::fs::write(&child, child_source).unwrap();
        std::fs::write(&leaf, "[Proxy]\n").unwrap();
        let profile = parse_file(
            &root,
            &ParseOptions {
                keep_comments: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(profile.include_requirements.len(), 1);
        assert!(profile.include_requirements[0].entries.is_empty());
        let documents = [
            (&root, root_source),
            (&child, child_source),
            (&leaf, "[Proxy]\n"),
        ]
        .map(|(path, text)| PolicyFileEdit {
            path: path.clone(),
            original: text.into(),
            source: text.into(),
        });
        let error =
            materialize_linked_profile_section(&profile, &documents, &target("Proxy")).unwrap_err();
        assert!(error.contains("conditional include"), "{error}");
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn materialization_bounds_source_count_before_inspecting_declarations() {
        let profile = parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
        let documents = (0..129)
            .map(|index| PolicyFileEdit {
                path: format!("document-{index}").into(),
                original: String::new(),
                source: String::new(),
            })
            .collect::<Vec<_>>();
        assert!(materialize_linked_profile_section(&profile, &documents, &target("Rule")).is_err());
    }
}
