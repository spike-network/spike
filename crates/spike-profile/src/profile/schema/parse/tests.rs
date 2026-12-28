use super::*;

/// Writes a profile into the shared temporary directory, where include
/// tests refer to siblings by file name. The process id separates test
/// processes and the sequence separates calls; `fs::write` replaces any
/// file a previous process with the same id left behind.
fn temp_profile(contents: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "spike-remote-include-parser-{}-{}.conf",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
    ));
    fs::write(&path, contents).unwrap();
    path
}

#[test]
fn parsed_sections_keep_no_entry_growth_slack() {
    let mut text = String::from("[Rule]\n");
    for index in 0..1_000 {
        text.push_str(&format!("DOMAIN-SUFFIX,mock-{index}.example.test,DIRECT\n"));
    }
    text.push_str("FINAL,DIRECT\n");
    let profile = parse_str(&text, &ParseOptions::default()).unwrap();
    assert_eq!(profile.sections.capacity(), profile.sections.len());
    let rules = profile.sections_named("Rule").next().unwrap();
    assert_eq!(rules.entries.len(), 1_001);
    assert_eq!(rules.entries.capacity(), rules.entries.len());
}

#[test]
fn conditional_includes_parse_paths_and_preserve_physical_annotations() {
    let child = temp_profile("[Rule]\nDOMAIN,child.example.test,REJECT #!MACOS-ONLY\n");
    let name = child.file_name().unwrap().to_str().unwrap();
    for directive in [
        format!("#!include {name} #!MACOS-ONLY"),
        format!("#!include {name} #!IOS-ONLY"),
        format!("#!include {name} #!TVOS-ONLY"),
        format!("#!include {name} #!REQUIREMENT CORE_VERSION<0"),
        format!("#!include {name} //!REQUIREMENT CORE_VERSION<0"),
        format!("#!REQUIREMENT CORE_VERSION<0 #!include {name}"),
        format!("#!REQUIREMENT \"CORE_VERSION<0 AND SYSTEM=='Other'\" #!include {name}"),
    ] {
        let text = format!("[Rule]\n{directive}\nFINAL,DIRECT\n");
        let root = temp_profile(&text);
        let physical = parse_file(&root, &ParseOptions::physical()).unwrap();
        assert!(matches!(
            &physical.sections[0].entries[0],
            Entry::Include { paths, raw, line: 2, .. }
                if paths == &[name.to_string()] && raw == &directive
        ));
        // Conditions remain unevaluated, including a deliberately false expression.
        let expanded = parse_file(&root, &ParseOptions::default()).unwrap();
        assert_eq!(expanded.expanded_includes, std::slice::from_ref(&child));
        for profile in [&physical, &expanded] {
            assert_eq!(profile.include_requirements.len(), 1);
            let condition = &profile.include_requirements[0];
            assert_eq!(condition.file, root);
            assert_eq!(condition.line, 2);
            assert_eq!(
                condition.requirement,
                split_requirement(&directive).1.unwrap()
            );
        }
        assert_eq!(expanded.sections[0].entries.len(), 2);
        assert!(matches!(
            &expanded.sections[0].entries[0],
            Entry::List { value, requirement, file, .. }
                if value == "DOMAIN,child.example.test,REJECT"
                    && requirement.as_deref() == Some("#!MACOS-ONLY")
                    && file.as_ref() == Some(&child)
        ));
        assert_eq!(fs::read_to_string(&root).unwrap(), text);
        fs::remove_file(root).unwrap();
    }
    fs::remove_file(child).unwrap();
}

#[test]
fn nested_include_conditions_follow_selected_sections_and_directive_occurrences() {
    let leaf = temp_profile("[Rule]\nDOMAIN,leaf.example.test,REJECT\n");
    let leaf_name = leaf.file_name().unwrap().to_str().unwrap();
    let child = temp_profile(&format!(
        "[General]\n#!include missing.conf #!IOS-ONLY\n[Rule]\n#!include {leaf_name},{leaf_name} #!TVOS-ONLY\n"
    ));
    let child_name = child.file_name().unwrap().to_str().unwrap();
    let root = temp_profile(&format!(
        "[Rule]\n#!include {child_name} #!MACOS-ONLY\n#!include {child_name} #!REQUIREMENT CORE_VERSION<0\n"
    ));
    let profile = parse_file(&root, &ParseOptions::default()).unwrap();
    assert_eq!(profile.sections[0].entries.len(), 4);
    assert_eq!(profile.include_requirements.len(), 4);
    assert_eq!(
        profile
            .include_requirements
            .iter()
            .map(|r| r.parent)
            .collect::<Vec<_>>(),
        [None, Some(0), None, Some(2)]
    );
    for scope in &profile.include_requirements {
        assert_eq!(scope.section, "Rule");
        assert_eq!(scope.section_arg, None);
        assert_eq!(scope.entries, [(leaf.clone(), 2), (leaf.clone(), 2)]);
    }
    assert_eq!(
        profile
            .include_requirements
            .iter()
            .map(|r| (r.file.as_path(), r.line, r.requirement.as_str()))
            .collect::<Vec<_>>(),
        [
            (root.as_path(), 2, "#!MACOS-ONLY"),
            (child.as_path(), 4, "#!TVOS-ONLY"),
            (root.as_path(), 3, "#!REQUIREMENT CORE_VERSION<0"),
            (child.as_path(), 4, "#!TVOS-ONLY"),
        ]
    );
    for path in [root, child, leaf] {
        fs::remove_file(path).unwrap();
    }
}

#[test]
fn conditional_remote_includes_use_bound_urls_without_annotation_suffixes() {
    let url = "https://config.example.test/base.conf";
    let text = format!("[Rule]\n#!include {url} #!IOS-ONLY # source note\nFINAL,DIRECT\n");
    let root = temp_profile(&text);
    let options = ParseOptions {
        keep_comments: true,
        ..Default::default()
    };
    let unresolved = parse_file(&root, &options).unwrap();
    assert!(matches!(
        &unresolved.sections[0].entries[1],
        Entry::Include { paths, raw, .. }
            if paths == &[url.to_string()] && raw.ends_with("#!IOS-ONLY")
    ));
    let source = root.with_extension("cached");
    let expanded = parse_file_with_bound_sources(
        &root,
        &options,
        HashMap::new(),
        HashMap::from([(
            url.into(),
            RemoteIncludeDocument {
                source: source.clone(),
                text: "[Rule]\nDOMAIN,remote.example.test,REJECT\n".into(),
            },
        )]),
    )
    .unwrap();
    assert_eq!(expanded.expanded_includes, std::slice::from_ref(&source));
    assert!(unresolved.include_requirements[0].entries.is_empty());
    assert_eq!(expanded.include_requirements[0].entries, [(source, 2)]);
    for profile in [&unresolved, &expanded] {
        assert_eq!(profile.include_requirements.len(), 1);
        assert_eq!(profile.include_requirements[0].requirement, "#!IOS-ONLY");
        assert_eq!(profile.include_requirements[0].file, root);
        assert_eq!(profile.include_requirements[0].line, 2);
    }
    assert_eq!(expanded.sections[0].entries.len(), 3);
    assert!(
        matches!(&expanded.sections[0].entries[0], Entry::Comment { text, .. } if text == "# source note")
    );
    assert!(
        matches!(&expanded.sections[0].entries[1], Entry::List { value, .. } if value == "DOMAIN,remote.example.test,REJECT")
    );
    fs::remove_file(root).unwrap();
}

#[test]
fn conditional_scope_survives_unconditional_named_section_includes() {
    let leaf = temp_profile("[WireGuard Selected]\nmtu=1280\n[WireGuard Other]\nmtu=1400\n");
    let leaf_name = leaf.file_name().unwrap().to_str().unwrap();
    let middle = temp_profile(&format!(
        "[WireGuard Selected]\n#!include {leaf_name} #!IOS-ONLY\n"
    ));
    let middle_name = middle.file_name().unwrap().to_str().unwrap();
    let child = temp_profile(&format!("[WireGuard Selected]\n#!include {middle_name}\n"));
    let child_name = child.file_name().unwrap().to_str().unwrap();
    let root = temp_profile(&format!(
        "[WireGuard Selected]\n#!include {child_name} #!MACOS-ONLY\nmtu=1500\n"
    ));
    let profile = parse_file(&root, &ParseOptions::default()).unwrap();
    let scopes = &profile.include_requirements;
    assert_eq!(scopes.len(), 2);
    assert_eq!(scopes[0].parent, None);
    assert_eq!(scopes[1].parent, Some(0));
    for scope in scopes {
        assert_eq!(scope.section, "WireGuard");
        assert_eq!(scope.section_arg.as_deref(), Some("Selected"));
        assert_eq!(scope.entries, [(leaf.clone(), 2)]);
    }
    assert_eq!(profile.sections[0].entries.len(), 2);
    for path in [root, child, middle, leaf] {
        fs::remove_file(path).unwrap();
    }
}

#[test]
fn current_platform_only_skips_entries_and_includes_for_other_platforms() {
    let leaf = temp_profile("[Rule]\nDOMAIN,leaf.example.test,REJECT\n");
    let leaf_name = leaf.file_name().unwrap().to_str().unwrap();
    let root = temp_profile(&format!(
        "[Rule]\n#!include {leaf_name} #!IOS-ONLY\n\
             DOMAIN,ios.example.test,REJECT #!IOS-ONLY\n\
             DOMAIN,tvos.example.test,REJECT #!TVOS-ONLY\n\
             DOMAIN,mac.example.test,REJECT #!MACOS-ONLY\n\
             #!REQUIREMENT CORE_VERSION>=22 DOMAIN,core.example.test,REJECT\n\
             FINAL,DIRECT\n"
    ));
    let values = |profile: &Profile| {
        profile.sections[0]
            .entries
            .iter()
            .filter_map(|entry| match entry {
                Entry::List { value, .. } => Some(value.clone()),
                _ => None,
            })
            .collect::<Vec<_>>()
    };

    let editor = parse_file(&root, &ParseOptions::default()).unwrap();
    assert_eq!(values(&editor).len(), 6);
    assert_eq!(editor.include_requirements.len(), 1);

    let runtime = parse_file(
        &root,
        &ParseOptions {
            current_platform_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    let mut expected = Vec::new();
    if cfg!(target_os = "macos") {
        expected.push("DOMAIN,mac.example.test,REJECT".to_string());
    }
    expected.extend([
        "DOMAIN,core.example.test,REJECT".to_string(),
        "FINAL,DIRECT".to_string(),
    ]);
    assert_eq!(values(&runtime), expected);
    assert!(runtime.include_requirements.is_empty());
    assert!(runtime.expanded_includes.is_empty());

    // Entry-level filtering keeps expanded include bodies; include scopes
    // are only dropped while parsing.
    let mut retained = editor;
    retained.retain_current_platform();
    expected.insert(0, "DOMAIN,leaf.example.test,REJECT".to_string());
    assert_eq!(values(&retained), expected);
    for path in [root, leaf] {
        fs::remove_file(path).unwrap();
    }
}

#[test]
fn rejects_oversized_profile_before_parsing() {
    let path = temp_profile(&"x".repeat(MAX_PROFILE_DOCUMENT_BYTES + 1));
    let error = parse_file(&path, &ParseOptions::default()).unwrap_err();
    fs::remove_file(path).unwrap();

    assert!(error.to_string().contains("input exceeds 8388608 bytes"));
}

#[test]
fn parse_quick_start() {
    let input = r#"
[General]
dns-server = system, 1.1.1.1, 8.8.8.8

[Proxy]
ProxyA = https, proxy.example.com, 443, username, password

[Proxy Group]
Proxy = select, ProxyA, DIRECT

[Rule]
DOMAIN-SUFFIX,example.com,Proxy
GEOIP,CN,DIRECT
FINAL,Proxy
"#;
    let profile = parse_str(input, &ParseOptions::default()).unwrap();
    assert_eq!(profile.sections.len(), 4);
    assert!(profile.first_section("Proxy").is_some());
    assert_eq!(profile.proxy_names().len(), 1);
    assert!(profile.group_names().contains_key("Proxy"));
}

#[test]
fn section_case_insensitive() {
    let input = "[general]\ndns-server = 1.1.1.1\n[rule]\nFINAL,DIRECT\n";
    let profile = parse_str(input, &ParseOptions::default()).unwrap();
    assert_eq!(profile.sections[0].name, "General");
    assert_eq!(profile.sections[1].name, "Rule");
}

#[test]
fn wireguard_section_arg() {
    let input = r#"
[WireGuard office-wg]
private-key = abc
self-ip = 10.20.0.2
"#;
    let profile = parse_str(input, &ParseOptions::default()).unwrap();
    let s = &profile.sections[0];
    assert_eq!(s.name, "WireGuard");
    assert_eq!(s.arg.as_deref(), Some("office-wg"));
    assert!(matches!(s.entries[0], Entry::KeyValue { .. }));
}

#[test]
fn expands_nested_remote_documents_into_matching_section() {
    let profile_path =
        temp_profile("[Proxy]\n#!include https://example.test/config/root.conf?token=secret\n");
    let root_url =
        resolve_remote_include_url(None, "https://example.test/config/root.conf?token=secret")
            .unwrap();
    let nested_url = resolve_remote_include_url(Some(&root_url), "nested.conf").unwrap();
    let mut documents = HashMap::new();
    documents.insert(
        root_url,
        RemoteIncludeDocument {
            source: PathBuf::from("https://example.test/<redacted>?<redacted>"),
            text: "[Proxy]\n#!include nested.conf\n".to_string(),
        },
    );
    documents.insert(
        nested_url,
        RemoteIncludeDocument {
            source: PathBuf::from("https://example.test/<redacted>"),
            text: "[Proxy]\nRemote = http, 127.0.0.1, 8080\n".to_string(),
        },
    );

    let profile =
        parse_file_with_remote_includes(&profile_path, &ParseOptions::default(), documents)
            .unwrap();
    let proxy = profile.first_section("Proxy").unwrap();
    assert!(
        proxy
            .entries
            .iter()
            .any(|entry| matches!(entry, Entry::Named { name, .. } if name == "Remote"))
    );
    assert_eq!(profile.expanded_includes.len(), 2);
    assert!(
        profile
            .expanded_includes
            .iter()
            .all(|source| !source.to_string_lossy().contains("secret"))
    );
    fs::remove_file(profile_path).unwrap();
}

#[test]
fn bound_candidate_combines_local_changes_and_remote_namespace_without_writes() {
    let child_original = "[Ruleset Shared]\r\nDOMAIN,original.example.test\r\n";
    let child = temp_profile(child_original);
    let remote = "https://config.example.test/base.conf";
    let nested = "https://config.example.test/child.conf";
    let original = format!(
        "[Ruleset Shared]\n#!include {}\n#!include {remote}\n[Rule]\nRULE-SET,Shared,REJECT\nFINAL,DIRECT\n",
        child.file_name().unwrap().to_str().unwrap()
    );
    let root = temp_profile(&original);
    let candidate = "[Ruleset Shared]\r\nDOMAIN,changed.example.test #!MACOS-ONLY # retained\r\n";
    let documents = HashMap::from([
            (remote.into(), RemoteIncludeDocument {
                source: PathBuf::from("https://config.example.test/REDACTED"),
                text: "[Ruleset Shared]\nDOMAIN,remote.example.test\n#!include child.conf\n[Ruleset Unused]\nDOMAIN,unused.example.test\n".into(),
            }),
            (nested.into(), RemoteIncludeDocument {
                source: PathBuf::from("https://config.example.test/REDACTED-child"),
                text: "[Ruleset Shared]\nDOMAIN,nested.example.test\n".into(),
            }),
        ]);
    let parsed = parse_file_with_bound_sources(
        &root,
        &ParseOptions::default(),
        HashMap::from([
            (child.canonicalize().unwrap(), candidate.into()),
            (
                root.canonicalize().unwrap(),
                original.replace("FINAL,DIRECT", "FINAL,REJECT"),
            ),
        ]),
        documents,
    )
    .unwrap();
    let entries: Vec<_> = parsed
        .sections_named("Ruleset")
        .flat_map(|section| &section.entries)
        .collect();
    let values: Vec<_> = entries
        .iter()
        .filter_map(|entry| match entry {
            Entry::List { value, .. } => Some(value.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        values,
        [
            "DOMAIN,changed.example.test",
            "DOMAIN,remote.example.test",
            "DOMAIN,nested.example.test"
        ]
    );
    assert!(
        matches!(entries[0], Entry::List { requirement: Some(_), file: Some(file), .. } if file == &child)
    );
    assert!(
        parsed
            .sections_named("Rule")
            .flat_map(|section| &section.entries)
            .any(|entry| matches!(entry, Entry::List { value, .. } if value == "FINAL,REJECT"))
    );
    assert_eq!(fs::read_to_string(&root).unwrap(), original);
    assert_eq!(fs::read_to_string(&child).unwrap(), child_original);
    fs::remove_file(root).unwrap();
    fs::remove_file(child).unwrap();
}

#[test]
fn planned_graph_expands_new_files_and_preserves_conditions_without_writes() {
    let directory = crate::profile::TestDir::canonical("planned-profile");
    let root = directory.join("Root.conf");
    let child = directory.join("Child.conf");
    let leaf = directory.join("Leaf.conf");
    let sources = HashMap::from([
        (
            root.clone(),
            "[Rule]\n#!include Child.conf,Child.conf #!MACOS-ONLY\nFINAL,DIRECT\n".into(),
        ),
        (
            child.clone(),
            "[Rule]\n#!include Leaf.conf #!REQUIREMENT CORE_VERSION<0\n".into(),
        ),
        (
            leaf.clone(),
            "[Rule]\r\nDOMAIN,planned.example.test,REJECT #!IOS-ONLY\r\n".into(),
        ),
    ]);
    let profile = parse_planned_profile(
        &root,
        &ParseOptions::default(),
        sources.clone(),
        HashMap::new(),
    )
    .unwrap();
    assert_eq!(profile.sections[0].entries.len(), 3);
    assert_eq!(
        profile.expanded_includes,
        [child.clone(), leaf.clone(), child, leaf.clone()]
    );
    assert_eq!(
        profile
            .include_requirements
            .iter()
            .map(|scope| scope.parent)
            .collect::<Vec<_>>(),
        [None, Some(0), Some(0)]
    );
    assert_eq!(
        profile.include_requirements[0].entries,
        [(leaf.clone(), 2), (leaf, 2)]
    );
    assert_eq!(
        profile.sections[0].entries[0].requirement(),
        Some("#!IOS-ONLY")
    );
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
    assert!(
        parse_file_with_bound_sources(
            &root,
            &ParseOptions::default(),
            sources.clone(),
            HashMap::new()
        )
        .is_err()
    );
    assert!(
        parse_file_with_local_sources(&root, &ParseOptions::default(), sources.clone()).is_err()
    );
    assert!(parse_file(&root, &ParseOptions::default()).is_err());
    fs::write(&root, &sources[&root]).unwrap();
    assert!(
        parse_file_with_bound_sources(
            &root,
            &ParseOptions::default(),
            sources.clone(),
            HashMap::new()
        )
        .is_err()
    );
    assert!(
        parse_file_with_local_sources(&root, &ParseOptions::default(), sources.clone()).is_err()
    );
    let existing_root = parse_planned_profile(
        &root,
        &ParseOptions::default(),
        sources.clone(),
        HashMap::new(),
    )
    .unwrap();
    assert_eq!(existing_root.sections[0].entries.len(), 3);
    assert_eq!(fs::read_to_string(&root).unwrap(), sources[&root]);
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
}

#[test]
fn planned_graph_retains_missing_source_cycle_and_confinement_checks() {
    let directory = crate::profile::TestDir::canonical("planned-boundaries");
    let root = directory.join("Root.conf");
    let child = directory.join("Child.conf");
    for (root_text, child_text, message) in [
        (
            "[Rule]\n#!include Missing.conf\n",
            "[Rule]\nFINAL,DIRECT\n",
            "was not found",
        ),
        (
            "[Rule]\n#!include Child.conf\n",
            "[Rule]\n#!include Root.conf\n",
            "The include creates a cycle",
        ),
        (
            "[Rule]\n#!include ../Outside.conf\n",
            "[Rule]\nFINAL,DIRECT\n",
            "is outside the profile directory",
        ),
    ] {
        let sources = HashMap::from([
            (root.clone(), root_text.into()),
            (child.clone(), child_text.into()),
            (
                directory.path().parent().unwrap().join("Outside.conf"),
                "[Rule]\nFINAL,DIRECT\n".into(),
            ),
        ]);
        let error = parse_planned_profile(&root, &ParseOptions::default(), sources, HashMap::new())
            .unwrap_err()
            .to_string();
        assert!(error.contains(message), "{error}");
    }
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[test]
fn planned_graph_requires_existing_parents_and_bound_remote_documents() {
    let directory = crate::profile::TestDir::canonical("planned-inputs");
    let root = directory.join("Root.conf");
    let remote = "https://config.example.test/remote.conf";
    let sources = HashMap::from([(root.clone(), format!("[Rule]\n#!include {remote}\n"))]);
    let document = RemoteIncludeDocument {
        source: directory.join("Remote.cached"),
        text: "[Rule]\nFINAL,DIRECT\n".into(),
    };
    let profile = parse_planned_profile(
        &root,
        &ParseOptions::default(),
        sources.clone(),
        HashMap::from([(remote.into(), document)]),
    )
    .unwrap();
    assert_eq!(profile.sections[0].entries.len(), 1);
    assert!(
        parse_planned_profile(&root, &ParseOptions::default(), sources, HashMap::new()).is_err()
    );
    let sources = HashMap::from([
        (
            root.clone(),
            "[Rule]\n#!include MissingDirectory/Child.conf\n".into(),
        ),
        (
            directory.join("MissingDirectory/Child.conf"),
            "[Rule]\nFINAL,DIRECT\n".into(),
        ),
    ]);
    assert!(
        parse_planned_profile(&root, &ParseOptions::default(), sources, HashMap::new()).is_err()
    );
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[cfg(unix)]
#[test]
fn planned_graph_detects_cycles_through_existing_directory_aliases() {
    let directory = crate::profile::TestDir::canonical("planned-alias");
    std::os::unix::fs::symlink(".", directory.join("Alias")).unwrap();
    let root = directory.join("Root.conf");
    let error = parse_planned_profile(
        &root,
        &ParseOptions::default(),
        HashMap::from([(root.clone(), "[Rule]\n#!include Alias/Root.conf\n".into())]),
        HashMap::new(),
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("The include creates a cycle"), "{error}");
    assert!(!root.exists());
}

#[test]
fn bound_candidate_requires_remote_inputs_and_keeps_remote_relative_paths_remote() {
    let child = temp_profile("[Rule]\nDOMAIN,local.example.test,REJECT\n");
    let root =
        temp_profile("[Rule]\n#!include https://config.example.test/base.conf\nFINAL,DIRECT\n");
    let local = HashMap::from([(
        child.canonicalize().unwrap(),
        "[Rule]\nDOMAIN,candidate.example.test,REJECT\n".into(),
    )]);
    let error = parse_file_with_bound_sources(
        &root,
        &ParseOptions::default(),
        local.clone(),
        HashMap::new(),
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("remote include has not been downloaded")
    );
    let documents = HashMap::from([(
        "https://config.example.test/base.conf".into(),
        RemoteIncludeDocument {
            source: PathBuf::from("https://config.example.test/REDACTED"),
            text: format!(
                "[Rule]\n#!include {}\n",
                child.file_name().unwrap().to_str().unwrap()
            ),
        },
    )]);
    let error = parse_file_with_bound_sources(&root, &ParseOptions::default(), local, documents)
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("remote include has not been downloaded")
    );
    let unresolved =
        parse_file_with_local_sources(&root, &ParseOptions::default(), HashMap::new()).unwrap();
    assert!(
        unresolved
            .sections_named("Rule")
            .flat_map(|section| &section.entries)
            .any(|entry| matches!(entry, Entry::Include { .. }))
    );
    fs::remove_file(root).unwrap();
    fs::remove_file(child).unwrap();
}

#[test]
fn bound_candidate_keeps_local_cycle_and_size_guards() {
    let child = temp_profile("[Rule]\nDOMAIN,local.example.test,REJECT\n");
    let root = temp_profile(&format!(
        "[Rule]\n#!include {}\n",
        child.file_name().unwrap().to_str().unwrap()
    ));
    let candidate = format!(
        "[Rule]\n#!include {}\n",
        root.file_name().unwrap().to_str().unwrap()
    );
    let error = parse_file_with_bound_sources(
        &root,
        &ParseOptions::default(),
        HashMap::from([(child.canonicalize().unwrap(), candidate)]),
        HashMap::new(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("The include creates a cycle"));
    let error = parse_file_with_bound_sources(
        &root,
        &ParseOptions::default(),
        HashMap::from([(
            root.canonicalize().unwrap(),
            "x".repeat(MAX_PROFILE_DOCUMENT_BYTES + 1),
        )]),
        HashMap::new(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("size limit"));
    fs::remove_file(root).unwrap();
    fs::remove_file(child).unwrap();
}

#[test]
fn detects_remote_cycles_and_depth() {
    let profile_path = temp_profile("[Rule]\n#!include https://example.test/a.conf\n");
    let a = resolve_remote_include_url(None, "https://example.test/a.conf").unwrap();
    let b = resolve_remote_include_url(Some(&a), "b.conf").unwrap();
    let documents = HashMap::from([
        (
            a,
            RemoteIncludeDocument {
                source: PathBuf::from("https://example.test/a.conf"),
                text: "[Rule]\n#!include b.conf\n".to_string(),
            },
        ),
        (
            b,
            RemoteIncludeDocument {
                source: PathBuf::from("https://example.test/b.conf"),
                text: "[Rule]\n#!include a.conf\n".to_string(),
            },
        ),
    ]);
    let cycle =
        parse_file_with_remote_includes(&profile_path, &ParseOptions::default(), documents.clone())
            .unwrap_err();
    assert!(cycle.to_string().contains("cyclic remote include"));

    let depth = parse_file_with_remote_includes(
        &profile_path,
        &ParseOptions {
            max_include_depth: 1,
            ..Default::default()
        },
        documents,
    )
    .unwrap_err();
    assert!(depth.to_string().contains("levels deep"));
    let coded = depth.user_error().unwrap();
    assert_eq!(coded.code(), "profile.include_depth_exceeded");
    assert_eq!(coded.args()["max"], "1");
    fs::remove_file(profile_path).unwrap();
}
