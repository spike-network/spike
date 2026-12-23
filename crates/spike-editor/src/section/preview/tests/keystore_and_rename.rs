use super::*;

#[cfg(unix)]
#[tokio::test]
async fn editor_keystore_guard_rejects_dependency_replacement_and_logical_retargeting() {
    use crate::profile_source_edit::{
        ProfileSourceEditPhase, ProfileSourceTarget, verify_profile_source_edit,
    };
    let fixture = Fixture::new();
    let root = fixture.0.join("Root.conf");
    let keys = fixture.0.join("Keys.conf");
    let alias = fixture.0.join("KeysAlias.conf");
    let original = "[Keystore]\nSaved = type=openssh-private-key,base64=bW9jaw==\n";
    fs::write(
        &root,
        "[Keystore]\n#!include KeysAlias.conf\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    fs::write(&keys, original).unwrap();
    std::os::unix::fs::symlink(&keys, &alias).unwrap();
    let sources = EditorTestSources::load(&root, &fixture.0.join("cache"), None, None)
        .await
        .unwrap();
    let documents = sources
        .keystore_draft_documents(&keystore_test_draft(sources.binding(), &keys, original))
        .await
        .unwrap();
    let mut fingerprints: Vec<_> = documents
        .iter()
        .map(|document| {
            crate::file::management::fingerprint(&document.path, Some(document.original.as_bytes()))
                .unwrap()
        })
        .collect();
    fingerprints
        .push(crate::file::management::fingerprint(&alias, Some(original.as_bytes())).unwrap());
    let targets: Vec<_> = fingerprints
        .iter()
        .map(|file| ProfileSourceTarget {
            path: file.path.clone(),
            target: file.path.canonicalize().unwrap(),
        })
        .collect();
    verify_profile_source_edit(
        &documents,
        &fingerprints,
        &targets,
        ProfileSourceEditPhase::Original,
    )
    .unwrap();
    let other = fixture.0.join("Other.conf");
    fs::write(&other, original).unwrap();
    fs::remove_file(&alias).unwrap();
    std::os::unix::fs::symlink(&other, &alias).unwrap();
    assert!(
        verify_profile_source_edit(
            &documents,
            &fingerprints,
            &targets,
            ProfileSourceEditPhase::Original
        )
        .is_err()
    );
    fs::remove_file(&alias).unwrap();
    std::os::unix::fs::symlink(&keys, &alias).unwrap();
    verify_profile_source_edit(
        &documents,
        &fingerprints,
        &targets,
        ProfileSourceEditPhase::Original,
    )
    .unwrap();
    let root_text = fs::read(&root).unwrap();
    fs::rename(&root, fixture.0.join("root-original.tmp")).unwrap();
    fs::write(&root, root_text).unwrap();
    assert!(
        verify_profile_source_edit(
            &documents,
            &fingerprints,
            &targets,
            ProfileSourceEditPhase::Original
        )
        .is_err()
    );
}

#[tokio::test]
async fn editor_keystore_candidate_retains_composed_physical_documents() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Root.conf");
    let cache = fixture.0.join("cache");
    let original = "# keep\r\n[Proxy]\r\nSaved = reject\r\n[Keystore]\r\nSavedKey = type=openssh-private-key,base64=bW9jay1vbGQ=\r\n[Rule]\r\nFINAL,DIRECT\r\n";
    fs::write(&root, original).unwrap();
    let sources = EditorTestSources::load(&root, &cache, None, None)
        .await
        .unwrap();
    let entry = crate::profile::keystore_profile_entries(original)
        .unwrap()
        .remove(0);
    let mutation = crate::profile::KeystoreProfileMutation::Update {
        line: entry.line,
        expected_raw_line: entry.raw_line,
        definition: crate::profile::parse_keystore_definition(
            "type=openssh-private-key,base64=bW9jay1uZXc=",
        )
        .unwrap(),
    };
    let mut draft = keystore_test_draft(sources.binding(), &root, original);
    draft.sources[0].mutations.insert(0, mutation.clone());
    let dependency = crate::profile::PolicyFileEdit {
        path: root.clone(),
        original: original.into(),
        source: original.replace("[Keystore]", "Added = direct\r\n[Keystore]"),
    };
    let candidate = sources
        .keystore_draft_candidate_for_test(&draft, std::slice::from_ref(&dependency))
        .await
        .unwrap();
    assert_eq!(candidate.documents.len(), 1);
    let document = &candidate.documents[0];
    assert_eq!(document.path, root.canonicalize().unwrap());
    assert_eq!(document.original, original);
    let mut expected = original.to_owned();
    for mutation in &draft.sources[0].mutations {
        expected = crate::profile::edit_keystore_profile_entry(&expected, mutation).unwrap();
    }
    expected = expected.replace("[Keystore]", "Added = direct\r\n[Keystore]");
    assert_eq!(document.source, expected);
    let parsed = crate::profile::parse_file_with_bound_sources(
        &document.path,
        &ParseOptions::default(),
        std::collections::HashMap::from([(document.path.clone(), document.source.clone())]),
        std::collections::HashMap::new(),
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(&parsed.sections).unwrap(),
        serde_json::to_value(&candidate.namespace.profile.sections).unwrap()
    );
    // A repeated physical edit must not silently discard either candidate.
    assert!(
        sources
            .keystore_draft_candidate_for_test(&draft, &[dependency.clone(), dependency])
            .await
            .is_err()
    );
    let conflicting = crate::profile::PolicyFileEdit {
        path: root.clone(),
        original: original.into(),
        source: crate::profile::edit_keystore_profile_entry(original, &mutation).unwrap(),
    };
    assert!(
        sources
            .keystore_draft_candidate_for_test(&draft, &[conflicting])
            .await
            .is_err()
    );
    assert_eq!(fs::read_to_string(&root).unwrap(), original);
    sources.verify().await.unwrap();
}

#[tokio::test]
async fn editor_keystore_draft_rejects_stale_unrelated_repeated_and_oversized_inputs() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Root.conf");
    let foreign = fixture.0.join("Foreign.conf");
    let cache = fixture.0.join("cache");
    let text = "[Keystore]\n[Rule]\nFINAL,DIRECT\n";
    fs::write(&root, text).unwrap();
    fs::write(&foreign, text).unwrap();
    let sources = EditorTestSources::load(&root, &cache, None, None)
        .await
        .unwrap();
    let mut draft = keystore_test_draft(sources.binding(), &foreign, text);
    let error = sources
        .keystore_draft_namespace(&draft)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(!error.contains("Foreign") && !error.contains("DraftKey") && !error.contains("bW9j"));
    draft.sources[0].path = root.clone();
    draft.sources[0].original = "[Keystore]\n# changed\n".into();
    assert!(sources.keystore_draft_namespace(&draft).await.is_err());
    draft.sources[0].original = text.into();
    draft.expected_binding = "stale".into();
    assert!(sources.keystore_draft_namespace(&draft).await.is_err());
    draft.expected_binding = sources.binding().into();
    draft.sources.push(
        keystore_test_draft(sources.binding(), &root, text)
            .sources
            .remove(0),
    );
    assert!(sources.keystore_draft_namespace(&draft).await.is_err());
    draft.sources.pop();
    draft.sources[0].original = "x".repeat(4 * 1024 * 1024);
    assert!(sources.keystore_draft_namespace(&draft).await.is_err());
    draft.sources[0].original = text.into();
    fs::write(&root, format!("{text}# changed\n")).unwrap();
    assert!(sources.keystore_draft_namespace(&draft).await.is_err());
    assert_eq!(fs::read_to_string(&foreign).unwrap(), text);
}

#[tokio::test]
async fn editor_keystore_draft_rejects_managed_cache_module_and_symlink_sources() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Root.conf");
    let keys = fixture.0.join("Keys.conf");
    let parent = fixture.0.join("Parent.conf");
    let cache = fixture.0.join("cache");
    let text = "[Keystore]\nSavedKey = type=openssh-private-key,base64=bW9jaw==\n";
    fs::write(&keys, text).unwrap();
    fs::write(
        &parent,
        "#!MANAGED-CONFIG https://profiles.example.test/managed\n[Keystore]\n#!include Keys.conf\n",
    )
    .unwrap();
    fs::write(&root, "[Keystore]\n#!include Parent.conf\n").unwrap();
    let sources = EditorTestSources::load(&root, &cache, None, None)
        .await
        .unwrap();
    assert!(
        sources
            .keystore_draft_profile(&keystore_test_draft(sources.binding(), &keys, text))
            .await
            .is_err()
    );
    fs::create_dir_all(&cache).unwrap();
    let owned = cache.join("Owned.conf");
    fs::write(&owned, text).unwrap();
    fs::write(&root, "[Keystore]\n#!include cache/Owned.conf\n").unwrap();
    let sources = EditorTestSources::load(&root, &cache, None, None)
        .await
        .unwrap();
    assert!(
        sources
            .keystore_draft_profile(&keystore_test_draft(sources.binding(), &owned, text))
            .await
            .is_err()
    );
    let modules = fixture.0.join("modules");
    let module = modules.join("Mock.sgmodule");
    let module_text = "#!name=Mock\n[General]\nloglevel = verbose\n";
    crate::runtime::modules::ModuleCatalog::at(&modules)
        .install(
            "Mock",
            "https://modules.example.test/mock",
            module_text.as_bytes(),
        )
        .unwrap();
    fs::write(&root, "[Keystore]\n#!include Keys.conf\n").unwrap();
    let sources = EditorTestSources::load(&root, &cache, Some(&modules), None)
        .await
        .unwrap();
    assert!(
        sources
            .keystore_draft_profile(&keystore_test_draft(
                sources.binding(),
                &module,
                module_text
            ))
            .await
            .is_err()
    );
    #[cfg(unix)]
    {
        let alias = fixture.0.join("Alias.conf");
        std::os::unix::fs::symlink(&keys, &alias).unwrap();
        fs::write(&root, "[Keystore]\n#!include Keys.conf\n").unwrap();
        let sources = EditorTestSources::load(&root, &cache, None, None)
            .await
            .unwrap();
        assert!(
            sources
                .keystore_draft_profile(&keystore_test_draft(sources.binding(), &alias, text))
                .await
                .is_err()
        );
    }
    assert_eq!(fs::read_to_string(&keys).unwrap(), text);
    assert_eq!(fs::read_to_string(&owned).unwrap(), text);
    assert_eq!(fs::read_to_string(&module).unwrap(), module_text);
}

#[tokio::test]
async fn editor_test_sources_freeze_namespace_and_reject_dependency_changes() {
    let fixture = Fixture::new();
    let path = fixture.0.join("Root.conf");
    let local = fixture.0.join("Local.conf");
    let cache = fixture.0.join("cache");
    let modules = fixture.0.join("modules");
    let url = "https://profiles.example.test/nodes?token=mock-secret";
    fs::write(
        &path,
        format!("[Proxy]\n#!include Local.conf\n#!include {url}\n[Rule]\nFINAL,Local\n"),
    )
    .unwrap();
    fs::write(&local, "[Proxy]\nLocal = direct\n").unwrap();
    let remote = fixture.cache(&cache, url, "[Proxy]\nRemote = reject\n");
    fs::write(cache.join("remote-cache.lock"), "").unwrap();
    let catalog = crate::runtime::modules::ModuleCatalog::at(&modules);
    catalog
        .install(
            "Mock",
            "https://modules.example.test/mock",
            b"#!name=Mock\n[General]\nloglevel = verbose\n",
        )
        .unwrap();
    let sources = EditorTestSources::load(&path, &cache, Some(&modules), None)
        .await
        .unwrap();
    let frozen = serde_json::to_value(sources.profile()).unwrap();
    sources.verify().await.unwrap();
    // An idle source snapshot must not retain the cache reader's lock.
    let lock = fs::File::options()
        .read(true)
        .write(true)
        .open(cache.join("remote-cache.lock"))
        .unwrap();
    lock.try_lock().unwrap();
    lock.unlock().unwrap();
    fs::write(&local, "[Proxy]\nLocal = reject\n").unwrap();
    assert!(sources.verify().await.is_err());
    assert_eq!(serde_json::to_value(sources.profile()).unwrap(), frozen);
    fs::write(&local, "[Proxy]\nLocal = direct\n").unwrap();
    sources.verify().await.unwrap();
    fs::write(&remote, "[Proxy]\nRemote = direct\n").unwrap();
    assert!(sources.verify().await.is_err());
    fs::write(&remote, "[Proxy]\nRemote = reject\n").unwrap();
    sources.verify().await.unwrap();
    catalog.set_enabled("Mock", false).unwrap();
    assert!(sources.verify().await.is_err());
    assert!(
        EditorTestSources::load(&path, &cache, Some(&modules), Some(sources.binding()))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn editor_test_sources_reject_new_generation_even_with_identical_content() {
    let fixture = Fixture::new();
    let path = fixture.0.join("Root.conf");
    let cache = fixture.0.join("cache");
    fs::write(&path, "[Rule]\nFINAL,DIRECT\n").unwrap();
    for generation in [1, 2] {
        let name = format!("g-{generation:032x}");
        let directory = cache.join("remote-generations").join(&name);
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("generation.lock"), "").unwrap();
    }
    let publish = |generation: u32| {
        fs::write(
            cache.join("remote-cache.json"),
            format!(r#"{{"schema_version":1,"generation":"g-{generation:032x}"}}"#),
        )
        .unwrap();
    };
    publish(1);
    let sources = EditorTestSources::load(&path, &cache, None, None)
        .await
        .unwrap();
    publish(2);
    assert!(sources.verify().await.is_err());
    let current = EditorTestSources::load(&path, &cache, None, None)
        .await
        .unwrap();
    assert_ne!(sources.binding(), current.binding());
    assert_eq!(
        serde_json::to_value(sources.profile()).unwrap(),
        serde_json::to_value(current.profile()).unwrap()
    );
}

#[tokio::test]
async fn editor_test_sources_missing_cache_never_fetches_or_exposes_url() {
    let fixture = Fixture::new();
    let path = fixture.0.join("Root.conf");
    let cache = fixture.0.join("cache");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/nodes?token=mock-secret",
        listener.local_addr().unwrap()
    );
    fs::write(&path, format!("[Proxy]\n#!include {url}\n")).unwrap();
    let error = EditorTestSources::load(&path, &cache, None, None)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(!error.contains("mock-secret"));
    assert!(!error.contains("http://"));
    assert!(!cache.exists());
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn cached_rename_reads_yaml_profiles_in_the_folder() {
    let fixture = Fixture::new();
    let directory = fixture.0.join("profiles");
    fs::create_dir(&directory).unwrap();
    let cache = fixture.0.join("cache");
    let other = directory.join("Other.conf");
    let yaml = directory.join("Config.conf");
    fs::write(&other, "[Rule]\nFINAL,DIRECT\n").unwrap();
    fs::write(
        &yaml,
        "mixed-port: 7890\nproxy-providers:\n  nodes: {type: file, path: Other.conf}\nproxy-groups:\n  - {name: Proxy, type: select, use: [nodes]}\nrules:\n  - MATCH,Proxy\n",
    )
    .unwrap();
    let request = |path: &Path| CachedProfileRenameRequest {
        directory: directory.clone(),
        path: path.to_path_buf(),
        name: "Renamed".into(),
        protected_paths: Vec::new(),
        expected_bindings: None,
    };
    let plan = plan_cached_profile_rename(&cache, None, &request(&yaml))
        .await
        .unwrap();
    assert!(plan.plan.destination.ends_with("Renamed.conf"));
    let identities = apply_cached_rename(&plan);
    validate_cached_profile_rename_result(&cache, None, &plan, &identities)
        .await
        .unwrap();
    let error = plan_cached_profile_rename(&cache, None, &request(&other))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("Rename is unavailable"), "{error}");
}

#[tokio::test]
async fn cached_rename_result_checks_native_move_sources_and_remote_dependencies() {
    let fixture = Fixture::new();
    let directory = fixture.0.join("profiles");
    fs::create_dir(&directory).unwrap();
    let selected = directory.join("Old.conf");
    let root = directory.join("Root.conf");
    let startup = fixture.0.join("Startup.conf");
    let cache = fixture.0.join("cache");
    let url = "https://profiles.example.test/rules?token=mock-secret";
    fs::write(&selected, "[Rule]\nFINAL,DIRECT\n").unwrap();
    fs::write(&root, format!("[Script]\nLocal = type=generic,script-path=Old.conf\n[Ruleset Remote]\n#!include {url}\n[Rule]\nRULE-SET,Remote,DIRECT\n")).unwrap();
    fs::write(
        &startup,
        format!(
            "[Script]\nAudit = type=generic,script-path={}\n",
            selected.canonicalize().unwrap().display()
        ),
    )
    .unwrap();
    let remote = fixture.cache(&cache, url, "[Ruleset Remote]\nDOMAIN,example.test\n");
    let request = CachedProfileRenameRequest {
        directory: directory.clone(),
        path: selected,
        name: "New".into(),
        protected_paths: vec![startup],
        expected_bindings: None,
    };
    let plan = plan_cached_profile_rename(&cache, None, &request)
        .await
        .unwrap();
    let identities = apply_cached_rename(&plan);
    validate_cached_profile_rename_result(&cache, None, &plan, &identities)
        .await
        .unwrap();
    // Guard validation is repeatable for the final publication fence.
    validate_cached_profile_rename_result(&cache, None, &plan, &identities)
        .await
        .unwrap();
    let extra = directory.join("Extra.conf");
    fs::write(&extra, "[Rule]\nFINAL,DIRECT\n").unwrap();
    assert!(
        validate_cached_profile_rename_result(&cache, None, &plan, &identities)
            .await
            .is_err()
    );
    fs::remove_file(extra).unwrap();
    let original = fs::read(&root).unwrap();
    fs::write(&root, "[Rule]\nFINAL,REJECT\n").unwrap();
    assert!(
        validate_cached_profile_rename_result(&cache, None, &plan, &identities)
            .await
            .is_err()
    );
    fs::write(&root, original).unwrap();
    validate_cached_profile_rename_result(&cache, None, &plan, &identities)
        .await
        .unwrap();
    fs::write(remote, "[Ruleset Remote]\nDOMAIN,changed.example.test\n").unwrap();
    let error = validate_cached_profile_rename_result(&cache, None, &plan, &identities)
        .await
        .unwrap_err()
        .to_string();
    assert!(!error.contains(url));
    assert!(!error.contains("mock-secret"));
    assert!(error.contains("cached dependencies changed"));
}

#[tokio::test]
async fn cached_rename_result_rejects_identity_swaps_and_incomplete_transaction_records() {
    let fixture = Fixture::new();
    let path = fixture.0.join("Old.conf");
    let cache = fixture.0.join("cache");
    fs::write(&path, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let request = CachedProfileRenameRequest {
        directory: fixture.0.to_path_buf(),
        path,
        name: "New".into(),
        protected_paths: vec![],
        expected_bindings: None,
    };
    let plan = plan_cached_profile_rename(&cache, None, &request)
        .await
        .unwrap();
    let identities = apply_cached_rename(&plan);
    validate_cached_profile_rename_result(&cache, None, &plan, &identities)
        .await
        .unwrap();
    assert!(
        validate_cached_profile_rename_result(&cache, None, &plan, &BTreeMap::new())
            .await
            .is_err()
    );
    let replacement = fixture.0.join("replacement.tmp");
    fs::copy(&plan.plan.destination, &replacement).unwrap();
    fs::rename(&replacement, &plan.plan.destination).unwrap();
    assert!(
        validate_cached_profile_rename_result(&cache, None, &plan, &identities)
            .await
            .is_err()
    );
    // Even a caller accepting the new identity cannot replace an unchanged
    // selected document: it must be the inode that was actually moved.
    let swapped = BTreeMap::from([(
        plan.plan.destination.clone(),
        crate::file::management::fingerprint(&plan.plan.destination, None)
            .unwrap()
            .identity,
    )]);
    assert!(
        validate_cached_profile_rename_result(&cache, None, &plan, &swapped)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn cached_rename_result_binds_module_catalog_and_cache_generation() {
    let fixture = Fixture::new();
    let path = fixture.0.join("Old.conf");
    let root = fixture.0.join("Root.conf");
    let modules = fixture.0.join("modules");
    let cache = fixture.0.join("cache");
    fs::write(&path, "[Rule]\nFINAL,DIRECT\n").unwrap();
    fs::write(
        &root,
        "[Module]\nInstall = https://modules.example.test/install,asset=Old.conf\n",
    )
    .unwrap();
    let catalog = crate::runtime::modules::ModuleCatalog::at(&modules);
    catalog.install("Install", "https://modules.example.test/install",
        b"#!name=Install\n#!arguments=asset=Unused.js\n[Script]\nLocal = type=generic,script-path=%asset%\n").unwrap();
    let request = CachedProfileRenameRequest {
        directory: fixture.0.to_path_buf(),
        path,
        name: "New".into(),
        protected_paths: vec![],
        expected_bindings: None,
    };
    let plan = plan_cached_profile_rename(&cache, Some(&modules), &request)
        .await
        .unwrap();
    let identities = apply_cached_rename(&plan);
    validate_cached_profile_rename_result(&cache, Some(&modules), &plan, &identities)
        .await
        .unwrap();
    let generation = cache.join("remote-generations/g-00000000000000000000000000000001");
    fs::create_dir_all(&generation).unwrap();
    fs::write(generation.join("generation.lock"), "").unwrap();
    fs::write(
        cache.join("remote-cache.json"),
        r#"{"schema_version":1,"generation":"g-00000000000000000000000000000001"}"#,
    )
    .unwrap();
    assert!(
        validate_cached_profile_rename_result(&cache, Some(&modules), &plan, &identities)
            .await
            .is_err()
    );
    fs::remove_file(cache.join("remote-cache.json")).unwrap();
    validate_cached_profile_rename_result(&cache, Some(&modules), &plan, &identities)
        .await
        .unwrap();
    catalog.set_enabled("Install", false).unwrap();
    assert!(
        validate_cached_profile_rename_result(&cache, Some(&modules), &plan, &identities)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn cached_file_rename_binds_all_roots_and_external_startup_without_fetching_or_writing() {
    let fixture = Fixture::new();
    let directory = fixture.0.join("profiles");
    fs::create_dir(&directory).unwrap();
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/readonly", server.local_addr().unwrap());
    let selected = directory.join("Old.conf");
    let root = directory.join("Root.conf");
    let startup = fixture.0.join("Startup.conf");
    let cache = fixture.0.join("cache");
    let source = format!(
        "[Script]\r\nLocal = type=generic,script-path=Old.conf\r\n[Ruleset RemoteNamed]\r\n#!include {url}\r\n[Rule]\r\nRULE-SET,RemoteNamed,DIRECT\r\n"
    );
    fs::write(&selected, "[General]\nloglevel = info\n").unwrap();
    fs::write(&root, &source).unwrap();
    let startup_source = format!(
        "[Script]\nAudit = type=generic,script-path={}\n",
        selected.canonicalize().unwrap().display()
    );
    fs::write(&startup, &startup_source).unwrap();
    let remote = fixture.cache(&cache, &url, "[Ruleset RemoteNamed]\nDOMAIN,example.test\n");
    let request = CachedProfileRenameRequest {
        directory: directory.clone(),
        path: selected.clone(),
        name: "New".into(),
        protected_paths: vec![startup.clone()],
        expected_bindings: None,
    };
    let plan = plan_cached_profile_rename(&cache, None, &request)
        .await
        .unwrap();
    assert_eq!(plan.namespace_bindings.len(), 3);
    assert!(
        plan.plan
            .affected_profiles
            .contains(&startup.canonicalize().unwrap())
    );
    assert!(
        plan.plan
            .documents
            .iter()
            .any(|document| document.source.contains("script-path=New.conf\r\n"))
    );
    validate_cached_profile_rename_plan(&cache, None, &plan, &request.protected_paths)
        .await
        .unwrap();
    let extra = directory.join("Extra.conf");
    fs::write(&extra, "[Rule]\nFINAL,DIRECT\n").unwrap();
    assert!(
        validate_cached_profile_rename_plan(&cache, None, &plan, &request.protected_paths)
            .await
            .is_err()
    );
    fs::remove_file(&extra).unwrap();
    fs::write(
        &remote,
        "[Ruleset RemoteNamed]\nDOMAIN,changed.example.test\n",
    )
    .unwrap();
    assert!(
        validate_cached_profile_rename_plan(&cache, None, &plan, &request.protected_paths)
            .await
            .is_err()
    );
    fs::remove_file(&remote).unwrap();
    assert!(
        plan_cached_profile_rename(&cache, None, &request)
            .await
            .is_err()
    );
    assert_eq!(fs::read_to_string(&root).unwrap(), source);
    assert_eq!(fs::read_to_string(&startup).unwrap(), startup_source);
    assert!(!directory.join("New.conf").exists());
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(30), server.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn cached_file_rename_preserves_catalog_arguments_and_readonly_modules() {
    let fixture = Fixture::new();
    let selected = fixture.0.join("Old.conf");
    let root = fixture.0.join("Root.conf");
    let modules = fixture.0.join("modules");
    let cache = fixture.0.join("cache");
    fs::write(&selected, "[General]\nloglevel = info\n").unwrap();
    fs::write(
        &root,
        "[Module]\nInstall = https://modules.example.test/install,asset=Old.conf\n",
    )
    .unwrap();
    fs::write(fixture.0.join("Unused.js"), "$done(true);\n").unwrap();
    let catalog = crate::runtime::modules::ModuleCatalog::at(&modules);
    let module_source = b"#!name=Install\n#!arguments=asset=Unused.js&level=info\n[Script]\nAmbient = type=generic,script-path=%asset%\n[General]\nloglevel = %level%\n";
    catalog
        .install(
            "Install",
            "https://modules.example.test/install",
            module_source,
        )
        .unwrap();
    catalog
        .set_arguments(
            "Install",
            BTreeMap::from([
                ("level".into(), "verbose".into()),
                ("asset".into(), "Unused.js".into()),
            ]),
        )
        .unwrap();
    let request = CachedProfileRenameRequest {
        directory: fixture.0.to_path_buf(),
        path: selected.clone(),
        name: "New".into(),
        protected_paths: vec![],
        expected_bindings: None,
    };
    let plan = plan_cached_profile_rename(&cache, Some(&modules), &request)
        .await
        .unwrap();
    assert!(
        plan.plan
            .documents
            .iter()
            .any(|document| document.source.contains("asset=New.conf"))
    );
    let module = modules.join("Install.sgmodule").canonicalize().unwrap();
    let document = plan
        .plan
        .documents
        .iter()
        .find(|document| document.fingerprint.path == module)
        .unwrap();
    assert_eq!(document.original, document.source);
    validate_cached_profile_rename_plan(&cache, Some(&modules), &plan, &[])
        .await
        .unwrap();
    catalog.set_enabled("Install", false).unwrap();
    assert!(
        validate_cached_profile_rename_plan(&cache, Some(&modules), &plan, &[])
            .await
            .is_err()
    );
    assert_eq!(fs::read(&module).unwrap(), module_source);
    assert!(!fixture.0.join("New.conf").exists());
}

#[tokio::test]
async fn cached_file_rename_rejects_readonly_remote_references_and_generation_changes() {
    let fixture = Fixture::new();
    let selected = fixture.0.join("Old.conf");
    let root = fixture.0.join("Root.conf");
    let cache = fixture.0.join("cache");
    let url = "https://profiles.example.test/readonly?token=mock-secret";
    fs::write(&selected, "[General]\nloglevel = info\n").unwrap();
    let source = format!("[Script]\n#!include {url}\n");
    fs::write(&root, &source).unwrap();
    fixture.cache(
        &cache,
        url,
        "[Script]\nRemote = type=generic,script-path=Old.conf\n",
    );
    let request = CachedProfileRenameRequest {
        directory: fixture.0.to_path_buf(),
        path: selected.clone(),
        name: "New".into(),
        protected_paths: vec![],
        expected_bindings: None,
    };
    let error = plan_cached_profile_rename(&cache, None, &request)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("Rename is unavailable"));
    assert!(!error.contains(url));
    assert!(!error.contains("mock-secret"));
    fixture.cache(
        &cache,
        url,
        "[Script]\nRemote = type=generic,script-path=Unused.js\n",
    );
    let plan = plan_cached_profile_rename(&cache, None, &request)
        .await
        .unwrap();
    let generation = cache.join("remote-generations/g-00000000000000000000000000000001");
    fixture.cache(
        &generation,
        url,
        "[Script]\nRemote = type=generic,script-path=Unused.js\n",
    );
    fs::write(generation.join("generation.lock"), "").unwrap();
    fs::write(
        cache.join("remote-cache.json"),
        r#"{"schema_version":1,"generation":"g-00000000000000000000000000000001"}"#,
    )
    .unwrap();
    assert!(
        validate_cached_profile_rename_plan(&cache, None, &plan, &[])
            .await
            .is_err()
    );
    assert_eq!(fs::read_to_string(&root).unwrap(), source);
    assert!(!fixture.0.join("New.conf").exists());
}

#[tokio::test]
async fn cached_delete_binds_complete_namespace_and_never_fetches_or_writes() {
    let fixture = Fixture::new();
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/readonly", server.local_addr().unwrap());
    let root = fixture.0.join("Example.conf");
    let nodes = fixture.0.join("Nodes.conf");
    let cache = fixture.0.join("cache");
    let source = format!(
        "[Proxy]\r\n#!include Nodes.conf\r\n#!include {url}\r\n[Ponte]\r\nclient-proxy-name = Old\r\nserver-proxy-name = DIRECT,Old\r\n#!include {url}\r\n[Proxy Group]\r\n#!include {url}\r\n"
    );
    let node_source = "[Proxy]\r\nOld = direct # keep\r\n";
    fs::write(&root, &source).unwrap();
    fs::write(&nodes, node_source).unwrap();
    let remote = fixture.cache(&cache, &url, "[Proxy]\nRemote = reject\n");
    let mut request = delete_request(&root, &nodes);
    let plan = plan_cached_file_policy_delete(&cache, None, &request)
        .await
        .unwrap();
    assert_eq!(plan["declarations_changed"], 1);
    assert_eq!(plan["references_changed"], 2);
    assert_eq!(plan["external_references"], true);
    assert_eq!(plan["documents"].as_array().unwrap().len(), 2);
    request.expected_binding = Some(plan["namespace_binding"].as_str().unwrap().into());
    plan_cached_file_policy_delete(&cache, None, &request)
        .await
        .unwrap();
    fixture.cache(&cache, &url, "[Proxy]\nRemote = direct\n");
    assert!(
        plan_cached_file_policy_delete(&cache, None, &request)
            .await
            .unwrap_err()
            .to_string()
            .contains("changed")
    );
    request.expected_binding = None;
    for body in [
        "[Ponte]\nclient-proxy-name = Old\n",
        "[Ponte]\nserver-proxy-name = DIRECT,Old\n",
        "[Proxy Group]\nRemote = select,Old\n",
    ] {
        fixture.cache(&cache, &url, body);
        let error = plan_cached_file_policy_delete(&cache, None, &request)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("Delete is unavailable"));
        assert!(!error.contains(&url));
        assert_eq!(fs::read_to_string(&remote).unwrap(), body);
    }
    fixture.cache(&cache, &url, "[Proxy]\nOld = reject #!IOS-ONLY\n");
    fs::write(&nodes, "[Proxy]\r\nOld = direct #!MACOS-ONLY\r\n").unwrap();
    request.expected_raw_line = "Old = direct #!MACOS-ONLY\r\n".into();
    let plan = plan_cached_file_policy_delete(&cache, None, &request)
        .await
        .unwrap();
    assert_eq!(plan["references_changed"], 0);
    fs::write(&nodes, node_source).unwrap();
    request.expected_raw_line = "Old = direct # keep\r\n".into();
    fixture.cache(&cache, &url, "[Proxy]\nRemote = reject\n");
    let module = fixture.0.join("Mock.sgmodule");
    fs::write(&module, "#!name=Mock\n[Ponte]\nclient-proxy-name = Old\n").unwrap();
    fs::write(&root, format!("{source}[Module]\r\nMock.sgmodule\r\n")).unwrap();
    assert!(
        plan_cached_file_policy_delete(&cache, None, &request)
            .await
            .is_err()
    );
    fs::write(&root, &source).unwrap();
    fs::remove_file(&remote).unwrap();
    assert!(
        plan_cached_file_policy_delete(&cache, None, &request)
            .await
            .is_err()
    );
    assert!(!remote.exists());
    assert_eq!(fs::read_to_string(&root).unwrap(), source);
    assert_eq!(fs::read_to_string(&nodes).unwrap(), node_source);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(30), server.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn cached_delete_refuses_managed_unrelated_module_cache_and_symlink_sources() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let nodes = fixture.0.join("Nodes.conf");
    let parent = fixture.0.join("Parent.conf");
    let cache = fixture.0.join("cache");
    let source = "[Proxy]\r\nOld = direct # keep\r\n";
    fs::write(&nodes, source).unwrap();
    fs::write(&root, "[Proxy]\n#!include Parent.conf\n").unwrap();
    fs::write(
        &parent,
        "#!MANAGED-CONFIG https://profiles.example.test/managed\n[Proxy]\n#!include Nodes.conf\n",
    )
    .unwrap();
    assert!(
        plan_cached_file_policy_delete(&cache, None, &delete_request(&root, &nodes))
            .await
            .is_err()
    );
    fs::write(&root, "[Proxy]\n#!include Nodes.conf\n").unwrap();
    let unrelated = fixture.0.join("Unrelated.conf");
    fs::write(&unrelated, source).unwrap();
    assert!(
        plan_cached_file_policy_delete(&cache, None, &delete_request(&root, &unrelated))
            .await
            .is_err()
    );
    #[cfg(unix)]
    {
        let alias = fixture.0.join("Alias.conf");
        std::os::unix::fs::symlink(&nodes, &alias).unwrap();
        assert!(
            plan_cached_file_policy_delete(&cache, None, &delete_request(&root, &alias))
                .await
                .is_err()
        );
    }
    fs::create_dir_all(&cache).unwrap();
    let owned = cache.join("Owned.conf");
    fs::write(&owned, source).unwrap();
    fs::write(&root, "[Proxy]\n#!include cache/Owned.conf\n").unwrap();
    assert!(
        plan_cached_file_policy_delete(&cache, None, &delete_request(&root, &owned))
            .await
            .is_err()
    );
    let module = fixture.0.join("Mock.sgmodule");
    fs::write(&module, source).unwrap();
    fs::write(&root, "[Module]\nMock.sgmodule\n").unwrap();
    assert!(
        plan_cached_file_policy_delete(&cache, None, &delete_request(&root, &module))
            .await
            .is_err()
    );
    assert_eq!(fs::read_to_string(&nodes).unwrap(), source);
    assert_eq!(fs::read_to_string(&owned).unwrap(), source);
    assert_eq!(fs::read_to_string(&module).unwrap(), source);
}

#[tokio::test]
async fn cached_rename_plans_bound_local_references_without_writes_or_fetches() {
    let fixture = Fixture::new();
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/readonly", server.local_addr().unwrap());
    let root = fixture.0.join("Example.conf");
    let nodes = fixture.0.join("Nodes.conf");
    let cache = fixture.0.join("cache");
    let root_source = format!(
        "[Proxy]\r\n#!include Nodes.conf\r\n#!include {url}\r\n[Proxy Group]\r\nGroup = select,Old,Remote\r\n[Rule]\r\nFINAL,Old\r\n"
    );
    let node_source = "[Proxy]\r\nOld = direct # keep\r\n";
    fs::write(&root, &root_source).unwrap();
    fs::write(&nodes, node_source).unwrap();
    let remote_source = "[Proxy]\nRemote = reject\n";
    let remote = fixture.cache(&cache, &url, remote_source);
    let request = rename_request(&root, &nodes);
    let plan = plan_cached_file_entry_rename(&cache, None, &request)
        .await
        .unwrap();
    assert_eq!(plan["declarations_changed"], 1);
    assert_eq!(plan["references_changed"], 2);
    assert_eq!(plan["external_references"], true);
    assert_eq!(plan["documents"].as_array().unwrap().len(), 2);
    let binding = plan["namespace_binding"].as_str().unwrap().to_owned();
    load_cached_sources(&root, &cache, None, Some(&binding))
        .await
        .unwrap();
    assert_eq!(fs::read_to_string(&root).unwrap(), root_source);
    assert_eq!(fs::read_to_string(&nodes).unwrap(), node_source);
    assert_eq!(fs::read_to_string(&remote).unwrap(), remote_source);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(30), server.accept())
            .await
            .is_err()
    );
    fixture.cache(&cache, &url, "[Proxy]\nRemote = direct\n");
    let stale = CachedEntryRenameRequest {
        expected_binding: Some(binding),
        ..request
    };
    assert!(
        plan_cached_file_entry_rename(&cache, None, &stale)
            .await
            .unwrap_err()
            .to_string()
            .contains("changed")
    );
    assert_eq!(fs::read_to_string(&nodes).unwrap(), node_source);
}

#[tokio::test]
async fn cached_rename_rejects_remote_and_module_conflicts_and_references() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let cache = fixture.0.join("cache");
    let url = "https://profiles.example.test/readonly?token=mock-secret";
    let source = format!(
        "[Proxy]\r\nOld = direct # keep\r\n#!include {url}\r\n[Proxy Group]\r\n#!include {url}\r\n[Ponte]\r\n#!include {url}\r\n"
    );
    fs::write(&root, &source).unwrap();
    let request = rename_request(&root, &root);
    for body in [
        "[Proxy]\nNew = reject\n",
        "[Proxy Group]\nRemote = select,Old\n",
        "[Ponte]\nclient-proxy-name = Old\n",
        "[Ponte]\nserver-proxy-name = DIRECT,Old\n",
    ] {
        fixture.cache(&cache, url, body);
        let error = plan_cached_file_entry_rename(&cache, None, &request)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("Rename is unavailable"));
        assert!(!error.contains(url));
        assert!(!error.contains("mock-secret"));
    }
    fixture.cache(&cache, url, "[Proxy]\nRemote = reject\n");
    let module = fixture.0.join("Mock.sgmodule");
    fs::write(&root, format!("{source}[Module]\r\nMock.sgmodule\r\n")).unwrap();
    for body in [
        "#!name=Mock\n[Proxy Group]\nModule Group = select,Old\n",
        "#!name=Mock\n[Ponte]\nserver-proxy-name = DIRECT,Old\n",
    ] {
        fs::write(&module, body).unwrap();
        assert!(
            plan_cached_file_entry_rename(&cache, None, &request)
                .await
                .is_err()
        );
        assert_eq!(fs::read_to_string(&module).unwrap(), body);
    }
}

#[tokio::test]
async fn cached_rename_rejects_managed_ancestors_unrelated_and_symlink_selections() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let nodes = fixture.0.join("Nodes.conf");
    let parent = fixture.0.join("Parent.conf");
    let cache = fixture.0.join("cache");
    fs::write(&root, "[Proxy]\n#!include Parent.conf\n").unwrap();
    fs::write(
        &parent,
        "#!MANAGED-CONFIG https://profiles.example.test/managed\n[Proxy]\n#!include Nodes.conf\n",
    )
    .unwrap();
    fs::write(&nodes, "[Proxy]\r\nOld = direct # keep\r\n").unwrap();
    assert!(
        plan_cached_file_entry_rename(&cache, None, &rename_request(&root, &nodes))
            .await
            .is_err()
    );
    let unrelated = fixture.0.join("Unrelated.conf");
    fs::write(&unrelated, "[Proxy]\r\nOld = direct # keep\r\n").unwrap();
    assert!(
        plan_cached_file_entry_rename(&cache, None, &rename_request(&root, &unrelated))
            .await
            .is_err()
    );
    #[cfg(unix)]
    {
        fs::write(&root, "[Proxy]\n#!include Nodes.conf\n").unwrap();
        let alias = fixture.0.join("Alias.conf");
        std::os::unix::fs::symlink(&nodes, &alias).unwrap();
        assert!(
            plan_cached_file_entry_rename(&cache, None, &rename_request(&root, &alias))
                .await
                .is_err()
        );
    }
    assert_eq!(
        fs::read_to_string(&nodes).unwrap(),
        "[Proxy]\r\nOld = direct # keep\r\n"
    );
    let folder = fixture.0.join("profiles");
    fs::create_dir(&folder).unwrap();
    let confined_root = folder.join("Example.conf");
    fs::write(&confined_root, "[Proxy]\n#!include ../Nodes.conf\n").unwrap();
    assert!(
        plan_cached_file_entry_rename(&cache, None, &rename_request(&confined_root, &nodes))
            .await
            .is_err()
    );
    fs::create_dir_all(&cache).unwrap();
    let protected = cache.join("Owned.conf");
    fs::write(&protected, "[Proxy]\r\nOld = direct # keep\r\n").unwrap();
    fs::write(&root, "[Proxy]\n#!include cache/Owned.conf\n").unwrap();
    assert!(
        plan_cached_file_entry_rename(&cache, None, &rename_request(&root, &protected))
            .await
            .is_err()
    );
    assert_eq!(
        fs::read_to_string(&protected).unwrap(),
        "[Proxy]\r\nOld = direct # keep\r\n"
    );
}

#[tokio::test]
async fn cached_keystore_rename_updates_local_and_rejects_readonly_cert_references() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let cache = fixture.0.join("cache");
    let url = "https://profiles.example.test/readonly";
    let source = format!(
        "[Keystore]\nKey = type=p12, base64=bW9jaw==, password=mock-pass\n[Proxy]\nLocal = https, tls.example.test, 443, client-cert=Key\n#!include {url}\n"
    );
    fs::write(&root, &source).unwrap();
    let request = CachedEntryRenameRequest {
        expected_raw_line: "Key = type=p12, base64=bW9jaw==, password=mock-pass\n".into(),
        keystore: true,
        ..rename_request(&root, &root)
    };
    fixture.cache(&cache, url, "[Proxy]\nRemote = direct\n");
    let plan = plan_cached_file_entry_rename(&cache, None, &request)
        .await
        .unwrap();
    assert_eq!(plan["declarations_changed"], 1);
    assert_eq!(plan["references_changed"], 1);
    fixture.cache(
        &cache,
        url,
        "[Proxy]\nRemote = https, remote.example.test, 443, client-cert=Key\n",
    );
    assert!(
        plan_cached_file_entry_rename(&cache, None, &request)
            .await
            .is_err()
    );
    assert_eq!(fs::read_to_string(&root).unwrap(), source);
}

#[tokio::test]
async fn cached_entry_edits_bind_installed_modules_and_cache_generation() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let cache = fixture.0.join("cache");
    let url = "https://profiles.example.test/readonly";
    let source = format!("[Proxy]\r\nOld = direct # keep\r\n#!include {url}\r\n");
    fs::write(&root, &source).unwrap();
    let generation = cache.join("remote-generations/g-00000000000000000000000000000001");
    fixture.cache(&generation, url, "[Proxy]\nRemote = reject\n");
    fs::write(generation.join("generation.lock"), "").unwrap();
    fs::write(
        cache.join("remote-cache.json"),
        r#"{"schema_version":1,"generation":"g-00000000000000000000000000000001"}"#,
    )
    .unwrap();
    let modules = fixture.0.join("modules");
    let catalog = crate::runtime::modules::ModuleCatalog::at(&modules);
    catalog
        .install(
            "Mock",
            "https://modules.example.test/mock",
            b"#!name=Mock\n[General]\nloglevel = verbose\n",
        )
        .unwrap();
    let mut request = rename_request(&root, &root);
    let mut deletion = delete_request(&root, &root);
    let plan = plan_cached_file_entry_rename(&cache, Some(&modules), &request)
        .await
        .unwrap();
    assert_eq!(plan["external_references"], true);
    request.expected_binding = Some(plan["namespace_binding"].as_str().unwrap().into());
    let plan = plan_cached_file_policy_delete(&cache, Some(&modules), &deletion)
        .await
        .unwrap();
    assert_eq!(plan["external_references"], true);
    deletion.expected_binding = Some(plan["namespace_binding"].as_str().unwrap().into());
    catalog.set_enabled("Mock", false).unwrap();
    assert!(
        plan_cached_file_policy_delete(&cache, Some(&modules), &deletion)
            .await
            .is_err()
    );
    assert!(
        plan_cached_file_entry_rename(&cache, Some(&modules), &request)
            .await
            .is_err()
    );
    request.expected_binding = None;
    deletion.expected_binding = None;
    let current = plan_cached_file_policy_delete(&cache, Some(&modules), &deletion)
        .await
        .unwrap();
    deletion.expected_binding = Some(current["namespace_binding"].as_str().unwrap().into());
    let current = plan_cached_file_entry_rename(&cache, Some(&modules), &request)
        .await
        .unwrap();
    request.expected_binding = Some(current["namespace_binding"].as_str().unwrap().into());
    let successor = cache.join("remote-generations/g-00000000000000000000000000000002");
    fixture.cache(&successor, url, "[Proxy]\nRemote = reject\n");
    fs::write(successor.join("generation.lock"), "").unwrap();
    fs::write(
        cache.join("remote-cache.json"),
        r#"{"schema_version":1,"generation":"g-00000000000000000000000000000002"}"#,
    )
    .unwrap();
    assert!(
        plan_cached_file_policy_delete(&cache, Some(&modules), &deletion)
            .await
            .is_err()
    );
    assert!(
        plan_cached_file_entry_rename(&cache, Some(&modules), &request)
            .await
            .is_err()
    );
    assert_eq!(fs::read_to_string(&root).unwrap(), source);
}

#[tokio::test]
async fn external_local_members_resolve_remote_names_before_same_named_files() {
    use crate::{
        DomainSetReadRequest, NestedRuleResourceEditRequest, NestedRuleResourceReadRequest,
    };
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let local = fixture.0.join("Outer.list");
    let shadow = fixture.0.join("RemoteNamed");
    let cache = fixture.0.join("cache");
    std::fs::create_dir_all(cache.join("include")).unwrap();
    let url = "http://127.0.0.1:9/include";
    std::fs::write(&root, format!("[Rule]\nRULE-SET,Outer.list,DIRECT\nFINAL,DIRECT\n[Ruleset RemoteNamed]\n#!include {url}\n")).unwrap();
    let original = "# retained\r\nRULE-SET,RemoteNamed\r\n";
    std::fs::write(&local, original).unwrap();
    std::fs::write(&shadow, "invalid-shadow\n").unwrap();
    std::fs::write(
        remote_cache::cache_file(&cache, "include", url),
        "[Ruleset RemoteNamed]\nDOMAIN,remote.example.test\n",
    )
    .unwrap();
    let navigation = NestedRuleResourceReadRequest {
        declaration: DomainSetReadRequest {
            path: root,
            source_path: fixture.0.join("Example.conf"),
            section: "Rule".into(),
            arg: None,
            line: 2,
            expected_raw_line: "RULE-SET,Outer.list,DIRECT\n".into(),
            installed_dir: None,
        },
        selections: Vec::new(),
        refresh: false,
    };
    assert!(crate::read_rule_resource(navigation.declaration.clone()).is_err());
    let document = read_cached_editable_rule_resource(&cache, None, None, &navigation)
        .await
        .unwrap();
    assert_eq!(document["document"]["read_only"], false);
    let binding = document["namespace_binding"].as_str().unwrap();
    let mut request = NestedRuleResourceEditRequest {
        navigation,
        expected_resource_path: local.canonicalize().unwrap(),
        expected_binding: document["document"]["binding"].as_str().unwrap().into(),
        content: format!("{original}DOMAIN,added.example.test\r\n"),
    };
    let plan = plan_cached_rule_resource_edit(&cache, None, binding, &request)
        .await
        .unwrap();
    assert_eq!(
        plan["documents"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["source"] != d["original"])
            .count(),
        1
    );
    request.content = "RULE-SET,Missing\n".into();
    assert!(
        plan_cached_rule_resource_edit(&cache, None, binding, &request)
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_to_string(local).unwrap(), original);
    assert_eq!(std::fs::read_to_string(shadow).unwrap(), "invalid-shadow\n");
}
