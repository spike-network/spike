use super::*;

#[tokio::test]
async fn section_graph_preparation_binds_conditional_local_sources_without_publication() {
    let fixture = Fixture::new();
    let nested = fixture.root.join("Nested");
    std::fs::create_dir(&nested).unwrap();
    let leaf = nested.join("Leaf.conf");
    let source = "[Proxy]\n#!include Original.conf,Original.conf #!MACOS-ONLY\n[Rule]\nFINAL,One\n";
    let upstream = "[Proxy]\n#!include Nested/Leaf.conf //!REQUIREMENT CORE_VERSION<0\n[Host]\n#!include Missing.conf\n";
    std::fs::write(&fixture.path, source).unwrap();
    std::fs::write(&fixture.upstream, upstream).unwrap();
    std::fs::write(&leaf, "[Proxy]\nOne = direct\n").unwrap();
    let section = LinkedProfileSection {
        name: "Proxy".into(),
        arg: None,
    };
    let prepared =
        prepare_cached_profile_section_graph(&fixture.path, &fixture.cache, None, &section, None)
            .await
            .unwrap();
    let graph = prepared.graph();
    assert_eq!(graph.new_documents.len(), 2);
    let mut sources = HashMap::from([(graph.root.path.clone(), graph.root.source.clone())]);
    for document in &graph.new_documents {
        assert_eq!(document.path.extension().unwrap(), "dconf");
        assert!(!document.path.exists());
        assert_eq!(document.path.parent(), fixture.path.parent());
        sources.insert(document.path.clone(), document.source.clone());
    }
    let candidate = profile::parse_planned_profile(
        &fixture.path,
        &ParseOptions::default(),
        sources,
        HashMap::new(),
    )
    .unwrap();
    assert_eq!(candidate.sections[0].entries.len(), 2);
    assert_eq!(candidate.include_requirements.len(), 3);
    assert!(
        graph
            .root
            .source
            .contains("#!MACOS-ONLY\n[Rule]\nFINAL,One\n")
    );
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
    assert_eq!(
        std::fs::read_to_string(&fixture.upstream).unwrap(),
        upstream
    );
    verify_cached_profile_section_graph_sources(&prepared)
        .await
        .unwrap();
    std::fs::write(&leaf, "[Proxy]\nOne = reject\n").unwrap();
    assert!(
        verify_cached_profile_section_graph_sources(&prepared)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn section_graph_preparation_resolves_offline_remote_children_and_rejects_changes() {
    let fixture = Fixture::new();
    let child_url = "https://sources.example.test/folder/child";
    let leaf_url = "https://sources.example.test/folder/leaf";
    let source = format!("[Proxy]\n#!include {child_url} #!MACOS-ONLY\n[Rule]\nFINAL,One\n");
    std::fs::write(&fixture.path, &source).unwrap();
    let child = remote_cache::cache_file(&fixture.cache, "include", child_url);
    let leaf = remote_cache::cache_file(&fixture.cache, "include", leaf_url);
    std::fs::create_dir_all(child.parent().unwrap()).unwrap();
    std::fs::write(
        &child,
        "[Proxy]\n#!include leaf //!REQUIREMENT CORE_VERSION<0\n",
    )
    .unwrap();
    std::fs::write(&leaf, "[Proxy]\nOne = direct\n").unwrap();
    let section = LinkedProfileSection {
        name: "Proxy".into(),
        arg: None,
    };
    let prepared =
        prepare_cached_profile_section_graph(&fixture.path, &fixture.cache, None, &section, None)
            .await
            .unwrap();
    assert_eq!(prepared.graph().new_documents.len(), 2);
    assert!(
        prepared
            .graph()
            .new_documents
            .iter()
            .any(|document| document.origin == Path::new(leaf_url))
    );
    assert!(!prepared.graph().root.source.contains(child_url));
    verify_cached_profile_section_graph_sources(&prepared)
        .await
        .unwrap();
    std::fs::write(&leaf, "[Proxy]\nOne = direct\n# changed remote source\n").unwrap();
    assert!(
        verify_cached_profile_section_graph_sources(&prepared)
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
    assert!(
        prepared
            .graph()
            .new_documents
            .iter()
            .all(|document| !document.path.exists())
    );
    std::fs::write(&leaf, "[Proxy]\nOne = direct\n").unwrap();
    verify_cached_profile_section_graph_sources(&prepared)
        .await
        .unwrap();
    let next = crate::runtime::provider::cache_generation::CacheGeneration::begin(&fixture.cache)
        .await
        .unwrap();
    next.prepare_commit().unwrap();
    next.commit().unwrap();
    assert!(
        verify_cached_profile_section_graph_sources(&prepared)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn unlink_ignores_conditions_in_sources_loaded_for_other_sections() {
    let fixture = Fixture::new();
    let other = fixture.root.join("Other.conf");
    let source =
        "[General]\n#!include Other.conf\n[Proxy]\n#!include Original.conf\n[Rule]\nFINAL,One\n";
    let other_source =
        "[General]\nloglevel=warning\n[Proxy]\n#!include missing.conf #!MACOS-ONLY\n";
    std::fs::write(&fixture.path, source).unwrap();
    std::fs::write(&other, other_source).unwrap();
    let plan = fixture.plan("Proxy").await;
    assert!(plan.document.source.contains("#!include Other.conf"));
    assert!(!plan.document.source.contains("#!include Original.conf"));
    assert!(plan.document.source.contains("One = direct #!MACOS-ONLY"));
    verify_cached_profile_unlink(&plan, None).await.unwrap();
    let identity = fixture.publish(&plan);
    verify_cached_profile_unlink(&plan, Some(identity))
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&other).unwrap(), other_source);
}

#[tokio::test]
async fn managed_copy_materializes_bound_layers_and_seed_without_publishing() {
    let fixture = Fixture::new();
    let sub = fixture.root.join("sub");
    std::fs::create_dir(&sub).unwrap();
    let child = sub.join("Child.conf");
    let leaf = sub.join("Leaf.conf");
    let resource = sub.join("nested.rules");
    let root_source = "#!MANAGED-CONFIG https://profiles.example.test/managed\r\n#!REQUIREMENT mock-condition\r\n[General]\r\nloglevel = info\r\n[Proxy]\r\n#!include sub/Child.conf\r\n[Rule]\r\n#!include sub/Child.conf\r\n";
    let child_source = "[Proxy]\r\n#!include Leaf.conf\r\n[Rule]\r\nRULE-SET,nested.rules,DIRECT # preserved\r\nFINAL,One\r\n";
    let leaf_source = "[Proxy]\r\n# annotation\r\nOne = direct #!MACOS-ONLY\r\n";
    for (path, text) in [
        (&fixture.path, root_source),
        (&child, child_source),
        (&leaf, leaf_source),
        (&resource, "DOMAIN,nested.example.test\n"),
    ] {
        std::fs::write(path, text).unwrap();
    }
    let checked = preview::validate_cached_document(&fixture.path, &fixture.cache, None, None)
        .await
        .unwrap();
    assert_eq!(checked["valid"], true);
    let binding = checked["binding"].as_str().unwrap();
    let selected = [LinkedProfileSection {
        name: "Proxy".into(),
        arg: None,
    }];
    let editable = [LinkedProfileSection {
        name: "Rule".into(),
        arg: None,
    }];
    let plan = plan_cached_managed_linked_copy(
        &fixture.path,
        &fixture.cache,
        None,
        &selected,
        &editable,
        binding,
    )
    .await
    .unwrap();
    assert!(
        plan.source()
            .contains("[Proxy]\r\n#!include https://profiles.example.test/managed\r\n")
    );
    assert!(
        plan.source()
            .contains("RULE-SET,sub/nested.rules,DIRECT # preserved\r\n")
    );
    assert!(plan.source().contains("#!REQUIREMENT mock-condition\r\n"));
    assert!(!plan.source().contains("MANAGED-CONFIG"));
    assert!(!plan.source().contains("Child.conf"));
    assert!(!plan.upstream_seed().contains("#!include"));
    assert!(
        plan.upstream_seed()
            .contains("One = direct #!MACOS-ONLY\r\n")
    );
    assert!(plan.upstream_seed().contains("# annotation\r\n"));
    verify_cached_managed_linked_copy(&plan).await.unwrap();
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), root_source);
    assert_eq!(std::fs::read_to_string(&child).unwrap(), child_source);
    assert_eq!(std::fs::read_to_string(&leaf).unwrap(), leaf_source);
    assert!(std::fs::read_dir(&fixture.cache).unwrap().next().is_none());
    std::fs::write(&leaf, format!("{leaf_source}# external\r\n")).unwrap();
    assert!(verify_cached_managed_linked_copy(&plan).await.is_err());
    std::fs::write(&leaf, leaf_source).unwrap();
    let checked = preview::validate_cached_document(&fixture.path, &fixture.cache, None, None)
        .await
        .unwrap();
    let plan = plan_cached_managed_linked_copy(
        &fixture.path,
        &fixture.cache,
        None,
        &selected,
        &editable,
        checked["binding"].as_str().unwrap(),
    )
    .await
    .unwrap();
    let replacement = sub.join("Replacement.conf");
    std::fs::write(&replacement, leaf_source).unwrap();
    std::fs::rename(&replacement, &leaf).unwrap();
    assert!(verify_cached_managed_linked_copy(&plan).await.is_err());
    let checked = preview::validate_cached_document(&fixture.path, &fixture.cache, None, None)
        .await
        .unwrap();
    let plan = plan_cached_managed_linked_copy(
        &fixture.path,
        &fixture.cache,
        None,
        &selected,
        &editable,
        checked["binding"].as_str().unwrap(),
    )
    .await
    .unwrap();
    std::fs::write(&resource, "DOMAIN,changed.example.test\n").unwrap();
    assert!(verify_cached_managed_linked_copy(&plan).await.is_err());
}

#[tokio::test]
async fn managed_copy_keeps_modules_external_and_rejects_invalid_selections() {
    let fixture = Fixture::new();
    let source = "#!MANAGED-CONFIG https://profiles.example.test/managed\n[General]\nloglevel = info\n[Proxy]\n#!include Original.conf\n[Rule]\nFINAL,One\n";
    std::fs::write(&fixture.path, source).unwrap();
    let modules = fixture.root.join("modules");
    let catalog = crate::runtime::modules::ModuleCatalog::at(&modules);
    catalog
        .install(
            "Mock",
            "https://modules.example.test/mock",
            b"#!name=Mock\n[General]\nloglevel = debug\n",
        )
        .unwrap();
    let checked =
        preview::validate_cached_document(&fixture.path, &fixture.cache, Some(&modules), None)
            .await
            .unwrap();
    let binding = checked["binding"].as_str().unwrap();
    let selected = [LinkedProfileSection {
        name: "Proxy".into(),
        arg: None,
    }];
    let editable = [LinkedProfileSection {
        name: "General".into(),
        arg: None,
    }];
    let plan = plan_cached_managed_linked_copy(
        &fixture.path,
        &fixture.cache,
        Some(&modules),
        &selected,
        &editable,
        binding,
    )
    .await
    .unwrap();
    assert!(plan.source().contains("loglevel = info"));
    assert!(!plan.upstream_seed().contains("loglevel = debug"));
    assert!(
        plan_cached_managed_linked_copy(
            &fixture.path,
            &fixture.cache,
            Some(&modules),
            &editable,
            &editable,
            binding
        )
        .await
        .is_err()
    );
    assert!(
        plan_cached_managed_linked_copy(
            &fixture.path,
            &fixture.cache,
            Some(&modules),
            &[],
            &[],
            binding
        )
        .await
        .is_err()
    );
    assert!(
        plan_cached_managed_linked_copy(
            &fixture.path,
            &fixture.cache,
            Some(&modules),
            &[LinkedProfileSection {
                name: "Missing".into(),
                arg: None
            }],
            &editable,
            binding
        )
        .await
        .is_err()
    );
    catalog
        .install(
            "Mock",
            "https://modules.example.test/mock",
            b"#!name=Mock\n[General]\nloglevel = warning\n",
        )
        .unwrap();
    assert!(verify_cached_managed_linked_copy(&plan).await.is_err());
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
}

#[tokio::test]
async fn managed_copy_uses_complete_offline_remote_sources_and_rejects_cache_changes() {
    let fixture = Fixture::new();
    let child_url = "https://sources.example.test/folder/child";
    let leaf_url = "https://sources.example.test/folder/leaf";
    let source = format!(
        "#!MANAGED-CONFIG https://profiles.example.test/managed\n[General]\nloglevel = info\n[Proxy]\n#!include {child_url}\n[Rule]\nFINAL,One\n"
    );
    std::fs::write(&fixture.path, &source).unwrap();
    let child = remote_cache::cache_file(&fixture.cache, "include", child_url);
    let leaf = remote_cache::cache_file(&fixture.cache, "include", leaf_url);
    std::fs::create_dir_all(child.parent().unwrap()).unwrap();
    std::fs::write(&child, "[Proxy]\n#!include leaf\n").unwrap();
    let leaf_source = "[Proxy]\n# offline source\nOne = direct\n";
    std::fs::write(&leaf, leaf_source).unwrap();
    let checked = preview::validate_cached_document(&fixture.path, &fixture.cache, None, None)
        .await
        .unwrap();
    assert_eq!(checked["valid"], true);
    let selected = [LinkedProfileSection {
        name: "Rule".into(),
        arg: None,
    }];
    let editable = [LinkedProfileSection {
        name: "Proxy".into(),
        arg: None,
    }];
    let plan = plan_cached_managed_linked_copy(
        &fixture.path,
        &fixture.cache,
        None,
        &selected,
        &editable,
        checked["binding"].as_str().unwrap(),
    )
    .await
    .unwrap();
    assert!(plan.source().contains("# offline source\nOne = direct\n"));
    assert!(!plan.source().contains(child_url));
    verify_cached_managed_linked_copy(&plan).await.unwrap();
    assert_eq!(std::fs::read_to_string(&leaf).unwrap(), leaf_source);
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
    std::fs::write(&leaf, format!("{leaf_source}# changed\n")).unwrap();
    assert!(verify_cached_managed_linked_copy(&plan).await.is_err());
    std::fs::remove_file(&leaf).unwrap();
    assert!(
        preview::validate_cached_document(&fixture.path, &fixture.cache, None, None)
            .await
            .is_err()
    );
    assert!(
        plan_cached_managed_linked_copy(
            &fixture.path,
            &fixture.cache,
            None,
            &selected,
            &editable,
            &plan.binding
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn managed_graph_preparation_separates_editable_sources_from_upstream_seed() {
    let fixture = Fixture::new();
    let root_source = "#!MANAGED-CONFIG https://profiles.example.test/managed\r\n[General]\r\n#!include Original.conf #!IOS-ONLY\r\n[Proxy]\r\n#!include Original.conf #!MACOS-ONLY\r\n[Rule]\r\nFINAL,One\r\n";
    let child_source = "[General]\r\n#!include Leaf.conf #!MACOS-ONLY\r\n[Proxy]\r\n#!include Leaf.conf #!IOS-ONLY\r\n";
    let leaf = fixture.root.join("Leaf.conf");
    let leaf_source = "[General]\r\nloglevel = info #!TVOS-ONLY\r\n[Proxy]\r\nOne = direct\r\n";
    std::fs::write(&fixture.path, root_source).unwrap();
    std::fs::write(&fixture.upstream, child_source).unwrap();
    std::fs::write(&leaf, leaf_source).unwrap();
    let checked = preview::validate_cached_document(&fixture.path, &fixture.cache, None, None)
        .await
        .unwrap();
    assert_eq!(checked["valid"], true);
    for selected in [
        vec![],
        vec![LinkedProfileSection {
            name: "Proxy".into(),
            arg: None,
        }],
    ] {
        let request = CachedManagedLinkedCopyRequest {
            path: fixture.path.clone(),
            cache_dir: fixture.cache.clone(),
            installed_dir: None,
            sections: selected,
            editable_sections: vec![LinkedProfileSection {
                name: "General".into(),
                arg: None,
            }],
            expected_binding: checked["binding"].as_str().unwrap().into(),
        };
        let plan = prepare_cached_managed_profile_graph(&request, &fixture.root.join("Copy.conf"))
            .await
            .unwrap();
        assert!(plan.source().contains("#!IOS-ONLY\r\n"));
        assert!(!plan.source().contains("MANAGED-CONFIG"));
        assert!(plan.upstream_seed().contains("#!IOS-ONLY\r\n"));
        assert!(plan.upstream_seed().contains("#!MACOS-ONLY\r\n"));
        assert_eq!(plan.seed_documents().len(), 4);
        assert_eq!(
            plan.creations().len(),
            if request.sections.is_empty() { 4 } else { 2 }
        );
        for document in plan.creations() {
            assert!(!document.path.exists());
            let name = document.path.file_name().unwrap().to_str().unwrap();
            assert!(!plan.upstream_seed().contains(name));
            assert!(
                plan.seed_documents()
                    .iter()
                    .all(|seed| !seed.source.contains(name))
            );
        }
        verify_cached_managed_profile_graph(&plan).await.unwrap();
        verify_managed_graph_publication(&plan).await;
        std::fs::write(&leaf, leaf_source.replace("info", "debug")).unwrap();
        assert!(verify_cached_managed_profile_graph(&plan).await.is_err());
        std::fs::write(&leaf, leaf_source).unwrap();
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), root_source);
        assert!(std::fs::read_dir(&fixture.cache).unwrap().next().is_none());
    }
    // The public unlink path still refuses managed originals.
    assert!(
        prepare_cached_profile_section_graph(
            &fixture.path,
            &fixture.cache,
            None,
            &LinkedProfileSection {
                name: "General".into(),
                arg: None
            },
            Some(checked["binding"].as_str().unwrap())
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn managed_graph_preparation_keeps_offline_remote_seed_sources_bound() {
    let fixture = Fixture::new();
    let url = "https://sources.example.test/folder/child";
    let leaf_url = "https://sources.example.test/folder/leaf";
    let source = format!(
        "#!MANAGED-CONFIG https://profiles.example.test/managed\n[General]\nloglevel = info\n[Proxy]\n#!include {url} #!MACOS-ONLY\n[Rule]\nFINAL,One\n"
    );
    std::fs::write(&fixture.path, &source).unwrap();
    let child = remote_cache::cache_file(&fixture.cache, "include", url);
    let leaf = remote_cache::cache_file(&fixture.cache, "include", leaf_url);
    std::fs::create_dir_all(child.parent().unwrap()).unwrap();
    let child_source = "[Proxy]\n#!include leaf #!IOS-ONLY\n";
    let leaf_source = "[Proxy]\nOne = direct #!TVOS-ONLY\n";
    std::fs::write(&child, child_source).unwrap();
    std::fs::write(&leaf, leaf_source).unwrap();
    let checked = preview::validate_cached_document(&fixture.path, &fixture.cache, None, None)
        .await
        .unwrap();
    assert_eq!(checked["valid"], true);
    let request = CachedManagedLinkedCopyRequest {
        path: fixture.path.clone(),
        cache_dir: fixture.cache.clone(),
        installed_dir: None,
        sections: vec![LinkedProfileSection {
            name: "Proxy".into(),
            arg: None,
        }],
        editable_sections: vec![LinkedProfileSection {
            name: "General".into(),
            arg: None,
        }],
        expected_binding: checked["binding"].as_str().unwrap().into(),
    };
    let plan = prepare_cached_managed_profile_graph(&request, &fixture.root.join("Copy.conf"))
        .await
        .unwrap();
    assert!(plan.creations().is_empty());
    assert_eq!(plan.seed_documents().len(), 2);
    assert!(
        plan.source()
            .contains("#!include https://profiles.example.test/managed\n")
    );
    assert!(
        plan.seed_documents()
            .iter()
            .any(|document| document.source.contains("#!IOS-ONLY"))
    );
    assert!(
        plan.seed_documents()
            .iter()
            .any(|document| document.source.contains("#!TVOS-ONLY"))
    );
    verify_cached_managed_profile_graph(&plan).await.unwrap();
    verify_managed_graph_publication(&plan).await;
    assert_eq!(std::fs::read_to_string(&child).unwrap(), child_source);
    assert_eq!(std::fs::read_to_string(&leaf).unwrap(), leaf_source);
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
    for document in plan.seed_documents() {
        assert!(
            !remote_cache::cache_file(&fixture.cache, "include", &document.path.to_string_lossy())
                .exists()
        );
    }
    std::fs::write(&leaf, leaf_source.replace("direct", "reject")).unwrap();
    assert!(verify_cached_managed_profile_graph(&plan).await.is_err());
}

async fn verify_managed_graph_publication(plan: &CachedManagedProfileGraphPreparation) {
    use crate::profile_source_edit::{ProfileSourceEditPhase, PublishedProfileSource};
    use std::io::Write;
    let mut receipts = Vec::new();
    for (path, source) in plan
        .creations()
        .iter()
        .map(|document| (document.path.as_path(), document.source.as_str()))
        .chain(std::iter::once((plan.target(), plan.source())))
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .unwrap();
        file.write_all(source.as_bytes()).unwrap();
        receipts.push(PublishedProfileSource {
            path: path.into(),
            identity: spike_fs::identity::file_identity(&file).unwrap().unwrap(),
        });
    }
    assert!(verify_cached_managed_profile_graph(plan).await.is_err());
    assert!(
        verify_cached_managed_profile_graph_phase(
            plan,
            ProfileSourceEditPhase::Published(&receipts[..receipts.len() - 1])
        )
        .await
        .is_err()
    );
    verify_cached_managed_profile_graph_phase(plan, ProfileSourceEditPhase::Published(&receipts))
        .await
        .unwrap();
    let path = &receipts[0].path;
    let source = std::fs::read(path).unwrap();
    let replacement = plan
        .target()
        .parent()
        .unwrap()
        .join("ExternalReplacement.tmp");
    std::fs::write(&replacement, &source).unwrap();
    std::fs::rename(&replacement, path).unwrap();
    assert!(
        verify_cached_managed_profile_graph_phase(
            plan,
            ProfileSourceEditPhase::Published(&receipts)
        )
        .await
        .is_err()
    );
    assert_eq!(std::fs::read(path).unwrap(), source);
    for receipt in receipts.iter().skip(1) {
        std::fs::remove_file(&receipt.path).unwrap();
    }
    assert!(
        verify_cached_managed_profile_graph_phase(plan, ProfileSourceEditPhase::Restored(&[]))
            .await
            .is_err()
    );
    std::fs::remove_file(path).unwrap();
    verify_cached_managed_profile_graph_phase(plan, ProfileSourceEditPhase::Restored(&[]))
        .await
        .unwrap();
}

#[tokio::test]
async fn managed_copy_rejects_conditional_includes_and_nonmanaged_originals() {
    let fixture = Fixture::new();
    let editable = [LinkedProfileSection {
        name: "General".into(),
        arg: None,
    }];
    for source in [
        "#!MANAGED-CONFIG https://profiles.example.test/managed\n[Proxy]\n#!include Original.conf #!MACOS-ONLY\n[Rule]\nFINAL,One\n",
        "[Proxy]\n#!include Original.conf\n[Rule]\nFINAL,One\n",
    ] {
        std::fs::write(&fixture.path, source).unwrap();
        let checked = preview::validate_cached_document(&fixture.path, &fixture.cache, None, None)
            .await
            .unwrap();
        assert_eq!(checked["valid"], true);
        let binding = checked["binding"].as_str().unwrap();
        assert!(
            plan_cached_managed_linked_copy(
                &fixture.path,
                &fixture.cache,
                None,
                &[],
                &editable,
                binding
            )
            .await
            .is_err()
        );
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
    }
    assert!(std::fs::read_dir(&fixture.cache).unwrap().next().is_none());
}

#[tokio::test]
async fn linked_copy_keeps_conditional_synchronized_sections_bound_to_original() {
    for independent_include in [false, true] {
        let fixture = Fixture::new();
        let general = if independent_include {
            "[General]\r\n#!include Original.conf\r\n"
        } else {
            "[General]\r\nloglevel = info\r\n"
        };
        let source = format!(
            "{general}[Proxy]\r\n#!include Original.conf #!MACOS-ONLY\r\n[Rule]\r\nFINAL,One\r\n"
        );
        let upstream = "[General]\r\nloglevel = info\r\n[Proxy]\r\nOne = direct\r\n";
        std::fs::write(&fixture.path, &source).unwrap();
        std::fs::write(&fixture.upstream, upstream).unwrap();
        let checked = preview::validate_cached_document(&fixture.path, &fixture.cache, None, None)
            .await
            .unwrap();
        assert_eq!(checked["valid"], true);
        let binding = checked["binding"].as_str().unwrap();
        let selected = [LinkedProfileSection {
            name: "Proxy".into(),
            arg: None,
        }];
        let prepared =
            prepare_cached_linked_copy(&fixture.path, &fixture.cache, None, &selected, binding)
                .await
                .unwrap();
        let candidate = prepared["source"].as_str().unwrap();
        assert!(candidate.contains("[Proxy]\r\n#!include Linked.conf\r\n"));
        assert!(candidate.contains("loglevel = info\r\n"));
        assert!(!candidate.contains("Original.conf"));
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
        assert_eq!(
            std::fs::read_to_string(&fixture.upstream).unwrap(),
            upstream
        );
        assert!(!fixture.root.join("Copy.conf").exists());
        assert!(
            prepare_cached_linked_copy(&fixture.path, &fixture.cache, None, &[], binding)
                .await
                .is_err(),
            "Independent conditional sections must not be flattened"
        );
        let copy = fixture.root.join("Copy.conf");
        std::fs::write(&copy, candidate).unwrap();
        std::fs::write(
            &fixture.upstream,
            "[General]\r\nloglevel = warning\r\n[Proxy]\r\nOne = reject\r\n",
        )
        .unwrap();
        let parsed = profile::parse_file(&copy, &ParseOptions::default()).unwrap();
        let proxy = parsed
            .sections
            .iter()
            .find(|section| section.name == "Proxy")
            .unwrap();
        assert!(
            matches!(&proxy.entries[0], profile::Entry::Named { name, body, .. } if name == "One" && body == "reject")
        );
        let general = parsed
            .sections
            .iter()
            .find(|section| section.name == "General")
            .unwrap();
        assert!(
            matches!(&general.entries[0], profile::Entry::KeyValue { value, .. } if value == "info")
        );
        assert!(
            prepare_cached_linked_copy(&fixture.path, &fixture.cache, None, &selected, binding)
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn materialization_combines_detached_sections_and_guards_deep_sources() {
    let fixture = Fixture::new();
    let sub = fixture.root.join("sub");
    std::fs::create_dir(&sub).unwrap();
    let upstream = sub.join("Original.conf");
    let leaf = sub.join("Leaf.conf");
    let resources = sub.join("nested.rules");
    let root_source = "[General]\r\nloglevel=info # independent\r\n[Proxy]\r\n#!include sub/Original.conf\r\n[Rule]\r\n#!include sub/Original.conf\r\n";
    let upstream_source = "[Proxy]\r\n#!include Leaf.conf\r\n[Rule]\r\nRULE-SET,nested.rules,DIRECT # resource\r\nFINAL,One\r\n";
    let leaf_source = "[Proxy]\r\n# retained\r\nOne = direct #!MACOS-ONLY\r\n";
    std::fs::write(&fixture.path, root_source).unwrap();
    std::fs::write(&upstream, upstream_source).unwrap();
    std::fs::write(&leaf, leaf_source).unwrap();
    std::fs::write(&resources, "DOMAIN,nested.example.test\n").unwrap();
    let plan = plan_cached_profile_materialization(&fixture.path, &fixture.cache, None, None)
        .await
        .unwrap();
    assert!(!plan.source().contains("#!include"));
    assert!(plan.source().contains("One = direct #!MACOS-ONLY\r\n"));
    assert!(plan.source().contains("# retained\r\n"));
    assert!(plan.source().contains("RULE-SET,sub/nested.rules,DIRECT"));
    assert!(plan.source().contains("loglevel=info # independent\r\n"));
    verify_cached_profile_materialization(&plan).await.unwrap();
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), root_source);
    assert_eq!(std::fs::read_to_string(&upstream).unwrap(), upstream_source);
    assert_eq!(std::fs::read_to_string(&leaf).unwrap(), leaf_source);
    std::fs::write(&leaf, format!("{leaf_source}# external edit\r\n")).unwrap();
    assert!(verify_cached_profile_materialization(&plan).await.is_err());
    std::fs::write(&leaf, leaf_source).unwrap();
    let rebound = plan_cached_profile_materialization(&fixture.path, &fixture.cache, None, None)
        .await
        .unwrap();
    let replacement = sub.join("Replacement.conf");
    std::fs::write(&replacement, leaf_source).unwrap();
    std::fs::rename(&replacement, &leaf).unwrap();
    assert!(
        verify_cached_profile_materialization(&rebound)
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_to_string(&leaf).unwrap(), leaf_source);
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), root_source);
}

#[tokio::test]
async fn materialization_keeps_installed_module_overrides_external_and_bound() {
    let fixture = Fixture::new();
    std::fs::write(
        &fixture.path,
        "[General]\n#!include Original.conf\n[Proxy]\n#!include Original.conf\n[Rule]\nFINAL,One\n",
    )
    .unwrap();
    std::fs::write(
        &fixture.upstream,
        "[General]\nloglevel = info\n[Proxy]\nOne = direct\n",
    )
    .unwrap();
    let modules = fixture.root.join("modules");
    let catalog = crate::runtime::modules::ModuleCatalog::at(&modules);
    catalog
        .install(
            "Mock",
            "https://modules.example.test/mock",
            b"#!name=Mock\n[General]\nloglevel = debug\n",
        )
        .unwrap();
    let plan =
        plan_cached_profile_materialization(&fixture.path, &fixture.cache, Some(&modules), None)
            .await
            .unwrap();
    assert!(plan.source().contains("loglevel = info"));
    assert!(!plan.source().contains("loglevel = debug"));
    assert!(plan.source().contains("One = direct"));
    verify_cached_profile_materialization(&plan).await.unwrap();
    catalog
        .install(
            "Mock",
            "https://modules.example.test/mock",
            b"#!name=Mock\n[General]\nloglevel = warning\n",
        )
        .unwrap();
    assert!(verify_cached_profile_materialization(&plan).await.is_err());
}

#[tokio::test]
async fn materialization_rejects_conditional_include_without_changing_sources() {
    let fixture = Fixture::new();
    let source = "[Proxy]\n#!include Original.conf #!MACOS-ONLY\n[Rule]\nFINAL,One\n";
    std::fs::write(&fixture.path, source).unwrap();
    let result =
        plan_cached_profile_materialization(&fixture.path, &fixture.cache, None, None).await;
    assert!(result.is_err());
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
}

#[tokio::test]
async fn cached_unlink_verifies_atomic_publication_and_keeps_original_untouched() {
    let fixture = Fixture::new();
    let original = std::fs::read(&fixture.upstream).unwrap();
    let plan = fixture.plan("Proxy").await;
    assert!(plan.document.source.contains("# source annotation"));
    assert!(plan.document.source.contains("#!MACOS-ONLY"));
    assert!(!plan.document.source.contains("#!include"));
    // The native client returns the complete envelope for verification.
    let plan: CachedProfileUnlinkPlan =
        serde_json::from_value(serde_json::to_value(&plan).unwrap()).unwrap();
    verify_cached_profile_unlink(&plan, None).await.unwrap();
    let identity = fixture.publish(&plan);
    verify_cached_profile_unlink(&plan, Some(identity))
        .await
        .unwrap();
    assert!(verify_cached_profile_unlink(&plan, None).await.is_err());
    assert!(
        verify_cached_profile_unlink(&plan, Some([0, 0]))
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&fixture.upstream).unwrap(), original);
}

#[tokio::test]
async fn detached_dependency_is_still_guarded_after_publication() {
    let fixture = Fixture::new();
    let plan = fixture.plan("Proxy").await;
    let identity = fixture.publish(&plan);
    std::fs::write(&fixture.upstream, "[Proxy]\nOne = reject\n").unwrap();
    assert!(
        verify_cached_profile_unlink(&plan, Some(identity))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn publication_verification_accepts_reload_generation_but_guards_old_sources() {
    use crate::runtime::provider::cache_generation::CacheGeneration;

    let fixture = Fixture::new();
    let initial = CacheGeneration::begin(&fixture.cache).await.unwrap();
    initial.prepare_commit().unwrap();
    initial.commit().unwrap();
    let plan = fixture.plan("Proxy").await;
    let identity = fixture.publish(&plan);
    let next = CacheGeneration::begin(&fixture.cache).await.unwrap();
    next.prepare_commit().unwrap();
    next.commit().unwrap();
    assert_ne!(plan.cache_generation, next.directory());
    assert!(
        verify_cached_profile_unlink(&plan, Some(identity))
            .await
            .is_err()
    );
    verify_cached_profile_unlink_publication(&plan, identity)
        .await
        .unwrap();
    std::fs::write(&fixture.upstream, "[Proxy]\nOne = reject\n").unwrap();
    assert!(
        verify_cached_profile_unlink_publication(&plan, identity)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn annotated_include_sites_are_not_silently_removed() {
    let fixture = Fixture::new();
    let nested = fixture.root.join("Nested.conf");
    std::fs::write(&nested, "[Proxy]\nOne = direct\n").unwrap();
    for annotation in ["# source note", "; source note", "// source note"] {
        std::fs::write(
            &fixture.upstream,
            format!("[Proxy]\n#!include Nested.conf {annotation}\n"),
        )
        .unwrap();
        let plan = plan_cached_profile_unlink(
            &fixture.path,
            &fixture.cache,
            None,
            &LinkedProfileSection {
                name: "Proxy".into(),
                arg: None,
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            plan.document
                .source
                .contains(&format!("{annotation}\nOne = direct"))
        );
        verify_cached_profile_unlink(&plan, None).await.unwrap();
        assert!(
            std::fs::read_to_string(&fixture.path)
                .unwrap()
                .contains("#!include")
        );
    }
}

#[tokio::test]
async fn local_rule_contents_and_new_fallback_shadow_are_guarded() {
    let fixture = Fixture::new();
    let nested = fixture.root.join("Nested");
    std::fs::create_dir(&nested).unwrap();
    std::fs::write(
        &fixture.path,
        "[Proxy]\nOne = direct\n[Rule]\n#!include Nested/Original.conf\nFINAL,One\n",
    )
    .unwrap();
    std::fs::write(
        nested.join("Original.conf"),
        "[Rule]\nRULE-SET,rules.list,One\n",
    )
    .unwrap();
    std::fs::write(nested.join("rules.list"), "RULE-SET,leaf.list\n").unwrap();
    let leaf = fixture.root.join("leaf.list");
    std::fs::write(&leaf, "DOMAIN,original.example.test\n").unwrap();
    let plan = fixture.plan("Rule").await;
    verify_cached_profile_unlink(&plan, None).await.unwrap();
    std::fs::write(&leaf, "DOMAIN,changed.example.test\n").unwrap();
    assert!(verify_cached_profile_unlink(&plan, None).await.is_err());
    std::fs::write(&leaf, "DOMAIN,original.example.test\n").unwrap();
    // Writing restores bytes but not every platform's metadata; make a new plan.
    let plan = fixture.plan("Rule").await;
    let identity = fixture.publish(&plan);
    std::fs::write(nested.join("leaf.list"), "DOMAIN,original.example.test\n").unwrap();
    assert!(
        verify_cached_profile_unlink(&plan, Some(identity))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn remote_include_uses_bound_cache_without_upstream_requests() {
    let fixture = Fixture::new();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!(
        "http://127.0.0.1:{}/profile?token=mock-secret",
        listener.local_addr().unwrap().port()
    );
    std::fs::write(
        &fixture.path,
        format!("[Proxy]\n#!include {url}\n[Rule]\nFINAL,One\n"),
    )
    .unwrap();
    let cached = remote_cache::cache_file(&fixture.cache, "include", &url);
    std::fs::create_dir_all(cached.parent().unwrap()).unwrap();
    std::fs::write(&cached, "[Proxy]\nOne = direct\n").unwrap();
    let plan = fixture.plan("Proxy").await;
    verify_cached_profile_unlink(&plan, None).await.unwrap();
    let identity = fixture.publish(&plan);
    verify_cached_profile_unlink(&plan, Some(identity))
        .await
        .unwrap();
    let next = crate::runtime::provider::cache_generation::CacheGeneration::begin(&fixture.cache)
        .await
        .unwrap();
    next.prepare_commit().unwrap();
    next.commit().unwrap();
    verify_cached_profile_unlink_publication(&plan, identity)
        .await
        .unwrap();
    let successor = remote_cache::cache_file(next.directory(), "include", &url);
    // Even a comment-only update must not be accepted as the bound source.
    std::fs::write(&successor, "[Proxy]\nOne = direct\n# changed upstream\n").unwrap();
    assert!(
        verify_cached_profile_unlink_publication(&plan, identity)
            .await
            .is_err()
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    std::fs::write(&cached, "[Proxy]\nOne = reject\n").unwrap();
    let error = verify_cached_profile_unlink(&plan, Some(identity))
        .await
        .unwrap_err()
        .to_string();
    assert!(!error.contains("mock-secret"));
}

#[tokio::test]
async fn unlink_does_not_materialize_enabled_module_overrides() {
    let fixture = Fixture::new();
    std::fs::write(
        &fixture.path,
        "[General]\n#!include Original.conf\n[Proxy]\nOne = direct\n[Rule]\nFINAL,One\n",
    )
    .unwrap();
    std::fs::write(&fixture.upstream, "[General]\nloglevel = info\n").unwrap();
    let modules = fixture.root.join("modules");
    let catalog = crate::runtime::modules::ModuleCatalog::at(&modules);
    catalog
        .install(
            "Mock",
            "https://modules.example.test/mock",
            b"#!name=Mock\n[General]\nloglevel = debug\n",
        )
        .unwrap();
    let plan = plan_cached_profile_unlink(
        &fixture.path,
        &fixture.cache,
        Some(&modules),
        &LinkedProfileSection {
            name: "General".into(),
            arg: None,
        },
        None,
    )
    .await
    .unwrap();
    assert!(plan.document.source.contains("loglevel = info"));
    assert!(!plan.document.source.contains("loglevel = debug"));
    let identity = fixture.publish(&plan);
    verify_cached_profile_unlink(&plan, Some(identity))
        .await
        .unwrap();
}
