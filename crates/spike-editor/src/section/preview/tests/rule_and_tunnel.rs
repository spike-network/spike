use super::*;

#[tokio::test]
async fn resolved_named_sources_save_only_local_section_and_reject_stale_cache() {
    use crate::{
        DomainSetReadRequest, NestedRuleResourceEditRequest, NestedRuleResourceReadRequest,
        RuleResourceSelection, RuleResourceSourceRequest,
    };
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let local = fixture.0.join("Local.conf");
    let cache = fixture.0.join("cache");
    std::fs::create_dir_all(cache.join("include")).unwrap();
    std::fs::create_dir_all(cache.join("ruleset")).unwrap();
    let url = "http://127.0.0.1:9/include";
    let rules_url = "http://127.0.0.1:9/rules";
    let root_source = format!(
        "[Rule]\nRULE-SET,Shared,DIRECT\nFINAL,DIRECT\n[Ruleset Shared]\n#!include Local.conf\n#!include {url}\n"
    );
    let local_source = "# retained\r\n[Ruleset Shared]\r\nDOMAIN,local.example.test\r\n[Host]\r\nkept.example.test = server:system\r\n";
    let remote_path = remote_cache::cache_file(&cache, "include", url);
    let remote_source = format!("[Ruleset Shared]\nRULE-SET,{rules_url}\n");
    let rules_path = remote_cache::cache_file(&cache, "ruleset", rules_url);
    std::fs::write(&root, &root_source).unwrap();
    std::fs::write(&local, local_source).unwrap();
    std::fs::write(&remote_path, &remote_source).unwrap();
    std::fs::write(&rules_path, "DOMAIN,remote.example.test\n").unwrap();
    let mut navigation = NestedRuleResourceReadRequest {
        declaration: DomainSetReadRequest {
            path: root.clone(),
            source_path: root.clone(),
            section: "Rule".into(),
            arg: None,
            line: 2,
            expected_raw_line: "RULE-SET,Shared,DIRECT\n".into(),
            installed_dir: None,
        },
        selections: Vec::new(),
        refresh: false,
    };
    let merged = read_cached_editable_rule_resource(&cache, None, None, &navigation)
        .await
        .unwrap();
    assert_eq!(merged["document"]["read_only"], true);
    assert!(
        merged["document"]["content"]
            .as_str()
            .unwrap()
            .contains(rules_url)
    );
    let binding = merged["namespace_binding"].as_str().unwrap();
    let remote_entry = crate::profile::ruleset_profile_entries(
        merged["document"]["content"].as_str().unwrap(),
        "Shared",
    )
    .unwrap()
    .into_iter()
    .find(|entry| {
        entry
            .definition
            .as_ref()
            .is_some_and(|definition| definition.rule_type == "RULE-SET")
    })
    .unwrap();
    let mut remote_navigation = navigation.clone();
    remote_navigation.selections.push(RuleResourceSelection {
        expected_path: merged["document"]["path"].as_str().unwrap().into(),
        expected_binding: merged["document"]["binding"].as_str().unwrap().into(),
        line: remote_entry.line,
        expected_raw_line: remote_entry.raw_line,
        source_path: None,
    });
    let remote = read_cached_resolved_local_rule_resource(
        &cache,
        None,
        None,
        Some(binding),
        &crate::LocalRuleResourceSnapshotRequest {
            navigation: remote_navigation,
            selections: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert!(remote.document.read_only);
    assert_eq!(remote.document.content, "DOMAIN,remote.example.test\n");
    let sources = read_cached_rule_resource_sources(
        &cache,
        None,
        binding,
        &RuleResourceSourceRequest {
            declaration: navigation.declaration.clone(),
            selections: Vec::new(),
            expected_resource_path: merged["document"]["path"].as_str().unwrap().into(),
            expected_binding: merged["document"]["binding"].as_str().unwrap().into(),
            source_path: None,
        },
    )
    .await
    .unwrap();
    assert!(
        sources["sources"]
            .as_array()
            .unwrap()
            .iter()
            .all(|source| !source["path"].as_str().unwrap().starts_with("http"))
    );
    assert!(
        sources["sources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|source| source["path"].as_str().unwrap()
                == local.canonicalize().unwrap().to_str().unwrap())
    );
    navigation.selections.push(RuleResourceSelection {
        expected_path: merged["document"]["path"].as_str().unwrap().into(),
        expected_binding: merged["document"]["binding"].as_str().unwrap().into(),
        line: 0,
        expected_raw_line: String::new(),
        source_path: Some(local.canonicalize().unwrap()),
    });
    let selected = read_cached_editable_rule_resource(&cache, None, Some(binding), &navigation)
        .await
        .unwrap();
    assert_eq!(selected["document"]["read_only"], false);
    let mut request = NestedRuleResourceEditRequest {
        navigation: navigation.clone(),
        expected_resource_path: local.canonicalize().unwrap(),
        expected_binding: selected["document"]["binding"].as_str().unwrap().into(),
        content: local_source.replace("local.example.test", "updated.example.test"),
    };
    let plan = plan_cached_rule_resource_edit(&cache, None, binding, &request)
        .await
        .unwrap();
    let documents: Vec<crate::profile::PolicyFileEdit> =
        serde_json::from_value(plan["documents"].clone()).unwrap();
    assert_eq!(
        documents.iter().filter(|d| d.original != d.source).count(),
        1
    );
    assert_eq!(
        documents
            .iter()
            .map(|d| &d.path)
            .collect::<BTreeSet<_>>()
            .len(),
        documents.len()
    );
    assert_eq!(std::fs::read_to_string(&local).unwrap(), local_source);
    request.content = local_source.replace("DOMAIN,local.example.test", "RULE-SET,Shared");
    assert!(
        plan_cached_rule_resource_edit(&cache, None, binding, &request)
            .await
            .is_err()
    );
    std::fs::write(&rules_path, "RULE-SET,Shared\n").unwrap();
    assert!(
        read_cached_editable_rule_resource(&cache, None, Some(binding), &navigation)
            .await
            .is_err()
    );
    std::fs::write(&rules_path, "DOMAIN,remote.example.test\n").unwrap();
    for document in &documents {
        if document.original != document.source {
            std::fs::write(&document.path, &document.source).unwrap();
        }
    }
    let environment = plan["source_environment_binding"].as_str().unwrap();
    validate_cached_rule_resource_changes(
        &root,
        &cache,
        None,
        environment,
        &documents,
        Some("Shared"),
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read_to_string(&root).unwrap(), root_source);
    assert_eq!(
        std::fs::read_to_string(&remote_path).unwrap(),
        remote_source
    );
    assert!(
        std::fs::read_to_string(&local)
            .unwrap()
            .contains("[Host]\r\nkept.example.test = server:system\r\n")
    );
    std::fs::write(&rules_path, "DOMAIN,changed.example.test\n").unwrap();
    assert!(
        validate_cached_rule_resource_changes(
            &root,
            &cache,
            None,
            environment,
            &documents,
            Some("Shared")
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn local_resource_chains_cross_into_bound_cache_without_writes() {
    use crate::{
        DomainSetReadRequest, LocalRuleResourceSnapshotRequest, NestedRuleResourceReadRequest,
        RuleResourceSelection, read_rule_resource,
    };
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let local = fixture.0.join("Outer.list");
    let cache = fixture.0.join("cache");
    std::fs::create_dir_all(cache.join("ruleset")).unwrap();
    let outer_url = "http://127.0.0.1:9/outer";
    let leaf_url = "http://127.0.0.1:9/leaf";
    let source = format!(
        "[Rule]\nRULE-SET,Outer.list,DIRECT\nFINAL,DIRECT\n[Ruleset Named]\nDOMAIN-SET,{leaf_url}\n"
    );
    let local_source = format!("# retained\r\nRULE-SET,{outer_url}\r\n");
    std::fs::write(&root, &source).unwrap();
    std::fs::write(&local, &local_source).unwrap();
    let outer_path = remote_cache::cache_file(&cache, "ruleset", outer_url);
    let leaf_path = remote_cache::cache_file(&cache, "ruleset", leaf_url);
    std::fs::write(&outer_path, "RULE-SET,Named\r\n").unwrap();
    std::fs::write(&leaf_path, ".example.test\r\n").unwrap();
    let declaration = DomainSetReadRequest {
        path: root.clone(),
        source_path: root.clone(),
        section: "Rule".into(),
        arg: None,
        line: 2,
        expected_raw_line: "RULE-SET,Outer.list,DIRECT\n".into(),
        installed_dir: None,
    };
    let document = read_rule_resource(declaration.clone()).unwrap();
    let entry = &document.entries[0];
    let mut request = LocalRuleResourceSnapshotRequest {
        navigation: NestedRuleResourceReadRequest {
            declaration,
            refresh: false,
            selections: vec![RuleResourceSelection {
                expected_path: document.path,
                expected_binding: document.binding,
                line: entry.line,
                expected_raw_line: entry.raw_line.clone(),
                source_path: None,
            }],
        },
        selections: Vec::new(),
    };
    let outer = read_cached_local_rule_resource(&cache, None, None, &request)
        .await
        .unwrap();
    assert!(outer.document.read_only);
    assert_eq!(outer.document.content, "RULE-SET,Named\r\n");
    let binding = outer.binding;
    let entry = crate::profile::ruleset_resource_entries(&outer.document.content)
        .unwrap()
        .remove(0);
    request.selections.push(RuleResourceSelection {
        expected_path: outer.document.path,
        expected_binding: outer.document.binding,
        line: entry.line,
        expected_raw_line: entry.raw_line,
        source_path: None,
    });
    let named = read_cached_local_rule_resource(&cache, None, Some(&binding), &request)
        .await
        .unwrap();
    assert_eq!(named.document.ruleset_name.as_deref(), Some("Named"));
    let entry = &named.document.entries[0];
    request.selections.push(RuleResourceSelection {
        expected_path: named.document.path,
        expected_binding: named.document.binding,
        line: entry.line,
        expected_raw_line: entry.raw_line.clone(),
        source_path: None,
    });
    let leaf = read_cached_local_rule_resource(&cache, None, Some(&binding), &request)
        .await
        .unwrap();
    assert!(leaf.document.read_only);
    assert_eq!(leaf.document.content, ".example.test\r\n");
    assert_eq!(leaf.document.resource_type, "DOMAIN-SET");
    assert_eq!(std::fs::read_to_string(&root).unwrap(), source);
    assert_eq!(std::fs::read_to_string(&local).unwrap(), local_source);
    let old = std::fs::read_to_string(&leaf_path).unwrap();
    std::fs::write(&leaf_path, ".changed.example.test\n").unwrap();
    assert!(
        read_cached_local_rule_resource(&cache, None, Some(&binding), &request)
            .await
            .is_err()
    );
    std::fs::write(&leaf_path, old).unwrap();
    std::fs::write(&local, format!("# changed\r\nRULE-SET,{outer_url}\r\n")).unwrap();
    assert!(
        read_cached_local_rule_resource(&cache, None, Some(&binding), &request)
            .await
            .is_err()
    );
    std::fs::write(&local, &local_source).unwrap();
    request.selections.clear();
    request.navigation.selections[0].expected_raw_line = format!("RULE-SET,{leaf_url}\r\n");
    assert!(
        read_cached_local_rule_resource(&cache, None, None, &request)
            .await
            .is_err()
    );
    request.navigation.selections[0].expected_raw_line = format!("RULE-SET,{outer_url}\r\n");
    std::fs::remove_file(&outer_path).unwrap();
    assert!(
        read_cached_local_rule_resource(&cache, None, None, &request)
            .await
            .is_err()
    );
    assert!(!outer_path.exists());
    assert!(!cache.join("remote-cache.lock").exists());
}

#[tokio::test]
async fn cached_nested_rule_resources_bind_the_complete_selected_namespace() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let cache = fixture.0.join("cache");
    std::fs::create_dir_all(cache.join("ruleset")).unwrap();
    let outer_url = "http://127.0.0.1:9/outer";
    let leaf_url = "http://127.0.0.1:9/leaf";
    std::fs::write(
        &root,
        format!(
            "[Rule]\nRULE-SET,Named,DIRECT\nFINAL,DIRECT\n[Ruleset Named]\nRULE-SET,{outer_url}\n"
        ),
    )
    .unwrap();
    std::fs::write(
        remote_cache::cache_file(&cache, "ruleset", outer_url),
        format!("# retained\r\nDOMAIN-SET,{leaf_url}\r\n"),
    )
    .unwrap();
    let leaf_path = remote_cache::cache_file(&cache, "ruleset", leaf_url);
    std::fs::write(&leaf_path, ".example.test\r\n").unwrap();
    let view = read_cached_section_view(&root, &cache, None, "Rule", None, None)
        .await
        .unwrap();
    let binding = view["binding"].as_str().unwrap();
    let entry = crate::profile::rule_profile_entries(view["source"].as_str().unwrap())
        .unwrap()
        .remove(0);
    let mut request = crate::RuleResourceViewRequest {
        section: "Rule".into(),
        arg: None,
        source_id: None,
        source_path: None,
        line: entry.line,
        expected_raw_line: entry.raw_line,
        selections: Vec::new(),
    };
    let named = read_cached_rule_resource(&root, &cache, None, binding, &request)
        .await
        .unwrap();
    let entry = crate::profile::ruleset_profile_entries(&named.content, "Named")
        .unwrap()
        .remove(0);
    request.selections.push(crate::RuleResourceSelection {
        expected_path: named.path,
        source_path: None,
        expected_binding: named.binding,
        line: entry.line,
        expected_raw_line: entry.raw_line,
    });
    let outer = read_cached_rule_resource(&root, &cache, None, binding, &request)
        .await
        .unwrap();
    let entry = crate::profile::ruleset_resource_entries(&outer.content)
        .unwrap()
        .remove(0);
    request.selections.push(crate::RuleResourceSelection {
        expected_path: outer.path,
        source_path: None,
        expected_binding: outer.binding,
        line: entry.line,
        expected_raw_line: entry.raw_line,
    });
    let leaf = read_cached_rule_resource(&root, &cache, None, binding, &request)
        .await
        .unwrap();
    assert_eq!(leaf.content, ".example.test\r\n");
    assert!(leaf.read_only);
    assert_eq!(leaf.resource_type, "DOMAIN-SET");
    std::fs::write(&leaf_path, ".changed.example.test\n").unwrap();
    assert!(
        read_cached_rule_resource(&root, &cache, None, binding, &request)
            .await
            .is_err()
    );
    std::fs::remove_file(&leaf_path).unwrap();
    let changed = read_cached_section_view(&root, &cache, None, "Rule", None, None)
        .await
        .unwrap();
    assert!(
        read_cached_rule_resource(
            &root,
            &cache,
            None,
            changed["binding"].as_str().unwrap(),
            &request
        )
        .await
        .is_err()
    );
    assert!(!cache.join("remote-cache.lock").exists());
}

#[tokio::test]
async fn cached_rule_resources_preserve_raw_text_and_bind_cache_changes() {
    let directory = crate::TestDir::new("spike-rule-resource-preview");
    std::fs::create_dir_all(directory.join("cache/ruleset")).unwrap();
    std::fs::create_dir_all(directory.join("cache/include")).unwrap();
    let root = directory.join("Example.conf");
    let cache = directory.join("cache");
    let rules = "http://127.0.0.1:9/rules?token=mock-secret";
    let include = "http://127.0.0.1:9/include";
    std::fs::write(
        &root,
        format!("[Rule]\nRULE-SET,{rules},DIRECT\nFINAL,DIRECT\n[Host]\n#!include {include}\n"),
    )
    .unwrap();
    let raw = "# original\r\nDOMAIN,example.test\r\n\r\n";
    let rules_path = remote_cache::cache_file(&cache, "ruleset", rules);
    std::fs::write(&rules_path, raw).unwrap();
    std::fs::write(
        remote_cache::cache_file(&cache, "include", include),
        format!("[Host]\nRULE-SET:{rules} = server:system\n"),
    )
    .unwrap();
    for section in ["Rule", "Host"] {
        let view = read_cached_section_view(&root, &cache, None, section, None, None)
            .await
            .unwrap();
        let source = view["source"].as_str().unwrap();
        let (line, expected_raw_line) = if section == "Rule" {
            let entry = crate::profile::rule_profile_entries(source)
                .unwrap()
                .remove(0);
            (entry.line, entry.raw_line)
        } else {
            let entry = crate::profile::host_profile_entries(source)
                .unwrap()
                .remove(0);
            (entry.line, entry.raw_line)
        };
        let mut request = crate::RuleResourceViewRequest {
            section: section.into(),
            arg: None,
            source_id: None,
            source_path: None,
            line,
            expected_raw_line,
            selections: Vec::new(),
        };
        let binding = view["binding"].as_str().unwrap();
        let document = read_cached_rule_resource(&root, &cache, None, binding, &request)
            .await
            .unwrap();
        assert_eq!(document.content, raw);
        assert!(document.read_only);
        assert_eq!(document.resource_type, "RULE-SET");
        assert!(!document.path.to_string_lossy().contains("mock-secret"));
        if section == "Host" {
            request.source_id = Some(view["remote_sources"][0]["id"].as_str().unwrap().into());
            assert_eq!(
                read_cached_rule_resource(&root, &cache, None, binding, &request)
                    .await
                    .unwrap()
                    .content,
                raw
            );
            request.source_id = Some("unrelated".into());
            assert!(
                read_cached_rule_resource(&root, &cache, None, binding, &request)
                    .await
                    .is_err()
            );
            request.source_id = None;
        } else {
            request.source_path = Some(root.clone());
            assert_eq!(
                read_cached_rule_resource(&root, &cache, None, binding, &request)
                    .await
                    .unwrap()
                    .content,
                raw
            );
            let other = directory.join("Other.conf");
            std::fs::copy(&root, &other).unwrap();
            request.source_path = Some(other);
            assert!(
                read_cached_rule_resource(&root, &cache, None, binding, &request)
                    .await
                    .is_err()
            );
            request.source_path = None;
        }
        request.expected_raw_line = "stale".into();
        assert!(
            read_cached_rule_resource(&root, &cache, None, binding, &request)
                .await
                .is_err()
        );
        std::fs::write(&rules_path, "DOMAIN,changed.example.test\n").unwrap();
        assert!(
            read_cached_section_view(&root, &cache, None, section, None, Some(binding))
                .await
                .is_err()
        );
        std::fs::write(&rules_path, raw).unwrap();
    }
    std::fs::remove_file(&rules_path).unwrap();
    let view = read_cached_section_view(&root, &cache, None, "Rule", None, None)
        .await
        .unwrap();
    let entry = crate::profile::rule_profile_entries(view["source"].as_str().unwrap())
        .unwrap()
        .remove(0);
    let request = crate::RuleResourceViewRequest {
        section: "Rule".into(),
        arg: None,
        source_id: None,
        source_path: None,
        line: entry.line,
        expected_raw_line: entry.raw_line,
        selections: Vec::new(),
    };
    assert!(
        read_cached_rule_resource(
            &root,
            &cache,
            None,
            view["binding"].as_str().unwrap(),
            &request
        )
        .await
        .is_err()
    );
}
use std::fs;

#[tokio::test]
async fn rule_resource_error_ids_allow_empty_ruleset_wildcard_after_deletion() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Root.conf");
    let child = fixture.0.join("Child.dconf");
    let cache = fixture.0.join("cache");
    fs::write(&root, "[Ruleset *]\n#!include Child.dconf\n[WireGuard *]\n#!include Child.dconf\n[Rule]\nFINAL,DIRECT\n").unwrap();
    fs::write(&child, "[WireGuard Retained]\nmtu=1280\n").unwrap();
    let policy = remote_cache::RemoteFetchPolicy::default();
    let loaded = load(&root, &ParseOptions::default(), &cache, None, &policy)
        .await
        .unwrap();
    input_fingerprints(&loaded.profile, &root, &cache, None).unwrap();
    assert_eq!(
        rule_resource_error_ids(&root, &cache, None).await.unwrap()["error_ids"],
        serde_json::json!([])
    );
}

#[tokio::test]
async fn rule_resource_error_ids_detect_removed_named_targets_without_exposing_sources() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Root.conf");
    let cache = fixture.0.join("cache");
    for reference in [
        "[Rule]\nRULE-SET,Selected,DIRECT\nFINAL,DIRECT\n",
        "[Ruleset Other]\nRULE-SET,Selected\n[Rule]\nFINAL,DIRECT\n",
        "[Host]\nRULE-SET:Selected = server:system\n[Rule]\nFINAL,DIRECT\n",
    ] {
        let source = format!("[Ruleset Selected]\nDOMAIN,selected.example.test\n{reference}");
        fs::write(&root, &source).unwrap();
        let before = rule_resource_error_ids(&root, &cache, None).await.unwrap();
        assert_eq!(before["error_ids"], serde_json::json!([]));
        let deleted =
            crate::profile::delete_named_profile_section(&source, "Ruleset", "Selected").unwrap();
        fs::write(&root, &deleted).unwrap();
        let after = rule_resource_error_ids(&root, &cache, None).await.unwrap();
        let ids = after["error_ids"].as_array().unwrap();
        assert!(!ids.is_empty(), "{reference}");
        assert!(
            ids.iter().all(|id| id.as_str().is_some_and(
                |id| id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
            ))
        );
        assert_eq!(fs::read_to_string(&root).unwrap(), deleted);
    }
    let source = "[Ruleset Selected]\nDOMAIN,selected.example.test\n[Rule]\nRULE-SET,Missing,DIRECT\nFINAL,DIRECT\n";
    fs::write(&root, source).unwrap();
    let before = rule_resource_error_ids(&root, &cache, None).await.unwrap();
    assert!(!before["error_ids"].as_array().unwrap().is_empty());
    fs::write(
        &root,
        crate::profile::delete_named_profile_section(source, "Ruleset", "Selected").unwrap(),
    )
    .unwrap();
    assert_eq!(
        before,
        rule_resource_error_ids(&root, &cache, None).await.unwrap()
    );
}

#[tokio::test]
async fn rule_resource_error_ids_use_cached_remote_named_sources_without_fetching() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Root.conf");
    let cache = fixture.0.join("cache");
    let url = "https://source.example.test/named.conf";
    fs::write(
        &root,
        format!("[Ruleset *]\n#!include {url}\n[Rule]\nRULE-SET,Selected,DIRECT\nFINAL,DIRECT\n"),
    )
    .unwrap();
    let remote = fixture.cache(
        &cache,
        url,
        "[Ruleset Selected]\nDOMAIN,selected.example.test\n",
    );
    assert_eq!(
        rule_resource_error_ids(&root, &cache, None).await.unwrap()["error_ids"],
        serde_json::json!([])
    );
    fs::write(&remote, "[Ruleset Other]\nDOMAIN,other.example.test\n").unwrap();
    assert!(
        !rule_resource_error_ids(&root, &cache, None).await.unwrap()["error_ids"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    fs::remove_file(remote).unwrap();
    assert!(rule_resource_error_ids(&root, &cache, None).await.is_err());
}

#[tokio::test]
async fn named_inventory_uses_includes_and_installed_modules_without_fetching_or_writing() {
    let fixture = Fixture::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/rules?token=mock-secret",
        listener.local_addr().unwrap()
    );
    let root = fixture.0.join("Example.conf");
    let cache = fixture.0.join("cache");
    let modules = fixture.0.join("modules");
    fs::create_dir(&modules).unwrap();
    fs::write(modules.join("Feature.sgmodule"), "[Ruleset ModuleSet]\nDOMAIN,module.example.test\n[Ruleset EmptyModule]\n[WireGuard Tunnel]\nprivate-key = mock-secret\n").unwrap();
    fs::write(&root, format!("[Ruleset Root]\nDOMAIN,root.example.test\n#!include Members.conf\n#!include {url}\n[Module]\nFeature = https://modules.example.test/feature.sgmodule\n[Rule]\nFINAL,DIRECT\n")).unwrap();
    let local = fixture.0.join("Members.conf");
    fs::write(&local, "[Ruleset Root]\nDOMAIN,local.example.test\n").unwrap();
    let cached = fixture.cache(
        &cache,
        &url,
        "[Ruleset Root]\nDOMAIN,remote.example.test #!MACOS-ONLY\n",
    );
    let modified = fs::metadata(&cached).unwrap().modified().unwrap();
    let result = read_cached_named_section_names(&root, &cache, Some(&modules), "Ruleset", None)
        .await
        .unwrap();
    assert_eq!(
        result["names"],
        serde_json::json!(["Root", "ModuleSet", "EmptyModule"])
    );
    assert_eq!(
        result["items"][0],
        serde_json::json!({"name":"Root","sources":[
            {"kind":"profile","display":"Example.conf"},
            {"kind":"local","display":"Members.conf"},
            {"kind":"remote","display":"127.0.0.1"}
        ]})
    );
    assert_eq!(
        result["items"][1],
        serde_json::json!({"name":"ModuleSet","sources":[
            {"kind":"module","display":"Feature"}
        ]})
    );
    assert_eq!(
        result["items"][2],
        serde_json::json!({"name":"EmptyModule","sources":[
            {"kind":"module","display":""}
        ]})
    );
    assert_eq!(result["kind"], "cached");
    assert!(result["revision"].is_null());
    assert!(!result.to_string().contains("mock-secret"));
    assert!(!result.to_string().contains("module.example.test"));
    for (name, present) in [
        ("ModuleSet", true),
        ("EmptyModule", true),
        ("Created", false),
    ] {
        let view =
            read_cached_section_view(&root, &cache, Some(&modules), "Ruleset", Some(name), None)
                .await
                .unwrap();
        assert_eq!(view["has_section"], present, "{name}");
    }
    let binding = result["binding"].as_str().unwrap();
    read_cached_named_section_names(&root, &cache, Some(&modules), "Ruleset", Some(binding))
        .await
        .unwrap();
    fs::write(&local, "[Ruleset Root]\nDOMAIN,changed.example.test\n").unwrap();
    assert!(
        read_cached_named_section_names(&root, &cache, Some(&modules), "Ruleset", Some(binding))
            .await
            .is_err()
    );
    assert_eq!(fs::metadata(&cached).unwrap().modified().unwrap(), modified);
    assert!(!cache.join("remote-cache.lock").exists());
    fs::remove_file(&cached).unwrap();
    assert!(
        read_cached_named_section_names(&root, &cache, Some(&modules), "Ruleset", None)
            .await
            .is_err()
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn cached_tailscale_copy_materializes_remote_declarations_and_guards_module_sources() {
    use crate::file::named_tunnel_editor::ProxyDraftMutation;
    use crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft;
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let cache = fixture.0.join("cache");
    let modules = fixture.0.join("modules");
    fs::create_dir(&modules).unwrap();
    let module = modules.join("Feature.sgmodule");
    let module_source = "[General]\r\nloglevel = notify # module\r\n";
    fs::write(&module, module_source).unwrap();
    let url = "https://config.example.test/tunnel";
    let original = format!(
        "[Proxy]\r\nOriginal = tailscale,section-name=shared\r\n[Tailscale shared]\r\ninteractive-login = true\r\n#!include {url}\r\n[Module]\r\nFeature = modules/Feature.sgmodule\r\n[Rule]\r\nFINAL,DIRECT\r\n"
    );
    fs::write(&root, &original).unwrap();
    let root = root.canonicalize().unwrap();
    let remote_source = "[Tailscale shared]\r\ncontrol-url = https://control.example.test/ # remote\r\nmtu = 1280 #!MACOS-ONLY\r\n";
    let remote = fixture.cache(&cache, url, remote_source);
    let prepared = prepare_copied_named_tunnel_proxy(
        &root,
        &root,
        &cache,
        Some(&modules),
        crate::profile::parse_proxy_definition("tailscale,section-name=shared").unwrap(),
    )
    .await
    .unwrap();
    let snapshot = prepared.draft.cached_sources.as_ref().unwrap();
    assert!(prepared.draft.sources.is_none());
    let fragment = &prepared.source[original.len()..];
    assert!(!fragment.contains("#!include"));
    assert!(fragment.contains("https://control.example.test/ # remote"));
    assert!(fragment.contains("mtu = 1280 #!MACOS-ONLY"));
    assert!(!fragment.contains("loglevel"));
    let entry = crate::profile::proxy_profile_entries(&original)
        .unwrap()
        .remove(0);
    let request = || BoundNamedTunnelProxyDraft {
        profile_path: root.clone(),
        proxy_path: root.clone(),
        installed_dir: Some(modules.clone()),
        expected_binding: snapshot.sources.binding.clone(),
        mutation: ProxyDraftMutation::Duplicate {
            line: entry.line,
            expected_raw_line: entry.raw_line.clone(),
            name: "Independent".into(),
            definition: prepared.draft.definition.clone(),
        },
        tunnel_sources: vec![],
        acknowledge_shared_references: false,
    };
    let plan = plan_cached_copied_named_tunnel_proxy_edit(
        &cache,
        &snapshot.namespace_binding,
        request(),
        "shared",
    )
    .await
    .unwrap();
    verify_cached_named_tunnel_proxy_edit(&plan, None)
        .await
        .unwrap();
    assert_eq!(fs::read_to_string(&root).unwrap(), original);
    assert_eq!(fs::read_to_string(&remote).unwrap(), remote_source);
    assert_eq!(fs::read_to_string(&module).unwrap(), module_source);
    fs::write(&module, module_source.replace("notify", "debug")).unwrap();
    assert!(
        plan_cached_copied_named_tunnel_proxy_edit(
            &cache,
            &snapshot.namespace_binding,
            request(),
            "shared"
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn cached_wireguard_copy_materializes_bound_remote_and_module_declarations() {
    use crate::file::named_tunnel_editor::ProxyDraftMutation;
    use crate::file::named_tunnel_sources::{
        BoundNamedTunnelProxyDraft, PublishedNamedTunnelSource,
    };
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let cache = fixture.0.join("cache");
    let modules = fixture.0.join("modules");
    fs::create_dir(&modules).unwrap();
    let module = modules.join("Feature.sgmodule");
    let module_source = "#!arguments=mtu=1320&dns=192.0.2.54&label=default\r\n[WireGuard shared]\r\n# module comment %label%\r\n  mtu = %mtu% # module MTU %label%\r\ndns-server = %APPEND% %dns% # merged DNS %label%\r\n";
    fs::write(&module, module_source).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/tunnel?token=mock-secret",
        listener.local_addr().unwrap()
    );
    let key = "01".repeat(32);
    let original = format!(
        "[Proxy]\r\nOriginal = wireguard, section-name=shared\r\n[WireGuard shared] # root header\r\nprivate-key = {key}\r\nself-ip = 192.0.2.2\r\npeer = (public-key={key},allowed-ips=192.0.2.0/24,endpoint=wg.example.test:51820)\r\n#!include {url}\r\n[Module]\r\nFeature = https://modules.example.test/feature.sgmodule,mtu=1340,label=first\r\nLocal = modules/Feature.sgmodule,mtu=1360,dns=192.0.2.55,label=second\r\n[Rule]\r\nFINAL,DIRECT\r\n"
    );
    fs::write(&root, &original).unwrap();
    let root = root.canonicalize().unwrap();
    let remote_source = "[WireGuard shared]\r\n# remote comment\r\n\r\nmtu = 1240\r\ndns-server = 192.0.2.53\r\nprefer-ipv6 = true #!MACOS-ONLY\r\n";
    let remote = fixture.cache(&cache, &url, remote_source);
    let modified = fs::metadata(&remote).unwrap().modified().unwrap();
    let definition =
        crate::profile::parse_proxy_definition("wireguard,section-name=shared").unwrap();
    let prepared =
        prepare_copied_named_tunnel_proxy(&root, &root, &cache, Some(&modules), definition)
            .await
            .unwrap();
    let snapshot = prepared.draft.cached_sources.as_ref().unwrap();
    assert!(prepared.draft.sources.is_none());
    assert!(prepared.source.starts_with(&original));
    assert!(
        prepared
            .source
            .contains("  mtu = 1360 # module MTU second\r\n")
    );
    assert!(
        prepared
            .source
            .contains("dns-server = 192.0.2.53, 192.0.2.54, 192.0.2.55 # merged DNS second\r\n")
    );
    assert!(prepared.source.contains("# remote comment\r\n"));
    assert!(prepared.source.contains("# module comment first\r\n"));
    assert!(prepared.source.contains("# module comment second\r\n"));
    let copied_entries =
        crate::profile::wireguard_profile_entries(&prepared.source, &snapshot.sources.name)
            .unwrap();
    assert!(
        copied_entries
            .iter()
            .any(|field| field.requirement.as_deref() == Some("#!MACOS-ONLY"))
    );
    assert!(!prepared.source[original.len()..].contains("#!include"));
    assert!(!prepared.source[original.len()..].contains("%APPEND%"));
    let entry = crate::profile::proxy_profile_entries(&original)
        .unwrap()
        .remove(0);
    let make_request = |snapshot: &CachedNamedTunnelProxySources| BoundNamedTunnelProxyDraft {
        profile_path: root.clone(),
        proxy_path: root.clone(),
        installed_dir: Some(modules.clone()),
        expected_binding: snapshot.sources.binding.clone(),
        mutation: ProxyDraftMutation::Duplicate {
            line: entry.line,
            expected_raw_line: entry.raw_line.clone(),
            name: "Independent".into(),
            definition: prepared.draft.definition.clone(),
        },
        tunnel_sources: vec![],
        acknowledge_shared_references: false,
    };
    let plan = plan_cached_copied_named_tunnel_proxy_edit(
        &cache,
        &snapshot.namespace_binding,
        make_request(snapshot),
        "shared",
    )
    .await
    .unwrap();
    assert_eq!(fs::read_to_string(&root).unwrap(), original);
    verify_cached_named_tunnel_proxy_edit(&plan, None)
        .await
        .unwrap();
    let publish = |restoring: bool| {
        plan.plan
            .documents
            .iter()
            .filter(|doc| doc.original != doc.source)
            .map(|doc| {
                let staging = doc.path.with_extension("staging");
                fs::write(
                    &staging,
                    if restoring {
                        &doc.original
                    } else {
                        &doc.source
                    },
                )
                .unwrap();
                fs::rename(&staging, &doc.path).unwrap();
                PublishedNamedTunnelSource {
                    path: doc.path.clone(),
                    identity: spike_fs::identity::path_identity(&doc.path)
                        .unwrap()
                        .unwrap(),
                }
            })
            .collect::<Vec<_>>()
    };
    // Open files keep their inodes allocated, so the restored files get new
    // identities even where the file system reuses freed inode numbers.
    let _replaced = plan
        .plan
        .documents
        .iter()
        .filter(|doc| doc.original != doc.source)
        .map(|doc| fs::File::open(&doc.path).unwrap())
        .collect::<Vec<_>>();
    let published = publish(false);
    verify_cached_named_tunnel_proxy_edit(&plan, Some(&published))
        .await
        .unwrap();
    assert_eq!(
        fs::read_to_string(&root).unwrap(),
        plan.plan
            .documents
            .iter()
            .find(|doc| doc.path == root)
            .unwrap()
            .source
    );
    let restored = publish(true);
    let rebound = rebind_cached_named_tunnel_proxy_sources_after_rollback(
        &plan,
        &restored,
        &root,
        &prepared.draft.definition,
        &snapshot.sources.binding,
    )
    .await
    .unwrap();
    assert!(
        plan_cached_copied_named_tunnel_proxy_edit(
            &cache,
            &snapshot.namespace_binding,
            make_request(snapshot),
            "shared"
        )
        .await
        .is_err()
    );
    plan_cached_copied_named_tunnel_proxy_edit(
        &cache,
        &rebound.namespace_binding,
        make_request(&rebound),
        "shared",
    )
    .await
    .unwrap();
    assert_eq!(fs::read_to_string(&module).unwrap(), module_source);
    assert_eq!(fs::read_to_string(&remote).unwrap(), remote_source);
    assert_eq!(fs::metadata(&remote).unwrap().modified().unwrap(), modified);
    fs::write(&module, module_source.replace("1320", "1360")).unwrap();
    assert!(
        plan_cached_copied_named_tunnel_proxy_edit(
            &cache,
            &rebound.namespace_binding,
            make_request(&rebound),
            "shared"
        )
        .await
        .is_err()
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn named_tunnel_context_binds_complete_cached_references_and_module_fields() {
    let fixture = Fixture::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/nodes?token=mock-secret",
        listener.local_addr().unwrap()
    );
    let root = fixture.0.join("Example.conf");
    let local = fixture.0.join("Tunnel.dconf");
    let cache = fixture.0.join("cache");
    let modules = fixture.0.join("modules");
    fs::create_dir(&modules).unwrap();
    let module = modules.join("Feature.sgmodule");
    fs::write(&module, "[WireGuard shared]\nprefer-ipv6 = true\n").unwrap();
    let key = "01".repeat(32);
    let source = format!(
        "[Proxy]\nLocal = wireguard, section-name=shared\n#!include {url}\n[WireGuard shared]\nprivate-key = {key}\nself-ip = 192.0.2.2\npeer = (public-key={key},allowed-ips=192.0.2.0/24,endpoint=wg.example.test:51820)\n#!include Tunnel.dconf\n[Module]\nFeature = https://modules.example.test/feature.sgmodule\n[Rule]\nFINAL,DIRECT\n"
    );
    fs::write(&root, &source).unwrap();
    fs::write(&local, "[WireGuard shared]\nmtu = 1280\n").unwrap();
    let cached_path = fixture.cache(&cache, &url, "[Proxy]\nRemote = WireGuard, section-name=other, SECTION-NAME=shared #!MACOS-ONLY\nUnrelated = WireGuard, section-name=other\n");
    let modified = fs::metadata(&cached_path).unwrap().modified().unwrap();
    let definition =
        crate::profile::parse_proxy_definition("wireguard, section-name=shared").unwrap();
    let context =
        read_cached_named_tunnel_proxy_context(&root, &cache, Some(&modules), &definition, None)
            .await
            .unwrap();
    assert_eq!(context["references_complete"], true);
    assert_eq!(context["section"], "WireGuard");
    assert_eq!(context["name"], "shared");
    let nodes = context["shared_nodes"].as_array().unwrap();
    assert_eq!(
        nodes
            .iter()
            .map(|node| node["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["Local", "Remote"]
    );
    assert_eq!(nodes[1]["requirement"], "#!MACOS-ONLY");
    assert!(!nodes[1]["path"].as_str().unwrap().contains("mock-secret"));
    assert_eq!(
        nodes[1]["source_id"],
        hex::encode(Sha256::digest(url.as_bytes()))
    );
    let tunnel = context["tunnel_view"]["source"].as_str().unwrap();
    assert!(tunnel.contains("mtu = 1280"));
    assert!(tunnel.contains("prefer-ipv6 = true"));
    assert_eq!(
        context["tunnel_view"]["binding"],
        context["namespace_binding"]
    );
    assert!(context["tunnel_view"]["revision"].is_null());
    let binding = context["namespace_binding"].as_str().unwrap();
    let snapshot = read_cached_named_tunnel_proxy_sources(
        &root,
        &root,
        &cache,
        Some(&modules),
        &definition,
        Some(binding),
    )
    .await
    .unwrap();
    assert!(snapshot.sources.references_complete);
    assert_eq!(snapshot.sources.shared_nodes.len(), 2);
    assert!(
        snapshot
            .sources
            .documents
            .iter()
            .all(|document| !document.path.starts_with(&cache)
                && !document.path.starts_with(&modules))
    );
    let make_draft = |acknowledge| {
        let entry = crate::profile::proxy_profile_entries(&source)
            .unwrap()
            .remove(0);
        crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft {
            profile_path: root.clone(),
            proxy_path: root.clone(),
            installed_dir: Some(modules.clone()),
            expected_binding: snapshot.sources.binding.clone(),
            mutation: crate::file::named_tunnel_editor::ProxyDraftMutation::Update {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                definition: definition.clone(),
            },
            tunnel_sources: vec![crate::file::named_tunnel_editor::NamedTunnelSourceDraft {
                blocks: vec![],
                path: local.canonicalize().unwrap(),
                section: "WireGuard".into(),
                name: "shared".into(),
                changes: vec![crate::profile::ProfileValueChange {
                    key: "mtu".into(),
                    expected_value: "1280".into(),
                    value: Some("1300".into()),
                }],
                declarations: vec![],
            }],
            acknowledge_shared_references: acknowledge,
        }
    };
    assert!(
        plan_cached_named_tunnel_proxy_edit(&cache, binding, make_draft(false))
            .await
            .is_err()
    );
    let plan = plan_cached_named_tunnel_proxy_edit(&cache, binding, make_draft(true))
        .await
        .unwrap();
    verify_cached_named_tunnel_proxy_edit(&plan, None)
        .await
        .unwrap();
    assert_eq!(
        fs::read_to_string(&local).unwrap(),
        "[WireGuard shared]\nmtu = 1280\n"
    );
    let edited: Vec<_> = plan
        .plan
        .documents
        .iter()
        .filter(|document| document.original != document.source)
        .collect();
    assert_eq!(edited.len(), 1);
    assert_eq!(
        fs::metadata(&cached_path).unwrap().modified().unwrap(),
        modified
    );
    let replacement = fixture.0.join("published.dconf");
    fs::write(&replacement, &edited[0].source).unwrap();
    fs::rename(&replacement, &local).unwrap();
    let published = vec![
        crate::file::named_tunnel_sources::PublishedNamedTunnelSource {
            path: local.canonicalize().unwrap(),
            identity: crate::file::management::fingerprint(&local, None)
                .unwrap()
                .identity
                .unwrap(),
        },
    ];
    assert!(
        verify_cached_named_tunnel_proxy_edit(&plan, None)
            .await
            .is_err()
    );
    verify_cached_named_tunnel_proxy_edit(&plan, Some(&published))
        .await
        .unwrap();
    let remote_original = fs::read_to_string(&cached_path).unwrap();
    fs::write(
        &cached_path,
        format!("{remote_original}Added = wireguard, section-name=shared\n"),
    )
    .unwrap();
    assert!(
        verify_cached_named_tunnel_proxy_edit(&plan, Some(&published))
            .await
            .is_err()
    );
    fs::write(&cached_path, &remote_original).unwrap();
    verify_cached_named_tunnel_proxy_edit(&plan, Some(&published))
        .await
        .unwrap();
    fs::write(&module, "[WireGuard shared]\nprefer-ipv6 = false\n").unwrap();
    assert!(
        verify_cached_named_tunnel_proxy_edit(&plan, Some(&published))
            .await
            .is_err()
    );
    fs::write(&module, "[WireGuard shared]\nprefer-ipv6 = true\n").unwrap();
    fs::write(&local, "[WireGuard shared]\nmtu = 1280\n").unwrap();
    // Publication acquired a new inode, so the original namespace is stale.
    assert!(
        plan_cached_named_tunnel_proxy_edit(&cache, binding, make_draft(true))
            .await
            .is_err()
    );
    let binding_context =
        read_cached_named_tunnel_proxy_context(&root, &cache, Some(&modules), &definition, None)
            .await
            .unwrap();
    let binding = binding_context["namespace_binding"].as_str().unwrap();
    read_cached_named_tunnel_proxy_context(
        &root,
        &cache,
        Some(&modules),
        &definition,
        Some(binding),
    )
    .await
    .unwrap();
    fs::write(&module, "[WireGuard shared]\nprefer-ipv6 = false\n").unwrap();
    assert!(
        read_cached_named_tunnel_proxy_context(
            &root,
            &cache,
            Some(&modules),
            &definition,
            Some(binding)
        )
        .await
        .is_err()
    );
    fs::write(&module, "[WireGuard shared]\nprefer-ipv6 = true\n").unwrap();
    read_cached_named_tunnel_proxy_context(
        &root,
        &cache,
        Some(&modules),
        &definition,
        Some(binding),
    )
    .await
    .unwrap();
    let replacement = fixture.0.join("replacement.sgmodule");
    fs::write(&replacement, fs::read(&module).unwrap()).unwrap();
    fs::rename(&replacement, &module).unwrap();
    assert!(
        read_cached_named_tunnel_proxy_context(
            &root,
            &cache,
            Some(&modules),
            &definition,
            Some(binding)
        )
        .await
        .is_err()
    );
    assert_eq!(fs::read_to_string(&root).unwrap(), source);
    assert!(!cache.join("remote-cache.lock").exists());
    fs::remove_file(&cached_path).unwrap();
    let error =
        read_cached_named_tunnel_proxy_context(&root, &cache, Some(&modules), &definition, None)
            .await
            .unwrap_err();
    assert!(!error.to_string().contains("mock-secret"));
    assert!(!error.to_string().contains(&url));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn cached_tunnel_views_distinguish_remote_module_and_effective_fields_without_writes() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let cache = fixture.0.join("cache");
    let modules = fixture.0.join("modules");
    fs::create_dir(&modules).unwrap();
    let module = modules.join("Feature.sgmodule");
    let module_source =
        "#!arguments=mtu=1320\n[WireGuard shared]\nmtu = %mtu%\ndns-server = %APPEND% 192.0.2.54\n";
    fs::write(&module, module_source).unwrap();
    let url = "https://nodes.example.test/tunnel?token=mock-secret";
    let overridden_url = "https://nodes.example.test/overridden";
    let key = "01".repeat(32);
    let source = format!(
        "[Proxy]\nLocal = wireguard, section-name=shared\n[WireGuard shared]\nprivate-key = {key}\nself-ip = 192.0.2.2\nmtu = 1280 # keep\npeer = (public-key={key},allowed-ips=192.0.2.0/24,endpoint=wg.example.test:51820)\n#!include {url}\n#!include {overridden_url}\n[Module]\nFeature = https://modules.example.test/feature.sgmodule,mtu=1340\n[Rule]\nFINAL,DIRECT\n"
    );
    fs::write(&root, &source).unwrap();
    let remote_source = "[WireGuard shared]\nmtu = 1240\ndns-server = 192.0.2.53\nprefer-ipv6 = true #!MACOS-ONLY\n";
    let remote = fixture.cache(&cache, url, remote_source);
    let overridden_source = "[WireGuard shared]\nmtu = 1260\n";
    let overridden = fixture.cache(&cache, overridden_url, overridden_source);
    let modified = fs::metadata(&remote).unwrap().modified().unwrap();
    let definition =
        crate::profile::parse_proxy_definition("wireguard,section-name=shared").unwrap();
    let snapshot = read_cached_named_tunnel_proxy_sources(
        &root,
        &root,
        &cache,
        Some(&modules),
        &definition,
        None,
    )
    .await
    .unwrap();
    let projected = &snapshot.read_only_tunnel_sources;
    assert_eq!(projected.len(), 3);
    assert!(projected.iter().all(|view| view.read_only));
    assert_eq!(projected[0].kind, "remote");
    assert_eq!(projected[0].display_path, "nodes.example.test");
    assert_eq!(projected[0].id, hex::encode(Sha256::digest(url.as_bytes())));
    assert!(!projected[0].display_path.contains("mock-secret"));
    assert!(projected[0].source.contains("#!MACOS-ONLY"));
    assert!(projected[0].source.contains("mtu = 1240"));
    assert_eq!(projected[1].kind, "remote");
    assert!(projected[1].source.contains("mtu = 1260"));
    assert_eq!(projected[2].kind, "module");
    assert_eq!(projected[2].display_path, "Feature");
    assert!(projected[2].source.contains("mtu = 1340"));
    assert!(projected[2].source.contains("%APPEND%"));
    let effective = snapshot.tunnel_view["source"].as_str().unwrap();
    assert!(effective.contains("mtu = 1340"));
    assert!(effective.contains("dns-server = 192.0.2.53, 192.0.2.54"));
    assert!(effective.contains("#!MACOS-ONLY"));
    assert!(!effective.contains("%APPEND%"));
    assert_eq!(fs::read_to_string(&root).unwrap(), source);
    assert_eq!(fs::read_to_string(&module).unwrap(), module_source);
    assert_eq!(fs::read_to_string(&remote).unwrap(), remote_source);
    assert_eq!(fs::read_to_string(&overridden).unwrap(), overridden_source);
    assert_eq!(fs::metadata(&remote).unwrap().modified().unwrap(), modified);
    assert!(!cache.join("remote-cache.lock").exists());
    fs::write(&module, module_source.replace("1320", "1360")).unwrap();
    assert!(
        read_cached_named_tunnel_proxy_sources(
            &root,
            &root,
            &cache,
            Some(&modules),
            &definition,
            Some(&snapshot.namespace_binding)
        )
        .await
        .is_err()
    );
}
