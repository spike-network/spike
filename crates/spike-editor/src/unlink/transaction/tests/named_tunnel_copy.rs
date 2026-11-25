use super::*;

#[tokio::test]
async fn named_tunnel_copy_graph_validates_base_edits_in_module_context() {
    use crate::file::named_tunnel_editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
    use crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft;
    let fixture = Fixture::new();
    let module = fixture.root.join("Overrides.sgmodule");
    let source = "[Proxy]\nExample = wireguard,section-name=Original\n[WireGuard Original]\n#!include Original.conf\n[Module]\nOverrides = Overrides.sgmodule\n[Rule]\nFINAL,DIRECT\n";
    let key = "01".repeat(32);
    let upstream = format!(
        "[WireGuard Original]\nprivate-key = {key}\nself-ip = 192.0.2.2\ndns-server = 192.0.2.1\npeer = (public-key={key},endpoint=wg.example.test:51820,allowed-ips=192.0.2.0/24)\n"
    );
    let module_source = "[WireGuard Original]\nmtu = %APPEND% 1300\n";
    std::fs::write(&fixture.path, source).unwrap();
    std::fs::write(&fixture.upstream, &upstream).unwrap();
    std::fs::write(&module, module_source).unwrap();
    let cached = preview::load_cached_sources(&fixture.path, &fixture.cache, None, None)
        .await
        .unwrap();
    crate::runtime::outbound::wireguard::editor::validate_wireguard_editor_fields(
        &cached.loaded.profile,
        "Original",
        true,
    )
    .unwrap();
    let definition = profile::parse_proxy_definition("wireguard,section-name=Independent").unwrap();
    let snapshot = preview::read_cached_named_tunnel_proxy_sources(
        &fixture.path,
        &fixture.path,
        &fixture.cache,
        None,
        &definition,
        None,
    )
    .await
    .unwrap();
    let prepared = prepare_cached_named_tunnel_copy_graph_sources(
        &fixture.path,
        &fixture.cache,
        None,
        &LinkedProfileSection {
            name: "WireGuard".into(),
            arg: Some("Original".into()),
        },
        "Independent",
        Some(&snapshot.namespace_binding),
    )
    .await
    .unwrap();
    let baseline = prepared
        .graph()
        .new_documents
        .iter()
        .find(|document| document.origin == fixture.upstream)
        .unwrap();
    assert!(!prepared.module_documents().contains(&baseline.path));
    let entry = profile::proxy_profile_entries(source).unwrap().remove(0);
    let draft = || BoundNamedTunnelProxyDraft {
        profile_path: fixture.path.clone(),
        proxy_path: fixture.path.clone(),
        installed_dir: None,
        expected_binding: snapshot.sources.binding.clone(),
        mutation: ProxyDraftMutation::Duplicate {
            line: entry.line,
            expected_raw_line: entry.raw_line.clone(),
            name: "Copy".into(),
            definition: definition.clone(),
        },
        tunnel_sources: vec![NamedTunnelSourceDraft {
            path: baseline.path.clone(),
            section: "WireGuard".into(),
            name: "Independent".into(),
            changes: vec![profile::ProfileValueChange {
                key: "mtu".into(),
                expected_value: String::new(),
                value: Some("1400".into()),
            }],
            blocks: vec![],
            declarations: vec![],
        }],
        acknowledge_shared_references: false,
    };
    let mut unedited = draft();
    unedited.tunnel_sources.clear();
    prepared.validate_node_draft(unedited).await.unwrap();
    prepared.plan_node_draft(draft()).await.unwrap();
    assert!(
        prepared
            .validate_node_draft(draft())
            .await
            .is_err_and(|error| error.to_string() == "Invalid WireGuard mtu field")
    );
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
    assert_eq!(
        std::fs::read_to_string(&fixture.upstream).unwrap(),
        upstream
    );
    assert_eq!(std::fs::read_to_string(&module).unwrap(), module_source);
    assert!(
        prepared
            .graph()
            .new_documents
            .iter()
            .all(|document| !document.path.exists())
    );
}

#[tokio::test]
async fn named_tunnel_copy_keystore_composes_virtual_sources_and_rebased_renames() {
    use crate::file::named_tunnel_editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
    use crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft;
    use preview::{EditorKeystoreDraft, EditorKeystoreDraftSource, EditorKeystoreDraftStep};
    for (section, protocol, module) in [
        ("Tailscale", "tailscale", false),
        ("WireGuard", "wireguard", false),
        ("WireGuard", "wireguard", true),
    ] {
        for separate_keys in [false, true] {
            let fixture = Fixture::new();
            let key_file = if separate_keys {
                fixture.root.join("Keys.conf")
            } else {
                fixture.path.clone()
            };
            let key_text = "[Keystore]\nCA = type=p12,base64=bW9jaw==,password=mock-pass\n";
            let keys = if separate_keys {
                "[Keystore]\n#!include Keys.conf\n"
            } else {
                key_text
            };
            let tunnel = if module {
                "mtu = 1280\n[Module]\nOverlay = Overlay.sgmodule\n"
            } else {
                "#!include Original.conf //!REQUIREMENT CORE_VERSION<0\n"
            };
            let source = format!(
                "[Proxy]\nOriginal = {protocol},section-name=Original\nShared = https,tls.example.test,443,client-cert=CA\n[{section} Original]\n{tunnel}{keys}[Rule]\nFINAL,DIRECT\n"
            );
            std::fs::write(&fixture.path, &source).unwrap();
            if separate_keys {
                std::fs::write(&key_file, key_text).unwrap();
            }
            let upstream = format!(
                "[{section} Original]\nmtu = {}\n",
                if module { 1300 } else { 1280 }
            );
            std::fs::write(&fixture.upstream, &upstream).unwrap();
            if module {
                std::fs::write(
                    fixture.root.join("Overlay.sgmodule"),
                    "[WireGuard Original]\n#!include Original.conf #!IOS-ONLY\n",
                )
                .unwrap();
            }
            let entry = profile::proxy_profile_entries(&source).unwrap().remove(0);
            let prepared = prepare_copied_named_tunnel_proxy_graph(
                &fixture.path,
                &fixture.path,
                &fixture.cache,
                None,
                entry.definition.clone().unwrap(),
            )
            .await
            .unwrap();
            let graph = std::sync::Arc::new(prepared.graph);
            let leaf = graph
                .graph()
                .new_documents
                .iter()
                .find(|document| document.origin == fixture.upstream)
                .unwrap();
            let original_key_source = std::fs::read_to_string(&key_file).unwrap();
            let key = profile::keystore_profile_entries(&original_key_source)
                .unwrap()
                .remove(0);
            let update = profile::KeystoreProfileMutation::Update {
                line: key.line,
                expected_raw_line: key.raw_line,
                definition: profile::parse_keystore_definition(
                    "type=p12,base64=bW9jaw==,password=mock-next",
                )
                .unwrap(),
            };
            let staged =
                profile::edit_keystore_profile_entry(&original_key_source, &update).unwrap();
            let renamed = profile::keystore_profile_entries(&staged)
                .unwrap()
                .remove(0);
            let mut keystore = EditorKeystoreDraft {
                expected_binding: prepared.sources.namespace_binding.clone(),
                sources: vec![EditorKeystoreDraftSource {
                    path: key_file.clone(),
                    original: original_key_source.clone(),
                    mutations: vec![update],
                }],
                steps: vec![EditorKeystoreDraftStep::Rename {
                    path: key_file.clone(),
                    line: renamed.line,
                    expected_raw_line: renamed.raw_line,
                    name: "NewCA".into(),
                }],
            };
            let copied_name = prepared.sources.sources.name.clone();
            let draft = || BoundNamedTunnelProxyDraft {
                profile_path: fixture.path.clone(),
                proxy_path: fixture.path.clone(),
                installed_dir: None,
                expected_binding: prepared.sources.sources.binding.clone(),
                mutation: ProxyDraftMutation::Duplicate {
                    line: entry.line,
                    expected_raw_line: entry.raw_line.clone(),
                    name: "Copy".into(),
                    definition: prepared.definition.clone(),
                },
                tunnel_sources: vec![NamedTunnelSourceDraft {
                    path: leaf.path.clone(),
                    section: section.into(),
                    name: copied_name.clone(),
                    changes: vec![profile::ProfileValueChange {
                        key: "mtu".into(),
                        expected_value: if module { "1300" } else { "1280" }.into(),
                        value: Some("1400".into()),
                    }],
                    declarations: vec![],
                    blocks: vec![],
                }],
                acknowledge_shared_references: false,
            };
            let combined = graph
                .plan_node_keystore_draft(draft(), &keystore)
                .await
                .unwrap();
            assert_eq!(combined.shared_references.len(), 1);
            assert_eq!(combined.shared_references[0].owner_name, "Shared");
            assert_eq!(combined.shared_references[0].item_name, "NewCA");
            let root = combined
                .plan
                .edit
                .documents
                .iter()
                .find(|document| document.path == fixture.path)
                .unwrap();
            assert!(root.source.contains("client-cert=NewCA"));
            let keys = combined
                .plan
                .edit
                .documents
                .iter()
                .find(|document| document.path == key_file)
                .unwrap();
            let key = profile::keystore_profile_entries(&keys.source)
                .unwrap()
                .remove(0);
            assert_eq!(key.name, "NewCA");
            assert!(key.body.contains("password=mock-next"));
            let texts: BTreeMap<_, _> = combined
                .plan
                .edit
                .documents
                .iter()
                .map(|document| (document.path.clone(), document.source.clone()))
                .chain(
                    combined
                        .plan
                        .new_documents
                        .iter()
                        .map(|document| (document.path.clone(), document.source.clone())),
                )
                .collect();
            let parsed = profile::parse_planned_profile(
                &fixture.path,
                &ParseOptions::default(),
                texts.clone().into_iter().collect(),
                HashMap::new(),
            )
            .unwrap();
            let candidate = remote_include::apply_planned_modules(
                parsed,
                &fixture.path,
                &ParseOptions::default(),
                None,
                &texts,
            )
            .unwrap();
            let mtu = |name: &str| {
                candidate
                    .sections_named(section)
                    .filter(|block| block.arg.as_deref() == Some(name))
                    .flat_map(|block| &block.entries)
                    .filter_map(|entry| match entry {
                        profile::Entry::KeyValue { key, value, .. } if key == "mtu" => {
                            Some(value.as_str())
                        }
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            };
            assert_eq!(mtu("Original"), [if module { "1300" } else { "1280" }]);
            assert_eq!(mtu(&copied_name), ["1400"]);
            let scopes = |name: &str| {
                candidate
                    .include_requirements
                    .iter()
                    .filter(|scope| {
                        scope.section == section && scope.section_arg.as_deref() == Some(name)
                    })
                    .map(|scope| scope.requirement.clone())
                    .collect::<Vec<_>>()
            };
            assert_eq!(scopes("Original"), scopes(&copied_name));
            assert_eq!(scopes(&copied_name).len(), 1);
            assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
            assert_eq!(
                std::fs::read_to_string(&key_file).unwrap(),
                original_key_source
            );
            assert_eq!(
                std::fs::read_to_string(&fixture.upstream).unwrap(),
                upstream
            );
            assert!(
                combined
                    .plan
                    .new_documents
                    .iter()
                    .all(|document| !document.path.exists())
            );
            keystore.expected_binding = "stale".into();
            assert!(
                graph
                    .plan_node_keystore_draft(draft(), &keystore)
                    .await
                    .is_err()
            );
            keystore.expected_binding = prepared.sources.namespace_binding.clone();
            let occupied = &combined.plan.new_documents[0].path;
            std::fs::write(occupied, "# foreign\n").unwrap();
            assert!(
                graph
                    .plan_node_keystore_draft(draft(), &keystore)
                    .await
                    .is_err()
            );
            assert_eq!(std::fs::read_to_string(occupied).unwrap(), "# foreign\n");
            std::fs::remove_file(occupied).unwrap();
            assert!(
                graph
                    .clone()
                    .prepare_node_keystore_save(draft(), &keystore, false)
                    .await
                    .is_err()
            );
            let frozen = graph
                .clone()
                .prepare_node_keystore_save(draft(), &keystore, true)
                .await
                .unwrap();
            assert_eq!(frozen.shared_references().len(), 1);
            assert_eq!(
                profile_digest(frozen.candidate_profile()).unwrap(),
                profile_digest(&candidate).unwrap(),
            );
            assert_eq!(
                include_conditions_digest(frozen.candidate_profile()).unwrap(),
                include_conditions_digest(&candidate).unwrap(),
            );
            #[cfg(unix)]
            {
                use crate::profile_source_edit::{ProfileSourceEditPhase, PublishedProfileSource};
                let _root_handle = std::fs::File::open(&fixture.path).unwrap();
                let _key_handle = std::fs::File::open(&key_file).unwrap();
                let receipt = |path: &Path| PublishedProfileSource {
                    path: path.into(),
                    identity: crate::file::management::fingerprint(path, None)
                        .unwrap()
                        .identity
                        .unwrap(),
                };
                let mut published = Vec::new();
                for document in &frozen.plan().new_documents {
                    std::fs::write(&document.path, &document.source).unwrap();
                    published.push(receipt(&document.path));
                }
                for document in &frozen.plan().edit.documents {
                    if document.original != document.source {
                        std::fs::write(&document.path, &document.source).unwrap();
                        published.push(receipt(&document.path));
                    }
                }
                let incomplete: Vec<_> = published
                    .iter()
                    .filter(|item| item.path != key_file)
                    .map(|item| PublishedProfileSource {
                        path: item.path.clone(),
                        identity: item.identity,
                    })
                    .collect();
                assert!(
                    frozen
                        .verify_loaded(ProfileSourceEditPhase::Published(&incomplete), false)
                        .await
                        .is_err()
                );
                frozen
                    .verify_loaded(ProfileSourceEditPhase::Published(&published), false)
                    .await
                    .unwrap();
                let mut restored = Vec::new();
                for document in &frozen.plan().edit.documents {
                    if document.original != document.source {
                        let replacement = document.path.with_extension("restored");
                        std::fs::write(&replacement, &document.original).unwrap();
                        std::fs::rename(replacement, &document.path).unwrap();
                        restored.push(receipt(&document.path));
                    }
                }
                assert!(
                    frozen
                        .verify_loaded(ProfileSourceEditPhase::Restored(&restored), false)
                        .await
                        .is_err()
                );
                for document in &frozen.plan().new_documents {
                    std::fs::remove_file(&document.path).unwrap();
                }
                frozen
                    .verify_loaded(ProfileSourceEditPhase::Restored(&restored), false)
                    .await
                    .unwrap();
                let (snapshot, fresh) = frozen
                    .rebind_after_rollback(&restored, &fixture.path, &prepared.definition, false)
                    .await
                    .unwrap();
                let mut retry = draft();
                retry.expected_binding = snapshot.sources.binding;
                keystore.expected_binding = snapshot.namespace_binding;
                let retried = std::sync::Arc::new(fresh)
                    .prepare_node_keystore_save(retry, &keystore, true)
                    .await
                    .unwrap();
                assert_eq!(
                    retried
                        .plan()
                        .new_documents
                        .iter()
                        .map(|document| &document.path)
                        .collect::<Vec<_>>(),
                    frozen
                        .plan()
                        .new_documents
                        .iter()
                        .map(|document| &document.path)
                        .collect::<Vec<_>>()
                );
                assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
                assert_eq!(
                    std::fs::read_to_string(&key_file).unwrap(),
                    original_key_source
                );
            }
        }
    }
}

#[tokio::test]
async fn named_tunnel_copy_keystore_rejects_managed_key_sources() {
    use crate::file::named_tunnel_editor::ProxyDraftMutation;
    use crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft;
    let fixture = Fixture::new();
    let key_file = fixture.root.join("Keys.conf");
    let source = "[Proxy]\nOriginal = tailscale,section-name=Original\n[Tailscale Original]\n#!include Original.conf #!IOS-ONLY\n[Keystore]\n#!include Keys.conf\n";
    let key_text = "#!MANAGED-CONFIG https://profiles.example.test/keys\n[Keystore]\nCA = type=p12,base64=bW9jaw==,password=mock-pass\n";
    std::fs::write(&fixture.path, source).unwrap();
    std::fs::write(&fixture.upstream, "[Tailscale Original]\nmtu = 1280\n").unwrap();
    std::fs::write(&key_file, key_text).unwrap();
    let entry = profile::proxy_profile_entries(source).unwrap().remove(0);
    let prepared = prepare_copied_named_tunnel_proxy_graph(
        &fixture.path,
        &fixture.path,
        &fixture.cache,
        None,
        entry.definition.unwrap(),
    )
    .await
    .unwrap();
    let key = profile::keystore_profile_entries(key_text)
        .unwrap()
        .remove(0);
    let keystore = preview::EditorKeystoreDraft {
        expected_binding: prepared.sources.namespace_binding,
        sources: vec![preview::EditorKeystoreDraftSource {
            path: key_file.clone(),
            original: key_text.into(),
            mutations: vec![profile::KeystoreProfileMutation::Update {
                line: key.line,
                expected_raw_line: key.raw_line,
                definition: profile::parse_keystore_definition(
                    "type=p12,base64=bW9jaw==,password=mock-next",
                )
                .unwrap(),
            }],
        }],
        steps: vec![],
    };
    let draft = BoundNamedTunnelProxyDraft {
        profile_path: fixture.path.clone(),
        proxy_path: fixture.path.clone(),
        installed_dir: None,
        expected_binding: prepared.sources.sources.binding,
        mutation: ProxyDraftMutation::Duplicate {
            line: entry.line,
            expected_raw_line: entry.raw_line,
            name: "Copy".into(),
            definition: prepared.definition,
        },
        tunnel_sources: vec![],
        acknowledge_shared_references: false,
    };
    let error = prepared
        .graph
        .plan_node_keystore_draft(draft, &keystore)
        .await
        .err()
        .unwrap();
    assert!(!error.to_string().contains("mock-next"));
    assert_eq!(std::fs::read_to_string(&key_file).unwrap(), key_text);
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
    assert!(
        prepared
            .graph
            .graph()
            .new_documents
            .iter()
            .all(|document| !document.path.exists())
    );
}

#[tokio::test]
async fn named_tunnel_copy_graph_preserves_module_layers() {
    use crate::file::named_tunnel_editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
    use crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft;
    for (inline, nested) in [(false, false), (false, true), (true, false), (true, true)] {
        let fixture = Fixture::new();
        let module_folder = fixture.root.join("Modules");
        std::fs::create_dir(&module_folder).unwrap();
        let module = module_folder.join("Overrides.sgmodule");
        let child = module_folder.join("child.conf");
        let leaf = module_folder.join("leaf.conf");
        let source = if inline {
            "[Proxy]\nExample = wireguard,section-name=Original\n[WireGuard Original]\nmtu = 1280\ndns-server = 192.0.2.1\n[Module]\nOverrides = Modules/Overrides.sgmodule,mtu=1300\n[Rule]\nFINAL,DIRECT\n"
        } else {
            "[Proxy]\nExample = wireguard,section-name=Original\n[WireGuard Original]\n#!include Original.conf\n[Module]\nOverrides = Modules/Overrides.sgmodule,mtu=1300\n[Rule]\nFINAL,DIRECT\n"
        };
        let upstream = "[WireGuard Original]\nmtu = 1280\ndns-server = 192.0.2.1\n";
        let module_source = if nested {
            "#!arguments=mtu=1290\n[WireGuard Original]\nmtu = %mtu% #!MACOS-ONLY\n#!include child.conf #!IOS-ONLY\n"
        } else {
            "#!arguments=mtu=1290\n[WireGuard Original]\nmtu = %mtu% #!MACOS-ONLY\ndns-server = %APPEND% 192.0.2.2\ndns-server = %INSERT% 192.0.2.3\n"
        };
        let child_source = "[WireGuard Original]\ndns-server = %APPEND% 192.0.2.2\n#!include leaf.conf #!TVOS-ONLY\n";
        let leaf_source = "[WireGuard Original]\ndns-server = %INSERT% 192.0.2.3\n";
        std::fs::write(&fixture.path, source).unwrap();
        std::fs::write(&fixture.upstream, upstream).unwrap();
        std::fs::write(&module, module_source).unwrap();
        if nested {
            std::fs::write(&child, child_source).unwrap();
            std::fs::write(&leaf, leaf_source).unwrap();
        }
        let definition =
            profile::parse_proxy_definition("wireguard,section-name=Independent").unwrap();
        let snapshot = preview::read_cached_named_tunnel_proxy_sources(
            &fixture.path,
            &fixture.path,
            &fixture.cache,
            None,
            &definition,
            None,
        )
        .await
        .unwrap();
        let prepared = prepare_cached_named_tunnel_copy_graph_sources(
            &fixture.path,
            &fixture.cache,
            None,
            &LinkedProfileSection {
                name: "WireGuard".into(),
                arg: Some("Original".into()),
            },
            "Independent",
            Some(&snapshot.namespace_binding),
        )
        .await
        .unwrap();
        let prepared = std::sync::Arc::new(prepared);
        assert_eq!(
            prepared.graph().new_documents.len(),
            (if nested { 4 } else { 2 }) - usize::from(inline)
        );
        let copied_module = prepared
            .graph()
            .new_documents
            .iter()
            .find(|document| {
                document
                    .path
                    .extension()
                    .is_some_and(|extension| extension == "sgmodule")
            })
            .unwrap();
        assert_eq!(copied_module.path.extension().unwrap(), "sgmodule");
        let combined = prepared
            .graph()
            .new_documents
            .iter()
            .map(|document| document.source.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(combined.contains("%APPEND%"));
        assert!(combined.contains("%INSERT%"));
        assert!(copied_module.source.contains("mtu = 1300"));
        assert!(copied_module.source.contains("#!MACOS-ONLY"));
        let entry = profile::proxy_profile_entries(source).unwrap().remove(0);
        let allocated = prepare_copied_named_tunnel_proxy_graph(
            &fixture.path,
            &fixture.path,
            &fixture.cache,
            None,
            entry.definition.clone().unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(allocated.sources.sources.name, "WireGuard");
        let editor_sources = allocated.graph.editor_sources().unwrap();
        assert_eq!(
            editor_sources.len(),
            (if nested { 5 } else { 3 }) - usize::from(inline)
        );
        assert_eq!(
            editor_sources.iter().filter(|source| source.module).count(),
            if nested { 3 } else { 1 }
        );
        assert!(editor_sources.iter().any(|source| source.module
            && source.local_declarations > 0
            && source.origin == module));
        assert_eq!(
            allocated.graph.namespace_binding(),
            allocated.sources.namespace_binding
        );
        let allocated_plan = allocated
            .graph
            .validate_node_draft(BoundNamedTunnelProxyDraft {
                profile_path: fixture.path.clone(),
                proxy_path: fixture.path.clone(),
                installed_dir: None,
                expected_binding: allocated.sources.sources.binding,
                mutation: ProxyDraftMutation::Duplicate {
                    line: entry.line,
                    expected_raw_line: entry.raw_line.clone(),
                    name: "Allocated Copy".into(),
                    definition: allocated.definition,
                },
                tunnel_sources: vec![],
                acknowledge_shared_references: false,
            })
            .await
            .unwrap();
        assert_eq!(allocated_plan.edit.name, "WireGuard");
        assert_eq!(
            allocated_plan.new_documents.len(),
            (if nested { 4 } else { 2 }) - usize::from(inline)
        );
        assert!(
            allocated_plan
                .new_documents
                .iter()
                .all(|document| !document.path.exists())
        );
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
        let draft = || BoundNamedTunnelProxyDraft {
            profile_path: fixture.path.clone(),
            proxy_path: fixture.path.clone(),
            installed_dir: None,
            expected_binding: snapshot.sources.binding.clone(),
            mutation: ProxyDraftMutation::Duplicate {
                line: entry.line,
                expected_raw_line: entry.raw_line.clone(),
                name: "Copy".into(),
                definition: definition.clone(),
            },
            tunnel_sources: vec![],
            acknowledge_shared_references: false,
        };
        let plan = prepared.validate_node_draft(draft()).await.unwrap();
        let expand = |plan: &crate::file::named_tunnel_editor::NamedTunnelProxyGraphEditPlan| {
            let local = plan
                .edit
                .documents
                .iter()
                .map(|document| (document.path.clone(), document.source.clone()))
                .chain(
                    plan.new_documents
                        .iter()
                        .map(|document| (document.path.clone(), document.source.clone())),
                )
                .collect();
            let overrides = plan
                .new_documents
                .iter()
                .map(|document| (document.path.clone(), document.source.clone()))
                .collect();
            let parsed = profile::parse_planned_profile(
                &fixture.path,
                &ParseOptions::default(),
                local,
                HashMap::new(),
            )
            .unwrap();
            remote_include::apply_planned_modules(
                parsed,
                &fixture.path,
                &ParseOptions::default(),
                None,
                &overrides,
            )
            .unwrap()
        };
        let candidate = expand(&plan);
        let values = |candidate: &Profile, name| {
            candidate
                .sections_named("WireGuard")
                .find(|section| section.arg.as_deref() == Some(name))
                .unwrap()
                .entries
                .iter()
                .filter_map(|entry| match entry {
                    profile::Entry::KeyValue {
                        key,
                        value,
                        requirement,
                        ..
                    } => Some((key.clone(), value.clone(), requirement.clone())),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            values(&candidate, "Original"),
            values(&candidate, "Independent")
        );
        let declaration_draft =
            |document: &profile::PlannedLinkedSectionDocument, key: &str, value: &str| {
                let physical = profile::parse_str(
                    &document.source,
                    &ParseOptions {
                        expand_includes: false,
                        ..Default::default()
                    },
                )
                .unwrap();
                let line = physical
                    .sections
                    .iter()
                    .flat_map(|section| &section.entries)
                    .find_map(|entry| match entry {
                        profile::Entry::KeyValue {
                            key: field, line, ..
                        } if field == key => Some(*line),
                        _ => None,
                    })
                    .unwrap();
                let mut edited_draft = draft();
                edited_draft.tunnel_sources.push(NamedTunnelSourceDraft {
                    path: document.path.clone(),
                    section: "WireGuard".into(),
                    name: "Independent".into(),
                    changes: vec![],
                    blocks: vec![],
                    declarations: vec![profile::ProfileEntryValueChange {
                        line,
                        expected_raw_line: document
                            .source
                            .split_inclusive('\n')
                            .nth(line - 1)
                            .unwrap()
                            .into(),
                        value: value.into(),
                    }],
                });
                edited_draft
            };
        let edited = expand(
            &prepared
                .validate_node_draft(declaration_draft(copied_module, "mtu", "1400"))
                .await
                .unwrap(),
        );
        assert_eq!(values(&candidate, "Original"), values(&edited, "Original"));
        assert!(
            values(&edited, "Independent")
                .iter()
                .any(|(key, value, _)| key == "mtu" && value == "1400")
        );
        assert!(
            prepared
                .plan_node_draft(declaration_draft(copied_module, "mtu", "%APPEND% 1400"))
                .await
                .is_ok()
        );
        assert!(
            prepared
                .validate_node_draft(declaration_draft(copied_module, "mtu", "%APPEND% 1400"))
                .await
                .is_err_and(|error| error.to_string() == "Invalid WireGuard mtu field")
        );
        let baseline = prepared
            .graph()
            .new_documents
            .iter()
            .find(|document| document.origin == fixture.upstream);
        assert_eq!(baseline.is_none(), inline);
        if let Some(baseline) = baseline {
            assert!(
                prepared
                    .plan_node_draft(declaration_draft(baseline, "mtu", "%APPEND% 1400"))
                    .await
                    .is_err()
            );
        }
        if nested {
            let copied_leaf = prepared
                .graph()
                .new_documents
                .iter()
                .find(|document| document.origin == leaf)
                .unwrap();
            let edited = expand(
                &prepared
                    .validate_node_draft(declaration_draft(
                        copied_leaf,
                        "dns-server",
                        "%INSERT% 192.0.2.4",
                    ))
                    .await
                    .unwrap(),
            );
            assert_eq!(values(&candidate, "Original"), values(&edited, "Original"));
            assert!(
                values(&edited, "Independent")
                    .iter()
                    .any(|(key, value, _)| key == "dns-server"
                        && value.contains("192.0.2.4")
                        && !value.contains("192.0.2.3"))
            );
            assert!(
                prepared
                    .validate_node_draft(declaration_draft(
                        copied_leaf,
                        "dns-server",
                        "%INSERT% mock-secret"
                    ))
                    .await
                    .is_err_and(|error| !error.to_string().contains("mock-secret"))
            );
            let scopes = |name| {
                candidate
                    .include_requirements
                    .iter()
                    .filter(|scope| scope.section_arg.as_deref() == Some(name))
                    .map(|scope| {
                        (
                            scope.requirement.clone(),
                            scope.parent.map(|parent| {
                                candidate.include_requirements[parent].requirement.clone()
                            }),
                        )
                    })
                    .collect::<Vec<_>>()
            };
            assert_eq!(scopes("Original"), scopes("Independent"));
            assert_eq!(scopes("Independent").len(), 2);
            assert_eq!(std::fs::read_to_string(&child).unwrap(), child_source);
            assert_eq!(std::fs::read_to_string(&leaf).unwrap(), leaf_source);
            std::fs::write(&leaf, leaf_source.replace("192.0.2.3", "192.0.2.4")).unwrap();
            assert!(prepared.verify_sources().await.is_err());
            std::fs::write(&leaf, leaf_source).unwrap();
            prepared.verify_sources().await.unwrap();
        }
        assert!(
            values(&candidate, "Independent")
                .iter()
                .any(|(key, value, _)| key == "mtu" && value == "1300")
        );
        assert!(
            values(&candidate, "Independent")
                .iter()
                .any(|(key, value, _)| key == "dns-server"
                    && value.contains("192.0.2.1")
                    && value.contains("192.0.2.2"))
        );
        assert!(!copied_module.path.exists());
        assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
        assert_eq!(std::fs::read_to_string(&module).unwrap(), module_source);
        #[cfg(unix)]
        {
            use crate::profile_source_edit::{ProfileSourceEditPhase, PublishedProfileSource};
            let save = prepared.clone().prepare_node_save(draft()).await.unwrap();
            let receipt = |path: &Path| PublishedProfileSource {
                path: path.into(),
                identity: crate::file::management::fingerprint(path, None)
                    .unwrap()
                    .identity
                    .unwrap(),
            };
            let mut published = Vec::new();
            for document in &save.plan().new_documents {
                std::fs::write(&document.path, &document.source).unwrap();
                published.push(receipt(&document.path));
            }
            for document in &save.plan().edit.documents {
                if document.original != document.source {
                    std::fs::write(&document.path, &document.source).unwrap();
                    published.push(receipt(&document.path));
                }
            }
            save.verify_loaded(ProfileSourceEditPhase::Published(&published), false)
                .await
                .unwrap();
            let mut restored = Vec::new();
            for document in &save.plan().edit.documents {
                if document.original != document.source {
                    std::fs::write(&document.path, &document.original).unwrap();
                    restored.push(receipt(&document.path));
                }
            }
            for document in &save.plan().new_documents {
                std::fs::remove_file(&document.path).unwrap();
            }
            save.verify_loaded(ProfileSourceEditPhase::Restored(&restored), false)
                .await
                .unwrap();
            let (snapshot, fresh) = save
                .rebind_after_rollback(&restored, &fixture.path, &definition, false)
                .await
                .unwrap();
            let mut retry = draft();
            retry.expected_binding = snapshot.sources.binding;
            let retried = std::sync::Arc::new(fresh)
                .prepare_node_save(retry)
                .await
                .unwrap();
            assert_eq!(
                retried
                    .plan()
                    .new_documents
                    .iter()
                    .map(|document| &document.path)
                    .collect::<Vec<_>>(),
                save.plan()
                    .new_documents
                    .iter()
                    .map(|document| &document.path)
                    .collect::<Vec<_>>()
            );
        }
        std::fs::write(&module, module_source.replace("1290", "1400")).unwrap();
        assert!(prepared.verify_sources().await.is_err());
    }
}

#[tokio::test]
async fn named_tunnel_copy_graph_joins_bound_node_drafts_in_separate_sources() {
    use crate::file::named_tunnel_editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
    use crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft;
    let fixture = Fixture::new();
    let source = "[Proxy]\n#!include Original.conf\n[Tailscale Original]\n#!include Original.conf #!MACOS-ONLY\n[Rule]\nFINAL,DIRECT\n";
    let upstream = "[Proxy]\nExample = tailscale,section-name=Original\n[Tailscale Original]\nmtu = 1280 #!IOS-ONLY\n";
    std::fs::write(&fixture.path, source).unwrap();
    std::fs::write(&fixture.upstream, upstream).unwrap();
    let entry = profile::proxy_profile_entries(upstream).unwrap().remove(0);
    let definition = profile::parse_proxy_definition("tailscale,section-name=Independent").unwrap();
    let snapshot = preview::read_cached_named_tunnel_proxy_sources(
        &fixture.path,
        &fixture.upstream,
        &fixture.cache,
        None,
        &definition,
        None,
    )
    .await
    .unwrap();
    let prepared = prepare_cached_named_tunnel_copy_graph_sources(
        &fixture.path,
        &fixture.cache,
        None,
        &LinkedProfileSection {
            name: "Tailscale".into(),
            arg: Some("Original".into()),
        },
        "Independent",
        Some(&snapshot.namespace_binding),
    )
    .await
    .unwrap();
    let destination = prepared.graph().new_documents[0].path.clone();
    let draft = || BoundNamedTunnelProxyDraft {
        profile_path: fixture.path.clone(),
        proxy_path: fixture.upstream.clone(),
        installed_dir: None,
        expected_binding: snapshot.sources.binding.clone(),
        mutation: ProxyDraftMutation::Duplicate {
            line: entry.line,
            expected_raw_line: entry.raw_line.clone(),
            name: "Copy".into(),
            definition: definition.clone(),
        },
        tunnel_sources: vec![NamedTunnelSourceDraft {
            path: destination.clone(),
            section: "Tailscale".into(),
            name: "Independent".into(),
            changes: vec![],
            blocks: vec![],
            declarations: vec![profile::ProfileEntryValueChange {
                line: 2,
                expected_raw_line: "mtu = 1280 #!IOS-ONLY\n".into(),
                value: "1300".into(),
            }],
        }],
        acknowledge_shared_references: false,
    };
    let plan = prepared.validate_node_draft(draft()).await.unwrap();
    assert_eq!(plan.new_documents.len(), 1);
    assert_eq!(plan.new_documents[0].path, destination);
    assert_eq!(
        plan.new_documents[0].source,
        "[Tailscale Independent]\nmtu = 1300 #!IOS-ONLY\n"
    );
    let proxy = plan
        .edit
        .documents
        .iter()
        .find(|document| document.path == fixture.upstream)
        .unwrap();
    assert_eq!(proxy.original, upstream);
    assert!(
        proxy
            .source
            .contains("Example = tailscale,section-name=Original")
    );
    let copied_node = profile::proxy_profile_entries(&proxy.source)
        .unwrap()
        .into_iter()
        .find(|entry| entry.name == "Copy")
        .unwrap()
        .definition
        .unwrap();
    assert!(copied_node.protocol.eq_ignore_ascii_case("tailscale"));
    assert_eq!(
        profile::proxy_editor_presentation(&copied_node)
            .unwrap()
            .effective_section_name
            .as_deref(),
        Some("Independent")
    );
    assert!(
        proxy
            .source
            .ends_with("[Tailscale Original]\nmtu = 1280 #!IOS-ONLY\n")
    );
    let sources = plan
        .edit
        .documents
        .iter()
        .map(|document| (document.path.clone(), document.source.clone()))
        .chain(
            plan.new_documents
                .iter()
                .map(|document| (document.path.clone(), document.source.clone())),
        )
        .collect();
    let candidate = profile::parse_planned_profile(
        &fixture.path,
        &ParseOptions::default(),
        sources,
        HashMap::new(),
    )
    .unwrap();
    let values = |name| {
        candidate
            .sections_named("Tailscale")
            .find(|section| section.arg.as_deref() == Some(name))
            .unwrap()
            .entries
            .iter()
            .filter_map(|entry| match entry {
                profile::Entry::KeyValue { key, value, .. } if key == "mtu" => Some(value.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(values("Original"), ["1280"]);
    assert_eq!(values("Independent"), ["1300"]);
    let mut stale = draft();
    stale.expected_binding = "stale".into();
    assert!(prepared.plan_node_draft(stale).await.is_err());
    let mut wrong_origin = draft();
    wrong_origin.mutation = ProxyDraftMutation::Duplicate {
        line: entry.line,
        expected_raw_line: entry.raw_line.clone(),
        name: "Copy".into(),
        definition: profile::parse_proxy_definition("tailscale,section-name=Original").unwrap(),
    };
    wrong_origin.tunnel_sources.clear();
    assert!(prepared.plan_node_draft(wrong_origin).await.is_err());
    let mut modifies_original = draft();
    modifies_original.tunnel_sources[0].path = fixture.upstream.clone();
    assert!(prepared.plan_node_draft(modifies_original).await.is_err());
    std::fs::write(&fixture.upstream, upstream.replace("Example", "Changed")).unwrap();
    assert!(prepared.plan_node_draft(draft()).await.is_err());
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
    assert!(!destination.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn named_tunnel_copy_save_checks_publication_and_restoration() {
    use crate::file::management::fingerprint;
    use crate::file::named_tunnel_editor::ProxyDraftMutation;
    use crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft;
    use crate::profile_source_edit::{ProfileSourceEditPhase, PublishedProfileSource};

    let fixture = Fixture::new();
    let extra = fixture.root.join("Rules.conf");
    let leaf = fixture.root.join("Leaf.conf");
    let source = "[Proxy]\nExample = tailscale,section-name=Original\n[Tailscale Original]\n#!include Original.conf\n[Host]\n#!include https://sources.example.test/hosts\n[Rule]\n#!include Rules.conf\n";
    let upstream = "[Tailscale Original]\n#!include Leaf.conf\n";
    let leaf_source = "[Tailscale Original]\nmtu = 1280\n";
    let rules = "[Rule]\nFINAL,DIRECT\n";
    std::fs::write(&fixture.path, source).unwrap();
    std::fs::write(&fixture.upstream, upstream).unwrap();
    std::fs::write(&leaf, leaf_source).unwrap();
    std::fs::write(&extra, rules).unwrap();
    let cached_host = remote_cache::cache_file(
        &fixture.cache,
        "include",
        "https://sources.example.test/hosts",
    );
    std::fs::create_dir_all(cached_host.parent().unwrap()).unwrap();
    let host_source = "[Host]\napi.example.test = 192.0.2.10\n";
    std::fs::write(&cached_host, host_source).unwrap();
    let definition = profile::parse_proxy_definition("tailscale,section-name=Independent").unwrap();
    let snapshot = preview::read_cached_named_tunnel_proxy_sources(
        &fixture.path,
        &fixture.path,
        &fixture.cache,
        None,
        &definition,
        None,
    )
    .await
    .unwrap();
    let sources = prepare_cached_named_tunnel_copy_graph_sources(
        &fixture.path,
        &fixture.cache,
        None,
        &LinkedProfileSection {
            name: "Tailscale".into(),
            arg: Some("Original".into()),
        },
        "Independent",
        Some(&snapshot.namespace_binding),
    )
    .await
    .unwrap();
    let entry = profile::proxy_profile_entries(source).unwrap().remove(0);
    let prepared = std::sync::Arc::new(sources)
        .prepare_node_save(BoundNamedTunnelProxyDraft {
            profile_path: fixture.path.clone(),
            proxy_path: fixture.path.clone(),
            installed_dir: None,
            expected_binding: snapshot.sources.binding,
            mutation: ProxyDraftMutation::Duplicate {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                name: "Copy".into(),
                definition,
            },
            tunnel_sources: vec![],
            acknowledge_shared_references: false,
        })
        .await
        .unwrap();
    prepared
        .verify(ProfileSourceEditPhase::Original)
        .await
        .unwrap();
    assert_eq!(prepared.plan().new_documents.len(), 2);
    prepared
        .verify_loaded(ProfileSourceEditPhase::Original, false)
        .await
        .unwrap();
    assert!(
        prepared
            .verify_loaded(ProfileSourceEditPhase::Original, true)
            .await
            .is_err()
    );
    let receipt = |path: &Path| PublishedProfileSource {
        path: path.into(),
        identity: fingerprint(path, None).unwrap().identity.unwrap(),
    };
    let mut published = Vec::new();
    for document in &prepared.plan().edit.documents {
        if document.original != document.source {
            let temporary = document.path.with_extension("replacement");
            std::fs::write(&temporary, &document.source).unwrap();
            std::fs::rename(&temporary, &document.path).unwrap();
            published.push(receipt(&document.path));
        }
    }
    assert!(
        prepared
            .verify(ProfileSourceEditPhase::Published(&published))
            .await
            .is_err()
    );
    for document in &prepared.plan().new_documents {
        std::fs::write(&document.path, &document.source).unwrap();
        published.push(receipt(&document.path));
    }
    prepared
        .verify(ProfileSourceEditPhase::Published(&published))
        .await
        .unwrap();
    assert!(
        prepared
            .verify(ProfileSourceEditPhase::Original)
            .await
            .is_err()
    );
    let mut duplicate = published
        .iter()
        .map(|file| PublishedProfileSource {
            path: file.path.clone(),
            identity: file.identity,
        })
        .collect::<Vec<_>>();
    duplicate.push(receipt(&published[0].path));
    assert!(
        prepared
            .verify(ProfileSourceEditPhase::Published(&duplicate))
            .await
            .is_err()
    );
    std::fs::write(&extra, "[Rule]\nFINAL,REJECT\n").unwrap();
    assert!(
        prepared
            .verify(ProfileSourceEditPhase::Published(&published))
            .await
            .is_err()
    );
    std::fs::write(&extra, rules).unwrap();
    // Restoring bytes on a foreign inode does not restore the bound dependency.
    let expected_dependency = std::fs::read_to_string(&extra).unwrap();
    let foreign = fixture.root.join("Foreign.conf");
    std::fs::write(&foreign, &expected_dependency).unwrap();
    std::fs::rename(&extra, fixture.root.join("SavedRules.conf")).unwrap();
    std::fs::rename(&foreign, &extra).unwrap();
    assert!(
        prepared
            .verify(ProfileSourceEditPhase::Published(&published))
            .await
            .is_err()
    );
    std::fs::remove_file(&extra).unwrap();
    std::fs::rename(fixture.root.join("SavedRules.conf"), &extra).unwrap();
    prepared
        .verify(ProfileSourceEditPhase::Published(&published))
        .await
        .unwrap();
    let created = &prepared.plan().new_documents[0];
    let foreign = fixture.root.join("Foreign.dconf");
    std::fs::write(&foreign, &created.source).unwrap();
    std::fs::rename(&created.path, fixture.root.join("Saved.dconf")).unwrap();
    std::fs::rename(&foreign, &created.path).unwrap();
    assert!(
        prepared
            .verify(ProfileSourceEditPhase::Published(&published))
            .await
            .is_err()
    );
    std::fs::remove_file(&created.path).unwrap();
    std::fs::rename(fixture.root.join("Saved.dconf"), &created.path).unwrap();
    prepared
        .verify(ProfileSourceEditPhase::Published(&published))
        .await
        .unwrap();
    let mut restored = Vec::new();
    prepared
        .verify_loaded(ProfileSourceEditPhase::Published(&published), false)
        .await
        .unwrap();
    let next = crate::runtime::provider::cache_generation::CacheGeneration::begin(&fixture.cache)
        .await
        .unwrap();
    next.prepare_commit().unwrap();
    next.commit().unwrap();
    assert!(
        prepared
            .verify_loaded(ProfileSourceEditPhase::Published(&published), false)
            .await
            .is_err()
    );
    prepared
        .verify_loaded(ProfileSourceEditPhase::Published(&published), true)
        .await
        .unwrap();
    let successor_host = remote_cache::cache_file(
        next.directory(),
        "include",
        "https://sources.example.test/hosts",
    );
    std::fs::write(
        &successor_host,
        host_source.replace("192.0.2.10", "192.0.2.11"),
    )
    .unwrap();
    assert!(
        prepared
            .verify_loaded(ProfileSourceEditPhase::Published(&published), true)
            .await
            .is_err()
    );
    std::fs::write(&successor_host, host_source).unwrap();
    prepared
        .verify_loaded(ProfileSourceEditPhase::Published(&published), true)
        .await
        .unwrap();
    for document in &prepared.plan().edit.documents {
        if document.original != document.source {
            let temporary = document.path.with_extension("restore");
            std::fs::write(&temporary, &document.original).unwrap();
            std::fs::rename(&temporary, &document.path).unwrap();
            restored.push(receipt(&document.path));
        }
    }
    assert!(
        prepared
            .verify_loaded(ProfileSourceEditPhase::Restored(&restored), true)
            .await
            .is_err()
    );
    for document in &prepared.plan().new_documents {
        std::fs::remove_file(&document.path).unwrap();
    }
    prepared
        .verify_loaded(ProfileSourceEditPhase::Restored(&restored), true)
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
    assert_eq!(
        std::fs::read_to_string(&fixture.upstream).unwrap(),
        upstream
    );
    assert_eq!(std::fs::read_to_string(&leaf).unwrap(), leaf_source);
    let definition = profile::parse_proxy_definition("tailscale,section-name=Independent").unwrap();
    assert!(
        prepared
            .rebind_after_rollback(&restored, &fixture.path, &definition, false)
            .await
            .is_err()
    );
    let (snapshot, fresh) = prepared
        .rebind_after_rollback(&restored, &fixture.path, &definition, true)
        .await
        .unwrap();
    let entry = profile::proxy_profile_entries(source).unwrap().remove(0);
    let retried = std::sync::Arc::new(fresh)
        .prepare_node_save(BoundNamedTunnelProxyDraft {
            profile_path: fixture.path.clone(),
            proxy_path: fixture.path.clone(),
            installed_dir: None,
            expected_binding: snapshot.sources.binding,
            mutation: ProxyDraftMutation::Duplicate {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                name: "Copy".into(),
                definition,
            },
            tunnel_sources: vec![],
            acknowledge_shared_references: false,
        })
        .await
        .unwrap();
    assert_eq!(
        retried
            .plan()
            .new_documents
            .iter()
            .map(|document| &document.path)
            .collect::<Vec<_>>(),
        prepared
            .plan()
            .new_documents
            .iter()
            .map(|document| &document.path)
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn named_tunnel_copy_graph_sources_bind_unselected_inputs_and_new_destinations() {
    for changed in ["tunnel", "unselected", "destination", "managed"] {
        let fixture = Fixture::new();
        let extra = fixture.root.join("Extra.conf");
        let source = "[Tailscale Original]\n#!include Original.conf #!MACOS-ONLY\n[Host]\n#!include Extra.conf\n[Rule]\nFINAL,DIRECT\n";
        let upstream = "[Tailscale Original]\nmtu = 1280 #!IOS-ONLY\n";
        std::fs::write(&fixture.path, source).unwrap();
        std::fs::write(&fixture.upstream, upstream).unwrap();
        std::fs::write(&extra, "[Host]\nmock.example.test = 192.0.2.1\n").unwrap();
        let section = LinkedProfileSection {
            name: "Tailscale".into(),
            arg: Some("Original".into()),
        };
        let prepared = prepare_cached_named_tunnel_copy_graph_sources(
            &fixture.path,
            &fixture.cache,
            None,
            &section,
            "Independent",
            None,
        )
        .await
        .unwrap();
        prepared.verify_sources().await.unwrap();
        assert_eq!(prepared.graph().new_documents.len(), 1);
        assert_eq!(prepared.source_documents().len(), 3);
        assert_eq!(prepared.graph().root.original, source);
        assert!(prepared.graph().root.source.starts_with(source));
        assert!(
            prepared
                .graph()
                .root
                .source
                .contains("[Tailscale Independent]")
        );
        let destination = &prepared.graph().new_documents[0].path;
        assert_eq!(destination.parent(), fixture.path.parent());
        assert_eq!(destination.extension().unwrap(), "dconf");
        assert!(!destination.exists());
        assert!(
            prepare_cached_named_tunnel_copy_graph_sources(
                &fixture.path,
                &fixture.cache,
                None,
                &section,
                "Independent",
                Some("stale"),
            )
            .await
            .is_err()
        );
        match changed {
            "tunnel" => {
                std::fs::write(&fixture.upstream, upstream.replace("1280", "1300")).unwrap()
            }
            "unselected" => {
                std::fs::write(&extra, "[Host]\nmock.example.test = 192.0.2.2\n").unwrap()
            }
            "destination" => std::fs::write(destination, "# foreign contents\n").unwrap(),
            "managed" => std::fs::write(
                &fixture.path,
                format!("#!MANAGED-CONFIG https://config.example.test/profile\n{source}"),
            )
            .unwrap(),
            _ => unreachable!(),
        }
        assert!(prepared.verify_sources().await.is_err());
        if changed == "managed" {
            assert!(
                prepare_cached_named_tunnel_copy_graph_sources(
                    &fixture.path,
                    &fixture.cache,
                    None,
                    &section,
                    "Independent",
                    None,
                )
                .await
                .is_err()
            );
        } else {
            assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
        }
        if changed == "destination" {
            assert_eq!(
                std::fs::read_to_string(destination).unwrap(),
                "# foreign contents\n"
            );
        } else {
            assert!(!destination.exists());
        }
    }
}

#[tokio::test]
async fn named_tunnel_copy_save_retains_offline_remote_namespace() {
    use crate::file::named_tunnel_editor::ProxyDraftMutation;
    use crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft;
    let fixture = Fixture::new();
    let url = "https://sources.example.test/tunnels/child";
    let text = format!(
        "[Proxy]\nOriginal = tailscale,section-name=Original\n[Tailscale Original]\n#!include {url} #!MACOS-ONLY\n[Rule]\nFINAL,DIRECT\n"
    );
    std::fs::write(&fixture.path, &text).unwrap();
    let cached = remote_cache::cache_file(&fixture.cache, "include", url);
    std::fs::create_dir_all(cached.parent().unwrap()).unwrap();
    let remote =
        "[Tailscale Original]\ninteractive-login=true\ncontrol-url=https://control.example.test\n";
    std::fs::write(&cached, remote).unwrap();
    let entry = profile::proxy_profile_entries(&text).unwrap().remove(0);
    let prepared = prepare_copied_named_tunnel_proxy_graph(
        &fixture.path,
        &fixture.path,
        &fixture.cache,
        None,
        entry.definition.unwrap(),
    )
    .await
    .unwrap();
    let definition = prepared.definition.clone();
    let save = std::sync::Arc::new(prepared.graph)
        .prepare_node_save(BoundNamedTunnelProxyDraft {
            profile_path: fixture.path.clone(),
            proxy_path: fixture.path.clone(),
            installed_dir: None,
            expected_binding: prepared.sources.sources.binding,
            mutation: ProxyDraftMutation::Duplicate {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                name: "Copy".into(),
                definition,
            },
            tunnel_sources: Vec::new(),
            acknowledge_shared_references: false,
        })
        .await
        .unwrap();
    let (remote_count, remote_text, has_remote_resource) =
        save.candidate_remote_document_summary(url);
    assert_eq!(remote_count, 1);
    assert_eq!(remote_text, Some(remote));
    assert!(has_remote_resource);
    assert_eq!(
        save.candidate_profile().sections_named("Tailscale").count(),
        2
    );
    assert!(
        save.plan()
            .new_documents
            .iter()
            .all(|document| !document.path.exists())
    );
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), text);
    assert_eq!(std::fs::read_to_string(cached).unwrap(), remote);
}

#[tokio::test]
async fn named_tunnel_copy_graph_sources_bind_offline_remote_cache_generation() {
    let fixture = Fixture::new();
    let child_url = "https://sources.example.test/tunnels/child";
    let leaf_url = "https://sources.example.test/tunnels/leaf";
    let source =
        format!("[Tailscale Original]\n#!include {child_url} #!MACOS-ONLY\n[Rule]\nFINAL,DIRECT\n");
    std::fs::write(&fixture.path, &source).unwrap();
    let child = remote_cache::cache_file(&fixture.cache, "include", child_url);
    let leaf = remote_cache::cache_file(&fixture.cache, "include", leaf_url);
    std::fs::create_dir_all(child.parent().unwrap()).unwrap();
    std::fs::write(
        &child,
        "[Tailscale Original]\n#!REQUIREMENT CORE_VERSION<0 #!include leaf\n",
    )
    .unwrap();
    let leaf_source = "[Tailscale Original]\nmtu = 1280\n";
    std::fs::write(&leaf, leaf_source).unwrap();
    let section = LinkedProfileSection {
        name: "Tailscale".into(),
        arg: Some("Original".into()),
    };
    let prepared = prepare_cached_named_tunnel_copy_graph_sources(
        &fixture.path,
        &fixture.cache,
        None,
        &section,
        "Independent",
        None,
    )
    .await
    .unwrap();
    assert_eq!(prepared.graph().new_documents.len(), 2);
    prepared.verify_sources().await.unwrap();
    std::fs::write(&leaf, leaf_source.replace("1280", "1300")).unwrap();
    assert!(prepared.verify_sources().await.is_err());
    std::fs::write(&leaf, leaf_source).unwrap();
    prepared.verify_sources().await.unwrap();
    let next = crate::runtime::provider::cache_generation::CacheGeneration::begin(&fixture.cache)
        .await
        .unwrap();
    next.prepare_commit().unwrap();
    next.commit().unwrap();
    assert!(prepared.verify_sources().await.is_err());
    assert_eq!(std::fs::read_to_string(&fixture.path).unwrap(), source);
    assert!(
        prepared
            .graph()
            .new_documents
            .iter()
            .all(|document| !document.path.exists())
    );
}
