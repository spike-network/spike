use super::*;

#[cfg(unix)]
#[tokio::test]
async fn editor_session_retirement_timeout_retains_the_graph_and_allows_acknowledged_retry() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let storage = draft_storage(&fixture);
    let lease = storage.lease().unwrap();
    let root = lease
        .directories()
        .cache_dir
        .parent()
        .unwrap()
        .to_path_buf();
    let inputs = EditorControl::new(&plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    let draft = EditorControl::new(&plane)
        .build_editor_draft_configuration(
            inputs,
            &crate::profile::parse_proxy_definition("direct").unwrap(),
            lease,
        )
        .await
        .unwrap();
    let graph = Arc::downgrade(&draft.snapshot);
    let (started, receiving) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let worker = draft
        .snapshot
        .dns
        .scope_proxy_editor_connectors(async {
            crate::runtime::dns::spawn_connector_blocking(move || {
                started.send(()).unwrap();
                blocked.recv().unwrap();
            })
        })
        .await
        .unwrap()
        .unwrap();
    receiving.await.unwrap();
    let mut session = draft.into_test_session(storage).unwrap();
    assert!(
        session
            .retire(std::time::Duration::from_millis(1))
            .await
            .is_err()
    );
    assert!(graph.upgrade().is_some());
    assert!(root.is_dir());
    release.send(()).unwrap();
    worker.await.unwrap();
    session
        .retire(std::time::Duration::from_secs(2))
        .await
        .unwrap();
    assert!(graph.upgrade().is_none());
    assert!(!root.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn editor_session_abandonment_closes_workers_but_preserves_storage() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let storage = draft_storage(&fixture);
    let lease = storage.lease().unwrap();
    let root = lease
        .directories()
        .cache_dir
        .parent()
        .unwrap()
        .to_path_buf();
    let inputs = EditorControl::new(&plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    let draft = EditorControl::new(&plane)
        .build_editor_draft_configuration(
            inputs,
            &crate::profile::parse_proxy_definition("direct").unwrap(),
            lease,
        )
        .await
        .unwrap();
    let dns = Arc::clone(&draft.snapshot.dns);
    let mut workers = tokio::task::JoinSet::new();
    dns.scope_proxy_editor_connectors(async {
        crate::runtime::dns::spawn_connector_task_in(&mut workers, std::future::pending::<()>());
    })
    .await
    .unwrap();
    let session = draft.into_test_session(storage).unwrap();
    drop(session);
    assert!(
        workers
            .join_next()
            .await
            .unwrap()
            .unwrap_err()
            .is_cancelled()
    );
    assert!(dns.scope_proxy_editor_connectors(async {}).await.is_err());
    assert!(root.is_dir());
    drop(dns);
    assert!(root.is_dir());
}

#[cfg(unix)]
#[tokio::test]
async fn editor_copy_graph_configuration_keeps_virtual_modules_and_keystore_bound() {
    use crate::named_tunnel::editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
    use crate::named_tunnel::sources::{BoundNamedTunnelProxyDraft, EditorNamedTunnelDraft};
    use crate::section::preview::{EditorKeystoreDraft, EditorKeystoreDraftSource};
    for with_keys in [false, true] {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let key = "01".repeat(32);
        let original = "[Proxy]\nOriginal = wireguard,section-name=Original\n[WireGuard Original]\n#!include Tunnel.conf #!MACOS-ONLY\n[Module]\nOverrides = Overrides.sgmodule\n[Keystore]\n#!include Keys.conf\n[Rule]\nFINAL,DIRECT\n";
        let tunnel = fixture.root.join("Tunnel.conf");
        let module = fixture.root.join("Overrides.sgmodule");
        let module_leaf = fixture.root.join("ModuleLeaf.conf");
        let keys = fixture.root.join("Keys.conf");
        let tunnel_source = format!(
            "[WireGuard Original]\nprivate-key = {key}\nself-ip = 192.0.2.2\nmtu = 1280\npeer = (public-key={key},endpoint=wg.example.test:51820,allowed-ips=192.0.2.0/24)\n"
        );
        let module_source = "[WireGuard Original]\n#!include ModuleLeaf.conf #!IOS-ONLY\n";
        let module_leaf_source = "[WireGuard Original]\nmtu = 1340\n";
        let key_source = "[Keystore]\nCA = type=p12,base64=bW9jaw==,password=mock-pass\n";
        for (path, text) in [
            (&fixture.edited, original),
            (&tunnel, &tunnel_source),
            (&module, module_source),
            (&module_leaf, module_leaf_source),
            (&keys, key_source),
        ] {
            std::fs::write(path, text).unwrap();
        }
        let entry = crate::profile::proxy_profile_entries(original)
            .unwrap()
            .remove(0);
        let installed = fixture.directories.state_dir.join("modules");
        let prepared = crate::unlink::transaction::prepare_copied_named_tunnel_proxy_graph(
            &fixture.edited,
            &fixture.edited,
            &fixture.directories.cache_dir,
            Some(&installed),
            entry.definition.clone().unwrap(),
        )
        .await
        .unwrap();
        let graph = Arc::new(prepared.graph);
        let copied_leaf = graph
            .graph()
            .new_documents
            .iter()
            .find(|document| document.origin == tunnel.canonicalize().unwrap())
            .unwrap()
            .path
            .clone();
        let copied_module = graph
            .graph()
            .new_documents
            .iter()
            .find(|document| document.origin == module_leaf.canonicalize().unwrap())
            .unwrap()
            .path
            .clone();
        let draft = BoundNamedTunnelProxyDraft {
            profile_path: fixture.edited.clone(),
            proxy_path: fixture.edited.clone(),
            installed_dir: Some(installed),
            expected_binding: prepared.sources.sources.binding.clone(),
            mutation: ProxyDraftMutation::Duplicate {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                name: "Copy".into(),
                definition: prepared.definition.clone(),
            },
            tunnel_sources: vec![
                NamedTunnelSourceDraft {
                    path: copied_leaf.clone(),
                    section: "WireGuard".into(),
                    name: prepared.sources.sources.name.clone(),
                    changes: vec![crate::profile::ProfileValueChange {
                        key: "self-ip".into(),
                        expected_value: "192.0.2.2".into(),
                        value: Some("192.0.2.3".into()),
                    }],
                    declarations: Vec::new(),
                    blocks: Vec::new(),
                },
                NamedTunnelSourceDraft {
                    path: copied_module,
                    section: "WireGuard".into(),
                    name: prepared.sources.sources.name.clone(),
                    changes: vec![crate::profile::ProfileValueChange {
                        key: "mtu".into(),
                        expected_value: "1340".into(),
                        value: Some("1360".into()),
                    }],
                    declarations: Vec::new(),
                    blocks: Vec::new(),
                },
            ],
            acknowledge_shared_references: false,
        };
        let key_entry = crate::profile::keystore_profile_entries(key_source)
            .unwrap()
            .remove(0);
        let keystore = with_keys.then(|| EditorKeystoreDraft {
            expected_binding: prepared.sources.namespace_binding.clone(),
            sources: vec![EditorKeystoreDraftSource {
                path: keys.clone(),
                original: key_source.into(),
                mutations: vec![crate::profile::KeystoreProfileMutation::Update {
                    line: key_entry.line,
                    expected_raw_line: key_entry.raw_line,
                    definition: crate::profile::KeystoreDefinition {
                        parameters: vec![
                            ("type".into(), "p12".into()),
                            ("base64".into(), "bW9jaw==".into()),
                            ("password".into(), "mock-next".into()),
                        ],
                    },
                }],
            }],
            steps: Vec::new(),
        });
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(
                &fixture.edited,
                Some(&prepared.sources.namespace_binding),
                7,
            )
            .await
            .unwrap();
        let storage = draft_storage(&fixture);
        crate::named_tunnel::sources::named_tunnel_draft_namespace(
            &inputs.sources,
            &prepared.definition,
            EditorNamedTunnelDraft {
                draft: serde_json::from_slice(&serde_json::to_vec(&draft).unwrap()).unwrap(),
                original_name: None,
                copy_graph: Some(graph.clone()),
            },
            keystore.as_ref(),
        )
        .await
        .unwrap();
        let configuration = EditorControl::new(&plane)
            .build_editor_draft_configuration_with_dependency_drafts(
                inputs,
                &prepared.definition,
                storage.lease().unwrap(),
                EditorDraftDependencies {
                    named_tunnel: Some(EditorNamedTunnelDraft {
                        draft,
                        original_name: None,
                        copy_graph: Some(graph.clone()),
                    }),
                    keystore,
                },
            )
            .await
            .unwrap();
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&configuration)
            .await
            .unwrap();
        let value = |name: &str, key: &str| {
            configuration
                .profile()
                .sections_named("WireGuard")
                .find(|section| section.arg.as_deref() == Some(name))
                .unwrap()
                .entries
                .iter()
                .find_map(|entry| match entry {
                    crate::profile::Entry::KeyValue {
                        key: item, value, ..
                    } if item == key => Some(value.as_str()),
                    _ => None,
                })
                .unwrap()
        };
        assert_eq!(value("Original", "self-ip"), "192.0.2.2");
        assert_eq!(value("Original", "mtu"), "1340");
        assert_eq!(
            value(&prepared.sources.sources.name, "self-ip"),
            "192.0.2.3"
        );
        assert_eq!(value(&prepared.sources.sources.name, "mtu"), "1360");
        let material = configuration
            .profile()
            .sections_named("Keystore")
            .flat_map(|section| &section.entries)
            .find_map(|entry| match entry {
                crate::profile::Entry::Named { name, body, .. } if name == "CA" => {
                    Some(crate::profile::resolve_keystore_definition(body).unwrap())
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(
            material.password.as_deref(),
            Some(if with_keys { "mock-next" } else { "mock-pass" })
        );
        assert!(matches!(
            &configuration
                .snapshot
                .engine
                .table()
                .find_leaf(configuration.target_policy())
                .unwrap()
                .outbound,
            crate::runtime::outbound::Outbound::WireGuard(_)
        ));
        assert_eq!(plane.state.load().revision, 7);
        assert!(
            graph
                .graph()
                .new_documents
                .iter()
                .all(|document| !document.path.exists())
        );
        std::fs::write(&copied_leaf, "# foreign\n").unwrap();
        assert!(
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&configuration)
                .await
                .is_err()
        );
        std::fs::remove_file(&copied_leaf).unwrap();
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&configuration)
            .await
            .unwrap();
        std::fs::write(&keys, format!("{key_source}# foreign\n")).unwrap();
        assert!(
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&configuration)
                .await
                .is_err()
        );
        std::fs::write(&keys, key_source).unwrap();
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&configuration)
            .await
            .unwrap();
        let mut session = configuration.into_test_session(storage).unwrap();
        session
            .retire(std::time::Duration::from_secs(2))
            .await
            .unwrap();
        for (path, text) in [
            (&fixture.edited, original),
            (&tunnel, &tunnel_source),
            (&module, module_source),
            (&module_leaf, module_leaf_source),
            (&keys, key_source),
        ] {
            assert_eq!(std::fs::read_to_string(path).unwrap(), text);
        }
        assert!(
            graph
                .graph()
                .new_documents
                .iter()
                .all(|document| !document.path.exists())
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn editor_draft_configuration_compiles_unsaved_parameters_and_owns_storage() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let original = "[Proxy]\nOriginal = http, saved.example.test, 8000\n__spike_editor_draft_0 = direct\n[Proxy Group]\nDependency = select, __spike_editor_draft_0\n[Rule]\nFINAL,Original\n";
    std::fs::write(&fixture.edited, original).unwrap();
    let inputs = EditorControl::new(&plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    let definition = crate::profile::parse_proxy_definition(
        "http, draft.example.test, 8080, username=mock-user, password=mock-pass, underlying-proxy=Dependency",
    ).unwrap();
    let mut storage = draft_storage(&fixture);
    let draft = EditorControl::new(&plane)
        .build_editor_draft_configuration(inputs, &definition, storage.lease().unwrap())
        .await
        .unwrap();
    EditorControl::new(&plane)
        .verify_editor_draft_configuration(&draft)
        .await
        .unwrap();
    assert_eq!(draft.target_policy(), "__spike_editor_draft_1");
    let leaf = draft
        .snapshot
        .engine
        .table()
        .find_leaf(draft.target_policy())
        .unwrap();
    assert_eq!(leaf.underlying.as_deref(), Some("Dependency"));
    match &leaf.outbound {
        crate::runtime::outbound::Outbound::Http {
            server,
            port,
            username,
            password,
            ..
        } => {
            assert_eq!(server, "draft.example.test");
            assert_eq!(*port, 8080);
            assert_eq!(username.as_deref(), Some("mock-user"));
            assert_eq!(password.as_deref(), Some("mock-pass"));
        }
        _ => panic!("draft did not compile an HTTP outbound"),
    }
    assert!(matches!(
        draft
            .snapshot
            .engine
            .table()
            .find_leaf("Original")
            .unwrap()
            .outbound,
        crate::runtime::outbound::Outbound::Http { port: 8000, .. }
    ));
    assert_eq!(
        serde_json::to_value(draft.profile()).unwrap(),
        serde_json::to_value(draft.inputs.profile()).unwrap()
    );
    assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), original);
    assert!(
        !plane
            .current()
            .engine
            .table()
            .has_policy(draft.target_policy())
    );
    assert!(!plane.current().engine.table().has_policy("Dependency"));
    assert!(storage.cleanup().is_err());
    let engine = Arc::downgrade(&draft.snapshot.engine);
    let dns = Arc::downgrade(&draft.snapshot.dns);
    std::fs::write(&fixture.edited, "[Rule]\nFINAL,DIRECT\n").unwrap();
    assert!(
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .is_err()
    );
    drop(draft);
    assert!(engine.upgrade().is_none());
    assert!(dns.upgrade().is_none());
    storage.cleanup().unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn editor_draft_graph_retains_its_own_storage_until_last_dependency_release() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let inputs = EditorControl::new(&plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    let definition = crate::profile::parse_proxy_definition("direct").unwrap();
    let mut storage = draft_storage(&fixture);
    let mut foreign = draft_storage(&fixture);
    let draft = EditorControl::new(&plane)
        .build_editor_draft_configuration(inputs, &definition, storage.lease().unwrap())
        .await
        .unwrap();
    let engine = Arc::clone(&draft.snapshot.engine);
    let dns = Arc::clone(&draft.snapshot.dns);
    assert!(
        engine
            .bind_editor_storage(foreign.lease().unwrap())
            .is_err()
    );
    foreign.cleanup().unwrap();
    assert!(
        engine
            .bind_editor_storage(storage.lease().unwrap())
            .is_err()
    );
    assert!(plane.current().engine.editor_storage_lease().is_none());
    assert!(
        plane
            .current()
            .engine
            .bind_editor_storage(storage.lease().unwrap())
            .is_err()
    );
    let root = storage.lease().unwrap().directories().runtime_dir.clone();
    drop(draft);
    assert!(storage.cleanup().is_err());
    engine.editor_storage_lease().unwrap().verify().unwrap();
    drop(engine);
    // The resolver owns its outbound engine even after the root draft and
    // direct engine references have been released.
    assert!(storage.cleanup().is_err());
    assert!(root.is_dir());
    drop(dns);
    storage.cleanup().unwrap();
    assert!(!root.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn source_editor_connectors_probe_unsaved_endpoint_and_retire_private_workers() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let source = plane.current();
    source
        .router
        .set_outbound_mode(crate::runtime::router::OutboundMode::Direct, None);
    let edited = "[General]\nipv6 = true\nread-etc-hosts = false\ndns-server = 203.0.113.53\n[Host]\ndraft.example.test = 192.0.2.20\n[Rule]\nFINAL,REJECT\n";
    std::fs::write(&fixture.edited, edited).unwrap();
    let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let definition = crate::profile::parse_proxy_definition(&format!(
        "http, 127.0.0.1, {}, username=mock-user, password=mock-pass",
        endpoint.local_addr().unwrap().port()
    ))
    .unwrap();
    let mut storage = draft_storage(&fixture);
    let inputs = EditorControl::new(&plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    let draft = EditorControl::new(&plane)
        .build_editor_draft_configuration(inputs, &definition, storage.lease().unwrap())
        .await
        .unwrap();
    assert_eq!(
        draft.snapshot.router.outbound_mode().0,
        crate::runtime::router::OutboundMode::Rule
    );
    assert_eq!(
        draft.snapshot.dns.config().servers,
        ["203.0.113.53:53".parse::<std::net::SocketAddr>().unwrap()]
    );
    assert!(draft.snapshot.engine.dial_options().ipv6);
    assert!(!draft.snapshot.engine.dial_options().read_etc_hosts);
    assert_eq!(
        draft.snapshot.dns.resolve("draft.example.test").await,
        ["192.0.2.20".parse::<std::net::IpAddr>().unwrap()]
    );
    assert!(source.dns.config().static_hosts.is_empty());
    assert!(source.dns.configure_source_editor_connectors().is_err());
    assert!(
        draft
            .snapshot
            .dns
            .configure_source_editor_connectors()
            .is_err()
    );
    let mut workers = tokio::task::JoinSet::new();
    workers.spawn(async move {
        let (mut stream, _) = endpoint.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let mut bytes = [0; 1024];
            let count = stream.read(&mut bytes).await.unwrap();
            assert!(count > 0 && request.len() + count <= 8192);
            request.extend_from_slice(&bytes[..count]);
        }
        let request = String::from_utf8(request).unwrap();
        assert!(request.starts_with("HEAD http://probe.example.test/check HTTP/1.1\r\n"));
        let expected = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            "mock-user:mock-pass",
        );
        assert!(
            request
                .lines()
                .any(|line| line.split_once(':').is_some_and(|(name, value)| name
                    .eq_ignore_ascii_case("Proxy-Authorization")
                    && value.trim() == format!("Basic {expected}")))
        );
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });
    let probe =
        draft
            .snapshot
            .dns
            .scope_proxy_editor_connectors(crate::runtime::group::http_probe_once(
                &draft.snapshot.engine,
                draft.target_policy(),
                "http://probe.example.test/check",
                Arc::clone(&draft.snapshot.dns),
            ));
    let (status, _, _) = tokio::time::timeout(std::time::Duration::from_secs(3), probe)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(status, 204);
    tokio::time::timeout(std::time::Duration::from_secs(3), workers.join_next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    draft
        .snapshot
        .dns
        .scope_proxy_editor_connectors(async {
            crate::runtime::dns::spawn_connector_task_in(
                &mut workers,
                std::future::pending::<()>(),
            );
        })
        .await
        .unwrap();
    draft
        .snapshot
        .dns
        .retire_proxy_editor_context(std::time::Duration::from_secs(2))
        .await
        .unwrap();
    assert!(
        workers
            .join_next()
            .await
            .unwrap()
            .unwrap_err()
            .is_cancelled()
    );
    let mut entered = false;
    assert!(
        draft
            .snapshot
            .dns
            .scope_proxy_editor_connectors(async { entered = true })
            .await
            .is_err()
    );
    assert!(!entered);
    assert!(
        source
            .dns
            .retire_proxy_editor_context(std::time::Duration::from_secs(1))
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), edited);
    assert_eq!(
        source.router.outbound_mode().0,
        crate::runtime::router::OutboundMode::Direct
    );
    assert!(storage.cleanup().is_err());
    drop(draft);
    storage.cleanup().unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn source_editor_draft_binds_interface_without_inheriting_active_general_settings() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let source = plane.current();
    let first = crate::runtime::outbound::InterfaceBinding::new("mock0", false, true).unwrap();
    let next = crate::runtime::outbound::InterfaceBinding::new("mock1", false, true).unwrap();
    source.engine.update_capture_interface(Some(first));
    let inputs = EditorControl::new(&plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    let mut storage = draft_storage(&fixture);
    let draft = EditorControl::new(&plane)
        .build_editor_draft_configuration(
            inputs,
            &crate::profile::parse_proxy_definition("direct").unwrap(),
            storage.lease().unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(draft.snapshot.engine.dial_options().interface, Some(first));
    EditorControl::new(&plane)
        .verify_editor_draft_configuration(&draft)
        .await
        .unwrap();
    // Deliberately bypass the event tracker: the physical binding itself
    // must detect an observed runtime mutation with the same revision.
    source.engine.update_capture_interface(Some(next));
    assert!(
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .is_err()
    );
    assert_eq!(draft.snapshot.engine.dial_options().interface, Some(first));
    source.engine.update_capture_interface(Some(first));
    EditorControl::new(&plane)
        .verify_editor_draft_configuration(&draft)
        .await
        .unwrap();
    drop(draft);
    storage.cleanup().unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn editor_draft_configuration_rejects_invalid_dependencies_and_retired_inputs() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let mut storage = draft_storage(&fixture);
    let invalid = crate::profile::parse_proxy_definition(
        "http, draft.example.test, 8080, password=mock-secret, underlying-proxy=Missing",
    )
    .unwrap();
    let inputs = EditorControl::new(&plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    let error = EditorControl::new(&plane)
        .build_editor_draft_configuration(inputs, &invalid, storage.lease().unwrap())
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(!error.contains("mock-secret"));
    assert!(!error.contains("draft.example.test"));
    let valid = crate::profile::parse_proxy_definition("direct").unwrap();
    let old = EditorControl::new(&plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    plane.state.store(fixture.snapshot(7).await);
    assert!(
        EditorControl::new(&plane)
            .build_editor_draft_configuration(old, &valid, storage.lease().unwrap())
            .await
            .is_err()
    );
    let current = EditorControl::new(&plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    let draft = EditorControl::new(&plane)
        .build_editor_draft_configuration(current, &valid, storage.lease().unwrap())
        .await
        .unwrap();
    plane.stop_token.cancel();
    assert!(
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .is_err()
    );
    drop(draft);
    storage.cleanup().unwrap();
}

#[cfg(all(unix, feature = "scripting"))]
#[tokio::test]
async fn editor_draft_configuration_rejects_changed_local_and_cached_script_contents() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/script?token=mock-secret",
        listener.local_addr().unwrap()
    );
    let local = fixture.root.join("Local.js");
    std::fs::write(&local, "true\n").unwrap();
    std::fs::create_dir_all(fixture.directories.cache_dir.join("scripts")).unwrap();
    let remote = crate::runtime::provider::remote_cache::cache_file(
        &fixture.directories.cache_dir,
        "scripts",
        &url,
    );
    std::fs::write(&remote, "$done({});\n").unwrap();
    let original = format!(
        "[Proxy]\nDraft = reject\n[Script]\nLocal = type=generic,script-path=Local.js\nRemote = type=generic,script-path={url}\n[Rule]\nFINAL,Draft\n"
    );
    std::fs::write(&fixture.edited, &original).unwrap();
    let inputs = EditorControl::new(&plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    let mut storage = draft_storage(&fixture);
    let definition = crate::profile::parse_proxy_definition("direct").unwrap();
    let draft = EditorControl::new(&plane)
        .build_editor_draft_configuration(inputs, &definition, storage.lease().unwrap())
        .await
        .unwrap();
    let captured = draft.snapshot.scripts.source_content_binding();
    EditorControl::new(&plane)
        .verify_editor_draft_configuration(&draft)
        .await
        .unwrap();
    std::fs::write(&local, " true \n").unwrap();
    assert!(
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .is_err()
    );
    std::fs::write(&local, "true\n").unwrap();
    EditorControl::new(&plane)
        .verify_editor_draft_configuration(&draft)
        .await
        .unwrap();
    std::fs::write(&remote, "$done({changed: true});\n").unwrap();
    assert!(
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .is_err()
    );
    assert_eq!(draft.snapshot.scripts.source_content_binding(), captured);
    assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), original);
    std::fs::remove_file(&remote).unwrap();
    let error = EditorControl::new(&plane)
        .verify_editor_draft_configuration(&draft)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(!error.contains("mock-secret"));
    assert!(!error.contains("http://"));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
    drop(draft);
    storage.cleanup().unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn editor_draft_configuration_binds_loaded_local_and_cached_policy_lists() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/policies?token=mock-secret",
        listener.local_addr().unwrap()
    );
    let local = fixture.root.join("Local.list");
    let local_text = "LocalNode = http, local.example.test, 8080\n";
    let remote_text = "RemoteNode = http, remote.example.test, 8081\n";
    std::fs::write(&local, local_text).unwrap();
    std::fs::create_dir_all(fixture.directories.cache_dir.join("policy-path")).unwrap();
    let remote = crate::runtime::provider::remote_cache::cache_file(
        &fixture.directories.cache_dir.join("policy-path"),
        "",
        &url,
    );
    std::fs::write(&remote, remote_text).unwrap();
    let original = format!(
        "[Proxy Group]\nLocal = select, policy-path=Local.list\nRemote = select, policy-path={url}\n[Rule]\nFINAL,Local\n"
    );
    std::fs::write(&fixture.edited, &original).unwrap();
    let inputs = EditorControl::new(&plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    let mut storage = draft_storage(&fixture);
    let definition = crate::profile::parse_proxy_definition(
        "http, draft.example.test, 8082, underlying-proxy=Remote",
    )
    .unwrap();
    let draft = EditorControl::new(&plane)
        .build_editor_draft_configuration(inputs, &definition, storage.lease().unwrap())
        .await
        .unwrap();
    let captured = draft.snapshot.engine.table().policy_path_content_binding();
    for _ in 0..3 {
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .unwrap();
    }
    assert!(draft.snapshot.engine.table().has_policy("LocalNode"));
    assert!(draft.snapshot.engine.table().has_policy("RemoteNode"));
    assert!(!plane.current().engine.table().has_policy("RemoteNode"));
    // A raw text change counts even when it leaves parsed endpoints unchanged.
    std::fs::write(&local, format!("{local_text}\n")).unwrap();
    assert!(
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .is_err()
    );
    std::fs::write(&local, local_text).unwrap();
    EditorControl::new(&plane)
        .verify_editor_draft_configuration(&draft)
        .await
        .unwrap();
    std::fs::write(&remote, "RemoteNode = http, changed.example.test, 8083\n").unwrap();
    assert!(
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .is_err()
    );
    assert_eq!(
        draft.snapshot.engine.table().policy_path_content_binding(),
        captured
    );
    assert!(matches!(
        draft
            .snapshot
            .engine
            .table()
            .find_leaf("RemoteNode")
            .unwrap()
            .outbound,
        crate::runtime::outbound::Outbound::Http { port: 8081, .. }
    ));
    std::fs::remove_file(&remote).unwrap();
    let error = EditorControl::new(&plane)
        .verify_editor_draft_configuration(&draft)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(!error.contains("mock-secret"));
    assert!(!error.contains("http://"));
    assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), original);
    assert_eq!(std::fs::read_to_string(&local).unwrap(), local_text);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
    drop(draft);
    storage.cleanup().unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn editor_draft_binds_nested_rule_sources_and_host_only_sets() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/rules?token=mock-secret",
        listener.local_addr().unwrap()
    );
    let root = fixture.root.join("Root.list");
    let child = fixture.root.join("Child.list");
    let host = fixture.root.join("Host.list");
    std::fs::write(&root, "RULE-SET,Child.list\n").unwrap();
    let child_text = "DOMAIN,nested.example.test\n";
    std::fs::write(&child, child_text).unwrap();
    let host_text = "host.example.test\n";
    std::fs::write(&host, host_text).unwrap();
    std::fs::create_dir_all(fixture.directories.cache_dir.join("ruleset")).unwrap();
    let remote = crate::runtime::provider::remote_cache::cache_file(
        &fixture.directories.cache_dir,
        "ruleset",
        &url,
    );
    let remote_text = "DOMAIN,remote.example.test\n";
    std::fs::write(&remote, remote_text).unwrap();
    let original = format!(
        "[Host]\nDOMAIN-SET:Host.list = 192.0.2.5\n[Rule]\nRULE-SET,Root.list,REJECT\nRULE-SET,{url},REJECT\nFINAL,DIRECT\n"
    );
    std::fs::write(&fixture.edited, &original).unwrap();
    let inputs = EditorControl::new(&plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    let mut storage = draft_storage(&fixture);
    let definition = crate::profile::parse_proxy_definition("direct").unwrap();
    let draft = EditorControl::new(&plane)
        .build_editor_draft_configuration(inputs, &definition, storage.lease().unwrap())
        .await
        .unwrap();
    let captured = draft.snapshot.ruleset_content_binding;
    EditorControl::new(&plane)
        .verify_editor_draft_configuration(&draft)
        .await
        .unwrap();
    for (path, original_text) in [
        (&child, child_text),
        (&host, host_text),
        (&remote, remote_text),
    ] {
        std::fs::write(path, format!("{original_text}\n")).unwrap();
        assert!(
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&draft)
                .await
                .is_err()
        );
        assert_eq!(draft.snapshot.ruleset_content_binding, captured);
        std::fs::write(path, original_text).unwrap();
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .unwrap();
    }
    std::fs::remove_file(&remote).unwrap();
    let error = EditorControl::new(&plane)
        .verify_editor_draft_configuration(&draft)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(!error.contains("mock-secret"));
    assert!(!error.contains("http://"));
    assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), original);
    assert_eq!(std::fs::read_to_string(&child).unwrap(), child_text);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
    drop(draft);
    storage.cleanup().unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn editor_draft_geodata_tracks_process_overrides_without_mutating_active_readers() {
    const CHILD: &str = "SPIKE_TEST_EDITOR_GEODATA_CHILD";
    if std::env::var(CHILD).as_deref() != Ok("1") {
        let fixture = Fixture::new();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/fixtures");
        let country = fixture.root.join("Country.mmdb");
        let asn = fixture.root.join("ASN.mmdb");
        std::fs::copy(fixtures.join("GeoLite2-Country-Test.mmdb"), &country).unwrap();
        std::fs::copy(fixtures.join("GeoLite2-ASN-Test.mmdb"), &asn).unwrap();
        // Environment overrides belong only to this owned child, never to
        // the parallel test runner or the user's process environment.
        let name = format!(
            "{}::editor_draft_geodata_tracks_process_overrides_without_mutating_active_readers",
            module_path!().trim_start_matches("spike_editor::")
        );
        tokio::task::spawn_blocking(move || {
            struct Child(std::process::Child);
            impl Drop for Child {
                fn drop(&mut self) {
                    if self.0.try_wait().ok().flatten().is_none() {
                        let _ = self.0.kill();
                    }
                    let _ = self.0.wait();
                }
            }
            let _fixture = fixture;
            let mut child = Child(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", name.as_str(), "--nocapture"])
                    .env(CHILD, "1")
                    .env("SPIKE_GEOIP_DB", country)
                    .env("SPIKE_ASN_DB", asn)
                    .spawn()
                    .unwrap(),
            );
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
            loop {
                if let Some(status) = child.0.try_wait().unwrap() {
                    assert!(status.success(), "geodata override child failed: {status}");
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "geodata override child timed out"
                );
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        })
        .await
        .unwrap();
        return;
    }
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let country = crate::runtime::geoip::db_path(&fixture.directories.cache_dir);
    let asn = crate::runtime::geoip::asn_db_path(&fixture.directories.cache_dir);
    assert!(!country.starts_with(&fixture.root));
    assert!(!asn.starts_with(&fixture.root));
    let country_bytes = std::fs::read(&country).unwrap();
    let asn_bytes = std::fs::read(&asn).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/database?token=mock-secret",
        listener.local_addr().unwrap()
    );
    let original = format!(
        "[General]\ngeoip-maxmind-url = {url}\nasn-maxmind-url = {url}\n[Rule]\nFINAL,DIRECT\n"
    );
    std::fs::write(&fixture.edited, &original).unwrap();
    let inputs = EditorControl::new(&plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    let mut storage = draft_storage(&fixture);
    let definition = crate::profile::parse_proxy_definition("direct").unwrap();
    let draft = EditorControl::new(&plane)
        .build_editor_draft_configuration(inputs, &definition, storage.lease().unwrap())
        .await
        .unwrap();
    EditorControl::new(&plane)
        .verify_editor_draft_configuration(&draft)
        .await
        .unwrap();
    let captured = draft.snapshot.geoip.editor_source_binding();
    assert!(!Arc::ptr_eq(&draft.snapshot.geoip, &plane.current().geoip));
    std::fs::write(&country, &asn_bytes).unwrap();
    assert!(
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .is_err()
    );
    assert_eq!(
        draft.snapshot.geoip.database_info().unwrap().0,
        "GeoLite2-Country"
    );
    assert_eq!(
        plane.current().geoip.database_info().unwrap().0,
        "GeoLite2-Country"
    );
    std::fs::write(&country, &country_bytes).unwrap();
    EditorControl::new(&plane)
        .verify_editor_draft_configuration(&draft)
        .await
        .unwrap();
    std::fs::write(&asn, &country_bytes).unwrap();
    assert!(
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .is_err()
    );
    assert_eq!(
        draft.snapshot.geoip.asn_database_info().unwrap().0,
        "GeoLite2-ASN"
    );
    assert_eq!(
        plane.current().geoip.asn_database_info().unwrap().0,
        "GeoLite2-ASN"
    );
    std::fs::write(&asn, b"invalid MMDB mock-secret").unwrap();
    let error = EditorControl::new(&plane)
        .verify_editor_draft_configuration(&draft)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(!error.contains("mock-secret"));
    assert!(!error.contains(&asn.display().to_string()));
    std::fs::remove_file(&asn).unwrap();
    assert!(
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .is_err()
    );
    std::fs::write(&asn, &asn_bytes).unwrap();
    EditorControl::new(&plane)
        .verify_editor_draft_configuration(&draft)
        .await
        .unwrap();
    assert_eq!(draft.snapshot.geoip.editor_source_binding(), captured);
    assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), original);
    assert_eq!(std::fs::read(&country).unwrap(), country_bytes);
    assert_eq!(std::fs::read(&asn).unwrap(), asn_bytes);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
    drop(draft);
    storage.cleanup().unwrap();
}

#[tokio::test]
async fn saved_rewrite_edits_replace_execution_and_failed_reload_keeps_prior_snapshot() {
    use crate::runtime::http_inspect::{BodyDirection, UrlRewriteOutcome};

    async fn verify(snapshot: &RuntimeSnapshot, version: &str) {
        let inspect = &snapshot.http_inspect;
        assert_eq!(
            inspect
                .rewrite
                .apply_url_rewrite("http://probe.example.test/old", None, None,),
            UrlRewriteOutcome::Redirect {
                status: 307,
                location: format!("http://probe.example.test/{version}"),
            }
        );
        let mut request = vec![("X-Mock".into(), "original".into())];
        inspect
            .rewrite
            .apply_request_headers("http://probe.example.test/", &mut request)
            .unwrap();
        assert_eq!(request, vec![("X-Mock".into(), version.into())]);
        let mut response = vec![("Server".into(), "original".into())];
        inspect
            .rewrite
            .apply_response_headers("http://probe.example.test/", &mut response)
            .unwrap();
        assert_eq!(response, vec![("Server".into(), version.into())]);
        for direction in [BodyDirection::Request, BodyDirection::Response] {
            let mut body = b"original".to_vec();
            assert!(
                inspect
                    .body
                    .apply(direction, "http://probe.example.test/", &mut body)
            );
            assert_eq!(body, version.as_bytes());
        }
        let mapped = inspect
            .resolve_map_local("http://probe.example.test/local")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(mapped.status, 203);
        assert_eq!(mapped.body, version.as_bytes());
    }

    for included in [false, true] {
        let fixture = Fixture::new();
        let rules = "[URL Rewrite]\r\n^http://probe.example.test/old http://probe.example.test/first 307\r\n\
            [Header Rewrite]\r\nhttp-request ^http://probe.example.test/ header-replace X-Mock first\r\n\
            http-response ^http://probe.example.test/ header-replace Server first\r\n\
            [Body Rewrite]\r\nhttp-request ^http://probe.example.test/ original first\r\n\
            http-response ^http://probe.example.test/ original first\r\n\
            [Map Local]\r\n^http://probe.example.test/local data-type=text data=first status-code=203\r\n";
        let child = fixture.root.join("Rewrites.conf");
        let source = format!(
            "[General]\r\ndns-server=192.0.2.53\r\n{}[Rule]\r\nFINAL,DIRECT\r\n",
            if included {
                "[URL Rewrite]\r\n#!include Rewrites.conf\r\n\
                [Header Rewrite]\r\n#!include Rewrites.conf\r\n\
                [Body Rewrite]\r\n#!include Rewrites.conf\r\n\
                [Map Local]\r\n#!include Rewrites.conf\r\n"
            } else {
                rules
            }
        );
        std::fs::write(&fixture.active, &source).unwrap();
        if included {
            std::fs::write(&child, rules).unwrap();
        }
        let plane = fixture.plane_with_default_listener(false).await;
        let old = plane.current();
        verify(&old, "first").await;
        let path = if included { &child } else { &fixture.active };
        let mut edited = std::fs::read_to_string(path).unwrap();
        for section in ["URL Rewrite", "Header Rewrite", "Body Rewrite", "Map Local"] {
            let entries =
                crate::runtime::http_inspect::editor::rewrite_editor_entries(&edited, section)
                    .unwrap();
            for entry in entries.into_iter().rev() {
                edited = crate::runtime::http_inspect::editor::edit_rewrite_editor_entry(
                    &edited,
                    section,
                    &crate::profile::RewriteProfileMutation::Update {
                        line: entry.entry.line,
                        expected_raw_line: entry.entry.raw_line,
                        body: entry.entry.body.replace("first", "second"),
                        comment: None,
                    },
                )
                .unwrap();
            }
        }
        std::fs::write(path, &edited).unwrap();
        plane.reload().await.unwrap();
        let saved = plane.current();
        assert_eq!(saved.revision, old.revision + 1);
        assert!(!Arc::ptr_eq(&old, &saved));
        verify(&saved, "second").await;
        verify(&old, "first").await;
        std::fs::write(path, edited.replace("^http://probe.example.test/old", "[")).unwrap();
        assert!(plane.reload().await.is_err());
        assert!(Arc::ptr_eq(&saved, &plane.current()));
        verify(&plane.current(), "second").await;
        std::fs::write(path, &edited).unwrap();
        if included {
            assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), source);
        }
    }
}

#[tokio::test]
async fn general_ipv6_edits_change_dns_answers_without_mutating_retained_snapshots() {
    async fn answers(snapshot: &RuntimeSnapshot, ipv6: bool) {
        let v4 = snapshot
            .dns
            .query_diagnostic("mapped.example.test", 1, false)
            .await
            .unwrap();
        assert_eq!(
            v4.addresses,
            ["192.0.2.20".parse::<std::net::IpAddr>().unwrap()]
        );
        let v6 = snapshot
            .dns
            .query_diagnostic("mapped.example.test", 28, false)
            .await
            .unwrap();
        assert_eq!(
            v6.addresses,
            if ipv6 {
                vec!["2001:db8::20".parse::<std::net::IpAddr>().unwrap()]
            } else {
                Vec::new()
            }
        );
        assert!(v4.cached || v4.source == "static-host");
        assert_eq!(snapshot.dns.config().ipv6, ipv6);
    }

    for included in [false, true] {
        let fixture = Fixture::new();
        let general = "[General]\nipv6=false\nread-etc-hosts=false\ndns-server=192.0.2.53\n";
        let source = format!(
            "{}[Host]\nmapped.example.test=192.0.2.20,2001:db8::20\n[Rule]\nFINAL,DIRECT\n",
            if included {
                "[General]\n#!include General.conf\n"
            } else {
                general
            }
        );
        std::fs::write(&fixture.active, &source).unwrap();
        let child = fixture.root.join("General.conf");
        if included {
            std::fs::write(&child, general).unwrap();
        }
        let plane = fixture.plane_with_default_listener(false).await;
        let old = plane.current();
        answers(&old, false).await;
        answers(&old, false).await;
        let path = if included { &child } else { &fixture.active };
        let original = std::fs::read_to_string(path).unwrap();
        let updated = crate::profile::update_general_profile_values(
            &original,
            &[crate::profile::GeneralValueChange {
                key: "ipv6".into(),
                expected_value: "false".into(),
                value: Some("true".into()),
            }],
        )
        .unwrap();
        std::fs::write(path, &updated).unwrap();
        plane.reload().await.unwrap();
        let enabled = plane.current();
        assert_eq!(enabled.revision, old.revision + 1);
        let first = plane
            .query_dns("mapped.example.test", 28, false, None)
            .await
            .unwrap();
        assert_eq!(first.revision, enabled.revision);
        assert_eq!(first.addresses, ["2001:db8::20"]);
        assert!(!first.cached);
        let cached = plane
            .query_dns("mapped.example.test", 28, false, None)
            .await
            .unwrap();
        assert!(cached.cached);
        answers(&enabled, true).await;
        answers(&old, false).await;

        std::fs::write(
            &fixture.active,
            source.replace("FINAL,DIRECT", "FINAL,Missing"),
        )
        .unwrap();
        assert!(plane.reload().await.is_err());
        assert_eq!(plane.current().revision, enabled.revision);
        answers(&plane.current(), true).await;
        std::fs::write(&fixture.active, &source).unwrap();
        std::fs::write(path, &original).unwrap();
        plane.reload().await.unwrap();
        let disabled = plane.current();
        assert_eq!(disabled.revision, enabled.revision + 1);
        answers(&disabled, false).await;
        answers(&enabled, true).await;
        answers(&old, false).await;
        assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), source);
    }
}

#[tokio::test]
async fn active_rewrite_reload_changes_http_responses_and_captured_requests() {
    use crate::runtime::inbound::{ConnectionActivity, InboundCtx};
    use base64::Engine as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn exchange(snapshot: &RuntimeSnapshot, redirect: bool, version: &str, method: &str) {
        let capture = Arc::new(crate::runtime::http_capture::HttpCaptureStore::new(
            snapshot
                .profile_path
                .parent()
                .unwrap()
                .join(format!("capture-{:032x}", rand::random::<u128>())),
        ));
        capture
            .configure(crate::runtime::ControlHttpCaptureSettings {
                enabled: true,
                capture_bodies: true,
                ..Default::default()
            })
            .await
            .unwrap();
        let ctx = InboundCtx {
            router: Arc::clone(&snapshot.router),
            general: Arc::clone(&snapshot.general),
            dns: Arc::clone(&snapshot.dns),
            geoip: Arc::clone(&snapshot.geoip),
            proxy_auth: None,
            in_port: 18080,
            activity: ConnectionActivity::channel().0,
            udp_session_idle_timeout: std::time::Duration::from_secs(60),
            http_inspect: Arc::clone(&snapshot.http_inspect),
            http_capture: Arc::clone(&capture),
            process: Default::default(),
        };
        let (mut client, server) = tokio::io::duplex(16 * 1024);
        let path = if redirect { "redirect" } else { "old" };
        let request = format!(
            "{method} http://probe.example.test/{path} HTTP/1.1\r\nHost: probe.example.test\r\nX-Mock: original\r\nContent-Length: 8\r\nConnection: close\r\n\r\noriginal"
        );
        let (server_result, response) =
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(
                    crate::runtime::inbound::run_inspect_session(
                        &ctx,
                        &snapshot.engine,
                        server,
                        &[],
                        "127.0.0.1:18081".parse().unwrap(),
                        crate::runtime::http_inspect::InspectAction::InspectHttp {
                            host: "probe.example.test".into(),
                        },
                        80,
                    ),
                    async {
                        client.write_all(request.as_bytes()).await.unwrap();
                        let mut response = Vec::new();
                        client.read_to_end(&mut response).await.unwrap();
                        response
                    },
                )
            })
            .await
            .expect("HTTP exchange exceeded the test deadline");
        server_result.unwrap();
        let response = String::from_utf8(response).unwrap();
        let records = capture.records().await;
        assert_eq!(records.records.len(), 1);
        let record = capture.record(records.records[0].id).await.unwrap();
        assert!(record.error.is_none());
        assert!(record.request_headers.iter().any(|header| {
            header.name.eq_ignore_ascii_case("X-Mock") && header.value == version
        }));
        if redirect {
            assert!(response.starts_with("HTTP/1.1 307 "));
            assert!(response.contains(&format!(
                "Location: http://probe.example.test/{version}\r\n"
            )));
            assert_eq!(record.status_code, Some(307));
        } else {
            assert!(response.starts_with("HTTP/1.1 203 "));
            let expected_body = if method == "HEAD" { "" } else { version };
            assert!(response.ends_with(&format!("\r\n\r\n{expected_body}")));
            assert!(response.contains(&format!("Content-Length: {}\r\n", version.len())));
            assert_eq!(record.url, format!("http://probe.example.test/{version}"));
            assert_eq!(record.status_code, Some(203));
            let base64 = base64::engine::general_purpose::STANDARD;
            assert_eq!(
                base64.decode(record.request_body_base64.unwrap()).unwrap(),
                version.as_bytes()
            );
            assert_eq!(
                base64
                    .decode(record.response_body_base64.unwrap_or_default())
                    .unwrap(),
                expected_body.as_bytes()
            );
            assert_eq!(record.request_body_bytes, version.len() as u64);
            assert_eq!(record.response_body_bytes, expected_body.len() as u64);
            assert!(!record.request_body_truncated);
            assert!(!record.response_body_truncated);
        }
    }

    for included in [false, true] {
        let fixture = Fixture::new();
        let rules = "[URL Rewrite]\n^http://probe.example.test/redirect http://probe.example.test/first 307\n^http://probe.example.test/old http://probe.example.test/first header\n[Header Rewrite]\nhttp-request ^http://probe.example.test/ header-replace X-Mock first\n[Body Rewrite]\nhttp-request ^http://probe.example.test/ original first\n[Map Local]\n^http://probe.example.test/first data-type=text data=first status-code=203\n";
        let includes = ["URL Rewrite", "Header Rewrite", "Body Rewrite", "Map Local"]
            .map(|section| format!("[{section}]\n#!include Rewrites.conf\n"))
            .join("");
        let source = format!(
            "[General]\ndns-server=192.0.2.53\n{}[Rule]\nFINAL,DIRECT\n",
            if included { &includes } else { rules }
        );
        std::fs::write(&fixture.active, &source).unwrap();
        let child = fixture.root.join("Rewrites.conf");
        if included {
            std::fs::write(&child, rules).unwrap();
        }
        let plane = fixture.plane_with_default_listener(false).await;
        let old = plane.current();
        for redirect in [false, true] {
            for method in ["POST", "HEAD"] {
                exchange(&old, redirect, "first", method).await;
            }
        }
        let path = if included { &child } else { &fixture.active };
        let updated = std::fs::read_to_string(path)
            .unwrap()
            .replace("first", "second");
        std::fs::write(path, &updated).unwrap();
        plane.reload().await.unwrap();
        let saved = plane.current();
        assert_eq!(saved.revision, old.revision + 1);
        for redirect in [false, true] {
            for method in ["POST", "HEAD"] {
                exchange(&saved, redirect, "second", method).await;
                exchange(&old, redirect, "first", method).await;
            }
        }
        if included {
            assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), source);
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn editor_draft_binds_local_and_cached_mapping_contents_and_keeps_responses_frozen() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let local = fixture.root.join("Local.bin");
    let local_body = b"\0\xffmock-local";
    let remote_body = b"\0\xffmock-remote";
    std::fs::write(&local, local_body).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/body.bin?token=mock-secret",
        listener.local_addr().unwrap()
    );
    std::fs::create_dir_all(fixture.directories.cache_dir.join("map-local")).unwrap();
    let remote = crate::runtime::provider::remote_cache::cache_file(
        &fixture.directories.cache_dir,
        "map-local",
        &url,
    );
    std::fs::write(&remote, remote_body).unwrap();
    let original = format!(
        "[Map Local]\n^http://mock.example.test/local data=Local.bin\n^http://mock.example.test/remote data={url}\n[Rule]\nFINAL,DIRECT\n"
    );
    std::fs::write(&fixture.edited, &original).unwrap();
    let inputs = EditorControl::new(&plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    let mut storage = draft_storage(&fixture);
    let definition = crate::profile::parse_proxy_definition("direct").unwrap();
    let draft = EditorControl::new(&plane)
        .build_editor_draft_configuration(inputs, &definition, storage.lease().unwrap())
        .await
        .unwrap();
    EditorControl::new(&plane)
        .verify_editor_draft_configuration(&draft)
        .await
        .unwrap();
    assert!(!plane.current().http_inspect.has_map_local());
    let captured = draft
        .snapshot
        .http_inspect
        .map_local_content_binding()
        .unwrap();
    for (path, body, target) in [
        (&local, local_body.as_slice(), "local"),
        (&remote, remote_body.as_slice(), "remote"),
    ] {
        std::fs::write(path, b"changed").unwrap();
        assert!(
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&draft)
                .await
                .is_err()
        );
        let response = draft
            .snapshot
            .http_inspect
            .resolve_map_local(&format!("http://mock.example.test/{target}"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.body, body);
        assert_eq!(
            draft
                .snapshot
                .http_inspect
                .map_local_content_binding()
                .unwrap(),
            captured
        );
        std::fs::write(path, body).unwrap();
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .unwrap();
    }
    std::fs::remove_file(&remote).unwrap();
    let error = EditorControl::new(&plane)
        .verify_editor_draft_configuration(&draft)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(!error.contains("mock-secret"));
    assert!(!error.contains("http://"));
    assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), original);
    assert_eq!(std::fs::read(&local).unwrap(), local_body);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
    drop(draft);
    storage.cleanup().unwrap();
}
