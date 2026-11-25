use super::*;

#[tokio::test]
async fn cached_tunnel_rollback_rebinds_each_form_scope_and_rejects_external_changes() {
    use crate::file::named_tunnel_editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
    use crate::file::named_tunnel_sources::{
        BoundNamedTunnelProxyDraft, PublishedNamedTunnelSource,
    };
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let cache = fixture.0.join("cache");
    let tunnel = fixture.0.join("Shared.dconf");
    let other = fixture.0.join("Other.dconf");
    let url = "https://nodes.example.test/list?token=mock-secret";
    let source = format!(
        "[Proxy]\nLocal = tailscale, section-name=shared\nOther = tailscale, section-name=other\n#!include {url}\n[Tailscale shared]\nauth-key = mock-secret\n#!include Shared.dconf\n[Tailscale other]\nauth-key = mock-other-secret\n#!include Other.dconf\n[Rule]\nFINAL,DIRECT\n"
    );
    fs::write(&root, &source).unwrap();
    fs::write(&tunnel, "[Tailscale shared]\nmtu = 1280\n").unwrap();
    fs::write(&other, "[Tailscale other]\nmtu = 1400\n").unwrap();
    let remote = fixture.cache(
        &cache,
        url,
        "[Proxy]\nRemote = tailscale, section-name=shared\n",
    );
    let definition =
        crate::profile::parse_proxy_definition("tailscale,section-name=shared").unwrap();
    let other_definition =
        crate::profile::parse_proxy_definition("tailscale,section-name=other").unwrap();
    let snapshot =
        read_cached_named_tunnel_proxy_sources(&root, &root, &cache, None, &definition, None)
            .await
            .unwrap();
    let other_snapshot = read_cached_named_tunnel_proxy_sources(
        &root,
        &root,
        &cache,
        None,
        &other_definition,
        Some(&snapshot.namespace_binding),
    )
    .await
    .unwrap();
    let make_draft = |snapshot: &CachedNamedTunnelProxySources| {
        let entry = crate::profile::proxy_profile_entries(&source)
            .unwrap()
            .remove(0);
        let mut definition = definition.clone();
        definition
            .parameters
            .push(("test-timeout".into(), "3".into()));
        BoundNamedTunnelProxyDraft {
            profile_path: root.clone(),
            proxy_path: root.clone(),
            installed_dir: None,
            expected_binding: snapshot.sources.binding.clone(),
            mutation: ProxyDraftMutation::Update {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                definition,
            },
            tunnel_sources: vec![NamedTunnelSourceDraft {
                blocks: vec![],
                path: tunnel.canonicalize().unwrap(),
                section: "Tailscale".into(),
                name: "shared".into(),
                changes: vec![crate::profile::ProfileValueChange {
                    key: "mtu".into(),
                    expected_value: "1280".into(),
                    value: Some("1300".into()),
                }],
                declarations: vec![],
            }],
            acknowledge_shared_references: true,
        }
    };
    let plan = plan_cached_named_tunnel_proxy_edit(
        &cache,
        &snapshot.namespace_binding,
        make_draft(&snapshot),
    )
    .await
    .unwrap();
    let publish = |restore: bool| {
        plan.plan
            .documents
            .iter()
            .filter(|doc| doc.original != doc.source)
            .map(|doc| {
                let temporary = doc.path.with_extension("transaction");
                fs::write(
                    &temporary,
                    if restore { &doc.original } else { &doc.source },
                )
                .unwrap();
                fs::rename(temporary, &doc.path).unwrap();
                PublishedNamedTunnelSource {
                    path: doc.path.clone(),
                    identity: crate::file::management::fingerprint(&doc.path, None)
                        .unwrap()
                        .identity
                        .unwrap(),
                }
            })
            .collect::<Vec<_>>()
    };
    let published = publish(false);
    assert_eq!(published.len(), 2);
    verify_cached_named_tunnel_proxy_edit(&plan, Some(&published))
        .await
        .unwrap();
    assert!(
        rebind_cached_named_tunnel_proxy_sources_after_rollback(
            &plan,
            &published,
            &root,
            &definition,
            &snapshot.sources.binding
        )
        .await
        .is_err()
    );
    let restored = publish(true);
    assert!(
        rebind_cached_named_tunnel_proxy_sources_after_rollback(
            &plan,
            &published,
            &root,
            &definition,
            &snapshot.sources.binding
        )
        .await
        .is_err()
    );
    assert!(
        rebind_cached_named_tunnel_proxy_sources_after_rollback(
            &plan,
            &restored[..1],
            &root,
            &definition,
            &snapshot.sources.binding
        )
        .await
        .is_err()
    );
    let rebound = rebind_cached_named_tunnel_proxy_sources_after_rollback(
        &plan,
        &restored,
        &root,
        &definition,
        &snapshot.sources.binding,
    )
    .await
    .unwrap();
    let other_rebound = rebind_cached_named_tunnel_proxy_sources_after_rollback(
        &plan,
        &restored,
        &root,
        &other_definition,
        &other_snapshot.sources.binding,
    )
    .await
    .unwrap();
    assert_ne!(rebound.sources.binding, snapshot.sources.binding);
    assert_ne!(rebound.namespace_binding, snapshot.namespace_binding);
    assert_eq!(other_rebound.namespace_binding, rebound.namespace_binding);
    assert!(
        other_rebound
            .sources
            .documents
            .iter()
            .any(|doc| doc.path == other.canonicalize().unwrap())
    );
    assert!(
        plan_cached_named_tunnel_proxy_edit(
            &cache,
            &snapshot.namespace_binding,
            make_draft(&snapshot)
        )
        .await
        .is_err()
    );
    plan_cached_named_tunnel_proxy_edit(&cache, &rebound.namespace_binding, make_draft(&rebound))
        .await
        .unwrap();
    assert!(
        rebind_cached_named_tunnel_proxy_sources_after_rollback(
            &plan,
            &restored,
            &root,
            &other_definition,
            &snapshot.sources.binding
        )
        .await
        .is_err()
    );
    fs::write(&other, "[Tailscale other]\nmtu = 1420\n").unwrap();
    assert!(
        rebind_cached_named_tunnel_proxy_sources_after_rollback(
            &plan,
            &restored,
            &root,
            &definition,
            &snapshot.sources.binding
        )
        .await
        .is_err()
    );
    fs::write(&other, "[Tailscale other]\nmtu = 1400\n").unwrap();
    let remote_original = fs::read_to_string(&remote).unwrap();
    fs::write(
        &remote,
        format!("{remote_original}Added = tailscale,section-name=shared\n"),
    )
    .unwrap();
    assert!(
        rebind_cached_named_tunnel_proxy_sources_after_rollback(
            &plan,
            &restored,
            &root,
            &definition,
            &snapshot.sources.binding
        )
        .await
        .is_err()
    );
    fs::write(&remote, &remote_original).unwrap();
    rebind_cached_named_tunnel_proxy_sources_after_rollback(
        &plan,
        &restored,
        &root,
        &definition,
        &snapshot.sources.binding,
    )
    .await
    .unwrap();
    let published = publish(false);
    let generation = crate::runtime::provider::cache_generation::CacheGeneration::begin(&cache)
        .await
        .unwrap();
    generation.prepare_commit().unwrap();
    generation.commit().unwrap();
    assert!(
        verify_cached_named_tunnel_proxy_edit(&plan, Some(&published))
            .await
            .is_err()
    );
    verify_cached_named_tunnel_proxy_edit_publication(&plan, &published)
        .await
        .unwrap();
    assert!(
        verify_cached_named_tunnel_proxy_edit_publication(&plan, &[])
            .await
            .is_err()
    );
    assert!(
        verify_cached_named_tunnel_proxy_edit_publication(&plan, &restored)
            .await
            .is_err()
    );
    let restored = publish(true);
    let generation = crate::runtime::provider::cache_generation::CacheGeneration::begin(&cache)
        .await
        .unwrap();
    generation.prepare_commit().unwrap();
    generation.commit().unwrap();
    let recovered = rebind_cached_named_tunnel_proxy_sources_after_runtime_rollback(
        &plan,
        &restored,
        &root,
        &definition,
        &snapshot.sources.binding,
    )
    .await
    .unwrap();
    plan_cached_named_tunnel_proxy_edit(
        &cache,
        &recovered.namespace_binding,
        make_draft(&recovered),
    )
    .await
    .unwrap();
    let read = CacheRead::open(&cache).await.unwrap();
    let current_remote = remote_cache::cache_file(&read.root, "include", url);
    fs::write(
        &current_remote,
        format!("{remote_original}Added = tailscale,section-name=shared\n"),
    )
    .unwrap();
    assert!(
        rebind_cached_named_tunnel_proxy_sources_after_runtime_rollback(
            &plan,
            &restored,
            &root,
            &definition,
            &snapshot.sources.binding,
        )
        .await
        .is_err()
    );
    fs::write(&current_remote, &remote_original).unwrap();
    let replacement = fixture.0.join("external.conf");
    fs::write(&replacement, &source).unwrap();
    fs::rename(&replacement, &root).unwrap();
    assert!(
        rebind_cached_named_tunnel_proxy_sources_after_rollback(
            &plan,
            &restored,
            &root,
            &definition,
            &snapshot.sources.binding
        )
        .await
        .is_err()
    );
    assert_eq!(fs::read_to_string(&root).unwrap(), source);
}

#[tokio::test]
async fn cached_tunnel_plans_preserve_incomplete_reference_and_managed_source_protection() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let cache = fixture.0.join("cache");
    let tunnel = fixture.0.join("Tunnel.dconf");
    let url = "https://nodes.example.test/list?token=mock-secret";
    let source = format!(
        "[Proxy]\nLocal = tailscale, section-name=shared\n#!include {url}\n[Tailscale shared]\n#!include Tunnel.dconf\n[Rule]\nFINAL,DIRECT\n"
    );
    fs::write(&root, &source).unwrap();
    fs::write(
        &tunnel,
        "[Tailscale shared]\nauth-key = mock-secret\nmtu = 1280\n",
    )
    .unwrap();
    let remote = fixture.cache(
        &cache,
        url,
        "[Proxy]\nUnknown = tailscale, section-name=\"unterminated\n",
    );
    let definition =
        crate::profile::parse_proxy_definition("tailscale,section-name=shared").unwrap();
    let snapshot =
        read_cached_named_tunnel_proxy_sources(&root, &root, &cache, None, &definition, None)
            .await
            .unwrap();
    assert!(!snapshot.sources.references_complete);
    let make_draft = |snapshot: &CachedNamedTunnelProxySources, path: PathBuf| {
        let entry = crate::profile::proxy_profile_entries(&source)
            .unwrap()
            .remove(0);
        crate::file::named_tunnel_sources::BoundNamedTunnelProxyDraft {
            profile_path: root.clone(),
            proxy_path: root.clone(),
            installed_dir: None,
            expected_binding: snapshot.sources.binding.clone(),
            mutation: crate::file::named_tunnel_editor::ProxyDraftMutation::Update {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                definition: definition.clone(),
            },
            tunnel_sources: vec![crate::file::named_tunnel_editor::NamedTunnelSourceDraft {
                blocks: vec![],
                path,
                section: "Tailscale".into(),
                name: "shared".into(),
                changes: vec![crate::profile::ProfileValueChange {
                    key: "mtu".into(),
                    expected_value: "1280".into(),
                    value: Some("1300".into()),
                }],
                declarations: vec![],
            }],
            acknowledge_shared_references: true,
        }
    };
    assert!(
        plan_cached_named_tunnel_proxy_edit(
            &cache,
            &snapshot.namespace_binding,
            make_draft(&snapshot, tunnel.canonicalize().unwrap())
        )
        .await
        .is_err()
    );
    fs::write(
        &remote,
        "[Proxy]\nRemote = tailscale, section-name=shared\n",
    )
    .unwrap();
    fs::write(&tunnel, "#!MANAGED-CONFIG https://profiles.example.test/tunnel\n[Tailscale shared]\nauth-key = mock-secret\nmtu = 1280\n").unwrap();
    let managed =
        read_cached_named_tunnel_proxy_sources(&root, &root, &cache, None, &definition, None)
            .await
            .unwrap();
    assert!(managed.sources.references_complete);
    assert!(
        managed
            .sources
            .tunnel_sources
            .iter()
            .any(|physical| physical.path == tunnel.canonicalize().unwrap() && physical.read_only)
    );
    assert!(
        plan_cached_named_tunnel_proxy_edit(
            &cache,
            &managed.namespace_binding,
            make_draft(&managed, tunnel.canonicalize().unwrap())
        )
        .await
        .is_err()
    );
    assert!(
        plan_cached_named_tunnel_proxy_edit(
            &cache,
            &managed.namespace_binding,
            make_draft(&managed, remote.canonicalize().unwrap())
        )
        .await
        .is_err()
    );
    assert_eq!(fs::read_to_string(&root).unwrap(), source);
    assert!(!cache.join("remote-cache.lock").exists());
}

#[tokio::test]
async fn named_tunnel_context_rejects_invalid_reference_before_loading_sources() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Missing.conf");
    let cache = fixture.0.join("cache");
    for value in ["direct", "tailscale", "wireguard,section-name="] {
        let definition = crate::profile::parse_proxy_definition(value).unwrap();
        assert!(
            read_cached_named_tunnel_proxy_context(&root, &cache, None, &definition, None)
                .await
                .is_err()
        );
    }
    assert!(!root.exists());
    assert!(!cache.exists());
}

#[tokio::test]
async fn cached_section_validation_shares_complete_field_checks_across_local_and_remote_sources() {
    let key = "01".repeat(32);
    let wireguard_local = format!("private-key = {key}\nself-ip = 192.0.2.2\n");
    let wireguard_remote = format!(
        "peer = (public-key={key},allowed-ips=192.0.2.0/24,endpoint=wg.example.test:51820)\n"
    );
    let wireguard_invalid = format!("private-key = {key}\nself-ip = 2001:db8::2\n");
    let secret = "00".repeat(16);
    let mtproto_remote = format!("interface = 127.0.0.1\nsecret = {secret}\n");
    let cases = [
        (
            "WireGuard",
            Some("Tunnel"),
            wireguard_local.as_str(),
            wireguard_remote.as_str(),
            wireguard_invalid.as_str(),
        ),
        (
            "Tailscale",
            Some("Network"),
            "hostname = example\n",
            "auth-key = mock-secret\n",
            "interactive-login = true\n",
        ),
        (
            "MTProto",
            None,
            "port = 1234\n",
            mtproto_remote.as_str(),
            "port = 0\n",
        ),
        (
            "Testing",
            None,
            "download-concurrency = 4\n",
            "upload-size-limit = 8MiB\n",
            "download-concurrency = 4\nupload-size-limit = 9MiB\n",
        ),
        (
            "DHCP",
            None,
            "min-lease-time = 600\n",
            "max-lease-time = 86400\n",
            "min-lease-time = 172800\n",
        ),
        (
            "Snell Server",
            None,
            "version = 6\n",
            "mode = unshaped\npsk = mock-secret\n",
            "version = 1\n",
        ),
        (
            "Ponte",
            None,
            "client-proxy-name = One\n",
            "server-proxy-name = DIRECT,One\n",
            "client-proxy-name = Missing\n",
        ),
        (
            "Ruleset",
            Some("Members"),
            "DOMAIN,local.example.test\n",
            "DOMAIN,remote.example.test\n",
            "RULE-SET,Missing\n",
        ),
    ];
    for (section, arg, local, upstream, invalid) in cases {
        let fixture = Fixture::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/section?token=mock-secret",
            listener.local_addr().unwrap()
        );
        let root = fixture.0.join("Example.conf");
        let cache = fixture.0.join("cache");
        let header = format!(
            "[{section}{}]\n",
            arg.map_or(String::new(), |arg| format!(" {arg}"))
        );
        let source = format!(
            "{header}{local}#!include {url}\n[Proxy]\nOne = direct\n[Rule]\nFINAL,DIRECT\n"
        );
        fs::write(&root, &source).unwrap();
        let cached_path = fixture.cache(&cache, &url, &format!("{header}{upstream}"));
        let original_cache = fs::read(&cached_path).unwrap();
        let modified = fs::metadata(&cached_path).unwrap().modified().unwrap();
        let checked = validate_cached_section(&root, &cache, None, section, arg, None)
            .await
            .unwrap_or_else(|error| panic!("{section}: {error}"));
        assert_eq!(checked["valid"], true);
        assert!(!checked.to_string().contains("mock-secret"));
        validate_cached_section(
            &root,
            &cache,
            None,
            section,
            arg,
            checked["binding"].as_str(),
        )
        .await
        .unwrap();
        fs::write(&root, source.replace(local, invalid)).unwrap();
        let error = validate_cached_section(&root, &cache, None, section, arg, None)
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Cached section configuration is invalid",
            "{section}"
        );
        assert!(
            validate_cached_section(
                &root,
                &cache,
                None,
                section,
                arg,
                checked["binding"].as_str()
            )
            .await
            .is_err()
        );
        assert_eq!(fs::read(&cached_path).unwrap(), original_cache);
        assert_eq!(
            fs::metadata(&cached_path).unwrap().modified().unwrap(),
            modified
        );
        assert!(!cache.join("remote-cache.lock").exists());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn editor_namespace_classification_finds_nested_remote_and_enabled_modules_without_writes() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let child = fixture.0.join("Child.conf");
    let modules = fixture.0.join("modules");
    fs::write(
        &root,
        "[General]\n#!include Child.conf\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    fs::write(&child, "[General]\nloglevel = info\n").unwrap();
    assert_eq!(
        file_editor_namespace_info(&root, Some(&modules)).unwrap()["requires_cached_validation"],
        false
    );
    assert!(!modules.exists());
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    fs::write(
        &child,
        format!(
            "[General]\n#!include http://{}/upstream?token=mock-secret\n",
            server.local_addr().unwrap()
        ),
    )
    .unwrap();
    let result = file_editor_namespace_info(&root, Some(&modules)).unwrap();
    assert_eq!(result["requires_cached_validation"], true);
    assert!(!result.to_string().contains("mock-secret"));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(30), server.accept())
            .await
            .is_err()
    );
    fs::write(&child, "[General]\nloglevel = info\n").unwrap();
    fs::write(
        &root,
        "[Module]\nFeature = https://modules.example.test/feature.sgmodule\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    assert_eq!(
        file_editor_namespace_info(&root, Some(&modules)).unwrap()["requires_cached_validation"],
        true
    );
    fs::write(&root, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let catalog = crate::runtime::modules::ModuleCatalog::at(&modules);
    let local = fixture.0.join("Local.sgmodule");
    fs::write(&local, "[General]\nloglevel = info\n").unwrap();
    catalog
        .set_local_instance(&local, Some(true), None)
        .unwrap();
    assert_eq!(
        file_editor_namespace_info(&root, Some(&modules)).unwrap()["requires_cached_validation"],
        true
    );
    catalog
        .set_local_instance(&local, Some(false), None)
        .unwrap();
    assert_eq!(
        file_editor_namespace_info(&root, Some(&modules)).unwrap()["requires_cached_validation"],
        false
    );
    fs::write(modules.join("index.json"), "{\"modules\":[{\"name\":\"Feature\",\"url\":\"https://modules.example.test/feature.sgmodule\",\"file\":\"Feature.sgmodule\",\"enabled\":true}]}\n").unwrap();
    assert_eq!(
        file_editor_namespace_info(&root, Some(&modules)).unwrap()["requires_cached_validation"],
        true
    );
    fs::write(modules.join("index.json"), "invalid").unwrap();
    assert!(file_editor_namespace_info(&root, Some(&modules)).is_err());
}

#[tokio::test]
async fn cached_section_validation_requires_correct_names_and_bound_remote_members() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let cache = fixture.0.join("cache");
    let include_url = "https://config.example.test/sets?token=mock-secret";
    let resource_url = "https://rules.example.test/members?token=mock-secret";
    fs::write(
        &root,
        format!("[Ruleset Members]\n#!include {include_url}\n[Rule]\nFINAL,DIRECT\n"),
    )
    .unwrap();
    fixture.cache(
        &cache,
        include_url,
        &format!("[Ruleset Members]\nRULE-SET,{resource_url}\n"),
    );
    fs::create_dir_all(cache.join("ruleset")).unwrap();
    let resource = remote_cache::cache_file(&cache, "ruleset", resource_url);
    fs::write(&resource, "DOMAIN,example.test\n").unwrap();
    let checked = validate_cached_section(&root, &cache, None, "Ruleset", Some("Members"), None)
        .await
        .unwrap();
    for (section, arg) in [
        ("Ruleset", None),
        ("Ruleset", Some("Other")),
        ("DHCP", Some("Members")),
        ("Unknown", None),
    ] {
        let error = validate_cached_section(&root, &cache, None, section, arg, None)
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "Cached section configuration is invalid");
    }
    fs::write(&resource, "DOMAIN,changed.example.test\n").unwrap();
    assert!(
        validate_cached_section(
            &root,
            &cache,
            None,
            "Ruleset",
            Some("Members"),
            checked["binding"].as_str()
        )
        .await
        .is_err()
    );
    let nested_url = "https://rules.example.test/nested?token=mock-secret";
    fs::write(&resource, format!("RULE-SET,{nested_url}\n")).unwrap();
    assert!(
        validate_cached_section(&root, &cache, None, "Ruleset", Some("Members"), None)
            .await
            .is_err()
    );
    let nested = remote_cache::cache_file(&cache, "ruleset", nested_url);
    fs::write(&nested, "DOMAIN,nested.example.test\n").unwrap();
    validate_cached_section(&root, &cache, None, "Ruleset", Some("Members"), None)
        .await
        .unwrap();
    fs::remove_file(&nested).unwrap();
    fs::remove_file(&resource).unwrap();
    assert!(
        validate_cached_section(&root, &cache, None, "Ruleset", Some("Members"), None)
            .await
            .is_err()
    );
    assert!(!cache.join("remote-cache.lock").exists());
}

#[tokio::test]
async fn cached_server_module_validation_requires_complete_replacements() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let cache = fixture.0.join("cache");
    let module = fixture.0.join("Server.sgmodule");
    let source = "[MTProto]\ninterface = 127.0.0.1\nport = 1083\nsecret = 0123456789abcdef0123456789abcdef\n[Snell Server]\nport = 6160\npsk = mock-old\nversion = 1\n[Module]\nServer = Server.sgmodule\n[Rule]\nFINAL,DIRECT\n";
    fs::write(&root, source).unwrap();
    let replacement = "[MTProto]\ninterface = 127.0.0.1\nport = 1084\nsecret = 0123456789abcdef0123456789abcdef\n[Snell Server]\nport = 6161\npsk = mock-new\nversion = 6\nmode = unshaped\n";
    fs::write(&module, replacement).unwrap();
    let checked = validate_cached_section(&root, &cache, None, "MTProto", None, None)
        .await
        .unwrap();
    validate_cached_section(&root, &cache, None, "Snell Server", None, None)
        .await
        .unwrap();
    fs::write(
        &module,
        replacement.replace("secret = 0123456789abcdef0123456789abcdef\n", ""),
    )
    .unwrap();
    assert!(
        validate_cached_section(
            &root,
            &cache,
            None,
            "MTProto",
            None,
            checked["binding"].as_str()
        )
        .await
        .is_err()
    );
    let error = validate_cached_section(&root, &cache, None, "MTProto", None, None)
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "Cached section configuration is invalid");
    fs::write(&module, replacement.replace("psk = mock-new\n", "")).unwrap();
    let view = read_cached_section_view(&root, &cache, None, "Snell Server", None, None)
        .await
        .unwrap();
    assert!(!view["source"].as_str().unwrap().contains("psk ="));
    // Parse-only settings keep their existing field-validation boundary.
    validate_cached_section(&root, &cache, None, "Snell Server", None, None)
        .await
        .unwrap();
    assert_eq!(fs::read_to_string(&root).unwrap(), source);
    assert!(!cache.exists());
}

#[tokio::test]
async fn cached_section_validation_merges_installed_fields_and_rejects_module_changes() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let cache = fixture.0.join("cache");
    let modules = fixture.0.join("modules");
    fs::create_dir(&modules).unwrap();
    let module = modules.join("Feature.sgmodule");
    let key = "01".repeat(32);
    let peer = format!(
        "[WireGuard Tunnel]\npeer = (public-key={key},allowed-ips=192.0.2.0/24,endpoint=wg.example.test:51820)\n"
    );
    fs::write(&module, &peer).unwrap();
    fs::write(&root, format!("[WireGuard Tunnel]\nprivate-key = {key}\nself-ip = 192.0.2.2\ndns-server = 192.0.2.53\n[Module]\nFeature = https://modules.example.test/feature.sgmodule\n[Rule]\nFINAL,DIRECT\n")).unwrap();
    let checked = validate_cached_section(
        &root,
        &cache,
        Some(&modules),
        "WireGuard",
        Some("Tunnel"),
        None,
    )
    .await
    .unwrap();
    fs::write(&module, peer.replace("192.0.2.0/24", "192.0.2.0/25")).unwrap();
    assert!(
        validate_cached_section(
            &root,
            &cache,
            Some(&modules),
            "WireGuard",
            Some("Tunnel"),
            checked["binding"].as_str()
        )
        .await
        .is_err()
    );
    validate_cached_section(
        &root,
        &cache,
        Some(&modules),
        "WireGuard",
        Some("Tunnel"),
        None,
    )
    .await
    .unwrap();
    fs::write(&module, peer.replace("192.0.2.0/24", "2001:db8::/32")).unwrap();
    let error = validate_cached_section(
        &root,
        &cache,
        Some(&modules),
        "WireGuard",
        Some("Tunnel"),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(error.to_string(), "Cached section configuration is invalid");
    assert!(!cache.exists());
}

#[tokio::test]
async fn cached_edit_guard_allows_local_writes_and_rejects_changed_dependencies() {
    let fixture = Fixture::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/upstream?token=mock-secret",
        listener.local_addr().unwrap()
    );
    let root = fixture.0.join("Example.conf");
    let local = fixture.0.join("Local.conf");
    let cache = fixture.0.join("cache");
    let source =
        format!("[Proxy]\n#!include {url}\n[General]\n#!include Local.conf\n[Rule]\nFINAL,One\n");
    fs::write(&root, &source).unwrap();
    fs::write(&local, "[General]\nloglevel = info\n").unwrap();
    let upstream = fixture.cache(&cache, &url, "[Proxy]\nOne = direct\n");
    let modified = fs::metadata(&upstream).unwrap().modified().unwrap();
    let edited = [root.clone()];
    let before = validate_cached_document_edit(&root, &cache, None, &edited, None, None)
        .await
        .unwrap();
    let guard = before["guard_binding"].as_str().unwrap();
    let errors: Vec<String> = serde_json::from_value(before["error_ids"].clone()).unwrap();
    let candidate = source.replace("FINAL,One", "FINAL,DIRECT");
    let replacement = fixture.0.join("Replacement.conf");
    fs::write(&replacement, &candidate).unwrap();
    fs::rename(&replacement, &root).unwrap();
    let after =
        validate_cached_document_edit(&root, &cache, None, &edited, Some(guard), Some(&errors))
            .await
            .unwrap();
    assert_ne!(before["binding"], after["binding"]);
    assert_eq!(before["guard_binding"], after["guard_binding"]);
    assert_eq!(
        fs::metadata(&upstream).unwrap().modified().unwrap(),
        modified
    );
    fs::write(&local, "[General]\nloglevel = debug\n").unwrap();
    assert!(
        validate_cached_document_edit(&root, &cache, None, &edited, Some(guard), Some(&errors))
            .await
            .is_err()
    );
    fs::write(&local, "[General]\nloglevel = info\n").unwrap();
    fs::write(&upstream, "[Proxy]\nOne = reject\n").unwrap();
    assert!(
        validate_cached_document_edit(&root, &cache, None, &edited, Some(guard), Some(&errors))
            .await
            .is_err()
    );
    assert!(!after.to_string().contains("mock-secret"));
    assert!(!cache.join("remote-cache.lock").exists());
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn cached_edit_guard_preserves_old_errors_but_rejects_new_errors_and_graph_changes() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let local = fixture.0.join("Members.conf");
    let cache = fixture.0.join("cache");
    let source = "[Proxy]\n#!include Members.conf\n[Rule]\nFINAL,Missing\n";
    fs::write(&root, source).unwrap();
    fs::write(&local, "[Proxy]\nOne = direct\n").unwrap();
    let edited = [root.clone(), local.clone()];
    let before = validate_cached_document_edit(&root, &cache, None, &edited, None, None)
        .await
        .unwrap();
    let guard = before["guard_binding"].as_str().unwrap();
    let errors: Vec<String> = serde_json::from_value(before["error_ids"].clone()).unwrap();
    assert!(!errors.is_empty());
    assert!(errors.iter().all(|id| id.len() == 64));
    assert!(!before.to_string().contains("Missing"));
    fs::write(&local, "[Proxy]\nOne = reject\n").unwrap();
    validate_cached_document_edit(&root, &cache, None, &edited, Some(guard), Some(&errors))
        .await
        .unwrap();
    fs::write(&root, source.replace("Missing", "One")).unwrap();
    let fixed =
        validate_cached_document_edit(&root, &cache, None, &edited, Some(guard), Some(&errors))
            .await
            .unwrap();
    assert_eq!(fixed["error_ids"], serde_json::json!([]));
    fs::write(&root, source.replace("Missing", "NewMissing")).unwrap();
    assert!(
        validate_cached_document_edit(&root, &cache, None, &edited, Some(guard), Some(&errors))
            .await
            .is_err()
    );
    fs::write(&root, "[Proxy]\nOne = direct\n[Rule]\nFINAL,One\n").unwrap();
    assert!(
        validate_cached_document_edit(&root, &cache, None, &edited, Some(guard), Some(&errors))
            .await
            .is_err()
    );
    assert!(
        validate_cached_document_edit(&root, &cache, None, &edited, Some(guard), None)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn cached_edit_guard_rejects_unrelated_cache_and_installed_source_exclusions() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let cache = fixture.0.join("cache");
    let modules = fixture.0.join("modules");
    fs::create_dir(&modules).unwrap();
    let module = modules.join("Feature.sgmodule");
    fs::write(&module, "[General]\nloglevel = info\n").unwrap();
    let url = "https://config.example.test/profile?token=mock-secret";
    fs::write(&root, format!("[Proxy]\n#!include {url}\n[Module]\nFeature = https://modules.example.test/feature.sgmodule\n[Rule]\nFINAL,One\n")).unwrap();
    let cached = fixture.cache(&cache, url, "[Proxy]\nOne = direct\n");
    let unrelated = fixture.0.join("Unrelated.conf");
    fs::write(&unrelated, "[Rule]\nFINAL,DIRECT\n").unwrap();
    for excluded in [unrelated, cached, module] {
        let error =
            validate_cached_document_edit(&root, &cache, Some(&modules), &[excluded], None, None)
                .await
                .unwrap_err();
        assert!(!error.to_string().contains("mock-secret"));
    }
    #[cfg(unix)]
    {
        let alias = fixture.0.join("Alias.conf");
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        assert!(
            validate_cached_document_edit(&root, &cache, Some(&modules), &[alias], None, None)
                .await
                .is_err()
        );
    }
    assert!(!cache.join("remote-cache.lock").exists());
}

#[tokio::test]
async fn cached_edit_guard_rejects_cache_generation_and_module_index_changes() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let cache = fixture.0.join("cache");
    let modules = fixture.0.join("modules");
    fs::create_dir(&modules).unwrap();
    fs::write(&root, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let edited = [root.clone()];
    let before = validate_cached_document_edit(&root, &cache, Some(&modules), &edited, None, None)
        .await
        .unwrap();
    let errors: Vec<String> = serde_json::from_value(before["error_ids"].clone()).unwrap();
    let guard = before["guard_binding"].as_str().unwrap();
    let generation = crate::runtime::provider::cache_generation::CacheGeneration::begin(&cache)
        .await
        .unwrap();
    generation.prepare_commit().unwrap();
    generation.commit().unwrap();
    assert!(
        validate_cached_document_edit(
            &root,
            &cache,
            Some(&modules),
            &edited,
            Some(guard),
            Some(&errors)
        )
        .await
        .is_err()
    );
    let before = validate_cached_document_edit(&root, &cache, Some(&modules), &edited, None, None)
        .await
        .unwrap();
    fs::write(modules.join("index.json"), "{\"modules\":[]}\n").unwrap();
    assert!(
        validate_cached_document_edit(
            &root,
            &cache,
            Some(&modules),
            &edited,
            before["guard_binding"].as_str(),
            Some(&errors)
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn publication_guard_allows_cache_generation_changes_but_preserves_dependency_checks() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Example.conf");
    let local = fixture.0.join("Local.conf");
    let cache = fixture.0.join("cache");
    let modules = fixture.0.join("modules");
    fs::create_dir(&modules).unwrap();
    let url = "https://nodes.example.test/list";
    let rules_url = "https://rules.example.test/list";
    let remote_source = "[Proxy]\nOne = direct\n";
    fs::write(&root, format!("[Proxy]\n#!include {url}\n[General]\n#!include Local.conf\n[Rule]\nRULE-SET,{rules_url},DIRECT\nFINAL,One\n")).unwrap();
    fs::write(&local, "[General]\nloglevel = info\n").unwrap();
    fixture.cache(&cache, url, remote_source);
    let rules = remote_cache::cache_file(&cache, "ruleset", rules_url);
    fs::create_dir_all(rules.parent().unwrap()).unwrap();
    fs::write(&rules, "DOMAIN,example.test\n").unwrap();
    let edited = [root.clone()];
    let before = validate_cached_document_edit(&root, &cache, Some(&modules), &edited, None, None)
        .await
        .unwrap();
    let errors: Vec<String> = serde_json::from_value(before["error_ids"].clone()).unwrap();
    let strict = before["guard_binding"].as_str().unwrap();
    let publication = before["publication_guard_binding"].as_str().unwrap();
    let generation = crate::runtime::provider::cache_generation::CacheGeneration::begin(&cache)
        .await
        .unwrap();
    generation.prepare_commit().unwrap();
    generation.commit().unwrap();
    assert!(
        validate_cached_document_edit(
            &root,
            &cache,
            Some(&modules),
            &edited,
            Some(strict),
            Some(&errors)
        )
        .await
        .is_err()
    );
    let check = || {
        validate_cached_document_edit_with_guard(
            &root,
            &cache,
            Some(&modules),
            &edited,
            Some(publication),
            Some(&errors),
            CachedEditGuardKind::Publication,
        )
    };
    assert!(check().await.is_ok());
    let read = CacheRead::open(&cache).await.unwrap();
    let remote = remote_cache::cache_file(&read.root, "include", url);
    let rules = remote_cache::cache_file(&read.root, "ruleset", rules_url);
    fs::write(&remote, "[Proxy]\nOne = reject\n").unwrap();
    assert!(check().await.is_err());
    fs::write(&remote, remote_source).unwrap();
    fs::write(&rules, "DOMAIN,other.example.test\n").unwrap();
    assert!(check().await.is_err());
    fs::write(&rules, "DOMAIN,example.test\n").unwrap();
    assert!(check().await.is_ok());
    fs::write(modules.join("index.json"), "{\"modules\":[]}\n").unwrap();
    assert!(check().await.is_err());
    fs::remove_file(modules.join("index.json")).unwrap();
    let replacement = fixture.0.join("Replacement.conf");
    fs::write(&replacement, fs::read(&local).unwrap()).unwrap();
    fs::rename(replacement, &local).unwrap();
    assert!(check().await.is_err());
}

#[tokio::test]
async fn managed_linked_initialization_seeds_missing_cache_and_preserves_existing_upstream() {
    let fixture = Fixture::new();
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    let url = format!("http://{address}/folder/../managed?token=mock-secret");
    let normalized_url = format!("http://{address}/managed?token=mock-secret");
    let original = fixture.0.join("Original.conf");
    let candidate = fixture.0.join("Linked.conf");
    let cache = fixture.0.join("cache");
    let source = format!(
        "#!MANAGED-CONFIG {url}\n[General]\nloglevel = debug\n[Proxy]\nOne = direct\n[Rule]\nFINAL,One\n"
    );
    let selected = [
        crate::profile::LinkedProfileSection {
            name: "Proxy".into(),
            arg: None,
        },
        crate::profile::LinkedProfileSection {
            name: "Rule".into(),
            arg: None,
        },
    ];
    let editable = [crate::profile::LinkedProfileSection {
        name: "General".into(),
        arg: None,
    }];
    let linked =
        crate::profile::linked_managed_profile_edit_copy(&source, &selected, &editable).unwrap();
    fs::write(&original, &source).unwrap();
    fs::write(&candidate, &linked).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&original)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(1800))
        .unwrap();
    let original_modified = fs::metadata(&original).unwrap().modified().unwrap();
    let checked = initialize_managed_linked_document(
        &original, &source, &candidate, &selected, &editable, &cache, None,
    )
    .await
    .unwrap();
    validate_cached_document(&candidate, &cache, None, checked["binding"].as_str())
        .await
        .unwrap();
    let active = CacheRead::open(&cache).await.unwrap().root.clone();
    let cached = remote_cache::cache_file(&active, "include", &normalized_url);
    let initialized_generation = active.clone();
    assert_eq!(fs::read_to_string(&cached).unwrap(), source);
    assert_eq!(
        fs::metadata(&cached).unwrap().modified().unwrap(),
        original_modified
    );
    let upstream = "[Proxy]\nTwo = reject\n[Rule]\nFINAL,Two\n";
    fs::write(&cached, upstream).unwrap();
    initialize_managed_linked_document(
        &original, &source, &candidate, &selected, &editable, &cache, None,
    )
    .await
    .unwrap();
    let active = CacheRead::open(&cache).await.unwrap().root.clone();
    assert_eq!(active, initialized_generation);
    assert_eq!(
        fs::read_to_string(remote_cache::cache_file(
            &active,
            "include",
            &normalized_url
        ))
        .unwrap(),
        upstream
    );
    assert_eq!(fs::read_to_string(&original).unwrap(), source);
    assert_eq!(fs::read_to_string(&candidate).unwrap(), linked);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(30), server.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn managed_linked_initialization_rejects_changed_files_and_does_not_publish_invalid_cache() {
    let fixture = Fixture::new();
    let original = fixture.0.join("Original.conf");
    let candidate = fixture.0.join("Linked.conf");
    let cache = fixture.0.join("cache");
    let url = "https://config.example.test/managed?token=mock-secret";
    let source =
        format!("#!MANAGED-CONFIG {url}\n[General]\nloglevel = info\n[Rule]\nFINAL,DIRECT\n");
    let selected = [crate::profile::LinkedProfileSection {
        name: "Rule".into(),
        arg: None,
    }];
    let editable = [crate::profile::LinkedProfileSection {
        name: "General".into(),
        arg: None,
    }];
    let linked =
        crate::profile::linked_managed_profile_edit_copy(&source, &selected, &editable).unwrap();
    fs::write(&original, &source).unwrap();
    fs::write(&candidate, "keep").unwrap();
    assert!(
        initialize_managed_linked_document(
            &original, &source, &candidate, &selected, &editable, &cache, None
        )
        .await
        .is_err()
    );
    assert!(!cache.exists());
    fs::write(&candidate, &linked).unwrap();
    let cached = fixture.cache(&cache, url, "[Rule]\nFINAL,Missing\n");
    let baseline = crate::runtime::provider::cache_generation::CacheGeneration::begin(&cache)
        .await
        .unwrap();
    baseline.prepare_commit().unwrap();
    baseline.commit().unwrap();
    let before = CacheRead::open(&cache).await.unwrap().root.clone();
    let error = initialize_managed_linked_document(
        &original, &source, &candidate, &selected, &editable, &cache, None,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(!error.contains("mock-secret"));
    assert_eq!(CacheRead::open(&cache).await.unwrap().root.clone(), before);
    assert_eq!(
        fs::read_to_string(cached).unwrap(),
        "[Rule]\nFINAL,Missing\n"
    );
    assert_eq!(fs::read_to_string(candidate).unwrap(), linked);
    assert_eq!(fs::read_to_string(original).unwrap(), source);
}

#[tokio::test]
async fn cached_document_summary_counts_complete_local_and_remote_declarations() {
    let fixture = Fixture::new();
    let path = fixture.0.join("Profile.conf");
    let cache = fixture.0.join("cache");
    let child = fixture.0.join("Child.conf");
    let remote = "https://config.example.test/summary";
    fs::write(
        &child,
        "[Proxy]\nOne = direct\n[Rule]\nDOMAIN,local.example.test,One #!MACOS-ONLY\n",
    )
    .unwrap();
    fs::write(&path, format!("[Proxy]\n#!include Child.conf, {remote}\n[Rule]\n#!include Child.conf, {remote}\nFINAL,DIRECT\n")).unwrap();
    fixture.cache(
        &cache,
        remote,
        "[Proxy]\nTwo = reject\n[Rule]\nDOMAIN,remote.example.test,Two #!IOS-ONLY\n",
    );
    let original = fs::read(&path).unwrap();
    let checked = validate_cached_document(&path, &cache, None, None)
        .await
        .unwrap();
    assert_eq!(checked["summary"]["rule_declarations"], 3);
    assert_eq!(checked["summary"]["proxies"], 2);
    assert_eq!(fs::read(&path).unwrap(), original);
    let empty = fixture.0.join("Empty.conf");
    fs::write(&empty, "[General]\nloglevel = warning\n").unwrap();
    let empty = validate_cached_document(&empty, &cache, None, None)
        .await
        .unwrap();
    assert_eq!(empty["summary"]["rule_declarations"], 0);
    assert_eq!(empty["summary"]["proxies"], 0);
}

#[tokio::test]
async fn cached_document_validation_binds_complete_references_without_writes_or_fetches() {
    let fixture = Fixture::new();
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/source?token=mock-secret",
        server.local_addr().unwrap()
    );
    let path = fixture.0.join("Linked.conf");
    let cache = fixture.0.join("cache");
    fs::write(&path, format!("[Proxy]\n#!include {url}\n[Rule]\nFINAL,Remote\n[Script]\n#!include {url}\n[Host]\nexample.test = script:Resolver\n")).unwrap();
    let upstream =
        "[Proxy]\nRemote = direct\n[Script]\nResolver = type=dns,script-path=missing.js\n";
    let cached_file = fixture.cache(&cache, &url, upstream);
    let modified = fs::metadata(&cached_file).unwrap().modified().unwrap();
    let checked = validate_cached_document(&path, &cache, None, None)
        .await
        .unwrap();
    assert_eq!(checked["valid"], true);
    let binding = checked["binding"].as_str().unwrap();
    validate_cached_document(&path, &cache, None, Some(binding))
        .await
        .unwrap();
    assert!(!checked.to_string().contains("mock-secret"));
    assert_eq!(
        fs::metadata(&cached_file).unwrap().modified().unwrap(),
        modified
    );
    assert!(!cache.join("remote-cache.lock").exists());
    fs::write(
        &cached_file,
        "[Proxy]\nRemote = direct\n[Script]\nResolver = type=generic,script-path=missing.js\n",
    )
    .unwrap();
    assert!(
        validate_cached_document(&path, &cache, None, Some(binding))
            .await
            .is_err()
    );
    let error = validate_cached_document(&path, &cache, None, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("invalid declaration(s) or reference(s)"));
    assert!(!error.contains("mock-secret"));
    assert!(!error.contains(&url));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(30), server.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn cached_document_validation_rejects_missing_remote_and_changed_local_sources() {
    let fixture = Fixture::new();
    let path = fixture.0.join("Linked.conf");
    let local = fixture.0.join("Proxy.conf");
    let cache = fixture.0.join("cache");
    fs::write(&path, "[Proxy]\n#!include Proxy.conf\n[Rule]\nFINAL,One\n").unwrap();
    fs::write(&local, "[Proxy]\nOne = direct\n").unwrap();
    let checked = validate_cached_document(&path, &cache, None, None)
        .await
        .unwrap();
    fs::write(&local, "[Proxy]\nOne = reject\n").unwrap();
    assert!(
        validate_cached_document(&path, &cache, None, checked["binding"].as_str())
            .await
            .is_err()
    );
    assert!(!cache.exists());
    fs::write(&path, "[Proxy]\n#!include https://config.example.test/source?token=mock-secret\n[Rule]\nFINAL,One\n").unwrap();
    let error = validate_cached_document(&path, &cache, None, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(!error.contains("mock-secret"));
    assert!(!error.contains("https://"));
    assert!(!cache.exists());
}

#[tokio::test]
async fn cached_named_view_distinguishes_missing_and_empty_imported_sections() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Root.conf");
    let cache = fixture.0.join("cache");
    let mut source = String::new();
    let mut local = String::new();
    let mut remote = String::new();
    let url = "https://config.example.test/sections";
    for section in ["Ruleset", "WireGuard", "Tailscale"] {
        source.push_str(&format!(
            "[{section} Root]\n[{section} *]\n#!include Shared.dconf\n#!include {url}\n"
        ));
        local.push_str(&format!("[{section} Local]\n"));
        remote.push_str(&format!("[{section} Remote]\n"));
    }
    fs::write(&root, source).unwrap();
    fs::write(fixture.0.join("Shared.dconf"), local).unwrap();
    fixture.cache(&cache, url, &remote);
    for section in ["Ruleset", "WireGuard", "Tailscale"] {
        for (name, present) in [
            ("Root", true),
            ("Local", true),
            ("Remote", true),
            ("Created", false),
        ] {
            let view = read_cached_section_view(&root, &cache, None, section, Some(name), None)
                .await
                .unwrap();
            assert_eq!(view["kind"], "cached");
            assert_eq!(view["has_section"], present, "{section} {name}");
            assert_eq!(view["source"], format!("[{section} {name}]\n"));
        }
    }
}

#[tokio::test]
async fn nested_cached_preview_never_connects_and_binding_rejects_changed_sources() {
    let fixture = Fixture::new();
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/main?token=mock-secret",
        server.local_addr().unwrap()
    );
    let nested = format!("http://{}/nested", server.local_addr().unwrap());
    let path = fixture.0.join("Inactive.conf");
    let cache = fixture.0.join("cache");
    fs::write(
        &path,
        format!("[Host]\nlocal.example.test = 192.0.2.1\n#!include {url}\n"),
    )
    .unwrap();
    let cached = fixture.cache(
        &cache,
        &url,
        "[Host]\nremote.example.test = 192.0.2.2 #!MACOS-ONLY\n#!include nested\n",
    );
    fixture.cache(&cache, &nested, "[Host]\nnested.example.test = 192.0.2.3\n");
    let modified = fs::metadata(&cached).unwrap().modified().unwrap();
    let view = read_cached_section_view(
        &path,
        &cache,
        Some(&fixture.0.join("missing-modules")),
        "Host",
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(view["kind"], "cached");
    assert!(view["revision"].is_null());
    assert_eq!(view["remote_sources"].as_array().unwrap().len(), 2);
    assert!(view["source"].as_str().unwrap().contains("#!MACOS-ONLY"));
    assert!(!view["remote_sources"].to_string().contains("mock-secret"));
    assert_eq!(fs::metadata(&cached).unwrap().modified().unwrap(), modified);
    assert!(!cache.join("remote-cache.lock").exists());
    assert!(!fixture.0.join("missing-modules").exists());
    let binding = view["binding"].as_str().unwrap();
    read_cached_section_view(&path, &cache, None, "Host", None, Some(binding))
        .await
        .unwrap();
    fs::write(&cached, "[Host]\nchanged.example.test = 192.0.2.4\n").unwrap();
    assert!(
        read_cached_section_view(&path, &cache, None, "Host", None, Some(binding))
            .await
            .unwrap_err()
            .to_string()
            .contains("changed")
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(30), server.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn cached_ip_rewrite_views_preserve_order_and_read_only_source_bindings() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Profile.conf");
    let cache = fixture.0.join("cache");
    let url = "https://config.example.test/ip-rewrite";
    fs::write(
        &root,
        format!("[IP Rewrite]\n192.0.2.1 = reflect\n#!include {url}\n192.0.2.0/24 = drop\n[Module]\nRewrite = Rewrite.sgmodule\n[Rule]\nFINAL,DIRECT\n"),
    )
    .unwrap();
    fs::write(
        fixture.0.join("Rewrite.sgmodule"),
        "[IP Rewrite]\n2001:db8::/32 = reject #!IOS-ONLY\n",
    )
    .unwrap();
    let remote = "[IP Rewrite]\r\n192.0.2.2 = reject # retained\r\n";
    let remote_path = fixture.cache(&cache, url, remote);
    let view = read_cached_section_view(&root, &cache, None, "IP Rewrite", None, None)
        .await
        .unwrap();
    let source = view["source"].as_str().unwrap();
    let positions = [
        "2001:db8::/32 = reject",
        "192.0.2.1 = reflect",
        "192.0.2.2 = reject",
        "192.0.2.0/24 = drop",
    ]
    .map(|line| source.find(line).unwrap());
    assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(source.contains("#!IOS-ONLY"));
    let binding = view["binding"].as_str().unwrap();
    let id = hex::encode(Sha256::digest(url.as_bytes()));
    let document =
        read_cached_source_document(&root, &cache, None, "IP Rewrite", None, &id, binding)
            .await
            .unwrap();
    assert_eq!(document["source"], remote);
    assert_eq!(document["read_only"], true);
    assert_eq!(document["binding"], binding);
    fs::write(remote_path, "[IP Rewrite]\n192.0.2.2 = drop\n").unwrap();
    assert!(
        read_cached_section_view(&root, &cache, None, "IP Rewrite", None, Some(binding))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn cached_documents_preserve_raw_bytes_empty_origins_and_section_bindings() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Profile.conf");
    let cache = fixture.0.join("cache");
    let empty_url = "https://config.example.test/empty";
    let full_url = "https://config.example.test/full?token=mock-secret";
    fs::write(
        &root,
        format!("[Host]\n#!include {empty_url}, {full_url}\n"),
    )
    .unwrap();
    let empty = "# empty source comment\r\n[Host]\r\n# no mappings\r\n";
    let full = "# original source comment\r\n[Host]\r\nremote.example.test = 192.0.2.2 #!MACOS-ONLY\r\n[Proxy]\r\nUnused = direct\r\n";
    fixture.cache(&cache, empty_url, empty);
    let full_path = fixture.cache(&cache, full_url, full);
    let view = read_cached_section_view(&root, &cache, None, "Host", None, None)
        .await
        .unwrap();
    let sources = view["remote_sources"].as_array().unwrap();
    assert_eq!(sources.len(), 2);
    assert!(
        sources
            .iter()
            .all(|source| source["document_available"] == true)
    );
    let binding = view["binding"].as_str().unwrap();
    let empty_id = hex::encode(Sha256::digest(empty_url.as_bytes()));
    let full_id = hex::encode(Sha256::digest(full_url.as_bytes()));
    assert_eq!(sources[0]["id"], empty_id);
    let empty_view =
        read_cached_source_document(&root, &cache, None, "Host", None, &empty_id, binding)
            .await
            .unwrap();
    assert_eq!(empty_view["source"], empty);
    assert_eq!(empty_view["read_only"], true);
    assert!(empty_view["revision"].is_null());
    let document =
        read_cached_source_document(&root, &cache, None, "Host", None, &full_id, binding)
            .await
            .unwrap();
    assert_eq!(document["source"], full);
    assert_eq!(document["binding"], binding);
    assert!(!view["source"].as_str().unwrap().contains("Unused"));
    assert!(
        read_cached_source_document(&root, &cache, None, "Proxy", None, &full_id, binding)
            .await
            .is_err()
    );
    assert!(
        read_cached_source_document(&root, &cache, None, "Host", None, &"0".repeat(64), binding)
            .await
            .is_err()
    );
    fs::write(
        full_path,
        full.replace("original source comment", "changed comment only"),
    )
    .unwrap();
    assert!(
        read_cached_source_document(&root, &cache, None, "Host", None, &full_id, binding)
            .await
            .unwrap_err()
            .to_string()
            .contains("changed")
    );
}

#[tokio::test]
async fn missing_cache_is_read_only_and_does_not_expose_resource_credentials() {
    let fixture = Fixture::new();
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let path = fixture.0.join("Inactive.conf");
    let cache = fixture.0.join("missing-cache");
    fs::write(
        &path,
        format!(
            "[Host]\n#!include http://{}/private?token=mock-secret\n",
            server.local_addr().unwrap()
        ),
    )
    .unwrap();
    let error = read_cached_section_view(&path, &cache, None, "Host", None, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("unavailable"));
    assert!(!error.contains("mock-secret"));
    assert!(!error.contains("private"));
    assert!(!cache.exists());
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(30), server.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn generation_and_installed_module_sources_are_bound_without_runtime_startup() {
    let fixture = Fixture::new();
    let path = fixture.0.join("Profile.conf");
    fs::write(
        &path,
        "[Host]\n#!include https://config.example.test/host\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let cache = fixture.0.join("cache");
    let generation = cache.join("remote-generations/g-00000000000000000000000000000001");
    fixture.cache(
        &generation,
        "https://config.example.test/host",
        "[Host]\nfirst.example.test = 192.0.2.1\n",
    );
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
            "https://config.example.test/module",
            b"#!name=Mock\n[General]\nloglevel = verbose\n",
        )
        .unwrap();
    let index = fs::read(modules.join("index.json")).unwrap();
    let view = read_cached_section_view(&path, &cache, Some(&modules), "General", None, None)
        .await
        .unwrap();
    assert_eq!(view["has_section"], true);
    assert!(
        view["source"]
            .as_str()
            .unwrap()
            .contains("loglevel = verbose")
    );
    assert_eq!(fs::read(modules.join("index.json")).unwrap(), index);
    let successor = cache.join("remote-generations/g-00000000000000000000000000000002");
    fixture.cache(
        &successor,
        "https://config.example.test/host",
        "[Host]\nsecond.example.test = 192.0.2.2\n",
    );
    fs::write(successor.join("generation.lock"), "").unwrap();
    fs::write(
        cache.join("remote-cache.json"),
        r#"{"schema_version":1,"generation":"g-00000000000000000000000000000002"}"#,
    )
    .unwrap();
    assert!(
        read_cached_section_view(
            &path,
            &cache,
            Some(&modules),
            "General",
            None,
            view["binding"].as_str()
        )
        .await
        .unwrap_err()
        .to_string()
        .contains("changed")
    );
    let current = read_cached_section_view(&path, &cache, Some(&modules), "General", None, None)
        .await
        .unwrap();
    catalog.set_enabled("Mock", false).unwrap();
    assert!(
        read_cached_section_view(
            &path,
            &cache,
            Some(&modules),
            "General",
            None,
            current["binding"].as_str()
        )
        .await
        .is_err()
    );
}
