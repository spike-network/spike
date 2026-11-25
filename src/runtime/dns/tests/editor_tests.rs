use super::*;
use crate::runtime::outbound::DialOptions;
use crate::runtime::stats::RuntimeMetrics;

struct EditorDnsFixture {
    root: PathBuf,
    active: Arc<PolicyEngine>,
    editor: Arc<PolicyEngine>,
}

impl EditorDnsFixture {
    fn new(profile: &crate::profile::Profile) -> Self {
        let root = std::env::temp_dir().join(format!(
            "spike-editor-dns-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&root).unwrap();
        let engine = |name: &str| {
            let directories = crate::runtime::RuntimeDirectories {
                cache_dir: root.join(format!("{name}-cache")),
                state_dir: root.join(format!("{name}-state")),
                runtime_dir: root.join(format!("{name}-runtime")),
            };
            directories.prepare().unwrap();
            PolicyEngine::with_runtime_context(
                PolicyTable::from_profile(profile).unwrap(),
                DialOptions::default(),
                RuntimeMetrics::new(),
                directories,
            )
        };
        let active = engine("active");
        let editor = engine("editor");
        Self {
            root,
            active,
            editor,
        }
    }
}

impl Drop for EditorDnsFixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).unwrap();
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn editor_dns_wire_traffic_never_uses_the_active_engines_counters() {
    tokio::time::timeout(Duration::from_secs(4), async {
        let profile = parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
        let fixture = EditorDnsFixture::new(&profile);
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let source = crate::runtime::snapshot::new_dns_with_outbound(
            DnsConfig {
                servers: vec![server.local_addr().unwrap()],
                ipv6: false,
                use_system_resolvers: false,
                read_etc_hosts: false,
                ..Default::default()
            },
            Arc::new(Router::from_profile(&profile, fixture.root.clone())),
            fixture.active.clone(),
            GeoDb::empty(),
        );
        let (_, editor) = crate::runtime::snapshot::fork_proxy_editor_dns_context(
            &source,
            fixture.editor.clone(),
        )
        .unwrap();
        let peer = tokio::spawn(async move {
            let mut buffer = [0; 512];
            let (length, source) = server.recv_from(&mut buffer).await.unwrap();
            let response = super::a_response(&buffer[..length], Ipv4Addr::new(203, 0, 113, 12));
            server.send_to(&response, source).await.unwrap();
            (length, response.len())
        });
        let active_metrics = fixture.active.runtime_metrics();
        let addresses = active_metrics
            .outbound_traffic_context()
            .scope(editor.scope_proxy_editor_connectors(editor.resolve("editor.example.test")))
            .await
            .unwrap();
        assert_eq!(addresses, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 12))]);
        let (sent, received) = peer.await.unwrap();
        assert_eq!(
            active_metrics.interface_traffic_snapshot(),
            Default::default()
        );
        let observed = fixture
            .editor
            .runtime_metrics()
            .interface_traffic_snapshot();
        assert_eq!(
            observed.interfaces,
            vec![(
                "lo0".into(),
                spike_transport::PhysicalTrafficSnapshot {
                    sent_bytes: sent as u64,
                    received_bytes: received as u64,
                }
            )]
        );
        assert_eq!(observed.udp_unattributed, Default::default());
        editor
            .retire_proxy_editor_context(Duration::from_secs(1))
            .await
            .unwrap();
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn editor_physical_network_freezes_helper_view_and_rejects_incoherent_inputs() {
    let profile = parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
    let fixture = EditorDnsFixture::new(&profile);
    let helper = Arc::new(CaptureDnsContext::from_test_snapshot(
        "resolver #1\n nameserver[0] : 192.0.2.53\n\nDNS configuration (for scoped queries)\nresolver #1\n nameserver[0] : 192.0.2.53\n if_index : 1 (en0)\n",
    ));
    let source = crate::runtime::snapshot::new_dns_with_outbound(
        DnsConfig {
            capture_dns: Some(Arc::clone(&helper)),
            ..Default::default()
        },
        Arc::new(Router::from_profile(&profile, fixture.root.clone())),
        Arc::clone(&fixture.active),
        GeoDb::empty(),
    );
    assert!(
        source
            .capture_editor_physical_network(&fixture.editor)
            .is_err()
    );
    assert!(
        source
            .capture_editor_physical_network(&fixture.active)
            .is_err()
    );
    let interface = crate::runtime::outbound::InterfaceBinding::new("en0", false, false).unwrap();
    fixture.active.update_capture_interface(Some(interface));
    let physical = source
        .capture_editor_physical_network(&fixture.active)
        .unwrap();
    let mut cfg = DnsConfig {
        servers: vec!["203.0.113.53:53".parse().unwrap()],
        ..Default::default()
    };
    physical.configure_dns(&mut cfg).unwrap();
    let frozen = cfg.capture_dns.as_ref().unwrap();
    assert!(!Arc::ptr_eq(&helper, frozen));
    assert_eq!(
        cfg.servers,
        ["203.0.113.53:53".parse::<SocketAddr>().unwrap()]
    );
    assert_eq!(physical.interface(), Some(interface));
    physical.verify_source(&source, &fixture.active).unwrap();
    #[cfg(target_os = "macos")]
    {
        assert!(helper.rebind(CaptureDnsContext::from_test_snapshot(
            "resolver #1\n nameserver[0] : 203.0.113.53\n\nDNS configuration (for scoped queries)\nresolver #1\n nameserver[0] : 203.0.113.53\n if_index : 1 (en0)\n"
        )));
        assert!(physical.verify_source(&source, &fixture.active).is_err());
        let changed = source
            .capture_editor_physical_network(&fixture.active)
            .unwrap();
        changed.verify_source(&source, &fixture.active).unwrap();
    }
    let without_helper = crate::runtime::snapshot::new_dns_with_outbound(
        DnsConfig::default(),
        Arc::new(Router::from_profile(&profile, fixture.root.clone())),
        Arc::clone(&fixture.active),
        GeoDb::empty(),
    );
    assert!(
        physical
            .verify_source(&without_helper, &fixture.active)
            .is_err()
    );
    let plain = without_helper
        .capture_editor_physical_network(&fixture.active)
        .unwrap();
    assert!(plain.verify_source(&source, &fixture.active).is_err());
    let source_weak = Arc::downgrade(&source);
    drop(source);
    assert!(source_weak.upgrade().is_none());
    let context = ConnectorDnsContext::new(cfg.capture_dns.clone());
    context
        .scope(async {
            assert!(Arc::ptr_eq(&active_capture_dns().unwrap(), frozen));
        })
        .await;
}

#[cfg(unix)]
#[tokio::test]
async fn editor_context_retirement_preserves_ownership_until_tasks_and_children_exit() {
    use crate::runtime::ProxyEditorStorage;
    use crate::runtime::outbound::child_lifecycle::ManagedChild;
    let fixture = crate::runtime::editor_storage::tests::Fixture::new();
    let profile = parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
    let active = PolicyEngine::with_runtime_context(
        PolicyTable::from_profile(&profile).unwrap(),
        DialOptions::default(),
        RuntimeMetrics::new(),
        fixture.active.clone(),
    );
    let source = crate::runtime::snapshot::new_dns_with_outbound(
        DnsConfig {
            use_system_resolvers: false,
            read_etc_hosts: false,
            ..Default::default()
        },
        Arc::new(Router::from_profile(&profile, fixture.parent.clone())),
        Arc::clone(&active),
        GeoDb::empty(),
    );
    assert!(
        source
            .retire_proxy_editor_context(Duration::from_secs(1))
            .await
            .is_err()
    );
    let mut owner = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
    let lease = owner.lease().unwrap();
    let root = lease
        .directories()
        .cache_dir
        .parent()
        .unwrap()
        .to_path_buf();
    let (engine, _) = active
        .fork_proxy_editor_draft_with_storage(
            &crate::profile::parse_proxy_definition("direct").unwrap(),
            &profile,
            lease,
        )
        .await
        .unwrap();
    let (router, dns) =
        crate::runtime::snapshot::fork_proxy_editor_dns_context(&source, Arc::clone(&engine))
            .unwrap();
    for timeout in [Duration::ZERO, Duration::from_secs(31)] {
        assert!(dns.retire_proxy_editor_context(timeout).await.is_err());
    }
    let (child, context) = dns
        .scope_proxy_editor_connectors(async {
            let mut command = tokio::process::Command::new("sh");
            command
                .args(["-c", "read mock_value"])
                .stdin(std::process::Stdio::piped());
            (
                ManagedChild::spawn(&mut command, false).unwrap(),
                ConnectorDnsContext::current().unwrap(),
            )
        })
        .await
        .unwrap();
    let (started, receiving) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let worker = dns
        .scope_proxy_editor_connectors(async move {
            super::editor_tasks::spawn_blocking(move || {
                started.send(()).unwrap();
                blocked.recv().unwrap();
            })
        })
        .await
        .unwrap()
        .unwrap();
    receiving.await.unwrap();
    let error = dns
        .retire_proxy_editor_context(Duration::from_millis(1))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("tasks:"));
    assert!(error.to_string().contains("children:"));
    assert!(owner.cleanup().is_err());
    assert!(root.exists());
    let mut entered = false;
    assert!(
        dns.scope_proxy_editor_connectors(async { entered = true })
            .await
            .is_err()
    );
    assert!(!entered);
    context
        .scope(async {
            let mut command = tokio::process::Command::new("sh");
            command.args(["-c", "exit 0"]);
            assert!(ManagedChild::spawn(&mut command, false).is_err());
        })
        .await;
    release.send(()).unwrap();
    worker.await.unwrap();
    drop(child);
    dns.retire_proxy_editor_context(Duration::from_secs(2))
        .await
        .unwrap();
    drop(context);
    drop(dns);
    drop(router);
    drop(engine);
    owner.cleanup().unwrap();
    assert!(!root.exists());
    assert!(
        source
            .retire_proxy_editor_context(Duration::from_secs(1))
            .await
            .is_err()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn editor_storage_follows_forked_engine_dns_and_blocking_worker_lifetimes() {
    use crate::runtime::ProxyEditorStorage;
    use crate::runtime::editor_storage::tests::Fixture;
    let fixture = Fixture::new();
    let profile = parse_str(
        "[Proxy]\nSaved = direct\n[Rule]\nFINAL,DIRECT\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let active = PolicyEngine::with_runtime_context(
        PolicyTable::from_profile(&profile).unwrap(),
        DialOptions::default(),
        RuntimeMetrics::new(),
        fixture.active.clone(),
    );
    let sentinel = fixture.active.state_dir.join("mock-active-state");
    std::fs::write(&sentinel, b"preserve-active").unwrap();
    let mut owner = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
    let lease = owner.lease().unwrap();
    let cache = lease.directories().cache_dir.clone();
    let root = cache.parent().unwrap().to_path_buf();
    let (engine, _) = active
        .fork_proxy_editor_draft_with_storage(
            &crate::profile::parse_proxy_definition("direct").unwrap(),
            &profile,
            lease,
        )
        .await
        .unwrap();
    let source = crate::runtime::snapshot::new_dns_with_outbound(
        DnsConfig::default(),
        Arc::new(Router::from_profile(&profile, fixture.parent.clone())),
        active,
        GeoDb::empty(),
    );
    let (router, resolver) =
        crate::runtime::snapshot::fork_proxy_editor_dns_context(&source, Arc::clone(&engine))
            .unwrap();
    let moved = cache.with_file_name("held-cache");
    std::fs::rename(&cache, &moved).unwrap();
    crate::runtime::directories::ensure_private_directory(&cache).unwrap();
    let mut executed = false;
    assert!(
        resolver
            .scope_proxy_editor_connectors(async { executed = true })
            .await
            .is_err()
    );
    assert!(!executed);
    assert!(
        crate::runtime::snapshot::fork_proxy_editor_dns_context(&source, Arc::clone(&engine))
            .is_err()
    );
    std::fs::remove_dir(&cache).unwrap();
    std::fs::rename(&moved, &cache).unwrap();
    let (started, wait) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let worker = resolver
        .scope_proxy_editor_connectors(async move {
            super::editor_tasks::spawn_blocking(move || {
                started.send(()).unwrap();
                blocked.recv().unwrap();
            })
        })
        .await
        .unwrap()
        .unwrap();
    wait.await.unwrap();
    assert!(
        resolver
            .retire_proxy_editor_tasks(Duration::from_millis(1))
            .await
            .is_err()
    );
    drop(engine);
    drop(resolver);
    drop(router);
    assert!(owner.cleanup().is_err());
    assert!(root.exists());
    release.send(()).unwrap();
    worker.await.unwrap();
    owner.cleanup().unwrap();
    assert!(!root.exists());
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"preserve-active");
}

#[tokio::test]
async fn editor_dns_fork_retains_effective_hosts_but_not_cache_or_persistent_fake_state() {
    let profile = parse_str(
        "[General]\nread-etc-hosts = false\n[Host]\nstatic.example.test = 192.0.2.10\n[Rule]\nFINAL,DIRECT\n",
        &ParseOptions::default(),
    ).unwrap();
    let fixture = EditorDnsFixture::new(&profile);
    let router = Arc::new(Router::from_profile(&profile, fixture.root.clone()));
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = DnsConfig::from_general(&profile, &GeneralSettings::from_profile(&profile));
    cfg.servers = vec![upstream.local_addr().unwrap()];
    cfg.use_system_resolvers = false;
    cfg.fake_ip_enabled = true;
    let store = FakeIpStore::open(
        &fixture.root.join("profile.conf"),
        &fixture.active.runtime_directories().state_dir,
    )
    .await;
    let source = crate::runtime::snapshot::new_persistent_dns_with_outbound(
        cfg,
        router,
        Arc::clone(&fixture.active),
        GeoDb::empty(),
        Arc::clone(&store),
        None,
    )
    .await;
    let queries = tokio::spawn(async move {
        let mut buffer = [0_u8; 512];
        for last in [1, 2] {
            let (length, peer) = upstream.recv_from(&mut buffer).await.unwrap();
            upstream
                .send_to(
                    &a_response_with_ttl(&buffer[..length], Ipv4Addr::new(192, 0, 2, last), 300),
                    peer,
                )
                .await
                .unwrap();
        }
    });
    let resolve = |dns: Arc<DnsResolver>| async move {
        tokio::time::timeout(Duration::from_secs(3), dns.resolve("cached.example.test"))
            .await
            .unwrap()
    };
    assert_eq!(
        resolve(Arc::clone(&source)).await,
        vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
    );
    let active_fake = source
        .resolve_for_client("active-fake.example.test", 1)
        .await;
    assert_eq!(active_fake.len(), 1);
    let persisted = store.snapshot().await;
    assert_eq!(persisted.len(), 1);
    store.flush().await.unwrap();
    let persisted_disk = std::fs::read(store.path()).unwrap();
    let held = Arc::clone(&source.inflight_permits)
        .acquire_many_owned(MAX_DISTINCT_UPSTREAM_FLIGHTS as u32)
        .await
        .unwrap();
    let (_, fork) = crate::runtime::snapshot::fork_proxy_editor_dns_context(
        &source,
        Arc::clone(&fixture.editor),
    )
    .unwrap();
    assert_ne!(
        source.cache_token().resolver_id,
        fork.cache_token().resolver_id
    );
    assert_eq!(fork.metrics().await.cache_entries, 0);
    assert_eq!(fork.metrics().await.fake_ip_entries, 0);
    assert_eq!(
        fork.inflight_permits.available_permits(),
        MAX_DISTINCT_UPSTREAM_FLIGHTS
    );
    assert_eq!(fork.config().servers, source.config().servers);
    assert_eq!(fork.config().host_mappings, source.config().host_mappings);
    assert!(!fork.config().read_etc_hosts);
    assert!(!fork.config().use_system_resolvers);
    assert!(fork.config().fake_ip_enabled);
    assert_eq!(
        fork.resolve("static.example.test").await,
        vec!["192.0.2.10".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        resolve(Arc::clone(&fork)).await,
        vec!["192.0.2.2".parse::<IpAddr>().unwrap()]
    );
    queries.await.unwrap();
    let draft_fake = fork.resolve_for_client("draft-fake.example.test", 1).await;
    assert_eq!(draft_fake.len(), 1);
    assert_eq!(
        source.fake_ip_domain(active_fake[0]).await.as_deref(),
        Some("active-fake.example.test")
    );
    assert_eq!(
        fork.fake_ip_domain(draft_fake[0]).await.as_deref(),
        Some("draft-fake.example.test")
    );
    fork.flush().await.unwrap();
    assert_eq!(fork.metrics().await.fake_ip_entries, 0);
    assert_eq!(
        source.fake_ip_domain(active_fake[0]).await.as_deref(),
        Some("active-fake.example.test")
    );
    assert_eq!(store.snapshot().await, persisted);
    assert_eq!(std::fs::read(store.path()).unwrap(), persisted_disk);
    assert_eq!(
        resolve(Arc::clone(&source)).await,
        vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
    );
    drop(held);
    // Retire the fixture writer under its write lock before removing storage.
    store.prepare_retirement().await.commit();
}

#[tokio::test]
async fn editor_dns_fork_uses_its_own_router_for_dedicated_upstream_connections() {
    let profile = parse_str("[Rule]\nFINAL,REJECT\n", &ParseOptions::default()).unwrap();
    let fixture = EditorDnsFixture::new(&profile);
    let router = Arc::new(Router::from_profile(&profile, fixture.root.clone()));
    router.set_outbound_mode(crate::runtime::router::OutboundMode::Direct, None);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let source = crate::runtime::snapshot::new_dns_with_outbound(
        DnsConfig {
            encrypted: vec![EncryptedUpstream::Tcp {
                host: "127.0.0.1".into(),
                port: address.port(),
            }],
            encrypted_configured: true,
            follow_outbound: true,
            use_system_resolvers: false,
            read_etc_hosts: false,
            ..Default::default()
        },
        Arc::clone(&router),
        Arc::clone(&fixture.active),
        GeoDb::empty(),
    );
    let (fork_router, fork) = crate::runtime::snapshot::fork_proxy_editor_dns_context(
        &source,
        Arc::clone(&fixture.editor),
    )
    .unwrap();
    router.set_outbound_mode(crate::runtime::router::OutboundMode::Rule, None);
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let length = stream.read_u16().await.unwrap();
        let mut query = vec![0; length as usize];
        stream.read_exact(&mut query).await.unwrap();
        let answer = a_response(&query, Ipv4Addr::new(192, 0, 2, 20));
        stream.write_u16(answer.len() as u16).await.unwrap();
        stream.write_all(&answer).await.unwrap();
        // Keep the DNS stream alive until the resolver has consumed the reply.
        let mut byte = [0];
        let _ = stream.read(&mut byte).await;
    });
    assert_eq!(
        fork_router.outbound_mode().0,
        crate::runtime::router::OutboundMode::Direct
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), fork.resolve("routed.example.test"))
            .await
            .unwrap(),
        vec!["192.0.2.20".parse::<IpAddr>().unwrap()]
    );
    assert!(
        tokio::time::timeout(
            Duration::from_secs(3),
            source.resolve("routed.example.test")
        )
        .await
        .unwrap()
        .is_empty()
    );
    assert_eq!(router.rule_usage()[0].hits, 0);
    server.abort();
    let _ = server.await;
}

#[cfg(feature = "scripting")]
#[tokio::test(flavor = "multi_thread")]
async fn editor_dns_fork_keeps_loaded_host_scripts_and_private_store_writes() {
    use crate::runtime::provider::remote_cache::{RemoteCacheOptions, RemoteFetchPolicy};
    use crate::runtime::script::{ScriptRuntime, ScriptStore};

    let profile = parse_str(
        "[General]\nread-etc-hosts = false\n[Host]\n*.example.test = script:lookup\n[Script]\nlookup = type=dns,script-path=lookup.js,timeout=1\n[Rule]\nFINAL,DIRECT\n",
        &ParseOptions::default(),
    ).unwrap();
    let fixture = EditorDnsFixture::new(&profile);
    let path = fixture.root.join("lookup.js");
    std::fs::write(
        &path,
        "var count = Number($persistentStore.read('calls') || 0) + 1;\n\
         $persistentStore.write(String(count), 'calls');\n\
         $done({address: '192.0.2.' + count, ttl: 300});",
    )
    .unwrap();
    let store = ScriptStore::open(&fixture.active.runtime_directories().state_dir).unwrap();
    let scripts = ScriptRuntime::load(
        &profile,
        &fixture.root,
        Arc::clone(&store),
        &RemoteCacheOptions {
            cache_writes: false,
            ..Default::default()
        },
        &RemoteFetchPolicy::default(),
        1,
    )
    .await
    .unwrap();
    let router = Arc::new(Router::from_profile(&profile, fixture.root.clone()));
    router.attach_scripts(scripts);
    let mut cfg = DnsConfig::from_general(&profile, &GeneralSettings::from_profile(&profile));
    cfg.use_system_resolvers = false;
    cfg.servers.clear();
    let source = crate::runtime::snapshot::new_dns_with_outbound(
        cfg,
        router,
        Arc::clone(&fixture.active),
        GeoDb::empty(),
    );
    assert_eq!(
        source.resolve("script.example.test").await,
        vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
    );
    let store_path = fixture
        .active
        .runtime_directories()
        .state_dir
        .join("script-store.json");
    let disk = std::fs::read(&store_path).unwrap();
    std::fs::remove_file(path).unwrap();
    let (_, fork) = crate::runtime::snapshot::fork_proxy_editor_dns_context(
        &source,
        Arc::clone(&fixture.editor),
    )
    .unwrap();
    assert_eq!(
        fork.resolve("script.example.test").await,
        vec!["192.0.2.2".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(store.read("calls").as_deref(), Some("1"));
    assert_eq!(std::fs::read(&store_path).unwrap(), disk);
    assert_eq!(
        source.resolve("script.example.test").await,
        vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        source.resolve("active.example.test").await,
        vec!["192.0.2.2".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        fork.resolve("draft.example.test").await,
        vec!["192.0.2.3".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(store.read("calls").as_deref(), Some("2"));
}

#[test]
fn editor_dns_fork_rejects_missing_context_and_active_or_shared_storage_engines() {
    let profile = parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
    let fixture = EditorDnsFixture::new(&profile);
    let missing = DnsResolver::new(DnsConfig::default());
    assert!(
        crate::runtime::snapshot::fork_proxy_editor_dns_context(
            &missing,
            Arc::clone(&fixture.editor)
        )
        .is_err()
    );
    let source = crate::runtime::snapshot::new_dns_with_outbound(
        DnsConfig::default(),
        Arc::new(Router::from_profile(&profile, fixture.root.clone())),
        Arc::clone(&fixture.active),
        GeoDb::empty(),
    );
    assert!(
        crate::runtime::snapshot::fork_proxy_editor_dns_context(
            &source,
            Arc::clone(&fixture.active)
        )
        .is_err()
    );
    let shared_storage = PolicyEngine::with_runtime_context(
        PolicyTable::from_profile(&profile).unwrap(),
        DialOptions::default(),
        RuntimeMetrics::new(),
        fixture.active.runtime_directories().clone(),
    );
    assert!(
        crate::runtime::snapshot::fork_proxy_editor_dns_context(&source, shared_storage).is_err()
    );
}
