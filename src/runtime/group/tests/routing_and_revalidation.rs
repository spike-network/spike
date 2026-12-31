use super::*;

#[test]
fn per_policy_probe_settings_override_group_and_general_defaults() {
    let engine = engine_from_profile(
        r#"
[General]
proxy-test-url = http://general.example.test/204
test-timeout = 2
[Proxy]
Leaf = http, 127.0.0.1, 8080, test-url=http://leaf.example.test/204, test-timeout=45
[Proxy Group]
G = url-test, Leaf, url=http://group.example.test/204, timeout=5
"#,
    );
    let leaf = engine.table().find_leaf("Leaf").unwrap();
    assert_eq!(
        probe_test_url(leaf, &engine.table().proxy_test_url),
        "http://leaf.example.test/204"
    );
    assert_eq!(
        probe_timeout(leaf, engine.table().test_timeout),
        Duration::from_secs(45)
    );
}

#[test]
fn https_probe_defaults_and_policy_overrides_share_url_selection() {
    for key in ["proxy-test-url", "internet-test-url"] {
        let engine = engine_from_profile(&format!(
            "[General]\n{key}=https://general.example.test/204\n\
             [Proxy]\nDefault=http,127.0.0.1,8080\n\
             Explicit=http,127.0.0.1,8080,test-url=https://leaf.example.test:8443/204\n\
             [Proxy Group]\nG=url-test,Default,Explicit,url=https://ignored.example.test/204\n"
        ));
        for (name, expected) in [
            ("Default", "https://general.example.test/204"),
            ("Explicit", "https://leaf.example.test:8443/204"),
        ] {
            let leaf = engine.table().find_leaf(name).unwrap();
            assert_eq!(
                probe_test_url(leaf, &engine.table().proxy_test_url),
                expected
            );
        }
    }
}

#[test]
fn legacy_group_probe_url_is_ignored() {
    let engine = engine_from_profile(
        r#"
[General]
proxy-test-url = http://general.example.test/204
test-timeout = 2
[Proxy]
Leaf = http, 127.0.0.1, 8080
[Proxy Group]
G = url-test, Leaf, url=http://group.example.test/204, timeout=5
"#,
    );
    let leaf = engine.table().find_leaf("Leaf").unwrap();
    assert_eq!(
        probe_test_url(leaf, &engine.table().proxy_test_url),
        "http://general.example.test/204"
    );
    assert_eq!(
        probe_timeout(leaf, engine.table().test_timeout),
        Duration::from_secs(2)
    );
}

#[test]
fn probe_timeout_priority_is_leaf_then_global() {
    let engine = engine_from_profile(
        r#"
[General]
test-timeout = 2
[Proxy]
Leaf = http, 127.0.0.1, 8080
LeafExplicit = http, 127.0.0.1, 8080, test-timeout=9
[Proxy Group]
NoTimeout = url-test, Leaf
WithTimeout = url-test, Leaf, LeafExplicit, timeout=7
"#,
    );
    let global = engine.table().test_timeout;
    assert_eq!(global, Duration::from_secs(2));

    let with_timeout = engine.table().find_group("WithTimeout").unwrap();
    let leaf = engine.table().find_leaf("Leaf").unwrap();
    let leaf_explicit = engine.table().find_leaf("LeafExplicit").unwrap();

    // Group timeout= filters candidates and does not change a probe's budget.
    assert_eq!(probe_timeout(leaf, global), Duration::from_secs(2));
    // Leaf test-timeout beats group and global.
    assert_eq!(probe_timeout(leaf_explicit, global), Duration::from_secs(9));
    assert_eq!(with_timeout.timeout, Some(Duration::from_secs(7)));
}

#[test]
fn quic_dials_use_explicit_policy_timeout_then_general_timeout() {
    let engine = engine_from_profile(
        "[General]\ntest-timeout=12\n[Proxy]\n\
         Default = hysteria2, proxy.example.test, 443, password=mock-pass\n\
         Override = hysteria2, proxy.example.test, 443, password=mock-pass, test-timeout=4\n\
         Stream = http, proxy.example.test, 443, test-timeout=30\n",
    );
    let options = |name| {
        engine.leaf_quic_dial_options(
            engine.find_leaf(name).unwrap(),
            outbound::DialOptions::default(),
        )
    };
    assert_eq!(
        options("Default").quic_handshake_timeout,
        Some(Duration::from_secs(12))
    );
    assert_eq!(options("Default").timeout, Duration::from_secs(12));
    assert_eq!(
        options("Override").quic_handshake_timeout,
        Some(Duration::from_secs(4))
    );
    assert_eq!(options("Stream").quic_handshake_timeout, None);
}

#[tokio::test]
async fn group_timeout_filters_automatic_group_candidates_by_probe_score() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Fast = http, 127.0.0.1, 8001
Slow = http, 127.0.0.1, 8002
[Proxy Group]
Auto = url-test, Slow, Fast, timeout=1
Fallback = fallback, Slow, Fast, timeout=1
Balance = load-balance, Slow, Fast, timeout=1
"#,
    );
    for group in ["Auto", "Fallback", "Balance"] {
        engine.mark_alive(group, "Slow", Some(1_000)).await;
        engine.mark_alive(group, "Fast", Some(999)).await;
    }

    let auto = engine.table().find_group("Auto").unwrap();
    assert_eq!(
        engine
            .url_test_dial_order(auto)
            .await
            .first()
            .map(String::as_str),
        Some("Fast")
    );
    assert_eq!(
        engine
            .fallback_decision(engine.table().find_group("Fallback").unwrap())
            .await
            .order
            .first()
            .map(String::as_str),
        Some("Fast")
    );
    assert_eq!(
        engine
            .alive_members(engine.table().find_group("Balance").unwrap())
            .await,
        vec!["Fast"]
    );

    engine.mark_alive("Auto", "Fast", Some(1_000)).await;
    assert_eq!(
        engine
            .url_test_dial_order(auto)
            .await
            .first()
            .map(String::as_str),
        Some("Slow"),
        "when no tested member qualifies, configured order remains the fallback"
    );
}

#[tokio::test]
async fn network_change_invalidates_automatic_state_but_keeps_manual_selection() {
    let engine = engine_from_profile(
        "[Proxy Group]\nChosen = select, DIRECT, REJECT\nAuto = url-test, DIRECT, REJECT\n",
    );
    engine.select_member("Chosen", "REJECT").await.unwrap();
    engine.select_member("Auto", "REJECT").await.unwrap();
    engine.mark_alive("Auto", "DIRECT", Some(20)).await;
    let chosen = engine.table().find_group("Chosen").unwrap();
    engine.mark_alive("Chosen", "DIRECT", Some(23)).await;
    engine
        .record_probe_snapshot(chosen, "DIRECT", probe_ok(23))
        .await;
    assert!(
        engine
            .group_probe_snapshots(chosen)
            .await
            .contains_key("DIRECT")
    );
    engine
        .state
        .write()
        .await
        .last_eval
        .insert("Auto".into(), Instant::now());
    let generation = engine.policy_generation("Auto").unwrap();

    engine.invalidate_network_state().await;

    assert!(engine.group_probe_snapshots(chosen).await.is_empty());
    let state = engine.state.read().await;
    assert!(!state.health.contains_key(&health_key("Chosen", "DIRECT")));
    assert!(!state.health.contains_key(&health_key("Auto", "DIRECT")));
    assert!(!state.last_eval.contains_key("Auto"));
    assert_eq!(
        state.selected.get("Chosen").map(String::as_str),
        Some("REJECT")
    );
    assert_eq!(
        state.selected.get("Auto").map(String::as_str),
        Some("REJECT")
    );
    assert_ne!(engine.policy_generation("Auto").unwrap(), generation);
}

#[tokio::test]
async fn system_wake_keeps_manual_overrides_and_retires_only_old_transport_prefix() {
    let engine = engine_from_profile(
        "[Proxy Group]\nChosen = select, DIRECT, REJECT\nAuto = url-test, DIRECT, REJECT\n",
    );
    engine.select_member("Chosen", "REJECT").await.unwrap();
    engine.select_member("Auto", "REJECT").await.unwrap();
    engine.mark_alive("Auto", "DIRECT", Some(20)).await;
    let scope = engine.reusable_transport_scope("DIRECT", None);
    let epoch = crate::runtime::network::transport_wake_epoch();
    assert!(scope.starts_with(&format!("{:p}:wake={epoch}:", Arc::as_ptr(&engine))));
    engine.clear_retired_wake_transports(epoch.wrapping_sub(1));
    engine.invalidate_after_system_wake().await;
    assert_eq!(engine.reusable_transport_scope("DIRECT", None), scope);
    let state = engine.state.read().await;
    assert_eq!(
        state.selected.get("Chosen").map(String::as_str),
        Some("REJECT")
    );
    assert_eq!(
        state.selected.get("Auto").map(String::as_str),
        Some("REJECT")
    );
    assert!(state.health.is_empty());
}

#[tokio::test]
async fn group_probe_honors_underlying_proxy() {
    let (port, mock_proxy) =
        spawn_http_probe_server(1, b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").await;
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
Leaf = http, 127.0.0.1, {port}, underlying-proxy=REJECT, test-url=http://probe.example.test/204
[Proxy Group]
G = url-test, Leaf, timeout=1
"#
    ));

    let results = engine.test_group("G", Some("Leaf"), None).await.unwrap();
    mock_proxy.abort();
    assert_eq!(results.len(), 1);
    assert!(!results[0].ok);
    let error = results[0].error.as_deref().unwrap();
    assert!(error.contains("underlying-proxy"));
    assert!(error.contains("rejected by policy"));
    assert_eq!(engine.metrics.latency_snapshot().group_probe.count, 1);
}

#[tokio::test]
async fn direct_group_probe_does_not_fall_back_after_configured_dns_failure() {
    let (trap_port, trap) = spawn_silent_listener().await;
    let engine = engine_from_profile(&format!(
        r#"
[General]
proxy-test-url = http://unresolved.example.test:{trap_port}/probe
test-timeout = 0.2
[Proxy Group]
G = url-test, DIRECT
"#
    ));
    let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig {
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    });

    let results = engine
        .test_group("G", Some("DIRECT"), Some(resolver))
        .await
        .unwrap();

    assert_eq!(results.len(), 1);
    assert!(!results[0].ok);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), trap.accept())
            .await
            .is_err(),
        "DIRECT probe fell back to the system resolver"
    );
}

#[tokio::test]
async fn proxy_group_probe_keeps_target_hostname_for_remote_resolution() {
    // Keep-alive probe issues two HEADs on one connection; answer both.
    let (proxy_port, proxy_task) = spawn_http_probe_server(
        2,
        b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
Leaf = http, 127.0.0.1, {proxy_port}, test-url=http://localhost:9/probe
[Proxy Group]
G = url-test, Leaf, timeout=1
"#
    ));
    let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig {
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    });

    let results = engine
        .test_group("G", Some("Leaf"), Some(resolver))
        .await
        .unwrap();

    assert_eq!(results.len(), 1);
    assert!(results[0].ok, "{:?}", results[0].error);
    let requests = proxy_task.await.unwrap();
    assert!(
        requests[0].starts_with(b"HEAD http://localhost:9/probe HTTP/1.1\r\n"),
        "{}",
        String::from_utf8_lossy(&requests[0])
    );
}

#[tokio::test]
async fn quic_datagram_underlying_keeps_probe_resolver() {
    let (trap_port, trap) = spawn_silent_listener().await;
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
Outer = hysteria2, 127.0.0.1, 1, password=x, skip-cert-verify=true, underlying-proxy=Transport
[Proxy Group]
Transport = url-test, DIRECT, url=http://localhost:{trap_port}/probe, timeout=0.05, evaluate-before-use=true
"#
    ));
    let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig {
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    });

    let _ = tokio::time::timeout(
        Duration::from_millis(200),
        engine.dial_with_resolution(
            "Outer",
            "origin.test",
            443,
            ResolvedAddresses::Unresolved,
            Some(resolver),
            None,
        ),
    )
    .await;

    assert!(
        tokio::time::timeout(Duration::from_millis(100), trap.accept())
            .await
            .is_err(),
        "QUIC underlying group probe fell back to the system localhost mapping"
    );
}

#[tokio::test]
async fn timed_out_group_probe_is_included_in_latency_histogram() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let stalled_proxy = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0_u8; 1024];
        let _ = stream.read(&mut request).await.unwrap();
        std::future::pending::<()>().await;
    });
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
Leaf = http, 127.0.0.1, {port}, test-url=http://probe.example.test/204, test-timeout=0.05
[Proxy Group]
G = url-test, Leaf
Other = fallback, Leaf
"#
    ));

    engine.mark_alive("G", "Leaf", Some(10)).await;
    engine.mark_alive("Other", "Leaf", Some(10)).await;
    let results = engine.test_group("G", Some("Leaf"), None).await.unwrap();
    stalled_proxy.abort();
    assert_eq!(results.len(), 1);
    assert!(!results[0].ok);
    assert!(
        results[0]
            .error
            .as_deref()
            .unwrap()
            .contains("probe timeout")
    );
    let latency = engine.metrics.latency_snapshot();
    assert_eq!(latency.group_probe.count, 1);
    assert_eq!(latency.group_probe.buckets.last().copied(), Some(1));
    assert_eq!(latency.outbound_connect.count, 1);
    let state = engine.state.read().await;
    for owner in ["G", "Other"] {
        let health = &state.health[&health_key(owner, "Leaf")];
        assert!(!health.alive, "timeout retained healthy state in {owner}");
        assert!(health.checked_at.is_some());
        assert_eq!(health.fail_streak, 1);
        assert!(!health.last_probe.as_ref().unwrap().ok);
    }
}

#[tokio::test]
async fn five_http_proxy_layers_reach_the_target() {
    let (target_port, target_task) = spawn_tcp_echo_once(12).await;
    let (bottom_port, bottom_traffic, bottom_task) = start_counted_http_connect_proxy().await;
    let (fourth_port, fourth_task) = start_http_connect_proxy().await;
    let (third_port, third_task) = start_http_connect_proxy().await;
    let (second_port, second_task) = start_http_connect_proxy().await;
    let (top_port, top_task) = start_http_connect_proxy().await;
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
Bottom = http, 127.0.0.1, {bottom_port}
Fourth = http, 127.0.0.1, {fourth_port}, underlying-proxy=Bottom
Third = http, 127.0.0.1, {third_port}, underlying-proxy=Fourth
Second = http, 127.0.0.1, {second_port}, underlying-proxy=Third
Top = http, 127.0.0.1, {top_port}, underlying-proxy=Second
"#
    ));

    let mut stream = engine.dial("Top", "127.0.0.1", target_port).await.unwrap();
    stream.write_all(b"nested-chain").await.unwrap();
    let mut echoed = [0u8; 12];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"nested-chain");

    #[cfg(target_os = "macos")]
    {
        let traffic = engine.metrics.interface_traffic_snapshot();
        assert_eq!(traffic.interfaces.len(), 1);
        assert_eq!(traffic.interfaces[0].0, "lo0");
        let physical = bottom_traffic.snapshot();
        assert!(
            physical.received_bytes > 12,
            "proxy framing must count below decoding"
        );
        assert_eq!(traffic.interfaces[0].1.sent_bytes, physical.received_bytes);
        assert_eq!(traffic.interfaces[0].1.received_bytes, physical.sent_bytes);
        assert_eq!(
            traffic.unattributed,
            spike_transport::PhysicalTrafficSnapshot::default()
        );
    }
    #[cfg(not(target_os = "macos"))]
    let _ = bottom_traffic;

    drop(stream);
    for task in [
        target_task,
        bottom_task,
        fourth_task,
        third_task,
        second_task,
        top_task,
    ] {
        task.abort();
        let _ = task.await;
    }
}

#[tokio::test]
async fn group_underlying_proxy_reaches_the_target() {
    let (target_port, target_task) = spawn_tcp_echo_once(11).await;
    let (leaf_port, leaf_task) = start_http_connect_proxy().await;
    let (entry_port, entry_task) = start_http_connect_proxy().await;
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
Leaf = http, 127.0.0.1, {leaf_port}
Entry = http, 127.0.0.1, {entry_port}
[Proxy Group]
G = select, Leaf, underlying-proxy=Entry
"#
    ));

    let mut stream = engine.dial("G", "127.0.0.1", target_port).await.unwrap();
    stream.write_all(b"group-chain").await.unwrap();
    let mut echoed = [0_u8; 11];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"group-chain");
    assert_eq!(
        stream
            .outbound_route()
            .map(|route| route.policy_chain().to_vec()),
        Some(vec!["G".into(), "Leaf (via Entry)".into(), "Entry".into()])
    );

    drop(stream);
    target_task.abort();
    leaf_task.abort();
    entry_task.abort();
}

#[test]
fn underlying_cycle_is_rejected_with_the_full_path() {
    let profile = parse_str(
        r#"
[Proxy]
A = http, 127.0.0.1, 1, underlying-proxy=B
B = http, 127.0.0.1, 2, underlying-proxy=A
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let error = PolicyTable::from_profile(&profile).unwrap_err();

    assert!(
        format!("{error:#}").contains("underlying-proxy cycle: A -> B -> A"),
        "unexpected error: {error:#}"
    );
}

#[tokio::test]
async fn tailscale_control_dial_uses_router_and_rejects_recursion() {
    let profile = parse_str(
        r#"
[Proxy]
Tailnet = tailscale, section-name=mock-tailnet
[Tailscale mock-tailnet]
auth-key = mock-secret
[Rule]
FINAL,Tailnet
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
    let router = Arc::new(Router::from_profile(&profile, PathBuf::from(".")));
    let geoip = crate::runtime::geoip::GeoDb::empty();
    engine.attach_runtime_router(crate::runtime::snapshot::policy_router(&router, &geoip));

    let Outbound::Tailscale(config) = &engine.table().find_leaf("Tailnet").unwrap().outbound else {
        panic!("expected Tailscale leaf");
    };
    let dial = engine
        .tailscale_control_dial("Tailnet", config, None)
        .unwrap();
    let error = match dial("127.0.0.1".into(), 443).await {
        Ok(_) => panic!("recursive control route unexpectedly dialed"),
        Err(error) => error,
    };
    assert!(
        format!("{error:#}").contains("policy chain cycle: Tailnet -> Tailnet"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn layer3_native_probe_selection_respects_explicit_https_and_ignores_global_https() {
    let engine = engine_from_profile(
        r#"
[General]
proxy-test-url = https://probe.example.test/
[Proxy]
Peer = wireguard, section-name=peer
Gateway = wireguard, section-name=gateway
Explicit = wireguard, section-name=peer, test-url=http://inside.example.test/
Secure = wireguard, section-name=peer, test-url=https://inside.example.test/
Tailnet = tailscale, section-name=mock-tailnet
SecureTailnet = tailscale, section-name=mock-tailnet, test-url=https://inside.example.test/
[Tailscale mock-tailnet]
auth-key = mock-secret
[WireGuard peer]
private-key = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
self-ip = 192.0.2.2
peer = (public-key = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, allowed-ips = 192.0.2.0/24, endpoint = 203.0.113.2:51820)
[WireGuard gateway]
private-key = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
self-ip = 198.51.100.2
dns-server = 198.51.100.1
peer = (public-key = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, allowed-ips = 0.0.0.0/0, endpoint = 203.0.113.3:51820)
"#,
    );
    assert!(uses_native_wireguard_probe(
        engine.table().find_leaf("Peer").unwrap()
    ));
    assert!(!uses_native_wireguard_probe(
        engine.table().find_leaf("Gateway").unwrap()
    ));
    assert!(!uses_native_wireguard_probe(
        engine.table().find_leaf("Explicit").unwrap()
    ));
    assert!(!uses_native_wireguard_probe(
        engine.table().find_leaf("Secure").unwrap()
    ));
    assert!(uses_native_tailscale_probe(
        engine.table().find_leaf("Tailnet").unwrap()
    ));
    assert!(!uses_native_tailscale_probe(
        engine.table().find_leaf("SecureTailnet").unwrap()
    ));
}

#[tokio::test]
async fn tailscale_control_dial_applies_resolved_ip_rules() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let profile = parse_str(
        r#"
[Proxy]
Tailnet = tailscale, section-name=mock-tailnet
[Tailscale mock-tailnet]
auth-key = mock-secret
[Rule]
IP-CIDR,127.0.0.1/32,DIRECT
FINAL,REJECT
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
    let router = Arc::new(Router::from_profile(&profile, PathBuf::from(".")));
    let geoip = crate::runtime::geoip::GeoDb::empty();
    engine.attach_runtime_router(crate::runtime::snapshot::policy_router(&router, &geoip));

    let accept = listener.accept();
    let Outbound::Tailscale(config) = &engine.table().find_leaf("Tailnet").unwrap().outbound else {
        panic!("expected Tailscale leaf");
    };
    let dial = engine
        .tailscale_control_dial("Tailnet", config, None)
        .unwrap();
    let (stream, accepted) = tokio::join!(dial("127.0.0.1".into(), port), accept);
    assert!(stream.is_ok());
    assert!(accepted.is_ok());
}

#[test]
fn tailscale_control_dial_returns_none_for_bound_interface_without_underlying() {
    let profile = parse_str(
        r#"
[Proxy]
Upstream = http, 192.0.2.10, 8080
Tailnet = tailscale, section-name=mock-tailnet, interface=eth0
TailnetVia = tailscale, section-name=mock-tailnet, interface=eth0, underlying-proxy=Upstream
[Tailscale mock-tailnet]
auth-key = mock-secret
[Rule]
FINAL,DIRECT
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
    let router = Arc::new(Router::from_profile(&profile, PathBuf::from(".")));
    let geoip = crate::runtime::geoip::GeoDb::empty();
    engine.attach_runtime_router(crate::runtime::snapshot::policy_router(&router, &geoip));

    let Outbound::Tailscale(bound_cfg) = &engine.table().find_leaf("Tailnet").unwrap().outbound
    else {
        panic!("expected Tailscale leaf");
    };
    assert!(bound_cfg.bound_interface);
    assert!(
        engine
            .tailscale_control_dial("Tailnet", bound_cfg, None)
            .is_none()
    );
    assert!(
        engine
            .tailscale_control_dial("TailnetVia", bound_cfg, Some("Upstream"))
            .is_some()
    );
}

#[test]
fn tailscale_routes_reach_the_router_only_with_auto_add_magic_dns_rule() {
    let profile = parse_str(
        r#"
[Proxy]
Routed = tailscale, section-name=mock-routed
Unrouted = tailscale, section-name=mock-unrouted
[Tailscale mock-routed]
auth-key = mock-secret
magic-dns-short-name = true
[Tailscale mock-unrouted]
auth-key = mock-secret
auto-add-magic-dns-rule = false
magic-dns-short-name = true
[Rule]
FINAL,DIRECT
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
    let router = Arc::new(Router::from_profile(&profile, PathBuf::from(".")));
    let geoip = crate::runtime::geoip::GeoDb::empty();
    engine.attach_runtime_router(crate::runtime::snapshot::policy_router(&router, &geoip));

    let config = |policy: &str| {
        let Outbound::Tailscale(config) = &engine.table().find_leaf(policy).unwrap().outbound
        else {
            panic!("expected Tailscale leaf");
        };
        config.clone()
    };
    assert!(
        engine
            .tailscale_route_sink("Routed", &config("Routed"))
            .is_some()
    );
    // Short names still resolve inside the session, but no routes are
    // published to the router.
    assert!(
        engine
            .tailscale_route_sink("Unrouted", &config("Unrouted"))
            .is_none()
    );
}

#[tokio::test]
async fn smart_backup_delay_ignores_avoided_members_unless_all_are_avoided() {
    let engine = engine_from_profile(
        r#"
[Proxy]
AvoidedFast = direct
ActiveSlow = direct
[Proxy Group]
Smart = smart, AvoidedFast, ActiveSlow
"#,
    );
    let group = engine.table().find_group("Smart").unwrap().clone();
    {
        let mut state = engine.state.write().await;
        let site_key = smart_site_key(&group.name, "example.test", "TCP");
        let now = Instant::now();
        state.insert_smart_site(
            site_key.clone(),
            SmartSiteRecord {
                member: "AvoidedFast".into(),
                delay_ms: Some(10),
                success: true,
                recorded_at: now,
            },
        );
        state.insert_smart_site(
            site_key,
            SmartSiteRecord {
                member: "ActiveSlow".into(),
                delay_ms: Some(200),
                success: true,
                recorded_at: now,
            },
        );
    }
    engine
        .update_policy_avoidance(
            crate::runtime::PolicyAvoidanceAction::Add,
            &["AvoidedFast".to_string()],
        )
        .await
        .unwrap();
    let delay_active = engine
        .smart_backup_delay(&group, "ActiveSlow", "example.test")
        .await;
    assert_eq!(delay_active, smart_backup_interval(Some(200.0), None));

    // When all members are avoided, AvoidedFast becomes eligible again.
    engine
        .update_policy_avoidance(
            crate::runtime::PolicyAvoidanceAction::Add,
            &["ActiveSlow".to_string()],
        )
        .await
        .unwrap();
    let delay_all_avoided = engine
        .smart_backup_delay(&group, "AvoidedFast", "example.test")
        .await;
    assert_eq!(delay_all_avoided, smart_backup_interval(Some(10.0), None));
}

#[test]
fn underlying_cycle_through_a_group_rejects_the_member_selection() {
    let profile = parse_str(
        r#"
[Proxy]
A = http, 127.0.0.1, 1, underlying-proxy=G
[Proxy Group]
G = select, A
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
    let error = engine.canonical_selection("G", "A").unwrap_err();

    assert!(
        format!("{error:#}").contains("G -> A -> G"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn mixed_stream_datagram_cycle_is_rejected_before_runtime() {
    let profile = parse_str(
        r#"
[Proxy]
A = hysteria2, 127.0.0.1, 10001, password=x, skip-cert-verify=true, underlying-proxy=B
B = trojan, 127.0.0.1, 10002, password=x, skip-cert-verify=true, underlying-proxy=A
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let error = PolicyTable::from_profile(&profile).unwrap_err();

    assert!(
        format!("{error:#}").contains("underlying-proxy cycle: A -> B -> A"),
        "unexpected error: {error:#}"
    );
}

#[tokio::test]
async fn select_does_not_fall_through_to_another_member() {
    let (port, _listener) = spawn_silent_listener().await;
    let engine = engine_from_profile(
        r#"
[Proxy Group]
G = select, REJECT, DIRECT
"#,
    );

    let err = match engine.dial("G", "127.0.0.1", port).await {
        Ok(_) => panic!("selected REJECT unexpectedly fell through to DIRECT"),
        Err(err) => err,
    };
    assert!(format!("{err:#}").contains("selected member `REJECT`"));
}

#[tokio::test]
async fn every_builtin_reject_is_terminal_from_rules_and_groups() {
    let members = BUILTIN_REJECT_POLICIES.join(", ");
    let rules = BUILTIN_REJECT_POLICIES
        .iter()
        .enumerate()
        .map(|(index, policy)| format!("DOMAIN,reject-{index}.test,{policy}\n"))
        .collect::<String>();
    let profile = parse_str(
        &format!("[Proxy Group]\nRejects = select, {members}\n[Rule]\n{rules}FINAL,DIRECT\n"),
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let router = Router::from_profile(&profile, PathBuf::from("."));
    let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());

    for (index, expected) in BUILTIN_REJECT_POLICIES.iter().enumerate() {
        let policy = router.match_policy(&RequestMeta {
            host: format!("reject-{index}.test"),
            port: 443,
            ..Default::default()
        });
        assert_eq!(&policy, expected);
        let error = match engine.dial(&policy, "127.0.0.1", 9).await {
            Ok(_) => panic!("rule policy `{policy}` did not reject"),
            Err(error) => error,
        };
        assert!(format!("{error:#}").contains("rejected by policy"));

        engine.select_member("Rejects", expected).await.unwrap();
        let error = match engine.dial("Rejects", "127.0.0.1", 9).await {
            Ok(_) => panic!("group member `{expected}` did not reject"),
            Err(error) => error,
        };
        assert!(format!("{error:#}").contains("rejected by policy"));
    }
}

#[tokio::test]
async fn empty_groups_use_direct_substitute() {
    let (port, listener) = spawn_silent_listener().await;

    for kind in ["select", "load-balance"] {
        let source =
            format!("[Proxy Group]\nG = {kind}, policy-path=https://example.invalid/list\n");
        let engine = engine_from_profile(&source);
        let accept = listener.accept();
        let dial = engine.dial("G", "127.0.0.1", port);
        let (stream, accepted) = tokio::join!(dial, accept);
        let stream = stream.unwrap();
        let _ = accepted.unwrap();
        let route = stream.outbound_route().unwrap();
        assert_eq!(route.node(), EMPTY_GROUP_SUBSTITUTE);
        assert_eq!(route.policy_chain(), ["G", EMPTY_GROUP_SUBSTITUTE]);

        let explanation = engine.explain_policy("G", "example.test", "TCP").await;
        assert_eq!(explanation.policy_chain, ["G", EMPTY_GROUP_SUBSTITUTE]);
        assert_eq!(explanation.builtin_action.as_deref(), Some("direct"));
        assert_eq!(explanation.groups[0].selected, EMPTY_GROUP_SUBSTITUTE);
        assert_eq!(explanation.groups[0].basis, "empty_group_substitute");

        let udp = engine.resolve_udp_leaf("G", "example.test").await.unwrap();
        assert_eq!(udp.leaf_name, EMPTY_GROUP_SUBSTITUTE);
        assert!(matches!(udp.leaf.outbound, Outbound::Direct));
        assert_eq!(
            engine
                .empty_group_warnings
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .len(),
            1,
            "the group should emit only one runtime substitution warning"
        );
    }
}

#[tokio::test]
async fn configured_member_dial_failure_does_not_substitute_direct() {
    let (port, listener) = spawn_silent_listener().await;
    let engine = engine_from_profile(
        "[Proxy]\nBroken = http, 127.0.0.1, 1\n[Proxy Group]\nG = select, Broken\n",
    );

    assert!(engine.dial("G", "127.0.0.1", port).await.is_err());
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "a configured member failure must not leak through DIRECT"
    );
}

#[tokio::test]
async fn selection_rejects_policies_outside_the_group() {
    let engine = engine_from_profile(
        r#"
[Proxy Group]
G = select, DIRECT
"#,
    );

    let err = engine.select_member("G", "REJECT").await.unwrap_err();
    assert!(err.to_string().contains("is not a member"));
}

#[tokio::test]
async fn udp_resolution_honors_the_selected_member() {
    let engine = engine_from_profile(
        r#"
[Proxy Group]
G = select, DIRECT, REJECT
U = url-test, DIRECT, REJECT
"#,
    );
    engine.select_member("G", "REJECT").await.unwrap();

    let resolved = engine.resolve_udp_leaf("G", "example.com").await.unwrap();
    assert_eq!(resolved.leaf_name, "REJECT");
    assert!(matches!(resolved.leaf.outbound, Outbound::Reject(_)));
}

#[tokio::test]
async fn policy_generation_tracks_only_related_route_state_changes() {
    let engine = engine_from_profile(
        r#"
[Proxy Group]
G = select, DIRECT, REJECT
U = url-test, DIRECT, REJECT
"#,
    );

    let initial = engine.policy_generation("G").unwrap();
    let initial_u = engine.policy_generation("U").unwrap();
    engine.select_member("G", "DIRECT").await.unwrap();
    let selected = engine.policy_generation("G").unwrap();
    assert_ne!(selected, initial);
    assert_eq!(engine.policy_generation("U").unwrap(), initial_u);

    engine.select_member("G", "DIRECT").await.unwrap();
    assert_eq!(engine.policy_generation("G").unwrap(), selected);

    engine.mark_dead("G", "DIRECT").await;
    let unhealthy = engine.policy_generation("G").unwrap();
    assert_ne!(unhealthy, selected);
    engine.mark_dead("G", "DIRECT").await;
    assert_eq!(engine.policy_generation("G").unwrap(), unhealthy);

    engine
        .record_smart_first_rx(
            "G",
            "DIRECT",
            "example.com",
            "UDP",
            Duration::from_millis(1),
        )
        .await;
    let smart_feedback = engine.policy_generation("G").unwrap();
    assert_ne!(smart_feedback, unhealthy);
    engine
        .record_smart_first_rx(
            "G",
            "DIRECT",
            "example.com",
            "UDP",
            Duration::from_millis(2),
        )
        .await;
    assert_eq!(engine.policy_generation("G").unwrap(), smart_feedback);

    engine.mark_alive("G", "DIRECT", None).await;
    assert_eq!(engine.policy_generation("G").unwrap(), smart_feedback);
    engine.mark_alive("G", "DIRECT", Some(10)).await;
    assert_eq!(engine.policy_generation("G").unwrap(), smart_feedback);
    engine.mark_alive("G", "DIRECT", Some(10)).await;
    assert_eq!(engine.policy_generation("G").unwrap(), smart_feedback);

    assert!(engine.set_url_test_winner("U", "DIRECT").await);
    let winner = engine.policy_generation("U").unwrap();
    assert_ne!(winner, initial_u);
    assert_eq!(engine.policy_generation("G").unwrap(), smart_feedback);
    assert!(!engine.set_url_test_winner("U", "DIRECT").await);
    assert_eq!(engine.policy_generation("U").unwrap(), winner);
    assert!(engine.set_url_test_winner("U", "REJECT").await);
    assert_ne!(engine.policy_generation("U").unwrap(), winner);

    let before_clear = engine.policy_generation("G").unwrap();
    engine.clear_member_selection("G").await.unwrap();
    assert_ne!(engine.policy_generation("G").unwrap(), before_clear);
}

#[tokio::test]
async fn generation_index_is_keyed_by_exact_policy_names_for_large_tables() {
    let mut source = String::from("[Proxy]\n");
    for index in 0..512 {
        source.push_str(&format!(
            "Node{index} = http, 127.0.0.1, {}\n",
            10_000 + index
        ));
    }
    source.push_str(
        "[Proxy Group]\nMixedCaseGroup = select, Node0, Node511\nOuterGroup = select, MixedCaseGroup\n\
         mixedcasegroup = select, Node0\n",
    );
    let engine = engine_from_profile(&source);
    let key = policy_identity_key("MixedCaseGroup");

    assert!(engine.policy_generations.contains_key(&key));
    assert!(
        engine
            .policy_generations
            .keys()
            .all(|name| *name == policy_identity_key(name))
    );
    let initial = engine.policy_generation_by_key(&key).unwrap();
    let lowercase = engine.policy_generation("mixedcasegroup").unwrap();
    assert_eq!(engine.policy_generation("MIXEDCASEGROUP"), None);
    engine
        .select_member("MixedCaseGroup", "Node511")
        .await
        .unwrap();
    assert_ne!(engine.policy_generation_by_key(&key), Some(initial));
    assert_eq!(engine.policy_generation("mixedcasegroup"), Some(lowercase));
    assert_eq!(
        engine.policy_generation("OuterGroup"),
        engine.policy_generation_by_key("OuterGroup")
    );
    assert_eq!(engine.policy_generation("OUTERGROUP"), None);
}

#[tokio::test]
async fn policy_generation_propagates_only_through_policy_dependencies() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Outer = ss, 127.0.0.1, 10001, encrypt-method=aes-128-gcm, password=x, udp-relay=true, underlying-proxy=Under
[Proxy Group]
Under = select, DIRECT, REJECT
A = select, Outer
B = select, DIRECT, REJECT
"#,
    );
    let a = engine.policy_generation("A").unwrap();
    let b = engine.policy_generation("B").unwrap();
    let outer = engine.policy_generation("Outer").unwrap();
    let under = engine.policy_generation("Under").unwrap();

    engine.select_member("B", "REJECT").await.unwrap();
    assert_eq!(engine.policy_generation("A").unwrap(), a);
    assert_ne!(engine.policy_generation("B").unwrap(), b);
    assert_eq!(engine.policy_generation("Outer").unwrap(), outer);
    assert_eq!(engine.policy_generation("Under").unwrap(), under);

    let b = engine.policy_generation("B").unwrap();
    engine.select_member("Under", "REJECT").await.unwrap();
    assert_ne!(engine.policy_generation("Under").unwrap(), under);
    assert_ne!(engine.policy_generation("Outer").unwrap(), outer);
    assert_ne!(engine.policy_generation("A").unwrap(), a);
    assert_eq!(engine.policy_generation("B").unwrap(), b);
}

#[tokio::test]
async fn fallback_full_test_reapplies_probe_batch_after_live_dial_health() {
    let engine = engine_from_profile(
        "[Proxy]\n\
             A = http, 127.0.0.1, 10001\n\
             B = http, 127.0.0.1, 10002\n\
             [Proxy Group]\n\
             Home = fallback, A, B\n",
    );
    let group = engine.table().find_group("Home").unwrap().clone();

    engine.mark_dead("Home", "A").await;
    engine
        .record_probe_snapshot(&group, "A", probe_fail(Some(500)))
        .await;
    // A live dial completes while the remaining members are still being
    // probed and would otherwise make the failed first member win again.
    engine.mark_alive("Home", "A", None).await;
    engine.mark_alive("Home", "B", Some(8)).await;
    engine.record_probe_snapshot(&group, "B", probe_ok(8)).await;
    assert_eq!(engine.current_selection("Home").await.as_deref(), Some("A"));

    engine.finalize_group_test(&group).await;

    assert_eq!(engine.current_selection("Home").await.as_deref(), Some("B"));
    let state = engine.state.read().await;
    assert!(!state.health[&health_key("Home", "A")].alive);
    assert!(state.health[&health_key("Home", "B")].alive);
    drop(state);

    engine.select_member("Home", "A").await.unwrap();
    engine.mark_alive("Home", "A", None).await;
    engine.finalize_group_test(&group).await;
    assert_eq!(engine.current_override("Home").await.as_deref(), Some("A"));
    assert_eq!(engine.current_selection("Home").await.as_deref(), Some("A"));
    assert!(!engine.state.read().await.health[&health_key("Home", "A")].alive);
}

#[tokio::test]
async fn url_test_reapplies_probe_batch_before_selecting_winner() {
    let engine = engine_from_profile(
        "[Proxy]\n\
             A = http, 127.0.0.1, 10001\n\
             B = http, 127.0.0.1, 10002\n\
             [Proxy Group]\n\
             Auto = url-test, A, B\n",
    );
    let group = engine.table().find_group("Auto").unwrap().clone();

    engine
        .record_probe_snapshot(&group, "A", probe_fail(Some(500)))
        .await;
    engine.record_probe_snapshot(&group, "B", probe_ok(8)).await;
    engine.mark_alive("Auto", "A", Some(1)).await;
    engine.mark_alive("Auto", "B", Some(8)).await;

    engine.finalize_group_test(&group).await;

    assert_eq!(engine.current_selection("Auto").await.as_deref(), Some("B"));
    let state = engine.state.read().await;
    assert!(!state.health[&health_key("Auto", "A")].alive);
    assert!(state.health[&health_key("Auto", "B")].alive);
}

#[tokio::test]
async fn load_balance_reapplies_probe_batch_before_building_candidate_pool() {
    let engine = engine_from_profile(
        "[Proxy]\n\
             A = http, 127.0.0.1, 10001\n\
             B = http, 127.0.0.1, 10002\n\
             [Proxy Group]\n\
             Pool = load-balance, A, B\n",
    );
    let group = engine.table().find_group("Pool").unwrap().clone();

    engine
        .record_probe_snapshot(&group, "A", probe_fail(Some(500)))
        .await;
    engine.record_probe_snapshot(&group, "B", probe_ok(8)).await;
    engine.mark_alive("Pool", "A", Some(1)).await;
    engine.mark_alive("Pool", "B", Some(8)).await;

    engine.finalize_group_test(&group).await;

    let state = engine.state.read().await;
    assert!(!state.health[&health_key("Pool", "A")].alive);
    assert!(state.health[&health_key("Pool", "B")].alive);
    drop(state);
    assert_eq!(engine.alive_members(&group).await, vec!["B"]);
}

#[tokio::test]
async fn smart_probe_batch_reselects_shared_parent_after_live_health_race() {
    let engine = engine_from_profile(
        "[Proxy]\n\
             A = http, 127.0.0.1, 10001\n\
             B = http, 127.0.0.1, 10002\n\
             [Proxy Group]\n\
             Child = smart, A, B\n\
             Parent = smart, A, B\n",
    );
    let child = engine.table().find_group("Child").unwrap().clone();
    engine.set_smart_last_selected("Child", "A").await;
    engine.set_smart_last_selected("Parent", "A").await;

    engine
        .record_probe_snapshot(&child, "A", probe_fail(Some(500)))
        .await;
    engine.record_probe_snapshot(&child, "B", probe_ok(8)).await;

    // Concurrent live dials can make the failed member look healthier
    // than the successful end-to-end probe before the batch finalizes.
    engine.mark_alive("Child", "A", Some(1)).await;
    engine.mark_alive("Parent", "A", Some(1)).await;
    engine.finalize_group_test(&child).await;

    assert_eq!(
        engine.current_selection("Child").await.as_deref(),
        Some("B")
    );
    assert_eq!(
        engine.current_selection("Parent").await.as_deref(),
        Some("B")
    );
    assert!(engine.state.read().await.last_eval.contains_key("Child"));
    assert!(!engine.state.read().await.last_eval.contains_key("Parent"));
}

#[tokio::test]
async fn health_and_selection_events_cross_only_policy_dependency_edges() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Outer = ss, 127.0.0.1, 10001, encrypt-method=aes-128-gcm, password=x, udp-relay=true, underlying-proxy=Under
WinnerOuter = ss, 127.0.0.1, 10002, encrypt-method=aes-128-gcm, password=x, udp-relay=true, underlying-proxy=Winner
[Proxy Group]
Under = fallback, DIRECT, REJECT
Winner = url-test, DIRECT, REJECT
Top = select, Outer
WinnerTop = select, WinnerOuter
Unrelated = select, DIRECT, REJECT
"#,
    );
    let under = engine.policy_generation("Under").unwrap();
    let outer = engine.policy_generation("Outer").unwrap();
    let top = engine.policy_generation("Top").unwrap();
    let unrelated = engine.policy_generation("Unrelated").unwrap();

    engine.mark_dead("Under", "DIRECT").await;
    assert_ne!(engine.policy_generation("Under").unwrap(), under);
    assert_ne!(engine.policy_generation("Outer").unwrap(), outer);
    assert_ne!(engine.policy_generation("Top").unwrap(), top);
    assert_eq!(engine.policy_generation("Unrelated").unwrap(), unrelated);

    let outer_after_health = engine.policy_generation("Outer").unwrap();
    let top_after_health = engine.policy_generation("Top").unwrap();
    engine.select_member("Under", "REJECT").await.unwrap();
    assert_ne!(
        engine.policy_generation("Outer").unwrap(),
        outer_after_health
    );
    assert_ne!(engine.policy_generation("Top").unwrap(), top_after_health);
    assert_eq!(engine.policy_generation("Unrelated").unwrap(), unrelated);

    let winner_outer = engine.policy_generation("WinnerOuter").unwrap();
    let winner_top = engine.policy_generation("WinnerTop").unwrap();
    assert!(engine.set_url_test_winner("Winner", "REJECT").await);
    assert_ne!(
        engine.policy_generation("WinnerOuter").unwrap(),
        winner_outer
    );
    assert_ne!(engine.policy_generation("WinnerTop").unwrap(), winner_top);
}

#[tokio::test]
async fn udp_revalidation_uses_live_url_test_and_smart_ordering() {
    let url_test = engine_from_profile(
        "[Proxy Group]\nAuto = url-test, DIRECT, REJECT, evaluate-before-use=true\n",
    );
    url_test.mark_dead("Auto", "DIRECT").await;
    let group = url_test.table().find_group("Auto").unwrap();
    assert_eq!(
        url_test.url_test_dial_order(group).await,
        ["REJECT", "DIRECT"]
    );
    let resolved = url_test
        .revalidate_udp_leaf(
            "Auto",
            "example.com",
            &[UdpGroupChoice {
                group: "Auto".into(),
                member: "DIRECT".into(),
                manual: false,
            }],
        )
        .await
        .unwrap();
    assert_eq!(resolved.leaf_name, "REJECT");

    let smart = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
    );
    smart
        .record_smart_first_rx(
            "Adaptive",
            "A",
            "example.com",
            "UDP",
            Duration::from_millis(2),
        )
        .await;
    smart
        .record_smart_first_rx(
            "Adaptive",
            "B",
            "other.example.com",
            "UDP",
            Duration::from_millis(5),
        )
        .await;
    // A connection failure lowers A's score and its destination record.
    smart
        .record_smart_failure("Adaptive", "A", "example.com", "UDP")
        .await;
    let resolved = smart
        .revalidate_udp_leaf("Adaptive", "example.com", &[])
        .await
        .unwrap();
    assert_eq!(resolved.leaf_name, "B");
    assert_eq!(
        smart
            .smart_dial_order(
                smart.table().find_group("Adaptive").unwrap(),
                "example.com",
                "UDP"
            )
            .await
            .first()
            .map(String::as_str),
        Some("B")
    );
}

#[tokio::test]
async fn clearing_manual_choice_does_not_pin_existing_udp_flow() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Select = select, DIRECT, REJECT
Adaptive = smart, A, B
"#,
    );

    engine.select_member("Select", "REJECT").await.unwrap();
    let selected = engine
        .resolve_udp_leaf("Select", "example.com")
        .await
        .unwrap();
    assert!(selected.group_choices[0].manual);
    engine.clear_member_selection("Select").await.unwrap();
    let automatic = engine
        .revalidate_udp_leaf("Select", "example.com", &selected.group_choices)
        .await
        .unwrap();
    assert_eq!(automatic.leaf_name, "DIRECT");
    assert!(!automatic.group_choices[0].manual);

    engine.mark_alive("Adaptive", "A", Some(10)).await;
    engine.select_member("Adaptive", "B").await.unwrap();
    let selected = engine
        .resolve_udp_leaf("Adaptive", "example.com")
        .await
        .unwrap();
    assert_eq!(selected.leaf_name, "B");
    assert!(selected.group_choices[0].manual);
    engine.clear_member_selection("Adaptive").await.unwrap();
    let automatic = engine
        .revalidate_udp_leaf("Adaptive", "example.com", &selected.group_choices)
        .await
        .unwrap();
    assert_eq!(automatic.leaf_name, "A");
    assert!(!automatic.group_choices[0].manual);
}

#[tokio::test]
async fn udp_revalidation_does_not_advance_load_balance_or_smart_cursors() {
    let balance = engine_from_profile("[Proxy Group]\nBalance = load-balance, DIRECT, REJECT\n");
    balance
        .state
        .write()
        .await
        .last_eval
        .insert("Balance".into(), Instant::now());
    let initial = balance
        .resolve_udp_leaf("Balance", "example.com")
        .await
        .unwrap();
    balance.mark_alive("Balance", "REJECT", Some(10)).await;
    let revalidated = balance
        .revalidate_udp_leaf("Balance", "example.com", &initial.group_choices)
        .await
        .unwrap();
    assert_eq!(revalidated.leaf_name, initial.leaf_name);
    assert!(balance.state.read().await.sticky.is_empty());

    let smart = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
    );
    smart
        .state
        .write()
        .await
        .last_eval
        .insert("Adaptive".into(), Instant::now());
    let initial = smart
        .resolve_udp_leaf("Adaptive", "example.com")
        .await
        .unwrap();
    let smart_cursor = smart
        .state
        .read()
        .await
        .smart_cursor
        .get("Adaptive")
        .map(|cursor| cursor.load(Ordering::Relaxed));
    smart
        .record_smart_handshake_success("Adaptive", "B", Duration::from_millis(5))
        .await;
    let revalidated = smart
        .revalidate_udp_leaf("Adaptive", "example.com", &initial.group_choices)
        .await
        .unwrap();
    assert_eq!(revalidated.leaf_name, initial.leaf_name);
    assert_eq!(
        smart
            .state
            .read()
            .await
            .smart_cursor
            .get("Adaptive")
            .map(|cursor| cursor.load(Ordering::Relaxed)),
        smart_cursor
    );
}

#[tokio::test]
async fn unsupported_udp_rejects_by_default_through_nested_groups() {
    let engine = engine_from_profile(
        r#"
[Proxy]
StreamOnly = http, proxy.example.test, 8080
[Proxy Group]
Inner = select, StreamOnly
Outer = select, Inner
"#,
    );

    let error = match engine
        .resolve_datagram_leaf("Outer", "origin.example.test")
        .await
    {
        Ok(_) => panic!("stream-only nested policy unexpectedly accepted UDP"),
        Err(error) => error,
    };
    assert_eq!(
        error.to_string(),
        "UDP policy `Outer` resolved to `StreamOnly`, which does not support UDP (udp-policy-not-supported-behaviour=REJECT)"
    );
}

#[tokio::test]
async fn unsupported_udp_can_fall_back_to_direct_through_nested_groups() {
    let engine = engine_from_profile(
        r#"
[General]
udp-policy-not-supported-behaviour = DIRECT
[Proxy]
StreamOnly = http, proxy.example.test, 8080
[Proxy Group]
Inner = select, StreamOnly
Outer = select, Inner
"#,
    );

    let resolved = engine
        .resolve_datagram_leaf("Outer", "origin.example.test")
        .await
        .unwrap();
    assert_eq!(resolved.leaf_name, "DIRECT");
    assert!(matches!(resolved.leaf.outbound, Outbound::Direct));
    assert_eq!(
        resolved.group_choices,
        [
            UdpGroupChoice {
                group: "Outer".into(),
                member: "Inner".into(),
                manual: false,
            },
            UdpGroupChoice {
                group: "Inner".into(),
                member: "StreamOnly".into(),
                manual: false,
            },
        ]
    );
}

#[test]
fn nonpersistent_load_balance_samples_uniformly_from_candidates() {
    use rand::{RngExt as _, SeedableRng as _};

    let pool = vec!["A".to_string(), "B".to_string(), "C".to_string()];
    let mut rng = rand::rngs::SmallRng::seed_from_u64(0x5eed);
    let mut counts = HashMap::new();
    for _ in 0..60_000 {
        let member =
            choose_random_load_balance_member(&pool, |len| rng.random_range(0..len)).unwrap();
        *counts.entry(member).or_insert(0_u64) += 1;
    }

    assert_eq!(counts.len(), pool.len(), "selection escaped candidate pool");
    for member in &pool {
        let count = counts[member];
        assert!(
            (19_000..=21_000).contains(&count),
            "{member} was selected {count} times"
        );
    }
}

#[test]
fn leaf_dial_scopes_do_not_multiply_the_transport_future() {
    use crate::runtime::test_harness::{future_size, unused};

    let size = future_size(|| {
        PolicyEngine::dial_leaf_impl(
            unused(),
            unused(),
            unused(),
            unused(),
            unused(),
            unused(),
            unused(),
        )
    });
    assert!(size < 4096, "leaf dial future takes {size} bytes");
}
