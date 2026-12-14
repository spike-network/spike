use super::*;

#[tokio::test]
async fn fallback_current_selection_tracks_first_alive_member() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Home = fallback, A, B
"#,
    );

    assert_eq!(engine.current_selection("Home").await.as_deref(), Some("A"));
    engine.mark_dead("Home", "A").await;
    engine.mark_alive("Home", "B", Some(12)).await;
    assert_eq!(engine.current_selection("Home").await.as_deref(), Some("B"));
}

#[tokio::test]
async fn url_test_and_fallback_overrides_are_strict_until_cleared() {
    for kind in ["url-test", "fallback"] {
        let (target_port, target) = spawn_silent_listener().await;
        let engine = engine_from_profile(&format!(
            r#"
[Proxy Group]
Automatic = {kind}, REJECT, DIRECT
"#,
        ));

        engine.select_member("Automatic", "REJECT").await.unwrap();
        assert_eq!(
            engine.current_override("Automatic").await.as_deref(),
            Some("REJECT")
        );
        assert_eq!(
            engine.current_selection("Automatic").await.as_deref(),
            Some("REJECT")
        );
        let explanation = engine.explain_policy("Automatic", "127.0.0.1", "TCP").await;
        assert_eq!(explanation.groups[0].basis, "manual_override");
        let error = engine
            .dial("Automatic", "127.0.0.1", target_port)
            .await
            .err()
            .expect("strict override must fail instead of trying another member");
        assert!(error.to_string().contains("manual override"));
        assert!(
            timeout(Duration::from_millis(50), target.accept())
                .await
                .is_err(),
            "{kind} ignored its strict override"
        );

        engine.clear_member_selection("Automatic").await.unwrap();
        assert_eq!(engine.current_override("Automatic").await, None);
        let stream = engine
            .dial("Automatic", "127.0.0.1", target_port)
            .await
            .unwrap();
        let route = stream.outbound_route().unwrap();
        assert_eq!(route.node(), "DIRECT");
        let _ = timeout(Duration::from_secs(1), target.accept())
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn proxy_target_override_changes_only_the_wire_destination() {
    let (proxy_port, authority, proxy_task) = start_connect_recorder().await;
    let engine = engine_from_profile(&format!(
        "[Proxy]\nTunnel = http, 127.0.0.1, {proxy_port}\n"
    ));

    let stream = engine
        .dial_with_resolution(
            "Tunnel",
            "origin.example.test",
            443,
            ResolvedAddresses::Unresolved,
            None,
            Some(LocalProxyTarget::Address("192.0.2.44".parse().unwrap())),
        )
        .await
        .unwrap();
    assert_eq!(
        authority.await.unwrap(),
        "192.0.2.44:443",
        "the proxy protocol must receive the mapped IP"
    );
    assert_eq!(stream.outbound_route().unwrap().node(), "Tunnel");
    proxy_task.abort();
}

#[tokio::test]
async fn alias_proxy_target_sends_the_alias_hostname() {
    let (proxy_port, authority, proxy_task) =
        start_connect_recorder_on(bind_reserved_test_listener().await);
    let engine = engine_from_profile(&format!(
        "[Proxy]\nTunnel = http, 127.0.0.1, {proxy_port}\n"
    ));

    let stream = engine
        .dial_with_resolution(
            "Tunnel",
            "origin.example.test",
            443,
            ResolvedAddresses::Unresolved,
            None,
            Some(LocalProxyTarget::Hostname("target.example.test".into())),
        )
        .await
        .unwrap();
    assert_eq!(
        authority.await.unwrap(),
        "target.example.test:443",
        "the proxy protocol must receive the alias target for remote resolution"
    );
    assert_eq!(stream.outbound_route().unwrap().node(), "Tunnel");
    proxy_task.abort();
}

#[tokio::test]
async fn direct_ignores_proxy_target_override() {
    let (port, target) = spawn_silent_listener().await;
    let engine = engine_from_profile("");

    let stream = engine
        .dial_with_resolution(
            "DIRECT",
            "127.0.0.1",
            port,
            ResolvedAddresses::Unresolved,
            None,
            Some(LocalProxyTarget::Hostname("target.example.test".into())),
        )
        .await
        .unwrap();
    let _accepted = timeout(Duration::from_secs(1), target.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stream.outbound_route().unwrap().node(), "DIRECT");
}

#[tokio::test]
async fn smart_override_does_not_start_backup_connectors() {
    let (target_port, target) = spawn_silent_listener().await;
    let (proxy_port, proxy_task) = start_http_connect_proxy().await;
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
Bad = http, 127.0.0.1, 1
Good = http, 127.0.0.1, {proxy_port}
[Proxy Group]
Adaptive = smart, Bad, Good, timeout=1
"#,
    ));
    engine.select_member("Adaptive", "Bad").await.unwrap();

    let error = engine
        .dial("Adaptive", "127.0.0.1", target_port)
        .await
        .err()
        .expect("smart override must fail instead of starting a backup connector");
    assert!(error.to_string().contains("manual override"), "{error:#}");
    assert!(
        timeout(Duration::from_millis(50), target.accept())
            .await
            .is_err()
    );
    assert_eq!(
        engine
            .resolve_udp_leaf("Adaptive", "example.com")
            .await
            .unwrap()
            .leaf_name,
        "Bad"
    );
    proxy_task.abort();
}

#[tokio::test]
async fn automatic_group_override_applies_to_udp_resolution() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Fast = url-test, A, B
Home = fallback, A, B
Adaptive = smart, A, B
Balance = load-balance, A, B
"#,
    );

    for group in ["Fast", "Home", "Adaptive", "Balance"] {
        engine.select_member(group, "B").await.unwrap();
        let resolved = engine.resolve_udp_leaf(group, "example.com").await.unwrap();
        assert_eq!(resolved.leaf_name, "B", "group={group}");
    }
}

#[test]
fn smart_score_combines_first_data_loss_and_priority() {
    let health = MemberHealth {
        decision: DecisionHealth {
            first_data_delay_ms: Some(100.0),
            packet_loss_avg: 0.1,
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(health.smart_score(1.0), Some(600.0));
    assert_eq!(health.smart_score(0.5), Some(300.0));
    assert_eq!(MemberHealth::default().smart_score(1.0), None);
}

#[test]
fn sticky_affinity_evicts_only_the_least_recent_entry() {
    let mut sticky = HashMap::new();
    let mut eviction = StickyEvictionIndex::default();
    insert_sticky_affinity(&mut sticky, &mut eviction, "first".into(), "A".into(), 1, 2);
    insert_sticky_affinity(
        &mut sticky,
        &mut eviction,
        "second".into(),
        "B".into(),
        2,
        2,
    );
    sticky["first"].last_access.store(3, Ordering::Relaxed);
    eviction.record(&sticky, "first", 3, 2);

    insert_sticky_affinity(&mut sticky, &mut eviction, "third".into(), "C".into(), 4, 2);

    assert_eq!(sticky.len(), 2);
    assert_eq!(sticky["first"].member, "A");
    assert!(!sticky.contains_key("second"));
    assert_eq!(sticky["third"].member, "C");
    assert!(eviction.oldest.len() <= 8);
}

#[test]
fn smart_score_penalizes_tcp_retransmissions_like_surge() {
    let health = MemberHealth {
        decision: DecisionHealth {
            first_data_delay_ms: Some(100.0),
            tcp_retransmission_avg: Some(0.01),
            tcp_retransmission_source: TcpRetransmissionSource::LinuxTcpInfo,
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(health.smart_score(1.0), Some(150.0));
    assert_eq!(health.score_loss_ratio(), 0.01);
}

#[tokio::test]
async fn smart_display_selection_does_not_invalidate_active_routes() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
    );
    let generation = engine.policy_generation("Adaptive").unwrap();

    assert!(engine.set_smart_last_selected("Adaptive", "B").await);
    assert_eq!(
        engine.current_selection("Adaptive").await.as_deref(),
        Some("B")
    );
    assert_eq!(engine.policy_generation("Adaptive"), Some(generation));
}

#[tokio::test]
async fn manual_selection_invalidates_only_changed_policy_generation() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Foo = select, A, B
Bar = select, A, B
"#,
    );
    let foo = engine.policy_generation("Foo").unwrap();
    let bar = engine.policy_generation("Bar").unwrap();

    engine.select_member("Foo", "B").await.unwrap();
    let selected = engine.policy_generation("Foo").unwrap();
    assert!(selected > foo);
    assert_eq!(engine.policy_generation("Bar"), Some(bar));

    engine.select_member("Foo", "B").await.unwrap();
    assert_eq!(engine.policy_generation("Foo"), Some(selected));

    engine.clear_member_selection("Foo").await.unwrap();
    let cleared = engine.policy_generation("Foo").unwrap();
    assert!(cleared > selected);
    engine.clear_member_selection("Foo").await.unwrap();
    assert_eq!(engine.policy_generation("Foo"), Some(cleared));
    assert_eq!(engine.policy_generation("Bar"), Some(bar));
}

#[tokio::test]
async fn reusable_transport_scope_tracks_only_its_underlying_generation() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Leaf = http, 127.0.0.1, 8001
A = http, 127.0.0.1, 8002
B = http, 127.0.0.1, 8003
[Proxy Group]
Relay = select, A, B
Other = select, A, B
"#,
    );
    let initial = engine.reusable_transport_scope("Leaf", Some("Relay"));

    engine.select_member("Other", "B").await.unwrap();
    assert_eq!(
        engine.reusable_transport_scope("Leaf", Some("Relay")),
        initial
    );

    engine.select_member("Relay", "B").await.unwrap();
    assert_ne!(
        engine.reusable_transport_scope("Leaf", Some("Relay")),
        initial
    );
}

#[tokio::test]
async fn target_rejection_does_not_poison_group_or_smart_health() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
[Proxy Group]
Home = fallback, A
Adaptive = smart, A
"#,
    );
    let rejection = outbound::target_dial_rejected("mock", "target unavailable")
        .context("wrapped connector error");

    engine
        .mark_dead_for_dial_error("Home", "A", &rejection)
        .await;
    engine
        .record_smart_dial_failure("Adaptive", "A", "example.com", "TCP", &rejection)
        .await;
    let state = engine.state.read().await;
    assert!(!state.health.contains_key(&health_key("Home", "A")));
    assert!(!state.health.contains_key(&health_key("Adaptive", "A")));
    assert!(state.smart_sites.is_empty());
    drop(state);

    engine
        .mark_dead_for_dial_error("Home", "A", &anyhow::anyhow!("proxy handshake failed"))
        .await;
    assert!(!engine.state.read().await.health[&health_key("Home", "A")].alive);
}

#[tokio::test]
async fn explicit_policy_tests_run_concurrently_and_preserve_order() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let server = tokio::spawn(async move {
        let mut handlers = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let barrier = Arc::clone(&barrier);
            handlers.push(tokio::spawn(async move {
                    barrier.wait().await;
                    let mut buffered = Vec::new();
                    for _ in 0..2 {
                        loop {
                            let mut chunk = [0_u8; 1024];
                            let length = stream.read(&mut chunk).await.unwrap();
                            assert!(length > 0, "probe connection closed before request");
                            buffered.extend_from_slice(&chunk[..length]);
                            if buffered.windows(4).any(|window| window == b"\r\n\r\n") {
                                break;
                            }
                        }
                        stream
                            .write_all(
                                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                            )
                            .await
                            .unwrap();
                        buffered.clear();
                    }
                }));
        }
        for handler in handlers {
            handler.await.unwrap();
        }
    });
    let engine =
        engine_from_profile("[Proxy Group]\nFirst = select, DIRECT\nSecond = select, DIRECT\n");
    let names = vec!["First".to_string(), "Second".to_string()];
    let url = format!("http://{address}/probe");

    let results = tokio::time::timeout(
        Duration::from_secs(2),
        engine.test_policies(&names, &url, None),
    )
    .await
    .expect("policy probes must overlap")
    .unwrap();
    assert_eq!(
        results
            .iter()
            .map(|result| result.member.as_str())
            .collect::<Vec<_>>(),
        ["First", "Second"]
    );
    assert!(results.iter().all(|result| result.ok));
    server.await.unwrap();
}

#[tokio::test]
async fn test_all_policies_probes_more_than_one_named_batch() {
    let mut profile = String::from("[Proxy]\n");
    for index in 0..17 {
        profile.push_str(&format!("P{index} = http, 127.0.0.1, 9\n"));
    }
    let engine = engine_from_profile(&profile);
    let names = (0..17).map(|index| format!("P{index}")).collect::<Vec<_>>();
    assert!(
        engine
            .test_policies(&names, "http://127.0.0.1:9/", None)
            .await
            .unwrap_err()
            .to_string()
            .contains("at most 16")
    );

    let results = tokio::time::timeout(
        Duration::from_secs(10),
        engine.test_all_policies("http://127.0.0.1:9/", None),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(results.len(), engine.table().leaves.len());
    assert!(
        names
            .iter()
            .all(|name| results.iter().any(|result| result.member == *name))
    );
    assert!(results.iter().all(|result| !result.ok));
}

#[test]
fn smart_order_deduplicates_priority_and_sticky_members() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B, policy-priority="^B$:0.5"
"#,
    );
    let group = engine.table().find_group("Adaptive").unwrap();
    let now = Instant::now();
    let mut state = GroupRuntimeState::default();
    state.insert_smart_site(
        smart_site_key("Adaptive", "example.com", "TCP"),
        smart_site_record("B", true, Some(5), now),
    );

    let order = smart_order(group, "example.com", "TCP", &state, now, 0).0;
    assert_eq!(order.first().map(String::as_str), Some("B"));
    assert_eq!(order.iter().filter(|member| *member == "B").count(), 1);
    assert_eq!(order.len(), group.members.len());
}

#[test]
fn subnet_group_uses_first_matching_condition_then_default() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Wifi = http, wifi.example.test, 8080
Office = http, office.example.test, 8080
Mobile = http, mobile.example.test, 8080
Fallback = http, fallback.example.test, 8080
[Proxy Group]
Network = subnet, default=Fallback, cellular=Mobile, TYPE:WIFI=Wifi, SSID:Office-*=Office
"#,
    );
    let group = engine.table().find_group("Network").unwrap();
    let wifi = crate::runtime::network::NetworkSnapshot {
        ssid: Some("Office-WiFi".into()),
        network_type: Some(crate::runtime::network::NetworkType::Wifi),
        ..Default::default()
    };
    assert_eq!(
        subnet_group_member_for(group, &wifi).as_deref(),
        Some("Wifi")
    );
    let cellular = crate::runtime::network::NetworkSnapshot {
        network_type: Some(crate::runtime::network::NetworkType::Cellular),
        ..Default::default()
    };
    assert_eq!(
        subnet_group_member_for(group, &cellular).as_deref(),
        Some("Mobile")
    );
    assert_eq!(
        subnet_group_member_for(group, &Default::default()).as_deref(),
        Some("Fallback")
    );
}

#[test]
fn smart_site_cache_evicts_only_oldest_records() {
    let started_at = Instant::now();
    let mut state = GroupRuntimeState::default();
    for index in 0..=MAX_SMART_SITE_RECORDS {
        let key = format!("adaptive\0TCP\0site-{index}");
        state.insert_smart_site(
            key,
            smart_site_record(
                "A",
                true,
                Some(index as u64),
                started_at + Duration::from_millis(index as u64),
            ),
        );
    }

    assert_eq!(state.smart_sites.len(), MAX_SMART_SITE_RECORDS);
    assert_eq!(state.smart_sites_by_age.len(), MAX_SMART_SITE_RECORDS);
    assert!(
        !state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0site-0", "A"))
    );
    assert!(
        state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0site-1", "A"))
    );
    assert!(
        state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0site-10000", "A"))
    );

    let refreshed_key = "adaptive\0TCP\0site-1".to_string();
    state.insert_smart_site(
        refreshed_key.clone(),
        smart_site_record(
            "A",
            true,
            Some(20_001),
            started_at + Duration::from_millis(20_001),
        ),
    );
    state.insert_smart_site(
        "adaptive\0TCP\0site-new".to_string(),
        smart_site_record(
            "A",
            true,
            Some(20_002),
            started_at + Duration::from_millis(20_002),
        ),
    );

    assert_eq!(state.smart_sites.len(), MAX_SMART_SITE_RECORDS);
    assert_eq!(state.smart_sites_by_age.len(), MAX_SMART_SITE_RECORDS);
    assert!(
        state
            .smart_sites
            .contains_key(&smart_site_member_key(&refreshed_key, "A"))
    );
    assert!(
        !state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0site-2", "A"))
    );
    assert!(
        state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0site-new", "A"))
    );
}

#[test]
fn smart_site_expiry_cleanup_is_interval_throttled() {
    let now = Instant::now();
    let mut state = GroupRuntimeState::default();
    state.insert_smart_site(
        "adaptive\0TCP\0expired".to_string(),
        smart_site_record("A", true, Some(1), now - SMART_SITE_TTL),
    );
    state.insert_smart_site(
        "adaptive\0TCP\0boundary-fresh".to_string(),
        smart_site_record(
            "B",
            true,
            Some(2),
            now - SMART_SITE_TTL + Duration::from_millis(1),
        ),
    );
    state.insert_smart_site(
        "adaptive\0TCP\0fresh".to_string(),
        smart_site_record("B", true, Some(3), now),
    );

    state.prune_expired_smart_sites_if_due(now);
    assert!(
        !state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0expired", "A"))
    );
    assert!(
        state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0boundary-fresh", "B"))
    );
    assert!(
        state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0fresh", "B"))
    );

    state.insert_smart_site(
        "adaptive\0TCP\0late-expired".to_string(),
        smart_site_record("A", true, Some(4), now - SMART_SITE_TTL),
    );
    state.prune_expired_smart_sites_if_due(
        now + SMART_SITE_CLEANUP_INTERVAL - Duration::from_millis(1),
    );
    assert!(
        state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0late-expired", "A"))
    );

    state.prune_expired_smart_sites_if_due(now + SMART_SITE_CLEANUP_INTERVAL);
    assert!(
        !state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0late-expired", "A"))
    );
    assert!(
        state
            .smart_sites
            .contains_key(&smart_site_member_key("adaptive\0TCP\0fresh", "B"))
    );
    assert_eq!(state.smart_sites.len(), state.smart_sites_by_age.len());
}

#[test]
fn smart_site_affinity_folds_host_case_and_keeps_strict_ttl_semantics() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
    );
    let group = engine.table().find_group("Adaptive").unwrap();
    let now = Instant::now();
    let mut state = GroupRuntimeState::default();
    for (member, delay) in [("A", 10.0), ("B", 100.0)] {
        state.health.insert(
            health_key(&group.name, member),
            MemberHealth {
                decision: DecisionHealth {
                    first_data_delay_ms: Some(delay),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
    }
    state.insert_smart_site(
        smart_site_key("Adaptive", "EXAMPLE.COM", "tcp"),
        smart_site_record(
            "B",
            true,
            Some(5),
            now - SMART_SITE_TTL + Duration::from_millis(1),
        ),
    );

    let within_ttl = smart_order(group, "example.com", "TCP", &state, now, 0).0;
    assert_eq!(within_ttl[0], "B");

    let at_ttl = smart_order(
        group,
        "EXAMPLE.COM",
        "tcp",
        &state,
        now + Duration::from_millis(1),
        0,
    )
    .0;
    assert_eq!(at_ttl.first().map(String::as_str), Some("A"));
}

#[tokio::test]
async fn smart_group_report_aggregates_sites_once_without_changing_semantics() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Alpha = http, 127.0.0.1, 8001
Beta = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, Alpha, Beta
AdaptiveExtra = smart, Alpha, Beta
"#,
    );
    let now = Instant::now();
    {
        let mut state = engine.state.write().await;
        state.insert_smart_site(
            smart_site_key("Adaptive", "old.example", "tcp"),
            smart_site_record("Alpha", true, Some(11), now - Duration::from_secs(3)),
        );
        state.insert_smart_site(
            smart_site_key("Adaptive", "new.example", "TCP"),
            smart_site_record("Alpha", true, Some(22), now - Duration::from_secs(2)),
        );
        state.insert_smart_site(
            smart_site_key("Adaptive", "failed.example", "Tcp"),
            smart_site_record("Alpha", false, None, now - Duration::from_secs(1)),
        );
        state.insert_smart_site(
            smart_site_key("AdaptiveExtra", "other.example", "TCP"),
            smart_site_record("Alpha", true, Some(99), now),
        );
    }

    let group = engine.table().find_group("Adaptive").unwrap();
    let report = engine.smart_group_report(group).await.unwrap();
    assert_eq!(report.site_records, 3);
    let alpha = report
        .members
        .iter()
        .find(|member| member.member == "Alpha")
        .unwrap();
    assert_eq!(alpha.last_site_delay_ms, Some(22));
    let beta = report
        .members
        .iter()
        .find(|member| member.member == "Beta")
        .unwrap();
    assert_eq!(beta.last_site_delay_ms, None);
}

#[tokio::test]
async fn smart_group_report_ignores_expired_site_records() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Alpha = http, 127.0.0.1, 8001
Beta = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, Alpha, Beta
"#,
    );
    let now = Instant::now();
    {
        let mut state = engine.state.write().await;
        state.insert_smart_site(
            smart_site_key("Adaptive", "expired.example", "TCP"),
            smart_site_record("Alpha", true, Some(99), now - SMART_SITE_TTL),
        );
        state.insert_smart_site(
            smart_site_key("Adaptive", "fresh.example", "TCP"),
            smart_site_record("Beta", true, Some(7), now),
        );
    }

    let group = engine.table().find_group("Adaptive").unwrap();
    let report = engine.smart_group_report(group).await.unwrap();
    assert_eq!(report.site_records, 1);
    let alpha = report
        .members
        .iter()
        .find(|member| member.member == "Alpha")
        .unwrap();
    assert_eq!(alpha.last_site_delay_ms, None);
    let beta = report
        .members
        .iter()
        .find(|member| member.member == "Beta")
        .unwrap();
    assert_eq!(beta.last_site_delay_ms, Some(7));
}

#[tokio::test(start_paused = true)]
async fn smart_tcp_silence_is_reported_once_after_first_write() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
    );
    let (client, _server) = tokio::io::duplex(64);
    let mut stream = engine.observe_smart_stream(
        AnyStream::new(client),
        "Adaptive",
        "A",
        "silent.example",
        "TCP",
        TcpRetransmissionTelemetry::unavailable_for_test(),
    );

    stream.write_all(b"request").await.unwrap();
    let read_task = tokio::spawn(async move {
        let mut byte = [0_u8; 1];
        stream.read(&mut byte).await
    });
    tokio::time::advance(SMART_SILENT_RESPONSE_TIMEOUT).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;

    let group = engine.table().find_group("Adaptive").unwrap();
    let report = engine.smart_group_report(group).await.unwrap();
    let member = report
        .members
        .iter()
        .find(|member| member.member == "A")
        .unwrap();
    assert!(!member.alive);
    assert_eq!(member.fail_streak, 1);
    assert_eq!(report.site_records, 1);

    tokio::time::advance(SMART_SILENT_RESPONSE_TIMEOUT).await;
    tokio::task::yield_now().await;
    let report = engine.smart_group_report(group).await.unwrap();
    let member = report
        .members
        .iter()
        .find(|member| member.member == "A")
        .unwrap();
    assert_eq!(member.fail_streak, 1);
    read_task.abort();
}

#[tokio::test(start_paused = true)]
async fn smart_tcp_idle_before_first_write_is_not_a_failure() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
    );
    let (client, _server) = tokio::io::duplex(64);
    let mut stream = engine.observe_smart_stream(
        AnyStream::new(client),
        "Adaptive",
        "A",
        "idle.example",
        "TCP",
        TcpRetransmissionTelemetry::unavailable_for_test(),
    );
    let read_task = tokio::spawn(async move {
        let mut byte = [0_u8; 1];
        stream.read(&mut byte).await
    });

    tokio::time::advance(SMART_SILENT_RESPONSE_TIMEOUT * 2).await;
    tokio::task::yield_now().await;
    let group = engine.table().find_group("Adaptive").unwrap();
    let report = engine.smart_group_report(group).await.unwrap();
    let member = report
        .members
        .iter()
        .find(|member| member.member == "A")
        .unwrap();
    assert!(member.alive);
    assert_eq!(member.fail_streak, 0);
    assert_eq!(report.site_records, 0);
    read_task.abort();
}

/// Fails every read with a connection reset. Writes are accepted, or stay
/// pending like a deferred fast-open connect when `write_pending` is set.
struct ResetOnReadStream {
    write_pending: bool,
}

impl tokio::io::AsyncRead for ResetOnReadStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()))
    }
}

impl tokio::io::AsyncWrite for ResetOnReadStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.write_pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(Ok(buf.len()))
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn smart_tcp_read_error_counts_only_after_the_client_wrote() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
    );
    let group = engine.table().find_group("Adaptive").unwrap();
    let member_a = |report: &crate::runtime::ControlSmartGroup| {
        report
            .members
            .iter()
            .find(|member| member.member == "A")
            .map(|member| (member.alive, member.fail_streak))
            .unwrap()
    };
    let settle = || async {
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    };

    let mut unused = engine.observe_smart_stream(
        AnyStream::new(ResetOnReadStream {
            write_pending: false,
        }),
        "Adaptive",
        "A",
        "preconnect.example",
        "TCP",
        TcpRetransmissionTelemetry::unavailable_for_test(),
    );
    let mut byte = [0_u8; 1];
    assert!(unused.read(&mut byte).await.is_err());
    drop(unused);
    settle().await;
    let report = engine.smart_group_report(group).await.unwrap();
    assert_eq!(member_a(&report), (true, 0));
    assert_eq!(report.site_records, 0);

    let mut used = engine.observe_smart_stream(
        AnyStream::new(ResetOnReadStream {
            write_pending: false,
        }),
        "Adaptive",
        "A",
        "request.example",
        "TCP",
        TcpRetransmissionTelemetry::unavailable_for_test(),
    );
    used.write_all(b"request").await.unwrap();
    assert!(used.read(&mut byte).await.is_err());
    settle().await;
    let report = engine.smart_group_report(group).await.unwrap();
    assert_eq!(member_a(&report), (false, 1));
    assert_eq!(report.site_records, 1);

    // A request still waiting on its first write was offered by the client,
    // so the reset counts too.
    let mut pending = engine.observe_smart_stream(
        AnyStream::new(ResetOnReadStream {
            write_pending: true,
        }),
        "Adaptive",
        "A",
        "pending.example",
        "TCP",
        TcpRetransmissionTelemetry::unavailable_for_test(),
    );
    let write = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::pin::Pin::new(&mut pending).poll_write(cx, b"request"))
    })
    .await;
    assert!(write.is_pending());
    assert!(pending.read(&mut byte).await.is_err());
    settle().await;
    let report = engine.smart_group_report(group).await.unwrap();
    assert_eq!(member_a(&report).1, 2);
    assert_eq!(report.site_records, 2);
}

#[tokio::test]
async fn smart_regular_probe_wave_is_sparse_for_large_groups() {
    let mut source = String::from("[Proxy]\n");
    let mut members = Vec::new();
    for index in 0..16 {
        let member = format!("P{index:02}");
        source.push_str(&format!("{member} = http, 127.0.0.1, {}\n", 8100 + index));
        members.push(member);
    }
    source.push_str("[Proxy Group]\nAdaptive = smart");
    for member in &members {
        source.push_str(", ");
        source.push_str(member);
    }
    source.push('\n');
    let engine = engine_from_profile(&source);
    let group = engine.table().find_group("Adaptive").unwrap();

    let now = Instant::now();
    {
        let mut state = engine.state.write().await;
        for (index, member) in members.iter().enumerate() {
            let health = state
                .health
                .entry(health_key("Adaptive", member))
                .or_default();
            health.checked_at = Some(now - Duration::from_secs((index + 1) as u64));
        }
        for (member, score) in [("P00", 100.0), ("P01", 50.0)] {
            let health = state
                .health
                .get_mut(&health_key("Adaptive", member))
                .unwrap();
            health.use_score = score;
            health.use_score_updated_at = Some(now);
        }
    }

    let probed = engine.smart_probe_members(group).await;
    assert_eq!(probed.len(), 12);
    assert!(probed.iter().all(|member| members.contains(member)));
    assert!(probed.iter().any(|member| member == "P00"));
    assert!(probed.iter().any(|member| member == "P01"));
    for least_recently_tested in ["P15", "P14", "P13", "P12", "P11", "P10"] {
        assert!(
            probed.iter().any(|member| member == least_recently_tested),
            "missing least-recently-tested member {least_recently_tested}: {probed:?}"
        );
    }
}

#[test]
fn smart_interval_is_fixed_to_five_minutes() {
    let engine = engine_from_profile(
        "[Proxy]\nA = http, 127.0.0.1, 8001\n[Proxy Group]\nAdaptive = smart, A, interval=17\n",
    );
    let group = engine.table().find_group("Adaptive").unwrap();
    assert_eq!(group.interval, crate::runtime::policy::SMART_PROBE_INTERVAL);
}

#[tokio::test]
async fn smart_tcp_falls_back_and_reports_real_traffic() {
    let (target_port, target_task) = spawn_tcp_echo_once(4).await;
    let (proxy_port, proxy_task) = start_http_connect_proxy().await;
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
Bad = http, 127.0.0.1, 1
Good = http, 127.0.0.1, {proxy_port}
[Proxy Group]
Adaptive = smart, Bad, Good, timeout=1
"#
    ));
    suppress_background_probe(&engine, "Adaptive").await;

    let mut stream = engine
        .dial("Adaptive", "127.0.0.1", target_port)
        .await
        .unwrap();
    let route = stream.outbound_route().unwrap();
    assert_eq!(route.node(), "Good");
    assert_eq!(route.policy_chain(), ["Adaptive", "Good"]);
    stream.write_all(b"ping").await.unwrap();
    let mut response = [0u8; 4];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"ping");
    tokio::task::yield_now().await;

    let group = engine.table().find_group("Adaptive").unwrap();
    let report = engine.smart_group_report(group).await.unwrap();
    assert_eq!(report.last_selected.as_deref(), Some("Good"));
    assert_eq!(report.site_records, 1);
    let good = report
        .members
        .iter()
        .find(|member| member.member == "Good")
        .unwrap();
    assert!(good.first_data_delay_ms.is_some());
    assert!(good.handshake_ms.is_some());

    drop(stream);
    target_task.abort();
    proxy_task.abort();
}

#[tokio::test]
async fn smart_tcp_fails_over_from_an_unreachable_ipv6_only_member() {
    let (target_port, _target) = spawn_silent_listener().await;
    // A literal IPv6 server with IPv6 disabled, a refused IPv6 loopback, and a
    // name restricted to IPv6 all fail at once and must hand over to `Good`.
    for (general, bad) in [
        ("ipv6 = false", "::1, 1"),
        ("ipv6 = true", "::1, 1"),
        ("ipv6 = true", "localhost, 1, ip-version=v6-only"),
    ] {
        let (proxy_port, proxy_task) = start_http_connect_proxy().await;
        let engine = engine_from_profile(&format!(
            r#"
[General]
{general}
[Proxy]
Bad = http, {bad}
Good = http, 127.0.0.1, {proxy_port}
[Proxy Group]
Adaptive = smart, Bad, Good, timeout=1
"#
        ));
        suppress_background_probe(&engine, "Adaptive").await;
        let stream = engine
            .dial("Adaptive", "127.0.0.1", target_port)
            .await
            .unwrap_or_else(|error| panic!("{general}, {bad}: {error:#}"));
        assert_eq!(
            stream.outbound_route().unwrap().node(),
            "Good",
            "{general}, {bad}"
        );
        let group = engine.table().find_group("Adaptive").unwrap();
        assert_eq!(
            engine.smart_dial_order(group, "127.0.0.1", "TCP").await,
            ["Good", "Bad"],
            "{general}, {bad}"
        );
        drop(stream);
        proxy_task.abort();
    }
}

#[tokio::test]
async fn smart_http_forward_falls_back_and_observes_response() {
    let (proxy_port, proxy_task) = start_http_forward_proxy().await;
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
Bad = http, 127.0.0.1, 1
Good = http, 127.0.0.1, {proxy_port}
[Proxy Group]
Adaptive = smart, Bad, Good, timeout=1
"#
    ));
    suppress_background_probe(&engine, "Adaptive").await;

    let mut dial = engine
        .dial_http("Adaptive", "origin.test", 80)
        .await
        .unwrap();
    assert!(dial.forward.is_some());
    dial.stream
        .write_all(b"GET http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\n\r\n")
        .await
        .unwrap();
    read_http_response_headers(&mut dial.stream).await.unwrap();
    tokio::task::yield_now().await;

    let group = engine.table().find_group("Adaptive").unwrap();
    let report = engine.smart_group_report(group).await.unwrap();
    assert_eq!(report.last_selected.as_deref(), Some("Good"));
    assert_eq!(report.site_records, 1);

    proxy_task.abort();
}

#[test]
fn probe_accepts_any_http_status_like_surge() {
    assert!(validate_http_status_line("HTTP/1.1 204 No Content\r\n").is_ok());
    assert!(validate_http_status_line("HTTP/1.0 302 Found\r\n").is_ok());
    // Surge counts HTTP errors as a successful probe (response data received).
    assert!(validate_http_status_line("HTTP/1.1 503 Unavailable\r\n").is_ok());
    assert!(validate_http_status_line("HTTP/1.1 404 Not Found\r\n").is_ok());
    assert!(validate_http_status_line("not http\r\n").is_err());
    assert!(validate_http_status_line("HTTP/1.1 nope\r\n").is_err());
}

#[test]
fn proxy_probe_uses_absolute_form_and_configured_headers() {
    let forward = HttpForwardMetadata {
        username: Some("alice".into()),
        password: Some("secret".into()),
        headers: proxy_headers::parse_and_expand(Some(
            "Host: camouflage.example;X-Padding:<random-string(8)>",
        ))
        .unwrap(),
        proxy_target: None,
    };
    let request = build_probe_request(
        "http://origin.example/generate_204",
        "origin.example",
        Some(&forward),
    );

    assert!(request.starts_with("HEAD http://origin.example/generate_204 HTTP/1.1\r\n"));
    assert!(request.contains("Host: camouflage.example\r\n"));
    assert!(request.contains("Connection: keep-alive\r\n"));
    assert!(request.contains("Accept: */*\r\n"));
    assert!(request.contains("Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n"));
    assert_eq!(
        request
            .lines()
            .find_map(|line| line.strip_prefix("X-Padding: "))
            .unwrap()
            .len(),
        8
    );
}

#[test]
fn probe_request_matches_surge_head_headers() {
    let request = build_probe_request("/generate_204", "www.gstatic.com", None);
    assert!(request.starts_with("HEAD /generate_204 HTTP/1.1\r\n"));
    assert!(request.contains("Host: www.gstatic.com\r\n"));
    assert!(request.contains("Accept: */*\r\n"));
    // Surge CFString: `Connection: keep-alive\r\n` (not close).
    assert!(request.contains("Connection: keep-alive\r\n"));
    assert!(!request.contains("Connection: close"));
}

#[test]
fn probe_reuses_http11_unless_connection_close() {
    assert!(response_allows_connection_reuse(
        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"
    ));
    assert!(response_allows_connection_reuse(
        "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n"
    ));
    assert!(!response_allows_connection_reuse(
        "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
    ));
    // HTTP/1.0 defaults to close unless keep-alive is explicit.
    assert!(!response_allows_connection_reuse(
        "HTTP/1.0 204 No Content\r\nContent-Length: 0\r\n\r\n"
    ));
    assert!(response_allows_connection_reuse(
        "HTTP/1.0 204 No Content\r\nConnection: keep-alive\r\n\r\n"
    ));
}

#[tokio::test]
async fn probe_scores_second_head_on_keep_alive_reuse() {
    let (port, server) = spawn_http_probe_server(
        2,
        b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n",
    )
    .await;

    let engine = engine_from_profile(&format!(
        r#"
[General]
proxy-test-url = http://127.0.0.1:{port}/probe
test-timeout = 2
[Proxy Group]
G = url-test, DIRECT
"#
    ));
    let results = engine.test_group("G", Some("DIRECT"), None).await.unwrap();
    assert_eq!(results.len(), 1);
    assert!(results[0].ok, "{:?}", results[0].error);
    assert!(results[0].latency_ms.is_some());
    assert_eq!(server.await.unwrap().len(), 2);
}

#[tokio::test]
async fn udp_probe_round_trip_is_reported_without_changing_tcp_health() {
    let (udp_port, udp_task) = spawn_udp_probe_echo_once().await;
    let (http_port, http_task) =
        spawn_http_probe_server(1, b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await;

    let engine = engine_from_profile(&format!(
        "[General]\nproxy-test-url=http://127.0.0.1:{http_port}/probe\ntest-timeout=2\n[Proxy Group]\nG=url-test,DIRECT\n"
    ));
    let group = engine.table().find_group("G").unwrap();
    let target = crate::runtime::general::UdpProbeTarget {
        hostname: "probe.example.test".into(),
        server: Ipv4Addr::LOCALHOST,
    };
    let tcp = engine.probe_member(group, "DIRECT", None);
    let udp = probe_udp_policy_at_port(
        &engine,
        None,
        "DIRECT",
        &target,
        udp_port,
        Duration::from_secs(2),
        None,
    );
    let (tcp, udp) = tokio::join!(tcp, udp);
    assert!(tcp.is_ok(), "{tcp:?}");
    assert!(udp.is_ok(), "{udp:?}");

    let failed_udp = tokio::time::timeout(
        Duration::from_millis(20),
        probe_udp_policy_at_port(
            &engine,
            None,
            "DIRECT",
            &target,
            0,
            Duration::from_millis(20),
            None,
        ),
    )
    .await;
    // Windows rejects port 0 at send time; other platforms wait for the reply.
    assert!(!matches!(failed_udp, Ok(Ok(_))), "{failed_udp:?}");
    let health = engine.state.read().await;
    let direct = health.health.get(&health_key("G", "DIRECT")).unwrap();
    assert!(direct.alive);
    assert_eq!(direct.fail_streak, 0);
    assert!(direct.rtt_ms.is_some());

    udp_task.await.unwrap();
    http_task.await.unwrap();
}

#[tokio::test]
async fn named_udp_policy_test_uses_selected_leaf_and_configured_target() {
    let (udp_port, udp_task) = spawn_udp_probe_echo_once().await;
    let engine = engine_from_profile(
        "[General]\nproxy-test-udp=probe.example.test@127.0.0.1\ntest-timeout=2\n[Proxy Group]\nG=select,DIRECT\n",
    );

    let (underlying, result) = engine
        .test_policy_udp_at_port("G", None, udp_port)
        .await
        .unwrap();
    assert_eq!(underlying, "DIRECT");
    assert!(result.ok, "{:?}", result.error);
    assert!(result.latency_ms.is_some());
    udp_task.await.unwrap();

    let missing_target = engine_from_profile("[Proxy Group]\nG=select,DIRECT\n")
        .test_policy_udp_at_port("G", None, udp_port)
        .await;
    assert!(missing_target.is_err());
    let unknown = engine
        .test_policy_udp_at_port("missing", None, udp_port)
        .await;
    assert!(unknown.is_err());
}

#[tokio::test]
async fn nat_type_test_uses_policy_udp_and_keeps_unsupported_classification_unknown() {
    let server = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = server.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let mut buffer = [0u8; 512];
        let (length, peer) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..2], &1u16.to_be_bytes());
        assert_eq!(&buffer[4..8], &[0x21, 0x12, 0xa4, 0x42]);
        assert_eq!(length, 20);
        let mut response = Vec::from(0x0101u16.to_be_bytes());
        response.extend_from_slice(&12u16.to_be_bytes());
        response.extend_from_slice(&buffer[4..20]);
        response.extend_from_slice(&0x0020u16.to_be_bytes());
        response.extend_from_slice(&8u16.to_be_bytes());
        response.extend_from_slice(&[0, 1]);
        response.extend_from_slice(&(peer.port() ^ 0x2112).to_be_bytes());
        let IpAddr::V4(ip) = peer.ip() else {
            panic!("expected IPv4 peer");
        };
        for (byte, key) in ip.octets().into_iter().zip([0x21, 0x12, 0xa4, 0x42]) {
            response.push(byte ^ key);
        }
        server.send_to(&response, peer).await.unwrap();
    });
    let engine = engine_from_profile("[General]\ntest-timeout=2\n[Proxy Group]\nG=select,DIRECT\n");
    let (underlying, result) = engine
        .test_policy_nat_type("G", "127.0.0.1", port, None)
        .await
        .unwrap();
    assert_eq!(underlying, "DIRECT");
    assert_eq!(
        result.mapped_address.unwrap().ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    assert!(result.error.is_none(), "{:?}", result.error);
    assert!(!result.rfc5780_supported);
    assert!(result.mapping_behavior.is_none());
    assert!(result.filtering_behavior.is_none());
    task.await.unwrap();
}

#[tokio::test]
async fn nat_type_test_reports_a_rejected_http_upgrade_promptly() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:19471").await.unwrap();
    let server = tokio::spawn(async move {
        let mut requests = 0usize;
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return requests;
            };
            requests += 1;
            let mut request = Vec::new();
            let mut buffer = [0u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                match stream.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(count) => request.extend_from_slice(&buffer[..count]),
                }
            }
            assert!(request.starts_with(b"GET /up HTTP/1.1\r\n"));
            let _ = stream
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    });
    let engine = engine_from_profile(
        "[General]\ntest-timeout=5\n[Proxy]\nV = vless, 127.0.0.1, 19471, username=00000000-0000-4000-8000-000000000001, ws=true, ws-path=/up, ws-http-upgrade=true, encryption=none\n[Proxy Group]\nG=select,V\n",
    );
    let started = Instant::now();
    let (leaf, result) = engine
        .test_policy_nat_type("G", "192.0.2.10", 19472, None)
        .await
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(leaf, "V");
    assert!(
        elapsed < Duration::from_secs(4),
        "rejected HTTPUpgrade must fail fast, took {elapsed:?}"
    );
    let error = result
        .error
        .expect("rejected HTTPUpgrade must report an error");
    assert!(error.contains("403"), "{error}");
    assert!(result.mapped_address.is_none());
    server.abort();
}

#[tokio::test]
async fn nat_type_test_classifies_rfc5780_responses_before_mapping_probes() {
    fn response(
        request: &[u8],
        mapped: SocketAddr,
        origin: SocketAddr,
        other: SocketAddr,
    ) -> Vec<u8> {
        fn address(address: SocketAddr) -> [u8; 8] {
            let IpAddr::V4(ip) = address.ip() else {
                panic!("expected IPv4 address");
            };
            let mut value = [0u8; 8];
            value[1] = 1;
            value[2..4].copy_from_slice(&address.port().to_be_bytes());
            value[4..8].copy_from_slice(&ip.octets());
            value
        }
        let mut reply = Vec::from(0x0101u16.to_be_bytes());
        reply.extend_from_slice(&36u16.to_be_bytes());
        reply.extend_from_slice(&request[4..20]);
        for (kind, value) in [
            (0x0001u16, address(mapped)),
            (0x802bu16, address(origin)),
            (0x802cu16, address(other)),
        ] {
            reply.extend_from_slice(&kind.to_be_bytes());
            reply.extend_from_slice(&8u16.to_be_bytes());
            reply.extend_from_slice(&value);
        }
        reply
    }

    let primary = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let alternate = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let primary_address = primary.local_addr().unwrap();
    let alternate_address = alternate.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buffer = [0u8; 512];
        for expected_change in [0u32, 6, 0] {
            let (length, peer) = primary.recv_from(&mut buffer).await.unwrap();
            assert_eq!(length, if expected_change == 0 { 20 } else { 28 });
            if expected_change != 0 {
                assert_eq!(
                    u32::from_be_bytes(buffer[24..28].try_into().unwrap()),
                    expected_change
                );
            }
            let source = if expected_change == 6 {
                &alternate
            } else {
                &primary
            };
            let origin = if expected_change == 6 {
                alternate_address
            } else {
                primary_address
            };
            source
                .send_to(&response(&buffer, peer, origin, alternate_address), peer)
                .await
                .unwrap();
        }
    });
    let engine = engine_from_profile("[General]\ntest-timeout=2\n[Proxy Group]\nG=select,DIRECT\n");
    let (underlying, result) = engine
        .test_policy_nat_type("G", "127.0.0.1", primary_address.port(), None)
        .await
        .unwrap();
    assert_eq!(underlying, "DIRECT");
    assert!(result.error.is_none(), "{:?}", result.error);
    assert!(result.rfc5780_supported);
    assert_eq!(result.mapping_behavior, Some("endpoint-independent"));
    assert_eq!(result.filtering_behavior, Some("endpoint-independent"));
    task.await.unwrap();
}

#[tokio::test]
async fn external_ip_test_reads_bounded_response_through_named_policy() {
    async fn serve_body(body: String) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let url = format!("http://{}/ip", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let length = stream.read(&mut request).await.unwrap();
            assert!(request[..length].starts_with(b"GET /ip HTTP/1.1"));
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        });
        (url, task)
    }

    let engine = engine_from_profile("[General]\ntest-timeout=2\n[Proxy Group]\nG=select,DIRECT\n");
    let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig::default());
    let (url, task) = serve_body("203.0.113.42\n".into()).await;
    let result = engine
        .test_policy_external_ip("G", &url, Arc::clone(&resolver))
        .await
        .unwrap();
    assert_eq!(result.ip.unwrap().to_string(), "203.0.113.42");
    assert!(result.error.is_none());
    task.await.unwrap();

    let (url, task) = serve_body("not an IP".into()).await;
    let invalid = engine
        .test_policy_external_ip("G", &url, Arc::clone(&resolver))
        .await
        .unwrap();
    assert!(invalid.ip.is_none());
    assert!(invalid.error.unwrap().contains("not an IP address"));
    task.await.unwrap();

    let (url, task) = serve_body("x".repeat(65)).await;
    let oversized = engine
        .test_policy_external_ip("G", &url, resolver)
        .await
        .unwrap();
    assert!(oversized.ip.is_none());
    assert!(oversized.error.unwrap().contains("exceeds 64 bytes"));
    task.await.unwrap();
}

#[tokio::test]
async fn external_ip_test_uses_http_forward_proxy() {
    let (port, task) = spawn_http_probe_server(
        1,
        b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n198.51.100.9",
    )
    .await;
    let engine = engine_from_profile(&format!(
        "[General]\ntest-timeout=2\n[Proxy]\nForward=http,127.0.0.1,{port}\n"
    ));
    let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig::default());
    let result = engine
        .test_policy_external_ip("Forward", "http://origin.example.test/ip", resolver)
        .await
        .unwrap();
    assert_eq!(result.ip.unwrap().to_string(), "198.51.100.9");
    let requests = task.await.unwrap();
    assert!(requests[0].starts_with(b"GET http://origin.example.test/ip HTTP/1.1"));
}

#[tokio::test]
async fn udp_probe_snapshot_is_stored_separately_from_tcp_snapshot() {
    let engine = engine_from_profile("[Proxy]\nLeaf=direct\n[Proxy Group]\nG=url-test,Leaf\n");
    let group = engine.table().find_group("G").unwrap();
    engine
        .record_probe_snapshot(group, "Leaf", probe_ok_at(31, 100))
        .await;
    engine
        .record_udp_probe_snapshot(
            group,
            "Leaf",
            GroupUdpProbeSnapshot {
                ok: false,
                latency_ms: Some(900),
                checked_at_unix_ms: 101,
            },
        )
        .await;

    assert_eq!(
        engine
            .group_probe_snapshots(group)
            .await
            .get("Leaf")
            .and_then(|snapshot| snapshot.latency_ms),
        Some(31)
    );
    assert_eq!(
        engine.group_udp_probe_snapshots(group).await.get("Leaf"),
        Some(&GroupUdpProbeSnapshot {
            ok: false,
            latency_ms: Some(900),
            checked_at_unix_ms: 101,
        })
    );
}
