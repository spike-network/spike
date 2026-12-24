use super::*;

#[test]
fn requested_udp_port_is_enforced() {
    let peer = addr(1, 50_000);
    let requested = addr(1, 40_000);
    let mut bound = Some(requested);

    assert!(!bind_udp_source(peer, &mut bound, addr(1, 40_001)));
    assert!(bind_udp_source(peer, &mut bound, requested));
}

#[tokio::test]
async fn configured_direct_positive_answers_are_reused_until_flush() {
    let mut config = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config
        .static_hosts
        .insert("cached.example".into(), vec!["127.0.0.1".parse().unwrap()]);
    let resolver = DnsResolver::new(config);
    let mut cache = DirectAddressCache::default();
    let resolve = async |cache: &mut DirectAddressCache, host: &str, port: u16| {
        cache
            .resolve(Some(resolver.as_ref()), host, port, DialOptions::default())
            .await
            .unwrap()
    };

    let first = resolve(&mut cache, "CACHED.EXAMPLE.", 53).await;
    let second = resolve(&mut cache, "cached.example", 53).await;
    let repeated = resolve(&mut cache, "cached.example", 53).await;
    let other_port = resolve(&mut cache, "cached.example", 5353).await;

    assert_eq!(&*first, &["127.0.0.1:53".parse().unwrap()]);
    assert_eq!(first.as_ref(), second.as_ref());
    assert!(
        Arc::ptr_eq(&second, &repeated),
        "an answer the resolver has cached is reused"
    );
    assert_eq!(&*other_port, &["127.0.0.1:5353".parse().unwrap()]);

    resolver.flush().await.expect("DNS flush succeeds");
    let after_flush = resolve(&mut cache, "cached.example", 53).await;
    assert_eq!(after_flush.as_ref(), repeated.as_ref());
    assert!(
        !Arc::ptr_eq(&repeated, &after_flush),
        "a flush makes the next datagram ask the resolver again"
    );
}

#[test]
fn direct_cache_normalization_borrows_canonical_hosts() {
    assert!(matches!(
        normalize_destination_host("cached.example"),
        Cow::Borrowed("cached.example")
    ));

    let normalized = normalize_destination_host(" CACHED.EXAMPLE. ");
    assert!(matches!(&normalized, Cow::Owned(_)));
    assert_eq!(normalized, "cached.example");
}

#[tokio::test]
async fn system_direct_resolution_keeps_bounded_positive_cache() {
    let mut cache = DirectAddressCache::default();
    let first = cache
        .resolve(None, "127.0.0.1", 53, DialOptions::default())
        .await
        .unwrap();
    let second = cache
        .resolve(None, "127.0.0.1", 53, DialOptions::default())
        .await
        .unwrap();

    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(cache.entry_count, 1);
    let cached = cache.entries["127.0.0.1"]
        .get(53)
        .expect("system address is cached");
    assert_eq!(cached.resolver_token, None);
    assert!(matches!(
        cache.entries["127.0.0.1"],
        DirectHostAddresses::One { port: 53, .. }
    ));
}

#[tokio::test]
async fn direct_address_cache_caps_each_dns_answer_set() {
    let mut config = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    let mut configured = vec!["2001:db8::1".parse().unwrap(), "192.0.2.1".parse().unwrap()];
    configured.extend((1..=64).map(|last| {
        format!("192.0.2.{last}")
            .parse::<std::net::IpAddr>()
            .unwrap()
    }));
    config
        .static_hosts
        .insert("many.example".into(), configured);
    let resolver = DnsResolver::new(config);
    let mut cache = DirectAddressCache::default();

    let addresses = cache
        .resolve(
            Some(resolver.as_ref()),
            "many.example",
            53,
            DialOptions::default(),
        )
        .await
        .unwrap();

    assert_eq!(addresses.len(), MAX_DIRECT_ADDRESSES_PER_DESTINATION);
    assert_eq!(addresses[0], "192.0.2.1:53".parse().unwrap());
    assert_eq!(addresses[31], "192.0.2.32:53".parse().unwrap());
}

#[test]
fn direct_address_cache_is_ttl_bounded_and_size_bounded() {
    let mut cache = DirectAddressCache::default();
    let started = Instant::now();
    let addresses: Arc<[SocketAddr]> = vec!["127.0.0.1:53".parse().unwrap()].into();
    let first_key = ("host-0.example".to_string(), 53);
    cache.insert(
        Cow::Owned(first_key.0.clone()),
        first_key.1,
        Arc::clone(&addresses),
        started,
        None,
        None,
    );
    assert!(matches!(
        cache.entries[&first_key.0],
        DirectHostAddresses::One { port: 53, .. }
    ));

    assert!(
        cache
            .get(
                &first_key.0,
                first_key.1,
                started + DIRECT_ADDRESS_CACHE_POSITIVE_TTL - Duration::from_millis(1),
                None,
            )
            .is_some()
    );
    assert!(
        cache
            .get(
                &first_key.0,
                first_key.1,
                started + DIRECT_ADDRESS_CACHE_POSITIVE_TTL,
                None,
            )
            .is_none()
    );
    cache.insert(
        Cow::Borrowed(&first_key.0),
        5353,
        Arc::clone(&addresses),
        started,
        None,
        None,
    );
    assert_eq!(cache.entry_count, 2);
    assert!(matches!(
        &cache.entries[&first_key.0],
        DirectHostAddresses::Many(entries) if entries.len() == 2
    ));

    let negative_key = ("negative.example".to_string(), 53);
    cache.insert(
        Cow::Owned(negative_key.0.clone()),
        negative_key.1,
        Arc::from([]),
        started,
        None,
        None,
    );
    assert!(
        cache
            .get(
                &negative_key.0,
                negative_key.1,
                started + DIRECT_ADDRESS_CACHE_NEGATIVE_TTL - Duration::from_millis(1),
                None,
            )
            .is_some()
    );
    assert!(
        cache
            .get(
                &negative_key.0,
                negative_key.1,
                started + DIRECT_ADDRESS_CACHE_NEGATIVE_TTL,
                None,
            )
            .is_none()
    );

    for index in 1..=MAX_DIRECT_ADDRESS_CACHE_ENTRIES {
        cache.insert(
            Cow::Owned(format!("host-{index}.example")),
            53,
            Arc::clone(&addresses),
            started + Duration::from_millis(index as u64),
            None,
            None,
        );
    }
    assert_eq!(cache.entry_count, MAX_DIRECT_ADDRESS_CACHE_ENTRIES);
    assert!(
        cache
            .entries
            .get(&first_key.0)
            .is_none_or(|ports| !ports.contains(first_key.1))
    );

    cache.retain_fresh(started + DIRECT_ADDRESS_CACHE_POSITIVE_TTL + Duration::from_secs(1));
    assert!(cache.entries.is_empty());
    assert_eq!(cache.entry_count, 0);
}

#[test]
fn configured_direct_positive_ends_with_resolver_lifetime() {
    let mut cache = DirectAddressCache::default();
    let started = Instant::now();
    let expires_at = started + Duration::from_secs(5);
    let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    });
    let token = Some(resolver.cache_token());
    cache.insert(
        Cow::Borrowed("short.example"),
        53,
        vec!["192.0.2.5:53".parse().unwrap()].into(),
        started,
        token,
        Some(expires_at),
    );

    let before_expiry = expires_at - Duration::from_millis(1);
    assert!(
        cache
            .get("short.example", 53, before_expiry, token)
            .is_some()
    );
    assert!(cache.get("short.example", 53, expires_at, token).is_none());
}

#[tokio::test]
async fn flush_invalidates_configured_negative_address_cache() {
    let (dns_address, dns_task) =
        spawn_dns_answer_sequence(vec![None, Some([192, 0, 2, 44])]).await;
    let mut config = crate::runtime::dns::DnsConfig {
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    };
    config
        .domain_servers
        .insert("recovery.example".into(), vec![dns_address]);
    let resolver = DnsResolver::new(config);
    let mut cache = DirectAddressCache::default();

    let first = cache
        .resolve(
            Some(resolver.as_ref()),
            "recovery.example",
            53,
            DialOptions::default(),
        )
        .await
        .unwrap();
    assert!(first.is_empty());
    let still_cached = cache
        .resolve(
            Some(resolver.as_ref()),
            "recovery.example",
            53,
            DialOptions::default(),
        )
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&first, &still_cached));

    resolver.flush().await.expect("DNS flush succeeds");
    let recovered = cache
        .resolve(
            Some(resolver.as_ref()),
            "recovery.example",
            53,
            DialOptions::default(),
        )
        .await
        .unwrap();

    assert_eq!(&*recovered, &["192.0.2.44:53".parse().unwrap()]);
    assert_eq!(cache.entry_count, 1);
    dns_task.await.unwrap();
}

#[tokio::test]
async fn flush_replaces_configured_positive_without_ttl_extension() {
    let (dns_address, dns_task) =
        spawn_dns_answer_sequence(vec![Some([192, 0, 2, 10]), Some([192, 0, 2, 20])]).await;
    let mut config = crate::runtime::dns::DnsConfig {
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    };
    config
        .domain_servers
        .insert("moving.example".into(), vec![dns_address]);
    let resolver = DnsResolver::new(config);
    let mut cache = DirectAddressCache::default();

    let first = cache
        .resolve(
            Some(resolver.as_ref()),
            "moving.example",
            53,
            DialOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(&*first, &["192.0.2.10:53".parse().unwrap()]);
    let repeated = cache
        .resolve(
            Some(resolver.as_ref()),
            "moving.example",
            53,
            DialOptions::default(),
        )
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&first, &repeated));

    resolver.flush().await.expect("DNS flush succeeds");
    let second = cache
        .resolve(
            Some(resolver.as_ref()),
            "moving.example",
            53,
            DialOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(&*second, &["192.0.2.20:53".parse().unwrap()]);
    assert_eq!(cache.entry_count, 1);
    dns_task.await.unwrap();
}

#[tokio::test]
async fn configured_negative_cache_is_scoped_to_resolver_instance() {
    let unavailable = DnsResolver::new(crate::runtime::dns::DnsConfig {
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    });
    let mut replacement_config = crate::runtime::dns::DnsConfig {
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    };
    replacement_config.static_hosts.insert(
        "replacement.example".into(),
        vec!["192.0.2.55".parse().unwrap()],
    );
    let replacement = DnsResolver::new(replacement_config);
    let mut cache = DirectAddressCache::default();

    let missing = cache
        .resolve(
            Some(unavailable.as_ref()),
            "replacement.example",
            53,
            DialOptions::default(),
        )
        .await
        .unwrap();
    assert!(missing.is_empty());
    assert_eq!(cache.entry_count, 1);

    let resolved = cache
        .resolve(
            Some(replacement.as_ref()),
            "replacement.example",
            53,
            DialOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(&*resolved, &["192.0.2.55:53".parse().unwrap()]);
    assert!(cache.entries.is_empty());
}

#[tokio::test]
async fn wireguard_forwarded_direct_udp_retains_the_source_port_when_available() {
    for occupied in [false, true] {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let reservation = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let source_port = reservation.local_addr().unwrap().port();
        let reservation = occupied.then_some(reservation);
        let port = server.local_addr().unwrap().port();
        let engine = engine_from_profile("[Rule]\nFINAL,DIRECT\n");
        let resolved = engine
            .resolve_udp_leaf("DIRECT", "127.0.0.1")
            .await
            .unwrap();
        let (reply_tx, mut replies) = mpsc::channel(8);
        let session = open_udp_session(
            UdpReplySink::Channel(reply_tx),
            UdpSessionLog {
                peer: "mock-peer".into(),
                host: "127.0.0.1".into(),
                port,
                kind: "mock-udp-record",
                protocol: "UDP",
                process: Default::default(),
                client: None,
            },
            UdpSessionRoute {
                preferred_source_port: Some(source_port),
                engine: Arc::clone(&engine),
                resolver: DnsResolver::new(Default::default()),
                policy: "DIRECT".into(),
                group: "DIRECT".into(),
                rule: "FINAL".into(),
                rule_value: None,
                matched_sub_rules: Vec::new(),
                leaf_name: resolved.leaf_name,
                leaf: resolved.leaf,
                smart_group: None,
                smart_target_host: "127.0.0.1".into(),
                group_choices: resolved.group_choices,
                dns: crate::runtime::ControlConnectionDnsDecision {
                    mode: "literal".into(),
                    addresses: vec![],
                },
                pre_matching: false,
            },
            ConnectionLog::new(16),
            Duration::from_secs(5),
            DialOptions::default(),
            None,
        )
        .await
        .unwrap();
        session
            .try_send("127.0.0.1".into(), port, b"mock-ping".to_vec())
            .unwrap();
        let mut buffer = [0; 32];
        let (len, source) =
            tokio::time::timeout(Duration::from_secs(5), server.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&buffer[..len], b"mock-ping");
        assert_eq!(source.port() == source_port, !occupied);
        server.send_to(b"mock-pong", source).await.unwrap();
        let (_, _, payload) = tokio::time::timeout(Duration::from_secs(5), replies.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(payload, b"mock-pong");
        session.shutdown().await;
        drop(reservation);
    }
}

#[tokio::test]
async fn direct_session_does_not_fall_back_after_configured_dns_failure() {
    let trap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let trap_port = trap.local_addr().unwrap().port();
    let mut config = crate::runtime::dns::DnsConfig {
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    };
    config
        .static_hosts
        .insert("working.example".into(), vec!["127.0.0.1".parse().unwrap()]);
    let resolver = DnsResolver::new(config);
    let (reply_sender, _reply_receiver) = mpsc::channel(1);
    let (sender, receiver) = mpsc::channel(1);
    let session = tokio::spawn(session_direct(
        UdpReplySink::Channel(reply_sender),
        receiver,
        Duration::from_secs(1),
        DialOptions::default(),
        Some(resolver),
        crate::runtime::stats::RuntimeMetrics::new(),
        None,
    ));

    sender
        .send((
            "unresolved.example.test".into(),
            trap_port,
            b"must not leak".to_vec(),
        ))
        .await
        .unwrap();
    let mut buffer = [0u8; 64];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), trap.recv_from(&mut buffer))
            .await
            .is_err(),
        "configured DNS failure fell back to the system resolver"
    );

    sender
        .send((
            "working.example".into(),
            trap_port,
            b"session survives".to_vec(),
        ))
        .await
        .unwrap();
    let (length, _) = tokio::time::timeout(Duration::from_secs(1), trap.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..length], b"session survives");
    drop(sender);
    tokio::time::timeout(Duration::from_secs(1), session)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn direct_session_uses_configured_idle_timeout() {
    let (reply_sender, _reply_receiver) = mpsc::channel(1);
    let (_sender, receiver) = mpsc::channel(1);
    let started = tokio::time::Instant::now();

    tokio::time::timeout(
        Duration::from_secs(1),
        session_direct(
            UdpReplySink::Channel(reply_sender),
            receiver,
            Duration::from_millis(25),
            DialOptions::default(),
            None,
            crate::runtime::stats::RuntimeMetrics::new(),
            None,
        ),
    )
    .await
    .unwrap()
    .unwrap();

    assert!(started.elapsed() >= Duration::from_millis(25));
}

#[tokio::test(start_paused = true)]
async fn direct_session_idle_timeout_restarts_with_each_datagram() {
    let trap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = trap.local_addr().unwrap().port();
    let (reply_sender, _reply_receiver) = mpsc::channel(1);
    let (sender, receiver) = mpsc::channel(1);
    let session = tokio::spawn(session_direct(
        UdpReplySink::Channel(reply_sender),
        receiver,
        Duration::from_secs(10),
        DialOptions::default(),
        None,
        crate::runtime::stats::RuntimeMetrics::new(),
        None,
    ));

    // Three datagrams 6 s apart keep the session past one idle timeout.
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert!(!session.is_finished(), "session idled out despite traffic");
        sender
            .send(("127.0.0.1".into(), port, b"keepalive".to_vec()))
            .await
            .unwrap();
    }
    let last_datagram = tokio::time::Instant::now();
    session.await.unwrap().unwrap();
    assert!(last_datagram.elapsed() >= Duration::from_secs(10));
    drop(sender);
}

#[tokio::test]
async fn opening_session_queue_is_bounded_and_a_rerouted_open_is_dropped() {
    let key = test_session_key(1);
    let mut state = AssociationRuntimeState::default();
    let (finish, finished) = oneshot::channel::<UdpSessionHandle>();
    state.spawn_opening_for_test(key.clone(), "origin.test".into(), 53, vec![0], async move {
        Ok(finished.await.unwrap())
    });
    assert!(state.is_opening_for_test(&key));
    assert_eq!(state.opening_len_for_test(), 1);
    for index in 1..OPENING_QUEUE_MAX {
        state
            .queue_opening_for_test(&key, "origin.test".into(), 53, vec![index as u8])
            .unwrap();
    }
    assert!(
        state
            .queue_opening_for_test(&key, "origin.test".into(), 53, vec![0xff])
            .is_err()
    );

    // No cached route refers to the key any more, as after a route change.
    let (handle, dropped) = stuck_session_handle();
    assert!(finish.send(handle).is_ok());
    tokio::time::timeout(Duration::from_secs(2), state.step_opening_for_test())
        .await
        .unwrap();

    assert_eq!(state.session_count_for_test(), 0);
    assert!(!state.is_opening_for_test(&key));
    assert!(!state.has_background_work_for_test());
    tokio::time::timeout(Duration::from_secs(2), dropped)
        .await
        .expect("the rerouted session was not reaped")
        .unwrap();
    state.shutdown().await;
}

#[tokio::test]
async fn a_finished_open_sends_its_queued_packets_in_order() {
    let engine = engine_from_profile("");
    let route = cached_route_for_test(&engine, "DIRECT", "origin.test").await;
    let key = udp_session_key(addr(1, 40_000), &route);
    let mut state = AssociationRuntimeState::default();
    state.insert_cached_route_for_test("origin.test", 53, route);
    let (tx, mut packets) = mpsc::channel(4);
    state.spawn_opening_for_test(key.clone(), "origin.test".into(), 53, vec![1], async move {
        Ok(UdpSessionHandle::detached(tx))
    });
    for index in 2..=3 {
        state
            .queue_opening_for_test(&key, "origin.test".into(), 53, vec![index])
            .unwrap();
    }
    tokio::time::timeout(Duration::from_secs(2), state.step_opening_for_test())
        .await
        .unwrap();

    assert!(state.contains_session_for_test(&key));
    assert!(!state.is_opening_for_test(&key));
    for index in 1..=3 {
        assert_eq!(
            packets.try_recv().unwrap(),
            ("origin.test".to_string(), 53, vec![index])
        );
    }
}

#[tokio::test]
async fn slow_session_open_does_not_hold_other_association_traffic() {
    use tokio::io::AsyncReadExt;

    // The SOCKS5 policy dials its control connection through `Hop` while the
    // session opens. `Hop` takes the greeting and then stalls until released.
    let hop_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let hop_port = hop_listener.local_addr().unwrap().port();
    let (release, released) = oneshot::channel::<()>();
    let hop = tokio::spawn(async move {
        let (mut control, _) = hop_listener.accept().await.unwrap();
        let mut greeting = [0u8; 3];
        control.read_exact(&mut greeting).await.unwrap();
        let _ = released.await;
    });
    let (echo_addr, echo_task) = spawn_udp_echo().await;
    let echo_port = echo_addr.port();

    let harness = TestSnapshotHarness::load(
        "spike-socks-udp-open",
        &format!(
            "[Proxy]\nHop = socks5, 127.0.0.1, {hop_port}\n\
             Slow = socks5, 127.0.0.1, 9, udp-relay=true, underlying-proxy=Hop\n\
             [Rule]\nDOMAIN,slow.example.test,Slow\nFINAL,DIRECT\n"
        ),
    )
    .await;
    let conn_log = ConnectionLog::new(16);
    let ctx = harness.inbound_ctx(conn_log.http_capture(), Duration::from_secs(30));
    let association = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let association_addr = association.local_addr().unwrap();
    let client = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let (control, control_client) = tokio::io::duplex(64);
    let relay = tokio::spawn(run_socks5_udp_associate(
        control,
        client.local_addr().unwrap(),
        0,
        association,
        ctx,
        Arc::clone(&harness.snapshot.engine),
        Arc::clone(&conn_log),
    ));

    let exchange = |payload: &'static [u8]| {
        let client = &client;
        async move {
            client
                .send_to(
                    &encode_socks5_udp("127.0.0.1", echo_port, payload).unwrap(),
                    association_addr,
                )
                .await
                .unwrap();
            let mut reply = [0u8; 2048];
            let length = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut reply))
                .await
                .expect("the DIRECT session waited behind the opening session")
                .unwrap();
            let (host, port, echoed) = parse_socks5_udp(&reply[..length]).unwrap();
            assert_eq!(
                (host.as_str(), port, echoed),
                ("127.0.0.1", echo_port, payload)
            );
        }
    };
    client
        .send_to(
            &encode_socks5_udp("slow.example.test", 9, b"slow").unwrap(),
            association_addr,
        )
        .await
        .unwrap();
    exchange(b"direct-1").await;
    // A failed open leaves the association serving other sessions.
    release.send(()).unwrap();
    hop.await.unwrap();
    exchange(b"direct-2").await;

    drop(control_client);
    with_timeout(Duration::from_secs(2), relay)
        .await
        .unwrap()
        .unwrap();
    echo_task.abort();
    harness.finish().await;
}
