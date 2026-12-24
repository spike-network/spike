use super::*;

#[test]
fn hijack_true_binds_53() {
    let config = parse_hijack_config(Some("true"));
    assert_eq!(config.binds.len(), 1);
    assert_eq!(config.binds[0].port(), 53);
    assert!(config.rules[0].matches("8.8.8.8:53".parse().unwrap()));
    assert!(!config.rules[0].matches("8.8.8.8:853".parse().unwrap()));
}

#[test]
fn hijack_wildcard_and_exact_destinations_are_distinct() {
    let config = parse_hijack_config(Some("*:53,1.1.1.1:5353"));
    assert_eq!(config.binds.len(), 2);
    assert!(
        config
            .rules
            .iter()
            .any(|rule| rule.matches("9.9.9.9:53".parse().unwrap()))
    );
    assert!(
        config
            .rules
            .iter()
            .any(|rule| rule.matches("1.1.1.1:5353".parse().unwrap()))
    );
    assert!(
        !config
            .rules
            .iter()
            .any(|rule| rule.matches("9.9.9.9:5353".parse().unwrap()))
    );
}

#[test]
fn hijack_concurrency_slots_are_bounded_and_released() {
    let permits = Arc::new(Semaphore::new(1));
    let first = try_hijack_permit(&permits).unwrap();
    assert!(try_hijack_permit(&permits).is_none());
    drop(first);
    assert!(try_hijack_permit(&permits).is_some());
}

#[tokio::test]
async fn tcp_hijack_rejects_connections_at_the_limit_and_recovers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let permits = Arc::new(Semaphore::new(1));
    let mut config = test_dns_config();
    config.static_hosts.insert(
        "limit.test".into(),
        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))],
    );
    let resolver = DnsResolver::new(config);
    let server = tokio::spawn(run_hijack_tcp(
        listener,
        Arc::clone(&resolver),
        Arc::clone(&permits),
    ));

    let first = tokio::net::TcpStream::connect(address).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while permits.available_permits() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let mut overflow = tokio::net::TcpStream::connect(address).await.unwrap();
    let mut byte = [0u8; 1];
    let overflow_read = tokio::time::timeout(
        Duration::from_secs(1),
        AsyncReadExt::read(&mut overflow, &mut byte),
    )
    .await
    .expect("over-limit DNS connection remained open");
    assert!(
        matches!(overflow_read, Ok(0))
            || overflow_read.is_err_and(|error| {
                matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                )
            })
    );

    drop(first);
    tokio::time::timeout(Duration::from_secs(1), async {
        while permits.available_permits() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let mut recovered = tokio::net::TcpStream::connect(address).await.unwrap();
    let query = build_query("limit.test", 1).unwrap();
    recovered
        .write_all(&(query.len() as u16).to_be_bytes())
        .await
        .unwrap();
    recovered.write_all(&query).await.unwrap();
    let response_length = recovered.read_u16().await.unwrap() as usize;
    let mut response = vec![0u8; response_length];
    recovered.read_exact(&mut response).await.unwrap();
    assert_eq!(&response[response.len() - 4..], &[192, 0, 2, 9]);

    drop(recovered);
    server.abort();
    let _ = server.await;
}

#[test]
fn build_query_has_header() {
    let q = build_query("example.com", 1).unwrap();
    assert!(q.len() > 12);
    assert_eq!(&q[2..4], &0x0100u16.to_be_bytes());
}

fn large_static_resolver() -> Arc<DnsResolver> {
    let mut config = test_dns_config();
    config.static_hosts.insert(
        "large.test".into(),
        (1..=80)
            .map(|last| IpAddr::V4(Ipv4Addr::new(203, 0, 113, last)))
            .collect(),
    );
    DnsResolver::new(config)
}

#[tokio::test]
async fn udp_hijack_truncates_large_legacy_answers_but_honors_edns() {
    let resolver = large_static_resolver();
    let query = build_query("large.test", 1).unwrap();
    let truncated = answer_udp_query(&resolver, &query, MAX_UDP_DNS_PAYLOAD)
        .await
        .unwrap()
        .unwrap();
    assert!(truncated.len() <= 512);
    assert_ne!(u16::from_be_bytes([truncated[2], truncated[3]]) & 0x0200, 0);
    assert_eq!(u16::from_be_bytes([truncated[6], truncated[7]]), 0);

    let edns = add_edns(query, MAX_UDP_DNS_PAYLOAD as u16);
    let full = answer_udp_query(&resolver, &edns, MAX_UDP_DNS_PAYLOAD)
        .await
        .unwrap()
        .unwrap();
    assert!(full.len() > 512);
    assert_eq!(u16::from_be_bytes([full[2], full[3]]) & 0x0200, 0);
    assert_eq!(u16::from_be_bytes([full[6], full[7]]), 80);
}

#[tokio::test]
async fn tcp_hijack_frames_large_responses_and_reuses_connection() {
    let resolver = large_static_resolver();
    let (mut client, server) = tokio::io::duplex(8192);
    let task = tokio::spawn(async move { serve_hijack_tcp_stream(server, &resolver).await });
    let query = build_query("large.test", 1).unwrap();
    for _ in 0..2 {
        client
            .write_all(&(query.len() as u16).to_be_bytes())
            .await
            .unwrap();
        client.write_all(&query).await.unwrap();
        let length = client.read_u16().await.unwrap() as usize;
        let mut response = vec![0u8; length];
        client.read_exact(&mut response).await.unwrap();
        assert!(response.len() > 512);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 80);
    }
    client.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn plain_dns_retries_truncated_udp_response_over_tcp() {
    let (tcp, udp) = bind_tcp_udp_pair(IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
    let server = tcp.local_addr().unwrap();
    let upstream = tokio::spawn(async move {
        let mut udp_query = [0_u8; 512];
        let (length, peer) = udp.recv_from(&mut udp_query).await.unwrap();
        let udp_query = udp_query[..length].to_vec();
        let mut truncated = empty_response(&udp_query);
        let flags = u16::from_be_bytes([truncated[2], truncated[3]]) | 0x0200;
        truncated[2..4].copy_from_slice(&flags.to_be_bytes());
        udp.send_to(&truncated, peer).await.unwrap();

        let (mut stream, _) = tcp.accept().await.unwrap();
        let tcp_length = stream.read_u16().await.unwrap() as usize;
        let mut tcp_query = vec![0_u8; tcp_length];
        stream.read_exact(&mut tcp_query).await.unwrap();
        assert_eq!(tcp_query, udp_query);
        let response = a_response(&tcp_query, Ipv4Addr::new(203, 0, 113, 64));
        stream.write_u16(response.len() as u16).await.unwrap();
        stream.write_all(&response).await.unwrap();
    });

    assert_eq!(
        query_udp(server, "fallback.test", false, None)
            .await
            .unwrap()
            .ips,
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 64))]
    );
    upstream.await.unwrap();
}

#[tokio::test]
async fn plain_dns_retries_truncated_non_address_response_over_tcp() {
    let (tcp, udp) = bind_tcp_udp_pair(IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
    let server = tcp.local_addr().unwrap();
    let upstream = tokio::spawn(async move {
        let mut udp_query = [0_u8; 512];
        let (length, peer) = udp.recv_from(&mut udp_query).await.unwrap();
        let udp_query = udp_query[..length].to_vec();
        let mut truncated = empty_response(&udp_query);
        let flags = u16::from_be_bytes([truncated[2], truncated[3]]) | 0x0200;
        truncated[2..4].copy_from_slice(&flags.to_be_bytes());
        udp.send_to(&truncated, peer).await.unwrap();

        let (mut stream, _) = tcp.accept().await.unwrap();
        let tcp_length = stream.read_u16().await.unwrap() as usize;
        let mut tcp_query = vec![0_u8; tcp_length];
        stream.read_exact(&mut tcp_query).await.unwrap();
        assert_eq!(tcp_query, udp_query);
        let mut response = empty_response(&tcp_query);
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[
            0xc0, 0x0c, // question-name pointer
            0x00, 0x10, // TXT
            0x00, 0x01, // IN
            0x00, 0x00, 0x00, 0x3c, // 60s TTL
            0x00, 0x04, // RDLENGTH
            0x03, b'o', b'k', b'!',
        ]);
        stream.write_u16(response.len() as u16).await.unwrap();
        stream.write_all(&response).await.unwrap();
        response
    });

    let query = build_query("relay.test", 16).unwrap();
    let response = udp_exchange_message(server, &query, None).await.unwrap();
    assert_eq!(response, upstream.await.unwrap());
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
    assert_eq!(&response[response.len() - 4..], &[3, b'o', b'k', b'!']);
}

#[tokio::test]
async fn domain_server_overrides_normal_upstream_for_non_address_queries() {
    let domain = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let domain_address = domain.local_addr().unwrap();
    let domain_task = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        let (length, peer) = domain.recv_from(&mut query).await.unwrap();
        let response = txt_response(&query[..length], b"domain-server");
        domain.send_to(&response, peer).await.unwrap();
        response
    });
    let normal = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let normal_address = normal.local_addr().unwrap();
    let normal_task = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        tokio::time::timeout(Duration::from_millis(250), normal.recv_from(&mut query)).await
    });
    let resolver = DnsResolver::new(DnsConfig {
        domain_servers: HashMap::from([("example.test".into(), vec![domain_address])]),
        ..test_udp_config(vec![normal_address])
    });

    let query = build_query("child.example.test", 16).unwrap();
    let response = answer_query(&resolver, &query).await.unwrap().unwrap();
    assert_eq!(response, domain_task.await.unwrap());
    assert!(normal_task.await.unwrap().is_err());
}

#[tokio::test]
async fn address_query_transport_failure_returns_servfail() {
    let (upstream_address, server) = spawn_udp_dns_once(|query| {
        let mut response = empty_response(query);
        response[0] ^= 1;
        response
    })
    .await;
    let resolver = DnsResolver::new(test_udp_config(vec![upstream_address]));

    let query = build_query("transport-failure.example.test", 1).unwrap();
    let response = answer_query(&resolver, &query).await.unwrap().unwrap();
    assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0xf, 2);
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
    server.await.unwrap();
}

#[tokio::test]
async fn address_query_empty_upstream_answer_remains_nodata() {
    let (upstream_address, server) = spawn_udp_dns_once(empty_response).await;
    let resolver = DnsResolver::new(test_udp_config(vec![upstream_address]));

    let mut query = build_query("nodata.example.test", 1).unwrap();
    query[3] |= 0x10; // CD
    let response = answer_query(&resolver, &query).await.unwrap().unwrap();
    assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0xf, 0);
    let ttl = assert_negative_answer(&query, &response, 0, 0);
    assert!(ttl <= 300, "negative TTL {ttl} must stay bounded");
    server.await.unwrap();
}

#[tokio::test]
async fn encrypted_upstream_preserves_non_address_rcode_and_sections() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let length = stream.read_u16().await.unwrap() as usize;
        let mut query = vec![0; length];
        stream.read_exact(&mut query).await.unwrap();
        let mut response = empty_response(&query);
        response[3] = (response[3] & 0xf0) | 3;
        response[8..10].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[
            0xc0, 0x0c, // question-name pointer
            0x00, 0x02, // NS
            0x00, 0x01, // IN
            0x00, 0x00, 0x00, 0x3c, // 60s TTL
            0x00, 0x02, // compressed owner target
            0xc0, 0x0c,
        ]);
        stream.write_u16(response.len() as u16).await.unwrap();
        stream.write_all(&response).await.unwrap();
        response
    });
    let resolver = DnsResolver::new(test_encrypted_config(vec![EncryptedUpstream::Tcp {
        host: address.ip().to_string(),
        port: address.port(),
    }]));

    let query = build_query("missing.example.test", 15).unwrap();
    let response = answer_query(&resolver, &query).await.unwrap().unwrap();
    assert_eq!(response, server.await.unwrap());
    assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0xf, 3);
    assert_eq!(u16::from_be_bytes([response[8], response[9]]), 1);
}

#[test]
fn validates_dns_response_identity_and_question() {
    let query = build_query("example.com", 1).unwrap();
    let response = empty_response(&query);
    assert!(validate_dns_response(&query, &response).is_ok());

    let mut wrong_id = response.clone();
    wrong_id[0] ^= 1;
    assert!(validate_dns_response(&query, &wrong_id).is_err());

    let mut not_a_response = response.clone();
    not_a_response[2] &= 0x7f;
    assert!(validate_dns_response(&query, &not_a_response).is_err());

    let mut server_error = response.clone();
    server_error[3] = (server_error[3] & 0xf0) | 2;
    assert!(validate_dns_response(&query, &server_error).is_err());

    let mut wrong_question = empty_response(&build_query("attacker.example", 1).unwrap());
    wrong_question[0..2].copy_from_slice(&query[0..2]);
    assert!(validate_dns_response(&query, &wrong_question).is_err());

    let mut truncated = response;
    truncated[2] |= 0x02;
    assert!(validate_dns_response(&query, &truncated).is_err());
    assert!(validate_dns_response_message(&query, &truncated, true).unwrap());
}

#[test]
fn malformed_dns_answers_are_rejected() {
    let query = build_query("example.com", 1).unwrap();
    let mut response = empty_response(&query);
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[0xc0, 0x0c, 0, 1]);
    assert!(parse_answers(&response, 1).is_err());
}

#[test]
fn address_answers_use_the_record_set_minimum_ttl() {
    let query = build_query("ttl.example", 1).unwrap();
    let mut response = empty_response(&query);
    response[6..8].copy_from_slice(&2u16.to_be_bytes());
    append_a_answer(&mut response, Ipv4Addr::new(203, 0, 113, 10), 120);
    append_a_answer(&mut response, Ipv4Addr::new(203, 0, 113, 11), 15);

    let answer = parse_answers(&response, 1).unwrap();
    assert_eq!(answer.ips.len(), 2);
    assert_eq!(answer.ttl, Some(Duration::from_secs(15)));
}

#[tokio::test]
async fn stale_dns_cache_returns_immediately_and_refreshes_once() {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let queries = Arc::new(AtomicU64::new(0));
    let server_queries = Arc::clone(&queries);
    // The refresh stays unanswered until both stale reads have returned.
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut request = [0_u8; 512];
        let (length, peer) = upstream.recv_from(&mut request).await.unwrap();
        server_queries.fetch_add(1, Ordering::Relaxed);
        released.await.unwrap();
        let response = a_response_with_ttl(&request[..length], Ipv4Addr::new(203, 0, 113, 22), 30);
        upstream.send_to(&response, peer).await.unwrap();
    });
    let resolver = DnsResolver::new(test_udp_config(vec![upstream_address]));
    resolver.cache.write().await.insert(
        "stale.example".into(),
        CacheEntry {
            ips: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 21))],
            expires: Instant::now() - Duration::from_secs(1),
            has_upstream_ttl: true,
            server: None,
            last_access: AtomicU64::new(1),
        },
    );

    let (first, second) = tokio::join!(
        resolver.query_diagnostic("stale.example", 1, false),
        resolver.query_diagnostic("stale.example", 1, false),
    );
    for result in [first.unwrap(), second.unwrap()] {
        assert_eq!(result.source, "cache-stale");
        assert_eq!(
            result.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 21))]
        );
    }
    assert_eq!(resolver.metrics().await.refreshing_entries, 1);
    release.send(()).unwrap();
    server.await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if resolver.metrics().await.refresh_successes_total == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    assert_eq!(queries.load(Ordering::Relaxed), 1);
    let refreshed = resolver
        .query_diagnostic("stale.example", 1, false)
        .await
        .unwrap();
    assert_eq!(refreshed.source, "cache");
    assert_eq!(
        refreshed.addresses,
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 22))]
    );
    let metrics = resolver.metrics().await;
    assert_eq!(metrics.stale_cache_entries, 0);
    assert_eq!(metrics.refreshing_entries, 0);
    assert_eq!(metrics.refresh_successes_total, 1);
    assert_eq!(metrics.refresh_failures_total, 0);
    let dumped = resolver.dump_cache(10).await;
    assert_eq!(
        dumped[0].server.as_deref(),
        Some(upstream_address.to_string().as_str())
    );
}

#[tokio::test]
async fn failed_dns_refresh_retains_the_stale_answer() {
    let (upstream_address, server) = spawn_udp_dns_once(empty_response).await;
    let resolver = DnsResolver::new(DnsConfig {
        domain_servers: HashMap::from([("failed-refresh.example".into(), vec![upstream_address])]),
        encrypted_configured: true,
        ..test_dns_config()
    });
    let stale_address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 23));
    resolver.cache.write().await.insert(
        "failed-refresh.example".into(),
        CacheEntry {
            ips: vec![stale_address],
            expires: Instant::now() - Duration::from_secs(1),
            has_upstream_ttl: true,
            server: None,
            last_access: AtomicU64::new(1),
        },
    );

    let stale = resolver
        .query_diagnostic("failed-refresh.example", 1, false)
        .await
        .unwrap();
    assert_eq!(stale.addresses, vec![stale_address]);
    server.await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if resolver.metrics().await.refresh_failures_total == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let retained = resolver.cache.read().await;
    assert_eq!(
        retained.get("failed-refresh.example").unwrap().ips,
        vec![stale_address]
    );
    drop(retained);
    let metrics = resolver.metrics().await;
    assert_eq!(metrics.stale_cache_entries, 1);
    assert_eq!(metrics.refreshing_entries, 0);
    assert_eq!(metrics.refresh_successes_total, 0);
    assert_eq!(metrics.refresh_failures_total, 1);
}

#[test]
fn fake_ip_pool_is_bounded_and_recycles_expired_leases() {
    let now = Instant::now();
    let lease = Duration::from_secs(60);
    let mut pool = FakeIpPool::with_limits(2, lease);
    let first = pool
        .alloc_at("one.example", FakeIpFamily::Ipv4, now)
        .unwrap();
    let first_again = pool
        .alloc_at("one.example", FakeIpFamily::Ipv4, now)
        .unwrap();
    let second = pool
        .alloc_at("two.example", FakeIpFamily::Ipv4, now)
        .unwrap();

    assert!(matches!(first, FakeIpAllocation::New(_)));
    assert!(matches!(first_again, FakeIpAllocation::Existing(_)));
    assert_eq!(
        match first {
            FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
        },
        match first_again {
            FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
        }
    );
    assert_ne!(first, second);
    assert!(
        pool.alloc_at("three.example", FakeIpFamily::Ipv4, now)
            .is_none()
    );
    assert_eq!(pool.active_len(), 2);

    let later = now + lease + Duration::from_secs(1);
    let third = pool
        .alloc_at("three.example", FakeIpFamily::Ipv4, later)
        .unwrap();
    assert_eq!(pool.active_len(), 1);
    let third = match third {
        FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
    };
    let first = match first {
        FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
    };
    assert_eq!(pool.lookup_domain(third, later).unwrap(), "three.example");
    assert!(pool.lookup_domain(first, later).is_none());
}

#[test]
fn fake_ip_pool_reallocates_expired_same_name_lease() {
    let now = Instant::now();
    let lease = Duration::from_secs(60);
    let mut pool = FakeIpPool::with_limits(2, lease);
    let first = pool
        .alloc_at("same.example.test", FakeIpFamily::Ipv4, now)
        .unwrap();
    let first = match first {
        FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
    };

    let later = now + lease + Duration::from_secs(1);
    let second = pool
        .alloc_at("same.example.test", FakeIpFamily::Ipv4, later)
        .unwrap();
    assert!(matches!(second, FakeIpAllocation::New(_)));
    let second = match second {
        FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
    };

    assert_ne!(first, second);
    assert!(pool.lookup_domain(first, later).is_none());
    assert_eq!(pool.lookup_domain(second, later), Some("same.example.test"));
    assert_eq!(pool.active_len(), 1);
    assert_eq!(pool.by_ip_len(), 1);
    assert_eq!(pool.expires_len(), 1);
}

#[test]
fn fake_ip_pool_keeps_independent_ipv4_and_ipv6_leases() {
    let now = Instant::now();
    let mut pool = FakeIpPool::with_limits(4, Duration::from_secs(60));
    let ipv4 = match pool
        .alloc_at("dual.example", FakeIpFamily::Ipv4, now)
        .unwrap()
    {
        FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
    };
    let ipv6 = match pool
        .alloc_at("dual.example", FakeIpFamily::Ipv6, now)
        .unwrap()
    {
        FakeIpAllocation::Existing(ip) | FakeIpAllocation::New(ip) => ip,
    };
    assert_eq!(ipv4, "198.18.1.1".parse::<IpAddr>().unwrap());
    assert_eq!(ipv6, "fd00:6152::2".parse::<IpAddr>().unwrap());
    assert_eq!(pool.lookup_domain(ipv4, now), Some("dual.example"));
    assert_eq!(pool.lookup_domain(ipv6, now), Some("dual.example"));
    assert_eq!(pool.active_len(), 2);
}

#[test]
fn fake_ip_pool_restores_legacy_lease_without_reusing_reserved_range() {
    let now = Instant::now();
    let mut pool = FakeIpPool::with_limits(4, Duration::from_secs(60));
    let legacy = "198.18.0.2".parse::<IpAddr>().unwrap();
    let loopback_test = "198.18.0.201".parse::<IpAddr>().unwrap();
    pool.restore(
        vec![
            PersistedFakeIpLease {
                name: "legacy.example.test".into(),
                address: legacy,
                expires_at_unix: 160,
                retired: false,
            },
            PersistedFakeIpLease {
                name: "reserved.example.test".into(),
                address: loopback_test,
                expires_at_unix: 160,
                retired: false,
            },
        ],
        now,
        100,
    );
    assert_eq!(pool.lookup_domain(legacy, now), Some("legacy.example.test"));
    // The TUN loopback test address is never handed back to a domain.
    assert_eq!(pool.lookup_domain(loopback_test, now), None);

    let allocated = pool
        .alloc_at("fresh.example.test", FakeIpFamily::Ipv4, now)
        .unwrap();
    assert_eq!(
        allocated,
        FakeIpAllocation::New("198.18.1.1".parse().unwrap())
    );
}

#[tokio::test]
async fn fake_ip_answers_are_stable_per_query_family() {
    let resolver = DnsResolver::new(DnsConfig {
        ipv6: true,
        fake_ip_enabled: true,
        ..test_dns_config()
    });
    let ipv4 = resolver.resolve_for_client("dual.example", 1).await;
    let ipv6 = resolver.resolve_for_client("dual.example", 28).await;
    assert_eq!(ipv4, vec!["198.18.1.1".parse::<IpAddr>().unwrap()]);
    assert_eq!(ipv6, vec!["fd00:6152::2".parse::<IpAddr>().unwrap()]);
    assert_eq!(resolver.resolve_for_client("dual.example", 1).await, ipv4);
    assert_eq!(resolver.resolve_for_client("dual.example", 28).await, ipv6);
}

#[tokio::test]
async fn fake_ip_responder_limits_answers_to_client_transport_family() {
    let resolver = DnsResolver::new(DnsConfig {
        ipv6: true,
        fake_ip_enabled: true,
        ..test_dns_config()
    });

    let a_query = build_query("family.example.test", 1).unwrap();
    let a_over_ipv6 = answer_query_for_family(&resolver, &a_query, Some(FakeIpFamily::Ipv6))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u16::from_be_bytes([a_over_ipv6[6], a_over_ipv6[7]]), 0);

    let a_over_ipv4 = answer_query_for_family(&resolver, &a_query, Some(FakeIpFamily::Ipv4))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u16::from_be_bytes([a_over_ipv4[6], a_over_ipv4[7]]), 1);
    let answer_offset = parse_dns_question(&a_over_ipv4).unwrap().end;
    assert_eq!(
        u32::from_be_bytes(
            a_over_ipv4[answer_offset + 6..answer_offset + 10]
                .try_into()
                .unwrap()
        ),
        30
    );

    let aaaa_query = build_query("family.example.test", 28).unwrap();
    let aaaa_over_ipv4 = answer_query_for_family(&resolver, &aaaa_query, Some(FakeIpFamily::Ipv4))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        u16::from_be_bytes([aaaa_over_ipv4[6], aaaa_over_ipv4[7]]),
        0
    );

    let aaaa_over_ipv6 = answer_query_for_family(&resolver, &aaaa_query, Some(FakeIpFamily::Ipv6))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        u16::from_be_bytes([aaaa_over_ipv6[6], aaaa_over_ipv6[7]]),
        1
    );
}

#[test]
fn dns_cache_evicts_least_recently_used_entries() {
    let now = Instant::now();
    let mut cache = HashMap::new();
    for (name, seconds, access) in [("one", 10, 1), ("two", 20, 2)] {
        insert_cache_entry(
            &mut cache,
            name.to_string(),
            CacheEntry {
                ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                expires: now + Duration::from_secs(seconds),
                has_upstream_ttl: true,
                server: None,
                last_access: AtomicU64::new(access),
            },
            2,
        );
    }
    for access in 3..100 {
        cache["one"].last_access.store(access, Ordering::Relaxed);
    }
    insert_cache_entry(
        &mut cache,
        "three".into(),
        CacheEntry {
            ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            expires: now + Duration::from_secs(30),
            has_upstream_ttl: true,
            server: None,
            last_access: AtomicU64::new(100),
        },
        2,
    );
    assert_eq!(cache.len(), 2);
    assert!(cache.contains_key("one"));
    assert!(!cache.contains_key("two"));
    assert!(cache.contains_key("three"));
}

#[tokio::test]
async fn diagnostic_reports_static_host_then_cache_without_upstream_details() {
    let mut config = test_dns_config();
    config
        .static_hosts
        .insert("cached.test".into(), vec!["203.0.113.7".parse().unwrap()]);
    config.servers.push("192.0.2.53:53".parse().unwrap());
    let resolver = DnsResolver::new(config);

    let first = resolver
        .query_diagnostic("CACHED.TEST.", 1, false)
        .await
        .unwrap();
    assert_eq!(first.name, "cached.test");
    assert_eq!(first.source, "static-host");
    assert!(!first.cached);
    assert_eq!(first.server, None);
    assert_eq!(
        first.addresses,
        vec!["203.0.113.7".parse::<IpAddr>().unwrap()]
    );
    assert!(
        first
            .steps
            .iter()
            .any(|step| step.stage == "static-host" && step.status == "hit")
    );
    let serialized_steps = serde_json::to_string(&first.steps).unwrap();
    assert!(!serialized_steps.contains("192.0.2.53"));

    let second = resolver
        .query_diagnostic("cached.test", 1, false)
        .await
        .unwrap();
    assert_eq!(second.source, "cache");
    assert!(second.cached);
    assert_eq!(second.server, None);
    assert!(second.cache_ttl_secs.is_some());
    assert!(
        second
            .steps
            .iter()
            .any(|step| step.stage == "cache" && step.status == "hit")
    );
}

#[tokio::test]
async fn diagnostic_reports_remaining_cache_lifetime() {
    let resolver = DnsResolver::new(test_dns_config());
    resolver.cache.write().await.insert(
        "ttl.test".into(),
        CacheEntry {
            ips: vec!["203.0.113.10".parse().unwrap()],
            expires: Instant::now() + Duration::from_secs(42),
            has_upstream_ttl: true,
            server: None,
            last_access: AtomicU64::new(1),
        },
    );

    let query = resolver
        .query_diagnostic("ttl.test", 1, false)
        .await
        .unwrap();
    assert!(query.cached);
    assert!(matches!(query.cache_ttl_secs, Some(40..=42)));
}

#[tokio::test]
async fn flush_clears_dns_cache_and_fake_ip_mappings() {
    let resolver = DnsResolver::new(DnsConfig {
        fake_ip_enabled: true,
        ..test_dns_config()
    });
    resolver.cache.write().await.insert(
        "fake.test".into(),
        CacheEntry {
            ips: vec!["203.0.113.8".parse().unwrap()],
            expires: Instant::now() + DEFAULT_TTL,
            has_upstream_ttl: false,
            server: None,
            last_access: AtomicU64::new(1),
        },
    );

    let query = resolver
        .query_diagnostic("fake.test", 1, true)
        .await
        .unwrap();
    assert_eq!(query.source, "fake-ip");
    assert_eq!(
        query.addresses,
        vec!["198.18.1.1".parse::<IpAddr>().unwrap()]
    );
    let fake = query.addresses[0];
    assert_eq!(
        resolver.fake_ip_domain(fake).await.as_deref(),
        Some("fake.test")
    );

    let flushed = resolver.flush().await.expect("flush succeeds");
    assert_eq!(flushed.cache_entries_removed, 1);
    assert_eq!(flushed.fake_ip_entries_removed, 1);
    assert!(resolver.fake_ip_domain(fake).await.is_none());
    assert!(resolver.cache.read().await.is_empty());

    let aaaa = resolver
        .query_diagnostic("fake.test", 28, true)
        .await
        .unwrap();
    assert!(aaaa.addresses.is_empty());
    assert_eq!(aaaa.steps[0].stage, "fake-ip");
    assert_eq!(aaaa.steps[0].status, "aaaa-suppressed");
}

#[tokio::test]
async fn network_change_clears_real_cache_but_preserves_fake_ip_leases() {
    let resolver = DnsResolver::new(DnsConfig {
        fake_ip_enabled: true,
        ..test_dns_config()
    });
    resolver.cache.write().await.insert(
        "cached.example.test".into(),
        CacheEntry {
            ips: vec!["203.0.113.1".parse().unwrap()],
            expires: Instant::now() + Duration::from_secs(60),
            has_upstream_ttl: true,
            server: None,
            last_access: AtomicU64::new(1),
        },
    );
    let fake = resolver
        .allocate_fake_ip("fake.example.test", FakeIpFamily::Ipv4)
        .await
        .unwrap();
    let removed = resolver.invalidate_network_state().await;

    assert_eq!(removed, 1);
    assert!(resolver.cache.read().await.is_empty());
    assert_eq!(
        resolver.fake_ip_domain(fake).await.as_deref(),
        Some("fake.example.test")
    );
}

#[tokio::test]
async fn fake_ip_answer_defers_upstream_until_real_resolution_is_needed() {
    let queries = Arc::new(AtomicU64::new(0));
    let server_queries = Arc::clone(&queries);
    let (upstream_address, server) = spawn_udp_dns_once(move |request| {
        server_queries.fetch_add(1, Ordering::Relaxed);
        a_response(request, Ipv4Addr::new(203, 0, 113, 41))
    })
    .await;
    let resolver = DnsResolver::new(DnsConfig {
        fake_ip_enabled: true,
        ..test_udp_config(vec![upstream_address])
    });

    let fake = resolver.resolve_for_client("deferred.example", 1).await;
    assert_eq!(fake, vec!["198.18.1.1".parse::<IpAddr>().unwrap()]);
    assert_eq!(queries.load(Ordering::Relaxed), 0);
    assert!(resolver.cache.read().await.is_empty());
    assert_eq!(
        resolver.fake_ip_domain(fake[0]).await.as_deref(),
        Some("deferred.example")
    );

    let real = resolver.resolve("deferred.example").await;
    assert_eq!(real, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 41))]);
    assert_eq!(queries.load(Ordering::Relaxed), 1);
    server.await.unwrap();
}

#[tokio::test]
async fn fake_ip_mapping_survives_resolver_restart_and_flush_retires_addresses() {
    let root = std::env::temp_dir().join(format!(
        "spike-fake-ip-resolver-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let profile = root.join("profile.conf");
    let state_root = root.join("state");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let store = FakeIpStore::open(&profile, &state_root).await;
    let config = DnsConfig {
        ipv6: true,
        fake_ip_enabled: true,
        ..test_dns_config()
    };
    let first =
        DnsResolver::new_inner_persistent(config.clone(), None, Arc::clone(&store), None).await;
    let allocated = first.resolve_for_client("persisted.example", 1).await;
    let allocated_ipv6 = first.resolve_for_client("persisted.example", 28).await;
    assert_eq!(allocated.len(), 1);
    assert_eq!(allocated_ipv6.len(), 1);
    drop(first);

    let restored = DnsResolver::new_inner_persistent(config, None, Arc::clone(&store), None).await;
    assert_eq!(
        restored.resolve_for_client("persisted.example", 1).await,
        allocated
    );
    assert_eq!(
        restored.resolve_for_client("persisted.example", 28).await,
        allocated_ipv6
    );
    assert_eq!(
        restored.fake_ip_domain(allocated[0]).await.as_deref(),
        Some("persisted.example")
    );
    assert_eq!(
        restored
            .flush()
            .await
            .expect("flush succeeds")
            .fake_ip_entries_removed,
        2
    );
    let reservations = store.snapshot().await;
    assert_eq!(reservations.len(), 2);
    assert!(
        reservations
            .iter()
            .all(|lease| lease.retired && lease.name.is_empty())
    );
    assert_eq!(restored.fake_ip_domain(allocated[0]).await, None);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn fake_ip_flush_reports_persistent_state_removal_failure() {
    let root = std::env::temp_dir().join(format!(
        "spike-fake-ip-flush-failure-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let profile = root.join("profile.conf");
    let state_root = root.join("state");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let store = FakeIpStore::open(&profile, &state_root).await;
    std::fs::create_dir_all(store.path().parent().unwrap()).unwrap();
    std::fs::create_dir(store.path()).unwrap();
    let resolver = DnsResolver::new_inner_persistent(
        DnsConfig {
            fake_ip_enabled: true,
            ..test_dns_config()
        },
        None,
        Arc::clone(&store),
        None,
    )
    .await;

    let error = match resolver.flush().await {
        Ok(_) => panic!("persistent removal failure must be visible"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("clear persisted fake-IP state"));

    drop(resolver);
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn corrupt_fake_ip_state_is_discarded_safely() {
    let root = std::env::temp_dir().join(format!(
        "spike-fake-ip-corrupt-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let profile = root.join("profile.conf");
    let state_root = root.join("state");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let store = FakeIpStore::open(&profile, &state_root).await;
    std::fs::create_dir_all(store.path().parent().unwrap()).unwrap();
    std::fs::write(store.path(), b"corrupt").unwrap();
    let store = FakeIpStore::open(&profile, &state_root).await;

    let resolver = DnsResolver::new_inner_persistent(
        DnsConfig {
            fake_ip_enabled: true,
            ..test_dns_config()
        },
        None,
        store,
        None,
    )
    .await;
    assert_eq!(resolver.metrics().await.fake_ip_entries, 0);
    assert_eq!(
        resolver.resolve_for_client("fresh.example", 1).await.len(),
        1
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn fake_ip_diagnostic_reports_deferred_resolution() {
    let resolver = DnsResolver::new(DnsConfig {
        encrypted_configured: true,
        fake_ip_enabled: true,
        ..test_dns_config()
    });

    let query = resolver
        .query_diagnostic("deferred.example", 1, true)
        .await
        .unwrap();
    assert_eq!(query.source, "fake-ip");
    assert_eq!(query.addresses, ["198.18.1.1".parse::<IpAddr>().unwrap()]);
    assert_eq!(query.steps.len(), 1);
    assert_eq!(query.steps[0].stage, "fake-ip");
    assert_eq!(query.steps[0].status, "allocated-deferred");
    assert!(resolver.cache.read().await.is_empty());
}

#[tokio::test]
async fn concurrent_same_name_misses_share_one_upstream_flight() {
    let dns = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let dns_address = dns.local_addr().unwrap();
    let counter = Arc::new(AtomicU64::new(0));
    let server_counter = Arc::clone(&counter);
    let (query_seen, seen) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut query_seen = Some(query_seen);
        let mut released = Some(released);
        let mut query = [0u8; 512];
        loop {
            let Ok((length, peer)) = dns.recv_from(&mut query).await else {
                break;
            };
            server_counter.fetch_add(1, Ordering::Relaxed);
            // Hold the first flight open until every concurrent resolver
            // has joined it.
            if let (Some(seen), Some(released)) = (query_seen.take(), released.take()) {
                let _ = seen.send(());
                let _ = released.await;
            }
            let response = a_response(&query[..length], Ipv4Addr::new(203, 0, 113, 9));
            dns.send_to(&response, peer).await.unwrap();
        }
    });
    let mut config = test_dns_config();
    config
        .domain_servers
        .insert("shared.test".into(), vec![dns_address]);
    let resolver = DnsResolver::new(config);
    let leader = tokio::spawn({
        let resolver = Arc::clone(&resolver);
        async move { resolver.resolve("shared.test").await }
    });
    tokio::time::timeout(Duration::from_secs(3), seen)
        .await
        .expect("the leader reaches the upstream")
        .unwrap();
    let mut joiners = Vec::new();
    for _ in 0..7 {
        let mut joiner = Box::pin(resolver.resolve("shared.test"));
        assert!(futures_util::poll!(joiner.as_mut()).is_pending());
        joiners.push(joiner);
    }
    release.send(()).unwrap();
    let expected = vec!["203.0.113.9".parse::<IpAddr>().unwrap()];
    assert_eq!(leader.await.unwrap(), expected);
    for joiner in joiners {
        assert_eq!(joiner.await, expected);
    }
    assert_eq!(counter.load(Ordering::Relaxed), 1);
    drop(resolver);
    server.abort();
}

#[tokio::test]
async fn cancelled_singleflight_leader_frees_its_inflight_entry() {
    // Socket stays open but nothing answers: the flight hangs until the
    // caller gives up.
    let dns = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let dns_address = dns.local_addr().unwrap();
    let mut config = test_dns_config();
    config
        .domain_servers
        .insert("leak.test".into(), vec![dns_address]);
    let resolver = DnsResolver::new(config);

    let mut query = Box::pin(resolver.resolve("leak.test"));
    assert!(
        futures_util::poll!(query.as_mut()).is_pending(),
        "the silent upstream must keep the flight in progress"
    );
    assert!(resolver.inflight.lock().await.contains_key("leak.test"));
    drop(query);
    // The drop guard cleans up asynchronously; a later query must be
    // able to start a fresh flight instead of joining a dead one.
    tokio::time::timeout(Duration::from_secs(1), async {
        while !resolver.inflight.lock().await.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the cancelled leader frees its in-flight entry");
    drop(resolver);
    drop(dns);
}

#[tokio::test]
async fn closed_singleflight_joiner_retries_under_flight_limit() {
    let resolver = DnsResolver::new(test_dns_config());
    let (sender, receiver) = tokio::sync::watch::channel(None);
    resolver.inflight.lock().await.insert(
        "closed-flight.test".into(),
        InflightEntry {
            slot: receiver,
            id: 11,
        },
    );
    drop(sender);

    let permits = Arc::clone(&resolver.inflight_permits)
        .acquire_many_owned(MAX_DISTINCT_UPSTREAM_FLIGHTS as u32)
        .await
        .unwrap();
    let mut joiner = Box::pin(resolver.resolve_singleflight("closed-flight.test"));
    assert!(
        futures_util::poll!(joiner.as_mut()).is_pending(),
        "a joiner recovering from a closed flight must reacquire a permit"
    );
    assert!(resolver.inflight.lock().await.is_empty());

    drop(permits);
    let (_, joined) = tokio::time::timeout(Duration::from_secs(1), joiner)
        .await
        .expect("recovered flight should finish after admission");
    assert!(!joined);
}

// Cleanups run on spawned tasks; a paused clock only advances once they
// have all settled, so each sleep below waits for exactly that.
#[tokio::test(start_paused = true)]
async fn stale_singleflight_cleanup_does_not_remove_a_successor_entry() {
    let resolver = DnsResolver::new(test_dns_config());
    // A successor flight has already taken over the entry (id 7).
    let (sender, receiver) = tokio::sync::watch::channel(None);
    resolver.inflight.lock().await.insert(
        "successor.test".into(),
        InflightEntry {
            slot: receiver,
            id: 7,
        },
    );
    // A late cleanup from the replaced flight (id 6) must leave it alone.
    drop(InflightCleanup {
        inflight: Arc::clone(&resolver.inflight),
        host: "successor.test".into(),
        id: 6,
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        resolver
            .inflight
            .lock()
            .await
            .get("successor.test")
            .map(|entry| entry.id),
        Some(7),
        "a stale cleanup must not evict the successor flight"
    );
    // The successor's own cleanup still removes it.
    drop(InflightCleanup {
        inflight: Arc::clone(&resolver.inflight),
        host: "successor.test".into(),
        id: 7,
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(resolver.inflight.lock().await.is_empty());
    drop(sender);
}

#[tokio::test]
async fn query_started_before_flush_cannot_repopulate_real_ip_cache() {
    let dns = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let dns_address = dns.local_addr().unwrap();
    let (query_seen_tx, query_seen_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut query = [0u8; 512];
        let (length, peer) = dns.recv_from(&mut query).await.unwrap();
        query_seen_tx.send(()).unwrap();
        release_rx.await.unwrap();
        let response = a_response(&query[..length], Ipv4Addr::new(192, 0, 2, 77));
        dns.send_to(&response, peer).await.unwrap();
    });
    let mut config = DnsConfig {
        encrypted_configured: true,
        ..test_dns_config()
    };
    config
        .domain_servers
        .insert("racing.test".into(), vec![dns_address]);
    let resolver = DnsResolver::new(config);
    let old_token = resolver.cache_token();
    let querying = {
        let resolver = Arc::clone(&resolver);
        tokio::spawn(async move { resolver.resolve("racing.test").await })
    };

    query_seen_rx.await.unwrap();
    resolver.flush().await.expect("flush succeeds");
    assert_ne!(resolver.cache_token(), old_token);
    release_tx.send(()).unwrap();
    assert_eq!(
        querying.await.unwrap(),
        vec!["192.0.2.77".parse::<IpAddr>().unwrap()]
    );
    assert!(resolver.cache.read().await.is_empty());
    server.await.unwrap();
}
