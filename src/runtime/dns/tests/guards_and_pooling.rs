use super::*;

#[test]
fn diagnostic_query_name_validation_is_bounded_and_single_line() {
    assert_eq!(
        validate_query_name(" Example.COM. ").unwrap(),
        "example.com"
    );
    assert_eq!(validate_query_name("[2001:db8::1]").unwrap(), "2001:db8::1");
    for invalid in [
        "",
        ".",
        "bad/name.test",
        "bad\nname.test",
        "-bad.test",
        "bad-.test",
    ] {
        assert!(
            validate_query_name(invalid).is_err(),
            "accepted {invalid:?}"
        );
    }
    assert!(validate_query_name(&format!("{}.test", "a".repeat(64))).is_err());
    assert!(validate_query_name(&format!("{}.test", "a".repeat(250))).is_err());
}

#[test]
fn special_system_hostnames_preserve_absolute_name_boundaries() {
    for host in ["printer", "service.local", "service.local."] {
        assert!(
            uses_system_hostname_resolver(host),
            "expected system resolution for {host:?}"
        );
    }
    for host in [
        "printer.",
        "service.example.test",
        "192.0.2.1",
        "2001:db8::1",
    ] {
        assert!(
            !uses_system_hostname_resolver(host),
            "unexpected system-only resolution for {host:?}"
        );
    }
}

#[tokio::test]
async fn simple_hostname_uses_system_resolver_before_explicit_upstream() {
    let trap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = DnsResolver::new(DnsConfig {
        fake_ip_enabled: true,
        ..test_udp_config(vec![trap.local_addr().unwrap()])
    });

    let addresses = tokio::time::timeout(
        Duration::from_secs(2),
        resolver.resolve_for_client("localhost", 1),
    )
    .await
    .unwrap();
    assert!(addresses.iter().any(IpAddr::is_loopback));

    let mut query = [0_u8; 512];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), trap.recv_from(&mut query))
            .await
            .is_err(),
        "simple hostname leaked to the explicit upstream"
    );
}

#[tokio::test]
async fn trailing_dot_suppresses_simple_hostname_system_resolution() {
    let (address, server) = spawn_udp_dns_once(|query| {
        assert_eq!(parse_dns_question(query).unwrap().name, "single-label");
        a_response(query, Ipv4Addr::new(203, 0, 113, 61))
    })
    .await;
    let resolver = DnsResolver::new(test_udp_config(vec![address]));

    assert_eq!(
        resolver.resolve("single-label.").await,
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 61))]
    );
    server.await.unwrap();
}

#[tokio::test]
async fn dual_stack_query_returns_partial_answer_after_family_grace() {
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        query_address_families(
            async {
                Ok(AddressAnswer {
                    ips: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 62))],
                    ttl: Some(Duration::from_secs(60)),
                    server: None,
                    nxdomain: false,
                })
            },
            std::future::pending::<Result<AddressAnswer>>(),
        ),
    )
    .await
    .expect("a successful family must not wait for the full query timeout")
    .unwrap();

    assert_eq!(result.ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 62))]);
    assert_eq!(result.ttl, Some(Duration::from_secs(60)));
}

#[tokio::test(start_paused = true)]
async fn dual_stack_query_keeps_success_when_other_family_fails() {
    let result = query_address_families(async { Err(anyhow::anyhow!("A lookup failed")) }, async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        Ok(AddressAnswer {
            ips: vec![IpAddr::V6("2001:db8::62".parse().unwrap())],
            ttl: Some(Duration::from_secs(30)),
            server: None,
            nxdomain: false,
        })
    })
    .await
    .unwrap();

    assert_eq!(result.ips, vec!["2001:db8::62".parse::<IpAddr>().unwrap()]);
}

#[tokio::test]
async fn hijack_non_address_failure_returns_servfail() {
    let resolver = DnsResolver::new(DnsConfig {
        encrypted_configured: true,
        ..Default::default()
    });
    let query = build_query("example.com", 15).unwrap();
    let response = answer_query(&resolver, &query).await.unwrap().unwrap();
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
    assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0xf, 2);
}

#[tokio::test]
async fn dns_guards_block_svcb_and_application_dns_canary_without_upstream() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        tokio::time::timeout(Duration::from_millis(250), upstream.recv_from(&mut query)).await
    });
    let resolver = DnsResolver::new(DnsConfig {
        fake_ip_enabled: true,
        ..test_udp_config(vec![upstream_address])
    });

    let svcb = build_query("service.example.test", 65).unwrap();
    let svcb_response = answer_query(&resolver, &svcb).await.unwrap().unwrap();
    assert_eq!(
        u16::from_be_bytes([svcb_response[2], svcb_response[3]]) & 0xf,
        4
    );
    assert_eq!(&svcb_response[6..12], &[0; 6]);

    for qtype in [1, 28, 65] {
        let canary = build_query("USE-APPLICATION-DNS.NET.", qtype).unwrap();
        let canary_response = answer_query(&resolver, &canary).await.unwrap().unwrap();
        assert_negative_answer(&canary, &canary_response, 3, 60);
    }
    assert!(upstream_task.await.unwrap().is_err());
}

#[tokio::test]
async fn allow_dns_svcb_relays_type_65_response() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        let (length, peer) = upstream.recv_from(&mut query).await.unwrap();
        let query = &query[..length];
        let mut response = empty_response(query);
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[
            0xc0, 0x0c, // question-name pointer
            0x00, 0x41, // HTTPS / type 65
            0x00, 0x01, // IN
            0x00, 0x00, 0x00, 0x3c, // 60s TTL
            0x00, 0x03, // priority + root target
            0x00, 0x01, 0x00,
        ]);
        upstream.send_to(&response, peer).await.unwrap();
        response
    });
    let resolver = DnsResolver::new(DnsConfig {
        fake_ip_enabled: true,
        allow_svcb: true,
        ..test_udp_config(vec![upstream_address])
    });

    let query = build_query("service.example.test", 65).unwrap();
    let response = answer_query(&resolver, &query).await.unwrap().unwrap();
    assert_eq!(response, server.await.unwrap());
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
}

#[tokio::test]
async fn dns_pre_matching_distinguishes_reject_drop_and_no_drop() {
    let rules = "[Rule]\nDOMAIN,no-record.example.test,REJECT,pre-matching\nDOMAIN,drop.example.test,REJECT-DROP,pre-matching\nDOMAIN,sink.example.test,REJECT-NO-DROP,pre-matching\nFINAL,DIRECT\n";
    let resolver = outbound_resolver(
        DnsConfig {
            fake_ip_enabled: true,
            ..test_dns_config()
        },
        rules,
        None,
    )
    .await;

    let no_record = build_query("no-record.example.test", 1).unwrap();
    let response = answer_query(&resolver, &no_record).await.unwrap().unwrap();
    assert_negative_answer(&no_record, &response, 0, 60);

    let dropped = build_query("drop.example.test", 1).unwrap();
    assert!(answer_query(&resolver, &dropped).await.unwrap().is_none());

    let sink = build_query("sink.example.test", 1).unwrap();
    let response = answer_query(&resolver, &sink).await.unwrap().unwrap();
    assert_eq!(&response[response.len() - 4..], &[198, 18, 0, 244]);
    assert_eq!(resolver.fake.read().await.active_len(), 0);

    let sink_txt = build_query("sink.example.test", 16).unwrap();
    let response = answer_query(&resolver, &sink_txt).await.unwrap().unwrap();
    assert_negative_answer(&sink_txt, &response, 0, 60);
}

#[tokio::test]
async fn dns_pre_matching_receives_client_address_metadata() {
    let rules = "[Rule]\n\
                     AND,((DOMAIN,source.example.test),(SRC-IP,192.0.2.0/24)),REJECT,pre-matching\n\
                     AND,((DOMAIN,port.example.test),(SRC-PORT,53000)),REJECT,pre-matching\n\
                     FINAL,DIRECT\n";
    let resolver = outbound_resolver(
        DnsConfig {
            fake_ip_enabled: true,
            ..test_dns_config()
        },
        rules,
        None,
    )
    .await;

    let source_query = build_query("source.example.test", 1).unwrap();
    let response = answer_udp_query_for_client(
        &resolver,
        &source_query,
        MAX_UDP_DNS_PAYLOAD,
        "192.0.2.55:5353".parse().unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);

    let allowed = answer_udp_query_for_client(
        &resolver,
        &source_query,
        MAX_UDP_DNS_PAYLOAD,
        "198.51.100.55:5353".parse().unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(u16::from_be_bytes([allowed[6], allowed[7]]), 1);

    let port_query = build_query("port.example.test", 1).unwrap();
    let response = answer_udp_query_for_client(
        &resolver,
        &port_query,
        MAX_UDP_DNS_PAYLOAD,
        "198.51.100.55:53000".parse().unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
}

#[tokio::test]
async fn dns_reject_storm_upgrades_to_silent_drop_but_no_drop_does_not() {
    let rules = "[Rule]\nDOMAIN,storm.example.test,REJECT,pre-matching\nDOMAIN,retry.example.test,REJECT-NO-DROP,pre-matching\nFINAL,DIRECT\n";
    let resolver = outbound_resolver(DnsConfig::default(), rules, None).await;

    let storm = build_query("storm.example.test", 1).unwrap();
    for _ in 0..49 {
        assert!(answer_query(&resolver, &storm).await.unwrap().is_some());
    }
    assert!(answer_query(&resolver, &storm).await.unwrap().is_none());

    let retry = build_query("retry.example.test", 1).unwrap();
    for _ in 0..100 {
        let response = answer_query(&resolver, &retry).await.unwrap().unwrap();
        assert_eq!(&response[response.len() - 4..], &[198, 18, 0, 244]);
    }
}

#[tokio::test]
async fn redir_host_answers_restore_real_targets_per_client() {
    let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 17));
    let client = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 10), 53000));
    let other_client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));
    let resolver = DnsResolver::new(DnsConfig {
        static_hosts: HashMap::from([("redir.example.test".into(), vec![address])]),
        ..test_dns_config()
    });
    let request = build_query("redir.example.test", 1).unwrap();
    let response =
        answer_query_for_client(&resolver, &request, Some(FakeIpFamily::Ipv4), Some(client))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(&response[response.len() - 4..], &[203, 0, 113, 17]);

    let target = resolver.transparent_target(client.ip(), address).await;
    assert_eq!(target.host, "redir.example.test");
    assert_eq!(target.ip, Some(address));
    let unrelated = resolver.transparent_target(other_client, address).await;
    assert_eq!(unrelated.host, address.to_string());
    assert_eq!(resolver.metrics().await.real_ip_mappings, 1);
    assert_eq!(resolver.flush().await.unwrap().real_ip_mappings_removed, 1);
}

#[test]
fn real_ip_domain_map_expires_and_evicts_oldest_entries() {
    let now = Instant::now();
    let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20));
    let mut mappings = RealIpDomainMap::default();
    let first = IpAddr::V6(Ipv6Addr::from(1_u128));
    mappings.remember(client, "first.example.test", &[first], now);
    assert_eq!(
        mappings.lookup(client, first, now).as_deref(),
        Some("first.example.test")
    );
    assert!(
        mappings
            .lookup(client, first, now + REAL_IP_MAPPING_TTL)
            .is_none()
    );

    for index in 1..=MAX_REAL_IP_MAPPINGS + 1 {
        mappings.remember(
            client,
            "bounded.example.test",
            &[IpAddr::V6(Ipv6Addr::from(index as u128))],
            now,
        );
    }
    assert_eq!(mappings.len(now), MAX_REAL_IP_MAPPINGS);
    assert!(
        mappings
            .lookup(client, IpAddr::V6(Ipv6Addr::from(1_u128)), now)
            .is_none()
    );
}

#[test]
fn always_real_ip_respected() {
    let p = parse_str(
        "[General]\nalways-real-ip = *.local, example.com\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let g = crate::runtime::general::GeneralSettings::from_profile(&p);
    let cfg = DnsConfig::from_general(&p, &g);
    let dns = DnsResolver::new(cfg);
    assert!(dns.must_real_ip("foo.local", 0));
    assert!(dns.must_real_ip("example.com", 443));
    assert!(!dns.must_real_ip("google.com", 443));

    let all = parse_str(
        "[General]\nhijack-dns = *:53\nalways-real-ip = *\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let general = crate::runtime::general::GeneralSettings::from_profile(&all);
    let config = DnsConfig::from_general(&all, &general);
    assert_eq!(config.enhanced_mode(), "redir-host");
    assert!(!config.fake_ip_enabled);
}

#[test]
fn domain_server_suffix_match() {
    let mut map = HashMap::new();
    map.insert(
        "corp.internal".into(),
        vec!["10.0.0.53:53".parse().unwrap()],
    );
    let s = domain_servers_for(&map, "app.svc.corp.internal").unwrap();
    assert_eq!(s[0].ip(), "10.0.0.53".parse::<IpAddr>().unwrap());
    assert!(domain_servers_for(&map, "example.com").is_none());
}

#[test]
fn from_general_wires_encrypted_and_hijack() {
    let p = parse_str(
        "[General]\n\
             encrypted-dns-server = https://dns.example/dns-query, tls://1.1.1.1\n\
             encrypted-dns-skip-cert-verification = true\n\
             always-real-ip = *.lan\n\
             hijack-dns = 127.0.0.1:5353\n\
             dns-server = 8.8.8.8\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let g = crate::runtime::general::GeneralSettings::from_profile(&p);
    assert!(g.encrypted_dns_skip_cert_verify);
    let cfg = DnsConfig::from_general(&p, &g);
    assert_eq!(cfg.encrypted.len(), 2);
    assert!(cfg.encrypted_configured);
    assert!(cfg.skip_cert_verify);
    assert_eq!(cfg.hijack_binds.len(), 1);
    assert_eq!(cfg.hijack_binds[0].port(), 5353);
    assert!(cfg.fake_ip_enabled);
    assert!(cfg.always_real_ip.matches("a.lan", 0));
}

#[tokio::test]
async fn failed_server_tcp_rejects_mismatched_question_and_servfail() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut case = 0usize;
        let (address, server) = spawn_tcp_dns_n(2, move |query| {
            let reply = if case == 0 {
                // Case 1: matching transaction ID, valid A record, but wrong question name.
                let spoofed_query = build_query("spoofed.example.test", 1).unwrap();
                let mut wrong_question = a_response(&spoofed_query, Ipv4Addr::new(203, 0, 113, 41));
                wrong_question[0..2].copy_from_slice(&query[0..2]);
                wrong_question
            } else {
                // Case 2: RCODE 2 (SERVFAIL) carrying a forged A record.
                let mut servfail_with_ip = a_response(query, Ipv4Addr::new(203, 0, 113, 42));
                servfail_with_ip[3] = (servfail_with_ip[3] & 0xf0) | 2;
                servfail_with_ip
            };
            case += 1;
            reply
        })
        .await;
        let port = address.port();

        let resolver = DnsResolver::new(DnsConfig {
            failed_servers: vec![DnsFallbackUpstream::Tcp {
                host: "127.0.0.1".into(),
                port,
            }],
            ..test_dns_config()
        });

        let first_query = build_query("target-a.example.test", 1).unwrap();
        let first_response = answer_query(&resolver, &first_query)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            u16::from_be_bytes([first_response[2], first_response[3]]) & 0xf,
            2,
            "mismatched question on TCP fallback must be rejected as SERVFAIL"
        );
        assert_eq!(
            u16::from_be_bytes([first_response[6], first_response[7]]),
            0
        );

        let second_query = build_query("target-b.example.test", 1).unwrap();
        let second_response = answer_query(&resolver, &second_query)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            u16::from_be_bytes([second_response[2], second_response[3]]) & 0xf,
            2,
            "SERVFAIL with forged A record on TCP fallback must be rejected"
        );
        assert_eq!(
            u16::from_be_bytes([second_response[6], second_response[7]]),
            0
        );

        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn nxdomain_returns_rcode3_without_falling_through_to_fallback_servers() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (primary_address, primary_task) = spawn_udp_dns_n(2, |query| {
            let mut response = empty_response(query);
            response[3] = (response[3] & 0xf0) | 3; // NXDOMAIN
            response
        })
        .await;

        let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback_address = fallback.local_addr().unwrap();
        let fallback_task = tokio::spawn(async move {
            let mut buffer = [0_u8; 512];
            tokio::time::timeout(Duration::from_millis(200), fallback.recv_from(&mut buffer)).await
        });

        let resolver = DnsResolver::new(DnsConfig {
            failed_servers: vec![DnsFallbackUpstream::Udp(fallback_address)],
            ..test_udp_config(vec![primary_address])
        });

        let query = build_query("missing.example.test", 1).unwrap();
        let response = answer_query(&resolver, &query).await.unwrap().unwrap();
        assert_negative_answer(&query, &response, 3, 60);

        let diagnostic = resolver
            .query_diagnostic("missing-diag.example.test", 1, false)
            .await
            .unwrap();
        assert!(diagnostic.addresses.is_empty());
        assert!(
            diagnostic
                .steps
                .iter()
                .any(|step| step.stage == "plain" && step.status == "nxdomain"),
            "steps: {:?}",
            diagnostic.steps
        );
        assert!(
            diagnostic
                .steps
                .iter()
                .any(|step| step.stage == "failed-server" && step.status == "skipped"),
            "steps: {:?}",
            diagnostic.steps
        );

        primary_task.await.unwrap();
        assert!(
            fallback_task.await.unwrap().is_err(),
            "authoritative NXDOMAIN must not fall through to failed-server"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn servfail_refused_and_formerr_remain_failures_unlike_nxdomain() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // SERVFAIL on primary falls through to fallback server.
        let (primary_address, primary_task) = spawn_udp_dns_once(|query| {
            let mut response = empty_response(query);
            response[3] = (response[3] & 0xf0) | 2; // SERVFAIL
            response
        })
        .await;
        let (fallback_address, fallback_task) =
            spawn_udp_dns_once(|query| a_response(query, Ipv4Addr::new(198, 51, 100, 7))).await;
        let resolver = DnsResolver::new(DnsConfig {
            failed_servers: vec![DnsFallbackUpstream::Udp(fallback_address)],
            ..test_udp_config(vec![primary_address])
        });
        assert_eq!(
            resolver.resolve("fallback-on-servfail.example.test").await,
            vec![IpAddr::from([198, 51, 100, 7])]
        );
        primary_task.await.unwrap();
        fallback_task.await.unwrap();

        // REFUSED (5) and FORMERR (1) without fallback emit SERVFAIL (2).
        for rcode in [1u8, 5u8] {
            let (server_address, task) = spawn_udp_dns_once(move |query| {
                let mut response = empty_response(query);
                response[3] = (response[3] & 0xf0) | rcode;
                response
            })
            .await;
            let resolver = DnsResolver::new(test_udp_config(vec![server_address]));
            let query = build_query("error-rcode.example.test", 1).unwrap();
            let response = answer_query(&resolver, &query).await.unwrap().unwrap();
            assert_eq!(
                u16::from_be_bytes([response[2], response[3]]) & 0xf,
                2,
                "upstream rcode {rcode} must surface as SERVFAIL"
            );
            task.await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn doq_cancelled_in_flight_query_keeps_pooled_quic_session() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let endpoint = encrypted_quic_test_endpoint("mock-doq.example.test", b"doq");
        let port = endpoint.local_addr().unwrap().port();
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_connections = Arc::clone(&connections);
        let cancelled_started = Arc::new(tokio::sync::Notify::new());
        let server_notify = Arc::clone(&cancelled_started);
        let server = tokio::spawn(async move {
            let incoming = endpoint.accept().await.expect("DoQ client did not connect");
            server_connections.fetch_add(1, Ordering::SeqCst);
            let connection = incoming.await.expect("DoQ handshake failed");
            let mut served = Vec::new();
            let mut held_streams = Vec::new();
            while served.len() < 3 {
                let (mut send, mut receive) = connection.accept_bi().await.unwrap();
                let length = receive.read_u16().await.unwrap() as usize;
                let mut query = vec![0; length];
                receive.read_exact(&mut query).await.unwrap();
                let name = parse_dns_question(&query).unwrap().name;
                served.push(name.clone());
                if name == "slow-cancel.example.test" {
                    server_notify.notify_one();
                    // Hold stream open while continuing to serve later queries on this session.
                    held_streams.push((send, receive));
                    continue;
                }
                let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 54));
                send.write_all(&(response.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                send.write_all(&response).await.unwrap();
                send.finish().unwrap();
                let _ = send.stopped().await;
            }
            (served, endpoint, connection, held_streams)
        });

        let upstream = EncryptedUpstream::Doq {
            host: "mock-doq.example.test".into(),
            port,
        };
        let resolver = DnsResolver::new(DnsConfig {
            skip_cert_verify: true,
            static_hosts: loopback_static_host("mock-doq.example.test"),
            ..test_encrypted_config(vec![upstream.clone()])
        });

        let warm = build_query("warm.example.test", 1).unwrap();
        let answer = resolver
            .exchange_validated(&upstream, &warm, 1)
            .await
            .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 54])]);

        // Start a second query and drop it mid-flight (like family grace timeout).
        let slow = build_query("slow-cancel.example.test", 1).unwrap();
        {
            let slow_fut = resolver.exchange_validated(&upstream, &slow, 1);
            tokio::pin!(slow_fut);
            tokio::select! {
                _ = &mut slow_fut => panic!("slow query should not complete before cancellation"),
                _ = cancelled_started.notified() => {}
            }
        }

        // Next query must reuse the same pooled QUIC connection.
        let reuse = build_query("after-cancel.example.test", 1).unwrap();
        let answer = resolver
            .exchange_validated(&upstream, &reuse, 1)
            .await
            .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 54])]);

        let (served, _endpoint, _connection, _held) = server.await.unwrap();
        assert_eq!(connections.load(Ordering::SeqCst), 1);
        assert_eq!(
            served,
            [
                "warm.example.test",
                "slow-cancel.example.test",
                "after-cancel.example.test"
            ]
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn doh3_cancel_and_http_error_keep_pooled_quic_session() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let endpoint = encrypted_quic_test_endpoint("mock-doh3.example.test", b"h3");
        let port = endpoint.local_addr().unwrap().port();
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_connections = Arc::clone(&connections);
        let cancelled_started = Arc::new(tokio::sync::Notify::new());
        let server_notify = Arc::clone(&cancelled_started);
        let server = tokio::spawn(async move {
            let incoming = endpoint
                .accept()
                .await
                .expect("DoH3 client did not connect");
            server_connections.fetch_add(1, Ordering::SeqCst);
            let connection = incoming.await.expect("DoH3 handshake failed");
            let connection_guard = connection.clone();
            let mut h3 = h3::server::Connection::new(h3_quinn::Connection::new(connection))
                .await
                .unwrap();
            let mut served = Vec::new();
            let mut held_streams = Vec::new();
            while served.len() < 4 {
                let resolver = h3.accept().await.unwrap().expect("missing DoH3 request");
                let (_request, mut stream) = resolver.resolve_request().await.unwrap();
                let mut query = Vec::new();
                while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                    while chunk.has_remaining() {
                        let bytes = chunk.chunk();
                        query.extend_from_slice(bytes);
                        let length = bytes.len();
                        chunk.advance(length);
                    }
                }
                let name = parse_dns_question(&query).unwrap().name;
                served.push(name.clone());
                if name == "http-error.example.test" {
                    stream
                        .send_response(
                            http::Response::builder()
                                .status(http::StatusCode::INTERNAL_SERVER_ERROR)
                                .body(())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    stream.finish().await.unwrap();
                } else if name == "slow-cancel.example.test" {
                    server_notify.notify_one();
                    held_streams.push(stream);
                } else {
                    let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 55));
                    stream
                        .send_response(
                            http::Response::builder()
                                .status(http::StatusCode::OK)
                                .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                                .body(())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    stream.send_data(Bytes::from(response)).await.unwrap();
                    stream.finish().await.unwrap();
                }
            }
            (served, endpoint, connection_guard, h3, held_streams)
        });

        let upstream = EncryptedUpstream::Doh3 {
            url: format!("h3://mock-doh3.example.test:{port}/dns-query"),
        };
        let resolver = DnsResolver::new(DnsConfig {
            skip_cert_verify: true,
            static_hosts: loopback_static_host("mock-doh3.example.test"),
            ..test_encrypted_config(vec![upstream.clone()])
        });

        let warm = build_query("warm.example.test", 1).unwrap();
        let answer = resolver
            .exchange_validated(&upstream, &warm, 1)
            .await
            .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 55])]);

        // HTTP 500 must fail the query without evicting or redialing the H3 session.
        let err_query = build_query("http-error.example.test", 1).unwrap();
        let error = resolver
            .exchange_validated(&upstream, &err_query, 1)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("500"), "{error:#}");

        // Cancelling an in-flight DoH3 query must also keep the pooled session intact.
        let slow = build_query("slow-cancel.example.test", 1).unwrap();
        {
            let slow_fut = resolver.exchange_validated(&upstream, &slow, 1);
            tokio::pin!(slow_fut);
            tokio::select! {
                _ = &mut slow_fut => panic!("slow DoH3 query should not complete before cancellation"),
                _ = cancelled_started.notified() => {}
            }
        }

        let reuse = build_query("after-cancel.example.test", 1).unwrap();
        let answer = resolver
            .exchange_validated(&upstream, &reuse, 1)
            .await
            .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 55])]);

        let (served, _endpoint, _connection, _h3, _held) = server.await.unwrap();
        assert_eq!(connections.load(Ordering::SeqCst), 1);
        assert_eq!(
            served,
            [
                "warm.example.test",
                "http-error.example.test",
                "slow-cancel.example.test",
                "after-cancel.example.test",
            ]
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn outbound_doh_h2_releases_dial_lock_before_query_rtt() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // Both concurrent queries must reach the single H2 connection before either finishes.
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let server_barrier = Arc::clone(&barrier);
        let (port, server) = spawn_doh_h2_server("mock-doh-h2.example.test", move |query| {
            let barrier = Arc::clone(&server_barrier);
            async move {
                barrier.wait().await;
                a_response(&query, Ipv4Addr::new(198, 51, 100, 31))
            }
        })
        .await;

        let url = format!("https://mock-doh-h2.example.test:{port}/dns-query");
        let upstream = EncryptedUpstream::Doh { url };
        let resolver = outbound_resolver(
            DnsConfig {
                follow_outbound: true,
                skip_cert_verify: true,
                static_hosts: loopback_static_host("mock-doh-h2.example.test"),
                ..test_encrypted_config(vec![upstream.clone()])
            },
            "[Rule]\nPROTOCOL,DOH,DIRECT\nFINAL,REJECT\n",
            None,
        )
        .await;

        let q1 = build_query("first-h2.example.test", 1).unwrap();
        let q2 = build_query("second-h2.example.test", 1).unwrap();
        let (r1, r2) = tokio::join!(
            resolver.exchange_validated(&upstream, &q1, 1),
            resolver.exchange_validated(&upstream, &q2, 1),
        );
        assert_eq!(r1.unwrap().ips, vec![IpAddr::from([198, 51, 100, 31])]);
        assert_eq!(r2.unwrap().ips, vec![IpAddr::from([198, 51, 100, 31])]);

        drop(resolver);
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn outbound_doh_h1_releases_dial_lock_for_concurrent_queries() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Both concurrent HTTP/1.1 queries must arrive before either response is sent.
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let server_barrier = Arc::clone(&barrier);
        let server = tokio::spawn(async move {
            let mut conn_tasks = Vec::new();
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let barrier = Arc::clone(&server_barrier);
                conn_tasks.push(tokio::spawn(async move {
                    let service = hyper::service::service_fn(
                        move |request: hyper::Request<hyper::body::Incoming>| {
                            let barrier = Arc::clone(&barrier);
                            async move {
                                let query = request.into_body().collect().await.unwrap().to_bytes();
                                barrier.wait().await;
                                let response = a_response(&query, Ipv4Addr::new(198, 51, 100, 32));
                                Ok::<_, std::convert::Infallible>(doh_dns_response(response))
                            }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                }));
            }
            for task in conn_tasks {
                task.await.unwrap();
            }
        });

        let url = format!("http://mock-doh-h1.example.test:{port}/dns-query");
        let upstream = EncryptedUpstream::Doh { url };
        let resolver = outbound_resolver(
            DnsConfig {
                follow_outbound: true,
                static_hosts: loopback_static_host("mock-doh-h1.example.test"),
                ..test_encrypted_config(vec![upstream.clone()])
            },
            "[Rule]\nPROTOCOL,DOH,DIRECT\nFINAL,REJECT\n",
            None,
        )
        .await;

        let q1 = build_query("first-h1.example.test", 1).unwrap();
        let q2 = build_query("second-h1.example.test", 1).unwrap();
        let (r1, r2) = tokio::join!(
            resolver.exchange_validated(&upstream, &q1, 1),
            resolver.exchange_validated(&upstream, &q2, 1),
        );
        assert_eq!(r1.unwrap().ips, vec![IpAddr::from([198, 51, 100, 32])]);
        assert_eq!(r2.unwrap().ips, vec![IpAddr::from([198, 51, 100, 32])]);

        drop(resolver);
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pooled_tcp_and_dot_drop_mismatched_response_streams_and_reconnect() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // 1. Direct PlainTcpPool: pooled conn returns wrong ID on second query -> dropped & redialed.
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_listener.local_addr().unwrap().port();
        let tcp_server = tokio::spawn(async move {
            let (mut conn1, _) = tcp_listener.accept().await.unwrap();
            let q1 = read_dot_query(&mut conn1).await;
            let r1 = a_response(&q1, Ipv4Addr::new(198, 51, 100, 40));
            conn1.write_u16(r1.len() as u16).await.unwrap();
            conn1.write_all(&r1).await.unwrap();
            conn1.flush().await.unwrap();

            let q2_bad = read_dot_query(&mut conn1).await;
            let mut mismatched = a_response(&q2_bad, Ipv4Addr::new(198, 51, 100, 99));
            mismatched[0] ^= 0xff;
            conn1.write_u16(mismatched.len() as u16).await.unwrap();
            conn1.write_all(&mismatched).await.unwrap();
            conn1.flush().await.unwrap();

            let (mut conn2, _) = tcp_listener.accept().await.unwrap();
            let q2_retry = read_dot_query(&mut conn2).await;
            let r2 = a_response(&q2_retry, Ipv4Addr::new(198, 51, 100, 41));
            conn2.write_u16(r2.len() as u16).await.unwrap();
            conn2.write_all(&r2).await.unwrap();
            conn2.flush().await.unwrap();
        });

        let tcp_upstream = EncryptedUpstream::Tcp {
            host: "127.0.0.1".into(),
            port: tcp_port,
        };
        let resolver = DnsResolver::new(test_encrypted_config(vec![tcp_upstream.clone()]));
        let q1 = build_query("tcp-warm.example.test", 1).unwrap();
        assert_eq!(
            resolver
                .exchange_validated(&tcp_upstream, &q1, 1)
                .await
                .unwrap()
                .ips,
            vec![IpAddr::from([198, 51, 100, 40])]
        );
        let q2 = build_query("tcp-mismatch.example.test", 1).unwrap();
        assert_eq!(
            resolver
                .exchange_validated(&tcp_upstream, &q2, 1)
                .await
                .unwrap()
                .ips,
            vec![IpAddr::from([198, 51, 100, 41])]
        );
        tcp_server.await.unwrap();

        // 2. Direct DotPool: pooled conn returns wrong ID on second query -> dropped & redialed;
        //    fresh conn returning short frame is rejected and never pooled.
        let dot_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dot_address = dot_listener.local_addr().unwrap();
        let acceptor = dot_test_acceptor();
        let dot_server = tokio::spawn(async move {
            let (stream1, _) = dot_listener.accept().await.unwrap();
            let mut tls1 = acceptor.accept(stream1).await.unwrap();
            let q1 = read_dot_query(&mut tls1).await;
            write_dot_response(&mut tls1, &q1).await;

            let q2 = read_dot_query(&mut tls1).await;
            let mut mismatched = a_response(&q2, Ipv4Addr::new(198, 51, 100, 99));
            mismatched[1] ^= 0xff;
            tls1.write_u16(mismatched.len() as u16).await.unwrap();
            tls1.write_all(&mismatched).await.unwrap();
            tls1.flush().await.unwrap();

            let (stream2, _) = dot_listener.accept().await.unwrap();
            let mut tls2 = acceptor.accept(stream2).await.unwrap();
            let q2_retry = read_dot_query(&mut tls2).await;
            write_dot_response(&mut tls2, &q2_retry).await;

            // Fresh connection returning a truncated (<12 byte) frame must not be pooled.
            let (stream3, _) = dot_listener.accept().await.unwrap();
            let mut tls3 = acceptor.accept(stream3).await.unwrap();
            let _q3 = read_dot_query(&mut tls3).await;
            tls3.write_u16(4).await.unwrap();
            tls3.write_all(&[0, 0, 0, 0]).await.unwrap();
            tls3.flush().await.unwrap();
        });

        let pool = DotPool::default();
        let dot_q1 = build_query("dot-warm.example.test", 1).unwrap();
        let dot_r1 = query_dot(&pool, dot_address, "dot.test", &dot_q1, true)
            .await
            .unwrap();
        validate_dns_response(&dot_q1, &dot_r1).unwrap();

        let dot_q2 = build_query("dot-mismatch.example.test", 1).unwrap();
        let dot_r2 = query_dot(&pool, dot_address, "dot.test", &dot_q2, true)
            .await
            .unwrap();
        validate_dns_response(&dot_q2, &dot_r2).unwrap();

        let fresh_pool = DotPool::default();
        let dot_q3 = build_query("dot-short.example.test", 1).unwrap();
        assert!(
            query_dot(&fresh_pool, dot_address, "dot.test", &dot_q3, true)
                .await
                .is_err()
        );
        assert!(
            fresh_pool
                .take(&(dot_address, "dot.test".to_string(), true))
                .is_none(),
            "short/mismatched fresh DoT stream must not enter pool"
        );
        dot_server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn quic_candidates_stagger_past_blackholed_ipv6_to_reachable_ipv4() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // Deterministic stagger unit check: unreachable IPv6 pending forever must not starve IPv4.
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let v4: IpAddr = "198.51.100.1".parse().unwrap();
        let started = Instant::now();
        let chosen = race_quic_candidates(
            &[v6, v4],
            Duration::from_millis(50),
            Duration::from_secs(2),
            |address| async move {
                if address.is_ipv6() {
                    std::future::pending::<Result<IpAddr>>().await
                } else {
                    Ok(address)
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(chosen, v4);
        assert!(started.elapsed() < Duration::from_secs(1));

        // All-pending candidates must still fail within the per-candidate bound.
        let bounded = race_quic_candidates(
            &[v6, v4],
            Duration::from_millis(20),
            Duration::from_millis(80),
            |_address| std::future::pending::<Result<IpAddr>>(),
        )
        .await;
        assert!(bounded.is_err());

        // End-to-end DoQ connect with a silent loopback IPv6 blackhole + working IPv4 server.
        let doq_endpoint = encrypted_quic_test_endpoint("mock-doq-stagger.example.test", b"doq");
        let doq_port = doq_endpoint.local_addr().unwrap().port();
        if let Ok(_blackhole_v6) =
            UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), doq_port)).await
        {
            let server = tokio::spawn(serve_doq_queries(doq_endpoint, 1));
            let session = connect_doq_direct(
                "mock-doq-stagger.example.test",
                doq_port,
                true,
                ResolvedAddresses::resolved([
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                ]),
                None,
            )
            .await
            .unwrap();
            let query = build_query("stagger-doq.example.test", 1).unwrap();
            let response = doq_exchange(&session.connection, &query).await.unwrap();
            validate_dns_response(&query, &response).unwrap();
            assert_eq!(server.await.unwrap(), ["stagger-doq.example.test"]);
        }

        // End-to-end DoH3 connect with a silent loopback IPv6 blackhole + working IPv4 server.
        let doh3_endpoint = encrypted_quic_test_endpoint("mock-doh3-stagger.example.test", b"h3");
        let doh3_port = doh3_endpoint.local_addr().unwrap().port();
        if let Ok(_blackhole_v6) =
            UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), doh3_port)).await
        {
            let server = tokio::spawn(serve_doh3_queries(doh3_endpoint, 1));
            let session = connect_doh3_direct(
                "mock-doh3-stagger.example.test",
                doh3_port,
                true,
                ResolvedAddresses::resolved([
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                ]),
                None,
            )
            .await
            .unwrap();
            let url = parse_doh3_url(&format!(
                "h3://mock-doh3-stagger.example.test:{doh3_port}/dns-query"
            ))
            .unwrap();
            let query = build_query("stagger-doh3.example.test", 1).unwrap();
            let response = doh3_exchange(&session.sender, &url, &query)
                .await
                .map_err(|error| match error {
                    Doh3ExchangeError::Application(err) | Doh3ExchangeError::Transport(err) => err,
                })
                .unwrap();
            validate_dns_response(&query, &response).unwrap();
            let (names, _ep, _conn, _h3) = server.await.unwrap();
            assert_eq!(names, ["stagger-doh3.example.test"]);
        }
    })
    .await
    .unwrap();
}

#[test]
fn dns_quic_transport_config_sets_liveness_bounds() {
    assert_eq!(DNS_QUIC_MAX_IDLE_TIMEOUT, Duration::from_secs(15));
    assert_eq!(DNS_QUIC_KEEP_ALIVE_INTERVAL, Duration::from_secs(5));
    assert_eq!(POOLED_QUIC_DNS_REUSE_TIMEOUT, Duration::from_millis(1500));
    let _config = dns_quic_transport_config();
}

#[tokio::test]
async fn doq_blackholed_pooled_session_evicts_and_redials_while_cancel_keeps_session() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let endpoint = encrypted_quic_test_endpoint("mock-doq-blackhole.example.test", b"doq");
        let port = endpoint.local_addr().unwrap().port();
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_connections = Arc::clone(&connections);
        let cancelled_started = Arc::new(tokio::sync::Notify::new());
        let server_notify = Arc::clone(&cancelled_started);

        let server = tokio::spawn(async move {
            let incoming1 = endpoint.accept().await.expect("first DoQ client");
            server_connections.fetch_add(1, Ordering::SeqCst);
            let conn1 = incoming1.await.expect("first DoQ handshake");
            let mut held_streams = Vec::new();
            // Serve warm, hold cancelled, serve still-pooled, then blackhole blackholed.
            loop {
                let (mut send, mut receive) = conn1.accept_bi().await.unwrap();
                let length = receive.read_u16().await.unwrap() as usize;
                let mut query = vec![0; length];
                receive.read_exact(&mut query).await.unwrap();
                let name = parse_dns_question(&query).unwrap().name;
                if name == "cancelled.example.test" {
                    server_notify.notify_one();
                    held_streams.push((send, receive));
                    continue;
                }
                if name == "blackholed.example.test" {
                    // Simulate NAT-blackholed session: never respond on conn1.
                    held_streams.push((send, receive));
                    break;
                }
                let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 54));
                send.write_all(&(response.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                send.write_all(&response).await.unwrap();
                send.finish().unwrap();
                let _ = send.stopped().await;
            }

            // Fresh redialed connection serves the retried query immediately.
            let incoming2 = endpoint.accept().await.expect("second DoQ client");
            server_connections.fetch_add(1, Ordering::SeqCst);
            let conn2 = incoming2.await.expect("second DoQ handshake");
            let (mut send, mut receive) = conn2.accept_bi().await.unwrap();
            let length = receive.read_u16().await.unwrap() as usize;
            let mut query = vec![0; length];
            receive.read_exact(&mut query).await.unwrap();
            let retried_name = parse_dns_question(&query).unwrap().name;
            let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 64));
            send.write_all(&(response.len() as u16).to_be_bytes())
                .await
                .unwrap();
            send.write_all(&response).await.unwrap();
            send.finish().unwrap();
            let _ = send.stopped().await;
            (retried_name, endpoint, conn1, conn2, held_streams)
        });

        let upstream = EncryptedUpstream::Doq {
            host: "mock-doq-blackhole.example.test".into(),
            port,
        };
        let resolver = DnsResolver::new(DnsConfig {
            skip_cert_verify: true,
            static_hosts: loopback_static_host("mock-doq-blackhole.example.test"),
            ..test_encrypted_config(vec![upstream.clone()])
        });

        // 1. Warm the pool.
        let warm = build_query("warm.example.test", 1).unwrap();
        let answer = resolver
            .exchange_validated(&upstream, &warm, 1)
            .await
            .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 54])]);

        // 2. External cancellation before reuse timeout keeps healthy session pooled.
        let cancelled = build_query("cancelled.example.test", 1).unwrap();
        {
            let fut = resolver.exchange_validated(&upstream, &cancelled, 1);
            tokio::pin!(fut);
            tokio::select! {
                _ = &mut fut => panic!("cancelled query must not finish"),
                _ = cancelled_started.notified() => {}
            }
        }
        let still_pooled = build_query("still-pooled.example.test", 1).unwrap();
        let answer = resolver
            .exchange_validated(&upstream, &still_pooled, 1)
            .await
            .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 54])]);
        assert_eq!(connections.load(Ordering::SeqCst), 1);

        // 3. Blackholed pooled session hits reuse timeout (~1.5s), evicts, and redials cleanly.
        let started = Instant::now();
        let blackholed = build_query("blackholed.example.test", 1).unwrap();
        let answer = resolver
            .exchange_validated(&upstream, &blackholed, 1)
            .await
            .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 64])]);
        assert!(
            started.elapsed() < Duration::from_millis(3500),
            "blackholed DoQ reuse should recover quickly, took {:?}",
            started.elapsed()
        );
        let (retried_name, _ep, _c1, _c2, _held) = server.await.unwrap();
        assert_eq!(retried_name, "blackholed.example.test");
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn doh3_blackholed_pooled_session_evicts_and_redials_while_cancel_keeps_session() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let endpoint = encrypted_quic_test_endpoint("mock-doh3-blackhole.example.test", b"h3");
        let port = endpoint.local_addr().unwrap().port();
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_connections = Arc::clone(&connections);
        let cancelled_started = Arc::new(tokio::sync::Notify::new());
        let server_notify = Arc::clone(&cancelled_started);

        let server = tokio::spawn(async move {
            let incoming1 = endpoint.accept().await.expect("first DoH3 client");
            server_connections.fetch_add(1, Ordering::SeqCst);
            let conn1 = incoming1.await.expect("first DoH3 handshake");
            let conn1_guard = conn1.clone();
            let mut h3_1 = h3::server::Connection::new(h3_quinn::Connection::new(conn1))
                .await
                .unwrap();
            let mut held_streams = Vec::new();
            loop {
                let resolver = h3_1.accept().await.unwrap().expect("missing DoH3 request");
                let (_request, mut stream) = resolver.resolve_request().await.unwrap();
                let mut query = Vec::new();
                while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                    while chunk.has_remaining() {
                        let bytes = chunk.chunk();
                        query.extend_from_slice(bytes);
                        let length = bytes.len();
                        chunk.advance(length);
                    }
                }
                let name = parse_dns_question(&query).unwrap().name;
                if name == "cancelled.example.test" {
                    server_notify.notify_one();
                    held_streams.push(stream);
                    continue;
                }
                if name == "blackholed.example.test" {
                    held_streams.push(stream);
                    break;
                }
                let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 55));
                stream
                    .send_response(
                        http::Response::builder()
                            .status(http::StatusCode::OK)
                            .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                            .body(())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                stream.send_data(Bytes::from(response)).await.unwrap();
                stream.finish().await.unwrap();
            }

            let incoming2 = endpoint.accept().await.expect("second DoH3 client");
            server_connections.fetch_add(1, Ordering::SeqCst);
            let conn2 = incoming2.await.expect("second DoH3 handshake");
            let conn2_guard = conn2.clone();
            let mut h3_2 = h3::server::Connection::new(h3_quinn::Connection::new(conn2))
                .await
                .unwrap();
            let resolver = h3_2.accept().await.unwrap().expect("retried DoH3 request");
            let (_request, mut stream) = resolver.resolve_request().await.unwrap();
            let mut query = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                while chunk.has_remaining() {
                    let bytes = chunk.chunk();
                    query.extend_from_slice(bytes);
                    let length = bytes.len();
                    chunk.advance(length);
                }
            }
            let retried_name = parse_dns_question(&query).unwrap().name;
            let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 65));
            stream
                .send_response(
                    http::Response::builder()
                        .status(http::StatusCode::OK)
                        .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            stream.send_data(Bytes::from(response)).await.unwrap();
            stream.finish().await.unwrap();
            (
                retried_name,
                endpoint,
                conn1_guard,
                h3_1,
                conn2_guard,
                h3_2,
                held_streams,
            )
        });

        let upstream = EncryptedUpstream::Doh3 {
            url: format!("h3://mock-doh3-blackhole.example.test:{port}/dns-query"),
        };
        let resolver = DnsResolver::new(DnsConfig {
            skip_cert_verify: true,
            static_hosts: loopback_static_host("mock-doh3-blackhole.example.test"),
            ..test_encrypted_config(vec![upstream.clone()])
        });

        // 1. Warm the pool.
        let warm = build_query("warm.example.test", 1).unwrap();
        let answer = resolver
            .exchange_validated(&upstream, &warm, 1)
            .await
            .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 55])]);

        // 2. External cancellation before reuse timeout keeps healthy session pooled.
        let cancelled = build_query("cancelled.example.test", 1).unwrap();
        {
            let fut = resolver.exchange_validated(&upstream, &cancelled, 1);
            tokio::pin!(fut);
            tokio::select! {
                _ = &mut fut => panic!("cancelled DoH3 query must not finish"),
                _ = cancelled_started.notified() => {}
            }
        }
        let still_pooled = build_query("still-pooled.example.test", 1).unwrap();
        let answer = resolver
            .exchange_validated(&upstream, &still_pooled, 1)
            .await
            .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 55])]);
        assert_eq!(connections.load(Ordering::SeqCst), 1);

        // 3. Blackholed pooled session hits reuse timeout (~1.5s), evicts, and redials cleanly.
        let started = Instant::now();
        let blackholed = build_query("blackholed.example.test", 1).unwrap();
        let answer = resolver
            .exchange_validated(&upstream, &blackholed, 1)
            .await
            .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 65])]);
        assert!(
            started.elapsed() < Duration::from_millis(3500),
            "blackholed DoH3 reuse should recover quickly, took {:?}",
            started.elapsed()
        );
        let (retried_name, _ep, _c1, _h1, _c2, _h2, _held) = server.await.unwrap();
        assert_eq!(retried_name, "blackholed.example.test");
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    })
    .await
    .unwrap();
}
