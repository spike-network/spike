use super::*;

#[test]
fn encrypted_parse_doh_doh3_dot_and_doq() {
    let list = parse_encrypted_list(Some(
        "tcp://dns.example:5353, https://cloudflare-dns.com/dns-query, tls://1.1.1.1, 8.8.8.8, quic://dns.example:8853, h3://dns.example/dns-query",
    ));
    assert_eq!(list.len(), 6);
    assert!(matches!(
        &list[0],
        EncryptedUpstream::Tcp { host, port }
            if host == "dns.example" && *port == 5353
    ));
    assert!(matches!(list[1], EncryptedUpstream::Doh { .. }));
    assert!(matches!(list[2], EncryptedUpstream::Dot { .. }));
    assert!(matches!(list[3], EncryptedUpstream::Dot { .. }));
    assert!(matches!(
        &list[4],
        EncryptedUpstream::Doq { host, port }
            if host == "dns.example" && *port == 8853
    ));
    assert!(matches!(
        &list[5],
        EncryptedUpstream::Doh3 { url }
            if url == "h3://dns.example/dns-query"
    ));
    assert!(matches!(
        parse_encrypted_list(Some("quic://[2001:db8::53]"))[0],
        EncryptedUpstream::Doq { ref host, port }
            if host == "2001:db8::53" && port == 853
    ));
    assert!(parse_encrypted_list(Some("quic://dns.example/path")).is_empty());
    assert!(parse_encrypted_list(Some("h3://mock-user@dns.example/dns-query")).is_empty());
}

#[test]
fn dns_server_parse_separates_udp_and_tcp_endpoints() {
    let (plain, tcp, configured, use_system) = parse_dns_server_list(
        Some(
            "192.0.2.53, tcp://dns.example:5353, tcp://[2001:db8::53], https://doh.example.test/dns-query, h3://doh3.example.test/dns-query, tls://dot.example.test, quic://doq.example.test, system, [2001:db8::54]:53",
        ),
        false,
    );
    assert!(configured);
    assert!(use_system);
    assert_eq!(plain, ["192.0.2.53:53".parse().unwrap()]);
    assert!(matches!(
        &tcp[0],
        EncryptedUpstream::Tcp { host, port }
            if host == "dns.example" && *port == 5353
    ));
    assert!(matches!(
        &tcp[1],
        EncryptedUpstream::Tcp { host, port }
            if host == "2001:db8::53" && *port == 53
    ));
    assert!(
        matches!(&tcp[2], EncryptedUpstream::Doh { url } if url == "https://doh.example.test/dns-query")
    );
    assert!(
        matches!(&tcp[3], EncryptedUpstream::Doh3 { url } if url == "h3://doh3.example.test/dns-query")
    );
    assert!(matches!(&tcp[4], EncryptedUpstream::Dot { sni, .. } if sni == "dot.example.test"));
    assert!(
        matches!(&tcp[5], EncryptedUpstream::Doq { host, port } if host == "doq.example.test" && *port == 853)
    );
    let (_, invalid, configured, use_system) =
        parse_dns_server_list(Some("tcp://dns.example/path"), false);
    assert!(configured, "invalid TCP intent must remain fail-closed");
    assert!(invalid.is_empty());
    assert!(!use_system);
    assert!(parse_dns_server_list(None, false).3);

    let profile = parse_str(
        "[General]\ndns-server = 192.0.2.53, tcp://dns.example:5353\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let general = GeneralSettings::from_profile(&profile);
    let config = DnsConfig::from_general(&profile, &general);
    assert!(config.encrypted_configured);
    assert!(!config.use_system_resolvers);
    assert_eq!(config.servers, ["192.0.2.53:53".parse().unwrap()]);
    assert!(matches!(
        &config.encrypted[0],
        EncryptedUpstream::Tcp { host, port }
            if host == "dns.example" && *port == 5353
    ));
}

#[tokio::test]
async fn explicit_dns_servers_do_not_fall_back_to_the_system_resolver() {
    let resolver = DnsResolver::new(test_dns_config());
    assert!(resolver.resolve("unresolved.example.test").await.is_empty());

    let resolver = DnsResolver::new(DnsConfig {
        use_system_resolvers: true,
        ..test_dns_config()
    });
    assert!(!resolver.resolve("localhost").await.is_empty());
}

#[tokio::test]
async fn system_address_lookup_is_bounded_and_deduplicated() {
    let answer = query_system_addresses("localhost", true).await.unwrap();
    assert!(!answer.ips.is_empty());
    for (index, address) in answer.ips.iter().enumerate() {
        assert!(!answer.ips[..index].contains(address));
    }
}

#[tokio::test]
async fn tcp_dns_uses_rfc_framing_and_reuses_one_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut names = Vec::new();
        for _ in 0..2 {
            let query = read_dot_query(&mut stream).await;
            names.push(parse_dns_question(&query).unwrap().name);
            write_dot_response(&mut stream, &query).await;
        }
        names
    });
    let resolver = DnsResolver::new(DnsConfig {
        static_hosts: loopback_static_host("tcp-dns.test"),
        ..test_encrypted_config(vec![EncryptedUpstream::Tcp {
            host: "tcp-dns.test".into(),
            port,
        }])
    });

    for name in ["tcp-first.test", "tcp-second.test"] {
        let query = build_query(name, 1).unwrap();
        let addresses = resolver
            .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
            .await
            .unwrap();
        assert_eq!(
            addresses.ips,
            vec!["203.0.113.53".parse::<IpAddr>().unwrap()]
        );
    }
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap(),
        ["tcp-first.test", "tcp-second.test"]
    );
}

#[tokio::test]
async fn tcp_dns_makes_udp_peer_bootstrap_only() {
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bootstrap_address = bootstrap.local_addr().unwrap();
    let bootstrap_task = tokio::spawn(async move {
        let mut packet = [0u8; 512];
        let (length, peer) = bootstrap.recv_from(&mut packet).await.unwrap();
        let question = parse_dns_question(&packet[..length]).unwrap();
        let response = a_response(&packet[..length], Ipv4Addr::LOCALHOST);
        bootstrap.send_to(&response, peer).await.unwrap();
        let leaked =
            tokio::time::timeout(Duration::from_millis(150), bootstrap.recv_from(&mut packet))
                .await
                .ok()
                .and_then(Result::ok)
                .and_then(|(length, _)| parse_dns_question(&packet[..length]).ok())
                .map(|question| question.name);
        (question.name, leaked)
    });

    let (address, server) =
        spawn_tcp_dns_n(2, |query| a_response(query, Ipv4Addr::new(203, 0, 113, 53))).await;
    let port = address.port();
    let resolver = DnsResolver::new(DnsConfig {
        servers: vec![bootstrap_address],
        ..test_encrypted_config(vec![EncryptedUpstream::Tcp {
            host: "tcp-dns.test".into(),
            port,
        }])
    });
    for name in ["tcp-target-first.test", "tcp-target-second.test"] {
        let result = resolver.query_diagnostic(name, 1, false).await.unwrap();
        assert_eq!(
            result.addresses,
            ["203.0.113.53".parse::<IpAddr>().unwrap()]
        );
    }
    server.await.unwrap();
    let (bootstrap_name, leaked) = bootstrap_task.await.unwrap();
    assert_eq!(bootstrap_name, "tcp-dns.test");
    assert_eq!(leaked, None, "target query leaked to UDP DNS: {leaked:?}");
}

#[tokio::test]
async fn tcp_dns_follow_outbound_uses_dns_protocol_rule() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let query = read_dot_query(&mut stream).await;
        write_dot_response(&mut stream, &query).await;
        parse_dns_question(&query).unwrap().name
    });
    let resolver = outbound_resolver(
        DnsConfig {
            follow_outbound: true,
            static_hosts: loopback_static_host("tcp-dns.test"),
            ..test_encrypted_config(vec![EncryptedUpstream::Tcp {
                host: "tcp-dns.test".into(),
                port,
            }])
        },
        "[Rule]\nPROTOCOL,DNS,DIRECT\nFINAL,REJECT\n",
        None,
    )
    .await;
    let query = build_query("tcp-policy.test", 1).unwrap();
    let addresses = resolver
        .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
        .await
        .unwrap();
    assert_eq!(
        addresses.ips,
        vec!["203.0.113.53".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(server.await.unwrap(), "tcp-policy.test");
}

#[tokio::test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn diagnostic_interface_binds_doh3_socket() {
    #[cfg(target_os = "macos")]
    let interface = "lo0";
    #[cfg(target_os = "linux")]
    let interface = "lo";
    let endpoint = encrypted_quic_test_endpoint("doh3.test", b"h3");
    let port = endpoint.local_addr().unwrap().port();
    let server = tokio::spawn(serve_doh3_queries(endpoint, 1));
    let resolver = DnsResolver::new(DnsConfig {
        skip_cert_verify: true,
        static_hosts: loopback_static_host("doh3.test"),
        ..test_encrypted_config(vec![EncryptedUpstream::Doh3 {
            url: format!("h3://doh3.test:{port}/dns-query"),
        }])
    });
    let result = resolver
        .query_diagnostic_on_interface("bound-doh3.test", 1, interface)
        .await
        .unwrap();
    assert_eq!(result.source, "encrypted");
    assert_eq!(
        result.addresses,
        vec!["203.0.113.55".parse::<IpAddr>().unwrap()]
    );
    let (names, _endpoint, _connection, _h3) = server.await.unwrap();
    assert_eq!(names, ["bound-doh3.test"]);
}

#[tokio::test]
async fn doh3_posts_dns_messages_and_reuses_one_connection() {
    const QUERIES: usize = 128;
    let endpoint = encrypted_quic_test_endpoint("doh3.test", b"h3");
    let port = endpoint.local_addr().unwrap().port();
    let server = tokio::spawn(serve_doh3_queries(endpoint, QUERIES));
    let resolver = DnsResolver::new(DnsConfig {
        skip_cert_verify: true,
        static_hosts: loopback_static_host("doh3.test"),
        ..test_encrypted_config(vec![EncryptedUpstream::Doh3 {
            url: format!("h3://doh3.test:{port}/dns-query"),
        }])
    });

    let expected = (0..QUERIES)
        .map(|index| format!("query-{index}.example.test"))
        .collect::<Vec<_>>();
    for name in &expected {
        let query = build_query(name, 1).unwrap();
        let addresses = resolver
            .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
            .await
            .unwrap();
        assert_eq!(
            addresses.ips,
            vec!["203.0.113.55".parse::<IpAddr>().unwrap()]
        );
    }
    let (names, _endpoint, _connection, _h3) = tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(names, expected);
}

#[tokio::test]
async fn doh3_follow_outbound_uses_doh3_protocol_rule() {
    let endpoint = encrypted_quic_test_endpoint("doh3.test", b"h3");
    let port = endpoint.local_addr().unwrap().port();
    let server = tokio::spawn(serve_doh3_queries(endpoint, 1));
    let resolver = outbound_resolver(
        DnsConfig {
            follow_outbound: true,
            skip_cert_verify: true,
            static_hosts: loopback_static_host("doh3.test"),
            ..test_encrypted_config(vec![EncryptedUpstream::Doh3 {
                url: format!("h3://doh3.test:{port}/dns-query"),
            }])
        },
        "[Rule]\nPROTOCOL,DOH3,DIRECT\nFINAL,REJECT\n",
        None,
    )
    .await;
    let query = build_query("doh3-policy.test", 1).unwrap();
    let addresses = resolver
        .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
        .await
        .unwrap();
    assert_eq!(
        addresses.ips,
        vec!["203.0.113.55".parse::<IpAddr>().unwrap()]
    );
    let (names, _endpoint, _connection, _h3) = tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(names, ["doh3-policy.test"]);
}

#[tokio::test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn diagnostic_interface_binds_doq_socket() {
    #[cfg(target_os = "macos")]
    let interface = "lo0";
    #[cfg(target_os = "linux")]
    let interface = "lo";
    let endpoint = encrypted_quic_test_endpoint("doq.test", b"doq");
    let port = endpoint.local_addr().unwrap().port();
    let server = tokio::spawn(serve_doq_queries(endpoint, 1));
    let resolver = DnsResolver::new(DnsConfig {
        skip_cert_verify: true,
        static_hosts: loopback_static_host("doq.test"),
        ..test_encrypted_config(vec![EncryptedUpstream::Doq {
            host: "doq.test".into(),
            port,
        }])
    });
    let result = resolver
        .query_diagnostic_on_interface("bound-doq.test", 1, interface)
        .await
        .unwrap();
    assert_eq!(result.source, "encrypted");
    assert_eq!(
        result.addresses,
        vec!["203.0.113.54".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(server.await.unwrap(), ["bound-doq.test"]);
}

#[tokio::test]
async fn doq_uses_rfc_framing_and_reuses_one_connection() {
    let endpoint = encrypted_quic_test_endpoint("doq.test", b"doq");
    let port = endpoint.local_addr().unwrap().port();
    let server = tokio::spawn(serve_doq_queries(endpoint, 2));
    let resolver = DnsResolver::new(DnsConfig {
        skip_cert_verify: true,
        static_hosts: loopback_static_host("doq.test"),
        ..test_encrypted_config(vec![EncryptedUpstream::Doq {
            host: "doq.test".into(),
            port,
        }])
    });

    for name in ["doq-first.test", "doq-second.test"] {
        let query = build_query(name, 1).unwrap();
        let addresses = resolver
            .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
            .await
            .unwrap();
        assert_eq!(
            addresses.ips,
            vec!["203.0.113.54".parse::<IpAddr>().unwrap()]
        );
    }
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap(),
        ["doq-first.test", "doq-second.test"]
    );
}

#[tokio::test]
async fn doq_rejects_an_untrusted_certificate() {
    let endpoint = encrypted_quic_test_endpoint("doq.test", b"doq");
    let port = endpoint.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let incoming = endpoint.accept().await.unwrap();
        incoming.await
    });
    let resolver = DnsResolver::new(DnsConfig {
        static_hosts: loopback_static_host("doq.test"),
        ..test_encrypted_config(vec![EncryptedUpstream::Doq {
            host: "doq.test".into(),
            port,
        }])
    });
    let query = build_query("doq-cert.test", 1).unwrap();
    let error = resolver
        .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("DoQ QUIC handshake"),
        "{error:#}"
    );
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn doq_follow_outbound_uses_doq_protocol_rule() {
    let endpoint = encrypted_quic_test_endpoint("doq.test", b"doq");
    let port = endpoint.local_addr().unwrap().port();
    let server = tokio::spawn(serve_doq_queries(endpoint, 1));
    let resolver = outbound_resolver(
        DnsConfig {
            follow_outbound: true,
            skip_cert_verify: true,
            static_hosts: loopback_static_host("doq.test"),
            ..test_encrypted_config(vec![EncryptedUpstream::Doq {
                host: "doq.test".into(),
                port,
            }])
        },
        "[Rule]\nPROTOCOL,DOQ,DIRECT\nFINAL,REJECT\n",
        None,
    )
    .await;
    let query = build_query("doq-policy.test", 1).unwrap();
    let addresses = resolver
        .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
        .await
        .unwrap();
    assert_eq!(
        addresses.ips,
        vec!["203.0.113.54".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap(),
        ["doq-policy.test"]
    );
}

#[test]
fn encrypted_off_does_not_enable_fail_closed_mode() {
    assert!(!encrypted_dns_is_explicitly_enabled("off"));
    assert!(!encrypted_dns_is_explicitly_enabled("  "));
    assert!(encrypted_dns_is_explicitly_enabled("quic://dns.example"));
}

#[tokio::test]
async fn encrypted_failure_never_falls_back_to_plain_or_system_dns() {
    let plain = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let plain_address = plain.local_addr().unwrap();
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_address = closed.local_addr().unwrap();
    drop(closed);

    let resolver = DnsResolver::new(DnsConfig {
        servers: vec![plain_address],
        failed_servers: vec![DnsFallbackUpstream::Udp(plain_address)],
        use_system_resolvers: true,
        ..test_encrypted_config(vec![EncryptedUpstream::Doh {
            url: format!("http://{closed_address}/dns-query"),
        }])
    });
    let result = resolver
        .query_diagnostic("no-plaintext-leak.invalid", 1, false)
        .await
        .unwrap();

    assert!(result.addresses.is_empty());
    assert!(
        result
            .steps
            .iter()
            .any(|step| step.stage == "encrypted" && step.status == "failed")
    );
    for stage in ["plain", "system", "failed-server"] {
        assert!(
            result
                .steps
                .iter()
                .any(|step| { step.stage == stage && step.status == "blocked-encrypted" })
        );
    }
    let mut packet = [0u8; 512];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), plain.recv_from(&mut packet))
            .await
            .is_err(),
        "target query leaked to the configured plain DNS server"
    );
}

#[tokio::test]
async fn failed_server_runs_after_normal_chain_and_is_diagnostic() {
    let (fallback_address, server) =
        spawn_udp_dns_once(|query| a_response(query, Ipv4Addr::new(203, 0, 113, 90))).await;
    let resolver = DnsResolver::new(DnsConfig {
        failed_servers: vec![DnsFallbackUpstream::Udp(fallback_address)],
        ..test_dns_config()
    });

    let result = resolver
        .query_diagnostic("fallback-only.invalid", 1, false)
        .await
        .unwrap();
    assert_eq!(
        result.addresses,
        ["203.0.113.90".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(result.source, "failed-server");
    assert!(
        result
            .steps
            .iter()
            .any(|step| { step.stage == "failed-server" && step.status == "success" })
    );
    server.await.unwrap();
}

#[tokio::test]
async fn normal_dns_success_skips_failed_server() {
    let (normal_address, normal_task) =
        spawn_udp_dns_once(|query| a_response(query, Ipv4Addr::new(203, 0, 113, 91))).await;
    let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fallback_address = fallback.local_addr().unwrap();
    let fallback_task = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        tokio::time::timeout(Duration::from_millis(250), fallback.recv_from(&mut query)).await
    });
    let resolver = DnsResolver::new(DnsConfig {
        failed_servers: vec![DnsFallbackUpstream::Udp(fallback_address)],
        ..test_udp_config(vec![normal_address])
    });

    let result = resolver
        .query_diagnostic("normal-first.invalid", 1, false)
        .await
        .unwrap();
    assert_eq!(result.source, "plain");
    assert!(
        result
            .steps
            .iter()
            .any(|step| { step.stage == "failed-server" && step.status == "skipped" })
    );
    normal_task.await.unwrap();
    assert!(fallback_task.await.unwrap().is_err());
}

#[tokio::test]
async fn invalid_only_encrypted_config_never_leaks_to_plain_dns() {
    let plain = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let plain_address = plain.local_addr().unwrap();
    let profile = parse_str(
            &format!(
                "[General]\ndns-server = {plain_address}\n\
                 encrypted-dns-server = quic://dns.example/dns-query, h3://dns.example/dns-query#fragment\n"
            ),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
    let general = GeneralSettings::from_profile(&profile);
    let config = DnsConfig::from_general(&profile, &general);
    assert!(config.encrypted_configured);
    assert!(config.encrypted.is_empty());
    let resolver = DnsResolver::new(config);

    let result = resolver
        .query_diagnostic("unsupported-only.invalid", 1, false)
        .await
        .unwrap();
    assert!(result.addresses.is_empty());
    assert!(
        result
            .steps
            .iter()
            .any(|step| step.stage == "encrypted" && step.status == "unavailable")
    );
    for stage in ["plain", "system"] {
        assert!(
            result
                .steps
                .iter()
                .any(|step| { step.stage == stage && step.status == "blocked-encrypted" })
        );
    }
    let mut packet = [0u8; 512];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), plain.recv_from(&mut packet))
            .await
            .is_err(),
        "invalid encrypted endpoint leaked the target query to plain DNS"
    );
}

#[tokio::test]
async fn diagnostic_all_returns_both_address_families() {
    let (server_address, server) = spawn_udp_dns_n(2, |query| {
        let question = parse_dns_question(query).unwrap();
        assert_eq!(question.name, "dual-family.test");
        match question.qtype {
            1 => a_response(query, Ipv4Addr::new(203, 0, 113, 45)),
            28 => aaaa_response(query, "2001:db8::45".parse().unwrap()),
            other => panic!("unexpected DNS query type {other}"),
        }
    })
    .await;
    let resolver = DnsResolver::new(DnsConfig {
        ipv6: true,
        ..test_udp_config(vec![server_address])
    });
    let result = resolver
        .query_diagnostic("dual-family.test", 0, false)
        .await
        .unwrap();
    assert_eq!(result.source, "plain");
    assert!(result.addresses.contains(&"203.0.113.45".parse().unwrap()));
    assert!(result.addresses.contains(&"2001:db8::45".parse().unwrap()));
    server.await.unwrap();
}

#[tokio::test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn diagnostic_interface_binds_configured_plain_dns() {
    #[cfg(target_os = "macos")]
    let interface = "lo0";
    #[cfg(target_os = "linux")]
    let interface = "lo";

    let (address, server) = spawn_udp_dns_once(|query| {
        assert_eq!(parse_dns_question(query).unwrap().name, "bound-udp.test");
        a_response(query, Ipv4Addr::new(203, 0, 113, 43))
    })
    .await;
    let resolver = DnsResolver::new(test_udp_config(vec![address]));
    let result = resolver
        .query_diagnostic_on_interface("bound-udp.test", 1, interface)
        .await
        .unwrap();
    assert_eq!(result.source, "plain");
    assert_eq!(result.server, Some(address.to_string()));
    assert_eq!(
        result.addresses,
        vec!["203.0.113.43".parse::<IpAddr>().unwrap()]
    );
    server.await.unwrap();
}

#[tokio::test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn diagnostic_interface_bootstraps_doh_hostname_on_same_interface() {
    #[cfg(target_os = "macos")]
    let interface = "lo0";
    #[cfg(target_os = "linux")]
    let interface = "lo";

    let (bootstrap_address, bootstrap_task) = spawn_bootstrap_server("doh.test").await;
    let (doh_address, doh_task) = spawn_http_doh_once(|query| {
        assert_eq!(parse_dns_question(query).unwrap().name, "target.test");
        a_response(query, Ipv4Addr::new(203, 0, 113, 44))
    })
    .await;
    let port = doh_address.port();
    let resolver = DnsResolver::new(DnsConfig {
        servers: vec![bootstrap_address],
        ..test_encrypted_config(vec![EncryptedUpstream::Doh {
            url: format!("http://doh.test:{port}/dns-query"),
        }])
    });
    let result = resolver
        .query_diagnostic_on_interface("target.test", 1, interface)
        .await
        .unwrap();
    assert_eq!(result.source, "encrypted");
    assert_eq!(
        result.addresses,
        vec!["203.0.113.44".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(bootstrap_task.await.unwrap(), "doh.test");
    doh_task.await.unwrap();
}

#[tokio::test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn interface_following_proxy_endpoints_use_encrypted_dns_on_that_interface() {
    #[cfg(target_os = "macos")]
    let interface = "lo0";
    #[cfg(target_os = "linux")]
    let interface = "lo";

    let (doh_address, server) = spawn_http_doh_once(|query| {
        assert_eq!(
            parse_dns_question(query).unwrap().name,
            "proxy.example.test"
        );
        a_response(query, Ipv4Addr::new(203, 0, 113, 46))
    })
    .await;
    let port = doh_address.port();
    let resolver = DnsResolver::new(test_encrypted_config(vec![EncryptedUpstream::Doh {
        url: format!("http://127.0.0.1:{port}/dns-query"),
    }]));
    let binding = crate::runtime::outbound::InterfaceBinding::new(interface, false, true).unwrap();

    let addresses = resolver
        .resolve_proxy_endpoint("proxy.example.test", false, Some(binding), None)
        .await
        .unwrap();
    assert_eq!(addresses, vec!["203.0.113.46".parse::<IpAddr>().unwrap()]);
    server.await.unwrap();
}

#[tokio::test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn diagnostic_interface_keeps_configured_doh_and_rejects_missing_interface() {
    #[cfg(target_os = "macos")]
    let interface = "lo0";
    #[cfg(target_os = "linux")]
    let interface = "lo";

    let (doh_address, server) = spawn_http_doh_once(|query| {
        assert_eq!(parse_dns_question(query).unwrap().name, "bound.test");
        a_response(query, Ipv4Addr::new(203, 0, 113, 42))
    })
    .await;
    let port = doh_address.port();
    let resolver = DnsResolver::new(test_encrypted_config(vec![EncryptedUpstream::Doh {
        url: format!("http://127.0.0.1:{port}/dns-query"),
    }]));

    let error = resolver
        .query_diagnostic_on_interface("bound.test", 1, "spike-missing-if")
        .await
        .err()
        .expect("missing interface must be rejected");
    assert!(error.to_string().contains("unavailable"));
    let result = resolver
        .query_diagnostic_on_interface("bound.test", 1, interface)
        .await
        .unwrap();
    assert_eq!(result.source, "encrypted");
    assert_eq!(
        result.server,
        Some(format!("http://127.0.0.1:{port}/dns-query"))
    );
    assert_eq!(
        result.addresses,
        vec!["203.0.113.42".parse::<IpAddr>().unwrap()]
    );
    assert!(!result.cached);
    server.await.unwrap();
}

#[tokio::test]
async fn doh_endpoint_bootstrap_is_plain_but_target_query_follows_rules() {
    let (bootstrap_address, bootstrap_task) = spawn_bootstrap_server("doh.test").await;

    let (doh_address, doh_task) = spawn_http_doh_once(|query| {
        assert_eq!(parse_dns_question(query).unwrap().name, "answer.test");
        a_response(query, Ipv4Addr::new(203, 0, 113, 19))
    })
    .await;
    let doh_port = doh_address.port();

    let resolver = outbound_resolver(
        DnsConfig {
            servers: vec![bootstrap_address],
            follow_outbound: true,
            ..test_encrypted_config(vec![EncryptedUpstream::Doh {
                url: format!("http://doh.test:{doh_port}/dns-query"),
            }])
        },
        "[Proxy Group]\nDnsRoute = select, REJECT, DIRECT\n\
             [Rule]\nPROTOCOL,DOH,DnsRoute\nFINAL,REJECT\n",
        Some(("DnsRoute", "DIRECT")),
    )
    .await;
    let result = resolver
        .query_diagnostic("answer.test", 1, false)
        .await
        .unwrap();

    assert_eq!(result.source, "encrypted");
    assert_eq!(
        result.addresses,
        vec!["203.0.113.19".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(bootstrap_task.await.unwrap(), "doh.test");
    // Dropping the resolver closes the pooled DoH connection, which lets
    // the server-side connection finish.
    drop(resolver);
    doh_task.await.unwrap();
}

#[tokio::test]
async fn doh_over_policy_negotiates_h2_with_an_h2_only_server() {
    let (bootstrap_address, bootstrap_task) = spawn_bootstrap_server("doh.test").await;

    let (doh_port, doh_task) = spawn_doh_h2_server("doh.test", |query| async move {
        assert_eq!(parse_dns_question(&query).unwrap().name, "h2-answer.test");
        a_response(&query, Ipv4Addr::new(203, 0, 113, 20))
    })
    .await;

    let resolver = outbound_resolver(
        DnsConfig {
            servers: vec![bootstrap_address],
            follow_outbound: true,
            skip_cert_verify: true,
            ..test_encrypted_config(vec![EncryptedUpstream::Doh {
                url: format!("https://doh.test:{doh_port}/dns-query"),
            }])
        },
        "[Rule]\nPROTOCOL,DOH,DIRECT\nFINAL,REJECT\n",
        None,
    )
    .await;
    let result = resolver
        .query_diagnostic("h2-answer.test", 1, false)
        .await
        .unwrap();

    assert_eq!(result.source, "encrypted");
    assert_eq!(
        result.addresses,
        vec!["203.0.113.20".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(bootstrap_task.await.unwrap(), "doh.test");
    // Dropping the resolver closes the pooled DoH connection, which lets
    // the server-side connection finish.
    drop(resolver);
    doh_task.await.unwrap();
}

#[tokio::test]
async fn pooled_dot_stall_reconnects_within_the_query_budget() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = dot_test_acceptor();
    let server = tokio::spawn(async move {
        let (primary, _) = listener.accept().await.unwrap();
        let mut primary = acceptor.accept(primary).await.unwrap();

        let first = read_dot_query(&mut primary).await;
        write_dot_response(&mut primary, &first).await;

        // Accept the reused query but deliberately leave it unanswered,
        // modelling a connection that became half-open while pooled.
        let second = read_dot_query(&mut primary).await;
        let (retry, _) = listener.accept().await.unwrap();
        let mut retry = acceptor.accept(retry).await.unwrap();
        let retried = read_dot_query(&mut retry).await;
        assert_eq!(retried, second);
        write_dot_response(&mut retry, &retried).await;
    });

    let pool = DotPool::default();
    let first = build_query("first.test", 1).unwrap();
    let response = query_dot(&pool, address, "dot.test", &first, true)
        .await
        .unwrap();
    validate_dns_response(&first, &response).unwrap();

    let second = build_query("second.test", 1).unwrap();
    let response = tokio::time::timeout(
        Duration::from_secs(6),
        query_dot(&pool, address, "dot.test", &second, true),
    )
    .await
    .expect("pooled DoT retry exhausted the query budget")
    .unwrap();
    validate_dns_response(&second, &response).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn dot_endpoint_uses_every_resolved_address_candidate() {
    let (address, server) = spawn_dot_dns_once("dot.test").await;
    let port = address.port();

    let query = build_query("happy-eyeballs.test", 1).unwrap();
    let response = query_dot_endpoint(
        &DotPool::default(),
        DotEndpoint {
            host: "dot.test",
            port,
            sni: "dot.test",
            skip_cert: true,
        },
        &query,
        DialOptions {
            ipv6: true,
            timeout: Duration::from_secs(2),
            ..DialOptions::default()
        },
        ResolvedAddresses::resolved(["::1".parse::<IpAddr>().unwrap(), Ipv4Addr::LOCALHOST.into()]),
    )
    .await
    .unwrap();

    validate_dns_response(&query, &response).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn dot_bootstrap_queries_both_address_families() {
    let (address, server) = spawn_udp_dns_n(2, |query| {
        let question = parse_dns_question(query).unwrap();
        match question.qtype {
            1 => a_response(query, Ipv4Addr::new(203, 0, 113, 9)),
            28 => aaaa_response(query, "2001:db8::9".parse().unwrap()),
            other => panic!("unexpected bootstrap qtype {other}"),
        }
    })
    .await;

    let started = Instant::now();
    let addresses = query_endpoint_addresses(address, "dot.test", true, None)
        .await
        .unwrap();
    let query_elapsed = started.elapsed();
    let server_result = server.await;
    assert!(
        server_result.is_ok(),
        "bootstrap test server failed: {server_result:?}"
    );
    assert_eq!(
        addresses.addresses().unwrap(),
        [
            "203.0.113.9".parse::<IpAddr>().unwrap(),
            "2001:db8::9".parse::<IpAddr>().unwrap(),
        ]
    );
    assert!(
        query_elapsed < Duration::from_secs(1),
        "dual-stack bootstrap took {query_elapsed:?}"
    );
}

#[tokio::test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn diagnostic_interface_binds_dot_socket() {
    #[cfg(target_os = "macos")]
    let interface = "lo0";
    #[cfg(target_os = "linux")]
    let interface = "lo";
    let (address, server) = spawn_dot_dns_once("dot.test").await;
    let resolver = DnsResolver::new(DnsConfig {
        skip_cert_verify: true,
        ..test_encrypted_config(vec![EncryptedUpstream::Dot {
            addr: address,
            sni: "dot.test".into(),
        }])
    });
    let result = resolver
        .query_diagnostic_on_interface("bound-dot.test", 1, interface)
        .await
        .unwrap();
    assert_eq!(result.source, "encrypted");
    assert_eq!(
        result.addresses,
        vec!["203.0.113.53".parse::<IpAddr>().unwrap()]
    );
    server.await.unwrap();
}

#[tokio::test]
async fn dot_follow_outbound_preserves_same_policy_candidates() {
    let (address, server) = spawn_dot_dns_once("dot.test").await;
    let port = address.port();

    let resolver = outbound_resolver(
        DnsConfig {
            follow_outbound: true,
            ipv6: true,
            static_hosts: HashMap::from([(
                "dot.test".into(),
                vec!["::1".parse().unwrap(), Ipv4Addr::LOCALHOST.into()],
            )]),
            skip_cert_verify: true,
            ..test_encrypted_config(vec![EncryptedUpstream::Dot {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                sni: "dot.test".into(),
            }])
        },
        "[Rule]\nFINAL,DIRECT\n",
        None,
    )
    .await;
    let query = build_query("dot-answer.test", 1).unwrap();
    let result = resolver
        .exchange_validated(&resolver.cfg.encrypted[0], &query, 1)
        .await;
    let server_result = server.await;
    assert!(
        server_result.is_ok(),
        "DoT test server failed: {server_result:?}"
    );
    let addresses = result.unwrap();

    assert_eq!(
        addresses.ips,
        vec!["203.0.113.53".parse::<IpAddr>().unwrap()]
    );
    drop(resolver);
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn tfo_udp_retry_keeps_an_explicit_ipv6_upstream_with_ipv6_answers_disabled() {
    let (listener, udp) = bind_tcp_udp_pair(IpAddr::V6(Ipv6Addr::LOCALHOST)).await;
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut query = [0; 512];
        let (length, peer) = udp.recv_from(&mut query).await.unwrap();
        let mut response = empty_response(&query[..length]);
        response[2] |= 2;
        udp.send_to(&response, peer).await.unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        let query = read_dot_query(&mut stream).await;
        write_dot_response(&mut stream, &query).await;
    });
    let resolver = DnsResolver::new(DnsConfig {
        tfo_override: Some(true),
        ..test_udp_config(vec![address])
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        let result = resolver
            .query_diagnostic_on_interface("answer.example.test", 1, "lo0")
            .await
            .unwrap();
        assert_eq!(
            result.addresses,
            vec!["203.0.113.53".parse::<IpAddr>().unwrap()]
        );
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn policy_routed_doq_and_doh3_dials_keep_the_bound_tfo_override() {
    for forced in [Some(true), Some(false), None] {
        let resolver = DnsResolver::new(DnsConfig {
            ipv6: true,
            tfo_override: forced,
            ..test_dns_config()
        });
        let options = resolver.policy_datagram_dial_options();
        assert_eq!(options.tfo_override, forced);
        assert!(options.ipv6 && !options.read_etc_hosts);
        // A UDP-over-TCP leaf keeps the override when it applies its own TFO.
        let leaf =
            crate::runtime::policy::LeafPolicy::from(crate::runtime::outbound::Outbound::Direct)
                .physical_dial_options(options);
        assert_eq!(leaf.tfo_override, forced);
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn direct_tcp_dns_and_dot_use_the_bound_tfo_override() {
    for use_tls in [false, true] {
        for forced in [Some(true), Some(false), None] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let acceptor = dot_test_acceptor();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                if use_tls {
                    let mut stream = acceptor.accept(stream).await.unwrap();
                    let query = read_dot_query(&mut stream).await;
                    write_dot_response(&mut stream, &query).await;
                } else {
                    let query = read_dot_query(&mut stream).await;
                    write_dot_response(&mut stream, &query).await;
                }
            });
            let upstream = if use_tls {
                EncryptedUpstream::Dot {
                    addr: address,
                    sni: "dot.example.test".into(),
                }
            } else {
                EncryptedUpstream::Tcp {
                    host: "127.0.0.1".into(),
                    port: address.port(),
                }
            };
            let resolver = DnsResolver::new(DnsConfig {
                skip_cert_verify: true,
                tfo_override: forced,
                ..test_encrypted_config(vec![upstream])
            });
            assert_eq!(
                resolver
                    .capture_direct_options("127.0.0.1")
                    .unwrap()
                    .tfo_override,
                forced
            );
            tokio::time::timeout(Duration::from_secs(2), async {
                let result = resolver
                    .query_diagnostic("answer.example.test", 1, false)
                    .await
                    .unwrap();
                assert_eq!(
                    result.addresses,
                    vec!["203.0.113.53".parse::<IpAddr>().unwrap()]
                );
                server.await.unwrap();
            })
            .await
            .unwrap();
        }
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn dot_fast_open_reads_the_peer_after_tls_establishes_the_socket() {
    let (address, server) = spawn_dot_dns_once("dot.test").await;
    tokio::time::timeout(Duration::from_secs(2), async {
        let (peer, mut stream) = super::transports::dot_connect(
            "127.0.0.1",
            address.port(),
            "dot.example.test",
            true,
            DialOptions::default().with_tcp_settings(true, None),
            ResolvedAddresses::selected_endpoint(address.ip()),
        )
        .await
        .unwrap();
        assert_eq!(peer, address);
        let query = build_query("answer.example.test", 1).unwrap();
        let response = super::dns_tcp_exchange(&mut stream, &query).await.unwrap();
        assert!(validate_dns_response_for_relay(&query, &response, false).is_ok());
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn outbound_dns_pool_entries_are_isolated_by_policy_and_generation() {
    fn pooled_conn() -> OutboundDnsConn {
        let (local, _peer) = tokio::io::duplex(8);
        OutboundDnsConn::Dot(AnyStream::new(local))
    }
    let pool = OutboundDnsConnPool::default();
    // A routing change must not hand back a connection dialed through
    // the old outbound policy.
    pool.put("endpoint".into(), pooled_conn(), "PROXY-A".into(), 1);
    assert!(pool.take("endpoint", "PROXY-B", 1).is_none());
    // Same policy but bumped group state (member switch) is stale too.
    pool.put("endpoint".into(), pooled_conn(), "PROXY-A".into(), 1);
    assert!(pool.take("endpoint", "PROXY-A", 2).is_none());
    // Matching policy and generation reuses the connection.
    pool.put("endpoint".into(), pooled_conn(), "PROXY-A".into(), 1);
    assert!(pool.take("endpoint", "PROXY-A", 1).is_some());
}

#[tokio::test]
async fn ip_routed_doh_endpoint_reuses_the_pooled_connection() {
    // Answers exactly one bootstrap: a redial would need a second one.
    let (bootstrap_address, bootstrap_task) = spawn_bootstrap_server("doh.test").await;

    // A single connection serves both queries; a redial would hang on
    // the never-accepted second connection and trip the timeout below.
    let (doh_port, doh_task) = spawn_doh_h2_server("doh.test", |query| async move {
        a_response(&query, Ipv4Addr::new(203, 0, 113, 30))
    })
    .await;

    // The endpoint is routed by an IP rule: the bootstrap-free pool
    // lookup must reuse the recorded bootstrap IP to land on the same
    // policy the connection was pooled under.
    let resolver = outbound_resolver(
        DnsConfig {
            servers: vec![bootstrap_address],
            follow_outbound: true,
            skip_cert_verify: true,
            ..test_encrypted_config(vec![EncryptedUpstream::Doh {
                url: format!("https://doh.test:{doh_port}/dns-query"),
            }])
        },
        "[Rule]\nIP-CIDR,127.0.0.0/8,DIRECT,no-resolve\nFINAL,REJECT\n",
        None,
    )
    .await;

    for name in ["ip-routed-first.test", "ip-routed-second.test"] {
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            resolver.query_diagnostic(name, 1, false),
        )
        .await
        .expect("IP-routed DoH query must reuse the pooled connection")
        .unwrap();
        assert_eq!(
            result.addresses,
            vec!["203.0.113.30".parse::<IpAddr>().unwrap()]
        );
    }
    assert_eq!(bootstrap_task.await.unwrap(), "doh.test");
    drop(resolver);
    doh_task.await.unwrap();
}

#[tokio::test]
async fn pooled_doh_outbound_stall_redials_a_fresh_connection() {
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bootstrap_address = bootstrap.local_addr().unwrap();
    // One bootstrap answer per dial: initial dial plus the redial.
    let bootstrap_task = tokio::spawn(async move {
        let mut names = Vec::new();
        for _ in 0..2 {
            let mut request = [0u8; 512];
            let (length, peer) = bootstrap.recv_from(&mut request).await.unwrap();
            let question = parse_dns_question(&request[..length]).unwrap();
            let response = a_response(&request[..length], Ipv4Addr::LOCALHOST);
            bootstrap.send_to(&response, peer).await.unwrap();
            names.push(question.name);
        }
        names
    });

    let acceptor = tls_test_acceptor("doh.test", &[b"h2"]);

    let doh = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doh_port = doh.local_addr().unwrap().port();
    let doh_task = tokio::spawn(async move {
        // First connection answers one request, then stalls: a half-open
        // pooled connection.
        let (stream, _) = doh.accept().await.unwrap();
        let tls = acceptor.accept(stream).await.unwrap();
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let service =
            hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                let seen = Arc::clone(&seen);
                async move {
                    if seen.fetch_add(1, Ordering::Relaxed) == 0 {
                        let query = request.into_body().collect().await.unwrap().to_bytes();
                        let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 20));
                        Ok::<_, std::convert::Infallible>(doh_dns_response(response))
                    } else {
                        std::future::pending().await
                    }
                }
            });
        drop(tokio::spawn(
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), service),
        ));

        // The redialed connection answers normally.
        let (stream, _) = doh.accept().await.unwrap();
        let tls = acceptor.accept(stream).await.unwrap();
        let service = hyper::service::service_fn(
            |request: hyper::Request<hyper::body::Incoming>| async move {
                let query = request.into_body().collect().await.unwrap().to_bytes();
                let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 21));
                Ok::<_, std::convert::Infallible>(doh_dns_response(response))
            },
        );
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(tls), service)
            .await
    });

    let resolver = outbound_resolver(
        DnsConfig {
            servers: vec![bootstrap_address],
            follow_outbound: true,
            skip_cert_verify: true,
            ..test_encrypted_config(vec![EncryptedUpstream::Doh {
                url: format!("https://doh.test:{doh_port}/dns-query"),
            }])
        },
        "[Rule]\nPROTOCOL,DOH,DIRECT\nFINAL,REJECT\n",
        None,
    )
    .await;

    let first = resolver
        .query_diagnostic("stall-first.test", 1, false)
        .await
        .unwrap();
    assert_eq!(
        first.addresses,
        vec!["203.0.113.20".parse::<IpAddr>().unwrap()]
    );
    // Different name (cache miss) reuses the pooled endpoint connection,
    // hits the stall, and must redial within the budget.
    let second = tokio::time::timeout(
        Duration::from_secs(10),
        resolver.query_diagnostic("stall-second.test", 1, false),
    )
    .await
    .expect("the stalled pooled DoH connection was not redialed in time")
    .unwrap();
    assert_eq!(
        second.addresses,
        vec!["203.0.113.21".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        bootstrap_task.await.unwrap(),
        vec!["doh.test".to_string(), "doh.test".to_string()],
        "bootstrap runs on the initial dial and the redial only"
    );
    drop(resolver);
    doh_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn dot_server_closing_the_connection_fails_the_query_without_waiting() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = dot_test_acceptor();
    let server = tokio::spawn(async move {
        // The pooled connection is closed after reading the reused query,
        // and so is the reconnection, without either being answered.
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        let first = read_dot_query(&mut stream).await;
        write_dot_response(&mut stream, &first).await;
        read_dot_query(&mut stream).await;
        drop(stream);
        let (retry, _) = listener.accept().await.unwrap();
        let mut retry = acceptor.accept(retry).await.unwrap();
        read_dot_query(&mut retry).await;
        retry.shutdown().await.ok();
    });

    let pool = DotPool::default();
    let first = build_query("first.test", 1).unwrap();
    query_dot(&pool, address, "dot.test", &first, true)
        .await
        .unwrap();
    let second = build_query("second.test", 1).unwrap();
    let started = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(4),
        query_dot(&pool, address, "dot.test", &second, true),
    )
    .await
    .expect("a closed DoT connection waited for the query timeout");
    assert!(result.is_err());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    server.await.unwrap();
}

#[tokio::test]
async fn dropping_dot_pool_closes_its_idle_connections() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = dot_test_acceptor();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        let query = read_dot_query(&mut stream).await;
        write_dot_response(&mut stream, &query).await;
        let mut byte = [0u8; 1];
        stream.read(&mut byte).await
    });

    let pool = DotPool::default();
    let query = build_query("drop.test", 1).unwrap();
    query_dot(&pool, address, "dot.test", &query, true)
        .await
        .unwrap();
    drop(pool);

    let read = tokio::time::timeout(Duration::from_secs(1), server)
        .await
        .expect("dropping the DoT pool left its connection open")
        .unwrap();
    assert!(
        matches!(read, Ok(0))
            || read.is_err_and(|error| error.kind() == std::io::ErrorKind::UnexpectedEof)
    );
}

#[tokio::test]
async fn dot_endpoint_uses_dot_rule_without_recursive_dns_fallback() {
    let (bootstrap_address, bootstrap_task) = spawn_bootstrap_server("dot.test").await;

    let dot = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dot_port = dot.local_addr().unwrap().port();
    let dot_task = tokio::spawn(async move {
        let (mut stream, _) = dot.accept().await.unwrap();
        let mut first = [0u8; 1];
        stream.read_exact(&mut first).await.unwrap();
        stream.write_all(b"not tls").await.unwrap();
        first[0]
    });

    let resolver = outbound_resolver(
        DnsConfig {
            servers: vec![bootstrap_address],
            follow_outbound: true,
            skip_cert_verify: true,
            ..test_encrypted_config(vec![EncryptedUpstream::Dot {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), dot_port),
                sni: "dot.test".into(),
            }])
        },
        "[Rule]\nPROTOCOL,DOT,DIRECT\nFINAL,REJECT\n",
        None,
    )
    .await;
    let result = resolver
        .query_diagnostic("dot-answer.test", 1, false)
        .await
        .unwrap();

    assert!(result.addresses.is_empty());
    assert_eq!(bootstrap_task.await.unwrap(), "dot.test");
    assert_eq!(dot_task.await.unwrap(), 22, "expected a TLS ClientHello");
    for stage in ["plain", "system"] {
        assert!(
            result
                .steps
                .iter()
                .any(|step| { step.stage == stage && step.status == "blocked-encrypted" })
        );
    }
}
