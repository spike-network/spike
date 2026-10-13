use super::*;
use crate::runtime::stats::RuntimeMetrics;
use spike_transport::PhysicalTrafficSnapshot;

fn owned_resolver(config: DnsConfig) -> (Arc<DnsResolver>, Arc<RuntimeMetrics>) {
    let profile = parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
    let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
    let metrics = engine.runtime_metrics();
    let resolver = DnsResolver::new_with_outbound(
        config,
        Arc::new(Router::from_profile(&profile, PathBuf::from("."))),
        engine,
        GeoDb::empty(),
    );
    (resolver, metrics)
}

fn assert_wire(metrics: &RuntimeMetrics, sent: usize, received: usize) {
    let observed = metrics.interface_traffic_snapshot();
    assert_eq!(
        observed.interfaces,
        vec![(
            "lo0".into(),
            PhysicalTrafficSnapshot {
                sent_bytes: sent as u64,
                received_bytes: received as u64,
            }
        )]
    );
    assert_eq!(observed.unattributed, Default::default());
    assert_eq!(observed.udp_unattributed, Default::default());
}

#[tokio::test]
async fn plain_dns_uses_its_resolver_owner_and_cache_hits_do_not_add_wire_bytes() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for address in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let server = UdpSocket::bind(SocketAddr::new(address, 0)).await.unwrap();
            let (resolver, metrics) = owned_resolver(DnsConfig {
                servers: vec![server.local_addr().unwrap()],
                ipv6: false,
                read_etc_hosts: false,
                use_system_resolvers: false,
                ..Default::default()
            });
            let peer = tokio::spawn(async move {
                let mut buffer = [0; 512];
                let (length, source) = server.recv_from(&mut buffer).await.unwrap();
                let response = a_response(&buffer[..length], Ipv4Addr::new(203, 0, 113, 7));
                server.send_to(&response, source).await.unwrap();
                (length, response.len())
            });
            let unrelated = RuntimeMetrics::new();
            let expected = vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))];
            assert_eq!(
                unrelated
                    .outbound_traffic_context()
                    .scope(resolver.resolve("wire.example.test"))
                    .await,
                expected
            );
            let (sent, received) = peer.await.unwrap();
            assert_wire(&metrics, sent, received);
            let before = metrics.interface_traffic_snapshot();
            assert_eq!(resolver.resolve("wire.example.test").await, expected);
            assert_eq!(metrics.interface_traffic_snapshot(), before);
            assert_eq!(unrelated.interface_traffic_snapshot(), Default::default());
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejected_dns_response_still_counts_the_bytes_received() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (resolver, metrics) = owned_resolver(DnsConfig {
            servers: vec![server.local_addr().unwrap()],
            ipv6: false,
            read_etc_hosts: false,
            use_system_resolvers: false,
            ..Default::default()
        });
        let peer = tokio::spawn(async move {
            let mut query = [0; 512];
            let (length, source) = server.recv_from(&mut query).await.unwrap();
            server.send_to(b"bad", source).await.unwrap();
            length
        });
        assert!(resolver.resolve("invalid.example.test").await.is_empty());
        assert_wire(&metrics, peer.await.unwrap(), 3);
    })
    .await
    .unwrap();
}

async fn truncated_dns_falls_back_to_tcp(raw_message: bool) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(address).await.unwrap();
    let (resolver, metrics) = owned_resolver(DnsConfig {
        servers: vec![address],
        ipv6: false,
        read_etc_hosts: false,
        use_system_resolvers: false,
        ..Default::default()
    });
    let peer = tokio::spawn(async move {
        let mut buffer = [0; 512];
        let (udp_length, source) = udp.recv_from(&mut buffer).await.unwrap();
        let mut truncated = empty_response(&buffer[..udp_length]);
        truncated[2] |= 2;
        udp.send_to(&truncated, source).await.unwrap();
        let (mut stream, _) = tcp.accept().await.unwrap();
        let tcp_length = stream.read_u16().await.unwrap() as usize;
        let mut query = vec![0; tcp_length];
        stream.read_exact(&mut query).await.unwrap();
        assert_eq!(query, buffer[..udp_length]);
        let response = if raw_message {
            empty_response(&query)
        } else {
            a_response(&query, Ipv4Addr::new(203, 0, 113, 8))
        };
        stream.write_u16(response.len() as u16).await.unwrap();
        stream.write_all(&response).await.unwrap();
        (
            udp_length + tcp_length + 2,
            truncated.len() + response.len() + 2,
        )
    });
    if raw_message {
        let query = build_query("txt.example.test", 16).unwrap();
        assert_eq!(
            resolver
                .relay_message(&query, "txt.example.test")
                .await
                .unwrap(),
            empty_response(&query)
        );
    } else {
        assert_eq!(
            resolver.resolve("address.example.test").await,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8))]
        );
    }
    let (sent, received) = peer.await.unwrap();
    assert_wire(&metrics, sent, received);
}

#[tokio::test]
async fn address_and_raw_dns_tcp_retries_count_both_sockets_once() {
    tokio::time::timeout(Duration::from_secs(5), async {
        truncated_dns_falls_back_to_tcp(false).await;
        truncated_dns_falls_back_to_tcp(true).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn standalone_resolver_does_not_adopt_an_ambient_engine() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let unrelated = RuntimeMetrics::new();
        let resolver = unrelated
            .outbound_traffic_context()
            .scope(async {
                DnsResolver::new(DnsConfig {
                    servers: vec![server.local_addr().unwrap()],
                    ipv6: false,
                    use_system_resolvers: false,
                    read_etc_hosts: false,
                    ..Default::default()
                })
            })
            .await;
        let peer = tokio::spawn(async move {
            let mut buffer = [0; 512];
            let (length, source) = server.recv_from(&mut buffer).await.unwrap();
            server
                .send_to(
                    &a_response(&buffer[..length], Ipv4Addr::new(203, 0, 113, 9)),
                    source,
                )
                .await
                .unwrap();
        });
        assert_eq!(
            unrelated
                .outbound_traffic_context()
                .scope(resolver.resolve("standalone.example.test"))
                .await,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))]
        );
        peer.await.unwrap();
        assert_eq!(unrelated.interface_traffic_snapshot(), Default::default());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn explicit_interface_and_protected_dns_keep_the_same_physical_accounting() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for protected in [false, true] {
            let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut config = DnsConfig {
                servers: vec![server.local_addr().unwrap()],
                ipv6: false,
                use_system_resolvers: false,
                read_etc_hosts: false,
                ..Default::default()
            };
            if protected {
                config.capture_dns = Some(Arc::new(CaptureDnsContext::from_test_snapshot(
                    "resolver #1\n nameserver[0] : 127.0.0.1\n",
                )));
            } else {
                config.diagnostic_interface = Some(
                    crate::runtime::outbound::InterfaceBinding::new("lo0", false, false).unwrap(),
                );
            }
            let (resolver, metrics) = owned_resolver(config);
            let peer = tokio::spawn(async move {
                let mut buffer = [0; 512];
                let (length, source) = server.recv_from(&mut buffer).await.unwrap();
                let response = a_response(&buffer[..length], Ipv4Addr::new(203, 0, 113, 10));
                server.send_to(&response, source).await.unwrap();
                (length, response.len())
            });
            assert_eq!(
                resolver.resolve("bound.example.test").await,
                vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]
            );
            let (sent, received) = peer.await.unwrap();
            assert_wire(&metrics, sent, received);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pooled_dns_tcp_keeps_its_owner_for_later_queries() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (resolver, metrics) = owned_resolver(DnsConfig {
            encrypted: vec![EncryptedUpstream::Tcp {
                host: "127.0.0.1".into(),
                port: address.port(),
            }],
            encrypted_configured: true,
            ipv6: false,
            read_etc_hosts: false,
            use_system_resolvers: false,
            ..Default::default()
        });
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut sent = 0;
            let mut received = 0;
            for _ in 0..2 {
                let length = stream.read_u16().await.unwrap() as usize;
                let mut query = vec![0; length];
                stream.read_exact(&mut query).await.unwrap();
                let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 11));
                stream.write_u16(response.len() as u16).await.unwrap();
                stream.write_all(&response).await.unwrap();
                received += length + 2;
                sent += response.len() + 2;
            }
            (received, sent)
        });
        let unrelated = RuntimeMetrics::new();
        for name in ["first.example.test", "second.example.test"] {
            assert_eq!(
                unrelated
                    .outbound_traffic_context()
                    .scope(resolver.resolve(name))
                    .await,
                vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11))]
            );
        }
        let (sent, received) = peer.await.unwrap();
        assert_wire(&metrics, sent, received);
        assert_eq!(unrelated.interface_traffic_snapshot(), Default::default());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn direct_doq_and_doh3_queries_use_the_resolver_owner() {
    tokio::time::timeout(Duration::from_secs(8), async {
        for doq in [true, false] {
            let alpn = if doq {
                b"doq".as_slice()
            } else {
                b"h3".as_slice()
            };
            let endpoint = encrypted_quic_test_endpoint("dns.example.test", alpn);
            let port = endpoint.local_addr().unwrap().port();
            let upstream = if doq {
                EncryptedUpstream::Doq {
                    host: "dns.example.test".into(),
                    port,
                }
            } else {
                EncryptedUpstream::Doh3 {
                    url: format!("h3://dns.example.test:{port}/dns-query"),
                }
            };
            let (resolver, metrics) = owned_resolver(DnsConfig {
                encrypted: vec![upstream],
                encrypted_configured: true,
                skip_cert_verify: true,
                ipv6: false,
                read_etc_hosts: false,
                use_system_resolvers: false,
                static_hosts: [("dns.example.test".into(), vec![Ipv4Addr::LOCALHOST.into()])]
                    .into(),
                ..Default::default()
            });
            let server = tokio::spawn(async move {
                if doq {
                    assert_eq!(serve_doq_queries(endpoint, 1).await, ["quic.example.test"]);
                    None
                } else {
                    let (names, endpoint, connection, h3) = serve_doh3_queries(endpoint, 1).await;
                    assert_eq!(names, ["quic.example.test"]);
                    Some((endpoint, connection, h3))
                }
            });
            let unrelated = RuntimeMetrics::new();
            let answers = unrelated
                .outbound_traffic_context()
                .scope(resolver.resolve("quic.example.test"))
                .await;
            assert_eq!(
                answers,
                vec![IpAddr::V4(Ipv4Addr::new(
                    203,
                    0,
                    113,
                    if doq { 54 } else { 55 }
                ))]
            );
            let observed = metrics.interface_traffic_snapshot();
            assert_eq!(observed.interfaces.len(), 1);
            assert_eq!(observed.interfaces[0].0, "lo0");
            assert!(observed.interfaces[0].1.sent_bytes >= 1200);
            assert!(observed.interfaces[0].1.received_bytes > 12);
            assert_eq!(observed.udp_unattributed, Default::default());
            assert_eq!(unrelated.interface_traffic_snapshot(), Default::default());
            let guard = server.await.unwrap();
            resolver.flush().await.unwrap();
            if let Some((endpoint, connection, _h3)) = guard {
                connection.close(0u32.into(), b"done");
                endpoint.wait_idle().await;
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelled_dns_query_keeps_private_worker_retirement_and_only_counts_its_send() {
    tokio::time::timeout(Duration::from_secs(4), async {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (resolver, metrics) = owned_resolver(DnsConfig {
            servers: vec![server.local_addr().unwrap()],
            ipv6: false,
            use_system_resolvers: false,
            read_etc_hosts: false,
            ..Default::default()
        });
        let context = ConnectorDnsContext::new(None);
        let workers = context
            .scope(async { spike_transport::tasks::WorkerContext::capture() })
            .await;
        let task = workers.spawn(async move { resolver.resolve("cancelled.example.test").await });
        let mut buffer = [0; 512];
        let (length, _) = server.recv_from(&mut buffer).await.unwrap();
        context.retire_tasks(Duration::from_secs(1)).await.unwrap();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_wire(&metrics, length, 0);
    })
    .await
    .unwrap();
}
