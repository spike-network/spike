use super::*;

#[tokio::test]
async fn smart_policy_datagram_reports_first_response_feedback() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
    );
    let (tx, mut sent_rx) = mpsc::channel(1);
    let (reply_tx, reply_rx) = mpsc::channel(1);
    let (done_tx, done) = oneshot::channel();
    let task = tokio::spawn(async move {
        let packet = sent_rx.recv().await.unwrap();
        reply_tx.send(packet).await.unwrap();
        let _ = done_tx.send(Ok(()));
    });
    let mut datagram = PolicyDatagram::new(tx, reply_rx, done, task).with_observer(Box::new(
        SmartDatagramObserver {
            engine: Arc::downgrade(&engine),
            group: "Adaptive".into(),
            member: "A".into(),
            target_host: "dns.example".into(),
            first_sent_at: None,
            feedback_reported: false,
            suppress_failure: Arc::new(AtomicBool::new(false)),
        },
    ));

    datagram
        .send("dns.example".into(), 53, b"query".to_vec())
        .await
        .unwrap();
    let (_, _, response) = datagram.recv().await.unwrap();
    assert_eq!(response, b"query");

    let group = engine.table().find_group("Adaptive").unwrap();
    let report = engine.smart_group_report(group).await.unwrap();
    assert_eq!(report.last_selected.as_deref(), Some("A"));
    assert_eq!(report.site_records, 1);
    let member = report
        .members
        .iter()
        .find(|member| member.member == "A")
        .unwrap();
    assert!(member.first_data_delay_ms.is_some());
    assert!(member.use_score > 0.0);
}

#[tokio::test(start_paused = true)]
async fn smart_policy_datagram_reports_silence_once_after_first_send() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
    );
    let (tx, mut sent_rx) = mpsc::channel(1);
    let (_reply_tx, reply_rx) = mpsc::channel(1);
    let (_done_tx, done) = oneshot::channel();
    let task = tokio::spawn(async move {
        let _packet = sent_rx.recv().await;
        std::future::pending::<()>().await;
    });
    let mut datagram = PolicyDatagram::new(tx, reply_rx, done, task).with_observer(Box::new(
        SmartDatagramObserver {
            engine: Arc::downgrade(&engine),
            group: "Adaptive".into(),
            member: "A".into(),
            target_host: "silent.example".into(),
            first_sent_at: None,
            feedback_reported: false,
            suppress_failure: Arc::new(AtomicBool::new(false)),
        },
    ));

    datagram
        .send("silent.example".into(), 53, b"query".to_vec())
        .await
        .unwrap();
    let recv_task = tokio::spawn(async move { datagram.recv().await });
    tokio::task::yield_now().await;
    tokio::time::advance(crate::runtime::group::SMART_SILENT_RESPONSE_TIMEOUT).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
        let group = engine.table().find_group("Adaptive").unwrap();
        let report = engine.smart_group_report(group).await.unwrap();
        if report
            .members
            .iter()
            .find(|member| member.member == "A")
            .is_some_and(|member| !member.alive)
        {
            break;
        }
    }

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

    tokio::time::advance(crate::runtime::group::SMART_SILENT_RESPONSE_TIMEOUT).await;
    tokio::task::yield_now().await;
    let report = engine.smart_group_report(group).await.unwrap();
    let member = report
        .members
        .iter()
        .find(|member| member.member == "A")
        .unwrap();
    assert_eq!(member.fail_streak, 1);
    recv_task.abort();
}

#[tokio::test]
async fn intentional_session_retirement_does_not_penalize_the_old_smart_member() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
    );
    let suppress_smart_failure = Arc::new(AtomicBool::new(false));
    let (tx, mut sent_rx) = mpsc::channel(1);
    let (_reply_tx, reply_rx) = mpsc::channel(1);
    let (done_tx, done) = oneshot::channel();
    let datagram_task = tokio::spawn(async move {
        let _packet = sent_rx.recv().await;
        let _done_tx = done_tx;
        std::future::pending::<()>().await;
    });
    let mut datagram = PolicyDatagram::new(tx, reply_rx, done, datagram_task).with_observer(
        Box::new(SmartDatagramObserver {
            engine: Arc::downgrade(&engine),
            group: "Adaptive".into(),
            member: "A".into(),
            target_host: "dns.example".into(),
            first_sent_at: None,
            feedback_reported: false,
            suppress_failure: Arc::clone(&suppress_smart_failure),
        }),
    );
    datagram
        .send("dns.example".into(), 53, b"query".to_vec())
        .await
        .unwrap();

    let (dropped_tx, dropped) = oneshot::channel();
    let guard = DropNotify(Some(dropped_tx));
    let task = tokio::spawn(async move {
        let _guard = guard;
        let _datagram = datagram;
        std::future::pending::<()>().await;
    });
    let (session_tx, _session_rx) = mpsc::channel(1);
    let (stop, _stopped) = oneshot::channel();
    UdpSessionHandle {
        tx: Some(session_tx),
        stop: Some(stop),
        task: Some(task),
        suppress_smart_failure,
        tracking: None,
    }
    .abort()
    .await;
    dropped.await.unwrap();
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
}

#[tokio::test]
async fn real_policy_datagram_send_failure_still_penalizes_the_smart_member() {
    let engine = engine_from_profile(
        r#"
[Proxy]
A = http, 127.0.0.1, 8001
B = http, 127.0.0.1, 8002
[Proxy Group]
Adaptive = smart, A, B
"#,
    );
    let (tx, receiver) = mpsc::channel(1);
    drop(receiver);
    let (reply_tx, reply_rx) = mpsc::channel(1);
    drop(reply_tx);
    let (_done_tx, done) = oneshot::channel();
    let task = tokio::spawn(std::future::pending::<()>());
    let mut datagram = PolicyDatagram::new(tx, reply_rx, done, task).with_observer(Box::new(
        SmartDatagramObserver {
            engine: Arc::downgrade(&engine),
            group: "Adaptive".into(),
            member: "A".into(),
            target_host: "dns.example".into(),
            first_sent_at: None,
            feedback_reported: false,
            suppress_failure: Arc::new(AtomicBool::new(false)),
        },
    ));

    assert!(
        datagram
            .send("dns.example".into(), 53, b"query".to_vec())
            .await
            .is_err()
    );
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
}

#[tokio::test]
async fn shadowsocks_udp_port_is_used_with_a_datagram_underlying() {
    let server = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let server_port = server.local_addr().unwrap().port();
    let server_task = tokio::spawn(async move {
        let crypto = SsAead2017Udp::new(SsMethod::Aes128Gcm, "test-password");
        let mut buffer = [0u8; 2048];
        let (length, peer) = server.recv_from(&mut buffer).await.unwrap();
        let (host, port, payload) = crypto.open(&buffer[..length]).unwrap();
        assert_eq!(
            (host.as_str(), port, payload.as_slice()),
            ("origin.test", 53, b"ping".as_slice())
        );
        let response = crypto.seal(&host, port, &payload).unwrap();
        server.send_to(&response, peer).await.unwrap();
    });
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
Outer = ss, 127.0.0.1, 1, encrypt-method=aes-128-gcm, password=test-password, udp-relay=true, udp-port={server_port}, underlying-proxy=DIRECT
"#
    ));
    let mut datagram = open_policy_datagram(
        &engine,
        "Outer",
        "origin.test",
        Vec::new(),
        Duration::from_secs(2),
        engine.dial_options(),
        None,
    )
    .await
    .unwrap();

    datagram
        .send("origin.test".into(), 53, b"ping".to_vec())
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(2), datagram.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (reply.0.as_str(), reply.1, reply.2.as_slice()),
        ("origin.test", 53, b"ping".as_slice())
    );
    server_task.await.unwrap();
    #[cfg(target_os = "macos")]
    {
        let observed = engine.runtime_metrics().interface_traffic_snapshot();
        assert_eq!(observed.interfaces.len(), 1);
        assert_eq!(observed.interfaces[0].0, "lo0");
        assert_eq!(
            observed.interfaces[0].1.sent_bytes,
            observed.interfaces[0].1.received_bytes
        );
        assert!(
            observed.interfaces[0].1.sent_bytes > 4,
            "count encrypted physical bytes below the outer datagram framing"
        );
        assert_eq!(
            observed.udp_unattributed,
            spike_transport::PhysicalTrafficSnapshot::default()
        );
    }
}

#[tokio::test]
#[cfg(target_os = "macos")]
async fn native_shadowsocks_udp_counts_wire_bytes_before_decryption_and_invalid_reply_rejection() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for (method_name, method) in [("none", SsMethod::None), ("aes-128-gcm", SsMethod::Aes128Gcm)] {
            let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let server_port = server.local_addr().unwrap().port();
            let server_task = tokio::spawn(async move {
                let mut crypto = SsUdpCrypto::new(method, "mock-secret").unwrap();
                let mut buffer = [0; 4096];
                let (bytes, source) = server.recv_from(&mut buffer).await.unwrap();
                let (host, port, payload) = crypto.open(&buffer[..bytes]).unwrap();
                assert_eq!((host.as_str(), port, payload.as_slice()), ("origin.example.test", 53, b"ping".as_slice()));
                let response = crypto.seal(&host, port, b"response").unwrap();
                server.send_to(b"bad", source).await.unwrap();
                server.send_to(&response, source).await.unwrap();
                (bytes, 3 + response.len())
            });
            let engine = engine_from_profile(&format!(
                "[Proxy]\nLeaf = ss, 127.0.0.1, {server_port}, encrypt-method={method_name}, password=mock-secret, udp-relay=true\n"
            ));
            let mut datagram = open_policy_datagram(&engine, "Leaf", "origin.example.test", Vec::new(), Duration::from_secs(2), engine.dial_options(), None).await.unwrap();
            datagram.send("origin.example.test".into(), 53, b"ping".to_vec()).await.unwrap();
            let reply = datagram.recv().await.unwrap();
            assert_eq!((reply.0.as_str(), reply.1, reply.2.as_slice()), ("origin.example.test", 53, b"response".as_slice()));
            let (sent, received) = server_task.await.unwrap();
            let metrics = engine.runtime_metrics();
            drop(datagram);
            drop(engine);
            let observed = metrics.interface_traffic_snapshot();
            assert_eq!(observed.interfaces, vec![("lo0".into(), spike_transport::PhysicalTrafficSnapshot { received_bytes: received as u64, sent_bytes: sent as u64 })]);
            assert_eq!(observed.udp_unattributed, spike_transport::PhysicalTrafficSnapshot::default());
            assert_eq!(observed.unattributed, spike_transport::PhysicalTrafficSnapshot::default());
        }
    }).await.unwrap();
}

#[tokio::test]
#[cfg(target_os = "macos")]
async fn direct_datagrams_keep_their_engine_owner_across_workers_and_socket_closure() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let profile = parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
        let engine = PolicyEngine::with_dial_opts(
            PolicyTable::from_profile(&profile).unwrap(),
            DialOptions {
                ipv6: true,
                ..Default::default()
            },
        );
        let other = engine_from_profile("[Rule]\nFINAL,DIRECT\n");
        let metrics = engine.runtime_metrics();
        let mut datagram = open_policy_datagram(
            &engine,
            "DIRECT",
            "127.0.0.1",
            Vec::new(),
            Duration::from_secs(2),
            engine.dial_options(),
            None,
        )
        .await
        .unwrap();
        let payload = vec![0x42; 4096];
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let peer = UdpSocket::bind(address).await.unwrap();
            let target = peer.local_addr().unwrap();
            datagram
                .send(target.ip().to_string(), target.port(), payload.clone())
                .await
                .unwrap();
            let mut buffer = vec![0; 65535];
            let (bytes, source) =
                tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
                    .await
                    .expect("DIRECT did not send to the selected address family")
                    .unwrap();
            assert_eq!(&buffer[..bytes], &payload);
            peer.send_to(b"reply", source).await.unwrap();
            let (_, port, response) = datagram.recv().await.unwrap();
            assert_eq!(port, target.port());
            assert_eq!(response, b"reply");
        }
        drop(datagram);
        drop(engine);
        let observed = metrics.interface_traffic_snapshot();
        assert_eq!(
            observed.interfaces,
            vec![(
                "lo0".into(),
                spike_transport::PhysicalTrafficSnapshot {
                    received_bytes: 10,
                    sent_bytes: 8192
                }
            )]
        );
        assert!(
            other
                .runtime_metrics()
                .interface_traffic_snapshot()
                .interfaces
                .is_empty()
        );
        assert_eq!(
            observed.unattributed,
            spike_transport::PhysicalTrafficSnapshot::default()
        );
        assert_eq!(
            observed.udp_unattributed,
            spike_transport::PhysicalTrafficSnapshot::default()
        );
        assert!(
            crate::runtime::stats::RuntimeMetrics::new()
                .interface_traffic_snapshot()
                .interfaces
                .is_empty()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn datagram_underlying_uses_proxy_endpoint_bootstrap_resolution() {
    let server = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let server_port = server.local_addr().unwrap().port();
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
Outer = ss, localhost, 1, encrypt-method=aes-128-gcm, password=test-password, udp-relay=true, udp-port={server_port}, underlying-proxy=DIRECT
"#
    ));
    let destination_resolver = DnsResolver::new(crate::runtime::dns::DnsConfig {
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    });
    let mut datagram = open_policy_datagram_inner(
        &engine,
        "Outer",
        "origin.test",
        Vec::new(),
        Duration::from_secs(2),
        engine.dial_options(),
        DatagramResolvers {
            target: Some(destination_resolver),
            probe: None,
            suppress_smart_failure: Arc::new(AtomicBool::new(false)),
        },
    )
    .await
    .unwrap();

    datagram
        .send("origin.test".into(), 53, b"ping".to_vec())
        .await
        .unwrap();
    let mut buffer = [0u8; 2048];
    let (length, _) = tokio::time::timeout(Duration::from_secs(1), server.recv_from(&mut buffer))
        .await
        .expect("proxy endpoint was resolved with the destination resolver")
        .unwrap();
    let crypto = SsAead2017Udp::new(SsMethod::Aes128Gcm, "test-password");
    let (host, port, payload) = crypto.open(&buffer[..length]).unwrap();
    assert_eq!(
        (host.as_str(), port, payload.as_slice()),
        ("origin.test", 53, b"ping".as_slice())
    );
}

async fn assert_underlying_group_probe_uses_configured_dns(evaluate_before_use: bool) {
    let trap = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let trap_port = trap.local_addr().unwrap().port();
    let engine = engine_from_profile(&format!(
        r#"
[Proxy]
Outer = ss, 127.0.0.1, 1, encrypt-method=aes-128-gcm, password=test-password, udp-relay=true, underlying-proxy=Transport
[Proxy Group]
Transport = url-test, DIRECT, url=http://localhost:{trap_port}/probe, timeout=0.05, evaluate-before-use={evaluate_before_use}
"#
    ));
    let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig {
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    });

    let datagram = open_policy_datagram(
        &engine,
        "Outer",
        "origin.test",
        Vec::new(),
        Duration::from_secs(1),
        engine.dial_options(),
        Some(resolver),
    )
    .await
    .unwrap();

    assert!(
        tokio::time::timeout(Duration::from_millis(150), trap.accept())
            .await
            .is_err(),
        "underlying group probe fell back to the system localhost mapping"
    );
    drop(datagram);
}

#[tokio::test]
async fn evaluated_underlying_group_probe_keeps_runtime_resolver() {
    assert_underlying_group_probe_uses_configured_dns(true).await;
}

#[tokio::test]
async fn background_underlying_group_probe_keeps_runtime_resolver() {
    assert_underlying_group_probe_uses_configured_dns(false).await;
}

#[tokio::test]
async fn socks5_and_shadowsocks_require_udp_relay_opt_in() {
    for policy in [
        "Proxy = socks5, 127.0.0.1, 1080",
        "Proxy = ss, 127.0.0.1, 8388, encrypt-method=aes-128-gcm, password=x",
        "Proxy = h2-connect, proxy.example.test, 443",
    ] {
        let engine = engine_from_profile(&format!("[Proxy]\n{policy}\n"));
        let error = open_policy_datagram(
            &engine,
            "Proxy",
            "origin.test",
            Vec::new(),
            Duration::from_secs(1),
            engine.dial_options(),
            None,
        )
        .await
        .err()
        .expect("UDP relay without opt-in must fail");
        assert!(
            error
                .to_string()
                .contains("does not support UDP (udp-policy-not-supported-behaviour=REJECT)"),
            "{error:#}"
        );
    }
}

#[tokio::test]
#[cfg(target_os = "macos")]
async fn wireguard_native_and_policy_transports_keep_engine_wire_accounting() {
    struct ScopeCleanup(String);
    impl Drop for ScopeCleanup {
        fn drop(&mut self) {
            crate::runtime::outbound::wireguard::clear_session_scopes(&self.0);
        }
    }

    tokio::time::timeout(Duration::from_secs(5), async {
        let mut retained = Vec::new();
        for underlying in [None, Some("Relay")] {
            let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let endpoint = server.local_addr().unwrap();
            let private = boringtun::x25519::StaticSecret::from([1; 32]);
            let peer_private = boringtun::x25519::StaticSecret::from([2; 32]);
            let peer_public = boringtun::x25519::PublicKey::from(&peer_private);
            let encode = |bytes: &[u8]| {
                base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes)
            };
            let option =
                underlying.map_or(String::new(), |name| format!(", underlying-proxy={name}"));
            let engine = engine_from_profile(&format!(
                "[WireGuard Mock]\nprivate-key = {}\nself-ip = 192.0.2.2\n\
             peer = (public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = {endpoint})\n\
             [Proxy]\nRelay = direct\nLeaf = wireguard, section-name=Mock{option}\n",
                encode(&private.to_bytes()),
                encode(peer_public.as_bytes()),
            ));
            let _cleanup = ScopeCleanup(engine.reusable_transport_scope("Leaf", underlying));
            let mut datagram = open_policy_datagram(
                &engine,
                "Leaf",
                "192.0.2.9",
                Vec::new(),
                Duration::from_secs(2),
                engine.dial_options(),
                None,
            )
            .await
            .unwrap();
            datagram
                .send("192.0.2.9".into(), 5353, b"query".to_vec())
                .await
                .unwrap();
            let mut buffer = [0; 2048];
            let (sent, peer) = server.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..4], &[1, 0, 0, 0]);
            assert_eq!(sent, 148);
            server.send_to(b"bad", peer).await.unwrap();
            let metrics = engine.runtime_metrics();
            let observed = tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    let observed = metrics.interface_traffic_snapshot();
                    if observed
                        .interfaces
                        .iter()
                        .any(|(_, bytes)| bytes.received_bytes == 3)
                    {
                        break observed;
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await;
            drop(datagram);
            let observed = observed.expect("the owning engine did not observe rejected peer bytes");
            assert_eq!(
                observed.interfaces,
                vec![(
                    "lo0".into(),
                    spike_transport::PhysicalTrafficSnapshot {
                        sent_bytes: sent as u64,
                        received_bytes: 3
                    },
                )]
            );
            assert_eq!(observed.udp_unattributed, Default::default());
            assert_eq!(observed.unattributed, Default::default());
            retained.push((metrics, observed));
        }
        for (metrics, expected) in retained {
            assert_eq!(metrics.interface_traffic_snapshot(), expected);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reload_keeps_unchanged_wireguard_session_and_moves_its_transport() {
    use boringtun::noise::{Tunn, TunnResult};
    use boringtun::x25519::{PublicKey, StaticSecret};

    struct ScopeCleanup(Vec<String>);
    impl Drop for ScopeCleanup {
        fn drop(&mut self) {
            for prefix in &self.0 {
                crate::runtime::outbound::wireguard::clear_session_scopes(prefix);
            }
        }
    }

    tokio::time::timeout(Duration::from_secs(10), async {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = server.local_addr().unwrap();
        let private = StaticSecret::from([5; 32]);
        let public = PublicKey::from(&private);
        let peer_private = StaticSecret::from([6; 32]);
        let peer_public = PublicKey::from(&peer_private);
        let encode = |bytes: &[u8]| {
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes)
        };
        let profile = |other_port: u16, leaf_option: &str| {
            format!(
                "[WireGuard Mock]\nprivate-key = {}\nself-ip = 192.0.2.2\n\
                 peer = (public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = {endpoint})\n\
                 [Proxy]\nRelay = direct\nOther = socks5, 127.0.0.1, {other_port}\n\
                 Leaf = wireguard, section-name=Mock, underlying-proxy=Relay{leaf_option}\n",
                encode(&private.to_bytes()),
                encode(peer_public.as_bytes()),
            )
        };
        // The peer answers the handshake and reports where each tunnel
        // packet came from.
        let (sources_tx, mut sources) = tokio::sync::mpsc::unbounded_channel();
        let responder = tokio::spawn(async move {
            let mut tunnel = Tunn::new(peer_private, public, None, None, 7, None);
            let mut received = vec![0; 2048];
            let mut output = vec![0; 2048];
            loop {
                let (length, source) = server.recv_from(&mut received).await.unwrap();
                let mut packet = &received[..length];
                loop {
                    match tunnel.decapsulate(Some(source.ip()), packet, &mut output) {
                        TunnResult::WriteToNetwork(reply) => {
                            server.send_to(reply, source).await.unwrap();
                            packet = &[];
                        }
                        TunnResult::WriteToTunnelV4(..) => {
                            let _ = sources_tx.send(source);
                            break;
                        }
                        _ => break,
                    }
                }
            }
        });
        let leaf_config = |engine: &Arc<PolicyEngine>| match &engine.table().leaves["Leaf"].outbound
        {
            Outbound::WireGuard(config) => Arc::clone(config),
            _ => unreachable!(),
        };
        let reused = async |engine: &Arc<PolicyEngine>| {
            let options = engine.dial_options();
            crate::runtime::outbound::wireguard::session_reused(
                engine.reusable_transport_scope("Leaf", Some("Relay")),
                leaf_config(engine),
                options.physical_identity(),
                options.ecn,
                None,
                || async { anyhow::bail!("session rebuilt") },
            )
            .await
        };
        let send = async |engine: &Arc<PolicyEngine>, payload: &[u8]| {
            let mut datagram = open_policy_datagram(
                engine,
                "Leaf",
                "192.0.2.9",
                Vec::new(),
                Duration::from_secs(2),
                engine.dial_options(),
                None,
            )
            .await
            .unwrap();
            datagram
                .send("192.0.2.9".into(), 5353, payload.to_vec())
                .await
                .unwrap();
            datagram
        };

        let first = engine_from_profile(&profile(1080, ""));
        let unrelated = engine_from_profile(&profile(1081, ""));
        let edited = engine_from_profile(&profile(1080, ", test-timeout=3"));
        let _cleanup = ScopeCleanup(
            [&first, &unrelated, &edited]
                .map(|engine| format!("{:p}:", Arc::as_ptr(engine)))
                .to_vec(),
        );
        let _first_datagram = send(&first, b"one").await;
        let original = sources.recv().await.unwrap();
        let session = reused(&first).await.unwrap();

        let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig::default());
        unrelated.adopt_tunnel_sessions(&first, &resolver);
        edited.adopt_tunnel_sessions(&first, &resolver);
        assert!(Arc::ptr_eq(&reused(&unrelated).await.unwrap(), &session));
        let error = reused(&edited).await.err().unwrap();
        assert!(error.to_string().contains("session rebuilt"), "{error:#}");

        let reopening = unrelated.activate_adopted_sessions(&resolver);
        first.retire();
        assert!(Arc::ptr_eq(&reused(&unrelated).await.unwrap(), &session));
        for task in reopening {
            task.await.unwrap();
        }
        // The kept tunnel now reaches the peer through the new engine's
        // underlying policy, without another handshake.
        let _moved_datagram = send(&unrelated, b"two").await;
        let moved = sources.recv().await.unwrap();
        assert_ne!(moved, original);
        assert_eq!(moved.ip(), original.ip());
        responder.abort();
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn native_snell_qpm_counts_wire_bytes_across_pre_establishment_datagrams() {
    tokio::time::timeout(Duration::from_secs(5), async {
        assert_snell_qpm_wire_traffic(Ipv4Addr::LOCALHOST.into(), false).await;
        assert_snell_qpm_wire_traffic(std::net::Ipv6Addr::LOCALHOST.into(), false).await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn snell_qpm_direct_underlying_counts_physical_bytes_once() {
    tokio::time::timeout(
        Duration::from_secs(5),
        assert_snell_qpm_wire_traffic(Ipv4Addr::LOCALHOST.into(), true),
    )
    .await
    .unwrap();
}

async fn assert_snell_qpm_wire_traffic(address: IpAddr, underlying: bool) {
    // Real loopback sockets carry the datagrams, so only `advance` may move
    // the paused clock past the rebind cooldown.
    let _clock = crate::runtime::test_harness::hold_paused_clock();
    let server = UdpSocket::bind(SocketAddr::new(address, 0)).await.unwrap();
    let port = server.local_addr().unwrap().port();
    let underlying_option = if underlying {
        ", underlying-proxy=DIRECT"
    } else {
        ""
    };
    let source = format!(
        "[Proxy]\nLeaf = snell, {address}, {port}, psk=mock-secret, version=5{underlying_option}\n"
    );
    let profile = parse_str(&source, &ParseOptions::default()).unwrap();
    let engine = PolicyEngine::with_dial_opts(
        PolicyTable::from_profile(&profile).unwrap(),
        DialOptions {
            ipv6: true,
            ..Default::default()
        },
    );
    let mut datagram = open_policy_datagram(
        &engine,
        "Leaf",
        "origin.example.test",
        Vec::new(),
        Duration::from_secs(2),
        engine.dial_options(),
        None,
    )
    .await
    .unwrap();
    let mut initial = vec![0xc0, 0, 0, 0, 1];
    initial.resize(1200, 0x11);
    let mut split_initial = vec![0xc0, 0, 0, 0, 1];
    split_initial.resize(1240, 0x22);
    let envelope_length = crate::runtime::outbound::snell::encode_quic_proxy_envelope(
        b"mock-secret",
        "origin.example.test",
        443,
        &initial,
    )
    .unwrap()
    .len();
    let mut buffer = [0; 4096];
    // Back-to-back split ClientHello Initials (e.g. post-quantum X25519MLKEM768)
    // stay on one socket: datagram #1 is enveloped, datagram #2 is sent raw.
    datagram
        .send("origin.example.test".into(), 443, initial.clone())
        .await
        .unwrap();
    datagram
        .send("origin.example.test".into(), 443, split_initial.clone())
        .await
        .unwrap();
    let (length, mut peer) = server.recv_from(&mut buffer).await.unwrap();
    assert_eq!(length, envelope_length);
    let mut sent = length;
    let (split_length, split_peer) = server.recv_from(&mut buffer).await.unwrap();
    assert_eq!(
        split_peer, peer,
        "split ClientHello Initial within cooldown must keep the same UDP socket"
    );
    assert_eq!(
        &buffer[..split_length],
        split_initial.as_slice(),
        "split ClientHello Initial within cooldown must be raw QUIC"
    );
    sent += split_length;
    // Non-Initial pre-establishment datagrams (e.g. QUIC v1 0-RTT) remain raw on
    // the active socket without rebinding.
    let zero_rtt = vec![0xd0, 0, 0, 0, 1, 0xaa, 0xbb];
    datagram
        .send("origin.example.test".into(), 443, zero_rtt.clone())
        .await
        .unwrap();
    let (length, same_peer) = server.recv_from(&mut buffer).await.unwrap();
    assert_eq!(
        &buffer[..length],
        zero_rtt.as_slice(),
        "subsequent non-Initial pre-establishment QPM datagrams on the same socket must be raw QUIC"
    );
    assert_eq!(
        peer, same_peer,
        "non-Initial pre-establishment QPM datagrams must keep the same UDP socket"
    );
    sent += length;
    // After the rebind cooldown elapses without a server reply, a retransmitted
    // QUIC Initial rebinds a fresh UDP socket and replays the buffered Initials
    // (packet #1 enveloped, packet #2 raw).
    tokio::time::advance(SNELL_QPM_INITIAL_REBIND_DELAY).await;
    datagram
        .send("origin.example.test".into(), 443, initial.clone())
        .await
        .unwrap();
    let (length, next_peer) = server.recv_from(&mut buffer).await.unwrap();
    assert_eq!(
        length, envelope_length,
        "retransmitted pre-establishment QUIC Initial after cooldown must be re-enveloped"
    );
    assert_ne!(
        peer, next_peer,
        "retransmitted pre-establishment QUIC Initial after cooldown must rebind a fresh UDP socket"
    );
    sent += length;
    let (replayed_split_len, replayed_split_peer) = server.recv_from(&mut buffer).await.unwrap();
    assert_eq!(
        replayed_split_peer, next_peer,
        "replayed split Initial must use the freshly bound UDP socket"
    );
    assert_eq!(
        &buffer[..replayed_split_len],
        split_initial.as_slice(),
        "replayed split Initial must be sent raw after the enveloped packet #1"
    );
    sent += replayed_split_len;
    peer = next_peer;
    let first_reply = b"first-reply";
    server.send_to(first_reply, peer).await.unwrap();
    let reply = datagram.recv().await.unwrap();
    assert_eq!(
        (reply.0.as_str(), reply.1, reply.2.as_slice()),
        ("origin.example.test", 443, first_reply.as_slice())
    );
    let following = b"\x40next-data";
    datagram
        .send("origin.example.test".into(), 443, following.to_vec())
        .await
        .unwrap();
    let (length, source) = server.recv_from(&mut buffer).await.unwrap();
    assert_eq!((&buffer[..length], source), (following.as_slice(), peer));
    sent += length;
    server.send_to(b"reply", peer).await.unwrap();
    assert_eq!(datagram.recv().await.unwrap().2, b"reply");
    let metrics = engine.runtime_metrics();
    drop(datagram);
    drop(engine);
    #[cfg(target_os = "macos")]
    {
        let observed = metrics.interface_traffic_snapshot();
        assert_eq!(
            observed.interfaces,
            vec![(
                "lo0".into(),
                spike_transport::PhysicalTrafficSnapshot {
                    sent_bytes: sent as u64,
                    received_bytes: (first_reply.len() + 5) as u64,
                },
            )]
        );
        assert_eq!(observed.udp_unattributed, Default::default());
        assert_eq!(observed.unattributed, Default::default());
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (metrics, sent);
}

#[tokio::test]
async fn socks5_udp_can_use_direct_as_datagram_underlying() {
    tokio::time::timeout(
        Duration::from_secs(5),
        assert_socks5_udp_wire_traffic(Ipv4Addr::LOCALHOST.into(), true),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn native_socks5_udp_counts_its_control_and_datagram_transports_once() {
    tokio::time::timeout(Duration::from_secs(5), async {
        assert_socks5_udp_wire_traffic(Ipv4Addr::LOCALHOST.into(), false).await;
        assert_socks5_udp_wire_traffic(std::net::Ipv6Addr::LOCALHOST.into(), false).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
#[cfg(target_os = "macos")]
async fn h2_udp_failed_tls_counts_wire_bytes_for_its_engine() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = [0; 4096];
            let first = socket.read(&mut buffer).await.unwrap();
            assert!(first > 0);
            let response = b"invalid tls";
            socket.write_all(response).await.unwrap();
            let mut remainder = Vec::new();
            socket.read_to_end(&mut remainder).await.unwrap();
            (first + remainder.len(), response.len())
        });
        let engine = engine_from_profile(&format!(
            "[Proxy]\nLeaf = h2-connect, 127.0.0.1, {port}, sni=proxy.example.test, udp-relay=true\n"
        ));
        let unrelated = crate::runtime::stats::RuntimeMetrics::new();
        let mut datagram = unrelated
            .tcp_traffic_context()
            .scope(open_policy_datagram(
                &engine,
                "Leaf",
                "origin.example.test",
                Vec::new(),
                Duration::from_secs(2),
                engine.dial_options(),
                None,
            ))
            .await
            .unwrap();
        datagram
            .send("origin.example.test".into(), 53, b"query".to_vec())
            .await
            .unwrap();
        let (sent, received) = peer.await.unwrap();
        drop(datagram);
        let observed = engine.runtime_metrics().interface_traffic_snapshot();
        assert_eq!(
            observed.interfaces,
            vec![(
                "lo0".into(),
                spike_transport::PhysicalTrafficSnapshot {
                    sent_bytes: sent as u64,
                    received_bytes: received as u64,
                },
            )]
        );
        assert_eq!(
            observed.unattributed,
            spike_transport::PhysicalTrafficSnapshot::default()
        );
        assert_eq!(
            observed.udp_unattributed,
            spike_transport::PhysicalTrafficSnapshot::default()
        );
        assert_eq!(unrelated.interface_traffic_snapshot(), Default::default());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_udp_flow_workers_retire_with_their_connector_scope() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let context = crate::runtime::dns::ConnectorDnsContext::new(None);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let engine = engine_from_profile(&format!(
            "[Proxy]\nLeaf = h2-connect, 127.0.0.1, {port}, sni=proxy.example.test, udp-relay=true\n"
        ));
        let datagram = context
            .scope(async {
                let mut datagram = open_policy_datagram(
                    &engine,
                    "Leaf",
                    "origin.example.test",
                    Vec::new(),
                    Duration::from_secs(30),
                    engine.dial_options(),
                    None,
                )
                .await
                .unwrap();
                datagram
                    .send("origin.example.test".into(), 53, b"query".to_vec())
                    .await
                    .unwrap();
                datagram
            })
            .await;
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut client_hello = [0; 4096];
        assert!(peer.read(&mut client_hello).await.unwrap() > 0);
        context.retire_tasks(Duration::from_secs(1)).await.unwrap();
        let mut remaining = Vec::new();
        peer.read_to_end(&mut remaining).await.unwrap();
        drop(datagram);
    })
    .await
    .unwrap();
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn native_quinn_udp_handshakes_keep_engine_ownership_and_retire_with_the_flow() {
    tokio::time::timeout(Duration::from_secs(8), async {
        for protocol in ["hysteria2", "tuic"] {
            for address in [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)] {
                let peer = UdpSocket::bind(SocketAddr::new(address, 0)).await.unwrap();
                let port = peer.local_addr().unwrap().port();
                let auth = if protocol == "hysteria2" { "password=mock-secret" } else { "token=mock-token" };
                let profile = parse_str(&format!(
                    "[Proxy]\nLeaf = {protocol}, {address}, {port}, {auth}, sni=proxy.example.test, skip-cert-verify=true, udp-relay=true\n"
                ), &ParseOptions::default()).unwrap();
                let engine = PolicyEngine::with_dial_opts(
                    PolicyTable::from_profile(&profile).unwrap(),
                    DialOptions { ipv6: true, ..Default::default() },
                );
                let (first_tx, first_rx) = oneshot::channel();
                let (stop_tx, stop_rx) = oneshot::channel();
                let peer_worker = tokio::spawn(async move {
                    let mut first_tx = Some(first_tx);
                    let mut stop_rx = stop_rx;
                    let mut buffer = [0; 65536];
                    let mut received = 0;
                    loop {
                        tokio::select! {
                            _ = &mut stop_rx => break,
                            packet = peer.recv_from(&mut buffer) => {
                                let (bytes, source) = packet.unwrap();
                                received += bytes;
                                if let Some(first_tx) = first_tx.take() {
                                    assert!(bytes >= 1200);
                                    peer.send_to(b"bad", source).await.unwrap();
                                    first_tx.send(()).unwrap();
                                }
                            }
                        }
                    }
                    // The client scope is retired before stop. Drain already
                    // queued packets without depending on Tokio readiness flags.
                    let peer = peer.into_std().unwrap();
                    while let Ok((bytes, _)) = peer.recv_from(&mut buffer) {
                        received += bytes;
                    }
                    received
                });
                let context = crate::runtime::dns::ConnectorDnsContext::new(None);
                let unrelated = crate::runtime::stats::RuntimeMetrics::new();
                let datagram = unrelated.outbound_traffic_context().scope(context.scope(async {
                    let mut datagram = open_policy_datagram(
                        &engine, "Leaf", "origin.example.test", Vec::new(),
                        Duration::from_secs(30), engine.dial_options(), None,
                    ).await.unwrap();
                    datagram.send("origin.example.test".into(), 53, b"query".to_vec()).await.unwrap();
                    datagram
                })).await;
                tokio::time::timeout(Duration::from_secs(2), first_rx).await
                    .unwrap_or_else(|_| panic!("{protocol} {address}: no initial datagram")).unwrap();
                let metrics = engine.runtime_metrics();
                tokio::time::timeout(Duration::from_secs(2), async { loop {
                    let observed = metrics.interface_traffic_snapshot();
                    if observed.interfaces.iter().any(|(_, counters)| counters.received_bytes == 3) { break; }
                    tokio::task::yield_now().await;
                }}).await.unwrap_or_else(|_| panic!("{protocol} {address}: raw reply not counted: {:?}", metrics.interface_traffic_snapshot()));
                // Keep the public handle alive: retiring its worker scope must
                // still release the handshake endpoint and all Quinn jobs.
                context.retire_tasks(Duration::from_secs(1)).await.unwrap();
                stop_tx.send(()).unwrap();
                let wire_sent = peer_worker.await.unwrap();
                let observed = metrics.interface_traffic_snapshot();
                assert_eq!(observed.interfaces, vec![("lo0".into(), spike_transport::PhysicalTrafficSnapshot {
                    sent_bytes: wire_sent as u64, received_bytes: 3,
                })]);
                assert_eq!(observed.udp_unattributed, Default::default());
                assert_eq!(observed.unattributed, Default::default());
                assert_eq!(unrelated.interface_traffic_snapshot(), Default::default());
                drop(datagram);
            }
        }
    }).await.unwrap();
}

async fn assert_socks5_udp_wire_traffic(address: IpAddr, underlying: bool) {
    let control_listener = tokio::net::TcpListener::bind(SocketAddr::new(address, 0))
        .await
        .unwrap();
    let control_port = control_listener.local_addr().unwrap().port();
    let relay = UdpSocket::bind(SocketAddr::new(address, 0)).await.unwrap();
    let relay_port = relay.local_addr().unwrap().port();
    let (wire_tx, wire_rx) = oneshot::channel();
    let server_task = tokio::spawn(async move {
        let (mut control, _) = control_listener.accept().await.unwrap();
        let mut greeting = [0u8; 3];
        control.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [0x05, 0x01, 0x00]);
        control.write_all(&[0x05, 0x00]).await.unwrap();

        let mut associate = [0u8; 10];
        control.read_exact(&mut associate).await.unwrap();
        assert_eq!(&associate[..4], &[0x05, 0x03, 0x00, 0x01]);
        let mut response = vec![0x05, 0x00, 0x00];
        response.extend_from_slice(&encode_addr(&address.to_string(), relay_port).unwrap());
        control.write_all(&response).await.unwrap();

        let mut packet = [0u8; 2048];
        let (length, peer) = relay.recv_from(&mut packet).await.unwrap();
        let (host, port, payload) = parse_socks5_udp(&packet[..length]).unwrap();
        assert_eq!(
            (host.as_str(), port, payload),
            ("origin.test", 53, b"ping".as_slice())
        );
        let reply = encode_socks5_udp(&host, port, payload).unwrap();
        relay.send_to(b"bad", peer).await.unwrap();
        relay.send_to(&reply, peer).await.unwrap();
        wire_tx
            .send((13 + length, 2 + response.len() + 3 + reply.len()))
            .unwrap();
        let mut closed = [0; 1];
        assert_eq!(control.read(&mut closed).await.unwrap(), 0);
    });
    let underlying = if underlying {
        ", underlying-proxy=DIRECT"
    } else {
        ""
    };
    let profile = parse_str(
        &format!(
            "[Proxy]\nOuter = socks5, {address}, {control_port}, udp-relay=true{underlying}\n"
        ),
        &ParseOptions::default(),
    )
    .unwrap();
    let engine = PolicyEngine::with_dial_opts(
        PolicyTable::from_profile(&profile).unwrap(),
        DialOptions {
            ipv6: address.is_ipv6(),
            ..Default::default()
        },
    );
    let mut datagram = open_policy_datagram(
        &engine,
        "Outer",
        "origin.test",
        Vec::new(),
        Duration::from_secs(2),
        engine.dial_options(),
        None,
    )
    .await
    .unwrap();

    datagram
        .send("origin.test".into(), 53, b"ping".to_vec())
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(2), datagram.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (reply.0.as_str(), reply.1, reply.2.as_slice()),
        ("origin.test", 53, b"ping".as_slice())
    );
    let (sent, received) = wire_rx.await.unwrap();
    let metrics = engine.runtime_metrics();
    drop(datagram);
    server_task.await.unwrap();
    #[cfg(target_os = "macos")]
    {
        let observed = metrics.interface_traffic_snapshot();
        assert_eq!(
            observed.interfaces,
            vec![(
                "lo0".into(),
                spike_transport::PhysicalTrafficSnapshot {
                    received_bytes: received as u64,
                    sent_bytes: sent as u64
                }
            )]
        );
        assert_eq!(
            observed.udp_unattributed,
            spike_transport::PhysicalTrafficSnapshot::default()
        );
        assert_eq!(
            observed.unattributed,
            spike_transport::PhysicalTrafficSnapshot::default()
        );
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (metrics, sent, received);
}

#[tokio::test]
async fn quinn_socket_preserves_datagrams_over_a_policy() {
    use quinn::AsyncUdpSocket;
    use spike_quic::quinn_datagram::PolicyUdpSocket;
    use std::future::poll_fn;
    use std::io::IoSliceMut;

    let (peer, echo_task) = spawn_udp_echo_once().await;
    let engine = engine_from_profile("[Proxy]\n");
    let datagram = open_policy_datagram(
        &engine,
        "DIRECT",
        "127.0.0.1",
        Vec::new(),
        Duration::from_secs(2),
        engine.dial_options(),
        None,
    )
    .await
    .unwrap();
    let socket = engine
        .runtime_metrics()
        .outbound_traffic_context()
        .scope(async { PolicyUdpSocket::new(datagram, "127.0.0.1".to_string(), peer) })
        .await;
    socket
        .try_send(&quinn::udp::Transmit {
            destination: peer,
            ecn: None,
            contents: b"quic packet",
            segment_size: None,
            src_ip: None,
        })
        .unwrap();

    let mut received = [0u8; 64];
    let mut metadata = [quinn::udp::RecvMeta::default()];
    let count = tokio::time::timeout(
        Duration::from_secs(2),
        poll_fn(|cx| {
            let mut buffers = [IoSliceMut::new(&mut received)];
            socket.poll_recv(cx, &mut buffers, &mut metadata)
        }),
    )
    .await
    .unwrap()
    .unwrap();

    assert_eq!(count, 1);
    assert_eq!(&received[..metadata[0].len], b"quic packet");
    assert_eq!(metadata[0].addr, peer);
    echo_task.await.unwrap();

    #[cfg(target_os = "macos")]
    {
        let observed = engine.runtime_metrics().interface_traffic_snapshot();
        assert_eq!(
            observed.interfaces,
            vec![(
                "lo0".into(),
                spike_transport::PhysicalTrafficSnapshot {
                    sent_bytes: 11,
                    received_bytes: 11,
                }
            )]
        );
        assert_eq!(observed.udp_unattributed, Default::default());
    }
}

#[tokio::test]
async fn datagram_underlying_supports_five_recursive_layers() {
    let (echo_addr, echo_task) = spawn_udp_echo_once().await;
    let echo_port = echo_addr.port();

    let mut ports = Vec::new();
    let mut servers = Vec::new();
    for _ in 0..5 {
        let (port, task) = spawn_one_packet_ss_udp_proxy().await;
        ports.push(port);
        servers.push(task);
    }
    let mut profile = String::from("[Proxy]\n");
    for (index, port) in ports.iter().enumerate() {
        let underlying = if index + 1 == ports.len() {
            "DIRECT".to_string()
        } else {
            format!("Layer{}", index + 2)
        };
        profile.push_str(&format!(
                "Layer{} = ss, 127.0.0.1, {port}, encrypt-method=aes-128-gcm, password=test-password, udp-relay=true, underlying-proxy={underlying}\n",
                index + 1
            ));
    }
    let engine = engine_from_profile(&profile);
    let mut datagram = open_policy_datagram(
        &engine,
        "Layer1",
        "127.0.0.1",
        Vec::new(),
        Duration::from_secs(5),
        engine.dial_options(),
        None,
    )
    .await
    .unwrap();
    datagram
        .send("127.0.0.1".into(), echo_port, b"five layers".to_vec())
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), datagram.recv())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(reply.0, "127.0.0.1");
    assert_eq!(reply.1, echo_port);
    assert_eq!(reply.2, b"five layers");
    for server in servers {
        server.await.unwrap();
    }
    echo_task.await.unwrap();
}

#[test]
fn datagram_underlying_cycle_is_rejected_before_runtime() {
    let profile = parse_str(
        r#"
[Proxy]
A = ss, 127.0.0.1, 10001, encrypt-method=aes-128-gcm, password=x, udp-relay=true, underlying-proxy=B
B = ss, 127.0.0.1, 10002, encrypt-method=aes-128-gcm, password=x, udp-relay=true, underlying-proxy=A
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let error = PolicyTable::from_profile(&profile).unwrap_err();

    assert!(
        format!("{error:#}").contains("A -> B -> A"),
        "unexpected error: {error:#}"
    );
}
