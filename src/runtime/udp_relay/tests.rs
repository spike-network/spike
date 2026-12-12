use super::*;
use crate::profile::{ParseOptions, parse_str};
use crate::runtime::group::policy_identity_key;
use crate::runtime::inbound::InboundCtx;
use crate::runtime::inbound::socks5_udp::{
    AssociationRuntimeState, CachedUdpRoute, MAX_ROUTE_CACHE_ENTRIES, MAX_SESSIONS_PER_ASSOCIATE,
    OPENING_QUEUE_MAX, SessionKey, UdpTransportIdentity, bind_udp_source, run_socks5_udp_associate,
    udp_session_key,
};
use crate::runtime::policy::PolicyTable;
use std::net::{IpAddr, Ipv4Addr};

mod wireguard_reopen;

#[test]
fn quic_initial_detection_handles_v1_and_v2_packet_types() {
    let mut v1 = vec![0xc0, 0, 0, 0, 1];
    v1.resize(1200, 0);
    assert!(is_quic_initial(&v1));

    let mut v2 = vec![0xd0];
    v2.extend_from_slice(&0x6b33_43cf_u32.to_be_bytes());
    v2.resize(1200, 0);
    assert!(is_quic_initial(&v2));

    v1[0] = 0xe0; // v1 Handshake
    assert!(!is_quic_initial(&v1));
    v2[0] = 0xc0; // v2 Retry
    assert!(!is_quic_initial(&v2));
    assert!(!is_quic_initial(&[0xc0, 0, 0, 0, 0]));
    assert!(!is_quic_initial(&[0x40, 0, 0, 0, 1]));
}

#[test]
fn ss_none_udp_is_plaintext_addr_payload() {
    let mut crypto = SsUdpCrypto::new(SsMethod::None, "").unwrap();
    let packet = crypto.seal("origin.test", 5353, b"hello").unwrap();
    // Plaintext: starts with a SOCKS5-style domain address.
    assert_eq!(packet[0], 0x03); // ATYP domain
    assert_eq!(packet[1], 11); // "origin.test"
    let (host, port, data) = crypto.open(&packet).unwrap();
    assert_eq!(host, "origin.test");
    assert_eq!(port, 5353);
    assert_eq!(data, b"hello");
}

fn engine_from_profile(source: &str) -> Arc<PolicyEngine> {
    let profile = parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
    engine.attach_datagram_opener(crate::runtime::udp_relay::datagram_opener());
    engine
}

fn addr(a: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, a)), port)
}

#[tokio::test]
async fn socks_udp_records_protocol_without_mixing_destinations() {
    use crate::runtime::snapshot::{RuntimeStores, load_snapshot};

    let root = std::env::temp_dir().join(format!("spike-udp-label-{:x}", rand::random::<u64>()));
    let directories = crate::runtime::RuntimeDirectories {
        cache_dir: root.join("cache"),
        state_dir: root.join("state"),
        runtime_dir: root.join("run"),
    };
    directories.prepare().unwrap();
    let profile = root.join("profile.conf");
    std::fs::write(
        &profile,
        "[Rule]\nPROTOCOL,STUN,DIRECT\nPROTOCOL,QUIC,DIRECT\nFINAL,DIRECT\n",
    )
    .unwrap();
    let stores = RuntimeStores::open(&profile, &directories.state_dir).await;
    let snapshot = load_snapshot(
        &profile,
        Vec::new(),
        &stores,
        &directories,
        crate::runtime::snapshot::StartupSnapshotOptions::new(
            &Default::default(),
            &crate::runtime::listen::ListenerSecurityConfig::new(Default::default(), false),
            &crate::runtime::stats::RuntimeMetrics::new(),
        ),
    )
    .await
    .unwrap();
    let conn_log = ConnectionLog::new(16);
    let (activity, _idle) = crate::runtime::inbound::ConnectionActivity::channel();
    let ctx = InboundCtx {
        router: Arc::clone(&snapshot.router),
        general: Arc::clone(&snapshot.general),
        dns: Arc::clone(&snapshot.dns),
        geoip: Arc::clone(&snapshot.geoip),
        proxy_auth: None,
        in_port: 0,
        activity,
        udp_session_idle_timeout: Duration::from_secs(30),
        http_inspect: Arc::clone(&snapshot.http_inspect),
        http_capture: conn_log.http_capture(),
        process: Default::default(),
    };
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = client.local_addr().unwrap();
    let mut state = AssociationRuntimeState::default();
    let mut stun = vec![0; 20];
    stun[1] = 1;
    stun[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
    let packets = [
        stun.clone(),
        stun,
        vec![0xc0, 0, 0, 0, 1, 0, 0],
        b"ordinary".to_vec(),
    ];
    let protocols = ["STUN", "STUN", "QUIC", "UDP"];
    let mut buffer = [0; 2048];
    let mut ports = Vec::new();
    for (index, first) in packets.into_iter().enumerate() {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = target.local_addr().unwrap().port();
        ports.push(port);
        for payload in [first, b"later ordinary packet".to_vec()] {
            state
                .dispatch_encoded_datagram_for_test(
                    &socket,
                    &encode_socks5_udp("127.0.0.1", port, &payload).unwrap(),
                    source,
                    &ctx,
                    &snapshot.engine,
                    &conn_log,
                )
                .unwrap();
            tokio::time::timeout(
                Duration::from_secs(5),
                state.drain_background_for_test(&socket, &ctx, &snapshot.engine, &conn_log),
            )
            .await
            .unwrap();
            let (size, peer) =
                tokio::time::timeout(Duration::from_secs(5), target.recv_from(&mut buffer))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&buffer[..size], payload);
            target.send_to(&buffer[..size], peer).await.unwrap();
            let size = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(parse_socks5_udp(&buffer[..size]).unwrap().2, payload);
            let route = state.cached_route_for_test("127.0.0.1", port).unwrap();
            assert_eq!(route.protocol, protocols[index]);
            assert_eq!(
                route.rule,
                ["PROTOCOL#0", "PROTOCOL#0", "PROTOCOL#1", "FINAL#2"][index]
            );
            assert_eq!(
                route.rule_value.as_deref(),
                if index < 3 {
                    Some(protocols[index])
                } else {
                    None
                }
            );
            state.expire_cached_route_for_test("127.0.0.1", port, UDP_ROUTE_CACHE_TTL);
        }
        assert_eq!(state.session_count_for_test(), [1, 1, 2, 3][index]);
    }
    let (_, live) = conn_log.snapshot_live().await;
    let mut labels = live
        .iter()
        .map(|row| row.protocol.as_deref())
        .collect::<Vec<_>>();
    labels.sort();
    assert_eq!(labels, [None, Some("QUIC"), Some("STUN")]);
    // The second STUN destination shares the first one's session record.
    let mut destinations = live
        .iter()
        .map(|row| (row.host.as_str(), row.port))
        .collect::<Vec<_>>();
    destinations.sort();
    let mut expected = [ports[0], ports[2], ports[3]].map(|port| ("127.0.0.1", port));
    expected.sort();
    assert_eq!(destinations, expected);
    state.shutdown().await;
    assert_eq!(conn_log.metrics().await.live, 0);
    let (_, recent) = conn_log.snapshot_recent().await;
    let mut labels = recent
        .iter()
        .map(|row| row.protocol.as_deref())
        .collect::<Vec<_>>();
    labels.sort();
    assert_eq!(labels, [None, Some("QUIC"), Some("STUN")]);
    stores.fake_ip.prepare_retirement().await.commit();
    std::fs::remove_dir_all(root).unwrap();
}

async fn bind_reserved_udp_socket() -> UdpSocket {
    for port in 19_500..19_600 {
        if let Ok(socket) = UdpSocket::bind(("127.0.0.1", port)).await {
            return socket;
        }
    }
    panic!("no free reserved test port");
}

/// Relays SOCKS-addressed UDP through a plaintext Shadowsocks stub and returns
/// the destination host each proxied datagram carried, in host order.
async fn proxied_udp_destinations(enabled: bool, hosts: &[&str]) -> Vec<(String, String)> {
    use crate::runtime::snapshot::{RuntimeStores, load_snapshot};

    let server = bind_reserved_udp_socket().await;
    let server_port = server.local_addr().unwrap().port();
    let (seen_tx, mut seen_rx) = mpsc::unbounded_channel();
    let server_task = tokio::spawn(async move {
        let mut crypto = SsUdpCrypto::new(SsMethod::None, "").unwrap();
        let mut packet = [0u8; 2048];
        loop {
            let (length, _) = server.recv_from(&mut packet).await.unwrap();
            let (host, _, _) = crypto.open(&packet[..length]).unwrap();
            if seen_tx.send(host).is_err() {
                return;
            }
        }
    });

    let root = std::env::temp_dir().join(format!("spike-udp-host-{:x}", rand::random::<u64>()));
    let directories = crate::runtime::RuntimeDirectories {
        cache_dir: root.join("cache"),
        state_dir: root.join("state"),
        runtime_dir: root.join("run"),
    };
    directories.prepare().unwrap();
    let profile = root.join("profile.conf");
    std::fs::write(
        &profile,
        format!(
            "[General]\nuse-local-host-item-for-proxy = {enabled}\n\
             [Proxy]\nRelay = ss, 127.0.0.1, {server_port}, encrypt-method=none, password=mock-secret, udp-relay=true\n\
             [Host]\nip.example.test = 192.0.2.70\n\
             alias.example.test = target.example.test\n\
             named.example.test = target.example.test, server:192.0.2.53\n\
             *.wild.example.test = wild-target.example.test\n\
             resolver.example.test = server:192.0.2.53\n\
             [Rule]\nFINAL,Relay\n"
        ),
    )
    .unwrap();
    let stores = RuntimeStores::open(&profile, &directories.state_dir).await;
    let snapshot = load_snapshot(
        &profile,
        Vec::new(),
        &stores,
        &directories,
        crate::runtime::snapshot::StartupSnapshotOptions::new(
            &Default::default(),
            &crate::runtime::listen::ListenerSecurityConfig::new(Default::default(), false),
            &crate::runtime::stats::RuntimeMetrics::new(),
        ),
    )
    .await
    .unwrap();
    let conn_log = ConnectionLog::new(16);
    let (activity, _idle) = crate::runtime::inbound::ConnectionActivity::channel();
    let ctx = InboundCtx {
        router: Arc::clone(&snapshot.router),
        general: Arc::clone(&snapshot.general),
        dns: Arc::clone(&snapshot.dns),
        geoip: Arc::clone(&snapshot.geoip),
        proxy_auth: None,
        in_port: 0,
        activity,
        udp_session_idle_timeout: Duration::from_secs(30),
        http_inspect: Arc::clone(&snapshot.http_inspect),
        http_capture: conn_log.http_capture(),
        process: Default::default(),
    };
    let socket = Arc::new(bind_reserved_udp_socket().await);
    let source = SocketAddr::from(([127, 0, 0, 1], 19_999));
    let mut state = AssociationRuntimeState::default();
    let mut seen = Vec::new();
    for host in hosts {
        state
            .dispatch_encoded_datagram_for_test(
                &socket,
                &encode_socks5_udp(host, 19_053, b"probe").unwrap(),
                source,
                &ctx,
                &snapshot.engine,
                &conn_log,
            )
            .unwrap();
        tokio::time::timeout(
            Duration::from_secs(5),
            state.drain_background_for_test(&socket, &ctx, &snapshot.engine, &conn_log),
        )
        .await
        .unwrap();
        let wire = tokio::time::timeout(Duration::from_secs(5), seen_rx.recv())
            .await
            .unwrap()
            .unwrap();
        seen.push((host.to_string(), wire));
    }
    let (_, live) = conn_log.snapshot_live().await;
    // Destinations sharing one proxy session share its record; either way
    // the record names an original host, never a mapped target.
    assert!(!live.is_empty());
    assert!(
        live.iter().all(|row| hosts.contains(&row.host.as_str())),
        "connection records keep the original host"
    );
    state.shutdown().await;
    server_task.abort();
    stores.fake_ip.prepare_retirement().await.commit();
    std::fs::remove_dir_all(root).unwrap();
    seen
}

#[tokio::test]
async fn proxied_udp_uses_local_host_targets_only_when_enabled() {
    let hosts = [
        "ip.example.test",
        "alias.example.test",
        "named.example.test",
        "one.wild.example.test",
        "resolver.example.test",
        "unmapped.example.test",
    ];
    let pairs = |wire: [&str; 6]| {
        hosts
            .iter()
            .zip(wire)
            .map(|(host, wire)| (host.to_string(), wire.to_string()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        proxied_udp_destinations(false, &hosts).await,
        pairs(hosts),
        "the option is off by default and every host goes to the proxy unchanged"
    );
    assert_eq!(
        proxied_udp_destinations(true, &hosts).await,
        pairs([
            "192.0.2.70",
            "target.example.test",
            "target.example.test",
            "wild-target.example.test",
            "resolver.example.test",
            "unmapped.example.test",
        ])
    );
}

#[tokio::test]
async fn system_wake_retires_udp_session_but_new_session_still_transfers() {
    let server = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let port = server.local_addr().unwrap().port();
    let engine = engine_from_profile(&format!(
        "[Proxy]\nProxy = ss, 127.0.0.1, {port}, encrypt-method=none, password=mock-secret, udp-relay=true\n"
    ));
    let log = ConnectionLog::new(16);
    let open = || async {
        let resolved = engine
            .resolve_udp_leaf("Proxy", "example.test")
            .await
            .unwrap();
        let (send, recv) = mpsc::channel(8);
        let handle = open_udp_session(
            UdpReplySink::Channel(send),
            UdpSessionLog {
                peer: "127.0.0.1:1000".into(),
                host: "example.test".into(),
                port: 443,
                kind: "socks5-udp",
                protocol: "UDP",
                process: Default::default(),
                client: None,
            },
            UdpSessionRoute {
                preferred_source_port: None,
                engine: Arc::clone(&engine),
                resolver: DnsResolver::new(crate::runtime::dns::DnsConfig::default()),
                policy: "Proxy".into(),
                group: "Proxy".into(),
                rule: "FINAL".into(),
                rule_value: None,
                matched_sub_rules: Vec::new(),
                leaf_name: resolved.leaf_name,
                leaf: resolved.leaf,
                smart_group: None,
                smart_target_host: "example.test".into(),
                group_choices: resolved.group_choices,
                dns: crate::runtime::ControlConnectionDnsDecision {
                    mode: "remote".into(),
                    addresses: vec![],
                },
                pre_matching: false,
            },
            Arc::clone(&log),
            Duration::from_secs(30),
            engine.dial_options(),
            None,
        )
        .await
        .unwrap();
        (handle, recv)
    };
    let (old, mut old_replies) = open().await;
    let cutoff = log.sleep_connection_cutoff();
    let (new, mut new_replies) = open().await;
    assert_eq!(log.cancel_before_system_wake(cutoff).await, 1);
    tokio::time::timeout(Duration::from_secs(1), async {
        while !old.is_closed() {
            tokio::task::yield_now().await;
        }
        assert!(old_replies.recv().await.is_none());
    })
    .await
    .unwrap();
    assert!(old.suppress_smart_failure.load(Ordering::Acquire));
    new.try_send("example.test".into(), 443, b"hello".to_vec())
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        let mut packet = [0; 1024];
        let (size, peer) = server.recv_from(&mut packet).await.unwrap();
        server.send_to(&packet[..size], peer).await.unwrap();
        let (_, _, reply) = new_replies.recv().await.unwrap();
        assert_eq!(reply, b"hello");
    })
    .await
    .unwrap();
    old.shutdown().await;
    new.shutdown().await;
    assert_eq!(log.metrics().await.live, 0);
    assert_eq!(log.metrics().await.failed_total, 0);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn udp_session_records_a_process_lookup_that_finishes_after_it_opens() {
    let target = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let app = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    app.connect(target.local_addr().unwrap()).unwrap();
    let process = crate::runtime::process::ProcessMetadataResolver::default()
        .resolve_for_routing(
            false,
            crate::runtime::process::TransportProtocol::Udp,
            app.local_addr().unwrap(),
            target.local_addr().unwrap(),
            crate::runtime::capture::gateway::GatewayClientScope::Local,
        )
        .await;
    assert_eq!(process.lookup, "pending");

    let engine = engine_from_profile("");
    let resolved = engine
        .resolve_udp_leaf("DIRECT", "example.test")
        .await
        .unwrap();
    let log = ConnectionLog::new(16);
    let (send, _replies) = mpsc::channel(8);
    let handle = open_udp_session(
        UdpReplySink::Channel(send),
        UdpSessionLog {
            peer: app.local_addr().unwrap().to_string(),
            host: "example.test".into(),
            port: 443,
            kind: "socks5-udp-session",
            protocol: "UDP",
            process,
            client: None,
        },
        UdpSessionRoute {
            preferred_source_port: None,
            engine: Arc::clone(&engine),
            resolver: DnsResolver::new(crate::runtime::dns::DnsConfig::default()),
            policy: "DIRECT".into(),
            group: "DIRECT".into(),
            rule: "FINAL".into(),
            rule_value: None,
            matched_sub_rules: Vec::new(),
            leaf_name: resolved.leaf_name,
            leaf: resolved.leaf,
            smart_group: None,
            smart_target_host: "example.test".into(),
            group_choices: resolved.group_choices,
            dns: crate::runtime::ControlConnectionDnsDecision {
                mode: "remote".into(),
                addresses: vec![],
            },
            pre_matching: false,
        },
        Arc::clone(&log),
        Duration::from_secs(30),
        engine.dial_options(),
        None,
    )
    .await
    .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let recorded = loop {
        let (_, live) = log.snapshot_live().await;
        if let Some(process) = live[0].process.clone() {
            break process;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "process was not backfilled"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(recorded.lookup, "matched");
    assert_eq!(recorded.pid, Some(std::process::id()));
    handle.shutdown().await;
}

#[tokio::test]
async fn vmess_udp_receives_replies_without_another_outbound_datagram() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (client, mut peer) = tokio::io::duplex(1024);
    let (send, receive) = mpsc::channel(1);
    let (reply_send, mut replies) = mpsc::channel(1);
    let flow = tokio::spawn(drive_vmess_udp_tunnel(
        AnyStream::new(client),
        ("example.test".to_string(), 53),
        receive,
        reply_send,
    ));

    send.send(b"query".to_vec()).await.unwrap();
    let mut query = [0u8; 5];
    peer.read_exact(&mut query).await.unwrap();
    assert_eq!(&query, b"query");

    tokio::time::sleep(Duration::from_millis(550)).await;
    peer.write_all(b"reply").await.unwrap();
    let reply = tokio::time::timeout(Duration::from_millis(100), replies.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, ("example.test".to_string(), 53, b"reply".to_vec()));

    flow.abort();
    let _ = flow.await;
}

#[test]
fn vmess_udp_only_keeps_tunnel_for_local_datagram_rejection() {
    let invalid = std::io::Error::new(std::io::ErrorKind::InvalidInput, "oversized datagram");
    let broken = std::io::Error::new(std::io::ErrorKind::BrokenPipe, "transport failed");

    assert!(!vmess_udp_failure_drops_tunnel(
        VmessUdpFailureStage::WriteDatagram,
        &invalid
    ));
    assert!(vmess_udp_failure_drops_tunnel(
        VmessUdpFailureStage::WriteDatagram,
        &broken
    ));
    assert!(vmess_udp_failure_drops_tunnel(
        VmessUdpFailureStage::Flush,
        &invalid
    ));
}

async fn spawn_dns_answer_sequence(answers: Vec<Option<[u8; 4]>>) -> (SocketAddr, JoinHandle<()>) {
    let dns = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let address = dns.local_addr().unwrap();
    let task = tokio::spawn(async move {
        for answer in answers {
            let mut query = [0u8; 512];
            let (length, peer) = dns.recv_from(&mut query).await.unwrap();
            let mut q_end = 12;
            while let Some(&label_len) = query[..length].get(q_end) {
                q_end += 1;
                if label_len == 0 {
                    break;
                }
                q_end += usize::from(label_len);
            }
            let q_end = (q_end + 4).min(length);
            let mut response = query[..q_end].to_vec();
            response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
            response[6..8].copy_from_slice(&u16::from(answer.is_some()).to_be_bytes());
            response[8..12].fill(0);
            if let Some(address) = answer {
                response.extend_from_slice(&[0xc0, 0x0c]);
                response.extend_from_slice(&1u16.to_be_bytes());
                response.extend_from_slice(&1u16.to_be_bytes());
                response.extend_from_slice(&60u32.to_be_bytes());
                response.extend_from_slice(&4u16.to_be_bytes());
                response.extend_from_slice(&address);
            }
            dns.send_to(&response, peer).await.unwrap();
        }
    });
    (address, task)
}

fn test_session_key(index: u64) -> SessionKey {
    SessionKey {
        client: addr(1, 40_000),
        protocol: "UDP",
        transport: Arc::new(UdpTransportIdentity {
            policy_key: "g".into(),
            leaf_name: format!("leaf-{index}"),
            leaf_generation: index,
            smart_group: None,
            smart_target_host: None,
        }),
    }
}

fn dummy_session_handle() -> UdpSessionHandle {
    let (tx, mut rx) = mpsc::channel(1);
    let (stop, mut stopped) = oneshot::channel();
    let suppress_smart_failure = Arc::new(AtomicBool::new(false));
    let task = tokio::spawn(async move {
        tokio::select! {
            _ = &mut stopped => {}
            _ = rx.recv() => {}
        }
    });
    UdpSessionHandle {
        tx: Some(tx),
        stop: Some(stop),
        task: Some(task),
        suppress_smart_failure,
        tracking: None,
    }
}

fn closed_session_handle() -> UdpSessionHandle {
    let (tx, rx) = mpsc::channel(1);
    drop(rx);
    let (stop, stopped) = oneshot::channel();
    drop(stopped);
    UdpSessionHandle {
        tx: Some(tx),
        stop: Some(stop),
        task: Some(tokio::spawn(async {})),
        suppress_smart_failure: Arc::new(AtomicBool::new(false)),
        tracking: None,
    }
}

struct DropNotify(Option<oneshot::Sender<()>>);

impl Drop for DropNotify {
    fn drop(&mut self) {
        if let Some(notify) = self.0.take() {
            let _ = notify.send(());
        }
    }
}

fn stuck_session_handle() -> (UdpSessionHandle, oneshot::Receiver<()>) {
    let (tx, _rx) = mpsc::channel(1);
    let (stop, _stopped) = oneshot::channel();
    let (dropped, drop_notified) = oneshot::channel();
    let suppress_smart_failure = Arc::new(AtomicBool::new(false));
    let guard = DropNotify(Some(dropped));
    let task = tokio::spawn(async move {
        let _guard = guard;
        std::future::pending::<()>().await;
    });
    (
        UdpSessionHandle {
            tx: Some(tx),
            stop: Some(stop),
            task: Some(task),
            suppress_smart_failure,
            tracking: None,
        },
        drop_notified,
    )
}

async fn tracked_stuck_session_handle(
    conn_log: &Arc<ConnectionLog>,
) -> (UdpSessionHandle, oneshot::Receiver<()>, u64) {
    let mut connection = conn_log
        .start(
            "127.0.0.1:40000".into(),
            "example.com".into(),
            53,
            "G".into(),
            "test-udp-session",
        )
        .await;
    let id = connection.id();
    let (mut handle, dropped) = stuck_session_handle();
    handle.tracking = Some(UdpSessionTracking {
        conn_log: Arc::clone(conn_log),
        id,
        outcome: Arc::new(Mutex::new(None)),
    });
    connection.delegate_drop_cleanup();
    (handle, dropped, id)
}
async fn cached_route_for_test(
    engine: &Arc<PolicyEngine>,
    policy: &str,
    host: &str,
) -> CachedUdpRoute {
    let resolved = engine.resolve_udp_leaf(policy, host).await.unwrap();
    let root_generation = engine.policy_generation(policy).unwrap();
    let leaf_generation = engine.policy_generation(&resolved.leaf_name).unwrap();
    let smart_target_host = resolved
        .smart_group
        .as_ref()
        .map(|_| host.to_ascii_lowercase());
    let policy_key = policy_identity_key(policy);
    let transport_identity = Arc::new(UdpTransportIdentity {
        policy_key: policy_key.clone(),
        leaf_name: resolved.leaf_name.clone(),
        leaf_generation,
        smart_group: resolved.smart_group.clone(),
        smart_target_host: smart_target_host.clone(),
    });
    CachedUdpRoute {
        dns: crate::runtime::ControlConnectionDnsDecision {
            mode: "not_required".into(),
            addresses: Vec::new(),
        },
        pre_matching: false,
        policy: policy.into(),
        policy_key,
        rule: "FINAL#0".into(),
        rule_value: None,
        matched_sub_rules: Vec::new(),
        group: policy.into(),
        leaf_name: resolved.leaf_name,
        leaf: resolved.leaf,
        smart_group: resolved.smart_group,
        smart_target_host,
        proxy_target: None,
        group_choices: resolved.group_choices,
        root_generation,
        leaf_generation,
        protocol: "UDP",
        resolved_at: Instant::now(),
        transport_identity,
    }
}

#[tokio::test]
async fn initial_udp_resolution_matches_policy_names_exactly() {
    let engine = engine_from_profile(
        r#"
[Proxy]
MixedCase = http, 127.0.0.1, 8001
[Proxy Group]
RootGroup = select, MixedCase
"#,
    );

    let direct = engine
        .resolve_udp_leaf("MixedCase", "example.com")
        .await
        .unwrap();
    assert_eq!(direct.leaf_name, "MixedCase");
    assert!(
        engine
            .resolve_udp_leaf("MIXEDCASE", "example.com")
            .await
            .is_err()
    );

    let nested = engine
        .resolve_udp_leaf("RootGroup", "example.com")
        .await
        .unwrap();
    assert_eq!(nested.leaf_name, "MixedCase");
    assert!(
        engine
            .resolve_udp_leaf("rootgroup", "example.com")
            .await
            .is_err()
    );
    let revalidated = engine
        .revalidate_udp_leaf("RootGroup", "example.com", &nested.group_choices)
        .await
        .unwrap();
    assert_eq!(revalidated.leaf_name, nested.leaf_name);
}

async fn spawn_one_packet_ss_udp_proxy() -> (u16, JoinHandle<()>) {
    let server = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let port = server.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let crypto = SsAead2017Udp::new(SsMethod::Aes128Gcm, "test-password");
        let mut packet = [0u8; 65_535];
        let (length, client) = server.recv_from(&mut packet).await.unwrap();
        let (host, port, payload) = crypto.open(&packet[..length]).unwrap();
        let upstream = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        upstream
            .send_to(&payload, (host.as_str(), port))
            .await
            .unwrap();
        let (reply_length, source) = upstream.recv_from(&mut packet).await.unwrap();
        let response = crypto
            .seal(
                &source.ip().to_string(),
                source.port(),
                &packet[..reply_length],
            )
            .unwrap();
        server.send_to(&response, client).await.unwrap();
    });
    (port, task)
}

#[test]
fn udp_source_is_bound_to_control_peer_and_first_port() {
    let peer = addr(1, 50_000);
    let first = addr(1, 40_000);
    let mut bound = None;

    assert!(!bind_udp_source(peer, &mut bound, addr(2, 40_000)));
    assert_eq!(bound, None);
    assert!(bind_udp_source(peer, &mut bound, first));
    assert_eq!(bound, Some(first));
    assert!(bind_udp_source(peer, &mut bound, first));
    assert!(!bind_udp_source(peer, &mut bound, addr(1, 40_001)));
}

#[tokio::test]
async fn stable_cached_leaf_does_not_advance_load_balance_cursor() {
    let silent_probe = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let probe_port = silent_probe.local_addr().unwrap().port();
    let engine = engine_from_profile(&format!(
        "[Proxy]\nA = direct\nB = direct\n[Proxy Group]\nG = load-balance, A, B, persistent=true, url=http://127.0.0.1:{probe_port}/probe, timeout=60\n"
    ));
    let mut route = cached_route_for_test(&engine, "G", "example.com").await;
    assert_eq!(route.leaf_name, "A");
    route.resolved_at = Instant::now() - UDP_ROUTE_CACHE_TTL;
    let mut state = AssociationRuntimeState::default();
    state.insert_cached_route_for_test("example.com", 53, route);
    assert_eq!(
        state
            .cached_route_for_test("example.com", 53)
            .unwrap()
            .root_generation,
        engine.policy_generation("G").unwrap()
    );

    assert!(
        !state
            .revalidate_cached_route_for_test("example.com", 53, &engine)
            .await
    );
    assert!(
        !state
            .revalidate_cached_route_for_test("example.com", 53, &engine)
            .await
    );

    // A direct resolution remains deterministic for a persistent group.
    // The cached path above must not disturb that sticky choice.
    let next = engine.resolve_udp_leaf("G", "example.com").await.unwrap();
    assert_eq!(next.leaf_name, "A");
    state.shutdown().await;
    drop(silent_probe);
}

#[tokio::test]
async fn cached_route_honors_manual_leaf_changes_immediately() {
    let engine = engine_from_profile("[Proxy Group]\nG = select, DIRECT, REJECT\n");
    engine.select_member("G", "DIRECT").await.unwrap();
    let route = cached_route_for_test(&engine, "G", "example.com").await;
    assert_eq!(route.leaf_name, "DIRECT");
    let mut state = AssociationRuntimeState::default();
    state.insert_cached_route_for_test("example.com", 53, route);

    engine.select_member("G", "REJECT").await.unwrap();
    assert!(
        state
            .revalidate_cached_route_for_test("example.com", 53, &engine)
            .await
    );
    assert_eq!(
        state
            .cached_route_for_test("example.com", 53)
            .unwrap()
            .leaf_name,
        "REJECT"
    );
    assert!(
        !state
            .revalidate_cached_route_for_test("example.com", 53, &engine)
            .await
    );
    state.shutdown().await;
}

#[tokio::test]
async fn unrelated_group_change_keeps_cached_route_and_session_key() {
    let engine = engine_from_profile(
        "[Proxy Group]\nA = select, DIRECT, REJECT\nB = select, DIRECT, REJECT\n",
    );
    engine.select_member("A", "DIRECT").await.unwrap();
    let route = cached_route_for_test(&engine, "A", "example.com").await;
    let source = addr(1, 40_000);
    let key = udp_session_key(source, &route);
    let mut state = AssociationRuntimeState::default();
    state.insert_cached_route_for_test("example.com", 53, route);

    engine.select_member("B", "REJECT").await.unwrap();
    assert!(
        !state
            .revalidate_cached_route_for_test("example.com", 53, &engine)
            .await
    );
    assert_eq!(
        udp_session_key(
            source,
            state.cached_route_for_test("example.com", 53).unwrap()
        ),
        key
    );
    state.shutdown().await;
}

#[tokio::test]
async fn equivalent_policy_spelling_reuses_the_same_socks_session_key() {
    let engine = engine_from_profile("[Proxy Group]\nMixedCase = select, DIRECT\n");
    let mut route = cached_route_for_test(&engine, "MixedCase", "example.com").await;
    let source = addr(1, 40_000);
    let key = udp_session_key(source, &route);

    route.policy = "mIXEDcASE".into();
    route.policy_key = policy_identity_key(&route.policy);
    assert_eq!(udp_session_key(source, &route), key);
}

#[tokio::test]
async fn underlying_selection_change_rekeys_an_unchanged_outer_leaf() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Outer = ss, 127.0.0.1, 10001, encrypt-method=aes-128-gcm, password=x, udp-relay=true, underlying-proxy=Under
[Proxy Group]
Under = select, DIRECT, REJECT
Top = select, Outer
"#,
    );
    engine.select_member("Under", "DIRECT").await.unwrap();
    let route = cached_route_for_test(&engine, "Top", "example.com").await;
    let source = addr(1, 40_000);
    let first_key = udp_session_key(source, &route);
    assert_eq!(route.leaf_name, "Outer");
    let mut state = AssociationRuntimeState::default();
    state.insert_cached_route_for_test("example.com", 53, route);

    engine.select_member("Under", "REJECT").await.unwrap();
    assert!(
        state
            .revalidate_cached_route_for_test("example.com", 53, &engine)
            .await
    );
    let updated = state.cached_route_for_test("example.com", 53).unwrap();
    assert_eq!(updated.leaf_name, "Outer");
    assert_ne!(udp_session_key(source, updated), first_key);
    state.shutdown().await;
}

#[tokio::test]
async fn underlying_health_change_rekeys_only_dependent_udp_routes() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Relay = ss, 127.0.0.1, 10001, encrypt-method=aes-128-gcm, password=x, udp-relay=true, underlying-proxy=Under
[Proxy Group]
Under = fallback, DIRECT, REJECT
Root = select, Relay
Unrelated = select, DIRECT, REJECT
"#,
    );
    let route = cached_route_for_test(&engine, "Root", "example.com").await;
    let source = addr(1, 40_000);
    let first_key = udp_session_key(source, &route);
    let root_generation = engine.policy_generation("Root").unwrap();
    let relay_generation = engine.policy_generation("Relay").unwrap();
    let unrelated_generation = engine.policy_generation("Unrelated").unwrap();
    assert_eq!(route.leaf_name, "Relay");
    let mut state = AssociationRuntimeState::default();
    state.insert_cached_route_for_test("example.com", 53, route);

    engine.mark_member_dead_for_test("Under", "DIRECT").await;

    assert_ne!(engine.policy_generation("Root").unwrap(), root_generation);
    assert_ne!(engine.policy_generation("Relay").unwrap(), relay_generation);
    assert_eq!(
        engine.policy_generation("Unrelated").unwrap(),
        unrelated_generation
    );
    assert!(
        state
            .revalidate_cached_route_for_test("example.com", 53, &engine)
            .await
    );
    let updated = state.cached_route_for_test("example.com", 53).unwrap();
    assert_eq!(updated.leaf_name, "Relay");
    assert_ne!(udp_session_key(source, updated), first_key);
    state.shutdown().await;
}

#[tokio::test]
async fn changing_smart_group_context_rekeys_the_same_leaf() {
    let engine = engine_from_profile(
        r#"
[Proxy]
Shared = ss, 127.0.0.1, 8001, encrypt-method=aes-128-gcm, password=x, udp-relay=true
[Proxy Group]
SmartA = smart, Shared
SmartB = smart, Shared
Top = select, SmartA, SmartB
"#,
    );
    engine.select_member("Top", "SmartA").await.unwrap();
    let route = cached_route_for_test(&engine, "Top", "example.com").await;
    let source = addr(1, 40_000);
    let first_key = udp_session_key(source, &route);
    assert_eq!(route.smart_group.as_deref(), Some("SmartA"));
    let mut state = AssociationRuntimeState::default();
    state.insert_cached_route_for_test("example.com", 53, route);

    engine.select_member("Top", "SmartB").await.unwrap();
    assert!(
        state
            .revalidate_cached_route_for_test("example.com", 53, &engine)
            .await
    );
    let updated = state.cached_route_for_test("example.com", 53).unwrap();
    assert_eq!(updated.leaf_name, "Shared");
    assert_eq!(updated.smart_group.as_deref(), Some("SmartB"));
    assert_ne!(udp_session_key(source, updated), first_key);
    state.shutdown().await;
}

#[tokio::test]
async fn unchanged_transport_reuses_the_precomputed_session_identity() {
    let silent_probe = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let probe_port = silent_probe.local_addr().unwrap().port();
    let engine = engine_from_profile(&format!(
        "[Proxy]\nA = direct\nB = direct\n[Proxy Group]\nG = load-balance, A, B, persistent=true, url=http://127.0.0.1:{probe_port}/probe, timeout=60\n"
    ));
    let route = cached_route_for_test(&engine, "G", "example.com").await;
    assert_eq!(route.leaf_name, "A");
    let identity = Arc::clone(&route.transport_identity);
    let mut state = AssociationRuntimeState::default();
    state.insert_cached_route_for_test("example.com", 53, route);

    engine.mark_member_dead_for_test("G", "B").await;
    assert!(
        state
            .revalidate_cached_route_for_test("example.com", 53, &engine)
            .await
    );
    let updated = state.cached_route_for_test("example.com", 53).unwrap();
    assert_eq!(updated.leaf_name, "A");
    assert!(Arc::ptr_eq(&identity, &updated.transport_identity));
    state.shutdown().await;
    drop(silent_probe);
}

#[tokio::test]
async fn policy_batch_preserves_a_sticky_destination_and_retires_only_changed_identity() {
    let silent_probe = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let probe_port = silent_probe.local_addr().unwrap().port();
    let engine = engine_from_profile(&format!(
        "[Proxy]\nA = direct\nB = direct\n[Proxy Group]\nG = load-balance, A, B, persistent=true, url=http://127.0.0.1:{probe_port}/probe, timeout=60\n"
    ));
    let source = addr(1, 40_000);
    let first = cached_route_for_test(&engine, "G", "host1.test").await;
    let second = cached_route_for_test(&engine, "G", "host0.test").await;
    assert_eq!(first.leaf_name, "A");
    assert_eq!(second.leaf_name, "B");
    let changed_key = udp_session_key(source, &first);
    let sticky_key = udp_session_key(source, &second);
    let (changed, changed_dropped) = stuck_session_handle();
    let (sticky, mut sticky_dropped) = stuck_session_handle();
    let mut state = AssociationRuntimeState::default();
    state.insert_cached_route_for_test("host1.test", 53, first);
    state.insert_cached_route_for_test("host0.test", 53, second);
    state.insert_session_for_test(changed_key.clone(), changed);
    state.insert_session_for_test(sticky_key.clone(), sticky);

    engine.mark_member_dead_for_test("G", "A").await;
    state
        .reconcile_policies_for_test(&engine, [policy_identity_key("G")])
        .await;
    assert_eq!(
        state
            .cached_route_for_test("host1.test", 53)
            .unwrap()
            .leaf_name,
        "B"
    );
    assert_eq!(
        state
            .cached_route_for_test("host0.test", 53)
            .unwrap()
            .leaf_name,
        "B"
    );

    assert!(!state.contains_session_for_test(&changed_key));
    tokio::time::timeout(Duration::from_secs(1), changed_dropped)
        .await
        .expect("changed transport was not retired")
        .unwrap();
    assert!(state.contains_session_for_test(&sticky_key));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut sticky_dropped)
            .await
            .is_err(),
        "unchanged destination was interrupted"
    );
    state.shutdown().await;
    sticky_dropped.await.unwrap();
    drop(silent_probe);
}

#[tokio::test]
async fn generation_change_after_batch_does_not_make_cached_identities_unreferenced() {
    let engine = engine_from_profile("[Proxy Group]\nG = select, DIRECT, REJECT\n");
    engine.select_member("G", "DIRECT").await.unwrap();
    let source = addr(1, 40_000);
    let route = cached_route_for_test(&engine, "G", "one.test").await;
    let key = udp_session_key(source, &route);
    let (handle, dropped) = stuck_session_handle();
    let mut state = AssociationRuntimeState::default();
    state.insert_cached_route_for_test("one.test", 53, route);
    state.insert_session_for_test(key.clone(), handle);

    // Model a generation bump after the stable batch check but before the
    // retirement set is built. Cached identity remains referenced and may
    // only be retired after the next read-only revalidation.
    engine.select_member("G", "REJECT").await.unwrap();
    let policy_key = policy_identity_key("G");
    state.retire_unreferenced_sessions_for_test(Some(&policy_key));
    assert!(state.contains_session_for_test(&key));

    state
        .reconcile_policies_for_test(&engine, [policy_key])
        .await;
    assert!(state.pending_policy_sweeps_for_test().is_empty());
    assert!(!state.contains_session_for_test(&key));
    dropped.await.unwrap();
    state.shutdown().await;
}

#[tokio::test]
async fn pending_policy_sweep_survives_an_expired_route_and_retries_cleanup() {
    let engine = engine_from_profile("[Proxy Group]\nG = select, DIRECT, REJECT\n");
    engine.select_member("G", "DIRECT").await.unwrap();
    let source = addr(1, 40_000);
    let old = cached_route_for_test(&engine, "G", "old.test").await;
    let old_key = udp_session_key(source, &old);
    let (handle, dropped) = stuck_session_handle();
    let mut state = AssociationRuntimeState::default();
    state.insert_session_for_test(old_key.clone(), handle);

    engine.select_member("G", "REJECT").await.unwrap();
    let mut current = cached_route_for_test(&engine, "G", "current.test").await;
    current.resolved_at = Instant::now() - UDP_ROUTE_CACHE_TTL;
    state.insert_cached_route_for_test("current.test", 53, current);

    state
        .reconcile_policies_for_test(&engine, [policy_identity_key("G")])
        .await;
    assert!(state.pending_policy_sweeps_for_test().is_empty());
    assert!(!state.contains_session_for_test(&old_key));
    dropped.await.unwrap();
    state.shutdown().await;
}

#[tokio::test]
async fn route_policy_transition_retires_the_orphaned_old_policy_session() {
    let engine = engine_from_profile(
        "[Proxy Group]\nOldGroup = select, DIRECT\nNewGroup = select, REJECT\n",
    );
    let source = addr(1, 40_000);
    let old_route = cached_route_for_test(&engine, "OldGroup", "one.test").await;
    let old_key = udp_session_key(source, &old_route);
    let (old_session, dropped) = stuck_session_handle();
    let mut state = AssociationRuntimeState::default();
    state.insert_cached_route_for_test("one.test", 53, old_route);
    state.insert_session_for_test(old_key.clone(), old_session);
    let new_route = cached_route_for_test(&engine, "NewGroup", "one.test").await;

    state
        .install_route_for_test(&engine, "one.test", 53, new_route)
        .await;

    assert!(state.pending_policy_sweeps_for_test().is_empty());
    assert!(!state.contains_session_for_test(&old_key));
    dropped.await.unwrap();
    state.shutdown().await;
}

#[tokio::test]
async fn bad_pending_policy_does_not_block_valid_session_cleanup() {
    let engine = engine_from_profile("[Proxy Group]\nG = select, DIRECT\n");
    let source = addr(1, 40_000);
    let base = cached_route_for_test(&engine, "G", "example.com").await;
    let valid_key = udp_session_key(source, &base);
    let (valid_session, valid_dropped) = stuck_session_handle();
    let mut first = base.clone();
    first.policy_key = "missing-a".into();
    let mut second = base;
    second.policy_key = "missing-b".into();
    let mut state = AssociationRuntimeState::default();
    state.insert_cached_route_for_test("a.test", 53, first);
    state.insert_cached_route_for_test("b.test", 53, second);
    state.insert_session_for_test(valid_key.clone(), valid_session);
    let valid_policy_key = policy_identity_key("G");

    state
        .reconcile_policies_for_test(
            &engine,
            [
                "missing-a".to_string(),
                "missing-b".to_string(),
                valid_policy_key.clone(),
            ],
        )
        .await;
    assert_eq!(
        state.pending_policy_sweeps_for_test(),
        &HashSet::from(["missing-a".to_string(), "missing-b".to_string()])
    );
    assert!(
        !state
            .pending_policy_sweeps_for_test()
            .contains(&valid_policy_key)
    );
    assert!(!state.contains_session_for_test(&valid_key));
    valid_dropped.await.unwrap();
    state.shutdown().await;
}

#[tokio::test]
async fn full_route_cache_evicts_only_the_oldest_entry_and_cleans_mixed_policy_sessions() {
    let engine = engine_from_profile(
        "[Proxy Group]\nOldOnly = select, DIRECT\nG = select, DIRECT\nH = select, REJECT\n",
    );
    let source = addr(1, 40_000);
    let mut oldest = cached_route_for_test(&engine, "OldOnly", "old.test").await;
    oldest.resolved_at = Instant::now() - Duration::from_secs(10);
    let old_key = udp_session_key(source, &oldest);
    let g_route = cached_route_for_test(&engine, "G", "g.test").await;
    let g_key = udp_session_key(source, &g_route);
    let h_route = cached_route_for_test(&engine, "H", "h.test").await;
    let (old_session, old_dropped) = stuck_session_handle();
    let (g_session, mut g_dropped) = stuck_session_handle();
    let mut state = AssociationRuntimeState::default();
    state.insert_session_for_test(old_key.clone(), old_session);
    state.insert_session_for_test(g_key.clone(), g_session);
    state.insert_cached_route_for_test("old.test", 53, oldest);
    for index in 1..MAX_ROUTE_CACHE_ENTRIES {
        let mut route = if index % 2 == 0 {
            g_route.clone()
        } else {
            h_route.clone()
        };
        route.resolved_at = Instant::now() - Duration::from_secs(6);
        state.insert_cached_route_for_test(&format!("host-{index}.test"), 53, route);
    }
    assert_eq!(state.route_cache_len_for_test(), MAX_ROUTE_CACHE_ENTRIES);

    state
        .install_route_for_test(&engine, "replacement.test", 53, h_route)
        .await;
    assert_eq!(state.route_cache_len_for_test(), MAX_ROUTE_CACHE_ENTRIES);
    assert!(state.cached_route_for_test("old.test", 53).is_none());
    assert!(state.route_cache_has_policy_for_test("G"));
    assert!(state.route_cache_has_policy_for_test("H"));

    assert!(!state.contains_session_for_test(&old_key));
    old_dropped.await.unwrap();
    assert!(state.contains_session_for_test(&g_key));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut g_dropped)
            .await
            .is_err()
    );
    state.shutdown().await;
    g_dropped.await.unwrap();
}

#[tokio::test]
async fn stale_routes_do_not_keep_superseded_socks_sessions_alive() {
    let engine =
        engine_from_profile("[Proxy Group]\nG = select, DIRECT, REJECT\nH = select, DIRECT\n");
    engine.select_member("G", "DIRECT").await.unwrap();
    let source = addr(1, 40_000);
    let first = cached_route_for_test(&engine, "G", "one.test").await;
    let second = cached_route_for_test(&engine, "G", "two.test").await;
    let unrelated = cached_route_for_test(&engine, "H", "other.test").await;
    let old_key = udp_session_key(source, &first);
    let unrelated_key = udp_session_key(source, &unrelated);
    let (old_handle, old_dropped) = stuck_session_handle();
    let mut state = AssociationRuntimeState::default();
    state.insert_cached_route_for_test("one.test", 53, first);
    state.insert_cached_route_for_test("two.test", 53, second);
    state.insert_cached_route_for_test("other.test", 53, unrelated);
    state.insert_session_for_test(old_key.clone(), old_handle);
    state.insert_session_for_test(unrelated_key.clone(), dummy_session_handle());

    engine.select_member("G", "REJECT").await.unwrap();
    // A first packet for a new destination has no previous route key. Its
    // current route must still retire sessions referenced only by stale
    // entries for the same root policy.
    let current = cached_route_for_test(&engine, "G", "new.test").await;
    let current_key = udp_session_key(source, &current);
    state
        .install_route_for_test(&engine, "new.test", 53, current)
        .await;

    assert!(!state.contains_session_for_test(&old_key));
    tokio::time::timeout(Duration::from_secs(1), old_dropped)
        .await
        .expect("stuck superseded session was not aborted")
        .unwrap();
    assert!(state.contains_session_for_test(&unrelated_key));
    let (current_handle, current_dropped) = stuck_session_handle();
    state.insert_session_for_test(current_key.clone(), current_handle);

    engine.select_member("G", "DIRECT").await.unwrap();
    let next = cached_route_for_test(&engine, "G", "newer.test").await;
    let next_key = udp_session_key(source, &next);
    state
        .install_route_for_test(&engine, "newer.test", 53, next)
        .await;
    assert!(!state.contains_session_for_test(&current_key));
    tokio::time::timeout(Duration::from_secs(1), current_dropped)
        .await
        .expect("repeated stuck session retirement accumulated a reaper")
        .unwrap();
    state.insert_session_for_test(next_key.clone(), dummy_session_handle());
    assert!(state.contains_session_for_test(&next_key));
    assert!(state.contains_session_for_test(&unrelated_key));
    assert_eq!(state.session_count_for_test(), 2);

    state.shutdown().await;
}

#[tokio::test]
async fn active_session_lookup_keeps_unrelated_closed_session_until_maintenance() {
    let current_key = test_session_key(1);
    let unrelated_key = test_session_key(2);
    let mut state = AssociationRuntimeState::default();
    state.insert_session_for_test(current_key.clone(), dummy_session_handle());
    state.insert_session_for_test(unrelated_key.clone(), closed_session_handle());

    assert!(state.active_session_for_test(&current_key).is_some());
    assert!(state.session_is_closed_for_test(&unrelated_key));
    assert_eq!(state.session_count_for_test(), 2);

    state.shutdown().await;
}

#[tokio::test]
async fn inactive_current_session_is_reaped_without_touching_unrelated_session() {
    let current_key = test_session_key(1);
    let unrelated_key = test_session_key(2);
    let (unrelated, mut unrelated_dropped) = stuck_session_handle();
    let mut state = AssociationRuntimeState::default();
    state.insert_session_for_test(current_key.clone(), closed_session_handle());
    state.insert_session_for_test(unrelated_key.clone(), unrelated);

    assert!(state.active_session_for_test(&current_key).is_none());
    assert!(state.reap_closed_session_for_test(&current_key));
    assert!(!state.contains_session_for_test(&current_key));
    assert!(state.contains_session_for_test(&unrelated_key));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut unrelated_dropped)
            .await
            .is_err(),
        "reaping the current key interrupted an unrelated session"
    );

    state.shutdown().await;
    unrelated_dropped.await.unwrap();
}

#[tokio::test]
async fn full_session_table_reclaims_closed_entries_before_capacity_decision() {
    let mut state = AssociationRuntimeState::default();
    for index in 0..MAX_SESSIONS_PER_ASSOCIATE as u64 {
        state.insert_session_for_test(test_session_key(index), closed_session_handle());
    }
    assert_eq!(state.session_count_for_test(), MAX_SESSIONS_PER_ASSOCIATE);

    assert!(state.reap_closed_at_capacity_for_test());
    assert_eq!(state.session_count_for_test(), 0);
    state.shutdown().await;
}

#[tokio::test]
async fn graceful_shutdown_aborts_a_stuck_udp_session_after_the_deadline() {
    let (handle, dropped) = stuck_session_handle();
    tokio::time::timeout(
        UDP_SESSION_SHUTDOWN_GRACE + Duration::from_secs(1),
        handle.shutdown(),
    )
    .await
    .expect("stuck UDP session shutdown exceeded its deadline");
    dropped
        .await
        .expect("aborted UDP session task did not release its resources");
}

#[tokio::test]
async fn association_drain_reaps_many_stuck_sessions_under_one_deadline() {
    const SESSION_COUNT: u64 = 32;
    let conn_log = ConnectionLog::new(64);
    let mut state = AssociationRuntimeState::default();
    let mut dropped = Vec::new();
    for index in 0..SESSION_COUNT {
        let (handle, drop_notified, _) = tracked_stuck_session_handle(&conn_log).await;
        state.insert_session_for_test(test_session_key(index), handle);
        dropped.push(drop_notified);
    }

    tokio::time::timeout(
        UDP_SESSION_SHUTDOWN_GRACE + Duration::from_secs(1),
        state.shutdown(),
    )
    .await
    .expect("association drain multiplied the per-session deadline");
    for drop_notified in dropped {
        drop_notified.await.unwrap();
    }
    let (_, live, recent) = conn_log.snapshot().await;
    assert!(live.is_empty());
    assert_eq!(recent.len(), SESSION_COUNT as usize);
    let metrics = conn_log.metrics().await;
    assert_eq!(metrics.started_total, SESSION_COUNT);
    assert_eq!(metrics.finished_total, SESSION_COUNT);
    assert_eq!(metrics.live, 0);
}

#[tokio::test]
async fn cancelling_shutdown_still_finishes_tracking_and_transport_cleanup() {
    let conn_log = ConnectionLog::new(16);
    let (handle, dropped, id) = tracked_stuck_session_handle(&conn_log).await;
    let shutdown = tokio::spawn(handle.shutdown());
    tokio::task::yield_now().await;
    shutdown.abort();
    let _ = shutdown.await;

    tokio::time::timeout(Duration::from_secs(1), dropped)
        .await
        .expect("cancelled shutdown detached its UDP transport")
        .unwrap();
    let (_, live, recent) = conn_log.snapshot().await;
    assert!(live.is_empty());
    assert!(recent.iter().any(|connection| connection.id == id));
    let metrics = conn_log.metrics().await;
    assert_eq!(metrics.finished_total, 1);
    assert_eq!(metrics.live, 0);
}

#[tokio::test]
async fn direct_abort_finishes_the_live_connection_record() {
    let conn_log = ConnectionLog::new(16);
    let (handle, dropped, id) = tracked_stuck_session_handle(&conn_log).await;
    handle.abort().await;
    dropped.await.unwrap();

    let (_, live, recent) = conn_log.snapshot().await;
    assert!(live.is_empty());
    let record = recent
        .iter()
        .find(|connection| connection.id == id)
        .expect("aborted UDP session was not recorded");
    assert!(record.ok);
    assert_eq!(record.error, None);
    let metrics = conn_log.metrics().await;
    assert_eq!(metrics.started_total, 1);
    assert_eq!(metrics.finished_total, 1);
    assert_eq!(metrics.succeeded_total, 1);
    assert_eq!(metrics.live, 0);
}

#[tokio::test]
async fn closed_session_reap_preserves_failure_while_tracking_is_blocked() {
    const FAILURE: &str = "synthetic UDP transport failure";

    let conn_log = ConnectionLog::new(16);
    let connection = conn_log
        .start(
            "127.0.0.1:40000".into(),
            "example.com".into(),
            53,
            "G".into(),
            "test-udp-session",
        )
        .await;
    let id = connection.id();
    let (lock_acquired_tx, lock_acquired_rx) = oneshot::channel();
    let (release_lock_tx, release_lock_rx) = oneshot::channel();
    let blocked_log = Arc::clone(&conn_log);
    let lock_task = tokio::spawn(async move {
        blocked_log
            .hold_finish_lock_for_test(lock_acquired_tx, release_lock_rx)
            .await;
    });
    lock_acquired_rx.await.unwrap();

    let outcome = Arc::new(Mutex::new(None));
    let task_outcome = Arc::clone(&outcome);
    let task_log = Arc::clone(&conn_log);
    let (tx, rx) = mpsc::channel(1);
    let (stop, stopped) = oneshot::channel();
    let (closed_tx, closed_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let _stopped = stopped;
        let outcome = UdpSessionOutcome {
            ok: false,
            error: Some(FAILURE.to_string()),
        };
        *task_outcome
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(outcome.clone());
        drop(rx);
        let _ = closed_tx.send(());
        task_log.finish(id, outcome.ok, outcome.error).await;
    });
    let handle = UdpSessionHandle {
        tx: Some(tx),
        stop: Some(stop),
        task: Some(task),
        suppress_smart_failure: Arc::new(AtomicBool::new(false)),
        tracking: Some(UdpSessionTracking {
            conn_log: Arc::clone(&conn_log),
            id,
            outcome,
        }),
    };
    let key = test_session_key(1);
    let mut state = AssociationRuntimeState::default();
    state.insert_session_for_test(key.clone(), handle);
    closed_rx.await.unwrap();

    assert!(state.reap_closed_session_for_test(&key));
    assert_eq!(state.session_count_for_test(), 0);
    tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(state.shutdown(), async move {
            tokio::task::yield_now().await;
            release_lock_tx.send(()).unwrap();
        });
    })
    .await
    .expect("closed session cleanup remained blocked");
    lock_task.await.unwrap();

    let (_, live, recent) = conn_log.snapshot().await;
    assert!(live.is_empty());
    let record = recent
        .iter()
        .find(|connection| connection.id == id)
        .expect("failed UDP session was not recorded");
    assert!(!record.ok);
    assert_eq!(record.error.as_deref(), Some(FAILURE));
    let metrics = conn_log.metrics().await;
    assert_eq!(metrics.succeeded_total, 0);
    assert_eq!(metrics.failed_total, 1);
}

#[tokio::test]
async fn current_second_destination_keeps_shared_socks_session_alive() {
    let engine = engine_from_profile("[Proxy Group]\nG = select, DIRECT\nH = select, REJECT\n");
    let source = addr(1, 40_000);
    let old_route = cached_route_for_test(&engine, "G", "one.test").await;
    let shared_route = cached_route_for_test(&engine, "G", "two.test").await;
    let replacement = cached_route_for_test(&engine, "H", "one.test").await;
    let old_key = udp_session_key(source, &old_route);
    let mut state = AssociationRuntimeState::default();
    state.insert_cached_route_for_test("one.test", 53, replacement);
    state.insert_cached_route_for_test("two.test", 53, shared_route);
    state.insert_session_for_test(old_key.clone(), dummy_session_handle());

    let policy_key = policy_identity_key("G");
    state.retire_unreferenced_sessions_for_test(Some(&policy_key));
    assert!(state.contains_session_for_test(&old_key));
    state.shutdown().await;
}

#[tokio::test]
async fn clean_inner_datagram_close_waits_for_the_outer_idle_timeout() {
    let (tx, receiver) = mpsc::channel(1);
    drop(receiver);
    let (reply_tx, reply_rx) = mpsc::channel(1);
    drop(reply_tx);
    let (done_tx, done) = oneshot::channel();
    done_tx.send(Ok(())).unwrap();
    let task = tokio::spawn(async {});
    let mut datagram = PolicyDatagram::new(tx, reply_rx, done, task);

    assert!(
        tokio::time::timeout(Duration::from_millis(20), datagram.recv())
            .await
            .is_err(),
        "a clean inner idle close must not become an outer session error"
    );
}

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

        unrelated.activate_adopted_sessions(&resolver);
        first.retire();
        assert!(Arc::ptr_eq(&reused(&unrelated).await.unwrap(), &session));
        // The kept tunnel now reaches the peer through the new engine's
        // underlying policy, without another handshake.
        let mut datagrams = Vec::new();
        let moved = loop {
            datagrams.push(send(&unrelated, b"two").await);
            let source = sources.recv().await.unwrap();
            if source != original {
                break source;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(moved.ip(), original.ip());
        responder.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn native_snell_qpm_counts_wire_bytes_across_pre_establishment_datagrams() {
    tokio::time::timeout(Duration::from_secs(5), async {
        assert_snell_qpm_wire_traffic(Ipv4Addr::LOCALHOST.into(), false).await;
        assert_snell_qpm_wire_traffic(std::net::Ipv6Addr::LOCALHOST.into(), false).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn snell_qpm_direct_underlying_counts_physical_bytes_once() {
    tokio::time::timeout(
        Duration::from_secs(5),
        assert_snell_qpm_wire_traffic(Ipv4Addr::LOCALHOST.into(), true),
    )
    .await
    .unwrap();
}

async fn assert_snell_qpm_wire_traffic(address: IpAddr, underlying: bool) {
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
    tokio::time::sleep(Duration::from_millis(110)).await;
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

    let echo = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let peer = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        let (length, client) = echo.recv_from(&mut packet).await.unwrap();
        echo.send_to(&packet[..length], client).await.unwrap();
    });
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
    let echo = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        let (length, peer) = echo.recv_from(&mut packet).await.unwrap();
        echo.send_to(&packet[..length], peer).await.unwrap();
    });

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

#[tokio::test]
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

    assert!(started.elapsed() >= Duration::from_millis(20));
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
    use crate::runtime::snapshot::{RuntimeStores, load_snapshot};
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
    let echo = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        loop {
            let (length, peer) = echo.recv_from(&mut packet).await.unwrap();
            echo.send_to(&packet[..length], peer).await.unwrap();
        }
    });

    let root =
        std::env::temp_dir().join(format!("spike-socks-udp-open-{:x}", rand::random::<u64>()));
    let directories = crate::runtime::RuntimeDirectories {
        cache_dir: root.join("cache"),
        state_dir: root.join("state"),
        runtime_dir: root.join("run"),
    };
    directories.prepare().unwrap();
    let profile = root.join("profile.conf");
    std::fs::write(
        &profile,
        format!(
            "[Proxy]\nHop = socks5, 127.0.0.1, {hop_port}\n\
             Slow = socks5, 127.0.0.1, 9, udp-relay=true, underlying-proxy=Hop\n\
             [Rule]\nDOMAIN,slow.example.test,Slow\nFINAL,DIRECT\n"
        ),
    )
    .unwrap();
    let stores = RuntimeStores::open(&profile, &directories.state_dir).await;
    let snapshot = load_snapshot(
        &profile,
        Vec::new(),
        &stores,
        &directories,
        crate::runtime::snapshot::StartupSnapshotOptions::new(
            &Default::default(),
            &crate::runtime::listen::ListenerSecurityConfig::new(Default::default(), false),
            &crate::runtime::stats::RuntimeMetrics::new(),
        ),
    )
    .await
    .unwrap();
    let conn_log = ConnectionLog::new(16);
    let (activity, _idle) = crate::runtime::inbound::ConnectionActivity::channel();
    let ctx = InboundCtx {
        router: Arc::clone(&snapshot.router),
        general: Arc::clone(&snapshot.general),
        dns: Arc::clone(&snapshot.dns),
        geoip: Arc::clone(&snapshot.geoip),
        proxy_auth: None,
        in_port: 0,
        activity,
        udp_session_idle_timeout: Duration::from_secs(30),
        http_inspect: Arc::clone(&snapshot.http_inspect),
        http_capture: conn_log.http_capture(),
        process: crate::runtime::process::ProcessMetadata::default(),
    };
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
        Arc::clone(&snapshot.engine),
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
    tokio::time::timeout(Duration::from_secs(2), relay)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    echo_task.abort();
    stores.fake_ip.prepare_retirement().await.commit();
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn vless_session_opens_one_framed_tunnel_per_destination() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut tunnels = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            tunnels.push(tokio::spawn(async move {
                // Version, id, empty addons, UDP command, port, domain.
                let mut fixed = [0u8; 22];
                stream.read_exact(&mut fixed).await.unwrap();
                assert_eq!((fixed[0], fixed[16], fixed[17], fixed[18]), (0, 1, 0, 2));
                let target_port = u16::from_be_bytes([fixed[19], fixed[20]]);
                assert_eq!(fixed[21], 2);
                let mut name = vec![0u8; usize::from(stream.read_u8().await.unwrap())];
                stream.read_exact(&mut name).await.unwrap();
                stream.write_all(&[0, 0]).await.unwrap();
                let mut payload = vec![0u8; usize::from(stream.read_u16().await.unwrap())];
                stream.read_exact(&mut payload).await.unwrap();
                let reply = format!(
                    "{}:{target_port}:{}",
                    String::from_utf8(name).unwrap(),
                    String::from_utf8(payload).unwrap()
                );
                stream.write_u16(reply.len() as u16).await.unwrap();
                stream.write_all(reply.as_bytes()).await.unwrap();
                let mut rest = Vec::new();
                stream.read_to_end(&mut rest).await.unwrap();
            }));
        }
        for tunnel in tunnels {
            tunnel.await.unwrap();
        }
    });
    let Outbound::Vless(config) = crate::runtime::policy::outbound_from_proxy_body(&format!(
        "vless, 127.0.0.1, {port}, username=00000000-0000-0000-0000-000000000001"
    ))
    .unwrap() else {
        panic!("expected vless");
    };
    let (reply_tx, mut reply_rx) = mpsc::channel(8);
    let (sender, receiver) = mpsc::channel(8);
    let session = tokio::spawn(session_vless(
        UdpReplySink::Channel(reply_tx),
        Arc::from(config),
        None,
        None,
        DialOptions::default(),
        receiver,
        Duration::from_secs(5),
    ));
    for (host, port) in [("one.example.test", 53), ("two.example.test", 443)] {
        sender
            .send((host.into(), port, b"ping".to_vec()))
            .await
            .unwrap();
    }
    let mut replies = Vec::new();
    for _ in 0..2 {
        let (host, port, payload) = tokio::time::timeout(Duration::from_secs(5), reply_rx.recv())
            .await
            .unwrap()
            .unwrap();
        replies.push((host, port, String::from_utf8(payload).unwrap()));
    }
    replies.sort();
    assert_eq!(
        replies,
        [
            (
                "one.example.test".into(),
                53,
                "one.example.test:53:ping".into()
            ),
            (
                "two.example.test".into(),
                443,
                "two.example.test:443:ping".into()
            ),
        ]
    );
    drop(sender);
    tokio::time::timeout(Duration::from_secs(5), session)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn destination_flows_do_not_deadlock_when_both_channels_are_full() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (reply_tx, mut reply_rx) = mpsc::channel(1);
        let (sender, receiver) = mpsc::channel(64);
        let (stalled_entered_tx, stalled_entered_rx) = oneshot::channel();
        let (healthy_seen_tx, healthy_seen_rx) = oneshot::channel();
        let stalled_entered = Arc::new(Mutex::new(Some(stalled_entered_tx)));
        let healthy_seen = Arc::new(Mutex::new(Some(healthy_seen_tx)));

        let session = tokio::spawn(run_destination_flows(
            "mock-udp",
            8,
            1,
            UdpReplySink::Channel(reply_tx),
            receiver,
            Duration::from_secs(5),
            move |destination, mut flow_rx, replies| {
                let stalled_entered = Arc::clone(&stalled_entered);
                let healthy_seen = Arc::clone(&healthy_seen);
                async move {
                    if destination.0 == "stalled.example.test" {
                        if let Some(tx) = stalled_entered.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        for index in 0..300u16 {
                            let _ = replies.try_send((
                                destination.0.clone(),
                                destination.1,
                                index.to_be_bytes().to_vec(),
                            ));
                        }
                        std::future::pending::<()>().await;
                        Ok(())
                    } else {
                        let first = flow_rx.recv().await.expect("healthy datagram");
                        if let Some(tx) = healthy_seen.lock().unwrap().take() {
                            let _ = tx.send(first);
                        }
                        Ok(())
                    }
                }
            },
        ));

        sender
            .send(("stalled.example.test".into(), 443, b"mock-0".to_vec()))
            .await
            .unwrap();
        stalled_entered_rx.await.unwrap();
        for index in 1..=16u8 {
            sender
                .send(("stalled.example.test".into(), 443, vec![index]))
                .await
                .unwrap();
        }
        sender
            .send(("healthy.example.test".into(), 53, b"mock-ping".to_vec()))
            .await
            .unwrap();

        assert_eq!(healthy_seen_rx.await.unwrap(), b"mock-ping");
        assert!(reply_rx.recv().await.is_some());

        drop(sender);
        session.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn destination_flows_remove_closed_flow_and_reopen_on_next_datagram() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (reply_tx, mut reply_rx) = mpsc::channel(8);
        let (sender, receiver) = mpsc::channel(8);
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (first_closed_tx, first_closed_rx) = oneshot::channel();
        let first_closed = Arc::new(Mutex::new(Some(first_closed_tx)));

        let session = tokio::spawn(run_destination_flows(
            "mock-udp",
            4,
            2,
            UdpReplySink::Channel(reply_tx),
            receiver,
            Duration::from_secs(5),
            move |destination, mut flow_rx, replies| {
                let attempt = attempts.fetch_add(1, Ordering::AcqRel);
                let first_closed = Arc::clone(&first_closed);
                async move {
                    if attempt == 0 {
                        drop(flow_rx);
                        if let Some(tx) = first_closed.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        return Ok(());
                    }
                    while let Some(payload) = flow_rx.recv().await {
                        let _ = replies.try_send((destination.0.clone(), destination.1, payload));
                    }
                    Ok(())
                }
            },
        ));

        sender
            .send(("reopen.example.test".into(), 53, b"mock-first".to_vec()))
            .await
            .unwrap();
        first_closed_rx.await.unwrap();
        tokio::task::yield_now().await;

        sender
            .send(("reopen.example.test".into(), 53, b"mock-second".to_vec()))
            .await
            .unwrap();
        let reply = reply_rx.recv().await.unwrap();
        assert_eq!(
            reply,
            ("reopen.example.test".into(), 53, b"mock-second".to_vec())
        );

        drop(sender);
        session.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn destination_flows_slow_and_failing_siblings_do_not_stall_healthy_flow() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (reply_tx, mut reply_rx) = mpsc::channel(8);
        let (sender, receiver) = mpsc::channel(8);

        let session = tokio::spawn(run_destination_flows(
            "mock-masque",
            8,
            8,
            UdpReplySink::Channel(reply_tx),
            receiver,
            Duration::from_secs(5),
            move |destination, mut flow_rx, replies| async move {
                match destination.0.as_str() {
                    "slow.example.test" => {
                        std::future::pending::<()>().await;
                        Ok(())
                    }
                    "fail.example.test" => bail!("mock-destination-open-failed"),
                    _ => {
                        while let Some(payload) = flow_rx.recv().await {
                            let _ =
                                replies.try_send((destination.0.clone(), destination.1, payload));
                        }
                        Ok(())
                    }
                }
            },
        ));

        sender
            .send(("slow.example.test".into(), 443, b"mock-slow".to_vec()))
            .await
            .unwrap();
        sender
            .send(("fail.example.test".into(), 443, b"mock-fail".to_vec()))
            .await
            .unwrap();
        sender
            .send(("healthy.example.test".into(), 443, b"mock-ok-1".to_vec()))
            .await
            .unwrap();
        assert_eq!(
            reply_rx.recv().await.unwrap(),
            ("healthy.example.test".into(), 443, b"mock-ok-1".to_vec())
        );

        sender
            .send(("healthy.example.test".into(), 443, b"mock-ok-2".to_vec()))
            .await
            .unwrap();
        assert_eq!(
            reply_rx.recv().await.unwrap(),
            ("healthy.example.test".into(), 443, b"mock-ok-2".to_vec())
        );

        drop(sender);
        session.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vmess_udp_tunnel_drops_reply_when_reply_channel_is_full_without_stalling_writes() {
    tokio::time::timeout(Duration::from_secs(5), async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client, mut peer) = tokio::io::duplex(1024);
        let (send, receive) = mpsc::channel(4);
        let (reply_send, mut replies) = mpsc::channel(1);
        reply_send
            .try_send((
                "occupied.example.test".into(),
                53,
                b"mock-occupied".to_vec(),
            ))
            .unwrap();

        let flow = tokio::spawn(drive_vmess_udp_tunnel(
            AnyStream::new(client),
            ("example.test".to_string(), 53),
            receive,
            reply_send,
        ));

        peer.write_all(b"mock-dropped-reply").await.unwrap();
        tokio::task::yield_now().await;

        send.send(b"mock-outbound".to_vec()).await.unwrap();
        let mut received = [0u8; 13];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"mock-outbound");

        assert_eq!(
            replies.recv().await.unwrap(),
            (
                "occupied.example.test".into(),
                53,
                b"mock-occupied".to_vec()
            )
        );
        assert!(replies.try_recv().is_err());

        drop(send);
        flow.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn masque_session_slow_or_failing_destination_does_not_stall_or_stop_session() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let config = crate::runtime::outbound::h3_connect::H3ConnectConfig {
            server: "192.0.2.10".into(),
            port: 443,
            username: None,
            password: None,
            sni: Some("proxy.example.test".into()),
            skip_cert_verify: true,
            server_cert_fingerprint_sha256: None,
            client_identity: None,
            server_cert_verify_name: None,
            headers: None,
            max_streams: 0,
            alpn: Vec::new(),
            port_hopping: None,
            client_random: None,
        };

        // Part 1: a stalled per-destination dial must not block rx or shutdown.
        let slow_dial: crate::runtime::outbound::h3_connect::PolicyDatagramDial =
            Arc::new(|| Box::pin(std::future::pending()));
        let (reply_tx, _reply_rx) = mpsc::channel(8);
        let (sender, receiver) = mpsc::channel(8);
        let slow_session = tokio::spawn(session_masque_connect_udp(
            UdpReplySink::Channel(reply_tx),
            config.clone(),
            "mock-masque-slow".into(),
            Some(slow_dial),
            DialOptions {
                timeout: Duration::from_secs(30),
                ..Default::default()
            },
            receiver,
            Duration::from_secs(30),
        ));

        sender
            .send(("slow-1.example.test".into(), 443, b"mock-1".to_vec()))
            .await
            .unwrap();
        sender
            .send(("slow-2.example.test".into(), 443, b"mock-2".to_vec()))
            .await
            .unwrap();
        drop(sender);
        slow_session.await.unwrap().unwrap();

        // Part 2: a failing per-destination dial must not stop the MASQUE session.
        let failing_dial: crate::runtime::outbound::h3_connect::PolicyDatagramDial =
            Arc::new(|| Box::pin(async { bail!("mock-masque-dial-failed") }));
        let (reply_tx, _reply_rx) = mpsc::channel(8);
        let (sender, receiver) = mpsc::channel(8);
        let failing_session = tokio::spawn(session_masque_connect_udp(
            UdpReplySink::Channel(reply_tx),
            config,
            "mock-masque-fail".into(),
            Some(failing_dial),
            DialOptions {
                timeout: Duration::from_secs(5),
                ..Default::default()
            },
            receiver,
            Duration::from_secs(5),
        ));

        sender
            .send(("fail.example.test".into(), 443, b"mock-fail".to_vec()))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            !failing_session.is_finished(),
            "a single failed MASQUE destination dial must not stop the session"
        );
        drop(sender);
        failing_session.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn snell_v5_quic_proxy_flow_idles_out_and_releases_flow_slot() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_port = server.local_addr().unwrap().port();
        let (reply_tx, mut reply_rx) = mpsc::channel(32);
        let (sender, receiver) = mpsc::channel(32);
        let metrics = crate::runtime::stats::RuntimeMetrics::new();

        let session = tokio::spawn(session_snell_v5_auto_quic_proxy_with_limits(
            UdpReplySink::Channel(reply_tx),
            SnellUdpServer::for_test("127.0.0.1".into(), server_port, "mock-secret".into(), 5),
            SnellStreamPath::direct_for_test(DialOptions::default()),
            Some(SnellV5QuicTransport::Direct(metrics)),
            receiver,
            Duration::from_millis(80),
            SnellV5SessionLimits::new(4, 2),
        ));

        let mut initial = vec![0xc0, 0, 0, 0, 1];
        initial.resize(1200, 0);
        let mut buffer = [0u8; 4096];

        // Open two QUIC flows up to max_quic_flows = 2.
        sender
            .send(("idle.example.test".into(), 443, initial.clone()))
            .await
            .unwrap();
        let (_, peer_idle) = server.recv_from(&mut buffer).await.unwrap();
        server.send_to(b"mock-reply-idle", peer_idle).await.unwrap();
        assert_eq!(
            reply_rx.recv().await.unwrap(),
            ("idle.example.test".into(), 443, b"mock-reply-idle".to_vec())
        );

        sender
            .send(("active.example.test".into(), 443, initial.clone()))
            .await
            .unwrap();
        let (_, peer_active) = server.recv_from(&mut buffer).await.unwrap();
        assert_ne!(peer_idle, peer_active);
        server
            .send_to(b"mock-reply-active", peer_active)
            .await
            .unwrap();
        assert_eq!(
            reply_rx.recv().await.unwrap(),
            (
                "active.example.test".into(),
                443,
                b"mock-reply-active".to_vec()
            )
        );

        // Keep the second flow (and the outer session) active while the first idles out.
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(30)).await;
            sender
                .send(("active.example.test".into(), 443, b"\x40mock-keep".to_vec()))
                .await
                .unwrap();
            let (len, from) = server.recv_from(&mut buffer).await.unwrap();
            assert_eq!(
                (&buffer[..len], from),
                (b"\x40mock-keep".as_slice(), peer_active)
            );
        }

        assert!(
            !session.is_finished(),
            "idle exit of one QUIC proxy flow must not terminate the session"
        );

        // A third QUIC destination succeeds because the idle flow released its slot.
        sender
            .send(("reclaimed.example.test".into(), 443, initial))
            .await
            .unwrap();
        let (_, peer_reclaimed) = server.recv_from(&mut buffer).await.unwrap();
        assert_ne!(peer_reclaimed, peer_active);
        server
            .send_to(b"mock-reply-reclaimed", peer_reclaimed)
            .await
            .unwrap();
        assert_eq!(
            reply_rx.recv().await.unwrap(),
            (
                "reclaimed.example.test".into(),
                443,
                b"mock-reply-reclaimed".to_vec()
            )
        );

        drop(sender);
        session.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn snell_v5_destination_table_bounds_and_evicts_idle_entries() {
    let idle_timeout = Duration::from_secs(10);
    let mut table = SnellV5DestinationTable::new(3, 2);
    let t0 = tokio::time::Instant::now();
    let d1 = ("one.example.test".to_string(), 53);
    let d2 = ("two.example.test".to_string(), 53);
    let d3 = ("three.example.test".to_string(), 53);
    let d4 = ("four.example.test".to_string(), 53);
    let d5 = ("five.example.test".to_string(), 53);

    table.insert_udp_over_tcp(d1.clone(), t0, idle_timeout);
    tokio::time::advance(Duration::from_secs(2)).await;
    table.insert_udp_over_tcp(d2.clone(), tokio::time::Instant::now(), idle_timeout);
    tokio::time::advance(Duration::from_secs(2)).await;
    table.insert_udp_over_tcp(d3.clone(), tokio::time::Instant::now(), idle_timeout);
    assert_eq!(table.len(), 3);
    assert_eq!(table.quic_proxy_flow_count(), 0);

    // Exceeding capacity within idle_timeout evicts the oldest entry (d1).
    tokio::time::advance(Duration::from_secs(1)).await;
    table.insert_udp_over_tcp(d4.clone(), tokio::time::Instant::now(), idle_timeout);
    assert_eq!(table.len(), 3);
    assert!(!table.contains(&d1));
    assert!(table.contains(&d2));
    assert!(table.contains(&d3));
    assert!(table.contains(&d4));

    // Advancing past idle_timeout prunes all expired entries before inserting d5.
    tokio::time::advance(Duration::from_secs(11)).await;
    table.insert_udp_over_tcp(d5.clone(), tokio::time::Instant::now(), idle_timeout);
    assert_eq!(table.len(), 1);
    assert!(table.contains(&d5));
}

#[tokio::test]
async fn direct_session_drops_packet_on_resolve_failure_and_keeps_serving() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        let (reply_tx, mut reply_rx) = mpsc::channel(4);
        let (sender, receiver) = mpsc::channel(4);
        let session = tokio::spawn(session_direct(
            UdpReplySink::Channel(reply_tx),
            receiver,
            Duration::from_secs(5),
            DialOptions {
                ipv6: false,
                ..Default::default()
            },
            None,
            crate::runtime::stats::RuntimeMetrics::new(),
            None,
        ));

        // Literal IPv6 with ipv6=false makes resolve_addresses return Err immediately.
        sender
            .send(("2001:db8::1".into(), 53, b"mock-dropped".to_vec()))
            .await
            .unwrap();
        sender
            .send(("127.0.0.1".into(), echo_port, b"mock-ipv4-ok".to_vec()))
            .await
            .unwrap();

        let mut buf = [0u8; 64];
        let (len, peer) = echo.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"mock-ipv4-ok");
        echo.send_to(b"mock-ipv4-reply", peer).await.unwrap();

        let reply = reply_rx.recv().await.unwrap();
        assert_eq!(
            reply,
            ("127.0.0.1".into(), echo_port, b"mock-ipv4-reply".to_vec())
        );

        drop(sender);
        session.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn direct_ipv6_bind_degrades_only_for_unavailable_errors() {
    assert_eq!(degrade_unavailable_ipv6_bind(Ok(42)).unwrap(), Some(42));

    let addr_not_avail: Result<()> = Err(anyhow::Error::new(std::io::Error::from(
        std::io::ErrorKind::AddrNotAvailable,
    ))
    .context("bind UDP socket [::]:0"));
    assert_eq!(degrade_unavailable_ipv6_bind(addr_not_avail).unwrap(), None);

    let unsupported: Result<()> = Err(anyhow::Error::new(std::io::Error::from(
        std::io::ErrorKind::Unsupported,
    ))
    .context("create UDP socket"));
    assert_eq!(degrade_unavailable_ipv6_bind(unsupported).unwrap(), None);

    #[cfg(unix)]
    for errno in [
        libc::EAFNOSUPPORT,
        libc::EPROTONOSUPPORT,
        libc::EADDRNOTAVAIL,
    ] {
        let error: Result<()> = Err(anyhow::Error::new(std::io::Error::from_raw_os_error(errno))
            .context("create UDP socket"));
        assert_eq!(degrade_unavailable_ipv6_bind(error).unwrap(), None);
    }

    let permission_denied: Result<()> = Err(anyhow::Error::new(std::io::Error::from(
        std::io::ErrorKind::PermissionDenied,
    ))
    .context("bind UDP socket [::]:0"));
    assert!(degrade_unavailable_ipv6_bind(permission_denied).is_err());
}

#[test]
fn socks5_and_snell_udp_encoding_reject_empty_and_oversized_hosts() {
    let max_host = "a".repeat(255);
    let oversized_host = "a".repeat(256);

    assert!(encode_socks5_udp("", 53, b"mock").is_err());
    assert!(encode_socks5_udp(&oversized_host, 53, b"mock").is_err());
    let encoded_socks = encode_socks5_udp(&max_host, 53, b"mock").unwrap();
    let (decoded_host, decoded_port, decoded_payload) = parse_socks5_udp(&encoded_socks).unwrap();
    assert_eq!(
        (decoded_host, decoded_port, decoded_payload),
        (max_host.clone(), 53, b"mock".as_slice())
    );

    assert!(encode_snell_udp("", 53, b"mock").is_err());
    assert!(encode_snell_udp(&oversized_host, 53, b"mock").is_err());
    let encoded_snell = encode_snell_udp(&max_host, 53, b"mock").unwrap();
    assert_eq!(encoded_snell[0], 0x01);
    assert_eq!(encoded_snell[1], 255);
    assert_eq!(&encoded_snell[2..257], max_host.as_bytes());
}

#[tokio::test]
async fn socks5_session_falls_back_to_server_on_unspecified_ipv6_bind_address() {
    tokio::time::timeout(Duration::from_secs(5), async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay.local_addr().unwrap().port();
        let (client_control, mut server_control) = tokio::io::duplex(256);

        let server_task = tokio::spawn(async move {
            let mut greeting = [0u8; 3];
            server_control.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            server_control.write_all(&[0x05, 0x00]).await.unwrap();

            let mut assoc = [0u8; 10];
            server_control.read_exact(&mut assoc).await.unwrap();
            assert_eq!(&assoc[..4], &[0x05, 0x03, 0x00, 0x01]);

            // Reply with IPv6 unspecified address (::) and the local relay port.
            let mut reply = vec![0x05, 0x00, 0x00, 0x04];
            reply.extend_from_slice(&[0u8; 16]);
            reply.extend_from_slice(&relay_port.to_be_bytes());
            server_control.write_all(&reply).await.unwrap();

            let mut packet = [0u8; 256];
            let (len, peer) = relay.recv_from(&mut packet).await.unwrap();
            let (host, port, payload) = parse_socks5_udp(&packet[..len]).unwrap();
            assert_eq!(
                (host.as_str(), port, payload),
                ("origin.example.test", 53, b"mock-q".as_slice())
            );
            let resp = encode_socks5_udp(&host, port, b"mock-a").unwrap();
            relay.send_to(&resp, peer).await.unwrap();

            let mut eof = [0u8; 1];
            assert_eq!(server_control.read(&mut eof).await.unwrap(), 0);
        });

        let (reply_tx, mut reply_rx) = mpsc::channel(4);
        let (sender, receiver) = mpsc::channel(4);
        let session = tokio::spawn(session_socks5(
            UdpReplySink::Channel(reply_tx),
            Socks5UdpServer::plain("127.0.0.1", 1080),
            Socks5UdpTransport {
                control: Some(AnyStream::new(client_control)),
                ..Socks5UdpTransport::default()
            },
            DialOptions::default(),
            receiver,
            Duration::from_secs(5),
            crate::runtime::stats::RuntimeMetrics::new(),
        ));

        sender
            .send(("origin.example.test".into(), 53, b"mock-q".to_vec()))
            .await
            .unwrap();
        assert_eq!(
            reply_rx.recv().await.unwrap(),
            ("origin.example.test".into(), 53, b"mock-a".to_vec())
        );

        drop(sender);
        session.await.unwrap().unwrap();
        server_task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks5_session_rejects_bad_versions_and_invalid_credentials() {
    tokio::time::timeout(Duration::from_secs(5), async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Bad auth subnegotiation version (ar[0] != 0x01).
        let (client_control, mut server_control) = tokio::io::duplex(256);
        let server = tokio::spawn(async move {
            let mut greeting = [0u8; 3];
            server_control.read_exact(&mut greeting).await.unwrap();
            server_control.write_all(&[0x05, 0x02]).await.unwrap();
            let mut auth = [0u8; 3 + 9 + 9];
            server_control.read_exact(&mut auth).await.unwrap();
            server_control.write_all(&[0x02, 0x00]).await.unwrap();
        });
        let (reply_tx, _reply_rx) = mpsc::channel(1);
        let (_sender, receiver) = mpsc::channel(1);
        let err = session_socks5(
            UdpReplySink::Channel(reply_tx),
            Socks5UdpServer {
                server: "127.0.0.1",
                port: 1080,
                user: Some("mock-user"),
                pass: Some("mock-pass"),
                ..Socks5UdpServer::default()
            },
            Socks5UdpTransport {
                control: Some(AnyStream::new(client_control)),
                ..Socks5UdpTransport::default()
            },
            DialOptions::default(),
            receiver,
            Duration::from_secs(5),
            crate::runtime::stats::RuntimeMetrics::new(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("bad auth ver"), "{err}");
        server.await.unwrap();

        // 2. Bad UDP ASSOCIATE reply version (hdr[0] != 0x05).
        let (client_control, mut server_control) = tokio::io::duplex(256);
        let server = tokio::spawn(async move {
            let mut greeting = [0u8; 3];
            server_control.read_exact(&mut greeting).await.unwrap();
            server_control.write_all(&[0x05, 0x00]).await.unwrap();
            let mut assoc = [0u8; 10];
            server_control.read_exact(&mut assoc).await.unwrap();
            server_control.write_all(&[0x04, 0x00]).await.unwrap();
        });
        let (reply_tx, _reply_rx) = mpsc::channel(1);
        let (_sender, receiver) = mpsc::channel(1);
        let err = session_socks5(
            UdpReplySink::Channel(reply_tx),
            Socks5UdpServer::plain("127.0.0.1", 1080),
            Socks5UdpTransport {
                control: Some(AnyStream::new(client_control)),
                ..Socks5UdpTransport::default()
            },
            DialOptions::default(),
            receiver,
            Duration::from_secs(5),
            crate::runtime::stats::RuntimeMetrics::new(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("bad udp associate ver"), "{err}");
        server.await.unwrap();

        // 3. Empty or >255-byte username/password rejected before sending truncated lengths.
        let oversized = "u".repeat(256);
        for (user, pass) in [
            (Some(""), Some("mock-pass")),
            (Some("mock-user"), Some("")),
            (Some(oversized.as_str()), Some("mock-pass")),
            (Some("mock-user"), Some(oversized.as_str())),
        ] {
            let (client_control, mut server_control) = tokio::io::duplex(256);
            let server = tokio::spawn(async move {
                let mut greeting = [0u8; 3];
                server_control.read_exact(&mut greeting).await.unwrap();
                server_control.write_all(&[0x05, 0x02]).await.unwrap();
            });
            let (reply_tx, _reply_rx) = mpsc::channel(1);
            let (_sender, receiver) = mpsc::channel(1);
            let err = session_socks5(
                UdpReplySink::Channel(reply_tx),
                Socks5UdpServer {
                    server: "127.0.0.1",
                    port: 1080,
                    user,
                    pass,
                    ..Socks5UdpServer::default()
                },
                Socks5UdpTransport {
                    control: Some(AnyStream::new(client_control)),
                    ..Socks5UdpTransport::default()
                },
                DialOptions::default(),
                receiver,
                Duration::from_secs(5),
                crate::runtime::stats::RuntimeMetrics::new(),
            )
            .await
            .unwrap_err();
            assert!(
                err.to_string().contains("non-empty") || err.to_string().contains("255 bytes"),
                "{err}"
            );
            server.await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn session_ss_survives_transient_icmp_connection_refused() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let engine = engine_from_profile(&format!(
            "[Proxy]\nLeaf = ss, 127.0.0.1, {port}, encrypt-method=none, password=mock-secret, udp-relay=true\n"
        ));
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

        // Send while no listener is bound on `port` to provoke ICMP Port Unreachable
        // (ConnectionRefused) on the connected UDP socket's recv path.
        datagram
            .send("origin.example.test".into(), 53, b"mock-probe".to_vec())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Bind a server on the same port and confirm the same session still relays traffic.
        let server = UdpSocket::bind(("127.0.0.1", port)).await.unwrap();
        let server_task = tokio::spawn(async move {
            let mut crypto = SsUdpCrypto::new(SsMethod::None, "").unwrap();
            let mut buf = [0u8; 2048];
            let (len, peer) = server.recv_from(&mut buf).await.unwrap();
            let (host, target_port, payload) = crypto.open(&buf[..len]).unwrap();
            assert_eq!(
                (host.as_str(), target_port, payload.as_slice()),
                ("origin.example.test", 53, b"mock-after-icmp".as_slice())
            );
            let reply = crypto.seal(&host, target_port, b"mock-reply").unwrap();
            server.send_to(&reply, peer).await.unwrap();
        });

        // Retry send up to 3 times in case the OS queued a second ECONNREFUSED on send.
        let mut received = None;
        for _ in 0..3 {
            datagram
                .send(
                    "origin.example.test".into(),
                    53,
                    b"mock-after-icmp".to_vec(),
                )
                .await
                .expect("transient ICMP ConnectionRefused must not tear down Shadowsocks UDP session");
            if let Ok(reply) = tokio::time::timeout(Duration::from_millis(250), datagram.recv()).await
            {
                received = Some(reply.expect("Shadowsocks UDP session failed after ICMP error"));
                break;
            }
        }
        assert_eq!(
            received,
            Some(("origin.example.test".into(), 53, b"mock-reply".to_vec()))
        );
        drop(datagram);
        server_task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn snell_v5_quic_proxy_split_client_hello_uses_single_socket() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // 1. Direct QUIC Proxy Mode branch.
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_port = server.local_addr().unwrap().port();
        let (reply_tx, mut reply_rx) = mpsc::channel(16);
        let (sender, receiver) = mpsc::channel(16);
        let metrics = crate::runtime::stats::RuntimeMetrics::new();
        let target_host = "split-hello.example.test";
        let envelope_overhead = 61 + target_host.len();

        let session = tokio::spawn(session_snell_v5_auto_quic_proxy_with_limits(
            UdpReplySink::Channel(reply_tx),
            SnellUdpServer::for_test("127.0.0.1".into(), server_port, "mock-secret".into(), 5),
            SnellStreamPath::direct_for_test(DialOptions::default()),
            Some(SnellV5QuicTransport::Direct(metrics)),
            receiver,
            Duration::from_secs(2),
            SnellV5SessionLimits::new(4, 2)
                .with_quic_rebind_delay(Duration::from_secs(1), Duration::from_secs(4)),
        ));

        let mut initial_part_1 = vec![0xc0, 0, 0, 0, 1, 0x11];
        initial_part_1.resize(1200, 0x11);
        let mut initial_part_2 = vec![0xc0, 0, 0, 0, 1, 0x22];
        initial_part_2.resize(1240, 0x22);
        let handshake_pkt = b"\xe0\x00\x00\x00\x01mock-handshake".to_vec();
        let mut buffer = [0u8; 4096];

        // Send a 2-datagram split ClientHello back-to-back before any server reply.
        sender
            .send((target_host.into(), 443, initial_part_1.clone()))
            .await
            .unwrap();
        sender
            .send((target_host.into(), 443, initial_part_2.clone()))
            .await
            .unwrap();

        let (len_1, peer_1) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(len_1, initial_part_1.len() + envelope_overhead);
        assert_ne!(&buffer[..len_1], initial_part_1.as_slice());

        let (len_2, peer_2) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(
            peer_2, peer_1,
            "back-to-back split ClientHello Initial #2 must stay on the same socket"
        );
        assert_eq!(
            &buffer[..len_2],
            initial_part_2.as_slice(),
            "back-to-back split ClientHello Initial #2 must be sent raw without re-enveloping"
        );

        // Server receives both fragments on the single session and completes handshake.
        server
            .send_to(b"mock-server-hello", peer_1)
            .await
            .unwrap();
        assert_eq!(
            reply_rx.recv().await.unwrap(),
            (target_host.into(), 443, b"mock-server-hello".to_vec())
        );

        sender
            .send((target_host.into(), 443, handshake_pkt.clone()))
            .await
            .unwrap();
        let (len_hs, peer_hs) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(peer_hs, peer_1);
        assert_eq!(&buffer[..len_hs], handshake_pkt.as_slice());

        server
            .send_to(b"mock-handshake-done", peer_1)
            .await
            .unwrap();
        assert_eq!(
            reply_rx.recv().await.unwrap(),
            (target_host.into(), 443, b"mock-handshake-done".to_vec())
        );

        drop(sender);
        session.await.unwrap().unwrap();

        // 2. Underlying-policy QUIC Proxy Mode branch (`Policy`).
        let policy_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let policy_port = policy_server.local_addr().unwrap().port();
        let engine = engine_from_profile(&format!(
            "[Proxy]\nLeaf = snell, 127.0.0.1, {policy_port}, psk=mock-secret, version=5, underlying-proxy=DIRECT\n"
        ));
        let mut datagram = open_policy_datagram(
            &engine,
            "Leaf",
            target_host,
            Vec::new(),
            Duration::from_secs(2),
            engine.dial_options(),
            None,
        )
        .await
        .unwrap();

        datagram
            .send(target_host.into(), 443, initial_part_1.clone())
            .await
            .unwrap();
        datagram
            .send(target_host.into(), 443, initial_part_2.clone())
            .await
            .unwrap();

        let (len_p1, policy_peer_1) = policy_server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(len_p1, initial_part_1.len() + envelope_overhead);
        assert_ne!(&buffer[..len_p1], initial_part_1.as_slice());

        let (len_p2, policy_peer_2) = policy_server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(
            policy_peer_2, policy_peer_1,
            "underlying-policy split ClientHello Initial #2 must stay on the same socket"
        );
        assert_eq!(&buffer[..len_p2], initial_part_2.as_slice());

        policy_server
            .send_to(b"mock-policy-server-hello", policy_peer_1)
            .await
            .unwrap();
        assert_eq!(
            datagram.recv().await.unwrap(),
            (target_host.into(), 443, b"mock-policy-server-hello".to_vec())
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn snell_v5_quic_proxy_rebinds_and_re_envelopes_retransmitted_initial_after_loss() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_port = server.local_addr().unwrap().port();
        let (reply_tx, mut reply_rx) = mpsc::channel(16);
        let (sender, receiver) = mpsc::channel(16);
        let metrics = crate::runtime::stats::RuntimeMetrics::new();
        let target_host = "retransmit.example.test";
        // Snell v5 QPM envelope overhead: 16B salt + (7B header + 16B tag)
        // + (4B request header + host.len() + 2B port + 16B tag) = 61 + host.len().
        let envelope_overhead = 61 + target_host.len();

        let session = tokio::spawn(session_snell_v5_auto_quic_proxy_with_limits(
            UdpReplySink::Channel(reply_tx),
            SnellUdpServer::for_test("127.0.0.1".into(), server_port, "mock-secret".into(), 5),
            SnellStreamPath::direct_for_test(DialOptions::default()),
            Some(SnellV5QuicTransport::Direct(metrics)),
            receiver,
            Duration::from_secs(2),
            SnellV5SessionLimits::new(4, 2)
                .with_quic_rebind_delay(Duration::from_millis(30), Duration::from_millis(120)),
        ));

        let mut initial_1 = vec![0xc0, 0, 0, 0, 1, 0x11];
        initial_1.resize(1200, 0x11);
        let mut initial_2 = vec![0xc0, 0, 0, 0, 1, 0x22];
        initial_2.resize(1240, 0x22);
        let mut zero_rtt = vec![0xd0, 0, 0, 0, 1, 0x33];
        zero_rtt.resize(128, 0x33);
        let mut initial_pto = vec![0xc0, 0, 0, 0, 1, 0x44];
        initial_pto.resize(1200, 0x44);
        let mut initial_ack = vec![0xc0, 0, 0, 0, 1, 0x55];
        initial_ack.resize(64, 0x55);
        let one_rtt = b"\x40mock-1rtt-payload".to_vec();

        let mut buffer = [0u8; 4096];

        // 1. Split 2-packet ClientHello arrives on socket #1; datagram #1 is dropped
        //    by the network/server without a reply, datagram #2 stays raw on socket #1.
        sender
            .send((target_host.into(), 443, initial_1.clone()))
            .await
            .unwrap();
        sender
            .send((target_host.into(), 443, initial_2.clone()))
            .await
            .unwrap();
        let (len_1, peer_1) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(len_1, initial_1.len() + envelope_overhead);
        assert_ne!(&buffer[..len_1], initial_1.as_slice());

        let (len_2, peer_1_split) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(peer_1_split, peer_1);
        assert_eq!(&buffer[..len_2], initial_2.as_slice());

        // 2. A non-Initial datagram (e.g. QUIC v1 0-RTT) sent before establishment
        //    stays raw on socket #1 rather than rebinding spuriously.
        sender
            .send((target_host.into(), 443, zero_rtt.clone()))
            .await
            .unwrap();
        let (len_0rtt, peer_0rtt) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(peer_0rtt, peer_1);
        assert_eq!(&buffer[..len_0rtt], zero_rtt.as_slice());

        // 3. After waiting past the initial 30ms rebind cooldown, the QUIC client's
        //    PTO-retransmitted Initial binds a fresh UDP socket and replays both
        //    buffered Initials in order: packet #1 enveloped, packet #2 raw.
        tokio::time::sleep(Duration::from_millis(45)).await;
        sender
            .send((target_host.into(), 443, initial_1.clone()))
            .await
            .unwrap();
        let (len_rebound_1, peer_2) = server.recv_from(&mut buffer).await.unwrap();
        assert_ne!(
            peer_2, peer_1,
            "retransmitted Initial after cooldown must rebind a fresh UDP socket"
        );
        assert_eq!(len_rebound_1, initial_1.len() + envelope_overhead);
        assert_ne!(&buffer[..len_rebound_1], initial_1.as_slice());

        let (len_rebound_2, peer_2_split) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(peer_2_split, peer_2);
        assert_eq!(&buffer[..len_rebound_2], initial_2.as_slice());

        // 4. Immediately sending another Initial within the doubled 60ms backoff
        //    cooldown stays raw on socket #2 without rebinding again.
        sender
            .send((target_host.into(), 443, initial_pto.clone()))
            .await
            .unwrap();
        let (len_cooldown, peer_cooldown) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(peer_cooldown, peer_2);
        assert_eq!(&buffer[..len_cooldown], initial_pto.as_slice());

        // 5. Server accepts the fresh session on socket #2 and replies.
        server
            .send_to(b"mock-server-initial", peer_2)
            .await
            .unwrap();
        assert_eq!(
            reply_rx.recv().await.unwrap(),
            (target_host.into(), 443, b"mock-server-initial".to_vec())
        );

        // 6. Once established, subsequent Initial ACKs (even after waiting past the
        //    rebind delay) and 1-RTT packets go out raw on socket #2 without rebinding.
        tokio::time::sleep(Duration::from_millis(75)).await;
        sender
            .send((target_host.into(), 443, initial_ack.clone()))
            .await
            .unwrap();
        let (len_ack, peer_ack) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(peer_ack, peer_2);
        assert_eq!(&buffer[..len_ack], initial_ack.as_slice());

        sender
            .send((target_host.into(), 443, one_rtt.clone()))
            .await
            .unwrap();
        let (len_1rtt, peer_1rtt) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(peer_1rtt, peer_2);
        assert_eq!(&buffer[..len_1rtt], one_rtt.as_slice());

        server.send_to(b"mock-server-1rtt", peer_2).await.unwrap();
        assert_eq!(
            reply_rx.recv().await.unwrap(),
            (target_host.into(), 443, b"mock-server-1rtt".to_vec())
        );

        drop(sender);
        session.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}
