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
use crate::runtime::test_harness::TestSnapshotHarness;
use std::net::{IpAddr, Ipv4Addr};

mod direct_cache;
mod session_flows;
mod underlying_and_accounting;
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

async fn with_timeout<F: std::future::Future>(duration: Duration, fut: F) -> F::Output {
    tokio::time::timeout(duration, fut).await.unwrap()
}

async fn spawn_udp_echo_once() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let echo = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = echo.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        let (length, peer) = echo.recv_from(&mut packet).await.unwrap();
        echo.send_to(&packet[..length], peer).await.unwrap();
    });
    (addr, task)
}

async fn spawn_udp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let echo = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = echo.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        loop {
            let (length, peer) = echo.recv_from(&mut packet).await.unwrap();
            echo.send_to(&packet[..length], peer).await.unwrap();
        }
    });
    (addr, task)
}

struct UdpRelayTestState {
    harness: TestSnapshotHarness,
    conn_log: Arc<ConnectionLog>,
    ctx: InboundCtx,
    socket: Arc<UdpSocket>,
    state: AssociationRuntimeState,
}

impl UdpRelayTestState {
    async fn load(prefix: &str, profile_text: &str, socket: UdpSocket) -> Self {
        let harness = TestSnapshotHarness::load(prefix, profile_text).await;
        let conn_log = ConnectionLog::new(16);
        let ctx = harness.inbound_ctx(conn_log.http_capture(), Duration::from_secs(30));
        Self {
            harness,
            conn_log,
            ctx,
            socket: Arc::new(socket),
            state: AssociationRuntimeState::default(),
        }
    }

    async fn dispatch_and_drain(
        &mut self,
        host: &str,
        port: u16,
        payload: &[u8],
        source: SocketAddr,
    ) {
        self.state
            .dispatch_encoded_datagram_for_test(
                &self.socket,
                &encode_socks5_udp(host, port, payload).unwrap(),
                source,
                &self.ctx,
                &self.harness.snapshot.engine,
                &self.conn_log,
            )
            .unwrap();
        with_timeout(
            Duration::from_secs(5),
            self.state.drain_background_for_test(
                &self.socket,
                &self.ctx,
                &self.harness.snapshot.engine,
                &self.conn_log,
            ),
        )
        .await;
    }

    async fn shutdown(self) -> Arc<ConnectionLog> {
        self.state.shutdown().await;
        self.harness.finish().await;
        self.conn_log
    }
}

async fn spawn_snell_v5_quic_proxy_session(
    capacity: usize,
    idle_timeout: Duration,
    limits: SnellV5SessionLimits,
) -> (
    UdpSocket,
    mpsc::Sender<(String, u16, Vec<u8>)>,
    mpsc::Receiver<(String, u16, Vec<u8>)>,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_port = server.local_addr().unwrap().port();
    let (reply_tx, reply_rx) = mpsc::channel(capacity);
    let (sender, receiver) = mpsc::channel(capacity);
    let metrics = crate::runtime::stats::RuntimeMetrics::new();
    let session = tokio::spawn(session_snell_v5_auto_quic_proxy_with_limits(
        UdpReplySink::Channel(reply_tx),
        SnellUdpServer::for_test("127.0.0.1".into(), server_port, "mock-secret".into(), 5),
        SnellStreamPath::direct_for_test(DialOptions::default()),
        Some(SnellV5QuicTransport::Direct(metrics)),
        receiver,
        idle_timeout,
        limits,
    ));
    (server, sender, reply_rx, session)
}

#[tokio::test]
async fn socks_udp_records_protocol_without_mixing_destinations() {
    let mut relay = UdpRelayTestState::load(
        "spike-udp-label",
        "[Rule]\nPROTOCOL,STUN,DIRECT\nPROTOCOL,QUIC,DIRECT\nFINAL,DIRECT\n",
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    )
    .await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = client.local_addr().unwrap();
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
            relay
                .dispatch_and_drain("127.0.0.1", port, &payload, source)
                .await;
            let (size, peer) = with_timeout(Duration::from_secs(5), target.recv_from(&mut buffer))
                .await
                .unwrap();
            assert_eq!(&buffer[..size], payload);
            target.send_to(&buffer[..size], peer).await.unwrap();
            let size = with_timeout(Duration::from_secs(5), client.recv(&mut buffer))
                .await
                .unwrap();
            assert_eq!(parse_socks5_udp(&buffer[..size]).unwrap().2, payload);
            let route = relay
                .state
                .cached_route_for_test("127.0.0.1", port)
                .unwrap();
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
            relay
                .state
                .expire_cached_route_for_test("127.0.0.1", port, UDP_ROUTE_CACHE_TTL);
        }
        assert_eq!(relay.state.session_count_for_test(), [1, 1, 2, 3][index]);
    }
    let (_, live) = relay.conn_log.snapshot_live().await;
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
    let conn_log = relay.shutdown().await;
    assert_eq!(conn_log.metrics().await.live, 0);
    let (_, recent) = conn_log.snapshot_recent().await;
    let mut labels = recent
        .iter()
        .map(|row| row.protocol.as_deref())
        .collect::<Vec<_>>();
    labels.sort();
    assert_eq!(labels, [None, Some("QUIC"), Some("STUN")]);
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

    let profile_text = format!(
        "[General]\nuse-local-host-item-for-proxy = {enabled}\n\
         [Proxy]\nRelay = ss, 127.0.0.1, {server_port}, encrypt-method=none, password=mock-secret, udp-relay=true\n\
         [Host]\nip.example.test = 192.0.2.70\n\
         alias.example.test = target.example.test\n\
         named.example.test = target.example.test, server:192.0.2.53\n\
         *.wild.example.test = wild-target.example.test\n\
         resolver.example.test = server:192.0.2.53\n\
         [Rule]\nFINAL,Relay\n"
    );
    let mut relay = UdpRelayTestState::load(
        "spike-udp-host",
        &profile_text,
        bind_reserved_udp_socket().await,
    )
    .await;
    let source = SocketAddr::from(([127, 0, 0, 1], 19_999));
    let mut seen = Vec::new();
    for host in hosts {
        relay
            .dispatch_and_drain(host, 19_053, b"probe", source)
            .await;
        let wire = with_timeout(Duration::from_secs(5), seen_rx.recv())
            .await
            .unwrap();
        seen.push((host.to_string(), wire));
    }
    let (_, live) = relay.conn_log.snapshot_live().await;
    // Destinations sharing one proxy session share its record; either way
    // the record names an original host, never a mapped target.
    assert!(!live.is_empty());
    assert!(
        live.iter().all(|row| hosts.contains(&row.host.as_str())),
        "connection records keep the original host"
    );
    let _ = relay.shutdown().await;
    server_task.abort();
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
