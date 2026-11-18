use super::*;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinSet;

struct ProbeResponseGate {
    arrived: tokio::sync::Semaphore,
    resume: tokio::sync::Semaphore,
}

impl ProbeResponseGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            arrived: tokio::sync::Semaphore::new(0),
            resume: tokio::sync::Semaphore::new(0),
        })
    }

    async fn pause(&self) {
        self.arrived.add_permits(1);
        self.resume.acquire().await.unwrap().forget();
    }
}

// All fixture forwarding is restricted to literal loopback addresses. Each
// listener owns its children, including UDP associations and their TCP controls.
struct ProbeServer {
    address: SocketAddr,
    connects: Arc<AtomicUsize>,
    packets: Arc<AtomicUsize>,
    tasks: JoinSet<()>,
}

impl ProbeServer {
    async fn socks() -> Self {
        Self::socks_with_udp_gate(None).await
    }

    async fn socks_with_udp_gate(gate: Option<Arc<ProbeResponseGate>>) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let connects = Arc::new(AtomicUsize::new(0));
        let packets = Arc::new(AtomicUsize::new(0));
        let counted_connects = Arc::clone(&connects);
        let counted_packets = Arc::clone(&packets);
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut clients = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept(), if clients.len() < 16 => {
                        let (stream, _) = accepted.unwrap();
                        let connects = Arc::clone(&counted_connects);
                        let packets = Arc::clone(&counted_packets);
                        let gate = gate.clone();
                        clients.spawn(async move {
                            serve_socks(stream, connects, packets, gate).await;
                        });
                    }
                    completed = clients.join_next(), if !clients.is_empty() => {
                        completed.unwrap().unwrap();
                    }
                }
            }
        });
        Self {
            address,
            connects,
            packets,
            tasks,
        }
    }

    async fn origin(https: bool) -> Self {
        Self::origin_with_gate(https, None).await
    }

    async fn origin_with_gate(https: bool, gate: Option<Arc<ProbeResponseGate>>) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let connects = Arc::new(AtomicUsize::new(0));
        let packets = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&connects);
        let tls = https.then(|| {
            let certificate = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
            let key =
                rustls_pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.cert.der().clone()], key.into())
            .unwrap();
            tokio_rustls::TlsAcceptor::from(Arc::new(config))
        });
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut clients = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept(), if clients.len() < 16 => {
                        let (mut stream, _) = accepted.unwrap();
                        counted.fetch_add(1, Ordering::SeqCst);
                        let tls = tls.clone();
                        let gate = gate.clone();
                        clients.spawn(async move {
                            if let Some(tls) = tls {
                                // Production roots must reject this local certificate.
                                assert!(tls.accept(stream).await.is_err());
                            } else {
                                let mut request = Vec::new();
                                while !request.ends_with(b"\r\n\r\n") {
                                    assert!(request.len() < 4096);
                                    request.push(stream.read_u8().await.unwrap());
                                }
                                assert!(request.starts_with(b"HEAD /probe HTTP/1.1\r\n"));
                                if let Some(gate) = gate {
                                    gate.pause().await;
                                }
                                stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await.unwrap();
                            }
                        });
                    }
                    completed = clients.join_next(), if !clients.is_empty() => {
                        completed.unwrap().unwrap();
                    }
                }
            }
        });
        Self {
            address,
            connects,
            packets,
            tasks,
        }
    }

    async fn dns() -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let connects = Arc::new(AtomicUsize::new(0));
        let packets = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&packets);
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut packet = [0_u8; 2048];
            loop {
                let (length, peer) = socket.recv_from(&mut packet).await.unwrap();
                assert!(length >= 12);
                counted.fetch_add(1, Ordering::SeqCst);
                packet[2] |= 0x80;
                socket.send_to(&packet[..length], peer).await.unwrap();
            }
        });
        Self {
            address,
            connects,
            packets,
            tasks,
        }
    }

    async fn stop(mut self) {
        self.tasks.abort_all();
        while let Some(result) = self.tasks.join_next().await {
            assert!(result.unwrap_err().is_cancelled());
        }
    }
}

async fn read_address(stream: &mut TcpStream) -> SocketAddr {
    let host = match stream.read_u8().await.unwrap() {
        1 => {
            let mut octets = [0_u8; 4];
            stream.read_exact(&mut octets).await.unwrap();
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        3 => {
            let mut bytes = vec![0; usize::from(stream.read_u8().await.unwrap())];
            stream.read_exact(&mut bytes).await.unwrap();
            String::from_utf8(bytes).unwrap().parse::<IpAddr>().unwrap()
        }
        atyp => panic!("unexpected fixture address type {atyp}"),
    };
    SocketAddr::new(host, stream.read_u16().await.unwrap())
}

async fn serve_socks(
    mut control: TcpStream,
    connects: Arc<AtomicUsize>,
    packets: Arc<AtomicUsize>,
    udp_gate: Option<Arc<ProbeResponseGate>>,
) {
    let mut greeting = [0; 3];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    control.write_all(&[5, 0]).await.unwrap();
    let mut request = [0; 3];
    control.read_exact(&mut request).await.unwrap();
    assert_eq!(request[0], 5);
    assert_eq!(request[2], 0);
    let target = read_address(&mut control).await;
    match request[1] {
        1 => {
            assert!(target.ip().is_loopback());
            let mut upstream = TcpStream::connect(target).await.unwrap();
            connects.fetch_add(1, Ordering::SeqCst);
            control
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut control, &mut upstream).await;
        }
        3 => {
            let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let mut response = vec![5, 0, 0, 1, 127, 0, 0, 1];
            response.extend_from_slice(&relay.local_addr().unwrap().port().to_be_bytes());
            control.write_all(&response).await.unwrap();
            let mut packet = [0_u8; 2048];
            loop {
                let (length, peer) = tokio::select! {
                    _ = control.read_u8() => break,
                    received = relay.recv_from(&mut packet) => received.unwrap(),
                };
                assert!(length >= 10);
                assert_eq!(&packet[..4], &[0, 0, 0, 1]);
                let destination = SocketAddr::new(
                    Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]).into(),
                    u16::from_be_bytes([packet[8], packet[9]]),
                );
                assert!(destination.ip().is_loopback());
                packets.fetch_add(1, Ordering::SeqCst);
                if let Some(gate) = &udp_gate
                    && destination.port() == 53
                {
                    // Answer the configured port-53 DNS probe within the fixture,
                    // without binding a privileged port or contacting a resolver.
                    assert!(length >= 22);
                    gate.pause().await;
                    packet[12] |= 0x80;
                    relay.send_to(&packet[..length], peer).await.unwrap();
                    continue;
                }
                let outbound = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                outbound.connect(destination).await.unwrap();
                outbound.send(&packet[10..length]).await.unwrap();
                let mut reply = [0_u8; 2048];
                let received = timeout(Duration::from_secs(2), outbound.recv(&mut reply))
                    .await
                    .unwrap()
                    .unwrap();
                let mut framed = packet[..10].to_vec();
                framed.extend_from_slice(&reply[..received]);
                relay.send_to(&framed, peer).await.unwrap();
            }
        }
        command => panic!("unexpected fixture command {command}"),
    }
}

async fn check_tcp_path(groups: &str, https: bool, expected_relays: usize) {
    check_tcp_member_path(groups, https, expected_relays, None).await;
}

async fn assert_probe_history_roundtrip(source: &str, engine: &PolicyEngine) {
    let directory = history::HistoryDirectory::new();
    let profile = directory.0.join("profile.conf");
    std::fs::write(&profile, source).unwrap();
    let state_path = directory.0.join("state");
    let store = crate::runtime::state::GroupRuntimeStore::open(&profile, &state_path).await;
    let saved = engine.group_runtime_state().await;
    assert!(!saved.probe_routes.is_empty());
    store.replace(saved.clone()).await.unwrap();
    drop(store);
    let reopened = crate::runtime::state::GroupRuntimeStore::open(&profile, &state_path).await;
    assert!(reopened.take_load_warning().is_none());
    let next = engine_from_profile(source);
    next.restore_group_runtime_state(&reopened.snapshot().await)
        .await;
    assert_eq!(
        next.state.read().await.probe_health.len(),
        saved.probe_routes.len()
    );
    for group in engine.table().groups.values() {
        let restored_group = next.table().find_group(&group.name).unwrap();
        assert_eq!(
            next.group_probe_snapshots(restored_group).await,
            HashMap::new(),
            "{} restored UI-facing TCP results",
            group.name,
        );
        assert_eq!(
            next.group_udp_probe_snapshots(restored_group).await,
            HashMap::new(),
            "{} restored UI-facing UDP results",
            group.name,
        );
    }
}

async fn check_tcp_member_path(
    groups: &str,
    https: bool,
    expected_relays: usize,
    requested: Option<&str>,
) {
    let origin = ProbeServer::origin(https).await;
    let leaf = ProbeServer::socks().await;
    let relay = ProbeServer::socks().await;
    let scheme = if https { "https" } else { "http" };
    let source = format!(
        "[General]\nproxy-test-url={scheme}://{}/probe\ntest-timeout=2\n\
         [Proxy]\nLeaf=socks5,127.0.0.1,{}\nRelay=socks5,127.0.0.1,{}\n\
         [Proxy Group]\n{groups}\n",
        origin.address,
        leaf.address.port(),
        relay.address.port(),
    );
    let engine = engine_from_profile(&source);
    let results = timeout(
        Duration::from_secs(5),
        engine.test_group("Outer", requested, None),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(results.len(), 1);
    let accepted = results[0].ok;
    let error = results[0].error.clone();
    let actual = relay.connects.load(Ordering::SeqCst);
    assert_eq!(leaf.connects.load(Ordering::SeqCst), 1);
    assert_eq!(origin.connects.load(Ordering::SeqCst), 1);
    origin.stop().await;
    leaf.stop().await;
    relay.stop().await;
    if https {
        assert!(!accepted, "untrusted fixture origin was accepted");
        assert!(
            error
                .as_deref()
                .is_some_and(|error| error.contains("UnknownIssuer")),
            "{error:?}"
        );
    } else {
        assert!(accepted, "{error:?}");
    }
    assert_eq!(
        actual, expected_relays,
        "probe bypassed its effective underlying"
    );
    assert_probe_history_roundtrip(&source, &engine).await;
}

#[tokio::test]
async fn direct_http_group_probe_uses_underlying_control() {
    check_tcp_path("Outer=url-test,Leaf,underlying-proxy=Relay", false, 1).await;
}

#[tokio::test]
async fn nested_http_group_probe_ignores_outer_underlying() {
    check_tcp_path(
        "Inner=select,Leaf\nOuter=url-test,Inner,underlying-proxy=Relay",
        false,
        0,
    )
    .await;
}

#[tokio::test]
async fn nested_http_group_probe_preserves_inner_underlying() {
    check_tcp_path(
        "Inner=select,Leaf,underlying-proxy=Relay\nOuter=url-test,Inner",
        false,
        1,
    )
    .await;
}

#[tokio::test]
async fn nested_http_group_probe_inner_underlying_wins() {
    check_tcp_path(
        "Inner=select,Leaf,underlying-proxy=Relay\nOuter=url-test,Inner,underlying-proxy=REJECT",
        false,
        1,
    )
    .await;
}

#[tokio::test]
async fn nested_default_member_probe_preserves_underlying() {
    check_tcp_member_path(
        "Inner=select,Leaf,underlying-proxy=Relay\nOuter=subnet,default=Inner",
        false,
        1,
        Some("Inner"),
    )
    .await;
}

#[tokio::test]
async fn direct_https_group_probe_uses_underlying_and_checks_origin_certificate() {
    check_tcp_path("Outer=url-test,Leaf,underlying-proxy=Relay", true, 1).await;
}

#[tokio::test]
async fn nested_https_group_probe_uses_underlying_and_checks_origin_certificate() {
    check_tcp_path(
        "Inner=select,Leaf,underlying-proxy=Relay\nOuter=url-test,Inner",
        true,
        1,
    )
    .await;
}

async fn check_udp_path(nested: bool) {
    let origin = ProbeServer::dns().await;
    let leaf = ProbeServer::socks().await;
    let relay = ProbeServer::socks().await;
    let (inner_via, member, outer_via) = if nested {
        (",underlying-proxy=Relay", "Inner", "")
    } else {
        ("", "Leaf", ",underlying-proxy=Relay")
    };
    let engine = engine_from_profile(&format!(
        "[Proxy]\nLeaf=socks5,127.0.0.1,{},udp-relay=true\n\
         Relay=socks5,127.0.0.1,{},udp-relay=true\n\
         [Proxy Group]\nInner=select,Leaf{inner_via}\nOuter=url-test,{member}{outer_via}\n",
        leaf.address.port(),
        relay.address.port(),
    ));
    let group = engine.table().find_group("Outer").unwrap();
    let target = crate::runtime::general::UdpProbeTarget {
        hostname: "probe.example.test".into(),
        server: Ipv4Addr::LOCALHOST,
    };
    let result = timeout(
        Duration::from_secs(5),
        probe_udp_policy_at_port(
            &engine,
            Some(group),
            "Leaf (via Relay)",
            &target,
            origin.address.port(),
            Duration::from_secs(2),
            None,
        ),
    )
    .await
    .unwrap();
    let relayed_packets = relay.packets.load(Ordering::SeqCst);
    let relayed_controls = relay.connects.load(Ordering::SeqCst);
    assert_eq!(origin.packets.load(Ordering::SeqCst), 1);
    assert_eq!(leaf.packets.load(Ordering::SeqCst), 1);
    origin.stop().await;
    leaf.stop().await;
    relay.stop().await;
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(relayed_controls, 1, "UDP control bypassed underlying");
    assert_eq!(relayed_packets, 1, "UDP data bypassed underlying");
}

#[tokio::test]
async fn direct_udp_group_probe_uses_underlying_control_and_data() {
    check_udp_path(false).await;
}

#[tokio::test]
async fn nested_udp_group_probe_uses_underlying_control_and_data() {
    check_udp_path(true).await;
}

#[tokio::test]
async fn nested_same_leaf_different_underlying_routes_are_not_deduplicated() {
    let origin = ProbeServer::origin(false).await;
    let leaf = ProbeServer::socks().await;
    let relay_a = ProbeServer::socks().await;
    let relay_b = ProbeServer::socks().await;
    let source = format!(
        "[General]\nproxy-test-url=http://{}/probe\ntest-timeout=2\n\
         [Proxy]\nLeaf=socks5,127.0.0.1,{}\n\
         RelayA=socks5,127.0.0.1,{}\nRelayB=socks5,127.0.0.1,{}\n\
         [Proxy Group]\nInnerA=select,Leaf,underlying-proxy=RelayA\n\
         InnerB=select,Leaf,underlying-proxy=RelayB\nOuter=url-test,InnerA,InnerB\n",
        origin.address,
        leaf.address.port(),
        relay_a.address.port(),
        relay_b.address.port(),
    );
    let engine = engine_from_profile(&source);
    let results = timeout(
        Duration::from_secs(5),
        engine.test_group("Outer", None, None),
    )
    .await
    .unwrap()
    .unwrap();
    let routed_a = relay_a.connects.load(Ordering::SeqCst);
    let routed_b = relay_b.connects.load(Ordering::SeqCst);
    origin.stop().await;
    leaf.stop().await;
    relay_a.stop().await;
    relay_b.stop().await;
    assert_eq!(
        results.len(),
        2,
        "distinct effective paths were merged by leaf name"
    );
    assert!(results.iter().all(|result| result.ok), "{results:?}");
    assert_eq!((routed_a, routed_b), (1, 1));
    assert_probe_history_roundtrip(&source, &engine).await;
}

#[tokio::test]
async fn nested_probe_owner_index_tracks_derived_members() {
    let engine = engine_from_profile(
        "[Proxy]\nLeaf=socks5,leaf.example.test,1080\nRelay=socks5,relay.example.test,1080\n\
         [Proxy Group]\nInner=select,Leaf,underlying-proxy=Relay\nOuter=url-test,Inner\n",
    );
    let inner = engine.table().find_group("Inner").unwrap();
    assert_eq!(inner.members, ["Leaf (via Relay)"]);
    let target = engine
        .direct_probe_target(inner, "Leaf (via Relay)")
        .await
        .unwrap();
    let owners = engine.probe_owner_names("Leaf (via Relay)", &target.route);
    assert!(owners.iter().any(|owner| owner == "Inner"));
    assert!(owners.iter().any(|owner| owner == "Outer"), "{owners:?}");
}

#[test]
fn shared_group_owner_index_separates_derived_and_nested_members() {
    let engine = engine_from_profile(
        "[Proxy]\nLeaf=socks5,leaf.example.test,1080\n\
         EntryA=socks5,a.example.test,1080\nEntryB=socks5,b.example.test,1080\n\
         [Proxy Group]\nShared=url-test,Leaf\n\
         Left=url-test,Shared,Leaf,underlying-proxy=EntryA\n\
         Right=url-test,Shared,Leaf,underlying-proxy=EntryB\nRoot=url-test,Left,Right\n",
    );
    for (entry, intermediate) in [("EntryA", "Left"), ("EntryB", "Right")] {
        let member = format!("Leaf (via {entry})");
        let route = probe::probe_route_identity(engine.table(), &member).unwrap();
        let owners = engine.probe_owner_names(&member, &route);
        assert_eq!(owners.len(), 2, "{entry}: {owners:?}");
        assert!(owners.iter().any(|owner| owner == "Root"));
        assert!(owners.iter().any(|owner| owner == intermediate));
    }
    // The nested group keeps its own path; outer groups do not rewrite it.
    let route = probe::probe_route_identity(engine.table(), "Leaf").unwrap();
    let mut owners = engine.probe_owner_names("Leaf", &route);
    owners.sort();
    assert_eq!(owners, ["Left", "Right", "Root", "Shared"]);
}

#[tokio::test]
async fn shared_dag_owner_index_and_probe_expansion_have_separate_bounds() {
    let mut source = String::from(
        "[Proxy]\nLeaf=socks5,leaf.example.test,1080\n[Proxy Group]\n\
         A0=url-test,Leaf\nB0=url-test,Leaf\n",
    );
    for level in 1..18 {
        let previous = level - 1;
        source.push_str(&format!(
            "A{level}=url-test,A{previous},B{previous}\n\
             B{level}=url-test,A{previous},B{previous}\n"
        ));
    }
    source.push_str("Root=url-test,A17,B17\n");
    let engine = engine_from_profile(&source);
    let route = probe::probe_route_identity(engine.table(), "Leaf").unwrap();
    assert_eq!(engine.probe_owner_names("Leaf", &route).len(), 37);
    let root = engine.table().find_group("Root").unwrap();
    let error = engine
        .expand_group_probe_targets(root, root.members.clone())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("exceeds 65536 path steps"));
}

#[tokio::test]
async fn duplicate_candidates_and_defaults_do_not_repeat_membership_paths() {
    let engine = engine_from_profile(
        "[Proxy]\nLeaf=socks5,leaf.example.test,1080\n\
         [Proxy Group]\nInner=url-test,Leaf,Leaf,default=Leaf\n\
         Root=url-test,Inner,Inner,default=Inner\n",
    );
    let root = engine.table().find_group("Root").unwrap();
    let targets = engine
        .expand_group_probe_targets(
            root,
            root.members
                .iter()
                .chain(root.default_member.iter())
                .cloned()
                .collect(),
        )
        .await
        .unwrap();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].paths, vec![vec!["Root", "Inner", "Leaf"]]);
}

#[tokio::test]
async fn parent_probe_projection_does_not_reuse_child_under_another_underlying() {
    let engine = engine_from_profile(
        "[Proxy]\nLeaf=socks5,leaf.example.test,1080\n\
         RelayA=socks5,relay-a.example.test,1080\nRelayB=socks5,relay-b.example.test,1080\n\
         [Proxy Group]\nInner=select,Leaf,underlying-proxy=RelayA\n\
         Outer=url-test,Inner,underlying-proxy=RelayB\n",
    );
    engine.mark_alive("Inner", "Leaf", Some(11)).await;
    let inner = engine.table().find_group("Inner").unwrap();
    engine
        .record_probe_snapshot(
            inner,
            "Leaf",
            GroupProbeSnapshot {
                ok: true,
                latency_ms: Some(11),
                checked_at_unix_ms: unix_time_ms(),
            },
        )
        .await;
    let outer = engine.table().find_group("Outer").unwrap();
    engine.sync_group_member_health(outer).await;
    let state = engine.state.read().await;
    assert!(
        state
            .health
            .get(&health_key("Outer", "Inner"))
            .is_none_or(|health| health.last_probe.is_none()),
        "the parent inherited a result measured on the child's different route"
    );
}

#[tokio::test]
async fn network_change_rejects_in_flight_tcp_udp_probe_results() {
    check_in_flight_probe_invalidation(ProbeInvalidation::Network).await;
}

#[tokio::test]
async fn underlying_selection_rejects_in_flight_tcp_udp_probe_results() {
    check_in_flight_probe_invalidation(ProbeInvalidation::Manual).await;
}

#[tokio::test]
async fn automatic_underlying_switch_retries_real_tcp_udp_probes() {
    check_in_flight_probe_invalidation(ProbeInvalidation::Automatic).await;
}

#[tokio::test]
async fn evaluated_underlying_probe_does_not_wait_for_its_outer_probe_permit() {
    check_evaluated_underlying_admission(false).await;
}

#[tokio::test]
async fn evaluated_underlying_tcp_udp_probes_share_and_release_their_outer_permit() {
    check_evaluated_underlying_admission(true).await;
}

#[tokio::test]
async fn smart_underlying_connector_retains_nested_probe_admission() {
    check_smart_underlying_admission(false, false).await;
}

#[tokio::test]
async fn smart_http_connector_retains_nested_probe_admission() {
    check_smart_underlying_admission(true, false).await;
}

#[tokio::test]
async fn smart_underlying_tcp_udp_share_nested_probe_admission() {
    check_smart_underlying_admission(false, true).await;
}

async fn check_smart_underlying_admission(http: bool, udp: bool) {
    let origin = ProbeServer::origin(false).await;
    let gate = ProbeResponseGate::new();
    gate.resume.add_permits(2);
    let leaf = ProbeServer::socks_with_udp_gate(Some(Arc::clone(&gate))).await;
    let hop = ProbeServer::socks_with_udp_gate(Some(Arc::clone(&gate))).await;
    let relay = ProbeServer::socks_with_udp_gate(Some(gate)).await;
    let udp_config = if udp {
        "proxy-test-udp=probe.example.test@127.0.0.1\n"
    } else {
        ""
    };
    let engine = engine_from_profile(&format!(
        "[General]\nproxy-test-url=http://{}/probe\ntest-timeout=5\n{udp_config}\
         [Proxy]\nLeaf=socks5,127.0.0.1,{},udp-relay=true\n\
         Hop=socks5,127.0.0.1,{},underlying-proxy=Evaluate,udp-relay=true\n\
         Relay=socks5,127.0.0.1,{},udp-relay=true\n\
         [Proxy Group]\nEvaluate=url-test,Relay,evaluate-before-use=true,interval=3600\n\
         Transport=smart,Hop,interval=3600\n\
         Outer=url-test,Leaf,underlying-proxy=Transport\n",
        origin.address,
        leaf.address.port(),
        hop.address.port(),
        relay.address.port(),
    ));
    engine
        .state
        .write()
        .await
        .last_eval
        .insert("Transport".into(), Instant::now());
    let held = engine
        .probe_permits
        .acquire_many((GROUP_PROBE_CONCURRENCY - 1) as u32)
        .await
        .unwrap();
    let results = timeout(Duration::from_secs(2), async {
        if http {
            engine
                .test_policies(
                    &["Transport".into()],
                    &format!("http://{}/probe", origin.address),
                    None,
                )
                .await
        } else {
            engine.test_group("Outer", None, None).await
        }
    })
    .await
    .expect("Smart connector lost the outer probe admission context")
    .unwrap();
    assert!(results[0].ok, "{:?}", results[0].error);
    if udp {
        assert!(results[0].udp.as_ref().unwrap().ok, "{:?}", results[0].udp);
    }
    assert_eq!(origin.connects.load(Ordering::SeqCst), 2);
    assert_eq!(leaf.connects.load(Ordering::SeqCst), usize::from(!http));
    assert_eq!(hop.connects.load(Ordering::SeqCst), if udp { 2 } else { 1 });
    assert_eq!(
        relay.connects.load(Ordering::SeqCst),
        if udp { 4 } else { 2 }
    );
    assert_eq!(leaf.packets.load(Ordering::SeqCst), usize::from(udp));
    assert_eq!(hop.packets.load(Ordering::SeqCst), usize::from(udp));
    assert_eq!(
        relay.packets.load(Ordering::SeqCst),
        if udp { 2 } else { 0 }
    );
    drop(held);
    origin.stop().await;
    leaf.stop().await;
    hop.stop().await;
    relay.stop().await;
}

#[tokio::test]
async fn caught_probe_wait_cancellation_cannot_bypass_admission_on_redial() {
    check_caught_probe_wait_cancellation(false).await;
}

#[tokio::test]
async fn caught_probe_wait_cancellation_cannot_bypass_http_forward_admission() {
    check_caught_probe_wait_cancellation(true).await;
}

async fn check_caught_probe_wait_cancellation(http: bool) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let engine = engine_from_profile(&format!(
        "[Proxy]\nProxy=http,127.0.0.1,{port},always-use-connect=false\n\
         [Proxy Group]\nGroup=select,DIRECT\n"
    ));
    let held = engine
        .probe_permits
        .acquire_many((GROUP_PROBE_CONCURRENCY - 1) as u32)
        .await
        .unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let (cancel, cancelled) = tokio::sync::oneshot::channel::<()>();
    let task = {
        let engine = Arc::clone(&engine);
        let entered = Arc::clone(&entered);
        tokio::spawn(async move {
            ProbeAdmission::new(&engine.probe_permits)
                .run(async {
                    tokio::select! {
                        _ = waiting_for_probe(async {
                            entered.notify_one();
                            std::future::pending::<()>().await;
                        }) => unreachable!(),
                        _ = cancelled => {},
                    }
                    if http {
                        engine
                            .dial_http("Proxy", "origin.example.test", 80)
                            .await
                            .unwrap()
                            .stream
                    } else {
                        engine.dial("DIRECT", "127.0.0.1", port).await.unwrap()
                    }
                })
                .await
        })
    };
    entered.notified().await;
    let competing = engine.probe_permits.acquire().await.unwrap();
    cancel.send(()).unwrap();
    let premature = timeout(Duration::from_millis(30), listener.accept()).await;
    drop(competing);
    if premature.is_err() {
        let _ = timeout(Duration::from_secs(1), listener.accept())
            .await
            .unwrap()
            .unwrap();
    }
    let stream = timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap();
    drop(stream);
    drop(held);
    assert!(
        premature.is_err(),
        "redial opened a socket while all probe slots were occupied"
    );
    assert_eq!(
        engine.probe_permits.available_permits(),
        GROUP_PROBE_CONCURRENCY
    );
}

#[tokio::test]
async fn caught_probe_wait_cancellation_cannot_bypass_udp_admission() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let engine = engine_from_profile("[Proxy Group]\nGroup=select,DIRECT\n");
    let held = engine
        .probe_permits
        .acquire_many((GROUP_PROBE_CONCURRENCY - 1) as u32)
        .await
        .unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let (cancel, cancelled) = tokio::sync::oneshot::channel::<()>();
    let task = {
        let engine = Arc::clone(&engine);
        let entered = Arc::clone(&entered);
        tokio::spawn(async move {
            ProbeAdmission::new(&engine.probe_permits)
                .run(async {
                    tokio::select! {
                        _ = waiting_for_probe(async {
                            entered.notify_one();
                            std::future::pending::<()>().await;
                        }) => unreachable!(),
                        _ = cancelled => {},
                    }
                    probe_udp_policy_at_port(
                        &engine,
                        None,
                        "DIRECT",
                        &crate::runtime::general::UdpProbeTarget {
                            hostname: "probe.example.test".into(),
                            server: Ipv4Addr::LOCALHOST,
                        },
                        port,
                        Duration::from_secs(2),
                        None,
                    )
                    .await
                    .unwrap()
                })
                .await
        })
    };
    entered.notified().await;
    let competing = engine.probe_permits.acquire().await.unwrap();
    cancel.send(()).unwrap();
    let mut query = [0_u8; 2048];
    let premature = timeout(Duration::from_millis(30), socket.recv_from(&mut query)).await;
    let early = premature.is_ok();
    drop(competing);
    let (len, peer) = match premature {
        Ok(result) => result.unwrap(),
        Err(_) => timeout(Duration::from_secs(1), socket.recv_from(&mut query))
            .await
            .unwrap()
            .unwrap(),
    };
    assert!(len >= 12);
    query[2] |= 0x80;
    socket.send_to(&query[..len], peer).await.unwrap();
    timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap();
    drop(held);
    assert!(
        !early,
        "UDP probe sent a packet while all probe slots were occupied"
    );
    assert_eq!(
        engine.probe_permits.available_permits(),
        GROUP_PROBE_CONCURRENCY
    );
}

#[tokio::test]
async fn exhausted_probe_admission_does_not_block_regular_direct_or_smart_dials() {
    let origin = ProbeServer::origin(false).await;
    let relay = ProbeServer::socks().await;
    let engine = engine_from_profile(&format!(
        "[Proxy]\nRelay=socks5,127.0.0.1,{}\n\
         [Proxy Group]\nTransport=smart,Relay,interval=3600\n",
        relay.address.port(),
    ));
    engine
        .state
        .write()
        .await
        .last_eval
        .insert("Transport".into(), Instant::now());
    let held = engine
        .probe_permits
        .acquire_many(GROUP_PROBE_CONCURRENCY as u32)
        .await
        .unwrap();
    for policy in ["DIRECT", "Transport"] {
        let mut stream = timeout(
            Duration::from_secs(2),
            engine.dial(policy, "127.0.0.1", origin.address.port()),
        )
        .await
        .expect("regular dial was restricted by the probe pool")
        .unwrap();
        stream
            .write_all(b"HEAD /probe HTTP/1.1\r\nHost: probe.example.test\r\n\r\n")
            .await
            .unwrap();
        let headers = timeout(
            Duration::from_secs(1),
            read_http_response_headers(&mut stream),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(headers.starts_with("HTTP/1.1 204"));
        assert_eq!(engine.probe_permits.available_permits(), 0);
    }
    assert_eq!(origin.connects.load(Ordering::SeqCst), 2);
    assert_eq!(relay.connects.load(Ordering::SeqCst), 1);
    drop(held);
    origin.stop().await;
    relay.stop().await;
}

async fn check_evaluated_underlying_admission(udp: bool) {
    let origin = ProbeServer::origin(false).await;
    let gate = ProbeResponseGate::new();
    gate.resume.add_permits(2);
    let leaf = ProbeServer::socks_with_udp_gate(Some(Arc::clone(&gate))).await;
    let relay = ProbeServer::socks_with_udp_gate(Some(gate)).await;
    let udp_config = if udp {
        "proxy-test-udp=probe.example.test@127.0.0.1\n"
    } else {
        ""
    };
    let engine = engine_from_profile(&format!(
        "[General]\nproxy-test-url=http://{}/probe\ntest-timeout=5\n{udp_config}\
         [Proxy]\nLeaf=socks5,127.0.0.1,{},udp-relay=true\n\
         Relay=socks5,127.0.0.1,{},udp-relay=true\n\
         [Proxy Group]\nTransport=url-test,Relay,evaluate-before-use=true,interval=3600\n\
         Outer=url-test,Leaf,underlying-proxy=Transport\n",
        origin.address,
        leaf.address.port(),
        relay.address.port(),
    ));
    let held = engine
        .probe_permits
        .acquire_many((GROUP_PROBE_CONCURRENCY - 1) as u32)
        .await
        .unwrap();
    let results = timeout(
        Duration::from_secs(2),
        engine.test_group("Outer", None, None),
    )
    .await
    .expect("underlying evaluation waited for a permit held by its own outer probe")
    .unwrap();
    assert!(results[0].ok, "{:?}", results[0].error);
    if udp {
        assert!(results[0].udp.as_ref().unwrap().ok, "{:?}", results[0].udp);
    }
    assert_eq!(origin.connects.load(Ordering::SeqCst), 2);
    assert_eq!(
        relay.connects.load(Ordering::SeqCst),
        if udp { 3 } else { 2 }
    );
    assert_eq!(
        relay.packets.load(Ordering::SeqCst),
        if udp { 2 } else { 0 }
    );
    assert_eq!(leaf.packets.load(Ordering::SeqCst), usize::from(udp));
    drop(held);
    origin.stop().await;
    leaf.stop().await;
    relay.stop().await;
}

#[tokio::test]
async fn flapping_automatic_underlying_probes_fail_without_fresh_history() {
    check_in_flight_probe_invalidation(ProbeInvalidation::Flapping).await;
}

#[tokio::test]
async fn queued_tcp_udp_probe_checks_manual_transport_again_after_admission() {
    let origin = ProbeServer::origin(false).await;
    let leaf = ProbeServer::socks().await;
    let relay = ProbeServer::socks().await;
    let engine = engine_from_profile(&format!(
        "[General]\nproxy-test-url=http://{}/probe\n\
         proxy-test-udp=probe.example.test@127.0.0.1\n\
         [Proxy]\nLeaf=socks5,127.0.0.1,{},udp-relay=true\n\
         Relay=socks5,127.0.0.1,{},udp-relay=true\n\
         [Proxy Group]\nTransport=select,Relay,DIRECT\n\
         Outer=url-test,Leaf,underlying-proxy=Transport\n",
        origin.address,
        leaf.address.port(),
        relay.address.port(),
    ));
    let group = engine.table().find_group("Outer").unwrap();
    let target = engine
        .expand_group_probe_targets(group, group.members.clone())
        .await
        .unwrap()
        .remove(0);
    let held = engine
        .probe_permits
        .acquire_many(GROUP_PROBE_CONCURRENCY as u32)
        .await
        .unwrap();
    let probe = engine.probe_target_health(group, &target, None);
    tokio::pin!(probe);
    assert!(futures_util::poll!(probe.as_mut()).is_pending());
    engine.select_member("Transport", "DIRECT").await.unwrap();
    drop(held);
    let (tcp, udp) = timeout(Duration::from_secs(1), probe).await.unwrap();
    assert!(
        tcp.unwrap_err()
            .to_string()
            .contains("underlying selection changed")
    );
    assert!(!udp.unwrap().ok);
    assert!(engine.group_probe_snapshots(group).await.is_empty());
    assert!(engine.group_udp_probe_snapshots(group).await.is_empty());
    assert_eq!(origin.connects.load(Ordering::SeqCst), 0);
    assert_eq!(leaf.connects.load(Ordering::SeqCst), 0);
    assert_eq!(leaf.packets.load(Ordering::SeqCst), 0);
    assert_eq!(relay.connects.load(Ordering::SeqCst), 0);
    assert_eq!(relay.packets.load(Ordering::SeqCst), 0);
    origin.stop().await;
    leaf.stop().await;
    relay.stop().await;
}

#[derive(Clone, Copy, PartialEq)]
enum ProbeInvalidation {
    Network,
    Manual,
    Automatic,
    Flapping,
}

async fn check_in_flight_probe_invalidation(mode: ProbeInvalidation) {
    let manual = mode != ProbeInvalidation::Network;
    let automatic = matches!(
        mode,
        ProbeInvalidation::Automatic | ProbeInvalidation::Flapping
    );
    let flapping = mode == ProbeInvalidation::Flapping;
    let gate = ProbeResponseGate::new();
    let origin = ProbeServer::origin_with_gate(false, Some(Arc::clone(&gate))).await;
    let leaf = ProbeServer::socks_with_udp_gate(Some(Arc::clone(&gate))).await;
    let relay_a = ProbeServer::socks_with_udp_gate(None).await;
    let relay_b = ProbeServer::socks_with_udp_gate(None).await;
    let underlying = if manual {
        ",underlying-proxy=Transport"
    } else {
        ""
    };
    let transport_kind = if automatic { "url-test" } else { "select" };
    let engine = engine_from_profile(&format!(
        "[General]\nproxy-test-url=http://{}/probe\n\
         proxy-test-udp=probe.example.test@127.0.0.1\ntest-timeout=5\n\
         [Proxy]\nLeaf=socks5,127.0.0.1,{},udp-relay=true\n\
         A=socks5,127.0.0.1,{},udp-relay=true\nB=socks5,127.0.0.1,{},udp-relay=true\n\
         [Proxy Group]\nTransport={transport_kind},A,B,interval=3600\nInner=select,Leaf{underlying}\nOuter=url-test,Inner\n\
         Chosen=select,DIRECT,REJECT\n",
        origin.address,
        leaf.address.port(),
        relay_a.address.port(),
        relay_b.address.port(),
    ));
    engine.select_member("Chosen", "REJECT").await.unwrap();
    if automatic {
        engine.mark_alive("Transport", "A", Some(17)).await;
        engine.mark_alive("Transport", "B", Some(17)).await;
        engine.set_url_test_winner("Transport", "A").await;
        engine
            .state
            .write()
            .await
            .last_eval
            .insert("Transport".into(), Instant::now());
    }
    let group = engine.table().find_group("Outer").unwrap();
    for invalidate in [true, false] {
        let probe = {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move { engine.test_group("Outer", None, None).await.unwrap() })
        };
        timeout(Duration::from_secs(5), gate.arrived.acquire_many(2))
            .await
            .expect("both real TCP and UDP requests must arrive")
            .unwrap()
            .forget();
        if invalidate {
            if automatic {
                engine.set_url_test_winner("Transport", "B").await;
            } else if manual {
                engine.select_member("Transport", "B").await.unwrap();
            } else {
                engine.invalidate_network_state().await;
            }
        }
        let revision = engine.group_runtime_revision.load(Ordering::Relaxed);
        gate.resume.add_permits(2);
        if automatic && invalidate {
            for retry in 0..if flapping { 2 } else { 1 } {
                timeout(Duration::from_secs(5), gate.arrived.acquire_many(2))
                    .await
                    .expect("automatic transport change must start fresh TCP and UDP probes")
                    .unwrap()
                    .forget();
                if flapping {
                    engine
                        .set_url_test_winner("Transport", if retry == 0 { "A" } else { "B" })
                        .await;
                }
                gate.resume.add_permits(2);
            }
        }
        let results = timeout(Duration::from_secs(5), probe)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(results.len(), 1);
        let result = &results[0];
        let leaf_name = if manual {
            "Leaf (via Transport)"
        } else {
            "Leaf"
        };
        assert_eq!(result.paths, vec![vec!["Outer", "Inner", leaf_name]]);
        let udp = result.udp.as_ref().expect("UDP probe ran alongside TCP");
        if invalidate && (!automatic || flapping) {
            let reason = if automatic {
                "automatic underlying selection changed"
            } else if manual {
                "underlying selection changed"
            } else {
                "network changed"
            };
            assert!(!result.ok);
            assert!(result.error.as_deref().unwrap().contains(reason));
            assert!(!udp.ok);
            assert_eq!(udp.latency_ms, None);
            assert!(udp.error.as_deref().unwrap().contains(reason));
            assert!(engine.group_probe_snapshots(group).await.is_empty());
            assert!(engine.group_udp_probe_snapshots(group).await.is_empty());
            assert!(engine.group_probe_due(group).await);
            let state = engine.state.read().await;
            assert!(state.probe_health.is_empty());
            assert!(!state.health.contains_key(&health_key("Outer", "Inner")));
            if !manual {
                assert!(state.health.is_empty());
            }
            assert!(!state.last_eval.contains_key("Outer"));
            assert!(!state.url_test_winner.contains_key("Outer"));
            if !automatic {
                assert_eq!(
                    engine.group_runtime_revision.load(Ordering::Relaxed),
                    revision
                );
            }
        } else {
            assert!(result.ok, "{:?}", result.error);
            assert!(udp.ok, "{:?}", udp.error);
            assert!(engine.group_probe_snapshots(group).await["Inner"].ok);
            assert!(engine.group_udp_probe_snapshots(group).await["Inner"].ok);
            assert!(!engine.group_probe_due(group).await);
        }
        assert_eq!(engine.state.read().await.selected["Chosen"], "REJECT");
    }
    let rounds = if flapping {
        4
    } else if automatic {
        3
    } else {
        2
    };
    assert_eq!(origin.connects.load(Ordering::SeqCst), rounds);
    assert_eq!(leaf.packets.load(Ordering::SeqCst), rounds);
    for (index, relay) in [&relay_a, &relay_b].into_iter().enumerate() {
        let packets = if flapping || (automatic && index == 1) {
            2
        } else {
            usize::from(manual)
        };
        assert_eq!(relay.packets.load(Ordering::SeqCst), packets);
        assert_eq!(relay.connects.load(Ordering::SeqCst) > 0, manual);
    }
    origin.stop().await;
    leaf.stop().await;
    relay_a.stop().await;
    relay_b.stop().await;
}

#[tokio::test]
async fn evaluate_waiters_retry_a_probe_flight_from_the_previous_network() {
    let gate = ProbeResponseGate::new();
    let origin = ProbeServer::origin_with_gate(false, Some(Arc::clone(&gate))).await;
    let engine = engine_from_profile(&format!(
        "[General]\nproxy-test-url=http://{}/probe\ntest-timeout=5\n\
         [Proxy Group]\nGroup=url-test,DIRECT,evaluate-before-use=true,interval=3600\n",
        origin.address,
    ));
    let mut waiters = JoinSet::new();
    let spawn_waiter = |waiters: &mut JoinSet<()>| {
        let engine = Arc::clone(&engine);
        waiters.spawn(async move {
            let group = engine.table().find_group("Group").unwrap();
            engine.run_probes_parallel(group, None).await;
            assert!(!engine.group_probe_due(group).await);
            assert!(engine.group_probe_snapshots(group).await["DIRECT"].ok);
        });
    };
    spawn_waiter(&mut waiters);
    timeout(Duration::from_secs(5), gate.arrived.acquire())
        .await
        .unwrap()
        .unwrap()
        .forget();
    let flight = engine.probe_flights.lock().unwrap()[&policy_identity_key("Group")].clone();
    spawn_waiter(&mut waiters);
    timeout(Duration::from_secs(5), flight.wait_for_followers(1))
        .await
        .unwrap();
    engine.invalidate_network_state().await;
    spawn_waiter(&mut waiters);
    timeout(Duration::from_secs(5), flight.wait_for_followers(2))
        .await
        .unwrap();
    gate.resume.add_permits(1);
    timeout(Duration::from_secs(5), gate.arrived.acquire())
        .await
        .expect("old flight completion must trigger evaluation on the new network")
        .unwrap()
        .forget();
    assert!(engine.state.read().await.last_eval.is_empty());
    gate.resume.add_permits(1);
    timeout(Duration::from_secs(5), async {
        while let Some(result) = waiters.join_next().await {
            result.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(
        origin.connects.load(Ordering::SeqCst),
        2,
        "waiters share both probe rounds"
    );
    origin.stop().await;
}

#[tokio::test]
async fn network_invalidation_cannot_split_probe_finalization() {
    let engine = engine_from_profile("[Proxy Group]\nGroup=url-test,DIRECT\n");
    let group = engine.table().find_group("Group").unwrap();
    let targets = engine
        .expand_group_probe_targets(group, group.members.clone())
        .await
        .unwrap();
    assert!(
        engine
            .record_target_probe_result(
                &targets[0],
                GroupProbeSnapshot {
                    ok: true,
                    latency_ms: Some(17),
                    checked_at_unix_ms: unix_time_ms()
                },
                Instant::now(),
            )
            .await
    );
    let coverage = ProbeBatchCoverage::from_targets(&targets);
    // Suspend the finalizer at its first state write, then queue invalidation.
    // Invalidation must linearize after the entire finalizer, not in its middle.
    let state = engine.state.read().await;
    let finalize = engine.finalize_probe_batch(group, &coverage);
    let invalidate = engine.invalidate_network_state();
    tokio::pin!(finalize, invalidate);
    assert!(futures_util::poll!(&mut finalize).is_pending());
    assert!(futures_util::poll!(&mut invalidate).is_pending());
    drop(state);
    timeout(Duration::from_secs(5), async {
        tokio::join!(finalize, invalidate);
    })
    .await
    .unwrap();
    let state = engine.state.read().await;
    assert_ne!(state.network_epoch, targets[0].network_epoch);
    assert!(state.health.is_empty());
    assert!(state.probe_health.is_empty());
    assert!(state.last_eval.is_empty());
    assert!(state.url_test_winner.is_empty());
}

#[tokio::test]
async fn obsolete_probe_batch_cannot_change_current_network_history() {
    let engine = engine_from_profile("[Proxy Group]\nGroup=url-test,DIRECT\n");
    let group = engine.table().find_group("Group").unwrap();
    let old_targets = engine
        .expand_group_probe_targets(group, group.members.clone())
        .await
        .unwrap();
    let old_coverage = ProbeBatchCoverage::from_targets(&old_targets);
    engine.invalidate_network_state().await;
    let targets = engine
        .expand_group_probe_targets(group, group.members.clone())
        .await
        .unwrap();
    assert_ne!(old_targets[0].network_epoch, targets[0].network_epoch);
    assert!(
        engine
            .record_target_probe_result(
                &targets[0],
                GroupProbeSnapshot {
                    ok: true,
                    latency_ms: Some(17),
                    checked_at_unix_ms: unix_time_ms()
                },
                Instant::now(),
            )
            .await
    );
    engine
        .finalize_probe_batch(group, &ProbeBatchCoverage::from_targets(&targets))
        .await;
    let evaluated = engine.state.read().await.last_eval["Group"];
    let revision = engine.group_runtime_revision.load(Ordering::Relaxed);
    assert!(
        !engine
            .record_target_probe_result(
                &old_targets[0],
                GroupProbeSnapshot {
                    ok: false,
                    latency_ms: Some(200),
                    checked_at_unix_ms: unix_time_ms()
                },
                Instant::now(),
            )
            .await
    );
    assert!(
        !engine
            .record_target_udp_probe_snapshot(
                &old_targets[0],
                GroupUdpProbeSnapshot {
                    ok: true,
                    latency_ms: Some(91),
                    checked_at_unix_ms: unix_time_ms()
                },
            )
            .await
    );
    engine.finalize_probe_batch(group, &old_coverage).await;
    // Targets that were queued before the network change must not start I/O.
    let (tcp, udp) = engine
        .probe_target_health(group, &old_targets[0], None)
        .await;
    assert!(
        tcp.unwrap_err()
            .to_string()
            .contains("network changed before")
    );
    assert!(udp.is_none());
    let state = engine.state.read().await;
    assert_eq!(state.last_eval["Group"], evaluated);
    assert_eq!(state.url_test_winner["Group"], "DIRECT");
    assert_eq!(
        state.health[&health_key("Group", "DIRECT")].rtt_ms,
        Some(17)
    );
    assert!(
        state.probe_health[&targets[0].route]
            .last_udp_probe
            .is_none()
    );
    assert_eq!(
        engine.group_runtime_revision.load(Ordering::Relaxed),
        revision
    );
}

#[tokio::test]
async fn network_invalidation_drops_parent_scoped_route_observations() {
    let engine = engine_from_profile(
        "[Proxy]\nLeaf=socks5,leaf.example.test,1080\nRelay=socks5,relay.example.test,1080\n\
         [Proxy Group]\nInner=url-test,Leaf\nOuter=url-test,Inner,underlying-proxy=Relay\n",
    );
    let group = engine.table().find_group("Outer").unwrap();
    let target = engine
        .expand_group_probe_targets(group, group.members.clone())
        .await
        .unwrap()
        .remove(0);
    engine
        .record_target_probe_result(
            &target,
            GroupProbeSnapshot {
                ok: true,
                latency_ms: Some(17),
                checked_at_unix_ms: unix_time_ms(),
            },
            Instant::now(),
        )
        .await;
    engine
        .record_target_udp_probe_snapshot(
            &target,
            GroupUdpProbeSnapshot {
                ok: true,
                latency_ms: Some(25),
                checked_at_unix_ms: unix_time_ms(),
            },
        )
        .await;
    assert!(
        engine
            .group_probe_snapshots(group)
            .await
            .contains_key("Inner")
    );
    assert!(
        engine
            .group_udp_probe_snapshots(group)
            .await
            .contains_key("Inner")
    );
    engine.invalidate_network_state().await;
    engine.sync_group_member_health(group).await;
    assert!(engine.group_probe_snapshots(group).await.is_empty());
    assert!(engine.group_udp_probe_snapshots(group).await.is_empty());
    assert!(engine.state.read().await.probe_health.is_empty());
}

async fn check_child_probe_interval(inner_via: bool) {
    let origin = ProbeServer::origin(false).await;
    let leaf = ProbeServer::socks().await;
    let relay = ProbeServer::socks().await;
    let (child_entry, member) = if inner_via {
        (",underlying-proxy=Relay", "Leaf (via Relay)")
    } else {
        ("", "Leaf")
    };
    // The outer underlying-proxy only applies to Outer's direct proxy members,
    // so the parent always measures the child's own route.
    let engine = engine_from_profile(&format!(
        "[General]\nproxy-test-url=http://{}/probe\ntest-timeout=2\n\
         [Proxy]\nLeaf=socks5,127.0.0.1,{}\nRelay=socks5,127.0.0.1,{}\n\
         [Proxy Group]\nInner=url-test,Leaf{child_entry}\n\
         Outer=url-test,Inner,underlying-proxy=Relay\n",
        origin.address,
        leaf.address.port(),
        relay.address.port(),
    ));
    let results = engine.test_group("Outer", None, None).await.unwrap();
    assert!(results.iter().all(|result| result.ok), "{results:?}");
    assert_eq!(
        relay.connects.load(Ordering::SeqCst),
        usize::from(inner_via)
    );
    let state = engine.state.read().await;
    assert!(state.last_eval.contains_key("Outer"));
    assert!(state.last_eval.contains_key("Inner"));
    assert!(state.health.contains_key(&health_key("Inner", member)));
    assert!(
        state.health[&health_key("Outer", "Inner")]
            .last_probe
            .as_ref()
            .unwrap()
            .ok
    );
    drop(state);
    let outer = engine.table().find_group("Outer").unwrap();
    let inner = engine.table().find_group("Inner").unwrap();
    assert!(
        engine
            .group_probe_snapshots(outer)
            .await
            .contains_key("Inner")
    );
    assert!(
        engine
            .group_probe_snapshots(inner)
            .await
            .contains_key(member)
    );
    origin.stop().await;
    leaf.stop().await;
    relay.stop().await;
}

#[tokio::test]
async fn parent_probe_completes_the_child_interval_despite_outer_underlying() {
    check_child_probe_interval(false).await;
}

#[tokio::test]
async fn parent_probe_completes_the_child_interval_on_its_own_underlying() {
    check_child_probe_interval(true).await;
}

#[tokio::test]
async fn parent_probe_does_not_complete_a_partially_measured_child_interval() {
    let engine = engine_from_profile(
        "[Proxy]\nLeafA=socks5,a.example.test,1080,underlying-proxy=Relay\n\
         LeafB=socks5,b.example.test,1080\nRelay=socks5,relay.example.test,1080\n\
         [Proxy Group]\nInner=url-test,LeafA,LeafB\n\
         Outer=url-test,Inner\n",
    );
    let outer = engine.table().find_group("Outer").unwrap();
    let inner = engine.table().find_group("Inner").unwrap();
    let mut targets = engine
        .expand_group_probe_targets(outer, outer.members.clone())
        .await
        .unwrap();
    assert_eq!(targets.len(), 2);
    // Only LeafA finished before the batch was finalized.
    targets.retain(|target| target.member == "LeafA");
    for target in &targets {
        engine
            .record_target_probe_result(
                target,
                GroupProbeSnapshot {
                    ok: true,
                    latency_ms: Some(17),
                    checked_at_unix_ms: unix_time_ms(),
                },
                Instant::now(),
            )
            .await;
    }
    let coverage = ProbeBatchCoverage::from_targets(&targets);
    assert_eq!(
        engine.group_probe_coverage(inner, &coverage).await,
        (true, false)
    );
    engine.finalize_probe_batch(outer, &coverage).await;
    let state = engine.state.read().await;
    assert!(!state.last_eval.contains_key("Outer"));
    assert!(
        !state.last_eval.contains_key("Inner"),
        "a partial child scope must still require its own evaluation"
    );
    assert!(state.health.contains_key(&health_key("Inner", "LeafA")));
    assert!(!state.health.contains_key(&health_key("Inner", "LeafB")));
    assert_eq!(
        state.url_test_winner.get("Inner").map(String::as_str),
        Some("LeafA")
    );
}

#[tokio::test]
async fn invalid_ancestry_does_not_poison_a_shared_valid_probe_transport() {
    let engine = engine_from_profile(
        "[Proxy]\nLeaf=socks5,leaf.example.test,1080\nEntry=socks5,entry.example.test,1080\n\
         [Proxy Group]\nInner=url-test,Mid,Entry\nMid=select,Leaf,underlying-proxy=Inner\n\
         Outer=url-test,Inner,Leaf,underlying-proxy=Inner\n",
    );
    engine.select_member("Inner", "Entry").await.unwrap();
    let group = engine.table().find_group("Outer").unwrap();
    let targets = engine
        .expand_group_probe_targets(group, group.members.clone())
        .await
        .unwrap();
    let leaves = targets
        .iter()
        .filter(|target| target.member == "Leaf (via Inner)")
        .collect::<Vec<_>>();
    assert_eq!(
        leaves.len(),
        2,
        "invalid ancestry was merged into the valid direct path"
    );
    let valid = leaves
        .iter()
        .find(|target| target.validation_error.is_none())
        .unwrap();
    let invalid = leaves
        .iter()
        .find(|target| target.validation_error.is_some())
        .unwrap();
    assert_eq!(valid.route, invalid.route);
    engine
        .record_target_probe_result(
            valid,
            GroupProbeSnapshot {
                ok: true,
                latency_ms: Some(17),
                checked_at_unix_ms: unix_time_ms(),
            },
            Instant::now(),
        )
        .await;
    let result = engine.probe_target_health(group, invalid, None).await;
    assert!(result.0.is_err());
    assert!(result.1.is_none());
    let state = engine.state.read().await;
    let health = &state.probe_health[&valid.route];
    assert!(health.alive);
    assert_eq!(health.rtt_ms, Some(17));
    assert!(health.last_probe.as_ref().unwrap().ok);
    drop(state);
    let error = engine.select_member("Inner", "Mid").await.unwrap_err();
    assert!(format!("{error:#}").contains("invalid effective underlying chain"));
    // A selection restored from older state still cannot reuse the sample.
    let mut state = engine.state.write().await;
    state.selected.insert("Inner".into(), "Mid".into());
    let state = state.downgrade();
    assert!(
        contextual_member_probe_health(
            engine.table(),
            group,
            "Inner",
            &mut ProbeProjection::new(&engine.probe_projection, &state)
        )
        .is_none(),
        "a valid transport sample cannot validate an ancestor cycle"
    );
}

#[tokio::test]
async fn separate_route_samples_project_to_the_correct_direct_member_slots() {
    let engine = engine_from_profile(
        "[Proxy]\nLeaf=socks5,leaf.example.test,1080\nRelay=socks5,relay.example.test,1080\n\
         [Proxy Group]\nInner=url-test,Leaf,underlying-proxy=Relay\nOuter=url-test,Leaf,Inner\n",
    );
    let group = engine.table().find_group("Outer").unwrap();
    let targets = engine
        .expand_group_probe_targets(group, group.members.clone())
        .await
        .unwrap();
    assert_eq!(targets.len(), 2);
    for target in &targets {
        let latency = if target.leaf.underlying.is_some() {
            90
        } else {
            20
        };
        engine
            .record_target_probe_result(
                target,
                GroupProbeSnapshot {
                    ok: true,
                    latency_ms: Some(latency),
                    checked_at_unix_ms: unix_time_ms(),
                },
                Instant::now(),
            )
            .await;
        engine
            .record_target_udp_probe_snapshot(
                target,
                GroupUdpProbeSnapshot {
                    ok: true,
                    latency_ms: Some(latency + 7),
                    checked_at_unix_ms: unix_time_ms(),
                },
            )
            .await;
    }
    engine
        .finalize_probe_batch(group, &ProbeBatchCoverage::from_targets(&targets))
        .await;
    let state = engine.state.read().await;
    for (group, member, expected) in [
        ("Outer", "Leaf", 20),
        ("Outer", "Inner", 90),
        ("Inner", "Leaf (via Relay)", 90),
    ] {
        let health = &state.health[&health_key(group, member)];
        assert_eq!(
            health.last_probe.as_ref().unwrap().latency_ms,
            Some(expected)
        );
        assert_eq!(
            health.last_udp_probe.as_ref().unwrap().latency_ms,
            Some(expected + 7)
        );
    }
    drop(state);
    let snapshots = engine.group_probe_snapshots(group).await;
    let udp = engine.group_udp_probe_snapshots(group).await;
    assert_eq!(snapshots["Leaf"].latency_ms, Some(20));
    assert_eq!(snapshots["Inner"].latency_ms, Some(90));
    assert_eq!(udp["Leaf"].latency_ms, Some(27));
    assert_eq!(udp["Inner"].latency_ms, Some(97));
}

#[tokio::test]
async fn queued_probe_task_retains_paths_for_same_leaf_distinct_routes() {
    use crate::runtime::ControlGroupTestTaskStatus;
    use crate::runtime::group_test_tasks::GroupTestTaskManager;
    use crate::runtime::observability::events::RuntimeEventLog;

    let origin = ProbeServer::origin(false).await;
    let leaf = ProbeServer::socks().await;
    let relay = ProbeServer::socks().await;
    let engine = engine_from_profile(&format!(
        "[General]\nproxy-test-url=http://{}/probe\ntest-timeout=2\n\
         [Proxy]\nLeaf=socks5,127.0.0.1,{}\nRelay=socks5,127.0.0.1,{}\n\
         [Proxy Group]\nInner=url-test,Leaf,underlying-proxy=Relay\nOuter=url-test,Leaf,Inner\n",
        origin.address,
        leaf.address.port(),
        relay.address.port(),
    ));
    let manager = GroupTestTaskManager::new(RuntimeEventLog::new(64), 16, 1, 1);
    let task = manager
        .start(
            Arc::clone(&engine),
            DnsResolver::new(Default::default()),
            1,
            "Outer",
            None,
        )
        .await
        .unwrap();
    assert_eq!(task.total, 2);
    let done = timeout(Duration::from_secs(5), async {
        loop {
            let current = manager.get(task.id).unwrap();
            if current.status == ControlGroupTestTaskStatus::Completed {
                break current;
            }
            assert_ne!(current.status, ControlGroupTestTaskStatus::Failed);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(done.result_ok, Some(true));
    assert_eq!(done.completed, 2);
    assert_eq!(done.results.len(), 2);
    assert_eq!(done.results[0].paths, vec![vec!["Outer", "Leaf"]]);
    assert_eq!(done.results[0].underlying, None);
    assert_eq!(
        done.results[1].paths,
        vec![vec!["Outer", "Inner", "Leaf (via Relay)"]]
    );
    assert_eq!(done.results[1].underlying.as_deref(), Some("Relay"));
    let json = serde_json::to_value(&done).unwrap();
    assert_eq!(json["results"][1]["paths"][0][1], "Inner");
    assert_eq!(relay.connects.load(Ordering::SeqCst), 1);
    assert_eq!(leaf.connects.load(Ordering::SeqCst), 2);
    assert!(engine.state.read().await.last_eval.contains_key("Inner"));
    origin.stop().await;
    leaf.stop().await;
    relay.stop().await;
}

#[tokio::test]
async fn delayed_probe_publication_does_not_replace_a_newer_completed_result() {
    let engine = engine_from_profile(
        "[Proxy]\nLeaf=socks5,leaf.example.test,1080\n\
         [Proxy Group]\nGroup=url-test,Leaf\n",
    );
    let group = engine.table().find_group("Group").unwrap();
    let target = engine
        .expand_group_probe_targets(group, group.members.clone())
        .await
        .unwrap()
        .remove(0);
    let earlier = Instant::now() - Duration::from_millis(10);
    let (completed_tx, completed_rx) = tokio::sync::oneshot::channel();
    let (publish_tx, publish_rx) = tokio::sync::oneshot::channel();
    let delayed = {
        let engine = Arc::clone(&engine);
        let target = target.clone();
        tokio::spawn(async move {
            completed_tx.send(()).unwrap();
            publish_rx.await.unwrap();
            engine
                .record_target_probe_result(
                    &target,
                    GroupProbeSnapshot {
                        ok: false,
                        latency_ms: Some(200),
                        checked_at_unix_ms: unix_time_ms(),
                    },
                    earlier,
                )
                .await;
        })
    };
    completed_rx.await.unwrap();
    let later = Instant::now();
    let snapshot = GroupProbeSnapshot {
        ok: true,
        latency_ms: Some(17),
        checked_at_unix_ms: unix_time_ms(),
    };
    engine
        .record_target_probe_result(&target, snapshot, later)
        .await;
    let revision = engine.group_runtime_revision.load(Ordering::Relaxed);
    publish_tx.send(()).unwrap();
    delayed.await.unwrap();
    assert_eq!(
        engine.group_runtime_revision.load(Ordering::Relaxed),
        revision,
        "rejected old evidence must not schedule persistence"
    );
    let state = engine.state.read().await;
    for health in [
        &state.probe_health[&target.route],
        &state.health[&health_key("Group", "Leaf")],
    ] {
        assert!(health.alive);
        assert_eq!(health.checked_at, Some(later));
        assert_eq!(health.rtt_ms, Some(17));
        assert_eq!(health.fail_streak, 0);
        let snapshot = health.last_probe.as_ref().unwrap();
        assert!(snapshot.ok);
        assert_eq!(snapshot.latency_ms, Some(17));
    }
}

#[tokio::test]
async fn delayed_udp_publication_preserves_newer_evidence_and_tcp_health() {
    let engine = engine_from_profile(
        "[Proxy]\nLeaf=socks5,leaf.example.test,1080,udp-relay=true\n\
         [Proxy Group]\nGroup=url-test,Leaf\nShared=smart,Leaf\nOuter=url-test,Group\n",
    );
    let group = engine.table().find_group("Group").unwrap();
    let target = engine
        .expand_group_probe_targets(group, group.members.clone())
        .await
        .unwrap()
        .remove(0);
    let earlier = Instant::now() - Duration::from_millis(10);
    let (completed_tx, completed_rx) = tokio::sync::oneshot::channel();
    let (publish_tx, publish_rx) = tokio::sync::oneshot::channel();
    let delayed = {
        let engine = Arc::clone(&engine);
        let target = target.clone();
        tokio::spawn(async move {
            completed_tx.send(()).unwrap();
            publish_rx.await.unwrap();
            assert!(
                engine
                    .record_target_udp_probe_result(
                        &target,
                        GroupUdpProbeSnapshot {
                            ok: false,
                            latency_ms: Some(200),
                            // Simulate a wall-clock correction: ordering is monotonic.
                            checked_at_unix_ms: 200,
                        },
                        earlier,
                    )
                    .await
            );
        })
    };
    completed_rx.await.unwrap();
    let later = Instant::now();
    assert!(
        engine
            .record_target_probe_result(
                &target,
                GroupProbeSnapshot {
                    ok: true,
                    latency_ms: Some(17),
                    checked_at_unix_ms: 100
                },
                later,
            )
            .await
    );
    assert!(
        engine
            .record_target_udp_probe_result(
                &target,
                GroupUdpProbeSnapshot {
                    ok: true,
                    latency_ms: Some(23),
                    checked_at_unix_ms: 100
                },
                later,
            )
            .await
    );
    let revision = engine.group_runtime_revision.load(Ordering::Relaxed);
    publish_tx.send(()).unwrap();
    delayed.await.unwrap();
    assert_eq!(
        engine.group_runtime_revision.load(Ordering::Relaxed),
        revision
    );
    let state = engine.state.read().await;
    for health in [
        &state.probe_health[&target.route],
        &state.health[&health_key("Group", "Leaf")],
        &state.health[&health_key("Shared", "Leaf")],
    ] {
        assert!(health.alive);
        assert_eq!(health.rtt_ms, Some(17));
        assert_eq!(health.fail_streak, 0);
        assert_eq!(health.last_probe.as_ref().unwrap().latency_ms, Some(17));
        assert_eq!(health.last_udp_probe_observed_at, Some(later));
        let udp = health.last_udp_probe.as_ref().unwrap();
        assert!(udp.ok);
        assert_eq!(udp.latency_ms, Some(23));
        assert_eq!(udp.checked_at_unix_ms, 100);
    }
    drop(state);
    let outer = engine.table().find_group("Outer").unwrap();
    assert_eq!(
        engine.group_udp_probe_snapshots(outer).await["Group"].latency_ms,
        Some(23)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overlapping_probe_publications_keep_health_and_snapshot_consistent() {
    let engine = engine_from_profile(
        "[Proxy]\nLeaf=socks5,leaf.example.test,1080\n\
         [Proxy Group]\nGroup=url-test,Leaf\nShared=smart,Leaf\nOuter=url-test,Group\n",
    );
    let group = engine.table().find_group("Group").unwrap();
    let target = engine
        .expand_group_probe_targets(group, group.members.clone())
        .await
        .unwrap()
        .remove(0);
    let mut workers = tokio::task::JoinSet::new();
    for ok in [true, false] {
        let engine = Arc::clone(&engine);
        let target = target.clone();
        workers.spawn(async move {
            let outer = engine.table().find_group("Outer").unwrap();
            for _ in 0..128 {
                engine
                    .record_target_probe_result(
                        &target,
                        GroupProbeSnapshot {
                            ok,
                            latency_ms: Some(if ok { 17 } else { 200 }),
                            checked_at_unix_ms: unix_time_ms(),
                        },
                        Instant::now(),
                    )
                    .await;
                engine.sync_group_member_health(outer).await;
                tokio::task::yield_now().await;
            }
        });
    }
    for _ in 0..256 {
        let state = engine.state.read().await;
        if let Some(route_health) = state.probe_health.get(&target.route) {
            for health in [
                route_health,
                &state.health[&health_key("Group", "Leaf")],
                &state.health[&health_key("Shared", "Leaf")],
            ] {
                let snapshot = health.last_probe.as_ref().expect("atomic snapshot");
                assert_eq!(health.alive, snapshot.ok);
                assert_eq!(health.checked_at, route_health.checked_at);
                assert_eq!(snapshot.ok, route_health.alive);
                if health.alive {
                    assert_eq!(health.rtt_ms, snapshot.latency_ms);
                }
            }
        }
        if let Some(parent) = state.health.get(&health_key("Outer", "Group")) {
            let snapshot = parent.last_probe.as_ref().expect("atomic parent snapshot");
            assert_eq!(parent.alive, snapshot.ok);
            if parent.alive {
                assert_eq!(parent.rtt_ms, snapshot.latency_ms);
            }
        }
        drop(state);
        tokio::task::yield_now().await;
    }
    while let Some(result) = workers.join_next().await {
        result.unwrap();
    }
    let state = engine.state.read().await;
    let parent = &state.health[&health_key("Outer", "Group")];
    assert_eq!(parent.alive, parent.last_probe.as_ref().unwrap().ok);
}
