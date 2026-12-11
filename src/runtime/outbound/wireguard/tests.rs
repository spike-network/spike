use super::*;
use crate::profile::{ParseOptions, parse_str};

fn key(byte: u8) -> String {
    base64::engine::general_purpose::STANDARD.encode([byte; 32])
}

fn profile(section: &str) -> Profile {
    parse_str(
        &format!("[Proxy]\nTunnel = wireguard, section-name=test\n[WireGuard test]\n{section}\n"),
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap()
}

#[test]
fn compiles_multi_peer_routes_keys_dns_and_client_id() {
    let source = profile(&format!(
        "private-key = {}\n\
         self-ip = 10.0.0.2\n\
         self-ip-v6 = fd00::2\n\
         dns-server = 10.0.0.1, [fd00::1]:5353\n\
         prefer-ipv6 = true\n\
         mtu = 1400\n\
         peer = (public-key = {}, allowed-ips = \"0.0.0.0/0, ::/0\", endpoint = gateway.example.test:51820, keepalive = 25, client-id = 83/12/235), (public-key = {}, preshared-key = {}, allowed-ips = 10.0.0.0/8, endpoint = 203.0.113.2:51821, client-id = 0xaabbcc)",
        key(1),
        key(2),
        key(3),
        key(4),
    ));
    let config = config_from_profile(&source, "test").unwrap();
    assert_eq!(config.self_ipv4, Some("10.0.0.2".parse().unwrap()));
    assert_eq!(config.self_ipv6, Some("fd00::2".parse().unwrap()));
    assert_eq!(config.mtu, 1400);
    assert!(config.prefer_ipv6);
    assert_eq!(config.peers.len(), 2);
    assert_eq!(config.peer_for("8.8.8.8".parse().unwrap()), Some(0));
    assert_eq!(config.peer_for("10.1.2.3".parse().unwrap()), Some(1));
    assert_eq!(config.peers[0].client_id, Some([83, 12, 235]));
    assert_eq!(config.peers[1].client_id, Some([0xaa, 0xbb, 0xcc]));
    let debug = format!("{config:?}");
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains(&key(1)));
    assert!(!debug.contains(&key(2)));
    assert!(!debug.contains(&key(4)));
    assert!(!config.uses_native_probe());
}

/// The device's resolvers are rarely reachable through the tunnel, so profiles
/// that list `system` load without it.
#[test]
fn dns_server_system_is_ignored() {
    let section = |dns: &str| {
        profile(&format!(
            "private-key = {}\nself-ip = 10.0.0.2\ndns-server = {dns}\npeer = (public-key = {}, allowed-ips = 10.0.0.0/8, endpoint = 203.0.113.2:51820)",
            key(1),
            key(2),
        ))
    };
    let only = config_from_profile(&section("system"), "test").unwrap();
    assert!(only.dns_servers.is_empty());
    assert!(only.uses_native_probe());
    let mixed = config_from_profile(&section("10.0.0.1, SYSTEM"), "test").unwrap();
    assert_eq!(mixed.dns_servers, ["10.0.0.1:53".parse().unwrap()]);
    assert!(super::config::parse_dns_server("system").is_err());
}

#[tokio::test]
async fn unroutable_family_does_not_consume_the_response_grace() {
    let source = profile(&format!(
        "private-key = {}\n\
         self-ip = 192.0.2.2\n\
         self-ip-v6 = 2001:db8::2\n\
         peer = (public-key = {}, allowed-ips = 0.0.0.0/0, endpoint = 203.0.113.2:51820)",
        key(1),
        key(2),
    ));
    let config = config_from_profile(&source, "test").unwrap();
    let answer = tokio::time::timeout(
        Duration::from_secs(2),
        query_address_families(
            async {
                tokio::time::sleep(Duration::from_millis(550)).await;
                Ok(retain_routable_addresses(
                    &config,
                    AddressAnswer {
                        ips: vec![IpAddr::from([203, 0, 113, 7])],
                        ttl: Some(Duration::from_secs(60)),
                        server: None,
                        nxdomain: false,
                    },
                ))
            },
            async {
                Ok(retain_routable_addresses(
                    &config,
                    AddressAnswer {
                        ips: vec!["2001:db8::7".parse().unwrap()],
                        ttl: Some(Duration::from_secs(60)),
                        server: None,
                        nxdomain: false,
                    },
                ))
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 7])]);
}

#[tokio::test]
#[cfg(target_os = "macos")]
async fn direct_peer_endpoint_refresh_rebinds_its_metered_socket_across_families() {
    let old_server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let old_endpoint = old_server.local_addr().unwrap();
    let new_server = UdpSocket::bind((Ipv6Addr::LOCALHOST, old_endpoint.port()))
        .await
        .unwrap();
    let new_endpoint = new_server.local_addr().unwrap();
    let config = parse_peer(&format!(
        "public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = peer.example.test:{}",
        key(2),
        old_endpoint.port(),
    ))
    .unwrap();
    let dial_options = DialOptions {
        ipv6: true,
        ..Default::default()
    };
    let socket = connect_direct_endpoint(&config, &[old_endpoint], dial_options)
        .await
        .unwrap();
    let responder = DnsResolver::new(crate::runtime::dns::DnsConfig {
        static_hosts: HashMap::from([(
            "peer.example.test".into(),
            vec![Ipv6Addr::LOCALHOST.into()],
        )]),
        ipv6: true,
        read_etc_hosts: false,
        encrypted_configured: true,
        ..Default::default()
    });
    let dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let dns_endpoint = dns.local_addr().unwrap();
    let dns_worker = tokio::spawn(async move {
        let mut request = [0; 2048];
        loop {
            let (length, source) = dns.recv_from(&mut request).await.unwrap();
            let response = crate::runtime::dns::answer_query(&responder, &request[..length])
                .await
                .unwrap()
                .unwrap();
            dns.send_to(&response, source).await.unwrap();
        }
    });
    let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig {
        servers: vec![dns_endpoint],
        ipv6: true,
        read_etc_hosts: false,
        ..Default::default()
    });
    let runtime = Arc::new(Mutex::new(WireGuardSessionRuntime {
        peers: vec![WireGuardPeerRuntime {
            transport: "direct".into(),
            transport_endpoint: Some(old_endpoint.to_string()),
            handshake_started: None,
            last_handshake: None,
            error: None,
        }],
        error: None,
    }));
    let metrics = RuntimeMetrics::new();
    let (send, outgoing) = peer_channel(4);
    let (incoming, mut received) = peer_event_channel(4);
    let worker = tokio::spawn(run_direct_peer(
        PeerWorker {
            peer: 0,
            outgoing,
            incoming,
            runtime: Arc::clone(&runtime),
        },
        config,
        socket,
        Arc::new(arc_swap::ArcSwapOption::from(Some(resolver))),
        Arc::clone(&metrics),
        dial_options,
    ));
    let first = b"\x04first";
    send.try_send_packet(0, first.to_vec()).unwrap();
    let mut buffer = [0; 32];
    let (bytes, peer) = old_server.recv_from(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..bytes], first);
    old_server.send_to(b"one", peer).await.unwrap();
    let Some(PeerEvent::Packet {
        peer: 0, packet, ..
    }) = received.recv().await
    else {
        panic!("missing first peer packet");
    };
    assert_eq!(packet, b"one");
    tokio::time::pause();
    tokio::time::advance(endpoint_refresh_interval()).await;
    tokio::time::resume();
    let expected_endpoint = new_endpoint.to_string();
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if runtime.lock().unwrap().peers[0]
                .transport_endpoint
                .as_deref()
                == Some(expected_endpoint.as_str())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    let second = b"\x04second";
    send.try_send_packet(0, second.to_vec()).unwrap();
    let (bytes, peer) =
        tokio::time::timeout(Duration::from_secs(1), new_server.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(&buffer[..bytes], second);
    new_server.send_to(b"two", peer).await.unwrap();
    let Some(PeerEvent::Packet {
        peer: 0, packet, ..
    }) = received.recv().await
    else {
        panic!("missing refreshed peer packet");
    };
    assert_eq!(packet, b"two");
    drop(send);
    tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .unwrap()
        .unwrap();
    dns_worker.abort();
    assert!(dns_worker.await.unwrap_err().is_cancelled());
    let observed = metrics.interface_traffic_snapshot();
    assert_eq!(
        observed.interfaces,
        vec![(
            "lo0".into(),
            spike_transport::PhysicalTrafficSnapshot {
                sent_bytes: (first.len() + second.len()) as u64,
                received_bytes: 6
            },
        )]
    );
    assert_eq!(observed.udp_unattributed, Default::default());
}

async fn host_session() -> (Arc<WireGuardSession>, UdpSocket) {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let source = profile(&format!(
        "private-key = {}\n\
         self-ip = 192.0.2.2\n\
         peer = (public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = {})",
        key(1),
        key(2),
        peer.local_addr().unwrap(),
    ));
    let config = config_from_profile(&source, "test").unwrap();
    let transports =
        prepare_direct_transports(&config, None, RuntimeMetrics::new(), DialOptions::default())
            .await
            .unwrap();
    let session = WireGuardSession::start(config, transports, EcnMode::Off, None)
        .await
        .unwrap();
    (session, peer)
}

fn host_resolver(host_section: &str) -> Arc<DnsResolver> {
    let profile = parse_str(
        &format!("[Host]\n{host_section}\n"),
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut config = crate::runtime::dns::DnsConfig::from_profile(&profile, false, false, None);
    config.use_system_resolvers = false;
    DnsResolver::new(config)
}

#[tokio::test]
async fn session_dns_applies_host_addresses_before_its_own_dns() {
    let (session, _peer) = host_session().await;
    // The session has no dns-server, so only [Host] can answer.
    assert!(session.resolve_target("pinned.example.test").await.is_err());
    session.rebind_endpoint_resolver(Some(host_resolver(
        "pinned.example.test = 192.0.2.77, 203.0.113.9\n\
         offnet.example.test = 203.0.113.9",
    )));
    assert_eq!(
        session
            .resolve_target("Pinned.Example.Test.")
            .await
            .unwrap(),
        vec![IpAddr::from([192, 0, 2, 77])],
        "addresses the tunnel cannot route are dropped"
    );
    let error = session
        .resolve_target("offnet.example.test")
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("not routable"), "{error:#}");
    // Names without an item still reach the session DNS.
    let error = session
        .resolve_target("plain.example.test")
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("no dns-server"), "{error:#}");
}

#[tokio::test]
async fn session_dns_alias_is_one_hop_and_can_use_item_servers() {
    let (session, _peer) = host_session().await;
    let responder = DnsResolver::new(crate::runtime::dns::DnsConfig {
        static_hosts: HashMap::from([("target.example.test".into(), vec![[192, 0, 2, 88].into()])]),
        read_etc_hosts: false,
        encrypted_configured: true,
        ..Default::default()
    });
    let dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let dns_endpoint = dns.local_addr().unwrap();
    let worker = tokio::spawn(async move {
        let mut request = [0; 2048];
        loop {
            let (length, source) = dns.recv_from(&mut request).await.unwrap();
            let response = crate::runtime::dns::answer_query(&responder, &request[..length])
                .await
                .unwrap()
                .unwrap();
            dns.send_to(&response, source).await.unwrap();
        }
    });
    session.rebind_endpoint_resolver(Some(host_resolver(&format!(
        "via.example.test = target.example.test, server:{dns_endpoint}\n\
         plain.example.test = target.example.test\n\
         target.example.test = 192.0.2.99\n\
         broken.example.test = bad alias"
    ))));
    assert_eq!(
        session.resolve_target("via.example.test").await.unwrap(),
        vec![IpAddr::from([192, 0, 2, 88])],
        "the item's server answers for the target"
    );
    // Without `server:` the session's own DNS resolves the target, and the
    // target's own [Host] item (192.0.2.99) is not consulted.
    let error = session
        .resolve_target("plain.example.test")
        .await
        .unwrap_err();
    let error = format!("{error:#}");
    assert!(
        error.contains("no dns-server") && error.contains("`target.example.test`"),
        "{error}"
    );
    let error = session
        .resolve_target("broken.example.test")
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("invalid"), "{error:#}");
    worker.abort();
}

#[tokio::test]
async fn native_probe_completes_on_first_valid_peer_handshake() {
    let server_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let endpoint = server_socket.local_addr().unwrap();
    let client_private = x25519::StaticSecret::from([1_u8; 32]);
    let client_public = x25519::PublicKey::from(&client_private);
    let server_private = x25519::StaticSecret::from([2_u8; 32]);
    let server_public = x25519::PublicKey::from(&server_private);
    let source = profile(&format!(
        "private-key = {}\n\
         self-ip = 192.0.2.2\n\
         peer = (public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = {endpoint})",
        base64::engine::general_purpose::STANDARD.encode(client_private.to_bytes()),
        base64::engine::general_purpose::STANDARD.encode(server_public.as_bytes()),
    ));
    let config = config_from_profile(&source, "test").unwrap();
    assert!(config.uses_native_probe());

    let scope = "wireguard-native-probe-status";
    let idle = runtime_status(scope, &config, EcnMode::Off, false);
    assert_eq!(idle.state, "idle");
    assert_eq!(idle.peers[0].handshake_state, "idle");
    let idle_debug = format!("{idle:?}");
    assert!(
        !idle_debug
            .contains(&base64::engine::general_purpose::STANDARD.encode(client_private.to_bytes()))
    );
    assert!(
        !idle_debug
            .contains(&base64::engine::general_purpose::STANDARD.encode(server_public.as_bytes()))
    );

    let server = tokio::spawn(async move {
        let mut tunnel = Tunn::new(server_private, client_public, None, None, 77, None);
        let mut received = vec![0_u8; 2048];
        let (length, client) = server_socket.recv_from(&mut received).await.unwrap();
        assert_eq!(received[0], 1, "expected a handshake initiation");
        let mut output = vec![0_u8; 2048];
        let response = tunnel.decapsulate(Some(client.ip()), &received[..length], &mut output);
        let TunnResult::WriteToNetwork(response) = response else {
            panic!("expected a handshake response");
        };
        let response_length = response.len();
        server_socket.send_to(response, client).await.unwrap();
        let (keepalive_length, source) = tokio::time::timeout(
            Duration::from_secs(2),
            server_socket.recv_from(&mut received),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(source, client);
        assert_eq!(&received[..4], &[4, 0, 0, 0]);
        assert_eq!(keepalive_length, 32);
        (length + keepalive_length, response_length)
    });

    let metrics = RuntimeMetrics::new();
    let transports =
        prepare_direct_transports(&config, None, Arc::clone(&metrics), DialOptions::default())
            .await
            .unwrap();
    let session = WireGuardSession::start(config, transports, EcnMode::Off, None)
        .await
        .unwrap();
    store_session(
        PoolKey {
            scope: scope.into(),
            identity_digest: session.config.identity_digest,
            physical_dial: crate::runtime::outbound::DialOptions::default().physical_identity(),
            ecn: EcnMode::Off,
        },
        Arc::clone(&session),
    );
    let latency = session.native_probe(Duration::from_secs(2)).await.unwrap();
    assert!(latency >= 1);
    let ready = runtime_status(scope, &session.config, EcnMode::Off, false);
    assert_eq!(ready.state, "ready");
    assert_eq!(ready.transport, "direct");
    assert_eq!(ready.peers[0].handshake_state, "ready");
    assert!(ready.peers[0].last_handshake_age_ms.is_some());
    assert_eq!(
        ready.peers[0].transport_endpoint,
        Some(endpoint.to_string())
    );
    clear_session_scopes(scope);
    let (sent, received) = server.await.unwrap();
    #[cfg(target_os = "macos")]
    {
        let observed = metrics.interface_traffic_snapshot();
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
        assert_eq!(observed.udp_unattributed, Default::default());
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (sent, received);
}

/// The peer at 192.0.2.1 sends 40000 -> 198.51.100.1:5353 through this
/// node and expects the reply to come back encrypted.
fn peer_udp_request() -> Vec<u8> {
    let mut request = vec![0_u8; 28 + 4];
    request[0] = 0x45;
    request[2..4].copy_from_slice(&32_u16.to_be_bytes());
    request[8] = 64;
    request[9] = 17;
    request[12..16].copy_from_slice(&[192, 0, 2, 1]);
    request[16..20].copy_from_slice(&[198, 51, 100, 1]);
    let checksum = ipv4_checksum(&request);
    request[10..12].copy_from_slice(&checksum.to_be_bytes());
    request[20..22].copy_from_slice(&40000_u16.to_be_bytes());
    request[22..24].copy_from_slice(&5353_u16.to_be_bytes());
    request[24..26].copy_from_slice(&12_u16.to_be_bytes());
    request[28..].copy_from_slice(b"ping");
    request
}

struct CaptureInbound(std::sync::Mutex<Option<tokio::sync::oneshot::Sender<PeerInboundIo>>>);

impl PeerInboundHandler for CaptureInbound {
    fn attach(&self, io: PeerInboundIo) {
        if let Some(sender) = self.0.lock().unwrap().take() {
            let _ = sender.send(io);
        }
    }
}

#[tokio::test]
async fn listen_port_accepts_a_peer_and_replies_to_its_address() {
    let client_private = x25519::StaticSecret::from([3_u8; 32]);
    let client_public = x25519::PublicKey::from(&client_private);
    let server_private = x25519::StaticSecret::from([4_u8; 32]);
    let server_public = x25519::PublicKey::from(&server_private);
    // The connecting peer is listed second so routing by key and index
    // is exercised; the first peer never connects.
    let source = profile(&format!(
        "private-key = {}\n\
         self-ip = 192.0.2.2\n\
         listen-port = 0\n\
         peer = (public-key = {}, allowed-ips = 203.0.113.0/24)\n\
         peer = (public-key = {}, allowed-ips = \"192.0.2.0/24, 198.51.100.0/24\")",
        base64::engine::general_purpose::STANDARD.encode(server_private.to_bytes()),
        key(9),
        base64::engine::general_purpose::STANDARD.encode(client_public.as_bytes()),
    ));
    let config = config_from_profile(&source, "test").unwrap();
    assert!(config.peer_access());

    let (attached, inbound_io) = tokio::sync::oneshot::channel();
    let handler: Arc<dyn PeerInboundHandler> =
        Arc::new(CaptureInbound(std::sync::Mutex::new(Some(attached))));
    let (_slot, slot) = tokio::sync::watch::channel(Some(handler));
    let transports =
        prepare_direct_transports(&config, None, RuntimeMetrics::new(), DialOptions::default())
            .await
            .unwrap();
    let PeerTransport::Listen { endpoint, .. } = &transports[1] else {
        panic!("expected a listen transport");
    };
    let port = endpoint.local_addr().unwrap().port();
    let session = WireGuardSession::start(config, transports, EcnMode::Off, Some(slot))
        .await
        .unwrap();

    let client_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client_address = client_socket.local_addr().unwrap();
    let server = (Ipv4Addr::LOCALHOST, port);
    let mut tunnel = Tunn::new(client_private, server_public, None, None, 5, None);
    let mut received = vec![0_u8; 2048];
    let mut output = vec![0_u8; 2048];
    let TunnResult::WriteToNetwork(initiation) =
        tunnel.format_handshake_initiation(&mut output, false)
    else {
        panic!("expected a handshake initiation");
    };
    client_socket.send_to(initiation, server).await.unwrap();
    let length = tokio::time::timeout(Duration::from_secs(5), client_socket.recv(&mut received))
        .await
        .unwrap()
        .unwrap();
    if let TunnResult::WriteToNetwork(keepalive) =
        tunnel.decapsulate(None, &received[..length], &mut output)
    {
        client_socket.send_to(keepalive, server).await.unwrap();
    }
    let TunnResult::WriteToNetwork(data) = tunnel.encapsulate(&peer_udp_request(), &mut output)
    else {
        panic!("expected an encrypted peer packet");
    };
    client_socket.send_to(data, server).await.unwrap();

    let mut io = tokio::time::timeout(Duration::from_secs(5), inbound_io)
        .await
        .unwrap()
        .unwrap();
    let datagram = tokio::time::timeout(Duration::from_secs(5), io.udp.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(datagram.flow.source, "192.0.2.1:40000".parse().unwrap());
    assert_eq!(datagram.payload, b"ping");
    io.replies
        .send_udp_reply(datagram.flow, b"pong")
        .await
        .unwrap();
    let reply = loop {
        let length =
            tokio::time::timeout(Duration::from_secs(5), client_socket.recv(&mut received))
                .await
                .unwrap()
                .unwrap();
        if let TunnResult::WriteToTunnelV4(packet, _) =
            tunnel.decapsulate(None, &received[..length], &mut output)
        {
            break packet.to_vec();
        }
    };
    let reply = crate::runtime::capture::tun_tcp::parse_ipv4_udp_packet(&reply)
        .unwrap()
        .unwrap();
    assert_eq!(reply.flow.destination, datagram.flow.source);
    assert_eq!(reply.payload, b"pong");

    let runtime = session.runtime.lock().unwrap();
    assert_eq!(runtime.peers[0].transport, "listen");
    assert_eq!(runtime.peers[0].transport_endpoint, None);
    assert_eq!(
        runtime.peers[1].transport_endpoint,
        Some(client_address.to_string())
    );
}

#[test]
fn listen_port_allows_peers_without_endpoints() {
    let section = |extra: &str, peers: &str| {
        profile(&format!(
            "private-key = {}\nself-ip = 192.0.2.2\n{extra}peer = {peers}",
            key(1)
        ))
    };
    let dynamic = format!("(public-key = {}, allowed-ips = 192.0.2.0/24)", key(2));
    let config = config_from_profile(&section("listen-port = 51820\n", &dynamic), "test").unwrap();
    assert!(config.peer_access());
    assert_eq!(config.peers[0].keepalive, Some(PEER_ACCESS_KEEPALIVE));
    assert_eq!(config.transport_underlying(Some("Proxy")), None);
    assert_eq!(config.transport_underlying(None), None);
    let status = configured_runtime_status(&config, true);
    assert_eq!(status.transport, "listen");
    assert_eq!(status.peers[0].endpoint, "dynamic");

    let other = config_from_profile(&section("listen-port = 51821\n", &dynamic), "test").unwrap();
    assert_ne!(other.identity_digest, config.identity_digest);
    assert_ne!(other.history_fingerprint(), config.history_fingerprint());

    let fixed = format!(
        "(public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = 203.0.113.2:51820)",
        key(2)
    );
    let outbound = config_from_profile(&section("", &fixed), "test").unwrap();
    assert_eq!(outbound.transport_underlying(Some("Proxy")), Some("Proxy"));
    assert_eq!(outbound.transport_underlying(Some("DIRECT")), None);
    assert_eq!(
        outbound.transport_underlying(Some("direct")),
        Some("direct")
    );

    for (extra, peers, expected) in [
        (
            "",
            dynamic.clone(),
            "A WireGuard peer without endpoint requires listen-port.",
        ),
        (
            "listen-port = 65536\n",
            dynamic.clone(),
            "listen-port must be between 0 and 65535.",
        ),
        (
            "listen-port = -1\n",
            dynamic.clone(),
            "listen-port must be between 0 and 65535.",
        ),
        (
            "listen-port = 51820\n",
            format!("{dynamic}, {fixed}"),
            "WireGuard peers sharing a listen-port must have distinct public keys.",
        ),
        (
            "listen-port = 51820\nlisten-port = 51821\n",
            dynamic.clone(),
            "duplicate WireGuard listen-port",
        ),
    ] {
        let error = config_from_profile(&section(extra, &peers), "test").unwrap_err();
        assert!(
            format!("{error:#}").contains(expected),
            "unexpected error: {error:#}"
        );
    }
}

#[tokio::test]
async fn peer_access_delivers_peer_datagrams_and_encrypts_replies() {
    let server_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let endpoint = server_socket.local_addr().unwrap();
    let client_private = x25519::StaticSecret::from([3_u8; 32]);
    let client_public = x25519::PublicKey::from(&client_private);
    let server_private = x25519::StaticSecret::from([4_u8; 32]);
    let server_public = x25519::PublicKey::from(&server_private);
    let source = profile(&format!(
        "private-key = {}\n\
         self-ip = 192.0.2.2\n\
         allow-peer-access = true\n\
         peer = (public-key = {}, allowed-ips = \"192.0.2.0/24, 198.51.100.0/24\", endpoint = {endpoint})",
        base64::engine::general_purpose::STANDARD.encode(client_private.to_bytes()),
        base64::engine::general_purpose::STANDARD.encode(server_public.as_bytes()),
    ));
    let config = config_from_profile(&source, "test").unwrap();

    let request = peer_udp_request();

    let server = tokio::spawn(async move {
        let mut tunnel = Tunn::new(server_private, client_public, None, None, 78, None);
        let mut received = vec![0_u8; 2048];
        let mut output = vec![0_u8; 2048];
        let (length, client) = server_socket.recv_from(&mut received).await.unwrap();
        let TunnResult::WriteToNetwork(response) =
            tunnel.decapsulate(Some(client.ip()), &received[..length], &mut output)
        else {
            panic!("expected a handshake response");
        };
        server_socket.send_to(response, client).await.unwrap();
        let (length, _) = server_socket.recv_from(&mut received).await.unwrap();
        let _ = tunnel.decapsulate(Some(client.ip()), &received[..length], &mut output);
        let TunnResult::WriteToNetwork(data) = tunnel.encapsulate(&request, &mut output) else {
            panic!("expected an encrypted peer packet");
        };
        server_socket.send_to(data, client).await.unwrap();
        loop {
            let (length, _) = tokio::time::timeout(
                Duration::from_secs(5),
                server_socket.recv_from(&mut received),
            )
            .await
            .unwrap()
            .unwrap();
            if let TunnResult::WriteToTunnelV4(packet, _) =
                tunnel.decapsulate(Some(client.ip()), &received[..length], &mut output)
            {
                return packet.to_vec();
            }
        }
    });

    let (attached, inbound_io) = tokio::sync::oneshot::channel();
    let handler: Arc<dyn PeerInboundHandler> =
        Arc::new(CaptureInbound(std::sync::Mutex::new(Some(attached))));
    let (_slot, slot) = tokio::sync::watch::channel(Some(handler));
    let metrics = RuntimeMetrics::new();
    let transports = prepare_direct_transports(&config, None, metrics, DialOptions::default())
        .await
        .unwrap();
    let session = WireGuardSession::start(config, transports, EcnMode::Off, Some(slot))
        .await
        .unwrap();
    session.native_probe(Duration::from_secs(2)).await.unwrap();
    let mut io = tokio::time::timeout(Duration::from_secs(5), inbound_io)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(io.local_addresses, vec![IpAddr::from([192, 0, 2, 2])]);
    let datagram = tokio::time::timeout(Duration::from_secs(5), io.udp.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(datagram.flow.source, "192.0.2.1:40000".parse().unwrap());
    assert_eq!(
        datagram.flow.destination,
        "198.51.100.1:5353".parse().unwrap()
    );
    assert_eq!(datagram.payload, b"ping");
    io.replies
        .send_udp_reply(datagram.flow, b"pong")
        .await
        .unwrap();

    let reply = server.await.unwrap();
    let reply = crate::runtime::capture::tun_tcp::parse_ipv4_udp_packet(&reply)
        .unwrap()
        .unwrap();
    assert_eq!(reply.flow.source, datagram.flow.destination);
    assert_eq!(reply.flow.destination, datagram.flow.source);
    assert_eq!(reply.payload, b"pong");
    drop(session);
}

#[tokio::test]
async fn refused_peer_port_fails_right_away() {
    use smoltcp::wire::{Ipv4Packet, TcpControl, TcpPacket};
    let server_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let endpoint = server_socket.local_addr().unwrap();
    let client_private = x25519::StaticSecret::from([5_u8; 32]);
    let client_public = x25519::PublicKey::from(&client_private);
    let server_private = x25519::StaticSecret::from([6_u8; 32]);
    let server_public = x25519::PublicKey::from(&server_private);
    let source = profile(&format!(
        "private-key = {}\n\
         self-ip = 192.0.2.2\n\
         peer = (public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = {endpoint})",
        base64::engine::general_purpose::STANDARD.encode(client_private.to_bytes()),
        base64::engine::general_purpose::STANDARD.encode(server_public.as_bytes()),
    ));
    let config = config_from_profile(&source, "test").unwrap();

    // The peer answers every SYN with a reset, like a host with nothing
    // listening on the port.
    let syns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let peer_syns = Arc::clone(&syns);
    let peer = tokio::spawn(async move {
        let mut tunnel = Tunn::new(server_private, client_public, None, None, 79, None);
        let mut received = vec![0_u8; 2048];
        let mut output = vec![0_u8; 2048];
        loop {
            let (length, client) = server_socket.recv_from(&mut received).await.unwrap();
            match tunnel.decapsulate(Some(client.ip()), &received[..length], &mut output) {
                TunnResult::WriteToNetwork(data) => {
                    server_socket.send_to(data, client).await.unwrap();
                    let mut flush = vec![0_u8; 2048];
                    while let TunnResult::WriteToNetwork(data) =
                        tunnel.decapsulate(None, &[], &mut flush)
                    {
                        server_socket.send_to(data, client).await.unwrap();
                    }
                }
                TunnResult::WriteToTunnelV4(packet, _) => {
                    let ip = Ipv4Packet::new_checked(&*packet).unwrap();
                    let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else {
                        continue;
                    };
                    if !(tcp.syn() && !tcp.ack()) {
                        continue;
                    }
                    peer_syns.fetch_add(1, Ordering::AcqRel);
                    let from = std::net::SocketAddrV4::new(ip.dst_addr(), tcp.dst_port());
                    let to = std::net::SocketAddrV4::new(ip.src_addr(), tcp.src_port());
                    let reset = tcp_segment(
                        from,
                        to,
                        TcpControl::Rst,
                        0,
                        Some((tcp.seq_number().0 as u32).wrapping_add(1)),
                    );
                    let mut sealed = vec![0_u8; 2048];
                    if let TunnResult::WriteToNetwork(data) =
                        tunnel.encapsulate(&reset, &mut sealed)
                    {
                        server_socket.send_to(data, client).await.unwrap();
                    }
                }
                _ => {}
            }
        }
    });

    let metrics = RuntimeMetrics::new();
    let transports = prepare_direct_transports(&config, None, metrics, DialOptions::default())
        .await
        .unwrap();
    let session = WireGuardSession::start(config, transports, EcnMode::Off, None)
        .await
        .unwrap();
    let started = tokio::time::Instant::now();
    let error = session
        .connect("192.0.2.1", 19_080, Duration::from_secs(10))
        .await
        .err()
        .expect("a refused port must fail");
    let elapsed = started.elapsed();
    peer.abort();
    assert!(
        elapsed < Duration::from_secs(3),
        "refusal took {elapsed:?}: {error:#}"
    );
    assert!(
        format!("{error:#}").contains("Connection refused"),
        "{error:#}"
    );
    assert!(
        crate::runtime::outbound::is_target_dial_rejection(&error),
        "a closed port must not count against the tunnel: {error:#}"
    );
    assert_eq!(
        syns.load(Ordering::Acquire),
        1,
        "a refusal must not be retried"
    );
    drop(session);
}

fn tcp_segment(
    source: std::net::SocketAddrV4,
    destination: std::net::SocketAddrV4,
    control: smoltcp::wire::TcpControl,
    seq: u32,
    ack: Option<u32>,
) -> Vec<u8> {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, TcpPacket, TcpRepr};
    let tcp = TcpRepr {
        src_port: source.port(),
        dst_port: destination.port(),
        control,
        seq_number: smoltcp::wire::TcpSeqNumber(seq as i32),
        ack_number: ack.map(|ack| smoltcp::wire::TcpSeqNumber(ack as i32)),
        window_len: 64_240,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: &[],
    };
    let ip = Ipv4Repr {
        src_addr: *source.ip(),
        dst_addr: *destination.ip(),
        next_header: IpProtocol::Tcp,
        payload_len: tcp.buffer_len(),
        hop_limit: 64,
    };
    let checksums = ChecksumCapabilities::default();
    let mut packet = vec![0; ip.buffer_len() + tcp.buffer_len()];
    ip.emit(&mut Ipv4Packet::new_unchecked(&mut packet), &checksums);
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut packet[ip.buffer_len()..]),
        &IpAddress::Ipv4(*source.ip()),
        &IpAddress::Ipv4(*destination.ip()),
        &checksums,
    );
    packet
}

fn peer_tcp_segment(
    destination: std::net::SocketAddrV4,
    control: smoltcp::wire::TcpControl,
    seq: u32,
    ack: Option<u32>,
) -> Vec<u8> {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, TcpPacket, TcpRepr};
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let tcp = TcpRepr {
        src_port: 40_000,
        dst_port: destination.port(),
        control,
        seq_number: smoltcp::wire::TcpSeqNumber(seq as i32),
        ack_number: ack.map(|ack| smoltcp::wire::TcpSeqNumber(ack as i32)),
        window_len: 64_240,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: &[],
    };
    let ip = Ipv4Repr {
        src_addr: source,
        dst_addr: *destination.ip(),
        next_header: IpProtocol::Tcp,
        payload_len: tcp.buffer_len(),
        hop_limit: 64,
    };
    let checksums = ChecksumCapabilities::default();
    let mut packet = vec![0; ip.buffer_len() + tcp.buffer_len()];
    ip.emit(&mut Ipv4Packet::new_unchecked(&mut packet), &checksums);
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut packet[ip.buffer_len()..]),
        &IpAddress::Ipv4(source),
        &IpAddress::Ipv4(*destination.ip()),
        &checksums,
    );
    packet
}

#[tokio::test]
async fn peer_access_accepts_tcp_dns_to_the_session_address() {
    use smoltcp::wire::{Ipv4Packet, TcpControl, TcpPacket};
    let server_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let endpoint = server_socket.local_addr().unwrap();
    let client_private = x25519::StaticSecret::from([3_u8; 32]);
    let client_public = x25519::PublicKey::from(&client_private);
    let server_private = x25519::StaticSecret::from([4_u8; 32]);
    let server_public = x25519::PublicKey::from(&server_private);
    let source = profile(&format!(
        "private-key = {}\n\
         self-ip = 192.0.2.2\n\
         allow-peer-access = true\n\
         peer = (public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = {endpoint})",
        base64::engine::general_purpose::STANDARD.encode(client_private.to_bytes()),
        base64::engine::general_purpose::STANDARD.encode(server_public.as_bytes()),
    ));
    let config = config_from_profile(&source, "test").unwrap();
    let dns: std::net::SocketAddrV4 = "192.0.2.2:53".parse().unwrap();

    let server = tokio::spawn(async move {
        let mut tunnel = Tunn::new(server_private, client_public, None, None, 78, None);
        let mut received = vec![0_u8; 2048];
        let mut output = vec![0_u8; 2048];
        let (length, client) = server_socket.recv_from(&mut received).await.unwrap();
        let TunnResult::WriteToNetwork(response) =
            tunnel.decapsulate(Some(client.ip()), &received[..length], &mut output)
        else {
            panic!("expected a handshake response");
        };
        server_socket.send_to(response, client).await.unwrap();
        let (length, _) = server_socket.recv_from(&mut received).await.unwrap();
        let _ = tunnel.decapsulate(Some(client.ip()), &received[..length], &mut output);
        let syn = peer_tcp_segment(dns, TcpControl::Syn, 1_000, None);
        let TunnResult::WriteToNetwork(data) = tunnel.encapsulate(&syn, &mut output) else {
            panic!("expected an encrypted SYN");
        };
        server_socket.send_to(data, client).await.unwrap();
        let syn_ack_seq = loop {
            let (length, _) = tokio::time::timeout(
                Duration::from_secs(5),
                server_socket.recv_from(&mut received),
            )
            .await
            .expect("the session address must answer the SYN")
            .unwrap();
            if let TunnResult::WriteToTunnelV4(packet, _) =
                tunnel.decapsulate(Some(client.ip()), &received[..length], &mut output)
            {
                let ip = Ipv4Packet::new_checked(&*packet).unwrap();
                let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                assert!(!tcp.rst(), "the session address reset TCP DNS");
                if tcp.syn() && tcp.ack() {
                    assert_eq!(tcp.src_port(), 53);
                    break tcp.seq_number().0 as u32;
                }
            }
        };
        let ack = peer_tcp_segment(
            dns,
            TcpControl::None,
            1_001,
            Some(syn_ack_seq.wrapping_add(1)),
        );
        let TunnResult::WriteToNetwork(data) = tunnel.encapsulate(&ack, &mut output) else {
            panic!("expected an encrypted ACK");
        };
        server_socket.send_to(data, client).await.unwrap();
        (server_socket, tunnel)
    });

    let (attached, inbound_io) = tokio::sync::oneshot::channel();
    let handler: Arc<dyn PeerInboundHandler> =
        Arc::new(CaptureInbound(std::sync::Mutex::new(Some(attached))));
    let (_slot, slot) = tokio::sync::watch::channel(Some(handler));
    let metrics = RuntimeMetrics::new();
    let transports = prepare_direct_transports(&config, None, metrics, DialOptions::default())
        .await
        .unwrap();
    let session = WireGuardSession::start(config, transports, EcnMode::Off, Some(slot))
        .await
        .unwrap();
    session.native_probe(Duration::from_secs(2)).await.unwrap();
    let mut io = tokio::time::timeout(Duration::from_secs(5), inbound_io)
        .await
        .unwrap()
        .unwrap();
    let _peer = server.await.unwrap();
    let connection = tokio::time::timeout(Duration::from_secs(5), io.tcp.recv())
        .await
        .expect("TCP DNS to the session address must reach the peer handler")
        .unwrap();
    assert_eq!(connection.source, "192.0.2.1:40000".parse().unwrap());
    assert_eq!(connection.destination, SocketAddr::V4(dns));
    drop(session);
}

#[test]
fn packet_diagnostics_decode_wireguard_header_fields() {
    let mut packet = vec![0_u8; 16];
    packet[..4].copy_from_slice(&4_u32.to_le_bytes());
    packet[4..8].copy_from_slice(&0x0102_0304_u32.to_le_bytes());
    packet[8..16].copy_from_slice(&42_u64.to_le_bytes());
    assert_eq!(
        packet_diagnostics(&packet),
        (Some(4), Some(0x0102_0304), Some(42))
    );
    assert_eq!(packet_diagnostics(&packet[..3]), (None, None, None));
}

#[test]
fn accepts_hex_keys_and_base64_client_id() {
    let source = profile(&format!(
        "private-key = {}\nself-ip = 192.0.2.2\npeer = (public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = [2001:db8::1]:51820, client-id = AQID)",
        "01".repeat(32),
        "02".repeat(32),
    ));
    let config = config_from_profile(&source, "test").unwrap();
    assert_eq!(config.peers[0].client_id, Some([1, 2, 3]));
    assert_eq!(config.peers[0].endpoint_host, "2001:db8::1");
}

#[test]
fn private_key_keystore_name_resolves_the_same_profile_keystore() {
    let tunnel = |key_line: &str, keystore: &str| {
        parse_str(
            &format!(
                "[Proxy]\nTunnel = wireguard, section-name=test\n[WireGuard test]\n{key_line}\nself-ip = 192.0.2.2\npeer = (public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = 203.0.113.2:51820)\n[Keystore]\n{keystore}",
                key(2)
            ),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap()
    };
    let item =
        |material: &str| format!("TunnelKey = type=wireguard-private-key, base64={material}\n");
    let inline =
        config_from_profile(&tunnel(&format!("private-key = {}", key(1)), ""), "test").unwrap();
    for (name, material) in [("TunnelKey", key(1)), ("tunnelkey", "01".repeat(32))] {
        let config = config_from_profile(
            &tunnel(
                &format!("private-key-keystore-name = {name}"),
                &item(&material),
            ),
            "test",
        )
        .unwrap();
        assert_eq!(config.private_key, [1; 32]);
        assert_eq!(config.identity_digest, inline.identity_digest);
        assert_eq!(config.history_fingerprint(), inline.history_fingerprint());
    }
    let rotated = config_from_profile(
        &tunnel("private-key-keystore-name = TunnelKey", &item(&key(3))),
        "test",
    )
    .unwrap();
    assert_ne!(rotated.identity_digest, inline.identity_digest);
    assert_ne!(rotated.history_fingerprint(), inline.history_fingerprint());

    for (key_line, keystore, expected) in [
        (
            format!(
                "private-key = {}\nprivate-key-keystore-name = TunnelKey",
                key(1)
            ),
            item(&key(1)),
            "can't be used together",
        ),
        (String::new(), item(&key(1)), "missing private-key"),
        (
            "private-key-keystore-name = ".into(),
            item(&key(1)),
            "must name a [Keystore] item",
        ),
        (
            "private-key-keystore-name =   \t".into(),
            item(&key(1)),
            "must name a [Keystore] item",
        ),
        (
            "private-key-keystore-name = Missing".into(),
            item(&key(1)),
            "references no [Keystore] item",
        ),
        // A key pasted into the name field is not echoed.
        (
            format!("private-key-keystore-name = {}", key(1)),
            item(&key(2)),
            "references no [Keystore] item",
        ),
        (
            "private-key-keystore-name = TunnelKey".into(),
            "TunnelKey = type=openssh-private-key, base64=bW9jaw==\n".into(),
            "must reference a wireguard-private-key",
        ),
        (
            "private-key-keystore-name = TunnelKey\nprivate-key-keystore-name = TunnelKey".into(),
            item(&key(1)),
            "private-key-keystore-name",
        ),
    ] {
        let error = config_from_profile(&tunnel(&key_line, &keystore), "test").unwrap_err();
        let error = format!("{error:#}");
        assert!(error.contains(expected), "unexpected error: {error}");
        assert!(!error.contains(&key(1)), "key material leaked: {error}");
        assert!(!error.contains("Missing"), "item name echoed: {error}");
    }

    // The last declaration of a name wins; names differing only in case collide.
    let repeated = format!("{}{}", item(&key(1)), item(&key(3)));
    let config = config_from_profile(
        &tunnel("private-key-keystore-name = TunnelKey", &repeated),
        "test",
    )
    .unwrap();
    assert_eq!(config.private_key, [3; 32]);
    let colliding = format!(
        "{}tunnelkey = type=wireguard-private-key, base64={}\n",
        item(&key(1)),
        key(3)
    );
    let error = config_from_profile(
        &tunnel("private-key-keystore-name = TunnelKey", &colliding),
        "test",
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("name collision"), "{error:#}");

    // Policy tables resolve the item, and a changed item changes the identity.
    let leaf_config = |keystore: &str| {
        let table = crate::runtime::policy::PolicyTable::from_profile(&tunnel(
            "private-key-keystore-name = TunnelKey",
            keystore,
        ))
        .unwrap();
        match &table.find_leaf("Tunnel").unwrap().outbound {
            crate::runtime::outbound::Outbound::WireGuard(config) => Arc::clone(config),
            _ => unreachable!(),
        }
    };
    let first = leaf_config(&item(&key(1)));
    assert_eq!(first.identity_digest, inline.identity_digest);
    assert_eq!(
        leaf_config(&item(&key(1))).identity_digest,
        first.identity_digest
    );
    let changed = leaf_config(&item(&key(3)));
    assert_eq!(changed.private_key, [3; 32]);
    assert_ne!(changed.identity_digest, first.identity_digest);
    // Nor do they echo a key pasted into the name field.
    let error = crate::runtime::policy::PolicyTable::from_profile(&tunnel(
        &format!("private-key-keystore-name = {}", key(1)),
        &item(&key(2)),
    ))
    .unwrap_err();
    let error = format!("{error:#}");
    assert!(
        error.contains("references no [Keystore] item"),
        "unexpected error: {error}"
    );
    assert!(!error.contains(&key(1)), "key material leaked: {error}");
}

#[test]
fn peer_access_defaults_keepalive_and_changes_identity() {
    let section = |extra: &str, keepalive: &str| {
        profile(&format!(
            "private-key = {}\nself-ip = 192.0.2.2\n{extra}peer = (public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = 203.0.113.2:51820{keepalive}), (public-key = {}, allowed-ips = 198.51.100.0/24, endpoint = 203.0.113.3:51820, keepalive = 0)",
            key(1),
            key(2),
            key(3),
        ))
    };
    let plain = config_from_profile(&section("", ""), "test").unwrap();
    assert!(!plain.peer_access());
    assert_eq!(plain.peers[0].keepalive, None);
    assert_eq!(plain.peers[1].keepalive, None);

    for key in ["allow-peer-access", "accept-incoming"] {
        let config = config_from_profile(&section(&format!("{key} = true\n"), ""), "test").unwrap();
        assert!(config.peer_access());
        assert_eq!(config.peers[0].keepalive, Some(PEER_ACCESS_KEEPALIVE));
        assert_eq!(config.peers[1].keepalive, None);
        assert_ne!(config.identity_digest, plain.identity_digest);
        assert_ne!(config.history_fingerprint(), plain.history_fingerprint());
    }
    let explicit = config_from_profile(
        &section("allow-peer-access = true\n", ", keepalive = 10"),
        "test",
    )
    .unwrap();
    assert_eq!(explicit.peers[0].keepalive, Some(10));

    let disabled =
        config_from_profile(&section("allow-peer-access = false\n", ""), "test").unwrap();
    assert!(!disabled.peer_access());
    assert_eq!(disabled.identity_digest, plain.identity_digest);
    assert_eq!(disabled.history_fingerprint(), plain.history_fingerprint());

    let error = config_from_profile(
        &section("allow-peer-access = true\naccept-incoming = true\n", ""),
        "test",
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("allow-peer-access"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn passthrough_ports_replace_the_defaults_and_change_identity() {
    let section = |extra: &str| {
        profile(&format!(
            "private-key = {}\nself-ip = 192.0.2.2\nallow-peer-access = true\n{extra}peer = (public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = 203.0.113.2:51820)",
            key(1),
            key(2),
        ))
    };
    let plain = config_from_profile(&section(""), "test").unwrap();
    assert_eq!(plain.passthrough_ports(), PassthroughPorts::default());
    let empty = config_from_profile(&section("peer-passthrough-ports = \n"), "test").unwrap();
    assert_eq!(empty.passthrough_ports(), PassthroughPorts::default());
    assert_eq!(empty.identity_digest, plain.identity_digest);
    assert_eq!(empty.history_fingerprint(), plain.history_fingerprint());

    let listed =
        config_from_profile(&section("peer-passthrough-ports = 8000-8003, 22\n"), "test").unwrap();
    let ports = listed.passthrough_ports();
    assert_eq!(ports.to_string(), "22,8000-8003");
    assert!(ports.contains(6, 22) && ports.contains(17, 8003) && !ports.contains(6, 5900));
    assert_ne!(listed.identity_digest, plain.identity_digest);
    assert_ne!(listed.history_fingerprint(), plain.history_fingerprint());
    let reordered =
        config_from_profile(&section("peer-passthrough-ports = 22,8000-8003\n"), "test").unwrap();
    assert_eq!(reordered.identity_digest, listed.identity_digest);
    assert_eq!(
        reordered.history_fingerprint(),
        listed.history_fingerprint()
    );

    for (extra, expected) in [
        ("peer-passthrough-ports = 0\n", "between 1 and 65535"),
        ("peer-passthrough-ports = 5909-5900\n", "lower port"),
        (
            "peer-passthrough-ports = 22\npeer-passthrough-ports = 23\n",
            "peer-passthrough-ports",
        ),
    ] {
        let error = config_from_profile(&section(extra), "test").unwrap_err();
        assert!(
            format!("{error:#}").contains(expected),
            "{extra}: {error:#}"
        );
    }
}

#[test]
fn rejects_incomplete_or_unroutable_sections() {
    for (section, expected) in [
        (
            format!(
                "private-key = {}\npeer = (public-key = {}, allowed-ips = 0.0.0.0/0, endpoint = proxy.example.test:51820)",
                key(1),
                key(2)
            ),
            "requires self-ip",
        ),
        (
            format!(
                "private-key = {}\nself-ip = 10.0.0.2\nmtu = 1500\npeer = (public-key = {}, allowed-ips = 0.0.0.0/0, endpoint = proxy.example.test:51820)",
                key(1),
                key(2)
            ),
            "mtu must be between",
        ),
        (
            format!(
                "private-key = {}\nself-ip = 10.0.0.2\ndns-server = 192.0.2.53\npeer = (public-key = {}, allowed-ips = 10.0.0.0/8, endpoint = proxy.example.test:51820)",
                key(1),
                key(2)
            ),
            "not covered",
        ),
    ] {
        let error = config_from_profile(&profile(&section), "test").unwrap_err();
        assert!(
            format!("{error:#}").contains(expected),
            "unexpected error: {error:#}"
        );
    }
}

#[test]
fn parses_dns_answer_and_truncation() {
    let id = 0x1234;
    let query = build_dns_query(id, "origin.example.test", 1).unwrap();
    let mut response = query.clone();
    response[2..4].copy_from_slice(&0x8380u16.to_be_bytes());
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[0xc0, 0x0c]);
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&60u32.to_be_bytes());
    response.extend_from_slice(&4u16.to_be_bytes());
    response.extend_from_slice(&[203, 0, 113, 9]);
    assert!(
        parse_address_response(&query, &response, true)
            .unwrap()
            .is_none()
    );
    response[2] &= !2;
    let parsed = parse_address_response(&query, &response, false)
        .unwrap()
        .unwrap();
    assert_eq!(parsed.ips, vec!["203.0.113.9".parse::<IpAddr>().unwrap()]);
    assert_eq!(parsed.ttl, Some(Duration::from_secs(60)));
}

#[test]
fn layer3_ecn_clear_preserves_dscp_and_ipv4_checksum() {
    let mut packet = vec![0_u8; 20];
    packet[0] = 0x45;
    packet[1] = 0xbb; // DSCP 0x2e + CE
    packet[2..4].copy_from_slice(&20_u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
    packet[16..20].copy_from_slice(&[198, 51, 100, 2]);
    let checksum = ipv4_checksum(&packet);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());

    let preserved = normalize_layer3_ecn(bytes::Bytes::from(packet.clone()), EcnMode::On);
    assert_eq!(preserved[1], 0xbb);

    let cleared = normalize_layer3_ecn(bytes::Bytes::from(packet), EcnMode::Auto);
    assert_eq!(cleared[1], 0xb8);
    assert_eq!(ipv4_checksum(&cleared), 0);
}

#[test]
fn layer3_ecn_clear_preserves_ipv6_dscp() {
    let mut packet = vec![0_u8; 40];
    packet[0] = 0x6a;
    packet[1] = 0xf3; // traffic class 0xaf: DSCP 0x2b + CE
    let cleared = normalize_layer3_ecn(bytes::Bytes::from(packet), EcnMode::Off);
    assert_eq!(cleared[0], 0x6a);
    assert_eq!(cleared[1], 0xc3);
}

fn ipv4_udp_packet(identification: u16, payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut packet = vec![0u8; total];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&identification.to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[192, 0, 2, 2]);
    packet[16..20].copy_from_slice(&[198, 51, 100, 1]);
    packet[20..].copy_from_slice(payload);
    let checksum = ipv4_checksum(&packet);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet
}

fn ipv6_udp_packet(payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0u8; 40 + payload.len()];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    packet[6] = 17;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).octets());
    packet[24..40].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1).octets());
    packet[40..].copy_from_slice(payload);
    packet
}

#[test]
fn fragments_oversized_ipv4_and_ipv6_packets_independently() {
    let v4_ids = AtomicU16::new(0x1111);
    let v6_ids = AtomicU32::new(7);
    let small = ipv4_udp_packet(1, &[0x11; 40]);
    assert_eq!(
        fragment_inner_packet(&small, 1280, &v4_ids, &v6_ids).unwrap(),
        vec![small]
    );

    let first = ipv4_udp_packet(0, &(0u8..200).collect::<Vec<_>>());
    let second = ipv4_udp_packet(0, &[0x5a; 200]);
    let first_frags = fragment_inner_packet(&first, 80, &v4_ids, &v6_ids).unwrap();
    let second_frags = fragment_inner_packet(&second, 80, &v4_ids, &v6_ids).unwrap();
    assert!(first_frags.len() >= 3);
    assert!(second_frags.len() >= 3);
    assert!(
        first_frags
            .iter()
            .all(|fragment| fragment[4..6] == 0x1111u16.to_be_bytes())
    );
    assert!(
        second_frags
            .iter()
            .all(|fragment| fragment[4..6] == 0x1112u16.to_be_bytes())
    );
    assert_ne!(first_frags[0][20..], second_frags[0][20..]);
    let rebuilt: Vec<u8> = first_frags
        .iter()
        .flat_map(|fragment| fragment[20..].iter().copied())
        .collect();
    assert_eq!(rebuilt, first[20..]);
    assert_eq!(
        u16::from_be_bytes([first_frags[0][6], first_frags[0][7]]) & 0x6000,
        0x2000
    );
    assert_eq!(
        u16::from_be_bytes([
            first_frags.last().unwrap()[6],
            first_frags.last().unwrap()[7]
        ]) & 0x6000,
        0
    );
    assert_eq!(ipv4_checksum(&first_frags[0]), 0);
    assert_eq!(ipv4_checksum(&second_frags[1]), 0);

    let v6_a = ipv6_udp_packet(&(0u8..180).collect::<Vec<_>>());
    let v6_b = ipv6_udp_packet(&[0xa5; 180]);
    let a_frags = fragment_inner_packet(&v6_a, 80, &v4_ids, &v6_ids).unwrap();
    let b_frags = fragment_inner_packet(&v6_b, 80, &v4_ids, &v6_ids).unwrap();
    assert!(a_frags.len() >= 3);
    assert!(b_frags.len() >= 3);
    assert_eq!(&a_frags[0][44..48], &7u32.to_be_bytes());
    assert_eq!(&b_frags[0][44..48], &8u32.to_be_bytes());
    assert_eq!(a_frags[0][6], 44);
    assert_eq!(a_frags[0][40], 17);
    assert_ne!(a_frags[0][48..], b_frags[0][48..]);
    let mut rebuilt = a_frags[0][48..].to_vec();
    for fragment in &a_frags[1..] {
        rebuilt.extend_from_slice(&fragment[48..]);
    }
    assert_eq!(rebuilt, v6_a[40..]);
}

#[test]
fn concurrent_fragmentation_does_not_mix_packet_identity() {
    let v4_ids = Arc::new(AtomicU16::new(1));
    let v6_ids = Arc::new(AtomicU32::new(1));
    let handles: Vec<_> = (0..16)
        .map(|index| {
            let v4_ids = Arc::clone(&v4_ids);
            let v6_ids = Arc::clone(&v6_ids);
            std::thread::spawn(move || {
                let ipv4 = ipv4_udp_packet(0, &vec![index as u8; 400]);
                let ipv6 = ipv6_udp_packet(&vec![0x80 | index as u8; 400]);
                let ipv4_frags = fragment_inner_packet(&ipv4, 128, &v4_ids, &v6_ids).unwrap();
                let ipv6_frags = fragment_inner_packet(&ipv6, 128, &v4_ids, &v6_ids).unwrap();
                let assigned_v4_id = u16::from_be_bytes([ipv4_frags[0][4], ipv4_frags[0][5]]);
                assert_ne!(assigned_v4_id, 0);
                assert!(ipv4_frags.iter().all(|fragment| {
                    fragment[4..6] == assigned_v4_id.to_be_bytes()
                        && ipv4_checksum(fragment) == 0
                        && fragment[20..].iter().all(|byte| *byte == index as u8)
                }));
                let assigned_v6_id = u32::from_be_bytes(ipv6_frags[0][44..48].try_into().unwrap());
                assert_ne!(assigned_v6_id, 0);
                assert!(ipv6_frags.iter().all(|fragment| {
                    fragment[44..48] == assigned_v6_id.to_be_bytes()
                        && fragment[48..]
                            .iter()
                            .all(|byte| *byte == (0x80 | index as u8))
                }));
                (
                    ipv4_frags.len(),
                    ipv6_frags.len(),
                    assigned_v4_id,
                    assigned_v6_id,
                )
            })
        })
        .collect();
    let mut seen_v4 = std::collections::HashSet::new();
    let mut seen_v6 = std::collections::HashSet::new();
    for handle in handles {
        let (ipv4_len, ipv6_len, v4_id, v6_id) = handle.join().unwrap();
        assert!(ipv4_len > 1);
        assert!(ipv6_len > 1);
        assert!(seen_v4.insert(v4_id), "duplicate IPv4 fragment id {v4_id}");
        assert!(seen_v6.insert(v6_id), "duplicate IPv6 fragment id {v6_id}");
    }
}

#[test]
fn ipv4_fragment_ids_wrap_without_assigning_zero() {
    let v4_ids = AtomicU16::new(u16::MAX - 1);
    let packet = ipv4_udp_packet(0, &[0x42; 200]);
    let mut assigned = Vec::new();
    for _ in 0..4 {
        let fragments = fragment_ipv4_packet(&packet, 80, &v4_ids).unwrap();
        assert!(fragments.len() >= 3);
        let id = u16::from_be_bytes([fragments[0][4], fragments[0][5]]);
        for fragment in &fragments {
            assert_eq!(&fragment[4..6], &id.to_be_bytes());
            assert_eq!(u16::from_be_bytes([fragment[6], fragment[7]]) & 0x4000, 0);
            assert_eq!(ipv4_checksum(fragment), 0);
        }
        assigned.push(id);
    }
    assert_eq!(assigned, vec![u16::MAX - 1, u16::MAX, 1, 2]);
}

struct DriverHarness {
    stack_pipe: WakingPipe,
    peer_rxs: Vec<PeerReceiver>,
    peer_event_tx: PeerEventSender,
    cmd_tx: mpsc::Sender<DriverCommand>,
    healthy: Arc<AtomicBool>,
    driver: JoinHandle<()>,
}

fn spawn_driver_harness(
    config: Arc<WireGuardConfig>,
    local_private: &x25519::StaticSecret,
    queue_capacity: usize,
) -> DriverHarness {
    let (stack_pipe, network_pipe) = WakingPipe::bounded(queue_capacity);
    let mut peer_txs = Vec::with_capacity(config.peers.len());
    let mut peer_rxs = Vec::with_capacity(config.peers.len());
    let mut peer_runtimes = Vec::with_capacity(config.peers.len());
    for _ in 0..config.peers.len() {
        let (tx, rx) = peer_channel(queue_capacity);
        peer_txs.push(tx);
        peer_rxs.push(rx);
        peer_runtimes.push(WireGuardPeerRuntime {
            transport: "direct".into(),
            transport_endpoint: None,
            handshake_started: None,
            last_handshake: None,
            error: None,
        });
    }
    let (peer_event_tx, peer_events) = peer_event_channel(queue_capacity);
    let (cmd_tx, commands) = mpsc::channel(4);
    let healthy = Arc::new(AtomicBool::new(true));
    let runtime = Arc::new(Mutex::new(WireGuardSessionRuntime {
        peers: peer_runtimes,
        error: None,
    }));
    let peers = config
        .peers
        .iter()
        .enumerate()
        .map(|(index, peer)| TunnelPeer {
            config: peer.clone(),
            tunnel: Tunn::new(
                local_private.clone(),
                x25519::PublicKey::from(peer.public_key),
                None,
                None,
                (index + 1) as u32,
                None,
            ),
        })
        .collect();
    let driver = tokio::spawn(run_wireguard_driver(
        config,
        peers,
        DriverIo {
            pipe: network_pipe,
            peer_transports: peer_txs,
            peer_events,
            commands,
            inbound: None,
        },
        Arc::clone(&healthy),
        runtime,
        EcnMode::Off,
    ));
    DriverHarness {
        stack_pipe,
        peer_rxs,
        peer_event_tx,
        cmd_tx,
        healthy,
        driver,
    }
}

async fn complete_test_handshake(
    peer: usize,
    client: &mut Tunn,
    peer_event_tx: &PeerEventSender,
    peer_rx: &mut PeerReceiver,
) {
    let mut buf = vec![0_u8; 2048];
    let TunnResult::WriteToNetwork(init) = client.format_handshake_initiation(&mut buf, false)
    else {
        panic!("expected initiation");
    };
    assert!(peer_event_tx.try_send_packet(PeerPacketEvent {
        peer,
        packet: init.to_vec(),
        source: None,
    }));
    let Some(PeerOutgoing::Packet(resp)) = peer_rx.recv().await else {
        panic!("expected response");
    };
    let mut out = vec![0_u8; 2048];
    if let TunnResult::WriteToNetwork(keepalive) = client.decapsulate(None, &resp, &mut out) {
        assert!(peer_event_tx.try_send_packet(PeerPacketEvent {
            peer,
            packet: keepalive.to_vec(),
            source: None,
        }));
    }
}

fn test_ipv4_udp(source: [u8; 4], destination: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let total = 28 + payload.len();
    let mut packet = vec![0_u8; total];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&source);
    packet[16..20].copy_from_slice(&destination);
    let checksum = ipv4_checksum(&packet);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet[20..22].copy_from_slice(&40_000_u16.to_be_bytes());
    packet[22..24].copy_from_slice(&50_000_u16.to_be_bytes());
    packet[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    packet[28..].copy_from_slice(payload);
    packet
}

#[tokio::test]
async fn longest_prefix_rpf_rejects_spoofed_source_from_broader_peer() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let local_private = x25519::StaticSecret::from([10_u8; 32]);
        let local_public = x25519::PublicKey::from(&local_private);
        let broad_private = x25519::StaticSecret::from([11_u8; 32]);
        let broad_public = x25519::PublicKey::from(&broad_private);
        let specific_private = x25519::StaticSecret::from([12_u8; 32]);
        let specific_public = x25519::PublicKey::from(&specific_private);
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let source = profile(&format!(
            "private-key = {}\nself-ip = 192.0.2.1\n\
             peer = (public-key = {}, allowed-ips = 0.0.0.0/0, endpoint = 203.0.113.10:51820), \
             (public-key = {}, allowed-ips = 192.0.2.10/32, endpoint = 203.0.113.11:51820)",
            b64(&local_private.to_bytes()),
            b64(broad_public.as_bytes()),
            b64(specific_public.as_bytes()),
        ));
        let mut harness = spawn_driver_harness(
            config_from_profile(&source, "test").unwrap(),
            &local_private,
            8,
        );
        let mut broad = Tunn::new(broad_private, local_public, None, None, 20, None);
        let mut specific = Tunn::new(specific_private, local_public, None, None, 21, None);
        complete_test_handshake(
            0,
            &mut broad,
            &harness.peer_event_tx,
            &mut harness.peer_rxs[0],
        )
        .await;
        complete_test_handshake(
            1,
            &mut specific,
            &harness.peer_event_tx,
            &mut harness.peer_rxs[1],
        )
        .await;

        let mut sealed = vec![0_u8; 2048];
        let spoofed = test_ipv4_udp([192, 0, 2, 10], [192, 0, 2, 1], b"evil");
        let TunnResult::WriteToNetwork(from_broad) = broad.encapsulate(&spoofed, &mut sealed)
        else {
            panic!("expected encrypted spoofed packet");
        };
        assert!(harness.peer_event_tx.try_send_packet(PeerPacketEvent {
            peer: 0,
            packet: from_broad.to_vec(),
            source: None,
        }));
        let legit = test_ipv4_udp([192, 0, 2, 10], [192, 0, 2, 1], b"good");
        let TunnResult::WriteToNetwork(from_specific) = specific.encapsulate(&legit, &mut sealed)
        else {
            panic!("expected encrypted legitimate packet");
        };
        assert!(harness.peer_event_tx.try_send_packet(PeerPacketEvent {
            peer: 1,
            packet: from_specific.to_vec(),
            source: None,
        }));

        let delivered = harness.stack_pipe.rx.recv_async().await.unwrap();
        assert_eq!(&delivered[28..], b"good");
        assert!(harness.stack_pipe.rx.try_recv().is_none());
        harness.driver.abort();
        let _ = harness.driver.await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn full_pipe_and_peer_queues_drop_excess_without_deadlocking() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let local_private = x25519::StaticSecret::from([13_u8; 32]);
        let local_public = x25519::PublicKey::from(&local_private);
        let peer_private = x25519::StaticSecret::from([14_u8; 32]);
        let peer_public = x25519::PublicKey::from(&peer_private);
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let source = profile(&format!(
            "private-key = {}\nself-ip = 192.0.2.2\n\
             peer = (public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = 203.0.113.14:51820)",
            b64(&local_private.to_bytes()),
            b64(peer_public.as_bytes()),
        ));
        let mut harness = spawn_driver_harness(
            config_from_profile(&source, "test").unwrap(),
            &local_private,
            1,
        );
        let mut client = Tunn::new(peer_private, local_public, None, None, 22, None);
        complete_test_handshake(
            0,
            &mut client,
            &harness.peer_event_tx,
            &mut harness.peer_rxs[0],
        )
        .await;

        let inbound_pkt = test_ipv4_udp([192, 0, 2, 1], [192, 0, 2, 2], b"in!!");
        let outbound_pkt = test_ipv4_udp([192, 0, 2, 2], [192, 0, 2, 1], b"out!");
        for _ in 0..8 {
            let mut sealed = vec![0_u8; 2048];
            if let TunnResult::WriteToNetwork(encrypted) =
                client.encapsulate(&inbound_pkt, &mut sealed)
            {
                assert!(harness.peer_event_tx.try_send_packet(PeerPacketEvent {
                    peer: 0,
                    packet: encrypted.to_vec(),
                    source: None,
                }));
            }
            harness.stack_pipe.tx.send_async(&outbound_pkt).await;
            tokio::task::yield_now().await;
        }
        let (probe_tx, _probe_rx) = oneshot::channel();
        harness
            .cmd_tx
            .send(DriverCommand::Probe {
                started: Instant::now(),
                response: probe_tx,
            })
            .await
            .unwrap();
        assert!(harness.healthy.load(Ordering::Acquire));
        assert!(harness.stack_pipe.rx.try_recv().is_some());
        assert!(harness.peer_rxs[0].recv().await.is_some());
        harness.driver.abort();
        let _ = harness.driver.await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn passive_responder_records_last_handshake_and_ready_status() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let client_private = x25519::StaticSecret::from([15_u8; 32]);
        let client_public = x25519::PublicKey::from(&client_private);
        let server_private = x25519::StaticSecret::from([16_u8; 32]);
        let server_public = x25519::PublicKey::from(&server_private);
        let source = profile(&format!(
            "private-key = {}\n\
             self-ip = 192.0.2.2\n\
             listen-port = 0\n\
             peer = (public-key = {}, allowed-ips = 192.0.2.0/24)",
            base64::engine::general_purpose::STANDARD.encode(server_private.to_bytes()),
            base64::engine::general_purpose::STANDARD.encode(client_public.as_bytes()),
        ));
        let config = config_from_profile(&source, "test").unwrap();
        let transports =
            prepare_direct_transports(&config, None, RuntimeMetrics::new(), DialOptions::default())
                .await
                .unwrap();
        let PeerTransport::Listen { endpoint, .. } = &transports[0] else {
            panic!("expected listen transport");
        };
        let port = endpoint.local_addr().unwrap().port();
        let session = WireGuardSession::start(config, transports, EcnMode::Off, None)
            .await
            .unwrap();

        let client_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server = (Ipv4Addr::LOCALHOST, port);
        let mut client = Tunn::new(client_private, server_public, None, None, 25, None);
        let mut output = vec![0_u8; 2048];
        let TunnResult::WriteToNetwork(initiation) =
            client.format_handshake_initiation(&mut output, false)
        else {
            panic!("expected initiation");
        };
        client_socket.send_to(initiation, server).await.unwrap();
        let mut received = vec![0_u8; 2048];
        let length = client_socket.recv(&mut received).await.unwrap();
        assert_eq!(received[0], 2, "expected passive handshake response");
        let _ = length;

        let mut report = configured_runtime_status(&session.config, false);
        session.populate_runtime_status(&mut report, &session.config);
        assert_eq!(report.state, "ready");
        assert_eq!(report.peers[0].handshake_state, "ready");
        assert!(report.peers[0].last_handshake_age_ms.is_some());
        drop(session);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn direct_peer_survives_transient_udp_connection_refused() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // Reserve and immediately close a loopback UDP port so sends trigger ECONNREFUSED.
        let closed = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);

        let peer_config = parse_peer(&format!(
            "public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = {closed_addr}",
            key(17),
        ))
        .unwrap();
        let socket = connect_direct_endpoint(&peer_config, &[closed_addr], DialOptions::default())
            .await
            .unwrap();
        let runtime = Arc::new(Mutex::new(WireGuardSessionRuntime {
            peers: vec![WireGuardPeerRuntime {
                transport: "direct".into(),
                transport_endpoint: Some(closed_addr.to_string()),
                handshake_started: None,
                last_handshake: None,
                error: None,
            }],
            error: None,
        }));
        let (send, outgoing) = peer_channel(4);
        let (incoming, mut received) = peer_event_channel(4);
        let worker = tokio::spawn(run_direct_peer(
            PeerWorker {
                peer: 0,
                outgoing,
                incoming,
                runtime: Arc::clone(&runtime),
            },
            peer_config,
            socket,
            EndpointResolver::default(),
            RuntimeMetrics::new(),
            DialOptions::default(),
        ));

        for _ in 0..3 {
            send.try_send_packet(0, b"\x04probe".to_vec()).unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !worker.is_finished(),
            "transient ICMP/UDP error must not terminate direct peer worker"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(80), received.recv())
                .await
                .is_err(),
            "transient UDP error must not emit fatal PeerEvent::Error"
        );
        drop(send);
        worker.await.unwrap();
    })
    .await
    .unwrap();
}

#[cfg(any(
    target_os = "android",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "linux",
    target_os = "macos",
    target_os = "netbsd",
    target_os = "openbsd",
))]
#[tokio::test]
async fn direct_handshake_uses_af41_without_marking_tunnel_data() {
    let receiver = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    socket2::SockRef::from(&receiver)
        .set_recv_tos_v4(true)
        .unwrap();
    let endpoint = receiver.local_addr().unwrap();
    let received = tokio::task::spawn_blocking(move || {
        [
            receive_ipv4_traffic_class(&receiver),
            receive_ipv4_traffic_class(&receiver),
        ]
    });

    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    sender.connect(endpoint).await.unwrap();
    sender.set_tos_v4(0x20).unwrap();
    let metrics = RuntimeMetrics::new();
    let metered = metrics.meter_udp_socket(&sender);
    send_direct_peer_packet(&metered, &[1, 0, 0, 0])
        .await
        .unwrap();
    assert_eq!(sender.tos_v4().unwrap(), 0x20);
    send_direct_peer_packet(&metered, &[4, 0, 0, 0])
        .await
        .unwrap();

    assert_eq!(
        received.await.unwrap(),
        [HANDSHAKE_TRAFFIC_CLASS as u8, 0x20]
    );
    #[cfg(target_os = "macos")]
    assert_eq!(
        metrics.interface_traffic_snapshot().interfaces,
        vec![(
            "lo0".into(),
            spike_transport::PhysicalTrafficSnapshot {
                sent_bytes: 8,
                received_bytes: 0
            },
        )]
    );
}

#[cfg(any(
    target_os = "android",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "linux",
    target_os = "macos",
    target_os = "netbsd",
    target_os = "openbsd",
))]
fn receive_ipv4_traffic_class(socket: &std::net::UdpSocket) -> u8 {
    use std::os::fd::AsRawFd;

    let mut payload = [0_u8; 64];
    let mut control = [0_usize; 8];
    let mut vector = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    // SAFETY: all pointers in `message` refer to live, writable local
    // buffers for the duration of the blocking recvmsg call.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut vector;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    #[cfg(all(
        any(target_os = "android", target_os = "linux"),
        not(target_env = "musl")
    ))]
    {
        message.msg_controllen = std::mem::size_of_val(&control);
    }
    #[cfg(any(
        target_env = "musl",
        not(any(target_os = "android", target_os = "linux"))
    ))]
    {
        message.msg_controllen = std::mem::size_of_val(&control).try_into().unwrap();
    }
    // SAFETY: the socket descriptor and msghdr remain valid for the call.
    let received = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut message, 0) };
    assert!(
        received > 0,
        "receive marked UDP packet: {}",
        io::Error::last_os_error()
    );
    // SAFETY: libc validates the recorded control length and each call is
    // bounded by the control buffer stored in `message`.
    let mut header = unsafe { libc::CMSG_FIRSTHDR(&message) };
    while !header.is_null() {
        // SAFETY: `header` came from the CMSG traversal helpers above.
        let matches = unsafe {
            (*header).cmsg_level == libc::IPPROTO_IP
                && matches!((*header).cmsg_type, libc::IP_TOS | libc::IP_RECVTOS)
        };
        if matches {
            // SAFETY: an IP_TOS control message contains at least one byte.
            return unsafe { *libc::CMSG_DATA(header).cast::<u8>() };
        }
        // SAFETY: same bounded traversal invariant as CMSG_FIRSTHDR.
        header = unsafe { libc::CMSG_NXTHDR(&message, header) };
    }
    panic!("received UDP packet without IP_TOS metadata");
}

#[test]
fn session_pool_stays_bounded_and_prefers_idle_entries() {
    let active = Arc::new(());
    let active_lease = Arc::clone(&active);
    let mut pool = HashMap::from([("active", active), ("idle", Arc::new(()))]);

    insert_bounded_session(&mut pool, "new", Arc::new(()), 2);

    assert_eq!(pool.len(), 2);
    assert!(pool.contains_key("active"));
    assert!(pool.contains_key("new"));
    assert!(!pool.contains_key("idle"));
    drop(active_lease);

    let first = Arc::new(());
    let second = Arc::new(());
    let _first_lease = Arc::clone(&first);
    let _second_lease = Arc::clone(&second);
    let third = Arc::new(());
    let _third_lease = Arc::clone(&third);
    let mut all_active = HashMap::from([("first", first), ("second", second), ("third", third)]);
    insert_bounded_session(&mut all_active, "new", Arc::new(()), 2);
    assert_eq!(all_active.len(), 2);
    assert!(all_active.contains_key("new"));
}

fn ipv4_checksum(packet: &[u8]) -> u16 {
    let mut sum = 0_u32;
    for chunk in packet[..20].as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod udp_name_cache_tests {
    use super::*;

    fn endpoint(port: u16) -> SocketAddr {
        SocketAddr::from(([203, 0, 113, 1], port))
    }

    #[test]
    fn name_cache_is_bounded_and_keeps_recently_used_destinations() {
        let mut cache = UdpNameCache::default();
        let now = Instant::now();
        for port in 0..MAX_UDP_NAME_ENTRIES as u16 {
            cache.record(endpoint(port), "probe.example.test", now);
        }
        let later = now + Duration::from_secs(1);
        assert!(cache.lookup(endpoint(0), later).is_some());
        cache.record(
            endpoint(MAX_UDP_NAME_ENTRIES as u16),
            "next.example.test",
            later,
        );
        assert_eq!(cache.entries.len(), MAX_UDP_NAME_ENTRIES);
        assert!(cache.lookup(endpoint(0), later).is_some());
        assert!(cache.lookup(endpoint(1), later).is_none());
        for port in 0..(MAX_UDP_NAME_ENTRIES as u16 + 64) {
            cache.record(endpoint(port), "churn.example.test", later);
            assert!(cache.entries.len() <= MAX_UDP_NAME_ENTRIES);
        }
    }

    #[test]
    fn idle_entries_expire_and_numeric_destinations_clear_old_names() {
        let mut cache = UdpNameCache::default();
        let now = Instant::now();
        cache.record(endpoint(1), "probe.example.test", now);
        assert!(cache.lookup(endpoint(1), now + UDP_NAME_IDLE_TTL).is_none());
        assert!(cache.entries.is_empty());
        cache.record(endpoint(1), "probe.example.test", now);
        cache.record(endpoint(1), "203.0.113.1", now);
        assert!(cache.lookup(endpoint(1), now).is_none());
    }
}

#[cfg(test)]
mod dns_deadline_tests {
    use super::*;

    #[tokio::test]
    async fn dns_exchange_preserves_success_and_errors() {
        assert_eq!(complete_dns_exchange(async { Ok(42) }).await.unwrap(), 42);
        let error: Result<()> = complete_dns_exchange(async { bail!("mock DNS error") }).await;
        assert!(error.unwrap_err().to_string().contains("mock DNS error"));
    }

    #[tokio::test]
    async fn dns_exchange_bounds_stalled_tcp_response_body() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            server.write_all(&32u16.to_be_bytes()).await.unwrap();
            std::future::pending::<()>().await;
        });
        let result = complete_dns_exchange(async {
            let len = client.read_u16().await?;
            let mut body = vec![0; usize::from(len)];
            client.read_exact(&mut body).await?;
            Ok(())
        })
        .await;
        assert!(result.unwrap_err().to_string().contains("timed out"));
        writer.abort();
        let _ = writer.await;
    }
}

#[path = "driver_tests.rs"]
mod driver_tests;
