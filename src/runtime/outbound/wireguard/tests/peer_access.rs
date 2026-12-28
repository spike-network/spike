use super::*;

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
    let local = endpoint.local_addr().unwrap();
    let session = WireGuardSession::start(config, transports, EcnMode::Off, Some(slot))
        .await
        .unwrap();

    let loopback = listen_loopback(local);
    let client_socket = UdpSocket::bind((loopback, 0)).await.unwrap();
    let client_address = client_socket.local_addr().unwrap();
    let server = (loopback, local.port());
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
    // The reset arrives long before the connect timeout would.
    let error = tokio::time::timeout(
        Duration::from_secs(3),
        session.connect("192.0.2.1", 19_080, Duration::from_secs(10)),
    )
    .await
    .expect("a refusal must not wait for the connect timeout")
    .err()
    .expect("a refused port must fail");
    peer.abort();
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
