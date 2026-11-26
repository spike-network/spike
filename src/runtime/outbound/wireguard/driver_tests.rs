use super::*;

fn tcp_syn_ipv4_with_mss(
    source: std::net::SocketAddrV4,
    destination: std::net::SocketAddrV4,
    ack: Option<u32>,
    mss: u16,
    leading_nop: bool,
) -> Vec<u8> {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, TcpPacket};

    let options: Vec<u8> = if leading_nop {
        vec![
            1, // NOP (places MSS value at odd offset 23 in TCP header)
            2,
            4,
            (mss >> 8) as u8,
            mss as u8,
            1,
            1,
            0, // pad to 8 bytes
        ]
    } else {
        vec![2, 4, (mss >> 8) as u8, mss as u8]
    };
    let tcp_len = 20 + options.len();
    let ip = Ipv4Repr {
        src_addr: *source.ip(),
        dst_addr: *destination.ip(),
        next_header: IpProtocol::Tcp,
        payload_len: tcp_len,
        hop_limit: 64,
    };
    let checksums = ChecksumCapabilities::default();
    let mut packet = vec![0u8; 20 + tcp_len];
    ip.emit(&mut Ipv4Packet::new_unchecked(&mut packet), &checksums);
    {
        let tcp = &mut packet[20..];
        tcp[0..2].copy_from_slice(&source.port().to_be_bytes());
        tcp[2..4].copy_from_slice(&destination.port().to_be_bytes());
        tcp[4..8].copy_from_slice(&1_000u32.to_be_bytes());
        if let Some(ack_num) = ack {
            tcp[8..12].copy_from_slice(&ack_num.to_be_bytes());
        }
        tcp[12] = ((tcp_len / 4) as u8) << 4;
        tcp[13] = if ack.is_some() { 0x12 } else { 0x02 };
        tcp[14..16].copy_from_slice(&64_240u16.to_be_bytes());
        tcp[20..].copy_from_slice(&options);
        let mut tcp_pkt = TcpPacket::new_unchecked(tcp);
        tcp_pkt.fill_checksum(
            &IpAddress::Ipv4(*source.ip()),
            &IpAddress::Ipv4(*destination.ip()),
        );
    }
    packet
}

fn tcp_syn_ipv6_with_mss(
    source: std::net::SocketAddrV6,
    destination: std::net::SocketAddrV6,
    ack: Option<u32>,
    mss: u16,
    with_dest_options: bool,
) -> Vec<u8> {
    use smoltcp::wire::{IpAddress, TcpPacket};

    let options = [2u8, 4, (mss >> 8) as u8, mss as u8];
    let ext_len = if with_dest_options { 8 } else { 0 };
    let tcp_len = 20 + options.len();
    let payload_len = ext_len + tcp_len;
    let mut packet = vec![0u8; 40 + payload_len];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    packet[6] = if with_dest_options { 60 } else { 6 };
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.ip().octets());
    packet[24..40].copy_from_slice(&destination.ip().octets());
    if with_dest_options {
        // Destination Options (next=TCP, hdr_ext_len=0 -> 8 bytes, PadN 4).
        packet[40] = 6;
        packet[41] = 0;
        packet[42] = 1;
        packet[43] = 4;
    }
    let tcp_offset = 40 + ext_len;
    {
        let tcp = &mut packet[tcp_offset..];
        tcp[0..2].copy_from_slice(&source.port().to_be_bytes());
        tcp[2..4].copy_from_slice(&destination.port().to_be_bytes());
        tcp[4..8].copy_from_slice(&2_000u32.to_be_bytes());
        if let Some(ack_num) = ack {
            tcp[8..12].copy_from_slice(&ack_num.to_be_bytes());
        }
        tcp[12] = ((tcp_len / 4) as u8) << 4;
        tcp[13] = if ack.is_some() { 0x12 } else { 0x02 };
        tcp[14..16].copy_from_slice(&64_240u16.to_be_bytes());
        tcp[20..].copy_from_slice(&options);
        let mut tcp_pkt = TcpPacket::new_unchecked(tcp);
        tcp_pkt.fill_checksum(
            &IpAddress::Ipv6(*source.ip()),
            &IpAddress::Ipv6(*destination.ip()),
        );
    }
    packet
}

#[test]
fn clamp_tcp_mss_updates_ipv4_and_ipv6_syn_and_preserves_valid_checksums() {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{IpAddress, TcpPacket, TcpRepr};

    let checksums = ChecksumCapabilities::default();
    let v4_src: std::net::SocketAddrV4 = "192.0.2.2:50000".parse().unwrap();
    let v4_dst: std::net::SocketAddrV4 = "198.51.100.1:443".parse().unwrap();

    // IPv4 SYN with even-aligned MSS option: 1460 -> 1240 at MTU 1280.
    let mut syn4 = tcp_syn_ipv4_with_mss(v4_src, v4_dst, None, 1460, false);
    assert!(clamp_tcp_mss(&mut syn4, 1280));
    let parsed = TcpPacket::new_checked(&syn4[20..]).unwrap();
    let repr = TcpRepr::parse(
        &parsed,
        &IpAddress::Ipv4(*v4_src.ip()),
        &IpAddress::Ipv4(*v4_dst.ip()),
        &checksums,
    )
    .unwrap();
    assert_eq!(repr.max_seg_size, Some(1240));
    assert!(parsed.verify_checksum(
        &IpAddress::Ipv4(*v4_src.ip()),
        &IpAddress::Ipv4(*v4_dst.ip())
    ));

    // IPv4 SYN-ACK with odd-aligned MSS option (preceded by NOP): 1460 -> 1240.
    let mut syn_ack4 = tcp_syn_ipv4_with_mss(v4_dst, v4_src, Some(1_001), 1460, true);
    assert!(clamp_tcp_mss(&mut syn_ack4, 1280));
    let parsed = TcpPacket::new_checked(&syn_ack4[20..]).unwrap();
    let repr = TcpRepr::parse(
        &parsed,
        &IpAddress::Ipv4(*v4_dst.ip()),
        &IpAddress::Ipv4(*v4_src.ip()),
        &checksums,
    )
    .unwrap();
    assert_eq!(repr.max_seg_size, Some(1240));
    assert!(parsed.verify_checksum(
        &IpAddress::Ipv4(*v4_dst.ip()),
        &IpAddress::Ipv4(*v4_src.ip())
    ));

    // Smaller MSS is left untouched.
    let mut small4 = tcp_syn_ipv4_with_mss(v4_src, v4_dst, None, 1000, false);
    let small4_orig = small4.clone();
    assert!(!clamp_tcp_mss(&mut small4, 1280));
    assert_eq!(small4, small4_orig);

    // Non-SYN (ACK only) packet is left untouched even if header contains MSS option bytes.
    let mut ack4 = tcp_syn_ipv4_with_mss(v4_src, v4_dst, Some(1_001), 1460, false);
    ack4[20 + 13] = 0x10; // ACK without SYN
    let ack4_orig = ack4.clone();
    assert!(!clamp_tcp_mss(&mut ack4, 1280));
    assert_eq!(ack4, ack4_orig);

    // IPv6 SYN (40B header): 1440 -> 1220 at MTU 1280.
    let v6_src: std::net::SocketAddrV6 = "[2001:db8::2]:50001".parse().unwrap();
    let v6_dst: std::net::SocketAddrV6 = "[2001:db8::1]:443".parse().unwrap();
    let mut syn6 = tcp_syn_ipv6_with_mss(v6_src, v6_dst, None, 1440, false);
    assert!(clamp_tcp_mss(&mut syn6, 1280));
    let parsed = TcpPacket::new_checked(&syn6[40..]).unwrap();
    let repr = TcpRepr::parse(
        &parsed,
        &IpAddress::Ipv6(*v6_src.ip()),
        &IpAddress::Ipv6(*v6_dst.ip()),
        &checksums,
    )
    .unwrap();
    assert_eq!(repr.max_seg_size, Some(1220));
    assert!(parsed.verify_checksum(
        &IpAddress::Ipv6(*v6_src.ip()),
        &IpAddress::Ipv6(*v6_dst.ip())
    ));

    // IPv6 SYN-ACK with 8B Destination Options extension header: 1440 -> 1212 at MTU 1280.
    let mut syn_ack6 = tcp_syn_ipv6_with_mss(v6_dst, v6_src, Some(2_001), 1440, true);
    assert!(clamp_tcp_mss(&mut syn_ack6, 1280));
    let parsed = TcpPacket::new_checked(&syn_ack6[48..]).unwrap();
    let repr = TcpRepr::parse(
        &parsed,
        &IpAddress::Ipv6(*v6_dst.ip()),
        &IpAddress::Ipv6(*v6_src.ip()),
        &checksums,
    )
    .unwrap();
    assert_eq!(repr.max_seg_size, Some(1212));
    assert!(parsed.verify_checksum(
        &IpAddress::Ipv6(*v6_dst.ip()),
        &IpAddress::Ipv6(*v6_src.ip())
    ));

    // Smaller IPv6 MSS is untouched.
    let mut small6 = tcp_syn_ipv6_with_mss(v6_src, v6_dst, None, 1000, false);
    let small6_orig = small6.clone();
    assert!(!clamp_tcp_mss(&mut small6, 1280));
    assert_eq!(small6, small6_orig);
}

#[tokio::test]
async fn oversized_ipv4_and_ipv6_udp_round_trip_through_netstack_and_driver_fragmentation() {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, UdpPacket, UdpRepr,
    };

    tokio::time::timeout(Duration::from_secs(5), async {
        let server_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let endpoint = server_socket.local_addr().unwrap();
        let client_private = x25519::StaticSecret::from([21_u8; 32]);
        let client_public = x25519::PublicKey::from(&client_private);
        let server_private = x25519::StaticSecret::from([22_u8; 32]);
        let server_public = x25519::PublicKey::from(&server_private);
        let source = profile(&format!(
            "private-key = {}\n\
             self-ip = 192.0.2.2\n\
             self-ip-v6 = 2001:db8::2\n\
             mtu = 1280\n\
             peer = (public-key = {}, allowed-ips = \"192.0.2.0/24, 2001:db8::/64\", endpoint = {endpoint})",
            base64::engine::general_purpose::STANDARD.encode(client_private.to_bytes()),
            base64::engine::general_purpose::STANDARD.encode(server_public.as_bytes()),
        ));
        let config = config_from_profile(&source, "test").unwrap();
        let v4_payload: Vec<u8> = (0..1450).map(|i| (i % 251) as u8).collect();
        let v6_payload: Vec<u8> = (0..1400).map(|i| ((i * 7 + 3) % 251) as u8).collect();
        let expected_v4 = v4_payload.clone();
        let expected_v6 = v6_payload.clone();

        let peer = tokio::spawn(async move {
            let mut tunnel = Tunn::new(server_private, client_public, None, None, 91, None);
            let mut received = vec![0_u8; 4096];
            let mut output = vec![0_u8; 4096];
            type FragEntry<A> = (Vec<(usize, Vec<u8>)>, Option<usize>, A, A);
            let mut v4_frags: HashMap<u16, FragEntry<[u8; 4]>> = HashMap::new();
            let mut v6_frags: HashMap<u32, FragEntry<[u8; 16]>> = HashMap::new();
            let mut saw_v4 = false;
            let mut saw_v6 = false;
            let mut v4_frag_count = 0usize;
            let mut v6_frag_count = 0usize;
            let checksums = ChecksumCapabilities::default();

            while !(saw_v4 && saw_v6) {
                let (length, client) = server_socket.recv_from(&mut received).await.unwrap();
                let mut input = &received[..length];
                loop {
                    let result = tunnel.decapsulate(Some(client.ip()), input, &mut output);
                    input = &[];
                    match result {
                        TunnResult::Done => break,
                        TunnResult::WriteToNetwork(data) => {
                            server_socket.send_to(data, client).await.unwrap();
                        }
                        TunnResult::WriteToTunnelV4(packet, _) => {
                            assert!(
                                packet.len() <= 1280,
                                "IPv4 fragment exceeded tunnel MTU: {}",
                                packet.len()
                            );
                            let ihl = usize::from(packet[0] & 0x0f) * 4;
                            let id = u16::from_be_bytes([packet[4], packet[5]]);
                            let flags_off = u16::from_be_bytes([packet[6], packet[7]]);
                            let mf = (flags_off & 0x2000) != 0;
                            let offset = usize::from(flags_off & 0x1fff) * 8;
                            let src: [u8; 4] = packet[12..16].try_into().unwrap();
                            let dst: [u8; 4] = packet[16..20].try_into().unwrap();
                            let chunk = packet[ihl..].to_vec();
                            let entry = v4_frags
                                .entry(id)
                                .or_insert_with(|| (Vec::new(), None, src, dst));
                            let end = offset + chunk.len();
                            entry.0.push((offset, chunk));
                            if !mf {
                                entry.1 = Some(end);
                            }
                            if let Some(total_payload) = entry.1 {
                                let received_len: usize =
                                    entry.0.iter().map(|(_, data)| data.len()).sum();
                                if received_len == total_payload {
                                    v4_frag_count = entry.0.len();
                                    let mut reassembled = vec![0u8; total_payload];
                                    for (off, data) in &entry.0 {
                                        reassembled[*off..*off + data.len()]
                                            .copy_from_slice(data);
                                    }
                                    let udp = UdpPacket::new_checked(&reassembled).unwrap();
                                    assert_eq!(udp.payload(), expected_v4.as_slice());
                                    let reply_udp = UdpRepr {
                                        src_port: udp.dst_port(),
                                        dst_port: udp.src_port(),
                                    };
                                    let reply_ip = Ipv4Repr {
                                        src_addr: Ipv4Addr::from(dst),
                                        dst_addr: Ipv4Addr::from(src),
                                        next_header: IpProtocol::Udp,
                                        payload_len: reply_udp.header_len() + udp.payload().len(),
                                        hop_limit: 64,
                                    };
                                    let mut reply =
                                        vec![0u8; reply_ip.buffer_len() + reply_ip.payload_len];
                                    reply_ip.emit(
                                        &mut Ipv4Packet::new_unchecked(&mut reply),
                                        &checksums,
                                    );
                                    reply_udp.emit(
                                        &mut UdpPacket::new_unchecked(
                                            &mut reply[reply_ip.buffer_len()..],
                                        ),
                                        &IpAddress::Ipv4(Ipv4Addr::from(dst)),
                                        &IpAddress::Ipv4(Ipv4Addr::from(src)),
                                        udp.payload().len(),
                                        |buf| buf.copy_from_slice(udp.payload()),
                                        &checksums,
                                    );
                                    let mut sealed = vec![0u8; 4096];
                                    if let TunnResult::WriteToNetwork(enc) =
                                        tunnel.encapsulate(&reply, &mut sealed)
                                    {
                                        server_socket.send_to(enc, client).await.unwrap();
                                    }
                                    saw_v4 = true;
                                }
                            }
                            break;
                        }
                        TunnResult::WriteToTunnelV6(packet, _) => {
                            assert!(
                                packet.len() <= 1280,
                                "IPv6 fragment exceeded tunnel MTU: {}",
                                packet.len()
                            );
                            assert_eq!(packet[6], 44, "expected IPv6 Fragment header");
                            assert_eq!(packet[40], 17, "expected fragmented UDP");
                            let flags_off = u16::from_be_bytes([packet[42], packet[43]]);
                            let mf = (flags_off & 0x0001) != 0;
                            let offset = usize::from(flags_off >> 3) * 8;
                            let id = u32::from_be_bytes(packet[44..48].try_into().unwrap());
                            let src: [u8; 16] = packet[8..24].try_into().unwrap();
                            let dst: [u8; 16] = packet[24..40].try_into().unwrap();
                            let chunk = packet[48..].to_vec();
                            let entry = v6_frags
                                .entry(id)
                                .or_insert_with(|| (Vec::new(), None, src, dst));
                            let end = offset + chunk.len();
                            entry.0.push((offset, chunk));
                            if !mf {
                                entry.1 = Some(end);
                            }
                            if let Some(total_payload) = entry.1 {
                                let received_len: usize =
                                    entry.0.iter().map(|(_, data)| data.len()).sum();
                                if received_len == total_payload {
                                    v6_frag_count = entry.0.len();
                                    let mut reassembled = vec![0u8; total_payload];
                                    for (off, data) in &entry.0 {
                                        reassembled[*off..*off + data.len()]
                                            .copy_from_slice(data);
                                    }
                                    let udp = UdpPacket::new_checked(&reassembled).unwrap();
                                    assert_eq!(udp.payload(), expected_v6.as_slice());
                                    let reply_udp = UdpRepr {
                                        src_port: udp.dst_port(),
                                        dst_port: udp.src_port(),
                                    };
                                    let reply_ip = Ipv6Repr {
                                        src_addr: Ipv6Addr::from(dst),
                                        dst_addr: Ipv6Addr::from(src),
                                        next_header: IpProtocol::Udp,
                                        payload_len: reply_udp.header_len() + udp.payload().len(),
                                        hop_limit: 64,
                                    };
                                    let mut reply =
                                        vec![0u8; reply_ip.buffer_len() + reply_ip.payload_len];
                                    reply_ip.emit(&mut Ipv6Packet::new_unchecked(&mut reply));
                                    reply_udp.emit(
                                        &mut UdpPacket::new_unchecked(
                                            &mut reply[reply_ip.buffer_len()..],
                                        ),
                                        &IpAddress::Ipv6(Ipv6Addr::from(dst)),
                                        &IpAddress::Ipv6(Ipv6Addr::from(src)),
                                        udp.payload().len(),
                                        |buf| buf.copy_from_slice(udp.payload()),
                                        &checksums,
                                    );
                                    let mut sealed = vec![0u8; 4096];
                                    if let TunnResult::WriteToNetwork(enc) =
                                        tunnel.encapsulate(&reply, &mut sealed)
                                    {
                                        server_socket.send_to(enc, client).await.unwrap();
                                    }
                                    saw_v6 = true;
                                }
                            }
                            break;
                        }
                        TunnResult::Err(error) => panic!("unexpected peer decrypt error: {error:?}"),
                    }
                }
            }
            (v4_frag_count, v6_frag_count)
        });

        let transports = prepare_direct_transports(
            &config,
            None,
            RuntimeMetrics::new(),
            DialOptions::default(),
        )
        .await
        .unwrap();
        let session = WireGuardSession::start(config, transports, EcnMode::Off, None)
            .await
            .unwrap();
        session.native_probe(Duration::from_secs(2)).await.unwrap();

        let mut udp = session.open_udp().await.unwrap();
        udp.send("192.0.2.1", 5353, &v4_payload).await.unwrap();
        udp.send("2001:db8::1", 5353, &v6_payload).await.unwrap();

        let mut got_v4 = false;
        let mut got_v6 = false;
        for _ in 0..2 {
            let (host, port, payload) = udp.recv().await.unwrap();
            assert_eq!(port, 5353);
            if host == "192.0.2.1" {
                assert_eq!(payload, v4_payload);
                got_v4 = true;
            } else if host == "2001:db8::1" {
                assert_eq!(payload, v6_payload);
                got_v6 = true;
            } else {
                panic!("unexpected UDP reply host `{host}`");
            }
        }
        assert!(got_v4 && got_v6);
        let (v4_frag_count, v6_frag_count) = peer.await.unwrap();
        assert!(v4_frag_count >= 2, "expected fragmented IPv4 UDP");
        assert!(v6_frag_count >= 2, "expected fragmented IPv6 UDP");
        drop(udp);
        drop(session);
    })
    .await
    .unwrap();
}

#[test]
fn udp_error_classification_separates_transient_rebind_and_fatal() {
    for kind in [
        io::ErrorKind::ConnectionRefused,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::WouldBlock,
        io::ErrorKind::Interrupted,
        io::ErrorKind::TimedOut,
        io::ErrorKind::OutOfMemory,
    ] {
        assert_eq!(
            classify_udp_error(&io::Error::new(kind, "transient")),
            UdpErrorAction::Transient,
            "{kind:?} must stay transient"
        );
    }
    #[cfg(unix)]
    for code in [libc::ENOBUFS, libc::ENOMEM, libc::EMSGSIZE] {
        assert_eq!(
            classify_udp_error(&io::Error::from_raw_os_error(code)),
            UdpErrorAction::Transient,
            "errno {code} must stay transient"
        );
    }
    #[cfg(windows)]
    for code in [10040, 10055] {
        assert_eq!(
            classify_udp_error(&io::Error::from_raw_os_error(code)),
            UdpErrorAction::Transient,
            "WSA error {code} must stay transient"
        );
    }

    for kind in [
        io::ErrorKind::AddrNotAvailable,
        io::ErrorKind::NetworkDown,
        io::ErrorKind::NetworkUnreachable,
        io::ErrorKind::HostUnreachable,
        io::ErrorKind::ConnectionAborted,
        io::ErrorKind::PermissionDenied,
    ] {
        assert_eq!(
            classify_udp_error(&io::Error::new(kind, "network changed")),
            UdpErrorAction::Rebind,
            "{kind:?} must trigger socket rebind"
        );
    }
    #[cfg(unix)]
    assert_eq!(
        classify_udp_error(&io::Error::from_raw_os_error(libc::EHOSTDOWN)),
        UdpErrorAction::Rebind
    );
    #[cfg(windows)]
    assert_eq!(
        classify_udp_error(&io::Error::from_raw_os_error(10064)),
        UdpErrorAction::Rebind
    );

    for kind in [
        io::ErrorKind::InvalidInput,
        io::ErrorKind::BrokenPipe,
        io::ErrorKind::Other,
    ] {
        assert_eq!(
            classify_udp_error(&io::Error::new(kind, "fatal")),
            UdpErrorAction::Fatal,
            "{kind:?} must remain fatal"
        );
    }
}

enum MockDirectSocket {
    FailSend(io::ErrorKind),
    FailRecv(io::ErrorKind),
    Real(Arc<UdpSocket>),
}

impl DirectSocketSession for &MockDirectSocket {
    async fn send_packet(&self, packet: &[u8]) -> io::Result<usize> {
        match self {
            MockDirectSocket::FailSend(kind) => Err(io::Error::new(*kind, "mock send failure")),
            MockDirectSocket::FailRecv(_) => Ok(packet.len()),
            MockDirectSocket::Real(socket) => socket.send(packet).await,
        }
    }

    async fn recv_packet(&self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            MockDirectSocket::FailSend(_) => std::future::pending().await,
            MockDirectSocket::FailRecv(kind) => Err(io::Error::new(*kind, "mock recv failure")),
            MockDirectSocket::Real(socket) => socket.recv(buffer).await,
        }
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        match self {
            MockDirectSocket::Real(socket) => socket.peer_addr().ok(),
            MockDirectSocket::FailSend(_) | MockDirectSocket::FailRecv(_) => None,
        }
    }
}

impl DirectSocketOwner for MockDirectSocket {
    type Session<'a> = &'a MockDirectSocket;

    fn session(&self) -> Self::Session<'_> {
        self
    }
}

#[tokio::test]
async fn direct_peer_rebinds_on_addr_not_available_and_caps_consecutive_failures() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // 1. Recovery: first send fails with AddrNotAvailable -> rebind succeeds -> packet retried and reply received.
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let rebind_calls = Arc::new(AtomicUsize::new(0));
        let rebind_calls_clone = Arc::clone(&rebind_calls);
        let runtime = Arc::new(Mutex::new(WireGuardSessionRuntime {
            peers: vec![WireGuardPeerRuntime {
                transport: "direct".into(),
                transport_endpoint: None,
                handshake_started: None,
                last_handshake: None,
                error: None,
            }],
            error: None,
        }));
        let (send, outgoing) = peer_channel(4);
        let (incoming, mut received) = peer_event_channel(4);
        let worker = tokio::spawn(run_direct_peer_loop(
            PeerWorker {
                peer: 0,
                outgoing,
                incoming,
                runtime: Arc::clone(&runtime),
            },
            MockDirectSocket::FailSend(io::ErrorKind::AddrNotAvailable),
            false,
            move || {
                let calls = Arc::clone(&rebind_calls_clone);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let fresh = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                    fresh.connect(server_addr).await?;
                    Ok(MockDirectSocket::Real(Arc::new(fresh)))
                }
            },
            |_current| async { Ok(None) },
        ));

        send.try_send_packet(0, b"\x04recovered".to_vec()).unwrap();
        let mut buf = [0u8; 64];
        let (len, peer_addr) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"\x04recovered");
        server.send_to(b"reply-ok", peer_addr).await.unwrap();
        let Some(PeerEvent::Packet {
            peer: 0, packet, ..
        }) = received.recv().await
        else {
            panic!("expected reply packet after rebind recovery");
        };
        assert_eq!(packet, b"reply-ok");
        assert_eq!(rebind_calls.load(Ordering::SeqCst), 1);
        {
            let status = runtime.lock().unwrap();
            assert_eq!(
                status.peers[0].transport_endpoint.as_deref(),
                Some(server_addr.to_string().as_str())
            );
            assert_eq!(status.peers[0].error, None);
        }
        drop(send);
        worker.await.unwrap();

        // 2. Cap: persistent AddrNotAvailable + failing rebinds emit PeerEvent::Error cleanly.
        let failed_rebinds = Arc::new(AtomicUsize::new(0));
        let failed_rebinds_clone = Arc::clone(&failed_rebinds);
        let runtime2 = Arc::new(Mutex::new(WireGuardSessionRuntime {
            peers: vec![WireGuardPeerRuntime {
                transport: "direct".into(),
                transport_endpoint: None,
                handshake_started: None,
                last_handshake: None,
                error: None,
            }],
            error: None,
        }));
        let (_send2, outgoing2) = peer_channel(4);
        let (incoming2, mut received2) = peer_event_channel(4);
        let worker2 = tokio::spawn(run_direct_peer_loop(
            PeerWorker {
                peer: 0,
                outgoing: outgoing2,
                incoming: incoming2,
                runtime: runtime2,
            },
            MockDirectSocket::FailRecv(io::ErrorKind::AddrNotAvailable),
            false,
            move || {
                let calls = Arc::clone(&failed_rebinds_clone);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    bail!("mock interface unavailable")
                }
            },
            |_current| async { Ok(None) },
        ));
        let Some(PeerEvent::Error { peer: 0, reason }) = received2.recv().await else {
            panic!("expected PeerEvent::Error after consecutive rebind failures");
        };
        assert!(reason.contains("rebind failed"), "{reason}");
        assert_eq!(failed_rebinds.load(Ordering::SeqCst), 5);
        worker2.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn driver_clamps_tcp_mss_in_both_outbound_and_inbound_directions() {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{IpAddress, TcpPacket, TcpRepr};

    tokio::time::timeout(Duration::from_secs(5), async {
        let checksums = ChecksumCapabilities::default();
        let local_private = x25519::StaticSecret::from([23_u8; 32]);
        let local_public = x25519::PublicKey::from(&local_private);
        let peer_private = x25519::StaticSecret::from([24_u8; 32]);
        let peer_public = x25519::PublicKey::from(&peer_private);
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let source = profile(&format!(
            "private-key = {}\n\
             self-ip = 192.0.2.2\n\
             mtu = 1280\n\
             peer = (public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = 203.0.113.24:51820)",
            b64(&local_private.to_bytes()),
            b64(peer_public.as_bytes()),
        ));
        let mut harness = spawn_driver_harness(
            config_from_profile(&source, "test").unwrap(),
            &local_private,
            8,
        );
        let mut peer = Tunn::new(peer_private, local_public, None, None, 26, None);
        complete_test_handshake(
            0,
            &mut peer,
            &harness.peer_event_tx,
            &mut harness.peer_rxs[0],
        )
        .await;

        let local_ep: std::net::SocketAddrV4 = "192.0.2.2:50123".parse().unwrap();
        let peer_ep: std::net::SocketAddrV4 = "192.0.2.1:443".parse().unwrap();

        // Outbound SYN with netstack-sized MSS (65495) must be clamped to 1240 before encryption.
        let outbound_syn = tcp_syn_ipv4_with_mss(local_ep, peer_ep, None, 65_495, false);
        harness.stack_pipe.tx.send_async(&outbound_syn).await;
        let decrypted_outbound = loop {
            let Some(PeerOutgoing::Packet(encrypted)) = harness.peer_rxs[0].recv().await else {
                panic!("expected encrypted outbound SYN");
            };
            let mut out = vec![0_u8; 2048];
            if let TunnResult::WriteToTunnelV4(inner, _) =
                peer.decapsulate(None, &encrypted, &mut out)
            {
                break inner.to_vec();
            }
        };
        let out_tcp = TcpPacket::new_checked(&decrypted_outbound[20..]).unwrap();
        let out_repr = TcpRepr::parse(
            &out_tcp,
            &IpAddress::Ipv4(*local_ep.ip()),
            &IpAddress::Ipv4(*peer_ep.ip()),
            &checksums,
        )
        .unwrap();
        assert_eq!(out_repr.max_seg_size, Some(1240));
        assert!(out_tcp.verify_checksum(
            &IpAddress::Ipv4(*local_ep.ip()),
            &IpAddress::Ipv4(*peer_ep.ip()),
        ));

        // Inbound SYN-ACK with 1460 MSS must be clamped to 1240 before reaching smoltcp.
        let inbound_syn_ack = tcp_syn_ipv4_with_mss(peer_ep, local_ep, Some(1_001), 1460, false);
        let mut sealed = vec![0_u8; 2048];
        let TunnResult::WriteToNetwork(encrypted_in) =
            peer.encapsulate(&inbound_syn_ack, &mut sealed)
        else {
            panic!("expected encrypted inbound SYN-ACK");
        };
        assert!(harness.peer_event_tx.try_send_packet(PeerPacketEvent {
            peer: 0,
            packet: encrypted_in.to_vec(),
            source: None,
        }));
        let delivered = harness.stack_pipe.rx.recv_async().await.unwrap();
        let in_tcp = TcpPacket::new_checked(&delivered[20..]).unwrap();
        let in_repr = TcpRepr::parse(
            &in_tcp,
            &IpAddress::Ipv4(*peer_ep.ip()),
            &IpAddress::Ipv4(*local_ep.ip()),
            &checksums,
        )
        .unwrap();
        assert_eq!(in_repr.max_seg_size, Some(1240));
        assert!(in_tcp.verify_checksum(
            &IpAddress::Ipv4(*peer_ep.ip()),
            &IpAddress::Ipv4(*local_ep.ip()),
        ));

        harness.driver.abort();
        let _ = harness.driver.await;
    })
    .await
    .unwrap();
}
