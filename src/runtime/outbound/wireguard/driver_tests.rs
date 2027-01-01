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
        io::ErrorKind::PermissionDenied,
    ] {
        assert_eq!(
            classify_udp_error(&io::Error::new(kind, "transient")),
            UdpErrorAction::Transient,
            "{kind:?} must stay transient"
        );
    }
    #[cfg(unix)]
    for code in [libc::ENOBUFS, libc::ENOMEM, libc::EMSGSIZE, libc::EPERM] {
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

pub(super) enum MockDirectSocket {
    FailSend(io::ErrorKind),
    FailRecv(io::ErrorKind),
    Real(Arc<UdpSocket>),
    RefuseFirstReply {
        socket: Arc<UdpSocket>,
        pending: AtomicBool,
    },
    Scripted {
        socket: Arc<UdpSocket>,
        send_errors: Arc<Mutex<std::collections::VecDeque<Option<io::ErrorKind>>>>,
    },
}

impl DirectSocketSession for &MockDirectSocket {
    async fn send_packet(&self, packet: &[u8]) -> io::Result<usize> {
        match self {
            MockDirectSocket::FailSend(kind) => Err(io::Error::new(*kind, "mock send failure")),
            MockDirectSocket::FailRecv(_) => Ok(packet.len()),
            MockDirectSocket::Real(socket) | MockDirectSocket::RefuseFirstReply { socket, .. } => {
                socket.send(packet).await
            }
            MockDirectSocket::Scripted {
                socket,
                send_errors,
            } => {
                let next = send_errors.lock().unwrap().pop_front().flatten();
                if let Some(kind) = next {
                    return Err(io::Error::new(kind, "scripted send failure"));
                }
                socket.send(packet).await
            }
        }
    }

    async fn recv_packet(&self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            MockDirectSocket::FailSend(_) => std::future::pending().await,
            MockDirectSocket::FailRecv(kind) => Err(io::Error::new(*kind, "mock recv failure")),
            MockDirectSocket::RefuseFirstReply { socket, pending } => {
                let len = socket.recv(buffer).await?;
                if pending.swap(false, Ordering::Relaxed) {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "mock refusal",
                    ));
                }
                Ok(len)
            }
            MockDirectSocket::Real(socket) | MockDirectSocket::Scripted { socket, .. } => {
                socket.recv(buffer).await
            }
        }
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        match self {
            MockDirectSocket::Real(socket)
            | MockDirectSocket::RefuseFirstReply { socket, .. }
            | MockDirectSocket::Scripted { socket, .. } => socket.peer_addr().ok(),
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

pub(super) fn mock_direct_runtime() -> Arc<Mutex<WireGuardSessionRuntime>> {
    Arc::new(Mutex::new(WireGuardSessionRuntime {
        peers: vec![WireGuardPeerRuntime {
            transport: "direct".into(),
            transport_endpoint: None,
            handshake_started: None,
            last_handshake: None,
            error: None,
        }],
        error: None,
    }))
}

#[tokio::test]
async fn direct_peer_rebinds_on_addr_not_available_and_stops_when_budget_expires() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // 1. Recovery: first send fails with AddrNotAvailable -> rebind succeeds -> packet retried and reply received.
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let rebind_calls = Arc::new(AtomicUsize::new(0));
        let rebind_calls_clone = Arc::clone(&rebind_calls);
        let runtime = mock_direct_runtime();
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
            RebindPolicy {
                failure_budget: Duration::from_millis(200),
                base_backoff: Duration::from_millis(10),
                max_backoff: Duration::from_millis(40),
            },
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

        // 2. Time budget expiration: persistent AddrNotAvailable + failing rebinds emit PeerEvent::Error cleanly.
        let failed_rebinds = Arc::new(AtomicUsize::new(0));
        let failed_rebinds_clone = Arc::clone(&failed_rebinds);
        let runtime2 = mock_direct_runtime();
        let (_send2, outgoing2) = peer_channel(4);
        let (incoming2, mut received2) = peer_event_channel(4);
        let started = Instant::now();
        let worker2 = tokio::spawn(run_direct_peer_loop(
            PeerWorker {
                peer: 0,
                outgoing: outgoing2,
                incoming: incoming2,
                runtime: runtime2,
            },
            MockDirectSocket::FailRecv(io::ErrorKind::AddrNotAvailable),
            false,
            RebindPolicy {
                failure_budget: Duration::from_millis(120),
                base_backoff: Duration::from_millis(10),
                max_backoff: Duration::from_millis(30),
            },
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
            panic!("expected PeerEvent::Error after rebind budget expired");
        };
        assert!(reason.contains("rebind failed"), "{reason}");
        assert!(
            failed_rebinds.load(Ordering::SeqCst) >= 4,
            "expected multiple backed-off rebind attempts before budget expiry, got {}",
            failed_rebinds.load(Ordering::SeqCst)
        );
        assert!(
            started.elapsed() >= Duration::from_millis(100),
            "rebind budget exited too early: {:?}",
            started.elapsed()
        );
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

        // Inbound SYN-ACK with 1460 MSS must be clamped to 1240 before reaching smoltcp.
        // Send inbound first (FIFO after the handshake keepalive on `peer_event_tx`) so the
        // driver is guaranteed to have activated the responder session before outbound traffic.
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

        harness.driver.abort();
        let _ = harness.driver.await;
    })
    .await
    .unwrap();
}

#[test]
fn tcp_buffer_size_and_default_rebind_policy_match_expectations() {
    assert_eq!(
        derive_tcp_buffer_sizes(MIN_WIREGUARD_TCP_BUFFER_BUDGET_BYTES),
        (128 * 1024, 64 * 1024)
    );
    assert_eq!(
        derive_tcp_buffer_sizes(192 * 1024 * 1024),
        (192 * 1024, 96 * 1024)
    );
    assert_eq!(
        derive_tcp_buffer_sizes(MAX_WIREGUARD_TCP_BUFFER_BUDGET_BYTES),
        (256 * 1024, 128 * 1024)
    );
    assert_eq!(inbound::MAX_FORWARD_LISTENERS, 64);
    let compact_inbound = inbound::inbound_netstack_config(COMPACT_INBOUND_TCP_BUFFER_SIZE);
    assert_eq!(compact_inbound.tcp_buffer_size, 64 * 1024);
    assert_eq!(compact_inbound.tcp_listen_backlog, 16);
    let large_inbound = inbound::inbound_netstack_config(LARGE_INBOUND_TCP_BUFFER_SIZE);
    assert_eq!(large_inbound.tcp_buffer_size, 128 * 1024);
    assert_eq!(large_inbound.tcp_listen_backlog, 16);
    assert_eq!(
        tcp_socket_budget_permits(COMPACT_OUTBOUND_TCP_BUFFER_SIZE).unwrap(),
        256
    );
    assert_eq!(
        tcp_socket_budget_permits(COMPACT_INBOUND_TCP_BUFFER_SIZE).unwrap(),
        128
    );
    assert_eq!(
        tcp_socket_budget_permits(LARGE_OUTBOUND_TCP_BUFFER_SIZE).unwrap(),
        512
    );
    assert_eq!(
        tcp_socket_budget_permits(LARGE_INBOUND_TCP_BUFFER_SIZE).unwrap(),
        256
    );

    // Budget scales with effective RAM (RAM / 16 clamped to [32 MiB, 512 MiB], fallback 64 MiB).
    assert_eq!(
        derive_budget_bytes(Some(256 * 1024 * 1024)),
        32 * 1024 * 1024
    );
    assert_eq!(
        derive_budget_bytes(Some(512 * 1024 * 1024)),
        32 * 1024 * 1024
    );
    assert_eq!(
        derive_budget_bytes(Some(1024 * 1024 * 1024)),
        64 * 1024 * 1024
    );
    assert_eq!(
        derive_budget_bytes(Some(8 * 1024 * 1024 * 1024)),
        512 * 1024 * 1024
    );
    assert_eq!(
        derive_budget_bytes(Some(16 * 1024 * 1024 * 1024)),
        512 * 1024 * 1024
    );
    assert_eq!(derive_budget_bytes(None), 64 * 1024 * 1024);
    assert_eq!(
        parse_proc_meminfo_total_bytes("MemTotal:       16384256 kB\nMemFree: 1000 kB\n"),
        Some(16_384_256 * 1024)
    );
    let detected = detect_total_memory_bytes();
    if let Some(bytes) = detected {
        assert!(bytes > 0);
    }
    assert!(
        (MIN_WIREGUARD_TCP_BUFFER_BUDGET_BYTES..=MAX_WIREGUARD_TCP_BUFFER_BUDGET_BYTES)
            .contains(&derive_budget_bytes(detected))
    );

    let mut warn_limiter = BudgetWarnLimiter::default();
    let t0 = Instant::now();
    assert_eq!(warn_limiter.record(t0), Some(0));
    assert_eq!(warn_limiter.record(t0 + Duration::from_secs(1)), None);
    assert_eq!(warn_limiter.record(t0 + Duration::from_secs(59)), None);
    assert_eq!(warn_limiter.record(t0 + Duration::from_secs(60)), Some(2));
    assert_eq!(warn_limiter.record(t0 + Duration::from_secs(120)), Some(0));

    let policy = RebindPolicy::default();
    assert_eq!(policy.failure_budget, Duration::from_secs(30));
    assert_eq!(policy.base_backoff, Duration::from_millis(50));
    assert_eq!(policy.max_backoff, Duration::from_secs(2));
    assert_eq!(policy.backoff_delay(1), None);
    assert_eq!(policy.backoff_delay(2), Some(Duration::from_millis(50)));
    assert_eq!(policy.backoff_delay(3), Some(Duration::from_millis(100)));
    assert_eq!(policy.backoff_delay(4), Some(Duration::from_millis(200)));
    assert_eq!(policy.backoff_delay(5), Some(Duration::from_millis(400)));
    assert_eq!(policy.backoff_delay(6), Some(Duration::from_millis(800)));
    assert_eq!(policy.backoff_delay(7), Some(Duration::from_millis(1600)));
    assert_eq!(policy.backoff_delay(8), Some(Duration::from_secs(2)));
    assert_eq!(policy.backoff_delay(25), Some(Duration::from_secs(2)));
}

#[test]
fn split_inner_packet_uses_zero_copy_fast_path_within_mtu_and_fragments_oversized() {
    let v4_ids = AtomicU16::new(1);
    let v6_ids = AtomicU32::new(1);

    let exact_mtu = ipv4_udp_packet(0, &[0x2a; 1280 - 20]);
    assert_eq!(exact_mtu.len(), 1280);
    match split_inner_packet(&exact_mtu, 1280, &v4_ids, &v6_ids).unwrap() {
        PacketFragments::Single(slice) => {
            assert_eq!(slice.as_ptr(), exact_mtu.as_ptr());
            assert_eq!(slice.len(), exact_mtu.len());
        }
        PacketFragments::Multiple(_) => panic!("expected zero-copy fast path for packet <= MTU"),
    }

    let oversized = ipv4_udp_packet(0, &[0x3b; 1400]);
    match split_inner_packet(&oversized, 1280, &v4_ids, &v6_ids).unwrap() {
        PacketFragments::Multiple(fragments) => {
            assert!(fragments.len() >= 2);
            assert!(fragments.iter().all(|fragment| fragment.len() <= 1280));
        }
        PacketFragments::Single(_) => panic!("expected fragmentation for packet > MTU"),
    }
}

#[tokio::test]
async fn direct_peer_treats_permission_denied_as_transient_without_rebind() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        client.connect(server_addr).await.unwrap();

        let rebind_calls = Arc::new(AtomicUsize::new(0));
        let rebind_calls_clone = Arc::clone(&rebind_calls);
        let errors = Arc::new(Mutex::new(std::collections::VecDeque::from([
            Some(io::ErrorKind::PermissionDenied),
            Some(io::ErrorKind::PermissionDenied),
            None,
        ])));
        let runtime = mock_direct_runtime();
        let (send, outgoing) = peer_channel(8);
        let (incoming, mut received) = peer_event_channel(8);
        let worker = tokio::spawn(run_direct_peer_loop(
            PeerWorker {
                peer: 0,
                outgoing,
                incoming,
                runtime: Arc::clone(&runtime),
            },
            MockDirectSocket::Scripted {
                socket: Arc::new(client),
                send_errors: errors,
            },
            false,
            RebindPolicy {
                failure_budget: Duration::from_millis(100),
                base_backoff: Duration::from_millis(5),
                max_backoff: Duration::from_millis(20),
            },
            move || {
                let calls = Arc::clone(&rebind_calls_clone);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    bail!("permission denied must never trigger rebind")
                }
            },
            |_current| async { Ok(None) },
        ));

        send.try_send_packet(0, b"drop-eperm-1".to_vec()).unwrap();
        send.try_send_packet(0, b"drop-eperm-2".to_vec()).unwrap();
        send.try_send_packet(0, b"after-eperm".to_vec()).unwrap();

        let mut buf = [0u8; 64];
        let (len, peer_addr) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"after-eperm");
        server.send_to(b"eperm-ok", peer_addr).await.unwrap();
        let Some(PeerEvent::Packet {
            peer: 0, packet, ..
        }) = received.recv().await
        else {
            panic!("expected reply after transient PermissionDenied errors");
        };
        assert_eq!(packet, b"eperm-ok");
        assert_eq!(rebind_calls.load(Ordering::SeqCst), 0);

        drop(send);
        worker.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn direct_peer_recovers_after_more_than_five_rebind_failures_within_budget() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let rebind_calls = Arc::new(AtomicUsize::new(0));
        let rebind_calls_clone = Arc::clone(&rebind_calls);
        let runtime = mock_direct_runtime();
        let (send, outgoing) = peer_channel(4);
        let (incoming, mut received) = peer_event_channel(4);
        let worker = tokio::spawn(run_direct_peer_loop(
            PeerWorker {
                peer: 0,
                outgoing,
                incoming,
                runtime: Arc::clone(&runtime),
            },
            MockDirectSocket::FailSend(io::ErrorKind::NetworkUnreachable),
            false,
            RebindPolicy {
                failure_budget: Duration::from_millis(500),
                base_backoff: Duration::from_millis(5),
                max_backoff: Duration::from_millis(20),
            },
            move || {
                let calls = Arc::clone(&rebind_calls_clone);
                async move {
                    let attempt = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    if attempt <= 7 {
                        bail!("mock wifi roaming attempt {attempt}");
                    }
                    let fresh = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                    fresh.connect(server_addr).await?;
                    Ok(MockDirectSocket::Real(Arc::new(fresh)))
                }
            },
            |_current| async { Ok(None) },
        ));

        send.try_send_packet(0, b"\x04roam-recovered".to_vec())
            .unwrap();
        let mut buf = [0u8; 64];
        let (len, peer_addr) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"\x04roam-recovered");
        server.send_to(b"roam-reply", peer_addr).await.unwrap();
        let Some(PeerEvent::Packet {
            peer: 0, packet, ..
        }) = received.recv().await
        else {
            panic!("expected reply after recovering on 8th rebind attempt");
        };
        assert_eq!(packet, b"roam-reply");
        assert_eq!(rebind_calls.load(Ordering::SeqCst), 8);
        assert_eq!(runtime.lock().unwrap().peers[0].error, None);

        drop(send);
        worker.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn direct_peer_resets_budget_after_traffic_and_caps_broken_rebound_sockets() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // 1. Two separate failure waves whose combined duration exceeds a single budget
        //    both recover because healthy traffic between them resets the failure window.
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let rebind_calls = Arc::new(AtomicUsize::new(0));
        let rebind_calls_clone = Arc::clone(&rebind_calls);
        let runtime = mock_direct_runtime();
        let (send, outgoing) = peer_channel(8);
        let (incoming, mut received) = peer_event_channel(8);
        let worker = tokio::spawn(run_direct_peer_loop(
            PeerWorker {
                peer: 0,
                outgoing,
                incoming,
                runtime: Arc::clone(&runtime),
            },
            MockDirectSocket::FailSend(io::ErrorKind::AddrNotAvailable),
            false,
            RebindPolicy {
                failure_budget: Duration::from_millis(160),
                base_backoff: Duration::from_millis(10),
                max_backoff: Duration::from_millis(30),
            },
            move || {
                let calls = Arc::clone(&rebind_calls_clone);
                async move {
                    let attempt = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    if matches!(attempt, 1..=4 | 6..=9) {
                        bail!("mock temporary outage attempt {attempt}");
                    }
                    let fresh = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                    fresh.connect(server_addr).await?;
                    if attempt == 5 {
                        // Succeed once, then fail on the second send to trigger wave 2.
                        Ok(MockDirectSocket::Scripted {
                            socket: Arc::new(fresh),
                            send_errors: Arc::new(Mutex::new(std::collections::VecDeque::from([
                                None,
                                Some(io::ErrorKind::AddrNotAvailable),
                            ]))),
                        })
                    } else {
                        Ok(MockDirectSocket::Real(Arc::new(fresh)))
                    }
                }
            },
            |_current| async { Ok(None) },
        ));

        let mut buf = [0u8; 64];
        send.try_send_packet(0, b"wave-1".to_vec()).unwrap();
        let (len, peer_addr) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"wave-1");
        server.send_to(b"reply-1", peer_addr).await.unwrap();
        let Some(PeerEvent::Packet { packet, .. }) = received.recv().await else {
            panic!("expected reply for wave 1");
        };
        assert_eq!(packet, b"reply-1");

        send.try_send_packet(0, b"wave-2".to_vec()).unwrap();
        let (len, peer_addr) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"wave-2");
        server.send_to(b"reply-2", peer_addr).await.unwrap();
        let Some(PeerEvent::Packet { packet, .. }) = received.recv().await else {
            panic!("expected reply for wave 2 after budget reset");
        };
        assert_eq!(packet, b"reply-2");
        assert_eq!(rebind_calls.load(Ordering::SeqCst), 10);
        drop(send);
        worker.await.unwrap();

        // 2. If rebind() returns sockets that keep failing with AddrNotAvailable, the
        //    continuous failure window still expires cleanly instead of spinning forever.
        let broken_rebinds = Arc::new(AtomicUsize::new(0));
        let broken_rebinds_clone = Arc::clone(&broken_rebinds);
        let (_send2, outgoing2) = peer_channel(4);
        let (incoming2, mut received2) = peer_event_channel(4);
        let worker2 = tokio::spawn(run_direct_peer_loop(
            PeerWorker {
                peer: 0,
                outgoing: outgoing2,
                incoming: incoming2,
                runtime: mock_direct_runtime(),
            },
            MockDirectSocket::FailRecv(io::ErrorKind::AddrNotAvailable),
            false,
            RebindPolicy {
                failure_budget: Duration::from_millis(100),
                base_backoff: Duration::from_millis(10),
                max_backoff: Duration::from_millis(25),
            },
            move || {
                let calls = Arc::clone(&broken_rebinds_clone);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(MockDirectSocket::FailRecv(io::ErrorKind::AddrNotAvailable))
                }
            },
            |_current| async { Ok(None) },
        ));
        let Some(PeerEvent::Error { peer: 0, reason }) = received2.recv().await else {
            panic!("expected PeerEvent::Error when rebound sockets remain unusable");
        };
        assert!(reason.contains("rebind attempts"), "{reason}");
        assert!(broken_rebinds.load(Ordering::SeqCst) >= 3);
        worker2.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn driver_reuses_scratch_buffers_for_handshake_flush_and_data_packets() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let local_private = x25519::StaticSecret::from([25_u8; 32]);
        let local_public = x25519::PublicKey::from(&local_private);
        let peer_private = x25519::StaticSecret::from([26_u8; 32]);
        let peer_public = x25519::PublicKey::from(&peer_private);
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let source = profile(&format!(
            "private-key = {}\n\
             self-ip = 192.0.2.2\n\
             self-ip-v6 = 2001:db8::2\n\
             mtu = 1280\n\
             peer = (public-key = {}, allowed-ips = \"192.0.2.0/24, 2001:db8::/64\", endpoint = 203.0.113.26:51820)",
            b64(&local_private.to_bytes()),
            b64(peer_public.as_bytes()),
        ));
        let mut harness = spawn_driver_harness(
            config_from_profile(&source, "test").unwrap(),
            &local_private,
            16,
        );
        let mut peer = Tunn::new(peer_private, local_public, None, None, 28, None);

        // Queue an outbound IPv4 packet before any handshake completes so BoringTun buffers it
        // and flushes it via the `WriteToNetwork` chaining loop after the handshake response.
        let mut queued_v4 = ipv4_udp_packet(0x02, b"queued-before-handshake");
        queued_v4[12..16].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 2).octets());
        queued_v4[16..20].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 1).octets());
        let checksum = ipv4_header_checksum(&queued_v4[..20]);
        queued_v4[10..12].copy_from_slice(&checksum.to_be_bytes());
        harness.stack_pipe.tx.send_async(&queued_v4).await;

        let Some(PeerOutgoing::Packet(init)) = harness.peer_rxs[0].recv().await else {
            panic!("expected handshake initiation triggered by queued packet");
        };
        assert_eq!(init[0], 1);
        let mut scratch = vec![0_u8; 2048];
        let TunnResult::WriteToNetwork(resp) = peer.decapsulate(None, &init, &mut scratch) else {
            panic!("expected handshake response");
        };
        assert!(harness.peer_event_tx.try_send_packet(PeerPacketEvent {
            peer: 0,
            packet: resp.to_vec(),
            source: None,
        }));

        // Expect keepalive plus the flushed queued packet from the WriteToNetwork chain.
        let mut saw_queued = false;
        while !saw_queued {
            let Some(PeerOutgoing::Packet(enc)) = harness.peer_rxs[0].recv().await else {
                panic!("expected encrypted packet after handshake");
            };
            match peer.decapsulate(None, &enc, &mut scratch) {
                TunnResult::Done => {}
                TunnResult::WriteToTunnelV4(inner, _) => {
                    assert_eq!(&inner[20..], b"queued-before-handshake");
                    assert_eq!(inner[1] & 0b11, 0, "outbound ECN bits must be cleared");
                    saw_queued = true;
                }
                other => panic!("unexpected peer decapsulate result: {other:?}"),
            }
        }

        // Send multiple inbound IPv4 (with ECN bits) and IPv6 packets to exercise scratch reuse
        // and immediate loop break after WriteToTunnelV4 / WriteToTunnelV6.
        for round in 0..4u8 {
            let mut inbound_v4 = ipv4_udp_packet(0x03, &[0x40 + round; 64]);
            inbound_v4[12..16].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 1).octets());
            inbound_v4[16..20].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 2).octets());
            inbound_v4[10..12].fill(0);
            let sum = ipv4_header_checksum(&inbound_v4[..20]);
            inbound_v4[10..12].copy_from_slice(&sum.to_be_bytes());
            let TunnResult::WriteToNetwork(enc_v4) = peer.encapsulate(&inbound_v4, &mut scratch)
            else {
                panic!("expected encrypted inbound IPv4 packet");
            };
            assert!(harness.peer_event_tx.try_send_packet(PeerPacketEvent {
                peer: 0,
                packet: enc_v4.to_vec(),
                source: None,
            }));
            let delivered_v4 = harness.stack_pipe.rx.recv_async().await.unwrap();
            assert_eq!(delivered_v4[1] & 0b11, 0, "inbound IPv4 ECN must be cleared");
            assert_eq!(ipv4_header_checksum(&delivered_v4[..20]), 0);
            assert_eq!(&delivered_v4[20..], &[0x40 + round; 64]);

            let mut inbound_v6 = ipv6_udp_packet(&[0x80 + round; 64]);
            inbound_v6[1] |= 0x30; // Set IPv6 ECN bits
            inbound_v6[8..24]
                .copy_from_slice(&Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1).octets());
            inbound_v6[24..40]
                .copy_from_slice(&Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2).octets());
            let TunnResult::WriteToNetwork(enc_v6) = peer.encapsulate(&inbound_v6, &mut scratch)
            else {
                panic!("expected encrypted inbound IPv6 packet");
            };
            assert!(harness.peer_event_tx.try_send_packet(PeerPacketEvent {
                peer: 0,
                packet: enc_v6.to_vec(),
                source: None,
            }));
            let delivered_v6 = harness.stack_pipe.rx.recv_async().await.unwrap();
            assert_eq!(
                delivered_v6[1] & 0x30,
                0,
                "inbound IPv6 ECN must be cleared"
            );
            assert_eq!(&delivered_v6[40..], &[0x80 + round; 64]);
        }

        harness.driver.abort();
        let _ = harness.driver.await;
    })
    .await
    .unwrap();
}

#[derive(Default)]
struct RecordingVectoredState {
    writes: Vec<Vec<u8>>,
    vectored_calls: usize,
    flushed: bool,
    shutdown: bool,
}

struct RecordingVectoredWriter {
    state: Arc<Mutex<RecordingVectoredState>>,
}

impl RecordingVectoredWriter {
    fn new(state: Arc<Mutex<RecordingVectoredState>>) -> Self {
        Self { state }
    }
}

impl AsyncWrite for RecordingVectoredWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _context: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.state.lock().unwrap().writes.push(buffer.to_vec());
        Poll::Ready(Ok(buffer.len()))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        _context: &mut TaskContext<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut combined = Vec::new();
        for slice in buffers {
            combined.extend_from_slice(slice);
        }
        let len = combined.len();
        let mut state = self.state.lock().unwrap();
        state.vectored_calls += 1;
        state.writes.push(combined);
        Poll::Ready(Ok(len))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.state.lock().unwrap().flushed = true;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.state.lock().unwrap().shutdown = true;
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn budgeted_wireguard_tcp_stream_enforces_budget_forwards_io_and_releases_on_drop() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // 256 KiB outbound (1 compact outbound socket) + 256 KiB inbound (2 compact inbound sockets).
        let budget = WireGuardTcpBufferBudget::with_split_budgets(256 * 1024, 256 * 1024);
        assert_eq!(budget.outbound_available_permits(), 256);
        assert_eq!(budget.inbound_available_permits(), 256);

        let outbound_permit = budget.try_acquire_outbound().unwrap();
        assert_eq!(budget.outbound_available_permits(), 0);
        assert_eq!(budget.inbound_available_permits(), 256);

        let inbound_permit_1 = budget.try_acquire_inbound().unwrap();
        let inbound_permit_2 = budget.try_acquire_inbound().unwrap();
        assert_eq!(budget.inbound_available_permits(), 0);

        let outbound_err = budget.try_acquire_outbound().unwrap_err();
        assert!(
            format!("{outbound_err:#}")
                .contains("WireGuard active TCP stream buffer budget exhausted"),
            "{outbound_err:#}"
        );
        let inbound_err = budget.try_acquire_inbound().unwrap_err();
        assert!(
            format!("{inbound_err:#}")
                .contains("WireGuard active TCP stream buffer budget exhausted"),
            "{inbound_err:#}"
        );

        // Verify AsyncRead / AsyncWrite / vectored write / flush / shutdown forwarding
        // and immediate permit release when wrapped streams drop.
        let (client_half, mut peer_half) = tokio::io::duplex(256);
        let mut duplex_stream = BudgetedWireGuardTcpStream::new(client_half, outbound_permit);
        duplex_stream.write_all(b"ping-budget").await.unwrap();
        duplex_stream.flush().await.unwrap();
        let mut received = [0_u8; 11];
        peer_half.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"ping-budget");
        peer_half.write_all(b"pong-budget").await.unwrap();
        let mut reply = [0_u8; 11];
        duplex_stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong-budget");
        duplex_stream.shutdown().await.unwrap();

        let vectored_state = Arc::new(Mutex::new(RecordingVectoredState::default()));
        let mut vectored = BudgetedWireGuardTcpStream::new(
            RecordingVectoredWriter::new(Arc::clone(&vectored_state)),
            inbound_permit_1,
        );
        assert!(vectored.is_write_vectored());
        let slices = [io::IoSlice::new(b"hello "), io::IoSlice::new(b"wireguard")];
        let written =
            std::future::poll_fn(|cx| Pin::new(&mut vectored).poll_write_vectored(cx, &slices))
                .await
                .unwrap();
        assert_eq!(written, 15);
        vectored.flush().await.unwrap();
        vectored.shutdown().await.unwrap();
        {
            let recorded = vectored_state.lock().unwrap();
            assert_eq!(recorded.vectored_calls, 1);
            assert_eq!(recorded.writes, vec![b"hello wireguard".to_vec()]);
            assert!(recorded.flushed);
            assert!(recorded.shutdown);
        }

        // Dropping one inbound stream releases 128 KiB permits on the inbound pool only.
        drop(vectored);
        assert_eq!(budget.inbound_available_permits(), 128);
        assert_eq!(budget.outbound_available_permits(), 0);
        assert!(
            budget.try_acquire_outbound().is_err(),
            "freeing inbound reserve must not affect saturated outbound semaphore"
        );
        let inbound_permit_3 = budget.try_acquire_inbound().unwrap();
        assert_eq!(budget.inbound_available_permits(), 0);

        // Dropping the outbound stream releases 256 KiB permits on the outbound pool immediately.
        drop(duplex_stream);
        assert_eq!(budget.outbound_available_permits(), 256);
        let outbound_permit_2 = budget.try_acquire_outbound().unwrap();
        assert_eq!(budget.outbound_available_permits(), 0);

        drop(outbound_permit_2);
        drop(inbound_permit_2);
        drop(inbound_permit_3);
        assert_eq!(budget.outbound_available_permits(), 256);
        assert_eq!(budget.inbound_available_permits(), 256);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn wireguard_outbound_tcp_connect_waits_for_budget_slot_and_times_out_cleanly() {
    use smoltcp::wire::{Ipv4Packet, TcpControl, TcpPacket};

    tokio::time::timeout(Duration::from_secs(5), async {
        let server_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let endpoint = server_socket.local_addr().unwrap();
        let client_private = x25519::StaticSecret::from([27_u8; 32]);
        let client_public = x25519::PublicKey::from(&client_private);
        let server_private = x25519::StaticSecret::from([28_u8; 32]);
        let server_public = x25519::PublicKey::from(&server_private);
        let source = profile(&format!(
            "private-key = {}\n\
             self-ip = 192.0.2.2\n\
             peer = (public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = {endpoint})",
            base64::engine::general_purpose::STANDARD.encode(client_private.to_bytes()),
            base64::engine::general_purpose::STANDARD.encode(server_public.as_bytes()),
        ));
        let config = config_from_profile(&source, "test").unwrap();

        let syn_count = Arc::new(AtomicUsize::new(0));
        let peer_syns = Arc::clone(&syn_count);
        let peer = tokio::spawn(async move {
            let mut tunnel = Tunn::new(server_private, client_public, None, None, 92, None);
            let mut received = vec![0_u8; 2048];
            let mut output = vec![0_u8; 2048];
            let mut sealed = vec![0_u8; 2048];
            loop {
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
                            let ip = Ipv4Packet::new_checked(&*packet).unwrap();
                            if let Ok(tcp) = TcpPacket::new_checked(ip.payload())
                                && tcp.syn()
                                && !tcp.ack()
                            {
                                peer_syns.fetch_add(1, Ordering::AcqRel);
                                let from =
                                    std::net::SocketAddrV4::new(ip.dst_addr(), tcp.dst_port());
                                let to = std::net::SocketAddrV4::new(ip.src_addr(), tcp.src_port());
                                let syn_ack = tcp_segment(
                                    from,
                                    to,
                                    TcpControl::Syn,
                                    5_000,
                                    Some((tcp.seq_number().0 as u32).wrapping_add(1)),
                                );
                                if let TunnResult::WriteToNetwork(data) =
                                    tunnel.encapsulate(&syn_ack, &mut sealed)
                                {
                                    server_socket.send_to(data, client).await.unwrap();
                                }
                            }
                            break;
                        }
                        _ => break,
                    }
                }
            }
        });

        // 512 KiB outbound budget = room for exactly 2 compact outbound TCP sockets (256 KiB each),
        // with an independent 256 KiB inbound reserve.
        let budget = WireGuardTcpBufferBudget::with_split_budgets(
            2 * 2 * COMPACT_OUTBOUND_TCP_BUFFER_SIZE,
            2 * 2 * COMPACT_INBOUND_TCP_BUFFER_SIZE,
        );
        let transports =
            prepare_direct_transports(&config, None, RuntimeMetrics::new(), DialOptions::default())
                .await
                .unwrap();
        let session = WireGuardSession::start_with_tcp_budget(
            config,
            transports,
            EcnMode::Off,
            None,
            budget.clone(),
        )
        .await
        .unwrap();
        session.native_probe(Duration::from_secs(2)).await.unwrap();

        let stream_1 = session
            .connect("192.0.2.1", 8080, Duration::from_secs(2))
            .await
            .unwrap();
        let stream_2 = session
            .connect("192.0.2.1", 8081, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(budget.outbound_available_permits(), 0);
        assert_eq!(budget.inbound_available_permits(), 256);
        assert_eq!(session.active_tcp.load(Ordering::Acquire), 2);
        let syns_before = syn_count.load(Ordering::Acquire);

        // 1. When no active stream drops before the connect timeout, connect_ip blocks until
        //    the timeout expires, emits no SYN, and fails cleanly with a budget exhaustion error.
        let started = Instant::now();
        let error = session
            .connect_ip(
                "192.0.2.1:8082".parse().unwrap(),
                Duration::from_millis(120),
            )
            .await
            .err()
            .expect("saturated outbound TCP buffer budget must time out when no stream drops");
        assert!(
            started.elapsed() >= Duration::from_millis(90),
            "outbound connect_ip must wait for the connect timeout instead of failing immediately, took {:?}",
            started.elapsed()
        );
        assert!(
            format!("{error:#}").contains("WireGuard active TCP stream buffer budget exhausted"),
            "{error:#}"
        );
        assert_eq!(
            syn_count.load(Ordering::Acquire),
            syns_before,
            "exhausted budget must not emit a TCP SYN"
        );

        // Also verify `connect()` surfaces the budget exhaustion error cleanly at its deadline.
        let connect_error = session
            .connect("192.0.2.1", 8082, Duration::from_millis(80))
            .await
            .err()
            .expect("connect() must time out cleanly on saturated budget");
        assert!(
            format!("{connect_error:#}")
                .contains("WireGuard active TCP stream buffer budget exhausted"),
            "{connect_error:#}"
        );
        assert_eq!(syn_count.load(Ordering::Acquire), syns_before);

        // 2. When a waiting connect_ip blocks on a full budget and an active stream drops before
        //    the connect timeout, the waiting connect_ip succeeds immediately after the drop.
        let waiting_session = Arc::clone(&session);
        let waiter =
            waiting_session.connect_ip("192.0.2.1:8083".parse().unwrap(), Duration::from_secs(2));
        tokio::pin!(waiter);
        // The first poll queues the waiter on the budget semaphore.
        assert!(
            futures_util::poll!(waiter.as_mut()).is_pending(),
            "waiting connect_ip must remain blocked while all budget permits are held"
        );
        assert_eq!(
            syn_count.load(Ordering::Acquire),
            syns_before,
            "blocked connect_ip must not emit a TCP SYN before acquiring permits"
        );
        // Inbound reserve remains immediately acquirable even while outbound is queued.
        let inbound_probe = budget.try_acquire_inbound().unwrap();
        assert_eq!(budget.inbound_available_permits(), 128);
        drop(inbound_probe);

        let dropped_at = Instant::now();
        drop(stream_1);
        let stream_3 = waiter
            .await
            .expect("waiting connect_ip must succeed once an active stream drops");
        assert!(
            dropped_at.elapsed() < Duration::from_secs(1),
            "waiting connect_ip took too long after stream drop: {:?}",
            dropped_at.elapsed()
        );
        assert_eq!(budget.outbound_available_permits(), 0);
        assert_eq!(session.active_tcp.load(Ordering::Acquire), 2);
        assert_eq!(syn_count.load(Ordering::Acquire), syns_before + 1);

        drop(stream_2);
        drop(stream_3);
        assert_eq!(budget.outbound_available_permits(), 512);
        assert_eq!(budget.inbound_available_permits(), 256);
        assert_eq!(session.active_tcp.load(Ordering::Acquire), 0);
        peer.abort();
        drop(session);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn wireguard_inbound_tcp_accept_enforces_buffer_budget_and_releases_on_drop() {
    use smoltcp::wire::{Ipv4Packet, TcpControl, TcpPacket};

    tokio::time::timeout(Duration::from_secs(5), async {
        let server_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let endpoint = server_socket.local_addr().unwrap();
        let client_private = x25519::StaticSecret::from([29_u8; 32]);
        let client_public = x25519::PublicKey::from(&client_private);
        let server_private = x25519::StaticSecret::from([30_u8; 32]);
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
        let target: std::net::SocketAddrV4 = "192.0.2.2:8080".parse().unwrap();

        let (open_tx, mut open_rx) = mpsc::channel::<(u16, oneshot::Sender<bool>)>(8);
        let peer = tokio::spawn(async move {
            let mut tunnel = Tunn::new(server_private, client_public, None, None, 93, None);
            let mut received = vec![0_u8; 2048];
            let mut output = vec![0_u8; 2048];
            let mut sealed = vec![0_u8; 2048];
            let (length, client) = server_socket.recv_from(&mut received).await.unwrap();
            let TunnResult::WriteToNetwork(response) =
                tunnel.decapsulate(Some(client.ip()), &received[..length], &mut output)
            else {
                panic!("expected handshake response");
            };
            server_socket.send_to(response, client).await.unwrap();
            let (length, _) = server_socket.recv_from(&mut received).await.unwrap();
            let _ = tunnel.decapsulate(Some(client.ip()), &received[..length], &mut output);

            while let Some((src_port, expect_close_tx)) = open_rx.recv().await {
                let peer_src = std::net::SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), src_port);
                let syn = tcp_segment(peer_src, target, TcpControl::Syn, 1_000, None);
                let TunnResult::WriteToNetwork(data) = tunnel.encapsulate(&syn, &mut sealed) else {
                    panic!("expected encrypted SYN");
                };
                server_socket.send_to(data, client).await.unwrap();

                let syn_ack_seq = loop {
                    let (length, _) = server_socket.recv_from(&mut received).await.unwrap();
                    if let TunnResult::WriteToTunnelV4(packet, _) =
                        tunnel.decapsulate(Some(client.ip()), &received[..length], &mut output)
                    {
                        let ip = Ipv4Packet::new_checked(&*packet).unwrap();
                        if let Ok(tcp) = TcpPacket::new_checked(ip.payload())
                            && tcp.dst_port() == src_port
                            && tcp.syn()
                            && tcp.ack()
                        {
                            break tcp.seq_number().0 as u32;
                        }
                    }
                };
                let ack = tcp_segment(
                    peer_src,
                    target,
                    TcpControl::None,
                    1_001,
                    Some(syn_ack_seq.wrapping_add(1)),
                );
                let TunnResult::WriteToNetwork(data) = tunnel.encapsulate(&ack, &mut sealed) else {
                    panic!("expected encrypted ACK");
                };
                server_socket.send_to(data, client).await.unwrap();

                // Check whether the session immediately closes the accepted socket (budget exhausted).
                let closed = tokio::time::timeout(Duration::from_millis(200), async {
                    loop {
                        let (length, _) = server_socket.recv_from(&mut received).await.unwrap();
                        if let TunnResult::WriteToTunnelV4(packet, _) =
                            tunnel.decapsulate(Some(client.ip()), &received[..length], &mut output)
                        {
                            let ip = Ipv4Packet::new_checked(&*packet).unwrap();
                            if let Ok(tcp) = TcpPacket::new_checked(ip.payload())
                                && tcp.dst_port() == src_port
                                && (tcp.fin() || tcp.rst())
                            {
                                return true;
                            }
                        }
                    }
                })
                .await
                .unwrap_or(false);
                let _ = expect_close_tx.send(closed);
            }
        });

        let (attached, inbound_io) = oneshot::channel();
        let handler: Arc<dyn PeerInboundHandler> =
            Arc::new(CaptureInbound(Mutex::new(Some(attached))));
        let (_slot, slot) = tokio::sync::watch::channel(Some(handler));

        // 0 outbound + 256 KiB inbound reserve = room for exactly 2 compact inbound TCP sockets (128 KiB each).
        let budget = WireGuardTcpBufferBudget::with_split_budgets(
            0,
            2 * 2 * COMPACT_INBOUND_TCP_BUFFER_SIZE,
        );
        let transports =
            prepare_direct_transports(&config, None, RuntimeMetrics::new(), DialOptions::default())
                .await
                .unwrap();
        let session = WireGuardSession::start_with_tcp_budget(
            config,
            transports,
            EcnMode::Off,
            Some(slot),
            budget.clone(),
        )
        .await
        .unwrap();
        session.native_probe(Duration::from_secs(2)).await.unwrap();
        let mut io = inbound_io.await.unwrap();

        let dial_inbound = |src_port: u16| {
            let open_tx = open_tx.clone();
            async move {
                let (tx, rx) = oneshot::channel();
                open_tx.send((src_port, tx)).await.unwrap();
                rx.await.unwrap()
            }
        };

        assert!(!dial_inbound(40_001).await);
        let conn_1 = io.tcp.recv().await.unwrap();
        assert_eq!(conn_1.source, "192.0.2.1:40001".parse().unwrap());
        assert_eq!(budget.inbound_available_permits(), 128);

        assert!(!dial_inbound(40_002).await);
        let conn_2 = io.tcp.recv().await.unwrap();
        assert_eq!(conn_2.source, "192.0.2.1:40002".parse().unwrap());
        assert_eq!(budget.inbound_available_permits(), 0);

        // 3rd inbound connection exceeds the budget and must be dropped immediately without
        // forwarding to the peer handler.
        assert!(
            dial_inbound(40_003).await,
            "expected budget-exhausted inbound connection to be closed immediately"
        );
        assert!(
            io.tcp.try_recv().is_err(),
            "exhausted budget must not forward a 3rd inbound connection"
        );
        assert_eq!(budget.inbound_available_permits(), 0);

        // Dropping one accepted connection releases its 128 KiB permits immediately so the
        // listener accepts the next connection cleanly.
        drop(conn_1);
        assert_eq!(budget.inbound_available_permits(), 128);
        assert!(!dial_inbound(40_004).await);
        let conn_4 = io.tcp.recv().await.unwrap();
        assert_eq!(conn_4.source, "192.0.2.1:40004".parse().unwrap());
        assert_eq!(budget.inbound_available_permits(), 0);

        drop(conn_2);
        drop(conn_4);
        assert_eq!(budget.inbound_available_permits(), 256);
        drop(open_tx);
        peer.abort();
        drop(session);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn wireguard_connect_acquires_single_budget_permit_across_multi_address_fallback() {
    use smoltcp::wire::{Ipv4Packet, TcpControl, TcpPacket};

    tokio::time::timeout(Duration::from_secs(5), async {
        let server_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let endpoint = server_socket.local_addr().unwrap();
        let client_private = x25519::StaticSecret::from([31_u8; 32]);
        let client_public = x25519::PublicKey::from(&client_private);
        let server_private = x25519::StaticSecret::from([32_u8; 32]);
        let server_public = x25519::PublicKey::from(&server_private);
        let source = profile(&format!(
            "private-key = {}\n\
             self-ip = 192.0.2.2\n\
             peer = (public-key = {}, allowed-ips = 192.0.2.0/24, endpoint = {endpoint})",
            base64::engine::general_purpose::STANDARD.encode(client_private.to_bytes()),
            base64::engine::general_purpose::STANDARD.encode(server_public.as_bytes()),
        ));
        let config = config_from_profile(&source, "test").unwrap();

        let (first_syn_tx, first_syn_rx) = oneshot::channel::<()>();
        let (release_rst_tx, release_rst_rx) = oneshot::channel::<()>();
        let peer = tokio::spawn(async move {
            let mut tunnel = Tunn::new(server_private, client_public, None, None, 94, None);
            let mut received = vec![0_u8; 2048];
            let mut output = vec![0_u8; 2048];
            let mut sealed = vec![0_u8; 2048];
            let mut first_syn_tx = Some(first_syn_tx);
            let mut release_rst_rx = Some(release_rst_rx);
            loop {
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
                            let ip = Ipv4Packet::new_checked(&*packet).unwrap();
                            if let Ok(tcp) = TcpPacket::new_checked(ip.payload())
                                && tcp.syn()
                                && !tcp.ack()
                            {
                                let dst = ip.dst_addr();
                                let from = std::net::SocketAddrV4::new(dst, tcp.dst_port());
                                let to = std::net::SocketAddrV4::new(ip.src_addr(), tcp.src_port());
                                let ack_num = (tcp.seq_number().0 as u32).wrapping_add(1);
                                let reply = if dst == Ipv4Addr::new(192, 0, 2, 10)
                                    || dst == Ipv4Addr::new(192, 0, 2, 12)
                                {
                                    if let Some(tx) = first_syn_tx.take() {
                                        let _ = tx.send(());
                                    }
                                    if let Some(rx) = release_rst_rx.take() {
                                        let _ = rx.await;
                                    }
                                    tcp_segment(from, to, TcpControl::Rst, 0, Some(ack_num))
                                } else {
                                    tcp_segment(from, to, TcpControl::Syn, 6_000, Some(ack_num))
                                };
                                if let TunnResult::WriteToNetwork(data) =
                                    tunnel.encapsulate(&reply, &mut sealed)
                                {
                                    server_socket.send_to(data, client).await.unwrap();
                                }
                            }
                            break;
                        }
                        _ => break,
                    }
                }
            }
        });

        // Room for exactly 1 compact outbound TCP socket (256 KiB).
        let budget = WireGuardTcpBufferBudget::with_split_budgets(
            2 * COMPACT_OUTBOUND_TCP_BUFFER_SIZE,
            2 * COMPACT_INBOUND_TCP_BUFFER_SIZE,
        );
        let transports =
            prepare_direct_transports(&config, None, RuntimeMetrics::new(), DialOptions::default())
                .await
                .unwrap();
        let session = WireGuardSession::start_with_tcp_budget(
            config,
            transports,
            EcnMode::Off,
            None,
            budget.clone(),
        )
        .await
        .unwrap();
        session.native_probe(Duration::from_secs(2)).await.unwrap();
        {
            let mut cache = session.dns_cache.write().await;
            cache.insert(
                "fallback.example.test".into(),
                DnsCacheEntry {
                    addresses: vec![
                        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)),
                    ],
                    expires: Instant::now() + Duration::from_secs(60),
                },
            );
            cache.insert(
                "all-fail.example.test".into(),
                DnsCacheEntry {
                    addresses: vec![
                        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12)),
                    ],
                    expires: Instant::now() + Duration::from_secs(60),
                },
            );
        }

        // Caller A acquires the sole permit before attempting candidate 1 (192.0.2.10).
        let session_a = Arc::clone(&session);
        let caller_a = tokio::spawn(async move {
            session_a
                .connect("fallback.example.test", 8080, Duration::from_secs(2))
                .await
        });
        first_syn_rx.await.unwrap();
        assert_eq!(budget.outbound_available_permits(), 0);

        // Queue Caller B on the saturated outbound semaphore before candidate 1 fails with RST.
        let session_b = Arc::clone(&session);
        let caller_b =
            session_b.connect_ip("192.0.2.11:9090".parse().unwrap(), Duration::from_secs(2));
        tokio::pin!(caller_b);
        // The first poll queues Caller B on the budget semaphore.
        assert!(futures_util::poll!(caller_b.as_mut()).is_pending());

        // Candidate 1 fails with RST -> Caller A falls back to candidate 2 (192.0.2.11) keeping
        // the same permit without losing its FIFO slot to Caller B.
        let _ = release_rst_tx.send(());
        let stream_a = caller_a
            .await
            .unwrap()
            .expect("multi-address fallback must succeed without re-queuing its permit");
        assert!(futures_util::poll!(caller_b.as_mut()).is_pending());
        assert_eq!(budget.outbound_available_permits(), 0);

        // Dropping Caller A's stream unblocks Caller B.
        drop(stream_a);
        let stream_b = caller_b
            .await
            .expect("queued caller must proceed once Caller A drops its stream");
        drop(stream_b);
        assert_eq!(budget.outbound_available_permits(), 256);

        // When every candidate fails, the single acquired permit releases automatically.
        let err = session
            .connect("all-fail.example.test", 8080, Duration::from_secs(2))
            .await
            .err()
            .expect("all-RST candidates must fail");
        assert!(format!("{err:#}").contains("192.0.2.12:8080"), "{err:#}");
        assert_eq!(budget.outbound_available_permits(), 256);

        peer.abort();
        drop(session);
    })
    .await
    .unwrap();
}
