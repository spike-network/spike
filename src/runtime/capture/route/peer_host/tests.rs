use super::*;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{Icmpv4Message, Icmpv4Packet, Icmpv6Message, Icmpv6Packet, Ipv4Repr, Ipv6Repr};

fn addresses(v6: bool) -> (IpAddr, IpAddr, IpAddr) {
    if v6 {
        (
            "2001:db8::2".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            "2001:db8:1::1".parse().unwrap(),
        )
    } else {
        (
            "192.0.2.2".parse().unwrap(),
            "192.0.2.1".parse().unwrap(),
            "198.51.100.1".parse().unwrap(),
        )
    }
}

fn packet(protocol: u8, source: SocketAddr, destination: SocketAddr, payload: usize) -> Vec<u8> {
    let ip_len = if source.is_ipv4() { 20 } else { 40 };
    let transport_len = if protocol == 6 { 20 } else { 8 };
    let mut packet = vec![0; ip_len + transport_len + payload];
    match (source.ip(), destination.ip()) {
        (IpAddr::V4(src_addr), IpAddr::V4(dst_addr)) => Ipv4Repr {
            src_addr,
            dst_addr,
            next_header: IpProtocol::from(protocol),
            payload_len: transport_len + payload,
            hop_limit: 64,
        }
        .emit(
            &mut Ipv4Packet::new_unchecked(&mut packet[..]),
            &ChecksumCapabilities::default(),
        ),
        (IpAddr::V6(src_addr), IpAddr::V6(dst_addr)) => Ipv6Repr {
            src_addr,
            dst_addr,
            next_header: IpProtocol::from(protocol),
            payload_len: transport_len + payload,
            hop_limit: 64,
        }
        .emit(&mut Ipv6Packet::new_unchecked(&mut packet[..])),
        _ => unreachable!(),
    }
    if protocol == 6 {
        let mut tcp = TcpPacket::new_unchecked(&mut packet[ip_len..]);
        tcp.set_src_port(source.port());
        tcp.set_dst_port(destination.port());
        tcp.set_header_len(20);
        tcp.set_syn(true);
        tcp.fill_checksum(&source.ip().into(), &destination.ip().into());
    } else {
        let mut udp = UdpPacket::new_unchecked(&mut packet[ip_len..]);
        udp.set_src_port(source.port());
        udp.set_dst_port(destination.port());
        udp.set_len((8 + payload) as u16);
        udp.fill_checksum(&source.ip().into(), &destination.ip().into());
    }
    packet
}

fn request(protocol: u8, v6: bool, port: u16, payload: usize) -> Vec<u8> {
    let (peer, tunnel, _) = addresses(v6);
    packet(
        protocol,
        SocketAddr::new(peer, 40000),
        SocketAddr::new(tunnel, port),
        payload,
    )
}

#[test]
fn only_screen_sharing_to_this_tunnel_is_a_candidate() {
    for v6 in [false, true] {
        let (_, tunnel, _) = addresses(v6);
        for (protocol, port, expected) in [
            (6, 5900, true),
            (6, 5901, false),
            (17, 5900, true),
            (17, 5909, true),
            (17, 5910, false),
        ] {
            let packet = request(protocol, v6, port, 0);
            assert_eq!(
                candidate(&packet, &[tunnel], &PassthroughPorts::default()).is_some(),
                expected
            );
            assert!(candidate(&packet, &[], &PassthroughPorts::default()).is_none());
        }
        let mut broken = request(6, v6, 5900, 1);
        *broken.last_mut().unwrap() = 1;
        assert!(candidate(&broken, &[tunnel], &PassthroughPorts::default()).is_none());
    }
}

#[test]
fn decisions_are_looked_up_once_and_pinned_including_negative_results() {
    use std::cell::Cell;
    for passthrough in [false, true] {
        let (_, tunnel, host) = addresses(false);
        let bridge = Arc::new(HostPassthrough::default());
        let (sink, _output) = TunPacketSink::for_test(1500);
        let registration = bridge.register("mock-tun".into(), sink.clone());
        let (replies, _) = TunPacketSink::for_test(1420);
        let bytes = request(6, false, 5900, 0);
        let info = candidate(&bytes, &[tunnel], &PassthroughPorts::default()).unwrap();
        let active = bridge.active().unwrap();
        let calls = Cell::new(0);
        let start = Instant::now();
        for seconds in [0, 2, 60, 600] {
            let result = bridge.forward_decide(
                PacketRef {
                    bytes: &bytes,
                    header: info,
                },
                &active,
                &PassthroughPorts::default(),
                || {
                    calls.set(calls.get() + 1);
                    // A changed lookup result must never change an established flow.
                    Some(if seconds == 0 {
                        passthrough.then_some(host)
                    } else {
                        (!passthrough).then_some(host)
                    })
                },
                &replies,
                start + Duration::from_secs(seconds),
                Duration::from_secs(60),
            );
            assert_eq!(result, passthrough);
        }
        assert_eq!(calls.get(), 1);
        let replacement = bridge.register("mock-next".into(), sink);
        assert!(bridge.state.lock().unwrap().flows.is_empty());
        assert!(!bridge.has_replies.load(Ordering::Acquire));
        drop(registration);
        assert!(bridge.active().is_some());
        let next = bridge.active().unwrap();
        assert_eq!(
            bridge.forward_decide(
                PacketRef {
                    bytes: &bytes,
                    header: info
                },
                &next,
                &PassthroughPorts::default(),
                || {
                    calls.set(calls.get() + 1);
                    Some((!passthrough).then_some(host))
                },
                &replies,
                start,
                Duration::from_secs(60)
            ),
            !passthrough
        );
        assert_eq!(calls.get(), 2);
        drop(replacement);
    }
}

#[test]
fn empty_reverse_table_never_parses_a_packet() {
    let bridge = HostPassthrough::default();
    // Holding the lock also proves the empty fast path does not acquire it.
    let _lock = bridge.state.lock().unwrap();
    assert!(!bridge.reply_with(&[], Instant::now(), || panic!(
        "empty table parsed a packet"
    )));
}

#[test]
fn reverse_lookup_precedes_checksum_validation_but_hits_are_validated() {
    let (peer, tunnel, host) = addresses(false);
    let bridge = Arc::new(HostPassthrough::default());
    let (sink, _) = TunPacketSink::for_test(1500);
    let _registration = bridge.register("mock-tun".into(), sink);
    let (replies, mut returned) = TunPacketSink::for_test(1420);
    let bytes = request(6, false, 5900, 0);
    assert!(bridge.forward_ready(
        PacketRef {
            bytes: &bytes,
            header: candidate(&bytes, &[tunnel], &PassthroughPorts::default()).unwrap()
        },
        &bridge.active().unwrap(),
        Some(host),
        &replies,
        Instant::now(),
        Duration::from_secs(60)
    ));
    let mut reply = packet(
        6,
        SocketAddr::new(host, 5900),
        SocketAddr::new(peer, 40000),
        1,
    );
    *reply.last_mut().unwrap() ^= 1;
    assert!(parse_header(&reply, false).is_some());
    assert!(header(&reply).is_none());
    assert!(!bridge.reply(&reply, Instant::now()));
    assert!(returned.try_recv().is_err());
}

#[test]
fn double_translation_preserves_peer_addresses_ports_and_valid_checksums() {
    for v6 in [false, true] {
        let (peer, tunnel, host) = addresses(v6);
        for protocol in [6, 17] {
            let bridge = Arc::new(HostPassthrough::default());
            let (sink, mut injected) = TunPacketSink::for_test(1500);
            let registration = bridge.register("mock-tun".into(), sink);
            let active = bridge.active().unwrap();
            assert_eq!(active.interface, "mock-tun");
            let (replies, mut encrypted) = TunPacketSink::for_test(1420);
            let request = request(protocol, v6, 5900, 5);
            let info = candidate(&request, &[tunnel], &PassthroughPorts::default()).unwrap();
            let now = Instant::now();
            assert!(bridge.forward_ready(
                PacketRef {
                    bytes: &request,
                    header: info
                },
                &active,
                Some(host),
                &replies,
                now,
                Duration::from_secs(60)
            ));
            let translated = injected.try_recv().unwrap();
            let translated = header(&translated).expect("valid IP and transport checksums");
            assert_eq!(translated.key.source, SocketAddr::new(peer, 40000));
            assert_eq!(translated.key.destination, SocketAddr::new(host, 5900));
            assert_eq!(
                bridge.state.lock().unwrap().flows[&info.key].idle,
                if protocol == 6 {
                    TCP_IDLE
                } else {
                    Duration::from_secs(60)
                }
            );

            let reply = packet(
                protocol,
                SocketAddr::new(host, 5900),
                SocketAddr::new(peer, 40000),
                7,
            );
            assert!(bridge.reply(&reply, now));
            let returned = encrypted.try_recv().unwrap();
            let returned = header(&returned).unwrap();
            assert_eq!(returned.key.source, SocketAddr::new(tunnel, 5900));
            assert_eq!(returned.key.destination, SocketAddr::new(peer, 40000));
            drop(registration);
            assert!(bridge.active().is_none());
            assert!(!bridge.reply(&reply, now));
            assert!(bridge.state.lock().unwrap().flows.is_empty());
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn no_runtime_tun_never_attempts_host_injection() {
    let bridge = HostPassthrough::default();
    let (_, tunnel, _) = addresses(false);
    let (replies, mut output) = TunPacketSink::for_test(1420);
    assert!(!bridge.forward(
        &request(6, false, 5900, 0),
        &[tunnel],
        &PassthroughPorts::default(),
        &replies,
        Duration::from_secs(60)
    ));
    assert!(output.try_recv().is_err());
}

#[test]
fn network_refresh_retains_live_flows_until_their_path_is_no_longer_valid() {
    let (_, tunnel, host) = addresses(false);
    let bridge = Arc::new(HostPassthrough::default());
    let (sink, _) = TunPacketSink::for_test(1500);
    let _registration = bridge.register("mock-tun".into(), sink);
    let active = bridge.active().unwrap();
    let (replies, _) = TunPacketSink::for_test(1420);
    let bytes = request(6, false, 5900, 0);
    let info = candidate(&bytes, &[tunnel], &PassthroughPorts::default()).unwrap();
    let now = Instant::now();
    assert!(bridge.forward_ready(
        PacketRef {
            bytes: &bytes,
            header: info
        },
        &active,
        Some(host),
        &replies,
        now,
        Duration::from_secs(60)
    ));
    bridge.invalidate();
    assert!(bridge.forward_ready(
        PacketRef {
            bytes: &bytes,
            header: info
        },
        &active,
        None,
        &replies,
        now + Duration::from_secs(2),
        Duration::from_secs(60)
    ));
    {
        let mut state = bridge.state.lock().unwrap();
        HostPassthrough::retain_valid_flows(&mut state, |_, address, _| address == host);
        assert_eq!(state.reverse.len(), 1);
        HostPassthrough::retain_valid_flows(&mut state, |_, address, _| {
            address == "198.51.100.2".parse::<IpAddr>().unwrap()
        });
        assert!(state.flows.is_empty());
        assert!(state.reverse.is_empty());
    }
}

#[test]
fn unavailable_context_is_not_pinned_and_unknown_tcp_requires_syn_without_ack() {
    let (_, _tunnel, host) = addresses(false);
    let bridge = Arc::new(HostPassthrough::default());
    let (sink, _) = TunPacketSink::for_test(1500);
    let _registration = bridge.register("mock-tun".into(), sink);
    let active = bridge.active().unwrap();
    let (replies, _) = TunPacketSink::for_test(1420);
    for protocol in [6, 17] {
        let mut bytes = request(protocol, false, 5900, 0);
        let info = header(&bytes).unwrap();
        assert!(!bridge.forward_decide(
            PacketRef {
                bytes: &bytes,
                header: info
            },
            &active,
            &PassthroughPorts::default(),
            || None,
            &replies,
            Instant::now(),
            Duration::from_secs(60)
        ));
        assert!(bridge.state.lock().unwrap().flows.is_empty());
        if protocol == 6 {
            for (syn, ack) in [(false, true), (true, true), (false, false)] {
                let mut tcp = TcpPacket::new_unchecked(&mut bytes[info.offset..]);
                tcp.set_syn(syn);
                tcp.set_ack(ack);
                tcp.fill_checksum(
                    &info.key.source.ip().into(),
                    &info.key.destination.ip().into(),
                );
                assert!(!bridge.forward_decide(
                    PacketRef {
                        bytes: &bytes,
                        header: header(&bytes).unwrap()
                    },
                    &active,
                    &PassthroughPorts::default(),
                    || panic!("midstream lookup"),
                    &replies,
                    Instant::now(),
                    Duration::from_secs(60)
                ));
                assert!(bridge.state.lock().unwrap().flows.is_empty());
            }
            bytes = request(6, false, 5900, 0);
        }
        assert!(bridge.forward_ready(
            PacketRef {
                bytes: &bytes,
                header: header(&bytes).unwrap()
            },
            &active,
            Some(host),
            &replies,
            Instant::now(),
            Duration::from_secs(60)
        ));
        bridge.state.lock().unwrap().flows.clear();
        bridge.state.lock().unwrap().reverse.clear();
    }
}

#[cfg(target_os = "macos")]
#[tokio::test(start_paused = true)]
async fn snapshot_capture_is_event_driven_and_requests_are_coalesced() {
    use std::sync::atomic::AtomicUsize;
    let bridge = Arc::new(HostPassthrough::default());
    let (sink, _) = TunPacketSink::for_test(1500);
    let registration = bridge.register("mock-tun".into(), sink);
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    bridge.start_context_worker_with(move |_| {
        counted.fetch_add(1, Ordering::SeqCst);
        Some(macos::Snapshot::empty_for_test())
    });
    bridge.start_context_worker_with(|_| panic!("a second worker must not start"));
    async fn ready(bridge: &HostPassthrough) {
        while bridge.state.lock().unwrap().context.is_none() {
            tokio::task::yield_now().await;
        }
    }
    ready(&bridge).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_secs(60)).await;
    tokio::task::yield_now().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    bridge.invalidate();
    bridge.invalidate();
    ready(&bridge).await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let (sink, _) = TunPacketSink::for_test(1500);
    let replacement = bridge.register("mock-next".into(), sink);
    ready(&bridge).await;
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    drop(registration);
    assert!(bridge.active().is_some());
    drop(replacement);
}

#[test]
fn missing_tun_host_route_or_stale_registration_keeps_the_relay_path() {
    let (_, tunnel, host) = addresses(false);
    let bridge = Arc::new(HostPassthrough::default());
    let request = request(17, false, 5900, 0);
    let info = candidate(&request, &[tunnel], &PassthroughPorts::default()).unwrap();
    assert!(bridge.active().is_none());
    let (sink, mut injected) = TunPacketSink::for_test(1500);
    let first = bridge.register("mock-old".into(), sink);
    let active = bridge.active().unwrap();
    let (replies, mut returned) = TunPacketSink::for_test(1420);
    let now = Instant::now();
    assert!(!bridge.forward_ready(
        PacketRef {
            bytes: &request,
            header: info
        },
        &active,
        None,
        &replies,
        now,
        Duration::from_secs(60)
    ));
    assert!(!bridge.forward_ready(
        PacketRef {
            bytes: &request,
            header: info
        },
        &active,
        Some("2001:db8::1".parse().unwrap()),
        &replies,
        now,
        Duration::from_secs(60)
    ));
    let (sink, _) = TunPacketSink::for_test(1500);
    let second = bridge.register("mock-new".into(), sink);
    assert!(!bridge.forward_ready(
        PacketRef {
            bytes: &request,
            header: info
        },
        &active,
        Some(host),
        &replies,
        now,
        Duration::from_secs(60)
    ));
    drop(first);
    assert_eq!(bridge.active().unwrap().interface, "mock-new");
    assert!(injected.try_recv().is_err());
    assert!(returned.try_recv().is_err());
    drop(second);
}

#[test]
fn flow_table_is_bounded_idle_expired_and_does_not_steal_another_session() {
    let (peer, tunnel, host) = addresses(false);
    let bridge = Arc::new(HostPassthrough::default());
    let (sink, mut injected) = TunPacketSink::for_test(1500);
    let _registration = bridge.register("mock-tun".into(), sink);
    let active = bridge.active().unwrap();
    let (replies, _) = TunPacketSink::for_test(1420);
    let (other, _) = TunPacketSink::for_test(1420);
    let now = Instant::now();
    for port in 10000..10000 + MAX_FLOWS as u16 {
        let bytes = packet(
            17,
            SocketAddr::new(peer, port),
            SocketAddr::new(tunnel, 5900),
            1,
        );
        assert!(bridge.forward_ready(
            PacketRef {
                bytes: &bytes,
                header: header(&bytes).unwrap()
            },
            &active,
            Some(host),
            &replies,
            now,
            Duration::from_secs(5)
        ));
        injected.try_recv().unwrap();
    }
    let first = packet(
        17,
        SocketAddr::new(peer, 10000),
        SocketAddr::new(tunnel, 5900),
        1,
    );
    assert!(!bridge.forward_ready(
        PacketRef {
            bytes: &first,
            header: header(&first).unwrap()
        },
        &active,
        Some(host),
        &other,
        now,
        Duration::from_secs(5)
    ));
    let bytes = request(17, false, 5900, 1);
    let info = header(&bytes).unwrap();
    assert!(!bridge.forward_ready(
        PacketRef {
            bytes: &bytes,
            header: info
        },
        &active,
        Some(host),
        &replies,
        now,
        Duration::from_secs(5)
    ));
    assert_eq!(bridge.state.lock().unwrap().flows.len(), MAX_FLOWS);
    assert!(bridge.forward_ready(
        PacketRef {
            bytes: &bytes,
            header: info
        },
        &active,
        Some(host),
        &replies,
        now + Duration::from_secs(5),
        Duration::from_secs(5)
    ));
    assert_eq!(bridge.state.lock().unwrap().flows.len(), 1);
    let reply = packet(
        17,
        SocketAddr::new(host, 5900),
        SocketAddr::new(peer, 40000),
        1,
    );
    assert!(!bridge.reply(&reply, now + Duration::from_secs(10)));
    assert!(bridge.state.lock().unwrap().flows.is_empty());
}

#[test]
fn oversize_df_and_ipv6_packets_return_valid_mtu_errors_in_both_directions() {
    for v6 in [false, true] {
        let (peer, tunnel, host) = addresses(v6);
        let bridge = Arc::new(HostPassthrough::default());
        let (sink, mut injected) = TunPacketSink::for_test(1280);
        let _registration = bridge.register("mock-tun".into(), sink);
        let active = bridge.active().unwrap();
        let (replies, mut returned) = TunPacketSink::for_test(1280);
        let request = request(17, v6, 5900, 1400);
        assert!(bridge.forward_ready(
            PacketRef {
                bytes: &request,
                header: header(&request).unwrap()
            },
            &active,
            Some(host),
            &replies,
            Instant::now(),
            Duration::from_secs(60)
        ));
        assert!(injected.try_recv().is_err());
        verify_mtu_error(&returned.try_recv().unwrap(), v6, tunnel, peer);
        let reply = packet(
            17,
            SocketAddr::new(host, 5900),
            SocketAddr::new(peer, 40000),
            1400,
        );
        assert!(bridge.reply(&reply, Instant::now()));
        assert!(returned.try_recv().is_err());
        verify_mtu_error(&injected.try_recv().unwrap(), v6, peer, host);
    }
}

fn verify_mtu_error(packet: &[u8], v6: bool, source: IpAddr, destination: IpAddr) {
    if v6 {
        let ip = Ipv6Packet::new_checked(packet).unwrap();
        assert_eq!(
            (IpAddr::from(ip.src_addr()), IpAddr::from(ip.dst_addr())),
            (source, destination)
        );
        let icmp = Icmpv6Packet::new_checked(ip.payload()).unwrap();
        assert_eq!(icmp.msg_type(), Icmpv6Message::PktTooBig);
        assert_eq!(icmp.pkt_too_big_mtu(), 1280);
        assert!(icmp.verify_checksum(&ip.src_addr(), &ip.dst_addr()));
    } else {
        let ip = Ipv4Packet::new_checked(packet).unwrap();
        assert!(ip.verify_checksum());
        assert_eq!(
            (IpAddr::from(ip.src_addr()), IpAddr::from(ip.dst_addr())),
            (source, destination)
        );
        let icmp = Icmpv4Packet::new_checked(ip.payload()).unwrap();
        assert_eq!(
            (icmp.msg_type(), icmp.msg_code()),
            (Icmpv4Message::DstUnreachable, 4)
        );
        assert_eq!(u16::from_be_bytes([ip.payload()[6], ip.payload()[7]]), 1280);
        assert!(icmp.verify_checksum());
    }
}

#[test]
fn non_df_ipv4_is_fragmented_and_queue_pressure_does_not_fall_back() {
    let (_, tunnel, host) = addresses(false);
    let bridge = Arc::new(HostPassthrough::default());
    let (sink, mut injected) = TunPacketSink::for_test(100);
    let _registration = bridge.register("mock-tun".into(), sink);
    let active = bridge.active().unwrap();
    let (replies, _) = TunPacketSink::for_test(1420);
    let mut bytes = request(17, false, 5900, 200);
    let mut ip = Ipv4Packet::new_unchecked(&mut bytes);
    ip.set_dont_frag(false);
    ip.fill_checksum();
    assert!(bridge.forward_ready(
        PacketRef {
            bytes: &bytes,
            header: candidate(&bytes, &[tunnel], &PassthroughPorts::default()).unwrap()
        },
        &active,
        Some(host),
        &replies,
        Instant::now(),
        Duration::from_secs(60)
    ));
    let mut count = 0;
    while let Ok(fragment) = injected.try_recv() {
        assert!(fragment.len() <= 100);
        assert!(
            Ipv4Packet::new_checked(&fragment)
                .unwrap()
                .verify_checksum()
        );
        count += 1;
    }
    assert_eq!(count, 3);
    let bytes = request(17, false, 5900, 0);
    for _ in 0..65 {
        assert!(bridge.forward_ready(
            PacketRef {
                bytes: &bytes,
                header: header(&bytes).unwrap()
            },
            &active,
            Some(host),
            &replies,
            Instant::now(),
            Duration::from_secs(60)
        ));
    }
}

fn listed(ports: &str) -> PassthroughPorts {
    PassthroughPorts::parse(ports).unwrap().unwrap()
}

#[test]
fn listed_ports_replace_screen_sharing_for_both_protocols() {
    let ports = listed("22,8000-8001");
    for v6 in [false, true] {
        let (_, tunnel, _) = addresses(v6);
        for (protocol, port, expected) in [
            (6, 22, true),
            (17, 22, true),
            (6, 8001, true),
            (17, 8000, true),
            (6, 5900, false),
            (17, 5905, false),
            (17, 8002, false),
        ] {
            let packet = request(protocol, v6, port, 0);
            assert_eq!(
                candidate(&packet, &[tunnel], &ports).is_some(),
                expected,
                "{protocol} {port}"
            );
        }
    }
}

#[test]
fn host_traffic_from_passthrough_ports_reaches_peers_it_already_serves() {
    let ports = listed("22,5353");
    for v6 in [false, true] {
        let (peer, tunnel, host) = addresses(v6);
        let other: IpAddr = if v6 {
            "2001:db8::9".parse().unwrap()
        } else {
            "203.0.113.9".parse().unwrap()
        };
        let bridge = Arc::new(HostPassthrough::default());
        let (sink, mut injected) = TunPacketSink::for_test(1500);
        let registration = bridge.register("mock-tun".into(), sink);
        let active = bridge.active().unwrap();
        let (replies, mut encrypted) = TunPacketSink::for_test(1420);
        let now = Instant::now();
        let decide = |bytes: &[u8], lookup: Option<IpAddr>| {
            bridge.forward_decide(
                PacketRef {
                    bytes,
                    header: candidate(bytes, &[tunnel], &ports).unwrap(),
                },
                &active,
                &ports,
                || Some(lookup),
                &replies,
                now,
                Duration::from_secs(60),
            )
        };

        // Before any peer reaches the host, its traffic is left alone.
        let started = packet(
            17,
            SocketAddr::new(host, 5353),
            SocketAddr::new(peer, 5353),
            3,
        );
        assert!(!bridge.reply(&started, now));

        assert!(decide(&request(6, v6, 22, 0), Some(host)));
        injected.try_recv().unwrap();

        assert!(bridge.reply(&started, now));
        let sent = header(&encrypted.try_recv().unwrap()).expect("valid checksums");
        assert_eq!(sent.key.source, SocketAddr::new(tunnel, 5353));
        assert_eq!(sent.key.destination, SocketAddr::new(peer, 5353));

        // The peer's answer reaches the host without a second lookup.
        let answer = packet(
            17,
            SocketAddr::new(peer, 5353),
            SocketAddr::new(tunnel, 5353),
            2,
        );
        assert!(decide(&answer, None));
        let delivered = header(&injected.try_recv().unwrap()).unwrap();
        assert_eq!(delivered.key.source, SocketAddr::new(peer, 5353));
        assert_eq!(delivered.key.destination, SocketAddr::new(host, 5353));

        // A new TCP connection from a passthrough port starts with a SYN.
        let connect = packet(
            6,
            SocketAddr::new(host, 22),
            SocketAddr::new(peer, 41000),
            0,
        );
        assert!(bridge.reply(&connect, now));
        assert_eq!(
            header(&encrypted.try_recv().unwrap()).unwrap().key.source,
            SocketAddr::new(tunnel, 22)
        );
        let mut stray = packet(
            6,
            SocketAddr::new(host, 22),
            SocketAddr::new(peer, 41001),
            0,
        );
        let offset = header(&stray).unwrap().offset;
        let mut tcp = TcpPacket::new_unchecked(&mut stray[offset..]);
        tcp.set_syn(false);
        tcp.set_ack(true);
        tcp.fill_checksum(&host.into(), &peer.into());
        assert!(!bridge.reply(&stray, now));

        // Other ports and peers without a passthrough flow are not touched.
        for (source, destination) in [
            (SocketAddr::new(host, 8080), SocketAddr::new(peer, 8080)),
            (SocketAddr::new(host, 22), SocketAddr::new(other, 22)),
        ] {
            assert!(!bridge.reply(&packet(17, source, destination, 1), now));
        }
        assert!(encrypted.try_recv().is_err());

        drop(registration);
        let state = bridge.state.lock().unwrap();
        assert!(state.flows.is_empty() && state.origins.is_empty());
    }
}

#[test]
fn origins_are_released_with_their_last_flow() {
    let (peer, _, host) = addresses(false);
    let bridge = Arc::new(HostPassthrough::default());
    let (sink, _) = TunPacketSink::for_test(1500);
    let _registration = bridge.register("mock-tun".into(), sink);
    let active = bridge.active().unwrap();
    let (replies, _) = TunPacketSink::for_test(1420);
    let now = Instant::now();
    let bytes = request(17, false, 5900, 0);
    assert!(bridge.forward_ready(
        PacketRef {
            bytes: &bytes,
            header: header(&bytes).unwrap()
        },
        &active,
        Some(host),
        &replies,
        now,
        Duration::from_secs(1)
    ));
    assert_eq!(bridge.state.lock().unwrap().origins[&(host, peer)].flows, 1);
    let later = now + Duration::from_secs(2);
    let mut state = bridge.state.lock().unwrap();
    state.expire(later);
    assert!(state.flows.is_empty() && state.origins.is_empty());
}
