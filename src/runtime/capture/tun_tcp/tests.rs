use super::*;
use crate::runtime::capture::ip_rewrite;
use smoltcp::wire::TcpControl;

#[cfg(target_os = "macos")]
#[test]
fn peer_host_replies_are_reassembled_and_intercepted_before_udp_flow_creation() {
    let peer: std::net::IpAddr = "192.0.2.2".parse().unwrap();
    let tunnel: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    let host: std::net::IpAddr = "198.51.100.1".parse().unwrap();
    let metrics = RuntimeMetrics::new();
    let (host_sink, mut injected) = TunPacketSink::for_test(1500);
    let peer_host = crate::runtime::capture::peer_host::HostPassthrough::for_metrics(&metrics);
    let _registration = peer_host.register("mock-tun".into(), host_sink);
    let (replies, mut returned) = TunPacketSink::for_test(1420);
    let request = encode_ipv4_udp_reply(
        TunUdpFlow {
            source: SocketAddr::new(tunnel, 5900),
            destination: SocketAddr::new(peer, 40000),
        },
        b"mock",
        1500,
        0,
    )
    .unwrap()
    .remove(0);
    assert!(peer_host.forward_with_host_for_test(&request, &[tunnel], &replies, Some(host)));
    assert_eq!(
        parse_ipv4_udp_packet(&injected.try_recv().unwrap())
            .unwrap()
            .unwrap()
            .flow
            .destination
            .ip(),
        host
    );

    let config = TunDeviceConfig::default();
    let shared = Arc::new(SharedStack::new(&config).unwrap());
    let semaphore = Arc::new(Semaphore::new(1));
    let (udp_tx, mut udp_rx) = mpsc::channel(8);
    let (icmp_tx, _icmp_rx) = mpsc::channel(8);
    let mut ipv4_fragments = Ipv4FragmentReassembler::default();
    let mut ipv6_fragments = Ipv6FragmentReassembler::default();
    let rules = IpRewriteRules::default();
    let payload = vec![0xA5; 1600];
    let fragments = encode_ipv4_udp_reply(
        TunUdpFlow {
            source: SocketAddr::new(peer, 40000),
            destination: SocketAddr::new(host, 5900),
        },
        &payload,
        1000,
        1,
    )
    .unwrap();
    assert!(fragments.len() > 1);
    for fragment in fragments.into_iter().rev() {
        TunPacketIngress {
            ip_rewrite: &rules,
            metrics: &metrics,
            mtu: 1500,
            ipv6_enabled: false,
            shared: &shared,
            semaphore: &semaphore,
            udp_tx: &udp_tx,
            icmp_tx: &icmp_tx,
            ipv4_fragments: &mut ipv4_fragments,
            ipv6_fragments: &mut ipv6_fragments,
            accepting: true,
        }
        .enqueue(fragment)
        .unwrap();
    }
    assert!(udp_rx.try_recv().is_err());
    assert!(shared.lock().unwrap().flows.is_empty());
    let mut reassembler = Ipv4FragmentReassembler::default();
    let mut packet = None;
    while let Ok(fragment) = returned.try_recv() {
        if let Some(complete) = reassembler.push(fragment, Instant::now()).unwrap() {
            packet = Some(complete);
        }
    }
    let packet = packet.unwrap();
    let ip = smoltcp::wire::Ipv4Packet::new_checked(&packet).unwrap();
    let udp = smoltcp::wire::UdpPacket::new_checked(ip.payload()).unwrap();
    assert!(udp.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into()));
    let reply = parse_ipv4_udp_packet(&packet).unwrap().unwrap();
    assert_eq!(reply.flow.source, SocketAddr::new(tunnel, 5900));
    assert_eq!(reply.flow.destination, SocketAddr::new(peer, 40000));
    assert_eq!(reply.payload, payload);
}

#[test]
fn bridge_backpressure_drops_only_macos_raw_ip_enobufs() {
    let pressure = io::Error::from_raw_os_error(libc::ENOBUFS);
    assert_eq!(
        packet_bridge_backpressure(TunPacketFraming::RawIp, &pressure),
        cfg!(target_os = "macos")
    );
    assert!(!packet_bridge_backpressure(
        TunPacketFraming::Utun,
        &pressure
    ));
    for code in [libc::ECONNRESET, libc::EPIPE, libc::EBADF] {
        assert!(!packet_bridge_backpressure(
            TunPacketFraming::RawIp,
            &io::Error::from_raw_os_error(code)
        ));
    }
}

#[test]
fn tun_io_retry_is_bounded_and_resets_after_success() {
    let mut retry = TunIoRetry::default();
    let transient = io::Error::from_raw_os_error(libc::ENOBUFS);
    let mut previous_delay = Duration::ZERO;
    for expected_attempt in 1..=TUN_IO_MAX_RETRIES {
        let (attempt, delay) = retry.defer(&transient).unwrap();
        assert_eq!(attempt, expected_attempt);
        assert!(delay >= previous_delay);
        assert!(delay <= TUN_IO_RETRY_MAX_DELAY);
        previous_delay = delay;
    }
    assert!(retry.defer(&transient).is_none());

    retry.reset();
    assert_eq!(retry.defer(&transient).unwrap().0, 1);
    assert!(
        retry
            .defer(&io::Error::from_raw_os_error(libc::EPERM))
            .is_none()
    );
}

pub(super) fn tcp_packet(flags: u8) -> Vec<u8> {
    let mut packet = vec![0u8; 40];
    let packet_length = packet.len() as u16;
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&packet_length.to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&[192, 0, 2, 10]);
    packet[16..20].copy_from_slice(&[198, 18, 0, 2]);
    let ip_checksum = internet_checksum(&[&packet[..20]]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
    packet[20..22].copy_from_slice(&41_000u16.to_be_bytes());
    packet[22..24].copy_from_slice(&443u16.to_be_bytes());
    packet[32] = 5 << 4;
    packet[33] = flags;
    let mut pseudo = [0u8; 12];
    pseudo[..4].copy_from_slice(&[192, 0, 2, 10]);
    pseudo[4..8].copy_from_slice(&[198, 18, 0, 2]);
    pseudo[9] = 6;
    pseudo[10..12].copy_from_slice(&20u16.to_be_bytes());
    let tcp_checksum = internet_checksum(&[&pseudo, &packet[20..]]);
    packet[36..38].copy_from_slice(&tcp_checksum.to_be_bytes());
    packet
}

#[test]
fn udp_priority_scheduler_prefers_udp_but_never_starves_tcp() {
    let mut scheduler = TunEgressScheduler::default();
    let mut udp_sent = 0usize;
    let mut tcp_sent = 0usize;
    let mut udp_since_tcp = 0usize;
    for _ in 0..100_000 {
        let class = scheduler.select(true, true, true).unwrap();
        scheduler.record_sent(class);
        match class {
            TunEgressClass::Udp => {
                udp_sent += 1;
                udp_since_tcp += 1;
                assert!(udp_since_tcp <= UDP_PRIORITY_BURST);
            }
            TunEgressClass::Tcp => {
                tcp_sent += 1;
                assert_eq!(udp_since_tcp, UDP_PRIORITY_BURST);
                udp_since_tcp = 0;
            }
        }
    }
    assert!(udp_sent > tcp_sent);
    assert!(tcp_sent >= 100_000 / (UDP_PRIORITY_BURST + 1));
}

#[test]
fn disabled_udp_priority_preserves_tcp_first_fifo_choice() {
    let mut scheduler = TunEgressScheduler::default();
    for _ in 0..1_000 {
        let class = scheduler.select(true, true, false).unwrap();
        assert_eq!(class, TunEgressClass::Tcp);
        scheduler.record_sent(class);
    }
    assert_eq!(
        scheduler.select(true, false, false),
        Some(TunEgressClass::Udp)
    );
}

pub(super) fn ip_rewrite_rules(declarations: &str) -> IpRewriteRules {
    let profile = crate::profile::parse_str(
        &format!("[IP Rewrite]\n{declarations}\n"),
        &crate::profile::ParseOptions::default(),
    )
    .unwrap();
    IpRewriteRules::from_profile(&profile).unwrap()
}

#[test]
fn ip_rewrite_reflect_swaps_only_addresses_and_preserves_transport_checksums() {
    use smoltcp::wire::{Ipv4Packet, Ipv6Packet, UdpPacket};
    for mut packet in [udp_packet(b"reflect"), ipv6_udp_packet(b"reflect")] {
        let original = packet.clone();
        let ipv4 = packet[0] >> 4 == 4;
        if ipv4 {
            let mut udp = UdpPacket::new_unchecked(&mut packet[20..]);
            udp.fill_checksum(
                &IpAddress::from("192.0.2.10".parse::<Ipv4Addr>().unwrap()),
                &IpAddress::from("198.18.0.2".parse::<Ipv4Addr>().unwrap()),
            );
        }
        let transport = packet[if ipv4 { 20 } else { 40 }..].to_vec();
        let action = ip_rewrite::apply(
            &mut packet,
            &ip_rewrite_rules("0.0.0.0/0 = reflect\n::/0 = reflect"),
            1500,
        )
        .unwrap();
        assert_eq!(action, Some(crate::profile::IpRewriteAction::Reflect));
        let (source, destination) = if ipv4 {
            let ip = Ipv4Packet::new_checked(&packet).unwrap();
            assert!(ip.verify_checksum());
            assert_eq!(&packet[12..16], &original[16..20]);
            assert_eq!(&packet[16..20], &original[12..16]);
            (
                IpAddress::from(ip.src_addr()),
                IpAddress::from(ip.dst_addr()),
            )
        } else {
            let ip = Ipv6Packet::new_checked(&packet).unwrap();
            assert_eq!(&packet[8..24], &original[24..40]);
            assert_eq!(&packet[24..40], &original[8..24]);
            (
                IpAddress::from(ip.src_addr()),
                IpAddress::from(ip.dst_addr()),
            )
        };
        let offset = if ipv4 { 20 } else { 40 };
        assert_eq!(&packet[offset..], transport);
        let udp = UdpPacket::new_checked(&packet[offset..]).unwrap();
        assert!(udp.verify_checksum(&source, &destination));
    }
}

#[test]
fn ip_rewrite_reject_emits_valid_tcp_resets_for_both_families() {
    use smoltcp::wire::{Ipv4Packet, Ipv6Packet, TcpPacket};
    let v4 = tcp_segment(
        "192.0.2.10:41000".parse().unwrap(),
        "203.0.113.1:443".parse().unwrap(),
        TcpControl::Syn,
        u32::MAX,
        None,
    );
    let mut v6 = ipv6_tcp_packet(2);
    v6[44..48].copy_from_slice(&u32::MAX.to_be_bytes());
    for mut packet in [v4, v6] {
        ip_rewrite::apply(
            &mut packet,
            &ip_rewrite_rules("0.0.0.0/0 = reject\n::/0 = reject"),
            1500,
        )
        .unwrap();
        let (source, destination, offset) = if packet[0] >> 4 == 4 {
            let ip = Ipv4Packet::new_checked(&packet).unwrap();
            assert!(ip.verify_checksum());
            (
                IpAddress::from(ip.src_addr()),
                IpAddress::from(ip.dst_addr()),
                20,
            )
        } else {
            let ip = Ipv6Packet::new_checked(&packet).unwrap();
            (
                IpAddress::from(ip.src_addr()),
                IpAddress::from(ip.dst_addr()),
                40,
            )
        };
        let tcp = TcpPacket::new_checked(&packet[offset..]).unwrap();
        assert!(tcp.rst() && tcp.ack() && !tcp.syn());
        assert_eq!(tcp.seq_number().0, 0);
        assert_eq!(tcp.ack_number().0, 0);
        assert_eq!(tcp.src_port(), 443);
        assert_eq!(tcp.dst_port(), 41000);
        assert!(tcp.verify_checksum(&source, &destination));
    }
    let mut syn_ack = ipv6_tcp_packet(0x12);
    syn_ack[48..52].copy_from_slice(&42u32.to_be_bytes());
    ip_rewrite::apply(&mut syn_ack, &ip_rewrite_rules("::/0 = reject"), 1500).unwrap();
    let reset = TcpPacket::new_checked(&syn_ack[40..]).unwrap();
    assert!(reset.rst() && !reset.ack());
    assert_eq!(reset.seq_number().0, 42);
}

#[test]
fn ip_rewrite_reject_quotes_original_packet_with_valid_bounded_icmp_checksums() {
    use smoltcp::wire::{Icmpv4Packet, Icmpv6Packet, Ipv4Packet, Ipv6Packet};
    for mut packet in [
        udp_packet(&vec![0x5a; 2000]),
        ipv6_udp_packet(&vec![0x5a; 2000]),
    ] {
        let original = packet.clone();
        ip_rewrite::apply(
            &mut packet,
            &ip_rewrite_rules("0.0.0.0/0 = reject\n::/0 = reject"),
            1500,
        )
        .unwrap();
        if packet[0] >> 4 == 4 {
            assert_eq!(packet.len(), 576);
            let ip = Ipv4Packet::new_checked(&packet).unwrap();
            assert!(ip.verify_checksum());
            let icmp = Icmpv4Packet::new_checked(&packet[20..]).unwrap();
            assert_eq!(&packet[20..22], &[3, 13]);
            assert!(icmp.verify_checksum());
            assert_eq!(&packet[28..], &original[..548]);
        } else {
            assert_eq!(packet.len(), 1280);
            let ip = Ipv6Packet::new_checked(&packet).unwrap();
            let icmp = Icmpv6Packet::new_checked(&packet[40..]).unwrap();
            assert_eq!(&packet[40..42], &[1, 1]);
            assert!(icmp.verify_checksum(&ip.src_addr(), &ip.dst_addr()));
            assert_eq!(&packet[48..], &original[..1232]);
        }
    }
    let mut packet = ipv6_tcp_packet(0x10);
    ip_rewrite::apply(&mut packet, &ip_rewrite_rules("::/0 = reject"), 1500).unwrap();
    assert_eq!(&packet[40..42], &[1, 1], "non-SYN TCP uses ICMP");
}

#[test]
fn ip_rewrite_reject_does_not_reply_to_errors_resets_or_noninitial_fragments() {
    let udp = ipv6_udp_packet(b"fragment payload");
    let fragments = fragment_ipv6_packet(&udp, 8, 7, false);
    let mut error_v4 = icmp_echo_packet(b"error");
    error_v4[20] = 3;
    let mut error_v6 = icmpv6_echo_packet(b"error");
    error_v6[40] = 1;
    let mut multicast = udp_packet(b"multicast");
    multicast[16..20].copy_from_slice(&[224, 0, 0, 1]);
    for mut packet in [
        error_v4,
        error_v6,
        ipv6_tcp_packet(0x04),
        fragments[1].clone(),
        multicast,
    ] {
        assert_eq!(
            ip_rewrite::apply(
                &mut packet,
                &ip_rewrite_rules("0.0.0.0/0 = reject\n::/0 = reject"),
                1500
            )
            .unwrap(),
            Some(crate::profile::IpRewriteAction::Reject)
        );
        assert!(packet.is_empty());
    }
    let mut first = fragments[0].clone();
    ip_rewrite::apply(&mut first, &ip_rewrite_rules("::/0 = reject"), 1500).unwrap();
    assert_eq!(&first[40..42], &[1, 1]);
}

#[test]
fn ip_rewrite_unmatched_packets_are_unchanged_and_first_match_wins() {
    let original = udp_packet(b"order");
    let mut packet = original.clone();
    let rules = ip_rewrite_rules("203.0.113.0/24 = reject\n198.18.0.2 = drop\n0.0.0.0/0 = reflect");
    assert_eq!(
        ip_rewrite::apply(&mut packet, &rules, 1500).unwrap(),
        Some(crate::profile::IpRewriteAction::Drop)
    );
    assert!(packet.is_empty());
    let mut packet = original.clone();
    assert_eq!(
        ip_rewrite::apply(
            &mut packet,
            &ip_rewrite_rules("203.0.113.0/24 = reject"),
            1500
        )
        .unwrap(),
        None
    );
    assert_eq!(packet, original);
}

#[test]
fn ip_rewrite_handles_ipv4_fragments_and_ipv6_extensions_before_reassembly() {
    use smoltcp::wire::Ipv4Packet;
    let mut fragment = udp_packet(b"fragment");
    fragment[6..8].copy_from_slice(&1u16.to_be_bytes());
    let original = fragment.clone();
    ip_rewrite::apply(
        &mut fragment,
        &ip_rewrite_rules("0.0.0.0/0 = reflect"),
        1500,
    )
    .unwrap();
    assert_eq!(&fragment[20..], &original[20..]);
    assert_eq!(Ipv4Packet::new_checked(&fragment).unwrap().frag_offset(), 8);
    assert!(
        Ipv4Packet::new_checked(&fragment)
            .unwrap()
            .verify_checksum()
    );
    let mut rejected = original;
    ip_rewrite::apply(&mut rejected, &ip_rewrite_rules("0.0.0.0/0 = reject"), 1500).unwrap();
    assert!(rejected.is_empty());

    let base = ipv6_udp_packet(b"extension");
    let mut extended = vec![0; base.len() + 8];
    extended[..40].copy_from_slice(&base[..40]);
    extended[4..6].copy_from_slice(&((base.len() - 32) as u16).to_be_bytes());
    extended[6] = 60;
    extended[40] = 17;
    extended[48..].copy_from_slice(&base[40..]);
    let quote = extended.clone();
    ip_rewrite::apply(&mut extended, &ip_rewrite_rules("::/0 = reject"), 1500).unwrap();
    assert_eq!(&extended[40..42], &[1, 1]);
    assert_eq!(&extended[48..], quote);
}

#[cfg(target_os = "macos")]
#[test]
fn ip_rewrite_utun_framing_returns_raw_ip_actions_without_flow_admission() {
    use crate::runtime::capture::tun::TunPacketFraming;
    let mut captured = CapturedTcp::new(1);
    captured.ip_rewrite = ip_rewrite_rules("0.0.0.0/0 = reject\n::/0 = reject");
    for packet in [udp_packet(b"utun"), ipv6_udp_packet(b"utun")] {
        let frame = TunPacketFraming::Utun.encode(&packet).unwrap();
        TunPacketIngress {
            shared: &captured.shared,
            semaphore: &captured.semaphore,
            udp_tx: &captured.udp_tx,
            icmp_tx: &captured.icmp_tx,
            ipv4_fragments: &mut captured.ipv4_fragments,
            ipv6_fragments: &mut captured.ipv6_fragments,
            accepting: true,
            ip_rewrite: &captured.ip_rewrite,
            metrics: &captured.metrics,
            mtu: 1500,
            ipv6_enabled: true,
        }
        .enqueue_frame(TunPacketFraming::Utun, &frame, Vec::new())
        .unwrap();
    }
    let state = captured.shared.lock().unwrap();
    assert!(state.device.rx.is_empty());
    assert_eq!(state.device.tx.len(), 2);
    for response in &state.device.tx {
        let frame = TunPacketFraming::Utun.encode(response).unwrap();
        assert_eq!(TunPacketFraming::Utun.decode(&frame).unwrap(), response);
    }
    assert_eq!(captured.semaphore.available_permits(), 1);
}

#[test]
fn ip_rewrite_ingress_short_circuits_flows_and_reassembly_with_bounded_replies() {
    let mut captured = CapturedTcp::new(1);
    captured.ip_rewrite = ip_rewrite_rules("0.0.0.0/0 = reflect\n::/0 = reflect");
    captured.enqueue(ipv6_tcp_packet(2));
    for fragment in fragment_ipv6_packet(&ipv6_udp_packet(b"fragment payload"), 8, 7, false) {
        captured.enqueue(fragment);
    }
    assert_eq!(captured.semaphore.available_permits(), 1);
    let state = captured.shared.lock().unwrap();
    assert!(state.device.rx.is_empty());
    assert_eq!(state.device.tx.len(), 3);
    drop(state);
    for _ in 0..MAX_DEVICE_PACKET_QUEUE {
        captured.enqueue(udp_packet(b"overflow"));
    }
    let state = captured.shared.lock().unwrap();
    assert_eq!(state.device.tx.len(), MAX_DEVICE_PACKET_QUEUE);
    assert!(state.device.rx.is_empty());
    drop(state);
    let counts = captured.metrics.ip_rewrite_snapshot();
    assert_eq!(
        counts.reflect_packets_total,
        MAX_DEVICE_PACKET_QUEUE as u64 + 3
    );
    assert_eq!(counts.response_drops_total, 3);
    assert_eq!(captured.metrics.traffic_snapshot().upload_bytes_total, 0);
    assert_eq!(captured.metrics.traffic_snapshot().download_bytes_total, 0);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn ip_rewrite_driver_writes_replies_and_loads_changed_rules_without_forwarding() {
    let config = TunDeviceConfig::default();
    let mtu = config.mtu as usize;
    let (device, client) = TunDevice::datagram_pair(config.clone()).unwrap();
    device.enable_nonblocking_io().unwrap();
    client.set_nonblocking(true).unwrap();
    let client = tokio::net::UnixDatagram::from_std(client).unwrap();
    let shared = Arc::new(SharedStack::new(&config).unwrap());
    let semaphore = Arc::new(Semaphore::new(1));
    let (accepted, mut connections) = mpsc::unbounded_channel();
    let (udp_incoming, mut datagrams) = mpsc::channel(UDP_PACKET_CHANNEL_SIZE);
    let (_replies, udp_outbound) = mpsc::channel(UDP_PACKET_CHANNEL_SIZE);
    let (icmp_incoming, mut icmp) = mpsc::channel(UDP_PACKET_CHANNEL_SIZE);
    let (_commands, commands) = mpsc::unbounded_channel();
    let metrics = RuntimeMetrics::new();
    let rules = Arc::new(arc_swap::ArcSwap::from_pointee(ip_rewrite_rules(
        "0.0.0.0/0 = reflect\n::/0 = reflect",
    )));
    let active = Arc::clone(&rules);
    let driver = tokio::spawn(run_tun_driver(
        device,
        Arc::from([Arc::clone(&shared)]),
        0,
        DriverFragments::Local(FragmentReassemblers::default()),
        Arc::clone(&semaphore),
        move || TunIngressPolicy {
            udp_priority: true,
            ip_rewrite: active.load_full(),
        },
        DriverChannels {
            accepted,
            udp_incoming,
            udp_outbound,
            icmp_incoming,
            commands,
        },
        TunDriverConfig {
            mtu,
            ipv6_enabled: false,
            metrics: Arc::clone(&metrics),
        },
    ));
    let mut response = [0; 1500];
    for packet in [udp_packet(b"driver"), ipv6_udp_packet(b"driver")] {
        client.send(&packet).await.unwrap();
        let len = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(len, packet.len());
    }
    rules.store(Arc::new(ip_rewrite_rules(
        "0.0.0.0/0 = reject\n::/0 = reject",
    )));
    client.send(&ipv6_tcp_packet(2)).await.unwrap();
    let len = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(len, 60);
    assert_eq!(response[53] & 0x14, 0x14);
    rules.store(Arc::new(ip_rewrite_rules("0.0.0.0/0 = drop\n::/0 = drop")));
    client.send(&udp_packet(b"drop")).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while metrics.ip_rewrite_snapshot().drop_packets_total != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(30), client.recv(&mut response))
            .await
            .is_err()
    );
    assert_eq!(metrics.ip_rewrite_snapshot().reflect_packets_total, 2);
    assert_eq!(metrics.ip_rewrite_snapshot().reject_packets_total, 1);
    assert_eq!(semaphore.available_permits(), 1);
    assert!(connections.try_recv().is_err());
    assert!(datagrams.try_recv().is_err());
    assert!(icmp.try_recv().is_err());
    assert!(shared.lock().unwrap().device.rx.is_empty());
    driver.abort();
    assert!(driver.await.unwrap_err().is_cancelled());
}

pub(super) fn udp_packet(payload: &[u8]) -> Vec<u8> {
    let total_length = 28 + payload.len();
    let mut packet = vec![0u8; total_length];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_length as u16).to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[192, 0, 2, 10]);
    packet[16..20].copy_from_slice(&[198, 18, 0, 2]);
    let ip_checksum = internet_checksum(&[&packet[..20]]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
    packet[20..22].copy_from_slice(&41_000u16.to_be_bytes());
    packet[22..24].copy_from_slice(&53u16.to_be_bytes());
    let udp_len = (8 + payload.len()) as u16;
    packet[24..26].copy_from_slice(&udp_len.to_be_bytes());
    packet[28..].copy_from_slice(payload);
    let mut pseudo = [0u8; 12];
    pseudo[..4].copy_from_slice(&[192, 0, 2, 10]);
    pseudo[4..8].copy_from_slice(&[198, 18, 0, 2]);
    pseudo[9] = 17;
    pseudo[10..12].copy_from_slice(&udp_len.to_be_bytes());
    let udp_checksum = internet_checksum(&[&pseudo, &packet[20..]]);
    packet[26..28].copy_from_slice(
        &if udp_checksum == 0 {
            u16::MAX
        } else {
            udp_checksum
        }
        .to_be_bytes(),
    );
    packet
}

pub(super) fn ipv6_udp_packet(payload: &[u8]) -> Vec<u8> {
    let source: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
    let destination: Ipv6Addr = "fd00:6152::2".parse().unwrap();
    let udp_len = 8 + payload.len();
    let mut packet = vec![0u8; 40 + udp_len];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    packet[6] = 17;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());
    packet[40..42].copy_from_slice(&41_000u16.to_be_bytes());
    packet[42..44].copy_from_slice(&53u16.to_be_bytes());
    packet[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
    packet[48..].copy_from_slice(payload);
    let pseudo = ipv6_pseudo_header(source, destination, udp_len, 17).unwrap();
    let checksum = internet_checksum(&[&pseudo, &packet[40..]]);
    packet[46..48].copy_from_slice(&if checksum == 0 { u16::MAX } else { checksum }.to_be_bytes());
    packet
}

pub(super) fn ipv6_tcp_packet(flags: u8) -> Vec<u8> {
    let source: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
    let destination: Ipv6Addr = "2001:db8:2::20".parse().unwrap();
    let mut packet = vec![0u8; 60];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&20u16.to_be_bytes());
    packet[6] = 6;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());
    packet[40..42].copy_from_slice(&41_000u16.to_be_bytes());
    packet[42..44].copy_from_slice(&443u16.to_be_bytes());
    packet[52] = 5 << 4;
    packet[53] = flags;
    let pseudo = ipv6_pseudo_header(source, destination, 20, 6).unwrap();
    let checksum = internet_checksum(&[&pseudo, &packet[40..]]);
    packet[56..58].copy_from_slice(&checksum.to_be_bytes());
    packet
}

pub(super) fn fragment_ipv6_packet(
    packet: &[u8],
    first_fragment_len: usize,
    identification: u32,
    extension_header: bool,
) -> Vec<Vec<u8>> {
    assert_eq!(first_fragment_len % 8, 0);
    assert!(first_fragment_len < packet.len() - 40);
    let transport_next_header = packet[6];
    let mut unfragmentable = packet[..40].to_vec();
    if extension_header {
        unfragmentable[6] = 60;
        unfragmentable.extend_from_slice(&[44, 0, 0, 0, 0, 0, 0, 0]);
    } else {
        unfragmentable[6] = 44;
    }
    let fragmentable = &packet[40..];
    [
        (0usize, &fragmentable[..first_fragment_len], true),
        (
            first_fragment_len,
            &fragmentable[first_fragment_len..],
            false,
        ),
    ]
    .into_iter()
    .map(|(offset, payload, more_fragments)| {
        let mut fragment = unfragmentable.clone();
        fragment.extend_from_slice(&[
            transport_next_header,
            0,
            0,
            0,
            identification.to_be_bytes()[0],
            identification.to_be_bytes()[1],
            identification.to_be_bytes()[2],
            identification.to_be_bytes()[3],
        ]);
        let flags_and_offset = u16::try_from(offset / 8).unwrap() << 3 | u16::from(more_fragments);
        let fragment_offset = unfragmentable.len();
        fragment[fragment_offset + 2..fragment_offset + 4]
            .copy_from_slice(&flags_and_offset.to_be_bytes());
        fragment.extend_from_slice(payload);
        let payload_len = u16::try_from(fragment.len() - 40).unwrap();
        fragment[4..6].copy_from_slice(&payload_len.to_be_bytes());
        fragment
    })
    .collect()
}

pub(super) fn icmp_echo_packet(payload: &[u8]) -> Vec<u8> {
    let total_length = 28 + payload.len();
    let mut packet = vec![0u8; total_length];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_length as u16).to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 1;
    packet[12..16].copy_from_slice(&[192, 0, 2, 10]);
    packet[16..20].copy_from_slice(&[198, 18, 0, 2]);
    packet[20] = 8;
    packet[24..26].copy_from_slice(&17u16.to_be_bytes());
    packet[26..28].copy_from_slice(&3u16.to_be_bytes());
    packet[28..].copy_from_slice(payload);
    let icmp_checksum = internet_checksum(&[&packet[20..]]);
    packet[22..24].copy_from_slice(&icmp_checksum.to_be_bytes());
    let ip_checksum = internet_checksum(&[&packet[..20]]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
    packet
}

pub(super) fn icmpv6_echo_packet(payload: &[u8]) -> Vec<u8> {
    let source: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
    let destination: Ipv6Addr = "2001:db8:2::20".parse().unwrap();
    let icmp_len = 8 + payload.len();
    let mut packet = vec![0u8; 40 + icmp_len];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    packet[6] = 58;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());
    packet[40] = 128;
    packet[44..46].copy_from_slice(&17u16.to_be_bytes());
    packet[46..48].copy_from_slice(&3u16.to_be_bytes());
    packet[48..].copy_from_slice(payload);
    let pseudo = ipv6_pseudo_header(source, destination, icmp_len, 58).unwrap();
    let checksum = internet_checksum(&[&pseudo, &packet[40..]]);
    packet[42..44].copy_from_slice(&checksum.to_be_bytes());
    packet
}

#[test]
fn parses_initial_ipv4_tcp_syn_tuple() {
    let parsed = parse_ipv4_tcp_packet(&tcp_packet(0x02)).unwrap().unwrap();
    assert!(parsed.initial_syn);
    assert_eq!(parsed.flow.source, "192.0.2.10:41000".parse().unwrap());
    assert_eq!(parsed.flow.destination, "198.18.0.2:443".parse().unwrap());
}

#[test]
fn recognizes_ack_as_an_existing_flow_packet() {
    let parsed = parse_ipv4_tcp_packet(&tcp_packet(0x10)).unwrap().unwrap();
    assert!(!parsed.initial_syn);
}

#[test]
fn parses_ipv4_udp_tuple_and_payload() {
    let datagram = parse_ipv4_udp_packet(&udp_packet(b"query"))
        .unwrap()
        .unwrap();
    assert_eq!(datagram.flow.source, "192.0.2.10:41000".parse().unwrap());
    assert_eq!(datagram.flow.destination, "198.18.0.2:53".parse().unwrap());
    assert_eq!(datagram.payload, b"query");
}

#[test]
fn parses_ipv6_tcp_and_udp_tuples() {
    let tcp = parse_ipv6_tcp_packet(&ipv6_tcp_packet(0x02))
        .unwrap()
        .unwrap();
    assert_eq!(tcp.flow.source, "[2001:db8:1::10]:41000".parse().unwrap());
    assert_eq!(
        tcp.flow.destination,
        "[2001:db8:2::20]:443".parse().unwrap()
    );
    assert!(tcp.initial_syn);

    let udp = parse_ipv6_udp_packet(&ipv6_udp_packet(b"query"))
        .unwrap()
        .unwrap();
    assert_eq!(udp.flow.source, "[2001:db8:1::10]:41000".parse().unwrap());
    assert_eq!(udp.flow.destination, "[fd00:6152::2]:53".parse().unwrap());
    assert_eq!(udp.payload, b"query");
}

#[test]
fn encodes_ipv6_udp_reply_and_admin_prohibited() {
    let request = parse_ipv6_udp_packet(&ipv6_udp_packet(b"query"))
        .unwrap()
        .unwrap();
    let reply = encode_ipv6_udp_reply(request.flow, b"response", 1500, 7).unwrap();
    assert_eq!(reply.len(), 1);
    let decoded = parse_ipv6_udp_packet(&reply[0]).unwrap().unwrap();
    assert_eq!(decoded.flow.source, request.flow.destination);
    assert_eq!(decoded.flow.destination, request.flow.source);
    assert_eq!(decoded.payload, b"response");

    let rejected = encode_ipv6_udp_admin_prohibited(request.flow, b"query", 1500).unwrap();
    assert_eq!(rejected[6], 58);
    assert_eq!(&rejected[40..42], &[1, 1]);
    let source: Ipv6Addr = "fd00:6152::2".parse().unwrap();
    let destination: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
    let pseudo = ipv6_pseudo_header(source, destination, rejected.len() - 40, 58).unwrap();
    assert_eq!(internet_checksum(&[&pseudo, &rejected[40..]]), 0);
}

#[test]
fn fragments_oversized_ipv6_udp_reply_for_tun_mtu() {
    let request = parse_ipv6_udp_packet(&ipv6_udp_packet(b"query"))
        .unwrap()
        .unwrap();
    let payload = vec![0x5a; 4_000];
    let fragments = encode_ipv6_udp_reply(request.flow, &payload, 1280, 0x1234_5678)
        .expect("fragment oversized IPv6 UDP reply");
    assert!(fragments.len() > 1);
    assert!(fragments.iter().all(|fragment| fragment.len() <= 1280));
    assert!(fragments.iter().all(|fragment| fragment[6] == 44));

    let mut reassembler = Ipv6FragmentReassembler::default();
    let now = Instant::now();
    let mut reassembled = None;
    for fragment in fragments.into_iter().rev() {
        if let Some(packet) = reassembler.push(fragment, now).unwrap() {
            reassembled = Some(packet);
        }
    }
    let reply = parse_ipv6_udp_packet(&reassembled.expect("all fragments should reassemble"))
        .unwrap()
        .unwrap();
    assert_eq!(reply.flow.source, request.flow.destination);
    assert_eq!(reply.flow.destination, request.flow.source);
    assert_eq!(reply.payload, payload);
}

#[test]
fn parses_bounded_ipv6_extension_headers_and_defers_fragments() {
    let base = ipv6_udp_packet(b"query");
    let mut extended = vec![0u8; base.len() + 8];
    extended[..40].copy_from_slice(&base[..40]);
    extended[4..6].copy_from_slice(&((base.len() - 40 + 8) as u16).to_be_bytes());
    extended[6] = 60;
    extended[40] = 17;
    extended[41] = 0;
    extended[48..].copy_from_slice(&base[40..]);
    assert!(parse_ipv6_udp_packet(&extended).unwrap().is_some());

    extended[6] = 44;
    assert!(parse_ipv6_udp_packet(&extended).unwrap().is_none());
}

#[test]
fn dual_stack_smoltcp_interface_accepts_ipv6_transparent_listener() {
    let config = TunDeviceConfig {
        ipv6_address: Some("fd00:6152::1/64".parse().unwrap()),
        ..TunDeviceConfig::default()
    };
    let mut stack = StackState::new(&config).unwrap();
    let semaphore = Arc::new(Semaphore::new(1));
    let permit = semaphore.try_acquire_owned().unwrap();
    let flow = FlowKey {
        source: "[2001:db8:1::10]:41000".parse().unwrap(),
        destination: "[2001:db8:2::20]:443".parse().unwrap(),
    };
    stack.add_listener(flow, permit).unwrap();
    assert!(stack.flows.contains_key(&flow));
}

#[test]
fn receive_window_widens_within_a_bounded_budget() {
    let shared = Arc::new(SharedStack::new(&TunDeviceConfig::default()).unwrap());
    let wide = TCP_WIDE_RECEIVE_BUDGET / TCP_WIDE_FLOW_BUFFER_BYTES;
    let semaphore = Arc::new(Semaphore::new(wide + 1));
    let flow = |port: u16| FlowKey {
        source: SocketAddr::from(([192, 0, 2, 10], port)),
        destination: "198.18.0.2:443".parse().unwrap(),
    };
    let mut state = shared.lock().unwrap();
    for port in 0..=wide as u16 {
        let permit = Arc::clone(&semaphore).try_acquire_owned().unwrap();
        state.add_listener(flow(40_000 + port), permit).unwrap();
    }
    let rx_capacity =
        |state: &StackState, port: u16| state.flows[&flow(40_000 + port)].socket().recv_capacity();
    let tx_capacity =
        |state: &StackState, port: u16| state.flows[&flow(40_000 + port)].socket().send_capacity();
    assert_eq!(rx_capacity(&state, 0), TCP_WIDE_RECEIVE_BUFFER_SIZE);
    assert_eq!(tx_capacity(&state, 0), TCP_WIDE_RECEIVE_BUFFER_SIZE);
    assert_eq!(state.flows[&flow(40_000)].socket().ack_delay(), None);
    assert_eq!(rx_capacity(&state, wide as u16), TCP_BUFFER_SIZE);
    assert_eq!(tx_capacity(&state, wide as u16), TCP_BUFFER_SIZE);
    assert_eq!(
        state.flows[&flow(40_000 + wide as u16)]
            .socket()
            .ack_delay(),
        None
    );
    assert_eq!(state.wide_receive_bytes, TCP_WIDE_RECEIVE_BUDGET);

    // A closed flow returns its share to the budget.
    let first = state.flows.get_mut(&flow(40_000)).unwrap();
    first.owner_dropped = true;
    first.abort_after_egress = true;
    let StackState { flows, ready, .. } = &mut *state;
    flows
        .get_mut(&flow(40_000))
        .unwrap()
        .schedule(flow(40_000), ready);
    let now = state.now();
    state.poll_egress(&shared, now);
    assert!(!state.flows.contains_key(&flow(40_000)));
    assert_eq!(
        state.wide_receive_bytes,
        TCP_WIDE_RECEIVE_BUDGET - TCP_WIDE_FLOW_BUFFER_BYTES
    );
}

#[test]
fn dropped_stream_releases_its_flow_on_the_next_poll() {
    let shared = Arc::new(SharedStack::new(&TunDeviceConfig::default()).unwrap());
    let semaphore = Arc::new(Semaphore::new(1));
    let permit = Arc::clone(&semaphore).try_acquire_owned().unwrap();
    let flow = FlowKey {
        source: "192.0.2.10:41000".parse().unwrap(),
        destination: "198.18.0.2:443".parse().unwrap(),
    };
    {
        let mut state = shared.lock().unwrap();
        state.add_listener(flow, permit).unwrap();
        state.flows.get_mut(&flow).unwrap().accepted = true;
    }

    drop(TunTcpStream::new(Arc::clone(&shared), flow));
    poll_stack(&shared).unwrap();

    let state = shared.lock().unwrap();
    assert!(!state.flows.contains_key(&flow));
    assert!(state.timers.is_empty());
    assert_eq!(semaphore.available_permits(), 1);
}

#[test]
fn poll_delay_backs_off_when_due_timer_meets_full_tx_queue() {
    let mut state = StackState::new(&TunDeviceConfig::default()).unwrap();
    let semaphore = Arc::new(Semaphore::new(1));
    let permit = semaphore.try_acquire_owned().unwrap();
    let flow = FlowKey {
        source: "192.0.2.10:41000".parse().unwrap(),
        destination: "192.0.2.20:443".parse().unwrap(),
    };
    state.add_listener(flow, permit).unwrap();
    let due = state.now() + smoltcp::time::Duration::from(TCP_HANDSHAKE_TIMEOUT);

    assert_eq!(state.poll_delay(due), Duration::ZERO);

    for _ in 0..MAX_DEVICE_PACKET_QUEUE - 1 {
        state.push_outbound_packet(Vec::new());
    }
    assert_eq!(state.poll_delay(due), Duration::ZERO);

    state.push_outbound_packet(Vec::new());
    assert_eq!(state.poll_delay(due), Duration::from_millis(1));

    let mut batch = DriverBatchBuffers::new(1, 1);
    state.drain_egress_batch(&mut batch);
    assert!(batch.has_tx_ready());
    assert_eq!(state.poll_delay(due), Duration::ZERO);
}

/// An option-free IPv4 TCP segment with valid checksums.
pub(super) fn tcp_segment(
    source: SocketAddrV4,
    destination: SocketAddrV4,
    control: TcpControl,
    seq_number: u32,
    ack_number: Option<u32>,
) -> Vec<u8> {
    tcp_segment_with_window_scale(source, destination, control, seq_number, ack_number, None)
}

/// An IPv4 TCP segment with valid checksums offering `window_scale`.
pub(super) fn tcp_segment_with_window_scale(
    source: SocketAddrV4,
    destination: SocketAddrV4,
    control: TcpControl,
    seq_number: u32,
    ack_number: Option<u32>,
    window_scale: Option<u8>,
) -> Vec<u8> {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv4Repr, TcpPacket, TcpRepr, TcpSeqNumber};

    let tcp = TcpRepr {
        src_port: source.port(),
        dst_port: destination.port(),
        control,
        seq_number: TcpSeqNumber(seq_number as i32),
        ack_number: ack_number.map(|ack| TcpSeqNumber(ack as i32)),
        window_len: 64_240,
        window_scale,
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

/// Each IPv4 TCP segment in `packets` with the address it is sent to.
pub(super) fn tcp_segments(
    packets: &[Vec<u8>],
) -> impl Iterator<Item = (SocketAddrV4, smoltcp::wire::TcpPacket<&[u8]>)> {
    use smoltcp::wire::{Ipv4Packet, TcpPacket};

    packets.iter().filter_map(|packet| {
        let ip = Ipv4Packet::new_checked(packet.as_slice()).ok()?;
        let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
        Some((SocketAddrV4::new(ip.dst_addr(), tcp.dst_port()), tcp))
    })
}

/// The destination and sequence number of each SYN-ACK in `packets`.
pub(super) fn syn_acks(packets: &[Vec<u8>]) -> Vec<(SocketAddrV4, u32)> {
    tcp_segments(packets)
        .filter(|(_, tcp)| tcp.syn() && tcp.ack())
        .map(|(destination, tcp)| (destination, tcp.seq_number().0 as u32))
        .collect()
}

/// The destination of each reset in `packets`.
pub(super) fn resets(packets: &[Vec<u8>]) -> Vec<SocketAddrV4> {
    tcp_segments(packets)
        .filter(|(_, tcp)| tcp.rst())
        .map(|(destination, _)| destination)
        .collect()
}

/// The payload length of each data segment in `packets`.
pub(super) fn payloads(packets: &[Vec<u8>]) -> Vec<usize> {
    tcp_segments(packets)
        .map(|(_, tcp)| tcp.payload().len())
        .filter(|length| *length > 0)
        .collect()
}

/// Captures TCP segments into a stack whose turns the test runs by hand.
pub(super) struct CapturedTcp {
    ip_rewrite: IpRewriteRules,
    metrics: Arc<RuntimeMetrics>,
    pub(super) shared: Arc<SharedStack>,
    pub(super) semaphore: Arc<Semaphore>,
    udp_tx: mpsc::Sender<TunUdpDatagram>,
    icmp_tx: mpsc::Sender<TunIcmpPacket>,
    pub(super) icmp_rx: mpsc::Receiver<TunIcmpPacket>,
    ipv4_fragments: Ipv4FragmentReassembler,
    ipv6_fragments: Ipv6FragmentReassembler,
    ipv6_enabled: bool,
}

impl CapturedTcp {
    pub(super) fn new(connections: usize) -> Self {
        Self::with_config(connections, TunDeviceConfig::default())
    }

    pub(super) fn with_config(connections: usize, config: TunDeviceConfig) -> Self {
        let ipv6_enabled = config.ipv6_address.is_some();
        let (icmp_tx, icmp_rx) = mpsc::channel(4);
        Self {
            ip_rewrite: IpRewriteRules::default(),
            metrics: RuntimeMetrics::new(),
            shared: Arc::new(SharedStack::new(&config).unwrap()),
            semaphore: Arc::new(Semaphore::new(connections)),
            udp_tx: mpsc::channel(1).0,
            icmp_tx,
            icmp_rx,
            ipv4_fragments: Ipv4FragmentReassembler::default(),
            ipv6_fragments: Ipv6FragmentReassembler::default(),
            ipv6_enabled,
        }
    }

    pub(super) fn enqueue(&mut self, packet: Vec<u8>) {
        TunPacketIngress {
            shared: &self.shared,
            semaphore: &self.semaphore,
            udp_tx: &self.udp_tx,
            icmp_tx: &self.icmp_tx,
            ipv4_fragments: &mut self.ipv4_fragments,
            ipv6_fragments: &mut self.ipv6_fragments,
            accepting: true,
            ip_rewrite: &self.ip_rewrite,
            metrics: &self.metrics,
            mtu: TunDeviceConfig::default().mtu as usize,
            ipv6_enabled: self.ipv6_enabled,
        }
        .enqueue(packet)
        .unwrap();
    }

    /// Runs one stack turn and takes the packets it sent.
    pub(super) fn turn(&self) -> (Vec<TunAcceptedConnection>, Vec<Vec<u8>>) {
        let (accepted, _) = poll_stack(&self.shared).unwrap();
        let sent = self.shared.lock().unwrap().device.tx.drain(..).collect();
        (accepted, sent)
    }

    pub(super) fn deliver(
        &mut self,
        packet: Vec<u8>,
    ) -> (Vec<TunAcceptedConnection>, Vec<Vec<u8>>) {
        self.enqueue(packet);
        self.turn()
    }

    /// Completes a handshake from `client`, returning the connection and
    /// the sequence number the stack's first data byte will carry.
    pub(super) fn connect(
        &mut self,
        client: SocketAddrV4,
        destination: SocketAddrV4,
    ) -> (TunAcceptedConnection, u32) {
        let (_, sent) = self.deliver(tcp_segment(
            client,
            destination,
            TcpControl::Syn,
            1_000,
            None,
        ));
        let [(syn_ack_destination, server_sequence)] = syn_acks(&sent)[..] else {
            panic!("expected one SYN-ACK");
        };
        assert_eq!(syn_ack_destination, client);
        let next = server_sequence.wrapping_add(1);
        let (mut accepted, _) = self.deliver(tcp_segment(
            client,
            destination,
            TcpControl::None,
            1_001,
            Some(next),
        ));
        let connection = accepted.pop().expect("handshake completes");
        assert!(accepted.is_empty());
        (connection, next)
    }

    /// Moves the stack's clock forward by `elapsed`.
    pub(super) fn advance(&self, elapsed: Duration) {
        let mut state = self.shared.lock().unwrap();
        state.started = state.started.checked_sub(elapsed).expect("clock start");
    }
}

fn tcp_data_segment(
    source: SocketAddrV4,
    destination: SocketAddrV4,
    seq_number: u32,
    ack_number: u32,
    payload: &[u8],
) -> Vec<u8> {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv4Repr, TcpPacket, TcpRepr, TcpSeqNumber};

    let tcp = TcpRepr {
        src_port: source.port(),
        dst_port: destination.port(),
        control: TcpControl::None,
        seq_number: TcpSeqNumber(seq_number as i32),
        ack_number: Some(TcpSeqNumber(ack_number as i32)),
        window_len: 64_240,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload,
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

fn with_ipv4_options(packet: &[u8], options: [u8; 4]) -> Vec<u8> {
    let mut extended = Vec::with_capacity(packet.len() + 4);
    extended.extend_from_slice(&packet[..20]);
    extended.extend_from_slice(&options);
    extended.extend_from_slice(&packet[20..]);
    extended[0] = 0x46;
    let total_len = u16::try_from(extended.len()).unwrap();
    extended[2..4].copy_from_slice(&total_len.to_be_bytes());
    extended[10..12].fill(0);
    let ip_checksum = internet_checksum(&[&extended[..24]]);
    extended[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
    extended
}

fn wrap_ipv6_extensions(packet: &[u8], headers: &[(u8, usize)]) -> Vec<u8> {
    let final_next = packet[6];
    let ext_total: usize = headers.iter().map(|(_, len)| *len).sum();
    let mut out = Vec::with_capacity(packet.len() + ext_total);
    out.extend_from_slice(&packet[..40]);
    if let Some((first, _)) = headers.first() {
        out[6] = *first;
    }
    let payload_len = u16::try_from(packet.len() - 40 + ext_total).unwrap();
    out[4..6].copy_from_slice(&payload_len.to_be_bytes());
    for (idx, &(kind, len)) in headers.iter().enumerate() {
        let next = headers.get(idx + 1).map_or(final_next, |(next, _)| *next);
        let mut ext = vec![0u8; len];
        ext[0] = next;
        ext[1] = if kind == 51 {
            u8::try_from(len / 4 - 2).unwrap()
        } else {
            u8::try_from(len / 8 - 1).unwrap()
        };
        out.extend_from_slice(&ext);
    }
    out.extend_from_slice(&packet[40..]);
    out
}

#[test]
fn single_pass_classifier_handles_ipv4_and_ipv6_protocols_options_extensions_fragments_and_errors()
{
    // IPv4 TCP flags & initial-SYN discrimination.
    for (flags, expected_syn) in [
        (0x02, true),
        (0x02 | 0x40 | 0x80, true),
        (0x10, false),
        (0x01, false),
        (0x04, false),
        (0x11, false),
        (0x12, false),
        (0x06, false),
        (0x03, false),
    ] {
        let ClassifiedPacket::Tcp(tcp) = classify_packet(&tcp_packet(flags)).unwrap() else {
            panic!("expected IPv4 TCP classification for flags {flags:#x}");
        };
        assert_eq!(tcp.version, IpVersion::V4);
        assert_eq!(tcp.flags, flags);
        assert_eq!(tcp.initial_syn, expected_syn);
        assert_eq!(tcp.flow.source, "192.0.2.10:41000".parse().unwrap());
        assert_eq!(tcp.flow.destination, "198.18.0.2:443".parse().unwrap());
    }

    // IPv4 with IP options (IHL = 6) and trailing link padding past IP total_len.
    let mut with_opts = with_ipv4_options(&tcp_packet(0x02), [1, 1, 1, 0]);
    with_opts.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let ClassifiedPacket::Tcp(tcp_opts) = classify_packet(&with_opts).unwrap() else {
        panic!("expected IPv4 TCP with options");
    };
    assert!(tcp_opts.initial_syn);
    assert_eq!(tcp_opts.version, IpVersion::V4);

    // IPv6 TCP flags & chained extension headers (HopByHop -> Routing -> DestOpts -> AH -> TCP).
    for (flags, expected_syn) in [(0x02, true), (0x10, false), (0x01, false), (0x04, false)] {
        let base = ipv6_tcp_packet(flags);
        let extended = wrap_ipv6_extensions(&base, &[(0, 8), (43, 8), (60, 16), (51, 12)]);
        let ClassifiedPacket::Tcp(tcp) = classify_packet(&extended).unwrap() else {
            panic!("expected IPv6 TCP classification for flags {flags:#x}");
        };
        assert_eq!(tcp.version, IpVersion::V6);
        assert_eq!(tcp.flags, flags);
        assert_eq!(tcp.initial_syn, expected_syn);
        assert_eq!(tcp.flow.source, "[2001:db8:1::10]:41000".parse().unwrap());
        assert_eq!(
            tcp.flow.destination,
            "[2001:db8:2::20]:443".parse().unwrap()
        );
    }

    // IPv4 UDP (valid checksum, zero checksum, IPv4 options).
    let v4_udp = with_ipv4_options(&udp_packet(b"udp-v4"), [1, 1, 1, 0]);
    let ClassifiedPacket::Udp(udp) = classify_packet(&v4_udp).unwrap() else {
        panic!("expected IPv4 UDP");
    };
    assert_eq!(udp.version, IpVersion::V4);
    assert_eq!(udp.flow.source, "192.0.2.10:41000".parse().unwrap());
    assert_eq!(udp.flow.destination, "198.18.0.2:53".parse().unwrap());
    assert_eq!(&v4_udp[udp.payload_start..udp.payload_end], b"udp-v4");

    let mut v4_udp_zero_csum = udp_packet(b"zero");
    v4_udp_zero_csum[26..28].fill(0);
    assert!(matches!(
        classify_packet(&v4_udp_zero_csum).unwrap(),
        ClassifiedPacket::Udp(ClassifiedUdp {
            version: IpVersion::V4,
            ..
        })
    ));

    // IPv6 UDP with extension header; zero UDP checksum must be rejected.
    let v6_udp = wrap_ipv6_extensions(&ipv6_udp_packet(b"udp-v6"), &[(60, 8)]);
    let ClassifiedPacket::Udp(udp6) = classify_packet(&v6_udp).unwrap() else {
        panic!("expected IPv6 UDP");
    };
    assert_eq!(udp6.version, IpVersion::V6);
    assert_eq!(&v6_udp[udp6.payload_start..udp6.payload_end], b"udp-v6");
    let mut bad_v6_udp = ipv6_udp_packet(b"udp-v6");
    bad_v6_udp[46..48].fill(0);
    assert!(classify_packet(&bad_v6_udp).is_err());

    // ICMPv4 (with IP options) and ICMPv6 (with extension header).
    let v4_icmp = with_ipv4_options(&icmp_echo_packet(b"ping4"), [1, 1, 1, 0]);
    let ClassifiedPacket::Icmp(icmp4) = classify_packet(&v4_icmp).unwrap() else {
        panic!("expected ICMPv4");
    };
    assert_eq!(icmp4.version, IpVersion::V4);
    assert_eq!(icmp4.source, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
    assert_eq!(v4_icmp[icmp4.payload_start], 8);
    assert_eq!(
        &v4_icmp[icmp4.payload_start + 8..icmp4.payload_end],
        b"ping4"
    );

    let v6_icmp = wrap_ipv6_extensions(&icmpv6_echo_packet(b"ping6"), &[(0, 8)]);
    let ClassifiedPacket::Icmp(icmp6) = classify_packet(&v6_icmp).unwrap() else {
        panic!("expected ICMPv6");
    };
    assert_eq!(icmp6.version, IpVersion::V6);
    assert_eq!(v6_icmp[icmp6.payload_start], 128);
    assert_eq!(
        &v6_icmp[icmp6.payload_start + 8..icmp6.payload_end],
        b"ping6"
    );

    // IPv4 & IPv6 fragments.
    let mut v4_mf = udp_packet(b"frag");
    v4_mf[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    assert_eq!(
        classify_packet(&v4_mf).unwrap(),
        ClassifiedPacket::Fragment(IpVersion::V4)
    );
    let mut v4_offset = udp_packet(b"frag");
    v4_offset[6..8].copy_from_slice(&0x0001u16.to_be_bytes());
    assert_eq!(
        classify_packet(&v4_offset).unwrap(),
        ClassifiedPacket::Fragment(IpVersion::V4)
    );
    let mut v4_df_frag = udp_packet(b"frag");
    v4_df_frag[6..8].copy_from_slice(&0x6000u16.to_be_bytes());
    assert!(classify_packet(&v4_df_frag).is_err());
    let mut v4_reserved = udp_packet(b"frag");
    v4_reserved[6..8].copy_from_slice(&0x8000u16.to_be_bytes());
    assert!(classify_packet(&v4_reserved).is_err());

    let v6_frags = fragment_ipv6_packet(&ipv6_udp_packet(b"fragmented-payload"), 8, 99, true);
    assert_eq!(
        classify_packet(&v6_frags[0]).unwrap(),
        ClassifiedPacket::Fragment(IpVersion::V6)
    );

    // Unsupported protocols and unknown IP versions.
    assert_eq!(
        classify_packet(&[0x50; 24]).unwrap(),
        ClassifiedPacket::Unsupported
    );
    let mut gre = vec![0u8; 24];
    gre[0] = 0x45;
    gre[2..4].copy_from_slice(&24u16.to_be_bytes());
    gre[9] = 47;
    assert_eq!(
        classify_packet(&gre).unwrap(),
        ClassifiedPacket::Unsupported
    );
    let mut v6_esp = ipv6_tcp_packet(0x02);
    v6_esp[6] = 50;
    assert_eq!(
        classify_packet(&v6_esp).unwrap(),
        ClassifiedPacket::Unsupported
    );
    let mut v6_nonext = ipv6_tcp_packet(0x02);
    v6_nonext[6] = 59;
    assert_eq!(
        classify_packet(&v6_nonext).unwrap(),
        ClassifiedPacket::Unsupported
    );

    // Malformed & truncated packets.
    assert!(classify_packet(&[]).is_err());
    assert!(classify_packet(&[0x45; 19]).is_err());
    assert!(classify_packet(&[0x44; 40]).is_err());
    assert!(classify_packet(&[0x4f; 40]).is_err());
    assert!(classify_packet(&[0x60; 39]).is_err());
    let mut short_total = tcp_packet(0x02);
    short_total[2..4].copy_from_slice(&16u16.to_be_bytes());
    assert!(classify_packet(&short_total).is_err());
    let mut bad_tcp_off = tcp_packet(0x02);
    bad_tcp_off[32] = 0x40;
    assert!(classify_packet(&bad_tcp_off).is_err());
    let mut zero_port = tcp_packet(0x02);
    zero_port[20..22].fill(0);
    assert!(classify_packet(&zero_port).is_err());
    let mut deep_v6 = wrap_ipv6_extensions(
        &ipv6_tcp_packet(0x02),
        &[
            (60, 8),
            (60, 8),
            (60, 8),
            (60, 8),
            (60, 8),
            (60, 8),
            (60, 8),
            (60, 8),
        ],
    );
    assert!(classify_packet(&deep_v6).is_err());
    deep_v6[4..6].copy_from_slice(&u16::MAX.to_be_bytes());
    assert!(classify_packet(&deep_v6).is_err());
}

#[test]
fn batched_ingress_processes_32_tcp_packets_in_one_lock_and_recycles_dropped_buffers() {
    let config = TunDeviceConfig::default();
    let mtu = config.mtu as usize;
    let shared = Arc::new(SharedStack::new(&config).unwrap());
    let semaphore = Arc::new(Semaphore::new(64));
    let (udp_tx, mut udp_rx) = mpsc::channel(8);
    let (icmp_tx, mut icmp_rx) = mpsc::channel(8);
    let mut ipv4_fragments = Ipv4FragmentReassembler::default();
    let mut ipv6_fragments = Ipv6FragmentReassembler::default();
    let rules = IpRewriteRules::default();
    let metrics = RuntimeMetrics::new();
    let mut batch = DriverBatchBuffers::new(TUN_READ_BATCH, TUN_WRITE_BATCH);

    // Seed local buffer pool with reusable 1500-byte buffers covering one full batch plus spares.
    let seeded = TUN_READ_BATCH + 4;
    for _ in 0..seeded {
        batch.recycle_local(Vec::with_capacity(mtu), mtu);
    }
    assert_eq!(batch.local_buffer_count(), seeded);

    let batch_now = Instant::now();
    let mut fragments = (&mut ipv4_fragments, &mut ipv6_fragments);
    let mut dispatch = IngressDispatchContext {
        ip_rewrite: &rules,
        metrics: &metrics,
        mtu,
        ipv6_enabled: false,
        udp_tx: &udp_tx,
        icmp_tx: &icmp_tx,
        fragments: &mut fragments,
        accepting: true,
    };

    // Route dropped IPv6-on-IPv4-only TCP/ICMP + forwarded UDP/ICMP + malformed:
    // every buffer must recycle immediately into `batch` without touching `SharedStack`.
    shared.reset_lock_count();
    let non_tcp_inputs = [
        ipv6_tcp_packet(0x02),
        icmpv6_echo_packet(b"v6-drop"),
        udp_packet(b"v4-udp"),
        icmp_echo_packet(b"v4-icmp"),
        vec![0x45; 10],
    ];
    for raw in non_tcp_inputs {
        let mut buf = batch.take_rx_buffer();
        let ptr = buf.as_ptr();
        buf.clear();
        buf.extend_from_slice(&raw);
        let PacketRoute::Handled(Some(recycled)) =
            route_ingress_packet(&mut dispatch, buf, batch_now)
        else {
            panic!("non-TCP / dropped packet must return Handled(Some(buffer))");
        };
        assert_eq!(recycled.as_ptr(), ptr, "pooled buffer must not leak");
        batch.recycle_local(recycled, mtu);
    }
    assert_eq!(shared.lock_count(), 0);
    assert_eq!(batch.local_buffer_count(), seeded);
    assert!(udp_rx.try_recv().is_ok());
    assert!(icmp_rx.try_recv().is_ok());

    // Stage 32 IPv4 TCP SYNs with zero stack locks.
    let destination: SocketAddrV4 = "198.51.100.2:443".parse().unwrap();
    for idx in 0..TUN_READ_BATCH as u16 {
        let source: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 40_000 + idx);
        let raw = tcp_segment(
            source,
            destination,
            TcpControl::Syn,
            1_000 + u32::from(idx),
            None,
        );
        let mut buf = batch.take_rx_buffer();
        buf.clear();
        buf.extend_from_slice(&raw);
        match route_ingress_packet(&mut dispatch, buf, batch_now) {
            PacketRoute::Tcp { parsed, packet } => batch.stage_tcp(parsed, packet),
            _ => panic!("expected TCP SYN classification"),
        }
    }
    assert_eq!(shared.lock_count(), 0);
    assert_eq!(batch.staged_tcp_len(), TUN_READ_BATCH);

    // Lock #1: commit all 32 TCP packets, poll smoltcp once, drain all 32 SYN-ACKs.
    let outcome = shared
        .lock()
        .unwrap()
        .commit_ingress_batch(&shared, &semaphore, true, &metrics, batch_now, &mut batch);
    assert_eq!(shared.lock_count(), 1);
    assert!(outcome.accepted.is_empty());
    assert_eq!(batch.tx_len(), TUN_READ_BATCH);

    // Write/drain all 32 SYN-ACKs locally with zero stack locks.
    let mut outbound = Vec::with_capacity(TUN_WRITE_BATCH);
    while let Some(pkt) = batch.pop_tx() {
        outbound.push(pkt.clone());
        batch.recycle_local(pkt, mtu);
    }
    assert_eq!(syn_acks(&outbound).len(), TUN_READ_BATCH);
    assert_eq!(shared.lock_count(), 1);

    // Lock #2: egress batch sync recycles the 32 written buffers back into the pool.
    let mut pending_udp = None;
    shared
        .lock()
        .unwrap()
        .sync_driver_turn(&shared, batch_now, true, &mut pending_udp, &mut batch);
    assert_eq!(shared.lock_count(), 2);

    let state = shared.lock().unwrap();
    assert_eq!(state.flows.len(), TUN_READ_BATCH);
    assert_eq!(
        batch.local_buffer_count() + state.device.pool.borrow().len(),
        seeded,
        "all seeded pooled buffers must be accounted for after a full batch RW cycle"
    );
}

#[test]
fn single_packet_ingress_recycles_pooled_buffers_on_ipv6_drop_udp_icmp_and_syn_rejection() {
    let mut captured = CapturedTcp::new(0); // 0 permits so SYN admission rejects.
    let pool_len = |shared: &Arc<SharedStack>| shared.lock().unwrap().device.pool.borrow().len();

    let take_pooled = |shared: &Arc<SharedStack>, raw: &[u8]| {
        let mut buf = Vec::with_capacity(1500);
        buf.extend_from_slice(raw);
        let ptr = buf.as_ptr();
        assert_eq!(pool_len(shared), 0);
        (buf, ptr)
    };

    for (label, raw) in [
        ("ipv6-tcp-on-ipv4-only", ipv6_tcp_packet(0x02)),
        ("ipv6-icmp-on-ipv4-only", icmpv6_echo_packet(b"v6")),
        ("ipv4-udp", udp_packet(b"udp")),
        ("ipv4-icmp", icmp_echo_packet(b"icmp")),
        ("malformed", vec![0x45; 10]),
        ("rejected-syn-no-permit", tcp_packet(0x02)),
    ] {
        let (buf, ptr) = take_pooled(&captured.shared, &raw);
        captured.enqueue(buf);
        let recycled = captured
            .shared
            .lock()
            .unwrap()
            .device
            .try_take_pooled_buffer()
            .unwrap_or_else(|| panic!("{label}: pooled buffer was leaked instead of recycled"));
        assert_eq!(
            recycled.as_ptr(),
            ptr,
            "{label}: exact pooled allocation must be returned"
        );
    }

    // Full ingress queue must also recycle dropped packets instead of leaking.
    let flow = FlowKey {
        source: "192.0.2.10:41000".parse().unwrap(),
        destination: "198.51.100.2:443".parse().unwrap(),
    };
    let mut state = captured.shared.lock().unwrap();
    for _ in 0..MAX_DEVICE_PACKET_QUEUE {
        state.enqueue_ingress(flow, Vec::new());
    }
    let overflow_buf = Vec::with_capacity(1500);
    let overflow_ptr = overflow_buf.as_ptr();
    state.enqueue_ingress(flow, overflow_buf);
    let recycled = state
        .device
        .try_take_pooled_buffer()
        .expect("overflow ingress packet must be recycled");
    assert_eq!(recycled.as_ptr(), overflow_ptr);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn driver_batches_32_packet_rw_cycle_without_per_packet_locks() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let config = TunDeviceConfig::default();
        let mtu = config.mtu as usize;
        let (device, client) = TunDevice::datagram_pair(config.clone()).unwrap();
        device.enable_nonblocking_io().unwrap();
        client.set_nonblocking(true).unwrap();
        let client = tokio::net::UnixDatagram::from_std(client).unwrap();
        let shared = Arc::new(SharedStack::new(&config).unwrap());
        let semaphore = Arc::new(Semaphore::new(64));
        let (accepted, _accepted_rx) = mpsc::unbounded_channel();
        let (udp_incoming, _udp_rx) = mpsc::channel(UDP_PACKET_CHANNEL_SIZE);
        let (_replies, udp_outbound) = mpsc::channel(UDP_PACKET_CHANNEL_SIZE);
        let (icmp_incoming, _icmp_rx) = mpsc::channel(UDP_PACKET_CHANNEL_SIZE);
        let (cmd_tx, commands) = mpsc::unbounded_channel();

        let driver = tokio::spawn(run_tun_driver(
            device,
            Arc::from([Arc::clone(&shared)]),
            0,
            DriverFragments::Local(FragmentReassemblers::default()),
            Arc::clone(&semaphore),
            || TunIngressPolicy {
                udp_priority: true,
                ip_rewrite: Arc::default(),
            },
            DriverChannels {
                accepted,
                udp_incoming,
                udp_outbound,
                icmp_incoming,
                commands,
            },
            TunDriverConfig {
                mtu,
                ipv6_enabled: false,
                metrics: RuntimeMetrics::new(),
            },
        ));

        // Let the driver complete its initial idle turn before measuring.
        tokio::task::yield_now().await;
        shared.reset_lock_count();

        let destination: SocketAddrV4 = "198.51.100.2:443".parse().unwrap();
        for idx in 0..TUN_READ_BATCH as u16 {
            let source = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 45_000 + idx);
            let syn = tcp_segment(
                source,
                destination,
                TcpControl::Syn,
                1_000 + u32::from(idx),
                None,
            );
            client.send(&syn).await.unwrap();
        }

        let mut received = Vec::with_capacity(TUN_READ_BATCH);
        let mut buf = [0u8; 1500];
        while received.len() < TUN_READ_BATCH {
            let len = client.recv(&mut buf).await.unwrap();
            received.push(buf[..len].to_vec());
        }
        assert_eq!(syn_acks(&received).len(), TUN_READ_BATCH);

        let locks = shared.lock_count();
        assert!(
            locks <= 8,
            "batched 32-packet RW cycle took {locks} StackState locks (expected far fewer than 94)"
        );

        let _ = cmd_tx.send(DriverCommand::Shutdown);
        driver.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn syn_admission_rejects_bad_checksums_while_established_traffic_flows_cleanly() {
    tokio::time::timeout(Duration::from_secs(5), async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Bad-checksum IPv4 SYN and IPv6 SYN are rejected before listener creation.
        let mut bad_v4_syn = tcp_segment(
            "192.0.2.20:42000".parse().unwrap(),
            "198.51.100.5:443".parse().unwrap(),
            TcpControl::Syn,
            1_000,
            None,
        );
        bad_v4_syn[36] ^= 0xff;
        assert!(classify_packet(&bad_v4_syn).is_err());

        let mut bad_v4_ip_syn = tcp_segment(
            "192.0.2.20:42001".parse().unwrap(),
            "198.51.100.5:443".parse().unwrap(),
            TcpControl::Syn,
            1_000,
            None,
        );
        bad_v4_ip_syn[10] ^= 0xff;
        assert!(classify_packet(&bad_v4_ip_syn).is_err());

        let mut bad_v6_syn = ipv6_tcp_packet(0x02);
        bad_v6_syn[56] ^= 0xff;
        assert!(classify_packet(&bad_v6_syn).is_err());

        let dual_config = TunDeviceConfig {
            ipv6_address: Some("2001:db8::1/64".parse().unwrap()),
            ..TunDeviceConfig::default()
        };
        let mut stack = CapturedTcp::with_config(2, dual_config);
        stack.enqueue(bad_v4_syn);
        stack.enqueue(bad_v4_ip_syn);
        stack.enqueue(bad_v6_syn);
        let (accepted, sent) = stack.turn();
        assert!(accepted.is_empty());
        assert!(sent.is_empty());
        assert!(stack.shared.lock().unwrap().flows.is_empty());
        assert_eq!(stack.semaphore.available_permits(), 2);

        // 2. Unknown-flow non-SYN with bad TCP checksum skips redundant classifier
        // checksum and is dropped silently by smoltcp (no RST emitted).
        let mut bad_unknown_ack = tcp_segment(
            "192.0.2.30:43000".parse().unwrap(),
            "198.51.100.5:443".parse().unwrap(),
            TcpControl::None,
            2_000,
            Some(9_000),
        );
        bad_unknown_ack[36] ^= 0xff;
        assert!(matches!(
            classify_packet(&bad_unknown_ack),
            Ok(ClassifiedPacket::Tcp(ClassifiedTcp {
                initial_syn: false,
                ..
            }))
        ));
        let (_, sent) = stack.deliver(bad_unknown_ack);
        assert!(
            resets(&sent).is_empty(),
            "smoltcp must drop bad-checksum ACK"
        );

        // 3. Valid established connection: bad-checksum data segment is dropped by
        // smoltcp while valid established payloads flow bidirectionally.
        let client: SocketAddrV4 = "192.0.2.20:42000".parse().unwrap();
        let destination: SocketAddrV4 = "198.51.100.5:443".parse().unwrap();
        let (mut connection, server_next) = stack.connect(client, destination);

        let mut corrupted_data =
            tcp_data_segment(client, destination, 1_001, server_next, b"corrupted!!");
        corrupted_data[36] ^= 0xff;
        assert!(matches!(
            classify_packet(&corrupted_data),
            Ok(ClassifiedPacket::Tcp(ClassifiedTcp {
                initial_syn: false,
                ..
            }))
        ));
        stack.deliver(corrupted_data);
        let mut read_buf = [0u8; 32];
        let mut probe = ReadBuf::new(&mut read_buf);
        let mut cx = TaskContext::from_waker(std::task::Waker::noop());
        assert!(matches!(
            Pin::new(&mut connection.stream).poll_read(&mut cx, &mut probe),
            Poll::Pending
        ));

        // Now deliver a valid established segment and read it cleanly.
        let valid_data = tcp_data_segment(client, destination, 1_001, server_next, b"hello-world");
        stack.deliver(valid_data);
        let read = connection.stream.read(&mut read_buf).await.unwrap();
        assert_eq!(&read_buf[..read], b"hello-world");

        // Write server reply and verify smoltcp emits a valid TCP payload segment.
        connection.stream.write_all(b"reply-ok").await.unwrap();
        let (_, sent) = stack.turn();
        assert_eq!(payloads(&sent), [b"reply-ok".len()]);
    })
    .await
    .unwrap();
}
