use super::tests::*;
use super::*;
use smoltcp::wire::TcpControl;

#[test]
fn reset_handshake_does_not_capture_a_later_flow_to_the_same_destination() {
    let mut stack = CapturedTcp::new(2);
    let destination: SocketAddrV4 = "198.18.0.2:443".parse().unwrap();
    let abandoned: SocketAddrV4 = "192.0.2.10:30000".parse().unwrap();
    let client: SocketAddrV4 = "192.0.2.20:40000".parse().unwrap();

    // A reset in SYN-RECEIVED returns a socket to listening on its
    // destination rather than closing it.
    let (_, sent) = stack.deliver(tcp_segment(
        abandoned,
        destination,
        TcpControl::Syn,
        1_000,
        None,
    ));
    assert_eq!(syn_acks(&sent).len(), 1);
    stack.deliver(tcp_segment(
        abandoned,
        destination,
        TcpControl::Rst,
        1_001,
        None,
    ));
    let (connection, _) = stack.connect(client, destination);

    assert_eq!(connection.source, SocketAddr::V4(client));
}

#[test]
fn handshake_offers_a_scaled_receive_window() {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::TcpRepr;

    let mut stack = CapturedTcp::new(1);
    let destination: SocketAddrV4 = "198.18.0.2:443".parse().unwrap();
    let client: SocketAddrV4 = "192.0.2.20:40000".parse().unwrap();
    let (_, sent) = stack.deliver(tcp_segment_with_window_scale(
        client,
        destination,
        TcpControl::Syn,
        1_000,
        None,
        Some(7),
    ));

    let (_, syn_ack) = tcp_segments(&sent)
        .find(|(_, tcp)| tcp.syn() && tcp.ack())
        .expect("handshake must be answered");
    let syn_ack = TcpRepr::parse(
        &syn_ack,
        &IpAddress::Ipv4(*destination.ip()),
        &IpAddress::Ipv4(*client.ip()),
        &ChecksumCapabilities::ignored(),
    )
    .unwrap();
    let scale = syn_ack
        .window_scale
        .expect("window scaling must be offered");
    assert!(usize::from(syn_ack.window_len) << scale > 64 * 1024);
}

#[test]
fn segment_for_an_unknown_flow_is_answered_with_a_reset() {
    let mut stack = CapturedTcp::new(1);
    let destination: SocketAddrV4 = "198.18.0.2:443".parse().unwrap();
    let client: SocketAddrV4 = "192.0.2.20:40000".parse().unwrap();

    let (accepted, sent) = stack.deliver(tcp_segment(
        client,
        destination,
        TcpControl::None,
        1_001,
        Some(7_001),
    ));

    assert!(accepted.is_empty());
    assert_eq!(resets(&sent), [client]);
    assert!(stack.shared.lock().unwrap().flows.is_empty());
}

#[test]
fn unanswered_handshake_is_reset_and_released_at_its_deadline() {
    let mut stack = CapturedTcp::new(1);
    let destination: SocketAddrV4 = "198.18.0.2:443".parse().unwrap();
    let client: SocketAddrV4 = "192.0.2.20:40000".parse().unwrap();
    let (_, sent) = stack.deliver(tcp_segment(
        client,
        destination,
        TcpControl::Syn,
        1_000,
        None,
    ));
    assert_eq!(syn_acks(&sent).len(), 1);

    stack.advance(TCP_HANDSHAKE_TIMEOUT);
    let (accepted, sent) = stack.turn();

    assert!(accepted.is_empty());
    assert_eq!(resets(&sent), [client]);
    let state = stack.shared.lock().unwrap();
    assert!(state.flows.is_empty());
    assert!(state.timers.is_empty());
    drop(state);
    assert_eq!(stack.semaphore.available_permits(), 1);
}

#[tokio::test]
async fn half_closed_flow_is_reset_when_the_peer_never_finishes() {
    let mut stack = CapturedTcp::new(1);
    let destination: SocketAddrV4 = "198.18.0.2:443".parse().unwrap();
    let client: SocketAddrV4 = "192.0.2.20:40000".parse().unwrap();
    let (connection, _) = stack.connect(client, destination);
    let mut stream = connection.stream;
    tokio::io::AsyncWriteExt::shutdown(&mut stream)
        .await
        .unwrap();
    drop(stream);
    drop(connection.permit);
    let (_, sent) = stack.turn();
    assert!(resets(&sent).is_empty());
    assert_eq!(stack.shared.lock().unwrap().flows.len(), 1);

    stack.advance(TCP_LINGER_TIMEOUT);
    let (_, sent) = stack.turn();

    assert_eq!(resets(&sent), [client]);
    let state = stack.shared.lock().unwrap();
    assert!(state.flows.is_empty());
    assert!(state.timers.is_empty());
    assert_eq!(state.lingering, 0);
}

#[tokio::test]
async fn half_closed_flow_resets_at_once_past_the_lingering_limit() {
    let mut stack = CapturedTcp::new(1);
    let destination: SocketAddrV4 = "198.18.0.2:443".parse().unwrap();
    let client: SocketAddrV4 = "192.0.2.20:40000".parse().unwrap();
    let (connection, _) = stack.connect(client, destination);
    let mut stream = connection.stream;
    tokio::io::AsyncWriteExt::shutdown(&mut stream)
        .await
        .unwrap();
    stack.shared.lock().unwrap().lingering = MAX_LINGERING_FLOWS;
    drop(stream);
    let (_, sent) = stack.turn();

    assert_eq!(resets(&sent), [client]);
    let state = stack.shared.lock().unwrap();
    assert!(state.flows.is_empty());
    assert_eq!(state.lingering, MAX_LINGERING_FLOWS);
}

#[test]
fn flow_key_hash_covers_every_address_and_port() {
    use std::hash::{BuildHasher, RandomState};

    // A field left out of the hash would let one peer crowd its flows
    // into a single bucket by varying that field alone.
    let hasher = RandomState::new();
    let hash = |source: &str, destination: &str| {
        hasher.hash_one(FlowKey {
            source: source.parse().unwrap(),
            destination: destination.parse().unwrap(),
        })
    };
    for [base, variants @ ..] in [
        [
            hash("192.0.2.10:40000", "198.18.0.2:443"),
            hash("192.0.2.11:40000", "198.18.0.2:443"),
            hash("192.0.2.10:40001", "198.18.0.2:443"),
            hash("192.0.2.10:40000", "198.18.0.3:443"),
            hash("192.0.2.10:40000", "198.18.0.2:444"),
        ],
        [
            hash("[2001:db8::10]:40000", "[2001:db8::2]:443"),
            hash("[2001:db8::11]:40000", "[2001:db8::2]:443"),
            hash("[2001:db8::10]:40001", "[2001:db8::2]:443"),
            hash("[2001:db8::10]:40000", "[2001:db8::3]:443"),
            hash("[2001:db8::10]:40000", "[2001:db8::2]:444"),
        ],
    ] {
        assert!(variants.iter().all(|variant| *variant != base));
    }
}

#[test]
fn full_transmit_queue_defers_segments_and_keeps_the_flow_queued() {
    let mut stack = CapturedTcp::new(1);
    let destination: SocketAddrV4 = "198.18.0.2:443".parse().unwrap();
    let client: SocketAddrV4 = "192.0.2.20:40000".parse().unwrap();
    let (mut connection, next) = stack.connect(client, destination);
    let flow = connection.stream.flow;
    // The client sent no MSS option, so this takes two 536-byte segments,
    // and the queue has room for one.
    let written = Pin::new(&mut connection.stream).poll_write(
        &mut TaskContext::from_waker(std::task::Waker::noop()),
        &[7; 1_000],
    );
    assert!(matches!(written, Poll::Ready(Ok(1_000))));
    {
        let mut state = stack.shared.lock().unwrap();
        let room = MAX_DEVICE_PACKET_QUEUE - 1;
        state.device.tx.extend((0..room).map(|_| Vec::new()));
    }

    let (_, delay) = poll_stack(&stack.shared).unwrap();
    stack.enqueue(tcp_segment(
        client,
        destination,
        TcpControl::None,
        1_001,
        Some(next),
    ));
    poll_stack(&stack.shared).unwrap();

    assert_eq!(delay, Duration::from_millis(1));
    {
        let mut state = stack.shared.lock().unwrap();
        assert_eq!(state.ready, [flow]);
        assert_eq!(state.ingress.len(), 1);
        let sent: Vec<Vec<u8>> = state.device.tx.drain(..).collect();
        assert_eq!(payloads(&sent), [536]);
    }
    let (_, sent) = stack.turn();
    assert_eq!(payloads(&sent), [464]);
    let state = stack.shared.lock().unwrap();
    assert!(state.ready.is_empty());
    assert!(state.ingress.is_empty());
}

#[test]
fn parses_and_encodes_ipv4_icmp_echo() {
    let request = parse_ipv4_icmp_packet(&icmp_echo_packet(b"ping"))
        .unwrap()
        .unwrap();
    let TunIcmpPacket::Ipv4 {
        source,
        destination,
        payload,
    } = request
    else {
        panic!("expected IPv4 ICMP packet");
    };
    assert_eq!(source, Ipv4Addr::new(192, 0, 2, 10));
    assert_eq!(destination, Ipv4Addr::new(198, 18, 0, 2));
    assert_eq!(payload[0], 8);

    let mut reply = payload;
    reply[0] = 0;
    reply[2..4].fill(0);
    let checksum = internet_checksum(&[&reply]);
    reply[2..4].copy_from_slice(&checksum.to_be_bytes());
    let packets = encode_ipv4_icmp_packet(destination, source, &reply, 1500, 23).unwrap();
    assert_eq!(packets.len(), 1);
    assert_eq!(&packets[0][12..16], &destination.octets());
    assert_eq!(&packets[0][16..20], &source.octets());
    assert_eq!(packets[0][20], 0);
    assert_eq!(internet_checksum(&[&packets[0][..20]]), 0);
    assert_eq!(internet_checksum(&[&packets[0][20..]]), 0);
}

#[test]
fn rejects_malformed_ipv4_icmp_checksum() {
    let mut packet = icmp_echo_packet(b"ping");
    packet[22] ^= 0xff;
    assert!(parse_ipv4_icmp_packet(&packet).is_err());
}

#[test]
fn parses_and_encodes_ipv6_icmp_echo() {
    let request = parse_ipv6_icmp_packet(&icmpv6_echo_packet(b"ping"))
        .unwrap()
        .unwrap();
    let TunIcmpPacket::Ipv6 {
        source,
        destination,
        mut payload,
    } = request
    else {
        panic!("expected ICMPv6 packet");
    };
    assert_eq!(source, "2001:db8:1::10".parse::<Ipv6Addr>().unwrap());
    assert_eq!(destination, "2001:db8:2::20".parse::<Ipv6Addr>().unwrap());
    assert_eq!(payload[0], 128);

    payload[0] = 129;
    let packets = encode_ipv6_icmp_packet(destination, source, &payload, 1500, 7).unwrap();
    assert_eq!(packets.len(), 1);
    let packet = &packets[0];
    assert_eq!(packet[40], 129);
    assert_eq!(&packet[8..24], &destination.octets());
    assert_eq!(&packet[24..40], &source.octets());
    let pseudo = ipv6_pseudo_header(destination, source, payload.len(), 58).unwrap();
    assert_eq!(internet_checksum(&[&pseudo, &packet[40..]]), 0);
}

#[test]
fn rejects_malformed_ipv6_icmp_checksum() {
    let mut packet = icmpv6_echo_packet(b"ping");
    packet[42] ^= 0xff;
    assert!(parse_ipv6_icmp_packet(&packet).is_err());
}

#[test]
fn encodes_ipv4_udp_reply_with_valid_checksums() {
    let flow = TunUdpFlow {
        source: "192.0.2.10:41000".parse().unwrap(),
        destination: "198.18.0.2:53".parse().unwrap(),
    };
    let packets = encode_ipv4_udp_reply(flow, b"response", 1500, 7).unwrap();
    assert_eq!(packets.len(), 1);
    let packet = &packets[0];
    let reply = parse_ipv4_udp_packet(packet).unwrap().unwrap();
    assert_eq!(reply.flow.source, flow.destination);
    assert_eq!(reply.flow.destination, flow.source);
    assert_eq!(reply.payload, b"response");
    assert_eq!(internet_checksum(&[&packet[..20]]), 0);

    let SocketAddr::V4(source) = flow.source else {
        unreachable!()
    };
    let SocketAddr::V4(destination) = flow.destination else {
        unreachable!()
    };
    let mut pseudo_header = [0u8; 12];
    pseudo_header[..4].copy_from_slice(&destination.ip().octets());
    pseudo_header[4..8].copy_from_slice(&source.ip().octets());
    pseudo_header[9] = 17;
    pseudo_header[10..12].copy_from_slice(&packet[24..26]);
    assert_eq!(internet_checksum(&[&pseudo_header, &packet[20..]]), 0);
}

#[test]
fn encodes_udp_admin_prohibited_with_the_original_tuple() {
    let flow = TunUdpFlow {
        source: "192.0.2.10:41000".parse().unwrap(),
        destination: "198.18.0.2:443".parse().unwrap(),
    };
    let packet = encode_ipv4_udp_admin_prohibited(flow, b"client payload", 1500, 9).unwrap();
    let SocketAddr::V4(source) = flow.source else {
        unreachable!()
    };
    let SocketAddr::V4(destination) = flow.destination else {
        unreachable!()
    };
    assert_eq!(packet[9], 1);
    assert_eq!(&packet[12..16], &destination.ip().octets());
    assert_eq!(&packet[16..20], &source.ip().octets());
    assert_eq!(&packet[20..22], &[3, 13]);
    assert_eq!(internet_checksum(&[&packet[..20]]), 0);
    assert_eq!(internet_checksum(&[&packet[20..]]), 0);
    assert_eq!(&packet[40..44], &source.ip().octets());
    assert_eq!(&packet[44..48], &destination.ip().octets());
    assert_eq!(&packet[48..50], &flow.source.port().to_be_bytes());
    assert_eq!(&packet[50..52], &flow.destination.port().to_be_bytes());
}

#[test]
fn rejects_oversized_udp_reply_and_malformed_udp_length() {
    let flow = TunUdpFlow {
        source: "192.0.2.10:41000".parse().unwrap(),
        destination: "198.18.0.2:53".parse().unwrap(),
    };
    let fragments = encode_ipv4_udp_reply(flow, &[0; 1473], 1500, 0).unwrap();
    assert_eq!(fragments.len(), 2);

    let mut invalid = udp_packet(b"query");
    invalid[24..26].copy_from_slice(&8u16.to_be_bytes());
    assert!(parse_ipv4_udp_packet(&invalid).is_err());
}

#[test]
fn reassembles_out_of_order_ipv4_udp_fragments() {
    let flow = TunUdpFlow {
        source: "192.0.2.10:41000".parse().unwrap(),
        destination: "198.18.0.2:53".parse().unwrap(),
    };
    let payload = vec![0x5a; 4_000];
    let fragments = encode_ipv4_udp_reply(flow, &payload, 1500, 17).unwrap();
    assert_eq!(fragments.len(), 3);
    assert!(
        fragments[..2]
            .iter()
            .all(|fragment| u16::from_be_bytes([fragment[6], fragment[7]]) & 0x2000 != 0)
    );
    assert_eq!(
        u16::from_be_bytes([fragments[2][6], fragments[2][7]]) & 0x2000,
        0
    );
    let mut reassembler = Ipv4FragmentReassembler::default();
    let now = Instant::now();
    assert!(
        reassembler
            .push(fragments[2].clone(), now)
            .unwrap()
            .is_none()
    );
    assert!(
        reassembler
            .push(fragments[0].clone(), now)
            .unwrap()
            .is_none()
    );
    let packet = reassembler
        .push(fragments[1].clone(), now)
        .unwrap()
        .expect("all fragments should complete the packet");
    let datagram = parse_ipv4_udp_packet(&packet).unwrap().unwrap();
    assert_eq!(datagram.flow.source, flow.destination);
    assert_eq!(datagram.flow.destination, flow.source);
    assert_eq!(datagram.payload, payload);
    assert_eq!(internet_checksum(&[&packet[..20]]), 0);
}

#[test]
fn drops_overlapping_and_expired_ipv4_fragment_sets() {
    let flow = TunUdpFlow {
        source: "192.0.2.10:41000".parse().unwrap(),
        destination: "198.18.0.2:53".parse().unwrap(),
    };
    let fragments = encode_ipv4_udp_reply(flow, &[0x33; 2_000], 600, 18).unwrap();
    let mut overlap = fragments[1].clone();
    overlap[6..8].copy_from_slice(&0x2001u16.to_be_bytes());
    overlap[10..12].fill(0);
    let checksum = internet_checksum(&[&overlap[..20]]);
    overlap[10..12].copy_from_slice(&checksum.to_be_bytes());
    let now = Instant::now();
    let mut reassembler = Ipv4FragmentReassembler::default();
    assert!(
        reassembler
            .push(fragments[0].clone(), now)
            .unwrap()
            .is_none()
    );
    assert!(reassembler.push(overlap, now).is_err());
    assert!(reassembler.datagrams.is_empty());
    assert_eq!(reassembler.buffered_bytes, 0);

    assert!(
        reassembler
            .push(fragments[0].clone(), now)
            .unwrap()
            .is_none()
    );
    assert!(
        reassembler
            .push(
                fragments[1].clone(),
                now + IPV4_FRAGMENT_TIMEOUT + Duration::from_millis(1),
            )
            .unwrap()
            .is_none()
    );
    assert_eq!(reassembler.datagrams.len(), 1);
    assert_eq!(reassembler.buffered_bytes, fragments[1].len() - 20);
}

#[test]
fn bounds_eight_byte_ipv4_fragment_storm_by_datagram_and_global_entries() {
    fn fragment(identification: u16, offset_units: u16) -> Vec<u8> {
        let mut packet = vec![0u8; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[4..6].copy_from_slice(&identification.to_be_bytes());
        packet[6..8].copy_from_slice(&(0x2000 | offset_units).to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 10).octets());
        packet[16..20].copy_from_slice(&Ipv4Addr::new(198, 51, 100, 20).octets());
        packet[20..].fill((offset_units & 0xff) as u8);
        let checksum = internet_checksum(&[&packet[..20]]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet
    }

    let now = Instant::now();
    let mut per_datagram = Ipv4FragmentReassembler::default();
    for offset in 0..MAX_IPV4_FRAGMENTS_PER_DATAGRAM as u16 {
        assert!(
            per_datagram
                .push(fragment(0x5050, offset), now)
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(
        per_datagram.buffered_entries,
        MAX_IPV4_FRAGMENTS_PER_DATAGRAM
    );
    assert!(
        per_datagram
            .push(
                fragment(0x5050, MAX_IPV4_FRAGMENTS_PER_DATAGRAM as u16),
                now,
            )
            .is_err()
    );
    assert!(per_datagram.datagrams.is_empty());
    assert_eq!(per_datagram.buffered_entries, 0);
    assert_eq!(per_datagram.buffered_bytes, 0);

    const ENTRIES_PER_DATAGRAM: usize = 512;
    let mut global = Ipv4FragmentReassembler::default();
    for entry in 0..MAX_IPV4_FRAGMENT_ENTRIES {
        let identification = u16::try_from(entry / ENTRIES_PER_DATAGRAM).unwrap();
        let offset = u16::try_from(entry % ENTRIES_PER_DATAGRAM).unwrap();
        assert!(
            global
                .push(fragment(identification, offset), now)
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(global.buffered_entries, MAX_IPV4_FRAGMENT_ENTRIES);
    let next_identification =
        u16::try_from(MAX_IPV4_FRAGMENT_ENTRIES / ENTRIES_PER_DATAGRAM).unwrap();
    assert!(global.push(fragment(next_identification, 0), now).is_err());
    assert_eq!(global.buffered_entries, MAX_IPV4_FRAGMENT_ENTRIES);
}

#[test]
fn reassembles_out_of_order_ipv6_udp_fragments_with_extension_header() {
    let original = ipv6_udp_packet(&vec![0x5a; 256]);
    let fragments = fragment_ipv6_packet(&original, 128, 0x1234_5678, true);
    let mut reassembler = Ipv6FragmentReassembler::default();
    let now = Instant::now();
    assert!(
        reassembler
            .push(fragments[1].clone(), now)
            .unwrap()
            .is_none()
    );
    let packet = reassembler
        .push(fragments[0].clone(), now)
        .unwrap()
        .expect("all IPv6 fragments should complete the packet");
    assert_eq!(packet[6], 60);
    assert_eq!(packet[40], 17);
    let datagram = parse_ipv6_udp_packet(&packet).unwrap().unwrap();
    assert_eq!(datagram.payload, vec![0x5a; 256]);
    assert!(reassembler.datagrams.is_empty());
    assert_eq!(reassembler.buffered_bytes, 0);
}

#[test]
fn normalizes_atomic_ipv6_fragment_before_transport_parsing() {
    let original = ipv6_tcp_packet(0x02);
    let mut fragment = fragment_ipv6_packet(&original, 8, 0x2345_6789, false)[0].clone();
    fragment.extend_from_slice(&original[48..]);
    fragment[42..44].copy_from_slice(&0u16.to_be_bytes());
    fragment[4..6].copy_from_slice(&28u16.to_be_bytes());
    let packet = Ipv6FragmentReassembler::default()
        .push(fragment, Instant::now())
        .unwrap()
        .expect("an atomic fragment should be normalized immediately");
    assert_eq!(packet, original);
    assert!(parse_ipv6_tcp_packet(&packet).unwrap().unwrap().initial_syn);
}

#[test]
fn drops_overlapping_expired_and_conflicting_ipv6_fragment_sets() {
    let original = ipv6_udp_packet(&[0x33; 128]);
    let fragments = fragment_ipv6_packet(&original, 64, 0x3456_789a, false);
    let mut overlap = fragments[1].clone();
    overlap[42..44].copy_from_slice(&0x0001u16.to_be_bytes());
    let now = Instant::now();
    let mut reassembler = Ipv6FragmentReassembler::default();
    assert!(
        reassembler
            .push(fragments[0].clone(), now)
            .unwrap()
            .is_none()
    );
    assert!(reassembler.push(overlap, now).is_err());
    assert!(reassembler.datagrams.is_empty());
    assert_eq!(reassembler.buffered_bytes, 0);

    assert!(
        reassembler
            .push(fragments[0].clone(), now)
            .unwrap()
            .is_none()
    );
    assert!(
        reassembler
            .push(
                fragments[1].clone(),
                now + IPV6_FRAGMENT_TIMEOUT + Duration::from_millis(1),
            )
            .unwrap()
            .is_none()
    );
    assert_eq!(reassembler.datagrams.len(), 1);

    let mut conflicting_final = fragments[1].clone();
    conflicting_final.truncate(conflicting_final.len() - 8);
    let short_payload_len = u16::try_from(conflicting_final.len() - 40).unwrap();
    conflicting_final[4..6].copy_from_slice(&short_payload_len.to_be_bytes());
    assert!(reassembler.push(conflicting_final, now).is_err());
    assert!(reassembler.datagrams.is_empty());
}

#[test]
fn bounds_incomplete_ipv6_fragment_datagrams() {
    let original = ipv6_udp_packet(&[0x44; 64]);
    let now = Instant::now();
    let mut reassembler = Ipv6FragmentReassembler::default();
    for identification in 0..=MAX_IPV6_FRAGMENT_DATAGRAMS as u32 {
        let fragment = fragment_ipv6_packet(&original, 32, identification, false).remove(0);
        assert!(reassembler.push(fragment, now).unwrap().is_none());
    }
    assert_eq!(reassembler.datagrams.len(), MAX_IPV6_FRAGMENT_DATAGRAMS);
    assert!(reassembler.buffered_bytes <= MAX_IPV6_FRAGMENT_BYTES);
}

#[test]
fn bounds_eight_byte_ipv6_fragment_storm_per_datagram() {
    fn fragment(offset_units: u16) -> Vec<u8> {
        let mut packet = vec![0u8; 56];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&16u16.to_be_bytes());
        packet[6] = 44;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&"2001:db8:1::10".parse::<Ipv6Addr>().unwrap().octets());
        packet[24..40].copy_from_slice(&"2001:db8:2::20".parse::<Ipv6Addr>().unwrap().octets());
        packet[40] = 17;
        packet[42..44].copy_from_slice(&((offset_units << 3) | 1).to_be_bytes());
        packet[44..48].copy_from_slice(&0x5050_6060u32.to_be_bytes());
        packet[48..].fill((offset_units & 0xff) as u8);
        packet
    }

    let now = Instant::now();
    let mut reassembler = Ipv6FragmentReassembler::default();
    for offset in 0..MAX_IPV6_FRAGMENTS_PER_DATAGRAM as u16 {
        assert!(reassembler.push(fragment(offset), now).unwrap().is_none());
    }
    assert_eq!(
        reassembler.buffered_entries,
        MAX_IPV6_FRAGMENTS_PER_DATAGRAM
    );
    assert!(
        reassembler
            .push(fragment(MAX_IPV6_FRAGMENTS_PER_DATAGRAM as u16), now)
            .is_err()
    );
    assert!(reassembler.datagrams.is_empty());
    assert_eq!(reassembler.buffered_entries, 0);
    assert_eq!(reassembler.buffered_bytes, 0);
}

#[test]
fn ignores_non_tcp_and_fragmented_ipv4_packets() {
    let mut udp = tcp_packet(0x02);
    udp.truncate(28);
    udp[2..4].copy_from_slice(&28u16.to_be_bytes());
    udp[9] = 17;
    assert_eq!(parse_ipv4_tcp_packet(&udp).unwrap(), None);

    let mut ipv6 = vec![0u8; 40];
    ipv6[0] = 6 << 4;
    assert_eq!(parse_ipv4_tcp_packet(&ipv6).unwrap(), None);

    let mut fragment = tcp_packet(0x02);
    fragment[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    assert_eq!(parse_ipv4_tcp_packet(&fragment).unwrap(), None);
}

#[test]
fn rejects_truncated_ip_and_tcp_headers() {
    assert!(parse_ipv4_tcp_packet(&[0x45; 10]).is_err());
    let mut invalid = tcp_packet(0x02);
    invalid[0] = 0x4f;
    assert!(parse_ipv4_tcp_packet(&invalid).is_err());
    let mut invalid = tcp_packet(0x02);
    invalid[32] = 15 << 4;
    assert!(parse_ipv4_tcp_packet(&invalid).is_err());

    let mut invalid = tcp_packet(0x02);
    invalid[22..24].copy_from_slice(&0u16.to_be_bytes());
    assert!(parse_ipv4_tcp_packet(&invalid).is_err());
}

#[test]
fn queue_device_reuses_packet_buffers_up_to_a_bound() {
    let mut device = QueueDevice::new(1500);
    device.rx.push_back(Vec::with_capacity(1500));
    let (rx, tx) = phy::Device::receive(&mut device, SmolInstant::ZERO).unwrap();
    let received = phy::RxToken::consume(rx, |packet| packet.as_ptr());
    phy::TxToken::consume(tx, 40, |packet| packet.fill(1));
    let sent = device.tx.pop_front().unwrap();
    assert_eq!(
        sent.as_ptr(),
        received,
        "transmit reuses the consumed buffer"
    );
    assert_eq!(sent, [1; 40]);

    device.recycle(Vec::with_capacity(MIN_POOLED_PACKET_CAPACITY * 2));
    assert!(
        device.pool.borrow().is_empty(),
        "oversized buffers are dropped"
    );
    for _ in 0..=MAX_POOLED_PACKET_BUFFERS {
        device.recycle(Vec::with_capacity(1500));
    }
    assert_eq!(device.pool.borrow().len(), MAX_POOLED_PACKET_BUFFERS);
    assert!(device.take_buffer().is_empty());
}

/// Every packet two smoltcp peers transmit during one deterministic session: a
/// transfer that loses a segment, both closes, and a refused connection. All of
/// them are built in pooled buffers filled with `leftover`.
fn session_packets(addresses: [IpCidr; 2], checksum_offload: bool, leftover: u8) -> Vec<Vec<u8>> {
    const MTU: usize = 1500;
    let payload: Vec<u8> = (0..20_001_u32).map(|index| index as u8).collect();
    let server = addresses[1].address();
    let mut peers = addresses.map(|address| {
        let mut device = QueueDevice::with_checksum_offload(MTU, checksum_offload);
        let config = InterfaceConfig::new(HardwareAddress::Ip);
        let mut interface = Interface::new(config, &mut device, SmolInstant::ZERO);
        interface.update_ip_addrs(|addresses| addresses.push(address).unwrap());
        let mut sockets = SocketSet::new(Vec::new());
        let handles = [(); 2].map(|()| {
            let buffer = || tcp::SocketBuffer::new(vec![0; 64 * 1024]);
            sockets.add(tcp::Socket::new(buffer(), buffer()))
        });
        (device, interface, sockets, handles)
    });
    let (_, interface, sockets, handles) = &mut peers[0];
    for (handle, port) in handles.iter().zip([443, 444]) {
        let socket = sockets.get_mut::<tcp::Socket>(*handle);
        socket
            .connect(interface.context(), (server, port), 40_000 + port)
            .unwrap();
    }
    let (_, _, sockets, handles) = &mut peers[1];
    let listener = sockets.get_mut::<tcp::Socket>(handles[0]);
    listener.listen(443).unwrap();

    let mut transmitted = Vec::new();
    let mut received = Vec::new();
    let mut sent = false;
    let mut lost = false;
    for step in 0..300 {
        for side in 0..2 {
            let (device, interface, sockets, handles) = &mut peers[side];
            let pool = std::iter::repeat_with(|| vec![leftover; MTU]);
            device.pool.replace(pool.take(64).collect());
            interface.poll(SmolInstant::from_millis(step * 10), device, sockets);
            let socket = sockets.get_mut::<tcp::Socket>(handles[0]);
            if side == 1 {
                while socket.can_recv() {
                    socket
                        .recv(|data| (data.len(), received.extend_from_slice(data)))
                        .unwrap();
                }
                if socket.state() == tcp::State::CloseWait {
                    socket.close();
                }
            } else if !sent && socket.may_send() {
                assert_eq!(socket.send_slice(&payload), Ok(payload.len()));
                socket.close();
                sent = true;
            }
            let packets: Vec<_> = device.tx.drain(..).collect();
            for packet in &packets {
                if !lost && packet.len() > MTU / 2 {
                    lost = true;
                    continue;
                }
                // Too large to pool, so only `leftover` buffers are reused.
                let mut delivered = Vec::with_capacity(MIN_POOLED_PACKET_CAPACITY * 2);
                delivered.extend_from_slice(packet);
                peers[1 - side].0.push_rx(delivered);
            }
            transmitted.extend(packets);
        }
    }
    assert_eq!(received, payload);
    transmitted
}

#[test]
fn transmitted_packets_never_expose_bytes_left_in_pooled_buffers() {
    let families = [
        ["192.0.2.1/24", "192.0.2.2/24"],
        ["2001:db8::1/64", "2001:db8::2/64"],
    ];
    for family in families {
        let addresses = family.map(|address| address.parse::<IpCidr>().unwrap());
        for checksum_offload in [false, true] {
            let clean = session_packets(addresses, checksum_offload, 0);
            let reused = session_packets(addresses, checksum_offload, 0xff);

            assert!(clean == reused, "{family:?}, offload {checksum_offload}");
            if addresses[0].address().version() == smoltcp::wire::IpVersion::Ipv4 {
                let has = |matches: fn(&smoltcp::wire::TcpPacket<&[u8]>) -> bool| {
                    tcp_segments(&clean).any(|(_, tcp)| matches(&tcp))
                };
                assert!(has(|tcp| tcp.syn() && tcp.header_len() > 20));
                assert!(has(|tcp| !tcp.syn() && tcp.header_len() > 20), "SACK");
                assert!(has(|tcp| tcp.fin()));
                assert!(has(|tcp| tcp.rst()));
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn taking_a_frame_leaves_a_full_size_read_buffer() {
    use crate::runtime::capture::tun::TunPacketFraming::{RawIp, Utun};

    let ipv4 = |len: usize| {
        let mut packet = vec![0x11; len];
        packet[0] = 0x45;
        packet
    };
    for framing in [RawIp, Utun] {
        for len in [40, MIN_SWAPPED_FRAME_LEN - 1, MIN_SWAPPED_FRAME_LEN, 1500] {
            let expected = ipv4(len);
            let (header, header_len) = framing.header(&expected).unwrap();
            let frame = [&header[..header_len], &expected].concat();
            let mut read_buffer = vec![0xee; framing.read_buffer_len(1500)];
            read_buffer[..frame.len()].copy_from_slice(&frame);
            let storage = read_buffer.as_ptr();
            let mut packet = vec![0xff; 900];

            take_frame(framing, &mut read_buffer, frame.len(), &mut packet).unwrap();

            assert!(packet == expected, "{framing:?}, {len} bytes");
            assert_eq!(read_buffer.len(), framing.read_buffer_len(1500));
            assert_eq!(
                packet.as_ptr() == storage,
                framing == RawIp && len >= MIN_SWAPPED_FRAME_LEN,
                "{framing:?}, {len} bytes"
            );
        }
    }

    // An IPv4 packet behind an IPv6 address family, and a cut-off header.
    let mut read_buffer = vec![0; Utun.read_buffer_len(1500)];
    read_buffer[3] = libc::AF_INET6 as u8;
    read_buffer[4..1504].copy_from_slice(&ipv4(1500));
    for read in [1504, 3] {
        assert!(take_frame(Utun, &mut read_buffer, read, &mut Vec::new()).is_err());
        assert_eq!(read_buffer.len(), Utun.read_buffer_len(1500));
    }
}

#[test]
fn queue_device_applies_a_hard_transmit_bound() {
    let mut device = QueueDevice::new(1500);
    for _ in 0..MAX_DEVICE_PACKET_QUEUE {
        device.tx.push_back(vec![0]);
    }
    assert!(phy::Device::transmit(&mut device, SmolInstant::ZERO).is_none());
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn driver_yields_to_tasks_it_wakes_during_a_packet_burst() {
    // More than one task poll's coop budget, and fewer than the relay
    // channel holds, so every datagram is queued rather than dropped.
    const BURST: usize = 200;
    let config = TunDeviceConfig::default();
    let mtu = config.mtu as usize;
    let (device, client) = TunDevice::datagram_pair(config.clone()).unwrap();
    device.enable_nonblocking_io().unwrap();
    let packet = udp_packet(b"burst");
    for _ in 0..BURST {
        client.send(&packet).unwrap();
    }
    let (accepted, _accepted) = mpsc::unbounded_channel();
    let (udp_incoming, mut datagrams) = mpsc::channel(UDP_PACKET_CHANNEL_SIZE);
    let (_replies, udp_outbound) = mpsc::channel(UDP_PACKET_CHANNEL_SIZE);
    let (icmp_incoming, _icmp) = mpsc::channel(UDP_PACKET_CHANNEL_SIZE);
    let (_commands, commands) = mpsc::unbounded_channel();
    let driver = tokio::spawn(run_tun_driver(
        device,
        Arc::new(SharedStack::new(&config).unwrap()),
        Arc::new(Semaphore::new(1)),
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

    datagrams.recv().await.unwrap();
    // The first datagram woke this task; the rest were forwarded before
    // the driver let it run.
    let forwarded = datagrams.len() + 1;
    driver.abort();
    assert!(
        forwarded < BURST,
        "the driver forwarded all {forwarded} datagrams before yielding"
    );
}

#[cfg(target_os = "macos")]
#[tokio::test]
#[ignore = "requires root for macOS ICMP ping sockets"]
async fn privileged_macos_ping_sockets_exchange_ipv4_and_ipv6_echo() {
    assert_eq!(
        std::env::var("SPIKE_MACOS_TUN_TESTS").as_deref(),
        Ok("1"),
        "set SPIKE_MACOS_TUN_TESTS=1 only for a local privileged socket test"
    );
    assert_eq!(unsafe { libc::geteuid() }, 0, "test must run as root");

    let ipv4 = open_icmp_socket(libc::AF_INET, libc::IPPROTO_ICMP, "ICMP").unwrap();
    let mut request = vec![8, 0, 0, 0, 0x12, 0x34, 0x45, 0x67, 1, 2, 3, 4];
    let checksum = internet_checksum(&[&request]);
    request[2..4].copy_from_slice(&checksum.to_be_bytes());
    bind_icmp_socket(&ipv4, IpAddr::V4(Ipv4Addr::LOCALHOST), None).unwrap();
    send_icmp_echo(&ipv4, IpAddr::V4(Ipv4Addr::LOCALHOST), &request)
        .await
        .unwrap();
    let mut buffer = vec![0; 1024];
    let (source, reply) = tokio::time::timeout(
        Duration::from_secs(2),
        receive_icmp_echo(&ipv4, &mut buffer, false),
    )
    .await
    .expect("IPv4 ICMP echo reply timed out")
    .unwrap();
    assert_eq!(source, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(reply[0], 0);
    assert_eq!(&reply[6..8], &request[6..8]);
    let client_v4 = Ipv4Addr::new(198, 18, 0, 2);
    let mut pending = HashMap::from([(
        (source, u16::from_be_bytes([request[6], request[7]])),
        PendingIcmpEcho {
            client: IpAddr::V4(client_v4),
            identifier: [0xaa, 0xbb],
            sequence: [0xcc, 0xdd],
            created_at: Instant::now(),
        },
    )]);
    let (outbound, mut packets) = mpsc::channel(2);
    emit_icmp_reply(source, reply, &mut pending, &outbound, 1500)
        .await
        .unwrap();
    let packet = packets.recv().await.unwrap();
    assert_eq!(&packet[12..16], &Ipv4Addr::LOCALHOST.octets());
    assert_eq!(&packet[16..20], &client_v4.octets());
    assert_eq!(packet[20], 0);
    assert_eq!(&packet[24..26], &[0xaa, 0xbb]);
    assert_eq!(&packet[26..28], &[0xcc, 0xdd]);

    let ipv6 = open_icmp_socket(libc::AF_INET6, libc::IPPROTO_ICMPV6, "ICMPv6").unwrap();
    let request = vec![128, 0, 0, 0, 0x23, 0x45, 0x56, 0x78, 5, 6, 7, 8];
    bind_icmp_socket(&ipv6, IpAddr::V6(Ipv6Addr::LOCALHOST), None).unwrap();
    send_icmp_echo(&ipv6, IpAddr::V6(Ipv6Addr::LOCALHOST), &request)
        .await
        .unwrap();
    let (source, reply) = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let received = receive_icmp_echo(&ipv6, &mut buffer, true).await?;
            if received.1.first() == Some(&129) {
                return Ok::<_, anyhow::Error>(received);
            }
        }
    })
    .await
    .expect("IPv6 ICMP echo reply timed out")
    .unwrap();
    assert_eq!(source, IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert_eq!(reply[0], 129);
    assert_eq!(&reply[6..8], &request[6..8]);
    let client_v6 = "fd00:6152::2".parse::<Ipv6Addr>().unwrap();
    pending.insert(
        (source, u16::from_be_bytes([request[6], request[7]])),
        PendingIcmpEcho {
            client: IpAddr::V6(client_v6),
            identifier: [0xee, 0xff],
            sequence: [0x11, 0x22],
            created_at: Instant::now(),
        },
    );
    emit_icmp_reply(source, reply, &mut pending, &outbound, 1500)
        .await
        .unwrap();
    let packet = packets.recv().await.unwrap();
    assert_eq!(&packet[8..24], &Ipv6Addr::LOCALHOST.octets());
    assert_eq!(&packet[24..40], &client_v6.octets());
    assert_eq!(packet[40], 129);
    assert_eq!(&packet[44..46], &[0xee, 0xff]);
    assert_eq!(&packet[46..48], &[0x11, 0x22]);
}

#[test]
fn ipv4_only_tun_drops_ipv6_icmp_and_tcp_syn_without_dispatching() {
    let mut ipv4_only = CapturedTcp::new(2);
    ipv4_only.enqueue(icmpv6_echo_packet(b"mock-v6"));
    ipv4_only.enqueue(ipv6_tcp_packet(0x02));
    assert!(ipv4_only.icmp_rx.try_recv().is_err());
    assert!(ipv4_only.shared.lock().unwrap().flows.is_empty());
    assert_eq!(ipv4_only.semaphore.available_permits(), 2);

    let dual_config = TunDeviceConfig {
        ipv6_address: Some("fd00:6152::1/64".parse().unwrap()),
        ..TunDeviceConfig::default()
    };
    let mut dual_stack = CapturedTcp::with_config(2, dual_config);
    dual_stack.enqueue(icmpv6_echo_packet(b"mock-v6"));
    dual_stack.enqueue(ipv6_tcp_packet(0x02));
    assert!(matches!(
        dual_stack.icmp_rx.try_recv().unwrap(),
        TunIcmpPacket::Ipv6 { .. }
    ));
    assert_eq!(dual_stack.shared.lock().unwrap().flows.len(), 1);
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
#[tokio::test]
async fn icmp_forwarder_drops_ipv6_echo_without_socket_and_checks_gateway() {
    use crate::profile::{ParseOptions, parse_str};
    use crate::runtime::capture::gateway::{
        GatewayConfig, GatewayRuntimeConfig, GatewayRuntimePolicy,
    };
    use crate::runtime::snapshot::{RuntimeStores, load_snapshot};

    tokio::time::timeout(Duration::from_secs(5), async {
        let root =
            std::env::temp_dir().join(format!("spike-icmp-test-{:x}", rand::random::<u64>()));
        std::fs::create_dir_all(&root).unwrap();
        let profile_path = root.join("profile.conf");
        std::fs::write(
            &profile_path,
            "[General]\nicmp-forwarding = true\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let directories = crate::runtime::RuntimeDirectories {
            cache_dir: root.join("cache"),
            state_dir: root.join("state"),
            runtime_dir: root.join("run"),
        };
        directories.prepare().unwrap();
        let stores = RuntimeStores::open(&profile_path, &directories.state_dir).await;
        let mut snapshot = load_snapshot(
            &profile_path,
            Vec::new(),
            &stores,
            &directories,
            crate::runtime::snapshot::StartupSnapshotOptions::new(
                &Default::default(),
                &crate::runtime::listen::ListenerSecurityConfig::new(Default::default(), false),
                &RuntimeMetrics::new(),
            ),
        )
        .await
        .unwrap();
        let parsed_profile = parse_str(
            "[General]\nicmp-forwarding = true\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let gateway = GatewayRuntimePolicy::activate(
            &parsed_profile,
            &GatewayRuntimeConfig::new(GatewayConfig::default(), []),
        )
        .unwrap();
        Arc::get_mut(&mut snapshot).unwrap().gateway = Some(Arc::new(gateway));
        let state = Arc::new(ArcSwap::from(snapshot));

        let (icmp_tx, icmp_rx) = mpsc::channel(8);
        let (outbound_tx, mut outbound_rx) = mpsc::channel(4);
        let task = tokio::spawn(run_icmp_forwarder_inner(
            icmp_rx,
            outbound_tx,
            state,
            1500,
            None,
            None,
        ));
        let TunIcmpPacket::Ipv6 {
            source: forwarded_v6,
            destination,
            mut payload,
        } = parse_ipv6_icmp_packet(&icmpv6_echo_packet(b"mock"))
            .unwrap()
            .unwrap()
        else {
            panic!("expected ICMPv6 echo");
        };
        let TunIcmpPacket::Ipv4 {
            source: forwarded_v4,
            destination: destination_v4,
            payload: payload_v4,
        } = parse_ipv4_icmp_packet(&icmp_echo_packet(b"mock"))
            .unwrap()
            .unwrap()
        else {
            panic!("expected ICMPv4 echo");
        };
        let local_v6 = Ipv6Addr::LOCALHOST;
        // 1. Non-zero code echo request drops as unsupported before gateway authorization.
        payload[1] = 1;
        icmp_tx
            .send(TunIcmpPacket::Ipv6 {
                source: local_v6,
                destination,
                payload: payload.clone(),
            })
            .await
            .unwrap();
        // 2. Authorized local IPv6 passes gateway.authorize and reaches IPv6 socket lookup.
        payload[1] = 0;
        icmp_tx
            .send(TunIcmpPacket::Ipv6 {
                source: local_v6,
                destination,
                payload: payload.clone(),
            })
            .await
            .unwrap();
        // 3. Unauthorized forwarded IPv6 source is rejected by gateway.authorize before socket lookup.
        icmp_tx
            .send(TunIcmpPacket::Ipv6 {
                source: forwarded_v6,
                destination,
                payload,
            })
            .await
            .unwrap();
        // 4. Unauthorized forwarded IPv4 source is rejected by gateway.authorize before socket lookup.
        icmp_tx
            .send(TunIcmpPacket::Ipv4 {
                source: forwarded_v4,
                destination: destination_v4,
                payload: payload_v4.clone(),
            })
            .await
            .unwrap();
        // 5. Authorized local IPv4 passes gateway.authorize and reaches IPv4 socket lookup.
        icmp_tx
            .send(TunIcmpPacket::Ipv4 {
                source: Ipv4Addr::LOCALHOST,
                destination: destination_v4,
                payload: payload_v4,
            })
            .await
            .unwrap();
        drop(icmp_tx);
        let drops = task.await.unwrap().unwrap();
        assert_eq!(
            drops,
            IcmpForwarderDrops {
                disabled: 0,
                unsupported: 1,
                no_gateway: 0,
                unauthorized: 2,
                no_ipv4_socket: 1,
                no_ipv6_socket: 1,
            }
        );
        assert!(outbound_rx.try_recv().is_err());

        assert!(is_icmp_permission_error(&io::Error::from_raw_os_error(
            libc::EACCES
        )));
        assert!(is_icmp_permission_error(&io::Error::from_raw_os_error(
            libc::EPERM
        )));
        assert!(!is_icmp_permission_error(&io::Error::from_raw_os_error(
            libc::EAFNOSUPPORT
        )));

        stores.fake_ip.prepare_retirement().await.commit();
        std::fs::remove_dir_all(root).unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn fragments_oversized_ipv6_icmp_reply_and_ignores_short_non_icmp_ipv4() {
    let source: Ipv6Addr = "2001:db8:2::20".parse().unwrap();
    let destination: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
    let mut reply = vec![0u8; 8 + 2_000];
    reply[0] = 129;
    reply[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    reply[6..8].copy_from_slice(&0x0009u16.to_be_bytes());
    reply[8..].fill(0x5c);

    let fragments =
        encode_ipv6_icmp_packet(source, destination, &reply, 1280, 0x7788_99aa).unwrap();
    assert!(fragments.len() > 1);
    assert!(fragments.iter().all(|fragment| fragment.len() <= 1280));
    let mut reassembler = Ipv6FragmentReassembler::default();
    let now = Instant::now();
    let mut complete = None;
    for fragment in fragments.into_iter().rev() {
        if let Some(packet) = reassembler.push(fragment, now).unwrap() {
            complete = Some(packet);
        }
    }
    let parsed = parse_ipv6_icmp_packet(&complete.expect("ICMPv6 fragments should reassemble"))
        .unwrap()
        .unwrap();
    assert_eq!(parsed.message_type(), 129);
    assert_eq!(parsed.message_code(), 0);

    // Non-ICMP IPv4 packet shorter than 28 bytes must return Ok(None), not Err.
    let mut short_non_icmp = vec![0u8; 24];
    short_non_icmp[0] = 0x45;
    short_non_icmp[2..4].copy_from_slice(&24u16.to_be_bytes());
    short_non_icmp[9] = 47;
    assert!(parse_ipv4_icmp_packet(&short_non_icmp).unwrap().is_none());
}

#[test]
fn tcp_syn_validation_rejects_invalid_flags_bad_checksums_and_reaps_idle_listeners() {
    assert!(
        parse_ipv4_tcp_packet(&tcp_packet(0x02))
            .unwrap()
            .unwrap()
            .initial_syn
    );
    assert!(
        parse_ipv4_tcp_packet(&tcp_packet(0x02 | 0x40 | 0x80))
            .unwrap()
            .unwrap()
            .initial_syn,
        "SYN with ECN ECE/CWR bits must remain an initial SYN"
    );
    assert!(
        !parse_ipv4_tcp_packet(&tcp_packet(0x02 | 0x04))
            .unwrap()
            .unwrap()
            .initial_syn
    );
    assert!(
        !parse_ipv4_tcp_packet(&tcp_packet(0x02 | 0x01))
            .unwrap()
            .unwrap()
            .initial_syn
    );
    assert!(
        !parse_ipv4_tcp_packet(&tcp_packet(0x02 | 0x10))
            .unwrap()
            .unwrap()
            .initial_syn
    );

    assert!(
        parse_ipv6_tcp_packet(&ipv6_tcp_packet(0x02 | 0x40 | 0x80))
            .unwrap()
            .unwrap()
            .initial_syn
    );
    assert!(
        !parse_ipv6_tcp_packet(&ipv6_tcp_packet(0x02 | 0x04))
            .unwrap()
            .unwrap()
            .initial_syn
    );
    assert!(
        !parse_ipv6_tcp_packet(&ipv6_tcp_packet(0x02 | 0x01))
            .unwrap()
            .unwrap()
            .initial_syn
    );

    let mut bad_ip = tcp_packet(0x02);
    bad_ip[10] ^= 0xff;
    assert!(parse_ipv4_tcp_packet(&bad_ip).is_err());

    let mut bad_tcp_v4 = tcp_packet(0x02);
    bad_tcp_v4[36] ^= 0xff;
    assert!(parse_ipv4_tcp_packet(&bad_tcp_v4).is_err());

    let mut bad_tcp_v6 = ipv6_tcp_packet(0x02);
    bad_tcp_v6[56] ^= 0xff;
    assert!(parse_ipv6_tcp_packet(&bad_tcp_v6).is_err());

    // Delivering SYN|RST must not allocate a listener.
    let mut stack = CapturedTcp::new(1);
    stack.enqueue(tcp_packet(0x02 | 0x04));
    assert!(stack.shared.lock().unwrap().flows.is_empty());
    assert_eq!(stack.semaphore.available_permits(), 1);

    // A listener whose triggering segment leaves it in State::Listen is reaped immediately.
    let flow = FlowKey {
        source: "192.0.2.10:41000".parse().unwrap(),
        destination: "198.51.100.2:443".parse().unwrap(),
    };
    let permit = Arc::clone(&stack.semaphore).try_acquire_owned().unwrap();
    {
        let mut state = stack.shared.lock().unwrap();
        state.add_listener(flow, permit).unwrap();
        let socket = state.flows[&flow].socket();
        assert_eq!(socket.recv_capacity(), TCP_WIDE_RECEIVE_BUFFER_SIZE);
        assert_eq!(socket.send_capacity(), TCP_WIDE_RECEIVE_BUFFER_SIZE);
        assert_eq!(socket.ack_delay(), None);
        assert_eq!(
            socket.timeout(),
            Some(smoltcp::time::Duration::from_secs(60))
        );
        assert_eq!(
            socket.keep_alive(),
            Some(smoltcp::time::Duration::from_secs(30))
        );
        // Enqueue an ACK (not SYN) so smoltcp leaves the listener in State::Listen.
        state.enqueue_ingress(flow, tcp_packet(0x10));
    }
    stack.turn();
    let state = stack.shared.lock().unwrap();
    assert!(!state.flows.contains_key(&flow));
    assert!(state.timers.is_empty());
    assert_eq!(state.wide_receive_bytes, 0);
    drop(state);
    assert_eq!(stack.semaphore.available_permits(), 1);
}

#[tokio::test]
async fn poll_shutdown_waits_for_queued_tx_until_peer_acks() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut stack = CapturedTcp::new(1);
        let destination: SocketAddrV4 = "198.51.100.2:443".parse().unwrap();
        let client: SocketAddrV4 = "192.0.2.20:40000".parse().unwrap();
        let (mut connection, server_seq) = stack.connect(client, destination);
        let payload = b"mock-graceful-shutdown";
        tokio::io::AsyncWriteExt::write_all(&mut connection.stream, payload)
            .await
            .unwrap();

        let waker = std::task::Waker::noop();
        let mut cx = TaskContext::from_waker(waker);
        assert!(matches!(
            Pin::new(&mut connection.stream).poll_shutdown(&mut cx),
            Poll::Pending
        ));

        let (_, sent) = stack.turn();
        assert_eq!(payloads(&sent), [payload.len()]);
        assert!(matches!(
            Pin::new(&mut connection.stream).poll_shutdown(&mut cx),
            Poll::Pending
        ));

        // Peer ACKs the queued payload bytes.
        stack.deliver(tcp_segment(
            client,
            destination,
            TcpControl::None,
            1_001,
            Some(server_seq.wrapping_add(payload.len() as u32)),
        ));
        assert!(matches!(
            Pin::new(&mut connection.stream).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
    })
    .await
    .unwrap();
}

#[test]
fn enqueue_frame_drops_malformed_framing_without_failing_driver() {
    let captured = CapturedTcp::new(1);
    TunPacketIngress {
        shared: &captured.shared,
        semaphore: &captured.semaphore,
        udp_tx: &mpsc::channel(1).0,
        icmp_tx: &mpsc::channel(1).0,
        ipv4_fragments: &mut Ipv4FragmentReassembler::default(),
        ipv6_fragments: &mut Ipv6FragmentReassembler::default(),
        accepting: true,
        ip_rewrite: &IpRewriteRules::default(),
        metrics: &RuntimeMetrics::new(),
        mtu: 1500,
        ipv6_enabled: false,
    }
    .enqueue_frame(TunPacketFraming::Utun, &[0, 0, 0], Vec::with_capacity(64))
    .unwrap();
    assert!(captured.shared.lock().unwrap().flows.is_empty());
}

#[test]
fn fragment_reassemblers_evict_oldest_under_memory_cap_pressure() {
    let base = Instant::now();
    // IPv4: fill to MAX_IPV4_FRAGMENT_BYTES using 64 KiB-sized incomplete datagrams.
    let mut v4 = Ipv4FragmentReassembler::default();
    let v4_chunk_len = 32_768usize;
    let make_v4_frag = |id: u16, offset_units: u16, more: bool, len: usize| {
        let total = 20 + len;
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&id.to_be_bytes());
        let flags = if more { 0x2000 } else { 0 } | offset_units;
        pkt[6..8].copy_from_slice(&flags.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[192, 0, 2, 10]);
        pkt[16..20].copy_from_slice(&[198, 51, 100, 20]);
        let csum = internet_checksum(&[&pkt[..20]]);
        pkt[10..12].copy_from_slice(&csum.to_be_bytes());
        pkt
    };
    let v4_fill_count = MAX_IPV4_FRAGMENT_BYTES / v4_chunk_len;
    for idx in 0..v4_fill_count {
        let now = base + Duration::from_millis(idx as u64);
        assert!(
            v4.push(make_v4_frag(idx as u16, 0, true, v4_chunk_len), now)
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(v4.buffered_bytes, MAX_IPV4_FRAGMENT_BYTES);
    let fresh_now = base + Duration::from_millis(v4_fill_count as u64 + 1);
    assert!(
        v4.push(make_v4_frag(0xeeee, 0, true, 16), fresh_now)
            .unwrap()
            .is_none()
    );
    let completed = v4
        .push(make_v4_frag(0xeeee, 2, false, 8), fresh_now)
        .unwrap()
        .expect("new IPv4 datagram must reassemble after evicting oldest");
    assert_eq!(completed.len(), 20 + 24);
    assert!(v4.buffered_bytes <= MAX_IPV4_FRAGMENT_BYTES);

    // IPv6: fill to MAX_IPV6_FRAGMENT_BYTES and verify oldest eviction admits a new datagram.
    let mut v6 = Ipv6FragmentReassembler::default();
    let v6_chunk_len = 32_768usize;
    let make_v6_frag = |id: u32, offset_units: u16, more: bool, len: usize| {
        let mut pkt = vec![0u8; 48 + len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&((8 + len) as u16).to_be_bytes());
        pkt[6] = 44;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&"2001:db8:1::10".parse::<Ipv6Addr>().unwrap().octets());
        pkt[24..40].copy_from_slice(&"2001:db8:2::20".parse::<Ipv6Addr>().unwrap().octets());
        pkt[40] = 17;
        pkt[42..44].copy_from_slice(&((offset_units << 3) | u16::from(more)).to_be_bytes());
        pkt[44..48].copy_from_slice(&id.to_be_bytes());
        pkt
    };
    let v6_fill_count = MAX_IPV6_FRAGMENT_BYTES / v6_chunk_len;
    for idx in 0..v6_fill_count {
        let now = base + Duration::from_millis(idx as u64);
        assert!(
            v6.push(make_v6_frag(idx as u32, 0, true, v6_chunk_len), now)
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(v6.buffered_bytes, MAX_IPV6_FRAGMENT_BYTES);
    let fresh_now = base + Duration::from_millis(v6_fill_count as u64 + 1);
    assert!(
        v6.push(make_v6_frag(0xdead_beef, 0, true, 16), fresh_now)
            .unwrap()
            .is_none()
    );
    let completed = v6
        .push(make_v6_frag(0xdead_beef, 2, false, 8), fresh_now)
        .unwrap()
        .expect("new IPv6 datagram must reassemble after evicting oldest");
    assert_eq!(completed.len(), 40 + 24);
    assert!(v6.buffered_bytes <= MAX_IPV6_FRAGMENT_BYTES);
}

#[test]
fn ipv6_fragment_reassembly_follows_rfc8200_headers_and_reserved_bits() {
    let original = ipv6_udp_packet(&[0x42; 128]);
    let mut fragments = fragment_ipv6_packet(&original, 64, 0x0102_0304, false);
    // Vary Traffic Class & Hop Limit on fragment 0 vs fragment 1, and set
    // reserved byte & Res bits in both Fragment Headers (RFC 8200 §4.5).
    fragments[0][0] = 0x62;
    fragments[0][1] = 0x80;
    fragments[0][7] = 61;
    fragments[0][41] = 0xab;
    fragments[0][43] |= 0x06;
    fragments[1][0] = 0x60;
    fragments[1][1] = 0x00;
    fragments[1][7] = 59;
    fragments[1][41] = 0xcd;
    fragments[1][43] |= 0x06;

    let mut reassembler = Ipv6FragmentReassembler::default();
    let now = Instant::now();
    assert!(
        reassembler
            .push(fragments[1].clone(), now)
            .unwrap()
            .is_none()
    );
    let reassembled = reassembler
        .push(fragments[0].clone(), now)
        .unwrap()
        .expect("fragments differing in TC/HopLimit and reserved bits must reassemble");
    assert_eq!(reassembled[0], 0x62);
    assert_eq!(reassembled[1], 0x80);
    assert_eq!(reassembled[7], 61);
    let udp = parse_ipv6_udp_packet(&reassembled).unwrap().unwrap();
    assert_eq!(udp.payload, [0x42; 128]);
}

#[test]
fn udp_packet_validation_enforces_checksums_and_icmp_error_size_caps() {
    // IPv4: bad IP header checksum and bad non-zero UDP checksum are rejected;
    // zero UDP checksum is permitted by RFC 768.
    let mut bad_ip = udp_packet(b"mock");
    bad_ip[10] ^= 0xff;
    assert!(parse_ipv4_udp_packet(&bad_ip).is_err());

    let mut bad_udp = udp_packet(b"mock");
    bad_udp[26] ^= 0xff;
    assert!(parse_ipv4_udp_packet(&bad_udp).is_err());

    let mut zero_udp = udp_packet(b"mock");
    zero_udp[26..28].fill(0);
    assert_eq!(
        parse_ipv4_udp_packet(&zero_udp).unwrap().unwrap().payload,
        b"mock"
    );

    // IPv6: zero UDP checksum is rejected even if the one's-complement sum with
    // 0x0000 evaluates to 0 (RFC 8200 §8.1).
    let mut v6_zero = ipv6_udp_packet(&[0, 0]);
    v6_zero[46..48].fill(0);
    let source: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
    let destination: Ipv6Addr = "fd00:6152::2".parse().unwrap();
    let pseudo = ipv6_pseudo_header(source, destination, v6_zero.len() - 40, 17).unwrap();
    let complement = internet_checksum(&[&pseudo, &v6_zero[40..]]);
    v6_zero[48..50].copy_from_slice(&complement.to_be_bytes());
    assert_eq!(internet_checksum(&[&pseudo, &v6_zero[40..]]), 0);
    assert!(parse_ipv6_udp_packet(&v6_zero).is_err());

    // ICMP error size caps: IPv4 <= mtu.min(576), IPv6 <= mtu.min(1280).
    let v4_err = encode_ipv4_udp_admin_prohibited(
        TunUdpFlow {
            source: "192.0.2.10:41000".parse().unwrap(),
            destination: "198.51.100.2:443".parse().unwrap(),
        },
        &[0xaa; 2_000],
        1500,
        1,
    )
    .unwrap();
    assert_eq!(v4_err.len(), 576);

    let v6_err = encode_ipv6_udp_admin_prohibited(
        TunUdpFlow {
            source: "[2001:db8:1::10]:41000".parse().unwrap(),
            destination: "[2001:db8:2::20]:443".parse().unwrap(),
        },
        &[0xaa; 2_000],
        1500,
    )
    .unwrap();
    assert_eq!(v6_err.len(), 1280);
}

#[test]
fn poll_delay_returns_zero_for_immediately_due_timers() {
    let mut state = StackState::new(&TunDeviceConfig::default()).unwrap();
    let flow = FlowKey {
        source: "192.0.2.10:41000".parse().unwrap(),
        destination: "198.51.100.2:443".parse().unwrap(),
    };
    let now = SmolInstant::from_millis(500);

    // No timers -> MAX_DRIVER_SLEEP.
    assert_eq!(state.poll_delay(now), MAX_DRIVER_SLEEP);

    // Due now (`deadline == now`) -> Duration::ZERO, never clamped to 1ms.
    state.timers.insert((now, flow));
    assert_eq!(state.poll_delay(now), Duration::ZERO);

    // Overdue (`deadline < now`, e.g. smoltcp PollAt::Now / ZERO) -> Duration::ZERO.
    state.timers.clear();
    state.timers.insert((SmolInstant::ZERO, flow));
    assert_eq!(state.poll_delay(now), Duration::ZERO);

    // Future timer -> exact milliseconds up to 1_000ms.
    state.timers.clear();
    state.timers.insert((SmolInstant::from_millis(525), flow));
    assert_eq!(state.poll_delay(now), Duration::from_millis(25));

    // Distant future timer -> clamped to 1_000ms.
    state.timers.clear();
    state.timers.insert((SmolInstant::from_millis(5_000), flow));
    assert_eq!(state.poll_delay(now), Duration::from_millis(1_000));

    // Sub-millisecond future timer -> 1ms so integer-ms clock does not busy-spin.
    state.timers.clear();
    state
        .timers
        .insert((SmolInstant::from_micros(500_500), flow));
    assert_eq!(state.poll_delay(now), Duration::from_millis(1));
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
#[test]
fn icmp_socket_binding_skips_redundant_setsockopt_and_reopens_on_unbind_eperm() {
    use std::cell::Cell;

    let setsockopt_calls = Cell::new(0usize);
    let reopen_calls = Cell::new(0usize);
    let mut socket = BoundIcmpSocket::new(10u32);

    // Repeated `None` bindings on an initially unbound socket must invoke 0 setsockopt calls.
    for _ in 0..5 {
        socket
            .ensure_bound(
                None,
                |_sock, _iface| {
                    setsockopt_calls.set(setsockopt_calls.get() + 1);
                    Ok(())
                },
                || {
                    reopen_calls.set(reopen_calls.get() + 1);
                    Ok(99u32)
                },
            )
            .unwrap();
    }
    assert_eq!(setsockopt_calls.get(), 0);
    assert_eq!(reopen_calls.get(), 0);
    assert_eq!(socket.bound_interface(), None);
    assert_eq!(*socket.socket(), 10);

    // Binding None -> Some("eth0") calls setsockopt once; repeating Some("eth0") calls it 0 more times.
    for _ in 0..4 {
        socket
            .ensure_bound(
                Some("eth0"),
                |sock, iface| {
                    assert_eq!(*sock, 10);
                    assert_eq!(iface, Some("eth0"));
                    setsockopt_calls.set(setsockopt_calls.get() + 1);
                    Ok(())
                },
                || panic!("reopen must not run when binding to a named interface"),
            )
            .unwrap();
    }
    assert_eq!(setsockopt_calls.get(), 1);
    assert_eq!(socket.bound_interface(), Some("eth0"));

    // Failed non-permission rebind to another interface does not reopen or overwrite the tracked binding.
    let err = socket
        .ensure_bound(
            Some("eth1"),
            |_sock, iface| {
                assert_eq!(iface, Some("eth1"));
                setsockopt_calls.set(setsockopt_calls.get() + 1);
                Err(io::Error::from_raw_os_error(libc::ENODEV)).context("mock interface missing")
            },
            || panic!("reopen must not run on non-permission rebind failure"),
        )
        .unwrap_err();
    assert!(err.to_string().contains("mock interface missing"));
    assert_eq!(setsockopt_calls.get(), 2);
    assert_eq!(socket.bound_interface(), Some("eth0"));

    // Unbinding Some("eth0") -> None returning EPERM recreates an unbound socket and clears state.
    socket
        .ensure_bound(
            None,
            |sock, iface| {
                assert_eq!(*sock, 10);
                assert_eq!(iface, None);
                setsockopt_calls.set(setsockopt_calls.get() + 1);
                Err(io::Error::from_raw_os_error(libc::EPERM)).context("mock unbind denied")
            },
            || {
                reopen_calls.set(reopen_calls.get() + 1);
                Ok(20u32)
            },
        )
        .unwrap();
    assert_eq!(setsockopt_calls.get(), 3);
    assert_eq!(reopen_calls.get(), 1);
    assert_eq!(*socket.socket(), 20);
    assert_eq!(socket.bound_interface(), None);

    // Subsequent `None` requests on the reopened unbound socket invoke 0 additional setsockopt calls.
    for _ in 0..3 {
        socket
            .ensure_bound(
                None,
                |_sock, _iface| {
                    setsockopt_calls.set(setsockopt_calls.get() + 1);
                    Ok(())
                },
                || panic!("reopen must not run when already unbound"),
            )
            .unwrap();
    }
    assert_eq!(setsockopt_calls.get(), 3);
    assert_eq!(reopen_calls.get(), 1);
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
#[test]
fn icmp_socket_binding_rebinds_on_ifindex_change_and_send_error_invalidation() {
    use std::cell::Cell;

    let base = Instant::now();
    let current_ifindex = Cell::new(Some(5u32));
    let resolve_calls = Cell::new(0usize);
    let setsockopt_calls = Cell::new(0usize);
    let reopen_calls = Cell::new(0usize);
    let resolve = |name: &str| {
        assert_eq!(name, "ppp0");
        resolve_calls.set(resolve_calls.get() + 1);
        current_ifindex.get()
    };
    let ok_bind = |expected_sock: u32| {
        let setsockopt_calls = &setsockopt_calls;
        move |sock: &u32, iface: Option<&str>| {
            assert_eq!(*sock, expected_sock);
            assert_eq!(iface, Some("ppp0"));
            setsockopt_calls.set(setsockopt_calls.get() + 1);
            Ok(())
        }
    };
    let no_reopen = || -> Result<u32> { panic!("reopen not expected") };
    let mut socket = BoundIcmpSocket::new(10u32);

    // Initial bind resolves ifindex and invokes setsockopt once.
    socket
        .ensure_bound_with(Some("ppp0"), base, resolve, ok_bind(10), no_reopen)
        .unwrap();
    assert_eq!((resolve_calls.get(), setsockopt_calls.get()), (1, 1));
    assert_eq!(socket.bound_interface(), Some("ppp0"));

    // Within 1s, repeated binding to the same name makes 0 resolve and 0 setsockopt calls.
    socket
        .ensure_bound_with(
            Some("ppp0"),
            base + Duration::from_millis(500),
            resolve,
            ok_bind(10),
            no_reopen,
        )
        .unwrap();
    assert_eq!((resolve_calls.get(), setsockopt_calls.get()), (1, 1));

    // After 1s with unchanged ifindex, recheck runs once and skips setsockopt.
    socket
        .ensure_bound_with(
            Some("ppp0"),
            base + Duration::from_secs(1),
            resolve,
            ok_bind(10),
            no_reopen,
        )
        .unwrap();
    assert_eq!((resolve_calls.get(), setsockopt_calls.get()), (2, 1));

    // Same interface name recreated with a new ifindex triggers a rebind cleanly.
    current_ifindex.set(Some(9));
    socket
        .ensure_bound_with(
            Some("ppp0"),
            base + Duration::from_secs(2),
            resolve,
            ok_bind(10),
            no_reopen,
        )
        .unwrap();
    assert_eq!((resolve_calls.get(), setsockopt_calls.get()), (3, 2));
    assert_eq!(socket.bound_interface(), Some("ppp0"));

    // Vanished interface (ifindex becomes 0 / None) forces a rebind attempt rather than a stale hit.
    current_ifindex.set(None);
    let vanish_err = socket
        .ensure_bound_with(
            Some("ppp0"),
            base + Duration::from_secs(3),
            resolve,
            |_, _| {
                setsockopt_calls.set(setsockopt_calls.get() + 1);
                Err(io::Error::from_raw_os_error(libc::ENODEV)).context("ppp0 vanished")
            },
            no_reopen,
        )
        .unwrap_err();
    assert!(vanish_err.to_string().contains("ppp0 vanished"));
    assert_eq!((resolve_calls.get(), setsockopt_calls.get()), (4, 3));

    // Send-error classification separates interface errors from destination-unreachable errors.
    let (os, kind) = (io::Error::from_raw_os_error, io::Error::from);
    for (io_err, is_iface, is_unreach) in [
        (os(libc::ENODEV), true, false),
        (os(libc::ENXIO), true, false),
        (os(libc::EADDRNOTAVAIL), true, false),
        (os(libc::ENETDOWN), true, false),
        (kind(io::ErrorKind::AddrNotAvailable), true, false),
        (kind(io::ErrorKind::NetworkDown), true, false),
        (os(libc::ENETUNREACH), false, true),
        (os(libc::EHOSTUNREACH), false, true),
        (kind(io::ErrorKind::NetworkUnreachable), false, true),
        (kind(io::ErrorKind::HostUnreachable), false, true),
        (os(libc::EINVAL), false, false),
        (os(libc::EAFNOSUPPORT), false, false),
        (os(libc::EAGAIN), false, false),
    ] {
        assert_eq!(is_icmp_destination_unreachable_error(&io_err), is_unreach);
        let err = anyhow::Error::new(io_err).context("send ICMP echo");
        assert_eq!(is_icmp_binding_invalidation_error(&err), is_iface);
    }

    // `invalidate_binding()` after ENODEV forces an immediate rebind even < 1s later.
    current_ifindex.set(Some(9));
    socket.invalidate_binding();
    assert_eq!(socket.bound_interface(), None);
    socket
        .ensure_bound_with(
            Some("ppp0"),
            base + Duration::from_millis(2_100),
            resolve,
            ok_bind(10),
            no_reopen,
        )
        .unwrap();
    assert_eq!((resolve_calls.get(), setsockopt_calls.get()), (5, 4));
    assert_eq!(socket.bound_interface(), Some("ppp0"));

    // After ENXIO invalidation on unprivileged Linux 5.7+, rebind EPERM reopens & binds cleanly.
    current_ifindex.set(Some(12));
    socket.invalidate_binding();
    socket
        .ensure_bound_with(
            Some("ppp0"),
            base + Duration::from_millis(2_200),
            resolve,
            |sock, iface| {
                assert_eq!(iface, Some("ppp0"));
                setsockopt_calls.set(setsockopt_calls.get() + 1);
                if *sock == 10 {
                    Err(io::Error::from_raw_os_error(libc::EPERM)).context("old socket bound")
                } else {
                    assert_eq!(*sock, 20);
                    Ok(())
                }
            },
            || {
                reopen_calls.set(reopen_calls.get() + 1);
                Ok(20u32)
            },
        )
        .unwrap();
    assert_eq!((setsockopt_calls.get(), reopen_calls.get()), (6, 1));
    assert_eq!(*socket.socket(), 20);
    assert_eq!(socket.bound_interface(), Some("ppp0"));

    // Invalidation followed by target = None must still clear kernel binding (reopening on EPERM).
    socket.invalidate_binding();
    socket
        .ensure_bound_with(
            None,
            base + Duration::from_millis(2_300),
            |_| panic!("resolve_ifindex must not run for None"),
            |sock, iface| {
                assert_eq!((*sock, iface), (20, None));
                setsockopt_calls.set(setsockopt_calls.get() + 1);
                Err(io::Error::from_raw_os_error(libc::EPERM)).context("unbind denied")
            },
            || {
                reopen_calls.set(reopen_calls.get() + 1);
                Ok(30u32)
            },
        )
        .unwrap();
    assert_eq!((*socket.socket(), reopen_calls.get()), (30, 2));
    assert_eq!(socket.bound_interface(), None);

    // Invalidating an already-unbound socket keeps repeated `None` at 0 syscalls.
    socket.invalidate_binding();
    socket
        .ensure_bound_with(
            None,
            base + Duration::from_millis(2_400),
            |_| panic!("resolve_ifindex must not run for None"),
            |_, _| panic!("setsockopt must not run when already unbound"),
            no_reopen,
        )
        .unwrap();
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
#[test]
fn icmp_socket_rebind_between_interfaces_reopens_on_eperm_without_corrupting_state() {
    use std::cell::Cell;

    let base = Instant::now();
    let resolve = |name: &str| match name {
        "eth0" => Some(2),
        "eth1" => Some(3),
        _ => None,
    };
    let no_reopen = || -> Result<u32> { panic!("reopen not expected") };

    // Initial bind None -> Some("eth0") returning EPERM must not reopen an already-unbound socket.
    let mut unbound = BoundIcmpSocket::new(1u32);
    let initial_err = unbound
        .ensure_bound_with(
            Some("eth0"),
            base,
            resolve,
            |sock, iface| {
                assert_eq!((*sock, iface), (1, Some("eth0")));
                Err(io::Error::from_raw_os_error(libc::EPERM)).context("initial bind denied")
            },
            no_reopen,
        )
        .unwrap_err();
    assert!(initial_err.to_string().contains("initial bind denied"));
    assert_eq!((*unbound.socket(), unbound.bound_interface()), (1, None));

    // Bind None -> Some("eth0") cleanly.
    let mut socket = BoundIcmpSocket::new(10u32);
    socket
        .ensure_bound_with(Some("eth0"), base, resolve, |_, _| Ok(()), no_reopen)
        .unwrap();
    assert_eq!(
        (*socket.socket(), socket.bound_interface()),
        (10, Some("eth0"))
    );

    // Rebind A -> B returning EPERM reopens, then if binding B on the reopened socket fails,
    // the original socket and cached binding to A remain intact.
    let bind_attempts = Cell::new(0usize);
    let reopen_attempts = Cell::new(0usize);
    let failed_new_bind = socket
        .ensure_bound_with(
            Some("eth1"),
            base + Duration::from_millis(100),
            resolve,
            |sock, iface| {
                assert_eq!(iface, Some("eth1"));
                bind_attempts.set(bind_attempts.get() + 1);
                if *sock == 10 {
                    Err(io::Error::from_raw_os_error(libc::EPERM)).context("rebind denied")
                } else {
                    assert_eq!(*sock, 20);
                    Err(io::Error::from_raw_os_error(libc::ENODEV)).context("eth1 missing")
                }
            },
            || {
                reopen_attempts.set(reopen_attempts.get() + 1);
                Ok(20u32)
            },
        )
        .unwrap_err();
    assert!(failed_new_bind.to_string().contains("eth1"));
    assert_eq!((bind_attempts.get(), reopen_attempts.get()), (2, 1));
    assert_eq!(
        (*socket.socket(), socket.bound_interface()),
        (10, Some("eth0"))
    );

    // Cached `eth0` binding is still valid after the failed A -> B attempt.
    socket
        .ensure_bound_with(
            Some("eth0"),
            base + Duration::from_millis(200),
            resolve,
            |_, _| panic!("cached eth0 binding must remain intact"),
            no_reopen,
        )
        .unwrap();

    // Rebind A -> B where reopen itself fails also leaves cached state untouched.
    let failed_reopen = socket
        .ensure_bound_with(
            Some("eth1"),
            base + Duration::from_millis(250),
            resolve,
            |sock, _| {
                assert_eq!(*sock, 10);
                Err(io::Error::from_raw_os_error(libc::EPERM)).context("rebind denied")
            },
            || Err(io::Error::from_raw_os_error(libc::EMFILE)).context("fd limit reached"),
        )
        .unwrap_err();
    assert!(failed_reopen.to_string().contains("recreate ICMP socket"));
    assert_eq!(
        (*socket.socket(), socket.bound_interface()),
        (10, Some("eth0"))
    );

    // Rebind A -> B returning EPERM reopens a fresh socket and binds it to B when both succeed.
    let succeed_bind_attempts = Cell::new(0usize);
    let succeed_reopen_attempts = Cell::new(0usize);
    socket
        .ensure_bound_with(
            Some("eth1"),
            base + Duration::from_millis(300),
            resolve,
            |sock, iface| {
                assert_eq!(iface, Some("eth1"));
                succeed_bind_attempts.set(succeed_bind_attempts.get() + 1);
                if *sock == 10 {
                    Err(io::Error::from_raw_os_error(libc::EPERM)).context("rebind denied")
                } else {
                    assert_eq!(*sock, 30);
                    Ok(())
                }
            },
            || {
                succeed_reopen_attempts.set(succeed_reopen_attempts.get() + 1);
                Ok(30u32)
            },
        )
        .unwrap();
    assert_eq!(
        (succeed_bind_attempts.get(), succeed_reopen_attempts.get()),
        (2, 1)
    );
    assert_eq!(
        (*socket.socket(), socket.bound_interface()),
        (30, Some("eth1"))
    );

    // Subsequent calls for B hit cache with 0 syscalls.
    socket
        .ensure_bound_with(
            Some("eth1"),
            base + Duration::from_millis(400),
            resolve,
            |_, _| panic!("setsockopt must not run when already bound to eth1"),
            no_reopen,
        )
        .unwrap();
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
#[test]
fn icmp_destination_unreachable_keeps_healthy_binding_and_rebinds_on_change() {
    use std::cell::Cell;

    let (base, ifindex) = (Instant::now(), Cell::new(Some(5u32)));
    let (bind_calls, reopen_calls) = (Cell::new(0usize), Cell::new(0usize));
    let raw = |code| anyhow::Error::new(io::Error::from_raw_os_error(code)).context("send");
    let resolve = |_: &str| ifindex.get();
    let eperm_rebind = |sock: &u32, _: Option<&str>| {
        bind_calls.set(bind_calls.get() + 1);
        (*sock != 10)
            .then_some(())
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EPERM))
            .context("bound")
    };
    let reopen = || {
        reopen_calls.set(reopen_calls.get() + 1);
        Ok(20u32)
    };
    let mut sock = BoundIcmpSocket::new(10u32);
    sock.ensure_bound_with(Some("ppp0"), base, resolve, |_, _| Ok(()), reopen)
        .unwrap();
    let rebind = |s: &mut BoundIcmpSocket<u32>, ms| {
        let at = base + Duration::from_millis(ms);
        s.ensure_bound_with(Some("ppp0"), at, resolve, eperm_rebind, reopen)
            .unwrap();
    };

    // Unchanged ifindex: ENETUNREACH / EHOSTUNREACH never invalidate, rebind, or reopen on EPERM.
    for io_err in [
        io::Error::from_raw_os_error(libc::ENETUNREACH),
        io::Error::from_raw_os_error(libc::EHOSTUNREACH),
        io::Error::from(io::ErrorKind::NetworkUnreachable),
        io::Error::from(io::ErrorKind::HostUnreachable),
    ] {
        sock.handle_send_error_with(&anyhow::Error::new(io_err).context("send"), resolve);
        assert_eq!(sock.bound_interface(), Some("ppp0"));
        rebind(&mut sock, 100);
    }
    rebind(&mut sock, 1_100);
    sock.handle_send_error_with(&raw(libc::EINVAL), |_| panic!("EINVAL skips ifindex"));
    assert_eq!(
        (*sock.socket(), bind_calls.get(), reopen_calls.get()),
        (10, 0, 0)
    );

    // Changed ifindex: ENETUNREACH invalidates and rebinds (reopening on EPERM).
    ifindex.set(Some(9));
    sock.handle_send_error_with(&raw(libc::ENETUNREACH), resolve);
    assert_eq!(sock.bound_interface(), None);
    rebind(&mut sock, 1_200);
    assert_eq!((*sock.socket(), sock.bound_interface()), (20, Some("ppp0")));
    assert_eq!((bind_calls.get(), reopen_calls.get()), (2, 1));

    // Vanished ifindex (None) on EHOSTUNREACH and ENODEV both invalidate immediately.
    ifindex.set(None);
    sock.handle_send_error_with(&raw(libc::EHOSTUNREACH), resolve);
    assert_eq!(sock.bound_interface(), None);
    ifindex.set(Some(11));
    rebind(&mut sock, 1_300);
    sock.handle_send_error_with(&raw(libc::ENODEV), |_| panic!("ENODEV skips ifindex"));
    assert_eq!(sock.bound_interface(), None);
}
