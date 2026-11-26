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
    let packet = encode_ipv6_icmp_packet(destination, source, &payload, 1500).unwrap();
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

    let mut conflicting = fragments[0].clone();
    conflicting[7] = 63;
    assert!(reassembler.push(conflicting, now).is_err());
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
