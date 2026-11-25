//! Destination actions at raw IP ingress, before flow creation or reassembly.

use crate::profile::{IpRewriteAction, IpRewriteRules};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    Icmpv4Message, Icmpv4Packet, Icmpv6Message, Icmpv6Packet, IpAddress, IpProtocol, Ipv4Packet,
    Ipv4Repr, Ipv6Packet, Ipv6Repr, TcpPacket, TcpSeqNumber,
};
use std::net::IpAddr;

type PacketResult<T> = Result<T, &'static str>;

#[derive(Clone, Copy)]
struct Addresses {
    source: IpAddr,
    destination: IpAddr,
    len: usize,
}

/// A matched packet becomes its response, or empty for silent/suppressed drops.
pub(super) fn apply(
    packet: &mut Vec<u8>,
    rules: &IpRewriteRules,
    mtu: usize,
) -> PacketResult<Option<IpRewriteAction>> {
    if rules.is_empty() {
        return Ok(None);
    }
    let addresses = match packet.first().map(|byte| byte >> 4) {
        Some(4) => {
            let ip =
                Ipv4Packet::new_checked(packet.as_slice()).map_err(|_| "invalid IPv4 header")?;
            Addresses {
                source: ip.src_addr().into(),
                destination: ip.dst_addr().into(),
                len: usize::from(ip.total_len()),
            }
        }
        Some(6) => {
            let ip =
                Ipv6Packet::new_checked(packet.as_slice()).map_err(|_| "invalid IPv6 header")?;
            Addresses {
                source: ip.src_addr().into(),
                destination: ip.dst_addr().into(),
                len: 40 + usize::from(ip.payload_len()),
            }
        }
        _ => return Err("unknown IP version"),
    };
    let Some(action) = rules.action_for(addresses.destination) else {
        return Ok(None);
    };
    packet.truncate(addresses.len);
    match action {
        IpRewriteAction::Drop => packet.clear(),
        IpRewriteAction::Reflect => match (addresses.source, addresses.destination) {
            (IpAddr::V4(source), IpAddr::V4(destination)) => {
                let mut ip = Ipv4Packet::new_unchecked(packet.as_mut_slice());
                ip.set_src_addr(destination);
                ip.set_dst_addr(source);
                ip.fill_checksum();
            }
            (IpAddr::V6(source), IpAddr::V6(destination)) => {
                let mut ip = Ipv6Packet::new_unchecked(packet.as_mut_slice());
                ip.set_src_addr(destination);
                ip.set_dst_addr(source);
            }
            _ => unreachable!(),
        },
        IpRewriteAction::Reject => {
            let response = reject(packet, addresses, mtu)?;
            packet.clear();
            if let Some(response) = response {
                packet.extend_from_slice(&response);
            }
        }
    }
    // Transport pseudo-header checksums are unchanged by swapping the two IPs.
    Ok(Some(action))
}

fn reject(packet: &[u8], addresses: Addresses, mtu: usize) -> PacketResult<Option<Vec<u8>>> {
    // ICMP errors must not answer errors, noninitial fragments, or nonunicast IPs.
    if !unicast(addresses.source) || !unicast(addresses.destination) {
        return Ok(None);
    }
    let (protocol, offset, fragmented) = match addresses.source {
        IpAddr::V4(_) => {
            let ip = Ipv4Packet::new_unchecked(packet);
            if ip.frag_offset() != 0 {
                return Ok(None);
            }
            (
                ip.next_header(),
                usize::from(ip.header_len()),
                ip.more_frags(),
            )
        }
        IpAddr::V6(_) => {
            let Some(transport) = ipv6_transport(packet)? else {
                return Ok(None);
            };
            transport
        }
    };
    let payload = &packet[offset..];
    if protocol == IpProtocol::Tcp && !fragmented {
        let tcp = TcpPacket::new_checked(payload).map_err(|_| "invalid TCP header")?;
        if tcp.rst() {
            return Ok(None);
        }
        if tcp.syn() {
            return Ok(Some(tcp_reset(&tcp, addresses)));
        }
    }
    if protocol == IpProtocol::Icmp
        && payload
            .first()
            .is_none_or(|kind| matches!(kind, 3 | 4 | 5 | 11 | 12))
        || protocol == IpProtocol::Icmpv6 && payload.first().is_none_or(|kind| *kind < 128)
    {
        return Ok(None);
    }
    Ok(icmp_reject(packet, addresses, mtu))
}

fn unicast(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
        IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_multicast(),
    }
}

/// Locate transport without reassembling; noninitial fragments cannot elicit errors.
pub(super) fn ipv6_transport(packet: &[u8]) -> PacketResult<Option<(IpProtocol, usize, bool)>> {
    let mut protocol = IpProtocol::from(packet[6]);
    let mut offset = 40;
    let mut fragmented = false;
    for _ in 0..8 {
        let header_len = match protocol {
            IpProtocol::HopByHop | IpProtocol::Ipv6Route | IpProtocol::Ipv6Opts => {
                let header = smoltcp::wire::Ipv6ExtHeader::new_checked(&packet[offset..])
                    .map_err(|_| "invalid IPv6 extension header")?;
                (usize::from(header.header_len()) + 1) * 8
            }
            IpProtocol::Ipv6Frag => {
                let header = packet
                    .get(offset..offset + 8)
                    .ok_or("invalid IPv6 fragment header")?;
                let fragment = smoltcp::wire::Ipv6FragmentHeader::new_checked(&header[2..])
                    .map_err(|_| "invalid IPv6 fragment header")?;
                if fragment.frag_offset() != 0 {
                    return Ok(None);
                }
                fragmented = fragment.more_frags();
                8
            }
            IpProtocol::IpSecAh => {
                let length = *packet
                    .get(offset + 1)
                    .ok_or("invalid IPv6 authentication header")?;
                (usize::from(length) + 2) * 4
            }
            _ => return Ok(Some((protocol, offset, fragmented))),
        };
        if offset + header_len > packet.len() {
            return Err("truncated IPv6 extension header");
        }
        protocol = IpProtocol::from(packet[offset]);
        offset += header_len;
    }
    Err("IPv6 extension header chain is too deep")
}

fn tcp_reset(tcp: &TcpPacket<&[u8]>, addresses: Addresses) -> Vec<u8> {
    let header_len = if addresses.source.is_ipv4() { 20 } else { 40 };
    let mut response = vec![0; header_len + 20];
    emit_ip(&mut response, addresses, IpProtocol::Tcp, 20);
    let mut reset = TcpPacket::new_unchecked(&mut response[header_len..]);
    reset.set_src_port(tcp.dst_port());
    reset.set_dst_port(tcp.src_port());
    reset.set_header_len(20);
    reset.set_rst(true);
    if tcp.ack() {
        reset.set_seq_number(tcp.ack_number());
    } else {
        reset.set_ack(true);
        reset.set_ack_number(TcpSeqNumber(
            tcp.seq_number().0.wrapping_add(tcp.segment_len() as i32),
        ));
    }
    reset.fill_checksum(
        &IpAddress::from(addresses.destination),
        &IpAddress::from(addresses.source),
    );
    response
}

fn icmp_reject(packet: &[u8], addresses: Addresses, mtu: usize) -> Option<Vec<u8>> {
    let (header_len, protocol, limit) = if addresses.source.is_ipv4() {
        (20, IpProtocol::Icmp, 576)
    } else {
        (40, IpProtocol::Icmpv6, 1280)
    };
    let quote_len = packet
        .len()
        .min(mtu.min(limit).checked_sub(header_len + 8)?);
    let mut response = vec![0; header_len + 8 + quote_len];
    emit_ip(&mut response, addresses, protocol, 8 + quote_len);
    response[header_len + 8..].copy_from_slice(&packet[..quote_len]);
    if addresses.source.is_ipv4() {
        let mut icmp = Icmpv4Packet::new_unchecked(&mut response[header_len..]);
        icmp.set_msg_type(Icmpv4Message::DstUnreachable);
        icmp.set_msg_code(13);
        icmp.fill_checksum();
    } else if let (IpAddr::V6(source), IpAddr::V6(destination)) =
        (addresses.source, addresses.destination)
    {
        let mut icmp = Icmpv6Packet::new_unchecked(&mut response[header_len..]);
        icmp.set_msg_type(Icmpv6Message::DstUnreachable);
        icmp.set_msg_code(1);
        icmp.fill_checksum(&destination, &source);
    }
    Some(response)
}

fn emit_ip(response: &mut [u8], addresses: Addresses, protocol: IpProtocol, payload_len: usize) {
    match (addresses.source, addresses.destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => Ipv4Repr {
            src_addr: destination,
            dst_addr: source,
            next_header: protocol,
            payload_len,
            hop_limit: 64,
        }
        .emit(
            &mut Ipv4Packet::new_unchecked(response),
            &ChecksumCapabilities::default(),
        ),
        (IpAddr::V6(source), IpAddr::V6(destination)) => Ipv6Repr {
            src_addr: destination,
            dst_addr: source,
            next_header: protocol,
            payload_len,
            hop_limit: 64,
        }
        .emit(&mut Ipv6Packet::new_unchecked(response)),
        _ => unreachable!(),
    }
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn mtu_error(packet: &[u8], mtu: usize, reply_mtu: usize) -> Option<Vec<u8>> {
    let (addresses, header_len, protocol, limit) = match packet.first()? >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            (
                Addresses {
                    source: ip.src_addr().into(),
                    destination: ip.dst_addr().into(),
                    len: usize::from(ip.total_len()),
                },
                20,
                IpProtocol::Icmp,
                576,
            )
        }
        6 => {
            let ip = Ipv6Packet::new_checked(packet).ok()?;
            (
                Addresses {
                    source: ip.src_addr().into(),
                    destination: ip.dst_addr().into(),
                    len: 40 + usize::from(ip.payload_len()),
                },
                40,
                IpProtocol::Icmpv6,
                1280,
            )
        }
        _ => return None,
    };
    if !unicast(addresses.source) || !unicast(addresses.destination) {
        return None;
    }
    let quote_len = addresses
        .len
        .min(reply_mtu.min(limit).checked_sub(header_len + 8)?);
    let mut response = vec![0; header_len + 8 + quote_len];
    emit_ip(&mut response, addresses, protocol, 8 + quote_len);
    response[header_len + 8..].copy_from_slice(packet.get(..quote_len)?);
    if let (IpAddr::V6(source), IpAddr::V6(destination)) = (addresses.source, addresses.destination)
    {
        let mut icmp = Icmpv6Packet::new_unchecked(&mut response[header_len..]);
        icmp.set_msg_type(Icmpv6Message::PktTooBig);
        icmp.set_msg_code(0);
        icmp.set_pkt_too_big_mtu(u32::try_from(mtu).ok()?);
        icmp.fill_checksum(&destination, &source);
    } else {
        response[header_len + 6..header_len + 8]
            .copy_from_slice(&u16::try_from(mtu).ok()?.to_be_bytes());
        let mut icmp = Icmpv4Packet::new_unchecked(&mut response[header_len..]);
        icmp.set_msg_type(Icmpv4Message::DstUnreachable);
        icmp.set_msg_code(4);
        icmp.fill_checksum();
    }
    Some(response)
}
