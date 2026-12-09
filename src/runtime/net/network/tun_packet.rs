//! IP packets written back to the TUN device: UDP replies, ICMP errors and
//! their fragments, plus the checksums and fragment headers they share with
//! the TCP stack.

use anyhow::{Context, Result, bail, ensure};
use smallvec::{SmallVec, smallvec};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use tokio::sync::mpsc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Ipv4FragmentKey {
    pub(crate) source: Ipv4Addr,
    pub(crate) destination: Ipv4Addr,
    pub(crate) protocol: u8,
    pub(crate) identification: u16,
}

pub(crate) struct Ipv4FragmentMetadata {
    pub(crate) key: Ipv4FragmentKey,
    pub(crate) header_len: usize,
    pub(crate) total_len: usize,
    pub(crate) offset: usize,
    pub(crate) more_fragments: bool,
}

pub(crate) fn ipv4_fragment_metadata(
    packet: &[u8],
) -> std::result::Result<Option<Ipv4FragmentMetadata>, &'static str> {
    let Some(version_and_header_length) = packet.first().copied() else {
        return Err("empty IP packet");
    };
    if version_and_header_length >> 4 != 4 {
        return Ok(None);
    }
    if packet.len() < 20 {
        return Err("IPv4 packet is shorter than its minimum header");
    }
    let header_len = usize::from(version_and_header_length & 0x0f) * 4;
    if header_len < 20 || packet.len() < header_len {
        return Err("IPv4 header length is invalid");
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < header_len || total_len > packet.len() {
        return Err("IPv4 total length is invalid");
    }
    let flags_and_offset = u16::from_be_bytes([packet[6], packet[7]]);
    if flags_and_offset & 0x8000 != 0 {
        return Err("IPv4 reserved fragment flag is set");
    }
    if flags_and_offset & 0x4000 != 0 && flags_and_offset & 0x3fff != 0 {
        return Err("IPv4 packet sets DF while fragmented");
    }
    let more_fragments = flags_and_offset & 0x2000 != 0;
    let offset = usize::from(flags_and_offset & 0x1fff) * 8;
    if !more_fragments && offset == 0 {
        return Ok(None);
    }
    let payload_len = total_len - header_len;
    if payload_len == 0 || (more_fragments && payload_len % 8 != 0) {
        return Err("IPv4 non-final fragment payload must be non-empty and 8-byte aligned");
    }
    Ok(Some(Ipv4FragmentMetadata {
        key: Ipv4FragmentKey {
            source: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
            destination: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
            protocol: packet[9],
            identification: u16::from_be_bytes([packet[4], packet[5]]),
        },
        header_len,
        total_len,
        offset,
        more_fragments,
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct TunUdpFlow {
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

#[derive(Clone, Debug)]
pub(crate) struct TunPacketSink {
    packets: mpsc::Sender<Vec<u8>>,
    mtu: usize,
    next_ipv4_id: Arc<AtomicU16>,
    next_ipv6_id: Arc<AtomicU32>,
}

impl TunPacketSink {
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn try_send_packet(&self, packet: Vec<u8>) -> bool {
        self.packets.try_send(packet).is_ok()
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn same_channel(&self, other: &Self) -> bool {
        self.packets.same_channel(&other.packets)
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn mtu(&self) -> usize {
        self.mtu
    }

    /// A sink that writes encoded IP packets to `packets`.
    pub(crate) fn new(packets: mpsc::Sender<Vec<u8>>, mtu: usize) -> Self {
        Self {
            packets,
            mtu,
            next_ipv4_id: Arc::new(AtomicU16::new(rand::random())),
            next_ipv6_id: Arc::new(AtomicU32::new(rand::random())),
        }
    }

    /// A sink whose packets go to the returned receiver instead of a device.
    #[cfg(test)]
    pub(crate) fn for_test(mtu: usize) -> (Self, mpsc::Receiver<Vec<u8>>) {
        let (packets, written) = mpsc::channel(64);
        let sink = Self {
            packets,
            mtu,
            next_ipv4_id: Arc::new(AtomicU16::new(0)),
            next_ipv6_id: Arc::new(AtomicU32::new(0)),
        };
        (sink, written)
    }

    pub(crate) fn max_udp_payload(&self) -> usize {
        usize::from(u16::MAX).saturating_sub(48)
    }

    pub(crate) async fn send_udp_reply(&self, flow: TunUdpFlow, payload: &[u8]) -> Result<()> {
        let packets = match flow.source {
            SocketAddr::V4(_) => encode_ipv4_udp_reply_packet(
                flow,
                payload,
                self.mtu,
                self.next_ipv4_id.fetch_add(1, Ordering::Relaxed),
            )?,
            SocketAddr::V6(_) => encode_ipv6_udp_reply_packet(
                flow,
                payload,
                self.mtu,
                self.next_ipv6_id.fetch_add(1, Ordering::Relaxed),
            )?,
        };
        for packet in packets {
            self.packets
                .send(packet)
                .await
                .map_err(|_| anyhow::anyhow!("packet writer stopped"))?;
        }
        Ok(())
    }

    pub(crate) async fn send_udp_admin_prohibited(
        &self,
        flow: TunUdpFlow,
        payload: &[u8],
    ) -> Result<()> {
        let packet = match flow.source {
            SocketAddr::V4(_) => encode_ipv4_udp_admin_prohibited_packet(
                flow,
                payload,
                self.mtu,
                self.next_ipv4_id.fetch_add(1, Ordering::Relaxed),
            )?,
            SocketAddr::V6(_) => encode_ipv6_udp_admin_prohibited_packet(flow, payload, self.mtu)?,
        };
        self.packets
            .send(packet)
            .await
            .map_err(|_| anyhow::anyhow!("packet writer stopped"))
    }
}

/// Packets built for one reply; almost always a single unfragmented packet.
pub(crate) type TunPackets = SmallVec<[Vec<u8>; 1]>;

pub(crate) fn ipv6_pseudo_header(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    payload_len: usize,
    next_header: u8,
) -> Result<[u8; 40]> {
    let mut pseudo = [0u8; 40];
    pseudo[..16].copy_from_slice(&source.octets());
    pseudo[16..32].copy_from_slice(&destination.octets());
    pseudo[32..36].copy_from_slice(
        &u32::try_from(payload_len)
            .context("IPv6 upper-layer payload length overflow")?
            .to_be_bytes(),
    );
    pseudo[39] = next_header;
    Ok(pseudo)
}

#[cfg(any(all(test, unix), feature = "bench-internals"))]
pub(crate) fn encode_ipv6_udp_reply(
    flow: TunUdpFlow,
    payload: &[u8],
    mtu: usize,
    fragment_id: u32,
) -> Result<TunPackets> {
    encode_ipv6_udp_reply_packet(flow, payload, mtu, fragment_id)
}

fn encode_ipv6_udp_reply_packet(
    flow: TunUdpFlow,
    payload: &[u8],
    mtu: usize,
    fragment_id: u32,
) -> Result<TunPackets> {
    let (SocketAddr::V6(source), SocketAddr::V6(destination)) = (flow.source, flow.destination)
    else {
        bail!("IPv6 UDP reply requires an IPv6 flow");
    };
    let udp_len = 8usize
        .checked_add(payload.len())
        .context("IPv6 UDP reply length overflow")?;
    let packet_len = 40usize
        .checked_add(udp_len)
        .context("IPv6 UDP packet length overflow")?;
    let mut packet = vec![0u8; packet_len];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(
        &u16::try_from(udp_len)
            .context("IPv6 UDP payload exceeds the fixed header length field")?
            .to_be_bytes(),
    );
    packet[6] = 17;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&destination.ip().octets());
    packet[24..40].copy_from_slice(&source.ip().octets());
    packet[40..42].copy_from_slice(&destination.port().to_be_bytes());
    packet[42..44].copy_from_slice(&source.port().to_be_bytes());
    packet[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
    packet[48..].copy_from_slice(payload);
    let pseudo = ipv6_pseudo_header(*destination.ip(), *source.ip(), udp_len, 17)?;
    let checksum = internet_checksum(&[&pseudo, &packet[40..48], payload]);
    packet[46..48].copy_from_slice(&if checksum == 0 { u16::MAX } else { checksum }.to_be_bytes());
    fragment_ipv6_packet_to_mtu(packet, mtu, fragment_id)
}

pub(crate) fn fragment_ipv6_packet_to_mtu(
    packet: Vec<u8>,
    mtu: usize,
    identification: u32,
) -> Result<TunPackets> {
    if packet.len() <= mtu {
        return Ok(smallvec![packet]);
    }
    ensure!(
        packet.len() >= 40,
        "cannot fragment a truncated IPv6 packet"
    );
    let max_fragment_payload = mtu
        .checked_sub(48)
        .context("TUN MTU is too small for an IPv6 fragment header")?
        / 8
        * 8;
    ensure!(
        max_fragment_payload > 0,
        "TUN MTU is too small for an IPv6 fragment payload"
    );
    let next_header = packet[6];
    let fragmentable = &packet[40..];
    let mut fragments = SmallVec::with_capacity(fragmentable.len().div_ceil(max_fragment_payload));
    let mut offset = 0usize;
    while offset < fragmentable.len() {
        let remaining = fragmentable.len() - offset;
        let payload_len = remaining.min(max_fragment_payload);
        let more_fragments = payload_len < remaining;
        let mut fragment = Vec::with_capacity(48 + payload_len);
        fragment.extend_from_slice(&packet[..40]);
        fragment[6] = 44;
        fragment[4..6].copy_from_slice(
            &u16::try_from(8 + payload_len)
                .context("IPv6 fragment payload length overflow")?
                .to_be_bytes(),
        );
        fragment.extend_from_slice(&[next_header, 0, 0, 0]);
        let offset_units = u16::try_from(offset / 8).context("IPv6 fragment offset overflow")?;
        let flags_and_offset = (offset_units << 3) | u16::from(more_fragments);
        fragment[42..44].copy_from_slice(&flags_and_offset.to_be_bytes());
        fragment.extend_from_slice(&identification.to_be_bytes());
        fragment.extend_from_slice(&fragmentable[offset..offset + payload_len]);
        fragments.push(fragment);
        offset += payload_len;
    }
    Ok(fragments)
}

#[cfg(any(all(test, unix), feature = "bench-internals"))]
pub(crate) fn encode_ipv4_udp_reply(
    flow: TunUdpFlow,
    payload: &[u8],
    mtu: usize,
    ipv4_id: u16,
) -> Result<TunPackets> {
    encode_ipv4_udp_reply_packet(flow, payload, mtu, ipv4_id)
}

fn encode_ipv4_udp_reply_packet(
    flow: TunUdpFlow,
    payload: &[u8],
    mtu: usize,
    ipv4_id: u16,
) -> Result<TunPackets> {
    let (SocketAddr::V4(source), SocketAddr::V4(destination)) = (flow.source, flow.destination)
    else {
        bail!("IPv4 UDP reply requires an IPv4 flow");
    };
    let total_length = 20usize
        .checked_add(8)
        .and_then(|length| length.checked_add(payload.len()))
        .context("UDP reply length overflow")?;
    let total_length_u16 = u16::try_from(total_length).context("UDP reply exceeds IPv4 length")?;
    let udp_length = u16::try_from(8 + payload.len()).context("UDP reply exceeds UDP length")?;
    let mut packet = vec![0u8; total_length];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&total_length_u16.to_be_bytes());
    packet[4..6].copy_from_slice(&ipv4_id.to_be_bytes());
    packet[6..8].copy_from_slice(&if total_length > mtu { 0 } else { 0x4000u16 }.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&destination.ip().octets());
    packet[16..20].copy_from_slice(&source.ip().octets());
    packet[20..22].copy_from_slice(&destination.port().to_be_bytes());
    packet[22..24].copy_from_slice(&source.port().to_be_bytes());
    packet[24..26].copy_from_slice(&udp_length.to_be_bytes());
    packet[28..].copy_from_slice(payload);

    let ip_checksum = internet_checksum(&[&packet[..20]]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    let mut pseudo_header = [0u8; 12];
    pseudo_header[..4].copy_from_slice(&destination.ip().octets());
    pseudo_header[4..8].copy_from_slice(&source.ip().octets());
    pseudo_header[9] = 17;
    pseudo_header[10..12].copy_from_slice(&udp_length.to_be_bytes());
    let udp_checksum = internet_checksum(&[&pseudo_header, &packet[20..28], payload]);
    packet[26..28].copy_from_slice(
        &if udp_checksum == 0 {
            u16::MAX
        } else {
            udp_checksum
        }
        .to_be_bytes(),
    );
    if total_length <= mtu {
        return Ok(smallvec![packet]);
    }
    fragment_ipv4_packet(&packet, mtu)
}

pub(crate) fn fragment_ipv4_packet(packet: &[u8], mtu: usize) -> Result<TunPackets> {
    let Some(metadata) = ipv4_fragment_metadata(packet).map_err(anyhow::Error::msg)? else {
        if packet.len() < 20 || packet[0] >> 4 != 4 {
            bail!("cannot fragment a non-IPv4 packet");
        }
        let header_len = usize::from(packet[0] & 0x0f) * 4;
        if header_len < 20 || header_len > packet.len() {
            bail!("cannot fragment an IPv4 packet with an invalid header");
        }
        let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        if total_len != packet.len() {
            bail!("cannot fragment an IPv4 packet with an invalid total length");
        }
        let flags_and_offset = u16::from_be_bytes([packet[6], packet[7]]);
        if flags_and_offset & 0x4000 != 0 {
            bail!("cannot fragment an IPv4 packet with DF set");
        }
        let fragment_payload_len = (mtu.saturating_sub(header_len) / 8) * 8;
        if fragment_payload_len == 0 {
            bail!("TUN MTU {mtu} is too small for IPv4 fragmentation");
        }
        let payload = &packet[header_len..total_len];
        let mut fragments = SmallVec::with_capacity(payload.len().div_ceil(fragment_payload_len));
        for (index, chunk) in payload.chunks(fragment_payload_len).enumerate() {
            let offset = index * fragment_payload_len;
            let more_fragments = offset + chunk.len() < payload.len();
            let fragment_len = header_len + chunk.len();
            let mut fragment = Vec::with_capacity(fragment_len);
            fragment.extend_from_slice(&packet[..header_len]);
            fragment.extend_from_slice(chunk);
            fragment[2..4].copy_from_slice(
                &u16::try_from(fragment_len)
                    .context("IPv4 fragment length overflow")?
                    .to_be_bytes(),
            );
            let offset_units =
                u16::try_from(offset / 8).context("IPv4 fragment offset overflow")?;
            let flags_and_offset = (if more_fragments { 0x2000 } else { 0 }) | offset_units;
            fragment[6..8].copy_from_slice(&flags_and_offset.to_be_bytes());
            fragment[10..12].fill(0);
            let checksum = internet_checksum(&[&fragment[..header_len]]);
            fragment[10..12].copy_from_slice(&checksum.to_be_bytes());
            fragments.push(fragment);
        }
        return Ok(fragments);
    };
    let _ = metadata;
    bail!("cannot fragment an already fragmented IPv4 packet")
}

#[cfg(all(test, unix))]
pub(crate) fn encode_ipv4_udp_admin_prohibited(
    flow: TunUdpFlow,
    payload: &[u8],
    mtu: usize,
    ipv4_id: u16,
) -> Result<Vec<u8>> {
    encode_ipv4_udp_admin_prohibited_packet(flow, payload, mtu, ipv4_id)
}

fn encode_ipv4_udp_admin_prohibited_packet(
    flow: TunUdpFlow,
    payload: &[u8],
    mtu: usize,
    ipv4_id: u16,
) -> Result<Vec<u8>> {
    let (SocketAddr::V4(source), SocketAddr::V4(destination)) = (flow.source, flow.destination)
    else {
        bail!("IPv4 ICMP error requires an IPv4 flow");
    };
    // RFC 1812 §4.3.2.3 bounds IPv4 ICMP error messages to 576 bytes; also
    // stay within the TUN MTU.
    let max_packet_len = mtu.min(576);
    let quote_payload_len = payload.len().min(max_packet_len.saturating_sub(56));
    let original_length = 28 + quote_payload_len;
    let total_length = 20 + 8 + original_length;
    if total_length > max_packet_len {
        bail!("TUN MTU {mtu} is too small for an ICMP unreachable response");
    }
    let mut packet = vec![0u8; total_length];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_length as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&ipv4_id.to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 1;
    packet[12..16].copy_from_slice(&destination.ip().octets());
    packet[16..20].copy_from_slice(&source.ip().octets());

    packet[20] = 3; // Destination Unreachable
    packet[21] = 13; // Communication Administratively Prohibited

    let quoted = &mut packet[28..];
    quoted[0] = 0x45;
    quoted[2..4].copy_from_slice(&(original_length as u16).to_be_bytes());
    quoted[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    quoted[8] = 64;
    quoted[9] = 17;
    quoted[12..16].copy_from_slice(&source.ip().octets());
    quoted[16..20].copy_from_slice(&destination.ip().octets());
    quoted[20..22].copy_from_slice(&source.port().to_be_bytes());
    quoted[22..24].copy_from_slice(&destination.port().to_be_bytes());
    quoted[24..26].copy_from_slice(&((8 + quote_payload_len) as u16).to_be_bytes());
    quoted[28..].copy_from_slice(&payload[..quote_payload_len]);
    let quoted_ip_checksum = internet_checksum(&[&quoted[..20]]);
    quoted[10..12].copy_from_slice(&quoted_ip_checksum.to_be_bytes());

    let icmp_checksum = internet_checksum(&[&packet[20..]]);
    packet[22..24].copy_from_slice(&icmp_checksum.to_be_bytes());
    let ip_checksum = internet_checksum(&[&packet[..20]]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
    Ok(packet)
}

#[cfg(all(test, unix))]
pub(crate) fn encode_ipv6_udp_admin_prohibited(
    flow: TunUdpFlow,
    payload: &[u8],
    mtu: usize,
) -> Result<Vec<u8>> {
    encode_ipv6_udp_admin_prohibited_packet(flow, payload, mtu)
}

fn encode_ipv6_udp_admin_prohibited_packet(
    flow: TunUdpFlow,
    payload: &[u8],
    mtu: usize,
) -> Result<Vec<u8>> {
    let (SocketAddr::V6(source), SocketAddr::V6(destination)) = (flow.source, flow.destination)
    else {
        bail!("IPv6 ICMP error requires an IPv6 flow");
    };
    // RFC 4443 §2.4(c) bounds ICMPv6 error messages to the minimum IPv6 MTU
    // (1280 bytes); also stay within the TUN MTU.
    let max_packet_len = mtu.min(1280);
    let quote_payload_len = payload.len().min(max_packet_len.saturating_sub(96));
    let quoted_len = 48 + quote_payload_len;
    let icmp_len = 8 + quoted_len;
    let packet_len = 40 + icmp_len;
    if packet_len > max_packet_len {
        bail!("TUN MTU {mtu} is too small for an ICMPv6 unreachable response");
    }
    let mut packet = vec![0u8; packet_len];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    packet[6] = 58;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&destination.ip().octets());
    packet[24..40].copy_from_slice(&source.ip().octets());
    packet[40] = 1; // Destination Unreachable
    packet[41] = 1; // Communication with destination administratively prohibited

    let quoted = &mut packet[48..];
    quoted[0] = 0x60;
    quoted[4..6].copy_from_slice(&((8 + quote_payload_len) as u16).to_be_bytes());
    quoted[6] = 17;
    quoted[7] = 64;
    quoted[8..24].copy_from_slice(&source.ip().octets());
    quoted[24..40].copy_from_slice(&destination.ip().octets());
    quoted[40..42].copy_from_slice(&source.port().to_be_bytes());
    quoted[42..44].copy_from_slice(&destination.port().to_be_bytes());
    quoted[44..46].copy_from_slice(&((8 + quote_payload_len) as u16).to_be_bytes());
    quoted[48..].copy_from_slice(&payload[..quote_payload_len]);

    let pseudo = ipv6_pseudo_header(*destination.ip(), *source.ip(), icmp_len, 58)?;
    let checksum = internet_checksum(&[&pseudo, &packet[40..]]);
    packet[42..44].copy_from_slice(&checksum.to_be_bytes());
    Ok(packet)
}

/// Adds two native-endian 1's-complement `u64` accumulators with end-around carry.
#[inline(always)]
fn add_carry_u64(a: u64, b: u64) -> u64 {
    let (sum, carry) = a.overflowing_add(b);
    sum + u64::from(carry)
}

#[inline]
fn fold_u64_to_u16_native(sum: u64) -> u16 {
    let sum = (sum & 0xffff_ffff) + (sum >> 32);
    let sum = (sum & 0xffff) + ((sum >> 16) & 0xffff) + (sum >> 32);
    ((sum & 0xffff) + (sum >> 16)) as u16
}

/// Folds a native-endian 1's-complement accumulator produced by
/// [`internet_checksum_sum`] into an uncomplemented big-endian `u16` sum.
#[inline]
pub(crate) fn fold_internet_checksum(sum: u64) -> u16 {
    let folded = fold_u64_to_u16_native(sum);
    #[cfg(target_endian = "little")]
    {
        folded.swap_bytes()
    }
    #[cfg(target_endian = "big")]
    {
        folded
    }
}

/// Accumulates `bytes` into a native-endian 1's-complement partial sum.
///
/// Adjacent byte pairs are summed as native-endian `u16` words per RFC 1071
/// §2(B) byte-order independence; an odd trailing byte is zero-padded in the
/// second byte position (`[last, 0]`). Pass the resulting sum (or the
/// carry-preserving sum of multiple calls) to [`fold_internet_checksum`].
#[inline]
pub(crate) fn internet_checksum_sum(bytes: &[u8]) -> u64 {
    if bytes.len() < 64 {
        return checksum_sum_scalar(bytes);
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        // SAFETY: NEON is mandatory on aarch64.
        unsafe { checksum_sum_neon(bytes) }
    }
    #[cfg(target_arch = "x86_64")]
    {
        checksum_sum_x86_64(bytes)
    }
    #[cfg(not(any(
        all(target_arch = "aarch64", target_endian = "little"),
        target_arch = "x86_64"
    )))]
    {
        checksum_sum_scalar(bytes)
    }
}

#[inline]
pub(crate) fn internet_checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0_u64;
    for part in parts {
        sum = add_carry_u64(sum, internet_checksum_sum(part));
    }
    !fold_internet_checksum(sum)
}

#[inline]
fn checksum_sum_scalar(bytes: &[u8]) -> u64 {
    let (qwords, mut rest) = bytes.as_chunks::<8>();
    let mut sum = if qwords.len() >= 4 {
        let (quads, rem_qwords) = qwords.as_chunks::<4>();
        let mut s0 = 0_u64;
        let mut s1 = 0_u64;
        let mut s2 = 0_u64;
        let mut s3 = 0_u64;
        for [w0, w1, w2, w3] in quads {
            s0 = add_carry_u64(s0, u64::from_ne_bytes(*w0));
            s1 = add_carry_u64(s1, u64::from_ne_bytes(*w1));
            s2 = add_carry_u64(s2, u64::from_ne_bytes(*w2));
            s3 = add_carry_u64(s3, u64::from_ne_bytes(*w3));
        }
        let mut s = add_carry_u64(add_carry_u64(s0, s1), add_carry_u64(s2, s3));
        for chunk in rem_qwords {
            s = add_carry_u64(s, u64::from_ne_bytes(*chunk));
        }
        s
    } else {
        let mut s = 0_u64;
        for chunk in qwords {
            s = add_carry_u64(s, u64::from_ne_bytes(*chunk));
        }
        s
    };
    if let Some((chunk, tail)) = rest.split_first_chunk::<4>() {
        sum = add_carry_u64(sum, u64::from(u32::from_ne_bytes(*chunk)));
        rest = tail;
    }
    if let Some((chunk, tail)) = rest.split_first_chunk::<2>() {
        sum = add_carry_u64(sum, u64::from(u16::from_ne_bytes(*chunk)));
        rest = tail;
    }
    if let [last] = rest {
        sum = add_carry_u64(sum, u64::from(u16::from_ne_bytes([*last, 0])));
    }
    sum
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
unsafe fn checksum_sum_neon(bytes: &[u8]) -> u64 {
    use std::arch::aarch64::{
        vaddq_u32, vdupq_n_u32, vdupq_n_u64, vgetq_lane_u64, vld1q_u8, vpadalq_u16, vpadalq_u32,
        vreinterpretq_u16_u8,
    };

    // 256 iterations x 64 B = 16 KiB per drain. Each u32 lane accumulates at
    // most 256 * 2 * 0xffff = 33_553_920 (plus <= 3 trailing 16 B chunks), so
    // summing all four uint32x4_t accumulators stays far below u32::MAX.
    const BLOCK_BYTES: usize = 16 * 1024;

    let mut rest = bytes;
    // SAFETY: NEON intrinsics are valid under `target_feature(enable = "neon")`,
    // and every pointer read stays within the live `block`/`rest` slices.
    unsafe {
        let mut total64 = vdupq_n_u64(0);
        while rest.len() >= 64 {
            let block_len = rest.len().min(BLOCK_BYTES) & !63;
            let (block, next) = rest.split_at(block_len);
            rest = next;

            let mut acc0 = vdupq_n_u32(0);
            let mut acc1 = vdupq_n_u32(0);
            let mut acc2 = vdupq_n_u32(0);
            let mut acc3 = vdupq_n_u32(0);

            let mut ptr = block.as_ptr();
            let end = ptr.add(block.len());
            while ptr < end {
                let v0 = vreinterpretq_u16_u8(vld1q_u8(ptr));
                let v1 = vreinterpretq_u16_u8(vld1q_u8(ptr.add(16)));
                let v2 = vreinterpretq_u16_u8(vld1q_u8(ptr.add(32)));
                let v3 = vreinterpretq_u16_u8(vld1q_u8(ptr.add(48)));
                acc0 = vpadalq_u16(acc0, v0);
                acc1 = vpadalq_u16(acc1, v1);
                acc2 = vpadalq_u16(acc2, v2);
                acc3 = vpadalq_u16(acc3, v3);
                ptr = ptr.add(64);
            }

            if rest.len() < 64 {
                while rest.len() >= 16 {
                    let v = vreinterpretq_u16_u8(vld1q_u8(rest.as_ptr()));
                    acc0 = vpadalq_u16(acc0, v);
                    rest = &rest[16..];
                }
            }

            let sum32 = vaddq_u32(vaddq_u32(acc0, acc1), vaddq_u32(acc2, acc3));
            total64 = vpadalq_u32(total64, sum32);
        }

        let sum = add_carry_u64(vgetq_lane_u64::<0>(total64), vgetq_lane_u64::<1>(total64));
        add_carry_u64(sum, checksum_sum_scalar(rest))
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn checksum_sum_x86_64(bytes: &[u8]) -> u64 {
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: AVX2 support was verified at runtime above.
        unsafe { checksum_sum_avx2(bytes) }
    } else {
        // SAFETY: SSE2 is mandatory on x86_64.
        unsafe { checksum_sum_sse2(bytes) }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn checksum_sum_avx2(bytes: &[u8]) -> u64 {
    use std::arch::x86_64::{
        __m256i, _mm_add_epi64, _mm_cvtsi128_si64, _mm_srli_si128, _mm256_add_epi32,
        _mm256_add_epi64, _mm256_castsi256_si128, _mm256_extracti128_si256, _mm256_loadu_si256,
        _mm256_setzero_si256, _mm256_unpackhi_epi16, _mm256_unpackhi_epi32, _mm256_unpacklo_epi16,
        _mm256_unpacklo_epi32,
    };

    // 256 iterations x 64 B = 16 KiB per drain. Each u32 lane accumulates at
    // most 256 * 0xffff = 16_776_960 (plus <= 1 trailing 32 B chunk), so the
    // combined sum32 stays far below u32::MAX.
    const BLOCK_BYTES: usize = 16 * 1024;

    let mut rest = bytes;
    // SAFETY: AVX2 intrinsics are valid under `target_feature(enable = "avx2")`,
    // `_mm256_loadu_si256` permits arbitrary byte alignment, and every read
    // stays within the live `block`/`rest` slices.
    unsafe {
        let zero = _mm256_setzero_si256();
        let mut total64 = zero;

        while rest.len() >= 64 {
            let block_len = rest.len().min(BLOCK_BYTES) & !63;
            let (block, next) = rest.split_at(block_len);
            rest = next;

            let mut acc0 = zero;
            let mut acc1 = zero;
            let mut acc2 = zero;
            let mut acc3 = zero;

            let mut ptr = block.as_ptr();
            let end = ptr.add(block.len());
            while ptr < end {
                let v0 = _mm256_loadu_si256(ptr.cast::<__m256i>());
                let v1 = _mm256_loadu_si256(ptr.add(32).cast::<__m256i>());
                acc0 = _mm256_add_epi32(acc0, _mm256_unpacklo_epi16(v0, zero));
                acc1 = _mm256_add_epi32(acc1, _mm256_unpackhi_epi16(v0, zero));
                acc2 = _mm256_add_epi32(acc2, _mm256_unpacklo_epi16(v1, zero));
                acc3 = _mm256_add_epi32(acc3, _mm256_unpackhi_epi16(v1, zero));
                ptr = ptr.add(64);
            }

            if rest.len() < 64 && rest.len() >= 32 {
                let v = _mm256_loadu_si256(rest.as_ptr().cast::<__m256i>());
                acc0 = _mm256_add_epi32(acc0, _mm256_unpacklo_epi16(v, zero));
                acc1 = _mm256_add_epi32(acc1, _mm256_unpackhi_epi16(v, zero));
                rest = &rest[32..];
            }

            let sum32 =
                _mm256_add_epi32(_mm256_add_epi32(acc0, acc1), _mm256_add_epi32(acc2, acc3));
            let lo64 = _mm256_unpacklo_epi32(sum32, zero);
            let hi64 = _mm256_unpackhi_epi32(sum32, zero);
            total64 = _mm256_add_epi64(total64, _mm256_add_epi64(lo64, hi64));
        }

        let hi128 = _mm256_extracti128_si256::<1>(total64);
        let lo128 = _mm256_castsi256_si128(total64);
        let sum128 = _mm_add_epi64(lo128, hi128);
        let lane0 = _mm_cvtsi128_si64(sum128).cast_unsigned();
        let lane1 = _mm_cvtsi128_si64(_mm_srli_si128::<8>(sum128)).cast_unsigned();
        let sum = add_carry_u64(lane0, lane1);
        add_carry_u64(sum, checksum_sum_scalar(rest))
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn checksum_sum_sse2(bytes: &[u8]) -> u64 {
    use std::arch::x86_64::{
        __m128i, _mm_add_epi32, _mm_add_epi64, _mm_cvtsi128_si64, _mm_loadu_si128,
        _mm_setzero_si128, _mm_srli_si128, _mm_unpackhi_epi16, _mm_unpackhi_epi32,
        _mm_unpacklo_epi16, _mm_unpacklo_epi32,
    };

    // 256 iterations x 64 B = 16 KiB per drain. Each u32 lane accumulates at
    // most 512 * 0xffff = 33_553_920 (plus <= 3 trailing 16 B chunks), so the
    // combined sum32 stays far below u32::MAX.
    const BLOCK_BYTES: usize = 16 * 1024;

    let mut rest = bytes;
    // SAFETY: SSE2 intrinsics are valid on x86_64, `_mm_loadu_si128` permits
    // arbitrary byte alignment, and every read stays within `block`/`rest`.
    unsafe {
        let zero = _mm_setzero_si128();
        let mut total64 = zero;

        while rest.len() >= 64 {
            let block_len = rest.len().min(BLOCK_BYTES) & !63;
            let (block, next) = rest.split_at(block_len);
            rest = next;

            let mut acc0 = zero;
            let mut acc1 = zero;
            let mut acc2 = zero;
            let mut acc3 = zero;

            let mut ptr = block.as_ptr();
            let end = ptr.add(block.len());
            while ptr < end {
                let v0 = _mm_loadu_si128(ptr.cast::<__m128i>());
                let v1 = _mm_loadu_si128(ptr.add(16).cast::<__m128i>());
                let v2 = _mm_loadu_si128(ptr.add(32).cast::<__m128i>());
                let v3 = _mm_loadu_si128(ptr.add(48).cast::<__m128i>());
                acc0 = _mm_add_epi32(acc0, _mm_unpacklo_epi16(v0, zero));
                acc1 = _mm_add_epi32(acc1, _mm_unpackhi_epi16(v0, zero));
                acc2 = _mm_add_epi32(acc2, _mm_unpacklo_epi16(v1, zero));
                acc3 = _mm_add_epi32(acc3, _mm_unpackhi_epi16(v1, zero));
                acc0 = _mm_add_epi32(acc0, _mm_unpacklo_epi16(v2, zero));
                acc1 = _mm_add_epi32(acc1, _mm_unpackhi_epi16(v2, zero));
                acc2 = _mm_add_epi32(acc2, _mm_unpacklo_epi16(v3, zero));
                acc3 = _mm_add_epi32(acc3, _mm_unpackhi_epi16(v3, zero));
                ptr = ptr.add(64);
            }

            if rest.len() < 64 {
                while rest.len() >= 16 {
                    let v = _mm_loadu_si128(rest.as_ptr().cast::<__m128i>());
                    acc0 = _mm_add_epi32(acc0, _mm_unpacklo_epi16(v, zero));
                    acc1 = _mm_add_epi32(acc1, _mm_unpackhi_epi16(v, zero));
                    rest = &rest[16..];
                }
            }

            let sum32 = _mm_add_epi32(_mm_add_epi32(acc0, acc1), _mm_add_epi32(acc2, acc3));
            let lo64 = _mm_unpacklo_epi32(sum32, zero);
            let hi64 = _mm_unpackhi_epi32(sum32, zero);
            total64 = _mm_add_epi64(total64, _mm_add_epi64(lo64, hi64));
        }

        let lane0 = _mm_cvtsi128_si64(total64).cast_unsigned();
        let lane1 = _mm_cvtsi128_si64(_mm_srli_si128::<8>(total64)).cast_unsigned();
        let sum = add_carry_u64(lane0, lane1);
        add_carry_u64(sum, checksum_sum_scalar(rest))
    }
}

#[derive(Debug)]
pub(crate) struct TunUdpDatagram {
    pub flow: TunUdpFlow,
    pub payload: Vec<u8>,
}

fn valid_unicast_endpoint(ip: Ipv4Addr, port: u16) -> bool {
    port != 0 && !ip.is_unspecified() && !ip.is_multicast() && ip != Ipv4Addr::BROADCAST
}

pub(crate) fn valid_unicast_ip_endpoint(ip: IpAddr, port: u16) -> bool {
    match ip {
        IpAddr::V4(ip) => valid_unicast_endpoint(ip, port),
        IpAddr::V6(ip) => port != 0 && !ip.is_unspecified() && !ip.is_multicast(),
    }
}

pub(crate) fn parse_udp_packet(
    packet: &[u8],
) -> std::result::Result<Option<TunUdpDatagram>, &'static str> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => parse_ipv4_udp_packet_inner(packet),
        Some(6) => parse_ipv6_udp_packet_inner(packet),
        None => Err("empty IP packet"),
        _ => Ok(None),
    }
}

#[cfg(test)]
pub(crate) fn parse_ipv4_udp_packet(
    packet: &[u8],
) -> std::result::Result<Option<TunUdpDatagram>, &'static str> {
    parse_ipv4_udp_packet_inner(packet)
}

fn parse_ipv4_udp_packet_inner(
    packet: &[u8],
) -> std::result::Result<Option<TunUdpDatagram>, &'static str> {
    let Some(version_and_header_length) = packet.first().copied() else {
        return Err("empty IP packet");
    };
    if version_and_header_length >> 4 != 4 {
        return Ok(None);
    }
    if packet.len() < 20 {
        return Err("IPv4 packet is shorter than its minimum header");
    }
    let ip_header_length = usize::from(version_and_header_length & 0x0f) * 4;
    if ip_header_length < 20 || packet.len() < ip_header_length {
        return Err("IPv4 header length is invalid");
    }
    let total_length = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_length < ip_header_length || total_length > packet.len() {
        return Err("IPv4 total length is invalid");
    }
    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x3fff != 0 || packet[9] != 17 {
        return Ok(None);
    }
    if internet_checksum(&[&packet[..ip_header_length]]) != 0 {
        return Err("IPv4 header checksum is invalid");
    }
    if total_length < ip_header_length + 8 {
        return Err("IPv4 total length does not contain a UDP header");
    }
    let udp = &packet[ip_header_length..total_length];
    let udp_length = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_length < 8 || udp_length != udp.len() {
        return Err("UDP length is invalid");
    }
    let source_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let destination_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let source_port = u16::from_be_bytes([udp[0], udp[1]]);
    let destination_port = u16::from_be_bytes([udp[2], udp[3]]);
    if !valid_unicast_endpoint(source_ip, source_port)
        || !valid_unicast_endpoint(destination_ip, destination_port)
    {
        return Err("UDP flow endpoints must be unicast addresses and nonzero ports");
    }
    if u16::from_be_bytes([udp[6], udp[7]]) != 0 {
        let mut pseudo_header = [0u8; 12];
        pseudo_header[..4].copy_from_slice(&source_ip.octets());
        pseudo_header[4..8].copy_from_slice(&destination_ip.octets());
        pseudo_header[9] = 17;
        pseudo_header[10..12].copy_from_slice(&udp[4..6]);
        if internet_checksum(&[&pseudo_header, udp]) != 0 {
            return Err("IPv4 UDP checksum is invalid");
        }
    }
    Ok(Some(TunUdpDatagram {
        flow: TunUdpFlow {
            source: SocketAddr::V4(SocketAddrV4::new(source_ip, source_port)),
            destination: SocketAddr::V4(SocketAddrV4::new(destination_ip, destination_port)),
        },
        payload: udp[8..].to_vec(),
    }))
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Ipv6Transport {
    pub(crate) next_header: u8,
    pub(crate) offset: usize,
    pub(crate) total_len: usize,
    pub(crate) source: Ipv6Addr,
    pub(crate) destination: Ipv6Addr,
}

pub(crate) fn parse_ipv6_transport(
    packet: &[u8],
) -> std::result::Result<Option<Ipv6Transport>, &'static str> {
    if packet.first().is_none_or(|byte| byte >> 4 != 6) {
        return Ok(None);
    }
    if packet.len() < 40 {
        return Err("IPv6 packet is shorter than its fixed header");
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let total_len = 40usize
        .checked_add(payload_len)
        .ok_or("IPv6 payload length overflow")?;
    if total_len > packet.len() {
        return Err("IPv6 payload length exceeds the captured packet");
    }
    let mut next_header = packet[6];
    let mut offset = 40usize;
    for _ in 0..8 {
        match next_header {
            0 | 43 | 60 => {
                if offset + 2 > total_len {
                    return Err("truncated IPv6 extension header");
                }
                let header_len = (usize::from(packet[offset + 1]) + 1) * 8;
                if header_len < 8 || offset + header_len > total_len {
                    return Err("invalid IPv6 extension header length");
                }
                next_header = packet[offset];
                offset += header_len;
            }
            44 => return Ok(None),
            51 => {
                if offset + 2 > total_len {
                    return Err("truncated IPv6 authentication header");
                }
                let header_len = (usize::from(packet[offset + 1]) + 2) * 4;
                if header_len < 8 || offset + header_len > total_len {
                    return Err("invalid IPv6 authentication header length");
                }
                next_header = packet[offset];
                offset += header_len;
            }
            50 | 59 => return Ok(None),
            _ => {
                let source = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap());
                let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap());
                return Ok(Some(Ipv6Transport {
                    next_header,
                    offset,
                    total_len,
                    source,
                    destination,
                }));
            }
        }
    }
    Err("IPv6 extension header chain is too deep")
}

#[cfg(test)]
pub(crate) fn parse_ipv6_udp_packet(
    packet: &[u8],
) -> std::result::Result<Option<TunUdpDatagram>, &'static str> {
    parse_ipv6_udp_packet_inner(packet)
}

fn parse_ipv6_udp_packet_inner(
    packet: &[u8],
) -> std::result::Result<Option<TunUdpDatagram>, &'static str> {
    let Some(transport) = parse_ipv6_transport(packet)? else {
        return Ok(None);
    };
    if transport.next_header != 17 {
        return Ok(None);
    }
    if transport.total_len < transport.offset + 8 {
        return Err("IPv6 packet does not contain a UDP header");
    }
    let udp = &packet[transport.offset..transport.total_len];
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < 8 || udp_len != udp.len() {
        return Err("IPv6 UDP length is invalid");
    }
    let source_port = u16::from_be_bytes([udp[0], udp[1]]);
    let destination_port = u16::from_be_bytes([udp[2], udp[3]]);
    if !valid_unicast_ip_endpoint(IpAddr::V6(transport.source), source_port)
        || !valid_unicast_ip_endpoint(IpAddr::V6(transport.destination), destination_port)
    {
        return Err("IPv6 UDP flow endpoints must be unicast addresses and nonzero ports");
    }
    if u16::from_be_bytes([udp[6], udp[7]]) == 0 {
        return Err("IPv6 UDP checksum must not be zero");
    }
    let pseudo_header = ipv6_pseudo_header(transport.source, transport.destination, udp_len, 17)
        .map_err(|_| "IPv6 UDP pseudo-header length exceeds the supported packet size")?;
    if internet_checksum(&[&pseudo_header, udp]) != 0 {
        return Err("IPv6 UDP checksum is invalid");
    }
    Ok(Some(TunUdpDatagram {
        flow: TunUdpFlow {
            source: SocketAddr::V6(SocketAddrV6::new(transport.source, source_port, 0, 0)),
            destination: SocketAddr::V6(SocketAddrV6::new(
                transport.destination,
                destination_port,
                0,
                0,
            )),
        },
        payload: udp[8..].to_vec(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_checksum_sum(bytes: &[u8]) -> u64 {
        let mut sum = 0_u64;
        let (chunks, remainder) = bytes.as_chunks::<2>();
        for chunk in chunks {
            sum += u64::from(u16::from_be_bytes(*chunk));
        }
        if let [last] = remainder {
            sum += u64::from(*last) << 8;
        }
        sum
    }

    fn reference_fold(mut sum: u64) -> u16 {
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u16
    }

    fn reference_internet_checksum(parts: &[&[u8]]) -> u16 {
        let mut sum = 0_u64;
        for part in parts {
            sum += reference_checksum_sum(part);
        }
        !reference_fold(sum)
    }

    fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|index| {
                (index as u8)
                    .wrapping_mul(37)
                    .wrapping_add((index >> 8) as u8)
                    .wrapping_add(seed)
            })
            .collect()
    }

    fn assert_single_slice_matches_reference(bytes: &[u8]) {
        let expected_sum = reference_fold(reference_checksum_sum(bytes));
        let expected_csum = !expected_sum;

        assert_eq!(
            fold_internet_checksum(internet_checksum_sum(bytes)),
            expected_sum,
            "sum mismatch for len={}",
            bytes.len()
        );
        assert_eq!(
            internet_checksum(&[bytes]),
            expected_csum,
            "checksum mismatch for len={}",
            bytes.len()
        );
        assert_eq!(
            fold_internet_checksum(checksum_sum_scalar(bytes)),
            expected_sum,
            "scalar sum mismatch for len={}",
            bytes.len()
        );

        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: SSE2 is mandatory on x86_64.
            let sse2 = unsafe { checksum_sum_sse2(bytes) };
            assert_eq!(
                fold_internet_checksum(sse2),
                expected_sum,
                "SSE2 sum mismatch for len={}",
                bytes.len()
            );
            if std::arch::is_x86_feature_detected!("avx2") {
                // SAFETY: AVX2 was verified at runtime above.
                let avx2 = unsafe { checksum_sum_avx2(bytes) };
                assert_eq!(
                    fold_internet_checksum(avx2),
                    expected_sum,
                    "AVX2 sum mismatch for len={}",
                    bytes.len()
                );
            }
        }
    }

    #[test]
    fn simd_checksum_matches_reference_across_lengths_and_overflow_bounds() {
        for len in 0..=512 {
            let data = pattern_bytes(len, 11);
            assert_single_slice_matches_reference(&data);
        }

        for len in [1400, 1401, 1500, 4096, 16_384, 16_385, 65_535, 200_000] {
            let data = pattern_bytes(len, 73);
            assert_single_slice_matches_reference(&data);
            let all_ff = vec![0xff_u8; len];
            assert_single_slice_matches_reference(&all_ff);
        }
    }

    #[test]
    fn simd_checksum_matches_reference_across_unaligned_offsets() {
        let backing = pattern_bytes(16_385 + 64, 19);
        for offset in 0..32 {
            for len in [
                0, 1, 2, 3, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 1400, 1401,
                16_384, 16_385,
            ] {
                let slice = &backing[offset..offset + len];
                assert_single_slice_matches_reference(slice);
            }
        }
    }

    #[test]
    fn simd_checksum_matches_reference_on_edge_patterns() {
        for len in [
            0, 1, 2, 3, 15, 16, 63, 64, 65, 1400, 1401, 16_384, 16_385, 200_001,
        ] {
            let zeros = vec![0x00_u8; len];
            assert_single_slice_matches_reference(&zeros);

            let ones = vec![0xff_u8; len];
            assert_single_slice_matches_reference(&ones);

            let alt_00_ff: Vec<u8> = (0..len)
                .map(|index| if index % 2 == 0 { 0x00 } else { 0xff })
                .collect();
            assert_single_slice_matches_reference(&alt_00_ff);

            let alt_ff_00: Vec<u8> = (0..len)
                .map(|index| if index % 2 == 0 { 0xff } else { 0x00 })
                .collect();
            assert_single_slice_matches_reference(&alt_ff_00);
        }
    }

    #[test]
    fn simd_checksum_matches_reference_for_multi_slice_inputs() {
        let ipv4_pseudo = [192, 0, 2, 1, 198, 51, 100, 2, 0, 6, 0x05, 0x8c];
        let ipv6_pseudo = ipv6_pseudo_header(
            Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2),
            1421,
            6,
        )
        .unwrap();

        for payload_len in [0, 1, 19, 20, 63, 64, 65, 1400, 1401, 16_384, 65_535] {
            let payload = pattern_bytes(payload_len, 5);
            assert_eq!(
                internet_checksum(&[&ipv4_pseudo, &payload]),
                reference_internet_checksum(&[&ipv4_pseudo, &payload])
            );
            assert_eq!(
                internet_checksum(&[&ipv6_pseudo, &payload]),
                reference_internet_checksum(&[&ipv6_pseudo, &payload])
            );
            assert_eq!(
                internet_checksum(&[&[], &ipv4_pseudo, &[], &payload, &[]]),
                reference_internet_checksum(&[&[], &ipv4_pseudo, &[], &payload, &[]])
            );
        }

        // Preserve independent per-slice trailing-byte padding compatibility.
        let odd_a = pattern_bytes(65, 3);
        let odd_b = pattern_bytes(129, 9);
        assert_eq!(
            internet_checksum(&[&odd_a, &odd_b]),
            reference_internet_checksum(&[&odd_a, &odd_b])
        );
        assert_eq!(internet_checksum(&[]), reference_internet_checksum(&[]));
    }

    #[test]
    fn fold_u64_to_u16_matches_loop_fold_on_carry_boundaries() {
        for value in [
            0_u64,
            1,
            0xfffe,
            0xffff,
            0x1_0000,
            0x1_fffe,
            0x1_ffff,
            0x2_fffe,
            0x3_fffc,
            0xffff_ffff,
            0x0001_0000_ffff,
            0x8000_ffff_8000_0000,
            u64::MAX - 1,
            u64::MAX,
        ] {
            assert_eq!(
                fold_u64_to_u16_native(value),
                reference_fold(value),
                "fold mismatch for {value:#x}"
            );
        }
    }
}
