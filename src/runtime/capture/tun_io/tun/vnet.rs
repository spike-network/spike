//! Linux `IFF_VNET_HDR` (`virtio_net_hdr`) codec, checksum completion, and TSO
//! segmentation for L3 TUN frames.
//!
//! Linux TUN devices with `IFF_VNET_HDR` prepend a 10-byte `virtio_net_hdr` in
//! host native byte order (unless `TUNSETVNETLE` or `TUNSETVNETBE` is set).
//! When `TUN_F_CSUM` and `TUN_F_TSO4 | TUN_F_TSO6` are enabled via
//! `TUNSETOFFLOAD`, the kernel may deliver packets with deferred L4 checksums
//! (`VIRTIO_NET_HDR_F_NEEDS_CSUM`) and >MTU TCP super-frames
//! (`VIRTIO_NET_HDR_GSO_TCPV4` / `VIRTIO_NET_HDR_GSO_TCPV6`).
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::runtime::network::tun_packet::{
    fold_internet_checksum, internet_checksum, internet_checksum_sum,
};
#[cfg(test)]
use std::collections::VecDeque;
use std::fmt;
use std::io::{self, IoSlice};

/// Size in bytes of Linux `struct virtio_net_hdr`.
pub(super) const VIRTIO_NET_HDR_LEN: usize = 10;

/// All-zero `virtio_net_hdr` (`flags = 0`, `gso_type = VIRTIO_NET_HDR_GSO_NONE`)
/// prepended to outgoing TUN packets without heap allocation or copying.
const ZERO_VNET_HDR: [u8; VIRTIO_NET_HDR_LEN] = [0; VIRTIO_NET_HDR_LEN];

/// Read buffer capacity for a single vnet-framed TUN read (`virtio_net_hdr` +
/// maximum 64 KiB IP/GSO super-frame).
const VNET_RX_BUFFER_LEN: usize = VIRTIO_NET_HDR_LEN + 65_535;

const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
#[cfg(test)]
const VIRTIO_NET_HDR_F_DATA_VALID: u8 = 2;

const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;
const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

const IPPROTO_TCP: u8 = 6;
const TCP_CSUM_OFFSET: u16 = 16;
const IPV6_EXT_HOP_BY_HOP: u8 = 0;
const IPV6_EXT_DEST_OPTIONS: u8 = 60;
const MAX_IPV6_EXT_HEADERS: usize = 8;

const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_PSH: u8 = 0x08;
const TCP_FLAG_ACK: u8 = 0x10;
const TCP_FLAG_URG: u8 = 0x20;
const TCP_FLAG_ECE: u8 = 0x40;
const TCP_FLAG_CWR: u8 = 0x80;

/// Flags that disqualify a segment from TX GSO coalescing.
const TX_GSO_FORBIDDEN_TCP_FLAGS: u8 =
    TCP_FLAG_FIN | TCP_FLAG_SYN | TCP_FLAG_RST | TCP_FLAG_URG | TCP_FLAG_ECE | TCP_FLAG_CWR;

/// Maximum TCP segments coalesced into one Linux `virtio_net_hdr` GSO `writev`.
pub(super) const MAX_TX_GSO_SEGMENTS: usize = 44;

/// Maximum combined L3+L4 header size supported for TX GSO coalescing (60B IPv4 + 60B TCP = 120B).
const MAX_TX_GSO_HEADER_LEN: usize = 128;

const MAX_GSO_SEGMENTS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VnetError {
    TruncatedHeader,
    EmptyPayload,
    UnsupportedGsoType(u8),
    ZeroGsoSize,
    InvalidChecksumRange,
    InvalidIpHeader,
    InvalidTransportHeader,
    SegmentTooLarge,
    TooManySegments,
}

impl fmt::Display for VnetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader => write!(formatter, "vnet frame shorter than 10-byte header"),
            Self::EmptyPayload => write!(formatter, "vnet frame has no IP payload"),
            Self::UnsupportedGsoType(gso_type) => {
                write!(
                    formatter,
                    "unsupported virtio_net_hdr gso_type {gso_type:#x}"
                )
            }
            Self::ZeroGsoSize => write!(formatter, "GSO frame has zero gso_size"),
            Self::InvalidChecksumRange => {
                write!(
                    formatter,
                    "vnet checksum offset is out of bounds or unaligned"
                )
            }
            Self::InvalidIpHeader => write!(formatter, "malformed IP header in GSO frame"),
            Self::InvalidTransportHeader => {
                write!(formatter, "malformed or non-TCP header in GSO frame")
            }
            Self::SegmentTooLarge => {
                write!(formatter, "GSO segment length exceeds IP length limit")
            }
            Self::TooManySegments => {
                write!(formatter, "GSO frame exceeds maximum segment count")
            }
        }
    }
}

impl std::error::Error for VnetError {}

/// Parsed 10-byte `struct virtio_net_hdr` in host native byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VirtioNetHdr {
    flags: u8,
    gso_type: u8,
    hdr_len: u16,
    gso_size: u16,
    csum_start: u16,
    csum_offset: u16,
}

impl VirtioNetHdr {
    fn parse(bytes: &[u8]) -> Result<Self, VnetError> {
        if bytes.len() < VIRTIO_NET_HDR_LEN {
            return Err(VnetError::TruncatedHeader);
        }
        Ok(Self {
            flags: bytes[0],
            gso_type: bytes[1],
            hdr_len: u16::from_ne_bytes([bytes[2], bytes[3]]),
            gso_size: u16::from_ne_bytes([bytes[4], bytes[5]]),
            csum_start: u16::from_ne_bytes([bytes[6], bytes[7]]),
            csum_offset: u16::from_ne_bytes([bytes[8], bytes[9]]),
        })
    }

    fn to_bytes(self) -> [u8; VIRTIO_NET_HDR_LEN] {
        let mut out = [0_u8; VIRTIO_NET_HDR_LEN];
        out[0] = self.flags;
        out[1] = self.gso_type;
        out[2..4].copy_from_slice(&self.hdr_len.to_ne_bytes());
        out[4..6].copy_from_slice(&self.gso_size.to_ne_bytes());
        out[6..8].copy_from_slice(&self.csum_start.to_ne_bytes());
        out[8..10].copy_from_slice(&self.csum_offset.to_ne_bytes());
        out
    }
}

/// Prepared TX metadata for one `IFF_VNET_HDR` TUN write.
///
/// Stores the 10-byte `virtio_net_hdr` and, when TCP checksum offload applies,
/// the byte offset and uncomplemented big-endian pseudo-header partial sum so
/// the caller can submit scatter-gather `IoSlice`s without copying `packet`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VnetTxFrame {
    hdr: [u8; VIRTIO_NET_HDR_LEN],
    patch: Option<(usize, [u8; 2])>,
}

/// Scatter-gather slices referencing [`VnetTxFrame`] and the outgoing IP packet.
pub(crate) struct VnetTxSlices<'a> {
    slices: [IoSlice<'a>; 4],
    len: usize,
}

impl<'a> VnetTxSlices<'a> {
    pub(crate) fn as_slice(&self) -> &[IoSlice<'a>] {
        &self.slices[..self.len]
    }
}

impl VnetTxFrame {
    pub(crate) fn io_slices<'a>(&'a self, packet: &'a [u8]) -> VnetTxSlices<'a> {
        match &self.patch {
            Some((csum_pos, csum_bytes)) => VnetTxSlices {
                slices: [
                    IoSlice::new(&self.hdr),
                    IoSlice::new(&packet[..*csum_pos]),
                    IoSlice::new(csum_bytes),
                    IoSlice::new(&packet[*csum_pos + 2..]),
                ],
                len: 4,
            },
            None => VnetTxSlices {
                slices: [
                    IoSlice::new(&self.hdr),
                    IoSlice::new(packet),
                    IoSlice::new(&[]),
                    IoSlice::new(&[]),
                ],
                len: 2,
            },
        }
    }
}

/// Metadata for a coalesced Linux `virtio_net_hdr` TX TCP GSO super-frame.
///
/// Holds the 10-byte `virtio_net_hdr` and the patched combined IP+TCP header on
/// the stack so `writev` gathers payload slices directly from each queued
/// packet with zero payload copies.
pub(super) struct VnetTxGsoPlan {
    pub(super) hdr: [u8; VIRTIO_NET_HDR_LEN],
    ip_tcp_hdr: [u8; MAX_TX_GSO_HEADER_LEN],
    pub(super) hdr_total: usize,
    pub(super) segment_count: usize,
    pub(super) total_payload: usize,
}

impl VnetTxGsoPlan {
    pub(super) fn ip_tcp_header(&self) -> &[u8] {
        &self.ip_tcp_hdr[..self.hdr_total]
    }

    pub(super) fn wire_len(&self) -> usize {
        VIRTIO_NET_HDR_LEN + self.hdr_total + self.total_payload
    }
}

#[derive(Clone, Copy)]
struct TxTcpSegMeta {
    is_v4: bool,
    tcp_offset: usize,
    hdr_total: usize,
    payload_len: usize,
    seq: u32,
    flags: u8,
}

fn parse_tx_gso_candidate(packet: &[u8]) -> Option<TxTcpSegMeta> {
    let version = packet.first().map(|byte| byte >> 4)?;
    match version {
        4 => {
            if packet.len() < 40 {
                return None;
            }
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            if ihl < 20 || ihl > packet.len() {
                return None;
            }
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if total_len != packet.len() {
                return None;
            }
            if u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
                return None;
            }
            if packet[9] != IPPROTO_TCP {
                return None;
            }
            let tcp_hdr_len = parse_tcp_header_len(packet, ihl, total_len).ok()?;
            let hdr_total = ihl + tcp_hdr_len;
            if hdr_total > MAX_TX_GSO_HEADER_LEN || hdr_total >= total_len {
                return None;
            }
            let flags = packet[ihl + 13];
            if (flags & TX_GSO_FORBIDDEN_TCP_FLAGS) != 0 || (flags & TCP_FLAG_ACK) == 0 {
                return None;
            }
            let seq = u32::from_be_bytes(packet[ihl + 4..ihl + 8].try_into().ok()?);
            Some(TxTcpSegMeta {
                is_v4: true,
                tcp_offset: ihl,
                hdr_total,
                payload_len: total_len - hdr_total,
                seq,
                flags,
            })
        }
        6 => {
            if packet.len() < 60 {
                return None;
            }
            // Only coalesce plain IPv6 (no extension headers) so GSO header framing stays exact.
            if packet[6] != IPPROTO_TCP {
                return None;
            }
            let declared_payload = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if declared_payload == 0 || 40usize.checked_add(declared_payload) != Some(packet.len())
            {
                return None;
            }
            let tcp_hdr_len = parse_tcp_header_len(packet, 40, packet.len()).ok()?;
            let hdr_total = 40 + tcp_hdr_len;
            if hdr_total > MAX_TX_GSO_HEADER_LEN || hdr_total >= packet.len() {
                return None;
            }
            let flags = packet[40 + 13];
            if (flags & TX_GSO_FORBIDDEN_TCP_FLAGS) != 0 || (flags & TCP_FLAG_ACK) == 0 {
                return None;
            }
            let seq = u32::from_be_bytes(packet[40 + 4..40 + 8].try_into().ok()?);
            Some(TxTcpSegMeta {
                is_v4: false,
                tcp_offset: 40,
                hdr_total,
                payload_len: packet.len() - hdr_total,
                seq,
                flags,
            })
        }
        _ => None,
    }
}

fn same_tx_gso_flow(first: &[u8], next: &[u8], meta: TxTcpSegMeta) -> bool {
    let tcp = meta.tcp_offset;
    // Compare IP addresses + TOS/version/TTL/hop-limit + TCP ports/ack/window/options.
    let ip_match = if meta.is_v4 {
        first[0] == next[0]
            && first[1] == next[1]
            && first[8] == next[8]
            && first[12..20] == next[12..20]
            && first[20..tcp] == next[20..tcp]
    } else {
        first[0..4] == next[0..4] && first[7..40] == next[7..40]
    };
    if !ip_match {
        return false;
    }
    // TCP src/dst ports (0..4), ack_num (8..12), data_offset (12), window (14..16),
    // urgent ptr (18..20), and any TCP options (20..tcp_hdr_len) must match.
    first[tcp..tcp + 4] == next[tcp..tcp + 4]
        && first[tcp + 8..tcp + 13] == next[tcp + 8..tcp + 13]
        && first[tcp + 14..tcp + 16] == next[tcp + 14..tcp + 16]
        && first[tcp + 18..meta.hdr_total] == next[tcp + 18..meta.hdr_total]
}

/// Inspects the leading packets of `queue` and returns a `VnetTxGsoPlan` when
/// 2 or more consecutive TCP segments belong to the same flow and can be sent
/// in a single Linux `virtio_net_hdr` GSO `writev`.
pub(super) fn plan_vnet_tx_tcp_gso(
    queue: &std::collections::VecDeque<Vec<u8>>,
) -> Option<VnetTxGsoPlan> {
    if queue.len() < 2 {
        return None;
    }
    let first_pkt = queue.front()?;
    let first = parse_tx_gso_candidate(first_pkt)?;
    // Preserve explicit PSH boundaries by not merging segments after a PSH.
    if (first.flags & TCP_FLAG_PSH) != 0 {
        return None;
    }
    let gso_size = first.payload_len;
    let gso_size_u16 = u16::try_from(gso_size).ok()?;
    let mut segment_count = 1usize;
    let mut total_payload = gso_size;
    let mut last_flags = first.flags;
    let max_segments = queue.len().min(MAX_TX_GSO_SEGMENTS);

    for pkt in queue.iter().take(max_segments).skip(1) {
        let Some(next) = parse_tx_gso_candidate(pkt) else {
            break;
        };
        if next.is_v4 != first.is_v4
            || next.tcp_offset != first.tcp_offset
            || next.hdr_total != first.hdr_total
            || next.payload_len > gso_size
            || next.seq != first.seq.wrapping_add(total_payload as u32)
            || !same_tx_gso_flow(first_pkt, pkt, first)
        {
            break;
        }
        let next_total_payload = total_payload + next.payload_len;
        let next_ip_len = first.hdr_total + next_total_payload;
        if next_ip_len > usize::from(u16::MAX) {
            break;
        }
        if !first.is_v4 && (next_ip_len - 40) > usize::from(u16::MAX) {
            break;
        }
        segment_count += 1;
        total_payload = next_total_payload;
        last_flags = next.flags;
        if next.payload_len < gso_size || (next.flags & TCP_FLAG_PSH) != 0 {
            break;
        }
    }

    if segment_count < 2 {
        return None;
    }

    let mut ip_tcp_hdr = [0_u8; MAX_TX_GSO_HEADER_LEN];
    ip_tcp_hdr[..first.hdr_total].copy_from_slice(&first_pkt[..first.hdr_total]);
    let combined_flags = first.flags | (last_flags & TCP_FLAG_PSH);
    ip_tcp_hdr[first.tcp_offset + 13] = combined_flags;

    let combined_tcp_len = (first.hdr_total - first.tcp_offset) + total_payload;
    let (gso_type, csum_start) = if first.is_v4 {
        let total_len = u16::try_from(first.hdr_total + total_payload).ok()?;
        ip_tcp_hdr[2..4].copy_from_slice(&total_len.to_be_bytes());
        ip_tcp_hdr[10..12].copy_from_slice(&[0, 0]);
        let ip_csum = internet_checksum(&[&ip_tcp_hdr[..first.tcp_offset]]);
        ip_tcp_hdr[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        // Linux `tcp_gso_segment` adjusts `th->check` from the super-frame's
        // combined TCP length down to each segment's length, so seed the IPv4
        // pseudo-header with `combined_tcp_len`.
        let mut pseudo = [0_u8; 12];
        pseudo[0..4].copy_from_slice(&ip_tcp_hdr[12..16]);
        pseudo[4..8].copy_from_slice(&ip_tcp_hdr[16..20]);
        pseudo[9] = IPPROTO_TCP;
        pseudo[10..12].copy_from_slice(&u16::try_from(combined_tcp_len).ok()?.to_be_bytes());
        let pseudo_csum = fold_internet_checksum(internet_checksum_sum(&pseudo));
        ip_tcp_hdr[first.tcp_offset + 16..first.tcp_offset + 18]
            .copy_from_slice(&pseudo_csum.to_be_bytes());
        (
            VIRTIO_NET_HDR_GSO_TCPV4,
            u16::try_from(first.tcp_offset).ok()?,
        )
    } else {
        let payload_len = u16::try_from((first.hdr_total - 40) + total_payload).ok()?;
        ip_tcp_hdr[4..6].copy_from_slice(&payload_len.to_be_bytes());

        // Seed the IPv6 pseudo-header with `combined_tcp_len` for `tcp_gso_segment`.
        let mut pseudo = [0_u8; 40];
        pseudo[0..16].copy_from_slice(&ip_tcp_hdr[8..24]);
        pseudo[16..32].copy_from_slice(&ip_tcp_hdr[24..40]);
        pseudo[32..36].copy_from_slice(&u32::try_from(combined_tcp_len).ok()?.to_be_bytes());
        pseudo[39] = IPPROTO_TCP;
        let pseudo_csum = fold_internet_checksum(internet_checksum_sum(&pseudo));
        ip_tcp_hdr[40 + 16..40 + 18].copy_from_slice(&pseudo_csum.to_be_bytes());
        (VIRTIO_NET_HDR_GSO_TCPV6, 40_u16)
    };

    let hdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type,
        hdr_len: u16::try_from(first.hdr_total).ok()?,
        gso_size: gso_size_u16,
        csum_start,
        csum_offset: TCP_CSUM_OFFSET,
    };

    Some(VnetTxGsoPlan {
        hdr: hdr.to_bytes(),
        ip_tcp_hdr,
        hdr_total: first.hdr_total,
        segment_count,
        total_payload,
    })
}

/// Prepares a `virtio_net_hdr` and optional 2-byte TCP pseudo-header checksum
/// patch for Linux `IFF_VNET_HDR` TX checksum offload (`TUN_F_CSUM`).
///
/// For unfragmented IPv4/IPv6 TCP packets with valid header lengths, emits
/// `VIRTIO_NET_HDR_F_NEEDS_CSUM` and computes only the IP pseudo-header partial
/// sum (avoiding a full payload scan). All other packets (UDP, ICMP, fragments,
/// truncated packets, or unsupported IPv6 extension headers) fall back safely
/// to an all-zero `virtio_net_hdr`.
pub(crate) fn prepare_vnet_tx_tcp_offload(packet: &[u8]) -> VnetTxFrame {
    try_prepare_vnet_tx_tcp_offload(packet).unwrap_or(VnetTxFrame {
        hdr: ZERO_VNET_HDR,
        patch: None,
    })
}

fn try_prepare_vnet_tx_tcp_offload(packet: &[u8]) -> Option<VnetTxFrame> {
    match packet.first().map(|byte| byte >> 4)? {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            if ihl < 20 || ihl > packet.len() {
                return None;
            }
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if total_len != packet.len() {
                return None;
            }
            // Reject IPv4 fragments (MF bit or non-zero fragment offset).
            if u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
                return None;
            }
            if packet[9] != IPPROTO_TCP {
                return None;
            }
            parse_tcp_header_len(packet, ihl, total_len).ok()?;
            let tcp_len = total_len - ihl;
            let csum_start = u16::try_from(ihl).ok()?;
            let csum_pos = ihl + usize::from(TCP_CSUM_OFFSET);

            let mut pseudo = [0_u8; 12];
            pseudo[0..4].copy_from_slice(&packet[12..16]);
            pseudo[4..8].copy_from_slice(&packet[16..20]);
            pseudo[9] = IPPROTO_TCP;
            pseudo[10..12].copy_from_slice(&u16::try_from(tcp_len).ok()?.to_be_bytes());
            let pseudo_csum = fold_internet_checksum(internet_checksum_sum(&pseudo));

            let hdr = VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_NONE,
                hdr_len: 0,
                gso_size: 0,
                csum_start,
                csum_offset: TCP_CSUM_OFFSET,
            };
            Some(VnetTxFrame {
                hdr: hdr.to_bytes(),
                patch: Some((csum_pos, pseudo_csum.to_be_bytes())),
            })
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if payload_len == 0 || 40usize.checked_add(payload_len) != Some(packet.len()) {
                return None;
            }
            let tcp_offset = locate_ipv6_tcp_header(packet).ok()?;
            parse_tcp_header_len(packet, tcp_offset, packet.len()).ok()?;
            let tcp_len = packet.len() - tcp_offset;
            let csum_start = u16::try_from(tcp_offset).ok()?;
            let csum_pos = tcp_offset + usize::from(TCP_CSUM_OFFSET);

            let mut pseudo = [0_u8; 40];
            pseudo[0..16].copy_from_slice(&packet[8..24]);
            pseudo[16..32].copy_from_slice(&packet[24..40]);
            pseudo[32..36].copy_from_slice(&u32::try_from(tcp_len).ok()?.to_be_bytes());
            pseudo[39] = IPPROTO_TCP;
            let pseudo_csum = fold_internet_checksum(internet_checksum_sum(&pseudo));

            let hdr = VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_NONE,
                hdr_len: 0,
                gso_size: 0,
                csum_start,
                csum_offset: TCP_CSUM_OFFSET,
            };
            Some(VnetTxFrame {
                hdr: hdr.to_bytes(),
                patch: Some((csum_pos, pseudo_csum.to_be_bytes())),
            })
        }
        _ => None,
    }
}

/// Returns scatter-gather slices prepending a 10-byte zero `virtio_net_hdr`
/// (`flags = 0`, `gso_type = VIRTIO_NET_HDR_GSO_NONE`) before `packet` for
/// zero-copy `writev` submission.
pub(super) fn prepend_vnet_tx(packet: &[u8]) -> [IoSlice<'_>; 2] {
    [IoSlice::new(&ZERO_VNET_HDR), IoSlice::new(packet)]
}

/// Tries `TUNSETOFFLOAD` bitmasks in preference order and returns the first
/// accepted mask, or `None` if every candidate was rejected.
pub(super) fn negotiate_offload(
    candidates: &[u32],
    mut apply: impl FnMut(u32) -> io::Result<()>,
) -> Option<u32> {
    for &mask in candidates {
        match apply(mask) {
            Ok(()) => return Some(mask),
            Err(error) => {
                tracing::debug!(
                    offload_mask = format_args!("{mask:#x}"),
                    %error,
                    "TUNSETOFFLOAD rejected offload mask; trying fallback"
                );
            }
        }
    }
    None
}

/// Strips the 10-byte `virtio_net_hdr` from `frame`, finishes any deferred L4
/// checksum, and segments TCPv4/TCPv6 GSO super-frames into valid L3 packets.
#[cfg(any(test, feature = "bench-internals"))]
pub(crate) fn strip_and_split_vnet_rx(
    frame: &[u8],
    out: &mut impl FnMut(Vec<u8>),
) -> Result<(), VnetError> {
    let hdr = VirtioNetHdr::parse(frame)?;
    let payload = &frame[VIRTIO_NET_HDR_LEN..];
    if payload.is_empty() {
        return Err(VnetError::EmptyPayload);
    }

    if hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE {
        let mut packet = payload.to_vec();
        if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 {
            complete_partial_checksum(
                &mut packet,
                usize::from(hdr.csum_start),
                usize::from(hdr.csum_offset),
            )?;
        }
        out(packet);
        return Ok(());
    }

    match hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN {
        VIRTIO_NET_HDR_GSO_TCPV4 => split_tcpv4(payload, usize::from(hdr.gso_size), out),
        VIRTIO_NET_HDR_GSO_TCPV6 => split_tcpv6(payload, usize::from(hdr.gso_size), out),
        _ => Err(VnetError::UnsupportedGsoType(hdr.gso_type)),
    }
}

/// Fast-path decoder for non-GSO frames that completes `NEEDS_CSUM` in place
/// without allocating a `Vec`. Returns `Ok(None)` when the frame requires GSO
/// segmentation.
///
/// When `skip_non_syn_tcp_csum` is true (Linux `TUN_F_CSUM` paired with a
/// userspace stack configured for `Checksum::None` on TCP), non-SYN TCP frames
/// skip the full-payload software checksum scan because the stack never verifies
/// established TCP checksums; UDP, ICMP, and TCP SYN frames still complete
/// their checksums in place.
fn decode_single_in_place(
    frame: &mut [u8],
    skip_non_syn_tcp_csum: bool,
) -> Result<Option<&[u8]>, VnetError> {
    let hdr = VirtioNetHdr::parse(frame)?;
    let payload = &mut frame[VIRTIO_NET_HDR_LEN..];
    if payload.is_empty() {
        return Err(VnetError::EmptyPayload);
    }
    if hdr.gso_type != VIRTIO_NET_HDR_GSO_NONE {
        return Ok(None);
    }
    if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 {
        let csum_start = usize::from(hdr.csum_start);
        let csum_offset = usize::from(hdr.csum_offset);
        let can_skip = skip_non_syn_tcp_csum
            && hdr.csum_offset == TCP_CSUM_OFFSET
            && is_non_syn_tcp_at(payload, csum_start);
        if !can_skip {
            complete_partial_checksum(payload, csum_start, csum_offset)?;
        }
    }
    Ok(Some(payload))
}

fn is_non_syn_tcp_at(packet: &[u8], l4_offset: usize) -> bool {
    let Some(version) = packet.first().map(|byte| byte >> 4) else {
        return false;
    };
    let is_tcp = match version {
        4 => packet.len() >= 20 && packet[9] == IPPROTO_TCP,
        6 => packet.len() >= 40 && locate_ipv6_tcp_header(packet).ok() == Some(l4_offset),
        _ => false,
    };
    is_tcp
        && l4_offset
            .checked_add(14)
            .is_some_and(|end| end <= packet.len())
        && (packet[l4_offset + 13] & TCP_FLAG_SYN) == 0
}

#[derive(Debug, Clone, Copy)]
enum ActiveGsoFamily {
    Ipv4 {
        ihl: usize,
        base_ip_id: u16,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
    },
    Ipv6 {
        src_ip: [u8; 16],
        dst_ip: [u8; 16],
    },
}

/// Cursor streaming segmented packets directly out of `VnetRxBuffer::raw_buf`
/// into the caller's output buffer with zero per-segment heap allocations.
#[derive(Debug, Clone, Copy)]
struct ActiveGso {
    family: ActiveGsoFamily,
    tcp_offset: usize,
    hdr_total: usize,
    effective_len: usize,
    gso_size: usize,
    base_seq: u32,
    orig_flags: u8,
    next_idx: usize,
    num_segs: usize,
}

impl ActiveGso {
    fn parse(frame: &[u8]) -> Result<Self, VnetError> {
        let hdr = VirtioNetHdr::parse(frame)?;
        let packet = &frame[VIRTIO_NET_HDR_LEN..];
        if packet.is_empty() {
            return Err(VnetError::EmptyPayload);
        }
        let gso_size = usize::from(hdr.gso_size);
        if gso_size == 0 {
            return Err(VnetError::ZeroGsoSize);
        }
        match hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN {
            VIRTIO_NET_HDR_GSO_TCPV4 => {
                if packet.len() < 20 || (packet[0] >> 4) != 4 {
                    return Err(VnetError::InvalidIpHeader);
                }
                let ihl = usize::from(packet[0] & 0x0f) * 4;
                if ihl < 20 || ihl > packet.len() {
                    return Err(VnetError::InvalidIpHeader);
                }
                if u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
                    return Err(VnetError::InvalidIpHeader);
                }
                if packet[9] != IPPROTO_TCP {
                    return Err(VnetError::InvalidTransportHeader);
                }
                let declared_total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
                let effective_len = if declared_total == 0 {
                    packet.len()
                } else if declared_total < ihl + 20 || declared_total > packet.len() {
                    return Err(VnetError::InvalidIpHeader);
                } else {
                    declared_total
                };
                let tcp_offset = ihl;
                let tcp_hdr_len = parse_tcp_header_len(packet, tcp_offset, effective_len)?;
                let hdr_total = tcp_offset + tcp_hdr_len;
                if hdr_total
                    .checked_add(gso_size)
                    .is_none_or(|len| len > usize::from(u16::MAX))
                {
                    return Err(VnetError::SegmentTooLarge);
                }
                let payload_len = effective_len - hdr_total;
                let num_segs = payload_len.div_ceil(gso_size).max(1);
                if num_segs > MAX_GSO_SEGMENTS {
                    return Err(VnetError::TooManySegments);
                }
                Ok(Self {
                    family: ActiveGsoFamily::Ipv4 {
                        ihl,
                        base_ip_id: u16::from_be_bytes([packet[4], packet[5]]),
                        src_ip: packet[12..16].try_into().expect("IPv4 source length"),
                        dst_ip: packet[16..20].try_into().expect("IPv4 destination length"),
                    },
                    tcp_offset,
                    hdr_total,
                    effective_len,
                    gso_size,
                    base_seq: u32::from_be_bytes(
                        packet[tcp_offset + 4..tcp_offset + 8]
                            .try_into()
                            .expect("TCP seq length"),
                    ),
                    orig_flags: packet[tcp_offset + 13],
                    next_idx: 0,
                    num_segs,
                })
            }
            VIRTIO_NET_HDR_GSO_TCPV6 => {
                if packet.len() < 40 || (packet[0] >> 4) != 6 {
                    return Err(VnetError::InvalidIpHeader);
                }
                let declared_payload = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
                let effective_len = if declared_payload == 0 {
                    packet.len()
                } else {
                    let declared_total = 40 + declared_payload;
                    if declared_total > packet.len() {
                        return Err(VnetError::InvalidIpHeader);
                    }
                    declared_total
                };
                let tcp_offset = locate_ipv6_tcp_header(&packet[..effective_len])?;
                let tcp_hdr_len = parse_tcp_header_len(packet, tcp_offset, effective_len)?;
                let hdr_total = tcp_offset + tcp_hdr_len;
                let per_seg_payload_limit = (hdr_total - 40).checked_add(gso_size);
                if per_seg_payload_limit.is_none_or(|len| len > usize::from(u16::MAX)) {
                    return Err(VnetError::SegmentTooLarge);
                }
                let payload_len = effective_len - hdr_total;
                let num_segs = payload_len.div_ceil(gso_size).max(1);
                if num_segs > MAX_GSO_SEGMENTS {
                    return Err(VnetError::TooManySegments);
                }
                Ok(Self {
                    family: ActiveGsoFamily::Ipv6 {
                        src_ip: packet[8..24].try_into().expect("IPv6 source length"),
                        dst_ip: packet[24..40].try_into().expect("IPv6 destination length"),
                    },
                    tcp_offset,
                    hdr_total,
                    effective_len,
                    gso_size,
                    base_seq: u32::from_be_bytes(
                        packet[tcp_offset + 4..tcp_offset + 8]
                            .try_into()
                            .expect("TCP seq length"),
                    ),
                    orig_flags: packet[tcp_offset + 13],
                    next_idx: 0,
                    num_segs,
                })
            }
            other => Err(VnetError::UnsupportedGsoType(other)),
        }
    }

    /// Writes the next segment directly into `out` and advances the cursor.
    /// Returns `None` if the segment exceeds `out.len()`.
    fn emit_next(&mut self, raw_buf: &[u8], out: &mut [u8], skip_tcp_csum: bool) -> Option<usize> {
        let idx = self.next_idx;
        self.next_idx += 1;
        let packet = &raw_buf[VIRTIO_NET_HDR_LEN..VIRTIO_NET_HDR_LEN + self.effective_len];
        let payload_len = self.effective_len - self.hdr_total;
        let start = idx * self.gso_size;
        let end = (start + self.gso_size).min(payload_len);
        let chunk = &packet[self.hdr_total + start..self.hdr_total + end];
        let seg_len = self.hdr_total + chunk.len();
        if seg_len > out.len() {
            return None;
        }
        let seg = &mut out[..seg_len];
        seg[..self.hdr_total].copy_from_slice(&packet[..self.hdr_total]);
        seg[self.hdr_total..].copy_from_slice(chunk);

        let is_first = idx == 0;
        let is_last = idx + 1 == self.num_segs;
        let seg_flags = segment_tcp_flags(self.orig_flags, is_first, is_last);
        let seg_seq = self.base_seq.wrapping_add(start as u32);
        update_tcp_segment_header(&mut seg[self.tcp_offset..], seg_seq, seg_flags);

        match self.family {
            ActiveGsoFamily::Ipv4 {
                ihl,
                base_ip_id,
                src_ip,
                dst_ip,
            } => {
                let seg_total_len = seg_len as u16;
                seg[2..4].copy_from_slice(&seg_total_len.to_be_bytes());
                seg[4..6].copy_from_slice(&base_ip_id.wrapping_add(idx as u16).to_be_bytes());
                seg[10..12].copy_from_slice(&[0, 0]);
                let ip_csum = internet_checksum(&[&seg[..ihl]]);
                seg[10..12].copy_from_slice(&ip_csum.to_be_bytes());
                if !skip_tcp_csum || (seg_flags & TCP_FLAG_SYN) != 0 {
                    let tcp_csum = ipv4_tcp_checksum(src_ip, dst_ip, &seg[self.tcp_offset..]);
                    seg[self.tcp_offset + 16..self.tcp_offset + 18]
                        .copy_from_slice(&tcp_csum.to_be_bytes());
                }
            }
            ActiveGsoFamily::Ipv6 { src_ip, dst_ip } => {
                let seg_payload_len = (seg_len - 40) as u16;
                seg[4..6].copy_from_slice(&seg_payload_len.to_be_bytes());
                if !skip_tcp_csum || (seg_flags & TCP_FLAG_SYN) != 0 {
                    let tcp_csum = ipv6_tcp_checksum(src_ip, dst_ip, &seg[self.tcp_offset..]);
                    seg[self.tcp_offset + 16..self.tcp_offset + 18]
                        .copy_from_slice(&tcp_csum.to_be_bytes());
                }
            }
        }
        Some(seg_len)
    }

    fn has_more(&self) -> bool {
        self.next_idx < self.num_segs
    }
}

/// Reusable receive buffer and zero-allocation GSO segment cursor for one
/// `IFF_VNET_HDR` TUN fd.
#[derive(Debug)]
pub(super) struct VnetRxBuffer {
    raw_buf: Vec<u8>,
    gso: Option<ActiveGso>,
    skip_tcp_csum: bool,
}

impl VnetRxBuffer {
    #[cfg(test)]
    pub(super) fn new() -> Self {
        Self::with_skip_tcp_checksum(false)
    }

    pub(super) fn with_skip_tcp_checksum(skip_tcp_csum: bool) -> Self {
        Self {
            raw_buf: vec![0; VNET_RX_BUFFER_LEN],
            gso: None,
            skip_tcp_csum,
        }
    }

    /// Reads the next decoded L3 packet into `out`.
    ///
    /// Streams buffered GSO segments directly out of `raw_buf` before reading
    /// from the descriptor so `WouldBlock` is only returned once all segments
    /// have been delivered. Malformed or oversized frames are logged at `debug`
    /// and skipped so one bad frame cannot terminate the TUN driver loop.
    pub(super) fn read_packet(
        &mut self,
        out: &mut [u8],
        mut read_raw: impl FnMut(&mut [u8]) -> io::Result<usize>,
    ) -> io::Result<usize> {
        loop {
            if let Some(mut gso) = self.gso {
                let emitted = gso.emit_next(&self.raw_buf, out, self.skip_tcp_csum);
                self.gso = gso.has_more().then_some(gso);
                if let Some(len) = emitted {
                    return Ok(len);
                }
                tracing::debug!(
                    buffer_len = out.len(),
                    "dropping oversized segmented TUN packet"
                );
                continue;
            }

            let read = read_raw(&mut self.raw_buf)?;
            if read == 0 {
                return Ok(0);
            }

            match decode_single_in_place(&mut self.raw_buf[..read], self.skip_tcp_csum) {
                Ok(Some(packet)) => {
                    if packet.len() <= out.len() {
                        out[..packet.len()].copy_from_slice(packet);
                        return Ok(packet.len());
                    }
                    tracing::debug!(
                        packet_len = packet.len(),
                        buffer_len = out.len(),
                        "dropping oversized vnet TUN packet"
                    );
                }
                Ok(None) => match ActiveGso::parse(&self.raw_buf[..read]) {
                    Ok(gso) => {
                        self.gso = Some(gso);
                    }
                    Err(error) => {
                        tracing::debug!(%error, frame_len = read, "dropping malformed GSO TUN frame");
                    }
                },
                Err(error) => {
                    tracing::debug!(%error, frame_len = read, "dropping malformed vnet TUN frame");
                }
            }
        }
    }
}

/// Finishes a Linux `CHECKSUM_PARTIAL` L4 checksum in place.
///
/// The kernel pre-populates `packet[csum_start + csum_offset..+2]` with the
/// uncomplemented 1's-complement sum of the IP pseudo-header, so summing from
/// `csum_start` through the end of `packet` and inverting yields the final
/// transport checksum. Matches Linux `skb_checksum_help` by mapping `0x0000`
/// to `0xFFFF` (`CSUM_MANGLED_0`), which is required by UDP and equivalent to
/// zero in 1's-complement verification for TCP and ICMPv6.
fn complete_partial_checksum(
    packet: &mut [u8],
    csum_start: usize,
    csum_offset: usize,
) -> Result<(), VnetError> {
    if !csum_offset.is_multiple_of(2) {
        return Err(VnetError::InvalidChecksumRange);
    }
    let csum_pos = csum_start
        .checked_add(csum_offset)
        .ok_or(VnetError::InvalidChecksumRange)?;
    let csum_end = csum_pos
        .checked_add(2)
        .ok_or(VnetError::InvalidChecksumRange)?;
    if csum_end > packet.len() {
        return Err(VnetError::InvalidChecksumRange);
    }

    let sum = internet_checksum_sum(&packet[csum_start..]);
    let checksum = match !fold_internet_checksum(sum) {
        0 => 0xffff,
        value => value,
    };
    packet[csum_pos..csum_end].copy_from_slice(&checksum.to_be_bytes());
    Ok(())
}

#[cfg(any(test, feature = "bench-internals"))]
fn split_tcpv4(
    packet: &[u8],
    gso_size: usize,
    out: &mut impl FnMut(Vec<u8>),
) -> Result<(), VnetError> {
    if gso_size == 0 {
        return Err(VnetError::ZeroGsoSize);
    }
    if packet.len() < 20 || (packet[0] >> 4) != 4 {
        return Err(VnetError::InvalidIpHeader);
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < 20 || ihl > packet.len() {
        return Err(VnetError::InvalidIpHeader);
    }
    // Reject IPv4 fragments (MF bit or non-zero fragment offset).
    if u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
        return Err(VnetError::InvalidIpHeader);
    }
    if packet[9] != IPPROTO_TCP {
        return Err(VnetError::InvalidTransportHeader);
    }

    let declared_total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    let effective_len = if declared_total == 0 {
        packet.len()
    } else if declared_total < ihl + 20 || declared_total > packet.len() {
        return Err(VnetError::InvalidIpHeader);
    } else {
        declared_total
    };

    let tcp_offset = ihl;
    let tcp_hdr_len = parse_tcp_header_len(packet, tcp_offset, effective_len)?;
    let hdr_total = tcp_offset + tcp_hdr_len;
    if hdr_total
        .checked_add(gso_size)
        .is_none_or(|len| len > usize::from(u16::MAX))
    {
        return Err(VnetError::SegmentTooLarge);
    }

    let payload = &packet[hdr_total..effective_len];
    let num_segs = payload.len().div_ceil(gso_size).max(1);
    if num_segs > MAX_GSO_SEGMENTS {
        return Err(VnetError::TooManySegments);
    }

    let base_ip_id = u16::from_be_bytes([packet[4], packet[5]]);
    let src_ip: [u8; 4] = packet[12..16].try_into().expect("IPv4 source length");
    let dst_ip: [u8; 4] = packet[16..20].try_into().expect("IPv4 destination length");
    let base_seq = u32::from_be_bytes(
        packet[tcp_offset + 4..tcp_offset + 8]
            .try_into()
            .expect("TCP seq length"),
    );
    let orig_flags = packet[tcp_offset + 13];

    for idx in 0..num_segs {
        let start = idx * gso_size;
        let end = (start + gso_size).min(payload.len());
        let chunk = &payload[start..end];
        let is_first = idx == 0;
        let is_last = idx + 1 == num_segs;

        let mut seg = Vec::with_capacity(hdr_total + chunk.len());
        seg.extend_from_slice(&packet[..hdr_total]);
        seg.extend_from_slice(chunk);

        let seg_total_len = u16::try_from(seg.len()).map_err(|_| VnetError::SegmentTooLarge)?;
        seg[2..4].copy_from_slice(&seg_total_len.to_be_bytes());
        seg[4..6].copy_from_slice(&base_ip_id.wrapping_add(idx as u16).to_be_bytes());
        seg[10..12].copy_from_slice(&[0, 0]);
        let ip_csum = internet_checksum(&[&seg[..ihl]]);
        seg[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        update_tcp_segment_header(
            &mut seg[tcp_offset..],
            base_seq.wrapping_add(start as u32),
            segment_tcp_flags(orig_flags, is_first, is_last),
        );
        let tcp_csum = ipv4_tcp_checksum(src_ip, dst_ip, &seg[tcp_offset..]);
        seg[tcp_offset + 16..tcp_offset + 18].copy_from_slice(&tcp_csum.to_be_bytes());

        out(seg);
    }

    Ok(())
}

#[cfg(any(test, feature = "bench-internals"))]
fn split_tcpv6(
    packet: &[u8],
    gso_size: usize,
    out: &mut impl FnMut(Vec<u8>),
) -> Result<(), VnetError> {
    if gso_size == 0 {
        return Err(VnetError::ZeroGsoSize);
    }
    if packet.len() < 40 || (packet[0] >> 4) != 6 {
        return Err(VnetError::InvalidIpHeader);
    }
    let declared_payload = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let effective_len = if declared_payload == 0 {
        packet.len()
    } else {
        let declared_total = 40 + declared_payload;
        if declared_total > packet.len() {
            return Err(VnetError::InvalidIpHeader);
        }
        declared_total
    };

    let tcp_offset = locate_ipv6_tcp_header(&packet[..effective_len])?;
    let tcp_hdr_len = parse_tcp_header_len(packet, tcp_offset, effective_len)?;
    let hdr_total = tcp_offset + tcp_hdr_len;
    let per_seg_payload_limit = (hdr_total - 40).checked_add(gso_size);
    if per_seg_payload_limit.is_none_or(|len| len > usize::from(u16::MAX)) {
        return Err(VnetError::SegmentTooLarge);
    }

    let payload = &packet[hdr_total..effective_len];
    let num_segs = payload.len().div_ceil(gso_size).max(1);
    if num_segs > MAX_GSO_SEGMENTS {
        return Err(VnetError::TooManySegments);
    }

    let src_ip: [u8; 16] = packet[8..24].try_into().expect("IPv6 source length");
    let dst_ip: [u8; 16] = packet[24..40].try_into().expect("IPv6 destination length");
    let base_seq = u32::from_be_bytes(
        packet[tcp_offset + 4..tcp_offset + 8]
            .try_into()
            .expect("TCP seq length"),
    );
    let orig_flags = packet[tcp_offset + 13];

    for idx in 0..num_segs {
        let start = idx * gso_size;
        let end = (start + gso_size).min(payload.len());
        let chunk = &payload[start..end];
        let is_first = idx == 0;
        let is_last = idx + 1 == num_segs;

        let mut seg = Vec::with_capacity(hdr_total + chunk.len());
        seg.extend_from_slice(&packet[..hdr_total]);
        seg.extend_from_slice(chunk);

        let seg_payload_len =
            u16::try_from(seg.len() - 40).map_err(|_| VnetError::SegmentTooLarge)?;
        seg[4..6].copy_from_slice(&seg_payload_len.to_be_bytes());

        update_tcp_segment_header(
            &mut seg[tcp_offset..],
            base_seq.wrapping_add(start as u32),
            segment_tcp_flags(orig_flags, is_first, is_last),
        );
        let tcp_csum = ipv6_tcp_checksum(src_ip, dst_ip, &seg[tcp_offset..]);
        seg[tcp_offset + 16..tcp_offset + 18].copy_from_slice(&tcp_csum.to_be_bytes());

        out(seg);
    }

    Ok(())
}

fn locate_ipv6_tcp_header(packet: &[u8]) -> Result<usize, VnetError> {
    let mut next_header = packet[6];
    let mut offset = 40;
    for _ in 0..MAX_IPV6_EXT_HEADERS {
        match next_header {
            IPPROTO_TCP => return Ok(offset),
            IPV6_EXT_HOP_BY_HOP | IPV6_EXT_DEST_OPTIONS => {
                if offset + 2 > packet.len() {
                    return Err(VnetError::InvalidIpHeader);
                }
                let ext_next = packet[offset];
                let ext_len = (usize::from(packet[offset + 1]) + 1) * 8;
                offset = offset
                    .checked_add(ext_len)
                    .filter(|&end| end <= packet.len())
                    .ok_or(VnetError::InvalidIpHeader)?;
                next_header = ext_next;
            }
            _ => return Err(VnetError::InvalidTransportHeader),
        }
    }
    Err(VnetError::InvalidIpHeader)
}

fn parse_tcp_header_len(
    packet: &[u8],
    tcp_offset: usize,
    effective_len: usize,
) -> Result<usize, VnetError> {
    if tcp_offset + 20 > effective_len {
        return Err(VnetError::InvalidTransportHeader);
    }
    let tcp_hdr_len = usize::from(packet[tcp_offset + 12] >> 4) * 4;
    if tcp_hdr_len < 20 || tcp_offset + tcp_hdr_len > effective_len {
        return Err(VnetError::InvalidTransportHeader);
    }
    Ok(tcp_hdr_len)
}

fn segment_tcp_flags(orig_flags: u8, is_first: bool, is_last: bool) -> u8 {
    let mut flags = orig_flags;
    if !is_last {
        flags &= !(TCP_FLAG_FIN | TCP_FLAG_PSH);
    }
    if !is_first {
        flags &= !TCP_FLAG_CWR;
    }
    flags
}

fn update_tcp_segment_header(tcp_segment: &mut [u8], seq: u32, flags: u8) {
    tcp_segment[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp_segment[13] = flags;
    tcp_segment[16..18].copy_from_slice(&[0, 0]);
}

fn ipv4_tcp_checksum(src: [u8; 4], dst: [u8; 4], tcp_segment: &[u8]) -> u16 {
    let mut pseudo = [0_u8; 12];
    pseudo[0..4].copy_from_slice(&src);
    pseudo[4..8].copy_from_slice(&dst);
    pseudo[9] = IPPROTO_TCP;
    pseudo[10..12].copy_from_slice(&(tcp_segment.len() as u16).to_be_bytes());
    internet_checksum(&[&pseudo, tcp_segment])
}

fn ipv6_tcp_checksum(src: [u8; 16], dst: [u8; 16], tcp_segment: &[u8]) -> u16 {
    let mut pseudo = [0_u8; 40];
    pseudo[0..16].copy_from_slice(&src);
    pseudo[16..32].copy_from_slice(&dst);
    pseudo[32..36].copy_from_slice(&(tcp_segment.len() as u32).to_be_bytes());
    pseudo[39] = IPPROTO_TCP;
    internet_checksum(&[&pseudo, tcp_segment])
}

#[cfg(any(test, feature = "bench-internals"))]
fn checksum_add_bytes(sum: u64, bytes: &[u8]) -> u64 {
    sum + u64::from(fold_internet_checksum(internet_checksum_sum(bytes)))
}

#[cfg(any(test, feature = "bench-internals"))]
fn fold_checksum(mut sum: u64) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

#[cfg(feature = "bench-internals")]
pub mod bench {
    use super::*;

    pub fn build_partial_csum_ipv4_udp(payload: &[u8]) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let total_len = 20 + udp_len;
        let mut pkt = vec![0_u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[192, 0, 2, 1]);
        pkt[16..20].copy_from_slice(&[192, 0, 2, 2]);
        let ip_csum = !fold_checksum(checksum_add_bytes(0, &pkt[..20]));
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        pkt[20..22].copy_from_slice(&53_000_u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443_u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        let mut pseudo = 0_u64;
        pseudo = checksum_add_bytes(pseudo, &[192, 0, 2, 1]);
        pseudo = checksum_add_bytes(pseudo, &[192, 0, 2, 2]);
        pseudo += 17 + udp_len as u64;
        pkt[26..28].copy_from_slice(&fold_checksum(pseudo).to_be_bytes());
        pkt
    }

    pub fn complete_partial_checksum_bench(packet: &mut [u8]) -> u16 {
        complete_partial_checksum(packet, 20, 6).unwrap();
        u16::from_be_bytes([packet[26], packet[27]])
    }

    pub fn build_gso_tcpv4(payload_len: usize) -> Vec<u8> {
        let total_len = 40 + payload_len;
        let mut pkt = vec![0_u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&42_u16.to_be_bytes());
        pkt[6..8].copy_from_slice(&0x4000_u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IPPROTO_TCP;
        pkt[12..16].copy_from_slice(&[192, 0, 2, 1]);
        pkt[16..20].copy_from_slice(&[192, 0, 2, 2]);
        pkt[20..22].copy_from_slice(&44_321_u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443_u16.to_be_bytes());
        pkt[24..28].copy_from_slice(&1_000_u32.to_be_bytes());
        pkt[28..32].copy_from_slice(&100_u32.to_be_bytes());
        pkt[32] = 5 << 4;
        pkt[33] = 0x18;
        pkt[34..36].copy_from_slice(&65_535_u16.to_be_bytes());
        for (i, byte) in pkt[40..].iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(31).wrapping_add(7);
        }
        pkt
    }

    pub fn split_tcpv4_bench(packet: &[u8], gso_size: usize) -> usize {
        let mut total = 0;
        split_tcpv4(packet, gso_size, &mut |seg| total += seg.len()).unwrap();
        total
    }

    pub fn build_gso_tcpv6(payload_len: usize) -> Vec<u8> {
        let tcp_len = 20 + payload_len;
        let mut pkt = vec![0_u8; 40 + tcp_len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
        pkt[6] = IPPROTO_TCP;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        pkt[24..40].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        pkt[40..42].copy_from_slice(&50_001_u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&443_u16.to_be_bytes());
        pkt[44..48].copy_from_slice(&1_000_u32.to_be_bytes());
        pkt[48..52].copy_from_slice(&100_u32.to_be_bytes());
        pkt[52] = 5 << 4;
        pkt[53] = 0x18;
        pkt[54..56].copy_from_slice(&65_535_u16.to_be_bytes());
        for (i, byte) in pkt[60..].iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(31).wrapping_add(7);
        }
        pkt
    }

    pub fn split_tcpv6_bench(packet: &[u8], gso_size: usize) -> usize {
        let mut total = 0;
        split_tcpv6(packet, gso_size, &mut |seg| total += seg.len()).unwrap();
        total
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket};
    use std::net::{Ipv4Addr, Ipv6Addr};

    const V4_SRC: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const V4_DST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
    const V6_SRC: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
    const V6_DST: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2);

    fn vnet_frame(hdr: VirtioNetHdr, ip_packet: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(VIRTIO_NET_HDR_LEN + ip_packet.len());
        frame.extend_from_slice(&hdr.to_bytes());
        frame.extend_from_slice(ip_packet);
        frame
    }

    fn zero_hdr() -> VirtioNetHdr {
        VirtioNetHdr {
            flags: 0,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 0,
            csum_offset: 0,
        }
    }

    fn pseudo_sum_v4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4_len: u16) -> u16 {
        let mut sum = 0_u64;
        sum = checksum_add_bytes(sum, &src.octets());
        sum = checksum_add_bytes(sum, &dst.octets());
        sum += u64::from(proto);
        sum += u64::from(l4_len);
        fold_checksum(sum)
    }

    fn pseudo_sum_v6(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, l4_len: u32) -> u16 {
        let mut sum = 0_u64;
        sum = checksum_add_bytes(sum, &src.octets());
        sum = checksum_add_bytes(sum, &dst.octets());
        sum = checksum_add_bytes(sum, &l4_len.to_be_bytes());
        sum += u64::from(proto);
        fold_checksum(sum)
    }

    fn build_ipv4_tcp(
        ip_id: u16,
        ip_options: &[u8],
        seq: u32,
        flags: u8,
        tcp_options: &[u8],
        payload: &[u8],
        partial_csum: bool,
    ) -> Vec<u8> {
        assert_eq!(ip_options.len() % 4, 0);
        assert_eq!(tcp_options.len() % 4, 0);
        let ihl = 20 + ip_options.len();
        let tcp_hdr_len = 20 + tcp_options.len();
        let tcp_len = tcp_hdr_len + payload.len();
        let total_len = ihl + tcp_len;
        let mut pkt = vec![0_u8; total_len];

        pkt[0] = (4 << 4) | ((ihl / 4) as u8);
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&ip_id.to_be_bytes());
        pkt[6..8].copy_from_slice(&0x4000_u16.to_be_bytes()); // DF
        pkt[8] = 64;
        pkt[9] = IPPROTO_TCP;
        pkt[12..16].copy_from_slice(&V4_SRC.octets());
        pkt[16..20].copy_from_slice(&V4_DST.octets());
        pkt[20..ihl].copy_from_slice(ip_options);
        let ip_csum = !fold_checksum(checksum_add_bytes(0, &pkt[..ihl]));
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        let tcp = &mut pkt[ihl..];
        tcp[0..2].copy_from_slice(&44_321_u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443_u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&100_u32.to_be_bytes());
        tcp[12] = ((tcp_hdr_len / 4) as u8) << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&65_535_u16.to_be_bytes());
        tcp[20..tcp_hdr_len].copy_from_slice(tcp_options);
        tcp[tcp_hdr_len..].copy_from_slice(payload);

        if partial_csum {
            let pseudo = pseudo_sum_v4(V4_SRC, V4_DST, IPPROTO_TCP, tcp_len as u16);
            tcp[16..18].copy_from_slice(&pseudo.to_be_bytes());
        } else {
            let csum = ipv4_tcp_checksum(V4_SRC.octets(), V4_DST.octets(), tcp);
            tcp[16..18].copy_from_slice(&csum.to_be_bytes());
        }
        pkt
    }

    fn build_ipv4_udp(payload: &[u8], partial_csum: bool) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let total_len = 20 + udp_len;
        let mut pkt = vec![0_u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&V4_SRC.octets());
        pkt[16..20].copy_from_slice(&V4_DST.octets());
        let ip_csum = !fold_checksum(checksum_add_bytes(0, &pkt[..20]));
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        let udp = &mut pkt[20..];
        udp[0..2].copy_from_slice(&53_000_u16.to_be_bytes());
        udp[2..4].copy_from_slice(&53_u16.to_be_bytes());
        udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        udp[8..].copy_from_slice(payload);

        let pseudo = pseudo_sum_v4(V4_SRC, V4_DST, 17, udp_len as u16);
        if partial_csum {
            udp[6..8].copy_from_slice(&pseudo.to_be_bytes());
        } else {
            let mut parsed = UdpPacket::new_unchecked(udp);
            parsed.fill_checksum(&IpAddress::Ipv4(V4_SRC), &IpAddress::Ipv4(V4_DST));
        }
        pkt
    }

    fn build_ipv6_tcp(
        dest_opt_ext: bool,
        seq: u32,
        flags: u8,
        tcp_options: &[u8],
        payload: &[u8],
        partial_csum: bool,
    ) -> Vec<u8> {
        assert_eq!(tcp_options.len() % 4, 0);
        let ext_len = if dest_opt_ext { 8 } else { 0 };
        let tcp_offset = 40 + ext_len;
        let tcp_hdr_len = 20 + tcp_options.len();
        let tcp_len = tcp_hdr_len + payload.len();
        let ipv6_payload_len = ext_len + tcp_len;
        let mut pkt = vec![0_u8; 40 + ipv6_payload_len];

        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(ipv6_payload_len as u16).to_be_bytes());
        pkt[6] = if dest_opt_ext {
            IPV6_EXT_DEST_OPTIONS
        } else {
            IPPROTO_TCP
        };
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&V6_SRC.octets());
        pkt[24..40].copy_from_slice(&V6_DST.octets());
        if dest_opt_ext {
            pkt[40] = IPPROTO_TCP;
            pkt[41] = 0; // (0 + 1) * 8 = 8 bytes
            pkt[42] = 1; // PadN
            pkt[43] = 4; // 4 zero bytes
        }

        let tcp = &mut pkt[tcp_offset..];
        tcp[0..2].copy_from_slice(&50_001_u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&8443_u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&777_u32.to_be_bytes());
        tcp[12] = ((tcp_hdr_len / 4) as u8) << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&32_768_u16.to_be_bytes());
        tcp[20..tcp_hdr_len].copy_from_slice(tcp_options);
        tcp[tcp_hdr_len..].copy_from_slice(payload);

        if partial_csum {
            let pseudo = pseudo_sum_v6(V6_SRC, V6_DST, IPPROTO_TCP, tcp_len as u32);
            tcp[16..18].copy_from_slice(&pseudo.to_be_bytes());
        } else {
            let csum = ipv6_tcp_checksum(V6_SRC.octets(), V6_DST.octets(), tcp);
            tcp[16..18].copy_from_slice(&csum.to_be_bytes());
        }
        pkt
    }

    fn build_ipv6_udp(payload: &[u8], partial_csum: bool) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let mut pkt = vec![0_u8; 40 + udp_len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        pkt[6] = 17;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&V6_SRC.octets());
        pkt[24..40].copy_from_slice(&V6_DST.octets());

        let udp = &mut pkt[40..];
        udp[0..2].copy_from_slice(&53_001_u16.to_be_bytes());
        udp[2..4].copy_from_slice(&53_u16.to_be_bytes());
        udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        udp[8..].copy_from_slice(payload);

        let pseudo = pseudo_sum_v6(V6_SRC, V6_DST, 17, udp_len as u32);
        if partial_csum {
            udp[6..8].copy_from_slice(&pseudo.to_be_bytes());
        } else {
            let mut parsed = UdpPacket::new_unchecked(udp);
            parsed.fill_checksum(&IpAddress::Ipv6(V6_SRC), &IpAddress::Ipv6(V6_DST));
        }
        pkt
    }

    #[test]
    fn gso_none_passthrough_ipv4_and_ipv6() {
        let v4 = build_ipv4_tcp(42, &[], 1000, 0x18, &[], b"hello-v4", false);
        let v6 = build_ipv6_udp(b"hello-v6-udp!", false);

        for (flags, packet) in [
            (0, &v4),
            (VIRTIO_NET_HDR_F_DATA_VALID, &v4),
            (0, &v6),
            (VIRTIO_NET_HDR_F_DATA_VALID, &v6),
        ] {
            let hdr = VirtioNetHdr {
                flags,
                ..zero_hdr()
            };
            let frame = vnet_frame(hdr, packet);
            let mut emitted = Vec::new();
            strip_and_split_vnet_rx(&frame, &mut |pkt| emitted.push(pkt)).unwrap();
            assert_eq!(emitted, vec![packet.clone()]);
        }
    }

    #[test]
    fn needs_csum_completes_ipv4_tcp_and_udp_checksums() {
        // Odd-length TCP payload tests RFC 1071 trailing odd byte handling.
        let v4_tcp = build_ipv4_tcp(7, &[], 5555, 0x18, &[], b"partial-csum-odd!", true);
        let tcp_frame = vnet_frame(
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                csum_start: 20,
                csum_offset: 16,
                ..zero_hdr()
            },
            &v4_tcp,
        );
        let mut emitted = Vec::new();
        strip_and_split_vnet_rx(&tcp_frame, &mut |pkt| emitted.push(pkt)).unwrap();
        assert_eq!(emitted.len(), 1);
        let ip = Ipv4Packet::new_checked(&emitted[0]).unwrap();
        assert!(ip.verify_checksum());
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.verify_checksum(&IpAddress::Ipv4(V4_SRC), &IpAddress::Ipv4(V4_DST)));

        let v4_udp = build_ipv4_udp(b"dns-query-payload", true);
        let udp_frame = vnet_frame(
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                csum_start: 20,
                csum_offset: 6,
                ..zero_hdr()
            },
            &v4_udp,
        );
        emitted.clear();
        strip_and_split_vnet_rx(&udp_frame, &mut |pkt| emitted.push(pkt)).unwrap();
        assert_eq!(emitted.len(), 1);
        let ip = Ipv4Packet::new_checked(&emitted[0]).unwrap();
        assert!(ip.verify_checksum());
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert_ne!(udp.checksum(), 0);
        assert!(udp.verify_checksum(&IpAddress::Ipv4(V4_SRC), &IpAddress::Ipv4(V4_DST)));

        // Verify computed checksum == 0x0000 is converted to 0xFFFF (CSUM_MANGLED_0).
        let mut zero_csum_udp = build_ipv4_udp(&[0, 0], true);
        let partial_sum = fold_checksum(checksum_add_bytes(0, &zero_csum_udp[20..]));
        // Adjust the 2-byte payload so sum folds to 0xFFFF => !folded == 0x0000.
        let delta = !partial_sum;
        zero_csum_udp[28..30].copy_from_slice(&delta.to_be_bytes());
        let frame = vnet_frame(
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                csum_start: 20,
                csum_offset: 6,
                ..zero_hdr()
            },
            &zero_csum_udp,
        );
        emitted.clear();
        strip_and_split_vnet_rx(&frame, &mut |pkt| emitted.push(pkt)).unwrap();
        let ip = Ipv4Packet::new_checked(&emitted[0]).unwrap();
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert_eq!(udp.checksum(), 0xffff);
        assert!(udp.verify_checksum(&IpAddress::Ipv4(V4_SRC), &IpAddress::Ipv4(V4_DST)));
    }

    #[test]
    fn needs_csum_completes_ipv6_tcp_and_udp_checksums() {
        let v6_tcp = build_ipv6_tcp(false, 9001, 0x18, &[], b"ipv6-tcp-partial-odd!", true);
        let tcp_frame = vnet_frame(
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                csum_start: 40,
                csum_offset: 16,
                ..zero_hdr()
            },
            &v6_tcp,
        );
        let mut emitted = Vec::new();
        strip_and_split_vnet_rx(&tcp_frame, &mut |pkt| emitted.push(pkt)).unwrap();
        assert_eq!(emitted.len(), 1);
        let ip6 = Ipv6Packet::new_checked(&emitted[0]).unwrap();
        let tcp = TcpPacket::new_checked(ip6.payload()).unwrap();
        assert!(tcp.verify_checksum(&IpAddress::Ipv6(V6_SRC), &IpAddress::Ipv6(V6_DST)));

        let v6_udp = build_ipv6_udp(b"ipv6-udp-partial", true);
        let udp_frame = vnet_frame(
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                csum_start: 40,
                csum_offset: 6,
                ..zero_hdr()
            },
            &v6_udp,
        );
        emitted.clear();
        strip_and_split_vnet_rx(&udp_frame, &mut |pkt| emitted.push(pkt)).unwrap();
        assert_eq!(emitted.len(), 1);
        let ip6 = Ipv6Packet::new_checked(&emitted[0]).unwrap();
        let udp = UdpPacket::new_checked(ip6.payload()).unwrap();
        assert_ne!(udp.checksum(), 0);
        assert!(udp.verify_checksum(&IpAddress::Ipv6(V6_SRC), &IpAddress::Ipv6(V6_DST)));
    }

    #[test]
    fn gso_tcpv4_splits_segments_with_wrapping_id_seq_flags_and_options() {
        // 12-byte TCP timestamp option + 4-byte NOP IPv4 option.
        let ip_opts = [0x01_u8, 0x01, 0x01, 0x01];
        let tcp_opts = [1, 1, 8, 10, 0, 0, 0x12, 0x34, 0, 0, 0x56, 0x78];
        let payload: Vec<u8> = (0..3500_usize).map(|i| (i % 251) as u8).collect();
        let base_ip_id = 0xfffe_u16;
        let base_seq = 0xffff_f800_u32;
        let all_flags =
            TCP_FLAG_CWR | 0x40 /* ECE */ | 0x10 /* ACK */ | TCP_FLAG_PSH | TCP_FLAG_FIN;

        let super_pkt = build_ipv4_tcp(
            base_ip_id, &ip_opts, base_seq, all_flags, &tcp_opts, &payload, true,
        );
        let frame = vnet_frame(
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_ECN,
                hdr_len: 56,
                gso_size: 1400,
                csum_start: 24,
                csum_offset: 16,
            },
            &super_pkt,
        );

        let mut segments = Vec::new();
        strip_and_split_vnet_rx(&frame, &mut |seg| segments.push(seg)).unwrap();
        assert_eq!(segments.len(), 3);

        let expected_lens = [1400, 1400, 700];
        let mut reassembled = Vec::new();
        for (idx, seg) in segments.iter().enumerate() {
            let ip = Ipv4Packet::new_checked(seg).unwrap();
            assert!(ip.verify_checksum(), "IPv4 checksum invalid on seg {idx}");
            assert_eq!(ip.header_len(), 24);
            assert_eq!(ip.total_len() as usize, seg.len());
            assert_eq!(ip.ident(), base_ip_id.wrapping_add(idx as u16));
            assert_eq!(ip.next_header(), IpProtocol::Tcp);

            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            assert!(
                tcp.verify_checksum(&IpAddress::Ipv4(V4_SRC), &IpAddress::Ipv4(V4_DST)),
                "TCP checksum invalid on seg {idx}"
            );
            assert_eq!(tcp.header_len(), 32);
            assert_eq!(tcp.options(), &tcp_opts);
            assert_eq!(
                tcp.seq_number().0 as u32,
                base_seq.wrapping_add((idx * 1400) as u32)
            );
            assert_eq!(tcp.payload().len(), expected_lens[idx]);
            assert!(tcp.ack());
            assert!(tcp.ece());
            assert_eq!(tcp.cwr(), idx == 0, "CWR must be cleared after segment 0");
            assert_eq!(tcp.psh(), idx == 2, "PSH must appear only on last segment");
            assert_eq!(tcp.fin(), idx == 2, "FIN must appear only on last segment");
            reassembled.extend_from_slice(tcp.payload());
        }
        assert_eq!(reassembled, payload);

        // Also test kernel deferred total_len == 0 in IPv4 GSO super-frame.
        let mut zero_tot_pkt = super_pkt;
        zero_tot_pkt[2..4].copy_from_slice(&[0, 0]);
        let zero_tot_frame = vnet_frame(
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
                gso_size: 1400,
                ..zero_hdr()
            },
            &zero_tot_pkt,
        );
        let mut segs2 = Vec::new();
        strip_and_split_vnet_rx(&zero_tot_frame, &mut |seg| segs2.push(seg)).unwrap();
        assert_eq!(segs2, segments);
    }

    #[test]
    fn gso_tcpv6_splits_segments_updates_headers_flags_and_checksums() {
        let tcp_opts = [1, 1, 8, 10, 0, 0, 0xaa, 0xbb, 0, 0, 0xcc, 0xdd];
        let payload: Vec<u8> = (0..4000_usize).map(|i| ((i * 7) % 256) as u8).collect();
        let base_seq = 0x1000_0000_u32;
        let all_flags =
            TCP_FLAG_CWR | 0x40 /* ECE */ | 0x10 /* ACK */ | TCP_FLAG_PSH | TCP_FLAG_FIN;

        for (dest_opt_ext, zero_ipv6_len) in [(false, false), (false, true), (true, false)] {
            let mut super_pkt =
                build_ipv6_tcp(dest_opt_ext, base_seq, all_flags, &tcp_opts, &payload, true);
            if zero_ipv6_len {
                super_pkt[4..6].copy_from_slice(&[0, 0]);
            }
            let frame = vnet_frame(
                VirtioNetHdr {
                    flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                    gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
                    hdr_len: if dest_opt_ext { 80 } else { 72 },
                    gso_size: 1400,
                    csum_start: if dest_opt_ext { 48 } else { 40 },
                    csum_offset: 16,
                },
                &super_pkt,
            );

            let mut segments = Vec::new();
            strip_and_split_vnet_rx(&frame, &mut |seg| segments.push(seg)).unwrap();
            assert_eq!(segments.len(), 3);

            let expected_lens = [1400, 1400, 1200];
            let tcp_offset = if dest_opt_ext { 48 } else { 40 };
            let mut reassembled = Vec::new();
            for (idx, seg) in segments.iter().enumerate() {
                let ip6 = Ipv6Packet::new_checked(seg).unwrap();
                assert_eq!(ip6.payload_len() as usize, seg.len() - 40);
                let tcp = TcpPacket::new_checked(&seg[tcp_offset..]).unwrap();
                assert!(
                    tcp.verify_checksum(&IpAddress::Ipv6(V6_SRC), &IpAddress::Ipv6(V6_DST)),
                    "IPv6 TCP checksum invalid on seg {idx}"
                );
                assert_eq!(tcp.options(), &tcp_opts);
                assert_eq!(
                    tcp.seq_number().0 as u32,
                    base_seq.wrapping_add((idx * 1400) as u32)
                );
                assert_eq!(tcp.payload().len(), expected_lens[idx]);
                assert!(tcp.ack());
                assert!(tcp.ece());
                assert_eq!(tcp.cwr(), idx == 0);
                assert_eq!(tcp.psh(), idx == 2);
                assert_eq!(tcp.fin(), idx == 2);
                reassembled.extend_from_slice(tcp.payload());
            }
            assert_eq!(reassembled, payload);
        }
    }

    #[test]
    fn rejects_malformed_and_truncated_frames_without_panicking() {
        let valid_v4 = build_ipv4_tcp(1, &[], 1, 0x10, &[], b"abcd", false);
        let valid_v6 = build_ipv6_tcp(false, 1, 0x10, &[], b"abcd", false);

        let expect_err = |frame: &[u8], expected: VnetError| {
            let mut emitted = Vec::new();
            let err = strip_and_split_vnet_rx(frame, &mut |pkt| emitted.push(pkt)).unwrap_err();
            assert_eq!(err, expected);
            assert!(emitted.is_empty());
        };

        // Truncated header & empty payload.
        expect_err(&[], VnetError::TruncatedHeader);
        expect_err(&[0; VIRTIO_NET_HDR_LEN - 1], VnetError::TruncatedHeader);
        expect_err(&ZERO_VNET_HDR, VnetError::EmptyPayload);

        // Out-of-bounds / overflow / unaligned NEEDS_CSUM.
        for (csum_start, csum_offset) in [
            (valid_v4.len() as u16, 0),
            (20, (valid_v4.len() - 20) as u16),
            (20, (valid_v4.len() - 21) as u16),
            (u16::MAX, 2),
            (20, 15), // odd offset
        ] {
            let frame = vnet_frame(
                VirtioNetHdr {
                    flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                    csum_start,
                    csum_offset,
                    ..zero_hdr()
                },
                &valid_v4,
            );
            expect_err(&frame, VnetError::InvalidChecksumRange);
        }

        // Unsupported GSO types (UFO=3, USO=5, bare ECN=0x80, unknown=0x7f).
        for bad_gso in [3_u8, 5, VIRTIO_NET_HDR_GSO_ECN, 0x7f] {
            let frame = vnet_frame(
                VirtioNetHdr {
                    gso_type: bad_gso,
                    gso_size: 1400,
                    ..zero_hdr()
                },
                &valid_v4,
            );
            expect_err(&frame, VnetError::UnsupportedGsoType(bad_gso));
        }

        // Zero gso_size on TCPv4 & TCPv6.
        for (gso_type, pkt) in [
            (VIRTIO_NET_HDR_GSO_TCPV4, &valid_v4),
            (VIRTIO_NET_HDR_GSO_TCPV6, &valid_v6),
        ] {
            let frame = vnet_frame(
                VirtioNetHdr {
                    gso_type,
                    gso_size: 0,
                    ..zero_hdr()
                },
                pkt,
            );
            expect_err(&frame, VnetError::ZeroGsoSize);
        }

        // Malformed IPv4 GSO frames.
        let v4_gso_hdr = VirtioNetHdr {
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            gso_size: 1400,
            ..zero_hdr()
        };
        expect_err(
            &vnet_frame(v4_gso_hdr, &valid_v6),
            VnetError::InvalidIpHeader,
        );
        expect_err(
            &vnet_frame(v4_gso_hdr, &[0x45; 19]),
            VnetError::InvalidIpHeader,
        );
        let mut bad_ihl = valid_v4.clone();
        bad_ihl[0] = 0x43; // IHL = 12 < 20
        expect_err(
            &vnet_frame(v4_gso_hdr, &bad_ihl),
            VnetError::InvalidIpHeader,
        );
        let mut frag_v4 = valid_v4.clone();
        frag_v4[6] = 0x20; // MF bit set
        expect_err(
            &vnet_frame(v4_gso_hdr, &frag_v4),
            VnetError::InvalidIpHeader,
        );
        let mut trunc_v4 = valid_v4.clone();
        trunc_v4[2..4].copy_from_slice(&500_u16.to_be_bytes());
        expect_err(
            &vnet_frame(v4_gso_hdr, &trunc_v4),
            VnetError::InvalidIpHeader,
        );
        let v4_udp = build_ipv4_udp(b"not-tcp", false);
        expect_err(
            &vnet_frame(v4_gso_hdr, &v4_udp),
            VnetError::InvalidTransportHeader,
        );
        let mut bad_tcp_doff = valid_v4.clone();
        bad_tcp_doff[32] = 0x30; // data offset = 12 < 20
        expect_err(
            &vnet_frame(v4_gso_hdr, &bad_tcp_doff),
            VnetError::InvalidTransportHeader,
        );
        expect_err(
            &vnet_frame(
                VirtioNetHdr {
                    gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
                    gso_size: u16::MAX,
                    ..zero_hdr()
                },
                &valid_v4,
            ),
            VnetError::SegmentTooLarge,
        );
        let many_segs_pkt = build_ipv4_tcp(1, &[], 1, 0x10, &[], &vec![0xaa; 2000], false);
        expect_err(
            &vnet_frame(
                VirtioNetHdr {
                    gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
                    gso_size: 1,
                    ..zero_hdr()
                },
                &many_segs_pkt,
            ),
            VnetError::TooManySegments,
        );

        // Malformed IPv6 GSO frames.
        let v6_gso_hdr = VirtioNetHdr {
            gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
            gso_size: 1400,
            ..zero_hdr()
        };
        expect_err(
            &vnet_frame(v6_gso_hdr, &valid_v4),
            VnetError::InvalidIpHeader,
        );
        expect_err(
            &vnet_frame(v6_gso_hdr, &[0x60; 39]),
            VnetError::InvalidIpHeader,
        );
        let mut trunc_v6 = valid_v6.clone();
        trunc_v6[4..6].copy_from_slice(&999_u16.to_be_bytes());
        expect_err(
            &vnet_frame(v6_gso_hdr, &trunc_v6),
            VnetError::InvalidIpHeader,
        );
        let v6_udp = build_ipv6_udp(b"not-tcp", false);
        expect_err(
            &vnet_frame(v6_gso_hdr, &v6_udp),
            VnetError::InvalidTransportHeader,
        );
        expect_err(
            &vnet_frame(
                VirtioNetHdr {
                    gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
                    gso_size: u16::MAX,
                    ..zero_hdr()
                },
                &valid_v6,
            ),
            VnetError::SegmentTooLarge,
        );
    }

    #[test]
    fn prepend_vnet_tx_uses_zero_header_without_copying() {
        let packet = build_ipv4_tcp(1, &[], 1, 0x10, &[], b"tx-payload", false);
        let slices = prepend_vnet_tx(&packet);
        assert_eq!(&*slices[0], &ZERO_VNET_HDR);
        assert_eq!(slices[1].as_ptr(), packet.as_ptr());
        assert_eq!(slices[1].len(), packet.len());

        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let (tx, rx) = std::os::unix::net::UnixDatagram::pair().unwrap();
            let written = unsafe {
                libc::writev(
                    tx.as_raw_fd(),
                    slices.as_ptr().cast::<libc::iovec>(),
                    slices.len() as libc::c_int,
                )
            };
            assert_eq!(written as usize, VIRTIO_NET_HDR_LEN + packet.len());
            let mut received = vec![0_u8; VIRTIO_NET_HDR_LEN + packet.len() + 16];
            let read = rx.recv(&mut received).unwrap();
            assert_eq!(read, VIRTIO_NET_HDR_LEN + packet.len());
            assert_eq!(&received[..VIRTIO_NET_HDR_LEN], &ZERO_VNET_HDR);
            assert_eq!(&received[VIRTIO_NET_HDR_LEN..read], packet.as_slice());
        }
    }

    #[test]
    fn vnet_rx_buffer_drains_gso_segments_and_skips_malformed_frames() {
        let udp = build_ipv4_udp(b"single-in-place", true);
        let udp_frame = vnet_frame(
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                csum_start: 20,
                csum_offset: 6,
                ..zero_hdr()
            },
            &udp,
        );
        let gso_payload = vec![0x5a_u8; 3000];
        let gso_pkt = build_ipv4_tcp(10, &[], 5000, 0x18 | TCP_FLAG_FIN, &[], &gso_payload, true);
        let gso_frame = vnet_frame(
            VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
                gso_size: 1200,
                ..zero_hdr()
            },
            &gso_pkt,
        );
        let v6_plain = build_ipv6_udp(b"plain-v6", false);
        let v6_frame = vnet_frame(zero_hdr(), &v6_plain);

        let mut incoming: VecDeque<io::Result<Vec<u8>>> = VecDeque::from([
            Ok(vec![0, 1, 2]), // truncated malformed frame -> must be skipped
            Ok(udp_frame.clone()),
            Ok(gso_frame.clone()),
            Ok(v6_frame),
            Err(io::Error::from(io::ErrorKind::WouldBlock)),
            Ok(Vec::new()), // EOF -> Ok(0)
        ]);
        let mut raw_reads = 0_usize;
        let mut rx = VnetRxBuffer::new();
        let mut out = vec![0_u8; 1564];

        let mut pull = |rx: &mut VnetRxBuffer, out: &mut [u8], raw_reads: &mut usize| {
            rx.read_packet(out, |buf| {
                *raw_reads += 1;
                match incoming.pop_front().unwrap() {
                    Ok(bytes) => {
                        buf[..bytes.len()].copy_from_slice(&bytes);
                        Ok(bytes.len())
                    }
                    Err(err) => Err(err),
                }
            })
        };

        // Call 1 skips the truncated frame and decodes the UDP packet in place.
        let n = pull(&mut rx, &mut out, &mut raw_reads).unwrap();
        assert_eq!(raw_reads, 2);
        let ip = Ipv4Packet::new_checked(&out[..n]).unwrap();
        let parsed_udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert!(parsed_udp.verify_checksum(&IpAddress::Ipv4(V4_SRC), &IpAddress::Ipv4(V4_DST)));

        // Calls 2, 3, 4 drain the 3 GSO segments while performing only ONE raw read.
        let mut reassembled = Vec::new();
        for expected_idx in 0..3 {
            let n = pull(&mut rx, &mut out, &mut raw_reads).unwrap();
            assert_eq!(
                raw_reads, 3,
                "GSO segment {expected_idx} must not re-read fd"
            );
            let ip = Ipv4Packet::new_checked(&out[..n]).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            assert!(tcp.verify_checksum(&IpAddress::Ipv4(V4_SRC), &IpAddress::Ipv4(V4_DST)));
            reassembled.extend_from_slice(tcp.payload());
        }
        assert_eq!(reassembled, gso_payload);

        // Call 5 reads the plain IPv6 packet.
        let n = pull(&mut rx, &mut out, &mut raw_reads).unwrap();
        assert_eq!(raw_reads, 4);
        assert_eq!(&out[..n], v6_plain.as_slice());

        // Call 6 hits WouldBlock only after all queued segments are drained.
        assert_eq!(
            pull(&mut rx, &mut out, &mut raw_reads).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(raw_reads, 5);

        // Call 7 propagates EOF (0).
        assert_eq!(pull(&mut rx, &mut out, &mut raw_reads).unwrap(), 0);
        assert_eq!(raw_reads, 6);

        // Verify skip_tcp_csum still completes UDP checksums and streams IPv4 GSO cleanly.
        let mut rx_offload = VnetRxBuffer::with_skip_tcp_checksum(true);
        let mut incoming_offload: VecDeque<Vec<u8>> = VecDeque::from([udp_frame, gso_frame]);
        let mut pull_offload = |out: &mut [u8]| {
            rx_offload.read_packet(out, |buf| {
                let Some(bytes) = incoming_offload.pop_front() else {
                    return Ok(0);
                };
                buf[..bytes.len()].copy_from_slice(&bytes);
                Ok(bytes.len())
            })
        };
        let n = pull_offload(&mut out).unwrap();
        let ip = Ipv4Packet::new_checked(&out[..n]).unwrap();
        let parsed_udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert!(parsed_udp.verify_checksum(&IpAddress::Ipv4(V4_SRC), &IpAddress::Ipv4(V4_DST)));
        let mut offload_reassembled = Vec::new();
        for _ in 0..3 {
            let n = pull_offload(&mut out).unwrap();
            let ip = Ipv4Packet::new_checked(&out[..n]).unwrap();
            assert!(ip.verify_checksum());
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            offload_reassembled.extend_from_slice(tcp.payload());
        }
        assert_eq!(offload_reassembled, gso_payload);
    }

    #[test]
    fn negotiate_offload_falls_back_gracefully() {
        let candidates = [0x01 | 0x02 | 0x04, 0x01, 0];

        // Full offload accepted immediately.
        let mut tried = Vec::new();
        let chosen = negotiate_offload(&candidates, |mask| {
            tried.push(mask);
            Ok(())
        });
        assert_eq!(chosen, Some(0x07));
        assert_eq!(tried, vec![0x07]);

        // TSO rejected -> falls back to CSUM only.
        tried.clear();
        let chosen = negotiate_offload(&candidates, |mask| {
            tried.push(mask);
            if mask & (0x02 | 0x04) != 0 {
                Err(io::Error::from(io::ErrorKind::InvalidInput))
            } else {
                Ok(())
            }
        });
        assert_eq!(chosen, Some(0x01));
        assert_eq!(tried, vec![0x07, 0x01]);

        // TSO and CSUM rejected -> falls back to 0.
        tried.clear();
        let chosen = negotiate_offload(&candidates, |mask| {
            tried.push(mask);
            if mask != 0 {
                Err(io::Error::from(io::ErrorKind::Unsupported))
            } else {
                Ok(())
            }
        });
        assert_eq!(chosen, Some(0));
        assert_eq!(tried, vec![0x07, 0x01, 0]);

        // All rejected -> returns None cleanly.
        tried.clear();
        let chosen = negotiate_offload(&candidates, |mask| {
            tried.push(mask);
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        });
        assert_eq!(chosen, None);
        assert_eq!(tried, vec![0x07, 0x01, 0]);
    }

    fn flatten_tx_slices(slices: &[IoSlice<'_>]) -> Vec<u8> {
        let mut out = Vec::new();
        for slice in slices {
            out.extend_from_slice(slice);
        }
        out
    }

    #[test]
    fn prepare_vnet_tx_tcp_offload_handles_ipv4_and_ipv6_tcp_with_options_and_ext_headers() {
        // IPv4 TCP with IHL = 20 and IHL = 24 (4-byte IPv4 NOP options), even & odd payloads.
        let ipv4_cases: &[(&[u8], &[u8])] = &[
            (&[], b"tx-offload-ipv4-odd"),
            (&[1, 1, 1, 1], b"tx-offload-ipv4-with-opts-even!!"),
        ];
        for (ip_opts, payload) in ipv4_cases {
            let mut packet = build_ipv4_tcp(99, ip_opts, 42_000, 0x18, &[], payload, false);
            let ihl = 20 + ip_opts.len();
            let expected_csum = u16::from_be_bytes([packet[ihl + 16], packet[ihl + 17]]);
            // Zero out TCP checksum (as smoltcp does with Checksum::None) and also test
            // overwriting arbitrary non-zero bytes without mutating `packet`.
            for preset in [[0_u8, 0], [0xde, 0xad]] {
                packet[ihl + 16..ihl + 18].copy_from_slice(&preset);
                let tx = prepare_vnet_tx_tcp_offload(&packet);
                let slices = tx.io_slices(&packet);
                assert_eq!(slices.as_slice().len(), 4);
                assert_eq!(slices.as_slice()[1].as_ptr(), packet.as_ptr());
                assert_eq!(slices.as_slice()[3].as_ptr(), packet[ihl + 18..].as_ptr());

                let wire = flatten_tx_slices(slices.as_slice());
                assert_eq!(wire.len(), VIRTIO_NET_HDR_LEN + packet.len());
                let hdr = VirtioNetHdr::parse(&wire).unwrap();
                assert_eq!(hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
                assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_NONE);
                assert_eq!(hdr.csum_start, ihl as u16);
                assert_eq!(hdr.csum_offset, TCP_CSUM_OFFSET);

                let mut completed = wire[VIRTIO_NET_HDR_LEN..].to_vec();
                complete_partial_checksum(
                    &mut completed,
                    usize::from(hdr.csum_start),
                    usize::from(hdr.csum_offset),
                )
                .unwrap();
                let ip = Ipv4Packet::new_checked(&completed).unwrap();
                assert!(ip.verify_checksum());
                let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                assert!(tcp.verify_checksum(&IpAddress::Ipv4(V4_SRC), &IpAddress::Ipv4(V4_DST)));
                let expected = if expected_csum == 0 {
                    0xffff
                } else {
                    expected_csum
                };
                assert_eq!(tcp.checksum(), expected);
            }
        }

        // IPv6 TCP plain, with Hop-by-Hop ext header (0), and with Dest Options ext header (60).
        for (ext_hdr_type, payload) in [
            (None, b"tx-offload-ipv6-plain-odd".as_slice()),
            (
                Some(IPV6_EXT_HOP_BY_HOP),
                b"tx-offload-ipv6-hop-by-hop!!".as_slice(),
            ),
            (
                Some(IPV6_EXT_DEST_OPTIONS),
                b"tx-offload-ipv6-dest-opts-odd!".as_slice(),
            ),
        ] {
            let mut packet =
                build_ipv6_tcp(ext_hdr_type.is_some(), 77_000, 0x18, &[], payload, false);
            if let Some(ext_proto) = ext_hdr_type {
                packet[6] = ext_proto;
            }
            let tcp_offset = if ext_hdr_type.is_some() { 48 } else { 40 };
            let expected_csum =
                u16::from_be_bytes([packet[tcp_offset + 16], packet[tcp_offset + 17]]);
            packet[tcp_offset + 16..tcp_offset + 18].copy_from_slice(&[0, 0]);

            let tx = prepare_vnet_tx_tcp_offload(&packet);
            let slices = tx.io_slices(&packet);
            assert_eq!(slices.as_slice().len(), 4);
            let wire = flatten_tx_slices(slices.as_slice());
            assert_eq!(wire.len(), VIRTIO_NET_HDR_LEN + packet.len());
            let hdr = VirtioNetHdr::parse(&wire).unwrap();
            assert_eq!(hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
            assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_NONE);
            assert_eq!(hdr.csum_start, tcp_offset as u16);
            assert_eq!(hdr.csum_offset, TCP_CSUM_OFFSET);

            let mut completed = wire[VIRTIO_NET_HDR_LEN..].to_vec();
            complete_partial_checksum(
                &mut completed,
                usize::from(hdr.csum_start),
                usize::from(hdr.csum_offset),
            )
            .unwrap();
            let tcp = TcpPacket::new_checked(&completed[tcp_offset..]).unwrap();
            assert!(tcp.verify_checksum(&IpAddress::Ipv6(V6_SRC), &IpAddress::Ipv6(V6_DST)));
            let expected = if expected_csum == 0 {
                0xffff
            } else {
                expected_csum
            };
            assert_eq!(tcp.checksum(), expected);
        }
    }

    #[test]
    fn prepare_vnet_tx_tcp_offload_falls_back_to_zero_header_for_non_tcp_fragments_and_invalid() {
        let assert_fallback = |packet: &[u8]| {
            let tx = prepare_vnet_tx_tcp_offload(packet);
            let slices = tx.io_slices(packet);
            assert_eq!(slices.as_slice().len(), 2);
            assert_eq!(&*slices.as_slice()[0], &ZERO_VNET_HDR);
            assert_eq!(&*slices.as_slice()[1], packet);
            assert_eq!(slices.as_slice()[1].as_ptr(), packet.as_ptr());
        };

        // UDP packets keep their own checksums with ZERO_VNET_HDR.
        assert_fallback(&build_ipv4_udp(b"udp-v4", false));
        assert_fallback(&build_ipv6_udp(b"udp-v6", false));

        // ICMPv4 and ICMPv6 packets fall back to ZERO_VNET_HDR.
        let mut icmp_v4 = build_ipv4_udp(b"icmp", false);
        icmp_v4[9] = 1;
        assert_fallback(&icmp_v4);
        let mut icmp_v6 = build_ipv6_udp(b"icmp6", false);
        icmp_v6[6] = 58;
        assert_fallback(&icmp_v6);

        // IPv4 fragments (MF bit and non-zero fragment offset).
        let valid_v4 = build_ipv4_tcp(1, &[], 1, 0x10, &[], b"abcd", false);
        let mut frag_mf = valid_v4.clone();
        frag_mf[6] = 0x20;
        assert_fallback(&frag_mf);
        let mut frag_off = valid_v4.clone();
        frag_off[7] = 0x08;
        assert_fallback(&frag_off);

        // IPv6 fragment header (next_header = 44) and unsupported routing header (43).
        let valid_v6 = build_ipv6_tcp(true, 1, 0x10, &[], b"abcd", false);
        let mut frag_v6 = valid_v6.clone();
        frag_v6[6] = 44;
        assert_fallback(&frag_v6);
        let mut routing_v6 = valid_v6.clone();
        routing_v6[6] = 43;
        assert_fallback(&routing_v6);

        // Truncated packets, empty packet, bad IP version, and trailing padding.
        assert_fallback(&[]);
        assert_fallback(&[0x45; 19]);
        assert_fallback(&[0x60; 39]);
        assert_fallback(&[0x50; 40]);
        assert_fallback(&valid_v4[..39]);
        let mut padded_v4 = valid_v4.clone();
        padded_v4.push(0);
        assert_fallback(&padded_v4);
        let mut padded_v6 = valid_v6.clone();
        padded_v6.push(0);
        assert_fallback(&padded_v6);
    }

    #[test]
    fn tx_tcp_gso_coalesces_contiguous_segments_and_roundtrips_v4_and_v6() {
        // IPv4: 3 contiguous segments (1200 + 1200 + 600 with PSH), followed by a FIN segment.
        let p0 = vec![0x11_u8; 1200];
        let p1 = vec![0x22_u8; 1200];
        let p2 = vec![0x33_u8; 600];
        let p3 = vec![0x44_u8; 100];
        let seg0 = build_ipv4_tcp(100, &[], 5000, TCP_FLAG_ACK, &[], &p0, false);
        let seg1 = build_ipv4_tcp(101, &[], 6200, TCP_FLAG_ACK, &[], &p1, false);
        let seg2 = build_ipv4_tcp(102, &[], 7400, TCP_FLAG_ACK | TCP_FLAG_PSH, &[], &p2, false);
        let seg3 = build_ipv4_tcp(103, &[], 8000, TCP_FLAG_ACK | TCP_FLAG_FIN, &[], &p3, false);

        let queue = VecDeque::from([seg0, seg1, seg2, seg3]);
        let plan = plan_vnet_tx_tcp_gso(&queue).expect("expected IPv4 GSO plan");
        assert_eq!(plan.segment_count, 3);
        assert_eq!(plan.total_payload, 3000);
        assert_eq!(plan.hdr[0], VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(plan.hdr[1], VIRTIO_NET_HDR_GSO_TCPV4);

        let mut wire = Vec::with_capacity(plan.wire_len());
        wire.extend_from_slice(&plan.hdr);
        wire.extend_from_slice(plan.ip_tcp_header());
        for pkt in queue.iter().take(plan.segment_count) {
            wire.extend_from_slice(&pkt[plan.hdr_total..]);
        }
        assert_eq!(wire.len(), plan.wire_len());

        // Verify the CHECKSUM_PARTIAL seed encodes the full combined TCP length.
        let mut completed_v4 = wire[VIRTIO_NET_HDR_LEN..].to_vec();
        complete_partial_checksum(&mut completed_v4, 20, usize::from(TCP_CSUM_OFFSET)).unwrap();
        let combined_v4_ip = Ipv4Packet::new_checked(&completed_v4).unwrap();
        assert!(combined_v4_ip.verify_checksum());
        let combined_v4_tcp = TcpPacket::new_checked(combined_v4_ip.payload()).unwrap();
        assert!(
            combined_v4_tcp.verify_checksum(&IpAddress::Ipv4(V4_SRC), &IpAddress::Ipv4(V4_DST))
        );

        let mut split = Vec::new();
        strip_and_split_vnet_rx(&wire, &mut |seg| split.push(seg)).unwrap();
        assert_eq!(split.len(), 3);
        let mut combined = Vec::new();
        for (idx, seg) in split.iter().enumerate() {
            let ip = Ipv4Packet::new_checked(seg).unwrap();
            assert!(ip.verify_checksum());
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            assert!(tcp.verify_checksum(&IpAddress::Ipv4(V4_SRC), &IpAddress::Ipv4(V4_DST)));
            assert_eq!(tcp.psh(), idx == 2);
            combined.extend_from_slice(tcp.payload());
        }
        let mut expected = Vec::new();
        expected.extend_from_slice(&p0);
        expected.extend_from_slice(&p1);
        expected.extend_from_slice(&p2);
        assert_eq!(combined, expected);

        // Seq gap prevents coalescing.
        let gap_seg0 = build_ipv4_tcp(1, &[], 1000, TCP_FLAG_ACK, &[], &p0, false);
        let gap_seg1 = build_ipv4_tcp(2, &[], 9999, TCP_FLAG_ACK, &[], &p1, false);
        assert!(plan_vnet_tx_tcp_gso(&VecDeque::from([gap_seg0, gap_seg1])).is_none());

        // IPv6: 2 contiguous segments round-trip cleanly.
        let v6_0 = build_ipv6_tcp(false, 7000, TCP_FLAG_ACK, &[], &p0, false);
        let v6_1 = build_ipv6_tcp(false, 8200, TCP_FLAG_ACK | TCP_FLAG_PSH, &[], &p2, false);
        let v6_queue = VecDeque::from([v6_0, v6_1]);
        let v6_plan = plan_vnet_tx_tcp_gso(&v6_queue).expect("expected IPv6 GSO plan");
        assert_eq!(v6_plan.segment_count, 2);
        assert_eq!(v6_plan.total_payload, 1800);
        assert_eq!(v6_plan.hdr[1], VIRTIO_NET_HDR_GSO_TCPV6);

        let mut v6_wire = Vec::with_capacity(v6_plan.wire_len());
        v6_wire.extend_from_slice(&v6_plan.hdr);
        v6_wire.extend_from_slice(v6_plan.ip_tcp_header());
        for pkt in v6_queue.iter().take(v6_plan.segment_count) {
            v6_wire.extend_from_slice(&pkt[v6_plan.hdr_total..]);
        }
        // Verify the IPv6 CHECKSUM_PARTIAL seed encodes the full combined TCP length.
        let mut completed_v6 = v6_wire[VIRTIO_NET_HDR_LEN..].to_vec();
        complete_partial_checksum(&mut completed_v6, 40, usize::from(TCP_CSUM_OFFSET)).unwrap();
        let combined_v6_ip = Ipv6Packet::new_checked(&completed_v6).unwrap();
        let combined_v6_tcp = TcpPacket::new_checked(combined_v6_ip.payload()).unwrap();
        assert!(
            combined_v6_tcp.verify_checksum(&IpAddress::Ipv6(V6_SRC), &IpAddress::Ipv6(V6_DST))
        );

        let mut v6_split = Vec::new();
        strip_and_split_vnet_rx(&v6_wire, &mut |seg| v6_split.push(seg)).unwrap();
        assert_eq!(v6_split.len(), 2);
        let mut v6_combined = Vec::new();
        for seg in &v6_split {
            let ip = Ipv6Packet::new_checked(seg).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            assert!(tcp.verify_checksum(&IpAddress::Ipv6(V6_SRC), &IpAddress::Ipv6(V6_DST)));
            v6_combined.extend_from_slice(tcp.payload());
        }
        let mut v6_expected = Vec::new();
        v6_expected.extend_from_slice(&p0);
        v6_expected.extend_from_slice(&p2);
        assert_eq!(v6_combined, v6_expected);
    }
}
