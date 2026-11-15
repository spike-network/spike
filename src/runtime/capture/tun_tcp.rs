//! Dual-stack TCP/UDP flow adaptation around one Linux TUN queue.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::profile::IpRewriteRules;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use crate::runtime::capture::tun::TunPacketFraming;
use crate::runtime::observability::readiness::RuntimeComponentGuard;
use crate::runtime::snapshot::RuntimeSnapshot;
use crate::runtime::stats::RuntimeMetrics;
use crate::runtime::{TunDevice, TunDeviceConfig};
use anyhow::{Context, Result, bail, ensure};
use arc_swap::ArcSwap;
use smallvec::{SmallVec, smallvec};
use smoltcp::iface::{Config as InterfaceConfig, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;

const TCP_BUFFER_SIZE: usize = 16 * 1024;
/// Receive buffer, and so the largest window offered to the client, for flows
/// within the wide receive budget. A client's upload is capped at one window
/// per round trip: 16 KiB at 50 ms is about 2.6 Mbit/s, 256 KiB about
/// 42 Mbit/s. This matters for devices that use this host as their gateway
/// over Wi-Fi or a tunnel.
const TCP_WIDE_RECEIVE_BUFFER_SIZE: usize = 256 * 1024;
/// Bytes all wide receive buffers may hold together. Flows opened past it use
/// `TCP_BUFFER_SIZE` until earlier flows close.
const TCP_WIDE_RECEIVE_BUDGET: usize = 64 * 1024 * 1024;
const TCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a flow closed for writing may wait for the peer to finish after
/// its owner is gone.
const TCP_LINGER_TIMEOUT: Duration = Duration::from_secs(30);
/// Ownerless half-closed flows hold no connection permit; past this count a
/// dropped stream resets at once instead of lingering.
const MAX_LINGERING_FLOWS: usize = 1024;
const MAX_DEVICE_PACKET_QUEUE: usize = 256;
const MAX_STACK_POLLS_PER_TURN: usize = 256;
const MAX_DRIVER_SLEEP: Duration = Duration::from_secs(1);
/// Frames read per readiness before the driver runs the stack again.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
const TUN_READ_BATCH: usize = 32;
/// Packets written per readiness before the driver runs the stack again.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
const TUN_WRITE_BATCH: usize = 32;
const UDP_PACKET_CHANNEL_SIZE: usize = 256;
/// Maximum consecutive UDP packets while TCP egress is also ready.
const UDP_PRIORITY_BURST: usize = 8;
const IPV4_FRAGMENT_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_IPV4_FRAGMENT_DATAGRAMS: usize = 256;
const MAX_IPV4_FRAGMENT_BYTES: usize = 4 * 1024 * 1024;
const MAX_IPV4_FRAGMENTS_PER_DATAGRAM: usize = 1024;
const MAX_IPV4_FRAGMENT_ENTRIES: usize = 65_536;
const IPV6_FRAGMENT_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_IPV6_FRAGMENT_DATAGRAMS: usize = 256;
const MAX_IPV6_FRAGMENT_BYTES: usize = 4 * 1024 * 1024;
const MAX_IPV6_FRAGMENTS_PER_DATAGRAM: usize = 1024;
const MAX_IPV6_FRAGMENT_ENTRIES: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TunEgressClass {
    Tcp,
    Udp,
}

/// Existing fragment ranges are kept non-overlapping, so only the closest
/// predecessor and successor can intersect a new range.
fn fragment_overlaps_neighbors(
    fragments: &BTreeMap<usize, Vec<u8>>,
    start: usize,
    end: usize,
) -> bool {
    if fragments
        .range(..=start)
        .next_back()
        .is_some_and(|(&offset, fragment)| offset.saturating_add(fragment.len()) > start)
    {
        return true;
    }
    fragments
        .range(start..)
        .next()
        .is_some_and(|(&offset, _)| offset < end)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Ipv4FragmentKey {
    source: Ipv4Addr,
    destination: Ipv4Addr,
    protocol: u8,
    identification: u16,
}

struct Ipv4FragmentDatagram {
    created_at: Instant,
    header: Option<Vec<u8>>,
    fragments: BTreeMap<usize, Vec<u8>>,
    total_payload_len: Option<usize>,
    contiguous_payload_len: usize,
    buffered_bytes: usize,
}

impl Ipv4FragmentDatagram {
    fn new(now: Instant) -> Self {
        Self {
            created_at: now,
            header: None,
            fragments: BTreeMap::new(),
            total_payload_len: None,
            contiguous_payload_len: 0,
            buffered_bytes: 0,
        }
    }
}

#[derive(Default)]
struct Ipv4FragmentReassembler {
    datagrams: HashMap<Ipv4FragmentKey, Ipv4FragmentDatagram>,
    buffered_bytes: usize,
    buffered_entries: usize,
}

impl Ipv4FragmentReassembler {
    fn push(&mut self, packet: Vec<u8>, now: Instant) -> Result<Option<Vec<u8>>, &'static str> {
        self.prune_expired(now);
        let metadata = ipv4_fragment_metadata(&packet)?;
        let Some(metadata) = metadata else {
            return Ok(Some(packet));
        };
        if !self.datagrams.contains_key(&metadata.key)
            && self.datagrams.len() >= MAX_IPV4_FRAGMENT_DATAGRAMS
        {
            self.evict_oldest();
        }
        let datagram = self
            .datagrams
            .entry(metadata.key)
            .or_insert_with(|| Ipv4FragmentDatagram::new(now));
        if datagram.fragments.len() >= MAX_IPV4_FRAGMENTS_PER_DATAGRAM {
            self.remove(&metadata.key);
            return Err("IPv4 fragmented datagram has too many fragments");
        }
        let payload = packet[metadata.header_len..metadata.total_len].to_vec();
        if payload.is_empty() {
            self.remove(&metadata.key);
            return Err("empty IPv4 fragments are not accepted");
        }
        let payload_end = metadata
            .offset
            .checked_add(payload.len())
            .ok_or("IPv4 fragment offset overflow")?;
        let reassembled_header_len = datagram
            .header
            .as_ref()
            .map_or(metadata.header_len, Vec::len);
        if payload_end > usize::from(u16::MAX) - reassembled_header_len {
            self.remove(&metadata.key);
            return Err("IPv4 fragmented datagram exceeds the maximum packet length");
        }
        if datagram
            .total_payload_len
            .is_some_and(|total| payload_end > total)
        {
            self.remove(&metadata.key);
            return Err("IPv4 fragment exceeds the final datagram length");
        }
        if fragment_overlaps_neighbors(&datagram.fragments, metadata.offset, payload_end) {
            self.remove(&metadata.key);
            return Err("overlapping IPv4 fragments are not accepted");
        }
        if metadata.offset == 0 {
            if datagram
                .header
                .as_ref()
                .is_some_and(|header| header != &packet[..metadata.header_len])
            {
                self.remove(&metadata.key);
                return Err("conflicting first IPv4 fragment headers");
            }
            datagram.header = Some(packet[..metadata.header_len].to_vec());
        }
        if !metadata.more_fragments {
            if datagram
                .total_payload_len
                .is_some_and(|total| total != payload_end)
                || datagram
                    .fragments
                    .last_key_value()
                    .is_some_and(|(&offset, fragment)| {
                        offset.saturating_add(fragment.len()) > payload_end
                    })
            {
                self.remove(&metadata.key);
                return Err("conflicting final IPv4 fragment lengths");
            }
            datagram.total_payload_len = Some(payload_end);
        }
        datagram.buffered_bytes += payload.len();
        self.buffered_bytes += payload.len();
        self.buffered_entries += 1;
        datagram.fragments.insert(metadata.offset, payload);
        while let Some(fragment_len) = datagram
            .fragments
            .get(&datagram.contiguous_payload_len)
            .map(Vec::len)
        {
            datagram.contiguous_payload_len += fragment_len;
        }
        if self.buffered_bytes > MAX_IPV4_FRAGMENT_BYTES {
            self.remove(&metadata.key);
            return Err("IPv4 fragment reassembly memory limit reached");
        }
        if self.buffered_entries > MAX_IPV4_FRAGMENT_ENTRIES {
            self.remove(&metadata.key);
            return Err("IPv4 fragment reassembly entry limit reached");
        }
        let complete = datagram.header.is_some()
            && datagram
                .total_payload_len
                .is_some_and(|total| datagram.contiguous_payload_len == total);
        if !complete {
            return Ok(None);
        }
        let mut datagram = self
            .datagrams
            .remove(&metadata.key)
            .expect("complete fragment datagram must remain present");
        self.buffered_bytes = self.buffered_bytes.saturating_sub(datagram.buffered_bytes);
        self.buffered_entries = self
            .buffered_entries
            .saturating_sub(datagram.fragments.len());
        let mut packet = datagram
            .header
            .take()
            .expect("complete datagram has header");
        let header_len = packet.len();
        for (_, fragment) in datagram.fragments {
            packet.extend_from_slice(&fragment);
        }
        let total_len =
            u16::try_from(packet.len()).map_err(|_| "reassembled IPv4 packet is too large")?;
        packet[2..4].copy_from_slice(&total_len.to_be_bytes());
        packet[6..8].copy_from_slice(&0u16.to_be_bytes());
        packet[10..12].fill(0);
        let checksum = internet_checksum(&[&packet[..header_len]]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        Ok(Some(packet))
    }

    fn prune_expired(&mut self, now: Instant) {
        let expired: Vec<Ipv4FragmentKey> = self
            .datagrams
            .iter()
            .filter(|(_, datagram)| {
                now.duration_since(datagram.created_at) >= IPV4_FRAGMENT_TIMEOUT
            })
            .map(|(key, _)| *key)
            .collect();
        for key in expired {
            self.remove(&key);
        }
    }

    fn evict_oldest(&mut self) {
        if let Some(key) = self
            .datagrams
            .iter()
            .min_by_key(|(_, datagram)| datagram.created_at)
            .map(|(key, _)| *key)
        {
            self.remove(&key);
        }
    }

    fn remove(&mut self, key: &Ipv4FragmentKey) {
        if let Some(datagram) = self.datagrams.remove(key) {
            self.buffered_bytes = self.buffered_bytes.saturating_sub(datagram.buffered_bytes);
            self.buffered_entries = self
                .buffered_entries
                .saturating_sub(datagram.fragments.len());
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Ipv6FragmentKey {
    source: Ipv6Addr,
    destination: Ipv6Addr,
    identification: u32,
}

struct Ipv6FragmentDatagram {
    created_at: Instant,
    unfragmentable: Option<Vec<u8>>,
    previous_next_header_offset: Option<usize>,
    next_header: Option<u8>,
    fragments: BTreeMap<usize, Vec<u8>>,
    total_payload_len: Option<usize>,
    contiguous_payload_len: usize,
    buffered_bytes: usize,
}

impl Ipv6FragmentDatagram {
    fn new(now: Instant) -> Self {
        Self {
            created_at: now,
            unfragmentable: None,
            previous_next_header_offset: None,
            next_header: None,
            fragments: BTreeMap::new(),
            total_payload_len: None,
            contiguous_payload_len: 0,
            buffered_bytes: 0,
        }
    }
}

#[derive(Default)]
struct Ipv6FragmentReassembler {
    datagrams: HashMap<Ipv6FragmentKey, Ipv6FragmentDatagram>,
    buffered_bytes: usize,
    buffered_entries: usize,
}

impl Ipv6FragmentReassembler {
    fn push(&mut self, packet: Vec<u8>, now: Instant) -> Result<Option<Vec<u8>>, &'static str> {
        self.prune_expired(now);
        let Some(metadata) = ipv6_fragment_metadata(&packet)? else {
            return Ok(Some(packet));
        };
        if metadata.fragment_payload_offset == metadata.total_len {
            self.remove(&metadata.key);
            return Err("empty IPv6 fragments are not accepted");
        }
        if metadata.offset == 0 && !metadata.more_fragments {
            return normalize_atomic_ipv6_fragment(packet, &metadata).map(Some);
        }
        if !self.datagrams.contains_key(&metadata.key)
            && self.datagrams.len() >= MAX_IPV6_FRAGMENT_DATAGRAMS
        {
            self.evict_oldest();
        }
        let datagram = self
            .datagrams
            .entry(metadata.key)
            .or_insert_with(|| Ipv6FragmentDatagram::new(now));
        if datagram.fragments.len() >= MAX_IPV6_FRAGMENTS_PER_DATAGRAM {
            self.remove(&metadata.key);
            return Err("IPv6 fragmented datagram has too many fragments");
        }
        let payload = packet[metadata.fragment_payload_offset..metadata.total_len].to_vec();
        if payload.is_empty() {
            self.remove(&metadata.key);
            return Err("empty IPv6 fragments are not accepted");
        }
        let payload_end = metadata
            .offset
            .checked_add(payload.len())
            .ok_or("IPv6 fragment offset overflow")?;
        let unfragmentable_len = datagram
            .unfragmentable
            .as_ref()
            .map_or(metadata.fragment_header_offset, Vec::len);
        if payload_end > usize::from(u16::MAX).saturating_sub(unfragmentable_len - 40) {
            self.remove(&metadata.key);
            return Err("reassembled IPv6 packet exceeds its payload length field");
        }
        if datagram
            .total_payload_len
            .is_some_and(|total| payload_end > total)
        {
            self.remove(&metadata.key);
            return Err("IPv6 fragment exceeds the final datagram length");
        }
        if fragment_overlaps_neighbors(&datagram.fragments, metadata.offset, payload_end) {
            self.remove(&metadata.key);
            return Err("overlapping IPv6 fragments are not accepted");
        }
        let mut unfragmentable = packet[..metadata.fragment_header_offset].to_vec();
        // Payload Length varies with each fragment and is reconstructed once the
        // complete packet is available. All other unfragmentable bytes must match.
        unfragmentable[4..6].fill(0);
        if datagram
            .unfragmentable
            .as_ref()
            .is_some_and(|existing| existing != &unfragmentable)
            || datagram
                .previous_next_header_offset
                .is_some_and(|offset| offset != metadata.previous_next_header_offset)
            || datagram
                .next_header
                .is_some_and(|next_header| next_header != metadata.next_header)
        {
            self.remove(&metadata.key);
            return Err("conflicting IPv6 fragment headers");
        }
        datagram.unfragmentable = Some(unfragmentable);
        datagram.previous_next_header_offset = Some(metadata.previous_next_header_offset);
        datagram.next_header = Some(metadata.next_header);
        if !metadata.more_fragments {
            if datagram
                .total_payload_len
                .is_some_and(|total| total != payload_end)
                || datagram
                    .fragments
                    .last_key_value()
                    .is_some_and(|(&offset, fragment)| {
                        offset.saturating_add(fragment.len()) > payload_end
                    })
            {
                self.remove(&metadata.key);
                return Err("conflicting final IPv6 fragment lengths");
            }
            datagram.total_payload_len = Some(payload_end);
        }
        datagram.buffered_bytes += payload.len();
        self.buffered_bytes += payload.len();
        self.buffered_entries += 1;
        datagram.fragments.insert(metadata.offset, payload);
        while let Some(fragment_len) = datagram
            .fragments
            .get(&datagram.contiguous_payload_len)
            .map(Vec::len)
        {
            datagram.contiguous_payload_len += fragment_len;
        }
        if self.buffered_bytes > MAX_IPV6_FRAGMENT_BYTES {
            self.remove(&metadata.key);
            return Err("IPv6 fragment reassembly memory limit reached");
        }
        if self.buffered_entries > MAX_IPV6_FRAGMENT_ENTRIES {
            self.remove(&metadata.key);
            return Err("IPv6 fragment reassembly entry limit reached");
        }
        let complete = datagram.unfragmentable.is_some()
            && datagram
                .total_payload_len
                .is_some_and(|total| datagram.contiguous_payload_len == total);
        if !complete {
            return Ok(None);
        }
        let mut datagram = self
            .datagrams
            .remove(&metadata.key)
            .expect("complete IPv6 fragment datagram must remain present");
        self.buffered_bytes = self.buffered_bytes.saturating_sub(datagram.buffered_bytes);
        self.buffered_entries = self
            .buffered_entries
            .saturating_sub(datagram.fragments.len());
        let mut packet = datagram
            .unfragmentable
            .take()
            .expect("complete IPv6 datagram has its unfragmentable header");
        packet[datagram
            .previous_next_header_offset
            .expect("complete IPv6 datagram tracks its previous header")] = datagram
            .next_header
            .expect("complete IPv6 datagram tracks its next header");
        for (_, fragment) in datagram.fragments {
            packet.extend_from_slice(&fragment);
        }
        update_ipv6_payload_length(&mut packet)?;
        Ok(Some(packet))
    }

    fn prune_expired(&mut self, now: Instant) {
        let expired = self
            .datagrams
            .iter()
            .filter(|(_, datagram)| {
                now.duration_since(datagram.created_at) >= IPV6_FRAGMENT_TIMEOUT
            })
            .map(|(key, _)| *key)
            .collect::<Vec<_>>();
        for key in expired {
            self.remove(&key);
        }
    }

    fn evict_oldest(&mut self) {
        if let Some(key) = self
            .datagrams
            .iter()
            .min_by_key(|(_, datagram)| datagram.created_at)
            .map(|(key, _)| *key)
        {
            self.remove(&key);
        }
    }

    fn remove(&mut self, key: &Ipv6FragmentKey) {
        if let Some(datagram) = self.datagrams.remove(key) {
            self.buffered_bytes = self.buffered_bytes.saturating_sub(datagram.buffered_bytes);
            self.buffered_entries = self
                .buffered_entries
                .saturating_sub(datagram.fragments.len());
        }
    }
}

struct Ipv6FragmentMetadata {
    key: Ipv6FragmentKey,
    fragment_header_offset: usize,
    fragment_payload_offset: usize,
    previous_next_header_offset: usize,
    next_header: u8,
    total_len: usize,
    offset: usize,
    more_fragments: bool,
}

fn ipv6_fragment_metadata(
    packet: &[u8],
) -> std::result::Result<Option<Ipv6FragmentMetadata>, &'static str> {
    if packet.first().is_none_or(|byte| byte >> 4 != 6) {
        return Ok(None);
    }
    if packet.len() < 40 {
        return Err("IPv6 packet is shorter than its fixed header");
    }
    let total_len = 40usize + usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if total_len > packet.len() {
        return Err("IPv6 payload length exceeds the captured packet");
    }
    let source = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap());
    let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap());
    let mut next_header = packet[6];
    let mut previous_next_header_offset = 6usize;
    let mut offset = 40usize;
    for _ in 0..8 {
        match next_header {
            44 => {
                if offset + 8 > total_len {
                    return Err("truncated IPv6 fragment header");
                }
                if packet[offset + 1] != 0 {
                    return Err("IPv6 fragment reserved byte is nonzero");
                }
                let flags_and_offset = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
                if flags_and_offset & 0x0006 != 0 {
                    return Err("IPv6 fragment reserved bits are nonzero");
                }
                let more_fragments = flags_and_offset & 1 != 0;
                let fragment_offset = usize::from(flags_and_offset >> 3) * 8;
                let payload_len = total_len - (offset + 8);
                if payload_len == 0 || (more_fragments && !payload_len.is_multiple_of(8)) {
                    return Err(
                        "IPv6 non-final fragment payload must be non-empty and 8-byte aligned",
                    );
                }
                let fragment_next_header = packet[offset];
                if fragment_next_header == 44 {
                    return Err("nested IPv6 fragment headers are not accepted");
                }
                return Ok(Some(Ipv6FragmentMetadata {
                    key: Ipv6FragmentKey {
                        source,
                        destination,
                        identification: u32::from_be_bytes([
                            packet[offset + 4],
                            packet[offset + 5],
                            packet[offset + 6],
                            packet[offset + 7],
                        ]),
                    },
                    fragment_header_offset: offset,
                    fragment_payload_offset: offset + 8,
                    previous_next_header_offset,
                    next_header: fragment_next_header,
                    total_len,
                    offset: fragment_offset,
                    more_fragments,
                }));
            }
            0 | 43 | 60 => {
                if offset + 2 > total_len {
                    return Err("truncated IPv6 extension header before fragment");
                }
                let header_len = (usize::from(packet[offset + 1]) + 1) * 8;
                if header_len < 8 || offset + header_len > total_len {
                    return Err("invalid IPv6 extension header before fragment");
                }
                previous_next_header_offset = offset;
                next_header = packet[offset];
                offset += header_len;
            }
            51 => {
                if offset + 2 > total_len {
                    return Err("truncated IPv6 authentication header before fragment");
                }
                let header_len = (usize::from(packet[offset + 1]) + 2) * 4;
                if header_len < 8 || offset + header_len > total_len {
                    return Err("invalid IPv6 authentication header before fragment");
                }
                previous_next_header_offset = offset;
                next_header = packet[offset];
                offset += header_len;
            }
            _ => return Ok(None),
        }
    }
    Err("IPv6 extension header chain before fragment is too deep")
}

fn normalize_atomic_ipv6_fragment(
    packet: Vec<u8>,
    metadata: &Ipv6FragmentMetadata,
) -> std::result::Result<Vec<u8>, &'static str> {
    let mut normalized = Vec::with_capacity(packet.len() - 8);
    normalized.extend_from_slice(&packet[..metadata.fragment_header_offset]);
    normalized.extend_from_slice(&packet[metadata.fragment_payload_offset..metadata.total_len]);
    normalized[metadata.previous_next_header_offset] = metadata.next_header;
    update_ipv6_payload_length(&mut normalized)?;
    Ok(normalized)
}

fn update_ipv6_payload_length(packet: &mut [u8]) -> std::result::Result<(), &'static str> {
    let payload_len = packet
        .len()
        .checked_sub(40)
        .ok_or("reassembled IPv6 packet lacks a fixed header")?;
    packet[4..6].copy_from_slice(
        &u16::try_from(payload_len)
            .map_err(|_| "reassembled IPv6 payload is too large")?
            .to_be_bytes(),
    );
    Ok(())
}

struct Ipv4FragmentMetadata {
    key: Ipv4FragmentKey,
    header_len: usize,
    total_len: usize,
    offset: usize,
    more_fragments: bool,
}

fn ipv4_fragment_metadata(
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

#[derive(Debug, Default)]
struct TunEgressScheduler {
    consecutive_udp: usize,
}

impl TunEgressScheduler {
    fn select(
        &self,
        udp_ready: bool,
        tcp_ready: bool,
        udp_priority: bool,
    ) -> Option<TunEgressClass> {
        match (udp_ready, tcp_ready) {
            (false, false) => None,
            (true, false) => Some(TunEgressClass::Udp),
            (false, true) => Some(TunEgressClass::Tcp),
            (true, true) if udp_priority && self.consecutive_udp < UDP_PRIORITY_BURST => {
                Some(TunEgressClass::Udp)
            }
            (true, true) => Some(TunEgressClass::Tcp),
        }
    }

    fn record_sent(&mut self, class: TunEgressClass) {
        match class {
            TunEgressClass::Udp => {
                self.consecutive_udp = self.consecutive_udp.saturating_add(1);
            }
            TunEgressClass::Tcp => self.consecutive_udp = 0,
        }
    }
}

pub(crate) struct TunAcceptedConnection {
    pub stream: TunTcpStream,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub permit: OwnedSemaphorePermit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct TunUdpFlow {
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

#[derive(Debug)]
pub(crate) struct TunUdpDatagram {
    pub flow: TunUdpFlow,
    pub payload: Vec<u8>,
}

pub(crate) struct TunUdpIo {
    pub incoming: mpsc::Receiver<TunUdpDatagram>,
    pub packet_sink: TunPacketSink,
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
            SocketAddr::V4(_) => encode_ipv4_udp_reply(
                flow,
                payload,
                self.mtu,
                self.next_ipv4_id.fetch_add(1, Ordering::Relaxed),
            )?,
            SocketAddr::V6(_) => encode_ipv6_udp_reply(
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
            SocketAddr::V4(_) => encode_ipv4_udp_admin_prohibited(
                flow,
                payload,
                self.mtu,
                self.next_ipv4_id.fetch_add(1, Ordering::Relaxed),
            )?,
            SocketAddr::V6(_) => encode_ipv6_udp_admin_prohibited(flow, payload, self.mtu)?,
        };
        self.packets
            .send(packet)
            .await
            .map_err(|_| anyhow::anyhow!("packet writer stopped"))
    }
}

enum DriverCommand {
    StopAccepting(oneshot::Sender<()>),
    Shutdown,
}

#[derive(Debug)]
enum TunIcmpPacket {
    Ipv4 {
        source: Ipv4Addr,
        destination: Ipv4Addr,
        payload: Vec<u8>,
    },
    Ipv6 {
        source: Ipv6Addr,
        destination: Ipv6Addr,
        payload: Vec<u8>,
    },
}

impl TunIcmpPacket {
    fn source(&self) -> IpAddr {
        match self {
            Self::Ipv4 { source, .. } => IpAddr::V4(*source),
            Self::Ipv6 { source, .. } => IpAddr::V6(*source),
        }
    }

    fn destination(&self) -> IpAddr {
        match self {
            Self::Ipv4 { destination, .. } => IpAddr::V4(*destination),
            Self::Ipv6 { destination, .. } => IpAddr::V6(*destination),
        }
    }

    fn message_type(&self) -> u8 {
        match self {
            Self::Ipv4 { payload, .. } | Self::Ipv6 { payload, .. } => payload[0],
        }
    }

    fn into_parts(self) -> (IpAddr, IpAddr, Vec<u8>) {
        match self {
            Self::Ipv4 {
                source,
                destination,
                payload,
            } => (IpAddr::V4(source), IpAddr::V4(destination), payload),
            Self::Ipv6 {
                source,
                destination,
                payload,
            } => (IpAddr::V6(source), IpAddr::V6(destination), payload),
        }
    }
}

struct DriverChannels {
    accepted: mpsc::UnboundedSender<TunAcceptedConnection>,
    udp_incoming: mpsc::Sender<TunUdpDatagram>,
    udp_outbound: mpsc::Receiver<Vec<u8>>,
    icmp_incoming: mpsc::Sender<TunIcmpPacket>,
    commands: mpsc::UnboundedReceiver<DriverCommand>,
}

struct TunIngressPolicy {
    udp_priority: bool,
    ip_rewrite: Arc<IpRewriteRules>,
}

struct TunDriverConfig {
    mtu: usize,
    metrics: Arc<RuntimeMetrics>,
}

/// Owns the TUN queue task. New handshakes can be stopped independently from
/// the driver so established streams continue to drain during runtime shutdown.
pub(crate) struct TunTcpRuntime {
    accepted: mpsc::UnboundedReceiver<TunAcceptedConnection>,
    udp_io: Option<TunUdpIo>,
    icmp_runtime: Option<TunIcmpRuntime>,
    commands: mpsc::UnboundedSender<DriverCommand>,
    task: JoinHandle<Result<()>>,
    accepting: bool,
}

impl TunTcpRuntime {
    pub(crate) fn start(
        device: TunDevice,
        semaphore: Arc<Semaphore>,
        state: Arc<ArcSwap<RuntimeSnapshot>>,
        readiness_guard: RuntimeComponentGuard,
        metrics: Arc<RuntimeMetrics>,
        #[cfg(target_os = "macos")] physical: Option<crate::runtime::outbound::InterfaceBinding>,
    ) -> Result<Self> {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            #[cfg(unix)]
            device
                .enable_nonblocking_io()
                .context("put TUN queue in nonblocking mode")?;
            let config = device.config().clone();
            #[cfg(target_os = "macos")]
            metrics.peer_host.set_physical(physical);
            let shared = Arc::new(SharedStack::new(&config)?);
            let (accepted_tx, accepted) = mpsc::unbounded_channel();
            let (udp_tx, udp_incoming) = mpsc::channel(UDP_PACKET_CHANNEL_SIZE);
            let (packet_tx, packet_rx) = mpsc::channel(UDP_PACKET_CHANNEL_SIZE);
            let (icmp_tx, icmp_rx) = mpsc::channel(UDP_PACKET_CHANNEL_SIZE);
            let (commands, command_rx) = mpsc::unbounded_channel();
            let icmp_runtime = Some(TunIcmpRuntime::start(
                icmp_rx,
                packet_tx.clone(),
                Arc::clone(&state),
                config.mtu as usize,
                config.ipv6_address.is_some(),
            )?);
            #[cfg(target_os = "macos")]
            let host_tun = metrics.peer_host.register(
                config.name.clone(),
                TunPacketSink::new(packet_tx.clone(), config.mtu as usize),
            );
            let task = tokio::spawn(async move {
                let _readiness_guard = readiness_guard;
                #[cfg(target_os = "macos")]
                let _host_tun = host_tun;
                run_tun_driver(
                    device,
                    shared,
                    semaphore,
                    move || {
                        let snapshot = state.load();
                        TunIngressPolicy {
                            udp_priority: snapshot.general.udp_priority,
                            ip_rewrite: Arc::clone(&snapshot.ip_rewrite),
                        }
                    },
                    DriverChannels {
                        accepted: accepted_tx,
                        udp_incoming: udp_tx,
                        udp_outbound: packet_rx,
                        icmp_incoming: icmp_tx,
                        commands: command_rx,
                    },
                    TunDriverConfig {
                        mtu: config.mtu as usize,
                        metrics,
                    },
                )
                .await
            });
            Ok(Self {
                accepted,
                udp_io: Some(TunUdpIo {
                    incoming: udp_incoming,
                    packet_sink: TunPacketSink::new(packet_tx, config.mtu as usize),
                }),
                icmp_runtime,
                commands,
                task,
                accepting: true,
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = (device, semaphore, state, readiness_guard, metrics);
            bail!("TUN forwarding is supported only on Linux, macOS and Windows")
        }
    }

    pub(crate) async fn recv(&mut self) -> Option<TunAcceptedConnection> {
        self.accepted.recv().await
    }

    pub(crate) fn try_recv(
        &mut self,
    ) -> std::result::Result<TunAcceptedConnection, mpsc::error::TryRecvError> {
        self.accepted.try_recv()
    }

    pub(crate) fn take_udp_io(&mut self) -> Result<TunUdpIo> {
        self.udp_io
            .take()
            .context("TUN UDP I/O was already attached")
    }

    pub(crate) async fn stop_accepting(&mut self) -> Result<()> {
        if !self.accepting {
            return Ok(());
        }
        let (acknowledge, acknowledged) = oneshot::channel();
        self.commands
            .send(DriverCommand::StopAccepting(acknowledge))
            .map_err(|_| anyhow::anyhow!("Linux TUN driver stopped unexpectedly"))?;
        acknowledged
            .await
            .context("Linux TUN driver stopped before quiescing new flows")?;
        self.accepting = false;
        Ok(())
    }

    pub(crate) async fn shutdown(self) -> Result<()> {
        let _ = self.commands.send(DriverCommand::Shutdown);
        self.task.await.context("join Linux TUN driver task")??;
        if let Some(runtime) = self.icmp_runtime {
            runtime.shutdown().await?;
        }
        Ok(())
    }
}

struct TunIcmpRuntime {
    task: JoinHandle<Result<()>>,
}

struct PendingIcmpEcho {
    client: IpAddr,
    identifier: [u8; 2],
    sequence: [u8; 2],
    created_at: Instant,
}

impl TunIcmpRuntime {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn start(
        incoming: mpsc::Receiver<TunIcmpPacket>,
        outbound: mpsc::Sender<Vec<u8>>,
        state: Arc<ArcSwap<RuntimeSnapshot>>,
        mtu: usize,
        ipv6_enabled: bool,
    ) -> Result<Self> {
        let ipv4 = open_icmp_socket(libc::AF_INET, libc::IPPROTO_ICMP, "ICMP")?;
        let ipv6 = ipv6_enabled
            .then(|| open_icmp_socket(libc::AF_INET6, libc::IPPROTO_ICMPV6, "ICMPv6"))
            .transpose()?;
        Ok(Self {
            task: tokio::spawn(run_icmp_forwarder(
                incoming, outbound, state, mtu, ipv4, ipv6,
            )),
        })
    }

    #[cfg(windows)]
    fn start(
        incoming: mpsc::Receiver<TunIcmpPacket>,
        outbound: mpsc::Sender<Vec<u8>>,
        state: Arc<ArcSwap<RuntimeSnapshot>>,
        mtu: usize,
        ipv6_enabled: bool,
    ) -> Result<Self> {
        Ok(Self {
            task: tokio::spawn(icmp_windows::run(
                incoming,
                outbound,
                state,
                mtu,
                ipv6_enabled,
            )),
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    fn start(
        _incoming: mpsc::Receiver<TunIcmpPacket>,
        _outbound: mpsc::Sender<Vec<u8>>,
        _state: Arc<ArcSwap<RuntimeSnapshot>>,
        _mtu: usize,
        _ipv6_enabled: bool,
    ) -> Result<Self> {
        bail!("TUN ICMP forwarding is supported only on Linux, macOS and Windows")
    }

    async fn shutdown(self) -> Result<()> {
        self.task.await.context("join TUN ICMP forwarder task")?
    }
}

#[cfg(windows)]
mod icmp_windows;

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_icmp_socket(
    domain: libc::c_int,
    protocol: libc::c_int,
    description: &str,
) -> Result<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>> {
    #[cfg(target_os = "macos")]
    use std::os::fd::AsRawFd;
    use std::os::fd::{FromRawFd, OwnedFd};
    use tokio::io::unix::AsyncFd;

    #[cfg(target_os = "linux")]
    let socket_type = libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    #[cfg(target_os = "macos")]
    let socket_type = libc::SOCK_DGRAM;
    let raw = unsafe { libc::socket(domain, socket_type, protocol) };
    if raw < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("open {description} ping socket"));
    }
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    #[cfg(target_os = "macos")]
    if unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0
        || unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0
    {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("configure {description} ping socket"));
    }
    // SAFETY: the socket is owned by `socket`, which the `AsyncFd` keeps
    // open and unchanged until it drops.
    unsafe { AsyncFd::register(socket) }
        .with_context(|| format!("register {description} ping socket"))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn run_icmp_forwarder(
    mut incoming: mpsc::Receiver<TunIcmpPacket>,
    outbound: mpsc::Sender<Vec<u8>>,
    state: Arc<ArcSwap<RuntimeSnapshot>>,
    mtu: usize,
    ipv4_socket: tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    ipv6_socket: Option<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>>,
) -> Result<()> {
    let mut ipv4_buffer = vec![0u8; u16::MAX as usize];
    let mut ipv6_buffer = vec![0u8; u16::MAX as usize];
    let mut pending = HashMap::<(IpAddr, u16), PendingIcmpEcho>::new();
    let mut next_sequence = rand::random::<u16>();
    tracing::info!(
        families = if ipv6_socket.is_some() {
            "IPv4+IPv6"
        } else {
            "IPv4"
        },
        "TUN ICMP forwarding started"
    );
    loop {
        tokio::select! {
            packet = incoming.recv() => {
                let Some(packet) = packet else { break };
                if !state.load().general.icmp_forwarding {
                    tracing::debug!(source = %packet.source(), destination = %packet.destination(), "dropping TUN ICMP packet because forwarding is disabled");
                    continue;
                }
                let supported = matches!(packet, TunIcmpPacket::Ipv4 { .. }) && packet.message_type() == 8
                    || matches!(packet, TunIcmpPacket::Ipv6 { .. }) && packet.message_type() == 128;
                if !supported {
                    tracing::debug!(source = %packet.source(), destination = %packet.destination(), "dropping unsupported TUN ICMP message");
                    continue;
                }
                pending.retain(|_, echo| echo.created_at.elapsed() < IPV4_FRAGMENT_TIMEOUT);
                if pending.len() >= MAX_IPV4_FRAGMENT_DATAGRAMS
                    && let Some(key) = pending
                        .iter()
                        .min_by_key(|(_, echo)| echo.created_at)
                        .map(|(key, _)| *key)
                {
                    pending.remove(&key);
                }
                let (source, destination, mut payload) = packet.into_parts();
                let identifier = [payload[4], payload[5]];
                let sequence = [payload[6], payload[7]];
                let forwarded_sequence = next_sequence;
                next_sequence = next_sequence.wrapping_add(1);
                payload[6..8].copy_from_slice(&forwarded_sequence.to_be_bytes());
                payload[2..4].fill(0);
                if source.is_ipv4() {
                    let checksum = internet_checksum(&[&payload]);
                    payload[2..4].copy_from_slice(&checksum.to_be_bytes());
                }
                pending.insert(
                    (destination, forwarded_sequence),
                    PendingIcmpEcho {
                        client: source,
                        identifier,
                        sequence,
                        created_at: Instant::now(),
                    },
                );
                let socket = match destination {
                    IpAddr::V4(_) => &ipv4_socket,
                    IpAddr::V6(_) => ipv6_socket.as_ref().expect("IPv6 packets require an IPv6 ping socket"),
                };
                let interface = state.load().engine.dial_options().interface;
                if let Err(error) = bind_icmp_socket(socket, destination, interface) {
                    pending.remove(&(destination, forwarded_sequence));
                    tracing::debug!(%destination, error = %error, "failed to bind TUN ICMP echo request to its physical path");
                    continue;
                }
                tracing::debug!(%source, %destination, sequence = forwarded_sequence, "forwarding TUN ICMP echo request");
                if let Err(error) = send_icmp_echo(socket, destination, &payload).await {
                    pending.remove(&(destination, forwarded_sequence));
                    tracing::debug!(%destination, error = %error, "failed to forward TUN ICMP echo request");
                }
            }
            reply = receive_icmp_echo(&ipv4_socket, &mut ipv4_buffer, false) => {
                let (source, payload) = reply.context("receive ICMP echo response")?;
                emit_icmp_reply(source, payload, &mut pending, &outbound, mtu).await?;
            }
            reply = async {
                receive_icmp_echo(
                    ipv6_socket.as_ref().expect("enabled select branch has an IPv6 socket"),
                    &mut ipv6_buffer,
                    true,
                ).await
            }, if ipv6_socket.is_some() => {
                let (source, payload) = reply.context("receive ICMPv6 echo response")?;
                emit_icmp_reply(source, payload, &mut pending, &outbound, mtu).await?;
            }
        }
    }
    tracing::info!("TUN ICMP forwarding stopped");
    Ok(())
}

#[cfg(target_os = "linux")]
fn bind_icmp_socket(
    _socket: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    _destination: IpAddr,
    _interface: Option<crate::runtime::outbound::InterfaceBinding>,
) -> Result<()> {
    Ok(())
}

#[cfg(target_os = "macos")]
fn bind_icmp_socket(
    socket: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    destination: IpAddr,
    interface: Option<crate::runtime::outbound::InterfaceBinding>,
) -> Result<()> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;

    let index = match interface {
        Some(interface) => {
            let name = CString::new(interface.name()).context("encode ICMP interface name")?;
            let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
            anyhow::ensure!(
                index != 0,
                "ICMP physical interface `{}` does not exist",
                interface.name()
            );
            index
        }
        None => 0,
    };
    let (level, option) = if destination.is_ipv4() {
        (libc::IPPROTO_IP, libc::IP_BOUND_IF)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
    };
    let result = unsafe {
        libc::setsockopt(
            socket.get_ref().as_raw_fd(),
            level,
            option,
            (&raw const index).cast(),
            std::mem::size_of_val(&index) as libc::socklen_t,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error()).context("bind ICMP socket to physical interface")
    } else {
        Ok(())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn send_icmp_echo(
    socket: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    destination: IpAddr,
    payload: &[u8],
) -> Result<()> {
    use std::os::fd::AsRawFd;

    loop {
        let sent = match destination {
            IpAddr::V4(destination) => {
                let mut address: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                #[cfg(target_os = "macos")]
                {
                    address.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
                }
                address.sin_family = libc::AF_INET as libc::sa_family_t;
                address.sin_addr.s_addr = u32::from_ne_bytes(destination.octets());
                unsafe {
                    libc::sendto(
                        socket.get_ref().as_raw_fd(),
                        payload.as_ptr().cast(),
                        payload.len(),
                        0,
                        (&raw const address).cast(),
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                }
            }
            IpAddr::V6(destination) => {
                let mut address: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
                #[cfg(target_os = "macos")]
                {
                    address.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
                }
                address.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                address.sin6_addr.s6_addr = destination.octets();
                unsafe {
                    libc::sendto(
                        socket.get_ref().as_raw_fd(),
                        payload.as_ptr().cast(),
                        payload.len(),
                        0,
                        (&raw const address).cast(),
                        std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    )
                }
            }
        };
        if sent >= 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::WouldBlock {
            return Err(error).context("send ICMP echo request");
        }
        let mut ready = socket
            .writable()
            .await
            .context("wait for ICMP socket write")?;
        ready.clear_ready();
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn receive_icmp_echo(
    socket: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    buffer: &mut [u8],
    ipv6: bool,
) -> Result<(IpAddr, Vec<u8>)> {
    use std::os::fd::AsRawFd;

    loop {
        let mut ready = socket
            .readable()
            .await
            .context("wait for ICMP socket read")?;
        let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut address_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        let read = unsafe {
            libc::recvfrom(
                socket.get_ref().as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                0,
                (&raw mut address).cast(),
                &raw mut address_len,
            )
        };
        if read >= 0 {
            let source = if ipv6 {
                if i32::from(address.ss_family) != libc::AF_INET6
                    || usize::try_from(address_len).unwrap_or_default()
                        < std::mem::size_of::<libc::sockaddr_in6>()
                {
                    bail!("ICMPv6 ping socket returned an invalid source address");
                }
                let address = unsafe {
                    (&raw const address)
                        .cast::<libc::sockaddr_in6>()
                        .read_unaligned()
                };
                IpAddr::V6(Ipv6Addr::from(address.sin6_addr.s6_addr))
            } else {
                if i32::from(address.ss_family) != libc::AF_INET
                    || usize::try_from(address_len).unwrap_or_default()
                        < std::mem::size_of::<libc::sockaddr_in>()
                {
                    bail!("ICMP ping socket returned an invalid source address");
                }
                let address = unsafe {
                    (&raw const address)
                        .cast::<libc::sockaddr_in>()
                        .read_unaligned()
                };
                IpAddr::V4(Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()))
            };
            return Ok((
                source,
                normalize_icmp_socket_payload(&buffer[..read as usize], ipv6)?,
            ));
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            ready.clear_ready();
            continue;
        }
        return Err(error).context("receive ICMP echo response");
    }
}

fn normalize_icmp_socket_payload(packet: &[u8], ipv6: bool) -> Result<Vec<u8>> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) if !ipv6 => {
            ensure_packet_len(packet, 20, "ICMP socket IPv4 header")?;
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            ensure_packet_len(packet, header_len.max(20), "ICMP socket IPv4 header")?;
            #[cfg(target_os = "macos")]
            let total_len = header_len
                .checked_add(usize::from(u16::from_ne_bytes([packet[2], packet[3]])))
                .context("ICMP socket IPv4 packet length overflow")?;
            #[cfg(not(target_os = "macos"))]
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            anyhow::ensure!(
                total_len >= header_len && total_len <= packet.len() && packet[9] == 1,
                "ICMP socket returned an invalid IPv4 packet (header={header_len}, total={total_len}, received={}, protocol={})",
                packet.len(),
                packet[9]
            );
            Ok(packet[header_len..total_len].to_vec())
        }
        Some(6) if ipv6 => {
            ensure_packet_len(packet, 40, "ICMP socket IPv6 header")?;
            let total_len = 40usize
                .checked_add(usize::from(u16::from_be_bytes([packet[4], packet[5]])))
                .context("ICMP socket IPv6 packet length overflow")?;
            anyhow::ensure!(
                total_len <= packet.len(),
                "ICMP socket returned a truncated IPv6 packet"
            );
            let mut next_header = packet[6];
            let mut offset = 40usize;
            for _ in 0..8 {
                match next_header {
                    58 => return Ok(packet[offset..total_len].to_vec()),
                    0 | 43 | 60 => {
                        ensure_packet_len(
                            &packet[..total_len],
                            offset.saturating_add(2),
                            "ICMP socket IPv6 extension header",
                        )?;
                        let header_len = (usize::from(packet[offset + 1]) + 1) * 8;
                        ensure_packet_len(
                            &packet[..total_len],
                            offset.saturating_add(header_len),
                            "ICMP socket IPv6 extension header",
                        )?;
                        next_header = packet[offset];
                        offset += header_len;
                    }
                    44 => {
                        ensure_packet_len(
                            &packet[..total_len],
                            offset.saturating_add(8),
                            "ICMP socket IPv6 fragment header",
                        )?;
                        next_header = packet[offset];
                        offset += 8;
                    }
                    51 => {
                        ensure_packet_len(
                            &packet[..total_len],
                            offset.saturating_add(2),
                            "ICMP socket IPv6 authentication header",
                        )?;
                        let header_len = (usize::from(packet[offset + 1]) + 2) * 4;
                        ensure_packet_len(
                            &packet[..total_len],
                            offset.saturating_add(header_len),
                            "ICMP socket IPv6 authentication header",
                        )?;
                        next_header = packet[offset];
                        offset += header_len;
                    }
                    _ => bail!("ICMP socket IPv6 packet does not contain ICMPv6"),
                }
            }
            bail!("ICMP socket IPv6 extension chain is too deep")
        }
        _ => Ok(packet.to_vec()),
    }
}

fn ensure_packet_len(packet: &[u8], minimum: usize, context: &str) -> Result<()> {
    anyhow::ensure!(packet.len() >= minimum, "{context} is truncated");
    Ok(())
}

async fn emit_icmp_reply(
    source: IpAddr,
    mut payload: Vec<u8>,
    pending: &mut HashMap<(IpAddr, u16), PendingIcmpEcho>,
    outbound: &mpsc::Sender<Vec<u8>>,
    mtu: usize,
) -> Result<()> {
    if payload.len() < 8
        || !matches!(
            (source, payload[0]),
            (IpAddr::V4(_), 0) | (IpAddr::V6(_), 129)
        )
    {
        return Ok(());
    }
    let forwarded_sequence = u16::from_be_bytes([payload[6], payload[7]]);
    let Some(echo) = pending.remove(&(source, forwarded_sequence)) else {
        tracing::debug!(%source, sequence = forwarded_sequence, "ignoring unmatched ICMP ping socket reply");
        return Ok(());
    };
    tracing::debug!(%source, client = %echo.client, sequence = forwarded_sequence, "returning TUN ICMP echo reply");
    payload[4..6].copy_from_slice(&echo.identifier);
    payload[6..8].copy_from_slice(&echo.sequence);
    send_icmp_echo_reply(source, echo.client, payload, outbound, mtu).await
}

/// Writes an echo reply whose identifier and sequence already match the
/// client's request.
async fn send_icmp_echo_reply(
    source: IpAddr,
    client: IpAddr,
    mut payload: Vec<u8>,
    outbound: &mpsc::Sender<Vec<u8>>,
    mtu: usize,
) -> Result<()> {
    payload[2..4].fill(0);
    let packet = match (source, client) {
        (IpAddr::V4(source), IpAddr::V4(client)) => {
            let checksum = internet_checksum(&[&payload]);
            payload[2..4].copy_from_slice(&checksum.to_be_bytes());
            encode_ipv4_icmp_packet(source, client, &payload, mtu, rand::random())?
        }
        (IpAddr::V6(source), IpAddr::V6(client)) => {
            smallvec![encode_ipv6_icmp_packet(source, client, &payload, mtu)?]
        }
        _ => return Ok(()),
    };
    for packet in packet {
        if outbound.send(packet).await.is_err() {
            break;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct FlowKey {
    source: SocketAddr,
    destination: SocketAddr,
}

impl Hash for FlowKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Every captured segment is looked up by its flow, so the addresses
        // and ports go in as a few whole words rather than one write per field.
        match (self.source, self.destination) {
            (SocketAddr::V4(source), SocketAddr::V4(destination)) => state.write_u64(
                u64::from(source.ip().to_bits()) << 32 | u64::from(destination.ip().to_bits()),
            ),
            (SocketAddr::V6(source), SocketAddr::V6(destination)) => {
                state.write_u128(source.ip().to_bits());
                state.write_u128(destination.ip().to_bits());
            }
            // Captured flows never mix families.
            (source, destination) => {
                source.ip().hash(state);
                destination.ip().hash(state);
            }
        }
        state.write_u32(u32::from(self.source.port()) << 16 | u32::from(self.destination.port()));
    }
}

struct FlowRecord {
    /// A set holding only this flow's socket, so a segment can reach no other
    /// flow's socket, and polling one flow costs the same at any flow count.
    sockets: SocketSet<'static>,
    handle: SocketHandle,
    permit: Option<OwnedSemaphorePermit>,
    handshake_deadline: SmolInstant,
    accepted: bool,
    owner_dropped: bool,
    abort_after_egress: bool,
    /// When an ownerless half-closed flow is reset if still open.
    linger_deadline: Option<SmolInstant>,
    /// The deadline this flow holds in the stack's timer set.
    timer: Option<SmolInstant>,
    /// Whether the flow waits in the stack's ready queue.
    queued: bool,
    /// Whether the receive buffer counts against the wide receive budget.
    wide_receive: bool,
}

impl FlowRecord {
    fn socket(&self) -> &tcp::Socket<'static> {
        self.sockets.get::<tcp::Socket<'static>>(self.handle)
    }

    fn socket_mut(&mut self) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut::<tcp::Socket<'static>>(self.handle)
    }

    fn handshake_pending(&self) -> bool {
        !self.accepted && !self.owner_dropped
    }

    /// Queues the flow for the next egress pass.
    fn schedule(&mut self, flow: FlowKey, ready: &mut VecDeque<FlowKey>) {
        if !self.queued {
            self.queued = true;
            ready.push_back(flow);
        }
    }
}

struct StackState {
    interface: Interface,
    device: QueueDevice,
    flows: HashMap<FlowKey, FlowRecord>,
    /// Captured segments in arrival order, each with the flow it names.
    ingress: VecDeque<(FlowKey, Vec<u8>)>,
    /// Holds no sockets, so a segment for an unknown flow is answered with a
    /// reset.
    unmatched: SocketSet<'static>,
    /// Flows with segments to send or state to settle, each queued once.
    ready: VecDeque<FlowKey>,
    /// Each flow's next socket timer or handshake deadline.
    timers: BTreeSet<(SmolInstant, FlowKey)>,
    /// Flows holding a linger deadline.
    lingering: usize,
    /// Bytes held by open flows' wide receive buffers.
    wide_receive_bytes: usize,
    started: Instant,
}

impl StackState {
    fn new(config: &TunDeviceConfig) -> Result<Self> {
        let mut device = QueueDevice::new(config.mtu as usize);
        let mut interface_config = InterfaceConfig::new(HardwareAddress::Ip);
        interface_config.random_seed = rand::random();
        let mut interface = Interface::new(interface_config, &mut device, SmolInstant::ZERO);
        let address = config.ipv4_address.address();
        let prefix = config.ipv4_address.prefix();
        interface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(IpAddress::Ipv4(address), prefix))
                .expect("one IPv4 address must fit in smoltcp interface storage");
            if let Some(address) = config.ipv6_address {
                addresses
                    .push(IpCidr::new(
                        IpAddress::Ipv6(address.address()),
                        address.prefix(),
                    ))
                    .expect("one IPv6 address must fit in smoltcp interface storage");
            }
        });
        interface.set_any_ip(true);
        interface
            .routes_mut()
            .add_default_ipv4_route(address)
            .context("install in-memory AnyIP route for TUN TCP stack")?;
        if config.ipv6_address.is_some() {
            interface
                .routes_mut()
                .add_default_ipv6_route(Ipv6Addr::UNSPECIFIED)
                .context("install in-memory IPv6 AnyIP route for TUN TCP stack")?;
        }
        Ok(Self {
            interface,
            device,
            flows: HashMap::new(),
            ingress: VecDeque::new(),
            unmatched: SocketSet::new(Vec::new()),
            ready: VecDeque::new(),
            timers: BTreeSet::new(),
            lingering: 0,
            wide_receive_bytes: 0,
            started: Instant::now(),
        })
    }

    fn now(&self) -> SmolInstant {
        let elapsed = self.started.elapsed().as_millis();
        SmolInstant::from_millis(i64::try_from(elapsed).unwrap_or(i64::MAX))
    }

    fn add_listener(&mut self, flow: FlowKey, permit: OwnedSemaphorePermit) -> Result<()> {
        let wide_receive =
            self.wide_receive_bytes + TCP_WIDE_RECEIVE_BUFFER_SIZE <= TCP_WIDE_RECEIVE_BUDGET;
        let rx_size = if wide_receive {
            TCP_WIDE_RECEIVE_BUFFER_SIZE
        } else {
            TCP_BUFFER_SIZE
        };
        let rx_buffer = tcp::SocketBuffer::new(vec![0; rx_size]);
        let tx_buffer = tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]);
        let mut socket = tcp::Socket::new(rx_buffer, tx_buffer);
        socket.set_nagle_enabled(false);
        let endpoint = IpEndpoint::new(
            IpAddress::from(flow.destination.ip()),
            flow.destination.port(),
        );
        socket
            .listen(endpoint)
            .with_context(|| format!("listen for transparent TCP flow at {endpoint}"))?;
        let mut sockets = SocketSet::new(Vec::with_capacity(1));
        let handle = sockets.add(socket);
        let handshake_deadline = self.now() + smoltcp::time::Duration::from(TCP_HANDSHAKE_TIMEOUT);
        self.timers.insert((handshake_deadline, flow));
        self.flows.insert(
            flow,
            FlowRecord {
                sockets,
                handle,
                permit: Some(permit),
                handshake_deadline,
                accepted: false,
                owner_dropped: false,
                abort_after_egress: false,
                linger_deadline: None,
                timer: Some(handshake_deadline),
                queued: false,
                wide_receive,
            },
        );
        if wide_receive {
            self.wide_receive_bytes += TCP_WIDE_RECEIVE_BUFFER_SIZE;
        }
        Ok(())
    }

    fn abort_unaccepted(&mut self) {
        let Self { flows, ready, .. } = self;
        for (flow, record) in flows.iter_mut() {
            if !record.accepted {
                record.socket_mut().abort();
                record.owner_dropped = true;
                record.abort_after_egress = true;
                record.schedule(*flow, ready);
            }
        }
    }

    /// Hands each captured segment to its own flow's socket alone.
    fn poll_ingress(&mut self, now: SmolInstant) {
        let Self {
            interface,
            device,
            flows,
            ingress,
            unmatched,
            ready,
            ..
        } = self;
        for _ in 0..MAX_STACK_POLLS_PER_TURN {
            // A segment may be answered at once, so it needs transmit room.
            if device.tx.len() >= MAX_DEVICE_PACKET_QUEUE {
                break;
            }
            let Some((flow, packet)) = ingress.pop_front() else {
                break;
            };
            device.rx.push_back(packet);
            match flows.get_mut(&flow) {
                Some(record) => {
                    interface.poll_ingress_single(now, device, &mut record.sockets);
                    record.schedule(flow, ready);
                }
                None => {
                    interface.poll_ingress_single(now, device, unmatched);
                }
            }
            debug_assert!(device.rx.is_empty());
        }
    }

    /// Queues every flow whose timer has come due.
    fn expire_timers(&mut self, now: SmolInstant) {
        while let Some(&(deadline, flow)) = self.timers.first() {
            if deadline > now {
                break;
            }
            self.timers.pop_first();
            if let Some(record) = self.flows.get_mut(&flow) {
                record.timer = None;
                record.schedule(flow, &mut self.ready);
            }
        }
    }

    /// Sends what each queued flow has pending, then accepts or retires the
    /// flow and files its next timer.
    fn poll_egress(
        &mut self,
        shared: &Arc<SharedStack>,
        now: SmolInstant,
    ) -> Vec<TunAcceptedConnection> {
        let mut accepted = Vec::new();
        // Flows queued during this pass wait for the next one.
        for _ in 0..self.ready.len() {
            let Self {
                interface,
                device,
                flows,
                ready,
                timers,
                lingering,
                wide_receive_bytes,
                ..
            } = self;
            if device.tx.len() >= MAX_DEVICE_PACKET_QUEUE {
                break;
            }
            let Some(flow) = ready.pop_front() else {
                break;
            };
            let Some(record) = flows.get_mut(&flow) else {
                continue;
            };
            record.queued = false;
            if record.handshake_pending() && now >= record.handshake_deadline {
                record.socket_mut().abort();
                record.owner_dropped = true;
                record.abort_after_egress = true;
            }
            // A peer that never finishes a half-closed flow is reset.
            if record
                .linger_deadline
                .is_some_and(|deadline| now >= deadline)
            {
                record.socket_mut().abort();
                record.abort_after_egress = true;
            }
            let drained = loop {
                if device.tx.len() >= MAX_DEVICE_PACKET_QUEUE {
                    break false;
                }
                if matches!(
                    interface.poll_egress(now, device, &mut record.sockets),
                    PollResult::None
                ) {
                    break true;
                }
            };
            if !drained {
                // Resume after the other queued flows once the device drains.
                record.schedule(flow, ready);
                break;
            }
            let socket = record.socket();
            let established = matches!(
                socket.state(),
                tcp::State::Established | tcp::State::CloseWait
            );
            let closed = !socket.is_open();
            if record.handshake_pending() && established {
                record.accepted = true;
                let permit = record
                    .permit
                    .take()
                    .expect("unaccepted flow must retain its connection permit");
                accepted.push(TunAcceptedConnection {
                    stream: TunTcpStream::new(Arc::clone(shared), flow),
                    source: flow.source,
                    destination: flow.destination,
                    permit,
                });
            } else if (!record.accepted && closed)
                || (record.owner_dropped && (record.abort_after_egress || closed))
            {
                if let Some(deadline) = record.timer {
                    timers.remove(&(deadline, flow));
                }
                if record.linger_deadline.is_some() {
                    *lingering -= 1;
                }
                if record.wide_receive {
                    *wide_receive_bytes -= TCP_WIDE_RECEIVE_BUFFER_SIZE;
                }
                flows.remove(&flow);
                continue;
            }
            let mut next = interface.poll_at(now, &record.sockets);
            if record.handshake_pending() {
                next = Some(next.map_or(record.handshake_deadline, |deadline| {
                    deadline.min(record.handshake_deadline)
                }));
            }
            if let Some(linger) = record.linger_deadline {
                next = Some(next.map_or(linger, |deadline| deadline.min(linger)));
            }
            if record.timer != next {
                if let Some(deadline) = record.timer {
                    timers.remove(&(deadline, flow));
                }
                if let Some(deadline) = next {
                    timers.insert((deadline, flow));
                }
                record.timer = next;
            }
        }
        accepted
    }

    /// How long the driver may sleep before the stack needs polling again.
    fn poll_delay(&self, now: SmolInstant) -> Duration {
        if !self.ready.is_empty() {
            return Duration::from_millis(1);
        }
        self.timers
            .first()
            .map_or(MAX_DRIVER_SLEEP, |&(deadline, _)| {
                let millis = if deadline > now {
                    (deadline - now).total_millis()
                } else {
                    0
                };
                Duration::from_millis(millis.clamp(1, 1_000))
            })
    }
}

struct SharedStack {
    state: Mutex<StackState>,
    notify: tokio::sync::Notify,
}

impl SharedStack {
    fn new(config: &TunDeviceConfig) -> Result<Self> {
        Ok(Self {
            state: Mutex::new(StackState::new(config)?),
            notify: tokio::sync::Notify::new(),
        })
    }

    fn lock(&self) -> io::Result<MutexGuard<'_, StackState>> {
        self.state
            .lock()
            .map_err(|_| io::Error::other("TUN TCP stack lock poisoned"))
    }
}

/// An async byte stream backed by one bounded smoltcp TCP socket.
pub(crate) struct TunTcpStream {
    shared: Arc<SharedStack>,
    flow: FlowKey,
    write_shutdown: bool,
}

impl TunTcpStream {
    fn new(shared: Arc<SharedStack>, flow: FlowKey) -> Self {
        Self {
            shared,
            flow,
            write_shutdown: false,
        }
    }
}

impl AsyncRead for TunTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut state = match self.shared.lock() {
            Ok(state) => state,
            Err(error) => return Poll::Ready(Err(error)),
        };
        let StackState { flows, ready, .. } = &mut *state;
        let Some(record) = flows.get_mut(&self.flow) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TUN TCP flow is no longer active",
            )));
        };
        let socket = record.socket_mut();
        if socket.can_recv() {
            let result = socket.recv_slice(buffer.initialize_unfilled());
            match result {
                Ok(read) => {
                    buffer.advance(read);
                    // The freed window may need advertising.
                    record.schedule(self.flow, ready);
                    drop(state);
                    self.shared.notify.notify_one();
                    Poll::Ready(Ok(()))
                }
                Err(error) => Poll::Ready(Err(io::Error::other(error))),
            }
        } else if socket.may_recv() {
            socket.register_recv_waker(cx.waker());
            Poll::Pending
        } else {
            match socket.recv_slice(&mut []) {
                Err(tcp::RecvError::Finished) => Poll::Ready(Ok(())),
                Err(tcp::RecvError::InvalidState) => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "captured TCP peer reset the connection",
                ))),
                Ok(_) => Poll::Ready(Ok(())),
            }
        }
    }
}

impl AsyncWrite for TunTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut state = match self.shared.lock() {
            Ok(state) => state,
            Err(error) => return Poll::Ready(Err(error)),
        };
        let StackState { flows, ready, .. } = &mut *state;
        let Some(record) = flows.get_mut(&self.flow) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TUN TCP flow is no longer active",
            )));
        };
        let socket = record.socket_mut();
        if socket.can_send() {
            let result = socket.send_slice(buffer).map_err(io::Error::other);
            record.schedule(self.flow, ready);
            drop(state);
            self.shared.notify.notify_one();
            Poll::Ready(result)
        } else if socket.may_send() {
            socket.register_send_waker(cx.waker());
            Poll::Pending
        } else {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "captured TCP peer closed the write half",
            )))
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.shared.notify.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.write_shutdown {
            return Poll::Ready(Ok(()));
        }
        let mut state = match self.shared.lock() {
            Ok(state) => state,
            Err(error) => return Poll::Ready(Err(error)),
        };
        let StackState { flows, ready, .. } = &mut *state;
        if let Some(record) = flows.get_mut(&self.flow)
            && record.socket().may_send()
        {
            record.socket_mut().close();
            record.schedule(self.flow, ready);
        }
        drop(state);
        self.write_shutdown = true;
        self.shared.notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for TunTcpStream {
    fn drop(&mut self) {
        let Ok(mut state) = self.shared.lock() else {
            return;
        };
        let now = state.now();
        let StackState {
            flows,
            ready,
            lingering,
            ..
        } = &mut *state;
        let Some(record) = flows.get_mut(&self.flow) else {
            return;
        };
        let linger = self.write_shutdown && *lingering < MAX_LINGERING_FLOWS;
        if linger {
            *lingering += 1;
            record.linger_deadline = Some(now + smoltcp::time::Duration::from(TCP_LINGER_TIMEOUT));
        } else {
            record.socket_mut().abort();
        }
        record.owner_dropped = true;
        record.abort_after_egress = !linger;
        record.schedule(self.flow, ready);
        drop(state);
        self.shared.notify.notify_one();
    }
}

/// Packet buffers kept for reuse; enough for a full transmit burst.
const MAX_POOLED_PACKET_BUFFERS: usize = 128;
/// Pooled buffers may exceed the MTU up to this size before being dropped.
const MIN_POOLED_PACKET_CAPACITY: usize = 4096;

struct QueueDevice {
    mtu: usize,
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    /// Buffers of consumed or written packets, reused so steady traffic
    /// does not allocate per packet.
    pool: RefCell<Vec<Vec<u8>>>,
}

impl QueueDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            pool: RefCell::new(Vec::new()),
        }
    }

    /// Returns an empty buffer, reusing a pooled one when available.
    fn take_buffer(&self) -> Vec<u8> {
        self.pool.borrow_mut().pop().unwrap_or_default()
    }

    fn recycle(&self, buffer: Vec<u8>) {
        recycle_packet_buffer(&self.pool, buffer, self.mtu);
    }
}

fn recycle_packet_buffer(pool: &RefCell<Vec<Vec<u8>>>, mut buffer: Vec<u8>, mtu: usize) {
    // Oversized buffers, such as reassembled fragments, are not worth keeping.
    let mut pool = pool.borrow_mut();
    if pool.len() < MAX_POOLED_PACKET_BUFFERS
        && buffer.capacity() != 0
        && buffer.capacity() <= mtu.saturating_mul(2).max(MIN_POOLED_PACKET_CAPACITY)
    {
        buffer.clear();
        pool.push(buffer);
    }
}

impl phy::Device for QueueDevice {
    type RxToken<'a> = QueueRxToken<'a>;
    type TxToken<'a> = QueueTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.tx.len() >= MAX_DEVICE_PACKET_QUEUE {
            return None;
        }
        let mtu = self.mtu;
        self.rx.pop_front().map(|packet| {
            (
                QueueRxToken {
                    packet,
                    pool: &self.pool,
                    mtu,
                },
                QueueTxToken {
                    queue: &mut self.tx,
                    pool: &self.pool,
                },
            )
        })
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        (self.tx.len() < MAX_DEVICE_PACKET_QUEUE).then_some(QueueTxToken {
            queue: &mut self.tx,
            pool: &self.pool,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.max_transmission_unit = self.mtu;
        capabilities.max_burst_size = Some(64);
        capabilities.medium = Medium::Ip;
        capabilities
    }
}

struct QueueRxToken<'a> {
    packet: Vec<u8>,
    pool: &'a RefCell<Vec<Vec<u8>>>,
    mtu: usize,
}

impl phy::RxToken for QueueRxToken<'_> {
    fn consume<R, F>(self, operation: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let result = operation(&self.packet);
        recycle_packet_buffer(self.pool, self.packet, self.mtu);
        result
    }
}

struct QueueTxToken<'a> {
    queue: &'a mut VecDeque<Vec<u8>>,
    pool: &'a RefCell<Vec<Vec<u8>>>,
}

impl phy::TxToken for QueueTxToken<'_> {
    fn consume<R, F>(self, length: usize, operation: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut packet = self.pool.borrow_mut().pop().unwrap_or_default();
        packet.resize(length, 0);
        let result = operation(&mut packet);
        self.queue.push_back(packet);
        result
    }
}

/// Packets built for one reply; almost always a single unfragmented packet.
type TunPackets = SmallVec<[Vec<u8>; 1]>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedTcpPacket {
    flow: FlowKey,
    initial_syn: bool,
}

pub(crate) fn parse_ipv4_udp_packet(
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
    Ok(Some(TunUdpDatagram {
        flow: TunUdpFlow {
            source: SocketAddr::V4(SocketAddrV4::new(source_ip, source_port)),
            destination: SocketAddr::V4(SocketAddrV4::new(destination_ip, destination_port)),
        },
        payload: udp[8..].to_vec(),
    }))
}

#[derive(Debug, Clone, Copy)]
struct Ipv6Transport {
    next_header: u8,
    offset: usize,
    total_len: usize,
    source: Ipv6Addr,
    destination: Ipv6Addr,
}

fn parse_ipv6_transport(packet: &[u8]) -> std::result::Result<Option<Ipv6Transport>, &'static str> {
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

pub(crate) fn parse_ipv6_udp_packet(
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

fn ipv6_pseudo_header(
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

fn encode_ipv6_udp_reply(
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
    let checksum = internet_checksum(&[&pseudo, &packet[40..]]);
    packet[46..48].copy_from_slice(&if checksum == 0 { u16::MAX } else { checksum }.to_be_bytes());
    fragment_ipv6_packet_to_mtu(packet, mtu, fragment_id)
}

fn fragment_ipv6_packet_to_mtu(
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

fn encode_ipv4_udp_reply(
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
    let udp_checksum = internet_checksum(&[&pseudo_header, &packet[20..]]);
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

pub(super) fn fragment_ipv4_packet(packet: &[u8], mtu: usize) -> Result<TunPackets> {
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

fn encode_ipv4_udp_admin_prohibited(
    flow: TunUdpFlow,
    payload: &[u8],
    mtu: usize,
    ipv4_id: u16,
) -> Result<Vec<u8>> {
    let (SocketAddr::V4(source), SocketAddr::V4(destination)) = (flow.source, flow.destination)
    else {
        bail!("IPv4 ICMP error requires an IPv4 flow");
    };
    // RFC 792 ICMP errors quote the original IPv4 header plus at least the
    // first 64 payload bits. Bound the quote by the TUN MTU.
    let quote_payload_len = payload.len().min(mtu.saturating_sub(56));
    let original_length = 28 + quote_payload_len;
    let total_length = 20 + 8 + original_length;
    if total_length > mtu {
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

fn encode_ipv6_udp_admin_prohibited(
    flow: TunUdpFlow,
    payload: &[u8],
    mtu: usize,
) -> Result<Vec<u8>> {
    let (SocketAddr::V6(source), SocketAddr::V6(destination)) = (flow.source, flow.destination)
    else {
        bail!("IPv6 ICMP error requires an IPv6 flow");
    };
    let quote_payload_len = payload.len().min(mtu.saturating_sub(96));
    let quoted_len = 48 + quote_payload_len;
    let icmp_len = 8 + quoted_len;
    let packet_len = 40 + icmp_len;
    if packet_len > mtu {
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

fn parse_ipv4_icmp_packet(
    packet: &[u8],
) -> std::result::Result<Option<TunIcmpPacket>, &'static str> {
    let Some(version_and_header_length) = packet.first().copied() else {
        return Err("empty IP packet");
    };
    if version_and_header_length >> 4 != 4 || packet.len() < 20 {
        return Ok(None);
    }
    let header_len = usize::from(version_and_header_length & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if header_len < 20 || total_len < header_len + 8 || total_len > packet.len() {
        return Err("IPv4 ICMP packet length is invalid");
    }
    if packet[9] != 1 {
        return Ok(None);
    }
    let payload = &packet[header_len..total_len];
    if internet_checksum(&[payload]) != 0 {
        return Err("IPv4 ICMP checksum is invalid");
    }
    let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    if source.is_unspecified()
        || source.is_multicast()
        || source == Ipv4Addr::BROADCAST
        || destination.is_unspecified()
        || destination.is_multicast()
        || destination == Ipv4Addr::BROADCAST
    {
        return Err("ICMP endpoints must be unicast IPv4 addresses");
    }
    Ok(Some(TunIcmpPacket::Ipv4 {
        source,
        destination,
        payload: payload.to_vec(),
    }))
}

fn parse_ipv6_icmp_packet(
    packet: &[u8],
) -> std::result::Result<Option<TunIcmpPacket>, &'static str> {
    let Some(transport) = parse_ipv6_transport(packet)? else {
        return Ok(None);
    };
    if transport.next_header != 58 {
        return Ok(None);
    }
    if transport.total_len < transport.offset + 8 {
        return Err("IPv6 packet does not contain an ICMPv6 header");
    }
    if transport.source.is_unspecified()
        || transport.source.is_multicast()
        || transport.destination.is_unspecified()
        || transport.destination.is_multicast()
    {
        return Err("ICMPv6 endpoints must be unicast IPv6 addresses");
    }
    let payload = &packet[transport.offset..transport.total_len];
    let pseudo = ipv6_pseudo_header(transport.source, transport.destination, payload.len(), 58)
        .map_err(|_| "ICMPv6 message length exceeds the supported packet size")?;
    if internet_checksum(&[&pseudo, payload]) != 0 {
        return Err("ICMPv6 checksum is invalid");
    }
    Ok(Some(TunIcmpPacket::Ipv6 {
        source: transport.source,
        destination: transport.destination,
        payload: payload.to_vec(),
    }))
}

fn encode_ipv4_icmp_packet(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    payload: &[u8],
    mtu: usize,
    ipv4_id: u16,
) -> Result<TunPackets> {
    if payload.len() < 8 || internet_checksum(&[payload]) != 0 {
        bail!("cannot encode a malformed ICMP message");
    }
    let total_len = 20usize
        .checked_add(payload.len())
        .context("ICMP reply length overflow")?;
    let mut packet = vec![0u8; total_len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(
        &u16::try_from(total_len)
            .context("ICMP reply exceeds IPv4 length")?
            .to_be_bytes(),
    );
    packet[4..6].copy_from_slice(&ipv4_id.to_be_bytes());
    packet[6..8].copy_from_slice(&if total_len > mtu { 0 } else { 0x4000u16 }.to_be_bytes());
    packet[8] = 64;
    packet[9] = 1;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    packet[20..].copy_from_slice(payload);
    let checksum = internet_checksum(&[&packet[..20]]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    if total_len <= mtu {
        Ok(smallvec![packet])
    } else {
        fragment_ipv4_packet(&packet, mtu)
    }
}

fn encode_ipv6_icmp_packet(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    payload: &[u8],
    mtu: usize,
) -> Result<Vec<u8>> {
    if payload.len() < 8 {
        bail!("cannot encode a malformed ICMPv6 message");
    }
    let total_len = 40usize
        .checked_add(payload.len())
        .context("ICMPv6 reply length overflow")?;
    if total_len > mtu {
        bail!("ICMPv6 reply exceeds TUN MTU {mtu}");
    }
    let mut packet = vec![0u8; total_len];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(
        &u16::try_from(payload.len())
            .context("ICMPv6 reply exceeds IPv6 payload length")?
            .to_be_bytes(),
    );
    packet[6] = 58;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());
    packet[40..].copy_from_slice(payload);
    packet[42..44].fill(0);
    let pseudo = ipv6_pseudo_header(source, destination, payload.len(), 58)?;
    let checksum = internet_checksum(&[&pseudo, &packet[40..]]);
    packet[42..44].copy_from_slice(&checksum.to_be_bytes());
    Ok(packet)
}

fn internet_checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    for part in parts {
        let (chunks, remainder) = part.as_chunks::<2>();
        for chunk in chunks {
            sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        if let Some(byte) = remainder.first() {
            sum += u32::from(*byte) << 8;
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn valid_unicast_endpoint(ip: Ipv4Addr, port: u16) -> bool {
    port != 0 && !ip.is_unspecified() && !ip.is_multicast() && ip != Ipv4Addr::BROADCAST
}

fn valid_unicast_ip_endpoint(ip: IpAddr, port: u16) -> bool {
    match ip {
        IpAddr::V4(ip) => valid_unicast_endpoint(ip, port),
        IpAddr::V6(ip) => port != 0 && !ip.is_unspecified() && !ip.is_multicast(),
    }
}

fn parse_ipv4_tcp_packet(
    packet: &[u8],
) -> std::result::Result<Option<ParsedTcpPacket>, &'static str> {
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
    if fragment & 0x3fff != 0 || packet[9] != 6 {
        return Ok(None);
    }
    if total_length < ip_header_length + 20 {
        return Err("IPv4 total length does not contain a TCP header");
    }
    let tcp = &packet[ip_header_length..total_length];
    let tcp_header_length = usize::from(tcp[12] >> 4) * 4;
    if tcp_header_length < 20 || tcp_header_length > tcp.len() {
        return Err("TCP header length is invalid");
    }
    let source_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let destination_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let source_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let destination_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    if !valid_unicast_endpoint(source_ip, source_port)
        || !valid_unicast_endpoint(destination_ip, destination_port)
    {
        return Err("TCP flow endpoints must be unicast addresses and nonzero ports");
    }
    let flags = tcp[13];
    Ok(Some(ParsedTcpPacket {
        flow: FlowKey {
            source: SocketAddr::V4(SocketAddrV4::new(source_ip, source_port)),
            destination: SocketAddr::V4(SocketAddrV4::new(destination_ip, destination_port)),
        },
        initial_syn: flags & 0x02 != 0 && flags & 0x10 == 0,
    }))
}

fn parse_ipv6_tcp_packet(
    packet: &[u8],
) -> std::result::Result<Option<ParsedTcpPacket>, &'static str> {
    let Some(transport) = parse_ipv6_transport(packet)? else {
        return Ok(None);
    };
    if transport.next_header != 6 {
        return Ok(None);
    }
    if transport.total_len < transport.offset + 20 {
        return Err("IPv6 packet does not contain a TCP header");
    }
    let tcp = &packet[transport.offset..transport.total_len];
    let tcp_header_len = usize::from(tcp[12] >> 4) * 4;
    if tcp_header_len < 20 || tcp_header_len > tcp.len() {
        return Err("IPv6 TCP header length is invalid");
    }
    let source_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let destination_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    if !valid_unicast_ip_endpoint(IpAddr::V6(transport.source), source_port)
        || !valid_unicast_ip_endpoint(IpAddr::V6(transport.destination), destination_port)
    {
        return Err("IPv6 TCP flow endpoints must be unicast addresses and nonzero ports");
    }
    Ok(Some(ParsedTcpPacket {
        flow: FlowKey {
            source: SocketAddr::V6(SocketAddrV6::new(transport.source, source_port, 0, 0)),
            destination: SocketAddr::V6(SocketAddrV6::new(
                transport.destination,
                destination_port,
                0,
                0,
            )),
        },
        initial_syn: tcp[13] & 0x02 != 0 && tcp[13] & 0x10 == 0,
    }))
}

/// Runs one stack turn. Its cost follows the segments, due timers, and flows
/// with pending work, not the number of open flows.
fn poll_stack(shared: &Arc<SharedStack>) -> Result<(Vec<TunAcceptedConnection>, Duration)> {
    let mut state = shared.lock()?;
    let now = state.now();
    state.interface.poll_maintenance(now);
    state.poll_ingress(now);
    state.expire_timers(now);
    let accepted = state.poll_egress(shared, now);
    Ok((accepted, state.poll_delay(now)))
}

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench {
    use super::*;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub mod driver;

    /// Encodes one UDP reply for `payload` and returns the bytes produced.
    pub fn encode_udp_reply(payload: &[u8], ipv6: bool) -> usize {
        let flow = if ipv6 {
            TunUdpFlow {
                source: "[fd00::2]:40000".parse().expect("benchmark source"),
                destination: "[2001:db8::1]:443".parse().expect("benchmark destination"),
            }
        } else {
            TunUdpFlow {
                source: "192.0.2.10:40000".parse().expect("benchmark source"),
                destination: "198.51.100.1:443".parse().expect("benchmark destination"),
            }
        };
        let packets = if ipv6 {
            encode_ipv6_udp_reply(flow, payload, 1500, 7)
        } else {
            encode_ipv4_udp_reply(flow, payload, 1500, 7)
        }
        .expect("encode benchmark UDP reply");
        packets.iter().map(Vec::len).sum()
    }

    pub struct TunTransitionFixture {
        shared: Arc<SharedStack>,
    }

    impl TunTransitionFixture {
        pub fn new(flow_count: usize) -> Self {
            assert!(flow_count <= 10_000);
            let shared = Arc::new(
                SharedStack::new(&TunDeviceConfig::default())
                    .expect("build TUN transition benchmark stack"),
            );
            let semaphore = Arc::new(Semaphore::new(flow_count));
            {
                let mut state = shared.lock().expect("lock TUN transition benchmark stack");
                for id in 0..flow_count {
                    let flow = FlowKey {
                        source: SocketAddr::V4(SocketAddrV4::new(
                            Ipv4Addr::new(192, 0, 2, 10),
                            40_000 + id as u16,
                        )),
                        destination: SocketAddr::V4(SocketAddrV4::new(
                            Ipv4Addr::new(198, 18, 0, 2),
                            10_000 + id as u16,
                        )),
                    };
                    let permit = Arc::clone(&semaphore)
                        .try_acquire_owned()
                        .expect("benchmark connection permit");
                    state
                        .add_listener(flow, permit)
                        .expect("add benchmark TUN flow");
                    state
                        .flows
                        .get_mut(&flow)
                        .expect("benchmark flow was inserted")
                        .accepted = true;
                }
            }
            Self { shared }
        }

        /// Runs one stack turn while every flow is idle; its cost must not
        /// grow with the flow count.
        pub fn scan(&self) -> usize {
            poll_stack(&self.shared)
                .expect("poll TUN transition benchmark stack")
                .0
                .len()
        }
    }

    /// A client smoltcp stack wired to the TUN stack through the same frame
    /// ingress and egress path the driver uses, so bulk transfers measure the
    /// per-packet cost without a kernel device.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub struct TunTcpLoopback {
        ip_rewrite: IpRewriteRules,
        metrics: Arc<RuntimeMetrics>,
        shared: Arc<SharedStack>,
        semaphore: Arc<Semaphore>,
        udp_tx: mpsc::Sender<TunUdpDatagram>,
        _udp_rx: mpsc::Receiver<TunUdpDatagram>,
        icmp_tx: mpsc::Sender<TunIcmpPacket>,
        _icmp_rx: mpsc::Receiver<TunIcmpPacket>,
        ipv4_fragments: Ipv4FragmentReassembler,
        ipv6_fragments: Ipv6FragmentReassembler,
        framing: TunPacketFraming,
        read_buffer: Vec<u8>,
        client: Interface,
        client_device: ClientDevice,
        client_sockets: SocketSet<'static>,
        client_handle: SocketHandle,
        client_started: Instant,
        server: Option<TunAcceptedConnection>,
        payload: Vec<u8>,
        sink: Vec<u8>,
        /// Latency added to each packet in both directions.
        one_way_delay: Duration,
        /// Client packets in flight to the TUN stack, with their arrival time.
        uplink: VecDeque<(Instant, Vec<u8>)>,
        /// TUN stack packets in flight to the client, with their arrival time.
        downlink: VecDeque<(Instant, Vec<u8>)>,
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    use crate::runtime::capture::tun::TunPacketFraming;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    use std::{cell::RefCell, rc::Rc};

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    type BufferPool = Rc<RefCell<Vec<Vec<u8>>>>;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn pooled(pool: &BufferPool, len: usize) -> Vec<u8> {
        let mut buffer = pool.borrow_mut().pop().unwrap_or_default();
        buffer.clear();
        buffer.resize(len, 0);
        buffer
    }

    /// The harness side reuses its buffers so only the TUN stack allocates.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    struct ClientDevice {
        mtu: usize,
        rx: VecDeque<Vec<u8>>,
        tx: VecDeque<Vec<u8>>,
        pool: BufferPool,
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    struct ClientRxToken {
        packet: Vec<u8>,
        pool: BufferPool,
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    impl phy::RxToken for ClientRxToken {
        fn consume<R, F>(self, operation: F) -> R
        where
            F: FnOnce(&[u8]) -> R,
        {
            let result = operation(&self.packet);
            self.pool.borrow_mut().push(self.packet);
            result
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    struct ClientTxToken<'a> {
        queue: &'a mut VecDeque<Vec<u8>>,
        pool: BufferPool,
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    impl phy::TxToken for ClientTxToken<'_> {
        fn consume<R, F>(self, length: usize, operation: F) -> R
        where
            F: FnOnce(&mut [u8]) -> R,
        {
            let mut packet = pooled(&self.pool, length);
            let result = operation(&mut packet);
            self.queue.push_back(packet);
            result
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    impl phy::Device for ClientDevice {
        type RxToken<'a> = ClientRxToken;
        type TxToken<'a> = ClientTxToken<'a>;

        fn receive(
            &mut self,
            _timestamp: SmolInstant,
        ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
            let packet = self.rx.pop_front()?;
            Some((
                ClientRxToken {
                    packet,
                    pool: Rc::clone(&self.pool),
                },
                ClientTxToken {
                    queue: &mut self.tx,
                    pool: Rc::clone(&self.pool),
                },
            ))
        }

        fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
            Some(ClientTxToken {
                queue: &mut self.tx,
                pool: Rc::clone(&self.pool),
            })
        }

        fn capabilities(&self) -> DeviceCapabilities {
            let mut capabilities = DeviceCapabilities::default();
            capabilities.max_transmission_unit = self.mtu;
            capabilities.medium = Medium::Ip;
            capabilities
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    impl TunTcpLoopback {
        pub fn new() -> Self {
            Self::with_one_way_delay(Duration::ZERO)
        }

        /// A loopback whose packets take `delay` to cross in each direction,
        /// as for a gateway client on a high-latency link.
        pub fn with_one_way_delay(delay: Duration) -> Self {
            let config = TunDeviceConfig::default();
            let mtu = config.mtu as usize;
            #[cfg(target_os = "macos")]
            let framing = TunPacketFraming::Utun;
            #[cfg(not(target_os = "macos"))]
            let framing = TunPacketFraming::RawIp;
            let shared = Arc::new(SharedStack::new(&config).expect("build TUN loopback stack"));
            let (udp_tx, udp_rx) = mpsc::channel(1);
            let (icmp_tx, icmp_rx) = mpsc::channel(1);

            let mut client_device = ClientDevice {
                mtu,
                rx: VecDeque::new(),
                tx: VecDeque::new(),
                pool: Rc::default(),
            };
            let mut client = Interface::new(
                InterfaceConfig::new(HardwareAddress::Ip),
                &mut client_device,
                SmolInstant::ZERO,
            );
            client.update_ip_addrs(|addresses| {
                addresses
                    .push(IpCidr::new(IpAddress::v4(192, 0, 2, 10), 24))
                    .expect("client address fits");
            });
            client
                .routes_mut()
                .add_default_ipv4_route(Ipv4Addr::new(192, 0, 2, 1))
                .expect("client default route");
            let buffer = || tcp::SocketBuffer::new(vec![0; 1024 * 1024]);
            let mut socket = tcp::Socket::new(buffer(), buffer());
            socket.set_nagle_enabled(false);
            socket
                .connect(
                    client.context(),
                    (IpAddress::v4(198, 18, 0, 2), 443),
                    40_000,
                )
                .expect("client connect");
            let mut client_sockets = SocketSet::new(Vec::new());
            let client_handle = client_sockets.add(socket);

            let mut fixture = Self {
                ip_rewrite: IpRewriteRules::default(),
                metrics: RuntimeMetrics::new(),
                shared,
                semaphore: Arc::new(Semaphore::new(1)),
                udp_tx,
                _udp_rx: udp_rx,
                icmp_tx,
                _icmp_rx: icmp_rx,
                ipv4_fragments: Ipv4FragmentReassembler::default(),
                ipv6_fragments: Ipv6FragmentReassembler::default(),
                framing,
                read_buffer: vec![0; framing.read_buffer_len(mtu)],
                client,
                client_device,
                client_sockets,
                client_handle,
                client_started: Instant::now(),
                server: None,
                payload: vec![0xA5; 64 * 1024],
                sink: vec![0; 64 * 1024],
                one_way_delay: delay,
                uplink: VecDeque::new(),
                downlink: VecDeque::new(),
            };
            let deadline = Instant::now() + Duration::from_secs(5);
            while fixture.server.is_none() {
                assert!(Instant::now() < deadline, "TUN loopback handshake stalled");
                fixture.pump();
            }
            fixture
        }

        /// Client to TUN stack: the upload direction.
        pub fn upload(&mut self, bytes: usize) -> usize {
            let (mut sent, mut received) = (0, 0);
            let mut progress = Instant::now();
            while received < bytes {
                let socket = self
                    .client_sockets
                    .get_mut::<tcp::Socket<'_>>(self.client_handle);
                if sent < bytes && socket.can_send() {
                    let end = (bytes - sent).min(self.payload.len());
                    sent += socket
                        .send_slice(&self.payload[..end])
                        .expect("client send");
                }
                self.pump();
                let flow = self.server_flow();
                let mut state = self.shared.lock().expect("lock TUN loopback stack");
                let StackState { flows, ready, .. } = &mut *state;
                let record = flows.get_mut(&flow).expect("server flow is open");
                let socket = record.socket_mut();
                let mut read_any = false;
                while socket.can_recv() {
                    let read = socket.recv_slice(&mut self.sink).expect("server receive");
                    if read == 0 {
                        break;
                    }
                    received += read;
                    read_any = true;
                    progress = Instant::now();
                }
                if read_any {
                    // As a stream read does, advertise the freed window.
                    record.schedule(flow, ready);
                }
                drop(state);
                assert!(
                    progress.elapsed() < Duration::from_secs(2),
                    "TUN loopback upload stalled"
                );
            }
            received
        }

        /// TUN stack to client: the download direction.
        pub fn download(&mut self, bytes: usize) -> usize {
            let (mut sent, mut received) = (0, 0);
            let mut progress = Instant::now();
            while received < bytes {
                if sent < bytes {
                    let flow = self.server_flow();
                    let mut state = self.shared.lock().expect("lock TUN loopback stack");
                    let StackState { flows, ready, .. } = &mut *state;
                    let record = flows.get_mut(&flow).expect("server flow is open");
                    let socket = record.socket_mut();
                    if socket.can_send() {
                        let end = (bytes - sent).min(self.payload.len());
                        sent += socket
                            .send_slice(&self.payload[..end])
                            .expect("server send");
                        record.schedule(flow, ready);
                    }
                }
                self.pump();
                let socket = self
                    .client_sockets
                    .get_mut::<tcp::Socket<'_>>(self.client_handle);
                while socket.can_recv() {
                    let read = socket.recv_slice(&mut self.sink).expect("client receive");
                    if read == 0 {
                        break;
                    }
                    received += read;
                    progress = Instant::now();
                }
                assert!(
                    progress.elapsed() < Duration::from_secs(2),
                    "TUN loopback download stalled"
                );
            }
            received
        }

        fn server_flow(&self) -> FlowKey {
            self.server.as_ref().expect("server accepted").stream.flow
        }

        fn client_now(&self) -> SmolInstant {
            SmolInstant::from_millis(self.client_started.elapsed().as_millis() as i64)
        }

        fn pump(&mut self) {
            let now = self.client_now();
            self.client
                .poll(now, &mut self.client_device, &mut self.client_sockets);
            let arrival = Instant::now() + self.one_way_delay;
            self.uplink.extend(
                self.client_device
                    .tx
                    .drain(..)
                    .map(|packet| (arrival, packet)),
            );
            while self
                .uplink
                .front()
                .is_some_and(|(arrival, _)| *arrival <= Instant::now())
            {
                let (_, packet) = self.uplink.pop_front().expect("due packet");
                // Model the kernel: the packet lands in the driver's reused read buffer.
                let (header, header_len) = self.framing.header(&packet).expect("frame header");
                let len = header_len + packet.len();
                self.read_buffer[..header_len].copy_from_slice(&header[..header_len]);
                self.read_buffer[header_len..len].copy_from_slice(&packet);
                self.client_device.pool.borrow_mut().push(packet);
                let buffer = self
                    .shared
                    .lock()
                    .expect("lock TUN loopback stack")
                    .device
                    .take_buffer();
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
                    mtu: self.read_buffer.len(),
                }
                .enqueue_frame(self.framing, &self.read_buffer[..len], buffer)
                .expect("TUN ingress");
            }
            let (accepted, _) = poll_stack(&self.shared).expect("poll TUN stack");
            if let Some(connection) = accepted.into_iter().next() {
                self.server = Some(connection);
            }
            let mut state = self.shared.lock().expect("lock TUN loopback stack");
            let arrival = Instant::now() + self.one_way_delay;
            while let Some(packet) = state.device.tx.pop_front() {
                // Model the kernel: it gathers the header and packet and copies them out.
                self.framing.header(&packet).expect("TUN egress frame");
                let mut buffer = pooled(&self.client_device.pool, packet.len());
                buffer.copy_from_slice(&packet);
                self.downlink.push_back((arrival, buffer));
                state.device.recycle(packet);
            }
            drop(state);
            while self
                .downlink
                .front()
                .is_some_and(|(arrival, _)| *arrival <= Instant::now())
            {
                let (_, packet) = self.downlink.pop_front().expect("due packet");
                self.client_device.rx.push_back(packet);
            }
            let now = self.client_now();
            self.client
                .poll(now, &mut self.client_device, &mut self.client_sockets);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    impl Default for TunTcpLoopback {
        fn default() -> Self {
            Self::new()
        }
    }
}

struct TunPacketIngress<'a> {
    ip_rewrite: &'a IpRewriteRules,
    metrics: &'a RuntimeMetrics,
    mtu: usize,
    shared: &'a Arc<SharedStack>,
    semaphore: &'a Arc<Semaphore>,
    udp_tx: &'a mpsc::Sender<TunUdpDatagram>,
    icmp_tx: &'a mpsc::Sender<TunIcmpPacket>,
    ipv4_fragments: &'a mut Ipv4FragmentReassembler,
    ipv6_fragments: &'a mut Ipv6FragmentReassembler,
    accepting: bool,
}

impl TunPacketIngress<'_> {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn enqueue_frame(
        self,
        framing: crate::runtime::capture::tun::TunPacketFraming,
        frame: &[u8],
        mut buffer: Vec<u8>,
    ) -> Result<()> {
        let packet = framing.decode(frame).context("decode TUN packet frame")?;
        buffer.clear();
        buffer.extend_from_slice(packet);
        self.enqueue(buffer)
    }

    fn enqueue(self, mut packet: Vec<u8>) -> Result<()> {
        let Self {
            shared,
            semaphore,
            udp_tx,
            icmp_tx,
            ipv4_fragments,
            ipv6_fragments,
            accepting,
            ip_rewrite,
            metrics,
            mtu,
        } = self;
        match super::ip_rewrite::apply(&mut packet, ip_rewrite, mtu) {
            Ok(Some(action)) => {
                metrics.record_ip_rewrite(action);
                let mut state = shared.lock()?;
                if packet.is_empty() {
                    state.device.recycle(packet);
                } else if state.device.tx.len() < MAX_DEVICE_PACKET_QUEUE {
                    state.device.tx.push_back(packet);
                } else {
                    metrics.record_ip_rewrite_response_drop();
                    state.device.recycle(packet);
                }
                return Ok(());
            }
            Ok(None) => {}
            Err(reason) => {
                tracing::debug!(reason, "dropping malformed TUN IP rewrite packet");
                shared.lock()?.device.recycle(packet);
                return Ok(());
            }
        }
        let packet = if packet.first().is_some_and(|byte| byte >> 4 == 4) {
            match ipv4_fragments.push(packet, Instant::now()) {
                Ok(Some(packet)) => packet,
                Ok(None) => return Ok(()),
                Err(reason) => {
                    tracing::debug!(reason, "dropping malformed TUN IPv4 fragment");
                    return Ok(());
                }
            }
        } else if packet.first().is_some_and(|byte| byte >> 4 == 6) {
            match ipv6_fragments.push(packet, Instant::now()) {
                Ok(Some(packet)) => packet,
                Ok(None) => return Ok(()),
                Err(reason) => {
                    tracing::debug!(reason, "dropping malformed TUN IPv6 fragment");
                    return Ok(());
                }
            }
        } else {
            packet
        };
        #[cfg(target_os = "macos")]
        if metrics.peer_host.reply(&packet, Instant::now()) {
            shared.lock()?.device.recycle(packet);
            return Ok(());
        }
        let parsed_icmp = if packet.first().is_some_and(|byte| byte >> 4 == 6) {
            parse_ipv6_icmp_packet(&packet)
        } else {
            parse_ipv4_icmp_packet(&packet)
        };
        match parsed_icmp {
            Ok(Some(icmp)) => {
                if accepting {
                    match icmp_tx.try_send(icmp) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(packet)) => {
                            tracing::debug!(source = %packet.source(), destination = %packet.destination(), "dropping TUN ICMP packet because the bounded ingress queue is full");
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            tracing::debug!(
                                "dropping TUN ICMP packet because the forwarder stopped"
                            );
                        }
                    }
                }
                return Ok(());
            }
            Ok(None) => {}
            Err(reason) => {
                tracing::debug!(reason, "dropping malformed TUN ICMP packet");
                return Ok(());
            }
        }
        let parsed_udp = if packet.first().is_some_and(|byte| byte >> 4 == 6) {
            parse_ipv6_udp_packet(&packet)
        } else {
            parse_ipv4_udp_packet(&packet)
        };
        match parsed_udp {
            Ok(Some(datagram)) => {
                if accepting {
                    match udp_tx.try_send(datagram) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(datagram)) => {
                            tracing::debug!(
                                source = %datagram.flow.source,
                                destination = %datagram.flow.destination,
                                "dropping TUN UDP datagram because the bounded ingress queue is full"
                            );
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            tracing::debug!("dropping TUN UDP datagram because the relay stopped");
                        }
                    }
                }
                return Ok(());
            }
            Ok(None) => {}
            Err(reason) => {
                tracing::debug!(reason, "dropping malformed TUN UDP packet");
                return Ok(());
            }
        }
        let parsed_tcp = if packet.first().is_some_and(|byte| byte >> 4 == 6) {
            parse_ipv6_tcp_packet(&packet)
        } else {
            parse_ipv4_tcp_packet(&packet)
        };
        let parsed = match parsed_tcp {
            Ok(Some(parsed)) => parsed,
            Ok(None) => return Ok(()),
            Err(reason) => {
                tracing::debug!(reason, "dropping malformed TUN packet");
                return Ok(());
            }
        };
        let mut state = shared.lock()?;
        if parsed.initial_syn && !state.flows.contains_key(&parsed.flow) {
            if !accepting {
                return Ok(());
            }
            let permit = match Arc::clone(semaphore).try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    tracing::warn!(
                        source = %parsed.flow.source,
                        destination = %parsed.flow.destination,
                        "connection limit reached, dropping TUN TCP SYN"
                    );
                    return Ok(());
                }
            };
            if let Err(error) = state.add_listener(parsed.flow, permit) {
                tracing::debug!(
                    source = %parsed.flow.source,
                    destination = %parsed.flow.destination,
                    error = %error,
                    "dropping unaddressable TUN TCP SYN"
                );
                return Ok(());
            }
        }
        if state.ingress.len() < MAX_DEVICE_PACKET_QUEUE {
            state.ingress.push_back((parsed.flow, packet));
        }
        Ok(())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
const TUN_IO_MAX_RETRIES: u32 = 16;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
const TUN_IO_RETRY_MAX_DELAY: Duration = Duration::from_millis(250);

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[derive(Default)]
struct TunIoRetry {
    consecutive_failures: u32,
    retry_at: Option<tokio::time::Instant>,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl TunIoRetry {
    fn ready(&mut self, now: tokio::time::Instant) -> bool {
        if self.retry_at.is_some_and(|retry_at| retry_at <= now) {
            self.retry_at = None;
        }
        self.retry_at.is_none()
    }

    fn retry_at(&self) -> Option<tokio::time::Instant> {
        self.retry_at
    }

    fn defer(&mut self, error: &io::Error) -> Option<(u32, Duration)> {
        if !is_transient_tun_io_error(error) || self.consecutive_failures >= TUN_IO_MAX_RETRIES {
            return None;
        }
        let shift = self.consecutive_failures.min(7);
        let delay = Duration::from_millis(2_u64 << shift).min(TUN_IO_RETRY_MAX_DELAY);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.retry_at = Some(tokio::time::Instant::now() + delay);
        Some((self.consecutive_failures, delay))
    }

    fn reset(&mut self) {
        self.consecutive_failures = 0;
        self.retry_at = None;
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn is_transient_tun_io_error(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::Interrupted
        || matches!(
            error.raw_os_error(),
            Some(libc::EINTR) | Some(libc::ENOBUFS) | Some(libc::ENOMEM) | Some(libc::EIO)
        )
}

#[cfg(windows)]
fn is_transient_tun_io_error(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::Interrupted
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn packet_bridge_backpressure(framing: TunPacketFraming, error: &io::Error) -> bool {
    cfg!(target_os = "macos")
        && framing == TunPacketFraming::RawIp
        && error.raw_os_error() == Some(libc::ENOBUFS)
}

/// A full pipe reports `WouldBlock` and waits for writability instead.
#[cfg(windows)]
fn packet_bridge_backpressure(_framing: TunPacketFraming, _error: &io::Error) -> bool {
    false
}

/// The Windows packet pipe exposes the readiness-guard shape of `AsyncFd`, so
/// one driver loop serves every platform.
#[cfg(windows)]
mod pipe_queue {
    use crate::runtime::TunDevice;
    use std::io;

    pub(super) struct PipeQueue(pub(super) TunDevice);

    pub(super) struct PipeReady<'a>(&'a TunDevice);

    pub(super) struct PipeInner<'a>(&'a TunDevice);

    impl PipeInner<'_> {
        pub(super) fn get_ref(&self) -> &TunDevice {
            self.0
        }
    }

    impl PipeQueue {
        pub(super) async fn readable(&self) -> io::Result<PipeReady<'_>> {
            self.0.packet_pipe().readable().await?;
            Ok(PipeReady(&self.0))
        }

        pub(super) async fn writable(&self) -> io::Result<PipeReady<'_>> {
            self.0.packet_pipe().writable().await?;
            Ok(PipeReady(&self.0))
        }
    }

    impl PipeReady<'_> {
        /// `Err` means the pipe would block; Tokio already cleared readiness.
        pub(super) fn try_io<R>(
            &mut self,
            operation: impl FnOnce(&PipeInner<'_>) -> io::Result<R>,
        ) -> Result<io::Result<R>, ()> {
            match operation(&PipeInner(self.0)) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => Err(()),
                result => Ok(result),
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
async fn run_tun_driver(
    device: TunDevice,
    shared: Arc<SharedStack>,
    semaphore: Arc<Semaphore>,
    load_policy: impl Fn() -> TunIngressPolicy,
    channels: DriverChannels,
    config: TunDriverConfig,
) -> Result<()> {
    let TunDriverConfig { mtu, metrics } = config;

    let interface_name = device.name().to_string();
    let platform = device.platform_name();
    let framing = device.packet_framing();
    // SAFETY: the device owns its file, which is never replaced, so its
    // descriptor stays open and unchanged while the `AsyncFd` holds it.
    #[cfg(unix)]
    let device = unsafe { tokio::io::unix::AsyncFd::register(device) }
        .with_context(|| format!("register {platform} TUN queue with Tokio"))?;
    #[cfg(windows)]
    let device = pipe_queue::PipeQueue(device);
    let DriverChannels {
        accepted: accepted_tx,
        udp_incoming: udp_tx,
        mut udp_outbound,
        icmp_incoming: icmp_tx,
        mut commands,
    } = channels;
    let mut read_buffer = vec![0; framing.read_buffer_len(mtu)];
    // Ingress copies into, and egress returns, buffers from the device pool.
    let mut ingress_buffer = Vec::new();
    let mut written_buffer = None;
    let mut accepting = true;
    let mut udp_outbound_open = true;
    let mut pending_udp_outbound = None;
    let mut pending_fifo_outbound = None;
    let mut egress_scheduler = TunEgressScheduler::default();
    let mut ipv4_fragments = Ipv4FragmentReassembler::default();
    let mut ipv6_fragments = Ipv6FragmentReassembler::default();
    let mut read_retry = TunIoRetry::default();
    let mut write_retry = TunIoRetry::default();
    let mut bridge_dropped = 0_u64;
    let mut last_drop_log = Instant::now();
    let driver_sleep = tokio::time::sleep(MAX_DRIVER_SLEEP);
    tokio::pin!(driver_sleep);
    tracing::info!(interface = %interface_name, platform, "TUN forwarding started");
    loop {
        // Queue readiness never draws on Tokio's coop budget, so without this
        // a queue that stays ready would keep the driver running and starve
        // the relay tasks it wakes.
        tokio::task::consume_budget().await;
        let now = Instant::now();
        ipv4_fragments.prune_expired(now);
        ipv6_fragments.prune_expired(now);
        let (accepted, delay) = poll_stack(&shared)?;
        for connection in accepted {
            if accepting {
                if accepted_tx.send(connection).is_err() {
                    return Ok(());
                }
            } else {
                drop(connection);
            }
        }
        let udp_priority = load_policy().udp_priority;
        if udp_priority && pending_udp_outbound.is_none() && udp_outbound_open {
            match udp_outbound.try_recv() {
                Ok(packet) => pending_udp_outbound = Some(packet),
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => udp_outbound_open = false,
            }
        }
        let (can_read, can_enqueue_udp_reply) = {
            let mut state = shared.lock()?;
            if let Some(buffer) = written_buffer.take() {
                state.device.recycle(buffer);
            }
            if ingress_buffer.capacity() == 0 {
                ingress_buffer = state.device.take_buffer();
            }
            if !udp_priority
                && pending_udp_outbound.is_some()
                && state.device.tx.len() < MAX_DEVICE_PACKET_QUEUE
            {
                state
                    .device
                    .tx
                    .push_back(pending_udp_outbound.take().expect("pending packet checked"));
            }
            if pending_fifo_outbound.is_none() {
                pending_fifo_outbound = state.device.tx.pop_front();
            }
            (
                state.ingress.len() < MAX_DEVICE_PACKET_QUEUE,
                state.device.tx.len() < MAX_DEVICE_PACKET_QUEUE,
            )
        };
        let egress_class = egress_scheduler.select(
            pending_udp_outbound.is_some(),
            pending_fifo_outbound.is_some(),
            udp_priority,
        );
        let outbound = match egress_class {
            Some(TunEgressClass::Udp) => pending_udp_outbound.as_ref(),
            Some(TunEgressClass::Tcp) => pending_fifo_outbound.as_ref(),
            None => None,
        };
        let now = tokio::time::Instant::now();
        let read_ready = read_retry.ready(now);
        let write_ready = write_retry.ready(now);
        let mut wake_at = now + delay;
        if let Some(retry_at) = read_retry.retry_at() {
            wake_at = wake_at.min(retry_at);
        }
        if let Some(retry_at) = write_retry.retry_at() {
            wake_at = wake_at.min(retry_at);
        }
        driver_sleep.as_mut().reset(wake_at);

        tokio::select! {
            biased;
            command = commands.recv() => {
                match command {
                    Some(DriverCommand::StopAccepting(acknowledge)) => {
                        accepting = false;
                        shared.lock()?.abort_unaccepted();
                        shared.notify.notify_one();
                        let _ = acknowledge.send(());
                    }
                    Some(DriverCommand::Shutdown) | None => break,
                }
            }
            readiness = device.writable(), if outbound.is_some() && write_ready => {
                let mut readiness = readiness.with_context(|| format!("wait to write {platform} TUN packet"))?;
                let mut class = egress_class.expect("writable branch requires a packet class");
                // Like reads, queued packets are written as a batch; the stack
                // runs again once the batch ends.
                for index in 0..TUN_WRITE_BATCH {
                    if index > 0 {
                        tokio::task::consume_budget().await;
                        {
                            let mut state = shared.lock()?;
                            if let Some(buffer) = written_buffer.take() {
                                state.device.recycle(buffer);
                            }
                            if pending_fifo_outbound.is_none() {
                                pending_fifo_outbound = state.device.tx.pop_front();
                            }
                        }
                        if udp_priority && pending_udp_outbound.is_none() && udp_outbound_open {
                            pending_udp_outbound = udp_outbound.try_recv().ok();
                        }
                        match egress_scheduler.select(
                            pending_udp_outbound.is_some(),
                            pending_fifo_outbound.is_some(),
                            udp_priority,
                        ) {
                            Some(next) => class = next,
                            None => break,
                        }
                    }
                    let packet = match class {
                        TunEgressClass::Tcp => pending_fifo_outbound.as_ref(),
                        TunEgressClass::Udp => pending_udp_outbound.as_ref(),
                    }
                    .expect("selected egress class has a packet");
                    match readiness.try_io(|inner| inner.get_ref().write_packet(framing, packet)) {
                        Ok(Ok(())) => {
                            written_buffer = match class {
                                TunEgressClass::Tcp => pending_fifo_outbound.take(),
                                TunEgressClass::Udp => pending_udp_outbound.take(),
                            };
                            egress_scheduler.record_sent(class);
                            write_retry.reset();
                        }
                        Ok(Err(error)) if packet_bridge_backpressure(framing, &error) => {
                            written_buffer = match class {
                                TunEgressClass::Tcp => pending_fifo_outbound.take(),
                                TunEgressClass::Udp => pending_udp_outbound.take(),
                            };
                            egress_scheduler.record_sent(class);
                            write_retry.reset();
                            bridge_dropped = bridge_dropped.saturating_add(1);
                            if bridge_dropped == 1 || last_drop_log.elapsed() >= Duration::from_secs(1) {
                                tracing::warn!(dropped = bridge_dropped, "packet bridge egress dropped under backpressure");
                                last_drop_log = Instant::now();
                            }
                        }
                        Ok(Err(error)) => {
                            let Some((attempt, retry_delay)) = write_retry.defer(&error) else {
                                return Err(error).with_context(|| format!("write {platform} TUN packet"));
                            };
                            tracing::warn!(
                                interface = %interface_name,
                                platform,
                                %error,
                                attempt,
                                retry_delay_ms = retry_delay.as_millis(),
                                "transient TUN write error; retrying"
                            );
                            break;
                        }
                        Err(_) => break,
                    }
                }
            }
            packet = udp_outbound.recv(), if udp_outbound_open && pending_udp_outbound.is_none() && (udp_priority || can_enqueue_udp_reply) => {
                match packet {
                    Some(packet) if udp_priority => pending_udp_outbound = Some(packet),
                    Some(packet) => shared.lock()?.device.tx.push_back(packet),
                    None => udp_outbound_open = false,
                }
            }
            readiness = device.readable(), if can_read && read_ready => {
                let mut readiness = readiness.with_context(|| format!("wait for {platform} TUN packet"))?;
                let policy = load_policy();
                // One stack turn per batch instead of per packet. Each extra
                // frame still draws on the coop budget.
                for frame in 0..TUN_READ_BATCH {
                    if frame > 0 {
                        tokio::task::consume_budget().await;
                        let state = shared.lock()?;
                        if state.ingress.len() >= MAX_DEVICE_PACKET_QUEUE {
                            break;
                        }
                        ingress_buffer = state.device.take_buffer();
                    }
                    match readiness.try_io(|inner| inner.get_ref().read_frame(&mut read_buffer)) {
                        Ok(Ok(0)) => bail!("{platform} TUN queue returned an empty read"),
                        Ok(Ok(read)) => {
                            TunPacketIngress {
                                ip_rewrite: &policy.ip_rewrite,
                                metrics: &metrics,
                                mtu,
                                shared: &shared,
                                semaphore: &semaphore,
                                udp_tx: &udp_tx,
                                icmp_tx: &icmp_tx,
                                ipv4_fragments: &mut ipv4_fragments,
                                ipv6_fragments: &mut ipv6_fragments,
                                accepting,
                            }
                            .enqueue_frame(framing, &read_buffer[..read], std::mem::take(&mut ingress_buffer))?;
                            read_retry.reset();
                        }
                        Ok(Err(error)) => {
                            let Some((attempt, retry_delay)) = read_retry.defer(&error) else {
                                return Err(error).with_context(|| format!("read {platform} TUN packet"));
                            };
                            tracing::warn!(
                                interface = %interface_name,
                                platform,
                                %error,
                                attempt,
                                retry_delay_ms = retry_delay.as_millis(),
                                "transient TUN read error; retrying"
                            );
                            break;
                        }
                        Err(_) => break,
                    }
                }
            }
            _ = shared.notify.notified() => {}
            _ = &mut driver_sleep => {}
        }
    }
    tracing::info!(interface = %interface_name, platform, "TUN forwarding stopped");
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use smoltcp::wire::TcpControl;

    #[cfg(target_os = "macos")]
    #[test]
    fn peer_host_replies_are_reassembled_and_intercepted_before_udp_flow_creation() {
        let peer: std::net::IpAddr = "192.0.2.2".parse().unwrap();
        let tunnel: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let host: std::net::IpAddr = "198.51.100.1".parse().unwrap();
        let metrics = RuntimeMetrics::new();
        let (host_sink, mut injected) = TunPacketSink::for_test(1500);
        let _registration = metrics.peer_host.register("mock-tun".into(), host_sink);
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
        assert!(metrics.peer_host.forward_with_host_for_test(
            &request,
            &[tunnel],
            &replies,
            Some(host)
        ));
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

    fn tcp_packet(flags: u8) -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        let packet_length = packet.len() as u16;
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&packet_length.to_be_bytes());
        packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[192, 0, 2, 10]);
        packet[16..20].copy_from_slice(&[198, 18, 0, 2]);
        packet[20..22].copy_from_slice(&41_000u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443u16.to_be_bytes());
        packet[32] = 5 << 4;
        packet[33] = flags;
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

    fn ip_rewrite_rules(declarations: &str) -> IpRewriteRules {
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
            let action = super::super::ip_rewrite::apply(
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
            super::super::ip_rewrite::apply(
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
        super::super::ip_rewrite::apply(&mut syn_ack, &ip_rewrite_rules("::/0 = reject"), 1500)
            .unwrap();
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
            super::super::ip_rewrite::apply(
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
        super::super::ip_rewrite::apply(&mut packet, &ip_rewrite_rules("::/0 = reject"), 1500)
            .unwrap();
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
                super::super::ip_rewrite::apply(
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
        super::super::ip_rewrite::apply(&mut first, &ip_rewrite_rules("::/0 = reject"), 1500)
            .unwrap();
        assert_eq!(&first[40..42], &[1, 1]);
    }

    #[test]
    fn ip_rewrite_unmatched_packets_are_unchanged_and_first_match_wins() {
        let original = udp_packet(b"order");
        let mut packet = original.clone();
        let rules =
            ip_rewrite_rules("203.0.113.0/24 = reject\n198.18.0.2 = drop\n0.0.0.0/0 = reflect");
        assert_eq!(
            super::super::ip_rewrite::apply(&mut packet, &rules, 1500).unwrap(),
            Some(crate::profile::IpRewriteAction::Drop)
        );
        assert!(packet.is_empty());
        let mut packet = original.clone();
        assert_eq!(
            super::super::ip_rewrite::apply(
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
        super::super::ip_rewrite::apply(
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
        super::super::ip_rewrite::apply(
            &mut rejected,
            &ip_rewrite_rules("0.0.0.0/0 = reject"),
            1500,
        )
        .unwrap();
        assert!(rejected.is_empty());

        let base = ipv6_udp_packet(b"extension");
        let mut extended = vec![0; base.len() + 8];
        extended[..40].copy_from_slice(&base[..40]);
        extended[4..6].copy_from_slice(&((base.len() - 32) as u16).to_be_bytes());
        extended[6] = 60;
        extended[40] = 17;
        extended[48..].copy_from_slice(&base[40..]);
        let quote = extended.clone();
        super::super::ip_rewrite::apply(&mut extended, &ip_rewrite_rules("::/0 = reject"), 1500)
            .unwrap();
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
            Arc::clone(&shared),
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

    fn udp_packet(payload: &[u8]) -> Vec<u8> {
        let total_length = 28 + payload.len();
        let mut packet = vec![0u8; total_length];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total_length as u16).to_be_bytes());
        packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[192, 0, 2, 10]);
        packet[16..20].copy_from_slice(&[198, 18, 0, 2]);
        packet[20..22].copy_from_slice(&41_000u16.to_be_bytes());
        packet[22..24].copy_from_slice(&53u16.to_be_bytes());
        packet[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet[28..].copy_from_slice(payload);
        packet
    }

    fn ipv6_udp_packet(payload: &[u8]) -> Vec<u8> {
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
        packet[46..48].copy_from_slice(&checksum.to_be_bytes());
        packet
    }

    fn ipv6_tcp_packet(flags: u8) -> Vec<u8> {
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
        packet
    }

    fn fragment_ipv6_packet(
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
            let flags_and_offset =
                u16::try_from(offset / 8).unwrap() << 3 | u16::from(more_fragments);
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

    fn icmp_echo_packet(payload: &[u8]) -> Vec<u8> {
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

    fn icmpv6_echo_packet(payload: &[u8]) -> Vec<u8> {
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
        let wide = TCP_WIDE_RECEIVE_BUDGET / TCP_WIDE_RECEIVE_BUFFER_SIZE;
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
        let capacity = |state: &StackState, port: u16| {
            state.flows[&flow(40_000 + port)].socket().recv_capacity()
        };
        assert_eq!(capacity(&state, 0), TCP_WIDE_RECEIVE_BUFFER_SIZE);
        assert_eq!(capacity(&state, wide as u16), TCP_BUFFER_SIZE);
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
            TCP_WIDE_RECEIVE_BUDGET - TCP_WIDE_RECEIVE_BUFFER_SIZE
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

    /// An option-free IPv4 TCP segment with valid checksums.
    fn tcp_segment(
        source: SocketAddrV4,
        destination: SocketAddrV4,
        control: TcpControl,
        seq_number: u32,
        ack_number: Option<u32>,
    ) -> Vec<u8> {
        tcp_segment_with_window_scale(source, destination, control, seq_number, ack_number, None)
    }

    /// An IPv4 TCP segment with valid checksums offering `window_scale`.
    fn tcp_segment_with_window_scale(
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
    fn tcp_segments(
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
    fn syn_acks(packets: &[Vec<u8>]) -> Vec<(SocketAddrV4, u32)> {
        tcp_segments(packets)
            .filter(|(_, tcp)| tcp.syn() && tcp.ack())
            .map(|(destination, tcp)| (destination, tcp.seq_number().0 as u32))
            .collect()
    }

    /// The destination of each reset in `packets`.
    fn resets(packets: &[Vec<u8>]) -> Vec<SocketAddrV4> {
        tcp_segments(packets)
            .filter(|(_, tcp)| tcp.rst())
            .map(|(destination, _)| destination)
            .collect()
    }

    /// The payload length of each data segment in `packets`.
    fn payloads(packets: &[Vec<u8>]) -> Vec<usize> {
        tcp_segments(packets)
            .map(|(_, tcp)| tcp.payload().len())
            .filter(|length| *length > 0)
            .collect()
    }

    /// Captures TCP segments into a stack whose turns the test runs by hand.
    struct CapturedTcp {
        ip_rewrite: IpRewriteRules,
        metrics: Arc<RuntimeMetrics>,
        shared: Arc<SharedStack>,
        semaphore: Arc<Semaphore>,
        udp_tx: mpsc::Sender<TunUdpDatagram>,
        icmp_tx: mpsc::Sender<TunIcmpPacket>,
        ipv4_fragments: Ipv4FragmentReassembler,
        ipv6_fragments: Ipv6FragmentReassembler,
    }

    impl CapturedTcp {
        fn new(connections: usize) -> Self {
            Self {
                ip_rewrite: IpRewriteRules::default(),
                metrics: RuntimeMetrics::new(),
                shared: Arc::new(SharedStack::new(&TunDeviceConfig::default()).unwrap()),
                semaphore: Arc::new(Semaphore::new(connections)),
                udp_tx: mpsc::channel(1).0,
                icmp_tx: mpsc::channel(1).0,
                ipv4_fragments: Ipv4FragmentReassembler::default(),
                ipv6_fragments: Ipv6FragmentReassembler::default(),
            }
        }

        fn enqueue(&mut self, packet: Vec<u8>) {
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
            }
            .enqueue(packet)
            .unwrap();
        }

        /// Runs one stack turn and takes the packets it sent.
        fn turn(&self) -> (Vec<TunAcceptedConnection>, Vec<Vec<u8>>) {
            let (accepted, _) = poll_stack(&self.shared).unwrap();
            let sent = self.shared.lock().unwrap().device.tx.drain(..).collect();
            (accepted, sent)
        }

        fn deliver(&mut self, packet: Vec<u8>) -> (Vec<TunAcceptedConnection>, Vec<Vec<u8>>) {
            self.enqueue(packet);
            self.turn()
        }

        /// Completes a handshake from `client`, returning the connection and
        /// the sequence number the stack's first data byte will carry.
        fn connect(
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
        fn advance(&self, elapsed: Duration) {
            let mut state = self.shared.lock().unwrap();
            state.started = state.started.checked_sub(elapsed).expect("clock start");
        }
    }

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
        assert!(fragments[..2].iter().all(|fragment| u16::from_be_bytes([
            fragment[6],
            fragment[7]
        ]) & 0x2000
            != 0));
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
}
