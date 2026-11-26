use super::*;

pub(super) const IPV4_FRAGMENT_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const MAX_IPV4_FRAGMENT_DATAGRAMS: usize = 256;
pub(super) const MAX_IPV4_FRAGMENT_BYTES: usize = 4 * 1024 * 1024;
pub(super) const MAX_IPV4_FRAGMENTS_PER_DATAGRAM: usize = 1024;
pub(super) const MAX_IPV4_FRAGMENT_ENTRIES: usize = 65_536;
pub(super) const IPV6_FRAGMENT_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const MAX_IPV6_FRAGMENT_DATAGRAMS: usize = 256;
pub(super) const MAX_IPV6_FRAGMENT_BYTES: usize = 4 * 1024 * 1024;
pub(super) const MAX_IPV6_FRAGMENTS_PER_DATAGRAM: usize = 1024;
pub(super) const MAX_IPV6_FRAGMENT_ENTRIES: usize = 65_536;

pub(super) fn fragment_overlaps_neighbors(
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

pub(super) struct Ipv4FragmentDatagram {
    created_at: Instant,
    header: Option<Vec<u8>>,
    fragments: BTreeMap<usize, Vec<u8>>,
    total_payload_len: Option<usize>,
    contiguous_payload_len: usize,
    buffered_bytes: usize,
}

impl Ipv4FragmentDatagram {
    pub(super) fn new(now: Instant) -> Self {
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
pub(super) struct Ipv4FragmentReassembler {
    pub(super) datagrams: HashMap<Ipv4FragmentKey, Ipv4FragmentDatagram>,
    pub(super) buffered_bytes: usize,
    pub(super) buffered_entries: usize,
}

impl Ipv4FragmentReassembler {
    pub(super) fn push(
        &mut self,
        packet: Vec<u8>,
        now: Instant,
    ) -> Result<Option<Vec<u8>>, &'static str> {
        self.prune_expired(now);
        let metadata = ipv4_fragment_metadata(&packet)?;
        let Some(metadata) = metadata else {
            return Ok(Some(packet));
        };
        let payload = packet[metadata.header_len..metadata.total_len].to_vec();
        if payload.is_empty() {
            self.remove(&metadata.key);
            return Err("empty IPv4 fragments are not accepted");
        }
        let payload_end = metadata
            .offset
            .checked_add(payload.len())
            .ok_or("IPv4 fragment offset overflow")?;
        if let Some(existing) = self.datagrams.get(&metadata.key) {
            if existing.fragments.len() >= MAX_IPV4_FRAGMENTS_PER_DATAGRAM {
                self.remove(&metadata.key);
                return Err("IPv4 fragmented datagram has too many fragments");
            }
            let reassembled_header_len = existing
                .header
                .as_ref()
                .map_or(metadata.header_len, Vec::len);
            if payload_end > usize::from(u16::MAX) - reassembled_header_len {
                self.remove(&metadata.key);
                return Err("IPv4 fragmented datagram exceeds the maximum packet length");
            }
            if existing
                .total_payload_len
                .is_some_and(|total| payload_end > total)
            {
                self.remove(&metadata.key);
                return Err("IPv4 fragment exceeds the final datagram length");
            }
            if fragment_overlaps_neighbors(&existing.fragments, metadata.offset, payload_end) {
                self.remove(&metadata.key);
                return Err("overlapping IPv4 fragments are not accepted");
            }
            if metadata.offset == 0
                && existing
                    .header
                    .as_ref()
                    .is_some_and(|header| header != &packet[..metadata.header_len])
            {
                self.remove(&metadata.key);
                return Err("conflicting first IPv4 fragment headers");
            }
            if !metadata.more_fragments
                && (existing
                    .total_payload_len
                    .is_some_and(|total| total != payload_end)
                    || existing
                        .fragments
                        .last_key_value()
                        .is_some_and(|(&offset, fragment)| {
                            offset.saturating_add(fragment.len()) > payload_end
                        }))
            {
                self.remove(&metadata.key);
                return Err("conflicting final IPv4 fragment lengths");
            }
        } else if payload_end > usize::from(u16::MAX) - metadata.header_len {
            return Err("IPv4 fragmented datagram exceeds the maximum packet length");
        }
        let is_new = !self.datagrams.contains_key(&metadata.key);
        let keep = (!is_new).then_some(&metadata.key);
        while (is_new && self.datagrams.len() >= MAX_IPV4_FRAGMENT_DATAGRAMS)
            || self.buffered_bytes + payload.len() > MAX_IPV4_FRAGMENT_BYTES
        {
            if !self.evict_oldest_except(keep) {
                break;
            }
        }
        let datagram = self
            .datagrams
            .entry(metadata.key)
            .or_insert_with(|| Ipv4FragmentDatagram::new(now));
        if metadata.offset == 0 {
            datagram.header = Some(packet[..metadata.header_len].to_vec());
        }
        if !metadata.more_fragments {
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

    pub(super) fn prune_expired(&mut self, now: Instant) {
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

    pub(super) fn evict_oldest_except(&mut self, keep: Option<&Ipv4FragmentKey>) -> bool {
        if let Some(key) = self
            .datagrams
            .iter()
            .filter(|(key, _)| keep.is_none_or(|protected| *key != protected))
            .min_by_key(|(_, datagram)| datagram.created_at)
            .map(|(key, _)| *key)
        {
            self.remove(&key);
            true
        } else {
            false
        }
    }

    pub(super) fn remove(&mut self, key: &Ipv4FragmentKey) {
        if let Some(datagram) = self.datagrams.remove(key) {
            self.buffered_bytes = self.buffered_bytes.saturating_sub(datagram.buffered_bytes);
            self.buffered_entries = self
                .buffered_entries
                .saturating_sub(datagram.fragments.len());
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Ipv6FragmentKey {
    source: Ipv6Addr,
    destination: Ipv6Addr,
    identification: u32,
}

pub(super) struct Ipv6FragmentDatagram {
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
    pub(super) fn new(now: Instant) -> Self {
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
pub(super) struct Ipv6FragmentReassembler {
    pub(super) datagrams: HashMap<Ipv6FragmentKey, Ipv6FragmentDatagram>,
    pub(super) buffered_bytes: usize,
    pub(super) buffered_entries: usize,
}

impl Ipv6FragmentReassembler {
    pub(super) fn push(
        &mut self,
        packet: Vec<u8>,
        now: Instant,
    ) -> Result<Option<Vec<u8>>, &'static str> {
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
        let payload = packet[metadata.fragment_payload_offset..metadata.total_len].to_vec();
        if payload.is_empty() {
            self.remove(&metadata.key);
            return Err("empty IPv6 fragments are not accepted");
        }
        let payload_end = metadata
            .offset
            .checked_add(payload.len())
            .ok_or("IPv6 fragment offset overflow")?;
        let first_unfragmentable = (metadata.offset == 0).then(|| {
            let mut unfragmentable = packet[..metadata.fragment_header_offset].to_vec();
            unfragmentable[4..6].fill(0);
            unfragmentable
        });
        if let Some(existing) = self.datagrams.get(&metadata.key) {
            if existing.fragments.len() >= MAX_IPV6_FRAGMENTS_PER_DATAGRAM {
                self.remove(&metadata.key);
                return Err("IPv6 fragmented datagram has too many fragments");
            }
            let unfragmentable_len = existing
                .unfragmentable
                .as_ref()
                .map_or(metadata.fragment_header_offset, Vec::len);
            if payload_end > usize::from(u16::MAX).saturating_sub(unfragmentable_len - 40) {
                self.remove(&metadata.key);
                return Err("reassembled IPv6 packet exceeds its payload length field");
            }
            if existing
                .total_payload_len
                .is_some_and(|total| payload_end > total)
            {
                self.remove(&metadata.key);
                return Err("IPv6 fragment exceeds the final datagram length");
            }
            if fragment_overlaps_neighbors(&existing.fragments, metadata.offset, payload_end) {
                self.remove(&metadata.key);
                return Err("overlapping IPv6 fragments are not accepted");
            }
            if let Some(unfragmentable) = &first_unfragmentable {
                if existing
                    .unfragmentable
                    .as_ref()
                    .is_some_and(|current| current != unfragmentable)
                    || existing
                        .previous_next_header_offset
                        .is_some_and(|offset| offset != metadata.previous_next_header_offset)
                    || existing
                        .next_header
                        .is_some_and(|next_header| next_header != metadata.next_header)
                {
                    self.remove(&metadata.key);
                    return Err("conflicting first IPv6 fragment headers");
                }
                if existing.total_payload_len.is_some_and(|total| {
                    total > usize::from(u16::MAX).saturating_sub(unfragmentable.len() - 40)
                }) {
                    self.remove(&metadata.key);
                    return Err("reassembled IPv6 packet exceeds its payload length field");
                }
            }
            if !metadata.more_fragments
                && (existing
                    .total_payload_len
                    .is_some_and(|total| total != payload_end)
                    || existing
                        .fragments
                        .last_key_value()
                        .is_some_and(|(&offset, fragment)| {
                            offset.saturating_add(fragment.len()) > payload_end
                        }))
            {
                self.remove(&metadata.key);
                return Err("conflicting final IPv6 fragment lengths");
            }
        } else if payload_end
            > usize::from(u16::MAX).saturating_sub(metadata.fragment_header_offset - 40)
        {
            return Err("reassembled IPv6 packet exceeds its payload length field");
        }
        let is_new = !self.datagrams.contains_key(&metadata.key);
        let keep = (!is_new).then_some(&metadata.key);
        while (is_new && self.datagrams.len() >= MAX_IPV6_FRAGMENT_DATAGRAMS)
            || self.buffered_bytes + payload.len() > MAX_IPV6_FRAGMENT_BYTES
        {
            if !self.evict_oldest_except(keep) {
                break;
            }
        }
        let datagram = self
            .datagrams
            .entry(metadata.key)
            .or_insert_with(|| Ipv6FragmentDatagram::new(now));
        // RFC 8200 §4.5: the unfragmentable part and upper-layer Next Header
        // come from the first (offset == 0) fragment only.
        if let Some(unfragmentable) = first_unfragmentable {
            datagram.unfragmentable = Some(unfragmentable);
            datagram.previous_next_header_offset = Some(metadata.previous_next_header_offset);
            datagram.next_header = Some(metadata.next_header);
        }
        if !metadata.more_fragments {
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

    pub(super) fn prune_expired(&mut self, now: Instant) {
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

    pub(super) fn evict_oldest_except(&mut self, keep: Option<&Ipv6FragmentKey>) -> bool {
        if let Some(key) = self
            .datagrams
            .iter()
            .filter(|(key, _)| keep.is_none_or(|protected| *key != protected))
            .min_by_key(|(_, datagram)| datagram.created_at)
            .map(|(key, _)| *key)
        {
            self.remove(&key);
            true
        } else {
            false
        }
    }

    pub(super) fn remove(&mut self, key: &Ipv6FragmentKey) {
        if let Some(datagram) = self.datagrams.remove(key) {
            self.buffered_bytes = self.buffered_bytes.saturating_sub(datagram.buffered_bytes);
            self.buffered_entries = self
                .buffered_entries
                .saturating_sub(datagram.fragments.len());
        }
    }
}

pub(super) struct Ipv6FragmentMetadata {
    pub(super) key: Ipv6FragmentKey,
    pub(super) fragment_header_offset: usize,
    pub(super) fragment_payload_offset: usize,
    pub(super) previous_next_header_offset: usize,
    pub(super) next_header: u8,
    pub(super) total_len: usize,
    pub(super) offset: usize,
    pub(super) more_fragments: bool,
}

pub(super) fn ipv6_fragment_metadata(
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
                // RFC 8200 §4.5: reserved byte and Res bits are ignored on receipt.
                let flags_and_offset = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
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

pub(super) fn normalize_atomic_ipv6_fragment(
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

pub(super) fn update_ipv6_payload_length(
    packet: &mut [u8],
) -> std::result::Result<(), &'static str> {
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
