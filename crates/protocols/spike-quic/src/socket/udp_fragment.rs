//! UDP payload fragmentation shared by the Hysteria2 and TUIC v5 relays.
//!
//! Both protocols carry one UDP packet per QUIC datagram. A payload that does
//! not fit is split into numbered fragments of one packet ID, and the receiver
//! joins them again. Hysteria2 repeats the target address in every fragment;
//! TUIC v5 sends it only in fragment 0. A QUIC Initial is at least 1200 bytes,
//! so relayed QUIC needs this whenever the outer datagram limit is smaller.

use anyhow::{Result, bail};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Both wire formats count fragments in one byte.
const MAX_FRAGMENTS: usize = u8::MAX as usize;
/// Maximum reassembled UDP payload size.
const MAX_UDP_PAYLOAD: usize = 65_535;
/// Incomplete packets kept per QUIC session before the oldest is dropped.
const PENDING_MAX: usize = 32;
/// Lost fragments leave partial packets behind; expire them like UDP would.
const PENDING_TTL: Duration = Duration::from_secs(5);

/// Payload chunks for one UDP packet. `first_room` is the payload space left in
/// fragment 0 and `rest_room` the space in each later fragment. Returns `None`
/// when a fragment has no room or the payload needs more than 255 fragments.
pub(crate) fn split(payload: &[u8], first_room: usize, rest_room: usize) -> Option<Vec<&[u8]>> {
    if payload.len() <= first_room {
        return Some(vec![payload]);
    }
    if first_room == 0 || rest_room == 0 {
        return None;
    }
    let (first, rest) = payload.split_at(first_room);
    let chunks: Vec<&[u8]> = std::iter::once(first)
        .chain(rest.chunks(rest_room))
        .collect();
    (chunks.len() <= MAX_FRAGMENTS).then_some(chunks)
}

/// One received fragment. `address` is the decoded source of the packet when
/// the fragment carries it.
pub(crate) struct Fragment<'a, A> {
    pub(crate) session: u32,
    pub(crate) packet: u16,
    pub(crate) id: u8,
    pub(crate) total: u8,
    pub(crate) address: Option<A>,
    pub(crate) payload: &'a [u8],
}

/// Joins fragments back into whole UDP packets for one QUIC session.
pub(crate) struct Defragmenter<A> {
    pending: HashMap<(u32, u16), Pending<A>>,
}

struct Pending<A> {
    chunks: Vec<Option<Vec<u8>>>,
    missing: usize,
    total_bytes: usize,
    address: Option<A>,
    created: Instant,
}

impl<A> Default for Defragmenter<A> {
    fn default() -> Self {
        Self {
            pending: HashMap::new(),
        }
    }
}

impl<A> Defragmenter<A> {
    /// Returns the address and payload once every fragment of the packet has
    /// arrived. Duplicate fragments are ignored.
    pub(crate) fn push(&mut self, fragment: Fragment<'_, A>) -> Result<Option<(A, Vec<u8>)>> {
        let Fragment {
            session,
            packet,
            id,
            total,
            address,
            payload,
        } = fragment;
        if total == 0 || id >= total {
            bail!("UDP fragment {id} of {total} is out of range");
        }
        if payload.len() > MAX_UDP_PAYLOAD {
            bail!("UDP packet exceeds maximum payload size ({MAX_UDP_PAYLOAD} bytes)");
        }
        if total == 1 {
            let Some(address) = address else {
                bail!("unfragmented UDP packet has no address");
            };
            return Ok(Some((address, payload.to_vec())));
        }
        self.expire();
        let key = (session, packet);
        // A reused packet ID with another fragment count starts a new packet.
        if self
            .pending
            .get(&key)
            .is_some_and(|pending| pending.chunks.len() != usize::from(total))
        {
            self.pending.remove(&key);
        }
        if !self.pending.contains_key(&key) && self.pending.len() >= PENDING_MAX {
            self.drop_oldest();
        }
        let pending = self.pending.entry(key).or_insert_with(|| Pending {
            chunks: vec![None; usize::from(total)],
            missing: usize::from(total),
            total_bytes: 0,
            address: None,
            created: Instant::now(),
        });
        let slot = &mut pending.chunks[usize::from(id)];
        if slot.is_some() {
            return Ok(None);
        }
        let next_total = pending.total_bytes.saturating_add(payload.len());
        if next_total > MAX_UDP_PAYLOAD {
            self.pending.remove(&key);
            bail!("fragmented UDP packet exceeds maximum payload size ({MAX_UDP_PAYLOAD} bytes)");
        }
        *slot = Some(payload.to_vec());
        pending.total_bytes = next_total;
        pending.missing -= 1;
        if pending.address.is_none() {
            pending.address = address;
        }
        if pending.missing > 0 {
            return Ok(None);
        }
        let pending = self
            .pending
            .remove(&key)
            .expect("completed packet is pending");
        let Some(address) = pending.address else {
            bail!("fragmented UDP packet has no address");
        };
        let mut joined = Vec::with_capacity(pending.total_bytes);
        for chunk in pending.chunks.into_iter().flatten() {
            joined.extend_from_slice(&chunk);
        }
        Ok(Some((address, joined)))
    }

    fn expire(&mut self) {
        let now = Instant::now();
        self.pending
            .retain(|_, pending| now.duration_since(pending.created) < PENDING_TTL);
    }

    fn drop_oldest(&mut self) {
        if let Some(key) = self
            .pending
            .iter()
            .min_by_key(|(_, pending)| pending.created)
            .map(|(key, _)| *key)
        {
            self.pending.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fragment<'a>(
        packet: u16,
        id: u8,
        total: u8,
        address: Option<&'static str>,
        payload: &'a [u8],
    ) -> Fragment<'a, &'static str> {
        Fragment {
            session: 7,
            packet,
            id,
            total,
            address,
            payload,
        }
    }

    #[test]
    fn split_keeps_small_payloads_whole_and_sizes_later_fragments() {
        assert_eq!(split(b"abc", 3, 1).unwrap(), vec![&b"abc"[..]]);
        assert_eq!(split(b"", 0, 0).unwrap(), vec![&b""[..]]);
        assert_eq!(
            split(b"abcdefgh", 3, 2).unwrap(),
            vec![&b"abc"[..], b"de", b"fg", b"h"]
        );
        assert!(split(b"abcd", 0, 4).is_none());
        assert!(split(b"abcd", 2, 0).is_none());
        assert_eq!(split(&[0; 255], 1, 1).unwrap().len(), 255);
        assert!(split(&[0; 256], 1, 1).is_none());
    }

    #[test]
    fn reassembles_out_of_order_fragments_with_the_first_address() {
        let mut defragmenter = Defragmenter::default();
        assert!(
            defragmenter
                .push(fragment(9, 2, 3, None, b"gh"))
                .unwrap()
                .is_none()
        );
        assert!(
            defragmenter
                .push(fragment(9, 0, 3, Some("first.example.test:443"), b"abc"))
                .unwrap()
                .is_none()
        );
        assert!(
            defragmenter
                .push(fragment(9, 2, 3, None, b"xx"))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            defragmenter.push(fragment(9, 1, 3, None, b"def")).unwrap(),
            Some(("first.example.test:443", b"abcdefgh".to_vec()))
        );
        assert!(defragmenter.pending.is_empty());
    }

    #[test]
    fn whole_packets_bypass_reassembly_and_bad_fragments_fail() {
        let mut defragmenter = Defragmenter::default();
        assert_eq!(
            defragmenter
                .push(fragment(0, 0, 1, Some("a"), b"x"))
                .unwrap(),
            Some(("a", b"x".to_vec()))
        );
        assert!(defragmenter.push(fragment(0, 0, 1, None, b"x")).is_err());
        assert!(
            defragmenter
                .push(fragment(1, 2, 2, Some("a"), b"x"))
                .is_err()
        );
        assert!(
            defragmenter
                .push(fragment(1, 0, 0, Some("a"), b"x"))
                .is_err()
        );
        defragmenter.push(fragment(2, 1, 2, None, b"b")).unwrap();
        assert!(defragmenter.push(fragment(2, 0, 2, None, b"a")).is_err());
    }

    #[test]
    fn reused_packet_id_restarts_and_pending_packets_are_bounded() {
        let mut defragmenter = Defragmenter::default();
        defragmenter
            .push(fragment(3, 0, 3, Some("old"), b"o"))
            .unwrap();
        defragmenter.push(fragment(3, 1, 2, None, b"b")).unwrap();
        assert_eq!(
            defragmenter
                .push(fragment(3, 0, 2, Some("new"), b"a"))
                .unwrap(),
            Some(("new", b"ab".to_vec()))
        );
        for packet in 0..=PENDING_MAX as u16 {
            defragmenter
                .push(fragment(packet, 0, 2, Some("a"), b"a"))
                .unwrap();
        }
        assert_eq!(defragmenter.pending.len(), PENDING_MAX);
    }

    #[test]
    fn rejects_reassembled_payloads_larger_than_max_udp_payload() {
        let mut defragmenter = Defragmenter::default();
        let oversize = vec![0x5a_u8; MAX_UDP_PAYLOAD + 1];
        assert!(
            defragmenter
                .push(fragment(
                    10,
                    0,
                    1,
                    Some("oversize.example.test:53"),
                    &oversize
                ))
                .is_err()
        );

        let chunk_a = vec![0x11_u8; 40_000];
        let chunk_b = vec![0x22_u8; 25_536];
        assert!(
            defragmenter
                .push(fragment(
                    11,
                    0,
                    2,
                    Some("oversize.example.test:53"),
                    &chunk_a
                ))
                .unwrap()
                .is_none()
        );
        assert!(
            defragmenter
                .push(fragment(11, 1, 2, None, &chunk_b))
                .is_err()
        );
        assert!(defragmenter.pending.is_empty());

        let exact_b = vec![0x22_u8; MAX_UDP_PAYLOAD - chunk_a.len()];
        assert!(
            defragmenter
                .push(fragment(12, 0, 2, Some("exact.example.test:53"), &chunk_a))
                .unwrap()
                .is_none()
        );
        let (_, joined) = defragmenter
            .push(fragment(12, 1, 2, None, &exact_b))
            .unwrap()
            .unwrap();
        assert_eq!(joined.len(), MAX_UDP_PAYLOAD);
    }
}
