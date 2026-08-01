//! Hysteria2 Gecko long-header fragment obfuscation.
//!
//! Gecko wraps Salamander: long-header QUIC packets are split into 2..=8
//! fragments; short-header packets pass through unchanged (then Salamander).
//!
//! Frame (before Salamander):
//! ```text
//! flags=0x80 | msgID | (chunkIdx<<4|totalChunks) | padLen_be16 | padding | chunk
//! ```

use anyhow::{Result, bail};
use rand::Rng;
use std::collections::HashMap;
use std::time::{Duration, Instant};

const FLAG_FRAG: u8 = 0x80;
const MIN_CHUNKS: u8 = 2;
const MAX_CHUNKS: u8 = 8;
const DEFAULT_MIN_PADDED: usize = 512;
const DEFAULT_MAX_PADDED: usize = 1200;
const REASM_TTL: Duration = Duration::from_secs(5);
const REASM_MAX: usize = 64;

/// Split a QUIC packet into Gecko frames (or return as-is for short-header).
pub fn fragment(packet: &[u8], min_size: usize, max_size: usize) -> Result<Vec<Vec<u8>>> {
    if packet.is_empty() {
        bail!("gecko empty packet");
    }
    // Short-header: high bit clear → no fragmentation
    if packet[0] & 0x80 == 0 {
        return Ok(vec![packet.to_vec()]);
    }

    let min_size = min_size.clamp(32, 2048);
    let max_size = max_size.max(min_size).min(2048);

    let mut rng = rand::thread_rng();
    let n = rng.gen_range(MIN_CHUNKS..=MAX_CHUNKS) as usize;
    let msg_id: u8 = rng.r#gen();

    // Split into n roughly equal chunks
    let mut chunks = Vec::with_capacity(n);
    let base = packet.len() / n;
    let rem = packet.len() % n;
    let mut off = 0;
    for i in 0..n {
        let extra = if i < rem { 1 } else { 0 };
        let end = (off + base + extra).min(packet.len());
        chunks.push(&packet[off..end]);
        off = end;
    }

    let mut frames = Vec::with_capacity(n);
    for (i, chunk) in chunks.iter().enumerate() {
        // Header overhead: 1+1+1+2 = 5 + pad + chunk
        let overhead = 5 + chunk.len();
        let target = if max_size > overhead {
            rng.gen_range(min_size.min(max_size)..=max_size)
                .max(overhead)
        } else {
            overhead
        };
        let pad_len = target.saturating_sub(overhead).min(u16::MAX as usize) as u16;
        let mut frame = Vec::with_capacity(overhead + pad_len as usize);
        frame.push(FLAG_FRAG);
        frame.push(msg_id);
        frame.push(((i as u8) << 4) | (n as u8));
        frame.extend_from_slice(&pad_len.to_be_bytes());
        if pad_len > 0 {
            let mut pad = vec![0u8; pad_len as usize];
            use rand::RngCore;
            rng.fill_bytes(&mut pad);
            frame.extend_from_slice(&pad);
        }
        frame.extend_from_slice(chunk);
        frames.push(frame);
    }
    Ok(frames)
}

/// Parse one de-Salamander'd datagram: either a short-header QUIC packet or a Gecko frame.
pub enum GeckoIn {
    /// Complete short-header (or non-gecko) packet ready for QUIC.
    Complete(Vec<u8>),
    /// Fragment stored; reassembly may complete later.
    Partial,
}

/// Reassembly state for Gecko fragments.
#[derive(Default)]
pub struct GeckoReassembler {
    pending: HashMap<(u8, u8), Pending>, // (msg_id, total) → chunks
}

struct Pending {
    total: u8,
    chunks: Vec<Option<Vec<u8>>>,
    got: u8,
    created: Instant,
}

impl GeckoReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, packet: &[u8]) -> Result<GeckoIn> {
        self.gc();
        if packet.is_empty() {
            bail!("gecko empty");
        }
        // Not a fragment marker → complete packet
        if packet[0] & FLAG_FRAG == 0 {
            return Ok(GeckoIn::Complete(packet.to_vec()));
        }
        if packet.len() < 5 {
            bail!("gecko frame short");
        }
        let msg_id = packet[1];
        let packed = packet[2];
        let chunk_idx = packed >> 4;
        let total = packed & 0x0f;
        if !(MIN_CHUNKS..=MAX_CHUNKS).contains(&total) || chunk_idx >= total {
            bail!("gecko bad chunk meta");
        }
        let pad_len = u16::from_be_bytes([packet[3], packet[4]]) as usize;
        if packet.len() < 5 + pad_len {
            bail!("gecko pad truncated");
        }
        let chunk = packet[5 + pad_len..].to_vec();

        let key = (msg_id, total);
        let entry = self.pending.entry(key).or_insert_with(|| Pending {
            total,
            chunks: vec![None; total as usize],
            got: 0,
            created: Instant::now(),
        });
        if entry.total != total {
            bail!("gecko total mismatch");
        }
        if entry.chunks[chunk_idx as usize].is_none() {
            entry.chunks[chunk_idx as usize] = Some(chunk);
            entry.got += 1;
        }
        if entry.got == entry.total {
            let mut out = Vec::new();
            for c in entry.chunks.iter().flatten() {
                out.extend_from_slice(c);
            }
            self.pending.remove(&key);
            return Ok(GeckoIn::Complete(out));
        }
        Ok(GeckoIn::Partial)
    }

    fn gc(&mut self) {
        let now = Instant::now();
        self.pending
            .retain(|_, p| now.duration_since(p.created) < REASM_TTL);
        while self.pending.len() > REASM_MAX {
            // drop oldest
            if let Some(k) = self
                .pending
                .iter()
                .min_by_key(|(_, p)| p.created)
                .map(|(k, _)| *k)
            {
                self.pending.remove(&k);
            } else {
                break;
            }
        }
    }
}

pub fn default_min_size() -> usize {
    DEFAULT_MIN_PADDED
}

pub fn default_max_size() -> usize {
    DEFAULT_MAX_PADDED
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_header_passthrough() {
        let pkt = vec![0x40, 1, 2, 3, 4];
        let frames = fragment(&pkt, 512, 1200).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0], pkt);
    }

    #[test]
    fn long_header_roundtrip() {
        let mut pkt = vec![0x80]; // long header
        pkt.extend_from_slice(&[7u8; 200]);
        let frames = fragment(&pkt, 64, 200).unwrap();
        assert!(frames.len() >= 2 && frames.len() <= 8);
        let mut re = GeckoReassembler::new();
        let mut done = None;
        for f in &frames {
            match re.push(f).unwrap() {
                GeckoIn::Complete(p) => {
                    done = Some(p);
                    break;
                }
                GeckoIn::Partial => {}
            }
        }
        assert_eq!(done.unwrap(), pkt);
    }
}
