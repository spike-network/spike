//! Obfuscated QUIC UDP socket wrapper for Hysteria2 (Salamander XOR + optional Gecko framing).

use crate::gecko::{self, GeckoReassembler};
use anyhow::{Result, bail};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

pub(super) const SALAMANDER_OVERHEAD: u16 = 8;
pub(super) const GECKO_HEADER_OVERHEAD: u16 = 5;
const OBFS_RECV_HEADROOM: usize = 64;
const STACK_IOV_CAP: usize = 64;

pub(super) fn obfs_mtu_overhead(salamander: Option<&str>, gecko: Option<&str>) -> u16 {
    if gecko.is_some() {
        SALAMANDER_OVERHEAD + GECKO_HEADER_OVERHEAD
    } else if salamander.is_some() {
        SALAMANDER_OVERHEAD
    } else {
        0
    }
}

/// Reusable receive-side state for [`ObfsUdp`] so steady-state `poll_recv`
/// avoids per-call buffer allocations and zero-fills.
pub(super) struct ObfsRecvState {
    pub(super) scratch_bufs: Vec<Vec<u8>>,
    scratch_meta: Vec<quinn::udp::RecvMeta>,
    plain_scratch: Vec<u8>,
    reasm: GeckoReassembler,
    ready: VecDeque<(Vec<u8>, quinn::udp::RecvMeta)>,
}

impl ObfsRecvState {
    fn new() -> Self {
        Self {
            scratch_bufs: Vec::new(),
            scratch_meta: Vec::new(),
            plain_scratch: Vec::new(),
            reasm: GeckoReassembler::new(),
            ready: VecDeque::new(),
        }
    }
}

enum DecodedPacket<'a> {
    Borrowed(&'a [u8]),
    Owned(Vec<u8>),
}

impl DecodedPacket<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(slice) => slice,
            Self::Owned(vec) => vec.as_slice(),
        }
    }

    fn into_vec(self) -> Vec<u8> {
        match self {
            Self::Borrowed(slice) => slice.to_vec(),
            Self::Owned(vec) => vec,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn deliver_obfs_packet(
    packet: DecodedPacket<'_>,
    src_meta: quinn::udp::RecvMeta,
    bufs: &mut [std::io::IoSliceMut<'_>],
    meta: &mut [quinn::udp::RecvMeta],
    delivered: &mut usize,
    cap: usize,
    ready: &mut VecDeque<(Vec<u8>, quinn::udp::RecvMeta)>,
) {
    let bytes = packet.as_slice();
    if bytes.is_empty() {
        return;
    }
    let mut m = src_meta;
    if *delivered < cap {
        let ncopy = bytes.len().min(bufs[*delivered].len());
        bufs[*delivered][..ncopy].copy_from_slice(&bytes[..ncopy]);
        m.len = ncopy;
        m.stride = ncopy;
        meta[*delivered] = m;
        *delivered += 1;
    } else {
        m.len = bytes.len();
        m.stride = bytes.len();
        ready.push_back((packet.into_vec(), m));
    }
}

/// Quinn UDP socket with optional Gecko framing + Salamander XOR.
pub(super) struct ObfsUdp {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    psk: Vec<u8>,
    gecko: bool,
    write_q: std::sync::Mutex<VecDeque<QueuedObfsTransmit>>,
    pub(super) send_scratch: std::sync::Mutex<Vec<u8>>,
    pub(super) recv: std::sync::Mutex<ObfsRecvState>,
}

struct QueuedObfsTransmit {
    destination: SocketAddr,
    ecn: Option<quinn::udp::EcnCodepoint>,
    src_ip: Option<std::net::IpAddr>,
    wire: Vec<u8>,
}

struct ObfsUdpPoller {
    socket: Arc<ObfsUdp>,
    inner: Pin<Box<dyn quinn::UdpPoller>>,
}

impl std::fmt::Debug for ObfsUdpPoller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObfsUdpPoller").finish_non_exhaustive()
    }
}

impl quinn::UdpPoller for ObfsUdpPoller {
    fn poll_writable(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if !self.socket.has_queued_writes()? {
                return self.inner.as_mut().poll_writable(cx);
            }
            match self.inner.as_mut().poll_writable(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => match self.socket.flush_write_q() {
                    Ok(()) => return Poll::Ready(Ok(())),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(error) => return Poll::Ready(Err(error)),
                },
            }
        }
    }
}

impl std::fmt::Debug for ObfsUdp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObfsUdp")
            .field("gecko", &self.gecko)
            .finish()
    }
}

fn salamander_obfuscate_into(psk: &[u8], plaintext: &[u8], out: &mut Vec<u8>) -> Result<()> {
    use blake2::{Blake2b256, Digest};
    use rand::Rng;

    if psk.len() < 4 {
        bail!("salamander PSK must be at least 4 bytes");
    }
    let mut salt = [0u8; SALAMANDER_OVERHEAD as usize];
    rand::rng().fill_bytes(&mut salt);
    let key: [u8; 32] = Blake2b256::new()
        .chain_update(psk)
        .chain_update(salt)
        .finalize()
        .into();
    let total = salt.len() + plaintext.len();
    out.clear();
    out.resize(total, 0);
    out[..salt.len()].copy_from_slice(&salt);
    for (dst_chunk, src_chunk) in out[salt.len()..]
        .chunks_mut(key.len())
        .zip(plaintext.chunks(key.len()))
    {
        for ((dst, &src), &k) in dst_chunk.iter_mut().zip(src_chunk.iter()).zip(key.iter()) {
            *dst = src ^ k;
        }
    }
    Ok(())
}

#[cfg(feature = "bench-internals")]
pub(crate) fn bench_salamander_obfuscate_into(
    psk: &[u8],
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    salamander_obfuscate_into(psk, plaintext, out)
}

impl ObfsUdp {
    pub(super) fn new(inner: Arc<dyn quinn::AsyncUdpSocket>, psk: Vec<u8>, gecko: bool) -> Self {
        Self {
            inner,
            psk,
            gecko,
            write_q: std::sync::Mutex::new(VecDeque::new()),
            send_scratch: std::sync::Mutex::new(Vec::new()),
            recv: std::sync::Mutex::new(ObfsRecvState::new()),
        }
    }

    pub(super) fn has_queued_writes(&self) -> std::io::Result<bool> {
        Ok(!self
            .write_q
            .lock()
            .map_err(|_| std::io::Error::other("obfs q lock"))?
            .is_empty())
    }

    fn flush_write_q(&self) -> std::io::Result<()> {
        loop {
            let next = {
                let mut q = self
                    .write_q
                    .lock()
                    .map_err(|_| std::io::Error::other("obfs q lock"))?;
                q.pop_front()
            };
            let Some(next) = next else {
                break;
            };
            let t = quinn::udp::Transmit {
                destination: next.destination,
                ecn: next.ecn,
                contents: next.wire.as_slice(),
                segment_size: None,
                src_ip: next.src_ip,
            };
            match self.inner.try_send(&t) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    let mut q = self
                        .write_q
                        .lock()
                        .map_err(|_| std::io::Error::other("obfs q lock"))?;
                    q.push_front(next);
                    return Err(e);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

impl quinn::AsyncUdpSocket for ObfsUdp {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        let inner = self.inner.clone().create_io_poller();
        Box::pin(ObfsUdpPoller {
            socket: self,
            inner,
        })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> std::io::Result<()> {
        self.flush_write_q()?;

        let is_single_segment = !matches!(
            transmit.segment_size,
            Some(size) if size > 0 && size < transmit.contents.len()
        );
        let is_long_header = !transmit.contents.is_empty() && (transmit.contents[0] & 0x80 != 0);
        if is_single_segment && !(self.gecko && is_long_header) {
            if self.gecko && transmit.contents.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "gecko empty packet",
                ));
            }
            let mut wire = self
                .send_scratch
                .lock()
                .map_err(|_| std::io::Error::other("obfs send scratch lock"))?;
            salamander_obfuscate_into(&self.psk, transmit.contents, &mut wire)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            let single = quinn::udp::Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: wire.as_slice(),
                segment_size: None,
                src_ip: transmit.src_ip,
            };
            return self.inner.try_send(&single);
        }

        let mut queued = VecDeque::new();
        let seg_size = match transmit.segment_size {
            Some(size) if size > 0 && size < transmit.contents.len() => size,
            _ => transmit.contents.len().max(1),
        };
        let chunks: Vec<&[u8]> = if transmit.contents.is_empty() {
            vec![transmit.contents]
        } else {
            transmit.contents.chunks(seg_size).collect()
        };
        for segment in chunks {
            if self.gecko {
                let frags = gecko::fragment(
                    segment,
                    gecko::default_min_size(),
                    gecko::default_max_size(),
                )
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                for frag in frags {
                    let wire = crate::salamander::obfuscate(&self.psk, &frag)
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                    queued.push_back(QueuedObfsTransmit {
                        destination: transmit.destination,
                        ecn: transmit.ecn,
                        src_ip: transmit.src_ip,
                        wire,
                    });
                }
            } else {
                let wire = crate::salamander::obfuscate(&self.psk, segment)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                queued.push_back(QueuedObfsTransmit {
                    destination: transmit.destination,
                    ecn: transmit.ecn,
                    src_ip: transmit.src_ip,
                    wire,
                });
            }
        }
        if let Some(first) = queued.pop_front() {
            let first_transmit = quinn::udp::Transmit {
                destination: first.destination,
                ecn: first.ecn,
                contents: first.wire.as_slice(),
                segment_size: None,
                src_ip: first.src_ip,
            };
            // If the first fragment/segment blocks, nothing has been transmitted
            // yet, so propagate WouldBlock directly without buffering.
            self.inner.try_send(&first_transmit)?;
        }
        if !queued.is_empty() {
            self.write_q
                .lock()
                .map_err(|_| std::io::Error::other("obfs q lock"))?
                .append(&mut queued);
            // Segment/fragment 0 was already sent on the wire. Returning
            // WouldBlock here would make Quinn duplicate-transmit segment 0;
            // keep remaining fragments queued (or let QUIC recover) and swallow
            // the trailing WouldBlock.
            if let Err(e) = self.flush_write_q()
                && e.kind() != std::io::ErrorKind::WouldBlock
            {
                return Err(e);
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        let cap = bufs.len().min(meta.len());
        if cap == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut recv = self
            .recv
            .lock()
            .map_err(|_| std::io::Error::other("obfs recv lock"))?;
        let ObfsRecvState {
            scratch_bufs,
            scratch_meta,
            plain_scratch,
            reasm,
            ready,
        } = &mut *recv;

        let mut delivered = 0usize;
        while delivered < cap {
            let Some((pkt, mut m)) = ready.pop_front() else {
                break;
            };
            let ncopy = pkt.len().min(bufs[delivered].len());
            bufs[delivered][..ncopy].copy_from_slice(&pkt[..ncopy]);
            m.len = ncopy;
            m.stride = ncopy;
            meta[delivered] = m;
            delivered += 1;
        }
        if delivered > 0 {
            return Poll::Ready(Ok(delivered));
        }

        if scratch_bufs.len() < cap {
            scratch_bufs.resize_with(cap, Vec::new);
        }
        if scratch_meta.len() < cap {
            scratch_meta.resize(cap, quinn::udp::RecvMeta::default());
        }
        for (scratch, dst) in scratch_bufs[..cap].iter_mut().zip(&bufs[..cap]) {
            let needed = dst.len().saturating_add(OBFS_RECV_HEADROOM);
            if scratch.len() < needed {
                scratch.resize(needed, 0);
            }
        }

        const MAX_EMPTY_BATCHES: usize = 16;
        for _ in 0..MAX_EMPTY_BATCHES {
            scratch_meta[..cap].fill(quinn::udp::RecvMeta::default());
            let poll_res = if cap <= STACK_IOV_CAP {
                let mut stack_ios = [(); STACK_IOV_CAP].map(|()| std::io::IoSliceMut::new(&mut []));
                for ((slot, scratch), dst) in stack_ios[..cap]
                    .iter_mut()
                    .zip(scratch_bufs[..cap].iter_mut())
                    .zip(&bufs[..cap])
                {
                    let needed = dst.len().saturating_add(OBFS_RECV_HEADROOM);
                    *slot = std::io::IoSliceMut::new(&mut scratch[..needed]);
                }
                self.inner
                    .poll_recv(cx, &mut stack_ios[..cap], &mut scratch_meta[..cap])
            } else {
                let mut heap_ios: Vec<std::io::IoSliceMut<'_>> = scratch_bufs[..cap]
                    .iter_mut()
                    .zip(&bufs[..cap])
                    .map(|(scratch, dst)| {
                        let needed = dst.len().saturating_add(OBFS_RECV_HEADROOM);
                        std::io::IoSliceMut::new(&mut scratch[..needed])
                    })
                    .collect();
                self.inner
                    .poll_recv(cx, &mut heap_ios, &mut scratch_meta[..cap])
            };

            match poll_res {
                Poll::Ready(Ok(0)) => return Poll::Ready(Ok(0)),
                Poll::Ready(Ok(n)) => {
                    let count = n.min(cap);
                    for i in 0..count {
                        let src_meta = scratch_meta[i];
                        let slot_limit = bufs[i].len().saturating_add(OBFS_RECV_HEADROOM);
                        let got = src_meta.len.min(slot_limit).min(scratch_bufs[i].len());
                        if got == 0 {
                            continue;
                        }
                        let stride = if src_meta.stride > 0 && src_meta.stride < got {
                            src_meta.stride
                        } else {
                            got
                        };
                        for segment in scratch_bufs[i][..got].chunks(stride) {
                            let plain_est =
                                segment.len().saturating_sub(SALAMANDER_OVERHEAD as usize);
                            if plain_est == 0 {
                                continue;
                            }
                            if delivered < cap && plain_est <= bufs[delivered].len() {
                                let Ok(plain_len) = crate::salamander::deobfuscate(
                                    &self.psk,
                                    segment,
                                    &mut bufs[delivered],
                                ) else {
                                    continue;
                                };
                                if plain_len == 0 {
                                    continue;
                                }
                                if !self.gecko || (bufs[delivered][0] & 0x80 == 0) {
                                    let mut m = src_meta;
                                    m.len = plain_len;
                                    m.stride = plain_len;
                                    meta[delivered] = m;
                                    delivered += 1;
                                } else if let Ok(gecko::GeckoIn::Complete(pkt)) =
                                    reasm.push(&bufs[delivered][..plain_len])
                                {
                                    deliver_obfs_packet(
                                        DecodedPacket::Owned(pkt),
                                        src_meta,
                                        bufs,
                                        meta,
                                        &mut delivered,
                                        cap,
                                        ready,
                                    );
                                }
                                continue;
                            }

                            if plain_scratch.len() < plain_est {
                                plain_scratch.resize(plain_est, 0);
                            }
                            let Ok(plain_len) = crate::salamander::deobfuscate(
                                &self.psk,
                                segment,
                                &mut plain_scratch[..plain_est],
                            ) else {
                                continue;
                            };
                            let plain = &plain_scratch[..plain_len];
                            if self.gecko && !plain.is_empty() && (plain[0] & 0x80 != 0) {
                                if let Ok(gecko::GeckoIn::Complete(pkt)) = reasm.push(plain) {
                                    deliver_obfs_packet(
                                        DecodedPacket::Owned(pkt),
                                        src_meta,
                                        bufs,
                                        meta,
                                        &mut delivered,
                                        cap,
                                        ready,
                                    );
                                }
                            } else {
                                deliver_obfs_packet(
                                    DecodedPacket::Borrowed(plain),
                                    src_meta,
                                    bufs,
                                    meta,
                                    &mut delivered,
                                    cap,
                                    ready,
                                );
                            }
                        }
                    }
                    if delivered > 0 {
                        return Poll::Ready(Ok(delivered));
                    }
                }
                other => return other,
            }
        }

        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}
