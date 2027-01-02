//! Snell v4/v5 framed AEAD stream.

use super::{
    CMD_CONNECT, CMD_CONNECT_V2, CMD_UDP, HEADER_CIPHER, HEADER_PLAIN, INITIAL_PAD_MIN,
    INITIAL_PAD_SPAN, MAX_PAYLOAD, NONCE_SIZE, RESP_ERROR, RESP_PONG, RESP_TUNNEL, ReplyError,
    SALT_SIZE, TAG_SIZE, aead, open_in_place, seal_appending, snell_kdf,
};
use anyhow::{Result, bail};
use rand::{Rng, RngExt};
use ring::aead::LessSafeKey;
use spike_transport::{AnyStream, finish_pending_write};
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll, Waker};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

const RX_BUF_INITIAL_CAP: usize = 16 * 1024 + 128;
const RX_BUF_COMPACT_THRESHOLD: usize = 4 * 1024;

#[cfg(test)]
std::thread_local! {
    static V4_KDF_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn reset_test_kdf_calls() {
    V4_KDF_CALLS.with(|calls| calls.set(0));
}

#[cfg(test)]
pub(super) fn test_kdf_calls() -> usize {
    V4_KDF_CALLS.with(std::cell::Cell::get)
}

fn derive_v4_key(psk: &[u8], salt: &[u8]) -> Result<[u8; 16]> {
    #[cfg(test)]
    V4_KDF_CALLS.with(|calls| calls.set(calls.get() + 1));
    snell_kdf(psk, salt)
}

pub(super) fn swap_padding(padding: &mut [u8], payload_cipher: &mut [u8]) {
    swap_stride2(padding, payload_cipher, 0);
}

/// Swaps bytes at indices `start_offset, start_offset + 2, ...` (`start_offset`
/// in `{0, 1}`) between `a` and `b` up to `a.len().min(b.len())`.
pub(crate) fn swap_stride2(a: &mut [u8], b: &mut [u8], start_offset: usize) {
    debug_assert!(start_offset < 2);
    let n = a.len().min(b.len());
    if n <= start_offset {
        return;
    }
    let a = &mut a[..n];
    let b = &mut b[..n];

    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on aarch64; `a` and `b` are disjoint
        // mutable slices of equal length `n`.
        unsafe { swap_stride2_neon(a, b, start_offset) };
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 availability verified above; `a` and `b` are
            // disjoint mutable slices of equal length `n`.
            unsafe { swap_stride2_avx2(a, b, start_offset) };
            return;
        }
        // SAFETY: SSE2 is mandatory on x86_64; `a` and `b` are disjoint
        // mutable slices of equal length `n`.
        unsafe { swap_stride2_sse2(a, b, start_offset) };
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        swap_stride2_scalar(a, b, start_offset);
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn swap_stride2_neon(a: &mut [u8], b: &mut [u8], start_offset: usize) {
    use std::arch::aarch64::{vbslq_u8, vld1q_u8, vst1q_u8};

    let mask_bytes: [u8; 16] = if start_offset == 0 {
        [
            0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00,
            0xFF, 0x00,
        ]
    } else {
        [
            0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF,
            0x00, 0xFF,
        ]
    };
    let n = a.len();
    let pa = a.as_mut_ptr();
    let pb = b.as_mut_ptr();
    let mut i = 0;
    // SAFETY: `mask_bytes` has 16 bytes; loop bounds guarantee all vector
    // accesses stay within `0..n` on disjoint buffers.
    unsafe {
        let mask = vld1q_u8(mask_bytes.as_ptr());
        while i + 32 <= n {
            let va0 = vld1q_u8(pa.add(i));
            let vb0 = vld1q_u8(pb.add(i));
            let va1 = vld1q_u8(pa.add(i + 16));
            let vb1 = vld1q_u8(pb.add(i + 16));
            vst1q_u8(pa.add(i), vbslq_u8(mask, vb0, va0));
            vst1q_u8(pb.add(i), vbslq_u8(mask, va0, vb0));
            vst1q_u8(pa.add(i + 16), vbslq_u8(mask, vb1, va1));
            vst1q_u8(pb.add(i + 16), vbslq_u8(mask, va1, vb1));
            i += 32;
        }
        if i + 16 <= n {
            let va = vld1q_u8(pa.add(i));
            let vb = vld1q_u8(pb.add(i));
            vst1q_u8(pa.add(i), vbslq_u8(mask, vb, va));
            vst1q_u8(pb.add(i), vbslq_u8(mask, va, vb));
            i += 16;
        }
    }
    swap_stride2_tail(&mut a[i..], &mut b[i..], start_offset);
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn swap_stride2_avx2(a: &mut [u8], b: &mut [u8], start_offset: usize) {
    use std::arch::x86_64::{
        __m256i, _mm256_and_si256, _mm256_loadu_si256, _mm256_set1_epi16, _mm256_storeu_si256,
        _mm256_xor_si256,
    };

    let pattern = if start_offset == 0 {
        0x00FF_u16 as i16
    } else {
        0xFF00_u16 as i16
    };
    let mask = _mm256_set1_epi16(pattern);
    let n = a.len();
    let pa = a.as_mut_ptr();
    let pb = b.as_mut_ptr();
    let mut i = 0;
    // SAFETY: AVX2 is active via target_feature; all unaligned 32-byte loads
    // and stores remain within `0..n` on disjoint slices.
    unsafe {
        while i + 64 <= n {
            let va0 = _mm256_loadu_si256(pa.add(i).cast::<__m256i>());
            let vb0 = _mm256_loadu_si256(pb.add(i).cast::<__m256i>());
            let va1 = _mm256_loadu_si256(pa.add(i + 32).cast::<__m256i>());
            let vb1 = _mm256_loadu_si256(pb.add(i + 32).cast::<__m256i>());
            let diff0 = _mm256_and_si256(_mm256_xor_si256(va0, vb0), mask);
            let diff1 = _mm256_and_si256(_mm256_xor_si256(va1, vb1), mask);
            _mm256_storeu_si256(pa.add(i).cast::<__m256i>(), _mm256_xor_si256(va0, diff0));
            _mm256_storeu_si256(pb.add(i).cast::<__m256i>(), _mm256_xor_si256(vb0, diff0));
            _mm256_storeu_si256(
                pa.add(i + 32).cast::<__m256i>(),
                _mm256_xor_si256(va1, diff1),
            );
            _mm256_storeu_si256(
                pb.add(i + 32).cast::<__m256i>(),
                _mm256_xor_si256(vb1, diff1),
            );
            i += 64;
        }
        if i + 32 <= n {
            let va = _mm256_loadu_si256(pa.add(i).cast::<__m256i>());
            let vb = _mm256_loadu_si256(pb.add(i).cast::<__m256i>());
            let diff = _mm256_and_si256(_mm256_xor_si256(va, vb), mask);
            _mm256_storeu_si256(pa.add(i).cast::<__m256i>(), _mm256_xor_si256(va, diff));
            _mm256_storeu_si256(pb.add(i).cast::<__m256i>(), _mm256_xor_si256(vb, diff));
            i += 32;
        }
    }
    if i < n {
        // SAFETY: SSE2 is mandatory on x86_64.
        unsafe { swap_stride2_sse2(&mut a[i..], &mut b[i..], start_offset) };
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn swap_stride2_sse2(a: &mut [u8], b: &mut [u8], start_offset: usize) {
    use std::arch::x86_64::{
        __m128i, _mm_and_si128, _mm_loadu_si128, _mm_set1_epi16, _mm_storeu_si128, _mm_xor_si128,
    };

    let pattern = if start_offset == 0 {
        0x00FF_u16 as i16
    } else {
        0xFF00_u16 as i16
    };
    let n = a.len();
    let pa = a.as_mut_ptr();
    let pb = b.as_mut_ptr();
    let mut i = 0;
    // SAFETY: SSE2 is mandatory on x86_64; all unaligned 16-byte loads and
    // stores stay within `0..n` on disjoint slices.
    unsafe {
        let mask = _mm_set1_epi16(pattern);
        while i + 16 <= n {
            let va = _mm_loadu_si128(pa.add(i).cast::<__m128i>());
            let vb = _mm_loadu_si128(pb.add(i).cast::<__m128i>());
            let diff = _mm_and_si128(_mm_xor_si128(va, vb), mask);
            _mm_storeu_si128(pa.add(i).cast::<__m128i>(), _mm_xor_si128(va, diff));
            _mm_storeu_si128(pb.add(i).cast::<__m128i>(), _mm_xor_si128(vb, diff));
            i += 16;
        }
    }
    swap_stride2_tail(&mut a[i..], &mut b[i..], start_offset);
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
fn swap_stride2_scalar(a: &mut [u8], b: &mut [u8], start_offset: usize) {
    let mask_bytes = if start_offset == 0 {
        [0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00]
    } else {
        [0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF]
    };
    let mask = u64::from_ne_bytes(mask_bytes);
    let (a_chunks, a_rem) = a.as_chunks_mut::<8>();
    let (b_chunks, b_rem) = b.as_chunks_mut::<8>();
    for (ac, bc) in a_chunks.iter_mut().zip(b_chunks.iter_mut()) {
        let va = u64::from_ne_bytes(*ac);
        let vb = u64::from_ne_bytes(*bc);
        let diff = (va ^ vb) & mask;
        *ac = (va ^ diff).to_ne_bytes();
        *bc = (vb ^ diff).to_ne_bytes();
    }
    swap_stride2_tail(a_rem, b_rem, start_offset);
}

#[inline]
fn swap_stride2_tail(a: &mut [u8], b: &mut [u8], start_offset: usize) {
    let limit = a.len().min(b.len());
    let mut i = start_offset;
    while i < limit {
        std::mem::swap(&mut a[i], &mut b[i]);
        i += 2;
    }
}

fn count_v4_payload_ones(payload_cipher: &[u8]) -> usize {
    let limit = payload_cipher.len() & !3;
    let slice = &payload_cipher[..limit];

    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on aarch64.
        unsafe { count_ones_neon(slice) }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 availability verified above.
            return unsafe { count_ones_avx2(slice) };
        }
        if std::arch::is_x86_feature_detected!("popcnt") {
            // SAFETY: POPCNT availability verified above.
            return unsafe { count_ones_popcnt(slice) };
        }
        count_ones_scalar(slice)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        count_ones_scalar(slice)
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn count_ones_neon(bytes: &[u8]) -> usize {
    use std::arch::aarch64::{
        vaddlvq_u32, vaddq_u8, vcntq_u8, vdupq_n_u8, vdupq_n_u32, vld1q_u8, vpadalq_u16, vpaddlq_u8,
    };

    let n = bytes.len();
    let ptr = bytes.as_ptr();
    let mut i = 0;
    let mut total = 0usize;
    // SAFETY: NEON is mandatory on aarch64; all loads stay within `0..n`.
    // Each `u8` lane in `acc8` gains at most `4 * 8 = 32` per 64-byte step, so
    // accumulating 7 steps (448 bytes) stays <= 224 < 255 before widening.
    unsafe {
        let mut acc32 = vdupq_n_u32(0);
        while i + 64 <= n {
            let mut acc8 = vdupq_n_u8(0);
            let mut steps = 0;
            while steps < 7 && i + 64 <= n {
                let c0 = vcntq_u8(vld1q_u8(ptr.add(i)));
                let c1 = vcntq_u8(vld1q_u8(ptr.add(i + 16)));
                let c2 = vcntq_u8(vld1q_u8(ptr.add(i + 32)));
                let c3 = vcntq_u8(vld1q_u8(ptr.add(i + 48)));
                acc8 = vaddq_u8(acc8, vaddq_u8(vaddq_u8(c0, c1), vaddq_u8(c2, c3)));
                i += 64;
                steps += 1;
            }
            acc32 = vpadalq_u16(acc32, vpaddlq_u8(acc8));
        }
        while i + 16 <= n {
            let c = vcntq_u8(vld1q_u8(ptr.add(i)));
            acc32 = vpadalq_u16(acc32, vpaddlq_u8(c));
            i += 16;
        }
        total += vaddlvq_u32(acc32) as usize;
    }
    total + count_ones_scalar(&bytes[i..])
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn count_ones_avx2(bytes: &[u8]) -> usize {
    use std::arch::x86_64::{
        __m256i, _mm256_add_epi8, _mm256_add_epi64, _mm256_and_si256, _mm256_extract_epi64,
        _mm256_loadu_si256, _mm256_sad_epu8, _mm256_set1_epi8, _mm256_setr_epi8,
        _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_srli_epi16,
    };

    // 4-bit nibble popcount lookup table duplicated across both 128-bit lanes.
    let lut = _mm256_setr_epi8(
        0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4, 0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3,
        3, 4,
    );
    let low_mask = _mm256_set1_epi8(0x0f);
    let zero = _mm256_setzero_si256();
    let mut acc64 = zero;

    let n = bytes.len();
    let ptr = bytes.as_ptr();
    let mut i = 0;
    // SAFETY: AVX2 is active via target_feature; all loads stay within `0..n`.
    // Each `u8` lane in `local` gains at most 8 per 32-byte vector; 31 vectors
    // stay <= 248 < 255 before horizontal SAD into 64-bit accumulators.
    unsafe {
        while i + 32 <= n {
            let mut local = zero;
            let mut iters = 0;
            while iters < 31 && i + 32 <= n {
                let v = _mm256_loadu_si256(ptr.add(i).cast::<__m256i>());
                let lo = _mm256_and_si256(v, low_mask);
                let hi = _mm256_and_si256(_mm256_srli_epi16(v, 4), low_mask);
                let cnt =
                    _mm256_add_epi8(_mm256_shuffle_epi8(lut, lo), _mm256_shuffle_epi8(lut, hi));
                local = _mm256_add_epi8(local, cnt);
                i += 32;
                iters += 1;
            }
            acc64 = _mm256_add_epi64(acc64, _mm256_sad_epu8(local, zero));
        }
    }
    let total = (_mm256_extract_epi64(acc64, 0) as u64)
        .wrapping_add(_mm256_extract_epi64(acc64, 1) as u64)
        .wrapping_add(_mm256_extract_epi64(acc64, 2) as u64)
        .wrapping_add(_mm256_extract_epi64(acc64, 3) as u64) as usize;
    total + count_ones_scalar(&bytes[i..])
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "popcnt")]
unsafe fn count_ones_popcnt(bytes: &[u8]) -> usize {
    count_ones_scalar(bytes)
}

#[inline]
fn count_ones_scalar(bytes: &[u8]) -> usize {
    let (chunks, rem) = bytes.as_chunks::<8>();
    let mut sum = 0usize;
    for chunk in chunks {
        sum += u64::from_ne_bytes(*chunk).count_ones() as usize;
    }
    for byte in rem {
        sum += byte.count_ones() as usize;
    }
    sum
}

fn fill_v4_bit_count_padding(padding: &mut [u8], one_bits: usize) {
    let total_bits = 8 * padding.len();
    if one_bits > total_bits {
        rand::rng().fill_bytes(padding);
        return;
    }
    let mut bitset = vec![0u8; total_bits];
    for slot in bitset.iter_mut().take(one_bits) {
        *slot = 1;
    }
    // Fisher-Yates shuffle
    for i in (1..total_bits).rev() {
        let j = (rand::random::<u64>() % (i as u64 + 1)) as usize;
        bitset.swap(i, j);
    }
    padding.fill(0);
    for (i, bit) in bitset.into_iter().enumerate() {
        if bit == 1 {
            padding[i / 8] |= 1 << (i % 8);
        }
    }
}

fn fill_v4_padding(padding: &mut [u8], payload_cipher: &[u8]) {
    let padding_length = padding.len();
    if padding_length == 0 {
        return;
    }
    let payload_ones = count_v4_payload_ones(payload_cipher);
    let payload_bits = 8 * (payload_cipher.len() & !3);
    let payload_zeros = payload_bits - payload_ones;
    if payload_zeros == 0 {
        rand::rng().fill_bytes(padding);
        return;
    }
    let ratio = payload_ones as f64 / payload_zeros as f64;
    if ratio <= 0.5 || ratio >= 1.6 {
        rand::rng().fill_bytes(padding);
        return;
    }
    let target_base = if payload_zeros < payload_ones {
        0.4
    } else {
        1.6
    };
    let target_ratio = target_base + rand::random::<f64>() / 10.0;
    let total_bits = 8 * (padding_length + (payload_cipher.len() & !3));
    let target_ones_f =
        total_bits as f64 * (target_ratio / (target_ratio + 1.0)) - payload_ones as f64;
    if !target_ones_f.is_finite() || target_ones_f < 0.0 {
        rand::rng().fill_bytes(padding);
        return;
    }
    let target_ones = target_ones_f as usize;
    if target_ones > 8 * padding_length {
        rand::rng().fill_bytes(padding);
        return;
    }
    fill_v4_bit_count_padding(padding, target_ones);
}

#[derive(Clone, Copy)]
struct PendingFrame {
    padding_len: usize,
    payload_len: usize,
}

enum DecryptStep {
    NeedMore(usize),
    Frame { delivered: usize },
    ZeroClose,
}

pub struct SnellConn {
    raw: AnyStream,
    psk: Vec<u8>,
    preserve_frame_boundaries: bool,
    reuse_shutdown: bool,
    enc_aead: LessSafeKey,
    enc_nonce: [u8; NONCE_SIZE],
    salt: [u8; SALT_SIZE],
    salt_sent: bool,
    initial_padding: usize,
    dec_aead: Option<LessSafeKey>,
    dec_nonce: [u8; NONCE_SIZE],
    rx_raw: Vec<u8>,
    rx_raw_pos: usize,
    rx_raw_len: usize,
    pending_frame: Option<PendingFrame>,
    r_plain: Vec<u8>,
    r_plain_pos: usize,
    pending_read_err: Option<io::Error>,
    reply_done: bool,
    read_eof: bool,
    zero_received: bool,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    write_plain: Option<Vec<u8>>,
    flushed_write_plain: Option<Vec<u8>>,
    write_closed: bool,
    shutdown_started: bool,
    shutdown_failed: bool,
}

impl SnellConn {
    fn new_with_mode(raw: AnyStream, psk: &[u8], preserve_frame_boundaries: bool) -> Result<Self> {
        let mut salt = [0u8; SALT_SIZE];
        rand::rng().fill_bytes(&mut salt);
        let key = derive_v4_key(psk, &salt)?;
        Ok(Self {
            raw,
            psk: psk.to_vec(),
            preserve_frame_boundaries,
            reuse_shutdown: false,
            enc_aead: aead(&key)?,
            enc_nonce: [0u8; NONCE_SIZE],
            salt,
            salt_sent: false,
            initial_padding: INITIAL_PAD_MIN + (rand::random::<u32>() as usize % INITIAL_PAD_SPAN),
            dec_aead: None,
            dec_nonce: [0u8; NONCE_SIZE],
            rx_raw: Vec::new(),
            rx_raw_pos: 0,
            rx_raw_len: 0,
            pending_frame: None,
            r_plain: Vec::new(),
            r_plain_pos: 0,
            pending_read_err: None,
            reply_done: false,
            read_eof: false,
            zero_received: false,
            tx_buf: Vec::new(),
            tx_pos: 0,
            write_plain: None,
            flushed_write_plain: None,
            write_closed: false,
            shutdown_started: false,
            shutdown_failed: false,
        })
    }

    pub(super) fn new(raw: AnyStream, psk: &[u8]) -> Result<Self> {
        Self::new_with_mode(raw, psk, false)
    }

    pub fn new_for_udp(raw: AnyStream, psk: &[u8]) -> Result<Self> {
        Self::new_with_mode(raw, psk, true)
    }

    async fn new_ech_inner(
        raw: AnyStream,
        psk: &[u8],
        nonce: [u8; 16],
        preface: [u8; 56],
        request: &[u8],
        reuse: bool,
        preserve_frame_boundaries: bool,
    ) -> Result<Self> {
        let key = derive_v4_key(psk, &nonce)?;
        let mut connection = Self {
            raw,
            psk: psk.to_vec(),
            preserve_frame_boundaries,
            reuse_shutdown: reuse,
            enc_aead: aead(&key)?,
            enc_nonce: [0u8; NONCE_SIZE],
            salt: nonce,
            salt_sent: true,
            initial_padding: 0,
            dec_aead: None,
            dec_nonce: [0u8; NONCE_SIZE],
            rx_raw: Vec::new(),
            rx_raw_pos: 0,
            rx_raw_len: 0,
            pending_frame: None,
            r_plain: Vec::new(),
            r_plain_pos: 0,
            pending_read_err: None,
            reply_done: true, // Identity v2 has its own strict reply decoder.
            read_eof: false,
            zero_received: false,
            tx_buf: Vec::new(),
            tx_pos: 0,
            write_plain: None,
            flushed_write_plain: None,
            write_closed: false,
            shutdown_started: false,
            shutdown_failed: false,
        };
        let budget = 0x491usize.saturating_sub(request.len());
        let padding = if budget == 0 {
            0
        } else {
            rand::rng().random_range(1..=budget)
        };
        connection
            .write_frame_async(&preface, request, padding, true)
            .await?;
        connection.raw.flush().await?;
        Ok(connection)
    }

    pub(super) async fn new_ech(
        raw: AnyStream,
        psk: &[u8],
        nonce: [u8; 16],
        preface: [u8; 56],
        request: &[u8],
        reuse: bool,
    ) -> Result<Self> {
        Self::new_ech_inner(raw, psk, nonce, preface, request, reuse, false).await
    }

    pub(super) async fn new_ech_udp(
        raw: AnyStream,
        psk: &[u8],
        nonce: [u8; 16],
        preface: [u8; 56],
        request: &[u8],
    ) -> Result<Self> {
        Self::new_ech_inner(raw, psk, nonce, preface, request, false, true).await
    }

    pub(super) fn ech_zero_received(&self) -> bool {
        self.read_eof && self.r_plain_pos == self.r_plain.len() && self.zero_received
    }

    pub(super) fn ech_write_closed(&self) -> bool {
        self.write_closed
    }

    pub(super) async fn ech_begin_reuse(&mut self, host: &str, port: u16) -> Result<()> {
        anyhow::ensure!(
            self.ech_zero_received() && self.r_plain_pos == self.r_plain.len(),
            "Snell connection has unread bytes"
        );
        self.read_eof = false;
        self.zero_received = false;
        self.pending_read_err = None;
        self.write_closed = false;
        self.shutdown_started = false;
        self.shutdown_failed = false;
        self.write_plain = None;
        self.flushed_write_plain = None;
        self.write_connect_header(host, port, true).await?;
        self.raw.flush().await?;
        Ok(())
    }

    pub(super) fn ech_input_ready_now(&mut self) -> bool {
        if self.r_plain_pos < self.r_plain.len()
            || self.rx_available() > 0
            || self.pending_frame.is_some()
            || self.pending_read_err.is_some()
        {
            return true;
        }
        let mut cx = TaskContext::from_waker(Waker::noop());
        let mut byte = [0];
        let mut buf = ReadBuf::new(&mut byte);
        Pin::new(&mut self.raw)
            .poll_read(&mut cx, &mut buf)
            .is_ready()
    }

    pub(super) async fn ech_input_ready(&mut self) -> bool {
        self.ech_input_ready_now()
    }

    pub async fn write_udp_header(&mut self) -> Result<()> {
        self.write_all_framed(&[0x01, CMD_UDP, 0x00]).await
    }

    pub(super) async fn write_connect_header(
        &mut self,
        host: &str,
        port: u16,
        reuse: bool,
    ) -> Result<()> {
        if host.is_empty() {
            bail!("snell host is empty");
        }
        if host.len() > 255 {
            bail!("snell host too long");
        }
        let mut hdr = Vec::with_capacity(6 + host.len());
        hdr.push(0x01); // HeaderVersion
        hdr.push(if reuse { CMD_CONNECT_V2 } else { CMD_CONNECT });
        hdr.push(0); // empty client id
        hdr.push(host.len() as u8);
        hdr.extend_from_slice(host.as_bytes());
        hdr.extend_from_slice(&port.to_be_bytes());
        self.write_all_framed(&hdr).await
    }

    async fn write_all_framed(&mut self, data: &[u8]) -> Result<()> {
        let mut offset = 0;
        while offset < data.len() {
            let end = (offset + MAX_PAYLOAD).min(data.len());
            let padding_len = if self.salt_sent {
                0
            } else {
                self.initial_padding
            };
            self.write_frame_async(&[], &data[offset..end], padding_len, false)
                .await?;
            offset = end;
        }
        Ok(())
    }

    async fn write_frame_async(
        &mut self,
        preface: &[u8],
        payload: &[u8],
        padding_len: usize,
        random_padding: bool,
    ) -> Result<()> {
        self.encode_frame(preface, payload, padding_len, random_padding)?;
        std::future::poll_fn(|cx| self.poll_flush_tx(cx)).await?;
        Ok(())
    }

    fn encode_frame(
        &mut self,
        preface: &[u8],
        payload: &[u8],
        padding_len: usize,
        random_padding: bool,
    ) -> Result<()> {
        self.tx_buf.clear();
        self.tx_pos = 0;
        self.append_frame(preface, payload, padding_len, random_padding)
    }

    fn append_frame(
        &mut self,
        preface: &[u8],
        payload: &[u8],
        padding_len: usize,
        random_padding: bool,
    ) -> Result<()> {
        if payload.len() > MAX_PAYLOAD || padding_len > MAX_PAYLOAD {
            bail!("snell frame too large");
        }
        let mut header = [0u8; HEADER_PLAIN];
        header[0] = 4;
        header[3..5].copy_from_slice(&(padding_len as u16).to_be_bytes());
        header[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());

        // The whole frame is sealed in the persistent TX buffer and sent in one write:
        // [preface] | [salt] | header | padding | payload.
        let salt_len = if self.salt_sent { 0 } else { SALT_SIZE };
        let payload_cipher_len = if payload.is_empty() {
            0
        } else {
            payload.len() + TAG_SIZE
        };
        let total_len = preface.len() + salt_len + HEADER_CIPHER + padding_len + payload_cipher_len;
        self.tx_buf.reserve(total_len);
        self.tx_buf.extend_from_slice(preface);
        if !self.salt_sent {
            self.tx_buf.extend_from_slice(&self.salt);
            self.salt_sent = true;
        }
        let header_start = self.tx_buf.len();
        self.tx_buf.extend_from_slice(&header);
        seal_appending(
            &self.enc_aead,
            &mut self.enc_nonce,
            &mut self.tx_buf,
            header_start,
        )
        .map_err(|error| anyhow::anyhow!("snell seal header: {error}"))?;
        let padding_start = self.tx_buf.len();
        let payload_start = padding_start + padding_len;
        if padding_len > 0 {
            self.tx_buf.resize(payload_start, 0);
        }
        if !payload.is_empty() {
            self.tx_buf.extend_from_slice(payload);
            seal_appending(
                &self.enc_aead,
                &mut self.enc_nonce,
                &mut self.tx_buf,
                payload_start,
            )
            .map_err(|error| anyhow::anyhow!("snell seal payload: {error}"))?;
        }
        if padding_len > 0 {
            let (head, payload_cipher) = self.tx_buf.split_at_mut(payload_start);
            let padding = &mut head[padding_start..];
            if random_padding {
                rand::rng().fill_bytes(padding);
            } else {
                fill_v4_padding(padding, payload_cipher);
            }
            swap_padding(padding, payload_cipher);
        }
        Ok(())
    }

    fn poll_flush_tx(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        while self.tx_pos < self.tx_buf.len() {
            match Pin::new(&mut self.raw).poll_write(cx, &self.tx_buf[self.tx_pos..]) {
                Poll::Ready(Ok(0)) => {
                    self.tx_buf.clear();
                    self.tx_pos = 0;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "snell write zero",
                    )));
                }
                Poll::Ready(Ok(written)) => self.tx_pos += written,
                Poll::Ready(Err(error)) => {
                    self.tx_buf.clear();
                    self.tx_pos = 0;
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_buf.clear();
        self.tx_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn rx_available(&self) -> usize {
        self.rx_raw_len - self.rx_raw_pos
    }

    fn poll_fill_rx(&mut self, cx: &mut TaskContext<'_>, needed: usize) -> Poll<io::Result<usize>> {
        let available = self.rx_available();
        if available == 0 {
            self.rx_raw_pos = 0;
            self.rx_raw_len = 0;
        } else if self.rx_raw_pos > 0
            && (self.rx_raw.len() - self.rx_raw_len < needed.saturating_sub(available)
                || self.rx_raw.len() - self.rx_raw_len < RX_BUF_COMPACT_THRESHOLD)
        {
            self.rx_raw.copy_within(self.rx_raw_pos..self.rx_raw_len, 0);
            self.rx_raw_len = available;
            self.rx_raw_pos = 0;
        }
        let min_cap = needed.max(RX_BUF_INITIAL_CAP);
        if self.rx_raw.len() < min_cap {
            self.rx_raw.resize(min_cap, 0);
        }
        let mut read_buf = ReadBuf::new(&mut self.rx_raw[self.rx_raw_len..]);
        match Pin::new(&mut self.raw).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                self.rx_raw_len += n;
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn try_decrypt_one_into(&mut self, out: &mut ReadBuf<'_>) -> io::Result<DecryptStep> {
        if self.dec_aead.is_none() {
            if self.rx_available() < SALT_SIZE {
                return Ok(DecryptStep::NeedMore(SALT_SIZE));
            }
            let salt = &self.rx_raw[self.rx_raw_pos..self.rx_raw_pos + SALT_SIZE];
            let key = derive_v4_key(&self.psk, salt).map_err(io::Error::other)?;
            self.dec_aead = Some(aead(&key).map_err(io::Error::other)?);
            self.rx_raw_pos += SALT_SIZE;
        }

        let frame = match self.pending_frame {
            Some(frame) => frame,
            None => {
                if self.rx_available() < HEADER_CIPHER {
                    return Ok(DecryptStep::NeedMore(HEADER_CIPHER));
                }
                let cipher = self.dec_aead.as_ref().expect("snell decryptor initialized");
                let header_slice =
                    &mut self.rx_raw[self.rx_raw_pos..self.rx_raw_pos + HEADER_CIPHER];
                let header = open_in_place(cipher, &mut self.dec_nonce, header_slice)
                    .map_err(|error| io::Error::other(format!("snell open header: {error}")))?;
                if header[0] != 4 {
                    return Err(io::Error::other("snell invalid frame header"));
                }
                let padding_len = u16::from_be_bytes([header[3], header[4]]) as usize;
                let payload_len = u16::from_be_bytes([header[5], header[6]]) as usize;
                self.rx_raw_pos += HEADER_CIPHER;
                if payload_len == 0 {
                    if padding_len != 0 {
                        return Err(io::Error::other("snell zero chunk with padding"));
                    }
                    self.zero_received = true;
                    return Ok(DecryptStep::ZeroClose);
                }
                if payload_len > MAX_PAYLOAD || padding_len > MAX_PAYLOAD {
                    return Err(io::Error::other("snell frame too large"));
                }
                let frame = PendingFrame {
                    padding_len,
                    payload_len,
                };
                self.pending_frame = Some(frame);
                frame
            }
        };

        let body_wire_len = frame.padding_len + frame.payload_len + TAG_SIZE;
        if self.rx_available() < body_wire_len {
            return Ok(DecryptStep::NeedMore(body_wire_len));
        }
        let body_start = self.rx_raw_pos;
        let body_end = body_start + body_wire_len;
        let cipher = self.dec_aead.as_ref().expect("snell decryptor initialized");
        let body = &mut self.rx_raw[body_start..body_end];
        let (padding, payload_cipher) = body.split_at_mut(frame.padding_len);
        if frame.padding_len > 0 {
            swap_padding(padding, payload_cipher);
        }
        let plain = open_in_place(cipher, &mut self.dec_nonce, payload_cipher)
            .map_err(|error| io::Error::other(format!("snell open payload: {error}")))?;
        self.rx_raw_pos = body_end;
        self.pending_frame = None;

        let mut payload: &[u8] = plain;
        if !self.reply_done {
            let Some((&status, rest)) = payload.split_first() else {
                return Err(io::Error::other("snell empty reply frame"));
            };
            self.reply_done = true;
            match status {
                RESP_TUNNEL | RESP_PONG => {}
                RESP_ERROR => {
                    self.read_eof = true;
                    return Err(io::Error::other(ReplyError::Rejected));
                }
                other => {
                    self.read_eof = true;
                    return Err(io::Error::other(ReplyError::Unknown(other)));
                }
            }
            payload = rest;
        }

        let n = out.remaining().min(payload.len());
        out.put_slice(&payload[..n]);
        if n < payload.len() {
            self.r_plain.clear();
            self.r_plain.extend_from_slice(&payload[n..]);
            self.r_plain_pos = 0;
        }
        Ok(DecryptStep::Frame { delivered: n })
    }

    #[cfg(test)]
    pub(super) fn tx_buf_ptr_and_cap(&self) -> (usize, usize) {
        (self.tx_buf.as_ptr() as usize, self.tx_buf.capacity())
    }
}

impl AsyncRead for SnellConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        let mut written = 0usize;

        if this.r_plain_pos < this.r_plain.len() {
            let n = buf.remaining().min(this.r_plain.len() - this.r_plain_pos);
            buf.put_slice(&this.r_plain[this.r_plain_pos..this.r_plain_pos + n]);
            this.r_plain_pos += n;
            written += n;
            if this.r_plain_pos == this.r_plain.len() {
                this.r_plain.clear();
                this.r_plain_pos = 0;
            }
            if this.preserve_frame_boundaries || buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
        }

        if this.pending_read_err.is_some() {
            if written > 0 {
                return Poll::Ready(Ok(()));
            }
            return Poll::Ready(Err(this.pending_read_err.take().unwrap()));
        }

        loop {
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }
            match this.try_decrypt_one_into(buf) {
                Ok(DecryptStep::Frame { delivered }) => {
                    written += delivered;
                    if written > 0 && (this.preserve_frame_boundaries || buf.remaining() == 0) {
                        return Poll::Ready(Ok(()));
                    }
                }
                Ok(DecryptStep::ZeroClose) => {
                    this.read_eof = true;
                    if !this.reply_done {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            ReplyError::Closed,
                        )));
                    }
                    return Poll::Ready(Ok(()));
                }
                Ok(DecryptStep::NeedMore(needed)) => {
                    if written > 0 {
                        return Poll::Ready(Ok(()));
                    }
                    match this.poll_fill_rx(cx, needed) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(0)) => {
                            this.read_eof = true;
                            if this.pending_frame.is_some() {
                                return Poll::Ready(Err(io::Error::other(
                                    "snell read frame body: unexpected eof",
                                )));
                            }
                            if this.rx_available() > 0 {
                                let msg = if this.dec_aead.is_none() {
                                    "snell truncated server salt"
                                } else {
                                    "snell truncated frame header"
                                };
                                return Poll::Ready(Err(io::Error::other(msg)));
                            }
                            if !this.reply_done {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    ReplyError::Closed,
                                )));
                            }
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Ok(_)) => {}
                    }
                }
                Err(error) => {
                    if written > 0 {
                        this.pending_read_err = Some(error);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(error));
                }
            }
        }
    }
}

impl AsyncWrite for SnellConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.shutdown_started || this.write_closed || this.shutdown_failed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "snell write side is closed",
            )));
        }
        match this.poll_flush_tx(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => {
                this.write_plain = None;
                this.flushed_write_plain = None;
                return Poll::Ready(Err(error));
            }
            Poll::Ready(Ok(())) => {
                if this.write_plain.is_some() {
                    return Poll::Ready(finish_pending_write(&mut this.write_plain, buf, "snell"));
                }
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(flushed) = this.flushed_write_plain.take()
            && buf.starts_with(&flushed)
        {
            return Poll::Ready(Ok(flushed.len()));
        }
        // Coalesce up to 128 KiB of plaintext into consecutive Snell frames so
        // bulk relay transfers emit a single write syscall instead of one per 16 KiB frame.
        const MAX_COALESCED_WRITE: usize = 128 * 1024;
        let accepted = buf.len().min(MAX_COALESCED_WRITE);
        this.tx_buf.clear();
        this.tx_pos = 0;
        let mut offset = 0usize;
        while offset < accepted {
            let chunk_len = (accepted - offset).min(MAX_PAYLOAD);
            let padding_len = if this.salt_sent {
                0
            } else {
                this.initial_padding
            };
            if let Err(error) =
                this.append_frame(&[], &buf[offset..offset + chunk_len], padding_len, false)
            {
                return Poll::Ready(Err(io::Error::other(error.to_string())));
            }
            offset += chunk_len;
        }
        match this.poll_flush_tx(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(accepted)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => {
                this.write_plain = Some(buf[..accepted].to_vec());
                Poll::Pending
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match this.poll_flush_tx(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => {
                this.write_plain = None;
                this.flushed_write_plain = None;
                if this.shutdown_started {
                    this.shutdown_failed = true;
                }
                return Poll::Ready(Err(error));
            }
            Poll::Ready(Ok(())) => {
                if let Some(plain) = this.write_plain.take() {
                    this.flushed_write_plain = Some(plain);
                }
            }
        }
        match Pin::new(&mut this.raw).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                if this.shutdown_started {
                    this.write_closed = true;
                    this.flushed_write_plain = None;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                if this.shutdown_started {
                    this.shutdown_failed = true;
                }
                Poll::Ready(Err(error))
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.shutdown_failed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "snell shutdown failed",
            )));
        }
        if this.write_closed {
            return Poll::Ready(Ok(()));
        }
        match this.poll_flush_tx(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => {
                this.write_plain = None;
                this.flushed_write_plain = None;
                if this.shutdown_started {
                    this.shutdown_failed = true;
                }
                return Poll::Ready(Err(error));
            }
            Poll::Ready(Ok(())) => {
                this.write_plain = None;
                this.flushed_write_plain = None;
            }
        }
        if this.reuse_shutdown {
            if !this.shutdown_started {
                this.shutdown_started = true;
                if let Err(error) = this.encode_frame(&[], &[], 0, false) {
                    this.shutdown_failed = true;
                    return Poll::Ready(Err(io::Error::other(error.to_string())));
                }
                match this.poll_flush_tx(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => {
                        this.shutdown_failed = true;
                        return Poll::Ready(Err(error));
                    }
                    Poll::Ready(Ok(())) => {}
                }
            }
            return match Pin::new(&mut this.raw).poll_flush(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(())) => {
                    this.write_closed = true;
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(error)) => {
                    this.shutdown_failed = true;
                    Poll::Ready(Err(error))
                }
            };
        }
        match Pin::new(&mut this.raw).poll_shutdown(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                this.write_closed = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }
}

#[cfg(feature = "bench-internals")]
pub mod bench {
    use super::*;
    use crate::bench::MemoryIo;
    use std::sync::Arc;

    const KEY: [u8; 16] = [0x11; 16];

    /// A stream past its handshake: both directions share `KEY`, the salts are
    /// exchanged and the reply byte is consumed, so every frame is a
    /// steady-state frame without padding.
    fn keyed_conn(io: MemoryIo) -> SnellConn {
        SnellConn {
            raw: AnyStream::new(io),
            psk: Vec::new(),
            preserve_frame_boundaries: false,
            reuse_shutdown: false,
            enc_aead: aead(&KEY).unwrap(),
            enc_nonce: [0; NONCE_SIZE],
            salt: [0; SALT_SIZE],
            salt_sent: true,
            initial_padding: 0,
            dec_aead: Some(aead(&KEY).unwrap()),
            dec_nonce: [0; NONCE_SIZE],
            rx_raw: Vec::new(),
            rx_raw_pos: 0,
            rx_raw_len: 0,
            pending_frame: None,
            r_plain: Vec::new(),
            r_plain_pos: 0,
            pending_read_err: None,
            reply_done: true,
            read_eof: false,
            zero_received: false,
            tx_buf: Vec::new(),
            tx_pos: 0,
            write_plain: None,
            flushed_write_plain: None,
            write_closed: false,
            shutdown_started: false,
            shutdown_failed: false,
        }
    }

    fn write_frames(conn: &mut SnellConn, payload: &[u8], frames: usize) -> usize {
        let mut cx = TaskContext::from_waker(Waker::noop());
        let mut written = 0;
        for _ in 0..frames {
            let mut offset = 0;
            while offset < payload.len() {
                match Pin::new(&mut *conn).poll_write(&mut cx, &payload[offset..]) {
                    Poll::Ready(Ok(n)) if n > 0 => {
                        offset += n;
                        written += n;
                    }
                    other => panic!("in-memory bench write did not complete: {other:?}"),
                }
            }
        }
        written
    }

    /// Writes `frames` payloads through the stream's `AsyncWrite`.
    pub fn encode_frames(payload: &[u8], frames: usize) -> usize {
        write_frames(&mut keyed_conn(MemoryIo::sink()), payload, frames)
    }

    /// The wire `encode_frames` produces, as input for `decode_frames`.
    pub fn wire_frames(payload: &[u8], frames: usize) -> Arc<[u8]> {
        let (io, wire) = MemoryIo::recorder();
        write_frames(&mut keyed_conn(io), payload, frames);
        Arc::from(wire.lock().unwrap().as_slice())
    }

    /// Reads `wire` through the stream's `AsyncRead` until EOF.
    pub fn decode_frames(wire: Arc<[u8]>) -> usize {
        let mut conn = keyed_conn(MemoryIo::source(wire));
        let mut cx = TaskContext::from_waker(Waker::noop());
        let mut buf = vec![0u8; 16 * 1024];
        let mut total = 0;
        loop {
            let mut read = ReadBuf::new(&mut buf);
            match Pin::new(&mut conn).poll_read(&mut cx, &mut read) {
                Poll::Ready(Ok(())) if read.filled().is_empty() => return total,
                Poll::Ready(Ok(())) => total += read.filled().len(),
                other => panic!("in-memory bench read did not complete: {other:?}"),
            }
        }
    }

    pub fn count_ones(payload: &[u8]) -> usize {
        count_v4_payload_ones(payload)
    }

    pub fn swap_padding_bench(padding: &mut [u8], payload: &mut [u8]) -> u8 {
        swap_padding(padding, payload);
        padding.first().copied().unwrap_or(0) ^ payload.first().copied().unwrap_or(0)
    }
}

#[cfg(test)]
mod simd_tests {
    use super::*;

    #[test]
    fn swap_stride2_matches_scalar_reference() {
        for start_offset in [0usize, 1] {
            for len in (0..=135).chain([255, 256, 257, 2048]) {
                for align in [0usize, 1, 3, 7, 15, 17] {
                    let mut a_ref: Vec<u8> = (0..len + align)
                        .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
                        .collect();
                    let mut b_ref: Vec<u8> = (0..len + align + 5)
                        .map(|i| (i as u8).wrapping_mul(53).wrapping_add(7))
                        .collect();
                    let mut a_simd = a_ref.clone();
                    let mut b_simd = b_ref.clone();

                    let mut idx = start_offset;
                    while idx < len {
                        std::mem::swap(&mut a_ref[align + idx], &mut b_ref[align + idx]);
                        idx += 2;
                    }
                    swap_stride2(
                        &mut a_simd[align..align + len],
                        &mut b_simd[align..align + len],
                        start_offset,
                    );
                    assert_eq!(
                        a_simd, a_ref,
                        "offset={start_offset} len={len} align={align}"
                    );
                    assert_eq!(
                        b_simd, b_ref,
                        "offset={start_offset} len={len} align={align}"
                    );
                }
            }
        }
    }

    #[test]
    fn count_v4_payload_ones_matches_scalar_reference() {
        for len in (0..=140).chain([447, 448, 452, 1024, 16_384, 16_387]) {
            let data: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(73).wrapping_add(0x5A))
                .collect();
            let expected: usize = data[..(len & !3)]
                .iter()
                .map(|b| b.count_ones() as usize)
                .sum();
            assert_eq!(count_v4_payload_ones(&data), expected, "len={len}");
        }
        let all_ones = vec![0xFFu8; 4096];
        assert_eq!(count_v4_payload_ones(&all_ones), 4096 * 8);
    }
}
