//! Zero-allocation, SIMD-accelerated Argon2id (`t=3, m=8 KiB, p=1, out=32`)
//! for Snell key derivation (RFC 9106 v0x13).
//!
//! All Snell versions derive a 32-byte key (v2+ / v6 take the first 16 bytes)
//! using identical Argon2id parameters: `m_cost = 8` (8 × 1 KiB blocks),
//! `t_cost = 3`, `p_cost = 1`, `version = 0x13`, `out_len = 32`. Keeping the
//! 8 KiB working memory on the stack eliminates per-handshake heap allocation,
//! and vectorizing the BlaMka `Block::compress` permutation (NEON on aarch64,
//! runtime-detected AVX2 on x86_64) accelerates connection setup.

use anyhow::{Result, bail};
use blake2::{Blake2b256, Blake2b512, Digest};

const BLOCK_WORDS: usize = 128;
const BLOCK_BYTES: usize = 1024;
const MEMORY_BLOCKS: usize = 8;
const PASSES: usize = 3;
const SYNC_POINTS: usize = 4;
const SEGMENT_LENGTH: usize = MEMORY_BLOCKS / SYNC_POINTS; // 2
const ARGON2ID_TYPE: u32 = 2;
const ARGON2_VERSION_13: u32 = 0x13;
const MIN_SALT_LEN: usize = 8;
const MAX_SALT_LEN: usize = u32::MAX as usize;
const MAX_PWD_LEN: usize = u32::MAX as usize;

#[derive(Clone, Copy)]
#[repr(align(64))]
struct Block([u64; BLOCK_WORDS]);

impl Block {
    const fn zero() -> Self {
        Self([0u64; BLOCK_WORDS])
    }

    fn load_le_bytes(&mut self, bytes: &[u8; BLOCK_BYTES]) {
        let (chunks, _) = bytes.as_chunks::<8>();
        for (dst, src) in self.0.iter_mut().zip(chunks.iter()) {
            *dst = u64::from_le_bytes(*src);
        }
    }

    fn write_le_bytes(&self, out: &mut [u8; BLOCK_BYTES]) {
        let (chunks, _) = out.as_chunks_mut::<8>();
        for (dst, &src) in chunks.iter_mut().zip(self.0.iter()) {
            *dst = src.to_le_bytes();
        }
    }

    fn xor_assign(&mut self, rhs: &Self) {
        for (dst, &src) in self.0.iter_mut().zip(rhs.0.iter()) {
            *dst ^= src;
        }
    }
}

/// Derives the 32-byte Snell key with Argon2id(`t=3, m=8 KiB, p=1, v=0x13`).
pub(crate) fn snell_argon2id_32(psk: &[u8], salt: &[u8]) -> Result<[u8; 32]> {
    if psk.len() > MAX_PWD_LEN {
        bail!("argon2: password too long");
    }
    if salt.len() < MIN_SALT_LEN {
        bail!("argon2: salt too short");
    }
    if salt.len() > MAX_SALT_LEN {
        bail!("argon2: salt too long");
    }

    // H0 = BLAKE2b-512(p, taglen, m, t, v, y, |P|, P, |S|, S, |K|=0, |X|=0)
    let h0: [u8; 64] = {
        let mut d = Blake2b512::new();
        d.update(1_u32.to_le_bytes()); // p = 1
        d.update(32_u32.to_le_bytes()); // taglen = 32
        d.update((MEMORY_BLOCKS as u32).to_le_bytes()); // m = 8
        d.update((PASSES as u32).to_le_bytes()); // t = 3
        d.update(ARGON2_VERSION_13.to_le_bytes());
        d.update(ARGON2ID_TYPE.to_le_bytes());
        d.update((psk.len() as u32).to_le_bytes());
        d.update(psk);
        d.update((salt.len() as u32).to_le_bytes());
        d.update(salt);
        d.update(0_u32.to_le_bytes()); // secret len = 0
        d.update(0_u32.to_le_bytes()); // associated data len = 0
        d.finalize().into()
    };

    let mut mem = [Block::zero(); MEMORY_BLOCKS];

    // Initialize blocks 0 and 1 via H'_1024(H0 || i_le32 || lane_le32).
    let mut block_bytes = [0u8; BLOCK_BYTES];
    for i in 0..2u32 {
        blake2b_long_1024(&h0, i, 0, &mut block_bytes);
        mem[i as usize].load_le_bytes(&block_bytes);
    }

    // Pass 0, Slice 0: blocks 0 and 1 are already filled; segment_length == 2,
    // so zero blocks remain in slice 0.
    // Pass 0, Slice 1 (Argon2i data-independent addressing):
    // input_block is constant for fixed (p=1, m=8, t=3, type=Argon2id), so the
    // reference indices for blocks 2 and 3 are precomputed once on first call.
    let slice1_refs = pass0_slice1_ref_indices();
    mem[2] = compress(&mem[1], &mem[slice1_refs[0]]);
    mem[3] = compress(&mem[2], &mem[slice1_refs[1]]);

    // Pass 0, Slices 2..4 (Argon2d data-dependent addressing, cur = 4..8).
    for slice in 2..SYNC_POINTS {
        for offset in 0..SEGMENT_LENGTH {
            let cur = slice * SEGMENT_LENGTH + offset;
            let prev = cur - 1;
            let ref_area = cur - 1;
            let ref_idx = index_alpha(mem[prev].0[0], ref_area, 0);
            mem[cur] = compress(&mem[prev], &mem[ref_idx]);
        }
    }

    // Passes 1 and 2 (Argon2d data-dependent addressing, v0x13 XOR overwrite).
    for _pass in 1..PASSES {
        for slice in 0..SYNC_POINTS {
            let start_pos = if slice + 1 == SYNC_POINTS {
                0
            } else {
                (slice + 1) * SEGMENT_LENGTH
            };
            for offset in 0..SEGMENT_LENGTH {
                let cur = slice * SEGMENT_LENGTH + offset;
                let prev = if cur == 0 { MEMORY_BLOCKS - 1 } else { cur - 1 };
                let ref_area = MEMORY_BLOCKS - SEGMENT_LENGTH + offset - 1;
                let ref_idx = index_alpha(mem[prev].0[0], ref_area, start_pos);
                let next = compress(&mem[prev], &mem[ref_idx]);
                mem[cur].xor_assign(&next);
            }
        }
    }

    // Finalize: H'_32(mem[7]) = BLAKE2b-256(32_le32 || mem[7]_le_bytes).
    mem[MEMORY_BLOCKS - 1].write_le_bytes(&mut block_bytes);
    let mut final_hash = Blake2b256::new();
    final_hash.update(32_u32.to_le_bytes());
    final_hash.update(block_bytes);
    let out: [u8; 32] = final_hash.finalize().into();
    Ok(out)
}

#[inline(always)]
fn index_alpha(rand: u64, reference_area_size: usize, start_position: usize) -> usize {
    let mut map = rand & 0xFFFF_FFFF;
    map = (map * map) >> 32;
    let relative = reference_area_size - 1 - ((reference_area_size as u64 * map) >> 32) as usize;
    (start_position + relative) % MEMORY_BLOCKS
}

/// Precomputes the fixed Argon2i reference block indices for pass 0, slice 1
/// (`cur = 2` and `cur = 3`), which depend only on `(m=8, t=3, p=1, Argon2id)`.
fn pass0_slice1_ref_indices() -> [usize; 2] {
    static REFS: std::sync::OnceLock<[usize; 2]> = std::sync::OnceLock::new();
    *REFS.get_or_init(|| {
        let zero = Block::zero();
        let mut input = Block::zero();
        input.0[0] = 0; // pass = 0
        input.0[1] = 0; // lane = 0
        input.0[2] = 1; // slice = 1
        input.0[3] = MEMORY_BLOCKS as u64;
        input.0[4] = PASSES as u64;
        input.0[5] = ARGON2ID_TYPE as u64;
        input.0[6] = 1; // counter = 1
        let mid = compress(&zero, &input);
        let addr = compress(&zero, &mid);
        let r0 = index_alpha(addr.0[0], SEGMENT_LENGTH - 1, 0);
        let r1 = index_alpha(addr.0[1], SEGMENT_LENGTH, 0);
        [r0, r1]
    })
}

/// RFC 9106 variable-length hash `H'` specialized for 1024-byte initial blocks.
fn blake2b_long_1024(h0: &[u8; 64], block_idx: u32, lane_idx: u32, out: &mut [u8; BLOCK_BYTES]) {
    let mut d = Blake2b512::new();
    d.update((BLOCK_BYTES as u32).to_le_bytes());
    d.update(h0);
    d.update(block_idx.to_le_bytes());
    d.update(lane_idx.to_le_bytes());
    let mut last: [u8; 64] = d.finalize().into();

    // 1024 = 30 * 32 + 64: write 32 bytes from the initial digest, 29 chained
    // 32-byte prefixes, then the full 64-byte final digest.
    out[..32].copy_from_slice(&last[..32]);
    let mut pos = 32;
    while pos < BLOCK_BYTES - 64 {
        last = Blake2b512::digest(last).into();
        out[pos..pos + 32].copy_from_slice(&last[..32]);
        pos += 32;
    }
    last = Blake2b512::digest(last).into();
    out[BLOCK_BYTES - 64..].copy_from_slice(&last);
}

#[inline]
fn compress(rhs: &Block, lhs: &Block) -> Block {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on aarch64.
        unsafe { compress_neon(rhs, lhs) }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 availability verified above.
            return unsafe { compress_avx2(rhs, lhs) };
        }
        compress_scalar(rhs, lhs)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        compress_scalar(rhs, lhs)
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn compress_neon(rhs: &Block, lhs: &Block) -> Block {
    use std::arch::aarch64::{
        uint64x2_t, vaddq_u64, veorq_u64, vextq_u64, vld1q_u64, vmovn_u64, vmull_u32,
        vreinterpretq_u32_u64, vreinterpretq_u64_u32, vrev64q_u32, vshlq_n_u64, vsriq_n_u64,
        vst1q_u64,
    };

    #[inline(always)]
    unsafe fn fblamka(x: uint64x2_t, y: uint64x2_t) -> uint64x2_t {
        // SAFETY: NEON intrinsics on aarch64.
        unsafe {
            let prod = vmull_u32(vmovn_u64(x), vmovn_u64(y));
            vaddq_u64(vaddq_u64(x, y), vshlq_n_u64::<1>(prod))
        }
    }

    #[inline(always)]
    unsafe fn g_pair(
        a: &mut uint64x2_t,
        b: &mut uint64x2_t,
        c: &mut uint64x2_t,
        d: &mut uint64x2_t,
    ) {
        // SAFETY: NEON intrinsics on aarch64.
        unsafe {
            *a = fblamka(*a, *b);
            let t = veorq_u64(*d, *a);
            *d = vreinterpretq_u64_u32(vrev64q_u32(vreinterpretq_u32_u64(t))); // rotr 32
            *c = fblamka(*c, *d);
            let t = veorq_u64(*b, *c);
            *b = vsriq_n_u64::<24>(vshlq_n_u64::<40>(t), t); // rotr 24

            *a = fblamka(*a, *b);
            let t = veorq_u64(*d, *a);
            *d = vsriq_n_u64::<16>(vshlq_n_u64::<48>(t), t); // rotr 16
            *c = fblamka(*c, *d);
            let t = veorq_u64(*b, *c);
            *b = vsriq_n_u64::<63>(vshlq_n_u64::<1>(t), t); // rotr 63
        }
    }

    #[inline(always)]
    unsafe fn permute_16(
        r0: &mut (uint64x2_t, uint64x2_t),
        r1: &mut (uint64x2_t, uint64x2_t),
        r2: &mut (uint64x2_t, uint64x2_t),
        r3: &mut (uint64x2_t, uint64x2_t),
    ) {
        // SAFETY: NEON intrinsics on aarch64.
        unsafe {
            g_pair(&mut r0.0, &mut r1.0, &mut r2.0, &mut r3.0);
            g_pair(&mut r0.1, &mut r1.1, &mut r2.1, &mut r3.1);

            // Diagonalize: rotate r1 left 1, r2 left 2, r3 left 3 (right 1).
            let r1_lo = vextq_u64::<1>(r1.0, r1.1);
            let r1_hi = vextq_u64::<1>(r1.1, r1.0);
            *r1 = (r1_lo, r1_hi);
            *r2 = (r2.1, r2.0);
            let r3_lo = vextq_u64::<1>(r3.1, r3.0);
            let r3_hi = vextq_u64::<1>(r3.0, r3.1);
            *r3 = (r3_lo, r3_hi);

            g_pair(&mut r0.0, &mut r1.0, &mut r2.0, &mut r3.0);
            g_pair(&mut r0.1, &mut r1.1, &mut r2.1, &mut r3.1);

            // Undiagonalize: inverse rotations.
            let r1_lo = vextq_u64::<1>(r1.1, r1.0);
            let r1_hi = vextq_u64::<1>(r1.0, r1.1);
            *r1 = (r1_lo, r1_hi);
            *r2 = (r2.1, r2.0);
            let r3_lo = vextq_u64::<1>(r3.0, r3.1);
            let r3_hi = vextq_u64::<1>(r3.1, r3.0);
            *r3 = (r3_lo, r3_hi);
        }
    }

    let mut r = Block::zero();
    let mut q = Block::zero();
    // SAFETY: `r`, `q`, `rhs`, and `lhs` each contain 128 `u64` words.
    unsafe {
        let pr = r.0.as_mut_ptr();
        let pq = q.0.as_mut_ptr();
        let prhs = rhs.0.as_ptr();
        let plhs = lhs.0.as_ptr();
        for i in (0..BLOCK_WORDS).step_by(2) {
            let v = veorq_u64(vld1q_u64(prhs.add(i)), vld1q_u64(plhs.add(i)));
            vst1q_u64(pr.add(i), v);
            vst1q_u64(pq.add(i), v);
        }

        // Rowwise permutations (8 rows of 16 words).
        for row in 0..8 {
            let base = row * 16;
            let mut r0 = (vld1q_u64(pq.add(base)), vld1q_u64(pq.add(base + 2)));
            let mut r1 = (vld1q_u64(pq.add(base + 4)), vld1q_u64(pq.add(base + 6)));
            let mut r2 = (vld1q_u64(pq.add(base + 8)), vld1q_u64(pq.add(base + 10)));
            let mut r3 = (vld1q_u64(pq.add(base + 12)), vld1q_u64(pq.add(base + 14)));
            permute_16(&mut r0, &mut r1, &mut r2, &mut r3);
            vst1q_u64(pq.add(base), r0.0);
            vst1q_u64(pq.add(base + 2), r0.1);
            vst1q_u64(pq.add(base + 4), r1.0);
            vst1q_u64(pq.add(base + 6), r1.1);
            vst1q_u64(pq.add(base + 8), r2.0);
            vst1q_u64(pq.add(base + 10), r2.1);
            vst1q_u64(pq.add(base + 12), r3.0);
            vst1q_u64(pq.add(base + 14), r3.1);
        }

        // Columnwise permutations (8 columns of 8 × 2-word pairs).
        for col in 0..8 {
            let b = col * 2;
            let mut r0 = (vld1q_u64(pq.add(b)), vld1q_u64(pq.add(b + 16)));
            let mut r1 = (vld1q_u64(pq.add(b + 32)), vld1q_u64(pq.add(b + 48)));
            let mut r2 = (vld1q_u64(pq.add(b + 64)), vld1q_u64(pq.add(b + 80)));
            let mut r3 = (vld1q_u64(pq.add(b + 96)), vld1q_u64(pq.add(b + 112)));
            permute_16(&mut r0, &mut r1, &mut r2, &mut r3);
            vst1q_u64(pq.add(b), r0.0);
            vst1q_u64(pq.add(b + 16), r0.1);
            vst1q_u64(pq.add(b + 32), r1.0);
            vst1q_u64(pq.add(b + 48), r1.1);
            vst1q_u64(pq.add(b + 64), r2.0);
            vst1q_u64(pq.add(b + 80), r2.1);
            vst1q_u64(pq.add(b + 96), r3.0);
            vst1q_u64(pq.add(b + 112), r3.1);
        }

        for i in (0..BLOCK_WORDS).step_by(2) {
            let v = veorq_u64(vld1q_u64(pq.add(i)), vld1q_u64(pr.add(i)));
            vst1q_u64(pq.add(i), v);
        }
    }
    q
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn compress_avx2(rhs: &Block, lhs: &Block) -> Block {
    use std::arch::x86_64::{
        __m128i, __m256i, _mm_loadu_si128, _mm_storeu_si128, _mm256_add_epi64,
        _mm256_castsi256_si128, _mm256_extracti128_si256, _mm256_loadu_si256, _mm256_mul_epu32,
        _mm256_permute4x64_epi64, _mm256_set_m128i, _mm256_setr_epi8, _mm256_shuffle_epi8,
        _mm256_shuffle_epi32, _mm256_srli_epi64, _mm256_storeu_si256, _mm256_xor_si256,
    };

    let r24 = _mm256_setr_epi8(
        3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10, 3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13,
        14, 15, 8, 9, 10,
    );
    let r16 = _mm256_setr_epi8(
        2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9, 2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12,
        13, 14, 15, 8, 9,
    );

    #[inline(always)]
    unsafe fn fblamka(x: __m256i, y: __m256i) -> __m256i {
        // SAFETY: AVX2 is active via caller's target_feature.
        unsafe {
            let prod = _mm256_mul_epu32(x, y);
            _mm256_add_epi64(_mm256_add_epi64(x, y), _mm256_add_epi64(prod, prod))
        }
    }

    #[inline(always)]
    unsafe fn g_quad(
        a: &mut __m256i,
        b: &mut __m256i,
        c: &mut __m256i,
        d: &mut __m256i,
        r24: __m256i,
        r16: __m256i,
    ) {
        // SAFETY: AVX2 is active via caller's target_feature.
        unsafe {
            *a = fblamka(*a, *b);
            *d = _mm256_shuffle_epi32::<0xB1>(_mm256_xor_si256(*d, *a)); // rotr 32
            *c = fblamka(*c, *d);
            *b = _mm256_shuffle_epi8(_mm256_xor_si256(*b, *c), r24); // rotr 24

            *a = fblamka(*a, *b);
            *d = _mm256_shuffle_epi8(_mm256_xor_si256(*d, *a), r16); // rotr 16
            *c = fblamka(*c, *d);
            let t = _mm256_xor_si256(*b, *c);
            *b = _mm256_xor_si256(_mm256_add_epi64(t, t), _mm256_srli_epi64::<63>(t)); // rotr 63
        }
    }

    #[inline(always)]
    unsafe fn permute_16(
        r0: &mut __m256i,
        r1: &mut __m256i,
        r2: &mut __m256i,
        r3: &mut __m256i,
        r24: __m256i,
        r16: __m256i,
    ) {
        // SAFETY: AVX2 is active via caller's target_feature.
        unsafe {
            g_quad(r0, r1, r2, r3, r24, r16);
            *r1 = _mm256_permute4x64_epi64::<0x39>(*r1);
            *r2 = _mm256_permute4x64_epi64::<0x4E>(*r2);
            *r3 = _mm256_permute4x64_epi64::<0x93>(*r3);
            g_quad(r0, r1, r2, r3, r24, r16);
            *r1 = _mm256_permute4x64_epi64::<0x93>(*r1);
            *r2 = _mm256_permute4x64_epi64::<0x4E>(*r2);
            *r3 = _mm256_permute4x64_epi64::<0x39>(*r3);
        }
    }

    let mut r = Block::zero();
    let mut q = Block::zero();
    // SAFETY: `r`, `q`, `rhs`, and `lhs` each contain 128 `u64` words.
    unsafe {
        let pr = r.0.as_mut_ptr();
        let pq = q.0.as_mut_ptr();
        let prhs = rhs.0.as_ptr();
        let plhs = lhs.0.as_ptr();
        for i in (0..BLOCK_WORDS).step_by(4) {
            let v = _mm256_xor_si256(
                _mm256_loadu_si256(prhs.add(i).cast::<__m256i>()),
                _mm256_loadu_si256(plhs.add(i).cast::<__m256i>()),
            );
            _mm256_storeu_si256(pr.add(i).cast::<__m256i>(), v);
            _mm256_storeu_si256(pq.add(i).cast::<__m256i>(), v);
        }

        // Rowwise permutations.
        for row in 0..8 {
            let base = row * 16;
            let mut r0 = _mm256_loadu_si256(pq.add(base).cast::<__m256i>());
            let mut r1 = _mm256_loadu_si256(pq.add(base + 4).cast::<__m256i>());
            let mut r2 = _mm256_loadu_si256(pq.add(base + 8).cast::<__m256i>());
            let mut r3 = _mm256_loadu_si256(pq.add(base + 12).cast::<__m256i>());
            permute_16(&mut r0, &mut r1, &mut r2, &mut r3, r24, r16);
            _mm256_storeu_si256(pq.add(base).cast::<__m256i>(), r0);
            _mm256_storeu_si256(pq.add(base + 4).cast::<__m256i>(), r1);
            _mm256_storeu_si256(pq.add(base + 8).cast::<__m256i>(), r2);
            _mm256_storeu_si256(pq.add(base + 12).cast::<__m256i>(), r3);
        }

        // Columnwise permutations.
        for col in 0..8 {
            let b = col * 2;
            let mut r0 = _mm256_set_m128i(
                _mm_loadu_si128(pq.add(b + 16).cast::<__m128i>()),
                _mm_loadu_si128(pq.add(b).cast::<__m128i>()),
            );
            let mut r1 = _mm256_set_m128i(
                _mm_loadu_si128(pq.add(b + 48).cast::<__m128i>()),
                _mm_loadu_si128(pq.add(b + 32).cast::<__m128i>()),
            );
            let mut r2 = _mm256_set_m128i(
                _mm_loadu_si128(pq.add(b + 80).cast::<__m128i>()),
                _mm_loadu_si128(pq.add(b + 64).cast::<__m128i>()),
            );
            let mut r3 = _mm256_set_m128i(
                _mm_loadu_si128(pq.add(b + 112).cast::<__m128i>()),
                _mm_loadu_si128(pq.add(b + 96).cast::<__m128i>()),
            );
            permute_16(&mut r0, &mut r1, &mut r2, &mut r3, r24, r16);
            _mm_storeu_si128(pq.add(b).cast::<__m128i>(), _mm256_castsi256_si128(r0));
            _mm_storeu_si128(
                pq.add(b + 16).cast::<__m128i>(),
                _mm256_extracti128_si256::<1>(r0),
            );
            _mm_storeu_si128(pq.add(b + 32).cast::<__m128i>(), _mm256_castsi256_si128(r1));
            _mm_storeu_si128(
                pq.add(b + 48).cast::<__m128i>(),
                _mm256_extracti128_si256::<1>(r1),
            );
            _mm_storeu_si128(pq.add(b + 64).cast::<__m128i>(), _mm256_castsi256_si128(r2));
            _mm_storeu_si128(
                pq.add(b + 80).cast::<__m128i>(),
                _mm256_extracti128_si256::<1>(r2),
            );
            _mm_storeu_si128(pq.add(b + 96).cast::<__m128i>(), _mm256_castsi256_si128(r3));
            _mm_storeu_si128(
                pq.add(b + 112).cast::<__m128i>(),
                _mm256_extracti128_si256::<1>(r3),
            );
        }

        for i in (0..BLOCK_WORDS).step_by(4) {
            let v = _mm256_xor_si256(
                _mm256_loadu_si256(pq.add(i).cast::<__m256i>()),
                _mm256_loadu_si256(pr.add(i).cast::<__m256i>()),
            );
            _mm256_storeu_si256(pq.add(i).cast::<__m256i>(), v);
        }
    }
    q
}

#[cfg(not(target_arch = "aarch64"))]
fn compress_scalar(rhs: &Block, lhs: &Block) -> Block {
    const TRUNC: u64 = u32::MAX as u64;

    macro_rules! g {
        ($a:expr, $b:expr, $c:expr, $d:expr) => {
            $a = $a
                .wrapping_add($b)
                .wrapping_add(2u64.wrapping_mul(($a & TRUNC) * ($b & TRUNC)));
            $d = ($d ^ $a).rotate_right(32);
            $c = $c
                .wrapping_add($d)
                .wrapping_add(2u64.wrapping_mul(($c & TRUNC) * ($d & TRUNC)));
            $b = ($b ^ $c).rotate_right(24);
            $a = $a
                .wrapping_add($b)
                .wrapping_add(2u64.wrapping_mul(($a & TRUNC) * ($b & TRUNC)));
            $d = ($d ^ $a).rotate_right(16);
            $c = $c
                .wrapping_add($d)
                .wrapping_add(2u64.wrapping_mul(($c & TRUNC) * ($d & TRUNC)));
            $b = ($b ^ $c).rotate_right(63);
        };
    }

    macro_rules! p {
        (
            $v0:expr, $v1:expr, $v2:expr, $v3:expr,
            $v4:expr, $v5:expr, $v6:expr, $v7:expr,
            $v8:expr, $v9:expr, $v10:expr, $v11:expr,
            $v12:expr, $v13:expr, $v14:expr, $v15:expr,
        ) => {
            g!($v0, $v4, $v8, $v12);
            g!($v1, $v5, $v9, $v13);
            g!($v2, $v6, $v10, $v14);
            g!($v3, $v7, $v11, $v15);
            g!($v0, $v5, $v10, $v15);
            g!($v1, $v6, $v11, $v12);
            g!($v2, $v7, $v8, $v13);
            g!($v3, $v4, $v9, $v14);
        };
    }

    let mut r = *rhs;
    r.xor_assign(lhs);
    let mut q = r;
    for chunk in q.0.as_chunks_mut::<16>().0 {
        p!(
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14], chunk[15],
        );
    }
    for col in 0..8 {
        let b = col * 2;
        p!(
            q.0[b],
            q.0[b + 1],
            q.0[b + 16],
            q.0[b + 17],
            q.0[b + 32],
            q.0[b + 33],
            q.0[b + 48],
            q.0[b + 49],
            q.0[b + 64],
            q.0[b + 65],
            q.0[b + 80],
            q.0[b + 81],
            q.0[b + 96],
            q.0[b + 97],
            q.0[b + 112],
            q.0[b + 113],
        );
    }
    q.xor_assign(&r);
    q
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::{Algorithm, Argon2, Params, Version};

    fn reference_kdf32(psk: &[u8], salt: &[u8]) -> Result<[u8; 32]> {
        let params = Params::new(8, 3, 1, Some(32)).map_err(|e| anyhow::anyhow!("{e}"))?;
        let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = [0u8; 32];
        a2.hash_password_into(psk, salt, &mut out)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(out)
    }

    #[test]
    fn simd_argon2id_matches_reference_crate_across_inputs() {
        let cases: &[(&[u8], &[u8])] = &[
            (b"", &[0u8; 8]),
            (b"mock-snell-psk", &[0x11; 16]),
            (b"a", &[0xFF; 16]),
            (&[0xAB; 256], &[0x42; 32]),
        ];
        for &(psk, salt) in cases {
            assert_eq!(
                snell_argon2id_32(psk, salt).unwrap(),
                reference_kdf32(psk, salt).unwrap()
            );
        }

        for i in 0..64u8 {
            let psk: Vec<u8> = (0..(i as usize * 3 + 1))
                .map(|j| (j as u8).wrapping_mul(31).wrapping_add(i))
                .collect();
            let salt: Vec<u8> = (0..(8 + (i as usize % 25)))
                .map(|j| (j as u8).wrapping_mul(17).wrapping_add(i.wrapping_mul(7)))
                .collect();
            assert_eq!(
                snell_argon2id_32(&psk, &salt).unwrap(),
                reference_kdf32(&psk, &salt).unwrap(),
                "case {i}"
            );
        }
    }

    #[test]
    fn rejects_short_salt_like_reference() {
        for len in 0..MIN_SALT_LEN {
            let salt = vec![0x11u8; len];
            assert!(snell_argon2id_32(b"mock-psk", &salt).is_err());
            assert!(reference_kdf32(b"mock-psk", &salt).is_err());
        }
    }
}
