//! SIMD-accelerated repeating-key XOR helpers for transport hot paths.

use std::mem::MaybeUninit;

/// XORs `src` with a repeating 32-byte `key` and writes the result into `dst`.
///
/// # Panics
/// Panics if `src.len() != dst.len()`.
#[inline]
pub fn xor_repeating_32(src: &[u8], dst: &mut [u8], key: &[u8; 32]) {
    assert_eq!(
        src.len(),
        dst.len(),
        "source and destination lengths must match"
    );
    // SAFETY: `src` and `dst` are valid non-overlapping slices of length `src.len()`.
    unsafe {
        xor_repeating_32_raw(src.as_ptr(), dst.as_mut_ptr(), src.len(), key);
    }
}

/// XORs `src` with a repeating 32-byte `key` and writes the result directly into
/// an uninitialized destination buffer, initializing every element of `dst`.
///
/// # Panics
/// Panics if `src.len() != dst.len()`.
#[inline]
pub fn xor_repeating_32_uninit(src: &[u8], dst: &mut [MaybeUninit<u8>], key: &[u8; 32]) {
    assert_eq!(
        src.len(),
        dst.len(),
        "source and destination lengths must match"
    );
    // SAFETY: `src` is valid for reads of `src.len()` bytes, `dst` is valid for
    // writes of `src.len()` bytes, and `xor_repeating_32_raw` never reads `dst`.
    unsafe {
        xor_repeating_32_raw(src.as_ptr(), dst.as_mut_ptr().cast::<u8>(), src.len(), key);
    }
}

/// XORs `buf` in place with a repeating 32-byte `key`.
#[inline]
pub fn xor_repeating_32_in_place(buf: &mut [u8], key: &[u8; 32]) {
    let ptr = buf.as_mut_ptr();
    // SAFETY: `ptr` is valid for reads and writes of `buf.len()` bytes.
    // `xor_repeating_32_raw` loads each chunk before storing to the same address,
    // and deriving `src` from `ptr` preserves mutable provenance.
    unsafe {
        xor_repeating_32_raw(ptr.cast_const(), ptr, buf.len(), key);
    }
}

/// XORs `data` in place with a repeating 4-byte `mask` starting at `offset & 3`.
#[inline]
pub fn xor_repeating_4_in_place(data: &mut [u8], mask: [u8; 4], offset: usize) {
    if data.is_empty() {
        return;
    }
    let rotated = rotate_mask4(mask, offset);

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 availability was verified above.
            unsafe {
                xor_repeating_4_avx2(data, rotated);
            }
        } else {
            // SAFETY: SSE2 is baseline on all x86_64 targets.
            unsafe {
                xor_repeating_4_sse2(data, rotated);
            }
        }
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: `target_feature = "neon"` is guaranteed by the `cfg` guard above.
        unsafe {
            xor_repeating_4_neon(data, rotated);
        }
    }

    #[cfg(not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_feature = "neon")
    )))]
    {
        xor_repeating_4_scalar(data, rotated);
    }
}

#[inline]
fn rotate_mask4(mask: [u8; 4], offset: usize) -> [u8; 4] {
    let rot = offset & 3;
    [
        mask[rot],
        mask[(rot + 1) & 3],
        mask[(rot + 2) & 3],
        mask[(rot + 3) & 3],
    ]
}

/// Core repeating-32-byte XOR operating on raw pointers.
///
/// # Safety
/// - `src` must be valid for reads of `len` bytes.
/// - `dst` must be valid for writes of `len` bytes.
/// - `src` and `dst` must either be non-overlapping or identical (`src == dst`).
/// - Never reads from `dst` unless `src == dst`, so `dst` may point to uninitialized memory.
#[inline]
unsafe fn xor_repeating_32_raw(src: *const u8, dst: *mut u8, len: usize, key: &[u8; 32]) {
    if len == 0 {
        return;
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: Caller invariants hold and AVX2 availability was verified above.
            unsafe {
                xor_repeating_32_avx2(src, dst, len, key);
            }
        } else {
            // SAFETY: Caller invariants hold and SSE2 is baseline on x86_64.
            unsafe {
                xor_repeating_32_sse2(src, dst, len, key);
            }
        }
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: Caller invariants hold and `target_feature = "neon"` is enabled.
        unsafe {
            xor_repeating_32_neon(src, dst, len, key);
        }
    }

    #[cfg(not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_feature = "neon")
    )))]
    {
        // SAFETY: Caller invariants hold.
        unsafe {
            xor_repeating_32_scalar(src, dst, len, key);
        }
    }
}

/// XORs trailing bytes in `i..len` where `i % 16 == 0` and `len - i < 16`.
///
/// # Safety
/// Same pointer validity and aliasing invariants as [`xor_repeating_32_raw`],
/// plus `i <= len` and `i % 16 == 0`.
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_feature = "neon")
))]
#[inline]
unsafe fn xor_repeating_32_tail(
    src: *const u8,
    dst: *mut u8,
    mut i: usize,
    len: usize,
    key: &[u8; 32],
) {
    if i + 8 <= len {
        let key_off = i & 31;
        // `i` is a multiple of 16, so `key_off` is 0 or 16 (`key_off + 8 <= 32`).
        let k_word = u64::from_ne_bytes([
            key[key_off],
            key[key_off + 1],
            key[key_off + 2],
            key[key_off + 3],
            key[key_off + 4],
            key[key_off + 5],
            key[key_off + 6],
            key[key_off + 7],
        ]);
        // SAFETY: `i + 8 <= len` and pointers satisfy `xor_repeating_32_raw` invariants.
        unsafe {
            let v = src.add(i).cast::<u64>().read_unaligned();
            dst.add(i).cast::<u64>().write_unaligned(v ^ k_word);
        }
        i += 8;
    }
    while i < len {
        // SAFETY: `i < len` and pointers satisfy `xor_repeating_32_raw` invariants.
        unsafe {
            dst.add(i).write(src.add(i).read() ^ key[i & 31]);
        }
        i += 1;
    }
}

/// XORs `len` bytes at `ptr` in place with `rotated[i & 3]`.
///
/// # Safety
/// `ptr` must be valid for reads and writes of `len` bytes.
#[inline]
unsafe fn xor_repeating_4_tail(ptr: *mut u8, len: usize, rotated: [u8; 4]) {
    let mut i = 0usize;
    if len >= 8 {
        let mask64 = u64::from_ne_bytes([
            rotated[0], rotated[1], rotated[2], rotated[3], rotated[0], rotated[1], rotated[2],
            rotated[3],
        ]);
        while i + 8 <= len {
            // SAFETY: `i + 8 <= len` and `ptr` is valid for `len` bytes.
            unsafe {
                let p = ptr.add(i).cast::<u64>();
                p.write_unaligned(p.read_unaligned() ^ mask64);
            }
            i += 8;
        }
    }
    if i + 4 <= len {
        let mask32 = u32::from_ne_bytes(rotated);
        // SAFETY: `i + 4 <= len` and `ptr` is valid for `len` bytes.
        unsafe {
            let p = ptr.add(i).cast::<u32>();
            p.write_unaligned(p.read_unaligned() ^ mask32);
        }
        i += 4;
    }
    while i < len {
        // SAFETY: `i < len` and `ptr` is valid for `len` bytes.
        unsafe {
            let p = ptr.add(i);
            p.write(p.read() ^ rotated[i & 3]);
        }
        i += 1;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn xor_repeating_32_avx2(src: *const u8, dst: *mut u8, len: usize, key: &[u8; 32]) {
    use std::arch::x86_64::{
        __m128i, __m256i, _mm_loadu_si128, _mm_storeu_si128, _mm_xor_si128, _mm256_castsi256_si128,
        _mm256_loadu_si256, _mm256_storeu_si256, _mm256_xor_si256,
    };

    // SAFETY: `key` has length 32 bytes.
    let k = unsafe { _mm256_loadu_si256(key.as_ptr().cast::<__m256i>()) };
    let mut i = 0usize;

    while i + 64 <= len {
        // SAFETY: `i + 64 <= len` and pointers satisfy `xor_repeating_32_raw` invariants.
        let (v0, v1) = unsafe {
            (
                _mm256_loadu_si256(src.add(i).cast::<__m256i>()),
                _mm256_loadu_si256(src.add(i + 32).cast::<__m256i>()),
            )
        };
        let x0 = _mm256_xor_si256(v0, k);
        let x1 = _mm256_xor_si256(v1, k);
        // SAFETY: `i + 64 <= len` and pointers satisfy `xor_repeating_32_raw` invariants.
        unsafe {
            _mm256_storeu_si256(dst.add(i).cast::<__m256i>(), x0);
            _mm256_storeu_si256(dst.add(i + 32).cast::<__m256i>(), x1);
        }
        i += 64;
    }

    if i + 32 <= len {
        // SAFETY: `i + 32 <= len` and pointers satisfy `xor_repeating_32_raw` invariants.
        let v = unsafe { _mm256_loadu_si256(src.add(i).cast::<__m256i>()) };
        let x = _mm256_xor_si256(v, k);
        // SAFETY: `i + 32 <= len` and pointers satisfy `xor_repeating_32_raw` invariants.
        unsafe {
            _mm256_storeu_si256(dst.add(i).cast::<__m256i>(), x);
        }
        i += 32;
    }

    if i + 16 <= len {
        let k0 = _mm256_castsi256_si128(k);
        // SAFETY: `i + 16 <= len` and pointers satisfy `xor_repeating_32_raw` invariants.
        let v = unsafe { _mm_loadu_si128(src.add(i).cast::<__m128i>()) };
        let x = _mm_xor_si128(v, k0);
        // SAFETY: `i + 16 <= len` and pointers satisfy `xor_repeating_32_raw` invariants.
        unsafe {
            _mm_storeu_si128(dst.add(i).cast::<__m128i>(), x);
        }
        i += 16;
    }

    if i < len {
        // SAFETY: `i` is a multiple of 16 and `i < len`.
        unsafe {
            xor_repeating_32_tail(src, dst, i, len, key);
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn xor_repeating_32_sse2(src: *const u8, dst: *mut u8, len: usize, key: &[u8; 32]) {
    use std::arch::x86_64::{__m128i, _mm_loadu_si128, _mm_storeu_si128, _mm_xor_si128};

    // SAFETY: `key` has length 32 bytes.
    let (k0, k1) = unsafe {
        (
            _mm_loadu_si128(key.as_ptr().cast::<__m128i>()),
            _mm_loadu_si128(key.as_ptr().add(16).cast::<__m128i>()),
        )
    };
    let mut i = 0usize;

    while i + 32 <= len {
        // SAFETY: `i + 32 <= len` and pointers satisfy `xor_repeating_32_raw` invariants.
        let (v0, v1) = unsafe {
            (
                _mm_loadu_si128(src.add(i).cast::<__m128i>()),
                _mm_loadu_si128(src.add(i + 16).cast::<__m128i>()),
            )
        };
        let x0 = _mm_xor_si128(v0, k0);
        let x1 = _mm_xor_si128(v1, k1);
        // SAFETY: `i + 32 <= len` and pointers satisfy `xor_repeating_32_raw` invariants.
        unsafe {
            _mm_storeu_si128(dst.add(i).cast::<__m128i>(), x0);
            _mm_storeu_si128(dst.add(i + 16).cast::<__m128i>(), x1);
        }
        i += 32;
    }

    if i + 16 <= len {
        // SAFETY: `i + 16 <= len` and pointers satisfy `xor_repeating_32_raw` invariants.
        let v = unsafe { _mm_loadu_si128(src.add(i).cast::<__m128i>()) };
        let x = _mm_xor_si128(v, k0);
        // SAFETY: `i + 16 <= len` and pointers satisfy `xor_repeating_32_raw` invariants.
        unsafe {
            _mm_storeu_si128(dst.add(i).cast::<__m128i>(), x);
        }
        i += 16;
    }

    if i < len {
        // SAFETY: `i` is a multiple of 16 and `i < len`.
        unsafe {
            xor_repeating_32_tail(src, dst, i, len, key);
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[target_feature(enable = "neon")]
unsafe fn xor_repeating_32_neon(src: *const u8, dst: *mut u8, len: usize, key: &[u8; 32]) {
    use std::arch::aarch64::{veorq_u8, vld1q_u8, vst1q_u8};

    // SAFETY: `key` has length 32 bytes.
    let (k0, k1) = unsafe { (vld1q_u8(key.as_ptr()), vld1q_u8(key.as_ptr().add(16))) };
    let mut i = 0usize;

    while i + 64 <= len {
        // SAFETY: `i + 64 <= len` and pointers satisfy `xor_repeating_32_raw` invariants.
        let (v0, v1, v2, v3) = unsafe {
            (
                vld1q_u8(src.add(i)),
                vld1q_u8(src.add(i + 16)),
                vld1q_u8(src.add(i + 32)),
                vld1q_u8(src.add(i + 48)),
            )
        };
        let x0 = veorq_u8(v0, k0);
        let x1 = veorq_u8(v1, k1);
        let x2 = veorq_u8(v2, k0);
        let x3 = veorq_u8(v3, k1);
        // SAFETY: `i + 64 <= len` and pointers satisfy `xor_repeating_32_raw` invariants.
        unsafe {
            vst1q_u8(dst.add(i), x0);
            vst1q_u8(dst.add(i + 16), x1);
            vst1q_u8(dst.add(i + 32), x2);
            vst1q_u8(dst.add(i + 48), x3);
        }
        i += 64;
    }

    if i + 32 <= len {
        // SAFETY: `i + 32 <= len` and pointers satisfy `xor_repeating_32_raw` invariants.
        let (v0, v1) = unsafe { (vld1q_u8(src.add(i)), vld1q_u8(src.add(i + 16))) };
        let x0 = veorq_u8(v0, k0);
        let x1 = veorq_u8(v1, k1);
        // SAFETY: `i + 32 <= len` and pointers satisfy `xor_repeating_32_raw` invariants.
        unsafe {
            vst1q_u8(dst.add(i), x0);
            vst1q_u8(dst.add(i + 16), x1);
        }
        i += 32;
    }

    if i + 16 <= len {
        // SAFETY: `i + 16 <= len` and pointers satisfy `xor_repeating_32_raw` invariants.
        let v = unsafe { vld1q_u8(src.add(i)) };
        let x = veorq_u8(v, k0);
        // SAFETY: `i + 16 <= len` and pointers satisfy `xor_repeating_32_raw` invariants.
        unsafe {
            vst1q_u8(dst.add(i), x);
        }
        i += 16;
    }

    if i < len {
        // SAFETY: `i` is a multiple of 16 and `i < len`.
        unsafe {
            xor_repeating_32_tail(src, dst, i, len, key);
        }
    }
}

#[cfg(any(
    test,
    not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_feature = "neon")
    ))
))]
unsafe fn xor_repeating_32_scalar(src: *const u8, dst: *mut u8, len: usize, key: &[u8; 32]) {
    let k0 = u64::from_ne_bytes(key[0..8].try_into().unwrap());
    let k1 = u64::from_ne_bytes(key[8..16].try_into().unwrap());
    let k2 = u64::from_ne_bytes(key[16..24].try_into().unwrap());
    let k3 = u64::from_ne_bytes(key[24..32].try_into().unwrap());
    let k_words = [k0, k1, k2, k3];

    let mut i = 0usize;
    while i + 32 <= len {
        // SAFETY: `i + 32 <= len` and pointers satisfy `xor_repeating_32_raw` invariants.
        unsafe {
            let v0 = src.add(i).cast::<u64>().read_unaligned();
            let v1 = src.add(i + 8).cast::<u64>().read_unaligned();
            let v2 = src.add(i + 16).cast::<u64>().read_unaligned();
            let v3 = src.add(i + 24).cast::<u64>().read_unaligned();
            dst.add(i).cast::<u64>().write_unaligned(v0 ^ k0);
            dst.add(i + 8).cast::<u64>().write_unaligned(v1 ^ k1);
            dst.add(i + 16).cast::<u64>().write_unaligned(v2 ^ k2);
            dst.add(i + 24).cast::<u64>().write_unaligned(v3 ^ k3);
        }
        i += 32;
    }
    while i + 8 <= len {
        let kw = k_words[(i & 31) >> 3];
        // SAFETY: `i + 8 <= len` and pointers satisfy `xor_repeating_32_raw` invariants.
        unsafe {
            let v = src.add(i).cast::<u64>().read_unaligned();
            dst.add(i).cast::<u64>().write_unaligned(v ^ kw);
        }
        i += 8;
    }
    while i < len {
        // SAFETY: `i < len` and pointers satisfy `xor_repeating_32_raw` invariants.
        unsafe {
            dst.add(i).write(src.add(i).read() ^ key[i & 31]);
        }
        i += 1;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn xor_repeating_4_avx2(data: &mut [u8], mut rotated: [u8; 4]) {
    use std::arch::x86_64::{
        __m128i, __m256i, _mm_loadu_si128, _mm_storeu_si128, _mm_xor_si128, _mm256_castsi256_si128,
        _mm256_loadu_si256, _mm256_set1_epi32, _mm256_storeu_si256, _mm256_xor_si256,
    };

    let mut ptr = data.as_mut_ptr();
    let mut len = data.len();

    // Peel to a 32-byte boundary on larger buffers so bulk AVX2 loads/stores
    // avoid 64-byte cache-line splits.
    let misalign = (ptr as usize) & 31;
    if misalign != 0 && len >= 64 {
        let head = 32 - misalign;
        // SAFETY: `head < 32 <= len` and `ptr` is valid for `len` bytes.
        unsafe {
            xor_repeating_4_tail(ptr, head, rotated);
            ptr = ptr.add(head);
        }
        len -= head;
        rotated = rotate_mask4(rotated, head);
    }

    let mask256 = _mm256_set1_epi32(i32::from_ne_bytes(rotated));
    let mut i = 0usize;

    while i + 64 <= len {
        // SAFETY: `i + 64 <= len` and `ptr` is valid for `len` bytes.
        let (v0, v1) = unsafe {
            (
                _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()),
                _mm256_loadu_si256(ptr.add(i + 32).cast::<__m256i>()),
            )
        };
        let x0 = _mm256_xor_si256(v0, mask256);
        let x1 = _mm256_xor_si256(v1, mask256);
        // SAFETY: `i + 64 <= len` and `ptr` is valid for `len` bytes.
        unsafe {
            _mm256_storeu_si256(ptr.add(i).cast::<__m256i>(), x0);
            _mm256_storeu_si256(ptr.add(i + 32).cast::<__m256i>(), x1);
        }
        i += 64;
    }

    if i + 32 <= len {
        // SAFETY: `i + 32 <= len` and `ptr` is valid for `len` bytes.
        let v = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
        let x = _mm256_xor_si256(v, mask256);
        // SAFETY: `i + 32 <= len` and `ptr` is valid for `len` bytes.
        unsafe {
            _mm256_storeu_si256(ptr.add(i).cast::<__m256i>(), x);
        }
        i += 32;
    }

    if i + 16 <= len {
        let mask128 = _mm256_castsi256_si128(mask256);
        // SAFETY: `i + 16 <= len` and `ptr` is valid for `len` bytes.
        let v = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
        let x = _mm_xor_si128(v, mask128);
        // SAFETY: `i + 16 <= len` and `ptr` is valid for `len` bytes.
        unsafe {
            _mm_storeu_si128(ptr.add(i).cast::<__m128i>(), x);
        }
        i += 16;
    }

    if i < len {
        // SAFETY: `i` is a multiple of 16 (hence 4), so `rotated` stays aligned.
        unsafe {
            xor_repeating_4_tail(ptr.add(i), len - i, rotated);
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn xor_repeating_4_sse2(data: &mut [u8], mut rotated: [u8; 4]) {
    use std::arch::x86_64::{
        __m128i, _mm_loadu_si128, _mm_set1_epi32, _mm_storeu_si128, _mm_xor_si128,
    };

    let mut ptr = data.as_mut_ptr();
    let mut len = data.len();

    let misalign = (ptr as usize) & 15;
    if misalign != 0 && len >= 32 {
        let head = 16 - misalign;
        // SAFETY: `head < 16 <= len` and `ptr` is valid for `len` bytes.
        unsafe {
            xor_repeating_4_tail(ptr, head, rotated);
            ptr = ptr.add(head);
        }
        len -= head;
        rotated = rotate_mask4(rotated, head);
    }

    let mask128 = _mm_set1_epi32(i32::from_ne_bytes(rotated));
    let mut i = 0usize;

    while i + 32 <= len {
        // SAFETY: `i + 32 <= len` and `ptr` is valid for `len` bytes.
        let (v0, v1) = unsafe {
            (
                _mm_loadu_si128(ptr.add(i).cast::<__m128i>()),
                _mm_loadu_si128(ptr.add(i + 16).cast::<__m128i>()),
            )
        };
        let x0 = _mm_xor_si128(v0, mask128);
        let x1 = _mm_xor_si128(v1, mask128);
        // SAFETY: `i + 32 <= len` and `ptr` is valid for `len` bytes.
        unsafe {
            _mm_storeu_si128(ptr.add(i).cast::<__m128i>(), x0);
            _mm_storeu_si128(ptr.add(i + 16).cast::<__m128i>(), x1);
        }
        i += 32;
    }

    if i + 16 <= len {
        // SAFETY: `i + 16 <= len` and `ptr` is valid for `len` bytes.
        let v = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
        let x = _mm_xor_si128(v, mask128);
        // SAFETY: `i + 16 <= len` and `ptr` is valid for `len` bytes.
        unsafe {
            _mm_storeu_si128(ptr.add(i).cast::<__m128i>(), x);
        }
        i += 16;
    }

    if i < len {
        // SAFETY: `i` is a multiple of 16 (hence 4), so `rotated` stays aligned.
        unsafe {
            xor_repeating_4_tail(ptr.add(i), len - i, rotated);
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[target_feature(enable = "neon")]
fn xor_repeating_4_neon(data: &mut [u8], mut rotated: [u8; 4]) {
    use std::arch::aarch64::{vdupq_n_u32, veorq_u8, vld1q_u8, vreinterpretq_u8_u32, vst1q_u8};

    let mut ptr = data.as_mut_ptr();
    let mut len = data.len();

    // Peel to a 16-byte boundary on larger buffers so bulk NEON loads/stores
    // avoid cache-line splits on unaligned payload slices.
    let misalign = (ptr as usize) & 15;
    if misalign != 0 && len >= 32 {
        let head = 16 - misalign;
        // SAFETY: `head < 16 <= len` and `ptr` is valid for `len` bytes.
        unsafe {
            xor_repeating_4_tail(ptr, head, rotated);
            ptr = ptr.add(head);
        }
        len -= head;
        rotated = rotate_mask4(rotated, head);
    }

    let mask_vec = vreinterpretq_u8_u32(vdupq_n_u32(u32::from_ne_bytes(rotated)));
    let mut i = 0usize;

    while i + 64 <= len {
        // SAFETY: `i + 64 <= len` and `ptr` is valid for `len` bytes.
        let (v0, v1, v2, v3) = unsafe {
            (
                vld1q_u8(ptr.add(i)),
                vld1q_u8(ptr.add(i + 16)),
                vld1q_u8(ptr.add(i + 32)),
                vld1q_u8(ptr.add(i + 48)),
            )
        };
        let x0 = veorq_u8(v0, mask_vec);
        let x1 = veorq_u8(v1, mask_vec);
        let x2 = veorq_u8(v2, mask_vec);
        let x3 = veorq_u8(v3, mask_vec);
        // SAFETY: `i + 64 <= len` and `ptr` is valid for `len` bytes.
        unsafe {
            vst1q_u8(ptr.add(i), x0);
            vst1q_u8(ptr.add(i + 16), x1);
            vst1q_u8(ptr.add(i + 32), x2);
            vst1q_u8(ptr.add(i + 48), x3);
        }
        i += 64;
    }

    while i + 16 <= len {
        // SAFETY: `i + 16 <= len` and `ptr` is valid for `len` bytes.
        let v = unsafe { vld1q_u8(ptr.add(i)) };
        let x = veorq_u8(v, mask_vec);
        // SAFETY: `i + 16 <= len` and `ptr` is valid for `len` bytes.
        unsafe {
            vst1q_u8(ptr.add(i), x);
        }
        i += 16;
    }

    if i < len {
        // SAFETY: `i` is a multiple of 16 (hence 4), so `rotated` stays aligned.
        unsafe {
            xor_repeating_4_tail(ptr.add(i), len - i, rotated);
        }
    }
}

#[cfg(any(
    test,
    not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_feature = "neon")
    ))
))]
fn xor_repeating_4_scalar(data: &mut [u8], rotated: [u8; 4]) {
    // SAFETY: `data` is valid for reads and writes of `data.len()` bytes.
    unsafe {
        xor_repeating_4_tail(data.as_mut_ptr(), data.len(), rotated);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key_32() -> [u8; 32] {
        std::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(0x23))
    }

    fn fill_pattern(buf: &mut [u8], seed: usize) {
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = (i.wrapping_mul(31) ^ seed.wrapping_mul(13) ^ 0xa5) as u8;
        }
    }

    fn ref_xor_32(src: &[u8], key: &[u8; 32]) -> Vec<u8> {
        src.iter()
            .enumerate()
            .map(|(i, &b)| b ^ key[i % 32])
            .collect()
    }

    fn ref_xor_4(src: &[u8], mask: [u8; 4], offset: usize) -> Vec<u8> {
        src.iter()
            .enumerate()
            .map(|(i, &b)| b ^ mask[offset.wrapping_add(i) & 3])
            .collect()
    }

    #[test]
    fn xor_repeating_32_matches_reference_across_lengths_and_alignments() {
        let key = test_key_32();
        let mut src_backing = [0u8; 32 + 160];
        let mut dst_backing = [0u8; 32 + 160];

        // Cover every length 0..=160 with varying src/dst alignment pairs.
        for len in 0..=160 {
            let src_off = len % 32;
            let dst_off = (len * 7 + 3) % 32;
            let src = &mut src_backing[src_off..src_off + len];
            fill_pattern(src, len);
            let expected = ref_xor_32(src, &key);

            let dst = &mut dst_backing[dst_off..dst_off + len];
            dst.fill(0x55);
            xor_repeating_32(src, dst, &key);
            assert_eq!(
                dst,
                expected.as_slice(),
                "xor_repeating_32 mismatch for len={len} src_off={src_off} dst_off={dst_off}"
            );

            // Verify MaybeUninit destination helper writes every byte identically.
            let mut uninit_buf: Vec<MaybeUninit<u8>> = vec![MaybeUninit::uninit(); len];
            xor_repeating_32_uninit(src, &mut uninit_buf, &key);
            let written: Vec<u8> = uninit_buf
                .into_iter()
                .map(|b| {
                    // SAFETY: `xor_repeating_32_uninit` initialized every element.
                    unsafe { b.assume_init() }
                })
                .collect();
            assert_eq!(
                written, expected,
                "xor_repeating_32_uninit mismatch for len={len}"
            );

            // Verify in-place variant and roundtrip.
            let mut in_place = src.to_vec();
            xor_repeating_32_in_place(&mut in_place, &key);
            assert_eq!(in_place, expected, "in-place mismatch for len={len}");
            xor_repeating_32_in_place(&mut in_place, &key);
            assert_eq!(in_place, src, "in-place roundtrip mismatch for len={len}");

            // Verify scalar fallback matches too.
            let mut scalar_dst = vec![0u8; len];
            // SAFETY: Non-overlapping slices of length `len`.
            unsafe {
                xor_repeating_32_scalar(src.as_ptr(), scalar_dst.as_mut_ptr(), len, &key);
            }
            assert_eq!(scalar_dst, expected, "scalar mismatch for len={len}");
        }

        // Exhaustively check all 32x32 alignment offsets on representative sizes.
        for len in [0usize, 1, 15, 16, 31, 32, 33, 63, 64, 65, 95, 127, 128, 129] {
            for src_off in 0..32 {
                for dst_off in [0usize, 1, 7, 15, 16, 23, 31] {
                    let src = &mut src_backing[src_off..src_off + len];
                    fill_pattern(src, src_off ^ dst_off);
                    let expected = ref_xor_32(src, &key);
                    let dst = &mut dst_backing[dst_off..dst_off + len];
                    xor_repeating_32(src, dst, &key);
                    assert_eq!(
                        dst,
                        expected.as_slice(),
                        "alignment mismatch len={len} src_off={src_off} dst_off={dst_off}"
                    );
                }
            }
        }
    }

    #[test]
    fn xor_repeating_32_matches_reference_for_large_packets() {
        let key = test_key_32();
        for len in [1200usize, 1400, 16384] {
            for off in [0usize, 1, 3, 7, 15, 16, 31] {
                let mut src_backing = vec![0u8; off + len];
                let mut dst_backing = vec![0u8; (31 - off) + len];
                let src = &mut src_backing[off..off + len];
                fill_pattern(src, len ^ off);
                let expected = ref_xor_32(src, &key);

                let dst = &mut dst_backing[31 - off..31 - off + len];
                xor_repeating_32(src, dst, &key);
                assert_eq!(
                    dst,
                    expected.as_slice(),
                    "large mismatch len={len} off={off}"
                );

                let mut in_place = src.to_vec();
                xor_repeating_32_in_place(&mut in_place, &key);
                assert_eq!(in_place, expected);
            }
        }
    }

    #[test]
    #[should_panic(expected = "source and destination lengths must match")]
    fn xor_repeating_32_panics_on_length_mismatch() {
        let key = test_key_32();
        let src = [1u8; 8];
        let mut dst = [0u8; 7];
        xor_repeating_32(&src, &mut dst, &key);
    }

    #[test]
    #[should_panic(expected = "source and destination lengths must match")]
    fn xor_repeating_32_uninit_panics_on_length_mismatch() {
        let key = test_key_32();
        let src = [1u8; 8];
        let mut dst = [MaybeUninit::uninit(); 9];
        xor_repeating_32_uninit(&src, &mut dst, &key);
    }

    #[test]
    fn xor_repeating_4_in_place_matches_reference_across_lengths_offsets_and_alignments() {
        let masks = [[0x37, 0xfa, 0x21, 0x3d], [0xde, 0xad, 0xbe, 0xef]];
        let mut backing = [0u8; 32 + 160];

        for mask in masks {
            for offset in 0..4usize {
                for len in 0..=160usize {
                    let align = (len + offset * 5) % 32;
                    let slice = &mut backing[align..align + len];
                    fill_pattern(slice, len ^ offset ^ align);
                    let orig = slice.to_vec();
                    let expected = ref_xor_4(&orig, mask, offset);

                    xor_repeating_4_in_place(slice, mask, offset);
                    assert_eq!(
                        slice,
                        expected.as_slice(),
                        "mismatch mask={mask:02x?} offset={offset} align={align} len={len}"
                    );

                    // Second application restores original payload.
                    xor_repeating_4_in_place(slice, mask, offset);
                    assert_eq!(slice, orig.as_slice());

                    // Scalar fallback matches as well.
                    let mut scalar_buf = orig;
                    xor_repeating_4_scalar(&mut scalar_buf, rotate_mask4(mask, offset));
                    assert_eq!(scalar_buf, expected);
                }
            }
        }

        // Exhaustively check all 32 start alignments and all 4 offsets across boundary lengths.
        let mask = masks[0];
        for align in 0..32usize {
            for offset in [0usize, 1, 2, 3, usize::MAX - 1, usize::MAX] {
                for len in [0usize, 1, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 65, 97, 129] {
                    let slice = &mut backing[align..align + len];
                    fill_pattern(slice, align ^ len);
                    let expected = ref_xor_4(slice, mask, offset);
                    xor_repeating_4_in_place(slice, mask, offset);
                    assert_eq!(
                        slice,
                        expected.as_slice(),
                        "boundary mismatch align={align} offset={offset} len={len}"
                    );
                }
            }
        }
    }

    #[test]
    fn xor_repeating_4_in_place_matches_reference_for_large_buffers() {
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        for len in [1024usize, 16384, 16384 + 3] {
            let mut backing = vec![0u8; 32 + len];
            for align in 0..32usize {
                for offset in 0..4usize {
                    let slice = &mut backing[align..align + len];
                    fill_pattern(slice, align ^ offset ^ len);
                    let expected = ref_xor_4(slice, mask, offset);
                    xor_repeating_4_in_place(slice, mask, offset);
                    assert_eq!(
                        slice,
                        expected.as_slice(),
                        "large mismatch len={len} align={align} offset={offset}"
                    );
                }
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x86_sse2_paths_match_reference() {
        let key = test_key_32();
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        for len in [0usize, 1, 7, 15, 16, 31, 32, 33, 63, 64, 1200, 1400] {
            let mut src = vec![0u8; len];
            fill_pattern(&mut src, len);
            let expected32 = ref_xor_32(&src, &key);
            let mut dst = vec![0u8; len];
            // SAFETY: SSE2 is baseline on x86_64; slices are non-overlapping of length `len`.
            unsafe {
                xor_repeating_32_sse2(src.as_ptr(), dst.as_mut_ptr(), len, &key);
            }
            assert_eq!(dst, expected32);

            for offset in 0..4usize {
                let mut buf = src.clone();
                let expected4 = ref_xor_4(&buf, mask, offset);
                // SAFETY: SSE2 is baseline on x86_64.
                unsafe {
                    xor_repeating_4_sse2(&mut buf, rotate_mask4(mask, offset));
                }
                assert_eq!(buf, expected4);
            }
        }
    }
}
