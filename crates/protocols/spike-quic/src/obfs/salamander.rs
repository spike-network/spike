//! Hysteria2 Salamander UDP packet obfuscation.
//!
//! Wire format: `[8-byte salt][payload XOR keystream]`
//! keystream = BLAKE2b-256(PSK || salt), repeated as needed.

use anyhow::{Result, bail};
use blake2::{Blake2b256, Digest};
use rand::Rng;

const SALT_LEN: usize = 8;
const KEY_LEN: usize = 32;

/// Pre-hashed Salamander PSK state so per-packet keystream derivation only
/// absorbs the 8-byte salt instead of re-initializing and re-hashing the PSK.
#[derive(Clone)]
pub struct SalamanderKey {
    base: Blake2b256,
}

impl std::fmt::Debug for SalamanderKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SalamanderKey").finish_non_exhaustive()
    }
}

impl SalamanderKey {
    /// Validate `psk` and pre-update a BLAKE2b-256 state with it.
    #[inline]
    pub fn new(psk: &[u8]) -> Result<Self> {
        if psk.len() < 4 {
            bail!("salamander PSK must be at least 4 bytes");
        }
        let mut base = Blake2b256::new();
        base.update(psk);
        Ok(Self { base })
    }

    /// Derive the 32-byte repeating keystream block for `salt`.
    #[inline]
    pub fn keystream(&self, salt: &[u8]) -> [u8; KEY_LEN] {
        self.base.clone().chain_update(salt).finalize().into()
    }

    /// Obfuscate one UDP datagram; returns `salt || cipher`.
    #[inline]
    pub fn obfuscate(&self, plaintext: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(SALT_LEN + plaintext.len());
        self.obfuscate_into(plaintext, &mut out);
        out
    }

    /// Obfuscate one UDP datagram into a reusable output buffer without zero-filling.
    #[inline]
    pub fn obfuscate_into(&self, plaintext: &[u8], out: &mut Vec<u8>) {
        let mut salt = [0u8; SALT_LEN];
        rand::rng().fill_bytes(&mut salt);
        self.obfuscate_with_salt_into(&salt, plaintext, out);
    }

    #[inline]
    fn obfuscate_with_salt_into(&self, salt: &[u8; SALT_LEN], plaintext: &[u8], out: &mut Vec<u8>) {
        let key = self.keystream(salt);
        let total = SALT_LEN
            .checked_add(plaintext.len())
            .expect("salamander packet length overflow");
        out.clear();
        out.reserve(total);
        out.extend_from_slice(salt);
        let spare = &mut out.spare_capacity_mut()[..plaintext.len()];
        spike_transport::simd::xor_repeating_32_uninit(plaintext, spare, &key);
        // SAFETY: `extend_from_slice` initialized `out[..SALT_LEN]` and
        // `xor_repeating_32_uninit` initialized all `plaintext.len()` bytes
        // immediately following them.
        unsafe {
            out.set_len(total);
        }
    }

    /// Deobfuscate one UDP datagram; returns plaintext length written to `out`.
    #[inline]
    pub fn deobfuscate(&self, packet: &[u8], out: &mut [u8]) -> Result<usize> {
        if packet.len() <= SALT_LEN {
            bail!("salamander packet too short");
        }
        let salt = &packet[..SALT_LEN];
        let body = &packet[SALT_LEN..];
        if out.len() < body.len() {
            bail!("salamander output buffer too small");
        }
        let key = self.keystream(salt);
        spike_transport::simd::xor_repeating_32(body, &mut out[..body.len()], &key);
        Ok(body.len())
    }
}

/// Obfuscate one UDP datagram; returns salt||cipher.
pub fn obfuscate(psk: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    Ok(SalamanderKey::new(psk)?.obfuscate(plaintext))
}

/// Deobfuscate one UDP datagram; returns plaintext length written to `out`.
pub fn deobfuscate(psk: &[u8], packet: &[u8], out: &mut [u8]) -> Result<usize> {
    SalamanderKey::new(psk)?.deobfuscate(packet, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let psk = b"test-psk-long-enough";
        let msg = b"hello quic packet data";
        let wire = obfuscate(psk, msg).unwrap();
        assert_eq!(wire.len(), msg.len() + 8);
        let mut out = vec![0u8; msg.len()];
        let n = deobfuscate(psk, &wire, &mut out).unwrap();
        assert_eq!(n, msg.len());
        assert_eq!(&out[..], msg.as_slice());
    }

    #[test]
    fn keystream_is_blake2b_256_of_psk_then_salt() {
        let salt: Vec<u8> = (0..8).collect();
        let key = SalamanderKey::new(b"mock-secret").unwrap().keystream(&salt);
        let hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(
            hex,
            "d446faca1f5a1e07b8f52925504cc6e4bcaa9ef1952b444b96424a014b8bfced"
        );
    }

    #[test]
    fn cached_keystream_matches_uncached_across_psk_block_boundaries() {
        let salt = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        for psk_len in [4usize, 11, 64, 127, 128, 129, 256, 300] {
            let psk: Vec<u8> = (0..psk_len).map(|i| (i * 29 + 7) as u8).collect();
            let cached = SalamanderKey::new(&psk).unwrap().keystream(&salt);
            let direct: [u8; KEY_LEN] = Blake2b256::new()
                .chain_update(&psk)
                .chain_update(salt)
                .finalize()
                .into();
            assert_eq!(cached, direct, "keystream mismatch for psk_len={psk_len}");
        }
    }

    #[test]
    fn salamander_key_obfuscate_into_reuses_capacity_and_roundtrips_all_sizes() {
        let key = SalamanderKey::new(b"mock-salamander-key").unwrap();
        let mut wire = Vec::with_capacity(2048);
        let base_ptr = wire.as_ptr();

        for len in [1usize, 7, 15, 16, 31, 32, 33, 63, 64, 65, 1200, 1400, 100] {
            let plain: Vec<u8> = (0..len).map(|i| (i * 13 + 5) as u8).collect();
            key.obfuscate_into(&plain, &mut wire);
            assert_eq!(wire.len(), SALT_LEN + len);
            assert_eq!(wire.as_ptr(), base_ptr);

            let mut decoded = vec![0u8; len];
            let n = key.deobfuscate(&wire, &mut decoded).unwrap();
            assert_eq!(n, len);
            assert_eq!(decoded, plain);
        }
    }

    #[test]
    fn salamander_key_validates_inputs_and_redacts_debug() {
        assert!(SalamanderKey::new(b"abc").is_err());
        let key = SalamanderKey::new(b"mock-secret-psk").unwrap();
        let dbg = format!("{key:?}");
        assert!(!dbg.contains("mock-secret-psk"), "{dbg}");

        let mut out = [0u8; 4];
        assert!(key.deobfuscate(&[0u8; SALT_LEN], &mut out).is_err());
        assert!(key.deobfuscate(&[0u8; SALT_LEN + 5], &mut out).is_err());
    }
}
