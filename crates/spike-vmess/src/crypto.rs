//! Cryptographic primitives, key derivation, and legacy CFB-128 cipher for VMess.

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit as AesKeyInit};
use anyhow::{Result, bail};
use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use rand::Rng;
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::error::Unspecified;
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};

const KDF_SALT: &[u8] = b"VMess AEAD KDF";

/// AES-128-CFB state for the legacy (alterId) VMess wire format. CFB
/// encrypt and decrypt are symmetric: the keystream block is E(iv) and the
/// IV feedbacks the ciphertext (the byte actually sent on the wire).
pub(crate) struct Cfb128 {
    cipher: Aes128,
    iv: [u8; 16],
    keystream: [u8; 16],
    pos: usize,
}

impl Cfb128 {
    pub(crate) fn new(key: &[u8; 16], iv: &[u8; 16]) -> Self {
        Self {
            cipher: Aes128::new_from_slice(key).expect("16-byte aes key"),
            iv: *iv,
            keystream: [0u8; 16],
            pos: 16,
        }
    }

    /// XOR `data` with the CFB keystream. `encrypt` selects the feedback
    /// source: the ciphertext byte for encryption, the raw input byte for
    /// decryption (both equal the wire byte).
    pub(crate) fn apply(&mut self, data: &mut [u8], encrypt: bool) {
        if data.is_empty() {
            return;
        }
        let mut rest = data;
        if self.pos < 16 {
            let take = (16 - self.pos).min(rest.len());
            let (head, tail) = rest.split_at_mut(take);
            for byte in head {
                let original = *byte;
                *byte ^= self.keystream[self.pos];
                self.iv[self.pos] = if encrypt { *byte } else { original };
                self.pos += 1;
            }
            rest = tail;
            if rest.is_empty() {
                return;
            }
        }

        if encrypt {
            while rest.len() >= 16 {
                let (chunk, tail) = rest.split_at_mut(16);
                let mut block = self.iv;
                self.cipher.encrypt_block((&mut block).into());
                let ks = u128::from_ne_bytes(block);
                let input = u128::from_ne_bytes(chunk.try_into().expect("16-byte chunk"));
                let out = (input ^ ks).to_ne_bytes();
                chunk.copy_from_slice(&out);
                self.iv = out;
                rest = tail;
            }
        } else {
            const BATCH: usize = 16;
            while rest.len() >= 16 {
                let nblocks = (rest.len() / 16).min(BATCH);
                let (batch_bytes, tail) = rest.split_at_mut(nblocks * 16);
                let mut blocks = [aes::Block::default(); BATCH];
                blocks[0].copy_from_slice(&self.iv);
                for k in 1..nblocks {
                    blocks[k].copy_from_slice(&batch_bytes[(k - 1) * 16..k * 16]);
                }
                self.iv
                    .copy_from_slice(&batch_bytes[(nblocks - 1) * 16..nblocks * 16]);
                self.cipher.encrypt_blocks(&mut blocks[..nblocks]);
                for (chunk, ks_block) in batch_bytes
                    .as_chunks_mut::<16>()
                    .0
                    .iter_mut()
                    .zip(blocks[..nblocks].iter())
                {
                    let ks = u128::from_ne_bytes(
                        ks_block
                            .as_slice()
                            .try_into()
                            .expect("AES has a 16-byte block size"),
                    );
                    let ct = u128::from_ne_bytes(*chunk);
                    *chunk = (ct ^ ks).to_ne_bytes();
                }
                rest = tail;
            }
        }

        if !rest.is_empty() {
            let mut block = self.iv;
            self.cipher.encrypt_block((&mut block).into());
            self.keystream = block;
            self.pos = 0;
            for byte in rest {
                let original = *byte;
                *byte ^= self.keystream[self.pos];
                self.iv[self.pos] = if encrypt { *byte } else { original };
                self.pos += 1;
            }
        }
    }
}

/// Legacy authentication ID: HMAC-MD5(user-id, timestamp_be64).
pub(crate) fn legacy_auth_id(user_id: &[u8; 16], timestamp: u64) -> [u8; 16] {
    type HmacMd5 = Hmac<Md5>;
    let mut mac = <HmacMd5 as hmac::KeyInit>::new_from_slice(user_id).expect("hmac key");
    Mac::update(&mut mac, &timestamp.to_be_bytes());
    let out = Mac::finalize(mac).into_bytes();
    let mut id = [0u8; 16];
    id.copy_from_slice(&out);
    id
}

/// Seals a one-off AES-128-GCM request header field.
pub(crate) fn seal_header(
    key: &[u8; 16],
    iv: &[u8; 12],
    aad: &[u8],
    msg: &[u8],
) -> Result<Vec<u8>, Unspecified> {
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key)?);
    let mut out = msg.to_vec();
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(*iv), Aad::from(aad), &mut out)?;
    Ok(out)
}

/// Opens a one-off AES-128-GCM response header field.
pub(crate) fn open_header(
    key: &[u8; 16],
    iv: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Unspecified> {
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key)?);
    let mut plaintext = ciphertext.to_vec();
    let len = key
        .open_in_place(
            Nonce::assume_unique_for_key(*iv),
            Aad::empty(),
            &mut plaintext,
        )?
        .len();
    plaintext.truncate(len);
    Ok(plaintext)
}

pub(crate) fn parse_uuid(s: &str) -> Result<[u8; 16]> {
    let hex: Vec<u8> = s.bytes().filter(|b| *b != b'-').collect();
    if hex.len() != 32 || !hex.iter().all(u8::is_ascii_hexdigit) {
        bail!("invalid uuid `{s}`");
    }
    let mut out = [0u8; 16];
    let (pairs, _) = hex.as_chunks::<2>();
    for (dst, pair) in out.iter_mut().zip(pairs) {
        *dst = (hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => unreachable!("validated ascii hex digit"),
    }
}

pub(crate) fn cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(uuid);
    h.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    h.finalize().into()
}

pub(crate) fn seal_auth_id(cmd_key: &[u8; 16]) -> Result<[u8; 16]> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut plain = [0u8; 16];
    plain[0..8].copy_from_slice(&ts.to_be_bytes());
    rand::rng().fill_bytes(&mut plain[8..12]);
    let crc = crc32fast::hash(&plain[0..12]);
    plain[12..16].copy_from_slice(&crc.to_be_bytes());

    let key = kdf16(cmd_key, &[b"AES Auth ID Encryption"]);
    let cipher = Aes128::new_from_slice(&key).map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut block = plain;
    cipher.encrypt_block((&mut block).into());
    Ok(block)
}

pub(crate) fn chacha_key(key: &[u8; 16]) -> [u8; 32] {
    let first = Md5::digest(key);
    let second = Md5::digest(first);
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

pub(crate) fn kdf(cmd_key: &[u8], path: &[&[u8]]) -> Vec<u8> {
    type HmacSha256 = Hmac<Sha256>;

    fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut mac = <HmacSha256 as hmac::KeyInit>::new_from_slice(key).expect("hmac key");
        Mac::update(&mut mac, data);
        Mac::finalize(mac).into_bytes().to_vec()
    }

    // v2ray's chained-HMAC KDF (v2fly/v2ray-core `aead.KDF`): the innermost
    // hash is HMAC-SHA256 keyed with KDF_SALT, each path element becomes the
    // key of the next outer layer (outermost = last element), and cmd_key is
    // the final message:
    //   KDF(key, p1..pn) = HMAC(pn, ... HMAC(p1, HMAC(salt, ·)) ... )(key)
    // i.e. layer f_{i+1} over message m is
    //   f_i((K_{i+1} ⊕ opad) || f_i((K_{i+1} ⊕ ipad) || m)).
    let mut keys: Vec<&[u8]> = Vec::with_capacity(path.len() + 1);
    keys.push(KDF_SALT);
    keys.extend_from_slice(path);

    fn eval(keys: &[&[u8]], idx: usize, msg: &[u8]) -> Vec<u8> {
        let key = keys[idx];
        if idx == 0 {
            return hmac_sha256(key, msg);
        }
        let mut key_block = [0u8; 64];
        key_block[..key.len().min(64)].copy_from_slice(&key[..key.len().min(64)]);
        let ipad: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
        let opad: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
        let mut inner = ipad;
        inner.extend_from_slice(msg);
        let inner_hash = eval(keys, idx - 1, &inner);
        let mut outer = opad;
        outer.extend_from_slice(&inner_hash);
        eval(keys, idx - 1, &outer)
    }

    eval(&keys, keys.len() - 1, cmd_key)
}

pub(crate) fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let full = kdf(key, path);
    let mut o = [0u8; 16];
    o.copy_from_slice(&full[..16]);
    o
}

pub(crate) fn kdf12(key: &[u8], path: &[&[u8]]) -> [u8; 12] {
    let full = kdf(key, path);
    let mut o = [0u8; 12];
    o.copy_from_slice(&full[..12]);
    o
}

pub(crate) fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for b in data {
        hash ^= u32::from(*b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

#[cfg(test)]
mod cfb128_pipeline_tests {
    use super::*;

    fn reference_cfb128(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8], encrypt: bool) {
        let cipher = Aes128::new_from_slice(key).unwrap();
        let mut state_iv = *iv;
        let mut ks = [0u8; 16];
        let mut pos = 16usize;
        for byte in data {
            if pos == 16 {
                let mut block = state_iv;
                cipher.encrypt_block((&mut block).into());
                ks = block;
                pos = 0;
            }
            let orig = *byte;
            *byte ^= ks[pos];
            state_iv[pos] = if encrypt { *byte } else { orig };
            pos += 1;
        }
    }

    #[test]
    fn pipelined_cfb128_matches_bytewise_reference() {
        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        for len in [0usize, 1, 15, 16, 17, 127, 128, 255, 256, 257, 1000, 16_384] {
            let plain: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(31).wrapping_add(9))
                .collect();
            let mut expected = plain.clone();
            reference_cfb128(&key, &iv, &mut expected, true);

            let mut ct = plain.clone();
            Cfb128::new(&key, &iv).apply(&mut ct, true);
            assert_eq!(ct, expected, "enc len={len}");

            let mut pt = ct.clone();
            Cfb128::new(&key, &iv).apply(&mut pt, false);
            assert_eq!(pt, plain, "dec len={len}");
        }

        let splits = [0usize, 1, 3, 15, 16, 17, 255, 256, 257, 5, 100, 13, 512];
        let total: usize = splits.iter().sum();
        let plain: Vec<u8> = (0..total)
            .map(|i| (i as u8).wrapping_mul(59).wrapping_add(1))
            .collect();
        let mut expected = plain.clone();
        reference_cfb128(&key, &iv, &mut expected, true);

        let mut enc = Cfb128::new(&key, &iv);
        let mut ct = plain.clone();
        let mut off = 0;
        for &n in &splits {
            enc.apply(&mut ct[off..off + n], true);
            off += n;
        }
        assert_eq!(ct, expected);

        let mut dec = Cfb128::new(&key, &iv);
        let mut pt = ct.clone();
        off = 0;
        for &n in &splits {
            dec.apply(&mut pt[off..off + n], false);
            off += n;
        }
        assert_eq!(pt, plain);
    }
}
