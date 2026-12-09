use crate::{LEN_SIZE, SsMethod, TAG_LEN};
use anyhow::{Result, bail};

pub(crate) fn stream_key(method: SsMethod, password: &str) -> Result<Vec<u8>> {
    match method {
        method if method.is_stream() => Ok(evp_bytes_to_key(password.as_bytes(), method.key_len())),
        _ => bail!("stream method {method:?} key not implemented"),
    }
}

pub(crate) fn stream_iv_len(method: SsMethod) -> usize {
    match method {
        SsMethod::Rc4 => 0,
        SsMethod::Rc4Md5 => 16,
        SsMethod::Aes128Cfb
        | SsMethod::Aes192Cfb
        | SsMethod::Aes256Cfb
        | SsMethod::Aes128Ctr
        | SsMethod::Aes192Ctr
        | SsMethod::Aes256Ctr => 16,
        SsMethod::Salsa20 | SsMethod::Chacha20 => 8,
        SsMethod::Chacha20Ietf => 12,
        _ => bail_unreachable_iv(method),
    }
}

fn bail_unreachable_iv(method: SsMethod) -> usize {
    unreachable!("stream IV for {method:?}")
}

/// Stream-cipher state for legacy Shadowsocks methods.
#[derive(Clone, Copy)]
pub(crate) enum Direction {
    Encrypt,
    Decrypt,
}

/// Manual CFB mode over an AES block cipher (encryption and decryption are
/// symmetric in CFB: the keystream is E(iv), and the IV feedbacks the
/// ciphertext block).
pub(crate) struct CfbCipher<C> {
    cipher: C,
    iv: [u8; 16],
    buffer: [u8; 16],
    pos: usize,
}

impl<C: cipher::KeyInit> CfbCipher<C> {
    pub(crate) fn new(key: Vec<u8>, iv: Vec<u8>) -> Self {
        let mut iv_block = [0u8; 16];
        iv_block[..iv.len().min(16)].copy_from_slice(&iv[..iv.len().min(16)]);
        Self {
            cipher: C::new_from_slice(&key).expect("validated AES key length"),
            iv: iv_block,
            buffer: [0u8; 16],
            pos: 16,
        }
    }

    fn apply_keystream(&mut self, data: &mut [u8], encrypt: bool)
    where
        C: cipher::BlockCipherEncrypt,
    {
        if data.is_empty() {
            return;
        }
        let mut rest = data;
        // Drain any remaining bytes of the currently buffered keystream block.
        if self.pos < 16 {
            let take = (16 - self.pos).min(rest.len());
            let (head, tail) = rest.split_at_mut(take);
            for byte in head {
                let original = *byte;
                *byte ^= self.buffer[self.pos];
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
                let mut block = cipher::Block::<C>::try_from(self.iv.as_slice())
                    .expect("AES has a 16-byte block size");
                self.cipher.encrypt_block(&mut block);
                let ks = u128::from_ne_bytes(
                    block
                        .as_slice()
                        .try_into()
                        .expect("AES has a 16-byte block size"),
                );
                let input = u128::from_ne_bytes(chunk.try_into().expect("16-byte chunk"));
                let out = (input ^ ks).to_ne_bytes();
                chunk.copy_from_slice(&out);
                self.iv = out;
                rest = tail;
            }
        } else {
            // In CFB128 decryption, every ciphertext block is already known, so
            // we can encrypt up to 16 independent input blocks in parallel to
            // saturate AES-NI / ARMv8-CE pipelines.
            const BATCH: usize = 16;
            while rest.len() >= 16 {
                let nblocks = (rest.len() / 16).min(BATCH);
                let (batch_bytes, tail) = rest.split_at_mut(nblocks * 16);
                let mut blocks: [cipher::Block<C>; BATCH] =
                    std::array::from_fn(|_| cipher::Block::<C>::default());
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
            let mut block = cipher::Block::<C>::try_from(self.iv.as_slice())
                .expect("AES has a 16-byte block size");
            self.cipher.encrypt_block(&mut block);
            self.buffer.copy_from_slice(&block);
            self.pos = 0;
            for byte in rest {
                let original = *byte;
                *byte ^= self.buffer[self.pos];
                self.iv[self.pos] = if encrypt { *byte } else { original };
                self.pos += 1;
            }
        }
    }
}

pub(crate) enum StreamCipher {
    Rc4(rc4::Rc4),
    Rc4Md5(rc4::Rc4),
    Aes128CfbEnc(CfbCipher<aes::Aes128>),
    Aes128CfbDec(CfbCipher<aes::Aes128>),
    Aes192CfbEnc(CfbCipher<aes::Aes192>),
    Aes192CfbDec(CfbCipher<aes::Aes192>),
    Aes256CfbEnc(CfbCipher<aes::Aes256>),
    Aes256CfbDec(CfbCipher<aes::Aes256>),
    Aes128CtrEnc(ctr::Ctr128BE<aes::Aes128>),
    Aes128CtrDec(ctr::Ctr128BE<aes::Aes128>),
    Aes192CtrEnc(ctr::Ctr128BE<aes::Aes192>),
    Aes192CtrDec(ctr::Ctr128BE<aes::Aes192>),
    Aes256CtrEnc(ctr::Ctr128BE<aes::Aes256>),
    Aes256CtrDec(ctr::Ctr128BE<aes::Aes256>),
    Salsa20Enc(salsa20::Salsa20),
    Salsa20Dec(salsa20::Salsa20),
    Chacha20Enc(chacha20::ChaCha20Legacy),
    Chacha20Dec(chacha20::ChaCha20Legacy),
    Chacha20IetfEnc(chacha20::ChaCha20),
    Chacha20IetfDec(chacha20::ChaCha20),
}

impl StreamCipher {
    pub(crate) fn new(
        method: SsMethod,
        key: &[u8],
        iv: &[u8],
        direction: Direction,
    ) -> Result<Self> {
        use cipher::{KeyInit, KeyIvInit};
        match method {
            SsMethod::Rc4 => Ok(Self::Rc4(
                rc4::Rc4::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid RC4 key"))?,
            )),
            SsMethod::Rc4Md5 => Ok(Self::Rc4Md5(
                rc4::Rc4::new_from_slice(&rc4_md5_session_key(key, iv))
                    .map_err(|_| anyhow::anyhow!("invalid RC4-MD5 key"))?,
            )),
            SsMethod::Aes128Cfb => {
                let (k, v) = (key.to_vec(), iv.to_vec());
                match direction {
                    Direction::Encrypt => Ok(Self::Aes128CfbEnc(CfbCipher::new(k, v))),
                    Direction::Decrypt => Ok(Self::Aes128CfbDec(CfbCipher::new(k, v))),
                }
            }
            SsMethod::Aes192Cfb => {
                let (k, v) = (key.to_vec(), iv.to_vec());
                match direction {
                    Direction::Encrypt => Ok(Self::Aes192CfbEnc(CfbCipher::new(k, v))),
                    Direction::Decrypt => Ok(Self::Aes192CfbDec(CfbCipher::new(k, v))),
                }
            }
            SsMethod::Aes256Cfb => {
                let (k, v) = (key.to_vec(), iv.to_vec());
                match direction {
                    Direction::Encrypt => Ok(Self::Aes256CfbEnc(CfbCipher::new(k, v))),
                    Direction::Decrypt => Ok(Self::Aes256CfbDec(CfbCipher::new(k, v))),
                }
            }
            SsMethod::Aes128Ctr => {
                let cipher = ctr::Ctr128BE::<aes::Aes128>::new_from_slices(key, iv)
                    .map_err(|_| anyhow::anyhow!("invalid AES-128-CTR key or IV"))?;
                match direction {
                    Direction::Encrypt => Ok(Self::Aes128CtrEnc(cipher)),
                    Direction::Decrypt => Ok(Self::Aes128CtrDec(cipher)),
                }
            }
            SsMethod::Aes192Ctr => {
                let cipher = ctr::Ctr128BE::<aes::Aes192>::new_from_slices(key, iv)
                    .map_err(|_| anyhow::anyhow!("invalid AES-192-CTR key or IV"))?;
                match direction {
                    Direction::Encrypt => Ok(Self::Aes192CtrEnc(cipher)),
                    Direction::Decrypt => Ok(Self::Aes192CtrDec(cipher)),
                }
            }
            SsMethod::Aes256Ctr => {
                let cipher = ctr::Ctr128BE::<aes::Aes256>::new_from_slices(key, iv)
                    .map_err(|_| anyhow::anyhow!("invalid AES-256-CTR key or IV"))?;
                match direction {
                    Direction::Encrypt => Ok(Self::Aes256CtrEnc(cipher)),
                    Direction::Decrypt => Ok(Self::Aes256CtrDec(cipher)),
                }
            }
            SsMethod::Salsa20 => {
                let cipher = salsa20::Salsa20::new_from_slices(key, iv)
                    .map_err(|_| anyhow::anyhow!("invalid Salsa20 key or IV"))?;
                match direction {
                    Direction::Encrypt => Ok(Self::Salsa20Enc(cipher)),
                    Direction::Decrypt => Ok(Self::Salsa20Dec(cipher)),
                }
            }
            SsMethod::Chacha20 => {
                let cipher = chacha20::ChaCha20Legacy::new_from_slices(key, iv)
                    .map_err(|_| anyhow::anyhow!("invalid ChaCha20 key or IV"))?;
                match direction {
                    Direction::Encrypt => Ok(Self::Chacha20Enc(cipher)),
                    Direction::Decrypt => Ok(Self::Chacha20Dec(cipher)),
                }
            }
            SsMethod::Chacha20Ietf => {
                let cipher = chacha20::ChaCha20::new_from_slices(key, iv)
                    .map_err(|_| anyhow::anyhow!("invalid ChaCha20-IETF key or IV"))?;
                match direction {
                    Direction::Encrypt => Ok(Self::Chacha20IetfEnc(cipher)),
                    Direction::Decrypt => Ok(Self::Chacha20IetfDec(cipher)),
                }
            }
            _ => bail!("not a stream method"),
        }
    }

    pub(crate) fn apply_keystream(&mut self, data: &mut [u8]) {
        use cipher::StreamCipher;
        match self {
            Self::Rc4(c) | Self::Rc4Md5(c) => {
                c.apply_keystream(data);
            }
            Self::Aes128CfbEnc(c) => {
                c.apply_keystream(data, true);
            }
            Self::Aes128CfbDec(c) => {
                c.apply_keystream(data, false);
            }
            Self::Aes192CfbEnc(c) => {
                c.apply_keystream(data, true);
            }
            Self::Aes192CfbDec(c) => {
                c.apply_keystream(data, false);
            }
            Self::Aes256CfbEnc(c) => {
                c.apply_keystream(data, true);
            }
            Self::Aes256CfbDec(c) => {
                c.apply_keystream(data, false);
            }
            Self::Aes128CtrEnc(c) | Self::Aes128CtrDec(c) => {
                c.apply_keystream(data);
            }
            Self::Aes192CtrEnc(c) | Self::Aes192CtrDec(c) => {
                c.apply_keystream(data);
            }
            Self::Aes256CtrEnc(c) | Self::Aes256CtrDec(c) => {
                c.apply_keystream(data);
            }
            Self::Salsa20Enc(c) | Self::Salsa20Dec(c) => {
                c.apply_keystream(data);
            }
            Self::Chacha20Enc(c) | Self::Chacha20Dec(c) => {
                c.apply_keystream(data);
            }
            Self::Chacha20IetfEnc(c) | Self::Chacha20IetfDec(c) => {
                c.apply_keystream(data);
            }
        }
    }
}

pub(crate) fn rc4_md5_session_key(key: &[u8], iv: &[u8]) -> [u8; 16] {
    use md5::{Digest, Md5};
    let mut hasher = Md5::new();
    hasher.update(key);
    hasher.update(iv);
    hasher.finalize().into()
}

/// AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 run on ring, whose assembly
/// uses the CPU's AES, carry-less multiply and vector units. AES-192-GCM runs
/// on aws-lc-rs assembly, and XChaCha20-Poly1305 derives its per-nonce subkey
/// via HChaCha20 before invoking ring's assembly ChaCha20-Poly1305.
pub(crate) fn ring_key(
    algorithm: &'static ring::aead::Algorithm,
    name: &str,
    key: &[u8],
) -> Result<ring::aead::LessSafeKey> {
    ring::aead::UnboundKey::new(algorithm, key)
        .map(ring::aead::LessSafeKey::new)
        .map_err(|_| anyhow::anyhow!("{name} key: invalid length {}", key.len()))
}

pub(crate) fn aws_lc_aes192_key(key: &[u8]) -> Result<aws_lc_rs::aead::LessSafeKey> {
    aws_lc_rs::aead::UnboundKey::new(&aws_lc_rs::aead::AES_192_GCM, key)
        .map(aws_lc_rs::aead::LessSafeKey::new)
        .map_err(|_| anyhow::anyhow!("aes-192 key: invalid length {}", key.len()))
}

/// Encrypts `out[body..]` in place under `nonce` and appends the tag using aws-lc-rs.
pub(crate) fn aws_lc_seal_appending(
    key: &aws_lc_rs::aead::LessSafeKey,
    nonce: &[u8],
    out: &mut Vec<u8>,
    body: usize,
) -> Result<()> {
    let nonce = aws_lc_rs::aead::Nonce::try_assume_unique_for_key(nonce)
        .map_err(|_| anyhow::anyhow!("invalid AEAD nonce length"))?;
    let tag = key
        .seal_in_place_separate_tag(nonce, aws_lc_rs::aead::Aad::empty(), &mut out[body..])
        .map_err(|_| anyhow::anyhow!("encrypt failed"))?;
    out.extend_from_slice(tag.as_ref());
    Ok(())
}

/// Decrypts `body` in place against a detached `tag` using aws-lc-rs.
pub(crate) fn aws_lc_open_detached(
    key: &aws_lc_rs::aead::LessSafeKey,
    nonce: &[u8],
    body: &mut [u8],
    tag: &[u8],
) -> Result<()> {
    let nonce = aws_lc_rs::aead::Nonce::try_assume_unique_for_key(nonce)
        .map_err(|_| anyhow::anyhow!("invalid AEAD nonce length"))?;
    if tag.len() != TAG_LEN {
        bail!("invalid authentication tag length");
    }
    key.open_in_place_separate_tag(nonce, aws_lc_rs::aead::Aad::empty(), tag, body)
        .map_err(|_| anyhow::anyhow!("decrypt failed"))?;
    Ok(())
}

/// Derives the IETF ChaCha20-Poly1305 subkey and 12-byte nonce from a 32-byte
/// key and 24-byte XNonce per draft-irtf-cfrg-xchacha.
fn xchacha_subkey_and_nonce(
    key: &[u8; 32],
    xnonce: &[u8],
) -> Result<(ring::aead::LessSafeKey, [u8; 12])> {
    if xnonce.len() != 24 {
        bail!("invalid AEAD nonce length");
    }
    let prefix: &[u8; 16] = xnonce[..16].try_into().expect("checked 24-byte xnonce");
    let subkey = chacha20::hchacha::<chacha20::R20>(key.into(), prefix.into());
    let mut ietf_nonce = [0u8; 12];
    ietf_nonce[4..].copy_from_slice(&xnonce[16..24]);
    let subkey = ring_key(
        &ring::aead::CHACHA20_POLY1305,
        "xchacha-subkey",
        subkey.as_ref(),
    )?;
    Ok((subkey, ietf_nonce))
}

/// Encrypts `out[body..]` in place under a 24-byte `xnonce` via HChaCha20 + ring
/// ChaCha20-Poly1305 and appends the 16-byte tag.
pub(crate) fn xchacha_seal_appending(
    key: &[u8; 32],
    xnonce: &[u8],
    out: &mut Vec<u8>,
    body: usize,
) -> Result<()> {
    let (subkey, ietf_nonce) = xchacha_subkey_and_nonce(key, xnonce)?;
    ring_seal_appending(&subkey, &ietf_nonce, out, body)
}

/// Decrypts `body` in place under a 24-byte `xnonce` against a detached `tag`
/// via HChaCha20 + ring ChaCha20-Poly1305.
pub(crate) fn xchacha_open_detached(
    key: &[u8; 32],
    xnonce: &[u8],
    body: &mut [u8],
    tag: &[u8],
) -> Result<()> {
    let (subkey, ietf_nonce) = xchacha_subkey_and_nonce(key, xnonce)?;
    ring_open_detached(&subkey, &ietf_nonce, body, tag)
}

/// Encrypts `out[body..]` in place under `nonce` and appends the tag.
pub(crate) fn ring_seal_appending(
    key: &ring::aead::LessSafeKey,
    nonce: &[u8],
    out: &mut Vec<u8>,
    body: usize,
) -> Result<()> {
    let nonce = ring::aead::Nonce::try_assume_unique_for_key(nonce)
        .map_err(|_| anyhow::anyhow!("invalid AEAD nonce length"))?;
    let tag = key
        .seal_in_place_separate_tag(nonce, ring::aead::Aad::empty(), &mut out[body..])
        .map_err(|_| anyhow::anyhow!("encrypt failed"))?;
    out.extend_from_slice(tag.as_ref());
    Ok(())
}

/// Decrypts `body` in place against a detached `tag`. On failure ring zeroes
/// `body` rather than leaving the ciphertext in place.
pub(crate) fn ring_open_detached(
    key: &ring::aead::LessSafeKey,
    nonce: &[u8],
    body: &mut [u8],
    tag: &[u8],
) -> Result<()> {
    let nonce = ring::aead::Nonce::try_assume_unique_for_key(nonce)
        .map_err(|_| anyhow::anyhow!("invalid AEAD nonce length"))?;
    let tag = ring::aead::Tag::try_from(tag)
        .map_err(|_| anyhow::anyhow!("invalid authentication tag length"))?;
    key.open_in_place_separate_tag(nonce, ring::aead::Aad::empty(), tag, body, 0..)
        .map_err(|_| anyhow::anyhow!("decrypt failed"))?;
    Ok(())
}

#[allow(clippy::large_enum_variant)] // cipher struct sizes differ per AEAD impl
pub(crate) enum AeadCipher {
    Ring(ring::aead::LessSafeKey, u64),
    Aes192(aws_lc_rs::aead::LessSafeKey, u64),
    XChaCha([u8; 32], u64),
}

impl AeadCipher {
    pub(crate) fn new(method: SsMethod, key: &[u8]) -> Result<Self> {
        match method {
            SsMethod::Aes128Gcm | SsMethod::Blake3Aes128Gcm => Ok(Self::Ring(
                ring_key(&ring::aead::AES_128_GCM, "aes-128", key)?,
                0,
            )),
            SsMethod::Aes192Gcm => Ok(Self::Aes192(aws_lc_aes192_key(key)?, 0)),
            SsMethod::Aes256Gcm | SsMethod::Blake3Aes256Gcm => Ok(Self::Ring(
                ring_key(&ring::aead::AES_256_GCM, "aes-256", key)?,
                0,
            )),
            SsMethod::Chacha20IetfPoly1305 | SsMethod::Blake3Chacha20Poly1305 => Ok(Self::Ring(
                ring_key(&ring::aead::CHACHA20_POLY1305, "chacha", key)?,
                0,
            )),
            SsMethod::XChacha20IetfPoly1305 => {
                let key: [u8; 32] = key
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("xchacha key: invalid length {}", key.len()))?;
                Ok(Self::XChaCha(key, 0))
            }
            SsMethod::None => {
                bail!("none routed to AEAD path")
            }
            SsMethod::Rc4
            | SsMethod::Rc4Md5
            | SsMethod::Aes128Cfb
            | SsMethod::Aes192Cfb
            | SsMethod::Aes256Cfb
            | SsMethod::Aes128Ctr
            | SsMethod::Aes192Ctr
            | SsMethod::Aes256Ctr
            | SsMethod::Salsa20
            | SsMethod::Chacha20
            | SsMethod::Chacha20Ietf => {
                bail!("stream cipher method routed to AEAD path")
            }
        }
    }

    pub(crate) fn next_nonce(&mut self) -> u64 {
        match self {
            Self::Ring(_, n) | Self::Aes192(_, n) | Self::XChaCha(_, n) => {
                let cur = *n;
                *n += 1;
                cur
            }
        }
    }

    pub(crate) fn seal(&self, counter: u64, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
        out.extend_from_slice(plaintext);
        self.seal_appending(counter, &mut out, 0)?;
        Ok(out)
    }

    pub(crate) fn open(&self, counter: u64, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let Some(body_len) = ciphertext.len().checked_sub(TAG_LEN) else {
            bail!("decrypt failed");
        };
        let mut plaintext = ciphertext[..body_len].to_vec();
        self.open_detached(counter, &mut plaintext, &ciphertext[body_len..])?;
        Ok(plaintext)
    }

    /// Decrypts `body` in place against a detached trailing `tag`, so a
    /// frame can be decrypted directly inside the caller's receive buffer.
    pub(crate) fn open_detached(&self, counter: u64, body: &mut [u8], tag: &[u8]) -> Result<()> {
        match self {
            Self::Ring(key, _) => ring_open_detached(key, &nonce_bytes(counter), body, tag),
            Self::Aes192(key, _) => aws_lc_open_detached(key, &nonce_bytes(counter), body, tag),
            Self::XChaCha(key, _) => xchacha_open_detached(key, &xnonce_bytes(counter), body, tag),
        }
    }

    /// Encrypts `out[body..]` in place and appends its authentication tag.
    pub(crate) fn seal_appending(
        &self,
        counter: u64,
        out: &mut Vec<u8>,
        body: usize,
    ) -> Result<()> {
        match self {
            Self::Ring(key, _) => ring_seal_appending(key, &nonce_bytes(counter), out, body),
            Self::Aes192(key, _) => aws_lc_seal_appending(key, &nonce_bytes(counter), out, body),
            Self::XChaCha(key, _) => xchacha_seal_appending(key, &xnonce_bytes(counter), out, body),
        }
    }
}

/// 24-byte XChaCha20-Poly1305 nonce: `[8-byte LE counter][16 zero bytes]`,
/// matching the AEAD 2017 nonce scheme extended for XChaCha
/// (same first 12 bytes as chacha20-ietf-poly1305).
pub(crate) fn xnonce_bytes(counter: u64) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..8].copy_from_slice(&counter.to_le_bytes());
    n
}

pub(crate) fn nonce_bytes(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&counter.to_le_bytes());
    n
}

pub(crate) fn encrypt_chunk(
    enc: &mut AeadCipher,
    payload: &[u8],
    max_payload: usize,
) -> Result<Vec<u8>> {
    if payload.len() > max_payload {
        bail!("ss payload too large");
    }
    let mut out = Vec::new();
    encrypt_chunk_into(enc, payload, &mut out)?;
    Ok(out)
}

/// Appends one encrypted chunk (length frame + payload frame) to `out`,
/// sealing both frames directly inside `out` without temporary buffers.
pub(crate) fn encrypt_chunk_into(
    enc: &mut AeadCipher,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    let start = out.len();
    out.reserve(LEN_SIZE + payload.len() + 2 * TAG_LEN);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    let result = seal_appended(enc, out, start).and_then(|()| {
        let body = out.len();
        out.extend_from_slice(payload);
        seal_appended(enc, out, body)
    });
    if result.is_err() {
        out.truncate(start);
    }
    result
}

/// Seals `out[body..]` in place with the next nonce and appends its tag.
fn seal_appended(enc: &mut AeadCipher, out: &mut Vec<u8>, body: usize) -> Result<()> {
    let n = enc.next_nonce();
    enc.seal_appending(n, out, body)
}

pub(crate) fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    use md5::{Digest, Md5};
    let mut key = Vec::with_capacity(key_len);
    let mut last = Vec::new();
    while key.len() < key_len {
        let mut hasher = Md5::new();
        hasher.update(&last);
        hasher.update(password);
        last = hasher.finalize().to_vec();
        key.extend_from_slice(&last);
    }
    key.truncate(key_len);
    key
}

pub(crate) fn hkdf_sha1_ss(ikm: &[u8], salt: &[u8], out_len: usize) -> Result<[u8; 32]> {
    use hkdf::Hkdf;
    use sha1::Sha1;
    if out_len > 32 {
        bail!("hkdf output length {out_len} exceeds 32 bytes");
    }
    let hk = Hkdf::<Sha1>::new(Some(salt), ikm);
    let mut okm = [0u8; 32];
    hk.expand(b"ss-subkey", &mut okm[..out_len])
        .map_err(|_| anyhow::anyhow!("hkdf expand failed"))?;
    Ok(okm)
}
