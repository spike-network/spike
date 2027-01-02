//! v6 key derivation (Argon2id) and AES-128-GCM helpers.

use super::{AEAD_TAG_LEN, NONCE_LEN};
use anyhow::{Result, bail};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};

#[derive(Clone)]
pub(crate) struct V6Aead {
    key: LessSafeKey,
    nonce: [u8; NONCE_LEN],
}

impl V6Aead {
    pub(crate) fn new(key: &[u8; 16]) -> Self {
        Self {
            key: LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key).expect("16-byte AES key")),
            nonce: [0u8; NONCE_LEN],
        }
    }

    /// Seal `plaintext` in place, returning the 16-byte authentication tag,
    /// with `aad` authenticated but not encrypted.
    pub(crate) fn seal_in_place_slice(
        &mut self,
        plaintext: &mut [u8],
        aad: &[u8],
    ) -> Result<ring::aead::Tag> {
        let tag = self
            .key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(self.nonce),
                Aad::from(aad),
                plaintext,
            )
            .map_err(|_| anyhow::anyhow!("snell v6 encrypt failed"))?;
        self.bump_nonce();
        Ok(tag)
    }

    /// Seal `plaintext` in place, appending the 16-byte tag, with `aad`
    /// authenticated but not encrypted.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn seal_in_place(&mut self, plaintext: &mut Vec<u8>, aad: &[u8]) -> Result<()> {
        let tag = self.seal_in_place_slice(plaintext, aad)?;
        plaintext.extend_from_slice(tag.as_ref());
        Ok(())
    }

    /// Open `ciphertext_with_tag` in place, with `aad`; the plaintext is the
    /// prefix before the tag.
    pub(crate) fn open_in_place(&mut self, ciphertext: &mut [u8], aad: &[u8]) -> Result<()> {
        if ciphertext.len() < AEAD_TAG_LEN {
            bail!("snell v6 truncated ciphertext");
        }
        self.key
            .open_in_place(
                Nonce::assume_unique_for_key(self.nonce),
                Aad::from(aad),
                ciphertext,
            )
            .map_err(|_| anyhow::anyhow!("snell v6 decrypt failed"))?;
        self.bump_nonce();
        Ok(())
    }

    fn bump_nonce(&mut self) {
        // u64le(counter) || 0x00000000: increment the first 8 bytes as one
        // little-endian counter, matching the Go reference.
        let counter = u64::from_le_bytes(self.nonce[..8].try_into().unwrap());
        self.nonce[..8].copy_from_slice(&counter.wrapping_add(1).to_le_bytes());
    }
}

/// Argon2id(psk, salt, t=3, m=8 KiB, p=1) truncated to the first 16 bytes.
pub(crate) fn derive_key(psk: &[u8], salt: &[u8]) -> Result<[u8; 16]> {
    let out = crate::snell_kdf32(psk, salt)?;
    Ok(out[..16].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::Aes128Gcm;
    use aes_gcm::aead::{Aead, KeyInit, Payload};

    const KEY: [u8; 16] = [0x42; 16];

    /// RustCrypto as an independent reference: nonce `counter` as u64le
    /// followed by four zero bytes.
    fn reference_seal(counter: u64, msg: &[u8], aad: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..8].copy_from_slice(&counter.to_le_bytes());
        Aes128Gcm::new_from_slice(&KEY)
            .unwrap()
            .encrypt((&nonce).into(), Payload { msg, aad })
            .unwrap()
    }

    #[test]
    fn records_match_the_reference_implementation() {
        let mut sealer = V6Aead::new(&KEY);
        let mut opener = V6Aead::new(&KEY);
        for (counter, (msg, aad)) in [(&b"header"[..], &b"prefix"[..]), (b"payload", b"")]
            .into_iter()
            .enumerate()
        {
            let mut sealed = msg.to_vec();
            sealer.seal_in_place(&mut sealed, aad).unwrap();
            assert_eq!(sealed, reference_seal(counter as u64, msg, aad));
            opener.open_in_place(&mut sealed, aad).unwrap();
            assert_eq!(&sealed[..msg.len()], msg);
        }
    }

    #[test]
    fn open_rejects_wrong_aad_and_truncated_records() {
        let mut sealed = reference_seal(0, b"payload", b"padding");
        assert!(
            V6Aead::new(&KEY)
                .open_in_place(&mut sealed, b"other")
                .is_err()
        );
        let mut short = [0u8; AEAD_TAG_LEN - 1];
        let error = V6Aead::new(&KEY)
            .open_in_place(&mut short, b"")
            .unwrap_err();
        assert!(error.to_string().contains("truncated"), "{error}");
    }
}
