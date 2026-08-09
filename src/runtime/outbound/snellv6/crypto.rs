//! v6 key derivation (Argon2id) and AES-128-GCM helpers.

use crate::runtime::outbound::snellv6::{AEAD_TAG_LEN, NONCE_LEN};
use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes128Gcm, KeyInit};
use anyhow::{Result, bail};

#[derive(Clone)]
pub(crate) struct V6Aead {
    cipher: Aes128Gcm,
    nonce: [u8; NONCE_LEN],
}

impl V6Aead {
    pub(crate) fn new(key: &[u8; 16]) -> Self {
        Self {
            cipher: Aes128Gcm::new_from_slice(key).expect("16-byte AES key"),
            nonce: [0u8; NONCE_LEN],
        }
    }

    /// Seal `plaintext` in place, appending the 16-byte tag, with `aad`
    /// authenticated but not encrypted.
    pub(crate) fn seal_in_place(&mut self, plaintext: &mut Vec<u8>, aad: &[u8]) -> Result<()> {
        let nonce = aes_gcm::Nonce::<aes_gcm::aead::consts::U12>::from(self.nonce);
        let tag = self
            .cipher
            .encrypt_inout_detached(&nonce, aad, plaintext.as_mut_slice().into())
            .map_err(|_| anyhow::anyhow!("snell v6 encrypt failed"))?;
        plaintext.extend_from_slice(&tag);
        self.bump_nonce();
        Ok(())
    }

    /// Open `ciphertext_with_tag` in place (truncating the tag), with `aad`.
    pub(crate) fn open_in_place(&mut self, ciphertext: &mut [u8], aad: &[u8]) -> Result<()> {
        let (body, tag) = ciphertext.split_at_mut(ciphertext.len().saturating_sub(AEAD_TAG_LEN));
        if tag.len() != AEAD_TAG_LEN {
            bail!("snell v6 truncated ciphertext");
        }
        let nonce = aes_gcm::Nonce::<aes_gcm::aead::consts::U12>::from(self.nonce);
        let tag: &aes_gcm::Tag = (&*tag)
            .try_into()
            .map_err(|_| anyhow::anyhow!("snell v6 invalid tag length"))?;
        self.cipher
            .decrypt_inout_detached(&nonce, aad, body.into(), tag)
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
    let params = argon2::Params::new(8, 3, 1, Some(32))
        .map_err(|e| anyhow::anyhow!("argon2 params: {e}"))?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(psk, salt, &mut out)
        .map_err(|e| anyhow::anyhow!("argon2id derive: {e}"))?;
    Ok(out[..16].try_into().unwrap())
}
