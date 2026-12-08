//! TrustTunnel ClientHello random rules.
//!
//! A TrustTunnel endpoint can admit clients by their TLS client random. A rule
//! is either a fixed prefix, optionally masked bit by bit, or an auth key from
//! which each connection derives its random:
//!
//! ```text
//! nonce  = 16 random bytes
//! key    = HKDF-SHA256(secret = auth key, salt = nonce,
//!                      info = "tls13 encryption context", 16 bytes)
//! random = nonce || AES-128(key, SHA-256(SNI)[..16])
//! ```
//!
//! The server checks the derived half against the SNI it received, so the auth
//! key needs an SNI. When both rules are configured the server ignores the
//! prefix, so a profile may set only one of them.

use std::fmt;
use std::sync::Arc;

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use ring::{digest, hkdf};
use zeroize::Zeroizing;

const NONCE_LEN: usize = 16;
const HKDF_INFO: &[u8] = b"tls13 encryption context";
/// Hex digits a prefix or mask may have: one 32-byte random.
const MAX_PREFIX_HEX: usize = 64;

/// How a TrustTunnel connection fills its ClientHello random.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum ClientRandomRule {
    /// Derive the random from this key, a fresh nonce and the SNI.
    AuthKey(Vec<u8>),
    /// Start the random with `prefix`; where `mask` has a zero bit, the random
    /// bit is kept instead. No mask means every prefix bit is fixed.
    Prefix {
        prefix: Vec<u8>,
        mask: Option<Vec<u8>>,
    },
}

impl fmt::Debug for ClientRandomRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthKey(_) => f.write_str("AuthKey(<redacted>)"),
            Self::Prefix { prefix, mask } => f
                .debug_struct("Prefix")
                .field("prefix", &hex(prefix))
                .field("mask", &mask.as_deref().map(hex))
                .finish(),
        }
    }
}

impl ClientRandomRule {
    /// Parse `client-random-auth-key`: a non-empty, even-length hex string.
    pub fn parse_auth_key(value: &str) -> Option<Self> {
        decode_hex(value.trim()).map(Self::AuthKey)
    }

    /// Parse `client-random-prefix`: `prefix` or `prefix/mask` in hex, at most
    /// 32 bytes each, with a mask exactly as long as its prefix.
    pub fn parse_prefix(value: &str) -> Option<Self> {
        let mut parts = value.trim().split('/');
        let prefix = parts.next()?;
        let mask = parts.next();
        if parts.next().is_some() {
            return None;
        }
        let decode = |part: &str| {
            if part.len() > MAX_PREFIX_HEX {
                return None;
            }
            decode_hex(part)
        };
        let prefix = decode(prefix)?;
        let mask = match mask {
            Some(mask) => {
                let mask = decode(mask)?;
                if mask.len() != prefix.len() {
                    return None;
                }
                Some(mask)
            }
            None => None,
        };
        Some(Self::Prefix { prefix, mask })
    }

    /// The profile value, as the parser accepts it.
    pub fn profile_value(&self) -> String {
        match self {
            Self::AuthKey(key) => hex(key),
            Self::Prefix { prefix, mask } => match mask {
                Some(mask) => format!("{}/{}", hex(prefix), hex(mask)),
                None => hex(prefix),
            },
        }
    }

    /// The rustls hook that applies this rule to every new connection.
    pub fn hook(&self) -> Arc<dyn rustls::client::ClientHelloRandomHook> {
        Arc::new(RandomHook(self.clone()))
    }

    fn client_random(&self, sni: Option<&str>) -> Option<[u8; 32]> {
        let mut random = [0u8; 32];
        getrandom::fill(&mut random).ok()?;
        match self {
            Self::AuthKey(key) => {
                let nonce: [u8; NONCE_LEN] = random[..NONCE_LEN].try_into().ok()?;
                derive_auth_key_random(key, sni?, &nonce)
            }
            Self::Prefix { prefix, mask } => {
                apply_prefix(&mut random, prefix, mask.as_deref());
                Some(random)
            }
        }
    }
}

/// `nonce || AES-128(HKDF(key, nonce), SHA-256(sni)[..16])`.
fn derive_auth_key_random(key: &[u8], sni: &str, nonce: &[u8; NONCE_LEN]) -> Option<[u8; 32]> {
    if key.is_empty() || sni.is_empty() {
        return None;
    }
    let mut block_key = Zeroizing::new([0u8; 16]);
    hkdf::Salt::new(hkdf::HKDF_SHA256, nonce)
        .extract(key)
        .expand(&[HKDF_INFO], AesKeyLen)
        .ok()?
        .fill(block_key.as_mut())
        .ok()?;
    let cipher = Aes128::new_from_slice(block_key.as_ref()).ok()?;

    let sni_hash = digest::digest(&digest::SHA256, sni.as_bytes());
    let mut block = [0u8; 16];
    block.copy_from_slice(&sni_hash.as_ref()[..16]);
    cipher.encrypt_block((&mut block).into());

    let mut random = [0u8; 32];
    random[..NONCE_LEN].copy_from_slice(nonce);
    random[NONCE_LEN..].copy_from_slice(&block);
    Some(random)
}

fn apply_prefix(random: &mut [u8; 32], prefix: &[u8], mask: Option<&[u8]>) {
    for (index, (byte, fixed)) in random.iter_mut().zip(prefix).enumerate() {
        let mask = mask.map_or(0xff, |mask| mask[index]);
        *byte = (*byte & !mask) | (fixed & mask);
    }
}

struct AesKeyLen;

impl hkdf::KeyType for AesKeyLen {
    fn len(&self) -> usize {
        16
    }
}

#[derive(Debug)]
struct RandomHook(ClientRandomRule);

impl rustls::client::ClientHelloRandomHook for RandomHook {
    fn client_random(&self, sni: Option<&str>) -> Option<[u8; 32]> {
        self.0.client_random(sni)
    }
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if value.is_empty() || !value.len().is_multiple_of(2) {
        return None;
    }
    value
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            let digit = |c: u8| (c as char).to_digit(16);
            Some((digit(pair[0])? * 16 + digit(pair[1])?) as u8)
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
#[path = "client_random_tests.rs"]
mod tests;
