//! Hysteria2 Salamander UDP packet obfuscation.
//!
//! Wire format: `[8-byte salt][payload XOR keystream]`
//! keystream = BLAKE2b-256(PSK || salt), repeated as needed.

use anyhow::{Result, bail};
use blake2::Blake2bVar;
use blake2::digest::{Update, VariableOutput};
use rand::RngCore;

const SALT_LEN: usize = 8;
const KEY_LEN: usize = 32;

/// Obfuscate one UDP datagram; returns salt||cipher.
pub fn obfuscate(psk: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    if psk.len() < 4 {
        bail!("salamander PSK must be at least 4 bytes");
    }
    let mut salt = [0u8; SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    let key = keystream(psk, &salt)?;
    let mut out = Vec::with_capacity(SALT_LEN + plaintext.len());
    out.extend_from_slice(&salt);
    for (i, b) in plaintext.iter().enumerate() {
        out.push(b ^ key[i % KEY_LEN]);
    }
    Ok(out)
}

/// Deobfuscate one UDP datagram; returns plaintext length written to `out`.
pub fn deobfuscate(psk: &[u8], packet: &[u8], out: &mut [u8]) -> Result<usize> {
    if psk.len() < 4 {
        bail!("salamander PSK must be at least 4 bytes");
    }
    if packet.len() <= SALT_LEN {
        bail!("salamander packet too short");
    }
    let salt = &packet[..SALT_LEN];
    let body = &packet[SALT_LEN..];
    if out.len() < body.len() {
        bail!("salamander output buffer too small");
    }
    let key = keystream(psk, salt)?;
    for (i, b) in body.iter().enumerate() {
        out[i] = b ^ key[i % KEY_LEN];
    }
    Ok(body.len())
}

fn keystream(psk: &[u8], salt: &[u8]) -> Result<[u8; KEY_LEN]> {
    let mut hasher = Blake2bVar::new(KEY_LEN).map_err(|e| anyhow::anyhow!("{e}"))?;
    hasher.update(psk);
    hasher.update(salt);
    let mut key = [0u8; KEY_LEN];
    hasher
        .finalize_variable(&mut key)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(key)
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
}
