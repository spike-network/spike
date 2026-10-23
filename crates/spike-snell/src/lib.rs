//! Snell protocol framing and clients.
//!
//! Physical dialing, optional obfuscation, routing, and reuse lifecycle stay
//! in `spike-core`; this crate owns the wire protocol implementations.

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench;
pub mod ech;
mod legacy;
mod v4_v5;
pub mod v6;

pub use legacy::SnellLegacyConn;
pub use v4_v5::SnellConn;

use anyhow::{Context, Result, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::Rng;
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::error::Unspecified;
use spike_transport::AnyStream;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

const SALT_SIZE: usize = 16;
const NONCE_SIZE: usize = 12;
const TAG_SIZE: usize = 16;
const HEADER_PLAIN: usize = 7;
const HEADER_CIPHER: usize = HEADER_PLAIN + TAG_SIZE;
const MAX_PAYLOAD: usize = 0x3FFF;
const CMD_CONNECT: u8 = 1;
const CMD_CONNECT_V2: u8 = 5;
const CMD_UDP: u8 = 6;
const QUIC_PROXY_FRAME_TYPE: u8 = 4;
const QUIC_PROXY_REQUEST_VERSION: u8 = 1;
const QUIC_PROXY_REQUEST_COMMAND: u8 = 1;
const RESP_TUNNEL: u8 = 0;
const RESP_PONG: u8 = 1;
const RESP_ERROR: u8 = 2;
const INITIAL_PAD_MIN: usize = 0x100;
const INITIAL_PAD_SPAN: usize = 0x100;
const MAX_UDP_PAYLOAD: usize = 65_507;

#[derive(Debug)]
pub enum ReplyError {
    Closed,
    Rejected,
    Unknown(u8),
    RejectedWithCode(u8),
}

impl std::fmt::Display for ReplyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Closed => formatter.write_str("snell closed before reply"),
            Self::Rejected => formatter.write_str("snell server returned error"),
            Self::Unknown(status) => write!(formatter, "snell unknown response 0x{status:02x}"),
            Self::RejectedWithCode(code) => {
                write!(formatter, "snell server rejected request with code {code}")
            }
        }
    }
}

impl std::error::Error for ReplyError {}

pub fn is_reply_error(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(source) = current {
        if source.downcast_ref::<ReplyError>().is_some() {
            return true;
        }
        if let Some(error) = source.downcast_ref::<io::Error>()
            && let Some(inner) = error.get_ref()
        {
            current = Some(inner);
            continue;
        }
        current = source.source();
    }
    false
}

fn snell_kdf(psk: &[u8], salt: &[u8]) -> Result<[u8; 16]> {
    Ok(snell_kdf32(psk, salt)?[..16].try_into().unwrap())
}

/// Argon2id t=3, m=8 KiB, p=1 -> 32-byte key. v1 uses all 32 bytes;
/// v2+ take the first 16.
fn snell_kdf32(psk: &[u8], salt: &[u8]) -> Result<[u8; 32]> {
    let params =
        Params::new(8, 3, 1, Some(32)).map_err(|e| anyhow::anyhow!("argon2 params: {e}"))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    a2.hash_password_into(psk, salt, &mut out)
        .map_err(|e| anyhow::anyhow!("argon2: {e}"))?;
    Ok(out)
}

/// AES-128-GCM on ring's assembly, which keeps its speed under the release
/// profile's `opt-level="s"`.
fn aead(key: &[u8; 16]) -> Result<LessSafeKey> {
    let key = UnboundKey::new(&AES_128_GCM, key).map_err(|e| anyhow::anyhow!("aes-gcm: {e}"))?;
    Ok(LessSafeKey::new(key))
}

/// Encrypts `buf[from..]` in place under `nonce`, appends the tag and
/// advances the nonce.
fn seal_appending(
    key: &LessSafeKey,
    nonce: &mut [u8; NONCE_SIZE],
    buf: &mut Vec<u8>,
    from: usize,
) -> Result<(), Unspecified> {
    let tag = key.seal_in_place_separate_tag(
        Nonce::assume_unique_for_key(*nonce),
        Aad::empty(),
        &mut buf[from..],
    )?;
    buf.extend_from_slice(tag.as_ref());
    incr_nonce(nonce);
    Ok(())
}

/// Decrypts a ciphertext-and-tag record in place under `nonce` and advances
/// the nonce; the plaintext is the returned prefix of `record`.
fn open_in_place<'a>(
    key: &LessSafeKey,
    nonce: &mut [u8; NONCE_SIZE],
    record: &'a mut [u8],
) -> Result<&'a mut [u8], Unspecified> {
    let plain = key.open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::empty(), record)?;
    incr_nonce(nonce);
    Ok(plain)
}

/// Wrap the first QUIC Initial of one Snell v5 QUIC Proxy Mode flow.
///
/// The server associates the client's UDP source address with `host:port`
/// after opening this envelope. Later datagrams on the same socket are sent
/// as raw QUIC packets, so callers must create one socket per destination.
pub fn encode_quic_proxy_envelope(
    psk: &[u8],
    host: &str,
    port: u16,
    inner_quic: &[u8],
) -> Result<Vec<u8>> {
    if host.is_empty() || host.len() > u8::MAX as usize {
        bail!("snell QUIC proxy target host length must be 1..=255 bytes");
    }
    if inner_quic.is_empty() {
        bail!("snell QUIC proxy Initial packet is empty");
    }

    let mut request = Vec::with_capacity(6 + host.len() + inner_quic.len());
    request.extend_from_slice(&[
        QUIC_PROXY_REQUEST_VERSION,
        QUIC_PROXY_REQUEST_COMMAND,
        0,
        host.len() as u8,
    ]);
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    request.extend_from_slice(inner_quic);
    let request_len = u16::try_from(request.len())
        .context("snell QUIC proxy envelope payload exceeds 65535 bytes")?;
    let envelope_len = SALT_SIZE + HEADER_CIPHER + request.len() + TAG_SIZE;
    if envelope_len > MAX_UDP_PAYLOAD {
        bail!("snell QUIC proxy envelope exceeds maximum UDP payload");
    }

    let mut salt = [0u8; SALT_SIZE];
    rand::rng().fill_bytes(&mut salt);
    let cipher = aead(&snell_kdf(psk, &salt)?)?;

    let mut header = [0u8; HEADER_PLAIN];
    header[0] = QUIC_PROXY_FRAME_TYPE;
    header[5..7].copy_from_slice(&request_len.to_be_bytes());

    let mut nonce = [0u8; NONCE_SIZE];
    let mut envelope = Vec::with_capacity(envelope_len);
    envelope.extend_from_slice(&salt);
    envelope.extend_from_slice(&header);
    seal_appending(&cipher, &mut nonce, &mut envelope, SALT_SIZE)
        .map_err(|error| anyhow::anyhow!("snell QUIC proxy seal header: {error}"))?;
    let request_start = envelope.len();
    envelope.extend_from_slice(&request);
    seal_appending(&cipher, &mut nonce, &mut envelope, request_start)
        .map_err(|error| anyhow::anyhow!("snell QUIC proxy seal payload: {error}"))?;
    Ok(envelope)
}

fn incr_nonce(n: &mut [u8; NONCE_SIZE]) {
    for b in n.iter_mut() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
}

async fn read_exact_or_clean_eof<R>(reader: &mut R, buf: &mut [u8], stage: &str) -> io::Result<bool>
where
    R: AsyncRead + Unpin,
{
    let mut offset = 0;
    while offset < buf.len() {
        let read = reader.read(&mut buf[offset..]).await?;
        if read == 0 {
            if offset == 0 {
                return Ok(false);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("snell truncated {stage}"),
            ));
        }
        offset += read;
    }
    Ok(true)
}

/// Dial the v1-v5 Snell path over an already-connected transport.
///
/// For v6, use [`v6::SnellV6Client`] because its handshake and optional
/// connection reuse have different lifecycle semantics.
pub async fn dial_snell_over(
    stream: AnyStream,
    psk: &str,
    version: u8,
    reuse: bool,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    if version < 4 {
        let mut snell = SnellLegacyConn::new(stream, psk.as_bytes(), version)?;
        snell
            .write_connect_header(target_host, target_port, version)
            .await?;
        return Ok(AnyStream::new(snell));
    }
    let mut snell = SnellConn::new(stream, psk.as_bytes())?;
    snell
        .write_connect_header(target_host, target_port, reuse)
        .await?;
    Ok(AnyStream::new(snell))
}

#[cfg(feature = "test-support")]
pub mod test_support {
    pub use crate::v6::test_support::{
        CMD_CONNECT_V2, REPLY_TUNNEL, REQUEST_VERSION, RawReader, RawWriter,
        collect_backpressured_write, serve_reuse_session,
    };
}

#[cfg(test)]
mod tests;
