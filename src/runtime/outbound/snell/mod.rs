//! Snell client implementations for protocol versions 1 through 6.
//!
//! The wire generations are separated by their framing and transport model:
//!
//! - v1-v3 use the legacy AEAD-2017 record format.
//! - v4/v5 share the framed AEAD transport implemented in [`v4_v5`].
//! - v6 has its own record, shaping, UDP, and connection-reuse layers in [`v6`].
//!
//! The common TCP flow is:
//! 1. TCP connect (optional underlying-proxy)
//! 2. Client salt (16B) + AEAD frames carrying CONNECT header
//! 3. Server salt + AEAD frames; first plaintext byte = response status
//! 4. Bidirectional framed AEAD relay
//!
//! The response status is read lazily. Reference servers may merge it with
//! the first upstream payload, so waiting for it during dial would deadlock
//! until the client writes application data.

mod legacy;
mod v4_v5;
pub(crate) mod v6;

pub(crate) use legacy::SnellLegacyConn;
pub(crate) use v4_v5::SnellConn;

use crate::runtime::stream::AnyStream;
use aes_gcm::{
    Aes128Gcm,
    aead::{Aead, KeyInit},
};
use anyhow::{Context, Result, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::Rng;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

const SALT_SIZE: usize = 16;
const NONCE_SIZE: usize = 12;
const HEADER_PLAIN: usize = 7;
const HEADER_CIPHER: usize = HEADER_PLAIN + 16;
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
pub(crate) enum ReplyError {
    Closed,
    Rejected,
    Unknown(u8),
}

impl std::fmt::Display for ReplyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Closed => formatter.write_str("snell closed before reply"),
            Self::Rejected => formatter.write_str("snell server returned error"),
            Self::Unknown(status) => write!(formatter, "snell unknown response 0x{status:02x}"),
        }
    }
}

impl std::error::Error for ReplyError {}

pub(crate) fn is_reply_error(error: &(dyn std::error::Error + 'static)) -> bool {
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

/// Argon2id t=3, m=8 KiB, p=1 → 32-byte key. v1 (chacha20-poly1305) uses all
/// 32 bytes; v2+ (aes-128-gcm) take the first 16.
fn snell_kdf32(psk: &[u8], salt: &[u8]) -> Result<[u8; 32]> {
    let params =
        Params::new(8, 3, 1, Some(32)).map_err(|e| anyhow::anyhow!("argon2 params: {e}"))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    a2.hash_password_into(psk, salt, &mut out)
        .map_err(|e| anyhow::anyhow!("argon2: {e}"))?;
    Ok(out)
}

fn aead(key: &[u8; 16]) -> Result<Aes128Gcm> {
    Aes128Gcm::new_from_slice(key).map_err(|e| anyhow::anyhow!("aes-gcm: {e}"))
}

/// Wrap the first QUIC Initial of one Snell v5 QUIC Proxy Mode flow.
///
/// The server associates the client's UDP source address with `host:port`
/// after opening this envelope. Later datagrams on the same socket are sent
/// as raw QUIC packets, so callers must create one socket per destination.
pub(crate) fn encode_quic_proxy_envelope(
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
        0, // client ID length
        host.len() as u8,
    ]);
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    request.extend_from_slice(inner_quic);
    let request_len = u16::try_from(request.len())
        .context("snell QUIC proxy envelope payload exceeds 65535 bytes")?;

    let mut salt = [0u8; SALT_SIZE];
    rand::rng().fill_bytes(&mut salt);
    let cipher = aead(&snell_kdf(psk, &salt)?)?;

    let mut header = [0u8; HEADER_PLAIN];
    header[0] = QUIC_PROXY_FRAME_TYPE;
    header[5..7].copy_from_slice(&request_len.to_be_bytes());
    let nonce0 = [0u8; NONCE_SIZE];
    let encrypted_header = cipher
        .encrypt((&nonce0).into(), header.as_ref())
        .map_err(|error| anyhow::anyhow!("snell QUIC proxy seal header: {error}"))?;
    let mut nonce1 = nonce0;
    incr_nonce(&mut nonce1);
    let encrypted_request = cipher
        .encrypt((&nonce1).into(), request.as_ref())
        .map_err(|error| anyhow::anyhow!("snell QUIC proxy seal payload: {error}"))?;

    let envelope_len = SALT_SIZE + encrypted_header.len() + encrypted_request.len();
    if envelope_len > MAX_UDP_PAYLOAD {
        bail!("snell QUIC proxy envelope exceeds maximum UDP payload");
    }

    let mut envelope = Vec::with_capacity(envelope_len);
    envelope.extend_from_slice(&salt);
    envelope.extend_from_slice(&encrypted_header);
    envelope.extend_from_slice(&encrypted_request);
    Ok(envelope)
}

fn incr_nonce(n: &mut [u8; NONCE_SIZE]) {
    // little-endian counter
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

/// Dial Snell and open a TCP tunnel to target.
///
/// `reuse=true` selects Snell's ConnectV2 command. Each dial currently uses a
/// fresh transport; client-side pooling is intentionally not advertised.
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge Snell schema
pub async fn dial_snell(
    server: &str,
    port: u16,
    psk: &str,
    version: u8,
    reuse: bool,
    obfs: Option<&str>,
    obfs_host: Option<&str>,
    obfs_uri: Option<&str>,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let tcp = crate::runtime::outbound::tcp_connect(server, port, opts)
        .await
        .with_context(|| format!("snell connect {server}:{port}"))?;
    let host = obfs_host.unwrap_or(server);
    let stream = crate::runtime::outbound::simple_obfs::wrap_obfs(
        AnyStream::new(tcp),
        obfs,
        host,
        port,
        obfs_uri,
    )
    .await?;
    dial_snell_over_inner(stream, psk, version, reuse, target_host, target_port).await
}

pub async fn dial_snell_over(
    stream: AnyStream,
    psk: &str,
    version: u8,
    reuse: bool,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    dial_snell_over_inner(stream, psk, version, reuse, target_host, target_port).await
}

async fn dial_snell_over_inner(
    stream: AnyStream,
    psk: &str,
    version: u8,
    reuse: bool,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    if version < 4 {
        // v1-v3 use the SS AEAD-2017 framing (no 7-byte v4 frame header, no
        // bit-count padding). v1 = chacha20-poly1305/32B key, v2/v3 =
        // aes-128-gcm/16B key. v2 always sends ConnectV2; v1/v3 send Connect.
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

#[cfg(test)]
mod tests;
