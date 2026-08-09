//! Snell v4/v5 TCP client (Surge protocol).
//!
//! Wire format reverse-engineered from open reimplementations (OpenSnell / mihomo).
//! v4 and v5 share the same TCP framing; `version=` in conf is accepted but does
//! not change the header byte (always `0x01`).
//!
//! Flow:
//! 1. TCP connect (optional underlying-proxy)
//! 2. Client salt (16B) + AEAD frames carrying CONNECT header
//! 3. Server salt + AEAD frames; first plaintext byte = response status
//! 4. Bidirectional framed AEAD relay
//!
//! The response status is read lazily. Reference servers may merge it with
//! the first upstream payload, so waiting for it during dial would deadlock
//! until the client writes application data.

use crate::runtime::stream::AnyStream;
use aes_gcm::{
    Aes128Gcm,
    aead::{Aead, KeyInit},
};
use anyhow::{Context, Result, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use bytes::BytesMut;
use rand::Rng;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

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

fn swap_padding(padding: &mut [u8], payload_cipher: &mut [u8]) {
    let limit = padding.len().min(payload_cipher.len());
    let mut i = 0;
    while i < limit {
        std::mem::swap(&mut padding[i], &mut payload_cipher[i]);
        i += 2;
    }
}

fn count_v4_payload_ones(payload_cipher: &[u8]) -> usize {
    let limit = payload_cipher.len() & !3;
    payload_cipher[..limit]
        .iter()
        .map(|b| b.count_ones() as usize)
        .sum()
}

fn make_v4_random_padding(length: usize) -> Vec<u8> {
    let mut padding = vec![0u8; length];
    rand::rng().fill_bytes(&mut padding);
    padding
}

fn make_v4_bit_count_padding(length: usize, one_bits: usize) -> Vec<u8> {
    let total_bits = 8 * length;
    if one_bits > total_bits {
        return make_v4_random_padding(length);
    }
    let mut bitset = vec![0u8; total_bits];
    for slot in bitset.iter_mut().take(one_bits) {
        *slot = 1;
    }
    // Fisher-Yates shuffle
    for i in (1..total_bits).rev() {
        let j = (rand::random::<u64>() % (i as u64 + 1)) as usize;
        bitset.swap(i, j);
    }
    let mut padding = vec![0u8; length];
    for (i, bit) in bitset.into_iter().enumerate() {
        if bit == 1 {
            padding[i / 8] |= 1 << (i % 8);
        }
    }
    padding
}

fn make_v4_padding(payload_cipher: &[u8], padding_length: usize) -> Vec<u8> {
    if padding_length == 0 {
        return Vec::new();
    }
    let payload_ones = count_v4_payload_ones(payload_cipher);
    let payload_bits = 8 * (payload_cipher.len() & !3);
    let payload_zeros = payload_bits - payload_ones;
    if payload_zeros == 0 {
        return make_v4_random_padding(padding_length);
    }
    let ratio = payload_ones as f64 / payload_zeros as f64;
    if ratio <= 0.5 || ratio >= 1.6 {
        return make_v4_random_padding(padding_length);
    }
    let target_base = if payload_zeros < payload_ones {
        0.4
    } else {
        1.6
    };
    let target_ratio = target_base + rand::random::<f64>() / 10.0;
    let total_bits = 8 * (padding_length + (payload_cipher.len() & !3));
    let target_ones_f =
        total_bits as f64 * (target_ratio / (target_ratio + 1.0)) - payload_ones as f64;
    if !target_ones_f.is_finite() || target_ones_f < 0.0 {
        return make_v4_random_padding(padding_length);
    }
    let target_ones = target_ones_f as usize;
    if target_ones > 8 * padding_length {
        return make_v4_random_padding(padding_length);
    }
    make_v4_bit_count_padding(padding_length, target_ones)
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

struct SnellReader {
    raw: tokio::io::ReadHalf<AnyStream>,
    psk: Vec<u8>,
    aead: Option<Aes128Gcm>,
    nonce: [u8; NONCE_SIZE],
}

impl SnellReader {
    async fn read_frame(&mut self) -> Result<Vec<u8>> {
        if self.aead.is_none() {
            let mut salt = [0u8; SALT_SIZE];
            if !read_exact_or_clean_eof(&mut self.raw, &mut salt, "server salt").await? {
                return Ok(Vec::new());
            }
            let key = snell_kdf(&self.psk, &salt)?;
            self.aead = Some(aead(&key)?);
        }
        let cipher = self.aead.as_ref().context("snell reader not ready")?;
        let mut header_cipher = vec![0u8; HEADER_CIPHER];
        if !read_exact_or_clean_eof(&mut self.raw, &mut header_cipher, "frame header").await? {
            return Ok(Vec::new());
        }
        let header = cipher
            .decrypt((&self.nonce).into(), header_cipher.as_ref())
            .map_err(|error| anyhow::anyhow!("snell open header: {error}"))?;
        incr_nonce(&mut self.nonce);
        if header.len() != HEADER_PLAIN || header[0] != 4 {
            bail!("snell invalid frame header");
        }

        let padding_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let payload_len = u16::from_be_bytes([header[5], header[6]]) as usize;
        if payload_len == 0 {
            if padding_len != 0 {
                bail!("snell zero chunk with padding");
            }
            return Ok(Vec::new());
        }
        if payload_len > MAX_PAYLOAD || padding_len > MAX_PAYLOAD {
            bail!("snell frame too large");
        }

        let mut frame = vec![0u8; padding_len + payload_len + 16];
        self.raw
            .read_exact(&mut frame)
            .await
            .context("snell read frame body")?;
        let (padding, payload_cipher) = frame.split_at_mut(padding_len);
        if padding_len > 0 {
            swap_padding(padding, payload_cipher);
        }
        let plain = cipher
            .decrypt((&self.nonce).into(), payload_cipher.as_ref())
            .map_err(|error| anyhow::anyhow!("snell open payload: {error}"))?;
        incr_nonce(&mut self.nonce);
        Ok(plain)
    }
}

struct SnellWriter {
    raw: tokio::io::WriteHalf<AnyStream>,
    aead: Aes128Gcm,
    nonce: [u8; NONCE_SIZE],
    salt: [u8; SALT_SIZE],
    salt_sent: bool,
    initial_padding: usize,
}

impl SnellWriter {
    fn new(raw: tokio::io::WriteHalf<AnyStream>, psk: &[u8]) -> Result<Self> {
        let mut salt = [0u8; SALT_SIZE];
        rand::rng().fill_bytes(&mut salt);
        let key = snell_kdf(psk, &salt)?;
        Ok(Self {
            raw,
            aead: aead(&key)?,
            nonce: [0u8; NONCE_SIZE],
            salt,
            salt_sent: false,
            initial_padding: INITIAL_PAD_MIN + (rand::random::<u32>() as usize % INITIAL_PAD_SPAN),
        })
    }

    async fn write_all_framed(&mut self, data: &[u8]) -> Result<()> {
        let mut offset = 0;
        while offset < data.len() {
            let end = (offset + MAX_PAYLOAD).min(data.len());
            let padding_len = if self.salt_sent {
                0
            } else {
                self.initial_padding
            };
            self.write_frame(&data[offset..end], padding_len).await?;
            offset = end;
        }
        Ok(())
    }

    async fn write_frame(&mut self, payload: &[u8], padding_len: usize) -> Result<()> {
        if payload.len() > MAX_PAYLOAD || padding_len > MAX_PAYLOAD {
            bail!("snell frame too large");
        }
        let mut header = [0u8; HEADER_PLAIN];
        header[0] = 4;
        header[3..5].copy_from_slice(&(padding_len as u16).to_be_bytes());
        header[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());

        let header_cipher = self
            .aead
            .encrypt((&self.nonce).into(), header.as_ref())
            .map_err(|error| anyhow::anyhow!("snell seal header: {error}"))?;
        incr_nonce(&mut self.nonce);
        let mut payload_cipher = if payload.is_empty() {
            Vec::new()
        } else {
            let encrypted = self
                .aead
                .encrypt((&self.nonce).into(), payload)
                .map_err(|error| anyhow::anyhow!("snell seal payload: {error}"))?;
            incr_nonce(&mut self.nonce);
            encrypted
        };

        let mut padding = make_v4_padding(&payload_cipher, padding_len);
        if padding_len > 0 {
            swap_padding(&mut padding, &mut payload_cipher);
        }

        if !self.salt_sent {
            self.raw.write_all(&self.salt).await?;
            self.salt_sent = true;
        }
        self.raw.write_all(&header_cipher).await?;
        self.raw.write_all(&padding).await?;
        self.raw.write_all(&payload_cipher).await?;
        Ok(())
    }
}

type ReadFrameFuture =
    Pin<Box<dyn Future<Output = (SnellReader, Result<Vec<u8>>)> + Send + 'static>>;
type WriteFramesFuture =
    Pin<Box<dyn Future<Output = (SnellWriter, io::Result<usize>)> + Send + 'static>>;

/// Snell v1-v3 stream: SS AEAD-2017 framing around the Snell CONNECT header,
/// with independent encrypted length and payload records and no v4 padding.
pub struct SnellLegacyConn {
    raw: AnyStream,
    psk: Vec<u8>,
    version: u8,
    enc: LegacyCipher,
    dec: Option<LegacyCipher>,
    enc_nonce: [u8; NONCE_SIZE],
    dec_nonce: [u8; NONCE_SIZE],
    salt: [u8; SALT_SIZE],
    salt_sent: bool,
    rx_raw: BytesMut,
    pending_payload_len: Option<usize>,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    status_pending: bool,
    read_eof: bool,
    pending_write: Vec<u8>,
    pending_write_pos: usize,
    pending_write_accepted: usize,
}

enum LegacyCipher {
    Aes(Box<Aes128Gcm>),
    Chacha(Box<chacha20poly1305::ChaCha20Poly1305>),
}

impl LegacyCipher {
    fn new(psk: &[u8], salt: &[u8], version: u8) -> Result<Self> {
        if version == 1 {
            let key = snell_kdf32(psk, salt)?;
            Ok(Self::Chacha(Box::new(
                chacha20poly1305::ChaCha20Poly1305::new_from_slice(&key)
                    .expect("32-byte ChaCha20-Poly1305 key"),
            )))
        } else {
            let key = snell_kdf(psk, salt)?;
            Ok(Self::Aes(Box::new(aead(&key)?)))
        }
    }

    fn seal(&self, nonce: &[u8; 12], data: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Aes(c) => c
                .encrypt(nonce.into(), data)
                .map_err(|e| anyhow::anyhow!("snell legacy seal: {e}")),
            Self::Chacha(c) => c
                .encrypt(nonce.into(), data)
                .map_err(|e| anyhow::anyhow!("snell legacy seal: {e}")),
        }
    }

    fn open(&self, nonce: &[u8; 12], data: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Aes(c) => c
                .decrypt(nonce.into(), data)
                .map_err(|e| anyhow::anyhow!("snell legacy open: {e}")),
            Self::Chacha(c) => c
                .decrypt(nonce.into(), data)
                .map_err(|e| anyhow::anyhow!("snell legacy open: {e}")),
        }
    }
}

impl SnellLegacyConn {
    fn new(raw: AnyStream, psk: &[u8], version: u8) -> Result<Self> {
        let mut salt = [0u8; SALT_SIZE];
        rand::rng().fill_bytes(&mut salt);
        let enc = LegacyCipher::new(psk, &salt, version)?;
        Ok(Self {
            raw,
            psk: psk.to_vec(),
            version,
            enc,
            dec: None,
            enc_nonce: [0u8; NONCE_SIZE],
            dec_nonce: [0u8; NONCE_SIZE],
            salt,
            salt_sent: false,
            rx_raw: BytesMut::new(),
            pending_payload_len: None,
            rx_plain: Vec::new(),
            rx_pos: 0,
            status_pending: true,
            read_eof: false,
            pending_write: Vec::new(),
            pending_write_pos: 0,
            pending_write_accepted: 0,
        })
    }

    /// Open a connection for a UDP session without writing a CONNECT header.
    pub fn new_for_udp(raw: AnyStream, psk: &[u8], version: u8) -> Result<Self> {
        Self::new(raw, psk, version)
    }

    /// Send the Snell UDP command header (`0x01 0x06 0x00`) as the first
    /// framed payload.
    pub async fn write_udp_header(&mut self) -> Result<()> {
        self.write_frame(&[0x01, CMD_UDP, 0x00]).await
    }

    async fn write_connect_header(&mut self, host: &str, port: u16, version: u8) -> Result<()> {
        let mut hdr = Vec::with_capacity(5 + host.len() + 2);
        hdr.push(0x01); // header version
        hdr.push(if version == 2 {
            CMD_CONNECT_V2
        } else {
            CMD_CONNECT
        });
        hdr.push(0); // empty client id
        hdr.push(host.len() as u8);
        hdr.extend_from_slice(host.as_bytes());
        hdr.extend_from_slice(&port.to_be_bytes());
        self.write_frame(&hdr).await
    }

    /// Write one AEAD-2017 frame, flushing the salt first.
    async fn write_frame(&mut self, data: &[u8]) -> Result<()> {
        use tokio::io::AsyncWriteExt;
        if !self.salt_sent {
            self.raw.write_all(&self.salt).await?;
            self.salt_sent = true;
        }
        let frame = self.frame_for_write(data)?;
        self.raw.write_all(&frame).await?;
        Ok(())
    }

    fn pump_decrypt(&mut self) -> io::Result<()> {
        if self.rx_pos < self.rx_plain.len() || self.read_eof {
            return Ok(());
        }
        if self.dec.is_none() {
            if self.rx_raw.len() < SALT_SIZE {
                return Ok(());
            }
            let salt = self.rx_raw.split_to(SALT_SIZE);
            self.dec = Some(
                LegacyCipher::new(&self.psk, &salt, self.version)
                    .map_err(|error| io::Error::other(error.to_string()))?,
            );
        }

        loop {
            if let Some(payload_len) = self.pending_payload_len {
                let wire_len = payload_len + 16;
                if self.rx_raw.len() < wire_len {
                    return Ok(());
                }
                let payload = self.rx_raw.split_to(wire_len);
                let plain = self
                    .dec
                    .as_ref()
                    .expect("snell legacy decryptor initialized")
                    .open(&self.dec_nonce, &payload)
                    .map_err(|error| io::Error::other(error.to_string()))?;
                incr_nonce(&mut self.dec_nonce);
                self.pending_payload_len = None;

                if self.status_pending {
                    let Some((&status, payload)) = plain.split_first() else {
                        return Err(io::Error::other("snell legacy empty status frame"));
                    };
                    match status {
                        RESP_TUNNEL | RESP_PONG => {}
                        RESP_ERROR => {
                            self.read_eof = true;
                            return Err(io::Error::other(ReplyError::Rejected));
                        }
                        other => {
                            self.read_eof = true;
                            return Err(io::Error::other(ReplyError::Unknown(other)));
                        }
                    }
                    self.status_pending = false;
                    self.rx_plain.extend_from_slice(payload);
                } else {
                    self.rx_plain = plain;
                }
                self.rx_pos = 0;
                if !self.rx_plain.is_empty() {
                    return Ok(());
                }
                continue;
            }

            let length_wire_len = 2 + 16;
            if self.rx_raw.len() < length_wire_len {
                return Ok(());
            }
            let encrypted_len = self.rx_raw.split_to(length_wire_len);
            let plain_len = self
                .dec
                .as_ref()
                .expect("snell legacy decryptor initialized")
                .open(&self.dec_nonce, &encrypted_len)
                .map_err(|error| io::Error::other(error.to_string()))?;
            incr_nonce(&mut self.dec_nonce);
            if plain_len.len() != 2 {
                return Err(io::Error::other("snell legacy invalid length frame"));
            }
            let payload_len = u16::from_be_bytes([plain_len[0], plain_len[1]]) as usize;
            if payload_len > MAX_PAYLOAD {
                return Err(io::Error::other("snell legacy frame too large"));
            }
            if payload_len == 0 {
                self.read_eof = true;
                return Ok(());
            }
            self.pending_payload_len = Some(payload_len);
        }
    }

    fn poll_flush_pending(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        while self.pending_write_pos < self.pending_write.len() {
            match Pin::new(&mut self.raw)
                .poll_write(cx, &self.pending_write[self.pending_write_pos..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "snell legacy write zero",
                    )));
                }
                Poll::Ready(Ok(written)) => self.pending_write_pos += written,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.pending_write.clear();
        self.pending_write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for SnellLegacyConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.rx_pos < this.rx_plain.len() {
                let n = out.remaining().min(this.rx_plain.len() - this.rx_pos);
                out.put_slice(&this.rx_plain[this.rx_pos..this.rx_pos + n]);
                this.rx_pos += n;
                if this.rx_pos == this.rx_plain.len() {
                    this.rx_plain.clear();
                    this.rx_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }
            if let Err(error) = this.pump_decrypt() {
                return Poll::Ready(Err(error));
            }
            if this.rx_pos < this.rx_plain.len() || this.read_eof {
                continue;
            }

            let mut chunk = [0u8; 16 * 1024];
            let mut read_buf = ReadBuf::new(&mut chunk);
            match Pin::new(&mut this.raw).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) if read_buf.filled().is_empty() => {
                    this.read_eof = true;
                    if this.status_pending {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            ReplyError::Closed,
                        )));
                    }
                }
                Poll::Ready(Ok(())) => this.rx_raw.extend_from_slice(read_buf.filled()),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for SnellLegacyConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        match this.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => {
                if this.pending_write_accepted != 0 {
                    return Poll::Ready(Ok(std::mem::take(&mut this.pending_write_accepted)));
                }
            }
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let accepted = buf.len().min(MAX_PAYLOAD);
        this.pending_write = match this.frame_for_write(&buf[..accepted]) {
            Ok(frame) => frame,
            Err(error) => return Poll::Ready(Err(io::Error::other(error.to_string()))),
        };
        match this.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(accepted)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => {
                this.pending_write_accepted = accepted;
                Poll::Pending
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.raw).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.raw).poll_shutdown(cx),
            other => other,
        }
    }
}

/// Marker helpers to keep the borrow checker happy inside poll_write.
impl SnellLegacyConn {
    fn frame_for_write(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        if data.len() > MAX_PAYLOAD {
            bail!("snell legacy payload too large");
        }
        let encrypted_len = self
            .enc
            .seal(&self.enc_nonce, &(data.len() as u16).to_be_bytes())?;
        incr_nonce(&mut self.enc_nonce);
        let encrypted_payload = self.enc.seal(&self.enc_nonce, data)?;
        incr_nonce(&mut self.enc_nonce);
        let mut frame = Vec::with_capacity(encrypted_len.len() + encrypted_payload.len());
        frame.extend_from_slice(&encrypted_len);
        frame.extend_from_slice(&encrypted_payload);
        Ok(frame)
    }
}

pub struct SnellConn {
    reader: Option<SnellReader>,
    writer: Option<SnellWriter>,
    read_future: Option<ReadFrameFuture>,
    write_future: Option<WriteFramesFuture>,
    r_plain: Vec<u8>,
    r_plain_pos: usize,
    reply_done: bool,
    read_eof: bool,
}

impl SnellConn {
    fn new(raw: AnyStream, psk: &[u8]) -> Result<Self> {
        let (read, write) = tokio::io::split(raw);
        Ok(Self {
            reader: Some(SnellReader {
                raw: read,
                psk: psk.to_vec(),
                aead: None,
                nonce: [0u8; NONCE_SIZE],
            }),
            writer: Some(SnellWriter::new(write, psk)?),
            read_future: None,
            write_future: None,
            r_plain: Vec::new(),
            r_plain_pos: 0,
            reply_done: false,
            read_eof: false,
        })
    }

    pub fn new_for_udp(raw: AnyStream, psk: &[u8]) -> Result<Self> {
        Self::new(raw, psk)
    }

    pub async fn write_udp_header(&mut self) -> Result<()> {
        self.writer
            .as_mut()
            .context("snell writer unavailable")?
            .write_all_framed(&[0x01, CMD_UDP, 0x00])
            .await
    }

    async fn write_connect_header(&mut self, host: &str, port: u16, reuse: bool) -> Result<()> {
        if host.len() > 255 {
            bail!("snell host too long");
        }
        let mut hdr = Vec::with_capacity(5 + host.len() + 2);
        hdr.push(0x01); // HeaderVersion
        hdr.push(if reuse { CMD_CONNECT_V2 } else { CMD_CONNECT });
        hdr.push(0); // empty client id
        hdr.push(host.len() as u8);
        hdr.extend_from_slice(host.as_bytes());
        hdr.extend_from_slice(&port.to_be_bytes());
        self.writer
            .as_mut()
            .context("snell writer unavailable")?
            .write_all_framed(&hdr)
            .await
    }

    fn start_read_frame(&mut self) -> io::Result<()> {
        let mut reader = self
            .reader
            .take()
            .ok_or_else(|| io::Error::other("snell reader unavailable"))?;
        self.read_future = Some(Box::pin(async move {
            let result = reader.read_frame().await;
            (reader, result)
        }));
        Ok(())
    }

    fn poll_write_completion(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<usize>> {
        let poll = self
            .write_future
            .as_mut()
            .expect("write future exists")
            .as_mut()
            .poll(cx);
        match poll {
            Poll::Pending => Poll::Pending,
            Poll::Ready((writer, result)) => {
                self.write_future = None;
                self.writer = Some(writer);
                Poll::Ready(result)
            }
        }
    }
}

impl AsyncRead for SnellConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.r_plain_pos < self.r_plain.len() {
                if !self.reply_done {
                    let status = self.r_plain[self.r_plain_pos];
                    self.r_plain_pos += 1;
                    self.reply_done = true;
                    match status {
                        RESP_TUNNEL | RESP_PONG => {}
                        RESP_ERROR => {
                            return Poll::Ready(Err(io::Error::other(ReplyError::Rejected)));
                        }
                        other => {
                            return Poll::Ready(Err(io::Error::other(ReplyError::Unknown(other))));
                        }
                    }
                    continue;
                }
                let n = std::cmp::min(buf.remaining(), self.r_plain.len() - self.r_plain_pos);
                buf.put_slice(&self.r_plain[self.r_plain_pos..self.r_plain_pos + n]);
                self.r_plain_pos += n;
                return Poll::Ready(Ok(()));
            }
            if self.read_eof {
                return Poll::Ready(Ok(()));
            }
            if self.read_future.is_none()
                && let Err(error) = self.start_read_frame()
            {
                return Poll::Ready(Err(error));
            }
            let poll = self
                .read_future
                .as_mut()
                .expect("read future exists")
                .as_mut()
                .poll(cx);
            match poll {
                Poll::Pending => return Poll::Pending,
                Poll::Ready((reader, result)) => {
                    self.read_future = None;
                    self.reader = Some(reader);
                    match result {
                        Ok(chunk) if chunk.is_empty() => {
                            if !self.reply_done {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    ReplyError::Closed,
                                )));
                            }
                            self.read_eof = true;
                        }
                        Ok(chunk) => {
                            self.r_plain = chunk;
                            self.r_plain_pos = 0;
                        }
                        Err(error) => return Poll::Ready(Err(io::Error::other(error))),
                    }
                }
            }
        }
    }
}

impl AsyncWrite for SnellConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_future.is_none() {
            let Some(mut writer) = self.writer.take() else {
                return Poll::Ready(Err(io::Error::other("snell writer unavailable")));
            };
            let payload = buf.to_vec();
            self.write_future = Some(Box::pin(async move {
                let len = payload.len();
                let result = writer
                    .write_all_framed(&payload)
                    .await
                    .map(|()| len)
                    .map_err(io::Error::other);
                (writer, result)
            }));
        }
        self.poll_write_completion(cx)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.write_future.is_some() {
            match self.poll_write_completion(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(_)) => {}
            }
        }
        let Some(writer) = self.writer.as_mut() else {
            return Poll::Ready(Err(io::Error::other("snell writer unavailable")));
        };
        Pin::new(&mut writer.raw).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.write_future.is_some() {
            match self.poll_write_completion(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(_)) => {}
            }
        }
        let Some(writer) = self.writer.as_mut() else {
            return Poll::Ready(Err(io::Error::other("snell writer unavailable")));
        };
        Pin::new(&mut writer.raw).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    #[test]
    fn kdf_length() {
        let k = snell_kdf(b"test-psk", b"0123456789abcdef").unwrap();
        assert_eq!(k.len(), 16);
    }

    #[test]
    fn nonce_increment() {
        let mut n = [0u8; 12];
        incr_nonce(&mut n);
        assert_eq!(n[0], 1);
        n[0] = 255;
        incr_nonce(&mut n);
        assert_eq!(n[0], 0);
        assert_eq!(n[1], 1);
    }

    #[test]
    fn quic_proxy_envelope_contains_target_and_initial() {
        let psk = b"mock-secret";
        let inner = [0xc0, 0, 0, 0, 1, 0xaa, 0xbb];
        let envelope = encode_quic_proxy_envelope(psk, "origin.example.test", 443, &inner).unwrap();
        let salt: [u8; SALT_SIZE] = envelope[..SALT_SIZE].try_into().unwrap();
        let cipher = aead(&snell_kdf(psk, &salt).unwrap()).unwrap();

        let header_start = SALT_SIZE;
        let header_end = header_start + HEADER_CIPHER;
        let nonce0 = [0u8; NONCE_SIZE];
        let header = cipher
            .decrypt((&nonce0).into(), &envelope[header_start..header_end])
            .unwrap();
        assert_eq!(header[0], QUIC_PROXY_FRAME_TYPE);
        assert_eq!(&header[3..5], &[0, 0]);

        let mut nonce1 = nonce0;
        incr_nonce(&mut nonce1);
        let request = cipher
            .decrypt((&nonce1).into(), &envelope[header_end..])
            .unwrap();
        assert_eq!(
            u16::from_be_bytes(header[5..7].try_into().unwrap()) as usize,
            request.len()
        );
        assert_eq!(&request[..4], &[1, 1, 0, 19]);
        assert_eq!(&request[4..23], b"origin.example.test");
        assert_eq!(&request[23..25], &443u16.to_be_bytes());
        assert_eq!(&request[25..], &inner);
    }

    #[test]
    fn quic_proxy_envelope_rejects_unrepresentable_inputs() {
        assert!(encode_quic_proxy_envelope(b"mock-secret", "", 443, b"x").is_err());
        assert!(encode_quic_proxy_envelope(b"mock-secret", &"a".repeat(256), 443, b"x").is_err());
        assert!(
            encode_quic_proxy_envelope(b"mock-secret", "origin.example.test", 443, b"").is_err()
        );
    }

    fn server_reply_frame(psk: &[u8], payload: &[u8]) -> Vec<u8> {
        let salt = *b"server-test-salt";
        let key = snell_kdf(psk, &salt).unwrap();
        let cipher = aead(&key).unwrap();
        let mut nonce = [0u8; NONCE_SIZE];
        let mut header = [0u8; HEADER_PLAIN];
        header[0] = 4;
        header[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());

        let header_cipher = cipher.encrypt((&nonce).into(), header.as_ref()).unwrap();
        incr_nonce(&mut nonce);
        let payload_cipher = cipher.encrypt((&nonce).into(), payload).unwrap();

        let mut frame = Vec::with_capacity(salt.len() + header_cipher.len() + payload_cipher.len());
        frame.extend_from_slice(&salt);
        frame.extend_from_slice(&header_cipher);
        frame.extend_from_slice(&payload_cipher);
        frame
    }

    async fn read_legacy_client_frame(
        stream: &mut tokio::io::DuplexStream,
        psk: &[u8],
        version: u8,
    ) -> Vec<u8> {
        let mut salt = [0u8; SALT_SIZE];
        stream.read_exact(&mut salt).await.unwrap();
        let cipher = LegacyCipher::new(psk, &salt, version).unwrap();
        let mut nonce = [0u8; NONCE_SIZE];
        let mut encrypted_len = [0u8; 2 + 16];
        stream.read_exact(&mut encrypted_len).await.unwrap();
        let plain_len = cipher.open(&nonce, &encrypted_len).unwrap();
        incr_nonce(&mut nonce);
        let payload_len = u16::from_be_bytes(plain_len.try_into().unwrap()) as usize;
        let mut encrypted_payload = vec![0u8; payload_len + 16];
        stream.read_exact(&mut encrypted_payload).await.unwrap();
        cipher.open(&nonce, &encrypted_payload).unwrap()
    }

    fn legacy_server_reply_frame(psk: &[u8], version: u8, payload: &[u8]) -> Vec<u8> {
        let salt = *b"server-test-salt";
        let cipher = LegacyCipher::new(psk, &salt, version).unwrap();
        let mut nonce = [0u8; NONCE_SIZE];
        let encrypted_len = cipher
            .seal(&nonce, &(payload.len() as u16).to_be_bytes())
            .unwrap();
        incr_nonce(&mut nonce);
        let encrypted_payload = cipher.seal(&nonce, payload).unwrap();
        let mut frame =
            Vec::with_capacity(salt.len() + encrypted_len.len() + encrypted_payload.len());
        frame.extend_from_slice(&salt);
        frame.extend_from_slice(&encrypted_len);
        frame.extend_from_slice(&encrypted_payload);
        frame
    }

    #[tokio::test]
    async fn legacy_handshake_uses_ss_aead2017_frames() {
        // v3: aes-128-gcm + Connect cmd. Verify the wire uses independently
        // encrypted length and payload records.
        let (client, mut server) = tokio::io::duplex(8192);
        let client_task = tokio::spawn(async move {
            dial_snell_over(
                AnyStream::new(client),
                "test-psk",
                3,
                false,
                "example.test",
                443,
            )
            .await
        });

        let plain = read_legacy_client_frame(&mut server, b"test-psk", 3).await;
        assert_eq!(plain[0], 0x01, "header version");
        assert_eq!(plain[1], CMD_CONNECT, "v3 uses Connect");
        assert_eq!(plain[2], 0, "empty client id");
        assert_eq!(plain[3], 12, "host length");
        assert_eq!(&plain[4..4 + 12], b"example.test");
        assert_eq!(&plain[16..18], &443u16.to_be_bytes());

        let stream = client_task.await.unwrap().unwrap();
        drop(stream);
    }

    #[tokio::test]
    async fn legacy_v2_sends_connect_v2_and_v1_uses_chacha() {
        // v2: aes-128-gcm + ConnectV2 command.
        let (client, mut server) = tokio::io::duplex(8192);
        let client_task = tokio::spawn(async move {
            dial_snell_over(
                AnyStream::new(client),
                "test-psk",
                2,
                true,
                "example.test",
                80,
            )
            .await
        });
        let plain = read_legacy_client_frame(&mut server, b"test-psk", 2).await;
        assert_eq!(plain[1], CMD_CONNECT_V2, "v2 uses ConnectV2");
        drop(server);
        let _ = client_task.await.unwrap().unwrap();

        // v1: chacha20-poly1305 with a 32-byte argon2 key.
        let (client, mut server) = tokio::io::duplex(8192);
        let client_task = tokio::spawn(async move {
            dial_snell_over(
                AnyStream::new(client),
                "test-psk",
                1,
                false,
                "example.test",
                80,
            )
            .await
        });
        let plain = read_legacy_client_frame(&mut server, b"test-psk", 1).await;
        assert_eq!(plain[1], CMD_CONNECT, "v1 uses Connect");
        drop(server);
        let _ = client_task.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn legacy_response_survives_fragmented_transport_reads() {
        let (client, mut server) = tokio::io::duplex(64);
        let server_task = tokio::spawn(async move {
            let connect = read_legacy_client_frame(&mut server, b"test-psk", 3).await;
            assert_eq!(connect[1], CMD_CONNECT);
            let response = legacy_server_reply_frame(b"test-psk", 3, &[RESP_TUNNEL, b'O', b'K']);
            for byte in response {
                server.write_all(&[byte]).await.unwrap();
                tokio::task::yield_now().await;
            }
        });

        let mut stream = dial_snell_over(
            AnyStream::new(client),
            "test-psk",
            3,
            false,
            "example.test",
            443,
        )
        .await
        .unwrap();
        let mut response = [0u8; 2];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"OK");
        server_task.await.unwrap();
    }

    async fn read_client_frame(
        stream: &mut tokio::io::DuplexStream,
        psk: &[u8],
        cipher: &mut Option<Aes128Gcm>,
        nonce: &mut [u8; NONCE_SIZE],
    ) -> Vec<u8> {
        if cipher.is_none() {
            let mut salt = [0u8; SALT_SIZE];
            stream.read_exact(&mut salt).await.unwrap();
            *cipher = Some(aead(&snell_kdf(psk, &salt).unwrap()).unwrap());
        }
        let cipher = cipher.as_ref().unwrap();
        let mut header_cipher = vec![0u8; HEADER_CIPHER];
        stream.read_exact(&mut header_cipher).await.unwrap();
        let header = cipher
            .decrypt((&*nonce).into(), header_cipher.as_ref())
            .unwrap();
        incr_nonce(nonce);
        let padding_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let payload_len = u16::from_be_bytes([header[5], header[6]]) as usize;
        let mut frame = vec![0u8; padding_len + payload_len + 16];
        stream.read_exact(&mut frame).await.unwrap();
        let (padding, payload_cipher) = frame.split_at_mut(padding_len);
        swap_padding(padding, payload_cipher);
        let payload = cipher
            .decrypt((&*nonce).into(), payload_cipher.as_ref())
            .unwrap();
        incr_nonce(nonce);
        payload
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn dial_does_not_wait_for_deferred_server_reply() {
        let (client, mut server) = tokio::io::duplex(4096);
        let (request_seen_tx, request_seen_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            let mut cipher = None;
            let mut nonce = [0u8; NONCE_SIZE];
            let connect =
                read_client_frame(&mut server, b"test-psk", &mut cipher, &mut nonce).await;
            assert_eq!(connect[0], 0x01);
            assert_eq!(connect[1], CMD_CONNECT);
            request_seen_tx.send(()).unwrap();
            let application =
                read_client_frame(&mut server, b"test-psk", &mut cipher, &mut nonce).await;
            assert_eq!(&application, b"PING");
            server
                .write_all(&server_reply_frame(b"test-psk", &[RESP_TUNNEL, b'O', b'K']))
                .await
                .unwrap();
        });

        let mut stream = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            dial_snell_over(
                AnyStream::new(client),
                "test-psk",
                4,
                false,
                "example.test",
                443,
            ),
        )
        .await
        .expect("dial must not wait for a deferred response")
        .unwrap();
        request_seen_rx.await.unwrap();

        stream.write_all(b"PING").await.unwrap();
        let mut response = [0u8; 2];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"OK");
        server_task.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn clean_transport_eof_after_reply_is_stream_eof() {
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut cipher = None;
            let mut nonce = [0u8; NONCE_SIZE];
            let connect =
                read_client_frame(&mut server, b"test-psk", &mut cipher, &mut nonce).await;
            assert_eq!(connect[0], 0x01);
            assert_eq!(connect[1], CMD_CONNECT);
            server
                .write_all(&server_reply_frame(b"test-psk", &[RESP_TUNNEL, b'O', b'K']))
                .await
                .unwrap();
        });

        let mut stream = dial_snell_over(
            AnyStream::new(client),
            "test-psk",
            4,
            false,
            "example.test",
            443,
        )
        .await
        .unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();

        assert_eq!(&response, b"OK");
        server_task.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn transport_eof_before_reply_is_error() {
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut cipher = None;
            let mut nonce = [0u8; NONCE_SIZE];
            let connect =
                read_client_frame(&mut server, b"test-psk", &mut cipher, &mut nonce).await;
            assert_eq!(connect[0], 0x01);
            assert_eq!(connect[1], CMD_CONNECT);
        });

        let mut stream = dial_snell_over(
            AnyStream::new(client),
            "test-psk",
            4,
            false,
            "example.test",
            443,
        )
        .await
        .unwrap();
        let error = stream.read_u8().await.unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert!(error.to_string().contains("snell closed before reply"));
        server_task.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn partial_frame_header_is_error() {
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut cipher = None;
            let mut nonce = [0u8; NONCE_SIZE];
            let connect =
                read_client_frame(&mut server, b"test-psk", &mut cipher, &mut nonce).await;
            assert_eq!(connect[0], 0x01);
            assert_eq!(connect[1], CMD_CONNECT);

            let reply = server_reply_frame(b"test-psk", &[RESP_TUNNEL, b'O', b'K']);
            server.write_all(&reply[..SALT_SIZE + 5]).await.unwrap();
        });

        let mut stream = dial_snell_over(
            AnyStream::new(client),
            "test-psk",
            4,
            false,
            "example.test",
            443,
        )
        .await
        .unwrap();
        let error = stream.read_u8().await.unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert!(error.to_string().contains("snell truncated frame header"));
        server_task.await.unwrap();
    }
}
