//! Shadowsocks AEAD (2017) + Shadowsocks 2022 TCP clients.
//!
//! - 2017: https://shadowsocks.org/guide/aead.html
//! - 2022: SIP022 / shadowsocks-specs 2022 edition

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use bytes::{Buf, BufMut, BytesMut};
use spike_transport::{AnyStream, finish_pending_write};
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

mod cipher;
use cipher::*;

const MAX_PAYLOAD: usize = 0x3FFF;
const MAX_PAYLOAD_2022: usize = 0xFFFF;
const TAG_LEN: usize = 16;
const LEN_SIZE: usize = 2;
/// Longest SOCKS-style address: type, length, 255-byte domain and port.
const MAX_ADDR_LEN: usize = 1 + 1 + 255 + 2;
const SS2022_UDP_TIMESTAMP_TOLERANCE_SECS: u64 = 30;
const SS2022_UDP_SERVER_SESSION_CAPACITY: usize = 16;
const SS2022_UDP_SERVER_SESSION_RETENTION: Duration = Duration::from_secs(61);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsMethod {
    /// No encryption (Surge `none`); plaintext relay.
    None,
    Aes128Gcm,
    Aes192Gcm,
    Aes256Gcm,
    Rc4,
    Rc4Md5,
    Aes128Cfb,
    Aes192Cfb,
    Aes256Cfb,
    Aes128Ctr,
    Aes192Ctr,
    Aes256Ctr,
    Salsa20,
    Chacha20,
    Chacha20Ietf,
    Chacha20IetfPoly1305,
    XChacha20IetfPoly1305,
    Blake3Aes128Gcm,
    Blake3Aes256Gcm,
    Blake3Chacha20Poly1305,
}

impl SsMethod {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-192-gcm" => Ok(Self::Aes192Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "rc4" => Ok(Self::Rc4),
            "rc4-md5" => Ok(Self::Rc4Md5),
            "aes-128-cfb" => Ok(Self::Aes128Cfb),
            "aes-192-cfb" => Ok(Self::Aes192Cfb),
            "aes-256-cfb" => Ok(Self::Aes256Cfb),
            "aes-128-ctr" => Ok(Self::Aes128Ctr),
            "aes-192-ctr" => Ok(Self::Aes192Ctr),
            "aes-256-ctr" => Ok(Self::Aes256Ctr),
            "salsa20" => Ok(Self::Salsa20),
            "chacha20" => Ok(Self::Chacha20),
            "chacha20-ietf" => Ok(Self::Chacha20Ietf),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::Chacha20IetfPoly1305),
            "xchacha20-ietf-poly1305" | "xchacha20-poly1305" => Ok(Self::XChacha20IetfPoly1305),
            "2022-blake3-aes-128-gcm" => Ok(Self::Blake3Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Blake3Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Blake3Chacha20Poly1305),
            other => bail!("unsupported shadowsocks method `{other}`"),
        }
    }

    pub fn is_2022(self) -> bool {
        matches!(
            self,
            Self::Blake3Aes128Gcm | Self::Blake3Aes256Gcm | Self::Blake3Chacha20Poly1305
        )
    }

    pub fn is_stream(self) -> bool {
        matches!(
            self,
            Self::Rc4
                | Self::Rc4Md5
                | Self::Aes128Cfb
                | Self::Aes192Cfb
                | Self::Aes256Cfb
                | Self::Aes128Ctr
                | Self::Aes192Ctr
                | Self::Aes256Ctr
                | Self::Salsa20
                | Self::Chacha20
                | Self::Chacha20Ietf
        )
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Aes128Gcm | Self::Blake3Aes128Gcm => 16,
            Self::Rc4 | Self::Rc4Md5 | Self::Aes128Cfb | Self::Aes128Ctr => 16,
            Self::Aes192Gcm | Self::Aes192Cfb | Self::Aes192Ctr => 24,
            Self::Aes256Cfb
            | Self::Aes256Ctr
            | Self::Salsa20
            | Self::Chacha20
            | Self::Chacha20Ietf => 32,
            Self::Aes256Gcm
            | Self::Chacha20IetfPoly1305
            | Self::XChacha20IetfPoly1305
            | Self::Blake3Aes256Gcm
            | Self::Blake3Chacha20Poly1305 => 32,
        }
    }

    pub fn salt_len(self) -> usize {
        if matches!(self, Self::Rc4 | Self::None) {
            0
        } else {
            self.key_len()
        }
    }
}

/// Shadowsocks handshake over an already-connected transport.
pub async fn dial_ss_over(
    mut stream: AnyStream,
    method: SsMethod,
    password: &str,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    if method == SsMethod::None {
        // Plaintext: the SOCKS5-style address is written unencrypted and the
        // remainder of the stream is relayed as-is (no salt, no length frames).
        let addr = encode_addr(target_host, target_port)?;
        stream.write_all(&addr).await?;
        stream.flush().await?;
        return Ok(stream);
    }
    if method.is_2022() {
        dial_ss2022_over(stream, method, password, target_host, target_port).await
    } else if method.is_stream() {
        dial_ss_stream_over(stream, method, password, target_host, target_port).await
    } else {
        dial_ss_aead2017_over(stream, method, password, target_host, target_port).await
    }
}

async fn dial_ss_aead2017_over(
    mut stream: AnyStream,
    method: SsMethod,
    password: &str,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    let master = evp_bytes_to_key(password.as_bytes(), method.key_len());

    let mut salt = vec![0u8; method.salt_len()];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut salt);

    let key_len = method.key_len();
    let subkey = hkdf_sha1_ss(&master, &salt, key_len)?;
    let mut enc = AeadCipher::new(method, &subkey[..key_len])?;
    let addr = encode_addr(target_host, target_port)?;
    let first = encrypt_chunk(&mut enc, &addr, MAX_PAYLOAD)?;
    let mut wire = Vec::with_capacity(salt.len() + first.len());
    wire.extend_from_slice(&salt);
    wire.extend_from_slice(&first);
    stream.write_all(&wire).await?;
    stream.flush().await?;

    Ok(AnyStream::new(SsStream {
        stream,
        enc,
        dec: SsDecryptor::Aead2017Pending {
            method,
            master,
            salt_len: method.salt_len(),
            request_salt: salt,
        },
        max_payload: MAX_PAYLOAD,
        rx_raw: BytesMut::new(),
        pending_payload_len: None,
        plain_len: 0,
        read_error: None,
        tx_cipher: Vec::new(),
        tx_pos: 0,
        tx_plain: None,
        tx_flushed_plain: None,
    }))
}

/// Shadowsocks legacy stream-cipher client (`rc4`, `rc4-md5`, and the rest of
/// the pre-AEAD methods). The whole TCP connection is one continuous
/// keystream: `IV || encrypted(target address || application bytes)`.
async fn dial_ss_stream_over(
    mut stream: AnyStream,
    method: SsMethod,
    password: &str,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    let key = stream_key(method, password)?;
    let iv_len = stream_iv_len(method);
    let mut iv = vec![0u8; iv_len];
    if iv_len > 0 {
        rand::Rng::fill_bytes(&mut rand::rng(), &mut iv);
    }
    let mut enc = StreamCipher::new(method, &key, &iv, Direction::Encrypt)?;
    let dec = if iv_len == 0 {
        Some(StreamCipher::new(method, &key, &[], Direction::Decrypt)?)
    } else {
        None
    };
    let mut first = encode_addr(target_host, target_port)?;
    enc.apply_keystream(&mut first);
    let mut wire = Vec::with_capacity(iv.len() + first.len());
    wire.extend_from_slice(&iv);
    wire.extend_from_slice(&first);
    stream.write_all(&wire).await?;
    stream.flush().await?;
    Ok(AnyStream::new(SsStreamLegacy {
        stream,
        method,
        enc,
        dec_key: key,
        dec,
        dec_iv_len: iv_len,
        rx_iv: BytesMut::with_capacity(iv_len),
        tx_cipher: Vec::new(),
        tx_pos: 0,
    }))
}

/// Legacy Shadowsocks UDP packets use a fresh IV and independent stream
/// cipher for every datagram: `IV || encrypted(target address || payload)`.
pub struct SsStreamUdp {
    method: SsMethod,
    key: Vec<u8>,
}

impl SsStreamUdp {
    pub fn new(method: SsMethod, password: &str) -> Result<Self> {
        if !method.is_stream() {
            bail!("{method:?} is not a Shadowsocks stream cipher");
        }
        Ok(Self {
            method,
            key: stream_key(method, password)?,
        })
    }

    pub fn seal(&self, host: &str, port: u16, payload: &[u8]) -> Result<Vec<u8>> {
        let iv_len = stream_iv_len(self.method);
        let mut iv = vec![0u8; iv_len];
        if iv_len > 0 {
            rand::Rng::fill_bytes(&mut rand::rng(), &mut iv);
        }
        let mut body = encode_addr(host, port)?;
        body.extend_from_slice(payload);
        let mut cipher = StreamCipher::new(self.method, &self.key, &iv, Direction::Encrypt)?;
        cipher.apply_keystream(&mut body);
        iv.extend_from_slice(&body);
        Ok(iv)
    }

    pub fn open(&self, packet: &[u8]) -> Result<(String, u16, Vec<u8>)> {
        let iv_len = stream_iv_len(self.method);
        if packet.len() < iv_len {
            bail!("Shadowsocks stream-cipher UDP packet is shorter than its IV");
        }
        let (iv, encrypted) = packet.split_at(iv_len);
        let mut plain = encrypted.to_vec();
        let mut cipher = StreamCipher::new(self.method, &self.key, iv, Direction::Decrypt)?;
        cipher.apply_keystream(&mut plain);
        let (host, port, used) = parse_addr(&plain)?;
        let payload_len = plain.len() - used;
        plain.copy_within(used.., 0);
        plain.truncate(payload_len);
        Ok((host, port, plain))
    }
}

/// Legacy stream-cipher tunnel: continuous keystream after one IV per
/// direction. There are no payload length frames.
struct SsStreamLegacy {
    stream: AnyStream,
    method: SsMethod,
    enc: StreamCipher,
    dec_key: Vec<u8>,
    dec: Option<StreamCipher>,
    dec_iv_len: usize,
    rx_iv: BytesMut,
    tx_cipher: Vec<u8>,
    tx_pos: usize,
}

impl SsStreamLegacy {
    fn poll_fill_tx(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.tx_pos < self.tx_cipher.len() {
                let stream = Pin::new(&mut self.stream);
                match stream.poll_write(cx, &self.tx_cipher[self.tx_pos..]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::other("ss write zero")));
                    }
                    Poll::Ready(Ok(n)) => self.tx_pos += n,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                }
                continue;
            }
            self.tx_cipher.clear();
            self.tx_pos = 0;
            return Poll::Ready(Ok(()));
        }
    }
}

impl AsyncRead for SsStreamLegacy {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.dec.is_none() {
                let remaining = self.dec_iv_len.saturating_sub(self.rx_iv.len());
                if remaining == 0 {
                    let iv = self.rx_iv.split().freeze();
                    self.dec = Some(
                        StreamCipher::new(self.method, &self.dec_key, &iv, Direction::Decrypt)
                            .map_err(invalid_data)?,
                    );
                    continue;
                }
                let mut iv_chunk = [0u8; 16];
                let mut iv_buf = ReadBuf::new(&mut iv_chunk[..remaining]);
                match Pin::new(&mut self.stream).poll_read(cx, &mut iv_buf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => {
                        let read = iv_buf.filled().len();
                        if read == 0 {
                            if self.rx_iv.is_empty() {
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated Shadowsocks stream-cipher response IV",
                            )));
                        }
                        self.rx_iv.extend_from_slice(&iv_chunk[..read]);
                    }
                }
                continue;
            }

            let before = buf.filled().len();
            match Pin::new(&mut self.stream).poll_read(cx, buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    let after = buf.filled().len();
                    if after > before {
                        self.dec
                            .as_mut()
                            .expect("legacy response cipher initialized")
                            .apply_keystream(&mut buf.filled_mut()[before..after]);
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for SsStreamLegacy {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.tx_pos < self.tx_cipher.len() {
            match self.poll_fill_tx(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        let len = buf.len().min(MAX_PAYLOAD);
        let this = self.as_mut().get_mut();
        this.tx_cipher.clear();
        this.tx_cipher.extend_from_slice(&buf[..len]);
        this.enc.apply_keystream(&mut this.tx_cipher);
        this.tx_pos = 0;
        match self.poll_fill_tx(cx) {
            Poll::Pending => Poll::Ready(Ok(len)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Poll::Ready(Ok(len)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_fill_tx(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let stream = Pin::new(&mut self.stream);
                stream.poll_flush(cx)
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let stream = Pin::new(&mut self.stream);
                stream.poll_shutdown(cx)
            }
        }
    }
}

/// SS2022 TCP client request.
async fn dial_ss2022_over(
    mut stream: AnyStream,
    method: SsMethod,
    password: &str,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    let keys = decode_ss2022_keys(password, method.key_len())?;
    if method == SsMethod::Blake3Chacha20Poly1305 && keys.user.is_some() {
        bail!("2022-blake3-chacha20-poly1305 does not support multi-user auth");
    }
    let identity_psk = keys.server;
    let psk = keys
        .user
        .as_ref()
        .cloned()
        .unwrap_or_else(|| identity_psk.clone());
    let salt_len = method.salt_len();
    let mut salt = vec![0u8; salt_len];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut salt);

    let subkey = blake3_session_subkey(&psk, &salt);
    let key = &subkey[..method.key_len()];
    let mut enc = AeadCipher::new(method, key)?;

    // Variable header: SOCKS addr + padding + empty initial payload
    let mut var_hdr = encode_addr(target_host, target_port)?;
    let pad_len = 1 + (rand::random::<u16>() % 64) as usize; // non-zero padding required if no payload
    var_hdr.extend_from_slice(&(pad_len as u16).to_be_bytes());
    let mut pad = vec![0u8; pad_len];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut pad);
    var_hdr.extend_from_slice(&pad);

    // Fixed header: type=0 | timestamp u64be | length of var header u16be
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut fixed = Vec::with_capacity(11);
    fixed.push(0u8); // client stream
    fixed.extend_from_slice(&ts.to_be_bytes());
    fixed.extend_from_slice(&(var_hdr.len() as u16).to_be_bytes());

    let n0 = enc.next_nonce();
    let enc_fixed = enc.seal(n0, &fixed)?;
    let n1 = enc.next_nonce();
    let enc_var = enc.seal(n1, &var_hdr)?;

    // Multi-user identity header (16B) sits between salt and the AEAD chunks.
    let eih = if let Some(user_key) = &keys.user {
        Some(ss2022_eih(&identity_psk, &salt, user_key)?)
    } else {
        None
    };

    // Single write: salt + [eih] + fixed + var
    let mut first = Vec::with_capacity(
        salt_len + eih.map(|_| 16).unwrap_or(0) + enc_fixed.len() + enc_var.len(),
    );
    first.extend_from_slice(&salt);
    if let Some(eih) = eih {
        first.extend_from_slice(&eih);
    }
    first.extend_from_slice(&enc_fixed);
    first.extend_from_slice(&enc_var);
    stream.write_all(&first).await?;
    stream.flush().await?;

    // A 2022 response header is sent together with the first target payload.
    // Defer reading it until the caller has had a chance to write client data;
    // otherwise client-first protocols such as HTTP deadlock during dial.
    Ok(AnyStream::new(SsStream {
        stream,
        enc,
        dec: SsDecryptor::Aead2022Pending {
            method,
            psk,
            request_salt: salt,
        },
        max_payload: MAX_PAYLOAD_2022,
        rx_raw: BytesMut::new(),
        pending_payload_len: None,
        plain_len: 0,
        read_error: None,
        tx_cipher: Vec::new(),
        tx_pos: 0,
        tx_plain: None,
        tx_flushed_plain: None,
    }))
}

/// SS2022 keys parsed from `password` (`base64(serverKey)[:base64(userKey)]`).
struct Ss2022Keys {
    /// Server identity key; also the AEAD session key source.
    server: Vec<u8>,
    /// Optional user identity key for multi-user authentication.
    user: Option<Vec<u8>>,
}

fn decode_ss2022_keys(password: &str, key_len: usize) -> Result<Ss2022Keys> {
    // `serverKey:userKey` multi-user form, both base64 (or raw) of key_len.
    let t = password.trim();
    if let Some((server_part, user_part)) = t.split_once(':') {
        let server = decode_ss2022_key(server_part, key_len)
            .with_context(|| "ss2022 serverKey is invalid")?;
        let user =
            decode_ss2022_key(user_part, key_len).with_context(|| "ss2022 userKey is invalid")?;
        return Ok(Ss2022Keys {
            server,
            user: Some(user),
        });
    }
    Ok(Ss2022Keys {
        server: decode_ss2022_key(t, key_len)?,
        user: None,
    })
}

/// Decode one key: base64 of exactly `key_len` bytes, or raw bytes.
fn decode_ss2022_key(t: &str, key_len: usize) -> Result<Vec<u8>> {
    let t = t.trim();
    let decoded = b64_decode(t);
    if let Ok(b) = &decoded
        && b.len() == key_len
    {
        return Ok(b.clone());
    }
    // fallback: treat as raw password of exact length
    if t.len() == key_len {
        return Ok(t.as_bytes().to_vec());
    }
    if let Ok(b) = decoded {
        bail!(
            "ss2022 base64 PSK decodes to {} bytes, expected {key_len}",
            b.len()
        );
    }
    bail!("ss2022 password must be base64 PSK of {key_len} bytes");
}

/// blake3-512 hash truncated to 16 bytes; the SS2022 identity of a user key.
fn ss2022_identity_hash(user_key: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut reader = blake3::Hasher::new().update(user_key).finalize_xof();
    reader.fill(&mut out);
    out
}

fn blake3_derive_key_pair(context: &str, first: &[u8], second: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    hasher.update(first);
    hasher.update(second);
    *hasher.finalize().as_bytes()
}

/// AES-ECB-encrypted identity header appended to SS2022 multi-user requests.
fn ss2022_eih(server_key: &[u8], salt: &[u8], user_key: &[u8]) -> Result<[u8; 16]> {
    let subkey = blake3_derive_key_pair("shadowsocks 2022 identity subkey", server_key, salt);
    let cipher = AesEcb::new(&subkey[..server_key.len()])?;
    let identity = ss2022_identity_hash(user_key);
    Ok(cipher.encrypt_block(&identity))
}

fn blake3_session_subkey(psk: &[u8], salt: &[u8]) -> [u8; 32] {
    blake3_derive_key_pair("shadowsocks 2022 session subkey", psk, salt)
}

fn b64_decode(input: &str) -> Result<Vec<u8>> {
    const CONFIG: GeneralPurposeConfig =
        GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent);
    const STANDARD: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, CONFIG);
    const URL_SAFE: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, CONFIG);

    STANDARD
        .decode(input)
        .or_else(|_| URL_SAFE.decode(input))
        .map_err(|_| anyhow::anyhow!("bad base64"))
}

struct SsStream {
    stream: AnyStream,
    enc: AeadCipher,
    dec: SsDecryptor,
    max_payload: usize,
    /// Undecrypted bytes from TCP. BytesMut so consumed prefixes are
    /// reclaimed without shifting the remainder.
    rx_raw: BytesMut,
    /// After length frame decrypted, expected payload ciphertext size (plen + tag).
    pending_payload_len: Option<usize>,
    /// Decrypted plaintext bytes waiting at the front of `rx_raw`. The tag
    /// of their frame follows immediately behind and is skipped once the
    /// plaintext is fully served.
    plain_len: usize,
    /// Sticky decrypt or protocol framing error on the read side.
    read_error: Option<(io::ErrorKind, String)>,
    /// Ciphertext waiting to be written to TCP.
    tx_cipher: Vec<u8>,
    /// Flushed prefix of `tx_cipher`.
    tx_pos: usize,
    /// Plaintext whose ciphertext may already be partially written.
    tx_plain: Option<Vec<u8>>,
    /// Plaintext already drained to the transport by `poll_flush` after a
    /// `Pending` write, retained so retrying the same buffer succeeds once
    /// without re-encrypting while a different buffer proceeds cleanly.
    tx_flushed_plain: Option<Vec<u8>>,
}

enum SsDecryptor {
    Aead2017Pending {
        method: SsMethod,
        master: Vec<u8>,
        salt_len: usize,
        request_salt: Vec<u8>,
    },
    Aead2022Pending {
        method: SsMethod,
        psk: Vec<u8>,
        request_salt: Vec<u8>,
    },
    Ready(Box<AeadCipher>),
}

impl SsDecryptor {
    fn initialize(
        &mut self,
        rx_raw: &mut BytesMut,
        pending_payload_len: &mut Option<usize>,
        max_payload: usize,
    ) -> io::Result<bool> {
        match self {
            Self::Aead2017Pending {
                method,
                master,
                salt_len,
                request_salt,
            } => {
                if rx_raw.len() < *salt_len {
                    return Ok(false);
                }
                let salt = rx_raw.split_to(*salt_len);
                if salt.as_ref() == request_salt.as_slice() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ss reflected request salt",
                    ));
                }
                let key_len = method.key_len();
                let subkey = hkdf_sha1_ss(master, &salt, key_len).map_err(invalid_data)?;
                let cipher = AeadCipher::new(*method, &subkey[..key_len]).map_err(invalid_data)?;
                *self = Self::Ready(Box::new(cipher));
                Ok(true)
            }
            Self::Aead2022Pending {
                method,
                psk,
                request_salt,
            } => {
                let salt_len = method.salt_len();
                let fixed_plain_len = 1 + 8 + salt_len + 2;
                let wire_len = salt_len + fixed_plain_len + TAG_LEN;
                if rx_raw.len() < wire_len {
                    return Ok(false);
                }

                let response_salt = rx_raw.split_to(salt_len);
                let encrypted_header = rx_raw.split_to(fixed_plain_len + TAG_LEN).freeze();
                let subkey = blake3_session_subkey(psk, &response_salt);
                let mut cipher =
                    AeadCipher::new(*method, &subkey[..method.key_len()]).map_err(invalid_data)?;
                let nonce = cipher.next_nonce();
                let header = cipher
                    .open(nonce, &encrypted_header)
                    .map_err(invalid_data)?;
                if header.len() != fixed_plain_len || header[0] != 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ss2022 bad response header type",
                    ));
                }
                validate_ss2022_timestamp(&header[1..9])?;
                if header[9..9 + salt_len] != *request_salt {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ss2022 response salt mismatch",
                    ));
                }
                let payload_len =
                    u16::from_be_bytes([header[9 + salt_len], header[10 + salt_len]]) as usize;
                if payload_len > max_payload {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ss2022 response payload length too large",
                    ));
                }
                *pending_payload_len = Some(payload_len + TAG_LEN);
                *self = Self::Ready(Box::new(cipher));
                Ok(true)
            }
            Self::Ready(_) => Ok(true),
        }
    }

    fn ready_mut(&mut self) -> io::Result<&mut AeadCipher> {
        match self {
            Self::Ready(cipher) => Ok(cipher.as_mut()),
            Self::Aead2017Pending { .. } | Self::Aead2022Pending { .. } => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ss response cipher is not initialized",
            )),
        }
    }
}

fn invalid_data(error: anyhow::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn validate_ss2022_timestamp(bytes: &[u8]) -> io::Result<()> {
    let timestamp = u64::from_be_bytes(bytes.try_into().map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "ss2022 bad response timestamp")
    })?);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
        .as_secs();
    if now.abs_diff(timestamp) > 30 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ss2022 stale response timestamp",
        ));
    }
    Ok(())
}

impl SsStream {
    fn pump_decrypt(&mut self) -> io::Result<()> {
        // The head of rx_raw is plaintext awaiting delivery; frames behind it
        // can only be parsed once it (and its tag) are drained.
        if self.plain_len > 0 {
            return Ok(());
        }
        if !self.dec.initialize(
            &mut self.rx_raw,
            &mut self.pending_payload_len,
            self.max_payload,
        )? {
            return Ok(());
        }
        loop {
            if let Some(need) = self.pending_payload_len {
                if self.rx_raw.len() < need {
                    return Ok(());
                }
                let mut tag = [0u8; TAG_LEN];
                tag.copy_from_slice(&self.rx_raw[need - TAG_LEN..need]);
                let dec = self.dec.ready_mut()?;
                let n = dec.next_nonce();
                dec.open_detached(n, &mut self.rx_raw[..need - TAG_LEN], &tag)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                self.pending_payload_len = None;
                if need == TAG_LEN {
                    // Empty frame: nothing to serve, so poll_read would never
                    // drain past its tag. Skip it here and keep parsing.
                    self.rx_raw.advance(TAG_LEN);
                    continue;
                }
                // Serve straight out of rx_raw; the tag stays behind the
                // plaintext until it is drained.
                self.plain_len = need - TAG_LEN;
                return Ok(());
            }

            let len_frame_size = LEN_SIZE + TAG_LEN;
            if self.rx_raw.len() < len_frame_size {
                return Ok(());
            }
            let mut len_be = [0u8; LEN_SIZE];
            len_be.copy_from_slice(&self.rx_raw[..LEN_SIZE]);
            let mut tag = [0u8; TAG_LEN];
            tag.copy_from_slice(&self.rx_raw[LEN_SIZE..len_frame_size]);
            self.rx_raw.advance(len_frame_size);
            let dec = self.dec.ready_mut()?;
            let n = dec.next_nonce();
            dec.open_detached(n, &mut len_be, &tag)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            let plen = u16::from_be_bytes(len_be) as usize;
            if plen > self.max_payload {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ss payload length too large",
                ));
            }
            self.pending_payload_len = Some(plen + TAG_LEN);
        }
    }
}

impl AsyncRead for SsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut wrote_any = false;
        loop {
            if self.plain_len > 0 {
                let n = std::cmp::min(buf.remaining(), self.plain_len);
                buf.put_slice(&self.rx_raw[..n]);
                self.rx_raw.advance(n);
                self.plain_len -= n;
                if self.plain_len == 0 {
                    self.rx_raw.advance(TAG_LEN);
                }
                wrote_any = true;
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }
            if let Some((kind, message)) = &self.read_error {
                if wrote_any {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
            }
            if !self.rx_raw.is_empty() {
                if let Err(e) = self.pump_decrypt() {
                    self.read_error = Some((e.kind(), e.to_string()));
                    if wrote_any {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(e));
                }
                if self.plain_len > 0 {
                    continue;
                }
            }
            if wrote_any {
                return Poll::Ready(Ok(()));
            }

            let reserve = buf
                .remaining()
                .saturating_add(1024)
                .clamp(16 * 1024 + 64, 64 * 1024 + 1024);
            self.rx_raw.reserve(reserve);
            let chunk = self.rx_raw.chunk_mut();
            // SAFETY: reinterpreting the unfilled region as MaybeUninit for
            // ReadBuf; the bytes are uninitialised either way.
            let spare = unsafe {
                std::slice::from_raw_parts_mut(
                    chunk.as_mut_ptr().cast::<std::mem::MaybeUninit<u8>>(),
                    chunk.len(),
                )
            };
            let mut rb = ReadBuf::uninit(spare);
            match Pin::new(&mut self.stream).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        if !self.rx_raw.is_empty() || self.pending_payload_len.is_some() {
                            let e = io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated Shadowsocks AEAD frame",
                            );
                            self.read_error = Some((e.kind(), e.to_string()));
                            return Poll::Ready(Err(e));
                        }
                        return Poll::Ready(Ok(()));
                    }
                    // SAFETY: poll_read initialised the first `n` bytes of the
                    // unfilled region described by `rb`.
                    unsafe { self.rx_raw.advance_mut(n) };
                    // loop to decrypt and serve plain, or read more if incomplete
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl SsStream {
    fn poll_flush_tx(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        while self.tx_pos < self.tx_cipher.len() {
            match Pin::new(&mut self.stream).poll_write(cx, &self.tx_cipher[self.tx_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ss write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tx_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_cipher.clear();
        self.tx_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for SsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Backpressure: finish flushing previous ciphertext before accepting more.
        match self.poll_flush_tx(cx) {
            Poll::Ready(Ok(())) => {
                if self.tx_plain.is_some() {
                    return Poll::Ready(finish_pending_write(
                        &mut self.tx_plain,
                        buf,
                        "shadowsocks",
                    ));
                }
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if let Some(flushed) = self.tx_flushed_plain.take()
            && buf.starts_with(&flushed)
        {
            return Poll::Ready(Ok(flushed.len()));
        }

        let mut offset = 0;
        let maxp = self.max_payload;
        let this = self.as_mut().get_mut();
        while offset < buf.len() {
            let end = std::cmp::min(offset + maxp, buf.len());
            if let Err(e) =
                encrypt_chunk_into(&mut this.enc, &buf[offset..end], &mut this.tx_cipher)
            {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)));
            }
            offset = end;
        }

        // Do not report the plaintext as accepted until all corresponding
        // ciphertext has been handed to the transport. Otherwise a pending
        // transport write can remain buffered forever when the caller has no
        // more plaintext to provide.
        match self.poll_flush_tx(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.len())),
            Poll::Pending => {
                self.tx_plain = Some(buf.to_vec());
                Poll::Pending
            }
            Poll::Ready(Err(e)) => {
                self.tx_plain = Some(buf.to_vec());
                Poll::Ready(Err(e))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        // Move `tx_plain` into `tx_flushed_plain` when draining ciphertext
        // started by a previously `Pending` write so retrying the same buffer
        // returns its acceptance count without duplicating frames while a
        // different buffer proceeds cleanly.
        match self.poll_flush_tx(cx) {
            Poll::Ready(Ok(())) => {
                if let Some(plain) = self.tx_plain.take() {
                    self.tx_flushed_plain = Some(plain);
                }
                Pin::new(&mut self.stream).poll_flush(cx)
            }
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                self.tx_flushed_plain = None;
                Pin::new(&mut self.stream).poll_shutdown(cx)
            }
            other => other,
        }
    }
}

// --- crypto ---

pub fn encode_addr(host: &str, port: u16) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write_addr(&mut out, host, port)?;
    Ok(out)
}

/// Appends the SOCKS-style address of `host:port` to `out`.
fn write_addr(out: &mut Vec<u8>, host: &str, port: u16) -> Result<()> {
    let bare = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = bare.parse::<std::net::Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else {
        let hb = bare.as_bytes();
        if hb.is_empty() {
            bail!("empty hostname");
        }
        if hb.len() > 255 {
            bail!("hostname too long");
        }
        out.push(0x03);
        out.push(hb.len() as u8);
        out.extend_from_slice(hb);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

pub fn parse_addr(buf: &[u8]) -> Result<(String, u16, usize)> {
    if buf.is_empty() {
        bail!("ss addr empty");
    }
    match buf[0] {
        0x01 => {
            if buf.len() < 7 {
                bail!("ss ipv4 short");
            }
            let host = format!("{}.{}.{}.{}", buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((host, port, 7))
        }
        0x03 => {
            if buf.len() < 2 {
                bail!("ss domain short");
            }
            let n = buf[1] as usize;
            if n == 0 {
                bail!("ss domain empty");
            }
            if buf.len() < 2 + n + 2 {
                bail!("ss domain short");
            }
            let host = String::from_utf8_lossy(&buf[2..2 + n]).into_owned();
            let port = u16::from_be_bytes([buf[2 + n], buf[3 + n]]);
            Ok((host, port, 4 + n))
        }
        0x04 => {
            if buf.len() < 19 {
                bail!("ss ipv6 short");
            }
            let mut a = [0u8; 16];
            a.copy_from_slice(&buf[1..17]);
            let host = std::net::Ipv6Addr::from(a).to_string();
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((host, port, 19))
        }
        _ => bail!("ss bad atyp {}", buf[0]),
    }
}

// --- SS2022 UDP (SIP022) ---

const SS2022_UDP_REPLAY_WINDOW_WORDS: usize = 16;
const SS2022_UDP_REPLAY_WINDOW_BITS: u64 = (SS2022_UDP_REPLAY_WINDOW_WORDS * 64) as u64;

#[derive(Default)]
struct Ss2022UdpReplayWindow {
    highest_packet_id: Option<u64>,
    seen: [u64; SS2022_UDP_REPLAY_WINDOW_WORDS],
}

impl Ss2022UdpReplayWindow {
    fn accept(&mut self, packet_id: u64) -> bool {
        let Some(highest) = self.highest_packet_id else {
            self.highest_packet_id = Some(packet_id);
            self.seen = [0; SS2022_UDP_REPLAY_WINDOW_WORDS];
            self.seen[0] = 1;
            return true;
        };
        if packet_id > highest {
            let shift = packet_id - highest;
            if shift >= SS2022_UDP_REPLAY_WINDOW_BITS {
                self.seen = [0; SS2022_UDP_REPLAY_WINDOW_WORDS];
            } else {
                let word_shift = (shift / 64) as usize;
                let bit_shift = (shift % 64) as u32;
                let mut next = [0u64; SS2022_UDP_REPLAY_WINDOW_WORDS];
                for (idx, word) in next.iter_mut().enumerate().skip(word_shift) {
                    let src = idx - word_shift;
                    let mut val = self.seen[src] << bit_shift;
                    if bit_shift != 0 && src > 0 {
                        val |= self.seen[src - 1] >> (64 - bit_shift);
                    }
                    *word = val;
                }
                self.seen = next;
            }
            self.seen[0] |= 1;
            self.highest_packet_id = Some(packet_id);
            return true;
        }

        let distance = highest - packet_id;
        if distance >= SS2022_UDP_REPLAY_WINDOW_BITS {
            return false;
        }
        let word = (distance / 64) as usize;
        let bit = 1u64 << (distance % 64);
        if self.seen[word] & bit != 0 {
            return false;
        }
        self.seen[word] |= bit;
        true
    }
}

struct Ss2022UdpServerSession {
    session_id: [u8; 8],
    cipher: Option<Ss2022UdpCipher>,
    replay: Ss2022UdpReplayWindow,
    last_seen: Instant,
}

/// Client-side SS2022 UDP session (one session_id, incrementing packet_id).
pub struct Ss2022UdpSession {
    method: SsMethod,
    psk: Vec<u8>,
    /// Precomputed 16-byte BLAKE3 identity hash for multi-user `serverKey:userKey`.
    user_identity_hash: Option<[u8; 16]>,
    session_id: [u8; 8],
    packet_id: u64,
    /// Request separator and identity cipher keyed with the first identity
    /// PSK, reused for every packet.
    request_sep_cipher: AesEcb,
    /// Response separator cipher keyed with the terminal user/session PSK.
    response_sep_cipher: AesEcb,
    /// Outbound AEAD keyed with this client's session subkey (or PSK directly
    /// for XChaCha20), reused for every packet.
    seal_cipher: Ss2022UdpCipher,
    unknown_server_sid_window_started: std::time::Instant,
    unknown_server_sid_attempts: u8,
    server_sessions: Vec<Ss2022UdpServerSession>,
}

impl Ss2022UdpSession {
    pub fn new(method: SsMethod, password: &str) -> Result<Self> {
        if !method.is_2022() {
            bail!("not an ss2022 method");
        }
        let keys = decode_ss2022_keys(password, method.key_len())?;
        if method == SsMethod::Blake3Chacha20Poly1305 && keys.user.is_some() {
            bail!("2022-blake3-chacha20-poly1305 does not support multi-user auth");
        }
        let identity_psk = keys.server;
        let user_identity_hash = keys.user.as_deref().map(ss2022_identity_hash);
        let psk = keys.user.unwrap_or_else(|| identity_psk.clone());
        let mut session_id = [0u8; 8];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut session_id);
        let seal_subkey = blake3_session_subkey(&psk, &session_id);
        let request_sep_cipher = AesEcb::new(&identity_psk)?;
        let response_sep_cipher = AesEcb::new(&psk)?;
        let seal_key = if method == SsMethod::Blake3Chacha20Poly1305 {
            psk.as_slice()
        } else {
            &seal_subkey
        };
        let seal_cipher = Ss2022UdpCipher::new(method, seal_key)?;
        Ok(Self {
            method,
            psk,
            user_identity_hash,
            session_id,
            packet_id: 0,
            request_sep_cipher,
            response_sep_cipher,
            seal_cipher,
            unknown_server_sid_window_started: std::time::Instant::now(),
            unknown_server_sid_attempts: 0,
            server_sessions: Vec::new(),
        })
    }

    pub fn seal(&mut self, host: &str, port: u16, payload: &[u8]) -> Result<Vec<u8>> {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        match self.method {
            SsMethod::Blake3Aes128Gcm | SsMethod::Blake3Aes256Gcm => {
                self.seal_aes(host, port, payload, ts)
            }
            SsMethod::Blake3Chacha20Poly1305 => self.seal_chacha(host, port, payload, ts),
            _ => bail!("ss2022 udp method"),
        }
    }

    pub fn open(&mut self, packet: &[u8]) -> Result<(String, u16, Vec<u8>)> {
        match self.method {
            SsMethod::Blake3Aes128Gcm | SsMethod::Blake3Aes256Gcm => self.open_aes(packet),
            SsMethod::Blake3Chacha20Poly1305 => self.open_chacha(packet),
            _ => bail!("ss2022 udp method"),
        }
    }

    fn seal_aes(&mut self, host: &str, port: u16, payload: &[u8], ts: u64) -> Result<Vec<u8>> {
        let mut sep = [0u8; 16];
        sep[..8].copy_from_slice(&self.session_id);
        sep[8..].copy_from_slice(&self.packet_id.to_be_bytes());
        let enc_sep = self.request_sep_cipher.encrypt_block(&sep);

        // Multi-user: 16B identity header = AES(serverKey, sep_plain XOR
        // hash(userKey)) right after the encrypted separator block.
        let eih = self.user_identity_hash.map(|identity| {
            let mut block = sep;
            for (a, b) in block.iter_mut().zip(identity.iter()) {
                *a ^= b;
            }
            self.request_sep_cipher.encrypt_block(&block)
        });

        let mut out = Vec::with_capacity(32 + 32 + MAX_ADDR_LEN + payload.len() + TAG_LEN);
        out.extend_from_slice(&enc_sep);
        if let Some(eih) = eih {
            out.extend_from_slice(&eih);
        }
        let body = out.len();
        out.push(0u8); // client
        out.extend_from_slice(&ts.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes()); // no padding
        write_addr(&mut out, host, port)?;
        out.extend_from_slice(payload);

        self.seal_cipher
            .seal_appending(&sep[4..16], &mut out, body)?;
        self.packet_id = self.packet_id.wrapping_add(1);
        Ok(out)
    }

    fn open_aes(&mut self, packet: &[u8]) -> Result<(String, u16, Vec<u8>)> {
        if packet.len() < 16 + TAG_LEN {
            bail!("ss2022 udp short");
        }
        let enc_sep: &[u8; 16] = packet[..16].try_into().unwrap();
        let sep = self.response_sep_cipher.decrypt_block(enc_sep);
        let server_sid: [u8; 8] = sep[..8].try_into().unwrap();
        let packet_id = u64::from_be_bytes(sep[8..].try_into().unwrap());
        let nonce = &sep[4..16];
        let now = Instant::now();

        if let Some(cached) = self.server_sessions.iter().find(|session| {
            session.session_id == server_sid
                && now.duration_since(session.last_seen) <= SS2022_UDP_SERVER_SESSION_RETENTION
        }) {
            let body = cached
                .cipher
                .as_ref()
                .expect("authenticated AES server session has a cached cipher")
                .open(nonce, &packet[16..])?;
            return self.open_response_body(server_sid, packet_id, body, 0, None, now);
        }

        const UNKNOWN_SERVER_SID_ATTEMPTS_PER_SECOND: u8 = 8;
        if now.duration_since(self.unknown_server_sid_window_started) >= Duration::from_secs(1) {
            self.unknown_server_sid_window_started = now;
            self.unknown_server_sid_attempts = 0;
        }
        if self.unknown_server_sid_attempts >= UNKNOWN_SERVER_SID_ATTEMPTS_PER_SECOND {
            bail!("ss2022 udp unknown server session rate limited");
        }
        self.unknown_server_sid_attempts += 1;

        let subkey = blake3_session_subkey(&self.psk, &server_sid);
        let candidate = Ss2022UdpCipher::new(self.method, &subkey)?;
        let body = candidate.open(nonce, &packet[16..])?;
        let opened =
            self.open_response_body(server_sid, packet_id, body, 0, Some(candidate), now)?;

        self.unknown_server_sid_window_started = now;
        self.unknown_server_sid_attempts = 0;
        Ok(opened)
    }

    fn seal_chacha(&mut self, host: &str, port: u16, payload: &[u8], ts: u64) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 24];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut nonce);

        let mut out = Vec::with_capacity(24 + 32 + MAX_ADDR_LEN + payload.len() + TAG_LEN);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&self.session_id);
        out.extend_from_slice(&self.packet_id.to_be_bytes());
        out.push(0u8);
        out.extend_from_slice(&ts.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        write_addr(&mut out, host, port)?;
        out.extend_from_slice(payload);

        self.seal_cipher.seal_appending(&nonce, &mut out, 24)?;
        self.packet_id = self.packet_id.wrapping_add(1);
        Ok(out)
    }

    fn open_chacha(&mut self, packet: &[u8]) -> Result<(String, u16, Vec<u8>)> {
        if packet.len() < 24 + TAG_LEN {
            bail!("ss2022 xchacha short");
        }
        let body = self.seal_cipher.open(&packet[..24], &packet[24..])?;
        // server: sid(8) pid(8) type ts client_sid(8) pad_len pad addr payload
        if body.len() < 8 + 8 + 1 + 8 + 8 + 2 {
            bail!("ss2022 xchacha body short");
        }
        let server_sid = body[..8].try_into().unwrap();
        let packet_id = u64::from_be_bytes(body[8..16].try_into().unwrap());
        self.open_response_body(server_sid, packet_id, body, 16, None, Instant::now())
    }

    fn open_response_body(
        &mut self,
        server_sid: [u8; 8],
        packet_id: u64,
        mut body: Vec<u8>,
        body_offset: usize,
        new_cipher: Option<Ss2022UdpCipher>,
        now: Instant,
    ) -> Result<(String, u16, Vec<u8>)> {
        // type(1) ts(8) client_session_id(8) pad_len(2) pad addr payload
        let header = &body[body_offset..];
        if header.len() < 1 + 8 + 8 + 2 {
            bail!("ss2022 udp body short");
        }
        if header[0] != 1 {
            bail!("ss2022 udp unexpected type {}", header[0]);
        }
        let timestamp = u64::from_be_bytes(header[1..9].try_into().unwrap());
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        if now_secs.abs_diff(timestamp) > SS2022_UDP_TIMESTAMP_TOLERANCE_SECS {
            bail!("ss2022 udp timestamp outside tolerance");
        }
        if header[9..17] != self.session_id {
            bail!("ss2022 udp client session mismatch");
        }

        let mut off = 1 + 8 + 8;
        let pad_len = u16::from_be_bytes([header[off], header[off + 1]]) as usize;
        off += 2;
        if header.len() < off + pad_len {
            bail!("ss2022 udp pad truncated");
        }
        off += pad_len;
        let (host, port, n) = parse_addr(&header[off..])?;
        let payload_start = body_offset + off + n;
        self.accept_server_packet(server_sid, packet_id, new_cipher, now)?;
        let payload_len = body.len() - payload_start;
        body.copy_within(payload_start.., 0);
        body.truncate(payload_len);
        Ok((host, port, body))
    }

    fn accept_server_packet(
        &mut self,
        session_id: [u8; 8],
        packet_id: u64,
        new_cipher: Option<Ss2022UdpCipher>,
        now: Instant,
    ) -> Result<()> {
        self.server_sessions.retain(|session| {
            now.duration_since(session.last_seen) <= SS2022_UDP_SERVER_SESSION_RETENTION
        });
        if let Some(session) = self
            .server_sessions
            .iter_mut()
            .find(|session| session.session_id == session_id)
        {
            if !session.replay.accept(packet_id) {
                bail!("ss2022 udp replayed or stale packet");
            }
            if session.cipher.is_none() {
                session.cipher = new_cipher;
            }
            session.last_seen = now;
            return Ok(());
        }
        if self.server_sessions.len() >= SS2022_UDP_SERVER_SESSION_CAPACITY {
            bail!("ss2022 udp server session limit exceeded");
        }
        let mut replay = Ss2022UdpReplayWindow::default();
        if !replay.accept(packet_id) {
            bail!("ss2022 udp replayed or stale packet");
        }
        self.server_sessions.push(Ss2022UdpServerSession {
            session_id,
            cipher: new_cipher,
            replay,
            last_seen: now,
        });
        Ok(())
    }
}

/// AES-ECB block cipher keyed once per session for the SS2022 separator.
enum AesEcb {
    Aes128(Box<aes::Aes128>),
    Aes256(Box<aes::Aes256>),
}

impl AesEcb {
    fn new(key: &[u8]) -> Result<Self> {
        use aes::cipher::KeyInit;
        match key.len() {
            16 => Ok(Self::Aes128(Box::new(
                aes::Aes128::new_from_slice(key).map_err(|e| anyhow::anyhow!("{e}"))?,
            ))),
            32 => Ok(Self::Aes256(Box::new(
                aes::Aes256::new_from_slice(key).map_err(|e| anyhow::anyhow!("{e}"))?,
            ))),
            _ => bail!("aes key len"),
        }
    }

    fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        use aes::cipher::BlockCipherEncrypt;
        let mut out = *block;
        match self {
            Self::Aes128(c) => c.encrypt_block((&mut out).into()),
            Self::Aes256(c) => c.encrypt_block((&mut out).into()),
        }
        out
    }

    fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        use aes::cipher::BlockCipherDecrypt;
        let mut out = *block;
        match self {
            Self::Aes128(c) => c.decrypt_block((&mut out).into()),
            Self::Aes256(c) => c.decrypt_block((&mut out).into()),
        }
        out
    }
}

/// SS2022 UDP AEAD keyed once per session and reused for every packet.
enum Ss2022UdpCipher {
    /// AES-128-GCM or AES-256-GCM.
    Aes(Box<ring::aead::LessSafeKey>),
    XChaCha(Box<chacha20poly1305::XChaCha20Poly1305>),
}

impl Ss2022UdpCipher {
    fn new(method: SsMethod, key: &[u8]) -> Result<Self> {
        use aes_gcm::aead::KeyInit;
        match method {
            SsMethod::Blake3Aes128Gcm => Ok(Self::Aes(Box::new(ring_key(
                &ring::aead::AES_128_GCM,
                "aes-128",
                &key[..16],
            )?))),
            SsMethod::Blake3Aes256Gcm => Ok(Self::Aes(Box::new(ring_key(
                &ring::aead::AES_256_GCM,
                "aes-256",
                &key[..32],
            )?))),
            SsMethod::Blake3Chacha20Poly1305 => Ok(Self::XChaCha(Box::new(
                chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
                    .map_err(|e| anyhow::anyhow!("{e}"))?,
            ))),
            _ => bail!("ss2022 udp cipher method"),
        }
    }

    #[cfg(test)]
    fn seal(&self, nonce: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
        let mut out = plain.to_vec();
        self.seal_appending(nonce, &mut out, 0)?;
        Ok(out)
    }

    /// Encrypts `out[body..]` in place and appends the tag.
    fn seal_appending(&self, nonce: &[u8], out: &mut Vec<u8>, body: usize) -> Result<()> {
        match self {
            Self::Aes(key) => ring_seal_appending(key, nonce, out, body),
            Self::XChaCha(c) => seal_appending(c.as_ref(), nonce, out, body),
        }
    }

    fn open(&self, nonce: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
        let Some(body_len) = ct.len().checked_sub(TAG_LEN) else {
            bail!("ss2022 open");
        };
        let (body, tag) = ct.split_at(body_len);
        let mut plain = body.to_vec();
        match self {
            Self::Aes(key) => ring_open_detached(key, nonce, &mut plain, tag),
            Self::XChaCha(c) => open_detached(c.as_ref(), nonce, &mut plain, tag),
        }
        .context("ss2022 open")?;
        Ok(plain)
    }
}

/// AEAD-2017 UDP crypto session. The password-derived master key is
/// computed once at session setup; each packet still gets a fresh salt
/// and per-salt subkey, as the protocol requires.
pub struct SsAead2017Udp {
    method: SsMethod,
    master: Vec<u8>,
}

impl SsAead2017Udp {
    pub fn new(method: SsMethod, password: &str) -> Self {
        Self {
            method,
            master: evp_bytes_to_key(password.as_bytes(), method.key_len()),
        }
    }

    /// Keys one packet from its salt. Every packet uses counter 0, the zero
    /// nonce the protocol specifies.
    fn packet_cipher(&self, salt: &[u8]) -> Result<AeadCipher> {
        if !matches!(
            self.method,
            SsMethod::Aes128Gcm
                | SsMethod::Aes192Gcm
                | SsMethod::Aes256Gcm
                | SsMethod::Chacha20IetfPoly1305
                | SsMethod::XChacha20IetfPoly1305
        ) {
            bail!("ss aead2017 method");
        }
        let key_len = self.method.key_len();
        let subkey = hkdf_sha1_ss(&self.master, salt, key_len)?;
        AeadCipher::new(self.method, &subkey[..key_len])
    }

    /// AEAD-2017 UDP: salt || AEAD(addr||payload) with zero nonce.
    pub fn seal(&self, host: &str, port: u16, payload: &[u8]) -> Result<Vec<u8>> {
        let salt_len = self.method.salt_len();
        let mut salt = [0u8; 32];
        let salt = &mut salt[..salt_len];
        rand::Rng::fill_bytes(&mut rand::rng(), salt);
        let cipher = self.packet_cipher(salt)?;
        let mut packet = Vec::with_capacity(salt_len + MAX_ADDR_LEN + payload.len() + TAG_LEN);
        packet.extend_from_slice(salt);
        write_addr(&mut packet, host, port)?;
        packet.extend_from_slice(payload);
        cipher.seal_appending(0, &mut packet, salt_len)?;
        Ok(packet)
    }

    pub fn open(&self, packet: &[u8]) -> Result<(String, u16, Vec<u8>)> {
        let salt_len = self.method.salt_len();
        if packet.len() < salt_len + TAG_LEN {
            bail!("ss udp short");
        }
        let (salt, ct) = packet.split_at(salt_len);
        let mut plain = self
            .packet_cipher(salt)?
            .open(0, ct)
            .context("ss udp open")?;
        let (host, port, n) = parse_addr(&plain)?;
        let payload_len = plain.len() - n;
        plain.copy_within(n.., 0);
        plain.truncate(payload_len);
        Ok((host, port, plain))
    }
}

#[cfg(test)]
mod tests;

/// Benchmark-only access to the private framing hot paths.
#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench {
    use super::*;
    use spike_transport::AnyStream;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    struct NullIo;

    impl AsyncRead for NullIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for NullIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn bench_cipher(method: &str) -> AeadCipher {
        let method = SsMethod::parse(method).unwrap();
        let master = evp_bytes_to_key(b"mock-pass", method.key_len());
        let salt = vec![7u8; method.salt_len()];
        let key_len = method.key_len();
        let subkey = hkdf_sha1_ss(&master, &salt, key_len).unwrap();
        AeadCipher::new(method, &subkey[..key_len]).unwrap()
    }

    pub fn tcp_ciphertext(method: &str, payload: &[u8], repeat: usize) -> Vec<u8> {
        let mut enc = bench_cipher(method);
        let mut out = Vec::new();
        for _ in 0..repeat {
            out.extend_from_slice(&encrypt_chunk(&mut enc, payload, MAX_PAYLOAD).unwrap());
        }
        out
    }

    /// Drives the real stream write path (`poll_write` over a null sink),
    /// covering the in-buffer framing that production actually uses.
    pub fn tcp_write_frames(method: &str, payload: &[u8], repeat: usize) -> usize {
        let mut stream = SsStream {
            stream: AnyStream::new(NullIo),
            enc: bench_cipher(method),
            dec: SsDecryptor::Ready(Box::new(bench_cipher(method))),
            max_payload: MAX_PAYLOAD,
            rx_raw: BytesMut::new(),
            pending_payload_len: None,
            plain_len: 0,
            read_error: None,
            tx_cipher: Vec::new(),
            tx_pos: 0,
            tx_plain: None,
            tx_flushed_plain: None,
        };
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut total = 0;
        for _ in 0..repeat {
            let mut written = 0;
            while written < payload.len() {
                match Pin::new(&mut stream).poll_write(&mut cx, &payload[written..]) {
                    Poll::Ready(Ok(n)) => written += n,
                    Poll::Ready(Err(e)) => panic!("ss write failed: {e}"),
                    Poll::Pending => panic!("ss write stalled"),
                }
            }
            total += written;
        }
        total
    }

    pub fn tcp_decrypt_frames(method: &str, ciphertext: &[u8]) -> usize {
        let mut stream = SsStream {
            stream: AnyStream::new(NullIo),
            enc: bench_cipher(method),
            dec: SsDecryptor::Ready(Box::new(bench_cipher(method))),
            max_payload: MAX_PAYLOAD,
            rx_raw: BytesMut::new(),
            pending_payload_len: None,
            plain_len: 0,
            read_error: None,
            tx_cipher: Vec::new(),
            tx_pos: 0,
            tx_plain: None,
            tx_flushed_plain: None,
        };
        let mut total = 0;
        for chunk in ciphertext.chunks(16 * 1024) {
            stream.rx_raw.extend_from_slice(chunk);
            loop {
                stream.pump_decrypt().unwrap();
                if stream.plain_len == 0 {
                    break;
                }
                total += stream.plain_len;
                stream.rx_raw.advance(stream.plain_len + TAG_LEN);
                stream.plain_len = 0;
            }
        }
        total
    }

    fn udp_crypto_2017() -> &'static SsAead2017Udp {
        static CRYPTO: std::sync::OnceLock<SsAead2017Udp> = std::sync::OnceLock::new();
        CRYPTO.get_or_init(|| SsAead2017Udp::new(SsMethod::Aes128Gcm, "mock-pass"))
    }

    pub fn udp_seal_2017(payload: &[u8]) -> Vec<u8> {
        udp_crypto_2017()
            .seal("203.0.113.10", 8388, payload)
            .unwrap()
    }

    pub fn udp_open_2017(packet: &[u8]) -> usize {
        udp_crypto_2017().open(packet).unwrap().2.len()
    }

    pub fn ss2022_udp_session() -> Ss2022UdpSession {
        // 16 zero bytes, base64-encoded: benchmark-only mock PSK.
        Ss2022UdpSession::new(SsMethod::Blake3Aes128Gcm, "AAAAAAAAAAAAAAAAAAAAAA==").unwrap()
    }

    pub fn ss2022_udp_seal(session: &mut Ss2022UdpSession, payload: &[u8]) -> usize {
        session.seal("203.0.113.10", 8388, payload).unwrap().len()
    }

    pub fn ss2022_udp_xchacha_session() -> Ss2022UdpSession {
        // 32 zero bytes, base64-encoded: benchmark-only mock PSK.
        Ss2022UdpSession::new(
            SsMethod::Blake3Chacha20Poly1305,
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        )
        .unwrap()
    }

    pub struct Ss2022UdpXChaChaOpenFixture {
        cipher: Ss2022UdpCipher,
        nonce: [u8; 24],
        ciphertext: Vec<u8>,
    }

    impl Ss2022UdpXChaChaOpenFixture {
        pub fn new(payload: &[u8]) -> Self {
            let key = [0x42u8; 32];
            let nonce = [0x24u8; 24];
            let cipher = Ss2022UdpCipher::new(SsMethod::Blake3Chacha20Poly1305, &key).unwrap();
            let mut ciphertext = payload.to_vec();
            cipher.seal_appending(&nonce, &mut ciphertext, 0).unwrap();
            Self {
                cipher,
                nonce,
                ciphertext,
            }
        }

        pub fn open(&self) -> usize {
            self.cipher
                .open(&self.nonce, &self.ciphertext)
                .unwrap()
                .len()
        }
    }

    pub fn stream_cipher_apply(method: &str, encrypt: bool, data: &mut [u8]) -> usize {
        let method = SsMethod::parse(method).unwrap();
        let key = vec![0x42u8; method.key_len()];
        let iv = vec![0x24u8; cipher::stream_iv_len(method)];
        let direction = if encrypt {
            cipher::Direction::Encrypt
        } else {
            cipher::Direction::Decrypt
        };
        let mut c = cipher::StreamCipher::new(method, &key, &iv, direction).unwrap();
        c.apply_keystream(data);
        data.len()
    }
}
