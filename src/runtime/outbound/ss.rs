//! Shadowsocks AEAD (2017) + Shadowsocks 2022 TCP clients.
//!
//! - 2017: https://shadowsocks.org/guide/aead.html
//! - 2022: SIP022 / shadowsocks-specs 2022 edition

use crate::runtime::stream::AnyStream;
use anyhow::{Context, Result, bail};
use bytes::{Buf, BufMut, BytesMut};
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

const MAX_PAYLOAD: usize = 0x3FFF;
const MAX_PAYLOAD_2022: usize = 0xFFFF;
const TAG_LEN: usize = 16;
const LEN_SIZE: usize = 2;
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

/// Connect via Shadowsocks and open a tunnel to target.
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge SS schema
pub async fn dial_ss(
    server: &str,
    port: u16,
    method: SsMethod,
    password: &str,
    obfs: Option<&str>,
    obfs_host: Option<&str>,
    obfs_uri: Option<&str>,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let stream = crate::runtime::outbound::tcp_connect(server, port, opts)
        .await
        .with_context(|| format!("ss connect {server}:{port}"))?;
    let host = obfs_host.unwrap_or(server);
    let stream = crate::runtime::outbound::simple_obfs::wrap_obfs(
        AnyStream::new(stream),
        obfs,
        host,
        port,
        obfs_uri,
    )
    .await?;
    dial_ss_over(stream, method, password, target_host, target_port).await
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
    stream.write_all(&salt).await?;

    let subkey = hkdf_sha1_ss(&master, &salt, method.key_len())?;
    let mut enc = AeadCipher::new(method, &subkey)?;
    let addr = encode_addr(target_host, target_port)?;
    let first = encrypt_chunk(&mut enc, &addr, MAX_PAYLOAD)?;
    stream.write_all(&first).await?;

    Ok(AnyStream::new(SsStream {
        stream,
        enc,
        dec: SsDecryptor::Aead2017Pending {
            method,
            master,
            salt_len: method.salt_len(),
        },
        max_payload: MAX_PAYLOAD,
        rx_raw: BytesMut::new(),
        pending_payload_len: None,
        plain_len: 0,
        tx_cipher: Vec::new(),
        tx_pos: 0,
        tx_accepted: 0,
        tx_plain: None,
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
        stream.write_all(&iv).await?;
    }
    let enc = StreamCipher::new(method, &key, &iv, Direction::Encrypt)?;
    let dec = if iv_len == 0 {
        Some(StreamCipher::new(method, &key, &[], Direction::Decrypt)?)
    } else {
        None
    };
    let addr = encode_addr(target_host, target_port)?;
    let mut first = addr;
    let mut enc_guard = enc;
    enc_guard.apply_keystream(&mut first);
    stream.write_all(&first).await?;
    Ok(AnyStream::new(SsStreamLegacy {
        stream,
        method,
        enc: enc_guard,
        dec_key: key,
        dec,
        dec_iv_len: iv_len,
        rx_iv: BytesMut::with_capacity(iv_len),
        tx_cipher: Vec::new(),
        tx_pos: 0,
        tx_accepted: 0,
    }))
}

fn stream_key(method: SsMethod, password: &str) -> Result<Vec<u8>> {
    match method {
        method if method.is_stream() => Ok(evp_bytes_to_key(password.as_bytes(), method.key_len())),
        _ => bail!("stream method {method:?} key not implemented"),
    }
}

fn stream_iv_len(method: SsMethod) -> usize {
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
enum Direction {
    Encrypt,
    Decrypt,
}

/// Manual CFB mode over an AES block cipher (encryption and decryption are
/// symmetric in CFB: the keystream is E(iv), and the IV feedbacks the
/// ciphertext block).
struct CfbCipher<C> {
    cipher: C,
    iv: [u8; 16],
    buffer: [u8; 16],
    pos: usize,
}

impl<C: cipher::KeyInit> CfbCipher<C> {
    fn new(key: Vec<u8>, iv: Vec<u8>) -> Self {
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
        for byte in data {
            if self.pos == 16 {
                let mut block = cipher::Block::<C>::try_from(self.iv.as_slice())
                    .expect("AES has a 16-byte block size");
                self.cipher.encrypt_block(&mut block);
                self.buffer.copy_from_slice(&block);
                self.pos = 0;
            }
            let original = *byte;
            *byte ^= self.buffer[self.pos];
            // CFB feeds the ciphertext block back into the IV: encryption
            // produces it, decryption consumes the original cipher byte.
            self.iv[self.pos] = if encrypt { *byte } else { original };
            self.pos += 1;
        }
    }
}

enum StreamCipher {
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
    fn new(method: SsMethod, key: &[u8], iv: &[u8], direction: Direction) -> Result<Self> {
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

    fn apply_keystream(&mut self, data: &mut [u8]) {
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

fn rc4_md5_session_key(key: &[u8], iv: &[u8]) -> [u8; 16] {
    use md5::{Digest, Md5};
    let mut hasher = Md5::new();
    hasher.update(key);
    hasher.update(iv);
    hasher.finalize().into()
}

/// Legacy Shadowsocks UDP packets use a fresh IV and independent stream
/// cipher for every datagram: `IV || encrypted(target address || payload)`.
pub(crate) struct SsStreamUdp {
    method: SsMethod,
    key: Vec<u8>,
}

impl SsStreamUdp {
    pub(crate) fn new(method: SsMethod, password: &str) -> Result<Self> {
        if !method.is_stream() {
            bail!("{method:?} is not a Shadowsocks stream cipher");
        }
        Ok(Self {
            method,
            key: stream_key(method, password)?,
        })
    }

    pub(crate) fn seal(&self, host: &str, port: u16, payload: &[u8]) -> Result<Vec<u8>> {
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

    pub(crate) fn open(&self, packet: &[u8]) -> Result<(String, u16, Vec<u8>)> {
        let iv_len = stream_iv_len(self.method);
        if packet.len() < iv_len {
            bail!("Shadowsocks stream-cipher UDP packet is shorter than its IV");
        }
        let (iv, encrypted) = packet.split_at(iv_len);
        let mut plain = encrypted.to_vec();
        let mut cipher = StreamCipher::new(self.method, &self.key, iv, Direction::Decrypt)?;
        cipher.apply_keystream(&mut plain);
        let (host, port, used) = parse_addr(&plain)?;
        Ok((host, port, plain[used..].to_vec()))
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
    tx_accepted: usize,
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
        let mut encrypted = buf[..len].to_vec();
        self.enc.apply_keystream(&mut encrypted);
        self.tx_cipher = encrypted;
        self.tx_pos = 0;
        self.tx_accepted = len;
        match self.poll_fill_tx(cx) {
            Poll::Pending => Poll::Ready(Ok(self.tx_accepted)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Poll::Ready(Ok(self.tx_accepted)),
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
        tx_cipher: Vec::new(),
        tx_pos: 0,
        tx_accepted: 0,
        tx_plain: None,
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
    if let Ok(b) = b64_decode(t) {
        if b.len() == key_len {
            return Ok(b);
        }
        bail!(
            "ss2022 base64 PSK decodes to {} bytes, expected {key_len}",
            b.len()
        );
    }
    // fallback: treat as raw password of exact length
    if t.len() == key_len {
        return Ok(t.as_bytes().to_vec());
    }
    bail!("ss2022 password must be base64 PSK of {key_len} bytes");
}

/// blake3-512 hash truncated to 16 bytes; the SS2022 identity of a user key.
fn ss2022_identity_hash(user_key: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 64];
    let mut reader = blake3::Hasher::new().update(user_key).finalize_xof();
    reader.fill(&mut out);
    out[..16].try_into().unwrap()
}

/// AES-ECB-encrypted identity header appended to SS2022 multi-user requests.
fn ss2022_eih(server_key: &[u8], salt: &[u8], user_key: &[u8]) -> Result<[u8; 16]> {
    let mut material = Vec::with_capacity(server_key.len() + salt.len());
    material.extend_from_slice(server_key);
    material.extend_from_slice(salt);
    let subkey = blake3::derive_key("shadowsocks 2022 identity subkey", &material);
    let cipher = AesEcb::new(&subkey[..server_key.len()])?;
    let identity = ss2022_identity_hash(user_key);
    Ok(cipher.encrypt_block(&identity))
}

fn blake3_session_subkey(psk: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut material = Vec::with_capacity(psk.len() + salt.len());
    material.extend_from_slice(psk);
    material.extend_from_slice(salt);
    blake3::derive_key("shadowsocks 2022 session subkey", &material)
}

fn b64_decode(input: &str) -> Result<Vec<u8>> {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let s: String = input
        .chars()
        .filter(|c| *c != '=' && !c.is_whitespace())
        .collect();
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let mut n = 0u32;
        for j in 0..4 {
            let c = bytes[i + j];
            let v = T
                .iter()
                .position(|&x| x == c)
                .or({
                    if c == b'-' {
                        Some(62)
                    } else if c == b'_' {
                        Some(63)
                    } else {
                        None
                    }
                })
                .ok_or_else(|| anyhow::anyhow!("bad base64"))? as u32;
            n = (n << 6) | v;
        }
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
        i += 4;
    }
    let rem = bytes.len() - i;
    if rem == 2 {
        let mut n = 0u32;
        for j in 0..2 {
            let c = bytes[i + j];
            let v = T.iter().position(|&x| x == c).unwrap_or(0) as u32;
            n = (n << 6) | v;
        }
        n <<= 12;
        out.push((n >> 16) as u8);
    } else if rem == 3 {
        let mut n = 0u32;
        for j in 0..3 {
            let c = bytes[i + j];
            let v = T.iter().position(|&x| x == c).unwrap_or(0) as u32;
            n = (n << 6) | v;
        }
        n <<= 6;
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
    }
    Ok(out)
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
    /// Ciphertext waiting to be written to TCP.
    tx_cipher: Vec<u8>,
    /// Flushed prefix of `tx_cipher`.
    tx_pos: usize,
    /// Plaintext length accepted by a write that is still flushing ciphertext.
    tx_accepted: usize,
    /// Plaintext whose ciphertext may already be partially written.
    tx_plain: Option<Vec<u8>>,
}

enum SsDecryptor {
    Aead2017Pending {
        method: SsMethod,
        master: Vec<u8>,
        salt_len: usize,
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
            } => {
                if rx_raw.len() < *salt_len {
                    return Ok(false);
                }
                let salt = rx_raw.split_to(*salt_len);
                let subkey = hkdf_sha1_ss(master, &salt, method.key_len()).map_err(invalid_data)?;
                let cipher = AeadCipher::new(*method, &subkey).map_err(invalid_data)?;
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
            let mut len_ct = self.rx_raw[..len_frame_size].to_vec();
            self.rx_raw.advance(len_frame_size);
            let dec = self.dec.ready_mut()?;
            let n = dec.next_nonce();
            dec.open_in_place(n, &mut len_ct)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if len_ct.len() != LEN_SIZE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ss bad length plaintext",
                ));
            }
            let plen = u16::from_be_bytes([len_ct[0], len_ct[1]]) as usize;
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
        loop {
            if self.plain_len > 0 {
                let n = std::cmp::min(buf.remaining(), self.plain_len);
                buf.put_slice(&self.rx_raw[..n]);
                self.rx_raw.advance(n);
                self.plain_len -= n;
                if self.plain_len == 0 {
                    self.rx_raw.advance(TAG_LEN);
                    if !self.rx_raw.is_empty() {
                        self.pump_decrypt()?;
                    }
                }
                return Poll::Ready(Ok(()));
            }

            self.rx_raw.reserve(16 * 1024);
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
                        return Poll::Ready(Ok(()));
                    }
                    // SAFETY: poll_read initialised the first `n` bytes of the
                    // unfilled region described by `rb`.
                    unsafe { self.rx_raw.advance_mut(n) };
                    if let Err(e) = self.pump_decrypt() {
                        return Poll::Ready(Err(e));
                    }
                    // loop to serve plain or read more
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
                if self.tx_accepted != 0 {
                    self.tx_accepted = 0;
                    return Poll::Ready(crate::runtime::outbound::finish_pending_write(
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
                self.tx_accepted = buf.len();
                self.tx_plain = Some(buf.to_vec());
                Poll::Pending
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.poll_flush_tx(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.stream).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.stream).poll_shutdown(cx),
            other => other,
        }
    }
}

// --- crypto ---

#[allow(clippy::large_enum_variant)] // cipher struct sizes differ per AEAD impl
enum AeadCipher {
    Aes128(aes_gcm::Aes128Gcm, u64),
    Aes192(
        aes_gcm::AesGcm<aes::Aes192, aes_gcm::aead::consts::U12>,
        u64,
    ),
    Aes256(aes_gcm::Aes256Gcm, u64),
    ChaCha(chacha20poly1305::ChaCha20Poly1305, u64),
    XChaCha(chacha20poly1305::XChaCha20Poly1305, u64),
}

impl AeadCipher {
    fn new(method: SsMethod, key: &[u8]) -> Result<Self> {
        use aes_gcm::aead::KeyInit;
        match method {
            SsMethod::Aes128Gcm | SsMethod::Blake3Aes128Gcm => Ok(Self::Aes128(
                aes_gcm::Aes128Gcm::new_from_slice(key)
                    .map_err(|e| anyhow::anyhow!("aes-128 key: {e}"))?,
                0,
            )),
            SsMethod::Aes192Gcm => Ok(Self::Aes192(
                aes_gcm::AesGcm::<aes::Aes192, _>::new_from_slice(key)
                    .map_err(|e| anyhow::anyhow!("aes-192 key: {e}"))?,
                0,
            )),
            SsMethod::Aes256Gcm | SsMethod::Blake3Aes256Gcm => Ok(Self::Aes256(
                aes_gcm::Aes256Gcm::new_from_slice(key)
                    .map_err(|e| anyhow::anyhow!("aes-256 key: {e}"))?,
                0,
            )),
            SsMethod::Chacha20IetfPoly1305 | SsMethod::Blake3Chacha20Poly1305 => Ok(Self::ChaCha(
                chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
                    .map_err(|e| anyhow::anyhow!("chacha key: {e}"))?,
                0,
            )),
            SsMethod::XChacha20IetfPoly1305 => Ok(Self::XChaCha(
                chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
                    .map_err(|e| anyhow::anyhow!("xchacha key: {e}"))?,
                0,
            )),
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

    fn next_nonce(&mut self) -> u64 {
        match self {
            Self::Aes128(_, n)
            | Self::Aes192(_, n)
            | Self::Aes256(_, n)
            | Self::ChaCha(_, n)
            | Self::XChaCha(_, n) => {
                let cur = *n;
                *n += 1;
                cur
            }
        }
    }

    fn seal(&mut self, counter: u64, plaintext: &[u8]) -> Result<Vec<u8>> {
        use aes_gcm::aead::Aead;
        let nonce = aes_gcm::Nonce::<aes_gcm::aead::consts::U12>::from(nonce_bytes(counter));
        let xnonce = chacha20poly1305::XNonce::from(xnonce_bytes(counter));
        match self {
            Self::Aes128(c, _) => c
                .encrypt(&nonce, plaintext)
                .map_err(|_| anyhow::anyhow!("encrypt failed")),
            Self::Aes192(c, _) => c
                .encrypt(&nonce, plaintext)
                .map_err(|_| anyhow::anyhow!("encrypt failed")),
            Self::Aes256(c, _) => c
                .encrypt(&nonce, plaintext)
                .map_err(|_| anyhow::anyhow!("encrypt failed")),
            Self::ChaCha(c, _) => c
                .encrypt(&nonce, plaintext)
                .map_err(|_| anyhow::anyhow!("encrypt failed")),
            Self::XChaCha(c, _) => c
                .encrypt(&xnonce, plaintext)
                .map_err(|_| anyhow::anyhow!("encrypt failed")),
        }
    }

    fn open(&mut self, counter: u64, ciphertext: &[u8]) -> Result<Vec<u8>> {
        use aes_gcm::aead::Aead;
        let nonce = aes_gcm::Nonce::<aes_gcm::aead::consts::U12>::from(nonce_bytes(counter));
        let xnonce = chacha20poly1305::XNonce::from(xnonce_bytes(counter));
        match self {
            Self::Aes128(c, _) => c
                .decrypt(&nonce, ciphertext)
                .map_err(|_| anyhow::anyhow!("decrypt failed")),
            Self::Aes192(c, _) => c
                .decrypt(&nonce, ciphertext)
                .map_err(|_| anyhow::anyhow!("decrypt failed")),
            Self::Aes256(c, _) => c
                .decrypt(&nonce, ciphertext)
                .map_err(|_| anyhow::anyhow!("decrypt failed")),
            Self::ChaCha(c, _) => c
                .decrypt(&nonce, ciphertext)
                .map_err(|_| anyhow::anyhow!("decrypt failed")),
            Self::XChaCha(c, _) => c
                .decrypt(&xnonce, ciphertext)
                .map_err(|_| anyhow::anyhow!("decrypt failed")),
        }
    }

    /// Decrypts `frame` (ciphertext || tag) in place and returns the
    /// plaintext prefix.
    fn open_in_place(&mut self, counter: u64, frame: &mut Vec<u8>) -> Result<()> {
        use aes_gcm::aead::AeadInOut;
        let nonce = aes_gcm::Nonce::<aes_gcm::aead::consts::U12>::from(nonce_bytes(counter));
        let xnonce = chacha20poly1305::XNonce::from(xnonce_bytes(counter));
        let result = match self {
            Self::Aes128(c, _) => c.decrypt_in_place(&nonce, b"", frame),
            Self::Aes192(c, _) => c.decrypt_in_place(&nonce, b"", frame),
            Self::Aes256(c, _) => c.decrypt_in_place(&nonce, b"", frame),
            Self::ChaCha(c, _) => c.decrypt_in_place(&nonce, b"", frame),
            Self::XChaCha(c, _) => c.decrypt_in_place(&xnonce, b"", frame),
        };
        result.map_err(|_| anyhow::anyhow!("decrypt failed"))
    }

    /// Decrypts `body` in place against a detached trailing `tag`, so a
    /// frame can be decrypted directly inside the caller's receive buffer.
    fn open_detached(&mut self, counter: u64, body: &mut [u8], tag: &[u8]) -> Result<()> {
        use aes_gcm::aead::AeadInOut;
        let nonce = aes_gcm::Nonce::<aes_gcm::aead::consts::U12>::from(nonce_bytes(counter));
        let xnonce = chacha20poly1305::XNonce::from(xnonce_bytes(counter));
        let tag: &aes_gcm::Tag = tag
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid authentication tag length"))?;
        let result = match self {
            Self::Aes128(c, _) => c.decrypt_inout_detached(&nonce, b"", body.into(), tag),
            Self::Aes192(c, _) => c.decrypt_inout_detached(&nonce, b"", body.into(), tag),
            Self::Aes256(c, _) => c.decrypt_inout_detached(&nonce, b"", body.into(), tag),
            Self::ChaCha(c, _) => c.decrypt_inout_detached(&nonce, b"", body.into(), tag),
            Self::XChaCha(c, _) => c.decrypt_inout_detached(&xnonce, b"", body.into(), tag),
        };
        result.map_err(|_| anyhow::anyhow!("decrypt failed"))
    }

    /// Encrypts `buffer` in place, appending the authentication tag, so a
    /// frame can be built in one growable buffer without extra copies.
    fn seal_in_place_buf(&mut self, counter: u64, buffer: &mut Vec<u8>) -> Result<()> {
        use aes_gcm::aead::AeadInOut;
        let nonce = aes_gcm::Nonce::<aes_gcm::aead::consts::U12>::from(nonce_bytes(counter));
        let xnonce = chacha20poly1305::XNonce::from(xnonce_bytes(counter));
        let result = match self {
            Self::Aes128(c, _) => c.encrypt_in_place(&nonce, b"", buffer),
            Self::Aes192(c, _) => c.encrypt_in_place(&nonce, b"", buffer),
            Self::Aes256(c, _) => c.encrypt_in_place(&nonce, b"", buffer),
            Self::ChaCha(c, _) => c.encrypt_in_place(&nonce, b"", buffer),
            Self::XChaCha(c, _) => c.encrypt_in_place(&xnonce, b"", buffer),
        };
        result.map_err(|_| anyhow::anyhow!("encrypt failed"))
    }
}

/// 24-byte XChaCha20-Poly1305 nonce: `[8-byte LE counter][16 zero bytes]`,
/// matching the AEAD 2017 nonce scheme extended for XChaCha
/// (same first 12 bytes as chacha20-ietf-poly1305).
fn xnonce_bytes(counter: u64) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..8].copy_from_slice(&counter.to_le_bytes());
    n
}

fn nonce_bytes(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&counter.to_le_bytes());
    n
}

fn encrypt_chunk(enc: &mut AeadCipher, payload: &[u8], max_payload: usize) -> Result<Vec<u8>> {
    if payload.len() > max_payload {
        bail!("ss payload too large");
    }
    let len_be = (payload.len() as u16).to_be_bytes();
    let n0 = enc.next_nonce();
    let enc_len = enc.seal(n0, &len_be)?;
    let n1 = enc.next_nonce();
    let enc_payload = enc.seal(n1, payload)?;
    let mut out = Vec::with_capacity(enc_len.len() + enc_payload.len());
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&enc_payload);
    Ok(out)
}

/// Appends one encrypted chunk (length frame + payload frame) to `out`.
/// Each frame is sealed in place in its own buffer, avoiding the extra
/// concatenation buffer the two-`seal` path needed.
fn encrypt_chunk_into(enc: &mut AeadCipher, payload: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let mut len_frame = Vec::with_capacity(LEN_SIZE + TAG_LEN);
    len_frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    let n0 = enc.next_nonce();
    enc.seal_in_place_buf(n0, &mut len_frame)?;
    out.extend_from_slice(&len_frame);

    let mut payload_frame = Vec::with_capacity(payload.len() + TAG_LEN);
    payload_frame.extend_from_slice(payload);
    let n1 = enc.next_nonce();
    enc.seal_in_place_buf(n1, &mut payload_frame)?;
    out.extend_from_slice(&payload_frame);
    Ok(())
}

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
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

fn hkdf_sha1_ss(ikm: &[u8], salt: &[u8], out_len: usize) -> Result<Vec<u8>> {
    use hkdf::Hkdf;
    use sha1::Sha1;
    let hk = Hkdf::<Sha1>::new(Some(salt), ikm);
    let mut okm = vec![0u8; out_len];
    hk.expand(b"ss-subkey", &mut okm)
        .map_err(|_| anyhow::anyhow!("hkdf expand failed"))?;
    Ok(okm)
}

pub(crate) fn encode_addr(host: &str, port: u16) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else {
        let hb = host.as_bytes();
        if hb.len() > 255 {
            bail!("hostname too long");
        }
        out.push(0x03);
        out.push(hb.len() as u8);
        out.extend_from_slice(hb);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

pub(crate) fn parse_addr(buf: &[u8]) -> Result<(String, u16, usize)> {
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

#[derive(Default)]
struct Ss2022UdpReplayWindow {
    highest_packet_id: Option<u64>,
    seen: u64,
}

impl Ss2022UdpReplayWindow {
    fn accept(&mut self, packet_id: u64) -> bool {
        let Some(highest) = self.highest_packet_id else {
            self.highest_packet_id = Some(packet_id);
            self.seen = 1;
            return true;
        };
        if packet_id > highest {
            let shift = packet_id - highest;
            self.seen = if shift >= u64::BITS as u64 {
                1
            } else {
                (self.seen << shift) | 1
            };
            self.highest_packet_id = Some(packet_id);
            return true;
        }

        let distance = highest - packet_id;
        if distance >= u64::BITS as u64 {
            return false;
        }
        let bit = 1u64 << distance;
        if self.seen & bit != 0 {
            return false;
        }
        self.seen |= bit;
        true
    }
}

struct Ss2022UdpServerSession {
    session_id: [u8; 8],
    replay: Ss2022UdpReplayWindow,
    last_seen: Instant,
}

/// Client-side SS2022 UDP session (one session_id, incrementing packet_id).
pub struct Ss2022UdpSession {
    method: SsMethod,
    psk: Vec<u8>,
    /// Optional user identity key (multi-user `serverKey:userKey`).
    user_key: Option<Vec<u8>>,
    session_id: [u8; 8],
    packet_id: u64,
    /// Request separator and identity cipher keyed with the first identity
    /// PSK, reused for every packet.
    request_sep_cipher: AesEcb,
    /// Response separator cipher keyed with the terminal user/session PSK.
    response_sep_cipher: AesEcb,
    /// Outbound AEAD keyed with this client's session subkey, reused for
    /// every packet.
    seal_cipher: Ss2022UdpCipher,
    /// Inbound AEAD keyed with the server's session subkey, re-keyed only
    /// when the server's session_id changes (e.g. server restart).
    open_cipher: Option<Ss2022UdpCipher>,
    open_server_sid: [u8; 8],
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
        let psk = keys
            .user
            .as_ref()
            .cloned()
            .unwrap_or_else(|| identity_psk.clone());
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
            user_key: keys.user,
            session_id,
            packet_id: 0,
            request_sep_cipher,
            response_sep_cipher,
            seal_cipher,
            open_cipher: None,
            open_server_sid: [0u8; 8],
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
        let eih = if let Some(user_key) = &self.user_key {
            let identity = ss2022_identity_hash(user_key);
            let mut block = sep;
            for (a, b) in block.iter_mut().zip(identity.iter()) {
                *a ^= b;
            }
            Some(self.request_sep_cipher.encrypt_block(&block))
        } else {
            None
        };

        let mut body = Vec::with_capacity(32 + payload.len());
        body.push(0u8); // client
        body.extend_from_slice(&ts.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes()); // no padding
        body.extend_from_slice(&encode_addr(host, port)?);
        body.extend_from_slice(payload);

        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&sep[4..16]);
        let ct = self.seal_cipher.seal(&nonce, &body)?;
        self.packet_id = self.packet_id.wrapping_add(1);

        let mut out = Vec::with_capacity(16 + eih.map(|_| 16).unwrap_or(0) + ct.len());
        out.extend_from_slice(&enc_sep);
        if let Some(eih) = eih {
            out.extend_from_slice(&eih);
        }
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn open_aes(&mut self, packet: &[u8]) -> Result<(String, u16, Vec<u8>)> {
        if packet.len() < 16 + TAG_LEN {
            bail!("ss2022 udp short");
        }
        let mut enc_sep = [0u8; 16];
        enc_sep.copy_from_slice(&packet[..16]);
        let sep = self.response_sep_cipher.decrypt_block(&enc_sep);
        let server_sid: [u8; 8] = sep[..8].try_into().unwrap();
        let packet_id = u64::from_be_bytes(sep[8..].try_into().unwrap());
        if self.open_cipher.is_none() || server_sid != self.open_server_sid {
            const UNKNOWN_SERVER_SID_ATTEMPTS_PER_SECOND: u8 = 8;
            let now = std::time::Instant::now();
            if now.duration_since(self.unknown_server_sid_window_started) >= Duration::from_secs(1)
            {
                self.unknown_server_sid_window_started = now;
                self.unknown_server_sid_attempts = 0;
            }
            if self.unknown_server_sid_attempts >= UNKNOWN_SERVER_SID_ATTEMPTS_PER_SECOND {
                bail!("ss2022 udp unknown server session rate limited");
            }
            self.unknown_server_sid_attempts += 1;

            let subkey = blake3_session_subkey(&self.psk, &server_sid);
            let candidate = Ss2022UdpCipher::new(self.method, &subkey)?;
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&sep[4..16]);
            let body = candidate.open(&nonce, &packet[16..])?;
            let opened = self.open_response_body(server_sid, packet_id, &body)?;

            self.open_cipher = Some(candidate);
            self.open_server_sid = server_sid;
            self.unknown_server_sid_window_started = now;
            self.unknown_server_sid_attempts = 0;
            return Ok(opened);
        }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&sep[4..16]);
        let body = self
            .open_cipher
            .as_mut()
            .expect("authenticated server session has a response cipher")
            .open(&nonce, &packet[16..])?;
        self.open_response_body(server_sid, packet_id, &body)
    }

    fn seal_chacha(&mut self, host: &str, port: u16, payload: &[u8], ts: u64) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 24];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut nonce);

        let mut body = Vec::with_capacity(48 + payload.len());
        body.extend_from_slice(&self.session_id);
        body.extend_from_slice(&self.packet_id.to_be_bytes());
        body.push(0u8);
        body.extend_from_slice(&ts.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&encode_addr(host, port)?);
        body.extend_from_slice(payload);

        let ct = self.seal_cipher.seal(&nonce, &body)?;
        self.packet_id = self.packet_id.wrapping_add(1);

        let mut out = Vec::with_capacity(24 + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn open_chacha(&mut self, packet: &[u8]) -> Result<(String, u16, Vec<u8>)> {
        if packet.len() < 24 + TAG_LEN {
            bail!("ss2022 xchacha short");
        }
        if self.open_cipher.is_none() {
            self.open_cipher = Some(Ss2022UdpCipher::new(self.method, &self.psk)?);
        }
        let body = self
            .open_cipher
            .as_mut()
            .unwrap()
            .open(&packet[..24], &packet[24..])?;
        // server: sid(8) pid(8) type ts client_sid(8) pad_len pad addr payload
        if body.len() < 8 + 8 + 1 + 8 + 8 + 2 {
            bail!("ss2022 xchacha body short");
        }
        let server_sid = body[..8].try_into().unwrap();
        let packet_id = u64::from_be_bytes(body[8..16].try_into().unwrap());
        self.open_response_body(server_sid, packet_id, &body[16..])
    }

    fn open_response_body(
        &mut self,
        server_sid: [u8; 8],
        packet_id: u64,
        body: &[u8],
    ) -> Result<(String, u16, Vec<u8>)> {
        // type(1) ts(8) client_session_id(8) pad_len(2) pad addr payload
        if body.len() < 1 + 8 + 8 + 2 {
            bail!("ss2022 udp body short");
        }
        if body[0] != 1 {
            bail!("ss2022 udp unexpected type {}", body[0]);
        }
        let timestamp = u64::from_be_bytes(body[1..9].try_into().unwrap());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        if now.abs_diff(timestamp) > SS2022_UDP_TIMESTAMP_TOLERANCE_SECS {
            bail!("ss2022 udp timestamp outside tolerance");
        }
        if body[9..17] != self.session_id {
            bail!("ss2022 udp client session mismatch");
        }

        let mut off = 1 + 8 + 8;
        let pad_len = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
        off += 2;
        if body.len() < off + pad_len {
            bail!("ss2022 udp pad truncated");
        }
        off += pad_len;
        let (host, port, n) = parse_addr(&body[off..])?;
        off += n;
        self.accept_server_packet(server_sid, packet_id)?;
        Ok((host, port, body[off..].to_vec()))
    }

    fn accept_server_packet(&mut self, session_id: [u8; 8], packet_id: u64) -> Result<()> {
        let now = Instant::now();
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
            session.last_seen = now;
            return Ok(());
        }
        if self.server_sessions.len() >= SS2022_UDP_SERVER_SESSION_CAPACITY {
            bail!("ss2022 udp server session limit exceeded");
        }
        let mut replay = Ss2022UdpReplayWindow::default();
        debug_assert!(replay.accept(packet_id));
        self.server_sessions.push(Ss2022UdpServerSession {
            session_id,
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
    Aes128(Box<aes_gcm::Aes128Gcm>),
    Aes256(Box<aes_gcm::Aes256Gcm>),
    XChaCha(Box<chacha20poly1305::XChaCha20Poly1305>),
}

impl Ss2022UdpCipher {
    fn new(method: SsMethod, key: &[u8]) -> Result<Self> {
        use aes_gcm::aead::KeyInit;
        match method {
            SsMethod::Blake3Aes128Gcm => Ok(Self::Aes128(Box::new(
                aes_gcm::Aes128Gcm::new_from_slice(&key[..16])
                    .map_err(|e| anyhow::anyhow!("{e}"))?,
            ))),
            SsMethod::Blake3Aes256Gcm => Ok(Self::Aes256(Box::new(
                aes_gcm::Aes256Gcm::new_from_slice(&key[..32])
                    .map_err(|e| anyhow::anyhow!("{e}"))?,
            ))),
            SsMethod::Blake3Chacha20Poly1305 => Ok(Self::XChaCha(Box::new(
                chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
                    .map_err(|e| anyhow::anyhow!("{e}"))?,
            ))),
            _ => bail!("ss2022 udp cipher method"),
        }
    }

    fn seal(&self, nonce: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
        use aes_gcm::aead::Aead;
        match self {
            Self::Aes128(c) => c
                .encrypt(
                    nonce
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("invalid AES-GCM nonce length"))?,
                    plain,
                )
                .map_err(|_| anyhow::anyhow!("ss2022 seal")),
            Self::Aes256(c) => c
                .encrypt(
                    nonce
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("invalid AES-GCM nonce length"))?,
                    plain,
                )
                .map_err(|_| anyhow::anyhow!("ss2022 seal")),
            Self::XChaCha(c) => c
                .encrypt(
                    nonce
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("invalid XChaCha20 nonce length"))?,
                    plain,
                )
                .map_err(|_| anyhow::anyhow!("ss2022 seal")),
        }
    }

    fn open(&self, nonce: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
        use aes_gcm::aead::Aead;
        match self {
            Self::Aes128(c) => c
                .decrypt(
                    nonce
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("invalid AES-GCM nonce length"))?,
                    ct,
                )
                .map_err(|_| anyhow::anyhow!("ss2022 open")),
            Self::Aes256(c) => c
                .decrypt(
                    nonce
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("invalid AES-GCM nonce length"))?,
                    ct,
                )
                .map_err(|_| anyhow::anyhow!("ss2022 open")),
            Self::XChaCha(c) => c
                .decrypt(
                    nonce
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("invalid XChaCha20 nonce length"))?,
                    ct,
                )
                .map_err(|_| anyhow::anyhow!("ss2022 open")),
        }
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

    /// AEAD-2017 UDP: salt || AEAD(addr||payload) with zero nonce.
    pub fn seal(&self, host: &str, port: u16, payload: &[u8]) -> Result<Vec<u8>> {
        use aes_gcm::aead::{Aead, KeyInit};
        let key_len = self.method.key_len();
        let salt_len = self.method.salt_len();
        let mut salt = vec![0u8; salt_len];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut salt);
        let subkey = hkdf_sha1_ss(&self.master, &salt, key_len)?;
        let mut plain = encode_addr(host, port)?;
        plain.extend_from_slice(payload);
        let nonce = aes_gcm::Nonce::<aes_gcm::aead::consts::U12>::from([0u8; 12]);
        let xnonce = chacha20poly1305::XNonce::from([0u8; 24]);
        let ct = match self.method {
            SsMethod::Aes128Gcm => {
                let c = aes_gcm::Aes128Gcm::new_from_slice(&subkey)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                c.encrypt(&nonce, plain.as_slice())
                    .map_err(|_| anyhow::anyhow!("ss udp seal"))?
            }
            SsMethod::Aes192Gcm => {
                let c = aes_gcm::AesGcm::<aes::Aes192, aes_gcm::aead::consts::U12>::new_from_slice(
                    &subkey,
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
                c.encrypt(&nonce, plain.as_slice())
                    .map_err(|_| anyhow::anyhow!("ss udp seal"))?
            }
            SsMethod::Aes256Gcm => {
                let c = aes_gcm::Aes256Gcm::new_from_slice(&subkey)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                c.encrypt(&nonce, plain.as_slice())
                    .map_err(|_| anyhow::anyhow!("ss udp seal"))?
            }
            SsMethod::Chacha20IetfPoly1305 => {
                let c = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&subkey)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                c.encrypt(&nonce, plain.as_slice())
                    .map_err(|_| anyhow::anyhow!("ss udp seal"))?
            }
            SsMethod::XChacha20IetfPoly1305 => {
                let c = chacha20poly1305::XChaCha20Poly1305::new_from_slice(&subkey)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                c.encrypt(&xnonce, plain.as_slice())
                    .map_err(|_| anyhow::anyhow!("ss udp seal"))?
            }
            _ => bail!("ss aead2017 method"),
        };
        let mut packet = salt;
        packet.extend_from_slice(&ct);
        Ok(packet)
    }

    pub fn open(&self, packet: &[u8]) -> Result<(String, u16, Vec<u8>)> {
        use aes_gcm::aead::{Aead, KeyInit};
        let key_len = self.method.key_len();
        let salt_len = self.method.salt_len();
        if packet.len() < salt_len + TAG_LEN {
            bail!("ss udp short");
        }
        let salt = &packet[..salt_len];
        let ct = &packet[salt_len..];
        let subkey = hkdf_sha1_ss(&self.master, salt, key_len)?;
        let nonce = aes_gcm::Nonce::<aes_gcm::aead::consts::U12>::from([0u8; 12]);
        let xnonce = chacha20poly1305::XNonce::from([0u8; 24]);
        let plain = match self.method {
            SsMethod::Aes128Gcm => {
                let c = aes_gcm::Aes128Gcm::new_from_slice(&subkey)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                c.decrypt(&nonce, ct)
                    .map_err(|_| anyhow::anyhow!("ss udp open"))?
            }
            SsMethod::Aes192Gcm => {
                let c = aes_gcm::AesGcm::<aes::Aes192, aes_gcm::aead::consts::U12>::new_from_slice(
                    &subkey,
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
                c.decrypt(&nonce, ct)
                    .map_err(|_| anyhow::anyhow!("ss udp open"))?
            }
            SsMethod::Aes256Gcm => {
                let c = aes_gcm::Aes256Gcm::new_from_slice(&subkey)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                c.decrypt(&nonce, ct)
                    .map_err(|_| anyhow::anyhow!("ss udp open"))?
            }
            SsMethod::Chacha20IetfPoly1305 => {
                let c = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&subkey)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                c.decrypt(&nonce, ct)
                    .map_err(|_| anyhow::anyhow!("ss udp open"))?
            }
            SsMethod::XChacha20IetfPoly1305 => {
                let c = chacha20poly1305::XChaCha20Poly1305::new_from_slice(&subkey)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                c.decrypt(&xnonce, ct)
                    .map_err(|_| anyhow::anyhow!("ss udp open"))?
            }
            _ => bail!("ss aead2017 method"),
        };
        let (host, port, n) = parse_addr(&plain)?;
        Ok((host, port, plain[n..].to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    const LEGACY_STREAM_METHODS: [SsMethod; 11] = [
        SsMethod::Rc4,
        SsMethod::Rc4Md5,
        SsMethod::Aes128Cfb,
        SsMethod::Aes192Cfb,
        SsMethod::Aes256Cfb,
        SsMethod::Aes128Ctr,
        SsMethod::Aes192Ctr,
        SsMethod::Aes256Ctr,
        SsMethod::Salsa20,
        SsMethod::Chacha20,
        SsMethod::Chacha20Ietf,
    ];

    #[test]
    fn method_parse() {
        assert_eq!(
            SsMethod::parse("chacha20-ietf-poly1305").unwrap(),
            SsMethod::Chacha20IetfPoly1305
        );
        assert_eq!(SsMethod::parse("rc4").unwrap(), SsMethod::Rc4);
        assert_eq!(SsMethod::parse("rc4-md5").unwrap(), SsMethod::Rc4Md5);
        assert_eq!(SsMethod::parse("none").unwrap(), SsMethod::None);
        assert_eq!(SsMethod::None.key_len(), 0);
        assert_eq!(SsMethod::None.salt_len(), 0);
    }

    #[test]
    fn all_surge_legacy_methods_are_classified_as_stream_ciphers() {
        for method in LEGACY_STREAM_METHODS {
            assert!(method.is_stream(), "{method:?}");
            assert!(stream_iv_len(method) <= 16, "{method:?}");
            assert_eq!(
                stream_key(method, "mock-secret").unwrap().len(),
                method.key_len(),
                "{method:?}"
            );
        }
    }

    #[test]
    fn legacy_stream_udp_roundtrips_every_supported_method() {
        for method in LEGACY_STREAM_METHODS {
            let crypto = SsStreamUdp::new(method, "mock-secret").unwrap();
            let packet = crypto
                .seal("origin.example.test", 5353, b"legacy-udp")
                .unwrap();
            let (host, port, payload) = crypto.open(&packet).unwrap();
            assert_eq!(host, "origin.example.test", "{method:?}");
            assert_eq!(port, 5353, "{method:?}");
            assert_eq!(payload, b"legacy-udp", "{method:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn legacy_stream_tcp_is_continuous_and_reads_fragmented_response_iv() {
        for method in LEGACY_STREAM_METHODS {
            let (client, mut server) = tokio::io::duplex(4096);
            let client_task = tokio::spawn(async move {
                dial_ss_over(
                    AnyStream::new(client),
                    method,
                    "mock-secret",
                    "origin.example.test",
                    443,
                )
                .await
                .unwrap()
            });

            let key = stream_key(method, "mock-secret").unwrap();
            let iv_len = stream_iv_len(method);
            let mut request_iv = vec![0u8; iv_len];
            server.read_exact(&mut request_iv).await.unwrap();
            let expected_address = encode_addr("origin.example.test", 443).unwrap();
            let mut encrypted_address = vec![0u8; expected_address.len()];
            server.read_exact(&mut encrypted_address).await.unwrap();
            let mut request_cipher =
                StreamCipher::new(method, &key, &request_iv, Direction::Decrypt).unwrap();
            request_cipher.apply_keystream(&mut encrypted_address);
            assert_eq!(encrypted_address, expected_address, "{method:?}");

            let mut tunnel = client_task.await.unwrap();
            tunnel.write_all(b"PING").await.unwrap();
            tunnel.flush().await.unwrap();
            let mut encrypted_ping = [0u8; 4];
            server.read_exact(&mut encrypted_ping).await.unwrap();
            request_cipher.apply_keystream(&mut encrypted_ping);
            assert_eq!(&encrypted_ping, b"PING", "{method:?}");

            let response_iv = vec![0x5a; iv_len];
            let mut encrypted_pong = b"PONG".to_vec();
            StreamCipher::new(method, &key, &response_iv, Direction::Encrypt)
                .unwrap()
                .apply_keystream(&mut encrypted_pong);
            for byte in response_iv.into_iter().chain(encrypted_pong) {
                server.write_all(&[byte]).await.unwrap();
                tokio::task::yield_now().await;
            }
            let mut pong = [0u8; 4];
            tunnel.read_exact(&mut pong).await.unwrap();
            assert_eq!(&pong, b"PONG", "{method:?}");
        }
    }

    #[tokio::test]
    async fn none_method_relays_plaintext() {
        // Client and server halves share one duplex; the none handshake writes
        // the address in plaintext and both directions flow unencrypted.
        let (client, server) = tokio::io::duplex(4096);
        let client_task = tokio::spawn(async move {
            dial_ss_over(
                AnyStream::new(client),
                SsMethod::None,
                "",
                "origin.test",
                443,
            )
            .await
        });
        let mut server_half = AnyStream::new(server);
        let mut addr = Vec::new();
        server_half.read_buf(&mut addr).await.unwrap();
        let (host, port, used) = parse_addr(&addr).unwrap();
        assert_eq!(host, "origin.test");
        assert_eq!(port, 443);
        assert_eq!(used, addr.len());
        let stream = client_task.await.unwrap().unwrap();
        drop(stream);
    }

    #[test]
    fn stream_cipher_roundtrip() {
        for method in [SsMethod::Rc4, SsMethod::Rc4Md5] {
            let key = stream_key(method, "password").unwrap();
            let iv = vec![1u8; stream_iv_len(method)];
            let mut enc = StreamCipher::new(method, &key, &iv, Direction::Encrypt).unwrap();
            let mut dec = StreamCipher::new(method, &key, &iv, Direction::Decrypt).unwrap();
            let plaintext = b"the quick brown fox jumps over the lazy dog";
            let mut ciphertext = plaintext.to_vec();
            enc.apply_keystream(&mut ciphertext);
            assert_ne!(ciphertext, plaintext, "rc4 must change the bytes");
            let mut round = ciphertext.clone();
            dec.apply_keystream(&mut round);
            assert_eq!(round, plaintext);
        }
    }

    #[test]
    fn cfb192_cipher_roundtrip() {
        let key = evp_bytes_to_key(b"password", 24);
        let iv = vec![9u8; 16];
        let mut enc =
            StreamCipher::new(SsMethod::Aes192Cfb, &key, &iv, Direction::Encrypt).unwrap();
        let mut dec =
            StreamCipher::new(SsMethod::Aes192Cfb, &key, &iv, Direction::Decrypt).unwrap();
        let plaintext = b"cfb192 roundtrip payload";
        let mut ciphertext = plaintext.to_vec();
        enc.apply_keystream(&mut ciphertext);
        assert_ne!(ciphertext, plaintext);
        let mut round = ciphertext.clone();
        dec.apply_keystream(&mut round);
        assert_eq!(round, plaintext);
    }

    #[test]
    fn ctr192_cipher_roundtrip() {
        let key = evp_bytes_to_key(b"password", 24);
        let iv = vec![6u8; 16];
        let mut enc =
            StreamCipher::new(SsMethod::Aes192Ctr, &key, &iv, Direction::Encrypt).unwrap();
        let mut dec =
            StreamCipher::new(SsMethod::Aes192Ctr, &key, &iv, Direction::Decrypt).unwrap();
        let plaintext = b"ctr192 roundtrip payload";
        let mut ciphertext = plaintext.to_vec();
        enc.apply_keystream(&mut ciphertext);
        assert_ne!(ciphertext, plaintext);
        let mut round = ciphertext.clone();
        dec.apply_keystream(&mut round);
        assert_eq!(round, plaintext);
    }

    #[test]
    fn chacha20_ietf_cipher_roundtrip() {
        let key = evp_bytes_to_key(b"password", 32);
        let iv = vec![7u8; 12];
        let mut enc =
            StreamCipher::new(SsMethod::Chacha20Ietf, &key, &iv, Direction::Encrypt).unwrap();
        let mut dec =
            StreamCipher::new(SsMethod::Chacha20Ietf, &key, &iv, Direction::Decrypt).unwrap();
        let plaintext = b"chacha20-ietf roundtrip payload";
        let mut ciphertext = plaintext.to_vec();
        enc.apply_keystream(&mut ciphertext);
        assert_ne!(ciphertext, plaintext);
        let mut round = ciphertext.clone();
        dec.apply_keystream(&mut round);
        assert_eq!(round, plaintext);
    }

    #[test]
    fn chacha20_cipher_roundtrip() {
        let key = evp_bytes_to_key(b"password", 32);
        let iv = vec![4u8; 8];
        let mut enc = StreamCipher::new(SsMethod::Chacha20, &key, &iv, Direction::Encrypt).unwrap();
        let mut dec = StreamCipher::new(SsMethod::Chacha20, &key, &iv, Direction::Decrypt).unwrap();
        let plaintext = b"chacha20 roundtrip payload";
        let mut ciphertext = plaintext.to_vec();
        enc.apply_keystream(&mut ciphertext);
        assert_ne!(ciphertext, plaintext);
        let mut round = ciphertext.clone();
        dec.apply_keystream(&mut round);
        assert_eq!(round, plaintext);
    }

    #[test]
    fn salsa20_cipher_roundtrip() {
        let key = evp_bytes_to_key(b"password", 32);
        let iv = vec![2u8; 8];
        let mut enc = StreamCipher::new(SsMethod::Salsa20, &key, &iv, Direction::Encrypt).unwrap();
        let mut dec = StreamCipher::new(SsMethod::Salsa20, &key, &iv, Direction::Decrypt).unwrap();
        let plaintext = b"salsa20 roundtrip payload";
        let mut ciphertext = plaintext.to_vec();
        enc.apply_keystream(&mut ciphertext);
        assert_ne!(ciphertext, plaintext);
        let mut round = ciphertext.clone();
        dec.apply_keystream(&mut round);
        assert_eq!(round, plaintext);
    }

    #[test]
    fn ctr256_cipher_roundtrip() {
        let key = evp_bytes_to_key(b"password", 32);
        let iv = vec![8u8; 16];
        let mut enc =
            StreamCipher::new(SsMethod::Aes256Ctr, &key, &iv, Direction::Encrypt).unwrap();
        let mut dec =
            StreamCipher::new(SsMethod::Aes256Ctr, &key, &iv, Direction::Decrypt).unwrap();
        let plaintext = b"ctr256 roundtrip payload";
        let mut ciphertext = plaintext.to_vec();
        enc.apply_keystream(&mut ciphertext);
        assert_ne!(ciphertext, plaintext);
        let mut round = ciphertext.clone();
        dec.apply_keystream(&mut round);
        assert_eq!(round, plaintext);
    }

    #[test]
    fn cfb256_cipher_roundtrip() {
        let key = evp_bytes_to_key(b"password", 32);
        let iv = vec![5u8; 16];
        let mut enc =
            StreamCipher::new(SsMethod::Aes256Cfb, &key, &iv, Direction::Encrypt).unwrap();
        let mut dec =
            StreamCipher::new(SsMethod::Aes256Cfb, &key, &iv, Direction::Decrypt).unwrap();
        let plaintext = b"cfb256 roundtrip payload";
        let mut ciphertext = plaintext.to_vec();
        enc.apply_keystream(&mut ciphertext);
        assert_ne!(ciphertext, plaintext);
        let mut round = ciphertext.clone();
        dec.apply_keystream(&mut round);
        assert_eq!(round, plaintext);
    }

    #[test]
    fn ctr_cipher_roundtrip() {
        let key = evp_bytes_to_key(b"password", 16);
        let iv = vec![3u8; 16];
        let mut enc =
            StreamCipher::new(SsMethod::Aes128Ctr, &key, &iv, Direction::Encrypt).unwrap();
        let mut dec =
            StreamCipher::new(SsMethod::Aes128Ctr, &key, &iv, Direction::Decrypt).unwrap();
        let plaintext = b"ctr mode roundtrip test payload";
        let mut ciphertext = plaintext.to_vec();
        enc.apply_keystream(&mut ciphertext);
        assert_ne!(ciphertext, plaintext);
        let mut round = ciphertext.clone();
        dec.apply_keystream(&mut round);
        assert_eq!(round, plaintext);
    }

    #[test]
    fn cfb_cipher_roundtrip() {
        let key = evp_bytes_to_key(b"password", 16);
        let iv = vec![7u8; 16];
        let mut enc =
            StreamCipher::new(SsMethod::Aes128Cfb, &key, &iv, Direction::Encrypt).unwrap();
        let mut dec =
            StreamCipher::new(SsMethod::Aes128Cfb, &key, &iv, Direction::Decrypt).unwrap();
        let plaintext = b"cfb mode roundtrip test payload";
        let mut ciphertext = plaintext.to_vec();
        enc.apply_keystream(&mut ciphertext);
        assert_ne!(ciphertext, plaintext);
        let mut round = ciphertext.clone();
        dec.apply_keystream(&mut round);
        assert_eq!(round, plaintext);
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let method = SsMethod::Chacha20IetfPoly1305;
        let key = vec![7u8; 32];
        let mut enc = AeadCipher::new(method, &key).unwrap();
        let mut dec = AeadCipher::new(method, &key).unwrap();
        let plain = b"hello shadowsocks";
        let ct = encrypt_chunk(&mut enc, plain, MAX_PAYLOAD).unwrap();

        let len_frame = LEN_SIZE + TAG_LEN;
        let n0 = dec.next_nonce();
        let len_pt = dec.open(n0, &ct[..len_frame]).unwrap();
        let plen = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
        let body = &ct[len_frame..len_frame + plen + TAG_LEN];
        let n1 = dec.next_nonce();
        let out = dec.open(n1, body).unwrap();
        assert_eq!(out, plain);
    }

    #[test]
    fn aead2017_response_uses_server_salt() {
        let method = SsMethod::Aes128Gcm;
        let password = "interop-password";
        let master = evp_bytes_to_key(password.as_bytes(), method.key_len());
        let response_salt = vec![0x5au8; method.salt_len()];
        let response_key = hkdf_sha1_ss(&master, &response_salt, method.key_len()).unwrap();
        let mut response_cipher = AeadCipher::new(method, &response_key).unwrap();
        let response =
            encrypt_chunk(&mut response_cipher, b"reference-response", MAX_PAYLOAD).unwrap();
        let (transport, _peer) = tokio::io::duplex(64);
        let mut stream = SsStream {
            stream: AnyStream::new(transport),
            enc: AeadCipher::new(method, &[0u8; 16]).unwrap(),
            dec: SsDecryptor::Aead2017Pending {
                method,
                master,
                salt_len: method.salt_len(),
            },
            max_payload: MAX_PAYLOAD,
            rx_raw: [response_salt, response].concat().as_slice().into(),
            pending_payload_len: None,
            plain_len: 0,
            tx_cipher: Vec::new(),
            tx_pos: 0,
            tx_accepted: 0,
            tx_plain: None,
        };

        stream.pump_decrypt().unwrap();
        assert_eq!(stream.plain_len, b"reference-response".len());
        assert_eq!(&stream.rx_raw[..stream.plain_len], b"reference-response");
    }

    #[test]
    fn ss2022_response_initializes_lazily_after_client_write() {
        let method = SsMethod::Blake3Aes128Gcm;
        let psk = vec![0u8; method.key_len()];
        let request_salt = vec![0x11u8; method.salt_len()];
        let response_salt = vec![0x22u8; method.salt_len()];
        let response_key = blake3_session_subkey(&psk, &response_salt);
        let mut response_cipher =
            AeadCipher::new(method, &response_key[..method.key_len()]).unwrap();
        let payload = b"reference-response";
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut header = Vec::new();
        header.push(1);
        header.extend_from_slice(&timestamp.to_be_bytes());
        header.extend_from_slice(&request_salt);
        header.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        let header_nonce = response_cipher.next_nonce();
        let encrypted_header = response_cipher.seal(header_nonce, &header).unwrap();
        let payload_nonce = response_cipher.next_nonce();
        let encrypted_payload = response_cipher.seal(payload_nonce, payload).unwrap();
        let (transport, _peer) = tokio::io::duplex(64);
        let mut stream = SsStream {
            stream: AnyStream::new(transport),
            enc: AeadCipher::new(method, &[0u8; 16]).unwrap(),
            dec: SsDecryptor::Aead2022Pending {
                method,
                psk,
                request_salt,
            },
            max_payload: MAX_PAYLOAD_2022,
            rx_raw: [response_salt, encrypted_header, encrypted_payload]
                .concat()
                .as_slice()
                .into(),
            pending_payload_len: None,
            plain_len: 0,
            tx_cipher: Vec::new(),
            tx_pos: 0,
            tx_accepted: 0,
            tx_plain: None,
        };

        stream.pump_decrypt().unwrap();
        assert_eq!(stream.plain_len, payload.len());
        assert_eq!(&stream.rx_raw[..stream.plain_len], &payload[..]);
    }

    #[tokio::test]
    async fn write_waits_until_ciphertext_reaches_the_transport() {
        let method = SsMethod::Aes128Gcm;
        let (transport, mut peer) = tokio::io::duplex(1);
        let mut stream = SsStream {
            stream: AnyStream::new(transport),
            enc: AeadCipher::new(method, &[0u8; 16]).unwrap(),
            dec: SsDecryptor::Ready(Box::new(AeadCipher::new(method, &[0u8; 16]).unwrap())),
            max_payload: MAX_PAYLOAD,
            rx_raw: BytesMut::new(),
            pending_payload_len: None,
            plain_len: 0,
            tx_cipher: Vec::new(),
            tx_pos: 0,
            tx_accepted: 0,
            tx_plain: None,
        };
        let writer = tokio::spawn(async move {
            stream.write_all(b"x").await.unwrap();
        });

        let mut wire = vec![0u8; LEN_SIZE + TAG_LEN + 1 + TAG_LEN];
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            peer.read_exact(&mut wire),
        )
        .await
        .expect("ciphertext flush stalled")
        .unwrap();
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn read_decrypts_payload_frames_in_the_receive_buffer() {
        let method = SsMethod::Aes128Gcm;
        let (transport, mut peer) = tokio::io::duplex(1024);
        let mut stream = SsStream {
            stream: AnyStream::new(transport),
            enc: AeadCipher::new(method, &[0u8; 16]).unwrap(),
            dec: SsDecryptor::Ready(Box::new(AeadCipher::new(method, &[0u8; 16]).unwrap())),
            max_payload: MAX_PAYLOAD,
            rx_raw: BytesMut::new(),
            pending_payload_len: None,
            plain_len: 0,
            tx_cipher: Vec::new(),
            tx_pos: 0,
            tx_accepted: 0,
            tx_plain: None,
        };
        let mut enc = AeadCipher::new(method, &[0u8; 16]).unwrap();
        let ct = encrypt_chunk(&mut enc, b"payload-bytes", MAX_PAYLOAD).unwrap();
        peer.write_all(&ct).await.unwrap();

        let mut got = vec![0u8; 13];
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            stream.read_exact(&mut got),
        )
        .await
        .expect("read stalled")
        .unwrap();
        assert_eq!(&got, b"payload-bytes");
    }

    #[tokio::test]
    async fn read_reassembles_frames_split_across_polls() {
        let method = SsMethod::Aes128Gcm;
        // 1-byte buffer: every poll sees only a sliver of the ciphertext.
        let (transport, mut peer) = tokio::io::duplex(1);
        let mut stream = SsStream {
            stream: AnyStream::new(transport),
            enc: AeadCipher::new(method, &[0u8; 16]).unwrap(),
            dec: SsDecryptor::Ready(Box::new(AeadCipher::new(method, &[0u8; 16]).unwrap())),
            max_payload: MAX_PAYLOAD,
            rx_raw: BytesMut::new(),
            pending_payload_len: None,
            plain_len: 0,
            tx_cipher: Vec::new(),
            tx_pos: 0,
            tx_accepted: 0,
            tx_plain: None,
        };
        let mut enc = AeadCipher::new(method, &[0u8; 16]).unwrap();
        let mut ct = encrypt_chunk(&mut enc, b"first-frame", MAX_PAYLOAD).unwrap();
        ct.extend_from_slice(&encrypt_chunk(&mut enc, b"second", MAX_PAYLOAD).unwrap());
        let writer = tokio::spawn(async move {
            peer.write_all(&ct).await.unwrap();
        });

        let mut got = vec![0u8; 11 + 6];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_exact(&mut got),
        )
        .await
        .expect("split-frame read stalled")
        .unwrap();
        assert_eq!(&got[..11], b"first-frame");
        assert_eq!(&got[11..], b"second");
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn read_skips_empty_payload_frames() {
        let method = SsMethod::Aes128Gcm;
        let (transport, mut peer) = tokio::io::duplex(64);
        let mut stream = SsStream {
            stream: AnyStream::new(transport),
            enc: AeadCipher::new(method, &[0u8; 16]).unwrap(),
            dec: SsDecryptor::Ready(Box::new(AeadCipher::new(method, &[0u8; 16]).unwrap())),
            max_payload: MAX_PAYLOAD,
            rx_raw: BytesMut::new(),
            pending_payload_len: None,
            plain_len: 0,
            tx_cipher: Vec::new(),
            tx_pos: 0,
            tx_accepted: 0,
            tx_plain: None,
        };
        let mut enc = AeadCipher::new(method, &[0u8; 16]).unwrap();
        let mut ct = encrypt_chunk(&mut enc, b"before", MAX_PAYLOAD).unwrap();
        ct.extend_from_slice(&encrypt_chunk(&mut enc, b"", MAX_PAYLOAD).unwrap());
        ct.extend_from_slice(&encrypt_chunk(&mut enc, b"after", MAX_PAYLOAD).unwrap());
        let writer = tokio::spawn(async move {
            peer.write_all(&ct).await.unwrap();
        });

        let mut got = vec![0u8; 6 + 5];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_exact(&mut got),
        )
        .await
        .expect("read across an empty frame stalled")
        .unwrap();
        assert_eq!(&got[..6], b"before");
        assert_eq!(&got[6..], b"after");
        writer.await.unwrap();
    }

    #[test]
    fn xchacha20_roundtrip() {
        // TCP chunk path
        let method = SsMethod::XChacha20IetfPoly1305;
        let key = vec![7u8; 32];
        let mut enc = AeadCipher::new(method, &key).unwrap();
        let mut dec = AeadCipher::new(method, &key).unwrap();
        let plain = b"hello xchacha20";
        let ct = encrypt_chunk(&mut enc, plain, MAX_PAYLOAD).unwrap();

        let len_frame = LEN_SIZE + TAG_LEN;
        let n0 = dec.next_nonce();
        let len_pt = dec.open(n0, &ct[..len_frame]).unwrap();
        let plen = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
        let body = &ct[len_frame..len_frame + plen + TAG_LEN];
        let n1 = dec.next_nonce();
        let out = dec.open(n1, body).unwrap();
        assert_eq!(out, plain);

        // 2017 UDP path
        let udp = SsAead2017Udp::new(method, "secret");
        let wire = udp.seal("8.8.8.8", 53, b"dns").unwrap();
        let (h, p, data) = udp.open(&wire).unwrap();
        assert_eq!(h, "8.8.8.8");
        assert_eq!(p, 53);
        assert_eq!(data, b"dns");
    }

    #[test]
    fn xchacha20_parse_and_key_len() {
        assert_eq!(
            SsMethod::parse("xchacha20-ietf-poly1305").unwrap(),
            SsMethod::XChacha20IetfPoly1305
        );
        assert_eq!(SsMethod::XChacha20IetfPoly1305.key_len(), 32);
        assert!(!SsMethod::XChacha20IetfPoly1305.is_2022());
    }

    #[test]
    fn ss2022_multi_user_keys_parse_and_eih_roundtrips() {
        // serverKey:userKey, both base64 of 16 zero bytes (aes-128-gcm).
        let password = "AAAAAAAAAAAAAAAAAAAAAA==:AAAAAAAAAAAAAAAAAAAAAA==";
        let keys = decode_ss2022_keys(password, 16).unwrap();
        assert!(keys.user.is_some());

        // EIH must be recoverable the way the server does it:
        // decrypt with AES(blake3("shadowsocks 2022 identity subkey", server||salt)).
        let salt = [7u8; 16];
        let eih = ss2022_eih(&keys.server, &salt, keys.user.as_ref().unwrap()).unwrap();
        let mut material = Vec::with_capacity(32);
        material.extend_from_slice(&keys.server);
        material.extend_from_slice(&salt);
        let subkey = blake3::derive_key("shadowsocks 2022 identity subkey", &material);
        let cipher = AesEcb::new(&subkey[..16]).unwrap();
        let recovered = cipher.decrypt_block(&eih);
        assert_eq!(recovered, ss2022_identity_hash(keys.user.as_ref().unwrap()));

        // Raw single-key password still parses as a plain server key.
        let single = decode_ss2022_keys("AAAAAAAAAAAAAAAAAAAAAA==", 16).unwrap();
        assert!(single.user.is_none());
    }

    #[test]
    fn ss2022_multi_user_udp_packet_has_identity_header() {
        let password = "AAAAAAAAAAAAAAAAAAAAAA==:AAAAAAAAAAAAAAAAAAAAAA==";
        let mut s = Ss2022UdpSession::new(SsMethod::Blake3Aes128Gcm, password).unwrap();
        let pkt = s.seal("1.2.3.4", 53, b"dns").unwrap();
        let addr_len = 1 + 4 + 2;
        // enc_sep(16) + eih(16) + AEAD(1+8+2+addr+3)
        assert_eq!(pkt.len(), 16 + 16 + TAG_LEN + 1 + 8 + 2 + addr_len + 3);
        // First two blocks are both AES-ECB(serverKey) encrypted; identity
        // block must differ from the separator block.
        assert_ne!(&pkt[..16], &pkt[16..32]);

        // chacha20-2022 rejects multi-user.
        assert!(
            Ss2022UdpSession::new(
                SsMethod::Blake3Chacha20Poly1305,
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            )
            .is_err()
        );
    }

    #[test]
    fn ss2022_udp_aes_client_packet_shape() {
        // 16-byte PSK base64
        let psk = "AAAAAAAAAAAAAAAAAAAAAA=="; // 16 zero bytes
        let mut s = Ss2022UdpSession::new(SsMethod::Blake3Aes128Gcm, psk).unwrap();
        let pkt = s.seal("1.2.3.4", 53, b"dns").unwrap();
        assert!(pkt.len() > 16 + 16);
        // 16-byte AES-ECB session header, then AEAD(body) with
        // body = client(1) + ts(8) + padding-len(2) + addr(7) + payload(3)
        let addr_len = 1 + 4 + 2; // ATYP + IPv4 + port
        assert_eq!(pkt.len(), 16 + TAG_LEN + 1 + 8 + 2 + addr_len + 3);
    }

    #[test]
    fn ss2022_udp_open_reuses_and_rekeys_the_server_cipher() {
        let mut client =
            Ss2022UdpSession::new(SsMethod::Blake3Aes128Gcm, "AAAAAAAAAAAAAAAAAAAAAA==").unwrap();
        let psk = client.psk.clone();
        let client_sid = client.session_id;
        let ecb = AesEcb::new(&psk).unwrap();
        let make_server_packet = |server_sid: [u8; 8], pid: u64| {
            let subkey = blake3_session_subkey(&psk, &server_sid);
            let cipher = Ss2022UdpCipher::new(SsMethod::Blake3Aes128Gcm, &subkey).unwrap();
            let mut sep = [0u8; 16];
            sep[..8].copy_from_slice(&server_sid);
            sep[8..].copy_from_slice(&pid.to_be_bytes());
            let mut body = Vec::new();
            body.push(1u8); // server
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            body.extend_from_slice(&timestamp.to_be_bytes());
            body.extend_from_slice(&client_sid);
            body.extend_from_slice(&0u16.to_be_bytes()); // no padding
            body.extend_from_slice(&encode_addr("9.9.9.9", 53).unwrap());
            body.extend_from_slice(b"pong");
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&sep[4..16]);
            let ct = cipher.seal(&nonce, &body).unwrap();
            let mut out = ecb.encrypt_block(&sep).to_vec();
            out.extend_from_slice(&ct);
            out
        };

        let sid_a = [7u8; 8];
        let (h, p, data) = client.open(&make_server_packet(sid_a, 0)).unwrap();
        assert_eq!(
            (h.as_str(), p, data.as_slice()),
            ("9.9.9.9", 53, b"pong".as_slice())
        );
        assert_eq!(client.open_server_sid, sid_a);
        // Same server session: cached cipher is reused.
        client.open(&make_server_packet(sid_a, 1)).unwrap();
        // Server restart: new session_id re-keys the open cipher.
        let sid_b = [9u8; 8];
        let (h, _, _) = client.open(&make_server_packet(sid_b, 0)).unwrap();
        assert_eq!(h, "9.9.9.9");
        assert_eq!(client.open_server_sid, sid_b);
    }

    #[test]
    fn ss2022_udp_validates_response_metadata_before_replay_commit() {
        let mut client =
            Ss2022UdpSession::new(SsMethod::Blake3Aes128Gcm, "AAAAAAAAAAAAAAAAAAAAAA==").unwrap();
        let psk = client.psk.clone();
        let client_sid = client.session_id;
        let ecb = AesEcb::new(&psk).unwrap();
        let make_server_packet =
            |server_sid: [u8; 8], pid: u64, timestamp: u64, response_sid: [u8; 8], tail: &[u8]| {
                let subkey = blake3_session_subkey(&psk, &server_sid);
                let cipher = Ss2022UdpCipher::new(SsMethod::Blake3Aes128Gcm, &subkey).unwrap();
                let mut sep = [0u8; 16];
                sep[..8].copy_from_slice(&server_sid);
                sep[8..].copy_from_slice(&pid.to_be_bytes());
                let mut body = Vec::new();
                body.push(1u8);
                body.extend_from_slice(&timestamp.to_be_bytes());
                body.extend_from_slice(&response_sid);
                body.extend_from_slice(tail);
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&sep[4..16]);
                let mut packet = ecb.encrypt_block(&sep).to_vec();
                packet.extend_from_slice(&cipher.seal(&nonce, &body).unwrap());
                packet
            };
        let mut valid_tail = 0u16.to_be_bytes().to_vec();
        valid_tail.extend_from_slice(&encode_addr("203.0.113.10", 53).unwrap());
        valid_tail.extend_from_slice(b"pong");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let sid_a = [7u8; 8];

        let packet = make_server_packet(sid_a, 0, now, client_sid, &valid_tail);
        client.open(&packet).unwrap();
        assert!(client.open(&packet).is_err(), "duplicate packet must fail");
        client
            .open(&make_server_packet(sid_a, 2, now, client_sid, &valid_tail))
            .unwrap();
        client
            .open(&make_server_packet(sid_a, 1, now, client_sid, &valid_tail))
            .unwrap();
        assert!(
            client
                .open(&make_server_packet(sid_a, 1, now, client_sid, &valid_tail))
                .is_err(),
            "an out-of-order packet must still be accepted only once"
        );

        let sid_b = [9u8; 8];
        assert!(
            client
                .open(&make_server_packet(
                    sid_b,
                    0,
                    now.saturating_sub(SS2022_UDP_TIMESTAMP_TOLERANCE_SECS + 1),
                    client_sid,
                    &valid_tail,
                ))
                .is_err(),
            "stale timestamps must fail"
        );
        assert!(
            client
                .open(&make_server_packet(sid_b, 1, now, [0x44; 8], &valid_tail))
                .is_err(),
            "responses for another client session must fail"
        );

        let malformed_tail = 4u16.to_be_bytes();
        assert!(
            client
                .open(&make_server_packet(
                    sid_b,
                    2,
                    now,
                    client_sid,
                    &malformed_tail,
                ))
                .is_err()
        );
        client
            .open(&make_server_packet(sid_b, 2, now, client_sid, &valid_tail))
            .expect("a malformed packet must not consume its replay id");
    }

    #[test]
    fn ss2022_udp_chacha_response_uses_the_same_replay_validation() {
        let mut client = Ss2022UdpSession::new(
            SsMethod::Blake3Chacha20Poly1305,
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        )
        .unwrap();
        let psk = client.psk.clone();
        let client_sid = client.session_id;
        let server_sid = [3u8; 8];
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cipher = Ss2022UdpCipher::new(SsMethod::Blake3Chacha20Poly1305, &psk).unwrap();
        let mut nonce = [0u8; 24];
        nonce[..8].copy_from_slice(&server_sid);
        let mut body = Vec::new();
        body.extend_from_slice(&server_sid);
        body.extend_from_slice(&0u64.to_be_bytes());
        body.push(1u8);
        body.extend_from_slice(&timestamp.to_be_bytes());
        body.extend_from_slice(&client_sid);
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&encode_addr("203.0.113.10", 53).unwrap());
        body.extend_from_slice(b"pong");
        let mut packet = nonce.to_vec();
        packet.extend_from_slice(&cipher.seal(&nonce, &body).unwrap());

        client.open(&packet).unwrap();
        assert!(client.open(&packet).is_err());
    }

    #[test]
    fn ss2022_udp_replay_window_bounds_out_of_order_packets() {
        let mut replay = Ss2022UdpReplayWindow::default();
        assert!(replay.accept(64));
        assert!(replay.accept(1));
        assert!(!replay.accept(1));
        assert!(!replay.accept(0));
        assert!(replay.accept(65));
    }

    #[test]
    fn aead2017_udp_roundtrips_all_methods() {
        for method in [
            SsMethod::Aes128Gcm,
            SsMethod::Aes192Gcm,
            SsMethod::Aes256Gcm,
            SsMethod::Chacha20IetfPoly1305,
            SsMethod::XChacha20IetfPoly1305,
        ] {
            let udp = SsAead2017Udp::new(method, "secret");
            let wire = udp.seal("8.8.8.8", 53, b"hi").unwrap();
            let (host, port, data) = udp.open(&wire).unwrap();
            assert_eq!(host, "8.8.8.8", "{method:?}");
            assert_eq!(port, 53, "{method:?}");
            assert_eq!(data, b"hi", "{method:?}");
        }
    }
}

/// Benchmark-only access to the private framing hot paths.
#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench {
    use super::*;
    use crate::runtime::stream::AnyStream;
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

    fn bench_cipher() -> AeadCipher {
        let method = SsMethod::Aes128Gcm;
        let master = evp_bytes_to_key(b"mock-pass", method.key_len());
        let salt = vec![7u8; method.salt_len()];
        let subkey = hkdf_sha1_ss(&master, &salt, method.key_len()).unwrap();
        AeadCipher::new(method, &subkey).unwrap()
    }

    pub fn tcp_ciphertext(payload: &[u8], repeat: usize) -> Vec<u8> {
        let mut enc = bench_cipher();
        let mut out = Vec::new();
        for _ in 0..repeat {
            out.extend_from_slice(&encrypt_chunk(&mut enc, payload, MAX_PAYLOAD).unwrap());
        }
        out
    }

    /// Drives the real stream write path (`poll_write` over a null sink),
    /// covering the in-buffer framing that production actually uses.
    pub fn tcp_write_frames(payload: &[u8], repeat: usize) -> usize {
        let mut stream = SsStream {
            stream: AnyStream::new(NullIo),
            enc: bench_cipher(),
            dec: SsDecryptor::Ready(Box::new(bench_cipher())),
            max_payload: MAX_PAYLOAD,
            rx_raw: BytesMut::new(),
            pending_payload_len: None,
            plain_len: 0,
            tx_cipher: Vec::new(),
            tx_pos: 0,
            tx_accepted: 0,
            tx_plain: None,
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

    pub fn tcp_decrypt_frames(ciphertext: &[u8]) -> usize {
        let mut stream = SsStream {
            stream: AnyStream::new(NullIo),
            enc: bench_cipher(),
            dec: SsDecryptor::Ready(Box::new(bench_cipher())),
            max_payload: MAX_PAYLOAD,
            rx_raw: BytesMut::new(),
            pending_payload_len: None,
            plain_len: 0,
            tx_cipher: Vec::new(),
            tx_pos: 0,
            tx_accepted: 0,
            tx_plain: None,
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
}
