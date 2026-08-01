//! Shadowsocks AEAD (2017) + Shadowsocks 2022 TCP clients.
//!
//! - 2017: https://shadowsocks.org/guide/aead.html
//! - 2022: SIP022 / shadowsocks-specs 2022 edition

use crate::runtime::stream::AnyStream;
use anyhow::{bail, Context, Result};
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const MAX_PAYLOAD: usize = 0x3FFF;
const MAX_PAYLOAD_2022: usize = 0xFFFF;
const TAG_LEN: usize = 16;
const LEN_SIZE: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsMethod {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20IetfPoly1305,
    Blake3Aes128Gcm,
    Blake3Aes256Gcm,
    Blake3Chacha20Poly1305,
}

impl SsMethod {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::Chacha20IetfPoly1305),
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

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Blake3Aes128Gcm => 16,
            Self::Aes256Gcm
            | Self::Chacha20IetfPoly1305
            | Self::Blake3Aes256Gcm
            | Self::Blake3Chacha20Poly1305 => 32,
        }
    }

    pub fn salt_len(self) -> usize {
        self.key_len()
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
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let stream = crate::runtime::outbound::tcp_connect(server, port, opts)
        .await
        .with_context(|| format!("ss connect {server}:{port}"))?;
    let host = obfs_host.unwrap_or(server);
    let stream =
        crate::runtime::simple_obfs::wrap_obfs(AnyStream::new(stream), obfs, host, port).await?;
    dial_ss_over(stream, method, password, target_host, target_port).await
}

/// Shadowsocks handshake over an already-connected transport.
pub async fn dial_ss_over(
    stream: AnyStream,
    method: SsMethod,
    password: &str,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    if method.is_2022() {
        dial_ss2022_over(stream, method, password, target_host, target_port).await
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
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut salt);
    stream.write_all(&salt).await?;

    let subkey = hkdf_sha1_ss(&master, &salt, method.key_len())?;
    let mut enc = AeadCipher::new(method, &subkey)?;
    let dec = AeadCipher::new(method, &subkey)?;

    let addr = encode_addr(target_host, target_port)?;
    let first = encrypt_chunk(&mut enc, &addr, MAX_PAYLOAD)?;
    stream.write_all(&first).await?;

    Ok(AnyStream::new(SsStream {
        stream,
        enc,
        dec,
        max_payload: MAX_PAYLOAD,
        rx_raw: Vec::new(),
        pending_payload_len: None,
        plain: Vec::new(),
        plain_pos: 0,
        tx_cipher: Vec::new(),
        // 2017: no special response header
        resp_header_pending: false,
        request_salt: Vec::new(),
        salt_len: 0,
    }))
}

/// SS2022 TCP client request.
async fn dial_ss2022_over(
    mut stream: AnyStream,
    method: SsMethod,
    password: &str,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    let psk = decode_ss2022_psk(password, method.key_len())?;
    let salt_len = method.salt_len();
    let mut salt = vec![0u8; salt_len];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut salt);

    let subkey = blake3_session_subkey(&psk, &salt);
    let key = &subkey[..method.key_len()];
    let mut enc = AeadCipher::new(method, key)?;

    // Variable header: SOCKS addr + padding + empty initial payload
    let mut var_hdr = encode_addr(target_host, target_port)?;
    let pad_len = 1 + (rand::random::<u16>() % 64) as usize; // non-zero padding required if no payload
    var_hdr.extend_from_slice(&(pad_len as u16).to_be_bytes());
    let mut pad = vec![0u8; pad_len];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut pad);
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

    // Single write: salt + fixed + var
    let mut first = Vec::with_capacity(salt_len + enc_fixed.len() + enc_var.len());
    first.extend_from_slice(&salt);
    first.extend_from_slice(&enc_fixed);
    first.extend_from_slice(&enc_var);
    stream.write_all(&first).await?;

    // Response: salt + fixed header (type, ts, request_salt, length)
    let mut resp_salt = vec![0u8; salt_len];
    stream.read_exact(&mut resp_salt).await?;
    let resp_subkey = blake3_session_subkey(&psk, &resp_salt);
    let resp_key = &resp_subkey[..method.key_len()];
    let mut dec = AeadCipher::new(method, resp_key)?;

    let fixed_pt_len = 1 + 8 + salt_len + 2;
    let mut enc_resp_hdr = vec![0u8; fixed_pt_len + TAG_LEN];
    stream.read_exact(&mut enc_resp_hdr).await?;
    let n = dec.next_nonce();
    let resp_hdr = dec
        .open(n, &enc_resp_hdr)
        .context("ss2022 response header decrypt")?;
    if resp_hdr.len() != fixed_pt_len || resp_hdr[0] != 1 {
        bail!("ss2022 bad response header type");
    }
    let echo_salt = &resp_hdr[9..9 + salt_len];
    if echo_salt != salt.as_slice() {
        bail!("ss2022 response salt mismatch");
    }
    let first_plen =
        u16::from_be_bytes([resp_hdr[9 + salt_len], resp_hdr[9 + salt_len + 1]]) as usize;

    // First payload chunk follows immediately (length from header)
    let mut first_ct = vec![0u8; first_plen + TAG_LEN];
    if first_plen > 0 {
        stream.read_exact(&mut first_ct).await?;
        let n = dec.next_nonce();
        let first_pt = dec.open(n, &first_ct).context("ss2022 first payload")?;
        // May be empty or leftover; stash as plain
        Ok(AnyStream::new(SsStream {
            stream,
            enc,
            dec,
            max_payload: MAX_PAYLOAD_2022,
            rx_raw: Vec::new(),
            pending_payload_len: None,
            plain: first_pt,
            plain_pos: 0,
            tx_cipher: Vec::new(),
            resp_header_pending: false,
            request_salt: salt,
            salt_len,
        }))
    } else {
        Ok(AnyStream::new(SsStream {
            stream,
            enc,
            dec,
            max_payload: MAX_PAYLOAD_2022,
            rx_raw: Vec::new(),
            pending_payload_len: None,
            plain: Vec::new(),
            plain_pos: 0,
            tx_cipher: Vec::new(),
            resp_header_pending: false,
            request_salt: salt,
            salt_len,
        }))
    }
}

fn decode_ss2022_psk(password: &str, key_len: usize) -> Result<Vec<u8>> {
    // PSK is base64; also accept raw hex or raw bytes of exact length
    let t = password.trim();
    if let Ok(b) = b64_decode(t) {
        if b.len() == key_len {
            return Ok(b);
        }
        // some configs use longer base64; truncate/pad is wrong — error
        if b.len() > key_len {
            return Ok(b[..key_len].to_vec());
        }
    }
    // fallback: treat as password and derive via blake3 for convenience (non-standard)
    // Prefer fail if not base64 of right size
    if t.len() == key_len {
        return Ok(t.as_bytes().to_vec());
    }
    bail!("ss2022 password must be base64 PSK of {key_len} bytes");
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
    dec: AeadCipher,
    max_payload: usize,
    /// Undecrypted bytes from TCP.
    rx_raw: Vec<u8>,
    /// After length frame decrypted, expected payload ciphertext size (plen + tag).
    pending_payload_len: Option<usize>,
    plain: Vec<u8>,
    plain_pos: usize,
    /// Ciphertext waiting to be written to TCP.
    tx_cipher: Vec<u8>,
    /// Unused flags kept for 2022 bookkeeping.
    #[allow(dead_code)]
    resp_header_pending: bool,
    #[allow(dead_code)]
    request_salt: Vec<u8>,
    #[allow(dead_code)]
    salt_len: usize,
}

impl SsStream {
    fn pump_decrypt(&mut self) -> io::Result<()> {
        loop {
            if let Some(need) = self.pending_payload_len {
                if self.rx_raw.len() < need {
                    return Ok(());
                }
                let body: Vec<u8> = self.rx_raw.drain(..need).collect();
                self.pending_payload_len = None;
                let n = self.dec.next_nonce();
                let pt = self
                    .dec
                    .open(n, &body)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                self.plain.extend_from_slice(&pt);
                continue;
            }

            let len_frame = LEN_SIZE + TAG_LEN;
            if self.rx_raw.len() < len_frame {
                return Ok(());
            }
            let len_ct: Vec<u8> = self.rx_raw.drain(..len_frame).collect();
            let n = self.dec.next_nonce();
            let len_pt = self
                .dec
                .open(n, &len_ct)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if len_pt.len() != 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ss bad length plaintext",
                ));
            }
            let plen = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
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
            if self.plain_pos < self.plain.len() {
                let n = std::cmp::min(buf.remaining(), self.plain.len() - self.plain_pos);
                buf.put_slice(&self.plain[self.plain_pos..self.plain_pos + n]);
                self.plain_pos += n;
                if self.plain_pos >= self.plain.len() {
                    self.plain.clear();
                    self.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            let mut tmp = [0u8; 16 * 1024];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.stream).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    self.rx_raw.extend_from_slice(rb.filled());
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
        while !self.tx_cipher.is_empty() {
            let pending = std::mem::take(&mut self.tx_cipher);
            match Pin::new(&mut self.stream).poll_write(cx, &pending) {
                Poll::Ready(Ok(0)) => {
                    self.tx_cipher = pending;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ss write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    if n < pending.len() {
                        self.tx_cipher = pending[n..].to_vec();
                    }
                }
                Poll::Ready(Err(e)) => {
                    self.tx_cipher = pending;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {
                    self.tx_cipher = pending;
                    return Poll::Pending;
                }
            }
        }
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
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let mut offset = 0;
        let maxp = self.max_payload;
        while offset < buf.len() {
            let end = std::cmp::min(offset + maxp, buf.len());
            match encrypt_chunk(&mut self.enc, &buf[offset..end], maxp) {
                Ok(ct) => self.tx_cipher.extend_from_slice(&ct),
                Err(e) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)));
                }
            }
            offset = end;
        }

        // Best-effort flush; plaintext already accepted.
        match self.poll_flush_tx(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(buf.len())),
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
    Aes256(aes_gcm::Aes256Gcm, u64),
    ChaCha(chacha20poly1305::ChaCha20Poly1305, u64),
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
        }
    }

    fn next_nonce(&mut self) -> u64 {
        match self {
            Self::Aes128(_, n) | Self::Aes256(_, n) | Self::ChaCha(_, n) => {
                let cur = *n;
                *n += 1;
                cur
            }
        }
    }

    fn seal(&mut self, counter: u64, plaintext: &[u8]) -> Result<Vec<u8>> {
        use aes_gcm::aead::Aead;
        let nonce = nonce_bytes(counter);
        match self {
            Self::Aes128(c, _) => c
                .encrypt(aes_gcm::Nonce::from_slice(&nonce), plaintext)
                .map_err(|_| anyhow::anyhow!("encrypt failed")),
            Self::Aes256(c, _) => c
                .encrypt(aes_gcm::Nonce::from_slice(&nonce), plaintext)
                .map_err(|_| anyhow::anyhow!("encrypt failed")),
            Self::ChaCha(c, _) => c
                .encrypt(chacha20poly1305::Nonce::from_slice(&nonce), plaintext)
                .map_err(|_| anyhow::anyhow!("encrypt failed")),
        }
    }

    fn open(&mut self, counter: u64, ciphertext: &[u8]) -> Result<Vec<u8>> {
        use aes_gcm::aead::Aead;
        let nonce = nonce_bytes(counter);
        match self {
            Self::Aes128(c, _) => c
                .decrypt(aes_gcm::Nonce::from_slice(&nonce), ciphertext)
                .map_err(|_| anyhow::anyhow!("decrypt failed")),
            Self::Aes256(c, _) => c
                .decrypt(aes_gcm::Nonce::from_slice(&nonce), ciphertext)
                .map_err(|_| anyhow::anyhow!("decrypt failed")),
            Self::ChaCha(c, _) => c
                .decrypt(chacha20poly1305::Nonce::from_slice(&nonce), ciphertext)
                .map_err(|_| anyhow::anyhow!("decrypt failed")),
        }
    }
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

/// Client-side SS2022 UDP session (one session_id, incrementing packet_id).
pub struct Ss2022UdpSession {
    method: SsMethod,
    psk: Vec<u8>,
    session_id: [u8; 8],
    packet_id: u64,
}

impl Ss2022UdpSession {
    pub fn new(method: SsMethod, password: &str) -> Result<Self> {
        if !method.is_2022() {
            bail!("not an ss2022 method");
        }
        let psk = decode_ss2022_psk(password, method.key_len())?;
        let mut session_id = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut session_id);
        Ok(Self {
            method,
            psk,
            session_id,
            packet_id: 0,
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

    pub fn open(&self, packet: &[u8]) -> Result<(String, u16, Vec<u8>)> {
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
        let enc_sep = aes_ecb_encrypt(&self.psk, &sep)?;

        let mut body = Vec::with_capacity(32 + payload.len());
        body.push(0u8); // client
        body.extend_from_slice(&ts.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes()); // no padding
        body.extend_from_slice(&encode_addr(host, port)?);
        body.extend_from_slice(payload);

        let subkey = blake3_session_subkey(&self.psk, &self.session_id);
        let key = &subkey[..self.method.key_len()];
        let nonce = &sep[4..16];
        let ct = aead_seal_12(self.method, key, nonce, &body)?;
        self.packet_id = self.packet_id.wrapping_add(1);

        let mut out = Vec::with_capacity(16 + ct.len());
        out.extend_from_slice(&enc_sep);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn open_aes(&self, packet: &[u8]) -> Result<(String, u16, Vec<u8>)> {
        if packet.len() < 16 + TAG_LEN {
            bail!("ss2022 udp short");
        }
        let mut enc_sep = [0u8; 16];
        enc_sep.copy_from_slice(&packet[..16]);
        let sep = aes_ecb_decrypt(&self.psk, &enc_sep)?;
        let server_sid = &sep[..8];
        let subkey = blake3_session_subkey(&self.psk, server_sid);
        let key = &subkey[..self.method.key_len()];
        let nonce = &sep[4..16];
        let body = aead_open_12(self.method, key, nonce, &packet[16..])?;
        // type(1) ts(8) client_session_id(8) pad_len(2) pad addr payload
        if body.len() < 1 + 8 + 8 + 2 {
            bail!("ss2022 udp body short");
        }
        if body[0] != 1 {
            bail!("ss2022 udp unexpected type {}", body[0]);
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
        Ok((host, port, body[off..].to_vec()))
    }

    fn seal_chacha(&mut self, host: &str, port: u16, payload: &[u8], ts: u64) -> Result<Vec<u8>> {
        use chacha20poly1305::aead::{Aead, KeyInit};
        use chacha20poly1305::{XChaCha20Poly1305, XNonce};

        let mut nonce = [0u8; 24];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);

        let mut body = Vec::with_capacity(48 + payload.len());
        body.extend_from_slice(&self.session_id);
        body.extend_from_slice(&self.packet_id.to_be_bytes());
        body.push(0u8);
        body.extend_from_slice(&ts.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&encode_addr(host, port)?);
        body.extend_from_slice(payload);

        let c = XChaCha20Poly1305::new_from_slice(&self.psk)
            .map_err(|e| anyhow::anyhow!("xchacha key: {e}"))?;
        let ct = c
            .encrypt(XNonce::from_slice(&nonce), body.as_slice())
            .map_err(|_| anyhow::anyhow!("ss2022 xchacha seal"))?;
        self.packet_id = self.packet_id.wrapping_add(1);

        let mut out = Vec::with_capacity(24 + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn open_chacha(&self, packet: &[u8]) -> Result<(String, u16, Vec<u8>)> {
        use chacha20poly1305::aead::{Aead, KeyInit};
        use chacha20poly1305::{XChaCha20Poly1305, XNonce};

        if packet.len() < 24 + TAG_LEN {
            bail!("ss2022 xchacha short");
        }
        let nonce = &packet[..24];
        let c = XChaCha20Poly1305::new_from_slice(&self.psk)
            .map_err(|e| anyhow::anyhow!("xchacha key: {e}"))?;
        let body = c
            .decrypt(XNonce::from_slice(nonce), &packet[24..])
            .map_err(|_| anyhow::anyhow!("ss2022 xchacha open"))?;
        // server: sid(8) pid(8) type ts client_sid(8) pad_len pad addr payload
        if body.len() < 8 + 8 + 1 + 8 + 8 + 2 {
            bail!("ss2022 xchacha body short");
        }
        let mut off = 8 + 8;
        if body[off] != 1 {
            bail!("ss2022 xchacha bad type");
        }
        off += 1 + 8 + 8;
        let pad_len = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
        off += 2;
        if body.len() < off + pad_len {
            bail!("ss2022 xchacha pad");
        }
        off += pad_len;
        let (host, port, n) = parse_addr(&body[off..])?;
        off += n;
        Ok((host, port, body[off..].to_vec()))
    }
}

fn aes_ecb_encrypt(key: &[u8], block: &[u8; 16]) -> Result<[u8; 16]> {
    use aes::cipher::{BlockEncrypt, KeyInit};
    use aes::{Aes128, Aes256};
    let mut out = *block;
    match key.len() {
        16 => {
            let c = Aes128::new_from_slice(key).map_err(|e| anyhow::anyhow!("{e}"))?;
            c.encrypt_block((&mut out).into());
        }
        32 => {
            let c = Aes256::new_from_slice(key).map_err(|e| anyhow::anyhow!("{e}"))?;
            c.encrypt_block((&mut out).into());
        }
        _ => bail!("aes key len"),
    }
    Ok(out)
}

fn aes_ecb_decrypt(key: &[u8], block: &[u8; 16]) -> Result<[u8; 16]> {
    use aes::cipher::{BlockDecrypt, KeyInit};
    use aes::{Aes128, Aes256};
    let mut out = *block;
    match key.len() {
        16 => {
            let c = Aes128::new_from_slice(key).map_err(|e| anyhow::anyhow!("{e}"))?;
            c.decrypt_block((&mut out).into());
        }
        32 => {
            let c = Aes256::new_from_slice(key).map_err(|e| anyhow::anyhow!("{e}"))?;
            c.decrypt_block((&mut out).into());
        }
        _ => bail!("aes key len"),
    }
    Ok(out)
}

fn aead_seal_12(method: SsMethod, key: &[u8], nonce12: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit};
    match method {
        SsMethod::Blake3Aes128Gcm => {
            let c = aes_gcm::Aes128Gcm::new_from_slice(key).map_err(|e| anyhow::anyhow!("{e}"))?;
            c.encrypt(aes_gcm::Nonce::from_slice(nonce12), plain)
                .map_err(|_| anyhow::anyhow!("ss2022 seal"))
        }
        SsMethod::Blake3Aes256Gcm => {
            let c = aes_gcm::Aes256Gcm::new_from_slice(key).map_err(|e| anyhow::anyhow!("{e}"))?;
            c.encrypt(aes_gcm::Nonce::from_slice(nonce12), plain)
                .map_err(|_| anyhow::anyhow!("ss2022 seal"))
        }
        _ => bail!("aead_seal_12 method"),
    }
}

fn aead_open_12(method: SsMethod, key: &[u8], nonce12: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit};
    match method {
        SsMethod::Blake3Aes128Gcm => {
            let c = aes_gcm::Aes128Gcm::new_from_slice(key).map_err(|e| anyhow::anyhow!("{e}"))?;
            c.decrypt(aes_gcm::Nonce::from_slice(nonce12), ct)
                .map_err(|_| anyhow::anyhow!("ss2022 open"))
        }
        SsMethod::Blake3Aes256Gcm => {
            let c = aes_gcm::Aes256Gcm::new_from_slice(key).map_err(|e| anyhow::anyhow!("{e}"))?;
            c.decrypt(aes_gcm::Nonce::from_slice(nonce12), ct)
                .map_err(|_| anyhow::anyhow!("ss2022 open"))
        }
        _ => bail!("aead_open_12 method"),
    }
}

/// AEAD-2017 UDP: salt || AEAD(addr||payload) with zero nonce.
pub fn seal_aead2017_udp(
    method: SsMethod,
    password: &str,
    host: &str,
    port: u16,
    payload: &[u8],
) -> Result<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit};
    let key_len = method.key_len();
    let salt_len = method.salt_len();
    let master = evp_bytes_to_key(password.as_bytes(), key_len);
    let mut salt = vec![0u8; salt_len];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut salt);
    let subkey = hkdf_sha1_ss(&master, &salt, key_len)?;
    let mut plain = encode_addr(host, port)?;
    plain.extend_from_slice(payload);
    let nonce = [0u8; 12];
    let ct = match method {
        SsMethod::Aes128Gcm => {
            let c =
                aes_gcm::Aes128Gcm::new_from_slice(&subkey).map_err(|e| anyhow::anyhow!("{e}"))?;
            c.encrypt(aes_gcm::Nonce::from_slice(&nonce), plain.as_slice())
                .map_err(|_| anyhow::anyhow!("ss udp seal"))?
        }
        SsMethod::Aes256Gcm => {
            let c =
                aes_gcm::Aes256Gcm::new_from_slice(&subkey).map_err(|e| anyhow::anyhow!("{e}"))?;
            c.encrypt(aes_gcm::Nonce::from_slice(&nonce), plain.as_slice())
                .map_err(|_| anyhow::anyhow!("ss udp seal"))?
        }
        SsMethod::Chacha20IetfPoly1305 => {
            let c = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&subkey)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            c.encrypt(
                chacha20poly1305::Nonce::from_slice(&nonce),
                plain.as_slice(),
            )
            .map_err(|_| anyhow::anyhow!("ss udp seal"))?
        }
        _ => bail!("ss aead2017 method"),
    };
    let mut packet = salt;
    packet.extend_from_slice(&ct);
    Ok(packet)
}

pub fn open_aead2017_udp(
    method: SsMethod,
    password: &str,
    packet: &[u8],
) -> Result<(String, u16, Vec<u8>)> {
    use aes_gcm::aead::{Aead, KeyInit};
    let key_len = method.key_len();
    let salt_len = method.salt_len();
    if packet.len() < salt_len + TAG_LEN {
        bail!("ss udp short");
    }
    let master = evp_bytes_to_key(password.as_bytes(), key_len);
    let salt = &packet[..salt_len];
    let ct = &packet[salt_len..];
    let subkey = hkdf_sha1_ss(&master, salt, key_len)?;
    let nonce = [0u8; 12];
    let plain = match method {
        SsMethod::Aes128Gcm => {
            let c =
                aes_gcm::Aes128Gcm::new_from_slice(&subkey).map_err(|e| anyhow::anyhow!("{e}"))?;
            c.decrypt(aes_gcm::Nonce::from_slice(&nonce), ct)
                .map_err(|_| anyhow::anyhow!("ss udp open"))?
        }
        SsMethod::Aes256Gcm => {
            let c =
                aes_gcm::Aes256Gcm::new_from_slice(&subkey).map_err(|e| anyhow::anyhow!("{e}"))?;
            c.decrypt(aes_gcm::Nonce::from_slice(&nonce), ct)
                .map_err(|_| anyhow::anyhow!("ss udp open"))?
        }
        SsMethod::Chacha20IetfPoly1305 => {
            let c = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&subkey)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            c.decrypt(chacha20poly1305::Nonce::from_slice(&nonce), ct)
                .map_err(|_| anyhow::anyhow!("ss udp open"))?
        }
        _ => bail!("ss aead2017 method"),
    };
    let (host, port, n) = parse_addr(&plain)?;
    Ok((host, port, plain[n..].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_parse() {
        assert_eq!(
            SsMethod::parse("chacha20-ietf-poly1305").unwrap(),
            SsMethod::Chacha20IetfPoly1305
        );
        assert!(SsMethod::parse("rc4-md5").is_err());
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
    fn aead2017_udp_roundtrip_local() {
        let method = SsMethod::Aes128Gcm;
        let pw = "secret";
        let wire = seal_aead2017_udp(method, pw, "8.8.8.8", 53, b"hi").unwrap();
        let (h, p, data) = open_aead2017_udp(method, pw, &wire).unwrap();
        assert_eq!(h, "8.8.8.8");
        assert_eq!(p, 53);
        assert_eq!(data, b"hi");
    }
}
