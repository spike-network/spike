//! Shadowsocks AEAD TCP client (classic ss-aead, not 2022-blake3).
//!
//! Spec: https://shadowsocks.org/guide/aead.html
//! Supported: `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`

use crate::runtime::stream::AnyStream;
use anyhow::{bail, Context, Result};
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

const MAX_PAYLOAD: usize = 0x3FFF;
const TAG_LEN: usize = 16;
const LEN_SIZE: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsMethod {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20IetfPoly1305,
}

impl SsMethod {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::Chacha20IetfPoly1305),
            other => bail!("unsupported shadowsocks method `{other}` (MVP AEAD only)"),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::Chacha20IetfPoly1305 => 32,
        }
    }

    fn salt_len(self) -> usize {
        self.key_len()
    }
}

/// Connect via Shadowsocks AEAD TCP and open a tunnel to target.
pub async fn dial_ss(
    server: &str,
    port: u16,
    method: SsMethod,
    password: &str,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let stream = crate::runtime::outbound::tcp_connect(server, port, opts)
        .await
        .with_context(|| format!("ss connect {server}:{port}"))?;
    dial_ss_over(AnyStream::new(stream), method, password, target_host, target_port).await
}

/// Shadowsocks handshake over an already-connected transport.
pub async fn dial_ss_over(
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
    let first = encrypt_chunk(&mut enc, &addr)?;
    stream.write_all(&first).await?;

    Ok(AnyStream::new(SsStream {
        stream,
        enc,
        dec,
        rx_raw: Vec::new(),
        pending_payload_len: None,
        plain: Vec::new(),
        plain_pos: 0,
        tx_cipher: Vec::new(),
    }))
}

struct SsStream {
    stream: AnyStream,
    enc: AeadCipher,
    dec: AeadCipher,
    /// Undecrypted bytes from TCP.
    rx_raw: Vec<u8>,
    /// After length frame decrypted, expected payload ciphertext size (plen + tag).
    pending_payload_len: Option<usize>,
    plain: Vec<u8>,
    plain_pos: usize,
    /// Ciphertext waiting to be written to TCP.
    tx_cipher: Vec<u8>,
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
            if plen > MAX_PAYLOAD {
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
        while offset < buf.len() {
            let end = std::cmp::min(offset + MAX_PAYLOAD, buf.len());
            match encrypt_chunk(&mut self.enc, &buf[offset..end]) {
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

enum AeadCipher {
    Aes128(aes_gcm::Aes128Gcm, u64),
    Aes256(aes_gcm::Aes256Gcm, u64),
    ChaCha(chacha20poly1305::ChaCha20Poly1305, u64),
}

impl AeadCipher {
    fn new(method: SsMethod, key: &[u8]) -> Result<Self> {
        use aes_gcm::aead::KeyInit;
        match method {
            SsMethod::Aes128Gcm => Ok(Self::Aes128(
                aes_gcm::Aes128Gcm::new_from_slice(key)
                    .map_err(|e| anyhow::anyhow!("aes-128 key: {e}"))?,
                0,
            )),
            SsMethod::Aes256Gcm => Ok(Self::Aes256(
                aes_gcm::Aes256Gcm::new_from_slice(key)
                    .map_err(|e| anyhow::anyhow!("aes-256 key: {e}"))?,
                0,
            )),
            SsMethod::Chacha20IetfPoly1305 => Ok(Self::ChaCha(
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

fn encrypt_chunk(enc: &mut AeadCipher, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_PAYLOAD {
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

fn encode_addr(host: &str, port: u16) -> Result<Vec<u8>> {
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
        let ct = encrypt_chunk(&mut enc, plain).unwrap();

        let len_frame = LEN_SIZE + TAG_LEN;
        let n0 = dec.next_nonce();
        let len_pt = dec.open(n0, &ct[..len_frame]).unwrap();
        let plen = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
        let body = &ct[len_frame..len_frame + plen + TAG_LEN];
        let n1 = dec.next_nonce();
        let out = dec.open(n1, body).unwrap();
        assert_eq!(out, plain);
    }
}
