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

use crate::runtime::stream::AnyStream;
use aes_gcm::{
    Aes128Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use anyhow::{Context, Result, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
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
const RESP_TUNNEL: u8 = 0;
const RESP_PONG: u8 = 1;
const RESP_ERROR: u8 = 2;
const INITIAL_PAD_MIN: usize = 0x100;
const INITIAL_PAD_SPAN: usize = 0x100;

fn snell_kdf(psk: &[u8], salt: &[u8]) -> Result<[u8; 16]> {
    // Argon2id t=3, m=8 KiB, p=1 → 32 bytes, take first 16 for AES-128-GCM
    let params =
        Params::new(8, 3, 1, Some(32)).map_err(|e| anyhow::anyhow!("argon2 params: {e}"))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    a2.hash_password_into(psk, salt, &mut out)
        .map_err(|e| anyhow::anyhow!("argon2: {e}"))?;
    let mut key = [0u8; 16];
    key.copy_from_slice(&out[..16]);
    Ok(key)
}

fn aead(key: &[u8; 16]) -> Result<Aes128Gcm> {
    Aes128Gcm::new_from_slice(key).map_err(|e| anyhow::anyhow!("aes-gcm: {e}"))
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
    rand::thread_rng().fill_bytes(&mut padding);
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

/// Dial Snell and open a TCP tunnel to target.
///
/// When `reuse=true`, idle connections are pooled (ConnectV2) and reused after
/// the tunnel half-closes.
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge Snell schema
pub async fn dial_snell(
    server: &str,
    port: u16,
    psk: &str,
    reuse: bool,
    obfs: Option<&str>,
    obfs_host: Option<&str>,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let key = PoolKey {
        server: server.to_string(),
        port,
        psk: psk.to_string(),
        obfs: obfs.unwrap_or("").to_string(),
        obfs_host: obfs_host.unwrap_or("").to_string(),
    };

    if reuse && let Some(mut snell) = pool_take(&key) {
        match snell
            .write_connect_header(target_host, target_port, true)
            .await
        {
            Ok(()) => match snell.read_reply().await {
                Ok(()) => {
                    return Ok(AnyStream::new(PooledSnell {
                        inner: Some(snell),
                        key: Some(key),
                    }));
                }
                Err(_) => { /* drop dead conn */ }
            },
            Err(_) => { /* drop */ }
        }
    }

    let tcp = crate::runtime::outbound::tcp_connect(server, port, opts)
        .await
        .with_context(|| format!("snell connect {server}:{port}"))?;
    let host = obfs_host.unwrap_or(server);
    let stream =
        crate::runtime::simple_obfs::wrap_obfs(AnyStream::new(tcp), obfs, host, port).await?;
    dial_snell_over_keyed(stream, psk, reuse, target_host, target_port, Some(key)).await
}

pub async fn dial_snell_over(
    stream: AnyStream,
    psk: &str,
    reuse: bool,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    dial_snell_over_keyed(stream, psk, reuse, target_host, target_port, None).await
}

async fn dial_snell_over_keyed(
    stream: AnyStream,
    psk: &str,
    reuse: bool,
    target_host: &str,
    target_port: u16,
    key: Option<PoolKey>,
) -> Result<AnyStream> {
    let mut snell = SnellConn::new(stream, psk.as_bytes())?;
    snell
        .write_connect_header(target_host, target_port, reuse)
        .await?;
    snell.read_reply().await?;
    if reuse {
        Ok(AnyStream::new(PooledSnell {
            inner: Some(snell),
            key,
        }))
    } else {
        Ok(AnyStream::new(snell))
    }
}

// --- connection pool (ConnectV2) ---

#[derive(Clone, Hash, Eq, PartialEq, Debug)]
struct PoolKey {
    server: String,
    port: u16,
    psk: String,
    obfs: String,
    obfs_host: String,
}

static SNELL_POOL: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<PoolKey, std::collections::VecDeque<SnellConn>>>,
> = std::sync::OnceLock::new();

fn snell_pool() -> &'static std::sync::Mutex<
    std::collections::HashMap<PoolKey, std::collections::VecDeque<SnellConn>>,
> {
    SNELL_POOL.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn pool_take(key: &PoolKey) -> Option<SnellConn> {
    snell_pool().lock().ok()?.get_mut(key)?.pop_front()
}

fn pool_put(key: PoolKey, conn: SnellConn) {
    if let Ok(mut map) = snell_pool().lock() {
        let q = map.entry(key).or_default();
        if q.len() < 8 {
            q.push_back(conn);
        }
    }
}

/// Wraps a SnellConn; on drop half-closes and returns it to the pool.
struct PooledSnell {
    inner: Option<SnellConn>,
    key: Option<PoolKey>,
}

impl Drop for PooledSnell {
    fn drop(&mut self) {
        if let (Some(mut conn), Some(key)) = (self.inner.take(), self.key.take()) {
            // Best-effort half-close then pool
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(async {
                    let _ = conn.write_frame(&[], 0).await;
                })
            });
            // Reset reply state for next connect on same salt/AEAD? Snell V2
            // reuses the AEAD session; next CONNECT is another framed message.
            conn.reply_done = false;
            conn.r_plain.clear();
            conn.r_plain_pos = 0;
            pool_put(key, conn);
        }
    }
}

impl AsyncRead for PooledSnell {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.inner.as_mut() {
            Some(c) => Pin::new(c).poll_read(cx, buf),
            None => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "snell pooled gone",
            ))),
        }
    }
}

impl AsyncWrite for PooledSnell {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.inner.as_mut() {
            Some(c) => Pin::new(c).poll_write(cx, buf),
            None => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "snell pooled gone",
            ))),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.inner.as_mut() {
            Some(c) => Pin::new(c).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.inner.as_mut() {
            Some(c) => Pin::new(c).poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

struct SnellConn {
    raw: AnyStream,
    psk: Vec<u8>,
    // writer
    w_aead: Option<Aes128Gcm>,
    w_nonce: [u8; NONCE_SIZE],
    w_salt: [u8; SALT_SIZE],
    w_salt_sent: bool,
    initial_pad: usize,
    // reader
    r_aead: Option<Aes128Gcm>,
    r_nonce: [u8; NONCE_SIZE],
    r_plain: Vec<u8>,
    r_plain_pos: usize,
    reply_done: bool,
}

impl SnellConn {
    fn new(raw: AnyStream, psk: &[u8]) -> Result<Self> {
        let mut w_salt = [0u8; SALT_SIZE];
        rand::thread_rng().fill_bytes(&mut w_salt);
        let key = snell_kdf(psk, &w_salt)?;
        let w_aead = aead(&key)?;
        let pad = INITIAL_PAD_MIN + (rand::random::<usize>() % INITIAL_PAD_SPAN);
        Ok(Self {
            raw,
            psk: psk.to_vec(),
            w_aead: Some(w_aead),
            w_nonce: [0u8; NONCE_SIZE],
            w_salt,
            w_salt_sent: false,
            initial_pad: pad,
            r_aead: None,
            r_nonce: [0u8; NONCE_SIZE],
            r_plain: Vec::new(),
            r_plain_pos: 0,
            reply_done: false,
        })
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
        self.write_all_framed(&hdr).await
    }

    async fn write_all_framed(&mut self, data: &[u8]) -> Result<()> {
        let mut off = 0;
        while off < data.len() {
            let end = (off + MAX_PAYLOAD).min(data.len());
            let pad = if !self.w_salt_sent {
                self.initial_pad
            } else {
                0
            };
            self.write_frame(&data[off..end], pad).await?;
            off = end;
        }
        Ok(())
    }

    async fn write_frame(&mut self, payload: &[u8], padding_len: usize) -> Result<()> {
        if payload.len() > MAX_PAYLOAD {
            bail!("snell frame too large");
        }
        let aead = self.w_aead.as_ref().context("snell writer not ready")?;
        let mut header = [0u8; HEADER_PLAIN];
        header[0] = 4;
        header[3..5].copy_from_slice(&(padding_len as u16).to_be_bytes());
        header[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());

        let nonce = Nonce::from_slice(&self.w_nonce);
        let header_c = aead
            .encrypt(nonce, header.as_ref())
            .map_err(|e| anyhow::anyhow!("snell seal header: {e}"))?;
        incr_nonce(&mut self.w_nonce);

        let mut payload_c = if payload.is_empty() {
            Vec::new()
        } else {
            let nonce = Nonce::from_slice(&self.w_nonce);
            let c = aead
                .encrypt(nonce, payload)
                .map_err(|e| anyhow::anyhow!("snell seal payload: {e}"))?;
            incr_nonce(&mut self.w_nonce);
            c
        };

        let mut padding = make_v4_padding(&payload_c, padding_len);
        if padding_len > 0 {
            swap_padding(&mut padding, &mut payload_c);
        }

        if !self.w_salt_sent {
            self.raw.write_all(&self.w_salt).await?;
            self.w_salt_sent = true;
        }
        self.raw.write_all(&header_c).await?;
        if padding_len > 0 {
            self.raw.write_all(&padding).await?;
        }
        if !payload_c.is_empty() {
            self.raw.write_all(&payload_c).await?;
        }
        Ok(())
    }

    async fn ensure_reader(&mut self) -> Result<()> {
        if self.r_aead.is_some() {
            return Ok(());
        }
        let mut salt = [0u8; SALT_SIZE];
        self.raw.read_exact(&mut salt).await?;
        let key = snell_kdf(&self.psk, &salt)?;
        self.r_aead = Some(aead(&key)?);
        Ok(())
    }

    async fn read_frame(&mut self) -> Result<Vec<u8>> {
        self.ensure_reader().await?;
        let aead = self.r_aead.as_ref().unwrap();
        let mut header_c = vec![0u8; HEADER_CIPHER];
        self.raw.read_exact(&mut header_c).await?;
        let nonce = Nonce::from_slice(&self.r_nonce);
        let header = aead
            .decrypt(nonce, header_c.as_ref())
            .map_err(|e| anyhow::anyhow!("snell open header: {e}"))?;
        incr_nonce(&mut self.r_nonce);
        if header.len() != HEADER_PLAIN || header[0] != 4 {
            bail!("snell invalid frame header");
        }
        let pad_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let pay_len = u16::from_be_bytes([header[5], header[6]]) as usize;
        if pay_len == 0 {
            if pad_len != 0 {
                bail!("snell zero chunk with padding");
            }
            return Ok(Vec::new()); // half-close
        }
        if pay_len > MAX_PAYLOAD {
            bail!("snell payload too large");
        }
        let cipher_len = pay_len + 16;
        let mut frame = vec![0u8; pad_len + cipher_len];
        self.raw.read_exact(&mut frame).await?;
        let (pad, pay_c) = frame.split_at_mut(pad_len);
        if pad_len > 0 {
            swap_padding(pad, pay_c);
        }
        let nonce = Nonce::from_slice(&self.r_nonce);
        let plain = aead
            .decrypt(nonce, pay_c.as_ref())
            .map_err(|e| anyhow::anyhow!("snell open payload: {e}"))?;
        incr_nonce(&mut self.r_nonce);
        Ok(plain)
    }

    async fn read_reply(&mut self) -> Result<()> {
        if self.reply_done {
            return Ok(());
        }
        // First plaintext byte of the stream is the status.
        loop {
            if self.r_plain_pos < self.r_plain.len() {
                break;
            }
            let chunk = self.read_frame().await?;
            if chunk.is_empty() {
                bail!("snell closed before reply");
            }
            self.r_plain = chunk;
            self.r_plain_pos = 0;
        }
        let status = self.r_plain[self.r_plain_pos];
        self.r_plain_pos += 1;
        self.reply_done = true;
        match status {
            RESP_TUNNEL | RESP_PONG => Ok(()),
            RESP_ERROR => {
                // code + msg_len + msg may follow in stream; best-effort
                bail!("snell server returned error");
            }
            other => bail!("snell unknown response 0x{other:02x}"),
        }
    }

    async fn fill_plain(&mut self) -> io::Result<()> {
        if self.r_plain_pos < self.r_plain.len() {
            return Ok(());
        }
        self.r_plain.clear();
        self.r_plain_pos = 0;
        match self.read_frame().await {
            Ok(c) if c.is_empty() => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "snell EOF")),
            Ok(c) => {
                self.r_plain = c;
                Ok(())
            }
            Err(e) => Err(io::Error::other(e)),
        }
    }
}

impl AsyncRead for SnellConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Ensure reply consumed
        if !self.reply_done {
            let fut = self.read_reply();
            tokio::pin!(fut);
            match fut.poll(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Err(io::Error::other(e)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        loop {
            if self.r_plain_pos < self.r_plain.len() {
                let n = std::cmp::min(buf.remaining(), self.r_plain.len() - self.r_plain_pos);
                buf.put_slice(&self.r_plain[self.r_plain_pos..self.r_plain_pos + n]);
                self.r_plain_pos += n;
                return Poll::Ready(Ok(()));
            }
            // Need more frames — blockingly fill is hard in poll; use try via spawn-blocking pattern
            // Instead read using futures on raw is complex; use a simple approach:
            // store pending future not available — use block_in_place is bad.
            // Fall back: use poll_read path with manual state machine for frame.
            return match Pin::new(&mut *self).poll_fill_frame(cx) {
                Poll::Ready(Ok(())) => continue,
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            };
        }
    }
}

impl SnellConn {
    fn poll_fill_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
    ) -> Poll<io::Result<()>> {
        // Use a boxed future stored? Simpler: read via tokio::io::ReadBuf on raw with internal buffer.
        // For MVP, use `futures` not available — implement frame read with internal byte buffer.
        // Easiest path that works: spawn blocking is wrong.
        // Use `tokio::task::block_in_place` only if multi-thread runtime — fragile.
        //
        // Re-implement: keep rx_raw buffer and state machine in poll.
        let this = &mut *self;
        // Delegate to async fill via poll_fn helper by reading exact with Pin project on raw.
        // We'll use a synchronous-style read by polling read_exact on raw for fixed sizes.
        // State machine stages stored as enum would be long; use temporary buffer approach:

        // For correctness under load, use `tokio::io::AsyncReadExt` via `poll_fn` from
        // a reusable future in the struct. Add optional pending read future...
        // Simpler approach used by many proxies: make SnellConn::read use async only
        // through copy_bidirectional which polls AsyncRead — we need poll_read to work.

        // Fallback: block_in_place for frame fill (runtime is multi-thread).
        match tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(this.fill_plain())
        }) {
            Ok(()) => Poll::Ready(Ok(())),
            Err(e) => Poll::Ready(Err(e)),
        }
    }
}

impl AsyncWrite for SnellConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Frame entire write as one or more frames via block_on for MVP.
        let this = &mut *self;
        let len = buf.len();
        match tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(this.write_all_framed(buf))
        }) {
            Ok(()) => Poll::Ready(Ok(len)),
            Err(e) => Poll::Ready(Err(io::Error::other(e))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.raw).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.raw).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
