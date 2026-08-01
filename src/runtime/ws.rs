//! Minimal WebSocket client (RFC 6455) for VMess/Trojan `ws=` transport.
//!
//! Only binary frames; client always masks. No extensions/permessage-deflate.

use crate::runtime::stream::AnyStream;
use anyhow::{Context, Result, bail};
use rand::RngCore;
use sha1::{Digest, Sha1};
use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024; // 16 MiB
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-5AB5DC65C97B";

/// Perform HTTP Upgrade and return a stream that speaks WebSocket binary frames.
pub async fn upgrade_websocket(
    mut stream: AnyStream,
    host: &str,
    port: u16,
    path: &str,
    headers: &BTreeMap<String, String>,
) -> Result<AnyStream> {
    let path = if path.is_empty() { "/" } else { path };
    let mut key = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key);
    let key_b64 = b64_std(&key);

    let host_hdr = if port == 80 || port == 443 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };

    let mut req = format!(
        "GET {path} HTTP/1.1\r\n\
Host: {host_hdr}\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Key: {key_b64}\r\n\
Sec-WebSocket-Version: 13\r\n"
    );
    for (k, v) in headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;

    // Read response headers
    let mut acc = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            bail!("websocket EOF before handshake complete");
        }
        acc.extend_from_slice(&tmp[..n]);
        if let Some(idx) = find_header_end(&acc) {
            let header = std::str::from_utf8(&acc[..idx]).context("ws handshake not utf-8")?;
            let status_line = header.lines().next().unwrap_or("");
            if !status_line.contains(" 101 ") {
                bail!("websocket upgrade failed: {status_line}");
            }
            validate_accept_header(header, &key_b64)?;
            // leftover body (should be empty normally) becomes pending WS data
            let leftover = acc[idx..].to_vec();
            return Ok(AnyStream::new(WsStream {
                inner: stream,
                pending: leftover,
                pending_pos: 0,
                read_frame_buf: Vec::new(),
                read_frame_pos: 0,
            }));
        }
        if acc.len() > 64 * 1024 {
            bail!("websocket handshake headers too large");
        }
    }
}

/// Parse `k1:v1;k2:v2` style Surge `ws-headers`.
pub fn parse_ws_headers(raw: Option<&str>) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    let Some(raw) = raw else {
        return m;
    };
    for part in raw.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((k, v)) = part.split_once(':') {
            m.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    m
}

struct WsStream {
    inner: AnyStream,
    pending: Vec<u8>,
    pending_pos: usize,
    /// Decoded payload waiting to be returned to reader.
    read_frame_buf: Vec<u8>,
    read_frame_pos: usize,
}

impl WsStream {
    async fn write_binary(&mut self, data: &[u8]) -> io::Result<()> {
        // Client frames must be masked
        let mut mask = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut mask);
        let mut frame = Vec::with_capacity(14 + data.len());
        frame.push(0x82); // FIN + binary
        let len = data.len();
        if len < 126 {
            frame.push(0x80 | (len as u8));
        } else if len <= 65535 {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, b) in data.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.inner.write_all(&frame).await
    }

    async fn read_binary_frame(&mut self) -> io::Result<Vec<u8>> {
        loop {
            // Ensure we have header
            while self.pending.len() - self.pending_pos < 2 {
                self.fill_pending().await?;
            }
            let b0 = self.pending[self.pending_pos];
            let b1 = self.pending[self.pending_pos + 1];
            let opcode = b0 & 0x0f;
            let masked = (b1 & 0x80) != 0;
            let mut len = (b1 & 0x7f) as usize;
            let mut hdr = 2usize;
            if len == 126 {
                while self.pending.len() - self.pending_pos < 4 {
                    self.fill_pending().await?;
                }
                len = u16::from_be_bytes([
                    self.pending[self.pending_pos + 2],
                    self.pending[self.pending_pos + 3],
                ]) as usize;
                hdr = 4;
            } else if len == 127 {
                while self.pending.len() - self.pending_pos < 10 {
                    self.fill_pending().await?;
                }
                let mut b = [0u8; 8];
                b.copy_from_slice(&self.pending[self.pending_pos + 2..self.pending_pos + 10]);
                len = u64::from_be_bytes(b) as usize;
                hdr = 10;
            }
            let mask_len = if masked { 4 } else { 0 };
            if len > MAX_FRAME_SIZE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("websocket frame too large: {len}"),
                ));
            }
            let total = hdr + mask_len + len;
            while self.pending.len() - self.pending_pos < total {
                self.fill_pending().await?;
            }
            let start = self.pending_pos + hdr;
            let mask = if masked {
                let mut m = [0u8; 4];
                m.copy_from_slice(&self.pending[start..start + 4]);
                m
            } else {
                [0u8; 4]
            };
            let payload_off = start + mask_len;
            let mut payload = self.pending[payload_off..payload_off + len].to_vec();
            if masked {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask[i % 4];
                }
            }
            self.pending_pos += total;
            if self.pending_pos >= self.pending.len() {
                self.pending.clear();
                self.pending_pos = 0;
            }

            match opcode {
                0x0 | 0x2 => return Ok(payload), // continuation / binary
                0x1 => return Ok(payload),       // text — treat as data
                0x8 => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "websocket close",
                    ));
                }
                0x9 => {
                    // ping -> pong
                    let _ = self.write_control(0xA, &payload).await;
                }
                0xA => {} // pong
                _ => {}
            }
        }
    }

    async fn write_control(&mut self, opcode: u8, data: &[u8]) -> io::Result<()> {
        let mut mask = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut mask);
        let mut frame = vec![0x80 | opcode, 0x80 | (data.len() as u8)];
        frame.extend_from_slice(&mask);
        for (i, b) in data.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.inner.write_all(&frame).await
    }

    async fn fill_pending(&mut self) -> io::Result<()> {
        let mut tmp = [0u8; 4096];
        let n = self.inner.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "websocket EOF",
            ));
        }
        if self.pending_pos > 0 {
            self.pending.drain(..self.pending_pos);
            self.pending_pos = 0;
        }
        self.pending.extend_from_slice(&tmp[..n]);
        Ok(())
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let data = buf.to_vec();
        match tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(self.write_binary(&data))
        }) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(e) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        // best-effort close frame
        let _ = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(self.write_control(0x8, &[]))
        });
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncRead for WsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.read_frame_pos < self.read_frame_buf.len() {
                let n = std::cmp::min(
                    buf.remaining(),
                    self.read_frame_buf.len() - self.read_frame_pos,
                );
                buf.put_slice(&self.read_frame_buf[self.read_frame_pos..self.read_frame_pos + n]);
                self.read_frame_pos += n;
                return Poll::Ready(Ok(()));
            }
            match tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(self.read_binary_frame())
            }) {
                Ok(frame) => {
                    self.read_frame_buf = frame;
                    self.read_frame_pos = 0;
                    if self.read_frame_buf.is_empty() {
                        continue;
                    }
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

fn validate_accept_header(header: &str, client_key_b64: &str) -> Result<()> {
    let expected = {
        let mut h = Sha1::new();
        h.update(client_key_b64.as_bytes());
        h.update(WS_GUID.as_bytes());
        b64_std(&h.finalize())
    };
    for line in header.lines().skip(1) {
        if let Some(val) = line.strip_prefix("Sec-WebSocket-Accept:") {
            let val = val.trim();
            if val == expected {
                return Ok(());
            }
            bail!("websocket Sec-WebSocket-Accept mismatch");
        }
        if let Some(val) = line.strip_prefix("sec-websocket-accept:") {
            let val = val.trim();
            if val == expected {
                return Ok(());
            }
            bail!("websocket Sec-WebSocket-Accept mismatch");
        }
    }
    bail!("websocket missing Sec-WebSocket-Accept header");
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn b64_std(input: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(T[((n >> 6) & 63) as usize] as char);
        out.push(T[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(T[((n >> 6) & 63) as usize] as char);
        out.push('=');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_headers() {
        let h = parse_ws_headers(Some("Host: example.com;User-Agent: surge"));
        assert_eq!(h.get("Host").map(String::as_str), Some("example.com"));
    }
}
