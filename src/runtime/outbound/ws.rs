//! Minimal WebSocket client (RFC 6455) for VMess/Trojan `ws=` transport.
//!
//! Only binary frames; client always masks. No extensions/permessage-deflate.

use crate::runtime::stream::AnyStream;
use anyhow::{Context, Result, bail};
use rand::Rng;
use sha1::{Digest, Sha1};
use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024; // 16 MiB
const WRITE_FRAME_SIZE: usize = 16 * 1024;
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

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
    rand::rng().fill_bytes(&mut key);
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
                read_frame: None,
                read_control: Vec::new(),
                read_closed: false,
                write_pending: Vec::new(),
                close_sent: false,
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
    read_frame: Option<ReadFrame>,
    read_control: Vec<u8>,
    read_closed: bool,
    write_pending: Vec<u8>,
    close_sent: bool,
}

struct ReadFrame {
    opcode: u8,
    remaining: usize,
    masked: bool,
    mask: [u8; 4],
    mask_offset: usize,
}

impl WsStream {
    fn poll_write_pending(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        while !self.write_pending.is_empty() {
            let frame = std::mem::take(&mut self.write_pending);
            match Pin::new(&mut self.inner).poll_write(cx, &frame) {
                Poll::Ready(Ok(0)) => {
                    self.write_pending = frame;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "websocket write zero",
                    )));
                }
                Poll::Ready(Ok(written)) => {
                    if written < frame.len() {
                        self.write_pending.extend_from_slice(&frame[written..]);
                    }
                }
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => {
                    self.write_pending = frame;
                    return Poll::Pending;
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn compact_pending(&mut self) {
        if self.pending_pos == self.pending.len() {
            self.pending.clear();
            self.pending_pos = 0;
        } else if self.pending_pos >= 4096 {
            self.pending.drain(..self.pending_pos);
            self.pending_pos = 0;
        }
    }

    fn try_start_read_frame(&mut self) -> io::Result<bool> {
        let available = &self.pending[self.pending_pos..];
        if available.len() < 2 {
            return Ok(false);
        }

        let fin = (available[0] & 0x80) != 0;
        let opcode = available[0] & 0x0f;
        let masked = (available[1] & 0x80) != 0;
        let mut payload_len = (available[1] & 0x7f) as usize;
        let mut header_len = 2;
        if payload_len == 126 {
            if available.len() < 4 {
                return Ok(false);
            }
            payload_len = u16::from_be_bytes([available[2], available[3]]) as usize;
            header_len = 4;
        } else if payload_len == 127 {
            if available.len() < 10 {
                return Ok(false);
            }
            let mut encoded_len = [0u8; 8];
            encoded_len.copy_from_slice(&available[2..10]);
            let encoded_len = u64::from_be_bytes(encoded_len);
            payload_len = usize::try_from(encoded_len).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "websocket frame length overflow",
                )
            })?;
            header_len = 10;
        }
        if payload_len > MAX_FRAME_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("websocket frame too large: {payload_len}"),
            ));
        }
        if opcode >= 0x08 && (!fin || payload_len > 125) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid fragmented or oversized websocket control frame",
            ));
        }

        let mask_len = usize::from(masked) * 4;
        if available.len() < header_len + mask_len {
            return Ok(false);
        }
        let mask = if masked {
            let mut mask = [0u8; 4];
            mask.copy_from_slice(&available[header_len..header_len + 4]);
            mask
        } else {
            [0u8; 4]
        };
        self.pending_pos += header_len + mask_len;
        self.compact_pending();
        self.read_frame = Some(ReadFrame {
            opcode,
            remaining: payload_len,
            masked,
            mask,
            mask_offset: 0,
        });
        Ok(true)
    }

    fn consume_read_frame(&mut self, buf: &mut ReadBuf<'_>) -> (bool, Option<u8>) {
        let Some(frame) = self.read_frame.as_ref() else {
            return (false, None);
        };
        if frame.remaining == 0 {
            let opcode = frame.opcode;
            self.read_frame = None;
            return (false, Some(opcode));
        }

        let available = self.pending.len().saturating_sub(self.pending_pos);
        let is_data = frame.opcode <= 0x02;
        let output_capacity = if is_data { buf.remaining() } else { usize::MAX };
        let consumed = frame.remaining.min(available).min(output_capacity);
        if consumed == 0 {
            return (false, None);
        }

        let start = self.pending_pos;
        let end = start + consumed;
        if frame.masked {
            let mask = frame.mask;
            let offset = frame.mask_offset;
            for (index, byte) in self.pending[start..end].iter_mut().enumerate() {
                *byte ^= mask[(offset + index) % 4];
            }
        }
        if is_data {
            buf.put_slice(&self.pending[start..end]);
        } else {
            self.read_control
                .extend_from_slice(&self.pending[start..end]);
        }
        self.pending_pos = end;
        let frame = self.read_frame.as_mut().expect("active websocket frame");
        frame.remaining -= consumed;
        frame.mask_offset += consumed;
        let completed = (frame.remaining == 0).then_some(frame.opcode);
        if completed.is_some() {
            self.read_frame = None;
        }
        self.compact_pending();
        (is_data, completed)
    }
}

fn encode_client_frame(opcode: u8, data: &[u8]) -> Vec<u8> {
    let mut mask = [0u8; 4];
    rand::rng().fill_bytes(&mut mask);
    let mut frame = Vec::with_capacity(14 + data.len());
    frame.push(0x80 | opcode);
    if data.len() < 126 {
        frame.push(0x80 | data.len() as u8);
    } else if data.len() <= u16::MAX as usize {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(data.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (index, byte) in data.iter().enumerate() {
        frame.push(byte ^ mask[index % 4]);
    }
    frame
}

impl AsyncWrite for WsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.poll_write_pending(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        if self.close_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "websocket is closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let accepted = buf.len().min(WRITE_FRAME_SIZE);
        self.write_pending = encode_client_frame(0x02, &buf[..accepted]);
        match self.poll_write_pending(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(accepted)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.poll_write_pending(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.poll_write_pending(cx) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }
        if !self.close_sent {
            self.write_pending = encode_client_frame(0x08, &[]);
            self.close_sent = true;
            match self.poll_write_pending(cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncRead for WsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if let Poll::Ready(Err(error)) = self.poll_write_pending(cx) {
                return Poll::Ready(Err(error));
            }
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if self.read_closed {
                return Poll::Ready(Ok(()));
            }

            if self.read_frame.is_none() {
                match self.try_start_read_frame() {
                    Ok(true) => {}
                    Ok(false) => {
                        let mut tmp = [0u8; 4096];
                        let mut read_buf = ReadBuf::new(&mut tmp);
                        match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                            Poll::Ready(Ok(())) if read_buf.filled().is_empty() => {
                                if self.pending_pos < self.pending.len() {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "websocket EOF in frame header",
                                    )));
                                }
                                self.read_closed = true;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Ok(())) => {
                                self.compact_pending();
                                self.pending.extend_from_slice(read_buf.filled());
                                continue;
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    Err(error) => return Poll::Ready(Err(error)),
                }
            }

            let (wrote_data, completed) = self.consume_read_frame(buf);
            if let Some(opcode) = completed {
                match opcode {
                    0x08 => {
                        self.read_control.clear();
                        self.read_closed = true;
                        return Poll::Ready(Ok(()));
                    }
                    0x09 => {
                        let payload = std::mem::take(&mut self.read_control);
                        self.write_pending
                            .extend_from_slice(&encode_client_frame(0x0a, &payload));
                        if let Poll::Ready(Err(error)) = self.poll_write_pending(cx) {
                            return Poll::Ready(Err(error));
                        }
                    }
                    0x0a => self.read_control.clear(),
                    _ => self.read_control.clear(),
                }
            }
            if wrote_data {
                return Poll::Ready(Ok(()));
            }

            let mut tmp = [0u8; 4096];
            let mut read_buf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) if read_buf.filled().is_empty() => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "websocket EOF in frame payload",
                    )));
                }
                Poll::Ready(Ok(())) => {
                    self.compact_pending();
                    self.pending.extend_from_slice(read_buf.filled());
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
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
        if let Some((name, val)) = line.split_once(':')
            && name.eq_ignore_ascii_case("Sec-WebSocket-Accept")
        {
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
    use std::task::Waker;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn websocket_stream(inner: AnyStream) -> WsStream {
        WsStream {
            inner,
            pending: Vec::new(),
            pending_pos: 0,
            read_frame: None,
            read_control: Vec::new(),
            read_closed: false,
            write_pending: Vec::new(),
            close_sent: false,
        }
    }

    #[test]
    fn parse_headers() {
        let h = parse_ws_headers(Some("Host: example.com;User-Agent: surge"));
        assert_eq!(h.get("Host").map(String::as_str), Some("example.com"));
    }

    #[test]
    fn validates_standard_accept_header_case_insensitively() {
        let mut hash = Sha1::new();
        hash.update(b"dGhlIHNhbXBsZSBub25jZQ==");
        hash.update(WS_GUID.as_bytes());
        assert_eq!(b64_std(&hash.finalize()), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        validate_accept_header(
            "HTTP/1.1 101 Switching Protocols\r\nSec-Websocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
            "dGhlIHNhbXBsZSBub25jZQ==",
        )
        .unwrap();
    }

    #[test]
    fn read_poll_yields_when_transport_has_no_data() {
        let (client, _server) = tokio::io::duplex(64);
        let mut stream = websocket_stream(AnyStream::new(client));
        let mut output = [0u8; 16];
        let mut read_buf = ReadBuf::new(&mut output);
        let waker = Waker::noop();
        let mut context = TaskContext::from_waker(waker);

        assert!(matches!(
            Pin::new(&mut stream).poll_read(&mut context, &mut read_buf),
            Poll::Pending
        ));
        assert!(read_buf.filled().is_empty());
    }

    #[test]
    fn write_poll_buffers_frame_when_transport_backpressures() {
        let (client, _server) = tokio::io::duplex(4);
        let mut stream = websocket_stream(AnyStream::new(client));
        let waker = Waker::noop();
        let mut context = TaskContext::from_waker(waker);

        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut context, b"payload"),
            Poll::Ready(Ok(7))
        ));
        assert!(!stream.write_pending.is_empty());
        assert!(stream.write_pending.len() <= WRITE_FRAME_SIZE + 14);
    }

    #[test]
    fn write_poll_accepts_large_input_in_bounded_frames() {
        let (client, _server) = tokio::io::duplex(4);
        let mut stream = websocket_stream(AnyStream::new(client));
        let payload = vec![0x5a; WRITE_FRAME_SIZE * 4];
        let waker = Waker::noop();
        let mut context = TaskContext::from_waker(waker);

        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut context, &payload),
            Poll::Ready(Ok(WRITE_FRAME_SIZE))
        ));
        assert!(stream.write_pending.len() <= WRITE_FRAME_SIZE + 14);
    }

    #[tokio::test]
    async fn reads_consecutive_server_binary_frames() {
        let (client, mut server) = tokio::io::duplex(64);
        let mut stream = websocket_stream(AnyStream::new(client));
        server.write_all(b"\x82\x03one\x82\x03two").await.unwrap();
        server.shutdown().await.unwrap();

        let mut output = Vec::new();
        stream.read_to_end(&mut output).await.unwrap();
        assert_eq!(output, b"onetwo");
    }

    #[tokio::test]
    async fn streams_large_server_frames_through_a_bounded_input_buffer() {
        let (client, mut server) = tokio::io::duplex(4096);
        let mut stream = websocket_stream(AnyStream::new(client));
        let payload = vec![0x41; WRITE_FRAME_SIZE * 4];
        let mut frame = vec![0x82, 127];
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        frame.extend_from_slice(&payload);
        let writer = tokio::spawn(async move {
            server.write_all(&frame).await.unwrap();
            server.shutdown().await.unwrap();
        });

        let mut first = vec![0; 1024];
        stream.read_exact(&mut first).await.unwrap();
        assert_eq!(first, &payload[..1024]);
        assert!(stream.pending.len().saturating_sub(stream.pending_pos) <= 4096);

        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, payload[1024..]);
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn writes_masked_client_binary_frame() {
        let (client, mut server) = tokio::io::duplex(64);
        let mut stream = websocket_stream(AnyStream::new(client));
        stream.write_all(b"payload").await.unwrap();

        let mut frame = [0u8; 13];
        server.read_exact(&mut frame).await.unwrap();
        assert_eq!(frame[0], 0x82);
        assert_eq!(frame[1], 0x80 | 7);
        let mask: [u8; 4] = frame[2..6].try_into().unwrap();
        for (index, byte) in frame[6..].iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
        assert_eq!(&frame[6..], b"payload");
    }
}
