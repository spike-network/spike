//! Bounded WebSocket byte-stream carrier (RFC 6455).
//!
//! Only binary frames; client always masks. No extensions/permessage-deflate.

use anyhow::{Context, Result, bail};
use rand::Rng;
use sha1::{Digest, Sha1};
use spike_transport::AnyStream;
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024; // 16 MiB
const WRITE_FRAME_SIZE: usize = 16 * 1024;
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// Upper bound for the Upgrade request/response exchange, so a server that
/// accepts TCP but never answers fails visibly instead of stalling the dial.
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// A proxy's `ws=true` carrier settings, borrowed from its profile
/// definition.
#[derive(Clone, Copy, Debug)]
pub struct WsSettings<'a> {
    /// Request path; `None` is `/`.
    pub path: Option<&'a str>,
    /// Raw `ws-headers` value.
    pub headers: Option<&'a str>,
    pub http_upgrade: bool,
}

impl<'a> WsSettings<'a> {
    /// The settings when `enabled` (the profile's `ws` flag) is set.
    pub fn when(
        enabled: bool,
        path: Option<&'a str>,
        headers: Option<&'a str>,
        http_upgrade: bool,
    ) -> Option<Self> {
        enabled.then_some(Self {
            path,
            headers,
            http_upgrade,
        })
    }

    /// Runs the Upgrade handshake for `host:port` over `stream`.
    pub async fn upgrade(self, stream: AnyStream, host: &str, port: u16) -> Result<AnyStream> {
        let headers = parse_ws_headers(self.headers)?;
        upgrade_transport(
            stream,
            host,
            port,
            self.path.unwrap_or("/"),
            &headers,
            self.http_upgrade,
        )
        .await
    }
}

/// The `ws=true` carrier. With `http_upgrade` (`ws-http-upgrade=true`) the
/// same Upgrade handshake is followed by raw bytes instead of WebSocket frames.
pub async fn upgrade_transport(
    stream: AnyStream,
    host: &str,
    port: u16,
    path: &str,
    headers: &[[String; 2]],
    http_upgrade: bool,
) -> Result<AnyStream> {
    if http_upgrade {
        let (stream, leftover) = bounded_handshake(stream, host, port, path, headers, None).await?;
        Ok(if leftover.is_empty() {
            stream
        } else {
            AnyStream::new(crate::runtime::transport::PrefixedStream::new(
                stream, leftover,
            ))
        })
    } else {
        upgrade_websocket(stream, host, port, path, headers).await
    }
}

/// Perform HTTP Upgrade and return a stream that speaks WebSocket binary frames.
pub async fn upgrade_websocket(
    stream: AnyStream,
    host: &str,
    port: u16,
    path: &str,
    headers: &[[String; 2]],
) -> Result<AnyStream> {
    let mut key = [0u8; 16];
    rand::rng().fill_bytes(&mut key);
    let key_b64 = b64_std(&key);
    let (stream, leftover) =
        bounded_handshake(stream, host, port, path, headers, Some(&key_b64)).await?;
    // Leftover bytes (normally none) are the first WebSocket frames.
    Ok(AnyStream::new(WsStream {
        inner: stream,
        pending: leftover,
        pending_pos: 0,
        read_frame: None,
        read_control: Vec::new(),
        read_closed: false,
        write_pending: Vec::new(),
        write_pending_pos: 0,
        close_sent: false,
        fragmented: false,
        control_flush_pending: false,
    }))
}

async fn bounded_handshake(
    stream: AnyStream,
    host: &str,
    port: u16,
    path: &str,
    headers: &[[String; 2]],
    websocket_key: Option<&str>,
) -> Result<(AnyStream, Vec<u8>)> {
    let kind = if websocket_key.is_some() {
        "WebSocket"
    } else {
        "HTTPUpgrade"
    };
    tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        handshake(stream, host, port, path, headers, websocket_key),
    )
    .await
    .map_err(|_| {
        anyhow::anyhow!(
            "{kind} handshake with {host}:{port} timed out after {}s",
            HANDSHAKE_TIMEOUT.as_secs()
        )
    })?
}

/// Send the Upgrade request and validate the 101 response. A WebSocket
/// handshake carries `websocket_key`; HTTPUpgrade omits the key and accept.
async fn handshake(
    mut stream: AnyStream,
    host: &str,
    port: u16,
    path: &str,
    headers: &[[String; 2]],
    websocket_key: Option<&str>,
) -> Result<(AnyStream, Vec<u8>)> {
    let path = if path.is_empty() { "/" } else { path };
    if !path.starts_with('/') || path.parse::<http::uri::PathAndQuery>().is_err() {
        bail!("Invalid WebSocket handshake path");
    }
    crate::profile::serialize_websocket_headers(headers).map_err(anyhow::Error::msg)?;

    let authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    // HTTPUpgrade servers commonly compare Host exactly against a bare host
    // name and their clients omit the port, so that mode sends it bare.
    let default_host = if websocket_key.is_none() || port == 80 || port == 443 {
        authority
    } else {
        format!("{authority}:{port}")
    };
    let host_hdr = headers
        .iter()
        .rev()
        .find(|[name, _]| name.eq_ignore_ascii_case("host"))
        .map(|[_, value]| value.as_str())
        .unwrap_or(&default_host);
    http::HeaderValue::from_str(host_hdr).context("Invalid WebSocket Host header")?;

    let mut req = format!(
        "GET {path} HTTP/1.1\r\n\
Host: {host_hdr}\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n"
    );
    if let Some(key) = websocket_key {
        req.push_str("Sec-WebSocket-Key: ");
        req.push_str(key);
        req.push_str("\r\nSec-WebSocket-Version: 13\r\n");
    }
    for [k, v] in headers {
        if k.eq_ignore_ascii_case("host") {
            continue;
        }
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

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
            if idx > 64 * 1024 {
                bail!("websocket handshake headers too large");
            }
            let header = std::str::from_utf8(&acc[..idx]).context("ws handshake not utf-8")?;
            let status_line = header.lines().next().unwrap_or("");
            let mut status = status_line.split_whitespace();
            let version = status.next().unwrap_or("");
            let code = status.next().unwrap_or("");
            if !version.starts_with("HTTP/1.") || code != "101" {
                let mode = if websocket_key.is_some() {
                    "websocket"
                } else {
                    "HTTPUpgrade"
                };
                match code.parse::<u16>() {
                    Ok(code) => bail!("{mode} upgrade rejected with HTTP status {code}"),
                    Err(_) => bail!("{mode} upgrade rejected with a malformed status line"),
                }
            }
            if let Some(key) = websocket_key {
                validate_accept_header(header, key)?;
            }
            for (name, token) in [("Upgrade", "websocket"), ("Connection", "upgrade")] {
                if !header.lines().skip(1).any(|line| {
                    line.split_once(':').is_some_and(|(key, value)| {
                        key.eq_ignore_ascii_case(name)
                            && value
                                .split(',')
                                .any(|part| part.trim().eq_ignore_ascii_case(token))
                    })
                }) {
                    bail!("websocket missing upgrade response header");
                }
            }
            let leftover = acc[idx..].to_vec();
            return Ok((stream, leftover));
        }
        if acc.len() > 64 * 1024 {
            bail!("websocket handshake headers too large");
        }
    }
}

/// Parse ordered pipe-separated handshake headers without expanding templates.
pub fn parse_ws_headers(raw: Option<&str>) -> Result<Vec<[String; 2]>> {
    crate::profile::parse_websocket_headers(raw.unwrap_or("")).map_err(anyhow::Error::msg)
}

struct WsStream {
    inner: AnyStream,
    pending: Vec<u8>,
    pending_pos: usize,
    read_frame: Option<ReadFrame>,
    read_control: Vec<u8>,
    read_closed: bool,
    write_pending: Vec<u8>,
    write_pending_pos: usize,
    close_sent: bool,
    fragmented: bool,
    control_flush_pending: bool,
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
        while self.write_pending_pos < self.write_pending.len() {
            match Pin::new(&mut self.inner)
                .poll_write(cx, &self.write_pending[self.write_pending_pos..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "websocket write zero",
                    )));
                }
                Poll::Ready(Ok(written)) => {
                    self.write_pending_pos += written;
                }
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => {
                    return Poll::Pending;
                }
            }
        }
        self.write_pending.clear();
        self.write_pending_pos = 0;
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
        if available[0] & 0x70 != 0 || masked || !matches!(opcode, 0 | 2 | 8..=10) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid websocket server frame",
            ));
        }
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
        if opcode == 0 && !self.fragmented || opcode == 2 && self.fragmented {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid websocket continuation",
            ));
        }
        if opcode <= 2 {
            self.fragmented = !fin;
        }
        if opcode == 8 && payload_len == 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid websocket close payload",
            ));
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
        self.write_pending_pos = 0;
        match self.poll_write_pending(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(accepted)),
            Poll::Ready(Err(error)) => {
                if error.kind() == io::ErrorKind::Interrupted {
                    if self.write_pending_pos == 0 {
                        self.write_pending.clear();
                        Poll::Ready(Err(error))
                    } else {
                        Poll::Ready(Ok(accepted))
                    }
                } else {
                    Poll::Ready(Err(error))
                }
            }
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
            self.write_pending_pos = 0;
            self.close_sent = true;
            match self.poll_write_pending(cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
        }
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

impl AsyncRead for WsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            // Do not read another control frame until its reply has reached the
            // transport. This bounds queued replies under a slow writer.
            if self.control_flush_pending {
                match self.as_mut().poll_flush(cx) {
                    Poll::Ready(Ok(())) => self.control_flush_pending = false,
                    other => return other,
                }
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
                        let payload = std::mem::take(&mut self.read_control);
                        if !self.close_sent {
                            self.write_pending
                                .extend_from_slice(&encode_client_frame(0x08, &payload));
                            self.close_sent = true;
                            self.control_flush_pending = true;
                        }
                        self.read_closed = true;
                    }
                    0x09 => {
                        let payload = std::mem::take(&mut self.read_control);
                        if !self.close_sent {
                            self.write_pending
                                .extend_from_slice(&encode_client_frame(0x0a, &payload));
                            self.control_flush_pending = true;
                        }
                    }
                    0x0a => self.read_control.clear(),
                    _ => self.read_control.clear(),
                }
            }
            if wrote_data {
                return Poll::Ready(Ok(()));
            }
            if completed.is_some() {
                continue;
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
            write_pending_pos: 0,
            close_sent: false,
            fragmented: false,
            control_flush_pending: false,
        }
    }

    #[test]
    fn parse_headers() {
        let h = parse_ws_headers(Some("Host: example.test|User-Agent: mock-agent")).unwrap();
        assert_eq!(h[0], ["Host", "example.test"]);
        assert_eq!(h[1], ["User-Agent", "mock-agent"]);
    }

    #[tokio::test]
    async fn pipe_headers_reach_tcp_handshake_in_order_with_one_overridden_host() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
                assert!(request.len() < 4096);
            }
            let request = String::from_utf8(request).unwrap();
            assert!(request.starts_with("GET /socket?mock=1 HTTP/1.1\r\n"));
            assert_eq!(
                request
                    .lines()
                    .filter(|line| line.to_ascii_lowercase().starts_with("host:"))
                    .count(),
                1
            );
            assert!(request.contains("Host: cover.example.test\r\n"));
            assert!(!request.contains("old.example.test"));
            assert!(
                request
                    .contains("X-Dup: first\r\nx-dup: second\r\nCookie: a=1;b=2\r\nX-Empty: \r\n")
            );
            let key = request
                .lines()
                .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
                .unwrap();
            let mut digest = Sha1::new();
            digest.update(key.as_bytes());
            digest.update(WS_GUID.as_bytes());
            let accept = b64_std(&digest.finalize());
            stream.write_all(format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").as_bytes()).await.unwrap();
        });
        let client = tokio::net::TcpStream::connect(address).await.unwrap();
        let headers = parse_ws_headers(Some("Host:old.example.test|host:cover.example.test|X-Dup:first|x-dup:second|Cookie:a=1;b=2|X-Empty:")).unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            upgrade_websocket(
                AnyStream::new(tokio::io::BufStream::new(client)),
                "origin.example.test",
                address.port(),
                "/socket?mock=1",
                &headers,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http_upgrade_relays_raw_bytes_after_a_keyless_handshake() {
        let (client, mut server) = tokio::io::duplex(4096);
        let peer = tokio::spawn(async move {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(server.read_u8().await.unwrap());
            }
            let request = String::from_utf8(request).unwrap();
            assert!(request.starts_with("GET /up HTTP/1.1\r\nHost: example.test\r\n"));
            assert!(request.contains("Upgrade: websocket\r\nConnection: Upgrade\r\n"));
            assert!(!request.contains("Sec-WebSocket"));
            // The first payload bytes may share a segment with the response.
            server
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\nearly")
                .await
                .unwrap();
            let mut echoed = [0u8; 5];
            server.read_exact(&mut echoed).await.unwrap();
            assert_eq!(&echoed, b"hello");
        });
        let mut stream = upgrade_transport(
            AnyStream::new(client),
            "example.test",
            443,
            "/up",
            &[],
            true,
        )
        .await
        .unwrap();
        let mut early = [0u8; 5];
        stream.read_exact(&mut early).await.unwrap();
        assert_eq!(&early, b"early");
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn http_upgrade_rejects_a_non_upgrade_response() {
        let (client, mut server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut request = [0u8; 256];
            let _ = server.read(&mut request).await;
            let _ = server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
        });
        let error = upgrade_transport(
            AnyStream::new(client),
            "example.test",
            443,
            "/up",
            &[],
            true,
        )
        .await
        .err()
        .unwrap();
        assert!(error.to_string().contains("upgrade rejected"), "{error}");
    }

    /// Reads one request head and returns (request line, headers).
    async fn read_request_head(
        server: &mut tokio::io::DuplexStream,
    ) -> (String, Vec<(String, String)>) {
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(server.read_u8().await.unwrap());
        }
        let request = String::from_utf8(request).unwrap();
        let mut lines = request.split("\r\n");
        let line = lines.next().unwrap().to_string();
        let headers = lines
            .filter(|line| !line.is_empty())
            .map(|line| {
                let (name, value) = line.split_once(':').unwrap();
                (name.trim().to_string(), value.trim().to_string())
            })
            .collect();
        (line, headers)
    }

    fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// The checks of a sing-box `v2rayhttpupgrade` server: exact Host when
    /// configured, path prefix, GET, and case-insensitive exact
    /// `Connection: upgrade` / `Upgrade: websocket`, answered in lowercase.
    async fn sing_box_style_server(
        mut server: tokio::io::DuplexStream,
        expected_host: &str,
        path_prefix: &str,
    ) -> Option<tokio::io::DuplexStream> {
        let (line, headers) = read_request_head(&mut server).await;
        let mut parts = line.split(' ');
        let method = parts.next().unwrap();
        let path = parts.next().unwrap();
        let status = if header(&headers, "host") != Some(expected_host) {
            Some("400 Bad Request")
        } else if !path.starts_with(path_prefix) {
            Some("404 Not Found")
        } else if method != "GET" {
            Some("405 Method Not Allowed")
        } else if !header(&headers, "connection").is_some_and(|v| v.eq_ignore_ascii_case("upgrade"))
            || !header(&headers, "upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        {
            Some("400 Bad Request")
        } else {
            None
        };
        if let Some(status) = status {
            server
                .write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes())
                .await
                .unwrap();
            return None;
        }
        server
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n")
            .await
            .unwrap();
        Some(server)
    }

    #[tokio::test]
    async fn http_upgrade_interoperates_with_sing_box_style_server_checks() {
        for (host, port, headers, expected_host) in [
            ("proxy.example.test", 8443, Vec::new(), "proxy.example.test"),
            ("2001:db8::1", 8443, Vec::new(), "[2001:db8::1]"),
            (
                "192.0.2.1",
                8080,
                vec![["Host".to_string(), "cover.example.test".to_string()]],
                "cover.example.test",
            ),
        ] {
            let (client, server) = tokio::io::duplex(4096);
            let expected = expected_host.to_string();
            let peer = tokio::spawn(async move {
                let mut server = sing_box_style_server(server, &expected, "/tunnel")
                    .await
                    .expect("handshake accepted");
                let mut payload = [0u8; 4];
                server.read_exact(&mut payload).await.unwrap();
                server.write_all(&payload).await.unwrap();
            });
            let mut stream = upgrade_transport(
                AnyStream::new(client),
                host,
                port,
                "/tunnel/sub?ed=2048",
                &headers,
                true,
            )
            .await
            .unwrap();
            stream.write_all(b"ping").await.unwrap();
            stream.flush().await.unwrap();
            let mut echoed = [0u8; 4];
            stream.read_exact(&mut echoed).await.unwrap();
            assert_eq!(&echoed, b"ping");
            peer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn http_upgrade_reports_the_rejecting_status_code() {
        for (path, code) in [("/other", "404"), ("/tunnel", "400")] {
            let (client, server) = tokio::io::duplex(4096);
            let peer = tokio::spawn(async move {
                // A port in Host fails the exact-host check of the second case.
                assert!(
                    sing_box_style_server(server, "proxy.example.test", "/tunnel")
                        .await
                        .is_none()
                );
            });
            let headers = if code == "400" {
                vec![["Host".to_string(), "proxy.example.test:8443".to_string()]]
            } else {
                Vec::new()
            };
            let error = upgrade_transport(
                AnyStream::new(client),
                "proxy.example.test",
                8443,
                path,
                &headers,
                true,
            )
            .await
            .err()
            .unwrap()
            .to_string();
            assert!(
                error.contains(&format!(
                    "HTTPUpgrade upgrade rejected with HTTP status {code}"
                )),
                "{error}"
            );
            peer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn http_upgrade_interoperates_with_mihomo_style_raw_upgrade() {
        // Without Sec-WebSocket-Key the server treats the request as raw
        // HTTPUpgrade, answers in lowercase, and may coalesce payload bytes.
        let (client, mut server) = tokio::io::duplex(4096);
        let peer = tokio::spawn(async move {
            let (line, headers) = read_request_head(&mut server).await;
            assert_eq!(line, "GET /mihomo HTTP/1.1");
            assert!(header(&headers, "sec-websocket-key").is_none());
            assert!(header(&headers, "sec-websocket-version").is_none());
            assert_eq!(header(&headers, "host"), Some("proxy.example.test"));
            assert_eq!(header(&headers, "user-agent"), Some("mock-agent"));
            server
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: upgrade\r\n\r\nfirst")
                .await
                .unwrap();
            let mut payload = [0u8; 6];
            server.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"second");
        });
        let mut stream = upgrade_transport(
            AnyStream::new(client),
            "proxy.example.test",
            2053,
            "/mihomo",
            &[["User-Agent".to_string(), "mock-agent".to_string()]],
            true,
        )
        .await
        .unwrap();
        let mut first = [0u8; 5];
        stream.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"first");
        stream.write_all(b"second").await.unwrap();
        stream.flush().await.unwrap();
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn websocket_default_host_brackets_ipv6_and_keeps_non_default_ports() {
        let (client, mut server) = tokio::io::duplex(4096);
        let peer = tokio::spawn(async move {
            let (_, headers) = read_request_head(&mut server).await;
            assert_eq!(header(&headers, "host"), Some("[2001:db8::1]:8443"));
        });
        let _ =
            upgrade_transport(AnyStream::new(client), "2001:db8::1", 8443, "/", &[], false).await;
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn invalid_handshake_fields_fail_before_network_io() {
        for (host, path, headers) in [
            ("example.test", "relative", Vec::new()),
            ("example.test", "/socket\r\nInjected: bad", Vec::new()),
            ("example.test\r\nInjected: bad", "/", Vec::new()),
            (
                "example.test",
                "/",
                vec![["X-Test".into(), "mock-secret\r\nInjected: bad".into()]],
            ),
            (
                "example.test",
                "/",
                vec![["Connection".into(), "close".into()]],
            ),
        ] {
            let (client, _server) = tokio::io::duplex(64);
            let error = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                upgrade_websocket(AnyStream::new(client), host, 443, path, &headers),
            )
            .await
            .unwrap()
            .err()
            .unwrap();
            assert!(!error.to_string().contains("mock-secret"));
        }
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

    #[tokio::test]
    async fn fragmented_binary_with_coalesced_control_frames_is_incremental() {
        let (client, mut server) = tokio::io::duplex(256);
        let mut stream = websocket_stream(AnyStream::new(tokio::io::BufStream::new(client)));
        server
            .write_all(b"\x02\x03one\x89\x01?\x8a\x00\x80\x03two")
            .await
            .unwrap();
        let mut output = [0; 6];
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            stream.read_exact(&mut output),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&output, b"onetwo");
        let mut pong = [0; 7];
        server.read_exact(&mut pong).await.unwrap();
        assert_eq!(pong[0], 0x8a);
        assert_eq!(pong[1], 0x81);
        assert_eq!(pong[6] ^ pong[2], b'?');
    }

    #[tokio::test]
    async fn close_reply_is_flushed_before_eof() {
        let (client, mut server) = tokio::io::duplex(256);
        let mut stream = websocket_stream(AnyStream::new(tokio::io::BufStream::new(client)));
        server.write_all(b"\x88\x02\x03\xe8").await.unwrap();
        assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
        let mut close = [0; 8];
        server.read_exact(&mut close).await.unwrap();
        assert_eq!(close[0], 0x88);
        assert_eq!([close[6] ^ close[2], close[7] ^ close[3]], [3, 232]);
    }

    #[tokio::test]
    async fn rejects_invalid_frames_and_truncated_payloads() {
        for data in [
            b"\xc2\x00".as_slice(),
            b"\x82\x80",
            b"\x80\x00",
            b"\x81\x00",
            b"\x09\x00",
            b"\x88\x01x",
            b"\x82\x03x",
        ] {
            let (client, mut server) = tokio::io::duplex(64);
            let mut stream = websocket_stream(AnyStream::new(client));
            server.write_all(data).await.unwrap();
            server.shutdown().await.unwrap();
            assert!(stream.read_to_end(&mut Vec::new()).await.is_err());
        }
    }

    #[tokio::test]
    async fn ping_flood_backpressures_without_unbounded_replies() {
        let (client, mut server) = tokio::io::duplex(64);
        let mut stream = websocket_stream(AnyStream::new(client));
        server.write_all(&[0x89, 0].repeat(32)).await.unwrap();
        let waker = Waker::noop();
        let mut context = TaskContext::from_waker(waker);
        let mut output = [0; 1];
        let mut buf = ReadBuf::new(&mut output);
        for _ in 0..10 {
            assert!(
                Pin::new(&mut stream)
                    .poll_read(&mut context, &mut buf)
                    .is_pending()
            );
            assert!(stream.write_pending.len() <= 6);
            assert!(stream.pending.len() <= 4096);
        }
    }

    #[tokio::test]
    async fn cancelled_upgrade_drops_the_transport() {
        let (client, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(upgrade_websocket(
            AnyStream::new(client),
            "cdn.example.test",
            443,
            "/carrier",
            &[],
        ));
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(server.read_u8().await.unwrap());
        }
        task.abort();
        assert!(matches!(task.await, Err(error) if error.is_cancelled()));
        assert_eq!(server.read(&mut [0; 1]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn ping_after_local_shutdown_is_ignored_without_broken_pipe() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (client, mut server) = tokio::io::duplex(256);
            let mut stream = websocket_stream(AnyStream::new(client));

            // Client initiates half-close (sends Close frame and shuts down inner writer).
            stream.shutdown().await.unwrap();
            let mut close = [0u8; 6];
            server.read_exact(&mut close).await.unwrap();
            assert_eq!(close[0], 0x88);

            // Server sends a Ping, remaining binary data, then Close.
            server
                .write_all(b"\x89\x02hi\x82\x02ok\x88\x00")
                .await
                .unwrap();
            server.shutdown().await.unwrap();

            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"ok");
        })
        .await
        .expect("ws post-shutdown ping test timed out");
    }

    #[tokio::test]
    async fn eintr_mid_frame_preserves_remaining_bytes_without_corrupting_frame() {
        struct EintrMidFrame {
            inner: tokio::io::DuplexStream,
            allow_before_eintr: usize,
            injected: bool,
        }
        impl AsyncRead for EintrMidFrame {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for EintrMidFrame {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if !self.injected {
                    if self.allow_before_eintr == 0 {
                        self.injected = true;
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::Interrupted)));
                    }
                    let limit = buf.len().min(self.allow_before_eintr);
                    let res = Pin::new(&mut self.inner).poll_write(cx, &buf[..limit]);
                    if let Poll::Ready(Ok(n)) = res {
                        self.allow_before_eintr -= n;
                    }
                    return res;
                }
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (client, mut server) = tokio::io::duplex(256);
            let mut stream = websocket_stream(AnyStream::new(EintrMidFrame {
                inner: client,
                allow_before_eintr: 4,
                injected: false,
            }));

            stream.write_all(b"payload").await.unwrap();
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();

            let mut frame = [0u8; 13];
            server.read_exact(&mut frame).await.unwrap();
            assert_eq!(frame[0], 0x82);
            assert_eq!(frame[1], 0x80 | 7);
            let mask: [u8; 4] = frame[2..6].try_into().unwrap();
            for (index, byte) in frame[6..].iter_mut().enumerate() {
                *byte ^= mask[index % 4];
            }
            assert_eq!(&frame[6..], b"payload");
        })
        .await
        .expect("ws EINTR frame preservation test timed out");
    }
}
