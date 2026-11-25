//! simple-obfs style HTTP / TLS wrappers (used by Snell `obfs=` and SS).
//!
//! Compatible with OpenSnell / mihomo simple-obfs clients.

use anyhow::{Context, Result, bail};
use rand::Rng;
use spike_transport::AnyStream;
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A policy's `obfs`, `obfs-host` and `obfs-uri` settings.
#[derive(Clone, Copy, Debug, Default)]
pub struct ObfsSettings<'a> {
    pub mode: Option<&'a str>,
    /// Defaults to the server name.
    pub host: Option<&'a str>,
    pub uri: Option<&'a str>,
}

impl ObfsSettings<'_> {
    /// Connect to `server` and apply the configured wrapper. `protocol`
    /// labels connection errors.
    pub(crate) async fn connect(
        self,
        protocol: &str,
        server: &str,
        port: u16,
        opts: crate::runtime::outbound::DialOptions,
    ) -> Result<AnyStream> {
        let stream = crate::runtime::outbound::tcp_connect(server, port, opts)
            .await
            .with_context(|| format!("{protocol} connect {server}:{port}"))?;
        let host = self.host.unwrap_or(server);
        wrap_obfs(AnyStream::new(stream), self.mode, host, port, self.uri).await
    }
}

/// Apply simple-obfs wrapper if configured.
pub async fn wrap_obfs(
    stream: AnyStream,
    mode: Option<&str>,
    host: &str,
    port: u16,
    uri: Option<&str>,
) -> Result<AnyStream> {
    let Some(mode) = mode.map(|s| s.to_ascii_lowercase()) else {
        return Ok(stream);
    };
    match mode.as_str() {
        "http" => Ok(AnyStream::new(HttpObfs::new(stream, host, port, uri)?)),
        "tls" => Ok(AnyStream::new(TlsObfs::new(stream, host))),
        "" | "none" | "off" => Ok(stream),
        other => bail!("unsupported obfs mode `{other}` (want http|tls)"),
    }
}

// ---------- HTTP simple-obfs ----------

fn poll_pending_write(
    inner: &mut AnyStream,
    pending: &mut Vec<u8>,
    cx: &mut TaskContext<'_>,
) -> Poll<io::Result<()>> {
    while !pending.is_empty() {
        let wire = std::mem::take(pending);
        match Pin::new(&mut *inner).poll_write(cx, &wire) {
            Poll::Ready(Ok(0)) => {
                *pending = wire;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "simple-obfs write zero",
                )));
            }
            Poll::Ready(Ok(written)) => {
                if written < wire.len() {
                    pending.extend_from_slice(&wire[written..]);
                }
            }
            Poll::Ready(Err(error)) => {
                *pending = wire;
                return Poll::Ready(Err(error));
            }
            Poll::Pending => {
                *pending = wire;
                return Poll::Pending;
            }
        }
    }
    Poll::Ready(Ok(()))
}

struct HttpObfs {
    inner: AnyStream,
    host: String,
    port: u16,
    uri: String,
    first_write: bool,
    first_read: bool,
    write_pending: Vec<u8>,
    write_accepted: usize,
    read_pending: Vec<u8>,
    read_pos: usize,
}

impl HttpObfs {
    fn new(inner: AnyStream, host: &str, port: u16, uri: Option<&str>) -> Result<Self> {
        let uri = normalize_http_uri(uri)?;
        Ok(Self {
            inner,
            host: host.to_string(),
            port,
            uri,
            first_write: true,
            first_read: true,
            write_pending: Vec::new(),
            write_accepted: 0,
            read_pending: Vec::new(),
            read_pos: 0,
        })
    }
}

impl AsyncWrite for HttpObfs {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        match poll_pending_write(&mut this.inner, &mut this.write_pending, cx) {
            Poll::Ready(Ok(())) => {
                if this.write_accepted != 0 {
                    return Poll::Ready(Ok(std::mem::take(&mut this.write_accepted)));
                }
            }
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !this.first_write {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        let mut key = [0u8; 16];
        rand::rng().fill_bytes(&mut key);
        let key_b64 = b64_encode(&key);
        let host_hdr = if this.port == 80 {
            this.host.clone()
        } else {
            format!("{}:{}", this.host, this.port)
        };
        let ua_minor = rand::random::<u8>() % 54;
        let ua_patch = rand::random::<u8>() % 2;
        let request = format!(
            "GET {} HTTP/1.1\r\n\
Host: {host_hdr}\r\n\
User-Agent: curl/7.{ua_minor}.{ua_patch}\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Key: {key_b64}\r\n\
Content-Length: {}\r\n\
\r\n",
            this.uri,
            buf.len()
        );
        this.write_pending.reserve(request.len() + buf.len());
        this.write_pending.extend_from_slice(request.as_bytes());
        this.write_pending.extend_from_slice(buf);
        this.write_accepted = buf.len();
        this.first_write = false;

        match poll_pending_write(&mut this.inner, &mut this.write_pending, cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(std::mem::take(&mut this.write_accepted))),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match poll_pending_write(&mut this.inner, &mut this.write_pending, cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn normalize_http_uri(uri: Option<&str>) -> Result<String> {
    let uri = uri.unwrap_or("/").trim();
    if uri.is_empty() {
        return Ok("/".to_string());
    }
    if uri
        .bytes()
        .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
    {
        bail!("obfs-uri contains whitespace or control bytes");
    }
    if uri.starts_with('/') {
        Ok(uri.to_string())
    } else {
        Ok(format!("/{uri}"))
    }
}

impl AsyncRead for HttpObfs {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }

            if self.read_pos < self.read_pending.len() {
                let n = std::cmp::min(buf.remaining(), self.read_pending.len() - self.read_pos);
                buf.put_slice(&self.read_pending[self.read_pos..self.read_pos + n]);
                self.read_pos += n;
                if self.read_pos >= self.read_pending.len() {
                    self.read_pending.clear();
                    self.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if !self.first_read {
                return Pin::new(&mut self.inner).poll_read(cx, buf);
            }

            let mut tmp = [0u8; 2048];
            let mut read_buf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) if read_buf.filled().is_empty() => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "obfs-http EOF before headers",
                    )));
                }
                Poll::Ready(Ok(())) => {
                    self.read_pending.extend_from_slice(read_buf.filled());
                    if let Some(header_end) = find_header_end(&self.read_pending) {
                        self.read_pending.drain(..header_end);
                        self.first_read = false;
                    } else if self.read_pending.len() > 64 * 1024 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "obfs-http headers too large",
                        )));
                    }
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

// ---------- TLS simple-obfs (fake ClientHello framing) ----------

const TLS_CHUNK: usize = 16 * 1024;

struct TlsObfs {
    inner: AnyStream,
    server: String,
    first_write: bool,
    first_read: bool,
    remain: usize,
    write_pending: Vec<u8>,
    write_accepted: usize,
    read_header: Vec<u8>,
}

impl TlsObfs {
    fn new(inner: AnyStream, server: &str) -> Self {
        Self {
            inner,
            server: server.to_string(),
            first_write: true,
            first_read: true,
            remain: 0,
            write_pending: Vec::new(),
            write_accepted: 0,
            read_header: Vec::new(),
        }
    }
}

impl AsyncWrite for TlsObfs {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        match poll_pending_write(&mut this.inner, &mut this.write_pending, cx) {
            Poll::Ready(Ok(())) => {
                if this.write_accepted != 0 {
                    return Poll::Ready(Ok(std::mem::take(&mut this.write_accepted)));
                }
            }
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.first_write {
            this.write_pending = match make_client_hello(buf, &this.server) {
                Ok(client_hello) => client_hello,
                Err(error) => return Poll::Ready(Err(error)),
            };
            this.first_write = false;
        } else {
            for chunk in buf.chunks(TLS_CHUNK) {
                this.write_pending.extend_from_slice(&[0x17, 0x03, 0x03]);
                this.write_pending
                    .extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                this.write_pending.extend_from_slice(chunk);
            }
        }
        this.write_accepted = buf.len();
        match poll_pending_write(&mut this.inner, &mut this.write_pending, cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(std::mem::take(&mut this.write_accepted))),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match poll_pending_write(&mut this.inner, &mut this.write_pending, cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncRead for TlsObfs {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }

            if self.remain > 0 {
                let want = self.remain.min(buf.remaining()).min(TLS_CHUNK);
                let mut tmp = [0u8; TLS_CHUNK];
                let mut read_buf = ReadBuf::new(&mut tmp[..want]);
                return match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                    Poll::Ready(Ok(())) if read_buf.filled().is_empty() => {
                        Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "obfs-tls EOF in record payload",
                        )))
                    }
                    Poll::Ready(Ok(())) => {
                        self.remain -= read_buf.filled().len();
                        buf.put_slice(read_buf.filled());
                        Poll::Ready(Ok(()))
                    }
                    Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                    Poll::Pending => Poll::Pending,
                };
            }

            let header_len = if self.first_read {
                TLS_SERVER_PREFIX_LEN
            } else {
                TLS_RECORD_HEADER_LEN
            };
            while self.read_header.len() < header_len {
                let mut tmp = [0u8; TLS_SERVER_PREFIX_LEN];
                let want = header_len - self.read_header.len();
                let mut read_buf = ReadBuf::new(&mut tmp[..want]);
                match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                    Poll::Ready(Ok(())) if read_buf.filled().is_empty() => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "obfs-tls EOF in record header",
                        )));
                    }
                    Poll::Ready(Ok(())) => {
                        self.read_header.extend_from_slice(read_buf.filled());
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            self.remain = if self.first_read {
                self.first_read = false;
                parse_tls_server_prefix(&self.read_header)
            } else {
                parse_tls_record_header(&self.read_header)
            }?;
            self.read_header.clear();
        }
    }
}

const TLS_RECORD_HEADER_LEN: usize = 5;
const TLS_SERVER_PREFIX_LEN: usize = 107;

fn parse_tls_server_prefix(header: &[u8]) -> io::Result<usize> {
    if header.len() != TLS_SERVER_PREFIX_LEN
        || header[..3] != [0x16, 0x03, 0x01]
        || header[5] != 0x02
        || header[96..102] != [0x14, 0x03, 0x03, 0x00, 0x01, 0x01]
        || header[102..105] != [0x16, 0x03, 0x03]
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid simple-obfs TLS server prefix",
        ));
    }
    Ok(u16::from_be_bytes([header[105], header[106]]) as usize)
}

fn parse_tls_record_header(header: &[u8]) -> io::Result<usize> {
    if header.len() != TLS_RECORD_HEADER_LEN || header[..3] != [0x17, 0x03, 0x03] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid simple-obfs TLS application record",
        ));
    }
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > TLS_CHUNK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "simple-obfs TLS record exceeds 16384 bytes",
        ));
    }
    Ok(len)
}

fn make_client_hello(data: &[u8], server: &str) -> io::Result<Vec<u8>> {
    let length = 212usize
        .checked_add(data.len())
        .and_then(|length| length.checked_add(server.len()))
        .filter(|length| *length <= u16::MAX as usize)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "simple-obfs TLS ClientHello exceeds 65535 bytes",
            )
        })?;
    let mut random = [0u8; 28];
    let mut session_id = [0u8; 32];
    rand::rng().fill_bytes(&mut random);
    rand::rng().fill_bytes(&mut session_id);

    let mut buf = Vec::with_capacity(256 + data.len() + server.len());
    // TLS record: Handshake
    buf.push(22);
    buf.extend_from_slice(&[0x03, 0x01]);
    buf.extend_from_slice(&(length as u16).to_be_bytes());

    // Handshake: ClientHello
    buf.push(1);
    buf.push(0);
    buf.extend_from_slice(&((208 + data.len() + server.len()) as u16).to_be_bytes());
    buf.extend_from_slice(&[0x03, 0x03]);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    buf.extend_from_slice(&ts.to_be_bytes());
    buf.extend_from_slice(&random);
    buf.push(32);
    buf.extend_from_slice(&session_id);

    buf.extend_from_slice(&[0x00, 0x38]);
    buf.extend_from_slice(&[
        0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0,
        0x2f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67,
        0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00,
        0x9c, 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
    ]);
    buf.extend_from_slice(&[0x01, 0x00]);
    buf.extend_from_slice(&((79 + data.len() + server.len()) as u16).to_be_bytes());

    // session ticket extension carries first payload
    buf.extend_from_slice(&[0x00, 0x23]);
    buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
    buf.extend_from_slice(data);

    // SNI
    buf.extend_from_slice(&[0x00, 0x00]);
    buf.extend_from_slice(&((server.len() + 5) as u16).to_be_bytes());
    buf.extend_from_slice(&((server.len() + 3) as u16).to_be_bytes());
    buf.push(0);
    buf.extend_from_slice(&(server.len() as u16).to_be_bytes());
    buf.extend_from_slice(server.as_bytes());

    buf.extend_from_slice(&[0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02]);
    buf.extend_from_slice(&[
        0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18,
    ]);
    buf.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05,
        0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03,
        0x02, 0x01, 0x02, 0x02, 0x02, 0x03,
    ]);
    buf.extend_from_slice(&[0x00, 0x16, 0x00, 0x00]);
    buf.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
    Ok(buf)
}

fn b64_encode(input: &[u8]) -> String {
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
        out.push_str("==");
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

    #[test]
    fn client_hello_has_sni() {
        let h = make_client_hello(b"hello", "example.com").unwrap();
        assert!(h.windows(11).any(|w| w == b"example.com"));
    }

    #[test]
    fn client_hello_rejects_lengths_that_do_not_fit_the_wire_format() {
        let payload = vec![0u8; u16::MAX as usize];
        let error = make_client_hello(&payload, "example.com").unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn http_obfs_uri_is_normalized_and_header_injection_is_rejected() {
        assert_eq!(normalize_http_uri(None).unwrap(), "/");
        assert_eq!(
            normalize_http_uri(Some("camouflage?q=1")).unwrap(),
            "/camouflage?q=1"
        );
        assert!(normalize_http_uri(Some("/ok\r\nInjected: yes")).is_err());
    }

    #[test]
    fn http_read_yields_while_waiting_for_server_headers() {
        let (transport, _peer) = tokio::io::duplex(64);
        let mut obfs = HttpObfs::new(AnyStream::new(transport), "example.com", 80, None).unwrap();
        let mut bytes = [0u8; 16];
        let mut read_buf = ReadBuf::new(&mut bytes);
        let waker = Waker::noop();
        let mut context = TaskContext::from_waker(waker);

        assert!(
            Pin::new(&mut obfs)
                .poll_read(&mut context, &mut read_buf)
                .is_pending()
        );
    }

    #[tokio::test]
    async fn http_obfs_frames_request_and_strips_response_headers() {
        let (transport, mut peer) = tokio::io::duplex(4096);
        let mut obfs = HttpObfs::new(
            AnyStream::new(transport),
            "example.com",
            80,
            Some("camouflage?q=1"),
        )
        .unwrap();
        let server = tokio::spawn(async move {
            let mut request = vec![0u8; 2048];
            let len = peer.read(&mut request).await.unwrap();
            let request = &request[..len];
            assert!(request.starts_with(b"GET /camouflage?q=1 HTTP/1.1\r\n"));
            assert!(request.ends_with(b"client-payload"));
            peer.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nserver-payload",
            )
            .await
            .unwrap();
        });

        obfs.write_all(b"client-payload").await.unwrap();
        let mut response = [0u8; 14];
        obfs.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"server-payload");
        server.await.unwrap();
    }

    #[test]
    fn tls_server_prefix_exposes_first_payload_length() {
        let mut prefix = vec![0u8; TLS_SERVER_PREFIX_LEN];
        prefix[..3].copy_from_slice(&[0x16, 0x03, 0x01]);
        prefix[5] = 0x02;
        prefix[96..102].copy_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        prefix[102..105].copy_from_slice(&[0x16, 0x03, 0x03]);
        prefix[105..107].copy_from_slice(&37u16.to_be_bytes());

        assert_eq!(parse_tls_server_prefix(&prefix).unwrap(), 37);
    }
}
