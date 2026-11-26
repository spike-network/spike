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
    pending_pos: &mut usize,
    cx: &mut TaskContext<'_>,
) -> Poll<io::Result<()>> {
    while *pending_pos < pending.len() {
        match Pin::new(&mut *inner).poll_write(cx, &pending[*pending_pos..]) {
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "simple-obfs write zero",
                )));
            }
            Poll::Ready(Ok(written)) => {
                *pending_pos += written;
            }
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
    }
    pending.clear();
    *pending_pos = 0;
    Poll::Ready(Ok(()))
}

struct HttpObfs {
    inner: AnyStream,
    host_hdr: String,
    uri: String,
    first_write: bool,
    first_read: bool,
    write_pending: Vec<u8>,
    write_pending_pos: usize,
    write_plain: Option<Vec<u8>>,
    flushed_write_plain: Option<Vec<u8>>,
    read_pending: Vec<u8>,
    read_pos: usize,
}

impl HttpObfs {
    fn new(inner: AnyStream, host: &str, port: u16, uri: Option<&str>) -> Result<Self> {
        let host_hdr = format_http_host_header(host, port)?;
        let uri = normalize_http_uri(uri)?;
        Ok(Self {
            inner,
            host_hdr,
            uri,
            first_write: true,
            first_read: true,
            write_pending: Vec::new(),
            write_pending_pos: 0,
            write_plain: None,
            flushed_write_plain: None,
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
        match poll_pending_write(
            &mut this.inner,
            &mut this.write_pending,
            &mut this.write_pending_pos,
            cx,
        ) {
            Poll::Ready(Ok(())) => {
                if this.write_plain.is_some() {
                    return Poll::Ready(spike_transport::finish_pending_write(
                        &mut this.write_plain,
                        buf,
                        "obfs-http",
                    ));
                }
            }
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(flushed) = this.flushed_write_plain.take()
            && buf.starts_with(&flushed)
        {
            return Poll::Ready(Ok(flushed.len()));
        }
        if !this.first_write {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        let mut key = [0u8; 16];
        rand::rng().fill_bytes(&mut key);
        let key_b64 = b64_encode(&key);
        let ua_minor = rand::random::<u8>() % 54;
        let ua_patch = rand::random::<u8>() % 2;
        let request = format!(
            "GET {} HTTP/1.1\r\n\
Host: {}\r\n\
User-Agent: curl/7.{ua_minor}.{ua_patch}\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Key: {key_b64}\r\n\
Content-Length: {}\r\n\
\r\n",
            this.uri,
            this.host_hdr,
            buf.len()
        );
        this.write_pending.clear();
        this.write_pending_pos = 0;
        this.write_pending.reserve(request.len() + buf.len());
        this.write_pending.extend_from_slice(request.as_bytes());
        this.write_pending.extend_from_slice(buf);
        this.write_plain = Some(buf.to_vec());
        this.first_write = false;

        match poll_pending_write(
            &mut this.inner,
            &mut this.write_pending,
            &mut this.write_pending_pos,
            cx,
        ) {
            Poll::Ready(Ok(())) => {
                this.write_plain = None;
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match poll_pending_write(
            &mut this.inner,
            &mut this.write_pending,
            &mut this.write_pending_pos,
            cx,
        ) {
            Poll::Ready(Ok(())) => {
                if let Some(plain) = this.write_plain.take() {
                    this.flushed_write_plain = Some(plain);
                }
                Pin::new(&mut this.inner).poll_flush(cx)
            }
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                self.flushed_write_plain = None;
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
            other => other,
        }
    }
}

fn format_http_host_header(host: &str, port: u16) -> Result<String> {
    let host = host.trim();
    if host.is_empty() {
        bail!("obfs-host must not be empty");
    }
    if host
        .bytes()
        .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
    {
        bail!("obfs-host contains whitespace or control bytes");
    }
    let authority = if host.starts_with('[') && host.ends_with(']') {
        host.to_string()
    } else if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let header = if port == 80 {
        authority
    } else {
        format!("{authority}:{port}")
    };
    http::HeaderValue::from_str(&header).context("invalid obfs-host header")?;
    Ok(header)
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
    write_pending_pos: usize,
    write_plain: Option<Vec<u8>>,
    flushed_write_plain: Option<Vec<u8>>,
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
            write_pending_pos: 0,
            write_plain: None,
            flushed_write_plain: None,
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
        match poll_pending_write(
            &mut this.inner,
            &mut this.write_pending,
            &mut this.write_pending_pos,
            cx,
        ) {
            Poll::Ready(Ok(())) => {
                if this.write_plain.is_some() {
                    return Poll::Ready(spike_transport::finish_pending_write(
                        &mut this.write_plain,
                        buf,
                        "obfs-tls",
                    ));
                }
            }
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(flushed) = this.flushed_write_plain.take()
            && buf.starts_with(&flushed)
        {
            return Poll::Ready(Ok(flushed.len()));
        }
        let accepted = if this.first_write {
            let max_first = TLS_CHUNK.min(
                (u16::MAX as usize).saturating_sub(212usize.saturating_add(this.server.len())),
            );
            let accepted = buf.len().min(max_first.max(1));
            this.write_pending = match make_client_hello(&buf[..accepted], &this.server) {
                Ok(client_hello) => client_hello,
                Err(error) => return Poll::Ready(Err(error)),
            };
            this.write_pending_pos = 0;
            this.first_write = false;
            accepted
        } else {
            let accepted = buf.len().min(TLS_CHUNK);
            this.write_pending.clear();
            this.write_pending_pos = 0;
            this.write_pending.reserve(TLS_RECORD_HEADER_LEN + accepted);
            this.write_pending.extend_from_slice(&[0x17, 0x03, 0x03]);
            this.write_pending
                .extend_from_slice(&(accepted as u16).to_be_bytes());
            this.write_pending.extend_from_slice(&buf[..accepted]);
            accepted
        };
        this.write_plain = Some(buf[..accepted].to_vec());
        match poll_pending_write(
            &mut this.inner,
            &mut this.write_pending,
            &mut this.write_pending_pos,
            cx,
        ) {
            Poll::Ready(Ok(())) => {
                this.write_plain = None;
                Poll::Ready(Ok(accepted))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match poll_pending_write(
            &mut this.inner,
            &mut this.write_pending,
            &mut this.write_pending_pos,
            cx,
        ) {
            Poll::Ready(Ok(())) => {
                if let Some(plain) = this.write_plain.take() {
                    this.flushed_write_plain = Some(plain);
                }
                Pin::new(&mut this.inner).poll_flush(cx)
            }
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                self.flushed_write_plain = None;
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
            other => other,
        }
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
                        if !self.first_read && self.read_header.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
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

    #[test]
    fn http_obfs_host_brackets_ipv6_and_rejects_header_injection() {
        assert_eq!(
            format_http_host_header("2001:db8::1", 80).unwrap(),
            "[2001:db8::1]"
        );
        assert_eq!(
            format_http_host_header("2001:db8::1", 8080).unwrap(),
            "[2001:db8::1]:8080"
        );
        assert_eq!(
            format_http_host_header("[2001:db8::1]", 443).unwrap(),
            "[2001:db8::1]:443"
        );
        assert!(format_http_host_header("cover.example.test\r\nEvil: 1", 80).is_err());
        assert!(format_http_host_header("", 80).is_err());
    }

    #[tokio::test]
    async fn tls_obfs_clean_eof_large_first_write_and_shutdown_drain() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (transport, mut peer) = tokio::io::duplex(256);
            let mut obfs = TlsObfs::new(AnyStream::new(transport), "cover.example.test");
            let payload = vec![0x5au8; 70 * 1024];
            let expected = payload.clone();

            let server = tokio::spawn(async move {
                // Read first ClientHello record and verify its size fits u16.
                let mut header = [0u8; 5];
                peer.read_exact(&mut header).await.unwrap();
                assert_eq!(&header[..3], &[0x16, 0x03, 0x01]);
                let ch_len = u16::from_be_bytes([header[3], header[4]]) as usize;
                let mut ch_body = vec![0u8; ch_len];
                peer.read_exact(&mut ch_body).await.unwrap();
                let mut total = ch_len - 212 - "cover.example.test".len();

                // Read subsequent application data records until client EOF.
                loop {
                    match peer.read_exact(&mut header).await {
                        Ok(_) => {
                            assert_eq!(&header[..3], &[0x17, 0x03, 0x03]);
                            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
                            let mut chunk = vec![0u8; len];
                            peer.read_exact(&mut chunk).await.unwrap();
                            assert!(chunk.iter().all(|b| *b == 0x5a));
                            total += len;
                        }
                        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => break,
                        Err(err) => panic!("unexpected server read error: {err}"),
                    }
                }
                assert_eq!(total, expected.len());

                // Send server prefix carrying "hello", then one app-data record "world", then clean EOF.
                let mut prefix = vec![0u8; TLS_SERVER_PREFIX_LEN];
                prefix[..3].copy_from_slice(&[0x16, 0x03, 0x01]);
                prefix[5] = 0x02;
                prefix[96..102].copy_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
                prefix[102..105].copy_from_slice(&[0x16, 0x03, 0x03]);
                prefix[105..107].copy_from_slice(&5u16.to_be_bytes());
                peer.write_all(&prefix).await.unwrap();
                peer.write_all(b"hello").await.unwrap();
                peer.write_all(&[0x17, 0x03, 0x03, 0x00, 0x05])
                    .await
                    .unwrap();
                peer.write_all(b"world").await.unwrap();
                peer.shutdown().await.unwrap();
            });

            obfs.write_all(&payload).await.unwrap();
            obfs.shutdown().await.unwrap();

            let mut reply = Vec::new();
            obfs.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"helloworld");
            server.await.unwrap();
        })
        .await
        .expect("tls_obfs test timed out");
    }

    #[tokio::test]
    async fn obfs_flush_after_cancelled_pending_write_clears_stale_accepted_len() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (transport, mut peer) = tokio::io::duplex(16);
            let mut obfs = HttpObfs::new(
                AnyStream::new(transport),
                "cover.example.test",
                80,
                Some("/obfs"),
            )
            .unwrap();
            let waker = Waker::noop();
            let mut cx = TaskContext::from_waker(waker);

            // First write exceeds duplex buffer and returns Pending.
            assert!(
                Pin::new(&mut obfs)
                    .poll_write(&mut cx, b"first-payload-exceeding-buffer")
                    .is_pending()
            );

            // Drain peer concurrently while flushing and then issuing a smaller write_all.
            let drain = tokio::spawn(async move {
                let mut all = Vec::new();
                peer.read_to_end(&mut all).await.unwrap();
                all
            });

            obfs.flush().await.unwrap();
            // Without clearing write_plain on flush, a shorter write_all would panic or drop data.
            obfs.write_all(b"hi").await.unwrap();
            obfs.shutdown().await.unwrap();

            let received = drain.await.unwrap();
            assert!(received.ends_with(b"first-payload-exceeding-bufferhi"));
        })
        .await
        .expect("obfs flush pending state test timed out");
    }

    #[tokio::test]
    async fn obfs_http_and_tls_pending_flush_retry_same_buffer_send_only_once() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let payload = b"first-payload-exceeding-buffer";
            let waker = Waker::noop();
            let mut cx = TaskContext::from_waker(waker);

            // 1. HttpObfs
            let (transport, mut peer) = tokio::io::duplex(16);
            let mut http = HttpObfs::new(
                AnyStream::new(transport),
                "cover.example.test",
                80,
                Some("/obfs"),
            )
            .unwrap();
            assert!(
                Pin::new(&mut http)
                    .poll_write(&mut cx, payload)
                    .is_pending()
            );
            let drain = tokio::spawn(async move {
                let mut all = Vec::new();
                peer.read_to_end(&mut all).await.unwrap();
                all
            });
            http.flush().await.unwrap();
            assert!(matches!(
                Pin::new(&mut http).poll_write(&mut cx, payload),
                Poll::Ready(Ok(n)) if n == payload.len()
            ));
            http.write_all(b"tail").await.unwrap();
            http.shutdown().await.unwrap();
            let received = drain.await.unwrap();
            let body_start = find_header_end(&received).unwrap();
            assert_eq!(
                &received[body_start..],
                b"first-payload-exceeding-buffertail"
            );

            // 2. TlsObfs
            let (transport, mut peer) = tokio::io::duplex(16);
            let mut tls = TlsObfs::new(AnyStream::new(transport), "cover.example.test");
            assert!(Pin::new(&mut tls).poll_write(&mut cx, payload).is_pending());
            let drain = tokio::spawn(async move {
                // First record is ClientHello carrying `payload`, second is app-data `tail`.
                let mut hdr = [0u8; 5];
                peer.read_exact(&mut hdr).await.unwrap();
                assert_eq!(&hdr[..3], &[0x16, 0x03, 0x01]);
                let ch_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                let mut ch = vec![0u8; ch_len];
                peer.read_exact(&mut ch).await.unwrap();
                assert!(ch.windows(payload.len()).any(|w| w == payload));

                peer.read_exact(&mut hdr).await.unwrap();
                assert_eq!(&hdr[..3], &[0x17, 0x03, 0x03]);
                let app_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                let mut app = vec![0u8; app_len];
                peer.read_exact(&mut app).await.unwrap();
                assert_eq!(app, b"tail");

                let mut eof = [0u8; 1];
                assert_eq!(peer.read(&mut eof).await.unwrap(), 0);
            });
            tls.flush().await.unwrap();
            assert!(matches!(
                Pin::new(&mut tls).poll_write(&mut cx, payload),
                Poll::Ready(Ok(n)) if n == payload.len()
            ));
            tls.write_all(b"tail").await.unwrap();
            tls.shutdown().await.unwrap();
            drain.await.unwrap();
        })
        .await
        .expect("obfs pending flush retry test timed out");
    }
}
