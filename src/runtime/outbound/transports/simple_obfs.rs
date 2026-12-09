//! simple-obfs style HTTP / TLS wrappers (used by Snell `obfs=` and SS).
//!
//! Compatible with OpenSnell / mihomo simple-obfs clients.

use anyhow::{Context, Result, bail};
use rand::Rng;
use spike_transport::AnyStream;
use std::io::{self, Write as _};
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

// ---------- Shared reusable write buffer ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlainWriteState {
    Idle,
    Pending,
    Flushed,
}

struct WriteBuffer {
    wire: Vec<u8>,
    wire_pos: usize,
    plain: Vec<u8>,
    plain_state: PlainWriteState,
}

impl WriteBuffer {
    fn new() -> Self {
        Self {
            wire: Vec::new(),
            wire_pos: 0,
            plain: Vec::new(),
            plain_state: PlainWriteState::Idle,
        }
    }

    fn is_idle(&self) -> bool {
        self.wire_pos >= self.wire.len() && self.plain_state == PlainWriteState::Idle
    }

    fn poll_drain<S: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut S,
        cx: &mut TaskContext<'_>,
    ) -> Poll<io::Result<()>> {
        while self.wire_pos < self.wire.len() {
            match Pin::new(&mut *inner).poll_write(cx, &self.wire[self.wire_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "simple-obfs write zero",
                    )));
                }
                Poll::Ready(Ok(written)) => {
                    self.wire_pos += written;
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.wire.clear();
        self.wire_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn finish_pending(&mut self, buf: &[u8], protocol: &str) -> io::Result<usize> {
        debug_assert_eq!(self.plain_state, PlainWriteState::Pending);
        if !buf.starts_with(&self.plain) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{protocol} write buffer changed while a previous write was pending"),
            ));
        }
        let accepted = self.plain.len();
        self.plain.clear();
        self.plain_state = PlainWriteState::Idle;
        Ok(accepted)
    }

    fn take_matching_flushed(&mut self, buf: &[u8]) -> Option<usize> {
        if self.plain_state != PlainWriteState::Flushed {
            return None;
        }
        self.plain_state = PlainWriteState::Idle;
        let matched = buf.starts_with(&self.plain).then_some(self.plain.len());
        self.plain.clear();
        matched
    }

    fn stage_wire(&mut self, encode: impl FnOnce(&mut Vec<u8>)) {
        self.wire.clear();
        self.wire_pos = 0;
        encode(&mut self.wire);
    }

    fn try_stage_wire<E>(
        &mut self,
        encode: impl FnOnce(&mut Vec<u8>) -> Result<(), E>,
    ) -> Result<(), E> {
        self.wire.clear();
        self.wire_pos = 0;
        if let Err(error) = encode(&mut self.wire) {
            self.wire.clear();
            self.wire_pos = 0;
            return Err(error);
        }
        Ok(())
    }

    fn poll_prepare_write<S: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut S,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
        protocol: &str,
    ) -> Poll<io::Result<Option<usize>>> {
        match self.poll_drain(inner, cx) {
            Poll::Ready(Ok(())) => {
                if self.plain_state == PlainWriteState::Pending {
                    return Poll::Ready(self.finish_pending(buf, protocol).map(Some));
                }
            }
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(Some(0)));
        }
        if let Some(flushed_len) = self.take_matching_flushed(buf) {
            return Poll::Ready(Ok(Some(flushed_len)));
        }
        Poll::Ready(Ok(None))
    }

    fn poll_write_framed<S: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut S,
        cx: &mut TaskContext<'_>,
        plain: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.poll_drain(inner, cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(plain.len())),
            Poll::Ready(Err(error)) => {
                self.plain.clear();
                self.plain.extend_from_slice(plain);
                self.plain_state = PlainWriteState::Pending;
                Poll::Ready(Err(error))
            }
            Poll::Pending => {
                self.plain.clear();
                self.plain.extend_from_slice(plain);
                self.plain_state = PlainWriteState::Pending;
                Poll::Pending
            }
        }
    }

    fn poll_flush<S: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut S,
        cx: &mut TaskContext<'_>,
    ) -> Poll<io::Result<()>> {
        match self.poll_drain(inner, cx) {
            Poll::Ready(Ok(())) => {
                if self.plain_state == PlainWriteState::Pending {
                    self.plain_state = PlainWriteState::Flushed;
                }
                Pin::new(inner).poll_flush(cx)
            }
            other => other,
        }
    }

    fn clear_flushed(&mut self) {
        if self.plain_state == PlainWriteState::Flushed {
            self.plain.clear();
            self.plain_state = PlainWriteState::Idle;
        }
    }

    #[cfg(test)]
    fn wire_allocation(&self) -> (*const u8, usize) {
        (self.wire.as_ptr(), self.wire.capacity())
    }

    #[cfg(test)]
    fn has_plain_backup(&self) -> bool {
        !self.plain.is_empty()
    }
}

// ---------- HTTP simple-obfs ----------

struct HttpObfs<S = AnyStream> {
    inner: S,
    host_hdr: String,
    uri: String,
    first_write: bool,
    first_read: bool,
    write_buf: WriteBuffer,
    read_pending: Vec<u8>,
    read_pos: usize,
}

impl<S> HttpObfs<S> {
    fn new(inner: S, host: &str, port: u16, uri: Option<&str>) -> Result<Self> {
        let host_hdr = format_http_host_header(host, port)?;
        let uri = normalize_http_uri(uri)?;
        Ok(Self {
            inner,
            host_hdr,
            uri,
            first_write: true,
            first_read: true,
            write_buf: WriteBuffer::new(),
            read_pending: Vec::new(),
            read_pos: 0,
        })
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HttpObfs<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        match this
            .write_buf
            .poll_prepare_write(&mut this.inner, cx, buf, "obfs-http")
        {
            Poll::Ready(Ok(Some(accepted))) => return Poll::Ready(Ok(accepted)),
            Poll::Ready(Ok(None)) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        if !this.first_write {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        let mut key = [0u8; 16];
        rand::rng().fill_bytes(&mut key);
        let key_b64 = b64_encode(&key);
        let ua_minor = rand::random::<u8>() % 54;
        let ua_patch = rand::random::<u8>() % 2;
        this.write_buf.stage_wire(|wire| {
            wire.reserve(256 + this.uri.len() + this.host_hdr.len() + buf.len());
            let _ = write!(
                wire,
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
            wire.extend_from_slice(buf);
        });
        this.first_write = false;

        this.write_buf.poll_write_framed(&mut this.inner, cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.first_write && this.write_buf.is_idle() {
            return Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        }
        let buf = bufs
            .iter()
            .find(|slice| !slice.is_empty())
            .map_or(&[][..], |slice| &**slice);
        self.poll_write(cx, buf)
    }

    fn is_write_vectored(&self) -> bool {
        !self.first_write && self.write_buf.is_idle() && self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.write_buf.poll_flush(&mut this.inner, cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                self.write_buf.clear_flushed();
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

impl<S: AsyncRead + Unpin> AsyncRead for HttpObfs<S> {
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
                    self.read_pending = Vec::new();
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
                        if header_end >= self.read_pending.len() {
                            self.read_pending = Vec::new();
                            self.read_pos = 0;
                        } else {
                            self.read_pos = header_end;
                        }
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
    static FINDER: std::sync::LazyLock<memchr::memmem::Finder<'static>> =
        std::sync::LazyLock::new(|| memchr::memmem::Finder::new(b"\r\n\r\n"));
    FINDER.find(buf).map(|i| i + 4)
}

// ---------- TLS simple-obfs (fake ClientHello framing) ----------

const TLS_CHUNK: usize = 16 * 1024;

struct TlsObfs<S = AnyStream> {
    inner: S,
    server: String,
    first_write: bool,
    first_read: bool,
    remain: usize,
    write_buf: WriteBuffer,
    read_header: [u8; TLS_SERVER_PREFIX_LEN],
    read_header_len: usize,
}

impl<S> TlsObfs<S> {
    fn new(inner: S, server: &str) -> Self {
        Self {
            inner,
            server: server.to_string(),
            first_write: true,
            first_read: true,
            remain: 0,
            write_buf: WriteBuffer::new(),
            read_header: [0u8; TLS_SERVER_PREFIX_LEN],
            read_header_len: 0,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TlsObfs<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        match this
            .write_buf
            .poll_prepare_write(&mut this.inner, cx, buf, "obfs-tls")
        {
            Poll::Ready(Ok(Some(accepted))) => return Poll::Ready(Ok(accepted)),
            Poll::Ready(Ok(None)) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        let accepted = if this.first_write {
            let max_first = TLS_CHUNK.min(
                (u16::MAX as usize).saturating_sub(212usize.saturating_add(this.server.len())),
            );
            let accepted = buf.len().min(max_first.max(1));
            if let Err(error) = this
                .write_buf
                .try_stage_wire(|wire| write_client_hello(wire, &buf[..accepted], &this.server))
            {
                return Poll::Ready(Err(error));
            }
            this.first_write = false;
            accepted
        } else {
            let accepted = buf.len().min(TLS_CHUNK);
            this.write_buf.stage_wire(|wire| {
                wire.reserve(TLS_RECORD_HEADER_LEN + accepted);
                wire.extend_from_slice(&[0x17, 0x03, 0x03]);
                wire.extend_from_slice(&(accepted as u16).to_be_bytes());
                wire.extend_from_slice(&buf[..accepted]);
            });
            accepted
        };
        this.write_buf
            .poll_write_framed(&mut this.inner, cx, &buf[..accepted])
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.write_buf.poll_flush(&mut this.inner, cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                self.write_buf.clear_flushed();
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
            other => other,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TlsObfs<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }

            if this.remain > 0 {
                let mut limited = buf.take(this.remain);
                let buf_ptr = limited.filled().as_ptr();
                return match Pin::new(&mut this.inner).poll_read(cx, &mut limited) {
                    Poll::Ready(Ok(())) => {
                        assert_eq!(limited.filled().as_ptr(), buf_ptr);
                        let n = limited.filled().len();
                        if n == 0 {
                            Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "obfs-tls EOF in record payload",
                            )))
                        } else {
                            // SAFETY: `limited` borrows `buf`'s unfilled slice starting at
                            // `buf_ptr`, and `poll_read` initialized its first `n` bytes.
                            unsafe {
                                buf.assume_init(n);
                            }
                            buf.advance(n);
                            this.remain -= n;
                            Poll::Ready(Ok(()))
                        }
                    }
                    Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                    Poll::Pending => Poll::Pending,
                };
            }

            let header_len = if this.first_read {
                TLS_SERVER_PREFIX_LEN
            } else {
                TLS_RECORD_HEADER_LEN
            };
            while this.read_header_len < header_len {
                let pos = this.read_header_len;
                let mut read_buf = ReadBuf::new(&mut this.read_header[pos..header_len]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
                    Poll::Ready(Ok(())) if read_buf.filled().is_empty() => {
                        if !this.first_read && this.read_header_len == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "obfs-tls EOF in record header",
                        )));
                    }
                    Poll::Ready(Ok(())) => {
                        this.read_header_len += read_buf.filled().len();
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            let header = &this.read_header[..header_len];
            this.remain = if this.first_read {
                this.first_read = false;
                parse_tls_server_prefix(header)
            } else {
                parse_tls_record_header(header)
            }?;
            this.read_header_len = 0;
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

fn write_client_hello(buf: &mut Vec<u8>, data: &[u8], server: &str) -> io::Result<()> {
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

    buf.clear();
    buf.reserve(256 + data.len() + server.len());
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
    Ok(())
}

#[cfg(test)]
fn make_client_hello(data: &[u8], server: &str) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    write_client_hello(&mut buf, data, server)?;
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

    #[derive(Default)]
    struct VectoredRecorder {
        written: Vec<u8>,
        vectored_calls: usize,
        max_per_write: Option<usize>,
    }

    impl AsyncWrite for VectoredRecorder {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let limit = self.max_per_write.unwrap_or(buf.len());
            if limit == 0 {
                return Poll::Pending;
            }
            let take = buf.len().min(limit);
            self.written.extend_from_slice(&buf[..take]);
            Poll::Ready(Ok(take))
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            self.vectored_calls += 1;
            let mut total = 0;
            for slice in bufs {
                self.written.extend_from_slice(slice);
                total += slice.len();
            }
            Poll::Ready(Ok(total))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn http_obfs_forwards_vectored_writes_only_after_headers_are_flushed() {
        let waker = Waker::noop();
        let mut cx = TaskContext::from_waker(waker);

        let recorder = VectoredRecorder {
            max_per_write: Some(0),
            ..Default::default()
        };
        let mut http = HttpObfs::new(recorder, "cover.example.test", 80, Some("/v")).unwrap();

        // Before headers are sent, vectored passthrough must stay disabled.
        assert!(!http.is_write_vectored());
        let first_slices = [
            io::IoSlice::new(b""),
            io::IoSlice::new(b"first-part"),
            io::IoSlice::new(b"second-part"),
        ];
        // First write blocks inside inner transport; stays non-vectored while pending.
        assert!(
            Pin::new(&mut http)
                .poll_write_vectored(&mut cx, &first_slices)
                .is_pending()
        );
        assert!(!http.is_write_vectored());

        // Unblock inner transport and flush: state is Flushed (awaiting retry check), still non-vectored.
        http.inner.max_per_write = None;
        assert!(matches!(
            Pin::new(&mut http).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(!http.is_write_vectored());

        // Retrying the same first slice acknowledges without re-sending and transitions to Idle.
        assert!(matches!(
            Pin::new(&mut http).poll_write_vectored(&mut cx, &first_slices),
            Poll::Ready(Ok(10))
        ));
        assert!(http.is_write_vectored());
        assert_eq!(http.inner.vectored_calls, 0);

        // Subsequent vectored write forwards all IoSlices directly to inner.
        let tail_slices = [io::IoSlice::new(b"-alpha"), io::IoSlice::new(b"-beta")];
        assert!(matches!(
            Pin::new(&mut http).poll_write_vectored(&mut cx, &tail_slices),
            Poll::Ready(Ok(11))
        ));
        assert_eq!(http.inner.vectored_calls, 1);

        let body_start = find_header_end(&http.inner.written).unwrap();
        assert_eq!(&http.inner.written[body_start..], b"first-part-alpha-beta");
    }

    #[tokio::test]
    async fn tls_obfs_reads_into_uninit_read_buf_and_reuses_write_buffer() {
        use std::mem::MaybeUninit;

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (transport, mut peer) = tokio::io::duplex(64 * 1024);
            let mut tls = TlsObfs::new(AnyStream::new(transport), "cover.example.test");

            // Seed write buffer with ClientHello + one 16 KiB app-data record.
            let chunk = vec![0x42u8; TLS_CHUNK];
            let server = tokio::spawn(async move {
                let mut hdr = [0u8; 5];
                peer.read_exact(&mut hdr).await.unwrap();
                let ch_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                let mut ch = vec![0u8; ch_len];
                peer.read_exact(&mut ch).await.unwrap();

                for _ in 0..3 {
                    peer.read_exact(&mut hdr).await.unwrap();
                    assert_eq!(&hdr[..3], &[0x17, 0x03, 0x03]);
                    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                    let mut body = vec![0u8; len];
                    peer.read_exact(&mut body).await.unwrap();
                    assert_eq!(len, TLS_CHUNK);
                }

                // Send server prefix carrying 11 bytes + second app-data record carrying 6 bytes.
                let mut prefix = vec![0u8; TLS_SERVER_PREFIX_LEN];
                prefix[..3].copy_from_slice(&[0x16, 0x03, 0x01]);
                prefix[5] = 0x02;
                prefix[96..102].copy_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
                prefix[102..105].copy_from_slice(&[0x16, 0x03, 0x03]);
                prefix[105..107].copy_from_slice(&11u16.to_be_bytes());
                peer.write_all(&prefix).await.unwrap();
                peer.write_all(b"hello-unini").await.unwrap();
                peer.write_all(&[0x17, 0x03, 0x03, 0x00, 0x06])
                    .await
                    .unwrap();
                peer.write_all(b"t-data").await.unwrap();
                peer.shutdown().await.unwrap();
            });

            tls.write_all(b"init").await.unwrap();
            tls.write_all(&chunk).await.unwrap();
            let (stable_ptr, stable_cap) = tls.write_buf.wire_allocation();
            assert!(stable_cap >= TLS_RECORD_HEADER_LEN + TLS_CHUNK);

            // Subsequent full-chunk writes reuse the exact same allocation without reallocating.
            tls.write_all(&chunk).await.unwrap();
            tls.write_all(&chunk).await.unwrap();
            assert_eq!(tls.write_buf.wire_allocation(), (stable_ptr, stable_cap));
            assert!(!tls.write_buf.has_plain_backup());

            // Read directly into an uninitialized ReadBuf across both TLS records (with partial cap).
            let mut raw = [MaybeUninit::<u8>::uninit(); 32];
            let mut collected = Vec::new();
            loop {
                let mut read_buf = ReadBuf::uninit(&mut raw[..7]);
                std::future::poll_fn(|cx| Pin::new(&mut tls).poll_read(cx, &mut read_buf))
                    .await
                    .unwrap();
                if read_buf.filled().is_empty() {
                    break;
                }
                collected.extend_from_slice(read_buf.filled());
            }
            assert_eq!(collected, b"hello-uninit-data");
            server.await.unwrap();
        })
        .await
        .expect("tls_obfs direct read and buffer reuse test timed out");
    }

    #[test]
    fn find_header_end_edge_cases() {
        assert_eq!(find_header_end(b""), None);
        assert_eq!(find_header_end(b"\r\n\r"), None);
        assert_eq!(find_header_end(b"\r\n\r\n"), Some(4));
        assert_eq!(find_header_end(b"HTTP/1.1 200 OK\r\n\r"), None);
        assert_eq!(
            find_header_end(b"HTTP/1.1 200 OK\r\n\r\npayload\r\n\r\n"),
            Some(19)
        );
    }
}
