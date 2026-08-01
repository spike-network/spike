//! simple-obfs style HTTP / TLS wrappers (used by Snell `obfs=` and SS).
//!
//! Compatible with OpenSnell / mihomo simple-obfs clients.

use crate::runtime::stream::AnyStream;
use anyhow::{Result, bail};
use rand::RngCore;
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Apply simple-obfs wrapper if configured.
pub async fn wrap_obfs(
    stream: AnyStream,
    mode: Option<&str>,
    host: &str,
    port: u16,
) -> Result<AnyStream> {
    let Some(mode) = mode.map(|s| s.to_ascii_lowercase()) else {
        return Ok(stream);
    };
    match mode.as_str() {
        "http" => Ok(AnyStream::new(HttpObfs::new(stream, host, port))),
        "tls" => Ok(AnyStream::new(TlsObfs::new(stream, host))),
        "" | "none" | "off" => Ok(stream),
        other => bail!("unsupported obfs mode `{other}` (want http|tls)"),
    }
}

// ---------- HTTP simple-obfs ----------

struct HttpObfs {
    inner: AnyStream,
    host: String,
    port: u16,
    first_write: bool,
    first_read: bool,
    pending: Vec<u8>,
    pending_pos: usize,
}

impl HttpObfs {
    fn new(inner: AnyStream, host: &str, port: u16) -> Self {
        Self {
            inner,
            host: host.to_string(),
            port,
            first_write: true,
            first_read: true,
            pending: Vec::new(),
            pending_pos: 0,
        }
    }
}

impl AsyncWrite for HttpObfs {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.first_write {
            let this = &mut *self;
            let host = this.host.clone();
            let port = this.port;
            let body = buf.to_vec();
            match tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(async {
                    let mut key = [0u8; 16];
                    rand::thread_rng().fill_bytes(&mut key);
                    let key_b64 = b64_url_encode(&key);
                    let host_hdr = if port == 80 {
                        host.clone()
                    } else {
                        format!("{host}:{port}")
                    };
                    let ua_minor = rand::random::<u8>() % 54;
                    let ua_patch = rand::random::<u8>() % 2;
                    let req = format!(
                        "GET / HTTP/1.1\r\n\
Host: {host_hdr}\r\n\
User-Agent: curl/7.{ua_minor}.{ua_patch}\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Key: {key_b64}\r\n\
Content-Length: {}\r\n\
\r\n",
                        body.len()
                    );
                    this.inner.write_all(req.as_bytes()).await?;
                    this.inner.write_all(&body).await?;
                    Ok::<(), io::Error>(())
                })
            }) {
                Ok(()) => {
                    this.first_write = false;
                    Poll::Ready(Ok(buf.len()))
                }
                Err(e) => Poll::Ready(Err(e)),
            }
        } else {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncRead for HttpObfs {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pending_pos < self.pending.len() {
            let n = std::cmp::min(buf.remaining(), self.pending.len() - self.pending_pos);
            buf.put_slice(&self.pending[self.pending_pos..self.pending_pos + n]);
            self.pending_pos += n;
            if self.pending_pos >= self.pending.len() {
                self.pending.clear();
                self.pending_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if self.first_read {
            let this = &mut *self;
            match tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(async {
                    // Read until end of HTTP headers, keep rest as payload.
                    let mut acc = Vec::new();
                    let mut tmp = [0u8; 2048];
                    loop {
                        let n = this.inner.read(&mut tmp).await?;
                        if n == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "obfs-http EOF before headers",
                            ));
                        }
                        acc.extend_from_slice(&tmp[..n]);
                        if let Some(idx) = find_header_end(&acc) {
                            this.pending = acc[idx..].to_vec();
                            this.pending_pos = 0;
                            this.first_read = false;
                            return Ok(());
                        }
                        if acc.len() > 64 * 1024 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "obfs-http headers too large",
                            ));
                        }
                    }
                })
            }) {
                Ok(()) => {
                    // fall through to serve pending
                    return Pin::new(&mut *self).poll_read(cx, buf);
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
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
}

impl TlsObfs {
    fn new(inner: AnyStream, server: &str) -> Self {
        Self {
            inner,
            server: server.to_string(),
            first_write: true,
            first_read: true,
            remain: 0,
        }
    }
}

impl AsyncWrite for TlsObfs {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.first_write {
            let data = buf.to_vec();
            let server = this.server.clone();
            return match tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(async {
                    let hello = make_client_hello(&data, &server);
                    this.inner.write_all(&hello).await?;
                    Ok::<(), io::Error>(())
                })
            }) {
                Ok(()) => {
                    this.first_write = false;
                    Poll::Ready(Ok(buf.len()))
                }
                Err(e) => Poll::Ready(Err(e)),
            };
        }
        // Frame as application data records
        let data = buf.to_vec();
        match tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                let mut off = 0;
                while off < data.len() {
                    let end = (off + TLS_CHUNK).min(data.len());
                    let chunk = &data[off..end];
                    let mut rec = Vec::with_capacity(5 + chunk.len());
                    rec.extend_from_slice(&[0x17, 0x03, 0x03]);
                    rec.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                    rec.extend_from_slice(chunk);
                    this.inner.write_all(&rec).await?;
                    off = end;
                }
                Ok::<(), io::Error>(())
            })
        }) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(e) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncRead for TlsObfs {
    #[allow(clippy::only_used_in_recursion)] // cx only forwarded to inner.poll_read
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.remain > 0 {
            let want = this.remain.min(buf.remaining());
            let mut tmp = vec![0u8; want];
            return match tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current()
                    .block_on(async { this.inner.read_exact(&mut tmp).await })
            }) {
                Ok(_) => {
                    this.remain -= want;
                    buf.put_slice(&tmp);
                    Poll::Ready(Ok(()))
                }
                Err(e) => Poll::Ready(Err(e)),
            };
        }
        if this.first_read {
            // Discard 105-byte ServerHello-ish prefix then read first record
            this.first_read = false;
            match tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(async {
                    let mut discard = [0u8; 105];
                    this.inner.read_exact(&mut discard).await?;
                    read_tls_record_len(&mut this.inner).await
                })
            }) {
                Ok(len) => {
                    this.remain = len;
                    return Pin::new(&mut *self).poll_read(cx, buf);
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        // Subsequent: read 5-byte TLS record header (type + version + length)
        match tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                let mut hdr = [0u8; 5];
                this.inner.read_exact(&mut hdr).await?;
                Ok(u16::from_be_bytes([hdr[3], hdr[4]]) as usize)
            })
        }) {
            Ok(len) => {
                this.remain = len;
                Pin::new(&mut *self).poll_read(cx, buf)
            }
            Err(e) => Poll::Ready(Err(e)),
        }
    }
}

async fn read_tls_record_len(inner: &mut AnyStream) -> io::Result<usize> {
    // After 3 bytes already consumed for subsequent reads, length is next 2 bytes.
    // For first path after 105 discard, we need full record: type(1)+ver(2)+len(2)
    // OpenSnell first read discards 105 then readBlock with discardN=0 path via read(b,105)
    // which reads: remaining of record after discarding 105 from stream start.
    // Simplified: read 5-byte record header (type, ver, len) from current position.
    let mut hdr = [0u8; 5];
    inner.read_exact(&mut hdr).await?;
    if hdr[0] != 0x17 && hdr[0] != 0x16 && hdr[0] != 0x14 {
        // still accept
    }
    Ok(u16::from_be_bytes([hdr[3], hdr[4]]) as usize)
}

fn make_client_hello(data: &[u8], server: &str) -> Vec<u8> {
    let mut random = [0u8; 28];
    let mut session_id = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut random);
    rand::thread_rng().fill_bytes(&mut session_id);

    let mut buf = Vec::with_capacity(256 + data.len() + server.len());
    // TLS record: Handshake
    buf.push(22);
    buf.extend_from_slice(&[0x03, 0x01]);
    let length = 212 + data.len() + server.len();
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
    buf
}

fn b64_url_encode(input: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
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
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(T[((n >> 6) & 63) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_hello_has_sni() {
        let h = make_client_hello(b"hello", "example.com");
        assert!(h.windows(11).any(|w| w == b"example.com"));
    }
}
