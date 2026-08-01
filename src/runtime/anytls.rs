//! AnyTLS client (TLS + session frames).
//!
//! Spec: https://github.com/anytls/anytls-go/blob/main/docs/protocol.md
//!
//! With pooling (default when dialing via `reuse` path): authenticated TLS
//! sessions are kept and new logical streams use incrementing stream IDs
//! (sequential reuse; one active stream per pooled session).

use crate::runtime::stream::AnyStream;
use anyhow::{bail, Context, Result};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQ: u8 = 8;
const CMD_HEART_RESP: u8 = 9;

/// Dial AnyTLS to `server:port` and open a tunnel to target.
///
/// When `reuse` is true, authenticated sessions are pooled and stream IDs
/// are reused sequentially on the same TLS connection.
pub async fn dial_anytls(
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    reuse: bool,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    if reuse {
        return dial_anytls_pooled(
            server,
            port,
            password,
            sni,
            skip_cert_verify,
            target_host,
            target_port,
            opts,
        )
        .await;
    }
    let tcp = crate::runtime::outbound::tcp_connect(server, port, opts)
        .await
        .with_context(|| format!("anytls connect {server}:{port}"))?;
    let server_name = sni.unwrap_or(server);
    let tls = crate::runtime::trojan::wrap_tls(tcp, server_name, skip_cert_verify)
        .await
        .with_context(|| format!("anytls TLS to {server_name}"))?;
    dial_anytls_over(AnyStream::new(tls), password, target_host, target_port).await
}

pub async fn dial_anytls_over(
    mut stream: AnyStream,
    password: &str,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    auth_and_settings(&mut stream, password).await?;
    open_stream_on(&mut stream, 1, target_host, target_port).await?;
    Ok(AnyStream::new(AnyTlsStream {
        raw: Some(stream),
        stream_id: 1,
        rx: Vec::new(),
        rx_pos: 0,
        closed: false,
        pool_key: None,
        next_sid: 2,
    }))
}

async fn auth_and_settings(stream: &mut AnyStream, password: &str) -> Result<()> {
    let hash = Sha256::digest(password.as_bytes());
    let mut pad = [0u8; 30];
    rand::thread_rng().fill_bytes(&mut pad);
    let mut auth = Vec::with_capacity(32 + 2 + pad.len());
    auth.extend_from_slice(&hash);
    auth.extend_from_slice(&(pad.len() as u16).to_be_bytes());
    auth.extend_from_slice(&pad);
    stream.write_all(&auth).await?;
    let settings = b"v=2\nclient=spike/0.1.0\npadding-md5=00000000000000000000000000000000\n";
    write_frame(stream, CMD_SETTINGS, 0, settings).await?;
    Ok(())
}

async fn open_stream_on(
    stream: &mut AnyStream,
    stream_id: u32,
    target_host: &str,
    target_port: u16,
) -> Result<()> {
    write_frame(stream, CMD_SYN, stream_id, &[]).await?;
    wait_synack(stream, stream_id).await?;
    let mut addr = Vec::new();
    append_socks_addr(&mut addr, target_host, target_port)?;
    write_frame(stream, CMD_PSH, stream_id, &addr).await?;
    Ok(())
}

// --- session pool ---

#[derive(Clone, Hash, Eq, PartialEq, Debug)]
struct PoolKey {
    server: String,
    port: u16,
    password: String,
    sni: String,
}

struct IdleSession {
    raw: AnyStream,
    next_sid: u32,
}

static ANYTLS_POOL: std::sync::OnceLock<Mutex<HashMap<PoolKey, VecDeque<IdleSession>>>> =
    std::sync::OnceLock::new();

fn anytls_pool() -> &'static Mutex<HashMap<PoolKey, VecDeque<IdleSession>>> {
    ANYTLS_POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

async fn dial_anytls_pooled(
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let key = PoolKey {
        server: server.to_string(),
        port,
        password: password.to_string(),
        sni: sni.unwrap_or(server).to_string(),
    };

    // Try idle session
    let mut idle = anytls_pool()
        .lock()
        .ok()
        .and_then(|mut m| m.get_mut(&key).and_then(|q| q.pop_front()));

    if let Some(mut sess) = idle.take() {
        let sid = sess.next_sid;
        match open_stream_on(&mut sess.raw, sid, target_host, target_port).await {
            Ok(()) => {
                return Ok(AnyStream::new(AnyTlsStream {
                    raw: Some(sess.raw),
                    stream_id: sid,
                    rx: Vec::new(),
                    rx_pos: 0,
                    closed: false,
                    pool_key: Some(key),
                    next_sid: sid.wrapping_add(1).max(2),
                }));
            }
            Err(_) => {
                // fall through to new connection
            }
        }
    }

    let tcp = crate::runtime::outbound::tcp_connect(server, port, opts)
        .await
        .with_context(|| format!("anytls connect {server}:{port}"))?;
    let server_name = sni.unwrap_or(server);
    let tls = crate::runtime::trojan::wrap_tls(tcp, server_name, skip_cert_verify)
        .await
        .with_context(|| format!("anytls TLS to {server_name}"))?;
    let mut stream = AnyStream::new(tls);
    auth_and_settings(&mut stream, password).await?;
    let sid = 1u32;
    open_stream_on(&mut stream, sid, target_host, target_port).await?;
    Ok(AnyStream::new(AnyTlsStream {
        raw: Some(stream),
        stream_id: sid,
        rx: Vec::new(),
        rx_pos: 0,
        closed: false,
        pool_key: Some(key),
        next_sid: 2,
    }))
}

async fn write_frame(stream: &mut AnyStream, cmd: u8, sid: u32, data: &[u8]) -> Result<()> {
    if data.len() > u16::MAX as usize {
        bail!("anytls frame too large");
    }
    let mut hdr = [0u8; 1 + 4 + 2];
    hdr[0] = cmd;
    hdr[1..5].copy_from_slice(&sid.to_be_bytes());
    hdr[5..7].copy_from_slice(&(data.len() as u16).to_be_bytes());
    stream.write_all(&hdr).await?;
    if !data.is_empty() {
        stream.write_all(data).await?;
    }
    Ok(())
}

async fn read_frame(stream: &mut AnyStream) -> Result<(u8, u32, Vec<u8>)> {
    let mut hdr = [0u8; 7];
    stream.read_exact(&mut hdr).await?;
    let cmd = hdr[0];
    let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
    let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
    let mut data = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut data).await?;
    }
    Ok((cmd, sid, data))
}

async fn wait_synack(stream: &mut AnyStream, want_sid: u32) -> Result<()> {
    // Some servers send SYNACK immediately; some may only start after first PSH.
    // Wait up to a few frames for SYNACK; if we see unrelated PSH for our sid, ok.
    for _ in 0..16 {
        let (cmd, sid, data) = read_frame(stream).await?;
        match cmd {
            CMD_WASTE => continue,
            CMD_HEART_REQ => {
                write_frame(stream, CMD_HEART_RESP, 0, &[]).await?;
            }
            CMD_ALERT => {
                let msg = String::from_utf8_lossy(&data);
                bail!("anytls alert: {msg}");
            }
            CMD_SYNACK if sid == want_sid => {
                if !data.is_empty() {
                    bail!(
                        "anytls SYNACK error: {}",
                        String::from_utf8_lossy(&data)
                    );
                }
                return Ok(());
            }
            CMD_SETTINGS | 10 /* cmdServerSettings */ => continue,
            CMD_PSH if sid == want_sid => {
                // Unexpected early data — keep and re-inject? For MVP drop.
                return Ok(());
            }
            CMD_FIN if sid == want_sid => bail!("anytls stream closed before open"),
            _ => continue,
        }
    }
    // No SYNACK seen — proceed optimistically (v1 servers).
    Ok(())
}

fn append_socks_addr(out: &mut Vec<u8>, host: &str, port: u16) -> Result<()> {
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else {
        let b = host.as_bytes();
        if b.len() > 255 {
            bail!("hostname too long");
        }
        out.push(0x03);
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

struct AnyTlsStream {
    raw: Option<AnyStream>,
    stream_id: u32,
    rx: Vec<u8>,
    rx_pos: usize,
    closed: bool,
    pool_key: Option<PoolKey>,
    next_sid: u32,
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        let (Some(mut raw), Some(key)) = (self.raw.take(), self.pool_key.take()) else {
            return;
        };
        let sid = self.stream_id;
        let next = self.next_sid;
        let _ = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                let _ = write_frame(&mut raw, CMD_FIN, sid, &[]).await;
            })
        });
        if let Ok(mut map) = anytls_pool().lock() {
            let q = map.entry(key).or_default();
            if q.len() < 8 {
                q.push_back(IdleSession {
                    raw,
                    next_sid: next,
                });
            }
        }
    }
}

impl AnyTlsStream {
    fn raw_mut(&mut self) -> io::Result<&mut AnyStream> {
        self.raw
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "anytls raw gone"))
    }

    async fn fill_rx(&mut self) -> io::Result<()> {
        if self.closed {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "anytls closed"));
        }
        loop {
            let raw = self.raw_mut()?;
            let (cmd, sid, data) = read_frame(raw)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            match cmd {
                CMD_WASTE => continue,
                CMD_HEART_REQ => {
                    let raw = self.raw_mut()?;
                    write_frame(raw, CMD_HEART_RESP, 0, &[])
                        .await
                        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                }
                CMD_ALERT => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("anytls alert: {}", String::from_utf8_lossy(&data)),
                    ));
                }
                CMD_PSH if sid == self.stream_id => {
                    self.rx = data;
                    self.rx_pos = 0;
                    return Ok(());
                }
                CMD_FIN if sid == self.stream_id => {
                    self.closed = true;
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "anytls FIN"));
                }
                _ => continue,
            }
        }
    }
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.rx_pos < self.rx.len() {
                let n = std::cmp::min(buf.remaining(), self.rx.len() - self.rx_pos);
                buf.put_slice(&self.rx[self.rx_pos..self.rx_pos + n]);
                self.rx_pos += n;
                return Poll::Ready(Ok(()));
            }
            let this = &mut *self;
            match tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(this.fill_rx())
            }) {
                Ok(()) => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        // unreachable
        #[allow(unreachable_code)]
        {
            let _ = cx;
            Poll::Pending
        }
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls closed",
            )));
        }
        let sid = self.stream_id;
        let this = &mut *self;
        let len = buf.len();
        match tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                let raw = this
                    .raw
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("raw gone"))?;
                let mut off = 0;
                while off < buf.len() {
                    let end = (off + 0xFFFF).min(buf.len());
                    write_frame(raw, CMD_PSH, sid, &buf[off..end]).await?;
                    off = end;
                }
                Ok::<(), anyhow::Error>(())
            })
        }) {
            Ok(()) => Poll::Ready(Ok(len)),
            Err(e) => Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.raw.as_mut() {
            Some(r) => Pin::new(r).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if !self.closed {
            let sid = self.stream_id;
            let this = &mut *self;
            let _ = tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(async {
                    if let Some(raw) = this.raw.as_mut() {
                        let _ = write_frame(raw, CMD_FIN, sid, &[]).await;
                    }
                })
            });
            self.closed = true;
        }
        // Do not shutdown TLS if pooled — Drop will return session
        if self.pool_key.is_some() {
            return Poll::Ready(Ok(()));
        }
        match self.raw.as_mut() {
            Some(r) => Pin::new(r).poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks_addr_domain() {
        let mut v = Vec::new();
        append_socks_addr(&mut v, "example.com", 443).unwrap();
        assert_eq!(v[0], 0x03);
        assert_eq!(v[1], 11);
    }
}
