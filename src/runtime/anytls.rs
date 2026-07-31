//! AnyTLS client (TLS + session frames + single stream).
//!
//! Spec: https://github.com/anytls/anytls-go/blob/main/docs/protocol.md
//!
//! MVP: one TCP stream per dial (no session pool). Auth + cmdSettings +
//! cmdSYN (+ wait SYNACK for v2) + SOCKS target + cmdPSH relay.

use crate::runtime::stream::AnyStream;
use anyhow::{bail, Context, Result};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::io;
use std::pin::Pin;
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
pub async fn dial_anytls(
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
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
    // Auth: sha256(password) || u16be padding_len || padding
    let hash = Sha256::digest(password.as_bytes());
    let mut pad = [0u8; 30]; // default padding0 = 30-30
    rand::thread_rng().fill_bytes(&mut pad);
    let mut auth = Vec::with_capacity(32 + 2 + pad.len());
    auth.extend_from_slice(&hash);
    auth.extend_from_slice(&(pad.len() as u16).to_be_bytes());
    auth.extend_from_slice(&pad);
    stream.write_all(&auth).await?;

    let stream_id: u32 = 1;
    // cmdSettings (streamId=0 typically)
    let settings = b"v=2\nclient=spike/0.1.0\npadding-md5=00000000000000000000000000000000\n";
    write_frame(&mut stream, CMD_SETTINGS, 0, settings).await?;

    // cmdSYN
    write_frame(&mut stream, CMD_SYN, stream_id, &[]).await?;

    // Wait for SYNACK (v2) or first useful frame; also drain waste/heart/settings.
    wait_synack(&mut stream, stream_id).await?;

    // SOCKS address as first application data (PSH)
    let mut addr = Vec::new();
    append_socks_addr(&mut addr, target_host, target_port)?;
    write_frame(&mut stream, CMD_PSH, stream_id, &addr).await?;

    Ok(AnyStream::new(AnyTlsStream {
        raw: stream,
        stream_id,
        rx: Vec::new(),
        rx_pos: 0,
        closed: false,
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
    raw: AnyStream,
    stream_id: u32,
    rx: Vec<u8>,
    rx_pos: usize,
    closed: bool,
}

impl AnyTlsStream {
    async fn fill_rx(&mut self) -> io::Result<()> {
        if self.closed {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "anytls closed"));
        }
        loop {
            let (cmd, sid, data) = read_frame(&mut self.raw)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            match cmd {
                CMD_WASTE => continue,
                CMD_HEART_REQ => {
                    write_frame(&mut self.raw, CMD_HEART_RESP, 0, &[])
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
        // Chunk large writes
        match tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                let mut off = 0;
                while off < buf.len() {
                    let end = (off + 0xFFFF).min(buf.len());
                    write_frame(&mut this.raw, CMD_PSH, sid, &buf[off..end]).await?;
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
        Pin::new(&mut self.raw).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if !self.closed {
            let sid = self.stream_id;
            let this = &mut *self;
            let _ = tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current()
                    .block_on(write_frame(&mut this.raw, CMD_FIN, sid, &[]))
            });
            self.closed = true;
        }
        Pin::new(&mut self.raw).poll_shutdown(cx)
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
