//! Identity v2 and the authenticated v4 stream over an ECH-TLS transport.

use crate::{ReplyError, SnellConn};
use anyhow::{Result, ensure};
use ring::{digest, hmac};
use spike_transport::AnyStream;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

pub fn identity(psk: &[u8], exporter: &[u8; 32], nonce: &[u8; 16]) -> Result<[u8; 56]> {
    ensure!(!psk.is_empty(), "Snell PSK cannot be empty");
    let label = digest::digest(&digest::SHA256, b"oix/snell-ech/2/auth-root");
    let root = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, label.as_ref()), psk);
    let root = hmac::Key::new(hmac::HMAC_SHA256, root.as_ref());
    let id = hmac::sign(&root, b"identity\x01");
    let auth = hmac::sign(&root, b"authentication\x01");
    let mut context = [0u8; 72];
    context[..8].copy_from_slice(b"DLSNID02");
    context[8..40].copy_from_slice(exporter);
    context[40..56].copy_from_slice(nonce);
    context[56..72].copy_from_slice(&id.as_ref()[..16]);
    let auth = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, auth.as_ref()), &context);
    let mut preface = [0; 56];
    preface[..16].copy_from_slice(nonce);
    preface[16..24].copy_from_slice(b"DLSNID02");
    preface[24..40].copy_from_slice(&id.as_ref()[..16]);
    preface[40..].copy_from_slice(&auth.as_ref()[..16]);
    Ok(preface)
}

pub struct EchConn {
    inner: SnellConn,
    reply: Vec<u8>,
    reply_done: bool,
    failed: bool,
    reusable: bool,
}

impl EchConn {
    pub async fn connect(
        raw: AnyStream,
        psk: &[u8],
        exporter: &[u8; 32],
        host: &str,
        port: u16,
        reuse: bool,
    ) -> Result<Self> {
        ensure!(
            !host.is_empty() && host.len() <= 255 && port != 0,
            "invalid Snell CONNECT target"
        );
        let mut request = Vec::with_capacity(6 + host.len());
        request.extend_from_slice(&[1, if reuse { 5 } else { 1 }, 0, host.len() as u8]);
        request.extend_from_slice(host.as_bytes());
        request.extend_from_slice(&port.to_be_bytes());
        Self::open(raw, psk, exporter, &request, reuse, false).await
    }

    pub async fn udp(raw: AnyStream, psk: &[u8], exporter: &[u8; 32]) -> Result<Self> {
        Self::open(raw, psk, exporter, &[1, 6, 0], false, true).await
    }

    async fn open(
        raw: AnyStream,
        psk: &[u8],
        exporter: &[u8; 32],
        request: &[u8],
        reuse: bool,
        udp: bool,
    ) -> Result<Self> {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce)
            .map_err(|_| anyhow::anyhow!("generate Snell identity nonce"))?;
        let preface = identity(psk, exporter, &nonce)?;
        let inner = if udp {
            SnellConn::new_ech_udp(raw, psk, nonce, preface, request).await?
        } else {
            SnellConn::new_ech(raw, psk, nonce, preface, request, reuse).await?
        };
        Ok(Self {
            inner,
            reply: vec![],
            reply_done: false,
            failed: false,
            reusable: reuse,
        })
    }

    pub async fn begin_reuse(&mut self, host: &str, port: u16) -> Result<()> {
        ensure!(
            !host.is_empty() && host.len() <= 255 && port != 0,
            "invalid Snell CONNECT target"
        );
        ensure!(
            !self.failed && self.reusable && self.inner.ech_write_closed(),
            "Snell session cannot be reused"
        );
        ensure!(
            !self.inner.ech_input_ready().await,
            "Snell idle connection has unexpected input"
        );
        self.inner.ech_begin_reuse(host, port).await?;
        self.reply.clear();
        self.reply_done = false;
        Ok(())
    }

    /// Synchronously complete reuse when the connection is already known to be
    /// unusable or has already observed both close markers. Returns `None` only
    /// when an async wait for the peer's closing zero record is still required.
    pub fn try_finish_reuse_now(&mut self) -> Option<Result<()>> {
        if self.failed || !self.reusable || !self.inner.ech_write_closed() {
            self.failed = true;
            return Some(Err(anyhow::anyhow!("Snell session cannot be reused")));
        }
        if !self.inner.ech_zero_received() {
            return None;
        }
        if !self.reply_done {
            self.failed = true;
            return Some(Err(anyhow::anyhow!("Snell session closed before reply")));
        }
        if self.inner.ech_input_ready_now() {
            self.failed = true;
            return Some(Err(anyhow::anyhow!("Snell session has trailing input")));
        }
        Some(Ok(()))
    }

    /// A caller may drop while waiting for the peer's zero. Resume the owned
    /// read state, but never discard application data to manufacture a clean end.
    pub async fn finish_reuse(&mut self) -> Result<()> {
        if let Some(result) = self.try_finish_reuse_now() {
            return result;
        }
        let wait = async {
            let mut byte = [0];
            ensure!(
                self.read(&mut byte).await? == 0,
                "Snell session has unread application data"
            );
            ensure!(
                self.inner.ech_zero_received(),
                "Snell peer closed without a zero record"
            );
            ensure!(
                !self.inner.ech_input_ready().await,
                "Snell session has trailing input"
            );
            Ok(())
        };
        let result = tokio::time::timeout(Duration::from_secs(2), wait)
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("Snell reuse close timed out")));
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn poll_reply(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.reply_done {
            let mut byte = [0];
            let mut buf = ReadBuf::new(&mut byte);
            std::task::ready!(Pin::new(&mut self.inner).poll_read(cx, &mut buf))?;
            if buf.filled().is_empty() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    ReplyError::Closed,
                )));
            }
            if self.reply.is_empty() {
                match byte[0] {
                    0 => {
                        self.reply_done = true;
                        break;
                    }
                    2 => self.reply.push(2),
                    other => {
                        return Poll::Ready(Err(io::Error::other(ReplyError::Unknown(other))));
                    }
                }
                continue;
            }
            self.reply.push(byte[0]);
            if self.reply.len() >= 3 && self.reply.len() == 3 + usize::from(self.reply[2]) {
                // The peer's arbitrary message is deliberately not surfaced.
                return Poll::Ready(Err(io::Error::other(ReplyError::RejectedWithCode(
                    self.reply[1],
                ))));
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for EchConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.failed {
            return Poll::Ready(Err(io::Error::other("Snell ECH session failed")));
        }
        let result = match self.poll_reply(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_read(cx, buf),
            other => other,
        };
        if matches!(result, Poll::Ready(Err(_))) {
            self.failed = true;
        }
        result
    }
}

impl AsyncWrite for EchConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.failed || self.inner.ech_write_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Snell write side is closed",
            )));
        }
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Err(_))) {
            self.failed = true;
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_flush(cx);
        if matches!(result, Poll::Ready(Err(_))) {
            self.failed = true;
        }
        result
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_shutdown(cx);
        if matches!(result, Poll::Ready(Err(_))) {
            self.failed = true;
        }
        result
    }
}

#[cfg(test)]
mod tests;
