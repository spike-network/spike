//! Snell v1-v3 stream framing.

use super::{
    CMD_CONNECT, CMD_CONNECT_V2, CMD_UDP, MAX_PAYLOAD, NONCE_SIZE, RESP_ERROR, RESP_PONG,
    RESP_TUNNEL, ReplyError, SALT_SIZE, TAG_SIZE, incr_nonce, snell_kdf, snell_kdf32,
};
use anyhow::{Result, bail};
use bytes::BytesMut;
use rand::Rng;
use ring::aead::{AES_128_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use spike_transport::{AnyStream, finish_pending_write};
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Snell v1-v3 stream: SS AEAD-2017 framing around the Snell CONNECT header,
/// with independent encrypted length and payload records and no v4 padding.
pub struct SnellLegacyConn {
    raw: AnyStream,
    psk: Vec<u8>,
    version: u8,
    enc: LegacyCipher,
    dec: Option<LegacyCipher>,
    enc_nonce: [u8; NONCE_SIZE],
    dec_nonce: [u8; NONCE_SIZE],
    salt: [u8; SALT_SIZE],
    salt_sent: bool,
    rx_raw: BytesMut,
    pending_payload_len: Option<usize>,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    status_pending: bool,
    read_eof: bool,
    pending_write: Vec<u8>,
    pending_write_pos: usize,
    pending_write_accepted: usize,
    pending_write_plain: Option<Vec<u8>>,
    flushed_write_plain: Option<Vec<u8>>,
}

/// ChaCha20-Poly1305 for v1, AES-128-GCM for v2 and v3.
pub(super) struct LegacyCipher(LessSafeKey);

impl LegacyCipher {
    pub(super) fn new(psk: &[u8], salt: &[u8], version: u8) -> Result<Self> {
        let key = if version == 1 {
            UnboundKey::new(&CHACHA20_POLY1305, &snell_kdf32(psk, salt)?)
        } else {
            UnboundKey::new(&AES_128_GCM, &snell_kdf(psk, salt)?)
        }
        .map_err(|e| anyhow::anyhow!("snell legacy key: {e}"))?;
        Ok(Self(LessSafeKey::new(key)))
    }

    pub(super) fn seal(&self, nonce: &[u8; 12], data: &[u8]) -> Result<Vec<u8>> {
        let mut sealed = Vec::with_capacity(data.len() + TAG_SIZE);
        sealed.extend_from_slice(data);
        self.0
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(*nonce),
                Aad::empty(),
                &mut sealed,
            )
            .map_err(|e| anyhow::anyhow!("snell legacy seal: {e}"))?;
        Ok(sealed)
    }

    pub(super) fn open(&self, nonce: &[u8; 12], data: &[u8]) -> Result<Vec<u8>> {
        let mut plain = data.to_vec();
        let len = self
            .0
            .open_in_place(
                Nonce::assume_unique_for_key(*nonce),
                Aad::empty(),
                &mut plain,
            )
            .map_err(|e| anyhow::anyhow!("snell legacy open: {e}"))?
            .len();
        plain.truncate(len);
        Ok(plain)
    }
}

impl SnellLegacyConn {
    pub(super) fn new(raw: AnyStream, psk: &[u8], version: u8) -> Result<Self> {
        let mut salt = [0u8; SALT_SIZE];
        rand::rng().fill_bytes(&mut salt);
        let enc = LegacyCipher::new(psk, &salt, version)?;
        Ok(Self {
            raw,
            psk: psk.to_vec(),
            version,
            enc,
            dec: None,
            enc_nonce: [0u8; NONCE_SIZE],
            dec_nonce: [0u8; NONCE_SIZE],
            salt,
            salt_sent: false,
            rx_raw: BytesMut::new(),
            pending_payload_len: None,
            rx_plain: Vec::new(),
            rx_pos: 0,
            status_pending: true,
            read_eof: false,
            pending_write: Vec::new(),
            pending_write_pos: 0,
            pending_write_accepted: 0,
            pending_write_plain: None,
            flushed_write_plain: None,
        })
    }

    /// Open a connection for a UDP session without writing a CONNECT header.
    pub fn new_for_udp(raw: AnyStream, psk: &[u8], version: u8) -> Result<Self> {
        Self::new(raw, psk, version)
    }

    /// Send the Snell UDP command header (`0x01 0x06 0x00`) as the first
    /// framed payload.
    pub async fn write_udp_header(&mut self) -> Result<()> {
        self.write_frame(&[0x01, CMD_UDP, 0x00]).await
    }

    pub(super) async fn write_connect_header(
        &mut self,
        host: &str,
        port: u16,
        version: u8,
    ) -> Result<()> {
        if host.is_empty() || host.len() > u8::MAX as usize {
            bail!("snell legacy target host length must be 1..=255 bytes");
        }
        let mut hdr = Vec::with_capacity(5 + host.len() + 2);
        hdr.push(0x01); // header version
        hdr.push(if version == 2 {
            CMD_CONNECT_V2
        } else {
            CMD_CONNECT
        });
        hdr.push(0); // empty client id
        hdr.push(host.len() as u8);
        hdr.extend_from_slice(host.as_bytes());
        hdr.extend_from_slice(&port.to_be_bytes());
        self.write_frame(&hdr).await
    }

    /// Write one AEAD-2017 frame, flushing the salt first.
    async fn write_frame(&mut self, data: &[u8]) -> Result<()> {
        use tokio::io::AsyncWriteExt;
        if !self.salt_sent {
            self.raw.write_all(&self.salt).await?;
            self.salt_sent = true;
        }
        let frame = self.frame_for_write(data)?;
        self.raw.write_all(&frame).await?;
        Ok(())
    }

    fn pump_decrypt(&mut self) -> io::Result<()> {
        if self.rx_pos < self.rx_plain.len() || self.read_eof {
            return Ok(());
        }
        if self.dec.is_none() {
            if self.rx_raw.len() < SALT_SIZE {
                return Ok(());
            }
            let salt = self.rx_raw.split_to(SALT_SIZE);
            self.dec = Some(
                LegacyCipher::new(&self.psk, &salt, self.version)
                    .map_err(|error| io::Error::other(error.to_string()))?,
            );
        }

        loop {
            if let Some(payload_len) = self.pending_payload_len {
                let wire_len = payload_len + 16;
                if self.rx_raw.len() < wire_len {
                    return Ok(());
                }
                let payload = self.rx_raw.split_to(wire_len);
                let plain = self
                    .dec
                    .as_ref()
                    .expect("snell legacy decryptor initialized")
                    .open(&self.dec_nonce, &payload)
                    .map_err(|error| io::Error::other(error.to_string()))?;
                incr_nonce(&mut self.dec_nonce);
                self.pending_payload_len = None;

                if self.status_pending {
                    let Some((&status, payload)) = plain.split_first() else {
                        return Err(io::Error::other("snell legacy empty status frame"));
                    };
                    match status {
                        RESP_TUNNEL | RESP_PONG => {}
                        RESP_ERROR => {
                            self.read_eof = true;
                            return Err(io::Error::other(ReplyError::Rejected));
                        }
                        other => {
                            self.read_eof = true;
                            return Err(io::Error::other(ReplyError::Unknown(other)));
                        }
                    }
                    self.status_pending = false;
                    self.rx_plain.extend_from_slice(payload);
                } else {
                    self.rx_plain = plain;
                }
                self.rx_pos = 0;
                if !self.rx_plain.is_empty() {
                    return Ok(());
                }
                continue;
            }

            let length_wire_len = 2 + 16;
            if self.rx_raw.len() < length_wire_len {
                return Ok(());
            }
            let encrypted_len = self.rx_raw.split_to(length_wire_len);
            let plain_len = self
                .dec
                .as_ref()
                .expect("snell legacy decryptor initialized")
                .open(&self.dec_nonce, &encrypted_len)
                .map_err(|error| io::Error::other(error.to_string()))?;
            incr_nonce(&mut self.dec_nonce);
            if plain_len.len() != 2 {
                return Err(io::Error::other("snell legacy invalid length frame"));
            }
            let payload_len = u16::from_be_bytes([plain_len[0], plain_len[1]]) as usize;
            if payload_len > MAX_PAYLOAD {
                return Err(io::Error::other("snell legacy frame too large"));
            }
            if payload_len == 0 {
                self.read_eof = true;
                if self.status_pending {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        ReplyError::Closed,
                    ));
                }
                return Ok(());
            }
            self.pending_payload_len = Some(payload_len);
        }
    }

    fn poll_flush_pending(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        while self.pending_write_pos < self.pending_write.len() {
            match Pin::new(&mut self.raw)
                .poll_write(cx, &self.pending_write[self.pending_write_pos..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "snell legacy write zero",
                    )));
                }
                Poll::Ready(Ok(written)) => self.pending_write_pos += written,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.pending_write.clear();
        self.pending_write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for SnellLegacyConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        loop {
            if this.rx_pos < this.rx_plain.len() {
                let n = out.remaining().min(this.rx_plain.len() - this.rx_pos);
                out.put_slice(&this.rx_plain[this.rx_pos..this.rx_pos + n]);
                this.rx_pos += n;
                if this.rx_pos == this.rx_plain.len() {
                    this.rx_plain.clear();
                    this.rx_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }
            if let Err(error) = this.pump_decrypt() {
                return Poll::Ready(Err(error));
            }
            if this.rx_pos < this.rx_plain.len() || this.read_eof {
                continue;
            }

            let mut chunk = [0u8; 16 * 1024];
            let mut read_buf = ReadBuf::new(&mut chunk);
            match Pin::new(&mut this.raw).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) if read_buf.filled().is_empty() => {
                    this.read_eof = true;
                    if this.pending_payload_len.is_some() || !this.rx_raw.is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "snell legacy truncated frame",
                        )));
                    }
                    if this.status_pending {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            ReplyError::Closed,
                        )));
                    }
                }
                Poll::Ready(Ok(())) => this.rx_raw.extend_from_slice(read_buf.filled()),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for SnellLegacyConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        match this.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => {
                if this.pending_write_plain.is_some() {
                    let result =
                        finish_pending_write(&mut this.pending_write_plain, buf, "snell legacy");
                    if result.is_ok() {
                        this.pending_write_accepted = 0;
                    }
                    return Poll::Ready(result);
                }
            }
            Poll::Ready(Err(error)) => {
                this.pending_write_accepted = 0;
                this.pending_write_plain = None;
                this.flushed_write_plain = None;
                return Poll::Ready(Err(error));
            }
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
        let accepted = buf.len().min(MAX_PAYLOAD);
        this.pending_write = match this.frame_for_write(&buf[..accepted]) {
            Ok(frame) => frame,
            Err(error) => return Poll::Ready(Err(io::Error::other(error.to_string()))),
        };
        match this.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(accepted)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => {
                this.pending_write_accepted = accepted;
                this.pending_write_plain = Some(buf[..accepted].to_vec());
                Poll::Pending
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => {
                self.pending_write_accepted = 0;
                if let Some(plain) = self.pending_write_plain.take() {
                    self.flushed_write_plain = Some(plain);
                }
                Pin::new(&mut self.raw).poll_flush(cx)
            }
            Poll::Ready(Err(error)) => {
                self.pending_write_accepted = 0;
                self.pending_write_plain = None;
                self.flushed_write_plain = None;
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                self.flushed_write_plain = None;
                Pin::new(&mut self.raw).poll_shutdown(cx)
            }
            other => other,
        }
    }
}

/// Marker helpers to keep the borrow checker happy inside poll_write.
impl SnellLegacyConn {
    fn frame_for_write(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        if data.len() > MAX_PAYLOAD {
            bail!("snell legacy payload too large");
        }
        let encrypted_len = self
            .enc
            .seal(&self.enc_nonce, &(data.len() as u16).to_be_bytes())?;
        incr_nonce(&mut self.enc_nonce);
        let encrypted_payload = self.enc.seal(&self.enc_nonce, data)?;
        incr_nonce(&mut self.enc_nonce);
        let mut frame = Vec::with_capacity(encrypted_len.len() + encrypted_payload.len());
        frame.extend_from_slice(&encrypted_len);
        frame.extend_from_slice(&encrypted_payload);
        Ok(frame)
    }
}
