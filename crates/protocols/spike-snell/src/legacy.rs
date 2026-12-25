//! Snell v1-v3 stream framing.

use super::{
    CMD_CONNECT, CMD_CONNECT_V2, CMD_UDP, MAX_PAYLOAD, NONCE_SIZE, RESP_ERROR, RESP_PONG,
    RESP_TUNNEL, ReplyError, SALT_SIZE, TAG_SIZE, incr_nonce, snell_kdf, snell_kdf32,
};
use anyhow::{Result, bail};
use rand::Rng;
use ring::aead::{AES_128_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use spike_transport::{AnyStream, finish_pending_write};
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const RX_BUF_INITIAL_CAP: usize = 16 * 1024 + 128;
const RX_BUF_COMPACT_THRESHOLD: usize = 4 * 1024;
const LEGACY_LEN_WIRE: usize = 2 + TAG_SIZE;

enum DecryptStep {
    NeedMore(usize),
    Frame { delivered: usize },
    ZeroClose,
}

/// Snell v1-v3 stream: SS AEAD-2017 framing around the Snell CONNECT header,
/// with independent encrypted length and payload records and no v4 padding.
pub struct SnellLegacyConn {
    raw: AnyStream,
    psk: Vec<u8>,
    version: u8,
    preserve_frame_boundaries: bool,
    enc: LegacyCipher,
    dec: Option<LegacyCipher>,
    enc_nonce: [u8; NONCE_SIZE],
    dec_nonce: [u8; NONCE_SIZE],
    salt: [u8; SALT_SIZE],
    salt_sent: bool,
    rx_raw: Vec<u8>,
    rx_raw_pos: usize,
    rx_raw_len: usize,
    pending_payload_len: Option<usize>,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    pending_read_err: Option<io::Error>,
    status_pending: bool,
    read_eof: bool,
    tx_buf: Vec<u8>,
    tx_pos: usize,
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

    fn seal_appending(
        &self,
        nonce: &mut [u8; NONCE_SIZE],
        buf: &mut Vec<u8>,
        from: usize,
    ) -> Result<()> {
        let tag = self
            .0
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(*nonce),
                Aad::empty(),
                &mut buf[from..],
            )
            .map_err(|e| anyhow::anyhow!("snell legacy seal: {e}"))?;
        buf.extend_from_slice(tag.as_ref());
        incr_nonce(nonce);
        Ok(())
    }

    fn open_in_place<'a>(
        &self,
        nonce: &mut [u8; NONCE_SIZE],
        record: &'a mut [u8],
    ) -> Result<&'a mut [u8]> {
        let plain = self
            .0
            .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::empty(), record)
            .map_err(|e| anyhow::anyhow!("snell legacy open: {e}"))?;
        incr_nonce(nonce);
        Ok(plain)
    }

    #[cfg(test)]
    pub(super) fn seal(&self, nonce: &[u8; 12], data: &[u8]) -> Result<Vec<u8>> {
        let mut sealed = Vec::with_capacity(data.len() + TAG_SIZE);
        sealed.extend_from_slice(data);
        let mut nonce = *nonce;
        self.seal_appending(&mut nonce, &mut sealed, 0)?;
        Ok(sealed)
    }

    #[cfg(test)]
    pub(super) fn open(&self, nonce: &[u8; 12], data: &[u8]) -> Result<Vec<u8>> {
        let mut plain = data.to_vec();
        let mut nonce = *nonce;
        let len = self.open_in_place(&mut nonce, &mut plain)?.len();
        plain.truncate(len);
        Ok(plain)
    }
}

impl SnellLegacyConn {
    fn new_with_mode(
        raw: AnyStream,
        psk: &[u8],
        version: u8,
        preserve_frame_boundaries: bool,
    ) -> Result<Self> {
        let mut salt = [0u8; SALT_SIZE];
        rand::rng().fill_bytes(&mut salt);
        let enc = LegacyCipher::new(psk, &salt, version)?;
        Ok(Self {
            raw,
            psk: psk.to_vec(),
            version,
            preserve_frame_boundaries,
            enc,
            dec: None,
            enc_nonce: [0u8; NONCE_SIZE],
            dec_nonce: [0u8; NONCE_SIZE],
            salt,
            salt_sent: false,
            rx_raw: Vec::new(),
            rx_raw_pos: 0,
            rx_raw_len: 0,
            pending_payload_len: None,
            rx_plain: Vec::new(),
            rx_pos: 0,
            pending_read_err: None,
            status_pending: true,
            read_eof: false,
            tx_buf: Vec::new(),
            tx_pos: 0,
            pending_write_plain: None,
            flushed_write_plain: None,
        })
    }

    pub(super) fn new(raw: AnyStream, psk: &[u8], version: u8) -> Result<Self> {
        Self::new_with_mode(raw, psk, version, false)
    }

    /// Open a connection for a UDP session without writing a CONNECT header.
    pub fn new_for_udp(raw: AnyStream, psk: &[u8], version: u8) -> Result<Self> {
        Self::new_with_mode(raw, psk, version, true)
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
        let mut hdr = Vec::with_capacity(6 + host.len());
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

    /// Write one AEAD-2017 frame, coalescing the initial salt when unsent.
    async fn write_frame(&mut self, data: &[u8]) -> Result<()> {
        self.encode_frame(data)?;
        std::future::poll_fn(|cx| self.poll_flush_pending(cx)).await?;
        Ok(())
    }

    fn rx_available(&self) -> usize {
        self.rx_raw_len - self.rx_raw_pos
    }

    fn poll_fill_rx(&mut self, cx: &mut TaskContext<'_>, needed: usize) -> Poll<io::Result<usize>> {
        let available = self.rx_available();
        if available == 0 {
            self.rx_raw_pos = 0;
            self.rx_raw_len = 0;
        } else if self.rx_raw_pos > 0
            && (self.rx_raw.len() - self.rx_raw_len < needed.saturating_sub(available)
                || self.rx_raw.len() - self.rx_raw_len < RX_BUF_COMPACT_THRESHOLD)
        {
            self.rx_raw.copy_within(self.rx_raw_pos..self.rx_raw_len, 0);
            self.rx_raw_len = available;
            self.rx_raw_pos = 0;
        }
        let min_cap = needed.max(RX_BUF_INITIAL_CAP);
        if self.rx_raw.len() < min_cap {
            self.rx_raw.resize(min_cap, 0);
        }
        let mut read_buf = ReadBuf::new(&mut self.rx_raw[self.rx_raw_len..]);
        match Pin::new(&mut self.raw).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                self.rx_raw_len += n;
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn try_decrypt_one_into(&mut self, out: &mut ReadBuf<'_>) -> io::Result<DecryptStep> {
        if self.dec.is_none() {
            if self.rx_available() < SALT_SIZE {
                return Ok(DecryptStep::NeedMore(SALT_SIZE));
            }
            let salt = &self.rx_raw[self.rx_raw_pos..self.rx_raw_pos + SALT_SIZE];
            self.dec = Some(
                LegacyCipher::new(&self.psk, salt, self.version)
                    .map_err(|error| io::Error::other(error.to_string()))?,
            );
            self.rx_raw_pos += SALT_SIZE;
        }

        let payload_len = match self.pending_payload_len {
            Some(payload_len) => payload_len,
            None => {
                if self.rx_available() < LEGACY_LEN_WIRE {
                    return Ok(DecryptStep::NeedMore(LEGACY_LEN_WIRE));
                }
                let dec = self
                    .dec
                    .as_ref()
                    .expect("snell legacy decryptor initialized");
                let len_slice =
                    &mut self.rx_raw[self.rx_raw_pos..self.rx_raw_pos + LEGACY_LEN_WIRE];
                let plain_len = dec
                    .open_in_place(&mut self.dec_nonce, len_slice)
                    .map_err(|error| io::Error::other(error.to_string()))?;
                if plain_len.len() != 2 {
                    return Err(io::Error::other("snell legacy invalid length frame"));
                }
                let payload_len = u16::from_be_bytes([plain_len[0], plain_len[1]]) as usize;
                self.rx_raw_pos += LEGACY_LEN_WIRE;
                if payload_len > MAX_PAYLOAD {
                    return Err(io::Error::other("snell legacy frame too large"));
                }
                if payload_len == 0 {
                    return Ok(DecryptStep::ZeroClose);
                }
                self.pending_payload_len = Some(payload_len);
                payload_len
            }
        };

        let wire_len = payload_len + TAG_SIZE;
        if self.rx_available() < wire_len {
            return Ok(DecryptStep::NeedMore(wire_len));
        }
        let body_start = self.rx_raw_pos;
        let body_end = body_start + wire_len;
        let dec = self
            .dec
            .as_ref()
            .expect("snell legacy decryptor initialized");
        let plain = dec
            .open_in_place(&mut self.dec_nonce, &mut self.rx_raw[body_start..body_end])
            .map_err(|error| io::Error::other(error.to_string()))?;
        self.rx_raw_pos = body_end;
        self.pending_payload_len = None;

        let mut payload: &[u8] = plain;
        if self.status_pending {
            let Some((&status, rest)) = payload.split_first() else {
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
            payload = rest;
        }

        let n = out.remaining().min(payload.len());
        out.put_slice(&payload[..n]);
        if n < payload.len() {
            self.rx_plain.clear();
            self.rx_plain.extend_from_slice(&payload[n..]);
            self.rx_pos = 0;
        }
        Ok(DecryptStep::Frame { delivered: n })
    }

    fn poll_flush_pending(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        while self.tx_pos < self.tx_buf.len() {
            match Pin::new(&mut self.raw).poll_write(cx, &self.tx_buf[self.tx_pos..]) {
                Poll::Ready(Ok(0)) => {
                    self.tx_buf.clear();
                    self.tx_pos = 0;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "snell legacy write zero",
                    )));
                }
                Poll::Ready(Ok(written)) => self.tx_pos += written,
                Poll::Ready(Err(error)) => {
                    self.tx_buf.clear();
                    self.tx_pos = 0;
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_buf.clear();
        self.tx_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn encode_frame(&mut self, data: &[u8]) -> Result<()> {
        if data.len() > MAX_PAYLOAD {
            bail!("snell legacy payload too large");
        }
        self.tx_buf.clear();
        self.tx_pos = 0;
        let salt_len = if self.salt_sent { 0 } else { SALT_SIZE };
        let total_len = salt_len + LEGACY_LEN_WIRE + data.len() + TAG_SIZE;
        self.tx_buf.reserve(total_len);
        if !self.salt_sent {
            self.tx_buf.extend_from_slice(&self.salt);
            self.salt_sent = true;
        }
        let len_start = self.tx_buf.len();
        self.tx_buf
            .extend_from_slice(&(data.len() as u16).to_be_bytes());
        self.enc
            .seal_appending(&mut self.enc_nonce, &mut self.tx_buf, len_start)?;
        let payload_start = self.tx_buf.len();
        self.tx_buf.extend_from_slice(data);
        self.enc
            .seal_appending(&mut self.enc_nonce, &mut self.tx_buf, payload_start)?;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn tx_buf_ptr_and_cap(&self) -> (usize, usize) {
        (self.tx_buf.as_ptr() as usize, self.tx_buf.capacity())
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
        let mut written = 0usize;

        if this.rx_pos < this.rx_plain.len() {
            let n = out.remaining().min(this.rx_plain.len() - this.rx_pos);
            out.put_slice(&this.rx_plain[this.rx_pos..this.rx_pos + n]);
            this.rx_pos += n;
            written += n;
            if this.rx_pos == this.rx_plain.len() {
                this.rx_plain.clear();
                this.rx_pos = 0;
            }
            if this.preserve_frame_boundaries || out.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
        }

        if this.pending_read_err.is_some() {
            if written > 0 {
                return Poll::Ready(Ok(()));
            }
            return Poll::Ready(Err(this.pending_read_err.take().unwrap()));
        }

        loop {
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }
            match this.try_decrypt_one_into(out) {
                Ok(DecryptStep::Frame { delivered }) => {
                    written += delivered;
                    if written > 0 && (this.preserve_frame_boundaries || out.remaining() == 0) {
                        return Poll::Ready(Ok(()));
                    }
                }
                Ok(DecryptStep::ZeroClose) => {
                    this.read_eof = true;
                    if this.status_pending {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            ReplyError::Closed,
                        )));
                    }
                    return Poll::Ready(Ok(()));
                }
                Ok(DecryptStep::NeedMore(needed)) => {
                    if written > 0 {
                        return Poll::Ready(Ok(()));
                    }
                    match this.poll_fill_rx(cx, needed) {
                        Poll::Ready(Ok(0)) => {
                            this.read_eof = true;
                            if this.pending_payload_len.is_some() || this.rx_available() > 0 {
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
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Ok(_)) => {}
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                Err(error) => {
                    if written > 0 {
                        this.pending_read_err = Some(error);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(error));
                }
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
                    return Poll::Ready(finish_pending_write(
                        &mut this.pending_write_plain,
                        buf,
                        "snell legacy",
                    ));
                }
            }
            Poll::Ready(Err(error)) => {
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
        if let Err(error) = this.encode_frame(&buf[..accepted]) {
            return Poll::Ready(Err(io::Error::other(error.to_string())));
        }
        match this.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(accepted)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => {
                this.pending_write_plain = Some(buf[..accepted].to_vec());
                Poll::Pending
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => {
                if let Some(plain) = self.pending_write_plain.take() {
                    self.flushed_write_plain = Some(plain);
                }
                Pin::new(&mut self.raw).poll_flush(cx)
            }
            Poll::Ready(Err(error)) => {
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
