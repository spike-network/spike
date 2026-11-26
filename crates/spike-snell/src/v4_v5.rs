//! Snell v4/v5 framed AEAD stream.

use super::{
    CMD_CONNECT, CMD_CONNECT_V2, CMD_UDP, HEADER_CIPHER, HEADER_PLAIN, INITIAL_PAD_MIN,
    INITIAL_PAD_SPAN, MAX_PAYLOAD, NONCE_SIZE, RESP_ERROR, RESP_PONG, RESP_TUNNEL, ReplyError,
    SALT_SIZE, TAG_SIZE, aead, open_in_place, read_exact_or_clean_eof, seal_appending, snell_kdf,
};
use anyhow::{Context, Result, bail};
use rand::{Rng, RngExt};
use ring::aead::LessSafeKey;
use spike_transport::{AnyStream, finish_pending_write};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll, Waker};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

pub(super) fn swap_padding(padding: &mut [u8], payload_cipher: &mut [u8]) {
    let limit = padding.len().min(payload_cipher.len());
    let mut i = 0;
    while i < limit {
        std::mem::swap(&mut padding[i], &mut payload_cipher[i]);
        i += 2;
    }
}

fn count_v4_payload_ones(payload_cipher: &[u8]) -> usize {
    let limit = payload_cipher.len() & !3;
    payload_cipher[..limit]
        .iter()
        .map(|b| b.count_ones() as usize)
        .sum()
}

fn make_v4_random_padding(length: usize) -> Vec<u8> {
    let mut padding = vec![0u8; length];
    rand::rng().fill_bytes(&mut padding);
    padding
}

fn make_v4_bit_count_padding(length: usize, one_bits: usize) -> Vec<u8> {
    let total_bits = 8 * length;
    if one_bits > total_bits {
        return make_v4_random_padding(length);
    }
    let mut bitset = vec![0u8; total_bits];
    for slot in bitset.iter_mut().take(one_bits) {
        *slot = 1;
    }
    // Fisher-Yates shuffle
    for i in (1..total_bits).rev() {
        let j = (rand::random::<u64>() % (i as u64 + 1)) as usize;
        bitset.swap(i, j);
    }
    let mut padding = vec![0u8; length];
    for (i, bit) in bitset.into_iter().enumerate() {
        if bit == 1 {
            padding[i / 8] |= 1 << (i % 8);
        }
    }
    padding
}

fn make_v4_padding(payload_cipher: &[u8], padding_length: usize) -> Vec<u8> {
    if padding_length == 0 {
        return Vec::new();
    }
    let payload_ones = count_v4_payload_ones(payload_cipher);
    let payload_bits = 8 * (payload_cipher.len() & !3);
    let payload_zeros = payload_bits - payload_ones;
    if payload_zeros == 0 {
        return make_v4_random_padding(padding_length);
    }
    let ratio = payload_ones as f64 / payload_zeros as f64;
    if ratio <= 0.5 || ratio >= 1.6 {
        return make_v4_random_padding(padding_length);
    }
    let target_base = if payload_zeros < payload_ones {
        0.4
    } else {
        1.6
    };
    let target_ratio = target_base + rand::random::<f64>() / 10.0;
    let total_bits = 8 * (padding_length + (payload_cipher.len() & !3));
    let target_ones_f =
        total_bits as f64 * (target_ratio / (target_ratio + 1.0)) - payload_ones as f64;
    if !target_ones_f.is_finite() || target_ones_f < 0.0 {
        return make_v4_random_padding(padding_length);
    }
    let target_ones = target_ones_f as usize;
    if target_ones > 8 * padding_length {
        return make_v4_random_padding(padding_length);
    }
    make_v4_bit_count_padding(padding_length, target_ones)
}

struct SnellReader {
    zero_received: bool,
    raw: tokio::io::ReadHalf<AnyStream>,
    psk: Vec<u8>,
    aead: Option<LessSafeKey>,
    nonce: [u8; NONCE_SIZE],
}

impl SnellReader {
    async fn read_frame(&mut self) -> Result<Vec<u8>> {
        if self.aead.is_none() {
            let mut salt = [0u8; SALT_SIZE];
            if !read_exact_or_clean_eof(&mut self.raw, &mut salt, "server salt").await? {
                return Ok(Vec::new());
            }
            let key = snell_kdf(&self.psk, &salt)?;
            self.aead = Some(aead(&key)?);
        }
        let cipher = self.aead.as_ref().context("snell reader not ready")?;
        let mut header_cipher = [0u8; HEADER_CIPHER];
        if !read_exact_or_clean_eof(&mut self.raw, &mut header_cipher, "frame header").await? {
            return Ok(Vec::new());
        }
        let header = open_in_place(cipher, &mut self.nonce, &mut header_cipher)
            .map_err(|error| anyhow::anyhow!("snell open header: {error}"))?;
        if header[0] != 4 {
            bail!("snell invalid frame header");
        }

        let padding_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let payload_len = u16::from_be_bytes([header[5], header[6]]) as usize;
        if payload_len == 0 {
            if padding_len != 0 {
                bail!("snell zero chunk with padding");
            }
            self.zero_received = true;
            return Ok(Vec::new());
        }
        if payload_len > MAX_PAYLOAD || padding_len > MAX_PAYLOAD {
            bail!("snell frame too large");
        }

        let mut frame = vec![0u8; padding_len + payload_len + TAG_SIZE];
        self.raw
            .read_exact(&mut frame)
            .await
            .context("snell read frame body")?;
        let (padding, payload_cipher) = frame.split_at_mut(padding_len);
        if padding_len > 0 {
            swap_padding(padding, payload_cipher);
        }
        open_in_place(cipher, &mut self.nonce, payload_cipher)
            .map_err(|error| anyhow::anyhow!("snell open payload: {error}"))?;
        // The frame buffer becomes the plaintext: drop the padding in front
        // and the tag behind it.
        frame.drain(..padding_len);
        frame.truncate(payload_len);
        Ok(frame)
    }
}

struct SnellWriter {
    preface: Vec<u8>,
    ech: bool,
    raw: tokio::io::WriteHalf<AnyStream>,
    aead: LessSafeKey,
    nonce: [u8; NONCE_SIZE],
    salt: [u8; SALT_SIZE],
    salt_sent: bool,
    initial_padding: usize,
}

impl SnellWriter {
    fn new(raw: tokio::io::WriteHalf<AnyStream>, psk: &[u8]) -> Result<Self> {
        let mut salt = [0u8; SALT_SIZE];
        rand::rng().fill_bytes(&mut salt);
        let key = snell_kdf(psk, &salt)?;
        Ok(Self {
            preface: Vec::new(),
            ech: false,
            raw,
            aead: aead(&key)?,
            nonce: [0u8; NONCE_SIZE],
            salt,
            salt_sent: false,
            initial_padding: INITIAL_PAD_MIN + (rand::random::<u32>() as usize % INITIAL_PAD_SPAN),
        })
    }

    async fn write_all_framed(&mut self, data: &[u8]) -> Result<()> {
        let mut offset = 0;
        while offset < data.len() {
            let end = (offset + MAX_PAYLOAD).min(data.len());
            let padding_len = if self.salt_sent {
                0
            } else {
                self.initial_padding
            };
            self.write_frame(&data[offset..end], padding_len).await?;
            offset = end;
        }
        Ok(())
    }

    async fn write_frame(&mut self, payload: &[u8], padding_len: usize) -> Result<()> {
        if payload.len() > MAX_PAYLOAD || padding_len > MAX_PAYLOAD {
            bail!("snell frame too large");
        }
        let mut header = [0u8; HEADER_PLAIN];
        header[0] = 4;
        header[3..5].copy_from_slice(&(padding_len as u16).to_be_bytes());
        header[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());

        // The whole frame is sealed in one buffer and sent with one write:
        // [salt] | header | padding | payload.
        let salt_len = if self.salt_sent { 0 } else { SALT_SIZE };
        let payload_cipher_len = if payload.is_empty() {
            0
        } else {
            payload.len() + TAG_SIZE
        };
        let mut frame =
            Vec::with_capacity(salt_len + HEADER_CIPHER + padding_len + payload_cipher_len);
        frame.extend_from_slice(&self.preface);
        frame.extend_from_slice(&self.salt[..salt_len]);
        let header_start = frame.len();
        frame.extend_from_slice(&header);
        seal_appending(&self.aead, &mut self.nonce, &mut frame, header_start)
            .map_err(|error| anyhow::anyhow!("snell seal header: {error}"))?;
        let padding_start = frame.len();
        let payload_start = padding_start + padding_len;
        frame.resize(payload_start, 0);
        if !payload.is_empty() {
            frame.extend_from_slice(payload);
            seal_appending(&self.aead, &mut self.nonce, &mut frame, payload_start)
                .map_err(|error| anyhow::anyhow!("snell seal payload: {error}"))?;
        }
        if padding_len > 0 {
            let (head, payload_cipher) = frame.split_at_mut(payload_start);
            let padding = &mut head[padding_start..];
            padding.copy_from_slice(&if self.ech {
                make_v4_random_padding(padding_len)
            } else {
                make_v4_padding(payload_cipher, padding_len)
            });
            swap_padding(padding, payload_cipher);
        }

        self.raw.write_all(&frame).await?;
        if self.ech {
            self.raw.flush().await?;
        }
        self.preface.clear();
        self.salt_sent = true;
        Ok(())
    }

    async fn configure_and_send_ech(
        &mut self,
        psk: &[u8],
        nonce: [u8; 16],
        preface: [u8; 56],
        request: &[u8],
    ) -> Result<()> {
        self.salt = nonce;
        self.aead = aead(&snell_kdf(psk, &nonce)?)?;
        self.salt_sent = true;
        self.preface = preface.to_vec();
        self.ech = true;
        let budget = 0x491usize.saturating_sub(request.len());
        let padding = if budget == 0 {
            0
        } else {
            rand::rng().random_range(1..=budget)
        };
        self.write_frame(request, padding).await?;
        self.raw.flush().await?;
        Ok(())
    }

    async fn write_close_frame(&mut self) -> Result<()> {
        self.write_frame(&[], 0).await?;
        self.raw.flush().await?;
        Ok(())
    }

    fn poll_flush_raw(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.raw).poll_flush(cx)
    }

    fn poll_shutdown_raw(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.raw).poll_shutdown(cx)
    }
}

type ReadFrameFuture =
    Pin<Box<dyn Future<Output = (SnellReader, Result<Vec<u8>>)> + Send + 'static>>;
type WriteFramesFuture =
    Pin<Box<dyn Future<Output = (SnellWriter, io::Result<usize>)> + Send + 'static>>;

pub struct SnellConn {
    reuse_shutdown: bool,
    write_closed: bool,
    shutdown_started: bool,
    shutdown_failed: bool,
    reader: Option<SnellReader>,
    writer: Option<SnellWriter>,
    read_future: Option<ReadFrameFuture>,
    write_future: Option<WriteFramesFuture>,
    write_plain: Option<Vec<u8>>,
    flushed_write_plain: Option<Vec<u8>>,
    r_plain: Vec<u8>,
    r_plain_pos: usize,
    reply_done: bool,
    read_eof: bool,
}

impl SnellConn {
    pub(super) fn new(raw: AnyStream, psk: &[u8]) -> Result<Self> {
        let (read, write) = tokio::io::split(raw);
        Ok(Self {
            reuse_shutdown: false,
            write_closed: false,
            shutdown_started: false,
            shutdown_failed: false,
            reader: Some(SnellReader {
                zero_received: false,
                raw: read,
                psk: psk.to_vec(),
                aead: None,
                nonce: [0u8; NONCE_SIZE],
            }),
            writer: Some(SnellWriter::new(write, psk)?),
            read_future: None,
            write_future: None,
            write_plain: None,
            flushed_write_plain: None,
            r_plain: Vec::new(),
            r_plain_pos: 0,
            reply_done: false,
            read_eof: false,
        })
    }

    pub fn new_for_udp(raw: AnyStream, psk: &[u8]) -> Result<Self> {
        Self::new(raw, psk)
    }

    pub(super) async fn new_ech(
        raw: AnyStream,
        psk: &[u8],
        nonce: [u8; 16],
        preface: [u8; 56],
        request: &[u8],
        reuse: bool,
    ) -> Result<Self> {
        let mut connection = Self::new(raw, psk)?;
        connection.reply_done = true; // Identity v2 has its own strict reply decoder.
        connection.reuse_shutdown = reuse;
        let writer = connection.writer.as_mut().unwrap();
        writer
            .configure_and_send_ech(psk, nonce, preface, request)
            .await?;
        Ok(connection)
    }

    pub(super) fn ech_zero_received(&self) -> bool {
        self.read_eof
            && self.r_plain_pos == self.r_plain.len()
            && self
                .reader
                .as_ref()
                .is_some_and(|reader| reader.zero_received)
    }

    pub(super) fn ech_write_closed(&self) -> bool {
        self.write_closed
    }

    pub(super) async fn ech_begin_reuse(&mut self, host: &str, port: u16) -> Result<()> {
        anyhow::ensure!(
            self.ech_zero_received() && self.r_plain_pos == self.r_plain.len(),
            "Snell connection has unread bytes"
        );
        self.read_eof = false;
        self.reader.as_mut().unwrap().zero_received = false;
        self.write_closed = false;
        self.shutdown_started = false;
        self.shutdown_failed = false;
        self.write_plain = None;
        self.flushed_write_plain = None;
        self.write_connect_header(host, port, true).await?;
        self.flush().await?;
        Ok(())
    }

    pub(super) fn ech_input_ready_now(&mut self) -> bool {
        let Some(reader) = self.reader.as_mut() else {
            return true;
        };
        let mut cx = TaskContext::from_waker(Waker::noop());
        let mut byte = [0];
        let mut buf = ReadBuf::new(&mut byte);
        Pin::new(&mut reader.raw)
            .poll_read(&mut cx, &mut buf)
            .is_ready()
    }

    pub(super) async fn ech_input_ready(&mut self) -> bool {
        self.ech_input_ready_now()
    }

    pub async fn write_udp_header(&mut self) -> Result<()> {
        self.writer
            .as_mut()
            .context("snell writer unavailable")?
            .write_all_framed(&[0x01, CMD_UDP, 0x00])
            .await
    }

    pub(super) async fn write_connect_header(
        &mut self,
        host: &str,
        port: u16,
        reuse: bool,
    ) -> Result<()> {
        if host.is_empty() {
            bail!("snell host is empty");
        }
        if host.len() > 255 {
            bail!("snell host too long");
        }
        let mut hdr = Vec::with_capacity(5 + host.len() + 2);
        hdr.push(0x01); // HeaderVersion
        hdr.push(if reuse { CMD_CONNECT_V2 } else { CMD_CONNECT });
        hdr.push(0); // empty client id
        hdr.push(host.len() as u8);
        hdr.extend_from_slice(host.as_bytes());
        hdr.extend_from_slice(&port.to_be_bytes());
        self.writer
            .as_mut()
            .context("snell writer unavailable")?
            .write_all_framed(&hdr)
            .await
    }

    fn start_read_frame(&mut self) -> io::Result<()> {
        let mut reader = self
            .reader
            .take()
            .ok_or_else(|| io::Error::other("snell reader unavailable"))?;
        self.read_future = Some(Box::pin(async move {
            let result = reader.read_frame().await;
            (reader, result)
        }));
        Ok(())
    }

    fn poll_write_completion(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<usize>> {
        let poll = self
            .write_future
            .as_mut()
            .expect("write future exists")
            .as_mut()
            .poll(cx);
        match poll {
            Poll::Pending => Poll::Pending,
            Poll::Ready((writer, result)) => {
                self.write_future = None;
                self.writer = Some(writer);
                Poll::Ready(result)
            }
        }
    }
}

impl AsyncRead for SnellConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.r_plain_pos < self.r_plain.len() {
                if !self.reply_done {
                    let status = self.r_plain[self.r_plain_pos];
                    self.r_plain_pos += 1;
                    self.reply_done = true;
                    match status {
                        RESP_TUNNEL | RESP_PONG => {}
                        RESP_ERROR => {
                            return Poll::Ready(Err(io::Error::other(ReplyError::Rejected)));
                        }
                        other => {
                            return Poll::Ready(Err(io::Error::other(ReplyError::Unknown(other))));
                        }
                    }
                    continue;
                }
                let n = std::cmp::min(buf.remaining(), self.r_plain.len() - self.r_plain_pos);
                buf.put_slice(&self.r_plain[self.r_plain_pos..self.r_plain_pos + n]);
                self.r_plain_pos += n;
                return Poll::Ready(Ok(()));
            }
            if self.read_eof {
                return Poll::Ready(Ok(()));
            }
            if self.read_future.is_none()
                && let Err(error) = self.start_read_frame()
            {
                return Poll::Ready(Err(error));
            }
            let poll = self
                .read_future
                .as_mut()
                .expect("read future exists")
                .as_mut()
                .poll(cx);
            match poll {
                Poll::Pending => return Poll::Pending,
                Poll::Ready((reader, result)) => {
                    self.read_future = None;
                    self.reader = Some(reader);
                    match result {
                        Ok(chunk) if chunk.is_empty() => {
                            if !self.reply_done {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    ReplyError::Closed,
                                )));
                            }
                            self.read_eof = true;
                        }
                        Ok(chunk) => {
                            self.r_plain = chunk;
                            self.r_plain_pos = 0;
                        }
                        Err(error) => return Poll::Ready(Err(io::Error::other(error))),
                    }
                }
            }
        }
    }
}

impl AsyncWrite for SnellConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.shutdown_started || self.write_closed || self.shutdown_failed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "snell write side is closed",
            )));
        }
        if self.write_future.is_none() && self.write_plain.is_some() {
            return Poll::Ready(finish_pending_write(&mut self.write_plain, buf, "snell"));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_future.is_none() {
            if let Some(flushed) = self.flushed_write_plain.take()
                && buf.starts_with(&flushed)
            {
                return Poll::Ready(Ok(flushed.len()));
            }
            let Some(mut writer) = self.writer.take() else {
                return Poll::Ready(Err(io::Error::other("snell writer unavailable")));
            };
            let payload = buf.to_vec();
            self.write_plain = Some(payload.clone());
            self.write_future = Some(Box::pin(async move {
                let len = payload.len();
                let result = writer
                    .write_all_framed(&payload)
                    .await
                    .map(|()| len)
                    .map_err(io::Error::other);
                (writer, result)
            }));
        }
        match self.poll_write_completion(cx) {
            Poll::Ready(Ok(_)) => {
                Poll::Ready(finish_pending_write(&mut self.write_plain, buf, "snell"))
            }
            Poll::Ready(Err(error)) => {
                self.write_plain = None;
                self.flushed_write_plain = None;
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.write_future.is_some() {
            match self.poll_write_completion(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    self.write_plain = None;
                    self.flushed_write_plain = None;
                    if self.shutdown_started {
                        self.shutdown_failed = true;
                    }
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(_)) => {
                    if let Some(plain) = self.write_plain.take() {
                        self.flushed_write_plain = Some(plain);
                    }
                    if self.shutdown_started {
                        self.write_closed = true;
                        self.flushed_write_plain = None;
                    }
                }
            }
        }
        if let Some(plain) = self.write_plain.take() {
            self.flushed_write_plain = Some(plain);
        }
        let Some(writer) = self.writer.as_mut() else {
            return Poll::Ready(Err(io::Error::other("snell writer unavailable")));
        };
        writer.poll_flush_raw(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.shutdown_failed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "snell shutdown failed",
            )));
        }
        if self.write_closed {
            return Poll::Ready(Ok(()));
        }
        if self.write_future.is_some() {
            match self.poll_write_completion(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    self.write_plain = None;
                    self.flushed_write_plain = None;
                    if self.shutdown_started {
                        self.shutdown_failed = true;
                    }
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(_)) => {
                    self.write_plain = None;
                    self.flushed_write_plain = None;
                }
            }
        }
        self.write_plain = None;
        self.flushed_write_plain = None;
        if self.shutdown_started {
            self.write_closed = true;
            return Poll::Ready(Ok(()));
        }
        if self.reuse_shutdown {
            self.shutdown_started = true;
            let Some(mut writer) = self.writer.take() else {
                self.shutdown_failed = true;
                return Poll::Ready(Err(io::Error::other("snell writer unavailable")));
            };
            self.write_future = Some(Box::pin(async move {
                let result = writer
                    .write_close_frame()
                    .await
                    .map(|()| 0)
                    .map_err(io::Error::other);
                (writer, result)
            }));
            return match self.poll_write_completion(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(_)) => {
                    self.write_closed = true;
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(error)) => {
                    self.shutdown_failed = true;
                    Poll::Ready(Err(error))
                }
            };
        }
        let Some(writer) = self.writer.as_mut() else {
            return Poll::Ready(Err(io::Error::other("snell writer unavailable")));
        };
        match writer.poll_shutdown_raw(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                self.write_closed = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }
}

#[cfg(feature = "bench-internals")]
pub mod bench {
    use super::*;
    use crate::bench::MemoryIo;
    use std::sync::Arc;

    const KEY: [u8; 16] = [0x11; 16];

    /// A stream past its handshake: both directions share `KEY`, the salts are
    /// exchanged and the reply byte is consumed, so every frame is a
    /// steady-state frame without padding.
    fn keyed_conn(io: MemoryIo) -> SnellConn {
        let (read, write) = tokio::io::split(AnyStream::new(io));
        SnellConn {
            reuse_shutdown: false,
            write_closed: false,
            shutdown_started: false,
            shutdown_failed: false,
            reader: Some(SnellReader {
                zero_received: false,
                raw: read,
                psk: Vec::new(),
                aead: Some(aead(&KEY).unwrap()),
                nonce: [0; NONCE_SIZE],
            }),
            writer: Some(SnellWriter {
                preface: Vec::new(),
                ech: false,
                raw: write,
                aead: aead(&KEY).unwrap(),
                nonce: [0; NONCE_SIZE],
                salt: [0; SALT_SIZE],
                salt_sent: true,
                initial_padding: 0,
            }),
            read_future: None,
            write_future: None,
            write_plain: None,
            flushed_write_plain: None,
            r_plain: Vec::new(),
            r_plain_pos: 0,
            reply_done: true,
            read_eof: false,
        }
    }

    fn write_frames(conn: &mut SnellConn, payload: &[u8], frames: usize) -> usize {
        let mut cx = TaskContext::from_waker(Waker::noop());
        let mut written = 0;
        for _ in 0..frames {
            match Pin::new(&mut *conn).poll_write(&mut cx, payload) {
                Poll::Ready(Ok(n)) => written += n,
                other => panic!("in-memory bench write did not complete: {other:?}"),
            }
        }
        written
    }

    /// Writes `frames` payloads through the stream's `AsyncWrite`.
    pub fn encode_frames(payload: &[u8], frames: usize) -> usize {
        write_frames(&mut keyed_conn(MemoryIo::sink()), payload, frames)
    }

    /// The wire `encode_frames` produces, as input for `decode_frames`.
    pub fn wire_frames(payload: &[u8], frames: usize) -> Arc<[u8]> {
        let (io, wire) = MemoryIo::recorder();
        write_frames(&mut keyed_conn(io), payload, frames);
        Arc::from(wire.lock().unwrap().as_slice())
    }

    /// Reads `wire` through the stream's `AsyncRead` until EOF.
    pub fn decode_frames(wire: Arc<[u8]>) -> usize {
        let mut conn = keyed_conn(MemoryIo::source(wire));
        let mut cx = TaskContext::from_waker(Waker::noop());
        let mut buf = vec![0u8; 16 * 1024];
        let mut total = 0;
        loop {
            let mut read = ReadBuf::new(&mut buf);
            match Pin::new(&mut conn).poll_read(&mut cx, &mut read) {
                Poll::Ready(Ok(())) if read.filled().is_empty() => return total,
                Poll::Ready(Ok(())) => total += read.filled().len(),
                other => panic!("in-memory bench read did not complete: {other:?}"),
            }
        }
    }
}
