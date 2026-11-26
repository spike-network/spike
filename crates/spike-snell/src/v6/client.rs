//! Snell v6 TCP/UDP client: request encoding, handshake, and stream connections.

use super::crypto::derive_key;
use super::profile::{Profile, new_profile};
use super::record::{
    DecodeStep, MAX_WRITE_BATCH, RX_MAX_READ_CHUNK, RX_MIN_READ_CHUNK, RawReader, RawWriter,
    Reader, RecordReader, RecordWriter, RxDecoder, ShapedReader, ShapedWriter, TxEncoder,
    UnshapedReader, UnshapedWriter, Writer, choose_chunk_len,
};
use super::{
    ADDR_TYPE_IPV4, ADDR_TYPE_IPV6, CMD_CONNECT_V2, CMD_UDP, Mode, REPLY_ERROR, REPLY_PONG,
    REPLY_TUNNEL, REQUEST_VERSION, SALT_LEN, UDP_CMD_FORWARD,
};
use anyhow::{Result, bail};
use spike_transport::{AnyStream, finish_pending_write};
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, split};

#[derive(Clone)]
pub struct SnellV6Client {
    psk: Vec<u8>,
    user_key: Vec<u8>,
    mode: Mode,
    profile: Option<Profile>,
}

impl SnellV6Client {
    pub fn new(psk: Vec<u8>, user_key: Vec<u8>, mode: Mode) -> Self {
        let profile = (mode == Mode::Default).then(|| new_profile(&psk));
        Self {
            psk,
            user_key,
            mode,
            profile,
        }
    }

    fn encode_request(&self, command: u8, host: &str, port: u16, out: &mut Vec<u8>) -> Result<()> {
        if host.len() > 255 {
            bail!("snell v6 host too long");
        }
        if self.user_key.len() > 255 {
            bail!("snell v6 client id too long");
        }
        out.push(REQUEST_VERSION);
        out.push(command);
        out.push(self.user_key.len() as u8);
        out.extend_from_slice(&self.user_key);
        if command == CMD_CONNECT_V2 {
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
            out.extend_from_slice(&port.to_be_bytes());
        }
        Ok(())
    }

    pub fn encode_connect(&self, host: &str, port: u16, out: &mut Vec<u8>) -> Result<()> {
        self.encode_request(CMD_CONNECT_V2, host, port, out)
    }

    pub fn psk(&self) -> &[u8] {
        &self.psk
    }

    pub fn user_key(&self) -> &[u8] {
        &self.user_key
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    fn udp_request_addr(&self, host: &str, port: u16, out: &mut Vec<u8>) -> Result<()> {
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            out.push(0x00);
            match ip {
                std::net::IpAddr::V4(v4) => {
                    out.push(ADDR_TYPE_IPV4);
                    out.extend_from_slice(&v4.octets());
                }
                std::net::IpAddr::V6(v6) => {
                    out.push(ADDR_TYPE_IPV6);
                    out.extend_from_slice(&v6.octets());
                }
            }
            out.extend_from_slice(&port.to_be_bytes());
            return Ok(());
        }
        if host.is_empty() || host.len() > 255 {
            bail!("snell v6 invalid udp host");
        }
        out.push(host.len() as u8);
        out.extend_from_slice(host.as_bytes());
        out.extend_from_slice(&port.to_be_bytes());
        Ok(())
    }

    /// Dial a TCP tunnel: write the CONNECT request immediately, lazily read
    /// the reply on first poll_read.
    pub async fn dial_tcp(&self, stream: AnyStream, host: &str, port: u16) -> Result<V6Conn> {
        let mut conn = V6Conn::new_idle(self, stream);
        conn.open_logical(host, port).await?;
        Ok(conn)
    }

    /// Dial a UDP-associate session.
    pub async fn dial_udp(&self, stream: AnyStream) -> Result<V6UdpConn> {
        V6UdpConn::dial(stream, self).await
    }

    /// Write the first record (handshake) over a fresh socket, returning the
    /// record writer for subsequent traffic.
    pub async fn write_first_record(
        &self,
        write: tokio::io::WriteHalf<AnyStream>,
        payload: &[u8],
    ) -> Result<RecordWriter> {
        let mut writer = match self.mode {
            Mode::UnsafeRaw => {
                let mut writer = RawWriter::new(write);
                writer.write_first(payload).await?;
                Writer::Raw(writer)
            }
            Mode::Unshaped => {
                let mut writer = UnshapedWriter::new_lazy(write, self.psk.clone());
                writer.write_first(payload).await?;
                Writer::Unshaped(writer)
            }
            Mode::Default => {
                let salt = random_salt();
                let key = derive_key(&self.psk, &salt)?;
                let profile = self.profile.clone().unwrap();
                let mut writer = ShapedWriter::new(write, profile, salt, key);
                writer.write_first(payload).await?;
                Writer::Shaped(writer)
            }
        };
        writer.flush().await?;
        Ok(RecordWriter::from(writer))
    }
}

pub(crate) fn random_salt() -> [u8; SALT_LEN] {
    super::record::random_salt()
}

pub struct V6Conn {
    client: SnellV6Client,
    stream: AnyStream,
    rx: RxDecoder,
    tx: TxEncoder,
    reply_read: bool,
    read_eof: bool,
    physical_eof: bool,
    read_failed: bool,
    deferred_read_error: Option<io::Error>,
    write_plain: Option<Vec<u8>>,
    flushed_write_plain: Option<Vec<u8>>,
    flush_pending: bool,
    shutdown_encoded: bool,
    write_closed: bool,
    write_failed: bool,
}

impl V6Conn {
    /// Wrap a physical transport without sending a CONNECT record yet. Used by
    /// `dial_tcp` and the connection reuse adapter.
    pub fn new_idle(client: &SnellV6Client, stream: AnyStream) -> Self {
        let (rx, tx) = match client.mode {
            Mode::UnsafeRaw => (RxDecoder::new_raw(), TxEncoder::new_raw()),
            Mode::Unshaped => (
                RxDecoder::new_unshaped_pending(client.psk.clone()),
                TxEncoder::new_unshaped_lazy(client.psk.clone()),
            ),
            Mode::Default => {
                let profile = client.profile.clone().expect("default mode profile");
                (
                    RxDecoder::new_shaped(client.psk.clone(), profile.clone()),
                    TxEncoder::new_shaped_lazy(client.psk.clone(), profile),
                )
            }
        };
        Self {
            client: client.clone(),
            stream,
            rx,
            tx,
            reply_read: false,
            read_eof: false,
            physical_eof: false,
            read_failed: false,
            deferred_read_error: None,
            write_plain: None,
            flushed_write_plain: None,
            flush_pending: false,
            shutdown_encoded: false,
            write_closed: false,
            write_failed: false,
        }
    }

    /// Write and flush a logical CONNECT request on this physical stream,
    /// emitting the stream salt / salt block automatically on first use.
    pub async fn open_logical(&mut self, host: &str, port: u16) -> Result<()> {
        let mut request = Vec::with_capacity(host.len() + 8);
        self.client
            .encode_request(CMD_CONNECT_V2, host, port, &mut request)?;
        if self.tx.is_initialized() {
            self.tx.encode_bytes(&request)?;
        } else {
            self.tx.encode_first_record(&request)?;
        }
        self.tx.flush_buf_async(&mut self.stream).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Eagerly read and validate the CONNECT reply record (used when probing a
    /// pooled reuse session). Any coalesced reply payload stays buffered for
    /// the next `poll_read`.
    pub async fn read_reply(&mut self) -> Result<()> {
        if self.reply_read {
            return Ok(());
        }
        loop {
            match self.rx.step_decode()? {
                DecodeStep::PlainReady => {
                    let plain = self.rx.plain_slice();
                    if plain.is_empty() {
                        return Err(crate::ReplyError::Closed.into());
                    }
                    match plain[0] {
                        REPLY_TUNNEL | REPLY_PONG => {
                            self.rx.consume_plain(1);
                            self.reply_read = true;
                            return Ok(());
                        }
                        _ => {
                            let record = self.rx.take_plain_vec();
                            return parse_reply(Some(record)).map(|_| ());
                        }
                    }
                }
                DecodeStep::ZeroChunk => {
                    return Err(crate::ReplyError::Closed.into());
                }
                DecodeStep::NeedMore(min_needed) => {
                    let n = std::future::poll_fn(|cx| {
                        self.rx
                            .poll_read_more(&mut self.stream, cx, min_needed, RX_MIN_READ_CHUNK)
                    })
                    .await?;
                    if n == 0 {
                        if self.rx.is_clean_boundary() || self.rx.is_empty_before_salt() {
                            return Err(crate::ReplyError::Closed.into());
                        }
                        bail!("{}", self.rx.eof_error_message());
                    }
                }
            }
        }
    }

    /// Whether the server closed this logical stream cleanly via a zero chunk.
    pub fn logical_read_eof(&self) -> bool {
        self.read_eof && !self.physical_eof && !self.read_failed
    }

    /// Whether the underlying physical stream reached EOF.
    pub fn physical_eof(&self) -> bool {
        self.physical_eof
    }

    /// Whether the client write half cleanly flushed its zero chunk.
    pub fn write_closed(&self) -> bool {
        self.write_closed
    }

    /// Whether the physical stream finished one logical connection cleanly on
    /// both halves and can carry another logical CONNECT.
    pub fn is_reusable(&self) -> bool {
        self.logical_read_eof()
            && self.write_closed
            && !self.write_failed
            && self.deferred_read_error.is_none()
            && !self.tx.has_pending()
            && !self.rx.has_plain()
            && self.rx.is_clean_boundary()
    }

    /// Clear per-logical-connection flags while preserving the physical stream,
    /// AEAD/profile sequence state, and warm RX/TX buffer capacities.
    pub fn reset_for_reuse(&mut self) {
        self.reply_read = false;
        self.read_eof = false;
        self.physical_eof = false;
        self.read_failed = false;
        self.deferred_read_error = None;
        self.write_plain = None;
        self.flushed_write_plain = None;
        self.flush_pending = false;
        self.shutdown_encoded = false;
        self.write_closed = false;
        self.write_failed = false;
    }

    #[cfg(test)]
    fn tx_buffer_metrics(&self) -> (*const u8, usize, *const u8, usize) {
        self.tx.buffer_metrics()
    }

    fn poll_drain_tx(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.tx.poll_flush_buf(&mut self.stream, cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(error)) => {
                self.write_failed = true;
                self.write_plain = None;
                self.flushed_write_plain = None;
                self.flush_pending = false;
                Poll::Ready(Err(error))
            }
        }
    }

    fn poll_finish_shutdown(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.write_failed {
            return Poll::Ready(Err(io::Error::other("snell v6 writer unavailable")));
        }
        match self.poll_drain_tx(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        match Pin::new(&mut self.stream).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => {
                self.write_failed = true;
                Poll::Ready(Err(error))
            }
            Poll::Ready(Ok(())) => {
                self.write_closed = true;
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncRead for V6Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        let mut copied = 0usize;
        loop {
            if this.rx.has_plain() {
                copied += this.rx.copy_plain_into(buf);
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
            }
            if let Some(error) = this.deferred_read_error.take() {
                if copied > 0 {
                    this.deferred_read_error = Some(error);
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(error));
            }
            if this.read_failed {
                if copied > 0 {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::other("snell v6 reader unavailable")));
            }
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }
            match this.rx.step_decode() {
                Ok(DecodeStep::PlainReady) => {
                    if !this.reply_read {
                        let plain = this.rx.plain_slice();
                        if plain.is_empty() {
                            let err = reply_io_error(crate::ReplyError::Closed.into());
                            this.read_failed = true;
                            return Poll::Ready(Err(err));
                        }
                        match plain[0] {
                            REPLY_TUNNEL | REPLY_PONG => {
                                // Consume reply opcode in place; any coalesced
                                // application bytes remain ready for copying.
                                this.rx.consume_plain(1);
                                this.reply_read = true;
                                continue;
                            }
                            _ => {
                                let record = this.rx.take_plain_vec();
                                let err = parse_reply(Some(record))
                                    .map_err(reply_io_error)
                                    .expect_err("non-tunnel reply must fail");
                                this.read_failed = true;
                                return Poll::Ready(Err(err));
                            }
                        }
                    }
                    continue;
                }
                Ok(DecodeStep::ZeroChunk) => {
                    if !this.reply_read {
                        let err = reply_io_error(crate::ReplyError::Closed.into());
                        this.read_failed = true;
                        return Poll::Ready(Err(err));
                    }
                    this.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Ok(DecodeStep::NeedMore(min_needed)) => {
                    if copied > 0 {
                        // Already coalesced >= 1 byte into caller's ReadBuf;
                        // return without blocking for another underlying read.
                        return Poll::Ready(Ok(()));
                    }
                    let target_window = buf
                        .remaining()
                        .saturating_add(4 * 1024)
                        .clamp(RX_MIN_READ_CHUNK, RX_MAX_READ_CHUNK);
                    match this
                        .rx
                        .poll_read_more(&mut this.stream, cx, min_needed, target_window)
                    {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => {
                            this.read_failed = true;
                            return Poll::Ready(Err(error));
                        }
                        Poll::Ready(Ok(0)) => {
                            if !this.reply_read {
                                this.read_failed = true;
                                if this.rx.is_clean_boundary() || this.rx.is_empty_before_salt() {
                                    return Poll::Ready(Err(reply_io_error(
                                        crate::ReplyError::Closed.into(),
                                    )));
                                }
                                return Poll::Ready(Err(io::Error::other(
                                    this.rx.eof_error_message(),
                                )));
                            }
                            if this.rx.is_clean_boundary() {
                                this.physical_eof = true;
                                this.read_eof = true;
                                return Poll::Ready(Ok(()));
                            }
                            this.read_failed = true;
                            return Poll::Ready(Err(io::Error::other(this.rx.eof_error_message())));
                        }
                        Poll::Ready(Ok(_)) => continue,
                    }
                }
                Err(error) => {
                    let io_err = io::Error::other(error);
                    this.read_failed = true;
                    if copied > 0 {
                        this.deferred_read_error = Some(io_err);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io_err));
                }
            }
        }
    }
}

impl AsyncWrite for V6Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_closed || this.shutdown_encoded {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "snell v6 stream is shut down",
            )));
        }
        if this.write_failed {
            return Poll::Ready(Err(io::Error::other("snell v6 writer unavailable")));
        }
        if this.tx.has_pending() {
            return match this.poll_drain_tx(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    Poll::Ready(finish_pending_write(&mut this.write_plain, buf, "snell v6"))
                }
            };
        }
        if this.write_plain.is_some() {
            return Poll::Ready(finish_pending_write(&mut this.write_plain, buf, "snell v6"));
        }
        if this.flush_pending {
            match Pin::new(&mut this.stream).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    this.flush_pending = false;
                    this.flushed_write_plain = None;
                    this.write_failed = true;
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(())) => {
                    this.flush_pending = false;
                }
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(flushed) = this.flushed_write_plain.take()
            && buf.starts_with(&flushed)
        {
            return Poll::Ready(Ok(flushed.len()));
        }
        let accepted = choose_chunk_len(buf.len(), MAX_WRITE_BATCH);
        if let Err(error) = this.tx.encode_bytes(&buf[..accepted]) {
            this.write_failed = true;
            return Poll::Ready(Err(io::Error::other(error)));
        }
        match this.poll_drain_tx(cx) {
            Poll::Pending => {
                this.write_plain = Some(buf[..accepted].to_vec());
                Poll::Pending
            }
            Poll::Ready(Ok(())) => Poll::Ready(Ok(accepted)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_failed {
            this.write_plain = None;
            this.flushed_write_plain = None;
            return Poll::Ready(Err(io::Error::other("snell v6 writer unavailable")));
        }
        if this.shutdown_encoded {
            this.flushed_write_plain = None;
            if this.write_closed {
                return Poll::Ready(Ok(()));
            }
            return this.poll_finish_shutdown(cx);
        }
        if this.tx.has_pending() {
            match this.poll_drain_tx(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    if let Some(plain) = this.write_plain.take() {
                        this.flushed_write_plain = Some(plain);
                    }
                }
            }
        }
        if let Some(plain) = this.write_plain.take() {
            this.flushed_write_plain = Some(plain);
        }
        if this.write_closed {
            this.flushed_write_plain = None;
            return Poll::Ready(Ok(()));
        }
        this.flush_pending = true;
        match Pin::new(&mut this.stream).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => {
                this.flush_pending = false;
                this.flushed_write_plain = None;
                this.write_failed = true;
                Poll::Ready(Err(error))
            }
            Poll::Ready(Ok(())) => {
                this.flush_pending = false;
                Poll::Ready(Ok(()))
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Ok(()));
        }
        if this.write_failed {
            this.write_plain = None;
            this.flushed_write_plain = None;
            return Poll::Ready(Err(io::Error::other("snell v6 writer unavailable")));
        }
        if this.shutdown_encoded {
            return this.poll_finish_shutdown(cx);
        }
        if this.tx.has_pending() {
            match this.poll_drain_tx(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    this.write_plain = None;
                    this.flushed_write_plain = None;
                }
            }
        }
        this.write_plain = None;
        this.flushed_write_plain = None;
        if this.flush_pending {
            match Pin::new(&mut this.stream).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    this.flush_pending = false;
                    this.write_failed = true;
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(())) => {
                    this.flush_pending = false;
                }
            }
        }
        if let Err(error) = this.tx.encode_zero_chunk() {
            this.write_failed = true;
            return Poll::Ready(Err(io::Error::other(error)));
        }
        this.shutdown_encoded = true;
        this.poll_finish_shutdown(cx)
    }
}

pub async fn build_tcp_reader(
    read: tokio::io::ReadHalf<AnyStream>,
    client: &SnellV6Client,
) -> Result<RecordReader> {
    match client.mode {
        Mode::UnsafeRaw => Ok(RecordReader::from(Reader::Raw(RawReader::new(read)))),
        Mode::Unshaped => {
            let mut read = read;
            let mut salt = [0u8; SALT_LEN];
            read.read_exact(&mut salt).await?;
            let key = derive_key(&client.psk, &salt)?;
            Ok(RecordReader::from(Reader::Unshaped(UnshapedReader::new(
                read, key,
            ))))
        }
        Mode::Default => Ok(RecordReader::from(Reader::Shaped(ShapedReader::new(
            read,
            &client.psk,
            client.profile.clone().unwrap(),
        )))),
    }
}

pub fn parse_reply(record: Option<Vec<u8>>) -> Result<Vec<u8>> {
    let Some(mut record) = record else {
        return Err(crate::ReplyError::Closed.into());
    };
    if record.is_empty() {
        return Err(crate::ReplyError::Closed.into());
    }
    let opcode = record.remove(0);
    match opcode {
        REPLY_TUNNEL | REPLY_PONG => Ok(record),
        REPLY_ERROR => {
            if record.len() < 2 {
                return Err(anyhow::Error::new(crate::ReplyError::Rejected)
                    .context("snell v6 truncated error reply"));
            }
            let code = record[0];
            let msg_len = record[1] as usize;
            if record.len() < 2 + msg_len {
                return Err(
                    anyhow::Error::new(crate::ReplyError::RejectedWithCode(code))
                        .context("snell v6 truncated error message"),
                );
            }
            let message = String::from_utf8_lossy(&record[2..2 + msg_len]);
            Err(
                anyhow::Error::new(crate::ReplyError::RejectedWithCode(code))
                    .context(format!("snell v6 server error {code}: {message}")),
            )
        }
        other => Err(crate::ReplyError::Unknown(other).into()),
    }
}

/// Convert a Snell v6 reply error into an `io::Error` that preserves
/// [`crate::ReplyError`] in its source chain so [`crate::is_reply_error`] matches.
pub fn reply_io_error(error: anyhow::Error) -> io::Error {
    if matches!(
        error.downcast_ref::<crate::ReplyError>(),
        Some(crate::ReplyError::Closed)
    ) {
        return io::Error::new(io::ErrorKind::UnexpectedEof, crate::ReplyError::Closed);
    }
    if error.source().is_none() {
        return match error.downcast::<crate::ReplyError>() {
            Ok(reply) => io::Error::other(reply),
            Err(error) => io::Error::other(error),
        };
    }
    io::Error::other(error)
}

// UDP -----------------------------------------------------------------------

pub struct V6UdpConn {
    reader: tokio::sync::Mutex<UdpReader>,
    writer: tokio::sync::Mutex<RecordWriter>,
    client: SnellV6Client,
}

/// The tunnel reply is read with the first datagram rather than at dial time,
/// so outgoing datagrams follow the request without waiting a round trip.
#[allow(clippy::large_enum_variant)]
enum UdpReader {
    AwaitingReply(Option<tokio::io::ReadHalf<AnyStream>>),
    Ready(RecordReader),
}

impl V6UdpConn {
    /// Dial a UDP-associate session. Only the request is written here; the
    /// server's tunnel reply is consumed by the first [`Self::recv_packet`].
    pub(crate) async fn dial(stream: AnyStream, client: &SnellV6Client) -> Result<Self> {
        let (read, write) = split(stream);
        let mut request = Vec::with_capacity(4);
        client.encode_request(CMD_UDP, "", 0, &mut request)?;
        let writer = client
            .write_first_record(write, &request)
            .await
            .map_err(|e| anyhow::anyhow!("snell v6 udp request: {e}"))?;
        Ok(Self {
            reader: tokio::sync::Mutex::new(UdpReader::AwaitingReply(Some(read))),
            writer: tokio::sync::Mutex::new(writer),
            client: client.clone(),
        })
    }

    /// Send one datagram to `host:port`.
    pub async fn send_packet(&self, host: &str, port: u16, data: &[u8]) -> Result<()> {
        let mut packet = Vec::with_capacity(1 + host.len() + 8 + data.len());
        packet.push(UDP_CMD_FORWARD);
        self.client.udp_request_addr(host, port, &mut packet)?;
        packet.extend_from_slice(data);
        let mut writer = self.writer.lock().await;
        writer.write_packet(&packet).await
    }

    /// Receive one datagram; returns (source_host, source_port, data).
    ///
    /// Not cancel safe: keep one receive future alive until it completes.
    pub async fn recv_packet(&self) -> Result<(String, u16, Vec<u8>)> {
        let mut state = self.reader.lock().await;
        if let UdpReader::AwaitingReply(read) = &mut *state {
            let read = read
                .take()
                .ok_or_else(|| anyhow::anyhow!("snell v6 udp handshake interrupted"))?;
            let mut reader = build_udp_reader(read, &self.client).await?;
            let record = reader.read_record().await?;
            let tail = parse_reply(record)?;
            *state = UdpReader::Ready(reader);
            if !tail.is_empty() {
                return parse_udp_response(&tail);
            }
        }
        let UdpReader::Ready(reader) = &mut *state else {
            unreachable!("the reply was consumed above");
        };
        let record = match reader.read_record().await? {
            Some(record) => record,
            None => bail!("snell v6 udp closed"),
        };
        parse_udp_response(&record)
    }
}

async fn build_udp_reader(
    read: tokio::io::ReadHalf<AnyStream>,
    client: &SnellV6Client,
) -> Result<RecordReader> {
    match client.mode {
        Mode::UnsafeRaw => Ok(RecordReader::from(Reader::Raw(RawReader::new(read)))),
        Mode::Unshaped => {
            let mut read = read;
            let mut salt = [0u8; SALT_LEN];
            read.read_exact(&mut salt).await?;
            let key = derive_key(&client.psk, &salt)?;
            Ok(RecordReader::from(Reader::Unshaped(UnshapedReader::new(
                read, key,
            ))))
        }
        Mode::Default => Ok(RecordReader::from(Reader::Shaped(ShapedReader::new(
            read,
            &client.psk,
            client.profile.clone().unwrap(),
        )))),
    }
}

fn parse_udp_response(record: &[u8]) -> Result<(String, u16, Vec<u8>)> {
    if record.len() < 3 {
        bail!("snell v6 truncated udp response");
    }
    let addr_type = record[0];
    let (host, port, data_start) = match addr_type {
        ADDR_TYPE_IPV4 => {
            if record.len() < 7 {
                bail!("snell v6 truncated ipv4 response");
            }
            let ip = std::net::Ipv4Addr::new(record[1], record[2], record[3], record[4]);
            let port = u16::from_be_bytes([record[5], record[6]]);
            (ip.to_string(), port, 7)
        }
        ADDR_TYPE_IPV6 => {
            if record.len() < 19 {
                bail!("snell v6 truncated ipv6 response");
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&record[1..17]);
            let ip = std::net::Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([record[17], record[18]]);
            (ip.to_string(), port, 19)
        }
        other => bail!("snell v6 unexpected udp address type {other}"),
    };
    Ok((host, port, record[data_start..].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::super::crypto::V6Aead;
    use super::super::{HEADER_PLAIN_LEN, MAX_PAYLOAD};
    use super::*;
    use crate::v6::put_header;
    use spike_transport::AnyStream;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const PSK: &str = "snell-rc-test-psk";

    /// Serve one v6 session in a background task: read the CONNECT request
    /// (mode-dependent), reply tunnel, then echo data both ways.
    async fn server_reader(
        read: tokio::io::ReadHalf<AnyStream>,
        psk: &[u8],
        mode: Mode,
    ) -> Result<Reader> {
        Ok(match mode {
            Mode::UnsafeRaw => Reader::Raw(RawReader::new(read)),
            Mode::Unshaped => {
                let mut salt = [0u8; SALT_LEN];
                let mut read = read;
                read.read_exact(&mut salt).await?;
                let key = derive_key(psk, &salt)?;
                Reader::Unshaped(UnshapedReader::new(read, key))
            }
            Mode::Default => Reader::Shaped(ShapedReader::new(read, psk, new_profile(psk))),
        })
    }

    async fn reply_tunnel(
        mut write: tokio::io::WriteHalf<AnyStream>,
        psk: &[u8],
        mode: Mode,
    ) -> Result<Writer> {
        Ok(match mode {
            Mode::UnsafeRaw => {
                let mut w = RawWriter::new(write);
                w.write_bytes(&[REPLY_TUNNEL]).await?;
                Writer::Raw(w)
            }
            Mode::Unshaped => {
                let salt = random_salt();
                let key = derive_key(psk, &salt)?;
                let mut out = Vec::with_capacity(SALT_LEN + 24);
                out.extend_from_slice(&salt);
                let mut aead = V6Aead::new(&key);
                let mut plain = [0u8; HEADER_PLAIN_LEN];
                put_header(&mut plain, 0, 1);
                let mut sealed = plain.to_vec();
                aead.seal_in_place(&mut sealed, &[])?;
                out.extend_from_slice(&sealed);
                let mut payload = vec![REPLY_TUNNEL];
                aead.seal_in_place(&mut payload, &[])?;
                out.extend_from_slice(&payload);
                write.write_all(&out).await?;
                Writer::Unshaped(UnshapedWriter::with_aead(write, aead))
            }
            Mode::Default => {
                let salt = random_salt();
                let key = derive_key(psk, &salt)?;
                let mut w = ShapedWriter::new(write, new_profile(psk), salt, key);
                w.write_bytes(&[REPLY_TUNNEL]).await?;
                Writer::Shaped(w)
            }
        })
    }

    async fn serve_session(stream: AnyStream, psk: &[u8], mode: Mode) -> Result<()> {
        let (read, write) = tokio::io::split(stream);
        let mut reader = server_reader(read, psk, mode).await?;
        // Read request
        let request = reader
            .read_record()
            .await?
            .ok_or_else(|| anyhow::anyhow!("request eof"))?;
        // REQUEST_VERSION + CMD_CONNECT_V2 + client-id + host + port
        assert_eq!(request[0], REQUEST_VERSION);
        assert_eq!(request[1], CMD_CONNECT_V2);
        let id_len = request[2] as usize;
        let host_len = request[3 + id_len] as usize;
        let host = String::from_utf8_lossy(&request[4 + id_len..4 + id_len + host_len]);
        assert_eq!(host, "example.test");
        // Reply tunnel
        let mut writer = reply_tunnel(write, psk, mode).await?;
        // Echo loop: echo data records; a zero chunk ends the logical
        // connection (echo the EOF marker back).
        while let Some(record) = reader.read_record().await? {
            if record.is_empty() {
                writer.write_zero_chunk().await?;
                break;
            }
            writer.write_bytes(&record).await?;
        }
        Ok(())
    }

    async fn run_echo(mode: Mode) {
        let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
        let (a, b) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(async move {
            if let Err(error) = serve_session(AnyStream::new(b), PSK.as_bytes(), mode).await {
                eprintln!("server error: {error:#}");
                panic!("server session failed: {error:#}");
            }
        });
        let mut conn = client
            .dial_tcp(AnyStream::new(a), "example.test", 443)
            .await
            .unwrap();
        let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        conn.write_all(&payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        tokio::time::sleep(Duration::from_millis(300)).await;
        tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut got))
            .await
            .expect("read echo timeout")
            .unwrap();
        assert_eq!(got, payload, "echo mismatch in {mode:?}");
        // Half-close: zero chunk then read EOF.
        conn.shutdown().await.unwrap();
        let mut tail = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), conn.read_to_end(&mut tail))
            .await
            .expect("read_to_end timeout")
            .unwrap();
        server.await.unwrap();
    }

    /// Read one request followed by application records until the client
    /// emits its zero chunk. A deliberately tiny duplex transport makes each
    /// record write yield at least once.
    async fn collect_backpressured_write(
        stream: AnyStream,
        psk: &[u8],
        mode: Mode,
    ) -> Result<Vec<u8>> {
        let profile = (mode == Mode::Default).then(|| new_profile(psk));
        let (read, _write) = tokio::io::split(stream);
        let mut reader = match mode {
            Mode::UnsafeRaw => Reader::Raw(RawReader::new(read)),
            Mode::Unshaped => {
                let mut salt = [0u8; SALT_LEN];
                let mut read = read;
                read.read_exact(&mut salt).await?;
                let key = derive_key(psk, &salt)?;
                Reader::Unshaped(UnshapedReader::new(read, key))
            }
            Mode::Default => Reader::Shaped(ShapedReader::new(read, psk, profile.unwrap())),
        };
        let request = reader
            .read_record()
            .await?
            .ok_or_else(|| anyhow::anyhow!("request eof"))?;
        assert_eq!(request[0], REQUEST_VERSION);
        assert_eq!(request[1], CMD_CONNECT_V2);

        let mut data = Vec::new();
        loop {
            match reader.read_record().await? {
                Some(record) if record.is_empty() => return Ok(data),
                Some(record) => data.extend_from_slice(&record),
                None => anyhow::bail!("data eof before zero chunk"),
            }
        }
    }

    #[tokio::test]
    async fn writes_survive_transport_backpressure() {
        for mode in [Mode::Default, Mode::Unshaped, Mode::UnsafeRaw] {
            let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
            let (a, b) = tokio::io::duplex(16);
            let server = tokio::spawn(async move {
                collect_backpressured_write(AnyStream::new(b), PSK.as_bytes(), mode).await
            });
            let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
            let mut conn = client
                .dial_tcp(AnyStream::new(a), "example.test", 443)
                .await
                .unwrap();

            tokio::time::timeout(Duration::from_secs(5), async {
                conn.write_all(&payload).await.unwrap();
                conn.shutdown().await.unwrap();
            })
            .await
            .unwrap_or_else(|_| panic!("backpressured write timed out in {mode:?}"));

            let got = server.await.unwrap().unwrap();
            assert_eq!(got, payload, "backpressured write mismatch in {mode:?}");
        }
    }

    #[tokio::test]
    async fn echo_default_mode() {
        run_echo(Mode::Default).await;
    }

    #[tokio::test]
    async fn echo_unshaped_mode() {
        run_echo(Mode::Unshaped).await;
    }

    #[tokio::test]
    async fn echo_unsafe_raw_mode() {
        run_echo(Mode::UnsafeRaw).await;
    }

    /// The server holds its tunnel reply until the first datagram arrives,
    /// which only works when the client sends without waiting for it.
    async fn udp_sends_before_the_tunnel_reply(mode: Mode) {
        let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
        let (a, b) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(async move {
            let (read, write) = tokio::io::split(AnyStream::new(b));
            let mut reader = server_reader(read, PSK.as_bytes(), mode).await?;
            let request = reader.read_record().await?.expect("udp request");
            assert_eq!(request[..2], [REQUEST_VERSION, CMD_UDP]);
            let datagram = reader.read_record().await?.expect("first datagram");
            let mut writer = reply_tunnel(write, PSK.as_bytes(), mode).await?;
            let mut response = vec![ADDR_TYPE_IPV4, 192, 0, 2, 1, 0, 53];
            response.extend_from_slice(&datagram);
            writer.write_bytes(&response).await?;
            anyhow::Ok(reader)
        });
        let conn = client.dial_udp(AnyStream::new(a)).await.unwrap();
        conn.send_packet("192.0.2.1", 53, b"mock-query")
            .await
            .unwrap();
        let (host, port, data) = tokio::time::timeout(Duration::from_secs(5), conn.recv_packet())
            .await
            .expect("reply timeout")
            .unwrap();
        assert_eq!((host.as_str(), port), ("192.0.2.1", 53));
        assert!(data.ends_with(b"mock-query"), "{mode:?}");
        server.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn udp_does_not_wait_for_the_tunnel_reply() {
        for mode in [Mode::Default, Mode::Unshaped, Mode::UnsafeRaw] {
            udp_sends_before_the_tunnel_reply(mode).await;
        }
    }

    #[test]
    fn salt_block_roundtrip() {
        let psk = b"roundtrip-psk";
        let profile = new_profile(psk);
        let salt: [u8; SALT_LEN] = std::array::from_fn(|i| i as u8);
        let mut block = vec![0u8; profile.salt_block_len];
        profile.fill_padding(0xffff_ffff, &mut block);
        profile.write_salt_block(&salt, &mut block);
        let extracted = profile.extract_salt(&block);
        assert_eq!(extracted, salt, "salt must survive the shuffle roundtrip");
    }

    #[test]
    fn header_aead_roundtrip() {
        let key = derive_key(b"psk", b"0123456789abcdef").unwrap();
        let mut aead = V6Aead::new(&key);
        let mut plain = [0u8; HEADER_PLAIN_LEN];
        put_header(&mut plain, 123, 456);
        let mut sealed = plain.to_vec();
        let aad = b"prefix-bytes";
        aead.seal_in_place(&mut sealed, aad).unwrap();
        let mut opened = sealed;
        let mut aead2 = V6Aead::new(&key);
        aead2.open_in_place(&mut opened, aad).unwrap();
        assert_eq!(
            &opened[..HEADER_PLAIN_LEN],
            &plain[..],
            "header must roundtrip"
        );
    }

    #[tokio::test]
    async fn shaped_writer_reader_roundtrip() {
        let psk = b"roundtrip-psk";
        let salt: [u8; SALT_LEN] = std::array::from_fn(|i| i as u8);
        let key = derive_key(psk, &salt).unwrap();
        let payload: Vec<u8> = (0..512).map(|i| (i % 251) as u8).collect();
        let (a, b) = tokio::io::duplex(1 << 20);
        let (a_read, a_write) = tokio::io::split(AnyStream::new(a));
        let (b_read, b_write) = tokio::io::split(AnyStream::new(b));
        let mut writer = ShapedWriter::new(a_write, new_profile(psk), salt, key);
        writer.write_bytes(&payload).await.unwrap();
        let mut reader = ShapedReader::new(b_read, psk, new_profile(psk));
        let got = match reader.read_record().await {
            Ok(Some(got)) => got,
            Ok(None) => panic!("record: eof"),
            Err(e) => panic!("record: {e:#}"),
        };
        assert_eq!(got, payload, "shaped roundtrip mismatch");
        // Second record continues the stream.
        writer.write_bytes(&payload).await.unwrap();
        let got2 = reader.read_record().await.unwrap().expect("record 2");
        assert_eq!(got2, payload);
        let _ = (a_read, b_write);
    }

    #[test]
    fn profile_is_deterministic_and_psk_sensitive() {
        let a = new_profile(b"psk-one");
        let b = new_profile(b"psk-one");
        let c = new_profile(b"psk-two");
        assert_eq!(a.generator, b.generator);
        assert_eq!(a.chunk_initial, b.chunk_initial);
        assert_eq!(a.salt_block_len, b.salt_block_len);
        assert!(
            a.generator != c.generator || a.chunk_initial != c.chunk_initial,
            "different PSKs should diverge somewhere"
        );
        // Ranges from the reference implementation.
        assert!((0x18..=0xa0).contains(&a.pad_min));
        assert!(a.chunk_initial >= 0x60 && a.chunk_initial <= 0x05b4);
    }

    #[tokio::test]
    async fn dial_tcp_sends_connect_immediately_and_flushes_buffered_transport() {
        for mode in [Mode::Default, Mode::Unshaped, Mode::UnsafeRaw] {
            let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
            let (a, b) = tokio::io::duplex(64 * 1024);
            let server = tokio::spawn(async move {
                let (read, write) = tokio::io::split(AnyStream::new(b));
                let mut reader = server_reader(read, PSK.as_bytes(), mode).await?;
                let request = reader
                    .read_record()
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("request eof"))?;
                assert_eq!(request[0], REQUEST_VERSION);
                assert_eq!(request[1], CMD_CONNECT_V2);
                let mut writer = reply_tunnel(write, PSK.as_bytes(), mode).await?;
                writer.write_bytes(b"mock-banner").await?;
                writer.flush().await?;
                anyhow::Ok(())
            });
            // BufStream buffers writes until flush(); dial_tcp must send and flush immediately.
            let mut conn = client
                .dial_tcp(
                    AnyStream::new(tokio::io::BufStream::new(a)),
                    "example.test",
                    443,
                )
                .await
                .unwrap();
            let mut banner = [0u8; 11];
            tokio::time::timeout(Duration::from_secs(2), conn.read_exact(&mut banner))
                .await
                .expect("server-speaks-first read must not deadlock")
                .unwrap();
            assert_eq!(&banner, b"mock-banner", "{mode:?}");
            server.await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn poll_write_validates_pending_buffer_and_poll_flush_flushes_underlying() {
        let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), Mode::UnsafeRaw);
        let (a, mut b) = tokio::io::duplex(16);
        let read_connect = tokio::spawn(async move {
            let mut header = [0u8; HEADER_PLAIN_LEN];
            b.read_exact(&mut header).await.unwrap();
            let len = u16::from_be_bytes([header[5], header[6]]) as usize;
            let mut req = vec![0u8; len];
            b.read_exact(&mut req).await.unwrap();
            b
        });
        let mut conn = client
            .dial_tcp(AnyStream::new(a), "example.test", 443)
            .await
            .unwrap();
        let mut b = read_connect.await.unwrap();

        // Start a write larger than the 16-byte duplex so poll_write returns Pending.
        let original = vec![0x42u8; 64];
        let mut cx = TaskContext::from_waker(std::task::Waker::noop());
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, &original),
            Poll::Pending
        ));

        // Drain the server side concurrently while driving poll_write with a shorter/different
        // buffer; once the pending write finishes, it must return InvalidInput rather than panicking.
        let drain = tokio::spawn(async move {
            let mut header = [0u8; HEADER_PLAIN_LEN];
            b.read_exact(&mut header).await.unwrap();
            let len = u16::from_be_bytes([header[5], header[6]]) as usize;
            let mut body = vec![0u8; len];
            b.read_exact(&mut body).await.unwrap();
            body
        });
        let write_short = std::future::poll_fn(|cx| Pin::new(&mut conn).poll_write(cx, b"short"));
        let (drained, short_result) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(drain, write_short)
        })
        .await
        .expect("draining pending write must not hang");
        assert_eq!(drained.unwrap(), original);
        let error = short_result.expect_err("expected InvalidInput on changed buffer");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        // Retrying with the original buffer finishes cleanly.
        let written = match Pin::new(&mut conn).poll_write(&mut cx, &original) {
            Poll::Ready(Ok(n)) => n,
            other => panic!("expected original buffer completion, got {other:?}"),
        };
        assert_eq!(written, original.len());

        // Verify poll_flush flushes a BufStream-backed transport.
        let (buf_client, mut buf_server) = tokio::io::duplex(4096);
        let mut conn = client
            .dial_tcp(
                AnyStream::new(tokio::io::BufStream::new(buf_client)),
                "example.test",
                443,
            )
            .await
            .unwrap();
        let mut header = [0u8; HEADER_PLAIN_LEN];
        buf_server.read_exact(&mut header).await.unwrap();
        let req_len = u16::from_be_bytes([header[5], header[6]]) as usize;
        let mut req = vec![0u8; req_len];
        buf_server.read_exact(&mut req).await.unwrap();

        conn.write_all(b"mock-flush").await.unwrap();
        conn.flush().await.unwrap();
        buf_server.read_exact(&mut header).await.unwrap();
        let body_len = u16::from_be_bytes([header[5], header[6]]) as usize;
        let mut body = vec![0u8; body_len];
        tokio::time::timeout(Duration::from_secs(1), buf_server.read_exact(&mut body))
            .await
            .expect("flush must push buffered payload to transport")
            .unwrap();
        assert_eq!(body, b"mock-flush");
    }

    #[tokio::test]
    async fn parse_reply_and_reader_errors_surface_reply_error_and_fail_subsequent_reads() {
        for (record, expect_eof) in [
            (None, true),
            (Some(Vec::new()), true),
            (Some(vec![REPLY_ERROR, 7, 4, b'm', b'o', b'c', b'k']), false),
            (Some(vec![REPLY_ERROR]), false),
            (Some(vec![99]), false),
        ] {
            let err = parse_reply(record).unwrap_err();
            let io_err = reply_io_error(err);
            assert!(
                crate::is_reply_error(&io_err),
                "expected is_reply_error for {io_err:?}"
            );
            if expect_eof {
                assert_eq!(io_err.kind(), io::ErrorKind::UnexpectedEof);
            }
        }

        // Premature EOF, zero-chunk before reply, and server rejection on V6Conn
        // must all surface ReplyError and leave subsequent reads returning Err (not EOF).
        for case in 0..3 {
            let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), Mode::UnsafeRaw);
            let (a, b) = tokio::io::duplex(4096);
            let server = tokio::spawn(async move {
                let (read, write) = tokio::io::split(AnyStream::new(b));
                let mut reader = RawReader::new(read);
                let _ = reader.read_record().await.unwrap();
                let mut writer = RawWriter::new(write);
                match case {
                    0 => {} // immediate EOF
                    1 => writer.write_zero_chunk().await.unwrap(),
                    2 => writer
                        .write_bytes(&[REPLY_ERROR, 9, 4, b'd', b'e', b'n', b'y'])
                        .await
                        .unwrap(),
                    _ => unreachable!(),
                }
            });
            let mut conn = client
                .dial_tcp(AnyStream::new(a), "example.test", 443)
                .await
                .unwrap();
            let first_err = conn.read(&mut [0u8; 16]).await.unwrap_err();
            assert!(
                crate::is_reply_error(&first_err),
                "case {case}: {first_err:?}"
            );
            let second_err = conn.read(&mut [0u8; 16]).await.unwrap_err();
            assert_eq!(
                second_err.kind(),
                io::ErrorKind::Other,
                "case {case}: failed reader must error, not return EOF"
            );
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn udp_coalesced_reply_datagram_is_preserved_and_oversized_packets_fail() {
        for mode in [Mode::Default, Mode::Unshaped, Mode::UnsafeRaw] {
            let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
            let (a, b) = tokio::io::duplex(1 << 20);
            let server = tokio::spawn(async move {
                let (read, write) = tokio::io::split(AnyStream::new(b));
                let mut reader = server_reader(read, PSK.as_bytes(), mode).await?;
                let request = reader.read_record().await?.expect("udp request");
                assert_eq!(request[..2], [REQUEST_VERSION, CMD_UDP]);
                let mut first = vec![REPLY_TUNNEL, ADDR_TYPE_IPV4, 192, 0, 2, 1, 0, 53];
                first.extend_from_slice(b"first-dgram");
                let mut writer = match mode {
                    Mode::UnsafeRaw => {
                        let mut w = RawWriter::new(write);
                        w.write_bytes(&first).await?;
                        Writer::Raw(w)
                    }
                    Mode::Unshaped => {
                        let salt = random_salt();
                        let key = derive_key(PSK.as_bytes(), &salt)?;
                        let mut write = write;
                        write.write_all(&salt).await?;
                        let mut w = UnshapedWriter::with_aead(write, V6Aead::new(&key));
                        w.write_bytes(&first).await?;
                        Writer::Unshaped(w)
                    }
                    Mode::Default => {
                        let salt = random_salt();
                        let key = derive_key(PSK.as_bytes(), &salt)?;
                        let mut w =
                            ShapedWriter::new(write, new_profile(PSK.as_bytes()), salt, key);
                        w.write_bytes(&first).await?;
                        Writer::Shaped(w)
                    }
                };
                let mut second = vec![ADDR_TYPE_IPV4, 198, 51, 100, 2, 0, 80];
                second.extend_from_slice(b"second-dgram");
                writer.write_bytes(&second).await?;
                writer.flush().await?;
                anyhow::Ok(reader)
            });

            let conn = client.dial_udp(AnyStream::new(a)).await.unwrap();
            let oversized = vec![0u8; MAX_PAYLOAD];
            assert!(
                conn.send_packet("192.0.2.1", 53, &oversized).await.is_err(),
                "packet exceeding MAX_PAYLOAD must fail in {mode:?}"
            );
            assert_eq!(
                conn.recv_packet().await.unwrap(),
                ("192.0.2.1".to_string(), 53, b"first-dgram".to_vec()),
                "{mode:?}"
            );
            assert_eq!(
                conn.recv_packet().await.unwrap(),
                ("198.51.100.2".to_string(), 80, b"second-dgram".to_vec()),
                "{mode:?}"
            );
            server.await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn raw_and_unshaped_readers_reject_nonzero_padding() {
        let (a, mut b) = tokio::io::duplex(1024);
        let mut header = [0u8; HEADER_PLAIN_LEN];
        put_header(&mut header, 4, 2);
        b.write_all(&header).await.unwrap();
        b.write_all(&[0u8; 6]).await.unwrap();
        let (read, _) = tokio::io::split(AnyStream::new(a));
        let mut raw = RawReader::new(read);
        assert!(raw.read_record().await.is_err());

        let (a, mut b) = tokio::io::duplex(1024);
        let key = derive_key(PSK.as_bytes(), b"0123456789abcdef").unwrap();
        let mut aead = V6Aead::new(&key);
        let mut plain = [0u8; HEADER_PLAIN_LEN];
        put_header(&mut plain, 4, 2);
        let mut sealed = plain.to_vec();
        aead.seal_in_place(&mut sealed, &[]).unwrap();
        b.write_all(&sealed).await.unwrap();
        let (read, _) = tokio::io::split(AnyStream::new(a));
        let mut unshaped = UnshapedReader::new(read, key);
        assert!(unshaped.read_record().await.is_err());
    }

    #[tokio::test]
    async fn v6_pending_flush_retry_same_buffer_sends_only_once() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), Mode::UnsafeRaw);
            let (a, mut b) = tokio::io::duplex(16);
            let read_connect = tokio::spawn(async move {
                let mut header = [0u8; HEADER_PLAIN_LEN];
                b.read_exact(&mut header).await.unwrap();
                let len = u16::from_be_bytes([header[5], header[6]]) as usize;
                let mut req = vec![0u8; len];
                b.read_exact(&mut req).await.unwrap();
                b
            });
            let mut conn = client
                .dial_tcp(AnyStream::new(a), "example.test", 443)
                .await
                .unwrap();
            let b = read_connect.await.unwrap();

            let payload = vec![0x61u8; 64];
            let mut cx = TaskContext::from_waker(std::task::Waker::noop());
            assert!(
                Pin::new(&mut conn)
                    .poll_write(&mut cx, &payload)
                    .is_pending()
            );

            let reader = tokio::spawn(async move {
                let (read, _write) = tokio::io::split(AnyStream::new(b));
                let mut raw = RawReader::new(read);
                let mut records = Vec::new();
                while let Some(rec) = raw.read_record().await.unwrap() {
                    if rec.is_empty() {
                        break;
                    }
                    records.push(rec);
                }
                records
            });

            conn.flush().await.unwrap();
            // Retrying poll_write with the same buffer must acknowledge it without duplicating wire bytes.
            assert!(matches!(
                Pin::new(&mut conn).poll_write(&mut cx, &payload),
                Poll::Ready(Ok(64))
            ));
            conn.write_all(b"tail").await.unwrap();
            conn.shutdown().await.unwrap();

            let records = reader.await.unwrap();
            assert_eq!(records, vec![payload, b"tail".to_vec()]);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn v6_pending_flush_new_buffer_sends_both_cleanly() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), Mode::UnsafeRaw);
            let (a, mut b) = tokio::io::duplex(16);
            let read_connect = tokio::spawn(async move {
                let mut header = [0u8; HEADER_PLAIN_LEN];
                b.read_exact(&mut header).await.unwrap();
                let len = u16::from_be_bytes([header[5], header[6]]) as usize;
                let mut req = vec![0u8; len];
                b.read_exact(&mut req).await.unwrap();
                b
            });
            let mut conn = client
                .dial_tcp(AnyStream::new(a), "example.test", 443)
                .await
                .unwrap();
            let b = read_connect.await.unwrap();

            let first = vec![0x61u8; 64];
            let mut cx = TaskContext::from_waker(std::task::Waker::noop());
            assert!(Pin::new(&mut conn).poll_write(&mut cx, &first).is_pending());

            let reader = tokio::spawn(async move {
                let (read, _write) = tokio::io::split(AnyStream::new(b));
                let mut raw = RawReader::new(read);
                let mut records = Vec::new();
                while let Some(rec) = raw.read_record().await.unwrap() {
                    if rec.is_empty() {
                        break;
                    }
                    records.push(rec);
                }
                records
            });

            conn.flush().await.unwrap();
            // After poll_flush finishes, writing a brand-new buffer must proceed cleanly.
            conn.write_all(b"brand-new").await.unwrap();
            conn.shutdown().await.unwrap();

            let records = reader.await.unwrap();
            assert_eq!(records, vec![first, b"brand-new".to_vec()]);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn rx_coalesces_multiple_buffered_records_in_single_poll_read() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for mode in [Mode::Default, Mode::Unshaped, Mode::UnsafeRaw] {
                let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
                let (a, b) = tokio::io::duplex(1 << 20);
                let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
                let (release_tx, release_rx) = tokio::sync::oneshot::channel();
                let server = tokio::spawn(async move {
                    let (read, write) = tokio::io::split(AnyStream::new(b));
                    let mut reader = server_reader(read, PSK.as_bytes(), mode).await?;
                    let _req = reader.read_record().await?.expect("connect");
                    let mut writer = reply_tunnel(write, PSK.as_bytes(), mode).await?;
                    writer.write_bytes(b"alpha-1111").await?;
                    writer.write_bytes(b"beta-2222").await?;
                    writer.write_bytes(b"gamma-3333").await?;
                    writer.flush().await?;
                    let _ = ready_tx.send(());
                    // Keep the socket open without sending more bytes so a
                    // second blocking poll_read would hang and fail the timeout.
                    let _ = release_rx.await;
                    writer.write_bytes(b"delta-4444").await?;
                    writer.write_zero_chunk().await?;
                    anyhow::Ok(())
                });

                let mut conn = client
                    .dial_tcp(AnyStream::new(a), "example.test", 443)
                    .await
                    .unwrap();
                ready_rx.await.unwrap();

                let mut buf = [0u8; 4096];
                let n = conn.read(&mut buf).await.unwrap();
                assert_eq!(
                    &buf[..n],
                    b"alpha-1111beta-2222gamma-3333",
                    "single poll_read must coalesce all already-buffered records in {mode:?}"
                );

                let _ = release_tx.send(());
                let mut rest = Vec::new();
                conn.read_to_end(&mut rest).await.unwrap();
                assert_eq!(rest, b"delta-4444", "{mode:?}");
                server.await.unwrap().unwrap();
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn tx_reuses_buffer_capacity_and_avoids_tiny_tail_on_32k_writes() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for mode in [Mode::Default, Mode::Unshaped, Mode::UnsafeRaw] {
                let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
                let (a, b) = tokio::io::duplex(1 << 20);
                let server = tokio::spawn(async move {
                    let (read, _write) = tokio::io::split(AnyStream::new(b));
                    let mut reader = server_reader(read, PSK.as_bytes(), mode).await?;
                    let _req = reader.read_record().await?.expect("connect");
                    let mut record_lens = Vec::new();
                    let mut total = 0usize;
                    while let Some(record) = reader.read_record().await? {
                        if record.is_empty() {
                            break;
                        }
                        record_lens.push(record.len());
                        total += record.len();
                    }
                    anyhow::Ok((total, record_lens))
                });

                let mut conn = client
                    .dial_tcp(AnyStream::new(a), "example.test", 443)
                    .await
                    .unwrap();
                let block = vec![0xABu8; 32 * 1024];
                // Warm up shaping ramp-up and persistent TX / seal buffers.
                for _ in 0..3 {
                    conn.write_all(&block).await.unwrap();
                }
                let (buf_ptr, buf_cap, seal_ptr, seal_cap) = conn.tx_buffer_metrics();
                assert!(buf_cap >= 32 * 1024, "tx buffer must stay allocated ({mode:?})");

                for _ in 0..8 {
                    conn.write_all(&block).await.unwrap();
                }
                let (buf_ptr_after, buf_cap_after, seal_ptr_after, seal_cap_after) =
                    conn.tx_buffer_metrics();
                assert_eq!(
                    (buf_ptr_after, buf_cap_after),
                    (buf_ptr, buf_cap),
                    "steady-state writes must reuse tx buffer allocation in {mode:?}"
                );
                assert_eq!(
                    (seal_ptr_after, seal_cap_after),
                    (seal_ptr, seal_cap),
                    "steady-state writes must reuse seal scratch allocation in {mode:?}"
                );

                conn.shutdown().await.unwrap();
                let (total, record_lens) = server.await.unwrap().unwrap();
                assert_eq!(total, 11 * block.len(), "{mode:?}");
                // Inspect the steady-state 32 KiB writes at the tail: no tiny 2-byte fragment.
                let steady_tail = &record_lens[record_lens.len().saturating_sub(8)..];
                assert!(
                    steady_tail.iter().all(|&len| len >= 1024),
                    "steady-state 32 KiB writes must not emit tiny tail fragments in {mode:?}: {record_lens:?}"
                );
            }
        })
        .await
        .unwrap();
    }

    struct WriteCountingTransport {
        inner: tokio::io::DuplexStream,
        write_sizes: Arc<Mutex<Vec<usize>>>,
    }

    impl AsyncRead for WriteCountingTransport {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for WriteCountingTransport {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let res = Pin::new(&mut self.inner).poll_write(cx, buf);
            if let Poll::Ready(Ok(n)) = res {
                self.write_sizes.lock().unwrap().push(n);
            }
            res
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn tx_coalesces_header_and_body_into_single_underlying_write() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for mode in [Mode::Default, Mode::Unshaped, Mode::UnsafeRaw] {
                let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
                let (a, b) = tokio::io::duplex(1 << 20);
                let write_sizes = Arc::new(Mutex::new(Vec::new()));
                let transport = WriteCountingTransport {
                    inner: a,
                    write_sizes: Arc::clone(&write_sizes),
                };
                let server = tokio::spawn(async move {
                    let (read, _write) = tokio::io::split(AnyStream::new(b));
                    let mut reader = server_reader(read, PSK.as_bytes(), mode).await?;
                    let _req = reader.read_record().await?.expect("connect");
                    let mut got = Vec::new();
                    while let Some(rec) = reader.read_record().await? {
                        if rec.is_empty() {
                            break;
                        }
                        got.extend_from_slice(&rec);
                    }
                    anyhow::Ok(got)
                });

                let mut conn = client
                    .dial_tcp(AnyStream::new(transport), "example.test", 443)
                    .await
                    .unwrap();
                assert_eq!(
                    write_sizes.lock().unwrap().len(),
                    1,
                    "CONNECT handshake must coalesce into a single write in {mode:?}"
                );
                write_sizes.lock().unwrap().clear();

                let payload = vec![0x5Au8; 4096];
                conn.write_all(&payload).await.unwrap();
                assert_eq!(
                    write_sizes.lock().unwrap().len(),
                    1,
                    "header and encrypted body must coalesce into one write in {mode:?}"
                );

                conn.shutdown().await.unwrap();
                let got = server.await.unwrap().unwrap();
                assert_eq!(got, payload, "{mode:?}");
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn is_reusable_requires_empty_rx_raw_buffer_after_logical_close() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for mode in [Mode::Default, Mode::Unshaped, Mode::UnsafeRaw] {
                for append_trailing in [false, true] {
                    let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
                    let (a, b) = tokio::io::duplex(1 << 20);
                    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
                    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
                    let server = tokio::spawn(async move {
                        let (read, write) = tokio::io::split(AnyStream::new(b));
                        let mut reader = server_reader(read, PSK.as_bytes(), mode).await?;
                        let _req = reader.read_record().await?.expect("connect");
                        let mut writer = reply_tunnel(write, PSK.as_bytes(), mode).await?;
                        writer.write_bytes(b"hello").await?;
                        writer.write_zero_chunk().await?;
                        if append_trailing {
                            writer.write_bytes(b"unexpected-trailing").await?;
                        }
                        writer.flush().await?;
                        let _ = ready_tx.send(());
                        let _ = release_rx.await;
                        anyhow::Ok(())
                    });

                    let mut conn = client
                        .dial_tcp(AnyStream::new(a), "example.test", 443)
                        .await
                        .unwrap();
                    ready_rx.await.unwrap();

                    let mut got = Vec::new();
                    conn.read_to_end(&mut got).await.unwrap();
                    assert_eq!(got, b"hello", "{mode:?} trailing={append_trailing}");
                    conn.shutdown().await.unwrap();

                    assert!(
                        conn.logical_read_eof(),
                        "expected logical EOF in {mode:?} trailing={append_trailing}"
                    );
                    assert!(
                        conn.write_closed(),
                        "expected closed write half in {mode:?} trailing={append_trailing}"
                    );
                    assert_eq!(
                        conn.is_reusable(),
                        !append_trailing,
                        "is_reusable mismatch in {mode:?} trailing={append_trailing}"
                    );

                    let _ = release_tx.send(());
                    server.await.unwrap().unwrap();
                }
            }

            // Also reject a single arbitrary trailing raw byte after a clean zero-chunk.
            let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), Mode::UnsafeRaw);
            let (a, b) = tokio::io::duplex(1 << 20);
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (read, mut write) = tokio::io::split(AnyStream::new(b));
                let mut reader = RawReader::new(read);
                let _req = reader.read_record().await?.expect("connect");
                let mut reply_hdr = [0u8; HEADER_PLAIN_LEN];
                put_header(&mut reply_hdr, 0, 1);
                let mut zero_hdr = [0u8; HEADER_PLAIN_LEN];
                put_header(&mut zero_hdr, 0, 0);
                write.write_all(&reply_hdr).await?;
                write.write_all(&[REPLY_TUNNEL]).await?;
                write.write_all(&zero_hdr).await?;
                write.write_all(&[0xff]).await?;
                write.flush().await?;
                let _ = ready_tx.send(());
                let _ = release_rx.await;
                anyhow::Ok(())
            });

            let mut conn = client
                .dial_tcp(AnyStream::new(a), "example.test", 443)
                .await
                .unwrap();
            ready_rx.await.unwrap();

            let mut got = Vec::new();
            conn.read_to_end(&mut got).await.unwrap();
            assert!(got.is_empty());
            conn.shutdown().await.unwrap();
            assert!(conn.logical_read_eof());
            assert!(conn.write_closed());
            assert!(
                !conn.is_reusable(),
                "1-byte trailing raw garbage after zero-chunk must mark conn non-reusable"
            );

            let _ = release_tx.send(());
            server.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }
}
