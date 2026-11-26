//! Snell v6 TCP/UDP client: request encoding, handshake, and stream connections.

use super::crypto::{V6Aead, derive_key};
use super::profile::{Profile, new_profile};
use super::record::{
    RawReader, RawWriter, Reader, RecordReader, RecordWriter, ShapedReader, ShapedWriter,
    UnshapedReader, UnshapedWriter, Writer,
};
use super::{
    ADDR_TYPE_IPV4, ADDR_TYPE_IPV6, AEAD_TAG_LEN, CMD_CONNECT_V2, CMD_UDP, HEADER_CIPHER_LEN,
    HEADER_PLAIN_LEN, MAX_PAYLOAD, Mode, REPLY_ERROR, REPLY_PONG, REPLY_TUNNEL, REQUEST_VERSION,
    SALT_LEN, UDP_CMD_FORWARD,
};
use anyhow::{Result, bail};
use spike_transport::{AnyStream, finish_pending_write};
use std::future::Future;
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
        self.dial_tcp_inner(stream, host, port).await
    }

    async fn dial_tcp_inner(&self, stream: AnyStream, host: &str, port: u16) -> Result<V6Conn> {
        let (read, write) = split(stream);
        let mut request = Vec::with_capacity(host.len() + 8);
        self.encode_request(CMD_CONNECT_V2, host, port, &mut request)?;
        let writer = self.write_first_record(write, &request).await?;
        Ok(V6Conn {
            client: self.clone(),
            reader: V6ReaderState::Pending(read),
            writer: Some(writer),
            reader_future: None,
            write_future: None,
            write_plain: None,
            flushed_write_plain: None,
            flush_future: None,
            shutdown_future: None,
            steady_future: None,
            pending: Vec::new(),
            pending_pos: 0,
            read_eof: false,
            write_closed: false,
        })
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
        let first_len = payload.len().min(MAX_PAYLOAD);
        let first = &payload[..first_len];
        let rest = payload[first_len..].to_vec();
        let mut writer = match self.mode {
            Mode::UnsafeRaw => {
                let mut writer = RawWriter::new(write);
                if first.len() > MAX_PAYLOAD {
                    writer.write_bytes(first).await?;
                } else {
                    let mut header = [0u8; HEADER_PLAIN_LEN];
                    super::put_header(&mut header, 0, first.len());
                    let mut out = Vec::with_capacity(HEADER_PLAIN_LEN + first.len());
                    out.extend_from_slice(&header);
                    out.extend_from_slice(first);
                    writer.write_all_raw(&out).await?;
                }
                Writer::Raw(writer)
            }
            Mode::Unshaped => {
                let salt = random_salt();
                let key = derive_key(&self.psk, &salt)?;
                let mut aead = V6Aead::new(&key);
                let record_count = if first.is_empty() {
                    1
                } else {
                    first.len().div_ceil(MAX_PAYLOAD)
                };
                let payload_cipher_len = first.len() + record_count * AEAD_TAG_LEN;
                let mut out = Vec::with_capacity(
                    SALT_LEN + record_count * HEADER_CIPHER_LEN + payload_cipher_len,
                );
                out.extend_from_slice(&salt);
                let mut remaining = first;
                loop {
                    let record_len = remaining.len().min(MAX_PAYLOAD);
                    let mut plain = [0u8; HEADER_PLAIN_LEN];
                    super::put_header(&mut plain, 0, record_len);
                    let mut sealed = plain.to_vec();
                    aead.seal_in_place(&mut sealed, &[])?;
                    out.extend_from_slice(&sealed);
                    if record_len > 0 {
                        let mut chunk = remaining[..record_len].to_vec();
                        aead.seal_in_place(&mut chunk, &[])?;
                        out.extend_from_slice(&chunk);
                        remaining = &remaining[record_len..];
                        if !remaining.is_empty() {
                            continue;
                        }
                    }
                    break;
                }
                let mut write = write;
                write.write_all(&out).await?;
                Writer::Unshaped(UnshapedWriter::with_aead(write, aead))
            }
            Mode::Default => {
                let salt = random_salt();
                let key = derive_key(&self.psk, &salt)?;
                let profile = self.profile.clone().unwrap();
                let mut writer = ShapedWriter::new(write, profile, salt, key);
                if first.is_empty() {
                    writer.write_zero_chunk().await?;
                } else {
                    writer.write_bytes(first).await?;
                }
                Writer::Shaped(writer)
            }
        };
        if !rest.is_empty() {
            writer.write_bytes(&rest).await?;
        }
        writer.flush().await?;
        Ok(RecordWriter::from(writer))
    }
}

pub(crate) fn random_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).expect("random salt");
    salt
}

#[allow(clippy::large_enum_variant)]
enum V6ReaderState {
    Pending(tokio::io::ReadHalf<AnyStream>),
    Ready(RecordReader),
    Never,
}

impl V6ReaderState {
    fn take_pending(&mut self) -> Option<tokio::io::ReadHalf<AnyStream>> {
        match std::mem::replace(self, V6ReaderState::Never) {
            V6ReaderState::Pending(read) => Some(read),
            other => {
                *self = other;
                None
            }
        }
    }

    fn take_ready(&mut self) -> Option<RecordReader> {
        match std::mem::replace(self, V6ReaderState::Never) {
            V6ReaderState::Ready(reader) => Some(reader),
            other => {
                *self = other;
                None
            }
        }
    }
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type ReaderFuture = BoxFuture<(V6ReaderState, io::Result<Option<Vec<u8>>>)>;
type WriteFuture = BoxFuture<(Option<RecordWriter>, io::Result<usize>)>;
type UnitWriteFuture = BoxFuture<(Option<RecordWriter>, io::Result<()>)>;

pub struct V6Conn {
    client: SnellV6Client,
    reader: V6ReaderState,
    writer: Option<RecordWriter>,
    reader_future: Option<ReaderFuture>,
    write_future: Option<WriteFuture>,
    write_plain: Option<Vec<u8>>,
    flushed_write_plain: Option<Vec<u8>>,
    flush_future: Option<UnitWriteFuture>,
    shutdown_future: Option<UnitWriteFuture>,
    steady_future: Option<ReaderFuture>,
    pending: Vec<u8>,
    pending_pos: usize,
    read_eof: bool,
    write_closed: bool,
}

impl V6Conn {
    fn start_reader(&mut self) -> io::Result<()> {
        if self.reader_future.is_some() {
            return Ok(());
        }
        let Some(read) = self.reader.take_pending() else {
            return Ok(());
        };
        let client = self.client.clone();
        self.reader_future = Some(Box::pin(async move {
            let mut reader = match build_tcp_reader(read, &client).await {
                Ok(reader) => reader,
                Err(e) => return (V6ReaderState::Never, Err(io::Error::other(e))),
            };
            let result = reader
                .read_record()
                .await
                .map_err(io::Error::other)
                .and_then(|record| parse_reply(record).map_err(reply_io_error));
            match result {
                Ok(data) => (V6ReaderState::Ready(reader), Ok(Some(data))),
                Err(error) => (V6ReaderState::Never, Err(error)),
            }
        }));
        Ok(())
    }

    fn start_write(&mut self, buf: &[u8]) -> io::Result<()> {
        if self.write_future.is_some() {
            return Ok(());
        }
        let Some(mut writer) = self.writer.take() else {
            return Err(io::Error::other("snell v6 writer unavailable"));
        };
        let payload = buf.to_vec();
        let len = payload.len();
        self.write_future = Some(Box::pin(async move {
            match writer.write_bytes(&payload).await {
                Ok(()) => (Some(writer), Ok(len)),
                Err(error) => (None, Err(io::Error::other(error))),
            }
        }));
        Ok(())
    }

    fn poll_write_operation(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<usize>> {
        let Some(future) = self.write_future.as_mut() else {
            return Poll::Ready(Err(io::Error::other(
                "snell v6 write operation unavailable",
            )));
        };
        match Pin::new(future).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready((state, result)) => {
                self.write_future = None;
                self.writer = state;
                Poll::Ready(result)
            }
        }
    }

    fn start_flush(&mut self) -> io::Result<()> {
        if self.flush_future.is_some() {
            return Ok(());
        }
        let Some(mut writer) = self.writer.take() else {
            return Err(io::Error::other("snell v6 writer unavailable"));
        };
        self.flush_future = Some(Box::pin(async move {
            match writer.flush().await {
                Ok(()) => (Some(writer), Ok(())),
                Err(error) => (None, Err(io::Error::other(error))),
            }
        }));
        Ok(())
    }

    fn poll_flush_operation(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let Some(future) = self.flush_future.as_mut() else {
            return Poll::Ready(Err(io::Error::other(
                "snell v6 flush operation unavailable",
            )));
        };
        match Pin::new(future).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready((state, result)) => {
                self.flush_future = None;
                self.writer = state;
                Poll::Ready(result)
            }
        }
    }

    fn start_shutdown(&mut self) -> io::Result<()> {
        if self.shutdown_future.is_some() {
            return Ok(());
        }
        let Some(mut writer) = self.writer.take() else {
            return Err(io::Error::other("snell v6 writer unavailable"));
        };
        self.shutdown_future = Some(Box::pin(async move {
            match writer.write_zero_chunk().await {
                Ok(()) => (Some(writer), Ok(())),
                Err(error) => (None, Err(io::Error::other(error))),
            }
        }));
        Ok(())
    }

    fn poll_shutdown_operation(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let Some(future) = self.shutdown_future.as_mut() else {
            return Poll::Ready(Err(io::Error::other(
                "snell v6 shutdown operation unavailable",
            )));
        };
        match Pin::new(future).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready((state, result)) => {
                self.shutdown_future = None;
                self.writer = state;
                if result.is_ok() {
                    self.write_closed = true;
                }
                Poll::Ready(result)
            }
        }
    }
}

impl AsyncRead for V6Conn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.pending_pos < self.pending.len() {
                let n = buf.remaining().min(self.pending.len() - self.pending_pos);
                buf.put_slice(&self.pending[self.pending_pos..self.pending_pos + n]);
                self.pending_pos += n;
                return Poll::Ready(Ok(()));
            }
            if self.read_eof {
                return Poll::Ready(Ok(()));
            }
            if self.reader_future.is_none() {
                match &self.reader {
                    V6ReaderState::Pending(_) => {
                        self.start_reader()?;
                    }
                    V6ReaderState::Ready(_) | V6ReaderState::Never => {}
                }
            }
            if let Some(future) = self.reader_future.as_mut() {
                match Pin::new(future).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready((state, result)) => {
                        self.reader_future = None;
                        self.reader = state;
                        match result {
                            Ok(Some(record)) => {
                                // Reply record: may be empty (tunnel, no
                                // data); keep reading.
                                self.pending = record;
                                self.pending_pos = 0;
                                continue;
                            }
                            Ok(None) => {
                                self.read_eof = true;
                                return Poll::Ready(Ok(()));
                            }
                            Err(e) => return Poll::Ready(Err(e)),
                        }
                    }
                }
            }
            // Steady-state read from the ready reader (future-cached to
            // avoid borrowing self.reader across the poll).
            if self.steady_future.is_none() {
                let Some(mut reader) = self.reader.take_ready() else {
                    return Poll::Ready(Err(io::Error::other("snell v6 reader unavailable")));
                };
                self.steady_future = Some(Box::pin(async move {
                    match reader.read_record().await {
                        Ok(record) => (V6ReaderState::Ready(reader), Ok(record)),
                        Err(error) => (V6ReaderState::Never, Err(io::Error::other(error))),
                    }
                }));
            }
            let future = self.steady_future.as_mut().unwrap();
            match Pin::new(future).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready((state, result)) => {
                    self.steady_future = None;
                    self.reader = state;
                    match result {
                        Ok(Some(record)) => {
                            if record.is_empty() {
                                self.read_eof = true;
                                return Poll::Ready(Ok(()));
                            }
                            self.pending = record;
                            self.pending_pos = 0;
                        }
                        Ok(None) => {
                            self.read_eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        Err(e) => return Poll::Ready(Err(e)),
                    }
                }
            }
        }
    }
}

impl AsyncWrite for V6Conn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed || self.shutdown_future.is_some() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "snell v6 stream is shut down",
            )));
        }
        if self.write_future.is_some() {
            return match self.poll_write_operation(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(_)) => {
                    Poll::Ready(finish_pending_write(&mut self.write_plain, buf, "snell v6"))
                }
                Poll::Ready(Err(error)) => {
                    self.write_plain = None;
                    self.flushed_write_plain = None;
                    Poll::Ready(Err(error))
                }
            };
        }
        if self.write_plain.is_some() {
            return Poll::Ready(finish_pending_write(&mut self.write_plain, buf, "snell v6"));
        }
        if self.flush_future.is_some() {
            match self.poll_flush_operation(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    self.flushed_write_plain = None;
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(())) => {}
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(flushed) = self.flushed_write_plain.take()
            && buf.starts_with(&flushed)
        {
            return Poll::Ready(Ok(flushed.len()));
        }
        self.start_write(buf)?;
        match self.poll_write_operation(cx) {
            Poll::Pending => {
                self.write_plain = Some(buf.to_vec());
                Poll::Pending
            }
            Poll::Ready(result) => Poll::Ready(result),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.write_future.is_some() {
            match self.poll_write_operation(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    self.write_plain = None;
                    self.flushed_write_plain = None;
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(_)) => {
                    if let Some(plain) = self.write_plain.take() {
                        self.flushed_write_plain = Some(plain);
                    }
                }
            }
        }
        if let Some(plain) = self.write_plain.take() {
            self.flushed_write_plain = Some(plain);
        }
        if self.shutdown_future.is_some() {
            self.flushed_write_plain = None;
            return self.poll_shutdown_operation(cx);
        }
        if self.write_closed {
            self.flushed_write_plain = None;
            return Poll::Ready(Ok(()));
        }
        if self.flush_future.is_none() {
            self.start_flush()?;
        }
        self.poll_flush_operation(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.write_closed {
            return Poll::Ready(Ok(()));
        }
        if self.write_future.is_some() {
            match self.poll_write_operation(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    self.write_plain = None;
                    self.flushed_write_plain = None;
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
        if self.flush_future.is_some() {
            match self.poll_flush_operation(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if self.shutdown_future.is_some() {
            return self.poll_shutdown_operation(cx);
        }
        self.start_shutdown()?;
        self.poll_shutdown_operation(cx)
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
        let mut header = Vec::with_capacity(1 + host.len() + 8);
        header.push(UDP_CMD_FORWARD);
        self.client.udp_request_addr(host, port, &mut header)?;
        let mut packet = header;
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
    use super::*;
    use crate::v6::put_header;
    use spike_transport::AnyStream;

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
        // First write triggers the CONNECT handshake.
        let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        conn.write_all(&payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        // Give the server time to write the reply and echo before reading.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        tokio::time::timeout(std::time::Duration::from_secs(5), conn.read_exact(&mut got))
            .await
            .expect("read echo timeout")
            .unwrap();
        assert_eq!(got, payload, "echo mismatch in {mode:?}");
        // Half-close: zero chunk then read EOF.
        conn.shutdown().await.unwrap();
        let mut tail = Vec::new();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            conn.read_to_end(&mut tail),
        )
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

            tokio::time::timeout(std::time::Duration::from_secs(5), async {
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
        let (host, port, data) =
            tokio::time::timeout(std::time::Duration::from_secs(5), conn.recv_packet())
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
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                conn.read_exact(&mut banner),
            )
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
        let (drained, short_result) =
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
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
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            buf_server.read_exact(&mut body),
        )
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
                "case {case}: Never reader must error, not return EOF"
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
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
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
}
