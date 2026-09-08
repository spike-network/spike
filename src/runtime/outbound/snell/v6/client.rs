//! Snell v6 TCP/UDP client: request encoding, handshake, and stream connections.

use super::crypto::{V6Aead, derive_key};
use super::profile::{Profile, new_profile};
use super::record::{
    RawReader, RawWriter, Reader, ShapedReader, ShapedWriter, UnshapedReader, UnshapedWriter,
    Writer,
};
use super::{
    ADDR_TYPE_IPV4, ADDR_TYPE_IPV6, AEAD_TAG_LEN, CMD_CONNECT_V2, CMD_UDP, HEADER_CIPHER_LEN,
    HEADER_PLAIN_LEN, MAX_PAYLOAD, Mode, REPLY_ERROR, REPLY_PONG, REPLY_TUNNEL, REQUEST_VERSION,
    SALT_LEN, UDP_CMD_FORWARD,
};
use crate::runtime::outbound::AnyStream;
use anyhow::{Result, bail};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, split};

#[derive(Clone)]
pub(crate) struct SnellV6Client {
    pub(crate) psk: Vec<u8>,
    pub(crate) user_key: Vec<u8>,
    pub(crate) mode: Mode,
    pub(crate) profile: Option<Profile>,
}

impl SnellV6Client {
    pub(crate) fn new(psk: Vec<u8>, user_key: Vec<u8>, mode: Mode) -> Self {
        let profile = (mode == Mode::Default).then(|| new_profile(&psk));
        Self {
            psk,
            user_key,
            mode,
            profile,
        }
    }

    pub(crate) fn encode_request(
        &self,
        command: u8,
        host: &str,
        port: u16,
        out: &mut Vec<u8>,
    ) -> Result<()> {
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

    #[allow(dead_code)] // wired with UDP relay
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
    pub(crate) async fn dial_tcp(
        &self,
        stream: AnyStream,
        host: &str,
        port: u16,
    ) -> Result<V6Conn> {
        self.dial_tcp_inner(stream, host, port).await
    }

    async fn dial_tcp_inner(&self, stream: AnyStream, host: &str, port: u16) -> Result<V6Conn> {
        let (read, write) = split(stream);
        let mut request = Vec::with_capacity(host.len() + 8);
        self.encode_request(CMD_CONNECT_V2, host, port, &mut request)?;
        Ok(V6Conn {
            client: self.clone(),
            reader: V6ReaderState::Pending(read),
            writer: V6WriterState::Pending {
                write,
                request,
                client: self.clone(),
            },
            reader_future: None,
            handshake_future: None,
            write_future: None,
            shutdown_future: None,
            steady_future: None,
            pending: Vec::new(),
            pending_pos: 0,
            read_eof: false,
            write_closed: false,
        })
    }

    /// Dial a UDP-associate session.
    /// Dial a UDP-associate session.
    pub(crate) async fn dial_udp(&self, stream: AnyStream) -> Result<V6UdpConn> {
        V6UdpConn::dial(stream, self).await
    }

    /// Write the first record (handshake) over a fresh socket, returning the
    /// record writer for subsequent traffic.
    pub(crate) async fn write_first_record_on(
        &self,
        write: tokio::io::WriteHalf<AnyStream>,
        payload: &[u8],
    ) -> Result<Writer> {
        let first_len = payload.len().min(MAX_PAYLOAD);
        let first = &payload[..first_len];
        let rest = payload[first_len..].to_vec();
        let writer = match self.mode {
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
            let mut writer = writer;
            writer.write_bytes(&rest).await?;
            return Ok(writer);
        }
        Ok(writer)
    }
}

fn random_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).expect("random salt");
    salt
}

#[allow(clippy::large_enum_variant)]
enum V6WriterState {
    Pending {
        write: tokio::io::WriteHalf<AnyStream>,
        request: Vec<u8>,
        client: SnellV6Client,
    },
    Ready(Writer),
    Never,
}

impl V6WriterState {
    fn take_pending(
        &mut self,
    ) -> Option<(tokio::io::WriteHalf<AnyStream>, Vec<u8>, SnellV6Client)> {
        match std::mem::replace(self, V6WriterState::Never) {
            V6WriterState::Pending {
                write,
                request,
                client,
            } => Some((write, request, client)),
            other => {
                *self = other;
                None
            }
        }
    }

    fn take_ready(&mut self) -> Option<Writer> {
        match std::mem::replace(self, V6WriterState::Never) {
            V6WriterState::Ready(writer) => Some(writer),
            other => {
                *self = other;
                None
            }
        }
    }

    #[allow(dead_code)]
    fn is_pending(&self) -> bool {
        matches!(self, V6WriterState::Pending { .. })
    }
}

#[allow(clippy::large_enum_variant)]
enum V6ReaderState {
    Pending(tokio::io::ReadHalf<AnyStream>),
    Ready(Reader),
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

    #[allow(dead_code)]
    fn is_pending(&self) -> bool {
        matches!(self, V6ReaderState::Pending(_))
    }

    fn take_ready(&mut self) -> Option<Reader> {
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
type HandshakeFuture = BoxFuture<(V6WriterState, io::Result<()>)>;
type WriteFuture = BoxFuture<(V6WriterState, io::Result<usize>)>;
type ShutdownFuture = BoxFuture<(V6WriterState, io::Result<()>)>;

pub(crate) struct V6Conn {
    client: SnellV6Client,
    reader: V6ReaderState,
    writer: V6WriterState,
    reader_future: Option<ReaderFuture>,
    handshake_future: Option<HandshakeFuture>,
    write_future: Option<WriteFuture>,
    shutdown_future: Option<ShutdownFuture>,
    steady_future: Option<ReaderFuture>,
    pending: Vec<u8>,
    pending_pos: usize,
    read_eof: bool,
    write_closed: bool,
}

impl V6Conn {
    fn client(&self) -> io::Result<SnellV6Client> {
        Ok(self.client.clone())
    }

    fn start_reader(&mut self) -> io::Result<()> {
        if self.reader_future.is_some() {
            return Ok(());
        }
        let Some(read) = self.reader.take_pending() else {
            return Ok(());
        };
        let client = self.client()?;
        self.reader_future = Some(Box::pin(async move {
            let mut reader = match build_tcp_reader(read, &client).await {
                Ok(reader) => reader,
                Err(e) => return (V6ReaderState::Never, Err(io::Error::other(e))),
            };
            let result = reader
                .read_record()
                .await
                .map_err(io::Error::other)
                .and_then(|record| parse_reply(record).map_err(io::Error::other));
            (V6ReaderState::Ready(reader), result)
        }));
        Ok(())
    }

    fn start_writer(&mut self) -> io::Result<()> {
        if self.handshake_future.is_some() {
            return Ok(());
        }
        let Some((write, request, client)) = self.writer.take_pending() else {
            return Err(io::Error::other("snell v6 writer unavailable"));
        };
        self.handshake_future = Some(Box::pin(async move {
            let result = client.write_first_record_on(write, &request).await;
            match result {
                Ok(writer) => (V6WriterState::Ready(writer), Ok(())),
                Err(e) => (V6WriterState::Never, Err(io::Error::other(e))),
            }
        }));
        Ok(())
    }

    fn poll_writer_ready(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<io::Result<Option<&mut Writer>>> {
        if let Some(future) = self.handshake_future.as_mut() {
            match Pin::new(future).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready((state, result)) => {
                    self.handshake_future = None;
                    self.writer = state;
                    if let Err(e) = result {
                        return Poll::Ready(Err(e));
                    }
                }
            }
        }
        match &mut self.writer {
            V6WriterState::Ready(writer) => Poll::Ready(Ok(Some(writer))),
            V6WriterState::Pending { .. } => Poll::Ready(Ok(None)),
            V6WriterState::Never => {
                Poll::Ready(Err(io::Error::other("snell v6 writer state lost")))
            }
        }
    }

    fn start_write(&mut self, buf: &[u8]) -> io::Result<()> {
        if self.write_future.is_some() {
            return Ok(());
        }
        let Some(mut writer) = self.writer.take_ready() else {
            return Err(io::Error::other("snell v6 writer unavailable"));
        };
        let payload = buf.to_vec();
        let len = payload.len();
        self.write_future = Some(Box::pin(async move {
            match writer.write_bytes(&payload).await {
                Ok(()) => (V6WriterState::Ready(writer), Ok(len)),
                Err(error) => (V6WriterState::Never, Err(io::Error::other(error))),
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

    fn start_shutdown(&mut self) -> io::Result<()> {
        if self.shutdown_future.is_some() {
            return Ok(());
        }
        let Some(mut writer) = self.writer.take_ready() else {
            return Err(io::Error::other("snell v6 writer unavailable"));
        };
        self.shutdown_future = Some(Box::pin(async move {
            match writer.write_zero_chunk().await {
                Ok(()) => (V6WriterState::Ready(writer), Ok(())),
                Err(error) => (V6WriterState::Never, Err(io::Error::other(error))),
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
                    return Poll::Ready(Ok(()));
                };
                self.steady_future = Some(Box::pin(async move {
                    let result = reader.read_record().await.map_err(io::Error::other);
                    (V6ReaderState::Ready(reader), result)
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
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "snell v6 stream is shut down",
            )));
        }
        if self.write_future.is_some() {
            return self.poll_write_operation(cx);
        }
        // First write completes the CONNECT handshake (request only); the
        // payload then goes through the ready record writer.
        if self.handshake_future.is_none() && matches!(self.writer, V6WriterState::Pending { .. }) {
            self.start_writer()?;
            match self.poll_writer_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(_)) => {}
            }
        }
        if match self.poll_writer_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(writer)) => writer,
        }
        .is_none()
        {
            return Poll::Ready(Err(io::Error::other("snell v6 writer unavailable")));
        }
        self.start_write(buf)?;
        self.poll_write_operation(cx)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.write_future.is_some() {
            return self.poll_write_operation(cx).map_ok(|_| ());
        }
        if self.shutdown_future.is_some() {
            return self.poll_shutdown_operation(cx);
        }
        match self.poll_writer_ready(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(_)) => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.write_closed {
            return Poll::Ready(Ok(()));
        }
        if self.write_future.is_some() {
            match self.poll_write_operation(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(_)) => {}
            }
        }
        if self.shutdown_future.is_some() {
            return self.poll_shutdown_operation(cx);
        }
        match self.poll_writer_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(_)) => {}
        }
        if !matches!(self.writer, V6WriterState::Ready(_)) {
            return Poll::Ready(Ok(()));
        }
        self.start_shutdown()?;
        self.poll_shutdown_operation(cx)
    }
}

pub(crate) async fn build_tcp_reader(
    read: tokio::io::ReadHalf<AnyStream>,
    client: &SnellV6Client,
) -> Result<Reader> {
    match client.mode {
        Mode::UnsafeRaw => Ok(Reader::Raw(RawReader::new(read))),
        Mode::Unshaped => {
            let mut read = read;
            let mut salt = [0u8; SALT_LEN];
            read.read_exact(&mut salt).await?;
            let key = derive_key(&client.psk, &salt)?;
            Ok(Reader::Unshaped(UnshapedReader::new(read, key)))
        }
        Mode::Default => Ok(Reader::Shaped(ShapedReader::new(
            read,
            &client.psk,
            client.profile.clone().unwrap(),
        ))),
    }
}

pub(crate) fn parse_reply(record: Option<Vec<u8>>) -> Result<Option<Vec<u8>>> {
    let Some(mut record) = record else {
        return Ok(None);
    };
    if record.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let opcode = record[0];
    record.remove(0);
    match opcode {
        REPLY_TUNNEL | REPLY_PONG => Ok(Some(record)),
        REPLY_ERROR => {
            if record.len() < 2 {
                bail!("snell v6 truncated error reply");
            }
            let code = record[0];
            let msg_len = record[1] as usize;
            if record.len() < 2 + msg_len {
                bail!("snell v6 truncated error message");
            }
            let message = String::from_utf8_lossy(&record[2..2 + msg_len]);
            bail!("snell v6 server error {code}: {message}")
        }
        other => bail!("snell v6 unexpected reply {other}"),
    }
}

// UDP -----------------------------------------------------------------------

pub(crate) struct V6UdpConn {
    reader: tokio::sync::Mutex<Reader>,
    writer: tokio::sync::Mutex<Writer>,
    client: SnellV6Client,
}

impl V6UdpConn {
    /// Dial a UDP-associate session: write the UDP request and consume the
    /// reply handshake up front, so send/recv never hold an in-flight future
    /// (safe to use inside a `select!` loop where futures may be dropped).
    pub(crate) async fn dial(stream: AnyStream, client: &SnellV6Client) -> Result<Self> {
        let (read, write) = split(stream);
        let mut request = Vec::with_capacity(4);
        client.encode_request(CMD_UDP, "", 0, &mut request)?;
        let writer = client
            .write_first_record_on(write, &request)
            .await
            .map_err(|e| anyhow::anyhow!("snell v6 udp request: {e}"))?;
        let mut reader = build_udp_reader(read, client).await?;
        let record = reader
            .read_record()
            .await?
            .ok_or_else(|| anyhow::anyhow!("snell v6 udp handshake eof"))?;
        parse_reply(Some(record))?;
        Ok(Self {
            reader: tokio::sync::Mutex::new(reader),
            writer: tokio::sync::Mutex::new(writer),
            client: client.clone(),
        })
    }

    /// Send one datagram to `host:port`.
    pub(crate) async fn send_packet(&self, host: &str, port: u16, data: &[u8]) -> Result<()> {
        let mut header = Vec::with_capacity(1 + host.len() + 8);
        header.push(UDP_CMD_FORWARD);
        self.client.udp_request_addr(host, port, &mut header)?;
        let mut packet = header;
        packet.extend_from_slice(data);
        let mut writer = self.writer.lock().await;
        writer.write_packet(&packet).await
    }

    /// Receive one datagram; returns (source_host, source_port, data).
    pub(crate) async fn recv_packet(&self) -> Result<(String, u16, Vec<u8>)> {
        let mut reader = self.reader.lock().await;
        let record = match reader.read_record().await? {
            Some(record) => record,
            None => bail!("snell v6 udp closed"),
        };
        parse_udp_response(&record)
    }
}

#[allow(dead_code)] // wired with UDP relay
async fn build_udp_reader(
    read: tokio::io::ReadHalf<AnyStream>,
    client: &SnellV6Client,
) -> Result<Reader> {
    match client.mode {
        Mode::UnsafeRaw => Ok(Reader::Raw(RawReader::new(read))),
        Mode::Unshaped => {
            let mut read = read;
            let mut salt = [0u8; SALT_LEN];
            read.read_exact(&mut salt).await?;
            let key = derive_key(&client.psk, &salt)?;
            Ok(Reader::Unshaped(UnshapedReader::new(read, key)))
        }
        Mode::Default => Ok(Reader::Shaped(ShapedReader::new(
            read,
            &client.psk,
            client.profile.clone().unwrap(),
        ))),
    }
}

#[allow(dead_code)] // wired with UDP relay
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
    use crate::runtime::outbound::AnyStream;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const PSK: &str = "snell-rc-test-psk";

    /// Serve one v6 session in a background task: read the CONNECT request
    /// (mode-dependent), reply tunnel, then echo data both ways.
    async fn serve_session(stream: AnyStream, psk: &[u8], mode: Mode) -> Result<()> {
        let profile = (mode == Mode::Default).then(|| new_profile(psk));
        let (read, mut write) = tokio::io::split(stream);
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
        let mut writer = match mode {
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
                crate::runtime::outbound::snell::v6::put_header(&mut plain, 0, 1);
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
        };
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
    async fn reuse_writes_survive_transport_backpressure() {
        for (mode, scope) in [
            (Mode::Default, "backpressure-default"),
            (Mode::Unshaped, "backpressure-unshaped"),
            (Mode::UnsafeRaw, "backpressure-raw"),
        ] {
            let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
            let (a, b) = tokio::io::duplex(16);
            let server = tokio::spawn(async move {
                collect_backpressured_write(AnyStream::new(b), PSK.as_bytes(), mode).await
            });
            let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
            let mut conn = crate::runtime::outbound::snell::v6::reuse::dial_reused(
                client,
                scope,
                "snell-v6.example.test",
                4400,
                "example.test",
                443,
                std::time::Duration::from_secs(5),
                |_| None,
                || async { Ok(AnyStream::new(a)) },
            )
            .await
            .unwrap();

            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                conn.write_all(&payload).await.unwrap();
                conn.shutdown().await.unwrap();
            })
            .await
            .unwrap_or_else(|_| panic!("backpressured reuse write timed out in {mode:?}"));

            let got = server.await.unwrap().unwrap();
            assert_eq!(
                got, payload,
                "backpressured reuse write mismatch in {mode:?}"
            );
            crate::runtime::outbound::snell::v6::reuse::clear_scope(scope);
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
        crate::runtime::outbound::snell::v6::put_header(&mut plain, 123, 456);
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

    /// Serve a reuse-capable v6 session: sequential logical connections on
    /// one TCP stream, up to `max_connections`. Returns the accepted count.
    async fn serve_reuse_session(
        stream: AnyStream,
        psk: &[u8],
        mode: Mode,
        max_connections: u32,
    ) -> Result<u32> {
        let profile = (mode == Mode::Default).then(|| new_profile(psk));
        let (read, write) = tokio::io::split(stream);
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
        let mut writer = match mode {
            Mode::UnsafeRaw => Writer::Raw(RawWriter::new(write)),
            Mode::Unshaped => {
                let salt = random_salt();
                let key = derive_key(psk, &salt)?;
                let mut write = write;
                write.write_all(&salt).await?;
                Writer::Unshaped(UnshapedWriter::with_aead(write, V6Aead::new(&key)))
            }
            Mode::Default => {
                let salt = random_salt();
                let key = derive_key(psk, &salt)?;
                Writer::Shaped(ShapedWriter::new(write, new_profile(psk), salt, key))
            }
        };
        let mut connections = 0u32;
        loop {
            if connections >= max_connections {
                return Ok(connections);
            }
            let request = match reader.read_record().await? {
                Some(record) if !record.is_empty() => record,
                _ => break,
            };
            assert_eq!(request[0], REQUEST_VERSION);
            assert_eq!(request[1], CMD_CONNECT_V2);
            connections += 1;
            match &mut writer {
                Writer::Shaped(w) => w.write_bytes(&[REPLY_TUNNEL]).await?,
                Writer::Unshaped(w) => w.write_bytes(&[REPLY_TUNNEL]).await?,
                Writer::Raw(w) => w.write_bytes(&[REPLY_TUNNEL]).await?,
            }
            loop {
                match reader.read_record().await? {
                    Some(record) if record.is_empty() => break,
                    Some(record) => writer.write_bytes(&record).await?,
                    None => return Ok(connections),
                }
            }
            match &mut writer {
                Writer::Shaped(w) => w.write_zero_chunk().await?,
                Writer::Unshaped(w) => w.write_zero_chunk().await?,
                Writer::Raw(w) => w.write_zero_chunk().await?,
            }
        }
        Ok(connections)
    }

    async fn complete_logical(
        conn: &mut AnyStream,
        payload: &[u8],
    ) -> Result<(), Box<dyn std::error::Error>> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        conn.write_all(payload).await?;
        let mut got = vec![0u8; payload.len()];
        conn.read_exact(&mut got).await?;
        assert_eq!(got, payload);
        conn.shutdown().await?;
        let mut tail = Vec::new();
        let _ = conn.read_to_end(&mut tail).await;
        Ok(())
    }

    #[tokio::test]
    async fn reuse_reuses_one_tcp_for_two_logical_connections() {
        let mode = Mode::Default;
        let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
        let (a, b) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(async move {
            serve_reuse_session(AnyStream::new(b), PSK.as_bytes(), mode, 2)
                .await
                .unwrap()
        });
        let mut conn1 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client.clone(),
            "test-scope",
            "snell-v6.example.test",
            4400,
            "example.test",
            443,
            std::time::Duration::from_secs(5),
            |_| None,
            || async { Ok(AnyStream::new(a)) },
        )
        .await
        .unwrap();
        let payload: Vec<u8> = (0..512).map(|i| (i % 251) as u8).collect();
        complete_logical(&mut conn1, &payload).await.unwrap();
        drop(conn1);

        let mut conn2 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client,
            "test-scope",
            "snell-v6.example.test",
            4400,
            "other.example.test",
            80,
            std::time::Duration::from_secs(5),
            |_| None,
            || async { panic!("pool hit must not rebuild the physical transport") },
        )
        .await
        .unwrap();
        complete_logical(&mut conn2, &payload).await.unwrap();

        let connections = tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("server timeout")
            .unwrap();
        assert!(
            connections >= 2,
            "expected >= 2 logical connections on one TCP, got {connections}"
        );
        crate::runtime::outbound::snell::v6::reuse::clear_scope("test-scope");
    }

    #[tokio::test]
    async fn reuse_pool_hit_skips_transport_factory() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mode = Mode::Default;
        let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
        let (a, b) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(async move {
            serve_reuse_session(AnyStream::new(b), PSK.as_bytes(), mode, 2)
                .await
                .unwrap()
        });
        let builds = std::sync::Arc::new(AtomicUsize::new(0));
        let payload: Vec<u8> = (0..128).map(|i| (i % 251) as u8).collect();

        let first_builds = std::sync::Arc::clone(&builds);
        let mut conn1 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client.clone(),
            "factory-scope",
            "snell-v6.example.test",
            4400,
            "alpha.example.test",
            443,
            std::time::Duration::from_secs(5),
            |_| None,
            || async move {
                first_builds.fetch_add(1, Ordering::SeqCst);
                Ok(AnyStream::new(a))
            },
        )
        .await
        .unwrap();
        complete_logical(&mut conn1, &payload).await.unwrap();
        drop(conn1);

        let second_builds = std::sync::Arc::clone(&builds);
        let mut conn2 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client,
            "factory-scope",
            "snell-v6.example.test",
            4400,
            "beta.example.test",
            80,
            std::time::Duration::from_secs(5),
            |_| None,
            || async move {
                second_builds.fetch_add(1, Ordering::SeqCst);
                panic!("pool hit must not rebuild the physical transport");
            },
        )
        .await
        .unwrap();
        complete_logical(&mut conn2, &payload).await.unwrap();
        drop(conn2);

        assert_eq!(
            builds.load(Ordering::SeqCst),
            1,
            "pool hit must not invoke the transport factory"
        );
        let connections = tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("server timeout")
            .unwrap();
        assert_eq!(connections, 2);
        crate::runtime::outbound::snell::v6::reuse::clear_scope("factory-scope");
    }

    #[tokio::test]
    async fn reuse_clear_scope_matches_prefix() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mode = Mode::Default;
        let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
        let (a, b) = tokio::io::duplex(1 << 20);
        let first_server = tokio::spawn(async move {
            serve_reuse_session(AnyStream::new(b), PSK.as_bytes(), mode, 1)
                .await
                .unwrap()
        });
        let builds = std::sync::Arc::new(AtomicUsize::new(0));
        let payload: Vec<u8> = (0..64).map(|i| (i % 251) as u8).collect();

        let first_builds = std::sync::Arc::clone(&builds);
        let mut conn1 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client.clone(),
            "engine-prefix:Proxy:Relay::HopA",
            "snell-v6.example.test",
            4400,
            "alpha.example.test",
            443,
            std::time::Duration::from_secs(5),
            |_| None,
            || async move {
                first_builds.fetch_add(1, Ordering::SeqCst);
                Ok(AnyStream::new(a))
            },
        )
        .await
        .unwrap();
        complete_logical(&mut conn1, &payload).await.unwrap();
        drop(conn1);

        // Selection/route changes clear with the engine prefix only; the
        // pooled session under the full scope must be dropped.
        crate::runtime::outbound::snell::v6::reuse::clear_scope("engine-prefix:");
        let _ = first_server.await.unwrap();

        let (a2, b2) = tokio::io::duplex(1 << 20);
        let second_server = tokio::spawn(async move {
            serve_reuse_session(AnyStream::new(b2), PSK.as_bytes(), mode, 1)
                .await
                .unwrap()
        });
        let second_builds = std::sync::Arc::clone(&builds);
        let mut conn2 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client,
            "engine-prefix:Proxy:Relay::HopA",
            "snell-v6.example.test",
            4400,
            "beta.example.test",
            80,
            std::time::Duration::from_secs(5),
            |_| None,
            || async move {
                second_builds.fetch_add(1, Ordering::SeqCst);
                Ok(AnyStream::new(a2))
            },
        )
        .await
        .unwrap();
        complete_logical(&mut conn2, &payload).await.unwrap();
        drop(conn2);

        assert_eq!(
            builds.load(Ordering::SeqCst),
            2,
            "prefix clear must drop the pooled session and force a rebuild"
        );
        assert_eq!(second_server.await.unwrap(), 1);
        crate::runtime::outbound::snell::v6::reuse::clear_scope("engine-prefix:");
    }

    #[tokio::test]
    async fn reuse_stale_session_rebuilds_transport_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mode = Mode::Default;
        let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
        let (a, b) = tokio::io::duplex(1 << 20);
        let first_server = tokio::spawn(async move {
            serve_reuse_session(AnyStream::new(b), PSK.as_bytes(), mode, 1)
                .await
                .unwrap()
        });
        let builds = std::sync::Arc::new(AtomicUsize::new(0));
        let payload: Vec<u8> = (0..64).map(|i| (i % 251) as u8).collect();

        let first_builds = std::sync::Arc::clone(&builds);
        let mut conn1 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client.clone(),
            "stale-scope",
            "snell-v6.example.test",
            4400,
            "first.example.test",
            443,
            std::time::Duration::from_secs(5),
            |_| None,
            || async move {
                first_builds.fetch_add(1, Ordering::SeqCst);
                Ok(AnyStream::new(a))
            },
        )
        .await
        .unwrap();
        complete_logical(&mut conn1, &payload).await.unwrap();
        drop(conn1);
        assert_eq!(first_server.await.unwrap(), 1);

        let (a2, b2) = tokio::io::duplex(1 << 20);
        let second_server = tokio::spawn(async move {
            serve_reuse_session(AnyStream::new(b2), PSK.as_bytes(), mode, 1)
                .await
                .unwrap()
        });
        let second_builds = std::sync::Arc::clone(&builds);
        let mut conn2 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client,
            "stale-scope",
            "snell-v6.example.test",
            4400,
            "second.example.test",
            80,
            std::time::Duration::from_secs(5),
            |_| None,
            || async move {
                second_builds.fetch_add(1, Ordering::SeqCst);
                Ok(AnyStream::new(a2))
            },
        )
        .await
        .unwrap();
        complete_logical(&mut conn2, &payload).await.unwrap();
        drop(conn2);

        assert_eq!(
            builds.load(Ordering::SeqCst),
            2,
            "stale pooled session must rebuild the physical transport once"
        );
        assert_eq!(second_server.await.unwrap(), 1);
        crate::runtime::outbound::snell::v6::reuse::clear_scope("stale-scope");
    }

    /// Serve one raw-mode logical connection, then keep the stream open and
    /// swallow every later record without replying.
    async fn serve_one_raw_then_stall(stream: AnyStream) {
        let (read, write) = tokio::io::split(stream);
        let mut reader = Reader::Raw(RawReader::new(read));
        let mut writer = Writer::Raw(RawWriter::new(write));
        let request = reader.read_record().await.unwrap().unwrap();
        assert_eq!(request[0], REQUEST_VERSION);
        assert_eq!(request[1], CMD_CONNECT_V2);
        writer.write_bytes(&[REPLY_TUNNEL]).await.unwrap();
        loop {
            match reader.read_record().await.unwrap() {
                Some(record) if record.is_empty() => break,
                Some(record) => writer.write_bytes(&record).await.unwrap(),
                None => return,
            }
        }
        writer.write_zero_chunk().await.unwrap();
        loop {
            match reader.read_record().await {
                Ok(Some(_)) => {}
                _ => return,
            }
        }
    }

    /// Serve two raw-mode logical connections, delaying only the second
    /// CONNECT reply while keeping the pooled transport healthy.
    async fn serve_two_raw_with_delayed_second_reply(
        stream: AnyStream,
        delay: std::time::Duration,
    ) {
        let (read, write) = tokio::io::split(stream);
        let mut reader = Reader::Raw(RawReader::new(read));
        let mut writer = Writer::Raw(RawWriter::new(write));
        for connection in 0..2 {
            let request = reader.read_record().await.unwrap().unwrap();
            assert_eq!(request[0], REQUEST_VERSION);
            assert_eq!(request[1], CMD_CONNECT_V2);
            if connection == 1 {
                tokio::time::sleep(delay).await;
            }
            writer.write_bytes(&[REPLY_TUNNEL]).await.unwrap();
            loop {
                match reader.read_record().await.unwrap() {
                    Some(record) if record.is_empty() => break,
                    Some(record) => writer.write_bytes(&record).await.unwrap(),
                    None => return,
                }
            }
            writer.write_zero_chunk().await.unwrap();
        }
    }

    #[tokio::test]
    async fn reuse_healthy_delayed_reply_within_pool_timeout_stays_reused() {
        let mode = Mode::UnsafeRaw;
        let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
        let scope = "healthy-delayed-reuse-scope";
        let (a, b) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(serve_two_raw_with_delayed_second_reply(
            AnyStream::new(b),
            std::time::Duration::from_millis(500),
        ));
        let payload: Vec<u8> = (0..64).map(|i| (i % 251) as u8).collect();
        let mut conn1 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client.clone(),
            scope,
            "snell-v6.example.test",
            4400,
            "first.example.test",
            443,
            std::time::Duration::from_secs(10),
            |_| None,
            || async { Ok(AnyStream::new(a)) },
        )
        .await
        .unwrap();
        complete_logical(&mut conn1, &payload).await.unwrap();
        drop(conn1);

        let mut conn2 = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            crate::runtime::outbound::snell::v6::reuse::dial_reused(
                client,
                scope,
                "snell-v6.example.test",
                4400,
                "second.example.test",
                443,
                std::time::Duration::from_secs(10),
                |_| None,
                || async { panic!("healthy delayed pooled session must not rebuild transport") },
            ),
        )
        .await
        .expect("healthy delayed pooled open exceeded its deadline")
        .unwrap();
        complete_logical(&mut conn2, &payload).await.unwrap();
        drop(conn2);

        server.await.unwrap();
        crate::runtime::outbound::snell::v6::reuse::clear_scope(scope);
    }

    #[tokio::test]
    async fn reuse_unresponsive_session_uses_short_pool_timeout_and_rebuilds() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mode = Mode::UnsafeRaw;
        let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
        let (a, b) = tokio::io::duplex(1 << 20);
        let stalled_server = tokio::spawn(serve_one_raw_then_stall(AnyStream::new(b)));
        let builds = std::sync::Arc::new(AtomicUsize::new(0));
        let payload: Vec<u8> = (0..64).map(|i| (i % 251) as u8).collect();

        let first_builds = std::sync::Arc::clone(&builds);
        let mut conn1 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client.clone(),
            "stall-scope",
            "snell-v6.example.test",
            4400,
            "first.example.test",
            443,
            std::time::Duration::from_secs(5),
            |_| None,
            || async move {
                first_builds.fetch_add(1, Ordering::SeqCst);
                Ok(AnyStream::new(a))
            },
        )
        .await
        .unwrap();
        complete_logical(&mut conn1, &payload).await.unwrap();
        drop(conn1);

        let (a2, b2) = tokio::io::duplex(1 << 20);
        let second_server = tokio::spawn(async move {
            serve_reuse_session(AnyStream::new(b2), PSK.as_bytes(), mode, 1)
                .await
                .unwrap()
        });
        let second_builds = std::sync::Arc::clone(&builds);
        let mut conn2 = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            crate::runtime::outbound::snell::v6::reuse::dial_reused(
                client,
                "stall-scope",
                "snell-v6.example.test",
                4400,
                "second.example.test",
                80,
                std::time::Duration::from_secs(10),
                |_| None,
                || async move {
                    second_builds.fetch_add(1, Ordering::SeqCst);
                    Ok(AnyStream::new(a2))
                },
            ),
        )
        .await
        .expect("dial must not hang on an unresponsive pooled session")
        .unwrap();
        complete_logical(&mut conn2, &payload).await.unwrap();
        drop(conn2);

        assert_eq!(
            builds.load(Ordering::SeqCst),
            2,
            "unresponsive pooled session must rebuild the physical transport once"
        );
        assert_eq!(second_server.await.unwrap(), 1);
        stalled_server.abort();
        crate::runtime::outbound::snell::v6::reuse::clear_scope("stall-scope");
    }

    #[tokio::test]
    async fn reuse_failure_clears_other_ready_sessions_for_same_key() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mode = Mode::UnsafeRaw;
        let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
        let scope = "multi-stall-scope";
        let server_name = "snell-v6.example.test";
        crate::runtime::outbound::snell::v6::reuse::clear_scope(scope);
        let (a1, b1) = tokio::io::duplex(1 << 20);
        let (a2, b2) = tokio::io::duplex(1 << 20);
        let (a3, b3) = tokio::io::duplex(1 << 20);
        let stalled_servers = [
            tokio::spawn(serve_one_raw_then_stall(AnyStream::new(b1))),
            tokio::spawn(serve_one_raw_then_stall(AnyStream::new(b2))),
            tokio::spawn(serve_one_raw_then_stall(AnyStream::new(b3))),
        ];
        let builds = std::sync::Arc::new(AtomicUsize::new(0));
        let build1 = std::sync::Arc::clone(&builds);
        let build2 = std::sync::Arc::clone(&builds);
        let build3 = std::sync::Arc::clone(&builds);
        let dial1 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client.clone(),
            scope,
            server_name,
            4400,
            "first.example.test",
            443,
            std::time::Duration::from_secs(5),
            |_| None,
            || async move {
                build1.fetch_add(1, Ordering::SeqCst);
                Ok(AnyStream::new(a1))
            },
        );
        let dial2 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client.clone(),
            scope,
            server_name,
            4400,
            "second.example.test",
            443,
            std::time::Duration::from_secs(5),
            |_| None,
            || async move {
                build2.fetch_add(1, Ordering::SeqCst);
                Ok(AnyStream::new(a2))
            },
        );
        let dial3 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client.clone(),
            scope,
            server_name,
            4400,
            "third.example.test",
            443,
            std::time::Duration::from_secs(5),
            |_| None,
            || async move {
                build3.fetch_add(1, Ordering::SeqCst);
                Ok(AnyStream::new(a3))
            },
        );
        let (conn1, conn2, conn3) = tokio::join!(dial1, dial2, dial3);
        let (mut conn1, mut conn2, mut conn3) = (conn1.unwrap(), conn2.unwrap(), conn3.unwrap());
        let payload: Vec<u8> = (0..64).map(|i| (i % 251) as u8).collect();
        let (done1, done2, done3) = tokio::join!(
            complete_logical(&mut conn1, &payload),
            complete_logical(&mut conn2, &payload),
            complete_logical(&mut conn3, &payload),
        );
        done1.unwrap();
        done2.unwrap();
        done3.unwrap();
        drop((conn1, conn2, conn3));
        assert_eq!(
            crate::runtime::outbound::snell::v6::reuse::ready_session_count(
                &client,
                scope,
                server_name,
                4400,
            ),
            3
        );

        let (fresh_client, fresh_server) = tokio::io::duplex(1 << 20);
        let fresh_task = tokio::spawn(async move {
            serve_reuse_session(AnyStream::new(fresh_server), PSK.as_bytes(), mode, 1)
                .await
                .unwrap()
        });
        let recovery_builds = std::sync::Arc::clone(&builds);
        let mut recovered = crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client.clone(),
            scope,
            server_name,
            4400,
            "recovery.example.test",
            443,
            std::time::Duration::from_millis(200),
            |_| None,
            || async move {
                recovery_builds.fetch_add(1, Ordering::SeqCst);
                Ok(AnyStream::new(fresh_client))
            },
        )
        .await
        .unwrap();

        assert_eq!(
            crate::runtime::outbound::snell::v6::reuse::ready_session_count(
                &client,
                scope,
                server_name,
                4400,
            ),
            0,
            "one failed pooled open must remove every other READY sibling"
        );
        assert_eq!(builds.load(Ordering::SeqCst), 4);
        complete_logical(&mut recovered, &payload).await.unwrap();
        drop(recovered);
        assert_eq!(fresh_task.await.unwrap(), 1);
        for server in stalled_servers {
            server.abort();
        }
        crate::runtime::outbound::snell::v6::reuse::clear_scope(scope);
    }

    #[tokio::test]
    async fn reuse_copies_transport_route_onto_pooled_logical_streams() {
        let mode = Mode::Default;
        let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
        let (a, b) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(async move {
            serve_reuse_session(AnyStream::new(b), PSK.as_bytes(), mode, 2)
                .await
                .unwrap()
        });
        let hops = vec![
            "Proxy".into(),
            "Neo".into(),
            "Relay".into(),
            "OIXC".into(),
            "Fusion".into(),
        ];
        let payload: Vec<u8> = (0..64).map(|i| (i % 251) as u8).collect();
        let stored = hops.clone();
        let mut conn1 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client.clone(),
            "route-scope",
            "snell-v6.example.test",
            4400,
            "alpha.example.test",
            443,
            std::time::Duration::from_secs(5),
            |_| None,
            || async move {
                let mut transport = AnyStream::new(a);
                transport.set_outbound_route(stored, "Fusion".into());
                Ok(transport)
            },
        )
        .await
        .unwrap();
        assert_eq!(
            conn1
                .outbound_route()
                .map(|route| route.policy_chain().to_vec()),
            Some(hops.clone())
        );
        complete_logical(&mut conn1, &payload).await.unwrap();
        drop(conn1);

        let mut conn2 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client,
            "route-scope",
            "snell-v6.example.test",
            4400,
            "beta.example.test",
            80,
            std::time::Duration::from_secs(5),
            |_| None,
            || async { panic!("pool hit must not rebuild the physical transport") },
        )
        .await
        .unwrap();
        assert_eq!(
            conn2
                .outbound_route()
                .map(|route| route.policy_chain().to_vec()),
            Some(hops)
        );
        complete_logical(&mut conn2, &payload).await.unwrap();
        drop(conn2);
        assert_eq!(server.await.unwrap(), 2);
        crate::runtime::outbound::snell::v6::reuse::clear_scope("route-scope");
    }

    #[tokio::test]
    async fn reuse_does_not_share_sessions_across_via_scopes() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mode = Mode::Default;
        let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
        let (a, b) = tokio::io::duplex(1 << 20);
        let first_server = tokio::spawn(async move {
            serve_reuse_session(AnyStream::new(b), PSK.as_bytes(), mode, 1)
                .await
                .unwrap()
        });
        let builds = std::sync::Arc::new(AtomicUsize::new(0));
        let payload: Vec<u8> = (0..32).map(|i| (i % 251) as u8).collect();
        let first_builds = std::sync::Arc::clone(&builds);
        let mut conn1 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client.clone(),
            "via:Relay::DMT",
            "snell-v6.example.test",
            4400,
            "alpha.example.test",
            443,
            std::time::Duration::from_secs(5),
            |_| None,
            || async move {
                first_builds.fetch_add(1, Ordering::SeqCst);
                Ok(AnyStream::new(a))
            },
        )
        .await
        .unwrap();
        complete_logical(&mut conn1, &payload).await.unwrap();
        drop(conn1);
        assert_eq!(first_server.await.unwrap(), 1);

        let (a2, b2) = tokio::io::duplex(1 << 20);
        let second_server = tokio::spawn(async move {
            serve_reuse_session(AnyStream::new(b2), PSK.as_bytes(), mode, 1)
                .await
                .unwrap()
        });
        let second_builds = std::sync::Arc::clone(&builds);
        let mut conn2 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client,
            "via:Relay::OIXC::Fusion",
            "snell-v6.example.test",
            4400,
            "beta.example.test",
            80,
            std::time::Duration::from_secs(5),
            |_| None,
            || async move {
                second_builds.fetch_add(1, Ordering::SeqCst);
                Ok(AnyStream::new(a2))
            },
        )
        .await
        .unwrap();
        complete_logical(&mut conn2, &payload).await.unwrap();
        drop(conn2);
        assert_eq!(
            builds.load(Ordering::SeqCst),
            2,
            "different via scopes must not share a physical session"
        );
        assert_eq!(second_server.await.unwrap(), 1);
        crate::runtime::outbound::snell::v6::reuse::clear_scope("via:Relay::DMT");
        crate::runtime::outbound::snell::v6::reuse::clear_scope("via:Relay::OIXC::Fusion");
    }

    #[tokio::test]
    async fn reuse_stores_sessions_under_the_actual_route_scope() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mode = Mode::Default;
        let client = SnellV6Client::new(PSK.as_bytes().to_vec(), Vec::new(), mode);
        let (a, b) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(async move {
            serve_reuse_session(AnyStream::new(b), PSK.as_bytes(), mode, 2)
                .await
                .unwrap()
        });
        let builds = std::sync::Arc::new(AtomicUsize::new(0));
        let payload: Vec<u8> = (0..32).map(|i| (i % 251) as u8).collect();

        // The lookup scope predicts one hop path but the transport actually
        // took another; the session must be pooled under the actual scope.
        let first_builds = std::sync::Arc::clone(&builds);
        let mut conn1 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client.clone(),
            "toctou:predicted",
            "snell-v6.example.test",
            4400,
            "alpha.example.test",
            443,
            std::time::Duration::from_secs(5),
            |_| Some("toctou:actual".to_string()),
            || async move {
                first_builds.fetch_add(1, Ordering::SeqCst);
                Ok(AnyStream::new(a))
            },
        )
        .await
        .unwrap();
        complete_logical(&mut conn1, &payload).await.unwrap();
        drop(conn1);

        let second_builds = std::sync::Arc::clone(&builds);
        let mut conn2 = crate::runtime::outbound::snell::v6::reuse::dial_reused(
            client,
            "toctou:actual",
            "snell-v6.example.test",
            4400,
            "beta.example.test",
            80,
            std::time::Duration::from_secs(5),
            |_| None,
            || async move {
                second_builds.fetch_add(1, Ordering::SeqCst);
                panic!("actual-scope lookup must hit the pooled session");
            },
        )
        .await
        .unwrap();
        complete_logical(&mut conn2, &payload).await.unwrap();
        drop(conn2);

        assert_eq!(
            builds.load(Ordering::SeqCst),
            1,
            "the session must be stored under the actual route scope"
        );
        let connections = tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("server timeout")
            .unwrap();
        assert_eq!(connections, 2);
        crate::runtime::outbound::snell::v6::reuse::clear_scope("toctou:");
    }
}
