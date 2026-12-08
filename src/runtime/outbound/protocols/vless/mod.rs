//! VLESS client: one request header, then the tunneled bytes.
//!
//! ```text
//! request:  VERSION(0) ID(16) ADDONS_LEN(1) CMD(1) PORT(2) ATYP(1) ADDR [payload...]
//! response: VERSION(0) ADDONS_LEN(1) ADDONS [payload...]
//! ```
//!
//! A UDP request (CMD 2) carries one `LENGTH(2) PAYLOAD` frame per datagram in
//! each direction, all for the destination named in the header.

use crate::runtime::transport::tls::TlsClientIdentity;
use anyhow::{Context, Result, bail};
use bytes::{Buf, BufMut, BytesMut};
use sha1::{Digest, Sha1};
use spike_transport::AnyStream;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll, ready};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const VERSION: u8 = 0;
const COMMAND_TCP: u8 = 1;
const COMMAND_UDP: u8 = 2;
const VLESS_UDP_READ_MIN_CAPACITY: usize = 16 * 1024;
const VLESS_UDP_READ_CHUNK_SIZE: usize = 32 * 1024;

/// A `vless` proxy line.
#[derive(Debug, Clone)]
pub struct VlessConfig {
    pub reality: Option<spike_transport::reality::RealityConfig>,
    pub server: String,
    pub port: u16,
    pub id: [u8; 16],
    pub tls: bool,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub server_cert_fingerprint_sha256: Option<[u8; 32]>,
    pub alpn: Vec<String>,
    pub client_identity: Option<Arc<TlsClientIdentity>>,
    pub server_cert_verify_name: Option<String>,
    /// ClientHello template for ordinary TLS; REALITY carries its own.
    pub client_fingerprint: spike_transport::ClientFingerprint,
    pub ws: bool,
    pub ws_path: Option<String>,
    pub ws_headers: Option<String>,
    pub ws_http_upgrade: bool,
}

/// A UUID, or a short client id that the server maps the same way: the
/// first 16 bytes of SHA-1 over the nil UUID and the id, marked version 5.
pub(crate) fn parse_user_id(value: &str) -> Result<[u8; 16]> {
    let text = value.trim();
    if (32..=36).contains(&text.len()) {
        let hex: String = text.chars().filter(|c| *c != '-').collect();
        let mut id = [0u8; 16];
        if hex.len() != 32 || hex::decode_to_slice(&hex, &mut id).is_err() {
            bail!("the VLESS user id is not a valid UUID");
        }
        return Ok(id);
    }
    if text.is_empty() || text.len() > 30 {
        bail!("the VLESS user id must be a UUID or a client id of at most 30 characters");
    }
    let mut hasher = Sha1::new();
    hasher.update([0u8; 16]);
    hasher.update(text.as_bytes());
    let digest = hasher.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id[6] = (id[6] & 0x0f) | 0x50;
    id[8] = (id[8] & 0x3f) | 0x80;
    Ok(id)
}

fn request_header(id: &[u8; 16], command: u8, host: &str, port: u16) -> Result<Vec<u8>> {
    let mut header = Vec::with_capacity(24 + host.len());
    header.push(VERSION);
    header.extend_from_slice(id);
    header.push(0);
    header.push(command);
    header.extend_from_slice(&port.to_be_bytes());
    let bare = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    match bare.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => {
            header.push(1);
            header.extend_from_slice(&address.octets());
        }
        Ok(IpAddr::V6(address)) => {
            header.push(3);
            header.extend_from_slice(&address.octets());
        }
        Err(_) => {
            let length = u8::try_from(bare.len())
                .ok()
                .filter(|length| *length > 0)
                .context("the target hostname cannot be represented in a VLESS request")?;
            header.push(2);
            header.push(length);
            header.extend_from_slice(bare.as_bytes());
        }
    }
    Ok(header)
}

/// Applies TLS and the optional WebSocket or HTTPUpgrade carrier to a
/// connection that already reaches the server.
pub(crate) async fn wrap_transport(
    config: &VlessConfig,
    mut stream: AnyStream,
) -> Result<AnyStream> {
    if let Some(reality) = &config.reality {
        stream = AnyStream::new(spike_transport::reality::connect(stream, reality).await?);
    } else if config.tls {
        stream = crate::runtime::transport::tls::wrap_tls_stream_proxy_configured_with_identity(
            stream,
            &config.server,
            crate::runtime::transport::tls::TlsSettings {
                sni: config.sni.as_deref(),
                skip_cert_verify: config.skip_cert_verify,
                fingerprint: config.server_cert_fingerprint_sha256,
                alpn: &config.alpn,
                verify_name: config.server_cert_verify_name.as_deref(),
                client_identity: config.client_identity.as_deref(),
                client_fingerprint: config.client_fingerprint,
                client_random: None,
            },
        )
        .await
        .context("vless TLS")?;
    }
    if config.ws {
        let path = config.ws_path.as_deref().unwrap_or("/");
        let headers = crate::runtime::outbound::ws::parse_ws_headers(config.ws_headers.as_deref())?;
        let (host, _) =
            crate::runtime::transport::tls::resolve_sni(&config.server, config.sni.as_deref());
        stream = crate::runtime::outbound::ws::upgrade_transport(
            stream,
            host,
            config.port,
            path,
            &headers,
            config.ws_http_upgrade,
        )
        .await
        .context("vless websocket upgrade")?;
    }
    Ok(stream)
}

/// Connects to the server directly, or over `transport` when a chain or
/// ShadowTLS already reaches it, and applies the configured carriers.
pub(crate) async fn connect(
    config: &VlessConfig,
    transport: Option<AnyStream>,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let stream = match transport {
        Some(stream) => stream,
        None => AnyStream::new(
            crate::runtime::outbound::tcp_connect(&config.server, config.port, opts)
                .await
                .with_context(|| format!("vless connect {}:{}", config.server, config.port))?,
        ),
    };
    wrap_transport(config, stream).await
}

async fn open(
    mut stream: AnyStream,
    id: &[u8; 16],
    command: u8,
    host: &str,
    port: u16,
) -> Result<VlessStream> {
    let header = request_header(id, command, host, port)?;
    stream
        .write_all(&header)
        .await
        .context("write VLESS request")?;
    // Server-first protocols send nothing more, so the header must not wait
    // in a carrier's buffer for the client's first payload.
    stream.flush().await.context("flush VLESS request")?;
    Ok(VlessStream {
        inner: stream,
        response: Response::Prefix {
            bytes: [0; 2],
            filled: 0,
        },
    })
}

/// Opens a TCP tunnel to the target over a stream that reaches the server
/// with every carrier applied.
pub(crate) async fn dial_over(
    stream: AnyStream,
    id: &[u8; 16],
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    Ok(AnyStream::new(
        open(stream, id, COMMAND_TCP, target_host, target_port).await?,
    ))
}

/// Opens a UDP tunnel to one destination over a stream that reaches the
/// server with every carrier applied.
pub(crate) async fn open_udp_over(
    stream: AnyStream,
    id: &[u8; 16],
    target_host: &str,
    target_port: u16,
) -> Result<VlessStream> {
    open(stream, id, COMMAND_UDP, target_host, target_port).await
}

/// Encodes one VLESS UDP length-prefixed frame into `scratch`, reusing its
/// existing allocation.
pub(crate) fn encode_vless_udp_into(scratch: &mut Vec<u8>, payload: &[u8]) -> Result<()> {
    let length = u16::try_from(payload.len())
        .map_err(|_| anyhow::anyhow!("a VLESS UDP datagram is limited to {} bytes", u16::MAX))?;
    scratch.clear();
    scratch.reserve(2 + payload.len());
    scratch.extend_from_slice(&length.to_be_bytes());
    scratch.extend_from_slice(payload);
    Ok(())
}

/// Encodes and writes one VLESS UDP frame using `scratch` as a reusable buffer.
pub(crate) async fn write_vless_udp_packet_into(
    stream: &mut (impl AsyncWrite + Unpin),
    scratch: &mut Vec<u8>,
    payload: &[u8],
) -> Result<()> {
    encode_vless_udp_into(scratch, payload)?;
    stream.write_all(scratch).await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
pub(crate) async fn write_udp_frame(
    stream: &mut (impl AsyncWrite + Unpin),
    payload: &[u8],
) -> Result<()> {
    let mut frame = Vec::with_capacity(2 + payload.len());
    write_vless_udp_packet_into(stream, &mut frame, payload).await
}

/// Reads one datagram; `None` once the server ends the stream between frames.
#[cfg(test)]
pub(crate) async fn read_udp_frame(
    stream: &mut (impl AsyncRead + Unpin),
) -> Result<Option<Vec<u8>>> {
    let mut length = [0u8; 2];
    match stream.read(&mut length[..1]).await? {
        0 => return Ok(None),
        _ => stream.read_exact(&mut length[1..]).await?,
    };
    let mut payload = vec![0u8; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

/// Cancel-safe buffered reader for VLESS UDP-over-stream length-prefixed frames.
///
/// Partial reads remain buffered across `tokio::select!` cancellation, and
/// multiple datagrams coalesced in one transport read are parsed in memory.
pub(crate) struct VlessUdpReader<R> {
    reader: R,
    buf: BytesMut,
}

impl<R: AsyncRead + Unpin> VlessUdpReader<R> {
    pub(crate) fn new(reader: R) -> Self {
        Self {
            reader,
            buf: BytesMut::with_capacity(VLESS_UDP_READ_CHUNK_SIZE),
        }
    }

    /// Reads the next VLESS UDP datagram. Returns `Ok(None)` on clean EOF
    /// between frames, and an error on EOF mid-frame or transport failure.
    pub(crate) async fn read_frame(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            if let Some(payload) = try_parse_udp_frame(&mut self.buf) {
                return Ok(Some(payload));
            }
            if self.buf.capacity() - self.buf.len() < VLESS_UDP_READ_MIN_CAPACITY {
                self.buf.reserve(VLESS_UDP_READ_MIN_CAPACITY);
            }
            let mut limited = (&mut self.buf).limit(VLESS_UDP_READ_CHUNK_SIZE);
            let read = self.reader.read_buf(&mut limited).await?;
            if read == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "VLESS UDP truncated frame at EOF",
                )
                .into());
            }
        }
    }
}

fn try_parse_udp_frame(buf: &mut BytesMut) -> Option<Vec<u8>> {
    if buf.len() < 2 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    let frame_end = 2 + payload_len;
    if buf.len() < frame_end {
        return None;
    }
    let payload = buf[2..frame_end].to_vec();
    buf.advance(frame_end);
    Some(payload)
}

enum Response {
    Prefix { bytes: [u8; 2], filled: usize },
    Addons { remaining: usize },
    Done,
    Failed(u8),
}

/// The tunnel once the request is sent; reads skip the response header.
pub(crate) struct VlessStream {
    inner: AnyStream,
    response: Response,
}

impl VlessStream {
    fn poll_response(&mut self, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        loop {
            match &mut self.response {
                Response::Done => return Poll::Ready(Ok(())),
                Response::Failed(version) => {
                    let version = *version;
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("unexpected VLESS response version: {version}"),
                    )));
                }
                Response::Prefix { bytes, filled } => {
                    let mut buf = ReadBuf::new(&mut bytes[*filled..]);
                    ready!(Pin::new(&mut self.inner).poll_read(cx, &mut buf))?;
                    let read = buf.filled().len();
                    if read == 0 {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "the VLESS server closed the connection before responding",
                        )));
                    }
                    *filled += read;
                    if *filled == bytes.len() {
                        if bytes[0] != VERSION {
                            let version = bytes[0];
                            self.response = Response::Failed(version);
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                format!("unexpected VLESS response version: {version}"),
                            )));
                        }
                        self.response = match bytes[1] {
                            0 => Response::Done,
                            remaining => Response::Addons {
                                remaining: usize::from(remaining),
                            },
                        };
                    }
                }
                Response::Addons { remaining } => {
                    let mut scratch = [0u8; 255];
                    let mut buf = ReadBuf::new(&mut scratch[..*remaining]);
                    ready!(Pin::new(&mut self.inner).poll_read(cx, &mut buf))?;
                    let read = buf.filled().len();
                    if read == 0 {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "the VLESS server closed the connection inside its response header",
                        )));
                    }
                    *remaining -= read;
                    if *remaining == 0 {
                        self.response = Response::Done;
                    }
                }
            }
        }
    }
}

impl AsyncRead for VlessStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        ready!(this.poll_response(cx))?;
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for VlessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod reality_interop;

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0233d11c-15a4-47d3-ade3-48ffca0ce119";

    #[test]
    fn user_ids_accept_uuids_and_map_short_client_ids() {
        let id = parse_user_id(ID).unwrap();
        assert_eq!(hex::encode(id), "0233d11c15a447d3ade348ffca0ce119");
        assert_eq!(parse_user_id(&ID.replace('-', "")).unwrap(), id);
        // The id the reference server derives from the client id "example".
        assert_eq!(
            hex::encode(parse_user_id("example").unwrap()),
            "feb54431301b52bba6dde1e93e81bb9e"
        );
        assert!(parse_user_id("").is_err());
        assert!(parse_user_id(&"x".repeat(31)).is_err());
        assert!(parse_user_id("0233d11c-15a4-47d3-ade3-48ffca0ce11z").is_err());
    }

    #[test]
    fn request_headers_encode_each_address_family() {
        let id = parse_user_id(ID).unwrap();
        let header = request_header(&id, COMMAND_TCP, "example.test", 443).unwrap();
        assert_eq!(header[0], 0);
        assert_eq!(&header[1..17], &id);
        assert_eq!(&header[17..22], &[0, 1, 1, 187, 2]);
        assert_eq!(header[22], 12);
        assert_eq!(&header[23..], b"example.test");

        let v4 = request_header(&id, COMMAND_UDP, "192.0.2.1", 53).unwrap();
        assert_eq!(&v4[18..], &[2, 0, 53, 1, 192, 0, 2, 1]);
        let v6 = request_header(&id, COMMAND_TCP, "[2001:db8::1]", 80).unwrap();
        assert_eq!(&v6[18..22], &[1, 0, 80, 3]);
        assert_eq!(v6.len(), 22 + 16);
        assert!(request_header(&id, COMMAND_TCP, &"a".repeat(256), 80).is_err());
    }

    #[tokio::test]
    async fn tcp_tunnel_sends_the_header_and_strips_the_response() {
        let id = parse_user_id(ID).unwrap();
        let (client, mut server) = tokio::io::duplex(4096);
        let mut stream = dial_over(AnyStream::new(client), &id, "example.test", 80)
            .await
            .unwrap();
        let mut header = [0u8; 35];
        server.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[23..], b"example.test");

        stream.write_all(b"ping").await.unwrap();
        let mut ping = [0u8; 4];
        server.read_exact(&mut ping).await.unwrap();
        assert_eq!(&ping, b"ping");

        // A response with two addon bytes, split across writes.
        server.write_all(&[0]).await.unwrap();
        server.write_all(&[2, 9]).await.unwrap();
        server.write_all(&[9, b'p', b'o']).await.unwrap();
        server.write_all(b"ng").await.unwrap();
        drop(server);
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"pong");
    }

    #[tokio::test]
    async fn responses_with_another_version_or_none_at_all_fail() {
        let id = parse_user_id(ID).unwrap();
        let (client, mut server) = tokio::io::duplex(4096);
        let mut stream = dial_over(AnyStream::new(client), &id, "example.test", 80)
            .await
            .unwrap();
        server.write_all(&[1, 0, b'x']).await.unwrap();
        // Zero-length read is a no-op before response inspection.
        assert_eq!(stream.read(&mut []).await.unwrap(), 0);
        let error = stream.read(&mut [0u8; 8]).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        // Invalid version must remain sticky as InvalidData on re-poll.
        let retry = stream.read(&mut [0u8; 8]).await.unwrap_err();
        assert_eq!(retry.kind(), std::io::ErrorKind::InvalidData);

        let (client, server) = tokio::io::duplex(4096);
        let mut stream = dial_over(AnyStream::new(client), &id, "example.test", 80)
            .await
            .unwrap();
        drop(server);
        let error = stream.read(&mut [0u8; 8]).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn udp_tunnels_frame_each_datagram() {
        let id = parse_user_id(ID).unwrap();
        let (client, mut server) = tokio::io::duplex(4096);
        let mut stream = open_udp_over(AnyStream::new(client), &id, "192.0.2.53", 53)
            .await
            .unwrap();
        let mut header = [0u8; 26];
        server.read_exact(&mut header).await.unwrap();
        assert_eq!(header[18], COMMAND_UDP);

        write_udp_frame(&mut stream, b"query").await.unwrap();
        let mut frame = [0u8; 7];
        server.read_exact(&mut frame).await.unwrap();
        assert_eq!(&frame, b"\x00\x05query");

        server
            .write_all(b"\x00\x00\x00\x02ok\x00\x00")
            .await
            .unwrap();
        drop(server);
        assert_eq!(read_udp_frame(&mut stream).await.unwrap().unwrap(), b"ok");
        assert_eq!(read_udp_frame(&mut stream).await.unwrap().unwrap(), b"");
        assert!(read_udp_frame(&mut stream).await.unwrap().is_none());
        assert!(
            write_udp_frame(&mut stream, &vec![0; 65_536])
                .await
                .is_err()
        );
    }

    struct CountingReader {
        cursor: std::io::Cursor<Vec<u8>>,
        reads: usize,
        max_buf_len: usize,
    }

    impl CountingReader {
        fn new(bytes: Vec<u8>) -> Self {
            Self {
                cursor: std::io::Cursor::new(bytes),
                reads: 0,
                max_buf_len: 0,
            }
        }
    }

    impl AsyncRead for CountingReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.reads += 1;
            self.max_buf_len = self.max_buf_len.max(buf.remaining());
            Pin::new(&mut self.cursor).poll_read(cx, buf)
        }
    }

    #[tokio::test]
    async fn vless_udp_reader_parses_coalesced_frames_in_one_read() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut wire = Vec::new();
            let mut scratch = Vec::new();
            let expected = vec![
                b"alpha".to_vec(),
                Vec::new(),
                b"beta-payload".to_vec(),
                vec![0xab; 4096],
            ];
            for payload in &expected {
                encode_vless_udp_into(&mut scratch, payload).unwrap();
                wire.extend_from_slice(&scratch);
            }

            let mut reader = VlessUdpReader::new(CountingReader::new(wire));
            for payload in &expected {
                assert_eq!(reader.read_frame().await.unwrap().as_ref(), Some(payload));
            }
            assert_eq!(
                reader.reader.reads, 1,
                "coalesced frames must be parsed from a single underlying read"
            );
            assert!(reader.reader.max_buf_len <= VLESS_UDP_READ_CHUNK_SIZE);
            assert!(reader.read_frame().await.unwrap().is_none());
            assert_eq!(reader.reader.reads, 2);

            // Maximum wire payload size (65,535 bytes) spans multiple bounded reads.
            let max_payload = vec![0x5c; usize::from(u16::MAX)];
            let mut max_wire = Vec::new();
            encode_vless_udp_into(&mut max_wire, &max_payload).unwrap();
            let mut max_reader = VlessUdpReader::new(CountingReader::new(max_wire));
            assert_eq!(max_reader.read_frame().await.unwrap().unwrap(), max_payload);
            assert!(max_reader.reader.max_buf_len <= VLESS_UDP_READ_CHUNK_SIZE);
            assert!(max_reader.read_frame().await.unwrap().is_none());

            // Truncated length prefix and truncated payload at EOF both fail with UnexpectedEof.
            let mut short_len = VlessUdpReader::new(&[0x00][..]);
            let err = short_len.read_frame().await.unwrap_err();
            assert_eq!(
                err.downcast_ref::<std::io::Error>()
                    .map(std::io::Error::kind),
                Some(std::io::ErrorKind::UnexpectedEof)
            );

            let mut short_payload = VlessUdpReader::new(&[0x00, 0x05, b'a', b'b'][..]);
            let err = short_payload.read_frame().await.unwrap_err();
            assert_eq!(
                err.downcast_ref::<std::io::Error>()
                    .map(std::io::Error::kind),
                Some(std::io::ErrorKind::UnexpectedEof)
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn vless_udp_reader_is_cancel_safe_across_fragmented_select() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let id = parse_user_id(ID).unwrap();
            let (client, mut server) = tokio::io::duplex(4096);
            let stream = open_udp_over(AnyStream::new(client), &id, "192.0.2.53", 53)
                .await
                .unwrap();
            let mut header = [0u8; 26];
            server.read_exact(&mut header).await.unwrap();
            assert_eq!(header[18], COMMAND_UDP);

            let mut reader = VlessUdpReader::new(stream);
            let mut frame1 = Vec::new();
            let payload1 = b"mock-fragmented-vless-udp";
            encode_vless_udp_into(&mut frame1, payload1).unwrap();

            let mut tail = Vec::new();
            let mut scratch = Vec::new();
            encode_vless_udp_into(&mut scratch, b"").unwrap();
            tail.extend_from_slice(&scratch);
            let payload3 = b"mock-coalesced-tail";
            encode_vless_udp_into(&mut scratch, payload3).unwrap();
            tail.extend_from_slice(&scratch);

            let (tick_tx, mut tick_rx) = tokio::sync::mpsc::channel::<()>(64);
            let producer = tokio::spawn(async move {
                // VLESS response header (version 0, 0 addons).
                server.write_all(&[0, 0]).await.unwrap();
                for byte in frame1.chunks(1) {
                    server.write_all(byte).await.unwrap();
                    tick_tx.send(()).await.unwrap();
                    tokio::task::yield_now().await;
                }
                server.write_all(&tail).await.unwrap();
                drop(server);
            });

            let mut ticks = 0usize;
            let mut frames = Vec::new();
            loop {
                tokio::select! {
                    biased;
                    Some(()) = tick_rx.recv() => {
                        ticks += 1;
                    }
                    frame = reader.read_frame() => {
                        match frame.unwrap() {
                            Some(payload) => frames.push(payload),
                            None => break,
                        }
                    }
                }
            }
            producer.await.unwrap();
            assert!(ticks > 0, "select! must interrupt read_frame mid-frame");
            assert_eq!(
                frames,
                vec![payload1.to_vec(), Vec::new(), payload3.to_vec()]
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn vless_udp_scratch_encoder_reuses_buffer_and_matches_wire_format() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let id = parse_user_id(ID).unwrap();
            let mut scratch = Vec::with_capacity(2048);
            let initial_ptr = scratch.as_ptr();
            let initial_cap = scratch.capacity();

            let cases: &[(&str, u16, &[u8])] = &[
                ("192.0.2.10", 53, b""),
                ("[2001:db8::1]", 443, b"ipv6-vless-udp"),
                ("dns.example.test", 5353, &[0x3c; 1400]),
            ];
            for &(host, port, payload) in cases {
                // Confirm header encoding succeeds for each target family alongside UDP framing.
                let _header = request_header(&id, COMMAND_UDP, host, port).unwrap();

                let mut expected = Vec::new();
                write_udp_frame(&mut expected, payload).await.unwrap();

                let mut actual = Vec::new();
                write_vless_udp_packet_into(&mut actual, &mut scratch, payload)
                    .await
                    .unwrap();
                assert_eq!(actual, expected);
                assert_eq!(scratch, expected);
                assert_eq!(scratch.as_ptr(), initial_ptr);
                assert_eq!(scratch.capacity(), initial_cap);
            }

            assert!(encode_vless_udp_into(&mut scratch, &vec![0u8; 65_536]).is_err());
            encode_vless_udp_into(&mut scratch, b"still-valid").unwrap();
            assert_eq!(scratch, b"\x00\x0bstill-valid");
            assert_eq!(scratch.as_ptr(), initial_ptr);
        })
        .await
        .unwrap();
    }
}
