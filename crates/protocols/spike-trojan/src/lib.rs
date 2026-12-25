//! Trojan request and UDP association framing.
//!
//! ```text
//! hex(SHA224(password)) CRLF
//! CMD(1) ATYP DST.ADDR DST.PORT CRLF
//! [payload...]
//! ```

use anyhow::{Context, Result, bail};
use bytes::{Buf, BufMut, BytesMut};
use sha2::{Digest, Sha224};
use spike_transport::AnyStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

const CONNECT: u8 = 0x01;
const UDP_ASSOCIATE: u8 = 0x03;
const TROJAN_UDP_READ_MIN_CAPACITY: usize = 16 * 1024;
const TROJAN_UDP_READ_CHUNK_SIZE: usize = 32 * 1024;

/// Write a Trojan CONNECT header over an already-wrapped stream.
pub async fn dial_trojan_over(
    mut stream: AnyStream,
    password: &str,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    let header = request_header(password, CONNECT, target_host, target_port)?;
    stream.write_all(&header).await?;
    stream.flush().await?;
    Ok(stream)
}

/// Write a Trojan UDP ASSOCIATE header over an already-connected stream.
///
/// TLS and optional WebSocket wrapping are deliberately owned by core. The
/// wildcard destination is the protocol's existing association form.
pub async fn open_udp_association(mut stream: AnyStream, password: &str) -> Result<AnyStream> {
    let header = request_header(password, UDP_ASSOCIATE, "0.0.0.0", 0)?;
    stream.write_all(&header).await?;
    stream.flush().await?;
    Ok(stream)
}

fn request_header(password: &str, command: u8, host: &str, port: u16) -> Result<Vec<u8>> {
    let mut header = Vec::with_capacity(128);
    let hash = Sha224::digest(password.as_bytes());
    header.extend_from_slice(hex::encode(hash).as_bytes());
    header.extend_from_slice(b"\r\n");
    header.push(command);
    append_socks_addr(&mut header, host, port)?;
    header.extend_from_slice(b"\r\n");
    Ok(header)
}

/// Encode one Trojan UDP frame into `out`, reusing its existing allocation.
pub fn encode_udp_packet_into(
    out: &mut Vec<u8>,
    host: &str,
    port: u16,
    payload: &[u8],
) -> Result<()> {
    let payload_len = u16::try_from(payload.len()).map_err(|_| {
        anyhow::anyhow!(
            "trojan-udp payload exceeds the {}-byte wire limit",
            u16::MAX
        )
    })?;
    out.clear();
    out.reserve(8 + host.len().max(16) + payload.len());
    append_socks_addr(out, host, port)?;
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(payload);
    Ok(())
}

/// Encode one Trojan UDP frame.
pub fn encode_udp_packet(host: &str, port: u16, payload: &[u8]) -> Result<Vec<u8>> {
    let mut pkt = Vec::new();
    encode_udp_packet_into(&mut pkt, host, port, payload)?;
    Ok(pkt)
}

/// Write one Trojan UDP frame using `scratch` as a reusable buffer.
pub async fn write_udp_packet_into(
    stream: &mut (impl AsyncWriteExt + Unpin),
    scratch: &mut Vec<u8>,
    host: &str,
    port: u16,
    payload: &[u8],
) -> Result<()> {
    encode_udp_packet_into(scratch, host, port, payload)?;
    stream.write_all(scratch).await?;
    stream.flush().await?;
    Ok(())
}

/// Write one Trojan UDP frame.
pub async fn write_udp_packet(
    stream: &mut (impl AsyncWriteExt + Unpin),
    host: &str,
    port: u16,
    payload: &[u8],
) -> Result<()> {
    let mut pkt = Vec::with_capacity(64 + payload.len());
    write_udp_packet_into(stream, &mut pkt, host, port, payload).await
}

/// Cancel-safe buffered reader for Trojan UDP-over-stream frames.
///
/// Partial reads remain buffered across `tokio::select!` cancellation, and
/// multiple datagrams coalesced in one transport read are parsed in memory.
pub struct TrojanUdpReader<R> {
    reader: R,
    buf: BytesMut,
}

impl<R: AsyncRead + Unpin> TrojanUdpReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            buf: BytesMut::with_capacity(TROJAN_UDP_READ_CHUNK_SIZE),
        }
    }

    pub fn get_ref(&self) -> &R {
        &self.reader
    }

    pub fn get_mut(&mut self) -> &mut R {
        &mut self.reader
    }

    pub fn into_inner(self) -> R {
        self.reader
    }

    /// Read the next Trojan UDP frame. Returns `Ok(None)` on clean EOF between
    /// frames, and an error on malformed framing or EOF mid-frame.
    pub async fn read_packet(&mut self) -> Result<Option<(String, u16, Vec<u8>)>> {
        loop {
            if let Some(frame) = try_parse_udp_frame(&mut self.buf)? {
                return Ok(Some(frame));
            }
            if self.buf.capacity() - self.buf.len() < TROJAN_UDP_READ_MIN_CAPACITY {
                self.buf.reserve(TROJAN_UDP_READ_MIN_CAPACITY);
            }
            let mut limited = (&mut self.buf).limit(TROJAN_UDP_READ_CHUNK_SIZE);
            let n = self
                .reader
                .read_buf(&mut limited)
                .await
                .context("trojan-udp read")?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                bail!("trojan-udp truncated frame at EOF");
            }
        }
    }
}

fn try_parse_udp_frame(buf: &mut BytesMut) -> Result<Option<(String, u16, Vec<u8>)>> {
    if buf.is_empty() {
        return Ok(None);
    }
    let atyp = buf[0];
    let host_end = match atyp {
        0x01 => {
            if buf.len() < 1 + 4 {
                return Ok(None);
            }
            5
        }
        0x03 => {
            if buf.len() < 2 {
                return Ok(None);
            }
            let domain_len = usize::from(buf[1]);
            if domain_len == 0 {
                bail!("trojan-udp empty domain");
            }
            if buf.len() < 2 + domain_len {
                return Ok(None);
            }
            2 + domain_len
        }
        0x04 => {
            if buf.len() < 1 + 16 {
                return Ok(None);
            }
            17
        }
        _ => bail!("trojan-udp bad atyp {atyp}"),
    };
    let header_end = host_end + 2 + 2 + 2;
    if buf.len() < header_end {
        return Ok(None);
    }
    let port = u16::from_be_bytes([buf[host_end], buf[host_end + 1]]);
    let payload_len = u16::from_be_bytes([buf[host_end + 2], buf[host_end + 3]]) as usize;
    if &buf[host_end + 4..header_end] != b"\r\n" {
        bail!("trojan-udp bad crlf");
    }
    let frame_end = header_end + payload_len;
    if buf.len() < frame_end {
        return Ok(None);
    }
    let host = match atyp {
        0x01 => std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]).to_string(),
        0x03 => String::from_utf8_lossy(&buf[2..host_end]).into_owned(),
        0x04 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            std::net::Ipv6Addr::from(octets).to_string()
        }
        _ => unreachable!("validated atyp above"),
    };
    let payload = buf[header_end..frame_end].to_vec();
    buf.advance(frame_end);
    Ok(Some((host, port, payload)))
}

/// Read one Trojan UDP frame and return `(host, port, payload)`.
pub async fn read_udp_packet(
    stream: &mut (impl tokio::io::AsyncReadExt + Unpin),
) -> Result<(String, u16, Vec<u8>)> {
    let atyp = {
        let mut b = [0u8; 1];
        stream.read_exact(&mut b).await.context("trojan-udp atyp")?;
        b[0]
    };
    let (host, port) = read_socks_addr_body(stream, atyp).await?;
    let mut len_b = [0u8; 2];
    stream
        .read_exact(&mut len_b)
        .await
        .context("trojan-udp len")?;
    let plen = u16::from_be_bytes(len_b) as usize;
    let mut crlf = [0u8; 2];
    stream
        .read_exact(&mut crlf)
        .await
        .context("trojan-udp crlf")?;
    if &crlf != b"\r\n" {
        bail!("trojan-udp bad crlf");
    }

    let mut data = vec![0u8; plen];
    if plen > 0 {
        stream
            .read_exact(&mut data)
            .await
            .context("trojan-udp payload")?;
    }
    Ok((host, port, data))
}

async fn read_socks_addr_body(
    stream: &mut (impl tokio::io::AsyncReadExt + Unpin),
    atyp: u8,
) -> Result<(String, u16)> {
    match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            Ok((
                format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]),
                u16::from_be_bytes(p),
            ))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            if len[0] == 0 {
                bail!("trojan-udp empty domain");
            }
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            Ok((
                String::from_utf8_lossy(&name).into_owned(),
                u16::from_be_bytes(p),
            ))
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            Ok((
                std::net::Ipv6Addr::from(b).to_string(),
                u16::from_be_bytes(p),
            ))
        }
        _ => bail!("trojan-udp bad atyp {atyp}"),
    }
}

fn append_socks_addr(out: &mut Vec<u8>, host: &str, port: u16) -> Result<()> {
    let bare = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = bare.parse::<std::net::Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else {
        let hb = bare.as_bytes();
        if hb.is_empty() {
            bail!("empty hostname");
        }
        if hb.len() > 255 {
            bail!("hostname too long");
        }
        out.push(0x03);
        out.push(hb.len() as u8);
        out.extend_from_slice(hb);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn password_hash_length() {
        let hash = Sha224::digest(b"password");
        assert_eq!(hex::encode(hash).len(), 56);
    }

    #[test]
    fn request_headers_use_trojan_command_codes() {
        let connect = request_header("password", CONNECT, "origin.test", 80).unwrap();
        let udp = request_header("password", UDP_ASSOCIATE, "0.0.0.0", 0).unwrap();

        assert_eq!(&connect[56..59], b"\r\n\x01");
        assert_eq!(&udp[56..59], b"\r\n\x03");
        assert!(connect.ends_with(b"\x00P\r\n"));
        assert!(udp.ends_with(b"\x00\x00\r\n"));
    }

    #[tokio::test]
    async fn udp_frame_accepts_the_maximum_wire_payload_length() {
        let payload = vec![0x5a; usize::from(u16::MAX)];
        let mut frame = vec![0x03, 0x01, b'a', 0x00, 0x35];
        frame.extend_from_slice(&u16::MAX.to_be_bytes());
        frame.extend_from_slice(b"\r\n");
        frame.extend_from_slice(&payload);
        let (mut writer, mut reader) = tokio::io::duplex(frame.len());
        writer.write_all(&frame).await.unwrap();

        let (host, port, decoded) = read_udp_packet(&mut reader).await.unwrap();
        assert_eq!(host, "a");
        assert_eq!(port, 53);
        assert_eq!(decoded, payload);
    }

    #[tokio::test]
    async fn udp_frame_rejects_payload_larger_than_the_wire_length() {
        let mut sink = tokio::io::sink();
        let payload = vec![0x5a; usize::from(u16::MAX) + 1];

        let error = write_udp_packet(&mut sink, "origin.test", 53, &payload)
            .await
            .unwrap_err();

        assert!(error.to_string().contains("payload exceeds"), "{error:#}");
    }

    #[tokio::test]
    async fn udp_frames_survive_fragmented_io_for_each_address_type() {
        for host in ["192.0.2.1", "origin.test", "2001:db8::1"] {
            let (mut writer, mut reader) = tokio::io::duplex(1);
            let host = host.to_string();
            let expected_host = host.clone();
            let payload = b"fragmented trojan udp frame".to_vec();
            let expected_payload = payload.clone();
            let write =
                tokio::spawn(
                    async move { write_udp_packet(&mut writer, &host, 5353, &payload).await },
                );

            let (decoded_host, decoded_port, decoded_payload) =
                read_udp_packet(&mut reader).await.unwrap();
            write.await.unwrap().unwrap();

            assert_eq!(decoded_host, expected_host);
            assert_eq!(decoded_port, 5353);
            assert_eq!(decoded_payload, expected_payload);
        }
    }

    #[tokio::test]
    async fn udp_frame_rejects_malformed_and_truncated_inputs() {
        let mut unknown_address = &[0x7f][..];
        let error = read_udp_packet(&mut unknown_address).await.unwrap_err();
        assert!(error.to_string().contains("bad atyp"), "{error:#}");

        let mut bad_crlf = &[0x03, 0x01, b'a', 0x00, 0x35, 0x00, 0x01, b'\n', b'\r', 0x5a][..];
        let error = read_udp_packet(&mut bad_crlf).await.unwrap_err();
        assert!(error.to_string().contains("bad crlf"), "{error:#}");

        let mut truncated_payload =
            &[0x03, 0x01, b'a', 0x00, 0x35, 0x00, 0x02, b'\r', b'\n', 0x5a][..];
        let error = read_udp_packet(&mut truncated_payload).await.unwrap_err();
        assert!(error.to_string().contains("payload"), "{error:#}");
    }

    #[tokio::test]
    async fn udp_association_writes_header_then_datagrams() {
        let (client, mut server) = tokio::io::duplex(4096);
        let client_task = tokio::spawn(async move {
            let mut stream = open_udp_association(AnyStream::new(client), "mock-pass").await?;
            write_udp_packet(&mut stream, "origin.example.test", 53, b"ping").await?;
            read_udp_packet(&mut stream).await
        });

        let mut header = [0u8; 68];
        server.read_exact(&mut header).await.unwrap();
        assert_eq!(
            &header[..56],
            hex::encode(Sha224::digest(b"mock-pass")).as_bytes()
        );
        assert_eq!(&header[56..58], b"\r\n");
        assert_eq!(header[58], UDP_ASSOCIATE);
        assert_eq!(header[59], 0x01);
        assert_eq!(&header[60..64], &[0, 0, 0, 0]);
        assert_eq!(&header[64..66], &0u16.to_be_bytes());
        assert_eq!(&header[66..], b"\r\n");

        let (host, port, payload) = read_udp_packet(&mut server).await.unwrap();
        assert_eq!(
            (host.as_str(), port, payload.as_slice()),
            ("origin.example.test", 53, b"ping".as_slice())
        );
        write_udp_packet(&mut server, "origin.example.test", 53, b"pong")
            .await
            .unwrap();

        let reply = client_task.await.unwrap().unwrap();
        assert_eq!(
            reply,
            ("origin.example.test".to_string(), 53, b"pong".to_vec())
        );
    }

    #[tokio::test]
    async fn udp_reader_is_cancel_safe_across_fragmented_select() {
        let (mut writer, reader_io) = tokio::io::duplex(4096);
        let mut reader = TrojanUdpReader::new(reader_io);

        // Build two frames: first fragmented byte-by-byte across select! cancellations,
        // second written in a single coalesced write.
        let mut frame1 = Vec::new();
        append_socks_addr(&mut frame1, "origin.example.test", 5353).unwrap();
        let payload1 = b"mock-fragmented-payload";
        frame1.extend_from_slice(&(payload1.len() as u16).to_be_bytes());
        frame1.extend_from_slice(b"\r\n");
        frame1.extend_from_slice(payload1);

        let mut frame2 = Vec::new();
        append_socks_addr(&mut frame2, "[2001:db8::1]", 53).unwrap();
        let payload2 = b"mock-second";
        frame2.extend_from_slice(&(payload2.len() as u16).to_be_bytes());
        frame2.extend_from_slice(b"\r\n");
        frame2.extend_from_slice(payload2);

        let (tick_tx, mut tick_rx) = tokio::sync::mpsc::channel::<()>(64);
        let producer = tokio::spawn(async move {
            // Drip frame1 in small fragments, sending a select! cancellation tick
            // after every fragment before finishing the frame.
            for chunk in frame1.chunks(3) {
                writer.write_all(chunk).await.unwrap();
                tick_tx.send(()).await.unwrap();
                tokio::task::yield_now().await;
            }
            writer.write_all(&frame2).await.unwrap();
            drop(writer);
        });

        let mut ticks = 0usize;
        let mut frames = Vec::new();
        loop {
            tokio::select! {
                biased;
                Some(()) = tick_rx.recv() => {
                    ticks += 1;
                }
                packet = reader.read_packet() => {
                    match packet.unwrap() {
                        Some(frame) => frames.push(frame),
                        None => break,
                    }
                }
            }
        }
        producer.await.unwrap();
        assert!(ticks > 0, "select! must interrupt read_packet mid-frame");
        assert_eq!(
            frames,
            vec![
                ("origin.example.test".to_string(), 5353, payload1.to_vec(),),
                ("2001:db8::1".to_string(), 53, payload2.to_vec()),
            ]
        );

        // Truncated EOF mid-frame returns an error.
        let mut truncated = TrojanUdpReader::new(&[0x03, 0x01, b'a', 0x00, 0x35, 0x00, 0x02][..]);
        let err = truncated.read_packet().await.unwrap_err();
        assert!(err.to_string().contains("truncated"), "{err:#}");
    }

    #[tokio::test]
    async fn dial_association_and_udp_write_flush_transport() {
        use std::pin::Pin;
        use std::sync::{Arc, Mutex};
        use std::task::{Context, Poll};
        use tokio::io::{AsyncWrite, ReadBuf};

        struct FlushCounter(Arc<Mutex<usize>>);

        impl AsyncRead for FlushCounter {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
        }

        impl AsyncWrite for FlushCounter {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                *self.0.lock().unwrap() += 1;
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let flushes = Arc::new(Mutex::new(0));
        let _ = dial_trojan_over(
            AnyStream::new(FlushCounter(Arc::clone(&flushes))),
            "mock-pass",
            "origin.example.test",
            443,
        )
        .await
        .unwrap();
        assert_eq!(*flushes.lock().unwrap(), 1);

        let mut udp = open_udp_association(
            AnyStream::new(FlushCounter(Arc::clone(&flushes))),
            "mock-pass",
        )
        .await
        .unwrap();
        assert_eq!(*flushes.lock().unwrap(), 2);

        write_udp_packet(&mut udp, "192.0.2.1", 53, b"mock")
            .await
            .unwrap();
        assert_eq!(*flushes.lock().unwrap(), 3);
    }

    #[tokio::test]
    async fn socks_addr_strips_ipv6_brackets_and_rejects_empty_host() {
        let mut encoded = Vec::new();
        append_socks_addr(&mut encoded, "[2001:db8::1]", 443).unwrap();
        assert_eq!(encoded[0], 0x04);
        assert_eq!(encoded.len(), 19);

        assert!(append_socks_addr(&mut Vec::new(), "", 443).is_err());
        assert!(append_socks_addr(&mut Vec::new(), "[]", 443).is_err());

        let empty_domain = [0x03, 0x00, 0x00, 0x35, 0x00, 0x00, b'\r', b'\n'];
        assert!(read_udp_packet(&mut &empty_domain[..]).await.is_err());
        let mut reader = TrojanUdpReader::new(&empty_domain[..]);
        assert!(reader.read_packet().await.is_err());
    }

    #[tokio::test]
    async fn encode_udp_packet_into_matches_wire_encoding_and_reuses_scratch() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut scratch = Vec::with_capacity(2048);
            let initial_ptr = scratch.as_ptr();
            let initial_cap = scratch.capacity();

            let mut write_scratch = Vec::with_capacity(2048);
            let write_ptr = write_scratch.as_ptr();
            let write_cap = write_scratch.capacity();

            let large_payload = vec![0x7e; 1400];
            let cases: &[(&str, u16, &[u8])] = &[
                ("192.0.2.1", 53, b"ipv4-query"),
                ("2001:db8::1", 443, b""),
                ("[2001:db8::2]", 8443, b"bracketed-ipv6"),
                ("dns.example.test", 5353, &large_payload),
            ];

            for &(host, port, payload) in cases {
                let mut expected = Vec::new();
                write_udp_packet(&mut expected, host, port, payload)
                    .await
                    .unwrap();

                encode_udp_packet_into(&mut scratch, host, port, payload).unwrap();
                assert_eq!(scratch, expected);
                assert_eq!(encode_udp_packet(host, port, payload).unwrap(), expected);

                let mut actual = Vec::new();
                write_udp_packet_into(&mut actual, &mut write_scratch, host, port, payload)
                    .await
                    .unwrap();
                assert_eq!(actual, expected);

                assert_eq!(scratch.as_ptr(), initial_ptr);
                assert_eq!(scratch.capacity(), initial_cap);
                assert_eq!(write_scratch.as_ptr(), write_ptr);
                assert_eq!(write_scratch.capacity(), write_cap);
            }

            assert!(encode_udp_packet_into(&mut scratch, "", 53, b"x").is_err());
            assert!(encode_udp_packet_into(&mut scratch, "[]", 53, b"x").is_err());
            assert!(encode_udp_packet_into(&mut scratch, &"a".repeat(256), 53, b"x").is_err());
            assert!(
                encode_udp_packet_into(&mut scratch, "203.0.113.1", 53, &vec![0u8; 65_536])
                    .is_err()
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn trojan_udp_reader_parses_coalesced_frames_in_one_read_and_max_payload() {
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use tokio::io::ReadBuf;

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
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.reads += 1;
                self.max_buf_len = self.max_buf_len.max(buf.remaining());
                Pin::new(&mut self.cursor).poll_read(cx, buf)
            }
        }

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut wire = Vec::new();
            let mut scratch = Vec::new();
            let cases = [
                ("192.0.2.1", 53u16, b"v4-body".to_vec()),
                ("2001:db8::1", 443u16, b"v6-body".to_vec()),
                ("echo.example.test", 5353u16, vec![0x42; 2048]),
            ];
            for (host, port, payload) in &cases {
                encode_udp_packet_into(&mut scratch, host, *port, payload).unwrap();
                wire.extend_from_slice(&scratch);
            }

            let mut reader = TrojanUdpReader::new(CountingReader::new(wire));
            for (host, port, payload) in &cases {
                assert_eq!(
                    reader.read_packet().await.unwrap(),
                    Some(((*host).to_string(), *port, payload.clone()))
                );
            }
            assert_eq!(
                reader.get_ref().reads,
                1,
                "coalesced Trojan UDP frames must parse in one underlying read"
            );
            assert!(reader.get_ref().max_buf_len <= TROJAN_UDP_READ_CHUNK_SIZE);
            assert!(reader.read_packet().await.unwrap().is_none());

            let max_payload = vec![0x5a; usize::from(u16::MAX)];
            let max_wire = encode_udp_packet("203.0.113.5", 53, &max_payload).unwrap();
            let mut max_reader = TrojanUdpReader::new(CountingReader::new(max_wire));
            assert_eq!(
                max_reader.read_packet().await.unwrap(),
                Some(("203.0.113.5".to_string(), 53, max_payload))
            );
            assert!(max_reader.get_ref().max_buf_len <= TROJAN_UDP_READ_CHUNK_SIZE);
            assert!(max_reader.read_packet().await.unwrap().is_none());
        })
        .await
        .unwrap();
    }
}
