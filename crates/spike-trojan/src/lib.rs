//! Trojan request and UDP association framing.
//!
//! ```text
//! hex(SHA224(password)) CRLF
//! CMD(1) ATYP DST.ADDR DST.PORT CRLF
//! [payload...]
//! ```

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha224};
use spike_transport::AnyStream;
use tokio::io::AsyncWriteExt;

const CONNECT: u8 = 0x01;
const UDP_ASSOCIATE: u8 = 0x03;

/// Write a Trojan CONNECT header over an already-wrapped stream.
pub async fn dial_trojan_over(
    mut stream: AnyStream,
    password: &str,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    let header = request_header(password, CONNECT, target_host, target_port)?;
    stream.write_all(&header).await?;
    Ok(stream)
}

/// Write a Trojan UDP ASSOCIATE header over an already-connected stream.
///
/// TLS and optional WebSocket wrapping are deliberately owned by core. The
/// wildcard destination is the protocol's existing association form.
pub async fn open_udp_association(mut stream: AnyStream, password: &str) -> Result<AnyStream> {
    let header = request_header(password, UDP_ASSOCIATE, "0.0.0.0", 0)?;
    stream.write_all(&header).await?;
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

/// Write one Trojan UDP frame.
pub async fn write_udp_packet(
    stream: &mut (impl AsyncWriteExt + Unpin),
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
    let mut pkt = Vec::with_capacity(64 + payload.len());
    append_socks_addr(&mut pkt, host, port)?;
    pkt.extend_from_slice(&payload_len.to_be_bytes());
    pkt.extend_from_slice(b"\r\n");
    pkt.extend_from_slice(payload);
    stream.write_all(&pkt).await?;
    Ok(())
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
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else {
        let hb = host.as_bytes();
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
}
