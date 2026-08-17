//! Extract TLS SNI from a QUIC Initial ClientHello.

use crate::runtime::http_inspect::peek::parse_client_hello_sni;
use rustls::quic::Keys;
use rustls::{CipherSuite, Side, SupportedCipherSuite};

const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;
const MAX_PACKET: usize = 65_535;
const MAX_CRYPTO: usize = 16 * 1024;
const CRYPTO_FRAME: u8 = 0x06;
const PADDING_FRAME: u8 = 0x00;
const PING_FRAME: u8 = 0x01;
const ACK_FRAME: u8 = 0x02;
const ACK_ECN_FRAME: u8 = 0x03;
const CONNECTION_CLOSE_QUIC: u8 = 0x1c;
const CONNECTION_CLOSE_APP: u8 = 0x1d;
const CRYPTO_FRAME_END: u8 = 0x06;

/// Decrypt a QUIC Initial and return the ClientHello SNI, if present.
pub(crate) fn quic_initial_sni(datagram: &[u8]) -> Option<String> {
    if datagram.is_empty() || datagram.len() > MAX_PACKET {
        return None;
    }
    let mut packet = datagram.to_vec();
    let (version, dcid, pn_offset) = parse_long_header(&packet)?;
    let rustls_version = match version {
        QUIC_V1 => rustls::quic::Version::V1,
        QUIC_V2 => rustls::quic::Version::V2,
        _ => return None,
    };
    let keys = initial_keys(rustls_version, &dcid)?;
    let sample_len = keys.remote.header.sample_len();
    let sample = packet.get(pn_offset + 4..pn_offset + 4 + sample_len)?;
    let sample = sample.to_vec();
    let mut first = *packet.first()?;
    let pn_field = packet.get(pn_offset..pn_offset + 4)?;
    let mut pn_field = pn_field.to_vec();
    keys.remote
        .header
        .decrypt_in_place(&sample, &mut first, &mut pn_field)
        .ok()?;
    packet[0] = first;
    packet[pn_offset..pn_offset + 4].copy_from_slice(&pn_field);
    let pn_len = usize::from((first & 0x03) + 1);
    let packet_number = packet_number(&pn_field[..pn_len])?;
    let header_end = pn_offset + pn_len;
    let (header, payload) = packet.split_at_mut(header_end);
    let plain = keys
        .remote
        .packet
        .decrypt_in_place(packet_number, header, payload)
        .ok()?;
    let handshake = collect_crypto_stream(plain)?;
    handshake_sni(&handshake)
}

fn initial_keys(version: rustls::quic::Version, dcid: &[u8]) -> Option<Keys> {
    for suite in rustls::crypto::ring::ALL_CIPHER_SUITES {
        if suite.suite() != CipherSuite::TLS13_AES_128_GCM_SHA256 {
            continue;
        }
        let SupportedCipherSuite::Tls13(tls13) = suite else {
            continue;
        };
        let quic = tls13.quic?;
        return Some(Keys::initial(version, tls13, quic, dcid, Side::Server));
    }
    None
}

fn parse_long_header(packet: &[u8]) -> Option<(u32, Vec<u8>, usize)> {
    if packet.len() < 6 || packet[0] & 0x80 == 0 {
        return None;
    }
    let version = u32::from_be_bytes(packet[1..5].try_into().ok()?);
    if version != QUIC_V1 && version != QUIC_V2 {
        return None;
    }
    let mut offset = 5;
    let dcid_len = usize::from(*packet.get(offset)?);
    offset += 1;
    let dcid = packet.get(offset..offset + dcid_len)?.to_vec();
    offset += dcid_len;
    let scid_len = usize::from(*packet.get(offset)?);
    offset += 1 + scid_len;
    if offset > packet.len() {
        return None;
    }
    let token_len = read_varint(packet, &mut offset)?;
    offset = offset.checked_add(usize::try_from(token_len).ok()?)?;
    let _payload_len = read_varint(packet, &mut offset)?;
    Some((version, dcid, offset))
}

fn packet_number(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 4 {
        return None;
    }
    let mut value = 0u64;
    for byte in bytes {
        value = (value << 8) | u64::from(*byte);
    }
    Some(value)
}

fn read_varint(data: &[u8], offset: &mut usize) -> Option<u64> {
    let first = *data.get(*offset)?;
    let len = 1usize << (first >> 6);
    if data.len().saturating_sub(*offset) < len {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &data[*offset + 1..*offset + len] {
        value = (value << 8) | u64::from(*byte);
    }
    *offset += len;
    Some(value)
}

fn collect_crypto_stream(payload: &[u8]) -> Option<Vec<u8>> {
    let mut offset = 0;
    let mut crypto = Vec::new();
    while offset < payload.len() {
        let frame = *payload.get(offset)?;
        offset += 1;
        match frame {
            PADDING_FRAME => {}
            PING_FRAME => {}
            ACK_FRAME | ACK_ECN_FRAME => skip_ack(payload, &mut offset, frame == ACK_ECN_FRAME)?,
            CRYPTO_FRAME => {
                let crypto_offset = usize::try_from(read_varint(payload, &mut offset)?).ok()?;
                let crypto_len = usize::try_from(read_varint(payload, &mut offset)?).ok()?;
                let data = payload.get(offset..offset + crypto_len)?;
                offset += crypto_len;
                if crypto_offset > crypto.len() || crypto.len() + data.len() > MAX_CRYPTO {
                    return None;
                }
                if crypto_offset == crypto.len() {
                    crypto.extend_from_slice(data);
                } else {
                    let end = crypto_offset + data.len();
                    if end > crypto.len() {
                        return None;
                    }
                    crypto[crypto_offset..end].copy_from_slice(data);
                }
            }
            CONNECTION_CLOSE_QUIC | CONNECTION_CLOSE_APP => return None,
            other if other > CRYPTO_FRAME_END && other < CONNECTION_CLOSE_QUIC => return None,
            _ => return None,
        }
    }
    (!crypto.is_empty()).then_some(crypto)
}

fn skip_ack(payload: &[u8], offset: &mut usize, ecn: bool) -> Option<()> {
    let _largest = read_varint(payload, offset)?;
    let _delay = read_varint(payload, offset)?;
    let range_count = usize::try_from(read_varint(payload, offset)?).ok()?;
    let _first_range = read_varint(payload, offset)?;
    for _ in 0..range_count {
        let _gap = read_varint(payload, offset)?;
        let _range = read_varint(payload, offset)?;
    }
    if ecn {
        let _ect0 = read_varint(payload, offset)?;
        let _ect1 = read_varint(payload, offset)?;
        let _ce = read_varint(payload, offset)?;
    }
    Some(())
}

fn handshake_sni(handshake: &[u8]) -> Option<String> {
    if handshake.len() > u16::MAX as usize {
        return None;
    }
    let mut record = Vec::with_capacity(5 + handshake.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(handshake);
    parse_client_hello_sni(&record)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::RootCertStore;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::UdpSocket;

    #[test]
    fn garbage_is_not_a_client_hello() {
        assert!(quic_initial_sni(&[0xc0, 0, 0, 0, 1, 0]).is_none());
        assert!(quic_initial_sni(&[]).is_none());
    }

    #[tokio::test]
    async fn extracts_sni_from_quinn_client_initial() {
        crate::runtime::ensure_rustls_provider();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dest = socket.local_addr().unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let mut tls = rustls::ClientConfig::builder()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
        )));
        let _connecting = endpoint.connect(dest, "blocked.example.test").unwrap();
        let mut buf = vec![0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut buf))
            .await
            .expect("client Initial not received")
            .unwrap();
        assert_eq!(
            quic_initial_sni(&buf[..n]).as_deref(),
            Some("blocked.example.test")
        );
    }
}
