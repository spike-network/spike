//! Extract TLS SNI from the ClientHello carried by QUIC Initial packets.
//!
//! A ClientHello larger than one datagram, such as one with a post-quantum key
//! share, spans several Initial packets, and clients may reorder CRYPTO frames
//! within a packet. Frames are therefore placed by their stream offset.

use crate::runtime::http_inspect::peek::parse_client_hello_sni;
use rustls::quic::{Keys, Version};
use rustls::{CipherSuite, Side, SupportedCipherSuite};
use std::ops::Range;

const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;
const QUIC_DRAFTS: std::ops::RangeInclusive<u32> = 0xff00_001d..=0xff00_0020;
const MAX_PACKET: usize = 65_535;
const MAX_CRYPTO: usize = 16 * 1024;
const MAX_DATAGRAMS: usize = 8;
const MAX_RANGES: usize = 64;
const CLIENT_HELLO: u8 = 0x01;
const PADDING_FRAME: u8 = 0x00;
const PING_FRAME: u8 = 0x01;
const ACK_FRAME: u8 = 0x02;
const ACK_ECN_FRAME: u8 = 0x03;
const CRYPTO_FRAME: u8 = 0x06;

/// What the Initial packets seen so far say about the ClientHello SNI.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum QuicHello {
    Sni(String),
    /// The ClientHello continues in a later Initial packet.
    Incomplete,
    /// Not a decryptable Initial, or a ClientHello without SNI.
    Unavailable,
}

/// Reassembles the ClientHello from the Initial packets of one QUIC
/// connection attempt, with bounded datagrams, ranges and bytes.
#[derive(Default)]
pub(crate) struct QuicHelloAssembler {
    connection: Option<(u32, Vec<u8>, Keys)>,
    crypto: Vec<u8>,
    ranges: Vec<Range<usize>>,
    datagrams: usize,
    failed: bool,
}

impl QuicHelloAssembler {
    pub(crate) fn push(&mut self, datagram: &[u8]) -> QuicHello {
        self.datagrams += 1;
        if self.failed
            || self.datagrams > MAX_DATAGRAMS
            || datagram.is_empty()
            || datagram.len() > MAX_PACKET
            || !self.read_datagram(datagram)
        {
            self.failed = true;
            return QuicHello::Unavailable;
        }
        let hello = self.status();
        self.failed = hello == QuicHello::Unavailable;
        hello
    }

    /// Reads the Initial packets coalesced into one datagram and skips the
    /// other long header packets beside them.
    fn read_datagram(&mut self, datagram: &[u8]) -> bool {
        let mut offset = 0;
        let mut initial = false;
        while offset < datagram.len() {
            let Some(header) = parse_long_header(&datagram[offset..]) else {
                break;
            };
            let packet = &datagram[offset..offset + header.end];
            offset += header.end;
            if !header.initial {
                continue;
            }
            initial = true;
            if !self.read_initial(packet, &header) {
                return false;
            }
        }
        initial || self.connection.is_some()
    }

    fn read_initial(&mut self, packet: &[u8], header: &LongHeader) -> bool {
        let dcid = &packet[header.dcid.clone()];
        let same = self
            .connection
            .as_ref()
            .is_some_and(|(version, known, _)| *version == header.version && known == dcid);
        if !same {
            // A new connection ID or version restarts the handshake.
            let Some(keys) = initial_keys(header.version, dcid) else {
                return false;
            };
            self.connection = Some((header.version, dcid.to_vec(), keys));
            self.crypto.clear();
            self.ranges.clear();
        }
        let Some((_, _, keys)) = &self.connection else {
            return false;
        };
        let Some(plain) = decrypt_initial(packet, header.pn_offset, keys) else {
            return false;
        };
        self.read_frames(&plain).is_some()
    }

    fn read_frames(&mut self, payload: &[u8]) -> Option<()> {
        let mut offset = 0;
        while offset < payload.len() {
            let frame = payload[offset];
            offset += 1;
            match frame {
                PADDING_FRAME | PING_FRAME => {}
                ACK_FRAME | ACK_ECN_FRAME => {
                    skip_ack(payload, &mut offset, frame == ACK_ECN_FRAME)?
                }
                CRYPTO_FRAME => {
                    let start = usize::try_from(read_varint(payload, &mut offset)?).ok()?;
                    let len = usize::try_from(read_varint(payload, &mut offset)?).ok()?;
                    let data = payload.get(offset..offset.checked_add(len)?)?;
                    offset += len;
                    self.insert(start, data)?;
                }
                _ => return None,
            }
        }
        Some(())
    }

    fn insert(&mut self, start: usize, data: &[u8]) -> Option<()> {
        let end = start.checked_add(data.len())?;
        if end > MAX_CRYPTO {
            return None;
        }
        if data.is_empty() {
            return Some(());
        }
        if self.crypto.len() < end {
            self.crypto.resize(end, 0);
        }
        self.crypto[start..end].copy_from_slice(data);
        self.ranges.push(start..end);
        self.ranges.sort_unstable_by_key(|range| range.start);
        let mut merged: Vec<Range<usize>> = Vec::with_capacity(self.ranges.len());
        for range in self.ranges.drain(..) {
            match merged.last_mut() {
                Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
                _ => merged.push(range),
            }
        }
        self.ranges = merged;
        (self.ranges.len() <= MAX_RANGES).then_some(())
    }

    fn status(&self) -> QuicHello {
        let contiguous = self
            .ranges
            .first()
            .filter(|range| range.start == 0)
            .map_or(0, |range| range.end);
        if contiguous < 4 {
            return QuicHello::Incomplete;
        }
        if self.crypto[0] != CLIENT_HELLO {
            return QuicHello::Unavailable;
        }
        let len = u32::from_be_bytes([0, self.crypto[1], self.crypto[2], self.crypto[3]]);
        let total = 4 + len as usize;
        if total > MAX_CRYPTO {
            return QuicHello::Unavailable;
        }
        if contiguous < total {
            return QuicHello::Incomplete;
        }
        handshake_sni(&self.crypto[..total]).map_or(QuicHello::Unavailable, QuicHello::Sni)
    }
}

fn rustls_version(version: u32) -> Option<Version> {
    match version {
        QUIC_V1 => Some(Version::V1),
        QUIC_V2 => Some(Version::V2),
        version if QUIC_DRAFTS.contains(&version) => Some(Version::V1Draft),
        _ => None,
    }
}

fn initial_keys(version: u32, dcid: &[u8]) -> Option<Keys> {
    let version = rustls_version(version)?;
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

struct LongHeader {
    version: u32,
    initial: bool,
    dcid: Range<usize>,
    pn_offset: usize,
    end: usize,
}

/// Parses a long header packet of a known version, which carries a length.
fn parse_long_header(packet: &[u8]) -> Option<LongHeader> {
    if packet.len() < 7 || packet[0] & 0xc0 != 0xc0 {
        return None;
    }
    let version = u32::from_be_bytes(packet[1..5].try_into().ok()?);
    let v2 = version == QUIC_V2;
    rustls_version(version)?;
    // Initial, 0-RTT, Handshake and Retry rotate by one in version 2.
    let kind = ((packet[0] >> 4) & 0x03).wrapping_sub(u8::from(v2)) & 0x03;
    if kind == 3 {
        // A Retry packet has no length and ends the datagram.
        return None;
    }
    let mut offset = 5;
    let dcid_len = usize::from(*packet.get(offset)?);
    offset += 1;
    let dcid = offset..offset + dcid_len;
    offset += dcid_len;
    let scid_len = usize::from(*packet.get(offset)?);
    offset += 1 + scid_len;
    if offset > packet.len() {
        return None;
    }
    if kind == 0 {
        let token_len = read_varint(packet, &mut offset)?;
        offset = offset.checked_add(usize::try_from(token_len).ok()?)?;
    }
    let len = usize::try_from(read_varint(packet, &mut offset)?).ok()?;
    let end = offset.checked_add(len)?;
    if end > packet.len() {
        return None;
    }
    Some(LongHeader {
        version,
        initial: kind == 0,
        dcid,
        pn_offset: offset,
        end,
    })
}

fn decrypt_initial(packet: &[u8], pn_offset: usize, keys: &Keys) -> Option<Vec<u8>> {
    let mut packet = packet.to_vec();
    let sample_len = keys.remote.header.sample_len();
    let sample = packet
        .get(pn_offset + 4..pn_offset + 4 + sample_len)?
        .to_vec();
    let mut first = packet[0];
    let mut pn_field = packet.get(pn_offset..pn_offset + 4)?.to_vec();
    keys.remote
        .header
        .decrypt_in_place(&sample, &mut first, &mut pn_field)
        .ok()?;
    packet[0] = first;
    packet[pn_offset..pn_offset + 4].copy_from_slice(&pn_field);
    let pn_len = usize::from((first & 0x03) + 1);
    let packet_number = packet_number(&pn_field[..pn_len])?;
    let (header, payload) = packet.split_at_mut(pn_offset + pn_len);
    let plain = keys
        .remote
        .packet
        .decrypt_in_place(packet_number, header, payload)
        .ok()?;
    Some(plain.to_vec())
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
pub(crate) mod test_packets {
    //! Client Initial packets protected the way a QUIC client sends them.

    use super::*;
    use rustls::RootCertStore;
    use std::sync::Arc;

    const DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

    /// A TLS 1.3 ClientHello handshake message; `alpn` pads it past one packet.
    pub(crate) fn client_hello(alpn: usize) -> Vec<u8> {
        crate::runtime::ensure_rustls_provider();
        let mut tls = rustls::ClientConfig::builder()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        tls.alpn_protocols = (0..alpn)
            .map(|index| vec![b'a' + index as u8; 200])
            .collect();
        let mut connection =
            rustls::ClientConnection::new(Arc::new(tls), "split.example.test".try_into().unwrap())
                .unwrap();
        let mut record = Vec::new();
        connection.write_tls(&mut record).unwrap();
        assert_eq!(record[0], 0x16);
        record.split_off(5)
    }

    pub(crate) fn crypto_frame(offset: usize, data: &[u8]) -> Vec<u8> {
        let mut frame = vec![CRYPTO_FRAME];
        frame.extend_from_slice(&(0x8000_0000 | offset as u32).to_be_bytes());
        frame.extend_from_slice(&(0x8000_0000 | data.len() as u32).to_be_bytes());
        frame.extend_from_slice(data);
        frame
    }

    /// Protects `frames` as a client Initial the way a QUIC client sends it.
    pub(crate) fn client_initial(version: u32, packet_number: u16, frames: &[u8]) -> Vec<u8> {
        let rustls_version = rustls_version(version).unwrap();
        let keys = rustls::crypto::ring::ALL_CIPHER_SUITES
            .iter()
            .find_map(|suite| match suite {
                SupportedCipherSuite::Tls13(tls13)
                    if suite.suite() == CipherSuite::TLS13_AES_128_GCM_SHA256 =>
                {
                    Some(Keys::initial(
                        rustls_version,
                        tls13,
                        tls13.quic.unwrap(),
                        &DCID,
                        Side::Client,
                    ))
                }
                _ => None,
            })
            .unwrap();
        let kind = u8::from(version == QUIC_V2);
        let mut packet = vec![0xc0 | (kind << 4) | 0x01];
        packet.extend_from_slice(&version.to_be_bytes());
        packet.push(DCID.len() as u8);
        packet.extend_from_slice(&DCID);
        packet.extend_from_slice(&[0, 0]);
        let len = 2 + frames.len() + 16;
        packet.extend_from_slice(&(0x4000 | len as u16).to_be_bytes());
        let pn_offset = packet.len();
        packet.extend_from_slice(&packet_number.to_be_bytes());
        let mut payload = frames.to_vec();
        let tag = keys
            .local
            .packet
            .encrypt_in_place(u64::from(packet_number), &packet, &mut payload)
            .unwrap();
        packet.extend_from_slice(&payload);
        packet.extend_from_slice(tag.as_ref());
        let sample = packet[pn_offset + 4..pn_offset + 20].to_vec();
        let (header, pn) = packet.split_at_mut(pn_offset);
        keys.local
            .header
            .encrypt_in_place(&sample, &mut header[0], &mut pn[..2])
            .unwrap();
        packet
    }

    /// Splits a large ClientHello over two Initial packets.
    pub(crate) fn split_initials(version: u32) -> (Vec<u8>, Vec<u8>) {
        let hello = client_hello(12);
        assert!(hello.len() > 2000, "{}", hello.len());
        let middle = hello.len() / 2;
        (
            client_initial(version, 0, &crypto_frame(0, &hello[..middle])),
            client_initial(version, 1, &crypto_frame(middle, &hello[middle..])),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::test_packets::*;
    use super::*;

    /// Decrypt a QUIC Initial datagram and return the ClientHello SNI, if the
    /// datagram holds the whole ClientHello.
    fn quic_initial_sni(datagram: &[u8]) -> Option<String> {
        match QuicHelloAssembler::default().push(datagram) {
            QuicHello::Sni(sni) => Some(sni),
            QuicHello::Incomplete | QuicHello::Unavailable => None,
        }
    }
    use rustls::RootCertStore;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::UdpSocket;

    #[test]
    fn garbage_is_not_a_client_hello() {
        assert!(quic_initial_sni(&[0xc0, 0, 0, 0, 1, 0]).is_none());
        assert!(quic_initial_sni(&[]).is_none());
    }

    #[test]
    fn reorders_crypto_frames_within_one_packet() {
        let hello = client_hello(1);
        let third = hello.len() / 3;
        let mut frames = vec![PING_FRAME];
        frames.extend(crypto_frame(2 * third, &hello[2 * third..]));
        frames.extend([PADDING_FRAME; 3]);
        frames.extend(crypto_frame(0, &hello[..third]));
        frames.push(PING_FRAME);
        frames.extend(crypto_frame(third, &hello[third..2 * third]));
        assert_eq!(
            quic_initial_sni(&client_initial(QUIC_V1, 0, &frames)).as_deref(),
            Some("split.example.test")
        );
    }

    #[test]
    fn reassembles_a_client_hello_across_initial_packets() {
        for version in [QUIC_V1, QUIC_V2, 0xff00_001d] {
            let (first, second) = split_initials(version);
            assert!(quic_initial_sni(&first).is_none());
            let mut hello = QuicHelloAssembler::default();
            assert_eq!(hello.push(&first), QuicHello::Incomplete);
            assert_eq!(
                hello.push(&second),
                QuicHello::Sni("split.example.test".into()),
                "{version:#x}"
            );

            let mut reversed = QuicHelloAssembler::default();
            assert_eq!(reversed.push(&second), QuicHello::Incomplete);
            assert_eq!(
                reversed.push(&first),
                QuicHello::Sni("split.example.test".into())
            );

            let coalesced = [first, second].concat();
            assert_eq!(
                quic_initial_sni(&coalesced).as_deref(),
                Some("split.example.test")
            );
        }
    }

    #[test]
    fn reassembly_is_bounded() {
        let (first, _) = split_initials(QUIC_V1);
        let mut hello = QuicHelloAssembler::default();
        for _ in 0..MAX_DATAGRAMS {
            assert_eq!(hello.push(&first), QuicHello::Incomplete);
        }
        assert_eq!(hello.push(&first), QuicHello::Unavailable);

        let far = client_initial(QUIC_V1, 0, &crypto_frame(MAX_CRYPTO, b"x"));
        assert_eq!(
            QuicHelloAssembler::default().push(&far),
            QuicHello::Unavailable
        );
        let mut hello = QuicHelloAssembler::default();
        assert_eq!(hello.push(&[0x40, 1, 2, 3]), QuicHello::Unavailable);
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
