//! RFC 9297 Capsule Protocol and RFC 9298 CONNECT-UDP payload framing.
//!
//! HTTP/2 carries CONNECT-UDP datagrams as DATAGRAM capsules on the request
//! and response byte streams. HTTP/3 prefixes QUIC DATAGRAM payloads with a
//! Quarter Stream ID and Context ID.

use anyhow::{Context, Result, bail};
use bytes::{Buf, Bytes, BytesMut};

pub const DATAGRAM_CAPSULE_TYPE: u64 = 0;
pub const DEFAULT_CONTEXT_ID: u64 = 0;
const MAX_UDP_PAYLOAD: usize = 65_535;
const MAX_CAPSULE_VALUE: usize = MAX_UDP_PAYLOAD + 8;
const MAX_BUFFERED_CAPSULE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capsule {
    pub capsule_type: u64,
    pub value: Bytes,
}

#[derive(Debug, Default)]
pub struct CapsuleDecoder {
    buffer: BytesMut,
    discard_remaining: u64,
}

impl CapsuleDecoder {
    pub fn push(&mut self, mut data: &[u8]) -> Result<()> {
        if self.discard_remaining != 0 {
            let discarded = usize::try_from(self.discard_remaining)
                .unwrap_or(usize::MAX)
                .min(data.len());
            self.discard_remaining -= discarded as u64;
            data = &data[discarded..];
        }
        if self.buffer.len().saturating_add(data.len()) > MAX_BUFFERED_CAPSULE_BYTES {
            bail!("too much buffered CONNECT-UDP capsule data");
        }
        self.buffer.extend_from_slice(data);
        Ok(())
    }

    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Option<Capsule>> {
        loop {
            if self.discard_remaining != 0 {
                return Ok(None);
            }
            let Some((capsule_type, type_len)) = decode_quic_varint(&self.buffer)? else {
                return Ok(None);
            };
            let Some((value_len, length_len)) = decode_quic_varint(&self.buffer[type_len..])?
            else {
                return Ok(None);
            };
            let header_len = type_len + length_len;
            if capsule_type == DATAGRAM_CAPSULE_TYPE && value_len > MAX_CAPSULE_VALUE as u64 {
                bail!("CONNECT-UDP capsule value is too large: {value_len} bytes");
            }
            if capsule_type != DATAGRAM_CAPSULE_TYPE && value_len > MAX_CAPSULE_VALUE as u64 {
                self.buffer.advance(header_len);
                let discarded = usize::try_from(value_len)
                    .unwrap_or(usize::MAX)
                    .min(self.buffer.len());
                self.buffer.advance(discarded);
                self.discard_remaining = value_len - discarded as u64;
                if self.discard_remaining == 0 {
                    continue;
                }
                return Ok(None);
            }
            let value_len =
                usize::try_from(value_len).context("capsule length does not fit usize")?;
            let total_len = header_len
                .checked_add(value_len)
                .context("capsule length overflow")?;
            if self.buffer.len() < total_len {
                return Ok(None);
            }
            self.buffer.advance(header_len);
            return Ok(Some(Capsule {
                capsule_type,
                value: self.buffer.split_to(value_len).freeze(),
            }));
        }
    }
}

pub fn default_connect_udp_path(host: &str, port: u16) -> String {
    format!(
        "/.well-known/masque/udp/{}/{port}/",
        encode_uri_path_segment(host)
    )
}

fn encode_uri_path_segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

pub fn encode_datagram_capsule(payload: &[u8]) -> Result<Bytes> {
    encode_datagram_capsule_with_context(DEFAULT_CONTEXT_ID, payload)
}

fn encode_datagram_capsule_with_context(context_id: u64, payload: &[u8]) -> Result<Bytes> {
    if payload.len() > MAX_UDP_PAYLOAD {
        bail!("CONNECT-UDP payload is too large: {} bytes", payload.len());
    }
    let context_len = quic_varint_len(context_id)?;
    let value_len = context_len
        .checked_add(payload.len())
        .context("CONNECT-UDP capsule length overflow")?;
    let mut encoded = Vec::with_capacity(value_len + 16);
    encode_quic_varint(DATAGRAM_CAPSULE_TYPE, &mut encoded)?;
    encode_quic_varint(value_len as u64, &mut encoded)?;
    encode_quic_varint(context_id, &mut encoded)?;
    encoded.extend_from_slice(payload);
    Ok(Bytes::from(encoded))
}

/// Decode one RFC 9298 DATAGRAM capsule value.
///
/// Unknown context IDs are returned to the caller, which can ignore contexts
/// it did not register without treating extension traffic as a protocol error.
pub fn decode_datagram_value(value: &[u8]) -> Result<(u64, &[u8])> {
    let Some((context_id, context_len)) = decode_quic_varint(value)? else {
        bail!("truncated CONNECT-UDP context ID");
    };
    Ok((context_id, &value[context_len..]))
}

/// Encode one RFC 9297 HTTP Datagram payload for an HTTP/3 request stream.
pub fn encode_http_datagram(
    quarter_stream_id: u64,
    context_id: u64,
    payload: &[u8],
) -> Result<Bytes> {
    if payload.len() > MAX_UDP_PAYLOAD {
        bail!("CONNECT-UDP payload is too large: {} bytes", payload.len());
    }
    let mut encoded = Vec::with_capacity(payload.len() + 16);
    encode_quic_varint(quarter_stream_id, &mut encoded)?;
    encode_quic_varint(context_id, &mut encoded)?;
    encoded.extend_from_slice(payload);
    Ok(Bytes::from(encoded))
}

/// Decode one RFC 9297 HTTP Datagram payload.
pub fn decode_http_datagram(input: &[u8]) -> Result<(u64, u64, &[u8])> {
    let Some((quarter_stream_id, stream_id_len)) = decode_quic_varint(input)? else {
        bail!("truncated HTTP Datagram Quarter Stream ID");
    };
    let Some((context_id, context_id_len)) = decode_quic_varint(&input[stream_id_len..])? else {
        bail!("truncated HTTP Datagram Context ID");
    };
    Ok((
        quarter_stream_id,
        context_id,
        &input[stream_id_len + context_id_len..],
    ))
}

fn encode_quic_varint(value: u64, output: &mut Vec<u8>) -> Result<()> {
    match value {
        0..=63 => output.push(value as u8),
        64..=16_383 => output.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes()),
        16_384..=1_073_741_823 => {
            output.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
        }
        1_073_741_824..=4_611_686_018_427_387_903 => {
            output.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
        }
        _ => bail!("QUIC variable integer is too large: {value}"),
    }
    Ok(())
}

fn decode_quic_varint(input: &[u8]) -> Result<Option<(u64, usize)>> {
    let Some(first) = input.first().copied() else {
        return Ok(None);
    };
    let length = 1usize << (first >> 6);
    if input.len() < length {
        return Ok(None);
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &input[1..length] {
        value = (value << 8) | u64::from(*byte);
    }
    Ok(Some((value, length)))
}

fn quic_varint_len(value: u64) -> Result<usize> {
    match value {
        0..=63 => Ok(1),
        64..=16_383 => Ok(2),
        16_384..=1_073_741_823 => Ok(4),
        1_073_741_824..=4_611_686_018_427_387_903 => Ok(8),
        _ => bail!("QUIC variable integer is too large: {value}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoder_handles_fragmented_and_coalesced_capsules() {
        let first = encode_datagram_capsule(b"first").unwrap();
        let second = encode_datagram_capsule(b"second").unwrap();
        let mut decoder = CapsuleDecoder::default();
        decoder.push(&first[..1]).unwrap();
        assert!(decoder.next().unwrap().is_none());
        decoder.push(&first[1..]).unwrap();
        decoder.push(&second).unwrap();
        let first = decoder.next().unwrap().unwrap();
        assert_eq!(first.capsule_type, DATAGRAM_CAPSULE_TYPE);
        assert_eq!(
            decode_datagram_value(&first.value).unwrap(),
            (0, b"first".as_slice())
        );
        let second = decoder.next().unwrap().unwrap();
        assert_eq!(
            decode_datagram_value(&second.value).unwrap(),
            (0, b"second".as_slice())
        );
        assert!(decoder.next().unwrap().is_none());
    }

    #[test]
    fn decoder_preserves_unknown_capsules_and_contexts() {
        let mut extension = Vec::new();
        encode_quic_varint(0x2a, &mut extension).unwrap();
        encode_quic_varint(3, &mut extension).unwrap();
        extension.extend_from_slice(b"ext");
        let datagram = encode_datagram_capsule_with_context(63, b"payload").unwrap();
        extension.extend_from_slice(&datagram);
        let mut decoder = CapsuleDecoder::default();
        decoder.push(&extension).unwrap();
        assert_eq!(
            decoder.next().unwrap().unwrap(),
            Capsule {
                capsule_type: 0x2a,
                value: Bytes::from_static(b"ext")
            }
        );
        let datagram = decoder.next().unwrap().unwrap();
        assert_eq!(
            decode_datagram_value(&datagram.value).unwrap(),
            (63, b"payload".as_slice())
        );
    }

    #[test]
    fn decoder_rejects_oversized_declared_values_before_buffering_them() {
        let mut header = Vec::new();
        encode_quic_varint(DATAGRAM_CAPSULE_TYPE, &mut header).unwrap();
        encode_quic_varint((MAX_CAPSULE_VALUE + 1) as u64, &mut header).unwrap();
        let mut decoder = CapsuleDecoder::default();
        decoder.push(&header).unwrap();
        assert!(
            decoder
                .next()
                .unwrap_err()
                .to_string()
                .contains("too large")
        );
    }

    #[test]
    fn decoder_streams_past_oversized_unknown_capsules() {
        let unknown_len = (MAX_CAPSULE_VALUE + 100) as u64;
        let mut header = Vec::new();
        encode_quic_varint(0x2a, &mut header).unwrap();
        encode_quic_varint(unknown_len, &mut header).unwrap();
        let trailing = encode_datagram_capsule(b"after-extension").unwrap();
        let mut decoder = CapsuleDecoder::default();
        decoder.push(&header).unwrap();
        assert!(decoder.next().unwrap().is_none());
        decoder.push(&vec![0_u8; MAX_CAPSULE_VALUE / 2]).unwrap();
        assert!(decoder.next().unwrap().is_none());
        let remaining = unknown_len as usize - MAX_CAPSULE_VALUE / 2;
        let mut tail = vec![0_u8; remaining];
        tail.extend_from_slice(&trailing);
        decoder.push(&tail).unwrap();
        let capsule = decoder.next().unwrap().unwrap();
        assert_eq!(
            decode_datagram_value(&capsule.value).unwrap(),
            (0, b"after-extension".as_slice())
        );
    }

    #[test]
    fn decoder_delivers_trailing_capsule_immediately_after_buffered_oversized_unknown() {
        let unknown_len = (MAX_CAPSULE_VALUE + 100) as u64;
        let mut combined = Vec::new();
        encode_quic_varint(0x2a, &mut combined).unwrap();
        encode_quic_varint(unknown_len, &mut combined).unwrap();
        combined.resize(combined.len() + unknown_len as usize, 0);
        let trailing = encode_datagram_capsule(b"buffered-after-oversized").unwrap();
        combined.extend_from_slice(&trailing);

        let mut decoder = CapsuleDecoder::default();
        decoder.push(&combined).unwrap();
        let capsule = decoder
            .next()
            .unwrap()
            .expect("trailing capsule stalled after oversized unknown capsule");
        assert_eq!(capsule.capsule_type, DATAGRAM_CAPSULE_TYPE);
        assert_eq!(
            decode_datagram_value(&capsule.value).unwrap(),
            (0, b"buffered-after-oversized".as_slice())
        );
        assert!(decoder.next().unwrap().is_none());
    }

    #[test]
    fn default_path_percent_encodes_ipv6_and_delimiters() {
        assert_eq!(
            default_connect_udp_path("2001:db8::2", 53),
            "/.well-known/masque/udp/2001%3Adb8%3A%3A2/53/"
        );
        assert_eq!(
            default_connect_udp_path("target/name.example.test", 443),
            "/.well-known/masque/udp/target%2Fname.example.test/443/"
        );
    }

    #[test]
    fn quic_varint_round_trips_all_widths_and_limits() {
        for value in [
            0,
            63,
            64,
            16_383,
            16_384,
            1_073_741_823,
            1_073_741_824,
            4_611_686_018_427_387_903,
        ] {
            let mut encoded = Vec::new();
            encode_quic_varint(value, &mut encoded).unwrap();
            assert_eq!(
                decode_quic_varint(&encoded).unwrap(),
                Some((value, encoded.len()))
            );
        }
        assert!(encode_quic_varint(1 << 62, &mut Vec::new()).is_err());
    }

    #[test]
    fn http_datagram_round_trips_stream_context_and_payload() {
        let encoded = encode_http_datagram(64, 0, b"dns-query").unwrap();
        assert_eq!(
            decode_http_datagram(&encoded).unwrap(),
            (64, 0, b"dns-query".as_slice())
        );
        assert!(decode_http_datagram(&[]).is_err());
        assert!(decode_http_datagram(&[0]).is_err());
    }
}
