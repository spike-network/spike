//! Bounded removal of HTTP content codings from fully buffered bodies.

use std::io::Read;

/// Decodes `body` through the comma-separated `codings`, last applied first.
///
/// Returns `None` when a coding is unsupported, the payload is invalid, or the
/// decoded body would exceed `limit`; callers then forward the original bytes.
pub(crate) fn decode(codings: &str, body: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut decoded = body.to_vec();
    for coding in codings.rsplit(',').map(str::trim) {
        decoded = match coding.to_ascii_lowercase().as_str() {
            "" | "identity" => continue,
            "gzip" | "x-gzip" => {
                read_limited(flate2::read::MultiGzDecoder::new(decoded.as_slice()), limit)?
            }
            // RFC 9110 deflate is zlib-wrapped; some origins send raw deflate.
            "deflate" => read_limited(flate2::read::ZlibDecoder::new(decoded.as_slice()), limit)
                .or_else(|| {
                    read_limited(flate2::read::DeflateDecoder::new(decoded.as_slice()), limit)
                })?,
            "br" => read_limited(
                brotli_decompressor::Decompressor::new(decoded.as_slice(), 16 * 1024),
                limit,
            )?,
            "zstd" => read_limited(zstd_decoder(decoded.as_slice())?, limit)?,
            _ => return None,
        };
    }
    Some(decoded)
}

/// HTTP zstd senders keep the window at or below 8 MiB (RFC 9659), so larger
/// windows are refused instead of allocating for them.
fn zstd_decoder(body: &[u8]) -> Option<impl Read + '_> {
    let mut decoder = zstd::stream::read::Decoder::new(body).ok()?;
    decoder.window_log_max(23).ok()?;
    Some(decoder)
}

fn read_limited(reader: impl Read, limit: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    reader
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut out)
        .ok()?;
    (out.len() <= limit).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::decode;
    use std::io::Write;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn brotli(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        brotli::BrotliCompress(
            &mut &data[..],
            &mut out,
            &brotli::enc::BrotliEncoderParams::default(),
        )
        .unwrap();
        out
    }

    fn zstd(data: &[u8]) -> Vec<u8> {
        zstd::stream::encode_all(data, 1).unwrap()
    }

    #[test]
    fn rejects_zstd_windows_above_eight_mib() {
        let body = vec![b'z'; 64];
        let encode = |window_log| {
            let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
            encoder.window_log(window_log).unwrap();
            encoder.include_contentsize(false).unwrap();
            encoder.write_all(&body).unwrap();
            encoder.finish().unwrap()
        };
        assert_eq!(decode("zstd", &encode(23), 1024).unwrap(), body);
        assert!(decode("zstd", &encode(24), 1024).is_none());
    }

    #[test]
    fn decodes_supported_codings_in_reverse_order() {
        let body = br#"{"mock":"example.test"}"#;
        assert_eq!(decode("gzip", &gzip(body), 1024).unwrap(), body);
        assert_eq!(decode("X-Gzip", &gzip(body), 1024).unwrap(), body);
        assert_eq!(decode("br", &brotli(body), 1024).unwrap(), body);
        assert_eq!(decode("zstd", &zstd(body), 1024).unwrap(), body);
        assert_eq!(
            decode("zstd, gzip", &gzip(&zstd(body)), 1024).unwrap(),
            body
        );
        let mut frames = zstd(b"mock-");
        frames.extend(zstd(b"pass"));
        assert_eq!(decode("zstd", &frames, 1024).unwrap(), b"mock-pass");
        assert_eq!(
            decode("gzip, br", &brotli(&gzip(body)), 1024).unwrap(),
            body
        );

        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        zlib.write_all(body).unwrap();
        assert_eq!(
            decode("deflate", &zlib.finish().unwrap(), 1024).unwrap(),
            body
        );
        let mut raw = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        raw.write_all(body).unwrap();
        assert_eq!(
            decode("deflate", &raw.finish().unwrap(), 1024).unwrap(),
            body
        );
    }

    #[test]
    fn rejects_unsupported_invalid_and_oversized_bodies() {
        let body = vec![b'a'; 4096];
        assert!(decode("compress", &body, 8192).is_none());
        assert!(decode("zstd", &body, 8192).is_none());
        assert!(decode("zstd", &zstd(&body), 4095).is_none());
        assert_eq!(decode("zstd", &zstd(&body), 4096).unwrap(), body);
        assert!(decode("gzip", b"not gzip", 8192).is_none());
        assert!(decode("gzip", &gzip(&body), 4095).is_none());
        assert_eq!(decode("gzip", &gzip(&body), 4096).unwrap(), body);
    }
}
