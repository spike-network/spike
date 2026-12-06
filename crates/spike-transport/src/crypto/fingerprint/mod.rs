//! TLS ClientHello fingerprints selected by a proxy's `client-fingerprint`.
//!
//! A fingerprint replaces rustls' ClientHello with a frozen template; rustls
//! still runs the handshake. Servers that choose a template value rustls
//! cannot complete (CBC or 3DES suites, P-521, SHA-1 or ML-DSA signatures)
//! fail the handshake instead of falling back to the native hello.

pub(crate) mod hello;
pub(crate) mod key_share;
#[cfg(test)]
mod tests;

use anyhow::{Result, bail};
use rustls::ClientConfig;
use rustls::client::{ClientHelloRewriter, Resumption};
use rustls::compress::{CertDecompressor, DecompressionFailed};
use rustls::crypto::CryptoProvider;
use std::sync::Arc;

/// The ClientHello shape a TLS proxy presents.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ClientFingerprint {
    /// The native rustls ClientHello.
    #[default]
    None,
    /// Apple platform TLS (iOS / macOS 26).
    Apple26,
    /// Chromium 155.
    Chromium155,
}

impl ClientFingerprint {
    /// Parses a profile value, case-insensitively. `auto` selects Apple 26;
    /// `chrome`, `chrome133` and `chrome-133` are aliases of Chromium 155.
    pub fn parse(value: &str) -> Result<Self> {
        Ok(match value.to_ascii_lowercase().as_str() {
            "auto" | "apple-26" => Self::Apple26,
            "none" => Self::None,
            "chromium-155" | "chrome" | "chrome133" | "chrome-133" => Self::Chromium155,
            _ => bail!(
                "unknown client-fingerprint `{value}`; use auto, none, apple-26 or chromium-155"
            ),
        })
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Apple26 => "apple-26",
            Self::Chromium155 => "chromium-155",
        }
    }

    /// The certificate compression algorithm the template offers.
    pub(crate) fn decompressor(self) -> Option<&'static dyn CertDecompressor> {
        match self {
            Self::None => None,
            Self::Apple26 => Some(&Zlib),
            Self::Chromium155 => Some(&Brotli),
        }
    }

    /// Key exchange groups for an ordinary TLS 1.2/1.3 configuration: the
    /// hybrid share the templates send first, plus the X25519 component share
    /// and the classic groups for TLS 1.2 or HelloRetryRequest.
    pub(crate) fn provider(self, base: Arc<CryptoProvider>) -> Arc<CryptoProvider> {
        if self == Self::None {
            return base;
        }
        let mut provider = CryptoProvider::clone(&base);
        provider.kx_groups = vec![
            &key_share::HYBRID,
            rustls::crypto::ring::kx_group::X25519,
            rustls::crypto::ring::kx_group::SECP256R1,
            rustls::crypto::ring::kx_group::SECP384R1,
        ];
        Arc::new(provider)
    }
}

pub(crate) fn rewriter(
    fingerprint: ClientFingerprint,
) -> Result<Option<Arc<dyn ClientHelloRewriter>>> {
    Ok(match fingerprint {
        ClientFingerprint::None => None,
        _ => Some(Arc::new(hello::Hello::new(fingerprint)?)),
    })
}

/// Installs the template on a configuration built from [`ClientFingerprint::provider`].
pub(crate) fn configure(fingerprint: ClientFingerprint, tls: &mut ClientConfig) -> Result<()> {
    let Some(rewriter) = rewriter(fingerprint)? else {
        return Ok(());
    };
    // A resumed hello would need a PSK binder over the rewritten bytes.
    tls.resumption = Resumption::disabled();
    tls.cert_decompressors = fingerprint.decompressor().into_iter().collect();
    tls.client_hello_rewriter = Some(rewriter);
    Ok(())
}

impl std::fmt::Display for ClientFingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug)]
pub(crate) struct Brotli;
impl CertDecompressor for Brotli {
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        let mut input = std::io::Cursor::new(input);
        let mut output = std::io::Cursor::new(output);
        brotli::BrotliDecompress(&mut input, &mut output).map_err(|_| DecompressionFailed)?;
        if output.position() != output.get_ref().len() as u64 {
            return Err(DecompressionFailed);
        }
        Ok(())
    }
    fn algorithm(&self) -> rustls::CertificateCompressionAlgorithm {
        rustls::CertificateCompressionAlgorithm::Brotli
    }
}

#[derive(Debug)]
pub(crate) struct Zlib;
impl CertDecompressor for Zlib {
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        use std::io::Read;
        let mut decoder = flate2::bufread::ZlibDecoder::new(input);
        decoder
            .read_exact(output)
            .map_err(|_| DecompressionFailed)?;
        // The declared length must be exact and the stream must end the input.
        match decoder.read(&mut [0]) {
            Ok(0) if decoder.total_in() == input.len() as u64 => Ok(()),
            _ => Err(DecompressionFailed),
        }
    }
    fn algorithm(&self) -> rustls::CertificateCompressionAlgorithm {
        rustls::CertificateCompressionAlgorithm::Zlib
    }
}
