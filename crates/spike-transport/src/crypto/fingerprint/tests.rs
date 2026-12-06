use super::hello::{self, extensions, grease};
use super::*;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::compress::{CertCompressor, CompressionFailed, CompressionLevel};
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use x25519_dalek::{PublicKey, StaticSecret};

const APPLE_CIPHERS: &[u16] = &[
    0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009, 0xc014,
    0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
];
const CHROMIUM_CIPHERS: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035,
];

fn is_grease(id: u16) -> bool {
    id & 0x0f0f == 0x0a0a && id >> 8 == id & 255
}

fn u16s(bytes: &[u8]) -> Vec<u16> {
    bytes
        .chunks(2)
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
        .collect()
}

fn ciphers(raw: &[u8]) -> Vec<u16> {
    let pos = 39 + usize::from(raw[38]);
    let len = usize::from(u16::from_be_bytes([raw[pos], raw[pos + 1]]));
    u16s(&raw[pos + 2..pos + 2 + len])
}

fn ext(exts: &[(u16, Vec<u8>)], id: u16) -> Option<&[u8]> {
    exts.iter()
        .find(|(key, _)| *key == id)
        .map(|(_, data)| data.as_slice())
}

fn share_groups(exts: &[(u16, Vec<u8>)]) -> Vec<(u16, usize)> {
    let shares = ext(exts, 51).unwrap();
    let mut pos = 2;
    let mut groups = Vec::new();
    while pos < shares.len() {
        let group = u16::from_be_bytes([shares[pos], shares[pos + 1]]);
        let len = usize::from(u16::from_be_bytes([shares[pos + 2], shares[pos + 3]]));
        groups.push((group, len));
        pos += 4 + len;
    }
    groups
}

/// The native rustls hello for a fingerprint configuration, before rewriting.
fn native_hello(fingerprint: ClientFingerprint, name: &str, alpn: &[&[u8]]) -> Vec<u8> {
    let mut tls = client_config(fingerprint, alpn, Arc::new(Recorded::default()));
    Arc::make_mut(&mut tls).client_hello_rewriter = None;
    let mut conn =
        rustls::ClientConnection::new(tls, ServerName::try_from(name.to_owned()).unwrap()).unwrap();
    let mut record = Vec::new();
    conn.write_tls(&mut record).unwrap();
    record[5..].to_vec()
}

fn client_config(
    fingerprint: ClientFingerprint,
    alpn: &[&[u8]],
    verifier: Arc<Recorded>,
) -> Arc<ClientConfig> {
    let provider = fingerprint.provider(Arc::new(rustls::crypto::ring::default_provider()));
    let mut tls = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls.alpn_protocols = alpn.iter().map(|value| value.to_vec()).collect();
    super::configure(fingerprint, &mut tls).unwrap();
    Arc::new(tls)
}

#[test]
fn profile_values_parse_case_insensitively_and_unknown_values_fail() {
    for (value, expected) in [
        ("auto", ClientFingerprint::Apple26),
        ("AUTO", ClientFingerprint::Apple26),
        ("apple-26", ClientFingerprint::Apple26),
        ("Apple-26", ClientFingerprint::Apple26),
        ("none", ClientFingerprint::None),
        ("chromium-155", ClientFingerprint::Chromium155),
        ("chrome", ClientFingerprint::Chromium155),
        ("Chrome133", ClientFingerprint::Chromium155),
        ("chrome-133", ClientFingerprint::Chromium155),
    ] {
        assert_eq!(
            ClientFingerprint::parse(value).unwrap(),
            expected,
            "{value}"
        );
    }
    for value in ["", "firefox", "apple", "chromium", "safari", "random"] {
        assert!(ClientFingerprint::parse(value).is_err(), "{value}");
    }
    for fingerprint in [
        ClientFingerprint::None,
        ClientFingerprint::Apple26,
        ClientFingerprint::Chromium155,
    ] {
        assert_eq!(
            ClientFingerprint::parse(fingerprint.as_str()).unwrap(),
            fingerprint
        );
    }
}

#[test]
fn trust_anchor_ids_match_the_captured_extension() {
    let mut raw = vec![0, 0, 0, 0, 0, 0];
    raw.extend_from_slice(&[0; 32]);
    raw.push(0);
    raw.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
    let hello = {
        let mut exts = Vec::new();
        for (id, data) in [(51u16, &[0, 0][..]), (16, &[0, 3, 2, b'h', b'2'][..])] {
            exts.extend_from_slice(&id.to_be_bytes());
            exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
            exts.extend_from_slice(data);
        }
        raw.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        raw.extend_from_slice(&exts);
        let size = (raw.len() - 4) as u32;
        raw[0] = 1;
        raw[1..4].copy_from_slice(&size.to_be_bytes()[1..]);
        hello::rewrite(ClientFingerprint::Chromium155, &raw, false, &[0; 512]).unwrap()
    };
    let exts = extensions(&hello).unwrap();
    let anchors = ext(&exts, 0xca34).unwrap();
    let expected = "0582df1302010582df1302060582df13020d0582df13020e0582df13020f\
        0582df1302120582df1302130582df13021408839a648c9b2d010708839a648c9b2d0108\
        08839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c\
        08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d67909\
        0404d679090504d679090604d679090704d679090804d679090a04d679090b04d679090c\
        04d679090d04d679090f";
    let hex: String = anchors[2..].iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(&anchors[..2], &[0, 0xb8]);
    assert_eq!(hex, expected);
    // The captured hello has no SNI here, and ALPS follows an offered h2.
    assert!(ext(&exts, 0).is_none());
    assert_eq!(ext(&exts, 17613), Some(&[0, 3, 2, b'h', b'2'][..]));
}

#[test]
fn apple_hello_matches_the_template_exactly() {
    let raw = native_hello(
        ClientFingerprint::Apple26,
        "example.test",
        &[b"h2", b"http/1.1"],
    );
    let native = extensions(&raw).unwrap();
    let mut entropy = [0u8; 512];
    getrandom::fill(&mut entropy).unwrap();
    let hello = hello::rewrite(ClientFingerprint::Apple26, &raw, false, &entropy).unwrap();
    assert_eq!(&hello[4..71], &raw[4..71], "version, random and session id");
    let cipher_list = ciphers(&hello);
    assert!(is_grease(cipher_list[0]));
    assert_eq!(&cipher_list[1..], APPLE_CIPHERS);
    let exts = extensions(&hello).unwrap();
    let ids: Vec<u16> = exts.iter().map(|(id, _)| *id).collect();
    assert!(is_grease(ids[0]) && is_grease(ids[ids.len() - 1]));
    assert_ne!(ids[0], ids[ids.len() - 1]);
    assert_eq!(
        &ids[1..ids.len() - 1],
        &[0, 23, 0xff01, 10, 11, 16, 5, 13, 18, 51, 45, 43, 27]
    );
    assert_eq!(exts[0].1, Vec::<u8>::new());
    assert_eq!(exts[exts.len() - 1].1, vec![0]);
    assert_eq!(ext(&exts, 0), ext(&native, 0));
    assert_eq!(ext(&exts, 16), ext(&native, 16));
    let groups = u16s(&ext(&exts, 10).unwrap()[2..]);
    assert!(is_grease(groups[0]));
    assert_eq!(&groups[1..], &[0x11ec, 29, 23, 24, 25]);
    assert_eq!(
        u16s(&ext(&exts, 13).unwrap()[2..]),
        &[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201
        ]
    );
    let shares = share_groups(&exts);
    assert_eq!(shares[0], (groups[0], 1));
    assert_eq!(&shares[1..], &[(0x11ec, 1216), (29, 32)]);
    let versions = ext(&exts, 43).unwrap();
    assert!(is_grease(u16::from_be_bytes([versions[1], versions[2]])));
    assert_eq!(&versions[3..], &[3, 4, 3, 3]);
    assert_eq!(ext(&exts, 27), Some(&[2, 0, 1][..]));
    assert_eq!(ext(&exts, 5), Some(&[1, 0, 0, 0, 0][..]));
    assert_eq!(ext(&exts, 45), Some(&[1, 1][..]));
    assert_eq!(ext(&exts, 11), Some(&[1, 0][..]));
    assert_eq!(ext(&exts, 0xff01), Some(&[0][..]));
    assert!(hello.len() > 512, "no padding is needed or sent");
}

#[test]
fn chromium_hello_matches_the_template_and_permutes_per_connection() {
    let raw = native_hello(
        ClientFingerprint::Chromium155,
        "example.test",
        &[b"h2", b"http/1.1"],
    );
    let mut orders = std::collections::BTreeSet::new();
    for seed in 0..8u8 {
        let mut entropy = [seed; 512];
        for (i, byte) in entropy[64..128].iter_mut().enumerate() {
            *byte = (i as u8)
                .wrapping_mul(37)
                .wrapping_add(seed.wrapping_mul(101));
        }
        let hello = hello::rewrite(ClientFingerprint::Chromium155, &raw, false, &entropy).unwrap();
        let cipher_list = ciphers(&hello);
        assert!(is_grease(cipher_list[0]));
        assert_eq!(&cipher_list[1..], CHROMIUM_CIPHERS);
        let exts = extensions(&hello).unwrap();
        let ids: Vec<u16> = exts.iter().map(|(id, _)| *id).collect();
        let mut middle = ids[1..ids.len() - 1].to_vec();
        orders.insert(middle.clone());
        middle.sort_unstable();
        assert_eq!(
            middle,
            &[
                0, 5, 10, 11, 13, 16, 18, 23, 27, 35, 43, 45, 51, 17613, 0xca34, 0xfe0d, 0xff01
            ]
        );
        assert!(is_grease(ids[0]) && is_grease(ids[ids.len() - 1]));
        assert_ne!(ids[0], ids[ids.len() - 1]);
        let groups = u16s(&ext(&exts, 10).unwrap()[2..]);
        assert_eq!(&groups[1..], &[0x11ec, 29, 23, 24]);
        assert_eq!(
            u16s(&ext(&exts, 13).unwrap()[2..]),
            &[
                0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806,
                0x0601
            ]
        );
        assert_eq!(ext(&exts, 27), Some(&[2, 0, 2][..]));
        assert_eq!(ext(&exts, 35), Some(&[][..]));
        let ech = ext(&exts, 0xfe0d).unwrap();
        assert_eq!(&ech[..5], &[0, 0, 1, 0, 1]);
        assert_eq!(&ech[6..8], &[0, 32]);
        let size = usize::from(u16::from_be_bytes([ech[40], ech[41]]));
        assert!([144, 176, 208, 240].contains(&size));
        assert_eq!(ech.len(), 42 + size);
        let shares = share_groups(&exts);
        assert_eq!(shares[0], (groups[0], 1));
        assert_eq!(&shares[1..], &[(0x11ec, 1216), (29, 32)]);
    }
    assert!(orders.len() > 1, "the extension order follows the entropy");
}

#[test]
fn chromium_offers_alps_only_with_h2_and_copies_absent_sni_and_alpn() {
    for (alpn, alps) in [
        (&[b"h2".as_slice(), b"http/1.1"][..], true),
        (&[b"http/1.1".as_slice()][..], false),
        (&[][..], false),
    ] {
        let raw = native_hello(ClientFingerprint::Chromium155, "192.0.2.1", alpn);
        let hello = hello::rewrite(ClientFingerprint::Chromium155, &raw, false, &[3; 512]).unwrap();
        let exts = extensions(&hello).unwrap();
        assert!(ext(&exts, 0).is_none(), "IP addresses carry no SNI");
        assert_eq!(ext(&exts, 16).is_some(), !alpn.is_empty());
        assert_eq!(ext(&exts, 17613).is_some(), alps);
    }
}

#[test]
fn chromium_grease_cipher_suite_is_independent_of_grease_ech_enc() {
    let raw = native_hello(ClientFingerprint::Chromium155, "example.test", &[b"h2"]);
    let mut entropy = [0u8; 512];
    entropy[6] = 0x01; // GREASE ECH enc[0]
    entropy[38] = 0x05; // GREASE cipher suite
    let rewritten = hello::rewrite(ClientFingerprint::Chromium155, &raw, false, &entropy).unwrap();
    let exts = extensions(&rewritten).unwrap();
    assert_eq!(ext(&exts, 0xfe0d).unwrap()[8], 0x01);
    assert_eq!(ciphers(&rewritten)[0], 0x0a0a + 0x05 * 0x1010);
}

#[test]
fn equal_extension_grease_values_are_separated() {
    let raw = native_hello(ClientFingerprint::Apple26, "example.test", &[]);
    let mut entropy = [0u8; 512];
    entropy[1] = 0x14;
    entropy[2] = 0x04;
    let hello = hello::rewrite(ClientFingerprint::Apple26, &raw, false, &entropy).unwrap();
    let exts = extensions(&hello).unwrap();
    assert_eq!(exts[0].0, grease(4));
    assert_eq!(exts[exts.len() - 1].0, grease(4) ^ 0x1010);
}

#[test]
fn rewriter_entropy_is_stable_per_random_and_varies_across_randoms() {
    let rewriter = hello::Hello::new(ClientFingerprint::Chromium155).unwrap();
    let raw = native_hello(ClientFingerprint::Chromium155, "example.test", &[b"h2"]);
    use rustls::client::ClientHelloRewriter;
    let first = rewriter.rewrite(&raw, false).unwrap();
    assert_eq!(rewriter.rewrite(&raw, false).unwrap(), first);
    let mut other = raw.clone();
    other[6] ^= 1;
    let second = rewriter.rewrite(&other, false).unwrap();
    assert_ne!(
        extensions(&first).unwrap()[1..],
        extensions(&second).unwrap()[1..]
    );
}

#[test]
fn resumption_offers_are_rejected() {
    let mut raw = native_hello(ClientFingerprint::Apple26, "example.test", &[]);
    let exts_at = {
        let pos = 39 + usize::from(raw[38]);
        let pos = pos + 2 + usize::from(u16::from_be_bytes([raw[pos], raw[pos + 1]]));
        pos + 1 + usize::from(raw[pos])
    };
    raw.extend_from_slice(&[0, 42, 0, 0]);
    let len = u16::from_be_bytes([raw[exts_at], raw[exts_at + 1]]) + 4;
    raw[exts_at..exts_at + 2].copy_from_slice(&len.to_be_bytes());
    let size = (raw.len() - 4) as u32;
    raw[1..4].copy_from_slice(&size.to_be_bytes()[1..]);
    assert!(hello::rewrite(ClientFingerprint::Apple26, &raw, false, &[0; 512]).is_none());
    assert!(hello::rewrite(ClientFingerprint::None, &raw, false, &[0; 512]).is_none());
}

#[test]
fn hybrid_key_exchange_matches_both_peer_secrets_and_rejects_bad_shares() {
    use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_768};
    let exchange = key_share::HYBRID.start().unwrap();
    let public = exchange.pub_key();
    let kem = EncapsulationKey::new(&ML_KEM_768, &public[..1184]).unwrap();
    let (ciphertext, kem_secret) = kem.encapsulate().unwrap();
    let peer = StaticSecret::from([9; 32]);
    let x_secret = peer.diffie_hellman(&PublicKey::from(
        <[u8; 32]>::try_from(&public[1184..]).unwrap(),
    ));
    let mut response = ciphertext.as_ref().to_vec();
    response.extend_from_slice(PublicKey::from(&peer).as_bytes());
    let mut expected = kem_secret.as_ref().to_vec();
    expected.extend_from_slice(x_secret.as_bytes());
    assert_eq!(
        exchange.complete(&response).unwrap().secret_bytes(),
        expected
    );
    for bytes in [&[][..], &[0; 32][..], &[0; 1120][..], &[0; 1121][..]] {
        assert!(key_share::HYBRID.start().unwrap().complete(bytes).is_err());
    }
    assert!(
        key_share::REMEMBERED_X25519
            .start()
            .unwrap()
            .complete(&[0; 32])
            .is_err()
    );
    // Only REALITY's groups keep the secret for the session ID hook.
    let exchange = key_share::HYBRID.start().unwrap();
    let public: [u8; 32] = exchange.pub_key()[1184..].try_into().unwrap();
    assert!(key_share::take(&public).is_none());
}

#[test]
fn certificate_decompression_requires_a_complete_bounded_output() {
    let decompressors: [(&dyn CertDecompressor, &dyn CertCompressor); 2] =
        [(&Brotli, &BrotliCompressor), (&Zlib, &ZlibCompressor)];
    for (decompressor, compressor) in decompressors {
        let compressed = compressor
            .compress(b"mock-certificate".to_vec(), CompressionLevel::Interactive)
            .unwrap();
        let mut output = [0; 16];
        decompressor.decompress(&compressed, &mut output).unwrap();
        assert_eq!(&output, b"mock-certificate");
        assert!(decompressor.decompress(&compressed, &mut [0; 15]).is_err());
        assert!(decompressor.decompress(&compressed, &mut [0; 17]).is_err());
        assert!(decompressor.decompress(b"invalid", &mut output).is_err());
        let mut trailing = compressed.clone();
        trailing.push(0);
        if decompressor.algorithm() == rustls::CertificateCompressionAlgorithm::Zlib {
            assert!(decompressor.decompress(&trailing, &mut output).is_err());
        }
    }
}

static COMPRESSED: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug)]
struct BrotliCompressor;
impl CertCompressor for BrotliCompressor {
    fn compress(&self, input: Vec<u8>, _: CompressionLevel) -> Result<Vec<u8>, CompressionFailed> {
        let mut output = Vec::new();
        brotli::BrotliCompress(&mut input.as_slice(), &mut output, &Default::default())
            .map_err(|_| CompressionFailed)?;
        COMPRESSED.fetch_add(1, Ordering::Relaxed);
        Ok(output)
    }
    fn algorithm(&self) -> rustls::CertificateCompressionAlgorithm {
        rustls::CertificateCompressionAlgorithm::Brotli
    }
}

#[derive(Debug)]
struct ZlibCompressor;
impl CertCompressor for ZlibCompressor {
    fn compress(&self, input: Vec<u8>, _: CompressionLevel) -> Result<Vec<u8>, CompressionFailed> {
        use std::io::Write;
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&input).map_err(|_| CompressionFailed)?;
        COMPRESSED.fetch_add(1, Ordering::Relaxed);
        encoder.finish().map_err(|_| CompressionFailed)
    }
    fn algorithm(&self) -> rustls::CertificateCompressionAlgorithm {
        rustls::CertificateCompressionAlgorithm::Zlib
    }
}

/// Accepts any certificate and records the stapled OCSP response.
#[derive(Debug, Default)]
struct Recorded(Mutex<Option<Vec<u8>>>);
impl ServerCertVerifier for Recorded {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        ocsp: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.0.lock().unwrap() = Some(ocsp.to_vec());
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Copies every byte the client writes.
struct Tap {
    inner: tokio::io::DuplexStream,
    written: Arc<Mutex<Vec<u8>>>,
}
impl AsyncRead for Tap {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl AsyncWrite for Tap {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let result = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = result {
            self.written.lock().unwrap().extend_from_slice(&buf[..n]);
        }
        result
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Client hellos in the order written; other records are skipped.
fn client_hellos(written: &[u8]) -> Vec<Vec<u8>> {
    let mut pos = 0;
    let mut hellos = Vec::new();
    while pos + 5 <= written.len() {
        let len = usize::from(u16::from_be_bytes([written[pos + 3], written[pos + 4]]));
        let record = &written[pos + 5..pos + 5 + len];
        if written[pos] == 22 && record.first() == Some(&1) {
            hellos.push(record.to_vec());
        }
        pos += 5 + len;
    }
    hellos
}

struct Server {
    version: &'static rustls::SupportedProtocolVersion,
    retry: bool,
}

fn server_config(server: &Server) -> Arc<rustls::ServerConfig> {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["example.test".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut provider = rustls::crypto::ring::default_provider();
    if server.retry {
        provider.kx_groups = vec![rustls::crypto::ring::kx_group::SECP256R1];
    }
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[server.version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert_with_ocsp(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            b"mock-ocsp".to_vec(),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    config.cert_compressors = vec![&BrotliCompressor, &ZlibCompressor];
    config.ticketer = rustls::crypto::ring::Ticketer::new().unwrap();
    Arc::new(config)
}

async fn handshake(fingerprint: ClientFingerprint, server: Server) -> Vec<Vec<u8>> {
    let (client_io, server_io) = tokio::io::duplex(4096);
    let acceptor = tokio_rustls::TlsAcceptor::from(server_config(&server));
    let server_task = tokio::spawn(async move {
        let mut tls = acceptor.accept(server_io).await.unwrap();
        let mut data = [0; 5];
        tls.read_exact(&mut data).await.unwrap();
        tls.write_all(b"world").await.unwrap();
        tls.flush().await.unwrap();
        data
    });
    let written = Arc::new(Mutex::new(Vec::new()));
    let verifier = Arc::new(Recorded::default());
    let tls = client_config(fingerprint, &[b"h2", b"http/1.1"], verifier.clone());
    let compressed = COMPRESSED.load(Ordering::Relaxed);
    let mut stream = tokio_rustls::TlsConnector::from(tls)
        .connect(
            ServerName::try_from("example.test").unwrap(),
            Tap {
                inner: client_io,
                written: written.clone(),
            },
        )
        .await
        .unwrap();
    let connection = stream.get_ref().1;
    assert_eq!(connection.protocol_version(), Some(server.version.version));
    assert_eq!(connection.alpn_protocol(), Some(&b"h2"[..]));
    if server.version.version == rustls::ProtocolVersion::TLSv1_3 {
        assert!(COMPRESSED.load(Ordering::Relaxed) > compressed);
    }
    assert_eq!(
        verifier.0.lock().unwrap().as_deref(),
        Some(&b"mock-ocsp"[..])
    );
    stream.write_all(b"hello").await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = [0; 5];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"world");
    assert_eq!(&server_task.await.unwrap(), b"hello");
    let written = written.lock().unwrap().clone();
    assert_eq!(&written[..3], &[22, 3, 1]);
    client_hellos(&written)
}

#[tokio::test]
async fn fingerprints_complete_tls13_and_tls12_with_ocsp_compression_and_tickets() {
    for fingerprint in [ClientFingerprint::Apple26, ClientFingerprint::Chromium155] {
        for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
            let hellos = handshake(
                fingerprint,
                Server {
                    version,
                    retry: false,
                },
            )
            .await;
            assert_eq!(hellos.len(), 1, "{fingerprint} {version:?}");
        }
    }
}

#[tokio::test]
async fn hello_retry_keeps_the_first_hello_shape() {
    for fingerprint in [ClientFingerprint::Apple26, ClientFingerprint::Chromium155] {
        let hellos = handshake(
            fingerprint,
            Server {
                version: &rustls::version::TLS13,
                retry: true,
            },
        )
        .await;
        assert_eq!(hellos.len(), 2);
        let first = extensions(&hellos[0]).unwrap();
        let second = extensions(&hellos[1]).unwrap();
        assert_eq!(&hellos[0][4..71], &hellos[1][4..71]);
        assert_eq!(ciphers(&hellos[0]), ciphers(&hellos[1]));
        let ids = |exts: &[(u16, Vec<u8>)]| exts.iter().map(|(id, _)| *id).collect::<Vec<_>>();
        assert_eq!(ids(&first), ids(&second));
        for (a, b) in first.iter().zip(&second) {
            if a.0 != 51 {
                assert_eq!(a, b, "extension {} changed", a.0);
            }
        }
        assert_eq!(share_groups(&second), &[(23, 65)]);
    }
}

#[tokio::test]
async fn proxy_tls_settings_apply_the_fingerprint_and_name_it_on_failure() {
    let (client_io, server_io) = tokio::io::duplex(4096);
    let acceptor = tokio_rustls::TlsAcceptor::from(server_config(&Server {
        version: &rustls::version::TLS13,
        retry: false,
    }));
    let server_task = tokio::spawn(async move {
        let mut tls = acceptor.accept(server_io).await.unwrap();
        tls.write_all(b"ok").await.unwrap();
        tls.flush().await.unwrap();
    });
    let alpn = ["h2".to_owned()];
    let mut stream = crate::wrap_tls_stream_proxy_configured_with_identity(
        crate::AnyStream::new(client_io),
        "example.test",
        crate::TlsSettings {
            skip_cert_verify: true,
            alpn: &alpn,
            client_fingerprint: ClientFingerprint::Chromium155,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ok");
    server_task.await.unwrap();

    // A peer that stops after the hello fails visibly, naming the template.
    let (client_io, mut server_io) = tokio::io::duplex(4096);
    let server_task = tokio::spawn(async move {
        let mut header = [0; 5];
        server_io.read_exact(&mut header).await.unwrap();
        // Unexpected handshake alert from the server.
        server_io.write_all(&[21, 3, 3, 0, 2, 2, 40]).await.unwrap();
    });
    let error = crate::wrap_tls_stream_proxy_configured_with_identity(
        crate::AnyStream::new(client_io),
        "example.test",
        crate::TlsSettings {
            skip_cert_verify: true,
            client_fingerprint: ClientFingerprint::Apple26,
            ..Default::default()
        },
    )
    .await
    .err()
    .unwrap();
    assert!(
        format!("{error:#}").contains("(client-fingerprint apple-26)"),
        "{error:#}"
    );
    server_task.await.unwrap();
}
