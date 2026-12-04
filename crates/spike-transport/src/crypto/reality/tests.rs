use super::*;
use crate::fingerprint::hello::extensions;
use rustls::crypto::SupportedKxGroup;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn config_with(fingerprint: ClientFingerprint) -> RealityConfig {
    let public = PublicKey::from(&StaticSecret::from([7; 32]));
    RealityConfig::new(
        "cover.example.test",
        &URL_SAFE_NO_PAD.encode(public.as_bytes()),
        "0102",
        fingerprint,
    )
    .unwrap()
}

fn config() -> RealityConfig {
    config_with(ClientFingerprint::Chromium155)
}

#[tokio::test]
async fn mldsa65_requires_a_signature_bound_to_both_hellos() {
    use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let public = key.public_key().as_ref();
    let auth_key = [7; 32];
    let ed25519 = [9; 32];
    let mut hellos = HandshakeHellos {
        client: vec![1, 2],
        server: vec![3, 4],
    };
    let mut message = ed25519.to_vec();
    message.extend_from_slice(&hellos.client);
    message.extend_from_slice(&hellos.server);
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA512, &auth_key), &message);
    let mut signature = vec![0; ML_DSA_65_SIGNING.signature_len()];
    let length = key.sign(tag.as_ref(), &mut signature).unwrap();
    signature.truncate(length);
    assert!(verify_mldsa65(public, Some(&signature), &auth_key, &ed25519, &hellos).is_ok());
    assert!(verify_mldsa65(public, None, &auth_key, &ed25519, &hellos).is_err());
    hellos.server.push(5);
    assert!(verify_mldsa65(public, Some(&signature), &auth_key, &ed25519, &hellos).is_err());

    let config = config()
        .with_mldsa65_verify(Some(&URL_SAFE_NO_PAD.encode(public)))
        .unwrap();
    let (client, server) = tokio::io::duplex(64);
    let server = tokio::spawn(mock_server(server, true));
    let error = connect(client, &config).await.unwrap_err();
    assert!(format!("{error:#}").contains("ML-DSA-65 authentication failed"));
    assert!(!server.await.unwrap());
}

#[test]
fn parameters_fail_closed_and_history_isolates_authentication() {
    let valid = config();
    let key = URL_SAFE_NO_PAD.encode(valid.public_key);
    let fp = ClientFingerprint::Chromium155;
    for (name, key, sid) in [
        ("192.0.2.1", key.as_str(), ""),
        ("cover.example.test", "bad", ""),
        ("cover.example.test", key.as_str(), "1"),
        ("cover.example.test", key.as_str(), "gg"),
    ] {
        assert!(RealityConfig::new(name, key, sid, fp).is_err());
    }
    assert!(
        RealityConfig::new(
            "cover.example.test",
            &URL_SAFE_NO_PAD.encode([0; 32]),
            "",
            fp
        )
        .is_err()
    );
    let different = RealityConfig::new("cover.example.test", &key, "02", fp).unwrap();
    assert_ne!(valid.history_key(), different.history_key());
    // REALITY never sends the native hello.
    let none = RealityConfig::new("cover.example.test", &key, "", ClientFingerprint::None).unwrap();
    assert_eq!(none.fingerprint, ClientFingerprint::Apple26);
}

#[tokio::test]
async fn real_client_hello_is_fingerprint_shaped_and_authenticates_its_exact_bytes() {
    for (fingerprint, signatures, compression, chromium) in [
        (
            ClientFingerprint::Apple26,
            &[
                0, 20, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 8, 5, 5, 1, 8, 6, 6, 1, 2, 1,
            ][..],
            1,
            false,
        ),
        (
            ClientFingerprint::Chromium155,
            &[
                0, 22, 9, 4, 9, 5, 9, 6, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1,
            ][..],
            2,
            true,
        ),
    ] {
        authenticates_its_exact_bytes(config_with(fingerprint), signatures, compression, chromium)
            .await;
    }
}

async fn authenticates_its_exact_bytes(
    config: RealityConfig,
    signatures: &[u8],
    compression: u8,
    chromium: bool,
) {
    let (client, mut server) = tokio::io::duplex(64);
    let task = tokio::spawn(async move { connect(client, &config).await });
    let mut header = [0; 5];
    tokio::time::timeout(Duration::from_secs(5), server.read_exact(&mut header))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(header[0], 22);
    let mut raw = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
    server.read_exact(&mut raw).await.unwrap();
    let exts = extensions(&raw).unwrap();
    let ext = |id| &exts.iter().find(|(key, _)| *key == id).unwrap().1;
    for id in [0, 5, 10, 11, 13, 16, 18, 23, 27, 43, 45, 51, 0xff01] {
        assert!(exts.iter().any(|(key, _)| *key == id), "extension {id}");
    }
    for id in [35, 17613, 0xfe0d, 0xca34] {
        assert_eq!(exts.iter().any(|(key, _)| *key == id), chromium);
    }
    assert_eq!(ext(13), signatures);
    assert_eq!(ext(27), &[2, 0, compression]);
    if chromium {
        assert_eq!(ext(17613), &[0, 3, 2, b'h', b'2']);
    }
    let shares = ext(51);
    let mut pos = 2;
    let mut x = None;
    let mut groups = Vec::new();
    while pos < shares.len() {
        let group = u16::from_be_bytes([shares[pos], shares[pos + 1]]);
        let len = u16::from_be_bytes([shares[pos + 2], shares[pos + 3]]) as usize;
        pos += 4;
        if group == 0x11ec {
            assert_eq!(len, 1216);
            x = Some(shares[pos + len - 32..pos + len].try_into().unwrap());
        }
        groups.push(group);
        pos += len;
    }
    assert_eq!(&groups[1..], &[0x11ec, 29]);
    let random: [u8; 32] = raw[6..38].try_into().unwrap();
    let key = auth_key(&[7; 32], &x.unwrap(), &random).unwrap();
    let mut sealed = raw[39..71].to_vec();
    raw[39..71].fill(0);
    let cipher =
        aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, key.as_ref()).unwrap());
    let plain = cipher
        .open_in_place(
            aead::Nonce::try_assume_unique_for_key(&random[20..]).unwrap(),
            aead::Aad::from(raw.as_slice()),
            &mut sealed,
        )
        .unwrap();
    assert_eq!(&plain[..4], &[26, 10, 21, 0]);
    assert_eq!(&plain[8..], &[1, 2, 0, 0, 0, 0, 0, 0]);
    task.abort();
    let _ = task.await;
}

#[test]
fn key_share_abort_releases_pending_secret() {
    let exchange = key_share::REMEMBERED_X25519.start().unwrap();
    let public: [u8; 32] = exchange.pub_key().try_into().unwrap();
    drop(exchange);
    assert!(key_share::take(&public).is_none());
}

#[tokio::test(start_paused = true)]
async fn blocked_handshake_times_out_without_a_usable_stream() {
    let (client, _blocked_peer) = tokio::io::duplex(16);
    let error = connect(client, &config()).await.unwrap_err();
    assert_eq!(error.to_string(), "REALITY handshake timed out");
}

#[test]
fn ordinary_tls_leaves_both_hooks_unset() {
    let tls =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
    assert!(tls.client_hello_rewriter.is_none());
    assert!(tls.session_id_hook.is_none());
    assert!(tls.cert_decompressors.is_empty());
}

#[derive(Debug)]
struct TestKey(Arc<dyn rustls::sign::SigningKey>);
impl rustls::sign::SigningKey for TestKey {
    fn choose_scheme(&self, _: &[SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        // REALITY's synthetic Ed25519 certificate is independent of the cover
        // site's browser-facing signature-algorithms list.
        self.0.choose_scheme(&[SignatureScheme::ED25519])
    }
    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::ED25519
    }
}
#[derive(Debug)]
struct TestCert(Arc<rustls::sign::CertifiedKey>);
impl rustls::server::ResolvesServerCert for TestCert {
    fn resolve(
        &self,
        _: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

struct Replay {
    prefix: std::io::Cursor<Vec<u8>>,
    stream: tokio::io::DuplexStream,
}
impl AsyncRead for Replay {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.prefix.position() < self.prefix.get_ref().len() as u64 {
            std::pin::Pin::new(&mut self.prefix).poll_read(cx, buf)
        } else {
            std::pin::Pin::new(&mut self.stream).poll_read(cx, buf)
        }
    }
}
impl AsyncWrite for Replay {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

async fn mock_server(mut stream: tokio::io::DuplexStream, authenticated: bool) -> bool {
    let mut header = [0; 5];
    stream.read_exact(&mut header).await.unwrap();
    let mut raw = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
    stream.read_exact(&mut raw).await.unwrap();
    let extensions = extensions(&raw).unwrap();
    let shares = &extensions.iter().find(|(id, _)| *id == 51).unwrap().1;
    let mut pos = 2;
    let mut public = None;
    while pos < shares.len() {
        let id = u16::from_be_bytes([shares[pos], shares[pos + 1]]);
        let len = u16::from_be_bytes([shares[pos + 2], shares[pos + 3]]) as usize;
        pos += 4;
        if id == 29 {
            public = Some(shares[pos..pos + len].try_into().unwrap());
        }
        pos += len;
    }
    let random = raw[6..38].try_into().unwrap();
    let auth = auth_key(&[7; 32], &public.unwrap(), &random).unwrap();
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["cover.example.test".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut der = cert.der().to_vec();
    if authenticated {
        use x509_parser::prelude::*;
        let (_, parsed) = X509Certificate::from_der(&der).unwrap();
        assert_eq!(parsed.signature_value.data.len(), 64);
        let signature = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA512, auth.as_ref()),
            &parsed.public_key().subject_public_key.data,
        );
        let offset = der.len() - 64;
        der[offset..].copy_from_slice(signature.as_ref());
    }
    let signer = rustls::crypto::ring::sign::any_supported_type(
        &rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
    .unwrap();
    let certified =
        rustls::sign::CertifiedKey::new(vec![CertificateDer::from(der)], Arc::new(TestKey(signer)));
    let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(TestCert(Arc::new(certified))));
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let mut prefix = header.to_vec();
    prefix.extend_from_slice(&raw);
    let accepted = tokio_rustls::TlsAcceptor::from(Arc::new(server))
        .accept(Replay {
            prefix: std::io::Cursor::new(prefix),
            stream,
        })
        .await;
    let Ok(mut tls) = accepted else { return false };
    if !authenticated {
        return false;
    }
    let mut data = [0; 5];
    tls.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"hello");
    tls.write_all(b"world").await.unwrap();
    tls.flush().await.unwrap();
    true
}

#[tokio::test]
async fn authenticated_tls_roundtrip_survives_fragmentation_and_rejects_ordinary_certificates() {
    for authenticated in [true, false] {
        let (client, server) = tokio::io::duplex(64);
        let server = tokio::spawn(mock_server(server, authenticated));
        let connected = connect(client, &config()).await;
        if authenticated {
            let mut stream = connected.unwrap();
            stream.write_all(b"hello").await.unwrap();
            stream.flush().await.unwrap();
            let mut reply = [0; 5];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"world");
            assert!(server.await.unwrap());
        } else {
            assert!(connected.is_err());
            assert!(!server.await.unwrap());
        }
    }
}
