//! Public-API regressions for the locally maintained TLS patch.
use super::*;
use crate::fingerprint::hello::extensions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn config() -> RealityConfig {
    RealityConfig::new(
        "cover.example.test",
        &URL_SAFE_NO_PAD.encode([9; 32]),
        "0102",
        ClientFingerprint::Chromium155,
    )
    .unwrap()
}

fn extension_start(raw: &[u8]) -> usize {
    let mut pos = 39 + usize::from(raw[38]);
    pos += 2 + usize::from(u16::from_be_bytes(raw[pos..pos + 2].try_into().unwrap()));
    pos + 1 + usize::from(raw[pos]) + 2
}

fn extension_offset(raw: &[u8], wanted: u16) -> usize {
    let mut pos = extension_start(raw);
    while pos < raw.len() {
        let id = u16::from_be_bytes(raw[pos..pos + 2].try_into().unwrap());
        let size = usize::from(u16::from_be_bytes(
            raw[pos + 2..pos + 4].try_into().unwrap(),
        ));
        if id == wanted {
            return pos + 4;
        }
        pos += 4 + size;
    }
    panic!("missing extension {wanted}");
}

fn append_extension(raw: &mut Vec<u8>, id: u16, data: &[u8]) {
    let len_at = extension_start(raw) - 2;
    raw.extend_from_slice(&id.to_be_bytes());
    raw.extend_from_slice(&(data.len() as u16).to_be_bytes());
    raw.extend_from_slice(data);
    let extensions_len = (raw.len() - len_at - 2) as u16;
    raw[len_at..len_at + 2].copy_from_slice(&extensions_len.to_be_bytes());
    let size = (raw.len() - 4) as u32;
    raw[1..4].copy_from_slice(&size.to_be_bytes()[1..]);
}

#[derive(Debug)]
enum Edit {
    Decline,
    Truncate,
    Trailing,
    Random,
    Session,
    Sni,
    Alpn,
    Share,
    Duplicate,
    Psk,
    EarlyData,
    Oversize,
}
#[derive(Debug)]
struct InvalidRewrite(Edit);
impl ClientHelloRewriter for InvalidRewrite {
    fn rewrite(&self, raw: &[u8], _: bool) -> Option<Vec<u8>> {
        let mut raw = raw.to_vec();
        match self.0 {
            Edit::Decline => return None,
            Edit::Truncate => {
                raw.pop();
            }
            Edit::Trailing => raw.push(0),
            Edit::Random => raw[6] ^= 1,
            Edit::Session => raw[39] ^= 1,
            Edit::Sni => {
                let offset = extension_offset(&raw, 0);
                raw[offset + 5] ^= 1;
            }
            Edit::Alpn => {
                let offset = extension_offset(&raw, 16);
                raw[offset + 3] ^= 1;
            }
            Edit::Share => {
                let offset = extension_offset(&raw, 51);
                raw[offset + 6] ^= 1;
            }
            Edit::Duplicate => {
                let value = extensions(&raw).unwrap().remove(0);
                append_extension(&mut raw, value.0, &value.1);
            }
            Edit::Psk => {
                let mut offer = vec![0, 7, 0, 1, b'x', 0, 0, 0, 0, 0, 33, 32];
                offer.extend_from_slice(&[0; 32]);
                append_extension(&mut raw, 41, &offer);
            }
            Edit::EarlyData => append_extension(&mut raw, 42, &[]),
            Edit::Oversize => raw.resize(usize::from(u16::MAX) + 1, 0),
        }
        Some(raw)
    }
}

#[test]
fn rejected_or_invalid_rewrites_never_produce_a_connection() {
    for edit in [
        Edit::Decline,
        Edit::Truncate,
        Edit::Trailing,
        Edit::Random,
        Edit::Session,
        Edit::Sni,
        Edit::Alpn,
        Edit::Share,
        Edit::Duplicate,
        Edit::Psk,
        Edit::EarlyData,
        Edit::Oversize,
    ] {
        let (mut tls, _) = client_config(&config()).unwrap();
        let tls_mut = Arc::make_mut(&mut tls);
        tls_mut.client_hello_rewriter = Some(Arc::new(InvalidRewrite(edit)));
        tls_mut.session_id_hook = None;
        assert!(
            rustls::ClientConnection::new(tls, ServerName::try_from("cover.example.test").unwrap())
                .is_err()
        );
    }
}

#[derive(Debug)]
struct RejectSession;
impl ClientHelloSessionIdHook for RejectSession {
    fn session_id(&self, _: &[u8; 32], _: Option<&[u8]>, _: &[u8]) -> Option<[u8; 32]> {
        None
    }
}

#[test]
fn rejected_authentication_never_falls_back_to_a_random_session_id() {
    let (mut tls, _) = client_config(&config()).unwrap();
    Arc::make_mut(&mut tls).session_id_hook = Some(Arc::new(RejectSession));
    let error =
        rustls::ClientConnection::new(tls, ServerName::try_from("cover.example.test").unwrap())
            .expect_err("hook rejection must fail construction");
    assert_eq!(
        error.to_string(),
        "unexpected error: ClientHello customization rejected"
    );
}

#[test]
fn hooks_reject_configurations_that_also_enable_tls12() {
    let mut tls =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
    tls.session_id_hook = Some(Arc::new(RejectSession));
    let error = rustls::ClientConnection::new(
        Arc::new(tls),
        ServerName::try_from("cover.example.test").unwrap(),
    )
    .expect_err("mixed TLS versions must be rejected");
    assert!(
        error
            .to_string()
            .contains("session ID hooks also require TLS 1.3 only")
    );
}

async fn read_hello(stream: &mut tokio::io::DuplexStream) -> Vec<u8> {
    loop {
        let mut header = [0; 5];
        stream.read_exact(&mut header).await.unwrap();
        let mut bytes = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
        stream.read_exact(&mut bytes).await.unwrap();
        if header[0] == 22 {
            return bytes;
        }
        assert_eq!(
            header[0], 20,
            "only compatibility CCS may precede retry hello"
        );
    }
}

#[tokio::test]
async fn hello_retry_preserves_authenticated_session_id_and_echoes_cookie() {
    let (client, mut server) = tokio::io::duplex(64);
    let client = tokio::spawn(async move { connect(client, &config()).await });
    tokio::time::timeout(Duration::from_secs(5), async {
        let initial = read_hello(&mut server).await;
        let retry_random = [
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
            0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
            0xc8, 0xa8, 0x33, 0x9c,
        ];
        let mut body = vec![3, 3];
        body.extend_from_slice(&retry_random);
        body.extend_from_slice(&initial[38..71]);
        body.extend_from_slice(&[0x13, 1, 0]);
        let server_extensions = [0, 43, 0, 2, 3, 4, 0, 44, 0, 6, 0, 4, b'm', b'o', b'c', b'k'];
        body.extend_from_slice(&(server_extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&server_extensions);
        let mut message = vec![2, 0, 0, body.len() as u8];
        message.extend_from_slice(&body);
        let mut record = vec![22, 3, 3];
        record.extend_from_slice(&(message.len() as u16).to_be_bytes());
        record.extend_from_slice(&message);
        server.write_all(&record).await.unwrap();
        server.flush().await.unwrap();
        let retried = read_hello(&mut server).await;
        assert_eq!(&initial[6..71], &retried[6..71]);
        assert!(
            extensions(&retried)
                .unwrap()
                .contains(&(44, vec![0, 4, b'm', b'o', b'c', b'k']))
        );
    })
    .await
    .expect("retry hello timed out");
    client.abort();
    let _ = client.await;
}
