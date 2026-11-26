use super::*;
use super::{legacy::LegacyCipher, v4_v5::swap_padding};
// RustCrypto stays in the tests as a reference independent of ring.
use aes_gcm::{
    Aes128Gcm,
    aead::{Aead, KeyInit},
};
use chacha20poly1305::ChaCha20Poly1305;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;

fn reference_cipher(psk: &[u8], salt: &[u8]) -> Aes128Gcm {
    Aes128Gcm::new_from_slice(&snell_kdf(psk, salt).unwrap()).unwrap()
}

#[test]
fn kdf_length() {
    let k = snell_kdf(b"test-psk", b"0123456789abcdef").unwrap();
    assert_eq!(k.len(), 16);
}

#[test]
fn nonce_increment() {
    let mut n = [0u8; 12];
    incr_nonce(&mut n);
    assert_eq!(n[0], 1);
    n[0] = 255;
    incr_nonce(&mut n);
    assert_eq!(n[0], 0);
    assert_eq!(n[1], 1);
}

#[test]
fn quic_proxy_envelope_contains_target_and_initial() {
    let psk = b"mock-secret";
    let inner = [0xc0, 0, 0, 0, 1, 0xaa, 0xbb];
    let envelope = encode_quic_proxy_envelope(psk, "origin.example.test", 443, &inner).unwrap();
    let salt: [u8; SALT_SIZE] = envelope[..SALT_SIZE].try_into().unwrap();
    let cipher = reference_cipher(psk, &salt);

    let header_start = SALT_SIZE;
    let header_end = header_start + HEADER_CIPHER;
    let nonce0 = [0u8; NONCE_SIZE];
    let header = cipher
        .decrypt((&nonce0).into(), &envelope[header_start..header_end])
        .unwrap();
    assert_eq!(header[0], QUIC_PROXY_FRAME_TYPE);
    assert_eq!(&header[3..5], &[0, 0]);

    let mut nonce1 = nonce0;
    incr_nonce(&mut nonce1);
    let request = cipher
        .decrypt((&nonce1).into(), &envelope[header_end..])
        .unwrap();
    assert_eq!(
        u16::from_be_bytes(header[5..7].try_into().unwrap()) as usize,
        request.len()
    );
    assert_eq!(&request[..4], &[1, 1, 0, 19]);
    assert_eq!(&request[4..23], b"origin.example.test");
    assert_eq!(&request[23..25], &443u16.to_be_bytes());
    assert_eq!(&request[25..], &inner);
}

#[test]
fn quic_proxy_envelope_rejects_unrepresentable_inputs() {
    assert!(encode_quic_proxy_envelope(b"mock-secret", "", 443, b"x").is_err());
    assert!(encode_quic_proxy_envelope(b"mock-secret", &"a".repeat(256), 443, b"x").is_err());
    assert!(encode_quic_proxy_envelope(b"mock-secret", "origin.example.test", 443, b"").is_err());
}

#[test]
fn quic_proxy_envelope_fills_but_does_not_exceed_a_udp_payload() {
    // Salt, sealed header and payload tag add 55 bytes; the request fields
    // around the Initial add 25 for this host.
    let largest = MAX_UDP_PAYLOAD - 80;
    let envelope = encode_quic_proxy_envelope(
        b"mock-secret",
        "origin.example.test",
        443,
        &vec![0xc0; largest],
    )
    .unwrap();
    assert_eq!(envelope.len(), MAX_UDP_PAYLOAD);
    let oversized = vec![0xc0; largest + 1];
    assert!(
        encode_quic_proxy_envelope(b"mock-secret", "origin.example.test", 443, &oversized).is_err()
    );
}

fn server_reply_frame(psk: &[u8], payload: &[u8]) -> Vec<u8> {
    padded_server_reply_frame(psk, payload, 0)
}

fn padded_server_reply_frame(psk: &[u8], payload: &[u8], padding_len: usize) -> Vec<u8> {
    let salt = *b"server-test-salt";
    let cipher = reference_cipher(psk, &salt);
    let mut nonce = [0u8; NONCE_SIZE];
    let mut header = [0u8; HEADER_PLAIN];
    header[0] = 4;
    header[3..5].copy_from_slice(&(padding_len as u16).to_be_bytes());
    header[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());

    let header_cipher = cipher.encrypt((&nonce).into(), header.as_ref()).unwrap();
    incr_nonce(&mut nonce);
    let mut payload_cipher = cipher.encrypt((&nonce).into(), payload).unwrap();
    let mut padding = vec![0x5A; padding_len];
    swap_padding(&mut padding, &mut payload_cipher);

    let mut frame =
        Vec::with_capacity(salt.len() + header_cipher.len() + padding.len() + payload_cipher.len());
    frame.extend_from_slice(&salt);
    frame.extend_from_slice(&header_cipher);
    frame.extend_from_slice(&padding);
    frame.extend_from_slice(&payload_cipher);
    frame
}

async fn read_legacy_client_frame(
    stream: &mut tokio::io::DuplexStream,
    psk: &[u8],
    version: u8,
) -> Vec<u8> {
    let mut salt = [0u8; SALT_SIZE];
    stream.read_exact(&mut salt).await.unwrap();
    let cipher = LegacyCipher::new(psk, &salt, version).unwrap();
    let mut nonce = [0u8; NONCE_SIZE];
    let mut encrypted_len = [0u8; 2 + 16];
    stream.read_exact(&mut encrypted_len).await.unwrap();
    let plain_len = cipher.open(&nonce, &encrypted_len).unwrap();
    incr_nonce(&mut nonce);
    let payload_len = u16::from_be_bytes(plain_len.try_into().unwrap()) as usize;
    let mut encrypted_payload = vec![0u8; payload_len + 16];
    stream.read_exact(&mut encrypted_payload).await.unwrap();
    cipher.open(&nonce, &encrypted_payload).unwrap()
}

fn legacy_server_reply_frame(psk: &[u8], version: u8, payload: &[u8]) -> Vec<u8> {
    let salt = *b"server-test-salt";
    let cipher = LegacyCipher::new(psk, &salt, version).unwrap();
    let mut nonce = [0u8; NONCE_SIZE];
    let encrypted_len = cipher
        .seal(&nonce, &(payload.len() as u16).to_be_bytes())
        .unwrap();
    incr_nonce(&mut nonce);
    let encrypted_payload = cipher.seal(&nonce, payload).unwrap();
    let mut frame = Vec::with_capacity(salt.len() + encrypted_len.len() + encrypted_payload.len());
    frame.extend_from_slice(&salt);
    frame.extend_from_slice(&encrypted_len);
    frame.extend_from_slice(&encrypted_payload);
    frame
}

#[test]
fn legacy_ciphers_match_the_reference_implementations() {
    let psk = b"test-psk";
    let salt = *b"server-test-salt";
    let nonce = [7u8; NONCE_SIZE];
    let msg = b"legacy record";
    let chacha = ChaCha20Poly1305::new_from_slice(&snell_kdf32(psk, &salt).unwrap()).unwrap();
    let aes = reference_cipher(psk, &salt);
    for (version, reference) in [
        (1, chacha.encrypt((&nonce).into(), &msg[..]).unwrap()),
        (2, aes.encrypt((&nonce).into(), &msg[..]).unwrap()),
        (3, aes.encrypt((&nonce).into(), &msg[..]).unwrap()),
    ] {
        let cipher = LegacyCipher::new(psk, &salt, version).unwrap();
        assert_eq!(
            cipher.seal(&nonce, msg).unwrap(),
            reference,
            "v{version} seal"
        );
        assert_eq!(
            cipher.open(&nonce, &reference).unwrap(),
            msg,
            "v{version} open"
        );
        let mut tampered = reference;
        tampered[0] ^= 1;
        assert!(
            cipher.open(&nonce, &tampered).is_err(),
            "v{version} tampered"
        );
    }
}

#[tokio::test]
async fn legacy_handshake_uses_ss_aead2017_frames() {
    // v3: aes-128-gcm + Connect cmd. Verify the wire uses independently
    // encrypted length and payload records.
    let (client, mut server) = tokio::io::duplex(8192);
    let client_task = tokio::spawn(async move {
        dial_snell_over(
            AnyStream::new(client),
            "test-psk",
            3,
            false,
            "example.test",
            443,
        )
        .await
    });

    let plain = read_legacy_client_frame(&mut server, b"test-psk", 3).await;
    assert_eq!(plain[0], 0x01, "header version");
    assert_eq!(plain[1], CMD_CONNECT, "v3 uses Connect");
    assert_eq!(plain[2], 0, "empty client id");
    assert_eq!(plain[3], 12, "host length");
    assert_eq!(&plain[4..4 + 12], b"example.test");
    assert_eq!(&plain[16..18], &443u16.to_be_bytes());

    let stream = client_task.await.unwrap().unwrap();
    drop(stream);
}

#[tokio::test]
async fn legacy_v2_sends_connect_v2_and_v1_uses_chacha() {
    // v2: aes-128-gcm + ConnectV2 command.
    let (client, mut server) = tokio::io::duplex(8192);
    let client_task = tokio::spawn(async move {
        dial_snell_over(
            AnyStream::new(client),
            "test-psk",
            2,
            true,
            "example.test",
            80,
        )
        .await
    });
    let plain = read_legacy_client_frame(&mut server, b"test-psk", 2).await;
    assert_eq!(plain[1], CMD_CONNECT_V2, "v2 uses ConnectV2");
    drop(server);
    let _ = client_task.await.unwrap().unwrap();

    // v1: chacha20-poly1305 with a 32-byte argon2 key.
    let (client, mut server) = tokio::io::duplex(8192);
    let client_task = tokio::spawn(async move {
        dial_snell_over(
            AnyStream::new(client),
            "test-psk",
            1,
            false,
            "example.test",
            80,
        )
        .await
    });
    let plain = read_legacy_client_frame(&mut server, b"test-psk", 1).await;
    assert_eq!(plain[1], CMD_CONNECT, "v1 uses Connect");
    drop(server);
    let _ = client_task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn legacy_response_survives_fragmented_transport_reads() {
    let (client, mut server) = tokio::io::duplex(64);
    let server_task = tokio::spawn(async move {
        let connect = read_legacy_client_frame(&mut server, b"test-psk", 3).await;
        assert_eq!(connect[1], CMD_CONNECT);
        let response = legacy_server_reply_frame(b"test-psk", 3, &[RESP_TUNNEL, b'O', b'K']);
        for byte in response {
            server.write_all(&[byte]).await.unwrap();
            tokio::task::yield_now().await;
        }
    });

    let mut stream = dial_snell_over(
        AnyStream::new(client),
        "test-psk",
        3,
        false,
        "example.test",
        443,
    )
    .await
    .unwrap();
    let mut response = [0u8; 2];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"OK");
    server_task.await.unwrap();
}

async fn read_client_frame(
    stream: &mut tokio::io::DuplexStream,
    psk: &[u8],
    cipher: &mut Option<Aes128Gcm>,
    nonce: &mut [u8; NONCE_SIZE],
) -> Vec<u8> {
    if cipher.is_none() {
        let mut salt = [0u8; SALT_SIZE];
        stream.read_exact(&mut salt).await.unwrap();
        *cipher = Some(reference_cipher(psk, &salt));
    }
    let cipher = cipher.as_ref().unwrap();
    let mut header_cipher = vec![0u8; HEADER_CIPHER];
    stream.read_exact(&mut header_cipher).await.unwrap();
    let header = cipher
        .decrypt((&*nonce).into(), header_cipher.as_ref())
        .unwrap();
    incr_nonce(nonce);
    let padding_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    let payload_len = u16::from_be_bytes([header[5], header[6]]) as usize;
    let mut frame = vec![0u8; padding_len + payload_len + 16];
    stream.read_exact(&mut frame).await.unwrap();
    let (padding, payload_cipher) = frame.split_at_mut(padding_len);
    swap_padding(padding, payload_cipher);
    let payload = cipher
        .decrypt((&*nonce).into(), payload_cipher.as_ref())
        .unwrap();
    incr_nonce(nonce);
    payload
}

#[tokio::test(flavor = "multi_thread")]
async fn dial_does_not_wait_for_deferred_server_reply() {
    let (client, mut server) = tokio::io::duplex(4096);
    let (request_seen_tx, request_seen_rx) = oneshot::channel();
    let server_task = tokio::spawn(async move {
        let mut cipher = None;
        let mut nonce = [0u8; NONCE_SIZE];
        let connect = read_client_frame(&mut server, b"test-psk", &mut cipher, &mut nonce).await;
        assert_eq!(connect[0], 0x01);
        assert_eq!(connect[1], CMD_CONNECT);
        request_seen_tx.send(()).unwrap();
        let application =
            read_client_frame(&mut server, b"test-psk", &mut cipher, &mut nonce).await;
        assert_eq!(&application, b"PING");
        server
            .write_all(&server_reply_frame(b"test-psk", &[RESP_TUNNEL, b'O', b'K']))
            .await
            .unwrap();
    });

    let mut stream = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        dial_snell_over(
            AnyStream::new(client),
            "test-psk",
            4,
            false,
            "example.test",
            443,
        ),
    )
    .await
    .expect("dial must not wait for a deferred response")
    .unwrap();
    request_seen_rx.await.unwrap();

    stream.write_all(b"PING").await.unwrap();
    let mut response = [0u8; 2];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"OK");
    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn clean_transport_eof_after_reply_is_stream_eof() {
    let (client, mut server) = tokio::io::duplex(4096);
    let server_task = tokio::spawn(async move {
        let mut cipher = None;
        let mut nonce = [0u8; NONCE_SIZE];
        let connect = read_client_frame(&mut server, b"test-psk", &mut cipher, &mut nonce).await;
        assert_eq!(connect[0], 0x01);
        assert_eq!(connect[1], CMD_CONNECT);
        server
            .write_all(&server_reply_frame(b"test-psk", &[RESP_TUNNEL, b'O', b'K']))
            .await
            .unwrap();
    });

    let mut stream = dial_snell_over(
        AnyStream::new(client),
        "test-psk",
        4,
        false,
        "example.test",
        443,
    )
    .await
    .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();

    assert_eq!(&response, b"OK");
    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn padded_server_reply_is_unswapped_before_decrypt() {
    let (client, mut server) = tokio::io::duplex(4096);
    let server_task = tokio::spawn(async move {
        let mut cipher = None;
        let mut nonce = [0u8; NONCE_SIZE];
        let connect = read_client_frame(&mut server, b"test-psk", &mut cipher, &mut nonce).await;
        assert_eq!(connect[1], CMD_CONNECT);
        let reply = padded_server_reply_frame(b"test-psk", &[RESP_TUNNEL, b'O', b'K'], 0x120);
        server.write_all(&reply).await.unwrap();
    });

    let mut stream = dial_snell_over(
        AnyStream::new(client),
        "test-psk",
        4,
        false,
        "example.test",
        443,
    )
    .await
    .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();

    assert_eq!(&response, b"OK");
    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn transport_eof_before_reply_is_error() {
    let (client, mut server) = tokio::io::duplex(4096);
    let server_task = tokio::spawn(async move {
        let mut cipher = None;
        let mut nonce = [0u8; NONCE_SIZE];
        let connect = read_client_frame(&mut server, b"test-psk", &mut cipher, &mut nonce).await;
        assert_eq!(connect[0], 0x01);
        assert_eq!(connect[1], CMD_CONNECT);
    });

    let mut stream = dial_snell_over(
        AnyStream::new(client),
        "test-psk",
        4,
        false,
        "example.test",
        443,
    )
    .await
    .unwrap();
    let error = stream.read_u8().await.unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert!(error.to_string().contains("snell closed before reply"));
    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn partial_frame_header_is_error() {
    let (client, mut server) = tokio::io::duplex(4096);
    let server_task = tokio::spawn(async move {
        let mut cipher = None;
        let mut nonce = [0u8; NONCE_SIZE];
        let connect = read_client_frame(&mut server, b"test-psk", &mut cipher, &mut nonce).await;
        assert_eq!(connect[0], 0x01);
        assert_eq!(connect[1], CMD_CONNECT);

        let reply = server_reply_frame(b"test-psk", &[RESP_TUNNEL, b'O', b'K']);
        server.write_all(&reply[..SALT_SIZE + 5]).await.unwrap();
    });

    let mut stream = dial_snell_over(
        AnyStream::new(client),
        "test-psk",
        4,
        false,
        "example.test",
        443,
    )
    .await
    .unwrap();
    let error = stream.read_u8().await.unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert!(error.to_string().contains("snell truncated frame header"));
    server_task.await.unwrap();
}

#[tokio::test]
async fn legacy_rejects_empty_and_oversized_host() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        for host in [String::new(), "a".repeat(256)] {
            let (client, _server) = tokio::io::duplex(64);
            let err = dial_snell_over(AnyStream::new(client), "mock-secret", 3, false, &host, 443)
                .await
                .err()
                .expect("invalid legacy host must be rejected");
            assert!(err.to_string().contains("host"), "{err:#}");
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn legacy_truncated_eof_returns_unexpected_eof() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        // Case 1: truncated salt before EOF.
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let _ = read_legacy_client_frame(&mut server, b"mock-secret", 3).await;
            server.write_all(&[0x11; 5]).await.unwrap();
        });
        let mut stream = dial_snell_over(
            AnyStream::new(client),
            "mock-secret",
            3,
            false,
            "example.test",
            443,
        )
        .await
        .unwrap();
        let err = stream.read_u8().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert!(!is_reply_error(&err));
        server_task.await.unwrap();

        // Case 2: complete first frame followed by truncated second frame payload.
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let _ = read_legacy_client_frame(&mut server, b"mock-secret", 3).await;
            let salt = *b"server-test-salt";
            let cipher = LegacyCipher::new(b"mock-secret", &salt, 3).unwrap();
            let mut nonce = [0u8; NONCE_SIZE];
            let mut wire = Vec::new();
            wire.extend_from_slice(&salt);
            let first_payload = [RESP_TUNNEL, b'O', b'K'];
            wire.extend_from_slice(
                &cipher
                    .seal(&nonce, &(first_payload.len() as u16).to_be_bytes())
                    .unwrap(),
            );
            incr_nonce(&mut nonce);
            wire.extend_from_slice(&cipher.seal(&nonce, &first_payload).unwrap());
            incr_nonce(&mut nonce);
            // Send valid length header for a 10-byte second frame, then truncate body.
            wire.extend_from_slice(&cipher.seal(&nonce, &10u16.to_be_bytes()).unwrap());
            wire.extend_from_slice(&[0xAA; 4]);
            server.write_all(&wire).await.unwrap();
        });
        let mut stream = dial_snell_over(
            AnyStream::new(client),
            "mock-secret",
            3,
            false,
            "example.test",
            443,
        )
        .await
        .unwrap();
        let mut first = [0u8; 2];
        stream.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"OK");
        let err = stream.read_u8().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        server_task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn legacy_zero_chunk_before_status_returns_reply_closed() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let _ = read_legacy_client_frame(&mut server, b"mock-secret", 3).await;
            let salt = *b"server-test-salt";
            let cipher = LegacyCipher::new(b"mock-secret", &salt, 3).unwrap();
            let nonce = [0u8; NONCE_SIZE];
            let mut wire = Vec::new();
            wire.extend_from_slice(&salt);
            wire.extend_from_slice(&cipher.seal(&nonce, &0u16.to_be_bytes()).unwrap());
            server.write_all(&wire).await.unwrap();
        });
        let mut stream = dial_snell_over(
            AnyStream::new(client),
            "mock-secret",
            3,
            false,
            "example.test",
            443,
        )
        .await
        .unwrap();
        let err = stream.read_u8().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert!(is_reply_error(&err));
        server_task.await.unwrap();
    })
    .await
    .unwrap();
}

#[derive(Clone)]
struct GatedIo {
    state: std::sync::Arc<std::sync::Mutex<GatedIoState>>,
}

struct GatedIoState {
    allow_writes: bool,
    fail_writes: bool,
    written: Vec<u8>,
}

impl GatedIo {
    fn new(allow_writes: bool) -> Self {
        Self {
            state: std::sync::Arc::new(std::sync::Mutex::new(GatedIoState {
                allow_writes,
                fail_writes: false,
                written: Vec::new(),
            })),
        }
    }
    fn set_allow(&self, allow: bool) {
        self.state.lock().unwrap().allow_writes = allow;
    }
    fn set_fail(&self, fail: bool) {
        self.state.lock().unwrap().fail_writes = fail;
    }
}

impl tokio::io::AsyncRead for GatedIo {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Pending
    }
}

impl tokio::io::AsyncWrite for GatedIo {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let mut state = self.state.lock().unwrap();
        if state.fail_writes {
            return std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mock gated failure",
            )));
        }
        if !state.allow_writes {
            return std::task::Poll::Pending;
        }
        state.written.extend_from_slice(buf);
        std::task::Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn legacy_zero_len_read_and_flush_clears_pending_write() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let gate = GatedIo::new(true);
        let mut stream = dial_snell_over(
            AnyStream::new(gate.clone()),
            "mock-secret",
            3,
            false,
            "example.test",
            443,
        )
        .await
        .unwrap();

        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let mut empty = [];
        let mut read_buf = tokio::io::ReadBuf::new(&mut empty);
        assert!(matches!(
            std::pin::Pin::new(&mut stream).poll_read(&mut cx, &mut read_buf),
            std::task::Poll::Ready(Ok(()))
        ));

        gate.set_allow(false);
        assert!(
            std::pin::Pin::new(&mut stream)
                .poll_write(&mut cx, b"first")
                .is_pending()
        );
        gate.set_allow(true);
        assert!(matches!(
            std::pin::Pin::new(&mut stream).poll_flush(&mut cx),
            std::task::Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            std::pin::Pin::new(&mut stream).poll_write(&mut cx, b"second"),
            std::task::Poll::Ready(Ok(6))
        ));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn v4_flush_and_write_error_clear_pending_plaintext() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let gate = GatedIo::new(true);
        let mut stream = dial_snell_over(
            AnyStream::new(gate.clone()),
            "mock-secret",
            4,
            false,
            "example.test",
            443,
        )
        .await
        .unwrap();

        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        gate.set_allow(false);
        assert!(
            std::pin::Pin::new(&mut stream)
                .poll_write(&mut cx, b"first")
                .is_pending()
        );
        gate.set_allow(true);
        assert!(matches!(
            std::pin::Pin::new(&mut stream).poll_flush(&mut cx),
            std::task::Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            std::pin::Pin::new(&mut stream).poll_write(&mut cx, b"second"),
            std::task::Poll::Ready(Ok(6))
        ));

        gate.set_fail(true);
        assert!(matches!(
            std::pin::Pin::new(&mut stream).poll_write(&mut cx, b"fail"),
            std::task::Poll::Ready(Err(_))
        ));
        gate.set_fail(false);
        assert!(matches!(
            std::pin::Pin::new(&mut stream).poll_write(&mut cx, b"after"),
            std::task::Poll::Ready(Ok(5))
        ));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn legacy_and_v4_pending_flush_retry_same_buffer_send_only_once() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        for version in [3u8, 4u8] {
            let gate = GatedIo::new(true);
            let mut stream = dial_snell_over(
                AnyStream::new(gate.clone()),
                "mock-secret",
                version,
                false,
                "example.test",
                443,
            )
            .await
            .unwrap();

            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            gate.set_allow(false);
            assert!(
                std::pin::Pin::new(&mut stream)
                    .poll_write(&mut cx, b"mock-once")
                    .is_pending(),
                "version={version}"
            );
            gate.set_allow(true);
            assert!(matches!(
                std::pin::Pin::new(&mut stream).poll_flush(&mut cx),
                std::task::Poll::Ready(Ok(()))
            ));
            let wire_len_after_flush = gate.state.lock().unwrap().written.len();

            // Retrying poll_write with the same buffer acknowledges it without duplicating wire bytes.
            assert!(matches!(
                std::pin::Pin::new(&mut stream).poll_write(&mut cx, b"mock-once"),
                std::task::Poll::Ready(Ok(9))
            ));
            assert_eq!(
                gate.state.lock().unwrap().written.len(),
                wire_len_after_flush,
                "version={version} duplicated wire payload on retry after flush"
            );

            // A subsequent distinct write still transmits normally.
            assert!(matches!(
                std::pin::Pin::new(&mut stream).poll_write(&mut cx, b"next"),
                std::task::Poll::Ready(Ok(4))
            ));
            assert!(gate.state.lock().unwrap().written.len() > wire_len_after_flush);
        }
    })
    .await
    .unwrap();
}
