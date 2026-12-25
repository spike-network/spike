use super::*;
use super::{legacy::LegacyCipher, v4_v5::swap_padding};
// RustCrypto stays in the tests as a reference independent of ring.
use aes_gcm::{
    Aes128Gcm,
    aead::{Aead, KeyInit},
};
use chacha20poly1305::ChaCha20Poly1305;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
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

#[derive(Clone)]
struct RecordingIo {
    state: std::sync::Arc<std::sync::Mutex<RecordingIoState>>,
}

struct RecordingIoState {
    rx_chunks: std::collections::VecDeque<Vec<u8>>,
    eof_on_empty: bool,
    read_calls: usize,
    writes: Vec<Vec<u8>>,
    flush_calls: usize,
}

impl RecordingIo {
    fn new(rx_chunks: Vec<Vec<u8>>, eof_on_empty: bool) -> Self {
        Self {
            state: std::sync::Arc::new(std::sync::Mutex::new(RecordingIoState {
                rx_chunks: rx_chunks.into(),
                eof_on_empty,
                read_calls: 0,
                writes: Vec::new(),
                flush_calls: 0,
            })),
        }
    }

    fn read_calls(&self) -> usize {
        self.state.lock().unwrap().read_calls
    }

    fn write_calls(&self) -> usize {
        self.state.lock().unwrap().writes.len()
    }

    fn flush_calls(&self) -> usize {
        self.state.lock().unwrap().flush_calls
    }

    fn writes(&self) -> Vec<Vec<u8>> {
        self.state.lock().unwrap().writes.clone()
    }

    fn push_rx(&self, bytes: Vec<u8>) {
        self.state.lock().unwrap().rx_chunks.push_back(bytes);
    }
}

impl AsyncRead for RecordingIo {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let mut state = self.state.lock().unwrap();
        state.read_calls += 1;
        let Some(front) = state.rx_chunks.front_mut() else {
            return if state.eof_on_empty {
                std::task::Poll::Ready(Ok(()))
            } else {
                std::task::Poll::Pending
            };
        };
        let n = buf.remaining().min(front.len());
        buf.put_slice(&front[..n]);
        if n == front.len() {
            state.rx_chunks.pop_front();
        } else {
            front.drain(..n);
        }
        std::task::Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for RecordingIo {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        self.state.lock().unwrap().writes.push(buf.to_vec());
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        self.state.lock().unwrap().flush_calls += 1;
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

fn encode_v4_server_frames(psk: &[u8], payloads: &[&[u8]]) -> Vec<u8> {
    let salt = *b"server-test-salt";
    let cipher = reference_cipher(psk, &salt);
    let mut nonce = [0u8; NONCE_SIZE];
    let mut wire = Vec::new();
    wire.extend_from_slice(&salt);
    for payload in payloads {
        let mut header = [0u8; HEADER_PLAIN];
        header[0] = 4;
        header[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        wire.extend_from_slice(&cipher.encrypt((&nonce).into(), header.as_ref()).unwrap());
        incr_nonce(&mut nonce);
        if !payload.is_empty() {
            wire.extend_from_slice(&cipher.encrypt((&nonce).into(), *payload).unwrap());
            incr_nonce(&mut nonce);
        }
    }
    wire
}

fn encode_legacy_server_frames(psk: &[u8], version: u8, payloads: &[&[u8]]) -> Vec<u8> {
    let salt = *b"server-test-salt";
    let cipher = LegacyCipher::new(psk, &salt, version).unwrap();
    let mut nonce = [0u8; NONCE_SIZE];
    let mut wire = Vec::new();
    wire.extend_from_slice(&salt);
    for payload in payloads {
        wire.extend_from_slice(
            &cipher
                .seal(&nonce, &(payload.len() as u16).to_be_bytes())
                .unwrap(),
        );
        incr_nonce(&mut nonce);
        if !payload.is_empty() {
            wire.extend_from_slice(&cipher.seal(&nonce, payload).unwrap());
            incr_nonce(&mut nonce);
        }
    }
    wire
}

#[tokio::test]
async fn legacy_and_v4_tcp_coalesce_buffered_frames_in_single_poll_read() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let psk = b"mock-secret";
        for version in [3u8, 4u8] {
            let frames: &[&[u8]] = &[&[RESP_TUNNEL, b'a', b'a'], b"bbb", b"cccc"];
            let wire = if version < 4 {
                encode_legacy_server_frames(psk, version, frames)
            } else {
                encode_v4_server_frames(psk, frames)
            };
            let io = RecordingIo::new(vec![wire], false);
            let mut stream = dial_snell_over(
                AnyStream::new(io.clone()),
                "mock-secret",
                version,
                false,
                "example.test",
                443,
            )
            .await
            .unwrap();

            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            let mut out = [0u8; 64];
            let mut read_buf = tokio::io::ReadBuf::new(&mut out);
            assert!(matches!(
                std::pin::Pin::new(&mut stream).poll_read(&mut cx, &mut read_buf),
                std::task::Poll::Ready(Ok(()))
            ));
            assert_eq!(
                read_buf.filled(),
                b"aabbbcccc",
                "version={version} must coalesce all buffered frames in one poll_read"
            );
            assert_eq!(
                io.read_calls(),
                1,
                "version={version} must not poll transport again after coalescing"
            );

            // Partial trailing frame must return complete frames immediately without blocking.
            let mut partial = if version < 4 {
                encode_legacy_server_frames(psk, version, &[&[RESP_TUNNEL, b'o', b'k'], b"tail"])
            } else {
                encode_v4_server_frames(psk, &[&[RESP_TUNNEL, b'o', b'k'], b"tail"])
            };
            partial.truncate(partial.len() - 3);
            let io = RecordingIo::new(vec![partial], false);
            let mut stream = dial_snell_over(
                AnyStream::new(io.clone()),
                "mock-secret",
                version,
                false,
                "example.test",
                443,
            )
            .await
            .unwrap();
            let mut out = [0u8; 64];
            let mut read_buf = tokio::io::ReadBuf::new(&mut out);
            assert!(matches!(
                std::pin::Pin::new(&mut stream).poll_read(&mut cx, &mut read_buf),
                std::task::Poll::Ready(Ok(()))
            ));
            assert_eq!(read_buf.filled(), b"ok");
            assert_eq!(io.read_calls(), 1);

            // Corrupt second frame must not discard already-decrypted bytes from frame 1.
            let mut corrupt = if version < 4 {
                encode_legacy_server_frames(psk, version, &[&[RESP_TUNNEL, b'o', b'k'], b"bad"])
            } else {
                encode_v4_server_frames(psk, &[&[RESP_TUNNEL, b'o', b'k'], b"bad"])
            };
            let last = corrupt.len() - 1;
            corrupt[last] ^= 0xFF;
            let io = RecordingIo::new(vec![corrupt], false);
            let mut stream = dial_snell_over(
                AnyStream::new(io),
                "mock-secret",
                version,
                false,
                "example.test",
                443,
            )
            .await
            .unwrap();
            let mut out = [0u8; 64];
            let mut read_buf = tokio::io::ReadBuf::new(&mut out);
            assert!(matches!(
                std::pin::Pin::new(&mut stream).poll_read(&mut cx, &mut read_buf),
                std::task::Poll::Ready(Ok(()))
            ));
            assert_eq!(read_buf.filled(), b"ok");
            let mut next = [0u8; 8];
            let mut next_buf = tokio::io::ReadBuf::new(&mut next);
            assert!(matches!(
                std::pin::Pin::new(&mut stream).poll_read(&mut cx, &mut next_buf),
                std::task::Poll::Ready(Err(_))
            ));
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn legacy_v4_and_ech_udp_preserve_frame_boundaries_without_coalescing() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let psk = b"mock-secret";
        let dgram1 = [4, 192, 0, 2, 1, 0, 53, b'1'];
        let dgram2 = [4, 192, 0, 2, 2, 0, 53, b'2'];
        let mut first_with_status = vec![RESP_TUNNEL];
        first_with_status.extend_from_slice(&dgram1);

        // Legacy v3 UDP
        let legacy_wire = encode_legacy_server_frames(psk, 3, &[&first_with_status, &dgram2]);
        let mut legacy = SnellLegacyConn::new_for_udp(
            AnyStream::new(RecordingIo::new(vec![legacy_wire], false)),
            psk,
            3,
        )
        .unwrap();
        legacy.write_udp_header().await.unwrap();
        let mut buf = [0u8; 64];
        let n1 = legacy.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n1], &dgram1);
        let n2 = legacy.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n2], &dgram2);

        // v4 UDP
        let v4_wire = encode_v4_server_frames(psk, &[&first_with_status, &dgram2]);
        let mut v4 = SnellConn::new_for_udp(
            AnyStream::new(RecordingIo::new(vec![v4_wire.clone()], false)),
            psk,
        )
        .unwrap();
        v4.write_udp_header().await.unwrap();
        let n1 = v4.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n1], &dgram1);
        let n2 = v4.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n2], &dgram2);

        // ECH UDP
        let mut ech_udp = ech::EchConn::udp(
            AnyStream::new(RecordingIo::new(vec![v4_wire], false)),
            psk,
            &[0x31; 32],
        )
        .await
        .unwrap();
        let n1 = ech_udp.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n1], &dgram1);
        let n2 = ech_udp.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n2], &dgram2);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn legacy_and_v4_reuse_tx_buffer_and_coalesce_header_and_body() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let psk = b"mock-secret";
        let payload = vec![0x42u8; 512];

        // Legacy v3: handshake salt + header in 1 write, then steady-state TX buffer reuse.
        let io = RecordingIo::new(Vec::new(), false);
        let mut legacy = SnellLegacyConn::new(AnyStream::new(io.clone()), psk, 3).unwrap();
        legacy
            .write_connect_header("example.test", 443, 3)
            .await
            .unwrap();
        assert_eq!(
            io.write_calls(),
            1,
            "legacy handshake must coalesce salt+frame"
        );
        legacy.write_all(&payload).await.unwrap();
        let (ptr1, cap1) = legacy.tx_buf_ptr_and_cap();
        assert!(cap1 >= payload.len() + 2 + TAG_SIZE * 2);
        for _ in 0..4 {
            legacy.write_all(&payload).await.unwrap();
            assert_eq!(
                legacy.tx_buf_ptr_and_cap(),
                (ptr1, cap1),
                "legacy TX buffer must be reused without reallocation"
            );
        }
        assert_eq!(
            io.write_calls(),
            6,
            "1 handshake + 5 coalesced frame writes"
        );
        assert_eq!(
            io.flush_calls(),
            0,
            "steady-state legacy writes must not flush"
        );

        // Verify all legacy frames decrypt cleanly.
        let writes = io.writes();
        let salt: [u8; SALT_SIZE] = writes[0][..SALT_SIZE].try_into().unwrap();
        let cipher = LegacyCipher::new(psk, &salt, 3).unwrap();
        let mut nonce = [0u8; NONCE_SIZE];
        for (idx, chunk) in writes.iter().enumerate() {
            let frame = if idx == 0 { &chunk[SALT_SIZE..] } else { chunk };
            let len_bytes = cipher.open(&nonce, &frame[..2 + TAG_SIZE]).unwrap();
            incr_nonce(&mut nonce);
            let len = u16::from_be_bytes(len_bytes.try_into().unwrap()) as usize;
            let plain = cipher.open(&nonce, &frame[2 + TAG_SIZE..]).unwrap();
            incr_nonce(&mut nonce);
            assert_eq!(plain.len(), len);
            if idx > 0 {
                assert_eq!(plain, payload);
            }
        }

        // v4: handshake salt + header + padding + body in 1 write, then steady-state TX reuse.
        let io = RecordingIo::new(Vec::new(), false);
        let mut v4 = SnellConn::new(AnyStream::new(io.clone()), psk).unwrap();
        v4.write_connect_header("example.test", 443, false)
            .await
            .unwrap();
        assert_eq!(
            io.write_calls(),
            1,
            "v4 handshake must coalesce into 1 write"
        );
        v4.write_all(&payload).await.unwrap();
        let (ptr1, cap1) = v4.tx_buf_ptr_and_cap();
        assert!(cap1 >= HEADER_CIPHER + payload.len() + TAG_SIZE);
        for _ in 0..4 {
            v4.write_all(&payload).await.unwrap();
            assert_eq!(
                v4.tx_buf_ptr_and_cap(),
                (ptr1, cap1),
                "v4 TX buffer must be reused without reallocation"
            );
        }
        assert_eq!(
            io.write_calls(),
            6,
            "1 handshake + 5 coalesced frame writes"
        );
        assert_eq!(io.flush_calls(), 0, "steady-state v4 writes must not flush");

        // Verify all v4 frames decrypt cleanly under reference Aes128Gcm.
        let writes = io.writes();
        let salt: [u8; SALT_SIZE] = writes[0][..SALT_SIZE].try_into().unwrap();
        let cipher = reference_cipher(psk, &salt);
        let mut nonce = [0u8; NONCE_SIZE];
        for (idx, chunk) in writes.iter().enumerate() {
            let frame = if idx == 0 { &chunk[SALT_SIZE..] } else { chunk };
            let header = cipher
                .decrypt((&nonce).into(), &frame[..HEADER_CIPHER])
                .unwrap();
            incr_nonce(&mut nonce);
            let padding_len = u16::from_be_bytes([header[3], header[4]]) as usize;
            let payload_len = u16::from_be_bytes([header[5], header[6]]) as usize;
            let mut body = frame[HEADER_CIPHER..].to_vec();
            let (pad, body_cipher) = body.split_at_mut(padding_len);
            swap_padding(pad, body_cipher);
            let plain = cipher
                .decrypt((&nonce).into(), body_cipher.as_ref())
                .unwrap();
            incr_nonce(&mut nonce);
            assert_eq!(plain.len(), payload_len);
            if idx > 0 {
                assert_eq!(plain, payload);
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ech_derives_argon2_once_and_does_not_flush_per_data_frame() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let psk = b"mock-secret";
        let exporter = [0x31u8; 32];

        // TCP ECH (reuse = true): 1 Argon2id derivation, 1 handshake flush, 0 per-frame flushes.
        let io = RecordingIo::new(Vec::new(), false);
        v4_v5::reset_test_kdf_calls();
        let mut conn = ech::EchConn::connect(
            AnyStream::new(io.clone()),
            psk,
            &exporter,
            "example.test",
            443,
            true,
        )
        .await
        .unwrap();
        assert_eq!(
            v4_v5::test_kdf_calls(),
            1,
            "ECH connect must derive Argon2id key exactly once"
        );
        assert_eq!(io.write_calls(), 1, "ECH first flight must be one write");
        assert_eq!(
            io.flush_calls(),
            1,
            "ECH connect must flush once after first flight"
        );

        for chunk in [b"frame-1", b"frame-2", b"frame-3", b"frame-4"] {
            conn.write_all(chunk).await.unwrap();
        }
        assert_eq!(io.write_calls(), 5);
        assert_eq!(
            io.flush_calls(),
            1,
            "ECH steady-state data writes must not flush per frame"
        );

        conn.flush().await.unwrap();
        assert_eq!(io.flush_calls(), 2, "explicit poll_flush must flush raw");

        conn.shutdown().await.unwrap();
        assert_eq!(
            io.write_calls(),
            6,
            "reuse shutdown must emit zero close frame"
        );
        assert_eq!(io.flush_calls(), 3, "reuse shutdown must flush close frame");

        // Complete server reply + zero close frame, then verify reuse handshake flushes once
        // without running Argon2id again for TX.
        let reply_and_close = encode_v4_server_frames(psk, &[b"\0ok", &[]]);
        io.push_rx(reply_and_close);
        let mut reply = [0u8; 2];
        conn.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok");
        conn.finish_reuse().await.unwrap();
        assert_eq!(
            v4_v5::test_kdf_calls(),
            2,
            "1 TX KDF + 1 RX KDF across full ECH session"
        );

        conn.begin_reuse("other.example.test", 443).await.unwrap();
        assert_eq!(v4_v5::test_kdf_calls(), 2, "reuse must not re-run Argon2id");
        assert_eq!(io.flush_calls(), 4, "begin_reuse must flush connect header");
        conn.write_all(b"reused-1").await.unwrap();
        conn.write_all(b"reused-2").await.unwrap();
        assert_eq!(
            io.flush_calls(),
            4,
            "steady-state writes after reuse must not flush per frame"
        );

        // UDP ECH: single Argon2id derivation and no per-packet flush.
        let udp_io = RecordingIo::new(Vec::new(), false);
        v4_v5::reset_test_kdf_calls();
        let mut udp = ech::EchConn::udp(AnyStream::new(udp_io.clone()), psk, &exporter)
            .await
            .unwrap();
        assert_eq!(v4_v5::test_kdf_calls(), 1);
        assert_eq!(udp_io.write_calls(), 1);
        assert_eq!(udp_io.flush_calls(), 1);
        udp.write_all(b"udp-1").await.unwrap();
        udp.write_all(b"udp-2").await.unwrap();
        assert_eq!(udp_io.write_calls(), 3);
        assert_eq!(udp_io.flush_calls(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ech_begin_reuse_clears_flushed_write_plain() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let psk = b"mock-secret";
        let exporter = [0x31u8; 32];
        let io = RecordingIo::new(Vec::new(), false);
        let mut conn = ech::EchConn::connect(
            AnyStream::new(io.clone()),
            psk,
            &exporter,
            "example.test",
            443,
            true,
        )
        .await
        .unwrap();

        // Write a payload, shut down, complete server close, then reuse and write
        // the exact same bytes on the reused stream — it must transmit on the wire.
        conn.write_all(b"same-payload").await.unwrap();
        conn.shutdown().await.unwrap();
        io.push_rx(encode_v4_server_frames(psk, &[b"\0ok", &[]]));
        let mut reply = [0u8; 2];
        conn.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok");
        conn.finish_reuse().await.unwrap();

        conn.begin_reuse("reused.example.test", 443).await.unwrap();
        let writes_before = io.write_calls();
        conn.write_all(b"same-payload").await.unwrap();
        assert_eq!(
            io.write_calls(),
            writes_before + 1,
            "reused stream must transmit payload instead of treating it as previously flushed"
        );
    })
    .await
    .unwrap();
}

#[cfg(feature = "bench-internals")]
#[test]
fn v4_bench_roundtrip_matches_payload_bytes() {
    let payload = vec![0xA5u8; MAX_PAYLOAD];
    let frames = 8;
    let wire = v4_v5::bench::wire_frames(&payload, frames);
    assert_eq!(
        v4_v5::bench::encode_frames(&payload, frames),
        payload.len() * frames
    );
    assert_eq!(v4_v5::bench::decode_frames(wire), payload.len() * frames);
}
