use super::*;
use tokio::io::AsyncReadExt;

const LEGACY_STREAM_METHODS: [SsMethod; 11] = [
    SsMethod::Rc4,
    SsMethod::Rc4Md5,
    SsMethod::Aes128Cfb,
    SsMethod::Aes192Cfb,
    SsMethod::Aes256Cfb,
    SsMethod::Aes128Ctr,
    SsMethod::Aes192Ctr,
    SsMethod::Aes256Ctr,
    SsMethod::Salsa20,
    SsMethod::Chacha20,
    SsMethod::Chacha20Ietf,
];

#[test]
fn method_parse() {
    assert_eq!(
        SsMethod::parse("chacha20-ietf-poly1305").unwrap(),
        SsMethod::Chacha20IetfPoly1305
    );
    assert_eq!(SsMethod::parse("rc4").unwrap(), SsMethod::Rc4);
    assert_eq!(SsMethod::parse("rc4-md5").unwrap(), SsMethod::Rc4Md5);
    assert_eq!(SsMethod::parse("none").unwrap(), SsMethod::None);
    assert_eq!(SsMethod::None.key_len(), 0);
    assert_eq!(SsMethod::None.salt_len(), 0);
}

#[test]
fn all_surge_legacy_methods_are_classified_as_stream_ciphers() {
    for method in LEGACY_STREAM_METHODS {
        assert!(method.is_stream(), "{method:?}");
        assert!(stream_iv_len(method) <= 16, "{method:?}");
        assert_eq!(
            stream_key(method, "mock-secret").unwrap().len(),
            method.key_len(),
            "{method:?}"
        );
    }
}

#[test]
fn legacy_stream_udp_roundtrips_every_supported_method() {
    for method in LEGACY_STREAM_METHODS {
        let crypto = SsStreamUdp::new(method, "mock-secret").unwrap();
        let packet = crypto
            .seal("origin.example.test", 5353, b"legacy-udp")
            .unwrap();
        let (host, port, payload) = crypto.open(&packet).unwrap();
        assert_eq!(host, "origin.example.test", "{method:?}");
        assert_eq!(port, 5353, "{method:?}");
        assert_eq!(payload, b"legacy-udp", "{method:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn legacy_stream_tcp_is_continuous_and_reads_fragmented_response_iv() {
    for method in LEGACY_STREAM_METHODS {
        let (client, mut server) = tokio::io::duplex(4096);
        let client_task = tokio::spawn(async move {
            dial_ss_over(
                AnyStream::new(client),
                method,
                "mock-secret",
                "origin.example.test",
                443,
            )
            .await
            .unwrap()
        });

        let key = stream_key(method, "mock-secret").unwrap();
        let iv_len = stream_iv_len(method);
        let mut request_iv = vec![0u8; iv_len];
        server.read_exact(&mut request_iv).await.unwrap();
        let expected_address = encode_addr("origin.example.test", 443).unwrap();
        let mut encrypted_address = vec![0u8; expected_address.len()];
        server.read_exact(&mut encrypted_address).await.unwrap();
        let mut request_cipher =
            StreamCipher::new(method, &key, &request_iv, Direction::Decrypt).unwrap();
        request_cipher.apply_keystream(&mut encrypted_address);
        assert_eq!(encrypted_address, expected_address, "{method:?}");

        let mut tunnel = client_task.await.unwrap();
        tunnel.write_all(b"PING").await.unwrap();
        tunnel.flush().await.unwrap();
        let mut encrypted_ping = [0u8; 4];
        server.read_exact(&mut encrypted_ping).await.unwrap();
        request_cipher.apply_keystream(&mut encrypted_ping);
        assert_eq!(&encrypted_ping, b"PING", "{method:?}");

        let response_iv = vec![0x5a; iv_len];
        let mut encrypted_pong = b"PONG".to_vec();
        StreamCipher::new(method, &key, &response_iv, Direction::Encrypt)
            .unwrap()
            .apply_keystream(&mut encrypted_pong);
        for byte in response_iv.into_iter().chain(encrypted_pong) {
            server.write_all(&[byte]).await.unwrap();
            tokio::task::yield_now().await;
        }
        let mut pong = [0u8; 4];
        tunnel.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"PONG", "{method:?}");
    }
}

#[tokio::test]
async fn none_method_relays_plaintext() {
    // Client and server halves share one duplex; the none handshake writes
    // the address in plaintext and both directions flow unencrypted.
    let (client, server) = tokio::io::duplex(4096);
    let client_task = tokio::spawn(async move {
        dial_ss_over(
            AnyStream::new(client),
            SsMethod::None,
            "",
            "origin.test",
            443,
        )
        .await
    });
    let mut server_half = AnyStream::new(server);
    let mut addr = Vec::new();
    server_half.read_buf(&mut addr).await.unwrap();
    let (host, port, used) = parse_addr(&addr).unwrap();
    assert_eq!(host, "origin.test");
    assert_eq!(port, 443);
    assert_eq!(used, addr.len());
    let stream = client_task.await.unwrap().unwrap();
    drop(stream);
}

#[test]
fn stream_cipher_roundtrip() {
    for method in [SsMethod::Rc4, SsMethod::Rc4Md5] {
        let key = stream_key(method, "password").unwrap();
        let iv = vec![1u8; stream_iv_len(method)];
        let mut enc = StreamCipher::new(method, &key, &iv, Direction::Encrypt).unwrap();
        let mut dec = StreamCipher::new(method, &key, &iv, Direction::Decrypt).unwrap();
        let plaintext = b"the quick brown fox jumps over the lazy dog";
        let mut ciphertext = plaintext.to_vec();
        enc.apply_keystream(&mut ciphertext);
        assert_ne!(ciphertext, plaintext, "rc4 must change the bytes");
        let mut round = ciphertext.clone();
        dec.apply_keystream(&mut round);
        assert_eq!(round, plaintext);
    }
}

#[test]
fn cfb192_cipher_roundtrip() {
    let key = evp_bytes_to_key(b"password", 24);
    let iv = vec![9u8; 16];
    let mut enc = StreamCipher::new(SsMethod::Aes192Cfb, &key, &iv, Direction::Encrypt).unwrap();
    let mut dec = StreamCipher::new(SsMethod::Aes192Cfb, &key, &iv, Direction::Decrypt).unwrap();
    let plaintext = b"cfb192 roundtrip payload";
    let mut ciphertext = plaintext.to_vec();
    enc.apply_keystream(&mut ciphertext);
    assert_ne!(ciphertext, plaintext);
    let mut round = ciphertext.clone();
    dec.apply_keystream(&mut round);
    assert_eq!(round, plaintext);
}

#[test]
fn ctr192_cipher_roundtrip() {
    let key = evp_bytes_to_key(b"password", 24);
    let iv = vec![6u8; 16];
    let mut enc = StreamCipher::new(SsMethod::Aes192Ctr, &key, &iv, Direction::Encrypt).unwrap();
    let mut dec = StreamCipher::new(SsMethod::Aes192Ctr, &key, &iv, Direction::Decrypt).unwrap();
    let plaintext = b"ctr192 roundtrip payload";
    let mut ciphertext = plaintext.to_vec();
    enc.apply_keystream(&mut ciphertext);
    assert_ne!(ciphertext, plaintext);
    let mut round = ciphertext.clone();
    dec.apply_keystream(&mut round);
    assert_eq!(round, plaintext);
}

#[test]
fn chacha20_ietf_cipher_roundtrip() {
    let key = evp_bytes_to_key(b"password", 32);
    let iv = vec![7u8; 12];
    let mut enc = StreamCipher::new(SsMethod::Chacha20Ietf, &key, &iv, Direction::Encrypt).unwrap();
    let mut dec = StreamCipher::new(SsMethod::Chacha20Ietf, &key, &iv, Direction::Decrypt).unwrap();
    let plaintext = b"chacha20-ietf roundtrip payload";
    let mut ciphertext = plaintext.to_vec();
    enc.apply_keystream(&mut ciphertext);
    assert_ne!(ciphertext, plaintext);
    let mut round = ciphertext.clone();
    dec.apply_keystream(&mut round);
    assert_eq!(round, plaintext);
}

#[test]
fn chacha20_cipher_roundtrip() {
    let key = evp_bytes_to_key(b"password", 32);
    let iv = vec![4u8; 8];
    let mut enc = StreamCipher::new(SsMethod::Chacha20, &key, &iv, Direction::Encrypt).unwrap();
    let mut dec = StreamCipher::new(SsMethod::Chacha20, &key, &iv, Direction::Decrypt).unwrap();
    let plaintext = b"chacha20 roundtrip payload";
    let mut ciphertext = plaintext.to_vec();
    enc.apply_keystream(&mut ciphertext);
    assert_ne!(ciphertext, plaintext);
    let mut round = ciphertext.clone();
    dec.apply_keystream(&mut round);
    assert_eq!(round, plaintext);
}

#[test]
fn salsa20_cipher_roundtrip() {
    let key = evp_bytes_to_key(b"password", 32);
    let iv = vec![2u8; 8];
    let mut enc = StreamCipher::new(SsMethod::Salsa20, &key, &iv, Direction::Encrypt).unwrap();
    let mut dec = StreamCipher::new(SsMethod::Salsa20, &key, &iv, Direction::Decrypt).unwrap();
    let plaintext = b"salsa20 roundtrip payload";
    let mut ciphertext = plaintext.to_vec();
    enc.apply_keystream(&mut ciphertext);
    assert_ne!(ciphertext, plaintext);
    let mut round = ciphertext.clone();
    dec.apply_keystream(&mut round);
    assert_eq!(round, plaintext);
}

#[test]
fn ctr256_cipher_roundtrip() {
    let key = evp_bytes_to_key(b"password", 32);
    let iv = vec![8u8; 16];
    let mut enc = StreamCipher::new(SsMethod::Aes256Ctr, &key, &iv, Direction::Encrypt).unwrap();
    let mut dec = StreamCipher::new(SsMethod::Aes256Ctr, &key, &iv, Direction::Decrypt).unwrap();
    let plaintext = b"ctr256 roundtrip payload";
    let mut ciphertext = plaintext.to_vec();
    enc.apply_keystream(&mut ciphertext);
    assert_ne!(ciphertext, plaintext);
    let mut round = ciphertext.clone();
    dec.apply_keystream(&mut round);
    assert_eq!(round, plaintext);
}

#[test]
fn cfb256_cipher_roundtrip() {
    let key = evp_bytes_to_key(b"password", 32);
    let iv = vec![5u8; 16];
    let mut enc = StreamCipher::new(SsMethod::Aes256Cfb, &key, &iv, Direction::Encrypt).unwrap();
    let mut dec = StreamCipher::new(SsMethod::Aes256Cfb, &key, &iv, Direction::Decrypt).unwrap();
    let plaintext = b"cfb256 roundtrip payload";
    let mut ciphertext = plaintext.to_vec();
    enc.apply_keystream(&mut ciphertext);
    assert_ne!(ciphertext, plaintext);
    let mut round = ciphertext.clone();
    dec.apply_keystream(&mut round);
    assert_eq!(round, plaintext);
}

#[test]
fn ctr_cipher_roundtrip() {
    let key = evp_bytes_to_key(b"password", 16);
    let iv = vec![3u8; 16];
    let mut enc = StreamCipher::new(SsMethod::Aes128Ctr, &key, &iv, Direction::Encrypt).unwrap();
    let mut dec = StreamCipher::new(SsMethod::Aes128Ctr, &key, &iv, Direction::Decrypt).unwrap();
    let plaintext = b"ctr mode roundtrip test payload";
    let mut ciphertext = plaintext.to_vec();
    enc.apply_keystream(&mut ciphertext);
    assert_ne!(ciphertext, plaintext);
    let mut round = ciphertext.clone();
    dec.apply_keystream(&mut round);
    assert_eq!(round, plaintext);
}

#[test]
fn cfb_cipher_roundtrip() {
    let key = evp_bytes_to_key(b"password", 16);
    let iv = vec![7u8; 16];
    let mut enc = StreamCipher::new(SsMethod::Aes128Cfb, &key, &iv, Direction::Encrypt).unwrap();
    let mut dec = StreamCipher::new(SsMethod::Aes128Cfb, &key, &iv, Direction::Decrypt).unwrap();
    let plaintext = b"cfb mode roundtrip test payload";
    let mut ciphertext = plaintext.to_vec();
    enc.apply_keystream(&mut ciphertext);
    assert_ne!(ciphertext, plaintext);
    let mut round = ciphertext.clone();
    dec.apply_keystream(&mut round);
    assert_eq!(round, plaintext);
}

#[test]
fn encrypt_decrypt_roundtrip() {
    let method = SsMethod::Chacha20IetfPoly1305;
    let key = vec![7u8; 32];
    let mut enc = AeadCipher::new(method, &key).unwrap();
    let mut dec = AeadCipher::new(method, &key).unwrap();
    let plain = b"hello shadowsocks";
    let ct = encrypt_chunk(&mut enc, plain, MAX_PAYLOAD).unwrap();

    let len_frame = LEN_SIZE + TAG_LEN;
    let n0 = dec.next_nonce();
    let len_pt = dec.open(n0, &ct[..len_frame]).unwrap();
    let plen = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
    let body = &ct[len_frame..len_frame + plen + TAG_LEN];
    let n1 = dec.next_nonce();
    let out = dec.open(n1, body).unwrap();
    assert_eq!(out, plain);
}

#[test]
fn aead2017_response_uses_server_salt() {
    let method = SsMethod::Aes128Gcm;
    let password = "interop-password";
    let master = evp_bytes_to_key(password.as_bytes(), method.key_len());
    let response_salt = vec![0x5au8; method.salt_len()];
    let key_len = method.key_len();
    let response_key = hkdf_sha1_ss(&master, &response_salt, key_len).unwrap();
    let mut response_cipher = AeadCipher::new(method, &response_key[..key_len]).unwrap();
    let response = encrypt_chunk(&mut response_cipher, b"reference-response", MAX_PAYLOAD).unwrap();
    let (transport, _peer) = tokio::io::duplex(64);
    let mut stream = SsStream {
        stream: AnyStream::new(transport),
        enc: AeadCipher::new(method, &[0u8; 16]).unwrap(),
        dec: SsDecryptor::Aead2017Pending {
            method,
            master,
            salt_len: method.salt_len(),
            request_salt: vec![0x11u8; method.salt_len()],
        },
        max_payload: MAX_PAYLOAD,
        rx_raw: [response_salt, response].concat().as_slice().into(),
        pending_payload_len: None,
        plain_len: 0,
        read_error: None,
        tx_cipher: Vec::new(),
        tx_pos: 0,
        tx_plain: None,
        tx_flushed_plain: None,
    };

    stream.pump_decrypt().unwrap();
    assert_eq!(stream.plain_len, b"reference-response".len());
    assert_eq!(&stream.rx_raw[..stream.plain_len], b"reference-response");
}

#[test]
fn ss2022_response_initializes_lazily_after_client_write() {
    let method = SsMethod::Blake3Aes128Gcm;
    let psk = vec![0u8; method.key_len()];
    let request_salt = vec![0x11u8; method.salt_len()];
    let response_salt = vec![0x22u8; method.salt_len()];
    let response_key = blake3_session_subkey(&psk, &response_salt);
    let mut response_cipher = AeadCipher::new(method, &response_key[..method.key_len()]).unwrap();
    let payload = b"reference-response";
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut header = Vec::new();
    header.push(1);
    header.extend_from_slice(&timestamp.to_be_bytes());
    header.extend_from_slice(&request_salt);
    header.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    let header_nonce = response_cipher.next_nonce();
    let encrypted_header = response_cipher.seal(header_nonce, &header).unwrap();
    let payload_nonce = response_cipher.next_nonce();
    let encrypted_payload = response_cipher.seal(payload_nonce, payload).unwrap();
    let (transport, _peer) = tokio::io::duplex(64);
    let mut stream = SsStream {
        stream: AnyStream::new(transport),
        enc: AeadCipher::new(method, &[0u8; 16]).unwrap(),
        dec: SsDecryptor::Aead2022Pending {
            method,
            psk,
            request_salt,
        },
        max_payload: MAX_PAYLOAD_2022,
        rx_raw: [response_salt, encrypted_header, encrypted_payload]
            .concat()
            .as_slice()
            .into(),
        pending_payload_len: None,
        plain_len: 0,
        read_error: None,
        tx_cipher: Vec::new(),
        tx_pos: 0,
        tx_plain: None,
        tx_flushed_plain: None,
    };

    stream.pump_decrypt().unwrap();
    assert_eq!(stream.plain_len, payload.len());
    assert_eq!(&stream.rx_raw[..stream.plain_len], &payload[..]);
}

#[tokio::test]
async fn write_waits_until_ciphertext_reaches_the_transport() {
    let method = SsMethod::Aes128Gcm;
    let (transport, mut peer) = tokio::io::duplex(1);
    let mut stream = SsStream {
        stream: AnyStream::new(transport),
        enc: AeadCipher::new(method, &[0u8; 16]).unwrap(),
        dec: SsDecryptor::Ready(Box::new(AeadCipher::new(method, &[0u8; 16]).unwrap())),
        max_payload: MAX_PAYLOAD,
        rx_raw: BytesMut::new(),
        pending_payload_len: None,
        plain_len: 0,
        read_error: None,
        tx_cipher: Vec::new(),
        tx_pos: 0,
        tx_plain: None,
        tx_flushed_plain: None,
    };
    let writer = tokio::spawn(async move {
        stream.write_all(b"x").await.unwrap();
    });

    let mut wire = vec![0u8; LEN_SIZE + TAG_LEN + 1 + TAG_LEN];
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        peer.read_exact(&mut wire),
    )
    .await
    .expect("ciphertext flush stalled")
    .unwrap();
    writer.await.unwrap();
}

#[tokio::test]
async fn read_decrypts_payload_frames_in_the_receive_buffer() {
    let method = SsMethod::Aes128Gcm;
    let (transport, mut peer) = tokio::io::duplex(1024);
    let mut stream = SsStream {
        stream: AnyStream::new(transport),
        enc: AeadCipher::new(method, &[0u8; 16]).unwrap(),
        dec: SsDecryptor::Ready(Box::new(AeadCipher::new(method, &[0u8; 16]).unwrap())),
        max_payload: MAX_PAYLOAD,
        rx_raw: BytesMut::new(),
        pending_payload_len: None,
        plain_len: 0,
        read_error: None,
        tx_cipher: Vec::new(),
        tx_pos: 0,
        tx_plain: None,
        tx_flushed_plain: None,
    };
    let mut enc = AeadCipher::new(method, &[0u8; 16]).unwrap();
    let ct = encrypt_chunk(&mut enc, b"payload-bytes", MAX_PAYLOAD).unwrap();
    peer.write_all(&ct).await.unwrap();

    let mut got = vec![0u8; 13];
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        stream.read_exact(&mut got),
    )
    .await
    .expect("read stalled")
    .unwrap();
    assert_eq!(&got, b"payload-bytes");
}

#[tokio::test]
async fn read_reassembles_frames_split_across_polls() {
    let method = SsMethod::Aes128Gcm;
    // 1-byte buffer: every poll sees only a sliver of the ciphertext.
    let (transport, mut peer) = tokio::io::duplex(1);
    let mut stream = SsStream {
        stream: AnyStream::new(transport),
        enc: AeadCipher::new(method, &[0u8; 16]).unwrap(),
        dec: SsDecryptor::Ready(Box::new(AeadCipher::new(method, &[0u8; 16]).unwrap())),
        max_payload: MAX_PAYLOAD,
        rx_raw: BytesMut::new(),
        pending_payload_len: None,
        plain_len: 0,
        read_error: None,
        tx_cipher: Vec::new(),
        tx_pos: 0,
        tx_plain: None,
        tx_flushed_plain: None,
    };
    let mut enc = AeadCipher::new(method, &[0u8; 16]).unwrap();
    let mut ct = encrypt_chunk(&mut enc, b"first-frame", MAX_PAYLOAD).unwrap();
    ct.extend_from_slice(&encrypt_chunk(&mut enc, b"second", MAX_PAYLOAD).unwrap());
    let writer = tokio::spawn(async move {
        peer.write_all(&ct).await.unwrap();
    });

    let mut got = vec![0u8; 11 + 6];
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stream.read_exact(&mut got),
    )
    .await
    .expect("split-frame read stalled")
    .unwrap();
    assert_eq!(&got[..11], b"first-frame");
    assert_eq!(&got[11..], b"second");
    writer.await.unwrap();
}

#[tokio::test]
async fn read_skips_empty_payload_frames() {
    let method = SsMethod::Aes128Gcm;
    let (transport, mut peer) = tokio::io::duplex(64);
    let mut stream = SsStream {
        stream: AnyStream::new(transport),
        enc: AeadCipher::new(method, &[0u8; 16]).unwrap(),
        dec: SsDecryptor::Ready(Box::new(AeadCipher::new(method, &[0u8; 16]).unwrap())),
        max_payload: MAX_PAYLOAD,
        rx_raw: BytesMut::new(),
        pending_payload_len: None,
        plain_len: 0,
        read_error: None,
        tx_cipher: Vec::new(),
        tx_pos: 0,
        tx_plain: None,
        tx_flushed_plain: None,
    };
    let mut enc = AeadCipher::new(method, &[0u8; 16]).unwrap();
    let mut ct = encrypt_chunk(&mut enc, b"before", MAX_PAYLOAD).unwrap();
    ct.extend_from_slice(&encrypt_chunk(&mut enc, b"", MAX_PAYLOAD).unwrap());
    ct.extend_from_slice(&encrypt_chunk(&mut enc, b"after", MAX_PAYLOAD).unwrap());
    let writer = tokio::spawn(async move {
        peer.write_all(&ct).await.unwrap();
    });

    let mut got = vec![0u8; 6 + 5];
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stream.read_exact(&mut got),
    )
    .await
    .expect("read across an empty frame stalled")
    .unwrap();
    assert_eq!(&got[..6], b"before");
    assert_eq!(&got[6..], b"after");
    writer.await.unwrap();
}

#[test]
fn xchacha20_roundtrip() {
    // TCP chunk path
    let method = SsMethod::XChacha20IetfPoly1305;
    let key = vec![7u8; 32];
    let mut enc = AeadCipher::new(method, &key).unwrap();
    let mut dec = AeadCipher::new(method, &key).unwrap();
    let plain = b"hello xchacha20";
    let ct = encrypt_chunk(&mut enc, plain, MAX_PAYLOAD).unwrap();

    let len_frame = LEN_SIZE + TAG_LEN;
    let n0 = dec.next_nonce();
    let len_pt = dec.open(n0, &ct[..len_frame]).unwrap();
    let plen = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
    let body = &ct[len_frame..len_frame + plen + TAG_LEN];
    let n1 = dec.next_nonce();
    let out = dec.open(n1, body).unwrap();
    assert_eq!(out, plain);

    // 2017 UDP path
    let udp = SsAead2017Udp::new(method, "secret");
    let wire = udp.seal("8.8.8.8", 53, b"dns").unwrap();
    let (h, p, data) = udp.open(&wire).unwrap();
    assert_eq!(h, "8.8.8.8");
    assert_eq!(p, 53);
    assert_eq!(data, b"dns");
}

#[test]
fn xchacha20_parse_and_key_len() {
    assert_eq!(
        SsMethod::parse("xchacha20-ietf-poly1305").unwrap(),
        SsMethod::XChacha20IetfPoly1305
    );
    assert_eq!(SsMethod::XChacha20IetfPoly1305.key_len(), 32);
    assert!(!SsMethod::XChacha20IetfPoly1305.is_2022());
}

#[test]
fn ss2022_multi_user_keys_parse_and_eih_roundtrips() {
    // serverKey:userKey, both base64 of 16 zero bytes (aes-128-gcm).
    let password = "AAAAAAAAAAAAAAAAAAAAAA==:AAAAAAAAAAAAAAAAAAAAAA==";
    let keys = decode_ss2022_keys(password, 16).unwrap();
    assert!(keys.user.is_some());

    // EIH must be recoverable the way the server does it:
    // decrypt with AES(blake3("shadowsocks 2022 identity subkey", server||salt)).
    let salt = [7u8; 16];
    let eih = ss2022_eih(&keys.server, &salt, keys.user.as_ref().unwrap()).unwrap();
    let mut material = Vec::with_capacity(32);
    material.extend_from_slice(&keys.server);
    material.extend_from_slice(&salt);
    let subkey = blake3::derive_key("shadowsocks 2022 identity subkey", &material);
    let cipher = AesEcb::new(&subkey[..16]).unwrap();
    let recovered = cipher.decrypt_block(&eih);
    assert_eq!(recovered, ss2022_identity_hash(keys.user.as_ref().unwrap()));

    // Raw single-key password still parses as a plain server key.
    let single = decode_ss2022_keys("AAAAAAAAAAAAAAAAAAAAAA==", 16).unwrap();
    assert!(single.user.is_none());
}

#[test]
fn ss2022_multi_user_udp_packet_has_identity_header() {
    let password = "AAAAAAAAAAAAAAAAAAAAAA==:AAAAAAAAAAAAAAAAAAAAAA==";
    let mut s = Ss2022UdpSession::new(SsMethod::Blake3Aes128Gcm, password).unwrap();
    let pkt = s.seal("1.2.3.4", 53, b"dns").unwrap();
    let addr_len = 1 + 4 + 2;
    // enc_sep(16) + eih(16) + AEAD(1+8+2+addr+3)
    assert_eq!(pkt.len(), 16 + 16 + TAG_LEN + 1 + 8 + 2 + addr_len + 3);
    // First two blocks are both AES-ECB(serverKey) encrypted; identity
    // block must differ from the separator block.
    assert_ne!(&pkt[..16], &pkt[16..32]);

    // chacha20-2022 rejects multi-user.
    assert!(
        Ss2022UdpSession::new(
            SsMethod::Blake3Chacha20Poly1305,
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        )
        .is_err()
    );
}

#[test]
fn ss2022_udp_aes_client_packet_shape() {
    // 16-byte PSK base64
    let psk = "AAAAAAAAAAAAAAAAAAAAAA=="; // 16 zero bytes
    let mut s = Ss2022UdpSession::new(SsMethod::Blake3Aes128Gcm, psk).unwrap();
    let pkt = s.seal("1.2.3.4", 53, b"dns").unwrap();
    assert!(pkt.len() > 16 + 16);
    // 16-byte AES-ECB session header, then AEAD(body) with
    // body = client(1) + ts(8) + padding-len(2) + addr(7) + payload(3)
    let addr_len = 1 + 4 + 2; // ATYP + IPv4 + port
    assert_eq!(pkt.len(), 16 + TAG_LEN + 1 + 8 + 2 + addr_len + 3);
}

#[test]
fn ss2022_udp_open_reuses_and_rekeys_the_server_cipher() {
    let mut client =
        Ss2022UdpSession::new(SsMethod::Blake3Aes128Gcm, "AAAAAAAAAAAAAAAAAAAAAA==").unwrap();
    let psk = client.psk.clone();
    let client_sid = client.session_id;
    let ecb = AesEcb::new(&psk).unwrap();
    let make_server_packet = |server_sid: [u8; 8], pid: u64| {
        let subkey = blake3_session_subkey(&psk, &server_sid);
        let cipher = Ss2022UdpCipher::new(SsMethod::Blake3Aes128Gcm, &subkey).unwrap();
        let mut sep = [0u8; 16];
        sep[..8].copy_from_slice(&server_sid);
        sep[8..].copy_from_slice(&pid.to_be_bytes());
        let mut body = Vec::new();
        body.push(1u8); // server
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        body.extend_from_slice(&timestamp.to_be_bytes());
        body.extend_from_slice(&client_sid);
        body.extend_from_slice(&0u16.to_be_bytes()); // no padding
        body.extend_from_slice(&encode_addr("9.9.9.9", 53).unwrap());
        body.extend_from_slice(b"pong");
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&sep[4..16]);
        let ct = cipher.seal(&nonce, &body).unwrap();
        let mut out = ecb.encrypt_block(&sep).to_vec();
        out.extend_from_slice(&ct);
        out
    };

    let sid_a = [7u8; 8];
    let (h, p, data) = client.open(&make_server_packet(sid_a, 0)).unwrap();
    assert_eq!(
        (h.as_str(), p, data.as_slice()),
        ("9.9.9.9", 53, b"pong".as_slice())
    );
    assert!(
        client
            .server_sessions
            .iter()
            .any(|session| session.session_id == sid_a && session.cipher.is_some())
    );
    // Same server session: cached cipher is reused.
    client.open(&make_server_packet(sid_a, 1)).unwrap();
    // Server restart or second backend: new session_id caches its own cipher
    // without evicting the first session's cached cipher.
    let sid_b = [9u8; 8];
    let (h, _, _) = client.open(&make_server_packet(sid_b, 0)).unwrap();
    assert_eq!(h, "9.9.9.9");
    assert_eq!(client.server_sessions.len(), 2);
    // Interleaved packets across both server sessions reuse per-session cached
    // ciphers and never trigger unknown-session rate limiting.
    for pid in 2..14 {
        client.open(&make_server_packet(sid_a, pid)).unwrap();
        client.open(&make_server_packet(sid_b, pid)).unwrap();
    }
}

#[test]
fn ss2022_udp_validates_response_metadata_before_replay_commit() {
    let mut client =
        Ss2022UdpSession::new(SsMethod::Blake3Aes128Gcm, "AAAAAAAAAAAAAAAAAAAAAA==").unwrap();
    let psk = client.psk.clone();
    let client_sid = client.session_id;
    let ecb = AesEcb::new(&psk).unwrap();
    let make_server_packet =
        |server_sid: [u8; 8], pid: u64, timestamp: u64, response_sid: [u8; 8], tail: &[u8]| {
            let subkey = blake3_session_subkey(&psk, &server_sid);
            let cipher = Ss2022UdpCipher::new(SsMethod::Blake3Aes128Gcm, &subkey).unwrap();
            let mut sep = [0u8; 16];
            sep[..8].copy_from_slice(&server_sid);
            sep[8..].copy_from_slice(&pid.to_be_bytes());
            let mut body = Vec::new();
            body.push(1u8);
            body.extend_from_slice(&timestamp.to_be_bytes());
            body.extend_from_slice(&response_sid);
            body.extend_from_slice(tail);
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&sep[4..16]);
            let mut packet = ecb.encrypt_block(&sep).to_vec();
            packet.extend_from_slice(&cipher.seal(&nonce, &body).unwrap());
            packet
        };
    let mut valid_tail = 0u16.to_be_bytes().to_vec();
    valid_tail.extend_from_slice(&encode_addr("203.0.113.10", 53).unwrap());
    valid_tail.extend_from_slice(b"pong");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let sid_a = [7u8; 8];

    let packet = make_server_packet(sid_a, 0, now, client_sid, &valid_tail);
    client.open(&packet).unwrap();
    assert!(client.open(&packet).is_err(), "duplicate packet must fail");
    client
        .open(&make_server_packet(sid_a, 2, now, client_sid, &valid_tail))
        .unwrap();
    client
        .open(&make_server_packet(sid_a, 1, now, client_sid, &valid_tail))
        .unwrap();
    assert!(
        client
            .open(&make_server_packet(sid_a, 1, now, client_sid, &valid_tail))
            .is_err(),
        "an out-of-order packet must still be accepted only once"
    );

    let sid_b = [9u8; 8];
    assert!(
        client
            .open(&make_server_packet(
                sid_b,
                0,
                now.saturating_sub(SS2022_UDP_TIMESTAMP_TOLERANCE_SECS + 1),
                client_sid,
                &valid_tail,
            ))
            .is_err(),
        "stale timestamps must fail"
    );
    assert!(
        client
            .open(&make_server_packet(sid_b, 1, now, [0x44; 8], &valid_tail))
            .is_err(),
        "responses for another client session must fail"
    );

    let malformed_tail = 4u16.to_be_bytes();
    assert!(
        client
            .open(&make_server_packet(
                sid_b,
                2,
                now,
                client_sid,
                &malformed_tail,
            ))
            .is_err()
    );
    client
        .open(&make_server_packet(sid_b, 2, now, client_sid, &valid_tail))
        .expect("a malformed packet must not consume its replay id");
}

#[test]
fn ss2022_udp_chacha_response_uses_the_same_replay_validation() {
    let mut client = Ss2022UdpSession::new(
        SsMethod::Blake3Chacha20Poly1305,
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    )
    .unwrap();
    let psk = client.psk.clone();
    let client_sid = client.session_id;
    let server_sid = [3u8; 8];
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cipher = Ss2022UdpCipher::new(SsMethod::Blake3Chacha20Poly1305, &psk).unwrap();
    let mut nonce = [0u8; 24];
    nonce[..8].copy_from_slice(&server_sid);
    let mut body = Vec::new();
    body.extend_from_slice(&server_sid);
    body.extend_from_slice(&0u64.to_be_bytes());
    body.push(1u8);
    body.extend_from_slice(&timestamp.to_be_bytes());
    body.extend_from_slice(&client_sid);
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&encode_addr("203.0.113.10", 53).unwrap());
    body.extend_from_slice(b"pong");
    let mut packet = nonce.to_vec();
    packet.extend_from_slice(&cipher.seal(&nonce, &body).unwrap());

    client.open(&packet).unwrap();
    assert!(client.open(&packet).is_err());
}

#[test]
fn ss2022_udp_replay_window_bounds_out_of_order_packets() {
    let mut replay = Ss2022UdpReplayWindow::default();
    assert!(replay.accept(1024));
    assert!(replay.accept(1));
    assert!(!replay.accept(1));
    assert!(!replay.accept(0));
    assert!(replay.accept(1025));
    assert!(replay.accept(2));
    assert!(!replay.accept(1));
    // Verify multi-word shifts preserve seen bits across 64-bit word boundaries.
    let mut shifted = Ss2022UdpReplayWindow::default();
    assert!(shifted.accept(0));
    assert!(shifted.accept(64));
    assert!(!shifted.accept(0));
    assert!(shifted.accept(63));
    assert!(shifted.accept(1023));
    assert!(!shifted.accept(0));
    assert!(!shifted.accept(63));
    assert!(!shifted.accept(64));
    assert!(shifted.accept(1));
    assert!(shifted.accept(1024));
    assert!(!shifted.accept(0));
    assert!(!shifted.accept(1));
}

#[test]
fn aead2017_udp_roundtrips_all_methods() {
    for method in [
        SsMethod::Aes128Gcm,
        SsMethod::Aes192Gcm,
        SsMethod::Aes256Gcm,
        SsMethod::Chacha20IetfPoly1305,
        SsMethod::XChacha20IetfPoly1305,
    ] {
        let udp = SsAead2017Udp::new(method, "secret");
        let wire = udp.seal("8.8.8.8", 53, b"hi").unwrap();
        let (host, port, data) = udp.open(&wire).unwrap();
        assert_eq!(host, "8.8.8.8", "{method:?}");
        assert_eq!(port, 53, "{method:?}");
        assert_eq!(data, b"hi", "{method:?}");
    }
}

/// Seals with the RustCrypto AEAD that each assembly-backed method replaced.
fn reference_seal(method: SsMethod, key: &[u8], nonce: [u8; 12], plain: &[u8]) -> Vec<u8> {
    use aes_gcm::aead::{Aead, KeyInit};
    let nonce = aes_gcm::Nonce::<aes_gcm::aead::consts::U12>::from(nonce);
    match method {
        SsMethod::Aes128Gcm => aes_gcm::Aes128Gcm::new_from_slice(key)
            .unwrap()
            .encrypt(&nonce, plain),
        SsMethod::Aes192Gcm => {
            aes_gcm::AesGcm::<aes::Aes192, aes_gcm::aead::consts::U12>::new_from_slice(key)
                .unwrap()
                .encrypt(&nonce, plain)
        }
        SsMethod::Aes256Gcm => aes_gcm::Aes256Gcm::new_from_slice(key)
            .unwrap()
            .encrypt(&nonce, plain),
        SsMethod::Chacha20IetfPoly1305 => chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
            .unwrap()
            .encrypt(&nonce, plain),
        _ => panic!("{method:?} has no 12-byte nonce reference backend"),
    }
    .unwrap()
}

fn reference_xchacha_seal(key: &[u8], xnonce: [u8; 24], plain: &[u8]) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    let xnonce = chacha20poly1305::XNonce::from(xnonce);
    chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
        .unwrap()
        .encrypt(&xnonce, plain)
        .unwrap()
}

#[test]
fn ring_ciphers_match_the_reference_implementation() {
    let plain = b"ring must put the same bytes on the wire";
    for (method, key_len) in [
        (SsMethod::Aes128Gcm, 16),
        (SsMethod::Aes192Gcm, 24),
        (SsMethod::Aes256Gcm, 32),
        (SsMethod::Chacha20IetfPoly1305, 32),
    ] {
        let key: Vec<u8> = (1..=key_len).collect();
        let cipher = AeadCipher::new(method, &key).unwrap();
        // 2^32 + 5 also sets the upper bytes of the nonce counter.
        for counter in [0, 1, (1 << 32) + 5] {
            let expected = reference_seal(method, &key, nonce_bytes(counter), plain);
            assert_eq!(cipher.seal(counter, plain).unwrap(), expected, "{method:?}");
            assert_eq!(cipher.open(counter, &expected).unwrap(), plain);
            let mut tampered = expected.clone();
            tampered[0] ^= 1;
            assert!(cipher.open(counter, &tampered).is_err(), "{method:?}");
        }
    }

    let xkey: Vec<u8> = (1..=32).collect();
    let xcipher = AeadCipher::new(SsMethod::XChacha20IetfPoly1305, &xkey).unwrap();
    for len in [0usize, 1, 15, 16, 17, 1400, 16_383] {
        let payload: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(29)).collect();
        for counter in [0, 1, (1 << 32) + 7] {
            let expected = reference_xchacha_seal(&xkey, xnonce_bytes(counter), &payload);
            assert_eq!(xcipher.seal(counter, &payload).unwrap(), expected);
            assert_eq!(xcipher.open(counter, &expected).unwrap(), payload);
            let mut tampered = expected.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 0x80;
            assert!(xcipher.open(counter, &tampered).is_err());
        }
    }

    let key: Vec<u8> = (1..=32).collect();
    let nonce = [9u8; 12];
    for (method, reference, key_len) in [
        (SsMethod::Blake3Aes128Gcm, SsMethod::Aes128Gcm, 16),
        (SsMethod::Blake3Aes256Gcm, SsMethod::Aes256Gcm, 32),
    ] {
        let cipher = Ss2022UdpCipher::new(method, &key).unwrap();
        let expected = reference_seal(reference, &key[..key_len], nonce, plain);
        assert_eq!(cipher.seal(&nonce, plain).unwrap(), expected, "{method:?}");
        assert_eq!(cipher.open(&nonce, &expected).unwrap(), plain);
    }

    let xnonce = [0x3Cu8; 24];
    let udp_xchacha = Ss2022UdpCipher::new(SsMethod::Blake3Chacha20Poly1305, &key).unwrap();
    for len in [0usize, 1, 16, 1400] {
        let payload: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(17)).collect();
        let expected = reference_xchacha_seal(&key, xnonce, &payload);
        assert_eq!(udp_xchacha.seal(&xnonce, &payload).unwrap(), expected);
        assert_eq!(udp_xchacha.open(&xnonce, &expected).unwrap(), payload);
        let mut tampered = expected.clone();
        tampered[0] ^= 1;
        assert!(udp_xchacha.open(&xnonce, &tampered).is_err());
    }
}

#[test]
fn ss2022_key_decoding_handles_urlsafe_remainders_raw_fallback_and_rejects_invalid() {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

    // Last byte 0xfc produces URL-safe remainder `rem == 2` containing `-` / `_`.
    let key16 = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xfc,
    ];
    let url16 = URL_SAFE.encode(key16);
    assert!(url16.ends_with("_A=="), "{url16}");
    assert_eq!(decode_ss2022_key(&url16, 16).unwrap(), key16);
    assert_eq!(
        decode_ss2022_key(&URL_SAFE_NO_PAD.encode(key16), 16).unwrap(),
        key16
    );
    assert_eq!(
        decode_ss2022_key(&STANDARD.encode(key16), 16).unwrap(),
        key16
    );
    assert_eq!(
        decode_ss2022_key(&STANDARD_NO_PAD.encode(key16), 16).unwrap(),
        key16
    );

    // 32-byte key produces `rem == 3` with `-` and `_` in the final quantum.
    let mut key32 = [0xabu8; 32];
    key32[30] = 0xfb;
    key32[31] = 0xef;
    let url32 = URL_SAFE.encode(key32);
    assert!(url32.contains('-') || url32.contains('_'), "{url32}");
    assert_eq!(decode_ss2022_key(&url32, 32).unwrap(), key32);
    assert_eq!(
        decode_ss2022_key(&URL_SAFE_NO_PAD.encode(key32), 32).unwrap(),
        key32
    );

    // Raw 16-byte ASCII key falls back cleanly even though it is valid 12-byte base64.
    let raw16 = "mock0123456789ab";
    assert_eq!(decode_ss2022_key(raw16, 16).unwrap(), raw16.as_bytes());

    // Reject invalid remainder lengths (`rem == 1`) and invalid characters in remainders.
    assert!(b64_decode("AAAAA").is_err());
    assert!(b64_decode("AAAAAAAAAAAAAAAAAAAA!!==").is_err());
    assert!(b64_decode("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA!!=").is_err());
    assert!(decode_ss2022_key("AAAAAAAAAAAAAAAAAAAA!!==", 16).is_err());
    assert!(decode_ss2022_key("AAAA", 16).is_err());
}

#[tokio::test]
async fn ss2022_tcp_rejects_chacha20_multi_user() {
    let (client, _server) = tokio::io::duplex(64);
    let err = dial_ss_over(
        AnyStream::new(client),
        SsMethod::Blake3Chacha20Poly1305,
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "origin.example.test",
        443,
    )
    .await
    .err()
    .expect("chacha20-2022 TCP must reject multi-user keys");
    assert!(err.to_string().contains("multi-user"), "{err:#}");
}

#[tokio::test]
async fn aead2017_rejects_reflected_request_salt() {
    let method = SsMethod::Aes128Gcm;
    let password = "mock-password";
    let (client, mut server) = tokio::io::duplex(4096);
    let mut tunnel = dial_ss_over(
        AnyStream::new(client),
        method,
        password,
        "origin.example.test",
        443,
    )
    .await
    .unwrap();

    let mut request_salt = vec![0u8; method.salt_len()];
    server.read_exact(&mut request_salt).await.unwrap();
    // Reflect the exact client salt back as the server's response salt.
    server.write_all(&request_salt).await.unwrap();
    server.flush().await.unwrap();

    let mut buf = [0u8; 16];
    let first = tunnel.read(&mut buf).await.unwrap_err();
    assert_eq!(first.kind(), io::ErrorKind::InvalidData);
    // Error must remain sticky on subsequent reads.
    let second = tunnel.read(&mut buf).await.unwrap_err();
    assert_eq!(second.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn aead_stream_rejects_truncated_eof_and_preserves_valid_frame_before_corrupt_frame() {
    let method = SsMethod::Aes128Gcm;

    // 1. Truncated mid-frame payload EOF returns UnexpectedEof.
    let (transport, mut peer) = tokio::io::duplex(1024);
    let mut stream = SsStream {
        stream: AnyStream::new(transport),
        enc: AeadCipher::new(method, &[0u8; 16]).unwrap(),
        dec: SsDecryptor::Ready(Box::new(AeadCipher::new(method, &[0u8; 16]).unwrap())),
        max_payload: MAX_PAYLOAD,
        rx_raw: BytesMut::new(),
        pending_payload_len: None,
        plain_len: 0,
        read_error: None,
        tx_cipher: Vec::new(),
        tx_pos: 0,
        tx_plain: None,
        tx_flushed_plain: None,
    };
    let mut enc = AeadCipher::new(method, &[0u8; 16]).unwrap();
    let ct = encrypt_chunk(&mut enc, b"hello-world", MAX_PAYLOAD).unwrap();
    // Drop the last 4 bytes so EOF occurs mid-frame.
    peer.write_all(&ct[..ct.len() - 4]).await.unwrap();
    drop(peer);
    let err = stream.read(&mut [0u8; 32]).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

    // 2. Partial SS2022 response header before EOF returns UnexpectedEof.
    let (transport, mut peer) = tokio::io::duplex(1024);
    let mut stream2022 = SsStream {
        stream: AnyStream::new(transport),
        enc: AeadCipher::new(SsMethod::Blake3Aes128Gcm, &[0u8; 16]).unwrap(),
        dec: SsDecryptor::Aead2022Pending {
            method: SsMethod::Blake3Aes128Gcm,
            psk: vec![0u8; 16],
            request_salt: vec![0x11u8; 16],
        },
        max_payload: MAX_PAYLOAD_2022,
        rx_raw: BytesMut::new(),
        pending_payload_len: None,
        plain_len: 0,
        read_error: None,
        tx_cipher: Vec::new(),
        tx_pos: 0,
        tx_plain: None,
        tx_flushed_plain: None,
    };
    peer.write_all(&[0x22u8; 8]).await.unwrap();
    drop(peer);
    let err = stream2022.read(&mut [0u8; 32]).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

    // 3. Valid frame followed by a tampered frame delivers the valid frame first,
    //    then surfaces InvalidData on the next read and stays sticky.
    let (transport, mut peer) = tokio::io::duplex(1024);
    let mut stream = SsStream {
        stream: AnyStream::new(transport),
        enc: AeadCipher::new(method, &[0u8; 16]).unwrap(),
        dec: SsDecryptor::Ready(Box::new(AeadCipher::new(method, &[0u8; 16]).unwrap())),
        max_payload: MAX_PAYLOAD,
        rx_raw: BytesMut::new(),
        pending_payload_len: None,
        plain_len: 0,
        read_error: None,
        tx_cipher: Vec::new(),
        tx_pos: 0,
        tx_plain: None,
        tx_flushed_plain: None,
    };
    let mut enc = AeadCipher::new(method, &[0u8; 16]).unwrap();
    let frame1 = encrypt_chunk(&mut enc, b"valid", MAX_PAYLOAD).unwrap();
    let mut frame2 = encrypt_chunk(&mut enc, b"corrupt", MAX_PAYLOAD).unwrap();
    frame2[0] ^= 0xff;
    let mut wire = frame1;
    wire.extend_from_slice(&frame2);
    peer.write_all(&wire).await.unwrap();

    // Zero-length read is a no-op.
    assert_eq!(stream.read(&mut []).await.unwrap(), 0);

    let mut out = [0u8; 5];
    let n = stream.read(&mut out).await.unwrap();
    assert_eq!(&out[..n], b"valid");

    let err = stream.read(&mut out).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    let sticky = stream.read(&mut out).await.unwrap_err();
    assert_eq!(sticky.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn dial_coalesces_and_flushes_initial_handshake() {
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct RecordingState {
        writes: Vec<Vec<u8>>,
        flushes: usize,
    }

    struct RecordingIo(Arc<Mutex<RecordingState>>);

    impl AsyncRead for RecordingIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for RecordingIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.lock().unwrap().writes.push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            self.0.lock().unwrap().flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    for (method, password) in [
        (SsMethod::None, ""),
        (SsMethod::Aes128Gcm, "mock-pass"),
        (SsMethod::Aes128Ctr, "mock-pass"),
        (SsMethod::Blake3Aes128Gcm, "AAAAAAAAAAAAAAAAAAAAAA=="),
    ] {
        let state = Arc::new(Mutex::new(RecordingState::default()));
        let _stream = dial_ss_over(
            AnyStream::new(RecordingIo(Arc::clone(&state))),
            method,
            password,
            "origin.example.test",
            443,
        )
        .await
        .unwrap();
        let recorded = state.lock().unwrap();
        assert_eq!(
            recorded.writes.len(),
            1,
            "{method:?} handshake must be coalesced into one write"
        );
        assert_eq!(
            recorded.flushes, 1,
            "{method:?} handshake must flush the transport"
        );
    }
}

#[test]
fn aead_stream_preserves_pending_plaintext_across_poll_flush_without_duplicating() {
    use std::sync::{Arc, Mutex};
    use std::task::Waker;

    struct StepIo {
        allow_bytes: Arc<Mutex<usize>>,
        written: Arc<Mutex<Vec<u8>>>,
    }

    impl AsyncRead for StepIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for StepIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut allow = self.allow_bytes.lock().unwrap();
            if *allow == 0 {
                return Poll::Pending;
            }
            let n = buf.len().min(*allow);
            *allow -= n;
            self.written.lock().unwrap().extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let allow = Arc::new(Mutex::new(4));
    let written = Arc::new(Mutex::new(Vec::new()));
    let method = SsMethod::Aes128Gcm;
    let mut stream = SsStream {
        stream: AnyStream::new(StepIo {
            allow_bytes: Arc::clone(&allow),
            written: Arc::clone(&written),
        }),
        enc: AeadCipher::new(method, &[0u8; 16]).unwrap(),
        dec: SsDecryptor::Ready(Box::new(AeadCipher::new(method, &[0u8; 16]).unwrap())),
        max_payload: MAX_PAYLOAD,
        rx_raw: BytesMut::new(),
        pending_payload_len: None,
        plain_len: 0,
        read_error: None,
        tx_cipher: Vec::new(),
        tx_pos: 0,
        tx_plain: None,
        tx_flushed_plain: None,
    };
    let mut cx = TaskContext::from_waker(Waker::noop());
    assert!(
        Pin::new(&mut stream)
            .poll_write(&mut cx, b"first")
            .is_pending()
    );
    assert!(stream.tx_plain.is_some());

    // Flush finishes draining the pending frame while preserving the acceptance record.
    *allow.lock().unwrap() = usize::MAX;
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert!(stream.tx_plain.is_none());
    assert!(stream.tx_flushed_plain.is_some());

    // Retrying the same buffer reports acceptance without re-encrypting duplicate data.
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, b"first"),
        Poll::Ready(Ok(5))
    ));
    assert!(stream.tx_flushed_plain.is_none());

    // Subsequent write sends the next frame normally.
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, b"second"),
        Poll::Ready(Ok(6))
    ));

    // A different buffer after `Pending -> poll_flush` also succeeds cleanly.
    *allow.lock().unwrap() = 4;
    assert!(
        Pin::new(&mut stream)
            .poll_write(&mut cx, b"third")
            .is_pending()
    );
    *allow.lock().unwrap() = usize::MAX;
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, b"fourth"),
        Poll::Ready(Ok(6))
    ));

    let wire = written.lock().unwrap().clone();
    let mut dec = AeadCipher::new(method, &[0u8; 16]).unwrap();
    let mut offset = 0;
    let mut frames = Vec::new();
    while offset < wire.len() {
        let n0 = dec.next_nonce();
        let len_pt = dec
            .open(n0, &wire[offset..offset + LEN_SIZE + TAG_LEN])
            .unwrap();
        offset += LEN_SIZE + TAG_LEN;
        let plen = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
        let n1 = dec.next_nonce();
        frames.push(
            dec.open(n1, &wire[offset..offset + plen + TAG_LEN])
                .unwrap(),
        );
        offset += plen + TAG_LEN;
    }
    assert_eq!(
        frames,
        vec![
            b"first".to_vec(),
            b"second".to_vec(),
            b"third".to_vec(),
            b"fourth".to_vec(),
        ]
    );
}

#[test]
fn write_addr_and_parse_addr_handle_bracketed_ipv6_and_reject_empty_domain() {
    let encoded = encode_addr("[2001:db8::1]", 443).unwrap();
    assert_eq!(encoded[0], 0x04);
    assert_eq!(encoded.len(), 19);
    let (host, port, used) = parse_addr(&encoded).unwrap();
    assert_eq!(host, "2001:db8::1");
    assert_eq!(port, 443);
    assert_eq!(used, 19);

    assert!(encode_addr("", 443).is_err());
    assert!(encode_addr("[]", 443).is_err());
    assert!(parse_addr(&[0x03, 0x00, 0x00, 0x35]).is_err());
}

#[test]
fn ss2022_udp_first_packet_seeds_replay_window_and_rejects_duplicate() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // AES-128-GCM initial server session packet must populate the replay window
    // unconditionally (outside debug_assert!) and reject replays and stale IDs.
    let mut aes_client =
        Ss2022UdpSession::new(SsMethod::Blake3Aes128Gcm, "AAAAAAAAAAAAAAAAAAAAAA==").unwrap();
    let aes_psk = aes_client.psk.clone();
    let aes_client_sid = aes_client.session_id;
    let ecb = AesEcb::new(&aes_psk).unwrap();
    let make_aes_packet = |server_sid: [u8; 8], pid: u64| {
        let subkey = blake3_session_subkey(&aes_psk, &server_sid);
        let cipher = Ss2022UdpCipher::new(SsMethod::Blake3Aes128Gcm, &subkey).unwrap();
        let mut sep = [0u8; 16];
        sep[..8].copy_from_slice(&server_sid);
        sep[8..].copy_from_slice(&pid.to_be_bytes());
        let mut body = Vec::new();
        body.push(1u8);
        body.extend_from_slice(&now.to_be_bytes());
        body.extend_from_slice(&aes_client_sid);
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&encode_addr("203.0.113.10", 53).unwrap());
        body.extend_from_slice(b"mock-pong");
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&sep[4..16]);
        let mut out = ecb.encrypt_block(&sep).to_vec();
        out.extend_from_slice(&cipher.seal(&nonce, &body).unwrap());
        out
    };
    let sid_aes = [0x12; 8];
    let first_aes = make_aes_packet(sid_aes, 2048);
    aes_client.open(&first_aes).unwrap();
    assert_eq!(aes_client.server_sessions.len(), 1);
    assert_eq!(
        aes_client.server_sessions[0].replay.highest_packet_id,
        Some(2048)
    );
    assert_eq!(aes_client.server_sessions[0].replay.seen[0], 1);
    let dup_err = aes_client.open(&first_aes).unwrap_err();
    assert!(
        dup_err.to_string().contains("replayed or stale"),
        "{dup_err:#}"
    );
    let stale_err = aes_client.open(&make_aes_packet(sid_aes, 0)).unwrap_err();
    assert!(
        stale_err.to_string().contains("replayed or stale"),
        "{stale_err:#}"
    );

    // XChaCha20-Poly1305 shares accept_server_packet and must seed the window too.
    let mut chacha_client = Ss2022UdpSession::new(
        SsMethod::Blake3Chacha20Poly1305,
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    )
    .unwrap();
    let chacha_psk = chacha_client.psk.clone();
    let chacha_client_sid = chacha_client.session_id;
    let chacha_cipher =
        Ss2022UdpCipher::new(SsMethod::Blake3Chacha20Poly1305, &chacha_psk).unwrap();
    let make_chacha_packet = |server_sid: [u8; 8], pid: u64, nonce_tag: u8| {
        let mut nonce = [nonce_tag; 24];
        nonce[..8].copy_from_slice(&server_sid);
        let mut body = Vec::new();
        body.extend_from_slice(&server_sid);
        body.extend_from_slice(&pid.to_be_bytes());
        body.push(1u8);
        body.extend_from_slice(&now.to_be_bytes());
        body.extend_from_slice(&chacha_client_sid);
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&encode_addr("203.0.113.10", 53).unwrap());
        body.extend_from_slice(b"mock-pong");
        let mut out = nonce.to_vec();
        out.extend_from_slice(&chacha_cipher.seal(&nonce, &body).unwrap());
        out
    };
    let sid_chacha = [0x34; 8];
    let first_chacha = make_chacha_packet(sid_chacha, 2048, 1);
    chacha_client.open(&first_chacha).unwrap();
    assert_eq!(
        chacha_client.server_sessions[0].replay.highest_packet_id,
        Some(2048)
    );
    let dup_err = chacha_client.open(&first_chacha).unwrap_err();
    assert!(
        dup_err.to_string().contains("replayed or stale"),
        "{dup_err:#}"
    );
    let stale_err = chacha_client
        .open(&make_chacha_packet(sid_chacha, 0, 2))
        .unwrap_err();
    assert!(
        stale_err.to_string().contains("replayed or stale"),
        "{stale_err:#}"
    );
}

#[tokio::test]
async fn aead_stream_coalesces_buffered_frames_into_32k_read_without_blocking() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Waker;

    struct SingleBatchIo {
        batch: Option<Vec<u8>>,
        read_polls: Arc<AtomicUsize>,
    }

    impl AsyncRead for SingleBatchIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.read_polls.fetch_add(1, Ordering::SeqCst);
            if let Some(mut data) = self.batch.take() {
                let n = data.len().min(buf.remaining());
                buf.put_slice(&data[..n]);
                if n < data.len() {
                    self.batch = Some(data.split_off(n));
                }
                return Poll::Ready(Ok(()));
            }
            Poll::Pending
        }
    }

    impl AsyncWrite for SingleBatchIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    tokio::time::timeout(Duration::from_secs(5), async {
        let method = SsMethod::Aes128Gcm;
        let key = [0x42u8; 16];

        // Case 1: Three already-buffered AEAD-2017 frames totaling 32 KiB
        // (16383 + 16383 + 2) coalesce into a single 32 KiB ReadBuf with zero
        // calls to the underlying stream.
        let mut enc = AeadCipher::new(method, &key).unwrap();
        let part1 = vec![0x11u8; MAX_PAYLOAD];
        let part2 = vec![0x22u8; MAX_PAYLOAD];
        let part3 = vec![0x33u8; 2];
        let mut wire = encrypt_chunk(&mut enc, &part1, MAX_PAYLOAD).unwrap();
        wire.extend_from_slice(&encrypt_chunk(&mut enc, &part2, MAX_PAYLOAD).unwrap());
        wire.extend_from_slice(&encrypt_chunk(&mut enc, &part3, MAX_PAYLOAD).unwrap());

        let polls = Arc::new(AtomicUsize::new(0));
        let mut stream = SsStream {
            stream: AnyStream::new(SingleBatchIo {
                batch: None,
                read_polls: Arc::clone(&polls),
            }),
            enc: AeadCipher::new(method, &key).unwrap(),
            dec: SsDecryptor::Ready(Box::new(AeadCipher::new(method, &key).unwrap())),
            max_payload: MAX_PAYLOAD,
            rx_raw: BytesMut::from(wire.as_slice()),
            pending_payload_len: None,
            plain_len: 0,
            read_error: None,
            tx_cipher: Vec::new(),
            tx_pos: 0,
            tx_plain: None,
            tx_flushed_plain: None,
        };
        let mut storage = vec![0u8; 32 * 1024];
        let mut rb = ReadBuf::new(&mut storage);
        let mut cx = TaskContext::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut stream).poll_read(&mut cx, &mut rb),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rb.filled().len(), 32 * 1024);
        assert_eq!(&rb.filled()[..MAX_PAYLOAD], part1.as_slice());
        assert_eq!(&rb.filled()[MAX_PAYLOAD..2 * MAX_PAYLOAD], part2.as_slice());
        assert_eq!(&rb.filled()[2 * MAX_PAYLOAD..], part3.as_slice());
        assert_eq!(
            polls.load(Ordering::SeqCst),
            0,
            "must not poll transport when buffered frames already satisfy ReadBuf"
        );

        // Case 2: Transport delivers two full frames plus a partial third frame
        // (complete length header + incomplete payload) in one read and then
        // returns Pending; poll_read must coalesce both complete frames without
        // polling the transport a second time.
        let mut enc = AeadCipher::new(method, &key).unwrap();
        let f1 = vec![0xaau8; MAX_PAYLOAD];
        let f2 = vec![0xbbu8; 4096];
        let mut batch = encrypt_chunk(&mut enc, &f1, MAX_PAYLOAD).unwrap();
        batch.extend_from_slice(&encrypt_chunk(&mut enc, &f2, MAX_PAYLOAD).unwrap());
        let f3 = encrypt_chunk(&mut enc, b"incomplete-third", MAX_PAYLOAD).unwrap();
        batch.extend_from_slice(&f3[..LEN_SIZE + TAG_LEN + 4]);

        let polls = Arc::new(AtomicUsize::new(0));
        let mut stream = SsStream {
            stream: AnyStream::new(SingleBatchIo {
                batch: Some(batch),
                read_polls: Arc::clone(&polls),
            }),
            enc: AeadCipher::new(method, &key).unwrap(),
            dec: SsDecryptor::Ready(Box::new(AeadCipher::new(method, &key).unwrap())),
            max_payload: MAX_PAYLOAD,
            rx_raw: BytesMut::new(),
            pending_payload_len: None,
            plain_len: 0,
            read_error: None,
            tx_cipher: Vec::new(),
            tx_pos: 0,
            tx_plain: None,
            tx_flushed_plain: None,
        };
        let mut out = vec![0u8; 32 * 1024];
        let n = stream.read(&mut out).await.unwrap();
        assert_eq!(n, MAX_PAYLOAD + 4096);
        assert_eq!(&out[..MAX_PAYLOAD], f1.as_slice());
        assert_eq!(&out[MAX_PAYLOAD..n], f2.as_slice());
        assert_eq!(
            polls.load(Ordering::SeqCst),
            1,
            "must not block waiting for a partial trailing frame"
        );
    })
    .await
    .expect("coalescing test timed out");
}

#[tokio::test]
async fn aead_stream_coalesces_valid_frames_and_stashes_sticky_error_on_corrupt_next_frame() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let method = SsMethod::Aes128Gcm;
        let key = [0x33u8; 16];
        let (transport, mut peer) = tokio::io::duplex(4096);
        let mut stream = SsStream {
            stream: AnyStream::new(transport),
            enc: AeadCipher::new(method, &key).unwrap(),
            dec: SsDecryptor::Ready(Box::new(AeadCipher::new(method, &key).unwrap())),
            max_payload: MAX_PAYLOAD,
            rx_raw: BytesMut::new(),
            pending_payload_len: None,
            plain_len: 0,
            read_error: None,
            tx_cipher: Vec::new(),
            tx_pos: 0,
            tx_plain: None,
            tx_flushed_plain: None,
        };

        let mut enc = AeadCipher::new(method, &key).unwrap();
        let frame1 = encrypt_chunk(&mut enc, b"first-valid-", MAX_PAYLOAD).unwrap();
        let frame2 = encrypt_chunk(&mut enc, b"second-valid", MAX_PAYLOAD).unwrap();
        let mut frame3 = encrypt_chunk(&mut enc, b"corrupted", MAX_PAYLOAD).unwrap();
        frame3[0] ^= 0xff;
        let mut wire = frame1;
        wire.extend_from_slice(&frame2);
        wire.extend_from_slice(&frame3);
        peer.write_all(&wire).await.unwrap();

        // Read into a 32 KiB buffer: both valid frames coalesce and return Ok,
        // while the tampered third frame's error is stashed for the next read.
        let mut out = vec![0u8; 32 * 1024];
        let n = stream.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"first-valid-second-valid");

        // Next read immediately returns the stashed InvalidData error and stays sticky.
        let err = stream.read(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let sticky = stream.read(&mut out).await.unwrap_err();
        assert_eq!(sticky.kind(), io::ErrorKind::InvalidData);
    })
    .await
    .expect("corrupt-second-frame coalescing test timed out");
}

#[test]
fn legacy_stream_reuses_tx_cipher_capacity_across_steady_state_writes() {
    use std::sync::{Arc, Mutex};
    use std::task::Waker;

    struct CaptureWriteIo(Arc<Mutex<Vec<u8>>>);

    impl AsyncRead for CaptureWriteIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for CaptureWriteIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let method = SsMethod::Aes128Ctr;
    let key = stream_key(method, "mock-secret").unwrap();
    let iv = vec![0x7au8; stream_iv_len(method)];
    let captured = Arc::new(Mutex::new(Vec::new()));
    let mut stream = SsStreamLegacy {
        stream: AnyStream::new(CaptureWriteIo(Arc::clone(&captured))),
        method,
        enc: StreamCipher::new(method, &key, &iv, Direction::Encrypt).unwrap(),
        dec_key: key.clone(),
        dec: None,
        dec_iv_len: iv.len(),
        rx_iv: BytesMut::with_capacity(iv.len()),
        tx_cipher: Vec::new(),
        tx_pos: 0,
    };
    let mut cx = TaskContext::from_waker(Waker::noop());

    let mut expected_plain = Vec::new();
    let first = vec![0x10u8; 4096];
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, &first),
        Poll::Ready(Ok(4096))
    ));
    expected_plain.extend_from_slice(&first);

    let steady_cap = stream.tx_cipher.capacity();
    let steady_ptr = stream.tx_cipher.as_ptr();
    assert!(steady_cap >= 4096);

    for step in 1u8..=8 {
        let len = if step % 2 == 0 { 4096 } else { 1500 };
        let chunk = vec![step; len];
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, &chunk),
            Poll::Ready(Ok(n)) if n == len
        ));
        expected_plain.extend_from_slice(&chunk);
        assert_eq!(
            stream.tx_cipher.capacity(),
            steady_cap,
            "tx_cipher capacity must stay constant on step {step}"
        );
        assert_eq!(
            stream.tx_cipher.as_ptr(),
            steady_ptr,
            "tx_cipher allocation must be reused on step {step}"
        );
    }

    let mut wire = captured.lock().unwrap().clone();
    StreamCipher::new(method, &key, &iv, Direction::Decrypt)
        .unwrap()
        .apply_keystream(&mut wire);
    assert_eq!(wire, expected_plain);
}

#[test]
fn ss2022_multi_user_udp_precomputed_identity_hash_matches_server_interop() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    for (method, key_len) in [
        (SsMethod::Blake3Aes128Gcm, 16usize),
        (SsMethod::Blake3Aes256Gcm, 32usize),
    ] {
        let server_key: Vec<u8> = (0u8..key_len as u8).map(|i| i.wrapping_add(1)).collect();
        let user_key: Vec<u8> = (0u8..key_len as u8).map(|i| 0xf0u8 ^ i).collect();
        let password = format!(
            "{}:{}",
            STANDARD.encode(&server_key),
            STANDARD.encode(&user_key)
        );
        let expected_identity = ss2022_identity_hash(&user_key);

        let mut session = Ss2022UdpSession::new(method, &password).unwrap();
        assert_eq!(session.user_identity_hash, Some(expected_identity));

        let server_ecb = AesEcb::new(&server_key).unwrap();
        let user_ecb = AesEcb::new(&user_key).unwrap();

        for (pid, (host, port, payload)) in [
            ("203.0.113.10", 53u16, b"query-0".as_slice()),
            ("origin.example.test", 443u16, b"query-1-payload".as_slice()),
            ("192.0.2.25", 5353u16, b"".as_slice()),
        ]
        .into_iter()
        .enumerate()
        {
            let pkt = session.seal(host, port, payload).unwrap();
            let enc_sep: &[u8; 16] = pkt[..16].try_into().unwrap();
            let enc_eih: &[u8; 16] = pkt[16..32].try_into().unwrap();
            let sep = server_ecb.decrypt_block(enc_sep);
            assert_eq!(&sep[..8], &session.session_id);
            assert_eq!(u64::from_be_bytes(sep[8..].try_into().unwrap()), pid as u64);

            // Recover user identity hash from EIH: decrypt(serverKey, eih) XOR sep.
            let mut recovered_id = server_ecb.decrypt_block(enc_eih);
            for (a, b) in recovered_id.iter_mut().zip(sep.iter()) {
                *a ^= b;
            }
            assert_eq!(recovered_id, expected_identity, "{method:?} pid={pid}");

            // Server decrypts AEAD body using userKey-derived session subkey.
            let client_subkey = blake3_session_subkey(&user_key, &session.session_id);
            let server_dec = Ss2022UdpCipher::new(method, &client_subkey).unwrap();
            let plain = server_dec.open(&sep[4..16], &pkt[32..]).unwrap();
            assert_eq!(plain[0], 0u8);
            let pad_len = u16::from_be_bytes([plain[9], plain[10]]) as usize;
            let (parsed_host, parsed_port, used) = parse_addr(&plain[11 + pad_len..]).unwrap();
            assert_eq!(parsed_host, host);
            assert_eq!(parsed_port, port);
            assert_eq!(&plain[11 + pad_len + used..], payload);

            // Server sends back a response encrypted under userKey; verify client open.
            let server_sid = [0x77u8; 8];
            let resp_subkey = blake3_session_subkey(&user_key, &server_sid);
            let server_enc = Ss2022UdpCipher::new(method, &resp_subkey).unwrap();
            let mut resp_sep = [0u8; 16];
            resp_sep[..8].copy_from_slice(&server_sid);
            resp_sep[8..].copy_from_slice(&(pid as u64).to_be_bytes());
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let mut resp_body = Vec::new();
            resp_body.push(1u8);
            resp_body.extend_from_slice(&now.to_be_bytes());
            resp_body.extend_from_slice(&session.session_id);
            resp_body.extend_from_slice(&0u16.to_be_bytes());
            resp_body.extend_from_slice(&encode_addr(host, port).unwrap());
            resp_body.extend_from_slice(payload);
            let mut resp_pkt = user_ecb.encrypt_block(&resp_sep).to_vec();
            resp_pkt.extend_from_slice(&server_enc.seal(&resp_sep[4..16], &resp_body).unwrap());

            let (got_host, got_port, got_payload) = session.open(&resp_pkt).unwrap();
            assert_eq!(got_host, host);
            assert_eq!(got_port, port);
            assert_eq!(got_payload, payload);
            assert!(
                session.open(&resp_pkt).is_err(),
                "multi-user replay must still be rejected"
            );
        }
    }
}

#[test]
fn hkdf_sha1_ss_returns_stack_array_and_bounds_output_len() {
    let ikm = evp_bytes_to_key(b"mock-password", 32);
    let salt = [0x5au8; 32];
    let k16 = hkdf_sha1_ss(&ikm[..16], &salt[..16], 16).unwrap();
    let k24 = hkdf_sha1_ss(&ikm[..24], &salt[..24], 24).unwrap();
    let k32 = hkdf_sha1_ss(&ikm, &salt, 32).unwrap();
    assert_eq!(&k16[16..], &[0u8; 16]);
    assert_eq!(&k24[24..], &[0u8; 8]);
    assert_ne!(&k32[..], &[0u8; 32]);
    assert!(hkdf_sha1_ss(&ikm, &salt, 33).is_err());
}

fn reference_cfb128(key: &[u8], iv: [u8; 16], data: &mut [u8], encrypt: bool) {
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    let mut state_iv = iv;
    let mut ks = [0u8; 16];
    let mut pos = 16usize;
    let encrypt_iv = |iv: &[u8; 16]| -> [u8; 16] {
        let mut block = aes::Block::from(*iv);
        match key.len() {
            16 => aes::Aes128::new_from_slice(key)
                .unwrap()
                .encrypt_block(&mut block),
            24 => aes::Aes192::new_from_slice(key)
                .unwrap()
                .encrypt_block(&mut block),
            32 => aes::Aes256::new_from_slice(key)
                .unwrap()
                .encrypt_block(&mut block),
            _ => unreachable!(),
        }
        block.into()
    };
    for byte in data {
        if pos == 16 {
            ks = encrypt_iv(&state_iv);
            pos = 0;
        }
        let orig = *byte;
        *byte ^= ks[pos];
        state_iv[pos] = if encrypt { *byte } else { orig };
        pos += 1;
    }
}

#[test]
fn pipelined_aes_cfb128_matches_bytewise_reference_across_splits() {
    let iv = [0x24u8; 16];
    let splits = [
        0usize, 1, 3, 15, 16, 17, 31, 32, 255, 256, 257, 513, 13, 7, 1024,
    ];
    for (method, key_len) in [
        (SsMethod::Aes128Cfb, 16),
        (SsMethod::Aes192Cfb, 24),
        (SsMethod::Aes256Cfb, 32),
    ] {
        let key: Vec<u8> = (0..key_len).map(|i| (i as u8).wrapping_mul(19)).collect();
        for len in [0usize, 1, 15, 16, 17, 128, 255, 256, 257, 1000, 16_384] {
            let plain: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(37).wrapping_add(5))
                .collect();
            let mut expected_ct = plain.clone();
            reference_cfb128(&key, iv, &mut expected_ct, true);

            let mut enc = StreamCipher::new(method, &key, &iv, Direction::Encrypt).unwrap();
            let mut got_ct = plain.clone();
            enc.apply_keystream(&mut got_ct);
            assert_eq!(got_ct, expected_ct, "{method:?} enc len={len}");

            let mut dec = StreamCipher::new(method, &key, &iv, Direction::Decrypt).unwrap();
            let mut got_pt = got_ct.clone();
            dec.apply_keystream(&mut got_pt);
            assert_eq!(got_pt, plain, "{method:?} dec len={len}");
        }

        // Streaming splits across arbitrary mid-block and multi-batch boundaries.
        let total: usize = splits.iter().sum();
        let plain: Vec<u8> = (0..total)
            .map(|i| (i as u8).wrapping_mul(41).wrapping_add(3))
            .collect();
        let mut expected_ct = plain.clone();
        reference_cfb128(&key, iv, &mut expected_ct, true);

        let mut enc = StreamCipher::new(method, &key, &iv, Direction::Encrypt).unwrap();
        let mut streamed_ct = plain.clone();
        let mut offset = 0;
        for &chunk_len in &splits {
            enc.apply_keystream(&mut streamed_ct[offset..offset + chunk_len]);
            offset += chunk_len;
        }
        assert_eq!(streamed_ct, expected_ct, "{method:?} streamed enc");

        let mut dec = StreamCipher::new(method, &key, &iv, Direction::Decrypt).unwrap();
        let mut streamed_pt = streamed_ct.clone();
        offset = 0;
        for &chunk_len in &splits {
            dec.apply_keystream(&mut streamed_pt[offset..offset + chunk_len]);
            offset += chunk_len;
        }
        assert_eq!(streamed_pt, plain, "{method:?} streamed dec");
    }
}
