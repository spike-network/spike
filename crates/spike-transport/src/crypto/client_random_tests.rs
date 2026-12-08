use super::*;
use std::sync::Arc;

fn unhex(value: &str) -> Vec<u8> {
    decode_hex(value).unwrap()
}

#[test]
fn auth_key_random_matches_an_independent_vector() {
    // Computed with the OpenSSL command line: `openssl kdf HKDF`, then
    // `openssl enc -aes-128-ecb -nopad` over the first half of SHA-256("example.com").
    let key = unhex("00112233445566778899aabbccddeeff");
    let nonce: [u8; 16] = unhex("101112131415161718191a1b1c1d1e1f")
        .try_into()
        .unwrap();
    let random = derive_auth_key_random(&key, "example.com", &nonce).unwrap();
    assert_eq!(
        hex(&random),
        "101112131415161718191a1b1c1d1e1fa76983cd45c04798ce754a74839df55c"
    );
}

#[test]
fn auth_key_random_needs_an_sni_and_uses_a_fresh_nonce() {
    let rule = ClientRandomRule::parse_auth_key("0011").unwrap();
    assert_eq!(rule.client_random(None), None);
    assert_eq!(rule.client_random(Some("")), None);

    let first = rule.client_random(Some("example.com")).unwrap();
    let second = rule.client_random(Some("example.com")).unwrap();
    assert_ne!(first[..16], second[..16]);
    let nonce: [u8; 16] = first[..16].try_into().unwrap();
    assert_eq!(
        derive_auth_key_random(&[0x00, 0x11], "example.com", &nonce),
        Some(first)
    );
}

#[test]
fn prefix_fixes_its_bytes_and_mask_keeps_random_bits() {
    let fixed = ClientRandomRule::parse_prefix("a1b2").unwrap();
    for _ in 0..8 {
        assert_eq!(fixed.client_random(None).unwrap()[..2], [0xa1, 0xb2]);
    }

    let mut random = [0x5a; 32];
    apply_prefix(&mut random, &[0xff, 0x00], Some(&[0xf0, 0x0f]));
    assert_eq!(random[..3], [0xfa, 0x50, 0x5a]);
    assert!(random[2..].iter().all(|byte| *byte == 0x5a));
}

#[test]
fn prefix_parse_accepts_the_profile_forms() {
    assert_eq!(
        ClientRandomRule::parse_prefix(" AABB/ff00 "),
        Some(ClientRandomRule::Prefix {
            prefix: vec![0xaa, 0xbb],
            mask: Some(vec![0xff, 0x00]),
        })
    );
    let full = "ab".repeat(32);
    assert!(ClientRandomRule::parse_prefix(&full).is_some());
    assert_eq!(
        ClientRandomRule::parse_prefix("aabb/ff00")
            .unwrap()
            .profile_value(),
        "aabb/ff00"
    );
}

#[test]
fn prefix_parse_rejects_malformed_values() {
    for value in [
        "",
        "/",
        "abc",
        "zz",
        "aabb/",
        "/aabb",
        "aabb/ff",
        "aa/bb/cc",
        &"ab".repeat(33),
    ] {
        assert_eq!(ClientRandomRule::parse_prefix(value), None, "{value:?}");
    }
}

#[test]
fn auth_key_parse_requires_even_hex() {
    assert!(ClientRandomRule::parse_auth_key("00ff").is_some());
    for value in ["", "0", "0g", "00 ff"] {
        assert_eq!(ClientRandomRule::parse_auth_key(value), None, "{value:?}");
    }
}

#[test]
fn debug_output_hides_the_auth_key() {
    let rule = ClientRandomRule::parse_auth_key("00ff").unwrap();
    assert!(!format!("{rule:?}").contains("00ff"));
}

fn client_config(rule: &ClientRandomRule) -> Arc<rustls::ClientConfig> {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    config.alpn_protocols = vec![b"h3".to_vec()];
    config.client_random_hook = Some(rule.hook());
    Arc::new(config)
}

fn server_name(name: &str) -> rustls_pki_types::ServerName<'static> {
    rustls_pki_types::ServerName::try_from(name.to_owned()).unwrap()
}

#[test]
fn stream_client_hello_carries_the_rule_random() {
    let rule = ClientRandomRule::parse_auth_key("00112233445566778899aabbccddeeff").unwrap();
    let mut connection =
        rustls::ClientConnection::new(client_config(&rule), server_name("example.com.")).unwrap();
    let mut record = Vec::new();
    connection.write_tls(&mut record).unwrap();
    // Record header (5), handshake header (4), legacy version (2), random.
    let random: [u8; 32] = record[11..43].try_into().unwrap();
    let nonce: [u8; 16] = random[..16].try_into().unwrap();
    assert_eq!(
        derive_auth_key_random(
            &unhex("00112233445566778899aabbccddeeff"),
            "example.com",
            &nonce
        ),
        Some(random)
    );
}

#[test]
fn quic_client_hello_carries_the_rule_random() {
    let rule = ClientRandomRule::parse_prefix("c0ffee/ffff0f").unwrap();
    let mut connection = rustls::quic::ClientConnection::new(
        client_config(&rule),
        rustls::quic::Version::V1,
        server_name("example.com"),
        vec![0x0f, 0x00],
    )
    .unwrap();
    let mut hello = Vec::new();
    connection.write_hs(&mut hello);
    // Handshake header (4), legacy version (2), random.
    assert_eq!(hello[6..8], [0xc0, 0xff]);
    assert_eq!(hello[8] & 0x0f, 0x0e);
}

#[test]
fn auth_key_without_sni_aborts_before_the_hello() {
    let rule = ClientRandomRule::parse_auth_key("00ff").unwrap();
    let mut config = (*client_config(&rule)).clone();
    config.enable_sni = false;
    let error = rustls::ClientConnection::new(Arc::new(config), server_name("example.com"))
        .unwrap_err()
        .to_string();
    assert!(error.contains("random hook rejected"), "{error}");
}
