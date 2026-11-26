use super::*;
use crate::hpke::SUITES;
use rustls::crypto::hpke::{EncapsulatedSecret, HpkePrivateKey};
use std::sync::Arc;

fn length(bytes: &[u8]) -> Vec<u8> {
    [(bytes.len() as u16).to_be_bytes().as_slice(), bytes].concat()
}

fn fixture() -> (Vec<u8>, HpkePrivateKey) {
    let (public, private) = SUITES[0].generate_key_pair().unwrap();
    let mut contents = vec![7, 0, 32]; // config_id, X25519
    contents.extend(length(&public.0));
    contents.extend(length(&[0, 1, 0, 1])); // HKDF-SHA256, AES-128-GCM
    contents.extend([0, 18]); // maximum name length, public name length
    contents.extend(b"outer.example.test");
    contents.extend([0, 0]); // no extensions
    let config = [vec![0xfe, 0x0d], length(&contents)].concat();
    (length(&config), private)
}

fn extensions(hello: &[u8]) -> Vec<(u16, std::ops::Range<usize>)> {
    let mut offset = 35 + usize::from(hello[34]);
    let size = usize::from(u16::from_be_bytes([hello[offset], hello[offset + 1]]));
    offset += 2 + size;
    offset += 1 + usize::from(hello[offset]);
    let end = offset + 2 + usize::from(u16::from_be_bytes([hello[offset], hello[offset + 1]]));
    offset += 2;
    let mut result = vec![];
    while offset < end {
        let kind = u16::from_be_bytes([hello[offset], hello[offset + 1]]);
        let size = usize::from(u16::from_be_bytes([hello[offset + 2], hello[offset + 3]]));
        offset += 4;
        result.push((kind, offset..offset + size));
        offset += size;
    }
    result
}

#[test]
fn real_ech_client_hello_decrypts_to_inner_name_and_alpn() {
    let (list, private) = fixture();
    let config = cached_ech_config(&list, ALPN, false, None).unwrap();
    assert!(Arc::ptr_eq(
        &config,
        &cached_ech_config(&list, ALPN, false, None).unwrap()
    ));
    let (other, _) = fixture();
    assert!(!Arc::ptr_eq(
        &config,
        &cached_ech_config(&other, ALPN, false, None).unwrap()
    ));
    let mut client =
        rustls::ClientConnection::new(config, ServerName::try_from("inner.example.test").unwrap())
            .unwrap();
    let mut wire = vec![];
    client.write_tls(&mut wire).unwrap();
    assert!(wire.windows(18).any(|s| s == b"outer.example.test"));
    assert!(!wire.windows(18).any(|s| s == b"inner.example.test"));
    // Stock rustls exposes the application ALPN in the outer hello.
    assert!(wire.windows(ALPN.len()).any(|s| s == ALPN));
    let mut aad = wire[9..].to_vec();
    let outer_extensions = extensions(&aad);
    let ech = outer_extensions
        .iter()
        .find(|(kind, _)| *kind == 0xfe0d)
        .unwrap()
        .1
        .clone();
    assert_eq!(aad[ech.start], 0); // real outer, not the inner marker
    assert_eq!(&aad[ech.start + 1..ech.start + 6], &[0, 1, 0, 1, 7]);
    let mut offset = ech.start + 6;
    let enc_len = usize::from(u16::from_be_bytes([aad[offset], aad[offset + 1]]));
    offset += 2;
    let enc = EncapsulatedSecret(aad[offset..offset + enc_len].to_vec());
    offset += enc_len;
    let size = usize::from(u16::from_be_bytes([aad[offset], aad[offset + 1]]));
    offset += 2;
    let ciphertext = aad[offset..offset + size].to_vec();
    aad[offset..offset + size].fill(0);
    let info = [b"tls ech\0".as_slice(), &list[2..]].concat();
    let inner = SUITES[0]
        .open(&enc, &info, &aad, &ciphertext, &private)
        .unwrap();
    assert!(inner.windows(18).any(|s| s == b"inner.example.test"));
    let inner_extensions = extensions(&inner);
    let compressed = inner_extensions
        .iter()
        .find(|(kind, _)| *kind == 0xfd00)
        .unwrap()
        .1
        .clone();
    assert!(inner[compressed].windows(2).any(|s| s == [0, 16]));
    let alpn = outer_extensions
        .iter()
        .find(|(kind, _)| *kind == 16)
        .unwrap()
        .1
        .clone();
    assert_eq!(&aad[alpn], &[&[0, 12, 11], ALPN].concat());
}

#[test]
fn malformed_configs_and_untrusted_retry_values_are_rejected() {
    for text in ["", "AAAA", "not base64", "===="] {
        assert!(EchClient::new(text).is_err());
    }
    let (list, _) = fixture();
    assert!(EchClient::new(&base64::engine::general_purpose::STANDARD.encode(&list)).is_ok());
    let mut bad = list.clone();
    bad[1] ^= 1;
    assert!(parse_ech_config_list(&bad).is_err());
    assert!(retry_config(&std::io::Error::other("mock failure")).is_none());
    let rejection = |configs| {
        std::io::Error::other(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(configs),
        ))
    };
    assert!(retry_config(&rejection(None)).is_none());
    use rustls::internal::msgs::{codec::Reader, handshake::EchConfigPayload};
    let configs = Vec::<EchConfigPayload>::read(&mut Reader::init(&list)).unwrap();
    assert_eq!(retry_config(&rejection(Some(configs))).unwrap(), list);
}

#[tokio::test]
async fn authenticated_rejection_retries_once_and_keeps_the_replacement_in_memory() {
    use rustls::internal::msgs::{codec::Reader, handshake::EchConfigPayload};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (original, _) = fixture();
    let (replacement, _) = fixture();
    let rejected = || {
        let configs = Vec::<EchConfigPayload>::read(&mut Reader::init(&replacement)).unwrap();
        std::io::Error::other(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(Some(configs)),
        ))
    };
    let client = EchClient {
        config: Mutex::new(original.clone()),
    };
    let count = AtomicUsize::new(0);
    let result = client
        .retry(
            true,
            |offer| {
                let attempt = count.fetch_add(1, Ordering::SeqCst);
                assert_eq!(
                    offer,
                    if attempt == 0 {
                        original.clone()
                    } else {
                        replacement.clone()
                    }
                );
                std::future::ready(if attempt == 0 { Err(rejected()) } else { Ok(7) })
            },
            |_| Ok(()),
        )
        .await
        .unwrap();
    assert_eq!(result, 7);
    assert_eq!(count.load(Ordering::SeqCst), 2);
    assert_eq!(*client.config.lock().unwrap(), replacement);
    let count = AtomicUsize::new(0);
    assert!(
        client
            .retry(
                true,
                |_| {
                    count.fetch_add(1, Ordering::SeqCst);
                    std::future::ready(Err::<(), _>(rejected()))
                },
                |_| Ok(()),
            )
            .await
            .is_err()
    );
    assert_eq!(count.load(Ordering::SeqCst), 2);
    let count = AtomicUsize::new(0);
    assert!(
        client
            .retry(
                true,
                |_| {
                    count.fetch_add(1, Ordering::SeqCst);
                    std::future::ready(Err::<(), _>(std::io::Error::other("mock TLS error")))
                },
                |_| Ok(()),
            )
            .await
            .is_err()
    );
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn unauthenticated_or_unverified_retry_never_replaces_stored_config() {
    use rustls::internal::msgs::{codec::Reader, handshake::EchConfigPayload};
    use std::sync::atomic::{AtomicUsize, Ordering};
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let (original, _) = fixture();
        let (replacement, _) = fixture();
        let rejected = || {
            let configs = Vec::<EchConfigPayload>::read(&mut Reader::init(&replacement)).unwrap();
            std::io::Error::other(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(Some(configs)),
            ))
        };

        // skip_verify == true (allow_retry == false) must reject retry adoption completely.
        let client = EchClient {
            config: Mutex::new(original.clone()),
        };
        let attempts = AtomicUsize::new(0);
        assert!(
            client
                .retry(
                    false,
                    |offer| {
                        attempts.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(offer, original);
                        std::future::ready(Err::<(), _>(rejected()))
                    },
                    |_| Ok(()),
                )
                .await
                .is_err()
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(*client.config.lock().unwrap(), original);

        // Failed attempt 1 must not commit the retry config.
        let attempts = AtomicUsize::new(0);
        assert!(
            client
                .retry(
                    true,
                    |offer| {
                        let attempt = attempts.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(
                            &offer,
                            if attempt == 0 {
                                &original
                            } else {
                                &replacement
                            }
                        );
                        std::future::ready(Err::<(), _>(if attempt == 0 {
                            rejected()
                        } else {
                            std::io::Error::other("mock retry failure")
                        }))
                    },
                    |_| Ok(()),
                )
                .await
                .is_err()
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(*client.config.lock().unwrap(), original);

        // Attempt 1 failing verify_negotiation must not commit the retry config.
        let attempts = AtomicUsize::new(0);
        assert!(
            client
                .retry(
                    true,
                    |offer| {
                        let attempt = attempts.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(
                            &offer,
                            if attempt == 0 {
                                &original
                            } else {
                                &replacement
                            }
                        );
                        std::future::ready(if attempt == 0 { Err(rejected()) } else { Ok(1) })
                    },
                    |_| bail!("mock negotiation verification failure"),
                )
                .await
                .is_err()
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(*client.config.lock().unwrap(), original);
    })
    .await
    .unwrap();
}

#[test]
fn negotiation_never_accepts_grease_rejection_tls12_or_wrong_alpn() {
    let tls13 = Some(rustls::ProtocolVersion::TLSv1_3);
    assert!(verify_negotiation(EchStatus::Accepted, tls13, Some(ALPN)).is_ok());
    for status in [
        EchStatus::Grease,
        EchStatus::NotOffered,
        EchStatus::Rejected,
        EchStatus::Offered,
    ] {
        assert!(verify_negotiation(status, tls13, Some(ALPN)).is_err());
    }
    assert!(
        verify_negotiation(
            EchStatus::Accepted,
            Some(rustls::ProtocolVersion::TLSv1_2),
            Some(ALPN)
        )
        .is_err()
    );
    assert!(verify_negotiation(EchStatus::Accepted, tls13, None).is_err());
    assert!(verify_negotiation(EchStatus::Accepted, tls13, Some(b"h2")).is_err());
}
