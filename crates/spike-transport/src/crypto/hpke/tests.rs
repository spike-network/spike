use super::*;

fn hex(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

// RFC 9180 Appendix A.1.1 and A.2.1; public synthetic vector keys.
#[test]
fn rfc9180_base_mode_vectors() {
    for (suite, ephemeral, recipient, encapsulated, expected) in [
        (
            Suite(HpkeAead::AES_128_GCM, &aead::AES_128_GCM),
            "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736",
            "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
            "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
            [
                "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a",
                "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84",
            ],
        ),
        (
            Suite(HpkeAead::CHACHA20_POLY_1305, &aead::CHACHA20_POLY1305),
            "f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600",
            "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a",
            "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
            [
                "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
                "6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c",
            ],
        ),
    ] {
        let (enc, mut sender) = suite
            .sender(
                b"Ode on a Grecian Urn",
                &HpkePublicKey(hex(recipient)),
                key(&hex(ephemeral)).unwrap(),
            )
            .unwrap();
        assert_eq!(enc.0, hex(encapsulated));
        for (sequence, expected) in expected.iter().enumerate() {
            let ciphertext = sender
                .seal(
                    format!("Count-{sequence}").as_bytes(),
                    b"Beauty is truth, truth beauty",
                )
                .unwrap();
            assert_eq!(ciphertext, hex(expected));
        }
    }
}

#[test]
fn every_suite_authenticates_context_data_and_rejects_low_order_keys() {
    for suite in SUITES {
        let (public, private) = suite.generate_key_pair().unwrap();
        let (enc, mut sender) = suite.setup_sealer(b"mock-info", &public).unwrap();
        let mut receiver = suite.setup_opener(&enc, b"mock-info", &private).unwrap();
        for index in 0u64..260 {
            let text = index.to_be_bytes();
            let ciphertext = sender.seal(b"mock-aad", &text).unwrap();
            assert_eq!(receiver.open(b"mock-aad", &ciphertext).unwrap(), text);
        }
        let (enc, ciphertext) = suite
            .seal(b"mock-info", b"mock-aad", b"mock payload", &public)
            .unwrap();
        assert!(
            suite
                .open(&enc, b"other-info", b"mock-aad", &ciphertext, &private)
                .is_err()
        );
        assert!(
            suite
                .open(&enc, b"mock-info", b"other-aad", &ciphertext, &private)
                .is_err()
        );
        let mut corrupt = ciphertext;
        corrupt[0] ^= 1;
        assert!(
            suite
                .open(&enc, b"mock-info", b"mock-aad", &corrupt, &private)
                .is_err()
        );
        assert!(
            suite
                .setup_sealer(b"info", &HpkePublicKey(vec![0; 32]))
                .is_err()
        );
        assert!(
            suite
                .setup_sealer(b"info", &HpkePublicKey(vec![0; 31]))
                .is_err()
        );
    }
}

#[test]
fn failed_open_preserves_sequence_number_per_rfc9180() {
    for suite in SUITES {
        let (public, private) = suite.generate_key_pair().unwrap();
        let (enc, mut sender) = suite.setup_sealer(b"mock-info", &public).unwrap();
        let mut receiver = suite.setup_opener(&enc, b"mock-info", &private).unwrap();

        let ct0 = sender.seal(b"aad-0", b"msg-0").unwrap();
        let ct1 = sender.seal(b"aad-1", b"msg-1").unwrap();

        // Wrong AAD and corrupted ciphertext must fail without advancing sequence.
        assert!(receiver.open(b"wrong-aad", &ct0).is_err());
        let mut corrupt = ct0.clone();
        corrupt[0] ^= 0xff;
        assert!(receiver.open(b"aad-0", &corrupt).is_err());

        // Subsequent valid opens at sequence 0 and 1 must still succeed.
        assert_eq!(receiver.open(b"aad-0", &ct0).unwrap(), b"msg-0");
        assert!(receiver.open(b"wrong-aad", &ct1).is_err());
        assert_eq!(receiver.open(b"aad-1", &ct1).unwrap(), b"msg-1");
    }
}
