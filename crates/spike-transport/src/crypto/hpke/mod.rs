//! RFC 9180 base mode, using the existing X25519 and ring primitives.

use ring::{aead, hkdf, hmac};
use rustls::internal::msgs::{
    enums::{HpkeAead, HpkeKdf, HpkeKem},
    handshake::HpkeSymmetricCipherSuite,
};
use rustls::{Error, crypto::hpke::*};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

#[derive(Debug)]
pub(crate) struct Suite(HpkeAead, &'static aead::Algorithm);

pub(crate) static SUITES: &[&dyn Hpke] = &[
    &Suite(HpkeAead::AES_128_GCM, &aead::AES_128_GCM),
    &Suite(HpkeAead::AES_256_GCM, &aead::AES_256_GCM),
    &Suite(HpkeAead::CHACHA20_POLY_1305, &aead::CHACHA20_POLY1305),
];

fn error() -> Error {
    Error::General("HPKE operation failed".into())
}

fn random_secret() -> Result<StaticSecret, Error> {
    let mut bytes = Zeroizing::new([0; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|_| error())?;
    Ok(StaticSecret::from(*bytes))
}

fn key(bytes: &[u8]) -> Result<StaticSecret, Error> {
    Ok(StaticSecret::from(
        <[u8; 32]>::try_from(bytes).map_err(|_| error())?,
    ))
}

fn public(bytes: &[u8]) -> Result<PublicKey, Error> {
    Ok(PublicKey::from(
        <[u8; 32]>::try_from(bytes).map_err(|_| error())?,
    ))
}

fn extract(salt: &[u8], suite: &[u8], label: &[u8], input: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut data = Zeroizing::new(b"HPKE-v1".to_vec());
    data.extend_from_slice(suite);
    data.extend_from_slice(label);
    data.extend_from_slice(input);
    Zeroizing::new(
        hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, salt), &data)
            .as_ref()
            .to_vec(),
    )
}

struct Length(usize);
impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand(
    prk: &[u8],
    suite: &[u8],
    label: &[u8],
    info: &[u8],
    size: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut output = Zeroizing::new(vec![0; size]);
    hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, prk)
        .expand(
            &[&(size as u16).to_be_bytes(), b"HPKE-v1", suite, label, info],
            Length(size),
        )
        .map_err(|_| error())?
        .fill(&mut output)
        .map_err(|_| error())?;
    Ok(output)
}

impl Suite {
    fn context(
        &self,
        secret: &StaticSecret,
        peer: &PublicKey,
        enc: &[u8],
        recipient: &[u8],
        info: &[u8],
    ) -> Result<Context, Error> {
        let shared = secret.diffie_hellman(peer);
        if !shared.was_contributory() {
            return Err(error());
        }
        let kem = b"KEM\x00\x20";
        let prk = extract(&[], kem, b"eae_prk", shared.as_bytes());
        let kem_context = [enc, recipient].concat();
        let shared = expand(&prk, kem, b"shared_secret", &kem_context, 32)?;
        let suite = [
            b"HPKE".as_slice(),
            &[0, 32, 0, 1],
            &u16::from(self.0).to_be_bytes(),
        ]
        .concat();
        let mut context = Zeroizing::new(vec![0]); // base mode; no PSK or authentication key.
        context.extend_from_slice(&extract(&[], &suite, b"psk_id_hash", &[]));
        context.extend_from_slice(&extract(&[], &suite, b"info_hash", info));
        let secret = extract(&shared, &suite, b"secret", &[]);
        let key = expand(&secret, &suite, b"key", &context, self.1.key_len())?;
        let nonce = expand(&secret, &suite, b"base_nonce", &context, 12)?;
        Ok(Context {
            key: aead::LessSafeKey::new(aead::UnboundKey::new(self.1, &key).map_err(|_| error())?),
            nonce: nonce.as_slice().try_into().map_err(|_| error())?,
            sequence: 0,
        })
    }

    fn sender(
        &self,
        info: &[u8],
        recipient: &HpkePublicKey,
        secret: StaticSecret,
    ) -> Result<(EncapsulatedSecret, Context), Error> {
        let enc = PublicKey::from(&secret).to_bytes();
        let context = self.context(&secret, &public(&recipient.0)?, &enc, &recipient.0, info)?;
        Ok((EncapsulatedSecret(enc.to_vec()), context))
    }
}

struct Context {
    key: aead::LessSafeKey,
    nonce: [u8; 12],
    sequence: u64,
}

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HpkeContext").finish_non_exhaustive()
    }
}

impl Context {
    fn compute_nonce(&self) -> aead::Nonce {
        let mut nonce = self.nonce;
        for (byte, sequence) in nonce[4..].iter_mut().zip(self.sequence.to_be_bytes()) {
            *byte ^= sequence;
        }
        aead::Nonce::assume_unique_for_key(nonce)
    }
}

impl HpkeSealer for Context {
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let next_sequence = self.sequence.checked_add(1).ok_or_else(error)?;
        let nonce = self.compute_nonce();
        let mut ciphertext = Vec::with_capacity(plaintext.len() + self.key.algorithm().tag_len());
        ciphertext.extend_from_slice(plaintext);
        self.key
            .seal_in_place_append_tag(nonce, aead::Aad::from(aad), &mut ciphertext)
            .map_err(|_| error())?;
        self.sequence = next_sequence;
        Ok(ciphertext)
    }
}

impl HpkeOpener for Context {
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        let next_sequence = self.sequence.checked_add(1).ok_or_else(error)?;
        let nonce = self.compute_nonce();
        let mut plaintext = ciphertext.to_vec();
        let size = self
            .key
            .open_in_place(nonce, aead::Aad::from(aad), &mut plaintext)
            .map_err(|_| error())?
            .len();
        plaintext.truncate(size);
        self.sequence = next_sequence;
        Ok(plaintext)
    }
}

impl Hpke for Suite {
    fn suite(&self) -> HpkeSuite {
        HpkeSuite {
            kem: HpkeKem::DHKEM_X25519_HKDF_SHA256,
            sym: HpkeSymmetricCipherSuite {
                kdf_id: HpkeKdf::HKDF_SHA256,
                aead_id: self.0,
            },
        }
    }
    fn seal(
        &self,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        pub_key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Vec<u8>), Error> {
        let (enc, mut context) = self.setup_sealer(info, pub_key)?;
        Ok((enc, context.seal(aad, plaintext)?))
    }
    fn setup_sealer(
        &self,
        info: &[u8],
        pub_key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Box<dyn HpkeSealer>), Error> {
        let (enc, context) = self.sender(info, pub_key, random_secret()?)?;
        Ok((enc, Box::new(context)))
    }
    fn open(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        secret: &HpkePrivateKey,
    ) -> Result<Vec<u8>, Error> {
        self.setup_opener(enc, info, secret)?.open(aad, ciphertext)
    }
    fn setup_opener(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        secret: &HpkePrivateKey,
    ) -> Result<Box<dyn HpkeOpener>, Error> {
        let secret = key(secret.secret_bytes())?;
        let recipient = PublicKey::from(&secret);
        Ok(Box::new(self.context(
            &secret,
            &public(&enc.0)?,
            &enc.0,
            recipient.as_bytes(),
            info,
        )?))
    }
    fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), Error> {
        let secret = random_secret()?;
        Ok((
            HpkePublicKey(PublicKey::from(&secret).as_bytes().to_vec()),
            secret.to_bytes().to_vec().into(),
        ))
    }
}

#[cfg(test)]
mod tests;
