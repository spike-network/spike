use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, ML_KEM_768};
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use std::{collections::BTreeMap, sync::Mutex};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

// A session ID hook only receives public bytes. Remembered secrets live no
// longer than their ActiveKeyExchange, including cancellation before the
// ClientHello is built.
static PENDING: Mutex<BTreeMap<[u8; 32], Zeroizing<[u8; 32]>>> = Mutex::new(BTreeMap::new());
const CAPACITY: usize = 2048;
pub(crate) fn take(public: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
    PENDING.lock().ok()?.remove(public)
}

/// X25519MLKEM768 (or X25519 alone), as a TLS 1.3 key share. `remember`
/// keeps the X25519 secret available to [`take`] until the exchange ends.
#[derive(Debug)]
pub(crate) struct Group {
    hybrid: bool,
    remember: bool,
}
/// Hybrid share for client fingerprints, which rustls' ring provider lacks.
pub(crate) static HYBRID: Group = Group {
    hybrid: true,
    remember: false,
};
pub(crate) static REMEMBERED_HYBRID: Group = Group {
    hybrid: true,
    remember: true,
};
pub(crate) static REMEMBERED_X25519: Group = Group {
    hybrid: false,
    remember: true,
};

impl SupportedKxGroup for Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let failure = || Error::General("TLS key generation unavailable".into());
        let mut bytes = Zeroizing::new([0; 32]);
        getrandom::fill(bytes.as_mut()).map_err(|_| failure())?;
        let secret = StaticSecret::from(*bytes);
        let public = PublicKey::from(&secret).to_bytes();
        let kem = if self.hybrid {
            Some(DecapsulationKey::generate(&ML_KEM_768).map_err(|_| failure())?)
        } else {
            None
        };
        let mut wire = Vec::with_capacity(if self.hybrid { 1216 } else { 32 });
        if let Some(kem) = &kem {
            let key = kem
                .encapsulation_key()
                .and_then(|k| k.key_bytes())
                .map_err(|_| failure())?;
            wire.extend_from_slice(key.as_ref());
        }
        wire.extend_from_slice(&public);
        if self.remember {
            let mut pending = PENDING.lock().map_err(|_| failure())?;
            if pending.len() >= CAPACITY {
                return Err(Error::General("REALITY handshake capacity reached".into()));
            }
            pending.insert(public, bytes);
        }
        Ok(Box::new(Exchange {
            secret,
            public,
            wire,
            kem,
            remembered: self.remember,
        }))
    }
    fn name(&self) -> NamedGroup {
        if self.hybrid {
            NamedGroup::X25519MLKEM768
        } else {
            NamedGroup::X25519
        }
    }
    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct Exchange {
    secret: StaticSecret,
    public: [u8; 32],
    wire: Vec<u8>,
    kem: Option<DecapsulationKey>,
    remembered: bool,
}
fn invalid() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}
impl Exchange {
    fn x25519(&self, peer: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
        let peer: [u8; 32] = peer.try_into().map_err(|_| invalid())?;
        let secret = self.secret.diffie_hellman(&PublicKey::from(peer));
        if !secret.was_contributory() {
            return Err(invalid());
        }
        Ok(Zeroizing::new(secret.to_bytes()))
    }
}
impl Drop for Exchange {
    fn drop(&mut self) {
        if self.remembered {
            let _ = take(&self.public);
        }
    }
}
impl ActiveKeyExchange for Exchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        if let Some(kem) = &self.kem {
            if peer.len() != 1120 {
                return Err(invalid());
            }
            let kem_secret = kem
                .decapsulate(Ciphertext::from(&peer[..1088]))
                .map_err(|_| invalid())?;
            let x_secret = self.x25519(&peer[1088..])?;
            let mut secret = Zeroizing::new(Vec::with_capacity(64));
            secret.extend_from_slice(kem_secret.as_ref());
            secret.extend_from_slice(x_secret.as_ref());
            Ok(SharedSecret::from(secret.as_slice()))
        } else {
            self.complete_hybrid_component(peer)
        }
    }
    fn complete_hybrid_component(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        Ok(SharedSecret::from(self.x25519(peer)?.as_slice()))
    }
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        self.kem
            .as_ref()
            .map(|_| (NamedGroup::X25519, self.public.as_slice()))
    }
    fn pub_key(&self) -> &[u8] {
        &self.wire
    }
    fn group(&self) -> NamedGroup {
        if self.kem.is_some() {
            NamedGroup::X25519MLKEM768
        } else {
            NamedGroup::X25519
        }
    }
}
