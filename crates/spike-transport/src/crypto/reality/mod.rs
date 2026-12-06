//! Authenticated REALITY TLS over a client fingerprint ClientHello.
//! Wire reference: XTLS/Xray-core reality.go. No ordinary-certificate
//! fallback yields a usable stream.

#[cfg(test)]
mod hook_tests;
#[cfg(test)]
mod tests;

use crate::fingerprint::{ClientFingerprint, key_share};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{aead, hkdf, hmac};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientHelloRewriter, ClientHelloSessionIdHook, Resumption};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct RealityConfig {
    pub server_name: String,
    public_key: [u8; 32],
    short_id: [u8; 8],
    fingerprint: ClientFingerprint,
    mldsa65_verify: Option<Arc<[u8]>>,
}

impl std::fmt::Debug for RealityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityConfig")
            .field("server_name", &self.server_name)
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl RealityConfig {
    pub fn history_key(&self) -> (&str, &[u8; 32], &[u8; 8]) {
        (&self.server_name, &self.public_key, &self.short_id)
    }

    pub fn mldsa65_verify_key(&self) -> Option<&[u8]> {
        self.mldsa65_verify.as_deref()
    }

    pub fn with_mldsa65_verify(mut self, key: Option<&str>) -> Result<Self> {
        self.mldsa65_verify = key
            .map(|key| {
                let bytes = URL_SAFE_NO_PAD
                    .decode(key.trim_end_matches('='))
                    .map_err(|_| {
                        anyhow::anyhow!("REALITY ML-DSA-65 public key must be base64url")
                    })?;
                ensure!(
                    bytes.len() == 1952,
                    "REALITY ML-DSA-65 public key must contain 1952 bytes"
                );
                Ok::<_, anyhow::Error>(Arc::from(bytes))
            })
            .transpose()?;
        Ok(self)
    }
    /// The ClientHello template; never [`ClientFingerprint::None`].
    pub fn fingerprint(&self) -> ClientFingerprint {
        self.fingerprint
    }
    /// REALITY always imitates a browser; `none` selects Apple 26 like `auto`.
    pub fn new(
        name: &str,
        public_key: &str,
        short_id: &str,
        fingerprint: ClientFingerprint,
    ) -> Result<Self> {
        ensure!(
            !name.eq_ignore_ascii_case("off")
                && matches!(
                    ServerName::try_from(name.to_owned()),
                    Ok(ServerName::DnsName(_))
                ),
            "REALITY requires a DNS server name in sni"
        );
        ensure!(
            public_key.len() == 43 || public_key.len() == 44 && public_key.ends_with('='),
            "REALITY public key must be a base64url X25519 key"
        );
        let bytes = URL_SAFE_NO_PAD
            .decode(public_key.trim_end_matches('='))
            .map_err(|_| anyhow::anyhow!("REALITY public key must be a base64url X25519 key"))?;
        let public_key: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("REALITY public key must contain 32 bytes"))?;
        let probe = StaticSecret::from([0x42; 32]).diffie_hellman(&PublicKey::from(public_key));
        ensure!(
            probe.was_contributory(),
            "REALITY public key is not contributory"
        );
        ensure!(
            short_id.len() <= 16 && short_id.len().is_multiple_of(2),
            "REALITY short id must contain at most 16 even hexadecimal digits"
        );
        let mut decoded = [0; 8];
        for (i, pair) in short_id.as_bytes().chunks(2).enumerate() {
            let value = std::str::from_utf8(pair)
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
                .context("REALITY short id must be hexadecimal")?;
            decoded[i] = value;
        }
        Ok(Self {
            server_name: name.to_owned(),
            public_key,
            short_id: decoded,
            mldsa65_verify: None,
            fingerprint: match fingerprint {
                ClientFingerprint::None => ClientFingerprint::Apple26,
                fingerprint => fingerprint,
            },
        })
    }
}

#[derive(Default)]
struct State(
    Mutex<Option<Zeroizing<[u8; 32]>>>,
    AtomicBool,
    Mutex<HandshakeHellos>,
);

#[derive(Default)]
struct HandshakeHellos {
    client: Vec<u8>,
    server: Vec<u8>,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RealityAuthentication(<redacted>)")
    }
}

#[derive(Debug)]
struct Authentication {
    config: RealityConfig,
    state: Arc<State>,
}

fn auth_key(
    secret: &[u8; 32],
    public: &[u8; 32],
    random: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    let shared = StaticSecret::from(*secret).diffie_hellman(&PublicKey::from(*public));
    ensure!(shared.was_contributory(), "REALITY key agreement failed");
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &random[..20]);
    let prk = salt.extract(shared.as_bytes());
    let mut out = Zeroizing::new([0; 32]);
    prk.expand(&[b"REALITY"], hkdf::HKDF_SHA256)
        .map_err(|_| anyhow::anyhow!("REALITY key derivation failed"))?
        .fill(out.as_mut())
        .map_err(|_| anyhow::anyhow!("REALITY key derivation failed"))?;
    Ok(out)
}

impl ClientHelloSessionIdHook for Authentication {
    fn session_id(&self, random: &[u8; 32], public: Option<&[u8]>, raw: &[u8]) -> Option<[u8; 32]> {
        let public = public?;
        let public: [u8; 32] = public
            .get(public.len().checked_sub(32)?..)?
            .try_into()
            .ok()?;
        let secret = key_share::take(&public)?;
        let key = auth_key(&secret, &self.config.public_key, random).ok()?;
        let mut plain = Vec::with_capacity(32);
        // Protocol client version, reserved byte, timestamp and padded short id.
        plain.extend_from_slice(&[26, 10, 21, 0]);
        let now =
            u32::try_from(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()?;
        plain.extend_from_slice(&now.to_be_bytes());
        plain.extend_from_slice(&self.config.short_id);
        let cipher =
            aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, key.as_ref()).ok()?);
        cipher
            .seal_in_place_append_tag(
                aead::Nonce::try_assume_unique_for_key(&random[20..]).ok()?,
                aead::Aad::from(raw),
                &mut plain,
            )
            .ok()?;
        let session = plain.as_slice().try_into().ok()?;
        *self.state.0.lock().ok()? = Some(key);
        Some(session)
    }

    fn client_hello_sent(&self, encoded: &[u8]) {
        if self.config.mldsa65_verify.is_some()
            && let Ok(mut hellos) = self.state.2.lock()
        {
            hellos.client = encoded.to_vec();
        }
    }

    fn server_hello_received(&self, encoded: &[u8]) {
        if self.config.mldsa65_verify.is_some()
            && let Ok(mut hellos) = self.state.2.lock()
        {
            hellos.server = encoded.to_vec();
        }
    }
}

#[derive(Debug)]
struct Verifier(Arc<State>, Option<Arc<[u8]>>);

fn verify_mldsa65(
    public_key: &[u8],
    signature: Option<&[u8]>,
    auth_key: &[u8],
    ed25519: &[u8],
    hellos: &HandshakeHellos,
) -> Result<(), Error> {
    use aws_lc_rs::signature::{ML_DSA_65, UnparsedPublicKey};
    let invalid = || Error::General("REALITY ML-DSA-65 authentication failed".into());
    let signature = signature.ok_or_else(invalid)?;
    if hellos.client.is_empty() || hellos.server.is_empty() {
        return Err(invalid());
    }
    let mut transcript = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA512, auth_key));
    transcript.update(ed25519);
    transcript.update(&hellos.client);
    transcript.update(&hellos.server);
    UnparsedPublicKey::new(&ML_DSA_65, public_key)
        .verify(transcript.sign().as_ref(), signature)
        .map_err(|_| invalid())
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        use x509_parser::{oid_registry::OID_SIG_ED25519, prelude::*};
        let invalid = || Error::General("REALITY server authentication failed".into());
        let (remaining, cert) = X509Certificate::from_der(cert.as_ref()).map_err(|_| invalid())?;
        if !remaining.is_empty()
            || cert.public_key().algorithm.algorithm != OID_SIG_ED25519
            || cert.public_key().subject_public_key.unused_bits != 0
            || cert.public_key().subject_public_key.data.len() != 32
            || cert.signature_value.unused_bits != 0
        {
            return Err(invalid());
        }
        let state = self.0.0.lock().map_err(|_| invalid())?;
        let key = state.as_ref().ok_or_else(invalid)?;
        hmac::verify(
            &hmac::Key::new(hmac::HMAC_SHA512, key.as_ref()),
            &cert.public_key().subject_public_key.data,
            &cert.signature_value.data,
        )
        .map_err(|_| invalid())?;
        if let Some(public_key) = &self.1 {
            let hellos = self.0.2.lock().map_err(|_| invalid())?;
            verify_mldsa65(
                public_key,
                cert.extensions().first().map(|entry| entry.value),
                key.as_ref(),
                &cert.public_key().subject_public_key.data,
                &hellos,
            )?;
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("REALITY requires TLS 1.3".into()))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            signature,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Records whether the fingerprint rewrite ran for the latest hello.
#[derive(Debug)]
struct Tracked {
    hello: Arc<dyn ClientHelloRewriter>,
    state: Arc<State>,
}

impl ClientHelloRewriter for Tracked {
    fn rewrite(&self, raw: &[u8], retry: bool) -> Option<Vec<u8>> {
        self.state.1.store(false, Ordering::Release);
        let hello = self.hello.rewrite(raw, retry)?;
        self.state.1.store(true, Ordering::Release);
        Some(hello)
    }
}

fn client_config(config: &RealityConfig) -> Result<(Arc<ClientConfig>, Arc<State>)> {
    let state = Arc::new(State::default());
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![&key_share::REMEMBERED_HYBRID, &key_share::REMEMBERED_X25519];
    let mut tls = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Verifier(
            state.clone(),
            config.mldsa65_verify.clone(),
        )))
        .with_no_client_auth();
    tls.resumption = Resumption::disabled();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    tls.cert_decompressors = config.fingerprint.decompressor().into_iter().collect();
    let hello = crate::fingerprint::rewriter(config.fingerprint)?
        .context("REALITY requires a client fingerprint")?;
    tls.client_hello_rewriter = Some(Arc::new(Tracked {
        hello,
        state: state.clone(),
    }));
    tls.session_id_hook = Some(Arc::new(Authentication {
        config: config.clone(),
        state: state.clone(),
    }));
    Ok((Arc::new(tls), state))
}

pub async fn connect<IO: AsyncRead + AsyncWrite + Unpin>(
    stream: IO,
    config: &RealityConfig,
) -> Result<tokio_rustls::client::TlsStream<IO>> {
    let (tls, state) = client_config(config)?;
    let connector = tokio_rustls::TlsConnector::from(tls);
    let handshake = connector.connect(ServerName::try_from(config.server_name.clone())?, stream);
    // Construction runs both hooks before the future can write to the stream.
    ensure!(
        state
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("REALITY authentication state unavailable"))?
            .is_some(),
        "REALITY ClientHello construction failed"
    );
    ensure!(
        state.1.load(Ordering::Acquire),
        "client fingerprint ClientHello construction failed"
    );
    let stream = tokio::time::timeout(Duration::from_secs(15), handshake)
        .await
        .context("REALITY handshake timed out")?
        .context("REALITY handshake failed")?;
    ensure!(
        state.1.load(Ordering::Acquire),
        "client fingerprint ClientHello construction failed"
    );
    Ok(stream)
}
