//! Shared client TLS configuration, identities and stream wrapping.

use super::stream::AnyStream;
use crate::fingerprint::ClientFingerprint;
use crate::hpke::SUITES;
use anyhow::{Context, Result, bail, ensure};
use rustls::ClientConfig;
use rustls::client::EchConfig;
use rustls_pki_types::{
    CertificateDer, EchConfigListBytes, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex, OnceLock};
use tokio_rustls::TlsConnector;

const MAX_CACHED_TLS_CONFIGS: usize = 128;

/// Client certificate chain and PKCS#8 key used by Surge `client-cert`.
///
/// The material is intentionally hidden from `Debug`; equality and hashing use
/// a content digest so it can safely participate in TLS/session cache keys.
#[derive(Clone)]
pub struct TlsClientIdentity {
    cert_chain_der: Arc<[Vec<u8>]>,
    private_key_pkcs8_der: Arc<[u8]>,
    cache_key: [u8; 32],
}

impl TlsClientIdentity {
    pub fn from_pkcs8_der(
        cert_chain_der: Vec<Vec<u8>>,
        private_key_pkcs8_der: Vec<u8>,
    ) -> Result<Self> {
        if cert_chain_der.is_empty() {
            bail!("TLS client identity has no certificate chain");
        }
        if cert_chain_der.iter().any(Vec::is_empty) {
            bail!("TLS client identity contains an empty certificate");
        }
        if private_key_pkcs8_der.is_empty() {
            bail!("TLS client identity has no private key");
        }

        let mut digest = Sha256::new();
        for certificate in &cert_chain_der {
            digest.update((certificate.len() as u64).to_be_bytes());
            digest.update(certificate);
        }
        digest.update((private_key_pkcs8_der.len() as u64).to_be_bytes());
        digest.update(&private_key_pkcs8_der);

        Ok(Self {
            cert_chain_der: cert_chain_der.into(),
            private_key_pkcs8_der: private_key_pkcs8_der.into(),
            cache_key: digest.finalize().into(),
        })
    }

    pub fn cache_key(&self) -> [u8; 32] {
        self.cache_key
    }

    fn rustls_material(&self) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let certificates = self
            .cert_chain_der
            .iter()
            .cloned()
            .map(CertificateDer::from)
            .collect();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            self.private_key_pkcs8_der.to_vec(),
        ));
        (certificates, key)
    }
}

impl fmt::Debug for TlsClientIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsClientIdentity")
            .field("certificate_count", &self.cert_chain_der.len())
            .field("private_key", &"<redacted>")
            .finish()
    }
}

impl PartialEq for TlsClientIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.cache_key == other.cache_key
    }
}

impl Eq for TlsClientIdentity {}

impl Hash for TlsClientIdentity {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.cache_key.hash(state);
    }
}

/// TLS-wrap an arbitrary stream with all common Surge TLS parameters.
///
/// `verify_name`, when set, separates certificate validation from SNI: the
/// ClientHello carries `sni` (or the server hostname) but the server
/// certificate must be valid for `verify_name` (Surge `server-cert-verify-name`).
pub async fn wrap_tls_stream_proxy_configured(
    stream: AnyStream,
    server: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    fingerprint: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
) -> Result<AnyStream> {
    wrap_tls_stream_proxy_configured_with_identity(
        stream,
        server,
        TlsSettings {
            sni,
            skip_cert_verify,
            fingerprint,
            alpn,
            verify_name,
            client_identity: None,
            client_fingerprint: ClientFingerprint::None,
            client_random: None,
        },
    )
    .await
}

/// Owned inline TLS policy parameters stored on proxy configurations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct TlsConfig {
    /// ClientHello server name; `None` uses the server hostname.
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    /// SHA-256 pin of the server certificate.
    pub server_cert_fingerprint_sha256: Option<[u8; 32]>,
    pub alpn: Vec<String>,
    pub client_identity: Option<Arc<TlsClientIdentity>>,
    /// Validate the server certificate against this name instead of the SNI.
    pub server_cert_verify_name: Option<String>,
    /// ClientHello template (`client-fingerprint`); the default is native.
    pub client_fingerprint: ClientFingerprint,
}

impl TlsConfig {
    /// Borrow these owned settings for a TLS handshake.
    pub fn as_settings<'a>(
        &'a self,
        client_random: Option<&'a crate::ClientRandomRule>,
    ) -> TlsSettings<'a> {
        TlsSettings {
            sni: self.sni.as_deref(),
            skip_cert_verify: self.skip_cert_verify,
            fingerprint: self.server_cert_fingerprint_sha256,
            alpn: &self.alpn,
            verify_name: self.server_cert_verify_name.as_deref(),
            client_identity: self.client_identity.as_deref(),
            client_fingerprint: self.client_fingerprint,
            client_random,
        }
    }
}

/// The common TLS policy parameters of a proxy, borrowed from its profile
/// definition.
#[derive(Clone, Copy, Debug, Default)]
pub struct TlsSettings<'a> {
    /// ClientHello server name; `None` uses the server hostname.
    pub sni: Option<&'a str>,
    pub skip_cert_verify: bool,
    /// SHA-256 pin of the server certificate.
    pub fingerprint: Option<[u8; 32]>,
    pub alpn: &'a [String],
    /// Name the certificate must be valid for, when it differs from the SNI.
    pub verify_name: Option<&'a str>,
    pub client_identity: Option<&'a TlsClientIdentity>,
    /// ClientHello template (`client-fingerprint`); the default is native.
    pub client_fingerprint: ClientFingerprint,
    /// TrustTunnel client random rule; `None` keeps a fully random value.
    pub client_random: Option<&'a crate::ClientRandomRule>,
}

/// TLS-wrap a stream and optionally present a client certificate.
pub async fn wrap_tls_stream_proxy_configured_with_identity(
    stream: AnyStream,
    server: &str,
    settings: TlsSettings<'_>,
) -> Result<AnyStream> {
    Ok(wrap_tls_stream_alpn_inner(stream, server, settings)
        .await?
        .0)
}

/// TLS-wrap a stream and report the negotiated ALPN protocol, if any.
pub async fn wrap_tls_stream_negotiated(
    stream: AnyStream,
    server: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    alpn: &[String],
) -> Result<(AnyStream, Option<Vec<u8>>)> {
    let settings = TlsSettings {
        sni,
        skip_cert_verify,
        alpn,
        ..TlsSettings::default()
    };
    wrap_tls_stream_alpn_inner(stream, server, settings).await
}

async fn wrap_tls_stream_alpn_inner(
    stream: AnyStream,
    server: &str,
    settings: TlsSettings<'_>,
) -> Result<(AnyStream, Option<Vec<u8>>)> {
    let (server_name, disable_sni) = resolve_sni(server, settings.sni);
    let alpn: Vec<Vec<u8>> = settings
        .alpn
        .iter()
        .map(|value| value.as_bytes().to_vec())
        .collect();
    let key = TlsConfigKey {
        ech: None,
        stream: true,
        verifier: verifier_key(
            settings.skip_cert_verify,
            settings.fingerprint,
            settings.verify_name,
        ),
        alpn,
        disable_sni,
        client_identity: settings.client_identity.map(TlsClientIdentity::cache_key),
        client_fingerprint: settings.client_fingerprint,
    };
    let mut config = get_tls_config(key, settings.client_identity)?;
    if let Some(rule) = settings.client_random {
        let mut custom = (*config).clone();
        custom.client_random_hook = Some(rule.hook());
        config = Arc::new(custom);
    }
    let name = ServerName::try_from(server_name.to_string())
        .map_err(|e| anyhow::anyhow!("invalid SNI `{server_name}`: {e}"))?;
    #[cfg(target_os = "linux")]
    if crate::ktls::is_supported() && crate::ktls::stream_eligible(&stream) {
        return crate::ktls::connect_any(stream, config, name)
            .await
            .with_context(|| match settings.client_fingerprint {
                ClientFingerprint::None => format!("TLS handshake to {server_name}"),
                fingerprint => {
                    format!("TLS handshake to {server_name} (client-fingerprint {fingerprint})")
                }
            });
    }
    let connector = TlsConnector::from(config);
    let tls = connector.connect(name, stream).await.with_context(|| {
        match settings.client_fingerprint {
            ClientFingerprint::None => format!("TLS handshake to {server_name}"),
            fingerprint => {
                format!("TLS handshake to {server_name} (client-fingerprint {fingerprint})")
            }
        }
    })?;
    let negotiated = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    Ok((AnyStream::new(tls), negotiated))
}

/// Resolve the certificate-validation name and whether ClientHello SNI is off.
pub fn resolve_sni<'a>(server: &'a str, sni: Option<&'a str>) -> (&'a str, bool) {
    match sni {
        Some(value) if value.eq_ignore_ascii_case("off") => (server, true),
        Some(value) => (value, false),
        None => (server, false),
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum TlsVerifierKey {
    WebPki,
    Skip,
    Fingerprint([u8; 32]),
    VerifyName(String),
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct TlsConfigKey {
    ech: Option<Vec<u8>>,
    stream: bool,
    verifier: TlsVerifierKey,
    alpn: Vec<Vec<u8>>,
    disable_sni: bool,
    client_identity: Option<[u8; 32]>,
    client_fingerprint: ClientFingerprint,
}

static TLS_CONFIG_CACHE: OnceLock<Mutex<HashMap<TlsConfigKey, Arc<ClientConfig>>>> =
    OnceLock::new();

fn tls_config_cache() -> &'static Mutex<HashMap<TlsConfigKey, Arc<ClientConfig>>> {
    TLS_CONFIG_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| Arc::new(rustls::crypto::ring::default_provider())))
}

/// Native stream TLS keeps ring's ordering and adds P-521 as a fallback.
pub fn stream_tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| {
        let mut provider = rustls::crypto::ring::default_provider();
        provider.kx_groups.push(&P521);
        Arc::new(provider)
    }))
}

#[derive(Debug)]
struct P521;

struct P521Exchange {
    private: aws_lc_rs::agreement::PrivateKey,
    public: aws_lc_rs::agreement::PublicKey,
}

impl rustls::crypto::SupportedKxGroup for P521 {
    fn start(&self) -> Result<Box<dyn rustls::crypto::ActiveKeyExchange>, rustls::Error> {
        let failure = |_| rustls::Error::General("TLS P-521 key generation failed".into());
        let private = aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::ECDH_P521)
            .map_err(failure)?;
        let public = private.compute_public_key().map_err(failure)?;
        Ok(Box::new(P521Exchange { private, public }))
    }

    fn name(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::secp521r1
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }
}

impl rustls::crypto::ActiveKeyExchange for P521Exchange {
    fn complete(
        self: Box<Self>,
        peer: &[u8],
    ) -> Result<rustls::crypto::SharedSecret, rustls::Error> {
        use aws_lc_rs::agreement::{ECDH_P521, UnparsedPublicKey, agree};
        let invalid = rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare);
        if peer.len() != 133 || peer[0] != 4 {
            return Err(invalid);
        }
        agree(
            &self.private,
            UnparsedPublicKey::new(&ECDH_P521, peer),
            invalid,
            |secret| Ok(secret.into()),
        )
    }

    fn pub_key(&self) -> &[u8] {
        self.public.as_ref()
    }

    fn group(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::secp521r1
    }
}

fn root_cert_store() -> Arc<rustls::RootCertStore> {
    static ROOTS: OnceLock<Arc<rustls::RootCertStore>> = OnceLock::new();
    Arc::clone(ROOTS.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(roots)
    }))
}

pub fn cached_tls_config_alpn(
    skip_cert_verify: bool,
    fingerprint: Option<[u8; 32]>,
    alpn: &[Vec<u8>],
    verify_name: Option<&str>,
    disable_sni: bool,
) -> Result<Arc<ClientConfig>> {
    cached_tls_config_alpn_with_identity(
        skip_cert_verify,
        fingerprint,
        alpn,
        verify_name,
        disable_sni,
        None,
    )
}

pub fn cached_tls_config_alpn_with_identity(
    skip_cert_verify: bool,
    fingerprint: Option<[u8; 32]>,
    alpn: &[Vec<u8>],
    verify_name: Option<&str>,
    disable_sni: bool,
    client_identity: Option<&TlsClientIdentity>,
) -> Result<Arc<ClientConfig>> {
    let key = TlsConfigKey {
        ech: None,
        stream: false,
        verifier: verifier_key(skip_cert_verify, fingerprint, verify_name),
        alpn: alpn.to_vec(),
        disable_sni,
        client_identity: client_identity.map(TlsClientIdentity::cache_key),
        client_fingerprint: ClientFingerprint::None,
    };
    get_tls_config(key, client_identity)
}

fn verifier_key(
    skip_cert_verify: bool,
    fingerprint: Option<[u8; 32]>,
    verify_name: Option<&str>,
) -> TlsVerifierKey {
    if let Some(expected) = fingerprint {
        TlsVerifierKey::Fingerprint(expected)
    } else if skip_cert_verify {
        TlsVerifierKey::Skip
    } else if let Some(verify_name) = verify_name {
        TlsVerifierKey::VerifyName(verify_name.to_string())
    } else {
        TlsVerifierKey::WebPki
    }
}

/// Largest ECH config list accepted from a profile or a server retry.
pub(crate) const MAX_ECH_CONFIG_LIST: usize = 65536;

/// Validates an encoded ECH config list and binds it to the supported HPKE
/// suites.
pub(crate) fn parse_ech_config_list(bytes: &[u8]) -> Result<EchConfig> {
    ensure!(
        (4..=MAX_ECH_CONFIG_LIST).contains(&bytes.len()),
        "ECH config list size is invalid"
    );
    ensure!(
        usize::from(u16::from_be_bytes([bytes[0], bytes[1]])) == bytes.len() - 2,
        "ECH config list length does not match"
    );
    EchConfig::new(EchConfigListBytes::from(bytes), SUITES)
        .map_err(|_| anyhow::anyhow!("ECH config list is unsupported"))
}

pub(super) fn cached_ech_config(
    ech: &[u8],
    alpn: &[u8],
    skip: bool,
    fingerprint: Option<[u8; 32]>,
) -> Result<Arc<ClientConfig>> {
    let key = TlsConfigKey {
        ech: Some(ech.to_vec()),
        stream: false,
        verifier: fingerprint
            .map(TlsVerifierKey::Fingerprint)
            .unwrap_or(if skip {
                TlsVerifierKey::Skip
            } else {
                TlsVerifierKey::WebPki
            }),
        alpn: vec![alpn.to_vec()],
        disable_sni: false,
        client_identity: None,
        client_fingerprint: ClientFingerprint::None,
    };
    get_tls_config(key, None)
}

fn get_tls_config(
    key: TlsConfigKey,
    client_identity: Option<&TlsClientIdentity>,
) -> Result<Arc<ClientConfig>> {
    {
        let cache = tls_config_cache()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(config) = cache.get(&key) {
            return Ok(Arc::clone(config));
        }
    }
    let config = Arc::new(build_tls_config(&key, client_identity)?);
    let mut cache = tls_config_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(existing) = cache.get(&key) {
        return Ok(Arc::clone(existing));
    }
    if cache.len() >= MAX_CACHED_TLS_CONFIGS
        && let Some(evicted) = cache.keys().next().cloned()
    {
        cache.remove(&evicted);
    }
    cache.insert(key, Arc::clone(&config));
    Ok(config)
}

fn build_tls_config(
    key: &TlsConfigKey,
    client_identity: Option<&TlsClientIdentity>,
) -> Result<ClientConfig> {
    // Templates replace the ClientHello that ECH would have to encrypt.
    ensure!(
        key.ech.is_none() || key.client_fingerprint == ClientFingerprint::None,
        "ECH cannot be combined with a client fingerprint"
    );
    let provider = key.client_fingerprint.provider(if key.stream {
        stream_tls_provider()
    } else {
        tls_provider()
    });
    let builder = if let Some(bytes) = &key.ech {
        ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_ech(rustls::client::EchMode::Enable(parse_ech_config_list(
                bytes,
            )?))
            .context("configure ECH TLS 1.3")?
    } else {
        ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .context("TLS versions")?
    };
    let builder = match &key.verifier {
        TlsVerifierKey::Fingerprint(expected) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(FingerprintVerifier {
                expected: *expected,
            })),
        TlsVerifierKey::Skip => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier)),
        TlsVerifierKey::VerifyName(verify_name) => {
            // Full X.509 validation, but against `server-cert-verify-name`
            // instead of the SNI value.
            let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
                root_cert_store(),
                provider,
            )
            .build()
            .map_err(|e| anyhow::anyhow!("tls verifier: {e}"))?;
            let verify_name = ServerName::try_from(verify_name.clone()).map_err(|e| {
                anyhow::anyhow!("invalid server-cert-verify-name `{verify_name}`: {e}")
            })?;
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(VerifyNameVerifier {
                    inner,
                    verify_name,
                }))
        }
        TlsVerifierKey::WebPki => builder.with_root_certificates(root_cert_store()),
    };
    let mut config = if let Some(identity) = client_identity {
        let (certificates, key) = identity.rustls_material();
        builder
            .with_client_auth_cert(certificates, key)
            .context("invalid TLS client certificate or private key")?
    } else {
        builder.with_no_client_auth()
    };
    config.enable_sni = !key.disable_sni;
    #[cfg(target_os = "linux")]
    {
        config.enable_secret_extraction = true;
    }
    if !key.alpn.is_empty() {
        config.alpn_protocols = key.alpn.clone();
    }
    crate::fingerprint::configure(key.client_fingerprint, &mut config)?;
    Ok(config)
}

#[derive(Debug)]
struct VerifyNameVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    verify_name: ServerName<'static>,
}

impl rustls::client::danger::ServerCertVerifier for VerifyNameVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls_pki_types::CertificateDer<'_>,
        intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            &self.verify_name,
            ocsp_response,
            now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[derive(Debug)]
struct FingerprintVerifier {
    expected: [u8; 32],
}

impl rustls::client::danger::ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let actual = Sha256::digest(end_entity.as_ref());
        if actual.as_slice() == self.expected {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "server certificate SHA-256 fingerprint mismatch".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::client::danger::ServerCertVerifier::verify_tls12_signature(
            &NoVerifier,
            message,
            cert,
            dss,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::client::danger::ServerCertVerifier::verify_tls13_signature(
            &NoVerifier,
            message,
            cert,
            dss,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::client::danger::ServerCertVerifier::supported_verify_schemes(&NoVerifier)
    }
}

#[derive(Debug)]
struct NoVerifier;

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let provider = tls_provider();
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let provider = tls_provider();
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        tls_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn native_tls12_connects_to_origins_requiring_p384_or_p521() {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["origin.example.test".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let client = ClientConfig::builder_with_provider(stream_tls_provider())
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client));
        for group in [rustls::crypto::ring::kx_group::SECP384R1, &P521] {
            let mut provider = rustls::crypto::ring::default_provider();
            provider.kx_groups = vec![group];
            let key = rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der());
            let server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert.der().clone()], key.into())
                .unwrap();
            let (client, stream) = tokio::io::duplex(4096);
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
            let (client, server) = tokio::join!(
                connector.connect(ServerName::try_from("origin.example.test").unwrap(), client),
                acceptor.accept(stream)
            );
            assert!(server.is_ok());
            assert_eq!(
                client
                    .unwrap()
                    .get_ref()
                    .1
                    .negotiated_key_exchange_group()
                    .unwrap()
                    .name(),
                group.name()
            );
        }
    }
    #[test]
    fn ech_configs_reject_client_fingerprint_templates() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        // The guard runs before the ECH list is parsed, so any bytes reach it.
        for client_fingerprint in [ClientFingerprint::Apple26, ClientFingerprint::Chromium155] {
            let key = TlsConfigKey {
                ech: Some(vec![0]),
                stream: false,
                verifier: TlsVerifierKey::WebPki,
                alpn: Vec::new(),
                disable_sni: false,
                client_identity: None,
                client_fingerprint,
            };
            let error = build_tls_config(&key, None).unwrap_err().to_string();
            assert!(error.contains("ECH cannot be combined"), "{error}");
        }
    }

    #[test]
    fn build_tls_config_with_verify_name_keeps_sni_enabled() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        // `server-cert-verify-name` must not disable SNI; it only redirects
        // certificate validation to a different name. The config should build
        // with the custom verifier and keep SNI enabled.
        let config =
            cached_tls_config_alpn(false, None, &[], Some("verify.example.test"), false).unwrap();
        assert!(config.enable_sni);
    }

    #[test]
    fn tls_config_cache_reuses_equivalent_inputs() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let first = cached_tls_config_alpn(
            false,
            None,
            &[b"h2".to_vec()],
            Some("verify.example.test"),
            false,
        )
        .unwrap();
        let second = cached_tls_config_alpn(
            false,
            None,
            &[b"h2".to_vec()],
            Some("verify.example.test"),
            false,
        )
        .unwrap();
        assert!(Arc::ptr_eq(&first, &second));

        let sni_off = cached_tls_config_alpn(
            false,
            None,
            &[b"h2".to_vec()],
            Some("verify.example.test"),
            true,
        )
        .unwrap();
        assert!(!Arc::ptr_eq(&first, &sni_off));
        assert!(!sni_off.enable_sni);
    }

    #[test]
    fn sni_off_keeps_the_server_as_the_validation_name() {
        assert_eq!(resolve_sni("proxy.test", None), ("proxy.test", false));
        assert_eq!(
            resolve_sni("proxy.test", Some("front.test")),
            ("front.test", false)
        );
        assert_eq!(resolve_sni("proxy.test", Some("OFF")), ("proxy.test", true));
    }

    #[test]
    fn fingerprint_verifier_checks_the_leaf_certificate_der() {
        let certificate = rustls_pki_types::CertificateDer::from(vec![1, 2, 3, 4]);
        let expected: [u8; 32] = Sha256::digest(certificate.as_ref()).into();
        let verifier = FingerprintVerifier { expected };
        let server_name = ServerName::try_from("proxy.test").unwrap();
        assert!(
            rustls::client::danger::ServerCertVerifier::verify_server_cert(
                &verifier,
                &certificate,
                &[],
                &server_name,
                &[],
                rustls_pki_types::UnixTime::since_unix_epoch(std::time::Duration::ZERO),
            )
            .is_ok()
        );

        let mismatch = FingerprintVerifier { expected: [0; 32] };
        assert!(
            rustls::client::danger::ServerCertVerifier::verify_server_cert(
                &mismatch,
                &certificate,
                &[],
                &server_name,
                &[],
                rustls_pki_types::UnixTime::since_unix_epoch(std::time::Duration::ZERO),
            )
            .unwrap_err()
            .to_string()
            .contains("fingerprint mismatch")
        );
    }

    #[test]
    fn root_cert_store_shares_single_arc_across_calls() {
        assert!(Arc::ptr_eq(&root_cert_store(), &root_cert_store()));
    }
}
