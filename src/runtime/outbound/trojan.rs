//! Trojan TCP client (TLS + Trojan CONNECT header).
//!
//! ```text
//! hex(SHA224(password)) CRLF
//! CMD(1) ATYP DST.ADDR DST.PORT CRLF
//! [payload...]
//! ```

use crate::runtime::stream::AnyStream;
use anyhow::{Context, Result, bail};
use rustls::ClientConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use sha2::{Digest, Sha224, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::io::AsyncWriteExt;
use tokio_rustls::TlsConnector;

const CONNECT: u8 = 0x01;
const UDP_ASSOCIATE: u8 = 0x03;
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

    pub(crate) fn cache_key(&self) -> [u8; 32] {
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
        sni,
        skip_cert_verify,
        fingerprint,
        alpn,
        verify_name,
        None,
    )
    .await
}

/// TLS-wrap a stream and optionally present a client certificate.
#[allow(clippy::too_many_arguments)] // arguments mirror Surge's common TLS parameters
pub async fn wrap_tls_stream_proxy_configured_with_identity(
    stream: AnyStream,
    server: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    fingerprint: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&TlsClientIdentity>,
) -> Result<AnyStream> {
    let (server_name, disable_sni) = resolve_sni(server, sni);
    let alpn: Vec<Vec<u8>> = alpn.iter().map(|value| value.as_bytes().to_vec()).collect();
    Ok(wrap_tls_stream_alpn_inner(
        stream,
        server_name,
        skip_cert_verify,
        fingerprint,
        &alpn,
        disable_sni,
        verify_name,
        client_identity,
    )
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
    let (server_name, disable_sni) = resolve_sni(server, sni);
    let alpn: Vec<Vec<u8>> = alpn.iter().map(|value| value.as_bytes().to_vec()).collect();
    wrap_tls_stream_alpn_inner(
        stream,
        server_name,
        skip_cert_verify,
        None,
        &alpn,
        disable_sni,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)] // arguments mirror the shared TLS policy surface
async fn wrap_tls_stream_alpn_inner(
    stream: AnyStream,
    server_name: &str,
    skip_cert_verify: bool,
    fingerprint: Option<[u8; 32]>,
    alpn: &[Vec<u8>],
    disable_sni: bool,
    verify_name: Option<&str>,
    client_identity: Option<&TlsClientIdentity>,
) -> Result<(AnyStream, Option<Vec<u8>>)> {
    let config = cached_tls_config_alpn_with_identity(
        skip_cert_verify,
        fingerprint,
        alpn,
        verify_name,
        disable_sni,
        client_identity,
    )?;
    let connector = TlsConnector::from(config);
    let name = ServerName::try_from(server_name.to_string())
        .map_err(|e| anyhow::anyhow!("invalid SNI `{server_name}`: {e}"))?;
    let tls = connector
        .connect(name, stream)
        .await
        .with_context(|| format!("TLS handshake to {server_name}"))?;
    let negotiated = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    Ok((AnyStream::new(tls), negotiated))
}

/// Resolve the certificate-validation name and whether ClientHello SNI is off.
pub(crate) fn resolve_sni<'a>(server: &'a str, sni: Option<&'a str>) -> (&'a str, bool) {
    match sni {
        Some(value) if value.eq_ignore_ascii_case("off") => (server, true),
        Some(value) => (value, false),
        None => (server, false),
    }
}

/// Dial a Trojan server and open a CONNECT tunnel to target.
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge Trojan schema
pub async fn dial_trojan(
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&TlsClientIdentity>,
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let tcp = crate::runtime::outbound::tcp_connect(server, port, opts)
        .await
        .with_context(|| format!("trojan connect {server}:{port}"))?;

    let (server_name, _) = resolve_sni(server, sni);
    let mut stream = wrap_tls_stream_proxy_configured_with_identity(
        AnyStream::new(tcp),
        server,
        sni,
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn,
        verify_name,
        client_identity,
    )
    .await?;
    if ws {
        let path = ws_path.unwrap_or("/");
        let headers = crate::runtime::outbound::ws::parse_ws_headers(ws_headers);
        stream = crate::runtime::outbound::ws::upgrade_websocket(
            stream,
            server_name,
            port,
            path,
            &headers,
        )
        .await
        .context("trojan websocket upgrade")?;
    }
    dial_trojan_over(stream, password, target_host, target_port).await
}

/// Write Trojan CONNECT header over an already TLS (or tunnel) stream.
pub async fn dial_trojan_over(
    mut stream: AnyStream,
    password: &str,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    let header = request_header(password, CONNECT, target_host, target_port)?;
    stream.write_all(&header).await?;
    Ok(stream)
}

/// Open a Trojan UDP ASSOCIATE tunnel (TLS, optional WebSocket).
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge Trojan schema
pub async fn open_udp_tunnel(
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&TlsClientIdentity>,
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let tcp = crate::runtime::outbound::tcp_connect(server, port, opts)
        .await
        .with_context(|| format!("trojan-udp connect {server}:{port}"))?;
    open_udp_tunnel_over(
        AnyStream::new(tcp),
        server,
        port,
        password,
        sni,
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn,
        verify_name,
        client_identity,
        ws,
        ws_path,
        ws_headers,
    )
    .await
}

/// Open a Trojan UDP ASSOCIATE tunnel over an already-connected transport.
///
/// The supplied stream reaches the Trojan server through an arbitrary TCP
/// policy chain. Trojan's own TLS and optional WebSocket layers are applied on
/// top of that stream before the UDP association header is written.
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge Trojan schema
pub async fn open_udp_tunnel_over(
    stream: AnyStream,
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&TlsClientIdentity>,
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
) -> Result<AnyStream> {
    let (server_name, _) = resolve_sni(server, sni);
    let mut stream = wrap_tls_stream_proxy_configured_with_identity(
        stream,
        server,
        sni,
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn,
        verify_name,
        client_identity,
    )
    .await?;
    if ws {
        let path = ws_path.unwrap_or("/");
        let headers = crate::runtime::outbound::ws::parse_ws_headers(ws_headers);
        stream = crate::runtime::outbound::ws::upgrade_websocket(
            stream,
            server_name,
            port,
            path,
            &headers,
        )
        .await
        .context("trojan-udp websocket upgrade")?;
    }

    let header = request_header(password, UDP_ASSOCIATE, "0.0.0.0", 0)?;
    stream.write_all(&header).await?;
    Ok(stream)
}

fn request_header(password: &str, command: u8, host: &str, port: u16) -> Result<Vec<u8>> {
    let mut header = Vec::with_capacity(128);
    let hash = Sha224::digest(password.as_bytes());
    header.extend_from_slice(hex::encode(hash).as_bytes());
    header.extend_from_slice(b"\r\n");
    header.push(command);
    append_socks_addr(&mut header, host, port)?;
    header.extend_from_slice(b"\r\n");
    Ok(header)
}

/// Write one Trojan UDP frame.
pub async fn write_udp_packet(
    stream: &mut (impl AsyncWriteExt + Unpin),
    host: &str,
    port: u16,
    payload: &[u8],
) -> Result<()> {
    let payload_len = u16::try_from(payload.len()).map_err(|_| {
        anyhow::anyhow!(
            "trojan-udp payload exceeds the {}-byte wire limit",
            u16::MAX
        )
    })?;
    let mut pkt = Vec::with_capacity(64 + payload.len());
    append_socks_addr(&mut pkt, host, port)?;
    pkt.extend_from_slice(&payload_len.to_be_bytes());
    pkt.extend_from_slice(b"\r\n");
    pkt.extend_from_slice(payload);
    stream.write_all(&pkt).await?;
    Ok(())
}

/// Read one Trojan UDP frame → (host, port, payload).
pub async fn read_udp_packet(
    stream: &mut (impl tokio::io::AsyncReadExt + Unpin),
) -> Result<(String, u16, Vec<u8>)> {
    let atyp = {
        let mut b = [0u8; 1];
        stream.read_exact(&mut b).await.context("trojan-udp atyp")?;
        b[0]
    };
    let (host, port) = read_socks_addr_body(stream, atyp).await?;
    let mut len_b = [0u8; 2];
    stream
        .read_exact(&mut len_b)
        .await
        .context("trojan-udp len")?;
    let plen = u16::from_be_bytes(len_b) as usize;
    let mut crlf = [0u8; 2];
    stream
        .read_exact(&mut crlf)
        .await
        .context("trojan-udp crlf")?;
    if &crlf != b"\r\n" {
        bail!("trojan-udp bad crlf");
    }
    let mut data = vec![0u8; plen];
    if plen > 0 {
        stream
            .read_exact(&mut data)
            .await
            .context("trojan-udp payload")?;
    }
    Ok((host, port, data))
}

/// One-shot Trojan UDP exchange (opens tunnel, one packet, one reply).
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge Trojan schema
#[allow(dead_code)] // kept for the UDP relay path (not yet wired)
pub async fn udp_exchange(
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    target_host: &str,
    target_port: u16,
    payload: &[u8],
    opts: crate::runtime::outbound::DialOptions,
) -> Result<Vec<u8>> {
    let mut stream = open_udp_tunnel(
        server,
        port,
        password,
        sni,
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn,
        verify_name,
        None,
        ws,
        ws_path,
        ws_headers,
        opts,
    )
    .await?;
    write_udp_packet(&mut stream, target_host, target_port, payload).await?;
    let (_h, _p, data) = read_udp_packet(&mut stream).await?;
    Ok(data)
}

async fn read_socks_addr_body(
    stream: &mut (impl tokio::io::AsyncReadExt + Unpin),
    atyp: u8,
) -> Result<(String, u16)> {
    match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            Ok((
                format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]),
                u16::from_be_bytes(p),
            ))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            Ok((
                String::from_utf8_lossy(&name).into_owned(),
                u16::from_be_bytes(p),
            ))
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            Ok((
                std::net::Ipv6Addr::from(b).to_string(),
                u16::from_be_bytes(p),
            ))
        }
        _ => bail!("trojan-udp bad atyp {atyp}"),
    }
}

fn append_socks_addr(out: &mut Vec<u8>, host: &str, port: u16) -> Result<()> {
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else {
        let hb = host.as_bytes();
        if hb.len() > 255 {
            bail!("hostname too long");
        }
        out.push(0x03);
        out.push(hb.len() as u8);
        out.extend_from_slice(hb);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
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
    verifier: TlsVerifierKey,
    alpn: Vec<Vec<u8>>,
    disable_sni: bool,
    client_identity: Option<[u8; 32]>,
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

fn root_cert_store() -> rustls::RootCertStore {
    static ROOTS: OnceLock<rustls::RootCertStore> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            roots
        })
        .clone()
}

pub(crate) fn cached_tls_config_alpn(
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

pub(crate) fn cached_tls_config_alpn_with_identity(
    skip_cert_verify: bool,
    fingerprint: Option<[u8; 32]>,
    alpn: &[Vec<u8>],
    verify_name: Option<&str>,
    disable_sni: bool,
    client_identity: Option<&TlsClientIdentity>,
) -> Result<Arc<ClientConfig>> {
    let verifier = if let Some(expected) = fingerprint {
        TlsVerifierKey::Fingerprint(expected)
    } else if skip_cert_verify {
        TlsVerifierKey::Skip
    } else if let Some(verify_name) = verify_name {
        TlsVerifierKey::VerifyName(verify_name.to_string())
    } else {
        TlsVerifierKey::WebPki
    };
    let key = TlsConfigKey {
        verifier,
        alpn: alpn.to_vec(),
        disable_sni,
        client_identity: client_identity.map(TlsClientIdentity::cache_key),
    };
    let mut cache = tls_config_cache().lock().unwrap();
    if let Some(config) = cache.get(&key) {
        return Ok(Arc::clone(config));
    }
    let config = Arc::new(build_tls_config(&key, client_identity)?);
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
    let provider = tls_provider();
    let builder = match &key.verifier {
        TlsVerifierKey::Fingerprint(expected) => ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow::anyhow!("tls versions: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(FingerprintVerifier {
                expected: *expected,
            })),
        TlsVerifierKey::Skip => ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow::anyhow!("tls versions: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier)),
        TlsVerifierKey::VerifyName(verify_name) => {
            // Full X.509 validation, but against `server-cert-verify-name`
            // instead of the SNI value.
            let inner = rustls::client::WebPkiServerVerifier::builder(Arc::new(root_cert_store()))
                .build()
                .map_err(|e| anyhow::anyhow!("tls verifier: {e}"))?;
            let verify_name = ServerName::try_from(verify_name.clone()).map_err(|e| {
                anyhow::anyhow!("invalid server-cert-verify-name `{verify_name}`: {e}")
            })?;
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| anyhow::anyhow!("tls versions: {e}"))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(VerifyNameVerifier {
                    inner,
                    verify_name,
                }))
        }
        TlsVerifierKey::WebPki => ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow::anyhow!("tls versions: {e}"))?
            .with_root_certificates(root_cert_store()),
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
    if !key.alpn.is_empty() {
        config.alpn_protocols = key.alpn.clone();
    }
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

    #[test]
    fn build_tls_config_with_verify_name_keeps_sni_enabled() {
        crate::runtime::ensure_rustls_provider();
        // `server-cert-verify-name` must not disable SNI; it only redirects
        // certificate validation to a different name. The config should build
        // with the custom verifier and keep SNI enabled.
        let config =
            cached_tls_config_alpn(false, None, &[], Some("verify.example.test"), false).unwrap();
        assert!(config.enable_sni);
    }

    #[test]
    fn tls_config_cache_reuses_equivalent_inputs() {
        crate::runtime::ensure_rustls_provider();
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
    fn password_hash_length() {
        let hash = Sha224::digest(b"password");
        assert_eq!(hex::encode(hash).len(), 56);
    }

    #[test]
    fn request_headers_use_trojan_command_codes() {
        let connect = request_header("password", CONNECT, "origin.test", 80).unwrap();
        let udp = request_header("password", UDP_ASSOCIATE, "0.0.0.0", 0).unwrap();

        assert_eq!(&connect[56..59], b"\r\n\x01");
        assert_eq!(&udp[56..59], b"\r\n\x03");
        assert!(connect.ends_with(b"\x00P\r\n"));
        assert!(udp.ends_with(b"\x00\x00\r\n"));
    }

    #[tokio::test]
    async fn udp_frame_accepts_the_maximum_wire_payload_length() {
        let payload = vec![0x5a; usize::from(u16::MAX)];
        let mut frame = vec![0x03, 0x01, b'a', 0x00, 0x35];
        frame.extend_from_slice(&u16::MAX.to_be_bytes());
        frame.extend_from_slice(b"\r\n");
        frame.extend_from_slice(&payload);
        let (mut writer, mut reader) = tokio::io::duplex(frame.len());
        writer.write_all(&frame).await.unwrap();

        let (host, port, decoded) = read_udp_packet(&mut reader).await.unwrap();
        assert_eq!(host, "a");
        assert_eq!(port, 53);
        assert_eq!(decoded, payload);
    }

    #[tokio::test]
    async fn udp_frame_rejects_payload_larger_than_the_wire_length() {
        let mut sink = tokio::io::sink();
        let payload = vec![0x5a; usize::from(u16::MAX) + 1];

        let error = write_udp_packet(&mut sink, "origin.test", 53, &payload)
            .await
            .unwrap_err();

        assert!(error.to_string().contains("payload exceeds"), "{error:#}");
    }

    #[tokio::test]
    async fn udp_frames_survive_fragmented_io_for_each_address_type() {
        for host in ["192.0.2.1", "origin.test", "2001:db8::1"] {
            let (mut writer, mut reader) = tokio::io::duplex(1);
            let host = host.to_string();
            let expected_host = host.clone();
            let payload = b"fragmented trojan udp frame".to_vec();
            let expected_payload = payload.clone();
            let write =
                tokio::spawn(
                    async move { write_udp_packet(&mut writer, &host, 5353, &payload).await },
                );

            let (decoded_host, decoded_port, decoded_payload) =
                read_udp_packet(&mut reader).await.unwrap();
            write.await.unwrap().unwrap();

            assert_eq!(decoded_host, expected_host);
            assert_eq!(decoded_port, 5353);
            assert_eq!(decoded_payload, expected_payload);
        }
    }

    #[tokio::test]
    async fn udp_frame_rejects_malformed_and_truncated_inputs() {
        let mut unknown_address = &[0x7f][..];
        let error = read_udp_packet(&mut unknown_address).await.unwrap_err();
        assert!(error.to_string().contains("bad atyp"), "{error:#}");

        let mut bad_crlf = &[0x03, 0x01, b'a', 0x00, 0x35, 0x00, 0x01, b'\n', b'\r', 0x5a][..];
        let error = read_udp_packet(&mut bad_crlf).await.unwrap_err();
        assert!(error.to_string().contains("bad crlf"), "{error:#}");

        let mut truncated_payload =
            &[0x03, 0x01, b'a', 0x00, 0x35, 0x00, 0x02, b'\r', b'\n', 0x5a][..];
        let error = read_udp_packet(&mut truncated_payload).await.unwrap_err();
        assert!(error.to_string().contains("payload"), "{error:#}");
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
}
