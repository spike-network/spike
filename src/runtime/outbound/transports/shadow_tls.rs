//! ShadowTLS v2/v3 client transport.
//!
//! The implementation follows the upstream protocol descriptions and keeps
//! the inner proxy protocol independent from the camouflage transport:
//! <https://github.com/ihciah/shadow-tls/blob/master/docs/protocol-en.md>
//! <https://github.com/ihciah/shadow-tls/blob/master/docs/protocol-v3-en.md>

use crate::runtime::transport::tls;
use anyhow::{Context, Result, bail};
use aws_lc_rs::hmac;
use rand::RngExt as _;
use rustls::ClientConnection;
use rustls_pki_types::ServerName;
use spike_transport::AnyStream;
use std::fmt;
use std::io::{self, Cursor, Read as _};
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::TlsConnector;

const TLS_HEADER_LEN: usize = 5;
const TLS_MAX_RECORD_PAYLOAD: usize = u16::MAX as usize;
const TLS_CHANGE_CIPHER_SPEC: u8 = 0x14;
const TLS_APPLICATION_DATA: u8 = 0x17;
const TLS_ALERT: u8 = 0x15;
const TLS_HANDSHAKE: u8 = 0x16;
const CLIENT_HELLO: u8 = 0x01;
const SERVER_HELLO: u8 = 0x02;
const TLS13: u16 = 0x0304;
const SUPPORTED_VERSIONS_EXTENSION: u16 = 43;
const V2_SIGNATURE_LEN: usize = 8;
const V3_SIGNATURE_LEN: usize = 4;
const MAX_TLS_APPLICATION_DATA: usize = 16 * 1024;
const WIRE_READ_COMPACT_THRESHOLD: usize = 32 * 1024;
/// RFC 8446 Section 4.1.3 HelloRetryRequest sentinel random.
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ShadowTlsVersion {
    V2,
    V3,
}

impl ShadowTlsVersion {
    pub(crate) fn as_u8(self) -> u8 {
        match self {
            Self::V2 => 2,
            Self::V3 => 3,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ShadowTlsConfig {
    password: String,
    sni: Option<String>,
    version: ShadowTlsVersion,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: Vec<String>,
    server_cert_verify_name: Option<String>,
}

impl ShadowTlsConfig {
    pub(crate) fn history_fingerprint(&self) -> [u8; 32] {
        let Self {
            password,
            sni,
            version,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            server_cert_verify_name,
        } = self;
        super::history_digest(serde_json::json!([
            password,
            sni,
            version.as_u8(),
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            server_cert_verify_name
        ]))
    }

    pub(crate) fn new(
        password: String,
        sni: Option<String>,
        version: ShadowTlsVersion,
        skip_cert_verify: bool,
        server_cert_fingerprint_sha256: Option<[u8; 32]>,
        alpn: Vec<String>,
        server_cert_verify_name: Option<String>,
    ) -> Self {
        Self {
            password,
            sni,
            version,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            server_cert_verify_name,
        }
    }

    pub(crate) fn version(&self) -> ShadowTlsVersion {
        self.version
    }
}

impl fmt::Debug for ShadowTlsConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ShadowTlsConfig")
            .field("password", &"<redacted>")
            .field("sni", &self.sni)
            .field("version", &self.version)
            .field("skip_cert_verify", &self.skip_cert_verify)
            .field(
                "server_cert_fingerprint_sha256",
                &self.server_cert_fingerprint_sha256,
            )
            .field("alpn", &self.alpn)
            .field("server_cert_verify_name", &self.server_cert_verify_name)
            .finish()
    }
}

#[derive(Clone)]
struct ShadowHmac(hmac::Context);

impl ShadowHmac {
    fn new(key: &[u8]) -> Self {
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
        Self(hmac::Context::with_key(&key))
    }

    fn with_initial(key: &[u8], initial: &[&[u8]]) -> Self {
        let mut hmac = Self::new(key);
        for value in initial {
            hmac.update(value);
        }
        hmac
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn truncated<const N: usize>(&self) -> [u8; N] {
        let tag = self.0.clone().sign();
        let mut result = [0; N];
        result.copy_from_slice(&tag.as_ref()[..N]);
        result
    }

    fn verifies(&self, tag: &[u8]) -> bool {
        let digest = self.0.clone().sign();
        let bytes = digest.as_ref();
        if tag.is_empty() || tag.len() > bytes.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&a, &b) in bytes[..tag.len()].iter().zip(tag.iter()) {
            diff |= a ^ b;
        }
        std::hint::black_box(diff) == 0
    }

    fn verify_and_truncate<const N: usize>(&self, tag: &[u8]) -> Option<[u8; N]> {
        if tag.len() != N {
            return None;
        }
        let digest = self.truncated::<N>();
        let mut diff = 0u8;
        for (&a, &b) in digest.iter().zip(tag.iter()) {
            diff |= a ^ b;
        }
        (std::hint::black_box(diff) == 0).then_some(digest)
    }
}

/// Establish the ShadowTLS camouflage handshake over an already-connected
/// stream to the policy's declared server endpoint.
pub(crate) async fn wrap(
    stream: AnyStream,
    proxy_server: &str,
    config: &ShadowTlsConfig,
    timeout: Duration,
) -> Result<AnyStream> {
    let handshake = async {
        match config.version {
            ShadowTlsVersion::V2 => handshake_v2(stream, proxy_server, config).await,
            ShadowTlsVersion::V3 => handshake_v3(stream, proxy_server, config).await,
        }
    };
    tokio::time::timeout(timeout, handshake)
        .await
        .with_context(|| {
            format!(
                "ShadowTLS v{} handshake to {proxy_server} timed out after {timeout:?}",
                config.version.as_u8()
            )
        })?
}

struct HashedReadStream {
    inner: AnyStream,
    hmac: ShadowHmac,
}

impl HashedReadStream {
    fn new(inner: AnyStream, password: &[u8]) -> Self {
        Self {
            inner,
            hmac: ShadowHmac::new(password),
        }
    }

    fn into_parts(self) -> (AnyStream, [u8; V2_SIGNATURE_LEN]) {
        (self.inner, self.hmac.truncated())
    }
}

impl AsyncRead for HashedReadStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buffer);
        if matches!(result, Poll::Ready(Ok(()))) {
            let after = buffer.filled().len();
            if after > before {
                let bytes = &buffer.filled()[before..after];
                self.hmac.update(bytes);
            }
        }
        result
    }
}

impl AsyncWrite for HashedReadStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buffer)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn handshake_v2(
    stream: AnyStream,
    proxy_server: &str,
    config: &ShadowTlsConfig,
) -> Result<AnyStream> {
    let server_name = config.sni.as_deref().unwrap_or(proxy_server);
    let disable_sni = config.sni.is_none();
    let alpn = config
        .alpn
        .iter()
        .map(|value| value.as_bytes().to_vec())
        .collect::<Vec<_>>();
    let tls_config = tls::cached_tls_config_alpn(
        config.skip_cert_verify,
        config.server_cert_fingerprint_sha256,
        &alpn,
        config.server_cert_verify_name.as_deref(),
        disable_sni,
    )?;
    let connector = TlsConnector::from(tls_config);
    let name = ServerName::try_from(server_name.to_string())
        .with_context(|| format!("invalid ShadowTLS SNI `{server_name}`"))?;
    let hashed = HashedReadStream::new(stream, config.password.as_bytes());
    let tls = connector
        .connect(name, hashed)
        .await
        .with_context(|| format!("ShadowTLS v2 camouflage TLS handshake to {server_name}"))?;
    let (hashed, mut session) = tls.into_inner();
    drain_tls_plaintext(&mut session)?;
    let (stream, signature) = hashed.into_parts();
    Ok(AnyStream::new(ShadowTlsStream::v2(
        stream, session, signature,
    )))
}

async fn handshake_v3(
    mut stream: AnyStream,
    _proxy_server: &str,
    config: &ShadowTlsConfig,
) -> Result<AnyStream> {
    let sni = config
        .sni
        .as_deref()
        .context("ShadowTLS v3 requires shadow-tls-sni")?;
    let alpn = config
        .alpn
        .iter()
        .map(|value| value.as_bytes().to_vec())
        .collect::<Vec<_>>();
    let tls_config = tls::cached_tls_config_alpn(
        config.skip_cert_verify,
        config.server_cert_fingerprint_sha256,
        &alpn,
        config.server_cert_verify_name.as_deref(),
        false,
    )?;
    let name = ServerName::try_from(sni.to_string())
        .with_context(|| format!("invalid ShadowTLS SNI `{sni}`"))?;
    let mut session = ClientConnection::new(tls_config, name)
        .context("create ShadowTLS v3 camouflage TLS client")?;

    let mut client_flight = Vec::with_capacity(1024);
    while session.wants_write() {
        let written = session
            .write_tls(&mut client_flight)
            .context("serialize ShadowTLS v3 ClientHello")?;
        if written == 0 {
            break;
        }
    }
    let original_session_id = extract_hello_session_id(&client_flight, CLIENT_HELLO)?;
    let signed_client_hello = sign_client_hello(&client_flight, config.password.as_bytes())?;
    let signed_session_id = extract_hello_session_id(&signed_client_hello, CLIENT_HELLO)?;
    tokio::io::AsyncWriteExt::write_all(&mut stream, &signed_client_hello)
        .await
        .context("write ShadowTLS v3 ClientHello")?;
    tokio::io::AsyncWriteExt::flush(&mut stream).await?;

    let mut saw_hrr = false;
    let server_random = loop {
        let record = read_tls_record(&mut stream).await?;
        match record.first().copied() {
            Some(TLS_CHANGE_CIPHER_SPEC) if saw_hrr => {
                feed_tls_record(&mut session, &record)
                    .context("process ShadowTLS v3 HelloRetryRequest ChangeCipherSpec")?;
            }
            Some(TLS_ALERT) => bail!("ShadowTLS v3 camouflage server sent a TLS alert"),
            Some(TLS_HANDSHAKE) => match parse_tls13_server_random(&record)? {
                ParsedServerHello::HelloRetryRequest => {
                    if saw_hrr {
                        bail!("ShadowTLS v3 received unexpected second HelloRetryRequest");
                    }
                    saw_hrr = true;
                    let hrr_for_session =
                        rewrite_hello_session_id(&record, SERVER_HELLO, &original_session_id)?;
                    feed_tls_record(&mut session, &hrr_for_session)
                        .context("process ShadowTLS v3 HelloRetryRequest")?;
                    let mut retry_flight = Vec::with_capacity(1024);
                    while session.wants_write() {
                        let written = session
                            .write_tls(&mut retry_flight)
                            .context("serialize ShadowTLS v3 retry ClientHello")?;
                        if written == 0 {
                            break;
                        }
                    }
                    if retry_flight.is_empty() {
                        bail!("ShadowTLS v3 TLS client did not produce a retry ClientHello");
                    }
                    let retry_wire =
                        rewrite_client_hello_records(&retry_flight, &signed_session_id)?;
                    tokio::io::AsyncWriteExt::write_all(&mut stream, &retry_wire)
                        .await
                        .context("write ShadowTLS v3 retry ClientHello")?;
                    tokio::io::AsyncWriteExt::flush(&mut stream).await?;
                }
                ParsedServerHello::ServerHello(random) => {
                    feed_tls_record(&mut session, &record)
                        .context("process ShadowTLS v3 ServerHello")?;
                    break random;
                }
            },
            _ => bail!("ShadowTLS v3 expected ServerHello during handshake"),
        }
    };

    let mut handshake_hmac =
        ShadowHmac::with_initial(config.password.as_bytes(), &[server_random.as_slice()]);
    loop {
        while session.wants_write() {
            let mut flight = Vec::new();
            let written = session
                .write_tls(&mut flight)
                .context("serialize ShadowTLS v3 handshake flight")?;
            if written == 0 {
                break;
            }
            tokio::io::AsyncWriteExt::write_all(&mut stream, &flight)
                .await
                .context("write ShadowTLS v3 handshake flight")?;
            tokio::io::AsyncWriteExt::flush(&mut stream).await?;
        }

        let record = read_tls_record(&mut stream).await?;
        match record.first().copied() {
            Some(TLS_APPLICATION_DATA) => {
                let payload = tls_record_payload(&record)?;
                if payload.len() <= V3_SIGNATURE_LEN {
                    bail!("ShadowTLS v3 handshake record is too short");
                }
                let (tag, body) = payload.split_at(V3_SIGNATURE_LEN);
                handshake_hmac.update(body);
                if !handshake_hmac.verifies(tag) {
                    bail!("ShadowTLS v3 server authentication failed");
                }
                break;
            }
            Some(TLS_ALERT) => bail!("ShadowTLS v3 camouflage server sent a TLS alert"),
            Some(_) => feed_tls_record(&mut session, &record)
                .context("process ShadowTLS v3 camouflage handshake record")?,
            None => bail!("empty ShadowTLS v3 TLS record"),
        }
    }

    let read_hmac = ShadowHmac::with_initial(
        config.password.as_bytes(),
        &[server_random.as_slice(), b"S"],
    );
    let write_hmac = ShadowHmac::with_initial(
        config.password.as_bytes(),
        &[server_random.as_slice(), b"C"],
    );
    Ok(AnyStream::new(ShadowTlsStream::v3(
        stream,
        read_hmac,
        write_hmac,
        handshake_hmac,
    )))
}

async fn read_tls_record(stream: &mut AnyStream) -> Result<Vec<u8>> {
    let mut header = [0; TLS_HEADER_LEN];
    tokio::io::AsyncReadExt::read_exact(stream, &mut header)
        .await
        .context("read ShadowTLS TLS record header")?;
    let payload_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    let mut record = Vec::with_capacity(TLS_HEADER_LEN + payload_len);
    record.extend_from_slice(&header);
    record.resize(TLS_HEADER_LEN + payload_len, 0);
    tokio::io::AsyncReadExt::read_exact(stream, &mut record[TLS_HEADER_LEN..])
        .await
        .context("read ShadowTLS TLS record payload")?;
    Ok(record)
}

fn tls_record_payload(record: &[u8]) -> Result<&[u8]> {
    if record.len() < TLS_HEADER_LEN {
        bail!("ShadowTLS TLS record is shorter than its header");
    }
    let payload_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() != TLS_HEADER_LEN + payload_len {
        bail!("ShadowTLS TLS record length mismatch");
    }
    Ok(&record[TLS_HEADER_LEN..])
}

fn feed_tls_record(session: &mut ClientConnection, record: &[u8]) -> Result<()> {
    let mut cursor = Cursor::new(record);
    let read = session.read_tls(&mut cursor)?;
    if read != record.len() {
        bail!("rustls consumed only {read} of {} TLS bytes", record.len());
    }
    session.process_new_packets()?;
    drain_tls_plaintext(session)?;
    Ok(())
}

fn drain_tls_plaintext(session: &mut ClientConnection) -> Result<()> {
    let mut discard = [0; 4096];
    loop {
        match session.reader().read(&mut discard) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) => return Err(error.into()),
        }
    }
}

fn sign_client_hello(original: &[u8], password: &[u8]) -> Result<Vec<u8>> {
    if original.len() < TLS_HEADER_LEN || original[0] != TLS_HANDSHAKE {
        bail!("ShadowTLS v3 expected a TLS ClientHello record");
    }
    let record_len = u16::from_be_bytes([original[3], original[4]]) as usize;
    if original.len() != TLS_HEADER_LEN + record_len {
        bail!("ShadowTLS v3 ClientHello must occupy exactly one TLS record");
    }
    let payload = &original[TLS_HEADER_LEN..];
    if payload.len() < 4 + 2 + 32 + 1 || payload[0] != CLIENT_HELLO {
        bail!("ShadowTLS v3 malformed ClientHello");
    }
    let handshake_len =
        ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | payload[3] as usize;
    if handshake_len + 4 != payload.len() {
        bail!("ShadowTLS v3 ClientHello handshake length mismatch");
    }
    let session_len_offset = 4 + 2 + 32;
    let original_session_len = payload[session_len_offset] as usize;
    let session_start = session_len_offset + 1;
    let session_end = session_start
        .checked_add(original_session_len)
        .context("ShadowTLS v3 ClientHello Session ID overflow")?;
    if session_end > payload.len() {
        bail!("ShadowTLS v3 ClientHello Session ID is truncated");
    }

    let new_handshake_len = handshake_len + 32 - original_session_len;
    let new_record_len = new_handshake_len + 4;
    if new_record_len > u16::MAX as usize {
        bail!("ShadowTLS v3 ClientHello is too large");
    }
    let mut signed = Vec::with_capacity(TLS_HEADER_LEN + new_record_len);
    signed.extend_from_slice(&original[..3]);
    signed.extend_from_slice(&(new_record_len as u16).to_be_bytes());
    signed.push(CLIENT_HELLO);
    signed.extend_from_slice(&(new_handshake_len as u32).to_be_bytes()[1..]);
    signed.extend_from_slice(&payload[4..session_len_offset]);
    signed.push(32);
    let signed_session_start = signed.len();
    signed.resize(signed_session_start + 32, 0);
    rand::rng().fill(&mut signed[signed_session_start..signed_session_start + 28]);
    signed.extend_from_slice(&payload[session_end..]);

    let mut hmac = ShadowHmac::new(password);
    hmac.update(&signed[TLS_HEADER_LEN..]);
    let tag = hmac.truncated::<V3_SIGNATURE_LEN>();
    signed[signed_session_start + 28..signed_session_start + 32].copy_from_slice(&tag);
    Ok(signed)
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedServerHello {
    HelloRetryRequest,
    ServerHello([u8; 32]),
}

fn extract_hello_session_id(record: &[u8], expected_type: u8) -> Result<Vec<u8>> {
    if record.first().copied() != Some(TLS_HANDSHAKE) {
        bail!("ShadowTLS v3 expected a TLS handshake record");
    }
    let payload = tls_record_payload(record)?;
    if payload.len() < 4 + 2 + 32 + 1 || payload[0] != expected_type {
        bail!("ShadowTLS v3 malformed handshake hello");
    }
    let handshake_len =
        ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | payload[3] as usize;
    if handshake_len + 4 != payload.len() {
        bail!("ShadowTLS v3 handshake length mismatch");
    }
    let session_len = payload[38] as usize;
    let session_end = 39usize
        .checked_add(session_len)
        .context("ShadowTLS v3 Session ID overflow")?;
    if session_end > payload.len() {
        bail!("ShadowTLS v3 Session ID is truncated");
    }
    Ok(payload[39..session_end].to_vec())
}

fn rewrite_hello_session_id(
    record: &[u8],
    expected_type: u8,
    replacement: &[u8],
) -> Result<Vec<u8>> {
    if replacement.len() > 32 {
        bail!("ShadowTLS v3 replacement Session ID exceeds 32 bytes");
    }
    if record.first().copied() != Some(TLS_HANDSHAKE) {
        bail!("ShadowTLS v3 expected a TLS handshake record");
    }
    let payload = tls_record_payload(record)?;
    if payload.len() < 4 + 2 + 32 + 1 || payload[0] != expected_type {
        bail!("ShadowTLS v3 malformed handshake hello");
    }
    let handshake_len =
        ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | payload[3] as usize;
    if handshake_len + 4 != payload.len() {
        bail!("ShadowTLS v3 handshake length mismatch");
    }
    let original_len = payload[38] as usize;
    let session_end = 39usize
        .checked_add(original_len)
        .context("ShadowTLS v3 Session ID overflow")?;
    if session_end > payload.len() {
        bail!("ShadowTLS v3 Session ID is truncated");
    }
    let new_handshake_len = handshake_len + replacement.len() - original_len;
    let new_record_len = new_handshake_len + 4;
    if new_record_len > u16::MAX as usize {
        bail!("ShadowTLS v3 rewritten handshake record is too large");
    }
    let mut out = Vec::with_capacity(TLS_HEADER_LEN + new_record_len);
    out.extend_from_slice(&record[..3]);
    out.extend_from_slice(&(new_record_len as u16).to_be_bytes());
    out.push(expected_type);
    out.extend_from_slice(&(new_handshake_len as u32).to_be_bytes()[1..]);
    out.extend_from_slice(&payload[4..38]);
    out.push(replacement.len() as u8);
    out.extend_from_slice(replacement);
    out.extend_from_slice(&payload[session_end..]);
    Ok(out)
}

fn rewrite_client_hello_records(flight: &[u8], session_id: &[u8]) -> Result<Vec<u8>> {
    let mut offset = 0;
    let mut out = Vec::with_capacity(flight.len());
    let mut rewrote_hello = false;
    while offset < flight.len() {
        if offset + TLS_HEADER_LEN > flight.len() {
            bail!("ShadowTLS v3 truncated retry TLS record header");
        }
        let payload_len = u16::from_be_bytes([flight[offset + 3], flight[offset + 4]]) as usize;
        let end = offset
            .checked_add(TLS_HEADER_LEN)
            .and_then(|v| v.checked_add(payload_len))
            .context("ShadowTLS v3 retry TLS record length overflow")?;
        if end > flight.len() {
            bail!("ShadowTLS v3 truncated retry TLS record payload");
        }
        let record = &flight[offset..end];
        if record[0] == TLS_HANDSHAKE && record.get(TLS_HEADER_LEN) == Some(&CLIENT_HELLO) {
            out.extend_from_slice(&rewrite_hello_session_id(record, CLIENT_HELLO, session_id)?);
            rewrote_hello = true;
        } else {
            out.extend_from_slice(record);
        }
        offset = end;
    }
    if !rewrote_hello {
        bail!("ShadowTLS v3 retry flight did not contain a ClientHello record");
    }
    Ok(out)
}

fn parse_tls13_server_random(record: &[u8]) -> Result<ParsedServerHello> {
    if record.first().copied() != Some(TLS_HANDSHAKE) {
        bail!("ShadowTLS v3 expected ServerHello as the first server record");
    }
    let payload = tls_record_payload(record)?;
    if payload.len() < 4 + 2 + 32 + 1 || payload[0] != SERVER_HELLO {
        bail!("ShadowTLS v3 malformed ServerHello");
    }
    let handshake_len =
        ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | payload[3] as usize;
    if handshake_len + 4 != payload.len() {
        bail!("ShadowTLS v3 ServerHello handshake length mismatch");
    }
    let mut random = [0; 32];
    random.copy_from_slice(&payload[6..38]);

    let session_len = payload[38] as usize;
    let mut offset = 39usize
        .checked_add(session_len)
        .context("ShadowTLS v3 ServerHello Session ID overflow")?;
    if offset + 3 + 2 > payload.len() {
        bail!("ShadowTLS v3 ServerHello is truncated");
    }
    offset += 3;
    let extensions_len = u16::from_be_bytes([payload[offset], payload[offset + 1]]) as usize;
    offset += 2;
    let extensions_end = offset
        .checked_add(extensions_len)
        .context("ShadowTLS v3 ServerHello extension overflow")?;
    if extensions_end != payload.len() {
        bail!("ShadowTLS v3 ServerHello extension length mismatch");
    }
    let mut tls13 = false;
    while offset < extensions_end {
        if offset + 4 > extensions_end {
            bail!("ShadowTLS v3 ServerHello contains a truncated extension");
        }
        let extension_type = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
        let extension_len = u16::from_be_bytes([payload[offset + 2], payload[offset + 3]]) as usize;
        offset += 4;
        let extension_end = offset
            .checked_add(extension_len)
            .context("ShadowTLS v3 ServerHello extension overflow")?;
        if extension_end > extensions_end {
            bail!("ShadowTLS v3 ServerHello contains an invalid extension length");
        }
        if extension_type == SUPPORTED_VERSIONS_EXTENSION
            && extension_len == 2
            && u16::from_be_bytes([payload[offset], payload[offset + 1]]) == TLS13
        {
            tls13 = true;
        }
        offset = extension_end;
    }
    if !tls13 {
        bail!("ShadowTLS v3 strict mode requires a TLS 1.3 handshake server");
    }
    if random == HELLO_RETRY_REQUEST_RANDOM {
        return Ok(ParsedServerHello::HelloRetryRequest);
    }
    Ok(ParsedServerHello::ServerHello(random))
}

enum ReadMode {
    V2 {
        session: Option<Box<ClientConnection>>,
    },
    V3(Box<V3ReadState>),
}

struct V3ReadState {
    data_hmac: ShadowHmac,
    handshake_hmac: Option<ShadowHmac>,
}

#[allow(clippy::large_enum_variant)]
enum WriteMode {
    V2 {
        signature: Option<[u8; V2_SIGNATURE_LEN]>,
    },
    V3 {
        hmac: ShadowHmac,
    },
}

struct ShadowTlsStream {
    inner: AnyStream,
    read_mode: ReadMode,
    write_mode: WriteMode,
    wire_read: Vec<u8>,
    wire_read_offset: usize,
    plain_read: Vec<u8>,
    plain_read_offset: usize,
    wire_write: Vec<u8>,
    wire_write_offset: usize,
    pending_plain_write: Option<Vec<u8>>,
    flushed_plain_write: Option<Vec<u8>>,
    eof: bool,
    read_failure: Option<io::Error>,
    failure_alert_queued: bool,
}

impl ShadowTlsStream {
    fn v2(inner: AnyStream, session: ClientConnection, signature: [u8; V2_SIGNATURE_LEN]) -> Self {
        Self {
            inner,
            read_mode: ReadMode::V2 {
                session: Some(Box::new(session)),
            },
            write_mode: WriteMode::V2 {
                signature: Some(signature),
            },
            wire_read: Vec::with_capacity(MAX_TLS_APPLICATION_DATA + TLS_HEADER_LEN),
            wire_read_offset: 0,
            plain_read: Vec::new(),
            plain_read_offset: 0,
            wire_write: Vec::with_capacity(MAX_TLS_APPLICATION_DATA + TLS_HEADER_LEN),
            wire_write_offset: 0,
            pending_plain_write: None,
            flushed_plain_write: None,
            eof: false,
            read_failure: None,
            failure_alert_queued: false,
        }
    }

    fn v3(
        inner: AnyStream,
        read_hmac: ShadowHmac,
        write_hmac: ShadowHmac,
        handshake_hmac: ShadowHmac,
    ) -> Self {
        Self {
            inner,
            read_mode: ReadMode::V3(Box::new(V3ReadState {
                data_hmac: read_hmac,
                handshake_hmac: Some(handshake_hmac),
            })),
            write_mode: WriteMode::V3 { hmac: write_hmac },
            wire_read: Vec::with_capacity(MAX_TLS_APPLICATION_DATA + TLS_HEADER_LEN),
            wire_read_offset: 0,
            plain_read: Vec::new(),
            plain_read_offset: 0,
            wire_write: Vec::with_capacity(MAX_TLS_APPLICATION_DATA + TLS_HEADER_LEN),
            wire_write_offset: 0,
            pending_plain_write: None,
            flushed_plain_write: None,
            eof: false,
            read_failure: None,
            failure_alert_queued: false,
        }
    }

    fn poll_drain_write(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        while self.wire_write_offset < self.wire_write.len() {
            let remaining = &self.wire_write[self.wire_write_offset..];
            match Pin::new(&mut self.inner).poll_write(cx, remaining) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ShadowTLS transport wrote zero bytes",
                    )));
                }
                Poll::Ready(Ok(written)) => self.wire_write_offset += written,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.wire_write.clear();
        self.wire_write_offset = 0;
        Poll::Ready(Ok(()))
    }

    fn queue_alert(&mut self) {
        if self.failure_alert_queued {
            return;
        }
        let mut alert = [0u8; 31];
        alert[0] = TLS_ALERT;
        alert[1] = 0x03;
        alert[2] = 0x03;
        alert[3..5].copy_from_slice(&26u16.to_be_bytes());
        rand::rng().fill(&mut alert[5..]);
        self.wire_write.extend_from_slice(&alert);
        self.failure_alert_queued = true;
    }

    fn fail_read(&mut self, error: io::Error, send_alert: bool) {
        if self.read_failure.is_none() {
            self.read_failure = Some(error);
            if send_alert {
                self.queue_alert();
            }
        }
    }

    fn poll_read_failure(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.failure_alert_queued {
            match self.poll_drain_write(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(_)) | Poll::Ready(Ok(())) => {}
            }
        }
        Poll::Ready(Err(self.read_failure.take().unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "ShadowTLS read failed")
        })))
    }

    fn copy_plain(&mut self, output: &mut ReadBuf<'_>) {
        let available = self.plain_read.len() - self.plain_read_offset;
        let count = available.min(output.remaining());
        output.put_slice(&self.plain_read[self.plain_read_offset..self.plain_read_offset + count]);
        self.plain_read_offset += count;
        if self.plain_read_offset == self.plain_read.len() {
            self.plain_read.clear();
            self.plain_read_offset = 0;
        }
    }

    fn complete_record_len(&self) -> io::Result<Option<usize>> {
        let unread = &self.wire_read[self.wire_read_offset..];
        if unread.len() < TLS_HEADER_LEN {
            return Ok(None);
        }
        let payload_len = u16::from_be_bytes([unread[3], unread[4]]) as usize;
        if payload_len > TLS_MAX_RECORD_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ShadowTLS TLS record is too large",
            ));
        }
        let total_len = TLS_HEADER_LEN + payload_len;
        if unread.len() < total_len {
            return Ok(None);
        }
        Ok(Some(total_len))
    }

    fn advance_wire_read(&mut self, consumed: usize) {
        self.wire_read_offset += consumed;
        if self.wire_read_offset >= self.wire_read.len() {
            self.wire_read.clear();
            self.wire_read_offset = 0;
        } else if self.wire_read_offset >= WIRE_READ_COMPACT_THRESHOLD {
            let remaining = self.wire_read.len() - self.wire_read_offset;
            self.wire_read.copy_within(self.wire_read_offset.., 0);
            self.wire_read.truncate(remaining);
            self.wire_read_offset = 0;
        }
    }

    fn process_next_record(&mut self) -> io::Result<bool> {
        let Some(total_len) = self.complete_record_len()? else {
            return Ok(false);
        };
        let record = &self.wire_read[self.wire_read_offset..self.wire_read_offset + total_len];
        let result = process_record(
            &mut self.read_mode,
            &mut self.plain_read,
            &mut self.eof,
            record,
        );
        self.advance_wire_read(total_len);
        result?;
        Ok(true)
    }

    fn encode_write(&mut self, buffer: &[u8]) -> usize {
        self.wire_write.clear();
        self.wire_write_offset = 0;
        self.wire_write
            .extend_from_slice(&[TLS_APPLICATION_DATA, 0x03, 0x03, 0, 0]);
        let consumed = match &mut self.write_mode {
            WriteMode::V2 { signature } => {
                let prefix_len = if signature.is_some() {
                    V2_SIGNATURE_LEN
                } else {
                    0
                };
                let consumed = buffer
                    .len()
                    .min(MAX_TLS_APPLICATION_DATA.saturating_sub(prefix_len));
                if let Some(signature) = signature.take() {
                    self.wire_write.extend_from_slice(&signature);
                }
                self.wire_write.extend_from_slice(&buffer[..consumed]);
                consumed
            }
            WriteMode::V3 { hmac } => {
                let consumed = buffer
                    .len()
                    .min(MAX_TLS_APPLICATION_DATA - V3_SIGNATURE_LEN);
                hmac.update(&buffer[..consumed]);
                let digest = hmac.truncated::<V3_SIGNATURE_LEN>();
                hmac.update(&digest);
                self.wire_write.extend_from_slice(&digest);
                self.wire_write.extend_from_slice(&buffer[..consumed]);
                consumed
            }
        };
        let payload_len = self.wire_write.len() - TLS_HEADER_LEN;
        self.wire_write[3..5].copy_from_slice(&(payload_len as u16).to_be_bytes());
        consumed
    }
}

impl AsyncRead for ShadowTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.read_failure.is_some() {
                return self.poll_read_failure(cx);
            }
            if self.plain_read_offset < self.plain_read.len() {
                self.copy_plain(output);
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            match self.process_next_record() {
                Ok(true) => continue,
                Ok(false) => {}
                Err(error) => {
                    let send_alert = matches!(self.read_mode, ReadMode::V3(_));
                    self.fail_read(error, send_alert);
                    continue;
                }
            }

            let mut chunk = [0u8; 8192];
            let mut read_buffer = ReadBuf::new(&mut chunk);
            match Pin::new(&mut self.inner).poll_read(cx, &mut read_buffer) {
                Poll::Ready(Ok(())) => {
                    let bytes = read_buffer.filled();
                    if bytes.is_empty() {
                        if self.wire_read_offset >= self.wire_read.len() {
                            self.eof = true;
                        } else {
                            self.fail_read(
                                io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "ShadowTLS transport closed inside a TLS record",
                                ),
                                false,
                            );
                        }
                    } else {
                        self.wire_read.extend_from_slice(bytes);
                    }
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

fn process_record(
    read_mode: &mut ReadMode,
    plain_read: &mut Vec<u8>,
    eof: &mut bool,
    record: &[u8],
) -> io::Result<()> {
    let payload = &record[TLS_HEADER_LEN..];
    match read_mode {
        ReadMode::V2 { session } => {
            if let Some(active_session) = session {
                if feed_tls_record(active_session.as_mut(), record).is_ok() {
                    return Ok(());
                }
                *session = None;
            }
            if record[0] == TLS_ALERT {
                *eof = true;
                return Ok(());
            }
            if record[0] != TLS_APPLICATION_DATA {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ShadowTLS v2 received a non-application-data record",
                ));
            }
            plain_read.extend_from_slice(payload);
        }
        ReadMode::V3(state) => {
            if record[0] == TLS_ALERT {
                *eof = true;
                return Ok(());
            }
            if record[0] != TLS_APPLICATION_DATA || payload.len() < V3_SIGNATURE_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ShadowTLS v3 received an invalid application-data record",
                ));
            }
            let (tag, body) = payload.split_at(V3_SIGNATURE_LEN);
            if let Some(mut candidate) = state.handshake_hmac.clone() {
                candidate.update(body);
                if candidate.verifies(tag) {
                    state.handshake_hmac = Some(candidate);
                    return Ok(());
                }
                state.handshake_hmac = None;
            }
            let mut candidate = state.data_hmac.clone();
            candidate.update(body);
            let Some(digest) = candidate.verify_and_truncate::<V3_SIGNATURE_LEN>(tag) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ShadowTLS v3 server frame HMAC verification failed",
                ));
            };
            candidate.update(&digest);
            state.data_hmac = candidate;
            plain_read.extend_from_slice(body);
        }
    }
    Ok(())
}

impl AsyncWrite for ShadowTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.poll_drain_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                if self.pending_plain_write.is_some() {
                    return Poll::Ready(spike_transport::finish_pending_write(
                        &mut self.pending_plain_write,
                        buffer,
                        "ShadowTLS",
                    ));
                }
            }
        }
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(flushed) = self.flushed_plain_write.take()
            && buffer.starts_with(&flushed)
        {
            return Poll::Ready(Ok(flushed.len()));
        }
        let consumed = self.encode_write(buffer);
        self.pending_plain_write = Some(buffer[..consumed].to_vec());
        match self.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => {
                self.pending_plain_write = None;
                Poll::Ready(Ok(consumed))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.poll_drain_write(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                if let Some(plain) = self.pending_plain_write.take() {
                    self.flushed_plain_write = Some(plain);
                }
                Pin::new(&mut self.inner).poll_flush(cx)
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                self.flushed_plain_write = None;
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    fn synthetic_client_hello(session_id: &[u8]) -> Vec<u8> {
        let mut payload = vec![CLIENT_HELLO, 0, 0, 0, 0x03, 0x03];
        payload.extend_from_slice(&[0x11; 32]);
        payload.push(session_id.len() as u8);
        payload.extend_from_slice(session_id);
        payload.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0, 0, 0]);
        let handshake_len = payload.len() - 4;
        payload[1..4].copy_from_slice(&(handshake_len as u32).to_be_bytes()[1..]);
        let mut record = vec![TLS_HANDSHAKE, 0x03, 0x01];
        record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        record.extend_from_slice(&payload);
        record
    }

    #[test]
    fn v3_client_hello_has_signed_32_byte_session_id() {
        for original_session in [&[][..], &[0x22; 32][..]] {
            let signed = sign_client_hello(
                &synthetic_client_hello(original_session),
                b"mock-shadow-secret",
            )
            .unwrap();
            let payload = &signed[TLS_HEADER_LEN..];
            let session_len_offset = 4 + 2 + 32;
            assert_eq!(payload[session_len_offset], 32);
            let session_start = session_len_offset + 1;
            let mut zeroed = signed.clone();
            zeroed[TLS_HEADER_LEN + session_start + 28..TLS_HEADER_LEN + session_start + 32]
                .fill(0);
            let mut hmac = ShadowHmac::new(b"mock-shadow-secret");
            hmac.update(&zeroed[TLS_HEADER_LEN..]);
            assert_eq!(
                &signed[TLS_HEADER_LEN + session_start + 28..TLS_HEADER_LEN + session_start + 32],
                &hmac.truncated::<4>()
            );
        }
    }

    #[tokio::test]
    async fn v3_stream_frames_and_authenticates_data() {
        let password = b"mock-shadow-secret";
        let server_random = [0x42; 32];
        let (transport, peer) = tokio::io::duplex(65_536);
        let read_hmac = ShadowHmac::with_initial(password, &[&server_random, b"S"]);
        let write_hmac = ShadowHmac::with_initial(password, &[&server_random, b"C"]);
        let handshake_hmac = ShadowHmac::with_initial(password, &[&server_random]);
        let mut stream = ShadowTlsStream::v3(
            AnyStream::new(transport),
            read_hmac,
            write_hmac,
            handshake_hmac,
        );

        stream.write_all(b"request").await.unwrap();
        stream.flush().await.unwrap();
        let frame = read_tls_record(&mut AnyStream::new(peer)).await.unwrap();
        assert_eq!(frame[0], TLS_APPLICATION_DATA);
        let payload = tls_record_payload(&frame).unwrap();
        assert_eq!(&payload[V3_SIGNATURE_LEN..], b"request");

        let (transport, mut peer) = tokio::io::duplex(65_536);
        let read_hmac = ShadowHmac::with_initial(password, &[&server_random, b"S"]);
        let write_hmac = ShadowHmac::with_initial(password, &[&server_random, b"C"]);
        let handshake_hmac = ShadowHmac::with_initial(password, &[&server_random]);
        let mut stream = ShadowTlsStream::v3(
            AnyStream::new(transport),
            read_hmac,
            write_hmac,
            handshake_hmac,
        );
        let mut server_hmac = ShadowHmac::with_initial(password, &[&server_random, b"S"]);
        server_hmac.update(b"response");
        let tag = server_hmac.truncated::<4>();
        let mut response = vec![TLS_APPLICATION_DATA, 0x03, 0x03, 0, 12];
        response.extend_from_slice(&tag);
        response.extend_from_slice(b"response");
        peer.write_all(&response).await.unwrap();
        let mut received = [0; 8];
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"response");
    }

    #[tokio::test]
    async fn v3_stream_rejects_modified_frames() {
        let password = b"mock-shadow-secret";
        let server_random = [0x24; 32];
        let (transport, mut peer) = tokio::io::duplex(65_536);
        let mut stream = ShadowTlsStream::v3(
            AnyStream::new(transport),
            ShadowHmac::with_initial(password, &[&server_random, b"S"]),
            ShadowHmac::with_initial(password, &[&server_random, b"C"]),
            ShadowHmac::with_initial(password, &[&server_random]),
        );
        peer.write_all(&[TLS_APPLICATION_DATA, 0x03, 0x03, 0, 5, 0, 0, 0, 0, 1])
            .await
            .unwrap();
        let mut byte = [0; 1];
        let error = stream.read_exact(&mut byte).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn v2_first_frame_carries_handshake_signature_once() {
        let (transport, peer) = tokio::io::duplex(65_536);
        let tls_config = tls::cached_tls_config_alpn(true, None, &[], None, false).unwrap();
        let session = ClientConnection::new(
            tls_config,
            ServerName::try_from("camouflage.example.test".to_string()).unwrap(),
        )
        .unwrap();
        let mut stream = ShadowTlsStream::v2(AnyStream::new(transport), session, [0x5a; 8]);
        let writer = tokio::spawn(async move {
            stream.write_all(b"one").await.unwrap();
        });
        let first = read_tls_record(&mut AnyStream::new(peer)).await.unwrap();
        writer.await.unwrap();
        assert_eq!(&tls_record_payload(&first).unwrap()[..8], &[0x5a; 8]);
        assert_eq!(&tls_record_payload(&first).unwrap()[8..], b"one");
    }

    struct EintrOnceWriter {
        inner: tokio::io::DuplexStream,
        remaining_before_eintr: usize,
        injected: bool,
    }

    impl AsyncRead for EintrOnceWriter {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for EintrOnceWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if !self.injected {
                if self.remaining_before_eintr == 0 {
                    self.injected = true;
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::Interrupted)));
                }
                let limit = buf.len().min(self.remaining_before_eintr);
                let result = Pin::new(&mut self.inner).poll_write(cx, &buf[..limit]);
                if let Poll::Ready(Ok(written)) = result {
                    self.remaining_before_eintr -= written;
                }
                return result;
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn v3_poll_write_eintr_does_not_duplicate_record_or_desync_hmac() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let password = b"mock-shadow-secret";
            let server_random = [0x33; 32];
            let (transport, peer) = tokio::io::duplex(4096);
            let flaky = EintrOnceWriter {
                inner: transport,
                remaining_before_eintr: 4,
                injected: false,
            };
            let mut stream = ShadowTlsStream::v3(
                AnyStream::new(flaky),
                ShadowHmac::with_initial(password, &[&server_random, b"S"]),
                ShadowHmac::with_initial(password, &[&server_random, b"C"]),
                ShadowHmac::with_initial(password, &[&server_random]),
            );

            stream.write_all(b"first-msg").await.unwrap();
            stream.write_all(b"second").await.unwrap();
            stream.shutdown().await.unwrap();

            let mut peer = AnyStream::new(peer);
            let mut expected_hmac = ShadowHmac::with_initial(password, &[&server_random, b"C"]);
            for expected_body in [b"first-msg".as_slice(), b"second".as_slice()] {
                let frame = read_tls_record(&mut peer).await.unwrap();
                let payload = tls_record_payload(&frame).unwrap();
                let (tag, body) = payload.split_at(V3_SIGNATURE_LEN);
                assert_eq!(body, expected_body);
                expected_hmac.update(body);
                assert!(expected_hmac.verifies(tag));
                let digest = expected_hmac.truncated::<V3_SIGNATURE_LEN>();
                expected_hmac.update(&digest);
            }
            let mut trailing = [0u8; 1];
            assert_eq!(peer.read(&mut trailing).await.unwrap(), 0);
        })
        .await
        .expect("v3 EINTR test timed out");
    }

    #[tokio::test]
    async fn v3_flush_after_cancelled_pending_write_clears_pending_plain_write() {
        use std::task::Waker;
        tokio::time::timeout(Duration::from_secs(5), async {
            let password = b"mock-shadow-secret";
            let server_random = [0x77; 32];
            let (transport, peer) = tokio::io::duplex(8);
            let mut stream = ShadowTlsStream::v3(
                AnyStream::new(transport),
                ShadowHmac::with_initial(password, &[&server_random, b"S"]),
                ShadowHmac::with_initial(password, &[&server_random, b"C"]),
                ShadowHmac::with_initial(password, &[&server_random]),
            );

            let waker = Waker::noop();
            let mut cx = TaskContext::from_waker(waker);
            assert!(
                Pin::new(&mut stream)
                    .poll_write(&mut cx, b"first-message-larger-than-duplex")
                    .is_pending()
            );

            let reader = tokio::spawn(async move {
                let mut peer = AnyStream::new(peer);
                let first = read_tls_record(&mut peer).await.unwrap();
                let second = read_tls_record(&mut peer).await.unwrap();
                (first, second)
            });

            stream.flush().await.unwrap();
            // Smaller write_all must not panic or drop data after flush drained the pending frame.
            stream.write_all(b"ok").await.unwrap();
            stream.shutdown().await.unwrap();

            let (first, second) = reader.await.unwrap();
            assert_eq!(
                &tls_record_payload(&first).unwrap()[V3_SIGNATURE_LEN..],
                b"first-message-larger-than-duplex"
            );
            assert_eq!(
                &tls_record_payload(&second).unwrap()[V3_SIGNATURE_LEN..],
                b"ok"
            );
        })
        .await
        .expect("v3 flush pending test timed out");
    }

    #[tokio::test]
    async fn v3_pending_flush_retry_same_buffer_sends_only_once() {
        use std::task::Waker;
        tokio::time::timeout(Duration::from_secs(5), async {
            let password = b"mock-shadow-secret";
            let server_random = [0x88; 32];
            let (transport, peer) = tokio::io::duplex(8);
            let mut stream = ShadowTlsStream::v3(
                AnyStream::new(transport),
                ShadowHmac::with_initial(password, &[&server_random, b"S"]),
                ShadowHmac::with_initial(password, &[&server_random, b"C"]),
                ShadowHmac::with_initial(password, &[&server_random]),
            );

            let payload = b"first-message-larger-than-duplex";
            let waker = Waker::noop();
            let mut cx = TaskContext::from_waker(waker);
            assert!(
                Pin::new(&mut stream)
                    .poll_write(&mut cx, payload)
                    .is_pending()
            );

            let reader = tokio::spawn(async move {
                let mut peer = AnyStream::new(peer);
                let first = read_tls_record(&mut peer).await.unwrap();
                let second = read_tls_record(&mut peer).await.unwrap();
                let mut eof = [0u8; 1];
                assert_eq!(peer.read(&mut eof).await.unwrap(), 0);
                (first, second)
            });

            stream.flush().await.unwrap();
            // Retrying poll_write with the same buffer acknowledges without re-sending.
            assert!(matches!(
                Pin::new(&mut stream).poll_write(&mut cx, payload),
                Poll::Ready(Ok(n)) if n == payload.len()
            ));
            stream.write_all(b"tail").await.unwrap();
            stream.shutdown().await.unwrap();

            let (first, second) = reader.await.unwrap();
            assert_eq!(
                &tls_record_payload(&first).unwrap()[V3_SIGNATURE_LEN..],
                payload
            );
            assert_eq!(
                &tls_record_payload(&second).unwrap()[V3_SIGNATURE_LEN..],
                b"tail"
            );
        })
        .await
        .expect("v3 pending flush retry test timed out");
    }

    #[tokio::test]
    async fn v3_handshake_completes_hello_retry_request_before_deriving_hmac_keys() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::sync::Arc;

        tokio::time::timeout(Duration::from_secs(5), async {
            let password = "mock-hrr-password";
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let cert = rcgen::CertificateParams::new(vec!["camouflage.example.test".into()])
                .unwrap()
                .self_signed(&key)
                .unwrap();
            // Force a real RFC 8446 HelloRetryRequest by restricting the server
            // key-exchange group to SECP256R1 while the client offers X25519 first.
            let mut provider = rustls::crypto::ring::default_provider();
            provider.kx_groups = vec![rustls::crypto::ring::kx_group::SECP256R1];
            let server_config = Arc::new(
                rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(
                        vec![CertificateDer::from(cert.der().to_vec())],
                        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
                    )
                    .unwrap(),
            );

            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let server = tokio::spawn(async move {
                let mut peer = AnyStream::new(server_io);
                let mut tls_server = rustls::ServerConnection::new(server_config).unwrap();

                // Receive ClientHello #1 and feed to real TLS 1.3 server -> produces HRR (+ CCS).
                let ch1 = read_tls_record(&mut peer).await.unwrap();
                let ch1_sid = extract_hello_session_id(&ch1, CLIENT_HELLO).unwrap();
                let mut cursor = Cursor::new(&ch1);
                assert_eq!(tls_server.read_tls(&mut cursor).unwrap(), ch1.len());
                tls_server.process_new_packets().unwrap();

                let mut hrr_flight = Vec::new();
                while tls_server.wants_write() {
                    if tls_server.write_tls(&mut hrr_flight).unwrap() == 0 {
                        break;
                    }
                }
                // Confirm the server genuinely emitted a HelloRetryRequest.
                let first_len =
                    TLS_HEADER_LEN + u16::from_be_bytes([hrr_flight[3], hrr_flight[4]]) as usize;
                assert_eq!(
                    parse_tls13_server_random(&hrr_flight[..first_len]).unwrap(),
                    ParsedServerHello::HelloRetryRequest
                );
                peer.write_all(&hrr_flight).await.unwrap();
                peer.flush().await.unwrap();

                // Read client retry flight (optional CCS + ClientHello #2 carrying ch1_sid).
                loop {
                    let rec = read_tls_record(&mut peer).await.unwrap();
                    let is_ch2 = rec[0] == TLS_HANDSHAKE && rec[TLS_HEADER_LEN] == CLIENT_HELLO;
                    if is_ch2 {
                        assert_eq!(
                            extract_hello_session_id(&rec, CLIENT_HELLO).unwrap(),
                            ch1_sid
                        );
                    }
                    let mut cursor = Cursor::new(&rec);
                    assert_eq!(tls_server.read_tls(&mut cursor).unwrap(), rec.len());
                    tls_server.process_new_packets().unwrap();
                    if is_ch2 {
                        break;
                    }
                }

                // Real TLS 1.3 server now emits real ServerHello (random != HRR sentinel) + encrypted records.
                let mut sh_flight = Vec::new();
                while tls_server.wants_write() {
                    if tls_server.write_tls(&mut sh_flight).unwrap() == 0 {
                        break;
                    }
                }
                let mut offset = 0;
                let mut real_server_random = None;
                let mut handshake_hmac = None;
                while offset < sh_flight.len() {
                    let len =
                        u16::from_be_bytes([sh_flight[offset + 3], sh_flight[offset + 4]]) as usize;
                    let rec = &sh_flight[offset..offset + TLS_HEADER_LEN + len];
                    offset += TLS_HEADER_LEN + len;
                    if rec[0] == TLS_HANDSHAKE {
                        let ParsedServerHello::ServerHello(random) =
                            parse_tls13_server_random(rec).unwrap()
                        else {
                            panic!("expected real ServerHello after HRR");
                        };
                        assert_ne!(random, HELLO_RETRY_REQUEST_RANDOM);
                        real_server_random = Some(random);
                        handshake_hmac = Some(ShadowHmac::with_initial(
                            password.as_bytes(),
                            &[random.as_slice()],
                        ));
                        peer.write_all(rec).await.unwrap();
                    } else if rec[0] == TLS_APPLICATION_DATA {
                        let body = tls_record_payload(rec).unwrap();
                        let hmac = handshake_hmac.as_mut().unwrap();
                        hmac.update(body);
                        let tag = hmac.truncated::<V3_SIGNATURE_LEN>();
                        let mut tagged = vec![TLS_APPLICATION_DATA, 0x03, 0x03];
                        tagged.extend_from_slice(&((tag.len() + body.len()) as u16).to_be_bytes());
                        tagged.extend_from_slice(&tag);
                        tagged.extend_from_slice(body);
                        peer.write_all(&tagged).await.unwrap();
                        break;
                    } else {
                        peer.write_all(rec).await.unwrap();
                    }
                }
                peer.flush().await.unwrap();

                // Verify client app-data frame uses real_server_random (not HRR sentinel).
                let random = real_server_random.unwrap();
                let mut client_hmac =
                    ShadowHmac::with_initial(password.as_bytes(), &[random.as_slice(), b"C"]);
                let req = read_tls_record(&mut peer).await.unwrap();
                let payload = tls_record_payload(&req).unwrap();
                let (tag, body) = payload.split_at(V3_SIGNATURE_LEN);
                assert_eq!(body, b"ping-hrr");
                client_hmac.update(body);
                assert!(client_hmac.verifies(tag));

                // Send authenticated server app-data frame using real_server_random.
                let mut server_hmac =
                    ShadowHmac::with_initial(password.as_bytes(), &[random.as_slice(), b"S"]);
                server_hmac.update(b"pong-hrr");
                let tag = server_hmac.truncated::<V3_SIGNATURE_LEN>();
                let mut reply = vec![TLS_APPLICATION_DATA, 0x03, 0x03, 0, 12];
                reply.extend_from_slice(&tag);
                reply.extend_from_slice(b"pong-hrr");
                peer.write_all(&reply).await.unwrap();
                peer.flush().await.unwrap();
            });

            let config = ShadowTlsConfig::new(
                password.into(),
                Some("camouflage.example.test".into()),
                ShadowTlsVersion::V3,
                true,
                None,
                Vec::new(),
                None,
            );
            let mut stream = handshake_v3(
                AnyStream::new(client_io),
                "camouflage.example.test",
                &config,
            )
            .await
            .unwrap();
            stream.write_all(b"ping-hrr").await.unwrap();
            stream.flush().await.unwrap();
            let mut reply = [0u8; 8];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pong-hrr");
            server.await.unwrap();
        })
        .await
        .expect("v3 HRR handshake test timed out");
    }

    #[tokio::test]
    async fn v3_wire_read_cursor_handles_coalesced_records_compaction_and_truncated_eof() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let password = b"mock-shadow-secret";
            let server_random = [0x99; 32];
            let (transport, mut peer) = tokio::io::duplex(128 * 1024);
            let mut stream = ShadowTlsStream::v3(
                AnyStream::new(transport),
                ShadowHmac::with_initial(password, &[&server_random, b"S"]),
                ShadowHmac::with_initial(password, &[&server_random, b"C"]),
                ShadowHmac::with_initial(password, &[&server_random]),
            );

            // Build >40 KiB of unaligned V3 records (crossing WIRE_READ_COMPACT_THRESHOLD)
            // plus a trailing partial record to verify compaction and truncated EOF detection.
            let mut server_hmac = ShadowHmac::with_initial(password, &[&server_random, b"S"]);
            let mut wire = Vec::new();
            let mut expected = Vec::new();
            for i in 0..40usize {
                let body = vec![(i as u8).wrapping_mul(7).wrapping_add(1); 1021];
                server_hmac.update(&body);
                let tag = server_hmac.truncated::<V3_SIGNATURE_LEN>();
                server_hmac.update(&tag);
                let payload_len = (tag.len() + body.len()) as u16;
                wire.extend_from_slice(&[TLS_APPLICATION_DATA, 0x03, 0x03]);
                wire.extend_from_slice(&payload_len.to_be_bytes());
                wire.extend_from_slice(&tag);
                wire.extend_from_slice(&body);
                expected.extend_from_slice(&body);
            }

            let writer = tokio::spawn(async move {
                // Deliver in odd-sized chunks so records remain unaligned across reads,
                // triggering wire_read_offset compaction rather than draining to zero every time.
                for chunk in wire.chunks(3333) {
                    peer.write_all(chunk).await.unwrap();
                    tokio::task::yield_now().await;
                }
                // Trailing truncated record header + partial payload before EOF.
                peer.write_all(&[TLS_APPLICATION_DATA, 0x03, 0x03, 0, 10, 1, 2])
                    .await
                    .unwrap();
                peer.shutdown().await.unwrap();
            });

            let mut received = vec![0u8; expected.len()];
            stream.read_exact(&mut received).await.unwrap();
            assert_eq!(received, expected);

            let mut extra = [0u8; 1];
            let err = stream.read(&mut extra).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
            writer.await.unwrap();
        })
        .await
        .expect("v3 wire_read cursor compaction test timed out");
    }

    #[tokio::test]
    async fn v3_wire_read_cursor_resets_on_drain_and_allows_clean_eof() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let password = b"mock-shadow-secret";
            let server_random = [0x55; 32];
            let (transport, mut peer) = tokio::io::duplex(4096);
            let mut stream = ShadowTlsStream::v3(
                AnyStream::new(transport),
                ShadowHmac::with_initial(password, &[&server_random, b"S"]),
                ShadowHmac::with_initial(password, &[&server_random, b"C"]),
                ShadowHmac::with_initial(password, &[&server_random]),
            );

            let mut server_hmac = ShadowHmac::with_initial(password, &[&server_random, b"S"]);
            let mut coalesced = Vec::new();
            for body in [b"alpha".as_slice(), b"beta".as_slice(), b"gamma".as_slice()] {
                server_hmac.update(body);
                let tag = server_hmac.truncated::<V3_SIGNATURE_LEN>();
                server_hmac.update(&tag);
                coalesced.extend_from_slice(&[TLS_APPLICATION_DATA, 0x03, 0x03]);
                coalesced.extend_from_slice(&((tag.len() + body.len()) as u16).to_be_bytes());
                coalesced.extend_from_slice(&tag);
                coalesced.extend_from_slice(body);
            }
            peer.write_all(&coalesced).await.unwrap();
            peer.shutdown().await.unwrap();

            let mut out = Vec::new();
            stream.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, b"alphabetagamma");
            assert_eq!(stream.wire_read_offset, 0);
            assert!(stream.wire_read.is_empty());
        })
        .await
        .expect("v3 wire_read cursor drain test timed out");
    }

    #[test]
    fn shadow_hmac_matches_reference_hmac_sha1_across_streaming_updates() {
        use ::hmac::{Hmac, KeyInit, Mac};
        use sha1::Sha1;

        type RefHmac = Hmac<Sha1>;

        let key = b"mock-shadow-tls-hmac-key-0123456789";
        let server_random = [0x42u8; 32];
        let mut fast = ShadowHmac::with_initial(key, &[&server_random, b"C"]);
        let mut reference = <RefHmac as KeyInit>::new_from_slice(key).unwrap();
        reference.update(&server_random);
        reference.update(b"C");

        for len in [0usize, 1, 7, 63, 64, 65, 511, 1400, 16_384] {
            let chunk: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(37).wrapping_add(len as u8))
                .collect();
            fast.update(&chunk);
            reference.update(&chunk);

            let ref_tag = reference.clone().finalize().into_bytes();
            let fast_v2 = fast.truncated::<V2_SIGNATURE_LEN>();
            let fast_v3 = fast.truncated::<V3_SIGNATURE_LEN>();
            assert_eq!(fast_v2.as_slice(), &ref_tag[..V2_SIGNATURE_LEN]);
            assert_eq!(fast_v3.as_slice(), &ref_tag[..V3_SIGNATURE_LEN]);
            assert!(fast.verifies(&ref_tag[..V2_SIGNATURE_LEN]));
            assert!(fast.verifies(&ref_tag[..V3_SIGNATURE_LEN]));
            assert_eq!(
                fast.verify_and_truncate::<V3_SIGNATURE_LEN>(&ref_tag[..V3_SIGNATURE_LEN]),
                Some(fast_v3)
            );
            let mut bad = fast_v3;
            bad[0] ^= 0x01;
            assert!(!fast.verifies(&bad));
            assert_eq!(fast.verify_and_truncate::<V3_SIGNATURE_LEN>(&bad), None);

            // Feed the truncated tag back in, matching ShadowTLS v3 record chaining.
            fast.update(&fast_v3);
            reference.update(&ref_tag[..V3_SIGNATURE_LEN]);
        }
    }
}

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench {
    use super::{ShadowHmac, V3_SIGNATURE_LEN};

    pub struct V3RecordHmac {
        hmac: ShadowHmac,
    }

    impl V3RecordHmac {
        pub fn new() -> Self {
            Self {
                hmac: ShadowHmac::with_initial(b"mock-secret", &[&[0x55; 32], b"C"]),
            }
        }

        pub fn sign_record(&mut self, payload: &[u8]) -> [u8; V3_SIGNATURE_LEN] {
            self.hmac.update(payload);
            let digest = self.hmac.truncated::<V3_SIGNATURE_LEN>();
            self.hmac.update(&digest);
            digest
        }
    }

    impl Default for V3RecordHmac {
        fn default() -> Self {
            Self::new()
        }
    }
}
