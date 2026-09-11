//! ShadowTLS v2/v3 client transport.
//!
//! The implementation follows the upstream protocol descriptions and keeps
//! the inner proxy protocol independent from the camouflage transport:
//! <https://github.com/ihciah/shadow-tls/blob/master/docs/protocol-en.md>
//! <https://github.com/ihciah/shadow-tls/blob/master/docs/protocol-v3-en.md>

use crate::runtime::stream::AnyStream;
use crate::runtime::transport::tls;
use anyhow::{Context, Result, bail};
use hmac::{Hmac, Mac};
use rand::RngExt as _;
use rustls::ClientConnection;
use rustls_pki_types::ServerName;
use sha1::Sha1;
use std::fmt;
use std::io::{self, Cursor, Read as _};
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::TlsConnector;

const TLS_HEADER_LEN: usize = 5;
const TLS_MAX_RECORD_PAYLOAD: usize = u16::MAX as usize;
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

type HmacSha1 = Hmac<Sha1>;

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
        super::history::digest(serde_json::json!([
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
struct ShadowHmac(HmacSha1);

impl ShadowHmac {
    fn new(key: &[u8]) -> Self {
        Self(<HmacSha1 as hmac::KeyInit>::new_from_slice(key).expect("HMAC accepts any key"))
    }

    fn with_initial(key: &[u8], initial: &[&[u8]]) -> Self {
        let mut hmac = Self::new(key);
        for value in initial {
            hmac.update(value);
        }
        hmac
    }

    fn update(&mut self, data: &[u8]) {
        Mac::update(&mut self.0, data);
    }

    fn truncated<const N: usize>(&self) -> [u8; N] {
        let bytes = self.0.clone().finalize().into_bytes();
        let mut result = [0; N];
        result.copy_from_slice(&bytes[..N]);
        result
    }

    fn verifies(&self, tag: &[u8]) -> bool {
        self.0.clone().verify_truncated_left(tag).is_ok()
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
    let signed_client_hello = sign_client_hello(&client_flight, config.password.as_bytes())?;
    tokio::io::AsyncWriteExt::write_all(&mut stream, &signed_client_hello)
        .await
        .context("write ShadowTLS v3 ClientHello")?;
    tokio::io::AsyncWriteExt::flush(&mut stream).await?;

    let server_hello = read_tls_record(&mut stream).await?;
    let server_random = parse_tls13_server_random(&server_hello)?;
    feed_tls_record(&mut session, &server_hello).context("process ShadowTLS v3 ServerHello")?;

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

fn parse_tls13_server_random(record: &[u8]) -> Result<[u8; 32]> {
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
    Ok(random)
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
    plain_read: Vec<u8>,
    plain_read_offset: usize,
    wire_write: Vec<u8>,
    wire_write_offset: usize,
    pending_plain_write: Option<usize>,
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
            plain_read: Vec::new(),
            plain_read_offset: 0,
            wire_write: Vec::with_capacity(MAX_TLS_APPLICATION_DATA + TLS_HEADER_LEN),
            wire_write_offset: 0,
            pending_plain_write: None,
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
            plain_read: Vec::new(),
            plain_read_offset: 0,
            wire_write: Vec::with_capacity(MAX_TLS_APPLICATION_DATA + TLS_HEADER_LEN),
            wire_write_offset: 0,
            pending_plain_write: None,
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

    fn take_complete_record(&mut self) -> io::Result<Option<Vec<u8>>> {
        if self.wire_read.len() < TLS_HEADER_LEN {
            return Ok(None);
        }
        let payload_len = u16::from_be_bytes([self.wire_read[3], self.wire_read[4]]) as usize;
        if payload_len > TLS_MAX_RECORD_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ShadowTLS TLS record is too large",
            ));
        }
        let total_len = TLS_HEADER_LEN + payload_len;
        if self.wire_read.len() < total_len {
            return Ok(None);
        }
        let record = self.wire_read[..total_len].to_vec();
        self.wire_read.copy_within(total_len.., 0);
        self.wire_read.truncate(self.wire_read.len() - total_len);
        Ok(Some(record))
    }

    fn process_record(&mut self, record: &[u8]) -> io::Result<()> {
        let payload = &record[TLS_HEADER_LEN..];
        match &mut self.read_mode {
            ReadMode::V2 { session } => {
                if let Some(active_session) = session {
                    if feed_tls_record(active_session.as_mut(), record).is_ok() {
                        return Ok(());
                    }
                    *session = None;
                }
                if record[0] == TLS_ALERT {
                    self.eof = true;
                    return Ok(());
                }
                if record[0] != TLS_APPLICATION_DATA {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ShadowTLS v2 received a non-application-data record",
                    ));
                }
                self.plain_read.extend_from_slice(payload);
            }
            ReadMode::V3(state) => {
                if record[0] == TLS_ALERT {
                    self.eof = true;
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
                if !candidate.verifies(tag) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ShadowTLS v3 server frame HMAC verification failed",
                    ));
                }
                let digest = candidate.truncated::<V3_SIGNATURE_LEN>();
                candidate.update(&digest);
                state.data_hmac = candidate;
                self.plain_read.extend_from_slice(body);
            }
        }
        Ok(())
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
            match self.take_complete_record() {
                Ok(Some(record)) => {
                    if let Err(error) = self.process_record(&record) {
                        let send_alert = matches!(self.read_mode, ReadMode::V3(_));
                        self.fail_read(error, send_alert);
                    }
                    continue;
                }
                Ok(None) => {}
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
                        if self.wire_read.is_empty() {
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
                if let Some(consumed) = self.pending_plain_write.take() {
                    return Poll::Ready(Ok(consumed));
                }
            }
        }
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let consumed = self.encode_write(buffer);
        match self.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(consumed)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => {
                self.pending_plain_write = Some(consumed);
                Poll::Pending
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.poll_drain_write(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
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
}
