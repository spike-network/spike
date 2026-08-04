//! Surge `[MTProto]` inbound: Telegram MTProxy server.
//!
//! Protocol surface is the public Telegram MTProxy transport obfuscation
//! (AES-256-CTR + 64-byte init, optional `dd` padded-intermediate secret).
//!
//! References:
//! - https://core.telegram.org/mtproto/mtproto-transports
//! - https://manual.nssurge.com/others/mtproto.html
//! - Open implementations: alexbers/mtprotoproxy, telemt/telemt, TelegramMessenger/MTProxy
//!
//! Spike listens, authenticates with the shared secret, maps the client DC id
//! to a production endpoint, evaluates rules with `PROTOCOL,MTProto`, dials the
//! DC (via the normal policy path), re-obfuscates toward Telegram, and relays.

use crate::profile::{Entry, Profile};
use crate::runtime::dns::DnsResolver;
use crate::runtime::general::GeneralSettings;
use crate::runtime::geoip::GeoDb;
use crate::runtime::group::PolicyEngine;
use crate::runtime::outbound::ResolvedAddresses;
use crate::runtime::inbound::{self, ConnectionActivity};
use crate::runtime::router::{RequestMeta, Router};
use crate::runtime::stats::ConnectionLog;
use aes::Aes256;
use anyhow::{Context, Result, bail};
use cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
// cipher traits used via KeyIvInit / StreamCipher
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tracing::{info, warn};

const HANDSHAKE_LEN: usize = 64;
const SKIP_LEN: usize = 8;
const PREKEY_LEN: usize = 32;
const IV_LEN: usize = 16;
const PROTO_TAG_POS: usize = 56;
const DC_IDX_POS: usize = 60;

const PROTO_ABRIDGED: [u8; 4] = [0xef, 0xef, 0xef, 0xef];
const PROTO_INTERMEDIATE: [u8; 4] = [0xee, 0xee, 0xee, 0xee];
const PROTO_SECURE: [u8; 4] = [0xdd, 0xdd, 0xdd, 0xdd];

const DEFAULT_DC_CONFIG_URL: &str =
    "https://raw.githubusercontent.com/surge-networks/MTProtoDCConfigGenerator/refs/heads/main/mtproto-dc-config.json";

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/// Parsed `[MTProto]` section.
#[derive(Debug, Clone)]
pub struct MtprotoConfig {
    pub interface: String,
    pub port: u16,
    /// 16-byte shared secret (`dd`/`ee` prefix stripped).
    pub secret: [u8; 16],
    /// Original secret string as configured (for client links).
    pub secret_hex: String,
    /// Prefer IPv6 DC endpoints when available.
    pub ipv6: bool,
    pub dc_config_url: String,
}

impl MtprotoConfig {
    pub fn from_profile(profile: &Profile) -> Result<Option<Self>> {
        let Some(section) = profile.first_section("MTProto") else {
            return Ok(None);
        };
        let mut interface = None;
        let mut port = None;
        let mut secret_raw = None;
        let mut ipv6 = false;
        let mut dc_config_url = DEFAULT_DC_CONFIG_URL.to_string();

        for entry in &section.entries {
            let Entry::KeyValue { key, value, .. } = entry else {
                continue;
            };
            let v = value.trim();
            match key.to_ascii_lowercase().as_str() {
                "interface" => interface = Some(v.to_string()),
                "port" => {
                    port = Some(
                        v.parse::<u16>()
                            .with_context(|| format!("MTProto port `{v}`"))?,
                    );
                }
                "secret" => secret_raw = Some(v.to_string()),
                "ipv6" => {
                    ipv6 = matches!(
                        v.to_ascii_lowercase().as_str(),
                        "true" | "1" | "yes" | "on"
                    );
                }
                "dc-config-url" if !v.is_empty() => dc_config_url = v.to_string(),
                _ => {}
            }
        }

        let interface = interface.context("[MTProto] missing interface")?;
        let port = port.context("[MTProto] missing port")?;
        let secret_hex = secret_raw.context("[MTProto] missing secret")?;
        let secret = parse_secret(&secret_hex)?;

        Ok(Some(Self {
            interface,
            port,
            secret,
            secret_hex,
            ipv6,
            dc_config_url,
        }))
    }

    pub fn listen_addr(&self) -> Result<SocketAddr> {
        if self.interface == "*" || self.interface.eq_ignore_ascii_case("any") {
            return Ok(SocketAddr::from(([0, 0, 0, 0], self.port)));
        }
        format!("{}:{}", self.interface, self.port)
            .parse()
            .with_context(|| {
                format!(
                    "invalid MTProto listen address {}:{}",
                    self.interface, self.port
                )
            })
    }
}

/// Parse Surge/Telegram secret forms:
/// - 32 hex chars → 16 bytes
/// - `dd` + 32 hex (padded intermediate) → last 16 bytes
/// - `ee…` Fake-TLS → rejected (Surge-compatible)
pub fn parse_secret(raw: &str) -> Result<[u8; 16]> {
    let s = raw.trim().to_ascii_lowercase();
    if s.starts_with("ee") {
        bail!("MTProto Fake-TLS secrets (ee…) are not supported (matches Surge)");
    }
    let hex = if let Some(rest) = s.strip_prefix("dd") {
        if rest.len() < 32 {
            bail!("MTProto dd-secret needs 32 hex chars after dd");
        }
        &rest[..32]
    } else if s.len() == 32 {
        s.as_str()
    } else {
        bail!(
            "MTProto secret must be 32 hex chars (or dd + 32 hex); got len {}",
            s.len()
        );
    };
    let bytes = hex::decode(hex).context("MTProto secret is not valid hex")?;
    if bytes.len() != 16 {
        bail!("MTProto secret must decode to 16 bytes");
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

// ---------------------------------------------------------------------------
// DC map
// ---------------------------------------------------------------------------

/// One DC endpoint option from Surge-style JSON.
#[derive(Debug, Clone)]
pub struct DcEndpoint {
    pub id: i16,
    pub ip: IpAddr,
    pub port: u16,
    pub flags: u32,
}

impl DcEndpoint {
    fn is_media(&self) -> bool {
        self.flags & 2 != 0
    }
    fn is_static(&self) -> bool {
        self.flags & 16 != 0
    }
}

/// DC map: client DC id → real Telegram addresses.
#[derive(Debug, Clone)]
pub struct DcMap {
    pub endpoints: Vec<DcEndpoint>,
}

impl Default for DcMap {
    fn default() -> Self {
        Self {
            endpoints: builtin_dc_endpoints(),
        }
    }
}

impl DcMap {
    pub fn from_json(text: &str) -> Result<Self> {
        let v: serde_json::Value = serde_json::from_str(text).context("parse DC config JSON")?;
        let options = v
            .get("options")
            .and_then(|o| o.as_array())
            .context("DC config missing options[]")?;
        let mut endpoints = Vec::new();
        for opt in options {
            let id = opt.get("id").and_then(|x| x.as_i64()).unwrap_or(0) as i16;
            let port = opt.get("port").and_then(|x| x.as_u64()).unwrap_or(443) as u16;
            let flags = opt.get("flags").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            let Some(ip_s) = opt.get("ip").and_then(|x| x.as_str()) else {
                continue;
            };
            let Ok(ip) = ip_s.parse::<IpAddr>() else {
                continue;
            };
            endpoints.push(DcEndpoint {
                id,
                ip,
                port,
                flags,
            });
        }
        if endpoints.is_empty() {
            bail!("DC config has no usable endpoints");
        }
        Ok(Self { endpoints })
    }

    /// Resolve client-requested DC index (signed LE from handshake).
    pub fn resolve(&self, dc_idx: i16, prefer_ipv6: bool) -> Vec<SocketAddr> {
        let media = dc_idx < 0;
        let mut id = dc_idx.unsigned_abs() as i16;
        // Test DCs: id + 10000
        if id >= 10000 {
            id -= 10000;
        }
        if id == 0 {
            return Vec::new();
        }

        let mut matched: Vec<&DcEndpoint> = self
            .endpoints
            .iter()
            .filter(|e| e.id == id && e.is_media() == media)
            .collect();
        if matched.is_empty() {
            matched = self.endpoints.iter().filter(|e| e.id == id).collect();
        }
        if matched.is_empty() {
            return Vec::new();
        }

        let family: Vec<&DcEndpoint> = matched
            .iter()
            .copied()
            .filter(|e| e.ip.is_ipv6() == prefer_ipv6)
            .collect();
        let pool = if family.is_empty() { matched } else { family };

        let mut statics: Vec<_> = pool.iter().filter(|e| e.is_static()).copied().collect();
        let mut rest: Vec<_> = pool.iter().filter(|e| !e.is_static()).copied().collect();
        statics.append(&mut rest);

        statics
            .into_iter()
            .map(|e| SocketAddr::new(e.ip, e.port))
            .collect()
    }
}

fn builtin_dc_endpoints() -> Vec<DcEndpoint> {
    // Snapshot aligned with surge-networks MTProtoDCConfigGenerator.
    // flags: bit0=ipv6, bit1=media, bit4=static.
    vec![
        ep(1, "149.154.175.50", 443, 16),
        ep(1, "2001:b28:f23d:f001::a", 443, 1 | 16),
        ep(2, "149.154.167.51", 443, 16),
        ep(2, "149.154.167.41", 443, 0),
        ep(2, "2001:67c:4e8:f002::a", 443, 1 | 16),
        ep(3, "149.154.175.100", 443, 16),
        ep(3, "2001:b28:f23d:f003::a", 443, 1 | 16),
        ep(4, "149.154.167.91", 443, 16),
        ep(4, "149.154.167.92", 443, 0),
        ep(4, "2001:67c:4e8:f004::a", 443, 1 | 16),
        ep(5, "91.108.56.112", 443, 16),
        ep(5, "91.108.56.191", 443, 0),
        ep(5, "2001:b28:f23f:f005::a", 443, 1 | 16),
        ep(1, "149.154.175.50", 443, 2 | 16),
        ep(2, "149.154.167.222", 443, 2 | 16),
        ep(2, "2001:67c:4e8:f002::b", 443, 1 | 2 | 16),
        ep(3, "149.154.175.100", 443, 2 | 16),
        ep(4, "149.154.165.111", 443, 2 | 16),
        ep(4, "2001:67c:4e8:f004::b", 443, 1 | 2 | 16),
        ep(5, "91.108.56.112", 443, 2 | 16),
    ]
}

fn ep(id: i16, ip: &str, port: u16, flags: u32) -> DcEndpoint {
    DcEndpoint {
        id,
        ip: ip.parse().expect("builtin DC IP"),
        port,
        flags,
    }
}

/// Load DC map: try URL (best-effort), else builtin.
pub async fn load_dc_map(url: &str) -> DcMap {
    match fetch_dc_map(url).await {
        Ok(map) => {
            info!(
                endpoints = map.endpoints.len(),
                %url,
                "MTProto DC config loaded"
            );
            map
        }
        Err(e) => {
            warn!(error = %e, %url, "MTProto DC config fetch failed; using builtin snapshot");
            DcMap::default()
        }
    }
}

async fn fetch_dc_map(url: &str) -> Result<DcMap> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .use_rustls_tls()
        .build()?;
    let text = client
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    if text.len() > 256 * 1024 {
        bail!("DC config too large");
    }
    DcMap::from_json(&text)
}

// ---------------------------------------------------------------------------
// AES-256-CTR
// ---------------------------------------------------------------------------

type Aes256Ctr = Ctr128BE<Aes256>;

struct AesCtr {
    cipher: Aes256Ctr,
}

impl AesCtr {
    fn new(key: &[u8; 32], iv: &[u8; 16]) -> Self {
        Self {
            cipher: Aes256Ctr::new(key.into(), iv.into()),
        }
    }

    fn apply_inplace(&mut self, data: &mut [u8]) {
        self.cipher.apply_keystream(data);
    }

    fn apply_copy(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = data.to_vec();
        self.apply_inplace(&mut out);
        out
    }
}

fn sha256_key(prekey: &[u8], secret: &[u8; 16]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prekey);
    h.update(secret);
    h.finalize().into()
}

// ---------------------------------------------------------------------------
// Client handshake (server side)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtoTag {
    Abridged,
    Intermediate,
    Secure,
}

impl ProtoTag {
    fn from_bytes(b: [u8; 4]) -> Option<Self> {
        if b == PROTO_ABRIDGED {
            Some(Self::Abridged)
        } else if b == PROTO_INTERMEDIATE {
            Some(Self::Intermediate)
        } else if b == PROTO_SECURE {
            Some(Self::Secure)
        } else {
            None
        }
    }

    fn bytes(self) -> [u8; 4] {
        match self {
            Self::Abridged => PROTO_ABRIDGED,
            Self::Intermediate => PROTO_INTERMEDIATE,
            Self::Secure => PROTO_SECURE,
        }
    }
}

pub struct ClientHandshake {
    pub proto: ProtoTag,
    pub dc_idx: i16,
    decrypt: AesCtr, // client → proxy (already advanced 64)
    encrypt: AesCtr, // proxy → client (counter 0)
}

/// Authenticate a 64-byte client init payload with the shared secret.
pub fn accept_client_handshake(
    handshake: &[u8; HANDSHAKE_LEN],
    secret: &[u8; 16],
) -> Option<ClientHandshake> {
    let dec_prekey = &handshake[SKIP_LEN..SKIP_LEN + PREKEY_LEN];
    let dec_iv: [u8; 16] = handshake[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN]
        .try_into()
        .ok()?;

    let mut rev = handshake[SKIP_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN].to_vec();
    rev.reverse();
    let enc_prekey = &rev[..PREKEY_LEN];
    let enc_iv: [u8; 16] = rev[PREKEY_LEN..].try_into().ok()?;

    let dec_key = sha256_key(dec_prekey, secret);
    let enc_key = sha256_key(enc_prekey, secret);

    let mut decrypt = AesCtr::new(&dec_key, &dec_iv);
    let encrypt = AesCtr::new(&enc_key, &enc_iv);

    // Advance decryptor by 64 (mirrors client encrypt of full init).
    let decrypted = decrypt.apply_copy(handshake);
    let tag: [u8; 4] = decrypted[PROTO_TAG_POS..PROTO_TAG_POS + 4]
        .try_into()
        .ok()?;
    let proto = ProtoTag::from_bytes(tag)?;
    let dc_idx = i16::from_le_bytes(decrypted[DC_IDX_POS..DC_IDX_POS + 2].try_into().ok()?);

    Some(ClientHandshake {
        proto,
        dc_idx,
        decrypt,
        encrypt,
    })
}

// ---------------------------------------------------------------------------
// Telegram-side obfuscation handshake
// ---------------------------------------------------------------------------

fn is_valid_nonce(nonce: &[u8; HANDSHAKE_LEN]) -> bool {
    if nonce[0] == 0xef {
        return false;
    }
    let first4 = &nonce[0..4];
    if first4 == b"HEAD"
        || first4 == b"POST"
        || first4 == b"GET "
        || first4 == PROTO_INTERMEDIATE
        || first4 == PROTO_SECURE
        || first4 == [0x16, 0x03, 0x01, 0x02]
    {
        return false;
    }
    if &nonce[4..8] == [0, 0, 0, 0] {
        return false;
    }
    true
}

/// Build obfuscated init for a direct Telegram DC connection (no secret).
fn build_tg_handshake(proto: ProtoTag, dc_idx: i16) -> (Vec<u8>, AesCtr, AesCtr) {
    let mut nonce = [0u8; HANDSHAKE_LEN];
    loop {
        rand::thread_rng().fill_bytes(&mut nonce);
        if is_valid_nonce(&nonce) {
            break;
        }
    }
    nonce[PROTO_TAG_POS..PROTO_TAG_POS + 4].copy_from_slice(&proto.bytes());
    nonce[DC_IDX_POS..DC_IDX_POS + 2].copy_from_slice(&dc_idx.to_le_bytes());

    let enc_key: [u8; 32] = nonce[SKIP_LEN..SKIP_LEN + PREKEY_LEN].try_into().unwrap();
    let enc_iv: [u8; 16] = nonce[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN]
        .try_into()
        .unwrap();
    let mut rev = nonce[SKIP_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN].to_vec();
    rev.reverse();
    let dec_key: [u8; 32] = rev[..PREKEY_LEN].try_into().unwrap();
    let dec_iv: [u8; 16] = rev[PREKEY_LEN..].try_into().unwrap();

    let mut encrypt = AesCtr::new(&enc_key, &enc_iv);
    let decrypt = AesCtr::new(&dec_key, &dec_iv);

    // encrypt full nonce (advance encrypt CTR by 64); decrypt stays at 0
    let encrypted_full = encrypt.apply_copy(&nonce);
    let mut wire = nonce[..PROTO_TAG_POS].to_vec();
    wire.extend_from_slice(&encrypted_full[PROTO_TAG_POS..]);
    (wire, decrypt, encrypt)
}

// ---------------------------------------------------------------------------
// Obfuscated stream (partial-write safe)
// ---------------------------------------------------------------------------

struct ObfuscatedStream<S> {
    inner: S,
    decrypt: AesCtr,
    encrypt: AesCtr,
    /// Already-encrypted bytes waiting to be written.
    pending: Vec<u8>,
    pending_off: usize,
}

impl<S> ObfuscatedStream<S> {
    fn new(inner: S, decrypt: AesCtr, encrypt: AesCtr) -> Self {
        Self {
            inner,
            decrypt,
            encrypt,
            pending: Vec::new(),
            pending_off: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ObfuscatedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let filled = buf.filled_mut();
                if filled.len() > before {
                    self.decrypt.apply_inplace(&mut filled[before..]);
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ObfuscatedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // Flush pending first (take buffer to avoid borrow conflicts with inner).
        if this.pending_off < this.pending.len() {
            let pending = std::mem::take(&mut this.pending);
            let mut off = this.pending_off;
            while off < pending.len() {
                match Pin::new(&mut this.inner).poll_write(cx, &pending[off..]) {
                    Poll::Ready(Ok(0)) => {
                        this.pending = pending;
                        this.pending_off = off;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "obfuscated write zero",
                        )));
                    }
                    Poll::Ready(Ok(n)) => off += n,
                    Poll::Ready(Err(e)) => {
                        this.pending = pending;
                        this.pending_off = off;
                        return Poll::Ready(Err(e));
                    }
                    Poll::Pending => {
                        this.pending = pending;
                        this.pending_off = off;
                        return Poll::Pending;
                    }
                }
            }
            this.pending_off = 0;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let encrypted = this.encrypt.apply_copy(buf);
        match Pin::new(&mut this.inner).poll_write(cx, &encrypted) {
            Poll::Ready(Ok(0)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "obfuscated write zero",
            ))),
            Poll::Ready(Ok(n)) if n < encrypted.len() => {
                this.pending = encrypted[n..].to_vec();
                this.pending_off = 0;
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Ok(_)) => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                this.pending = encrypted;
                this.pending_off = 0;
                Poll::Ready(Ok(buf.len()))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pending_off < this.pending.len() {
            let pending = std::mem::take(&mut this.pending);
            let mut off = this.pending_off;
            while off < pending.len() {
                match Pin::new(&mut this.inner).poll_write(cx, &pending[off..]) {
                    Poll::Ready(Ok(0)) => {
                        this.pending = pending;
                        this.pending_off = off;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "obfuscated flush zero",
                        )));
                    }
                    Poll::Ready(Ok(n)) => off += n,
                    Poll::Ready(Err(e)) => {
                        this.pending = pending;
                        this.pending_off = off;
                        return Poll::Ready(Err(e));
                    }
                    Poll::Pending => {
                        this.pending = pending;
                        this.pending_off = off;
                        return Poll::Pending;
                    }
                }
            }
            this.pending_off = 0;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

// ---------------------------------------------------------------------------
// Connection handler
// ---------------------------------------------------------------------------

/// Shared runtime pieces for the MTProto listener.
pub struct MtprotoRuntime {
    pub config: MtprotoConfig,
    pub dc_map: Arc<DcMap>,
}

/// Handle one accepted MTProto client TCP connection.
#[allow(clippy::too_many_arguments)]
pub async fn handle_connection(
    mut client: TcpStream,
    peer: SocketAddr,
    runtime: Arc<MtprotoRuntime>,
    router: Arc<Router>,
    engine: Arc<PolicyEngine>,
    conn_log: Arc<ConnectionLog>,
    general: Arc<GeneralSettings>,
    dns: Arc<DnsResolver>,
    geoip: Arc<GeoDb>,
    tcp_idle_timeout: Duration,
) -> Result<()> {
    let _ = client.set_nodelay(true);

    let mut hs_buf = [0u8; HANDSHAKE_LEN];
    tokio::time::timeout(Duration::from_secs(15), client.read_exact(&mut hs_buf))
        .await
        .context("MTProto handshake timeout")?
        .context("MTProto handshake read")?;

    let hs = accept_client_handshake(&hs_buf, &runtime.config.secret)
        .context("MTProto secret/auth failed")?;
    let dc_idx = hs.dc_idx;
    let proto = hs.proto;

    let candidates = runtime.dc_map.resolve(dc_idx, runtime.config.ipv6);
    if candidates.is_empty() {
        bail!("MTProto unknown DC id {dc_idx}");
    }
    let target = candidates[0];
    let host = target.ip().to_string();
    let port = target.port();

    let meta = RequestMeta {
        host: host.clone(),
        port,
        ip: Some(target.ip()),
        src_ip: Some(peer.ip()),
        protocol: Some("MTPROTO".into()),
        ..Default::default()
    };
    let route = inbound::resolve_policy_meta(&general, &router, &dns, &geoip, meta).await;
    let policy_name = route.policy.clone();

    let (activity, activity_receiver) = ConnectionActivity::channel();
    let mut connection = conn_log
        .start(
            peer.to_string(),
            host.clone(),
            port,
            policy_name.clone(),
            "mtproto",
        )
        .await;
    let cid = connection.id();
    activity.bind(cid, connection.activity_marker());
    inbound::record_data_plane_route(cid, &engine, &route);

    info!(
        %peer,
        %host,
        port,
        dc = dc_idx,
        ?proto,
        %policy_name,
        id = cid,
        "MTProto client"
    );

    if GeneralSettings::is_reject_policy(&policy_name) {
        conn_log
            .finish(cid, false, Some("rejected by policy".into()))
            .await;
        return Ok(());
    }

    let ClientHandshake {
        proto,
        dc_idx,
        decrypt: client_decrypt,
        encrypt: client_encrypt,
        ..
    } = hs;

    let result = connection
        .run(async {
            // Dial DC through policy (DIRECT or proxy group).
            let ips: Vec<IpAddr> = candidates.iter().map(|a| a.ip()).collect();
            let remote = engine
                .dial_with_resolution(
                    &policy_name,
                    &host,
                    port,
                    ResolvedAddresses::resolved(ips),
                    Some(Arc::clone(&dns)),
                )
                .await
                .with_context(|| format!("MTProto dial DC {dc_idx} via {policy_name}"))?;
            inbound::log_outbound_connected(&remote);

            // Telegram-side obfuscation handshake over the dialed stream.
            let (tg_init, tg_decrypt, tg_encrypt) = build_tg_handshake(proto, dc_idx);
            let mut remote = remote;
            remote
                .write_all(&tg_init)
                .await
                .context("MTProto TG handshake write")?;
            remote.flush().await.ok();

            let client_side = ObfuscatedStream::new(client, client_decrypt, client_encrypt);
            let remote_side = ObfuscatedStream::new(remote, tg_decrypt, tg_encrypt);

            let client_side = inbound::ActivityStream::new(client_side, activity.clone());
            let remote_side = inbound::ActivityStream::remote(remote_side, activity);

            inbound::enforce_idle_timeout(
                inbound::relay(client_side, remote_side),
                activity_receiver,
                tcp_idle_timeout,
            )
            .await
        })
        .await;

    let killed = connection.kill_requested();
    if let Err(error) = &result
        && let Some(timeout) = inbound::idle_timeout_duration(error)
    {
        conn_log.finish_idle_timeout(cid).await;
        info!(%peer, timeout_ms = timeout.as_millis(), "MTProto idle timeout");
        return Ok(());
    }
    conn_log
        .finish(
            cid,
            result.is_ok(),
            result.as_ref().err().map(|e| e.to_string()),
        )
        .await;
    if !killed {
        result?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_plain_and_dd_secret() {
        let plain = parse_secret("0123456789abcdef0123456789abcdef").unwrap();
        assert_eq!(plain[0], 0x01);
        assert_eq!(plain[15], 0xef);
        let dd = parse_secret("dd0123456789abcdef0123456789abcdef").unwrap();
        assert_eq!(dd, plain);
    }

    #[test]
    fn reject_fake_tls_secret() {
        let err = parse_secret("ee0123456789abcdef0123456789abcdef").unwrap_err();
        assert!(err.to_string().contains("Fake-TLS"));
    }

    #[test]
    fn client_handshake_roundtrip() {
        let secret = parse_secret("0123456789abcdef0123456789abcdef").unwrap();
        let (wire, _client_enc, _client_dec) = craft_client_init(&secret, ProtoTag::Secure, 2);
        let hs = accept_client_handshake(&wire, &secret).expect("auth");
        assert_eq!(hs.proto, ProtoTag::Secure);
        assert_eq!(hs.dc_idx, 2);
    }

    #[test]
    fn wrong_secret_rejected() {
        let secret = parse_secret("0123456789abcdef0123456789abcdef").unwrap();
        let other = parse_secret("ffffffffffffffffffffffffffffffff").unwrap();
        let (wire, _, _) = craft_client_init(&secret, ProtoTag::Secure, -4);
        assert!(accept_client_handshake(&wire, &other).is_none());
    }

    #[test]
    fn dc_map_prefers_static_and_family() {
        let map = DcMap::default();
        let v4 = map.resolve(2, false);
        assert!(!v4.is_empty());
        assert!(v4[0].ip().is_ipv4());
        let v6 = map.resolve(2, true);
        assert!(!v6.is_empty());
        assert!(v6[0].ip().is_ipv6() || v6.iter().any(|a| a.ip().is_ipv6()));
        let media = map.resolve(-2, false);
        assert!(!media.is_empty());
    }

    #[test]
    fn dc_map_from_json_sample() {
        let json = r#"{
            "date": 1,
            "options": [
                {"flags": 16, "id": 2, "ip": "149.154.167.51", "port": 443},
                {"flags": 1, "id": 2, "ip": "2001:67c:4e8:f002::a", "port": 443}
            ]
        }"#;
        let map = DcMap::from_json(json).unwrap();
        assert_eq!(map.endpoints.len(), 2);
        let addrs = map.resolve(2, false);
        assert_eq!(addrs[0].ip().to_string(), "149.154.167.51");
    }

    #[test]
    fn config_from_profile() {
        let p = crate::profile::parse_str(
            "[MTProto]\ninterface = 127.0.0.1\nport = 5753\nsecret = 0123456789abcdef0123456789abcdef\nipv6 = true\n",
            &crate::profile::ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let cfg = MtprotoConfig::from_profile(&p).unwrap().unwrap();
        assert_eq!(cfg.port, 5753);
        assert!(cfg.ipv6);
        assert_eq!(cfg.listen_addr().unwrap().port(), 5753);
    }

    /// Build a client init payload (Telegram client → MTProxy).
    fn craft_client_init(
        secret: &[u8; 16],
        proto: ProtoTag,
        dc_idx: i16,
    ) -> ([u8; HANDSHAKE_LEN], AesCtr, AesCtr) {
        let mut init = [0u8; HANDSHAKE_LEN];
        loop {
            rand::thread_rng().fill_bytes(&mut init);
            if is_valid_nonce(&init) {
                break;
            }
        }
        init[PROTO_TAG_POS..PROTO_TAG_POS + 4].copy_from_slice(&proto.bytes());
        init[DC_IDX_POS..DC_IDX_POS + 2].copy_from_slice(&dc_idx.to_le_bytes());

        let enc_prekey = &init[SKIP_LEN..SKIP_LEN + PREKEY_LEN];
        let enc_iv: [u8; 16] = init[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN]
            .try_into()
            .unwrap();
        let mut rev = init[SKIP_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN].to_vec();
        rev.reverse();
        let dec_prekey = &rev[..PREKEY_LEN];
        let dec_iv: [u8; 16] = rev[PREKEY_LEN..].try_into().unwrap();

        let enc_key = sha256_key(enc_prekey, secret);
        let dec_key = sha256_key(dec_prekey, secret);
        let mut encrypt = AesCtr::new(&enc_key, &enc_iv);
        let decrypt = AesCtr::new(&dec_key, &dec_iv);

        let encrypted = encrypt.apply_copy(&init);
        let mut wire = init;
        wire[PROTO_TAG_POS..].copy_from_slice(&encrypted[PROTO_TAG_POS..]);
        (wire, encrypt, decrypt)
    }
}
