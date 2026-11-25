//! HTTP/2 CONNECT (`h2-connect`) and Trust Tunnel (`trust-tunnel`) outbounds.
//!
//! Both open TLS + ALPN `h2`, then issue `:method: CONNECT` with `:authority`
//! set to `target:port`. Trust Tunnel adds Basic auth + user-agent headers.
//!
//! Sessions are pooled per (server, port, sni, auth) up to `max_streams`
//! concurrent tunnels per underlying HTTP/2 connection.

use crate::runtime::outbound::connect_udp::{
    CapsuleDecoder, DATAGRAM_CAPSULE_TYPE, DEFAULT_CONTEXT_ID, decode_datagram_value,
    default_connect_udp_path, encode_datagram_capsule,
};
use crate::runtime::outbound::proxy_headers::{self, ProxyHeader};
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http::{Method, Request, Version};
use spike_transport::AnyStream;
use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;
use tracing::debug;

const DEFAULT_MAX_STREAMS: usize = 3;
const MAX_POOL_KEYS: usize = 128;
const MAX_SESSIONS_PER_KEY: usize = 16;

#[derive(Debug, Clone)]
pub struct H2ConnectConfig {
    pub server: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub server_cert_fingerprint_sha256: Option<[u8; 32]>,
    pub alpn: Vec<String>,
    pub client_identity: Option<Arc<crate::runtime::transport::tls::TlsClientIdentity>>,
    pub server_cert_verify_name: Option<String>,
    /// Custom headers: `Key:Value|Key2:Value2` or `;` separated.
    pub headers: Option<String>,
    pub max_streams: usize,
    /// When true, apply Trust Tunnel style auth headers.
    pub trust_tunnel: bool,
}

pub struct H2ConnectUdp {
    send: H2ConnectUdpSend,
    recv: H2ConnectUdpRecv,
}

pub struct H2ConnectUdpSend {
    send: Option<h2::SendStream<Bytes>>,
    _reservation: Arc<H2StreamReservation>,
}

pub struct H2ConnectUdpRecv {
    recv: h2::RecvStream,
    decoder: CapsuleDecoder,
    _reservation: Arc<H2StreamReservation>,
}

impl H2ConnectUdp {
    pub fn split(self) -> (H2ConnectUdpSend, H2ConnectUdpRecv) {
        (self.send, self.recv)
    }
}

impl H2ConnectUdpSend {
    pub async fn send_datagram(&mut self, payload: &[u8]) -> Result<()> {
        let Some(send) = self.send.as_mut() else {
            bail!("h2 CONNECT-UDP request body is closed");
        };
        let mut capsule = encode_datagram_capsule(payload)?;
        while !capsule.is_empty() {
            send.reserve_capacity(capsule.len());
            let capacity = poll_fn(|cx| send.poll_capacity(cx))
                .await
                .context("h2 CONNECT-UDP request body closed")?
                .context("h2 CONNECT-UDP flow control")?;
            let chunk = capsule.split_to(capacity.min(capsule.len()));
            send.send_data(chunk, false)
                .context("write h2 CONNECT-UDP capsule")?;
        }
        Ok(())
    }
}

impl Drop for H2ConnectUdpSend {
    fn drop(&mut self) {
        if let Some(mut send) = self.send.take() {
            let _ = send.send_data(Bytes::new(), true);
        }
    }
}

impl H2ConnectUdpRecv {
    pub async fn recv_datagram(&mut self) -> Result<Vec<u8>> {
        loop {
            while let Some(capsule) = self.decoder.next()? {
                if capsule.capsule_type != DATAGRAM_CAPSULE_TYPE {
                    continue;
                }
                let (context_id, payload) = decode_datagram_value(&capsule.value)?;
                if context_id != DEFAULT_CONTEXT_ID {
                    continue;
                }
                return Ok(payload.to_vec());
            }

            let data = self
                .recv
                .data()
                .await
                .context("h2 CONNECT-UDP response body closed")?
                .context("read h2 CONNECT-UDP response body")?;
            self.recv
                .flow_control()
                .release_capacity(data.len())
                .context("release h2 CONNECT-UDP receive capacity")?;
            self.decoder.push(&data)?;
        }
    }
}

/// Dial via HTTP/2 CONNECT.
pub async fn dial_h2_connect(
    cfg: &H2ConnectConfig,
    target_host: &str,
    target_port: u16,
    reuse_scope: &str,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let (session, reservation) = get_or_create_session(cfg, opts, reuse_scope).await?;
    match session
        .open_tunnel(target_host, target_port, reservation)
        .await
    {
        Ok(tunnel) => Ok(tunnel),
        Err(error) if !session.alive() => {
            let (replacement, reservation) = get_or_create_session(cfg, opts, reuse_scope).await?;
            replacement
                .open_tunnel(target_host, target_port, reservation)
                .await
                .with_context(|| format!("h2 session replacement after: {error:#}"))
        }
        Err(error) => Err(error),
    }
}

/// Dial via HTTP/2 CONNECT over a stream that already reaches the h2 proxy.
///
/// Chained sessions are intentionally not placed in the global pool: the pool
/// key does not encode the resolved underlying policy path, so sharing one
/// could send traffic through a stale or different selection-group member.
pub async fn dial_h2_connect_over(
    cfg: &H2ConnectConfig,
    stream: AnyStream,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    let session = H2Session::connect_over(cfg, stream).await?;
    let reservation = session
        .try_reserve(cfg.max_streams.max(1))
        .context("reserve h2 stream capacity")?;
    session
        .open_tunnel(target_host, target_port, reservation)
        .await
}

/// Open an RFC 9298 CONNECT-UDP tunnel over a pooled HTTP/2 session.
#[cfg(feature = "interop-h2-connect")]
pub async fn dial_h2_connect_udp(
    cfg: &H2ConnectConfig,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<H2ConnectUdp> {
    dial_h2_connect_udp_scoped(cfg, target_host, target_port, "direct", opts).await
}

pub(crate) async fn dial_h2_connect_udp_scoped(
    cfg: &H2ConnectConfig,
    target_host: &str,
    target_port: u16,
    reuse_scope: &str,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<H2ConnectUdp> {
    let (session, reservation) = get_or_create_session(cfg, opts, reuse_scope).await?;
    match session
        .open_udp_tunnel(target_host, target_port, reservation)
        .await
    {
        Ok(tunnel) => Ok(tunnel),
        Err(error) if !session.alive() => {
            let (replacement, reservation) = get_or_create_session(cfg, opts, reuse_scope).await?;
            replacement
                .open_udp_tunnel(target_host, target_port, reservation)
                .await
                .with_context(|| format!("h2 session replacement after: {error:#}"))
        }
        Err(error) => Err(error),
    }
}

/// Open CONNECT-UDP over a stream which already reaches the HTTP/2 proxy.
pub async fn dial_h2_connect_udp_over(
    cfg: &H2ConnectConfig,
    stream: AnyStream,
    target_host: &str,
    target_port: u16,
) -> Result<H2ConnectUdp> {
    let session = H2Session::connect_over(cfg, stream).await?;
    let reservation = session
        .try_reserve(cfg.max_streams.max(1))
        .context("reserve h2 CONNECT-UDP stream capacity")?;
    session
        .open_udp_tunnel(target_host, target_port, reservation)
        .await
}

// --- session pool ---

#[derive(Hash, Eq, PartialEq, Clone, Debug)]
struct PoolKey {
    reuse_scope: String,
    server: String,
    port: u16,
    sni: String,
    user: String,
    password: String,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: Vec<String>,
    client_identity: Option<[u8; 32]>,
    server_cert_verify_name: Option<String>,
    physical_dial: crate::runtime::outbound::PhysicalDialIdentity,
    headers: String,
    trust: bool,
    max_streams: usize,
}

struct PoolEntry {
    session: Arc<H2Session>,
    last_used: Instant,
}

static POOL: std::sync::OnceLock<Mutex<std::collections::HashMap<PoolKey, VecDeque<PoolEntry>>>> =
    std::sync::OnceLock::new();
static CREATION_GATES: std::sync::OnceLock<
    Mutex<std::collections::HashMap<PoolKey, Weak<AsyncMutex<()>>>>,
> = std::sync::OnceLock::new();

fn pool() -> &'static Mutex<std::collections::HashMap<PoolKey, VecDeque<PoolEntry>>> {
    POOL.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

fn creation_gate(key: &PoolKey) -> Arc<AsyncMutex<()>> {
    let gates = CREATION_GATES.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
    let mut gates = gates.lock().unwrap();
    gates.retain(|_, gate| gate.strong_count() > 0);
    if let Some(gate) = gates.get(key).and_then(Weak::upgrade) {
        return gate;
    }
    let gate = Arc::new(AsyncMutex::new(()));
    gates.insert(key.clone(), Arc::downgrade(&gate));
    gate
}

fn pooled_session_with_capacity(
    key: &PoolKey,
    max_streams: usize,
) -> Option<(Arc<H2Session>, H2StreamReservation)> {
    let mut map = pool().lock().unwrap();
    let queue = map.get_mut(key)?;
    let entries = queue.len();
    for _ in 0..entries {
        let mut entry = queue.pop_front()?;
        if !entry.session.alive() {
            continue;
        }
        let reservation = entry.session.try_reserve(max_streams);
        let session = Arc::clone(&entry.session);
        if reservation.is_some() {
            entry.last_used = Instant::now();
        }
        queue.push_back(entry);
        if let Some(reservation) = reservation {
            let session = Arc::clone(&session);
            super::pool_metrics::telemetry("h2-connect").record_reuse();
            sync_pool_metrics(&map);
            return Some((session, reservation));
        }
    }
    sync_pool_metrics(&map);
    None
}

fn sync_pool_metrics(map: &std::collections::HashMap<PoolKey, VecDeque<PoolEntry>>) {
    let sessions = map.values().map(VecDeque::len).sum();
    super::pool_metrics::telemetry("h2-connect").set_current(map.len(), sessions, 0);
}

fn pool_key(
    cfg: &H2ConnectConfig,
    opts: crate::runtime::outbound::DialOptions,
    reuse_scope: &str,
) -> PoolKey {
    PoolKey {
        reuse_scope: reuse_scope.to_string(),
        server: cfg.server.clone(),
        port: cfg.port,
        sni: cfg.sni.clone().unwrap_or_else(|| cfg.server.clone()),
        user: cfg.username.clone().unwrap_or_default(),
        password: cfg.password.clone().unwrap_or_default(),
        skip_cert_verify: cfg.skip_cert_verify,
        server_cert_fingerprint_sha256: cfg.server_cert_fingerprint_sha256,
        alpn: cfg.alpn.clone(),
        client_identity: cfg
            .client_identity
            .as_deref()
            .map(crate::runtime::transport::tls::TlsClientIdentity::cache_key),
        server_cert_verify_name: cfg.server_cert_verify_name.clone(),
        physical_dial: opts.physical_identity(),
        headers: cfg.headers.clone().unwrap_or_default(),
        trust: cfg.trust_tunnel,
        max_streams: cfg.max_streams.max(1),
    }
}

async fn get_or_create_session(
    cfg: &H2ConnectConfig,
    opts: crate::runtime::outbound::DialOptions,
    reuse_scope: &str,
) -> Result<(Arc<H2Session>, H2StreamReservation)> {
    let max_streams = cfg.max_streams.max(1);
    let key = pool_key(cfg, opts, reuse_scope);

    if let Some(session) = pooled_session_with_capacity(&key, max_streams) {
        return Ok(session);
    }

    let gate = creation_gate(&key);
    let _guard = gate.lock().await;
    if let Some(session) = pooled_session_with_capacity(&key, max_streams) {
        return Ok(session);
    }
    let telemetry = super::pool_metrics::telemetry("h2-connect");
    telemetry.record_miss();
    let session = H2Session::connect(cfg, opts)
        .await
        .inspect_err(|_| telemetry.record_failure(super::pool_metrics::PoolFailure::Connect))?;
    let session = Arc::new(session);
    let reservation = session
        .try_reserve(max_streams)
        .context("reserve new h2 session capacity")
        .inspect_err(|_| telemetry.record_failure(super::pool_metrics::PoolFailure::Capacity))?;
    {
        let mut map = pool().lock().unwrap();
        if !map.contains_key(&key)
            && map.len() >= MAX_POOL_KEYS
            && let Some(evicted) = map
                .iter()
                .min_by_key(|(_, queue)| {
                    let has_active = queue
                        .iter()
                        .any(|entry| Arc::strong_count(&entry.session) > 1);
                    let last_used = queue.iter().map(|entry| entry.last_used).max();
                    (has_active, last_used)
                })
                .map(|(candidate, _)| candidate.clone())
        {
            map.remove(&evicted);
            telemetry.record_eviction();
        }
        let queue = map.entry(key).or_default();
        while queue.len() >= MAX_SESSIONS_PER_KEY {
            queue.pop_front();
            telemetry.record_eviction();
        }
        queue.push_back(PoolEntry {
            session: session.clone(),
            last_used: Instant::now(),
        });
        sync_pool_metrics(&map);
    }
    telemetry.record_created();
    Ok((session, reservation))
}

pub(crate) fn clear_session_scopes(prefix: &str) {
    let mut map = pool().lock().unwrap();
    map.retain(|key, _| !key.reuse_scope.starts_with(prefix));
    sync_pool_metrics(&map);
}

struct H2Session {
    sender: AsyncMutex<h2::client::SendRequest<bytes::Bytes>>,
    _driver: tokio::task::JoinHandle<()>,
    active: Arc<std::sync::atomic::AtomicUsize>,
    dead: Arc<std::sync::atomic::AtomicBool>,
    proxy_authority: String,
    cfg_headers: Vec<ProxyHeader>,
    username: Option<String>,
    password: Option<String>,
    trust_tunnel: bool,
}

impl H2Session {
    async fn connect(
        cfg: &H2ConnectConfig,
        opts: crate::runtime::outbound::DialOptions,
    ) -> Result<Self> {
        let tcp = crate::runtime::outbound::tcp_connect(&cfg.server, cfg.port, opts)
            .await
            .with_context(|| format!("h2-connect connect {}:{}", cfg.server, cfg.port))?;
        Self::connect_over(cfg, AnyStream::new(tcp)).await
    }

    async fn connect_over(cfg: &H2ConnectConfig, stream: AnyStream) -> Result<Self> {
        let alpn = if cfg.alpn.is_empty() {
            vec!["h2".to_string()]
        } else {
            cfg.alpn.clone()
        };
        let tls = crate::runtime::transport::tls::wrap_tls_stream_proxy_configured_with_identity(
            stream,
            &cfg.server,
            crate::runtime::transport::tls::TlsSettings {
                sni: cfg.sni.as_deref(),
                skip_cert_verify: cfg.skip_cert_verify,
                fingerprint: cfg.server_cert_fingerprint_sha256,
                alpn: &alpn,
                verify_name: cfg.server_cert_verify_name.as_deref(),
                client_identity: cfg.client_identity.as_deref(),
            },
        )
        .await
        .context("h2-connect TLS")?;

        Self::from_h2_io(cfg, tls).await
    }

    async fn from_h2_io<T>(cfg: &H2ConnectConfig, io: T) -> Result<Self>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (sender, conn) = h2::client::handshake(io).await.context("h2 handshake")?;
        let dead = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let driver_dead = Arc::clone(&dead);
        let driver = crate::runtime::dns::spawn_connector_task(async move {
            let result = conn.await;
            driver_dead.store(true, std::sync::atomic::Ordering::Release);
            if let Err(e) = result {
                debug!(error = %e, "h2 connection closed");
            }
        });

        Ok(Self {
            sender: AsyncMutex::new(sender),
            _driver: driver,
            active: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            dead,
            proxy_authority: endpoint_authority(&cfg.server, cfg.port),
            cfg_headers: proxy_headers::parse_and_expand(cfg.headers.as_deref())?,
            username: cfg.username.clone(),
            password: cfg.password.clone(),
            trust_tunnel: cfg.trust_tunnel,
        })
    }

    fn alive(&self) -> bool {
        !self.dead.load(std::sync::atomic::Ordering::Acquire)
    }

    fn mark_dead(&self) {
        self.dead.store(true, std::sync::atomic::Ordering::Release);
    }

    fn try_reserve(&self, max_streams: usize) -> Option<H2StreamReservation> {
        let mut active = self.active.load(std::sync::atomic::Ordering::Acquire);
        loop {
            if active >= max_streams {
                return None;
            }
            match self.active.compare_exchange_weak(
                active,
                active + 1,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(H2StreamReservation {
                        active: Arc::clone(&self.active),
                    });
                }
                Err(current) => active = current,
            }
        }
    }

    async fn open_tunnel(
        &self,
        host: &str,
        port: u16,
        reservation: H2StreamReservation,
    ) -> Result<AnyStream> {
        let authority = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let mut builder = Request::builder().method(Method::CONNECT).uri(&authority);
        // HTTP/2 CONNECT uses :authority; http crate maps host from URI
        if (self.trust_tunnel || self.username.is_some())
            && let (Some(u), p) = (
                self.username.as_deref(),
                self.password.as_deref().unwrap_or(""),
            )
        {
            let token = base64_basic(&format!("{u}:{p}"));
            builder = builder.header("proxy-authorization", format!("Basic {token}"));
        }
        if self.trust_tunnel {
            builder = builder.header("user-agent", "spike trust-tunnel");
        }
        let mut req = builder.body(()).context("build CONNECT request")?;
        for header in &self.cfg_headers {
            let name = http::header::HeaderName::from_bytes(header.name.as_bytes())
                .context("invalid configured h2 header name")?;
            let value = http::header::HeaderValue::from_str(&header.value)
                .context("invalid configured h2 header value")?;
            req.headers_mut().insert(name, value);
        }

        let sender = self.sender.lock().await;
        // Wait until ready
        let mut ready = sender.clone();
        drop(sender);
        let (response, send) = match ready.send_request(req, false) {
            Ok(request) => request,
            Err(error) => {
                self.mark_dead();
                return Err(error).context("h2 send CONNECT");
            }
        };
        // store updated sender
        {
            let mut g = self.sender.lock().await;
            *g = ready;
        }

        let resp = match response.await {
            Ok(response) => response,
            Err(error) => {
                self.mark_dead();
                return Err(error).context("h2 CONNECT response");
            }
        };
        if !resp.status().is_success() {
            bail!("h2 CONNECT failed: {}", resp.status());
        }

        let recv = resp.into_body();
        Ok(AnyStream::new(H2Tunnel {
            send: Some(send),
            recv,
            read_buf: bytes::Bytes::new(),
            read_pos: 0,
            _reservation: reservation,
        }))
    }

    async fn open_udp_tunnel(
        &self,
        host: &str,
        port: u16,
        reservation: H2StreamReservation,
    ) -> Result<H2ConnectUdp> {
        let sender = self.sender.lock().await.clone();
        let mut sender = sender
            .ready()
            .await
            .context("wait for h2 CONNECT-UDP stream capacity")?;
        wait_for_extended_connect(&sender, self.dead.as_ref()).await?;

        let path = default_connect_udp_path(host, port);
        let uri = format!("https://{}{path}", self.proxy_authority);
        let mut request = Request::builder()
            .method(Method::CONNECT)
            .version(Version::HTTP_2)
            .uri(uri)
            .header("capsule-protocol", "?1")
            .body(())
            .context("build h2 CONNECT-UDP request")?;
        request
            .extensions_mut()
            .insert(h2::ext::Protocol::from_static("connect-udp"));
        self.apply_request_headers(&mut request)?;

        let (response, send) = match sender.send_request(request, false) {
            Ok(request) => request,
            Err(error) => {
                self.mark_dead();
                return Err(error).context("h2 send CONNECT-UDP");
            }
        };
        *self.sender.lock().await = sender;
        let response = match response.await {
            Ok(response) => response,
            Err(error) => {
                self.mark_dead();
                return Err(error).context("h2 CONNECT-UDP response");
            }
        };
        if !response.status().is_success() {
            bail!("h2 CONNECT-UDP failed: {}", response.status());
        }
        if response
            .headers()
            .get("capsule-protocol")
            .and_then(|value| value.to_str().ok())
            .is_none_or(|value| value.trim() != "?1")
        {
            bail!("h2 CONNECT-UDP response did not enable the Capsule Protocol");
        }
        let reservation = Arc::new(reservation);
        Ok(H2ConnectUdp {
            send: H2ConnectUdpSend {
                send: Some(send),
                _reservation: Arc::clone(&reservation),
            },
            recv: H2ConnectUdpRecv {
                recv: response.into_body(),
                decoder: CapsuleDecoder::default(),
                _reservation: reservation,
            },
        })
    }

    fn apply_request_headers(&self, request: &mut Request<()>) -> Result<()> {
        if (self.trust_tunnel || self.username.is_some())
            && let (Some(username), password) = (
                self.username.as_deref(),
                self.password.as_deref().unwrap_or(""),
            )
        {
            let token = base64_basic(&format!("{username}:{password}"));
            request.headers_mut().insert(
                http::header::PROXY_AUTHORIZATION,
                http::header::HeaderValue::from_str(&format!("Basic {token}"))?,
            );
        }
        if self.trust_tunnel {
            request.headers_mut().insert(
                http::header::USER_AGENT,
                http::header::HeaderValue::from_static("spike trust-tunnel"),
            );
        }
        for header in &self.cfg_headers {
            let name = http::header::HeaderName::from_bytes(header.name.as_bytes())
                .context("invalid configured h2 header name")?;
            let value = http::header::HeaderValue::from_str(&header.value)
                .context("invalid configured h2 header value")?;
            request.headers_mut().insert(name, value);
        }
        Ok(())
    }
}

async fn wait_for_extended_connect(
    sender: &h2::client::SendRequest<Bytes>,
    dead: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    let advertised = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            if sender.is_extended_connect_protocol_enabled() {
                return true;
            }
            if dead.load(std::sync::atomic::Ordering::Acquire) {
                return false;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap_or(false);
    if !advertised {
        bail!("h2 proxy did not advertise extended CONNECT support");
    }
    Ok(())
}

fn endpoint_authority(host: &str, port: u16) -> String {
    if host.starts_with('[') && host.ends_with(']') {
        format!("{host}:{port}")
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn base64_basic(s: &str) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = s.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8) | (bytes[i + 2] as u32);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(T[((n >> 6) & 63) as usize] as char);
        out.push(T[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = bytes.len() - i;
    if rem == 1 {
        let n = (bytes[i] as u32) << 16;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(T[((n >> 6) & 63) as usize] as char);
        out.push('=');
    }
    out
}

struct H2StreamReservation {
    active: Arc<std::sync::atomic::AtomicUsize>,
}

impl Drop for H2StreamReservation {
    fn drop(&mut self) {
        self.active
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

struct H2Tunnel {
    send: Option<h2::SendStream<bytes::Bytes>>,
    recv: h2::RecvStream,
    read_buf: bytes::Bytes,
    read_pos: usize,
    _reservation: H2StreamReservation,
}

impl Drop for H2Tunnel {
    fn drop(&mut self) {
        if let Some(mut s) = self.send.take() {
            let _ = s.send_data(bytes::Bytes::new(), true);
        }
    }
}

impl AsyncRead for H2Tunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.read_pos < self.read_buf.len() {
                let n = std::cmp::min(buf.remaining(), self.read_buf.len() - self.read_pos);
                buf.put_slice(&self.read_buf[self.read_pos..self.read_pos + n]);
                self.read_pos += n;
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut self.recv).poll_data(cx) {
                Poll::Ready(Some(Ok(data))) => {
                    let _ = self.recv.flow_control().release_capacity(data.len());
                    self.read_buf = data;
                    self.read_pos = 0;
                    if self.read_buf.is_empty() {
                        continue;
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(e)));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for H2Tunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(send) = self.send.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "h2 stream closed",
            )));
        };
        // Wait for capacity
        match send.poll_capacity(cx) {
            Poll::Ready(Some(Ok(n))) if n > 0 => {
                let n = n.min(buf.len());
                match send.send_data(bytes::Bytes::copy_from_slice(&buf[..n]), false) {
                    Ok(()) => Poll::Ready(Ok(n)),
                    Err(e) => Poll::Ready(Err(io::Error::other(e))),
                }
            }
            Poll::Ready(Some(Ok(_))) => {
                // zero capacity — reserve
                send.reserve_capacity(buf.len().min(16384));
                Poll::Pending
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(io::Error::other(e))),
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "h2 no capacity",
            ))),
            Poll::Pending => {
                send.reserve_capacity(buf.len().min(16384));
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if let Some(mut s) = self.send.take() {
            let _ = s.send_data(bytes::Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

/// Parse max-streams=N (default 3).
pub fn parse_max_streams(s: Option<&str>) -> usize {
    s.and_then(|x| x.parse().ok())
        .unwrap_or(DEFAULT_MAX_STREAMS)
        .max(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;
    use http::{Response, StatusCode};

    #[test]
    fn uri_components_encode_ipv6_and_path_delimiters() {
        assert_eq!(endpoint_authority("2001:db8::1", 443), "[2001:db8::1]:443");
        assert_eq!(
            endpoint_authority("[2001:db8::1]", 443),
            "[2001:db8::1]:443"
        );
    }

    #[test]
    fn pool_identity_includes_scope_verify_name_and_physical_dial() {
        let mut config = H2ConnectConfig {
            server: "proxy.example.test".into(),
            port: 443,
            username: None,
            password: None,
            sni: None,
            skip_cert_verify: false,
            server_cert_fingerprint_sha256: None,
            alpn: vec!["h2".into()],
            client_identity: None,
            server_cert_verify_name: Some("verify-a.example.test".into()),
            headers: None,
            max_streams: 3,
            trust_tunnel: false,
        };
        let options = crate::runtime::outbound::DialOptions::default();
        let base = pool_key(&config, options, "engine-a:generation-1");
        assert_ne!(base, pool_key(&config, options, "engine-a:generation-2"));

        config.server_cert_verify_name = Some("verify-b.example.test".into());
        assert_ne!(base, pool_key(&config, options, "engine-a:generation-1"));

        let mut different_dial = options;
        different_dial.tos = Some(32);
        config.server_cert_verify_name = Some("verify-a.example.test".into());
        assert_ne!(
            base,
            pool_key(&config, different_dial, "engine-a:generation-1")
        );
    }

    #[tokio::test]
    async fn extended_connect_uses_masque_path_and_capsule_protocol() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (stop_server, wait_for_client) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut builder = h2::server::Builder::new();
            builder.enable_connect_protocol();
            let mut connection = builder.handshake(server_io).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let handler = tokio::spawn(async move {
                assert_eq!(request.method(), Method::CONNECT);
                assert_eq!(
                    request
                        .extensions()
                        .get::<h2::ext::Protocol>()
                        .unwrap()
                        .as_str(),
                    "connect-udp"
                );
                assert_eq!(request.uri().scheme_str(), Some("https"));
                assert_eq!(
                    request.uri().authority().unwrap().as_str(),
                    "proxy.example.test:443"
                );
                assert_eq!(
                    request.uri().path(),
                    "/.well-known/masque/udp/target.example.test/53/"
                );
                assert_eq!(request.headers()["capsule-protocol"], "?1");
                assert_eq!(
                    request.headers()["proxy-authorization"],
                    "Basic bW9jay11c2VyOm1vY2stcGFzcw=="
                );
                assert_eq!(request.headers()["x-spike-test"], "enabled");

                let mut response = Response::builder()
                    .status(StatusCode::OK)
                    .header("capsule-protocol", "?1")
                    .body(())
                    .unwrap();
                response.version_mut().clone_from(&Version::HTTP_2);
                let mut send = respond.send_response(response, false).unwrap();
                let mut body = request.into_body();
                let mut request_body = BytesMut::new();
                while request_body.len() < 12 {
                    let data = body.data().await.unwrap().unwrap();
                    body.flow_control().release_capacity(data.len()).unwrap();
                    request_body.extend_from_slice(&data);
                }
                send.send_data(request_body.split_to(1).freeze(), false)
                    .unwrap();
                send.send_data(request_body.freeze(), true).unwrap();
            });

            tokio::select! {
                _ = wait_for_client => {}
                request = connection.accept() => {
                    panic!("unexpected second h2 request: {request:?}");
                }
            }
            handler.await.unwrap();
        });

        let config = H2ConnectConfig {
            server: "proxy.example.test".into(),
            port: 443,
            username: Some("mock-user".into()),
            password: Some("mock-pass".into()),
            sni: None,
            skip_cert_verify: false,
            server_cert_fingerprint_sha256: None,
            alpn: vec!["h2".into()],
            client_identity: None,
            server_cert_verify_name: None,
            headers: Some("X-Spike-Test:enabled".into()),
            max_streams: 3,
            trust_tunnel: false,
        };
        let session = H2Session::from_h2_io(&config, client_io).await.unwrap();
        let reservation = session.try_reserve(3).unwrap();
        let tunnel = session
            .open_udp_tunnel("target.example.test", 53, reservation)
            .await
            .unwrap();
        let (mut writer, mut reader) = tunnel.split();
        writer.send_datagram(b"dns-query").await.unwrap();
        drop(writer);
        assert_eq!(reader.recv_datagram().await.unwrap(), b"dns-query");
        stop_server.send(()).unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn goaway_marks_session_unavailable_for_reuse() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.unwrap();
            connection.graceful_shutdown();
            let _ = connection.accept().await;
        });
        let config = H2ConnectConfig {
            server: "proxy.example.test".into(),
            port: 443,
            username: None,
            password: None,
            sni: None,
            skip_cert_verify: false,
            server_cert_fingerprint_sha256: None,
            alpn: vec!["h2".into()],
            client_identity: None,
            server_cert_verify_name: None,
            headers: None,
            max_streams: 3,
            trust_tunnel: false,
        };
        let session = H2Session::from_h2_io(&config, client_io).await.unwrap();
        let reservation = session.try_reserve(3).unwrap();
        let error = match session
            .open_tunnel("target.example.test", 443, reservation)
            .await
        {
            Ok(_) => panic!("h2 stream unexpectedly opened after GOAWAY"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("h2") || error.to_string().contains("connection"),
            "{error:#}"
        );
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while session.alive() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("h2 client driver did not observe GOAWAY");
        server.await.unwrap();
    }
}
