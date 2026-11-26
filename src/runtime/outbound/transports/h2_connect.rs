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
const WRITE_CHUNK: usize = 32 * 1024;
const H2_INITIAL_STREAM_WINDOW_SIZE: u32 = 2 * 1024 * 1024;
const H2_INITIAL_CONNECTION_WINDOW_SIZE: u32 = 8 * 1024 * 1024;
const H2_MAX_FRAME_SIZE: u32 = 32 * 1024;
const H2_PING_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
const H2_PING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const DEFAULT_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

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
        .open_tunnel(target_host, target_port, reservation, opts.timeout)
        .await
    {
        Ok(tunnel) => Ok(tunnel),
        Err(error) if !session.alive() => {
            let (replacement, reservation) = get_or_create_session(cfg, opts, reuse_scope).await?;
            replacement
                .open_tunnel(target_host, target_port, reservation, opts.timeout)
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
    let session = H2Session::connect_over(cfg, stream, DEFAULT_HANDSHAKE_TIMEOUT).await?;
    let reservation = session
        .try_reserve(cfg.max_streams.max(1))
        .context("reserve h2 stream capacity")?;
    session
        .open_tunnel(
            target_host,
            target_port,
            reservation,
            DEFAULT_HANDSHAKE_TIMEOUT,
        )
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
        .open_udp_tunnel(target_host, target_port, reservation, opts.timeout)
        .await
    {
        Ok(tunnel) => Ok(tunnel),
        Err(error) if !session.alive() => {
            let (replacement, reservation) = get_or_create_session(cfg, opts, reuse_scope).await?;
            replacement
                .open_udp_tunnel(target_host, target_port, reservation, opts.timeout)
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
    let session = H2Session::connect_over(cfg, stream, DEFAULT_HANDSHAKE_TIMEOUT).await?;
    let reservation = session
        .try_reserve(cfg.max_streams.max(1))
        .context("reserve h2 CONNECT-UDP stream capacity")?;
    session
        .open_udp_tunnel(
            target_host,
            target_port,
            reservation,
            DEFAULT_HANDSHAKE_TIMEOUT,
        )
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
static POOLED_SESSIONS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static ACTIVE_STREAMS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn pool() -> &'static Mutex<std::collections::HashMap<PoolKey, VecDeque<PoolEntry>>> {
    POOL.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

fn publish_pool_metrics(keys: usize) {
    let sessions = POOLED_SESSIONS.load(std::sync::atomic::Ordering::Relaxed);
    let active = ACTIVE_STREAMS.load(std::sync::atomic::Ordering::Relaxed);
    super::pool_metrics::telemetry("h2-connect").set_current(keys, sessions, active);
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
    let mut removed = 0usize;
    let mut found = None;
    {
        let mut map = pool().lock().unwrap();
        let mut remove_empty_key = false;
        if let Some(queue) = map.get_mut(key) {
            let entries = queue.len();
            for _ in 0..entries {
                let Some(mut entry) = queue.pop_front() else {
                    break;
                };
                if !entry.session.alive() {
                    removed += 1;
                    continue;
                }
                let reservation = entry.session.try_reserve(max_streams);
                let session = Arc::clone(&entry.session);
                if reservation.is_some() {
                    entry.last_used = Instant::now();
                }
                queue.push_back(entry);
                if let Some(reservation) = reservation {
                    found = Some((session, reservation));
                    break;
                }
            }
            remove_empty_key = queue.is_empty();
        }
        if remove_empty_key {
            map.remove(key);
        }
        if removed > 0 || remove_empty_key {
            if removed > 0 {
                POOLED_SESSIONS.fetch_sub(removed, std::sync::atomic::Ordering::Relaxed);
            }
            publish_pool_metrics(map.len());
        }
    }
    if found.is_some() {
        super::pool_metrics::telemetry("h2-connect").record_reuse();
    }
    found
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
        let mut removed = 0usize;
        if !map.contains_key(&key)
            && map.len() >= MAX_POOL_KEYS
            && let Some(evicted) = eviction_candidate(&map)
            && let Some(evicted_queue) = map.remove(&evicted)
        {
            removed += evicted_queue.len();
            telemetry.record_eviction();
        }
        let queue = map.entry(key).or_default();
        while queue.len() >= MAX_SESSIONS_PER_KEY {
            queue.pop_front();
            removed += 1;
            telemetry.record_eviction();
        }
        queue.push_back(PoolEntry {
            session: session.clone(),
            last_used: Instant::now(),
        });
        if removed == 0 {
            POOLED_SESSIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        } else if removed > 1 {
            POOLED_SESSIONS.fetch_sub(removed - 1, std::sync::atomic::Ordering::Relaxed);
        }
        publish_pool_metrics(map.len());
    }
    telemetry.record_created();
    Ok((session, reservation))
}

fn eviction_candidate(
    map: &std::collections::HashMap<PoolKey, VecDeque<PoolEntry>>,
) -> Option<PoolKey> {
    map.iter()
        .min_by_key(|(_, queue)| {
            let has_active = queue.iter().any(|entry| {
                entry
                    .session
                    .active
                    .load(std::sync::atomic::Ordering::Acquire)
                    > 0
            });
            let last_used = queue.iter().map(|entry| entry.last_used).max();
            (has_active, last_used)
        })
        .map(|(candidate, _)| candidate.clone())
}

pub(crate) fn clear_session_scopes(prefix: &str) {
    let mut map = pool().lock().unwrap();
    let mut removed = 0usize;
    map.retain(|key, queue| {
        if key.reuse_scope.starts_with(prefix) {
            removed += queue.len();
            false
        } else {
            true
        }
    });
    if removed > 0 {
        POOLED_SESSIONS.fetch_sub(removed, std::sync::atomic::Ordering::Relaxed);
    }
    publish_pool_metrics(map.len());
}

fn h2_client_builder() -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder
        .initial_window_size(H2_INITIAL_STREAM_WINDOW_SIZE)
        .initial_connection_window_size(H2_INITIAL_CONNECTION_WINDOW_SIZE)
        .max_frame_size(H2_MAX_FRAME_SIZE)
        .enable_push(false);
    builder
}

struct H2Session {
    sender: h2::client::SendRequest<bytes::Bytes>,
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
        let deadline = tokio::time::Instant::now() + opts.timeout;
        let tcp = crate::runtime::outbound::tcp_connect(&cfg.server, cfg.port, opts)
            .await
            .with_context(|| format!("h2-connect connect {}:{}", cfg.server, cfg.port))?;
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        Self::connect_over(cfg, AnyStream::new(tcp), remaining).await
    }

    async fn connect_over(
        cfg: &H2ConnectConfig,
        stream: AnyStream,
        timeout: std::time::Duration,
    ) -> Result<Self> {
        tokio::time::timeout(timeout, async {
            let alpn = if cfg.alpn.is_empty() {
                vec!["h2".to_string()]
            } else {
                cfg.alpn.clone()
            };
            let tls =
                crate::runtime::transport::tls::wrap_tls_stream_proxy_configured_with_identity(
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
        })
        .await
        .with_context(|| format!("h2-connect handshake timed out after {timeout:?}"))?
    }

    async fn from_h2_io<T>(cfg: &H2ConnectConfig, io: T) -> Result<Self>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::from_h2_io_with_keepalive(cfg, io, H2_PING_INTERVAL, H2_PING_TIMEOUT).await
    }

    async fn from_h2_io_with_keepalive<T>(
        cfg: &H2ConnectConfig,
        io: T,
        ping_interval: std::time::Duration,
        ping_timeout: std::time::Duration,
    ) -> Result<Self>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (sender, mut conn) = h2_client_builder()
            .handshake(io)
            .await
            .context("h2 handshake")?;
        let ping_pong = conn.ping_pong();
        let dead = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let driver_dead = Arc::clone(&dead);
        let driver = crate::runtime::dns::spawn_connector_task(async move {
            let ping_loop = async move {
                let Some(mut ping_pong) = ping_pong else {
                    std::future::pending::<()>().await;
                    return Ok(());
                };
                let mut ticker = tokio::time::interval(ping_interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                // Wait one full interval before emitting the first keepalive PING.
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    match tokio::time::timeout(ping_timeout, ping_pong.ping(h2::Ping::opaque()))
                        .await
                    {
                        Ok(Ok(_pong)) => {}
                        Ok(Err(error)) => return Err(error),
                        Err(_) => {
                            debug!(?ping_timeout, "h2 keepalive PING timed out");
                            return Ok(());
                        }
                    }
                }
            };
            tokio::select! {
                biased;
                result = &mut conn => {
                    driver_dead.store(true, std::sync::atomic::Ordering::Release);
                    if let Err(e) = result {
                        debug!(error = %e, "h2 connection closed");
                    }
                }
                ping_result = ping_loop => {
                    driver_dead.store(true, std::sync::atomic::Ordering::Release);
                    if let Err(e) = ping_result {
                        debug!(error = %e, "h2 keepalive PING failed");
                    }
                }
            }
        });

        Ok(Self {
            sender,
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

    #[cfg(test)]
    fn into_driver(self) -> tokio::task::JoinHandle<()> {
        self._driver
    }

    fn alive(&self) -> bool {
        !self.dead.load(std::sync::atomic::Ordering::Acquire)
    }

    fn mark_dead(&self) {
        self.dead.store(true, std::sync::atomic::Ordering::Release);
    }

    fn record_h2_error(&self, error: &h2::Error) {
        if !error.is_reset() {
            self.mark_dead();
        }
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
                    ACTIVE_STREAMS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return Some(H2StreamReservation {
                        active: Arc::clone(&self.active),
                        counted: true,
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
        timeout: std::time::Duration,
    ) -> Result<AnyStream> {
        let authority = endpoint_authority(host, port);
        // HTTP/2 CONNECT uses :authority; http crate maps host from URI
        let mut req = Request::builder()
            .method(Method::CONNECT)
            .uri(&authority)
            .body(())
            .context("build CONNECT request")?;
        self.apply_request_headers(&mut req)?;

        let deadline = tokio::time::Instant::now() + timeout;
        let mut ready = match tokio::time::timeout_at(deadline, self.sender.clone().ready()).await {
            Ok(Ok(sender)) => sender,
            Ok(Err(error)) => {
                self.record_h2_error(&error);
                return Err(error).context("h2 wait for CONNECT stream capacity");
            }
            Err(_) => bail!("h2 CONNECT stream capacity wait timed out after {timeout:?}"),
        };
        let (response, send) = match ready.send_request(req, false) {
            Ok(request) => request,
            Err(error) => {
                self.record_h2_error(&error);
                return Err(error).context("h2 send CONNECT");
            }
        };

        let resp = match tokio::time::timeout_at(deadline, response).await {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => {
                self.record_h2_error(&error);
                return Err(error).context("h2 CONNECT response");
            }
            Err(_) => bail!("h2 CONNECT response timed out after {timeout:?}"),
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
        timeout: std::time::Duration,
    ) -> Result<H2ConnectUdp> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut sender = match tokio::time::timeout_at(deadline, self.sender.clone().ready()).await
        {
            Ok(Ok(sender)) => sender,
            Ok(Err(error)) => {
                self.record_h2_error(&error);
                return Err(error).context("wait for h2 CONNECT-UDP stream capacity");
            }
            Err(_) => bail!("h2 CONNECT-UDP stream capacity wait timed out after {timeout:?}"),
        };
        wait_for_extended_connect(&sender, self.dead.as_ref(), deadline).await?;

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
                self.record_h2_error(&error);
                return Err(error).context("h2 send CONNECT-UDP");
            }
        };
        let response = match tokio::time::timeout_at(deadline, response).await {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => {
                self.record_h2_error(&error);
                return Err(error).context("h2 CONNECT-UDP response");
            }
            Err(_) => bail!("h2 CONNECT-UDP response timed out after {timeout:?}"),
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
    deadline: tokio::time::Instant,
) -> Result<()> {
    let wait_deadline =
        deadline.min(tokio::time::Instant::now() + std::time::Duration::from_secs(2));
    let advertised = tokio::time::timeout_at(wait_deadline, async {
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
    counted: bool,
}

impl Drop for H2StreamReservation {
    fn drop(&mut self) {
        self.active
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        if self.counted {
            ACTIVE_STREAMS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        }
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
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.read_pos < self.read_buf.len() {
                let n = std::cmp::min(buf.remaining(), self.read_buf.len() - self.read_pos);
                buf.put_slice(&self.read_buf[self.read_pos..self.read_pos + n]);
                self.read_pos += n;
                if self.read_pos >= self.read_buf.len() {
                    self.read_buf = Bytes::new();
                    self.read_pos = 0;
                }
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
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some(send) = self.send.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "h2 stream closed",
            )));
        };
        if send.capacity() == 0 {
            send.reserve_capacity(buf.len().min(WRITE_CHUNK));
        }
        let cap = send.capacity();
        let cap = if cap > 0 {
            cap
        } else {
            match send.poll_capacity(cx) {
                Poll::Ready(Some(Ok(n))) if n > 0 => n,
                Poll::Ready(Some(Ok(_))) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "h2 zero write capacity",
                    )));
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(io::Error::other(e))),
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "h2 no capacity",
                    )));
                }
                Poll::Pending => return Poll::Pending,
            }
        };
        let n = cap.min(buf.len());
        match send.send_data(Bytes::copy_from_slice(&buf[..n]), false) {
            Ok(()) => Poll::Ready(Ok(n)),
            Err(e) => Poll::Ready(Err(io::Error::other(e))),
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
            .open_udp_tunnel(
                "target.example.test",
                53,
                reservation,
                DEFAULT_HANDSHAKE_TIMEOUT,
            )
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
            .open_tunnel(
                "target.example.test",
                443,
                reservation,
                DEFAULT_HANDSHAKE_TIMEOUT,
            )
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

    fn test_config() -> H2ConnectConfig {
        H2ConnectConfig {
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
        }
    }

    #[tokio::test]
    async fn h2_tunnel_handles_zero_byte_and_leftover_capacity_writes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let server = tokio::spawn(async move {
                let mut connection = h2::server::handshake(server_io).await.unwrap();
                let (request, mut respond) = connection.accept().await.unwrap().unwrap();
                let handler = tokio::spawn(async move {
                    assert_eq!(request.method(), Method::CONNECT);
                    assert_eq!(
                        request.uri().authority().unwrap().as_str(),
                        "[2001:db8::1]:443"
                    );
                    let response = Response::builder().status(StatusCode::OK).body(()).unwrap();
                    let mut send = respond.send_response(response, false).unwrap();
                    let mut body = request.into_body();
                    let mut received = Vec::new();
                    while let Some(chunk) = body.data().await {
                        let chunk = chunk.unwrap();
                        body.flow_control().release_capacity(chunk.len()).unwrap();
                        received.extend_from_slice(&chunk);
                    }
                    let mut remaining = Bytes::from(received);
                    while !remaining.is_empty() {
                        send.reserve_capacity(remaining.len());
                        let cap = poll_fn(|cx| send.poll_capacity(cx)).await.unwrap().unwrap();
                        let piece = remaining.split_to(cap.min(remaining.len()));
                        send.send_data(piece, remaining.is_empty()).unwrap();
                    }
                });
                while connection.accept().await.is_some() {}
                handler.await.unwrap();
            });

            let config = test_config();
            let session = H2Session::from_h2_io(&config, client_io).await.unwrap();
            let reservation = session.try_reserve(3).unwrap();
            let mut tunnel = session
                .open_tunnel(
                    "[2001:db8::1]",
                    443,
                    reservation,
                    std::time::Duration::from_secs(2),
                )
                .await
                .unwrap();

            // Zero-byte write must return immediately without deadlocking.
            assert_eq!(tunnel.write(&[]).await.unwrap(), 0);

            // Zero-byte read buffer must return immediately.
            assert_eq!(tunnel.read(&mut []).await.unwrap(), 0);

            // Multi-write payload spanning > initial window exercises reserve + leftover capacity.
            let first = b"hello-";
            let second = vec![0x42u8; 40 * 1024];
            tunnel.write_all(first).await.unwrap();
            tunnel.write_all(&second).await.unwrap();
            tunnel.shutdown().await.unwrap();

            let mut echoed = Vec::new();
            tunnel.read_to_end(&mut echoed).await.unwrap();
            let mut expected = first.to_vec();
            expected.extend_from_slice(&second);
            assert_eq!(echoed, expected);

            drop(tunnel);
            drop(session);
            server.await.unwrap();
        })
        .await
        .expect("h2 tunnel write/read timed out");
    }

    #[tokio::test]
    async fn h2_tunnel_poll_write_uses_leftover_capacity_without_pending() {
        use std::task::Waker;

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let server = tokio::spawn(async move {
                let mut connection = h2::server::handshake(server_io).await.unwrap();
                let (request, mut respond) = connection.accept().await.unwrap().unwrap();
                let handler = tokio::spawn(async move {
                    let response = Response::builder().status(StatusCode::OK).body(()).unwrap();
                    let mut send = respond.send_response(response, false).unwrap();
                    let mut body = request.into_body();
                    let mut received = Vec::new();
                    while received.len() < 8 {
                        let chunk = body.data().await.unwrap().unwrap();
                        body.flow_control().release_capacity(chunk.len()).unwrap();
                        received.extend_from_slice(&chunk);
                    }
                    assert_eq!(received, b"fourmore");
                    send.send_data(Bytes::new(), true).unwrap();
                });
                while connection.accept().await.is_some() {}
                handler.await.unwrap();
            });

            let (sender, conn) = h2::client::handshake(client_io).await.unwrap();
            let driver = tokio::spawn(async move {
                let _ = conn.await;
            });
            let mut ready = sender.clone().ready().await.unwrap();
            let req = Request::builder()
                .method(Method::CONNECT)
                .uri("target.example.test:443")
                .body(())
                .unwrap();
            let (resp, mut send) = ready.send_request(req, false).unwrap();
            let resp = resp.await.unwrap();
            // Pre-reserve more capacity than the first write so leftover capacity remains.
            send.reserve_capacity(32);
            let _ = poll_fn(|cx| send.poll_capacity(cx)).await;
            assert!(send.capacity() >= 8);

            let mut tunnel = H2Tunnel {
                send: Some(send),
                recv: resp.into_body(),
                read_buf: Bytes::new(),
                read_pos: 0,
                _reservation: H2StreamReservation {
                    active: Arc::new(std::sync::atomic::AtomicUsize::new(1)),
                    counted: false,
                },
            };
            let waker = Waker::noop();
            let mut cx = TaskContext::from_waker(waker);
            assert!(matches!(
                Pin::new(&mut tunnel).poll_write(&mut cx, b"four"),
                Poll::Ready(Ok(4))
            ));
            assert!(tunnel.send.as_ref().unwrap().capacity() >= 4);
            assert!(matches!(
                Pin::new(&mut tunnel).poll_write(&mut cx, b"more"),
                Poll::Ready(Ok(4))
            ));
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            tunnel.shutdown().await.unwrap();
            let mut eof = Vec::new();
            tunnel.read_to_end(&mut eof).await.unwrap();
            assert!(eof.is_empty());
            drop(tunnel);
            drop(sender);
            drop(ready);
            server.await.unwrap();
            driver.await.unwrap();
        })
        .await
        .expect("h2 leftover-capacity write test timed out");
    }

    #[tokio::test]
    async fn pool_eviction_prefers_idle_session_over_active_tunnel() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (c1, s1) = tokio::io::duplex(16 * 1024);
            let (c2, s2) = tokio::io::duplex(16 * 1024);
            let h1 = tokio::spawn(async move {
                let mut conn = h2::server::handshake(s1).await.unwrap();
                let _ = conn.accept().await;
            });
            let h2_srv = tokio::spawn(async move {
                let mut conn = h2::server::handshake(s2).await.unwrap();
                let _ = conn.accept().await;
            });

            let config = test_config();
            let active_session = Arc::new(H2Session::from_h2_io(&config, c1).await.unwrap());
            let idle_session = Arc::new(H2Session::from_h2_io(&config, c2).await.unwrap());
            // Hold a stream reservation without holding an extra Arc<H2Session> clone,
            // matching how H2Tunnel stores only H2StreamReservation.
            let _reservation = active_session.try_reserve(3).unwrap();
            assert_eq!(Arc::strong_count(&active_session), 1);

            let opts = crate::runtime::outbound::DialOptions::default();
            let active_key = pool_key(&config, opts, "scope-active");
            let idle_key = pool_key(&config, opts, "scope-idle");

            let older = Instant::now();
            let newer = older + std::time::Duration::from_secs(10);
            let mut map = std::collections::HashMap::new();
            map.insert(
                active_key.clone(),
                VecDeque::from([PoolEntry {
                    session: active_session,
                    last_used: older,
                }]),
            );
            map.insert(
                idle_key.clone(),
                VecDeque::from([PoolEntry {
                    session: idle_session,
                    last_used: newer,
                }]),
            );

            assert_eq!(eviction_candidate(&map), Some(idle_key));
            drop(map);
            h1.await.unwrap();
            h2_srv.await.unwrap();
        })
        .await
        .expect("pool eviction test timed out");
    }

    #[tokio::test]
    async fn stream_reset_does_not_mark_h2_session_dead() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let server = tokio::spawn(async move {
                let mut connection = h2::server::handshake(server_io).await.unwrap();
                // Reject first stream with RST_STREAM (stream-level error).
                let (_req1, mut respond1) = connection.accept().await.unwrap().unwrap();
                respond1.send_reset(h2::Reason::REFUSED_STREAM);

                // Accept second stream on the same H2 connection.
                let (_req2, mut respond2) = connection.accept().await.unwrap().unwrap();
                let response = Response::builder().status(StatusCode::OK).body(()).unwrap();
                let mut send = respond2.send_response(response, false).unwrap();
                send.send_data(Bytes::new(), true).unwrap();
                let _ = connection.accept().await;
            });

            let config = test_config();
            let session = H2Session::from_h2_io(&config, client_io).await.unwrap();

            let r1 = session.try_reserve(3).unwrap();
            let err = session
                .open_tunnel(
                    "target.example.test",
                    443,
                    r1,
                    std::time::Duration::from_secs(2),
                )
                .await
                .err()
                .expect("first stream should fail with RST_STREAM");
            assert!(err.to_string().contains("h2 CONNECT response"), "{err:#}");
            assert!(
                session.alive(),
                "stream-level RST_STREAM must keep session alive"
            );

            let r2 = session.try_reserve(3).unwrap();
            let tunnel = session
                .open_tunnel(
                    "target.example.test",
                    443,
                    r2,
                    std::time::Duration::from_secs(2),
                )
                .await
                .expect("second stream on same session should succeed");
            drop(tunnel);
            drop(session);
            server.await.unwrap();
        })
        .await
        .expect("stream reset test timed out");
    }

    #[tokio::test]
    async fn open_tunnel_times_out_stalled_response_without_hanging() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
            let server = tokio::spawn(async move {
                let mut connection = h2::server::handshake(server_io).await.unwrap();
                let (_req, _respond) = connection.accept().await.unwrap().unwrap();
                let _ = stop_rx.await;
            });

            let config = test_config();
            let session = H2Session::from_h2_io(&config, client_io).await.unwrap();
            let reservation = session.try_reserve(3).unwrap();
            let err = session
                .open_tunnel(
                    "target.example.test",
                    443,
                    reservation,
                    std::time::Duration::from_millis(50),
                )
                .await
                .err()
                .expect("stalled CONNECT response should time out");
            assert!(err.to_string().contains("timed out"), "{err:#}");
            let _ = stop_tx.send(());
            drop(session);
            server.await.unwrap();
        })
        .await
        .expect("timeout test exceeded outer bound");
    }

    #[tokio::test]
    async fn high_bdp_windows_allow_large_in_flight_transfer_before_client_reads() {
        use tokio::io::AsyncReadExt;

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            // Transfer 512 KiB before the client starts reading; default 64 KiB
            // HTTP/2 windows would stall here, whereas our 2 MiB stream / 8 MiB
            // connection window admits the entire payload immediately.
            let payload_len = 512 * 1024;
            let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
            let server_payload = payload.clone();
            let (client_io, server_io) = tokio::io::duplex(payload_len + 64 * 1024);
            let (sent_all_tx, sent_all_rx) = tokio::sync::oneshot::channel::<()>();

            let server = tokio::spawn(async move {
                let mut connection = h2::server::handshake(server_io).await.unwrap();
                let (_request, mut respond) = connection.accept().await.unwrap().unwrap();
                let handler = tokio::spawn(async move {
                    let response = Response::builder().status(StatusCode::OK).body(()).unwrap();
                    let mut send = respond.send_response(response, false).unwrap();
                    let mut remaining = Bytes::from(server_payload);
                    while !remaining.is_empty() {
                        send.reserve_capacity(remaining.len());
                        let cap = poll_fn(|cx| send.poll_capacity(cx)).await.unwrap().unwrap();
                        let piece = remaining.split_to(cap.min(remaining.len()));
                        send.send_data(piece, remaining.is_empty()).unwrap();
                    }
                    let _ = sent_all_tx.send(());
                });
                while connection.accept().await.is_some() {}
                handler.await.unwrap();
            });

            let config = test_config();
            let session = H2Session::from_h2_io(&config, client_io).await.unwrap();
            let reservation = session.try_reserve(3).unwrap();
            let mut tunnel = session
                .open_tunnel(
                    "target.example.test",
                    443,
                    reservation,
                    std::time::Duration::from_secs(2),
                )
                .await
                .unwrap();

            // Server must be able to push all 512 KiB BEFORE the client calls read().
            sent_all_rx
                .await
                .expect("server stalled on flow control window < 512 KiB");

            let mut received = Vec::with_capacity(payload_len);
            tunnel.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, payload);

            drop(tunnel);
            let driver = session.into_driver();
            driver.await.unwrap();
            server.await.unwrap();
        })
        .await
        .expect("high-BDP window transfer test timed out");
    }

    #[tokio::test]
    async fn keepalive_pings_healthy_peer_and_exits_cleanly_when_senders_drop() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let server = tokio::spawn(async move {
                let mut connection = h2::server::handshake(server_io).await.unwrap();
                while connection.accept().await.is_some() {}
            });

            let config = test_config();
            let session = H2Session::from_h2_io_with_keepalive(
                &config,
                client_io,
                std::time::Duration::from_millis(25),
                std::time::Duration::from_millis(200),
            )
            .await
            .unwrap();

            // Survive multiple keepalive PING/PONG intervals while idle.
            tokio::time::sleep(std::time::Duration::from_millis(90)).await;
            assert!(
                session.alive(),
                "healthy session should remain alive across keepalive PING/PONG rounds"
            );

            // Dropping all senders must let the background driver exit immediately
            // without waiting for another keepalive interval.
            let driver = session.into_driver();
            tokio::time::timeout(std::time::Duration::from_secs(1), driver)
                .await
                .expect("h2 driver with keepalive hung after senders dropped")
                .unwrap();
            server.await.unwrap();
        })
        .await
        .expect("keepalive healthy + clean exit test timed out");
    }

    #[tokio::test]
    async fn keepalive_marks_session_dead_on_ping_timeout() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
            let server = tokio::spawn(async move {
                let _connection = h2::server::handshake(server_io).await.unwrap();
                // Deliberately stop polling `_connection` to blackhole keepalive PINGs.
                let _ = release_rx.await;
            });

            let config = test_config();
            let session = H2Session::from_h2_io_with_keepalive(
                &config,
                client_io,
                std::time::Duration::from_millis(20),
                std::time::Duration::from_millis(60),
            )
            .await
            .unwrap();

            while session.alive() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert!(!session.alive());

            let _ = release_tx.send(());
            drop(session);
            server.await.unwrap();
        })
        .await
        .expect("keepalive ping timeout test timed out");
    }

    #[tokio::test]
    async fn atomic_pool_counters_track_inserts_pruning_and_scope_clear() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let scope = format!("mock-atomic-metrics-{}", rand::random::<u64>());
            let (c1, s1) = tokio::io::duplex(16 * 1024);
            let h1 = tokio::spawn(async move {
                let mut conn = h2::server::handshake(s1).await.unwrap();
                let _ = conn.accept().await;
            });

            let config = test_config();
            let opts = crate::runtime::outbound::DialOptions::default();
            let key = pool_key(&config, opts, &scope);
            let session = Arc::new(H2Session::from_h2_io(&config, c1).await.unwrap());

            {
                let mut map = pool().lock().unwrap();
                map.entry(key.clone()).or_default().push_back(PoolEntry {
                    session: Arc::clone(&session),
                    last_used: Instant::now(),
                });
                POOLED_SESSIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                publish_pool_metrics(map.len());
            }

            let (reused, reservation) = pooled_session_with_capacity(&key, 3).unwrap();
            assert!(Arc::ptr_eq(&reused, &session));
            assert_eq!(session.active.load(std::sync::atomic::Ordering::Acquire), 1);
            assert!(ACTIVE_STREAMS.load(std::sync::atomic::Ordering::Relaxed) >= 1);
            drop(reservation);
            assert_eq!(session.active.load(std::sync::atomic::Ordering::Acquire), 0);

            // Marking dead causes lookup to prune the session and decrement POOLED_SESSIONS.
            session.mark_dead();
            assert!(pooled_session_with_capacity(&key, 3).is_none());
            {
                let map = pool().lock().unwrap();
                assert!(!map.contains_key(&key));
                let expected_total: usize = map.values().map(VecDeque::len).sum();
                assert_eq!(
                    POOLED_SESSIONS.load(std::sync::atomic::Ordering::Relaxed),
                    expected_total
                );
            }

            // Re-insert and confirm `clear_session_scopes` removes the scope and updates POOLED_SESSIONS.
            {
                let mut map = pool().lock().unwrap();
                map.entry(key.clone()).or_default().push_back(PoolEntry {
                    session: Arc::clone(&session),
                    last_used: Instant::now(),
                });
                POOLED_SESSIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                publish_pool_metrics(map.len());
            }
            clear_session_scopes(&scope);
            {
                let map = pool().lock().unwrap();
                assert!(!map.contains_key(&key));
                let expected_total: usize = map.values().map(VecDeque::len).sum();
                assert_eq!(
                    POOLED_SESSIONS.load(std::sync::atomic::Ordering::Relaxed),
                    expected_total
                );
            }
            drop(reused);
            drop(session);
            h1.await.unwrap();
        })
        .await
        .expect("atomic pool metrics test timed out");
    }
}
