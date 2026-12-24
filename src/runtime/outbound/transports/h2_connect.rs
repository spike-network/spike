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
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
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
const H2_PING_INTERVAL: Duration = Duration::from_secs(30);
const H2_PING_TIMEOUT: Duration = Duration::from_secs(10);
const H2_POOL_IDLE_TTL: Duration = Duration::from_secs(90);
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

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
    pub client_fingerprint: crate::runtime::transport::tls::ClientFingerprint,
    /// Custom headers: `Key:Value|Key2:Value2` or `;` separated.
    pub headers: Option<String>,
    pub max_streams: usize,
    /// When true, apply Trust Tunnel style auth headers.
    pub trust_tunnel: bool,
    /// TrustTunnel client random rule for the TLS ClientHello.
    pub client_random: Option<spike_transport::ClientRandomRule>,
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
    client_fingerprint: crate::runtime::transport::tls::ClientFingerprint,
    physical_dial: crate::runtime::outbound::PhysicalDialIdentity,
    headers: String,
    trust: bool,
    client_random: Option<spike_transport::ClientRandomRule>,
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
                if entry.session.is_idle_expired() {
                    entry.session.mark_dead();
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
        client_fingerprint: cfg.client_fingerprint,
        physical_dial: opts.physical_identity(),
        headers: cfg.headers.clone().unwrap_or_default(),
        trust: cfg.trust_tunnel,
        client_random: cfg.client_random.clone(),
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
            let has_active = queue.iter().any(|entry| entry.session.active_streams() > 0);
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

fn duration_to_ms(duration: Duration) -> u64 {
    duration.as_millis().min(u128::from(u64::MAX)) as u64
}

/// Session times count on the runtime clock, as the driver's keepalive and
/// idle waits do.
struct H2SessionActivity {
    created_at: tokio::time::Instant,
    last_activity_ms: AtomicU64,
    idle_ttl_ms: AtomicU64,
}

impl H2SessionActivity {
    fn new(idle_ttl: Duration) -> Self {
        Self {
            created_at: tokio::time::Instant::now(),
            last_activity_ms: AtomicU64::new(0),
            idle_ttl_ms: AtomicU64::new(duration_to_ms(idle_ttl)),
        }
    }

    fn elapsed_ms(&self) -> u64 {
        duration_to_ms(self.created_at.elapsed())
    }

    fn touch(&self) {
        self.last_activity_ms
            .fetch_max(self.elapsed_ms(), Ordering::AcqRel);
    }

    fn idle_duration(&self) -> Duration {
        let now_ms = self.elapsed_ms();
        let last_ms = self.last_activity_ms.load(Ordering::Acquire);
        Duration::from_millis(now_ms.saturating_sub(last_ms))
    }

    fn idle_ttl(&self) -> Duration {
        Duration::from_millis(self.idle_ttl_ms.load(Ordering::Acquire))
    }

    #[cfg(test)]
    fn set_idle_ttl(&self, idle_ttl: Duration) {
        self.idle_ttl_ms
            .store(duration_to_ms(idle_ttl), Ordering::Release);
    }
}

struct RxCountingIo<S> {
    inner: S,
    rx_bytes: Arc<AtomicU64>,
    active: Arc<AtomicUsize>,
    activity: Arc<H2SessionActivity>,
}

impl<S: AsyncRead + Unpin> AsyncRead for RxCountingIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let read = buf.filled().len().saturating_sub(before);
            if read > 0 {
                self.rx_bytes.fetch_add(read as u64, Ordering::Release);
                // Only refresh idle activity when at least one stream is active so
                // keepalive PONG frames on idle connections do not extend the TTL.
                if self.active.load(Ordering::Acquire) > 0 {
                    self.activity.touch();
                }
            }
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RxCountingIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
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
}

struct H2DriverState {
    active: Arc<AtomicUsize>,
    dead: Arc<AtomicBool>,
    activity: Arc<H2SessionActivity>,
    rx_bytes: Arc<AtomicU64>,
    ping_interval: Duration,
    ping_timeout: Duration,
}

async fn run_h2_driver<S>(
    mut conn: h2::client::Connection<RxCountingIo<S>, Bytes>,
    mut ping_pong: Option<h2::PingPong>,
    state: H2DriverState,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let dead = Arc::clone(&state.dead);
    let monitor = async move {
        let ping_interval = state.ping_interval.max(Duration::from_millis(1));
        let mut ping_pending = false;
        let mut next_ping_at = tokio::time::Instant::now() + ping_interval;

        loop {
            if state.dead.load(Ordering::Acquire) {
                return Ok(());
            }

            let now = tokio::time::Instant::now();
            let idle_wait = if state.active.load(Ordering::Acquire) == 0 {
                let idle = state.activity.idle_duration();
                let idle_ttl = state.activity.idle_ttl();
                if idle >= idle_ttl {
                    debug!(?idle, ?idle_ttl, "h2 pooled session exceeded idle TTL");
                    return Ok(());
                }
                idle_ttl.saturating_sub(idle)
            } else {
                state.activity.idle_ttl().max(Duration::from_millis(1))
            };

            let ping_wait = ping_pong
                .as_ref()
                .map(|_| next_ping_at.saturating_duration_since(now));
            let wait = ping_wait.map_or(idle_wait, |ping_wait| idle_wait.min(ping_wait));
            if !wait.is_zero() {
                if ping_pending && let Some(pp) = ping_pong.as_mut() {
                    tokio::select! {
                        biased;
                        pong = poll_fn(|cx| pp.poll_pong(cx)) => {
                            pong?;
                            ping_pending = false;
                        }
                        () = tokio::time::sleep(wait) => {}
                    }
                } else {
                    tokio::time::sleep(wait).await;
                }
                continue;
            }

            let Some(pp) = ping_pong.as_mut() else {
                continue;
            };
            let start_rx = state.rx_bytes.load(Ordering::Acquire);
            if !ping_pending {
                pp.send_ping(h2::Ping::opaque())?;
                ping_pending = true;
            }
            let ping_deadline = tokio::time::Instant::now() + state.ping_timeout;
            loop {
                let step_deadline = if state.active.load(Ordering::Acquire) == 0 {
                    let idle = state.activity.idle_duration();
                    let idle_ttl = state.activity.idle_ttl();
                    if idle >= idle_ttl {
                        debug!(?idle, ?idle_ttl, "h2 pooled session exceeded idle TTL");
                        return Ok(());
                    }
                    ping_deadline.min(tokio::time::Instant::now() + idle_ttl.saturating_sub(idle))
                } else {
                    ping_deadline
                };
                match tokio::time::timeout_at(step_deadline, poll_fn(|cx| pp.poll_pong(cx))).await {
                    Ok(Ok(_pong)) => {
                        ping_pending = false;
                        break;
                    }
                    Ok(Err(error)) => return Err(error),
                    Err(_) => {
                        if tokio::time::Instant::now() < ping_deadline {
                            continue;
                        }
                        let now_rx = state.rx_bytes.load(Ordering::Acquire);
                        if now_rx != start_rx {
                            debug!(
                                ping_timeout = ?state.ping_timeout,
                                rx_delta = now_rx.wrapping_sub(start_rx),
                                "h2 keepalive PONG delayed while inbound data is active"
                            );
                            break;
                        }
                        debug!(ping_timeout = ?state.ping_timeout, "h2 keepalive PING timed out");
                        return Ok(());
                    }
                }
            }
            next_ping_at = tokio::time::Instant::now() + ping_interval;
        }
    };

    tokio::select! {
        biased;
        result = &mut conn => {
            dead.store(true, Ordering::Release);
            if let Err(e) = result {
                debug!(error = %e, "h2 connection closed");
            }
        }
        monitor_result = monitor => {
            dead.store(true, Ordering::Release);
            if let Err(e) = monitor_result {
                debug!(error = %e, "h2 keepalive PING failed");
            }
        }
    }
}

struct H2Session {
    sender: h2::client::SendRequest<bytes::Bytes>,
    _driver: tokio::task::JoinHandle<()>,
    active: Arc<AtomicUsize>,
    dead: Arc<AtomicBool>,
    activity: Arc<H2SessionActivity>,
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
        timeout: Duration,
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
                        client_fingerprint: cfg.client_fingerprint,
                        client_random: cfg.client_random.as_ref(),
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
        Self::from_h2_io_with_keepalive(
            cfg,
            io,
            H2_PING_INTERVAL,
            H2_PING_TIMEOUT,
            H2_POOL_IDLE_TTL,
        )
        .await
    }

    async fn from_h2_io_with_keepalive<T>(
        cfg: &H2ConnectConfig,
        io: T,
        ping_interval: Duration,
        ping_timeout: Duration,
        idle_ttl: Duration,
    ) -> Result<Self>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let cfg_headers = proxy_headers::parse_and_expand(cfg.headers.as_deref())?;
        let active = Arc::new(AtomicUsize::new(0));
        let dead = Arc::new(AtomicBool::new(false));
        let activity = Arc::new(H2SessionActivity::new(idle_ttl));
        let rx_bytes = Arc::new(AtomicU64::new(0));
        let counting_io = RxCountingIo {
            inner: io,
            rx_bytes: Arc::clone(&rx_bytes),
            active: Arc::clone(&active),
            activity: Arc::clone(&activity),
        };
        let (sender, mut conn) = h2_client_builder()
            .handshake(counting_io)
            .await
            .context("h2 handshake")?;
        activity.touch();
        let ping_pong = conn.ping_pong();
        let driver = crate::runtime::dns::spawn_connector_task(run_h2_driver(
            conn,
            ping_pong,
            H2DriverState {
                active: Arc::clone(&active),
                dead: Arc::clone(&dead),
                activity: Arc::clone(&activity),
                rx_bytes,
                ping_interval,
                ping_timeout,
            },
        ));

        Ok(Self {
            sender,
            _driver: driver,
            active,
            dead,
            activity,
            proxy_authority: endpoint_authority(&cfg.server, cfg.port),
            cfg_headers,
            username: cfg.username.clone(),
            password: cfg.password.clone(),
            trust_tunnel: cfg.trust_tunnel,
        })
    }

    #[cfg(test)]
    fn into_driver(self) -> tokio::task::JoinHandle<()> {
        self._driver
    }

    #[cfg(test)]
    fn set_idle_ttl(&self, idle_ttl: Duration) {
        self.activity.set_idle_ttl(idle_ttl);
    }

    fn active_streams(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    fn alive(&self) -> bool {
        !self.dead.load(Ordering::Acquire)
    }

    fn is_idle_expired(&self) -> bool {
        self.active.load(Ordering::Acquire) == 0
            && self.activity.idle_duration() >= self.activity.idle_ttl()
    }

    fn mark_dead(&self) {
        self.dead.store(true, Ordering::Release);
    }

    fn record_h2_error(&self, error: &h2::Error) {
        if !error.is_reset() {
            self.mark_dead();
        }
    }

    fn try_reserve(&self, max_streams: usize) -> Option<H2StreamReservation> {
        let mut active = self.active.load(Ordering::Acquire);
        loop {
            if active >= max_streams {
                return None;
            }
            match self.active.compare_exchange_weak(
                active,
                active + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.activity.touch();
                    ACTIVE_STREAMS.fetch_add(1, Ordering::Relaxed);
                    return Some(H2StreamReservation {
                        active: Arc::clone(&self.active),
                        activity: Arc::clone(&self.activity),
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
    active: Arc<AtomicUsize>,
    activity: Arc<H2SessionActivity>,
    counted: bool,
}

impl Drop for H2StreamReservation {
    fn drop(&mut self) {
        self.activity.touch();
        self.active.fetch_sub(1, Ordering::AcqRel);
        if self.counted {
            ACTIVE_STREAMS.fetch_sub(1, Ordering::Relaxed);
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
#[path = "h2_connect/tests.rs"]
mod tests;
