//! AnyTLS client with concurrent stream multiplexing.
//!
//! Spec: https://github.com/anytls/anytls-go/blob/main/docs/protocol.md
//!
//! One TLS connection (session) carries many concurrent logical streams
//! (`cmdSYN` / `cmdPSH` / `cmdFIN`). A background reader demuxes frames by
//! `streamId`. With `reuse=true`, sessions are pooled across dials.

use crate::runtime::outbound::trojan::TlsClientIdentity;
use crate::runtime::stream::AnyStream;
use anyhow::{Context, Result, bail};
use rand::Rng;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tracing::debug;

const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQ: u8 = 8;
const CMD_HEART_RESP: u8 = 9;
const CMD_SERVER_SETTINGS: u8 = 10;

const MAX_STREAMS_PER_SESSION: usize = 64;
const MAX_POOL_KEYS: usize = 128;
const MAX_SESSIONS_PER_KEY: usize = 16;
const SESSION_IDLE_TTL: Duration = Duration::from_secs(300);
/// Cap on queued wire frames per session. A slow upstream must not let a
/// fast client buffer without bound; data writers wait for permits while
/// control frames fall back to a non-blocking send.
const WRITE_QUEUE_FRAMES: u32 = 1024;
/// Bound remote data retained for one logical stream and for the complete
/// multiplexed session. AnyTLS has no per-stream receive window, so a full
/// logical stream applies backpressure to the shared TLS reader. This keeps
/// memory bounded and preserves bytes, at the cost of head-of-line blocking.
const READ_QUEUE_FRAMES_PER_STREAM: usize = 16;
const READ_QUEUE_FRAMES_PER_SESSION: usize = 256;
const UOT_V2_MAGIC_HOST: &str = "sp.v2.udp-over-tcp.arpa";

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Dial AnyTLS and open a tunnel to `target_host:target_port`.
///
/// When `reuse` is true, multiplexed sessions are pooled so concurrent dials
/// share TLS connections (up to [`MAX_STREAMS_PER_SESSION`] streams each).
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge AnyTLS schema
pub async fn dial_anytls(
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&TlsClientIdentity>,
    transport_scope: &str,
    reuse: bool,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let key = PoolKey {
        transport_scope: transport_scope.to_string(),
        server: server.to_string(),
        port,
        password: password.to_string(),
        sni: sni.map(str::to_string),
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn: alpn.to_vec(),
        verify_name: verify_name.map(str::to_string),
        client_identity: client_identity.cloned().map(Arc::new),
        physical_dial: Some(opts.physical_identity()),
    };

    let (session, reservation) = if reuse {
        get_or_create_session(&key, opts).await?
    } else {
        let session = Session::connect(
            &key.server,
            key.port,
            &key.password,
            key.sni.as_deref(),
            key.skip_cert_verify,
            key.server_cert_fingerprint_sha256,
            &key.alpn,
            key.verify_name.as_deref(),
            key.client_identity.as_deref(),
            opts,
        )
        .await?;
        let reservation = session
            .try_reserve_stream()
            .context("reserve AnyTLS stream capacity")?;
        (session, reservation)
    };

    let stream = session
        .open_stream(target_host, target_port, opts.timeout, reservation)
        .await?;
    Ok(AnyStream::new(stream))
}

/// Dial AnyTLS and open a sing-box UDP-over-TCP v2 packet stream.
///
/// The UoT request is sent together with the logical stream destination.
/// anytls-go waits for that request before reporting handshake success, so
/// sending it as early data avoids the TCP-oriented SYNACK wait timing out.
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge AnyTLS schema
pub(crate) async fn dial_anytls_udp(
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&TlsClientIdentity>,
    transport_scope: &str,
    reuse: bool,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let key = PoolKey {
        transport_scope: transport_scope.to_string(),
        server: server.to_string(),
        port,
        password: password.to_string(),
        sni: sni.map(str::to_string),
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn: alpn.to_vec(),
        verify_name: verify_name.map(str::to_string),
        client_identity: client_identity.cloned().map(Arc::new),
        physical_dial: Some(opts.physical_identity()),
    };

    let (session, reservation) = if reuse {
        get_or_create_session(&key, opts).await?
    } else {
        let session = Session::connect(
            &key.server,
            key.port,
            &key.password,
            key.sni.as_deref(),
            key.skip_cert_verify,
            key.server_cert_fingerprint_sha256,
            &key.alpn,
            key.verify_name.as_deref(),
            key.client_identity.as_deref(),
            opts,
        )
        .await?;
        let reservation = session
            .try_reserve_stream()
            .context("reserve AnyTLS UoT stream capacity")?;
        (session, reservation)
    };

    Ok(AnyStream::new(
        session.open_uot_stream(opts.timeout, reservation).await?,
    ))
}

/// Dial over an already-connected transport (underlying-proxy). No pooling.
pub async fn dial_anytls_over(
    stream: AnyStream,
    password: &str,
    target_host: &str,
    target_port: u16,
    open_timeout: Duration,
) -> Result<AnyStream> {
    let session = Session::from_raw(stream, password).await?;
    let reservation = session
        .try_reserve_stream()
        .context("reserve AnyTLS stream capacity")?;
    let s = session
        .open_stream(target_host, target_port, open_timeout, reservation)
        .await?;
    Ok(AnyStream::new(s))
}

/// Open a UoT v2 packet stream over an already TLS-wrapped transport.
pub(crate) async fn dial_anytls_udp_over(
    stream: AnyStream,
    password: &str,
    open_timeout: Duration,
) -> Result<AnyStream> {
    let session = Session::from_raw(stream, password).await?;
    let reservation = session
        .try_reserve_stream()
        .context("reserve AnyTLS UoT stream capacity")?;
    Ok(AnyStream::new(
        session.open_uot_stream(open_timeout, reservation).await?,
    ))
}

/// Reuse an AnyTLS session established through an arbitrary underlying
/// transport. The factory is invoked only when the scoped pool has no live
/// session with capacity.
#[allow(clippy::too_many_arguments)] // common TLS settings form the safe pool key
pub(crate) async fn dial_anytls_over_reused<F, Fut>(
    transport_scope: String,
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&TlsClientIdentity>,
    target_host: &str,
    target_port: u16,
    open_timeout: Duration,
    connect: F,
) -> Result<AnyStream>
where
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<AnyStream>> + Send,
{
    let key = PoolKey {
        transport_scope,
        server: server.to_string(),
        port,
        password: password.to_string(),
        sni: sni.map(str::to_string),
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn: alpn.to_vec(),
        verify_name: verify_name.map(str::to_string),
        client_identity: client_identity.cloned().map(Arc::new),
        physical_dial: None,
    };
    let (session, reservation) = get_or_create_raw_session(key, password, connect).await?;
    Ok(AnyStream::new(
        session
            .open_stream(target_host, target_port, open_timeout, reservation)
            .await?,
    ))
}

/// Reuse an AnyTLS session over an arbitrary underlying transport and open a
/// UoT v2 packet stream on it.
#[allow(clippy::too_many_arguments)] // common TLS settings form the safe pool key
pub(crate) async fn dial_anytls_udp_over_reused<F, Fut>(
    transport_scope: String,
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&TlsClientIdentity>,
    open_timeout: Duration,
    connect: F,
) -> Result<AnyStream>
where
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<AnyStream>> + Send,
{
    let key = PoolKey {
        transport_scope,
        server: server.to_string(),
        port,
        password: password.to_string(),
        sni: sni.map(str::to_string),
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn: alpn.to_vec(),
        verify_name: verify_name.map(str::to_string),
        client_identity: client_identity.cloned().map(Arc::new),
        physical_dial: None,
    };
    let (session, reservation) = get_or_create_raw_session(key, password, connect).await?;
    Ok(AnyStream::new(
        session.open_uot_stream(open_timeout, reservation).await?,
    ))
}

// ---------------------------------------------------------------------------
// Session pool
// ---------------------------------------------------------------------------

#[derive(Clone, Hash, Eq, PartialEq, Debug)]
struct PoolKey {
    transport_scope: String,
    server: String,
    port: u16,
    password: String,
    sni: Option<String>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: Vec<String>,
    verify_name: Option<String>,
    client_identity: Option<Arc<TlsClientIdentity>>,
    physical_dial: Option<crate::runtime::outbound::PhysicalDialIdentity>,
}

struct PooledSession {
    session: Arc<Session>,
}

static SESSION_POOL: std::sync::OnceLock<Mutex<HashMap<PoolKey, Vec<PooledSession>>>> =
    std::sync::OnceLock::new();
static SESSION_CREATION_GATES: std::sync::OnceLock<Mutex<HashMap<PoolKey, Weak<AsyncMutex<()>>>>> =
    std::sync::OnceLock::new();

fn session_pool() -> &'static Mutex<HashMap<PoolKey, Vec<PooledSession>>> {
    SESSION_POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn session_creation_gate(key: &PoolKey) -> Arc<AsyncMutex<()>> {
    let gates = SESSION_CREATION_GATES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut gates = gates.lock().unwrap();
    gates.retain(|_, gate| gate.strong_count() > 0);
    if let Some(gate) = gates.get(key).and_then(Weak::upgrade) {
        return gate;
    }
    let gate = Arc::new(AsyncMutex::new(()));
    gates.insert(key.clone(), Arc::downgrade(&gate));
    gate
}

async fn get_or_create_session(
    key: &PoolKey,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<(Arc<Session>, StreamReservation)> {
    if let Some(session) = find_reusable_session(key) {
        return Ok(session);
    }

    let gate = session_creation_gate(key);
    let _guard = gate.lock().await;
    if let Some(session) = find_reusable_session(key) {
        return Ok(session);
    }
    let telemetry = super::pool_metrics::telemetry("anytls");
    telemetry.record_miss();
    let session = Session::connect(
        &key.server,
        key.port,
        &key.password,
        key.sni.as_deref(),
        key.skip_cert_verify,
        key.server_cert_fingerprint_sha256,
        &key.alpn,
        key.verify_name.as_deref(),
        key.client_identity.as_deref(),
        opts,
    )
    .await
    .inspect_err(|_| telemetry.record_failure(super::pool_metrics::PoolFailure::Connect))?;
    let reservation = session
        .try_reserve_stream()
        .context("reserve new AnyTLS session capacity")
        .inspect_err(|_| telemetry.record_failure(super::pool_metrics::PoolFailure::Capacity))?;
    store_session(key.clone(), &session);
    telemetry.record_created();
    Ok((session, reservation))
}

async fn get_or_create_raw_session<F, Fut>(
    key: PoolKey,
    password: &str,
    connect: F,
) -> Result<(Arc<Session>, StreamReservation)>
where
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<AnyStream>> + Send,
{
    if let Some(session) = find_reusable_session(&key) {
        return Ok(session);
    }

    let gate = session_creation_gate(&key);
    let _guard = gate.lock().await;
    if let Some(session) = find_reusable_session(&key) {
        return Ok(session);
    }
    let telemetry = super::pool_metrics::telemetry("anytls");
    telemetry.record_miss();
    let transport = connect()
        .await
        .inspect_err(|_| telemetry.record_failure(super::pool_metrics::PoolFailure::Connect))?;
    let session = Session::from_raw(transport, password)
        .await
        .inspect_err(|_| telemetry.record_failure(super::pool_metrics::PoolFailure::Protocol))?;
    let reservation = session
        .try_reserve_stream()
        .context("reserve new chained AnyTLS session capacity")
        .inspect_err(|_| telemetry.record_failure(super::pool_metrics::PoolFailure::Capacity))?;
    store_session(key, &session);
    telemetry.record_created();
    Ok((session, reservation))
}

fn find_reusable_session(key: &PoolKey) -> Option<(Arc<Session>, StreamReservation)> {
    let mut map = session_pool().lock().unwrap();
    map.retain(|_, sessions| {
        sessions.retain(|pooled| {
            pooled.session.alive()
                && (pooled.session.stream_count() > 0
                    || pooled.session.idle_for() <= SESSION_IDLE_TTL)
        });
        !sessions.is_empty()
    });
    let list = map.entry(key.clone()).or_default();
    for pooled in list.iter_mut().rev() {
        if let Some(reservation) = pooled.session.try_reserve_stream() {
            let session = Arc::clone(&pooled.session);
            super::pool_metrics::telemetry("anytls").record_reuse();
            sync_pool_metrics(&map);
            return Some((session, reservation));
        }
    }
    sync_pool_metrics(&map);
    None
}

fn store_session(key: PoolKey, session: &Arc<Session>) {
    let telemetry = super::pool_metrics::telemetry("anytls");
    let mut map = session_pool().lock().unwrap();
    if !map.contains_key(&key)
        && map.len() >= MAX_POOL_KEYS
        && let Some(evicted) = map
            .iter()
            .max_by_key(|(_, sessions)| {
                let all_idle = sessions
                    .iter()
                    .all(|pooled| pooled.session.stream_count() == 0);
                let key_idle = sessions
                    .iter()
                    .map(|pooled| pooled.session.idle_for())
                    .min()
                    .unwrap_or(SESSION_IDLE_TTL);
                (all_idle, key_idle)
            })
            .map(|(candidate, _)| candidate.clone())
    {
        map.remove(&evicted);
        telemetry.record_eviction();
    }
    let sessions = map.entry(key).or_default();
    while sessions.len() >= MAX_SESSIONS_PER_KEY {
        sessions.remove(0);
        telemetry.record_eviction();
    }
    sessions.push(PooledSession {
        session: Arc::clone(session),
    });
    sync_pool_metrics(&map);
}

fn sync_pool_metrics(map: &HashMap<PoolKey, Vec<PooledSession>>) {
    let sessions = map.values().map(Vec::len).sum();
    let active = map
        .values()
        .flatten()
        .filter(|pooled| pooled.session.stream_count() > 0)
        .count();
    super::pool_metrics::telemetry("anytls").set_current(map.len(), sessions, active);
}

pub(crate) fn clear_reused_transport_scopes(prefix: &str) {
    let mut map = session_pool().lock().unwrap();
    map.retain(|key, _| !key.transport_scope.starts_with(prefix));
    sync_pool_metrics(&map);
}

// ---------------------------------------------------------------------------
// Session (shared TLS + demux)
// ---------------------------------------------------------------------------

enum StreamMsg {
    Data(InboundFrame),
    Fin,
    Err(String),
}

struct InboundFrame {
    data: Vec<u8>,
    _session_permit: OwnedSemaphorePermit,
}

struct StreamReservation {
    active: Arc<AtomicUsize>,
    last_used: Arc<Mutex<Instant>>,
}

impl Drop for StreamReservation {
    fn drop(&mut self) {
        if let Ok(mut last_used) = self.last_used.lock() {
            *last_used = Instant::now();
        }
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

struct StreamEntry {
    tx: mpsc::Sender<StreamMsg>,
    close_reason: Arc<Mutex<Option<String>>>,
    _reservation: StreamReservation,
}

struct PendingOpen {
    tx: oneshot::Sender<Result<()>>,
}

/// Serialised session write path with permit-based backpressure.
///
/// Every queued frame carries its semaphore permit; the permit is only
/// released after the writer task has flushed the frame to the socket, so
/// at most `WRITE_QUEUE_FRAMES` frames can be in flight or queued.
#[derive(Clone)]
struct WritePipe {
    tx: mpsc::UnboundedSender<(OwnedSemaphorePermit, Vec<u8>)>,
    permits: Arc<Semaphore>,
    /// Wakers of streams parked on a full queue; the writer task wakes them
    /// whenever it flushes a frame and frees a permit.
    waiters: Arc<Mutex<Vec<Waker>>>,
    write_dead: Arc<AtomicBool>,
}

impl WritePipe {
    /// Queues a data frame, waiting for queue capacity so a slow upstream
    /// applies backpressure to the writers instead of growing memory.
    async fn send_frame(&self, cmd: u8, sid: u32, data: &[u8]) -> Result<()> {
        if self.write_dead.load(Ordering::Relaxed) {
            bail!("anytls write closed");
        }
        if data.len() > u16::MAX as usize {
            bail!("anytls frame too large");
        }
        let permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| anyhow::anyhow!("anytls write closed"))?;
        self.tx
            .send((permit, build_frame(cmd, sid, data)))
            .map_err(|_| anyhow::anyhow!("anytls write closed"))?;
        Ok(())
    }

    /// Best-effort queue for control frames from synchronous contexts
    /// (heartbeats, FIN on drop).
    fn try_control_frame(&self, cmd: u8, sid: u32, data: &[u8]) -> Result<()> {
        if self.write_dead.load(Ordering::Relaxed) {
            bail!("anytls write closed");
        }
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!("anytls write queue full"))?;
        self.tx
            .send((permit, build_frame(cmd, sid, data)))
            .map_err(|_| anyhow::anyhow!("anytls write closed"))?;
        Ok(())
    }

    /// Register interest in freed permits, then re-check capacity. Registering
    /// before re-checking keeps the writer's wake-up from racing past us.
    fn park(&self, cx: &TaskContext<'_>) {
        if let Ok(mut waiters) = self.waiters.lock() {
            waiters.push(cx.waker().clone());
        }
    }

    fn wake_waiters(waiters: &Mutex<Vec<Waker>>) {
        if let Ok(mut waiters) = waiters.lock() {
            for waker in waiters.drain(..) {
                waker.wake();
            }
        }
    }
}

fn build_frame(cmd: u8, sid: u32, data: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(7 + data.len());
    frame.push(cmd);
    frame.extend_from_slice(&sid.to_be_bytes());
    frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
    frame.extend_from_slice(data);
    frame
}

struct Session {
    /// Serialised write path with backpressure (full wire frames).
    write: WritePipe,
    next_sid: AtomicU32,
    active: Arc<AtomicUsize>,
    last_used: Arc<Mutex<Instant>>,
    dead: Arc<AtomicBool>,
    streams: Arc<Mutex<HashMap<u32, StreamEntry>>>,
    pending: Arc<Mutex<HashMap<u32, PendingOpen>>>,
    reader: tokio::task::JoinHandle<()>,
    writer: tokio::task::JoinHandle<()>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.reader.abort();
        self.writer.abort();
    }
}

impl Session {
    #[allow(clippy::too_many_arguments)] // connection parameters mirror common TLS settings
    async fn connect(
        server: &str,
        port: u16,
        password: &str,
        sni: Option<&str>,
        skip_cert_verify: bool,
        server_cert_fingerprint_sha256: Option<[u8; 32]>,
        alpn: &[String],
        verify_name: Option<&str>,
        client_identity: Option<&TlsClientIdentity>,
        opts: crate::runtime::outbound::DialOptions,
    ) -> Result<Arc<Self>> {
        let tcp = crate::runtime::outbound::tcp_connect(server, port, opts)
            .await
            .with_context(|| format!("anytls connect {server}:{port}"))?;
        let (server_name, _) = crate::runtime::outbound::trojan::resolve_sni(server, sni);
        let tls = crate::runtime::outbound::trojan::wrap_tls_stream_proxy_configured_with_identity(
            AnyStream::new(tcp),
            server,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            verify_name,
            client_identity,
        )
        .await
        .with_context(|| format!("anytls TLS to {server_name}"))?;
        Self::from_raw(tls, password).await
    }

    async fn from_raw(mut stream: AnyStream, password: &str) -> Result<Arc<Self>> {
        // Auth + settings on the still-unified stream
        auth_and_settings(&mut stream, password).await?;

        let (mut rd, mut wr) = tokio::io::split(stream);
        let (write_tx, mut write_rx) = mpsc::unbounded_channel::<(OwnedSemaphorePermit, Vec<u8>)>();
        let write_dead = Arc::new(AtomicBool::new(false));
        let write = WritePipe {
            tx: write_tx,
            permits: Arc::new(Semaphore::new(WRITE_QUEUE_FRAMES as usize)),
            waiters: Arc::new(Mutex::new(Vec::new())),
            write_dead: write_dead.clone(),
        };
        let write_dead_w = write_dead.clone();
        let write_waiters = Arc::clone(&write.waiters);

        let writer = tokio::spawn(async move {
            while let Some((permit, buf)) = write_rx.recv().await {
                let failed = wr.write_all(&buf).await.is_err();
                // Release the queue slot only once the frame has reached the
                // socket, then let parked writers compete for the freed slot.
                drop(permit);
                WritePipe::wake_waiters(&write_waiters);
                if failed {
                    write_dead_w.store(true, Ordering::Relaxed);
                    break;
                }
            }
            WritePipe::wake_waiters(&write_waiters);
            let _ = wr.shutdown().await;
        });

        let streams = Arc::new(Mutex::new(HashMap::new()));
        let pending = Arc::new(Mutex::new(HashMap::new()));
        let active = Arc::new(AtomicUsize::new(0));
        let last_used = Arc::new(Mutex::new(Instant::now()));
        let read_permits = Arc::new(Semaphore::new(READ_QUEUE_FRAMES_PER_SESSION));
        let dead = Arc::new(AtomicBool::new(false));

        let streams_r = streams.clone();
        let pending_r = pending.clone();
        let read_permits_r = read_permits.clone();
        let dead_r = dead.clone();
        let write_r = write.clone();

        let reader = tokio::spawn(async move {
            let dispatch_state = DispatchState {
                streams: &streams_r,
                pending: &pending_r,
                read_permits: &read_permits_r,
                write: &write_r,
            };
            loop {
                match read_frame(&mut rd).await {
                    Ok((cmd, sid, data)) => {
                        if let Err(e) = dispatch(cmd, sid, data, &dispatch_state).await {
                            debug!(error = %e, "anytls dispatch");
                            if e.to_string().contains("alert") {
                                break;
                            }
                        }
                    }
                    Err(e) => {
                        debug!(error = %e, "anytls reader stop");
                        break;
                    }
                }
            }
            dead_r.store(true, Ordering::Relaxed);
            if let Ok(mut p) = pending_r.lock() {
                for (_, pend) in p.drain() {
                    let _ = pend.tx.send(Err(anyhow::anyhow!("anytls session closed")));
                }
            }
            if let Ok(mut s) = streams_r.lock() {
                for (_, ent) in s.drain() {
                    if let Ok(mut reason) = ent.close_reason.lock() {
                        *reason = Some("session closed".into());
                    }
                    let _ = ent.tx.try_send(StreamMsg::Err("session closed".into()));
                }
            }
        });

        Ok(Arc::new(Self {
            write,
            next_sid: AtomicU32::new(1),
            active,
            last_used,
            dead,
            streams,
            pending,
            reader,
            writer,
        }))
    }

    fn alive(&self) -> bool {
        !self.dead.load(Ordering::Relaxed) && !self.write.write_dead.load(Ordering::Relaxed)
    }

    fn stream_count(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    fn idle_for(&self) -> Duration {
        self.last_used
            .lock()
            .map(|last_used| last_used.elapsed())
            .unwrap_or(SESSION_IDLE_TTL)
    }

    fn try_reserve_stream(&self) -> Option<StreamReservation> {
        let mut active = self.active.load(Ordering::Acquire);
        loop {
            if active >= MAX_STREAMS_PER_SESSION {
                return None;
            }
            match self.active.compare_exchange_weak(
                active,
                active + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(StreamReservation {
                        active: Arc::clone(&self.active),
                        last_used: Arc::clone(&self.last_used),
                    });
                }
                Err(current) => active = current,
            }
        }
    }

    async fn open_stream(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        open_timeout: Duration,
        reservation: StreamReservation,
    ) -> Result<MuxStream> {
        self.open_stream_with_early_data(host, port, &[], open_timeout, reservation)
            .await
    }

    async fn open_uot_stream(
        self: &Arc<Self>,
        open_timeout: Duration,
        reservation: StreamReservation,
    ) -> Result<MuxStream> {
        let request = encode_uot_request();
        self.open_stream_with_early_data(UOT_V2_MAGIC_HOST, 0, &request, open_timeout, reservation)
            .await
    }

    async fn open_stream_with_early_data(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        early_data: &[u8],
        open_timeout: Duration,
        reservation: StreamReservation,
    ) -> Result<MuxStream> {
        if !self.alive() {
            bail!("anytls session dead");
        }

        let mut addr = Vec::new();
        append_socks_addr(&mut addr, host, port)?;
        addr.extend_from_slice(early_data);

        // Allocate stream id (skip 0)
        let sid = loop {
            let id = self.next_sid.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                break id;
            }
        };

        let (data_tx, data_rx) = mpsc::channel(READ_QUEUE_FRAMES_PER_STREAM);
        let close_reason = Arc::new(Mutex::new(None));
        let (ack_tx, ack_rx) = oneshot::channel();

        {
            let mut streams = self.streams.lock().unwrap();
            streams.insert(
                sid,
                StreamEntry {
                    tx: data_tx,
                    close_reason: close_reason.clone(),
                    _reservation: reservation,
                },
            );
        }
        {
            let mut pending = self.pending.lock().unwrap();
            pending.insert(sid, PendingOpen { tx: ack_tx });
        }
        // v2 servers only send SYNACK after reading the SocksAddr and dialing
        // the target (HandshakeSuccess). Waiting for SYNACK before the address
        // deadlocks for ~8s and makes probes always hit the test timeout.
        // Order must match anytls-go: SYN → PSH(SocksAddr) → wait SYNACK.
        if let Err(error) = self.write.send_frame(CMD_SYN, sid, &[]).await {
            self.unregister(sid);
            return Err(error);
        }
        if let Err(error) = self.write.send_frame(CMD_PSH, sid, &addr).await {
            self.unregister(sid);
            return Err(error);
        }

        // Wait for SYNACK (v2) with timeout; v1 servers may never send one.
        // Early PSH from the remote also completes this wait (see dispatch).
        match tokio::time::timeout(open_timeout, ack_rx).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(e))) => {
                self.unregister(sid);
                return Err(e);
            }
            Ok(Err(_)) => {
                self.unregister(sid);
                bail!("anytls SYNACK cancelled");
            }
            Err(_) => {
                // timeout — optimistic continue (v1)
                let _ = self.pending.lock().unwrap().remove(&sid);
            }
        }

        Ok(MuxStream {
            session: Arc::clone(self),
            sid,
            rx: data_rx,
            pending: None,
            pending_pos: 0,
            close_reason,
            write_off: 0,
            closed: false,
            fin_sent: false,
        })
    }

    fn unregister(&self, sid: u32) {
        let _ = self.streams.lock().unwrap().remove(&sid);
        let _ = self.pending.lock().unwrap().remove(&sid);
    }
}

struct DispatchState<'a> {
    streams: &'a Mutex<HashMap<u32, StreamEntry>>,
    pending: &'a Mutex<HashMap<u32, PendingOpen>>,
    read_permits: &'a Arc<Semaphore>,
    write: &'a WritePipe,
}

async fn dispatch(cmd: u8, sid: u32, data: Vec<u8>, state: &DispatchState<'_>) -> Result<()> {
    match cmd {
        CMD_WASTE => Ok(()),
        CMD_HEART_REQ => {
            let _ = state.write.try_control_frame(CMD_HEART_RESP, sid, &[]);
            Ok(())
        }
        CMD_ALERT => {
            let msg = String::from_utf8_lossy(&data).into_owned();
            if let Ok(mut s) = state.streams.lock() {
                for (_, ent) in s.drain() {
                    if let Ok(mut reason) = ent.close_reason.lock() {
                        *reason = Some(msg.clone());
                    }
                    let _ = ent.tx.try_send(StreamMsg::Err(msg.clone()));
                }
            }
            bail!("anytls alert: {msg}");
        }
        CMD_SYNACK => {
            if let Ok(mut p) = state.pending.lock()
                && let Some(pend) = p.remove(&sid)
            {
                if data.is_empty() {
                    let _ = pend.tx.send(Ok(()));
                } else {
                    let _ = pend.tx.send(Err(anyhow::anyhow!(
                        "anytls SYNACK error: {}",
                        String::from_utf8_lossy(&data)
                    )));
                }
            }
            Ok(())
        }
        CMD_SETTINGS | CMD_SERVER_SETTINGS => Ok(()),
        CMD_PSH => {
            // Early data can substitute for SYNACK on v1 servers
            if let Ok(mut p) = state.pending.lock()
                && let Some(pend) = p.remove(&sid)
            {
                let _ = pend.tx.send(Ok(()));
            }
            let Some(tx) = state
                .streams
                .lock()
                .ok()
                .and_then(|s| s.get(&sid).map(|entry| entry.tx.clone()))
            else {
                return Ok(());
            };
            // Dropping a full frame would corrupt the logical byte stream.
            // Since the protocol has no receive-window update or stream reset,
            // lossless bounded-memory handling must backpressure shared input.
            let permit = state
                .read_permits
                .clone()
                .acquire_owned()
                .await
                .context("anytls inbound session queue closed")?;
            if tx
                .send(StreamMsg::Data(InboundFrame {
                    data,
                    _session_permit: permit,
                }))
                .await
                .is_err()
            {
                close_stream(sid, None, state.streams, state.pending);
            }
            Ok(())
        }
        CMD_FIN => {
            let tx = state
                .streams
                .lock()
                .ok()
                .and_then(|s| s.get(&sid).map(|entry| entry.tx.clone()));
            if let Some(tx) = tx
                && tx.send(StreamMsg::Fin).await.is_err()
            {
                close_stream(sid, None, state.streams, state.pending);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn close_stream(
    sid: u32,
    reason: Option<&str>,
    streams: &Mutex<HashMap<u32, StreamEntry>>,
    pending: &Mutex<HashMap<u32, PendingOpen>>,
) {
    let entry = streams.lock().ok().and_then(|mut s| s.remove(&sid));
    if let Some(entry) = entry
        && let Some(reason) = reason
        && let Ok(mut close_reason) = entry.close_reason.lock()
    {
        *close_reason = Some(reason.to_string());
    }
    if let Ok(mut pending) = pending.lock()
        && let Some(open) = pending.remove(&sid)
    {
        let message = reason.unwrap_or("anytls stream closed");
        let _ = open.tx.send(Err(anyhow::anyhow!(message.to_string())));
    }
}

// ---------------------------------------------------------------------------
// Mux stream (one logical connection)
// ---------------------------------------------------------------------------

struct MuxStream {
    session: Arc<Session>,
    sid: u32,
    rx: mpsc::Receiver<StreamMsg>,
    pending: Option<InboundFrame>,
    pending_pos: usize,
    close_reason: Arc<Mutex<Option<String>>>,
    /// Resumption offset into the current write buffer when the session
    /// write queue applied backpressure.
    write_off: usize,
    closed: bool,
    fin_sent: bool,
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        if !self.fin_sent {
            let _ = self.session.write.try_control_frame(CMD_FIN, self.sid, &[]);
            self.fin_sent = true;
        }
        self.session.unregister(self.sid);
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if let Some(frame) = self.pending.as_ref()
                && self.pending_pos < frame.data.len()
            {
                let frame_len = frame.data.len();
                let end = (self.pending_pos + buf.remaining()).min(frame_len);
                buf.put_slice(&frame.data[self.pending_pos..end]);
                self.pending_pos = end;
                if self.pending_pos >= frame_len {
                    self.pending = None;
                    self.pending_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.closed {
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut self.rx).poll_recv(cx) {
                Poll::Ready(Some(StreamMsg::Data(frame))) => {
                    if frame.data.is_empty() {
                        continue;
                    }
                    self.pending = Some(frame);
                    self.pending_pos = 0;
                }
                Poll::Ready(Some(StreamMsg::Fin)) => {
                    self.closed = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(StreamMsg::Err(e))) => {
                    self.closed = true;
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, e)));
                }
                Poll::Ready(None) => {
                    self.closed = true;
                    let reason = self
                        .close_reason
                        .lock()
                        .ok()
                        .and_then(|reason| reason.clone());
                    return match reason {
                        Some(reason) => {
                            Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, reason)))
                        }
                        None => Poll::Ready(Ok(())),
                    };
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed || self.fin_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls stream closed",
            )));
        }
        if !self.session.alive() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls session dead",
            )));
        }
        let mut off = self.write_off;
        while off < buf.len() {
            let end = (off + 0xFFFF).min(buf.len());
            let frames = u32::try_from((end - off).div_ceil(0xFFFF)).unwrap_or(1);
            let pipe = self.session.write.clone();
            match pipe.permits.clone().try_acquire_many_owned(frames) {
                Ok(permit) => {
                    let frame = build_frame(CMD_PSH, self.sid, &buf[off..end]);
                    if self.session.write.tx.send((permit, frame)).is_err() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "anytls write closed",
                        )));
                    }
                    off = end;
                }
                Err(_) => {
                    // Queue is full: register before re-checking capacity so a
                    // concurrent permit release cannot lose the wake-up, then
                    // let a slow upstream apply backpressure instead of letting
                    // queued frames grow without bound.
                    pipe.park(cx);
                    if let Ok(permit) = pipe.permits.clone().try_acquire_many_owned(frames) {
                        let frame = build_frame(CMD_PSH, self.sid, &buf[off..end]);
                        if self.session.write.tx.send((permit, frame)).is_err() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "anytls write closed",
                            )));
                        }
                        off = end;
                        continue;
                    }
                    self.write_off = off;
                    return Poll::Pending;
                }
            }
        }
        self.write_off = 0;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if !self.fin_sent {
            let _ = self.session.write.try_control_frame(CMD_FIN, self.sid, &[]);
            self.fin_sent = true;
            self.closed = true;
        }
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------------
// Wire helpers
// ---------------------------------------------------------------------------

/// Default padding scheme from anytls-go (`proxy/padding/padding.go`).
/// MD5 of the exact bytes (including newlines) is `75cff2ad89aadf5e257059ee571ebe11`.
const DEFAULT_PADDING_MD5: &str = "75cff2ad89aadf5e257059ee571ebe11";

async fn auth_and_settings(stream: &mut AnyStream, password: &str) -> Result<()> {
    let hash = Sha256::digest(password.as_bytes());
    let mut pad = [0u8; 30];
    rand::rng().fill_bytes(&mut pad);
    let mut auth = Vec::with_capacity(32 + 2 + pad.len());
    auth.extend_from_slice(&hash);
    auth.extend_from_slice(&(pad.len() as u16).to_be_bytes());
    auth.extend_from_slice(&pad);
    stream.write_all(&auth).await?;

    // padding-md5 must match the client's current scheme so the server can
    // skip (or send) cmdUpdatePaddingScheme. Zeroes forced a scheme push on
    // every session and mis-advertised client behaviour.
    let version = env!("CARGO_PKG_VERSION");
    let settings = format!("v=2\nclient=spike/{version}\npadding-md5={DEFAULT_PADDING_MD5}\n");
    let settings = settings.as_bytes();
    let mut hdr = [0u8; 7];
    hdr[0] = CMD_SETTINGS;
    hdr[5..7].copy_from_slice(&(settings.len() as u16).to_be_bytes());
    stream.write_all(&hdr).await?;
    stream.write_all(settings).await?;
    Ok(())
}

async fn read_frame(stream: &mut (impl AsyncReadExt + Unpin)) -> Result<(u8, u32, Vec<u8>)> {
    let mut hdr = [0u8; 7];
    stream.read_exact(&mut hdr).await?;
    let cmd = hdr[0];
    let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
    let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
    let mut data = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut data).await?;
    }
    Ok((cmd, sid, data))
}

fn append_socks_addr(out: &mut Vec<u8>, host: &str, port: u16) -> Result<()> {
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else {
        let b = host.as_bytes();
        if b.len() > 255 {
            bail!("hostname too long");
        }
        out.push(0x03);
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

/// UoT v2 request: packet mode (`isConnect=false`) followed by an ignored
/// standard SOCKS address. The server binds one UDP socket for the stream and
/// reads the actual destination from every packet frame.
fn encode_uot_request() -> Vec<u8> {
    vec![0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
}

/// Encode one sing-box UDP-over-TCP v2 packet in packet mode.
pub(crate) fn encode_uot_datagram(host: &str, port: u16, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > u16::MAX as usize {
        bail!("AnyTLS UoT datagram is too large");
    }
    let mut frame = Vec::with_capacity(1 + 16 + 2 + 2 + payload.len());
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        frame.push(0x00);
        frame.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        frame.push(0x01);
        frame.extend_from_slice(&ip.octets());
    } else {
        let host = host.as_bytes();
        if host.len() > u8::MAX as usize {
            bail!("AnyTLS UoT hostname is too long");
        }
        frame.push(0x02);
        frame.push(host.len() as u8);
        frame.extend_from_slice(host);
    }
    frame.extend_from_slice(&port.to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Read one complete sing-box UDP-over-TCP v2 packet in packet mode.
pub(crate) async fn read_uot_datagram(
    reader: &mut (impl AsyncRead + Unpin),
) -> Result<(String, u16, Vec<u8>)> {
    let family = reader.read_u8().await.context("read AnyTLS UoT family")?;
    let host = match family {
        0x00 => {
            let mut octets = [0_u8; 4];
            reader
                .read_exact(&mut octets)
                .await
                .context("read AnyTLS UoT IPv4 address")?;
            std::net::Ipv4Addr::from(octets).to_string()
        }
        0x01 => {
            let mut octets = [0_u8; 16];
            reader
                .read_exact(&mut octets)
                .await
                .context("read AnyTLS UoT IPv6 address")?;
            std::net::Ipv6Addr::from(octets).to_string()
        }
        0x02 => {
            let length = reader
                .read_u8()
                .await
                .context("read AnyTLS UoT hostname length")? as usize;
            let mut host = vec![0_u8; length];
            reader
                .read_exact(&mut host)
                .await
                .context("read AnyTLS UoT hostname")?;
            String::from_utf8(host).context("AnyTLS UoT hostname is not UTF-8")?
        }
        other => bail!("unsupported AnyTLS UoT address family {other:#04x}"),
    };
    let port = reader.read_u16().await.context("read AnyTLS UoT port")?;
    let length = reader
        .read_u16()
        .await
        .context("read AnyTLS UoT payload length")? as usize;
    let mut payload = vec![0_u8; length];
    reader
        .read_exact(&mut payload)
        .await
        .context("read AnyTLS UoT payload")?;
    Ok((host, port, payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn direct_pool_key(
        transport_scope: &str,
        options: crate::runtime::outbound::DialOptions,
    ) -> PoolKey {
        PoolKey {
            transport_scope: transport_scope.into(),
            server: "proxy.example.test".into(),
            port: 443,
            password: "mock-secret".into(),
            sni: None,
            skip_cert_verify: false,
            server_cert_fingerprint_sha256: None,
            alpn: vec!["h2".into()],
            verify_name: Some("proxy.example.test".into()),
            client_identity: None,
            physical_dial: Some(options.physical_identity()),
        }
    }

    #[test]
    fn direct_pool_identity_includes_scope_and_physical_dial() {
        let options = crate::runtime::outbound::DialOptions::default();
        let base = direct_pool_key("engine-a:generation-1", options);
        assert_ne!(base, direct_pool_key("engine-a:generation-2", options));
        let mut different_dial = options;
        different_dial.tfo = true;
        assert_ne!(
            base,
            direct_pool_key("engine-a:generation-1", different_dial)
        );
    }

    /// v2-like server: SYNACK only after SocksAddr (first PSH), matching anytls-go.
    async fn run_fake_anytls_server(mut stream: tokio::io::DuplexStream) {
        let mut authentication = [0u8; 64];
        stream.read_exact(&mut authentication).await.unwrap();
        let (command, _, _) = read_frame(&mut stream).await.unwrap();
        assert_eq!(command, CMD_SETTINGS);
        let mut waiting_for_addr: HashMap<u32, ()> = HashMap::new();
        while let Ok((command, sid, data)) = read_frame(&mut stream).await {
            match command {
                CMD_SYN => {
                    waiting_for_addr.insert(sid, ());
                }
                CMD_PSH if waiting_for_addr.remove(&sid).is_some() => {
                    // First PSH is SocksAddr; only then report stream open.
                    assert!(
                        !data.is_empty(),
                        "v2 server expects SocksAddr before SYNACK"
                    );
                    let mut ack = Vec::with_capacity(7);
                    ack.push(CMD_SYNACK);
                    ack.extend_from_slice(&sid.to_be_bytes());
                    ack.extend_from_slice(&0u16.to_be_bytes());
                    stream.write_all(&ack).await.unwrap();
                }
                _ => {}
            }
        }
    }

    #[tokio::test]
    async fn open_stream_sends_socks_addr_before_synack_wait() {
        // If the client waited for SYNACK before sending the address, this
        // would hang until the configured timeout. Completing quickly proves order.
        let (client, server) = tokio::io::duplex(4096);
        tokio::spawn(run_fake_anytls_server(server));
        let session = Session::from_raw(AnyStream::new(client), "secret")
            .await
            .unwrap();
        let reservation = session.try_reserve_stream().unwrap();
        let started = std::time::Instant::now();
        let stream = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            session.open_stream("example.com", 443, Duration::from_secs(2), reservation),
        )
        .await
        .expect("open_stream must not deadlock waiting for SYNACK before SocksAddr")
        .unwrap();
        assert!(started.elapsed() < std::time::Duration::from_millis(500));
        drop(stream);
    }

    #[tokio::test]
    async fn open_stream_uses_caller_synack_timeout_for_v1_servers() {
        let (client, mut server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut authentication = [0_u8; 64];
            server.read_exact(&mut authentication).await.unwrap();
            let (command, _, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(command, CMD_SETTINGS);
            let (command, sid, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(command, CMD_SYN);
            let (command, data_sid, data) = read_frame(&mut server).await.unwrap();
            assert_eq!(command, CMD_PSH);
            assert_eq!(data_sid, sid);
            assert!(!data.is_empty());
            tokio::time::sleep(Duration::from_secs(1)).await;
        });

        let session = Session::from_raw(AnyStream::new(client), "secret")
            .await
            .unwrap();
        let reservation = session.try_reserve_stream().unwrap();
        let started = Instant::now();
        let stream = tokio::time::timeout(
            Duration::from_millis(250),
            session.open_stream("example.com", 443, Duration::from_millis(20), reservation),
        )
        .await
        .expect("v1 compatibility wait must use the caller timeout")
        .unwrap();
        assert!(started.elapsed() < Duration::from_millis(250));
        drop(stream);
    }

    #[tokio::test]
    async fn dropping_session_closes_transport_halves() {
        let (client, mut server) = tokio::io::duplex(4096);
        let session = Session::from_raw(AnyStream::new(client), "secret")
            .await
            .unwrap();

        drop(session);

        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), server.read_to_end(&mut wire))
            .await
            .expect("dropping the session must stop its transport tasks")
            .unwrap();
        assert!(!wire.is_empty());
    }

    #[tokio::test]
    async fn uot_request_is_early_data_before_synack_wait() {
        let (client, mut server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut authentication = [0_u8; 64];
            server.read_exact(&mut authentication).await.unwrap();
            let (command, _, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(command, CMD_SETTINGS);
            let (command, sid, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(command, CMD_SYN);
            let (command, data_sid, data) = read_frame(&mut server).await.unwrap();
            assert_eq!(command, CMD_PSH);
            assert_eq!(data_sid, sid);

            let mut expected = Vec::new();
            append_socks_addr(&mut expected, UOT_V2_MAGIC_HOST, 0).unwrap();
            expected.extend_from_slice(&encode_uot_request());
            assert_eq!(data, expected);

            server
                .write_all(&build_frame(CMD_SYNACK, sid, &[]))
                .await
                .unwrap();
        });

        let session = Session::from_raw(AnyStream::new(client), "secret")
            .await
            .unwrap();
        let reservation = session.try_reserve_stream().unwrap();
        tokio::time::timeout(
            std::time::Duration::from_millis(500),
            session.open_uot_stream(Duration::from_millis(500), reservation),
        )
        .await
        .expect("UoT open must not wait for the optimistic SYNACK timeout")
        .unwrap();
    }

    #[test]
    fn uot_datagram_encodes_packet_mode_address_families() {
        assert_eq!(
            encode_uot_datagram("192.0.2.1", 53, b"v4").unwrap(),
            [&[0x00, 192, 0, 2, 1, 0, 53, 0, 2], b"v4".as_slice(),].concat()
        );
        assert_eq!(
            encode_uot_datagram("dns.example.test", 5353, b"domain").unwrap(),
            [
                &[0x02, 16],
                b"dns.example.test".as_slice(),
                &[0x14, 0xe9, 0, 6],
                b"domain".as_slice(),
            ]
            .concat()
        );
        let ipv6 = encode_uot_datagram("2001:db8::1", 443, b"v6").unwrap();
        assert_eq!(ipv6[0], 0x01);
        assert_eq!(&ipv6[17..], &[0x01, 0xbb, 0, 2, b'v', b'6']);
    }

    #[tokio::test]
    async fn uot_datagram_reader_preserves_fragmented_packet_boundaries() {
        let first =
            encode_uot_datagram("echo.example.test", 9000, b"first").expect("encode first packet");
        let second =
            encode_uot_datagram("2001:db8::7", 9001, b"second").expect("encode second packet");
        let wire = [first, second].concat();
        let (mut writer, mut reader) = tokio::io::duplex(8);
        tokio::spawn(async move {
            for chunk in wire.chunks(3) {
                writer.write_all(chunk).await.unwrap();
            }
        });

        assert_eq!(
            read_uot_datagram(&mut reader).await.unwrap(),
            ("echo.example.test".to_string(), 9000, b"first".to_vec())
        );
        assert_eq!(
            read_uot_datagram(&mut reader).await.unwrap(),
            ("2001:db8::7".to_string(), 9001, b"second".to_vec())
        );
    }

    #[tokio::test]
    async fn uot_datagram_reader_rejects_unknown_address_family() {
        let mut input = &[0xff_u8][..];
        let error = read_uot_datagram(&mut input).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("unsupported AnyTLS UoT address family 0xff"),
            "{error:#}"
        );
    }

    #[test]
    fn socks_addr_domain() {
        let mut v = Vec::new();
        append_socks_addr(&mut v, "example.com", 443).unwrap();
        assert_eq!(v[0], 0x03);
        assert_eq!(v[1], 11);
    }

    #[test]
    fn frame_roundtrip_shape() {
        // SYN frame header only
        let mut frame = Vec::new();
        frame.push(CMD_SYN);
        frame.extend_from_slice(&1u32.to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(frame.len(), 7);
        assert_eq!(frame[0], CMD_SYN);
    }

    #[tokio::test]
    async fn chained_reuse_keeps_an_idle_session() {
        let connects = Arc::new(AtomicUsize::new(0));
        let scope = format!("test-{}", rand::random::<u64>());
        let first_connects = Arc::clone(&connects);
        let first = dial_anytls_over_reused(
            scope.clone(),
            "proxy.test",
            443,
            "secret",
            None,
            true,
            None,
            &[],
            None,
            None,
            "first.test",
            80,
            Duration::from_secs(1),
            move || async move {
                first_connects.fetch_add(1, Ordering::Relaxed);
                let (client, server) = tokio::io::duplex(4096);
                tokio::spawn(run_fake_anytls_server(server));
                Ok(AnyStream::new(client))
            },
        )
        .await
        .unwrap();
        drop(first);
        tokio::task::yield_now().await;

        let second_connects = Arc::clone(&connects);
        let second = dial_anytls_over_reused(
            scope,
            "proxy.test",
            443,
            "secret",
            None,
            true,
            None,
            &[],
            None,
            None,
            "second.test",
            443,
            Duration::from_secs(1),
            move || async move {
                second_connects.fetch_add(1, Ordering::Relaxed);
                let (client, server) = tokio::io::duplex(4096);
                tokio::spawn(run_fake_anytls_server(server));
                Ok(AnyStream::new(client))
            },
        )
        .await
        .unwrap();

        assert_eq!(connects.load(Ordering::Relaxed), 1);
        drop(second);
    }

    #[tokio::test]
    async fn inbound_backpressure_preserves_large_response_and_fin() {
        const FRAME_COUNT: usize = READ_QUEUE_FRAMES_PER_STREAM + 8;
        const FRAME_BYTES: usize = 1024;

        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut authentication = [0_u8; 64];
            server.read_exact(&mut authentication).await.unwrap();
            let (command, _, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(command, CMD_SETTINGS);
            let (command, sid, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(command, CMD_SYN);
            let (command, data_sid, data) = read_frame(&mut server).await.unwrap();
            assert_eq!(command, CMD_PSH);
            assert_eq!(data_sid, sid);
            assert!(!data.is_empty());

            server
                .write_all(&build_frame(CMD_SYNACK, sid, &[]))
                .await
                .unwrap();
            for index in 0..FRAME_COUNT {
                let payload = vec![index as u8; FRAME_BYTES];
                server
                    .write_all(&build_frame(CMD_PSH, sid, &payload))
                    .await
                    .unwrap();
            }
            server
                .write_all(&build_frame(CMD_FIN, sid, &[]))
                .await
                .unwrap();
        });

        let session = Session::from_raw(AnyStream::new(client), "secret")
            .await
            .unwrap();
        let reservation = session.try_reserve_stream().unwrap();
        let mut stream = session
            .open_stream(
                "large-response.example.test",
                443,
                Duration::from_secs(1),
                reservation,
            )
            .await
            .unwrap();

        // Let the server outrun the consumer and fill the per-stream queue.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut received))
            .await
            .expect("backpressured response must finish")
            .unwrap();
        server_task.await.unwrap();

        let expected = (0..FRAME_COUNT)
            .flat_map(|index| std::iter::repeat_n(index as u8, FRAME_BYTES))
            .collect::<Vec<_>>();
        assert_eq!(received, expected);
    }

    #[tokio::test]
    async fn inbound_stream_limit_backpressures_without_dropping_frames() {
        let (write_tx, _write_rx) = mpsc::unbounded_channel();
        let write = WritePipe {
            tx: write_tx,
            permits: Arc::new(Semaphore::new(4)),
            waiters: Arc::new(Mutex::new(Vec::new())),
            write_dead: Arc::new(AtomicBool::new(false)),
        };
        let streams = Mutex::new(HashMap::new());
        let pending = Mutex::new(HashMap::new());
        let active = Arc::new(AtomicUsize::new(1));
        let last_used = Arc::new(Mutex::new(Instant::now()));
        let read_permits = Arc::new(Semaphore::new(4));
        let close_reason = Arc::new(Mutex::new(None));
        let (tx, mut rx) = mpsc::channel(1);
        streams.lock().unwrap().insert(
            1,
            StreamEntry {
                tx,
                close_reason: close_reason.clone(),
                _reservation: StreamReservation {
                    active: Arc::clone(&active),
                    last_used: Arc::clone(&last_used),
                },
            },
        );
        let state = DispatchState {
            streams: &streams,
            pending: &pending,
            read_permits: &read_permits,
            write: &write,
        };

        dispatch(CMD_PSH, 1, vec![1], &state).await.unwrap();
        let mut second = Box::pin(dispatch(CMD_PSH, 1, vec![2], &state));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut second)
                .await
                .is_err(),
            "a full per-stream queue must apply backpressure"
        );
        assert!(streams.lock().unwrap().contains_key(&1));
        assert_eq!(active.load(Ordering::Relaxed), 1);
        assert!(close_reason.lock().unwrap().is_none());

        let StreamMsg::Data(first) = rx.recv().await.unwrap() else {
            panic!("expected first queued frame");
        };
        assert_eq!(first.data, [1]);
        drop(first);
        tokio::time::timeout(Duration::from_secs(1), &mut second)
            .await
            .expect("second frame must resume after capacity is released")
            .unwrap();
        drop(second);

        let mut fin = Box::pin(dispatch(CMD_FIN, 1, Vec::new(), &state));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut fin)
                .await
                .is_err(),
            "FIN must wait behind queued data"
        );
        let StreamMsg::Data(second) = rx.recv().await.unwrap() else {
            panic!("expected second queued frame");
        };
        assert_eq!(second.data, [2]);
        drop(second);
        tokio::time::timeout(Duration::from_secs(1), &mut fin)
            .await
            .expect("FIN must resume after queued data is consumed")
            .unwrap();
        drop(fin);
        assert!(matches!(rx.recv().await, Some(StreamMsg::Fin)));
    }

    #[tokio::test]
    async fn inbound_session_limit_backpressures_without_dropping_other_streams() {
        let (write_tx, _write_rx) = mpsc::unbounded_channel();
        let write = WritePipe {
            tx: write_tx,
            permits: Arc::new(Semaphore::new(4)),
            waiters: Arc::new(Mutex::new(Vec::new())),
            write_dead: Arc::new(AtomicBool::new(false)),
        };
        let streams = Mutex::new(HashMap::new());
        let pending = Mutex::new(HashMap::new());
        let active = Arc::new(AtomicUsize::new(2));
        let last_used = Arc::new(Mutex::new(Instant::now()));
        let read_permits = Arc::new(Semaphore::new(1));
        let first_reason = Arc::new(Mutex::new(None));
        let second_reason = Arc::new(Mutex::new(None));
        let (first_tx, mut first_rx) = mpsc::channel(1);
        let (second_tx, mut second_rx) = mpsc::channel(1);
        streams.lock().unwrap().insert(
            1,
            StreamEntry {
                tx: first_tx,
                close_reason: first_reason,
                _reservation: StreamReservation {
                    active: Arc::clone(&active),
                    last_used: Arc::clone(&last_used),
                },
            },
        );
        streams.lock().unwrap().insert(
            2,
            StreamEntry {
                tx: second_tx,
                close_reason: second_reason.clone(),
                _reservation: StreamReservation {
                    active: Arc::clone(&active),
                    last_used: Arc::clone(&last_used),
                },
            },
        );
        let state = DispatchState {
            streams: &streams,
            pending: &pending,
            read_permits: &read_permits,
            write: &write,
        };

        dispatch(CMD_PSH, 1, vec![1], &state).await.unwrap();
        let mut second = Box::pin(dispatch(CMD_PSH, 2, vec![2], &state));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut second)
                .await
                .is_err(),
            "a full session queue must apply backpressure"
        );

        assert!(streams.lock().unwrap().contains_key(&1));
        assert!(streams.lock().unwrap().contains_key(&2));
        assert_eq!(active.load(Ordering::Relaxed), 2);
        assert!(second_reason.lock().unwrap().is_none());
        let StreamMsg::Data(first) = first_rx.recv().await.unwrap() else {
            panic!("expected first-stream data");
        };
        assert_eq!(first.data, [1]);
        drop(first);
        tokio::time::timeout(Duration::from_secs(1), &mut second)
            .await
            .expect("second stream must resume after session capacity is released")
            .unwrap();
        drop(second);
        let StreamMsg::Data(second) = second_rx.recv().await.unwrap() else {
            panic!("expected second-stream data");
        };
        assert_eq!(second.data, [2]);
    }

    #[tokio::test]
    async fn write_queue_permits_are_held_until_the_writer_drains() {
        let (tx, mut rx) = mpsc::unbounded_channel::<(OwnedSemaphorePermit, Vec<u8>)>();
        let pipe = WritePipe {
            tx,
            permits: Arc::new(Semaphore::new(4)),
            waiters: Arc::new(Mutex::new(Vec::new())),
            write_dead: Arc::new(AtomicBool::new(false)),
        };

        for _ in 0..4 {
            pipe.send_frame(CMD_PSH, 1, &[0xA5; 16]).await.unwrap();
        }
        // All permits are parked in the queue; the next frame must wait.
        assert!(pipe.permits.try_acquire().is_err());
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(50),
                pipe.send_frame(CMD_PSH, 1, &[0xA5; 16]),
            )
            .await
            .is_err(),
            "send_frame must block while the queue holds every permit"
        );

        // Simulate the writer flushing one frame: the permit comes back.
        let (permit, _frame) = rx.recv().await.unwrap();
        drop(permit);
        pipe.send_frame(CMD_PSH, 1, &[0xA5; 16]).await.unwrap();
    }
}
