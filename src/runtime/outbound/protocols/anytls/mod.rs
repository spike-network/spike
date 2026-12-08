//! AnyTLS client wrappers and the core-owned session pool.

use crate::runtime::transport::tls::{
    TlsClientIdentity, TlsSettings, wrap_tls_stream_proxy_configured_with_identity,
};
use anyhow::{Context, Result};
use spike_anytls::{AnyTlsOpenError, Session, StreamReservation};
pub use spike_anytls::{encode_uot_datagram, read_uot_datagram};
use spike_transport::AnyStream;
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;

const MAX_POOL_KEYS: usize = 128;
const MAX_SESSIONS_PER_KEY: usize = 16;
const SESSION_IDLE_TTL: Duration = Duration::from_secs(300);
const LIVENESS_PROBE_MAX_TIMEOUT: Duration = Duration::from_secs(2);

async fn should_retry_reused_open(
    session: &Session,
    error: &AnyTlsOpenError,
    open_timeout: Duration,
) -> bool {
    match error {
        AnyTlsOpenError::InvalidRequest(_) | AnyTlsOpenError::Rejected(_) => false,
        AnyTlsOpenError::SynAckTimeout => {
            !session.alive()
                || !session
                    .probe_liveness(open_timeout.min(LIVENESS_PROBE_MAX_TIMEOUT))
                    .await
        }
        AnyTlsOpenError::Transport(_) => true,
    }
}

/// An AnyTLS server, its optional CDN carrier, and the inner TLS settings.
#[derive(Clone, Copy, Debug)]
pub struct AnyTlsEndpoint<'a> {
    pub server: &'a str,
    pub port: u16,
    pub password: &'a str,
    pub cdn: Option<&'a crate::profile::AnyTlsCdn>,
    /// Inner TLS. The CDN outer layer never inherits these options.
    pub tls: TlsSettings<'a>,
}

/// Apply the same carrier to physical dials and arbitrary underlying streams.
/// Outer TLS always verifies the CDN host, without inheriting inner TLS options.
pub(crate) async fn wrap_carrier(
    stream: AnyStream,
    endpoint: &AnyTlsEndpoint<'_>,
    timeout: Duration,
) -> Result<AnyStream> {
    let endpoint = *endpoint;
    tokio::time::timeout(
        timeout,
        wrap_carrier_using(
            stream,
            endpoint.port,
            endpoint.cdn,
            |stream, outer| async move {
                if outer {
                    let cdn = endpoint.cdn.context("AnyTLS missing CDN carrier")?;
                    wrap_tls_stream_proxy_configured_with_identity(
                        stream,
                        &cdn.host,
                        TlsSettings {
                            sni: Some(&cdn.host),
                            alpn: &["http/1.1".into()],
                            // The CDN handshake is the one visible on the path.
                            client_fingerprint: endpoint.tls.client_fingerprint,
                            ..TlsSettings::default()
                        },
                    )
                    .await
                } else {
                    wrap_tls_stream_proxy_configured_with_identity(
                        stream,
                        endpoint.server,
                        endpoint.tls,
                    )
                    .await
                }
            },
        ),
    )
    .await
    .context("AnyTLS carrier handshake timed out")?
}

async fn wrap_carrier_using<F, Fut>(
    mut stream: AnyStream,
    port: u16,
    cdn: Option<&crate::profile::AnyTlsCdn>,
    mut tls: F,
) -> Result<AnyStream>
where
    F: FnMut(AnyStream, bool) -> Fut,
    Fut: Future<Output = Result<AnyStream>>,
{
    if let Some(cdn) = cdn {
        stream = tls(stream, true).await.context("AnyTLS CDN outer TLS")?;
        // Host is exactly the original CDN hostname, even on a non-default port.
        stream = super::ws::upgrade_websocket(
            stream,
            &cdn.host,
            port,
            &cdn.path,
            &[["Host".into(), cdn.host.clone()]],
        )
        .await
        .context("AnyTLS CDN WebSocket upgrade")?;
    }
    tls(stream, false).await.context("AnyTLS inner TLS")
}

/// Dial AnyTLS and open a tunnel to `target_host:target_port`.
///
/// When `reuse` is true, multiplexed sessions are pooled so concurrent dials
/// share TLS connections. Core owns the physical dial, TLS configuration, and
/// pool key; the protocol crate owns the authenticated session.
pub async fn dial_anytls(
    endpoint: &AnyTlsEndpoint<'_>,
    transport_scope: &str,
    reuse: bool,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let key = PoolKey::new(
        endpoint,
        transport_scope.to_string(),
        Some(opts.physical_identity()),
    );
    if !reuse {
        let session = connect_anytls(&key.endpoint(), opts).await?;
        let reservation = session
            .try_reserve_stream()
            .context("reserve AnyTLS stream capacity")?;
        let stream = session
            .open_stream(target_host, target_port, opts.timeout, reservation)
            .await?;
        return Ok(AnyStream::new(stream));
    }
    let (session, reservation, reused) = get_or_create_session(&key, opts).await?;
    match session
        .open_stream(target_host, target_port, opts.timeout, reservation)
        .await
    {
        Ok(stream) => Ok(AnyStream::new(stream)),
        Err(first_error) => {
            if reused && should_retry_reused_open(&session, &first_error, opts.timeout).await {
                remove_session(&key, &session);
                async {
                    let (fresh, reservation) = create_direct_session(&key, opts).await?;
                    let stream = fresh
                        .open_stream(target_host, target_port, opts.timeout, reservation)
                        .await?;
                    Ok::<_, anyhow::Error>(AnyStream::new(stream))
                }
                .await
                .with_context(|| format!("after reused session open failed: {first_error:#}"))
            } else {
                if !session.alive() {
                    remove_session(&key, &session);
                }
                Err(first_error.into())
            }
        }
    }
}

/// Dial AnyTLS and open a UDP-over-TCP v2 packet stream.
///
/// The UoT request is sent together with the logical stream destination.
/// The peer waits for that request before reporting handshake success, so
/// sending it as early data avoids the TCP-oriented SYNACK wait timing out.
pub(crate) async fn dial_anytls_udp(
    endpoint: &AnyTlsEndpoint<'_>,
    transport_scope: &str,
    reuse: bool,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let key = PoolKey::new(
        endpoint,
        transport_scope.to_string(),
        Some(opts.physical_identity()),
    );
    if !reuse {
        let session = connect_anytls(&key.endpoint(), opts).await?;
        let reservation = session
            .try_reserve_stream()
            .context("reserve AnyTLS UoT stream capacity")?;
        return Ok(AnyStream::new(
            session.open_uot_stream(opts.timeout, reservation).await?,
        ));
    }
    let (session, reservation, reused) = get_or_create_session(&key, opts).await?;
    match session.open_uot_stream(opts.timeout, reservation).await {
        Ok(stream) => Ok(AnyStream::new(stream)),
        Err(first_error) => {
            if reused && should_retry_reused_open(&session, &first_error, opts.timeout).await {
                remove_session(&key, &session);
                async {
                    let (fresh, reservation) = create_direct_session(&key, opts).await?;
                    Ok::<_, anyhow::Error>(AnyStream::new(
                        fresh.open_uot_stream(opts.timeout, reservation).await?,
                    ))
                }
                .await
                .with_context(|| format!("after reused session open failed: {first_error:#}"))
            } else {
                if !session.alive() {
                    remove_session(&key, &session);
                }
                Err(first_error.into())
            }
        }
    }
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
/// session with capacity, or once to retry if opening on a reused session fails.
pub(crate) async fn dial_anytls_over_reused<F, Fut>(
    transport_scope: String,
    endpoint: &AnyTlsEndpoint<'_>,
    target_host: &str,
    target_port: u16,
    open_timeout: Duration,
    connect: F,
) -> Result<AnyStream>
where
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<AnyStream>> + Send,
{
    let key = PoolKey::new(endpoint, transport_scope, None);
    match acquire_raw_session(&key, endpoint.password, connect).await? {
        AcquiredRawSession::Created {
            session,
            reservation,
        } => match session
            .open_stream(target_host, target_port, open_timeout, reservation)
            .await
        {
            Ok(stream) => Ok(AnyStream::new(stream)),
            Err(error) => {
                if !session.alive() {
                    remove_session(&key, &session);
                }
                Err(error.into())
            }
        },
        AcquiredRawSession::Reused {
            session,
            reservation,
            connect,
        } => match session
            .open_stream(target_host, target_port, open_timeout, reservation)
            .await
        {
            Ok(stream) => Ok(AnyStream::new(stream)),
            Err(first_error) => {
                if should_retry_reused_open(&session, &first_error, open_timeout).await {
                    remove_session(&key, &session);
                    async {
                        let (fresh, reservation) =
                            create_raw_session(&key, endpoint.password, connect).await?;
                        Ok::<_, anyhow::Error>(AnyStream::new(
                            fresh
                                .open_stream(target_host, target_port, open_timeout, reservation)
                                .await?,
                        ))
                    }
                    .await
                    .with_context(|| format!("after reused session open failed: {first_error:#}"))
                } else {
                    if !session.alive() {
                        remove_session(&key, &session);
                    }
                    Err(first_error.into())
                }
            }
        },
    }
}

/// Reuse an AnyTLS session over an arbitrary underlying transport and open a
/// UoT v2 packet stream on it.
pub(crate) async fn dial_anytls_udp_over_reused<F, Fut>(
    transport_scope: String,
    endpoint: &AnyTlsEndpoint<'_>,
    open_timeout: Duration,
    connect: F,
) -> Result<AnyStream>
where
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<AnyStream>> + Send,
{
    let key = PoolKey::new(endpoint, transport_scope, None);
    match acquire_raw_session(&key, endpoint.password, connect).await? {
        AcquiredRawSession::Created {
            session,
            reservation,
        } => match session.open_uot_stream(open_timeout, reservation).await {
            Ok(stream) => Ok(AnyStream::new(stream)),
            Err(error) => {
                if !session.alive() {
                    remove_session(&key, &session);
                }
                Err(error.into())
            }
        },
        AcquiredRawSession::Reused {
            session,
            reservation,
            connect,
        } => match session.open_uot_stream(open_timeout, reservation).await {
            Ok(stream) => Ok(AnyStream::new(stream)),
            Err(first_error) => {
                if should_retry_reused_open(&session, &first_error, open_timeout).await {
                    remove_session(&key, &session);
                    async {
                        let (fresh, reservation) =
                            create_raw_session(&key, endpoint.password, connect).await?;
                        Ok::<_, anyhow::Error>(AnyStream::new(
                            fresh.open_uot_stream(open_timeout, reservation).await?,
                        ))
                    }
                    .await
                    .with_context(|| format!("after reused session open failed: {first_error:#}"))
                } else {
                    if !session.alive() {
                        remove_session(&key, &session);
                    }
                    Err(first_error.into())
                }
            }
        },
    }
}

async fn connect_anytls(
    endpoint: &AnyTlsEndpoint<'_>,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<Arc<Session>> {
    let tcp = crate::runtime::outbound::tcp_connect(endpoint.server, endpoint.port, opts)
        .await
        .with_context(|| format!("anytls connect {}:{}", endpoint.server, endpoint.port))?;
    let tls = wrap_carrier(AnyStream::new(tcp), endpoint, opts.timeout).await?;
    Session::from_raw(tls, endpoint.password).await
}

#[derive(Clone, Hash, Eq, PartialEq, Debug)]
struct PoolKey {
    transport_scope: String,
    server: String,
    port: u16,
    password: String,
    cdn: Option<crate::profile::AnyTlsCdn>,
    sni: Option<String>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: Vec<String>,
    verify_name: Option<String>,
    client_identity: Option<Arc<TlsClientIdentity>>,
    client_fingerprint: crate::runtime::transport::tls::ClientFingerprint,
    physical_dial: Option<crate::runtime::outbound::PhysicalDialIdentity>,
}

impl PoolKey {
    fn new(
        endpoint: &AnyTlsEndpoint<'_>,
        transport_scope: String,
        physical_dial: Option<crate::runtime::outbound::PhysicalDialIdentity>,
    ) -> Self {
        let tls = &endpoint.tls;
        Self {
            transport_scope,
            server: endpoint.server.to_string(),
            port: endpoint.port,
            password: endpoint.password.to_string(),
            cdn: endpoint.cdn.cloned(),
            sni: tls.sni.map(str::to_string),
            skip_cert_verify: tls.skip_cert_verify,
            server_cert_fingerprint_sha256: tls.fingerprint,
            alpn: tls.alpn.to_vec(),
            verify_name: tls.verify_name.map(str::to_string),
            client_identity: tls.client_identity.cloned().map(Arc::new),
            client_fingerprint: tls.client_fingerprint,
            physical_dial,
        }
    }

    fn endpoint(&self) -> AnyTlsEndpoint<'_> {
        AnyTlsEndpoint {
            server: &self.server,
            port: self.port,
            password: &self.password,
            cdn: self.cdn.as_ref(),
            tls: TlsSettings {
                sni: self.sni.as_deref(),
                skip_cert_verify: self.skip_cert_verify,
                fingerprint: self.server_cert_fingerprint_sha256,
                alpn: &self.alpn,
                verify_name: self.verify_name.as_deref(),
                client_identity: self.client_identity.as_deref(),
                client_fingerprint: self.client_fingerprint,
                client_random: None,
            },
        }
    }

    fn has_transport_scope_prefix(&self, prefix: &str) -> bool {
        self.transport_scope.starts_with(prefix)
    }
}

struct PooledSession {
    session: Arc<Session>,
}

#[derive(Default)]
struct SessionPoolState {
    sessions: HashMap<PoolKey, Vec<PooledSession>>,
    scope_epochs: HashMap<String, u64>,
    active_leases: HashMap<String, usize>,
}

impl SessionPoolState {
    fn begin_lease(&mut self, scope: &str) -> ScopeLease {
        let epoch = *self.scope_epochs.entry(scope.to_string()).or_default();
        *self.active_leases.entry(scope.to_string()).or_default() += 1;
        ScopeLease {
            scope: scope.to_string(),
            epoch,
            active: true,
        }
    }

    fn finish_lease(&mut self, lease: &mut ScopeLease) -> bool {
        if !lease.active {
            return false;
        }
        let current = self
            .scope_epochs
            .get(&lease.scope)
            .copied()
            .unwrap_or_default();
        if let Some(active) = self.active_leases.get_mut(&lease.scope) {
            *active = active.saturating_sub(1);
            if *active == 0 {
                self.active_leases.remove(&lease.scope);
            }
        }
        lease.active = false;
        let valid = current == lease.epoch;
        if !self.active_leases.contains_key(&lease.scope) {
            self.scope_epochs.remove(&lease.scope);
        }
        valid
    }
}

struct ScopeLease {
    scope: String,
    epoch: u64,
    active: bool,
}

impl Drop for ScopeLease {
    fn drop(&mut self) {
        if self.active {
            session_pool().lock().unwrap().finish_lease(self);
        }
    }
}

static SESSION_POOL: std::sync::OnceLock<Mutex<SessionPoolState>> = std::sync::OnceLock::new();
static SESSION_CREATION_GATES: std::sync::OnceLock<Mutex<HashMap<PoolKey, Weak<AsyncMutex<()>>>>> =
    std::sync::OnceLock::new();

fn session_pool() -> &'static Mutex<SessionPoolState> {
    SESSION_POOL.get_or_init(|| Mutex::new(SessionPoolState::default()))
}

fn begin_scope_lease(scope: &str) -> ScopeLease {
    session_pool().lock().unwrap().begin_lease(scope)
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

async fn create_direct_session(
    key: &PoolKey,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<(Arc<Session>, StreamReservation)> {
    let telemetry = super::pool_metrics::telemetry("anytls");
    telemetry.record_miss();
    let lease = begin_scope_lease(&key.transport_scope);
    let session = connect_anytls(&key.endpoint(), opts)
        .await
        .inspect_err(|_| telemetry.record_failure(super::pool_metrics::PoolFailure::Connect))?;
    let reservation = session
        .try_reserve_stream()
        .context("reserve new AnyTLS session capacity")
        .inspect_err(|_| telemetry.record_failure(super::pool_metrics::PoolFailure::Capacity))?;
    store_session(key.clone(), &session, lease);
    telemetry.record_created();
    Ok((session, reservation))
}

async fn get_or_create_session(
    key: &PoolKey,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<(Arc<Session>, StreamReservation, bool)> {
    if let Some((session, reservation)) = find_reusable_session(key) {
        return Ok((session, reservation, true));
    }
    let gate = session_creation_gate(key);
    let _guard = gate.lock().await;
    if let Some((session, reservation)) = find_reusable_session(key) {
        return Ok((session, reservation, true));
    }
    let (session, reservation) = create_direct_session(key, opts).await?;
    Ok((session, reservation, false))
}

enum AcquiredRawSession<F> {
    Reused {
        session: Arc<Session>,
        reservation: StreamReservation,
        connect: F,
    },
    Created {
        session: Arc<Session>,
        reservation: StreamReservation,
    },
}

async fn create_raw_session<F, Fut>(
    key: &PoolKey,
    password: &str,
    connect: F,
) -> Result<(Arc<Session>, StreamReservation)>
where
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<AnyStream>> + Send,
{
    let telemetry = super::pool_metrics::telemetry("anytls");
    telemetry.record_miss();
    let lease = begin_scope_lease(&key.transport_scope);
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
    store_session(key.clone(), &session, lease);
    telemetry.record_created();
    Ok((session, reservation))
}

async fn acquire_raw_session<F, Fut>(
    key: &PoolKey,
    password: &str,
    connect: F,
) -> Result<AcquiredRawSession<F>>
where
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<AnyStream>> + Send,
{
    if let Some((session, reservation)) = find_reusable_session(key) {
        return Ok(AcquiredRawSession::Reused {
            session,
            reservation,
            connect,
        });
    }
    let gate = session_creation_gate(key);
    let _guard = gate.lock().await;
    if let Some((session, reservation)) = find_reusable_session(key) {
        return Ok(AcquiredRawSession::Reused {
            session,
            reservation,
            connect,
        });
    }
    let (session, reservation) = create_raw_session(key, password, connect).await?;
    Ok(AcquiredRawSession::Created {
        session,
        reservation,
    })
}

#[cfg(test)]
async fn get_or_create_raw_session<F, Fut>(
    key: PoolKey,
    password: &str,
    connect: F,
) -> Result<(Arc<Session>, StreamReservation)>
where
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<AnyStream>> + Send,
{
    match acquire_raw_session(&key, password, connect).await? {
        AcquiredRawSession::Reused {
            session,
            reservation,
            ..
        }
        | AcquiredRawSession::Created {
            session,
            reservation,
        } => Ok((session, reservation)),
    }
}

fn find_reusable_session(key: &PoolKey) -> Option<(Arc<Session>, StreamReservation)> {
    let mut state = session_pool().lock().unwrap();
    state.sessions.retain(|_, sessions| {
        sessions.retain(|pooled| {
            pooled.session.alive()
                && (pooled.session.stream_count() > 0
                    || pooled.session.idle_for().unwrap_or(SESSION_IDLE_TTL) <= SESSION_IDLE_TTL)
        });
        !sessions.is_empty()
    });
    if let Some(list) = state.sessions.get_mut(key) {
        for pooled in list.iter_mut().rev() {
            if let Some(reservation) = pooled.session.try_reserve_stream() {
                let session = Arc::clone(&pooled.session);
                super::pool_metrics::telemetry("anytls").record_reuse();
                sync_pool_metrics(&state.sessions);
                return Some((session, reservation));
            }
        }
    }
    sync_pool_metrics(&state.sessions);
    None
}

fn remove_session(key: &PoolKey, session: &Arc<Session>) {
    let mut state = session_pool().lock().unwrap();
    if let Some(list) = state.sessions.get_mut(key) {
        list.retain(|pooled| !Arc::ptr_eq(&pooled.session, session));
        if list.is_empty() {
            state.sessions.remove(key);
        }
    }
    sync_pool_metrics(&state.sessions);
}

fn store_session(key: PoolKey, session: &Arc<Session>, mut lease: ScopeLease) {
    let telemetry = super::pool_metrics::telemetry("anytls");
    let mut state = session_pool().lock().unwrap();
    if !state.finish_lease(&mut lease) || !session.alive() {
        sync_pool_metrics(&state.sessions);
        return;
    }
    let map = &mut state.sessions;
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
                    .map(|pooled| pooled.session.idle_for().unwrap_or(SESSION_IDLE_TTL))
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
    sessions.retain(|pooled| pooled.session.alive());
    while sessions.len() >= MAX_SESSIONS_PER_KEY {
        let victim = sessions
            .iter()
            .enumerate()
            .max_by_key(|(idx, pooled)| {
                let is_idle = pooled.session.stream_count() == 0;
                let idle_age = if is_idle {
                    pooled.session.idle_for().unwrap_or(SESSION_IDLE_TTL)
                } else {
                    Duration::ZERO
                };
                (is_idle, idle_age, std::cmp::Reverse(*idx))
            })
            .map(|(idx, _)| idx)
            .unwrap_or(0);
        sessions.remove(victim);
        telemetry.record_eviction();
    }
    sessions.push(PooledSession {
        session: Arc::clone(session),
    });
    sync_pool_metrics(&state.sessions);
}

fn sync_pool_metrics(map: &HashMap<PoolKey, Vec<PooledSession>>) {
    super::pool_metrics::telemetry("anytls").sync_from_pool_iter(
        map.values().map(Vec::len),
        map.values()
            .flatten()
            .map(|pooled| usize::from(pooled.session.stream_count() > 0)),
    );
}

pub(crate) fn clear_reused_transport_scopes(prefix: &str) {
    let mut state = session_pool().lock().unwrap();
    state
        .sessions
        .retain(|key, _| !key.has_transport_scope_prefix(prefix));
    let affected_scopes: Vec<String> = state
        .scope_epochs
        .keys()
        .filter(|scope| scope.starts_with(prefix))
        .cloned()
        .collect();
    for scope in affected_scopes {
        if state.active_leases.contains_key(&scope) {
            if let Some(epoch) = state.scope_epochs.get_mut(&scope) {
                *epoch = epoch.wrapping_add(1);
            }
        } else {
            state.scope_epochs.remove(&scope);
        }
    }
    sync_pool_metrics(&state.sessions);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn test_endpoint(server: &'static str, password: &'static str) -> AnyTlsEndpoint<'static> {
        AnyTlsEndpoint {
            server,
            port: 443,
            password,
            cdn: None,
            tls: TlsSettings {
                skip_cert_verify: true,
                ..TlsSettings::default()
            },
        }
    }

    pub(super) fn direct_pool_key(
        transport_scope: &str,
        options: crate::runtime::outbound::DialOptions,
    ) -> PoolKey {
        PoolKey {
            transport_scope: transport_scope.into(),
            server: "proxy.example.test".into(),
            port: 443,
            password: "mock-secret".into(),
            cdn: None,
            sni: None,
            skip_cert_verify: false,
            server_cert_fingerprint_sha256: None,
            alpn: vec!["h2".into()],
            verify_name: Some("proxy.example.test".into()),
            client_identity: None,
            client_fingerprint: Default::default(),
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

    #[test]
    fn cdn_pool_keys_isolate_carrier_inner_tls_and_transport() {
        let plain = direct_pool_key("mock-generation", Default::default());
        let mut cdn = plain.clone();
        cdn.cdn = Some(crate::profile::AnyTlsCdn {
            host: "cdn.example.test".into(),
            path: "/carrier?route=1".into(),
        });
        assert_ne!(plain, cdn);
        let mut variants = vec![cdn.clone(); 9];
        variants[0].cdn.as_mut().unwrap().host = "other.example.test".into();
        variants[1].cdn.as_mut().unwrap().path = "/carrier?route=2".into();
        variants[2].sni = Some("origin.example.test".into());
        variants[3].skip_cert_verify = true;
        variants[4].server_cert_fingerprint_sha256 = Some([1; 32]);
        variants[5].alpn = vec![];
        variants[6].verify_name = Some("other.example.test".into());
        variants[7].transport_scope = "mock-next-generation-or-underlying".into();
        variants[8].client_fingerprint = crate::runtime::transport::tls::ClientFingerprint::Apple26;
        for variant in variants {
            assert_ne!(cdn, variant);
        }
    }

    #[tokio::test]
    async fn chained_reuse_keeps_an_idle_session() {
        let connects = Arc::new(AtomicUsize::new(0));
        let scope = format!("test-{}", rand::random::<u64>());
        let first_connects = Arc::clone(&connects);
        let first = dial_anytls_over_reused(
            scope.clone(),
            &test_endpoint("proxy.test", "secret"),
            "first.test",
            80,
            Duration::from_secs(1),
            move || async move {
                first_connects.fetch_add(1, Ordering::Relaxed);
                let (client, server) = tokio::io::duplex(4096);
                tokio::spawn(spike_anytls::test_support::run_fake_anytls_server(server));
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
            &test_endpoint("proxy.test", "secret"),
            "second.test",
            443,
            Duration::from_secs(1),
            move || async move {
                second_connects.fetch_add(1, Ordering::Relaxed);
                let (client, server) = tokio::io::duplex(4096);
                tokio::spawn(spike_anytls::test_support::run_fake_anytls_server(server));
                Ok(AnyStream::new(client))
            },
        )
        .await
        .unwrap();

        assert_eq!(connects.load(Ordering::Relaxed), 1);
        drop(second);
    }

    #[tokio::test]
    async fn system_wake_scope_isolates_late_old_insertions_and_new_sessions() {
        let connects = Arc::new(AtomicUsize::new(0));
        let prefix = format!("wake-test-{}:", rand::random::<u64>());
        let old = format!("{prefix}wake=0:policy");
        let new = format!("{prefix}wake=1:policy");
        let dial = |scope: String| {
            let connects = Arc::clone(&connects);
            async move {
                dial_anytls_over_reused(
                    scope,
                    &test_endpoint("proxy.example.test", "mock-secret"),
                    "example.test",
                    443,
                    Duration::from_secs(1),
                    move || async move {
                        connects.fetch_add(1, Ordering::Relaxed);
                        let (client, server) = tokio::io::duplex(4096);
                        tokio::spawn(spike_anytls::test_support::run_fake_anytls_server(server));
                        Ok(AnyStream::new(client))
                    },
                )
                .await
                .unwrap()
            }
        };
        let first = dial(old.clone()).await;
        let fresh = dial(new.clone()).await;
        clear_reused_transport_scopes(&format!("{prefix}wake=0:"));
        let fresh_second = dial(new.clone()).await;
        assert_eq!(connects.load(Ordering::Relaxed), 2);
        // A dial started before retirement may insert into the old key late.
        let late_old = dial(old).await;
        let fresh_third = dial(new).await;
        assert_eq!(connects.load(Ordering::Relaxed), 3);
        drop((first, fresh, fresh_second, late_old, fresh_third));
        clear_reused_transport_scopes(&prefix);
    }

    #[tokio::test]
    async fn reused_session_transport_death_retries_once_and_preserves_first_error() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let connects = Arc::new(AtomicUsize::new(0));
            let scope = format!("mock-retry-{}", rand::random::<u64>());
            let endpoint = test_endpoint("proxy.example.test", "mock-secret");

            let first_connects = Arc::clone(&connects);
            let first = dial_anytls_over_reused(
                scope.clone(),
                &endpoint,
                "first.example.test",
                443,
                Duration::from_secs(1),
                move || async move {
                    first_connects.fetch_add(1, Ordering::Relaxed);
                    let (client, mut server) = tokio::io::duplex(4096);
                    // Accept stream 1, then terminate session with CMD_ALERT on stream 2.
                    tokio::spawn(async move {
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        let mut auth = [0u8; 64];
                        server.read_exact(&mut auth).await.unwrap();
                        let mut hdr = [0u8; 7];
                        server.read_exact(&mut hdr).await.unwrap();
                        let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                        let mut body = vec![0u8; len];
                        server.read_exact(&mut body).await.unwrap();
                        let mut opened = 0usize;
                        let mut waiting_addr = std::collections::HashSet::new();
                        while server.read_exact(&mut hdr).await.is_ok() {
                            let cmd = hdr[0];
                            let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                            let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                            let mut payload = vec![0u8; len];
                            if len > 0 {
                                server.read_exact(&mut payload).await.unwrap();
                            }
                            match cmd {
                                1 => {
                                    waiting_addr.insert(sid);
                                }
                                2 if waiting_addr.remove(&sid) => {
                                    opened += 1;
                                    if opened == 1 {
                                        let mut frame = vec![7u8];
                                        frame.extend_from_slice(&sid.to_be_bytes());
                                        frame.extend_from_slice(&0u16.to_be_bytes());
                                        let _ = server.write_all(&frame).await;
                                    } else {
                                        let msg = b"mock-session-alert";
                                        let mut frame = vec![5u8];
                                        frame.extend_from_slice(&0u32.to_be_bytes());
                                        frame.extend_from_slice(&(msg.len() as u16).to_be_bytes());
                                        frame.extend_from_slice(msg);
                                        let _ = server.write_all(&frame).await;
                                        break;
                                    }
                                }
                                _ => {}
                            }
                        }
                    });
                    Ok(AnyStream::new(client))
                },
            )
            .await
            .unwrap();
            drop(first);
            tokio::task::yield_now().await;

            // Transport death retries once on a fresh session and succeeds.
            let second_connects = Arc::clone(&connects);
            let second = dial_anytls_over_reused(
                scope.clone(),
                &endpoint,
                "second.example.test",
                443,
                Duration::from_secs(1),
                move || async move {
                    second_connects.fetch_add(1, Ordering::Relaxed);
                    let (client, server) = tokio::io::duplex(4096);
                    tokio::spawn(spike_anytls::test_support::run_fake_anytls_server(server));
                    Ok(AnyStream::new(client))
                },
            )
            .await
            .unwrap();
            assert_eq!(connects.load(Ordering::Relaxed), 2);
            drop(second);
            clear_reused_transport_scopes(&scope);

            // When the retry also fails, both the first reused-session error and
            // the retry failure must remain visible in the returned error chain.
            let err_scope = format!("mock-retry-err-{}", rand::random::<u64>());
            let first = dial_anytls_over_reused(
                err_scope.clone(),
                &endpoint,
                "first.example.test",
                443,
                Duration::from_secs(1),
                || async {
                    let (client, mut server) = tokio::io::duplex(4096);
                    tokio::spawn(async move {
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        let mut auth = [0u8; 64];
                        server.read_exact(&mut auth).await.unwrap();
                        let mut hdr = [0u8; 7];
                        server.read_exact(&mut hdr).await.unwrap();
                        let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                        let mut body = vec![0u8; len];
                        server.read_exact(&mut body).await.unwrap();
                        let mut opened = 0usize;
                        let mut waiting_addr = std::collections::HashSet::new();
                        while server.read_exact(&mut hdr).await.is_ok() {
                            let cmd = hdr[0];
                            let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                            let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                            let mut payload = vec![0u8; len];
                            if len > 0 {
                                server.read_exact(&mut payload).await.unwrap();
                            }
                            match cmd {
                                1 => {
                                    waiting_addr.insert(sid);
                                }
                                2 if waiting_addr.remove(&sid) => {
                                    opened += 1;
                                    if opened == 1 {
                                        let mut frame = vec![7u8];
                                        frame.extend_from_slice(&sid.to_be_bytes());
                                        frame.extend_from_slice(&0u16.to_be_bytes());
                                        let _ = server.write_all(&frame).await;
                                    } else {
                                        let msg = b"mock-first-alert";
                                        let mut frame = vec![5u8];
                                        frame.extend_from_slice(&0u32.to_be_bytes());
                                        frame.extend_from_slice(&(msg.len() as u16).to_be_bytes());
                                        frame.extend_from_slice(msg);
                                        let _ = server.write_all(&frame).await;
                                        break;
                                    }
                                }
                                _ => {}
                            }
                        }
                    });
                    Ok(AnyStream::new(client))
                },
            )
            .await
            .unwrap();
            drop(first);
            tokio::task::yield_now().await;

            let err = dial_anytls_over_reused(
                err_scope.clone(),
                &endpoint,
                "second.example.test",
                443,
                Duration::from_secs(1),
                || async { anyhow::bail!("mock-second-dial-failure") },
            )
            .await
            .err()
            .expect("retry failure must surface error");
            let chain = format!("{err:#}");
            assert!(chain.contains("mock-first-alert"), "{chain}");
            assert!(chain.contains("mock-second-dial-failure"), "{chain}");
            clear_reused_transport_scopes(&err_scope);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn reused_session_target_rejection_does_not_evict_or_redial() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let connects = Arc::new(AtomicUsize::new(0));
            let scope = format!("mock-reject-{}", rand::random::<u64>());
            let endpoint = test_endpoint("proxy.example.test", "mock-secret");

            let first_connects = Arc::clone(&connects);
            let first = dial_anytls_over_reused(
                scope.clone(),
                &endpoint,
                "ok1.example.test",
                443,
                Duration::from_secs(1),
                move || async move {
                    first_connects.fetch_add(1, Ordering::Relaxed);
                    let (client, mut server) = tokio::io::duplex(4096);
                    tokio::spawn(async move {
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        let mut auth = [0u8; 64];
                        server.read_exact(&mut auth).await.unwrap();
                        let mut hdr = [0u8; 7];
                        server.read_exact(&mut hdr).await.unwrap();
                        let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                        let mut body = vec![0u8; len];
                        server.read_exact(&mut body).await.unwrap();
                        let mut opened = 0usize;
                        let mut waiting_addr = std::collections::HashSet::new();
                        while server.read_exact(&mut hdr).await.is_ok() {
                            let cmd = hdr[0];
                            let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                            let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                            let mut payload = vec![0u8; len];
                            if len > 0 {
                                server.read_exact(&mut payload).await.unwrap();
                            }
                            match cmd {
                                1 => {
                                    waiting_addr.insert(sid);
                                }
                                2 if waiting_addr.remove(&sid) => {
                                    opened += 1;
                                    match opened {
                                        1 | 4 => {
                                            let mut frame = vec![7u8];
                                            frame.extend_from_slice(&sid.to_be_bytes());
                                            frame.extend_from_slice(&0u16.to_be_bytes());
                                            let _ = server.write_all(&frame).await;
                                        }
                                        2 => {
                                            let msg = b"mock-target-refused";
                                            let mut frame = vec![7u8];
                                            frame.extend_from_slice(&sid.to_be_bytes());
                                            frame.extend_from_slice(
                                                &(msg.len() as u16).to_be_bytes(),
                                            );
                                            frame.extend_from_slice(msg);
                                            let _ = server.write_all(&frame).await;
                                        }
                                        3 => {
                                            let mut frame = vec![3u8];
                                            frame.extend_from_slice(&sid.to_be_bytes());
                                            frame.extend_from_slice(&0u16.to_be_bytes());
                                            let _ = server.write_all(&frame).await;
                                        }
                                        _ => {}
                                    }
                                }
                                _ => {}
                            }
                        }
                    });
                    Ok(AnyStream::new(client))
                },
            )
            .await
            .unwrap();
            drop(first);
            tokio::task::yield_now().await;

            // Stream 2: explicit CMD_SYNACK error must not evict or redial.
            let c2 = Arc::clone(&connects);
            let err = dial_anytls_over_reused(
                scope.clone(),
                &endpoint,
                "refused.example.test",
                443,
                Duration::from_secs(1),
                move || async move {
                    c2.fetch_add(1, Ordering::Relaxed);
                    anyhow::bail!("unexpected redial on SYNACK rejection")
                },
            )
            .await
            .err()
            .expect("SYNACK error must fail open");
            assert!(err.to_string().contains("mock-target-refused"), "{err:#}");
            assert_eq!(connects.load(Ordering::Relaxed), 1);

            // Stream 3: CMD_FIN before SYNACK must not evict or redial.
            let c3 = Arc::clone(&connects);
            let err = dial_anytls_over_reused(
                scope.clone(),
                &endpoint,
                "closed.example.test",
                443,
                Duration::from_secs(1),
                move || async move {
                    c3.fetch_add(1, Ordering::Relaxed);
                    anyhow::bail!("unexpected redial on FIN before SYNACK")
                },
            )
            .await
            .err()
            .expect("CMD_FIN before SYNACK must fail open");
            assert!(err.to_string().contains("closed before SYNACK"), "{err:#}");
            assert_eq!(connects.load(Ordering::Relaxed), 1);

            // Stream 4: healthy pooled session is still reused without dialing again.
            let c4 = Arc::clone(&connects);
            let reused = dial_anytls_over_reused(
                scope.clone(),
                &endpoint,
                "ok2.example.test",
                443,
                Duration::from_secs(1),
                move || async move {
                    c4.fetch_add(1, Ordering::Relaxed);
                    anyhow::bail!("pooled healthy session was unexpectedly evicted")
                },
            )
            .await
            .unwrap();
            assert_eq!(connects.load(Ordering::Relaxed), 1);
            drop(reused);
            clear_reused_transport_scopes(&scope);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn reused_session_v2_synack_timeout_probes_liveness_before_eviction() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let endpoint = test_endpoint("proxy.example.test", "mock-secret");

            // Case 1: healthy v2 server answers heartbeat -> no eviction, no redial.
            let healthy_scope = format!("mock-synack-live-{}", rand::random::<u64>());
            let connects = Arc::new(AtomicUsize::new(0));
            let c1 = Arc::clone(&connects);
            let first = dial_anytls_over_reused(
                healthy_scope.clone(),
                &endpoint,
                "ok.example.test",
                443,
                Duration::from_secs(1),
                move || async move {
                    c1.fetch_add(1, Ordering::Relaxed);
                    let (client, mut server) = tokio::io::duplex(4096);
                    tokio::spawn(async move {
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        let mut auth = [0u8; 64];
                        server.read_exact(&mut auth).await.unwrap();
                        let mut hdr = [0u8; 7];
                        server.read_exact(&mut hdr).await.unwrap();
                        let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                        let mut body = vec![0u8; len];
                        server.read_exact(&mut body).await.unwrap();
                        let mut opened = 0usize;
                        let mut waiting_addr = std::collections::HashSet::new();
                        while server.read_exact(&mut hdr).await.is_ok() {
                            let cmd = hdr[0];
                            let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                            let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                            let mut payload = vec![0u8; len];
                            if len > 0 {
                                server.read_exact(&mut payload).await.unwrap();
                            }
                            match cmd {
                                1 => {
                                    waiting_addr.insert(sid);
                                }
                                2 if waiting_addr.remove(&sid) => {
                                    opened += 1;
                                    if opened != 2 {
                                        let mut frame = vec![7u8];
                                        frame.extend_from_slice(&sid.to_be_bytes());
                                        frame.extend_from_slice(&0u16.to_be_bytes());
                                        let _ = server.write_all(&frame).await;
                                    }
                                }
                                8 => {
                                    let mut frame = vec![9u8];
                                    frame.extend_from_slice(&sid.to_be_bytes());
                                    frame.extend_from_slice(&0u16.to_be_bytes());
                                    let _ = server.write_all(&frame).await;
                                }
                                _ => {}
                            }
                        }
                    });
                    Ok(AnyStream::new(client))
                },
            )
            .await
            .unwrap();

            // Stream 2 times out on slow destination while stream 1 stays open.
            let c2 = Arc::clone(&connects);
            let err = dial_anytls_over_reused(
                healthy_scope.clone(),
                &endpoint,
                "slow.example.test",
                443,
                Duration::from_millis(50),
                move || async move {
                    c2.fetch_add(1, Ordering::Relaxed);
                    anyhow::bail!("unexpected redial on live session SYNACK timeout")
                },
            )
            .await
            .err()
            .expect("slow destination must time out");
            assert!(err.to_string().contains("v2 SYNACK timed out"), "{err:#}");
            assert_eq!(connects.load(Ordering::Relaxed), 1);

            // Stream 3 still reuses the healthy pooled session.
            let c3 = Arc::clone(&connects);
            let third = dial_anytls_over_reused(
                healthy_scope.clone(),
                &endpoint,
                "ok2.example.test",
                443,
                Duration::from_secs(1),
                move || async move {
                    c3.fetch_add(1, Ordering::Relaxed);
                    anyhow::bail!("healthy session should have remained pooled")
                },
            )
            .await
            .unwrap();
            assert_eq!(connects.load(Ordering::Relaxed), 1);
            drop((first, third));
            clear_reused_transport_scopes(&healthy_scope);

            // Case 2: dead/unresponsive v2 server ignores heartbeat -> evict & retry once.
            let dead_scope = format!("mock-synack-dead-{}", rand::random::<u64>());
            let dead_connects = Arc::new(AtomicUsize::new(0));
            let d1 = Arc::clone(&dead_connects);
            let first = dial_anytls_over_reused(
                dead_scope.clone(),
                &endpoint,
                "ok.example.test",
                443,
                Duration::from_secs(1),
                move || async move {
                    d1.fetch_add(1, Ordering::Relaxed);
                    let (client, mut server) = tokio::io::duplex(4096);
                    tokio::spawn(async move {
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        let mut auth = [0u8; 64];
                        server.read_exact(&mut auth).await.unwrap();
                        let mut hdr = [0u8; 7];
                        server.read_exact(&mut hdr).await.unwrap();
                        let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                        let mut body = vec![0u8; len];
                        server.read_exact(&mut body).await.unwrap();
                        let mut opened = 0usize;
                        let mut waiting_addr = std::collections::HashSet::new();
                        while server.read_exact(&mut hdr).await.is_ok() {
                            let cmd = hdr[0];
                            let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                            let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                            let mut payload = vec![0u8; len];
                            if len > 0 {
                                server.read_exact(&mut payload).await.unwrap();
                            }
                            match cmd {
                                1 => {
                                    waiting_addr.insert(sid);
                                }
                                2 if waiting_addr.remove(&sid) => {
                                    opened += 1;
                                    if opened == 1 {
                                        let mut frame = vec![7u8];
                                        frame.extend_from_slice(&sid.to_be_bytes());
                                        frame.extend_from_slice(&0u16.to_be_bytes());
                                        let _ = server.write_all(&frame).await;
                                    }
                                    // Stream 2 and CMD_HEART_REQ are silently dropped.
                                }
                                _ => {}
                            }
                        }
                    });
                    Ok(AnyStream::new(client))
                },
            )
            .await
            .unwrap();
            drop(first);
            tokio::task::yield_now().await;

            let d2 = Arc::clone(&dead_connects);
            let recovered = dial_anytls_over_reused(
                dead_scope.clone(),
                &endpoint,
                "recover.example.test",
                443,
                Duration::from_millis(80),
                move || async move {
                    d2.fetch_add(1, Ordering::Relaxed);
                    let (client, server) = tokio::io::duplex(4096);
                    tokio::spawn(spike_anytls::test_support::run_fake_anytls_server(server));
                    Ok(AnyStream::new(client))
                },
            )
            .await
            .unwrap();
            assert_eq!(dead_connects.load(Ordering::Relaxed), 2);
            drop(recovered);
            clear_reused_transport_scopes(&dead_scope);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn clear_reused_transport_scopes_blocks_in_flight_session_store() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let prefix = format!("mock-epoch-{}:", rand::random::<u64>());
            let scope = format!("{prefix}policy");
            let endpoint = test_endpoint("proxy.example.test", "mock-secret");
            let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
            let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
            let connects = Arc::new(AtomicUsize::new(0));

            let scope_clone = scope.clone();
            let first_connects = Arc::clone(&connects);
            let dial_task = tokio::spawn(async move {
                dial_anytls_over_reused(
                    scope_clone,
                    &endpoint,
                    "first.example.test",
                    443,
                    Duration::from_secs(1),
                    move || async move {
                        first_connects.fetch_add(1, Ordering::Relaxed);
                        let _ = entered_tx.send(());
                        resume_rx.await.unwrap();
                        let (client, server) = tokio::io::duplex(4096);
                        tokio::spawn(spike_anytls::test_support::run_fake_anytls_server(server));
                        Ok(AnyStream::new(client))
                    },
                )
                .await
                .unwrap()
            });

            entered_rx.await.unwrap();
            clear_reused_transport_scopes(&prefix);
            let _ = resume_tx.send(());
            let first = dial_task.await.unwrap();
            drop(first);

            // The pre-clear session must not have entered the pool.
            let second_connects = Arc::clone(&connects);
            let second = dial_anytls_over_reused(
                scope,
                &endpoint,
                "second.example.test",
                443,
                Duration::from_secs(1),
                move || async move {
                    second_connects.fetch_add(1, Ordering::Relaxed);
                    let (client, server) = tokio::io::duplex(4096);
                    tokio::spawn(spike_anytls::test_support::run_fake_anytls_server(server));
                    Ok(AnyStream::new(client))
                },
            )
            .await
            .unwrap();
            assert_eq!(connects.load(Ordering::Relaxed), 2);
            drop(second);
            clear_reused_transport_scopes(&prefix);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn pool_miss_inserts_no_empty_entry_and_eviction_prefers_idle_sessions() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let scope = format!("mock-evict-{}", rand::random::<u64>());
            let key = direct_pool_key(&scope, Default::default());

            assert!(find_reusable_session(&key).is_none());
            assert!(
                !session_pool().lock().unwrap().sessions.contains_key(&key),
                "cache miss must not leave an empty Vec entry in SESSION_POOL"
            );

            let mut servers = Vec::new();
            let mut active_reservation = None;
            let mut active_session = None;
            for idx in 0..MAX_SESSIONS_PER_KEY {
                let (client, server) = tokio::io::duplex(4096);
                servers.push(tokio::spawn(
                    spike_anytls::test_support::run_fake_anytls_server(server),
                ));
                let session = Session::from_raw(AnyStream::new(client), "mock-secret")
                    .await
                    .unwrap();
                if idx == 0 {
                    active_reservation = Some(session.try_reserve_stream().unwrap());
                    active_session = Some(Arc::clone(&session));
                }
                let lease = begin_scope_lease(&key.transport_scope);
                store_session(key.clone(), &session, lease);
            }

            // Storing one more session must evict an idle session rather than the active index 0.
            let (client, server) = tokio::io::duplex(4096);
            servers.push(tokio::spawn(
                spike_anytls::test_support::run_fake_anytls_server(server),
            ));
            let newest = Session::from_raw(AnyStream::new(client), "mock-secret")
                .await
                .unwrap();
            let lease = begin_scope_lease(&key.transport_scope);
            store_session(key.clone(), &newest, lease);

            let kept_active = session_pool()
                .lock()
                .unwrap()
                .sessions
                .get(&key)
                .unwrap()
                .iter()
                .any(|pooled| Arc::ptr_eq(&pooled.session, active_session.as_ref().unwrap()));
            assert!(
                kept_active,
                "eviction must prefer idle sessions over active ones"
            );

            drop(active_reservation);
            clear_reused_transport_scopes(&scope);
            for task in servers {
                task.abort();
            }
        })
        .await
        .unwrap();
    }
}

#[cfg(test)]
mod cdn_tests;
