//! Snell v6 connection reuse (`reuse=true`).
//!
//! A reuse session is one established v6 TCP connection whose record stream
//! carries sequential logical CONNECTs: after a logical connection ends
//! (zero chunk / server EOF), the session returns to a pool and the next
//! CONNECT is written on the same stream. The pool is keyed by transport
//! scope and node identity (`server`/`port`/`psk`/`user_key`/`mode`), not
//! by the destination host. Callers must consult the pool before dialing
//! `underlying-proxy`, and the reuse scope must include the resolved
//! underlying member path so a Relay/Smart switch cannot reuse the old
//! hop; stored scopes come from the route chain the transport actually
//! took. Scope clearing matches by engine prefix. The physical transport's
//! `outbound_route` is stored on the session and copied onto later logical
//! streams. Opening a pooled session is bounded by the dial deadline; a
//! stale or unresponsive READY session is dropped and the physical
//! transport is rebuilt once. Reference: sing-box `sing-snell/internal/reuse`.

use super::Mode;
use crate::runtime::outbound::AnyStream;
use anyhow::{Context, Result};
use spike_snell::v6::{SnellV6Client, V6Conn};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracing::debug;

const POOL_SIZE_PER_KEY: usize = 8;
const MAX_POOL_KEYS: usize = 128;
const POOLED_OPEN_TIMEOUT: Duration = Duration::from_secs(1);
const IDLE_SESSION_TTL: Duration = Duration::from_secs(90);
const ACTIVE: u8 = 0;
const READY: u8 = 1;
const CLOSED: u8 = 2;

// ---------------------------------------------------------------------------
// pool (strong refs: a pooled session must stay alive between uses)
// ---------------------------------------------------------------------------

#[derive(Clone, Hash, Eq, PartialEq)]
pub(crate) struct V6PoolKey {
    scope: String,
    server: String,
    port: u16,
    psk: Vec<u8>,
    user_key: Vec<u8>,
    mode: Mode,
    physical_dial: crate::runtime::outbound::PhysicalDialIdentity,
}

struct PooledV6Session {
    session: Arc<V6ReuseSession>,
    idle_since: Instant,
}

#[cfg(test)]
impl PooledV6Session {
    fn new(session: Arc<V6ReuseSession>) -> Self {
        Self {
            session,
            idle_since: Instant::now(),
        }
    }
}

#[derive(Default)]
struct V6ReusePool {
    sessions: HashMap<V6PoolKey, Vec<PooledV6Session>>,
    scope_epochs: HashMap<String, u64>,
    active_leases: HashMap<String, usize>,
}

impl V6ReusePool {
    fn begin_lease(&mut self, scope: &str) -> V6ScopeLease {
        let epoch = *self.scope_epochs.entry(scope.to_string()).or_default();
        *self.active_leases.entry(scope.to_string()).or_default() += 1;
        V6ScopeLease {
            scope: scope.to_string(),
            epoch,
            active: true,
        }
    }

    /// Finish an active lease and report whether no matching scope clear
    /// happened while it was active. This runs under the same mutex as
    /// `clear_scope`, so a release cannot race between the epoch check and
    /// reinsertion into the READY pool.
    fn finish_lease(&mut self, lease: &mut V6ScopeLease) -> bool {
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
        let reusable = current == lease.epoch;
        self.cleanup_scope_epoch(&lease.scope);
        reusable
    }

    /// Hand off an active lease from the predicted lookup scope to the actual
    /// stored scope. If the lookup scope was invalidated while dialing, the
    /// lease stays inactive so the session cannot enter the pool.
    fn transition_lease(&mut self, lease: &mut V6ScopeLease, stored_scope: &str) {
        if lease.scope == stored_scope {
            return;
        }
        if self.finish_lease(lease) {
            *lease = self.begin_lease(stored_scope);
        }
    }

    fn cleanup_scope_epoch(&mut self, scope: &str) {
        if !self.active_leases.contains_key(scope)
            && !self.sessions.keys().any(|key| key.scope == scope)
        {
            self.scope_epochs.remove(scope);
        }
    }

    fn prune_expired(&mut self, now: Instant) -> Vec<Arc<V6ReuseSession>> {
        let mut expired = Vec::new();
        let mut emptied_scopes = Vec::new();
        self.sessions.retain(|key, list| {
            let mut idx = 0;
            while idx < list.len() {
                if now.saturating_duration_since(list[idx].idle_since) >= IDLE_SESSION_TTL {
                    let entry = list.remove(idx);
                    entry.session.close();
                    expired.push(entry.session);
                } else {
                    idx += 1;
                }
            }
            if list.is_empty() {
                emptied_scopes.push(key.scope.clone());
                false
            } else {
                true
            }
        });
        for scope in emptied_scopes {
            self.cleanup_scope_epoch(&scope);
        }
        expired
    }
}

struct V6ScopeLease {
    scope: String,
    epoch: u64,
    active: bool,
}

impl Drop for V6ScopeLease {
    fn drop(&mut self) {
        if self.active {
            pool().lock().unwrap().finish_lease(self);
        }
    }
}

static SESSION_POOL: OnceLock<StdMutex<V6ReusePool>> = OnceLock::new();

fn pool() -> &'static StdMutex<V6ReusePool> {
    SESSION_POOL.get_or_init(|| StdMutex::new(V6ReusePool::default()))
}

#[cfg(test)]
pub(crate) fn pool_is_locked() -> bool {
    pool().try_lock().is_err()
}

#[cfg(test)]
pub(crate) async fn park_ready_session_for_test(
    client: &SnellV6Client,
    scope: &str,
    server: &str,
    server_port: u16,
    transport: AnyStream,
) {
    let key = pool_key(
        client,
        scope,
        server,
        server_port,
        crate::runtime::outbound::DialOptions::default().physical_identity(),
    );
    let route_chain = transport.outbound_policy_chain();
    let session = Arc::new(V6ReuseSession::new_with_transport(
        client,
        transport,
        route_chain,
    ));
    assert!(
        session.mark_ready(),
        "fresh session must enter the READY pool"
    );
    pool()
        .lock()
        .unwrap()
        .sessions
        .entry(key)
        .or_default()
        .push(PooledV6Session::new(session));
}

#[cfg(test)]
pub(crate) fn invalidate_ready_sessions_for_test(
    client: &SnellV6Client,
    scope: &str,
    server: &str,
    server_port: u16,
) {
    let key = pool_key(
        client,
        scope,
        server,
        server_port,
        crate::runtime::outbound::DialOptions::default().physical_identity(),
    );
    invalidate_ready_sessions(&key);
}

fn pool_key(
    client: &SnellV6Client,
    scope: &str,
    server: &str,
    port: u16,
    physical_dial: crate::runtime::outbound::PhysicalDialIdentity,
) -> V6PoolKey {
    V6PoolKey {
        scope: scope.to_string(),
        server: server.to_string(),
        port,
        psk: client.psk().to_vec(),
        user_key: client.user_key().to_vec(),
        mode: client.mode(),
        physical_dial,
    }
}

fn take_session(key: &V6PoolKey) -> Option<(Arc<V6ReuseSession>, V6ScopeLease)> {
    let now = Instant::now();
    let (taken, expired) = {
        let mut pool = pool().lock().unwrap();
        let expired = pool.prune_expired(now);
        let session = if let Some(list) = pool.sessions.get_mut(key) {
            let mut active = None;
            for i in (0..list.len()).rev() {
                if list[i].session.try_activate() {
                    active = Some(list.swap_remove(i).session);
                    break;
                }
            }
            active
        } else {
            None
        };
        if pool.sessions.get(key).is_some_and(Vec::is_empty) {
            pool.sessions.remove(key);
            pool.cleanup_scope_epoch(&key.scope);
        }
        sync_pool_metrics(&pool);
        if session.is_some() {
            crate::runtime::outbound::pool_metrics::telemetry("snell-v6").record_reuse();
        }
        let taken = session.map(|session| {
            let lease = pool.begin_lease(&key.scope);
            (session, lease)
        });
        (taken, expired)
    };
    drop(expired);
    taken
}

/// Close every other READY session for a key after one pooled open proves the
/// pool stale. ACTIVE sessions have already been removed by `take_session`, so
/// concurrent logical connections are never interrupted. Removing the entry
/// makes concurrent invalidations idempotent.
///
/// The removed sessions are closed under the lock but dropped only after it is
/// released. Their physical transport may itself be a `V6ReuseConn`, whose
/// `Drop` calls `release_session` and locks this same non-reentrant mutex.
fn invalidate_ready_sessions(key: &V6PoolKey) {
    let victims = {
        let mut pool = pool().lock().unwrap();
        let victims = pool.sessions.remove(key).unwrap_or_default();
        if !victims.is_empty() {
            crate::runtime::outbound::pool_metrics::telemetry("snell-v6").record_rebuild();
            crate::runtime::outbound::pool_metrics::telemetry("snell-v6")
                .record_failure(crate::runtime::outbound::pool_metrics::PoolFailure::Stale);
        }
        for entry in &victims {
            entry.session.close();
        }
        pool.cleanup_scope_epoch(&key.scope);
        sync_pool_metrics(&pool);
        victims
    };
    drop(victims);
}

fn sync_pool_metrics(pool: &V6ReusePool) {
    crate::runtime::outbound::pool_metrics::telemetry("snell-v6").sync_from_pool_iter(
        pool.sessions.values().map(Vec::len),
        pool.active_leases.values().copied(),
    );
}

#[cfg(any(test, feature = "test-support"))]
pub fn ready_session_count(
    client: &SnellV6Client,
    scope: &str,
    server: &str,
    server_port: u16,
) -> usize {
    let key = pool_key(
        client,
        scope,
        server,
        server_port,
        crate::runtime::outbound::DialOptions::default().physical_identity(),
    );
    pool()
        .lock()
        .unwrap()
        .sessions
        .get(&key)
        .map_or(0, Vec::len)
}

fn begin_scope_lease(scope: &str) -> V6ScopeLease {
    pool().lock().unwrap().begin_lease(scope)
}

fn transition_scope_lease(lease: &mut V6ScopeLease, stored_scope: &str) {
    pool().lock().unwrap().transition_lease(lease, stored_scope);
}

fn release_session(
    key: V6PoolKey,
    session: &Arc<V6ReuseSession>,
    mut lease: V6ScopeLease,
    clean: bool,
) -> bool {
    // Evicted sessions can own another `V6ReuseConn`. Dropping them while this
    // guard is alive re-enters `pool()` on the same thread and deadlocks.
    let now = Instant::now();
    let mut evicted = Vec::new();
    let pooled;
    {
        let mut pool = pool().lock().unwrap();
        evicted.extend(pool.prune_expired(now));
        let scope_is_current = pool.finish_lease(&mut lease);
        if clean && scope_is_current && session.mark_ready() {
            if !pool.sessions.contains_key(&key)
                && pool.sessions.len() >= MAX_POOL_KEYS
                && let Some(evicted_key) = pool.sessions.keys().next().cloned()
                && let Some(sessions) = pool.sessions.remove(&evicted_key)
            {
                for entry in &sessions {
                    entry.session.close();
                }
                evicted.extend(sessions.into_iter().map(|entry| entry.session));
                pool.cleanup_scope_epoch(&evicted_key.scope);
                crate::runtime::outbound::pool_metrics::telemetry("snell-v6").record_eviction();
            }
            let list = pool.sessions.entry(key).or_default();
            if list.len() >= POOL_SIZE_PER_KEY {
                let removed = list.remove(0);
                removed.session.close();
                evicted.push(removed.session);
                crate::runtime::outbound::pool_metrics::telemetry("snell-v6").record_eviction();
            }
            list.push(PooledV6Session {
                session: Arc::clone(session),
                idle_since: now,
            });
            pooled = true;
        } else {
            session.close();
            pooled = false;
        }
        sync_pool_metrics(&pool);
    }
    drop(evicted);
    pooled
}

/// Drop all pooled sessions whose transport scope starts with `prefix`
/// (policy reload/select). Callers pass an engine-scoped prefix, so this
/// must match scope prefixes like the other protocol session caches.
pub(crate) fn clear_scope(prefix: &str) {
    let victims = {
        let mut pool = pool().lock().unwrap();
        for (scope, epoch) in &mut pool.scope_epochs {
            if scope.starts_with(prefix) {
                *epoch = epoch.wrapping_add(1);
            }
        }
        let keys: Vec<V6PoolKey> = pool
            .sessions
            .keys()
            .filter(|key| key.scope.starts_with(prefix))
            .cloned()
            .collect();
        let mut victims = Vec::new();
        for key in keys {
            let list = pool.sessions.get_mut(&key).unwrap();
            for entry in list.drain(..) {
                entry.session.close();
                victims.push(entry.session);
            }
            pool.sessions.remove(&key);
        }
        let inactive_scopes = pool
            .scope_epochs
            .keys()
            .filter(|scope| {
                scope.starts_with(prefix) && !pool.active_leases.contains_key(scope.as_str())
            })
            .cloned()
            .collect::<Vec<_>>();
        for scope in inactive_scopes {
            pool.cleanup_scope_epoch(&scope);
        }
        sync_pool_metrics(&pool);
        victims
    };
    drop(victims);
}

// ---------------------------------------------------------------------------
// reuse session: one established v6 TCP connection
// ---------------------------------------------------------------------------

pub(crate) struct V6ReuseSession {
    /// Parked while READY in the pool; moved exclusively into the active
    /// `V6ReuseConn` during a logical connection so hot `poll_read`/`poll_write`
    /// paths never lock a mutex or box a future.
    conn: StdMutex<Option<V6Conn>>,
    /// Dial-time hop list copied from the physical transport, including
    /// `underlying-proxy` members. Later logical CONNECTs reuse this chain
    /// so logs keep showing the via path after a pool hit.
    route_chain: Vec<String>,
    state: AtomicU8,
}

impl V6ReuseSession {
    fn new_active(route_chain: Vec<String>) -> Self {
        Self {
            conn: StdMutex::new(None),
            route_chain,
            state: AtomicU8::new(ACTIVE),
        }
    }

    #[cfg(test)]
    fn new_with_transport(
        client: &SnellV6Client,
        transport: AnyStream,
        route_chain: Vec<String>,
    ) -> Self {
        Self {
            conn: StdMutex::new(Some(V6Conn::new_idle(client, transport))),
            route_chain,
            state: AtomicU8::new(ACTIVE),
        }
    }

    fn take_conn(&self) -> Option<V6Conn> {
        self.conn.lock().unwrap().take()
    }

    fn put_conn(&self, conn: V6Conn) {
        *self.conn.lock().unwrap() = Some(conn);
    }

    pub(crate) fn close(&self) {
        self.state.store(CLOSED, Ordering::Release);
    }

    /// Transition Ready -> Active and return true if it was Ready.
    fn try_activate(&self) -> bool {
        self.state
            .compare_exchange(READY, ACTIVE, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Transition Active -> Ready and return true if it was Active.
    fn mark_ready(&self) -> bool {
        self.state
            .compare_exchange(ACTIVE, READY, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn apply_outbound_route(&self, stream: &mut AnyStream) {
        if !self.route_chain.is_empty() {
            let node = self.route_chain.last().cloned().unwrap_or_default();
            stream.set_outbound_route(self.route_chain.clone(), node);
        }
    }

    #[cfg(test)]
    fn is_closed(&self) -> bool {
        self.state.load(Ordering::Acquire) == CLOSED
    }
}

pub(crate) struct V6ReuseConn {
    session: Arc<V6ReuseSession>,
    conn: Option<V6Conn>,
    key: V6PoolKey,
    lease: Option<V6ScopeLease>,
    read_closed: bool,
    read_failed: bool,
    write_closed: bool,
    released: bool,
}

impl V6ReuseConn {
    fn wrap(
        session: Arc<V6ReuseSession>,
        conn: V6Conn,
        key: V6PoolKey,
        lease: V6ScopeLease,
    ) -> AnyStream {
        let mut stream = AnyStream::new(Self {
            session: Arc::clone(&session),
            conn: Some(conn),
            key,
            lease: Some(lease),
            read_closed: false,
            read_failed: false,
            write_closed: false,
            released: false,
        });
        session.apply_outbound_route(&mut stream);
        stream
    }

    /// Return the session to the pool (or close it) after the logical
    /// connection ends cleanly on both sides.
    fn release(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let session = Arc::clone(&self.session);
        let key = self.key.clone();
        let Some(lease) = self.lease.take() else {
            session.close();
            return;
        };
        let clean = self.read_closed
            && self.write_closed
            && !self.read_failed
            && self.conn.as_ref().is_some_and(V6Conn::is_reusable);
        if clean {
            let mut conn = self.conn.take().expect("clean reuse conn present");
            conn.reset_for_reuse();
            session.put_conn(conn);
        }
        let pooled = release_session(key, &session, lease, clean);
        if !pooled {
            // Drop any returned transport outside SESSION_POOL so nested
            // V6ReuseConn destructors never re-enter the pool mutex.
            drop(session.take_conn());
            if self.write_closed {
                drop(self.conn.take());
            }
        }
    }
}

fn is_rejected_with_code(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<spike_snell::ReplyError>(),
            Some(spike_snell::ReplyError::RejectedWithCode(_))
        )
    })
}

/// The server a pooled session reaches and the physical path it uses.
#[derive(Clone, Copy)]
pub(crate) struct V6Node<'a> {
    pub(crate) server: &'a str,
    pub(crate) server_port: u16,
    pub(crate) physical_dial: crate::runtime::outbound::PhysicalDialIdentity,
}

/// A logical CONNECT target and how long opening it may take.
#[derive(Clone, Copy)]
pub struct V6Target<'a> {
    pub host: &'a str,
    pub port: u16,
    pub deadline: Duration,
}

/// Open a logical CONNECT on a READY pooled session, bounded by `deadline`.
/// Transport failure or timeout closes the session, invalidates sibling READY
/// sessions, and returns `Ok(None)` so the caller can rebuild once. Explicit
/// server rejections (`ReplyError::RejectedWithCode`) are surfaced immediately
/// without invalidating sibling READY sessions or silently redialing.
async fn try_open_pooled(
    client: &SnellV6Client,
    scope: &str,
    node: V6Node<'_>,
    target: V6Target<'_>,
) -> Result<Option<AnyStream>> {
    let V6Node {
        server,
        server_port,
        physical_dial,
    } = node;
    let V6Target {
        host,
        port,
        deadline,
    } = target;
    let key = pool_key(client, scope, server, server_port, physical_dial);
    let Some((session, lease)) = take_session(&key) else {
        crate::runtime::outbound::pool_metrics::telemetry("snell-v6").record_miss();
        return Ok(None);
    };
    let Some(mut conn) = session.take_conn() else {
        session.close();
        invalidate_ready_sessions(&key);
        return Ok(None);
    };
    let pooled_deadline = deadline.min(POOLED_OPEN_TIMEOUT);
    let opened = tokio::time::timeout(pooled_deadline, async move {
        conn.open_logical(host, port)
            .await
            .with_context(|| "snell v6 reuse request")?;
        conn.read_reply().await.context("snell v6 reuse reply")?;
        Ok::<V6Conn, anyhow::Error>(conn)
    })
    .await;
    match opened {
        Ok(Ok(conn)) => Ok(Some(V6ReuseConn::wrap(session, conn, key, lease))),
        Ok(Err(error)) if is_rejected_with_code(&error) => {
            session.close();
            Err(error)
        }
        Ok(Err(error)) => {
            session.close();
            invalidate_ready_sessions(&key);
            debug!(
                error = %format!("{error:#}"),
                server,
                server_port,
                "snell v6 reuse session stale; rebuilding transport"
            );
            Ok(None)
        }
        Err(_) => {
            session.close();
            invalidate_ready_sessions(&key);
            debug!(
                server,
                server_port,
                timeout_ms = pooled_deadline.as_millis() as u64,
                "snell v6 reuse session timed out; rebuilding transport"
            );
            Ok(None)
        }
    }
}

/// Open a logical CONNECT on a freshly built physical transport.
async fn open_on_transport(
    transport: AnyStream,
    client: SnellV6Client,
    lease: V6ScopeLease,
    scope: &str,
    node: V6Node<'_>,
    target: V6Target<'_>,
    route_chain: Vec<String>,
) -> Result<AnyStream> {
    let V6Target {
        host,
        port,
        deadline,
    } = target;
    let key = pool_key(
        &client,
        scope,
        node.server,
        node.server_port,
        node.physical_dial,
    );
    let session = Arc::new(V6ReuseSession::new_active(route_chain));
    let mut conn = V6Conn::new_idle(&client, transport);
    crate::runtime::outbound::pool_metrics::telemetry("snell-v6").record_created();
    let written = tokio::time::timeout(deadline, conn.open_logical(host, port))
        .await
        .map_err(|_| anyhow::anyhow!("snell v6 reuse request timed out after {deadline:?}"))
        .and_then(|result| result.with_context(|| "snell v6 reuse request"));
    if let Err(error) = written {
        session.close();
        return Err(error);
    }
    Ok(V6ReuseConn::wrap(session, conn, key, lease))
}

/// Reuse a pooled session when one is READY; otherwise invoke `connect`
/// once. A stale or unresponsive pooled session is dropped within
/// `deadline` and counts as a miss. `scope` keys the pool lookup;
/// `store_scope` maps the fresh transport's actual route chain to the
/// scope the new session is stored under (`None` keeps the lookup scope),
/// so a selection race cannot pool a session under the wrong hop path.
#[cfg(any(test, feature = "test-support"))]
pub async fn dial_reused<F, Fut, S>(
    client: SnellV6Client,
    scope: &str,
    server: &str,
    server_port: u16,
    target: V6Target<'_>,
    store_scope: S,
    connect: F,
) -> Result<AnyStream>
where
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<AnyStream>> + Send,
    S: FnOnce(&[String]) -> Option<String> + Send,
{
    let node = V6Node {
        server,
        server_port,
        physical_dial: crate::runtime::outbound::DialOptions::default().physical_identity(),
    };
    dial_reused_with_physical_identity(client, scope, node, target, store_scope, connect).await
}

pub(crate) async fn dial_reused_with_physical_identity<F, Fut, S>(
    client: SnellV6Client,
    scope: &str,
    node: V6Node<'_>,
    target: V6Target<'_>,
    store_scope: S,
    connect: F,
) -> Result<AnyStream>
where
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<AnyStream>> + Send,
    S: FnOnce(&[String]) -> Option<String> + Send,
{
    if let Some(conn) = try_open_pooled(&client, scope, node, target).await? {
        return Ok(conn);
    }
    // Register before dialing so a selection/reload clear that races an
    // in-flight transport cannot let the completed session enter the pool.
    let mut lease = begin_scope_lease(scope);
    let transport = connect().await.context("snell v6 reuse transport")?;
    let route_chain = transport.outbound_policy_chain();
    let stored_scope = store_scope(&route_chain).unwrap_or_else(|| scope.to_string());
    transition_scope_lease(&mut lease, &stored_scope);
    open_on_transport(
        transport,
        client,
        lease,
        &stored_scope,
        node,
        target,
        route_chain,
    )
    .await
}

impl AsyncRead for V6ReuseConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.read_failed {
            return Poll::Ready(Err(io::Error::other("snell v6 reader failed")));
        }
        if self.read_closed {
            return Poll::Ready(Ok(()));
        }
        let Some(conn) = self.conn.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match Pin::new(&mut *conn).poll_read(cx, buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => {
                self.read_failed = true;
                self.session.close();
                Poll::Ready(Err(error))
            }
            Poll::Ready(Ok(())) => {
                let physical_eof = conn.physical_eof();
                let logical_eof = conn.logical_read_eof();
                if physical_eof {
                    // Physical EOF is not the protocol zero chunk that
                    // completes one reusable logical connection.
                    self.session.close();
                    self.read_closed = true;
                    self.release();
                } else if logical_eof {
                    // Zero chunk: server closed this logical connection.
                    self.read_closed = true;
                    if self.write_closed {
                        self.release();
                    }
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for V6ReuseConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "snell v6 stream is shut down",
            )));
        }
        let Some(conn) = self.conn.as_mut() else {
            return Poll::Ready(Err(io::Error::other("snell v6 writer unavailable")));
        };
        Pin::new(conn).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.write_closed {
            return Poll::Ready(Ok(()));
        }
        let Some(conn) = self.conn.as_mut() else {
            return Poll::Ready(Err(io::Error::other("snell v6 writer unavailable")));
        };
        match Pin::new(&mut *conn).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                let write_closed = conn.write_closed();
                if write_closed {
                    self.write_closed = true;
                    if self.read_closed {
                        self.release();
                        drop(self.conn.take());
                    }
                }
                Poll::Ready(Ok(()))
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.write_closed {
            return Poll::Ready(Ok(()));
        }
        let Some(conn) = self.conn.as_mut() else {
            return Poll::Ready(Err(io::Error::other("snell v6 writer unavailable")));
        };
        match Pin::new(conn).poll_shutdown(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                self.write_closed = true;
                if self.read_closed {
                    self.release();
                    drop(self.conn.take());
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl Drop for V6ReuseConn {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn physical_eof_never_returns_session_to_pool() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let scope = "snell-v6-physical-eof";
        clear_scope(scope);
        let client = SnellV6Client::new(Vec::new(), Vec::new(), Mode::UnsafeRaw);
        let key = pool_key(
            &client,
            scope,
            "snell-v6.example.test",
            4400,
            crate::runtime::outbound::DialOptions::default().physical_identity(),
        );
        let (stream, peer) = tokio::io::duplex(1024);
        let server = tokio::spawn(async move {
            let (read, write) = tokio::io::split(AnyStream::new(peer));
            let mut reader = spike_snell::test_support::RawReader::new(read);
            let mut writer = spike_snell::test_support::RawWriter::new(write);
            let _ = reader.read_record().await.unwrap().unwrap();
            writer
                .write_bytes(&[spike_snell::test_support::REPLY_TUNNEL, b'x'])
                .await
                .unwrap();
            writer.flush().await.unwrap();
            let eof_marker = reader.read_record().await.unwrap().unwrap();
            assert!(eof_marker.is_empty());
            // Drop peer without sending server zero-chunk to trigger physical EOF.
        });
        let mut inner = V6Conn::new_idle(&client, AnyStream::new(stream));
        inner.open_logical("example.test", 443).await.unwrap();
        let session = Arc::new(V6ReuseSession::new_active(Vec::new()));
        let mut conn = V6ReuseConn {
            session: Arc::clone(&session),
            conn: Some(inner),
            key: key.clone(),
            lease: Some(begin_scope_lease(scope)),
            read_closed: false,
            read_failed: false,
            write_closed: false,
            released: false,
        };

        let mut one = [0u8; 1];
        conn.read_exact(&mut one).await.unwrap();
        assert_eq!(&one, b"x");
        conn.shutdown().await.unwrap();
        server.await.unwrap();

        let mut tail = Vec::new();
        conn.read_to_end(&mut tail).await.unwrap();
        assert!(tail.is_empty());

        assert!(session.is_closed());
        assert!(take_session(&key).is_none());
        clear_scope(scope);
    }

    #[test]
    fn clear_scope_invalidates_active_lease_epoch() {
        let prefix = "snell-v6-active-clear-regression:";
        let scope = "snell-v6-active-clear-regression:policy";
        let mut lease = begin_scope_lease(scope);

        clear_scope(prefix);

        let mut pool = pool().lock().unwrap();
        assert!(
            !pool.finish_lease(&mut lease),
            "a lease active during clear_scope must not return to the pool"
        );
        assert!(!pool.active_leases.contains_key(scope));
        assert!(!pool.scope_epochs.contains_key(scope));
    }

    fn test_client(tag: &str) -> SnellV6Client {
        SnellV6Client::new(tag.as_bytes().to_vec(), Vec::new(), Mode::UnsafeRaw)
    }

    fn test_key(client: &SnellV6Client, scope: &str, port: u16) -> V6PoolKey {
        pool_key(
            client,
            scope,
            "snell-v6.example.test",
            port,
            crate::runtime::outbound::DialOptions::default().physical_identity(),
        )
    }

    #[derive(Default)]
    struct DropProbeState {
        drops: std::sync::atomic::AtomicUsize,
        reentered_while_locked: std::sync::atomic::AtomicBool,
    }

    impl DropProbeState {
        fn assert_dropped(&self, expected: usize) {
            assert_eq!(self.drops.load(Ordering::Acquire), expected);
            assert!(
                !self.reentered_while_locked.load(Ordering::Acquire),
                "a transport was dropped while SESSION_POOL was locked"
            );
        }
    }

    /// Physical transport whose drop tries the pool lock again.
    /// These regressions run in isolated processes, so another test cannot
    /// turn ordinary contention into a false same-thread re-entry report.
    struct ReentrantProbe {
        state: Arc<DropProbeState>,
    }

    impl AsyncRead for ReentrantProbe {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for ReentrantProbe {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Drop for ReentrantProbe {
        fn drop(&mut self) {
            let locked = pool().try_lock().is_err();
            self.state
                .reentered_while_locked
                .fetch_or(locked, Ordering::AcqRel);
            self.state.drops.fetch_add(1, Ordering::Release);
        }
    }

    fn pooled_probe_session(
        client: SnellV6Client,
        state: &Arc<DropProbeState>,
    ) -> Arc<V6ReuseSession> {
        Arc::new(V6ReuseSession::new_with_transport(
            &client,
            AnyStream::new(ReentrantProbe {
                state: Arc::clone(state),
            }),
            Vec::new(),
        ))
    }

    #[test]
    fn invalidate_drops_sibling_after_releasing_pool_lock() {
        if !reuse_test_support::in_isolated_process(
            module_path!(),
            "invalidate_drops_sibling_after_releasing_pool_lock",
        ) {
            return;
        }
        let scope = "snell-v6-invalidate-reentry";
        clear_scope(scope);
        let client = test_client(scope);
        let key = test_key(&client, scope, 4401);
        let probe = Arc::new(DropProbeState::default());
        let sibling = pooled_probe_session(client, &probe);
        assert!(sibling.mark_ready());
        pool()
            .lock()
            .unwrap()
            .sessions
            .entry(key.clone())
            .or_default()
            .push(PooledV6Session::new(Arc::clone(&sibling)));
        drop(sibling);

        invalidate_ready_sessions(&key);

        probe.assert_dropped(1);
        assert!(!pool().lock().unwrap().sessions.contains_key(&key));
        invalidate_ready_sessions(&key);
        probe.assert_dropped(1);
        clear_scope(scope);
    }

    #[test]
    fn capacity_eviction_drops_sessions_after_releasing_pool_lock() {
        if !reuse_test_support::in_isolated_process(
            module_path!(),
            "capacity_eviction_drops_sessions_after_releasing_pool_lock",
        ) {
            return;
        }
        let scope = "snell-v6-capacity-reentry";
        clear_scope(scope);
        let client = test_client(scope);
        let kept = test_key(&client, scope, 20_000);
        let probe = Arc::new(DropProbeState::default());
        let inserted = (0..MAX_POOL_KEYS)
            .map(|index| test_key(&client, scope, index as u16))
            .collect::<Vec<_>>();
        {
            let mut pool = pool().lock().unwrap();
            assert!(pool.sessions.is_empty(), "isolated pool must start empty");
            for key in &inserted {
                let session = pooled_probe_session(client.clone(), &probe);
                assert!(session.mark_ready());
                pool.sessions
                    .insert(key.clone(), vec![PooledV6Session::new(session)]);
            }
        }
        let returning = pooled_probe_session(client, &probe);
        let lease = begin_scope_lease(scope);
        release_session(kept.clone(), &returning, lease, true);
        drop(returning);

        probe.assert_dropped(1);
        let pool = pool().lock().unwrap();
        assert_eq!(pool.sessions.len(), MAX_POOL_KEYS);
        assert_eq!(pool.sessions.get(&kept).map(Vec::len), Some(1));
        assert_eq!(
            inserted
                .iter()
                .filter(|key| !pool.sessions.contains_key(*key))
                .count(),
            1,
            "exactly one key from the fixture must be evicted"
        );
        drop(pool);
        clear_scope(scope);
        probe.assert_dropped(MAX_POOL_KEYS + 1);
    }

    #[test]
    fn per_key_eviction_drops_session_after_releasing_pool_lock() {
        if !reuse_test_support::in_isolated_process(
            module_path!(),
            "per_key_eviction_drops_session_after_releasing_pool_lock",
        ) {
            return;
        }
        let scope = "snell-v6-per-key-reentry";
        clear_scope(scope);
        let client = test_client(scope);
        let key = test_key(&client, scope, 4402);
        let probe = Arc::new(DropProbeState::default());
        {
            let mut pool = pool().lock().unwrap();
            let list = pool.sessions.entry(key.clone()).or_default();
            for _ in 0..POOL_SIZE_PER_KEY {
                let session = pooled_probe_session(client.clone(), &probe);
                assert!(session.mark_ready());
                list.push(PooledV6Session::new(session));
            }
        }
        let returning = pooled_probe_session(client, &probe);
        let lease = begin_scope_lease(scope);
        release_session(key.clone(), &returning, lease, true);
        drop(returning);

        probe.assert_dropped(1);
        assert_eq!(
            pool().lock().unwrap().sessions.get(&key).map(Vec::len),
            Some(POOL_SIZE_PER_KEY)
        );
        clear_scope(scope);
        probe.assert_dropped(POOL_SIZE_PER_KEY + 1);
    }

    #[test]
    fn clear_scope_drops_sessions_after_releasing_pool_lock() {
        if !reuse_test_support::in_isolated_process(
            module_path!(),
            "clear_scope_drops_sessions_after_releasing_pool_lock",
        ) {
            return;
        }
        let prefix = "snell-v6-clear-reentry:";
        let scope = "snell-v6-clear-reentry:policy";
        clear_scope(prefix);
        let client = test_client(scope);
        let key = test_key(&client, scope, 4403);
        let probe = Arc::new(DropProbeState::default());
        let session = pooled_probe_session(client, &probe);
        assert!(session.mark_ready());
        pool()
            .lock()
            .unwrap()
            .sessions
            .insert(key, vec![PooledV6Session::new(session)]);

        clear_scope(prefix);

        probe.assert_dropped(1);
        clear_scope(prefix);
        probe.assert_dropped(1);
    }

    #[test]
    fn clear_scope_rejects_old_lease_but_accepts_a_new_one() {
        let prefix = "snell-v6-clear-lease:";
        let scope = "snell-v6-clear-lease:policy";
        clear_scope(prefix);
        let client = test_client(scope);
        let key = test_key(&client, scope, 4404);
        let old_session = pooled_probe_session(client.clone(), &Arc::new(Default::default()));
        let old_lease = begin_scope_lease(scope);

        clear_scope(prefix);
        release_session(key.clone(), &old_session, old_lease, true);

        assert!(
            !pool().lock().unwrap().sessions.contains_key(&key),
            "a lease active during clear_scope must not return its session"
        );

        let fresh = pooled_probe_session(client, &Arc::new(Default::default()));
        let fresh_lease = begin_scope_lease(scope);
        release_session(key.clone(), &fresh, fresh_lease, true);
        assert_eq!(
            pool().lock().unwrap().sessions.get(&key).map(Vec::len),
            Some(1),
            "a lease begun after clear_scope must be able to return"
        );
        clear_scope(prefix);
    }
}

#[cfg(test)]
mod reuse_test_support;

#[cfg(test)]
mod reuse_tests;
