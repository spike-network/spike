//! Bounded, stampede-safe storage and telemetry for multiplexed QUIC sessions.

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, OnceCell, Semaphore};

/// How often an otherwise quiet proxy session pings its server.
pub const LIVENESS_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(1);
/// How long a session (or a handshake) may go without hearing from the
/// server before it is treated as dead. QUIC raises this to three probe
/// timeouts on slow paths, so a high-latency server is not cut off early.
pub const LIVENESS_IDLE_TIMEOUT: Duration = Duration::from_secs(3);

/// Apply the shared dead-server detection to a proxy session transport.
pub fn apply_liveness(transport: &mut quinn::TransportConfig, handshake_timeout: Option<Duration>) {
    transport.keep_alive_interval(Some(LIVENESS_KEEP_ALIVE_INTERVAL));
    // Quinn applies this idle budget during the handshake too. Keep the
    // default when no probe timeout was set or when it is shorter.
    let idle = handshake_timeout
        .unwrap_or_default()
        .max(LIVENESS_IDLE_TIMEOUT);
    let idle = quinn::IdleTimeout::try_from(idle)
        .unwrap_or_else(|_| quinn::IdleTimeout::from(quinn::VarInt::MAX));
    transport.max_idle_timeout(Some(idle));
}

#[cfg(test)]
#[test]
fn explicit_quic_timeout_extends_the_default_liveness_budget() {
    for (configured, expected_ms) in [
        (None, 3000),
        (Some(Duration::from_secs(1)), 3000),
        (Some(Duration::from_secs(6)), 6000),
    ] {
        let mut config = quinn::TransportConfig::default();
        apply_liveness(&mut config, configured);
        let rendered = format!("{config:?}");
        assert!(
            rendered.contains(&format!("max_idle_timeout: Some({expected_ms})")),
            "{rendered}"
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionPoolSnapshot {
    pub name: &'static str,
    pub max_keys: usize,
    pub max_sessions_per_key: usize,
    pub keys: usize,
    pub sessions: usize,
    pub active: Option<usize>,
    pub reuses_total: u64,
    pub misses_total: u64,
    pub created_total: u64,
    pub rebuilds_total: u64,
    pub evictions_total: u64,
    pub failures_total: u64,
    pub last_failure: Option<&'static str>,
}

#[derive(Debug, Clone, Copy)]
pub enum PoolFailure {
    Connect = 1,
    Stale = 2,
    Capacity = 3,
    Protocol = 4,
}

impl PoolFailure {
    fn label(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Stale => "stale",
            Self::Capacity => "capacity",
            Self::Protocol => "protocol",
        }
    }
}

pub struct PoolTelemetry {
    name: &'static str,
    max_keys: usize,
    max_sessions_per_key: usize,
    active_supported: bool,
    keys: AtomicUsize,
    sessions: AtomicUsize,
    active: AtomicUsize,
    reuses_total: AtomicU64,
    misses_total: AtomicU64,
    created_total: AtomicU64,
    rebuilds_total: AtomicU64,
    evictions_total: AtomicU64,
    failures_total: AtomicU64,
    last_failure: AtomicUsize,
}

impl PoolTelemetry {
    pub const fn new(
        name: &'static str,
        max_keys: usize,
        max_sessions_per_key: usize,
        active_supported: bool,
    ) -> Self {
        Self {
            name,
            max_keys,
            max_sessions_per_key,
            active_supported,
            keys: AtomicUsize::new(0),
            sessions: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            reuses_total: AtomicU64::new(0),
            misses_total: AtomicU64::new(0),
            created_total: AtomicU64::new(0),
            rebuilds_total: AtomicU64::new(0),
            evictions_total: AtomicU64::new(0),
            failures_total: AtomicU64::new(0),
            last_failure: AtomicUsize::new(0),
        }
    }

    pub fn set_current(&self, keys: usize, sessions: usize, active: usize) {
        let active = if self.active_supported { active } else { 0 };
        self.keys.store(keys, Ordering::Relaxed);
        self.sessions.store(sessions, Ordering::Relaxed);
        self.active.store(active, Ordering::Relaxed);
    }

    pub fn sync_from_pool_iter(
        &self,
        sessions_per_key: impl IntoIterator<Item = usize>,
        active_per_key: impl IntoIterator<Item = usize>,
    ) {
        let mut keys = 0usize;
        let mut sessions = 0usize;
        for count in sessions_per_key {
            keys += 1;
            sessions = sessions.saturating_add(count);
        }
        let active = if self.active_supported {
            active_per_key
                .into_iter()
                .fold(0usize, usize::saturating_add)
        } else {
            0
        };
        self.keys.store(keys, Ordering::Relaxed);
        self.sessions.store(sessions, Ordering::Relaxed);
        self.active.store(active, Ordering::Relaxed);
    }

    fn set_cache_current(&self, keys: usize, sessions: usize) {
        self.keys.store(keys, Ordering::Relaxed);
        if self.name != "h3-connect" {
            self.sessions.store(sessions, Ordering::Relaxed);
        }
    }

    pub fn session_opened(&self) {
        self.sessions.fetch_add(1, Ordering::Relaxed);
    }

    pub fn session_closed(&self) {
        let _ = self
            .sessions
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_sub(1))
            });
    }

    pub fn active_opened(&self) {
        self.active.fetch_add(1, Ordering::Relaxed);
    }

    pub fn active_closed(&self) {
        let _ = self
            .active
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_sub(1))
            });
    }

    pub fn record_reuse(&self) {
        self.reuses_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_miss(&self) {
        self.misses_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_created(&self) {
        self.created_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_rebuild(&self) {
        self.rebuilds_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_eviction(&self) {
        self.evictions_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_failure(&self, failure: PoolFailure) {
        self.failures_total.fetch_add(1, Ordering::Relaxed);
        self.last_failure.store(failure as usize, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> SessionPoolSnapshot {
        let failure = match self.last_failure.load(Ordering::Relaxed) {
            value if value == PoolFailure::Connect as usize => Some(PoolFailure::Connect.label()),
            value if value == PoolFailure::Stale as usize => Some(PoolFailure::Stale.label()),
            value if value == PoolFailure::Capacity as usize => Some(PoolFailure::Capacity.label()),
            value if value == PoolFailure::Protocol as usize => Some(PoolFailure::Protocol.label()),
            _ => None,
        };
        SessionPoolSnapshot {
            name: self.name,
            max_keys: self.max_keys,
            max_sessions_per_key: self.max_sessions_per_key,
            keys: self.keys.load(Ordering::Relaxed),
            sessions: self.sessions.load(Ordering::Relaxed),
            active: self
                .active_supported
                .then(|| self.active.load(Ordering::Relaxed)),
            reuses_total: self.reuses_total.load(Ordering::Relaxed),
            misses_total: self.misses_total.load(Ordering::Relaxed),
            created_total: self.created_total.load(Ordering::Relaxed),
            rebuilds_total: self.rebuilds_total.load(Ordering::Relaxed),
            evictions_total: self.evictions_total.load(Ordering::Relaxed),
            failures_total: self.failures_total.load(Ordering::Relaxed),
            last_failure: failure,
        }
    }
}

pub type SessionCell<V> = Arc<OnceCell<Arc<V>>>;

struct SessionUse<'a, V> {
    cell: Option<SessionCell<V>>,
    available: &'a Notify,
}

impl<V> Drop for SessionUse<'_, V> {
    fn drop(&mut self) {
        // Drop the reference before waking admission waiters, so abandoned
        // (failed/cancelled) cells become eligible for eviction immediately.
        drop(self.cell.take());
        self.available.notify_waiters();
    }
}

struct SessionEntry<V> {
    cell: SessionCell<V>,
    last_access: u64,
}

struct SessionEntries<K, V> {
    values: HashMap<K, SessionEntry<V>>,
    next_access: u64,
}

impl<K, V> SessionEntries<K, V>
where
    K: Clone + Eq + Hash,
{
    fn new() -> Self {
        Self {
            values: HashMap::new(),
            next_access: 0,
        }
    }

    fn access_sequence(&mut self) -> u64 {
        let sequence = self.next_access;
        self.next_access = self.next_access.saturating_add(1);
        sequence
    }

    fn counts(&self) -> (usize, usize) {
        let initialized = self
            .values
            .values()
            .filter(|entry| entry.cell.get().is_some())
            .count();
        (self.values.len(), initialized)
    }

    fn admit(
        &mut self,
        key: &K,
        capacity: usize,
        telemetry: &PoolTelemetry,
    ) -> Option<SessionCell<V>> {
        let access = self.access_sequence();
        if let Some(entry) = self.values.get_mut(key) {
            entry.last_access = access;
            if entry.cell.get().is_some() {
                telemetry.record_reuse();
            } else {
                telemetry.record_miss();
            }
            return Some(Arc::clone(&entry.cell));
        }
        if self.values.len() >= capacity
            && let Some(evicted) = self
                .values
                .iter()
                .filter(|(_, entry)| {
                    entry.cell.get().is_some() || Arc::strong_count(&entry.cell) == 1
                })
                .min_by_key(|(_, entry)| (Arc::strong_count(&entry.cell) > 1, entry.last_access))
                .map(|(candidate, _)| candidate.clone())
        {
            self.values.remove(&evicted);
            telemetry.record_eviction();
        }
        if self.values.len() >= capacity {
            return None;
        }
        telemetry.record_miss();
        let cell = Arc::new(OnceCell::new());
        self.values.insert(
            key.clone(),
            SessionEntry {
                cell: Arc::clone(&cell),
                last_access: access,
            },
        );
        Some(cell)
    }

    fn lookup_initialized(&mut self, key: &K) -> Option<SessionCell<V>> {
        let access = self.access_sequence();
        let entry = self.values.get_mut(key)?;
        entry.cell.get()?;
        entry.last_access = access;
        Some(Arc::clone(&entry.cell))
    }

    fn remove_matching(&mut self, key: &K, expected: &SessionCell<V>) -> bool {
        if self
            .values
            .get(key)
            .is_some_and(|current| Arc::ptr_eq(&current.cell, expected))
        {
            self.values.remove(key);
            true
        } else {
            false
        }
    }

    fn retain_keys(&mut self, mut keep: impl FnMut(&K) -> bool) {
        self.values.retain(|key, _| keep(key));
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.values.len()
    }
}

pub struct SessionInvalidationGuard<'a, K, V>
where
    K: Clone + Eq + Hash,
{
    cache: &'a SessionCache<K, V>,
    key: K,
    cell: SessionCell<V>,
    armed: bool,
}

impl<K, V> SessionInvalidationGuard<'_, K, V>
where
    K: Clone + Eq + Hash,
{
    pub fn disarm(mut self) {
        self.armed = false;
    }
}

impl<K, V> Drop for SessionInvalidationGuard<'_, K, V>
where
    K: Clone + Eq + Hash,
{
    fn drop(&mut self) {
        if self.armed {
            self.cache.remove_if(&self.key, &self.cell);
        }
    }
}

pub struct SessionCache<K, V> {
    capacity: usize,
    entries: Mutex<SessionEntries<K, V>>,
    telemetry: &'static PoolTelemetry,
    available: Notify,
    initializations: Semaphore,
}

impl<K, V> SessionCache<K, V>
where
    K: Clone + Eq + Hash,
{
    pub fn new(capacity: usize, telemetry: &'static PoolTelemetry) -> Self {
        assert!(capacity > 0, "QUIC session cache must not be empty");
        Self {
            capacity,
            entries: Mutex::new(SessionEntries::new()),
            telemetry,
            available: Notify::new(),
            initializations: Semaphore::new(capacity),
        }
    }

    fn sync_current(&self, entries: &SessionEntries<K, V>) {
        let (keys, initialized) = entries.counts();
        self.telemetry.set_cache_current(keys, initialized);
    }

    pub async fn get_or_try_init<E, F, Fut>(
        &self,
        key: K,
        init: F,
    ) -> Result<(SessionCell<V>, Arc<V>), E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Arc<V>, E>>,
    {
        let usage = loop {
            let available = self.available.notified();
            tokio::pin!(available);
            available.as_mut().enable();
            let cell = self.admit(&key);
            if let Some(cell) = cell {
                break SessionUse {
                    cell: Some(cell),
                    available: &self.available,
                };
            }
            available.await;
        };
        let cell = usage.cell.as_ref().expect("session use owns its cell");
        let initialized = cell
            .get_or_try_init(|| async {
                // Explicit invalidation may detach an old generation's cell.
                // Its initialization still counts until completion/cancellation.
                let _permit = self
                    .initializations
                    .acquire()
                    .await
                    .expect("session admission stays open");
                match init().await {
                    Ok(value) => {
                        self.telemetry.record_created();
                        Ok(value)
                    }
                    Err(error) => {
                        self.telemetry.record_failure(PoolFailure::Connect);
                        Err(error)
                    }
                }
            })
            .await?;
        let value = Arc::clone(initialized);
        let entries = self.entries.lock().unwrap();
        self.sync_current(&entries);
        Ok((Arc::clone(cell), value))
    }

    fn admit(&self, key: &K) -> Option<SessionCell<V>> {
        let mut entries = self.entries.lock().unwrap();
        let cell = entries.admit(key, self.capacity, self.telemetry)?;
        self.sync_current(&entries);
        Some(cell)
    }

    pub fn get(&self, key: &K) -> Option<(SessionCell<V>, Arc<V>)> {
        let cell = self.entries.lock().unwrap().lookup_initialized(key)?;
        let value = Arc::clone(cell.get()?);
        self.telemetry.record_reuse();
        Some((cell, value))
    }

    pub fn remove_if(&self, key: &K, expected: &SessionCell<V>) {
        let mut entries = self.entries.lock().unwrap();
        if entries.remove_matching(key, expected) {
            self.telemetry.record_rebuild();
            self.sync_current(&entries);
            self.available.notify_waiters();
        }
    }

    pub fn invalidate_on_drop(
        &self,
        key: K,
        cell: SessionCell<V>,
    ) -> SessionInvalidationGuard<'_, K, V> {
        SessionInvalidationGuard {
            cache: self,
            key,
            cell,
            armed: true,
        }
    }

    pub fn retain(&self, keep: impl FnMut(&K) -> bool) {
        let mut entries = self.entries.lock().unwrap();
        entries.retain_keys(keep);
        self.sync_current(&entries);
        self.available.notify_waiters();
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn telemetry(name: &'static str, capacity: usize) -> &'static PoolTelemetry {
        Box::leak(Box::new(PoolTelemetry::new(name, capacity, 1, false)))
    }

    async fn assert_pending<F: Future>(mut future: std::pin::Pin<&mut F>) {
        assert!(
            std::future::poll_fn(|cx| std::task::Poll::Ready(future.as_mut().poll(cx)))
                .await
                .is_pending()
        );
    }

    #[tokio::test]
    async fn capacity_contention_keeps_pending_key_discoverable() {
        let cache = SessionCache::<u8, usize>::new(1, telemetry("pending-contention", 1));
        let release = Notify::new();
        let calls = AtomicUsize::new(0);
        let mut first = Box::pin(cache.get_or_try_init(1, || async {
            calls.fetch_add(1, Ordering::SeqCst);
            release.notified().await;
            Ok::<_, ()>(Arc::new(10))
        }));
        assert_pending(first.as_mut()).await;
        let mut other = Box::pin(cache.get_or_try_init(2, || async { Ok::<_, ()>(Arc::new(20)) }));
        assert_pending(other.as_mut()).await;
        let mut same = Box::pin(cache.get_or_try_init(1, || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok::<_, ()>(Arc::new(99))
        }));
        assert_pending(same.as_mut()).await;
        assert_eq!(cache.len(), 1);
        release.notify_one();
        let (_, first_value) = first.await.unwrap();
        let (_, same_value) = same.await.unwrap();
        assert!(Arc::ptr_eq(&first_value, &same_value));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(*other.await.unwrap().1, 20);
        assert_eq!(cache.len(), 1);
    }

    #[tokio::test]
    async fn cancellation_and_failure_release_admission() {
        let cache = SessionCache::<u8, usize>::new(1, telemetry("pending-cancellation", 1));
        let mut first =
            Box::pin(cache.get_or_try_init(1, std::future::pending::<Result<Arc<usize>, ()>>));
        assert_pending(first.as_mut()).await;
        let mut other = Box::pin(cache.get_or_try_init(2, || async { Ok::<_, ()>(Arc::new(20)) }));
        assert_pending(other.as_mut()).await;
        drop(first);
        assert_eq!(
            *tokio::time::timeout(std::time::Duration::from_secs(1), other)
                .await
                .unwrap()
                .unwrap()
                .1,
            20
        );

        let release = Notify::new();
        let mut failing = Box::pin(cache.get_or_try_init(3, || async {
            release.notified().await;
            Err::<Arc<usize>, _>("failed")
        }));
        assert_pending(failing.as_mut()).await;
        let mut retry =
            Box::pin(cache.get_or_try_init(3, || async { Ok::<_, &str>(Arc::new(30)) }));
        assert_pending(retry.as_mut()).await;
        release.notify_one();
        assert_eq!(failing.await.unwrap_err(), "failed");
        assert_eq!(*retry.await.unwrap().1, 30);
    }

    #[tokio::test]
    async fn invalidated_initialization_still_counts_toward_capacity() {
        let cache = SessionCache::<u8, usize>::new(1, telemetry("pending-invalidation", 1));
        let release = Notify::new();
        let mut old = Box::pin(cache.get_or_try_init(1, || async {
            release.notified().await;
            Ok::<_, ()>(Arc::new(10))
        }));
        assert_pending(old.as_mut()).await;
        let old_cell = Arc::clone(&cache.entries.lock().unwrap().values[&1].cell);
        cache.retain(|_| false);
        let started = AtomicUsize::new(0);
        let mut replacement = Box::pin(cache.get_or_try_init(1, || async {
            started.fetch_add(1, Ordering::SeqCst);
            Ok::<_, ()>(Arc::new(11))
        }));
        assert_pending(replacement.as_mut()).await;
        assert_eq!(started.load(Ordering::SeqCst), 0);
        cache.remove_if(&1, &old_cell);
        assert_eq!(
            cache.len(),
            1,
            "old completion must not remove its replacement"
        );
        release.notify_one();
        assert_eq!(*old.await.unwrap().1, 10);
        assert_eq!(*replacement.await.unwrap().1, 11);
        assert_eq!(*cache.get(&1).unwrap().1, 11);
    }

    #[tokio::test]
    async fn cancelled_initializer_hands_same_cell_to_waiter() {
        let cache = SessionCache::<u8, usize>::new(1, telemetry("pending-handoff", 1));
        let mut first =
            Box::pin(cache.get_or_try_init(1, std::future::pending::<Result<Arc<usize>, ()>>));
        assert_pending(first.as_mut()).await;
        let mut same = Box::pin(cache.get_or_try_init(1, || async { Ok::<_, ()>(Arc::new(10)) }));
        assert_pending(same.as_mut()).await;
        drop(first);
        assert_eq!(
            *tokio::time::timeout(std::time::Duration::from_secs(1), same)
                .await
                .unwrap()
                .unwrap()
                .1,
            10
        );
        assert_eq!(cache.len(), 1);
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_initialization() {
        let cache = Arc::new(SessionCache::<u8, usize>::new(4, telemetry("tuic-tcp", 4)));
        let initializations = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let cache = Arc::clone(&cache);
            let initializations = Arc::clone(&initializations);
            tasks.push(tokio::spawn(async move {
                let (_, value) = cache
                    .get_or_try_init(1, || async move {
                        initializations.fetch_add(1, Ordering::SeqCst);
                        tokio::task::yield_now().await;
                        Ok::<_, ()>(Arc::new(42))
                    })
                    .await
                    .unwrap();
                assert_eq!(*value, 42);
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(initializations.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cache_is_bounded_and_supports_targeted_invalidation() {
        let cache = SessionCache::<u8, usize>::new(2, telemetry("tuic-udp", 2));
        let (first_cell, _) = cache
            .get_or_try_init(1, || async { Ok::<_, ()>(Arc::new(1)) })
            .await
            .unwrap();
        cache.remove_if(&1, &first_cell);
        assert_eq!(cache.len(), 0);
        let (_, first_replacement) = cache
            .get_or_try_init(1, || async { Ok::<_, ()>(Arc::new(11)) })
            .await
            .unwrap();
        cache.remove_if(&1, &first_cell);
        let (_, cached_replacement) = cache.get(&1).unwrap();
        assert_eq!(
            *cached_replacement, *first_replacement,
            "a stale cell must not remove its replacement"
        );
        cache
            .get_or_try_init(2, || async { Ok::<_, ()>(Arc::new(2)) })
            .await
            .unwrap();
        assert!(cache.get(&1).is_some(), "key 1 should become most recent");
        cache
            .get_or_try_init(3, || async { Ok::<_, ()>(Arc::new(3)) })
            .await
            .unwrap();
        assert_eq!(cache.len(), 2);
        assert!(cache.get(&1).is_some(), "recent key must remain cached");
        assert!(cache.get(&2).is_none(), "least-recent key must be evicted");
        cache.retain(|key| *key == 3);
        assert_eq!(cache.len(), 1);
    }

    #[tokio::test]
    async fn invalidation_guard_removes_only_an_unfinished_session() {
        let cache = SessionCache::<u8, usize>::new(2, telemetry("dns-doq", 2));
        let (cell, _) = cache
            .get_or_try_init(1, || async { Ok::<_, ()>(Arc::new(1)) })
            .await
            .unwrap();
        drop(cache.invalidate_on_drop(1, cell));
        assert_eq!(cache.len(), 0);
        let (cell, _) = cache
            .get_or_try_init(1, || async { Ok::<_, ()>(Arc::new(2)) })
            .await
            .unwrap();
        cache.invalidate_on_drop(1, cell).disarm();
        assert_eq!(cache.len(), 1);
    }

    #[tokio::test]
    async fn initialization_failure_is_retryable_and_updates_lifecycle_metrics() {
        let telemetry = Box::leak(Box::new(PoolTelemetry::new(
            "fault-injection-session-cache",
            2,
            1,
            false,
        )));
        let cache = SessionCache::<u8, usize>::new(2, telemetry);
        let failed = cache
            .get_or_try_init(1, || async {
                Err::<Arc<usize>, _>("injected connect failure")
            })
            .await;
        assert_eq!(failed.unwrap_err(), "injected connect failure");
        let after_failure = telemetry.snapshot();
        assert_eq!(after_failure.keys, 1);
        assert_eq!(after_failure.sessions, 0);
        assert_eq!(after_failure.misses_total, 1);
        assert_eq!(after_failure.reuses_total, 0);
        assert_eq!(after_failure.failures_total, 1);
        assert_eq!(after_failure.last_failure, Some("connect"));
        let (cell, value) = cache
            .get_or_try_init(1, || async { Ok::<_, &str>(Arc::new(7)) })
            .await
            .unwrap();
        assert_eq!(*value, 7);
        let after_retry = telemetry.snapshot();
        assert_eq!(after_retry.sessions, 1);
        assert_eq!(after_retry.misses_total, 2);
        assert_eq!(after_retry.reuses_total, 0);
        assert_eq!(after_retry.created_total, 1);
        assert!(cache.get(&1).is_some());
        cache.remove_if(&1, &cell);
        let after_invalidation = telemetry.snapshot();
        assert_eq!(after_invalidation.keys, 0);
        assert_eq!(after_invalidation.sessions, 0);
        assert_eq!(after_invalidation.reuses_total, 1);
        assert_eq!(after_invalidation.rebuilds_total, 1);
    }
}
