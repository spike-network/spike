//! Bounded, stampede-safe storage for multiplexed QUIC sessions.

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::sync::{Arc, Mutex};
use tokio::sync::OnceCell;

pub(crate) type SessionCell<V> = Arc<OnceCell<Arc<V>>>;

pub(crate) struct SessionInvalidationGuard<'a, K, V>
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
    pub(crate) fn disarm(mut self) {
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

pub(crate) struct SessionCache<K, V> {
    capacity: usize,
    entries: Mutex<HashMap<K, SessionCell<V>>>,
    telemetry: &'static super::pool_metrics::PoolTelemetry,
}

impl<K, V> SessionCache<K, V>
where
    K: Clone + Eq + Hash,
{
    pub(crate) fn new(name: &'static str, capacity: usize) -> Self {
        Self::with_telemetry(capacity, super::pool_metrics::telemetry(name))
    }

    fn with_telemetry(
        capacity: usize,
        telemetry: &'static super::pool_metrics::PoolTelemetry,
    ) -> Self {
        assert!(capacity > 0, "QUIC session cache must not be empty");
        Self {
            capacity,
            entries: Mutex::new(HashMap::new()),
            telemetry,
        }
    }

    fn sync_current(&self, entries: &HashMap<K, SessionCell<V>>) {
        self.telemetry.set_cache_current(
            entries.len(),
            entries.values().filter(|cell| cell.get().is_some()).count(),
        );
    }

    pub(crate) async fn get_or_try_init<E, F, Fut>(
        &self,
        key: K,
        init: F,
    ) -> Result<(SessionCell<V>, Arc<V>), E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Arc<V>, E>>,
    {
        let cell = {
            let mut entries = self.entries.lock().unwrap();
            if let Some(cell) = entries.get(&key) {
                if cell.get().is_some() {
                    self.telemetry.record_reuse();
                } else {
                    self.telemetry.record_miss();
                }
                Arc::clone(cell)
            } else {
                self.telemetry.record_miss();
                if entries.len() >= self.capacity
                    && let Some(evicted) = entries.keys().next().cloned()
                {
                    entries.remove(&evicted);
                    self.telemetry.record_eviction();
                }
                let cell = Arc::new(OnceCell::new());
                entries.insert(key, Arc::clone(&cell));
                self.sync_current(&entries);
                cell
            }
        };
        let initialized = cell
            .get_or_try_init(|| async {
                match init().await {
                    Ok(value) => {
                        self.telemetry.record_created();
                        Ok(value)
                    }
                    Err(error) => {
                        self.telemetry
                            .record_failure(super::pool_metrics::PoolFailure::Connect);
                        Err(error)
                    }
                }
            })
            .await?;
        let value = Arc::clone(initialized);
        let entries = self.entries.lock().unwrap();
        self.sync_current(&entries);
        Ok((cell, value))
    }

    pub(crate) fn get(&self, key: &K) -> Option<(SessionCell<V>, Arc<V>)> {
        let cell = Arc::clone(self.entries.lock().unwrap().get(key)?);
        let value = Arc::clone(cell.get()?);
        self.telemetry.record_reuse();
        Some((cell, value))
    }

    pub(crate) fn remove_if(&self, key: &K, expected: &SessionCell<V>) {
        let mut entries = self.entries.lock().unwrap();
        if entries
            .get(key)
            .is_some_and(|current| Arc::ptr_eq(current, expected))
        {
            entries.remove(key);
            self.telemetry.record_rebuild();
            self.sync_current(&entries);
        }
    }

    pub(crate) fn invalidate_on_drop(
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

    pub(crate) fn retain(&self, mut keep: impl FnMut(&K) -> bool) {
        let mut entries = self.entries.lock().unwrap();
        entries.retain(|key, _| keep(key));
        self.sync_current(&entries);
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

    #[tokio::test]
    async fn concurrent_callers_share_one_initialization() {
        let cache = Arc::new(SessionCache::<u8, usize>::new("tuic-tcp", 4));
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
        let cache = SessionCache::<u8, usize>::new("tuic-udp", 2);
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
        cache
            .get_or_try_init(3, || async { Ok::<_, ()>(Arc::new(3)) })
            .await
            .unwrap();
        assert_eq!(cache.len(), 2);
        cache.retain(|key| *key == 3);
        assert_eq!(cache.len(), 1);
    }

    #[tokio::test]
    async fn invalidation_guard_removes_only_an_unfinished_session() {
        let cache = SessionCache::<u8, usize>::new("dns-doq", 2);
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
        let telemetry = Box::leak(Box::new(super::super::pool_metrics::PoolTelemetry::new(
            "fault-injection-session-cache",
            2,
            1,
            false,
        )));
        let cache = SessionCache::<u8, usize>::with_telemetry(2, telemetry);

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
