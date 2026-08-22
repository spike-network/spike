//! Bounded, stampede-safe storage for multiplexed QUIC sessions.

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::sync::{Arc, Mutex};
use tokio::sync::OnceCell;

pub(crate) type SessionCell<V> = Arc<OnceCell<Arc<V>>>;

pub(crate) struct SessionCache<K, V> {
    capacity: usize,
    entries: Mutex<HashMap<K, SessionCell<V>>>,
}

/// Bounded storage for protocol sessions that may only have one active owner.
///
/// Entries remain registered while leased out so targeted invalidation can
/// advance their epoch. A lease from an older epoch is discarded instead of
/// returning to the ready pool after a route change or reload.
pub(crate) struct ExclusivePool<K, V> {
    capacity: usize,
    max_ready_per_key: usize,
    state: Mutex<ExclusivePoolState<K, V>>,
}

struct ExclusivePoolState<K, V> {
    entries: HashMap<K, ExclusivePoolEntry<V>>,
    ready: usize,
}

struct ExclusivePoolEntry<V> {
    epoch: u64,
    active: usize,
    ready: Vec<V>,
}

pub(crate) struct ExclusiveLease<'a, K, V>
where
    K: Clone + Eq + Hash,
{
    pool: &'a ExclusivePool<K, V>,
    key: Option<K>,
    epoch: u64,
    value: Option<V>,
}

impl<K, V> SessionCache<K, V>
where
    K: Clone + Eq + Hash,
{
    pub(crate) fn new(capacity: usize) -> Self {
        assert!(capacity > 0, "QUIC session cache must not be empty");
        Self {
            capacity,
            entries: Mutex::new(HashMap::new()),
        }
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
                Arc::clone(cell)
            } else {
                if entries.len() >= self.capacity
                    && let Some(evicted) = entries.keys().next().cloned()
                {
                    entries.remove(&evicted);
                }
                let cell = Arc::new(OnceCell::new());
                entries.insert(key, Arc::clone(&cell));
                cell
            }
        };
        let value = Arc::clone(cell.get_or_try_init(init).await?);
        Ok((cell, value))
    }

    pub(crate) fn get(&self, key: &K) -> Option<(SessionCell<V>, Arc<V>)> {
        let cell = Arc::clone(self.entries.lock().unwrap().get(key)?);
        let value = Arc::clone(cell.get()?);
        Some((cell, value))
    }

    pub(crate) fn remove_if(&self, key: &K, expected: &SessionCell<V>) {
        let mut entries = self.entries.lock().unwrap();
        if entries
            .get(key)
            .is_some_and(|current| Arc::ptr_eq(current, expected))
        {
            entries.remove(key);
        }
    }

    pub(crate) fn retain(&self, mut keep: impl FnMut(&K) -> bool) {
        self.entries.lock().unwrap().retain(|key, _| keep(key));
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.lock().unwrap().len()
    }
}

impl<K, V> ExclusivePool<K, V>
where
    K: Clone + Eq + Hash,
{
    pub(crate) fn new(capacity: usize, max_ready_per_key: usize) -> Self {
        assert!(capacity > 0, "exclusive session pool must not be empty");
        assert!(
            max_ready_per_key > 0,
            "exclusive per-key session pool must not be empty"
        );
        Self {
            capacity,
            max_ready_per_key,
            state: Mutex::new(ExclusivePoolState {
                entries: HashMap::new(),
                ready: 0,
            }),
        }
    }

    pub(crate) fn lease(
        &self,
        key: K,
        mut reusable: impl FnMut(&V) -> bool,
    ) -> ExclusiveLease<'_, K, V> {
        let mut discarded = Vec::new();
        let (epoch, value) = {
            let mut state = self.state.lock().unwrap();
            let (epoch, value, removed) = {
                let entry =
                    state
                        .entries
                        .entry(key.clone())
                        .or_insert_with(|| ExclusivePoolEntry {
                            epoch: 0,
                            active: 0,
                            ready: Vec::new(),
                        });
                let mut removed = 0;
                let value = loop {
                    let Some(candidate) = entry.ready.pop() else {
                        break None;
                    };
                    removed += 1;
                    if reusable(&candidate) {
                        break Some(candidate);
                    }
                    discarded.push(candidate);
                };
                entry.active += 1;
                (entry.epoch, value, removed)
            };
            state.ready -= removed;
            (epoch, value)
        };
        drop(discarded);
        ExclusiveLease {
            pool: self,
            key: Some(key),
            epoch,
            value,
        }
    }

    pub(crate) fn retain(&self, mut keep: impl FnMut(&K) -> bool) {
        let mut discarded = Vec::new();
        let mut remove = Vec::new();
        {
            let mut state = self.state.lock().unwrap();
            let mut removed = 0;
            for (key, entry) in &mut state.entries {
                if keep(key) {
                    continue;
                }
                entry.epoch = entry.epoch.wrapping_add(1);
                removed += entry.ready.len();
                discarded.append(&mut entry.ready);
                if entry.active == 0 {
                    remove.push(key.clone());
                }
            }
            state.ready -= removed;
            for key in &remove {
                state.entries.remove(key);
            }
        }
        drop(discarded);
    }

    fn release(&self, key: K, epoch: u64, mut value: Option<V>, reusable: bool) {
        let mut stored = false;
        let mut remove = false;
        {
            let mut state = self.state.lock().unwrap();
            let has_capacity = state.ready < self.capacity;
            if let Some(entry) = state.entries.get_mut(&key) {
                debug_assert!(entry.active > 0);
                entry.active = entry.active.saturating_sub(1);
                if entry.epoch == epoch
                    && reusable
                    && has_capacity
                    && entry.ready.len() < self.max_ready_per_key
                    && let Some(value) = value.take()
                {
                    entry.ready.push(value);
                    stored = true;
                }
                remove = entry.active == 0 && entry.ready.is_empty();
            }
            if stored {
                state.ready += 1;
            }
            if remove {
                state.entries.remove(&key);
            }
        }
        drop(value);
    }

    #[cfg(test)]
    fn ready_len(&self) -> usize {
        self.state.lock().unwrap().ready
    }
}

impl<K, V> ExclusiveLease<'_, K, V>
where
    K: Clone + Eq + Hash,
{
    pub(crate) fn has_value(&self) -> bool {
        self.value.is_some()
    }

    pub(crate) fn insert(&mut self, value: V) {
        assert!(self.value.replace(value).is_none());
    }

    pub(crate) fn value_mut(&mut self) -> &mut V {
        self.value
            .as_mut()
            .expect("exclusive session lease is not initialized")
    }

    pub(crate) fn release(mut self, reusable: bool) {
        let key = self
            .key
            .take()
            .expect("exclusive session lease was already released");
        let value = self.value.take();
        self.pool.release(key, self.epoch, value, reusable);
    }
}

impl<K, V> Drop for ExclusiveLease<'_, K, V>
where
    K: Clone + Eq + Hash,
{
    fn drop(&mut self) {
        let Some(key) = self.key.take() else {
            return;
        };
        let value = self.value.take();
        self.pool.release(key, self.epoch, value, false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn concurrent_callers_share_one_initialization() {
        let cache = Arc::new(SessionCache::<u8, usize>::new(4));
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
        let cache = SessionCache::<u8, usize>::new(2);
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

    #[test]
    fn exclusive_pool_reuses_ready_values_with_a_global_bound() {
        let pool = ExclusivePool::<u8, usize>::new(2, 2);
        for (key, value) in [(1, 10), (2, 20), (3, 30)] {
            let mut lease = pool.lease(key, |_| true);
            assert!(!lease.has_value());
            lease.insert(value);
            lease.release(true);
        }
        assert_eq!(pool.ready_len(), 2);

        let mut lease = pool.lease(1, |_| true);
        assert_eq!(*lease.value_mut(), 10);
        lease.release(true);
    }

    #[test]
    fn exclusive_pool_discards_active_values_invalidated_by_prefix() {
        let pool = ExclusivePool::<String, usize>::new(4, 2);
        let key = "scope:one".to_string();
        let mut ready = pool.lease(key.clone(), |_| true);
        ready.insert(10);
        ready.release(true);

        let active = pool.lease(key.clone(), |_| true);
        assert!(active.has_value());
        pool.retain(|candidate| !candidate.starts_with("scope:"));
        active.release(true);
        assert_eq!(pool.ready_len(), 0);

        let replacement = pool.lease(key, |_| true);
        assert!(!replacement.has_value());
    }
}
