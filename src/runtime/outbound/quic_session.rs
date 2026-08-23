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
        self.entries.lock().unwrap().retain(|key, _| keep(key));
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

    #[tokio::test]
    async fn invalidation_guard_removes_only_an_unfinished_session() {
        let cache = SessionCache::<u8, usize>::new(2);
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
}
