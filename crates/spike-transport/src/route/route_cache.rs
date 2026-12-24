//! Short-lived, bounded memo for per-socket route lookups.
//!
//! Keys are per socket, so a busy host can hold more live keys than the cap.
//! Inserts drop expired entries from the oldest end and, when full, only the
//! single oldest entry; dropping everything at once would make every busy
//! socket miss together. Insertion order keeps both steps amortized O(1).

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::time::Duration;
// Entries are stamped with the runtime clock.
use tokio::time::Instant;

pub(crate) struct RouteCache<K, V> {
    entries: HashMap<K, (Instant, V)>,
    /// Insertion order; an item whose time no longer matches its entry is stale.
    order: VecDeque<(K, Instant)>,
    ttl: Duration,
    capacity: usize,
}

impl<K: Copy + Eq + Hash, V: Clone> RouteCache<K, V> {
    pub(crate) fn new(ttl: Duration, capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            ttl,
            capacity,
        }
    }

    pub(crate) fn get(&self, key: &K, now: Instant) -> Option<V> {
        self.entries
            .get(key)
            .filter(|(resolved_at, _)| now.saturating_duration_since(*resolved_at) < self.ttl)
            .map(|(_, value)| value.clone())
    }

    pub(crate) fn insert(&mut self, key: K, value: V, now: Instant) {
        while let Some(&(oldest, inserted_at)) = self.order.front() {
            let expired = now.saturating_duration_since(inserted_at) >= self.ttl;
            let full = !self.entries.contains_key(&key) && self.entries.len() >= self.capacity;
            if !expired && !full {
                break;
            }
            self.order.pop_front();
            if self
                .entries
                .get(&oldest)
                .is_some_and(|(resolved_at, _)| *resolved_at == inserted_at)
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(key, (now, value));
        self.order.push_back((key, now));
        // Refreshed keys leave stale items behind; compacting at twice the cap
        // keeps the queue bounded at amortized constant cost.
        if self.order.len() > self.capacity.saturating_mul(2) {
            let entries = &self.entries;
            self.order.retain(|(key, inserted_at)| {
                entries
                    .get(key)
                    .is_some_and(|(resolved_at, _)| resolved_at == inserted_at)
            });
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TTL: Duration = Duration::from_secs(1);

    fn at(start: Instant, millis: u64) -> Instant {
        start + Duration::from_millis(millis)
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_cache_drops_only_its_oldest_fresh_entry() {
        let start = Instant::now();
        let mut cache = RouteCache::new(TTL, 2);
        cache.insert('a', 1, at(start, 0));
        cache.insert('b', 2, at(start, 1));
        cache.insert('c', 3, at(start, 2));
        let now = at(start, 3);
        assert_eq!(cache.get(&'a', now), None);
        assert_eq!(cache.get(&'b', now), Some(2));
        assert_eq!(cache.get(&'c', now), Some(3));
    }

    #[tokio::test(start_paused = true)]
    async fn expired_entries_are_reclaimed_before_fresh_ones() {
        let start = Instant::now();
        let mut cache = RouteCache::new(TTL, 3);
        cache.insert('a', 1, at(start, 0));
        cache.insert('b', 2, at(start, 1));
        cache.insert('c', 3, at(start, 900));
        let now = at(start, 1_002);
        cache.insert('d', 4, now);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get(&'c', now), Some(3));
        assert_eq!(cache.get(&'d', now), Some(4));
    }

    #[tokio::test(start_paused = true)]
    async fn refreshing_a_cached_key_at_capacity_keeps_the_others() {
        let start = Instant::now();
        let mut cache = RouteCache::new(TTL, 2);
        cache.insert('a', 1, at(start, 0));
        cache.insert('b', 2, at(start, 1));
        cache.insert('a', 5, at(start, 2));
        let now = at(start, 3);
        assert_eq!(cache.get(&'a', now), Some(5));
        assert_eq!(cache.get(&'b', now), Some(2));
    }

    #[tokio::test(start_paused = true)]
    async fn refreshing_one_key_keeps_the_order_queue_bounded() {
        let start = Instant::now();
        let mut cache = RouteCache::new(TTL, 2);
        cache.insert('b', 2, start);
        for millis in 1..100 {
            cache.insert('a', millis, at(start, millis));
            assert!(cache.order.len() <= 5);
        }
        assert_eq!(cache.get(&'a', at(start, 100)), Some(99));
        assert_eq!(cache.get(&'b', at(start, 100)), Some(2));
    }

    #[tokio::test(start_paused = true)]
    async fn entries_expire_after_the_ttl() {
        let start = Instant::now();
        let mut cache = RouteCache::new(TTL, 2);
        cache.insert('a', 1, start);
        assert_eq!(cache.get(&'a', at(start, 999)), Some(1));
        assert_eq!(cache.get(&'a', at(start, 1_000)), None);
    }
}
