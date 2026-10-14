//! Short-lived, bounded memo for per-socket route lookups.
//!
//! Keys are per socket, so a busy host can hold more live keys than the cap.
//! When full, expired entries go first and then only the single oldest entry;
//! dropping everything at once would make every busy socket miss together.

use std::collections::HashMap;
use std::hash::Hash;
use std::time::{Duration, Instant};

pub(crate) struct RouteCache<K, V> {
    entries: HashMap<K, (Instant, V)>,
    ttl: Duration,
    capacity: usize,
}

impl<K: Copy + Eq + Hash, V: Clone> RouteCache<K, V> {
    pub(crate) fn new(ttl: Duration, capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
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
        if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
            let ttl = self.ttl;
            self.entries
                .retain(|_, (resolved_at, _)| now.saturating_duration_since(*resolved_at) < ttl);
            if self.entries.len() >= self.capacity
                && let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, (resolved_at, _))| *resolved_at)
                    .map(|(key, _)| *key)
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(key, (now, value));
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

    #[test]
    fn a_full_cache_drops_only_its_oldest_fresh_entry() {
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

    #[test]
    fn expired_entries_are_reclaimed_before_fresh_ones() {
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

    #[test]
    fn refreshing_a_cached_key_at_capacity_keeps_the_others() {
        let start = Instant::now();
        let mut cache = RouteCache::new(TTL, 2);
        cache.insert('a', 1, at(start, 0));
        cache.insert('b', 2, at(start, 1));
        cache.insert('a', 5, at(start, 2));
        let now = at(start, 3);
        assert_eq!(cache.get(&'a', now), Some(5));
        assert_eq!(cache.get(&'b', now), Some(2));
    }

    #[test]
    fn entries_expire_after_the_ttl() {
        let start = Instant::now();
        let mut cache = RouteCache::new(TTL, 2);
        cache.insert('a', 1, start);
        assert_eq!(cache.get(&'a', at(start, 999)), Some(1));
        assert_eq!(cache.get(&'a', at(start, 1_000)), None);
    }
}
