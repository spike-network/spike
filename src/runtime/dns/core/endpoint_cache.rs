//! Proxy endpoint answers reused across connector dials.
//!
//! Connectors that carry only `DialOptions` resolve their server for every
//! connection. On the wire-query paths each dial would otherwise wait for a
//! DNS round trip, so an answer carrying an upstream TTL is reused until that
//! TTL expires. Native lookups (no TTL), TTL-zero or empty answers and errors
//! are never stored.

use super::AddressAnswer;
use anyhow::Result;
use spike_transport::InterfaceBinding;
use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
// Lifetimes are counted on the runtime clock.
use tokio::time::Instant;

const MAX_ENDPOINT_ENTRIES: usize = 1024;

/// One link's answer must never be reused by a dial bound to another link,
/// and an IPv4-only answer must not satisfy a dual-stack request.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct EndpointKey {
    scope: Option<InterfaceBinding>,
    name: String,
    ipv6: bool,
}

#[derive(Debug)]
struct EndpointEntry {
    ips: Vec<IpAddr>,
    expires: Instant,
}

#[derive(Debug, Default)]
struct EndpointState {
    entries: HashMap<EndpointKey, EndpointEntry>,
    /// Advanced by `clear`, so a query started earlier cannot repopulate it.
    generation: u64,
}

#[derive(Debug, Default)]
pub(crate) struct EndpointCache {
    state: Mutex<EndpointState>,
}

impl EndpointCache {
    /// Return the live answer for `name`, or run `query` and keep its answer
    /// until the TTL, counted from before the query, expires. Names differing
    /// only by a trailing dot stay distinct: search domains apply to one.
    pub(crate) async fn resolve(
        &self,
        scope: Option<InterfaceBinding>,
        name: &str,
        ipv6: bool,
        query: impl Future<Output = Result<AddressAnswer>>,
    ) -> Result<Vec<IpAddr>> {
        let key = EndpointKey {
            scope,
            name: name.to_ascii_lowercase(),
            ipv6,
        };
        let started = Instant::now();
        let generation = match self.lookup(&key, started) {
            Ok(ips) => return Ok(ips),
            Err(generation) => generation,
        };
        let answer = query.await?;
        self.store(key, &answer, started, generation, Instant::now());
        Ok(answer.ips)
    }

    pub(crate) fn clear(&self) {
        let mut state = self.state();
        state.entries.clear();
        state.generation = state.generation.wrapping_add(1);
    }

    fn state(&self) -> MutexGuard<'_, EndpointState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A miss returns the generation its answer must be stored under.
    fn lookup(&self, key: &EndpointKey, now: Instant) -> Result<Vec<IpAddr>, u64> {
        let state = self.state();
        match state.entries.get(key) {
            Some(entry) if entry.expires > now => Ok(entry.ips.clone()),
            _ => Err(state.generation),
        }
    }

    fn store(
        &self,
        key: EndpointKey,
        answer: &AddressAnswer,
        started: Instant,
        generation: u64,
        now: Instant,
    ) {
        let Some(expires) = answer.ttl.and_then(|ttl| started.checked_add(ttl)) else {
            return;
        };
        if expires <= now || answer.ips.is_empty() {
            return;
        }
        let mut state = self.state();
        if state.generation != generation {
            return;
        }
        if state.entries.len() >= MAX_ENDPOINT_ENTRIES && !state.entries.contains_key(&key) {
            state.entries.retain(|_, entry| entry.expires > now);
            if state.entries.len() >= MAX_ENDPOINT_ENTRIES
                && let Some(soonest) = state
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.expires)
                    .map(|(key, _)| key.clone())
            {
                state.entries.remove(&soonest);
            }
        }
        state.entries.insert(
            key,
            EndpointEntry {
                ips: answer.ips.clone(),
                expires,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::anyhow;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn answer(last: u8, ttl: Option<u64>) -> AddressAnswer {
        AddressAnswer {
            ips: vec![IpAddr::from([192, 0, 2, last])],
            ttl: ttl.map(Duration::from_secs),
            server: None,
            nxdomain: false,
        }
    }

    fn key(name: &str) -> EndpointKey {
        EndpointKey {
            scope: None,
            name: name.to_owned(),
            ipv6: false,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn answers_expire_by_ttl_counted_from_the_query_start() {
        let cache = EndpointCache::default();
        let started = Instant::now();
        let generation = cache.lookup(&key("proxy.example"), started).unwrap_err();
        // The query itself consumed three seconds of a five-second TTL.
        let answered = started + Duration::from_secs(3);
        cache.store(
            key("proxy.example"),
            &answer(1, Some(5)),
            started,
            generation,
            answered,
        );
        assert_eq!(
            cache.lookup(
                &key("proxy.example"),
                started + Duration::from_millis(4_999)
            ),
            Ok(vec![IpAddr::from([192, 0, 2, 1])])
        );
        assert!(
            cache
                .lookup(&key("proxy.example"), started + Duration::from_secs(5))
                .is_err()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn answers_without_a_usable_lifetime_are_not_stored() {
        let cache = EndpointCache::default();
        let started = Instant::now();
        let empty = AddressAnswer {
            ttl: Some(Duration::from_secs(300)),
            ..AddressAnswer::default()
        };
        for (answer, elapsed) in [
            (answer(1, None), 0),
            (answer(1, Some(0)), 0),
            (answer(1, Some(2)), 2),
            (empty, 0),
        ] {
            let now = started + Duration::from_secs(elapsed);
            cache.store(key("proxy.example"), &answer, started, 0, now);
        }
        assert!(cache.state().entries.is_empty());
    }

    #[tokio::test]
    async fn live_answers_are_reused_and_failures_are_retried() {
        let cache = EndpointCache::default();
        let queries = AtomicUsize::new(0);
        let failed = cache
            .resolve(None, "proxy.example", false, async {
                queries.fetch_add(1, Ordering::Relaxed);
                Err(anyhow!("upstream timed out"))
            })
            .await;
        assert!(failed.is_err());
        for last in [1, 2] {
            let ips = cache
                .resolve(None, "Proxy.Example", false, async {
                    queries.fetch_add(1, Ordering::Relaxed);
                    Ok(answer(last, Some(300)))
                })
                .await
                .unwrap();
            assert_eq!(ips, vec![IpAddr::from([192, 0, 2, 1])]);
        }
        assert_eq!(queries.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn scope_family_and_absolute_names_keep_separate_answers() {
        let cache = EndpointCache::default();
        let en0 = InterfaceBinding::new("en0", false, true).unwrap();
        let en1 = InterfaceBinding::new("en1", false, true).unwrap();
        let cases = [
            (None, "proxy.example", false, 1),
            (Some(en0), "proxy.example", false, 2),
            (Some(en1), "proxy.example", false, 3),
            (None, "proxy.example", true, 4),
            (None, "proxy", false, 5),
            (None, "proxy.", false, 6),
        ];
        for (scope, name, ipv6, last) in cases {
            cache
                .resolve(scope, name, ipv6, async { Ok(answer(last, Some(300))) })
                .await
                .unwrap();
        }
        for (scope, name, ipv6, last) in cases {
            let ips = cache
                .resolve(scope, name, ipv6, async {
                    Err(anyhow!("answer was not reused"))
                })
                .await
                .unwrap();
            assert_eq!(ips, vec![IpAddr::from([192, 0, 2, last])]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn clear_drops_answers_and_rejects_queries_started_before_it() {
        let cache = EndpointCache::default();
        let now = Instant::now();
        let generation = cache.lookup(&key("proxy.example"), now).unwrap_err();
        cache.store(
            key("proxy.example"),
            &answer(1, Some(300)),
            now,
            generation,
            now,
        );
        let pending = cache.lookup(&key("other.example"), now).unwrap_err();
        cache.clear();
        assert!(cache.lookup(&key("proxy.example"), now).is_err());
        cache.store(
            key("other.example"),
            &answer(2, Some(300)),
            now,
            pending,
            now,
        );
        assert!(cache.lookup(&key("other.example"), now).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn capacity_evicts_expired_answers_before_the_soonest_live_expiry() {
        let cache = EndpointCache::default();
        let now = Instant::now();
        for index in 0..MAX_ENDPOINT_ENTRIES {
            let ttl = 60 + index as u64;
            cache.store(
                key(&format!("{index}.example")),
                &answer(1, Some(ttl)),
                now,
                0,
                now,
            );
        }
        cache.store(key("new.example"), &answer(1, Some(30)), now, 0, now);
        assert_eq!(cache.state().entries.len(), MAX_ENDPOINT_ENTRIES);
        assert!(cache.lookup(&key("0.example"), now).is_err());
        assert!(cache.lookup(&key("1.example"), now).is_ok());
        assert!(cache.lookup(&key("new.example"), now).is_ok());

        // Both `new` and `1` have expired: they go, and nothing live does.
        let later = now + Duration::from_millis(61_500);
        cache.store(key("newer.example"), &answer(1, Some(300)), later, 0, later);
        assert_eq!(cache.state().entries.len(), MAX_ENDPOINT_ENTRIES - 1);
        assert!(cache.lookup(&key("2.example"), later).is_ok());
        assert!(cache.lookup(&key("newer.example"), later).is_ok());
    }
}
