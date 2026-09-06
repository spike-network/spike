//! Per-session, bounded and cancellation-safe tunneled DNS single-flight.

use anyhow::{Result, bail};
use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::OnceCell;

const MAX_FLIGHTS: usize = 256;

#[derive(Default)]
pub(super) struct DnsFlights {
    entries: Mutex<HashMap<String, Weak<DnsFlight>>>,
}

#[derive(Default)]
pub(super) struct DnsFlight {
    result: OnceCell<Result<Vec<IpAddr>, Arc<str>>>,
}

impl DnsFlights {
    pub(super) fn join(&self, host: &str) -> Result<Arc<DnsFlight>> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(flight) = entries.get(host).and_then(Weak::upgrade)
            && flight.result.get().is_none()
        {
            return Ok(flight);
        }
        if entries.len() >= MAX_FLIGHTS {
            entries.retain(|_, flight| {
                flight
                    .upgrade()
                    .is_some_and(|flight| flight.result.get().is_none())
            });
            if entries.len() >= MAX_FLIGHTS {
                bail!("WireGuard DNS concurrent hostname limit reached");
            }
        }
        let flight = Arc::new(DnsFlight::default());
        entries.insert(host.to_string(), Arc::downgrade(&flight));
        Ok(flight)
    }
}

impl DnsFlight {
    pub(super) async fn run<F, Fut>(&self, resolve: F) -> Result<Vec<IpAddr>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Vec<IpAddr>>>,
    {
        // OnceCell releases initialization ownership on cancellation. A live
        // waiter can then take over; no detached resolver task holds a session.
        self.result
            .get_or_init(|| async {
                resolve()
                    .await
                    .map_err(|error| Arc::<str>::from(format!("{error:#}")))
            })
            .await
            .clone()
            .map_err(|error| anyhow::anyhow!("{error}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn concurrent_queries_share_success_and_failure_without_persistent_negative_cache() {
        for fail in [false, true] {
            let flights = DnsFlights::default();
            let calls = Arc::new(AtomicUsize::new(0));
            let mut tasks = Vec::new();
            let owner = flights.join("probe.example.test").unwrap();
            for _ in 0..32 {
                let flight = flights.join("probe.example.test").unwrap();
                let calls = Arc::clone(&calls);
                tasks.push(tokio::spawn(async move {
                    flight
                        .run(|| async {
                            calls.fetch_add(1, Ordering::Relaxed);
                            tokio::task::yield_now().await;
                            if fail {
                                bail!("mock DNS failure");
                            }
                            Ok(vec![IpAddr::from([203, 0, 113, 1])])
                        })
                        .await
                }));
            }
            for task in tasks {
                assert_eq!(task.await.unwrap().is_err(), fail);
            }
            assert_eq!(calls.load(Ordering::Relaxed), 1);
            drop(owner);
            let next = flights.join("probe.example.test").unwrap();
            next.run(|| async {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(Vec::new())
            })
            .await
            .unwrap();
            assert_eq!(calls.load(Ordering::Relaxed), 2);
        }
    }

    #[tokio::test]
    async fn cancelled_initializer_does_not_strand_waiters() {
        let flights = DnsFlights::default();
        let flight = flights.join("probe.example.test").unwrap();
        let leader = Arc::clone(&flight);
        let started = Arc::new(tokio::sync::Notify::new());
        let notify = Arc::clone(&started);
        let task = tokio::spawn(async move {
            leader
                .run(|| async {
                    notify.notify_one();
                    std::future::pending::<Result<Vec<IpAddr>>>().await
                })
                .await
        });
        started.notified().await;
        task.abort();
        let _ = task.await;
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            flight.run(|| async { Ok(vec![IpAddr::from([203, 0, 113, 1])]) }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(result.len(), 1);
    }

    #[test]
    fn distinct_live_queries_are_bounded_and_dead_entries_are_reclaimed() {
        let flights = DnsFlights::default();
        let owners: Vec<_> = (0..MAX_FLIGHTS)
            .map(|index| flights.join(&format!("host-{index}.example.test")).unwrap())
            .collect();
        assert!(flights.join("overflow.example.test").is_err());
        assert!(flights.join("host-0.example.test").is_ok());
        drop(owners);
        assert!(flights.join("next.example.test").is_ok());
        assert_eq!(flights.entries.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn new_requests_do_not_reuse_completed_results_held_by_old_waiters() {
        let flights = DnsFlights::default();
        let old = flights.join("zero-ttl.example.test").unwrap();
        let first = vec![IpAddr::from([203, 0, 113, 1])];
        old.run(|| async { Ok(first.clone()) }).await.unwrap();
        let current = flights.join("zero-ttl.example.test").unwrap();
        assert!(!Arc::ptr_eq(&old, &current));
        let second = vec![IpAddr::from([203, 0, 113, 2])];
        assert_eq!(
            current.run(|| async { Ok(second.clone()) }).await.unwrap(),
            second
        );
        // An existing waiter still receives the outcome it actually joined.
        assert_eq!(
            old.run(|| async { bail!("must not rerun") }).await.unwrap(),
            first
        );
    }

    #[tokio::test]
    async fn completed_results_do_not_consume_active_hostname_capacity() {
        let flights = DnsFlights::default();
        let mut owners = Vec::new();
        for index in 0..MAX_FLIGHTS {
            let flight = flights.join(&format!("done-{index}.example.test")).unwrap();
            flight.run(|| async { Ok(Vec::new()) }).await.unwrap();
            owners.push(flight);
        }
        assert!(flights.join("next.example.test").is_ok());
        assert_eq!(flights.entries.lock().unwrap().len(), 1);
    }
}
