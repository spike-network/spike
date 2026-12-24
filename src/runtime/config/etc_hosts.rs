//! Cached system hosts-file lookups shared by DNS and outbound dialing.
//!
//! The file is parsed at most once per recheck interval. Periodic reads avoid
//! indefinitely stale entries when an editor atomically replaces the file or
//! preserves its timestamp, while hot paths still avoid filesystem access.
//! Refresh I/O is single-flight and happens on Tokio's blocking pool; transient
//! read failures retain the last successful snapshot.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
// Hosts checks are stamped with the runtime clock.
use tokio::time::Instant;

use tokio::sync::Notify;

const RECHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

struct HostsCache {
    checked_at: Instant,
    map: Arc<HashMap<String, Vec<IpAddr>>>,
    refresh_token: u64,
    refreshing: Option<u64>,
}

#[derive(Default)]
enum HostsCacheState {
    #[default]
    Empty,
    Initializing(Arc<Notify>),
    Ready(HostsCache),
}

#[derive(Default)]
struct HostsCacheStore {
    state: Mutex<HostsCacheState>,
}

type HostsSnapshot = Arc<HashMap<String, Vec<IpAddr>>>;
type InitialWaiter = Pin<Box<tokio::sync::futures::OwnedNotified>>;

enum LoadFlight {
    Initial(Arc<Notify>),
    Refresh(u64),
}

struct LoadFlightGuard {
    cache: Arc<HostsCacheStore>,
    flight: Option<LoadFlight>,
}

impl LoadFlightGuard {
    fn initial(cache: Arc<HostsCacheStore>, initialized: Arc<Notify>) -> Self {
        Self {
            cache,
            flight: Some(LoadFlight::Initial(initialized)),
        }
    }

    fn refresh(cache: Arc<HostsCacheStore>, token: u64) -> Self {
        Self {
            cache,
            flight: Some(LoadFlight::Refresh(token)),
        }
    }

    fn disarm(&mut self) {
        self.flight = None;
    }
}

impl Drop for LoadFlightGuard {
    fn drop(&mut self) {
        let Some(flight) = self.flight.take() else {
            return;
        };
        match flight {
            LoadFlight::Initial(initialized) => {
                let reset = {
                    let mut guard = self
                        .cache
                        .state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if matches!(&*guard, HostsCacheState::Initializing(current) if Arc::ptr_eq(current, &initialized))
                    {
                        *guard = HostsCacheState::Empty;
                        true
                    } else {
                        false
                    }
                };
                if reset {
                    initialized.notify_waiters();
                }
            }
            LoadFlight::Refresh(token) => {
                let mut guard = self
                    .cache
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let HostsCacheState::Ready(entry) = &mut *guard
                    && entry.refreshing == Some(token)
                {
                    // Keep checked_at unchanged so the next runtime retries
                    // the abandoned refresh immediately.
                    entry.refreshing = None;
                }
            }
        }
    }
}

fn initial_waiter(initialized: &Arc<Notify>) -> InitialWaiter {
    let mut waiter = Box::pin(Arc::clone(initialized).notified_owned());
    // Register while holding the state lock. Otherwise notify_waiters could
    // run after the state check but before this future is first polled.
    waiter.as_mut().enable();
    waiter
}

fn hosts_path() -> &'static Path {
    if cfg!(windows) {
        Path::new(r"C:\Windows\System32\drivers\etc\hosts")
    } else {
        Path::new("/etc/hosts")
    }
}

fn parse_hosts(text: &str) -> HashMap<String, Vec<IpAddr>> {
    let mut map: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(ip_s) = parts.next() else { continue };
        let Ok(ip) = ip_s.parse::<IpAddr>() else {
            continue;
        };
        for name in parts {
            let key = name.trim_end_matches('.').to_ascii_lowercase();
            map.entry(key).or_default().push(ip);
        }
    }
    map
}

async fn snapshot_with_loader<F>(
    cache: Arc<HostsCacheStore>,
    now: Instant,
    loader: F,
) -> HostsSnapshot
where
    F: FnOnce() -> std::io::Result<String> + Send + 'static,
{
    enum Action {
        Return(HostsSnapshot),
        Wait(InitialWaiter),
        StartInitial(Arc<Notify>),
        StartRefresh { stale: HostsSnapshot, token: u64 },
    }

    let mut loader = Some(loader);
    loop {
        let action = {
            let mut guard = cache
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match &mut *guard {
                HostsCacheState::Empty => {
                    let initialized = Arc::new(Notify::new());
                    *guard = HostsCacheState::Initializing(Arc::clone(&initialized));
                    Action::StartInitial(initialized)
                }
                HostsCacheState::Initializing(initialized) => {
                    Action::Wait(initial_waiter(initialized))
                }
                HostsCacheState::Ready(entry)
                    if now.saturating_duration_since(entry.checked_at) < RECHECK_INTERVAL =>
                {
                    Action::Return(Arc::clone(&entry.map))
                }
                HostsCacheState::Ready(entry) if entry.refreshing.is_some() => {
                    Action::Return(Arc::clone(&entry.map))
                }
                HostsCacheState::Ready(entry) => {
                    let token = entry.refresh_token.wrapping_add(1);
                    entry.refresh_token = token;
                    entry.refreshing = Some(token);
                    Action::StartRefresh {
                        stale: Arc::clone(&entry.map),
                        token,
                    }
                }
            }
        };

        match action {
            Action::Return(map) => return map,
            Action::Wait(waiter) => waiter.await,
            Action::StartInitial(initialized) => {
                let task = spawn_initial_load(
                    Arc::clone(&cache),
                    now,
                    initialized,
                    loader.take().expect("initial hosts loader is available"),
                );
                return task.await.unwrap_or_else(|_| Arc::new(HashMap::new()));
            }
            Action::StartRefresh { stale, token } => {
                let task = spawn_refresh(
                    Arc::clone(&cache),
                    now,
                    token,
                    Arc::clone(&stale),
                    loader.take().expect("hosts refresh loader is available"),
                );
                return task.await.unwrap_or(stale);
            }
        }
    }
}

fn spawn_initial_load<F>(
    cache: Arc<HostsCacheStore>,
    started_at: Instant,
    initialized: Arc<Notify>,
    loader: F,
) -> tokio::task::JoinHandle<HostsSnapshot>
where
    F: FnOnce() -> std::io::Result<String> + Send + 'static,
{
    // Construct the guard before spawning so dropping an unpolled task still
    // restores the cache state.
    let mut flight = LoadFlightGuard::initial(Arc::clone(&cache), Arc::clone(&initialized));
    tokio::spawn(async move {
        let refreshed = load_hosts(loader).await;
        let map = refreshed.unwrap_or_else(|_| Arc::new(HashMap::new()));
        let completed_at = started_at.max(Instant::now());
        {
            let mut guard = cache
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if matches!(&*guard, HostsCacheState::Initializing(current) if Arc::ptr_eq(current, &initialized))
            {
                *guard = HostsCacheState::Ready(HostsCache {
                    checked_at: completed_at,
                    map: Arc::clone(&map),
                    refresh_token: 1,
                    refreshing: None,
                });
            }
        }
        initialized.notify_waiters();
        flight.disarm();
        map
    })
}

fn spawn_refresh<F>(
    cache: Arc<HostsCacheStore>,
    started_at: Instant,
    token: u64,
    stale: HostsSnapshot,
    loader: F,
) -> tokio::task::JoinHandle<HostsSnapshot>
where
    F: FnOnce() -> std::io::Result<String> + Send + 'static,
{
    // See spawn_initial_load: this guard must live in the future before its
    // first poll so runtime shutdown cannot strand the refresh token.
    let mut flight = LoadFlightGuard::refresh(Arc::clone(&cache), token);
    tokio::spawn(async move {
        let refreshed = load_hosts(loader).await;
        let completed_at = started_at.max(Instant::now());
        let map = {
            let mut guard = cache
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let HostsCacheState::Ready(entry) = &mut *guard
                && entry.refreshing == Some(token)
            {
                if let Ok(map) = refreshed {
                    entry.map = map;
                }
                // Success and failure both back off. On failure the last-good map
                // remains authoritative until the next check.
                entry.checked_at = completed_at;
                entry.refreshing = None;
                Arc::clone(&entry.map)
            } else {
                stale
            }
        };
        flight.disarm();
        map
    })
}

async fn load_hosts<F>(loader: F) -> std::io::Result<HostsSnapshot>
where
    F: FnOnce() -> std::io::Result<String> + Send + 'static,
{
    tokio::task::spawn_blocking(move || loader().map(|text| Arc::new(parse_hosts(&text))))
        .await
        .map_err(std::io::Error::other)?
}

pub(crate) async fn snapshot() -> Arc<HashMap<String, Vec<IpAddr>>> {
    static CACHE: OnceLock<Arc<HostsCacheStore>> = OnceLock::new();
    let path = hosts_path();
    snapshot_with_loader(
        Arc::clone(CACHE.get_or_init(|| Arc::new(HostsCacheStore::default()))),
        Instant::now(),
        move || std::fs::read_to_string(path),
    )
    .await
}

/// Best-effort lookup of `host` in the system hosts file.
pub(crate) async fn lookup(host: &str) -> Vec<IpAddr> {
    let want = host.trim_end_matches('.').to_ascii_lowercase();
    snapshot().await.get(&want).cloned().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    fn cache_status(cache: &HostsCacheStore) -> (Instant, bool) {
        let guard = cache.state.lock().unwrap();
        let HostsCacheState::Ready(entry) = &*guard else {
            panic!("hosts cache is not ready");
        };
        (entry.checked_at, entry.refreshing.is_some())
    }

    async fn wait_until_refresh_finishes(cache: &HostsCacheStore) {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if !cache_status(cache).1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("hosts refresh did not finish");
    }

    #[test]
    fn parses_names_case_insensitively() {
        let map = parse_hosts("127.0.0.1 LocalHost alias.example. # comment\n::1 localhost\n");
        assert_eq!(
            map.get("localhost").unwrap(),
            &vec![
                "127.0.0.1".parse::<IpAddr>().unwrap(),
                "::1".parse().unwrap()
            ]
        );
        assert_eq!(
            map.get("alias.example").unwrap(),
            &vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn lookup_localhost_if_present() {
        let ips = lookup("localhost").await;
        if !ips.is_empty() {
            assert!(ips.iter().any(|ip| ip.is_loopback()));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn hot_snapshot_does_not_start_loader() {
        let cache = Arc::new(HostsCacheStore::default());
        let started = Instant::now();
        let first = snapshot_with_loader(Arc::clone(&cache), started, || {
            Ok("192.0.2.1 hot.test\n".into())
        })
        .await;
        let loads = Arc::new(AtomicUsize::new(0));
        let loader_loads = Arc::clone(&loads);
        let cached = snapshot_with_loader(
            cache,
            started + RECHECK_INTERVAL - Duration::from_millis(1),
            move || {
                loader_loads.fetch_add(1, Ordering::Relaxed);
                panic!("hot cache hit started a loader")
            },
        )
        .await;

        assert!(Arc::ptr_eq(&first, &cached));
        assert_eq!(loads.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_initial_lookup_is_async_and_single_flight() {
        let cache = Arc::new(HostsCacheStore::default());
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let leader_cache = Arc::clone(&cache);
        let leader = tokio::spawn(snapshot_with_loader(
            leader_cache,
            Instant::now(),
            move || {
                started_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok("192.0.2.1 initial.test\n".into())
            },
        ));
        started_rx.await.unwrap();

        // A follower that blocked the single-thread runtime would never
        // return from its first poll.
        let mut follower = Box::pin(snapshot_with_loader(
            Arc::clone(&cache),
            Instant::now(),
            || panic!("concurrent initial lookup started a second loader"),
        ));
        assert!(futures_util::poll!(follower.as_mut()).is_pending());

        release_tx.send(()).unwrap();
        let first = leader.await.unwrap();
        let concurrent = follower.await;
        assert!(Arc::ptr_eq(&first, &concurrent));
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_initial_caller_does_not_cancel_the_load() {
        let cache = Arc::new(HostsCacheStore::default());
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let leader_cache = Arc::clone(&cache);
        let leader = tokio::spawn(snapshot_with_loader(
            leader_cache,
            Instant::now(),
            move || {
                started_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok("192.0.2.1 cancelled.test\n".into())
            },
        ));
        started_rx.await.unwrap();
        leader.abort();
        assert!(leader.await.unwrap_err().is_cancelled());

        let follower_cache = Arc::clone(&cache);
        let follower = tokio::spawn(snapshot_with_loader(follower_cache, Instant::now(), || {
            panic!("cancelled leader allowed a second loader")
        }));
        release_tx.send(()).unwrap();
        let snapshot = tokio::time::timeout(Duration::from_secs(1), follower)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            snapshot.get("cancelled.test").unwrap(),
            &vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn aborted_unpolled_initial_task_resets_state_and_wakes_waiters() {
        let cache = Arc::new(HostsCacheStore::default());
        let initialized = Arc::new(Notify::new());
        let waiter = {
            let mut guard = cache.state.lock().unwrap();
            *guard = HostsCacheState::Initializing(Arc::clone(&initialized));
            initial_waiter(&initialized)
        };
        let task = spawn_initial_load(Arc::clone(&cache), Instant::now(), initialized, || {
            panic!("aborted initial loader was polled")
        });

        // A current-thread runtime cannot poll the spawned task before this
        // synchronous abort, exercising the guard stored in an unpolled future.
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("cancelled initial flight did not wake waiters");
        assert!(matches!(
            *cache.state.lock().unwrap(),
            HostsCacheState::Empty
        ));

        let recovered = snapshot_with_loader(cache, Instant::now(), || {
            Ok("192.0.2.2 recovered.test\n".into())
        })
        .await;
        assert_eq!(
            recovered.get("recovered.test").unwrap(),
            &vec!["192.0.2.2".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn runtime_shutdown_recovers_initial_flight_in_a_new_runtime() {
        let cache = Arc::new(HostsCacheStore::default());
        let initialized = Arc::new(Notify::new());
        *cache.state.lock().unwrap() = HostsCacheState::Initializing(Arc::clone(&initialized));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        runtime.block_on(async {
            tokio::time::pause();
            let task =
                spawn_initial_load(Arc::clone(&cache), Instant::now(), initialized, move || {
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Ok("192.0.2.1 abandoned.test\n".into())
                });
            drop(task);
            started_rx.await.unwrap();
        });
        runtime.shutdown_timeout(Duration::from_millis(25));
        release_tx.send(()).unwrap();
        assert!(matches!(
            *cache.state.lock().unwrap(),
            HostsCacheState::Empty
        ));

        let next_runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let recovered = next_runtime.block_on(async {
            tokio::time::pause();
            snapshot_with_loader(cache, Instant::now(), || {
                Ok("192.0.2.2 next-runtime.test\n".into())
            })
            .await
        });
        assert_eq!(
            recovered.get("next-runtime.test").unwrap(),
            &vec!["192.0.2.2".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn panicked_initial_loader_publishes_empty_snapshot_and_wakes_followers() {
        let cache = Arc::new(HostsCacheStore::default());
        let loads = Arc::new(AtomicUsize::new(0));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let leader_cache = Arc::clone(&cache);
        let leader_loads = Arc::clone(&loads);
        let leader = tokio::spawn(snapshot_with_loader(
            leader_cache,
            Instant::now(),
            move || {
                leader_loads.fetch_add(1, Ordering::Relaxed);
                started_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                panic!("initial hosts loader panicked")
            },
        ));
        started_rx.await.unwrap();

        let follower_loads = Arc::clone(&loads);
        let follower = tokio::spawn(snapshot_with_loader(
            Arc::clone(&cache),
            Instant::now(),
            move || {
                follower_loads.fetch_add(1, Ordering::Relaxed);
                panic!("follower started a replacement loader")
            },
        ));
        release_tx.send(()).unwrap();

        let first = tokio::time::timeout(Duration::from_secs(1), leader)
            .await
            .unwrap()
            .unwrap();
        let concurrent = tokio::time::timeout(Duration::from_secs(1), follower)
            .await
            .unwrap()
            .unwrap();
        assert!(first.is_empty());
        assert!(Arc::ptr_eq(&first, &concurrent));
        assert_eq!(loads.load(Ordering::Relaxed), 1);
        assert!(!cache_status(&cache).1);
    }

    #[tokio::test(start_paused = true)]
    async fn expired_leader_waits_for_fresh_while_followers_use_stale() {
        let cache = Arc::new(HostsCacheStore::default());
        let started = Instant::now();
        let first = snapshot_with_loader(Arc::clone(&cache), started, || {
            Ok("192.0.2.1 stale.test\n".into())
        })
        .await;
        let checked_at = cache_status(&cache).0;
        let (refresh_started_tx, refresh_started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let leader_cache = Arc::clone(&cache);
        let leader = tokio::spawn(snapshot_with_loader(
            leader_cache,
            checked_at + RECHECK_INTERVAL,
            move || {
                refresh_started_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok("192.0.2.2 stale.test\n".into())
            },
        ));
        refresh_started_rx.await.unwrap();
        assert!(!leader.is_finished());

        let concurrent = tokio::time::timeout(
            Duration::from_millis(100),
            snapshot_with_loader(Arc::clone(&cache), checked_at + RECHECK_INTERVAL, || {
                panic!("concurrent stale lookup started another refresh")
            }),
        )
        .await
        .expect("stale lookup waited for the in-flight refresh");
        assert!(Arc::ptr_eq(&first, &concurrent));

        release_tx.send(()).unwrap();
        let refreshed = leader.await.unwrap();
        assert_eq!(
            refreshed.get("stale.test").unwrap(),
            &vec!["192.0.2.2".parse::<IpAddr>().unwrap()]
        );
        let cached = snapshot_with_loader(cache, checked_at + RECHECK_INTERVAL, || {
            panic!("completed refresh was not cached")
        })
        .await;
        assert!(Arc::ptr_eq(&refreshed, &cached));
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_refresh_leader_does_not_cancel_the_load() {
        let cache = Arc::new(HostsCacheStore::default());
        let first = snapshot_with_loader(Arc::clone(&cache), Instant::now(), || {
            Ok("192.0.2.1 refresh-detach.test\n".into())
        })
        .await;
        let checked_at = cache_status(&cache).0;
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let leader_cache = Arc::clone(&cache);
        let leader = tokio::spawn(snapshot_with_loader(
            leader_cache,
            checked_at + RECHECK_INTERVAL,
            move || {
                started_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok("192.0.2.2 refresh-detach.test\n".into())
            },
        ));
        started_rx.await.unwrap();

        leader.abort();
        assert!(leader.await.unwrap_err().is_cancelled());
        let concurrent =
            snapshot_with_loader(Arc::clone(&cache), checked_at + RECHECK_INTERVAL, || {
                panic!("cancelled refresh leader started another loader")
            })
            .await;
        assert!(Arc::ptr_eq(&first, &concurrent));

        release_tx.send(()).unwrap();
        wait_until_refresh_finishes(&cache).await;
        let refreshed = snapshot_with_loader(cache, checked_at + RECHECK_INTERVAL, || {
            panic!("detached refresh was not cached")
        })
        .await;
        assert_eq!(
            refreshed.get("refresh-detach.test").unwrap(),
            &vec!["192.0.2.2".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn aborted_unpolled_refresh_clears_only_its_token() {
        let cache = Arc::new(HostsCacheStore::default());
        let first = snapshot_with_loader(Arc::clone(&cache), Instant::now(), || {
            Ok("192.0.2.1 refresh-cancel.test\n".into())
        })
        .await;
        let checked_at = cache_status(&cache).0;
        let token = {
            let mut guard = cache.state.lock().unwrap();
            let HostsCacheState::Ready(entry) = &mut *guard else {
                panic!("hosts cache is not ready");
            };
            let token = entry.refresh_token.wrapping_add(1);
            entry.refresh_token = token;
            entry.refreshing = Some(token);
            token
        };
        let task = spawn_refresh(
            Arc::clone(&cache),
            checked_at + RECHECK_INTERVAL,
            token,
            first,
            || panic!("aborted refresh loader was polled"),
        );

        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(cache_status(&cache), (checked_at, false));

        let recovered = snapshot_with_loader(cache, checked_at + RECHECK_INTERVAL, || {
            Ok("192.0.2.2 refresh-cancel.test\n".into())
        })
        .await;
        assert_eq!(
            recovered.get("refresh-cancel.test").unwrap(),
            &vec!["192.0.2.2".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn refresh_failure_keeps_last_good_snapshot_and_backs_off() {
        let cache = Arc::new(HostsCacheStore::default());
        let started = Instant::now();
        let first = snapshot_with_loader(Arc::clone(&cache), started, || {
            Ok("192.0.2.1 stable.test\n".into())
        })
        .await;
        let first_checked_at = cache_status(&cache).0;

        let stale = snapshot_with_loader(
            Arc::clone(&cache),
            first_checked_at + RECHECK_INTERVAL,
            || Err(std::io::Error::other("read failed")),
        )
        .await;
        assert!(Arc::ptr_eq(&first, &stale));
        wait_until_refresh_finishes(&cache).await;
        let failed_checked_at = cache_status(&cache).0;

        let backed_off =
            snapshot_with_loader(cache, failed_checked_at + Duration::from_secs(1), || {
                panic!("failed refresh did not back off")
            })
            .await;
        assert!(Arc::ptr_eq(&first, &backed_off));
        assert_eq!(
            backed_off.get("stable.test").unwrap(),
            &vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn panicked_refresh_keeps_last_good_snapshot_and_backs_off() {
        let cache = Arc::new(HostsCacheStore::default());
        let started = Instant::now();
        let first = snapshot_with_loader(Arc::clone(&cache), started, || {
            Ok("192.0.2.1 panic.test\n".into())
        })
        .await;
        let first_checked_at = cache_status(&cache).0;
        let loads = Arc::new(AtomicUsize::new(0));
        let refresh_loads = Arc::clone(&loads);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();

        let refresh_cache = Arc::clone(&cache);
        let refresh = tokio::spawn(snapshot_with_loader(
            refresh_cache,
            first_checked_at + RECHECK_INTERVAL,
            move || {
                refresh_loads.fetch_add(1, Ordering::Relaxed);
                started_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                panic!("hosts refresh loader panicked")
            },
        ));
        started_rx.await.unwrap();
        release_tx.send(()).unwrap();
        let stale = refresh.await.unwrap();
        assert!(Arc::ptr_eq(&first, &stale));
        let failed_checked_at = cache_status(&cache).0;

        let backed_off_loads = Arc::clone(&loads);
        let backed_off = snapshot_with_loader(
            cache,
            failed_checked_at + Duration::from_secs(1),
            move || {
                backed_off_loads.fetch_add(1, Ordering::Relaxed);
                panic!("panicked refresh did not back off")
            },
        )
        .await;
        assert!(Arc::ptr_eq(&first, &backed_off));
        assert_eq!(loads.load(Ordering::Relaxed), 1);
    }
}
