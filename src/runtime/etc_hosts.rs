//! Cached system hosts-file lookups shared by DNS and outbound dialing.
//!
//! The file is parsed at most once per recheck interval. Periodic reads avoid
//! indefinitely stale entries when an editor atomically replaces the file or
//! preserves its timestamp, while hot paths still avoid filesystem access.
//! Refresh I/O is single-flight and happens outside the cache lock; transient
//! read failures retain the last successful snapshot.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

const RECHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

struct HostsCache {
    checked_at: Instant,
    map: Arc<HashMap<String, Vec<IpAddr>>>,
    refresh_token: u64,
    refreshing: Option<u64>,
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

fn snapshot_from(
    cache: &Mutex<Option<HostsCache>>,
    path: &Path,
    now: Instant,
) -> Arc<HashMap<String, Vec<IpAddr>>> {
    snapshot_with_loader(cache, now, || std::fs::read_to_string(path))
}

fn snapshot_with_loader<F>(
    cache: &Mutex<Option<HostsCache>>,
    now: Instant,
    loader: F,
) -> Arc<HashMap<String, Vec<IpAddr>>>
where
    F: FnOnce() -> std::io::Result<String>,
{
    let refresh_token = {
        let mut guard = cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match guard.as_mut() {
            Some(entry) if now.saturating_duration_since(entry.checked_at) < RECHECK_INTERVAL => {
                return Arc::clone(&entry.map);
            }
            Some(entry) if entry.refreshing.is_some() => {
                return Arc::clone(&entry.map);
            }
            Some(entry) => {
                let token = entry.refresh_token.wrapping_add(1);
                entry.refresh_token = token;
                entry.refreshing = Some(token);
                token
            }
            None => {
                let token = 1;
                *guard = Some(HostsCache {
                    checked_at: now,
                    map: Arc::new(HashMap::new()),
                    refresh_token: token,
                    refreshing: Some(token),
                });
                token
            }
        }
    };

    // `/etc/hosts` is small, but both file I/O and parsing must stay outside
    // the process-wide lock so concurrent DNS/dial lookups can use stale data.
    let refreshed = loader().map(|text| Arc::new(parse_hosts(&text)));

    let mut guard = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let entry = guard
        .as_mut()
        .expect("hosts cache placeholder disappeared during refresh");
    if entry.refreshing != Some(refresh_token) {
        // A newer refresh won the race. Never let an older read replace it.
        return Arc::clone(&entry.map);
    }
    if let Ok(map) = refreshed {
        entry.map = map;
    }
    // Success and failure both back off. On failure the last-good map (or the
    // initial empty placeholder) remains authoritative until the next check.
    entry.checked_at = now.max(Instant::now());
    entry.refreshing = None;
    Arc::clone(&entry.map)
}

fn snapshot() -> Arc<HashMap<String, Vec<IpAddr>>> {
    static CACHE: OnceLock<Mutex<Option<HostsCache>>> = OnceLock::new();
    snapshot_from(
        CACHE.get_or_init(|| Mutex::new(None)),
        hosts_path(),
        Instant::now(),
    )
}

/// Best-effort lookup of `host` in the system hosts file.
pub(crate) fn lookup(host: &str) -> Vec<IpAddr> {
    let want = host.trim_end_matches('.').to_ascii_lowercase();
    snapshot().get(&want).cloned().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn lookup_localhost_if_present() {
        let ips = lookup("localhost");
        if !ips.is_empty() {
            assert!(ips.iter().any(|ip| ip.is_loopback()));
        }
    }

    #[test]
    fn refreshes_after_interval_without_relying_on_file_metadata() {
        let path = std::env::temp_dir().join(format!(
            "spike-hosts-cache-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let cache = Mutex::new(None);
        let started = Instant::now();

        std::fs::write(&path, "192.0.2.1 same.test\n").unwrap();
        let first = snapshot_from(&cache, &path, started);
        assert_eq!(
            first.get("same.test").unwrap(),
            &vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
        );
        let checked_at = cache.lock().unwrap().as_ref().unwrap().checked_at;

        // Keep the replacement the same length: freshness must not depend on
        // a size change (or on filesystem timestamp granularity).
        std::fs::write(&path, "192.0.2.2 same.test\n").unwrap();
        let still_cached = snapshot_from(
            &cache,
            &path,
            checked_at + RECHECK_INTERVAL - std::time::Duration::from_millis(1),
        );
        assert_eq!(
            still_cached.get("same.test").unwrap(),
            &vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
        );

        let refreshed = snapshot_from(&cache, &path, checked_at + RECHECK_INTERVAL);
        assert_eq!(
            refreshed.get("same.test").unwrap(),
            &vec!["192.0.2.2".parse::<IpAddr>().unwrap()]
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn refresh_failure_keeps_last_good_snapshot_and_backs_off() {
        let path = std::env::temp_dir().join(format!(
            "spike-hosts-stale-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let cache = Mutex::new(None);
        let started = Instant::now();

        std::fs::write(&path, "192.0.2.1 stable.test\n").unwrap();
        let first = snapshot_from(&cache, &path, started);
        assert_eq!(
            first.get("stable.test").unwrap(),
            &vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
        );
        let first_checked_at = cache.lock().unwrap().as_ref().unwrap().checked_at;

        std::fs::remove_file(&path).unwrap();
        let stale = snapshot_from(&cache, &path, first_checked_at + RECHECK_INTERVAL);
        assert_eq!(stale.get("stable.test"), first.get("stable.test"));
        let failed_checked_at = cache.lock().unwrap().as_ref().unwrap().checked_at;

        std::fs::write(&path, "192.0.2.2 stable.test\n").unwrap();
        let backed_off = snapshot_from(
            &cache,
            &path,
            failed_checked_at + std::time::Duration::from_secs(1),
        );
        assert_eq!(backed_off.get("stable.test"), first.get("stable.test"));

        let recovered = snapshot_from(&cache, &path, failed_checked_at + RECHECK_INTERVAL);
        assert_eq!(
            recovered.get("stable.test").unwrap(),
            &vec!["192.0.2.2".parse::<IpAddr>().unwrap()]
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn concurrent_refresh_is_single_flight_and_does_not_hold_the_lock() {
        let cache = Arc::new(Mutex::new(None));
        let started = Instant::now();
        let first =
            snapshot_with_loader(&cache, started, || Ok("192.0.2.1 concurrent.test\n".into()));
        let first_checked_at = cache.lock().unwrap().as_ref().unwrap().checked_at;
        let (refresh_started_tx, refresh_started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let worker_cache = Arc::clone(&cache);
        let worker = std::thread::spawn(move || {
            snapshot_with_loader(&worker_cache, first_checked_at + RECHECK_INTERVAL, || {
                refresh_started_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok("192.0.2.2 concurrent.test\n".into())
            })
        });

        refresh_started_rx.recv().unwrap();
        assert!(
            cache.try_lock().is_ok(),
            "hosts refresh held the cache lock"
        );
        let concurrent = snapshot_with_loader(&cache, first_checked_at + RECHECK_INTERVAL, || {
            panic!("a concurrent lookup started a second hosts refresh")
        });
        assert_eq!(
            concurrent.get("concurrent.test"),
            first.get("concurrent.test")
        );

        release_tx.send(()).unwrap();
        let refreshed = worker.join().unwrap();
        assert_eq!(
            refreshed.get("concurrent.test").unwrap(),
            &vec!["192.0.2.2".parse::<IpAddr>().unwrap()]
        );
    }
}
