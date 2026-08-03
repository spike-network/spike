//! Cached system hosts-file lookups shared by DNS and outbound dialing.
//!
//! The file is parsed at most once per recheck interval. Periodic reads avoid
//! indefinitely stale entries when an editor atomically replaces the file or
//! preserves its timestamp, while hot paths still avoid filesystem access.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

const RECHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

struct HostsCache {
    checked_at: Instant,
    map: Arc<HashMap<String, Vec<IpAddr>>>,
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
    let mut guard = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    if let Some(entry) = guard.as_ref()
        && now.saturating_duration_since(entry.checked_at) < RECHECK_INTERVAL
    {
        return Arc::clone(&entry.map);
    }

    let map = Arc::new(
        std::fs::read_to_string(path)
            .map(|text| parse_hosts(&text))
            .unwrap_or_default(),
    );
    *guard = Some(HostsCache {
        checked_at: now,
        map: Arc::clone(&map),
    });
    map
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

        // Keep the replacement the same length: freshness must not depend on
        // a size change (or on filesystem timestamp granularity).
        std::fs::write(&path, "192.0.2.2 same.test\n").unwrap();
        let still_cached = snapshot_from(
            &cache,
            &path,
            started + RECHECK_INTERVAL - std::time::Duration::from_millis(1),
        );
        assert_eq!(
            still_cached.get("same.test").unwrap(),
            &vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
        );

        let refreshed = snapshot_from(&cache, &path, started + RECHECK_INTERVAL);
        assert_eq!(
            refreshed.get("same.test").unwrap(),
            &vec!["192.0.2.2".parse::<IpAddr>().unwrap()]
        );
        std::fs::remove_file(path).unwrap();
    }
}
