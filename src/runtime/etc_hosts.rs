//! Cached system hosts-file lookups shared by DNS and outbound dialing.
//!
//! The file is parsed once and re-read only when its mtime changes; the stat
//! itself is throttled so hot paths never touch the filesystem per lookup.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Instant, SystemTime};

const RECHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

struct HostsCache {
    checked_at: Instant,
    mtime: Option<SystemTime>,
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

fn snapshot() -> Arc<HashMap<String, Vec<IpAddr>>> {
    static CACHE: OnceLock<Mutex<Option<HostsCache>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    let mut guard = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    if let Some(entry) = guard.as_mut() {
        if entry.checked_at.elapsed() < RECHECK_INTERVAL {
            return Arc::clone(&entry.map);
        }
        let mtime = std::fs::metadata(hosts_path())
            .and_then(|meta| meta.modified())
            .ok();
        if mtime == entry.mtime {
            entry.checked_at = Instant::now();
            return Arc::clone(&entry.map);
        }
    }

    let mtime = std::fs::metadata(hosts_path())
        .and_then(|meta| meta.modified())
        .ok();
    let map = Arc::new(
        std::fs::read_to_string(hosts_path())
            .map(|text| parse_hosts(&text))
            .unwrap_or_default(),
    );
    *guard = Some(HostsCache {
        checked_at: Instant::now(),
        mtime,
        map: Arc::clone(&map),
    });
    map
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
}
