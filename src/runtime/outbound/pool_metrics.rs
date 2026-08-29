use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionPoolSnapshot {
    pub name: &'static str,
    pub max_keys: usize,
    pub max_sessions_per_key: usize,
    pub keys: usize,
    pub sessions: usize,
    pub active: Option<usize>,
    pub reuses_total: u64,
    pub misses_total: u64,
    pub created_total: u64,
    pub rebuilds_total: u64,
    pub evictions_total: u64,
    pub failures_total: u64,
    pub last_failure: Option<&'static str>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum PoolFailure {
    Connect = 1,
    Stale = 2,
    Capacity = 3,
    Protocol = 4,
}

impl PoolFailure {
    fn label(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Stale => "stale",
            Self::Capacity => "capacity",
            Self::Protocol => "protocol",
        }
    }
}

pub(crate) struct PoolTelemetry {
    name: &'static str,
    max_keys: usize,
    max_sessions_per_key: usize,
    active_supported: bool,
    keys: AtomicUsize,
    sessions: AtomicUsize,
    active: AtomicUsize,
    reuses_total: AtomicU64,
    misses_total: AtomicU64,
    created_total: AtomicU64,
    rebuilds_total: AtomicU64,
    evictions_total: AtomicU64,
    failures_total: AtomicU64,
    last_failure: AtomicUsize,
}

impl PoolTelemetry {
    pub(super) const fn new(
        name: &'static str,
        max_keys: usize,
        max_sessions_per_key: usize,
        active_supported: bool,
    ) -> Self {
        Self {
            name,
            max_keys,
            max_sessions_per_key,
            active_supported,
            keys: AtomicUsize::new(0),
            sessions: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            reuses_total: AtomicU64::new(0),
            misses_total: AtomicU64::new(0),
            created_total: AtomicU64::new(0),
            rebuilds_total: AtomicU64::new(0),
            evictions_total: AtomicU64::new(0),
            failures_total: AtomicU64::new(0),
            last_failure: AtomicUsize::new(0),
        }
    }

    pub(crate) fn set_current(&self, keys: usize, sessions: usize, active: usize) {
        self.keys.store(keys, Ordering::Relaxed);
        self.sessions.store(sessions, Ordering::Relaxed);
        self.active.store(active, Ordering::Relaxed);
    }

    pub(crate) fn set_cache_current(&self, keys: usize, sessions: usize) {
        self.keys.store(keys, Ordering::Relaxed);
        if self.name != "h3-connect" {
            self.sessions.store(sessions, Ordering::Relaxed);
        }
    }

    pub(crate) fn session_opened(&self) {
        self.sessions.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn session_closed(&self) {
        let _ = self
            .sessions
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_sub(1))
            });
    }

    pub(crate) fn active_opened(&self) {
        self.active.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn active_closed(&self) {
        let _ = self
            .active
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_sub(1))
            });
    }

    pub(crate) fn record_reuse(&self) {
        self.reuses_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_miss(&self) {
        self.misses_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_created(&self) {
        self.created_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_rebuild(&self) {
        self.rebuilds_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_eviction(&self) {
        self.evictions_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_failure(&self, failure: PoolFailure) {
        self.failures_total.fetch_add(1, Ordering::Relaxed);
        self.last_failure.store(failure as usize, Ordering::Relaxed);
    }

    pub(super) fn snapshot(&self) -> SessionPoolSnapshot {
        let failure = match self.last_failure.load(Ordering::Relaxed) {
            value if value == PoolFailure::Connect as usize => Some(PoolFailure::Connect.label()),
            value if value == PoolFailure::Stale as usize => Some(PoolFailure::Stale.label()),
            value if value == PoolFailure::Capacity as usize => Some(PoolFailure::Capacity.label()),
            value if value == PoolFailure::Protocol as usize => Some(PoolFailure::Protocol.label()),
            _ => None,
        };
        SessionPoolSnapshot {
            name: self.name,
            max_keys: self.max_keys,
            max_sessions_per_key: self.max_sessions_per_key,
            keys: self.keys.load(Ordering::Relaxed),
            sessions: self.sessions.load(Ordering::Relaxed),
            active: self
                .active_supported
                .then(|| self.active.load(Ordering::Relaxed)),
            reuses_total: self.reuses_total.load(Ordering::Relaxed),
            misses_total: self.misses_total.load(Ordering::Relaxed),
            created_total: self.created_total.load(Ordering::Relaxed),
            rebuilds_total: self.rebuilds_total.load(Ordering::Relaxed),
            evictions_total: self.evictions_total.load(Ordering::Relaxed),
            failures_total: self.failures_total.load(Ordering::Relaxed),
            last_failure: failure,
        }
    }
}

static ANYTLS: PoolTelemetry = PoolTelemetry::new("anytls", 128, 16, true);
static H2_CONNECT: PoolTelemetry = PoolTelemetry::new("h2-connect", 128, 16, false);
static H3_CONNECT: PoolTelemetry = PoolTelemetry::new("h3-connect", 128, 16, true);
static HYSTERIA2_TCP: PoolTelemetry = PoolTelemetry::new("hysteria2-tcp", 128, 1, false);
static HYSTERIA2_UDP: PoolTelemetry = PoolTelemetry::new("hysteria2-udp", 128, 1, false);
static TUIC_TCP: PoolTelemetry = PoolTelemetry::new("tuic-tcp", 128, 1, false);
static TUIC_UDP: PoolTelemetry = PoolTelemetry::new("tuic-udp", 128, 1, false);
static SNELL_V6: PoolTelemetry = PoolTelemetry::new("snell-v6", 128, 8, true);
static SSH: PoolTelemetry = PoolTelemetry::new("ssh", 256, 1, false);
static TAILSCALE: PoolTelemetry = PoolTelemetry::new("tailscale", 64, 1, false);
static WIREGUARD: PoolTelemetry = PoolTelemetry::new("wireguard", 128, 1, false);
static DNS_DOQ: PoolTelemetry = PoolTelemetry::new("dns-doq", 128, 1, false);
static DNS_DOH3: PoolTelemetry = PoolTelemetry::new("dns-doh3", 128, 1, false);

pub(crate) fn telemetry(name: &'static str) -> &'static PoolTelemetry {
    match name {
        "anytls" => &ANYTLS,
        "h2-connect" => &H2_CONNECT,
        "h3-connect" => &H3_CONNECT,
        "hysteria2-tcp" => &HYSTERIA2_TCP,
        "hysteria2-udp" => &HYSTERIA2_UDP,
        "tuic-tcp" => &TUIC_TCP,
        "tuic-udp" => &TUIC_UDP,
        "snell-v6" => &SNELL_V6,
        "ssh" => &SSH,
        "tailscale" => &TAILSCALE,
        "wireguard" => &WIREGUARD,
        "dns-doq" => &DNS_DOQ,
        "dns-doh3" => &DNS_DOH3,
        _ => panic!("unregistered session pool telemetry: {name}"),
    }
}

pub(crate) fn snapshots() -> Vec<SessionPoolSnapshot> {
    [
        &ANYTLS,
        &H2_CONNECT,
        &H3_CONNECT,
        &HYSTERIA2_TCP,
        &HYSTERIA2_UDP,
        &TUIC_TCP,
        &TUIC_UDP,
        &SNELL_V6,
        &SSH,
        &TAILSCALE,
        &WIREGUARD,
        &DNS_DOQ,
        &DNS_DOH3,
    ]
    .into_iter()
    .map(PoolTelemetry::snapshot)
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_is_fixed_unique_and_bounded() {
        let snapshots = snapshots();
        let mut names = snapshots.iter().map(|pool| pool.name).collect::<Vec<_>>();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), snapshots.len());
        assert!(snapshots.iter().all(|pool| {
            pool.max_keys > 0
                && pool.max_sessions_per_key > 0
                && pool.keys <= pool.max_keys
                && pool.sessions <= pool.max_keys * pool.max_sessions_per_key
        }));
    }
}
