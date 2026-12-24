use serde::Serialize;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
// Ban times follow the runtime clock, so a paused test runtime controls them.
use tokio::time::Instant;

const FAILURE_WINDOW: Duration = Duration::from_secs(60);
const BAN_DURATION: Duration = Duration::from_secs(10 * 60);
const FAILURE_LIMIT: u8 = 5;
const MAX_SOURCES: usize = 4096;

#[derive(Debug, Clone, Copy)]
pub(super) struct ControlPeer(pub IpAddr);

struct FailureState {
    first_failure: Instant,
    failures: u8,
    banned_until: Option<Instant>,
}

#[derive(Default)]
pub struct SecurityBanTracker {
    sources: BTreeMap<IpAddr, FailureState>,
}

#[derive(Serialize)]
pub(super) struct ActiveBan {
    address: IpAddr,
    expires_at_unix_ms: u64,
}

impl SecurityBanTracker {
    pub(super) fn is_banned(&mut self, address: IpAddr, now: Instant) -> bool {
        let banned = self
            .sources
            .get(&address)
            .and_then(|state| state.banned_until)
            .is_some_and(|until| until > now);
        if !banned {
            self.prune_source(address, now);
        }
        banned
    }

    test_support_fn! {
        /// Returns true when this failure starts a ban or the bounded table is full.
        pub(super) fn record_failure(&mut self, address: IpAddr, now: Instant) -> bool {
            self.prune_source(address, now);
            if !self.sources.contains_key(&address) && self.sources.len() >= MAX_SOURCES {
                self.prune(now);
                if self.sources.len() >= MAX_SOURCES {
                    return true;
                }
            }
            let state = self.sources.entry(address).or_insert(FailureState {
                first_failure: now,
                failures: 0,
                banned_until: None,
            });
            if now.duration_since(state.first_failure) >= FAILURE_WINDOW {
                state.first_failure = now;
                state.failures = 0;
            }
            state.failures = state.failures.saturating_add(1);
            if state.failures >= FAILURE_LIMIT {
                state.banned_until = Some(now + BAN_DURATION);
                return true;
            }
            false
        }
    }

    pub(super) fn clear_source(&mut self, address: IpAddr) {
        self.sources.remove(&address);
    }

    test_support_fn! {
        pub(super) fn clear_all(&mut self) -> usize {
            let count = self.sources.len();
            self.sources.clear();
            count
        }
    }

    pub(super) fn active(&mut self, now: Instant) -> Vec<ActiveBan> {
        self.prune(now);
        let unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis())
            .unwrap_or(0);
        self.sources
            .iter()
            .filter_map(|(address, state)| {
                let remaining = state.banned_until?.checked_duration_since(now)?;
                Some(ActiveBan {
                    address: *address,
                    expires_at_unix_ms: u64::try_from(
                        unix_ms.saturating_add(remaining.as_millis()),
                    )
                    .unwrap_or(u64::MAX),
                })
            })
            .collect()
    }

    fn prune(&mut self, now: Instant) {
        self.sources.retain(|_, state| {
            state.banned_until.is_some_and(|until| until > now)
                || now.duration_since(state.first_failure) < FAILURE_WINDOW
        });
    }

    fn prune_source(&mut self, address: IpAddr, now: Instant) {
        if self.sources.get(&address).is_some_and(|state| {
            !state.banned_until.is_some_and(|until| until > now)
                && now.duration_since(state.first_failure) >= FAILURE_WINDOW
        }) {
            self.sources.remove(&address);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn bans_after_five_failures_and_expires() {
        let mut tracker = SecurityBanTracker::default();
        let address = "192.0.2.4".parse().unwrap();
        let now = Instant::now();
        for _ in 0..4 {
            assert!(!tracker.record_failure(address, now));
        }
        assert!(tracker.record_failure(address, now));
        assert!(tracker.is_banned(address, now));
        assert_eq!(tracker.active(now).len(), 1);
        assert!(!tracker.is_banned(address, now + BAN_DURATION));
    }

    #[tokio::test(start_paused = true)]
    async fn successful_auth_and_clear_remove_failure_state() {
        let mut tracker = SecurityBanTracker::default();
        let address = "192.0.2.5".parse().unwrap();
        let now = Instant::now();
        for _ in 0..4 {
            tracker.record_failure(address, now);
        }
        tracker.clear_source(address);
        assert!(!tracker.record_failure(address, now));
        assert_eq!(tracker.clear_all(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn failure_window_and_capacity_are_bounded() {
        let mut tracker = SecurityBanTracker::default();
        let now = Instant::now();
        let address = "192.0.2.6".parse().unwrap();
        for _ in 0..4 {
            tracker.record_failure(address, now);
        }
        assert!(!tracker.record_failure(address, now + FAILURE_WINDOW));
        for index in 0..MAX_SOURCES {
            let address = IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000u32 + index as u32));
            tracker.record_failure(address, now);
        }
        assert!(tracker.record_failure("203.0.113.1".parse().unwrap(), now));
        assert!(tracker.sources.len() <= MAX_SOURCES);
    }
}
