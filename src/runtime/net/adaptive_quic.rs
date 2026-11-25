//! Adaptive QUIC blocking.
//!
//! A new QUIC handshake to a hostname is blocked while a one-second probe
//! watches for a TCP connection to the same hostname. A TCP fallback means the
//! client copes without QUIC, so QUIC stays blocked; no fallback means QUIC is
//! allowed from then on. Packets of connections that were already established
//! never start a probe: they are blocked so the client starts a new handshake.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

const PROBE_WINDOW: Duration = Duration::from_secs(1);
const CACHE_CAPACITY: usize = 200;

static DETECTOR: LazyLock<AdaptiveQuicDetector> = LazyLock::new(AdaptiveQuicDetector::default);

pub(crate) fn detector() -> &'static AdaptiveQuicDetector {
    &DETECTOR
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdaptiveQuicVerdict {
    /// No TCP fallback was seen during the probe.
    Allow,
    /// A TCP connection to the host was seen around the handshake.
    Block,
    /// The probe started by this or an earlier handshake is still running.
    Probing,
    /// Not a new handshake and no allow decision exists yet.
    NotHandshake,
}

impl AdaptiveQuicVerdict {
    pub(crate) fn blocks(self) -> bool {
        self != Self::Allow
    }
}

#[derive(Debug, Clone, Copy)]
enum HostState {
    Probing(Instant),
    Allow,
    Block,
}

#[derive(Default)]
pub(crate) struct AdaptiveQuicDetector {
    state: Mutex<DetectorState>,
}

#[derive(Default)]
struct DetectorState {
    hosts: BoundedMap<HostState>,
    recent_tcp: BoundedMap<Instant>,
}

impl AdaptiveQuicDetector {
    /// Decide a QUIC datagram to `host`. Only a QUIC Initial packet
    /// (`handshake`) may start a probe.
    pub(crate) fn decide(&self, host: &str, handshake: bool) -> AdaptiveQuicVerdict {
        self.decide_at(host, handshake, Instant::now())
    }

    /// Record a TCP connection; it settles a running probe for the host.
    pub(crate) fn note_tcp(&self, host: &str) {
        self.note_tcp_at(host, Instant::now());
    }

    fn decide_at(&self, host: &str, handshake: bool, now: Instant) -> AdaptiveQuicVerdict {
        let key = host.to_ascii_lowercase();
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        match state.hosts.get(&key) {
            Some(HostState::Allow) => return AdaptiveQuicVerdict::Allow,
            Some(HostState::Block) => return AdaptiveQuicVerdict::Block,
            Some(HostState::Probing(started)) => {
                if now.saturating_duration_since(started) < PROBE_WINDOW {
                    return AdaptiveQuicVerdict::Probing;
                }
                tracing::debug!(host = %key, "adaptive QUIC: no TCP within the probe window, allow");
                state.hosts.insert(key, HostState::Allow);
                return AdaptiveQuicVerdict::Allow;
            }
            None => {}
        }
        if !handshake {
            return AdaptiveQuicVerdict::NotHandshake;
        }
        if state
            .recent_tcp
            .get(&key)
            .is_some_and(|seen| now.saturating_duration_since(seen) < PROBE_WINDOW)
        {
            tracing::debug!(host = %key, "adaptive QUIC: recent TCP connection, block");
            state.hosts.insert(key, HostState::Block);
            return AdaptiveQuicVerdict::Block;
        }
        tracing::debug!(host = %key, "adaptive QUIC: start probing");
        state.hosts.insert(key, HostState::Probing(now));
        AdaptiveQuicVerdict::Probing
    }

    fn note_tcp_at(&self, host: &str, now: Instant) {
        let key = host.to_ascii_lowercase();
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(HostState::Probing(started)) = state.hosts.get(&key) {
            // A probe whose window has passed was already an allow decision;
            // a later TCP connection does not revoke it.
            let decision = if now.saturating_duration_since(started) < PROBE_WINDOW {
                tracing::debug!(host = %key, "adaptive QUIC: TCP observed, block");
                HostState::Block
            } else {
                HostState::Allow
            };
            state.hosts.insert(key.clone(), decision);
        }
        state.recent_tcp.insert(key, now);
    }
}

/// A small map that evicts its oldest insertion once full.
struct BoundedMap<V> {
    entries: HashMap<String, (V, u64)>,
    next: u64,
}

impl<V> Default for BoundedMap<V> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            next: 0,
        }
    }
}

impl<V: Copy> BoundedMap<V> {
    fn get(&self, key: &str) -> Option<V> {
        self.entries.get(key).map(|(value, _)| *value)
    }

    fn insert(&mut self, key: String, value: V) {
        if self.entries.len() >= CACHE_CAPACITY
            && !self.entries.contains_key(&key)
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, order))| *order)
                .map(|(key, _)| key.clone())
        {
            self.entries.remove(&oldest);
        }
        self.entries.insert(key, (value, self.next));
        self.next += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_without_tcp_fallback_is_allowed_after_the_probe() {
        let detector = AdaptiveQuicDetector::default();
        let start = Instant::now();
        assert_eq!(
            detector.decide_at("Video.Example.Test", true, start),
            AdaptiveQuicVerdict::Probing
        );
        assert_eq!(
            detector.decide_at(
                "video.example.test",
                true,
                start + Duration::from_millis(500)
            ),
            AdaptiveQuicVerdict::Probing
        );
        assert_eq!(
            detector.decide_at("video.example.test", false, start + PROBE_WINDOW),
            AdaptiveQuicVerdict::Allow
        );
        // A later TCP connection does not revoke the decision.
        detector.note_tcp_at("video.example.test", start + Duration::from_secs(5));
        assert_eq!(
            detector.decide_at("video.example.test", false, start + Duration::from_secs(6)),
            AdaptiveQuicVerdict::Allow
        );
    }

    #[test]
    fn tcp_fallback_during_the_probe_keeps_quic_blocked() {
        let detector = AdaptiveQuicDetector::default();
        let start = Instant::now();
        detector.decide_at("app.example.test", true, start);
        detector.note_tcp_at("APP.example.test", start + Duration::from_millis(300));
        assert_eq!(
            detector.decide_at("app.example.test", true, start + Duration::from_secs(2)),
            AdaptiveQuicVerdict::Block
        );
    }

    #[test]
    fn probe_window_expiry_wins_over_a_late_tcp_connection() {
        let detector = AdaptiveQuicDetector::default();
        let start = Instant::now();
        detector.decide_at("late.example.test", true, start);
        detector.note_tcp_at("late.example.test", start + Duration::from_millis(1500));
        assert_eq!(
            detector.decide_at("late.example.test", true, start + Duration::from_secs(2)),
            AdaptiveQuicVerdict::Allow
        );
    }

    #[test]
    fn recent_tcp_blocks_a_new_handshake_without_probing() {
        let detector = AdaptiveQuicDetector::default();
        let start = Instant::now();
        detector.note_tcp_at("web.example.test", start);
        assert_eq!(
            detector.decide_at("web.example.test", true, start + Duration::from_millis(200)),
            AdaptiveQuicVerdict::Block
        );

        detector.note_tcp_at("old.example.test", start);
        assert_eq!(
            detector.decide_at("old.example.test", true, start + Duration::from_secs(3)),
            AdaptiveQuicVerdict::Probing
        );
    }

    #[test]
    fn established_connection_packets_never_start_a_probe() {
        let detector = AdaptiveQuicDetector::default();
        let start = Instant::now();
        for offset in [0, 500, 1500] {
            assert_eq!(
                detector.decide_at(
                    "stream.example.test",
                    false,
                    start + Duration::from_millis(offset)
                ),
                AdaptiveQuicVerdict::NotHandshake
            );
        }
        assert_eq!(
            detector.decide_at("stream.example.test", true, start + Duration::from_secs(2)),
            AdaptiveQuicVerdict::Probing
        );
        assert_eq!(
            detector.decide_at("stream.example.test", false, start + Duration::from_secs(3)),
            AdaptiveQuicVerdict::Allow
        );
    }

    #[test]
    fn caches_are_bounded() {
        let detector = AdaptiveQuicDetector::default();
        let start = Instant::now();
        for index in 0..=CACHE_CAPACITY {
            let host = format!("host-{index}.example.test");
            detector.note_tcp_at(&host, start);
            detector.decide_at(&host, true, start);
        }
        let state = detector.state.lock().unwrap();
        assert_eq!(state.hosts.entries.len(), CACHE_CAPACITY);
        assert_eq!(state.recent_tcp.entries.len(), CACHE_CAPACITY);
        assert!(state.hosts.get("host-0.example.test").is_none());
    }
}
