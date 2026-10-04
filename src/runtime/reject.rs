//! Surge-compatible REJECT policy variants and bounded storm protection.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(crate) const REJECT_DROP_HOLD: Duration = Duration::from_secs(5);
const AUTO_DROP_WINDOW: Duration = Duration::from_secs(30);
const AUTO_DROP_THRESHOLD: usize = 50;
const NO_DROP_TCP_GUARD_WINDOW: Duration = Duration::from_secs(3);
const NO_DROP_TCP_GUARD_THRESHOLD: usize = 100;
const MAX_TRACKED_HOSTS: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectPolicy {
    Reject,
    Drop,
    NoDrop,
    TinyGif,
    // Compatibility extensions accepted by older Surge-like profiles.
    Image,
    Dictionary,
    Array,
    Video,
    NoVideo,
}

impl RejectPolicy {
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_uppercase().as_str() {
            "REJECT" | "REJECT-UNSUPPORTED-UDP" => Some(Self::Reject),
            "REJECT-DROP" => Some(Self::Drop),
            "REJECT-NO-DROP" => Some(Self::NoDrop),
            "REJECT-TINYGIF" => Some(Self::TinyGif),
            "REJECT-IMG" => Some(Self::Image),
            "REJECT-DICT" => Some(Self::Dictionary),
            "REJECT-ARRAY" => Some(Self::Array),
            "REJECT-VIDEO" => Some(Self::Video),
            "REJECT-NOVIDEO" => Some(Self::NoVideo),
            _ => None,
        }
    }

    pub(crate) fn from_proxy_type(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "reject" => Some(Self::Reject),
            "reject-drop" => Some(Self::Drop),
            "reject-no-drop" => Some(Self::NoDrop),
            "reject-tinygif" => Some(Self::TinyGif),
            _ => None,
        }
    }

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Reject => "REJECT",
            Self::Drop => "REJECT-DROP",
            Self::NoDrop => "REJECT-NO-DROP",
            Self::TinyGif => "REJECT-TINYGIF",
            Self::Image => "REJECT-IMG",
            Self::Dictionary => "REJECT-DICT",
            Self::Array => "REJECT-ARRAY",
            Self::Video => "REJECT-VIDEO",
            Self::NoVideo => "REJECT-NOVIDEO",
        }
    }

    const fn auto_drops(self) -> bool {
        matches!(self, Self::Reject | Self::TinyGif)
    }
}

impl std::fmt::Display for RejectPolicy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.name())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RejectDecision {
    Respond(RejectPolicy),
    Drop,
}

#[derive(Debug, thiserror::Error)]
#[error("rejected by policy {policy}")]
pub(crate) struct RejectError {
    policy: RejectPolicy,
}

impl RejectError {
    pub(crate) const fn new(policy: RejectPolicy) -> Self {
        Self { policy }
    }

    pub(crate) const fn policy(&self) -> RejectPolicy {
        self.policy
    }
}

pub(crate) fn policy_from_error(error: &anyhow::Error) -> Option<RejectPolicy> {
    error.downcast_ref::<RejectError>().map(RejectError::policy)
}

#[derive(Debug, Default)]
pub(crate) struct RejectTracker {
    requests: Mutex<HashMap<String, VecDeque<Instant>>>,
    no_drop_tcp_resets: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl RejectTracker {
    pub(crate) fn fork_for_editor(&self) -> Self {
        Self {
            requests: Mutex::new(
                self.requests
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .clone(),
            ),
            no_drop_tcp_resets: Mutex::new(
                self.no_drop_tcp_resets
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .clone(),
            ),
        }
    }

    pub(crate) fn decide(&self, policy: RejectPolicy, host: &str) -> RejectDecision {
        self.decide_at(policy, host, Instant::now())
    }

    pub(crate) fn decide_tcp(&self, policy: RejectPolicy, host: &str) -> RejectDecision {
        let now = Instant::now();
        if policy != RejectPolicy::NoDrop {
            return self.decide_at(policy, host, now);
        }
        if record_threshold(
            &self.no_drop_tcp_resets,
            host,
            now,
            NO_DROP_TCP_GUARD_WINDOW,
            NO_DROP_TCP_GUARD_THRESHOLD,
        ) {
            RejectDecision::Drop
        } else {
            RejectDecision::Respond(policy)
        }
    }

    fn decide_at(&self, policy: RejectPolicy, host: &str, now: Instant) -> RejectDecision {
        if policy == RejectPolicy::Drop {
            return RejectDecision::Drop;
        }
        if !policy.auto_drops() {
            return RejectDecision::Respond(policy);
        }

        let key = host.trim_end_matches('.').to_ascii_lowercase();
        let mut requests = self
            .requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !requests.contains_key(&key) && requests.len() >= MAX_TRACKED_HOSTS {
            requests.retain(|_, samples| {
                samples.back().is_some_and(|sample| {
                    now.saturating_duration_since(*sample) <= AUTO_DROP_WINDOW
                })
            });
            if requests.len() >= MAX_TRACKED_HOSTS
                && let Some(evicted) = requests.keys().next().cloned()
            {
                requests.remove(&evicted);
            }
        }
        let samples = requests.entry(key).or_default();
        while samples
            .front()
            .is_some_and(|sample| now.saturating_duration_since(*sample) > AUTO_DROP_WINDOW)
        {
            samples.pop_front();
        }
        samples.push_back(now);
        while samples.len() > AUTO_DROP_THRESHOLD {
            samples.pop_front();
        }

        if samples.len() >= AUTO_DROP_THRESHOLD {
            RejectDecision::Drop
        } else {
            RejectDecision::Respond(policy)
        }
    }
}

fn record_threshold(
    entries: &Mutex<HashMap<String, VecDeque<Instant>>>,
    host: &str,
    now: Instant,
    window: Duration,
    threshold: usize,
) -> bool {
    let key = host.trim_end_matches('.').to_ascii_lowercase();
    let mut entries = entries
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !entries.contains_key(&key) && entries.len() >= MAX_TRACKED_HOSTS {
        entries.retain(|_, samples| {
            samples
                .back()
                .is_some_and(|sample| now.saturating_duration_since(*sample) <= window)
        });
        if entries.len() >= MAX_TRACKED_HOSTS
            && let Some(evicted) = entries.keys().next().cloned()
        {
            entries.remove(&evicted);
        }
    }
    let samples = entries.entry(key).or_default();
    while samples
        .front()
        .is_some_and(|sample| now.saturating_duration_since(*sample) > window)
    {
        samples.pop_front();
    }
    samples.push_back(now);
    while samples.len() > threshold {
        samples.pop_front();
    }
    samples.len() >= threshold
}

pub(crate) async fn hold_drop() {
    tokio::time::sleep(REJECT_DROP_HOLD).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editor_tracker_keeps_initial_guard_history_without_sharing_counters() {
        let source = RejectTracker::default();
        let now = Instant::now();
        for _ in 0..AUTO_DROP_THRESHOLD - 2 {
            assert_eq!(
                source.decide_at(RejectPolicy::Reject, "guard.example.test", now),
                RejectDecision::Respond(RejectPolicy::Reject)
            );
        }
        for _ in 0..NO_DROP_TCP_GUARD_THRESHOLD - 2 {
            assert_eq!(
                source.decide_tcp(RejectPolicy::NoDrop, "tcp.example.test"),
                RejectDecision::Respond(RejectPolicy::NoDrop)
            );
        }
        let fork = source.fork_for_editor();
        assert_eq!(
            fork.decide_at(RejectPolicy::Reject, "guard.example.test", now),
            RejectDecision::Respond(RejectPolicy::Reject)
        );
        assert_eq!(
            fork.decide_at(RejectPolicy::Reject, "guard.example.test", now),
            RejectDecision::Drop
        );
        assert_eq!(
            source.decide_at(RejectPolicy::Reject, "guard.example.test", now),
            RejectDecision::Respond(RejectPolicy::Reject)
        );
        assert_eq!(
            fork.decide_tcp(RejectPolicy::NoDrop, "tcp.example.test"),
            RejectDecision::Respond(RejectPolicy::NoDrop)
        );
        assert_eq!(
            fork.decide_tcp(RejectPolicy::NoDrop, "tcp.example.test"),
            RejectDecision::Drop
        );
        assert_eq!(
            source.decide_tcp(RejectPolicy::NoDrop, "tcp.example.test"),
            RejectDecision::Respond(RejectPolicy::NoDrop)
        );
    }

    #[test]
    fn reject_upgrades_at_fifty_requests_in_thirty_seconds() {
        let tracker = RejectTracker::default();
        let start = Instant::now();
        for offset in 0..49 {
            assert_eq!(
                tracker.decide_at(
                    RejectPolicy::Reject,
                    "ads.example.test",
                    start + Duration::from_millis(offset),
                ),
                RejectDecision::Respond(RejectPolicy::Reject)
            );
        }
        assert_eq!(
            tracker.decide_at(
                RejectPolicy::TinyGif,
                "ADS.EXAMPLE.TEST.",
                start + Duration::from_secs(1),
            ),
            RejectDecision::Drop
        );
    }

    #[test]
    fn no_drop_never_enters_the_frequency_tracker() {
        let tracker = RejectTracker::default();
        for _ in 0..200 {
            assert_eq!(
                tracker.decide(RejectPolicy::NoDrop, "retry.example.test"),
                RejectDecision::Respond(RejectPolicy::NoDrop)
            );
        }
        assert!(
            tracker
                .requests
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_empty()
        );
    }

    #[test]
    fn no_drop_tcp_guard_activates_at_one_hundred_responses() {
        let tracker = RejectTracker::default();
        for _ in 0..99 {
            assert_eq!(
                tracker.decide_tcp(RejectPolicy::NoDrop, "retry.example.test"),
                RejectDecision::Respond(RejectPolicy::NoDrop)
            );
        }
        assert_eq!(
            tracker.decide_tcp(RejectPolicy::NoDrop, "retry.example.test"),
            RejectDecision::Drop
        );
        assert_eq!(
            tracker.decide(RejectPolicy::NoDrop, "retry.example.test"),
            RejectDecision::Respond(RejectPolicy::NoDrop)
        );
    }

    #[test]
    fn compatibility_content_rejections_never_auto_drop() {
        let tracker = RejectTracker::default();
        for policy in [
            RejectPolicy::Image,
            RejectPolicy::Dictionary,
            RejectPolicy::Array,
            RejectPolicy::Video,
            RejectPolicy::NoVideo,
        ] {
            for _ in 0..200 {
                assert_eq!(
                    tracker.decide(policy, "content.example.test"),
                    RejectDecision::Respond(policy)
                );
            }
        }
        assert!(
            tracker
                .requests
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_empty()
        );
    }

    #[test]
    fn old_samples_expire_from_the_upgrade_window() {
        let tracker = RejectTracker::default();
        let start = Instant::now();
        for _ in 0..49 {
            assert_eq!(
                tracker.decide_at(RejectPolicy::Reject, "ads.example.test", start),
                RejectDecision::Respond(RejectPolicy::Reject)
            );
        }
        assert_eq!(
            tracker.decide_at(
                RejectPolicy::Reject,
                "ads.example.test",
                start + AUTO_DROP_WINDOW + Duration::from_millis(1),
            ),
            RejectDecision::Respond(RejectPolicy::Reject)
        );
    }
}
