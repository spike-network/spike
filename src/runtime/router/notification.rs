//! Snapshot-local notification settings and per-rule throttling.

use crate::profile::ParsedRule;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub(super) struct RuleNotification {
    pub(super) text: String,
    pub(super) rule: String,
    interval: Duration,
    last_posted: Mutex<Option<Instant>>,
}

impl RuleNotification {
    pub(super) fn from_rule(rule: &ParsedRule) -> Option<Arc<Self>> {
        let text = rule.params.iter().find_map(|(key, value)| {
            key.eq_ignore_ascii_case("notification-text")
                .then_some(value)
        })?;
        let seconds = rule
            .params
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("notification-interval"))
            .and_then(|(_, value)| value.trim().parse::<u64>().ok())
            .unwrap_or(300);
        Some(Arc::new(Self {
            text: text.clone(),
            rule: rule.raw.clone(),
            interval: Duration::from_secs(seconds),
            last_posted: Mutex::new(None),
        }))
    }

    pub(super) fn claim(&self, now: Instant) -> bool {
        let mut last = self
            .last_posted
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if last.is_some_and(|last| now.saturating_duration_since(last) < self.interval) {
            return false;
        }
        *last = Some(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::parse_rule_line;

    #[test]
    fn default_interval_is_300_seconds_and_zero_disables_throttling() {
        let rule = parse_rule_line("FINAL,DIRECT,notification-text=Matched").unwrap();
        let notification = RuleNotification::from_rule(&rule).unwrap();
        let now = Instant::now();
        assert!(notification.claim(now));
        assert!(!notification.claim(now + Duration::from_secs(299)));
        assert!(notification.claim(now + Duration::from_secs(300)));
        let custom =
            parse_rule_line("FINAL,DIRECT,notification-text=Matched,notification-interval=600")
                .unwrap();
        let custom = RuleNotification::from_rule(&custom).unwrap();
        assert!(custom.claim(now));
        assert!(!custom.claim(now + Duration::from_secs(599)));
        assert!(custom.claim(now + Duration::from_secs(600)));
        let rule =
            parse_rule_line("FINAL,DIRECT,notification-text=Matched,notification-interval=0")
                .unwrap();
        let notification = RuleNotification::from_rule(&rule).unwrap();
        assert!(notification.claim(now));
        assert!(notification.claim(now));
    }

    #[test]
    fn concurrent_matches_share_one_claim_and_interval_alone_does_not_notify() {
        let rule = parse_rule_line("FINAL,DIRECT,notification-text=Matched").unwrap();
        let notification = RuleNotification::from_rule(&rule).unwrap();
        let now = Instant::now();
        std::thread::scope(|scope| {
            let tasks: Vec<_> = (0..16)
                .map(|_| scope.spawn(|| notification.claim(now)))
                .collect();
            assert_eq!(
                tasks
                    .into_iter()
                    .map(|task| task.join().unwrap())
                    .filter(|claimed| *claimed)
                    .count(),
                1
            );
        });
        let rule = parse_rule_line("FINAL,DIRECT,notification-interval=1").unwrap();
        assert!(RuleNotification::from_rule(&rule).is_none());
    }
}
