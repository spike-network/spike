//! Coalesced "a list changed" hints for front ends that want push.
//!
//! The hints live outside the event journal: they take no event sequence, do
//! not enter the journal's ring and are not broadcast to `/spike/events`
//! subscribers. Front ends subscribe explicitly through
//! `GET /spike/refresh/stream`.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::watch;

/// Longest a change waits before it is announced. Changes that arrive inside
/// the window share one announcement.
const CHANGE_NOTIFY_INTERVAL: Duration = Duration::from_millis(200);

/// Newest announced revision of each list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshRevisions {
    pub connections: u64,
    pub http_capture: u64,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum RefreshList {
    Connections,
    HttpCapture,
}

/// Holds the announced revisions; receivers wake when either list moves.
#[derive(Debug)]
pub(crate) struct RefreshChannel {
    sender: watch::Sender<RefreshRevisions>,
}

impl RefreshChannel {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            sender: watch::channel(RefreshRevisions::default()).0,
        })
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<RefreshRevisions> {
        self.sender.subscribe()
    }

    pub(crate) fn notifier(self: &Arc<Self>, list: RefreshList) -> Arc<ChangeNotifier> {
        self.notifier_with_interval(list, CHANGE_NOTIFY_INTERVAL)
    }

    pub(crate) fn notifier_with_interval(
        self: &Arc<Self>,
        list: RefreshList,
        interval: Duration,
    ) -> Arc<ChangeNotifier> {
        Arc::new(ChangeNotifier {
            list,
            channel: Arc::clone(self),
            interval,
            latest: AtomicU64::new(0),
            scheduled: AtomicBool::new(false),
        })
    }

    fn announce(&self, list: RefreshList, revision: u64) {
        self.sender.send_if_modified(|revisions| {
            let slot = match list {
                RefreshList::Connections => &mut revisions.connections,
                RefreshList::HttpCapture => &mut revisions.http_capture,
            };
            if revision > *slot {
                *slot = revision;
                true
            } else {
                false
            }
        });
    }
}

/// Coalesces revision bumps of one list into announcements on a
/// [`RefreshChannel`].
///
/// `note` is cheap enough to call under a state lock: two atomic operations
/// and, at most once per interval, a task spawn. The announcement carries the
/// newest revision seen when it fires, and a change after that re-arms the
/// notifier, so the last change is always announced. Without a Tokio runtime
/// nothing is announced.
#[derive(Debug)]
pub(crate) struct ChangeNotifier {
    list: RefreshList,
    channel: Arc<RefreshChannel>,
    interval: Duration,
    latest: AtomicU64,
    scheduled: AtomicBool,
}

impl ChangeNotifier {
    pub(crate) fn note(self: &Arc<Self>, revision: u64) {
        self.latest.fetch_max(revision, Ordering::SeqCst);
        if self.scheduled.swap(true, Ordering::SeqCst) {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            self.scheduled.store(false, Ordering::SeqCst);
            return;
        };
        let notifier = Arc::clone(self);
        runtime.spawn(async move {
            tokio::time::sleep(notifier.interval).await;
            notifier.scheduled.store(false, Ordering::SeqCst);
            let revision = notifier.latest.load(Ordering::SeqCst);
            notifier.channel.announce(notifier.list, revision);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_burst_is_announced_once_with_the_newest_revision() {
        let channel = RefreshChannel::new();
        let mut receiver = channel.subscribe();
        let notifier = channel.notifier(RefreshList::Connections);
        for revision in 1..=50 {
            notifier.note(revision);
        }
        assert!(!receiver.has_changed().unwrap());
        tokio::time::sleep(CHANGE_NOTIFY_INTERVAL + Duration::from_millis(10)).await;
        assert!(receiver.has_changed().unwrap());
        let revisions = *receiver.borrow_and_update();
        assert_eq!(revisions.connections, 50);
        assert_eq!(revisions.http_capture, 0);
        tokio::time::sleep(CHANGE_NOTIFY_INTERVAL * 5).await;
        assert!(!receiver.has_changed().unwrap(), "one announcement only");
    }

    #[tokio::test(start_paused = true)]
    async fn a_change_after_a_quiet_period_is_announced_again() {
        let channel = RefreshChannel::new();
        let mut receiver = channel.subscribe();
        let notifier = channel.notifier(RefreshList::HttpCapture);
        notifier.note(1);
        tokio::time::sleep(CHANGE_NOTIFY_INTERVAL * 2).await;
        assert_eq!(receiver.borrow_and_update().http_capture, 1);
        tokio::time::sleep(Duration::from_secs(5)).await;
        notifier.note(2);
        tokio::time::sleep(CHANGE_NOTIFY_INTERVAL * 2).await;
        assert!(receiver.has_changed().unwrap());
        assert_eq!(receiver.borrow_and_update().http_capture, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_change_during_the_window_is_not_lost() {
        let channel = RefreshChannel::new();
        let receiver = channel.subscribe();
        let notifier = channel.notifier(RefreshList::Connections);
        notifier.note(1);
        tokio::time::sleep(CHANGE_NOTIFY_INTERVAL / 2).await;
        notifier.note(2);
        tokio::time::sleep(CHANGE_NOTIFY_INTERVAL).await;
        assert_eq!(receiver.borrow().connections, 2);
    }

    #[test]
    fn without_a_runtime_nothing_is_announced() {
        let channel = RefreshChannel::new();
        let receiver = channel.subscribe();
        let notifier = channel.notifier(RefreshList::Connections);
        notifier.note(1);
        notifier.note(2);
        assert!(!receiver.has_changed().unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn announcements_are_monotonic_and_suppress_redundant_wakeups() {
        let channel = RefreshChannel::new();
        let mut receiver = channel.subscribe();
        let notifier = channel.notifier(RefreshList::Connections);

        channel.announce(RefreshList::Connections, 5);
        assert!(receiver.has_changed().unwrap());
        assert_eq!(receiver.borrow_and_update().connections, 5);

        channel.announce(RefreshList::Connections, 5);
        assert!(!receiver.has_changed().unwrap());
        channel.announce(RefreshList::Connections, 3);
        assert!(!receiver.has_changed().unwrap());
        assert_eq!(receiver.borrow().connections, 5);

        notifier.note(5);
        tokio::time::sleep(CHANGE_NOTIFY_INTERVAL * 2).await;
        assert!(!receiver.has_changed().unwrap());

        notifier.note(6);
        tokio::time::sleep(CHANGE_NOTIFY_INTERVAL * 2).await;
        assert!(receiver.has_changed().unwrap());
        assert_eq!(receiver.borrow_and_update().connections, 6);
    }
}
