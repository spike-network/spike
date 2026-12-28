//! Network-change versions for private editor operations.

use anyhow::{Result, ensure};
use std::sync::{Arc, Mutex, Weak};

/// Whether the runtime hears of every default-network change here, so an
/// editor operation can be bound to the network it started on. Android hears
/// of them from the app, which forwards its connectivity callbacks.
pub const EDITOR_NETWORK_SUPPORTED: bool = cfg!(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
));

#[derive(Default)]
struct State {
    generation: u64,
    active: usize,
    failed: bool,
}

/// Opaque, process-local binding. It does not retain the source runtime.
#[derive(Clone)]
pub struct EditorNetworkRevision {
    source: Weak<Mutex<State>>,
    generation: u64,
    wake_epoch: u64,
}

#[derive(Default)]
pub struct EditorNetworkTracker {
    state: Arc<Mutex<State>>,
}

impl EditorNetworkTracker {
    test_support_fn! {
        pub(crate) fn capture(&self) -> Result<EditorNetworkRevision> {
            self.capture_with_wake(crate::runtime::network::transport_wake_epoch())
        }
    }

    fn capture_with_wake(&self, wake_epoch: u64) -> Result<EditorNetworkRevision> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        ensure!(!state.failed, "Editor network revision is unavailable");
        ensure!(
            state.active == 0,
            "Network change is in progress; retry the test"
        );
        Ok(EditorNetworkRevision {
            source: Arc::downgrade(&self.state),
            generation: state.generation,
            wake_epoch,
        })
    }

    test_support_fn! {
        pub(crate) fn verify(&self, expected: &EditorNetworkRevision) -> Result<()> {
            self.verify_with_wake(expected, crate::runtime::network::transport_wake_epoch())
        }
    }

    fn verify_with_wake(&self, expected: &EditorNetworkRevision, wake_epoch: u64) -> Result<()> {
        ensure!(
            Weak::ptr_eq(&expected.source, &Arc::downgrade(&self.state)),
            "Editor network revision belongs to another runtime"
        );
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        ensure!(!state.failed, "Editor network revision is unavailable");
        ensure!(
            state.active == 0,
            "Network change is in progress; retry the test"
        );
        ensure!(
            state.generation == expected.generation && wake_epoch == expected.wake_epoch,
            "Network changed; retry the test"
        );
        Ok(())
    }

    test_support_fn! {
        pub(crate) fn begin_change(&self) -> ChangeGuard<'_> {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            match state.generation.checked_add(1) {
                Some(next) => state.generation = next,
                None => state.failed = true,
            }
            let registered = match state.active.checked_add(1) {
                Some(next) => {
                    state.active = next;
                    true
                }
                None => {
                    state.failed = true;
                    false
                }
            };
            ChangeGuard {
                tracker: self,
                registered,
            }
        }
    }
}

pub struct ChangeGuard<'a> {
    tracker: &'a EditorNetworkTracker,
    registered: bool,
}

impl Drop for ChangeGuard<'_> {
    fn drop(&mut self) {
        if self.registered {
            let mut state = self
                .tracker
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            match state.active.checked_sub(1) {
                Some(next) => state.active = next,
                None => state.failed = true,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_changes_reject_capture_and_old_bindings() {
        let tracker = EditorNetworkTracker::default();
        let old = tracker.capture_with_wake(0).unwrap();
        let first = tracker.begin_change();
        let second = tracker.begin_change();
        assert!(tracker.capture_with_wake(0).is_err());
        assert!(tracker.verify_with_wake(&old, 0).is_err());
        drop(first);
        assert!(tracker.capture_with_wake(0).is_err());
        drop(second);
        assert!(tracker.verify_with_wake(&old, 0).is_err());
        let current = tracker.capture_with_wake(0).unwrap();
        tracker.verify_with_wake(&current, 0).unwrap();
    }

    #[test]
    fn wake_invalidates_before_a_network_notification_starts() {
        let tracker = EditorNetworkTracker::default();
        let old = tracker.capture_with_wake(7).unwrap();
        assert!(tracker.verify_with_wake(&old, 8).is_err());
        let current = tracker.capture_with_wake(8).unwrap();
        tracker.verify_with_wake(&current, 8).unwrap();
    }

    #[test]
    fn bindings_cannot_cross_runtime_instances_or_retain_them() {
        let source = EditorNetworkTracker::default();
        let token = source.capture_with_wake(0).unwrap();
        assert!(
            EditorNetworkTracker::default()
                .verify_with_wake(&token, 0)
                .is_err()
        );
        drop(source);
        assert!(token.source.upgrade().is_none());
    }

    #[test]
    fn generation_exhaustion_fails_without_reusing_old_bindings() {
        let tracker = EditorNetworkTracker::default();
        tracker.state.lock().unwrap().generation = u64::MAX;
        let old = tracker.capture_with_wake(0).unwrap();
        drop(tracker.begin_change());
        assert!(tracker.capture_with_wake(0).is_err());
        assert!(tracker.verify_with_wake(&old, 0).is_err());
    }

    #[tokio::test]
    async fn cancelled_change_releases_admission_but_invalidates_prior_bindings() {
        let tracker = Arc::new(EditorNetworkTracker::default());
        let old = tracker.capture_with_wake(0).unwrap();
        let (started, receiving) = tokio::sync::oneshot::channel();
        let owned = Arc::clone(&tracker);
        let task = tokio::spawn(async move {
            let _change = owned.begin_change();
            started.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        receiving.await.unwrap();
        assert!(tracker.capture_with_wake(0).is_err());
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(tracker.verify_with_wake(&old, 0).is_err());
        let current = tracker.capture_with_wake(0).unwrap();
        tracker.verify_with_wake(&current, 0).unwrap();
    }
}
