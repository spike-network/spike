//! Runtime lifecycle and critical component readiness tracking.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

const PHASE_STARTING: u8 = 0;
const PHASE_SERVING: u8 = 1;
const PHASE_SHUTTING_DOWN: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuntimePhase {
    Starting,
    Serving,
    ShuttingDown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ComponentCounts {
    pub expected: usize,
    pub active: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RuntimeReadinessSnapshot {
    pub phase: RuntimePhase,
    pub listeners: ComponentCounts,
    pub capture: ComponentCounts,
}

#[derive(Debug)]
struct ComponentCounter {
    expected: AtomicUsize,
    active: AtomicUsize,
}

impl ComponentCounter {
    fn new(expected: usize) -> Self {
        Self {
            expected: AtomicUsize::new(expected),
            active: AtomicUsize::new(0),
        }
    }

    fn set_expected(&self, expected: usize) {
        self.expected.store(expected, Ordering::Release);
    }

    fn snapshot(&self) -> ComponentCounts {
        ComponentCounts {
            expected: self.expected.load(Ordering::Acquire),
            active: self.active.load(Ordering::Acquire),
        }
    }
}

/// Shared state read by `/ready` and updated by long-lived runtime tasks.
#[derive(Debug)]
pub(crate) struct RuntimeReadiness {
    phase: AtomicU8,
    listeners: Arc<ComponentCounter>,
    capture: Arc<ComponentCounter>,
}

impl RuntimeReadiness {
    pub(crate) fn new(expected_listeners: usize, expected_capture: usize) -> Arc<Self> {
        Arc::new(Self {
            phase: AtomicU8::new(PHASE_STARTING),
            listeners: Arc::new(ComponentCounter::new(expected_listeners)),
            capture: Arc::new(ComponentCounter::new(expected_capture)),
        })
    }

    pub(crate) fn listener_guard(&self) -> RuntimeComponentGuard {
        RuntimeComponentGuard::activate(Arc::clone(&self.listeners))
    }

    pub(crate) fn set_expected_listeners(&self, expected: usize) {
        self.listeners.set_expected(expected);
    }

    pub(crate) fn capture_guard(&self) -> RuntimeComponentGuard {
        RuntimeComponentGuard::activate(Arc::clone(&self.capture))
    }

    pub(crate) fn set_expected_capture(&self, expected: usize) {
        self.capture.set_expected(expected);
    }

    pub(crate) fn mark_serving(&self) {
        self.phase.store(PHASE_SERVING, Ordering::Release);
    }

    pub(crate) fn begin_shutdown(&self) {
        self.phase.store(PHASE_SHUTTING_DOWN, Ordering::Release);
    }

    pub(crate) fn snapshot(&self) -> RuntimeReadinessSnapshot {
        let phase = match self.phase.load(Ordering::Acquire) {
            PHASE_SERVING => RuntimePhase::Serving,
            PHASE_SHUTTING_DOWN => RuntimePhase::ShuttingDown,
            _ => RuntimePhase::Starting,
        };
        RuntimeReadinessSnapshot {
            phase,
            listeners: self.listeners.snapshot(),
            capture: self.capture.snapshot(),
        }
    }
}

/// Keeps one critical task active for exactly as long as the guard is alive.
#[derive(Debug)]
pub(crate) struct RuntimeComponentGuard {
    counter: Arc<ComponentCounter>,
}

impl RuntimeComponentGuard {
    fn activate(counter: Arc<ComponentCounter>) -> Self {
        counter.active.fetch_add(1, Ordering::AcqRel);
        Self { counter }
    }
}

impl Drop for RuntimeComponentGuard {
    fn drop(&mut self) {
        self.counter.active.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_start_serving_component_loss_and_shutdown() {
        let readiness = RuntimeReadiness::new(1, 1);
        assert_eq!(readiness.snapshot().phase, RuntimePhase::Starting);
        assert_eq!(readiness.snapshot().listeners.active, 0);

        let listener = readiness.listener_guard();
        let capture = readiness.capture_guard();
        readiness.mark_serving();
        assert_eq!(
            readiness.snapshot(),
            RuntimeReadinessSnapshot {
                phase: RuntimePhase::Serving,
                listeners: ComponentCounts {
                    expected: 1,
                    active: 1,
                },
                capture: ComponentCounts {
                    expected: 1,
                    active: 1,
                },
            }
        );

        drop(listener);
        assert_eq!(readiness.snapshot().listeners.active, 0);
        assert_eq!(readiness.snapshot().capture.active, 1);

        readiness.begin_shutdown();
        assert_eq!(readiness.snapshot().phase, RuntimePhase::ShuttingDown);
        drop(capture);
        assert_eq!(readiness.snapshot().capture.active, 0);
    }

    #[test]
    fn tracks_capture_attached_after_startup_and_detached_without_stopping_listeners() {
        let readiness = RuntimeReadiness::new(1, 0);
        let _listener = readiness.listener_guard();
        readiness.mark_serving();
        assert_eq!(
            readiness.snapshot().capture,
            ComponentCounts {
                expected: 0,
                active: 0
            }
        );

        readiness.set_expected_capture(2);
        let tcp = readiness.capture_guard();
        let udp = readiness.capture_guard();
        assert_eq!(
            readiness.snapshot().capture,
            ComponentCounts {
                expected: 2,
                active: 2
            }
        );

        readiness.set_expected_capture(0);
        drop(tcp);
        drop(udp);
        let snapshot = readiness.snapshot();
        assert_eq!(snapshot.phase, RuntimePhase::Serving);
        assert_eq!(
            snapshot.listeners,
            ComponentCounts {
                expected: 1,
                active: 1
            }
        );
        assert_eq!(
            snapshot.capture,
            ComponentCounts {
                expected: 0,
                active: 0
            }
        );
    }
}
