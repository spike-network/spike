//! System sleep/wake notifications are independent of route and display changes.

use super::{ControlPlane, TRANSPORT_WAKE_EPOCH};
use crate::runtime::group::PolicyEngine;
use anyhow::{Result, bail};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use tokio::sync::watch;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as platform;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as platform;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PowerEvent {
    WillSleep,
    Woke,
}

#[derive(Clone)]
struct SleepRecord {
    cutoff: u64,
    epoch: u64,
    engine: Weak<PolicyEngine>,
}

#[derive(Clone)]
struct WakeRecord {
    sleep: SleepRecord,
    retired_epoch: u64,
    engine: Weak<PolicyEngine>,
}

struct Callback {
    plane: Arc<ControlPlane>,
    sleep: Option<SleepRecord>,
    wake: watch::Sender<Option<WakeRecord>>,
}

impl Callback {
    fn notify(&mut self, event: PowerEvent) {
        let wake = sleep_transition(&mut self.sleep, event, || {
            SleepRecord {
                cutoff: self.plane.conn_log.sleep_connection_cutoff(),
                // Retire before acknowledging sleep so an early reconnect
                // cannot reuse a pre-sleep transport before the wake callback.
                epoch: TRANSPORT_WAKE_EPOCH.fetch_add(1, Ordering::AcqRel),
                engine: Arc::downgrade(&self.plane.current().engine),
            }
        });
        if let Some(sleep) = wake {
            let retired_epoch = TRANSPORT_WAKE_EPOCH.fetch_add(1, Ordering::AcqRel);
            self.wake.send_replace(Some(WakeRecord {
                sleep,
                retired_epoch,
                engine: Arc::downgrade(&self.plane.current().engine),
            }));
        }
    }
}

fn sleep_transition<T>(
    sleep: &mut Option<T>,
    event: PowerEvent,
    capture: impl FnOnce() -> T,
) -> Option<T> {
    match event {
        PowerEvent::WillSleep => {
            if sleep.is_none() {
                *sleep = Some(capture());
            }
            None
        }
        PowerEvent::Woke => sleep.take(),
    }
}

pub(super) async fn run(plane: Arc<ControlPlane>) -> Result<()> {
    let (wake_tx, mut wake_rx) = watch::channel(None);
    let _monitor = platform::Monitor::start(Callback {
        plane: Arc::clone(&plane),
        sleep: None,
        wake: wake_tx,
    })
    .await?;
    tracing::info!("system sleep/wake listener started");
    while wake_rx.changed().await.is_ok() {
        let Some(wake) = wake_rx.borrow_and_update().clone() else {
            continue;
        };
        crate::runtime::network::invalidate();
        let cancelled = plane
            .conn_log
            .cancel_before_system_wake(wake.sleep.cutoff)
            .await;
        // Clear only retired epochs. Concurrent dials and even late old-dial
        // insertions cannot enter the new epoch's reusable scope.
        for engine in [&wake.sleep.engine, &wake.engine] {
            if let Some(engine) = engine.upgrade() {
                engine.clear_retired_wake_transports(wake.sleep.epoch);
                engine.clear_retired_wake_transports(wake.retired_epoch);
            }
        }
        tracing::info!(
            cancelled_connections = cancelled,
            "system wake retired pre-sleep connections"
        );
        plane
            .handle_system_wake(
                cancelled,
                wake.sleep.cutoff,
                wake.retired_epoch.wrapping_add(1),
            )
            .await;
    }
    bail!("power notification channel closed")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_wake_is_once_per_sleep_cycle_without_a_path_change() {
        let mut sleep = None;
        assert_eq!(sleep_transition(&mut sleep, PowerEvent::Woke, || 1), None);
        assert!(sleep.is_none());
        assert_eq!(
            sleep_transition(&mut sleep, PowerEvent::WillSleep, || 10),
            None
        );
        assert_eq!(
            sleep_transition(&mut sleep, PowerEvent::WillSleep, || panic!(
                "duplicate capture"
            )),
            None
        );
        assert_eq!(
            sleep_transition(&mut sleep, PowerEvent::Woke, || 99),
            Some(10)
        );
        assert_eq!(sleep_transition(&mut sleep, PowerEvent::Woke, || 99), None);
        assert_eq!(
            sleep_transition(&mut sleep, PowerEvent::WillSleep, || 20),
            None
        );
        assert_eq!(
            sleep_transition(&mut sleep, PowerEvent::Woke, || 99),
            Some(20)
        );
    }

    #[tokio::test]
    async fn system_wake_notifications_coalesce_to_latest_cutoff() {
        let (tx, mut rx) = watch::channel(None);
        tx.send_replace(Some(10));
        tx.send_replace(Some(20));
        rx.changed().await.unwrap();
        assert_eq!(*rx.borrow_and_update(), Some(20));
        assert!(!rx.has_changed().unwrap());
    }
}
