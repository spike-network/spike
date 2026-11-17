use std::{pin::Pin, time::Duration};
use tokio::time::{Instant, Sleep};

pub(super) fn smart_backup_interval(observed_ms: Option<f64>, timeout: Duration) -> Duration {
    let interval = observed_ms
        .filter(|value| value.is_finite() && (1.0..10_000.0).contains(value))
        .map_or(Duration::from_millis(500), |value| {
            Duration::from_secs_f64(value * 1.5 / 1_000.0)
        });
    // A caller can impose a shorter deadline than the default ten seconds.
    interval.min(timeout / 2)
}

pub(super) struct SmartBackupTimer {
    timer: Pin<Box<Sleep>>,
    interval: Duration,
    multiplier: u32,
}

impl SmartBackupTimer {
    pub(super) fn new(interval: Duration) -> Self {
        Self {
            timer: Box::pin(tokio::time::sleep(interval)),
            interval,
            multiplier: 1,
        }
    }

    pub(super) async fn tick(&mut self) {
        self.timer.as_mut().await;
        self.multiplier = self.multiplier.saturating_mul(2).min(32);
        self.timer
            .as_mut()
            .reset(Instant::now() + self.interval * self.multiplier);
    }
}
