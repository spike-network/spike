use std::{pin::Pin, time::Duration};
use tokio::time::{Instant, Sleep};

/// The base backup interval is 1.5 times the destination's recent successful
/// delay through the primary, or else the primary's own first-response delay
/// when it lies within 1 to 9,999 ms. Without either it is 500 ms.
pub(super) fn smart_backup_interval(
    site_delay_ms: Option<f64>,
    primary_delay_ms: Option<f64>,
) -> Duration {
    site_delay_ms
        // The upper bound only keeps the timer arithmetic finite.
        .filter(|value| value.is_finite() && *value > 0.0 && *value < 3_600_000.0)
        .or_else(|| {
            primary_delay_ms.filter(|value| value.is_finite() && (1.0..10_000.0).contains(value))
        })
        .map_or(Duration::from_millis(500), |value| {
            Duration::from_secs_f64(value * 1.5 / 1_000.0)
        })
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
