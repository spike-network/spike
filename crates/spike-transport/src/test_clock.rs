//! Paused-clock hold for tests that drive real sockets or child processes.

use std::time::Duration;

/// Wall time after which a [`PausedClockHold`] lapses, so a stuck test reaches
/// its virtual timeout instead of hanging.
const PAUSED_CLOCK_HOLD_LIMIT: Duration = Duration::from_secs(10);

/// Keeps a paused test clock from auto-advancing while real sockets carry
/// traffic, so only `tokio::time::advance` moves it until the guard drops.
#[must_use = "the clock is held only while the guard lives"]
pub struct PausedClockHold {
    _release: std::sync::mpsc::Sender<()>,
}

pub fn hold_paused_clock() -> PausedClockHold {
    let (release, held) = std::sync::mpsc::channel::<()>();
    // A running blocking task inhibits auto-advance.
    tokio::task::spawn_blocking(move || {
        let _ = held.recv_timeout(PAUSED_CLOCK_HOLD_LIMIT);
    });
    PausedClockHold { _release: release }
}
