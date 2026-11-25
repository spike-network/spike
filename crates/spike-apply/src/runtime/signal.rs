//! Termination signals received by the apply worker.
//!
//! The worker records `SIGINT`, `SIGTERM` and `SIGHUP` instead of dying, so
//! every transaction step can stop at its next checkpoint and finish through
//! the normal settlement path. The exit status is then `128 + signal`.

use std::io;
use std::sync::atomic::{AtomicI32, Ordering};

static SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn caught_signal(signal: libc::c_int) {
    let _ = SIGNAL.compare_exchange(0, signal, Ordering::Relaxed, Ordering::Relaxed);
}

/// Installs the recording handler for the worker process.
pub(crate) fn watch() -> io::Result<()> {
    // SAFETY: zero is a valid initial representation of sigaction; the
    // handler only stores to a lock-free atomic and never touches worker state.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = caught_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut action.sa_mask);
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            if libc::sigaction(signal, &action, std::ptr::null_mut()) == -1 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

/// The first recorded signal number, or 0.
pub(crate) fn received() -> i32 {
    SIGNAL.load(Ordering::Relaxed)
}

/// Whether the worker was asked to stop.
pub(crate) fn interrupted() -> bool {
    received() != 0
}
