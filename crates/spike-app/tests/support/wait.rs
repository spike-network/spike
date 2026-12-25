//! Clock-free waiting for test children: progress comes from the observed
//! state or the child's own exit, and a limit only bounds a state that never
//! arrives.

#[cfg(unix)]
use std::process::{Child, ExitStatus};
use std::time::Duration;

/// Runs `probe` until it yields a value. Progress never waits on the clock:
/// each round only yields the thread, and a watchdog turns a state that never
/// settles within `limit` into a failure.
pub fn settle<T>(what: &str, limit: Duration, mut probe: impl FnMut() -> Option<T>) -> T {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::RecvTimeoutError;

    let expired = AtomicBool::new(false);
    let (settled, watched) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|scope| {
        let expired = &expired;
        scope.spawn(move || {
            if let Err(RecvTimeoutError::Timeout) = watched.recv_timeout(limit) {
                expired.store(true, Ordering::Relaxed);
            }
        });
        loop {
            if let Some(value) = probe() {
                drop(settled);
                return value;
            }
            assert!(!expired.load(Ordering::Relaxed), "{what} did not settle");
            std::thread::yield_now();
        }
    })
}

/// Calls `notify` once process `pid` exits, from a thread blocked in
/// `waitid(WNOWAIT)`. The exit is observed without reaping, so the pid stays
/// reserved until its owner calls `wait`.
#[cfg(unix)]
pub fn on_exit(pid: u32, notify: impl FnOnce() + Send + 'static) {
    std::thread::spawn(move || {
        loop {
            // SAFETY: an all-zero `siginfo_t` is a valid out-parameter.
            let mut info = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
            // SAFETY: `waitid` only writes `info`; WNOWAIT leaves the child unreaped.
            let observed = unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOWAIT,
                )
            };
            if observed == 0
                || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
            {
                break;
            }
        }
        notify();
    });
}

/// Waits up to `limit` for `child` to exit and reaps it; `None` leaves the
/// child running for the caller to kill.
#[cfg(unix)]
pub fn wait_exit(child: &mut Child, limit: Duration) -> Option<ExitStatus> {
    if let Some(status) = child.try_wait().unwrap() {
        return Some(status);
    }
    let (exited, watched) = std::sync::mpsc::channel();
    on_exit(child.id(), move || {
        let _ = exited.send(());
    });
    watched.recv_timeout(limit).ok()?;
    Some(child.wait().unwrap())
}
