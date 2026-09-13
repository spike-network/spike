//! IOKit system power notifications are independent of route and display changes.

use super::{ControlPlane, TRANSPORT_WAKE_EPOCH};
use crate::runtime::group::PolicyEngine;
use anyhow::{Context, Result, bail};
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::{oneshot, watch};

const CAN_SLEEP: u32 = 0xe000_0270;
const WILL_SLEEP: u32 = 0xe000_0280;
const WILL_POWER_ON: u32 = 0xe000_0320;
const HAS_POWERED_ON: u32 = 0xe000_0300;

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
    root: u32,
    plane: Arc<ControlPlane>,
    sleep: Option<SleepRecord>,
    wake: watch::Sender<Option<WakeRecord>>,
}

impl Callback {
    fn notify(&mut self, message: u32) {
        let wake = sleep_transition(&mut self.sleep, message, || {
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
    message: u32,
    capture: impl FnOnce() -> T,
) -> Option<T> {
    match message {
        WILL_SLEEP if sleep.is_none() => {
            *sleep = Some(capture());
            None
        }
        WILL_POWER_ON | HAS_POWERED_ON => sleep.take(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_wake_is_once_per_sleep_cycle_without_a_path_change() {
        let mut sleep = None;
        assert_eq!(sleep_transition(&mut sleep, HAS_POWERED_ON, || 1), None);
        assert_eq!(sleep_transition(&mut sleep, CAN_SLEEP, || 1), None);
        assert!(sleep.is_none());
        assert_eq!(sleep_transition(&mut sleep, WILL_SLEEP, || 10), None);
        assert_eq!(
            sleep_transition(&mut sleep, WILL_SLEEP, || panic!("duplicate capture")),
            None
        );
        assert_eq!(sleep_transition(&mut sleep, WILL_POWER_ON, || 99), Some(10));
        assert_eq!(sleep_transition(&mut sleep, HAS_POWERED_ON, || 99), None);
        assert_eq!(sleep_transition(&mut sleep, WILL_SLEEP, || 20), None);
        assert_eq!(
            sleep_transition(&mut sleep, HAS_POWERED_ON, || 99),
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

unsafe extern "C" fn callback(
    context: *mut c_void,
    _service: u32,
    message: u32,
    argument: *mut c_void,
) {
    // IOKit invokes this on our run loop only; context outlives registration.
    let context = unsafe { &mut *context.cast::<Callback>() };
    context.notify(message);
    if matches!(message, CAN_SLEEP | WILL_SLEEP) {
        // Never veto or delay system sleep, including idle sleep queries.
        unsafe { IOAllowPowerChange(context.root, argument as isize) };
    }
}

struct Monitor {
    stop: Arc<AtomicBool>,
    handles: Arc<Mutex<Option<(usize, usize)>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        {
            let handles = self
                .handles
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if let Some((run_loop, source)) = *handles {
                // The source retains a pending signal even before Run starts.
                // The mutex prevents the thread releasing either handle here.
                unsafe {
                    CFRunLoopSourceSignal(source as *mut c_void);
                    CFRunLoopWakeUp(run_loop as *mut c_void);
                }
            }
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub(super) async fn run(plane: Arc<ControlPlane>) -> Result<()> {
    let (wake_tx, mut wake_rx) = watch::channel(None);
    let (ready_tx, ready_rx) = oneshot::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let handles = Arc::new(Mutex::new(None));
    let thread_handles = Arc::clone(&handles);
    let context = Callback {
        root: 0,
        plane: Arc::clone(&plane),
        sleep: None,
        wake: wake_tx,
    };
    let thread = std::thread::Builder::new()
        .name("spike-power".into())
        .spawn(move || run_loop(context, thread_stop, thread_handles, ready_tx))
        .context("start macOS power notification thread")?;
    let _monitor = Monitor {
        stop,
        handles,
        thread: Some(thread),
    };
    ready_rx
        .await
        .context("power notification thread exited during registration")??;
    tracing::info!("macOS system sleep/wake listener started");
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
    bail!("macOS power notification channel closed")
}

fn run_loop(
    mut context: Callback,
    stop: Arc<AtomicBool>,
    handles: Arc<Mutex<Option<(usize, usize)>>>,
    ready: oneshot::Sender<Result<()>>,
) {
    let mut port = std::ptr::null_mut();
    let mut notifier = 0;
    // All FFI resources and callbacks remain on this thread. Cleanup reverses
    // Apple's registration sequence after the async monitor is dropped.
    unsafe {
        context.root = IORegisterForSystemPower(
            (&raw mut context).cast(),
            &mut port,
            callback,
            &mut notifier,
        );
        if context.root == 0 {
            let _ = ready.send(Err(anyhow::anyhow!("IORegisterForSystemPower failed")));
            return;
        }
        let source = IONotificationPortGetRunLoopSource(port);
        let mut stop_context: SourceContext = std::mem::zeroed();
        stop_context.perform = Some(stop_run_loop);
        let stop_source = CFRunLoopSourceCreate(std::ptr::null(), 0, &mut stop_context);
        if source.is_null() || stop_source.is_null() {
            let _ = ready.send(Err(anyhow::anyhow!(
                "power notification run loop source unavailable"
            )));
        } else {
            let run_loop = CFRunLoopGetCurrent();
            CFRunLoopAddSource(run_loop, source, kCFRunLoopDefaultMode);
            CFRunLoopAddSource(run_loop, stop_source, kCFRunLoopDefaultMode);
            *handles.lock().unwrap_or_else(|error| error.into_inner()) =
                Some((run_loop as usize, stop_source as usize));
            let _ = ready.send(Ok(()));
            if !stop.load(Ordering::Acquire) {
                CFRunLoopRun();
            }
            handles
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .take();
            CFRunLoopRemoveSource(run_loop, stop_source, kCFRunLoopDefaultMode);
            CFRunLoopRemoveSource(run_loop, source, kCFRunLoopDefaultMode);
        }
        if !stop_source.is_null() {
            CFRelease(stop_source);
        }
        IODeregisterForSystemPower(&mut notifier);
        IOServiceClose(context.root);
        IONotificationPortDestroy(port);
    }
}

unsafe extern "C" fn stop_run_loop(_context: *mut c_void) {
    unsafe {
        CFRunLoopStop(CFRunLoopGetCurrent());
    }
}

#[repr(C)]
struct SourceContext {
    version: isize,
    info: *mut c_void,
    retain: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
    release: Option<unsafe extern "C" fn(*const c_void)>,
    copy_description: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
    equal: Option<unsafe extern "C" fn(*const c_void, *const c_void) -> u8>,
    hash: Option<unsafe extern "C" fn(*const c_void) -> usize>,
    schedule: Option<unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_void)>,
    cancel: Option<unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_void)>,
    perform: Option<unsafe extern "C" fn(*mut c_void)>,
}

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IORegisterForSystemPower(
        context: *mut c_void,
        port: *mut *mut c_void,
        callback: unsafe extern "C" fn(*mut c_void, u32, u32, *mut c_void),
        notifier: *mut u32,
    ) -> u32;
    fn IOAllowPowerChange(root: u32, notification: isize) -> i32;
    fn IODeregisterForSystemPower(notifier: *mut u32) -> i32;
    fn IOServiceClose(root: u32) -> i32;
    fn IONotificationPortGetRunLoopSource(port: *mut c_void) -> *mut c_void;
    fn IONotificationPortDestroy(port: *mut c_void);
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFRunLoopDefaultMode: *const c_void;
    fn CFRunLoopGetCurrent() -> *mut c_void;
    fn CFRunLoopAddSource(run_loop: *mut c_void, source: *mut c_void, mode: *const c_void);
    fn CFRunLoopRemoveSource(run_loop: *mut c_void, source: *mut c_void, mode: *const c_void);
    fn CFRunLoopRun();
    fn CFRunLoopStop(run_loop: *mut c_void);
    fn CFRunLoopWakeUp(run_loop: *mut c_void);
    fn CFRunLoopSourceCreate(
        allocator: *const c_void,
        order: isize,
        context: *mut SourceContext,
    ) -> *mut c_void;
    fn CFRunLoopSourceSignal(source: *mut c_void);
    fn CFRelease(value: *const c_void);
}
