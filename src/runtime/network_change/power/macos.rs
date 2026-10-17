//! IOKit system power notifications on a dedicated run loop thread.

use super::{Callback, PowerEvent};
use anyhow::{Context, Result};
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;

const CAN_SLEEP: u32 = 0xe000_0270;
const WILL_SLEEP: u32 = 0xe000_0280;
const WILL_POWER_ON: u32 = 0xe000_0320;
const HAS_POWERED_ON: u32 = 0xe000_0300;

struct Registration {
    root: u32,
    power: Callback,
}

fn event(message: u32) -> Option<PowerEvent> {
    match message {
        WILL_SLEEP => Some(PowerEvent::WillSleep),
        WILL_POWER_ON | HAS_POWERED_ON => Some(PowerEvent::Woke),
        _ => None,
    }
}

#[cfg(test)]
#[test]
fn sleep_queries_do_not_start_a_sleep_cycle() {
    assert_eq!(event(CAN_SLEEP), None);
    assert_eq!(event(WILL_SLEEP), Some(PowerEvent::WillSleep));
    assert_eq!(event(WILL_POWER_ON), Some(PowerEvent::Woke));
    assert_eq!(event(HAS_POWERED_ON), Some(PowerEvent::Woke));
}

unsafe extern "C" fn callback(
    context: *mut c_void,
    _service: u32,
    message: u32,
    argument: *mut c_void,
) {
    // IOKit invokes this on our run loop only; context outlives registration.
    let context = unsafe { &mut *context.cast::<Registration>() };
    if let Some(event) = event(message) {
        context.power.notify(event);
    }
    if matches!(message, CAN_SLEEP | WILL_SLEEP) {
        // Never veto or delay system sleep, including idle sleep queries.
        unsafe { IOAllowPowerChange(context.root, argument as isize) };
    }
}

pub(super) struct Monitor {
    stop: Arc<AtomicBool>,
    handles: Arc<Mutex<Option<(usize, usize)>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Monitor {
    pub(super) async fn start(power: Callback) -> Result<Self> {
        let (ready_tx, ready_rx) = oneshot::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let handles = Arc::new(Mutex::new(None));
        let thread_handles = Arc::clone(&handles);
        let context = Registration { root: 0, power };
        let thread = std::thread::Builder::new()
            .name("spike-power".into())
            .spawn(move || run_loop(context, thread_stop, thread_handles, ready_tx))
            .context("start macOS power notification thread")?;
        let monitor = Self {
            stop,
            handles,
            thread: Some(thread),
        };
        ready_rx
            .await
            .context("power notification thread exited during registration")??;
        Ok(monitor)
    }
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

fn run_loop(
    mut context: Registration,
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
