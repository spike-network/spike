//! Power manager suspend/resume callbacks; no window or message loop needed.

use super::{Callback, PowerEvent};
use anyhow::{Context, Result};
use std::ffi::c_void;
use std::sync::{Arc, Mutex, PoisonError};
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Power::{
    DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, HPOWERNOTIFY, PowerRegisterSuspendResumeNotification,
    PowerUnregisterSuspendResumeNotification,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND,
};

type Shared = Mutex<Option<Callback>>;

pub(super) struct Monitor {
    handle: HPOWERNOTIFY,
    context: Arc<Shared>,
}

impl Monitor {
    pub(super) async fn start(power: Callback) -> Result<Self> {
        let context = Arc::new(Mutex::new(Some(power)));
        let raw = Arc::into_raw(Arc::clone(&context));
        let mut parameters = DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
            Callback: Some(callback),
            Context: raw.cast_mut().cast(),
        };
        let mut handle = std::ptr::null_mut();
        // SAFETY: the parameters are read during the call, and `raw` is a
        // strong reference owned by the registration from here on.
        let status = unsafe {
            PowerRegisterSuspendResumeNotification(
                DEVICE_NOTIFY_CALLBACK,
                (&raw mut parameters).cast(),
                &mut handle,
            )
        };
        if status != ERROR_SUCCESS {
            // SAFETY: nothing was registered, so no callback can see `raw`.
            drop(unsafe { Arc::from_raw(raw) });
            return Err(std::io::Error::from_raw_os_error(status as i32))
                .context("register Windows suspend/resume notifications");
        }
        Ok(Self {
            handle: handle as HPOWERNOTIFY,
            context,
        })
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful registration.
        unsafe { PowerUnregisterSuspendResumeNotification(self.handle) };
        // Unregistering is not documented to wait for a callback already
        // running, so the registration's reference is never released. Only
        // this empty cell outlives the runtime; the state holding the control
        // plane is dropped here.
        self.context
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }
}

unsafe extern "system" fn callback(
    context: *const c_void,
    kind: u32,
    _setting: *const c_void,
) -> u32 {
    // SAFETY: `context` is the registration's strong reference, never released.
    let context = unsafe { &*context.cast::<Shared>() };
    if let Some(event) = event(kind)
        && let Some(power) = context
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
    {
        power.notify(event);
    }
    ERROR_SUCCESS
}

/// Automatic resume always arrives, and user-present resume may follow; the
/// sleep record makes the second one a no-op.
fn event(kind: u32) -> Option<PowerEvent> {
    match kind {
        PBT_APMSUSPEND => Some(PowerEvent::WillSleep),
        PBT_APMRESUMEAUTOMATIC | PBT_APMRESUMESUSPEND => Some(PowerEvent::Woke),
        _ => None,
    }
}

#[cfg(test)]
#[test]
fn power_broadcasts_map_to_one_sleep_cycle() {
    assert_eq!(event(PBT_APMSUSPEND), Some(PowerEvent::WillSleep));
    assert_eq!(event(PBT_APMRESUMEAUTOMATIC), Some(PowerEvent::Woke));
    assert_eq!(event(PBT_APMRESUMESUSPEND), Some(PowerEvent::Woke));
    assert_eq!(event(0x000A), None);
}
