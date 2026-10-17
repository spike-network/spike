//! Service Control Manager integration, installation and removal.

use super::server::Server;
use super::{event, last_error, log, registry, wide};
use crate::protocol::SERVICE_NAME;
use anyhow::{Context, Result, bail};
use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST,
    ERROR_SERVICE_EXISTS, ERROR_SERVICE_NOT_ACTIVE, ERROR_SERVICE_SPECIFIC_ERROR, GetLastError,
    NO_ERROR,
};
use windows_sys::Win32::Storage::FileSystem::DELETE;
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
    RegisterServiceCtrlHandlerExW, SC_ACTION, SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ACCEPT_SHUTDOWN,
    SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN,
    SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOP_PENDING,
    SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW, StartServiceW,
};
use windows_sys::Win32::System::Threading::{INFINITE, SetEvent, WaitForSingleObject};
use windows_sys::core::PWSTR;

const DISPLAY_NAME: &str = "Spike TUN Service";
const DESCRIPTION: &str =
    "Creates the Spike network adapter and its routes while Spike Enhanced Mode is on.";
const STOP_TIMEOUT: Duration = Duration::from_secs(30);

static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);
static CHECKPOINT: AtomicU32 = AtomicU32::new(0);
static STOP: OnceLock<OwnedHandle> = OnceLock::new();

pub fn dispatch() -> Result<()> {
    let mut name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: the table is terminated and `name` outlives the dispatcher,
    // which returns only after the service stops.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        bail!(last_error(
            "connect to the service control manager; use `spike-service debug` in a console"
        ));
    }
    Ok(())
}

unsafe extern "system" fn service_main(_: u32, _: *mut PWSTR) {
    let name = wide(SERVICE_NAME);
    // SAFETY: `name` is terminated; the handler needs no context.
    let handle =
        unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control), std::ptr::null()) };
    if handle.is_null() {
        return;
    }
    STATUS_HANDLE.store(handle as usize, Ordering::Release);
    let Ok(stop) = event() else {
        report(SERVICE_STOPPED, 1, 0);
        return;
    };
    let stop = STOP.get_or_init(|| stop);
    report(SERVICE_START_PENDING, 0, 10_000);
    let server = match Server::start() {
        Ok(server) => server,
        Err(error) => {
            log::error(format_args!("service did not start: {error:#}"));
            report(SERVICE_STOPPED, 1, 0);
            return;
        }
    };
    report(SERVICE_RUNNING, 0, 0);
    log::info(format_args!(
        "service {} started",
        env!("CARGO_PKG_VERSION")
    ));
    // SAFETY: `stop` is a live event.
    unsafe { WaitForSingleObject(stop.as_raw_handle(), INFINITE) };
    report(SERVICE_STOP_PENDING, 0, STOP_TIMEOUT.as_millis() as u32);
    let failed = match server.shutdown() {
        Ok(()) => false,
        Err(error) => {
            log::error(format_args!(
                "network restore at service stop failed: {error:#}"
            ));
            true
        }
    };
    log::info("service stopped");
    report(SERVICE_STOPPED, u32::from(failed), 0);
}

unsafe extern "system" fn control(control: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(stop) = STOP.get() {
                // SAFETY: `stop` is a live event.
                unsafe { SetEvent(stop.as_raw_handle()) };
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

fn report(state: SERVICE_STATUS_CURRENT_STATE, error: u32, wait_hint: u32) {
    let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: if error == 0 {
            NO_ERROR
        } else {
            ERROR_SERVICE_SPECIFIC_ERROR
        },
        dwServiceSpecificExitCode: error,
        dwCheckPoint: if pending {
            CHECKPOINT.fetch_add(1, Ordering::Relaxed) + 1
        } else {
            0
        },
        dwWaitHint: wait_hint,
    };
    let handle = STATUS_HANDLE.load(Ordering::Acquire);
    // SAFETY: the handle came from RegisterServiceCtrlHandlerExW.
    unsafe { SetServiceStatus(handle as _, &status) };
}

struct Sc(SC_HANDLE);

impl Drop for Sc {
    fn drop(&mut self) {
        // SAFETY: the handle is closed once.
        unsafe { CloseServiceHandle(self.0) };
    }
}

impl Sc {
    fn manager(access: u32) -> Result<Self> {
        // SAFETY: the local machine's active database.
        let handle = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) };
        if handle.is_null() {
            bail!(last_error("open the service control manager"));
        }
        Ok(Self(handle))
    }

    /// The service, or `None` when it is not installed.
    fn service(&self, access: u32) -> Result<Option<Self>> {
        let name = wide(SERVICE_NAME);
        // SAFETY: `name` is terminated.
        let handle = unsafe { OpenServiceW(self.0, name.as_ptr(), access) };
        if handle.is_null() {
            // SAFETY: read right after the failed call.
            if unsafe { GetLastError() } == ERROR_SERVICE_DOES_NOT_EXIST {
                return Ok(None);
            }
            bail!(last_error("open the Spike service"));
        }
        Ok(Some(Self(handle)))
    }

    fn status(&self) -> Result<SERVICE_STATUS_PROCESS> {
        // SAFETY: the buffer is a SERVICE_STATUS_PROCESS of the size passed.
        unsafe {
            let mut status: SERVICE_STATUS_PROCESS = std::mem::zeroed();
            let mut needed = 0;
            if QueryServiceStatusEx(
                self.0,
                SC_STATUS_PROCESS_INFO,
                (&raw mut status).cast(),
                size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            ) == 0
            {
                bail!(last_error("query the Spike service"));
            }
            Ok(status)
        }
    }
}

/// The service's state and, while it runs, its process ID; `None` when it
/// is not installed.
pub(super) fn query() -> Result<Option<(SERVICE_STATUS_CURRENT_STATE, u32)>> {
    let manager = Sc::manager(SC_MANAGER_CONNECT)?;
    let Some(service) = manager.service(SERVICE_QUERY_STATUS)? else {
        return Ok(None);
    };
    let status = service.status()?;
    Ok(Some((status.dwCurrentState, status.dwProcessId)))
}

/// Installs, or repoints an existing installation at, this executable and
/// starts it. Upgrades stop the service, replace the files, then install.
pub fn install() -> Result<()> {
    let executable = std::env::current_exe()?;
    super::layout::check(
        executable
            .parent()
            .context("the service executable has no directory")?,
    )?;
    registry::register_event_source(SERVICE_NAME, log::MESSAGE_FILE)?;
    let manager = Sc::manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    let path = wide(&format!("\"{}\"", executable.display()));
    let name = wide(SERVICE_NAME);
    let display = wide(DISPLAY_NAME);
    // SAFETY: every string is terminated; LocalSystem, no dependencies.
    let created = unsafe {
        CreateServiceW(
            manager.0,
            name.as_ptr(),
            display.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            path.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    let service = if created.is_null() {
        // SAFETY: read right after the failed call.
        if unsafe { GetLastError() } != ERROR_SERVICE_EXISTS {
            bail!(last_error("install the Spike service"));
        }
        let Some(service) = manager.service(SERVICE_ALL_ACCESS)? else {
            bail!("the Spike service disappeared during installation");
        };
        // SAFETY: as for CreateServiceW; null leaves a setting unchanged.
        let ok = unsafe {
            ChangeServiceConfigW(
                service.0,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                path.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                display.as_ptr(),
            )
        };
        if ok == 0 {
            bail!(last_error("update the Spike service"));
        }
        service
    } else {
        Sc(created)
    };
    let mut description = wide(DESCRIPTION);
    let mut actions = [1_000, 5_000, 30_000].map(|delay| SC_ACTION {
        Type: SC_ACTION_RESTART,
        Delay: delay,
    });
    let failure = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 24 * 60 * 60,
        lpRebootMsg: std::ptr::null_mut(),
        lpCommand: std::ptr::null_mut(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    // SAFETY: each structure and the buffers it points to outlive the call.
    unsafe {
        let info = SERVICE_DESCRIPTIONW {
            lpDescription: description.as_mut_ptr(),
        };
        if ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_DESCRIPTION,
            (&raw const info).cast(),
        ) == 0
            || ChangeServiceConfig2W(
                service.0,
                SERVICE_CONFIG_FAILURE_ACTIONS,
                (&raw const failure).cast(),
            ) == 0
        {
            bail!(last_error("configure the Spike service"));
        }
        if StartServiceW(service.0, 0, std::ptr::null()) == 0
            && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING
        {
            bail!(last_error("start the Spike service"));
        }
    }
    Ok(())
}

/// Stops the service and waits until it has restored the network.
pub fn stop() -> Result<()> {
    let manager = Sc::manager(SC_MANAGER_CONNECT)?;
    let Some(service) = manager.service(SERVICE_STOP | SERVICE_QUERY_STATUS)? else {
        return Ok(());
    };
    stop_service(&service)
}

fn stop_service(service: &Sc) -> Result<()> {
    // SAFETY: the status buffer is a SERVICE_STATUS.
    unsafe {
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        if ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) == 0
            && GetLastError() != ERROR_SERVICE_NOT_ACTIVE
        {
            bail!(last_error("stop the Spike service"));
        }
    }
    let deadline = Instant::now() + STOP_TIMEOUT;
    while service.status()?.dwCurrentState != SERVICE_STOPPED {
        if Instant::now() >= deadline {
            bail!("the Spike service did not stop in time");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

pub fn uninstall() -> Result<()> {
    let manager = Sc::manager(SC_MANAGER_CONNECT)?;
    let Some(service) = manager.service(SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE)? else {
        return registry::unregister_event_source(SERVICE_NAME);
    };
    stop_service(&service)?;
    // SAFETY: the handle was opened with delete access.
    if unsafe { DeleteService(service.0) } == 0 {
        bail!(last_error("remove the Spike service"));
    }
    registry::unregister_event_source(SERVICE_NAME)
}
