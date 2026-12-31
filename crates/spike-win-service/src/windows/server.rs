//! The control pipe. Every caller except a version query must be the Spike
//! application installed next to the service; at most one TUN session runs,
//! owned by the connection that prepared it, and it is torn down when that
//! connection closes for any reason.

use super::bridge::BridgedAdapter;
use super::{Security, last_error, log, net, owned, registry, wide};
use crate::plan::{ADAPTER_NAME, TunPlan};
use crate::protocol::{
    ErrorKind, PIPE_NAME, PROTOCOL_VERSION, Request, Response, ServiceError, read_message,
    write_message,
};
use crate::session::{Journal, Physical, Platform, Route, Session, restore};
use anyhow::{Context, Result, bail};
use std::fs::File;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;
use windows_sys::Win32::Foundation::{ERROR_PIPE_CONNECTED, GetLastError, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_ID_INFO,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdInfo, GetFileInformationByHandleEx,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_DUP_HANDLE, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};

/// The only executable allowed to drive the service, in the service's
/// own directory.
pub const APP_EXECUTABLE: &str = "Spike.exe";
/// SYSTEM and administrators own the pipe; interactive users may connect.
const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";
const PIPE_BUFFER: u32 = 64 * 1024;
const MAX_CONNECTIONS: usize = 16;

pub(super) struct WindowsPlatform;

impl Platform for WindowsPlatform {
    type Adapter = BridgedAdapter;

    fn physical(&mut self, plan: &TunPlan) -> Result<Physical> {
        net::physical(plan)
    }
    fn open_adapter(&mut self, plan: &TunPlan) -> Result<Self::Adapter> {
        let adapter = BridgedAdapter::create()?;
        net::configure_adapter(adapter.luid(), plan)?;
        Ok(adapter)
    }
    fn adapter_luid(&self, adapter: &Self::Adapter) -> u64 {
        adapter.luid()
    }
    fn bridge(&mut self, adapter: &mut Self::Adapter, client: u64) -> Result<u64> {
        adapter.connect(client as usize as HANDLE)
    }
    fn bridge_alive(&self, adapter: &Self::Adapter) -> bool {
        adapter.alive()
    }
    fn adapter_configured(&mut self, adapter: &Self::Adapter, plan: &TunPlan) -> Result<bool> {
        net::adapter_configured(adapter.luid(), plan)
    }
    fn routes(&mut self) -> Result<Vec<Route>> {
        net::routes()
    }
    fn add_route(&mut self, route: &Route) -> Result<()> {
        net::add_route(route)
    }
    fn delete_route(&mut self, route: &Route) -> Result<()> {
        net::delete_route(route)
    }
    fn set_resolver_policy(&mut self) -> Result<bool> {
        registry::set_resolver_policy()
    }
    fn resolver_policy_present(&mut self) -> Result<bool> {
        registry::resolver_policy_present()
    }
    fn clear_resolver_policy(&mut self) -> Result<()> {
        registry::clear_resolver_policy()
    }
    fn load_journal(&mut self) -> Result<Option<Journal>> {
        registry::load_journal()
    }
    fn store_journal(&mut self, journal: &Journal) -> Result<()> {
        registry::store_journal(journal)
    }
    fn clear_journal(&mut self) -> Result<()> {
        registry::clear_journal()
    }
    fn ipv4_forwarding(&mut self, luid: u64) -> Result<Option<bool>> {
        net::ipv4_forwarding(luid)
    }
    fn set_ipv4_forwarding(&mut self, luid: u64, enabled: bool) -> Result<()> {
        net::set_ipv4_forwarding(luid, enabled)
    }
}

#[derive(Default)]
struct State {
    owner: Option<(u64, Session<WindowsPlatform>)>,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    stopping: AtomicBool,
    connections: AtomicUsize,
    next_id: AtomicU64,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn stop_accepting(&self) {
        self.stopping.store(true, Ordering::Release);
        // Unblock the pending synchronous accept.
        let _ = File::options().read(true).write(true).open(PIPE_NAME);
    }
}

pub(super) struct Server {
    shared: Arc<Shared>,
    accept: Option<JoinHandle<()>>,
}

impl Server {
    /// Restores anything a previous run left behind, then listens.
    pub(super) fn start() -> Result<Self> {
        if let Err(error) = restore(&mut WindowsPlatform) {
            // Sessions are refused until a later restore succeeds.
            log::error(format_args!(
                "previous TUN session is not restored: {error:#}"
            ));
        }
        let first = instance(true).context("another process owns the control pipe")?;
        let shared = Arc::new(Shared::default());
        let accept = {
            let shared = shared.clone();
            std::thread::Builder::new()
                .name("control-accept".into())
                .spawn(move || shared.accept(first))?
        };
        Ok(Self {
            shared,
            accept: Some(accept),
        })
    }

    /// Stops listening and restores the network.
    pub(super) fn shutdown(mut self) -> Result<()> {
        self.shared.stop_accepting();
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
        let owner = self.shared.lock().owner.take();
        match owner {
            Some((_, mut session)) => session.stop(&mut WindowsPlatform),
            None => restore(&mut WindowsPlatform),
        }
    }
}

fn instance(first: bool) -> Result<OwnedHandle> {
    let name = wide(PIPE_NAME);
    let security = Security::new(PIPE_SDDL)?;
    let attributes = security.attributes();
    let flags = if first {
        FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        0
    };
    // SAFETY: the name is terminated and the attributes borrow `security`,
    // which outlives the call.
    owned(
        unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | flags,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUFFER,
                PIPE_BUFFER,
                0,
                &attributes,
            )
        },
        "create the control pipe",
    )
}

impl Shared {
    fn accept(self: Arc<Self>, mut listening: OwnedHandle) {
        loop {
            // SAFETY: a synchronous pipe instance; blocks until a client opens it.
            let connected = unsafe { ConnectNamedPipe(listening.as_raw_handle(), std::ptr::null_mut()) } != 0
                // SAFETY: read right after the failed call.
                || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
            if self.stopping.load(Ordering::Acquire) {
                return;
            }
            let next = loop {
                match instance(false) {
                    Ok(next) => break next,
                    Err(error) => {
                        log::error(format_args!("{error:#}"));
                        std::thread::sleep(Duration::from_secs(1));
                        if self.stopping.load(Ordering::Acquire) {
                            return;
                        }
                    }
                }
            };
            let connection = std::mem::replace(&mut listening, next);
            if !connected || self.connections.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
                if connected {
                    self.connections.fetch_sub(1, Ordering::AcqRel);
                }
                continue;
            }
            let worker = self.clone();
            let spawned = std::thread::Builder::new()
                .name("control".into())
                .spawn(move || {
                    worker.serve(connection);
                    worker.connections.fetch_sub(1, Ordering::AcqRel);
                });
            if spawned.is_err() {
                self.connections.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }

    fn serve(&self, pipe: OwnedHandle) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let caller = authorize(&pipe);
        let mut stream = File::from(pipe);
        loop {
            let response = match read_message::<Request>(&mut stream) {
                Ok(Some(request)) => handle(request, id, &caller, self),
                Ok(None) => break,
                Err(error) => {
                    let response = Response::from(ServiceError::new(
                        ErrorKind::InvalidRequest,
                        format!("{error:#}"),
                    ));
                    let _ = write_message(&mut stream, &response);
                    break;
                }
            };
            if write_message(&mut stream, &response).is_err() {
                break;
            }
        }
        let mut state = self.lock();
        if state.owner.as_ref().is_some_and(|(owner, _)| *owner == id) {
            // The adapter closes with the session even when restore fails; the
            // journal stays and the next Prepare, Stop or service start retries.
            let (_, mut session) = state.owner.take().expect("owned session");
            match session.stop(&mut WindowsPlatform) {
                Ok(()) => log::info("TUN session ended because the application disconnected"),
                Err(error) => log::error(format_args!(
                    "TUN restore after disconnect failed: {error:#}"
                )),
            }
        }
    }
}

fn handle(
    request: Request,
    id: u64,
    caller: &Result<OwnedHandle, ServiceError>,
    shared: &Shared,
) -> Response {
    if request == Request::Version {
        return Response::Version {
            version: env!("CARGO_PKG_VERSION").into(),
            protocol: PROTOCOL_VERSION,
        };
    }
    let process = match caller {
        Ok(process) => process,
        Err(error) => {
            log::warning(format_args!("refused a control request: {}", error.message));
            return ServiceError::new(error.kind, error.message.clone()).into();
        }
    };
    let mut state = shared.lock();
    let owned = match &state.owner {
        Some((owner, _)) if *owner != id => {
            return ServiceError::new(
                ErrorKind::Busy,
                "another Spike instance owns the TUN session",
            )
            .into();
        }
        Some(_) => true,
        None => false,
    };
    let action = match &request {
        Request::Version => unreachable!("answered above"),
        Request::Prepare { .. } => "prepare",
        Request::Activate => "activate",
        Request::Validate => "validate",
        Request::Stop => "stop",
        Request::SetGateway { .. } => "set gateway",
    };
    let result = match request {
        Request::Version => unreachable!("answered above"),
        Request::Prepare { plan } => {
            if owned {
                return ServiceError::new(
                    ErrorKind::AlreadyActive,
                    "the TUN session is already prepared",
                )
                .into();
            }
            let client = process.as_raw_handle() as usize as u64;
            Session::prepare(&mut WindowsPlatform, *plan, client).map(|(session, pipe)| {
                state.owner = Some((id, session));
                Response::Prepared {
                    interface: ADAPTER_NAME.into(),
                    pipe,
                }
            })
        }
        // A failed stop keeps the session owned, so the caller can retry and
        // its disconnect still cleans up; without a session, Stop retries a
        // leftover restore.
        Request::Stop => match state.owner.as_mut() {
            Some((_, session)) => session.stop(&mut WindowsPlatform).map(|()| {
                state.owner = None;
                Response::Stopped
            }),
            None => restore(&mut WindowsPlatform)
                .map_err(|error| {
                    ServiceError::new(ErrorKind::RecoveryFailed, format!("{error:#}")).into()
                })
                .map(|()| Response::Stopped),
        },
        Request::SetGateway { enabled } => {
            let Some((_, session)) = state.owner.as_mut() else {
                return ServiceError::new(ErrorKind::NotPrepared, "no TUN session is prepared")
                    .into();
            };
            session
                .set_gateway(&mut WindowsPlatform, enabled)
                .map(|enabled| Response::Gateway { enabled })
        }
        Request::Activate | Request::Validate => {
            let Some((_, session)) = state.owner.as_mut() else {
                return ServiceError::new(ErrorKind::NotPrepared, "no TUN session is prepared")
                    .into();
            };
            if request == Request::Activate {
                session
                    .activate(&mut WindowsPlatform)
                    .map(|dns| Response::Activated { dns })
            } else {
                session
                    .validate(&mut WindowsPlatform)
                    .map(|()| Response::Valid)
            }
        }
    };
    match &result {
        Ok(Response::Prepared { interface, .. }) => {
            log::info(format_args!("TUN session prepared on {interface}"));
        }
        Ok(Response::Activated { dns }) => {
            log::info(format_args!("TUN session active; name resolution {dns:?}"));
        }
        Ok(Response::Stopped) if owned => log::info("TUN session stopped"),
        Ok(Response::Gateway { enabled }) => {
            log::info(format_args!("TUN gateway forwarding enabled={enabled}"))
        }
        Ok(_) => {}
        Err(error) => log::warning(format_args!("TUN {action} failed: {error:#}")),
    }
    result.unwrap_or_else(|error| ServiceError::from(error).into())
}

/// The caller's process, opened once so the handle duplicated into it later
/// cannot reach a different process that reused the ID.
fn authorize(pipe: &OwnedHandle) -> Result<OwnedHandle, ServiceError> {
    let unauthorized =
        |error: anyhow::Error| ServiceError::new(ErrorKind::Unauthorized, format!("{error:#}"));
    let mut pid = 0;
    // SAFETY: `pipe` is a connected server instance.
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return Err(unauthorized(last_error("identify the caller")));
    }
    // SAFETY: the result is checked by `owned`.
    let process = owned(
        unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_DUP_HANDLE,
                0,
                pid,
            )
        },
        "open the caller",
    )
    .map_err(unauthorized)?;
    let check = || -> Result<()> {
        let image = image_path(&process)?;
        let expected = std::env::current_exe()?.with_file_name(APP_EXECUTABLE);
        let expected_id = file_id(&expected).with_context(|| {
            format!(
                "Spike is not installed beside this service at {}",
                expected.display()
            )
        })?;
        if file_id(&image)? != expected_id {
            bail!("the caller is not the Spike application installed with this service");
        }
        Ok(())
    };
    check().map_err(unauthorized)?;
    Ok(process)
}

fn image_path(process: &OwnedHandle) -> Result<PathBuf> {
    let mut buffer = vec![0u16; 32 * 1024];
    let mut length = buffer.len() as u32;
    // SAFETY: `length` is the buffer's capacity in UTF-16 units.
    if unsafe {
        QueryFullProcessImageNameW(
            process.as_raw_handle(),
            PROCESS_NAME_WIN32,
            buffer.as_mut_ptr(),
            &mut length,
        )
    } == 0
    {
        bail!(last_error("read the caller's executable"));
    }
    buffer.truncate(length as usize);
    Ok(PathBuf::from(String::from_utf16(&buffer)?))
}

/// Volume and file ID: equal only for the same file, whatever the path
/// spelling, links or 8.3 names.
fn file_id(path: &Path) -> Result<(u64, [u8; 16])> {
    let name = wide(&path.to_string_lossy());
    // SAFETY: the name is terminated; no access is requested, only identity.
    let file = owned(
        unsafe {
            CreateFileW(
                name.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        },
        "open executable",
    )?;
    // SAFETY: the buffer is a FILE_ID_INFO of the size passed.
    unsafe {
        let mut info: FILE_ID_INFO = std::mem::zeroed();
        if GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&raw mut info).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        ) == 0
        {
            bail!(last_error("read executable identity"));
        }
        Ok((info.VolumeSerialNumber, info.FileId.Identifier))
    }
}

/// Foreground mode for development.
pub(super) fn run_until_enter() -> Result<()> {
    let server = Server::start()?;
    eprintln!("spike-service: listening on {PIPE_NAME}; press Enter to stop");
    let _ = std::io::stdin().read_line(&mut String::new());
    server.shutdown()
}
