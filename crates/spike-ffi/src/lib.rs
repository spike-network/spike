//! Stable C ABI for hosting the runtime in a native application process.

// Request tasks are spawned, so their deep futures must be proven `Send`.
#![recursion_limit = "256"]

mod editor_publication;
pub mod embedded;
mod request;

#[cfg(feature = "panic-test-hook")]
pub use request::PanicProbeMode;
pub use request::{EditorAuthorizationRequest, EditorDraftProbeRequest, RuntimeRequest};

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use spike_core::runtime::panic_guard;
use spike_core::runtime::{
    ControlPlane, DirectoryOverrides, GatewayConfig, LinuxRouteConfig, LogFormat, RunOptions,
    RuntimeControl, RuntimeDirectories, RuntimeLimits, TunDeviceConfig,
    UnsafeListenerConfiguration, run_embedded,
};
use std::collections::BTreeMap;
use std::ffi::{CStr, CString, c_char, c_void};
#[cfg(unix)]
use std::os::fd::BorrowedFd;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::ptr;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::runtime::{Builder, Handle, Runtime};
use tokio::sync::{broadcast, watch};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmbeddedConfig {
    profile_path: PathBuf,
    listen: Option<String>,
    mixed_port: Option<u16>,
    #[serde(default)]
    disable_default_mixed_listener: bool,
    http_port: Option<u16>,
    socks_port: Option<u16>,
    wifi_http_port: Option<u16>,
    wifi_socks_port: Option<u16>,
    mtproto_port: Option<u16>,
    dashboard_api_port: Option<u16>,
    dashboard_api_token: Option<String>,
    packet_tunnel_socket: Option<PathBuf>,
    #[serde(default)]
    tun: bool,
    #[serde(default)]
    tun_auto_route: bool,
    #[serde(default)]
    helper_managed_tun: bool,
    helper_tun_plan: Option<spike_core::runtime::EmbeddedTunPlan>,
    cache_dir: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    runtime_dir: Option<PathBuf>,
    log_directory: Option<PathBuf>,
    #[serde(default)]
    bundled_geodata: spike_core::runtime::BundledGeodata,
    #[serde(default)]
    profile_watch: bool,
    #[serde(default)]
    disable_skip_proxy: bool,
}

fn loopback() -> String {
    "127.0.0.1".into()
}

impl EmbeddedConfig {
    fn take_helper_tun(
        &mut self,
        tun_descriptor: Option<spike_core::runtime::TunDescriptor>,
    ) -> Result<(
        Option<spike_core::runtime::TunDescriptor>,
        Option<spike_core::runtime::EmbeddedTunPlan>,
    )> {
        // An Android VPN service establishes the interface itself and hands
        // over its descriptor without a helper plan.
        #[cfg(target_os = "android")]
        if tun_descriptor.is_some() && !self.helper_managed_tun {
            if !self.tun || self.tun_auto_route || self.helper_tun_plan.is_some() {
                anyhow::bail!(
                    "a VPN service descriptor requires TUN capture without auto-route or a helper plan"
                );
            }
            return Ok((tun_descriptor, None));
        }
        if self.helper_managed_tun != tun_descriptor.is_some() {
            anyhow::bail!("helper-managed TUN requires exactly one supplied descriptor");
        }
        if tun_descriptor.is_some()
            && (!self.tun || self.tun_auto_route || self.packet_tunnel_socket.is_some())
        {
            anyhow::bail!("supplied TUN descriptor cannot be combined with other capture modes");
        }
        if self.helper_managed_tun != self.helper_tun_plan.is_some() {
            anyhow::bail!("helper-managed TUN requires a prepared plan");
        }
        Ok((tun_descriptor, self.helper_tun_plan.take()))
    }

    fn into_options(self) -> Result<RunOptions> {
        anyhow::ensure!(
            self.packet_tunnel_socket.is_none(),
            "packet_tunnel_socket has been removed; attach a connected packet descriptor instead"
        );
        let dashboard_api = match (self.dashboard_api_port, self.dashboard_api_token) {
            (Some(port), Some(token)) if !token.is_empty() => Some((port, token)),
            (None, None) => None,
            _ => {
                anyhow::bail!("dashboard API port and non-empty token must be configured together")
            }
        };
        let dashboard_enabled = dashboard_api.is_some();
        let directories = RuntimeDirectories::resolve(DirectoryOverrides {
            cache_dir: self.cache_dir,
            state_dir: self.state_dir,
            runtime_dir: self.runtime_dir,
        })?;
        if self.helper_managed_tun && !self.tun {
            anyhow::bail!("helper-managed TUN requires tun capture");
        }
        if self.tun_auto_route && self.helper_managed_tun {
            anyhow::bail!("helper-managed TUN owns route changes outside the unprivileged runtime");
        }
        if self.tun_auto_route && !self.tun {
            anyhow::bail!("traditional TUN routes require tun capture");
        }
        Ok(RunOptions {
            profile: self.profile_path,
            listen: self.listen,
            mixed_port: self.mixed_port,
            disable_default_mixed_listener: self.disable_default_mixed_listener,
            http_port: self.http_port,
            socks_port: self.socks_port,
            api_port: dashboard_api.as_ref().map(|(port, _)| *port),
            api_listen: dashboard_api.as_ref().map(|_| loopback()),
            api_token: dashboard_api.map(|(_, token)| token),
            disable_control_listener: !dashboard_enabled,
            disable_control_web_dashboard: true,
            disable_control_tls: true,
            wifi_access: None,
            wifi_http_port: self.wifi_http_port,
            wifi_socks_port: self.wifi_socks_port,
            mtproto_port: self.mtproto_port,
            api_socket: None,
            profile_watch: self.profile_watch,
            disable_skip_proxy: self.disable_skip_proxy,
            log_level: None,
            log_format: LogFormat::Text,
            log_directory: self.log_directory,
            directories,
            bundled_geodata: self.bundled_geodata,
            proxy_auth: None,
            tun: self.tun.then(TunDeviceConfig::default),
            packet_tunnel_socket: None,
            routes: (!self.helper_managed_tun && self.tun_auto_route)
                .then(LinuxRouteConfig::default),
            tproxy: None,
            gateway: GatewayConfig::default(),
            limits: RuntimeLimits::default(),
            selects: Vec::new(),
        })
    }
}

#[derive(Serialize)]
struct Response<T> {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    args: BTreeMap<String, String>,
}

impl<T> Response<T> {
    fn success(result: T) -> Self {
        Self {
            ok: true,
            result: Some(result),
            error: None,
            code: None,
            args: BTreeMap::new(),
        }
    }

    fn failure(error: &anyhow::Error) -> Self {
        let ErrorParts {
            message,
            code,
            args,
        } = error_parts(error);
        Self {
            ok: false,
            result: None,
            error: Some(message),
            code,
            args,
        }
    }
}

struct RuntimeState {
    event_receiver: Option<broadcast::Receiver<Arc<spike_core::runtime::RuntimeEvent>>>,
    refresh_receiver: Option<watch::Receiver<spike_core::runtime::RefreshRevisions>>,
    thread: Option<JoinHandle<()>>,
}

/// Opaque host object owned by the native application.
pub struct SpikeRuntime {
    control: RuntimeControl,
    executor: Handle,
    state: Mutex<RuntimeState>,
    /// Disconnects once the runtime thread exits, even by panicking.
    exited: Mutex<std::sync::mpsc::Receiver<()>>,
    /// Owned here rather than by the runtime thread, so host calls racing
    /// with shutdown get error envelopes instead of a dropped reactor. It is
    /// dropped only after the runtime thread has been joined.
    _engine: Runtime,
    /// Fails this runtime if the process panics anywhere.
    _panic_watch: panic_guard::PanicWatch,
}

impl Drop for SpikeRuntime {
    fn drop(&mut self) {
        self.control.force_shutdown();
        self.join();
    }
}

impl SpikeRuntime {
    fn start(config: EmbeddedConfig) -> Result<Self> {
        Self::start_with_tun(config, None)
    }

    fn start_with_tun(
        mut config: EmbeddedConfig,
        tun_descriptor: Option<spike_core::runtime::TunDescriptor>,
    ) -> Result<Self> {
        panic_guard::ensure_healthy()?;
        let (descriptor, plan) = config.take_helper_tun(tun_descriptor)?;
        let options = config.into_options()?;
        // Unit tests deliberately panic inside runtimes; only real hosts
        // install the process-wide hook.
        #[cfg(not(test))]
        panic_guard::install(
            options
                .log_directory
                .clone()
                .unwrap_or_else(|| options.directories.state_dir.clone()),
        );
        let runtime = Builder::new_multi_thread()
            .worker_threads(embedded_worker_threads())
            .thread_stack_size(EMBEDDED_THREAD_STACK)
            .enable_all()
            .thread_name("spike-runtime")
            .build()
            .context("create engine executor")?;
        let executor = runtime.handle().clone();
        let control = match (descriptor, plan) {
            (Some(descriptor), Some(plan)) => RuntimeControl::with_helper_tun(descriptor, plan),
            #[cfg(target_os = "android")]
            (Some(descriptor), None) => RuntimeControl::with_tun_descriptor(descriptor),
            (None, None) => RuntimeControl::new(),
            _ => anyhow::bail!("incomplete helper TUN startup resources"),
        };
        let runtime_control = control.clone();
        let panic_watch = panic_guard::watch(&control);
        let host_executor = executor.clone();
        let (exit, exited) = std::sync::mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("spike-runtime-host".into())
            .stack_size(EMBEDDED_THREAD_STACK)
            .spawn(move || {
                let _exit: std::sync::mpsc::Sender<()> = exit;
                let _ = host_executor.block_on(run_embedded(options, None, runtime_control));
            })
            .context("start engine thread")?;
        Ok(Self {
            control,
            executor,
            state: Mutex::new(RuntimeState {
                event_receiver: None,
                refresh_receiver: None,
                thread: Some(thread),
            }),
            exited: Mutex::new(exited),
            _engine: runtime,
            _panic_watch: panic_watch,
        })
    }

    fn request_shutdown(&self) {
        self.control.shutdown();
    }

    fn request_force_shutdown(&self) {
        self.control.force_shutdown();
    }

    fn shutdown_and_join(&self) {
        self.control.force_shutdown();
        self.join();
    }

    #[cfg(target_os = "macos")]
    fn attach_managed_tun(
        &self,
        descriptor: std::os::fd::OwnedFd,
        plan: spike_core::runtime::EmbeddedTunPlan,
        raw_ip: bool,
    ) -> Result<()> {
        self.executor.block_on(async {
            tokio::time::timeout(Duration::from_secs(60), async {
                if raw_ip {
                    self.control.attach_packet_tunnel(descriptor, plan).await
                } else {
                    self.control.attach_helper_tun(descriptor, plan).await
                }
            })
            .await
            .context("attaching managed TUN timed out")?
        })
    }

    #[cfg(windows)]
    pub(crate) fn attach_packet_pipe(
        &self,
        pipe: std::os::windows::io::OwnedHandle,
        plan: spike_core::runtime::EmbeddedTunPlan,
    ) -> Result<()> {
        self.executor.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(60),
                self.control.attach_packet_pipe(pipe, plan),
            )
            .await
            .context("attaching managed TUN timed out")?
        })
    }

    #[cfg(any(target_os = "macos", windows))]
    pub(crate) fn detach_managed_tun(&self) -> Result<()> {
        self.executor.block_on(self.control.detach_helper_tun())
    }

    fn wait_ready(&self, timeout: Option<Duration>) -> Result<Value> {
        panic_guard::ensure_healthy()?;
        let plane = match timeout {
            Some(timeout) => self
                .executor
                .block_on(async {
                    tokio::time::timeout(timeout, self.control.wait_until_ready()).await
                })
                .with_context(|| {
                    format!(
                        "engine did not become ready within {} ms",
                        timeout.as_millis()
                    )
                })??,
            None => self.executor.block_on(self.control.wait_until_ready())?,
        };
        let mut state = lock(&self.state);
        if state.event_receiver.is_none() {
            state.event_receiver = Some(plane.subscribe_events());
        }
        if state.refresh_receiver.is_none() {
            state.refresh_receiver = Some(plane.refresh_changes());
        }
        serde_json::to_value(plane.readiness()).context("serialize runtime readiness")
    }

    fn plane(&self) -> Result<Arc<ControlPlane>> {
        self.control.control_plane().context("engine is not ready")
    }

    /// Runs one request as its own task. A shutdown releases the caller with
    /// an error at once, rather than after the request's own timeouts; the
    /// task itself finishes or is dropped with the runtime.
    fn request(&self, request: RuntimeRequest) -> Result<Value> {
        panic_guard::ensure_healthy()?;
        let plane = self.plane()?;
        let mut task = self.executor.spawn(request::serve(plane, request));
        self.executor.block_on(async {
            tokio::select! {
                biased;
                result = &mut task => result.map_err(join_failure)?,
                () = self.control.shutdown_requested() => {
                    task.abort();
                    Err(stopping_error())
                }
            }
        })
    }

    /// Like `request`, but returns at once and hands the envelope to
    /// `completion` from a runtime thread. A shutdown completes it with an
    /// error at once; a request still queued when the runtime is destroyed
    /// completes with the same error as its task is dropped.
    fn request_async(&self, request: RuntimeRequest, completion: RequestCompletion) {
        let control = self.control.clone();
        let executor = self.executor.clone();
        self.executor.spawn(async move {
            let plane = match panic_guard::ensure_healthy()
                .and_then(|()| control.control_plane().context("engine is not ready"))
            {
                Ok(plane) => plane,
                Err(error) => return completion.finish(Err(error)),
            };
            let mut task = executor.spawn(request::serve(plane, request));
            let result = tokio::select! {
                biased;
                result = &mut task => result.map_err(join_failure).and_then(|result| result),
                () = control.shutdown_requested() => {
                    task.abort();
                    Err(stopping_error())
                }
            };
            completion.finish(result);
        });
    }

    fn next_event(&self, timeout: Duration) -> Result<Value> {
        let mut receiver = {
            let mut state = lock(&self.state);
            state
                .event_receiver
                .take()
                .context("wait for runtime readiness before reading events")?
        };
        let result = self.executor.block_on(async {
            match tokio::time::timeout(timeout, receiver.recv()).await {
                Ok(Ok(event)) => {
                    serde_json::to_value(event.control()).context("serialize runtime event")
                }
                Ok(Err(broadcast::error::RecvError::Lagged(skipped))) => {
                    Err(anyhow!("runtime event reader lagged by {skipped} events"))
                }
                Ok(Err(broadcast::error::RecvError::Closed)) => {
                    Err(anyhow!("runtime event stream closed"))
                }
                Err(_) => Ok(Value::Null),
            }
        });
        lock(&self.state).event_receiver = Some(receiver);
        result
    }

    /// Waits up to `timeout` for the next coalesced list-change announcement,
    /// the in-process counterpart of `GET /spike/refresh/stream`. Returns the
    /// announced revisions, or `null` on timeout. Announcements made while no
    /// call is waiting collapse into the newest one.
    fn next_refresh(&self, timeout: Duration) -> Result<Value> {
        let mut receiver = lock(&self.state)
            .refresh_receiver
            .take()
            .context("wait for runtime readiness before reading refresh announcements")?;
        let result = self.executor.block_on(async {
            match tokio::time::timeout(timeout, receiver.changed()).await {
                Ok(Ok(())) => serde_json::to_value(*receiver.borrow_and_update())
                    .context("serialize refresh announcement"),
                Ok(Err(_)) => Err(anyhow!("refresh announcements closed")),
                Err(_) => Ok(Value::Null),
            }
        });
        lock(&self.state).refresh_receiver = Some(receiver);
        result
    }

    /// Whether the runtime thread exited within `timeout`; joins it if so.
    fn wait_stopped(&self, timeout: Duration) -> bool {
        let stopped = matches!(
            lock(&self.exited).recv_timeout(timeout),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        );
        if stopped {
            self.join();
        }
        stopped
    }

    fn join(&self) {
        let thread = lock(&self.state).thread.take();
        if let Some(thread) = thread {
            let _ = thread.join();
        }
    }
}

/// Why an in-flight request was released by a shutdown. After a panic the
/// shutdown is the core failing itself, so the request reports that instead
/// of an ordinary stop.
fn stopping_error() -> anyhow::Error {
    if panic_guard::is_poisoned() {
        panic_guard::panicked_error()
    } else {
        anyhow!("engine is stopping")
    }
}

/// A request task that did not finish. A panic is the core failing, not the
/// request, so it gets the stable `core.panicked` code; the hook has already
/// recorded the report by the time the join error is observed.
fn join_failure(error: tokio::task::JoinError) -> anyhow::Error {
    if error.is_panic() {
        panic_guard::panicked_error()
    } else {
        anyhow::Error::new(error).context("runtime request task failed")
    }
}

/// The error for a panic caught at the C boundary. Without an installed hook
/// (offline entry points) it still marks the process poisoned.
fn caught_panic() -> anyhow::Error {
    panic_guard::note_caught_panic();
    panic_guard::panicked_error()
}

/// Runs a C entry point's body so a panic becomes the `core.panicked`
/// envelope instead of unwinding into the host.
fn guarded(body: impl FnOnce() -> Result<Value>) -> *mut c_char {
    let result = catch_unwind(AssertUnwindSafe(body)).unwrap_or_else(|_| Err(caught_panic()));
    response(result)
}

/// Like `guarded`, but refuses first once the process is poisoned.
fn guarded_healthy(body: impl FnOnce() -> Result<Value>) -> *mut c_char {
    guarded(|| {
        panic_guard::ensure_healthy()?;
        body()
    })
}

/// For entry points that return nothing: a panic is swallowed after the hook
/// has recorded it.
fn guarded_unit(body: impl FnOnce()) {
    if catch_unwind(AssertUnwindSafe(body)).is_err() {
        panic_guard::note_caught_panic();
    }
}

/// For constructors: panics surface as an error for `report`.
fn guarded_result<T>(body: impl FnOnce() -> Result<T>) -> Result<T> {
    catch_unwind(AssertUnwindSafe(body)).unwrap_or_else(|_| Err(caught_panic()))
}

/// Group probes that dial through an underlying group nest several dial futures
/// on one poll stack. Unoptimized builds keep large frames for each of them and
/// overflow the 2 MiB default; the reservation is committed only as it is used.
const EMBEDDED_THREAD_STACK: usize = 8 * 1024 * 1024;

fn embedded_worker_threads() -> usize {
    std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(2)
        .clamp(2, 4)
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

unsafe fn parse_c_string<'a>(value: *const c_char, name: &str) -> Result<&'a str> {
    if value.is_null() {
        return Err(anyhow!("{name} must not be null"));
    }
    // SAFETY: Callers promise a live, NUL-terminated string for the duration
    // of the call. The returned slice never escapes the call boundary.
    let value = unsafe { CStr::from_ptr(value) };
    value
        .to_str()
        .with_context(|| format!("{name} is not UTF-8"))
}

/// The app cannot act on listener addresses or command-line advice.
fn error_message(error: &anyhow::Error) -> String {
    if error
        .downcast_ref::<UnsafeListenerConfiguration>()
        .is_some()
    {
        UnsafeListenerConfiguration::SUMMARY.into()
    } else {
        format!("{error:#}")
    }
}

fn response(result: Result<Value>) -> *mut c_char {
    CString::new(envelope(result))
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
}

/// A failed request's message plus the optional machine-readable code and
/// arguments shared by the JSON envelope and the Rust embedding API.
pub(crate) struct ErrorParts {
    pub(crate) message: String,
    pub(crate) code: Option<String>,
    pub(crate) args: BTreeMap<String, String>,
}

/// The message is the full English chain; code and arguments come from the
/// innermost coded error (see `docs/reference/error-codes.md`).
fn error_parts(error: &anyhow::Error) -> ErrorParts {
    let detail = spike_core::runtime::user_error::error_detail(error);
    ErrorParts {
        message: error_message(error),
        code: detail.as_ref().map(|detail| detail.code.clone()),
        args: detail.map(|detail| detail.args).unwrap_or_default(),
    }
}

/// Serializes the `{ok, result, error, code?, args?}` envelope shared by the C
/// ABI and the Rust embedding API.
fn envelope(result: Result<Value>) -> String {
    let response = match result {
        Ok(result) => Response::success(result),
        Err(error) => Response::<Value>::failure(&error),
    };
    serde_json::to_string(&response).unwrap_or_else(|error| {
        format!(r#"{{"ok":false,"error":"response serialization failed: {error}"}}"#)
    })
}

fn set_error(error_out: *mut *mut c_char, error: anyhow::Error) {
    set_error_string(error_out, error_message(&error));
}

/// Writes the failure envelope `{ok:false, error, code?, args?}` instead of the
/// bare message, for the `_ex` constructors.
fn set_error_envelope(error_out: *mut *mut c_char, error: anyhow::Error) {
    set_error_string(error_out, envelope(Err(error)));
}

fn set_error_string(error_out: *mut *mut c_char, text: String) {
    if error_out.is_null() {
        return;
    }
    let message = CString::new(text)
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut());
    // SAFETY: A non-null error_out is caller-owned storage for one pointer.
    unsafe { *error_out = message };
}

#[unsafe(no_mangle)]
/// Offline profile editing codec. File commands read local sources; no files
/// are written, network requests made, or application runtime started.
/// # Safety
/// `request_json` points to a live NUL-terminated UTF-8 JSON string.
/// The returned envelope must be released with `spike_string_free`.
pub unsafe extern "C" fn spike_profile_editor_request(request_json: *const c_char) -> *mut c_char {
    guarded_healthy(|| {
        let source = unsafe { parse_c_string(request_json, "request_json") }?;
        spike_editor::offline::request(source)
    })
}

#[unsafe(no_mangle)]
/// Prepare a TUN plan without changing interfaces, DNS, or routes.
/// # Safety
/// `config_json` points to a live NUL-terminated UTF-8 configuration string.
pub unsafe extern "C" fn spike_tun_prepare(config_json: *const c_char) -> *mut c_char {
    guarded_healthy(|| prepare_tun(unsafe { parse_c_string(config_json, "config_json") }?))
}

fn prepare_tun(config_json: &str) -> Result<Value> {
    let config: EmbeddedConfig = serde_json::from_str(config_json)?;
    let options = config.into_options()?;
    let executor = Builder::new_current_thread().enable_all().build()?;
    let plan = executor.block_on(async {
        tokio::time::timeout(
            Duration::from_secs(15),
            spike_core::runtime::prepare_embedded_tun_plan(&options.profile, &options.directories),
        )
        .await
        .context("prepare managed TUN timed out")?
    })?;
    Ok(serde_json::to_value(plan)?)
}

#[cfg(unix)]
#[unsafe(no_mangle)]
/// # Safety
///
/// `config_json` must point to a live NUL-terminated string for this call.
/// When non-null, `error_out` must point to writable storage for one pointer.
/// `tun_descriptor` must be a valid, open descriptor that the caller keeps
/// alive until this call returns. It is BORROWED on both success and failure;
/// the runtime owns a CLOEXEC duplicate. The caller still closes the original.
pub unsafe extern "C" fn spike_runtime_create_with_tun(
    config_json: *const c_char,
    tun_descriptor: std::os::fd::RawFd,
    error_out: *mut *mut c_char,
) -> *mut SpikeRuntime {
    // SAFETY: Same contract as this function.
    unsafe { create_runtime_inner(config_json, Some(tun_descriptor), error_out, set_error) }
}

#[cfg(unix)]
#[unsafe(no_mangle)]
/// Same as `spike_runtime_create_with_tun`, but on failure `error_out`
/// receives the standard `{ok:false,error,code?,args?}` envelope JSON.
/// # Safety
/// Same contract as `spike_runtime_create_with_tun`.
pub unsafe extern "C" fn spike_runtime_create_with_tun_ex(
    config_json: *const c_char,
    tun_descriptor: std::os::fd::RawFd,
    error_out: *mut *mut c_char,
) -> *mut SpikeRuntime {
    // SAFETY: Same contract as this function.
    unsafe {
        create_runtime_inner(
            config_json,
            Some(tun_descriptor),
            error_out,
            set_error_envelope,
        )
    }
}

#[cfg(unix)]
#[unsafe(no_mangle)]
/// Attach a helper-owned TUN to an already running embedded runtime.
/// # Safety
/// `runtime` is a live runtime pointer, `plan_json` is a NUL-terminated UTF-8
/// string, and `tun_descriptor` remains open until this call returns. The
/// descriptor is borrowed; Core owns a CLOEXEC duplicate.
pub unsafe extern "C" fn spike_runtime_attach_helper_tun(
    runtime: *mut SpikeRuntime,
    plan_json: *const c_char,
    tun_descriptor: std::os::fd::RawFd,
) -> *mut c_char {
    unsafe { attach_managed_tun(runtime, plan_json, tun_descriptor, false) }
}

#[cfg(unix)]
#[unsafe(no_mangle)]
/// Attach a connected raw-IP packet socket to an embedded runtime.
/// # Safety
/// Same borrowed-pointer and descriptor contract as `spike_runtime_attach_helper_tun`.
pub unsafe extern "C" fn spike_runtime_attach_packet_tunnel(
    runtime: *mut SpikeRuntime,
    plan_json: *const c_char,
    packet_descriptor: std::os::fd::RawFd,
) -> *mut c_char {
    unsafe { attach_managed_tun(runtime, plan_json, packet_descriptor, true) }
}

#[cfg(unix)]
unsafe fn attach_managed_tun(
    runtime: *mut SpikeRuntime,
    plan_json: *const c_char,
    tun_descriptor: std::os::fd::RawFd,
    raw_ip: bool,
) -> *mut c_char {
    #[cfg(target_os = "macos")]
    {
        guarded_healthy(|| {
            let runtime = (unsafe { runtime.as_ref() }).context("runtime must not be null")?;
            anyhow::ensure!(tun_descriptor >= 0, "managed TUN descriptor is invalid");
            let json = unsafe { parse_c_string(plan_json, "plan_json") }?;
            let plan: spike_core::runtime::EmbeddedTunPlan =
                serde_json::from_str(json).context("parse managed TUN plan")?;
            let descriptor = unsafe { BorrowedFd::borrow_raw(tun_descriptor) }
                .try_clone_to_owned()
                .context("duplicate managed TUN descriptor")?;
            runtime.attach_managed_tun(descriptor, plan, raw_ip)?;
            Ok(serde_json::json!({ "attached": true }))
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (runtime, plan_json, tun_descriptor, raw_ip);
        response(Err(anyhow!("hot managed TUN is supported only on macOS")))
    }
}

#[unsafe(no_mangle)]
/// Detach a helper-owned TUN without stopping explicit proxy listeners.
/// # Safety
/// `runtime` is a live runtime pointer returned by `spike_runtime_create`.
pub unsafe extern "C" fn spike_runtime_detach_helper_tun(
    runtime: *mut SpikeRuntime,
) -> *mut c_char {
    #[cfg(target_os = "macos")]
    {
        guarded_healthy(|| {
            let runtime = (unsafe { runtime.as_ref() }).context("runtime must not be null")?;
            runtime.detach_managed_tun()?;
            Ok(serde_json::json!({ "attached": false }))
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = runtime;
        response(Err(anyhow!("hot managed TUN is supported only on macOS")))
    }
}

#[unsafe(no_mangle)]
/// # Safety
/// `config_json` is a valid NUL-terminated UTF-8 string. If non-null,
/// `error_out` points to writable storage for an owned error string.
pub unsafe extern "C" fn spike_runtime_create(
    config_json: *const c_char,
    error_out: *mut *mut c_char,
) -> *mut SpikeRuntime {
    // SAFETY: Same contract as this function.
    unsafe {
        create_runtime_inner(
            config_json,
            #[cfg(unix)]
            None,
            error_out,
            set_error,
        )
    }
}

#[unsafe(no_mangle)]
/// Same as `spike_runtime_create`, but on failure `error_out` receives the
/// standard `{ok:false,error,code?,args?}` envelope JSON instead of the bare
/// message.
/// # Safety
/// Same contract as `spike_runtime_create`.
pub unsafe extern "C" fn spike_runtime_create_ex(
    config_json: *const c_char,
    error_out: *mut *mut c_char,
) -> *mut SpikeRuntime {
    // SAFETY: Same contract as this function.
    unsafe {
        create_runtime_inner(
            config_json,
            #[cfg(unix)]
            None,
            error_out,
            set_error_envelope,
        )
    }
}

/// # Safety
/// `config_json` is a valid NUL-terminated UTF-8 string. If non-null,
/// `error_out` points to writable storage for one pointer. When `tun_descriptor`
/// is `Some`, it must be a valid open descriptor kept alive for this call.
unsafe fn create_runtime_inner(
    config_json: *const c_char,
    #[cfg(unix)] tun_descriptor: Option<std::os::fd::RawFd>,
    error_out: *mut *mut c_char,
    report: fn(*mut *mut c_char, anyhow::Error),
) -> *mut SpikeRuntime {
    if !error_out.is_null() {
        // SAFETY: A non-null error_out is caller-owned storage for one pointer.
        unsafe { *error_out = ptr::null_mut() };
    }
    let result = guarded_result(|| {
        #[cfg(unix)]
        let descriptor = tun_descriptor
            .map(|fd| {
                anyhow::ensure!(fd >= 0, "helper-managed TUN descriptor is invalid");
                // SAFETY: the C caller keeps this valid borrowed descriptor open for
                // this call. Only our CLOEXEC duplicate is ever consumed or closed.
                unsafe { BorrowedFd::borrow_raw(fd) }
                    .try_clone_to_owned()
                    .context("duplicate helper-managed TUN descriptor")
            })
            .transpose()?;
        #[cfg(not(unix))]
        let descriptor = None;
        // SAFETY: Required by this function's public contract.
        let config_json = unsafe { parse_c_string(config_json, "config_json") }?;
        let config: EmbeddedConfig =
            serde_json::from_str(config_json).context("parse engine configuration")?;
        SpikeRuntime::start_with_tun(config, descriptor)
    });
    match result {
        Ok(runtime) => Box::into_raw(Box::new(runtime)),
        Err(error) => {
            report(error_out, error);
            ptr::null_mut()
        }
    }
}

unsafe fn with_runtime(
    runtime: *mut SpikeRuntime,
    body: impl FnOnce(&SpikeRuntime) -> Result<Value>,
) -> *mut c_char {
    let Some(runtime) = (unsafe { runtime.as_ref() }) else {
        return response(Err(anyhow!("runtime must not be null")));
    };
    guarded(|| body(runtime))
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `runtime` must be null or a live pointer returned by `spike_runtime_create`.
pub unsafe extern "C" fn spike_runtime_wait_ready(runtime: *mut SpikeRuntime) -> *mut c_char {
    unsafe { with_runtime(runtime, |runtime| runtime.wait_ready(None)) }
}

#[unsafe(no_mangle)]
/// Wait for startup, but return an error response once `timeout_ms` elapses.
///
/// # Safety
///
/// `runtime` must be null or a live pointer returned by `spike_runtime_create`.
pub unsafe extern "C" fn spike_runtime_wait_ready_timeout(
    runtime: *mut SpikeRuntime,
    timeout_ms: u64,
) -> *mut c_char {
    unsafe {
        with_runtime(runtime, |runtime| {
            runtime.wait_ready(Some(Duration::from_millis(timeout_ms)))
        })
    }
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `runtime` must be a live runtime pointer and `request_json` must point to a
/// live NUL-terminated string for this call.
pub unsafe extern "C" fn spike_runtime_request(
    runtime: *mut SpikeRuntime,
    request_json: *const c_char,
) -> *mut c_char {
    unsafe {
        with_runtime(runtime, |runtime| {
            // SAFETY: Required by this function's public contract.
            let request_json = parse_c_string(request_json, "request_json")?;
            let request = serde_json::from_str(request_json).context("parse runtime request")?;
            runtime.request(request)
        })
    }
}

/// Receives one `spike_runtime_request_async` envelope, which the callee owns
/// and releases with `spike_string_free`. The pointer is null only when the
/// envelope could not be allocated.
pub type SpikeRequestCallback = unsafe extern "C" fn(context: *mut c_void, response: *mut c_char);

/// Delivers an async request's envelope exactly once: when the request
/// finishes, or with an error if it is dropped unfinished.
struct RequestCompletion {
    callback: Option<SpikeRequestCallback>,
    context: *mut c_void,
}

// SAFETY: The caller of `spike_runtime_request_async` promises the context
// may be used from any thread until its callback runs.
unsafe impl Send for RequestCompletion {}

impl RequestCompletion {
    fn finish(mut self, result: Result<Value>) {
        self.deliver(result);
    }

    fn deliver(&mut self, result: Result<Value>) {
        if let Some(callback) = self.callback.take() {
            // SAFETY: Required by `spike_runtime_request_async`'s contract.
            unsafe { callback(self.context, response(result)) };
        }
    }
}

impl Drop for RequestCompletion {
    fn drop(&mut self) {
        let reason = if std::thread::panicking() {
            panic_guard::panicked_error()
        } else {
            stopping_error()
        };
        self.deliver(Err(reason));
    }
}

#[unsafe(no_mangle)]
/// Runs one runtime request without blocking the caller. `callback` runs
/// exactly once with the same envelope `spike_runtime_request` returns:
/// synchronously for a null runtime or malformed request, otherwise on a
/// runtime thread, or on the thread calling `spike_runtime_destroy` when the
/// runtime is destroyed first. It must return promptly and must not call the
/// blocking `spike_runtime_*` functions. A null callback discards the request.
///
/// # Safety
///
/// `runtime` must be null or a live runtime pointer, `request_json` must point
/// to a live NUL-terminated string for this call, and `context` must stay
/// valid on any thread until `callback` runs.
pub unsafe extern "C" fn spike_runtime_request_async(
    runtime: *mut SpikeRuntime,
    request_json: *const c_char,
    callback: Option<SpikeRequestCallback>,
    context: *mut c_void,
) {
    if callback.is_none() {
        return;
    }
    let completion = RequestCompletion { callback, context };
    // A panic after `completion` moves in still reaches the host: dropping it
    // while unwinding delivers `core.panicked`.
    guarded_unit(move || {
        let Some(runtime) = (unsafe { runtime.as_ref() }) else {
            return completion.finish(Err(anyhow!("runtime must not be null")));
        };
        let request = (|| {
            // SAFETY: Required by this function's public contract.
            let request_json = unsafe { parse_c_string(request_json, "request_json") }?;
            serde_json::from_str(request_json).context("parse runtime request")
        })();
        match request {
            Ok(request) => runtime.request_async(request, completion),
            Err(error) => completion.finish(Err(error)),
        }
    });
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `runtime` must be a live pointer returned by `spike_runtime_create`.
pub unsafe extern "C" fn spike_runtime_next_event(
    runtime: *mut SpikeRuntime,
    timeout_ms: u64,
) -> *mut c_char {
    unsafe {
        with_runtime(runtime, |runtime| {
            runtime.next_event(Duration::from_millis(timeout_ms))
        })
    }
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `runtime` must be null or a live pointer returned by `spike_runtime_create`.
pub unsafe extern "C" fn spike_runtime_shutdown(runtime: *mut SpikeRuntime) {
    guarded_unit(|| {
        if let Some(runtime) = unsafe { runtime.as_ref() } {
            runtime.request_shutdown();
        }
    });
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `runtime` must be null or a live pointer returned by `spike_runtime_create`.
pub unsafe extern "C" fn spike_runtime_force_shutdown(runtime: *mut SpikeRuntime) {
    guarded_unit(|| {
        if let Some(runtime) = unsafe { runtime.as_ref() } {
            runtime.request_force_shutdown();
        }
    });
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `runtime` must be null or the sole owned pointer returned by
/// `spike_runtime_create`. It must not be used after this call.
pub unsafe extern "C" fn spike_runtime_destroy(runtime: *mut SpikeRuntime) {
    if runtime.is_null() {
        return;
    }
    // SAFETY: Ownership of the pointer returned by spike_runtime_create is
    // transferred exactly once to this function.
    let runtime = unsafe { Box::from_raw(runtime) };
    guarded_unit(|| {
        runtime.shutdown_and_join();
    });
    // Dropping is guarded too: it joins the runtime thread and the executor.
    guarded_unit(|| drop(runtime));
}

/// One client socket for `SpikeSocketOwnerLookup`: the source address takes
/// the first `address_length` bytes (4 or 16) of `address` in network order.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpikeSocketOwnerQuery {
    pub udp: u8,
    pub address_length: u8,
    pub port: u16,
    pub address: [u8; 16],
}

/// Host callback that finds the owners of a batch of client sockets; see
/// `spike_set_socket_owner_lookup`.
pub type SpikeSocketOwnerLookup =
    unsafe extern "C" fn(*const SpikeSocketOwnerQuery, u32, *mut i32) -> i32;

#[unsafe(no_mangle)]
/// Install or clear (`None`) the lookup macOS process matching uses for
/// sockets held by processes the runtime may not inspect.
/// # Safety
///
/// `lookup` must stay callable from any thread until it is replaced or cleared.
pub unsafe extern "C" fn spike_set_socket_owner_lookup(lookup: Option<SpikeSocketOwnerLookup>) {
    guarded_unit(|| {
        spike_core::runtime::set_socket_owner_lookup(lookup.map(|lookup| {
            Box::new(move |queries: &[spike_core::runtime::SocketOwnerQuery]| {
                socket_owners(lookup, queries)
            }) as spike_core::runtime::SocketOwnerLookup
        }));
    });
}

fn socket_owners(
    lookup: SpikeSocketOwnerLookup,
    queries: &[spike_core::runtime::SocketOwnerQuery],
) -> spike_core::runtime::SocketOwners {
    let count = u32::try_from(queries.len()).map_err(|_| ())?;
    let queries: Vec<_> = queries
        .iter()
        .map(|query| {
            let mut address = [0; 16];
            let address_length = match query.source.ip().to_canonical() {
                std::net::IpAddr::V4(ip) => {
                    address[..4].copy_from_slice(&ip.octets());
                    4
                }
                std::net::IpAddr::V6(ip) => {
                    address = ip.octets();
                    16
                }
            };
            SpikeSocketOwnerQuery {
                udp: u8::from(query.udp),
                address_length,
                port: query.source.port(),
                address,
            }
        })
        .collect();
    let mut pids = vec![-1_i32; queries.len()];
    // SAFETY: the installer guarantees `lookup` is callable; both arrays hold
    // `count` entries and outlive the call.
    let status = unsafe { lookup(queries.as_ptr(), count, pids.as_mut_ptr()) };
    if status < 0 {
        return Err(());
    }
    pids.into_iter()
        .map(|pid| match pid {
            ..0 => Err(()),
            0 => Ok(None),
            pid => Ok(Some(pid.unsigned_abs())),
        })
        .collect()
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `value` must be null or an owned string returned by this crate, and may be
/// passed to this function only once.
pub unsafe extern "C" fn spike_string_free(value: *mut c_char) {
    if value.is_null() {
        return;
    }
    // SAFETY: Ownership of a string returned by this crate is transferred
    // exactly once to this function.
    guarded_unit(|| drop(unsafe { CString::from_raw(value) }));
}

#[cfg(test)]
mod tests;
