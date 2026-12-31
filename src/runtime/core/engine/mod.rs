//! Compile a profile into a runnable proxy engine and serve listeners.

use crate::runtime::capture::gateway::GatewayRuntimeConfig;
use crate::runtime::capture::linux_tproxy::LinuxTproxyManager;
use crate::runtime::capture::route_manager::TunRouteManager;
use crate::runtime::capture::tproxy::{TproxyListeners, TproxyPlanReport, current_effective_uid};
use crate::runtime::capture::tproxy_udp::TproxyUdpRuntime;
use crate::runtime::capture::tun_tcp::{TunAcceptedConnection, TunTcpRuntime};
use crate::runtime::capture::tun_udp::TunUdpRuntime;
use crate::runtime::control::{
    self, ControlPlane, DashboardAssets, ReloadRuntimeConfig, TransparentControl,
};
use crate::runtime::inbound;
use crate::runtime::listen::{ListenerOverrides, ListenerSecurityConfig};
use crate::runtime::observability::events::RuntimeEventLog;
use crate::runtime::observability::readiness::RuntimeReadiness;
use crate::runtime::observability::subscriber::{
    LogFormat, RuntimeTracingEvents, configure_runtime_tracing,
};
use crate::runtime::snapshot::{self, RuntimeSnapshot};
use crate::runtime::stats::{ConnectionLog, format_error_chain};
use crate::runtime::{
    ControlSocketConfig, GatewayConfig, LinuxRouteConfig, LogLevel, ProxyAuth, RuntimeDirectories,
    RuntimeLimits, TproxyConfig, TproxyMode, TunDevice, TunDeviceConfig,
};
use anyhow::{Context, Result, ensure};
use arc_swap::ArcSwap;
use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::OwnedSemaphorePermit;
#[cfg(any(target_os = "macos", windows))]
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, error, info, warn};

#[cfg(any(windows, test))]
mod tun_timeout;
mod wireguard_peer;

#[derive(Clone)]
pub struct RunOptions {
    pub profile: PathBuf,
    /// Explicit CLI/environment listener host override. `None` preserves the
    /// Profile host and ultimately falls back to loopback.
    pub listen: Option<String>,
    pub mixed_port: Option<u16>,
    /// Do not create mixed 6152 when no proxy listener is configured.
    /// Explicit profile and startup listeners, including LAN listeners, remain enabled.
    pub disable_default_mixed_listener: bool,
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    pub api_port: Option<u16>,
    pub api_listen: Option<String>,
    pub api_token: Option<String>,
    /// Suppress the profile's TCP control listener for in-process hosts.
    pub disable_control_listener: bool,
    /// Keep the JSON control API but suppress profile-configured web assets.
    pub disable_control_web_dashboard: bool,
    /// Keep the control API on plain HTTP even when the profile enables TLS.
    pub disable_control_tls: bool,
    pub wifi_access: Option<bool>,
    pub wifi_http_port: Option<u16>,
    pub wifi_socks_port: Option<u16>,
    pub mtproto_port: Option<u16>,
    pub api_socket: Option<ControlSocketConfig>,
    /// Watch the profile file for changes and hot-reload automatically.
    pub profile_watch: bool,
    /// Ignore `[General] skip-proxy` and retain normal ordered rule matching.
    pub disable_skip_proxy: bool,
    /// Explicit CLI log-level override. This takes precedence over `RUST_LOG`
    /// and the Profile `loglevel` setting.
    pub log_level: Option<LogLevel>,
    pub log_format: LogFormat,
    /// Optional process-lifetime event log file for embedded hosts; CLI leaves this unset.
    pub log_directory: Option<PathBuf>,
    pub directories: RuntimeDirectories,
    /// Read-only host MMDB inputs, separate from writable cache destinations.
    pub bundled_geodata: crate::runtime::BundledGeodata,
    /// Shared HTTP Basic / SOCKS5 username-password credentials.
    pub proxy_auth: Option<ProxyAuth>,
    /// Optional TUN interface and TCP/UDP forwarding loop.
    pub tun: Option<TunDeviceConfig>,
    /// Local Unix datagram endpoint supplied by a macOS Packet Tunnel provider.
    pub packet_tunnel_socket: Option<PathBuf>,
    /// Optional transactional platform route lifecycle for the TUN.
    pub routes: Option<LinuxRouteConfig>,
    /// Optional IPv4 transparent TCP/UDP listener and nftables mode.
    pub tproxy: Option<TproxyConfig>,
    /// Fail-closed transparent gateway interface and client allowlists.
    pub gateway: GatewayConfig,
    pub limits: RuntimeLimits,
    /// Initial select overrides: `GroupName=MemberName`
    pub selects: Vec<(String, String)>,
}

struct TproxyAcceptedConnection {
    socket: TcpStream,
    peer: SocketAddr,
    destination: SocketAddr,
    permit: OwnedSemaphorePermit,
}

use crate::runtime::live_listeners::{
    AcceptedConnection, LiveListenerSet, PortForwardAcceptedConnection,
};

#[derive(Debug, PartialEq, Eq)]
struct DrainStats {
    drained: usize,
    aborted: usize,
    forced_by: Option<ShutdownSignal>,
}

const INTERACTIVE_SHUTDOWN_DEADLINE: Duration = Duration::from_secs(2);
const SHUTDOWN_IDLE_THRESHOLD: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShutdownSignal {
    Sigint,
    Sigterm,
    Requested,
}

impl ShutdownSignal {
    fn as_str(self) -> &'static str {
        match self {
            Self::Sigint => "SIGINT",
            Self::Sigterm => "SIGTERM",
            Self::Requested => "host request",
        }
    }

    fn grace_period(self, configured: Duration) -> Duration {
        match self {
            Self::Sigint => configured.min(INTERACTIVE_SHUTDOWN_DEADLINE),
            Self::Sigterm | Self::Requested => configured,
        }
    }
}

/// Process-independent shutdown control for an embedded runtime.
///
/// The first request starts graceful shutdown. A force request interrupts the
/// connection drain in the same way that a second process signal does for the
/// standalone CLI.
#[derive(Clone)]
pub struct RuntimeControl {
    lifecycle: Arc<RuntimeLifecycle>,
    shutdown: CancellationToken,
    force_shutdown: CancellationToken,
}

/// An owned TUN device handle supplied by a privileged host.
#[cfg(unix)]
pub type TunDescriptor = std::os::fd::OwnedFd;
/// An owned TUN device handle supplied by a privileged host.
#[cfg(windows)]
pub type TunDescriptor = std::os::windows::io::OwnedHandle;

#[derive(Default)]
struct RuntimeLifecycle {
    state: StdMutex<RuntimeLifecycleState>,
    changed: tokio::sync::Notify,
    // Clones share one slot; startup takes the descriptor exactly once.
    tun_descriptor: StdMutex<Option<TunDescriptor>>,
    helper_tun_plan: StdMutex<Option<crate::runtime::EmbeddedTunPlan>>,
    #[cfg(any(target_os = "macos", windows))]
    dynamic_tun: StdMutex<Option<mpsc::UnboundedSender<DynamicTunRequest>>>,
}

/// What the host hands over for a managed TUN: a utun or packet socket on
/// macOS, the application end of the adapter owner's packet pipe on Windows.
#[cfg(target_os = "macos")]
type ManagedTunHandle = std::os::fd::OwnedFd;
#[cfg(windows)]
type ManagedTunHandle = std::os::windows::io::OwnedHandle;

#[cfg(any(target_os = "macos", windows))]
enum DynamicTunRequest {
    Attach {
        descriptor: ManagedTunHandle,
        plan: crate::runtime::EmbeddedTunPlan,
        raw_ip: bool,
        reply: oneshot::Sender<Result<()>>,
    },
    Detach {
        reply: oneshot::Sender<Result<()>>,
    },
}

#[derive(Default)]
enum RuntimeLifecycleState {
    #[default]
    Starting,
    Running(Arc<ControlPlane>),
    Stopped(Option<String>),
}

impl Default for RuntimeControl {
    fn default() -> Self {
        Self {
            lifecycle: Arc::new(RuntimeLifecycle::default()),
            shutdown: CancellationToken::new(),
            force_shutdown: CancellationToken::new(),
        }
    }
}

impl crate::runtime::panic_guard::PanicWatchTarget for RuntimeControl {
    fn on_core_panic(&self, report: &crate::runtime::panic_guard::PanicReport) {
        if let Some(plane) = self.control_plane() {
            plane.publish_core_panicked(report);
        }
        self.force_shutdown();
    }
}

impl RuntimeControl {
    pub fn new() -> Self {
        Self::default()
    }

    /// Supply an owned descriptor before starting an embedded runtime.
    /// The caller must not use the same control to start multiple runtimes.
    pub fn with_tun_descriptor(descriptor: TunDescriptor) -> Self {
        let control = Self::default();
        *control
            .lifecycle
            .tun_descriptor
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(descriptor);
        control
    }

    pub fn with_helper_tun(
        descriptor: TunDescriptor,
        plan: crate::runtime::EmbeddedTunPlan,
    ) -> Self {
        let control = Self::with_tun_descriptor(descriptor);
        *control
            .lifecycle
            .helper_tun_plan
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(plan);
        control
    }

    #[cfg(target_os = "macos")]
    pub async fn attach_helper_tun(
        &self,
        descriptor: std::os::fd::OwnedFd,
        plan: crate::runtime::EmbeddedTunPlan,
    ) -> Result<()> {
        self.attach_managed_tun(descriptor, plan, false).await
    }

    #[cfg(target_os = "macos")]
    pub async fn attach_packet_tunnel(
        &self,
        descriptor: std::os::fd::OwnedFd,
        plan: crate::runtime::EmbeddedTunPlan,
    ) -> Result<()> {
        self.attach_managed_tun(descriptor, plan, true).await
    }

    /// Attach the packet pipe of the Windows adapter owner. The handle must
    /// be an overlapped byte-mode pipe client carrying length-prefixed packets.
    #[cfg(windows)]
    pub async fn attach_packet_pipe(
        &self,
        pipe: std::os::windows::io::OwnedHandle,
        plan: crate::runtime::EmbeddedTunPlan,
    ) -> Result<()> {
        self.attach_managed_tun(pipe, plan, true).await
    }

    #[cfg(any(target_os = "macos", windows))]
    async fn attach_managed_tun(
        &self,
        descriptor: ManagedTunHandle,
        plan: crate::runtime::EmbeddedTunPlan,
        raw_ip: bool,
    ) -> Result<()> {
        self.wait_until_ready().await?;
        let sender = self
            .lifecycle
            .dynamic_tun
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .context("this engine does not support hot TUN attachment")?;
        let (reply, result) = oneshot::channel();
        sender
            .send(DynamicTunRequest::Attach {
                descriptor,
                plan,
                raw_ip,
                reply,
            })
            .map_err(|_| anyhow::anyhow!("engine TUN manager stopped"))?;
        result
            .await
            .context("engine TUN manager closed without a reply")?
    }

    #[cfg(any(target_os = "macos", windows))]
    pub async fn detach_helper_tun(&self) -> Result<()> {
        let budget = Duration::from_secs(60);
        #[cfg(windows)]
        {
            tun_timeout::while_awake(budget, tun_timeout::awake_time, self.detach_tun()).await?
        }
        #[cfg(target_os = "macos")]
        tokio::time::timeout(budget, self.detach_tun())
            .await
            .context("detaching managed TUN timed out")?
    }

    #[cfg(any(target_os = "macos", windows))]
    async fn detach_tun(&self) -> Result<()> {
        self.wait_until_ready().await?;
        let sender = self
            .lifecycle
            .dynamic_tun
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .context("this engine does not support hot TUN detachment")?;
        let (reply, result) = oneshot::channel();
        sender
            .send(DynamicTunRequest::Detach { reply })
            .map_err(|_| anyhow::anyhow!("engine TUN manager stopped"))?;
        result
            .await
            .context("engine TUN manager closed without a reply")?
    }

    pub fn shutdown(&self) {
        self.shutdown.cancel();
    }

    pub fn force_shutdown(&self) {
        self.shutdown.cancel();
        self.force_shutdown.cancel();
    }

    /// Resolves once a graceful or forced shutdown has been requested.
    pub async fn shutdown_requested(&self) {
        self.shutdown.cancelled().await;
    }

    /// Return the live control plane after the runtime has finished startup.
    pub fn control_plane(&self) -> Option<Arc<ControlPlane>> {
        let state = self
            .lifecycle
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match &*state {
            RuntimeLifecycleState::Running(plane) => Some(Arc::clone(plane)),
            RuntimeLifecycleState::Starting | RuntimeLifecycleState::Stopped(_) => None,
        }
    }

    /// Wait until the embedded runtime is serving or startup has failed.
    pub async fn wait_until_ready(&self) -> Result<Arc<ControlPlane>> {
        loop {
            let changed = self.lifecycle.changed.notified();
            {
                let state = self
                    .lifecycle
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                match &*state {
                    RuntimeLifecycleState::Starting => {}
                    RuntimeLifecycleState::Running(plane) => return Ok(Arc::clone(plane)),
                    RuntimeLifecycleState::Stopped(Some(error)) => {
                        anyhow::bail!("engine failed to start: {error}")
                    }
                    RuntimeLifecycleState::Stopped(None) => {
                        anyhow::bail!("engine stopped before becoming ready")
                    }
                }
            }
            changed.await;
        }
    }

    fn mark_running(&self, plane: Arc<ControlPlane>) {
        *self
            .lifecycle
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            RuntimeLifecycleState::Running(plane);
        self.lifecycle.changed.notify_waiters();
    }

    fn mark_stopped(&self, error: Option<String>) {
        *self
            .lifecycle
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            RuntimeLifecycleState::Stopped(error);
        self.lifecycle.changed.notify_waiters();
    }
}

enum ShutdownSource {
    Process(ShutdownSignals),
    Embedded(RuntimeControl),
}

impl ShutdownSource {
    fn process() -> Result<Self> {
        Ok(Self::Process(ShutdownSignals::new()?))
    }

    fn observes_reload_signal(&self) -> bool {
        matches!(self, Self::Process(_))
    }

    async fn recv(&mut self) -> Result<ShutdownSignal> {
        match self {
            Self::Process(signals) => signals.recv().await,
            Self::Embedded(control) => {
                control.shutdown.cancelled().await;
                Ok(ShutdownSignal::Requested)
            }
        }
    }

    async fn recv_force(&mut self) -> Result<ShutdownSignal> {
        match self {
            Self::Process(signals) => signals.recv().await,
            Self::Embedded(control) => {
                control.force_shutdown.cancelled().await;
                Ok(ShutdownSignal::Requested)
            }
        }
    }

    fn mark_running(&self, plane: Arc<ControlPlane>) {
        if let Self::Embedded(control) = self {
            control.mark_running(plane);
        }
    }
}

struct TunRouteCleanup {
    manager: Option<Arc<StdMutex<TunRouteManager>>>,
}

struct LinuxTproxyCleanup {
    manager: Option<Arc<StdMutex<LinuxTproxyManager>>>,
}

fn lock_for_rollback<'a, T>(
    manager: &'a StdMutex<T>,
    resource: &str,
) -> std::sync::MutexGuard<'a, T> {
    match manager.lock() {
        Ok(manager) => manager,
        Err(poisoned) => {
            error!(
                resource,
                "Linux cleanup manager lock is poisoned; continuing best-effort rollback"
            );
            poisoned.into_inner()
        }
    }
}

impl LinuxTproxyCleanup {
    fn new(manager: Option<Arc<StdMutex<LinuxTproxyManager>>>) -> Self {
        Self { manager }
    }

    fn rollback(&mut self) -> Result<()> {
        let Some(manager) = self.manager.as_ref() else {
            return Ok(());
        };
        lock_for_rollback(manager, "TPROXY").rollback()?;
        self.manager = None;
        Ok(())
    }
}

impl Drop for LinuxTproxyCleanup {
    fn drop(&mut self) {
        let Some(manager) = self.manager.take() else {
            return;
        };
        if let Err(error) = lock_for_rollback(&manager, "TPROXY").rollback() {
            error!(error = %error, "best-effort Linux TPROXY rollback failed");
        }
    }
}

impl TunRouteCleanup {
    fn new(manager: Option<Arc<StdMutex<TunRouteManager>>>) -> Self {
        Self { manager }
    }

    fn rollback(&mut self) -> Result<()> {
        let Some(manager) = self.manager.as_ref() else {
            return Ok(());
        };
        lock_for_rollback(manager, "route").rollback()?;
        self.manager = None;
        Ok(())
    }
}

impl Drop for TunRouteCleanup {
    fn drop(&mut self) {
        let Some(manager) = self.manager.take() else {
            return;
        };
        if let Err(error) = lock_for_rollback(&manager, "route").rollback() {
            error!(error = %error, "best-effort TUN route rollback failed");
        }
    }
}

pub async fn run(opts: RunOptions) -> Result<()> {
    run_with_dashboard_assets(opts, None).await
}

/// Run the proxy runtime with optional application-owned dashboard assets.
///
/// The compatibility wrapper [`run`] keeps library callers that do not ship
/// the dashboard working when it is disabled in their profile.
pub async fn run_with_dashboard_assets(
    opts: RunOptions,
    dashboard_assets: Option<DashboardAssets>,
) -> Result<()> {
    run_with_shutdown_source(opts, dashboard_assets, ShutdownSource::process()?).await
}

/// Run the proxy runtime under an application-owned lifecycle.
///
/// Unlike [`run`], this entry point does not install process signal handlers.
pub async fn run_embedded(
    opts: RunOptions,
    dashboard_assets: Option<DashboardAssets>,
    control: RuntimeControl,
) -> Result<()> {
    let runtime = run_with_shutdown_source(
        opts,
        dashboard_assets,
        ShutdownSource::Embedded(control.clone()),
    );
    let result = supervise_embedded_startup(&control, runtime).await;
    control.mark_stopped(result.as_ref().err().map(|error| format!("{error:#}")));
    result
}

async fn supervise_embedded_startup<F>(control: &RuntimeControl, runtime: F) -> Result<()>
where
    F: Future<Output = Result<()>>,
{
    tokio::pin!(runtime);
    tokio::select! {
        biased;
        result = &mut runtime => result,
        ready = control.wait_until_ready() => {
            ready?;
            runtime.await
        }
        () = control.shutdown.cancelled() => Ok(()),
    }
}

async fn run_with_shutdown_source(
    opts: RunOptions,
    dashboard_assets: Option<DashboardAssets>,
    mut shutdown_source: ShutdownSource,
) -> Result<()> {
    let mut opts = opts;
    let helper_tun_plan = match &shutdown_source {
        ShutdownSource::Embedded(control) => control
            .lifecycle
            .helper_tun_plan
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take(),
        ShutdownSource::Process(_) => None,
    };
    if let Some(plan) = &helper_tun_plan {
        opts.tun = Some(plan.device_config()?);
    }
    let mut tun_descriptor = match &shutdown_source {
        ShutdownSource::Embedded(control) => control
            .lifecycle
            .tun_descriptor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take(),
        ShutdownSource::Process(_) => None,
    };
    ensure!(
        tun_descriptor.is_none()
            || (opts.tun.is_some() && opts.routes.is_none() && opts.packet_tunnel_socket.is_none()),
        "a supplied TUN descriptor requires exclusive, externally managed TUN capture"
    );
    ensure!(
        !(opts.tun.is_some() && opts.tproxy.is_some()),
        "Linux TUN and TPROXY capture cannot run together"
    );
    ensure!(
        opts.packet_tunnel_socket.is_none() || opts.tun.is_some(),
        "packet tunnel socket requires TUN capture"
    );
    ensure!(
        opts.packet_tunnel_socket.is_none() || opts.routes.is_none(),
        "packet tunnel socket cannot be combined with host-managed TUN routes"
    );
    ensure!(
        opts.packet_tunnel_socket.is_none(),
        "packet_tunnel_socket has been removed; attach a connected packet descriptor instead"
    );
    let transparent_capture = opts.tun.is_some() || opts.tproxy.is_some();
    ensure!(
        transparent_capture || !opts.gateway.is_configured(),
        "gateway allowlists require --tun or --tproxy-port"
    );
    ensure!(
        opts.tun.is_none() || opts.gateway.interfaces.is_empty() || opts.routes.is_some(),
        "TUN gateway interfaces require --tun-auto-route so the ingress interface is enforceable"
    );
    opts.limits.validate()?;
    opts.directories.validate_for_profile(&opts.profile)?;
    opts.directories.prepare()?;
    #[cfg(unix)]
    let reload_signal = if shutdown_source.observes_reload_signal() {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::hangup()) {
            Ok(signal) => Some(signal),
            Err(error) => {
                warn_signal(error);
                None
            }
        }
    } else {
        None
    };
    let listener_security = ListenerSecurityConfig::new(
        ListenerOverrides {
            host: opts.listen.clone(),
            mixed_port: opts.mixed_port,
            disable_default_mixed_listener: opts.disable_default_mixed_listener,
            http_port: opts.http_port,
            socks_port: opts.socks_port,
            api_port: opts.api_port,
            api_host: opts.api_listen.clone(),
            api_token: opts.api_token.clone(),
            disable_control_listener: opts.disable_control_listener,
            control_socket: opts.api_socket.is_some(),
            disable_control_web_dashboard: opts.disable_control_web_dashboard,
            disable_control_tls: opts.disable_control_tls,
            wifi_access: opts.wifi_access,
            wifi_http_port: opts.wifi_http_port,
            wifi_socks_port: opts.wifi_socks_port,
        },
        opts.proxy_auth.is_some(),
    );
    // Initial load (also sets up tracing)
    let stores = snapshot::RuntimeStores::open(&opts.profile, &opts.directories.state_dir).await;
    let capture_outbound_interface = if let Some(plan) = &helper_tun_plan {
        Some(crate::runtime::outbound::InterfaceBinding::new(
            &plan.physical_interface,
            false,
            false,
        )?)
    } else {
        capture_outbound_interface(
            opts.routes.is_some()
                || opts.packet_tunnel_socket.is_some()
                || tun_descriptor.is_some(),
        )?
    };
    let capture_outbound_interface_name = capture_outbound_interface
        .as_ref()
        .map(|interface| interface.name().to_string());
    // The helper has prepared the descriptor but has not redirected DNS or
    // installed default routes yet. Capture once; the gateway retains this
    // immutable view across reloads and preview operations.
    let capture_dns = if helper_tun_plan.is_some() {
        Some(Arc::new(
            crate::runtime::dns::CaptureDnsContext::capture(
                capture_outbound_interface.context("helper TUN lost its physical outlet")?,
            )
            .await?,
        ))
    } else {
        None
    };
    let _capture_dns_registration = capture_dns
        .as_ref()
        .map(|context| crate::runtime::dns::CaptureDnsRegistration::register(Arc::clone(context)))
        .transpose()?;
    let gateway_config = transparent_capture.then(|| {
        GatewayRuntimeConfig::new(
            opts.gateway.clone(),
            opts.tun.iter().flat_map(|tun| {
                std::iter::once(tun.ipv4_address.address().into())
                    .chain(tun.ipv6_address.map(|address| address.address().into()))
            }),
        )
        .with_tun(opts.tun.clone())
        .with_outbound_interface(capture_outbound_interface)
        .with_helper_tun_plan(helper_tun_plan.clone())
        .with_capture_dns(capture_dns.clone())
    });
    let runtime_metrics = crate::runtime::stats::RuntimeMetrics::new_persistent(
        opts.directories.state_dir.join("traffic-history.json"),
    )
    .await;
    let transparent_hijack_port = opts
        .tproxy
        .as_ref()
        .filter(|config| config.mode == TproxyMode::Managed)
        .and_then(|config| config.dns_redirect_port);
    let embedded_host = matches!(&shutdown_source, ShutdownSource::Embedded(_));
    let startup = snapshot::StartupSnapshotOptions {
        bundled_geodata: &opts.bundled_geodata,
        gateway_config: gateway_config.as_ref(),
        listener_security: &listener_security,
        mtproto_port: opts.mtproto_port,
        disable_skip_proxy: opts.disable_skip_proxy,
        transparent_hijack_port,
        runtime_metrics: &runtime_metrics,
        retain_profile_documents: embedded_host,
    };
    let snap = snapshot::load_snapshot(
        &opts.profile,
        opts.selects.clone(),
        &stores,
        &opts.directories,
        startup,
    )
    .await?;

    let events = RuntimeEventLog::new(2_000);
    let cli_log_override = opts.log_level.is_some();
    let filter = opts.log_level.map_or_else(
        || {
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new(snap.general.loglevel.env_filter())
            })
        },
        |level| tracing_subscriber::EnvFilter::new(level.env_filter()),
    );
    let log_filter = configure_runtime_tracing(
        filter,
        Arc::clone(&events),
        opts.log_format,
        opts.log_directory.as_deref(),
    );
    let _tracing_events = RuntimeTracingEvents::bind(Arc::clone(&events));
    crate::runtime::observability::subscriber::set_runtime_log_size_limit(
        snap.general.log_file_size_limit_mb,
    );
    crate::runtime::limits::maximize_open_file_limit();
    info!(
        profile_loglevel = ?snap.general.loglevel,
        cli_loglevel = ?opts.log_level,
        log_format = ?opts.log_format,
        "general settings loaded"
    );
    info!(
        cache_dir = %opts.directories.cache_dir.display(),
        state_dir = %opts.directories.state_dir.display(),
        runtime_dir = %opts.directories.runtime_dir.display(),
        "runtime directories ready"
    );
    if let Some(gateway) = snap.gateway.as_ref() {
        gateway.log_active_policy();
    }
    snapshot::log_selection_warnings(&snap);
    snap.general
        .log_deferred(opts.routes.is_some() || opts.tproxy.is_some());
    let (groups, leaves) = snap.engine.policy_counts();
    info!(
        revision = snap.revision,
        groups,
        leaves,
        rules = snap.router.rule_count(),
        geoip = snap.geoip.loaded(),
        dns_servers = snap.dns.configured_server_count(),
        "runtime snapshot ready"
    );
    opts.tun = opts
        .tun
        .take()
        .map(|config| config.resolve_profile_ipv6(&snap.profile))
        .transpose()?;
    let gateway = snap.gateway.as_ref();
    let tproxy_plan = opts
        .tproxy
        .map(|config| {
            let gateway_plan = gateway
                .context("Linux TPROXY startup lost its gateway policy")?
                .effective_plan();
            compile_runtime_tproxy_plan(
                &snap.profile,
                &opts.profile,
                config,
                &gateway_plan,
                current_effective_uid(),
            )
        })
        .transpose()?;

    // Listen plan from profile
    let plan = listener_security.plan(&snap.profile);
    let dashboard_assets =
        dashboard_assets_for_plan(plan.api_port, plan.api_web_dashboard, dashboard_assets)?;
    let reload_config = ReloadRuntimeConfig::new(
        &plan,
        &snap.profile,
        crate::runtime::EffectiveConfigOptions {
            listen: opts.listen.clone(),
            mixed_port: opts.mixed_port,
            disable_default_mixed_listener: opts.disable_default_mixed_listener,
            http_port: opts.http_port,
            socks_port: opts.socks_port,
            api_port: opts.api_port,
            api_listen: opts.api_listen.clone(),
            api_token: opts.api_token.clone(),
            disable_control_listener: opts.disable_control_listener,
            control_socket: opts.api_socket.is_some(),
            disable_control_web_dashboard: opts.disable_control_web_dashboard,
            disable_control_tls: opts.disable_control_tls,
            wifi_access: opts.wifi_access,
            wifi_http_port: opts.wifi_http_port,
            wifi_socks_port: opts.wifi_socks_port,
            mtproto_port: opts.mtproto_port,
            proxy_auth: opts.proxy_auth.clone(),
            limits: opts.limits,
            selects: Vec::new(),
            directories: opts.directories.clone(),
        },
        opts.disable_skip_proxy,
        transparent_hijack_port,
    )?;
    let addrs = plan.data_addrs();
    let mtproto_listener_count = snap.mtproto.is_some() as usize;
    let port_forwarding_listener_count = snap.port_forwarding.len();
    let expected_capture_tasks = if opts.tun.is_some() {
        // One TCP task and one UDP task share the TUN device.
        2
    } else if opts.tproxy.is_some() {
        // TPROXY owns one TCP accept task and one UDP runtime per family.
        if tproxy_plan.as_ref().is_some_and(|plan| plan.ipv6_enabled) {
            4
        } else {
            2
        }
    } else {
        0
    };
    let readiness = RuntimeReadiness::new(
        addrs.len() + mtproto_listener_count + port_forwarding_listener_count,
        0,
    );
    readiness.set_expected_capture(expected_capture_tasks);
    let systemd = crate::runtime::systemd::SystemdNotifier::from_env();
    let conn_log = ConnectionLog::new_with_events(
        200,
        Arc::clone(&events),
        runtime_metrics,
        opts.directories.cache_dir.join("http-capture"),
    );
    // Enable Surge-style mismatch kills when group decisions change.
    snap.engine.attach_connection_log(Arc::clone(&conn_log));
    let state = Arc::new(ArcSwap::from(snap));
    let conn_sem = Arc::new(tokio::sync::Semaphore::new(opts.limits.max_connections));
    state
        .load()
        .engine
        .attach_peer_inbound(wireguard_peer::WireGuardPeerHandler::new(
            Arc::downgrade(&state),
            Arc::clone(&conn_log),
            Arc::clone(&conn_sem),
            opts.limits.tcp_idle_timeout,
            opts.limits.udp_session_idle_timeout,
        ));
    let (mut tun_runtime, active_tun_config) = match opts.tun.clone() {
        Some(config) => {
            let device = if let Some(descriptor) = tun_descriptor.take() {
                #[cfg(target_os = "macos")]
                {
                    TunDevice::adopt_utun(config, descriptor)?
                }
                #[cfg(target_os = "android")]
                {
                    TunDevice::adopt_vpn_service(config, descriptor)?
                }
                #[cfg(not(any(target_os = "macos", target_os = "android")))]
                {
                    let _ = (config, descriptor);
                    anyhow::bail!(
                        "adopting a helper-managed TUN descriptor is only supported on macOS and Android"
                    );
                }
            } else {
                match opts.packet_tunnel_socket.as_deref() {
                    Some(path) => TunDevice::open_packet_tunnel(config, path)?,
                    None => TunDevice::open(config)?,
                }
            };
            let active_config = device.config().clone();
            let runtime = TunTcpRuntime::start(
                device,
                Arc::clone(&conn_sem),
                Arc::clone(&state),
                readiness.capture_guard(),
                conn_log.runtime_metrics(),
                #[cfg(target_os = "macos")]
                capture_outbound_interface,
            )?;
            (Some(runtime), Some(active_config))
        }
        None => (None, None),
    };
    let mut tun_udp_runtime = match tun_runtime.as_mut() {
        Some(runtime) => Some(TunUdpRuntime::start(
            runtime.take_udp_io()?,
            Arc::clone(&state),
            Arc::clone(&conn_log),
            Arc::clone(&conn_sem),
            opts.limits.udp_session_idle_timeout,
            readiness.capture_guard(),
        )),
        None => None,
    };
    let (tproxy_tcp_listeners, mut tproxy_udp_runtimes) = match opts.tproxy {
        Some(config) => {
            let ipv6_enabled = tproxy_plan.as_ref().is_some_and(|plan| plan.ipv6_enabled);
            let TproxyListeners { tcp, udp } = TproxyListeners::bind(config, ipv6_enabled)?;
            info!(
                port = config.port,
                families = if ipv6_enabled { "IPv4+IPv6" } else { "IPv4" },
                mode = config.mode.as_str(),
                "Linux TPROXY TCP and UDP listeners ready"
            );
            (
                tcp,
                udp.into_iter()
                    .map(|socket| {
                        TproxyUdpRuntime::start(
                            socket,
                            Arc::clone(&state),
                            Arc::clone(&conn_log),
                            Arc::clone(&conn_sem),
                            opts.limits.udp_session_idle_timeout,
                            readiness.capture_guard(),
                        )
                    })
                    .collect(),
            )
        }
        None => (Vec::new(), Vec::new()),
    };
    // Use the opened device or bound listeners. The Profile's automatic IPv6
    // setting alone cannot tell which families this process actually captures.
    let capture_ipv6 = active_capture_ipv6(active_tun_config.as_ref(), tproxy_plan.as_ref());
    let tun_routes = match (opts.routes, active_tun_config) {
        (Some(config), Some(tun)) => Some(Arc::new(StdMutex::new(TunRouteManager::activate(
            &opts.profile,
            &opts.directories.state_dir,
            &state.load().profile,
            tun,
            config,
            &state
                .load()
                .gateway
                .as_ref()
                .context("TUN auto-route lost its gateway policy")?
                .effective_plan(),
            capture_outbound_interface_name.as_deref(),
        )?))),
        (Some(_), None) => anyhow::bail!("TUN auto-route requires --tun"),
        (None, _) => None,
    };
    let mut tun_route_cleanup = TunRouteCleanup::new(tun_routes.clone());
    let linux_tproxy = match opts.tproxy {
        Some(config) if config.mode == TproxyMode::Managed => {
            Some(Arc::new(StdMutex::new(LinuxTproxyManager::activate(
                &opts.profile,
                &opts.directories.state_dir,
                &state.load().profile,
                config,
                &state
                    .load()
                    .gateway
                    .as_ref()
                    .context("Linux TPROXY manager lost its gateway policy")?
                    .effective_plan(),
            )?)))
        }
        Some(config) => {
            let plan = tproxy_plan
                .as_ref()
                .context("validated manual TPROXY plan disappeared")?;
            info!(
                owner = %plan.owner,
                table = %plan.nftables.table,
                port = config.port,
                "Linux TPROXY manual mode active; kernel capture state is operator-managed"
            );
            None
        }
        None => None,
    };
    let mut linux_tproxy_cleanup = LinuxTproxyCleanup::new(linux_tproxy.clone());
    // Bind control listeners before any background task starts, so a busy or
    // forbidden address fails startup cleanly instead of leaving an engine
    // that runs without its control API.
    let mut control_listener = match plan.api_port {
        Some(_) => {
            let addr = plan.api_addr().context("api listen addr")?;
            Some(
                tokio::net::TcpListener::bind(addr)
                    .await
                    .with_context(|| format!("bind control API on {addr}"))?,
            )
        }
        None => None,
    };
    #[cfg(unix)]
    let mut control_unix_listener = match opts.api_socket.as_ref() {
        Some(config) => {
            Some(crate::runtime::control::socket::ControlUnixListener::bind(config).await?)
        }
        None => None,
    };
    let (live_listeners, accepted_rx, port_forward_accepted_rx) =
        LiveListenerSet::new(Arc::clone(&conn_sem), Arc::clone(&readiness));
    let stop_token = CancellationToken::new();
    let plane = Arc::new(ControlPlane::new(
        crate::runtime::control::ControlPlaneParts {
            state: Arc::clone(&state),
            conn_log: Arc::clone(&conn_log),
            directories: opts.directories.clone(),
            stores,
            events: Arc::clone(&events),
            transparent: TransparentControl::new(
                tun_routes,
                linux_tproxy,
                gateway_config,
                reload_config,
            )
            .with_capture_ipv6(capture_ipv6),
            readiness: Arc::clone(&readiness),
            listeners: live_listeners,
            log_filter,
            profile_log_reload: !cli_log_override,
            stop_token: stop_token.clone(),
            embedded_host,
        },
    ));
    #[cfg(any(target_os = "macos", windows))]
    let (dynamic_tun_stop, dynamic_tun_task) =
        if let ShutdownSource::Embedded(control) = &shutdown_source {
            if opts.tun.is_none() && opts.tproxy.is_none() && opts.packet_tunnel_socket.is_none() {
                let (sender, requests) = mpsc::unbounded_channel();
                *control
                    .lifecycle
                    .dynamic_tun
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(sender);
                let stop = CancellationToken::new();
                let context = DynamicTunContext {
                    plane: Arc::clone(&plane),
                    state: Arc::clone(&state),
                    conn_log: Arc::clone(&conn_log),
                    semaphore: Arc::clone(&conn_sem),
                    readiness: Arc::clone(&readiness),
                    gateway_policy: opts.gateway.clone(),
                    tcp_idle_timeout: opts.limits.tcp_idle_timeout,
                    udp_idle_timeout: opts.limits.udp_session_idle_timeout,
                };
                let task = tokio::spawn(run_dynamic_tun_manager(requests, context, stop.clone()));
                (Some(stop), Some(task))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };
    plane.attach_current_runtime();
    events.publish(
        "runtime.started",
        serde_json::json!({
            "revision": plane.current().revision,
            "profile": opts.profile.display().to_string(),
        }),
    );

    let provider_refresh_task = {
        let plane_refresh = Arc::clone(&plane);
        tokio::spawn(control::run_provider_refresh_scheduler(plane_refresh))
    };
    let managed_profile_task = {
        let plane_managed = Arc::clone(&plane);
        tokio::spawn(control::run_managed_profile_scheduler(plane_managed))
    };
    let group_runtime_task = {
        let plane_groups = Arc::clone(&plane);
        tokio::spawn(control::run_group_runtime_scheduler(plane_groups))
    };
    let network_change_task = {
        let plane_network = Arc::clone(&plane);
        tokio::spawn(async move {
            if let Err(error) = crate::runtime::control::network_change::run(plane_network).await {
                error!(%error, "network change listener exited");
            }
        })
    };
    let tailscale_auth_warning_task = tokio::spawn(
        crate::runtime::outbound::tailscale::auth_warning::publish_events(
            opts.directories.state_dir.clone(),
            Arc::clone(&events),
        ),
    );
    let traffic_rate_task = {
        let metrics = conn_log.runtime_metrics();
        tokio::spawn(crate::runtime::stats::run_traffic_rate_sampler(metrics))
    };

    // Control API
    let mut control_tasks = JoinSet::new();
    let control_permits = Arc::new(tokio::sync::Semaphore::new(
        opts.limits.max_control_connections,
    ));
    if plan.api_enabled() {
        let listener = control_listener
            .take()
            .context("control API listener was not bound")?;
        let tls = state.load().control_tls.clone();
        let plane_api = Arc::clone(&plane);
        let password = plan.api_password.clone();
        let connection_permits = Arc::clone(&control_permits);
        control_tasks.spawn(async move {
            if let Err(e) = control::serve_control_api(
                plane_api,
                listener,
                password,
                connection_permits,
                tls,
                dashboard_assets,
            )
            .await
            {
                error!(error = %e, "control API exited");
            }
        });
    }
    #[cfg(unix)]
    if let Some(config) = opts.api_socket.as_ref() {
        let mut listener = control_unix_listener
            .take()
            .context("Unix control API listener was not bound")?;
        if let Some(generation) = config.client_config_generation.as_deref() {
            listener.publish_client_config(
                generation,
                events.namespace(),
                plan.api_password.as_deref(),
            )?;
        }
        let plane_api = Arc::clone(&plane);
        let password = plan.api_password.clone();
        let connection_permits = Arc::clone(&control_permits);
        let path = config.path.clone();
        let mode = config.mode;
        control_tasks.spawn(async move {
            if let Err(error) = control::serve_control_api_unix(
                plane_api,
                listener,
                path,
                mode,
                password,
                connection_permits,
                dashboard_assets,
            )
            .await
            {
                error!(%error, "Unix control API exited");
            }
        });
    }
    #[cfg(not(unix))]
    ensure!(
        opts.api_socket.is_none(),
        "Unix control API sockets are not supported on this platform"
    );

    // SIGHUP → reload (Unix)
    let signal_reload_task = {
        let plane_hup = Arc::clone(&plane);
        tokio::spawn(async move {
            #[cfg(unix)]
            {
                let mut hup = match reload_signal {
                    Some(signal) => signal,
                    None => return,
                };
                loop {
                    hup.recv().await;
                    info!("SIGHUP received — reloading profile");
                    if let Err(e) = plane_hup.reload().await {
                        error!(error = %e, "reload failed");
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = plane_hup;
                // Windows: no SIGHUP; use POST /reload
                std::future::pending::<()>().await;
            }
        })
    };

    // Optional file watcher, registered before the runtime reports ready so
    // an edit saved from then on is seen.
    let profile_watch_task = if opts.profile_watch {
        match register_profile_watch(&opts.profile) {
            Ok(watch) => {
                let plane_w = Arc::clone(&plane);
                Some(tokio::spawn(async move {
                    if let Err(e) = watch_profile(watch, plane_w).await {
                        tracing::debug!(error = %e, "profile watcher stopped");
                    }
                }))
            }
            Err(e) => {
                tracing::debug!(error = %e, "profile watcher stopped");
                None
            }
        }
    } else {
        None
    };

    // MTProto (Telegram MTProxy) listen addr from current snapshot.
    let mtproto_listen = state
        .load()
        .mtproto
        .as_ref()
        .map(|m| m.listen_addr())
        .transpose()?;

    if addrs.is_empty()
        && !opts.disable_default_mixed_listener
        && tun_runtime.is_none()
        && tproxy_tcp_listeners.is_empty()
        && mtproto_listen.is_none()
        && state.load().port_forwarding.is_empty()
    {
        anyhow::bail!("no listen ports configured");
    }

    let tproxy_tcp_enabled = !tproxy_tcp_listeners.is_empty();
    let mut listener_tasks = JoinSet::new();
    let (tproxy_accepted_tx, mut tproxy_accepted_rx) = tokio::sync::mpsc::unbounded_channel();
    let proxy_auth = opts.proxy_auth.clone();
    let tcp_idle_timeout = opts.limits.tcp_idle_timeout;
    let udp_session_idle_timeout = opts.limits.udp_session_idle_timeout;
    plane
        .reconcile_live_listeners(
            addrs,
            mtproto_listen,
            state.load().port_forwarding.iter().cloned().collect(),
            plan.http_listener_authentication(),
        )
        .await?;
    let mut accepted_rx = accepted_rx;
    let mut port_forward_accepted_rx = port_forward_accepted_rx;
    for listener in tproxy_tcp_listeners {
        let sem = Arc::clone(&conn_sem);
        let tproxy_accepted_tx = tproxy_accepted_tx.clone();
        let readiness_guard = readiness.capture_guard();
        listener_tasks.spawn(async move {
            let _readiness_guard = readiness_guard;
            let mut err_count = 0_u32;
            loop {
                let (socket, peer) = match listener.accept().await {
                    Ok(value) => {
                        err_count = 0;
                        value
                    }
                    Err(error) => {
                        err_count += 1;
                        error!(error = %error, "TPROXY TCP accept failed");
                        if err_count >= 10 {
                            tokio::time::sleep(Duration::from_millis(500)).await;
                        }
                        continue;
                    }
                };
                let _ = socket.set_nodelay(true);
                let destination = match socket.local_addr() {
                    Ok(destination) if destination.is_ipv4() == peer.is_ipv4() => destination,
                    Ok(destination) => {
                        tracing::warn!(%peer, %destination, "dropping TPROXY TCP flow with mismatched address families");
                        continue;
                    }
                    Err(error) => {
                        tracing::warn!(%peer, %error, "cannot recover TPROXY TCP destination");
                        continue;
                    }
                };
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    tracing::warn!(%peer, %destination, "connection limit reached, dropping TPROXY TCP flow");
                    continue;
                };
                if tproxy_accepted_tx
                    .send(TproxyAcceptedConnection {
                        socket,
                        peer,
                        destination,
                        permit,
                    })
                    .is_err()
                {
                    return;
                }
            }
        });
    }
    drop(tproxy_accepted_tx);

    let mut connection_tasks = JoinSet::new();
    readiness.mark_serving();
    shutdown_source.mark_running(Arc::clone(&plane));
    plane.queue_script_event("engine-started", serde_json::json!({}));
    let script_task = tokio::spawn(crate::runtime::control::run_script_scheduler(Arc::clone(
        &plane,
    )));
    if let Err(error) = systemd.ready() {
        warn!(%error, "failed to notify systemd that the runtime is ready");
    }
    let signal = loop {
        tokio::select! {
            result = shutdown_source.recv() => break result?,
            () = stop_token.cancelled() => break ShutdownSignal::Requested,
            accepted = receive_explicit_connection(&mut accepted_rx, true) => {
                let Some(accepted) = accepted else {
                    anyhow::bail!("all data listeners stopped unexpectedly");
                };
                track_connection(
                    &mut connection_tasks,
                    accepted,
                    &state,
                    &conn_log,
                    &proxy_auth,
                    tcp_idle_timeout,
                    udp_session_idle_timeout,
                );
            }
            accepted = receive_tun_connection(&mut tun_runtime) => {
                let Some(accepted) = accepted else {
                    let cause = match tun_runtime.take() {
                        Some(runtime) => runtime.shutdown().await.err(),
                        None => None,
                    };
                    return Err(tun_stopped_error(cause));
                };
                track_tun_connection(
                    &mut connection_tasks,
                    accepted,
                    &state,
                    &conn_log,
                    tcp_idle_timeout,
                );
            }
            accepted = receive_tproxy_connection(&mut tproxy_accepted_rx, tproxy_tcp_enabled) => {
                let Some(accepted) = accepted else {
                    anyhow::bail!("Linux TPROXY TCP listener stopped unexpectedly");
                };
                track_tproxy_connection(
                    &mut connection_tasks,
                    accepted,
                    &state,
                    &conn_log,
                    tcp_idle_timeout,
                );
            }
            accepted = receive_port_forward_connection(&mut port_forward_accepted_rx, true) => {
                let Some(accepted) = accepted else {
                    anyhow::bail!("all TCP port forwarding listeners stopped unexpectedly");
                };
                track_port_forward_connection(
                    &mut connection_tasks,
                    accepted,
                    &state,
                    &conn_log,
                    tcp_idle_timeout,
                );
            }
            completed = connection_tasks.join_next(), if !connection_tasks.is_empty() => {
                if let Some(result) = completed {
                    log_connection_result(result);
                }
            }
        }
    };

    readiness.begin_shutdown();
    let (editor_shutdown_elapsed, editor_forced_shutdown) = {
        plane.extensions().close_all();
        let started = std::time::Instant::now();
        let forced = tokio::select! {
            biased;
            forced = shutdown_source.recv_force() => {
                let forced = forced?;
                warn!(signal = forced.as_str(), "editor test shutdown wait interrupted");
                Some(forced)
            }
            result = plane.extensions().shutdown_all(signal.grace_period(opts.limits.shutdown_deadline)) => {
                if let Err(error) = result {
                    warn!(%error, "editor test shutdown remains incomplete");
                }
                None
            }
        };
        (started.elapsed(), forced)
    };
    #[cfg(any(target_os = "macos", windows))]
    {
        if let Some(stop) = dynamic_tun_stop {
            stop.cancel();
        }
        if let Some(task) = dynamic_tun_task
            && let Err(error) = task.await.context("join engine TUN manager")?
        {
            warn!(%error, "engine TUN manager failed during shutdown");
        }
    }
    if let Err(error) = systemd.stopping() {
        warn!(%error, "failed to notify systemd that the runtime is stopping");
    }
    let signal_name = signal.as_str();
    let shutdown_grace = signal.grace_period(opts.limits.shutdown_deadline);
    let shutdown_grace = if editor_forced_shutdown.is_some() {
        Duration::ZERO
    } else {
        shutdown_grace.saturating_sub(editor_shutdown_elapsed)
    };
    info!(
        signal = signal_name,
        grace_seconds = shutdown_grace.as_secs_f64(),
        "shutdown signal received; stopping listeners"
    );
    let route_rollback = tun_route_cleanup.rollback();
    // Remove capture hooks before closing transparent listeners so new flows
    // are never diverted to a port that Spike no longer accepts.
    let tproxy_rollback = linux_tproxy_cleanup.rollback();
    if let Some(runtime) = tun_runtime.as_mut() {
        runtime.stop_accepting().await?;
    }
    if let Some(runtime) = tun_udp_runtime.as_mut() {
        runtime.stop_accepting().await?;
    }
    for runtime in &mut tproxy_udp_runtimes {
        runtime.stop_accepting().await?;
    }
    plane.stop_accepting_live_listeners().await;
    listener_tasks.abort_all();
    while listener_tasks.join_next().await.is_some() {}
    control_tasks.abort_all();
    while control_tasks.join_next().await.is_some() {}
    let mut background_tasks = vec![
        provider_refresh_task,
        managed_profile_task,
        group_runtime_task,
        script_task,
        network_change_task,
        traffic_rate_task,
        tailscale_auth_warning_task,
        signal_reload_task,
    ];
    if let Some(task) = profile_watch_task {
        background_tasks.push(task);
    }
    for task in &background_tasks {
        task.abort();
    }
    for task in background_tasks {
        let _ = task.await;
    }
    while let Ok(accepted) = accepted_rx.try_recv() {
        track_connection(
            &mut connection_tasks,
            accepted,
            &state,
            &conn_log,
            &proxy_auth,
            tcp_idle_timeout,
            udp_session_idle_timeout,
        );
    }
    if let Some(runtime) = tun_runtime.as_mut() {
        while let Ok(accepted) = runtime.try_recv() {
            track_tun_connection(
                &mut connection_tasks,
                accepted,
                &state,
                &conn_log,
                tcp_idle_timeout,
            );
        }
    }
    while let Ok(accepted) = tproxy_accepted_rx.try_recv() {
        track_tproxy_connection(
            &mut connection_tasks,
            accepted,
            &state,
            &conn_log,
            tcp_idle_timeout,
        );
    }
    while let Ok(accepted) = port_forward_accepted_rx.try_recv() {
        track_port_forward_connection(
            &mut connection_tasks,
            accepted,
            &state,
            &conn_log,
            tcp_idle_timeout,
        );
    }

    shutdown_connections(
        &mut connection_tasks,
        &conn_log,
        signal_name,
        shutdown_grace,
        async {
            if let Some(forced) = editor_forced_shutdown {
                return Ok(forced);
            }
            shutdown_source.recv_force().await
        },
    )
    .await?;
    conn_log
        .runtime_metrics()
        .flush_traffic_history(crate::runtime::stats::unix_time_millis())
        .await;
    crate::runtime::outbound::external::shutdown_processes();
    crate::runtime::outbound::tailscale::shutdown_sessions();
    if let Some(runtime) = tun_udp_runtime {
        runtime.shutdown().await?;
    }
    if let Some(runtime) = tun_runtime {
        runtime.shutdown().await?;
    }
    for runtime in tproxy_udp_runtimes {
        runtime.shutdown().await?;
    }
    if let Err(error) = plane.flush_group_runtime_state().await {
        warn!(%error, "final group runtime state flush failed");
    }
    if let Err(error) = plane.flush_fake_ip_state().await {
        warn!(%error, "final fake-IP state flush failed");
    }
    drop(plane);
    drop(state);
    route_rollback?;
    tproxy_rollback?;
    Ok(())
}

/// Ends the connections left once the listeners close: those idle for
/// [`SHUTDOWN_IDLE_THRESHOLD`] are cancelled at once, and the rest get until
/// `deadline`, or a forced shutdown, to finish before they are aborted. Both
/// steps are logged, the classes before the drain starts, under the engine's
/// target.
async fn shutdown_connections<F>(
    tasks: &mut JoinSet<()>,
    conn_log: &ConnectionLog,
    signal_name: &str,
    deadline: Duration,
    force_shutdown: F,
) -> Result<DrainStats>
where
    F: Future<Output = Result<ShutdownSignal>>,
{
    let active = tasks.len();
    let connections = conn_log
        .cancel_idle_for_shutdown(SHUTDOWN_IDLE_THRESHOLD)
        .await;
    info!(
        signal = signal_name,
        live = connections.live,
        idle = connections.idle,
        recently_active = connections.recently_active,
        untracked = active.saturating_sub(connections.live),
        cancelled_idle = connections.cancelled_idle,
        idle_threshold_ms = SHUTDOWN_IDLE_THRESHOLD.as_millis(),
        "shutdown connection classes"
    );
    let stats = drain_connection_tasks(tasks, deadline, force_shutdown).await?;
    info!(
        signal = signal_name,
        active,
        drained = stats.drained,
        aborted = stats.aborted,
        forced = stats.forced_by.is_some(),
        forced_by = stats.forced_by.map(ShutdownSignal::as_str),
        deadline_seconds = deadline.as_secs_f64(),
        "shutdown connection drain complete"
    );
    Ok(stats)
}

fn dashboard_assets_for_plan(
    control_port: Option<u16>,
    web_dashboard: bool,
    dashboard_assets: Option<DashboardAssets>,
) -> Result<Option<DashboardAssets>> {
    let web_dashboard = control_port.is_some() && web_dashboard;
    ensure!(
        !web_dashboard || dashboard_assets.is_some(),
        "http-api-web-dashboard is enabled but no application dashboard assets were provided"
    );
    Ok(web_dashboard.then_some(dashboard_assets).flatten())
}

/// Shared runtime state a dynamically attached TUN device runs against.
#[cfg(any(target_os = "macos", windows))]
struct DynamicTunContext {
    plane: Arc<ControlPlane>,
    state: Arc<ArcSwap<RuntimeSnapshot>>,
    conn_log: Arc<ConnectionLog>,
    semaphore: Arc<tokio::sync::Semaphore>,
    readiness: Arc<RuntimeReadiness>,
    gateway_policy: GatewayConfig,
    tcp_idle_timeout: Duration,
    udp_idle_timeout: Duration,
}

#[cfg(any(target_os = "macos", windows))]
async fn run_dynamic_tun_manager(
    mut requests: mpsc::UnboundedReceiver<DynamicTunRequest>,
    context: DynamicTunContext,
    stop: CancellationToken,
) -> Result<()> {
    let DynamicTunContext {
        plane,
        state,
        conn_log,
        readiness,
        tcp_idle_timeout,
        ..
    } = &context;
    let tcp_idle_timeout = *tcp_idle_timeout;
    let mut tcp: Option<TunTcpRuntime> = None;
    let mut udp: Option<TunUdpRuntime> = None;
    let mut dns_registration: Option<crate::runtime::dns::CaptureDnsRegistration> = None;
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = stop.cancelled() => break,
            request = requests.recv() => match request {
                Some(DynamicTunRequest::Attach { descriptor, plan, raw_ip, reply }) => {
                    let result = if tcp.is_some() {
                        Err(anyhow::anyhow!("managed TUN is already attached"))
                    } else {
                        start_dynamic_tun(descriptor, plan, raw_ip, &context).await.map(|(next_tcp, next_udp, registration)| {
                            tcp = Some(next_tcp);
                            udp = Some(next_udp);
                            dns_registration = Some(registration);
                        })
                    };
                    let _ = reply.send(result);
                }
                Some(DynamicTunRequest::Detach { reply }) => {
                    let result = if tcp.is_some() {
                        plane.set_embedded_tun_gateway(None).await
                    } else {
                        Ok(())
                    };
                    let result = match result {
                        Ok(()) => {
                            let shutdown = stop_dynamic_tun(&mut tcp, &mut udp, readiness).await;
                            dns_registration = None;
                            connections.abort_all();
                            while connections.join_next().await.is_some() {}
                            shutdown
                        }
                        Err(error) => Err(error),
                    };
                    let _ = reply.send(result);
                }
                None => break,
            },
            accepted = receive_tun_connection(&mut tcp) => {
                let Some(accepted) = accepted else {
                    let _ = plane.set_embedded_tun_gateway(None).await;
                    let cause = match tcp.take() {
                        Some(runtime) => runtime.shutdown().await.err(),
                        None => None,
                    };
                    let _ = stop_dynamic_tun(&mut tcp, &mut udp, readiness).await;
                    plane.report_tun_stopped(cause.as_ref());
                    dns_registration = None;
                    connections.abort_all();
                    while connections.join_next().await.is_some() {}
                    continue;
                };
                track_tun_connection(
                    &mut connections, accepted, state, conn_log, tcp_idle_timeout,
                );
            }
            completed = connections.join_next(), if !connections.is_empty() => {
                if let Some(result) = completed {
                    log_connection_result(result);
                }
            }
        }
    }
    let shutdown = stop_dynamic_tun(&mut tcp, &mut udp, readiness).await;
    drop(dns_registration);
    connections.abort_all();
    while connections.join_next().await.is_some() {}
    shutdown
}

#[cfg(any(target_os = "macos", windows))]
async fn start_dynamic_tun(
    descriptor: ManagedTunHandle,
    plan: crate::runtime::EmbeddedTunPlan,
    raw_ip: bool,
    context: &DynamicTunContext,
) -> Result<(
    TunTcpRuntime,
    TunUdpRuntime,
    crate::runtime::dns::CaptureDnsRegistration,
)> {
    let DynamicTunContext {
        plane,
        state,
        conn_log,
        semaphore,
        readiness,
        gateway_policy,
        udp_idle_timeout,
        ..
    } = context;
    let udp_idle_timeout = *udp_idle_timeout;
    let config = plan.device_config()?;
    let binding =
        crate::runtime::outbound::InterfaceBinding::new(&plan.physical_interface, false, false)?;
    let capture_dns = Arc::new(crate::runtime::dns::CaptureDnsContext::capture(binding).await?);
    let registration =
        crate::runtime::dns::CaptureDnsRegistration::register(Arc::clone(&capture_dns))?;
    let gateway = GatewayRuntimeConfig::new(
        gateway_policy.clone(),
        std::iter::once(config.ipv4_address.address().into())
            .chain(config.ipv6_address.map(|address| address.address().into())),
    )
    .with_tun(Some(config.clone()))
    .with_outbound_interface(Some(binding))
    .with_helper_tun_plan(Some(plan))
    .with_capture_dns(Some(capture_dns));
    #[cfg(target_os = "macos")]
    let device = if raw_ip {
        TunDevice::adopt_packet_socket(config, descriptor)?
    } else {
        TunDevice::adopt_utun(config, descriptor)?
    };
    #[cfg(windows)]
    let device = {
        anyhow::ensure!(raw_ip, "a Windows packet pipe carries raw IP packets");
        TunDevice::adopt_packet_pipe(config, descriptor)?
    };
    readiness.set_expected_capture(2);
    let mut tcp = match TunTcpRuntime::start(
        device,
        Arc::clone(semaphore),
        Arc::clone(state),
        readiness.capture_guard(),
        conn_log.runtime_metrics(),
        #[cfg(target_os = "macos")]
        Some(binding),
    ) {
        Ok(tcp) => tcp,
        Err(error) => {
            readiness.set_expected_capture(0);
            return Err(error);
        }
    };
    let udp_io = match tcp.take_udp_io() {
        Ok(io) => io,
        Err(error) => {
            let _ = tcp.shutdown().await;
            readiness.set_expected_capture(0);
            return Err(error);
        }
    };
    let mut udp = TunUdpRuntime::start(
        udp_io,
        Arc::clone(state),
        Arc::clone(conn_log),
        Arc::clone(semaphore),
        udp_idle_timeout,
        readiness.capture_guard(),
    );
    if let Err(error) = plane.set_embedded_tun_gateway(Some(gateway)).await {
        let _ = udp.stop_accepting().await;
        let _ = tcp.stop_accepting().await;
        let _ = udp.shutdown().await;
        let _ = tcp.shutdown().await;
        readiness.set_expected_capture(0);
        return Err(error);
    }
    Ok((tcp, udp, registration))
}

#[cfg(any(target_os = "macos", windows))]
async fn stop_dynamic_tun(
    tcp: &mut Option<TunTcpRuntime>,
    udp: &mut Option<TunUdpRuntime>,
    readiness: &RuntimeReadiness,
) -> Result<()> {
    let mut first_error = None;
    if let Some(runtime) = tcp.as_mut()
        && let Err(error) = runtime.stop_accepting().await
    {
        first_error = Some(error);
    }
    if let Some(runtime) = udp.as_mut()
        && let Err(error) = runtime.stop_accepting().await
    {
        first_error.get_or_insert(error);
    }
    if let Some(runtime) = udp.take()
        && let Err(error) = runtime.shutdown().await
    {
        first_error.get_or_insert(error);
    }
    if let Some(runtime) = tcp.take()
        && let Err(error) = runtime.shutdown().await
    {
        first_error.get_or_insert(error);
    }
    readiness.set_expected_capture(0);
    first_error.map_or(Ok(()), Err)
}

fn capture_outbound_interface(
    auto_route: bool,
) -> Result<Option<crate::runtime::outbound::InterfaceBinding>> {
    #[cfg(target_os = "macos")]
    {
        if !auto_route {
            return Ok(None);
        }
        let interface = crate::runtime::network::default_route_interface()
            .context("detect physical interface before enabling macOS TUN auto-route")?;
        ensure!(
            !interface.starts_with("utun"),
            "physical interface is a utun"
        );
        crate::runtime::outbound::InterfaceBinding::new(&interface, false, true)
            .map(Some)
            .context("configure macOS TUN outbound interface binding")
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = auto_route;
        Ok(None)
    }
}

fn active_capture_ipv6(
    tun: Option<&TunDeviceConfig>,
    tproxy: Option<&crate::runtime::TproxyPlan>,
) -> Option<bool> {
    tun.map(|device| device.ipv6_address.is_some())
        .or_else(|| tproxy.map(|plan| plan.ipv6_enabled))
}

fn compile_runtime_tproxy_plan(
    profile: &crate::profile::Profile,
    profile_path: &std::path::Path,
    config: TproxyConfig,
    gateway: &crate::runtime::GatewayPlan,
    effective_uid: u32,
) -> Result<crate::runtime::TproxyPlan> {
    let report = TproxyPlanReport::compile(profile, profile_path, config, gateway, effective_uid);
    let issues = report
        .issues
        .iter()
        .map(|issue| {
            format!(
                "{} line {} value {:?}: {}",
                issue.key, issue.line, issue.value, issue.message
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    report
        .plan
        .with_context(|| format!("cannot start invalid Linux TPROXY plan: {issues}"))
}

mod connections;
use connections::*;

#[cfg(test)]
mod tests;
