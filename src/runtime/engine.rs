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

/// Recovery guidance shown when the virtual network interface stops
/// accepting packets.
pub const TUN_STOPPED_RECOVERY: &str =
    "Turn enhanced mode off and on again; if it keeps happening, restart Spike.";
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
        info!(
            forwarding = gateway.plan().forwarding_enabled,
            interfaces = %gateway.plan().interfaces.join(","),
            client_restriction = gateway.plan().client_restriction.as_str(),
            client_cidrs = %gateway.plan().client_cidrs.join(","),
            "transparent gateway policy active"
        );
    }
    snapshot::log_selection_warnings(&snap);
    snap.general
        .log_deferred(opts.routes.is_some() || opts.tproxy.is_some());
    info!(
        revision = snap.revision,
        groups = snap.engine.table().groups.len(),
        leaves = snap.engine.table().leaves.len(),
        rules = snap.router.rule_count(),
        geoip = snap.geoip.loaded(),
        dns_servers = snap.dns.config().servers.len(),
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
            compile_runtime_tproxy_plan(
                &snap.profile,
                &opts.profile,
                config,
                gateway
                    .context("Linux TPROXY startup lost its gateway policy")?
                    .plan(),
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
                #[cfg(not(target_os = "macos"))]
                {
                    let _ = (config, descriptor);
                    anyhow::bail!(
                        "adopting a helper-managed TUN descriptor is only supported on macOS"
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
    let tun_routes = match (opts.routes, active_tun_config) {
        (Some(config), Some(tun)) => Some(Arc::new(StdMutex::new(TunRouteManager::activate(
            &opts.profile,
            &opts.directories.state_dir,
            &state.load().profile,
            tun,
            config,
            state
                .load()
                .gateway
                .as_ref()
                .context("TUN auto-route lost its gateway policy")?
                .plan(),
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
                state
                    .load()
                    .gateway
                    .as_ref()
                    .context("Linux TPROXY manager lost its gateway policy")?
                    .plan(),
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
        Arc::clone(&state),
        Arc::clone(&conn_log),
        opts.directories.clone(),
        stores,
        Arc::clone(&events),
        TransparentControl::new(tun_routes, linux_tproxy, gateway_config, reload_config),
        Arc::clone(&readiness),
        live_listeners,
        log_filter,
        !cli_log_override,
        stop_token.clone(),
        embedded_host,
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
                let task = tokio::spawn(run_dynamic_tun_manager(
                    requests,
                    Arc::clone(&plane),
                    Arc::clone(&state),
                    Arc::clone(&conn_log),
                    Arc::clone(&conn_sem),
                    Arc::clone(&readiness),
                    opts.gateway.clone(),
                    opts.limits.tcp_idle_timeout,
                    opts.limits.udp_session_idle_timeout,
                    stop.clone(),
                ));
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
    if plan.api_port.is_some() {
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

    // Optional file watcher
    let profile_watch_task = if opts.profile_watch {
        let plane_w = Arc::clone(&plane);
        let path = opts.profile.clone();
        Some(tokio::spawn(async move {
            if let Err(e) = watch_profile(path, plane_w).await {
                tracing::debug!(error = %e, "profile watcher stopped");
            }
        }))
    } else {
        None
    };

    // MTProto (Telegram MTProxy) listen addr from current snapshot.
    let mtproto_listen = state
        .load()
        .mtproto
        .as_ref()
        .map(|m| m.config.listen_addr())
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
    {
        let mut live = plane.listeners.lock().await;
        live.reconcile_with_http_auth(
            addrs,
            mtproto_listen,
            state.load().port_forwarding.iter().cloned().collect(),
            plan.http_listener_authentication(),
        )
        .await?;
    }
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
    {
        let mut live = plane.listeners.lock().await;
        live.stop_accepting().await;
    }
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

    let active = connection_tasks.len();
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
    let stats = drain_connection_tasks(&mut connection_tasks, shutdown_grace, async {
        if let Some(forced) = editor_forced_shutdown {
            return Ok(forced);
        }
        shutdown_source.recv_force().await
    })
    .await?;
    info!(
        signal = signal_name,
        active,
        drained = stats.drained,
        aborted = stats.aborted,
        forced = stats.forced_by.is_some(),
        forced_by = stats.forced_by.map(ShutdownSignal::as_str),
        deadline_seconds = shutdown_grace.as_secs_f64(),
        "shutdown connection drain complete"
    );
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

#[cfg(any(target_os = "macos", windows))]
#[allow(clippy::too_many_arguments)]
async fn run_dynamic_tun_manager(
    mut requests: mpsc::UnboundedReceiver<DynamicTunRequest>,
    plane: Arc<ControlPlane>,
    state: Arc<ArcSwap<RuntimeSnapshot>>,
    conn_log: Arc<ConnectionLog>,
    semaphore: Arc<tokio::sync::Semaphore>,
    readiness: Arc<RuntimeReadiness>,
    gateway_policy: GatewayConfig,
    tcp_idle_timeout: Duration,
    udp_idle_timeout: Duration,
    stop: CancellationToken,
) -> Result<()> {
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
                        start_dynamic_tun(
                            descriptor, plan, raw_ip, &plane, &state, &conn_log, &semaphore,
                            &readiness, &gateway_policy, udp_idle_timeout,
                        ).await.map(|(next_tcp, next_udp, registration)| {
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
                            let shutdown = stop_dynamic_tun(&mut tcp, &mut udp, &readiness).await;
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
                    let _ = stop_dynamic_tun(&mut tcp, &mut udp, &readiness).await;
                    plane.report_tun_stopped(cause.as_ref());
                    dns_registration = None;
                    connections.abort_all();
                    while connections.join_next().await.is_some() {}
                    continue;
                };
                track_tun_connection(
                    &mut connections, accepted, &state, &conn_log, tcp_idle_timeout,
                );
            }
            completed = connections.join_next(), if !connections.is_empty() => {
                if let Some(result) = completed {
                    log_connection_result(result);
                }
            }
        }
    }
    let shutdown = stop_dynamic_tun(&mut tcp, &mut udp, &readiness).await;
    drop(dns_registration);
    connections.abort_all();
    while connections.join_next().await.is_some() {}
    shutdown
}

#[cfg(any(target_os = "macos", windows))]
#[allow(clippy::too_many_arguments)]
async fn start_dynamic_tun(
    descriptor: ManagedTunHandle,
    plan: crate::runtime::EmbeddedTunPlan,
    raw_ip: bool,
    plane: &Arc<ControlPlane>,
    state: &Arc<ArcSwap<RuntimeSnapshot>>,
    conn_log: &Arc<ConnectionLog>,
    semaphore: &Arc<tokio::sync::Semaphore>,
    readiness: &Arc<RuntimeReadiness>,
    gateway_policy: &GatewayConfig,
    udp_idle_timeout: Duration,
) -> Result<(
    TunTcpRuntime,
    TunUdpRuntime,
    crate::runtime::dns::CaptureDnsRegistration,
)> {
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

async fn receive_explicit_connection(
    accepted: &mut tokio::sync::mpsc::UnboundedReceiver<AcceptedConnection>,
    enabled: bool,
) -> Option<AcceptedConnection> {
    if enabled {
        accepted.recv().await
    } else {
        std::future::pending().await
    }
}

fn tun_stopped_error(cause: Option<anyhow::Error>) -> anyhow::Error {
    let message = "virtual network interface stopped accepting packets; restart Spike to recover";
    match cause {
        Some(cause) => cause.context(message),
        None => anyhow::anyhow!(message),
    }
}

async fn receive_tun_connection(
    runtime: &mut Option<TunTcpRuntime>,
) -> Option<TunAcceptedConnection> {
    match runtime {
        Some(runtime) => runtime.recv().await,
        None => std::future::pending().await,
    }
}

async fn receive_tproxy_connection(
    accepted: &mut tokio::sync::mpsc::UnboundedReceiver<TproxyAcceptedConnection>,
    enabled: bool,
) -> Option<TproxyAcceptedConnection> {
    if enabled {
        accepted.recv().await
    } else {
        std::future::pending().await
    }
}

async fn receive_port_forward_connection(
    accepted: &mut tokio::sync::mpsc::UnboundedReceiver<PortForwardAcceptedConnection>,
    enabled: bool,
) -> Option<PortForwardAcceptedConnection> {
    if enabled {
        accepted.recv().await
    } else {
        std::future::pending().await
    }
}

fn local_process_for_error_log(
    process: &crate::runtime::process::ProcessMetadata,
) -> Option<(u32, String)> {
    const MAX_LOGGED_CHARACTERS: usize = 256;

    let pid = process.pid?;
    let command = process.path.as_deref().or(process.name.as_deref())?;
    let mut escaped = String::new();
    for (index, character) in command.chars().enumerate() {
        if index == MAX_LOGGED_CHARACTERS {
            escaped.push_str("...");
            break;
        }
        escaped.extend(character.escape_default());
    }
    Some((pid, escaped))
}

#[cfg(test)]
#[test]
fn local_process_error_log_uses_an_escaped_executable_path() {
    let process = crate::runtime::process::ProcessMetadata {
        pid: Some(42),
        name: Some("fallback-name".into()),
        path: Some("/tmp/mock\ncommand".into()),
        lookup: "matched".into(),
        ..Default::default()
    };

    assert_eq!(
        local_process_for_error_log(&process),
        Some((42, "/tmp/mock\\ncommand".into()))
    );
    assert_eq!(
        local_process_for_error_log(&crate::runtime::process::ProcessMetadata {
            name: Some("remote-client".into()),
            lookup: "forwarded".into(),
            ..Default::default()
        }),
        None
    );
}

fn track_connection(
    tasks: &mut JoinSet<()>,
    accepted: AcceptedConnection,
    state: &Arc<ArcSwap<RuntimeSnapshot>>,
    conn_log: &Arc<ConnectionLog>,
    proxy_auth: &Option<ProxyAuth>,
    tcp_idle_timeout: Duration,
    udp_session_idle_timeout: Duration,
) {
    let state = Arc::clone(state);
    let conn_log = Arc::clone(conn_log);
    let proxy_auth = proxy_auth.clone();
    // Use an ERROR-level span so warning/error-only filters retain the span.
    // Route fields start empty and are recorded once after matching; seeding
    // placeholder values would make the text formatter append duplicate keys.
    let span = tracing::error_span!(
        "data_plane",
        connection = tracing::field::Empty,
        host = tracing::field::Empty,
        chain = tracing::field::Empty,
        rule = tracing::field::Empty
    );
    tasks.spawn(
        async move {
            let AcceptedConnection {
                socket,
                peer,
                kind,
                http_auth,
                permit,
            } = accepted;
            let proxy_auth = proxy_auth.or(http_auth);
            let _permit = permit;
            let snap = state.load_full();
            let allowed = if kind.starts_with("wifi-") {
                snap.general.allow_wifi_client(peer)
            } else {
                snap.general.allow_client(peer)
            };
            if !allowed {
                tracing::warn!(%peer, listener = %kind, "reject non-LAN client");
                return;
            }
            if kind == "mtproto" {
                let Some(mtproto) = snap.mtproto.clone() else {
                    tracing::warn!(%peer, "MTProto connection but no [MTProto] config in snapshot");
                    return;
                };
                let local = socket.local_addr().unwrap_or(peer);
                let process = snap
                    .process_metadata
                    .resolve_peer_for_routing(
                        snap.router.observes_process(),
                        crate::runtime::process::TransportProtocol::Tcp,
                        peer,
                        local,
                    )
                    .await;
                if let Err(e) = crate::runtime::inbound::mtproto::handle_connection(
                    socket,
                    peer,
                    mtproto,
                    Arc::clone(&snap.router),
                    Arc::clone(&snap.engine),
                    conn_log,
                    Arc::clone(&snap.general),
                    Arc::clone(&snap.dns),
                    Arc::clone(&snap.geoip),
                    tcp_idle_timeout,
                    process,
                )
                .await
                {
                    error!(%peer, error = %format_args!("{e:#}"), "MTProto connection error");
                }
                return;
            }
            let local = socket.local_addr().unwrap_or(peer);
            let process = snap
                .process_metadata
                .resolve_peer_for_routing(
                    snap.router.observes_process(),
                    crate::runtime::process::TransportProtocol::Tcp,
                    peer,
                    local,
                )
                .await;
            let error_process = process.clone();
            if let Err(e) = inbound::handle_connection(
                socket,
                peer,
                Arc::clone(&snap.router),
                Arc::clone(&snap.engine),
                conn_log,
                Arc::clone(&snap.general),
                Arc::clone(&snap.dns),
                Arc::clone(&snap.geoip),
                &kind,
                proxy_auth,
                tcp_idle_timeout,
                udp_session_idle_timeout,
                Arc::clone(&snap.http_inspect),
                process,
            )
            .await
            {
                if let Some((process_pid, process_cmd)) =
                    local_process_for_error_log(error_process.current())
                {
                    error!(
                        %peer,
                        %local,
                        listener = %kind,
                        process_pid,
                        %process_cmd,
                        error = %format_args!("{e:#}"),
                        "connection error"
                    );
                } else {
                    error!(
                        %peer,
                        %local,
                        listener = %kind,
                        error = %format_args!("{e:#}"),
                        "connection error"
                    );
                }
            }
        }
        .instrument(span),
    );
}

fn track_port_forward_connection(
    tasks: &mut JoinSet<()>,
    accepted: PortForwardAcceptedConnection,
    state: &Arc<ArcSwap<RuntimeSnapshot>>,
    conn_log: &Arc<ConnectionLog>,
    tcp_idle_timeout: Duration,
) {
    let state = Arc::clone(state);
    let conn_log = Arc::clone(conn_log);
    let span = tracing::error_span!(
        "data_plane",
        connection = tracing::field::Empty,
        host = tracing::field::Empty,
        chain = tracing::field::Empty,
        rule = tracing::field::Empty
    );
    tasks.spawn(
        async move {
            let PortForwardAcceptedConnection {
                socket,
                peer,
                config,
                permit,
            } = accepted;
            let _permit = permit;
            let snap = state.load_full();
            let local = socket.local_addr().unwrap_or(peer);
            let process = snap
                .process_metadata
                .resolve_peer_for_routing(
                    snap.router.observes_process(),
                    crate::runtime::process::TransportProtocol::Tcp,
                    peer,
                    local,
                )
                .await;
            if let Err(error) = inbound::port_forwarding::handle_connection(
                socket,
                peer,
                config,
                Arc::clone(&snap.router),
                Arc::clone(&snap.engine),
                conn_log,
                Arc::clone(&snap.general),
                Arc::clone(&snap.dns),
                Arc::clone(&snap.geoip),
                tcp_idle_timeout,
                process,
            )
            .await
            {
                error!(%peer, error = %format_args!("{error:#}"), "TCP port forward error");
            }
        }
        .instrument(span),
    );
}

fn track_tun_connection(
    tasks: &mut JoinSet<()>,
    accepted: TunAcceptedConnection,
    state: &Arc<ArcSwap<RuntimeSnapshot>>,
    conn_log: &Arc<ConnectionLog>,
    tcp_idle_timeout: Duration,
) {
    let state = Arc::clone(state);
    let conn_log = Arc::clone(conn_log);
    let span = tracing::error_span!(
        "data_plane",
        connection = tracing::field::Empty,
        host = tracing::field::Empty,
        chain = tracing::field::Empty,
        rule = tracing::field::Empty
    );
    tasks.spawn(
        async move {
            let TunAcceptedConnection {
                stream,
                source,
                destination,
                permit,
            } = accepted;
            let _permit = permit;
            let snap = state.load_full();
            let Some(gateway) = snap.gateway.clone() else {
                error!(%source, %destination, "TUN flow has no gateway policy");
                return;
            };
            if is_tun_loopback_test_target(destination) {
                let result = match gateway.authorize(source, destination, "TUN") {
                    Ok(scope) => {
                        relay_tun_loopback_test(stream, source, destination, scope, tcp_idle_timeout)
                            .await
                    }
                    Err(error) => Err(error),
                };
                if let Err(error) = result {
                    warn!(peer = %source, target = %destination, error = %format_args!("{error:#}"), "TUN loopback test connection error");
                }
                return;
            }
            if let Err(error) = handle_transparent_tcp(
                stream,
                source,
                destination,
                Arc::clone(&snap.router),
                Arc::clone(&snap.engine),
                conn_log,
                Arc::clone(&snap.general),
                Arc::clone(&snap.dns),
                Arc::clone(&snap.geoip),
                Arc::clone(&snap.process_metadata),
                Arc::clone(&snap.client_metadata),
                Arc::clone(&snap.devices),
                gateway,
                Arc::clone(&snap.http_inspect),
                tcp_idle_timeout,
                "tun-tcp",
                "tun-dns-tcp",
                "TUN",
            )
            .await
            {
                error!(peer = %source, target = %destination, error = %format_args!("{error:#}"), "TUN TCP connection error");
            }
        }
        .instrument(span),
    );
}

/// TUN destination reserved for loopback throughput tests, such as an iPerf
/// client on this device measuring the TUN path against a server on
/// `127.0.0.1`. TCP flows to it from this device go DIRECT to `127.0.0.1` on
/// the same port, without rule matching, connection records or traffic
/// statistics. Forwarded clients are refused so other devices cannot reach
/// this host's loopback services.
const TUN_LOOPBACK_TEST_ADDRESS: std::net::Ipv4Addr = std::net::Ipv4Addr::new(198, 18, 0, 201);
const TUN_LOOPBACK_TEST_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

fn is_tun_loopback_test_target(destination: SocketAddr) -> bool {
    match destination.ip() {
        std::net::IpAddr::V4(address) => address == TUN_LOOPBACK_TEST_ADDRESS,
        std::net::IpAddr::V6(address) => {
            address.to_ipv4_mapped() == Some(TUN_LOOPBACK_TEST_ADDRESS)
        }
    }
}

async fn relay_tun_loopback_test<S>(
    client: S,
    source: SocketAddr,
    destination: SocketAddr,
    scope: crate::runtime::capture::gateway::GatewayClientScope,
    tcp_idle_timeout: Duration,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    ensure!(
        scope == crate::runtime::capture::gateway::GatewayClientScope::Local,
        "TUN loopback test address {destination} only accepts connections from this device, not {source}"
    );
    let target = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, destination.port()));
    let remote = tokio::time::timeout(
        TUN_LOOPBACK_TEST_CONNECT_TIMEOUT,
        TcpStream::connect(target),
    )
    .await
    .with_context(|| format!("connect to loopback test target {target} timed out"))?
    .with_context(|| format!("connect to loopback test target {target}"))?;
    debug!(%source, %destination, %target, "TUN loopback test flow");
    let (activity, idle) = inbound::ConnectionActivity::channel();
    let client = inbound::ActivityStream::new(client, activity.clone());
    let remote = inbound::ActivityStream::remote(remote, activity);
    inbound::enforce_idle_timeout(
        crate::runtime::relay::relay(client, remote),
        idle,
        tcp_idle_timeout,
    )
    .await
}

fn track_tproxy_connection(
    tasks: &mut JoinSet<()>,
    accepted: TproxyAcceptedConnection,
    state: &Arc<ArcSwap<RuntimeSnapshot>>,
    conn_log: &Arc<ConnectionLog>,
    tcp_idle_timeout: Duration,
) {
    let state = Arc::clone(state);
    let conn_log = Arc::clone(conn_log);
    let span = tracing::error_span!(
        "data_plane",
        connection = tracing::field::Empty,
        host = tracing::field::Empty,
        chain = tracing::field::Empty,
        rule = tracing::field::Empty
    );
    tasks.spawn(
        async move {
            let TproxyAcceptedConnection {
                socket,
                peer,
                destination,
                permit,
            } = accepted;
            let _permit = permit;
            let snap = state.load_full();
            let Some(gateway) = snap.gateway.clone() else {
                error!(%peer, target = %destination, "TPROXY flow has no gateway policy");
                return;
            };
            let socket = conn_log
                .runtime_metrics()
                .tcp_traffic_context()
                .meter(socket);
            if let Err(error) = handle_transparent_tcp(
                socket,
                peer,
                destination,
                Arc::clone(&snap.router),
                Arc::clone(&snap.engine),
                conn_log,
                Arc::clone(&snap.general),
                Arc::clone(&snap.dns),
                Arc::clone(&snap.geoip),
                Arc::clone(&snap.process_metadata),
                Arc::clone(&snap.client_metadata),
                Arc::clone(&snap.devices),
                gateway,
                Arc::clone(&snap.http_inspect),
                tcp_idle_timeout,
                "tproxy-tcp",
                "tproxy-dns-tcp",
                "TPROXY",
            )
            .await
            {
                error!(%peer, target = %destination, error = %format_args!("{error:#}"), "TPROXY TCP connection error");
            }
        }
        .instrument(span),
    );
}

/// Fills routing metadata from a transparent TCP sniff (`PROTOCOL`, TLS SNI,
/// HTTP Host and URL) and returns the first HTTP request's method and URL.
fn apply_sniffed_request(
    meta: &mut crate::runtime::router::RequestMeta,
    sniffed: Option<&crate::runtime::http_inspect::InspectHint>,
) -> Option<(String, String)> {
    use crate::runtime::http_inspect::InspectHint;
    meta.protocol = Some(sniffed.map_or("TCP", InspectHint::protocol).into());
    match sniffed? {
        InspectHint::Tls { sni, .. } => {
            meta.tls_sni = sni.clone();
            None
        }
        InspectHint::Http { host, prefix } => {
            meta.http_host = host.clone();
            let request = crate::runtime::http_inspect::http_request_url(
                prefix,
                host.as_deref().unwrap_or(&meta.host),
                meta.port,
            );
            meta.url = request.as_ref().map(|(_, url)| url.clone());
            request
        }
        InspectHint::Unknown { .. } => None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_transparent_tcp<S>(
    client: S,
    source: SocketAddr,
    destination: SocketAddr,
    router: Arc<crate::runtime::router::Router>,
    engine: Arc<crate::runtime::group::PolicyEngine>,
    conn_log: Arc<ConnectionLog>,
    general: Arc<crate::runtime::general::GeneralSettings>,
    dns: Arc<crate::runtime::dns::DnsResolver>,
    geoip: Arc<crate::runtime::geoip::GeoDb>,
    process_resolver: Arc<crate::runtime::process::ProcessMetadataResolver>,
    client_resolver: Arc<crate::runtime::client_metadata::ClientMetadataResolver>,
    devices: Arc<crate::runtime::device::DeviceRegistry>,
    gateway: Arc<crate::runtime::capture::gateway::GatewayRuntimePolicy>,
    http_inspect: Arc<crate::runtime::http_inspect::HttpInspectConfig>,
    tcp_idle_timeout: Duration,
    kind: &'static str,
    dns_kind: &'static str,
    capture: &'static str,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let client_scope = gateway.authorize(source, destination, capture)?;
    tracing::debug!(
        %source,
        %destination,
        capture,
        client_scope = client_scope.as_str(),
        "transparent client accepted"
    );
    handle_scoped_transparent_tcp(
        client,
        source,
        destination,
        router,
        engine,
        conn_log,
        general,
        dns,
        geoip,
        process_resolver,
        client_resolver,
        devices,
        gateway.plan().interfaces.clone(),
        client_scope,
        http_inspect,
        tcp_idle_timeout,
        kind,
        dns_kind,
        capture,
    )
    .await
}

/// Route one authorized transparent TCP flow: DNS hijack, sniffing, rule
/// matching, MITM, and the relay to the selected policy.
#[allow(clippy::too_many_arguments)]
async fn handle_scoped_transparent_tcp<S>(
    client: S,
    source: SocketAddr,
    destination: SocketAddr,
    router: Arc<crate::runtime::router::Router>,
    engine: Arc<crate::runtime::group::PolicyEngine>,
    conn_log: Arc<ConnectionLog>,
    general: Arc<crate::runtime::general::GeneralSettings>,
    dns: Arc<crate::runtime::dns::DnsResolver>,
    geoip: Arc<crate::runtime::geoip::GeoDb>,
    process_resolver: Arc<crate::runtime::process::ProcessMetadataResolver>,
    client_resolver: Arc<crate::runtime::client_metadata::ClientMetadataResolver>,
    devices: Arc<crate::runtime::device::DeviceRegistry>,
    interfaces: Vec<String>,
    client_scope: crate::runtime::capture::gateway::GatewayClientScope,
    http_inspect: Arc<crate::runtime::http_inspect::HttpInspectConfig>,
    tcp_idle_timeout: Duration,
    kind: &'static str,
    dns_kind: &'static str,
    capture: &'static str,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if dns.should_hijack(destination) || engine.table().is_tunnel_self_dns(destination) {
        return handle_transparent_dns_tcp(
            client,
            source,
            destination,
            conn_log,
            dns,
            process_resolver,
            client_resolver,
            devices,
            interfaces,
            client_scope,
            dns_kind,
            capture,
        )
        .await;
    }
    let dns_target = dns.transparent_target(source.ip(), destination.ip()).await;
    let host = dns_target.host.clone();
    // Web ports wait for the client's first bytes so rules can see the
    // request protocol, TLS SNI, and HTTP Host; other ports stay raw TCP.
    let sniff = matches!(destination.port(), 80 | 443)
        && !general.is_always_raw_tcp(&host, destination.port());
    let mut client = client;
    let (process, mut client_metadata, sniffed) = tokio::join!(
        process_resolver.resolve_for_routing(
            router.observes_process(),
            crate::runtime::process::TransportProtocol::Tcp,
            source,
            destination,
            client_scope,
        ),
        client_resolver.resolve(source.ip(), client_scope, &interfaces),
        async {
            if sniff {
                Some(crate::runtime::http_inspect::peek_inspect_hint(&mut client).await)
            } else {
                None
            }
        },
    );
    devices.enrich(&mut client_metadata);
    let protocol = sniffed
        .as_ref()
        .map_or("TCP", crate::runtime::http_inspect::InspectHint::protocol);
    let mut meta = crate::runtime::router::RequestMeta {
        host: host.clone(),
        port: destination.port(),
        ip: dns_target.ip,
        src_ip: Some(source.ip()),
        src_port: Some(source.port()),
        network_ssid: router.network_ssid(),
        ..Default::default()
    };
    let http_request = apply_sniffed_request(&mut meta, sniffed.as_ref());
    process.apply_to_request(&mut meta);
    client_metadata.apply_to_request(&mut meta);
    let route = inbound::resolve_policy_meta_with_metadata(
        &general,
        &router,
        &dns,
        &geoip,
        meta,
        process.recorded(),
        Some(client_metadata.control()),
    )
    .await;
    let policy_name = route.policy.clone();
    let (activity, activity_receiver) = inbound::ConnectionActivity::channel();
    let mut connection = conn_log
        .start(
            source.to_string(),
            host.clone(),
            destination.port(),
            policy_name.clone(),
            kind,
        )
        .await;
    let connection_id = connection.id();
    conn_log
        .set_process_metadata(connection_id, route.process.clone())
        .await;
    process.backfill(&conn_log, connection_id, &route.process);
    conn_log
        .set_client_metadata(connection_id, route.client.clone())
        .await;
    conn_log.set_protocol(connection_id, protocol).await;
    if let Some((method, url)) = http_request {
        conn_log
            .record_http_request(connection_id, method, url)
            .await;
    }
    activity.bind(connection_id, connection.activity_marker());
    inbound::record_data_plane_request(&engine, &conn_log, connection_id, &route, &host).await;
    if let Some(policy) = crate::runtime::reject::RejectPolicy::from_name(&policy_name) {
        inbound::record_data_plane_fallback_chain(&policy_name);
        let decision = general.reject_tracker.decide_tcp(policy, &host);
        let rejection = match decision {
            crate::runtime::reject::RejectDecision::Drop => "drop",
            crate::runtime::reject::RejectDecision::Respond(_) => "close",
        };
        info!(
            peer = %source,
            %host,
            port = destination.port(),
            id = connection_id,
            %capture,
            pre_matching = route.pre_matching_reject,
            rejection,
            "transparent TCP flow"
        );
        conn_log
            .finish(
                connection_id,
                false,
                Some(format!("rejected by {policy} ({rejection})")),
            )
            .await;
        if decision == crate::runtime::reject::RejectDecision::Drop {
            crate::runtime::reject::hold_drop().await;
        }
        return Ok(());
    }

    let ctx = inbound::InboundCtx {
        router: Arc::clone(&router),
        general: Arc::clone(&general),
        dns: Arc::clone(&dns),
        geoip: Arc::clone(&geoip),
        proxy_auth: None,
        in_port: 0,
        activity: activity.clone(),
        udp_session_idle_timeout: Duration::ZERO,
        http_inspect,
        http_capture: conn_log.http_capture(),
        process,
    };
    let result = connection
        .run(async {
            let capture_auto_mitm = ctx.http_capture.auto_mitm_enabled_for(&host).await;
            let mut named =
                ctx.http_inspect
                    .named_action(&ctx.general, source.ip(), &host, destination.port());
            if capture_auto_mitm
                && matches!(named, crate::runtime::http_inspect::InspectAction::None)
            {
                named = ctx
                    .http_inspect
                    .automatic_capture_action(&host, destination.port(), None);
            }
            if !matches!(named, crate::runtime::http_inspect::InspectAction::None) {
                info!(
                    peer = %source,
                    %host,
                    port = destination.port(),
                    id = connection_id,
                    %capture,
                    "transparent TCP MITM"
                );
                return inbound::enforce_idle_timeout(
                    Box::pin(inbound::run_inspect_session(
                        &ctx,
                        &engine,
                        inbound::ActivityStream::new(client, activity.clone()),
                        sniffed
                            .as_ref()
                            .map_or(&[][..], crate::runtime::http_inspect::InspectHint::prefix),
                        source,
                        named,
                        destination.port(),
                    )),
                    activity_receiver,
                    tcp_idle_timeout,
                )
                .await;
            }

            let mut client = client;
            let hint = match sniffed {
                Some(hint) => Some(hint),
                None if ctx
                    .http_inspect
                    .may_need_peek(&ctx.general, &host, destination.port())
                    || (capture_auto_mitm && host.parse::<std::net::IpAddr>().is_ok()) =>
                {
                    Some(crate::runtime::http_inspect::peek_inspect_hint(&mut client).await)
                }
                None => None,
            };
            let prefix = if let Some(hint) = hint {
                let mut action = ctx.http_inspect.peeked_action(
                    &ctx.general,
                    source.ip(),
                    &host,
                    destination.port(),
                    &hint,
                );
                if capture_auto_mitm
                    && matches!(action, crate::runtime::http_inspect::InspectAction::None)
                {
                    action = ctx.http_inspect.automatic_capture_action(
                        &host,
                        destination.port(),
                        Some(&hint),
                    );
                }
                // Sniffed web-port HTTP goes through the HTTP engine; anything
                // it would reject, such as custom protocols on port 80, keeps
                // the raw relay.
                if sniff
                    && matches!(action, crate::runtime::http_inspect::InspectAction::None)
                    && let crate::runtime::http_inspect::InspectHint::Http {
                        host: http_host, ..
                    } = &hint
                    && inbound::accepts_request_head(hint.prefix())
                {
                    action = crate::runtime::http_inspect::InspectAction::InspectHttp {
                        host: http_host.clone().unwrap_or_else(|| host.clone()),
                    };
                }
                if !matches!(action, crate::runtime::http_inspect::InspectAction::None) {
                    info!(
                        peer = %source,
                        %host,
                        port = destination.port(),
                        id = connection_id,
                        %capture,
                        "transparent TCP MITM"
                    );
                    return inbound::enforce_idle_timeout(
                        Box::pin(inbound::run_inspect_session(
                            &ctx,
                            &engine,
                            inbound::ActivityStream::new(client, activity.clone()),
                            hint.prefix(),
                            source,
                            action,
                            destination.port(),
                        )),
                        activity_receiver,
                        tcp_idle_timeout,
                    )
                    .await;
                }
                hint.into_prefix()
            } else {
                Vec::new()
            };

            let remote = match engine
                .dial_with_resolution(
                    &policy_name,
                    &host,
                    destination.port(),
                    route.resolved_addresses,
                    Some(Arc::clone(&dns)),
                    route.proxy_target,
                )
                .await
            {
                Ok(remote) => remote,
                Err(error) => {
                    inbound::record_data_plane_fallback_chain(&policy_name);
                    if let Some(policy) = crate::runtime::reject::policy_from_error(&error) {
                        let decision = general.reject_tracker.decide_tcp(policy, &host);
                        if decision == crate::runtime::reject::RejectDecision::Drop {
                            crate::runtime::reject::hold_drop().await;
                        }
                    }
                    return Err(error);
                }
            };
            let resolved = inbound::outbound_route_snapshot(&remote);
            inbound::log_outbound_connected(&engine, &conn_log, connection_id, resolved).await;
            info!(
                peer = %source,
                %host,
                port = destination.port(),
                id = connection_id,
                %capture,
                "transparent TCP flow"
            );
            let client = inbound::ActivityStream::new(
                crate::runtime::http_inspect::PrefixedStream::new(client, prefix),
                activity.clone(),
            );
            let remote = inbound::ActivityStream::remote(remote, activity);
            let observers =
                crate::runtime::relay::RelayObservers::record(&conn_log, connection_id, false);
            inbound::enforce_idle_timeout(
                crate::runtime::relay::relay_observing(client, remote, observers),
                activity_receiver,
                tcp_idle_timeout,
            )
            .await
        })
        .await;
    let killed = connection.kill_requested();
    if let Err(error) = &result
        && let Some(timeout) = inbound::idle_timeout_duration(error)
    {
        conn_log.finish_idle_timeout(connection_id).await;
        tracing::debug!(
            peer = %source,
            target = %destination,
            timeout_ms = timeout.as_millis(),
            "transparent TCP flow closed after idle timeout"
        );
        return Ok(());
    }
    let rejected = result
        .as_ref()
        .err()
        .and_then(crate::runtime::reject::policy_from_error)
        .is_some();
    conn_log
        .finish(
            connection_id,
            result.is_ok(),
            result.as_ref().err().map(format_error_chain),
        )
        .await;
    if rejected {
        return Ok(());
    }
    if !killed {
        result?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_transparent_dns_tcp<S>(
    client: S,
    source: SocketAddr,
    destination: SocketAddr,
    conn_log: Arc<ConnectionLog>,
    dns: Arc<crate::runtime::dns::DnsResolver>,
    process_resolver: Arc<crate::runtime::process::ProcessMetadataResolver>,
    client_resolver: Arc<crate::runtime::client_metadata::ClientMetadataResolver>,
    devices: Arc<crate::runtime::device::DeviceRegistry>,
    gateway_interfaces: Vec<String>,
    client_scope: crate::runtime::capture::gateway::GatewayClientScope,
    kind: &'static str,
    capture: &'static str,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut connection = conn_log
        .start(
            source.to_string(),
            destination.ip().to_string(),
            destination.port(),
            "DNS".into(),
            kind,
        )
        .await;
    let connection_id = connection.id();
    let (process, mut client_metadata) = tokio::join!(
        process_resolver.resolve(
            crate::runtime::process::TransportProtocol::Tcp,
            source,
            destination,
            client_scope,
        ),
        client_resolver.resolve(source.ip(), client_scope, &gateway_interfaces),
    );
    devices.enrich(&mut client_metadata);
    conn_log
        .set_process_metadata(connection_id, Some(process.control()))
        .await;
    conn_log
        .set_client_metadata(connection_id, Some(client_metadata.control()))
        .await;
    let span = tracing::Span::current();
    span.record("connection", connection_id);
    span.record("policy", "DNS");
    span.record("rule", "DNS");
    info!(
        peer = %source,
        target = %destination,
        id = connection_id,
        %capture,
        "transparent DNS TCP flow"
    );
    let result = connection
        .run(crate::runtime::dns::serve_hijack_tcp_stream_for_client(
            client, &dns, source,
        ))
        .await;
    let killed = connection.kill_requested();
    conn_log
        .finish(
            connection_id,
            result.is_ok(),
            result.as_ref().err().map(format_error_chain),
        )
        .await;
    if !killed {
        result?;
    }
    Ok(())
}

fn log_connection_result(result: std::result::Result<(), tokio::task::JoinError>) {
    if let Err(error) = result {
        error!(error = %error, "connection task exited unexpectedly");
    }
}

async fn drain_connection_tasks<F>(
    tasks: &mut JoinSet<()>,
    deadline: Duration,
    force_shutdown: F,
) -> Result<DrainStats>
where
    F: Future<Output = Result<ShutdownSignal>>,
{
    let tracked = tasks.len();
    let deadline = tokio::time::Instant::now() + deadline;
    let deadline_sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(deadline_sleep);
    tokio::pin!(force_shutdown);
    let mut forced_by = None;
    while !tasks.is_empty() {
        tokio::select! {
            biased;
            signal = &mut force_shutdown => {
                forced_by = Some(signal?);
                break;
            }
            result = tasks.join_next() => {
                match result {
                    Some(result) => log_connection_result(result),
                    None => break,
                }
            }
            _ = &mut deadline_sleep => break,
        }
    }

    let aborted = tasks.len();
    let drained = tracked - aborted;
    if aborted > 0 {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    Ok(DrainStats {
        drained,
        aborted,
        forced_by,
    })
}

#[cfg(unix)]
struct ShutdownSignals {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl ShutdownSignals {
    fn new() -> Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};

        Ok(Self {
            interrupt: signal(SignalKind::interrupt()).context("register SIGINT handler")?,
            terminate: signal(SignalKind::terminate()).context("register SIGTERM handler")?,
        })
    }

    async fn recv(&mut self) -> Result<ShutdownSignal> {
        tokio::select! {
            received = self.interrupt.recv() => {
                received.context("SIGINT signal stream closed")?;
                Ok(ShutdownSignal::Sigint)
            }
            received = self.terminate.recv() => {
                received.context("SIGTERM signal stream closed")?;
                Ok(ShutdownSignal::Sigterm)
            }
        }
    }
}

#[cfg(not(unix))]
struct ShutdownSignals;

#[cfg(not(unix))]
impl ShutdownSignals {
    fn new() -> Result<Self> {
        Ok(Self)
    }

    async fn recv(&mut self) -> Result<ShutdownSignal> {
        tokio::signal::ctrl_c()
            .await
            .context("listen for shutdown signal")?;
        Ok(ShutdownSignal::Sigint)
    }
}

fn warn_signal(e: std::io::Error) {
    tracing::debug!(error = %e, "SIGHUP not available");
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProfileWatchPaths {
    entry: PathBuf,
    target: PathBuf,
    directories: BTreeSet<PathBuf>,
}

impl ProfileWatchPaths {
    fn resolve(path: &Path) -> Result<Self> {
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .context("read current directory for profile watcher")?
                .join(path)
        };
        let file_name = absolute
            .file_name()
            .context("profile watcher path has no file name")?;
        let entry_parent = absolute
            .parent()
            .context("profile watcher path has no parent")?
            .canonicalize()
            .with_context(|| format!("resolve profile directory for {}", absolute.display()))?;
        let entry = entry_parent.join(file_name);
        let target = entry
            .canonicalize()
            .with_context(|| format!("resolve profile watch target for {}", entry.display()))?;
        let target_parent = target
            .parent()
            .context("profile watch target has no parent")?
            .to_path_buf();
        let directories = [entry_parent, target_parent].into_iter().collect();
        Ok(Self {
            entry,
            target,
            directories,
        })
    }

    fn is_relevant_path(&self, path: &Path) -> bool {
        path == self.entry
            || path == self.target
            || (path.parent() == self.entry.parent()
                && path.extension().is_some_and(|extension| {
                    matches!(extension.to_str(), Some("conf" | "list" | "txt"))
                }))
    }
}

fn update_profile_watch_paths(
    watcher: &mut notify::RecommendedWatcher,
    current: &mut ProfileWatchPaths,
) -> Result<bool> {
    use notify::{RecursiveMode, Watcher};

    let next = ProfileWatchPaths::resolve(&current.entry)?;
    if *current == next {
        return Ok(false);
    }
    for directory in next.directories.difference(&current.directories) {
        watcher
            .watch(directory, RecursiveMode::NonRecursive)
            .with_context(|| format!("watch profile target directory {}", directory.display()))?;
    }
    for directory in current.directories.difference(&next.directories) {
        if let Err(error) = watcher.unwatch(directory) {
            tracing::debug!(
                path = %directory.display(),
                %error,
                "could not remove stale profile target watch"
            );
        }
    }
    *current = next;
    Ok(true)
}

async fn watch_profile(path: PathBuf, plane: Arc<ControlPlane>) -> Result<()> {
    use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut watcher = RecommendedWatcher::new(
        move |res: notify::Result<notify::Event>| {
            if let Ok(ev) = res {
                let _ = tx.send(ev);
            }
        },
        notify::Config::default(),
    )?;
    let mut watch_paths = ProfileWatchPaths::resolve(&path)?;
    for directory in &watch_paths.directories {
        watcher
            .watch(directory, RecursiveMode::NonRecursive)
            .with_context(|| format!("watch profile directory {}", directory.display()))?;
    }
    info!(
        path = %watch_paths.entry.display(),
        target = %watch_paths.target.display(),
        "watching profile for changes"
    );

    let mut contents = WatchedContents::default();
    contents.observe([watch_paths.target.as_path()]);
    let mut last = std::time::Instant::now() - Duration::from_secs(10);
    while let Some(ev) = rx.recv().await {
        // Attribute-only changes (touch, chmod, extended attributes) leave
        // the configuration as it was.
        if !matches!(
            ev.kind,
            EventKind::Modify(_) | EventKind::Create(_) | EventKind::Remove(_)
        ) || matches!(
            ev.kind,
            EventKind::Modify(notify::event::ModifyKind::Metadata(_))
        ) {
            continue;
        }
        let paths: Vec<&Path> = ev
            .paths
            .iter()
            .map(PathBuf::as_path)
            .filter(|path| watch_paths.is_relevant_path(path))
            .collect();
        if paths.is_empty() {
            continue;
        }
        // debounce
        if last.elapsed() < Duration::from_millis(500) {
            continue;
        }
        last = std::time::Instant::now();
        // small delay so write finishes
        tokio::time::sleep(Duration::from_millis(200)).await;
        match update_profile_watch_paths(&mut watcher, &mut watch_paths) {
            Ok(true) => info!(
                path = %watch_paths.entry.display(),
                target = %watch_paths.target.display(),
                "profile symlink target changed"
            ),
            Ok(false) => {}
            Err(error) => {
                // Atomic link replacement can briefly leave the entry absent.
                // Let the following create/rename event bypass the debounce so
                // the new target gets registered instead of retaining a stale
                // watch indefinitely.
                last = std::time::Instant::now() - Duration::from_secs(10);
                tracing::warn!(%error, "could not refresh profile symlink target watch");
            }
        }
        if !contents.observe(paths.iter().copied().chain([watch_paths.target.as_path()])) {
            debug!("profile files rewritten without content changes");
            continue;
        }
        match plane.reload().await {
            Ok(reload)
                if reload.classification
                    == crate::runtime::ControlReloadClassification::NoChange =>
            {
                debug!("profile files changed without configuration changes");
            }
            Ok(reload) => info!(
                classification = ?reload.classification,
                "profile change detected — reloaded"
            ),
            Err(e) => error!(error = %e, "auto-reload failed"),
        }
    }
    Ok(())
}

/// Content hashes of the files the profile watcher has seen, so a write that
/// leaves a file byte-for-byte unchanged does not trigger a reload.
#[derive(Default)]
struct WatchedContents(HashMap<PathBuf, Option<blake3::Hash>>);

impl WatchedContents {
    /// Record the current content of `paths`. Returns whether any of them
    /// differs from what was recorded before; a path seen for the first time
    /// counts as changed.
    fn observe<'a>(&mut self, paths: impl IntoIterator<Item = &'a Path>) -> bool {
        let mut changed = false;
        for path in paths {
            let current = std::fs::read(path).ok().map(|bytes| blake3::hash(&bytes));
            match self.0.insert(path.to_path_buf(), current) {
                Some(previous) if previous == current => {}
                _ => changed = true,
            }
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn tun_stopped_error_keeps_the_driver_cause_and_says_how_to_recover() {
        let error = tun_stopped_error(Some(anyhow::anyhow!("write Linux TUN packet")));
        assert_eq!(
            format!("{error:#}"),
            "virtual network interface stopped accepting packets; restart Spike to recover: \
             write Linux TUN packet"
        );
        assert_eq!(
            tun_stopped_error(None).to_string(),
            "virtual network interface stopped accepting packets; restart Spike to recover"
        );
    }

    #[tokio::test]
    async fn tun_loopback_test_address_relays_to_loopback_for_this_device_only() {
        use crate::runtime::capture::gateway::GatewayClientScope;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        assert!(is_tun_loopback_test_target(
            "198.18.0.201:5201".parse().unwrap()
        ));
        assert!(is_tun_loopback_test_target(
            "[::ffff:198.18.0.201]:5201".parse().unwrap()
        ));
        assert!(!is_tun_loopback_test_target(
            "198.18.0.2:5201".parse().unwrap()
        ));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:19461")
            .await
            .unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 4];
            stream.read_exact(&mut request).await.unwrap();
            stream.write_all(b"pong").await.unwrap();
            request
        });
        let destination: SocketAddr = "198.18.0.201:19461".parse().unwrap();
        let (mut client, tunnel) = tokio::io::duplex(1024);
        let relay = tokio::spawn(relay_tun_loopback_test(
            tunnel,
            "198.18.0.1:50000".parse().unwrap(),
            destination,
            GatewayClientScope::Local,
            Duration::from_secs(30),
        ));
        client.write_all(b"ping").await.unwrap();
        let mut response = [0; 4];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"pong");
        assert_eq!(&server.await.unwrap(), b"ping");
        drop(client);
        relay.await.unwrap().unwrap();

        let (_client, tunnel) = tokio::io::duplex(1024);
        let error = relay_tun_loopback_test(
            tunnel,
            "192.0.2.10:50000".parse().unwrap(),
            destination,
            GatewayClientScope::Forwarded,
            Duration::from_secs(30),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "TUN loopback test address 198.18.0.201:19461 only accepts connections from this \
             device, not 192.0.2.10:50000"
        );
    }

    #[test]
    fn sniffed_transparent_requests_drive_protocol_and_extended_rules() {
        use crate::runtime::http_inspect::InspectHint;
        let profile = crate::profile::parse_str(
            "[Rule]\n\
             DOMAIN,tls.example.test,SNI,extended-matching\n\
             URL-REGEX,^http://web\\.example\\.test/upload,URL,extended-matching\n\
             PROTOCOL,HTTPS,SECURE\n\
             PROTOCOL,TCP,RAW\n\
             FINAL,DIRECT\n",
            &crate::profile::ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let router =
            crate::runtime::router::Router::from_profile(&profile, std::path::PathBuf::from("."));
        let meta = |port| crate::runtime::router::RequestMeta {
            host: "192.0.2.10".into(),
            port,
            ..Default::default()
        };

        let mut tls = meta(443);
        let hint = InspectHint::Tls {
            sni: Some("tls.example.test".into()),
            prefix: Vec::new(),
        };
        assert_eq!(apply_sniffed_request(&mut tls, Some(&hint)), None);
        assert_eq!(tls.protocol.as_deref(), Some("HTTPS"));
        assert_eq!(router.match_policy(&tls), "SNI");
        tls.tls_sni = Some("other.example.test".into());
        assert_eq!(router.match_policy(&tls), "SECURE");

        let mut http = meta(80);
        let hint = InspectHint::Http {
            host: Some("web.example.test".into()),
            prefix: b"POST /upload HTTP/1.1\r\nHost: web.example.test\r\n\r\n".to_vec(),
        };
        assert_eq!(
            apply_sniffed_request(&mut http, Some(&hint)),
            Some(("POST".into(), "http://web.example.test/upload".into()))
        );
        assert_eq!(http.protocol.as_deref(), Some("HTTP"));
        assert_eq!(router.match_policy(&http), "URL");

        let mut raw = meta(8443);
        assert_eq!(apply_sniffed_request(&mut raw, None), None);
        assert_eq!(raw.protocol.as_deref(), Some("TCP"));
        assert_eq!(router.match_policy(&raw), "RAW");
    }

    #[test]
    fn dashboard_plan_requires_assets_when_enabled() {
        let error = dashboard_assets_for_plan(Some(6170), true, None).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("no application dashboard assets were provided")
        );
        assert!(
            dashboard_assets_for_plan(Some(6170), false, None)
                .unwrap()
                .is_none()
        );
        assert!(
            dashboard_assets_for_plan(None, true, None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn rollback_lock_recovers_poisoned_manager_state() {
        let manager = Arc::new(StdMutex::new(0usize));
        let poison_target = Arc::clone(&manager);
        assert!(
            std::thread::spawn(move || {
                let _guard = poison_target.lock().unwrap();
                panic!("poison rollback test mutex");
            })
            .join()
            .is_err()
        );

        *lock_for_rollback(&manager, "test") += 1;
        assert_eq!(*lock_for_rollback(&manager, "test"), 1);
    }

    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[cfg(unix)]
    struct WatchTestDirectory(PathBuf);

    #[cfg(unix)]
    impl WatchTestDirectory {
        fn new() -> Self {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "spike-profile-watch-{}-{nonce}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path.canonicalize().unwrap())
        }
    }

    #[cfg(unix)]
    impl Drop for WatchTestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn profile_watcher_ignores_rewrites_with_identical_content() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("Active.conf");
        let list = dir.path().join("local.list");
        std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let mut contents = WatchedContents::default();
        assert!(contents.observe([profile.as_path()]));

        std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
        assert!(!contents.observe([profile.as_path()]));
        std::fs::write(&profile, "[Rule]\nFINAL,REJECT\n").unwrap();
        assert!(contents.observe([profile.as_path()]));

        // A file seen for the first time, then rewritten unchanged.
        std::fs::write(&list, "DOMAIN,a.example.test\n").unwrap();
        assert!(contents.observe([list.as_path(), profile.as_path()]));
        std::fs::write(&list, "DOMAIN,a.example.test\n").unwrap();
        assert!(!contents.observe([list.as_path(), profile.as_path()]));
        // Removing and recreating a file are both changes.
        std::fs::remove_file(&list).unwrap();
        assert!(contents.observe([list.as_path()]));
        std::fs::write(&list, "DOMAIN,a.example.test\n").unwrap();
        assert!(contents.observe([list.as_path()]));
    }

    #[cfg(unix)]
    #[test]
    fn profile_watcher_follows_symlink_target_and_retargets() {
        use notify::{RecommendedWatcher, RecursiveMode, Watcher};
        use std::os::unix::fs::symlink;

        let root = WatchTestDirectory::new();
        let entry_directory = root.0.join("entry");
        let first_directory = root.0.join("first");
        let second_directory = root.0.join("second");
        for directory in [&entry_directory, &first_directory, &second_directory] {
            std::fs::create_dir_all(directory).unwrap();
        }
        let first_target = first_directory.join("profile.data");
        let second_target = second_directory.join("profile.data");
        std::fs::write(&first_target, "[Rule]\nFINAL,DIRECT\n").unwrap();
        std::fs::write(&second_target, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let entry = entry_directory.join("active.conf");
        symlink(&first_target, &entry).unwrap();

        let mut paths = ProfileWatchPaths::resolve(&entry).unwrap();
        assert_eq!(paths.entry, entry);
        assert_eq!(paths.target, first_target);
        assert!(paths.directories.contains(&entry_directory));
        assert!(paths.directories.contains(&first_directory));
        assert!(paths.is_relevant_path(&first_target));

        let (sender, receiver) = std::sync::mpsc::channel();
        let mut watcher = RecommendedWatcher::new(
            move |event| {
                let _ = sender.send(event);
            },
            notify::Config::default(),
        )
        .unwrap();
        for directory in &paths.directories {
            watcher
                .watch(directory, RecursiveMode::NonRecursive)
                .unwrap();
        }

        std::fs::write(&first_target, "[Rule]\nFINAL,REJECT\n").unwrap();
        wait_for_watch_event(&receiver, &first_target);

        std::fs::remove_file(&entry).unwrap();
        symlink(&second_target, &entry).unwrap();
        assert!(update_profile_watch_paths(&mut watcher, &mut paths).unwrap());
        assert_eq!(paths.target, second_target);
        assert!(paths.directories.contains(&entry_directory));
        assert!(paths.directories.contains(&second_directory));
        assert!(!paths.directories.contains(&first_directory));
        while receiver.try_recv().is_ok() {}

        std::fs::write(&second_target, "[Rule]\nFINAL,REJECT-DROP\n").unwrap();
        wait_for_watch_event(&receiver, &second_target);
    }

    #[cfg(unix)]
    fn wait_for_watch_event(
        receiver: &std::sync::mpsc::Receiver<notify::Result<notify::Event>>,
        expected_path: &Path,
    ) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            let event = receiver
                .recv_timeout(remaining)
                .expect("profile watcher did not report the target change")
                .expect("profile watcher reported an error");
            if event.paths.iter().any(|path| path == expected_path) {
                return;
            }
        }
    }

    #[tokio::test]
    async fn drain_waits_for_connections_that_finish_before_deadline() {
        let mut tasks = JoinSet::new();
        tasks.spawn(async {});
        tasks.spawn(async {
            tokio::time::sleep(Duration::from_millis(10)).await;
        });

        let stats =
            drain_connection_tasks(&mut tasks, Duration::from_secs(1), std::future::pending())
                .await
                .unwrap();

        assert_eq!(
            stats,
            DrainStats {
                drained: 2,
                aborted: 0,
                forced_by: None,
            }
        );
        assert!(tasks.is_empty());
    }

    #[tokio::test]
    async fn drain_aborts_connections_left_at_deadline() {
        let mut tasks = JoinSet::new();
        let dropped = Arc::new(AtomicBool::new(false));
        let task_dropped = Arc::clone(&dropped);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        tasks.spawn(async move {
            let _drop_flag = DropFlag(task_dropped);
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
        });
        started_rx.await.unwrap();

        let stats = drain_connection_tasks(
            &mut tasks,
            Duration::from_millis(10),
            std::future::pending(),
        )
        .await
        .unwrap();

        assert_eq!(
            stats,
            DrainStats {
                drained: 0,
                aborted: 1,
                forced_by: None,
            }
        );
        assert!(tasks.is_empty());
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn second_signal_aborts_connections_before_deadline() {
        let mut tasks = JoinSet::new();
        tasks.spawn(std::future::pending::<()>());
        let (force_tx, force_rx) = tokio::sync::oneshot::channel();
        force_tx.send(()).unwrap();

        let stats = drain_connection_tasks(&mut tasks, Duration::from_secs(30), async move {
            force_rx.await.unwrap();
            Ok(ShutdownSignal::Sigint)
        })
        .await
        .unwrap();

        assert_eq!(
            stats,
            DrainStats {
                drained: 0,
                aborted: 1,
                forced_by: Some(ShutdownSignal::Sigint),
            }
        );
        assert!(tasks.is_empty());
    }

    #[tokio::test]
    async fn embedded_runtime_uses_host_shutdown_requests() {
        let control = RuntimeControl::new();
        let mut source = ShutdownSource::Embedded(control.clone());
        control.shutdown();

        assert_eq!(source.recv().await.unwrap(), ShutdownSignal::Requested);

        let pending_force = tokio::time::timeout(Duration::from_millis(10), source.recv_force());
        assert!(pending_force.await.is_err());
        control.force_shutdown();
        assert_eq!(
            source.recv_force().await.unwrap(),
            ShutdownSignal::Requested
        );
    }

    #[tokio::test]
    async fn force_shutdown_also_starts_embedded_shutdown() {
        let control = RuntimeControl::new();
        let mut source = ShutdownSource::Embedded(control.clone());
        control.force_shutdown();

        assert_eq!(source.recv().await.unwrap(), ShutdownSignal::Requested);
        assert_eq!(
            source.recv_force().await.unwrap(),
            ShutdownSignal::Requested
        );
    }

    #[tokio::test]
    async fn embedded_runtime_reports_startup_failure_to_host() {
        let control = RuntimeControl::new();
        let waiting = {
            let control = control.clone();
            tokio::spawn(async move { control.wait_until_ready().await })
        };
        control.mark_stopped(Some("fixture failure".into()));

        let error = match waiting.await.unwrap() {
            Ok(_) => panic!("runtime unexpectedly became ready"),
            Err(error) => error,
        };
        assert_eq!(error.to_string(), "engine failed to start: fixture failure");
        assert!(control.control_plane().is_none());
    }

    #[tokio::test]
    async fn stopped_engine_reports_readiness_without_implementation_terms() {
        let control = RuntimeControl::new();
        control.mark_stopped(None);
        let error = match control.wait_until_ready().await {
            Ok(_) => panic!("stopped engine unexpectedly became ready"),
            Err(error) => error,
        };
        assert_eq!(error.to_string(), "engine stopped before becoming ready");
    }

    #[tokio::test]
    async fn host_shutdown_cancels_embedded_startup_before_readiness() {
        let control = RuntimeControl::new();
        let shutdown = control.clone();
        tokio::spawn(async move {
            tokio::task::yield_now().await;
            shutdown.shutdown();
        });

        let result = tokio::time::timeout(
            Duration::from_secs(1),
            supervise_embedded_startup(&control, std::future::pending()),
        )
        .await
        .expect("startup cancellation timed out");

        assert!(result.is_ok());
    }
}
