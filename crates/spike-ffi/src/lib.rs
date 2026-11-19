//! Stable C ABI for hosting the runtime in a native application process.

// Request tasks are spawned, so their deep futures must be proven `Send`.
#![recursion_limit = "256"]

mod editor_publication;
pub mod embedded;
mod profile_editor;

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use spike_core::runtime::{
    ControlHttpCaptureSettings, ControlOutboundRequest, ControlPlane, ControlRouteExplainRequest,
    ControlThroughputTestRequest, DirectoryOverrides, GatewayConfig, LinuxRouteConfig, LogFormat,
    OutboundMode, ProviderRefreshTaskNotFound, RunOptions, RuntimeControl, RuntimeDirectories,
    RuntimeLimits, TunDeviceConfig, UnsafeListenerConfiguration, run_embedded,
};
use spike_editor::EditorControl;
use std::collections::BTreeMap;
use std::ffi::{CStr, CString, c_char, c_void};
#[cfg(unix)]
use std::os::fd::BorrowedFd;
use std::path::PathBuf;
use std::ptr;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::runtime::{Builder, Handle, Runtime};
use tokio::sync::broadcast;

const DEFAULT_EVENT_LIMIT: usize = 512;
const DEFAULT_LOG_LIMIT: usize = 512;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorAuthorizationRequest {
    owner: String,
    path: PathBuf,
    source_path: PathBuf,
    expected_binding: Option<String>,
    expected_revision: u64,
    definition: spike_core::profile::ProxyDefinition,
    #[serde(default)]
    named_tunnel_draft:
        Option<spike_editor::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft>,
    #[serde(default)]
    named_tunnel_copy_origin: Option<String>,
    #[serde(default)]
    named_tunnel_copy_graph: Option<u64>,
    #[serde(default)]
    keystore_draft: Option<spike_editor::profile_section_preview::EditorKeystoreDraft>,
}

impl std::fmt::Debug for EditorAuthorizationRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EditorAuthorizationRequest")
            .field("expected_revision", &self.expected_revision)
            .finish_non_exhaustive()
    }
}

impl EditorAuthorizationRequest {
    fn into_core(self) -> Result<spike_editor::EditorTailscaleAuthorizationRequest> {
        anyhow::ensure!(
            self.named_tunnel_copy_origin.is_none() || self.named_tunnel_draft.is_some(),
            "Copied authorization tunnel requires a dependency draft"
        );
        anyhow::ensure!(
            self.named_tunnel_copy_graph.is_none()
                || (self.named_tunnel_draft.is_some() && self.named_tunnel_copy_origin.is_none()),
            "Copied graph authorization requires an unambiguous dependency draft"
        );
        let copy_graph = self
            .named_tunnel_copy_graph
            .map(profile_editor::named_tunnel_copy_sources)
            .transpose()?;
        Ok(spike_editor::EditorTailscaleAuthorizationRequest {
            owner: self.owner,
            path: self.path,
            source_path: self.source_path,
            expected_binding: self.expected_binding,
            expected_revision: self.expected_revision,
            definition: self.definition,
            named_tunnel_draft: self.named_tunnel_draft.map(|draft| {
                spike_editor::named_tunnel_proxy_sources::EditorNamedTunnelDraft {
                    draft,
                    original_name: self.named_tunnel_copy_origin,
                    copy_graph,
                }
            }),
            keystore_draft: self.keystore_draft,
        })
    }
}

fn editor_authorization_view(view: spike_editor::EditorTailscaleAuthorizationTaskView) -> Value {
    let auth_url = (view.task.status
        == spike_editor::EditorTailscaleAuthorizationTaskStatus::WaitingForUser)
        .then_some(view.auth_url)
        .flatten();
    json!({
        "id": view.task.id,
        "status": view.task.status,
        "auth_url": auth_url.map(|url| url.to_string()),
    })
}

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
    #[serde(skip)]
    tun_descriptor: Option<spike_core::runtime::TunDescriptor>,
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

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorDraftProbeRequest {
    path: PathBuf,
    expected_binding: Option<String>,
    expected_revision: u64,
    definition: spike_core::profile::ProxyDefinition,
    #[serde(default)]
    named_tunnel_draft:
        Option<spike_editor::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft>,
    #[serde(default)]
    named_tunnel_copy_origin: Option<String>,
    #[serde(default)]
    named_tunnel_copy_graph: Option<u64>,
    #[serde(default)]
    keystore_draft: Option<spike_editor::profile_section_preview::EditorKeystoreDraft>,
    timeout_ms: u64,
}

impl std::fmt::Debug for EditorDraftProbeRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EditorDraftProbeRequest")
            .field("expected_revision", &self.expected_revision)
            .field("timeout_ms", &self.timeout_ms)
            .finish_non_exhaustive()
    }
}

impl EditorDraftProbeRequest {
    fn into_core(self) -> Result<spike_editor::EditorDraftTestRequest> {
        anyhow::ensure!(
            self.named_tunnel_copy_origin.is_none() || self.named_tunnel_draft.is_some(),
            "Copied tunnel test requires a dependency draft"
        );
        anyhow::ensure!(
            self.named_tunnel_copy_graph.is_none()
                || (self.named_tunnel_draft.is_some() && self.named_tunnel_copy_origin.is_none()),
            "Copied graph test requires an unambiguous dependency draft"
        );
        let copy_graph = self
            .named_tunnel_copy_graph
            .map(profile_editor::named_tunnel_copy_sources)
            .transpose()?;
        Ok(spike_editor::EditorDraftTestRequest {
            path: self.path,
            expected_binding: self.expected_binding,
            expected_revision: self.expected_revision,
            definition: self.definition,
            named_tunnel_draft: self.named_tunnel_draft.map(|draft| {
                spike_editor::named_tunnel_proxy_sources::EditorNamedTunnelDraft {
                    draft,
                    original_name: self.named_tunnel_copy_origin,
                    copy_graph,
                }
            }),
            keystore_draft: self.keystore_draft,
            timeout: Duration::from_millis(self.timeout_ms),
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum RuntimeRequest {
    Status,
    SetGateway {
        enabled: bool,
    },
    Readiness,
    Metrics,
    Performance,
    TrafficOverview,
    SystemProxyBypass,
    Groups,
    Policies,
    PolicyAvoidance,
    AddTemporaryRule {
        rule: String,
    },
    UpdatePolicyAvoidance {
        request: spike_core::runtime::ControlPolicyAvoidanceRequest,
    },
    Panels,
    RefreshPanel {
        name: String,
        #[serde(default)]
        trigger: spike_core::runtime::PanelTrigger,
    },
    Profiles,
    Providers,
    Modules,
    ModuleDetail {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<String>,
    },
    ModuleSource {
        file: String,
        profile_path: String,
    },
    InstalledModuleSource {
        name: String,
        profile_path: String,
    },
    ModuleUpdateTasks,
    StartModuleUpdate {
        request: spike_core::runtime::ControlModuleUpdateRequest,
    },
    ModuleUpdate {
        id: String,
    },
    Connections {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recent_after: Option<String>,
    },
    HttpCaptureStatus,
    /// Without `after`, the newest summaries the memory limit keeps; with
    /// it, a page of every retained record whose id follows `after`.
    HttpCaptureRecords {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<u64>,
        #[serde(
            default = "default_capture_page",
            skip_serializing_if = "is_default_capture_page"
        )]
        limit: usize,
    },
    /// Changes to the `http_capture_records` summary list after `since`, a
    /// cursor from an earlier response; without a usable cursor the full
    /// list with `reset: true`.
    HttpCaptureChanges {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since: Option<String>,
    },
    HttpCaptureRecord {
        id: u64,
    },
    ConfigureHttpCapture {
        settings: ControlHttpCaptureSettings,
    },
    EditHttpCapture {
        edit: spike_core::runtime::ControlHttpCaptureEdit,
    },
    ClearHttpCapture,
    Devices,
    Processes,
    Rules,
    ResetRuleHits,
    RecentEvents {
        #[serde(default)]
        after: u64,
        #[serde(default = "default_event_limit")]
        limit: usize,
    },
    RecentLogs {
        #[serde(default)]
        after: u64,
        #[serde(default = "default_log_limit")]
        limit: usize,
    },
    Snapshot {
        #[serde(default)]
        after_event: u64,
        #[serde(default)]
        after_log: u64,
        #[serde(default = "default_event_limit")]
        event_limit: usize,
        #[serde(default = "default_log_limit")]
        log_limit: usize,
    },
    SetOutbound {
        mode: OutboundMode,
        policy: Option<String>,
    },
    SelectGroup {
        group: String,
        member: String,
        #[serde(default = "default_true")]
        retest_active: bool,
    },
    ClearGroupSelection {
        group: String,
        #[serde(default = "default_true")]
        retest_active: bool,
    },
    StartGroupTest {
        group: String,
        member: Option<String>,
    },
    GroupTest {
        id: u64,
    },
    StartEditorProtocolTest {
        request: Box<EditorDraftProbeRequest>,
    },
    EditorProtocolTest {
        id: String,
    },
    CancelEditorProtocolTest {
        id: String,
    },
    RetryEditorTestCleanup {
        id: String,
    },
    CreateEditorAuthorizationOwner,
    CloseEditorAuthorizationOwner {
        owner: String,
    },
    StartEditorTailscaleAuthorization {
        request: Box<EditorAuthorizationRequest>,
    },
    EditorTailscaleAuthorization {
        owner: String,
        id: String,
    },
    CancelEditorTailscaleAuthorization {
        owner: String,
        id: String,
    },
    RetryEditorAuthorizationCleanup {
        owner: String,
        id: String,
    },
    EditorTailscaleSave {
        request: Box<editor_publication::Request>,
    },
    InspectEditorTailscalePublications,
    DiscardUnpublishedEditorTailscalePublication {
        id: String,
    },
    InspectEditorTailscalePendingCount,
    StartProviderRefresh {
        id: Option<String>,
        ids: Option<Vec<String>>,
    },
    ProviderRefresh {
        id: u64,
    },
    ResumeResourceSchedulers,
    CancelGroupTest {
        id: u64,
    },
    Reload {
        expected_profile: Option<PathBuf>,
    },
    UpdateGeodata {
        database: spike_core::runtime::ControlGeodataDatabase,
        expected_profile: Option<PathBuf>,
    },
    UpdateManagedProfile {
        expected_profile: Option<PathBuf>,
    },
    PlanProfileUrlInstall {
        url: String,
        directory: PathBuf,
    },
    PrefetchProfileIncludes {
        path: PathBuf,
    },
    SwitchProfile {
        name: String,
        expected_profile: Option<PathBuf>,
    },
    TerminateConnection {
        id: u64,
    },
    SetDevice {
        mac_address: String,
        name: String,
    },
    ClearDevice {
        mac_address: String,
    },
    QueryDns {
        name: String,
        qtype: String,
        #[serde(default)]
        client_mode: bool,
    },
    FlushDns,
    DnsCache,
    DnsDelay,
    ExplainRoute {
        request: ControlRouteExplainRequest,
    },
    TestPolicies {
        policy_names: Vec<String>,
        url: String,
    },
    StartThroughputTest {
        request: ControlThroughputTestRequest,
    },
    ThroughputTest {
        id: u64,
    },
    CancelThroughputTest {
        id: u64,
    },
    Features,
    MitmState,
    SetFeature {
        name: String,
        enabled: bool,
    },
    SetHostFeatures {
        system_proxy: bool,
        enhanced_mode: bool,
        helper_ready: bool,
    },
    SetMeteredModeAllowedProcesses {
        paths: Vec<String>,
    },
    CompleteHostFeatureRequest {
        id: u64,
        enabled: Option<bool>,
        error: Option<String>,
    },
    NetworkSummary,
    SetNetworkContext {
        context: Option<spike_core::profile::SubnetNetwork>,
    },
    ProfileDiff,
    ScriptLog {
        script: Option<String>,
        #[serde(default = "default_log_limit")]
        limit: usize,
    },
    ScriptEditorEvaluate {
        request: spike_core::runtime::ScriptEditorEvaluationRequest,
    },
    ReadRemoteScriptSource {
        request: spike_core::runtime::ScriptSourceReadRequest,
    },
    ReadProfileSectionView {
        profile_path: PathBuf,
        expected_revision: Option<u64>,
        section: String,
        arg: Option<String>,
    },
    ReadProfileNamedSectionNames {
        profile_path: PathBuf,
        expected_revision: Option<u64>,
        section: String,
    },
    ReadCachedProfileNamedSectionNames {
        profile_path: PathBuf,
        section: String,
        expected_binding: Option<String>,
    },
    ReadCachedProfileSectionView {
        profile_path: PathBuf,
        section: String,
        arg: Option<String>,
        expected_binding: Option<String>,
    },
    ReadProfileSourceDocument {
        profile_path: PathBuf,
        expected_revision: u64,
        section: String,
        arg: Option<String>,
        source_id: String,
    },
    ReadProfileRuleResource {
        profile_path: PathBuf,
        expected_revision: u64,
        declaration: spike_editor::RuleResourceViewRequest,
    },
    ReadProfileLocalRuleResource {
        profile_path: PathBuf,
        expected_revision: u64,
        expected_binding: Option<String>,
        resource: spike_editor::LocalRuleResourceSnapshotRequest,
    },
    ReadCachedProfileRuleResource {
        profile_path: PathBuf,
        expected_binding: String,
        declaration: spike_editor::RuleResourceViewRequest,
    },
    ReadCachedProfileSourceDocument {
        profile_path: PathBuf,
        section: String,
        arg: Option<String>,
        source_id: String,
        expected_binding: String,
    },
    EncryptionBenchmark {
        #[serde(default = "default_benchmark_data_size_mib")]
        data_size_mib: u16,
    },
}

fn default_event_limit() -> usize {
    DEFAULT_EVENT_LIMIT
}

/// Matches the control API page; Core clamps it to 1..=500.
fn default_capture_page() -> usize {
    200
}

/// Omitted when serialised so the bare command stays byte-identical.
fn is_default_capture_page(limit: &usize) -> bool {
    *limit == default_capture_page()
}

fn default_log_limit() -> usize {
    DEFAULT_LOG_LIMIT
}

fn default_true() -> bool {
    true
}

fn default_benchmark_data_size_mib() -> u16 {
    100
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
    event_receiver: Option<broadcast::Receiver<Arc<spike_core::runtime::ControlEvent>>>,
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
}

impl Drop for SpikeRuntime {
    fn drop(&mut self) {
        self.control.force_shutdown();
        self.join();
    }
}

impl SpikeRuntime {
    fn start(mut config: EmbeddedConfig) -> Result<Self> {
        if config.helper_managed_tun != config.tun_descriptor.is_some() {
            anyhow::bail!("helper-managed TUN requires exactly one supplied descriptor");
        }
        if config.tun_descriptor.is_some()
            && (!config.tun || config.tun_auto_route || config.packet_tunnel_socket.is_some())
        {
            anyhow::bail!("supplied TUN descriptor cannot be combined with other capture modes");
        }
        if config.helper_managed_tun != config.helper_tun_plan.is_some() {
            anyhow::bail!("helper-managed TUN requires a prepared plan");
        }
        let descriptor = config.tun_descriptor.take();
        let plan = config.helper_tun_plan.take();
        let options = config.into_options()?;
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
            (None, None) => RuntimeControl::new(),
            _ => anyhow::bail!("incomplete helper TUN startup resources"),
        };
        let runtime_control = control.clone();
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
                thread: Some(thread),
            }),
            exited: Mutex::new(exited),
            _engine: runtime,
        })
    }

    fn wait_ready(&self, timeout: Option<Duration>) -> Result<Value> {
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
        serde_json::to_value(plane.readiness()).context("serialize runtime readiness")
    }

    fn plane(&self) -> Result<Arc<ControlPlane>> {
        self.control.control_plane().context("engine is not ready")
    }

    /// Runs one request as its own task. A shutdown releases the caller with
    /// an error at once, rather than after the request's own timeouts; the
    /// task itself finishes or is dropped with the runtime.
    fn request(&self, request: RuntimeRequest) -> Result<Value> {
        let plane = self.plane()?;
        let task = self.executor.spawn(Self::serve(plane, request));
        self.executor.block_on(async {
            tokio::select! {
                biased;
                result = task => result.context("runtime request task failed")?,
                () = self.control.shutdown_requested() => {
                    anyhow::bail!("engine is stopping")
                }
            }
        })
    }

    /// Like `request`, but returns at once and hands the envelope to
    /// `completion` from a runtime thread. A shutdown completes it with an
    /// error at once; a request still queued when the runtime is destroyed
    /// completes with the same error as its task is dropped.
    fn request_async(&self, request: RuntimeRequest, completion: RequestCompletion) {
        let plane = match self.plane() {
            Ok(plane) => plane,
            Err(error) => return completion.finish(Err(error)),
        };
        let control = self.control.clone();
        let task = self.executor.spawn(Self::serve(plane, request));
        self.executor.spawn(async move {
            let result = tokio::select! {
                biased;
                result = task => result.context("runtime request task failed").and_then(|result| result),
                () = control.shutdown_requested() => Err(anyhow!("engine is stopping")),
            };
            completion.finish(result);
        });
    }

    async fn serve(plane: Arc<ControlPlane>, request: RuntimeRequest) -> Result<Value> {
        match request {
            RuntimeRequest::Status => {
                serde_json::to_value(plane.status()).context("serialize runtime status")
            }
            RuntimeRequest::SetGateway { enabled } => {
                serde_json::to_value(plane.set_gateway(enabled).await?)
                    .context("serialize gateway status")
            }
            RuntimeRequest::Readiness => {
                serde_json::to_value(plane.readiness()).context("serialize runtime readiness")
            }
            RuntimeRequest::Metrics => {
                serde_json::to_value(plane.metrics().await).context("serialize runtime metrics")
            }
            RuntimeRequest::Performance => serde_json::to_value(plane.performance().await)
                .context("serialize runtime performance"),
            RuntimeRequest::TrafficOverview => {
                serde_json::to_value(plane.traffic_overview()).context("serialize traffic overview")
            }
            RuntimeRequest::SystemProxyBypass => {
                let (domains, set_system_socks_proxy, exclude_simple_hostnames) =
                    plane.system_proxy_settings();
                Ok(json!({
                    "domains": domains,
                    "set_system_socks_proxy": set_system_socks_proxy,
                    "exclude_simple_hostnames": exclude_simple_hostnames,
                }))
            }
            RuntimeRequest::Groups => {
                serde_json::to_value(plane.list_groups().await).context("serialize policy groups")
            }
            RuntimeRequest::Policies => serde_json::to_value(plane.list_policies().await)
                .context("serialize policy catalog"),
            RuntimeRequest::PolicyAvoidance => serde_json::to_value(plane.avoided_policies().await)
                .context("serialize policy avoidance"),
            RuntimeRequest::AddTemporaryRule { rule } => {
                Ok(serde_json::json!({ "id": plane.add_temporary_rule(rule).await? }))
            }
            RuntimeRequest::UpdatePolicyAvoidance { request } => {
                serde_json::to_value(plane.update_policy_avoidance(&request).await?)
                    .context("serialize policy avoidance")
            }
            RuntimeRequest::Panels => Ok(plane.panels()),
            RuntimeRequest::RefreshPanel { name, trigger } => {
                plane.refresh_panel(&name, trigger).await
            }
            RuntimeRequest::Profiles => Ok(json!({
                "profiles": plane.list_profile_names().await,
            })),
            RuntimeRequest::Providers => {
                serde_json::to_value(plane.list_providers()).context("serialize external resources")
            }
            RuntimeRequest::Modules => plane.list_modules(),
            RuntimeRequest::ModuleDetail { name, source } => {
                plane.module_detail(&name, source.as_deref())
            }
            RuntimeRequest::ModuleSource { file, profile_path } => {
                plane
                    .read_module_source(&json!({"file":file,"profile_path":profile_path}))
                    .await
            }
            RuntimeRequest::InstalledModuleSource { name, profile_path } => {
                plane
                    .read_module_source(
                        &json!({"source":"installed","name":name,"profile_path":profile_path}),
                    )
                    .await
            }
            RuntimeRequest::ModuleUpdateTasks => {
                serde_json::to_value(plane.module_update_tasks()).context("serialize module tasks")
            }
            RuntimeRequest::StartModuleUpdate { request } => {
                serde_json::to_value(plane.start_embedded_module_update(request)?)
                    .context("serialize module update")
            }
            RuntimeRequest::ModuleUpdate { id } => serde_json::to_value(
                plane
                    .module_update_tasks()
                    .tasks
                    .into_iter()
                    .find(|task| task.id == id)
                    .context("module update task not found")?,
            )
            .context("serialize module update"),
            RuntimeRequest::Connections { recent_after } => {
                serde_json::to_value(plane.connections_after(recent_after.as_deref()).await)
                    .context("serialize runtime connections")
            }
            RuntimeRequest::HttpCaptureStatus => {
                serde_json::to_value(plane.http_capture_status().await)
                    .context("serialize HTTP capture status")
            }
            RuntimeRequest::HttpCaptureRecords { after, limit } => {
                let records = match after {
                    Some(after) => plane.http_capture_records_after(after, limit).await,
                    None => plane.http_capture_records().await,
                };
                serde_json::to_value(records).context("serialize HTTP capture records")
            }
            RuntimeRequest::HttpCaptureChanges { since } => {
                serde_json::to_value(plane.http_capture_changes(since.as_deref()).await)
                    .context("serialize HTTP capture changes")
            }
            RuntimeRequest::HttpCaptureRecord { id } => {
                let record = plane
                    .http_capture_record(id)
                    .await
                    .context("HTTP capture record not found")?;
                serde_json::to_value(record).context("serialize HTTP capture record")
            }
            RuntimeRequest::ConfigureHttpCapture { settings } => {
                serde_json::to_value(plane.configure_http_capture(settings).await?)
                    .context("serialize HTTP capture status")
            }
            RuntimeRequest::EditHttpCapture { edit } => {
                serde_json::to_value(plane.edit_http_capture(edit).await?)
                    .context("serialize edited HTTP capture status")
            }
            RuntimeRequest::ClearHttpCapture => {
                serde_json::to_value(plane.clear_http_capture().await)
                    .context("serialize cleared HTTP capture status")
            }
            RuntimeRequest::Devices => {
                serde_json::to_value(plane.devices()).context("serialize runtime devices")
            }
            RuntimeRequest::Processes => {
                serde_json::to_value(plane.processes().await).context("serialize runtime processes")
            }
            RuntimeRequest::Rules => {
                serde_json::to_value(plane.rule_declarations()).context("serialize active rules")
            }
            RuntimeRequest::ResetRuleHits => {
                serde_json::to_value(plane.reset_rule_hits()).context("serialize active rules")
            }
            RuntimeRequest::RecentEvents { after, limit } => {
                serde_json::to_value(plane.recent_events(after, limit))
                    .context("serialize runtime events")
            }
            RuntimeRequest::RecentLogs { after, limit } => {
                serde_json::to_value(plane.recent_logs(after, limit))
                    .context("serialize runtime logs")
            }
            RuntimeRequest::Snapshot {
                after_event,
                after_log,
                event_limit,
                log_limit,
            } => Ok(json!({
                "status": plane.status(),
                "readiness": plane.readiness(),
                "metrics": plane.metrics().await,
                "groups": plane.list_groups().await,
                "profiles": plane.list_profile_names().await,
                "connections": plane.connections().await,
                "events": plane.recent_events(after_event, event_limit),
                "logs": plane.recent_logs(after_log, log_limit),
            })),
            RuntimeRequest::SetOutbound { mode, policy } => serde_json::to_value(
                plane
                    .set_outbound(ControlOutboundRequest { mode, policy })
                    .await?,
            )
            .context("serialize outbound state"),
            RuntimeRequest::SelectGroup {
                group,
                member,
                retest_active,
            } => serde_json::to_value(
                plane
                    .select_group_with_options(&group, &member, retest_active)
                    .await?,
            )
            .context("serialize group selection"),
            RuntimeRequest::ClearGroupSelection {
                group,
                retest_active,
            } => serde_json::to_value(
                plane
                    .clear_group_selection_with_options(&group, retest_active)
                    .await?,
            )
            .context("serialize cleared group selection"),
            RuntimeRequest::StartGroupTest { group, member } => {
                serde_json::to_value(plane.start_group_test(&group, member.as_deref()).await?)
                    .context("serialize group test")
            }
            RuntimeRequest::GroupTest { id } => serde_json::to_value(
                plane
                    .group_test_task(id)
                    .with_context(|| format!("unknown group test task {id}"))?,
            )
            .context("serialize group test"),
            RuntimeRequest::StartEditorProtocolTest { request } => serde_json::to_value(
                EditorControl::new(&plane)
                    .start_editor_protocol_test_in_temporary_storage(request.into_core()?)?,
            )
            .context("serialize editor protocol test"),
            RuntimeRequest::EditorProtocolTest { id } => serde_json::to_value(
                EditorControl::new(&plane)
                    .editor_protocol_test(&id)
                    .context("Editor test not found")?,
            )
            .context("serialize editor protocol test"),
            RuntimeRequest::CancelEditorProtocolTest { id } => serde_json::to_value(
                EditorControl::new(&plane)
                    .cancel_editor_protocol_test(&id)
                    .context("Editor test not found")?,
            )
            .context("serialize cancelled editor protocol test"),
            RuntimeRequest::RetryEditorTestCleanup { id } => serde_json::to_value(
                EditorControl::new(&plane)
                    .retry_editor_test_cleanup(&id)
                    .await?,
            )
            .context("serialize editor test cleanup"),
            RuntimeRequest::CreateEditorAuthorizationOwner => Ok(json!({
                "owner": EditorControl::new(&plane).create_editor_tailscale_authorization_owner()?,
            })),
            RuntimeRequest::CloseEditorAuthorizationOwner { owner } => serde_json::to_value(
                EditorControl::new(&plane).close_editor_tailscale_authorization_owner(&owner),
            )
            .context("serialize closed authorization owner"),
            RuntimeRequest::StartEditorTailscaleAuthorization { request } => serde_json::to_value(
                EditorControl::new(&plane)
                    .start_editor_tailscale_authorization(request.into_core()?)?,
            )
            .context("serialize editor authorization task"),
            RuntimeRequest::EditorTailscaleAuthorization { owner, id } => {
                Ok(editor_authorization_view(
                    EditorControl::new(&plane)
                        .editor_tailscale_authorization(&owner, &id)
                        .context("Editor authorization not found")?,
                ))
            }
            RuntimeRequest::CancelEditorTailscaleAuthorization { owner, id } => {
                serde_json::to_value(
                    EditorControl::new(&plane)
                        .cancel_editor_tailscale_authorization(&owner, &id)
                        .context("Editor authorization not found")?,
                )
                .context("serialize cancelled editor authorization")
            }
            RuntimeRequest::RetryEditorAuthorizationCleanup { owner, id } => serde_json::to_value(
                EditorControl::new(&plane)
                    .retry_editor_tailscale_authorization_cleanup(&owner, &id)
                    .await?,
            )
            .context("serialize editor authorization cleanup"),
            RuntimeRequest::EditorTailscaleSave { request } => request.execute(&plane).await,
            RuntimeRequest::InspectEditorTailscalePublications => {
                let inspections = EditorControl::new(&plane)
                    .inspect_editor_tailscale_publications()
                    .await
                    .map_err(|_| anyhow!("Editor publication inspection failed"))?;
                serde_json::to_value(inspections)
                    .context("serialize editor publication inspections")
            }
            RuntimeRequest::DiscardUnpublishedEditorTailscalePublication { id } => {
                let discarded = EditorControl::new(&plane)
                    .discard_unpublished_editor_tailscale_publication(id)
                    .await
                    .map_err(|_| anyhow!("Editor unpublished publication cleanup failed"))?;
                Ok(serde_json::json!({"discarded": discarded}))
            }
            RuntimeRequest::InspectEditorTailscalePendingCount => {
                let count = EditorControl::new(&plane)
                    .inspect_editor_tailscale_pending_count()
                    .await
                    .map_err(|_| anyhow!("Editor identity staging inspection failed"))?;
                Ok(serde_json::json!({"count": count}))
            }
            RuntimeRequest::StartProviderRefresh { id, ids } => {
                serde_json::to_value(plane.start_embedded_provider_refresh_request(
                    spike_core::runtime::ControlProviderRefreshRequest { id, ids },
                )?)
                .context("serialize external resource refresh task")
            }
            RuntimeRequest::ProviderRefresh { id } => serde_json::to_value(
                plane
                    .provider_refresh_task(id)
                    .ok_or(ProviderRefreshTaskNotFound { id })?,
            )
            .context("serialize external resource refresh task"),
            RuntimeRequest::ResumeResourceSchedulers => {
                plane.resume_resource_schedulers();
                Ok(serde_json::json!({}))
            }
            RuntimeRequest::CancelGroupTest { id } => serde_json::to_value(
                plane
                    .cancel_group_test(id)
                    .with_context(|| format!("unknown group test task {id}"))?,
            )
            .context("serialize cancelled group test"),
            RuntimeRequest::Reload { expected_profile } => serde_json::to_value(
                plane
                    .reload_if_profile_matches(expected_profile.as_deref())
                    .await?,
            )
            .context("serialize reload result"),
            RuntimeRequest::UpdateGeodata {
                database,
                expected_profile,
            } => serde_json::to_value(
                plane
                    .update_geodata_if_profile_matches(database, expected_profile.as_deref())
                    .await?,
            )
            .context("serialize geodata update result"),
            RuntimeRequest::UpdateManagedProfile { expected_profile } => {
                let revision = plane
                    .update_managed_profile_if_profile_matches(expected_profile.as_deref())
                    .await?;
                Ok(json!({ "updated": true, "revision": revision }))
            }
            RuntimeRequest::PlanProfileUrlInstall { url, directory } => {
                serde_json::to_value(plane.plan_profile_url_install(&url, &directory).await?)
                    .context("serialize profile URL install plan")
            }
            RuntimeRequest::PrefetchProfileIncludes { path } => {
                let prefetched = plane.prefetch_profile_includes(&path).await?;
                Ok(json!({ "prefetched": prefetched }))
            }
            RuntimeRequest::SwitchProfile {
                name,
                expected_profile,
            } => {
                plane
                    .switch_named_profile_if_matches(&name, expected_profile.as_deref())
                    .await
            }
            RuntimeRequest::TerminateConnection { id } => {
                serde_json::to_value(plane.terminate_connection(id).await?)
                    .context("serialize connection termination")
            }
            RuntimeRequest::SetDevice { mac_address, name } => {
                serde_json::to_value(plane.set_device(&mac_address, &name).await?)
                    .context("serialize runtime devices")
            }
            RuntimeRequest::ClearDevice { mac_address } => {
                serde_json::to_value(plane.clear_device(&mac_address).await?)
                    .context("serialize runtime devices")
            }
            RuntimeRequest::QueryDns {
                name,
                qtype,
                client_mode,
            } => {
                let qtype = match qtype.to_ascii_uppercase().as_str() {
                    "A" => 1,
                    "AAAA" => 28,
                    _ => anyhow::bail!("DNS query type must be A or AAAA"),
                };
                serde_json::to_value(plane.query_dns(&name, qtype, client_mode, None).await?)
                    .context("serialize DNS query")
            }
            RuntimeRequest::FlushDns => {
                serde_json::to_value(plane.flush_dns().await?).context("serialize DNS flush")
            }
            RuntimeRequest::DnsCache => Ok(plane.dns_cache().await),
            RuntimeRequest::DnsDelay => match plane.dns_delay_ms().await {
                Ok(delay_ms) => Ok(json!({ "delay_ms": delay_ms })),
                Err(error) => anyhow::bail!("DNS delay probe failed: {error}"),
            },
            RuntimeRequest::ExplainRoute { request } => {
                serde_json::to_value(plane.explain_route(request).await?)
                    .context("serialize route explanation")
            }
            RuntimeRequest::TestPolicies { policy_names, url } => {
                serde_json::to_value(plane.test_policies(&policy_names, &url).await?)
                    .context("serialize custom URL policy probes")
            }
            RuntimeRequest::StartThroughputTest { request } => {
                serde_json::to_value(plane.start_throughput_test(request)?)
                    .context("serialize throughput test")
            }
            RuntimeRequest::ThroughputTest { id } => serde_json::to_value(
                plane
                    .throughput_test(id)
                    .with_context(|| format!("unknown throughput test task {id}"))?,
            )
            .context("serialize throughput test"),
            RuntimeRequest::CancelThroughputTest { id } => serde_json::to_value(
                plane
                    .cancel_throughput_test(id)
                    .with_context(|| format!("unknown throughput test task {id}"))?,
            )
            .context("serialize cancelled throughput test"),
            RuntimeRequest::MitmState => {
                serde_json::to_value(plane.mitm_state()).context("serialize runtime MITM state")
            }
            RuntimeRequest::Features => serde_json::to_value(json!({
                "ok": true,
                "features": plane.feature_states(),
            }))
            .context("serialize runtime features"),
            RuntimeRequest::SetFeature { name, enabled } => serde_json::to_value(json!({
                "ok": true,
                "name": name,
                "enabled": plane.set_feature_enabled(&name, enabled).await?,
            }))
            .context("serialize feature update"),
            RuntimeRequest::SetHostFeatures {
                system_proxy,
                enhanced_mode,
                helper_ready,
            } => {
                plane.set_host_feature_states(system_proxy, enhanced_mode, helper_ready);
                Ok(json!({}))
            }
            RuntimeRequest::SetMeteredModeAllowedProcesses { paths } => {
                plane.set_metered_mode_allowed_process_paths(paths)?;
                Ok(json!({}))
            }
            RuntimeRequest::CompleteHostFeatureRequest { id, enabled, error } => {
                let result = match (enabled, error) {
                    (Some(enabled), None) => Ok(enabled),
                    (None, Some(error)) => Err(error),
                    _ => anyhow::bail!("host feature response must have enabled or error"),
                };
                plane.complete_host_feature_request(id, result)?;
                Ok(json!({}))
            }
            RuntimeRequest::NetworkSummary => {
                serde_json::to_value(plane.network_summary()).context("serialize network summary")
            }
            RuntimeRequest::SetNetworkContext { context } => {
                serde_json::to_value(plane.set_network_context(context).await?)
                    .context("serialize network context update")
            }
            RuntimeRequest::ProfileDiff => plane.profile_diff().await,
            RuntimeRequest::ScriptLog { script, limit } => {
                serde_json::to_value(plane.script_records(script.as_deref(), limit))
                    .context("serialize script records")
            }
            RuntimeRequest::ScriptEditorEvaluate { request } => {
                serde_json::to_value(plane.evaluate_script_editor(request).await?)
                    .context("serialize script editor evaluation")
            }
            RuntimeRequest::ReadRemoteScriptSource { request } => {
                serde_json::to_value(plane.read_remote_script_source(request).await?)
                    .context("serialize remote script source")
            }
            RuntimeRequest::ReadProfileSectionView {
                profile_path,
                expected_revision,
                section,
                arg,
            } => {
                EditorControl::new(&plane)
                    .read_profile_section_view(
                        &profile_path,
                        expected_revision,
                        &section,
                        arg.as_deref(),
                    )
                    .await
            }
            RuntimeRequest::ReadProfileNamedSectionNames {
                profile_path,
                expected_revision,
                section,
            } => {
                EditorControl::new(&plane)
                    .read_profile_named_section_names(&profile_path, expected_revision, &section)
                    .await
            }
            RuntimeRequest::ReadCachedProfileNamedSectionNames {
                profile_path,
                section,
                expected_binding,
            } => {
                EditorControl::new(&plane)
                    .read_cached_profile_named_section_names(
                        &profile_path,
                        &section,
                        expected_binding.as_deref(),
                    )
                    .await
            }
            RuntimeRequest::ReadCachedProfileSectionView {
                profile_path,
                section,
                arg,
                expected_binding,
            } => {
                EditorControl::new(&plane)
                    .read_cached_profile_section_view(
                        &profile_path,
                        &section,
                        arg.as_deref(),
                        expected_binding.as_deref(),
                    )
                    .await
            }
            RuntimeRequest::EncryptionBenchmark { data_size_mib } => {
                plane.encryption_benchmark(data_size_mib).await
            }
            RuntimeRequest::ReadProfileSourceDocument {
                profile_path,
                expected_revision,
                section,
                arg,
                source_id,
            } => {
                EditorControl::new(&plane)
                    .read_profile_source_document(
                        &profile_path,
                        expected_revision,
                        &section,
                        arg.as_deref(),
                        &source_id,
                    )
                    .await
            }
            RuntimeRequest::ReadProfileRuleResource {
                profile_path,
                expected_revision,
                declaration,
            } => serde_json::to_value(
                EditorControl::new(&plane)
                    .read_profile_rule_resource(&profile_path, expected_revision, &declaration)
                    .await?,
            )
            .context("serialize rule resource"),
            RuntimeRequest::ReadProfileLocalRuleResource {
                profile_path,
                expected_revision,
                expected_binding,
                resource,
            } => serde_json::to_value(
                EditorControl::new(&plane)
                    .read_profile_local_rule_resource(
                        &profile_path,
                        expected_revision,
                        expected_binding.as_deref(),
                        &resource,
                    )
                    .await?,
            )
            .context("serialize rule resource"),
            RuntimeRequest::ReadCachedProfileRuleResource {
                profile_path,
                expected_binding,
                declaration,
            } => serde_json::to_value(
                EditorControl::new(&plane)
                    .read_cached_profile_rule_resource(
                        &profile_path,
                        &expected_binding,
                        &declaration,
                    )
                    .await?,
            )
            .context("serialize rule resource"),
            RuntimeRequest::ReadCachedProfileSourceDocument {
                profile_path,
                section,
                arg,
                source_id,
                expected_binding,
            } => {
                EditorControl::new(&plane)
                    .read_cached_profile_source_document(
                        &profile_path,
                        &section,
                        arg.as_deref(),
                        &source_id,
                        &expected_binding,
                    )
                    .await
            }
        }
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
                    serde_json::to_value(event.as_ref()).context("serialize runtime event")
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
    response((|| {
        let source = unsafe { parse_c_string(request_json, "request_json") }?;
        profile_editor::request(source)
    })())
}

#[unsafe(no_mangle)]
/// Prepare a TUN plan without changing interfaces, DNS, or routes.
/// # Safety
/// `config_json` points to a live NUL-terminated UTF-8 configuration string.
pub unsafe extern "C" fn spike_tun_prepare(config_json: *const c_char) -> *mut c_char {
    response((|| {
        prepare_tun(unsafe { parse_c_string(config_json, "config_json") }?)
    })())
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
    unsafe { create_runtime_with_tun(config_json, tun_descriptor, error_out, set_error) }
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
    unsafe { create_runtime_with_tun(config_json, tun_descriptor, error_out, set_error_envelope) }
}

#[cfg(unix)]
/// # Safety
/// Same contract as `spike_runtime_create_with_tun`.
unsafe fn create_runtime_with_tun(
    config_json: *const c_char,
    tun_descriptor: std::os::fd::RawFd,
    error_out: *mut *mut c_char,
    report: fn(*mut *mut c_char, anyhow::Error),
) -> *mut SpikeRuntime {
    if !error_out.is_null() {
        unsafe { *error_out = ptr::null_mut() };
    }
    let result = (|| {
        if tun_descriptor < 0 {
            anyhow::bail!("helper-managed TUN descriptor is invalid");
        }
        // SAFETY: the C caller keeps this valid borrowed descriptor open for
        // this call. Only our CLOEXEC duplicate is ever consumed or closed.
        let descriptor = unsafe { BorrowedFd::borrow_raw(tun_descriptor) }
            .try_clone_to_owned()
            .context("duplicate helper-managed TUN descriptor")?;
        // SAFETY: required by this function's C contract.
        let config_json = unsafe { parse_c_string(config_json, "config_json") }?;
        let mut config: EmbeddedConfig =
            serde_json::from_str(config_json).context("parse engine configuration")?;
        config.tun_descriptor = Some(descriptor);
        SpikeRuntime::start(config)
    })();
    match result {
        Ok(runtime) => Box::into_raw(Box::new(runtime)),
        Err(error) => {
            report(error_out, error);
            ptr::null_mut()
        }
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
        response((|| {
            let runtime = (unsafe { runtime.as_ref() }).context("runtime must not be null")?;
            anyhow::ensure!(tun_descriptor >= 0, "managed TUN descriptor is invalid");
            let json = unsafe { parse_c_string(plan_json, "plan_json") }?;
            let plan: spike_core::runtime::EmbeddedTunPlan =
                serde_json::from_str(json).context("parse managed TUN plan")?;
            let descriptor = unsafe { BorrowedFd::borrow_raw(tun_descriptor) }
                .try_clone_to_owned()
                .context("duplicate managed TUN descriptor")?;
            runtime.executor.block_on(async {
                tokio::time::timeout(Duration::from_secs(60), async {
                    if raw_ip {
                        runtime.control.attach_packet_tunnel(descriptor, plan).await
                    } else {
                        runtime.control.attach_helper_tun(descriptor, plan).await
                    }
                })
                .await
                .context("attaching managed TUN timed out")?
            })?;
            Ok(json!({ "attached": true }))
        })())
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
        response((|| {
            let runtime = (unsafe { runtime.as_ref() }).context("runtime must not be null")?;
            runtime.executor.block_on(async {
                tokio::time::timeout(Duration::from_secs(60), runtime.control.detach_helper_tun())
                    .await
                    .context("detaching managed TUN timed out")?
            })?;
            Ok(json!({ "attached": false }))
        })())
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
    unsafe { create_runtime(config_json, error_out, set_error) }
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
    unsafe { create_runtime(config_json, error_out, set_error_envelope) }
}

/// # Safety
/// `config_json` is a valid NUL-terminated UTF-8 string. If non-null,
/// `error_out` points to writable storage for one pointer.
unsafe fn create_runtime(
    config_json: *const c_char,
    error_out: *mut *mut c_char,
    report: fn(*mut *mut c_char, anyhow::Error),
) -> *mut SpikeRuntime {
    if !error_out.is_null() {
        // SAFETY: A non-null error_out is caller-owned storage for one pointer.
        unsafe { *error_out = ptr::null_mut() };
    }
    let result = (|| {
        // SAFETY: Required by this function's public contract.
        let config_json = unsafe { parse_c_string(config_json, "config_json") }?;
        let config: EmbeddedConfig =
            serde_json::from_str(config_json).context("parse engine configuration")?;
        SpikeRuntime::start(config)
    })();
    match result {
        Ok(runtime) => Box::into_raw(Box::new(runtime)),
        Err(error) => {
            report(error_out, error);
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `runtime` must be null or a live pointer returned by `spike_runtime_create`.
pub unsafe extern "C" fn spike_runtime_wait_ready(runtime: *mut SpikeRuntime) -> *mut c_char {
    let Some(runtime) = (unsafe { runtime.as_ref() }) else {
        return response(Err(anyhow!("runtime must not be null")));
    };
    response(runtime.wait_ready(None))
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
    let Some(runtime) = (unsafe { runtime.as_ref() }) else {
        return response(Err(anyhow!("runtime must not be null")));
    };
    response(runtime.wait_ready(Some(Duration::from_millis(timeout_ms))))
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
    let Some(runtime) = (unsafe { runtime.as_ref() }) else {
        return response(Err(anyhow!("runtime must not be null")));
    };
    let result = (|| {
        // SAFETY: Required by this function's public contract.
        let request_json = unsafe { parse_c_string(request_json, "request_json") }?;
        let request = serde_json::from_str(request_json).context("parse runtime request")?;
        runtime.request(request)
    })();
    response(result)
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
        self.deliver(Err(anyhow!("engine is stopping")));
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
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `runtime` must be a live pointer returned by `spike_runtime_create`.
pub unsafe extern "C" fn spike_runtime_next_event(
    runtime: *mut SpikeRuntime,
    timeout_ms: u64,
) -> *mut c_char {
    let Some(runtime) = (unsafe { runtime.as_ref() }) else {
        return response(Err(anyhow!("runtime must not be null")));
    };
    response(runtime.next_event(Duration::from_millis(timeout_ms)))
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `runtime` must be null or a live pointer returned by `spike_runtime_create`.
pub unsafe extern "C" fn spike_runtime_shutdown(runtime: *mut SpikeRuntime) {
    if let Some(runtime) = unsafe { runtime.as_ref() } {
        runtime.control.shutdown();
    }
}

#[unsafe(no_mangle)]
/// # Safety
///
/// `runtime` must be null or a live pointer returned by `spike_runtime_create`.
pub unsafe extern "C" fn spike_runtime_force_shutdown(runtime: *mut SpikeRuntime) {
    if let Some(runtime) = unsafe { runtime.as_ref() } {
        runtime.control.force_shutdown();
    }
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
    runtime.control.force_shutdown();
    runtime.join();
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
    spike_core::runtime::set_socket_owner_lookup(lookup.map(|lookup| {
        Box::new(move |queries: &[spike_core::runtime::SocketOwnerQuery]| {
            socket_owners(lookup, queries)
        }) as spike_core::runtime::SocketOwnerLookup
    }));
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
    drop(unsafe { CString::from_raw(value) });
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[path = "editor_save_tests.rs"]
    mod editor_save_acceptance;
    use super::*;
    use spike_core::runtime::ProviderRefreshRequestError;
    use std::io::{Read, Write};
    use std::path::Path;

    #[test]
    fn network_unavailable_envelope_uses_only_the_typed_cause() {
        let encode = |error| serde_json::from_str::<Value>(&envelope(Err(error))).unwrap();
        let typed = encode(
            anyhow::Error::new(spike_core::runtime::NetworkUnavailable)
                .context("resolve physical outlet before preparing TUN"),
        );
        assert_eq!(typed["code"], "network_unavailable");
        assert_eq!(typed["ok"], false);
        for message in [spike_core::runtime::NetworkUnavailable.to_string(),
            "macOS reachability did not report any interfaces".into(),
            "macOS IPv4 and IPv6 default routes use different physical interfaces (mock-one and mock-two)".into()] {
            assert!(encode(anyhow!(message)).get("code").is_none());
        }
    }

    #[test]
    fn embedded_error_envelope_preserves_provider_refresh_codes() {
        let value = |result| serde_json::from_str::<Value>(&envelope(result)).unwrap();
        assert_eq!(
            value(Ok(json!({"mock":true}))),
            json!({"ok":true,"result":{"mock":true}})
        );
        assert_eq!(
            value(Err(anyhow!("Mock failure"))),
            json!({"ok":false,"error":"Mock failure"})
        );
        // Identical text without the typed cause must never acquire a code.
        assert_eq!(
            value(Err(anyhow!(
                ProviderRefreshRequestError::Disabled.to_string()
            )))["code"],
            Value::Null
        );
        for (error, code) in [
            (
                ProviderRefreshRequestError::Disabled,
                "provider_refresh_disabled",
            ),
            (
                ProviderRefreshRequestError::NotFound,
                "provider_refresh_not_found",
            ),
        ] {
            let result = value(Err(anyhow::Error::new(error).context("Mock context")));
            assert_eq!(result["code"], code);
            assert_eq!(result["ok"], false);
            assert!(
                result["error"]
                    .as_str()
                    .unwrap()
                    .starts_with("Mock context:")
            );
        }
        assert!(
            value(Err(anyhow::Error::new(
                ProviderRefreshRequestError::Failed(anyhow!("Mock failure"))
            )))
            .get("code")
            .is_none()
        );
    }

    #[test]
    fn provider_refresh_request_accepts_explicit_ids() {
        let request: RuntimeRequest = serde_json::from_str(
            r#"{"command":"start_provider_refresh","ids":["mock-a","mock-b"]}"#,
        )
        .unwrap();
        match request {
            RuntimeRequest::StartProviderRefresh { id, ids } => {
                assert!(id.is_none());
                assert_eq!(ids, Some(vec!["mock-a".into(), "mock-b".into()]));
            }
            _ => panic!("wrong command"),
        }
    }

    #[test]
    fn envelope_carries_innermost_code_and_args_through_context() {
        use spike_core::runtime::user_error::{UserError, codes};
        let error = anyhow::Error::new(
            UserError::new(&codes::PROFILE_GROUP_MEMBER_UNAVAILABLE)
                .arg("group", "Group-A")
                .arg("member", "Missing-B"),
        )
        .context("validate group policy references")
        .context("load profile");
        let value: Value = serde_json::from_str(&envelope(Err(error))).unwrap();
        assert_eq!(
            value,
            json!({
                "ok": false,
                "error": "load profile: validate group policy references: \
                    Policy group Group-A references an unavailable policy",
                "code": "profile.group_member_unavailable",
                "args": {"group": "Group-A", "member": "Missing-B"},
            })
        );
    }

    #[test]
    fn create_ex_reports_the_error_envelope_and_create_keeps_the_message() {
        let config = CString::new("{").unwrap();
        let mut plain = ptr::null_mut();
        let mut coded = ptr::null_mut();
        // SAFETY: Live NUL-terminated input and writable error storage.
        let runtime = unsafe { spike_runtime_create(config.as_ptr(), &mut plain) };
        assert!(runtime.is_null());
        // SAFETY: As above.
        let runtime = unsafe { spike_runtime_create_ex(config.as_ptr(), &mut coded) };
        assert!(runtime.is_null());
        // SAFETY: Both pointers were just returned by the constructors.
        let (plain, coded) = unsafe {
            (
                CString::from_raw(plain).into_string().unwrap(),
                CString::from_raw(coded).into_string().unwrap(),
            )
        };
        assert!(plain.starts_with("parse engine configuration: "));
        let coded: Value = serde_json::from_str(&coded).unwrap();
        assert_eq!(coded["ok"], false);
        assert_eq!(coded["error"], plain);
        assert!(coded.get("code").is_none());
    }

    #[test]
    fn missing_provider_refresh_task_has_its_own_code() {
        let error = anyhow::Error::new(ProviderRefreshTaskNotFound { id: 23 });
        let value: Value = serde_json::from_str(&envelope(Err(error))).unwrap();
        assert_eq!(
            value,
            json!({"ok":false,"error":"unknown external resource refresh task 23",
            "code":"provider_refresh_task_not_found","args":{"id":"23"}})
        );
        let resource: Value =
            serde_json::from_str(&envelope(Err(ProviderRefreshRequestError::NotFound.into())))
                .unwrap();
        assert_eq!(resource["code"], "provider_refresh_not_found");
    }

    unsafe extern "C" fn scripted_socket_owners(
        queries: *const SpikeSocketOwnerQuery,
        count: u32,
        pids: *mut i32,
    ) -> i32 {
        let queries = unsafe { std::slice::from_raw_parts(queries, count as usize) };
        let pids = unsafe { std::slice::from_raw_parts_mut(pids, count as usize) };
        for (query, pid) in queries.iter().zip(pids) {
            let address = &query.address[..usize::from(query.address_length)];
            *pid = match (query.udp, address, query.port) {
                (0, [198, 18, 0, 1], 63099) => 581,
                (1, [198, 18, 0, 1], 63099) => 0,
                (_, [0xfd, 0, .., 2], 63099) => 582,
                (_, _, 1) => return -1,
                _ => -1,
            };
        }
        0
    }

    #[test]
    fn socket_owner_lookup_passes_canonical_source_addresses_in_one_batch() {
        let query = |udp, source: &str| spike_core::runtime::SocketOwnerQuery {
            udp,
            source: source.parse().unwrap(),
        };
        let lookup = scripted_socket_owners;
        assert_eq!(
            socket_owners(
                lookup,
                &[
                    query(false, "[::ffff:198.18.0.1]:63099"),
                    query(true, "198.18.0.1:63099"),
                    query(false, "[fd00::2]:63099"),
                ]
            ),
            Ok(vec![Some(581), None, Some(582)])
        );
        // An entry the host could not answer fails the batch.
        assert_eq!(
            socket_owners(
                lookup,
                &[
                    query(false, "198.18.0.1:63099"),
                    query(false, "198.18.0.1:63100")
                ]
            ),
            Err(())
        );
        assert_eq!(
            socket_owners(lookup, &[query(false, "198.18.0.1:1")]),
            Err(())
        );
    }
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    pub(crate) static NEXT_TEST_ROOT_ID: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn geodata_update_command_decodes_database_and_profile_binding() {
        for (name, target) in [
            (
                "country",
                spike_core::runtime::ControlGeodataDatabase::Country,
            ),
            ("asn", spike_core::runtime::ControlGeodataDatabase::Asn),
        ] {
            let request: RuntimeRequest = serde_json::from_value(json!({
                "command": "update_geodata", "database": name, "expected_profile": "/mock/Active.conf"
            })).unwrap();
            let RuntimeRequest::UpdateGeodata {
                database,
                expected_profile,
            } = request
            else {
                panic!("wrong geodata command");
            };
            assert_eq!(database, target);
            assert_eq!(expected_profile, Some(PathBuf::from("/mock/Active.conf")));
        }
        for value in [
            json!({ "command": "update_geodata" }),
            json!({ "command": "update_geodata", "database": "all" }),
        ] {
            assert!(serde_json::from_value::<RuntimeRequest>(value).is_err());
        }
    }

    #[cfg(unix)]
    fn editor_save_requests(owner: &str) -> Vec<Value> {
        let definition =
            spike_core::profile::parse_proxy_definition("tailscale,section-name=mock-tunnel")
                .unwrap();
        let mut requests = Vec::new();
        for operation in [
            "stage_identity",
            "prepare_preview",
            "prepare_copy_preview",
            "prepare_copy_files",
            "begin_copy_files",
            "prepare_publication",
            "seal_candidates",
            "seal_restores",
            "checkpoint",
            "begin_files",
            "prepare_registration",
            "prepare_candidate_runtime",
            "prepare_runtime_commit",
            "prepare_production_runtime",
            "exchange_registration_selection",
            "commit_inactive_save",
            "commit_current_save",
        ] {
            let mut request = json!({"operation":operation,"owner":owner,"id":"1".repeat(32)});
            match operation {
                "prepare_copy_preview" => {
                    request["node"] = json!({"profile_path":"/mock-private/profile.conf","proxy_path":"/mock-private/profile.conf",
                        "expected_binding":"mock-private-binding","mutation":{"kind":"add","name":"Copy","definition":definition},
                        "tunnel_sources":[]});
                    request["keystore"] = Value::Null;
                    request["acknowledge_shared_references"] = json!(false);
                }
                "prepare_copy_files" => {
                    request["preview_id"] = json!("2".repeat(32));
                    for field in ["creations", "candidates", "restores"] {
                        request[field] = json!([{"target":"/mock-private/profile.conf","path":"/mock-private/staged.tmp"}]);
                    }
                }
                "begin_copy_files" => {
                    request["preview_id"] = json!("2".repeat(32));
                    request["publication_id"] = json!("3".repeat(32));
                    request["receipt_id"] = json!("4".repeat(32));
                }
                "prepare_preview" => {
                    request["node"] = json!({"kind":"proxy","proxy_path":"/mock-private/profile.conf",
                        "mutation":{"kind":"add","name":"Mock","definition":definition}});
                    request["keystore"] = json!({"expected_binding":"mock-private-binding","sources":[{
                        "path":"/mock-private/keys.conf", "original":"# mock-secret",
                        "mutations":[]
                    }]});
                    request["acknowledge_shared_references"] = json!(false);
                }
                "prepare_publication" => {
                    request["preview_id"] = json!("2".repeat(32));
                }
                "seal_candidates" | "seal_restores" => {
                    request["preview_id"] = json!("2".repeat(32));
                    request["publication_id"] = json!("3".repeat(32));
                    request["files"] = json!([{"target":"/mock-private/profile.conf","path":"/mock-private/staged.tmp"}]);
                }
                "checkpoint" | "begin_files" => {
                    request["preview_id"] = json!("2".repeat(32));
                    request["publication_id"] = json!("3".repeat(32));
                    request["candidate_id"] = json!("4".repeat(32));
                    request["restore_id"] = json!("5".repeat(32));
                }
                "prepare_registration"
                | "prepare_candidate_runtime"
                | "prepare_runtime_commit"
                | "prepare_production_runtime"
                | "exchange_registration_selection"
                | "commit_inactive_save"
                | "commit_current_save" => {
                    request["preview_id"] = json!("2".repeat(32));
                    request["publication_id"] = json!("3".repeat(32));
                    request["token"] = json!("4".repeat(32));
                    if matches!(
                        operation,
                        "prepare_production_runtime"
                            | "exchange_registration_selection"
                            | "commit_inactive_save"
                            | "commit_current_save"
                    ) {
                        request["intent"] = json!("5".repeat(32));
                    }
                }
                _ => {}
            }
            requests.push(json!({"command":"editor_tailscale_save","request":request}));
        }
        requests
    }

    #[cfg(unix)]
    #[test]
    fn unpublished_publication_cleanup_contract_accepts_only_an_opaque_id() {
        let id = "1".repeat(32);
        let request: RuntimeRequest = serde_json::from_value(json!({
            "command": "discard_unpublished_editor_tailscale_publication", "id": id,
        }))
        .unwrap();
        assert!(
            matches!(request, RuntimeRequest::DiscardUnpublishedEditorTailscalePublication { id: value } if value == id)
        );
        for field in ["state_root", "owner", "path", "force"] {
            let mut request =
                json!({"command": "discard_unpublished_editor_tailscale_publication", "id": id});
            request[field] = json!("mock");
            assert!(serde_json::from_value::<RuntimeRequest>(request).is_err());
        }
        assert!(
            serde_json::from_value::<RuntimeRequest>(json!({
                "command": "discard_unpublished_editor_tailscale_publication",
            }))
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn editor_publication_inspection_contract_returns_state_and_cleanup_eligibility() {
        let pending: RuntimeRequest = serde_json::from_value(json!({
            "command": "inspect_editor_tailscale_pending_count"
        }))
        .unwrap();
        assert!(matches!(
            pending,
            RuntimeRequest::InspectEditorTailscalePendingCount
        ));
        use spike_editor::{
            EditorTailscaleJournalInspection, EditorTailscaleJournalState as State,
        };

        let request: RuntimeRequest = serde_json::from_value(json!({
            "command": "inspect_editor_tailscale_publications"
        }))
        .unwrap();
        assert!(matches!(
            request,
            RuntimeRequest::InspectEditorTailscalePublications
        ));
        for (state, expected) in [
            (State::InUse, "in_use"),
            (State::InvalidJournal, "invalid_journal"),
            (State::IdentityChanged, "identity_changed"),
            (State::OriginalSources, "original_sources"),
            (
                State::CandidateSourcesUnconfirmed,
                "candidate_sources_unconfirmed",
            ),
            (State::MixedSources, "mixed_sources"),
            (State::SourceChanged, "source_changed"),
            (State::RegistrationChanged, "registration_changed"),
            (State::RegistrationUnconfirmed, "registration_unconfirmed"),
            (
                State::RuntimeCommitUnconfirmed,
                "runtime_commit_unconfirmed",
            ),
            (
                State::SelectionExchangeUnconfirmed,
                "selection_exchange_unconfirmed",
            ),
            (State::SaveCommitUnconfirmed, "save_commit_unconfirmed"),
            (
                State::RuntimeActivationUnconfirmed,
                "runtime_activation_unconfirmed",
            ),
            (
                State::RuntimeActivatedUnconfirmed,
                "runtime_activated_unconfirmed",
            ),
        ] {
            let id = "1".repeat(32);
            let value = serde_json::to_value(vec![EditorTailscaleJournalInspection {
                id: id.clone(),
                state,
                can_discard_unpublished: false,
            }])
            .unwrap();
            assert_eq!(
                value,
                json!([{"id": id, "state": expected, "can_discard_unpublished": false}])
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn editor_save_contract_keeps_requests_private_and_scrubs_decode_errors() {
        for value in editor_save_requests("mock-private-owner") {
            let parsed: RuntimeRequest = serde_json::from_value(value.clone()).unwrap();
            let debug = format!("{parsed:?}");
            assert!(!debug.contains("mock-private"));
            assert!(!debug.contains("mock-secret"));
            let mut unknown = value.clone();
            unknown["request"]["mock-secret-field"] = json!("mock-secret");
            let error = serde_json::from_value::<RuntimeRequest>(unknown).unwrap_err();
            assert!(error.to_string().contains("Invalid editor save request"));
            assert!(!error.to_string().contains("mock-secret"));
            let mut invalid = value.clone();
            invalid["request"]["operation"] = json!("mock-secret-operation");
            let error = serde_json::from_value::<RuntimeRequest>(invalid).unwrap_err();
            assert!(!error.to_string().contains("mock-secret"));
            for required in ["owner", "id"] {
                let mut missing = value.clone();
                missing["request"].as_object_mut().unwrap().remove(required);
                assert!(serde_json::from_value::<RuntimeRequest>(missing).is_err());
            }
            for required in [
                "preview_id",
                "publication_id",
                "token",
                "intent",
                "receipt_id",
                "creations",
                "candidates",
                "restores",
                "node",
                "acknowledge_shared_references",
            ] {
                if value["request"].get(required).is_some() {
                    let mut missing = value.clone();
                    missing["request"].as_object_mut().unwrap().remove(required);
                    assert!(serde_json::from_value::<RuntimeRequest>(missing).is_err());
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn editor_save_rejections_cross_c_abi_without_writes_or_materials() {
        let (mut runtime, root, _) = start_test_runtime();
        let before = std::fs::read(root.join("profile.conf")).unwrap();
        let status = abi_request(&mut runtime, json!({"command":"status"}));
        let owner = abi_request(
            &mut runtime,
            json!({"command":"create_editor_authorization_owner"}),
        );
        let owner = owner["result"]["owner"].as_str().unwrap();
        let closed = abi_request(
            &mut runtime,
            json!({"command":"create_editor_authorization_owner"}),
        );
        let closed = closed["result"]["owner"].as_str().unwrap();
        let retired = abi_request(
            &mut runtime,
            json!({"command":"close_editor_authorization_owner","owner":closed}),
        );
        assert_eq!(retired["ok"], true);
        for request in [owner, closed, "mock-private-unknown-owner"]
            .into_iter()
            .flat_map(editor_save_requests)
        {
            let denied = abi_request(&mut runtime, request.clone());
            assert_eq!(denied["ok"], false);
            assert!(
                denied
                    .to_string()
                    .contains("Editor save operation unavailable or changed")
            );
            assert!(!denied.to_string().contains("mock-private"));
            assert!(!denied.to_string().contains("mock-secret"));
            let mut malformed = request.clone();
            malformed["request"]["operation"] = json!("mock-secret-operation");
            let denied = abi_request(&mut runtime, malformed);
            assert_eq!(denied["ok"], false);
            assert!(!denied.to_string().contains("mock-secret"));
        }
        assert_eq!(std::fs::read(root.join("profile.conf")).unwrap(), before);
        let after = abi_request(&mut runtime, json!({"command":"status"}));
        assert_eq!(after["result"]["revision"], status["result"]["revision"]);
        assert!(!root.join("state/tailscale").exists());
        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn editor_authorization_request_contract_keeps_material_private() {
        let definition = spike_core::profile::parse_proxy_definition(
            "tailscale,section-name=mock-private-tunnel",
        )
        .unwrap();
        let request = json!({
            "owner":"mock-private-owner", "path":"/mock-private/profile.conf",
            "source_path":"/mock-private/nodes.conf", "expected_binding":"mock-private-binding",
            "expected_revision":7, "definition":definition,
            "keystore_draft":{"expected_binding":"mock-private-binding","sources":[{
                "path":"/mock-private/keys.conf", "original":"[Keystore]\nMock=base64=mock-secret",
                "mutations":[{"operation":"add","name":"MockNew","definition":{
                    "parameters":[["base64","mock-secret"]]
                }}]
            }]}
        });
        let parsed: EditorAuthorizationRequest = serde_json::from_value(request.clone()).unwrap();
        assert!(!format!("{parsed:?}").contains("mock-private"));
        assert!(!format!("{parsed:?}").contains("mock-secret"));
        let converted = parsed.into_core().unwrap();
        assert_eq!(
            converted.source_path,
            PathBuf::from("/mock-private/nodes.conf")
        );
        assert!(converted.keystore_draft.is_some());
        for required in ["owner", "source_path", "expected_revision"] {
            let mut missing = request.clone();
            missing.as_object_mut().unwrap().remove(required);
            assert!(serde_json::from_value::<EditorAuthorizationRequest>(missing).is_err());
        }
        for field in ["auth_url", "storage_parent", "timeout_ms"] {
            let mut unknown = request.clone();
            unknown[field] = json!("mock-secret");
            assert!(serde_json::from_value::<EditorAuthorizationRequest>(unknown).is_err());
        }
        let mut copied = request.clone();
        copied["named_tunnel_copy_origin"] = json!("mock-private-tunnel");
        assert!(
            serde_json::from_value::<EditorAuthorizationRequest>(copied)
                .unwrap()
                .into_core()
                .is_err()
        );
        let command: RuntimeRequest = serde_json::from_value(json!({
            "command":"start_editor_tailscale_authorization", "request":request
        }))
        .unwrap();
        assert!(!format!("{command:?}").contains("mock-secret"));
        assert!(!format!("{command:?}").contains("mock-private"));
    }

    #[cfg(unix)]
    #[test]
    fn editor_authorization_query_withholds_url_outside_waiting_state() {
        use spike_editor::{
            EditorTailscaleAuthorizationTask as Task,
            EditorTailscaleAuthorizationTaskStatus as Status,
            EditorTailscaleAuthorizationTaskView as View,
        };
        for status in [
            Status::Starting,
            Status::WaitingForUser,
            Status::Authorizing,
            Status::Authorized,
            Status::Cancelling,
            Status::Cancelled,
            Status::Expired,
            Status::Failed,
            Status::CleanupRequired,
            Status::Retiring,
        ] {
            let task = Task {
                id: "mock-id".into(),
                status,
            };
            assert!(!serde_json::to_string(&task).unwrap().contains("auth_url"));
            let result = editor_authorization_view(View {
                task,
                auth_url: Some("https://login.example.test/mock-secret".parse().unwrap()),
            });
            assert_eq!(
                result["auth_url"].is_string(),
                status == Status::WaitingForUser
            );
            if status != Status::WaitingForUser {
                assert!(!result.to_string().contains("mock-secret"));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn editor_authorization_owner_and_rejection_cross_c_abi() {
        let (mut runtime, root, _) = start_test_runtime();
        let status = abi_request(&mut runtime, json!({"command":"status"}))["result"].clone();
        let before = std::fs::read(root.join("profile.conf")).unwrap();
        let owner = abi_request(
            &mut runtime,
            json!({"command":"create_editor_authorization_owner"}),
        );
        assert_eq!(owner["ok"], true);
        let owner = owner["result"]["owner"].as_str().unwrap().to_owned();
        assert_eq!(owner.len(), 32);
        let definition =
            spike_core::profile::parse_proxy_definition("tailscale,section-name=mock-tunnel")
                .unwrap();
        let request = json!({
            "owner":owner, "path":root.join("profile.conf"), "source_path":root.join("profile.conf"),
            "expected_binding":"mock-stale-binding", "expected_revision":status["revision"],
            "definition":definition
        });
        let started = abi_request(
            &mut runtime,
            json!({"command":"start_editor_tailscale_authorization","request":request}),
        );
        assert_eq!(started["ok"], true, "{started}");
        let id = started["result"]["id"].as_str().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let query = abi_request(
                &mut runtime,
                json!({"command":"editor_tailscale_authorization","owner":owner,"id":id}),
            );
            assert_eq!(query["ok"], true, "{query}");
            assert!(query["result"]["auth_url"].is_null());
            if query["result"]["status"] == "failed" {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "authorization rejection did not settle"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        for command in [
            "editor_tailscale_authorization",
            "cancel_editor_tailscale_authorization",
            "retry_editor_authorization_cleanup",
        ] {
            let wrong = abi_request(
                &mut runtime,
                json!({"command":command,"owner":"mock-secret","id":id}),
            );
            assert_eq!(wrong["ok"], false);
            assert!(!wrong.to_string().contains("mock-secret"));
        }
        let closed = abi_request(
            &mut runtime,
            json!({"command":"close_editor_authorization_owner","owner":owner}),
        );
        assert_eq!(closed["ok"], true);
        let late = abi_request(
            &mut runtime,
            json!({"command":"start_editor_tailscale_authorization","request":request}),
        );
        assert_eq!(late["ok"], false);
        assert!(!late.to_string().contains("mock-stale-binding"));
        assert_eq!(std::fs::read(root.join("profile.conf")).unwrap(), before);
        let after = abi_request(&mut runtime, json!({"command":"status"}));
        assert_eq!(after["result"]["revision"], status["revision"]);
        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn editor_protocol_request_contract_keeps_private_fields_out_of_debug() {
        let definition = spike_core::profile::parse_proxy_definition(
            "http,proxy.example.test,8080,username=mock-user,password=mock-secret",
        )
        .unwrap();
        let mut request = json!({
            "path":"/mock-private/profile.conf", "expected_binding":"mock-binding",
            "expected_revision":7, "definition":definition, "timeout_ms":5000
        });
        request["named_tunnel_draft"] = json!({
            "profile_path":"/mock-private/profile.conf", "proxy_path":"/mock-private/profile.conf",
            "expected_binding":"mock-binding", "mutation":{
                "kind":"update", "line":1, "expected_raw_line":"Draft = mock-secret",
                "definition":request["definition"]
            }, "tunnel_sources":[{
                "path":"/mock-private/tunnel.conf", "section":"Tailscale", "name":"mock-tunnel",
                "changes":[{"key":"auth-key","expected_value":"mock-secret","value":"mock-secret"}],
                "declarations":[]
            }]
        });
        request["named_tunnel_copy_origin"] = json!("mock-private-origin");
        request["keystore_draft"] = json!({
            "expected_binding":"mock-binding", "sources":[{
                "path":"/mock-private/keys.conf", "original":"[Keystore]\nMock = base64=mock-key-material",
                "mutations":[{"operation":"add","name":"MockNew","definition":{
                    "parameters":[["base64","mock-key-material"],["password","mock-secret"]]
                }}]
            }]
        });
        let parsed: EditorDraftProbeRequest = serde_json::from_value(request.clone()).unwrap();
        let debug = format!("{parsed:?}");
        for private in [
            "mock-private",
            "mock-binding",
            "proxy.example.test",
            "mock-secret",
            "mock-private-origin",
            "mock-key-material",
        ] {
            assert!(!debug.contains(private));
        }
        let converted = parsed.into_core().unwrap();
        assert_eq!(converted.keystore_draft.unwrap().sources.len(), 1);
        let dependency = converted.named_tunnel_draft.unwrap();
        assert_eq!(
            dependency.original_name.as_deref(),
            Some("mock-private-origin")
        );
        let mut unknown_keystore_field = request.clone();
        unknown_keystore_field["keystore_draft"]["sources"][0]["replacement_text"] =
            json!("mock-key-material");
        assert!(serde_json::from_value::<EditorDraftProbeRequest>(unknown_keystore_field).is_err());
        let mut missing_draft = request.clone();
        missing_draft
            .as_object_mut()
            .unwrap()
            .remove("named_tunnel_draft");
        assert!(
            serde_json::from_value::<EditorDraftProbeRequest>(missing_draft)
                .unwrap()
                .into_core()
                .is_err()
        );
        for required in ["expected_revision", "timeout_ms"] {
            let mut missing = request.clone();
            missing.as_object_mut().unwrap().remove(required);
            assert!(serde_json::from_value::<EditorDraftProbeRequest>(missing).is_err());
        }
        let mut unknown = request.clone();
        unknown["storage_parent"] = json!("/mock-private/storage");
        assert!(serde_json::from_value::<EditorDraftProbeRequest>(unknown).is_err());
        serde_json::from_value::<RuntimeRequest>(json!({
            "command":"start_editor_protocol_test", "request":request
        }))
        .unwrap();
        for command in [
            "editor_protocol_test",
            "cancel_editor_protocol_test",
            "retry_editor_test_cleanup",
        ] {
            serde_json::from_value::<RuntimeRequest>(json!({"command":command,"id":"mock-id"}))
                .unwrap();
        }
    }

    #[cfg(unix)]
    fn abi_request(runtime: &mut SpikeRuntime, request: serde_json::Value) -> serde_json::Value {
        let input = CString::new(request.to_string()).unwrap();
        // Both pointers remain live throughout the synchronous ABI call.
        let output = unsafe { spike_runtime_request(runtime, input.as_ptr()) };
        assert!(!output.is_null());
        let text = unsafe { CStr::from_ptr(output) }
            .to_str()
            .unwrap()
            .to_owned();
        unsafe { spike_string_free(output) };
        serde_json::from_str(&text).unwrap()
    }

    #[cfg(unix)]
    fn wait_editor_task(runtime: &mut SpikeRuntime, id: &serde_json::Value) -> serde_json::Value {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let response = abi_request(runtime, json!({"command":"editor_protocol_test","id":id}));
            assert_eq!(response["ok"], true, "{response}");
            if !matches!(
                response["result"]["status"].as_str(),
                Some("running" | "cancelling")
            ) {
                return response;
            }
            assert!(Instant::now() < deadline, "editor task did not settle");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(unix)]
    #[test]
    fn editor_protocol_tasks_cross_c_abi_without_mutating_source() {
        let (mut runtime, root, _) = start_test_runtime();
        let status = abi_request(&mut runtime, json!({"command":"status"}))["result"].clone();
        let before = std::fs::read(root.join("profile.conf")).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (started, observed) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            for cancelled in [false, true] {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                for _ in 0..if cancelled { 1 } else { 2 } {
                    let mut header = Vec::new();
                    while !header.ends_with(b"\r\n\r\n") {
                        assert!(header.len() < 8192);
                        let mut byte = [0];
                        stream.read_exact(&mut byte).unwrap();
                        header.push(byte[0]);
                    }
                    assert!(header.starts_with(b"HEAD http://probe.example.test/check "));
                    if cancelled {
                        started.send(()).unwrap();
                        assert_eq!(stream.read(&mut [0]).unwrap(), 0);
                    } else {
                        stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\nSet-Cookie: mock-secret\r\n\r\n").unwrap();
                    }
                }
            }
        });
        let definition = spike_core::profile::parse_proxy_definition(&format!(
            "http,127.0.0.1,{port},username=mock-user,password=mock-secret,test-url=http://probe.example.test/check"
        )).unwrap();
        let request = json!({"command":"start_editor_protocol_test","request":{
            "path":status["profile"], "expected_revision":status["revision"],
            "definition":definition, "timeout_ms":5000
        }});
        let first = abi_request(&mut runtime, request.clone());
        assert_eq!(first["ok"], true, "{first}");
        let completed = wait_editor_task(&mut runtime, &first["result"]["id"]);
        assert_eq!(completed["result"]["status"], "succeeded", "{completed}");
        assert_eq!(completed["result"]["result"]["ok"], true);
        let second = abi_request(&mut runtime, request);
        assert_eq!(second["ok"], true, "{second}");
        observed.recv_timeout(Duration::from_secs(10)).unwrap();
        let cancelled = abi_request(
            &mut runtime,
            json!({
                "command":"cancel_editor_protocol_test", "id":second["result"]["id"]
            }),
        );
        assert_eq!(cancelled["ok"], true);
        let settled = wait_editor_task(&mut runtime, &second["result"]["id"]);
        assert_eq!(settled["result"]["status"], "cancelled", "{settled}");
        for command in [
            "editor_protocol_test",
            "cancel_editor_protocol_test",
            "retry_editor_test_cleanup",
        ] {
            let unknown = abi_request(&mut runtime, json!({"command":command,"id":"mock-secret"}));
            assert_eq!(unknown["ok"], false);
            assert!(!unknown.to_string().contains("mock-secret"));
        }
        for response in [first, completed, second, cancelled, settled] {
            for private in ["mock-secret", "probe.example.test", "mock-user"] {
                assert!(!response.to_string().contains(private));
            }
        }
        assert_eq!(std::fs::read(root.join("profile.conf")).unwrap(), before);
        let after = abi_request(&mut runtime, json!({"command":"status"}));
        assert_eq!(after["result"]["revision"], status["revision"]);
        runtime.control.shutdown();
        runtime.join();
        server.join().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn editor_named_tunnel_draft_crosses_c_abi_and_probes_the_unsaved_peer() {
        for mode in ["update", "add", "duplicate"] {
            let (mut runtime, root, _) = start_test_runtime();
            let revision =
                abi_request(&mut runtime, json!({"command":"status"}))["result"]["revision"]
                    .clone();
            let saved = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let edited = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            edited
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            saved.set_nonblocking(true).unwrap();
            let peer = |address| {
                format!(
                    "(public-key=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=,allowed-ips=192.0.2.0/24,endpoint={address})"
                )
            };
            let saved_peer = peer(saved.local_addr().unwrap());
            let path = root.join("Edited.conf");
            let raw_node = "Draft = wireguard,section-name=mock-tunnel";
            let source = format!(
                "[Proxy]\n{raw_node}\n[Keystore]\nMockKey = type=openssh-private-key,base64=bW9jaw==\n[WireGuard mock-tunnel]\nprivate-key=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nself-ip=192.0.2.2\npeer={saved_peer}\n[Rule]\nFINAL,DIRECT\n"
            );
            std::fs::write(&path, &source).unwrap();
            let entry = spike_core::profile::proxy_profile_entries(&source)
                .unwrap()
                .into_iter()
                .find(|entry| entry.name == "Draft")
                .unwrap();
            let name = if mode == "update" {
                "mock-tunnel"
            } else {
                "mock-new"
            };
            let definition = spike_core::profile::parse_proxy_definition(&format!(
                "wireguard,section-name={name}"
            ))
            .unwrap();
            let input = CString::new(
                json!({"command":"cached_named_tunnel_proxy_sources",
                    "path":path, "proxy_path":path, "cache_dir":root.join("cache"),
                    "installed_dir":root.join("state/modules"), "definition":definition
                })
                .to_string(),
            )
            .unwrap();
            let output = unsafe { spike_profile_editor_request(input.as_ptr()) };
            assert!(!output.is_null());
            let sources: serde_json::Value =
                serde_json::from_str(unsafe { CStr::from_ptr(output) }.to_str().unwrap()).unwrap();
            unsafe { spike_string_free(output) };
            assert_eq!(sources["ok"], true);
            let sources = &sources["result"];
            let mut mutation = json!({"kind":mode,"definition":definition});
            if mode != "add" {
                mutation["line"] = json!(entry.line);
                mutation["expected_raw_line"] = json!(entry.raw_line);
            }
            if mode != "update" {
                mutation["name"] = json!("Unsaved");
            }
            let mut changes = vec![
                json!({"key":"peer", "expected_value":if mode == "add" { "" } else { &saved_peer }, "value":peer(edited.local_addr().unwrap())}),
            ];
            if mode == "add" {
                changes.extend([
                json!({"key":"private-key","expected_value":"","value":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}),
                json!({"key":"self-ip","expected_value":"","value":"192.0.2.2"}),
            ]);
            }
            let command = json!({"command":"start_editor_protocol_test", "request":{
                "path":path, "expected_revision":revision, "expected_binding":sources["namespace_binding"],
                "named_tunnel_copy_origin":if mode == "duplicate" { Some("mock-tunnel") } else { None },
                "definition":definition, "timeout_ms":5000, "named_tunnel_draft":{
                    "profile_path":sources["sources"]["profile_path"], "proxy_path":sources["sources"]["proxy_path"],
                    "expected_binding":sources["sources"]["binding"], "mutation":mutation, "tunnel_sources":[{
                        "path":sources["sources"]["proxy_path"], "section":"WireGuard", "name":name,
                        "changes":changes,
                        "declarations":[]
                    }]
                }, "keystore_draft":{
                    "expected_binding":sources["namespace_binding"], "sources":[{
                        "path":path, "original":source, "mutations":[{
                            "operation":"update", "line":4,
                            "expected_raw_line":"MockKey = type=openssh-private-key,base64=bW9jaw==\n",
                            "definition":{"parameters":[["type","openssh-private-key"],["base64","bW9jay1uZXc="]]}
                        }]
                    }]
                }
            }});
            if mode == "update" {
                let mut invalid = command.clone();
                invalid["request"]["keystore_draft"]["expected_binding"] =
                    json!("mock-stale-keystore-binding");
                let rejected = abi_request(&mut runtime, invalid);
                assert_eq!(rejected["ok"], true, "{rejected}");
                let failed = wait_editor_task(&mut runtime, &rejected["result"]["id"]);
                assert_eq!(failed["result"]["status"], "failed", "{failed}");
                assert!(!failed.to_string().contains("mock-stale-keystore-binding"));
                edited.set_nonblocking(true).unwrap();
                assert_eq!(
                    edited.recv_from(&mut [0; 2048]).unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
                edited.set_nonblocking(false).unwrap();
            }
            if mode == "duplicate" {
                let mut invalid = command.clone();
                invalid["request"]["named_tunnel_copy_origin"] = json!("mock-foreign-origin");
                let rejected = abi_request(&mut runtime, invalid);
                assert_eq!(rejected["ok"], true, "{rejected}");
                let failed = wait_editor_task(&mut runtime, &rejected["result"]["id"]);
                assert_eq!(failed["result"]["status"], "failed", "{failed}");
                assert!(!failed.to_string().contains("mock-foreign-origin"));
                edited.set_nonblocking(true).unwrap();
                assert_eq!(
                    edited.recv_from(&mut [0; 2048]).unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
                edited.set_nonblocking(false).unwrap();
            }
            let started = abi_request(&mut runtime, command);
            assert_eq!(started["ok"], true, "{started}");
            let mut packet = [0; 2048];
            let received = edited.recv_from(&mut packet).unwrap_or_else(|error| {
                let task = abi_request(
                    &mut runtime,
                    json!({"command":"editor_protocol_test","id":started["result"]["id"]}),
                );
                panic!("unsaved peer did not receive a probe ({error}); task: {task}");
            });
            assert!(received.0 >= 148);
            assert_eq!(&packet[..4], &[1, 0, 0, 0]);
            assert_eq!(
                saved.recv_from(&mut packet).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            let cancelled = abi_request(
                &mut runtime,
                json!({"command":"cancel_editor_protocol_test","id":started["result"]["id"]}),
            );
            assert_eq!(cancelled["ok"], true);
            let settled = wait_editor_task(&mut runtime, &started["result"]["id"]);
            assert_eq!(settled["result"]["status"], "cancelled", "{settled}");
            assert!(!settled.to_string().contains("AQEBA"));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
            assert_eq!(
                abi_request(&mut runtime, json!({"command":"status"}))["result"]["revision"],
                revision
            );
            runtime.control.shutdown();
            runtime.join();
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn removed_packet_socket_is_rejected_before_profile_or_directory_access() {
        let config: EmbeddedConfig = serde_json::from_value(json!({
            "profile_path": "/missing/profile.conf", "packet_tunnel_socket": "/missing/bridge.sock"
        }))
        .unwrap();
        assert!(
            config
                .into_options()
                .err()
                .unwrap()
                .to_string()
                .contains("packet_tunnel_socket has been removed")
        );
    }

    fn reserve_port() -> u16 {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn post_stop(port: u16) -> String {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        stream
            .write_all(
                b"POST /spike/stop HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer test-token\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    }

    unsafe extern "C" fn send_async_response(context: *mut c_void, response: *mut c_char) {
        // SAFETY: Tests pass a boxed `Sender<String>`; the callback runs once
        // and takes ownership of it.
        let sender = unsafe { Box::from_raw(context.cast::<std::sync::mpsc::Sender<String>>()) };
        let text = unsafe { CStr::from_ptr(response) }
            .to_str()
            .unwrap()
            .to_owned();
        unsafe { spike_string_free(response) };
        sender.send(text).unwrap();
    }

    fn async_request(
        runtime: *mut SpikeRuntime,
        request: &str,
    ) -> std::sync::mpsc::Receiver<String> {
        let (sender, receiver) = std::sync::mpsc::channel();
        let context = Box::into_raw(Box::new(sender));
        let input = CString::new(request).unwrap();
        unsafe {
            spike_runtime_request_async(
                runtime,
                input.as_ptr(),
                Some(send_async_response),
                context.cast(),
            );
        }
        receiver
    }

    fn async_envelope(receiver: &std::sync::mpsc::Receiver<String>) -> serde_json::Value {
        let text = receiver.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(
            receiver.recv_timeout(Duration::from_millis(50)).is_err(),
            "callback ran more than once"
        );
        serde_json::from_str(&text).unwrap()
    }

    #[test]
    fn async_request_reports_immediate_failures_through_the_callback() {
        let null = async_envelope(&async_request(ptr::null_mut(), r#"{"command":"status"}"#));
        assert_eq!(null["ok"], false);
        assert!(null["error"].as_str().unwrap().contains("must not be null"));

        let (runtime, root, _) = start_test_runtime();
        let runtime = Box::into_raw(Box::new(runtime));
        let malformed = async_envelope(&async_request(runtime, r#"{"command":"mock-unknown"}"#));
        assert_eq!(malformed["ok"], false);
        assert!(
            malformed["error"]
                .as_str()
                .unwrap()
                .contains("parse runtime request")
        );
        unsafe { spike_runtime_destroy(runtime) };
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn async_request_matches_the_blocking_envelope() {
        let (runtime, root, _) = start_test_runtime();
        let blocking = runtime.request(RuntimeRequest::Readiness).unwrap();
        let runtime = Box::into_raw(Box::new(runtime));
        let receiver = async_request(runtime, r#"{"command":"readiness"}"#);
        let envelope = async_envelope(&receiver);
        assert_eq!(envelope["ok"], true, "{envelope}");
        assert_eq!(envelope["result"], blocking);
        unsafe { spike_runtime_destroy(runtime) };
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn dropped_async_completion_reports_stopping_once() {
        let (sender, receiver) = std::sync::mpsc::channel::<String>();
        let context = Box::into_raw(Box::new(sender));
        drop(RequestCompletion {
            callback: Some(send_async_response),
            context: context.cast(),
        });
        let envelope = async_envelope(&receiver);
        assert_eq!(envelope["ok"], false);
        assert_eq!(envelope["error"], "engine is stopping");
    }

    fn start_test_runtime() -> (SpikeRuntime, PathBuf, u16) {
        start_test_runtime_with_mitm("")
    }

    fn start_test_runtime_with_mitm(mitm: &str) -> (SpikeRuntime, PathBuf, u16) {
        start_test_runtime_with_setup(mitm, |_| {})
    }

    fn start_test_runtime_with_setup(
        extra: &str,
        setup: impl FnOnce(&Path),
    ) -> (SpikeRuntime, PathBuf, u16) {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "spike-ffi-stop-{}-{nonce}-{}",
            std::process::id(),
            NEXT_TEST_ROOT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).unwrap();
        setup(&root);
        let profile = root.join("profile.conf");
        std::fs::write(
            &profile,
            format!("[General]\nloglevel = error\n[Proxy Group]\nPROXY = select, DIRECT, REJECT\n[Rule]\nFINAL,PROXY\n{extra}"),
        )
        .unwrap();
        let port = reserve_port();
        let config: EmbeddedConfig = serde_json::from_value(json!({
            "profile_path": profile,
            "mixed_port": reserve_port(),
            "dashboard_api_port": port,
            "dashboard_api_token": "test-token",
            "cache_dir": root.join("cache"),
            "state_dir": root.join("state"),
            "runtime_dir": root.join("runtime"),
        }))
        .unwrap();
        let runtime = SpikeRuntime::start(config).unwrap();
        runtime.wait_ready(Some(Duration::from_secs(10))).unwrap();
        (runtime, root, port)
    }

    fn run_module_changes(
        runtime: &SpikeRuntime,
        id: &str,
        changes: serde_json::Value,
    ) -> serde_json::Value {
        let tasks = runtime.request(RuntimeRequest::ModuleUpdateTasks).unwrap();
        let request = serde_json::from_value(
            json!({"id":id,"task_namespace":tasks["task_namespace"],"changes":changes}),
        )
        .unwrap();
        runtime
            .request(RuntimeRequest::StartModuleUpdate { request })
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let task = runtime
                .request(RuntimeRequest::ModuleUpdate { id: id.into() })
                .unwrap();
            if task["status"] != "running" {
                return task;
            }
            assert!(Instant::now() < deadline, "module task did not settle");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn installed_module_source_edits_preserve_instance_and_reject_stale_or_invalid_content() {
        let (runtime, root, port) = start_test_runtime_with_mitm(
            "[MITM]\nenabled = false\nhostname = source.example.test\n",
        );
        let profile = root.join("profile.conf");
        let modules = root.join("state/modules");
        std::fs::create_dir_all(&modules).unwrap();
        let path = modules.join("Example.sgmodule");
        let original = "#!name=Example Module\r\n#!arguments=host=default.example.test\r\n[MITM]\r\nhostname = %host%\r\n";
        std::fs::write(&path, original).unwrap();
        let index = json!({"modules":[{"name":"Example","url":"https://modules.example.test/example.sgmodule","file":"Example.sgmodule","enabled":false,"arguments":{"host":"updated.example.test"}}]});
        std::fs::write(
            modules.join("index.json"),
            serde_json::to_vec(&index).unwrap(),
        )
        .unwrap();
        let index_before = std::fs::read(modules.join("index.json")).unwrap();
        let profile_before = std::fs::read(&profile).unwrap();
        let read = || {
            runtime.request(serde_json::from_value(json!({"command":"installed_module_source","name":"Example","profile_path":profile})).unwrap()).unwrap()
        };
        let source = read();
        assert_eq!(source["content"], original);
        assert_eq!(source["source"], "installed");
        assert_eq!(source["name"], "Example");
        assert_eq!(source["file"], "Example.sgmodule");
        assert_eq!(source["source_path"], json!(path.canonicalize().unwrap()));
        let body =
            json!({"source":"installed","name":"Example","profile_path":profile}).to_string();
        for (authorization, expected) in
            [("", "401"), ("Authorization: Bearer test-token\r\n", "200")]
        {
            let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            write!(stream, "POST /spike/modules/source HTTP/1.1\r\nHost: 127.0.0.1\r\n{authorization}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            assert!(
                response.starts_with(&format!("HTTP/1.1 {expected}")),
                "{response}"
            );
            if expected == "200" {
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(
                        response.split_once("\r\n\r\n").unwrap().1
                    )
                    .unwrap(),
                    source
                );
            }
        }
        let updated = format!("{original}skip-server-cert-verify = true\r\n");
        let changes = json!({"source":"installed","name":"Example","profile_path":profile,"expected_source_path":source["source_path"],"expected_sha256":source["sha256"],"content":updated});
        assert_eq!(
            run_module_changes(&runtime, "edit-disabled", changes.clone())["status"],
            "succeeded"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), updated);
        assert_eq!(
            std::fs::read(modules.join("index.json")).unwrap(),
            index_before
        );
        assert_eq!(
            runtime.request(RuntimeRequest::MitmState).unwrap()["hostnames"],
            json!(["source.example.test"])
        );
        assert_eq!(
            run_module_changes(&runtime, "stale-edit", changes)["status"],
            "failed"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), updated);
        assert_eq!(
            run_module_changes(
                &runtime,
                "enable-edited",
                json!({"name":"Example","enabled":true})
            )["status"],
            "succeeded"
        );
        let state = runtime.request(RuntimeRequest::MitmState).unwrap();
        assert_eq!(state["hostnames"], json!(["updated.example.test"]));
        assert_eq!(state["skip_server_cert_verify"], true);
        let enabled_index = std::fs::read(modules.join("index.json")).unwrap();
        let source = read();
        let updated = original.replace("%host%", "active.example.test");
        let mut changes = json!({"source":"installed","name":"Example","profile_path":profile,"expected_source_path":source["source_path"],"expected_sha256":source["sha256"],"content":updated});
        assert_eq!(
            run_module_changes(&runtime, "edit-active", changes.clone())["status"],
            "succeeded"
        );
        assert_eq!(
            runtime.request(RuntimeRequest::MitmState).unwrap()["hostnames"],
            json!(["active.example.test"])
        );
        let source = read();
        changes["expected_sha256"] = source["sha256"].clone();
        changes["content"] = json!("[MITM]\nca-passphrase = mock-secret\n");
        let before = runtime.request(RuntimeRequest::MitmState).unwrap();
        assert_eq!(
            run_module_changes(&runtime, "invalid-active", changes.clone())["status"],
            "failed"
        );
        assert_eq!(runtime.request(RuntimeRequest::MitmState).unwrap(), before);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), updated);
        changes["content"] = json!(updated);
        changes["enabled"] = json!(false);
        assert_eq!(
            run_module_changes(&runtime, "mixed-edit", changes.clone())["status"],
            "failed"
        );
        changes.as_object_mut().unwrap().remove("enabled");
        changes["expected_source_path"] = json!(root.join("Different.sgmodule"));
        assert_eq!(
            run_module_changes(&runtime, "changed-path", changes.clone())["status"],
            "failed"
        );
        changes["expected_source_path"] = source["source_path"].clone();
        changes["profile_path"] = json!(root.join("Different.conf"));
        assert_eq!(
            run_module_changes(&runtime, "changed-profile", changes)["status"],
            "failed"
        );
        assert_eq!(
            std::fs::read(modules.join("index.json")).unwrap(),
            enabled_index
        );
        assert_eq!(std::fs::read(&profile).unwrap(), profile_before);
        assert!(
            runtime
                .request(RuntimeRequest::ModuleSource {
                    file: "state/modules/Example.sgmodule".into(),
                    profile_path: profile.display().to_string()
                })
                .is_err()
        );
        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn installed_module_source_rejects_catalog_traversal_and_symlinks() {
        let (runtime, root, _) = start_test_runtime();
        let modules = root.join("state/modules");
        std::fs::create_dir_all(&modules).unwrap();
        let outside = root.join("Outside.sgmodule");
        std::fs::write(&outside, "[Rule]\nDOMAIN,example.test,REJECT\n").unwrap();
        for file in [
            "../../Outside.sgmodule",
            "../Outside.sgmodule",
            "index.json",
        ] {
            std::fs::write(modules.join("index.json"), serde_json::to_vec(&json!({"modules":[{"name":"Example","url":"https://modules.example.test/example.sgmodule","file":file,"enabled":false}]})).unwrap()).unwrap();
            assert!(
                runtime
                    .request(RuntimeRequest::InstalledModuleSource {
                        name: "Example".into(),
                        profile_path: root.join("profile.conf").display().to_string()
                    })
                    .is_err()
            );
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, modules.join("Alias.sgmodule")).unwrap();
            std::fs::write(modules.join("index.json"), serde_json::to_vec(&json!({"modules":[{"name":"Example","url":"https://modules.example.test/example.sgmodule","file":"Alias.sgmodule","enabled":false}]})).unwrap()).unwrap();
            assert!(
                runtime
                    .request(RuntimeRequest::InstalledModuleSource {
                        name: "Example".into(),
                        profile_path: root.join("profile.conf").display().to_string()
                    })
                    .is_err()
            );
        }
        assert_eq!(
            std::fs::read_to_string(&outside).unwrap(),
            "[Rule]\nDOMAIN,example.test,REJECT\n"
        );
        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn embedded_mitm_state_does_not_load_disabled_ca_or_pending_disk_edits() {
        let (runtime, root, port) = start_test_runtime_with_mitm(
            "[MITM]\nenabled = false\nhostname = *.example.test, api.example.test\nhostname-disabled = api.example.test\nclient-source-address = 203.0.113.0/24\nh2 = true\nauto-quic-block = false\nca-p12 = mock-invalid-archive\nca-passphrase = mock-secret\n",
        );
        let before = runtime.request(RuntimeRequest::MitmState).unwrap();
        assert_eq!(before["configured"], true);
        assert_eq!(before["configured_enabled"], false);
        assert_eq!(before["available"], false);
        assert_eq!(before["enabled"], false);
        assert_eq!(
            before["hostnames"],
            json!(["*.example.test", "api.example.test"])
        );
        assert_eq!(before["disabled_hostnames"], json!(["api.example.test"]));
        assert_eq!(before["client_source_addresses"], json!(["203.0.113.0/24"]));
        assert_eq!(before["h2"], true);
        assert_eq!(before["auto_quic_block"], false);
        assert!(before.get("ca_certificate_base64").is_none());
        assert!(!before.to_string().contains("mock-secret"));
        assert!(!before.to_string().contains("mock-invalid-archive"));
        std::fs::write(root.join("profile.conf"), "[Rule]\nFINAL,DIRECT\n").unwrap();
        assert_eq!(runtime.request(RuntimeRequest::MitmState).unwrap(), before);

        for (authorization, expected) in
            [("", "401"), ("Authorization: Bearer test-token\r\n", "200")]
        {
            let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            write!(stream, "GET /spike/mitm HTTP/1.1\r\nHost: 127.0.0.1\r\n{authorization}Connection: close\r\n\r\n").unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            assert!(
                response.starts_with(&format!("HTTP/1.1 {expected}")),
                "{response}"
            );
            if expected == "200" {
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(
                        response.split_once("\r\n\r\n").unwrap().1
                    )
                    .unwrap(),
                    before
                );
            }
        }
        runtime
            .request(RuntimeRequest::Reload {
                expected_profile: None,
            })
            .unwrap();
        let after = runtime.request(RuntimeRequest::MitmState).unwrap();
        assert_eq!(after["configured"], false);
        assert!(after["revision"].as_u64().unwrap() > before["revision"].as_u64().unwrap());
        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn gateway_request_accepts_only_an_explicit_boolean() {
        for enabled in [true, false] {
            let request: RuntimeRequest = serde_json::from_value(json!({
                "command":"set_gateway", "enabled":enabled
            }))
            .unwrap();
            assert!(
                matches!(request, RuntimeRequest::SetGateway { enabled: actual } if actual == enabled)
            );
        }
        for request in [
            json!({"command":"set_gateway"}),
            json!({"command":"set_gateway","enabled":"true"}),
            json!({"command":"set_gateway","enabled":true,"interface":"mock-lan"}),
        ] {
            assert!(serde_json::from_value::<RuntimeRequest>(request).is_err());
        }
    }

    #[test]
    fn named_section_requests_use_loaded_snapshot_and_reject_stale_revision() {
        let (runtime, root, _) =
            start_test_runtime_with_mitm("[Ruleset Loaded]\nDOMAIN,loaded.example.test\n");
        let status = runtime.request(RuntimeRequest::Status).unwrap();
        let path = PathBuf::from(status["profile"].as_str().unwrap());
        let revision = status["revision"].as_u64().unwrap();
        let read = |profile_path, expected_revision| RuntimeRequest::ReadProfileNamedSectionNames {
            profile_path,
            expected_revision: Some(expected_revision),
            section: "Ruleset".into(),
        };
        let names = runtime.request(read(path.clone(), revision)).unwrap();
        assert_eq!(names["names"], json!(["Loaded"]));
        assert_eq!(names["items"][0]["name"], "Loaded");
        assert_eq!(names["items"][0]["sources"][0]["kind"], "profile");
        assert_eq!(names["kind"], "loaded");
        std::fs::write(
            &path,
            "[Ruleset Pending]\nDOMAIN,pending.example.test\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        assert_eq!(
            runtime.request(read(path.clone(), revision)).unwrap(),
            names
        );
        assert!(
            runtime
                .request(read(root.join("Other.conf"), revision))
                .is_err()
        );
        assert!(runtime.request(read(path.clone(), revision + 1)).is_err());
        runtime
            .request(RuntimeRequest::Reload {
                expected_profile: None,
            })
            .unwrap();
        assert!(runtime.request(read(path.clone(), revision)).is_err());
        let status = runtime.request(RuntimeRequest::Status).unwrap();
        assert_eq!(
            runtime
                .request(read(path, status["revision"].as_u64().unwrap()))
                .unwrap()["names"],
            json!(["Pending"])
        );
        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn loaded_section_requests_are_bound_to_snapshot_path_and_revision() {
        let (runtime, root, _) = start_test_runtime_with_mitm("");
        let status = runtime.request(RuntimeRequest::Status).unwrap();
        let path = PathBuf::from(status["profile"].as_str().unwrap());
        let revision = status["revision"].as_u64().unwrap();
        let request = |profile_path: PathBuf, expected_revision: u64| {
            RuntimeRequest::ReadProfileSectionView {
                profile_path,
                expected_revision: Some(expected_revision),
                section: "Rule".into(),
                arg: None,
            }
        };
        let original = runtime.request(request(path.clone(), revision)).unwrap();
        assert_eq!(original["source"], "[Rule]\nFINAL,PROXY\n");
        assert_eq!(original["has_section"], true);
        std::fs::write(&path, "[Rule]\nFINAL,REJECT\n").unwrap();
        assert_eq!(
            runtime.request(request(path.clone(), revision)).unwrap(),
            original
        );
        assert!(
            runtime
                .request(request(root.join("Other.conf"), revision))
                .is_err()
        );
        assert!(
            runtime
                .request(request(path.clone(), revision + 1))
                .is_err()
        );
        runtime
            .request(RuntimeRequest::Reload {
                expected_profile: Some(path.clone()),
            })
            .unwrap();
        assert!(runtime.request(request(path.clone(), revision)).is_err());
        let current = runtime
            .request(
                serde_json::from_value(json!({"command":"read_profile_section_view",
            "profile_path":path,"section":"Rule"}))
                .unwrap(),
            )
            .unwrap();
        assert_eq!(current["source"], "[Rule]\nFINAL,REJECT\n");
        assert!(current["revision"].as_u64().unwrap() > revision);
        let inactive = root.join("Inactive.conf");
        std::fs::write(&inactive, "[Host]\nother.example.test = 192.0.2.4\n").unwrap();
        let cached = runtime
            .request(RuntimeRequest::ReadCachedProfileSectionView {
                profile_path: inactive.clone(),
                section: "Host".into(),
                arg: None,
                expected_binding: None,
            })
            .unwrap();
        assert_eq!(cached["kind"], "cached");
        assert!(cached["revision"].is_null());
        assert_eq!(cached["source"], "[Host]\nother.example.test = 192.0.2.4\n");
        assert_eq!(cached["has_section"], true);
        let absent = runtime
            .request(RuntimeRequest::ReadCachedProfileSectionView {
                profile_path: inactive.clone(),
                section: "Ruleset".into(),
                arg: Some("Created".into()),
                expected_binding: None,
            })
            .unwrap();
        assert_eq!(absent["has_section"], false);
        assert_eq!(absent["source"], "[Ruleset Created]\n");
        assert_eq!(
            runtime.request(RuntimeRequest::Status).unwrap()["profile"],
            status["profile"]
        );
        // Static editor calls also work from an existing Tokio context.
        let executor = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let static_view = executor.block_on(async {
            profile_editor::request(
                &json!({"command":"cached_section_view", "path":inactive,
                "cache_dir":root.join("absent-editor-cache"), "section":"Host"})
                .to_string(),
            )
            .unwrap()
        });
        assert_eq!(static_view["source"], cached["source"]);
        assert_eq!(static_view["has_section"], true);
        assert!(!root.join("absent-editor-cache").exists());
        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn unsafe_listener_switch_reports_a_fixed_reason_across_c_abi() {
        let (mut runtime, root, _) = start_test_runtime();
        let before = abi_request(&mut runtime, json!({"command":"status"}));
        std::fs::write(
            root.join("Unsafe.conf"),
            format!(
                "[General]\nhttp-listen = 0.0.0.0:{}\n[Rule]\nFINAL,DIRECT\n",
                reserve_port()
            ),
        )
        .unwrap();
        let denied = abi_request(
            &mut runtime,
            json!({"command":"switch_profile","name":"Unsafe"}),
        );
        assert_eq!(denied["ok"], false);
        assert_eq!(denied["error"], UnsafeListenerConfiguration::SUMMARY);
        let after = abi_request(&mut runtime, json!({"command":"status"}));
        assert_eq!(after["result"]["profile"], before["result"]["profile"]);
        assert_eq!(after["result"]["revision"], before["result"]["revision"]);
        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn guarded_profile_mutations_reject_stale_bindings_and_support_physical_rename() {
        let (runtime, root, _) = start_test_runtime_with_mitm("");
        let old = runtime.request(RuntimeRequest::Status).unwrap()["profile"]
            .as_str()
            .unwrap()
            .to_string();
        let stale = root.join("Other.conf");
        let before = runtime.request(RuntimeRequest::Status).unwrap();
        for request in [
            RuntimeRequest::Reload {
                expected_profile: Some(stale.clone()),
            },
            RuntimeRequest::SwitchProfile {
                name: "Renamed".into(),
                expected_profile: Some(stale),
            },
        ] {
            assert!(runtime.request(request).is_err());
            assert_eq!(
                runtime.request(RuntimeRequest::Status).unwrap()["revision"],
                before["revision"]
            );
        }
        std::fs::rename(root.join("profile.conf"), root.join("Renamed.conf")).unwrap();
        runtime
            .request(RuntimeRequest::SwitchProfile {
                name: "Renamed".into(),
                expected_profile: Some(PathBuf::from(&old)),
            })
            .unwrap();
        let current = runtime.request(RuntimeRequest::Status).unwrap();
        assert!(
            current["profile"]
                .as_str()
                .unwrap()
                .ends_with("Renamed.conf")
        );
        assert!(
            runtime
                .request(RuntimeRequest::Reload {
                    expected_profile: Some(PathBuf::from(old))
                })
                .is_err()
        );
        runtime
            .request(serde_json::from_value(json!({"command":"reload"})).unwrap())
            .unwrap();
        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn embedded_runtime_prefetches_the_remote_includes_of_an_imported_profile() {
        let (runtime, root, _) = start_test_runtime();
        let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let url = format!(
            "http://127.0.0.1:{}/Proxies.dconf?token=mock-secret",
            server.local_addr().unwrap().port()
        );
        std::thread::spawn(move || {
            for mut stream in server.incoming().flatten() {
                let mut request = [0_u8; 2048];
                let _ = stream.read(&mut request);
                let text = "[Proxy]\nOne = direct\n";
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                    text.len()
                );
            }
        });
        let imported = root.join("Imported.conf");
        std::fs::write(
            &imported,
            format!("[Proxy]\n#!include {url}\n[Rule]\nFINAL,One\n"),
        )
        .unwrap();
        let validate = || {
            crate::profile_editor::request(
                &json!({"command": "validate_cached_document", "path": imported, "cache_dir": root.join("cache")})
                    .to_string(),
            )
        };
        assert!(validate().is_err());
        let prefetch =
            |path: PathBuf| runtime.request(RuntimeRequest::PrefetchProfileIncludes { path });
        assert!(prefetch(PathBuf::from("Imported.conf")).is_err());
        assert!(prefetch(root.join("Missing.conf")).is_err());
        let generations = || {
            std::fs::read_dir(root.join("cache/remote-generations"))
                .map_or(0, |entries| entries.count())
        };
        let before = generations();
        assert_eq!(
            prefetch(root.join("profile.conf")).unwrap()["prefetched"],
            false
        );
        assert_eq!(generations(), before);
        assert_eq!(prefetch(imported.clone()).unwrap()["prefetched"], true);
        let checked = validate().unwrap();
        assert_eq!(checked["summary"]["proxies"], 1);
        // The active profile keeps running from the cache it was built with.
        assert!(
            runtime
                .request(RuntimeRequest::Reload {
                    expected_profile: None
                })
                .is_ok()
        );

        std::fs::write(
            &imported,
            "[Proxy]\n#!include http://127.0.0.1:9/Missing.dconf?token=mock-secret\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let error = prefetch(imported.clone()).unwrap_err().to_string();
        assert!(
            !error.contains("mock-secret") && !error.contains("127.0.0.1"),
            "{error}"
        );
        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn embedded_runtime_plans_url_installs_and_updates_the_active_managed_profile() {
        use base64::Engine as _;
        let (runtime, root, _) = start_test_runtime();
        let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let url = format!(
            "http://127.0.0.1:{}/Remote.conf?token=mock-secret",
            server.local_addr().unwrap().port()
        );
        let managed = |policy: &str| {
            format!("#!MANAGED-CONFIG {url} interval=86400\n[Rule]\nFINAL,{policy}\n")
        };
        let body = std::sync::Arc::new(std::sync::Mutex::new(managed("DIRECT")));
        let served = std::sync::Arc::clone(&body);
        std::thread::spawn(move || {
            for mut stream in server.incoming().flatten() {
                let mut request = [0_u8; 2048];
                let _ = stream.read(&mut request);
                let text = served.lock().unwrap().clone();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                    text.len()
                );
            }
        });
        let plan = |url: &str| {
            runtime.request(RuntimeRequest::PlanProfileUrlInstall {
                url: url.into(),
                directory: root.clone(),
            })
        };
        for rejected in [
            "/etc/hosts",
            "http://192.0.2.1/Remote.conf",
            "ftp://127.0.0.1/Remote.conf",
        ] {
            assert!(plan(rejected).is_err(), "{rejected}");
        }
        assert!(
            runtime
                .request(RuntimeRequest::UpdateManagedProfile {
                    expected_profile: None
                })
                .unwrap_err()
                .to_string()
                .contains("not managed")
        );

        std::fs::write(root.join("Remote.conf"), "[Rule]\nFINAL,DIRECT\n").unwrap();
        let installed = plan(&url).unwrap();
        assert_eq!(installed["main_file"], "Remote 2.conf");
        assert_eq!(installed["files"].as_array().unwrap().len(), 1);
        let data = base64::engine::general_purpose::STANDARD
            .decode(installed["files"][0]["data_base64"].as_str().unwrap())
            .unwrap();
        assert_eq!(data, managed("DIRECT").as_bytes());
        assert!(!root.join("Remote 2.conf").exists());
        for invalid in [
            " \n".to_owned(),
            format!("#!MANAGED-CONFIG {url} unknown=1\n"),
        ] {
            *body.lock().unwrap() = invalid;
            assert!(plan(&url).is_err());
        }

        let active = root.join("Managed.conf");
        std::fs::write(&active, managed("DIRECT")).unwrap();
        runtime
            .request(RuntimeRequest::SwitchProfile {
                name: "Managed".into(),
                expected_profile: None,
            })
            .unwrap();
        *body.lock().unwrap() = managed("REJECT");
        assert!(
            runtime
                .request(RuntimeRequest::UpdateManagedProfile {
                    expected_profile: Some(root.join("profile.conf"))
                })
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(&active).unwrap(), managed("DIRECT"));
        let updated = runtime
            .request(RuntimeRequest::UpdateManagedProfile {
                expected_profile: Some(active.clone()),
            })
            .unwrap();
        assert_eq!(updated["updated"], true);
        assert_eq!(std::fs::read_to_string(&active).unwrap(), managed("REJECT"));
        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn embedded_mitm_state_retains_only_public_certificate_when_paused() {
        use base64::Engine as _;
        let mut params = rcgen::CertificateParams::new(vec!["ca.example.test".into()]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let ca = rcgen::CertifiedIssuer::self_signed(params, rcgen::KeyPair::generate().unwrap())
            .unwrap();
        let chain = p12_keystore::PrivateKeyChain::new(
            "mock-ca",
            p12_keystore::PrivateKey::from_der(&ca.key().serialize_der()).unwrap(),
            [p12_keystore::Certificate::from_der(ca.der()).unwrap()],
        );
        let mut store = p12_keystore::KeyStore::new();
        store.add_entry(
            "mock-ca",
            p12_keystore::KeyStoreEntry::PrivateKeyChain(chain),
        );
        let archive = base64::engine::general_purpose::STANDARD
            .encode(store.writer("mock-secret").write().unwrap());
        let (runtime, root, _) = start_test_runtime_with_mitm(&format!(
            "[MITM]\nhostname = *.example.test\nca-p12 = {archive}\nca-passphrase = mock-secret\n"
        ));
        let before = runtime.request(RuntimeRequest::MitmState).unwrap();
        assert_eq!(before["enabled"], true);
        assert_eq!(before["available"], true);
        assert_eq!(
            before["ca_certificate_base64"],
            base64::engine::general_purpose::STANDARD.encode(ca.der())
        );
        assert!(!before.to_string().contains(&archive));
        assert!(!before.to_string().contains("mock-secret"));
        assert!(before.get("ca_p12").is_none());
        assert!(before.get("ca_passphrase").is_none());
        runtime
            .request(RuntimeRequest::SetFeature {
                name: "mitm".into(),
                enabled: false,
            })
            .unwrap();
        let after = runtime.request(RuntimeRequest::MitmState).unwrap();
        assert_eq!(after["enabled"], false);
        assert_eq!(after["configured_enabled"], true);
        assert_eq!(after["available"], true);
        assert_eq!(
            after["ca_certificate_base64"],
            before["ca_certificate_base64"]
        );
        assert_eq!(after["revision"], before["revision"]);
        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn embedded_system_proxy_settings_follow_profile_reload() {
        let (runtime, root, _) = start_test_runtime_with_mitm("");
        let defaults = runtime.request(RuntimeRequest::SystemProxyBypass).unwrap();
        assert_eq!(defaults["exclude_simple_hostnames"], false);
        assert_eq!(defaults["set_system_socks_proxy"], true);
        let profile = root.join("profile.conf");
        let original = std::fs::read_to_string(&profile).unwrap();
        for enabled in [true, false] {
            let candidate = original.replacen(
                "[General]",
                &format!(
                    "[General]\nexclude-simple-hostnames={enabled}\nskip-proxy=*.example.test"
                ),
                1,
            );
            std::fs::write(&profile, candidate).unwrap();
            runtime
                .request(RuntimeRequest::Reload {
                    expected_profile: None,
                })
                .unwrap();
            let settings = runtime.request(RuntimeRequest::SystemProxyBypass).unwrap();
            assert_eq!(settings["exclude_simple_hostnames"], enabled);
            assert_eq!(settings["domains"], json!(["*.example.test"]));
        }
        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn embedded_script_events_follow_start_reload_and_notifications() {
        struct Fixture {
            runtime: SpikeRuntime,
            root: PathBuf,
        }
        impl Drop for Fixture {
            fn drop(&mut self) {
                self.runtime.control.shutdown();
                self.runtime.join();
                std::fs::remove_dir_all(&self.root).unwrap();
            }
        }
        fn values(root: &Path) -> Value {
            std::fs::read(root.join("state/script-store.json"))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                .map(|file| file["values"].clone())
                .unwrap_or_else(|| json!({}))
        }
        fn wait_value(fixture: &Fixture, key: &str, expected: &str) {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if values(&fixture.root)[key] == expected {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "event store did not settle: {key}"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        let (runtime, root, _) = start_test_runtime_with_setup(
            "[Script]\nstart = type=event,event-name=engine-started,script-path=started.js\nreload = type=event,event-name=profile-reloaded,script-path=reloaded.js\nnotice = type=event,event-name=notification,script-path=notification.js\n",
            |root| {
                std::fs::write(root.join("started.js"), "$persistentStore.write(String(Number($persistentStore.read('started') || '0') + 1), 'started'); $persistentStore.write(JSON.stringify($network), 'network'); $notification.post('Example', 'Example subtitle', 'Example body', {sound:false}); $done();").unwrap();
                std::fs::write(root.join("reloaded.js"), "setTimeout(function(){ $persistentStore.write(String(Number($persistentStore.read('reloaded') || '0') + 1), 'reloaded'); $done(); }, 50);").unwrap();
                std::fs::write(root.join("notification.js"), "$persistentStore.write(JSON.stringify($event), 'notification'); $persistentStore.write(String(Number($persistentStore.read('notified') || '0') + 1), 'notified'); $notification.post('Recursive', '', 'Not allowed'); $persistentStore.write('bad', 'recursive'); $done();").unwrap();
            },
        );
        let fixture = Fixture { runtime, root };
        wait_value(&fixture, "started", "1");
        wait_value(&fixture, "notified", "1");
        let store = values(&fixture.root);
        assert!(store.get("reloaded").is_none());
        assert!(store.get("recursive").is_none());
        assert!(
            serde_json::from_str::<Value>(store["network"].as_str().unwrap())
                .unwrap()
                .is_object()
        );
        let notification: Value =
            serde_json::from_str(store["notification"].as_str().unwrap()).unwrap();
        assert_eq!(notification["name"], "notification");
        assert_eq!(notification["data"]["title"], "Example");
        assert_eq!(notification["data"]["subtitle"], "Example subtitle");
        assert_eq!(notification["data"]["body"], "Example body");
        assert!(notification["data"]["identifier"].is_string());
        assert_eq!(
            notification["data"]["script-options"],
            json!({"sound":false})
        );
        for _ in 1..=3 {
            fixture
                .runtime
                .request(RuntimeRequest::Reload {
                    expected_profile: None,
                })
                .unwrap();
        }
        wait_value(&fixture, "reloaded", "3");
        let profile = fixture.root.join("profile.conf");
        let original = std::fs::read_to_string(&profile).unwrap();
        std::fs::write(&profile, "[Rule]\nFINAL,Missing\n").unwrap();
        assert!(
            fixture
                .runtime
                .request(RuntimeRequest::Reload {
                    expected_profile: None
                })
                .is_err()
        );
        std::fs::write(&profile, &original).unwrap();
        fixture
            .runtime
            .request(RuntimeRequest::Reload {
                expected_profile: None,
            })
            .unwrap();
        wait_value(&fixture, "reloaded", "4");
        let modules = fixture.root.join("state/modules");
        std::fs::create_dir_all(&modules).unwrap();
        std::fs::write(
            modules.join("Example.sgmodule"),
            "#!name=Example\n[Rule]\nDOMAIN,module.example.test,REJECT\n",
        )
        .unwrap();
        std::fs::write(modules.join("index.json"), r#"{"modules":[{"name":"Example","url":"https://modules.example.test/example.sgmodule","file":"Example.sgmodule","enabled":false}]}"#).unwrap();
        for (id, enabled, count) in [
            ("enable-event-module", true, "5"),
            ("disable-event-module", false, "6"),
        ] {
            let task = run_module_changes(
                &fixture.runtime,
                id,
                json!({"name":"Example","enabled":enabled}),
            );
            assert_eq!(task["status"], "succeeded", "{task}");
            wait_value(&fixture, "reloaded", count);
        }
        std::fs::write(
            modules.join("Example.sgmodule"),
            "[Rule]\nDOMAIN,module.example.test,Missing\n",
        )
        .unwrap();
        let failed = run_module_changes(
            &fixture.runtime,
            "invalid-event-module",
            json!({"name":"Example","enabled":true}),
        );
        assert_eq!(failed["status"], "failed", "{failed}");
        fixture
            .runtime
            .request(RuntimeRequest::Reload {
                expected_profile: None,
            })
            .unwrap();
        wait_value(&fixture, "reloaded", "7");
        assert_eq!(values(&fixture.root)["started"], "1");
        assert_eq!(values(&fixture.root)["notified"], "1");
        assert!(values(&fixture.root).get("recursive").is_none());
    }

    #[test]
    fn embedded_module_tasks_share_catalog_metadata_arguments_and_reload() {
        let (runtime, root, _) = start_test_runtime_with_mitm(
            "[MITM]\nenabled = false\nhostname = source.example.test\n",
        );
        let modules = root.join("state/modules");
        std::fs::create_dir_all(&modules).unwrap();
        std::fs::write(modules.join("Example.sgmodule"),"#!name=Example Module\n#!arguments=host:default.example.test\n#!arguments-desc=Choose a hostname\n[Rule]\nDOMAIN,{{{host}}},REJECT\n[MITM]\nhostname = {{{host}}}\nskip-server-cert-verify = true\n").unwrap();
        let initial_mitm = runtime.request(RuntimeRequest::MitmState).unwrap();
        assert_eq!(initial_mitm["hostnames"], json!(["source.example.test"]));
        std::fs::write(modules.join("index.json"),r#"{"modules":[{"name":"Example","url":"https://modules.example.test/example.sgmodule","file":"Example.sgmodule","enabled":false}]}"#).unwrap();
        let inventory = runtime.request(RuntimeRequest::Modules).unwrap();
        assert_eq!(inventory["modules"][0]["display_name"], "Example Module");
        assert_eq!(inventory["modules"][0]["type"], "remote");
        assert_eq!(
            inventory["modules"][0]["sections"][0]["lines"],
            json!(["DOMAIN,default.example.test,REJECT"])
        );
        let detail = runtime
            .request(
                serde_json::from_value(json!({"command":"module_detail","name":"Example"}))
                    .unwrap(),
            )
            .unwrap();
        assert!(
            detail["module"]["text"]
                .as_str()
                .unwrap()
                .starts_with("#!name=Example Module\n")
        );
        assert_eq!(
            inventory["modules"][0]["arguments_description"],
            "Choose a hostname"
        );
        assert_eq!(
            inventory["modules"][0]["argument_defaults"]["host"],
            "default.example.test"
        );
        let tasks = runtime.request(RuntimeRequest::ModuleUpdateTasks).unwrap();
        let request = serde_json::from_value(json!({"id":"configure-module","task_namespace":tasks["task_namespace"],"changes":{"name":"Example","enabled":true,"arguments":{"host":"updated.example.test"}}})).unwrap();
        runtime
            .request(RuntimeRequest::StartModuleUpdate { request })
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let task = runtime
                .request(RuntimeRequest::ModuleUpdate {
                    id: "configure-module".into(),
                })
                .unwrap();
            if task["status"] != "running" {
                assert_eq!(task["status"], "succeeded", "{task}");
                break;
            }
            assert!(Instant::now() < deadline, "module task did not settle");
            std::thread::sleep(Duration::from_millis(20));
        }
        let modules = runtime.request(RuntimeRequest::Modules).unwrap();
        assert_eq!(
            modules["modules"][0]["arguments"]["host"],
            "updated.example.test"
        );
        assert_eq!(modules["enabled"], json!(["Example"]));
        let effective_mitm = runtime.request(RuntimeRequest::MitmState).unwrap();
        assert_eq!(effective_mitm["configured"], true);
        assert_eq!(effective_mitm["hostnames"], json!(["updated.example.test"]));
        assert_eq!(effective_mitm["skip_server_cert_verify"], true);
        assert!(
            effective_mitm["revision"].as_u64().unwrap()
                > initial_mitm["revision"].as_u64().unwrap()
        );
        assert!(
            !std::fs::read_to_string(root.join("profile.conf"))
                .unwrap()
                .contains("updated.example.test")
        );
        assert!(
            runtime
                .request(RuntimeRequest::ModuleUpdate {
                    id: "missing-task".into()
                })
                .is_err()
        );
        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn embedded_editor_evaluation_keeps_draft_source_and_console_output_local() {
        let (runtime, root, _) = start_test_runtime();
        let command = serde_json::from_value(json!({"command":"script_editor_evaluate", "request":{
            "script_text":"console.log('mock-output'); $done({trigger:$trigger, domain:$domain, binary:$script.binaryBodyMode, name:$script.name});",
            "mock_type":"dns", "mock_json":"{\"domain\":\"example.test\"}", "timeout":1,
            "argument":"mock-argument", "name":"EditorExample", "declaration":"type=dns,script-path=missing.js,binary-body-mode=YES"
        }})).unwrap();
        let output = runtime.request(command).unwrap();
        assert_eq!(output["ok"], true);
        assert_eq!(
            output["result"],
            json!({"trigger":"editor","domain":"example.test","binary":true,"name":"EditorExample"})
        );
        assert_eq!(output["logs"], json!(["mock-output"]));
        let records = runtime
            .request(RuntimeRequest::ScriptLog {
                script: Some("EditorExample".into()),
                limit: 50,
            })
            .unwrap();
        assert!(!records.to_string().contains("mock-output"));
        assert!(!root.join("missing.js").exists());
        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn embedded_stop_notifies_the_host_without_exiting_core() {
        let (runtime, root, port) = start_test_runtime();

        for _ in 0..2 {
            let response = post_stop(port);
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
            assert!(response.contains("\"stopping\":true"), "{response}");
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let event = runtime.next_event(Duration::from_millis(500)).unwrap();
                if event["kind"] == "runtime.stop-requested" {
                    break;
                }
                assert!(Instant::now() < deadline, "stop event was not delivered");
            }
            assert!(runtime.control.control_plane().is_some());
        }

        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn embedded_host_features_reflect_helper_state() {
        let (runtime, root, _) = start_test_runtime();
        let plane = runtime.plane().unwrap();
        runtime
            .request(RuntimeRequest::SetHostFeatures {
                system_proxy: true,
                enhanced_mode: false,
                helper_ready: true,
            })
            .unwrap();
        let features = plane.feature_states();
        let system_proxy = features
            .iter()
            .find(|feature| feature.name == "system_proxy")
            .unwrap();
        assert!(system_proxy.enabled);
        assert!(system_proxy.available);
        assert!(system_proxy.mutable);
        let enhanced_mode = features
            .iter()
            .find(|feature| feature.name == "enhanced_mode")
            .unwrap();
        assert!(!enhanced_mode.enabled);
        assert!(enhanced_mode.available);
        let packet_capture = features
            .iter()
            .find(|feature| feature.name == "packet_capture")
            .unwrap();
        assert!(!packet_capture.enabled);
        assert!(!packet_capture.available);
        assert!(!packet_capture.mutable);

        runtime
            .request(RuntimeRequest::SetHostFeatures {
                system_proxy: false,
                enhanced_mode: false,
                helper_ready: false,
            })
            .unwrap();
        let system_proxy = plane
            .feature_states()
            .into_iter()
            .find(|feature| feature.name == "system_proxy")
            .unwrap();
        assert!(!system_proxy.enabled);
        assert!(!system_proxy.available);

        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn embedded_metered_mode_is_operator_controlled() {
        let (runtime, root, _) = start_test_runtime();
        let request: RuntimeRequest = serde_json::from_str(
            r#"{"command":"set_metered_mode_allowed_processes","paths":["/Applications/Mock.app"]}"#,
        )
        .unwrap();
        runtime.request(request).unwrap();
        assert!(
            runtime
                .request(RuntimeRequest::SetMeteredModeAllowedProcesses {
                    paths: vec!["Mock.app".into()],
                })
                .is_err()
        );
        let updated = runtime
            .request(RuntimeRequest::SetFeature {
                name: "cellular_mode".into(),
                enabled: true,
            })
            .unwrap();
        assert_eq!(updated["enabled"], true);
        let status = runtime.plane().unwrap().status();
        let metered = status.metered_mode.unwrap();
        assert!(metered.enabled);
        assert!(!metered.automatic);
        assert_eq!(metered.allowed_process_paths, ["/Applications/Mock.app"]);
        assert!(
            status
                .features
                .iter()
                .any(|feature| feature.name == "cellular_mode" && feature.enabled)
        );

        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn embedded_network_context_update_and_reset() {
        let (runtime, root, _) = start_test_runtime();
        let request: RuntimeRequest = serde_json::from_value(json!({
            "command": "set_network_context",
            "context": {"ssid": "Mock Network", "network_type": "wifi"}
        }))
        .unwrap();
        let updated = runtime.request(request).unwrap();
        let repeated = runtime
            .request(RuntimeRequest::SetNetworkContext {
                context: Some(spike_core::profile::SubnetNetwork {
                    ssid: Some("Mock Network".into()),
                    network_type: Some(spike_core::profile::SubnetNetworkType::Wifi),
                    ..Default::default()
                }),
            })
            .unwrap();
        assert_eq!(updated["revision"], repeated["revision"]);
        assert_eq!(
            runtime.request(RuntimeRequest::NetworkSummary).unwrap()["ssid"],
            "Mock Network"
        );
        let reset = runtime
            .request(RuntimeRequest::SetNetworkContext { context: None })
            .unwrap();
        assert_eq!(reset["ok"], true);
        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn embedded_metered_mode_follows_cellular_network_setting() {
        let (runtime, root, _) = start_test_runtime_with_mitm(
            "[SSID Setting]\n\"SSID:Mock Hotspot\" cellular-mode=true\n",
        );
        let plane = runtime.plane().unwrap();
        let join = |ssid: Option<&str>| {
            runtime
                .request(RuntimeRequest::SetNetworkContext {
                    context: ssid.map(|ssid| spike_core::profile::SubnetNetwork {
                        ssid: Some(ssid.into()),
                        network_type: Some(spike_core::profile::SubnetNetworkType::Wifi),
                        ..Default::default()
                    }),
                })
                .unwrap();
            plane.status().metered_mode.unwrap()
        };

        let metered = join(Some("Mock Hotspot"));
        assert!(metered.enabled && metered.automatic);
        assert_eq!(
            plane
                .status()
                .network_setting
                .and_then(|setting| setting.cellular_mode_requested),
            Some(true)
        );
        let metered = join(Some("Mock Network"));
        assert!(!metered.enabled && !metered.automatic);

        // An operator choice made on the metered network outlives leaving it.
        join(Some("Mock Hotspot"));
        runtime
            .request(RuntimeRequest::SetFeature {
                name: "cellular_mode".into(),
                enabled: true,
            })
            .unwrap();
        let metered = join(Some("Mock Network"));
        assert!(metered.enabled && !metered.automatic);

        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn embedded_system_proxy_request_waits_for_host_result() {
        let (runtime, root, _) = start_test_runtime();
        runtime
            .request(RuntimeRequest::SetHostFeatures {
                system_proxy: false,
                enhanced_mode: false,
                helper_ready: true,
            })
            .unwrap();
        let plane = runtime.plane().unwrap();
        let task = runtime
            .executor
            .spawn(async move { plane.set_feature_enabled("system_proxy", true).await });

        let request = loop {
            let event = runtime.next_event(Duration::from_secs(1)).unwrap();
            if event["kind"] == "host-feature.request" {
                break event;
            }
        };
        assert_eq!(request["data"]["name"], "system_proxy");
        assert_eq!(request["data"]["enabled"], true);
        let id = request["data"]["id"].as_u64().unwrap();
        assert!(!task.is_finished());
        runtime
            .request(RuntimeRequest::CompleteHostFeatureRequest {
                id,
                enabled: Some(true),
                error: None,
            })
            .unwrap();
        assert!(runtime.executor.block_on(task).unwrap().unwrap());

        let plane = runtime.plane().unwrap();
        let task = runtime
            .executor
            .spawn(async move { plane.set_feature_enabled("system_proxy", false).await });
        let request = loop {
            let event = runtime.next_event(Duration::from_secs(1)).unwrap();
            if event["kind"] == "host-feature.request" {
                break event;
            }
        };
        runtime
            .request(RuntimeRequest::CompleteHostFeatureRequest {
                id: request["data"]["id"].as_u64().unwrap(),
                enabled: Some(true),
                error: None,
            })
            .unwrap();
        assert!(
            runtime
                .executor
                .block_on(task)
                .unwrap()
                .unwrap_err()
                .to_string()
                .contains("requested false")
        );

        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn host_feature_response_command_accepts_swift_wire_shape() {
        let command = serde_json::from_str::<RuntimeRequest>(
            r#"{"command":"complete_host_feature_request","id":7,"enabled":true}"#,
        )
        .unwrap();
        assert!(matches!(
            command,
            RuntimeRequest::CompleteHostFeatureRequest {
                id: 7,
                enabled: Some(true),
                error: None,
            }
        ));
    }

    #[test]
    fn remote_script_source_command_accepts_swift_shape_without_debugging_source() {
        let request = serde_json::from_value::<RuntimeRequest>(json!({
            "command":"read_remote_script_source", "request": {
                "path":"Example.conf", "source_path":"Scripts.dconf", "line":2,
                "expected_raw_line":"Example = type=generic,script-path=https://scripts.example.test/example.js?token=mock-secret\n"
            }
        })).unwrap();
        assert!(!format!("{request:?}").contains("mock-secret"));
        assert!(matches!(
            request,
            RuntimeRequest::ReadRemoteScriptSource { .. }
        ));
    }

    #[test]
    fn encryption_benchmark_request_uses_data_size_not_hash_iterations() {
        let request = serde_json::from_str::<RuntimeRequest>(
            r#"{"command":"encryption_benchmark","data_size_mib":8}"#,
        )
        .unwrap();
        assert!(matches!(
            request,
            RuntimeRequest::EncryptionBenchmark { data_size_mib: 8 }
        ));
        let default =
            serde_json::from_str::<RuntimeRequest>(r#"{"command":"encryption_benchmark"}"#)
                .unwrap();
        assert!(matches!(
            default,
            RuntimeRequest::EncryptionBenchmark { data_size_mib: 100 }
        ));
        let old = serde_json::from_str::<RuntimeRequest>(
            r#"{"command":"encryption_benchmark","iterations":1000}"#,
        );
        assert!(old.unwrap_err().to_string().contains("unknown field"));
    }

    #[test]
    fn embedded_runtime_can_start_without_data_listeners() {
        let root = std::env::temp_dir().join(format!(
            "spike-ffi-no-listeners-{}-{}",
            std::process::id(),
            NEXT_TEST_ROOT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).unwrap();
        let profile = root.join("profile.conf");
        std::fs::write(
            &profile,
            "[General]\nloglevel=warning\n[Rule]\nFINAL,DIRECT,dns-failed\n",
        )
        .unwrap();
        let config = serde_json::from_value(json!({
            "profile_path": profile,
            "disable_default_mixed_listener": true,
            "cache_dir": root.join("cache"),
            "state_dir": root.join("state"),
            "runtime_dir": root.join("runtime"),
        }))
        .unwrap();
        let runtime = SpikeRuntime::start(config).unwrap();
        let ready = runtime.wait_ready(Some(Duration::from_secs(10)));
        let status = ready.and_then(|_| runtime.request(RuntimeRequest::Status));
        let rules = runtime.request(RuntimeRequest::Rules);
        let reset = runtime.request(RuntimeRequest::ResetRuleHits);
        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
        let status: spike_core::runtime::ControlStatus =
            serde_json::from_value(status.unwrap()).unwrap();
        assert!(status.ok);
        assert!(status.listeners.is_empty());
        let rules: spike_core::runtime::ControlRuleDeclarations =
            serde_json::from_value(rules.unwrap()).unwrap();
        assert!(rules.temporary_rules.is_empty());
        assert_eq!(rules.rules.len(), 1);
        assert_eq!(rules.rules[0].rule, "FINAL,DIRECT,dns-failed");
        assert_eq!(rules.rules[0].policy.as_deref(), Some("DIRECT"));
        assert_eq!(rules.rules[0].modifiers, ["dns-failed"]);
        let reset: spike_core::runtime::ControlRuleDeclarations =
            serde_json::from_value(reset.unwrap()).unwrap();
        assert_eq!(reset.rules, rules.rules);
        assert_eq!(rules.rules[0].line, 4);
        assert_eq!(rules.rules[0].expanded_rules, 1);
    }

    #[test]
    fn embedded_log_directory_is_optional_and_passed_through_without_creating_it() {
        for directory in [None, Some("/tmp/mock-runtime-logs")] {
            let mut value = json!({"profile_path":"/tmp/mock-profile.conf"});
            if let Some(directory) = directory {
                value["log_directory"] = json!(directory);
            }
            let options = serde_json::from_value::<EmbeddedConfig>(value)
                .unwrap()
                .into_options()
                .unwrap();
            assert_eq!(
                options.log_directory.as_deref(),
                directory.map(std::path::Path::new)
            );
        }
    }

    #[test]
    fn embedded_listen_override_is_explicit_and_does_not_change_control_host() {
        for host in [None, Some("127.0.0.1"), Some("::1")] {
            let mut value = json!({
                "profile_path":"/tmp/profile.example.test.conf",
                "dashboard_api_port":6177,
                "dashboard_api_token":"mock-token",
            });
            if let Some(host) = host {
                value["listen"] = json!(host);
            }
            let options = serde_json::from_value::<EmbeddedConfig>(value)
                .unwrap()
                .into_options()
                .unwrap();
            assert_eq!(options.listen.as_deref(), host);
            assert_eq!(options.api_listen.as_deref(), Some("127.0.0.1"));
        }
    }

    #[test]
    fn embedded_default_mixed_suppression_is_opt_in() {
        for requested in [None, Some(false), Some(true)] {
            let mut value = json!({"profile_path":"/tmp/profile.example.test.conf"});
            if let Some(disabled) = requested {
                value["disable_default_mixed_listener"] = json!(disabled);
            }
            let options = serde_json::from_value::<EmbeddedConfig>(value)
                .unwrap()
                .into_options()
                .unwrap();
            assert_eq!(
                options.disable_default_mixed_listener,
                requested.unwrap_or(false)
            );
        }
    }

    #[test]
    fn rejects_unknown_configuration_fields() {
        let error = serde_json::from_str::<EmbeddedConfig>(
            r#"{"profile_path":"/tmp/default.conf","unexpected":true}"#,
        )
        .expect_err("unknown fields must fail");
        assert!(error.to_string().contains("unknown field"));
    }

    #[test]
    fn embedded_bundled_geodata_is_optional_and_separate_from_cache() {
        let country = PathBuf::from("/tmp/resources.example.test/Country.mmdb");
        let asn = PathBuf::from("/tmp/resources.example.test/ASN.mmdb");
        for supplied in [false, true] {
            let mut value = json!({"profile_path":"/tmp/profile.example.test.conf", "cache_dir":"/tmp/cache.example.test"});
            if supplied {
                value["bundled_geodata"] = json!({"country":country, "asn":asn});
            }
            let options = serde_json::from_value::<EmbeddedConfig>(value)
                .unwrap()
                .into_options()
                .unwrap();
            assert_eq!(
                options.bundled_geodata.country,
                supplied.then(|| country.clone())
            );
            assert_eq!(options.bundled_geodata.asn, supplied.then(|| asn.clone()));
            assert_eq!(
                options.directories.cache_dir,
                PathBuf::from("/tmp/cache.example.test")
            );
        }
    }

    #[test]
    fn dashboard_control_endpoint_requires_port_and_token_together() {
        let missing_token = serde_json::from_str::<EmbeddedConfig>(
            r#"{"profile_path":"/tmp/default.conf","dashboard_api_port":6177}"#,
        )
        .unwrap()
        .into_options()
        .err()
        .expect("dashboard API without token must fail");
        assert!(missing_token.to_string().contains("configured together"));

        let config = serde_json::from_str::<EmbeddedConfig>(
            r#"{"profile_path":"/tmp/default.conf","dashboard_api_port":6177,"dashboard_api_token":"secret"}"#,
        )
        .unwrap()
        .into_options()
        .unwrap();
        assert_eq!(config.api_port, Some(6177));
        assert_eq!(config.api_listen.as_deref(), Some("127.0.0.1"));
        assert_eq!(config.api_token.as_deref(), Some("secret"));
        assert!(config.disable_control_web_dashboard);
        assert!(config.disable_control_tls);
    }

    #[cfg(unix)]
    #[test]
    fn invalid_tun_configuration_preserves_the_callers_descriptor() {
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;
        let (mut supplied, mut peer) = UnixStream::pair().unwrap();
        let invalid = CString::new("not json").unwrap();
        let mut error = ptr::null_mut();
        let runtime = unsafe {
            spike_runtime_create_with_tun(invalid.as_ptr(), supplied.as_raw_fd(), &mut error)
        };
        assert!(runtime.is_null());
        assert!(!error.is_null());
        unsafe { spike_string_free(error) };
        supplied.write_all(b"x").unwrap();
        let mut byte = [0];
        peer.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"x");
        // No leaked duplicate may keep the stream open after the caller closes it.
        drop(supplied);
        peer.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        loop {
            match peer.read(&mut byte) {
                Ok(0) => break,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "caller FD was retained"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
                result => panic!("expected EOF after caller FD closed, got {result:?}"),
            }
        }
    }

    #[test]
    fn helper_mode_without_a_descriptor_fails_synchronously() {
        let config = serde_json::from_str::<EmbeddedConfig>(
            r#"{"profile_path":"/tmp/default.conf","tun":true,"helper_managed_tun":true}"#,
        )
        .unwrap();
        assert!(SpikeRuntime::start(config).is_err());
    }

    #[test]
    fn request_contract_accepts_capture_edits_without_session_settings() {
        for setting in ["memory_filter", "capture_filter", "auto_mitm_hostnames"] {
            let edit = if setting == "auto_mitm_hostnames" {
                serde_json::json!({"setting": setting, "hostnames": ["*.example.test"]})
            } else {
                serde_json::json!({"setting": setting, "filter": spike_core::runtime::ControlHttpCaptureFilter::default()})
            };
            let request: RuntimeRequest = serde_json::from_value(serde_json::json!({
                "command": "edit_http_capture", "edit": edit
            }))
            .unwrap();
            assert!(matches!(request, RuntimeRequest::EditHttpCapture { .. }));
        }
    }

    #[test]
    fn panel_requests_share_on_demand_cache_and_trigger_semantics() {
        struct Fixture {
            runtime: SpikeRuntime,
            root: PathBuf,
        }
        impl Drop for Fixture {
            fn drop(&mut self) {
                self.runtime.control.shutdown();
                self.runtime.join();
                let _ = std::fs::remove_dir_all(&self.root);
            }
        }
        let (runtime, root, _) = start_test_runtime_with_setup(
            "[Script]\nPanelScript = type=generic,script-path=panel.js\n[Panel]\nStatic = title=Static,content=Ready\nDynamic = title=Waiting,script-name=PanelScript,update-interval=3600\n",
            |root| {
                std::fs::write(
                    root.join("panel.js"),
                    "$done({title: $input.panelName, content: $trigger, style: 'good'});",
                )
                .unwrap();
            },
        );
        let fixture = Fixture { runtime, root };
        let request = |value| {
            fixture
                .runtime
                .request(serde_json::from_value(value).unwrap())
        };
        let listed = request(json!({"command":"panels"})).unwrap();
        assert_eq!(listed["panels"][0]["content"], "Ready");
        assert_eq!(listed["panels"][1]["title"], "Waiting");
        let automatic = request(
            json!({"command":"refresh_panel", "name":"Dynamic", "trigger":"auto-interval"}),
        )
        .unwrap();
        assert_eq!(automatic["revision"], listed["revision"]);
        assert_eq!(automatic["panel"]["content"], "auto-interval");
        assert_eq!(automatic["panel"]["title"], "Dynamic");
        let manual = request(json!({"command":"refresh_panel", "name":"Dynamic"})).unwrap();
        assert_eq!(manual["panel"]["content"], "button");
        let cached = request(
            json!({"command":"refresh_panel", "name":"Dynamic", "trigger":"auto-interval"}),
        )
        .unwrap();
        assert_eq!(cached["panel"]["content"], "button");
        assert!(!cached["panel"]["refresh_due"].as_bool().unwrap());
        assert!(request(json!({"command":"refresh_panel", "name":"Missing"})).is_err());
        assert!(
            serde_json::from_value::<RuntimeRequest>(
                json!({"command":"refresh_panel", "name":"Dynamic", "trigger":"timer"})
            )
            .is_err()
        );
    }

    #[test]
    fn policy_avoidance_requests_parse() {
        let query: RuntimeRequest = serde_json::from_str(r#"{"command":"policy_avoidance"}"#)
            .expect("avoidance query parses");
        assert!(matches!(query, RuntimeRequest::PolicyAvoidance));
        let temporary: RuntimeRequest = serde_json::from_str(
            r#"{"command":"add_temporary_rule","rule":"DOMAIN-SUFFIX,example.test,DIRECT"}"#,
        )
        .expect("temporary rule add parses");
        assert!(matches!(
            temporary,
            RuntimeRequest::AddTemporaryRule { rule } if rule == "DOMAIN-SUFFIX,example.test,DIRECT"
        ));
        let update: RuntimeRequest = serde_json::from_str(
            r#"{"command":"update_policy_avoidance","request":{"action":"add","policies":["Proxy A"]}}"#,
        )
        .expect("avoidance update parses");
        assert!(matches!(
            update,
            RuntimeRequest::UpdatePolicyAvoidance { request }
                if request.action == spike_core::runtime::ControlPolicyAvoidanceAction::Add
                    && request.policies == ["Proxy A"]
        ));
    }

    #[test]
    fn request_contract_uses_tagged_commands() {
        let request: RuntimeRequest =
            serde_json::from_str(r#"{"command":"select_group","group":"Proxy","member":"Direct"}"#)
                .expect("request parses");
        assert!(matches!(
            request,
            RuntimeRequest::SelectGroup {
                group,
                member,
                retest_active: true,
            } if group == "Proxy" && member == "Direct"
        ));
    }

    #[test]
    fn request_contract_binds_local_resource_navigation_to_loaded_revision() {
        let value = serde_json::json!({
            "command": "read_profile_local_rule_resource",
            "profile_path": "/tmp/Example.conf",
            "expected_revision": 7,
            "resource": {
                "navigation": {
                    "declaration": {"path": "/tmp/Example.conf", "source_path": "/tmp/Example.conf",
                        "section": "Rule", "line": 2, "expected_raw_line": "RULE-SET,local.rules,DIRECT"},
                    "selections": [], "refresh": false
                }, "selections": []
            }
        });
        let request: RuntimeRequest = serde_json::from_value(value.clone()).unwrap();
        assert!(matches!(
            request,
            RuntimeRequest::ReadProfileLocalRuleResource {
                expected_revision: 7,
                expected_binding: None,
                ..
            }
        ));
        let mut missing_revision = value;
        missing_revision
            .as_object_mut()
            .unwrap()
            .remove("expected_revision");
        assert!(serde_json::from_value::<RuntimeRequest>(missing_revision).is_err());
    }

    #[test]
    fn request_contract_supports_external_resource_tasks() {
        let inventory: RuntimeRequest =
            serde_json::from_str(r#"{"command":"providers"}"#).expect("inventory parses");
        assert!(matches!(inventory, RuntimeRequest::Providers));

        let start: RuntimeRequest = serde_json::from_str(
            r#"{"command":"start_provider_refresh","id":"policy-path-example"}"#,
        )
        .expect("refresh start parses");
        assert!(matches!(
            start,
            RuntimeRequest::StartProviderRefresh { id: Some(id), ids: None }
                if id == "policy-path-example"
        ));

        let status: RuntimeRequest =
            serde_json::from_str(r#"{"command":"provider_refresh","id":7}"#)
                .expect("refresh status parses");
        assert!(matches!(status, RuntimeRequest::ProviderRefresh { id: 7 }));
        let resume: RuntimeRequest =
            serde_json::from_str(r#"{"command":"resume_resource_schedulers"}"#)
                .expect("host wake parses");
        assert!(matches!(resume, RuntimeRequest::ResumeResourceSchedulers));
    }

    #[test]
    fn request_contract_supports_feature_and_diagnostic_commands() {
        let feature: RuntimeRequest =
            serde_json::from_str(r#"{"command":"set_feature","name":"mitm","enabled":false}"#)
                .expect("feature request parses");
        assert!(matches!(
            feature,
            RuntimeRequest::SetFeature { name, enabled: false } if name == "mitm"
        ));
        let records: RuntimeRequest =
            serde_json::from_str(r#"{"command":"script_log","script":"Refresh","limit":20}"#)
                .expect("script log parses");
        assert!(matches!(
            records,
            RuntimeRequest::ScriptLog { script: Some(script), limit: 20 } if script == "Refresh"
        ));
    }

    #[test]
    fn capture_records_page_only_when_asked() {
        let summaries: RuntimeRequest =
            serde_json::from_str(r#"{"command":"http_capture_records"}"#)
                .expect("capture records parse");
        assert!(matches!(
            summaries,
            RuntimeRequest::HttpCaptureRecords {
                after: None,
                limit: 200
            }
        ));
        let page: RuntimeRequest =
            serde_json::from_str(r#"{"command":"http_capture_records","after":0,"limit":50}"#)
                .expect("capture page parses");
        assert!(matches!(
            page,
            RuntimeRequest::HttpCaptureRecords {
                after: Some(0),
                limit: 50
            }
        ));
    }

    #[test]
    fn request_contract_accepts_optional_recent_cursor() {
        let full: RuntimeRequest =
            serde_json::from_str(r#"{"command":"connections"}"#).expect("connections parses");
        assert!(matches!(
            full,
            RuntimeRequest::Connections { recent_after: None }
        ));
        let delta: RuntimeRequest =
            serde_json::from_str(r#"{"command":"connections","recent_after":"1f-3"}"#)
                .expect("connections cursor parses");
        assert!(matches!(
            delta,
            RuntimeRequest::Connections { recent_after: Some(cursor) } if cursor == "1f-3"
        ));
    }

    #[test]
    fn request_contract_supports_diagnostics_and_devices() {
        let devices: RuntimeRequest =
            serde_json::from_str(r#"{"command":"devices"}"#).expect("devices parses");
        assert!(matches!(devices, RuntimeRequest::Devices));
        let rules: RuntimeRequest =
            serde_json::from_str(r#"{"command":"rules"}"#).expect("rules parses");
        assert!(matches!(rules, RuntimeRequest::Rules));
        let reset: RuntimeRequest = serde_json::from_str(r#"{"command":"reset_rule_hits"}"#)
            .expect("rule hit reset parses");
        assert!(matches!(reset, RuntimeRequest::ResetRuleHits));
        let processes: RuntimeRequest =
            serde_json::from_str(r#"{"command":"processes"}"#).expect("processes parses");
        assert!(matches!(processes, RuntimeRequest::Processes));
        let overview: RuntimeRequest = serde_json::from_str(r#"{"command":"traffic_overview"}"#)
            .expect("traffic overview parses");
        assert!(matches!(overview, RuntimeRequest::TrafficOverview));
        let performance: RuntimeRequest =
            serde_json::from_str(r#"{"command":"performance"}"#).expect("performance parses");
        assert!(matches!(performance, RuntimeRequest::Performance));
        let bypass: RuntimeRequest = serde_json::from_str(r#"{"command":"system_proxy_bypass"}"#)
            .expect("system proxy bypass parses");
        assert!(matches!(bypass, RuntimeRequest::SystemProxyBypass));
        let dns_cache: RuntimeRequest =
            serde_json::from_str(r#"{"command":"dns_cache"}"#).expect("DNS cache parses");
        assert!(matches!(dns_cache, RuntimeRequest::DnsCache));
        let dns_delay: RuntimeRequest =
            serde_json::from_str(r#"{"command":"dns_delay"}"#).expect("DNS delay parses");
        assert!(matches!(dns_delay, RuntimeRequest::DnsDelay));

        let query: RuntimeRequest = serde_json::from_str(
            r#"{"command":"query_dns","name":"example.com","qtype":"AAAA","client_mode":true}"#,
        )
        .expect("DNS query parses");
        assert!(matches!(
            query,
            RuntimeRequest::QueryDns { name, qtype, client_mode }
                if name == "example.com" && qtype == "AAAA" && client_mode
        ));

        let throughput: RuntimeRequest = serde_json::from_str(
            r#"{"command":"start_throughput_test","request":{"direction":"download","policy":"DIRECT"}}"#,
        )
        .expect("throughput request parses");
        assert!(matches!(
            throughput,
            RuntimeRequest::StartThroughputTest { .. }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn custom_url_policy_probes_cross_c_abi_without_changing_profile() {
        let (mut runtime, root, _) = start_test_runtime();
        let original = std::fs::read(root.join("profile.conf")).unwrap();
        let revision =
            abi_request(&mut runtime, json!({"command":"status"}))["result"]["revision"].clone();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut seen = 0;
            while seen < 2 {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream
                            .set_read_timeout(Some(Duration::from_secs(1)))
                            .unwrap();
                        let mut request = Vec::new();
                        let mut byte = [0];
                        while !request.ends_with(b"\r\n\r\n") {
                            if stream.read(&mut byte).unwrap() == 0 {
                                break;
                            }
                            request.push(byte[0]);
                            assert!(request.len() < 8192);
                        }
                        assert!(
                            String::from_utf8(request)
                                .unwrap()
                                .starts_with("HEAD /mock?raw=1 ")
                        );
                        stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                        seen += 1;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "mock probes did not arrive");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("mock listener failed: {error}"),
                }
            }
        });
        let response = abi_request(
            &mut runtime,
            json!({
                "command":"test_policies", "policy_names":["DIRECT", "PROXY"],
                "url":format!("http://127.0.0.1:{port}/mock?raw=1")
            }),
        );
        server.join().unwrap();
        assert_eq!(response["ok"], true, "{response}");
        let results = response["result"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["member"], "DIRECT");
        assert_eq!(results[1]["member"], "PROXY");
        assert!(
            results
                .iter()
                .all(|row| row["ok"] == true && row["latency_ms"].is_number())
        );
        for names in [Vec::<String>::new(), vec!["DIRECT".to_owned(); 17]] {
            let rejected = abi_request(
                &mut runtime,
                json!({
                    "command":"test_policies", "policy_names":names, "url":"https://example.test/mock"
                }),
            );
            assert_eq!(rejected["ok"], false);
        }
        assert_eq!(std::fs::read(root.join("profile.conf")).unwrap(), original);
        assert_eq!(
            abi_request(&mut runtime, json!({"command":"status"}))["result"]["revision"],
            revision
        );
        drop(runtime);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn embedded_runtime_worker_count_is_bounded() {
        assert!((2..=4).contains(&embedded_worker_threads()));
    }

    fn assert_round_trip(request: &RuntimeRequest, expected: Value) {
        let value = serde_json::to_value(request).unwrap();
        assert_eq!(value, expected);
        let parsed = serde_json::from_value::<RuntimeRequest>(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), value);
        // The string form callers already send must parse to the same value.
        let text = serde_json::to_string(request).unwrap();
        let reparsed = serde_json::from_str::<RuntimeRequest>(&text).unwrap();
        assert_eq!(serde_json::to_string(&reparsed).unwrap(), text);
    }

    #[test]
    fn typed_requests_round_trip_through_the_runtime_deserialiser() {
        assert_round_trip(&RuntimeRequest::Status, json!({"command":"status"}));
        assert_eq!(
            serde_json::to_string(&RuntimeRequest::Status).unwrap(),
            r#"{"command":"status"}"#
        );
        assert_round_trip(
            &RuntimeRequest::SetGateway { enabled: true },
            json!({"command":"set_gateway","enabled":true}),
        );
        // Defaulted fields are omitted at their default; other `Option`
        // fields serialise as `null`, which the deserialiser accepts.
        assert_round_trip(
            &RuntimeRequest::Connections { recent_after: None },
            json!({"command":"connections"}),
        );
        assert_round_trip(
            &RuntimeRequest::Connections {
                recent_after: Some("mock-cursor".into()),
            },
            json!({"command":"connections","recent_after":"mock-cursor"}),
        );
        assert_round_trip(
            &RuntimeRequest::StartGroupTest {
                group: "mock-group".into(),
                member: Some("mock-member".into()),
            },
            json!({"command":"start_group_test","group":"mock-group","member":"mock-member"}),
        );
        assert_round_trip(
            &RuntimeRequest::SetOutbound {
                mode: OutboundMode::Direct,
                policy: None,
            },
            json!({"command":"set_outbound","mode":"direct","policy":null}),
        );
        assert_round_trip(
            &RuntimeRequest::HttpCaptureRecords {
                after: None,
                limit: 200,
            },
            json!({"command":"http_capture_records"}),
        );
        assert_round_trip(
            &RuntimeRequest::HttpCaptureRecords {
                after: Some(7),
                limit: 50,
            },
            json!({"command":"http_capture_records","after":7,"limit":50}),
        );
        assert_round_trip(
            &RuntimeRequest::HttpCaptureChanges { since: None },
            json!({"command":"http_capture_changes"}),
        );
        assert_round_trip(
            &RuntimeRequest::HttpCaptureChanges {
                since: Some("1a-3".into()),
            },
            json!({"command":"http_capture_changes","since":"1a-3"}),
        );
        assert_round_trip(
            &RuntimeRequest::RefreshPanel {
                name: "mock-panel".into(),
                trigger: spike_core::runtime::PanelTrigger::AutoInterval,
            },
            json!({"command":"refresh_panel","name":"mock-panel","trigger":"auto-interval"}),
        );
        let explain = serde_json::from_value(json!({
            "host":"example.test","port":443,"protocol":"tcp"
        }))
        .unwrap();
        let request = RuntimeRequest::ExplainRoute { request: explain };
        let value = serde_json::to_value(&request).unwrap();
        assert_eq!(value["command"], "explain_route");
        assert_eq!(value["request"]["host"], "example.test");
        let parsed = serde_json::from_value::<RuntimeRequest>(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), value);
    }
}
