//! Runtime requests: the `{"command": ...}` wire format shared by
//! `spike_runtime_request`, its async form and the Rust embedding API, plus
//! the dispatch onto the control plane.
//!
//! The enum stays flat because it is the wire contract: hosts send one tagged
//! object, and Rust embedders build variants directly. Splitting it into
//! nested enums would need an untagged outer layer, which loses serde's
//! field-level errors.

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use spike_control_types::{
    ControlDnsDelay, ControlFeatureUpdate, ControlProfilePrefetch, ControlProfiles,
    ControlSnapshot, ControlSystemProxyBypass, ControlTailscalePendingCount,
    ControlTailscalePublicationDiscard,
};
use spike_core::runtime::{
    ControlHttpCaptureSettings, ControlOutboundRequest, ControlPlane, ControlRouteExplainRequest,
    ControlThroughputTestRequest, OutboundMode, ProviderRefreshTaskNotFound,
};
use spike_editor::EditorControl;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::editor_publication;

const DEFAULT_EVENT_LIMIT: usize = 512;
const DEFAULT_LOG_LIMIT: usize = 512;
/// Longest a `wait_refresh` request holds before answering `null`.
const MAX_REFRESH_WAIT: Duration = Duration::from_secs(60);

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
    named_tunnel_draft: Option<spike_editor::named_tunnel::sources::BoundNamedTunnelProxyDraft>,
    #[serde(default)]
    named_tunnel_copy_origin: Option<String>,
    #[serde(default)]
    named_tunnel_copy_graph: Option<u64>,
    #[serde(default)]
    keystore_draft: Option<spike_editor::section::preview::EditorKeystoreDraft>,
}

impl std::fmt::Debug for EditorAuthorizationRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EditorAuthorizationRequest")
            .field("expected_revision", &self.expected_revision)
            .finish_non_exhaustive()
    }
}

fn resolve_named_tunnel_draft(
    draft: Option<spike_editor::named_tunnel::sources::BoundNamedTunnelProxyDraft>,
    copy_origin: Option<String>,
    copy_graph: Option<u64>,
    origin_error: &str,
    graph_error: &str,
) -> Result<Option<spike_editor::named_tunnel::sources::EditorNamedTunnelDraft>> {
    anyhow::ensure!(copy_origin.is_none() || draft.is_some(), "{origin_error}");
    anyhow::ensure!(
        copy_graph.is_none() || (draft.is_some() && copy_origin.is_none()),
        "{graph_error}"
    );
    let copy_graph = copy_graph
        .map(spike_editor::offline::named_tunnel_copy_sources)
        .transpose()?;
    Ok(draft.map(
        |draft| spike_editor::named_tunnel::sources::EditorNamedTunnelDraft {
            draft,
            original_name: copy_origin,
            copy_graph,
        },
    ))
}

impl EditorAuthorizationRequest {
    pub(crate) fn into_core(self) -> Result<spike_editor::EditorTailscaleAuthorizationRequest> {
        let named_tunnel_draft = resolve_named_tunnel_draft(
            self.named_tunnel_draft,
            self.named_tunnel_copy_origin,
            self.named_tunnel_copy_graph,
            "Copied authorization tunnel requires a dependency draft",
            "Copied graph authorization requires an unambiguous dependency draft",
        )?;
        Ok(spike_editor::EditorTailscaleAuthorizationRequest {
            owner: self.owner,
            path: self.path,
            source_path: self.source_path,
            expected_binding: self.expected_binding,
            expected_revision: self.expected_revision,
            definition: self.definition,
            named_tunnel_draft,
            keystore_draft: self.keystore_draft,
        })
    }
}

pub(crate) fn editor_authorization_view(
    view: spike_editor::EditorTailscaleAuthorizationTaskView,
) -> Value {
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

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorDraftProbeRequest {
    path: PathBuf,
    expected_binding: Option<String>,
    expected_revision: u64,
    definition: spike_core::profile::ProxyDefinition,
    #[serde(default)]
    named_tunnel_draft: Option<spike_editor::named_tunnel::sources::BoundNamedTunnelProxyDraft>,
    #[serde(default)]
    named_tunnel_copy_origin: Option<String>,
    #[serde(default)]
    named_tunnel_copy_graph: Option<u64>,
    #[serde(default)]
    keystore_draft: Option<spike_editor::section::preview::EditorKeystoreDraft>,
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
    pub(crate) fn into_core(self) -> Result<spike_editor::EditorDraftTestRequest> {
        let named_tunnel_draft = resolve_named_tunnel_draft(
            self.named_tunnel_draft,
            self.named_tunnel_copy_origin,
            self.named_tunnel_copy_graph,
            "Copied tunnel test requires a dependency draft",
            "Copied graph test requires an unambiguous dependency draft",
        )?;
        Ok(spike_editor::EditorDraftTestRequest {
            path: self.path,
            expected_binding: self.expected_binding,
            expected_revision: self.expected_revision,
            definition: self.definition,
            named_tunnel_draft,
            keystore_draft: self.keystore_draft,
            timeout: Duration::from_millis(self.timeout_ms),
        })
    }
}

/// Where `panic_probe` panics.
#[cfg(feature = "panic-test-hook")]
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PanicProbeMode {
    /// In the request task itself.
    Request,
    /// In a detached task the request does not await, so tokio swallows it.
    DetachedTask,
    /// On a blocking-pool thread nobody joins.
    BlockingThread,
}

/// The network beneath an Android VPN, as `set_system_network` reports it.
#[cfg(target_os = "android")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemNetwork {
    /// `Network.getNetworkHandle()`.
    pub handle: u64,
    /// The DNS servers of the network's link properties.
    #[serde(default)]
    pub servers: Vec<std::net::IpAddr>,
    /// `LinkProperties.isPrivateDnsActive()`, false before Android 9.
    #[serde(default)]
    pub private_dns: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum RuntimeRequest {
    /// Panics on purpose, to test panic isolation. Exists only with the
    /// `panic-test-hook` feature.
    #[cfg(feature = "panic-test-hook")]
    PanicProbe {
        mode: PanicProbeMode,
    },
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
    PolicyDetails {
        name: String,
        revision: u64,
        #[serde(default)]
        reveal_credential: bool,
    },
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
    /// Connection lists changed after `since`, a cursor from an earlier
    /// response; without a usable cursor the complete lists with `reset`.
    ConnectionsChanges {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since: Option<String>,
    },
    /// Counters and revisions that are cheap enough to read every second.
    ConnectionsSummary,
    RefreshSummary,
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
    /// Long-polls the announcements behind `GET /spike/refresh/stream`.
    WaitRefresh {
        after: Option<spike_core::runtime::RefreshRevisions>,
        timeout_ms: u64,
    },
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
    /// The host saw the default network change (Android, whose apps cannot
    /// watch routes themselves).
    #[cfg(target_os = "android")]
    NetworkChanged,
    SetNetworkContext {
        context: Option<spike_core::profile::SubnetNetwork>,
    },
    /// The network beneath the VPN and its DNS, for system DNS queries
    /// (Android, which keeps both from apps); `None` when there is none.
    #[cfg(target_os = "android")]
    SetSystemNetwork {
        network: Option<SystemNetwork>,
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

fn json_result(value: impl Serialize, label: &str) -> Result<Value> {
    serde_json::to_value(value).with_context(|| format!("serialize {label}"))
}

pub(crate) async fn serve(plane: Arc<ControlPlane>, request: RuntimeRequest) -> Result<Value> {
    let editor = EditorControl::new(&plane);
    match request {
        #[cfg(feature = "panic-test-hook")]
        RuntimeRequest::PanicProbe { mode } => match mode {
            PanicProbeMode::Request => panic!("panic probe: request task"),
            PanicProbeMode::DetachedTask => {
                tokio::spawn(async { panic!("panic probe: detached task") });
                // Let the task run so its panic is not racing the reply.
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                Ok(json!({ "spawned": true }))
            }
            PanicProbeMode::BlockingThread => {
                tokio::task::spawn_blocking(|| panic!("panic probe: blocking thread"));
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                Ok(json!({ "spawned": true }))
            }
        },
        RuntimeRequest::Status => json_result(plane.status(), "runtime status"),
        RuntimeRequest::SetGateway { enabled } => {
            json_result(plane.set_gateway(enabled).await?, "gateway status")
        }
        RuntimeRequest::Readiness => json_result(plane.readiness(), "runtime readiness"),
        RuntimeRequest::Metrics => json_result(plane.metrics().await, "runtime metrics"),
        RuntimeRequest::Performance => {
            json_result(plane.performance().await, "runtime performance")
        }
        RuntimeRequest::TrafficOverview => {
            json_result(plane.traffic_overview(), "traffic overview")
        }
        RuntimeRequest::SystemProxyBypass => {
            let (domains, set_system_socks_proxy, exclude_simple_hostnames) =
                plane.system_proxy_settings();
            json_result(
                ControlSystemProxyBypass {
                    domains,
                    set_system_socks_proxy,
                    exclude_simple_hostnames,
                },
                "system proxy settings",
            )
        }
        RuntimeRequest::Groups => json_result(plane.list_groups().await, "policy groups"),
        RuntimeRequest::Policies => json_result(plane.list_policies().await, "policy catalog"),
        RuntimeRequest::PolicyDetails {
            name,
            revision,
            reveal_credential,
        } => plane.embedded_policy_details(&name, revision, reveal_credential),
        RuntimeRequest::PolicyAvoidance => {
            json_result(plane.avoided_policies().await, "policy avoidance")
        }
        RuntimeRequest::AddTemporaryRule { rule } => {
            Ok(serde_json::json!({ "id": plane.add_temporary_rule(rule).await? }))
        }
        RuntimeRequest::UpdatePolicyAvoidance { request } => json_result(
            plane.update_policy_avoidance(&request).await?,
            "policy avoidance",
        ),
        RuntimeRequest::Panels => Ok(plane.panels()),
        RuntimeRequest::RefreshPanel { name, trigger } => plane.refresh_panel(&name, trigger).await,
        RuntimeRequest::Profiles => json_result(
            ControlProfiles {
                profiles: plane.list_profile_names().await,
            },
            "profile names",
        ),
        RuntimeRequest::Providers => json_result(plane.list_providers(), "external resources"),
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
            json_result(plane.module_update_tasks(), "module tasks")
        }
        RuntimeRequest::StartModuleUpdate { request } => json_result(
            plane.start_embedded_module_update(request)?,
            "module update",
        ),
        RuntimeRequest::ModuleUpdate { id } => json_result(
            plane
                .module_update_tasks()
                .tasks
                .into_iter()
                .find(|task| task.id == id)
                .context("module update task not found")?,
            "module update",
        ),
        RuntimeRequest::Connections { recent_after } => json_result(
            plane.connections_after(recent_after.as_deref()).await,
            "runtime connections",
        ),
        RuntimeRequest::ConnectionsChanges { since } => json_result(
            plane.connections_changes(since.as_deref()).await,
            "runtime connection changes",
        ),
        RuntimeRequest::ConnectionsSummary => json_result(
            plane.connections_summary().await,
            "runtime connections summary",
        ),
        RuntimeRequest::RefreshSummary => {
            json_result(plane.refresh_summary().await, "runtime refresh summary")
        }
        RuntimeRequest::HttpCaptureStatus => {
            json_result(plane.http_capture_status().await, "HTTP capture status")
        }
        RuntimeRequest::HttpCaptureRecords { after, limit } => {
            let records = match after {
                Some(after) => plane.http_capture_records_after(after, limit).await,
                None => plane.http_capture_records().await,
            };
            json_result(records, "HTTP capture records")
        }
        RuntimeRequest::HttpCaptureChanges { since } => json_result(
            plane.http_capture_changes(since.as_deref()).await,
            "HTTP capture changes",
        ),
        RuntimeRequest::HttpCaptureRecord { id } => json_result(
            plane
                .http_capture_record(id)
                .await
                .context("HTTP capture record not found")?,
            "HTTP capture record",
        ),
        RuntimeRequest::ConfigureHttpCapture { settings } => json_result(
            plane.configure_http_capture(settings).await?,
            "HTTP capture status",
        ),
        RuntimeRequest::EditHttpCapture { edit } => json_result(
            plane.edit_http_capture(edit).await?,
            "edited HTTP capture status",
        ),
        RuntimeRequest::ClearHttpCapture => json_result(
            plane.clear_http_capture().await,
            "cleared HTTP capture status",
        ),
        RuntimeRequest::Devices => json_result(plane.devices(), "runtime devices"),
        RuntimeRequest::Processes => json_result(plane.processes().await, "runtime processes"),
        RuntimeRequest::Rules => json_result(plane.rule_declarations(), "active rules"),
        RuntimeRequest::ResetRuleHits => json_result(plane.reset_rule_hits(), "active rules"),
        RuntimeRequest::RecentEvents { after, limit } => {
            json_result(plane.recent_events(after, limit), "runtime events")
        }
        RuntimeRequest::RecentLogs { after, limit } => {
            json_result(plane.recent_logs(after, limit), "runtime logs")
        }
        RuntimeRequest::Snapshot {
            after_event,
            after_log,
            event_limit,
            log_limit,
        } => json_result(
            ControlSnapshot {
                status: plane.status(),
                readiness: plane.readiness(),
                metrics: plane.metrics().await,
                groups: plane.list_groups().await,
                profiles: plane.list_profile_names().await,
                connections: plane.connections().await,
                events: plane.recent_events(after_event, event_limit),
                logs: plane.recent_logs(after_log, log_limit),
            },
            "runtime snapshot",
        ),
        RuntimeRequest::SetOutbound { mode, policy } => json_result(
            plane
                .set_outbound(ControlOutboundRequest { mode, policy })
                .await?,
            "outbound state",
        ),
        RuntimeRequest::SelectGroup {
            group,
            member,
            retest_active,
        } => json_result(
            plane
                .select_group_with_options(&group, &member, retest_active)
                .await?,
            "group selection",
        ),
        RuntimeRequest::ClearGroupSelection {
            group,
            retest_active,
        } => json_result(
            plane
                .clear_group_selection_with_options(&group, retest_active)
                .await?,
            "cleared group selection",
        ),
        RuntimeRequest::StartGroupTest { group, member } => json_result(
            plane.start_group_test(&group, member.as_deref()).await?,
            "group test",
        ),
        RuntimeRequest::GroupTest { id } => json_result(
            plane
                .group_test_task(id)
                .with_context(|| format!("unknown group test task {id}"))?,
            "group test",
        ),
        RuntimeRequest::StartEditorProtocolTest { request } => json_result(
            editor.start_editor_protocol_test_in_temporary_storage(request.into_core()?)?,
            "editor protocol test",
        ),
        RuntimeRequest::EditorProtocolTest { id } => json_result(
            editor
                .editor_protocol_test(&id)
                .context("Editor test not found")?,
            "editor protocol test",
        ),
        RuntimeRequest::CancelEditorProtocolTest { id } => json_result(
            editor
                .cancel_editor_protocol_test(&id)
                .context("Editor test not found")?,
            "cancelled editor protocol test",
        ),
        RuntimeRequest::RetryEditorTestCleanup { id } => json_result(
            editor.retry_editor_test_cleanup(&id).await?,
            "editor test cleanup",
        ),
        RuntimeRequest::CreateEditorAuthorizationOwner => Ok(json!({
            "owner": editor.create_editor_tailscale_authorization_owner()?,
        })),
        RuntimeRequest::CloseEditorAuthorizationOwner { owner } => json_result(
            editor.close_editor_tailscale_authorization_owner(&owner),
            "closed authorization owner",
        ),
        RuntimeRequest::StartEditorTailscaleAuthorization { request } => json_result(
            editor.start_editor_tailscale_authorization(request.into_core()?)?,
            "editor authorization task",
        ),
        RuntimeRequest::EditorTailscaleAuthorization { owner, id } => {
            Ok(editor_authorization_view(
                editor
                    .editor_tailscale_authorization(&owner, &id)
                    .context("Editor authorization not found")?,
            ))
        }
        RuntimeRequest::CancelEditorTailscaleAuthorization { owner, id } => json_result(
            editor
                .cancel_editor_tailscale_authorization(&owner, &id)
                .context("Editor authorization not found")?,
            "cancelled editor authorization",
        ),
        RuntimeRequest::RetryEditorAuthorizationCleanup { owner, id } => json_result(
            editor
                .retry_editor_tailscale_authorization_cleanup(&owner, &id)
                .await?,
            "editor authorization cleanup",
        ),
        RuntimeRequest::EditorTailscaleSave { request } => request.execute(&plane).await,
        RuntimeRequest::InspectEditorTailscalePublications => json_result(
            editor
                .inspect_editor_tailscale_publications()
                .await
                .map_err(|_| anyhow!("Editor publication inspection failed"))?,
            "editor publication inspections",
        ),
        RuntimeRequest::DiscardUnpublishedEditorTailscalePublication { id } => {
            let discarded = editor
                .discard_unpublished_editor_tailscale_publication(id)
                .await
                .map_err(|_| anyhow!("Editor unpublished publication cleanup failed"))?;
            json_result(
                ControlTailscalePublicationDiscard { discarded },
                "publication cleanup",
            )
        }
        RuntimeRequest::InspectEditorTailscalePendingCount => {
            let count = editor
                .inspect_editor_tailscale_pending_count()
                .await
                .map_err(|_| anyhow!("Editor identity staging inspection failed"))?;
            json_result(
                ControlTailscalePendingCount { count },
                "pending identity count",
            )
        }
        RuntimeRequest::StartProviderRefresh { id, ids } => json_result(
            plane.start_embedded_provider_refresh_request(
                spike_core::runtime::ControlProviderRefreshRequest { id, ids },
            )?,
            "external resource refresh task",
        ),
        RuntimeRequest::ProviderRefresh { id } => json_result(
            plane
                .provider_refresh_task(id)
                .ok_or(ProviderRefreshTaskNotFound { id })?,
            "external resource refresh task",
        ),
        RuntimeRequest::ResumeResourceSchedulers => {
            plane.resume_resource_schedulers();
            Ok(serde_json::json!({}))
        }
        RuntimeRequest::WaitRefresh { after, timeout_ms } => {
            wait_refresh(&plane, after, Duration::from_millis(timeout_ms)).await
        }
        RuntimeRequest::CancelGroupTest { id } => json_result(
            plane
                .cancel_group_test(id)
                .with_context(|| format!("unknown group test task {id}"))?,
            "cancelled group test",
        ),
        RuntimeRequest::Reload { expected_profile } => json_result(
            plane
                .reload_if_profile_matches(expected_profile.as_deref())
                .await?,
            "reload result",
        ),
        RuntimeRequest::UpdateGeodata {
            database,
            expected_profile,
        } => json_result(
            plane
                .update_geodata_if_profile_matches(database, expected_profile.as_deref())
                .await?,
            "geodata update result",
        ),
        RuntimeRequest::UpdateManagedProfile { expected_profile } => {
            let revision = plane
                .update_managed_profile_if_profile_matches(expected_profile.as_deref())
                .await?;
            Ok(json!({ "updated": true, "revision": revision }))
        }
        RuntimeRequest::PlanProfileUrlInstall { url, directory } => json_result(
            plane.plan_profile_url_install(&url, &directory).await?,
            "profile URL install plan",
        ),
        RuntimeRequest::PrefetchProfileIncludes { path } => {
            let prefetched = plane.prefetch_profile_includes(&path).await?;
            json_result(ControlProfilePrefetch { prefetched }, "include prefetch")
        }
        RuntimeRequest::SwitchProfile {
            name,
            expected_profile,
        } => {
            plane
                .switch_named_profile_if_matches(&name, expected_profile.as_deref())
                .await
        }
        RuntimeRequest::TerminateConnection { id } => json_result(
            plane.terminate_connection(id).await?,
            "connection termination",
        ),
        RuntimeRequest::SetDevice { mac_address, name } => json_result(
            plane.set_device(&mac_address, &name).await?,
            "runtime devices",
        ),
        RuntimeRequest::ClearDevice { mac_address } => {
            json_result(plane.clear_device(&mac_address).await?, "runtime devices")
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
            json_result(
                plane.query_dns(&name, qtype, client_mode, None).await?,
                "DNS query",
            )
        }
        RuntimeRequest::FlushDns => json_result(plane.flush_dns().await?, "DNS flush"),
        RuntimeRequest::DnsCache => Ok(plane.dns_cache().await),
        RuntimeRequest::DnsDelay => match plane.dns_delay_ms().await {
            Ok(delay_ms) => json_result(ControlDnsDelay { delay_ms }, "DNS delay"),
            Err(error) => anyhow::bail!("DNS delay probe failed: {error}"),
        },
        RuntimeRequest::ExplainRoute { request } => {
            json_result(plane.explain_route(request).await?, "route explanation")
        }
        RuntimeRequest::TestPolicies { policy_names, url } => json_result(
            plane.test_policies(&policy_names, &url).await?,
            "custom URL policy probes",
        ),
        RuntimeRequest::StartThroughputTest { request } => {
            json_result(plane.start_throughput_test(request)?, "throughput test")
        }
        RuntimeRequest::ThroughputTest { id } => json_result(
            plane
                .throughput_test(id)
                .with_context(|| format!("unknown throughput test task {id}"))?,
            "throughput test",
        ),
        RuntimeRequest::CancelThroughputTest { id } => json_result(
            plane
                .cancel_throughput_test(id)
                .with_context(|| format!("unknown throughput test task {id}"))?,
            "cancelled throughput test",
        ),
        RuntimeRequest::MitmState => json_result(plane.mitm_state(), "runtime MITM state"),
        RuntimeRequest::Features => json_result(
            json!({
                "ok": true,
                "features": plane.feature_states(),
            }),
            "runtime features",
        ),
        RuntimeRequest::SetFeature { name, enabled } => {
            let enabled = plane.set_feature_enabled(&name, enabled).await?;
            json_result(
                ControlFeatureUpdate {
                    ok: true,
                    name,
                    enabled,
                },
                "feature update",
            )
        }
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
        RuntimeRequest::NetworkSummary => json_result(plane.network_summary(), "network summary"),
        #[cfg(target_os = "android")]
        RuntimeRequest::NetworkChanged => {
            plane.notify_host_network_change().await;
            Ok(json!({}))
        }
        #[cfg(target_os = "android")]
        RuntimeRequest::SetSystemNetwork { network } => {
            spike_core::runtime::set_android_system_network(network.map(|network| {
                spike_core::runtime::AndroidSystemNetwork {
                    handle: network.handle,
                    servers: network.servers,
                    private_dns: network.private_dns,
                }
            }));
            Ok(json!({}))
        }
        RuntimeRequest::SetNetworkContext { context } => json_result(
            plane.set_network_context(context).await?,
            "network context update",
        ),
        RuntimeRequest::ProfileDiff => plane.profile_diff().await,
        RuntimeRequest::ScriptLog { script, limit } => json_result(
            plane.script_records(script.as_deref(), limit),
            "script records",
        ),
        RuntimeRequest::ScriptEditorEvaluate { request } => json_result(
            plane.evaluate_script_editor(request).await?,
            "script editor evaluation",
        ),
        RuntimeRequest::ReadRemoteScriptSource { request } => json_result(
            plane.read_remote_script_source(request).await?,
            "remote script source",
        ),
        RuntimeRequest::ReadProfileSectionView {
            profile_path,
            expected_revision,
            section,
            arg,
        } => {
            editor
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
            editor
                .read_profile_named_section_names(&profile_path, expected_revision, &section)
                .await
        }
        RuntimeRequest::ReadCachedProfileNamedSectionNames {
            profile_path,
            section,
            expected_binding,
        } => {
            editor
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
            editor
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
            editor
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
        } => json_result(
            editor
                .read_profile_rule_resource(&profile_path, expected_revision, &declaration)
                .await?,
            "rule resource",
        ),
        RuntimeRequest::ReadProfileLocalRuleResource {
            profile_path,
            expected_revision,
            expected_binding,
            resource,
        } => json_result(
            editor
                .read_profile_local_rule_resource(
                    &profile_path,
                    expected_revision,
                    expected_binding.as_deref(),
                    &resource,
                )
                .await?,
            "rule resource",
        ),
        RuntimeRequest::ReadCachedProfileRuleResource {
            profile_path,
            expected_binding,
            declaration,
        } => json_result(
            editor
                .read_cached_profile_rule_resource(&profile_path, &expected_binding, &declaration)
                .await?,
            "rule resource",
        ),
        RuntimeRequest::ReadCachedProfileSourceDocument {
            profile_path,
            section,
            arg,
            source_id,
            expected_binding,
        } => {
            editor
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

/// Answers at once when the announced revisions differ from `after`, so no
/// announcement is lost between two requests; otherwise waits for the next
/// one. `null` when none arrives within `timeout`.
async fn wait_refresh(
    plane: &ControlPlane,
    after: Option<spike_core::runtime::RefreshRevisions>,
    timeout: Duration,
) -> Result<Value> {
    let mut changes = plane.refresh_changes();
    let current = *changes.borrow_and_update();
    if after.is_some_and(|after| after != current) {
        return json_result(current, "refresh announcement");
    }
    match tokio::time::timeout(timeout.min(MAX_REFRESH_WAIT), changes.changed()).await {
        Ok(Ok(())) => json_result(*changes.borrow_and_update(), "refresh announcement"),
        Ok(Err(_)) => Err(anyhow!("refresh announcements closed")),
        Err(_) => Ok(Value::Null),
    }
}
