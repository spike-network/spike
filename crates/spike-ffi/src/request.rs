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

impl EditorAuthorizationRequest {
    pub(crate) fn into_core(self) -> Result<spike_editor::EditorTailscaleAuthorizationRequest> {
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
            .map(spike_editor::offline::named_tunnel_copy_sources)
            .transpose()?;
        Ok(spike_editor::EditorTailscaleAuthorizationRequest {
            owner: self.owner,
            path: self.path,
            source_path: self.source_path,
            expected_binding: self.expected_binding,
            expected_revision: self.expected_revision,
            definition: self.definition,
            named_tunnel_draft: self.named_tunnel_draft.map(|draft| {
                spike_editor::named_tunnel::sources::EditorNamedTunnelDraft {
                    draft,
                    original_name: self.named_tunnel_copy_origin,
                    copy_graph,
                }
            }),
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
            .map(spike_editor::offline::named_tunnel_copy_sources)
            .transpose()?;
        Ok(spike_editor::EditorDraftTestRequest {
            path: self.path,
            expected_binding: self.expected_binding,
            expected_revision: self.expected_revision,
            definition: self.definition,
            named_tunnel_draft: self.named_tunnel_draft.map(|draft| {
                spike_editor::named_tunnel::sources::EditorNamedTunnelDraft {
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

pub(crate) async fn serve(plane: Arc<ControlPlane>, request: RuntimeRequest) -> Result<Value> {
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
        RuntimeRequest::Performance => {
            serde_json::to_value(plane.performance().await).context("serialize runtime performance")
        }
        RuntimeRequest::TrafficOverview => {
            serde_json::to_value(plane.traffic_overview()).context("serialize traffic overview")
        }
        RuntimeRequest::SystemProxyBypass => {
            let (domains, set_system_socks_proxy, exclude_simple_hostnames) =
                plane.system_proxy_settings();
            serde_json::to_value(ControlSystemProxyBypass {
                domains,
                set_system_socks_proxy,
                exclude_simple_hostnames,
            })
            .context("serialize system proxy settings")
        }
        RuntimeRequest::Groups => {
            serde_json::to_value(plane.list_groups().await).context("serialize policy groups")
        }
        RuntimeRequest::Policies => {
            serde_json::to_value(plane.list_policies().await).context("serialize policy catalog")
        }
        RuntimeRequest::PolicyDetails {
            name,
            revision,
            reveal_credential,
        } => plane.embedded_policy_details(&name, revision, reveal_credential),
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
        RuntimeRequest::RefreshPanel { name, trigger } => plane.refresh_panel(&name, trigger).await,
        RuntimeRequest::Profiles => serde_json::to_value(ControlProfiles {
            profiles: plane.list_profile_names().await,
        })
        .context("serialize profile names"),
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
        RuntimeRequest::ConnectionsChanges { since } => {
            serde_json::to_value(plane.connections_changes(since.as_deref()).await)
                .context("serialize runtime connection changes")
        }
        RuntimeRequest::ConnectionsSummary => {
            serde_json::to_value(plane.connections_summary().await)
                .context("serialize runtime connections summary")
        }
        RuntimeRequest::RefreshSummary => serde_json::to_value(plane.refresh_summary().await)
            .context("serialize runtime refresh summary"),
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
        RuntimeRequest::ClearHttpCapture => serde_json::to_value(plane.clear_http_capture().await)
            .context("serialize cleared HTTP capture status"),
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
            serde_json::to_value(plane.recent_logs(after, limit)).context("serialize runtime logs")
        }
        RuntimeRequest::Snapshot {
            after_event,
            after_log,
            event_limit,
            log_limit,
        } => serde_json::to_value(ControlSnapshot {
            status: plane.status(),
            readiness: plane.readiness(),
            metrics: plane.metrics().await,
            groups: plane.list_groups().await,
            profiles: plane.list_profile_names().await,
            connections: plane.connections().await,
            events: plane.recent_events(after_event, event_limit),
            logs: plane.recent_logs(after_log, log_limit),
        })
        .context("serialize runtime snapshot"),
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
        RuntimeRequest::CancelEditorTailscaleAuthorization { owner, id } => serde_json::to_value(
            EditorControl::new(&plane)
                .cancel_editor_tailscale_authorization(&owner, &id)
                .context("Editor authorization not found")?,
        )
        .context("serialize cancelled editor authorization"),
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
            serde_json::to_value(inspections).context("serialize editor publication inspections")
        }
        RuntimeRequest::DiscardUnpublishedEditorTailscalePublication { id } => {
            let discarded = EditorControl::new(&plane)
                .discard_unpublished_editor_tailscale_publication(id)
                .await
                .map_err(|_| anyhow!("Editor unpublished publication cleanup failed"))?;
            serde_json::to_value(ControlTailscalePublicationDiscard { discarded })
                .context("serialize publication cleanup")
        }
        RuntimeRequest::InspectEditorTailscalePendingCount => {
            let count = EditorControl::new(&plane)
                .inspect_editor_tailscale_pending_count()
                .await
                .map_err(|_| anyhow!("Editor identity staging inspection failed"))?;
            serde_json::to_value(ControlTailscalePendingCount { count })
                .context("serialize pending identity count")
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
        RuntimeRequest::WaitRefresh { after, timeout_ms } => {
            wait_refresh(&plane, after, Duration::from_millis(timeout_ms)).await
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
            serde_json::to_value(ControlProfilePrefetch { prefetched })
                .context("serialize include prefetch")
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
            Ok(delay_ms) => {
                serde_json::to_value(ControlDnsDelay { delay_ms }).context("serialize DNS delay")
            }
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
        RuntimeRequest::SetFeature { name, enabled } => {
            let enabled = plane.set_feature_enabled(&name, enabled).await?;
            serde_json::to_value(ControlFeatureUpdate {
                ok: true,
                name,
                enabled,
            })
            .context("serialize feature update")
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
                .read_cached_profile_rule_resource(&profile_path, &expected_binding, &declaration)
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
        return serde_json::to_value(current).context("serialize refresh announcement");
    }
    match tokio::time::timeout(timeout.min(MAX_REFRESH_WAIT), changes.changed()).await {
        Ok(Ok(())) => serde_json::to_value(*changes.borrow_and_update())
            .context("serialize refresh announcement"),
        Ok(Err(_)) => Err(anyhow!("refresh announcements closed")),
        Err(_) => Ok(Value::Null),
    }
}
