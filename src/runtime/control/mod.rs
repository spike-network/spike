//! Runtime coordination and control API (reload, select, rule match).

mod api;
pub(crate) mod client;
pub(crate) mod compat;
mod context;
mod dashboard;
pub(crate) mod doctor;
#[cfg(feature = "scripting")]
pub(crate) mod editor;
mod editor_test;
pub(crate) mod effective;
pub use editor_test::EditorTestInputs;
pub use editor_test::{
    EditorDraftConfiguration, EditorDraftDependencies, EditorDraftTestRequest,
    EditorDraftTestSession, EditorDraftTestSource, EditorDraftTestTask, EditorDraftTestTaskStatus,
    EditorHttpProbeResult, EditorProtocolProbeResult, EditorUdpProbeResult,
};
pub use editor_test::{
    EditorPreparedTailscalePublication, EditorStagedTailscaleIdentity,
    EditorTailscaleAuthorizationProgress, EditorTailscaleAuthorizationRequest,
    EditorTailscaleAuthorizationSession, EditorTailscaleAuthorizationStage,
    EditorTailscaleAuthorizationTask, EditorTailscaleAuthorizationTaskStatus,
    EditorTailscaleAuthorizationTaskView, EditorTailscaleCandidateFile,
    EditorTailscaleCopyCreationCheckpoint, EditorTailscaleCopyCreationReceipt,
    EditorTailscaleCopyFileReceipt, EditorTailscaleCopySavePreview, EditorTailscaleFileReceipt,
    EditorTailscaleJournalInspection, EditorTailscaleJournalState, EditorTailscaleRestoreReceipt,
    EditorTailscaleSavePreview, EditorTailscaleSaveRejection,
};
mod encryption_benchmark;
pub(crate) mod events;
mod external_resources;
mod module_source;
mod module_tasks;
mod performance;
mod platform;
mod profile_section_view;
pub(crate) use profile_section_view::{
    loaded_section_view, named_section_inventory, source_document_view,
};
pub(crate) mod readiness;
mod reload;
mod scheduler;
mod security_ban;
pub(crate) mod socket;
pub(crate) mod tls;

use reload::{invalid_reload_preview, reload_changes};
#[cfg(test)]
use scheduler::{GROUP_RUNTIME_PERSIST_INTERVAL, group_runtime_persist_due};

pub use api::serve_control_api;
#[cfg(unix)]
pub use api::serve_control_api_unix;
use api::{
    DEFAULT_CONTROL_EVENT_LIMIT, MAX_CONTROL_BODY_BYTES, MAX_CONTROL_EVENT_LIMIT,
    control_error_value, http_api_param, normalize_surge_http_api_route, parse_http_api_query,
    parse_spike_outbound_mode, reload_activation_failure, spike_outbound_mode, split_http_api_path,
    surge_unsupported_value,
};
pub use dashboard::DashboardAssets;
pub(crate) use scheduler::{
    run_group_runtime_scheduler, run_managed_profile_scheduler, run_provider_refresh_scheduler,
};

use crate::profile::ParseOptions;
use crate::runtime::capture::gateway::GatewayRuntimeConfig;
use crate::runtime::capture::linux_tproxy::LinuxTproxyManager;
use crate::runtime::capture::route_manager::TunRouteManager;
use crate::runtime::control::events::RuntimeEventLog;
use crate::runtime::control::readiness::{ComponentCounts, RuntimePhase, RuntimeReadiness};
use crate::runtime::group_test_tasks::GroupTestTaskManager;
use crate::runtime::listen::{ListenPlan, ListenerOverrides, ListenerSecurityConfig};
use crate::runtime::policy::PolicyTable;
use crate::runtime::provider::refresh::{
    ExternalProvider, ProviderRefreshPlan, ProviderRefreshState, find_external_provider,
    list_external_providers,
};
use crate::runtime::snapshot::{
    RuntimeSnapshot, RuntimeStores, SnapshotLoadOptions, apply_group_selections,
    load_snapshot_at_revision, log_selection_warning_entries,
};
use crate::runtime::stats::ConnectionLog;
use crate::runtime::throughput_tasks::ThroughputTaskManager;
use anyhow::{Context, Result, anyhow, bail, ensure};
use arc_swap::{ArcSwap, ArcSwapOption};
use axum::body::{Body, Bytes};
use axum::extract::{Path as AxumPath, RawQuery, Request, State};
use axum::http::Method;
use axum::http::header::{AUTHORIZATION, CONNECTION, CONTENT_TYPE, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router as AxumRouter};
use futures_util::stream::{self, StreamExt};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;
use tower::ServiceExt;
use tower_http::cors::{Any, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::RequestBodyTimeoutLayer;
use tracing::{info, warn};

const POLICY_STATUS_TIMEOUT: Duration = Duration::from_secs(2);
const POLICY_STATUS_CONCURRENCY: usize = 4;
const PROVIDER_REFRESH_CONCURRENCY: usize = 10;
const MAX_PROVIDER_REFRESH_TASKS: usize = 32;

fn unix_time_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub(crate) struct TransparentControl {
    routes: Option<Arc<StdMutex<TunRouteManager>>>,
    tproxy: Option<Arc<StdMutex<LinuxTproxyManager>>>,
    gateway_config: ArcSwapOption<GatewayRuntimeConfig>,
    gateway_error: StdMutex<Option<String>>,
    reload_config: ReloadRuntimeConfig,
}

async fn run_blocking_manager<T, F>(
    manager: Arc<StdMutex<T>>,
    manager_name: &'static str,
    operation: F,
) -> Result<()>
where
    T: Send + 'static,
    F: FnOnce(&mut T) -> Result<()> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let mut manager = manager
            .lock()
            .map_err(|_| anyhow::anyhow!("{manager_name} lock is poisoned"))?;
        operation(&mut manager)
    })
    .await
    .with_context(|| format!("{manager_name} blocking task failed"))?
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StartupSettings {
    data_listeners: Vec<String>,
    mtproto_listener: Option<String>,
    port_forwarding: Vec<crate::profile::PortForwardingConfig>,
    control_tcp: Option<String>,
    control_auth: Option<blake3::Hash>,
    control_tls: Option<blake3::Hash>,
    control_dashboard: bool,
    wifi_http_auth: Option<blake3::Hash>,
    http_listener_auth: Vec<(std::net::SocketAddr, blake3::Hash)>,
}

impl StartupSettings {
    fn from_profile(
        plan: &ListenPlan,
        profile: &crate::profile::Profile,
        mtproto_port: Option<u16>,
    ) -> Result<Self> {
        let mut data_listeners: Vec<_> = plan
            .data_addrs()
            .into_iter()
            .map(|(address, kind)| format!("{kind}://{address}"))
            .collect();
        data_listeners.sort();
        let mut http_listener_auth: Vec<_> = plan
            .http_credentials()
            .into_iter()
            .map(|(address, credential)| (address, blake3::hash(credential.as_bytes())))
            .collect();
        http_listener_auth.sort_by_key(|(address, _)| *address);
        let control_tcp = if plan.api_port.is_some() {
            Some(
                plan.api_addr()
                    .context("candidate control API listen address is invalid")?
                    .to_string(),
            )
        } else {
            None
        };
        let mtproto_listener =
            match crate::runtime::inbound::mtproto::MtprotoConfig::from_profile_with_port(
                profile,
                mtproto_port,
            )? {
                Some(config) => Some(config.listen_addr()?.to_string()),
                None => None,
            };
        let port_forwarding = crate::profile::parse_port_forwarding(profile)?;
        let control_tls = plan
            .api_addr()
            .filter(|_| plan.api_tls)
            .map(|address| crate::runtime::control::tls::control_tls_fingerprint(profile, address))
            .transpose()?;
        Ok(Self {
            data_listeners,
            http_listener_auth,
            mtproto_listener,
            port_forwarding,
            control_tcp,
            control_auth: plan
                .api_password
                .as_deref()
                .map(|password| blake3::hash(password.as_bytes())),
            control_tls,
            control_dashboard: plan.api_web_dashboard,
            wifi_http_auth: plan.wifi_http_auth.as_ref().map(|(username, password)| {
                let mut hasher = blake3::Hasher::new();
                hasher.update(username.as_bytes());
                hasher.update(&[0]);
                hasher.update(password.as_bytes());
                hasher.finalize()
            }),
        })
    }
}

pub(crate) struct ReloadRuntimeConfig {
    effective: crate::runtime::EffectiveConfigOptions,
    disable_skip_proxy: bool,
    transparent_hijack_port: Option<u16>,
    startup: StdMutex<StartupSettings>,
    candidate_listener_security: ListenerSecurityConfig,
    active_listener_security: ListenerSecurityConfig,
}

impl ReloadRuntimeConfig {
    pub(crate) fn new(
        plan: &ListenPlan,
        profile: &crate::profile::Profile,
        effective: crate::runtime::EffectiveConfigOptions,
        disable_skip_proxy: bool,
        transparent_hijack_port: Option<u16>,
    ) -> Result<Self> {
        let candidate_listener_security = ListenerSecurityConfig::new(
            ListenerOverrides {
                host: effective.listen.clone(),
                mixed_port: effective.mixed_port,
                disable_default_mixed_listener: effective.disable_default_mixed_listener,
                http_port: effective.http_port,
                socks_port: effective.socks_port,
                api_port: effective.api_port,
                api_host: effective.api_listen.clone(),
                api_token: effective.api_token.clone(),
                disable_control_listener: effective.disable_control_listener,
                disable_control_web_dashboard: effective.disable_control_web_dashboard,
                disable_control_tls: effective.disable_control_tls,
                wifi_access: effective.wifi_access,
                wifi_http_port: effective.wifi_http_port,
                wifi_socks_port: effective.wifi_socks_port,
            },
            effective.proxy_auth.is_some(),
        );
        let active_listener_security =
            ListenerSecurityConfig::for_active_plan(plan.clone(), effective.proxy_auth.is_some());
        Ok(Self {
            startup: StdMutex::new(StartupSettings::from_profile(
                plan,
                profile,
                effective.mtproto_port,
            )?),
            effective,
            disable_skip_proxy,
            transparent_hijack_port,
            candidate_listener_security,
            active_listener_security,
        })
    }

    fn candidate_startup(&self, profile: &crate::profile::Profile) -> Result<StartupSettings> {
        StartupSettings::from_profile(
            &self.candidate_listener_security.plan(profile),
            profile,
            self.effective.mtproto_port,
        )
    }

    fn apply_hot_listeners(&self, next: &StartupSettings) {
        let mut startup = self
            .startup
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        startup.data_listeners = next.data_listeners.clone();
        startup.mtproto_listener = next.mtproto_listener.clone();
        startup.port_forwarding = next.port_forwarding.clone();
    }
}

impl TransparentControl {
    pub(crate) fn new(
        routes: Option<Arc<StdMutex<TunRouteManager>>>,
        tproxy: Option<Arc<StdMutex<LinuxTproxyManager>>>,
        gateway_config: Option<GatewayRuntimeConfig>,
        reload_config: ReloadRuntimeConfig,
    ) -> Self {
        Self {
            routes,
            tproxy,
            gateway_config: ArcSwapOption::from(gateway_config.map(Arc::new)),
            gateway_error: StdMutex::new(None),
            reload_config,
        }
    }

    fn gateway_config(&self) -> Option<Arc<GatewayRuntimeConfig>> {
        self.gateway_config.load_full()
    }
}

/// Handle shared by accept loops and control API.
pub struct ControlPlane {
    pub(crate) state: Arc<ArcSwap<RuntimeSnapshot>>,
    pub(crate) conn_log: Arc<ConnectionLog>,
    pub(crate) profile_path: PathBuf,
    active_profile: StdMutex<PathBuf>,
    directories: crate::runtime::RuntimeDirectories,
    bundled_geodata: crate::runtime::BundledGeodata,
    stores: ArcSwap<RuntimeStores>,
    events: Arc<RuntimeEventLog>,
    group_tests: Arc<GroupTestTaskManager>,
    editor_tests: editor_test::tasks::EditorDraftTestTasks,
    editor_authorizations: editor_test::authorization_tasks::EditorTailscaleAuthorizationTasks,
    throughput_tests: Arc<ThroughputTaskManager>,
    started_at: Instant,
    started_at_unix: u64,
    provider_refresh_state: ProviderRefreshState,
    provider_items: crate::runtime::provider::refresh::ProviderItemStates,
    provider_refresh_notify: tokio::sync::Notify,
    resource_resume_notify: tokio::sync::Notify,
    provider_refresh_lock: tokio::sync::Mutex<()>,
    provider_refresh_tasks: StdMutex<BTreeMap<u64, crate::runtime::ControlProviderRefreshTask>>,
    provider_refresh_task_ids: AtomicU64,
    module_updates: module_tasks::ModuleUpdates,
    security_bans: StdMutex<security_ban::SecurityBanTracker>,
    reload_lock: tokio::sync::Mutex<()>,
    outbound_lock: tokio::sync::Mutex<()>,
    selection_lock: tokio::sync::Mutex<()>,
    device_lock: tokio::sync::Mutex<()>,
    transparent: TransparentControl,
    readiness: Arc<RuntimeReadiness>,
    pub(crate) listeners: tokio::sync::Mutex<crate::runtime::live_listeners::LiveListenerSet>,
    log_filter: tracing_subscriber::reload::Handle<
        tracing_subscriber::EnvFilter,
        tracing_subscriber::Registry,
    >,
    profile_log_reload: bool,
    network_change_events: AtomicU64,
    host_network_provided: AtomicBool,
    editor_network: crate::runtime::editor_network::EditorNetworkTracker,
    last_network_change: StdMutex<Option<(u64, String)>>,
    script_control_plane: StdMutex<Option<Weak<ControlPlane>>>,
    script_event_sender: tokio::sync::mpsc::Sender<crate::runtime::script::ScriptEvent>,
    script_event_receiver:
        StdMutex<Option<tokio::sync::mpsc::Receiver<crate::runtime::script::ScriptEvent>>>,
    managed_notify: tokio::sync::Notify,
    stop_requested: AtomicBool,
    stop_token: tokio_util::sync::CancellationToken,
    embedded_host: bool,
    host_features: StdMutex<Option<HostFeatureStates>>,
    host_feature_requests:
        StdMutex<BTreeMap<u64, tokio::sync::oneshot::Sender<Result<bool, String>>>>,
    host_feature_request_ids: AtomicU64,
    metered: Arc<crate::runtime::metered::MeteredMode>,
}

#[derive(Clone, Copy)]
struct HostFeatureStates {
    system_proxy: bool,
    enhanced_mode: bool,
    helper_ready: bool,
}

struct PendingHostFeatureRequest<'a> {
    id: u64,
    requests: &'a StdMutex<BTreeMap<u64, tokio::sync::oneshot::Sender<Result<bool, String>>>>,
}

impl Drop for PendingHostFeatureRequest<'_> {
    fn drop(&mut self) {
        self.requests
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(&self.id);
    }
}

pub(super) enum TemporaryRuleChange {
    Add(String),
    Replace(u64, String),
    Remove(u64),
    Clear,
}

fn control_wireguard_status(
    status: crate::runtime::outbound::wireguard::WireGuardRuntimeStatus,
) -> crate::runtime::ControlWireGuardStatus {
    crate::runtime::ControlWireGuardStatus {
        state: status.state,
        transport: status.transport,
        local_addresses: status.local_addresses,
        dns_servers: status.dns_servers,
        active_tcp: status.active_tcp,
        active_udp: status.active_udp,
        peers: status
            .peers
            .into_iter()
            .map(|peer| crate::runtime::ControlWireGuardPeerStatus {
                endpoint: peer.endpoint,
                transport: peer.transport,
                transport_endpoint: peer.transport_endpoint,
                allowed_ip_routes: peer.allowed_ip_routes,
                handshake_state: peer.handshake_state,
                last_handshake_age_ms: peer.last_handshake_age_ms,
                error: peer.error,
            })
            .collect(),
        error: status.error,
    }
}

fn control_tailscale_status(
    status: crate::runtime::outbound::tailscale::TailscaleRuntimeStatus,
) -> crate::runtime::ControlTailscaleStatus {
    crate::runtime::ControlTailscaleStatus {
        state: status.state,
        backend_state: status.backend_state,
        control_host: status.control_host,
        configured_hostname: status.configured_hostname,
        hostname: status.hostname,
        dns_name: status.dns_name,
        addresses: status.addresses,
        active_connections: status.active_connections,
        transport: status.transport,
        exit_node_selector: status.exit_node_selector,
        selected_exit_node: status.selected_exit_node,
        home_derp: status.home_derp,
        magic_dns_suffix: status.magic_dns_suffix,
        dns_servers: status.dns_servers,
        health_issues: status.health_issues,
        peers: status
            .peers
            .into_iter()
            .map(|peer| crate::runtime::ControlTailscalePeerStatus {
                name: peer.name,
                addresses: peer.addresses,
                online: peer.online,
                active: peer.active,
                path: peer.path,
                endpoint: peer.endpoint,
                relay: peer.relay,
                last_handshake: peer.last_handshake,
                exit_node_candidate: peer.exit_node_candidate,
            })
            .collect(),
        error: status.error,
    }
}

/// Resolve a group member name to protocol metadata for UI labels.
fn control_group_member_info(
    table: &PolicyTable,
    member: &str,
    last_test: Option<&crate::runtime::group::GroupProbeSnapshot>,
    last_udp_test: Option<&crate::runtime::group::GroupUdpProbeSnapshot>,
) -> crate::runtime::ControlGroupMemberInfo {
    let (member_type, udp) = if member.eq_ignore_ascii_case("DIRECT") {
        ("direct", true)
    } else if crate::runtime::reject::RejectPolicy::from_name(member).is_some() {
        ("reject", false)
    } else if let Some(leaf) = table.find_leaf(member) {
        (leaf.outbound.kind(), leaf.outbound.udp_capable())
    } else if let Some(group) = table.find_group(member) {
        (
            group.kind.as_str(),
            // Nested groups may resolve to UDP-capable leaves; keep the label
            // conservative and omit UDP unless every expanded leaf is known.
            false,
        )
    } else {
        ("unknown", false)
    };
    crate::runtime::ControlGroupMemberInfo {
        name: member.to_string(),
        r#type: member_type.into(),
        udp,
        last_test_ok: last_test.map(|snapshot| snapshot.ok),
        last_test_ms: last_test.and_then(|snapshot| snapshot.latency_ms),
        last_test_at_unix_ms: last_test.map(|snapshot| snapshot.checked_at_unix_ms),
        last_udp_test_ok: last_udp_test.map(|snapshot| snapshot.ok),
        last_udp_test_ms: last_udp_test.and_then(|snapshot| snapshot.latency_ms),
        last_udp_test_at_unix_ms: last_udp_test.map(|snapshot| snapshot.checked_at_unix_ms),
    }
}

fn control_latency_histogram(
    snapshot: crate::runtime::stats::LatencyHistogramSnapshot,
) -> crate::runtime::ControlLatencyHistogram {
    crate::runtime::ControlLatencyHistogram {
        buckets: crate::runtime::stats::LATENCY_BUCKETS_MS
            .into_iter()
            .zip(snapshot.buckets)
            .map(
                |(upper_bound_ms, count)| crate::runtime::ControlLatencyBucket {
                    upper_bound_ms,
                    count,
                },
            )
            .collect(),
        count: snapshot.count,
        sum_microseconds: snapshot.sum_microseconds,
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ProviderRefreshRequestError {
    #[error("no remote policy or ruleset providers are configured")]
    Disabled,
    #[error("a provider refresh is already in progress")]
    Busy,
    #[error("provider not found")]
    NotFound,
    #[error(transparent)]
    Failed(anyhow::Error),
}

impl ProviderRefreshRequestError {
    /// Stable control/embedded error codes; display text is for people only.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Busy => Some("provider_refresh_busy"),
            Self::Disabled => Some("provider_refresh_disabled"),
            Self::NotFound => Some("provider_refresh_not_found"),
            Self::Failed(_) => None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unknown external resource refresh task {id}")]
pub struct ProviderRefreshTaskNotFound {
    pub id: u64,
}

impl ProviderRefreshTaskNotFound {
    pub const CODE: &str = "provider_refresh_task_not_found";
}

fn bounded_provider_refresh_error(error: &ProviderRefreshRequestError) -> String {
    let detail = match error {
        ProviderRefreshRequestError::Failed(error) => format!("{error:#}"),
        other => other.to_string(),
    };
    detail.chars().take(512).collect()
}

fn provider_refresh_results(
    before: &[ExternalProvider],
    after: &[crate::runtime::ControlProvider],
    selected_id: Option<&str>,
    task_succeeded: bool,
    task_error: Option<&str>,
) -> Vec<crate::runtime::ControlProviderRefreshItem> {
    before
        .iter()
        .filter(|provider| selected_id.is_none_or(|id| provider.id == id))
        .map(|provider| {
            let refreshed = task_succeeded
                && selected_id.is_none_or(|selected| selected == provider.id)
                || !task_succeeded
                    && after
                        .iter()
                        .find(|candidate| candidate.id == provider.id)
                        .is_some_and(|candidate| {
                            candidate.last_updated_unix.is_some()
                                && candidate.last_updated_unix != provider.last_updated_unix
                        });
            let failed = !task_succeeded
                && task_error.is_some_and(|error| provider_error_mentions(provider, error));
            let status = if failed {
                crate::runtime::ControlProviderRefreshItemStatus::Failed
            } else if refreshed {
                crate::runtime::ControlProviderRefreshItemStatus::Succeeded
            } else {
                crate::runtime::ControlProviderRefreshItemStatus::Skipped
            };
            crate::runtime::ControlProviderRefreshItem {
                provider_id: provider.id.clone(),
                status,
                error: failed.then(|| task_error.unwrap_or_default().to_string()),
            }
        })
        .collect()
}

fn merge_provider_refresh_results(
    progress: &[crate::runtime::ControlProviderRefreshItem],
    inferred: Vec<crate::runtime::ControlProviderRefreshItem>,
) -> Vec<crate::runtime::ControlProviderRefreshItem> {
    use crate::runtime::ControlProviderRefreshItemStatus::{Failed, Pending, Skipped};

    inferred
        .into_iter()
        .map(|final_item| {
            let Some(progress_item) = progress
                .iter()
                .find(|item| item.provider_id == final_item.provider_id)
            else {
                return final_item;
            };
            match (progress_item.status, final_item.status) {
                (Failed, status)
                    if status != crate::runtime::ControlProviderRefreshItemStatus::Succeeded =>
                {
                    progress_item.clone()
                }
                (status, Skipped) if status != Pending => progress_item.clone(),
                _ => final_item,
            }
        })
        .collect()
}

fn provider_error_mentions(provider: &ExternalProvider, error: &str) -> bool {
    if error.contains(&format!("provider {}", provider.id)) {
        return true;
    }
    let source = provider.source.clone();
    match provider.group.as_deref() {
        Some(group) => error.contains(group) && error.contains(&source),
        None => error.to_ascii_lowercase().contains("ruleset") && error.contains(&source),
    }
}

fn control_provider_from_external(
    provider: ExternalProvider,
    state: crate::runtime::provider::refresh::ProviderItemState,
) -> crate::runtime::ControlProvider {
    let availability = provider.availability();
    let freshness = provider.freshness();
    let refreshing = state.refreshing;
    let status = if refreshing {
        "refreshing".into()
    } else {
        provider.status
    };
    crate::runtime::ControlProvider {
        id: provider.id,
        type_name: provider.type_name,
        source: control_provider_source(provider.source),
        source_kind: provider.source_kind,
        ruleset_types: provider.ruleset_types,
        references: provider.references,
        group: provider.group,
        status,
        availability: Some(availability),
        freshness: Some(freshness),
        refreshing,
        last_updated_unix: provider.last_updated_unix,
        update_interval_seconds: provider.update_interval_seconds,
        last_refresh_attempt_unix: state.last_attempt_unix,
        last_refresh_error: state.last_error,
    }
}

fn control_provider_source(source: String) -> String {
    source
}

fn readiness_report(
    revision: u64,
    runtime: crate::runtime::control::readiness::RuntimeReadinessSnapshot,
    provider: &crate::runtime::ControlProviderRefresh,
) -> crate::runtime::ControlReadiness {
    use crate::runtime::ControlReadinessStatus::{Degraded, NotReady, Ready};

    let mut checks = Vec::with_capacity(5);
    let snapshot_ready = revision > 0;
    checks.push(crate::runtime::ControlReadinessCheck {
        name: "snapshot".into(),
        status: if snapshot_ready { Ready } else { NotReady },
        reason: if snapshot_ready {
            "active_snapshot"
        } else {
            "snapshot_unavailable"
        }
        .into(),
        expected: Some(1),
        active: Some(usize::from(snapshot_ready)),
    });

    let (runtime_status, runtime_reason) = match runtime.phase {
        RuntimePhase::Starting => (NotReady, "runtime_starting"),
        RuntimePhase::Serving => (Ready, "runtime_serving"),
        RuntimePhase::ShuttingDown => (NotReady, "runtime_shutting_down"),
    };
    checks.push(crate::runtime::ControlReadinessCheck {
        name: "runtime".into(),
        status: runtime_status,
        reason: runtime_reason.into(),
        expected: None,
        active: None,
    });
    checks.push(component_readiness_check("listeners", runtime.listeners));
    checks.push(component_readiness_check("capture", runtime.capture));

    let (provider_status, provider_reason) = if !provider.enabled {
        (Ready, "provider_refresh_not_configured")
    } else if provider.consecutive_failures > 0 {
        // The active transaction snapshot remains usable after refresh failures.
        // Surface the operator signal without taking the data plane out of service.
        (Degraded, "provider_refresh_failed")
    } else if provider.refreshing {
        (Ready, "provider_refresh_in_progress")
    } else {
        (Ready, "provider_refresh_healthy")
    };
    checks.push(crate::runtime::ControlReadinessCheck {
        name: "providers".into(),
        status: provider_status,
        reason: provider_reason.into(),
        expected: None,
        active: None,
    });

    let ok = checks.iter().all(|check| check.status != NotReady);
    let status = if !ok {
        NotReady
    } else if checks.iter().any(|check| check.status == Degraded) {
        Degraded
    } else {
        Ready
    };
    crate::runtime::ControlReadiness {
        schema_version: crate::runtime::CONTROL_READINESS_SCHEMA_VERSION,
        ok,
        status,
        revision: snapshot_ready.then_some(revision),
        checks,
    }
}

fn component_readiness_check(
    name: &'static str,
    counts: ComponentCounts,
) -> crate::runtime::ControlReadinessCheck {
    use crate::runtime::ControlReadinessStatus::{NotReady, Ready};

    let (status, reason) = if counts.expected == 0 {
        (Ready, format!("{name}_not_configured"))
    } else if counts.active == counts.expected {
        (Ready, format!("all_expected_{name}_active"))
    } else {
        (NotReady, format!("expected_{name}_inactive"))
    };
    crate::runtime::ControlReadinessCheck {
        name: name.into(),
        status,
        reason,
        expected: Some(counts.expected),
        active: Some(counts.active),
    }
}

struct ManagedProfileCandidate {
    path: PathBuf,
}

impl ManagedProfileCandidate {
    fn new(base_dir: &Path) -> Self {
        Self {
            path: base_dir.join(format!(
                ".managed-profile-candidate-{}-{:016x}.conf",
                std::process::id(),
                rand::random::<u64>()
            )),
        }
    }
}

impl Drop for ManagedProfileCandidate {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

const MANAGED_CANDIDATE_PREFIX: &str = ".managed-profile-candidate-";

/// Candidates left by a process that died during validation.
fn remove_stale_managed_candidates(base_dir: &Path) {
    let _ = crate::atomic_file::cleanup_stale_temps(base_dir, MANAGED_CANDIDATE_PREFIX, ".conf");
}

/// Previous profile text kept while a downloaded managed profile is being
/// activated, so a crash between the root write and activation can be undone.
fn managed_rollback_path(dest: &Path) -> PathBuf {
    let name = dest
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("profile.conf");
    dest.with_file_name(format!(".{name}.managed-rollback"))
}

/// Finish a managed update interrupted by a crash. The update counts as
/// activated only when the published cache holds the same text as the root
/// file; otherwise the previous text is restored.
pub(crate) async fn recover_interrupted_managed_update(
    profile_path: &Path,
    cache_dir: &Path,
) -> Result<()> {
    if let Some(base_dir) = profile_path.parent() {
        remove_stale_managed_candidates(base_dir);
    }
    let journal = managed_rollback_path(profile_path);
    let previous = match std::fs::read_to_string(&journal) {
        Ok(previous) => previous,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("read {}", journal.display()));
        }
    };
    let current = std::fs::read(profile_path).ok();
    let activated = match (
        &current,
        crate::profile::ManagedConfig::from_profile_text(&previous),
    ) {
        (Some(current), Ok(managed)) => {
            let lease = crate::runtime::provider::cache_generation::CacheRead::open(cache_dir)
                .await
                .context("open published cache")?;
            let published = crate::runtime::provider::remote_cache::cache_file(
                &lease.root,
                "managed-profile",
                &managed.url,
            );
            std::fs::read(published).is_ok_and(|published| &published == current)
        }
        _ => false,
    };
    if activated {
        tracing::info!(path = %profile_path.display(), "managed profile update was activated before exit");
    } else {
        crate::profile::ManagedConfig::replace_profile_text(profile_path, &previous)
            .with_context(|| format!("restore {}", profile_path.display()))?;
        tracing::warn!(
            path = %profile_path.display(),
            "restored the previous managed profile after an interrupted update"
        );
    }
    std::fs::remove_file(&journal).with_context(|| format!("remove {}", journal.display()))
}

impl ControlPlane {
    /// Explicit update of the active managed profile; returns the new revision.
    pub async fn update_managed_profile_if_profile_matches(
        &self,
        expected: Option<&Path>,
    ) -> Result<u64> {
        ensure!(
            expected.is_none_or(|path| self.active_profile_path() == path),
            "Active configuration changed; retry the operation"
        );
        ensure!(
            self.refresh_managed_profile(true).await?,
            "active profile is not managed"
        );
        Ok(self.current().revision)
    }

    /// Downloads a profile through the active policy without caching it; the
    /// native client installs the returned plan without overwriting files.
    pub async fn plan_profile_url_install(
        &self,
        url: &str,
        directory: &Path,
    ) -> Result<crate::runtime::profile_import::ProfileImportPlan> {
        crate::profile::ManagedConfig::parse(url)
            .context("profile URL must use HTTPS or loopback HTTP")?;
        ensure!(directory.is_dir(), "profile folder is unavailable");
        let snap = self.state.load_full();
        let fetch_policy = crate::runtime::provider::remote_cache::RemoteFetchPolicy::active(
            Arc::clone(&snap.router),
            Arc::clone(&snap.engine),
            Arc::clone(&snap.geoip),
        );
        let (text, _) = crate::runtime::provider::remote_cache::load_text_with_policy(
            url,
            directory,
            "profile-install",
            "profile",
            Duration::ZERO,
            &crate::runtime::provider::remote_cache::RemoteCacheOptions {
                cache_dir: self.directories.cache_dir.clone(),
                cache_writes: false,
                force_refresh: true,
                redact_resource_urls: true,
                ..crate::runtime::provider::remote_cache::RemoteCacheOptions::default()
            },
            &fetch_policy,
        )
        .await?;
        crate::runtime::profile_import::plan_downloaded_profile(url, &text, directory)
    }

    pub(crate) async fn refresh_managed_profile(&self, force: bool) -> Result<bool> {
        let snap = self.state.load_full();
        let Some(managed) = crate::profile::ManagedConfig::from_profile(&snap.profile)? else {
            return Ok(false);
        };
        let source_revision = snap.revision;
        let dest = snap.profile_path.clone();
        let base_dir = dest
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let fetch_policy = crate::runtime::provider::remote_cache::RemoteFetchPolicy::active(
            Arc::clone(&snap.router),
            Arc::clone(&snap.engine),
            Arc::clone(&snap.geoip),
        );
        let (text, _) = crate::runtime::provider::remote_cache::load_text_with_policy(
            &managed.url,
            &base_dir,
            "managed-profile",
            "managed-profile",
            managed.interval,
            &crate::runtime::provider::remote_cache::RemoteCacheOptions {
                cache_dir: self.directories.cache_dir.clone(),
                cache_writes: false,
                force_refresh: force,
                allow_stale_on_error: !force && !managed.strict,
                ..crate::runtime::provider::remote_cache::RemoteCacheOptions::default()
            },
            &fetch_policy,
        )
        .await?;
        if !crate::profile::ManagedConfig::validate_downloaded_text(&text)? {
            ensure!(!force, "managed profile download lost #!MANAGED-CONFIG");
            tracing::warn!("managed profile download lost #!MANAGED-CONFIG; ignoring update");
            return Ok(false);
        }

        let _reload_guard = self.reload_lock.lock().await;
        let current = self.state.load_full();
        ensure!(
            current.revision == source_revision
                && current.profile_path == dest
                && self.active_profile_path() == dest,
            "active profile changed while managed refresh was in progress"
        );

        self.apply_managed_profile_download_locked(&dest, &managed.url, &text)
            .await
    }

    async fn apply_managed_profile_download_locked(
        &self,
        dest: &Path,
        url: &str,
        text: &str,
    ) -> Result<bool> {
        let base_dir = dest.parent().unwrap_or_else(|| Path::new("."));

        remove_stale_managed_candidates(base_dir);
        let staged = ManagedProfileCandidate::new(base_dir);
        let validation = async {
            ensure!(
                crate::profile::ManagedConfig::apply_downloaded_text(&staged.path, text)?,
                "managed profile candidate lost #!MANAGED-CONFIG"
            );
            self.validate_profile_candidate_locked(&staged.path, None)
                .await
        }
        .await;
        drop(staged);
        validation.context("validate managed profile candidate")?;

        let previous = std::fs::read_to_string(dest)
            .with_context(|| format!("read active managed profile {}", dest.display()))?;
        let journal = managed_rollback_path(dest);
        crate::profile::ManagedConfig::replace_profile_text(&journal, &previous)
            .with_context(|| format!("write {}", journal.display()))?;
        let written = crate::profile::ManagedConfig::apply_downloaded_text(dest, text);
        if !matches!(written, Ok(true)) {
            let _ = std::fs::remove_file(&journal);
        }
        ensure!(written?, "managed profile candidate lost #!MANAGED-CONFIG");
        let reload = match self.reload_managed_profile_locked(dest, url, text).await {
            Ok(reload) => {
                let _ = std::fs::remove_file(&journal);
                reload
            }
            Err(error) => {
                let message = format!("{error:#}");
                // A failed restore keeps the journal for startup recovery.
                if let Err(rollback) =
                    crate::profile::ManagedConfig::replace_profile_text(dest, &previous)
                {
                    self.events.publish(
                        "runtime.reload-failed",
                        serde_json::json!({ "error": message }),
                    );
                    bail!(
                        "activate managed profile failed: {message}; restoring {} failed: {rollback:#}",
                        dest.display()
                    );
                }
                let _ = std::fs::remove_file(&journal);
                self.events.publish(
                    "runtime.reload-failed",
                    serde_json::json!({ "error": message }),
                );
                return Err(error);
            }
        };
        self.provider_refresh_notify.notify_one();
        self.events.publish("runtime.reloaded", &reload);
        self.managed_notify.notify_one();
        Ok(true)
    }
}

fn bind_script_runtime(
    snap: &RuntimeSnapshot,
    events: &Arc<crate::runtime::control::events::RuntimeEventLog>,
    control_plane: Option<Weak<ControlPlane>>,
) {
    snap.router.attach_notification_plane(control_plane.clone());
    snap.scripts.attach(
        Arc::clone(&snap.router),
        Arc::clone(&snap.engine),
        Arc::clone(&snap.dns),
        Arc::clone(&snap.geoip),
        Arc::clone(events),
        control_plane,
    );
}

fn activate_mtproto_runtime(snap: &RuntimeSnapshot) {
    if let Some(mtproto) = &snap.mtproto {
        mtproto.activate_policy(
            Arc::clone(&snap.router),
            Arc::clone(&snap.engine),
            Arc::clone(&snap.geoip),
        );
    }
}

#[cfg(test)]
mod managed_profile_candidate_tests {
    use super::ManagedProfileCandidate;
    use crate::profile::ManagedConfig;

    const SOURCE: &str =
        "#!MANAGED-CONFIG https://profiles.example.test/managed\n[Rule]\nFINAL,DIRECT\n";

    #[test]
    fn completed_managed_candidate_is_removed_without_touching_neighbor_files() {
        let candidate = ManagedProfileCandidate::new(&std::env::temp_dir());
        let neighbor = ManagedProfileCandidate::new(&std::env::temp_dir());
        let path = candidate.path.clone();
        assert!(ManagedConfig::apply_downloaded_text(&candidate.path, SOURCE).unwrap());
        assert!(ManagedConfig::apply_downloaded_text(&neighbor.path, SOURCE).unwrap());
        drop(candidate);
        assert!(!path.exists());
        assert_eq!(std::fs::read_to_string(&neighbor.path).unwrap(), SOURCE);
    }

    #[test]
    fn rejected_managed_candidate_leaves_no_file() {
        let candidate = ManagedProfileCandidate::new(&std::env::temp_dir());
        let path = candidate.path.clone();
        assert!(
            ManagedConfig::apply_downloaded_text(&candidate.path, "#!MANAGED-CONFIG invalid\n")
                .is_err()
        );
        drop(candidate);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn cancelled_managed_candidate_validation_removes_staged_file() {
        let candidate = ManagedProfileCandidate::new(&std::env::temp_dir());
        let path = candidate.path.clone();
        let (ready, staged) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            assert!(ManagedConfig::apply_downloaded_text(&candidate.path, SOURCE).unwrap());
            ready.send(()).unwrap();
            std::future::pending::<()>().await;
            drop(candidate);
        });
        staged.await.unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), SOURCE);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(!path.exists());
    }

    fn recovery_fixture(
        name: &str,
    ) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "spike-managed-recovery-{name}-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let profiles = root.join("profiles");
        std::fs::create_dir_all(&profiles).unwrap();
        (
            root.clone(),
            profiles.join("managed.conf"),
            root.join("cache"),
        )
    }

    const UPDATED: &str =
        "#!MANAGED-CONFIG https://profiles.example.test/managed\n[Rule]\nFINAL,REJECT\n";

    #[tokio::test]
    async fn interrupted_update_without_published_cache_restores_previous_text() {
        let (root, profile, cache) = recovery_fixture("restore");
        std::fs::write(&profile, UPDATED).unwrap();
        let journal = super::managed_rollback_path(&profile);
        std::fs::write(&journal, SOURCE).unwrap();

        super::recover_interrupted_managed_update(&profile, &cache)
            .await
            .unwrap();

        assert_eq!(std::fs::read_to_string(&profile).unwrap(), SOURCE);
        assert!(!journal.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn interrupted_update_with_published_cache_keeps_new_text() {
        let (root, profile, cache) = recovery_fixture("keep");
        std::fs::write(&profile, UPDATED).unwrap();
        let journal = super::managed_rollback_path(&profile);
        std::fs::write(&journal, SOURCE).unwrap();
        let published = crate::runtime::provider::remote_cache::cache_file(
            &cache,
            "managed-profile",
            "https://profiles.example.test/managed",
        );
        std::fs::create_dir_all(published.parent().unwrap()).unwrap();
        std::fs::write(&published, UPDATED).unwrap();

        super::recover_interrupted_managed_update(&profile, &cache)
            .await
            .unwrap();

        assert_eq!(std::fs::read_to_string(&profile).unwrap(), UPDATED);
        assert!(!journal.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn recovery_removes_only_stale_candidates() {
        let (root, profile, cache) = recovery_fixture("candidates");
        std::fs::write(&profile, SOURCE).unwrap();
        let base = profile.parent().unwrap();
        let stale = base.join(".managed-profile-candidate-1-0000000000000001.conf");
        let fresh = base.join(".managed-profile-candidate-1-0000000000000002.conf");
        let unrelated = base.join("other.conf");
        for path in [&stale, &fresh, &unrelated] {
            std::fs::write(path, SOURCE).unwrap();
        }
        std::fs::File::options()
            .write(true)
            .open(&stale)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 86_400))
            .unwrap();

        super::recover_interrupted_managed_update(&profile, &cache)
            .await
            .unwrap();

        assert!(!stale.exists());
        assert!(fresh.exists());
        assert!(unrelated.exists());
        assert_eq!(std::fs::read_to_string(&profile).unwrap(), SOURCE);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_managed_candidate_validation_removes_written_file() {
        let candidate = ManagedProfileCandidate::new(&std::env::temp_dir());
        let path = candidate.path.clone();
        let malformed = "#!MANAGED-CONFIG https://profiles.example.test/managed\n[Rule\n";
        assert!(ManagedConfig::apply_downloaded_text(&candidate.path, malformed).unwrap());
        assert!(
            crate::profile::parse_str(
                &std::fs::read_to_string(&candidate.path).unwrap(),
                &crate::profile::ParseOptions::default(),
            )
            .is_err()
        );
        drop(candidate);
        assert!(!path.exists());
    }
}

#[cfg(test)]
mod control_provider_source_tests {
    use super::{control_provider_from_external, control_provider_source};
    use crate::runtime::provider::refresh::ExternalProvider;
    use crate::runtime::{ControlProviderAvailability, ControlProviderFreshness};

    #[test]
    fn module_entry_ownership_does_not_change_profile_json() {
        use crate::profile::{Entry, ParseOptions, parse_str};
        let mut profile = parse_str(
            "[General]\nloglevel=info\n[Script]\nExample=generic,script-path=https://scripts.example.test/example.js\n[Rule]\n#!include rules.list\nFINAL,DIRECT\n",
            &ParseOptions { expand_includes: false, ..Default::default() },
        ).unwrap();
        let before = serde_json::to_value(&profile).unwrap();
        for entry in profile
            .sections
            .iter_mut()
            .flat_map(|section| &mut section.entries)
        {
            match entry {
                Entry::KeyValue { module, .. }
                | Entry::Named { module, .. }
                | Entry::List { module, .. }
                | Entry::Include { module, .. } => {
                    *module = Some("ExampleModule".into());
                }
                Entry::Comment { .. } => {}
            }
        }
        assert_eq!(serde_json::to_value(&profile).unwrap(), before);
    }

    #[test]
    fn remote_source_preserves_the_complete_resource_identity() {
        let expected = "https://provider.example.test/private/list?token=resource-identity";
        assert_eq!(control_provider_source(expected.into()), expected);
    }

    #[test]
    fn local_source_remains_actionable() {
        let source = "rules/local.list";
        assert_eq!(control_provider_source(source.into()), source);
    }

    #[test]
    fn refreshing_provider_keeps_availability_and_freshness_dimensions() {
        let provider = control_provider_from_external(
            ExternalProvider {
                id: "ruleset-example".into(),
                type_name: "ruleset".into(),
                source: "https://rules.example.test/list".into(),
                source_kind: "remote".into(),
                ruleset_types: Vec::new(),
                references: Vec::new(),
                group: None,
                status: "ready".into(),
                last_updated_unix: Some(1),
                update_interval_seconds: 1,
            },
            crate::runtime::provider::refresh::ProviderItemState {
                refreshing: true,
                last_attempt_unix: Some(2),
                last_error: Some("HTTP 500".into()),
            },
        );

        assert_eq!(provider.status, "refreshing");
        assert_eq!(provider.last_refresh_attempt_unix, Some(2));
        assert_eq!(provider.last_refresh_error.as_deref(), Some("HTTP 500"));
        assert!(provider.refreshing);
        assert_eq!(
            provider.availability,
            Some(ControlProviderAvailability::Available)
        );
        assert_eq!(provider.freshness, Some(ControlProviderFreshness::Stale));
    }
}
#[cfg(test)]
mod listener_default_tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    #[test]
    fn startup_fingerprint_tracks_credentials_without_retaining_plaintext() {
        let settings = |credential| {
            let profile = parse_str(
                &format!("[General]\nhttp-listen={credential}@127.0.0.1:18080\n"),
                &ParseOptions::default(),
            )
            .unwrap();
            let plan =
                ListenPlan::from_profile_and_overrides(&profile, None, None, None, None, None);
            StartupSettings::from_profile(&plan, &profile, None).unwrap()
        };
        let first = settings("mock-first");
        let second = settings("mock-second");
        assert_eq!(first.data_listeners, second.data_listeners);
        assert_ne!(first.http_listener_auth, second.http_listener_auth);
        assert!(!format!("{first:?}").contains("mock-first"));
    }

    #[test]
    fn reload_keeps_default_mixed_suppression_after_last_listener_is_removed() {
        let initial = parse_str(
            "[General]\nhttp-listen=127.0.0.1:18080\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let empty = parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
        for disabled in [false, true] {
            let plan = ListenPlan::from_profile_and_startup(
                &initial,
                &ListenerOverrides {
                    disable_default_mixed_listener: disabled,
                    ..Default::default()
                },
            );
            let reload = ReloadRuntimeConfig::new(
                &plan,
                &initial,
                crate::runtime::EffectiveConfigOptions {
                    disable_default_mixed_listener: disabled,
                    ..Default::default()
                },
                false,
                None,
            )
            .unwrap();
            let candidate = reload.candidate_startup(&empty).unwrap();
            assert_eq!(candidate.data_listeners.is_empty(), disabled);
            if !disabled {
                assert_eq!(candidate.data_listeners, ["mixed://127.0.0.1:6152"]);
            }
        }
    }
}

mod plane;
