//! Reusable blocking client for Spike's control API.

use crate::runtime::capture::gateway::GatewayPlan;
use reqwest::blocking::{Client, RequestBuilder, Response};
use reqwest::header::HeaderValue;
use reqwest::{Method, StatusCode, Url};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const CONTROL_STATUS_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_READINESS_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_RELOAD_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_RELOAD_PREVIEW_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_GROUP_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_GROUP_TEST_TASK_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_THROUGHPUT_TEST_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_CONNECTION_SCHEMA_VERSION: u32 = 1;
/// Version of the native Control API HTTP contract.
pub const CONTROL_API_VERSION: u32 = 1;
/// Oldest native Control API version accepted by this runtime.
pub const CONTROL_API_MIN_VERSION: u32 = 1;
/// Schema version of `GET /spike/api`.
pub const CONTROL_API_INFO_SCHEMA_VERSION: u32 = 1;
/// Optional request and response header used for native API negotiation.
pub const CONTROL_API_VERSION_HEADER: &str = "spike-control-api-version";
pub const CONTROL_DNS_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_EVENT_SCHEMA_VERSION: u32 = 2;
pub const CONTROL_LOG_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_METRICS_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_PROVIDER_REFRESH_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_PROVIDER_REFRESH_TASK_SCHEMA_VERSION: u32 = 2;
pub const CONTROL_PROVIDERS_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_ROUTE_EXPLAIN_SCHEMA_VERSION: u32 = 2;
pub const CONTROL_OUTBOUND_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_POLICIES_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_DEVICE_SCHEMA_VERSION: u32 = 1;
const MAX_CONTROL_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlApiInfo {
    pub schema_version: u32,
    pub ok: bool,
    pub api_version: u32,
    pub minimum_supported_api_version: u32,
    pub features: BTreeMap<String, u32>,
}

impl ControlApiInfo {
    pub fn current() -> Self {
        Self {
            schema_version: CONTROL_API_INFO_SCHEMA_VERSION,
            ok: true,
            api_version: CONTROL_API_VERSION,
            minimum_supported_api_version: CONTROL_API_MIN_VERSION,
            features: BTreeMap::from([
                ("connection_decision_trace".into(), 1),
                ("group_test_tasks".into(), 1),
                ("provider_refresh_tasks".into(), 2),
                ("reload_preview".into(), 1),
                ("operational_event_metadata".into(), 1),
                ("runtime_event_stream".into(), 1),
                ("runtime_log_stream".into(), 1),
                ("session_pool_metrics".into(), 1),
            ]),
        }
    }
}

/// Authentication attached to every control API request.
#[derive(Clone, PartialEq, Eq)]
pub enum ControlAuth {
    Bearer(String),
    Basic { username: String, password: String },
}

impl ControlAuth {
    pub fn bearer(token: impl Into<String>) -> Self {
        Self::Bearer(token.into())
    }

    pub fn basic(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self::Basic {
            username: username.into(),
            password: password.into(),
        }
    }

    fn validate(&self) -> Result<(), ControlClientError> {
        match self {
            Self::Bearer(token) => {
                if token.is_empty() || token.chars().any(char::is_whitespace) {
                    return Err(ControlClientError::Configuration(
                        "Bearer token must be non-empty and contain no whitespace".into(),
                    ));
                }
                if HeaderValue::from_str(token).is_err() {
                    return Err(ControlClientError::Configuration(
                        "Bearer token contains invalid HTTP header bytes".into(),
                    ));
                }
            }
            Self::Basic { username, password } => {
                if username.is_empty() {
                    return Err(ControlClientError::Configuration(
                        "Basic username must be non-empty".into(),
                    ));
                }
                if username.contains(':') {
                    return Err(ControlClientError::Configuration(
                        "Basic username must not contain `:`".into(),
                    ));
                }
                if password.is_empty() {
                    return Err(ControlClientError::Configuration(
                        "Basic password must be non-empty".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl fmt::Debug for ControlAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bearer(_) => formatter
                .debug_tuple("Bearer")
                .field(&"<redacted>")
                .finish(),
            Self::Basic { .. } => formatter
                .debug_struct("Basic")
                .field("username", &"<redacted>")
                .field("password", &"<redacted>")
                .finish(),
        }
    }
}

/// One active listener exposed by `/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlListener {
    /// Listener kind (`mixed`, `http`, `socks`, `wifi-http`, `wifi-socks`,
    /// `port-forward`).
    pub kind: String,
    /// Bind address (`127.0.0.1:6152`, `[::1]:6152`, `0.0.0.0:6152`, …).
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlNetworkChange {
    pub supported: bool,
    pub events_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_changed_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_source: Option<String>,
}

/// Process-wide rule evaluation mode exposed by `/outbound`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlOutbound {
    pub schema_version: u32,
    pub ok: bool,
    pub mode: crate::runtime::router::OutboundMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_policy: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlOutboundRequest {
    pub mode: crate::runtime::router::OutboundMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
}

/// Stable `/status` response consumed by `spike status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlStatus {
    pub schema_version: u32,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    pub profile: String,
    pub loaded_at_unix: u64,
    pub groups: usize,
    pub leaves: usize,
    pub rules: usize,
    pub geoip_loaded: bool,
    pub dns_servers: Vec<String>,
    /// Active explicit proxy and TCP forwarding listeners.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listeners: Vec<ControlListener>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<GatewayPlan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_refresh: Option<ControlProviderRefresh>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_change: Option<ControlNetworkChange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound: Option<ControlOutbound>,
}

/// Stable policy inventory and protocol-specific runtime diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlPolicies {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub policies: Vec<ControlPolicy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlPolicy {
    pub name: String,
    #[serde(rename = "type")]
    pub r#type: String,
    pub udp: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub underlying_proxy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailscale: Option<ControlTailscaleStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard: Option<ControlWireGuardStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlWireGuardStatus {
    /// `idle`, `starting`, `ready`, or `failed`.
    pub state: String,
    /// `direct` or `underlying_policy`.
    pub transport: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_servers: Vec<String>,
    pub active_tcp: usize,
    pub active_udp: usize,
    pub peers: Vec<ControlWireGuardPeerStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlWireGuardPeerStatus {
    pub endpoint: String,
    /// `direct` or `underlying_policy`.
    pub transport: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_endpoint: Option<String>,
    pub allowed_ip_routes: usize,
    /// `idle`, `waiting`, `initiating`, `ready`, or `failed`.
    pub handshake_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_handshake_age_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlTailscaleStatus {
    /// `idle`, `starting`, `ready`, or `failed`.
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_state: Option<String>,
    pub control_host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configured_hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    pub active_connections: usize,
    /// `direct_or_relay` or `derp_only`.
    pub transport: String,
    pub exit_node_selector: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_exit_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_derp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub magic_dns_suffix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_servers: Vec<String>,
    pub health_issues: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<ControlTailscalePeerStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlTailscalePeerStatus {
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    pub online: bool,
    pub active: bool,
    /// `direct`, `relay`, `unknown`, or `offline`.
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_handshake: Option<String>,
    pub exit_node_candidate: bool,
}

/// Overall and per-check state returned by `/ready`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlReadinessStatus {
    Ready,
    Degraded,
    NotReady,
}

/// One stable, low-cardinality runtime readiness check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlReadinessCheck {
    pub name: String,
    pub status: ControlReadinessStatus,
    /// Stable machine-readable reason code. It never contains paths or addresses.
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<usize>,
}

/// Stable `/ready` response for supervisors and orchestration probes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlReadiness {
    pub schema_version: u32,
    /// Whether the runtime may receive new traffic. Degraded runtimes remain ready.
    pub ok: bool,
    pub status: ControlReadinessStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    pub checks: Vec<ControlReadinessCheck>,
}

/// Scheduler state and cumulative provider refresh counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlProviderRefresh {
    pub enabled: bool,
    pub policy_providers: usize,
    pub ruleset_providers: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_attempt_unix: Option<u64>,
    pub refreshing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backoff_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_attempt_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_success_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_result: Option<String>,
    pub attempts_total: u64,
    pub successes_total: u64,
    pub failures_total: u64,
    pub consecutive_failures: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlProviderRefreshResult {
    pub schema_version: u32,
    pub ok: bool,
    pub reload: ControlReload,
    pub provider_refresh: ControlProviderRefresh,
    /// Present when a single provider was requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refreshed_id: Option<String>,
    /// Fresh inventory after a successful refresh (mtime/status).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<ControlProvider>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlProviderRefreshTaskStatus {
    Running,
    Succeeded,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlProviderRefreshItemStatus {
    Pending,
    Succeeded,
    Failed,
    Skipped,
}

/// Outcome for one source participating in an operator refresh task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlProviderRefreshItem {
    pub provider_id: String,
    pub status: ControlProviderRefreshItemStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One asynchronous operator-requested provider refresh.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlProviderRefreshTask {
    pub schema_version: u32,
    pub id: u64,
    pub status: ControlProviderRefreshTaskStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    pub started_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Per-source outcome. A failed aggregate task can still contain sources
    /// that refreshed successfully before another source stopped activation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provider_results: Vec<ControlProviderRefreshItem>,
}

/// One external policy-path or remote ruleset source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlProviderAvailability {
    Available,
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlProviderFreshness {
    Fresh,
    Stale,
    Unmanaged,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlProvider {
    pub id: String,
    #[serde(rename = "type")]
    pub type_name: String,
    pub source: String,
    pub source_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// `ready` | `missing` | `refreshing`
    pub status: String,
    /// Whether a usable local file or cached remote source exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability: Option<ControlProviderAvailability>,
    /// Whether an available source is inside its configured refresh interval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freshness: Option<ControlProviderFreshness>,
    /// Whether this source is currently part of a refresh operation.
    #[serde(default)]
    pub refreshing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_updated_unix: Option<u64>,
    pub update_interval_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlProviders {
    pub schema_version: u32,
    pub ok: bool,
    pub refreshing: bool,
    pub providers: Vec<ControlProvider>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ControlProviderRefreshRequest {
    /// When set, only this provider is force-fetched before reload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlConnectionMetrics {
    pub live: usize,
    pub started_total: u64,
    pub finished_total: u64,
    pub succeeded_total: u64,
    pub failed_total: u64,
    #[serde(default)]
    pub idle_timeouts_total: u64,
    pub kill_requests_total: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlTrafficMetrics {
    pub upload_bytes_total: u64,
    pub download_bytes_total: u64,
    pub active_upload_bytes: u64,
    pub active_download_bytes: u64,
    #[serde(default)]
    pub upload_bytes_per_second: u64,
    #[serde(default)]
    pub download_bytes_per_second: u64,
    #[serde(default)]
    pub sampled_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlLatencyBucket {
    pub upper_bound_ms: u64,
    pub count: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlLatencyHistogram {
    pub buckets: Vec<ControlLatencyBucket>,
    pub count: u64,
    pub sum_microseconds: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlLatencyMetrics {
    pub outbound_connect: ControlLatencyHistogram,
    pub first_remote_byte: ControlLatencyHistogram,
    pub group_probe: ControlLatencyHistogram,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlSmartTcpRetransmissionMetrics {
    pub samples_total: u64,
    pub retransmitted_segments_total: u64,
    pub segments_out_total: u64,
    pub unsupported_platform_total: u64,
    pub unsupported_transport_total: u64,
    pub sampling_errors_total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlDnsMetrics {
    pub cache_entries: usize,
    #[serde(default)]
    pub stale_cache_entries: usize,
    #[serde(default)]
    pub refreshing_entries: usize,
    #[serde(default)]
    pub refresh_successes_total: u64,
    #[serde(default)]
    pub refresh_failures_total: u64,
    pub fake_ip_entries: usize,
    #[serde(default)]
    pub real_ip_mappings: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlEventMetrics {
    pub sequence: u64,
    pub retained: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlGroupTestTaskMetrics {
    pub queued: usize,
    pub running: usize,
    pub completed: usize,
    pub cancelled: usize,
    pub failed: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlSessionPoolMetrics {
    pub name: String,
    pub max_keys: usize,
    pub max_sessions_per_key: usize,
    pub keys: usize,
    pub sessions: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<usize>,
    pub reuses_total: u64,
    pub misses_total: u64,
    pub created_total: u64,
    pub rebuilds_total: u64,
    pub evictions_total: u64,
    pub failures_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlMetrics {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub started_at_unix: u64,
    pub uptime_seconds: u64,
    pub connections: ControlConnectionMetrics,
    #[serde(default)]
    pub traffic: ControlTrafficMetrics,
    #[serde(default)]
    pub latency: ControlLatencyMetrics,
    #[serde(default)]
    pub smart_tcp_retransmissions: ControlSmartTcpRetransmissionMetrics,
    pub dns: ControlDnsMetrics,
    pub events: ControlEventMetrics,
    pub group_tests: ControlGroupTestTaskMetrics,
    pub provider_refresh: ControlProviderRefresh,
    #[serde(default)]
    pub session_pools: Vec<ControlSessionPoolMetrics>,
}

/// Stable successful `/reload` response consumed by `spike reload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlReload {
    pub schema_version: u32,
    pub ok: bool,
    pub message: String,
    pub revision: u64,
    pub profile: String,
    pub loaded_at_unix: u64,
    pub groups: usize,
    pub leaves: usize,
    pub rules: usize,
    pub classification: ControlReloadClassification,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hot_applied: Vec<ControlReloadChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restart_required: Vec<ControlReloadChange>,
}

/// Stable, secret-free reload result classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlReloadClassification {
    NoChange,
    HotApply,
    RestartRequired,
    Mixed,
    Invalid,
}

/// One bounded reload difference. Values are summaries, never raw configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlReloadChange {
    pub field: String,
    pub before: String,
    pub after: String,
}

/// Stable result returned by `POST /reload/preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlReloadPreview {
    pub schema_version: u32,
    pub ok: bool,
    pub classification: ControlReloadClassification,
    pub current_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hot_applied: Vec<ControlReloadChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restart_required: Vec<ControlReloadChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<ControlReloadIssue>,
}

/// Stable invalid-candidate issue without parser lines or secret-bearing values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlReloadIssue {
    pub code: String,
    pub message: String,
}

/// Per-member protocol metadata for group cards (UI labels like `Trojan / UDP`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlGroupMemberInfo {
    pub name: String,
    /// Stable protocol / nested-group kind (`trojan`, `shadowsocks`, `select`, …).
    #[serde(rename = "type")]
    pub r#type: String,
    /// Whether this member can carry UDP when used as a leaf (or nested group).
    #[serde(default)]
    pub udp: bool,
    /// Outcome of the most recent explicit latency probe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_test_ok: Option<bool>,
    /// Reported probe latency, or elapsed time before the last failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_test_ms: Option<u64>,
    /// Wall-clock time of the most recent explicit probe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_test_at_unix_ms: Option<u64>,
    /// Outcome of the most recent UDP DNS round-trip, when configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_udp_test_ok: Option<bool>,
    /// UDP DNS round-trip latency, or elapsed time before the last failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_udp_test_ms: Option<u64>,
    /// Wall-clock time of the most recent UDP relay probe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_udp_test_at_unix_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlGroup {
    pub name: String,
    pub kind: String,
    pub members: Vec<String>,
    /// Parallel metadata for [`members`], same order. Additive; older clients ignore it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_info: Vec<ControlGroupMemberInfo>,
    #[serde(default)]
    pub hidden: bool,
    pub selected: Option<String>,
    /// Stable reason code describing how `selected` was obtained.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection_basis: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub override_member: Option<String>,
    /// Underlying policy applied when this group selects a concrete proxy member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub underlying_proxy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smart: Option<ControlSmartGroup>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlGroups {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub groups: Vec<ControlGroup>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlSmartGroup {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub most_used: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_selected: Option<String>,
    pub site_records: usize,
    pub members: Vec<ControlSmartMember>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlSmartMember {
    pub member: String,
    pub priority_adjustment: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_data_delay_ms: Option<f64>,
    /// Combined score loss: application failures plus measured TCP
    /// retransmissions, capped at 100%.
    pub packet_loss_percent: f64,
    #[serde(default)]
    pub application_failure_percent: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_retransmission_percent: Option<f64>,
    /// `linux-tcp-info`, an explicit unsupported state, or `not-observed`.
    #[serde(default)]
    pub tcp_retransmission_source: String,
    #[serde(default)]
    pub tcp_retransmission_samples: u64,
    #[serde(default)]
    pub tcp_retransmitted_segments: u64,
    #[serde(default)]
    pub tcp_segments_out: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handshake_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_test_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_site_delay_ms: Option<u64>,
    pub use_score: f64,
    pub alive: bool,
    pub fail_streak: u32,
    pub usage: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlActiveRetest {
    pub examined: usize,
    pub pending: usize,
    pub unaffected: usize,
    pub unchanged: usize,
    pub kill_requested: usize,
    pub indeterminate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlGroupSelection {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub group: String,
    pub member: String,
    #[serde(default)]
    pub override_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_retest: Option<ControlActiveRetest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlGroupTestResult {
    pub member: String,
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tested_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_latency_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlGroupTest {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub group: String,
    pub results: Vec<ControlGroupTestResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ControlGroupTestTaskStatus {
    Queued,
    Running,
    Completed,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlGroupTestTask {
    pub schema_version: u32,
    pub id: u64,
    pub revision: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub task_namespace: String,
    #[serde(default)]
    pub update_sequence: u64,
    pub group: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_member: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    pub status: ControlGroupTestTaskStatus,
    pub cancel_requested: bool,
    pub created_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at_unix_ms: Option<u64>,
    pub total: usize,
    pub completed: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_ok: Option<bool>,
    pub results: Vec<ControlGroupTestResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlGroupTestTasks {
    pub schema_version: u32,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub task_namespace: String,
    #[serde(default)]
    pub active_tasks: Vec<ControlGroupTestTask>,
    pub tasks: Vec<ControlGroupTestTask>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ControlThroughputDirection {
    Download,
    Upload,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlThroughputTestRequest {
    pub direction: ControlThroughputDirection,
    pub policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concurrency: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_limit: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ControlThroughputTestStatus {
    Queued,
    Running,
    Completed,
    Cancelled,
    Failed,
}

impl ControlThroughputTestStatus {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Cancelled | Self::Failed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlThroughputTestTask {
    pub schema_version: u32,
    pub id: u64,
    pub revision: u64,
    pub direction: ControlThroughputDirection,
    pub policy: String,
    pub url: String,
    pub concurrency: usize,
    pub duration_ms: u64,
    pub byte_limit: u64,
    pub status: ControlThroughputTestStatus,
    pub cancel_requested: bool,
    pub created_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at_unix_ms: Option<u64>,
    pub bytes: u64,
    pub bytes_per_second: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlThroughputTestTasks {
    pub schema_version: u32,
    pub ok: bool,
    pub tasks: Vec<ControlThroughputTestTask>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlConnection {
    pub id: u64,
    pub peer: String,
    pub host: String,
    pub port: u16,
    pub policy: String,
    pub kind: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_reason: Option<String>,
    pub started_unix_ms: u128,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u128>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub kill_requested: bool,
    #[serde(default)]
    pub upload_bytes: u64,
    #[serde(default)]
    pub download_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ControlProcessMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<ControlClientMetadata>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_trace: Option<ControlConnectionDecisionTrace>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlConnectionDecisionTrace {
    pub rule: String,
    pub rule_policy: String,
    pub pre_matching: bool,
    pub dns: ControlConnectionDnsDecision,
    pub route: ControlConnectionRouteDecision,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlConnectionDnsDecision {
    pub mode: String,
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlConnectionRouteDecision {
    pub policy_chain: Vec<String>,
    pub node: Option<String>,
    pub group_steps: Vec<ControlConnectionGroupStep>,
    pub underlying_chain: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlConnectionGroupStep {
    pub group: String,
    pub selected: String,
    pub stage: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manual: Option<bool>,
}

impl ControlConnectionRouteDecision {
    pub fn from_policy_chain(policy_chain: Vec<String>, node: Option<String>) -> Self {
        let node_index = node.as_ref().and_then(|node| {
            policy_chain
                .iter()
                .position(|policy| policy.eq_ignore_ascii_case(node))
        });
        let primary_chain = node_index
            .and_then(|index| policy_chain.get(..=index))
            .unwrap_or(&policy_chain);
        let group_steps = primary_chain
            .windows(2)
            .map(|step| ControlConnectionGroupStep {
                group: step[0].clone(),
                selected: step[1].clone(),
                stage: "policy".into(),
                manual: None,
            })
            .chain(
                node_index
                    .and_then(|index| policy_chain.get(index + 1..))
                    .unwrap_or_default()
                    .windows(2)
                    .map(|step| ControlConnectionGroupStep {
                        group: step[0].clone(),
                        selected: step[1].clone(),
                        stage: "underlying".into(),
                        manual: None,
                    }),
            )
            .collect();
        let underlying_chain = node_index
            .and_then(|index| policy_chain.get(index + 1..))
            .unwrap_or_default()
            .to_vec();
        Self {
            policy_chain,
            node,
            group_steps,
            underlying_chain,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlProcessMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    /// `matched`, `not_found`, `permission_denied`, `forwarded`, or a bounded failure mode.
    pub lookup: String,
}

/// Best-effort source metadata available to transparent gateway traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlClientMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    /// `matched`, `not_found`, `local`, `timeout`, or another bounded failure mode.
    pub lookup: String,
}

/// Effective gateway device name keyed by a canonical MAC address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlDevice {
    pub mac_address: String,
    pub name: String,
    /// `profile` or `override`.
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlDevices {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub devices: Vec<ControlDevice>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlConnections {
    #[serde(default = "connection_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_true")]
    pub ok: bool,
    #[serde(default)]
    pub sequence: u64,
    pub live: Vec<ControlConnection>,
    pub recent: Vec<ControlConnection>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlConnectionKill {
    pub schema_version: u32,
    pub ok: bool,
    pub id: u64,
    pub already_requested: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlDnsStep {
    pub stage: String,
    pub status: String,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlDnsQuery {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub name: String,
    pub qtype: String,
    pub mode: String,
    pub source: String,
    pub cached: bool,
    pub addresses: Vec<String>,
    pub steps: Vec<ControlDnsStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlDnsFlush {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub cache_entries_removed: usize,
    pub fake_ip_entries_removed: usize,
    #[serde(default)]
    pub real_ip_mappings_removed: usize,
}

/// Input accepted by the versioned runtime route explanation endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlRouteExplainRequest {
    pub host: String,
    pub port: u16,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_ip: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_cgroup: Option<String>,
}

/// Normalized request context returned with every route explanation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlRouteContext {
    pub host: String,
    pub port: u16,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_ip: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_cgroup: Option<String>,
}

/// The ordered rule selected by the active router.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlMatchedRule {
    /// Stable runtime label, matching the data-plane log convention.
    pub id: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_ip: Option<IpAddr>,
}

/// One policy-group decision made while previewing the current route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlRouteGroupStep {
    pub name: String,
    pub kind: String,
    pub selected: String,
    /// `policy` for the rule policy path, `underlying` for a transport path.
    pub stage: String,
    pub basis: String,
}

/// Read-only resolution of the rule policy through groups and underlying proxies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlRouteResolution {
    /// Dial-order policy names, including group, leaf, and underlying layers.
    pub policy_chain: Vec<String>,
    pub groups: Vec<ControlRouteGroupStep>,
    /// The suffix of `policy_chain` used to reach the outer proxy's server.
    pub underlying_chain: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_type: Option<String>,
    /// `direct` or `reject` when the route terminates in a built-in action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builtin_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Stable schema returned by `POST /rules/explain` and `spike rule match`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlRouteExplanation {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub context: ControlRouteContext,
    pub matched_rule: ControlMatchedRule,
    pub rule_policy: String,
    pub resolution: ControlRouteResolution,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlEvent {
    pub sequence: u64,
    pub occurred_at_unix_ms: u64,
    pub kind: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<ControlEventAction>,
    pub data: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlEventAction {
    pub target: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlEvents {
    pub schema_version: u32,
    pub ok: bool,
    /// Current journal high-water mark.
    pub sequence: u64,
    /// Oldest sequence still retained by the bounded journal.
    #[serde(default)]
    pub oldest_sequence: u64,
    /// Cursor to pass as `after` for the next page or stream connection.
    #[serde(default)]
    pub next_sequence: u64,
    /// The requested cursor predates the retained journal window.
    #[serde(default)]
    pub truncated: bool,
    pub events: Vec<ControlEvent>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlLogEntry {
    pub sequence: u64,
    pub occurred_at_unix_ms: u64,
    pub level: String,
    pub target: String,
    pub message: String,
    pub fields: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlLogs {
    pub schema_version: u32,
    pub ok: bool,
    /// Current journal high-water mark.
    pub sequence: u64,
    /// Oldest sequence still retained by the bounded journal.
    #[serde(default)]
    pub oldest_sequence: u64,
    /// Cursor to pass as `after` for the next page or stream connection.
    #[serde(default)]
    pub next_sequence: u64,
    /// The requested cursor predates the retained journal window.
    #[serde(default)]
    pub truncated: bool,
    pub entries: Vec<ControlLogEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlFailureKind {
    Unavailable,
    Authentication,
    Error,
}

#[derive(Debug, thiserror::Error)]
pub enum ControlClientError {
    #[error("invalid control API configuration: {0}")]
    Configuration(String),
    #[error("control API unavailable at {endpoint}: {detail}")]
    Unavailable { endpoint: String, detail: String },
    #[error("control API authentication failed at {endpoint}")]
    Authentication { endpoint: String },
    #[error("control API request to {endpoint} failed with HTTP {status}: {detail}")]
    Api {
        endpoint: String,
        status: u16,
        detail: String,
    },
    #[error("control API returned more than {limit} bytes from {endpoint}")]
    ResponseTooLarge { endpoint: String, limit: usize },
    #[error("control API returned invalid JSON from {endpoint}: {detail}")]
    InvalidJson { endpoint: String, detail: String },
    #[error("control API returned an incompatible status payload: {0}")]
    InvalidStatus(String),
    #[error("control API returned an incompatible reload payload: {0}")]
    InvalidReload(String),
    #[error("control API returned an incompatible group payload: {0}")]
    InvalidGroup(String),
    #[error("control API returned an incompatible connection payload: {0}")]
    InvalidConnection(String),
    #[error("control API returned an incompatible device payload: {0}")]
    InvalidDevice(String),
    #[error("control API returned an incompatible DNS payload: {0}")]
    InvalidDns(String),
    #[error("control API returned an incompatible route explanation: {0}")]
    InvalidRoute(String),
    #[error("control API returned an incompatible throughput test payload: {0}")]
    InvalidThroughput(String),
}

impl ControlClientError {
    pub fn kind(&self) -> ControlFailureKind {
        match self {
            Self::Unavailable { .. } => ControlFailureKind::Unavailable,
            Self::Authentication { .. } => ControlFailureKind::Authentication,
            Self::Configuration(_)
            | Self::Api { .. }
            | Self::ResponseTooLarge { .. }
            | Self::InvalidJson { .. }
            | Self::InvalidStatus(_)
            | Self::InvalidReload(_)
            | Self::InvalidGroup(_)
            | Self::InvalidConnection(_)
            | Self::InvalidDevice(_)
            | Self::InvalidDns(_)
            | Self::InvalidRoute(_)
            | Self::InvalidThroughput(_) => ControlFailureKind::Error,
        }
    }
}

/// Shared request policy for all control CLI subcommands.
pub struct ControlApiClient {
    base_url: Url,
    auth: Option<ControlAuth>,
    client: Client,
    unix_socket: Option<PathBuf>,
}

impl ControlApiClient {
    pub fn new(
        base_url: &str,
        auth: Option<ControlAuth>,
        timeout: Duration,
    ) -> Result<Self, ControlClientError> {
        Self::build(base_url, auth, timeout, None)
    }

    #[cfg(unix)]
    pub fn new_unix_socket(
        path: &Path,
        auth: Option<ControlAuth>,
        timeout: Duration,
    ) -> Result<Self, ControlClientError> {
        if !path.is_absolute() {
            return Err(ControlClientError::Configuration(format!(
                "control API socket path must be absolute: {}",
                path.display()
            )));
        }
        Self::build("http://localhost", auth, timeout, Some(path.to_path_buf()))
    }

    fn build(
        base_url: &str,
        auth: Option<ControlAuth>,
        timeout: Duration,
        unix_socket: Option<PathBuf>,
    ) -> Result<Self, ControlClientError> {
        if timeout.is_zero() {
            return Err(ControlClientError::Configuration(
                "timeout must be at least one millisecond".into(),
            ));
        }
        if let Some(auth) = &auth {
            auth.validate()?;
        }

        let mut base_url = Url::parse(base_url).map_err(|error| {
            ControlClientError::Configuration(format!("invalid base URL: {error}"))
        })?;
        if !matches!(base_url.scheme(), "http" | "https") || base_url.host_str().is_none() {
            return Err(ControlClientError::Configuration(
                "base URL must be an absolute HTTP(S) URL".into(),
            ));
        }
        if !base_url.username().is_empty() || base_url.password().is_some() {
            return Err(ControlClientError::Configuration(
                "base URL must not contain credentials; use an auth option".into(),
            ));
        }
        if base_url.query().is_some() || base_url.fragment().is_some() {
            return Err(ControlClientError::Configuration(
                "base URL must not contain a query or fragment".into(),
            ));
        }
        if !base_url.path().ends_with('/') {
            let path = format!("{}/", base_url.path());
            base_url.set_path(&path);
        }

        crate::runtime::ensure_rustls_provider();
        let mut builder = Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .user_agent(concat!("spike/", env!("CARGO_PKG_VERSION")));
        // Preconfigure rustls with bundled webpki roots: reqwest's default
        // rustls path loads the system CA store and fails where it does not
        // exist (slim container images).
        if let Ok(tls) = crate::runtime::dns::cached_tls_config(false, true) {
            builder = builder.use_preconfigured_tls((*tls).clone());
        }
        #[cfg(unix)]
        let builder = match unix_socket.as_ref() {
            Some(path) => builder.unix_socket(path.as_path()),
            None => builder,
        };
        let client = builder
            .build()
            .map_err(|error| ControlClientError::Configuration(error.to_string()))?;
        Ok(Self {
            base_url,
            auth,
            client,
            unix_socket,
        })
    }

    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    pub fn unix_socket(&self) -> Option<&Path> {
        self.unix_socket.as_deref()
    }

    pub fn status(&self) -> Result<ControlStatus, ControlClientError> {
        let status: ControlStatus = self.get_json("status")?;
        if status.schema_version != CONTROL_STATUS_SCHEMA_VERSION {
            return Err(ControlClientError::InvalidStatus(format!(
                "schema version {} is not supported (expected {CONTROL_STATUS_SCHEMA_VERSION})",
                status.schema_version
            )));
        }
        if !status.ok {
            return Err(ControlClientError::InvalidStatus(
                "server reported ok=false".into(),
            ));
        }
        Ok(status)
    }

    pub fn outbound(&self) -> Result<ControlOutbound, ControlClientError> {
        let outbound: ControlOutbound = self.get_json("outbound")?;
        validate_control_outbound(outbound)
    }

    pub fn policies(&self) -> Result<ControlPolicies, ControlClientError> {
        let policies: ControlPolicies = self.get_json("policies")?;
        if policies.schema_version != CONTROL_POLICIES_SCHEMA_VERSION || !policies.ok {
            return Err(ControlClientError::InvalidStatus(
                "policy inventory response invariants are invalid".into(),
            ));
        }
        Ok(policies)
    }

    pub fn set_outbound(
        &self,
        request: &ControlOutboundRequest,
    ) -> Result<ControlOutbound, ControlClientError> {
        let outbound: ControlOutbound = self.put_json_body("outbound", request)?;
        validate_control_outbound(outbound)
    }

    pub fn metrics(&self) -> Result<ControlMetrics, ControlClientError> {
        let metrics: ControlMetrics = self.get_json("metrics.json")?;
        let connections = &metrics.connections;
        let live = u64::try_from(connections.live).unwrap_or(u64::MAX);
        if metrics.schema_version != CONTROL_METRICS_SCHEMA_VERSION
            || !metrics.ok
            || connections.finished_total
                != connections
                    .succeeded_total
                    .saturating_add(connections.failed_total)
            || connections.started_total != connections.finished_total.saturating_add(live)
            || connections.idle_timeouts_total > connections.succeeded_total
            || connections.kill_requests_total > connections.started_total
            || u64::try_from(metrics.events.retained).unwrap_or(u64::MAX) > metrics.events.sequence
            || metrics
                .provider_refresh
                .successes_total
                .saturating_add(metrics.provider_refresh.failures_total)
                > metrics.provider_refresh.attempts_total
            || metrics.session_pools.iter().any(|pool| {
                pool.max_keys == 0
                    || pool.max_sessions_per_key == 0
                    || pool.keys > pool.max_keys
                    || pool.sessions > pool.max_keys.saturating_mul(pool.max_sessions_per_key)
            })
        {
            return Err(ControlClientError::InvalidStatus(
                "runtime metrics invariants are invalid".into(),
            ));
        }
        Ok(metrics)
    }

    pub fn reload(&self) -> Result<ControlReload, ControlClientError> {
        let reload: ControlReload = self.post_json("reload")?;
        if reload.schema_version != CONTROL_RELOAD_SCHEMA_VERSION {
            return Err(ControlClientError::InvalidReload(format!(
                "reload schema version {} is not supported (expected {CONTROL_RELOAD_SCHEMA_VERSION})",
                reload.schema_version
            )));
        }
        if !reload.ok {
            return Err(ControlClientError::InvalidReload(
                "server reported reload ok=false".into(),
            ));
        }
        if reload.classification
            != classification_for_changes(&reload.hot_applied, &reload.restart_required)
            || reload.classification == ControlReloadClassification::Invalid
        {
            return Err(ControlClientError::InvalidReload(
                "reload change classification is invalid".into(),
            ));
        }
        Ok(reload)
    }

    pub fn preview_reload(&self) -> Result<ControlReloadPreview, ControlClientError> {
        let preview: ControlReloadPreview = self.post_json("reload/preview")?;
        if preview.schema_version != CONTROL_RELOAD_PREVIEW_SCHEMA_VERSION {
            return Err(ControlClientError::InvalidReload(format!(
                "reload preview schema version {} is not supported (expected {CONTROL_RELOAD_PREVIEW_SCHEMA_VERSION})",
                preview.schema_version
            )));
        }
        let valid_shape = match preview.classification {
            ControlReloadClassification::Invalid => {
                !preview.ok
                    && preview.candidate_revision.is_none()
                    && preview.hot_applied.is_empty()
                    && preview.restart_required.is_empty()
                    && !preview.errors.is_empty()
            }
            _ => {
                preview.ok
                    && preview.candidate_revision.is_some()
                    && preview.errors.is_empty()
                    && classification_for_changes(&preview.hot_applied, &preview.restart_required)
                        == preview.classification
            }
        };
        if !valid_shape {
            return Err(ControlClientError::InvalidReload(
                "reload preview invariants are invalid".into(),
            ));
        }
        Ok(preview)
    }

    pub fn explain_route(
        &self,
        request: &ControlRouteExplainRequest,
    ) -> Result<ControlRouteExplanation, ControlClientError> {
        let explanation: ControlRouteExplanation = self.post_json_body("rules/explain", request)?;
        if explanation.schema_version != CONTROL_ROUTE_EXPLAIN_SCHEMA_VERSION {
            return Err(ControlClientError::InvalidRoute(format!(
                "schema version {} is not supported (expected {CONTROL_ROUTE_EXPLAIN_SCHEMA_VERSION})",
                explanation.schema_version
            )));
        }
        if explanation.context.host.is_empty()
            || explanation.context.port == 0
            || explanation.context.protocol.is_empty()
            || explanation.matched_rule.id.is_empty()
            || explanation.matched_rule.kind.is_empty()
            || explanation.rule_policy.is_empty()
            || explanation.ok != explanation.resolution.error.is_none()
            || (explanation.ok
                && explanation.resolution.final_node.is_none()
                && explanation.resolution.builtin_action.is_none())
        {
            return Err(ControlClientError::InvalidRoute(
                "route explanation invariants are invalid".into(),
            ));
        }
        Ok(explanation)
    }

    pub fn providers(&self) -> Result<ControlProviders, ControlClientError> {
        let providers: ControlProviders = self.get_json("providers")?;
        if providers.schema_version != CONTROL_PROVIDERS_SCHEMA_VERSION || !providers.ok {
            return Err(ControlClientError::InvalidReload(
                "provider list response invariants are invalid".into(),
            ));
        }
        Ok(providers)
    }

    pub fn refresh_providers(&self) -> Result<ControlProviderRefreshResult, ControlClientError> {
        self.refresh_providers_request(&ControlProviderRefreshRequest::default())
    }

    pub fn refresh_provider(
        &self,
        id: &str,
    ) -> Result<ControlProviderRefreshResult, ControlClientError> {
        self.refresh_providers_request(&ControlProviderRefreshRequest {
            id: Some(id.to_string()),
        })
    }

    pub fn refresh_providers_request(
        &self,
        request: &ControlProviderRefreshRequest,
    ) -> Result<ControlProviderRefreshResult, ControlClientError> {
        let refreshed: ControlProviderRefreshResult = if request.id.is_some() {
            self.post_json_body("providers/refresh", request)?
        } else {
            self.post_json("providers/refresh")?
        };
        if refreshed.schema_version != CONTROL_PROVIDER_REFRESH_SCHEMA_VERSION
            || !refreshed.ok
            || !refreshed.reload.ok
            || refreshed.reload.schema_version != CONTROL_RELOAD_SCHEMA_VERSION
            || refreshed.reload.revision == 0
            || refreshed.provider_refresh.refreshing
            || refreshed.provider_refresh.last_result.as_deref() != Some("success")
        {
            return Err(ControlClientError::InvalidReload(
                "provider refresh response invariants are invalid".into(),
            ));
        }
        // providers inventory is optional for older cores; accept empty.
        Ok(refreshed)
    }

    pub fn start_provider_refresh_task(
        &self,
        request: &ControlProviderRefreshRequest,
    ) -> Result<ControlProviderRefreshTask, ControlClientError> {
        let task: ControlProviderRefreshTask = if request.id.is_some() {
            self.post_json_body("provider-refreshes", request)?
        } else {
            self.post_json("provider-refreshes")?
        };
        validate_provider_refresh_task(&task)?;
        Ok(task)
    }

    pub fn provider_refresh_task(
        &self,
        id: u64,
    ) -> Result<ControlProviderRefreshTask, ControlClientError> {
        let task: ControlProviderRefreshTask =
            self.get_json(&format!("provider-refreshes/{id}"))?;
        validate_provider_refresh_task(&task)?;
        Ok(task)
    }

    pub fn groups(&self) -> Result<ControlGroups, ControlClientError> {
        let groups: ControlGroups = self.get_json("groups")?;
        validate_group_payload(groups.schema_version, groups.ok, "group list")?;
        Ok(groups)
    }

    pub fn select_group(
        &self,
        group: &str,
        member: &str,
    ) -> Result<ControlGroupSelection, ControlClientError> {
        self.select_group_with_options(group, member, true)
    }

    pub fn select_group_with_options(
        &self,
        group: &str,
        member: &str,
        retest_active: bool,
    ) -> Result<ControlGroupSelection, ControlClientError> {
        let body = if retest_active {
            serde_json::json!({ "group": group, "member": member })
        } else {
            serde_json::json!({
                "group": group,
                "member": member,
                "retest_active": false,
            })
        };
        let selection: ControlGroupSelection = self.post_json_body("select", &body)?;
        validate_group_payload(selection.schema_version, selection.ok, "group selection")?;
        if retest_active && selection.active_retest.is_none() {
            return Err(ControlClientError::InvalidGroup(
                "server did not confirm the requested active-route retest".into(),
            ));
        }
        Ok(selection)
    }

    pub fn clear_group_selection(
        &self,
        group: &str,
    ) -> Result<ControlGroupSelection, ControlClientError> {
        self.clear_group_selection_with_options(group, true)
    }

    pub fn clear_group_selection_with_options(
        &self,
        group: &str,
        retest_active: bool,
    ) -> Result<ControlGroupSelection, ControlClientError> {
        let body = if retest_active {
            serde_json::json!({ "group": group })
        } else {
            serde_json::json!({ "group": group, "retest_active": false })
        };
        let selection: ControlGroupSelection = self.delete_json_body("select", &body)?;
        validate_group_payload(
            selection.schema_version,
            selection.ok,
            "group selection clear",
        )?;
        if selection.override_active {
            return Err(ControlClientError::InvalidGroup(
                "cleared group selection still reports an active override".into(),
            ));
        }
        if retest_active && selection.active_retest.is_none() {
            return Err(ControlClientError::InvalidGroup(
                "server did not confirm the requested active-route retest".into(),
            ));
        }
        Ok(selection)
    }

    pub fn test_group(
        &self,
        group: &str,
        member: Option<&str>,
    ) -> Result<ControlGroupTest, ControlClientError> {
        let test: ControlGroupTest = self.post_json_body(
            "groups/test",
            &serde_json::json!({ "group": group, "member": member }),
        )?;
        if test.schema_version != CONTROL_GROUP_SCHEMA_VERSION {
            return Err(ControlClientError::InvalidGroup(format!(
                "group test schema version {} is not supported (expected {CONTROL_GROUP_SCHEMA_VERSION})",
                test.schema_version
            )));
        }
        if test.results.is_empty()
            || test.ok != test.results.iter().all(|result| result.ok)
            || test.results.iter().any(group_test_result_is_invalid)
        {
            return Err(ControlClientError::InvalidGroup(
                "group test result invariants are invalid".into(),
            ));
        }
        Ok(test)
    }

    pub fn start_group_test_task(
        &self,
        group: &str,
        member: Option<&str>,
    ) -> Result<ControlGroupTestTask, ControlClientError> {
        let task: ControlGroupTestTask = self.post_json_body(
            "group-tests",
            &serde_json::json!({ "group": group, "member": member }),
        )?;
        validate_group_test_task(&task)?;
        Ok(task)
    }

    pub fn group_test_tasks(
        &self,
        limit: usize,
    ) -> Result<ControlGroupTestTasks, ControlClientError> {
        let tasks: ControlGroupTestTasks = self.get_json(&format!("group-tests?limit={limit}"))?;
        if tasks.schema_version != CONTROL_GROUP_TEST_TASK_SCHEMA_VERSION || !tasks.ok {
            return Err(ControlClientError::InvalidGroup(format!(
                "group test task list schema/ok is invalid (schema_version={}, ok={})",
                tasks.schema_version, tasks.ok
            )));
        }
        for task in &tasks.tasks {
            validate_group_test_task(task)?;
        }
        for task in &tasks.active_tasks {
            validate_group_test_task(task)?;
            if matches!(
                task.status,
                ControlGroupTestTaskStatus::Completed
                    | ControlGroupTestTaskStatus::Cancelled
                    | ControlGroupTestTaskStatus::Failed
            ) {
                return Err(ControlClientError::InvalidGroup(
                    "group test active task list contains a terminal task".into(),
                ));
            }
        }
        Ok(tasks)
    }

    pub fn group_test_task(&self, id: u64) -> Result<ControlGroupTestTask, ControlClientError> {
        let task: ControlGroupTestTask = self.get_json(&format!("group-tests/{id}"))?;
        validate_requested_group_test_task(&task, id)?;
        Ok(task)
    }

    pub fn cancel_group_test_task(
        &self,
        id: u64,
    ) -> Result<ControlGroupTestTask, ControlClientError> {
        let task: ControlGroupTestTask = self.delete_json(&format!("group-tests/{id}"))?;
        validate_requested_group_test_task(&task, id)?;
        Ok(task)
    }

    pub fn start_throughput_test(
        &self,
        request: &ControlThroughputTestRequest,
    ) -> Result<ControlThroughputTestTask, ControlClientError> {
        let task: ControlThroughputTestTask = self.post_json_body("throughput-tests", request)?;
        validate_throughput_test_task(&task)?;
        Ok(task)
    }

    pub fn throughput_tests(
        &self,
        limit: usize,
    ) -> Result<ControlThroughputTestTasks, ControlClientError> {
        let tasks: ControlThroughputTestTasks =
            self.get_json(&format!("throughput-tests?limit={limit}"))?;
        if tasks.schema_version != CONTROL_THROUGHPUT_TEST_SCHEMA_VERSION || !tasks.ok {
            return Err(ControlClientError::InvalidThroughput(format!(
                "throughput task list schema/ok is invalid (schema_version={}, ok={})",
                tasks.schema_version, tasks.ok
            )));
        }
        for task in &tasks.tasks {
            validate_throughput_test_task(task)?;
        }
        Ok(tasks)
    }

    pub fn throughput_test(
        &self,
        id: u64,
    ) -> Result<ControlThroughputTestTask, ControlClientError> {
        let task: ControlThroughputTestTask = self.get_json(&format!("throughput-tests/{id}"))?;
        validate_requested_throughput_test_task(&task, id)?;
        Ok(task)
    }

    pub fn cancel_throughput_test(
        &self,
        id: u64,
    ) -> Result<ControlThroughputTestTask, ControlClientError> {
        let task: ControlThroughputTestTask =
            self.delete_json(&format!("throughput-tests/{id}"))?;
        validate_requested_throughput_test_task(&task, id)?;
        Ok(task)
    }

    pub fn connections(&self) -> Result<ControlConnections, ControlClientError> {
        let connections: ControlConnections = self.get_json("connections")?;
        if connections.schema_version != CONTROL_CONNECTION_SCHEMA_VERSION || !connections.ok {
            return Err(ControlClientError::InvalidConnection(format!(
                "connection list schema/ok is invalid (schema_version={}, ok={})",
                connections.schema_version, connections.ok
            )));
        }
        Ok(connections)
    }

    pub fn devices(&self) -> Result<ControlDevices, ControlClientError> {
        let devices: ControlDevices = self.get_json("devices")?;
        validate_devices(&devices)?;
        Ok(devices)
    }

    pub fn set_device(
        &self,
        mac_address: &str,
        name: &str,
    ) -> Result<ControlDevices, ControlClientError> {
        let mac_address = crate::profile::normalize_mac_address(mac_address).ok_or_else(|| {
            ControlClientError::Configuration("device MAC address is invalid".into())
        })?;
        crate::profile::validate_device_name(name)
            .map_err(|error| ControlClientError::Configuration(error.to_string()))?;
        let devices: ControlDevices = self.put_json_body(
            &format!("devices/{mac_address}"),
            &serde_json::json!({ "name": name }),
        )?;
        validate_devices(&devices)?;
        Ok(devices)
    }

    pub fn clear_device(&self, mac_address: &str) -> Result<ControlDevices, ControlClientError> {
        let mac_address = crate::profile::normalize_mac_address(mac_address).ok_or_else(|| {
            ControlClientError::Configuration("device MAC address is invalid".into())
        })?;
        let devices: ControlDevices = self.delete_json(&format!("devices/{mac_address}"))?;
        validate_devices(&devices)?;
        Ok(devices)
    }

    pub fn kill_connection(&self, id: u64) -> Result<ControlConnectionKill, ControlClientError> {
        let killed: ControlConnectionKill = self.delete_json(&format!("connections/{id}"))?;
        if killed.schema_version != CONTROL_CONNECTION_SCHEMA_VERSION
            || !killed.ok
            || killed.id != id
        {
            return Err(ControlClientError::InvalidConnection(
                "connection kill response does not match the request".into(),
            ));
        }
        Ok(killed)
    }

    pub fn query_dns(
        &self,
        name: &str,
        qtype: &str,
        client_mode: bool,
    ) -> Result<ControlDnsQuery, ControlClientError> {
        let qtype = if qtype.eq_ignore_ascii_case("A") {
            "A"
        } else if qtype.eq_ignore_ascii_case("AAAA") {
            "AAAA"
        } else {
            return Err(ControlClientError::Configuration(
                "DNS query type must be A or AAAA".into(),
            ));
        };
        let expected_name = name
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let query: ControlDnsQuery = self.post_json_body(
            "dns/query",
            &serde_json::json!({
                "name": name,
                "qtype": qtype,
                "client": client_mode,
            }),
        )?;
        if query.schema_version != CONTROL_DNS_SCHEMA_VERSION
            || query.name != expected_name
            || !query.qtype.eq_ignore_ascii_case(qtype)
            || query.mode != if client_mode { "client" } else { "real" }
            || query.source.is_empty()
            || query.ok != !query.addresses.is_empty()
            || query.steps.is_empty()
            || query.steps.iter().any(|step| {
                step.stage.is_empty()
                    || step.status.is_empty()
                    || step.stage.chars().any(char::is_control)
                    || step.status.chars().any(char::is_control)
            })
            || query.addresses.iter().any(|address| {
                address.parse::<IpAddr>().map_or(true, |address| {
                    (qtype == "A" && !address.is_ipv4()) || (qtype == "AAAA" && !address.is_ipv6())
                })
            })
        {
            return Err(ControlClientError::InvalidDns(
                "DNS query response does not match the request".into(),
            ));
        }
        Ok(query)
    }

    pub fn flush_dns(&self) -> Result<ControlDnsFlush, ControlClientError> {
        let flushed: ControlDnsFlush = self.post_json("dns/flush")?;
        if flushed.schema_version != CONTROL_DNS_SCHEMA_VERSION || !flushed.ok {
            return Err(ControlClientError::InvalidDns(
                "DNS flush response schema/ok is invalid".into(),
            ));
        }
        Ok(flushed)
    }

    pub fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, ControlClientError> {
        self.request_json(Method::GET, path)
    }

    pub fn post_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, ControlClientError> {
        self.request_json(Method::POST, path)
    }

    pub fn delete_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, ControlClientError> {
        self.request_json(Method::DELETE, path)
    }

    pub fn post_json_body<T: DeserializeOwned, B: Serialize + ?Sized>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, ControlClientError> {
        let endpoint = self.endpoint(path)?;
        let body = serde_json::to_vec(body).map_err(|error| {
            ControlClientError::Configuration(format!("cannot encode request JSON: {error}"))
        })?;
        let request = self
            .client
            .post(endpoint.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body);
        self.execute_json(endpoint, request)
    }

    pub fn put_json_body<T: DeserializeOwned, B: Serialize + ?Sized>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, ControlClientError> {
        let endpoint = self.endpoint(path)?;
        let body = serde_json::to_vec(body).map_err(|error| {
            ControlClientError::Configuration(format!("cannot encode request JSON: {error}"))
        })?;
        let request = self
            .client
            .put(endpoint.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body);
        self.execute_json(endpoint, request)
    }

    pub fn delete_json_body<T: DeserializeOwned, B: Serialize + ?Sized>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, ControlClientError> {
        let endpoint = self.endpoint(path)?;
        let body = serde_json::to_vec(body).map_err(|error| {
            ControlClientError::Configuration(format!("cannot encode request JSON: {error}"))
        })?;
        let request = self
            .client
            .delete(endpoint.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body);
        self.execute_json(endpoint, request)
    }

    fn request_json<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
    ) -> Result<T, ControlClientError> {
        let endpoint = self.endpoint(path)?;
        let request = self.client.request(method, endpoint.clone());
        self.execute_json(endpoint, request)
    }

    fn execute_json<T: DeserializeOwned>(
        &self,
        endpoint: Url,
        request: RequestBuilder,
    ) -> Result<T, ControlClientError> {
        let endpoint_label = self.endpoint_label(&endpoint);
        let response =
            self.authorize(request)
                .send()
                .map_err(|error| ControlClientError::Unavailable {
                    endpoint: endpoint_label.clone(),
                    detail: transport_error_detail(&error),
                })?;
        decode_json_response(response, &endpoint_label)
    }

    fn endpoint(&self, path: &str) -> Result<Url, ControlClientError> {
        let path = path.trim_start_matches('/');
        if path.is_empty() {
            return Err(ControlClientError::Configuration(
                "control API path must not be empty".into(),
            ));
        }
        let native_path = path
            .strip_prefix("spike/")
            .map(|_| path.to_string())
            .unwrap_or_else(|| format!("spike/{path}"));
        self.base_url.join(&native_path).map_err(|error| {
            ControlClientError::Configuration(format!("invalid control API path: {error}"))
        })
    }

    fn authorize(&self, request: RequestBuilder) -> RequestBuilder {
        let request = request.header(CONTROL_API_VERSION_HEADER, CONTROL_API_VERSION);
        match &self.auth {
            Some(ControlAuth::Bearer(token)) => request.bearer_auth(token),
            Some(ControlAuth::Basic { username, password }) => {
                request.basic_auth(username, Some(password))
            }
            None => request,
        }
    }

    fn endpoint_label(&self, endpoint: &Url) -> String {
        match self.unix_socket.as_ref() {
            Some(path) => format!(
                "unix://{}/{}",
                path.display(),
                endpoint.path().trim_start_matches('/')
            ),
            None => endpoint.to_string(),
        }
    }
}

fn validate_provider_refresh_task(
    task: &ControlProviderRefreshTask,
) -> Result<(), ControlClientError> {
    let valid_provider_results = task.provider_results.iter().all(|result| {
        !result.provider_id.is_empty()
            && match result.status {
                ControlProviderRefreshItemStatus::Pending => {
                    task.status == ControlProviderRefreshTaskStatus::Running
                        && result.error.is_none()
                }
                ControlProviderRefreshItemStatus::Succeeded
                | ControlProviderRefreshItemStatus::Skipped => result.error.is_none(),
                ControlProviderRefreshItemStatus::Failed => {
                    result.error.as_ref().is_some_and(|error| !error.is_empty())
                }
            }
    });
    let valid_status = match task.status {
        ControlProviderRefreshTaskStatus::Running => {
            task.completed_at_unix_ms.is_none() && task.revision.is_none() && task.error.is_none()
        }
        ControlProviderRefreshTaskStatus::Succeeded => {
            task.completed_at_unix_ms.is_some() && task.revision.is_some() && task.error.is_none()
        }
        ControlProviderRefreshTaskStatus::Failed => {
            task.completed_at_unix_ms.is_some()
                && task.revision.is_none()
                && task.error.as_ref().is_some_and(|error| !error.is_empty())
        }
    };
    if task.schema_version != CONTROL_PROVIDER_REFRESH_TASK_SCHEMA_VERSION
        || task.id == 0
        || task.started_at_unix_ms == 0
        || !valid_provider_results
        || !valid_status
    {
        return Err(ControlClientError::InvalidReload(
            "provider refresh task response invariants are invalid".into(),
        ));
    }
    Ok(())
}

fn validate_devices(devices: &ControlDevices) -> Result<(), ControlClientError> {
    let mut addresses = std::collections::BTreeSet::new();
    let mut names = std::collections::BTreeSet::new();
    let valid = devices.schema_version == CONTROL_DEVICE_SCHEMA_VERSION
        && devices.ok
        && devices.devices.iter().all(|device| {
            crate::profile::normalize_mac_address(&device.mac_address).as_deref()
                == Some(device.mac_address.as_str())
                && crate::profile::validate_device_name(&device.name).is_ok()
                && matches!(device.source.as_str(), "profile" | "override")
                && addresses.insert(device.mac_address.clone())
                && names.insert(device.name.clone())
        });
    if !valid {
        return Err(ControlClientError::InvalidDevice(
            "device inventory response invariants are invalid".into(),
        ));
    }
    Ok(())
}

fn classification_for_changes(
    hot_applied: &[ControlReloadChange],
    restart_required: &[ControlReloadChange],
) -> ControlReloadClassification {
    match (hot_applied.is_empty(), restart_required.is_empty()) {
        (true, true) => ControlReloadClassification::NoChange,
        (false, true) => ControlReloadClassification::HotApply,
        (true, false) => ControlReloadClassification::RestartRequired,
        (false, false) => ControlReloadClassification::Mixed,
    }
}

fn validate_control_outbound(
    outbound: ControlOutbound,
) -> Result<ControlOutbound, ControlClientError> {
    let valid_policy = match outbound.mode {
        crate::runtime::router::OutboundMode::Global => outbound.global_policy.is_some(),
        crate::runtime::router::OutboundMode::Direct
        | crate::runtime::router::OutboundMode::Rule => true,
    };
    if outbound.schema_version != CONTROL_OUTBOUND_SCHEMA_VERSION || !outbound.ok || !valid_policy {
        return Err(ControlClientError::InvalidStatus(
            "outbound mode response invariants are invalid".into(),
        ));
    }
    Ok(outbound)
}

fn connection_schema_version() -> u32 {
    CONTROL_CONNECTION_SCHEMA_VERSION
}

fn default_true() -> bool {
    true
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn validate_group_payload(
    schema_version: u32,
    ok: bool,
    operation: &str,
) -> Result<(), ControlClientError> {
    if schema_version != CONTROL_GROUP_SCHEMA_VERSION {
        return Err(ControlClientError::InvalidGroup(format!(
            "{operation} schema version {schema_version} is not supported (expected {CONTROL_GROUP_SCHEMA_VERSION})"
        )));
    }
    if !ok {
        return Err(ControlClientError::InvalidGroup(format!(
            "server reported {operation} ok=false"
        )));
    }
    Ok(())
}

fn validate_requested_group_test_task(
    task: &ControlGroupTestTask,
    expected_id: u64,
) -> Result<(), ControlClientError> {
    validate_group_test_task(task)?;
    if task.id != expected_id {
        return Err(ControlClientError::InvalidGroup(
            "group test task response does not match the request".into(),
        ));
    }
    Ok(())
}

fn validate_group_test_task(task: &ControlGroupTestTask) -> Result<(), ControlClientError> {
    let terminal = matches!(
        task.status,
        ControlGroupTestTaskStatus::Completed
            | ControlGroupTestTaskStatus::Cancelled
            | ControlGroupTestTaskStatus::Failed
    );
    let valid_status = match task.status {
        ControlGroupTestTaskStatus::Queued => {
            task.started_at_unix_ms.is_none()
                && task.completed_at_unix_ms.is_none()
                && task.completed == 0
                && task.results.is_empty()
                && task.result_ok.is_none()
                && task.error.is_none()
        }
        ControlGroupTestTaskStatus::Running => {
            task.started_at_unix_ms.is_some()
                && task.completed_at_unix_ms.is_none()
                && task.result_ok.is_none()
                && task.error.is_none()
        }
        ControlGroupTestTaskStatus::Completed => {
            task.started_at_unix_ms.is_some()
                && task.completed_at_unix_ms.is_some()
                && task.completed == task.total
                && task.result_ok == Some(task.results.iter().all(|result| result.ok))
                && task.error.is_none()
        }
        ControlGroupTestTaskStatus::Cancelled => {
            task.cancel_requested
                && task.completed_at_unix_ms.is_some()
                && task.result_ok.is_none()
                && task.error.is_none()
        }
        ControlGroupTestTaskStatus::Failed => {
            task.completed_at_unix_ms.is_some()
                && task.result_ok.is_none()
                && task.error.as_ref().is_some_and(|error| !error.is_empty())
        }
    };
    if task.schema_version != CONTROL_GROUP_TEST_TASK_SCHEMA_VERSION
        || task.id == 0
        || task.group.is_empty()
        || task.total == 0
        || task.completed > task.total
        || task.results.len() != task.completed
        || task.results.iter().any(group_test_result_is_invalid)
        || terminal != task.completed_at_unix_ms.is_some()
        || !valid_status
    {
        return Err(ControlClientError::InvalidGroup(
            "group test task invariants are invalid".into(),
        ));
    }
    Ok(())
}

fn validate_requested_throughput_test_task(
    task: &ControlThroughputTestTask,
    expected_id: u64,
) -> Result<(), ControlClientError> {
    validate_throughput_test_task(task)?;
    if task.id != expected_id {
        return Err(ControlClientError::InvalidThroughput(
            "throughput test response does not match the request".into(),
        ));
    }
    Ok(())
}

fn validate_throughput_test_task(
    task: &ControlThroughputTestTask,
) -> Result<(), ControlClientError> {
    let terminal = task.status.is_terminal();
    let valid_status = match task.status {
        ControlThroughputTestStatus::Queued => {
            task.started_at_unix_ms.is_none()
                && task.completed_at_unix_ms.is_none()
                && task.bytes == 0
                && task.bytes_per_second == 0
                && task.error.is_none()
        }
        ControlThroughputTestStatus::Running => {
            task.started_at_unix_ms.is_some()
                && task.completed_at_unix_ms.is_none()
                && task.error.is_none()
        }
        ControlThroughputTestStatus::Completed => {
            task.started_at_unix_ms.is_some()
                && task.completed_at_unix_ms.is_some()
                && task.error.is_none()
        }
        ControlThroughputTestStatus::Cancelled => {
            task.cancel_requested && task.completed_at_unix_ms.is_some() && task.error.is_none()
        }
        ControlThroughputTestStatus::Failed => {
            task.completed_at_unix_ms.is_some()
                && task.error.as_ref().is_some_and(|error| !error.is_empty())
        }
    };
    if task.schema_version != CONTROL_THROUGHPUT_TEST_SCHEMA_VERSION
        || task.id == 0
        || task.policy.is_empty()
        || task.url.is_empty()
        || task.concurrency == 0
        || task.duration_ms == 0
        || task.byte_limit == 0
        || task.bytes > task.byte_limit
        || terminal != task.completed_at_unix_ms.is_some()
        || !valid_status
    {
        return Err(ControlClientError::InvalidThroughput(
            "throughput task invariants are invalid".into(),
        ));
    }
    Ok(())
}

fn group_test_result_is_invalid(result: &ControlGroupTestResult) -> bool {
    let invalid_tcp = result.member.is_empty()
        || result.latency_ms.is_none()
        || (result.ok && result.error.is_some())
        || (!result.ok && result.error.is_none());
    let invalid_udp = match result.udp_ok {
        None => result.udp_latency_ms.is_some() || result.udp_error.is_some(),
        Some(true) => result.udp_latency_ms.is_none() || result.udp_error.is_some(),
        Some(false) => result.udp_latency_ms.is_none() || result.udp_error.is_none(),
    };
    invalid_tcp || invalid_udp
}

fn decode_json_response<T: DeserializeOwned>(
    response: Response,
    endpoint: &str,
) -> Result<T, ControlClientError> {
    let status = response.status();
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        return Err(ControlClientError::Authentication {
            endpoint: endpoint.into(),
        });
    }
    if matches!(
        status,
        StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT
    ) {
        return Err(ControlClientError::Unavailable {
            endpoint: endpoint.into(),
            detail: format!("HTTP {status}"),
        });
    }
    let body = read_response_body(response, endpoint)?;
    if !status.is_success() {
        return Err(ControlClientError::Api {
            endpoint: endpoint.into(),
            status: status.as_u16(),
            detail: response_error_detail(&body),
        });
    }
    serde_json::from_slice(&body).map_err(|error| ControlClientError::InvalidJson {
        endpoint: endpoint.into(),
        detail: error.to_string(),
    })
}

fn read_response_body(response: Response, endpoint: &str) -> Result<Vec<u8>, ControlClientError> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_CONTROL_RESPONSE_BYTES as u64)
    {
        return Err(ControlClientError::ResponseTooLarge {
            endpoint: endpoint.into(),
            limit: MAX_CONTROL_RESPONSE_BYTES,
        });
    }
    let mut body = Vec::new();
    response
        .take((MAX_CONTROL_RESPONSE_BYTES + 1) as u64)
        .read_to_end(&mut body)
        .map_err(|error| ControlClientError::Unavailable {
            endpoint: endpoint.into(),
            detail: format!("response read failed: {error}"),
        })?;
    if body.len() > MAX_CONTROL_RESPONSE_BYTES {
        return Err(ControlClientError::ResponseTooLarge {
            endpoint: endpoint.into(),
            limit: MAX_CONTROL_RESPONSE_BYTES,
        });
    }
    Ok(body)
}

fn transport_error_detail(error: &reqwest::Error) -> String {
    if error.is_timeout() {
        "request timed out".into()
    } else if error.is_connect() {
        "connection failed".into()
    } else {
        "request failed".into()
    }
}

fn response_error_detail(body: &[u8]) -> String {
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(body)
        && let Some(error) = value.get("error").and_then(|value| value.as_str())
    {
        return truncate_error(error);
    }
    let text = String::from_utf8_lossy(body);
    if text.trim().is_empty() {
        "empty response".into()
    } else {
        truncate_error(text.trim())
    }
}

fn truncate_error(value: &str) -> String {
    let mut output: String = value
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(512)
        .collect();
    if value.chars().count() > 512 {
        output.push('…');
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_base_url_and_rejects_embedded_credentials() {
        let client = ControlApiClient::new(
            "http://127.0.0.1:6153/control",
            None,
            Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(client.base_url().as_str(), "http://127.0.0.1:6153/control/");

        let error =
            ControlApiClient::new("http://secret@127.0.0.1:6153", None, Duration::from_secs(1))
                .err()
                .unwrap();
        assert_eq!(error.kind(), ControlFailureKind::Error);
        assert!(!error.to_string().contains("secret"));
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_client_uses_spike_native_paths_and_reports_the_socket() {
        let path = PathBuf::from("/run/spike/control.sock");
        let client =
            ControlApiClient::new_unix_socket(&path, None, Duration::from_secs(1)).unwrap();
        assert_eq!(client.unix_socket(), Some(path.as_path()));
        let endpoint = client.endpoint("status").unwrap();
        assert_eq!(endpoint.as_str(), "http://localhost/spike/status");
        assert_eq!(
            client.endpoint_label(&endpoint),
            "unix:///run/spike/control.sock/spike/status"
        );
        assert!(
            ControlApiClient::new_unix_socket(
                Path::new("control.sock"),
                None,
                Duration::from_secs(1)
            )
            .is_err()
        );
    }

    #[test]
    fn authentication_debug_output_is_redacted() {
        for auth in [
            ControlAuth::bearer("bearer-secret"),
            ControlAuth::basic("admin", "basic-secret"),
        ] {
            let debug = format!("{auth:?}");
            assert!(!debug.contains("bearer-secret"));
            assert!(!debug.contains("basic-secret"));
            assert!(!debug.contains("admin"));
            assert!(debug.contains("<redacted>"));
        }
    }

    #[test]
    fn rejects_invalid_authentication_values_as_configuration_errors() {
        for auth in [
            ControlAuth::bearer("invalid\0token"),
            ControlAuth::basic("", "password"),
        ] {
            let error =
                ControlApiClient::new("http://127.0.0.1:6153", Some(auth), Duration::from_secs(1))
                    .err()
                    .unwrap();
            assert_eq!(error.kind(), ControlFailureKind::Error);
        }
    }

    #[test]
    fn error_kinds_are_stable() {
        assert_eq!(
            ControlClientError::Unavailable {
                endpoint: "http://localhost/status".into(),
                detail: "connection failed".into(),
            }
            .kind(),
            ControlFailureKind::Unavailable
        );
        assert_eq!(
            ControlClientError::Authentication {
                endpoint: "http://localhost/status".into(),
            }
            .kind(),
            ControlFailureKind::Authentication
        );
        assert_eq!(
            ControlClientError::InvalidStatus("bad".into()).kind(),
            ControlFailureKind::Error
        );
    }

    #[test]
    fn group_test_result_validates_udp_fields_independently() {
        let valid = ControlGroupTestResult {
            member: "Node".into(),
            ok: true,
            latency_ms: Some(20),
            error: None,
            tested_at_unix_ms: Some(1),
            udp_ok: Some(false),
            udp_latency_ms: Some(500),
            udp_error: Some("timeout".into()),
        };
        assert!(!group_test_result_is_invalid(&valid));

        let mut invalid = valid.clone();
        invalid.udp_error = None;
        assert!(group_test_result_is_invalid(&invalid));

        let tcp_only = ControlGroupTestResult {
            udp_ok: None,
            udp_latency_ms: None,
            udp_error: None,
            ..valid
        };
        assert!(!group_test_result_is_invalid(&tcp_only));
    }

    #[test]
    fn group_selection_basis_is_additive_for_legacy_responses() {
        let group = ControlGroup {
            name: "Auto".into(),
            kind: "fallback".into(),
            members: vec!["A".into(), "B".into()],
            member_info: Vec::new(),
            hidden: false,
            selected: Some("B".into()),
            selection_basis: Some("first_available_member".into()),
            override_member: None,
            underlying_proxy: None,
            smart: None,
        };
        let mut value = serde_json::to_value(group).unwrap();
        assert_eq!(
            value.get("selection_basis").and_then(Value::as_str),
            Some("first_available_member")
        );

        value.as_object_mut().unwrap().remove("selection_basis");
        let legacy: ControlGroup = serde_json::from_value(value).unwrap();
        assert_eq!(legacy.selection_basis, None);
    }
}
