//! Versioned, transport-independent Control API wire contracts.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub mod error;
#[cfg(feature = "schema")]
pub mod schema;

mod connection;
mod diagnostics;

pub use connection::*;
pub use diagnostics::*;

#[cfg(feature = "anyhow")]
pub use error::UserErrorContext;
pub use error::{ControlErrorDetail, ErrorCode, UserError};

pub const CONTROL_STATUS_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_READINESS_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_RELOAD_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_RELOAD_PREVIEW_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_GROUP_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_GROUP_TEST_TASK_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_THROUGHPUT_TEST_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_CONNECTION_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_HTTP_CAPTURE_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_REFRESH_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_GEOIP_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_HTTP_PROBE_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_RULE_USAGE_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_RULE_DECLARATIONS_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_VIRTUAL_IP_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_PERFORMANCE_SCHEMA_VERSION: u32 = 1;
/// Process-wide rule evaluation mode controlled through the runtime API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum OutboundMode {
    Direct,
    Global,
    Rule,
}

impl OutboundMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Global => "global",
            Self::Rule => "rule",
        }
    }
}

/// Pure wire representation of the effective gateway policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlGatewayPlan {
    pub forwarding_enabled: bool,
    pub interfaces: Vec<String>,
    pub restricted_to_lan: bool,
    pub client_restriction: GatewayClientRestriction,
    pub client_cidrs: Vec<String>,
    #[serde(default)]
    pub ipv6_forwarding_enabled: bool,
    /// IPv6 capability of the active TUN or TPROXY capture, independent of client admission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_ipv6_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum GatewayClientRestriction {
    Disabled,
    Lan,
    Explicit,
    Unrestricted,
}

impl GatewayClientRestriction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Lan => "lan",
            Self::Explicit => "explicit",
            Self::Unrestricted => "unrestricted",
        }
    }
}
/// Version of the native Control API HTTP contract.
pub const CONTROL_API_VERSION: u32 = 1;
/// Oldest native Control API version accepted by this runtime.
pub const CONTROL_API_MIN_VERSION: u32 = 1;
/// Schema version of `GET /spike/api`.
pub const CONTROL_API_INFO_SCHEMA_VERSION: u32 = 1;
/// Optional request and response header used for native API negotiation.
pub const CONTROL_API_VERSION_HEADER: &str = "spike-control-api-version";
pub const CONTROL_API_RUNTIME_HEADER: &str = "spike-control-runtime-namespace";
pub const CONTROL_LOCAL_CLIENT_FORMAT: &str = "spike-local-control-client";

/// Opt-in, owner-only local credential file. Never return this through the API.
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlLocalClientConfig {
    pub format: String,
    pub schema_version: u32,
    pub socket: std::path::PathBuf,
    pub process_id: u32,
    pub event_namespace: String,
    pub startup_generation: String,
    pub bearer: Option<String>,
}

impl std::fmt::Debug for ControlLocalClientConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ControlLocalClientConfig")
            .field("schema_version", &self.schema_version)
            .field("socket", &self.socket)
            .field("process_id", &self.process_id)
            .field("event_namespace", &self.event_namespace)
            .field("startup_generation", &self.startup_generation)
            .field("bearer", &self.bearer.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}
pub const CONTROL_DNS_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_EVENT_SCHEMA_VERSION: u32 = 2;
pub const CONTROL_LOG_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_METRICS_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_TRAFFIC_OVERVIEW_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_TRAFFIC_STAT_RECORDS_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_PROVIDER_REFRESH_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_PROVIDER_REFRESH_TASK_SCHEMA_VERSION: u32 = 3;
pub const CONTROL_PROVIDERS_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_ROUTE_EXPLAIN_SCHEMA_VERSION: u32 = 2;
pub const CONTROL_OUTBOUND_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_POLICIES_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_DEVICE_SCHEMA_VERSION: u32 = 1;
pub const CONTROL_PROCESSES_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
                ("client_policy_read_lease".into(), 1),
                ("local_client_config".into(), 1),
                ("runtime_precondition".into(), 1),
                ("connection_decision_trace".into(), 1),
                ("http_capture".into(), 1),
                ("group_test_tasks".into(), 1),
                ("provider_refresh_tasks".into(), 3),
                ("provider_refresh_independent".into(), 1),
                ("geodata_update".into(), 1),
                ("module_update_tasks".into(), 1),
                ("installed_module_source_edit".into(), 1),
                ("module_detail".into(), 1),
                ("mitm_state".into(), 1),
                ("reload_preview".into(), 1),
                ("operational_event_metadata".into(), 1),
                ("runtime_event_stream".into(), 1),
                ("runtime_log_stream".into(), 1),
                ("session_pool_metrics".into(), 1),
                ("policy_traffic_metrics".into(), 1),
                ("ip_rewrite_metrics".into(), 1),
                ("panels".into(), 1),
                ("network_context".into(), 1),
                ("refresh_model".into(), 1),
            ]),
        }
    }
}

/// One active listener exposed by `/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlListener {
    /// Listener kind (`mixed`, `http`, `socks`, `wifi-http`, `wifi-socks`,
    /// `port-forward`).
    pub kind: String,
    /// Bind address (`127.0.0.1:6152`, `[::1]:6152`, `0.0.0.0:6152`, …).
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlNetworkChange {
    pub supported: bool,
    pub events_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_changed_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_source: Option<String>,
}

/// Settings selected at construction of the active runtime snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlNetworkSetting {
    pub index: usize,
    pub expression: String,
    pub dns_servers_overridden: bool,
    pub encrypted_dns_servers_overridden: bool,
    /// Requested configuration only; this does not indicate host suspension.
    pub suspend_requested: Option<bool>,
    /// Requested configuration only; this does not indicate SYN-data negotiation.
    pub tfo_behaviour: Option<String>,
    /// Requested configuration only; see `metered_mode` for the applied state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cellular_mode_requested: Option<bool>,
}

/// Metered network mode: only allowed local processes may open connections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlMeteredMode {
    pub enabled: bool,
    /// Enabled by the current network's `cellular-mode`, not by the operator.
    pub automatic: bool,
    pub allowed_process_paths: Vec<String>,
    /// Connections refused since the runtime started.
    pub rejected_connections: u64,
}

/// Process-wide rule evaluation mode exposed by `/outbound`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlOutbound {
    pub schema_version: u32,
    pub ok: bool,
    pub mode: OutboundMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_policy: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlOutboundRequest {
    pub mode: OutboundMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
}

/// Stable `/status` response consumed by `spike status`.
///
/// The gateway parameter supports the runtime's legacy payload type. Standalone
/// consumers normally use the concrete [`ControlStatus`] alias.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(bound(serialize = "G: Serialize", deserialize = "G: Deserialize<'de>"))]
pub struct ControlStatusPayload<G> {
    pub schema_version: u32,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    pub profile: String,
    pub loaded_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_model: Option<String>,
    pub groups: usize,
    pub leaves: usize,
    pub rules: usize,
    pub geoip_loaded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geodata: Option<ControlGeodataStatus>,
    pub dns_servers: Vec<String>,
    /// Active explicit proxy and TCP forwarding listeners.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listeners: Vec<ControlListener>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<G>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_refresh: Option<ControlProviderRefresh>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_change: Option<ControlNetworkChange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_setting: Option<ControlNetworkSetting>,
    /// The active profile captures differently from the host-managed TUN;
    /// the host applies it by restarting Enhanced Mode.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub capture_restart_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metered_mode: Option<ControlMeteredMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound: Option<ControlOutbound>,
    /// Feature snapshot captured alongside the status response.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<ControlFeature>,
}

/// Default wire status used by the standalone client.
pub type ControlStatus = ControlStatusPayload<ControlGatewayPlan>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlGeodataStatus {
    pub automatic_updates: bool,
    pub country: ControlGeodataDatabaseStatus,
    pub asn: ControlGeodataDatabaseStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlGeodataDatabaseStatus {
    pub loaded: bool,
    pub update_source_configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database_build_unix: Option<u64>,
    /// Local cache-file modification time, not the database build or download time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_modified_unix: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ControlGeodataDatabase {
    Country,
    Asn,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlGeodataUpdateRequest {
    pub database: ControlGeodataDatabase,
}

pub(crate) fn connection_schema_version() -> u32 {
    CONTROL_CONNECTION_SCHEMA_VERSION
}

pub(crate) fn default_true() -> bool {
    true
}

pub(crate) fn is_false(value: &bool) -> bool {
    !*value
}

/// One runtime feature exposed by `spike feature`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlFeature {
    pub name: String,
    pub label: String,
    pub enabled: bool,
    pub mutable: bool,
    pub available: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlFeatures {
    pub schema_version: u32,
    pub ok: bool,
    pub features: Vec<ControlFeature>,
}

/// Loaded MITM declarations and live activation state, without private CA material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlMitmState {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub profile: String,
    pub configured: bool,
    pub configured_enabled: bool,
    pub available: bool,
    pub enabled: bool,
    pub hostnames: Vec<String>,
    pub disabled_hostnames: Vec<String>,
    pub client_source_addresses: Vec<String>,
    pub skip_server_cert_verify: bool,
    pub auto_quic_block: bool,
    pub h2: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_certificate_base64: Option<String>,
}

/// Passive network environment used by `spike summary`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlNetworkSummary {
    pub schema_version: u32,
    pub ok: bool,
    pub interfaces: Vec<String>,
    pub addresses: Vec<String>,
    pub routers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    /// `allowed` or `denied` where the OS gates Wi-Fi identity behind
    /// location privacy (Windows); absent where it does not apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi_access: Option<String>,
    pub dns_servers: Vec<String>,
    pub warnings: Vec<String>,
}

/// Stable policy inventory and protocol-specific runtime diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlPolicies {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub policies: Vec<ControlPolicy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
    /// Which policy tests apply to this policy. Absent in older responses,
    /// which means every test applies.
    #[serde(default)]
    pub test_capabilities: ControlPolicyTestCapabilities,
}

/// Policy tests a client may offer for a policy. Tailscale without an exit
/// node and WireGuard without `dns-server` only reach their private networks:
/// the external IP, NAT type and bandwidth tests do not apply, and the UDP
/// relay test applies only when its target is a private tunnel address. The
/// test APIs reject an unsupported test immediately with `supported: false`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlPolicyTestCapabilities {
    pub external_ip: bool,
    pub nat_type: bool,
    pub throughput: bool,
    pub udp_relay: bool,
    /// Why some tests do not apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported_reason: Option<String>,
    /// Stable code for `unsupported_reason`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported_code: Option<String>,
}

impl Default for ControlPolicyTestCapabilities {
    fn default() -> Self {
        Self {
            external_ip: true,
            nat_type: true,
            throughput: true,
            udp_relay: true,
            unsupported_reason: None,
            unsupported_code: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlWireGuardStatus {
    /// `idle`, `starting`, `ready`, or `failed`.
    pub state: String,
    /// `direct`, `underlying_policy`, or `listen`.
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlWireGuardPeerStatus {
    /// The configured endpoint, or `dynamic` for a peer that is reached at
    /// the address it connected from.
    pub endpoint: String,
    /// `direct`, `underlying_policy`, or `listen`.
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
    /// Tailnet split DNS routes: domains whose names this policy resolves
    /// through the listed restricted nameservers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub split_dns_routes: Vec<ControlTailscaleSplitDnsRoute>,
    /// `dns-server` and Split DNS nameservers no peer, subnet route or
    /// selected exit node reaches; queries to them time out. Empty once they
    /// become reachable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreachable_dns_servers: Vec<String>,
    pub health_issues: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<ControlTailscalePeerStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// `rejected` or `expired` when the control server refused the configured
    /// auth key. It stays set until the node registers again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_warning: Option<String>,
}

/// One tailnet split DNS route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlTailscaleSplitDnsRoute {
    /// Lowercase domain without a trailing dot; it also covers subdomains.
    pub domain: String,
    /// Resolver addresses: an IP, `IP:port`, or a DNS-over-HTTPS URL. Only
    /// IP resolvers are queried by Spike.
    pub resolvers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ControlReadinessStatus {
    Ready,
    Degraded,
    NotReady,
}

/// One stable, low-cardinality runtime readiness check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlProviderRefresh {
    pub enabled: bool,
    pub policy_providers: usize,
    pub ruleset_providers: usize,
    #[serde(default)]
    pub include_providers: usize,
    #[serde(default)]
    pub script_providers: usize,
    /// Unique remote Map Local file sources.
    #[serde(default)]
    pub map_local_providers: usize,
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ControlProviderRefreshTaskStatus {
    Running,
    Succeeded,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ControlProviderRefreshItemStatus {
    Pending,
    Running,
    Succeeded,
    Failed,
    Skipped,
}

/// Outcome for one source participating in an operator refresh task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlProviderRefreshItem {
    pub provider_id: String,
    pub status: ControlProviderRefreshItemStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Stable category of `error`; see `docs/reference/error-codes.md`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// This request joined an existing refresh instead of starting a download.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub joined: bool,
}

/// One asynchronous operator-requested provider refresh.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlProviderRefreshTask {
    pub schema_version: u32,
    pub id: u64,
    pub task_namespace: String,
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
    /// Stable category of `error`; see `docs/reference/error-codes.md`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// Arguments of `error_code`'s template.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub error_args: BTreeMap<String, String>,
    /// Per-source outcome. A failed aggregate task can still contain sources
    /// that refreshed successfully before another source stopped activation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provider_results: Vec<ControlProviderRefreshItem>,
}

/// A caller-chosen identity scoped to the current runtime; changes are never echoed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ControlModuleUpdateRequest {
    pub id: String,
    pub task_namespace: String,
    pub changes: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ControlModuleUpdateStatus {
    Running,
    Succeeded,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlModuleUpdateTask {
    pub schema_version: u32,
    pub id: String,
    pub task_namespace: String,
    pub status: ControlModuleUpdateStatus,
    pub started_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Stable category of `error`; see `docs/reference/error-codes.md`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlModuleUpdateTasks {
    pub schema_version: u32,
    pub task_namespace: String,
    pub tasks: Vec<ControlModuleUpdateTask>,
}

/// One external policy-path or remote ruleset source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ControlProviderAvailability {
    Available,
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ControlProviderFreshness {
    Fresh,
    Stale,
    Unmanaged,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlProviderReference {
    #[serde(rename = "type")]
    pub type_name: String,
    /// Enabled module instance; null means the main profile.
    pub from_module: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlProvider {
    pub id: String,
    #[serde(rename = "type")]
    pub type_name: String,
    pub source: String,
    pub source_kind: String,
    /// Reference types for a rule resource: RULE-SET and/or DOMAIN-SET.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ruleset_types: Vec<String>,
    /// Paired logical references with their contributing module instances.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<ControlProviderReference>,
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
    #[serde(default)]
    pub refresh_state: ControlProviderRefreshState,
    /// Monotonic within this runtime, including same-second activations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_successful_activation_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_updated_unix: Option<u64>,
    pub update_interval_seconds: u64,
    /// The file Core reads the source from: the local file, or the cached
    /// download of a remote source. Absent while the source is missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_path: Option<String>,
    /// When this process last finished a download attempt for the source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_refresh_attempt_unix: Option<u64>,
    /// Bounded error from that attempt; absent after a successful attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_refresh_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlProviders {
    pub schema_version: u32,
    pub ok: bool,
    pub refreshing: bool,
    pub providers: Vec<ControlProvider>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlProviderRefreshRequest {
    /// When set, only this provider is force-fetched before reload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ids: Option<Vec<String>>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ControlProviderRefreshState {
    #[default]
    Idle,
    Queued,
    Downloading,
    Activating,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlTrafficTotals {
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlTrafficPeriod {
    pub started_at_unix: u64,
    pub totals: ControlTrafficTotals,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlTrafficHistoryBucket {
    pub started_at_unix: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlTrafficRank {
    pub label: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlTrafficRankings {
    pub processes: Vec<ControlTrafficRank>,
    pub devices: Vec<ControlTrafficRank>,
    pub domains: Vec<ControlTrafficRank>,
    pub policies: Vec<ControlTrafficRank>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlTrafficOverview {
    pub schema_version: u32,
    pub ok: bool,
    pub sampled_at_unix_ms: u64,
    pub session: ControlTrafficTotals,
    pub today: ControlTrafficPeriod,
    #[serde(default)]
    pub week: ControlTrafficPeriod,
    pub month: ControlTrafficPeriod,
    pub direct: ControlTrafficTotals,
    pub proxied: ControlTrafficTotals,
    pub history: Vec<ControlTrafficHistoryBucket>,
    pub rankings: ControlTrafficRankings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ControlTrafficStatPeriod {
    Today,
    ThisMonth,
    LastMonth,
}

impl ControlTrafficStatPeriod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Today => "today",
            Self::ThisMonth => "this-month",
            Self::LastMonth => "last-month",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "today" => Some(Self::Today),
            "this-month" => Some(Self::ThisMonth),
            "last-month" => Some(Self::LastMonth),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlTrafficStatRecord {
    pub host: String,
    pub policy: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlTrafficStatRecords {
    pub schema_version: u32,
    pub ok: bool,
    pub period: ControlTrafficStatPeriod,
    pub started_at_unix: u64,
    pub records: Vec<ControlTrafficStatRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlLatencyBucket {
    pub upper_bound_ms: u64,
    pub count: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlLatencyHistogram {
    pub buckets: Vec<ControlLatencyBucket>,
    pub count: u64,
    pub sum_microseconds: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlLatencyMetrics {
    pub outbound_connect: ControlLatencyHistogram,
    pub first_remote_byte: ControlLatencyHistogram,
    pub group_probe: ControlLatencyHistogram,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlSmartTcpRetransmissionMetrics {
    pub samples_total: u64,
    pub retransmitted_segments_total: u64,
    pub segments_out_total: u64,
    pub unsupported_platform_total: u64,
    pub unsupported_transport_total: u64,
    pub sampling_errors_total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlEventMetrics {
    pub sequence: u64,
    pub retained: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlGroupTestTaskMetrics {
    pub queued: usize,
    pub running: usize,
    pub completed: usize,
    pub cancelled: usize,
    pub failed: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlIpRewriteMetrics {
    pub reflect_packets_total: u64,
    pub reject_packets_total: u64,
    pub drop_packets_total: u64,
    pub response_drops_total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlMetrics {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub started_at_unix: u64,
    pub uptime_seconds: u64,
    pub connections: ControlConnectionMetrics,
    #[serde(default)]
    pub traffic: ControlTrafficMetrics,
    /// Process-local policy totals, including active connections, sorted by label.
    #[serde(default)]
    pub policy_traffic_totals: Vec<ControlTrafficRank>,
    #[serde(default)]
    pub ip_rewrite: ControlIpRewriteMetrics,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlPerformance {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub uptime_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resident_bytes: Option<u64>,
    /// Memory charged to the process: the physical footprint on macOS, the
    /// private working set on Windows and the resident set elsewhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_footprint_bytes: Option<u64>,
    pub active_connections: usize,
    pub dns_cache_entries: usize,
    pub virtual_ip_entries: usize,
    pub temporary_rule_entries: usize,
}

/// Stable successful `/reload` response consumed by `spike reload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlReloadChange {
    pub field: String,
    pub before: String,
    pub after: String,
}

/// Stable result returned by `POST /reload/preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
///
/// `code` is a catalog code (see `docs/reference/error-codes.md`) when the
/// failure is a known profile error, else the generic `invalid_candidate`.
/// `message` is the English template rendered with `args`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlReloadIssue {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub args: BTreeMap<String, String>,
}

/// Per-member protocol metadata for group cards (UI labels like `Trojan / UDP`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
    /// The member is marked avoided; this automatic group skips it while
    /// another member is usable.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub avoided: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlGroup {
    pub name: String,
    pub kind: String,
    pub members: Vec<String>,
    /// Parallel metadata for [`members`], same order. Additive; older clients ignore it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_info: Vec<ControlGroupMemberInfo>,
    #[serde(default)]
    pub hidden: bool,
    /// Optional display category declared by the profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlGroups {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub groups: Vec<ControlGroup>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlSmartGroup {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub most_used: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_selected: Option<String>,
    pub site_records: usize,
    pub members: Vec<ControlSmartMember>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
    /// `linux-tcp-info`, `macos-tcp-connection-info`, `windows-tcp-info`, an
    /// explicit unsupported state, or `not-observed`.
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlActiveRetest {
    pub examined: usize,
    pub pending: usize,
    pub unaffected: usize,
    pub unchanged: usize,
    pub kill_requested: usize,
    pub indeterminate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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

/// Policies automatic groups skip while another member is usable. The set is
/// runtime-only: it survives reloads and clears when the core restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlPolicyAvoidance {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    /// Canonical policy names, sorted.
    pub policies: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum ControlPolicyAvoidanceAction {
    Add,
    Remove,
    Clear,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ControlPolicyAvoidanceRequest {
    pub action: ControlPolicyAvoidanceAction,
    /// Policy names for `add` and `remove`; ignored by `clear`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policies: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlGroupTestResult {
    pub member: String,
    /// Membership paths for this effective transport, each ending in `member`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub underlying: Option<String>,
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
    /// Stable category of `error`; see `docs/reference/error-codes.md`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tested_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_latency_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_error: Option<String>,
    /// Stable category of `udp_error`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_error_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlGroupTest {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub group: String,
    pub results: Vec<ControlGroupTestResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ControlGroupTestTaskStatus {
    Queued,
    Running,
    Completed,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
    /// Stable category of `error`; see `docs/reference/error-codes.md`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ControlThroughputDirection {
    Download,
    Upload,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
    /// Stable category of `error`; see `docs/reference/error-codes.md`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlThroughputTestTasks {
    pub schema_version: u32,
    pub ok: bool,
    pub tasks: Vec<ControlThroughputTestTask>,
}

#[cfg(test)]
mod tests;
