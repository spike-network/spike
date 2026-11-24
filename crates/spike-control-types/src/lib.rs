//! Versioned, transport-independent Control API wire contracts.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::IpAddr;

pub mod error;
#[cfg(feature = "schema")]
pub mod schema;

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

fn connection_schema_version() -> u32 {
    CONTROL_CONNECTION_SCHEMA_VERSION
}

fn default_true() -> bool {
    true
}

fn is_false(value: &bool) -> bool {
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
    /// Stable category of `error`; see `docs/reference/error-codes.md`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_reason: Option<String>,
    pub started_unix_ms: u128,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u128>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub kill_requested: bool,
    /// True once a rewrite, map-local rule or script changed a request or
    /// response carried by this connection.
    #[serde(default, skip_serializing_if = "is_false")]
    pub modified: bool,
    #[serde(default)]
    pub upload_bytes: u64,
    #[serde(default)]
    pub download_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ControlProcessMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<ControlClientMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<ControlConnectionHttp>,
    /// First-byte classification for transparent TCP (`HTTPS`, `HTTP`, `TCP`)
    /// or the first datagram of a transparent/SOCKS5 UDP flow (`STUN`, `QUIC`).
    /// Unclassified UDP sessions omit this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// Application protocol recognized from the first bytes either side sends,
    /// such as `SSH` or `IMAP`, for display only. Rules match `protocol`; flows
    /// without an exact signature omit this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_trace: Option<ControlConnectionDecisionTrace>,
    /// Bounded lifecycle observations, in monotonic elapsed-time order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub timeline: Vec<ControlConnectionEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlConnectionEvent {
    pub elapsed_us: u128,
    pub category: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_us: Option<u128>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlConnectionHttp {
    pub method: String,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "setting", rename_all = "snake_case")]
pub enum ControlHttpCaptureEdit {
    MemoryFilter { filter: ControlHttpCaptureFilter },
    CaptureFilter { filter: ControlHttpCaptureFilter },
    AutoMitmHostnames { hostnames: Vec<String> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlHttpCaptureSettings {
    pub enabled: bool,
    pub capture_bodies: bool,
    pub auto_mitm: bool,
    pub time_limit_seconds: u64,
    pub size_limit_bytes: u64,
    pub request_limit: usize,
    pub memory_summary_limit: usize,
    #[serde(default)]
    pub memory_filter: ControlHttpCaptureFilter,
    #[serde(default)]
    pub capture_filter: ControlHttpCaptureFilter,
    #[serde(default = "default_capture_mitm_hostnames")]
    pub auto_mitm_hostnames: Vec<String>,
    #[serde(default = "default_true")]
    pub merge_system_processes: bool,
    #[serde(default = "default_true")]
    pub merge_application_processes: bool,
}

impl Default for ControlHttpCaptureSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            capture_bodies: true,
            auto_mitm: true,
            time_limit_seconds: 10 * 60,
            size_limit_bytes: 500 * 1024 * 1024,
            request_limit: 500,
            memory_summary_limit: 50,
            memory_filter: ControlHttpCaptureFilter::default(),
            capture_filter: ControlHttpCaptureFilter::default(),
            auto_mitm_hostnames: default_capture_mitm_hostnames(),
            merge_system_processes: true,
            merge_application_processes: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ControlHttpCaptureFilterMode {
    #[default]
    None,
    Wildcard,
    Include,
    Exclude,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlHttpCaptureFilter {
    #[serde(default = "default_true")]
    pub hide_crash_reporters: bool,
    #[serde(default)]
    pub hide_udp: bool,
    #[serde(default)]
    pub only_http: bool,
    #[serde(default)]
    pub hide_apple: bool,
    #[serde(default)]
    pub mode: ControlHttpCaptureFilterMode,
    #[serde(default)]
    pub keywords: Vec<String>,
}

impl Default for ControlHttpCaptureFilter {
    fn default() -> Self {
        Self {
            hide_crash_reporters: true,
            hide_udp: false,
            only_http: false,
            hide_apple: false,
            mode: ControlHttpCaptureFilterMode::None,
            keywords: Vec::new(),
        }
    }
}

fn default_capture_mitm_hostnames() -> Vec<String> {
    [
        "-*icloud*",
        "-*.mzstatic.com",
        "-*.facebook.com",
        "-*.instagram.com",
        "-*.twitter.com",
        "-*dropbox*",
        "-*apple*",
        "-<ip-address>",
        "*",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlHttpCaptureHeader {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlHttpCaptureRecord {
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_session: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<u64>,
    pub started_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_unix_ms: Option<u64>,
    pub method: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Stable category of `error`; see `docs/reference/error-codes.md`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub request_headers: Vec<ControlHttpCaptureHeader>,
    pub response_headers: Vec<ControlHttpCaptureHeader>,
    /// Trailer fields that followed the response body, as sent to the client.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_trailers: Vec<ControlHttpCaptureHeader>,
    pub request_body_bytes: u64,
    pub response_body_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_body_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_body_base64: Option<String>,
    pub request_body_truncated: bool,
    pub response_body_truncated: bool,
    /// Whether a URL or header rewrite, body rewrite, mock or map-local rule,
    /// or script changed the request or produced or changed the response.
    #[serde(default)]
    pub modified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ControlProcessMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<ControlClientMetadata>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlHttpCaptureStatus {
    pub schema_version: u32,
    pub ok: bool,
    pub settings: ControlHttpCaptureSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
    pub captured_requests: usize,
    pub captured_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlHttpCaptureRecords {
    pub schema_version: u32,
    pub ok: bool,
    pub sequence: u64,
    pub records: Vec<ControlHttpCaptureRecord>,
}

/// Changes to the summary list that `ControlHttpCaptureRecords` returns
/// without a page cursor, relative to a cursor from an earlier response.
///
/// Applying `removed_ids` and then upserting `records` by id to the list a
/// client built from earlier responses yields the current summary list.
/// When `reset` is true the client must discard its list instead: `records`
/// is then the complete current list and `removed_ids` is empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlHttpCaptureChanges {
    pub schema_version: u32,
    pub ok: bool,
    /// Opaque cursor to pass back as `since`; it names this store instance
    /// and `revision`.
    pub cursor: String,
    /// Store revision this response reflects. It only increases within one
    /// store instance.
    pub revision: u64,
    /// The cursor was missing, malformed, from another store instance, or
    /// older than the retained change history (for example across a clear).
    pub reset: bool,
    /// Summaries added or changed after the cursor, in ascending id order.
    pub records: Vec<ControlHttpCaptureRecord>,
    /// Ids that left the summary list after the cursor.
    pub removed_ids: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlConnectionDecisionTrace {
    pub rule: String,
    /// Operand captured from the matched rule, not a lookup in the current profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_value: Option<String>,
    /// Sub-rules of a matched AND/OR rule that took part in the match.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_sub_rules: Vec<String>,
    pub rule_policy: String,
    pub pre_matching: bool,
    pub dns: ControlConnectionDnsDecision,
    pub route: ControlConnectionRouteDecision,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlConnectionDnsDecision {
    pub mode: String,
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlConnectionRouteDecision {
    pub policy_chain: Vec<String>,
    pub node: Option<String>,
    pub group_steps: Vec<ControlConnectionGroupStep>,
    pub underlying_chain: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlConnectionGroupStep {
    pub group: String,
    pub selected: String,
    pub stage: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manual: Option<bool>,
}

impl ControlConnectionRouteDecision {
    pub fn from_policy_chain(policy_chain: Vec<String>, node: Option<String>) -> Self {
        let node_index = node
            .as_ref()
            .and_then(|node| policy_chain.iter().position(|policy| policy == node));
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlDevice {
    pub mac_address: String,
    pub name: String,
    /// `profile` or `override`.
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlDevices {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub devices: Vec<ControlDevice>,
}

/// Live and recent connections aggregated by the local process that opened them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlProcess {
    /// Process name, else executable path, else `Unknown`.
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Distinct PIDs seen, ascending.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pids: Vec<u32>,
    pub active_connections: u64,
    pub total_connections: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub last_started_unix_ms: u128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlProcesses {
    pub schema_version: u32,
    pub ok: bool,
    pub sequence: u64,
    pub processes: Vec<ControlProcess>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlConnections {
    #[serde(default = "connection_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_true")]
    pub ok: bool,
    #[serde(default)]
    pub sequence: u64,
    pub live: Vec<ControlConnection>,
    pub recent: Vec<ControlConnection>,
    /// Pass back as `recent_after` to receive only newly finished connections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recent_cursor: Option<String>,
    /// Full recent order when `recent` holds only connections finished after
    /// the requested cursor; absent when `recent` is complete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recent_ids: Option<Vec<u64>>,
}

/// Traffic counters of one live connection. They change without a metadata
/// revision, so `ControlConnectionsChanges` lists them for every live
/// connection instead of re-sending whole records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlConnectionLiveStat {
    pub id: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub duration_ms: u64,
    pub modified: bool,
}

/// Changes to the `ControlConnections` lists relative to a cursor from an
/// earlier `ControlConnectionsChanges` response.
///
/// To apply a response: drop `removed_live_ids` from the live map, upsert
/// `live` by id, then overwrite the counters of every connection named in
/// `live_stats`. Rebuild the recent list from `recent_ids`, taking records
/// from `recent` or from those already held. When `reset` is true, discard
/// everything held first: `live` and `recent` are then complete and
/// `removed_live_ids` is empty. Send `cursor` back as `since` next time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlConnectionsChanges {
    pub schema_version: u32,
    pub ok: bool,
    /// Opaque cursor naming the connection log instance, `revision`, the
    /// number of finished connections and the memory filter in force.
    pub cursor: String,
    /// Connection state revision this response reflects. It only increases
    /// within one connection log instance and equals `sequence` in
    /// `ControlConnections` and `revision` in `ControlConnectionsSummary`.
    pub revision: u64,
    /// The cursor was missing, malformed, from another instance, issued under
    /// a different memory filter, or older than the retained removal history.
    pub reset: bool,
    /// Live connections added or changed after the cursor, ascending id.
    pub live: Vec<ControlConnection>,
    /// Live ids that ended, or stopped passing the memory filter, after the
    /// cursor.
    pub removed_live_ids: Vec<u64>,
    /// Current counters of every visible live connection, ascending id.
    pub live_stats: Vec<ControlConnectionLiveStat>,
    /// Connections finished after the cursor, newest first. Finished records
    /// never change.
    pub recent: Vec<ControlConnection>,
    /// The complete recent order, newest first; ids missing here have left
    /// the recent list.
    pub recent_ids: Vec<u64>,
}

/// Connection counters that are cheap to read often. Counts cover every
/// connection, whatever the HTTP capture memory filter hides in lists.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlConnectionsSummary {
    pub schema_version: u32,
    pub ok: bool,
    /// Connection state revision; compare with `revision` of the last
    /// applied `ControlConnectionsChanges` to know whether a fetch is needed.
    pub revision: u64,
    pub live: usize,
    /// Finished connections held in the recent list, before filtering.
    pub recent: usize,
    pub started_total: u64,
    pub finished_total: u64,
    pub succeeded_total: u64,
    pub failed_total: u64,
    pub kill_requests_total: u64,
    pub active_upload_bytes: u64,
    pub active_download_bytes: u64,
    pub upload_bytes_per_second: u64,
    pub download_bytes_per_second: u64,
}

/// HTTP capture state that is cheap to read often.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlHttpCaptureSummary {
    pub enabled: bool,
    /// Store revision; equals `revision` of `ControlHttpCaptureChanges`.
    pub revision: u64,
    /// Pass as `since` to the changes feed to continue from this revision.
    pub cursor: String,
    pub captured_requests: usize,
    pub captured_bytes: u64,
}

/// One cheap call that tells a front end which of its views are stale.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlRefreshSummary {
    pub schema_version: u32,
    pub ok: bool,
    /// Runtime configuration revision, as in `ControlMetrics`.
    pub runtime_revision: u64,
    pub event_namespace: String,
    /// Latest event sequence; the stream resumes from it.
    pub event_sequence: u64,
    pub connections: ControlConnectionsSummary,
    pub http_capture: ControlHttpCaptureSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlConnectionKill {
    pub schema_version: u32,
    pub ok: bool,
    pub id: u64,
    pub already_requested: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlDnsStep {
    pub stage: String,
    pub status: String,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlDnsQuery {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub name: String,
    pub qtype: String,
    pub mode: String,
    pub source: String,
    pub cached: bool,
    #[serde(default)]
    pub elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    pub addresses: Vec<String>,
    pub steps: Vec<ControlDnsStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlDnsFlush {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub cache_entries_removed: usize,
    pub fake_ip_entries_removed: usize,
    #[serde(default)]
    pub real_ip_mappings_removed: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlGeoIpLookupRequest {
    pub ip: IpAddr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlGeoIpLookup {
    pub schema_version: u32,
    pub ok: bool,
    pub ip: IpAddr,
    pub database_loaded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database_build_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn_database_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn_database_build_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
}

/// Input accepted by the versioned runtime route explanation endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
    pub tls_sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_cgroup: Option<String>,
}

/// Normalized request context returned with every route explanation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
    pub tls_sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_cgroup: Option<String>,
}

/// The ordered rule selected by the active router.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlMatchedRule {
    /// Stable runtime label, matching the data-plane log convention.
    pub id: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temporary_rule_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_ip: Option<IpAddr>,
    /// Where the matched profile rule comes from; absent for temporary and
    /// default matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<ControlRuleSource>,
}

/// The `[Rule]` line that produced a matched rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlRuleSource {
    /// `profile` for the profile or its includes, `module` for a module.
    pub kind: String,
    /// Module instance name when `kind` is `module`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// Profile or include file holding the line, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub line: usize,
    /// RULE-SET / DOMAIN-SET entries that led to the match, innermost first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sets: Vec<ControlRuleSetMatch>,
}

/// The entry that matched inside one RULE-SET or DOMAIN-SET.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlRuleSetMatch {
    /// `RULE-SET` or `DOMAIN-SET`.
    #[serde(rename = "type")]
    pub set_type: String,
    /// Set reference: built-in name, URL, inline `[Ruleset]` name, or path.
    pub source: String,
    /// Line of `entry` inside the set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// The set line as written, without the inherited policy.
    pub entry: String,
}

/// One policy-group decision made while previewing the current route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlRouteExplanation {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub context: ControlRouteContext,
    pub matched_rule: ControlMatchedRule,
    pub rule_policy: String,
    pub resolution: ControlRouteResolution,
}

/// A single HTTP HEAD through a named policy or the active rule system.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlHttpProbeRequest {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlHttpProbe {
    pub schema_version: u32,
    pub ok: bool,
    pub url: String,
    pub policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<ControlMatchedRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    pub headers: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Stable category of `error`; see `docs/reference/error-codes.md`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlRuleUsageEntry {
    pub id: String,
    pub rule: String,
    pub hits: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temporary_rule_id: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlRuleUsage {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub temporary_generation: u64,
    pub offset: usize,
    pub total: usize,
    pub rules: Vec<ControlRuleUsageEntry>,
}

/// One active profile `[Rule]` declaration with hits over its expanded rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlRuleDeclaration {
    pub rule: String,
    pub rule_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    pub line: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Flags and parameters after the policy, in source order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modifiers: Vec<String>,
    pub expanded_rules: usize,
    pub hits: u64,
}

/// Active rules in matching order: temporary rules precede declarations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlRuleDeclarations {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub temporary_generation: u64,
    pub temporary_rules: Vec<ControlRuleUsageEntry>,
    pub rules: Vec<ControlRuleDeclaration>,
}

/// A bounded benchmark of the active rule matcher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlRuleMatchingBenchmarkRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub port: u16,
    pub iterations: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlRuleMatchingBenchmark {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub port: u16,
    pub requested_iterations: u32,
    pub iterations: u32,
    pub elapsed_ns: u64,
    pub average_ns: u64,
    pub minimum_ns: u64,
    pub maximum_ns: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlVirtualIpLookupRequest {
    pub query: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlVirtualIpEntry {
    pub domain: String,
    pub address: IpAddr,
    pub expires_in_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlVirtualIpLookup {
    pub schema_version: u32,
    pub ok: bool,
    pub revision: u64,
    pub query: String,
    pub enabled: bool,
    pub entries: Vec<ControlVirtualIpEntry>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlEvent {
    #[serde(default)]
    pub event_namespace: String,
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlEventAction {
    pub target: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlEvents {
    #[serde(default)]
    pub event_namespace: String,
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlLogEntry {
    #[serde(default)]
    pub event_namespace: String,
    pub sequence: u64,
    pub occurred_at_unix_ms: u64,
    pub level: String,
    pub target: String,
    pub message: String,
    pub fields: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlLogs {
    #[serde(default)]
    pub event_namespace: String,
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

/// Embedded-runtime response types: the shapes `spike-ffi` answers for host
/// requests that have no HTTP Control API counterpart. They are not part of
/// the published schema.
///
/// `profiles` response: names of the installed profiles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlProfiles {
    pub profiles: Vec<String>,
}

/// `snapshot` response: the pieces a host needs for a full refresh, read
/// together so they describe one moment.
///
/// The gateway parameter is the same one [`ControlStatusPayload`] takes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(bound(serialize = "G: Serialize", deserialize = "G: Deserialize<'de>"))]
pub struct ControlSnapshot<G = ControlGatewayPlan> {
    pub status: ControlStatusPayload<G>,
    pub readiness: ControlReadiness,
    pub metrics: ControlMetrics,
    pub groups: ControlGroups,
    pub profiles: Vec<String>,
    pub connections: ControlConnections,
    pub events: ControlEvents,
    pub logs: ControlLogs,
}

/// `dns_delay` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlDnsDelay {
    pub delay_ms: u64,
}

/// `system_proxy_bypass` response: the system proxy settings of the loaded profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlSystemProxyBypass {
    pub domains: Vec<String>,
    pub set_system_socks_proxy: bool,
    pub exclude_simple_hostnames: bool,
}

/// `set_feature` response: the state the feature ended up in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlFeatureUpdate {
    pub ok: bool,
    pub name: String,
    pub enabled: bool,
}

/// `host-feature.request` event data: Core asks the host to switch a feature
/// it owns and waits for `complete_host_feature_request`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlHostFeatureRequest {
    pub id: u64,
    pub name: String,
    pub enabled: bool,
}

/// `inspect_editor_tailscale_pending_count` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlTailscalePendingCount {
    pub count: usize,
}

/// `discard_unpublished_editor_tailscale_publication` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlTailscalePublicationDiscard {
    pub discarded: bool,
}

/// `prefetch_profile_includes` response: whether there were remote includes to fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlProfilePrefetch {
    pub prefetched: bool,
}

/// `modules` response. Entries stay opaque: installed and local modules are
/// built by different producers and carry parsed module metadata that hosts
/// read key by key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlModuleInventory {
    pub ok: bool,
    pub enabled: Vec<String>,
    pub available: Vec<String>,
    pub modules: Vec<Value>,
    pub declarations_inspected: bool,
    pub profile_path: std::path::PathBuf,
}

/// Names of one named section (`read_profile_named_section_names` and its
/// cached form). `items` carries per-name origin details and stays opaque.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlNamedSectionNames {
    /// `loaded` for the running snapshot, `cached` for downloaded sources.
    pub kind: String,
    pub profile_path: std::path::PathBuf,
    pub revision: Option<u64>,
    pub binding: Option<String>,
    pub section: String,
    pub names: Vec<String>,
    #[serde(default)]
    pub items: Value,
}

/// `dns_cache` response: cached answers plus the record table Core builds from
/// local host mappings, system entries and the cache itself. Core always sends
/// both tables; decoding tolerates a missing one so a host can still read an
/// older cache-only dump.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlDnsCache {
    #[serde(default, rename = "dnsCache")]
    pub cache: Vec<ControlDnsCacheEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub records: Option<Vec<ControlDnsRecord>>,
}

/// A cached answer and the seconds left before Core drops it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlDnsCacheEntry {
    pub domain: String,
    #[serde(default)]
    pub address: Vec<String>,
    #[serde(default)]
    pub expires: u64,
}

/// One row of the DNS record table; `kind` is `local`, `system` or `dynamic`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlDnsRecord {
    pub kind: String,
    pub domain: String,
    #[serde(default)]
    pub value: Vec<String>,
    pub server: Option<String>,
    pub interface: Option<String>,
    pub comment: Option<String>,
    /// Seconds left before the answer expires; absent for static records.
    pub expires: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_reference_metadata_is_optional_and_preserves_pairs() {
        let mut provider: ControlProvider = serde_json::from_value(serde_json::json!({
            "id": "ruleset-example", "type": "ruleset",
            "source": "https://sets.example.test/shared.list", "source_kind": "remote",
            "status": "ready", "update_interval_seconds": 3600
        }))
        .unwrap();
        assert!(provider.references.is_empty());
        assert!(
            serde_json::to_value(&provider)
                .unwrap()
                .get("references")
                .is_none()
        );
        provider.references = vec![
            ControlProviderReference {
                type_name: "ruleset".into(),
                from_module: None,
            },
            ControlProviderReference {
                type_name: "domainset".into(),
                from_module: Some("Alpha".into()),
            },
        ];
        let encoded = serde_json::to_value(&provider).unwrap();
        assert_eq!(
            encoded["references"],
            serde_json::json!([
                {"type": "ruleset", "from_module": null},
                {"type": "domainset", "from_module": "Alpha"}
            ])
        );
        assert_eq!(
            serde_json::from_value::<ControlProvider>(encoded).unwrap(),
            provider
        );
    }

    #[test]
    fn connection_rule_value_is_optional_and_round_trips() {
        let legacy = serde_json::json!({
            "rule": "DOMAIN-SUFFIX#7",
            "rule_policy": "DIRECT",
            "pre_matching": false,
            "dns": { "mode": "remote", "addresses": [] },
            "route": { "policy_chain": ["DIRECT"], "node": null,
                       "group_steps": [], "underlying_chain": [] }
        });
        let mut trace: ControlConnectionDecisionTrace = serde_json::from_value(legacy).unwrap();
        assert!(trace.rule_value.is_none());
        assert!(
            serde_json::to_value(&trace)
                .unwrap()
                .get("rule_value")
                .is_none()
        );
        trace.rule_value = Some("example.test".into());
        let encoded = serde_json::to_value(&trace).unwrap();
        assert_eq!(encoded["rule"], "DOMAIN-SUFFIX#7");
        assert_eq!(encoded["rule_value"], "example.test");
        assert_eq!(
            serde_json::from_value::<ControlConnectionDecisionTrace>(encoded).unwrap(),
            trace
        );
    }

    #[test]
    fn serializes_wire_enums_with_stable_values() {
        assert_eq!(
            serde_json::to_string(&OutboundMode::Direct).unwrap(),
            "\"direct\""
        );
        assert_eq!(
            serde_json::to_string(&OutboundMode::Global).unwrap(),
            "\"global\""
        );
        assert_eq!(
            serde_json::to_string(&GatewayClientRestriction::Unrestricted).unwrap(),
            "\"unrestricted\""
        );
        assert_eq!(OutboundMode::Rule.as_str(), "rule");
        assert_eq!(GatewayClientRestriction::Lan.as_str(), "lan");
    }

    #[test]
    fn decodes_status_with_nested_gateway_and_omitted_optional_fields() {
        let value = serde_json::json!({
            "schema_version": CONTROL_STATUS_SCHEMA_VERSION,
            "ok": true,
            "profile": "profile.conf",
            "loaded_at_unix": 123,
            "groups": 2,
            "leaves": 3,
            "rules": 4,
            "geoip_loaded": false,
            "dns_servers": ["198.51.100.53"],
            "gateway": {
                "forwarding_enabled": true,
                "interfaces": ["eth0"],
                "restricted_to_lan": true,
                "client_restriction": "lan",
                "client_cidrs": ["192.0.2.0/24"]
            }
        });
        let status: ControlStatus = serde_json::from_value(value).unwrap();
        assert_eq!(
            status.gateway.as_ref().unwrap().client_restriction,
            GatewayClientRestriction::Lan
        );
        assert!(status.revision.is_none());
        assert!(status.geodata.is_none());
        assert!(status.listeners.is_empty());
        assert!(status.features.is_empty());

        let explicit: ControlStatusPayload<ControlGatewayPlan> = status;
        assert_eq!(explicit.profile, "profile.conf");
    }

    #[test]
    fn geodata_update_request_has_an_explicit_database_target() {
        for (name, database) in [
            ("country", ControlGeodataDatabase::Country),
            ("asn", ControlGeodataDatabase::Asn),
        ] {
            let value = serde_json::json!({ "database": name });
            let request: ControlGeodataUpdateRequest =
                serde_json::from_value(value.clone()).unwrap();
            assert_eq!(request.database, database);
            assert_eq!(serde_json::to_value(request).unwrap(), value);
        }
        for value in [
            serde_json::json!({}),
            serde_json::json!({ "database": "all" }),
        ] {
            assert!(serde_json::from_value::<ControlGeodataUpdateRequest>(value).is_err());
        }
        assert_eq!(
            ControlApiInfo::current().features.get("geodata_update"),
            Some(&1)
        );
    }

    #[test]
    fn geodata_status_roundtrips_distinct_optional_timestamps() {
        let value = serde_json::json!({
            "automatic_updates": false,
            "country": {
                "loaded": true,
                "update_source_configured": true,
                "database_type": "GeoLite2-Country",
                "database_build_unix": 123,
                "cache_modified_unix": 456
            },
            "asn": { "loaded": false, "update_source_configured": false }
        });
        let status: ControlGeodataStatus = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(status.country.database_build_unix, Some(123));
        assert_eq!(status.country.cache_modified_unix, Some(456));
        assert!(status.asn.database_type.is_none());
        assert!(status.asn.database_build_unix.is_none());
        assert!(status.asn.cache_modified_unix.is_none());
        assert_eq!(serde_json::to_value(status).unwrap(), value);
    }

    #[test]
    fn applies_legacy_connection_defaults_when_fields_are_omitted() {
        let connections: ControlConnections =
            serde_json::from_value(serde_json::json!({ "live": [], "recent": [] })).unwrap();
        assert_eq!(
            connections.schema_version,
            CONTROL_CONNECTION_SCHEMA_VERSION
        );
        assert!(connections.ok);
        assert_eq!(connections.sequence, 0);
    }

    #[test]
    fn decodes_dns_query_without_timing_fields() {
        let query: ControlDnsQuery = serde_json::from_value(serde_json::json!({
            "schema_version": CONTROL_DNS_SCHEMA_VERSION,
            "ok": true,
            "revision": 1,
            "name": "example.test",
            "qtype": "A",
            "mode": "real",
            "source": "cache",
            "cached": true,
            "addresses": ["203.0.113.10"],
            "steps": []
        }))
        .unwrap();
        assert_eq!(query.elapsed_ms, 0);
        assert_eq!(query.cache_ttl_secs, None);
        assert_eq!(query.server, None);
    }

    #[test]
    fn route_explanation_request_keeps_new_metadata_optional() {
        let request: ControlRouteExplainRequest = serde_json::from_value(serde_json::json!({
            "host": "example.test",
            "port": 443,
            "protocol": "HTTPS"
        }))
        .unwrap();
        assert!(request.tls_sni.is_none());
        assert!(request.http_host.is_none());
        assert!(request.source_mac.is_none());
        assert!(request.source_device.is_none());
        let encoded = serde_json::to_value(request).unwrap();
        assert!(encoded.get("tls_sni").is_none());
        assert!(encoded.get("source_mac").is_none());
    }

    #[test]
    fn status_error_codes_round_trip_and_stay_optional() {
        let legacy = serde_json::json!({
            "member": "Node-A",
            "ok": false,
            "latency_ms": null,
            "error": "probe timeout",
            "udp_error": "UDP probe timeout"
        });
        let result: ControlGroupTestResult = serde_json::from_value(legacy.clone()).unwrap();
        assert_eq!(result.error_code, None);
        assert_eq!(result.udp_error_code, None);
        assert_eq!(serde_json::to_value(&result).unwrap(), legacy);

        let mut coded = legacy;
        coded["error_code"] = "net.timeout".into();
        coded["udp_error_code"] = "net.timeout".into();
        let result: ControlGroupTestResult = serde_json::from_value(coded.clone()).unwrap();
        assert_eq!(result.error_code.as_deref(), Some("net.timeout"));
        assert_eq!(serde_json::to_value(&result).unwrap(), coded);

        let task = serde_json::json!({
            "schema_version": 1,
            "id": 3,
            "task_namespace": "mock-namespace",
            "status": "failed",
            "started_at_unix_ms": 1,
            "error": "2 external resource(s) did not update",
            "error_code": "provider_refresh.incomplete",
            "error_args": {"count": "2"}
        });
        let decoded: ControlProviderRefreshTask = serde_json::from_value(task.clone()).unwrap();
        assert_eq!(decoded.error_args["count"], "2");
        assert_eq!(serde_json::to_value(&decoded).unwrap(), task);
        let mut plain = task;
        plain.as_object_mut().unwrap().remove("error_code");
        plain.as_object_mut().unwrap().remove("error_args");
        let decoded: ControlProviderRefreshTask = serde_json::from_value(plain.clone()).unwrap();
        assert!(decoded.error_code.is_none() && decoded.error_args.is_empty());
        assert_eq!(serde_json::to_value(&decoded).unwrap(), plain);

        let capabilities = ControlPolicyTestCapabilities::default();
        let encoded = serde_json::to_value(&capabilities).unwrap();
        assert!(encoded.get("unsupported_code").is_none());
        let issue: ControlReloadIssue = serde_json::from_value(
            serde_json::json!({"code": "invalid_candidate", "message": "m"}),
        )
        .unwrap();
        assert!(issue.args.is_empty());
        assert!(serde_json::to_value(&issue).unwrap().get("args").is_none());
    }

    #[test]
    fn embedded_response_types_keep_the_wire_shape() {
        use serde_json::json;
        fn same<T: Serialize + serde::de::DeserializeOwned>(wire: Value) {
            let typed: T = serde_json::from_value(wire.clone()).unwrap();
            assert_eq!(serde_json::to_value(&typed).unwrap(), wire);
        }
        same::<ControlProfiles>(json!({"profiles": ["a.conf", "b.conf"]}));
        same::<ControlDnsDelay>(json!({"delay_ms": 12}));
        same::<ControlSystemProxyBypass>(json!({
            "domains": ["*.example.test"],
            "set_system_socks_proxy": true,
            "exclude_simple_hostnames": false,
        }));
        same::<ControlFeatureUpdate>(json!({"ok": true, "name": "mitm", "enabled": false}));
        same::<ControlHostFeatureRequest>(
            json!({"id": 3, "name": "system_proxy", "enabled": true}),
        );
        same::<ControlTailscalePendingCount>(json!({"count": 2}));
        same::<ControlTailscalePublicationDiscard>(json!({"discarded": true}));
        same::<ControlProfilePrefetch>(json!({"prefetched": false}));
        same::<ControlModuleInventory>(json!({
            "ok": true, "enabled": ["m"], "available": ["m"],
            "modules": [{"name": "m", "source": "installed"}],
            "declarations_inspected": true, "profile_path": "/profiles/a.conf",
        }));
        same::<ControlNamedSectionNames>(json!({
            "kind": "loaded", "profile_path": "/profiles/a.conf", "revision": 4,
            "binding": null, "section": "Tailscale", "names": ["Mock"], "items": [],
        }));
        same::<ControlDnsCache>(json!({
            "dnsCache": [{"domain": "mock.example.test", "address": ["192.0.2.1"], "expires": 60}],
            "records": [{
                "kind": "dynamic", "domain": "mock.example.test", "value": ["192.0.2.1"],
                "server": "192.0.2.53", "interface": null, "comment": null, "expires": 60,
            }],
        }));
        same::<ControlDnsCache>(json!({"dnsCache": []}));
    }
}
