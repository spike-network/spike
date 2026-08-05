//! Minimal data-plane: mixed inbound + rule match + basic outbounds.

mod anytls;
mod auth;
mod brutal;
mod capture;
mod compat;
mod control;
mod control_client;
mod control_socket;
mod directories;
mod dns;
mod doctor;
mod effective;
mod engine;
mod etc_hosts;
mod events;
mod gateway;
mod gecko;
mod general;
mod geoip;
mod group;
mod group_test_tasks;
mod h2_connect;
pub(crate) mod hysteria2;
mod inbound;
mod limits;
mod linux_route;
mod linux_tproxy;
mod listen;
mod mtproto;
mod outbound;
mod policy;
mod policy_path;
mod port_hopping;
mod provider_refresh;
mod proxy_headers;
mod quinn_datagram;
mod readiness;
mod remote_cache;
mod remote_include;
mod router;
mod salamander;
mod simple_obfs;
mod snell;
mod ss;
mod state;
mod stats;
mod stream;
mod tproxy;
mod tproxy_udp;
mod trojan;
mod tuic;
mod tun;
mod tun_tcp;
mod tun_udp;
pub(crate) mod udp_relay;
mod udp_session_table;
mod vmess;
mod ws;

pub use auth::ProxyAuth;
pub use capture::{
    CAPTURE_PLAN_SCHEMA_VERSION, CaptureGatewayPlan, CaptureIpv4Plan, CaptureIpv6Mode,
    CaptureIpv6Plan, CaptureNetworkScope, CapturePlan, CapturePlanIssue, CapturePlanReport,
};
pub use compat::{
    COMPAT_REPORT_SCHEMA_VERSION, CapabilityCategory, CapabilityFinding, CapabilityInventoryEntry,
    CapabilityStatus, CapabilitySummary, CompatReport, capability_inventory, capability_registry,
    compat_report,
};
pub use control_client::{
    CONTROL_CONNECTION_SCHEMA_VERSION, CONTROL_DNS_SCHEMA_VERSION, CONTROL_EVENT_SCHEMA_VERSION,
    CONTROL_GROUP_SCHEMA_VERSION, CONTROL_GROUP_TEST_TASK_SCHEMA_VERSION,
    CONTROL_METRICS_SCHEMA_VERSION, CONTROL_PROVIDER_REFRESH_SCHEMA_VERSION,
    CONTROL_PROVIDERS_SCHEMA_VERSION, CONTROL_READINESS_SCHEMA_VERSION,
    CONTROL_RELOAD_PREVIEW_SCHEMA_VERSION, CONTROL_RELOAD_SCHEMA_VERSION,
    CONTROL_ROUTE_EXPLAIN_SCHEMA_VERSION, CONTROL_STATUS_SCHEMA_VERSION, ControlApiClient,
    ControlAuth, ControlClientError, ControlConnection, ControlConnectionKill,
    ControlConnectionMetrics, ControlConnections, ControlDnsFlush, ControlDnsMetrics,
    ControlDnsQuery, ControlDnsStep, ControlEvent, ControlEventMetrics, ControlEvents,
    ControlFailureKind, ControlGroup, ControlGroupMemberInfo, ControlGroupSelection,
    ControlGroupTest, ControlGroupTestResult, ControlGroupTestTask, ControlGroupTestTaskMetrics,
    ControlGroupTestTaskStatus, ControlGroupTestTasks, ControlGroups, ControlLatencyBucket,
    ControlLatencyHistogram, ControlLatencyMetrics, ControlLogEntry, ControlLogs,
    ControlMatchedRule, ControlMetrics, ControlProvider, ControlProviderRefresh,
    ControlProviderRefreshRequest, ControlProviderRefreshResult, ControlProviders,
    ControlReadiness, ControlReadinessCheck, ControlReadinessStatus, ControlReload,
    ControlReloadChange, ControlReloadClassification, ControlReloadIssue, ControlReloadPreview,
    ControlRouteContext, ControlRouteExplainRequest, ControlRouteExplanation,
    ControlRouteGroupStep, ControlRouteResolution, ControlSmartGroup, ControlSmartMember,
    ControlStatus, ControlTrafficMetrics,
};
pub use control_socket::{
    ControlSocketConfig, DEFAULT_CONTROL_SOCKET_MODE, DEFAULT_CONTROL_SOCKET_NAME,
};
pub use directories::{DirectoryOverrides, RuntimeDirectories};
pub use doctor::{
    DOCTOR_SCHEMA_VERSION, DoctorCheck, DoctorOptions, DoctorReport, DoctorStatus, DoctorSummary,
    doctor,
};
pub use effective::{
    EFFECTIVE_CONFIG_SCHEMA_VERSION, EffectiveConfig, EffectiveConfigOptions, EffectiveDirectories,
    EffectiveDns, EffectiveEncryptedDns, EffectiveGroup, EffectiveListener, EffectiveOutbound,
    EffectivePolicyProvider, EffectiveProviders, EffectiveRule, EffectiveRuleProvider,
    EffectiveRuntime, EffectiveSmartPriority, effective_config,
};
pub use engine::{LogFormat, RunOptions, run};
pub use gateway::{GatewayClientRestriction, GatewayConfig, GatewayPlan};
pub use general::{ControllerAccess, GeneralSettings, LogLevel, SkipPattern};
pub use group::PolicyEngine;
pub use limits::{
    DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_CONTROL_CONNECTIONS, DEFAULT_SHUTDOWN_DEADLINE,
    DEFAULT_TCP_IDLE_TIMEOUT, DEFAULT_UDP_SESSION_IDLE_TIMEOUT, MAX_CONFIGURED_CONNECTIONS,
    MAX_CONFIGURED_TIMEOUT, RuntimeLimits,
};
pub use linux_route::{DEFAULT_LINUX_ROUTE_PRIORITY, DEFAULT_LINUX_ROUTE_TABLE, LinuxRouteConfig};
pub use listen::ListenPlan;
pub use policy::{GroupDef, GroupKind, PolicyPathReport, PolicyTable};
pub use policy_path::PolicyPathLoadOptions;
pub use remote_cache::redact_remote_url;
pub use remote_include::{load_profile, load_profile_with_cache};
pub use tproxy::{
    DEFAULT_TPROXY_MARK, DEFAULT_TPROXY_PORT, DEFAULT_TPROXY_ROUTE_TABLE,
    DEFAULT_TPROXY_RULE_PRIORITY, TPROXY_PLAN_SCHEMA_VERSION, TproxyConfig, TproxyMode, TproxyPlan,
    TproxyPlanReport, current_effective_uid,
};
pub use tun::{
    DEFAULT_TUN_ADDRESS, DEFAULT_TUN_MTU, DEFAULT_TUN_NAME, TunDevice, TunDeviceConfig,
    TunIpv4Address,
};
