//! Minimal data-plane: mixed inbound + rule match + basic outbounds.

// Editor test sessions, Tailscale login storage and signal handling are
// POSIX-only for now, which leaves their shared helpers unused elsewhere.
#![cfg_attr(not(unix), allow(dead_code))]

#[path = "net/adaptive_quic.rs"]
mod adaptive_quic;
#[path = "net/auth.rs"]
mod auth;
mod capture;
#[path = "platform/client_metadata/mod.rs"]
pub(crate) mod client_metadata;
pub(crate) mod compat;
mod control;
#[path = "platform/device.rs"]
mod device;
#[path = "config/directories.rs"]
mod directories;
#[path = "core/editor_storage/mod.rs"]
mod editor_storage;
#[doc(hidden)]
#[path = "core/editor_support.rs"]
pub mod editor_support;
#[path = "config/effective_config.rs"]
pub(crate) mod effective_config;
#[doc(hidden)]
pub use editor_storage::{ProxyEditorStorage, ProxyEditorStorageLease};
mod dns;
#[path = "config/domain_pattern.rs"]
mod domain_pattern;
#[path = "platform/embedded_tun.rs"]
mod embedded_tun;
#[path = "core/engine/mod.rs"]
mod engine;
#[path = "platform/log_file/mod.rs"]
mod log_file;
pub use embedded_tun::{EmbeddedTunPlan, prepare_embedded_tun_plan};
#[path = "config/etc_hosts.rs"]
mod etc_hosts;
#[path = "config/general.rs"]
mod general;
#[path = "config/geoip.rs"]
mod geoip;
pub use geoip::BundledGeodata;
#[path = "core/control_hooks.rs"]
pub(crate) mod control_hooks;
mod group;
#[path = "core/group_test_tasks.rs"]
mod group_test_tasks;
#[path = "core/http_api/mod.rs"]
pub(crate) mod http_api;
#[path = "net/http_capture.rs"]
mod http_capture;
#[path = "net/http_inspect/mod.rs"]
mod http_inspect;
mod inbound;
#[path = "config/limits.rs"]
mod limits;
#[path = "net/listen.rs"]
mod listen;
#[path = "net/live_listeners.rs"]
pub(crate) mod live_listeners;
#[path = "platform/metered.rs"]
mod metered;
#[path = "config/modules/mod.rs"]
pub(crate) mod modules;
#[path = "net/network/mod.rs"]
mod network;
#[path = "platform/observability/mod.rs"]
pub(crate) mod observability;
pub use network::{NetworkUnavailable, WINDOWS_TUN_ADAPTER};
#[path = "config/ssid_setting.rs"]
mod ssid_setting;
pub use control::editor_network::{EDITOR_NETWORK_SUPPORTED, EditorNetworkRevision};
mod outbound;
#[path = "core/panel.rs"]
mod panel;
#[path = "core/panic_guard.rs"]
pub mod panic_guard;
#[path = "config/profile_import.rs"]
pub mod profile_import;
pub use panel::PanelTrigger;
pub use spike_fs::identity as file_identity;
mod policy;
use spike_fs::private as private_fs;
#[path = "platform/process/mod.rs"]
mod process;
#[path = "platform/process_path.rs"]
mod process_path;
pub use process::{
    FlowOwner, FlowOwnerLookup, FlowOwnerQuery, SocketOwnerLookup, SocketOwnerQuery, SocketOwners,
    set_flow_owner_lookup, set_socket_owner_lookup,
};
#[path = "config/provider/mod.rs"]
mod provider;
#[path = "net/reject.rs"]
mod reject;
#[path = "net/relay/mod.rs"]
mod relay;
#[path = "net/router/mod.rs"]
mod router;
#[path = "core/script/mod.rs"]
mod script;
#[path = "core/snapshot/mod.rs"]
mod snapshot;
#[path = "config/state.rs"]
mod state;
#[path = "platform/stats/mod.rs"]
mod stats;
#[path = "platform/systemd.rs"]
mod systemd;
#[cfg(test)]
pub(crate) mod test_harness;
#[path = "core/throughput_tasks.rs"]
mod throughput_tasks;
#[path = "net/transport/mod.rs"]
pub(crate) mod transport;
pub(crate) mod udp_relay;
#[path = "net/url_pattern.rs"]
pub(crate) mod url_pattern;
#[path = "core/user_error.rs"]
pub mod user_error;

/// Install the process-level rustls crypto provider (ring) once.
///
/// reqwest is built with `rustls-no-provider` and panics at client
/// construction unless a process-level provider exists.
pub fn ensure_rustls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Benchmark-only surface; not a stable API.
#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench {
    pub use crate::runtime::capture::tun_tcp::bench as tun;
    pub use crate::runtime::control::bench as dashboard;
    pub use crate::runtime::dns::cache_bench as dns_cache;
    pub use crate::runtime::dns::endpoint_bench as endpoint_dns;
    pub use crate::runtime::http_inspect::bench as http_inspect;
    pub use crate::runtime::inbound::mtproto::bench as mtproto;
    pub use crate::runtime::observability::events::bench as event_log;
    pub use crate::runtime::outbound::shadow_tls::bench as shadow_tls;
    pub use crate::runtime::outbound::snell::bench as snell;
    pub use crate::runtime::outbound::ss::bench as ss;
    pub use crate::runtime::outbound::vmess::bench as vmess;
    pub use crate::runtime::outbound::ws::bench as ws;
    pub use crate::runtime::policy::bench as policy;
    pub use crate::runtime::process::bench as process_lookup;
    #[cfg(target_os = "linux")]
    pub use crate::runtime::relay::bench as direct_relay;
    pub use crate::runtime::router::bench as router;
    pub use crate::runtime::snapshot::transparent_udp_bench as transparent_udp;
    pub use crate::runtime::stats::bench as connection_log;
    pub use crate::runtime::udp_relay::bench as udp_direct;
    pub use spike_quic::bench as quic;
}

/// Interoperability-only surface; not a stable API.
#[cfg(feature = "interop-h2-connect")]
#[doc(hidden)]
pub mod h2_connect_interop {
    pub use crate::runtime::outbound::DialOptions;
    pub use crate::runtime::outbound::h2_connect::{
        H2ConnectConfig, H2ConnectUdp, dial_h2_connect_udp,
    };
    pub use spike_transport::ClientFingerprint;
}

pub use auth::ProxyAuth;
pub use capture::gateway::{GatewayClientRestriction, GatewayConfig, GatewayPlan};
pub use capture::linux_route::{
    DEFAULT_LINUX_ROUTE_PRIORITY, DEFAULT_LINUX_ROUTE_TABLE, LinuxRouteConfig,
};
pub use capture::tproxy::{
    DEFAULT_TPROXY_MARK, DEFAULT_TPROXY_PORT, DEFAULT_TPROXY_ROUTE_TABLE,
    DEFAULT_TPROXY_RULE_PRIORITY, TPROXY_PLAN_SCHEMA_VERSION, TproxyConfig, TproxyMode, TproxyPlan,
    TproxyPlanReport, current_effective_uid,
};
pub use capture::tun::{
    DEFAULT_TUN_ADDRESS, DEFAULT_TUN_IPV6_ADDRESS, DEFAULT_TUN_MTU, DEFAULT_TUN_NAME, TunDevice,
    TunDeviceConfig, TunIpv4Address, TunIpv6Address,
};
pub use capture::{
    CAPTURE_PLAN_SCHEMA_VERSION, CAPTURE_RECOVERY_SCHEMA_VERSION, CaptureGatewayPlan,
    CaptureIpv4Plan, CaptureIpv6Mode, CaptureIpv6Plan, CaptureNetworkScope, CapturePlan,
    CapturePlanIssue, CapturePlanReport, CaptureRecoveryReport, CaptureRecoveryStatus,
    recover_linux_capture,
};
pub use compat::{
    COMPAT_REPORT_SCHEMA_VERSION, CapabilityCategory, CapabilityFinding, CapabilityInventoryEntry,
    CapabilityStatus, CapabilitySummary, CompatReport, capability_inventory, capability_registry,
    compat_report,
};
pub use control::client::{
    CONTROL_API_INFO_SCHEMA_VERSION, CONTROL_API_MIN_VERSION, CONTROL_API_VERSION,
    CONTROL_API_VERSION_HEADER, CONTROL_CONNECTION_SCHEMA_VERSION, CONTROL_DEVICE_SCHEMA_VERSION,
    CONTROL_DNS_SCHEMA_VERSION, CONTROL_EVENT_SCHEMA_VERSION, CONTROL_GEOIP_SCHEMA_VERSION,
    CONTROL_GROUP_SCHEMA_VERSION, CONTROL_GROUP_TEST_TASK_SCHEMA_VERSION,
    CONTROL_HTTP_CAPTURE_SCHEMA_VERSION, CONTROL_HTTP_PROBE_SCHEMA_VERSION,
    CONTROL_LOG_SCHEMA_VERSION, CONTROL_METRICS_SCHEMA_VERSION, CONTROL_OUTBOUND_SCHEMA_VERSION,
    CONTROL_PERFORMANCE_SCHEMA_VERSION, CONTROL_POLICIES_SCHEMA_VERSION,
    CONTROL_PROCESSES_SCHEMA_VERSION, CONTROL_PROVIDER_REFRESH_SCHEMA_VERSION,
    CONTROL_PROVIDER_REFRESH_TASK_SCHEMA_VERSION, CONTROL_PROVIDERS_SCHEMA_VERSION,
    CONTROL_READINESS_SCHEMA_VERSION, CONTROL_REFRESH_SCHEMA_VERSION,
    CONTROL_RELOAD_PREVIEW_SCHEMA_VERSION, CONTROL_RELOAD_SCHEMA_VERSION,
    CONTROL_ROUTE_EXPLAIN_SCHEMA_VERSION, CONTROL_RULE_DECLARATIONS_SCHEMA_VERSION,
    CONTROL_RULE_USAGE_SCHEMA_VERSION, CONTROL_STATUS_SCHEMA_VERSION,
    CONTROL_THROUGHPUT_TEST_SCHEMA_VERSION, CONTROL_TRAFFIC_OVERVIEW_SCHEMA_VERSION,
    CONTROL_VIRTUAL_IP_SCHEMA_VERSION, ControlApiInfo, ControlClientMetadata, ControlConnection,
    ControlConnectionDecisionTrace, ControlConnectionDnsDecision, ControlConnectionGroupStep,
    ControlConnectionHttp, ControlConnectionKill, ControlConnectionLiveStat,
    ControlConnectionMetrics, ControlConnectionRouteDecision, ControlConnections,
    ControlConnectionsChanges, ControlConnectionsSummary, ControlDevice, ControlDevices,
    ControlDnsFlush, ControlDnsMetrics, ControlDnsQuery, ControlDnsStep, ControlEvent,
    ControlEventAction, ControlEventMetrics, ControlEvents, ControlFeature, ControlFeatures,
    ControlGeoIpLookup, ControlGeoIpLookupRequest, ControlGeodataDatabase,
    ControlGeodataDatabaseStatus, ControlGeodataStatus, ControlGeodataUpdateRequest, ControlGroup,
    ControlGroupMemberInfo, ControlGroupSelection, ControlGroupTest, ControlGroupTestResult,
    ControlGroupTestTask, ControlGroupTestTaskMetrics, ControlGroupTestTaskStatus,
    ControlGroupTestTasks, ControlGroups, ControlHttpCaptureChanges, ControlHttpCaptureEdit,
    ControlHttpCaptureFilter, ControlHttpCaptureFilterMode, ControlHttpCaptureHeader,
    ControlHttpCaptureRecord, ControlHttpCaptureRecords, ControlHttpCaptureSettings,
    ControlHttpCaptureStatus, ControlHttpCaptureSummary, ControlHttpProbe, ControlHttpProbeRequest,
    ControlIpRewriteMetrics, ControlLatencyBucket, ControlLatencyHistogram, ControlLatencyMetrics,
    ControlListener, ControlLogEntry, ControlLogs, ControlMatchedRule, ControlMeteredMode,
    ControlMetrics, ControlMitmState, ControlNetworkChange, ControlNetworkSetting,
    ControlNetworkSummary, ControlOutbound, ControlOutboundRequest, ControlPerformance,
    ControlPolicies, ControlPolicy, ControlPolicyTestCapabilities, ControlProcess,
    ControlProcessMetadata, ControlProcesses, ControlProvider, ControlProviderAvailability,
    ControlProviderFreshness, ControlProviderReference, ControlProviderRefresh,
    ControlProviderRefreshItem, ControlProviderRefreshItemStatus, ControlProviderRefreshRequest,
    ControlProviderRefreshResult, ControlProviderRefreshState, ControlProviderRefreshTask,
    ControlProviderRefreshTaskStatus, ControlProviders, ControlReadiness, ControlReadinessCheck,
    ControlReadinessStatus, ControlRefreshSummary, ControlReload, ControlReloadChange,
    ControlReloadClassification, ControlReloadIssue, ControlReloadPreview, ControlRouteContext,
    ControlRouteExplainRequest, ControlRouteExplanation, ControlRouteGroupStep,
    ControlRouteResolution, ControlRuleDeclaration, ControlRuleDeclarations, ControlRuleSetMatch,
    ControlRuleSource, ControlRuleUsage, ControlRuleUsageEntry, ControlSessionPoolMetrics,
    ControlSmartGroup, ControlSmartMember, ControlSmartTcpRetransmissionMetrics, ControlStatus,
    ControlTailscalePeerStatus, ControlTailscaleSplitDnsRoute, ControlTailscaleStatus,
    ControlThroughputDirection, ControlThroughputTestRequest, ControlThroughputTestStatus,
    ControlThroughputTestTask, ControlThroughputTestTasks, ControlTrafficHistoryBucket,
    ControlTrafficMetrics, ControlTrafficOverview, ControlTrafficPeriod, ControlTrafficRank,
    ControlTrafficRankings, ControlTrafficTotals, ControlVirtualIpEntry, ControlVirtualIpLookup,
    ControlVirtualIpLookupRequest, ControlWireGuardPeerStatus, ControlWireGuardStatus,
};
pub use control::doctor::{
    DOCTOR_SCHEMA_VERSION, DoctorCheck, DoctorOptions, DoctorReport, DoctorStatus, DoctorSummary,
    doctor,
};
pub use control::socket::{
    ControlSocketConfig, DEFAULT_CONTROL_SOCKET_MODE, DEFAULT_CONTROL_SOCKET_NAME,
};
pub use control::{ControlPlane, DashboardAssets};
pub use directories::{DirectoryOverrides, RuntimeDirectories};
pub use dns::inspect_host_mapping;
#[cfg(target_os = "android")]
pub use dns::{AndroidSystemNetwork, set_android_system_network};
pub use effective_config::{
    EFFECTIVE_CONFIG_SCHEMA_VERSION, EffectiveConfig, EffectiveConfigOptions, EffectiveDirectories,
    EffectiveDns, EffectiveEncryptedDns, EffectiveGroup, EffectiveListener, EffectiveOutbound,
    EffectivePolicyProvider, EffectiveProviders, EffectiveRule, EffectiveRuleProvider,
    EffectiveRuntime, EffectiveSmartPriority, effective_config,
};
pub use engine::{
    RunOptions, RuntimeControl, TunDescriptor, run, run_embedded, run_with_dashboard_assets,
};
pub use general::{
    ControllerAccess, GeneralSettings, LogLevel, SkipPattern, UdpPolicyNotSupportedBehaviour,
};
pub use group::{PolicyAvoidanceAction, PolicyEngine};
pub use http_inspect::editor::{
    RewriteEditorEntry, edit_rewrite_editor_entry, rewrite_editor_entries,
    rewrite_editor_entries_with_disabled, validate_rewrite_editor_body,
};
pub use http_inspect::editor_form::{
    RewriteFormDefinition, RewriteFormField, new_rewrite_form_definition,
    parse_rewrite_form_definition, rewrite_form_schema, serialize_rewrite_form_definition,
};
pub use http_inspect::mitm::{
    MitmCaCertificate, MitmCaMaterial, generate_mitm_ca, inspect_mitm_ca, load_mitm_ca_material,
};
pub use limits::{
    DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_CONTROL_CONNECTIONS, DEFAULT_SHUTDOWN_DEADLINE,
    DEFAULT_TCP_IDLE_TIMEOUT, DEFAULT_UDP_SESSION_IDLE_TIMEOUT, MAX_CONFIGURED_CONNECTIONS,
    MAX_CONFIGURED_TIMEOUT, RuntimeLimits,
};
pub use listen::{ListenPlan, UnsafeListenerConfiguration};
pub use observability::events::RuntimeEvent;
pub use observability::refresh::RefreshRevisions;
pub use observability::subscriber::LogFormat;
pub use outbound::wireguard::editor::{
    WireGuardBlockChange, WireGuardPeerEditorDefinition, parse_wireguard_editor_peers,
    serialize_wireguard_editor_peers, update_wireguard_editor_blocks,
    update_wireguard_editor_draft, update_wireguard_editor_fragment,
    update_wireguard_editor_source, validate_wireguard_editor_file,
    validate_wireguard_editor_source,
};
pub use policy::import_keystore_file;
pub use policy::import_share_links;
pub use policy::{GroupDef, GroupKind, PolicyPathReport, PolicyTable};
pub use provider::policy_path::PolicyPathLoadOptions;
pub use provider::remote_include::{
    load_profile, load_profile_with_cache, load_profile_with_modules,
};
pub use router::OutboundMode;
pub use script::ScriptFeature;
pub use script::dns_script_names;
pub use script::{
    SCRIPT_DEFAULT_MAX_BODY, SCRIPT_DEFAULT_TIMEOUT_SECS, SCRIPT_DEFAULT_UPDATE_INTERVAL_SECS,
    ScriptEditorDefinition, ScriptEditorEvaluationRequest, ScriptEditorEvaluationResult,
    ScriptEditorInspection, ScriptSourceCopyPlan, ScriptSourceCopyRequest, ScriptSourceDocument,
    ScriptSourceEditPlan, ScriptSourceReadRequest, inspect_script_declaration,
    plan_script_source_copy, plan_script_source_edit, read_script_source,
    script_editor_mock_environment, serialize_script_editor_definition,
    validate_script_source_syntax,
};
pub use spike_control_types::{
    CONTROL_TRAFFIC_STAT_RECORDS_SCHEMA_VERSION, ControlTrafficStatPeriod,
    ControlTrafficStatRecord, ControlTrafficStatRecords,
};
pub use spike_control_types::{
    ControlModuleUpdateRequest, ControlModuleUpdateStatus, ControlModuleUpdateTask,
    ControlModuleUpdateTasks,
};
pub use spike_control_types::{
    ControlPolicyAvoidance, ControlPolicyAvoidanceAction, ControlPolicyAvoidanceRequest,
};
pub use spike_quic::proxy_headers::{
    ProxyHeader, parse_for_editor as parse_proxy_headers,
    serialize_for_editor as serialize_proxy_headers,
};
pub use url_pattern::{display_remote_resource, redact_remote_url};
pub use user_error::{ProviderRefreshRequestError, ProviderRefreshTaskNotFound};
