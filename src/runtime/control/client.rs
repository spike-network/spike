//! Compatibility exports for the extracted Control API contracts and client.
//!
//! Runtime callers intentionally keep these paths while the wire contracts
//! and blocking transport live in independent workspace packages.

pub use spike_control_client::{
    ControlApiClientImpl, ControlAuth, ControlClientError, ControlFailureKind,
};
pub use spike_control_types::{
    CONTROL_API_INFO_SCHEMA_VERSION, CONTROL_API_MIN_VERSION, CONTROL_API_RUNTIME_HEADER,
    CONTROL_API_VERSION, CONTROL_API_VERSION_HEADER, CONTROL_CONNECTION_SCHEMA_VERSION,
    CONTROL_DEVICE_SCHEMA_VERSION, CONTROL_DNS_SCHEMA_VERSION, CONTROL_EVENT_SCHEMA_VERSION,
    CONTROL_GEOIP_SCHEMA_VERSION, CONTROL_GROUP_SCHEMA_VERSION,
    CONTROL_GROUP_TEST_TASK_SCHEMA_VERSION, CONTROL_HTTP_CAPTURE_SCHEMA_VERSION,
    CONTROL_HTTP_PROBE_SCHEMA_VERSION, CONTROL_LOG_SCHEMA_VERSION, CONTROL_METRICS_SCHEMA_VERSION,
    CONTROL_OUTBOUND_SCHEMA_VERSION, CONTROL_PERFORMANCE_SCHEMA_VERSION,
    CONTROL_POLICIES_SCHEMA_VERSION, CONTROL_PROCESSES_SCHEMA_VERSION,
    CONTROL_PROVIDER_REFRESH_SCHEMA_VERSION, CONTROL_PROVIDER_REFRESH_TASK_SCHEMA_VERSION,
    CONTROL_PROVIDERS_SCHEMA_VERSION, CONTROL_READINESS_SCHEMA_VERSION,
    CONTROL_RELOAD_PREVIEW_SCHEMA_VERSION, CONTROL_RELOAD_SCHEMA_VERSION,
    CONTROL_ROUTE_EXPLAIN_SCHEMA_VERSION, CONTROL_RULE_DECLARATIONS_SCHEMA_VERSION,
    CONTROL_RULE_USAGE_SCHEMA_VERSION, CONTROL_STATUS_SCHEMA_VERSION,
    CONTROL_THROUGHPUT_TEST_SCHEMA_VERSION, CONTROL_TRAFFIC_OVERVIEW_SCHEMA_VERSION,
    CONTROL_VIRTUAL_IP_SCHEMA_VERSION, ControlActiveRetest, ControlApiInfo, ControlClientMetadata,
    ControlConnection, ControlConnectionDecisionTrace, ControlConnectionDnsDecision,
    ControlConnectionGroupStep, ControlConnectionHttp, ControlConnectionKill,
    ControlConnectionMetrics, ControlConnectionRouteDecision, ControlConnections, ControlDevice,
    ControlDevices, ControlDnsFlush, ControlDnsMetrics, ControlDnsQuery, ControlDnsStep,
    ControlEvent, ControlEventAction, ControlEventMetrics, ControlEvents, ControlFeature,
    ControlFeatures, ControlGeoIpLookup, ControlGeoIpLookupRequest, ControlGeodataDatabase,
    ControlGeodataDatabaseStatus, ControlGeodataStatus, ControlGeodataUpdateRequest, ControlGroup,
    ControlGroupMemberInfo, ControlGroupSelection, ControlGroupTest, ControlGroupTestResult,
    ControlGroupTestTask, ControlGroupTestTaskMetrics, ControlGroupTestTaskStatus,
    ControlGroupTestTasks, ControlGroups, ControlHttpCaptureEdit, ControlHttpCaptureFilter,
    ControlHttpCaptureFilterMode, ControlHttpCaptureHeader, ControlHttpCaptureRecord,
    ControlHttpCaptureRecords, ControlHttpCaptureSettings, ControlHttpCaptureStatus,
    ControlHttpProbe, ControlHttpProbeRequest, ControlIpRewriteMetrics, ControlLatencyBucket,
    ControlLatencyHistogram, ControlLatencyMetrics, ControlListener, ControlLogEntry, ControlLogs,
    ControlMatchedRule, ControlMeteredMode, ControlMetrics, ControlMitmState, ControlNetworkChange,
    ControlNetworkSetting, ControlNetworkSummary, ControlOutbound, ControlOutboundRequest,
    ControlPerformance, ControlPolicies, ControlPolicy, ControlProcess, ControlProcessMetadata,
    ControlProcesses, ControlProvider, ControlProviderAvailability, ControlProviderFreshness,
    ControlProviderReference, ControlProviderRefresh, ControlProviderRefreshItem,
    ControlProviderRefreshItemStatus, ControlProviderRefreshRequest, ControlProviderRefreshResult,
    ControlProviderRefreshState, ControlProviderRefreshTask, ControlProviderRefreshTaskStatus,
    ControlProviders, ControlReadiness, ControlReadinessCheck, ControlReadinessStatus,
    ControlReload, ControlReloadChange, ControlReloadClassification, ControlReloadIssue,
    ControlReloadPreview, ControlRouteContext, ControlRouteExplainRequest, ControlRouteExplanation,
    ControlRouteGroupStep, ControlRouteResolution, ControlRuleDeclaration, ControlRuleDeclarations,
    ControlRuleUsage, ControlRuleUsageEntry, ControlSessionPoolMetrics, ControlSmartGroup,
    ControlSmartMember, ControlSmartTcpRetransmissionMetrics, ControlStatusPayload,
    ControlTailscalePeerStatus, ControlTailscaleStatus, ControlThroughputDirection,
    ControlThroughputTestRequest, ControlThroughputTestStatus, ControlThroughputTestTask,
    ControlThroughputTestTasks, ControlTrafficHistoryBucket, ControlTrafficMetrics,
    ControlTrafficOverview, ControlTrafficPeriod, ControlTrafficRank, ControlTrafficRankings,
    ControlTrafficTotals, ControlVirtualIpEntry, ControlVirtualIpLookup,
    ControlVirtualIpLookupRequest, ControlWireGuardPeerStatus, ControlWireGuardStatus,
};

/// Legacy runtime client specializes status decoding with the runtime gateway plan.
pub type ControlApiClient = ControlApiClientImpl<crate::runtime::GatewayPlan>;

/// Legacy runtime status keeps its existing gateway field type.
pub type ControlStatus = ControlStatusPayload<crate::runtime::GatewayPlan>;
