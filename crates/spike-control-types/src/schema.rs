//! JSON Schema for every Control API wire type, generated from the Rust
//! definitions so clients can check or derive their decoders from Core. It
//! describes the JSON Core sends: fields Core may omit are optional, and
//! fields it always writes are required even when decoding has a default.

use schemars::{SchemaGenerator, generate::SchemaSettings};
use serde_json::{Map, Value, json};

macro_rules! wire_types {
    ($($name:ident),* $(,)?) => {
        fn register(generator: &mut SchemaGenerator) {
            $(generator.subschema_for::<crate::$name>();)*
        }
    };
}

wire_types![
    OutboundMode,
    ControlErrorDetail,
    ControlGatewayPlan,
    GatewayClientRestriction,
    ControlLocalClientConfig,
    ControlApiInfo,
    ControlListener,
    ControlNetworkChange,
    ControlNetworkSetting,
    ControlMeteredMode,
    ControlOutbound,
    ControlOutboundRequest,
    ControlStatus,
    ControlGeodataStatus,
    ControlGeodataDatabaseStatus,
    ControlGeodataDatabase,
    ControlGeodataUpdateRequest,
    ControlFeature,
    ControlFeatures,
    ControlMitmState,
    ControlNetworkSummary,
    ControlPolicies,
    ControlPolicy,
    ControlPolicyTestCapabilities,
    ControlWireGuardStatus,
    ControlWireGuardPeerStatus,
    ControlTailscaleStatus,
    ControlTailscalePeerStatus,
    ControlTailscaleSplitDnsRoute,
    ControlReadinessStatus,
    ControlReadinessCheck,
    ControlReadiness,
    ControlProviderRefresh,
    ControlProviderRefreshResult,
    ControlProviderRefreshTaskStatus,
    ControlProviderRefreshItemStatus,
    ControlProviderRefreshItem,
    ControlProviderRefreshTask,
    ControlModuleUpdateRequest,
    ControlModuleUpdateStatus,
    ControlModuleUpdateTask,
    ControlModuleUpdateTasks,
    ControlProviderAvailability,
    ControlProviderFreshness,
    ControlProviderReference,
    ControlProvider,
    ControlProviders,
    ControlProviderRefreshRequest,
    ControlConnectionMetrics,
    ControlTrafficMetrics,
    ControlTrafficTotals,
    ControlTrafficPeriod,
    ControlTrafficHistoryBucket,
    ControlTrafficRank,
    ControlTrafficRankings,
    ControlTrafficOverview,
    ControlTrafficStatPeriod,
    ControlTrafficStatRecord,
    ControlTrafficStatRecords,
    ControlLatencyBucket,
    ControlLatencyHistogram,
    ControlLatencyMetrics,
    ControlSmartTcpRetransmissionMetrics,
    ControlDnsMetrics,
    ControlEventMetrics,
    ControlGroupTestTaskMetrics,
    ControlSessionPoolMetrics,
    ControlIpRewriteMetrics,
    ControlMetrics,
    ControlPerformance,
    ControlReload,
    ControlReloadClassification,
    ControlReloadChange,
    ControlReloadPreview,
    ControlReloadIssue,
    ControlGroupMemberInfo,
    ControlGroup,
    ControlGroups,
    ControlSmartGroup,
    ControlSmartMember,
    ControlActiveRetest,
    ControlGroupSelection,
    ControlPolicyAvoidance,
    ControlPolicyAvoidanceRequest,
    ControlGroupTestResult,
    ControlGroupTest,
    ControlGroupTestTaskStatus,
    ControlGroupTestTask,
    ControlGroupTestTasks,
    ControlThroughputDirection,
    ControlThroughputTestRequest,
    ControlThroughputTestStatus,
    ControlThroughputTestTask,
    ControlThroughputTestTasks,
    ControlConnection,
    ControlConnectionEvent,
    ControlConnectionHttp,
    ControlHttpCaptureEdit,
    ControlHttpCaptureSettings,
    ControlHttpCaptureFilterMode,
    ControlHttpCaptureFilter,
    ControlHttpCaptureHeader,
    ControlHttpCaptureRecord,
    ControlHttpCaptureStatus,
    ControlHttpCaptureRecords,
    ControlHttpCaptureChanges,
    ControlHttpCaptureSummary,
    ControlConnectionLiveStat,
    ControlConnectionsChanges,
    ControlConnectionsSummary,
    ControlRefreshSummary,
    ControlConnectionDecisionTrace,
    ControlConnectionDnsDecision,
    ControlConnectionRouteDecision,
    ControlConnectionGroupStep,
    ControlProcessMetadata,
    ControlClientMetadata,
    ControlDevice,
    ControlDevices,
    ControlProcess,
    ControlProcesses,
    ControlConnections,
    ControlConnectionKill,
    ControlDnsStep,
    ControlDnsQuery,
    ControlDnsFlush,
    ControlGeoIpLookupRequest,
    ControlGeoIpLookup,
    ControlRouteExplainRequest,
    ControlRouteContext,
    ControlMatchedRule,
    ControlRouteGroupStep,
    ControlRouteResolution,
    ControlRouteExplanation,
    ControlHttpProbeRequest,
    ControlHttpProbe,
    ControlRuleUsageEntry,
    ControlRuleUsage,
    ControlRuleDeclaration,
    ControlRuleDeclarations,
    ControlRuleMatchingBenchmarkRequest,
    ControlRuleMatchingBenchmark,
    ControlVirtualIpLookupRequest,
    ControlVirtualIpEntry,
    ControlVirtualIpLookup,
    ControlEvent,
    ControlEventAction,
    ControlEvents,
    ControlLogEntry,
    ControlLogs,
];

/// A draft 2020-12 document whose `$defs` hold every wire type by name.
/// Keys are sorted so the output does not depend on serde_json features.
pub fn json_schema() -> Value {
    let mut generator = SchemaGenerator::new(SchemaSettings::draft2020_12().for_serialize());
    register(&mut generator);
    sorted(json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Spike Control API wire types",
        "$defs": generator.take_definitions(true),
    }))
}

fn sorted(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<_> = map.into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            Value::Object(
                entries
                    .into_iter()
                    .map(|(key, value)| (key, sorted(value)))
                    .collect::<Map<_, _>>(),
            )
        }
        Value::Array(items) => Value::Array(items.into_iter().map(sorted).collect()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    /// Regenerate with `SPIKE_BLESS_SCHEMA=1 cargo test -p spike-control-types --features schema`.
    #[test]
    fn committed_schema_matches_the_wire_types() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("control-types.schema.json");
        let generated = format!(
            "{}\n",
            serde_json::to_string_pretty(&super::json_schema()).unwrap()
        );
        if std::env::var_os("SPIKE_BLESS_SCHEMA").is_some() {
            std::fs::write(&path, &generated).unwrap();
        }
        let committed = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            committed == generated,
            "control-types.schema.json is stale; regenerate it with SPIKE_BLESS_SCHEMA=1"
        );
    }
}
