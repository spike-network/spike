use crate::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::IpAddr;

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

/// The entry that matched inside one RULE-SET, DOMAIN-SET or GEOSITE category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlRuleSetMatch {
    /// `RULE-SET`, `DOMAIN-SET` or `GEOSITE`.
    #[serde(rename = "type")]
    pub set_type: String,
    /// Set reference: built-in name, URL, inline `[Ruleset]` name, or path;
    /// for `GEOSITE`, the category as written.
    pub source: String,
    /// Line of `entry` inside the set; absent for a GEOSITE database entry.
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
    /// The IP addresses among `value`, in answer order, with their region and network.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<ControlDnsRecordAddress>,
}

/// A resolved address with the GeoIP country and the ASN database's network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlDnsRecordAddress {
    pub address: String,
    /// Uppercase ISO country code.
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub organization: Option<String>,
}
