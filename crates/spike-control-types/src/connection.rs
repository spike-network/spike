use crate::*;
use serde::{Deserialize, Serialize};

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
    /// Whether the resolved node makes a plain direct connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct: Option<bool>,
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
            direct: None,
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
