//! In-process connection log for observability.

pub(crate) mod pool_metrics;

use crate::runtime::ControlConnection;
use crate::runtime::observability::events::{RuntimeEventLog, event_data};
use crate::runtime::observability::refresh::{
    ChangeNotifier, RefreshChannel, RefreshList, RefreshRevisions,
};
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{RwLock, watch};

fn push_connection_event(
    connection: &mut ControlConnection,
    elapsed_us: u128,
    category: &str,
    message: String,
    phase: Option<&str>,
    duration_us: Option<u128>,
) {
    const MAX_EVENTS: usize = 64;
    if connection.timeline.len() >= MAX_EVENTS {
        connection.timeline.remove(1);
    }
    connection
        .timeline
        .push(spike_control_types::ControlConnectionEvent {
            elapsed_us,
            category: category.into(),
            message,
            phase: phase.map(str::to_owned),
            duration_us,
        });
}

pub(crate) mod activity;
mod interface_traffic;
mod interface_udp;
#[cfg(test)]
mod wake_tests;
pub(crate) use interface_traffic::InterfaceTrafficSnapshot;
pub(crate) use spike_transport::MeteredUdpSocket;

pub(crate) const LATENCY_BUCKETS_MS: [u64; 12] = [
    5, 10, 25, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000, 30_000,
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct TrafficMetricsSnapshot {
    pub upload_bytes_total: u64,
    pub download_bytes_total: u64,
    pub upload_bytes_per_second: u64,
    pub download_bytes_per_second: u64,
    pub sampled_at_unix_ms: u64,
}

#[derive(Debug, Clone, Copy)]
struct TrafficRateWindow {
    upload_total: u64,
    download_total: u64,
    sampled_at: Instant,
}

pub(crate) const TRAFFIC_RATE_SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
const MIN_RATE_WINDOW_MS: u128 = 200;
const TRAFFIC_HISTORY_SCHEMA_VERSION: u32 = 1;
const TRAFFIC_HISTORY_BUCKET_SECONDS: u64 = 60;
const MAX_TRAFFIC_HISTORY_BUCKETS: usize = 24 * 60;
const MAX_TRAFFIC_RANK_KEYS: usize = 512;
const MAX_TRAFFIC_RANK_RESULTS: usize = 12;
const MAX_POLICY_TRAFFIC_KEYS: usize = 4096;
const MAX_TRAFFIC_STAT_RECORDS: usize = 4096;

type TrafficStatRecords = BTreeMap<String, BTreeMap<String, TrafficRankValue>>;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct TrafficRankValue {
    upload_bytes: u64,
    download_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedTrafficHistory {
    schema_version: u32,
    day_started_at_unix: u64,
    #[serde(default)]
    week_started_at_unix: u64,
    month_started_at_unix: u64,
    today: TrafficRankValue,
    #[serde(default)]
    week: TrafficRankValue,
    month: TrafficRankValue,
    direct: TrafficRankValue,
    proxied: TrafficRankValue,
    #[serde(default)]
    history: VecDeque<crate::runtime::ControlTrafficHistoryBucket>,
    #[serde(default)]
    processes: BTreeMap<String, TrafficRankValue>,
    #[serde(default)]
    devices: BTreeMap<String, TrafficRankValue>,
    #[serde(default)]
    domains: BTreeMap<String, TrafficRankValue>,
    #[serde(default)]
    policies: BTreeMap<String, TrafficRankValue>,
    #[serde(default)]
    today_records: TrafficStatRecords,
    #[serde(default)]
    month_records: TrafficStatRecords,
    #[serde(default)]
    last_month_started_at_unix: u64,
    #[serde(default)]
    last_month_records: TrafficStatRecords,
    #[serde(skip)]
    last_runtime_upload: u64,
    #[serde(skip)]
    last_runtime_download: u64,
}

impl Default for PersistedTrafficHistory {
    fn default() -> Self {
        Self {
            schema_version: TRAFFIC_HISTORY_SCHEMA_VERSION,
            day_started_at_unix: 0,
            week_started_at_unix: 0,
            month_started_at_unix: 0,
            today: TrafficRankValue::default(),
            week: TrafficRankValue::default(),
            month: TrafficRankValue::default(),
            direct: TrafficRankValue::default(),
            proxied: TrafficRankValue::default(),
            history: VecDeque::new(),
            processes: BTreeMap::new(),
            devices: BTreeMap::new(),
            domains: BTreeMap::new(),
            policies: BTreeMap::new(),
            today_records: BTreeMap::new(),
            month_records: BTreeMap::new(),
            last_month_started_at_unix: 0,
            last_month_records: BTreeMap::new(),
            last_runtime_upload: 0,
            last_runtime_download: 0,
        }
    }
}

#[derive(Debug, Default)]
struct TrafficHistory {
    path: Option<PathBuf>,
    state: StdMutex<PersistedTrafficHistory>,
    dirty: AtomicBool,
}

impl TrafficHistory {
    async fn open(path: PathBuf) -> Self {
        let state = match tokio::fs::read(&path).await {
            Ok(bytes) => serde_json::from_slice::<PersistedTrafficHistory>(&bytes)
                .ok()
                .filter(|state| state.schema_version == TRAFFIC_HISTORY_SCHEMA_VERSION)
                .unwrap_or_default(),
            Err(_) => PersistedTrafficHistory::default(),
        };
        Self {
            path: Some(path),
            state: StdMutex::new(state),
            dirty: AtomicBool::new(false),
        }
    }

    fn observe_totals(&self, snapshot: TrafficMetricsSnapshot) {
        let now_seconds = snapshot.sampled_at_unix_ms / 1_000;
        let (day_start, week_start, month_start) = traffic_period_starts(now_seconds);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        roll_traffic_periods(&mut state, day_start, week_start, month_start);
        let upload = snapshot
            .upload_bytes_total
            .saturating_sub(state.last_runtime_upload);
        let download = snapshot
            .download_bytes_total
            .saturating_sub(state.last_runtime_download);
        state.last_runtime_upload = snapshot.upload_bytes_total;
        state.last_runtime_download = snapshot.download_bytes_total;
        if upload == 0 && download == 0 {
            return;
        }
        add_traffic(&mut state.today, upload, download);
        add_traffic(&mut state.week, upload, download);
        add_traffic(&mut state.month, upload, download);
        let bucket_start = now_seconds - (now_seconds % TRAFFIC_HISTORY_BUCKET_SECONDS);
        if let Some(bucket) = state
            .history
            .back_mut()
            .filter(|bucket| bucket.started_at_unix == bucket_start)
        {
            bucket.upload_bytes = bucket.upload_bytes.saturating_add(upload);
            bucket.download_bytes = bucket.download_bytes.saturating_add(download);
        } else {
            state
                .history
                .push_back(crate::runtime::ControlTrafficHistoryBucket {
                    started_at_unix: bucket_start,
                    upload_bytes: upload,
                    download_bytes: download,
                });
        }
        while state.history.len() > MAX_TRAFFIC_HISTORY_BUCKETS {
            state.history.pop_front();
        }
        self.dirty.store(true, Ordering::Release);
    }

    fn record_connection_at(&self, connection: &ControlConnection, now_unix_ms: u64) {
        let upload = connection.upload_bytes;
        let download = connection.download_bytes;
        if upload == 0 && download == 0 {
            return;
        }
        let (day_start, week_start, month_start) = traffic_period_starts(now_unix_ms / 1_000);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        roll_traffic_periods(&mut state, day_start, week_start, month_start);
        let route = if connection_is_direct(connection) {
            &mut state.direct
        } else {
            &mut state.proxied
        };
        add_traffic(route, upload, download);
        let process = connection
            .process
            .as_ref()
            .and_then(|process| process.name.as_deref().or(process.path.as_deref()))
            .unwrap_or("Unknown");
        let device = connection
            .client
            .as_ref()
            .and_then(|client| {
                client
                    .device_name
                    .as_deref()
                    .or(client.mac_address.as_deref())
            })
            .unwrap_or(connection.peer.as_str());
        let policy = connection
            .decision_trace
            .as_ref()
            .map_or(connection.policy.as_str(), |trace| {
                trace.rule_policy.as_str()
            });
        add_rank(&mut state.processes, process, upload, download);
        add_rank(&mut state.devices, device, upload, download);
        add_rank(&mut state.domains, &connection.host, upload, download);
        add_rank(&mut state.policies, policy, upload, download);
        add_stat_record(
            &mut state.today_records,
            &connection.host,
            policy,
            upload,
            download,
        );
        add_stat_record(
            &mut state.month_records,
            &connection.host,
            policy,
            upload,
            download,
        );
        self.dirty.store(true, Ordering::Release);
    }

    fn stat_records(
        &self,
        period: crate::runtime::ControlTrafficStatPeriod,
        now_unix_ms: u64,
    ) -> crate::runtime::ControlTrafficStatRecords {
        use crate::runtime::ControlTrafficStatPeriod;
        let (day_start, week_start, month_start) = traffic_period_starts(now_unix_ms / 1_000);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        roll_traffic_periods(&mut state, day_start, week_start, month_start);
        let (started_at_unix, records) = match period {
            ControlTrafficStatPeriod::Today => (state.day_started_at_unix, &state.today_records),
            ControlTrafficStatPeriod::ThisMonth => {
                (state.month_started_at_unix, &state.month_records)
            }
            ControlTrafficStatPeriod::LastMonth => (
                if state.last_month_started_at_unix == 0 {
                    previous_month_start(month_start)
                } else {
                    state.last_month_started_at_unix
                },
                &state.last_month_records,
            ),
        };
        let mut records = records
            .iter()
            .flat_map(|(host, policies)| {
                policies.iter().map(move |(policy, value)| {
                    crate::runtime::ControlTrafficStatRecord {
                        host: host.clone(),
                        policy: policy.clone(),
                        upload_bytes: value.upload_bytes,
                        download_bytes: value.download_bytes,
                    }
                })
            })
            .collect::<Vec<_>>();
        records.sort_by(|left, right| {
            right
                .upload_bytes
                .saturating_add(right.download_bytes)
                .cmp(&left.upload_bytes.saturating_add(left.download_bytes))
                .then_with(|| left.host.cmp(&right.host))
                .then_with(|| left.policy.cmp(&right.policy))
        });
        crate::runtime::ControlTrafficStatRecords {
            schema_version: crate::runtime::CONTROL_TRAFFIC_STAT_RECORDS_SCHEMA_VERSION,
            ok: true,
            period,
            started_at_unix,
            records,
        }
    }

    fn snapshot(&self, session: TrafficMetricsSnapshot) -> crate::runtime::ControlTrafficOverview {
        let now_seconds = session.sampled_at_unix_ms / 1_000;
        let (day_start, week_start, month_start) = traffic_period_starts(now_seconds);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        roll_traffic_periods(&mut state, day_start, week_start, month_start);
        crate::runtime::ControlTrafficOverview {
            schema_version: crate::runtime::CONTROL_TRAFFIC_OVERVIEW_SCHEMA_VERSION,
            ok: true,
            sampled_at_unix_ms: session.sampled_at_unix_ms,
            session: control_totals(session.upload_bytes_total, session.download_bytes_total),
            today: crate::runtime::ControlTrafficPeriod {
                started_at_unix: state.day_started_at_unix,
                totals: control_rank_totals(&state.today),
            },
            week: crate::runtime::ControlTrafficPeriod {
                started_at_unix: state.week_started_at_unix,
                totals: control_rank_totals(&state.week),
            },
            month: crate::runtime::ControlTrafficPeriod {
                started_at_unix: state.month_started_at_unix,
                totals: control_rank_totals(&state.month),
            },
            direct: control_rank_totals(&state.direct),
            proxied: control_rank_totals(&state.proxied),
            history: state.history.iter().cloned().collect(),
            rankings: crate::runtime::ControlTrafficRankings {
                processes: top_ranks(&state.processes),
                devices: top_ranks(&state.devices),
                domains: top_ranks(&state.domains),
                policies: top_ranks(&state.policies),
            },
        }
    }

    async fn flush(&self) {
        let Some(path) = &self.path else { return };
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return;
        }
        let bytes = {
            let state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            serde_json::to_vec(&*state)
        };
        let Ok(bytes) = bytes else {
            self.dirty.store(true, Ordering::Release);
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        let temporary = path.with_extension("tmp");
        if tokio::fs::write(&temporary, bytes).await.is_ok()
            && tokio::fs::rename(&temporary, path).await.is_ok()
        {
            return;
        }
        self.dirty.store(true, Ordering::Release);
        let _ = tokio::fs::remove_file(temporary).await;
    }
}

fn traffic_period_starts(now_seconds: u64) -> (u64, u64, u64) {
    use jiff::{Timestamp, ToSpan, civil::Date, tz::TimeZone};
    let zone = TimeZone::system();
    let day = i64::try_from(now_seconds)
        .ok()
        .and_then(|seconds| Timestamp::from_second(seconds).ok())
        .unwrap_or_else(Timestamp::now)
        .to_zoned_datetime(zone.clone())
        .date();
    let week = day.saturating_sub(day.weekday().to_monday_zero_offset().days());
    let month = day.with().day(1).build().expect("valid first day of month");
    let start = |date: Date| {
        date.to_zoned_datetime(zone.clone())
            .ok()
            .and_then(|start| u64::try_from(start.timestamp().as_second()).ok())
            .unwrap_or(0)
    };
    (start(day), start(week), start(month))
}

fn roll_traffic_periods(
    state: &mut PersistedTrafficHistory,
    day_start: u64,
    week_start: u64,
    month_start: u64,
) {
    if state.day_started_at_unix != day_start {
        state.day_started_at_unix = day_start;
        state.today = TrafficRankValue::default();
        state.direct = TrafficRankValue::default();
        state.proxied = TrafficRankValue::default();
        state.processes.clear();
        state.devices.clear();
        state.domains.clear();
        state.policies.clear();
        state.today_records.clear();
    }
    if state.week_started_at_unix != week_start {
        state.week = TrafficRankValue::default();
        if state.week_started_at_unix == 0 {
            for bucket in state
                .history
                .iter()
                .filter(|bucket| bucket.started_at_unix >= week_start)
            {
                add_traffic(&mut state.week, bucket.upload_bytes, bucket.download_bytes);
            }
        }
        state.week_started_at_unix = week_start;
    }
    if state.month_started_at_unix != month_start {
        let previous = std::mem::take(&mut state.month_records);
        if state.month_started_at_unix != 0
            && state.month_started_at_unix == previous_month_start(month_start)
        {
            state.last_month_started_at_unix = state.month_started_at_unix;
            state.last_month_records = previous;
        } else {
            state.last_month_started_at_unix = 0;
            state.last_month_records.clear();
        }
        state.month_started_at_unix = month_start;
        state.month = TrafficRankValue::default();
    }
}

fn previous_month_start(month_start: u64) -> u64 {
    if month_start == 0 {
        return 0;
    }
    traffic_period_starts(month_start - 1).2
}

fn add_stat_record(
    records: &mut TrafficStatRecords,
    host: &str,
    policy: &str,
    upload: u64,
    download: u64,
) {
    let host = host.trim();
    let host = if host.is_empty() { "Unknown" } else { host };
    let policy = policy.trim();
    let policy = if policy.is_empty() { "Unknown" } else { policy };
    let known = records
        .get(host)
        .is_some_and(|policies| policies.contains_key(policy));
    let (host, policy) =
        if known || records.values().map(BTreeMap::len).sum::<usize>() < MAX_TRAFFIC_STAT_RECORDS {
            (host, policy)
        } else if records
            .get("Other")
            .is_some_and(|policies| policies.contains_key(policy))
        {
            ("Other", policy)
        } else {
            ("Other", "Other")
        };
    add_traffic(
        records
            .entry(host.to_string())
            .or_default()
            .entry(policy.to_string())
            .or_default(),
        upload,
        download,
    );
}

fn add_traffic(value: &mut TrafficRankValue, upload: u64, download: u64) {
    value.upload_bytes = value.upload_bytes.saturating_add(upload);
    value.download_bytes = value.download_bytes.saturating_add(download);
}

fn add_rank(
    ranks: &mut BTreeMap<String, TrafficRankValue>,
    label: &str,
    upload: u64,
    download: u64,
) {
    let label = label.trim();
    let label = if label.is_empty() { "Unknown" } else { label };
    let key = if ranks.contains_key(label) || ranks.len() < MAX_TRAFFIC_RANK_KEYS {
        label
    } else {
        "Other"
    };
    add_traffic(ranks.entry(key.to_string()).or_default(), upload, download);
}

fn top_ranks(
    ranks: &BTreeMap<String, TrafficRankValue>,
) -> Vec<crate::runtime::ControlTrafficRank> {
    let mut values = ranks
        .iter()
        .map(|(label, value)| crate::runtime::ControlTrafficRank {
            label: label.clone(),
            upload_bytes: value.upload_bytes,
            download_bytes: value.download_bytes,
        })
        .collect::<Vec<_>>();
    values.sort_by(|left, right| {
        right
            .upload_bytes
            .saturating_add(right.download_bytes)
            .cmp(&left.upload_bytes.saturating_add(left.download_bytes))
            .then_with(|| left.label.cmp(&right.label))
    });
    values.truncate(MAX_TRAFFIC_RANK_RESULTS);
    values
}

fn control_rank_totals(value: &TrafficRankValue) -> crate::runtime::ControlTrafficTotals {
    control_totals(value.upload_bytes, value.download_bytes)
}

fn control_totals(upload_bytes: u64, download_bytes: u64) -> crate::runtime::ControlTrafficTotals {
    crate::runtime::ControlTrafficTotals {
        upload_bytes,
        download_bytes,
    }
}

fn connection_is_direct(connection: &ControlConnection) -> bool {
    connection
        .decision_trace
        .as_ref()
        .and_then(|trace| trace.route.node.as_deref())
        .unwrap_or(connection.policy.as_str())
        == "DIRECT"
}

/// Alternate anyhow form so logs and connection records keep the cause chain.
pub(crate) fn format_error_chain(error: &anyhow::Error) -> String {
    format!("{error:#}")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LatencyHistogramSnapshot {
    pub buckets: [u64; LATENCY_BUCKETS_MS.len()],
    pub count: u64,
    pub sum_microseconds: u64,
}

#[derive(Debug, Default)]
struct LatencyHistogramState {
    buckets: [u64; LATENCY_BUCKETS_MS.len()],
    count: u64,
    sum_microseconds: u64,
}

#[derive(Debug, Default)]
struct LatencyHistogram {
    state: StdMutex<LatencyHistogramState>,
}

impl LatencyHistogram {
    fn observe(&self, duration: Duration) {
        let microseconds = duration.as_micros().min(u64::MAX as u128) as u64;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(index) = LATENCY_BUCKETS_MS
            .iter()
            .position(|upper| microseconds <= upper.saturating_mul(1_000))
        {
            state.buckets[index] = state.buckets[index].saturating_add(1);
        }
        state.sum_microseconds = state.sum_microseconds.saturating_add(microseconds);
        state.count = state.count.saturating_add(1);
    }

    fn snapshot(&self) -> LatencyHistogramSnapshot {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut cumulative = 0_u64;
        let buckets = std::array::from_fn(|index| {
            cumulative = cumulative.saturating_add(state.buckets[index]);
            cumulative
        });
        LatencyHistogramSnapshot {
            buckets,
            count: state.count,
            sum_microseconds: state.sum_microseconds,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuntimeLatencyMetricsSnapshot {
    pub outbound_connect: LatencyHistogramSnapshot,
    pub first_remote_byte: LatencyHistogramSnapshot,
    pub group_probe: LatencyHistogramSnapshot,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SmartTcpRetransmissionMetricsSnapshot {
    pub samples_total: u64,
    pub retransmitted_segments_total: u64,
    pub segments_out_total: u64,
    pub unsupported_platform_total: u64,
    pub unsupported_transport_total: u64,
    pub sampling_errors_total: u64,
}

/// Shards per process-wide byte total. Every relayed chunk adds to a total,
/// so threads add to separate shards instead of all contending on one cache
/// line; reads sum the shards.
const TRAFFIC_TOTAL_SHARDS: usize = 32;

/// A counter on a cache line of its own: 128 bytes is the line size on Apple
/// silicon and a prefetched line pair on x86.
#[derive(Debug, Default)]
#[repr(align(128))]
struct CacheLineCounter(AtomicU64);

/// Monotonic byte total split into per-thread shards.
struct ShardedTotal {
    shards: [CacheLineCounter; TRAFFIC_TOTAL_SHARDS],
}

impl Default for ShardedTotal {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| CacheLineCounter::default()),
        }
    }
}

impl std::fmt::Debug for ShardedTotal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("ShardedTotal")
            .field(&self.load())
            .finish()
    }
}

impl ShardedTotal {
    fn add(&self, amount: u64) {
        saturating_atomic_add(&self.shards[traffic_total_shard()].0, amount);
    }

    /// Sum of the shards, saturating at `u64::MAX`. Every shard only grows,
    /// so a later read never returns less than an earlier one.
    fn load(&self) -> u64 {
        self.shards.iter().fold(0_u64, |total, shard| {
            total.saturating_add(shard.0.load(Ordering::Relaxed))
        })
    }
}

/// Shard of the calling thread, assigned round-robin on first use.
fn traffic_total_shard() -> usize {
    static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static SHARD: usize = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) % TRAFFIC_TOTAL_SHARDS;
    }
    SHARD.with(|shard| *shard)
}

/// Process-local, low-cardinality traffic and latency counters shared across
/// transactional runtime snapshot reloads.
#[derive(Debug, Default)]
pub struct RuntimeMetrics {
    #[cfg(target_os = "macos")]
    peer_host: OnceLock<Arc<dyn std::any::Any + Send + Sync>>,
    interface_traffic: Arc<interface_traffic::InterfaceTraffic>,
    ip_rewrite_reflect: AtomicU64,
    ip_rewrite_reject: AtomicU64,
    ip_rewrite_drop: AtomicU64,
    ip_rewrite_response_drops: AtomicU64,
    upload_bytes_total: ShardedTotal,
    download_bytes_total: ShardedTotal,
    outbound_connect: LatencyHistogram,
    first_remote_byte: LatencyHistogram,
    group_probe: LatencyHistogram,
    smart_tcp_retransmission_samples: AtomicU64,
    smart_tcp_retransmitted_segments: AtomicU64,
    smart_tcp_segments_out: AtomicU64,
    smart_tcp_unsupported_platform: AtomicU64,
    smart_tcp_unsupported_transport: AtomicU64,
    smart_tcp_sampling_errors: AtomicU64,
    upload_bytes_per_second: AtomicU64,
    download_bytes_per_second: AtomicU64,
    sampled_at_unix_ms: AtomicU64,
    rate_window: StdMutex<Option<TrafficRateWindow>>,
    traffic_history: TrafficHistory,
}

impl RuntimeMetrics {
    #[cfg(target_os = "macos")]
    pub(crate) fn peer_host_or_init<T: Send + Sync + 'static>(
        &self,
        init: impl FnOnce() -> Arc<T>,
    ) -> Arc<T> {
        let erased = self
            .peer_host
            .get_or_init(|| init() as Arc<dyn std::any::Any + Send + Sync>);
        Arc::clone(erased)
            .downcast::<T>()
            .expect("peer_host slot initialized with a single type")
    }

    pub(crate) fn meter_udp_socket<'a>(
        &'a self,
        socket: &'a tokio::net::UdpSocket,
    ) -> MeteredUdpSocket<'a> {
        self.udp_traffic_context().meter(socket)
    }

    pub(crate) fn tcp_traffic_context(&self) -> spike_transport::TcpTrafficContext {
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        {
            spike_transport::TcpTrafficContext::new(Arc::clone(&self.interface_traffic) as Arc<_>)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
        {
            spike_transport::TcpTrafficContext::default()
        }
    }

    pub(crate) fn outbound_traffic_context(&self) -> spike_transport::tasks::WorkerContext {
        spike_transport::tasks::WorkerContext::capture()
            .with_tcp_traffic(self.tcp_traffic_context())
            .with_udp_traffic(self.udp_traffic_context())
    }

    pub(crate) fn udp_traffic_context(&self) -> spike_transport::UdpTrafficContext {
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        {
            spike_transport::UdpTrafficContext::new(Arc::clone(&self.interface_traffic) as Arc<_>)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
        {
            spike_transport::UdpTrafficContext::default()
        }
    }

    pub fn interface_traffic_snapshot(&self) -> InterfaceTrafficSnapshot {
        self.interface_traffic.snapshot()
    }

    pub(crate) fn record_ip_rewrite(&self, action: crate::profile::IpRewriteAction) {
        use crate::profile::IpRewriteAction;
        let counter = match action {
            IpRewriteAction::Reflect => &self.ip_rewrite_reflect,
            IpRewriteAction::Reject => &self.ip_rewrite_reject,
            IpRewriteAction::Drop => &self.ip_rewrite_drop,
        };
        saturating_atomic_add(counter, 1);
    }

    pub(crate) fn record_ip_rewrite_response_drop(&self) {
        saturating_atomic_add(&self.ip_rewrite_response_drops, 1);
    }

    pub(crate) fn ip_rewrite_snapshot(&self) -> crate::runtime::ControlIpRewriteMetrics {
        crate::runtime::ControlIpRewriteMetrics {
            reflect_packets_total: self.ip_rewrite_reflect.load(Ordering::Relaxed),
            reject_packets_total: self.ip_rewrite_reject.load(Ordering::Relaxed),
            drop_packets_total: self.ip_rewrite_drop.load(Ordering::Relaxed),
            response_drops_total: self.ip_rewrite_response_drops.load(Ordering::Relaxed),
        }
    }

    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) async fn new_persistent(path: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            traffic_history: TrafficHistory::open(path).await,
            ..Self::default()
        })
    }

    fn add_upload_bytes(&self, bytes: u64) {
        self.upload_bytes_total.add(bytes);
    }

    fn add_download_bytes(&self, bytes: u64) {
        self.download_bytes_total.add(bytes);
    }

    pub(crate) fn observe_outbound_connect(&self, duration: Duration) {
        self.outbound_connect.observe(duration);
    }

    pub(crate) fn observe_group_probe(&self, duration: Duration) {
        self.group_probe.observe(duration);
    }

    pub(crate) fn observe_smart_tcp_retransmission(
        &self,
        source: crate::runtime::transport::tcp_retransmission::TcpRetransmissionSource,
        sample: Option<crate::runtime::transport::tcp_retransmission::TcpRetransmissionSample>,
    ) {
        use crate::runtime::transport::tcp_retransmission::TcpRetransmissionSource;

        match source {
            TcpRetransmissionSource::LinuxTcpInfo
            | TcpRetransmissionSource::MacosTcpConnectionInfo
            | TcpRetransmissionSource::WindowsTcpInfo => {
                if let Some(sample) = sample {
                    saturating_atomic_add(&self.smart_tcp_retransmission_samples, 1);
                    saturating_atomic_add(
                        &self.smart_tcp_retransmitted_segments,
                        sample.retransmitted_segments,
                    );
                    saturating_atomic_add(&self.smart_tcp_segments_out, sample.segments_out);
                }
            }
            TcpRetransmissionSource::UnsupportedPlatform => {
                saturating_atomic_add(&self.smart_tcp_unsupported_platform, 1);
            }
            TcpRetransmissionSource::UnsupportedTransport => {
                saturating_atomic_add(&self.smart_tcp_unsupported_transport, 1);
            }
            TcpRetransmissionSource::SamplingError => {
                saturating_atomic_add(&self.smart_tcp_sampling_errors, 1);
            }
            TcpRetransmissionSource::NotObserved => {}
        }
    }

    pub(crate) fn traffic_snapshot(&self) -> TrafficMetricsSnapshot {
        TrafficMetricsSnapshot {
            upload_bytes_total: self.upload_bytes_total.load(),
            download_bytes_total: self.download_bytes_total.load(),
            upload_bytes_per_second: self.upload_bytes_per_second.load(Ordering::Relaxed),
            download_bytes_per_second: self.download_bytes_per_second.load(Ordering::Relaxed),
            sampled_at_unix_ms: self.sampled_at_unix_ms.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn traffic_overview(&self) -> crate::runtime::ControlTrafficOverview {
        self.traffic_history.snapshot(self.traffic_snapshot())
    }

    pub(crate) fn traffic_stat_records(
        &self,
        period: crate::runtime::ControlTrafficStatPeriod,
    ) -> crate::runtime::ControlTrafficStatRecords {
        self.traffic_history
            .stat_records(period, unix_time_millis())
    }

    fn record_finished_connection(&self, connection: &ControlConnection) {
        self.traffic_history
            .record_connection_at(connection, unix_time_millis());
    }

    pub(crate) fn sample_traffic_rate(&self, now: Instant, sampled_at_unix_ms: u64) {
        let upload_total = self.upload_bytes_total.load();
        let download_total = self.download_bytes_total.load();
        let mut window = self
            .rate_window
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(previous) = *window else {
            *window = Some(TrafficRateWindow {
                upload_total,
                download_total,
                sampled_at: now,
            });
            self.sampled_at_unix_ms
                .store(sampled_at_unix_ms, Ordering::Relaxed);
            return;
        };
        let elapsed_ms = now
            .saturating_duration_since(previous.sampled_at)
            .as_millis();
        if elapsed_ms < MIN_RATE_WINDOW_MS {
            return;
        }
        self.upload_bytes_per_second.store(
            bytes_per_second(upload_total, previous.upload_total, elapsed_ms),
            Ordering::Relaxed,
        );
        self.download_bytes_per_second.store(
            bytes_per_second(download_total, previous.download_total, elapsed_ms),
            Ordering::Relaxed,
        );
        self.sampled_at_unix_ms
            .store(sampled_at_unix_ms, Ordering::Relaxed);
        *window = Some(TrafficRateWindow {
            upload_total,
            download_total,
            sampled_at: now,
        });
        self.traffic_history.observe_totals(self.traffic_snapshot());
    }

    /// Records traffic observed since the last sample and persists history.
    /// Shutdown calls this after the connection drain, once the periodic
    /// sampler has stopped.
    pub(crate) async fn flush_traffic_history(&self, sampled_at_unix_ms: u64) {
        self.traffic_history.observe_totals(TrafficMetricsSnapshot {
            sampled_at_unix_ms,
            ..self.traffic_snapshot()
        });
        self.traffic_history.flush().await;
    }

    pub(crate) fn latency_snapshot(&self) -> RuntimeLatencyMetricsSnapshot {
        RuntimeLatencyMetricsSnapshot {
            outbound_connect: self.outbound_connect.snapshot(),
            first_remote_byte: self.first_remote_byte.snapshot(),
            group_probe: self.group_probe.snapshot(),
        }
    }

    pub(crate) fn smart_tcp_retransmission_snapshot(
        &self,
    ) -> SmartTcpRetransmissionMetricsSnapshot {
        SmartTcpRetransmissionMetricsSnapshot {
            samples_total: self
                .smart_tcp_retransmission_samples
                .load(Ordering::Relaxed),
            retransmitted_segments_total: self
                .smart_tcp_retransmitted_segments
                .load(Ordering::Relaxed),
            segments_out_total: self.smart_tcp_segments_out.load(Ordering::Relaxed),
            unsupported_platform_total: self.smart_tcp_unsupported_platform.load(Ordering::Relaxed),
            unsupported_transport_total: self
                .smart_tcp_unsupported_transport
                .load(Ordering::Relaxed),
            sampling_errors_total: self.smart_tcp_sampling_errors.load(Ordering::Relaxed),
        }
    }
}

/// Adds with one atomic add instead of a compare-and-swap loop. A sum past
/// `u64::MAX` pins the counter there. Between the wrapping add and that store
/// a racing reader can see the wrapped value, which takes 16 EiB on one
/// counter to reach.
fn saturating_atomic_add(counter: &AtomicU64, amount: u64) {
    if amount == 0 {
        return;
    }
    if counter
        .fetch_add(amount, Ordering::Relaxed)
        .checked_add(amount)
        .is_none()
    {
        counter.store(u64::MAX, Ordering::Relaxed);
    }
}

fn bytes_per_second(current: u64, previous: u64, elapsed_ms: u128) -> u64 {
    let delta = u128::from(current.saturating_sub(previous));
    u64::try_from(delta.saturating_mul(1_000) / elapsed_ms).unwrap_or(u64::MAX)
}

pub(crate) fn unix_time_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub(crate) async fn run_traffic_rate_sampler(metrics: Arc<RuntimeMetrics>) {
    let mut ticker = tokio::time::interval(TRAFFIC_RATE_SAMPLE_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut ticks = 0_u8;
    loop {
        ticker.tick().await;
        metrics.sample_traffic_rate(Instant::now(), unix_time_millis());
        ticks = ticks.wrapping_add(1);
        if ticks >= 30 {
            metrics.traffic_history.flush().await;
            ticks = 0;
        }
    }
}

pub(crate) const CONNECTION_KILLED_ERROR: &str = "connection killed by control API";
pub(crate) const CONNECTION_POLICY_CHANGED_ERROR: &str =
    "connection killed because its policy route changed";
pub(crate) const CONNECTION_SHUTDOWN_ERROR: &str = "connection closed during shutdown";
pub(crate) const CONNECTION_SYSTEM_WAKE_ERROR: &str = "connection closed after system wake";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum ConnectionCancellation {
    #[default]
    None,
    Control,
    PolicyChanged,
    Shutdown,
    SystemWake,
}

#[derive(Debug, Clone)]
pub struct ConnectionActivityMarker {
    counters: Arc<ConnectionCounters>,
    started: Instant,
    runtime_metrics: Arc<RuntimeMetrics>,
}

/// The upload and download relay halves each add to their own byte counter
/// for every chunk, so the two counters sit on separate cache lines, apart
/// from the rarely written activity time and first-byte flag.
#[derive(Debug)]
struct ConnectionCounters {
    last_activity_millis: AtomicU64,
    upload_bytes: CacheLineCounter,
    download_bytes: CacheLineCounter,
    first_remote_byte_recorded: std::sync::atomic::AtomicBool,
    modified: std::sync::atomic::AtomicBool,
}

impl ConnectionActivityMarker {
    fn new(runtime_metrics: Arc<RuntimeMetrics>) -> Self {
        Self {
            counters: Arc::new(ConnectionCounters {
                last_activity_millis: AtomicU64::new(monotonic_millis()),
                upload_bytes: CacheLineCounter::default(),
                download_bytes: CacheLineCounter::default(),
                first_remote_byte_recorded: std::sync::atomic::AtomicBool::new(false),
                modified: std::sync::atomic::AtomicBool::new(false),
            }),
            started: Instant::now(),
            runtime_metrics,
        }
    }

    pub(crate) fn mark(&self) {
        self.record_activity_millis(monotonic_millis());
    }

    fn record_activity_millis(&self, activity_millis: u64) {
        // Both relay directions mark every chunk, mostly within the same
        // millisecond; only a newer time needs the atomic write.
        let last_activity = &self.counters.last_activity_millis;
        if activity_millis > last_activity.load(Ordering::Relaxed) {
            last_activity.fetch_max(activity_millis, Ordering::Relaxed);
        }
    }

    fn idle_for(&self) -> Duration {
        Duration::from_millis(
            monotonic_millis()
                .saturating_sub(self.counters.last_activity_millis.load(Ordering::Relaxed)),
        )
    }

    pub fn add_upload_bytes(&self, bytes: usize) {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        self.runtime_metrics.add_upload_bytes(bytes);
        saturating_atomic_add(&self.counters.upload_bytes.0, bytes);
    }

    pub fn add_download_bytes(&self, bytes: usize) {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        self.runtime_metrics.add_download_bytes(bytes);
        saturating_atomic_add(&self.counters.download_bytes.0, bytes);
    }

    pub(crate) fn record_first_remote_byte(&self) {
        // Called for every remote read; after the first one a plain load
        // answers without the compare-and-swap taking the line exclusively.
        let recorded = &self.counters.first_remote_byte_recorded;
        if !recorded.load(Ordering::Relaxed)
            && recorded
                .compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.runtime_metrics
                .first_remote_byte
                .observe(self.started.elapsed());
        }
    }

    /// Records that a rewrite, map-local rule or script changed traffic on
    /// this connection.
    pub(crate) fn mark_modified(&self) {
        self.counters.modified.store(true, Ordering::Relaxed);
    }

    fn modified(&self) -> bool {
        self.counters.modified.load(Ordering::Relaxed)
    }

    fn bytes(&self) -> (u64, u64) {
        (
            self.counters.upload_bytes.0.load(Ordering::Relaxed),
            self.counters.download_bytes.0.load(Ordering::Relaxed),
        )
    }
}

fn monotonic_millis() -> u64 {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    ORIGIN
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

pub struct TrackedConnection {
    id: u64,
    cancellation: watch::Receiver<ConnectionCancellation>,
    activity: ConnectionActivityMarker,
    finished: Arc<AtomicBool>,
    log: Weak<ConnectionLog>,
    drop_cleanup_armed: bool,
}

impl TrackedConnection {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn kill_requested(&self) -> bool {
        *self.cancellation.borrow() != ConnectionCancellation::None
    }

    pub(crate) fn system_wake_requested(&self) -> bool {
        *self.cancellation.borrow() == ConnectionCancellation::SystemWake
    }

    pub fn activity_marker(&self) -> ConnectionActivityMarker {
        self.activity.clone()
    }

    pub(crate) fn delegate_drop_cleanup(&mut self) {
        self.drop_cleanup_armed = false;
    }

    pub(crate) async fn run<F, T>(&mut self, operation: F) -> Result<T>
    where
        F: Future<Output = Result<T>>,
    {
        tokio::select! {
            result = operation => result,
            reason = wait_for_cancellation(&mut self.cancellation) => {
                match reason {
                    ConnectionCancellation::Control => bail!(CONNECTION_KILLED_ERROR),
                    ConnectionCancellation::PolicyChanged => {
                        bail!(CONNECTION_POLICY_CHANGED_ERROR)
                    }
                    ConnectionCancellation::Shutdown => bail!(CONNECTION_SHUTDOWN_ERROR),
                    ConnectionCancellation::SystemWake => bail!(CONNECTION_SYSTEM_WAKE_ERROR),
                    ConnectionCancellation::None => unreachable!("cancellation wait returned none"),
                }
            }
        }
    }
}

impl Drop for TrackedConnection {
    fn drop(&mut self) {
        if !self.drop_cleanup_armed || self.finished.swap(true, Ordering::AcqRel) {
            return;
        }
        let Some(log) = self.log.upgrade() else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let id = self.id;
        runtime.spawn(async move {
            log.finish_inner(
                id,
                false,
                Some("connection handler dropped before explicit finish".to_string()),
                Some("abandoned".to_string()),
            )
            .await;
        });
    }
}

async fn wait_for_cancellation(
    cancellation: &mut watch::Receiver<ConnectionCancellation>,
) -> ConnectionCancellation {
    loop {
        let reason = *cancellation.borrow_and_update();
        if reason != ConnectionCancellation::None {
            return reason;
        }
        if cancellation.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedRouteIdentity {
    pub policy_chain: Vec<String>,
    pub node: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LiveRouteSnapshot {
    pub id: u64,
    pub route: ResolvedRouteIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActiveRouteRetestBatch {
    pub routes: Vec<LiveRouteSnapshot>,
    pub pending: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecordedResolvedRoute {
    pub snapshot: LiveRouteSnapshot,
    pub pending_groups: std::collections::BTreeSet<String>,
}

#[derive(Debug)]
struct LiveConn {
    id: u64,
    view: Arc<ControlConnection>,
    /// Host used for dial-time policy resolution, without display annotations.
    dial_host: String,
    resolved_leaf: String,
    resolved_chain: String,
    traffic_policy: String,
    resolved_route: Option<ResolvedRouteIdentity>,
    pending_route_retests: std::collections::BTreeSet<String>,
    started: Instant,
    cancellation: watch::Sender<ConnectionCancellation>,
    cancellation_reason: ConnectionCancellation,
    activity: ConnectionActivityMarker,
    finished: Arc<AtomicBool>,
    /// `ConnectionState::sequence` after the last change to `view` or to the
    /// cancellation state, so change feeds can send only what moved.
    revision: u64,
}

pub(crate) struct LiveConnectionSnapshot {
    pub(crate) revision: u64,
    pub(crate) view: Arc<ControlConnection>,
    pub(crate) duration_ms: u128,
    kill_requested: bool,
    pub(crate) modified: bool,
    pub(crate) upload_bytes: u64,
    pub(crate) download_bytes: u64,
}

fn cancel_after_system_wake(connection: &mut LiveConn) -> bool {
    let leaf = connection
        .resolved_route
        .as_ref()
        .map_or(connection.view.policy.as_str(), |route| route.node.as_str());
    let local = connection.dial_host.eq_ignore_ascii_case("localhost")
        || connection
            .dial_host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if (leaf == "DIRECT" && local) || connection.cancellation_reason != ConnectionCancellation::None
    {
        return false;
    }
    connection.cancellation_reason = ConnectionCancellation::SystemWake;
    connection
        .cancellation
        .send_replace(ConnectionCancellation::SystemWake);
    true
}

impl LiveConnectionSnapshot {
    pub(crate) fn materialize(self) -> ControlConnection {
        let mut record = (*self.view).clone();
        record.duration_ms = Some(self.duration_ms);
        record.kill_requested = self.kill_requested;
        record.modified |= self.modified;
        record.upload_bytes = self.upload_bytes;
        record.download_bytes = self.download_bytes;
        record
    }
}

#[derive(Debug, Default)]
struct ConnectionState {
    wake_cutoff: u64,
    sequence: u64,
    live: HashMap<u64, LiveConn>,
    recent: VecDeque<Arc<ControlConnection>>,
    started_total: u64,
    finished_total: u64,
    succeeded_total: u64,
    failed_total: u64,
    idle_timeouts_total: u64,
    kill_requests_total: u64,
    finished_policy_traffic: BTreeMap<String, TrafficRankValue>,
    /// `(sequence, id)` for live connections that finished, oldest first,
    /// bounded by `MAX_LIVE_REMOVALS`.
    live_removals: VecDeque<(u64, u64)>,
    /// Change cursors older than this cannot be answered incrementally.
    changes_floor: u64,
    /// Tells event subscribers that the lists changed.
    notifier: Option<Arc<ChangeNotifier>>,
}

/// Finished live ids remembered for change feeds. A poller that falls this
/// many removals behind gets a full list instead.
const MAX_LIVE_REMOVALS: usize = 4096;

impl ConnectionState {
    /// Advances the sequence and stamps connection `id` as changed by it.
    fn touch(&mut self, id: u64) {
        self.sequence = self.sequence.saturating_add(1);
        let sequence = self.sequence;
        if let Some(connection) = self.live.get_mut(&id) {
            connection.revision = sequence;
        }
        self.notify();
    }

    fn notify(&self) {
        if let Some(notifier) = &self.notifier {
            notifier.note(self.sequence);
        }
    }

    /// Advances the sequence for a live connection that just left `live`.
    fn touch_removed(&mut self, id: u64) {
        self.sequence = self.sequence.saturating_add(1);
        if self.live_removals.len() >= MAX_LIVE_REMOVALS
            && let Some((dropped, _)) = self.live_removals.pop_front()
        {
            self.changes_floor = self.changes_floor.max(dropped);
        }
        self.live_removals.push_back((self.sequence, id));
        self.notify();
    }

    fn reserve_traffic_policy(&mut self, policy: &str) -> String {
        let label = if self.finished_policy_traffic.contains_key(policy)
            || self.finished_policy_traffic.len() < MAX_POLICY_TRAFFIC_KEYS
        {
            policy
        } else {
            "Other"
        };
        self.finished_policy_traffic
            .entry(label.to_owned())
            .or_default();
        label.to_owned()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConnectionMetricsSnapshot {
    pub live: usize,
    pub started_total: u64,
    pub finished_total: u64,
    pub succeeded_total: u64,
    pub failed_total: u64,
    pub idle_timeouts_total: u64,
    pub kill_requests_total: u64,
    pub active_upload_bytes: u64,
    pub active_download_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillConnectionStatus {
    Requested,
    AlreadyRequested,
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ShutdownConnectionSnapshot {
    pub(crate) live: usize,
    pub(crate) idle: usize,
    pub(crate) recently_active: usize,
    pub(crate) cancelled_idle: usize,
}

/// Lifecycle event payloads borrow the values the connection record takes
/// ownership of, so each payload is serialized once without cloning them.
#[derive(Serialize)]
struct ConnectionStartedEvent<'a> {
    id: u64,
    peer: &'a str,
    host: &'a str,
    port: u16,
    policy: &'a str,
    kind: &'a str,
    started_unix_ms: u128,
}

#[derive(Serialize)]
struct ConnectionProcessEvent<'a> {
    id: u64,
    process: Option<&'a crate::runtime::ControlProcessMetadata>,
}

#[derive(Serialize)]
struct ConnectionClientEvent<'a> {
    id: u64,
    client: Option<&'a crate::runtime::ControlClientMetadata>,
}

#[derive(Debug)]
pub struct ConnectionLog {
    next_id: AtomicU64,
    state: RwLock<ConnectionState>,
    // Bound concurrent deep-copy work without holding the connection table
    // lock while readers wait. This is separate from connection admission.
    snapshot_permits: tokio::sync::Semaphore,
    max_recent: usize,
    // Distinguishes recent cursors issued by different logs or processes.
    epoch: u64,
    events: Option<Arc<RuntimeEventLog>>,
    runtime_metrics: Arc<RuntimeMetrics>,
    http_capture: Arc<crate::runtime::http_capture::HttpCaptureStore>,
    /// Coalesced revision announcements for `/spike/refresh/stream`.
    refresh: Arc<RefreshChannel>,
}

/// Live connections plus shared, immutable recent records.
pub(crate) struct ConnectionSnapshot {
    pub sequence: u64,
    pub live: Vec<ControlConnection>,
    /// Newest first; finished records never change.
    pub recent: Vec<Arc<ControlConnection>>,
    /// Connections this log has moved into `recent` so far.
    pub finished: u64,
    pub epoch: u64,
}

/// Position in the connection change history. The memory filter is part of it
/// because it decides which connections a client has been sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConnectionChangesCursor {
    pub epoch: u64,
    pub sequence: u64,
    pub finished: u64,
    pub filter: u64,
}

impl ConnectionChangesCursor {
    pub(crate) fn encode(self) -> String {
        format!(
            "{:x}-{}-{}-{:x}",
            self.epoch, self.sequence, self.finished, self.filter
        )
    }

    pub(crate) fn parse(cursor: &str) -> Option<Self> {
        let mut parts = cursor.split('-');
        let epoch = u64::from_str_radix(parts.next()?, 16).ok()?;
        let sequence = parts.next()?.parse().ok()?;
        let finished = parts.next()?.parse().ok()?;
        let filter = u64::from_str_radix(parts.next()?, 16).ok()?;
        parts.next().is_none().then_some(Self {
            epoch,
            sequence,
            finished,
            filter,
        })
    }
}

/// The connection log as seen from `since`, before the memory filter applies.
pub(crate) struct ConnectionChangesSnapshot {
    pub epoch: u64,
    pub sequence: u64,
    pub finished: u64,
    /// The cursor if it could be answered incrementally.
    pub since: Option<ConnectionChangesCursor>,
    /// Every live connection with the revision of its last change.
    pub live: Vec<LiveConnectionSnapshot>,
    /// Live ids that finished after `since`; empty without `since`.
    pub removed_live_ids: Vec<u64>,
    /// Newest first.
    pub recent: Vec<Arc<ControlConnection>>,
    /// Leading `recent` records finished after `since`; all without `since`.
    pub recent_newer: usize,
}

impl ConnectionSnapshot {
    pub(crate) fn recent_cursor(&self) -> String {
        format!("{:x}-{}", self.epoch, self.finished)
    }

    /// Number of leading `recent` records finished after `cursor`, or `None`
    /// when the cursor belongs to another log and the reader needs a full list.
    pub(crate) fn recent_newer_than(&self, cursor: &str) -> Option<usize> {
        let (epoch, finished) = cursor.split_once('-')?;
        let epoch = u64::from_str_radix(epoch, 16).ok()?;
        let finished = finished.parse::<u64>().ok()?;
        (epoch == self.epoch && finished <= self.finished)
            .then(|| usize::try_from(self.finished - finished).unwrap_or(usize::MAX))
    }
}

impl ConnectionLog {
    #[cfg(any(test, feature = "bench-internals"))]
    pub fn new(max_recent: usize) -> Arc<Self> {
        Self::new_inner(max_recent, None, RuntimeMetrics::new())
    }

    pub(crate) fn new_with_events(
        max_recent: usize,
        events: Arc<RuntimeEventLog>,
        runtime_metrics: Arc<RuntimeMetrics>,
        capture_path: PathBuf,
    ) -> Arc<Self> {
        Self::new_inner_with_capture(max_recent, Some(events), runtime_metrics, capture_path)
    }

    #[cfg(any(test, feature = "bench-internals", feature = "test-support"))]
    pub fn new_inner(
        max_recent: usize,
        events: Option<Arc<RuntimeEventLog>>,
        runtime_metrics: Arc<RuntimeMetrics>,
    ) -> Arc<Self> {
        Self::new_inner_with_capture(
            max_recent,
            events,
            runtime_metrics,
            std::env::temp_dir().join("spike-http-capture-test"),
        )
    }

    fn new_inner_with_capture(
        max_recent: usize,
        events: Option<Arc<RuntimeEventLog>>,
        runtime_metrics: Arc<RuntimeMetrics>,
        capture_path: PathBuf,
    ) -> Arc<Self> {
        static NEXT_EPOCH: AtomicU64 = AtomicU64::new(0);
        let started = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos() as u64);
        let refresh = RefreshChannel::new();
        let connections_notifier = refresh.notifier(RefreshList::Connections);
        let capture_notifier = refresh.notifier(RefreshList::HttpCapture);
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            snapshot_permits: tokio::sync::Semaphore::new(2),
            state: RwLock::new(ConnectionState {
                sequence: 0,
                live: HashMap::new(),
                recent: VecDeque::with_capacity(max_recent.min(256)),
                notifier: Some(connections_notifier),
                ..Default::default()
            }),
            max_recent: max_recent.max(16),
            epoch: started.wrapping_add(NEXT_EPOCH.fetch_add(1, Ordering::Relaxed)),
            events,
            runtime_metrics,
            http_capture: Arc::new(
                crate::runtime::http_capture::HttpCaptureStore::with_notifier(
                    capture_path,
                    Some(capture_notifier),
                ),
            ),
            refresh,
        })
    }

    /// Receiver of the announced connection and capture revisions.
    pub(crate) fn refresh_changes(&self) -> tokio::sync::watch::Receiver<RefreshRevisions> {
        self.refresh.subscribe()
    }

    pub(crate) fn http_capture(&self) -> Arc<crate::runtime::http_capture::HttpCaptureStore> {
        Arc::clone(&self.http_capture)
    }

    pub fn runtime_metrics(&self) -> Arc<RuntimeMetrics> {
        Arc::clone(&self.runtime_metrics)
    }

    pub async fn start(
        self: &Arc<Self>,
        peer: String,
        host: String,
        port: u16,
        policy: String,
        kind: &str,
    ) -> TrackedConnection {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let started_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let (cancellation, receiver) = watch::channel(ConnectionCancellation::None);
        let activity = ConnectionActivityMarker::new(Arc::clone(&self.runtime_metrics));
        let finished = Arc::new(AtomicBool::new(false));
        let started_event = self.events.as_ref().map(|_| {
            event_data(ConnectionStartedEvent {
                id,
                peer: &peer,
                host: &host,
                port,
                policy: &policy,
                kind,
                started_unix_ms,
            })
        });
        let mut state = self.state.write().await;
        let traffic_policy = state.reserve_traffic_policy(&policy);
        state.live.insert(
            id,
            LiveConn {
                id,
                view: Arc::new(ControlConnection {
                    id,
                    peer,
                    host: host.clone(),
                    port,
                    policy,
                    kind: kind.to_owned(),
                    ok: true,
                    error: None,
                    error_code: None,
                    end_reason: None,
                    started_unix_ms,
                    duration_ms: None,
                    kill_requested: false,
                    modified: false,
                    upload_bytes: 0,
                    download_bytes: 0,
                    process: None,
                    client: None,
                    http: None,
                    protocol: None,
                    application: None,
                    decision_trace: None,
                    timeline: vec![spike_control_types::ControlConnectionEvent {
                        elapsed_us: 0,
                        category: "Connection".into(),
                        message: format!("Tracking {kind} connection"),
                        phase: None,
                        duration_us: None,
                    }],
                }),
                dial_host: host,
                resolved_leaf: String::new(),
                resolved_chain: String::new(),
                traffic_policy,
                resolved_route: None,
                pending_route_retests: std::collections::BTreeSet::new(),
                started: Instant::now(),
                cancellation,
                cancellation_reason: ConnectionCancellation::None,
                activity: activity.clone(),
                finished: Arc::clone(&finished),
                revision: 0,
            },
        );
        state.started_total = state.started_total.saturating_add(1);
        // A start may have reserved its ID before sleep but waited for this lock
        // until after wake cleanup. Apply the same cutoff to late admission.
        if id < state.wake_cutoff {
            let connection = state.live.get_mut(&id).expect("just inserted connection");
            cancel_after_system_wake(connection);
        }
        state.touch(id);
        drop(state);
        if let (Some(events), Some(data)) = (&self.events, started_event) {
            events.publish_value("connection.started", data);
        }
        TrackedConnection {
            id,
            cancellation: receiver,
            activity,
            finished,
            log: Arc::downgrade(self),
            drop_cleanup_armed: true,
        }
    }

    pub(crate) async fn set_process_metadata(
        &self,
        id: u64,
        process: Option<crate::runtime::ControlProcessMetadata>,
    ) {
        let event = self.events.as_ref().map(|_| {
            event_data(ConnectionProcessEvent {
                id,
                process: process.as_ref(),
            })
        });
        let mut state = self.state.write().await;
        if let Some(connection) = state.live.get_mut(&id) {
            Arc::make_mut(&mut connection.view).process = process;
            state.touch(id);
            drop(state);
            if let (Some(events), Some(data)) = (&self.events, event) {
                events.publish_value("connection.process-resolved", data);
            }
        }
    }

    pub(crate) async fn set_client_metadata(
        &self,
        id: u64,
        client: Option<crate::runtime::ControlClientMetadata>,
    ) {
        let event = self.events.as_ref().map(|_| {
            event_data(ConnectionClientEvent {
                id,
                client: client.as_ref(),
            })
        });
        let mut state = self.state.write().await;
        if let Some(connection) = state.live.get_mut(&id) {
            Arc::make_mut(&mut connection.view).client = client;
            state.touch(id);
            drop(state);
            if let (Some(events), Some(data)) = (&self.events, event) {
                events.publish_value("connection.client-resolved", data);
            }
        }
    }

    pub(crate) async fn record_http_request(&self, id: u64, method: String, url: String) {
        let mut state = self.state.write().await;
        if let Some(connection) = state.live.get_mut(&id) {
            Arc::make_mut(&mut connection.view).http =
                Some(crate::runtime::ControlConnectionHttp { method, url });
            state.touch(id);
        }
    }

    /// Records what a flow's first bytes revealed. A known application is kept.
    pub(crate) async fn record_first_bytes(
        &self,
        id: u64,
        protocol: Option<&'static str>,
        application: Option<&'static str>,
    ) {
        if protocol.is_none() && application.is_none() {
            return;
        }
        let mut state = self.state.write().await;
        if let Some(connection) = state.live.get_mut(&id) {
            let view = Arc::make_mut(&mut connection.view);
            if let Some(protocol) = protocol {
                view.protocol = Some(protocol.into());
            }
            if let Some(application) = application {
                view.application.get_or_insert_with(|| application.into());
            }
            state.touch(id);
        }
    }

    pub(crate) async fn set_protocol(&self, id: u64, protocol: &'static str) {
        let mut state = self.state.write().await;
        if let Some(connection) = state.live.get_mut(&id) {
            Arc::make_mut(&mut connection.view).protocol = Some(protocol.into());
            state.touch(id);
        }
    }

    pub async fn finish(&self, id: u64, ok: bool, error: Option<String>) {
        self.finish_inner(id, ok, error, None).await;
    }

    pub async fn finish_idle_timeout(&self, id: u64) {
        self.finish_inner(id, true, None, Some("idle_timeout".to_string()))
            .await;
    }

    #[cfg(test)]
    pub(crate) async fn hold_finish_lock_for_test(
        &self,
        acquired: tokio::sync::oneshot::Sender<()>,
        release: tokio::sync::oneshot::Receiver<()>,
    ) {
        let _state = self.state.write().await;
        let _ = acquired.send(());
        let _ = release.await;
    }

    async fn finish_inner(
        &self,
        id: u64,
        ok: bool,
        error: Option<String>,
        end_reason: Option<String>,
    ) {
        let mut state = self.state.write().await;
        if let Some(connection) = state.live.remove(&id) {
            connection.finished.store(true, Ordering::Release);
            let (ok, error, end_reason) = match connection.cancellation_reason {
                ConnectionCancellation::None => (ok, error, end_reason),
                ConnectionCancellation::Control => (
                    false,
                    Some(CONNECTION_KILLED_ERROR.to_string()),
                    Some("killed".to_string()),
                ),
                ConnectionCancellation::PolicyChanged => (
                    false,
                    Some(CONNECTION_POLICY_CHANGED_ERROR.to_string()),
                    Some("policy_changed".to_string()),
                ),
                ConnectionCancellation::Shutdown => (
                    false,
                    Some(CONNECTION_SHUTDOWN_ERROR.to_string()),
                    Some("shutdown".to_string()),
                ),
                ConnectionCancellation::SystemWake => (true, None, Some("system_wake".to_string())),
            };
            let idle_timeout = end_reason.as_deref() == Some("idle_timeout");
            let mut record = Arc::unwrap_or_clone(connection.view);
            record.ok = ok;
            record.error_code = error
                .as_deref()
                .and_then(crate::runtime::user_error::status_message_code);
            record.error = error;
            record.end_reason = end_reason;
            record.duration_ms = Some(connection.started.elapsed().as_millis());
            let elapsed_us = connection.started.elapsed().as_micros();
            let active_us = record
                .timeline
                .iter()
                .rev()
                .find(|event| event.phase.as_deref() == Some("establish"))
                .map(|event| elapsed_us.saturating_sub(event.elapsed_us));
            let message = format!(
                "Disconnect: {}",
                record
                    .end_reason
                    .as_deref()
                    .or(record.error.as_deref())
                    .unwrap_or("completed")
            );
            push_connection_event(
                &mut record,
                elapsed_us,
                "Connection",
                message,
                active_us.map(|_| "active"),
                active_us,
            );
            record.kill_requested = matches!(
                connection.cancellation_reason,
                ConnectionCancellation::Control | ConnectionCancellation::PolicyChanged
            );
            (record.upload_bytes, record.download_bytes) = connection.activity.bytes();
            record.modified |= connection.activity.modified();
            add_traffic(
                state
                    .finished_policy_traffic
                    .get_mut(&connection.traffic_policy)
                    .expect("policy traffic label was reserved at connection start"),
                record.upload_bytes,
                record.download_bytes,
            );
            let record = Arc::new(record);
            state.recent.push_front(Arc::clone(&record));
            while state.recent.len() > self.max_recent {
                state.recent.pop_back();
            }
            state.finished_total = state.finished_total.saturating_add(1);
            if record.ok {
                state.succeeded_total = state.succeeded_total.saturating_add(1);
            } else {
                state.failed_total = state.failed_total.saturating_add(1);
            }
            if idle_timeout {
                state.idle_timeouts_total = state.idle_timeouts_total.saturating_add(1);
            }
            state.touch_removed(id);
            drop(state);
            self.runtime_metrics
                .record_finished_connection(record.as_ref());
            if let Some(events) = &self.events {
                events.publish("connection.finished", record.as_ref());
            }
        }
    }

    /// Start a group route retest under the same lock used to publish a
    /// completed dial. Unresolved connections remember the group so a late
    /// route cannot miss the retest.
    pub(crate) async fn begin_active_route_retest(&self, group: &str) -> ActiveRouteRetestBatch {
        let mut state = self.state.write().await;
        let mut routes = Vec::new();
        let mut pending = 0usize;
        for connection in state.live.values_mut() {
            if let Some(route) = connection.resolved_route.clone() {
                routes.push(LiveRouteSnapshot {
                    id: connection.id,
                    route,
                });
            } else if connection.pending_route_retests.insert(group.to_string()) {
                pending = pending.saturating_add(1);
            }
        }
        ActiveRouteRetestBatch { routes, pending }
    }

    /// Publish a structured route and atomically collect every group retest
    /// that began while this connection was still dialing.
    pub(crate) async fn record_resolved_route(
        &self,
        id: u64,
        identity: ResolvedRouteIdentity,
        display_chain: String,
    ) -> Option<RecordedResolvedRoute> {
        let mut state = self.state.write().await;
        let connection = state.live.get_mut(&id)?;
        connection.resolved_leaf = identity.node.clone();
        connection.resolved_chain = display_chain;
        connection.resolved_route = Some(identity.clone());
        let elapsed_us = connection.started.elapsed().as_micros();
        let view = Arc::make_mut(&mut connection.view);
        let dial_started = view
            .timeline
            .iter()
            .rev()
            .find(|event| event.category == "Connector")
            .map(|event| event.elapsed_us);
        push_connection_event(
            view,
            elapsed_us,
            "Connector",
            format!(
                "Outbound connection established via {}",
                connection.resolved_chain
            ),
            dial_started.map(|_| "establish"),
            dial_started.map(|start| elapsed_us.saturating_sub(start)),
        );
        if let Some(trace) = Arc::make_mut(&mut connection.view).decision_trace.as_mut() {
            trace.route = crate::runtime::ControlConnectionRouteDecision::from_policy_chain(
                identity.policy_chain.clone(),
                Some(identity.node.clone()),
            );
        }
        let pending_groups = std::mem::take(&mut connection.pending_route_retests);
        state.touch(id);
        Some(RecordedResolvedRoute {
            snapshot: LiveRouteSnapshot {
                id,
                route: identity,
            },
            pending_groups,
        })
    }

    pub(crate) async fn record_decision_trace(
        &self,
        id: u64,
        trace: crate::runtime::ControlConnectionDecisionTrace,
    ) {
        let mut state = self.state.write().await;
        if let Some(connection) = state.live.get_mut(&id) {
            let elapsed_us = connection.started.elapsed().as_micros();
            let view = Arc::make_mut(&mut connection.view);
            push_connection_event(
                view,
                elapsed_us,
                "DNS",
                format!(
                    "Resolution: {}; addresses: {}",
                    trace.dns.mode,
                    trace.dns.addresses.join(", ")
                ),
                None,
                None,
            );
            push_connection_event(
                view,
                elapsed_us,
                "Rule",
                format!(
                    "Rule matched: {} {}",
                    trace.rule,
                    trace.rule_value.as_deref().unwrap_or("")
                ),
                None,
                None,
            );
            // The trace keeps every sub-rule; the bounded timeline names the first few.
            const MAX_SUB_RULE_EVENTS: usize = 8;
            for sub_rule in trace.matched_sub_rules.iter().take(MAX_SUB_RULE_EVENTS) {
                push_connection_event(
                    view,
                    elapsed_us,
                    "Rule",
                    format!("Sub-rule matched: {sub_rule}"),
                    None,
                    None,
                );
            }
            if let Some(more) = trace
                .matched_sub_rules
                .len()
                .checked_sub(MAX_SUB_RULE_EVENTS)
                .filter(|more| *more > 0)
            {
                push_connection_event(
                    view,
                    elapsed_us,
                    "Rule",
                    format!("Sub-rules matched: {more} more"),
                    None,
                    None,
                );
            }
            push_connection_event(
                view,
                elapsed_us,
                "Rule",
                format!(
                    "Policy decision path: {}",
                    trace.route.policy_chain.join(" → ")
                ),
                None,
                None,
            );
            push_connection_event(
                view,
                elapsed_us,
                "Connector",
                format!("Preparing outbound via {}", trace.rule_policy),
                None,
                None,
            );
            Arc::make_mut(&mut connection.view).decision_trace = Some(trace);
            state.touch(id);
        }
    }

    pub(crate) async fn record_rule_timing(&self, id: u64, duration: Duration) {
        let mut state = self.state.write().await;
        if let Some(connection) = state.live.get_mut(&id) {
            let elapsed = connection.started.elapsed().as_micros();
            push_connection_event(
                Arc::make_mut(&mut connection.view),
                elapsed,
                "Rule",
                "Rule evaluation completed (including required DNS lookups)".into(),
                Some("rule_dns"),
                Some(duration.as_micros()),
            );
            state.touch(id);
        }
    }

    /// Record the host the connection actually dialed against, used by policy
    /// retests so display-only host annotations never skew re-resolution.
    pub(crate) async fn set_dial_host(&self, id: u64, dial_host: String) {
        let mut state = self.state.write().await;
        if let Some(connection) = state.live.get_mut(&id) {
            connection.dial_host = dial_host;
        }
    }

    pub async fn kill(&self, id: u64) -> KillConnectionStatus {
        self.request_cancellation(id, ConnectionCancellation::Control)
            .await
    }

    #[cfg(any(target_os = "macos", windows, test))]
    pub(crate) fn sleep_connection_cutoff(&self) -> u64 {
        self.next_id.load(Ordering::Acquire)
    }

    #[cfg(any(target_os = "macos", windows, test))]
    pub(crate) async fn cancel_before_system_wake(&self, cutoff: u64) -> usize {
        let mut state = self.state.write().await;
        state.wake_cutoff = state.wake_cutoff.max(cutoff);
        let mut cancelled = 0;
        let next = state.sequence.saturating_add(1);
        for connection in state
            .live
            .values_mut()
            .filter(|connection| connection.id < cutoff)
        {
            if cancel_after_system_wake(connection) {
                connection.revision = next;
                cancelled += 1;
            }
        }
        if cancelled > 0 {
            state.sequence = next;
            state.notify();
        }
        cancelled
    }

    pub(crate) async fn kill_for_policy_change(&self, id: u64) -> KillConnectionStatus {
        self.request_cancellation(id, ConnectionCancellation::PolicyChanged)
            .await
    }

    pub(crate) async fn cancel_for_system_wake(&self, id: u64) -> KillConnectionStatus {
        self.request_cancellation(id, ConnectionCancellation::SystemWake)
            .await
    }

    async fn request_cancellation(
        &self,
        id: u64,
        reason: ConnectionCancellation,
    ) -> KillConnectionStatus {
        let mut state = self.state.write().await;
        if let Some(connection) = state.live.get_mut(&id) {
            if connection.cancellation_reason != ConnectionCancellation::None {
                return KillConnectionStatus::AlreadyRequested;
            }
            connection.cancellation_reason = reason;
            connection.cancellation.send_replace(reason);
            state.kill_requests_total = state.kill_requests_total.saturating_add(1);
            state.touch(id);
            if let Some(events) = &self.events {
                let reason = match reason {
                    ConnectionCancellation::Control => "control",
                    ConnectionCancellation::PolicyChanged => "policy_changed",
                    ConnectionCancellation::Shutdown => "shutdown",
                    ConnectionCancellation::SystemWake => "system_wake",
                    ConnectionCancellation::None => "none",
                };
                events.publish(
                    "connection.kill-requested",
                    serde_json::json!({ "id": id, "reason": reason }),
                );
            }
            return KillConnectionStatus::Requested;
        }
        if state
            .recent
            .iter()
            .any(|connection| connection.id == id && connection.kill_requested)
        {
            KillConnectionStatus::AlreadyRequested
        } else {
            KillConnectionStatus::NotFound
        }
    }

    pub(crate) async fn cancel_idle_for_shutdown(
        &self,
        idle_threshold: Duration,
    ) -> ShutdownConnectionSnapshot {
        let mut state = self.state.write().await;
        let mut idle = 0;
        let mut recently_active = 0;
        let mut cancelled_idle = 0;
        let next = state.sequence.saturating_add(1);
        for connection in state.live.values_mut() {
            if connection.activity.idle_for() >= idle_threshold {
                idle += 1;
                if connection.cancellation_reason == ConnectionCancellation::None {
                    connection.cancellation_reason = ConnectionCancellation::Shutdown;
                    connection
                        .cancellation
                        .send_replace(ConnectionCancellation::Shutdown);
                    connection.revision = next;
                    cancelled_idle += 1;
                }
            } else {
                recently_active += 1;
            }
        }
        if cancelled_idle > 0 {
            state.sequence = next;
            state.notify();
        }
        ShutdownConnectionSnapshot {
            live: state.live.len(),
            idle,
            recently_active,
            cancelled_idle,
        }
    }

    #[cfg(any(test, feature = "bench-internals"))]
    pub async fn snapshot(&self) -> (u64, Vec<ControlConnection>, Vec<ControlConnection>) {
        let _permit = self
            .snapshot_permits
            .acquire()
            .await
            .expect("snapshot semaphore closed");
        let state = self.state.read().await;
        let sequence = state.sequence;
        let live = snapshot_live_connections(&state);
        let recent: Vec<_> = state.recent.iter().cloned().collect();
        drop(state);
        let live = materialize_live_connections(live);
        let recent = recent.into_iter().map(|record| (*record).clone()).collect();
        (sequence, live, recent)
    }

    pub(crate) async fn snapshot_shared(&self) -> ConnectionSnapshot {
        let _permit = self
            .snapshot_permits
            .acquire()
            .await
            .expect("snapshot semaphore closed");
        let state = self.state.read().await;
        let sequence = state.sequence;
        let finished = state.finished_total;
        let live = snapshot_live_connections(&state);
        let recent = state.recent.iter().cloned().collect();
        drop(state);
        ConnectionSnapshot {
            sequence,
            live: materialize_live_connections(live),
            recent,
            finished,
            epoch: self.epoch,
        }
    }

    /// Reads what changed after `since`. A cursor from another log, from the
    /// future, or older than the retained removals is treated as absent.
    pub(crate) async fn snapshot_changes(
        &self,
        since: Option<ConnectionChangesCursor>,
    ) -> ConnectionChangesSnapshot {
        let _permit = self
            .snapshot_permits
            .acquire()
            .await
            .expect("snapshot semaphore closed");
        let state = self.state.read().await;
        let since = since.filter(|cursor| {
            cursor.epoch == self.epoch
                && (state.changes_floor..=state.sequence).contains(&cursor.sequence)
                && cursor.finished <= state.finished_total
        });
        let removed_live_ids = since
            .map(|cursor| {
                state
                    .live_removals
                    .iter()
                    .filter(|(sequence, _)| *sequence > cursor.sequence)
                    .map(|(_, id)| *id)
                    .collect()
            })
            .unwrap_or_default();
        let recent_newer = since.map_or(usize::MAX, |cursor| {
            usize::try_from(state.finished_total - cursor.finished).unwrap_or(usize::MAX)
        });
        let snapshot = ConnectionChangesSnapshot {
            epoch: self.epoch,
            sequence: state.sequence,
            finished: state.finished_total,
            since,
            live: snapshot_live_connections(&state),
            removed_live_ids,
            recent: state.recent.iter().cloned().collect(),
            recent_newer,
        };
        drop(state);
        snapshot
    }

    pub(crate) async fn snapshot_live(&self) -> (u64, Vec<ControlConnection>) {
        let _permit = self
            .snapshot_permits
            .acquire()
            .await
            .expect("snapshot semaphore closed");
        let state = self.state.read().await;
        let sequence = state.sequence;
        let live = snapshot_live_connections(&state);
        drop(state);
        (sequence, materialize_live_connections(live))
    }

    pub(crate) async fn snapshot_recent(&self) -> (u64, Vec<ControlConnection>) {
        let _permit = self
            .snapshot_permits
            .acquire()
            .await
            .expect("snapshot semaphore closed");
        let state = self.state.read().await;
        let sequence = state.sequence;
        let recent: Vec<_> = state.recent.iter().cloned().collect();
        drop(state);
        (
            sequence,
            recent.into_iter().map(|record| (*record).clone()).collect(),
        )
    }

    /// Completed totals plus current live bytes, with one atomic lifecycle view.
    /// This state is not persisted and is shared by retained reload snapshots.
    pub(crate) async fn policy_traffic_totals(&self) -> Vec<crate::runtime::ControlTrafficRank> {
        let state = self.state.read().await;
        let mut totals = state.finished_policy_traffic.clone();
        for connection in state.live.values() {
            let (upload, download) = connection.activity.bytes();
            add_traffic(
                totals
                    .get_mut(&connection.traffic_policy)
                    .expect("policy traffic label was reserved at connection start"),
                upload,
                download,
            );
        }
        totals
            .into_iter()
            .map(|(label, value)| crate::runtime::ControlTrafficRank {
                label,
                upload_bytes: value.upload_bytes,
                download_bytes: value.download_bytes,
            })
            .collect()
    }

    /// Connection state revision and recent list length, for summaries. Read
    /// before `metrics` so a summary never claims a revision newer than its
    /// counters.
    pub(crate) async fn revision_and_recent(&self) -> (u64, usize) {
        let state = self.state.read().await;
        (state.sequence, state.recent.len())
    }

    pub(crate) async fn metrics(&self) -> ConnectionMetricsSnapshot {
        let state = self.state.read().await;
        let (active_upload_bytes, active_download_bytes) =
            state
                .live
                .values()
                .fold((0_u64, 0_u64), |(upload, download), connection| {
                    let (connection_upload, connection_download) = connection.activity.bytes();
                    (
                        upload.saturating_add(connection_upload),
                        download.saturating_add(connection_download),
                    )
                });
        ConnectionMetricsSnapshot {
            live: state.live.len(),
            started_total: state.started_total,
            finished_total: state.finished_total,
            succeeded_total: state.succeeded_total,
            failed_total: state.failed_total,
            idle_timeouts_total: state.idle_timeouts_total,
            kill_requests_total: state.kill_requests_total,
            active_upload_bytes,
            active_download_bytes,
        }
    }
}

// Capture one metadata version and the live scalar values under the state lock.
// Deep cloning and sorting happen only after releasing it.
fn snapshot_live_connections(state: &ConnectionState) -> Vec<LiveConnectionSnapshot> {
    state
        .live
        .values()
        .map(|connection| {
            let (upload_bytes, download_bytes) = connection.activity.bytes();
            LiveConnectionSnapshot {
                view: Arc::clone(&connection.view),
                revision: connection.revision,
                duration_ms: connection.started.elapsed().as_millis(),
                kill_requested: matches!(
                    connection.cancellation_reason,
                    ConnectionCancellation::Control | ConnectionCancellation::PolicyChanged
                ),
                modified: connection.activity.modified(),
                upload_bytes,
                download_bytes,
            }
        })
        .collect()
}

fn materialize_live_connections(snapshots: Vec<LiveConnectionSnapshot>) -> Vec<ControlConnection> {
    let mut records: Vec<_> = snapshots
        .into_iter()
        .map(LiveConnectionSnapshot::materialize)
        .collect();
    records.sort_unstable_by_key(|record| record.id);
    records
}

#[cfg(test)]
mod snapshot_tests;

#[cfg(test)]
mod policy_traffic_tests;

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench {
    use super::*;

    pub mod contention;
    pub mod traffic;

    pub struct ConnectionLogFixture {
        runtime: tokio::runtime::Runtime,
        log: Arc<ConnectionLog>,
        _live: Vec<TrackedConnection>,
    }

    impl ConnectionLogFixture {
        pub fn new(live_count: usize, recent_count: usize) -> Self {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build connection-log benchmark runtime");
            let log = ConnectionLog::new_inner(recent_count.max(16), None, RuntimeMetrics::new());
            runtime.block_on(async {
                for id in 0..recent_count {
                    let connection = log
                        .start(
                            format!("127.0.0.1:{}", 10_000 + id % 50_000),
                            format!("recent-{id}.example.test"),
                            443,
                            "DIRECT".into(),
                            "benchmark",
                        )
                        .await;
                    log.finish(connection.id(), true, None).await;
                }
            });
            let live = runtime.block_on(async {
                let mut live = Vec::with_capacity(live_count);
                for id in 0..live_count {
                    live.push(
                        log.start(
                            format!("127.0.0.1:{}", 10_000 + id % 50_000),
                            format!("live-{id}.example.test"),
                            443,
                            "DIRECT".into(),
                            "benchmark",
                        )
                        .await,
                    );
                }
                live
            });
            Self {
                runtime,
                log,
                _live: live,
            }
        }

        pub fn snapshot_checksum(&self) -> u64 {
            self.runtime.block_on(async {
                let (sequence, live, recent) = self.log.snapshot().await;
                sequence
                    .saturating_add(live.len() as u64)
                    .saturating_add(recent.len() as u64)
            })
        }

        pub fn live_snapshot_checksum(&self) -> u64 {
            self.runtime.block_on(async {
                let (sequence, live) = self.log.snapshot_live().await;
                sequence.saturating_add(live.len() as u64)
            })
        }

        pub fn recent_snapshot_checksum(&self) -> u64 {
            self.runtime.block_on(async {
                let (sequence, recent) = self.log.snapshot_recent().await;
                sequence.saturating_add(recent.len() as u64)
            })
        }
    }

    pub struct ConnectionLifecycleFixture {
        runtime: tokio::runtime::Runtime,
        log: Arc<ConnectionLog>,
        recorded: bool,
        _subscriber: Option<tokio::sync::broadcast::Receiver<Arc<crate::runtime::ControlEvent>>>,
    }

    impl ConnectionLifecycleFixture {
        pub fn new(worker_threads: usize) -> Self {
            Self::build(worker_threads, false)
        }

        /// Journals events with one subscriber attached, as the embedded
        /// runtime does, and records the metadata and route of a transparent
        /// proxied connection.
        pub fn recorded(worker_threads: usize) -> Self {
            Self::build(worker_threads, true)
        }

        fn build(worker_threads: usize, recorded: bool) -> Self {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(worker_threads)
                .enable_all()
                .build()
                .expect("build connection lifecycle benchmark runtime");
            let events = recorded.then(|| RuntimeEventLog::new(2_000));
            let subscriber = events.as_ref().map(|events| events.subscribe());
            Self {
                runtime,
                log: ConnectionLog::new_inner(200, events, RuntimeMetrics::new()),
                recorded,
                _subscriber: subscriber,
            }
        }

        pub fn churn(&self, workers: usize, connections_per_worker: usize) -> u64 {
            self.runtime.block_on(async {
                let barrier = Arc::new(tokio::sync::Barrier::new(workers));
                let mut tasks = tokio::task::JoinSet::new();
                for worker in 0..workers {
                    let barrier = Arc::clone(&barrier);
                    let log = Arc::clone(&self.log);
                    let recorded = self.recorded;
                    tasks.spawn(async move {
                        barrier.wait().await;
                        let mut checksum = 0_u64;
                        for connection in 0..connections_per_worker {
                            let tracked = log
                                .start(
                                    format!("127.0.0.1:{}", 10_000 + worker),
                                    format!("lifecycle-{worker}-{connection}.example.test"),
                                    443,
                                    "DIRECT".into(),
                                    "benchmark",
                                )
                                .await;
                            if recorded {
                                record_transparent_metadata(&log, tracked.id()).await;
                            }
                            checksum = checksum.saturating_add(tracked.id());
                            log.finish(tracked.id(), true, None).await;
                        }
                        checksum
                    });
                }
                let mut checksum = 0_u64;
                while let Some(result) = tasks.join_next().await {
                    checksum = checksum.saturating_add(result.expect("lifecycle benchmark task"));
                }
                checksum
            })
        }
    }

    /// The records the transparent TCP path adds between start and finish.
    async fn record_transparent_metadata(log: &ConnectionLog, id: u64) {
        log.set_process_metadata(
            id,
            Some(crate::runtime::ControlProcessMetadata {
                pid: Some(4242),
                uid: Some(501),
                name: Some("benchmark-app".into()),
                path: Some("/usr/local/bin/benchmark-app".into()),
                cgroup: None,
                container: None,
                lookup: "matched".into(),
            }),
        )
        .await;
        log.set_client_metadata(
            id,
            Some(crate::runtime::ControlClientMetadata {
                mac_address: None,
                device_name: None,
                lookup: "local".into(),
            }),
        )
        .await;
        log.record_decision_trace(
            id,
            crate::runtime::ControlConnectionDecisionTrace {
                rule: "DOMAIN-SUFFIX,example.test".into(),
                rule_value: Some("example.test".into()),
                matched_sub_rules: Vec::new(),
                rule_policy: "Proxy".into(),
                pre_matching: false,
                dns: crate::runtime::ControlConnectionDnsDecision {
                    mode: "deferred".into(),
                    addresses: Vec::new(),
                },
                route: crate::runtime::ControlConnectionRouteDecision::from_policy_chain(
                    vec!["Proxy".into()],
                    None,
                ),
            },
        )
        .await;
        log.record_resolved_route(
            id,
            ResolvedRouteIdentity {
                policy_chain: vec!["Proxy".into(), "node-a".into()],
                node: "node-a".into(),
            },
            "Proxy -> node-a".into(),
        )
        .await;
    }
}

#[cfg(test)]
mod metrics_and_error_tests {
    use super::*;

    #[tokio::test]
    async fn ip_rewrite_counts_are_process_local_not_traffic_history() {
        use crate::profile::IpRewriteAction;
        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let fixture = Fixture(std::env::temp_dir().join(format!(
            "spike-ip-rewrite-metrics-{:032x}",
            rand::random::<u128>()
        )));
        std::fs::create_dir(&fixture.0).unwrap();
        let path = fixture.0.join("traffic.json");
        let metrics = RuntimeMetrics::new_persistent(path.clone()).await;
        metrics.record_ip_rewrite(IpRewriteAction::Reflect);
        metrics.record_ip_rewrite(IpRewriteAction::Reject);
        metrics.record_ip_rewrite(IpRewriteAction::Drop);
        metrics.record_ip_rewrite_response_drop();
        let snapshot = metrics.ip_rewrite_snapshot();
        assert_eq!(
            snapshot,
            crate::runtime::ControlIpRewriteMetrics {
                reflect_packets_total: 1,
                reject_packets_total: 1,
                drop_packets_total: 1,
                response_drops_total: 1,
            }
        );
        assert_eq!(Arc::clone(&metrics).ip_rewrite_snapshot(), snapshot);
        assert_eq!(metrics.traffic_snapshot().upload_bytes_total, 0);
        assert_eq!(metrics.traffic_snapshot().download_bytes_total, 0);
        let restarted = RuntimeMetrics::new_persistent(path).await;
        assert_eq!(
            restarted.ip_rewrite_snapshot(),
            crate::runtime::ControlIpRewriteMetrics::default()
        );
    }

    #[test]
    fn ip_rewrite_counters_saturate() {
        let metrics = RuntimeMetrics::default();
        metrics.ip_rewrite_drop.store(u64::MAX, Ordering::Relaxed);
        metrics.record_ip_rewrite(crate::profile::IpRewriteAction::Drop);
        assert_eq!(metrics.ip_rewrite_snapshot().drop_packets_total, u64::MAX);
    }

    #[test]
    fn format_error_chain_keeps_causes() {
        let error = anyhow::anyhow!("snell v6 server error 101: Remote EOF")
            .context("snell v6 reuse dial 203.0.113.10:443")
            .context("selection group `Proxy` selected member `Neo`");
        assert_eq!(
            error.to_string(),
            "selection group `Proxy` selected member `Neo`"
        );
        let chain = format_error_chain(&error);
        assert!(
            chain.contains("selection group `Proxy` selected member `Neo`"),
            "{chain}"
        );
        assert!(chain.contains("snell v6 reuse dial"), "{chain}");
        assert!(chain.contains("Remote EOF"), "{chain}");
    }

    #[tokio::test]
    async fn tracked_connection_drop_finishes_abandoned_once() {
        let log = ConnectionLog::new(16);
        let abandoned = log
            .start(
                "127.0.0.1:1000".into(),
                "example.test".into(),
                443,
                "DIRECT".into(),
                "test",
            )
            .await;
        drop(abandoned);
        tokio::time::timeout(Duration::from_secs(1), async {
            while log.metrics().await.live != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("drop cleanup should remove the abandoned connection");

        let completed = log
            .start(
                "127.0.0.1:1001".into(),
                "example.test".into(),
                80,
                "DIRECT".into(),
                "test",
            )
            .await;
        log.finish(completed.id(), true, None).await;
        drop(completed);
        tokio::task::yield_now().await;

        let metrics = log.metrics().await;
        assert_eq!(metrics.live, 0);
        assert_eq!(metrics.started_total, 2);
        assert_eq!(metrics.finished_total, 2);
        assert_eq!(metrics.succeeded_total, 1);
        assert_eq!(metrics.failed_total, 1);
    }

    #[tokio::test]
    async fn concurrent_kills_are_idempotent_and_snapshots_are_atomic() {
        let log = ConnectionLog::new(16);
        let mut connection = log
            .start(
                "127.0.0.1:1000".into(),
                "example.test".into(),
                443,
                "DIRECT".into(),
                "connect",
            )
            .await;
        let id = connection.id();
        let (sequence, live, recent) = log.snapshot().await;
        assert_eq!(sequence, 1);
        assert_eq!(live.len(), 1);
        assert!(recent.is_empty());

        let (left, right) = tokio::join!(log.kill(id), log.kill(id));
        assert!(matches!(
            (left, right),
            (
                KillConnectionStatus::Requested,
                KillConnectionStatus::AlreadyRequested
            ) | (
                KillConnectionStatus::AlreadyRequested,
                KillConnectionStatus::Requested
            )
        ));
        let error = connection
            .run(std::future::pending::<anyhow::Result<()>>())
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), CONNECTION_KILLED_ERROR);
        log.finish(id, true, None).await;

        let (sequence, live, recent) = log.snapshot().await;
        assert_eq!(sequence, 3);
        assert!(live.is_empty());
        assert_eq!(recent.len(), 1);
        assert!(!recent[0].ok);
        assert!(recent[0].kill_requested);
        assert_eq!(recent[0].error.as_deref(), Some(CONNECTION_KILLED_ERROR));
        assert_eq!(recent[0].end_reason.as_deref(), Some("killed"));
        assert_eq!(
            log.metrics().await,
            ConnectionMetricsSnapshot {
                live: 0,
                started_total: 1,
                finished_total: 1,
                succeeded_total: 0,
                failed_total: 1,
                idle_timeouts_total: 0,
                kill_requests_total: 1,
                active_upload_bytes: 0,
                active_download_bytes: 0,
            }
        );
        assert_eq!(log.kill(id).await, KillConnectionStatus::AlreadyRequested);
        assert_eq!(log.kill(id + 1).await, KillConnectionStatus::NotFound);
    }

    #[tokio::test]
    async fn resolved_route_recorded_before_retest_is_returned_in_batch() {
        let log = ConnectionLog::new(16);
        let connection = log
            .start(
                "127.0.0.1:1000".into(),
                "example.test".into(),
                443,
                "Foo".into(),
                "connect",
            )
            .await;
        let id = connection.id();
        let route = ResolvedRouteIdentity {
            policy_chain: vec!["Foo".into(), "A".into()],
            node: "A".into(),
        };

        let recorded = log
            .record_resolved_route(id, route.clone(), "Foo -> A".into())
            .await
            .unwrap();
        assert!(recorded.pending_groups.is_empty());
        let batch = log.begin_active_route_retest("Foo").await;
        assert_eq!(batch.pending, 0);
        assert_eq!(batch.routes, vec![LiveRouteSnapshot { id, route }]);
    }

    #[tokio::test]
    async fn retest_started_before_route_recording_is_returned_as_pending() {
        let log = ConnectionLog::new(16);
        let connection = log
            .start(
                "127.0.0.1:1000".into(),
                "example.test".into(),
                443,
                "Foo".into(),
                "connect",
            )
            .await;
        let id = connection.id();

        let batch = log.begin_active_route_retest("Foo").await;
        assert!(batch.routes.is_empty());
        assert_eq!(batch.pending, 1);
        let duplicate = log.begin_active_route_retest("Foo").await;
        assert!(duplicate.routes.is_empty());
        assert_eq!(duplicate.pending, 0);

        let route = ResolvedRouteIdentity {
            policy_chain: vec!["Foo".into(), "A".into()],
            node: "A".into(),
        };
        let recorded = log
            .record_resolved_route(id, route.clone(), "Foo -> A".into())
            .await
            .unwrap();
        assert_eq!(recorded.snapshot, LiveRouteSnapshot { id, route });
        assert_eq!(
            recorded.pending_groups.into_iter().collect::<Vec<_>>(),
            vec!["Foo"]
        );
    }

    #[tokio::test]
    async fn idle_timeout_is_a_successful_terminal_state() {
        let log = ConnectionLog::new(16);
        let connection = log
            .start(
                "127.0.0.1:1000".into(),
                "push.example".into(),
                443,
                "DIRECT".into(),
                "connect",
            )
            .await;
        let id = connection.id();

        log.finish_idle_timeout(id).await;

        let (_, live, recent) = log.snapshot().await;
        assert!(live.is_empty());
        assert_eq!(recent.len(), 1);
        assert!(recent[0].ok);
        assert!(recent[0].error.is_none());
        assert_eq!(recent[0].end_reason.as_deref(), Some("idle_timeout"));
        assert_eq!(
            log.metrics().await,
            ConnectionMetricsSnapshot {
                live: 0,
                started_total: 1,
                finished_total: 1,
                succeeded_total: 1,
                failed_total: 0,
                idle_timeouts_total: 1,
                kill_requests_total: 0,
                active_upload_bytes: 0,
                active_download_bytes: 0,
            }
        );
    }

    #[tokio::test]
    async fn process_metadata_survives_connection_completion() {
        let log = ConnectionLog::new(16);
        let connection = log
            .start(
                "127.0.0.1:10000".into(),
                "example.test".into(),
                443,
                "DIRECT".into(),
                "tun-tcp",
            )
            .await;
        let id = connection.id();
        log.set_process_metadata(
            id,
            Some(crate::runtime::ControlProcessMetadata {
                pid: Some(42),
                uid: Some(1000),
                name: Some("mock-client".into()),
                path: Some("/usr/bin/mock-client".into()),
                cgroup: Some("/mock.slice".into()),
                container: None,
                lookup: "matched".into(),
            }),
        )
        .await;
        assert_eq!(
            log.snapshot().await.1[0]
                .process
                .as_ref()
                .and_then(|process| process.name.as_deref()),
            Some("mock-client")
        );
        log.finish(id, true, None).await;
        let (_, live, recent) = log.snapshot().await;
        assert!(live.is_empty());
        assert_eq!(recent[0].process.as_ref().unwrap().lookup, "matched");
    }

    #[tokio::test]
    async fn connection_changes_leave_the_event_journal_alone() {
        let events = RuntimeEventLog::new(64);
        let log = ConnectionLog::new_inner(16, Some(Arc::clone(&events)), RuntimeMetrics::new());
        let connection = log
            .start(
                "127.0.0.1:10000".into(),
                "example.test".into(),
                443,
                "DIRECT".into(),
                "tun-tcp",
            )
            .await;
        let id = connection.id();
        let (sequence, _) = events.metrics();
        let retained = events.snapshot(0, 100, None).events.len();
        let mut refresh = log.refresh_changes();
        for index in 0..200 {
            log.record_http_request(id, "GET".into(), format!("http://example.test/{index}"))
                .await;
        }
        let newest = log.snapshot_shared().await.sequence;
        tokio::time::timeout(
            Duration::from_secs(5),
            refresh.wait_for(|revisions| revisions.connections == newest),
        )
        .await
        .expect("announcement")
        .unwrap();
        assert_eq!(events.metrics().0, sequence);
        assert_eq!(events.snapshot(0, 100, None).events.len(), retained);
    }

    #[tokio::test]
    async fn lifecycle_events_publish_connection_metadata() {
        let events = RuntimeEventLog::new(64);
        let mut receiver = events.subscribe();
        let log = ConnectionLog::new_inner(16, Some(Arc::clone(&events)), RuntimeMetrics::new());
        let connection = log
            .start(
                "127.0.0.1:10000".into(),
                "example.test".into(),
                443,
                "DIRECT".into(),
                "tun-tcp",
            )
            .await;
        let id = connection.id();
        let started_unix_ms = log.snapshot().await.1[0].started_unix_ms;
        log.set_process_metadata(
            id,
            Some(crate::runtime::ControlProcessMetadata {
                pid: Some(42),
                uid: None,
                name: Some("mock-client".into()),
                path: None,
                cgroup: None,
                container: None,
                lookup: "matched".into(),
            }),
        )
        .await;
        log.set_process_metadata(id, None).await;
        log.set_client_metadata(
            id,
            Some(crate::runtime::ControlClientMetadata {
                mac_address: None,
                device_name: None,
                lookup: "local".into(),
            }),
        )
        .await;
        log.finish(id, true, None).await;
        // Metadata that arrives after the connection finished is not published.
        log.set_client_metadata(id, None).await;

        let mut published = Vec::new();
        while let Ok(event) = receiver.try_recv() {
            published.push((event.kind.clone(), event.data.clone()));
        }
        assert_eq!(published.len(), 5, "{published:?}");
        assert_eq!(
            published[..4],
            [
                (
                    "connection.started".to_owned(),
                    serde_json::json!({
                        "id": id,
                        "peer": "127.0.0.1:10000",
                        "host": "example.test",
                        "port": 443,
                        "policy": "DIRECT",
                        "kind": "tun-tcp",
                        "started_unix_ms": started_unix_ms,
                    }),
                ),
                (
                    "connection.process-resolved".to_owned(),
                    serde_json::json!({
                        "id": id,
                        "process": { "pid": 42, "name": "mock-client", "lookup": "matched" },
                    }),
                ),
                (
                    "connection.process-resolved".to_owned(),
                    serde_json::json!({ "id": id, "process": null }),
                ),
                (
                    "connection.client-resolved".to_owned(),
                    serde_json::json!({ "id": id, "client": { "lookup": "local" } }),
                ),
            ]
        );
        assert_eq!(published[4].0, "connection.finished");
    }

    #[tokio::test]
    async fn http_metadata_survives_connection_completion() {
        let log = ConnectionLog::new(16);
        let connection = log
            .start(
                "127.0.0.1:10000".into(),
                "example.test".into(),
                80,
                "DIRECT".into(),
                "http",
            )
            .await;
        let id = connection.id();
        log.record_http_request(id, "GET".into(), "http://example.test/path".into())
            .await;
        assert_eq!(
            log.snapshot().await.1[0].http.as_ref().unwrap().method,
            "GET"
        );
        log.finish(id, true, None).await;
        let (_, live, recent) = log.snapshot().await;
        assert!(live.is_empty());
        assert_eq!(
            recent[0].http.as_ref().unwrap().url,
            "http://example.test/path"
        );
    }

    #[tokio::test]
    async fn live_index_preserves_snapshot_order_and_finish_accounting() {
        let log = ConnectionLog::new(16);
        let first = log
            .start(
                "127.0.0.1:1000".into(),
                "first.example".into(),
                443,
                "DIRECT".into(),
                "connect",
            )
            .await;
        let second = log
            .start(
                "127.0.0.1:1001".into(),
                "second.example".into(),
                443,
                "DIRECT".into(),
                "connect",
            )
            .await;
        let third = log
            .start(
                "127.0.0.1:1002".into(),
                "third.example".into(),
                443,
                "DIRECT".into(),
                "connect",
            )
            .await;

        log.finish(second.id(), true, None).await;
        let (_, live, recent) = log.snapshot().await;
        assert_eq!(
            live.iter()
                .map(|connection| connection.id)
                .collect::<Vec<_>>(),
            [first.id(), third.id()]
        );
        assert_eq!(
            recent
                .iter()
                .map(|connection| connection.id)
                .collect::<Vec<_>>(),
            [second.id()]
        );
        let metrics = log.metrics().await;
        assert_eq!(metrics.live, 2);
        assert_eq!(metrics.started_total, 3);
        assert_eq!(metrics.finished_total, 1);
        assert_eq!(metrics.succeeded_total, 1);
    }

    #[tokio::test]
    async fn shutdown_cancels_idle_connections_but_preserves_recent_activity() {
        let log = ConnectionLog::new(16);
        let mut idle = log
            .start(
                "127.0.0.1:1000".into(),
                "idle.example".into(),
                443,
                "Proxy".into(),
                "connect",
            )
            .await;
        std::thread::sleep(Duration::from_millis(5));
        let mut active = log
            .start(
                "127.0.0.1:1001".into(),
                "active.example".into(),
                443,
                "Proxy".into(),
                "connect",
            )
            .await;

        assert_eq!(
            log.cancel_idle_for_shutdown(Duration::from_millis(2)).await,
            ShutdownConnectionSnapshot {
                live: 2,
                idle: 1,
                recently_active: 1,
                cancelled_idle: 1,
            }
        );
        let idle_error = idle
            .run(std::future::pending::<Result<()>>())
            .await
            .unwrap_err();
        assert_eq!(idle_error.to_string(), CONNECTION_SHUTDOWN_ERROR);
        assert_eq!(log.kill(active.id()).await, KillConnectionStatus::Requested);
        let active_error = active
            .run(std::future::pending::<Result<()>>())
            .await
            .unwrap_err();
        assert_eq!(active_error.to_string(), CONNECTION_KILLED_ERROR);
    }

    #[tokio::test]
    async fn split_snapshots_match_the_atomic_full_view() {
        let log = ConnectionLog::new(16);
        let live = log
            .start(
                "127.0.0.1:1000".into(),
                "live.example".into(),
                443,
                "DIRECT".into(),
                "connect",
            )
            .await;
        let completed = log
            .start(
                "127.0.0.1:1001".into(),
                "recent.example".into(),
                443,
                "DIRECT".into(),
                "connect",
            )
            .await;
        log.finish(completed.id(), true, None).await;

        let (full_sequence, full_live, full_recent) = log.snapshot().await;
        let (live_sequence, live_only) = log.snapshot_live().await;
        let (recent_sequence, recent_only) = log.snapshot_recent().await;

        assert_eq!(live_sequence, full_sequence);
        assert_eq!(recent_sequence, full_sequence);
        assert_eq!(
            live_only.iter().map(|entry| entry.id).collect::<Vec<_>>(),
            full_live.iter().map(|entry| entry.id).collect::<Vec<_>>()
        );
        assert_eq!(
            recent_only.iter().map(|entry| entry.id).collect::<Vec<_>>(),
            full_recent.iter().map(|entry| entry.id).collect::<Vec<_>>()
        );
        drop(live);
    }

    #[test]
    fn byte_counters_saturate_without_wrapping() {
        let metrics = RuntimeMetrics::new();
        let marker = ConnectionActivityMarker::new(Arc::clone(&metrics));
        marker
            .counters
            .upload_bytes
            .0
            .store(u64::MAX - 2, Ordering::Relaxed);
        marker
            .counters
            .download_bytes
            .0
            .store(u64::MAX - 2, Ordering::Relaxed);
        metrics.add_upload_bytes(u64::MAX - 2);
        metrics.add_download_bytes(u64::MAX - 2);

        marker.add_upload_bytes(10);
        marker.add_download_bytes(10);
        assert_eq!(marker.bytes(), (u64::MAX, u64::MAX));
        // A pinned counter stays pinned instead of wrapping on the next add.
        marker.add_upload_bytes(10);
        marker.add_download_bytes(10);

        assert_eq!(marker.bytes(), (u64::MAX, u64::MAX));
        assert_eq!(
            metrics.traffic_snapshot(),
            TrafficMetricsSnapshot {
                upload_bytes_total: u64::MAX,
                download_bytes_total: u64::MAX,
                ..TrafficMetricsSnapshot::default()
            }
        );
    }

    #[test]
    fn traffic_totals_count_every_thread_and_saturate_across_shards() {
        const THREADS: u64 = TRAFFIC_TOTAL_SHARDS as u64 + 8;
        const ADDS: u64 = 1_000;

        let metrics = RuntimeMetrics::new();
        std::thread::scope(|scope| {
            for _ in 0..THREADS {
                scope.spawn(|| {
                    for _ in 0..ADDS {
                        metrics.add_upload_bytes(1);
                        metrics.add_download_bytes(2);
                    }
                });
            }
        });
        let traffic = metrics.traffic_snapshot();
        assert_eq!(traffic.upload_bytes_total, THREADS * ADDS);
        assert_eq!(traffic.download_bytes_total, THREADS * ADDS * 2);

        let total = ShardedTotal::default();
        total.shards[0].0.store(u64::MAX - 2, Ordering::Relaxed);
        total.shards[1].0.store(10, Ordering::Relaxed);
        assert_eq!(total.load(), u64::MAX);
    }

    #[test]
    fn out_of_order_marks_do_not_make_shutdown_activity_older() {
        let marker = ConnectionActivityMarker::new(RuntimeMetrics::new());
        let initial = marker.counters.last_activity_millis.load(Ordering::Relaxed);
        marker.record_activity_millis(initial + 2);
        marker.record_activity_millis(initial + 1);

        assert_eq!(
            marker.counters.last_activity_millis.load(Ordering::Relaxed),
            initial + 2
        );
    }

    #[tokio::test]
    async fn concurrent_traffic_and_histogram_snapshots_are_consistent() {
        const TASKS: u64 = 8;
        const OBSERVATIONS: u64 = 1_000;

        let log = ConnectionLog::new(16);
        let connection = log
            .start(
                "127.0.0.1:1000".into(),
                "stream.example".into(),
                443,
                "DIRECT".into(),
                "connect",
            )
            .await;
        let marker = connection.activity_marker();
        let metrics = log.runtime_metrics();
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..TASKS {
            let marker = marker.clone();
            let metrics = Arc::clone(&metrics);
            tasks.spawn(async move {
                for _ in 0..OBSERVATIONS {
                    marker.add_upload_bytes(1);
                    marker.add_download_bytes(2);
                    metrics.observe_outbound_connect(Duration::from_millis(50));
                }
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }

        let expected = TASKS * OBSERVATIONS;
        let connection_metrics = log.metrics().await;
        assert_eq!(connection_metrics.active_upload_bytes, expected);
        assert_eq!(connection_metrics.active_download_bytes, expected * 2);
        assert_eq!(
            metrics.traffic_snapshot(),
            TrafficMetricsSnapshot {
                upload_bytes_total: expected,
                download_bytes_total: expected * 2,
                ..TrafficMetricsSnapshot::default()
            }
        );
        let histogram = metrics.latency_snapshot().outbound_connect;
        assert_eq!(histogram.count, expected);
        assert_eq!(histogram.sum_microseconds, expected * 50_000);
        assert_eq!(histogram.buckets.last().copied(), Some(expected));
        assert!(histogram.buckets.windows(2).all(|pair| pair[0] <= pair[1]));
    }

    #[test]
    fn traffic_rate_uses_windowed_byte_delta() {
        let metrics = RuntimeMetrics::new();
        let start = Instant::now();
        metrics.sample_traffic_rate(start, 1_000);
        assert_eq!(
            metrics.traffic_snapshot(),
            TrafficMetricsSnapshot {
                sampled_at_unix_ms: 1_000,
                ..TrafficMetricsSnapshot::default()
            }
        );

        metrics.add_upload_bytes(2_000);
        metrics.add_download_bytes(4_000);
        metrics.sample_traffic_rate(start + Duration::from_millis(100), 1_500);
        assert_eq!(
            metrics.traffic_snapshot().upload_bytes_per_second,
            0,
            "sub-window samples must not change the published rate"
        );

        metrics.sample_traffic_rate(start + Duration::from_secs(2), 3_000);
        assert_eq!(
            metrics.traffic_snapshot(),
            TrafficMetricsSnapshot {
                upload_bytes_total: 2_000,
                download_bytes_total: 4_000,
                upload_bytes_per_second: 1_000,
                download_bytes_per_second: 2_000,
                sampled_at_unix_ms: 3_000,
            }
        );
    }

    #[test]
    fn traffic_history_aggregates_periods_routes_and_rankings() {
        let history = TrafficHistory::default();
        history.observe_totals(TrafficMetricsSnapshot {
            upload_bytes_total: 1_000,
            download_bytes_total: 4_000,
            sampled_at_unix_ms: 1_700_000_000_000,
            ..TrafficMetricsSnapshot::default()
        });
        history.record_connection_at(
            &traffic_connection(1, "DIRECT", "direct.example", 400, 600),
            1_700_000_000_000,
        );
        history.record_connection_at(
            &traffic_connection(2, "Proxy", "proxy.example", 100, 300),
            1_700_000_000_000,
        );

        let overview = history.snapshot(TrafficMetricsSnapshot {
            upload_bytes_total: 1_000,
            download_bytes_total: 4_000,
            sampled_at_unix_ms: 1_700_000_000_000,
            ..TrafficMetricsSnapshot::default()
        });
        assert_eq!(overview.today.totals.upload_bytes, 1_000);
        assert_eq!(overview.week.totals.upload_bytes, 1_000);
        assert_eq!(overview.month.totals.download_bytes, 4_000);
        assert_eq!(overview.direct.download_bytes, 600);
        assert_eq!(overview.proxied.upload_bytes, 100);
        assert_eq!(overview.history.len(), 1);
        assert_eq!(overview.rankings.domains[0].label, "direct.example");
        assert_eq!(overview.rankings.policies.len(), 2);
    }

    #[tokio::test]
    async fn traffic_history_persists_and_restores_bounded_state() {
        let directory = std::env::temp_dir().join(format!(
            "spike-traffic-history-{}-{}",
            std::process::id(),
            unix_time_millis()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("traffic.json");
        let history = TrafficHistory::open(path.clone()).await;
        history.observe_totals(TrafficMetricsSnapshot {
            upload_bytes_total: 25,
            download_bytes_total: 75,
            sampled_at_unix_ms: 1_700_000_000_000,
            ..TrafficMetricsSnapshot::default()
        });
        history.flush().await;

        let restored = TrafficHistory::open(path).await;
        let overview = restored.snapshot(TrafficMetricsSnapshot {
            sampled_at_unix_ms: 1_700_000_001_000,
            ..TrafficMetricsSnapshot::default()
        });
        assert_eq!(overview.today.totals.upload_bytes, 25);
        assert_eq!(overview.week.totals.upload_bytes, 25);
        assert_eq!(overview.today.totals.download_bytes, 75);
        assert_eq!(overview.history.len(), 1);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn final_traffic_flush_persists_unsampled_totals_and_connections() {
        let directory = std::env::temp_dir().join(format!(
            "spike-traffic-final-flush-{}-{}",
            std::process::id(),
            unix_time_millis()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("traffic.json");
        let now = unix_time_millis();
        let metrics = RuntimeMetrics::new_persistent(path.clone()).await;
        metrics.add_upload_bytes(10);
        metrics.add_download_bytes(20);
        metrics.flush_traffic_history(now).await;
        metrics.add_upload_bytes(30);
        metrics.add_download_bytes(140);
        metrics.record_finished_connection(&traffic_connection(
            1,
            "DIRECT",
            "direct.example",
            40,
            160,
        ));

        metrics.flush_traffic_history(now + 500).await;

        let restored = TrafficHistory::open(path).await;
        let overview = restored.snapshot(TrafficMetricsSnapshot {
            sampled_at_unix_ms: now + 1_000,
            ..TrafficMetricsSnapshot::default()
        });
        assert_eq!(overview.today.totals.upload_bytes, 40);
        assert_eq!(overview.today.totals.download_bytes, 160);
        assert_eq!(overview.direct.download_bytes, 160);
        assert_eq!(overview.rankings.domains[0].label, "direct.example");
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn traffic_stat_records_merge_by_host_and_policy_and_roll_months() {
        use crate::runtime::ControlTrafficStatPeriod;
        let at = |month, day| {
            jiff::civil::datetime(2024, month, day, 12, 0, 0, 0)
                .to_zoned_datetime(jiff::tz::TimeZone::system())
                .unwrap()
                .timestamp()
                .as_millisecond() as u64
        };
        let observe = |history: &TrafficHistory, now: u64| {
            history.observe_totals(TrafficMetricsSnapshot {
                sampled_at_unix_ms: now,
                ..TrafficMetricsSnapshot::default()
            });
        };
        let history = TrafficHistory::default();
        observe(&history, at(1, 30));
        history.record_connection_at(
            &traffic_connection(1, "DIRECT", "a.example.test", 1, 2),
            at(1, 30),
        );
        observe(&history, at(1, 31));
        history.record_connection_at(
            &traffic_connection(2, "DIRECT", "a.example.test", 10, 20),
            at(1, 31),
        );
        history.record_connection_at(
            &traffic_connection(3, "Proxy", "a.example.test", 300, 0),
            at(1, 31),
        );
        history.record_connection_at(
            &traffic_connection(4, "DIRECT", "b.example.test", 0, 0),
            at(1, 31),
        );

        let today = history.stat_records(ControlTrafficStatPeriod::Today, at(1, 31));
        assert_eq!(
            today.started_at_unix,
            traffic_period_starts(at(1, 31) / 1_000).0
        );
        assert_eq!(
            today
                .records
                .iter()
                .map(|record| (
                    record.host.as_str(),
                    record.policy.as_str(),
                    record.upload_bytes,
                    record.download_bytes
                ))
                .collect::<Vec<_>>(),
            vec![
                ("a.example.test", "Proxy", 300, 0),
                ("a.example.test", "DIRECT", 10, 20),
            ]
        );
        let month = history.stat_records(ControlTrafficStatPeriod::ThisMonth, at(1, 31));
        assert_eq!(month.records[1].upload_bytes, 11);
        assert_eq!(month.records[1].download_bytes, 22);
        assert!(
            history
                .stat_records(ControlTrafficStatPeriod::LastMonth, at(1, 31))
                .records
                .is_empty()
        );

        let last = history.stat_records(ControlTrafficStatPeriod::LastMonth, at(2, 1));
        assert_eq!(
            last.started_at_unix,
            traffic_period_starts(at(1, 31) / 1_000).2
        );
        assert_eq!(last.records.len(), 2);
        assert!(
            history
                .stat_records(ControlTrafficStatPeriod::ThisMonth, at(2, 1))
                .records
                .is_empty()
        );

        let skipped = history.stat_records(ControlTrafficStatPeriod::LastMonth, at(4, 1));
        assert!(
            skipped.records.is_empty(),
            "a gap month must not report stale records"
        );
        assert_eq!(
            skipped.started_at_unix,
            traffic_period_starts(at(3, 1) / 1_000).2
        );
    }

    #[test]
    fn connection_recorded_before_first_observe_totals_survives_subsequent_observations() {
        use crate::runtime::ControlTrafficStatPeriod;

        let now = jiff::civil::datetime(2024, 6, 15, 12, 0, 0, 0)
            .to_zoned_datetime(jiff::tz::TimeZone::system())
            .unwrap()
            .timestamp()
            .as_millisecond() as u64;
        let history = TrafficHistory::default();
        history.record_connection_at(
            &traffic_connection(1, "Proxy", "early.example.test", 120, 480),
            now,
        );
        history.observe_totals(TrafficMetricsSnapshot {
            upload_bytes_total: 120,
            download_bytes_total: 480,
            sampled_at_unix_ms: now + 1_000,
            ..TrafficMetricsSnapshot::default()
        });
        let overview = history.snapshot(TrafficMetricsSnapshot {
            upload_bytes_total: 120,
            download_bytes_total: 480,
            sampled_at_unix_ms: now + 2_000,
            ..TrafficMetricsSnapshot::default()
        });
        assert_eq!(overview.proxied.upload_bytes, 120);
        assert_eq!(overview.proxied.download_bytes, 480);
        assert_eq!(overview.rankings.domains[0].label, "early.example.test");

        let today = history.stat_records(ControlTrafficStatPeriod::Today, now + 2_000);
        assert_eq!(today.records.len(), 1);
        assert_eq!(today.records[0].host, "early.example.test");
        assert_eq!(today.records[0].upload_bytes, 120);
        assert_eq!(today.records[0].download_bytes, 480);
    }

    #[test]
    fn traffic_stat_records_stay_bounded() {
        let mut records = TrafficStatRecords::new();
        for index in 0..MAX_TRAFFIC_STAT_RECORDS + 10 {
            add_stat_record(
                &mut records,
                &format!("h{index}.example.test"),
                "DIRECT",
                1,
                1,
            );
        }
        add_stat_record(&mut records, "late.example.test", "Proxy", 1, 1);
        assert_eq!(
            records.values().map(BTreeMap::len).sum::<usize>(),
            MAX_TRAFFIC_STAT_RECORDS + 1
        );
        assert_eq!(records["Other"]["Other"].upload_bytes, 11);
    }

    #[test]
    fn traffic_history_rolls_week_at_local_monday() {
        let at = |day| {
            jiff::civil::datetime(2024, 2, day, 12, 0, 0, 0)
                .to_zoned_datetime(jiff::tz::TimeZone::system())
                .unwrap()
                .timestamp()
                .as_millisecond() as u64
        };
        let sunday = at(18);
        let monday = at(19);
        let history = TrafficHistory::default();
        history.observe_totals(TrafficMetricsSnapshot {
            upload_bytes_total: 100,
            download_bytes_total: 200,
            sampled_at_unix_ms: sunday,
            ..TrafficMetricsSnapshot::default()
        });
        history.observe_totals(TrafficMetricsSnapshot {
            upload_bytes_total: 130,
            download_bytes_total: 260,
            sampled_at_unix_ms: monday,
            ..TrafficMetricsSnapshot::default()
        });

        let overview = history.snapshot(TrafficMetricsSnapshot {
            sampled_at_unix_ms: monday,
            ..TrafficMetricsSnapshot::default()
        });
        assert_eq!(overview.week.totals.upload_bytes, 30);
        assert_eq!(overview.week.totals.download_bytes, 60);
        assert_eq!(overview.month.totals.download_bytes, 260);
        assert_eq!(
            overview.week.started_at_unix,
            traffic_period_starts(monday / 1_000).1
        );
    }

    #[test]
    fn traffic_history_backfills_week_from_legacy_buckets() {
        let now = 1_700_000_000_u64;
        let week_start = traffic_period_starts(now).1;
        let mut legacy = PersistedTrafficHistory::default();
        legacy
            .history
            .push_back(crate::runtime::ControlTrafficHistoryBucket {
                started_at_unix: week_start.saturating_sub(60),
                upload_bytes: 100,
                download_bytes: 200,
            });
        legacy
            .history
            .push_back(crate::runtime::ControlTrafficHistoryBucket {
                started_at_unix: now,
                upload_bytes: 30,
                download_bytes: 60,
            });
        let mut json = serde_json::to_value(legacy).unwrap();
        let object = json.as_object_mut().unwrap();
        object.remove("week_started_at_unix");
        object.remove("week");
        let restored = serde_json::from_value(json).unwrap();
        let history = TrafficHistory {
            state: StdMutex::new(restored),
            ..TrafficHistory::default()
        };

        let overview = history.snapshot(TrafficMetricsSnapshot {
            sampled_at_unix_ms: now * 1_000,
            ..TrafficMetricsSnapshot::default()
        });
        assert_eq!(overview.week.totals.upload_bytes, 30);
        assert_eq!(overview.week.totals.download_bytes, 60);
    }

    fn traffic_connection(
        id: u64,
        policy: &str,
        host: &str,
        upload_bytes: u64,
        download_bytes: u64,
    ) -> ControlConnection {
        ControlConnection {
            id,
            peer: "127.0.0.1:1234".into(),
            host: host.into(),
            port: 443,
            policy: policy.into(),
            kind: "tcp".into(),
            ok: true,
            error: None,
            error_code: None,
            end_reason: None,
            started_unix_ms: 1,
            duration_ms: Some(10),
            kill_requested: false,
            modified: false,
            upload_bytes,
            download_bytes,
            process: Some(crate::runtime::ControlProcessMetadata {
                pid: Some(1),
                uid: None,
                name: Some("Browser".into()),
                path: None,
                cgroup: None,
                container: None,
                lookup: "matched".into(),
            }),
            client: Some(crate::runtime::ControlClientMetadata {
                mac_address: Some("02:00:00:00:00:01".into()),
                device_name: Some("Laptop".into()),
                lookup: "matched".into(),
            }),
            http: None,
            protocol: None,
            application: None,
            decision_trace: None,
            timeline: Vec::new(),
        }
    }
}
