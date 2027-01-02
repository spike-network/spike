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
use std::sync::{Arc, Mutex as StdMutex, Weak};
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
pub(crate) use interface_udp::CachedUdpTargetMeter;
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

/// The last 60 rate samples (about one per second), oldest first. It starts
/// as 60 zeros, so readers always get a full window. A delayed sample covers
/// more than a second.
#[derive(Debug)]
struct TrafficSpeedHistory {
    upload: VecDeque<u64>,
    download: VecDeque<u64>,
}

impl Default for TrafficSpeedHistory {
    fn default() -> Self {
        Self {
            upload: VecDeque::from(vec![0; TRAFFIC_SPEED_HISTORY_SAMPLES]),
            download: VecDeque::from(vec![0; TRAFFIC_SPEED_HISTORY_SAMPLES]),
        }
    }
}

impl TrafficSpeedHistory {
    fn push(&mut self, upload: u64, download: u64) {
        for (samples, value) in [(&mut self.upload, upload), (&mut self.download, download)] {
            if samples.len() >= TRAFFIC_SPEED_HISTORY_SAMPLES {
                samples.pop_front();
            }
            samples.push_back(value);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrafficSpeedSnapshot {
    pub upload_bytes_per_second: u64,
    pub download_bytes_per_second: u64,
    /// One rate per sample, oldest first.
    pub upload_history: Vec<u64>,
    pub download_history: Vec<u64>,
}

pub(crate) const TRAFFIC_RATE_SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
/// About a minute of samples at `TRAFFIC_RATE_SAMPLE_INTERVAL`.
pub(crate) const TRAFFIC_SPEED_HISTORY_SAMPLES: usize = 60;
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

#[derive(Clone, Copy)]
struct CachedTrafficPeriods {
    cached_at: Instant,
    day_start: u64,
    next_day_start: u64,
    week_start: u64,
    month_start: u64,
}

const TRAFFIC_PERIOD_CACHE_TTL: Duration = Duration::from_secs(5);

fn traffic_period_starts(now_seconds: u64) -> (u64, u64, u64) {
    use arc_swap::ArcSwapOption;
    use jiff::{Timestamp, ToSpan, civil::Date, tz::TimeZone};
    use std::sync::OnceLock;

    static CACHE: OnceLock<ArcSwapOption<CachedTrafficPeriods>> = OnceLock::new();
    let cache = CACHE.get_or_init(ArcSwapOption::empty);
    let now_mono = Instant::now();
    if let Some(cached) = cache.load().as_deref()
        && now_seconds >= cached.day_start
        && now_seconds < cached.next_day_start
        && now_mono.saturating_duration_since(cached.cached_at) < TRAFFIC_PERIOD_CACHE_TTL
    {
        return (cached.day_start, cached.week_start, cached.month_start);
    }

    let zone = TimeZone::system();
    let day = i64::try_from(now_seconds)
        .ok()
        .and_then(|seconds| Timestamp::from_second(seconds).ok())
        .unwrap_or_else(Timestamp::now)
        .to_zoned_datetime(zone.clone())
        .date();
    let next_day = day.saturating_add(1.day());
    let week = day.saturating_sub(day.weekday().to_monday_zero_offset().days());
    let month = day.with().day(1).build().expect("valid first day of month");
    let start = |date: Date| {
        date.to_zoned_datetime(zone.clone())
            .ok()
            .and_then(|start| u64::try_from(start.timestamp().as_second()).ok())
            .unwrap_or(0)
    };
    let day_start = start(day);
    let next_day_start = start(next_day);
    let week_start = start(week);
    let month_start = start(month);
    if next_day_start > day_start && now_seconds >= day_start && now_seconds < next_day_start {
        cache.store(Some(Arc::new(CachedTrafficPeriods {
            cached_at: now_mono,
            day_start,
            next_day_start,
            week_start,
            month_start,
        })));
    }
    (day_start, week_start, month_start)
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
    let route = connection.decision_trace.as_ref().map(|trace| &trace.route);
    route.and_then(|route| route.direct).unwrap_or_else(|| {
        route
            .and_then(|route| route.node.as_deref())
            .unwrap_or(&connection.policy)
            == "DIRECT"
    })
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
    peer_host: std::sync::OnceLock<Arc<dyn std::any::Any + Send + Sync>>,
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
    speed_history: StdMutex<TrafficSpeedHistory>,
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

    fn observe_first_remote_byte(&self, elapsed: Duration) {
        self.first_remote_byte.observe(elapsed);
    }

    async fn flush_traffic_history_file(&self) {
        self.traffic_history.flush().await;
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

    /// Current rates and the last 60 rate samples (about one per second).
    /// The current rates are the newest samples, so they always match the end
    /// of the history.
    pub(crate) fn traffic_speed_snapshot(&self) -> TrafficSpeedSnapshot {
        let history = self
            .speed_history
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        TrafficSpeedSnapshot {
            upload_bytes_per_second: history.upload.back().copied().unwrap_or_default(),
            download_bytes_per_second: history.download.back().copied().unwrap_or_default(),
            upload_history: history.upload.iter().copied().collect(),
            download_history: history.download.iter().copied().collect(),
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
        let upload_rate = bytes_per_second(upload_total, previous.upload_total, elapsed_ms);
        let download_rate = bytes_per_second(download_total, previous.download_total, elapsed_ms);
        self.upload_bytes_per_second
            .store(upload_rate, Ordering::Relaxed);
        self.download_bytes_per_second
            .store(download_rate, Ordering::Relaxed);
        self.speed_history
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(upload_rate, download_rate);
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
            metrics.flush_traffic_history_file().await;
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
    /// Activity times count from here on the runtime clock, which tests can
    /// pause.
    started: tokio::time::Instant,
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
                last_activity_millis: AtomicU64::new(0),
                upload_bytes: CacheLineCounter::default(),
                download_bytes: CacheLineCounter::default(),
                first_remote_byte_recorded: std::sync::atomic::AtomicBool::new(false),
                modified: std::sync::atomic::AtomicBool::new(false),
            }),
            started: tokio::time::Instant::now(),
            runtime_metrics,
        }
    }

    fn elapsed_millis(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub(crate) fn mark(&self) {
        self.record_activity_millis(self.elapsed_millis());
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
            self.elapsed_millis()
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
                .observe_first_remote_byte(self.started.elapsed());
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

mod connection_log;
pub(crate) use connection_log::{
    ConnectionChangesCursor, ConnectionChangesSnapshot, ConnectionSnapshot,
};
pub use connection_log::{ConnectionLog, KillConnectionStatus, TrackedConnection};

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
        _subscriber: Option<tokio::sync::broadcast::Receiver<Arc<crate::runtime::RuntimeEvent>>>,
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
            None,
        )
        .await;
    }
}

#[cfg(test)]
mod metrics_and_error_tests;
