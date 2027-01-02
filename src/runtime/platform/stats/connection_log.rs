use super::*;
use crate::runtime::http_capture::RecentFilterCache;
use arc_swap::ArcSwap;
use std::collections::HashSet;

const LIVE_SHARD_COUNT: usize = 32;
const LIVE_SHARD_MASK: usize = LIVE_SHARD_COUNT - 1;

#[inline]
fn live_shard_index(id: u64) -> usize {
    (id as usize) & LIVE_SHARD_MASK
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
struct LiveShard {
    live: HashMap<u64, LiveConn>,
    finished_policy_traffic: HashMap<String, TrafficRankValue>,
}

#[derive(Debug, Default)]
struct PolicyTrafficLabels {
    fast: ArcSwap<HashSet<String>>,
    write_lock: StdMutex<HashSet<String>>,
}

impl PolicyTrafficLabels {
    fn reserve(&self, policy: &str) -> String {
        let fast = self.fast.load();
        if fast.contains(policy) {
            return policy.to_owned();
        }
        let mut guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let label = if guard.contains(policy) || guard.len() < MAX_POLICY_TRAFFIC_KEYS {
            policy
        } else {
            "Other"
        };
        if guard.insert(label.to_owned()) {
            self.fast.store(Arc::new(guard.clone()));
        }
        label.to_owned()
    }

    fn snapshot_labels(&self) -> Vec<String> {
        let fast = self.fast.load();
        fast.iter().cloned().collect()
    }
}

#[derive(Debug, Default)]
struct HistoryState {
    recent: VecDeque<Arc<ControlConnection>>,
    finished_total: u64,
    /// `(sequence, id)` for live connections that finished, oldest first,
    /// bounded by `MAX_LIVE_REMOVALS`.
    live_removals: VecDeque<(u64, u64)>,
    /// Change cursors older than this cannot be answered incrementally.
    changes_floor: u64,
}

/// Finished live ids remembered for change feeds. A poller that falls this
/// many removals behind gets a full list instead.
const MAX_LIVE_REMOVALS: usize = 4096;

impl HistoryState {
    fn record_removal(&mut self, sequence: u64, id: u64) {
        if self.live_removals.len() >= MAX_LIVE_REMOVALS
            && let Some((dropped, _)) = self.live_removals.pop_front()
        {
            self.changes_floor = self.changes_floor.max(dropped);
        }
        self.live_removals.push_back((sequence, id));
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
    sequence: AtomicU64,
    wake_cutoff: AtomicU64,
    started_total: AtomicU64,
    finished_total: AtomicU64,
    succeeded_total: AtomicU64,
    failed_total: AtomicU64,
    idle_timeouts_total: AtomicU64,
    kill_requests_total: AtomicU64,
    live_shards: Box<[RwLock<LiveShard>; LIVE_SHARD_COUNT]>,
    history: RwLock<HistoryState>,
    policy_labels: PolicyTrafficLabels,
    notifier: Option<Arc<ChangeNotifier>>,
    // Bound concurrent deep-copy work without holding the connection table
    // lock while readers wait. This is separate from connection admission.
    snapshot_permits: tokio::sync::Semaphore,
    max_recent: usize,
    recent_filter: Arc<RecentFilterCache>,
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
    pub recent_filter: Arc<RecentFilterCache>,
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

/// Live updates and the visible portion of the immutable recent history.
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
    /// Visible records completed after the cursor, newest first.
    pub recent: Vec<Arc<ControlConnection>>,
    /// All visible IDs, including those the client already has.
    pub recent_ids: Vec<u64>,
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
        let live_shards: Box<[RwLock<LiveShard>; LIVE_SHARD_COUNT]> =
            Box::new(std::array::from_fn(|_| RwLock::new(LiveShard::default())));
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            sequence: AtomicU64::new(0),
            wake_cutoff: AtomicU64::new(0),
            started_total: AtomicU64::new(0),
            finished_total: AtomicU64::new(0),
            succeeded_total: AtomicU64::new(0),
            failed_total: AtomicU64::new(0),
            idle_timeouts_total: AtomicU64::new(0),
            kill_requests_total: AtomicU64::new(0),
            live_shards,
            history: RwLock::new(HistoryState {
                recent: VecDeque::with_capacity(max_recent.min(256)),
                ..Default::default()
            }),
            policy_labels: PolicyTrafficLabels::default(),
            notifier: Some(connections_notifier),
            snapshot_permits: tokio::sync::Semaphore::new(2),
            max_recent: max_recent.max(16),
            recent_filter: Arc::default(),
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

    #[inline]
    fn shard(&self, id: u64) -> &RwLock<LiveShard> {
        &self.live_shards[live_shard_index(id)]
    }

    #[inline]
    fn advance_sequence(&self) -> u64 {
        self.sequence
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1)
    }

    #[inline]
    fn notify(&self, sequence: u64) {
        if let Some(notifier) = &self.notifier {
            notifier.note(sequence);
        }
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
        let traffic_policy = self.policy_labels.reserve(&policy);
        let mut live_conn = LiveConn {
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
        };
        let sequence = {
            let mut shard = self.shard(id).write().await;
            // A start may have reserved its ID before sleep but waited for this lock
            // until after wake cleanup. Apply the same cutoff to late admission.
            if id < self.wake_cutoff.load(Ordering::Acquire) {
                cancel_after_system_wake(&mut live_conn);
            }
            let sequence = self.advance_sequence();
            live_conn.revision = sequence;
            shard.live.insert(id, live_conn);
            sequence
        };
        self.started_total.fetch_add(1, Ordering::Relaxed);
        self.notify(sequence);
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
        let sequence = {
            let mut shard = self.shard(id).write().await;
            if let Some(connection) = shard.live.get_mut(&id) {
                Arc::make_mut(&mut connection.view).process = process;
                let sequence = self.advance_sequence();
                connection.revision = sequence;
                Some(sequence)
            } else {
                None
            }
        };
        if let Some(sequence) = sequence {
            self.notify(sequence);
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
        let sequence = {
            let mut shard = self.shard(id).write().await;
            if let Some(connection) = shard.live.get_mut(&id) {
                Arc::make_mut(&mut connection.view).client = client;
                let sequence = self.advance_sequence();
                connection.revision = sequence;
                Some(sequence)
            } else {
                None
            }
        };
        if let Some(sequence) = sequence {
            self.notify(sequence);
            if let (Some(events), Some(data)) = (&self.events, event) {
                events.publish_value("connection.client-resolved", data);
            }
        }
    }

    pub(crate) async fn record_http_request(&self, id: u64, method: String, url: String) {
        let sequence = {
            let mut shard = self.shard(id).write().await;
            if let Some(connection) = shard.live.get_mut(&id) {
                Arc::make_mut(&mut connection.view).http =
                    Some(crate::runtime::ControlConnectionHttp { method, url });
                let sequence = self.advance_sequence();
                connection.revision = sequence;
                Some(sequence)
            } else {
                None
            }
        };
        if let Some(sequence) = sequence {
            self.notify(sequence);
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
        let sequence = {
            let mut shard = self.shard(id).write().await;
            if let Some(connection) = shard.live.get_mut(&id) {
                let view = Arc::make_mut(&mut connection.view);
                if let Some(protocol) = protocol {
                    view.protocol = Some(protocol.into());
                }
                if let Some(application) = application {
                    view.application.get_or_insert_with(|| application.into());
                }
                let sequence = self.advance_sequence();
                connection.revision = sequence;
                Some(sequence)
            } else {
                None
            }
        };
        if let Some(sequence) = sequence {
            self.notify(sequence);
        }
    }

    pub(crate) async fn set_protocol(&self, id: u64, protocol: &'static str) {
        let sequence = {
            let mut shard = self.shard(id).write().await;
            if let Some(connection) = shard.live.get_mut(&id) {
                Arc::make_mut(&mut connection.view).protocol = Some(protocol.into());
                let sequence = self.advance_sequence();
                connection.revision = sequence;
                Some(sequence)
            } else {
                None
            }
        };
        if let Some(sequence) = sequence {
            self.notify(sequence);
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
        let _history = self.history.write().await;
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
        let mut shard = self.shard(id).write().await;
        if !shard.live.contains_key(&id) {
            return;
        }
        // Acquire history before mutating `shard.live` or `finished` so future
        // cancellation at this `.await` leaves the connection intact in `shard.live`
        // (and maintains strict shard -> history lock order).
        let mut history = self.history.write().await;
        if let Some(connection) = shard.live.remove(&id) {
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
            let elapsed = connection.started.elapsed();
            record.duration_ms = Some(elapsed.as_millis());
            let elapsed_us = elapsed.as_micros();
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
            // Move live bytes into this shard's finished totals under the same
            // shard write lock so concurrent policy_traffic_totals() scrapes
            // never drop or double-count bytes.
            add_traffic(
                shard
                    .finished_policy_traffic
                    .entry(connection.traffic_policy)
                    .or_default(),
                record.upload_bytes,
                record.download_bytes,
            );
            let record = Arc::new(record);
            history.recent.push_front(Arc::clone(&record));
            while history.recent.len() > self.max_recent {
                history.recent.pop_back();
            }
            history.finished_total = history.finished_total.saturating_add(1);
            let sequence = self.advance_sequence();
            history.record_removal(sequence, id);
            drop(history);
            drop(shard);
            self.finished_total.fetch_add(1, Ordering::Relaxed);
            if record.ok {
                self.succeeded_total.fetch_add(1, Ordering::Relaxed);
            } else {
                self.failed_total.fetch_add(1, Ordering::Relaxed);
            }
            if idle_timeout {
                self.idle_timeouts_total.fetch_add(1, Ordering::Relaxed);
            }
            self.notify(sequence);
            self.runtime_metrics
                .record_finished_connection(record.as_ref());
            if let Some(events) = &self.events {
                events.publish_connection("connection.finished", record);
            }
        }
    }

    /// Start a group route retest under the same per-shard lock used to publish
    /// a completed dial. Unresolved connections remember the group so a late
    /// route cannot miss the retest.
    pub(crate) async fn begin_active_route_retest(&self, group: &str) -> ActiveRouteRetestBatch {
        let mut routes = Vec::new();
        let mut pending = 0usize;
        for shard in self.live_shards.iter() {
            let mut guard = shard.write().await;
            for connection in guard.live.values_mut() {
                if let Some(route) = connection.resolved_route.clone() {
                    routes.push(LiveRouteSnapshot {
                        id: connection.id,
                        route,
                    });
                } else if connection.pending_route_retests.insert(group.to_string()) {
                    pending = pending.saturating_add(1);
                }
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
        direct: Option<bool>,
    ) -> Option<RecordedResolvedRoute> {
        let (recorded, sequence) = {
            let mut shard = self.shard(id).write().await;
            let connection = shard.live.get_mut(&id)?;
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
                trace.route.direct = direct;
            }
            let pending_groups = std::mem::take(&mut connection.pending_route_retests);
            let sequence = self.advance_sequence();
            connection.revision = sequence;
            (
                RecordedResolvedRoute {
                    snapshot: LiveRouteSnapshot {
                        id,
                        route: identity,
                    },
                    pending_groups,
                },
                sequence,
            )
        };
        self.notify(sequence);
        Some(recorded)
    }

    pub(crate) async fn record_decision_trace(
        &self,
        id: u64,
        trace: crate::runtime::ControlConnectionDecisionTrace,
    ) {
        let sequence = {
            let mut shard = self.shard(id).write().await;
            if let Some(connection) = shard.live.get_mut(&id) {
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
                let sequence = self.advance_sequence();
                connection.revision = sequence;
                Some(sequence)
            } else {
                None
            }
        };
        if let Some(sequence) = sequence {
            self.notify(sequence);
        }
    }

    pub(crate) async fn record_rule_timing(&self, id: u64, duration: Duration) {
        let sequence = {
            let mut shard = self.shard(id).write().await;
            if let Some(connection) = shard.live.get_mut(&id) {
                let elapsed = connection.started.elapsed().as_micros();
                push_connection_event(
                    Arc::make_mut(&mut connection.view),
                    elapsed,
                    "Rule",
                    "Rule evaluation completed (including required DNS lookups)".into(),
                    Some("rule_dns"),
                    Some(duration.as_micros()),
                );
                let sequence = self.advance_sequence();
                connection.revision = sequence;
                Some(sequence)
            } else {
                None
            }
        };
        if let Some(sequence) = sequence {
            self.notify(sequence);
        }
    }

    /// Record the host the connection actually dialed against, used by policy
    /// retests so display-only host annotations never skew re-resolution.
    pub(crate) async fn set_dial_host(&self, id: u64, dial_host: String) {
        let mut shard = self.shard(id).write().await;
        if let Some(connection) = shard.live.get_mut(&id) {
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
        self.wake_cutoff.fetch_max(cutoff, Ordering::AcqRel);
        let mut cancelled = 0usize;
        let mut latest_seq = None;
        for shard in self.live_shards.iter() {
            let mut guard = shard.write().await;
            let mut shard_seq = None;
            for connection in guard
                .live
                .values_mut()
                .filter(|connection| connection.id < cutoff)
            {
                if cancel_after_system_wake(connection) {
                    let seq = *shard_seq.get_or_insert_with(|| self.advance_sequence());
                    connection.revision = connection.revision.max(seq);
                    cancelled += 1;
                }
            }
            if let Some(seq) = shard_seq {
                latest_seq = Some(latest_seq.map_or(seq, |prev: u64| prev.max(seq)));
            }
        }
        if let Some(seq) = latest_seq {
            self.notify(seq);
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
        let live_result = {
            let mut shard = self.shard(id).write().await;
            if let Some(connection) = shard.live.get_mut(&id) {
                if connection.cancellation_reason != ConnectionCancellation::None {
                    Some((KillConnectionStatus::AlreadyRequested, None))
                } else {
                    connection.cancellation_reason = reason;
                    connection.cancellation.send_replace(reason);
                    let sequence = self.advance_sequence();
                    connection.revision = sequence;
                    Some((KillConnectionStatus::Requested, Some(sequence)))
                }
            } else {
                None
            }
        };
        if let Some((status, sequence)) = live_result {
            if let Some(sequence) = sequence {
                self.kill_requests_total.fetch_add(1, Ordering::Relaxed);
                self.notify(sequence);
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
            }
            return status;
        }
        let history = self.history.read().await;
        if history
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
        let mut live = 0usize;
        let mut idle = 0usize;
        let mut recently_active = 0usize;
        let mut cancelled_idle = 0usize;
        let mut latest_seq = None;
        for shard in self.live_shards.iter() {
            let mut guard = shard.write().await;
            live = live.saturating_add(guard.live.len());
            let mut shard_seq = None;
            for connection in guard.live.values_mut() {
                if connection.activity.idle_for() >= idle_threshold {
                    idle += 1;
                    if connection.cancellation_reason == ConnectionCancellation::None {
                        connection.cancellation_reason = ConnectionCancellation::Shutdown;
                        connection
                            .cancellation
                            .send_replace(ConnectionCancellation::Shutdown);
                        let seq = *shard_seq.get_or_insert_with(|| self.advance_sequence());
                        connection.revision = connection.revision.max(seq);
                        cancelled_idle += 1;
                    }
                } else {
                    recently_active += 1;
                }
            }
            if let Some(seq) = shard_seq {
                latest_seq = Some(latest_seq.map_or(seq, |prev: u64| prev.max(seq)));
            }
        }
        if let Some(seq) = latest_seq {
            self.notify(seq);
        }
        ShutdownConnectionSnapshot {
            live,
            idle,
            recently_active,
            cancelled_idle,
        }
    }

    async fn snapshot_live_shards(&self) -> Vec<LiveConnectionSnapshot> {
        let mut live = Vec::new();
        for shard in self.live_shards.iter() {
            let guard = shard.read().await;
            let now = Instant::now();
            live.reserve(guard.live.len());
            for connection in guard.live.values() {
                let (upload_bytes, download_bytes) = connection.activity.bytes();
                live.push(LiveConnectionSnapshot {
                    view: Arc::clone(&connection.view),
                    revision: connection.revision,
                    duration_ms: now
                        .saturating_duration_since(connection.started)
                        .as_millis(),
                    kill_requested: matches!(
                        connection.cancellation_reason,
                        ConnectionCancellation::Control | ConnectionCancellation::PolicyChanged
                    ),
                    modified: connection.activity.modified(),
                    upload_bytes,
                    download_bytes,
                });
            }
        }
        live
    }

    #[cfg(test)]
    async fn snapshot_live_for_test(&self) -> (u64, Vec<LiveConnectionSnapshot>) {
        let sequence = self.sequence.load(Ordering::Acquire);
        let live = self.snapshot_live_shards().await;
        (sequence, live)
    }

    #[cfg(any(test, feature = "bench-internals"))]
    pub async fn snapshot(&self) -> (u64, Vec<ControlConnection>, Vec<ControlConnection>) {
        let _permit = self
            .snapshot_permits
            .acquire()
            .await
            .expect("snapshot semaphore closed");
        let seq_before = self.sequence.load(Ordering::Acquire);
        let mut live = self.snapshot_live_shards().await;
        let (recent, just_removed) = {
            let history = self.history.read().await;
            let recent: Vec<_> = history.recent.iter().cloned().collect();
            let just_removed = collect_removals_after(&history.live_removals, seq_before);
            (recent, just_removed)
        };
        filter_removed_live(&mut live, &just_removed);
        let live = materialize_live_connections(live);
        let recent = recent.into_iter().map(|record| (*record).clone()).collect();
        (seq_before, live, recent)
    }

    pub(crate) async fn snapshot_shared(&self) -> ConnectionSnapshot {
        let _permit = self
            .snapshot_permits
            .acquire()
            .await
            .expect("snapshot semaphore closed");
        let seq_before = self.sequence.load(Ordering::Acquire);
        let mut live = self.snapshot_live_shards().await;
        let (finished, recent, just_removed) = {
            let history = self.history.read().await;
            let finished = history.finished_total;
            let recent = history.recent.iter().cloned().collect();
            let just_removed = collect_removals_after(&history.live_removals, seq_before);
            (finished, recent, just_removed)
        };
        filter_removed_live(&mut live, &just_removed);
        ConnectionSnapshot {
            sequence: seq_before,
            live: materialize_live_connections(live),
            recent,
            recent_filter: Arc::clone(&self.recent_filter),
            finished,
            epoch: self.epoch,
        }
    }

    /// Reads what changed after `since`. A cursor from another log, from the
    /// future, or older than the retained removals is treated as absent.
    pub(crate) async fn snapshot_changes(
        &self,
        since: Option<ConnectionChangesCursor>,
        filter: &crate::runtime::ControlHttpCaptureFilter,
    ) -> ConnectionChangesSnapshot {
        let permit = self
            .snapshot_permits
            .acquire()
            .await
            .expect("snapshot semaphore closed");
        let cached = self.recent_filter.cached(filter);
        // Capture the watermark BEFORE scanning shards so the returned cursor
        // never acknowledges updates that landed on an already-scanned shard.
        let seq_before = self.sequence.load(Ordering::Acquire);
        let mut live = self.snapshot_live_shards().await;
        let (since, removed_live_ids, recent_newer, finished, cached, rows, just_removed) = {
            let history = self.history.read().await;
            let since = since.filter(|cursor| {
                cursor.epoch == self.epoch
                    && (history.changes_floor..=seq_before).contains(&cursor.sequence)
                    && cursor.finished <= history.finished_total
            });
            let removed_live_ids = since
                .map(|cursor| {
                    collect_removals_in_range(&history.live_removals, cursor.sequence, seq_before)
                })
                .unwrap_or_default();
            let recent_newer = since.map_or(usize::MAX, |cursor| {
                usize::try_from(history.finished_total - cursor.finished).unwrap_or(usize::MAX)
            });
            let finished = history.finished_total;
            // Another reader may already have filtered this exact window. In
            // that case only the caller's new rows need to leave the read lock.
            let cached = cached.filter(|entry| entry.finished == finished);
            let take = if cached.is_some() {
                recent_newer
            } else {
                history.recent.len()
            };
            let rows = history
                .recent
                .iter()
                .take(take)
                .cloned()
                .collect::<Vec<_>>();
            let just_removed = collect_removals_after(&history.live_removals, seq_before);
            (
                since,
                removed_live_ids,
                recent_newer,
                finished,
                cached,
                rows,
                just_removed,
            )
        };
        drop(permit);
        filter_removed_live(&mut live, &just_removed);
        let mask = cached.unwrap_or_else(|| self.recent_filter.evaluate(filter, finished, &rows));
        let recent = rows
            .into_iter()
            .take(recent_newer)
            .zip(mask.visible.iter())
            .filter_map(|(row, &show)| show.then_some(row))
            .collect();
        ConnectionChangesSnapshot {
            epoch: self.epoch,
            sequence: seq_before,
            finished,
            since,
            live,
            removed_live_ids,
            recent,
            recent_ids: mask.ids.to_vec(),
        }
    }

    pub(crate) async fn snapshot_live(&self) -> (u64, Vec<ControlConnection>) {
        let _permit = self
            .snapshot_permits
            .acquire()
            .await
            .expect("snapshot semaphore closed");
        let seq_before = self.sequence.load(Ordering::Acquire);
        let live = self.snapshot_live_shards().await;
        (seq_before, materialize_live_connections(live))
    }

    pub(crate) async fn snapshot_recent(&self) -> (u64, Vec<ControlConnection>) {
        let _permit = self
            .snapshot_permits
            .acquire()
            .await
            .expect("snapshot semaphore closed");
        let history = self.history.read().await;
        let sequence = self.sequence.load(Ordering::Acquire);
        let recent: Vec<_> = history.recent.iter().cloned().collect();
        drop(history);
        (
            sequence,
            recent.into_iter().map(|record| (*record).clone()).collect(),
        )
    }

    /// Completed totals plus current live bytes, with per-shard atomic handoff.
    /// This state is not persisted and is shared by retained reload snapshots.
    pub(crate) async fn policy_traffic_totals(&self) -> Vec<crate::runtime::ControlTrafficRank> {
        let mut totals = BTreeMap::<String, TrafficRankValue>::new();
        for label in self.policy_labels.snapshot_labels() {
            totals.entry(label).or_default();
        }
        for shard in self.live_shards.iter() {
            let guard = shard.read().await;
            for (label, value) in &guard.finished_policy_traffic {
                add_traffic(
                    totals.entry(label.clone()).or_default(),
                    value.upload_bytes,
                    value.download_bytes,
                );
            }
            for connection in guard.live.values() {
                let (upload, download) = connection.activity.bytes();
                add_traffic(
                    totals.entry(connection.traffic_policy.clone()).or_default(),
                    upload,
                    download,
                );
            }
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
        let history = self.history.read().await;
        (self.sequence.load(Ordering::Acquire), history.recent.len())
    }

    pub(crate) async fn metrics(&self) -> ConnectionMetricsSnapshot {
        let mut live = 0usize;
        let mut active_upload_bytes = 0u64;
        let mut active_download_bytes = 0u64;
        for shard in self.live_shards.iter() {
            let guard = shard.read().await;
            live = live.saturating_add(guard.live.len());
            for connection in guard.live.values() {
                let (connection_upload, connection_download) = connection.activity.bytes();
                active_upload_bytes = active_upload_bytes.saturating_add(connection_upload);
                active_download_bytes = active_download_bytes.saturating_add(connection_download);
            }
        }
        ConnectionMetricsSnapshot {
            live,
            started_total: self.started_total.load(Ordering::Relaxed),
            finished_total: self.finished_total.load(Ordering::Relaxed),
            succeeded_total: self.succeeded_total.load(Ordering::Relaxed),
            failed_total: self.failed_total.load(Ordering::Relaxed),
            idle_timeouts_total: self.idle_timeouts_total.load(Ordering::Relaxed),
            kill_requests_total: self.kill_requests_total.load(Ordering::Relaxed),
            active_upload_bytes,
            active_download_bytes,
        }
    }

    #[cfg(feature = "bench-internals")]
    pub(super) async fn seed_bench_live_views(
        &self,
        trace: &crate::runtime::ControlConnectionDecisionTrace,
    ) {
        for shard in self.live_shards.iter() {
            let mut guard = shard.write().await;
            for connection in guard.live.values_mut() {
                let view = Arc::make_mut(&mut connection.view);
                view.decision_trace = Some(trace.clone());
                view.process = Some(crate::runtime::ControlProcessMetadata {
                    pid: Some(42),
                    uid: Some(1000),
                    name: Some("mock-client".into()),
                    path: Some("/usr/bin/mock-client".into()),
                    cgroup: Some("/mock.slice".into()),
                    container: None,
                    lookup: "matched".into(),
                });
            }
        }
    }
}

fn collect_removals_after(live_removals: &VecDeque<(u64, u64)>, since: u64) -> Vec<u64> {
    let first = live_removals.partition_point(|(sequence, _)| *sequence <= since);
    live_removals.range(first..).map(|(_, id)| *id).collect()
}

fn collect_removals_in_range(
    live_removals: &VecDeque<(u64, u64)>,
    after: u64,
    up_to: u64,
) -> Vec<u64> {
    let first = live_removals.partition_point(|(sequence, _)| *sequence <= after);
    let end = live_removals.partition_point(|(sequence, _)| *sequence <= up_to);
    live_removals.range(first..end).map(|(_, id)| *id).collect()
}

fn filter_removed_live(live: &mut Vec<LiveConnectionSnapshot>, removed: &[u64]) {
    if removed.is_empty() {
        return;
    }
    if removed.len() <= 8 {
        live.retain(|connection| !removed.contains(&connection.view.id));
    } else {
        let removed_set: HashSet<u64> = removed.iter().copied().collect();
        live.retain(|connection| !removed_set.contains(&connection.view.id));
    }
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
#[path = "snapshot_tests.rs"]
mod snapshot_tests;

#[cfg(test)]
#[path = "policy_traffic_tests.rs"]
mod policy_traffic_tests;
