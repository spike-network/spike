//! In-process connection log for observability.

use crate::runtime::ControlConnection;
use crate::runtime::events::RuntimeEventLog;
use anyhow::{Result, bail};
use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{RwLock, watch};

pub(crate) const CONNECTION_KILLED_ERROR: &str = "connection killed by control API";
pub(crate) const CONNECTION_SHUTDOWN_ERROR: &str = "connection closed during shutdown";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum ConnectionCancellation {
    #[default]
    None,
    Control,
    Shutdown,
}

#[derive(Debug, Clone)]
pub(crate) struct ConnectionActivityMarker {
    last_activity_millis: Arc<AtomicU64>,
}

impl ConnectionActivityMarker {
    fn new() -> Self {
        Self {
            last_activity_millis: Arc::new(AtomicU64::new(monotonic_millis())),
        }
    }

    pub(crate) fn mark(&self) {
        self.last_activity_millis
            .store(monotonic_millis(), Ordering::Relaxed);
    }

    fn idle_for(&self) -> Duration {
        Duration::from_millis(
            monotonic_millis().saturating_sub(self.last_activity_millis.load(Ordering::Relaxed)),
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

pub(crate) struct TrackedConnection {
    id: u64,
    cancellation: watch::Receiver<ConnectionCancellation>,
    activity: ConnectionActivityMarker,
}

impl TrackedConnection {
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn kill_requested(&self) -> bool {
        *self.cancellation.borrow() != ConnectionCancellation::None
    }

    pub(crate) fn activity_marker(&self) -> ConnectionActivityMarker {
        self.activity.clone()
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
                    ConnectionCancellation::Shutdown => bail!(CONNECTION_SHUTDOWN_ERROR),
                    ConnectionCancellation::None => unreachable!("cancellation wait returned none"),
                }
            }
        }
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
    peer: String,
    host: String,
    port: u16,
    policy: String,
    kind: String,
    started: Instant,
    started_unix_ms: u128,
    cancellation: watch::Sender<ConnectionCancellation>,
    cancellation_reason: ConnectionCancellation,
    activity: ConnectionActivityMarker,
}

#[derive(Debug, Default)]
struct ConnectionState {
    sequence: u64,
    live: Vec<LiveConn>,
    recent: VecDeque<ControlConnection>,
    started_total: u64,
    finished_total: u64,
    succeeded_total: u64,
    failed_total: u64,
    idle_timeouts_total: u64,
    kill_requests_total: u64,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KillConnectionStatus {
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

#[derive(Debug)]
pub struct ConnectionLog {
    next_id: AtomicU64,
    state: RwLock<ConnectionState>,
    max_recent: usize,
    events: Option<Arc<RuntimeEventLog>>,
}

impl ConnectionLog {
    #[cfg(test)]
    pub fn new(max_recent: usize) -> Arc<Self> {
        Self::new_inner(max_recent, None)
    }

    pub(crate) fn new_with_events(max_recent: usize, events: Arc<RuntimeEventLog>) -> Arc<Self> {
        Self::new_inner(max_recent, Some(events))
    }

    fn new_inner(max_recent: usize, events: Option<Arc<RuntimeEventLog>>) -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            state: RwLock::new(ConnectionState {
                sequence: 0,
                live: Vec::new(),
                recent: VecDeque::with_capacity(max_recent.min(256)),
                ..Default::default()
            }),
            max_recent: max_recent.max(16),
            events,
        })
    }

    pub async fn start(
        &self,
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
        let activity = ConnectionActivityMarker::new();
        let mut state = self.state.write().await;
        state.live.push(LiveConn {
            id,
            peer: peer.clone(),
            host: host.clone(),
            port,
            policy: policy.clone(),
            kind: kind.to_string(),
            started: Instant::now(),
            started_unix_ms,
            cancellation,
            cancellation_reason: ConnectionCancellation::None,
            activity: activity.clone(),
        });
        state.started_total = state.started_total.saturating_add(1);
        state.sequence = state.sequence.saturating_add(1);
        drop(state);
        if let Some(events) = &self.events {
            events.publish(
                "connection.started",
                serde_json::json!({
                    "id": id,
                    "peer": peer,
                    "host": host,
                    "port": port,
                    "policy": policy,
                    "kind": kind,
                    "started_unix_ms": started_unix_ms,
                }),
            );
        }
        TrackedConnection {
            id,
            cancellation: receiver,
            activity,
        }
    }

    pub async fn finish(&self, id: u64, ok: bool, error: Option<String>) {
        self.finish_inner(id, ok, error, None).await;
    }

    pub async fn finish_idle_timeout(&self, id: u64) {
        self.finish_inner(id, true, None, Some("idle_timeout".to_string()))
            .await;
    }

    async fn finish_inner(
        &self,
        id: u64,
        ok: bool,
        error: Option<String>,
        end_reason: Option<String>,
    ) {
        let mut state = self.state.write().await;
        if let Some(position) = state.live.iter().position(|connection| connection.id == id) {
            let connection = state.live.remove(position);
            let (ok, error, end_reason) = match connection.cancellation_reason {
                ConnectionCancellation::None => (ok, error, end_reason),
                ConnectionCancellation::Control => (
                    false,
                    Some(CONNECTION_KILLED_ERROR.to_string()),
                    Some("killed".to_string()),
                ),
                ConnectionCancellation::Shutdown => (
                    false,
                    Some(CONNECTION_SHUTDOWN_ERROR.to_string()),
                    Some("shutdown".to_string()),
                ),
            };
            let idle_timeout = end_reason.as_deref() == Some("idle_timeout");
            let record = ControlConnection {
                id: connection.id,
                peer: connection.peer,
                host: connection.host,
                port: connection.port,
                policy: connection.policy,
                kind: connection.kind,
                ok,
                error,
                end_reason,
                started_unix_ms: connection.started_unix_ms,
                duration_ms: Some(connection.started.elapsed().as_millis()),
                kill_requested: connection.cancellation_reason == ConnectionCancellation::Control,
            };
            state.recent.push_front(record.clone());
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
            state.sequence = state.sequence.saturating_add(1);
            drop(state);
            if let Some(events) = &self.events {
                events.publish("connection.finished", &record);
            }
        }
    }

    pub async fn kill(&self, id: u64) -> KillConnectionStatus {
        let mut state = self.state.write().await;
        if let Some(connection) = state.live.iter_mut().find(|connection| connection.id == id) {
            if connection.cancellation_reason != ConnectionCancellation::None {
                return KillConnectionStatus::AlreadyRequested;
            }
            connection.cancellation_reason = ConnectionCancellation::Control;
            connection
                .cancellation
                .send_replace(ConnectionCancellation::Control);
            state.kill_requests_total = state.kill_requests_total.saturating_add(1);
            state.sequence = state.sequence.saturating_add(1);
            if let Some(events) = &self.events {
                events.publish("connection.kill-requested", serde_json::json!({ "id": id }));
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
        for connection in &mut state.live {
            if connection.activity.idle_for() >= idle_threshold {
                idle += 1;
                if connection.cancellation_reason == ConnectionCancellation::None {
                    connection.cancellation_reason = ConnectionCancellation::Shutdown;
                    connection
                        .cancellation
                        .send_replace(ConnectionCancellation::Shutdown);
                    cancelled_idle += 1;
                }
            } else {
                recently_active += 1;
            }
        }
        if cancelled_idle > 0 {
            state.sequence = state.sequence.saturating_add(1);
        }
        ShutdownConnectionSnapshot {
            live: state.live.len(),
            idle,
            recently_active,
            cancelled_idle,
        }
    }

    pub async fn snapshot(&self) -> (u64, Vec<ControlConnection>, Vec<ControlConnection>) {
        let state = self.state.read().await;
        let live = state
            .live
            .iter()
            .map(|connection| ControlConnection {
                id: connection.id,
                peer: connection.peer.clone(),
                host: connection.host.clone(),
                port: connection.port,
                policy: connection.policy.clone(),
                kind: connection.kind.clone(),
                ok: true,
                error: None,
                end_reason: None,
                started_unix_ms: connection.started_unix_ms,
                duration_ms: Some(connection.started.elapsed().as_millis()),
                kill_requested: connection.cancellation_reason == ConnectionCancellation::Control,
            })
            .collect();
        let recent = state.recent.iter().cloned().collect();
        (state.sequence, live, recent)
    }

    pub(crate) async fn metrics(&self) -> ConnectionMetricsSnapshot {
        let state = self.state.read().await;
        ConnectionMetricsSnapshot {
            live: state.live.len(),
            started_total: state.started_total,
            finished_total: state.finished_total,
            succeeded_total: state.succeeded_total,
            failed_total: state.failed_total,
            idle_timeouts_total: state.idle_timeouts_total,
            kill_requests_total: state.kill_requests_total,
        }
    }
}

/// Validate one HTTP Authorization header for the control API.
pub fn api_authorized_value_pub(value: &str, password: &str) -> bool {
    api_authorized_value(value, password)
}

pub const DASHBOARD_HTML_EXT: &str = r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>spike</title>
<style>
body{font-family:system-ui,sans-serif;margin:1.5rem;background:#0f1115;color:#e8eaed}
h1{font-size:1.25rem} a{color:#8ab4f8}
table{border-collapse:collapse;width:100%;margin-top:1rem;font-size:.9rem}
th,td{border-bottom:1px solid #333;padding:.4rem .5rem;text-align:left}
th{color:#9aa0a6} .ok{color:#81c995} .err{color:#f28b82}
code{background:#1e222a;padding:.1rem .3rem;border-radius:3px}
</style></head><body>
<h1>spike</h1>
<p>
  <a href="/connections">/connections</a> ·
  <a href="/groups">/groups</a> ·
  <a href="/status">/status</a> ·
  <a href="/health">/health</a> ·
  <a href="/rules/match?host=www.example.com&port=443">/rules/match</a>
</p>
<p><code>POST /reload</code> · <code>POST /select {"group":"G","member":"M"}</code></p>
<div id="s">loading…</div>
<script>
function addCell(row,value){
  const cell=document.createElement('td');
  cell.textContent=String(value??'');
  row.appendChild(cell);
}
async function refresh(){
  try{
    const r=await fetch('/connections');
    const j=await r.json();
    const rows=[...(j.live||[]).map(c=>({...c,live:true})),...(j.recent||[]).map(c=>({...c,live:false}))];
    const root=document.getElementById('s');
    root.replaceChildren();
    if(rows.length===0){
      const empty=document.createElement('p');
      empty.textContent='no connections';
      root.appendChild(empty);
      return;
    }
    const table=document.createElement('table');
    const header=document.createElement('tr');
    for(const label of ['id','peer','dest','policy','kind','status']){
      const th=document.createElement('th');
      th.textContent=label;
      header.appendChild(th);
    }
    table.appendChild(header);
    for(const c of rows.slice(0,100)){
      const row=document.createElement('tr');
      addCell(row,c.id);
      addCell(row,c.peer);
      addCell(row,`${c.host}:${c.port}`);
      addCell(row,c.policy);
      addCell(row,c.kind);
      const status=document.createElement('td');
      const marker=document.createElement('span');
      marker.textContent=c.live?'live':(c.ok?'ok':'fail');
      marker.className=c.live||c.ok?'ok':'err';
      status.appendChild(marker);
      row.appendChild(status);
      table.appendChild(row);
    }
    root.appendChild(table);
  }catch(e){document.getElementById('s').textContent=String(e)}
}
refresh(); setInterval(refresh,2000);
</script></body></html>"#;

fn api_authorized_value(value: &str, password: &str) -> bool {
    let Some((scheme, credentials)) = value.trim().split_once(' ') else {
        return false;
    };
    if scheme.eq_ignore_ascii_case("bearer") {
        return ct_eq(credentials.as_bytes(), password.as_bytes());
    }
    if !scheme.eq_ignore_ascii_case("basic") {
        return false;
    }
    let Ok(decoded) = b64_decode_std(credentials.trim()) else {
        return false;
    };
    let supplied = decoded
        .split_once(':')
        .map_or(decoded.as_str(), |(_, password)| password);
    ct_eq(supplied.as_bytes(), password.as_bytes())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Minimal standard base64 decode (no padding required).
fn b64_decode_std(input: &str) -> Result<String, ()> {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    for c in input.bytes() {
        if c == b'=' {
            break;
        }
        let v = T.iter().position(|&x| x == c).ok_or(())? as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    String::from_utf8(bytes).map_err(|_| ())
}

#[allow(dead_code)]
pub fn format_duration(d: Duration) -> String {
    format!("{}ms", d.as_millis())
}

#[cfg(test)]
mod auth_tests {
    use super::*;

    #[test]
    fn bearer_auth() {
        assert!(api_authorized_value("Bearer s3cret", "s3cret"));
        assert!(!api_authorized_value("Bearer s3cret", "wrong"));
    }

    #[test]
    fn basic_auth() {
        // :s3cret → base64
        let encoded = "OnMzY3JldA==";
        assert!(api_authorized_value(&format!("Basic {encoded}"), "s3cret"));
    }

    #[test]
    fn dashboard_renders_connection_fields_as_text() {
        assert!(!DASHBOARD_HTML_EXT.contains("innerHTML"));
        assert!(DASHBOARD_HTML_EXT.contains("cell.textContent"));
        assert!(DASHBOARD_HTML_EXT.contains("marker.textContent"));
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
            }
        );
        assert_eq!(log.kill(id).await, KillConnectionStatus::AlreadyRequested);
        assert_eq!(log.kill(id + 1).await, KillConnectionStatus::NotFound);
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
            }
        );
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
}
