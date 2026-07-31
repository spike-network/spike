//! In-process connection log for observability.

use serde::Serialize;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionRecord {
    pub id: u64,
    pub peer: String,
    pub host: String,
    pub port: u16,
    pub policy: String,
    pub kind: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub started_unix_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u128>,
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
}

#[derive(Debug)]
pub struct ConnectionLog {
    next_id: AtomicU64,
    live: RwLock<Vec<LiveConn>>,
    recent: RwLock<VecDeque<ConnectionRecord>>,
    max_recent: usize,
}

impl ConnectionLog {
    pub fn new(max_recent: usize) -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            live: RwLock::new(Vec::new()),
            recent: RwLock::new(VecDeque::with_capacity(max_recent.min(256))),
            max_recent: max_recent.max(16),
        })
    }

    pub async fn start(
        &self,
        peer: String,
        host: String,
        port: u16,
        policy: String,
        kind: &str,
    ) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let started_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        self.live.write().await.push(LiveConn {
            id,
            peer,
            host,
            port,
            policy,
            kind: kind.to_string(),
            started: Instant::now(),
            started_unix_ms,
        });
        id
    }

    pub async fn finish(&self, id: u64, ok: bool, error: Option<String>) {
        let mut live = self.live.write().await;
        if let Some(pos) = live.iter().position(|c| c.id == id) {
            let c = live.remove(pos);
            let rec = ConnectionRecord {
                id: c.id,
                peer: c.peer,
                host: c.host,
                port: c.port,
                policy: c.policy,
                kind: c.kind,
                ok,
                error,
                started_unix_ms: c.started_unix_ms,
                duration_ms: Some(c.started.elapsed().as_millis()),
            };
            drop(live);
            let mut recent = self.recent.write().await;
            recent.push_front(rec);
            while recent.len() > self.max_recent {
                recent.pop_back();
            }
        }
    }

    pub async fn snapshot(&self) -> (Vec<ConnectionRecord>, Vec<ConnectionRecord>) {
        let live = self.live.read().await;
        let live_recs: Vec<_> = live
            .iter()
            .map(|c| ConnectionRecord {
                id: c.id,
                peer: c.peer.clone(),
                host: c.host.clone(),
                port: c.port,
                policy: c.policy.clone(),
                kind: c.kind.clone(),
                ok: true,
                error: None,
                started_unix_ms: c.started_unix_ms,
                duration_ms: Some(c.started.elapsed().as_millis()),
            })
            .collect();
        let recent = self.recent.read().await.iter().cloned().collect();
        (live_recs, recent)
    }
}

/// Tiny HTTP control plane: GET /connections
pub async fn serve_api(log: Arc<ConnectionLog>, addr: std::net::SocketAddr) -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(%addr, "spike API listening");
    loop {
        let (mut sock, _) = listener.accept().await?;
        let log = Arc::clone(&log);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let n = match sock.read(&mut buf).await {
                Ok(n) => n,
                Err(_) => return,
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req.lines().next().unwrap_or("");
            let body = if path.contains("GET /connections") || path.contains("GET / ") {
                let (live, recent) = log.snapshot().await;
                serde_json::json!({
                    "live": live,
                    "recent": recent,
                })
                .to_string()
            } else if path.contains("GET /health") {
                "{\"ok\":true}".into()
            } else {
                let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
                return;
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
    }
}

#[allow(dead_code)]
pub fn format_duration(d: Duration) -> String {
    format!("{}ms", d.as_millis())
}
