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

/// Tiny HTTP control plane: GET /connections, GET /health.
///
/// When `password` is set (from `http-api = pass@host:port`), accept either:
/// - `Authorization: Bearer <password>`
/// - HTTP Basic with password matching (username ignored)
pub async fn serve_api(
    log: Arc<ConnectionLog>,
    addr: std::net::SocketAddr,
    password: Option<String>,
    web_dashboard: bool,
) -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(
        %addr,
        auth = password.is_some(),
        web_dashboard,
        "spike API listening"
    );
    loop {
        let (mut sock, _) = listener.accept().await?;
        let log = Arc::clone(&log);
        let password = password.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let n = match sock.read(&mut buf).await {
                Ok(n) => n,
                Err(_) => return,
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            if let Some(ref pw) = password {
                if !api_authorized(&req, pw) {
                    let resp = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"spike\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
            }
            let path = req.lines().next().unwrap_or("");
            // Path without query
            let path_only = path
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .split('?')
                .next()
                .unwrap_or("/");

            if path_only == "/" || path_only.is_empty() {
                if web_dashboard {
                    let html = DASHBOARD_HTML;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        html.len(),
                        html
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    // JSON summary when dashboard off
                    let (live, recent) = log.snapshot().await;
                    let body = serde_json::json!({
                        "live": live,
                        "recent": recent,
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
                return;
            }

            let body = if path_only == "/connections" || path.contains("GET /connections") {
                let (live, recent) = log.snapshot().await;
                serde_json::json!({
                    "live": live,
                    "recent": recent,
                })
                .to_string()
            } else if path_only == "/health" || path.contains("GET /health") {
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

const DASHBOARD_HTML: &str = r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>spike</title>
<style>
body{font-family:system-ui,sans-serif;margin:1.5rem;background:#0f1115;color:#e8eaed}
h1{font-size:1.25rem} a{color:#8ab4f8}
table{border-collapse:collapse;width:100%;margin-top:1rem;font-size:.9rem}
th,td{border-bottom:1px solid #333;padding:.4rem .5rem;text-align:left}
th{color:#9aa0a6} .ok{color:#81c995} .err{color:#f28b82}
</style></head><body>
<h1>spike</h1>
<p><a href="/connections">/connections</a> · <a href="/health">/health</a></p>
<div id="s">loading…</div>
<script>
async function refresh(){
  try{
    const r=await fetch('/connections');
    const j=await r.json();
    const rows=[...(j.live||[]).map(c=>({...c,live:true})),...(j.recent||[]).map(c=>({...c,live:false}))];
    let h='<table><tr><th>id</th><th>peer</th><th>dest</th><th>policy</th><th>kind</th><th>status</th></tr>';
    for(const c of rows.slice(0,100)){
      const st=c.live?'<span class=ok>live</span>':(c.ok?'ok':'<span class=err>fail</span>');
      h+=`<tr><td>${c.id}</td><td>${c.peer}</td><td>${c.host}:${c.port}</td><td>${c.policy}</td><td>${c.kind}</td><td>${st}</td></tr>`;
    }
    h+='</table>';
    document.getElementById('s').innerHTML=h||'<p>no connections</p>';
  }catch(e){document.getElementById('s').textContent=String(e)}
}
refresh(); setInterval(refresh,2000);
</script></body></html>"#;

fn api_authorized(req: &str, password: &str) -> bool {
    for line in req.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("authorization:") {
            let rest = rest.trim();
            if let Some(token) = rest.strip_prefix("bearer ") {
                // compare against original line for case-sensitive password
                if let Some(orig) = line.split_once(':').map(|(_, v)| v.trim()) {
                    if let Some(t) = orig.strip_prefix("Bearer ").or_else(|| orig.strip_prefix("bearer ")) {
                        return t == password;
                    }
                }
                let _ = token;
            }
            if let Some(b64) = rest.strip_prefix("basic ") {
                if let Some(orig) = line.split_once(':').map(|(_, v)| v.trim()) {
                    let b64 = orig
                        .strip_prefix("Basic ")
                        .or_else(|| orig.strip_prefix("basic "))
                        .unwrap_or(b64);
                    if let Ok(decoded) = b64_decode_std(b64.trim()) {
                        // user:pass — accept if password part matches
                        if let Some((_, pass)) = decoded.split_once(':') {
                            return pass == password;
                        }
                        // bare password
                        return decoded == password;
                    }
                }
            }
        }
    }
    false
}

/// Minimal standard base64 decode (no padding required).
fn b64_decode_std(input: &str) -> Result<String, ()> {
    const T: &[u8] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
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

#[cfg(test)]
mod auth_tests {
    use super::*;

    #[test]
    fn bearer_auth() {
        let req = "GET /health HTTP/1.1\r\nAuthorization: Bearer s3cret\r\n\r\n";
        assert!(api_authorized(req, "s3cret"));
        assert!(!api_authorized(req, "wrong"));
    }

    #[test]
    fn basic_auth() {
        // :s3cret → base64
        let encoded = "OnMzY3JldA==";
        let req = format!("GET /health HTTP/1.1\r\nAuthorization: Basic {encoded}\r\n\r\n");
        assert!(api_authorized(&req, "s3cret"));
    }
}

#[allow(dead_code)]
pub fn format_duration(d: Duration) -> String {
    format!("{}ms", d.as_millis())
}
