//! Shared runtime state + control API (reload, select, rule match).

use crate::profile::{parse_file, ParseOptions, Profile};
use crate::runtime::dns::{DnsConfig, DnsResolver, HijackServers};
use crate::runtime::general::GeneralSettings;
use crate::runtime::geoip::{self, GeoDb};
use crate::runtime::group::PolicyEngine;
use crate::runtime::policy::PolicyTable;
use crate::runtime::router::Router;
use crate::runtime::stats::ConnectionLog;
use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info, warn};

/// Immutable snapshot swapped on reload.
pub struct RuntimeSnapshot {
    pub general: Arc<GeneralSettings>,
    pub router: Arc<Router>,
    pub engine: Arc<PolicyEngine>,
    pub dns: Arc<DnsResolver>,
    pub geoip: Arc<GeoDb>,
    pub profile_path: PathBuf,
    pub loaded_at_unix: u64,
    /// hijack-dns listeners; aborted on reload when this snapshot is replaced.
    pub hijack: HijackServers,
}

/// Handle shared by accept loops and control API.
pub struct ControlPlane {
    pub state: Arc<ArcSwap<RuntimeSnapshot>>,
    pub conn_log: Arc<ConnectionLog>,
    pub profile_path: PathBuf,
    /// CLI select overrides re-applied after reload
    pub initial_selects: Vec<(String, String)>,
    pub listen: String,
}

impl ControlPlane {
    pub fn current(&self) -> arc_swap::Guard<Arc<RuntimeSnapshot>> {
        self.state.load()
    }

    pub async fn reload(&self) -> Result<String> {
        let snap = load_snapshot(
            &self.profile_path,
            self.initial_selects.clone(),
        )
        .await?;
        let msg = format!(
            "reloaded {} groups={} leaves={} rules={}",
            snap.profile_path.display(),
            snap.engine.table().groups.len(),
            snap.engine.table().leaves.len(),
            snap.router.rule_count(),
        );
        // Abort previous hijack listeners so :53 can re-bind.
        let prev = self.state.swap(snap);
        prev.hijack.abort();
        info!(%msg, "runtime reloaded");
        Ok(msg)
    }

    pub async fn select_group(&self, group: &str, member: &str) -> Result<()> {
        let snap = self.state.load();
        snap.engine.select_member(group, member).await
    }

    pub async fn list_groups(&self) -> Vec<GroupInfo> {
        let snap = self.state.load();
        let mut out = Vec::new();
        for (name, g) in &snap.engine.table().groups {
            let selected = snap.engine.current_selection(name).await;
            out.push(GroupInfo {
                name: name.clone(),
                kind: format!("{:?}", g.kind),
                members: g.members.clone(),
                selected,
            });
        }
        out
    }
}

#[derive(Debug, Serialize)]
pub struct GroupInfo {
    pub name: String,
    pub kind: String,
    pub members: Vec<String>,
    pub selected: Option<String>,
}

pub async fn load_snapshot(
    profile_path: &Path,
    selects: Vec<(String, String)>,
) -> Result<Arc<RuntimeSnapshot>> {
    let profile = parse_file(
        profile_path,
        &ParseOptions {
            expand_includes: true,
            ..Default::default()
        },
    )
    .with_context(|| format!("parse {}", profile_path.display()))?;

    let general = GeneralSettings::from_profile(&profile);
    let base_dir = profile_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    let mut table = PolicyTable::from_profile(&profile)?;
    let load_opts = crate::runtime::policy_path::PolicyPathLoadOptions {
        base_dir: base_dir.clone(),
        ..Default::default()
    };
    let report = table
        .load_policy_paths(&profile, load_opts)
        .await
        .context("load policy-path")?;
    for e in &report.errors {
        error!(%e, "policy-path error");
    }

    let engine = PolicyEngine::with_dial_opts(
        table,
        crate::runtime::outbound::DialOptions {
            ipv6: general.ipv6,
            read_etc_hosts: general.read_etc_hosts,
        },
    );
    for (g, m) in &selects {
        if let Err(e) = engine.select_member(g, m).await {
            warn!(group = %g, member = %m, error = %e, "select failed");
        }
    }

    let remote_opts = crate::runtime::remote_cache::RemoteCacheOptions {
        cache_dir: crate::runtime::remote_cache::default_cache_root(),
        ..Default::default()
    };
    let (router, rulesets_loaded) = Router::from_profile_async(
        &profile,
        base_dir,
        remote_opts,
        Duration::from_secs(86400),
    )
    .await
    .context("load rulesets")?;
    info!(rulesets_loaded, "remote ruleset load finished");

    let dns_cfg = DnsConfig::from_general(&profile, &general);
    let dns = DnsResolver::new(dns_cfg);
    // hijack-dns UDP listeners (may require CAP_NET_BIND_SERVICE for :53)
    let hijack = crate::runtime::dns::spawn_hijack_servers(Arc::clone(&dns));

    let geoip = geoip::load_geoip(
        general.geoip_maxmind_url.as_deref(),
        general.disable_geoip_db_auto_update,
    )
    .await;

    let loaded_at_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    Ok(Arc::new(RuntimeSnapshot {
        general: Arc::new(general),
        router: Arc::new(router),
        engine,
        dns,
        geoip,
        profile_path: profile_path.to_path_buf(),
        loaded_at_unix,
        hijack,
    }))
}

/// Extended control API.
pub async fn serve_control_api(
    plane: Arc<ControlPlane>,
    addr: std::net::SocketAddr,
    password: Option<String>,
    web_dashboard: bool,
) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind(addr).await?;
    info!(
        %addr,
        auth = password.is_some(),
        web_dashboard,
        "spike control API listening"
    );

    loop {
        let (mut sock, _) = listener.accept().await?;
        let plane = Arc::clone(&plane);
        let password = password.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            let n = match sock.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            if let Some(ref pw) = password {
                if !crate::runtime::stats::api_authorized_pub(&req, pw) {
                    let resp = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"spike\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
            }

            let (method, path_q) = parse_request_line(&req);
            let (path, query) = split_query(path_q);
            let body = extract_body(&req);

            let (status, content_type, body) =
                handle_request(&plane, method, path, query, body, web_dashboard).await;

            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
    }
}

fn parse_request_line(req: &str) -> (&str, &str) {
    let line = req.lines().next().unwrap_or("GET / HTTP/1.1");
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let path = parts.next().unwrap_or("/");
    (method, path)
}

fn split_query(path_q: &str) -> (&str, &str) {
    match path_q.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path_q, ""),
    }
}

fn extract_body(req: &str) -> &str {
    if let Some(idx) = req.find("\r\n\r\n") {
        &req[idx + 4..]
    } else if let Some(idx) = req.find("\n\n") {
        &req[idx + 2..]
    } else {
        ""
    }
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for part in query.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            if k == key {
                return Some(v);
            }
        }
    }
    None
}

async fn handle_request(
    plane: &ControlPlane,
    method: &str,
    path: &str,
    query: &str,
    body: &str,
    web_dashboard: bool,
) -> (u16, &'static str, String) {
    let method = method.to_ascii_uppercase();
    match (method.as_str(), path) {
        ("GET", "/") if web_dashboard => (
            200,
            "text/html; charset=utf-8",
            crate::runtime::stats::DASHBOARD_HTML_EXT.to_string(),
        ),
        ("GET", "/") | ("GET", "/status") => {
            let snap = plane.current();
            (
                200,
                "application/json",
                serde_json::json!({
                    "ok": true,
                    "profile": snap.profile_path.display().to_string(),
                    "loaded_at_unix": snap.loaded_at_unix,
                    "groups": snap.engine.table().groups.len(),
                    "leaves": snap.engine.table().leaves.len(),
                    "rules": snap.router.rule_count(),
                    "geoip_loaded": snap.geoip.loaded(),
                    "dns_servers": snap.dns.config().servers.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                })
                .to_string(),
            )
        }
        ("GET", "/health") => (200, "application/json", r#"{"ok":true}"#.into()),
        ("GET", "/connections") => {
            let (live, recent) = plane.conn_log.snapshot().await;
            (
                200,
                "application/json",
                serde_json::json!({ "live": live, "recent": recent }).to_string(),
            )
        }
        ("GET", "/groups") => {
            let groups = plane.list_groups().await;
            (
                200,
                "application/json",
                serde_json::json!({ "groups": groups }).to_string(),
            )
        }
        ("POST", "/reload") | ("PUT", "/reload") => match plane.reload().await {
            Ok(msg) => (
                200,
                "application/json",
                serde_json::json!({ "ok": true, "message": msg }).to_string(),
            ),
            Err(e) => (
                500,
                "application/json",
                serde_json::json!({ "ok": false, "error": format!("{e:#}") }).to_string(),
            ),
        },
        ("PUT", p) if p.starts_with("/groups/") && p.ends_with("/select") => {
            // /groups/{name}/select
            let name = p
                .trim_start_matches("/groups/")
                .trim_end_matches("/select")
                .trim_matches('/');
            let member = parse_member_body(body)
                .or_else(|| query_param(query, "member").map(|s| s.to_string()));
            let Some(member) = member else {
                return (
                    400,
                    "application/json",
                    r#"{"ok":false,"error":"missing member"}"#.into(),
                );
            };
            match plane.select_group(name, &member).await {
                Ok(()) => (
                    200,
                    "application/json",
                    serde_json::json!({ "ok": true, "group": name, "member": member }).to_string(),
                ),
                Err(e) => (
                    400,
                    "application/json",
                    serde_json::json!({ "ok": false, "error": format!("{e:#}") }).to_string(),
                ),
            }
        }
        ("POST", "/select") => {
            // {"group":"PROXY","member":"HK"}
            let v: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let group = v.get("group").and_then(|x| x.as_str()).unwrap_or("");
            let member = v.get("member").and_then(|x| x.as_str()).unwrap_or("");
            if group.is_empty() || member.is_empty() {
                return (
                    400,
                    "application/json",
                    r#"{"ok":false,"error":"need group and member"}"#.into(),
                );
            }
            match plane.select_group(group, member).await {
                Ok(()) => (
                    200,
                    "application/json",
                    serde_json::json!({ "ok": true, "group": group, "member": member }).to_string(),
                ),
                Err(e) => (
                    400,
                    "application/json",
                    serde_json::json!({ "ok": false, "error": format!("{e:#}") }).to_string(),
                ),
            }
        }
        ("GET", "/rules/match") => {
            let host = query_param(query, "host").unwrap_or("example.com");
            let port: u16 = query_param(query, "port")
                .and_then(|p| p.parse().ok())
                .unwrap_or(443);
            let snap = plane.current();
            let mut meta = crate::runtime::router::RequestMeta {
                host: host.to_string(),
                port,
                protocol: Some("TCP".into()),
                ..Default::default()
            };
            let detail = snap
                .router
                .match_detail_async(&mut meta, Some(&snap.dns), Some(&snap.geoip))
                .await;
            (
                200,
                "application/json",
                serde_json::to_string(&detail).unwrap_or_else(|_| "{}".into()),
            )
        }
        _ => (404, "application/json", r#"{"ok":false,"error":"not found"}"#.into()),
    }
}

fn parse_member_body(body: &str) -> Option<String> {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
        if let Some(m) = v.get("member").and_then(|x| x.as_str()) {
            return Some(m.to_string());
        }
    }
    // plain text
    let t = body.trim();
    if !t.is_empty() && !t.starts_with('{') {
        return Some(t.to_string());
    }
    None
}

/// Compatibility report for `spike check --compat`.
#[derive(Debug, Serialize)]
pub struct CompatReport {
    pub profile: String,
    pub parsed: bool,
    pub runtime_supported_proxies: usize,
    pub runtime_unsupported_proxies: Vec<String>,
    pub rule_types: Vec<String>,
    pub skipped_rule_types: Vec<String>,
    pub notes: Vec<String>,
}

pub fn compat_report(profile: &Profile, path: &Path) -> CompatReport {
    use crate::profile::Entry;
    use crate::runtime::policy::outbound_from_proxy_body;

    let mut unsupported = Vec::new();
    let mut supported = 0usize;
    if let Some(sec) = profile.first_section("Proxy") {
        for e in &sec.entries {
            if let Entry::Named { name, body, .. } = e {
                match outbound_from_proxy_body(body) {
                    Ok(_) => supported += 1,
                    Err(err) => unsupported.push(format!("{name}: {err}")),
                }
            }
        }
    }

    let mut rule_types = std::collections::BTreeSet::new();
    let mut skipped = std::collections::BTreeSet::new();
    let supported_rules = [
        "DOMAIN",
        "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD",
        "IP-CIDR",
        "IP-CIDR6",
        "GEOIP",
        "IP-ASN",
        "USER-AGENT",
        "URL-REGEX",
        "PROCESS-NAME",
        "PROCESS-PATH",
        "SRC-IP",
        "IN-PORT",
        "DEST-PORT",
        "PROTOCOL",
        "SUBNET",
        "SCRIPT",
        "AND",
        "OR",
        "NOT",
        "FINAL",
        "RULE-SET",
        "DOMAIN-SET",
    ];
    if let Some(sec) = profile.first_section("Rule") {
        for e in &sec.entries {
            if let Entry::List { value, .. } = e {
                let rtype = value
                    .split(',')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_uppercase();
                if rtype.is_empty() {
                    continue;
                }
                rule_types.insert(rtype.clone());
                if !supported_rules.iter().any(|s| *s == rtype) {
                    skipped.insert(rtype);
                }
            }
        }
    }

    let mut notes = vec![
        "DNS: dns-server + DoH/DoT + [Host] + always-real-ip + hijack-dns + etc/hosts".into(),
        "GEOIP: requires MMDB (SPIKE_GEOIP_DB or geoip-maxmind-url)".into(),
        "Control API: /reload /groups /select /rules/match /connections".into(),
        "Hot reload: POST /reload or SIGHUP".into(),
        "No TUN / system-proxy auto / MITM yet".into(),
    ];
    if !unsupported.is_empty() {
        notes.push(format!(
            "{} proxy line(s) not runnable at runtime",
            unsupported.len()
        ));
    }

    CompatReport {
        profile: path.display().to_string(),
        parsed: true,
        runtime_supported_proxies: supported,
        runtime_unsupported_proxies: unsupported,
        rule_types: rule_types.into_iter().collect(),
        skipped_rule_types: skipped.into_iter().collect(),
        notes,
    }
}
