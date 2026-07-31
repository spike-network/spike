//! Proxy group runtime: select / url-test / fallback / load-balance.

use crate::runtime::outbound::{self, Outbound};
use crate::runtime::policy::{GroupDef, GroupKind, PolicyTable};
use crate::runtime::stream::AnyStream;
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::RwLock;
use tokio::time::timeout;
use tracing::{debug, warn};

#[derive(Debug, Clone)]
struct MemberHealth {
    /// Last successful probe RTT in ms.
    rtt_ms: Option<u64>,
    /// Last probe time (success or fail).
    checked_at: Option<Instant>,
    alive: bool,
}

impl Default for MemberHealth {
    fn default() -> Self {
        Self {
            rtt_ms: None,
            checked_at: None,
            alive: true, // optimistic until proven dead
        }
    }
}

#[derive(Debug, Default)]
struct GroupRuntimeState {
    /// select: currently chosen member
    selected: HashMap<String, String>,
    /// url-test / fallback health keyed by "group\\0member"
    health: HashMap<String, MemberHealth>,
    /// url-test: last full evaluation
    last_eval: HashMap<String, Instant>,
    /// url-test: current winner
    url_test_winner: HashMap<String, String>,
    /// load-balance sticky host -> member
    sticky: HashMap<String, String>,
}

/// Engine that resolves policies (including groups) at dial time.
#[derive(Debug)]
pub struct PolicyEngine {
    table: PolicyTable,
    state: RwLock<GroupRuntimeState>,
}

impl PolicyEngine {
    pub fn new(table: PolicyTable) -> Arc<Self> {
        Arc::new(Self {
            table,
            state: RwLock::new(GroupRuntimeState::default()),
        })
    }

    pub fn table(&self) -> &PolicyTable {
        &self.table
    }

    /// Manually select a member for a `select` group (and soft-override others).
    pub async fn select_member(&self, group: &str, member: &str) -> Result<()> {
        let g = self
            .table
            .find_group(group)
            .with_context(|| format!("unknown group `{group}`"))?;
        if !g.members.iter().any(|m| m.eq_ignore_ascii_case(member))
            && !self.table.has_policy(member)
        {
            bail!("`{member}` is not a member of group `{group}`");
        }
        let mut st = self.state.write().await;
        st.selected.insert(g.name.clone(), member.to_string());
        // Also pin url-test winner if user forces
        if g.kind == GroupKind::UrlTest {
            st.url_test_winner
                .insert(g.name.clone(), member.to_string());
        }
        Ok(())
    }

    pub async fn current_selection(&self, group: &str) -> Option<String> {
        let g = self.table.find_group(group)?;
        let st = self.state.read().await;
        match g.kind {
            GroupKind::Select => st
                .selected
                .get(&g.name)
                .cloned()
                .or_else(|| g.members.first().cloned()),
            GroupKind::UrlTest => st
                .url_test_winner
                .get(&g.name)
                .cloned()
                .or_else(|| g.members.first().cloned()),
            _ => g.members.first().cloned(),
        }
    }

    /// Dial `policy` toward `target_host:target_port`, resolving groups as needed.
    pub async fn dial(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
    ) -> Result<AnyStream> {
        self.dial_inner(policy, target_host, target_port, 0).await
    }

    fn dial_inner<'a>(
        self: &'a Arc<Self>,
        policy: &'a str,
        target_host: &'a str,
        target_port: u16,
        depth: u8,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<AnyStream>> + Send + 'a>> {
        let engine = Arc::clone(self);
        Box::pin(async move {
            engine
                .dial_inner_impl(policy, target_host, target_port, depth)
                .await
        })
    }

    async fn dial_inner_impl(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
        depth: u8,
    ) -> Result<AnyStream> {
        if depth > 16 {
            bail!("policy group nesting too deep at `{policy}`");
        }

        if let Some(leaf) = self.table.find_leaf(policy) {
            return outbound::dial(leaf, target_host, target_port)
                .await
                .with_context(|| format!("dial leaf `{policy}` -> {target_host}:{target_port}"));
        }

        let Some(group) = self.table.find_group(policy).cloned() else {
            bail!("unknown policy `{policy}`");
        };

        match group.kind {
            GroupKind::Select | GroupKind::Other => {
                // Prefer manual/default selection, then fall through other members on
                // failure. (Strict Surge select never auto-falls through; MVP does so
                // a dead first url-test child does not black-hole the whole select.)
                let primary = self.pick_select_or_heuristic(&group).await;
                let mut order = vec![primary.clone()];
                for m in &group.members {
                    if !m.eq_ignore_ascii_case(&primary) {
                        order.push(m.clone());
                    }
                }
                if let Some(d) = &group.default_member {
                    if !order.iter().any(|m| m.eq_ignore_ascii_case(d)) {
                        order.push(d.clone());
                    }
                }
                debug!(group = %group.name, ?order, "group select/other try order");
                let mut last_err = None;
                for member in order {
                    match self
                        .dial_inner(&member, target_host, target_port, depth + 1)
                        .await
                    {
                        Ok(s) => return Ok(s),
                        Err(e) => {
                            debug!(
                                group = %group.name,
                                %member,
                                error = %e,
                                "select member failed; trying next"
                            );
                            last_err = Some(e);
                        }
                    }
                }
                Err(last_err.unwrap_or_else(|| anyhow::anyhow!("select group empty")))
                    .with_context(|| format!("select group `{}`", group.name))
            }
            GroupKind::Fallback => {
                // Do not block on health probes — try members immediately.
                self.kick_background_probes(&group);
                let order = self.fallback_order(&group).await;
                let mut last_err = None;
                for member in order {
                    match self
                        .dial_inner(&member, target_host, target_port, depth + 1)
                        .await
                    {
                        Ok(s) => {
                            self.mark_alive(&group.name, &member, None).await;
                            return Ok(s);
                        }
                        Err(e) => {
                            debug!(group = %group.name, %member, error = %e, "fallback try failed");
                            self.mark_dead(&group.name, &member).await;
                            last_err = Some(e);
                        }
                    }
                }
                Err(last_err.unwrap_or_else(|| anyhow::anyhow!("fallback group empty")))
                    .with_context(|| format!("fallback group `{}`", group.name))
            }
            GroupKind::UrlTest => {
                // Critical: do NOT await full probe suite before dialing.
                // Surge uses the first available / last winner while testing in background.
                self.kick_background_probes(&group);
                let order = self.url_test_dial_order(&group).await;
                debug!(group = %group.name, ?order, "url-test dial order");
                let mut last_err = None;
                for member in order {
                    match self
                        .dial_inner(&member, target_host, target_port, depth + 1)
                        .await
                    {
                        Ok(s) => {
                            {
                                let mut st = self.state.write().await;
                                st.url_test_winner
                                    .insert(group.name.clone(), member.clone());
                            }
                            self.mark_alive(&group.name, &member, None).await;
                            return Ok(s);
                        }
                        Err(e) => {
                            debug!(group = %group.name, %member, error = %e, "url-test try failed");
                            self.mark_dead(&group.name, &member).await;
                            last_err = Some(e);
                        }
                    }
                }
                Err(last_err.unwrap_or_else(|| anyhow::anyhow!("url-test group empty")))
                    .with_context(|| format!("url-test group `{}`", group.name))
            }
            GroupKind::LoadBalance => {
                self.kick_background_probes(&group);
                let member = self.pick_load_balance(&group, target_host).await;
                debug!(group = %group.name, %member, host = %target_host, "load-balance");
                match self
                    .dial_inner(&member, target_host, target_port, depth + 1)
                    .await
                {
                    Ok(s) => Ok(s),
                    Err(e) => {
                        self.mark_dead(&group.name, &member).await;
                        // Try remaining members (alive first, then others)
                        let mut rest = self.url_test_dial_order(&group).await;
                        rest.retain(|m| !m.eq_ignore_ascii_case(&member));
                        for alt in rest {
                            if let Ok(s) = self
                                .dial_inner(&alt, target_host, target_port, depth + 1)
                                .await
                            {
                                return Ok(s);
                            }
                        }
                        Err(e).context(format!("load-balance group `{}`", group.name))
                    }
                }
            }
        }
    }

    async fn pick_select_or_heuristic(&self, group: &GroupDef) -> String {
        let st = self.state.read().await;
        if let Some(sel) = st.selected.get(&group.name) {
            return sel.clone();
        }
        drop(st);
        if let Some(d) = &group.default_member {
            return d.clone();
        }
        group
            .members
            .first()
            .cloned()
            .unwrap_or_else(|| "DIRECT".into())
    }

    async fn fallback_order(&self, group: &GroupDef) -> Vec<String> {
        let st = self.state.read().await;
        let mut alive = Vec::new();
        let mut dead = Vec::new();
        for m in &group.members {
            let key = health_key(&group.name, m);
            let is_alive = st.health.get(&key).map(|h| h.alive).unwrap_or(true);
            if is_alive {
                alive.push(m.clone());
            } else {
                dead.push(m.clone());
            }
        }
        // Prefer known-alive in list order, then retry dead
        alive.extend(dead);
        if alive.is_empty() {
            if let Some(d) = &group.default_member {
                alive.push(d.clone());
            }
        }
        alive
    }

    /// Order for url-test **dialing**: known-good by RTT, then unprobed, then dead last.
    /// Never returns empty if the group has members.
    async fn url_test_dial_order(&self, group: &GroupDef) -> Vec<String> {
        let st = self.state.read().await;
        let mut good: Vec<(String, u64)> = Vec::new();
        let mut unknown: Vec<String> = Vec::new();
        let mut dead: Vec<String> = Vec::new();
        for m in &group.members {
            let key = health_key(&group.name, m);
            match st.health.get(&key) {
                Some(h) if h.alive && h.rtt_ms.is_some() => {
                    good.push((m.clone(), h.rtt_ms.unwrap()));
                }
                Some(h) if !h.alive => dead.push(m.clone()),
                _ => unknown.push(m.clone()),
            }
        }
        // sticky winner within tolerance
        if let Some((_, best)) = good.iter().min_by_key(|(_, r)| *r).cloned() {
            if let Some(cur) = st.url_test_winner.get(&group.name) {
                if let Some((_, cur_rtt)) = good.iter().find(|(m, _)| m == cur) {
                    if *cur_rtt <= best.saturating_add(group.tolerance_ms) {
                        let mut out = vec![cur.clone()];
                        good.sort_by_key(|(_, r)| *r);
                        for (m, _) in &good {
                            if m != cur {
                                out.push(m.clone());
                            }
                        }
                        out.extend(unknown);
                        out.extend(dead);
                        return out;
                    }
                }
            }
        }
        drop(st);
        good.sort_by_key(|(_, r)| *r);
        let mut out: Vec<String> = good.into_iter().map(|(m, _)| m).collect();
        out.extend(unknown);
        out.extend(dead);
        if out.is_empty() {
            out = group.members.clone();
        }
        out
    }

    async fn pick_load_balance(&self, group: &GroupDef, host: &str) -> String {
        let alive = self.alive_members(group).await;
        let pool = if alive.is_empty() {
            group.members.clone()
        } else {
            alive
        };
        if pool.is_empty() {
            return group
                .default_member
                .clone()
                .unwrap_or_else(|| "DIRECT".into());
        }
        if group.persistent {
            let sticky_key = format!("{}\\0{}", group.name, host.to_ascii_lowercase());
            let st = self.state.read().await;
            if let Some(m) = st.sticky.get(&sticky_key) {
                if pool.iter().any(|p| p.eq_ignore_ascii_case(m)) {
                    return m.clone();
                }
            }
            drop(st);
            // hash host into pool
            let idx = fnv_hash(host) as usize % pool.len();
            let chosen = pool[idx].clone();
            let mut st = self.state.write().await;
            st.sticky.insert(sticky_key, chosen.clone());
            return chosen;
        }
        let idx = (Instant::now().elapsed().as_nanos() as usize).wrapping_mul(2654435761)
            % pool.len();
        pool[idx].clone()
    }

    async fn alive_members(&self, group: &GroupDef) -> Vec<String> {
        let st = self.state.read().await;
        group
            .members
            .iter()
            .filter(|m| {
                let key = health_key(&group.name, m);
                st.health.get(&key).map(|h| h.alive).unwrap_or(true)
            })
            .cloned()
            .collect()
    }

    /// Fire-and-forget health probes (parallel, capped). Never blocks dial path.
    fn kick_background_probes(self: &Arc<Self>, group: &GroupDef) {
        let should = {
            // best-effort non-async check via try_read
            if let Ok(st) = self.state.try_read() {
                match st.last_eval.get(&group.name) {
                    None => true,
                    Some(t) => t.elapsed() >= group.interval,
                }
            } else {
                false
            }
        };
        if !should {
            return;
        }
        let engine = Arc::clone(self);
        let group = group.clone();
        tokio::spawn(async move {
            engine.run_probes_parallel(&group).await;
        });
    }

    async fn run_probes_parallel(self: &Arc<Self>, group: &GroupDef) {
        use tokio::task::JoinSet;
        let mut set = JoinSet::new();
        const MAX_INFLIGHT: usize = 4;
        let mut iter = group.members.iter().cloned();
        // seed
        for _ in 0..MAX_INFLIGHT {
            if let Some(m) = iter.next() {
                let eng = Arc::clone(self);
                let g = group.clone();
                set.spawn(async move {
                    let _ = eng.probe_member(&g, &m).await;
                });
            }
        }
        while set.join_next().await.is_some() {
            if let Some(m) = iter.next() {
                let eng = Arc::clone(self);
                let g = group.clone();
                set.spawn(async move {
                    let _ = eng.probe_member(&g, &m).await;
                });
            }
        }
        let mut st = self.state.write().await;
        st.last_eval.insert(group.name.clone(), Instant::now());
        drop(st);
        if let Some(w) = self.url_test_dial_order(group).await.first().cloned() {
            let mut st = self.state.write().await;
            st.url_test_winner.insert(group.name.clone(), w);
        }
    }

    async fn probe_member(&self, group: &GroupDef, member: &str) -> Result<u64> {
        let leaf = match self.resolve_to_leaf(member, 0) {
            Ok(o) => o,
            Err(e) => {
                self.mark_dead(&group.name, member).await;
                return Err(e);
            }
        };
        if matches!(leaf, Outbound::Reject) {
            self.mark_dead(&group.name, member).await;
            bail!("reject");
        }

        let test_url = group_test_url(group, &self.table.proxy_test_url);
        // Keep probes snappy so background work does not thrash.
        let to = group
            .timeout
            .min(self.table.test_timeout)
            .max(Duration::from_secs(2));
        let start = Instant::now();
        let result = timeout(to, probe_outbound(&leaf, &test_url)).await;
        match result {
            Ok(Ok(())) => {
                let rtt = start.elapsed().as_millis() as u64;
                self.mark_alive(&group.name, member, Some(rtt)).await;
                debug!(group = %group.name, %member, %rtt, "probe ok");
                Ok(rtt)
            }
            Ok(Err(e)) => {
                warn!(group = %group.name, %member, error = %e, "probe failed");
                self.mark_dead(&group.name, member).await;
                Err(e)
            }
            Err(_) => {
                warn!(group = %group.name, %member, "probe timeout");
                self.mark_dead(&group.name, member).await;
                bail!("probe timeout");
            }
        }
    }

    fn resolve_to_leaf(&self, policy: &str, depth: u8) -> Result<Outbound> {
        if depth > 16 {
            bail!("too deep resolving `{policy}`");
        }
        if let Some(l) = self.table.find_leaf(policy) {
            return Ok(l.clone());
        }
        if let Some(g) = self.table.find_group(policy) {
            let m = g
                .members
                .first()
                .or(g.default_member.as_ref())
                .context("empty group")?;
            return self.resolve_to_leaf(m, depth + 1);
        }
        bail!("unknown policy `{policy}`");
    }

    async fn mark_alive(&self, group: &str, member: &str, rtt: Option<u64>) {
        let mut st = self.state.write().await;
        let h = st.health.entry(health_key(group, member)).or_default();
        h.alive = true;
        h.checked_at = Some(Instant::now());
        if rtt.is_some() {
            h.rtt_ms = rtt;
        }
    }

    async fn mark_dead(&self, group: &str, member: &str) {
        let mut st = self.state.write().await;
        let h = st.health.entry(health_key(group, member)).or_default();
        h.alive = false;
        h.checked_at = Some(Instant::now());
    }
}

fn health_key(group: &str, member: &str) -> String {
    format!("{group}\\0{member}")
}

fn group_test_url(group: &GroupDef, global: &str) -> String {
    group
        .test_url
        .clone()
        .unwrap_or_else(|| global.to_string())
}

fn fnv_hash(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// HEAD/GET a test URL through an outbound; success = any HTTP response line.
async fn probe_outbound(ob: &Outbound, test_url: &str) -> Result<()> {
    let (host, port, path) = parse_http_url(test_url)?;
    let mut stream = outbound::dial(ob, &host, port).await?;
    let req = format!(
        "HEAD {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: spike-probe\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        bail!("empty probe response");
    }
    let head = std::str::from_utf8(&buf[..n]).unwrap_or("");
    if !head.starts_with("HTTP/") {
        // some generate_204 endpoints still fine with short body
        if head.is_empty() {
            bail!("non-http probe response");
        }
    }
    Ok(())
}

fn parse_http_url(url: &str) -> Result<(String, u16, String)> {
    let url = url.trim();
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = url.strip_prefix("http://") {
        ("http", r)
    } else {
        ("http", url)
    };
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let default_port = if scheme == "https" { 443 } else { 80 };
    // HTTPS probe through plain tunnel is limited; still dial 443 for CONNECT-capable proxies
    if let Some((h, p)) = hostport.rsplit_once(':') {
        if p.chars().all(|c| c.is_ascii_digit()) {
            return Ok((h.to_string(), p.parse().unwrap_or(default_port), path.to_string()));
        }
    }
    Ok((hostport.to_string(), default_port, path.to_string()))
}

/// Pure helpers for unit tests.
#[cfg(test)]
pub fn order_by_rtt(members: &[(String, Option<u64>, bool)]) -> Vec<String> {
    let mut v: Vec<_> = members
        .iter()
        .filter(|(_, _, alive)| *alive)
        .map(|(m, rtt, _)| (m.clone(), rtt.unwrap_or(u64::MAX / 4)))
        .collect();
    v.sort_by_key(|(_, rtt)| *rtt);
    v.into_iter().map(|(m, _)| m).collect()
}

#[cfg(test)]
pub fn sticky_index(host: &str, n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    (fnv_hash(host) as usize) % n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtt_order() {
        let members = vec![
            ("A".into(), Some(50), true),
            ("B".into(), Some(20), true),
            ("C".into(), Some(10), false),
            ("D".into(), None, true),
        ];
        let order = order_by_rtt(&members);
        assert_eq!(order[0], "B");
        assert_eq!(order[1], "A");
        assert!(order.contains(&"D".to_string()));
        assert!(!order.contains(&"C".to_string()));
    }

    #[test]
    fn sticky_stable() {
        let i1 = sticky_index("example.com", 3);
        let i2 = sticky_index("example.com", 3);
        assert_eq!(i1, i2);
    }
}
