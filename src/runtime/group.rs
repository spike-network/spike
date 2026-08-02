//! Proxy group runtime: select / url-test / fallback / load-balance.

use crate::runtime::outbound::{self, Outbound};
use crate::runtime::policy::{GroupDef, GroupKind, LeafPolicy, PolicyTable};
use crate::runtime::proxy_headers::{self, ProxyHeader};
use crate::runtime::stream::AnyStream;
use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
// AsyncReadExt used by read_http_status_line
use tokio::sync::RwLock;
use tokio::time::timeout;
use tracing::{debug, warn};

/// How long a failed member stays deprioritized before optimistic retry.
const FAIL_COOLDOWN: Duration = Duration::from_secs(30);
/// Defensive ceiling for policy groups plus underlying-proxy layers.
const MAX_POLICY_CHAIN_HOPS: u8 = 64;

type UdpLeafFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(String, LeafPolicy)>> + Send + 'a>>;

pub(crate) struct HttpDial {
    pub stream: AnyStream,
    pub forward: Option<HttpForwardMetadata>,
}

pub(crate) struct HttpForwardMetadata {
    pub username: Option<String>,
    pub password: Option<String>,
    pub headers: Vec<ProxyHeader>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GroupProbeResult {
    pub member: String,
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
struct MemberHealth {
    /// Last successful probe RTT in ms.
    rtt_ms: Option<u64>,
    /// Last probe time (success or fail).
    checked_at: Option<Instant>,
    alive: bool,
    /// Consecutive failures (probe or dial).
    fail_streak: u32,
}

impl Default for MemberHealth {
    fn default() -> Self {
        Self {
            rtt_ms: None,
            checked_at: None,
            alive: true, // optimistic until proven dead
            fail_streak: 0,
        }
    }
}

impl MemberHealth {
    fn in_cooldown(&self) -> bool {
        if self.alive {
            return false;
        }
        match self.checked_at {
            Some(t) => t.elapsed() < FAIL_COOLDOWN.saturating_mul(self.fail_streak.clamp(1, 4)),
            None => false,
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
    /// load-balance non-persistent round-robin cursor per group
    round_robin: HashMap<String, u64>,
}

/// Engine that resolves policies (including groups) at dial time.
#[derive(Debug)]
pub struct PolicyEngine {
    table: PolicyTable,
    state: RwLock<GroupRuntimeState>,
    dial_opts: outbound::DialOptions,
}

impl PolicyEngine {
    pub fn new(table: PolicyTable) -> Arc<Self> {
        Self::with_dial_opts(table, outbound::DialOptions::default())
    }

    pub fn with_dial_opts(table: PolicyTable, dial_opts: outbound::DialOptions) -> Arc<Self> {
        Arc::new(Self {
            table,
            state: RwLock::new(GroupRuntimeState::default()),
            dial_opts,
        })
    }

    pub fn table(&self) -> &PolicyTable {
        &self.table
    }

    pub(crate) fn dial_options(&self) -> outbound::DialOptions {
        self.dial_opts
    }

    pub(crate) fn canonical_selection(
        &self,
        group: &str,
        member: &str,
    ) -> Result<(String, String)> {
        let group = self
            .table
            .find_group(group)
            .with_context(|| format!("unknown group `{group}`"))?;
        let member = group
            .members
            .iter()
            .chain(group.default_member.iter())
            .find(|configured| configured.eq_ignore_ascii_case(member))
            .cloned()
            .with_context(|| format!("`{member}` is not a member of group `{}`", group.name))?;
        Ok((group.name.clone(), member))
    }

    /// Manually select a configured member for a group.
    pub async fn select_member(&self, group: &str, member: &str) -> Result<(String, String)> {
        let (group, member) = self.canonical_selection(group, member)?;
        let mut st = self.state.write().await;
        st.selected.insert(group.clone(), member.clone());
        // Also pin url-test winner if user forces
        if self
            .table
            .find_group(&group)
            .is_some_and(|group| group.kind == GroupKind::UrlTest)
        {
            st.url_test_winner.insert(group.clone(), member.clone());
        }
        drop(st);
        crate::runtime::anytls::clear_reused_transport_scopes(&format!("{:p}:", self));
        Ok((group, member))
    }

    pub async fn current_selection(&self, group: &str) -> Option<String> {
        let g = self.table.find_group(group)?;
        let st = self.state.read().await;
        match g.kind {
            GroupKind::Select | GroupKind::Other => st
                .selected
                .get(&g.name)
                .cloned()
                .or_else(|| g.default_member.clone())
                .or_else(|| g.members.first().cloned()),
            GroupKind::UrlTest => st
                .url_test_winner
                .get(&g.name)
                .cloned()
                .or_else(|| g.members.first().cloned()),
            _ => g.members.first().cloned(),
        }
    }

    /// Probe every configured member in a group, or one named member.
    pub(crate) async fn test_group(
        self: &Arc<Self>,
        group: &str,
        member: Option<&str>,
    ) -> Result<Vec<GroupProbeResult>> {
        use tokio::task::JoinSet;

        let group = self
            .table
            .find_group(group)
            .cloned()
            .with_context(|| format!("unknown group `{group}`"))?;
        let testing_all = member.is_none();
        let members = if let Some(member) = member {
            vec![
                group
                    .members
                    .iter()
                    .chain(group.default_member.iter())
                    .find(|configured| configured.eq_ignore_ascii_case(member))
                    .cloned()
                    .with_context(|| {
                        format!("`{member}` is not a member of group `{}`", group.name)
                    })?,
            ]
        } else {
            let mut members = group.members.clone();
            if let Some(default) = &group.default_member
                && !members
                    .iter()
                    .any(|member| member.eq_ignore_ascii_case(default))
            {
                members.push(default.clone());
            }
            members
        };
        if members.is_empty() {
            bail!("group `{}` has no members", group.name);
        }

        const MAX_INFLIGHT: usize = 4;
        let mut pending = members.into_iter().enumerate();
        let mut probes = JoinSet::new();
        for _ in 0..MAX_INFLIGHT {
            if let Some((index, member)) = pending.next() {
                spawn_group_probe(&mut probes, self, &group, index, member);
            }
        }

        let mut results = Vec::new();
        while let Some(probe) = probes.join_next().await {
            let result = probe.context("group probe task failed")?;
            results.push(result);
            if let Some((index, member)) = pending.next() {
                spawn_group_probe(&mut probes, self, &group, index, member);
            }
        }
        results.sort_by_key(|(index, _)| *index);

        if testing_all {
            self.finalize_group_test(&group).await;
        }

        Ok(results.into_iter().map(|(_, result)| result).collect())
    }

    pub(crate) async fn finalize_group_test(&self, group: &GroupDef) {
        let mut state = self.state.write().await;
        state.last_eval.insert(group.name.clone(), Instant::now());
        drop(state);
        if group.kind == GroupKind::UrlTest
            && let Some(winner) = self.url_test_dial_order(group).await.first().cloned()
        {
            let previous = self
                .state
                .write()
                .await
                .url_test_winner
                .insert(group.name.clone(), winner.clone());
            if previous.as_ref() != Some(&winner) {
                crate::runtime::anytls::clear_reused_transport_scopes(&format!("{:p}:", self));
            }
        }
    }

    /// Dial `policy` toward `target_host:target_port`, resolving groups as needed.
    pub async fn dial(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
    ) -> Result<AnyStream> {
        self.dial_inner(policy, target_host, target_port, Vec::new())
            .await
    }

    /// Dial for an explicit absolute-form HTTP request. An HTTP proxy leaf can
    /// return its raw proxy connection when `always-use-connect` is disabled;
    /// all other leaves retain normal tunnel semantics.
    pub(crate) async fn dial_http(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
    ) -> Result<HttpDial> {
        let (leaf_name, leaf) = self.resolve_udp_leaf(policy, target_host).await?;
        let mut chain = vec![policy.to_string()];
        if !leaf_name.eq_ignore_ascii_case(policy) {
            chain.push(leaf_name.clone());
        }
        if let Outbound::Http {
            server,
            port,
            username,
            password,
            always_use_connect: false,
            headers,
            ..
        } = &leaf.outbound
        {
            let headers = proxy_headers::parse_and_expand(headers.as_deref())?;
            let transport = if let Some(underlying) = &leaf.underlying {
                Some(
                    self.dial_inner(underlying, server, *port, chain)
                        .await
                        .with_context(|| {
                            format!("underlying-proxy `{underlying}` to {server}:{port}")
                        })?,
                )
            } else {
                None
            };
            let stream =
                outbound::dial_http_forward(&leaf.outbound, transport, self.dial_opts).await?;
            return Ok(HttpDial {
                stream,
                forward: Some(HttpForwardMetadata {
                    username: username.clone(),
                    password: password.clone(),
                    headers,
                }),
            });
        }

        let stream = self
            .dial_leaf(&leaf_name, &leaf, target_host, target_port, chain)
            .await?;
        Ok(HttpDial {
            stream,
            forward: None,
        })
    }

    /// Continue a dial from a datagram/stream mixed policy chain while
    /// preserving cycle detection and the shared depth bound.
    pub(crate) async fn dial_chained(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
        chain: Vec<String>,
    ) -> Result<AnyStream> {
        self.dial_inner(policy, target_host, target_port, chain)
            .await
    }

    /// Resolve a policy group to the concrete leaf a datagram session should
    /// use. Returning the leaf name lets callers replace an existing session
    /// when a manual selection or health-based winner changes.
    pub(crate) async fn resolve_udp_leaf(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
    ) -> Result<(String, LeafPolicy)> {
        self.resolve_udp_leaf_inner(policy, target_host, 0).await
    }

    fn resolve_udp_leaf_inner<'a>(
        self: &'a Arc<Self>,
        policy: &'a str,
        target_host: &'a str,
        depth: u8,
    ) -> UdpLeafFuture<'a> {
        Box::pin(async move {
            if depth >= MAX_POLICY_CHAIN_HOPS {
                bail!("policy group nesting too deep at `{policy}`");
            }
            if let Some(leaf) = self.table.find_leaf(policy) {
                return Ok((policy.to_string(), leaf.clone()));
            }
            let group = self
                .table
                .find_group(policy)
                .cloned()
                .with_context(|| format!("udp: unknown policy `{policy}`"))?;

            let member = match group.kind {
                GroupKind::Select | GroupKind::Other => {
                    self.pick_select_or_heuristic(&group).await?
                }
                GroupKind::Fallback => {
                    self.kick_background_probes(&group);
                    self.fallback_order(&group)
                        .await
                        .into_iter()
                        .next()
                        .with_context(|| {
                            format!("fallback group `{}` has no members", group.name)
                        })?
                }
                GroupKind::UrlTest => {
                    if group.evaluate_before_use {
                        let needs_probe = {
                            let state = self.state.read().await;
                            state
                                .last_eval
                                .get(&group.name)
                                .map(|checked| checked.elapsed() >= group.interval)
                                .unwrap_or(true)
                        };
                        if needs_probe {
                            self.run_probes_parallel(&group).await;
                        }
                    } else {
                        self.kick_background_probes(&group);
                    }
                    self.url_test_dial_order(&group)
                        .await
                        .into_iter()
                        .next()
                        .with_context(|| {
                            format!("url-test group `{}` has no members", group.name)
                        })?
                }
                GroupKind::LoadBalance => {
                    self.kick_background_probes(&group);
                    self.pick_load_balance(&group, target_host).await?
                }
            };

            self.resolve_udp_leaf_inner(&member, target_host, depth + 1)
                .await
                .with_context(|| format!("udp group `{}` member `{member}`", group.name))
        })
    }

    async fn dial_leaf(
        self: &Arc<Self>,
        policy: &str,
        leaf: &crate::runtime::policy::LeafPolicy,
        target_host: &str,
        target_port: u16,
        chain: Vec<String>,
    ) -> Result<AnyStream> {
        tracing::Span::current().record("policy", policy);
        if let Some(underlying) = &leaf.underlying {
            let server = match &leaf.outbound {
                outbound::Outbound::Hysteria2 { server, .. }
                | outbound::Outbound::Tuic { server, .. } => Some(server.as_str()),
                _ => None,
            };
            if let Some(server) = server {
                debug!(
                    %underlying,
                    proxy = %server,
                    "dial QUIC via datagram underlying-proxy"
                );
                let datagram = crate::runtime::udp_relay::open_policy_datagram(
                    self,
                    underlying,
                    server,
                    chain,
                    crate::runtime::limits::DEFAULT_UDP_SESSION_IDLE_TIMEOUT,
                    self.dial_opts,
                )
                .await
                .with_context(|| format!("datagram underlying-proxy `{underlying}` to {server}"))?;
                tracing::Span::current().record("policy", policy);
                return outbound::dial_with_datagram(
                    &leaf.outbound,
                    datagram,
                    target_host,
                    target_port,
                    self.dial_opts,
                )
                .await;
            }
        }
        if let (
            Some(underlying),
            Outbound::AnyTls {
                server,
                port,
                password,
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                reuse: true,
            },
        ) = (&leaf.underlying, &leaf.outbound)
        {
            let transport_scope = format!("{:p}:{policy}:{underlying}", Arc::as_ptr(self));
            return crate::runtime::anytls::dial_anytls_over_reused(
                transport_scope,
                server,
                *port,
                password,
                sni.as_deref(),
                *skip_cert_verify,
                *server_cert_fingerprint_sha256,
                alpn,
                target_host,
                target_port,
                || async {
                    let transport = self
                        .dial_inner(underlying, server, *port, chain)
                        .await
                        .with_context(|| {
                            format!("underlying-proxy `{underlying}` to {server}:{port}")
                        })?;
                    crate::runtime::trojan::wrap_tls_stream_proxy_configured(
                        transport,
                        server,
                        sni.as_deref(),
                        *skip_cert_verify,
                        *server_cert_fingerprint_sha256,
                        alpn,
                    )
                    .await
                    .context("anytls TLS over underlying-proxy")
                },
            )
            .await;
        }
        // underlying-proxy: first reach the proxy server via another policy.
        let transport = if let Some(und) = &leaf.underlying {
            let (srv, port) = leaf.outbound.proxy_endpoint().with_context(|| {
                "underlying-proxy set but outbound has no remote endpoint".to_string()
            })?;
            debug!(
                underlying = %und,
                proxy = %srv,
                port,
                "dial via underlying-proxy"
            );
            Some(
                self.dial_inner(und, srv, port, chain)
                    .await
                    .with_context(|| format!("underlying-proxy `{und}` to {srv}:{port}"))?,
            )
        } else {
            None
        };
        // An underlying policy may have updated the span while it was dialed.
        tracing::Span::current().record("policy", policy);
        outbound::dial_with_transport(
            &leaf.outbound,
            transport,
            target_host,
            target_port,
            self.dial_opts,
        )
        .await
    }

    fn dial_inner<'a>(
        self: &'a Arc<Self>,
        policy: &'a str,
        target_host: &'a str,
        target_port: u16,
        chain: Vec<String>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<AnyStream>> + Send + 'a>> {
        let engine = Arc::clone(self);
        Box::pin(async move {
            engine
                .dial_inner_impl(policy, target_host, target_port, chain)
                .await
        })
    }

    async fn dial_inner_impl(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
        mut chain: Vec<String>,
    ) -> Result<AnyStream> {
        if chain.len() >= usize::from(MAX_POLICY_CHAIN_HOPS) {
            bail!("policy group nesting too deep at `{policy}`");
        }
        if let Some(cycle_start) = chain
            .iter()
            .position(|visited| visited.eq_ignore_ascii_case(policy))
        {
            let mut cycle = chain[cycle_start..].to_vec();
            cycle.push(policy.to_string());
            bail!("policy chain cycle: {}", cycle.join(" -> "));
        }
        chain.push(policy.to_string());

        if let Some(leaf) = self.table.find_leaf(policy) {
            let leaf = leaf.clone();
            return self
                .dial_leaf(policy, &leaf, target_host, target_port, chain)
                .await
                .with_context(|| format!("dial leaf `{policy}` -> {target_host}:{target_port}"));
        }

        let Some(group) = self.table.find_group(policy).cloned() else {
            bail!("unknown policy `{policy}`");
        };

        match group.kind {
            GroupKind::Select | GroupKind::Other => {
                // Selection groups are strict: a failed selected member must not
                // silently change the configured policy (especially to DIRECT).
                let member = self
                    .pick_select_or_heuristic(&group)
                    .await
                    .with_context(|| format!("selection group `{}`", group.name))?;
                debug!(group = %group.name, %member, "selection group member");
                self.dial_inner(&member, target_host, target_port, chain)
                    .await
                    .with_context(|| {
                        format!(
                            "selection group `{}` selected member `{member}`",
                            group.name
                        )
                    })
            }
            GroupKind::Fallback => {
                // Do not block on health probes — try members immediately.
                self.kick_background_probes(&group);
                let order = self.fallback_order(&group).await;
                let mut last_err = None;
                for member in order {
                    match self
                        .dial_inner(&member, target_host, target_port, chain.clone())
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
                if group.evaluate_before_use {
                    // Strict: wait for one parallel probe wave first.
                    let need = {
                        let st = self.state.read().await;
                        st.last_eval
                            .get(&group.name)
                            .map(|t| t.elapsed() >= group.interval)
                            .unwrap_or(true)
                    };
                    if need {
                        self.run_probes_parallel(&group).await;
                    }
                } else {
                    // Default Surge-like: dial immediately, probe in background.
                    self.kick_background_probes(&group);
                }
                let order = self.url_test_dial_order(&group).await;
                debug!(group = %group.name, ?order, "url-test dial order");
                let mut last_err = None;
                for member in order {
                    match self
                        .dial_inner(&member, target_host, target_port, chain.clone())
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
                let member = self
                    .pick_load_balance(&group, target_host)
                    .await
                    .with_context(|| format!("load-balance group `{}`", group.name))?;
                debug!(group = %group.name, %member, host = %target_host, "load-balance");
                match self
                    .dial_inner(&member, target_host, target_port, chain.clone())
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
                                .dial_inner(&alt, target_host, target_port, chain.clone())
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

    async fn pick_select_or_heuristic(&self, group: &GroupDef) -> Result<String> {
        let st = self.state.read().await;
        if let Some(sel) = st.selected.get(&group.name) {
            return Ok(sel.clone());
        }
        drop(st);
        if let Some(d) = &group.default_member {
            return Ok(d.clone());
        }
        group
            .members
            .first()
            .cloned()
            .with_context(|| format!("policy group `{}` has no members", group.name))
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
        if alive.is_empty()
            && let Some(d) = &group.default_member
        {
            alive.push(d.clone());
        }
        alive
    }

    /// Order for url-test **dialing**: known-good by RTT, then unprobed, then
    /// cooled-down failures last. Never empty if the group has members.
    async fn url_test_dial_order(&self, group: &GroupDef) -> Vec<String> {
        let st = self.state.read().await;
        let mut good: Vec<(String, u64)> = Vec::new();
        let mut unknown: Vec<String> = Vec::new();
        let mut cooling: Vec<String> = Vec::new();
        for m in &group.members {
            let key = health_key(&group.name, m);
            match st.health.get(&key) {
                Some(h) if h.alive && h.rtt_ms.is_some() => {
                    good.push((m.clone(), h.rtt_ms.unwrap()));
                }
                Some(h) if h.in_cooldown() => cooling.push(m.clone()),
                Some(h) if !h.alive => cooling.push(m.clone()),
                _ => unknown.push(m.clone()),
            }
        }
        // sticky winner within tolerance
        if let Some((_, best)) = good.iter().min_by_key(|(_, r)| *r).cloned()
            && let Some(cur) = st.url_test_winner.get(&group.name)
            && let Some((_, cur_rtt)) = good.iter().find(|(m, _)| m == cur)
            && *cur_rtt <= best.saturating_add(group.tolerance_ms)
        {
            let mut out = vec![cur.clone()];
            good.sort_by_key(|(_, r)| *r);
            for (m, _) in &good {
                if m != cur {
                    out.push(m.clone());
                }
            }
            out.extend(unknown);
            out.extend(cooling);
            return out;
        }
        drop(st);
        good.sort_by_key(|(_, r)| *r);
        let mut out: Vec<String> = good.into_iter().map(|(m, _)| m).collect();
        out.extend(unknown);
        out.extend(cooling);
        if out.is_empty() {
            out = group.members.clone();
        }
        out
    }

    async fn pick_load_balance(&self, group: &GroupDef, host: &str) -> Result<String> {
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
                .with_context(|| format!("policy group `{}` has no members", group.name));
        }
        if group.persistent {
            let sticky_key = format!("{}\\0{}", group.name, host.to_ascii_lowercase());
            let st = self.state.read().await;
            if let Some(m) = st.sticky.get(&sticky_key)
                && pool.iter().any(|p| p.eq_ignore_ascii_case(m))
            {
                return Ok(m.clone());
            }
            drop(st);
            // hash host into pool
            let idx = fnv_hash(host) as usize % pool.len();
            let chosen = pool[idx].clone();
            let mut st = self.state.write().await;
            if st.sticky.len() > 10_000 {
                st.sticky.clear();
            }
            st.sticky.insert(sticky_key, chosen.clone());
            return Ok(chosen);
        }
        let mut state = self.state.write().await;
        let cursor = state.round_robin.entry(group.name.clone()).or_default();
        let idx = (*cursor as usize) % pool.len();
        *cursor = cursor.wrapping_add(1);
        Ok(pool[idx].clone())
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

    /// Fire-and-forget health probes (parallel, capped). Never blocks dial path
    /// unless `evaluate_before_use` is set (caller awaits `run_probes_parallel`).
    fn kick_background_probes(self: &Arc<Self>, group: &GroupDef) {
        if group.evaluate_before_use {
            return; // handled synchronously on dial path
        }
        let should = {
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

    async fn probe_member(self: &Arc<Self>, group: &GroupDef, member: &str) -> Result<u64> {
        let leaf = match self.resolve_to_leaf(member, 0) {
            Ok(o) => o,
            Err(e) => {
                self.mark_dead(&group.name, member).await;
                return Err(e);
            }
        };
        if leaf.outbound.is_reject() {
            self.mark_dead(&group.name, member).await;
            bail!("reject");
        }

        let test_url = probe_test_url(&leaf, group, &self.table.proxy_test_url);
        let to = probe_timeout(&leaf, group, self.table.test_timeout);
        let start = Instant::now();
        let result = timeout(to, probe_policy(self, member, test_url)).await;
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

    fn resolve_to_leaf(&self, policy: &str, depth: u8) -> Result<LeafPolicy> {
        if depth >= MAX_POLICY_CHAIN_HOPS {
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
        h.fail_streak = 0;
        h.checked_at = Some(Instant::now());
        if rtt.is_some() {
            h.rtt_ms = rtt;
        }
    }

    async fn mark_dead(&self, group: &str, member: &str) {
        let mut st = self.state.write().await;
        let h = st.health.entry(health_key(group, member)).or_default();
        h.alive = false;
        h.fail_streak = h.fail_streak.saturating_add(1);
        h.checked_at = Some(Instant::now());
    }
}

fn spawn_group_probe(
    probes: &mut tokio::task::JoinSet<(usize, GroupProbeResult)>,
    engine: &Arc<PolicyEngine>,
    group: &GroupDef,
    index: usize,
    member: String,
) {
    let engine = Arc::clone(engine);
    let group = group.clone();
    probes.spawn(async move {
        let started = Instant::now();
        let outcome = engine.probe_member(&group, &member).await;
        let result = match outcome {
            Ok(latency_ms) => GroupProbeResult {
                member,
                ok: true,
                latency_ms: Some(latency_ms),
                error: None,
            },
            Err(error) => GroupProbeResult {
                member,
                ok: false,
                latency_ms: Some(started.elapsed().as_millis() as u64),
                error: Some(probe_error_detail(&error)),
            },
        };
        (index, result)
    });
}

fn probe_error_detail(error: &anyhow::Error) -> String {
    format!("{error:#}")
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(512)
        .collect()
}

fn health_key(group: &str, member: &str) -> String {
    format!("{group}\\0{member}")
}

fn probe_test_url<'a>(leaf: &'a LeafPolicy, group: &'a GroupDef, global: &'a str) -> &'a str {
    leaf.test_url
        .as_deref()
        .or(group.test_url.as_deref())
        .unwrap_or(global)
}

fn probe_timeout(leaf: &LeafPolicy, group: &GroupDef, global: Duration) -> Duration {
    leaf.test_timeout
        .unwrap_or_else(|| group.timeout.max(global))
}

fn fnv_hash(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Probe through the same policy resolution path as real traffic, including
/// nested groups and `underlying-proxy`. A direct HTTP proxy keeps its native
/// absolute-form request behavior for plain HTTP test URLs.
async fn probe_policy(engine: &Arc<PolicyEngine>, policy: &str, test_url: &str) -> Result<()> {
    let (host, port, path, is_https_url) = parse_http_url_ex(test_url)?;
    let (mut stream, forward) = if is_https_url {
        (
            engine
                .dial(policy, &host, port)
                .await
                .with_context(|| format!("probe policy `{policy}`"))?,
            None,
        )
    } else {
        let dial = engine
            .dial_http(policy, &host, port)
            .await
            .with_context(|| format!("probe policy `{policy}`"))?;
        (dial.stream, dial.forward)
    };
    let target = if forward.is_some() { test_url } else { &path };
    let req = build_probe_request(target, &host, forward.as_ref());
    stream.write_all(req.as_bytes()).await?;
    read_http_status_line(&mut stream).await
}

fn build_probe_request(target: &str, host: &str, forward: Option<&HttpForwardMetadata>) -> String {
    let configured_headers = forward.map_or(&[][..], |forward| forward.headers.as_slice());
    let replaces = |name: &str| {
        configured_headers
            .iter()
            .any(|header| header.name.eq_ignore_ascii_case(name))
    };
    let mut req = format!("HEAD {target} HTTP/1.1\r\n");
    if !replaces("host") {
        req.push_str(&format!("Host: {host}\r\n"));
    }
    if !replaces("user-agent") {
        req.push_str("User-Agent: spike-probe\r\n");
    }
    if !replaces("connection") {
        req.push_str("Connection: close\r\n");
    }
    if !replaces("proxy-authorization")
        && let Some(forward) = forward
        && let (Some(u), Some(p)) = (forward.username.as_deref(), forward.password.as_deref())
    {
        // reuse outbound base64 via simple inline
        let token = {
            use crate::runtime::outbound::base64_encode_basic;
            base64_encode_basic(&format!("{u}:{p}"))
        };
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    for header in configured_headers {
        req.push_str(&header.name);
        req.push_str(": ");
        req.push_str(&header.value);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    req
}

async fn read_http_status_line<S>(stream: &mut S) -> Result<()>
where
    S: AsyncRead + Unpin,
{
    const MAX_STATUS_LINE: usize = 1024;
    let mut line = Vec::with_capacity(64);
    loop {
        let mut byte = [0u8; 1];
        let read = stream.read(&mut byte).await?;
        if read == 0 {
            bail!("probe response ended before status line");
        }
        line.push(byte[0]);
        if line.len() > MAX_STATUS_LINE {
            bail!("probe HTTP status line too large");
        }
        if byte[0] == b'\n' {
            break;
        }
    }

    let line = std::str::from_utf8(&line).context("probe status line is not UTF-8")?;
    validate_http_status_line(line)
}

fn validate_http_status_line(line: &str) -> Result<()> {
    let mut parts = line.trim_end_matches(['\r', '\n']).split_whitespace();
    let version = parts.next().context("probe status line missing version")?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        bail!("invalid probe HTTP version `{version}`");
    }
    let raw_status = parts.next().context("probe status line missing status")?;
    if raw_status.len() != 3 || !raw_status.bytes().all(|byte| byte.is_ascii_digit()) {
        bail!("invalid probe HTTP status `{raw_status}`");
    }
    let status: u16 = raw_status.parse()?;
    if !(200..400).contains(&status) {
        bail!("probe HTTP status {status}");
    }
    Ok(())
}

fn parse_http_url_ex(url: &str) -> Result<(String, u16, String, bool)> {
    let url = url.trim();
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = url.strip_prefix("http://") {
        ("http", r)
    } else {
        ("http", url)
    };
    let is_https = scheme == "https";
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let default_port = if is_https { 443 } else { 80 };
    if let Some((h, p)) = hostport.rsplit_once(':')
        && p.chars().all(|c| c.is_ascii_digit())
    {
        return Ok((
            h.to_string(),
            p.parse().unwrap_or(default_port),
            path.to_string(),
            is_https,
        ));
    }
    Ok((
        hostport.to_string(),
        default_port,
        path.to_string(),
        is_https,
    ))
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
    use crate::profile::{BUILTIN_REJECT_POLICIES, ParseOptions, parse_str};
    use crate::runtime::router::{RequestMeta, Router};
    use std::path::PathBuf;
    use tokio::net::TcpListener;

    fn engine_from_profile(source: &str) -> Arc<PolicyEngine> {
        let profile = parse_str(
            source,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap())
    }

    async fn start_http_connect_proxy() -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            loop {
                let mut chunk = [0u8; 1024];
                let read = client.read(&mut chunk).await.unwrap();
                assert!(read > 0, "CONNECT client closed before request headers");
                request.extend_from_slice(&chunk[..read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let request = String::from_utf8(request).unwrap();
            let authority = request
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .expect("CONNECT authority");
            let mut upstream = tokio::net::TcpStream::connect(authority).await.unwrap();
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });
        (port, task)
    }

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

    #[test]
    fn probe_requires_a_successful_http_status() {
        assert!(validate_http_status_line("HTTP/1.1 204 No Content\r\n").is_ok());
        assert!(validate_http_status_line("HTTP/1.0 302 Found\r\n").is_ok());
        assert!(validate_http_status_line("HTTP/1.1 503 Unavailable\r\n").is_err());
        assert!(validate_http_status_line("not http\r\n").is_err());
        assert!(validate_http_status_line("HTTP/1.1 nope\r\n").is_err());
    }

    #[test]
    fn proxy_probe_uses_absolute_form_and_configured_headers() {
        let forward = HttpForwardMetadata {
            username: Some("alice".into()),
            password: Some("secret".into()),
            headers: proxy_headers::parse_and_expand(Some(
                "Host: camouflage.example;X-Padding:<random-string(8)>",
            ))
            .unwrap(),
        };
        let request = build_probe_request(
            "http://origin.example/generate_204",
            "origin.example",
            Some(&forward),
        );

        assert!(request.starts_with("HEAD http://origin.example/generate_204 HTTP/1.1\r\n"));
        assert!(request.contains("Host: camouflage.example\r\n"));
        assert!(request.contains("Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n"));
        assert_eq!(
            request
                .lines()
                .find_map(|line| line.strip_prefix("X-Padding: "))
                .unwrap()
                .len(),
            8
        );
    }

    #[test]
    fn per_policy_probe_settings_override_group_and_general_defaults() {
        let engine = engine_from_profile(
            r#"
[General]
proxy-test-url = http://general.example.test/204
test-timeout = 2
[Proxy]
Leaf = http, 127.0.0.1, 8080, test-url=http://leaf.example.test/204, test-timeout=45
[Proxy Group]
G = url-test, Leaf, url=http://group.example.test/204, timeout=5
"#,
        );
        let group = engine.table().find_group("G").unwrap();
        let leaf = engine.table().find_leaf("Leaf").unwrap();
        assert_eq!(
            probe_test_url(leaf, group, &engine.table().proxy_test_url),
            "http://leaf.example.test/204"
        );
        assert_eq!(
            probe_timeout(leaf, group, engine.table().test_timeout),
            Duration::from_secs(45)
        );
    }

    #[test]
    fn group_probe_settings_override_general_defaults() {
        let engine = engine_from_profile(
            r#"
[General]
proxy-test-url = http://general.example.test/204
test-timeout = 2
[Proxy]
Leaf = http, 127.0.0.1, 8080
[Proxy Group]
G = url-test, Leaf, url=http://group.example.test/204, timeout=5
"#,
        );
        let group = engine.table().find_group("G").unwrap();
        let leaf = engine.table().find_leaf("Leaf").unwrap();
        assert_eq!(
            probe_test_url(leaf, group, &engine.table().proxy_test_url),
            "http://group.example.test/204"
        );
        assert_eq!(
            probe_timeout(leaf, group, engine.table().test_timeout),
            Duration::from_secs(5)
        );
    }

    #[tokio::test]
    async fn group_probe_honors_underlying_proxy() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mock_proxy = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0u8; 1024];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let engine = engine_from_profile(&format!(
            r#"
[Proxy]
Leaf = http, 127.0.0.1, {port}, underlying-proxy=REJECT, test-url=http://probe.example.test/204
[Proxy Group]
G = url-test, Leaf, timeout=1
"#
        ));

        let results = engine.test_group("G", Some("Leaf")).await.unwrap();
        mock_proxy.abort();
        assert_eq!(results.len(), 1);
        assert!(!results[0].ok);
        let error = results[0].error.as_deref().unwrap();
        assert!(error.contains("underlying-proxy"));
        assert!(error.contains("rejected by policy"));
    }

    #[tokio::test]
    async fn five_http_proxy_layers_reach_the_target() {
        let target = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        let target_task = tokio::spawn(async move {
            let (mut stream, _) = target.accept().await.unwrap();
            let mut payload = [0u8; 12];
            stream.read_exact(&mut payload).await.unwrap();
            stream.write_all(&payload).await.unwrap();
        });
        let (bottom_port, bottom_task) = start_http_connect_proxy().await;
        let (fourth_port, fourth_task) = start_http_connect_proxy().await;
        let (third_port, third_task) = start_http_connect_proxy().await;
        let (second_port, second_task) = start_http_connect_proxy().await;
        let (top_port, top_task) = start_http_connect_proxy().await;
        let engine = engine_from_profile(&format!(
            r#"
[Proxy]
Bottom = http, 127.0.0.1, {bottom_port}
Fourth = http, 127.0.0.1, {fourth_port}, underlying-proxy=Bottom
Third = http, 127.0.0.1, {third_port}, underlying-proxy=Fourth
Second = http, 127.0.0.1, {second_port}, underlying-proxy=Third
Top = http, 127.0.0.1, {top_port}, underlying-proxy=Second
"#
        ));

        let mut stream = engine.dial("Top", "127.0.0.1", target_port).await.unwrap();
        stream.write_all(b"nested-chain").await.unwrap();
        let mut echoed = [0u8; 12];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"nested-chain");

        drop(stream);
        for task in [
            target_task,
            bottom_task,
            fourth_task,
            third_task,
            second_task,
            top_task,
        ] {
            task.abort();
        }
    }

    #[tokio::test]
    async fn underlying_cycle_reports_the_full_path() {
        let engine = engine_from_profile(
            r#"
[Proxy]
A = http, 127.0.0.1, 1, underlying-proxy=B
B = http, 127.0.0.1, 2, underlying-proxy=A
"#,
        );

        let error = match engine.dial("A", "target.example", 443).await {
            Ok(_) => panic!("cyclic proxy chain unexpectedly dialed"),
            Err(error) => error,
        };
        assert!(
            format!("{error:#}").contains("policy chain cycle: A -> B -> A"),
            "unexpected error: {error:#}"
        );
    }

    #[tokio::test]
    async fn underlying_cycle_through_a_group_reports_the_full_path() {
        let engine = engine_from_profile(
            r#"
[Proxy]
A = http, 127.0.0.1, 1, underlying-proxy=G
[Proxy Group]
G = select, A
"#,
        );

        let error = match engine.dial("A", "target.example", 443).await {
            Ok(_) => panic!("cyclic proxy chain unexpectedly dialed"),
            Err(error) => error,
        };
        assert!(
            format!("{error:#}").contains("policy chain cycle: A -> G -> A"),
            "unexpected error: {error:#}"
        );
    }

    #[tokio::test]
    async fn mixed_stream_datagram_cycle_reports_the_full_path() {
        let engine = engine_from_profile(
            r#"
[Proxy]
A = hysteria2, 127.0.0.1, 10001, password=x, skip-cert-verify=true, underlying-proxy=B
B = trojan, 127.0.0.1, 10002, password=x, skip-cert-verify=true, underlying-proxy=A
"#,
        );

        let result = tokio::time::timeout(
            Duration::from_secs(3),
            engine.dial("A", "target.example", 443),
        )
        .await
        .expect("mixed cycle detection timed out");
        let error = match result {
            Ok(_) => panic!("cyclic mixed proxy chain unexpectedly dialed"),
            Err(error) => error,
        };
        assert!(
            format!("{error:#}").contains("policy chain cycle: A -> B -> A"),
            "unexpected error: {error:#}"
        );
    }

    #[tokio::test]
    async fn select_does_not_fall_through_to_another_member() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let engine = engine_from_profile(
            r#"
[Proxy Group]
G = select, REJECT, DIRECT
"#,
        );

        let err = match engine.dial("G", "127.0.0.1", port).await {
            Ok(_) => panic!("selected REJECT unexpectedly fell through to DIRECT"),
            Err(err) => err,
        };
        assert!(format!("{err:#}").contains("selected member `REJECT`"));
    }

    #[tokio::test]
    async fn every_builtin_reject_is_terminal_from_rules_and_groups() {
        let members = BUILTIN_REJECT_POLICIES.join(", ");
        let rules = BUILTIN_REJECT_POLICIES
            .iter()
            .enumerate()
            .map(|(index, policy)| format!("DOMAIN,reject-{index}.test,{policy}\n"))
            .collect::<String>();
        let profile = parse_str(
            &format!("[Proxy Group]\nRejects = select, {members}\n[Rule]\n{rules}FINAL,DIRECT\n"),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let router = Router::from_profile(&profile, PathBuf::from("."));
        let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());

        for (index, expected) in BUILTIN_REJECT_POLICIES.iter().enumerate() {
            let policy = router.match_policy(&RequestMeta {
                host: format!("reject-{index}.test"),
                port: 443,
                ..Default::default()
            });
            assert_eq!(&policy, expected);
            let error = match engine.dial(&policy, "127.0.0.1", 9).await {
                Ok(_) => panic!("rule policy `{policy}` did not reject"),
                Err(error) => error,
            };
            assert!(format!("{error:#}").contains("rejected by policy"));

            engine.select_member("Rejects", expected).await.unwrap();
            let error = match engine.dial("Rejects", "127.0.0.1", 9).await {
                Ok(_) => panic!("group member `{expected}` did not reject"),
                Err(error) => error,
            };
            assert!(format!("{error:#}").contains("rejected by policy"));
        }
    }

    #[tokio::test]
    async fn empty_external_groups_do_not_default_to_direct() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();

        for kind in ["select", "load-balance"] {
            let source =
                format!("[Proxy Group]\nG = {kind}, policy-path=https://example.invalid/list\n");
            let engine = engine_from_profile(&source);
            let err = match engine.dial("G", "127.0.0.1", port).await {
                Ok(_) => panic!("empty {kind} group unexpectedly used DIRECT"),
                Err(err) => err,
            };
            assert!(format!("{err:#}").contains("has no members"));
        }
    }

    #[tokio::test]
    async fn selection_rejects_policies_outside_the_group() {
        let engine = engine_from_profile(
            r#"
[Proxy Group]
G = select, DIRECT
"#,
        );

        let err = engine.select_member("G", "REJECT").await.unwrap_err();
        assert!(err.to_string().contains("is not a member"));
    }

    #[tokio::test]
    async fn udp_resolution_honors_the_selected_member() {
        let engine = engine_from_profile(
            r#"
[Proxy Group]
G = select, DIRECT, REJECT
"#,
        );
        engine.select_member("G", "REJECT").await.unwrap();

        let (name, leaf) = engine.resolve_udp_leaf("G", "example.com").await.unwrap();
        assert_eq!(name, "REJECT");
        assert!(matches!(leaf.outbound, Outbound::Reject));
    }

    #[tokio::test]
    async fn nonpersistent_load_balance_rotates_members() {
        let engine = engine_from_profile(
            r#"
[Proxy Group]
G = load-balance, DIRECT, REJECT
"#,
        );
        let group = engine.table().find_group("G").unwrap().clone();

        let mut selected = Vec::new();
        for _ in 0..4 {
            selected.push(
                engine
                    .pick_load_balance(&group, "example.com")
                    .await
                    .unwrap(),
            );
        }
        assert_eq!(selected, ["DIRECT", "REJECT", "DIRECT", "REJECT"]);
    }
}
