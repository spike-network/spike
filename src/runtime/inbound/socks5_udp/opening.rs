//! Asynchronous SOCKS5 UDP route resolution, policy reconciliation, and
//! transport session opening so slow lookups or handshakes never stall other
//! flows on the same association.

use super::*;
use bytes::Bytes;
use tokio::task::{JoinHandle, JoinSet};

/// Packets one opening session or pending route resolution holds until ready.
pub(crate) const OPENING_QUEUE_MAX: usize = 16;
/// Maximum concurrent in-flight route/policy resolutions for one association.
pub(crate) const MAX_PENDING_RESOLUTIONS: usize = 64;
/// Bound on one transport open, route resolution, or policy reconciliation, so
/// a stuck lookup or handshake cannot keep its queue and slot for the life of
/// the association.
const OPENING_MAX_AGE: Duration = Duration::from_secs(30);
const REFRESH_BACKOFF_INITIAL: Duration = Duration::from_secs(1);
const REFRESH_BACKOFF_MAX: Duration = Duration::from_secs(15);

type OpenedUdpSession = (SessionKey, Result<UdpSessionHandle>);

fn compute_wire_host(
    host: &UdpTargetHost,
    proxy_target: Option<&LocalProxyTarget>,
    outbound: &Outbound,
) -> String {
    if !matches!(outbound, Outbound::Direct | Outbound::Reject(_))
        && let Some(target) = proxy_target
    {
        return target.to_string();
    }
    host.to_string()
}

/// Cached route plus its pre-formatted `udp_relay` wire host so established
/// datagrams do not re-format `IpAddr` to `String` on every packet.
pub(super) struct TypedCachedRoute {
    route: CachedUdpRoute,
    wire_host: String,
    refresh_failures: u8,
    next_refresh_at: Option<Instant>,
    failed_at_generation: Option<u64>,
}

impl TypedCachedRoute {
    pub(super) fn new(host: &UdpTargetHost, route: CachedUdpRoute) -> Self {
        let wire_host = compute_wire_host(host, route.proxy_target.as_ref(), &route.leaf.outbound);
        Self {
            route,
            wire_host,
            refresh_failures: 0,
            next_refresh_at: None,
            failed_at_generation: None,
        }
    }

    pub(super) fn policy_key(&self) -> &str {
        &self.route.policy_key
    }

    pub(super) fn matches_policy_key(&self, policy_key: &str) -> bool {
        self.route.policy_key == policy_key
    }

    pub(super) fn is_stale_for_policy(&self, policy_key: &str, generation: u64) -> bool {
        self.route.policy_key == policy_key && self.route.root_generation != generation
    }

    pub(super) fn root_generation(&self) -> u64 {
        self.route.root_generation
    }

    pub(super) fn protocol(&self) -> &'static str {
        self.route.protocol
    }

    pub(super) fn resolved_at(&self) -> Instant {
        self.route.resolved_at
    }

    pub(super) fn is_fresh(&self) -> bool {
        self.route.resolved_at.elapsed() < UDP_ROUTE_CACHE_TTL
    }

    #[cfg(test)]
    pub(super) fn route_for_test(&self) -> &CachedUdpRoute {
        &self.route
    }

    #[cfg(test)]
    pub(super) fn matches_policy_for_test(&self, policy: &str) -> bool {
        self.route.policy == policy
    }

    #[cfg(test)]
    pub(super) fn set_resolved_at_for_test(&mut self, resolved_at: Instant) {
        self.route.resolved_at = resolved_at;
    }

    pub(super) fn wire_host(&self) -> &str {
        &self.wire_host
    }

    pub(super) fn session_key(&self, client: SocketAddr) -> SessionKey {
        udp_session_key(client, &self.route)
    }

    pub(super) fn matches_session_key(&self, key: &SessionKey) -> bool {
        udp_session_key(key.client, &self.route) == *key
    }

    pub(super) fn session_identity(&self) -> (&'static str, &UdpTransportIdentity) {
        (self.route.protocol, self.route.transport_identity.as_ref())
    }

    pub(super) fn reject_policy(&self) -> Option<crate::runtime::reject::RejectPolicy> {
        match &self.route.leaf.outbound {
            Outbound::Reject(reject) => Some(*reject),
            _ => None,
        }
    }

    pub(super) fn refresh_existing_state(
        &self,
    ) -> (String, u64, Vec<UdpGroupChoice>, &'static str) {
        (
            self.route.policy.clone(),
            self.route.root_generation,
            self.route.group_choices.clone(),
            self.route.protocol,
        )
    }

    pub(super) fn revalidation_inputs(&self) -> (String, u64, Vec<UdpGroupChoice>) {
        (
            self.route.policy.clone(),
            self.route.root_generation,
            self.route.group_choices.clone(),
        )
    }

    pub(super) fn apply_metadata_from(&mut self, destination: &UdpDestination, newer: Self) {
        let route = newer.route;
        self.apply_refreshed_metadata(
            destination,
            route.policy,
            route.policy_key,
            route.rule,
            route.rule_value,
            route.matched_sub_rules,
            route.group,
            route.proxy_target,
            route.dns,
            route.pre_matching,
            route.resolved_at,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn open_session(
        &self,
        sock: &Arc<UdpSocket>,
        from: SocketAddr,
        host: String,
        port: u16,
        ctx: &InboundCtx,
        engine: &Arc<PolicyEngine>,
        conn_log: &Arc<ConnectionLog>,
    ) -> impl std::future::Future<Output = Result<UdpSessionHandle>> + Send + 'static {
        open_udp_session(
            UdpReplySink::Socks5 {
                socket: Arc::clone(sock),
                client: from,
                metrics: engine.runtime_metrics(),
                activity: ctx.activity.clone(),
            },
            // The session may later carry other destinations of the same
            // transport; its record names the datagram that opened it, matching
            // the rule, protocol and DNS decision recorded with it.
            UdpSessionLog {
                peer: from.to_string(),
                host: host.clone(),
                port,
                kind: "socks5-udp-session",
                protocol: self.route.protocol,
                process: ctx.process.clone(),
                client: None,
            },
            UdpSessionRoute {
                preferred_source_port: None,
                engine: Arc::clone(engine),
                resolver: Arc::clone(&ctx.dns),
                policy: self.route.policy.clone(),
                group: self.route.group.clone(),
                rule: self.route.rule.clone(),
                rule_value: self.route.rule_value.clone(),
                matched_sub_rules: self.route.matched_sub_rules.clone(),
                leaf_name: self.route.leaf_name.clone(),
                leaf: self.route.leaf.clone(),
                smart_group: self.route.smart_group.clone(),
                smart_target_host: host,
                group_choices: self.route.group_choices.clone(),
                dns: self.route.dns.clone(),
                pre_matching: self.route.pre_matching,
            },
            conn_log.clone(),
            ctx.udp_session_idle_timeout,
            engine.dial_options(),
            None,
        )
    }

    pub(super) fn can_spawn_refresh(&self, now: Instant, current_generation: u64) -> bool {
        self.failed_at_generation
            .is_some_and(|failed_gen| failed_gen != current_generation)
            || self.next_refresh_at.is_none_or(|at| now >= at)
    }

    pub(super) fn record_refresh_failure(
        &mut self,
        now: Instant,
        engine_generation: Option<u64>,
    ) -> Duration {
        if let (Some(prev), Some(current)) = (self.failed_at_generation, engine_generation)
            && prev != current
        {
            self.refresh_failures = 0;
        }
        let delay = REFRESH_BACKOFF_INITIAL
            .saturating_mul(1_u32 << self.refresh_failures.min(4))
            .min(REFRESH_BACKOFF_MAX);
        self.refresh_failures = self.refresh_failures.saturating_add(1);
        self.next_refresh_at = Some(now + delay);
        self.failed_at_generation = engine_generation;
        delay
    }

    pub(super) fn clear_refresh_backoff(&mut self) {
        self.refresh_failures = 0;
        self.next_refresh_at = None;
        self.failed_at_generation = None;
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_refreshed_metadata(
        &mut self,
        destination: &UdpDestination,
        policy: String,
        policy_key: String,
        rule: String,
        rule_value: Option<String>,
        matched_sub_rules: Vec<String>,
        group: String,
        proxy_target: Option<LocalProxyTarget>,
        dns: crate::runtime::ControlConnectionDnsDecision,
        pre_matching: bool,
        resolved_at: Instant,
    ) {
        self.route.policy = policy;
        self.route.policy_key = policy_key;
        self.route.rule = rule;
        self.route.rule_value = rule_value;
        self.route.matched_sub_rules = matched_sub_rules;
        self.route.group = group;
        self.route.proxy_target = (!matches!(
            self.route.leaf.outbound,
            Outbound::Direct | Outbound::Reject(_)
        ))
        .then_some(proxy_target)
        .flatten();
        self.route.dns = dns;
        self.route.pre_matching = pre_matching;
        self.route.resolved_at = resolved_at;
        self.wire_host = compute_wire_host(
            &destination.0,
            self.route.proxy_target.as_ref(),
            &self.route.leaf.outbound,
        );
        self.clear_refresh_backoff();
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_revalidated_leaf(
        &mut self,
        destination: &UdpDestination,
        root_generation: u64,
        leaf_name: String,
        leaf: LeafPolicy,
        leaf_generation: u64,
        smart_group: Option<String>,
        smart_target_host: Option<String>,
        group_choices: Vec<UdpGroupChoice>,
    ) {
        apply_leaf_update_to_route(
            &mut self.route,
            root_generation,
            leaf_name,
            leaf,
            leaf_generation,
            smart_group,
            smart_target_host,
            group_choices,
        );
        self.wire_host = compute_wire_host(
            &destination.0,
            self.route.proxy_target.as_ref(),
            &self.route.leaf.outbound,
        );
        self.clear_refresh_backoff();
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_leaf_update_to_route(
    route: &mut CachedUdpRoute,
    root_generation: u64,
    leaf_name: String,
    leaf: LeafPolicy,
    leaf_generation: u64,
    smart_group: Option<String>,
    smart_target_host: Option<String>,
    group_choices: Vec<UdpGroupChoice>,
) {
    route.leaf_name = leaf_name;
    route.leaf = leaf;
    route.smart_group = smart_group;
    route.smart_target_host = smart_target_host;
    route.group_choices = group_choices;
    route.root_generation = root_generation;
    route.leaf_generation = leaf_generation;
    let identity = UdpTransportIdentity {
        policy_key: route.policy_key.clone(),
        leaf_name: route.leaf_name.clone(),
        leaf_generation: route.leaf_generation,
        smart_group: route.smart_group.clone(),
        smart_target_host: route.smart_target_host.clone(),
    };
    if route.transport_identity.as_ref() != &identity {
        route.transport_identity = Arc::new(identity);
    }
}

pub(super) struct QueuedDatagram {
    host: String,
    port: u16,
    payload: Bytes,
}

impl QueuedDatagram {
    pub(super) fn new(host: String, port: u16, payload: Bytes) -> Self {
        Self {
            host,
            port,
            payload,
        }
    }

    fn into_parts(self) -> (String, u16, Bytes) {
        (self.host, self.port, self.payload)
    }
}

/// Transports being opened for one association. Proxy handshakes run as
/// tasks, so the association loop keeps forwarding packets of established
/// sessions meanwhile. Packets for an opening session wait here, bounded, and
/// are sent in order once it is ready.
#[derive(Default)]
pub(super) struct TypedOpeningSessions {
    queued: HashMap<SessionKey, TypedOpeningSession>,
    tasks: JoinSet<OpenedUdpSession>,
}

struct TypedOpeningSession {
    task: tokio::task::Id,
    packets: Vec<QueuedDatagram>,
}

impl TypedOpeningSessions {
    pub(super) fn len(&self) -> usize {
        self.queued.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    pub(super) fn contains(&self, key: &SessionKey) -> bool {
        self.queued.contains_key(key)
    }

    pub(super) fn queue(&mut self, key: &SessionKey, packet: QueuedDatagram) -> Result<()> {
        let opening = self
            .queued
            .get_mut(key)
            .context("UDP session is not opening")?;
        if opening.packets.len() >= OPENING_QUEUE_MAX {
            bail!("UDP session is still opening and its queue is full");
        }
        opening.packets.push(packet);
        Ok(())
    }

    pub(super) fn spawn<F>(&mut self, key: SessionKey, first: QueuedDatagram, open: F)
    where
        F: Future<Output = Result<UdpSessionHandle>> + Send + 'static,
    {
        let task_key = key.clone();
        let task = self
            .tasks
            .spawn(async move {
                let opened = tokio::time::timeout(OPENING_MAX_AGE, open)
                    .await
                    .unwrap_or_else(|_| {
                        Err(anyhow::anyhow!(
                            "UDP session open timed out after {OPENING_MAX_AGE:?}"
                        ))
                    });
                (task_key, opened)
            })
            .id();
        self.queued.insert(
            key,
            TypedOpeningSession {
                task,
                packets: vec![first],
            },
        );
    }

    /// The next finished open. Pending forever while nothing is opening.
    pub(super) async fn join_next(&mut self) -> Result<OpenedUdpSession, tokio::task::JoinError> {
        match self.tasks.join_next().await {
            Some(joined) => joined,
            None => std::future::pending().await,
        }
    }

    /// Installs a finished open and sends its queued packets. A transport no
    /// cached route refers to any more, because the route changed while it was
    /// opening, is retired non-blockingly via `reapers`.
    pub(super) fn complete(
        &mut self,
        joined: Result<OpenedUdpSession, tokio::task::JoinError>,
        route_cache: &HashMap<UdpDestination, TypedCachedRoute>,
        sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
        reapers: &mut Vec<JoinHandle<()>>,
    ) {
        let (key, opened) = match joined {
            Ok(opened) => opened,
            Err(error) => {
                // Only the task knew its key.
                self.queued.retain(|_, opening| opening.task != error.id());
                debug!(error = %error, "socks5 udp session open task failed");
                return;
            }
        };
        let Some(opening) = self.queued.remove(&key) else {
            return;
        };
        let handle = match opened {
            Ok(handle) => handle,
            Err(error) => {
                debug!(
                    error = %error,
                    dropped = opening.packets.len(),
                    "socks5 udp packet drop"
                );
                return;
            }
        };
        if !route_cache
            .values()
            .any(|entry| entry.matches_session_key(&key))
        {
            debug!(
                dropped = opening.packets.len(),
                "socks5 udp session route changed while opening"
            );
            push_reaper(reapers, handle.begin_abort().spawn_reaper());
            return;
        }
        for packet in opening.packets {
            let (host, port, payload) = packet.into_parts();
            match handle.try_send(host, port, Vec::from(payload)) {
                Ok(true) => {}
                Ok(false) => {
                    debug!("dropping queued SOCKS5 UDP packet because the session queue is full");
                }
                Err(error) => {
                    debug!(error = %error, "socks5 udp packet drop");
                    break;
                }
            }
        }
        if let Some(previous) = sessions.insert(key, handle) {
            push_reaper(reapers, previous.begin_abort().spawn_reaper());
        }
    }
}

pub(super) struct RefreshedRouteMetadata {
    policy: String,
    policy_key: String,
    rule: String,
    rule_value: Option<String>,
    matched_sub_rules: Vec<String>,
    group: String,
    proxy_target: Option<crate::runtime::dns::LocalProxyTarget>,
    dns: crate::runtime::ControlConnectionDnsDecision,
    pre_matching: bool,
    resolved_at: Instant,
}

impl RefreshedRouteMetadata {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        policy: String,
        policy_key: String,
        rule: String,
        rule_value: Option<String>,
        matched_sub_rules: Vec<String>,
        group: String,
        proxy_target: Option<crate::runtime::dns::LocalProxyTarget>,
        dns: crate::runtime::ControlConnectionDnsDecision,
        pre_matching: bool,
        resolved_at: Instant,
    ) -> Self {
        Self {
            policy,
            policy_key,
            rule,
            rule_value,
            matched_sub_rules,
            group,
            proxy_target,
            dns,
            pre_matching,
            resolved_at,
        }
    }

    pub(super) fn apply_to(self, destination: &UdpDestination, entry: &mut TypedCachedRoute) {
        if !entry.matches_policy_key(&self.policy_key) {
            return;
        }
        entry.apply_refreshed_metadata(
            destination,
            self.policy,
            self.policy_key,
            self.rule,
            self.rule_value,
            self.matched_sub_rules,
            self.group,
            self.proxy_target,
            self.dns,
            self.pre_matching,
            self.resolved_at,
        );
    }
}

pub(super) async fn resolve_route_async(
    ctx: InboundCtx,
    engine: Arc<PolicyEngine>,
    from: SocketAddr,
    host: UdpTargetHost,
    port: u16,
    protocol: &'static str,
    existing: Option<(String, u64, Vec<UdpGroupChoice>, &'static str)>,
) -> Result<RouteResolutionOutcome> {
    let host_str = host.to_string();
    let meta = base_meta(from, ctx.in_port, &host_str, port, protocol);
    let matched: ResolvedPolicy = ctx.resolve_policy(meta).await;
    let policy = matched.policy;
    let group = group_for_policy(&engine, &policy);
    let root_generation = engine
        .policy_generation(&policy)
        .with_context(|| format!("unknown UDP policy `{policy}`"))?;

    if let Some((prev_policy, prev_generation, _, _)) = &existing
        && prev_policy == &policy
        && *prev_generation == root_generation
    {
        // TTL expiry refreshes the rule match, not an otherwise-sticky
        // load-balance/smart choice for the active UDP flow.
        let policy_key = policy_identity_key(&policy);
        return Ok(RouteResolutionOutcome::RefreshMetadata(Box::new(
            RefreshedRouteMetadata::new(
                policy,
                policy_key,
                matched.rule,
                matched.rule_value,
                matched.matched_sub_rules,
                group,
                matched.proxy_target,
                host.dns_decision(&matched.resolved_addresses),
                matched.pre_matching_reject,
                Instant::now(),
            ),
        )));
    }

    let previous_choices = existing
        .filter(|(prev_policy, _, _, _)| prev_policy == &policy)
        .map(|(_, _, choices, _)| choices);
    let resolved = if let Some(previous) = previous_choices {
        engine
            .revalidate_datagram_leaf(&policy, &host_str, &previous)
            .await?
    } else {
        engine
            .resolve_datagram_leaf_with_resolver(&policy, &host_str, Some(Arc::clone(&ctx.dns)))
            .await?
    };
    let leaf_generation = engine
        .policy_generation(&resolved.leaf_name)
        .with_context(|| format!("unknown UDP leaf `{}`", resolved.leaf_name))?;
    let smart_target_host = resolved
        .smart_group
        .as_ref()
        .map(|_| host.smart_target_host());
    let proxy_target = (!matches!(
        resolved.leaf.outbound,
        Outbound::Direct | Outbound::Reject(_)
    ))
    .then_some(matched.proxy_target)
    .flatten();
    let policy_key = policy_identity_key(&policy);
    let route = CachedUdpRoute {
        dns: host.dns_decision(&matched.resolved_addresses),
        pre_matching: matched.pre_matching_reject,
        transport_identity: Arc::new(UdpTransportIdentity {
            policy_key: policy_key.clone(),
            leaf_name: resolved.leaf_name.clone(),
            leaf_generation,
            smart_group: resolved.smart_group.clone(),
            smart_target_host: smart_target_host.clone(),
        }),
        policy_key,
        policy,
        rule: matched.rule,
        rule_value: matched.rule_value,
        matched_sub_rules: matched.matched_sub_rules,
        group,
        leaf_name: resolved.leaf_name,
        leaf: resolved.leaf,
        smart_group: resolved.smart_group,
        smart_target_host,
        proxy_target,
        group_choices: resolved.group_choices,
        root_generation,
        leaf_generation,
        protocol,
        resolved_at: Instant::now(),
    };
    Ok(RouteResolutionOutcome::Install(Box::new(
        TypedCachedRoute::new(&host, route),
    )))
}

pub(super) async fn revalidate_policy_routes_async(
    engine: Arc<PolicyEngine>,
    generation: u64,
    stale: Vec<(UdpDestination, String, u64, Vec<UdpGroupChoice>)>,
) -> Result<Vec<RevalidatedRouteUpdate>> {
    let mut updates = Vec::with_capacity(stale.len());
    for (dest, policy, expected_root_generation, group_choices) in stale {
        let host_str = dest.0.to_string();
        let resolved = engine
            .revalidate_datagram_leaf(&policy, &host_str, &group_choices)
            .await?;
        let leaf_generation = engine
            .policy_generation(&resolved.leaf_name)
            .with_context(|| format!("unknown UDP leaf `{}`", resolved.leaf_name))?;
        let smart_target_host = resolved
            .smart_group
            .as_ref()
            .map(|_| dest.0.smart_target_host());
        updates.push(RevalidatedRouteUpdate::new(
            dest,
            expected_root_generation,
            generation,
            resolved.leaf_name,
            resolved.leaf,
            leaf_generation,
            resolved.smart_group,
            smart_target_host,
            resolved.group_choices,
        ));
    }
    Ok(updates)
}

pub(super) struct RevalidatedLeafResult {
    expected_policy_key: String,
    expected_root_generation: u64,
    root_generation: u64,
    leaf_name: String,
    leaf: LeafPolicy,
    leaf_generation: u64,
    smart_group: Option<String>,
    smart_target_host: Option<String>,
    group_choices: Vec<UdpGroupChoice>,
}

impl RevalidatedLeafResult {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        expected_policy_key: String,
        expected_root_generation: u64,
        root_generation: u64,
        leaf_name: String,
        leaf: LeafPolicy,
        leaf_generation: u64,
        smart_group: Option<String>,
        smart_target_host: Option<String>,
        group_choices: Vec<UdpGroupChoice>,
    ) -> Self {
        Self {
            expected_policy_key,
            expected_root_generation,
            root_generation,
            leaf_name,
            leaf,
            leaf_generation,
            smart_group,
            smart_target_host,
            group_choices,
        }
    }

    pub(super) fn apply_to(
        self,
        destination: &UdpDestination,
        entry: &mut TypedCachedRoute,
    ) -> Option<String> {
        if !entry.matches_policy_key(&self.expected_policy_key)
            || entry.root_generation() != self.expected_root_generation
        {
            return None;
        }
        entry.apply_revalidated_leaf(
            destination,
            self.root_generation,
            self.leaf_name,
            self.leaf,
            self.leaf_generation,
            self.smart_group,
            self.smart_target_host,
            self.group_choices,
        );
        Some(self.expected_policy_key)
    }
}

pub(super) enum RouteResolutionOutcome {
    RefreshMetadata(Box<RefreshedRouteMetadata>),
    Install(Box<TypedCachedRoute>),
    RevalidatedLeaf(Box<RevalidatedLeafResult>),
}

pub(super) type ResolvedRouteBatch = (
    UdpDestination,
    Result<RouteResolutionOutcome>,
    Vec<(SocketAddr, Bytes)>,
);

pub(super) struct CompletedRouteResolution {
    destination: UdpDestination,
    outcome: Result<RouteResolutionOutcome>,
}

struct PendingRouteResolution {
    task: tokio::task::Id,
    packets: Vec<(SocketAddr, Bytes)>,
}

/// Bounded asynchronous policy/DNS route resolutions for one association.
/// Dropping this container aborts every in-flight resolution task immediately.
#[derive(Default)]
pub(super) struct PendingRouteResolutions {
    queued: HashMap<UdpDestination, PendingRouteResolution>,
    tasks: JoinSet<CompletedRouteResolution>,
}

impl PendingRouteResolutions {
    pub(super) fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    pub(super) fn contains(&self, destination: &UdpDestination) -> bool {
        self.queued.contains_key(destination)
    }

    pub(super) fn queue(
        &mut self,
        destination: &UdpDestination,
        from: SocketAddr,
        payload: Bytes,
    ) -> Result<()> {
        let pending = self
            .queued
            .get_mut(destination)
            .context("UDP route is not resolving")?;
        if pending.packets.len() >= OPENING_QUEUE_MAX {
            bail!("UDP route is still resolving and its queue is full");
        }
        pending.packets.push((from, payload));
        Ok(())
    }

    pub(super) fn spawn<F>(
        &mut self,
        destination: UdpDestination,
        from: SocketAddr,
        first_payload: Bytes,
        resolve: F,
    ) -> Result<()>
    where
        F: Future<Output = Result<RouteResolutionOutcome>> + Send + 'static,
    {
        if self.queued.len() >= MAX_PENDING_RESOLUTIONS {
            bail!("too many pending UDP route resolutions for this association");
        }
        let task_destination = destination.clone();
        let task = self
            .tasks
            .spawn(async move {
                let outcome = tokio::time::timeout(OPENING_MAX_AGE, resolve)
                    .await
                    .unwrap_or_else(|_| {
                        Err(anyhow::anyhow!(
                            "UDP route resolution timed out after {OPENING_MAX_AGE:?}"
                        ))
                    });
                CompletedRouteResolution {
                    destination: task_destination,
                    outcome,
                }
            })
            .id();
        self.queued.insert(
            destination,
            PendingRouteResolution {
                task,
                packets: vec![(from, first_payload)],
            },
        );
        Ok(())
    }

    pub(super) async fn join_next(
        &mut self,
    ) -> Result<CompletedRouteResolution, tokio::task::JoinError> {
        match self.tasks.join_next().await {
            Some(joined) => joined,
            None => std::future::pending().await,
        }
    }

    pub(super) fn take_completed(
        &mut self,
        joined: Result<CompletedRouteResolution, tokio::task::JoinError>,
    ) -> Option<ResolvedRouteBatch> {
        let completed = match joined {
            Ok(completed) => completed,
            Err(error) => {
                self.queued.retain(|_, pending| pending.task != error.id());
                debug!(error = %error, "socks5 udp route resolution task failed");
                return None;
            }
        };
        let pending = self.queued.remove(&completed.destination)?;
        Some((completed.destination, completed.outcome, pending.packets))
    }
}

pub(super) struct RevalidatedRouteUpdate {
    destination: UdpDestination,
    expected_root_generation: u64,
    root_generation: u64,
    leaf_name: String,
    leaf: LeafPolicy,
    leaf_generation: u64,
    smart_group: Option<String>,
    smart_target_host: Option<String>,
    group_choices: Vec<UdpGroupChoice>,
}

impl RevalidatedRouteUpdate {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        destination: UdpDestination,
        expected_root_generation: u64,
        root_generation: u64,
        leaf_name: String,
        leaf: LeafPolicy,
        leaf_generation: u64,
        smart_group: Option<String>,
        smart_target_host: Option<String>,
        group_choices: Vec<UdpGroupChoice>,
    ) -> Self {
        Self {
            destination,
            expected_root_generation,
            root_generation,
            leaf_name,
            leaf,
            leaf_generation,
            smart_group,
            smart_target_host,
            group_choices,
        }
    }

    pub(super) fn apply_if_matching(
        self,
        policy_key: &str,
        route_cache: &mut HashMap<UdpDestination, TypedCachedRoute>,
    ) {
        let Some(entry) = route_cache.get_mut(&self.destination) else {
            return;
        };
        if !entry.matches_policy_key(policy_key)
            || entry.root_generation() != self.expected_root_generation
        {
            return;
        }
        entry.apply_revalidated_leaf(
            &self.destination,
            self.root_generation,
            self.leaf_name,
            self.leaf,
            self.leaf_generation,
            self.smart_group,
            self.smart_target_host,
            self.group_choices,
        );
    }
}

pub(super) struct CompletedPolicyReconcile {
    policy_key: String,
    target_generation: u64,
    outcome: Result<Vec<RevalidatedRouteUpdate>>,
}

impl CompletedPolicyReconcile {
    pub(super) fn into_parts(self) -> (String, u64, Result<Vec<RevalidatedRouteUpdate>>) {
        (self.policy_key, self.target_generation, self.outcome)
    }
}

/// Asynchronous policy-wide route revalidations so group selection/health
/// changes never stall active datagram forwarding.
#[derive(Default)]
pub(super) struct PendingPolicyReconciles {
    in_flight: HashMap<String, tokio::task::Id>,
    tasks: JoinSet<CompletedPolicyReconcile>,
}

impl PendingPolicyReconciles {
    pub(super) fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    pub(super) fn contains(&self, policy_key: &str) -> bool {
        self.in_flight.contains_key(policy_key)
    }

    pub(super) fn spawn<F>(&mut self, policy_key: String, target_generation: u64, reconcile: F)
    where
        F: Future<Output = Result<Vec<RevalidatedRouteUpdate>>> + Send + 'static,
    {
        let task_policy_key = policy_key.clone();
        let task = self
            .tasks
            .spawn(async move {
                let outcome = tokio::time::timeout(OPENING_MAX_AGE, reconcile)
                    .await
                    .unwrap_or_else(|_| {
                        Err(anyhow::anyhow!(
                            "UDP policy reconciliation timed out after {OPENING_MAX_AGE:?}"
                        ))
                    });
                CompletedPolicyReconcile {
                    policy_key: task_policy_key,
                    target_generation,
                    outcome,
                }
            })
            .id();
        self.in_flight.insert(policy_key, task);
    }

    pub(super) async fn join_next(
        &mut self,
    ) -> Result<CompletedPolicyReconcile, tokio::task::JoinError> {
        match self.tasks.join_next().await {
            Some(joined) => joined,
            None => std::future::pending().await,
        }
    }

    pub(super) fn take_completed(
        &mut self,
        joined: Result<CompletedPolicyReconcile, tokio::task::JoinError>,
    ) -> Option<CompletedPolicyReconcile> {
        let completed = match joined {
            Ok(completed) => completed,
            Err(error) => {
                self.in_flight.retain(|_, id| *id != error.id());
                debug!(error = %error, "socks5 udp policy reconcile task failed");
                return None;
            }
        };
        self.in_flight.remove(&completed.policy_key);
        Some(completed)
    }
}

pub(super) type CompletedRouteRefresh = (UdpDestination, u64, Result<RouteResolutionOutcome>);

struct PendingRouteRefresh {
    task: tokio::task::Id,
    spawn_generation: u64,
}

/// Bounded, deduplicated, packetless background route refreshes and leaf
/// revalidations for already-cached destinations so established flows keep
/// forwarding immediately while refreshes run asynchronously.
/// Dropping this container aborts every in-flight refresh task immediately.
#[derive(Default)]
pub(super) struct PendingRouteRefreshes {
    in_flight: HashMap<UdpDestination, PendingRouteRefresh>,
    tasks: JoinSet<CompletedRouteResolution>,
}

impl PendingRouteRefreshes {
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.in_flight.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    pub(super) fn contains(&self, destination: &UdpDestination) -> bool {
        self.in_flight.contains_key(destination)
    }

    pub(super) fn spawn<F>(
        &mut self,
        destination: UdpDestination,
        spawn_generation: u64,
        refresh: F,
    ) -> Result<()>
    where
        F: Future<Output = Result<RouteResolutionOutcome>> + Send + 'static,
    {
        if self.in_flight.contains_key(&destination) {
            return Ok(());
        }
        if self.in_flight.len() >= MAX_PENDING_RESOLUTIONS {
            bail!("too many pending UDP route refreshes for this association");
        }
        let task_destination = destination.clone();
        let task = self
            .tasks
            .spawn(async move {
                let outcome = tokio::time::timeout(OPENING_MAX_AGE, refresh)
                    .await
                    .unwrap_or_else(|_| {
                        Err(anyhow::anyhow!(
                            "UDP route refresh timed out after {OPENING_MAX_AGE:?}"
                        ))
                    });
                CompletedRouteResolution {
                    destination: task_destination,
                    outcome,
                }
            })
            .id();
        self.in_flight.insert(
            destination,
            PendingRouteRefresh {
                task,
                spawn_generation,
            },
        );
        Ok(())
    }

    pub(super) async fn join_next(
        &mut self,
    ) -> Result<CompletedRouteResolution, tokio::task::JoinError> {
        match self.tasks.join_next().await {
            Some(joined) => joined,
            None => std::future::pending().await,
        }
    }

    pub(super) fn take_completed(
        &mut self,
        joined: Result<CompletedRouteResolution, tokio::task::JoinError>,
    ) -> Option<CompletedRouteRefresh> {
        let completed = match joined {
            Ok(completed) => completed,
            Err(error) => {
                let task_id = error.id();
                let destination = self
                    .in_flight
                    .iter()
                    .find_map(|(dest, pending)| (pending.task == task_id).then(|| dest.clone()));
                if let Some(destination) = destination
                    && let Some(pending) = self.in_flight.remove(&destination)
                {
                    return Some((
                        destination,
                        pending.spawn_generation,
                        Err(anyhow::Error::from(error)),
                    ));
                }
                debug!(error = %error, "socks5 udp route refresh task failed");
                return None;
            }
        };
        let pending = self.in_flight.remove(&completed.destination)?;
        Some((
            completed.destination,
            pending.spawn_generation,
            completed.outcome,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::sync::oneshot;

    fn dummy_typed_route(
        destination: &UdpDestination,
        policy: &str,
        root_generation: u64,
        leaf_name: &str,
        leaf_generation: u64,
    ) -> TypedCachedRoute {
        let policy_key = policy_identity_key(policy);
        let transport_identity = Arc::new(UdpTransportIdentity {
            policy_key: policy_key.clone(),
            leaf_name: leaf_name.to_string(),
            leaf_generation,
            smart_group: None,
            smart_target_host: None,
        });
        TypedCachedRoute::new(
            &destination.0,
            CachedUdpRoute {
                policy: policy.to_string(),
                policy_key,
                rule: "FINAL#0".to_string(),
                rule_value: None,
                matched_sub_rules: Vec::new(),
                group: policy.to_string(),
                leaf_name: leaf_name.to_string(),
                leaf: LeafPolicy::from(Outbound::Direct),
                smart_group: None,
                smart_target_host: None,
                proxy_target: None,
                group_choices: Vec::new(),
                dns: crate::runtime::ControlConnectionDnsDecision {
                    mode: "not_required".into(),
                    addresses: Vec::new(),
                },
                pre_matching: false,
                root_generation,
                leaf_generation,
                protocol: "UDP",
                resolved_at: Instant::now(),
                transport_identity,
            },
        )
    }

    #[test]
    fn revalidated_leaf_rejects_stale_root_generation_and_policy_mismatch() {
        let destination = (
            UdpTargetHost::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            53,
        );
        let mut entry = dummy_typed_route(&destination, "GroupA", 2, "LeafG2", 20);

        // Slower revalidation from older generation G0 -> G1 must NOT overwrite G2.
        let stale = RevalidatedLeafResult::new(
            policy_identity_key("GroupA"),
            0,
            1,
            "LeafG1".to_string(),
            LeafPolicy::from(Outbound::Direct),
            10,
            None,
            None,
            Vec::new(),
        );
        assert!(stale.apply_to(&destination, &mut entry).is_none());
        assert_eq!(entry.route_for_test().root_generation, 2);
        assert_eq!(entry.route_for_test().leaf_name, "LeafG2");
        assert_eq!(entry.route_for_test().leaf_generation, 20);

        // Mismatched policy_key must NOT overwrite even when expected_root_generation matches.
        let wrong_policy = RevalidatedLeafResult::new(
            policy_identity_key("GroupB"),
            2,
            3,
            "LeafOther".to_string(),
            LeafPolicy::from(Outbound::Direct),
            30,
            None,
            None,
            Vec::new(),
        );
        assert!(wrong_policy.apply_to(&destination, &mut entry).is_none());
        assert_eq!(entry.route_for_test().root_generation, 2);
        assert_eq!(entry.route_for_test().leaf_name, "LeafG2");

        // Matching policy_key and expected_root_generation (G2 -> G3) applies cleanly.
        let current = RevalidatedLeafResult::new(
            policy_identity_key("GroupA"),
            2,
            3,
            "LeafG3".to_string(),
            LeafPolicy::from(Outbound::Direct),
            30,
            None,
            None,
            Vec::new(),
        );
        assert_eq!(
            current.apply_to(&destination, &mut entry),
            Some(policy_identity_key("GroupA"))
        );
        assert_eq!(entry.route_for_test().root_generation, 3);
        assert_eq!(entry.route_for_test().leaf_name, "LeafG3");
        assert_eq!(entry.route_for_test().leaf_generation, 30);
    }

    #[tokio::test]
    async fn pending_route_refreshes_deduplicate_enforce_bounds_and_abort_on_drop() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut refreshes = PendingRouteRefreshes::default();
            let mut drop_receivers = Vec::new();

            struct Notify(Option<oneshot::Sender<()>>);
            impl Drop for Notify {
                fn drop(&mut self) {
                    if let Some(tx) = self.0.take() {
                        let _ = tx.send(());
                    }
                }
            }

            for index in 0..MAX_PENDING_RESOLUTIONS {
                let (dropped_tx, dropped_rx) = oneshot::channel::<()>();
                drop_receivers.push(dropped_rx);
                let notify = Notify(Some(dropped_tx));
                let dest = (
                    UdpTargetHost::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, (index + 1) as u8))),
                    53,
                );
                refreshes
                    .spawn(dest, 1, async move {
                        let _notify = notify;
                        std::future::pending::<Result<RouteResolutionOutcome>>().await
                    })
                    .unwrap();
            }
            assert_eq!(refreshes.len(), MAX_PENDING_RESOLUTIONS);

            // Re-spawning an already in-flight destination is a no-op deduplication.
            let first_dest = (
                UdpTargetHost::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                53,
            );
            refreshes
                .spawn(first_dest, 1, async {
                    std::future::pending::<Result<RouteResolutionOutcome>>().await
                })
                .unwrap();
            assert_eq!(refreshes.len(), MAX_PENDING_RESOLUTIONS);

            // A new distinct destination beyond MAX_PENDING_RESOLUTIONS is rejected.
            let overflow = (
                UdpTargetHost::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
                53,
            );
            assert!(
                refreshes
                    .spawn(overflow, 1, async {
                        std::future::pending::<Result<RouteResolutionOutcome>>().await
                    })
                    .is_err()
            );

            // Dropping the tracker aborts every in-flight refresh task immediately.
            drop(refreshes);
            for rx in drop_receivers {
                rx.await.unwrap();
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn pending_route_resolutions_enforce_bounds_and_abort_on_drop() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40_000);
            let mut pending = PendingRouteResolutions::default();
            let mut drop_receivers = Vec::new();

            struct Notify(Option<oneshot::Sender<()>>);
            impl Drop for Notify {
                fn drop(&mut self) {
                    if let Some(tx) = self.0.take() {
                        let _ = tx.send(());
                    }
                }
            }

            for index in 0..MAX_PENDING_RESOLUTIONS {
                let (dropped_tx, dropped_rx) = oneshot::channel::<()>();
                drop_receivers.push(dropped_rx);
                let notify = Notify(Some(dropped_tx));
                let dest = (
                    UdpTargetHost::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, (index + 1) as u8))),
                    53,
                );
                pending
                    .spawn(dest, from, Bytes::from_static(b"first"), async move {
                        let _notify = notify;
                        std::future::pending::<Result<RouteResolutionOutcome>>().await
                    })
                    .unwrap();
            }

            // Additional distinct destination exceeds the per-association cap.
            let overflow = (
                UdpTargetHost::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
                53,
            );
            assert!(
                pending
                    .spawn(overflow, from, Bytes::from_static(b"overflow"), async {
                        std::future::pending().await
                    })
                    .is_err()
            );

            // Per-destination queue is bounded at OPENING_QUEUE_MAX.
            let first_dest = (
                UdpTargetHost::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                53,
            );
            for _ in 1..OPENING_QUEUE_MAX {
                pending
                    .queue(&first_dest, from, Bytes::from_static(b"queued"))
                    .unwrap();
            }
            assert!(
                pending
                    .queue(&first_dest, from, Bytes::from_static(b"excess"))
                    .is_err()
            );

            // Dropping the tracker aborts every in-flight resolution task.
            drop(pending);
            for rx in drop_receivers {
                rx.await.unwrap();
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn refresh_failure_backoff_follows_exponential_schedule_and_resets_on_clear() {
        let destination = (
            UdpTargetHost::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20))),
            443,
        );
        let mut entry = dummy_typed_route(&destination, "GroupA", 1, "LeafA", 10);
        let base = Instant::now();
        assert!(entry.can_spawn_refresh(base, 1));

        let expected_secs = [1, 2, 4, 8, 15, 15];
        let mut cursor = base;
        for secs in expected_secs {
            let delay = entry.record_refresh_failure(cursor, Some(1));
            assert_eq!(delay, Duration::from_secs(secs));
            assert!(!entry.can_spawn_refresh(cursor, 1));
            assert!(
                !entry.can_spawn_refresh(cursor + delay - Duration::from_millis(1), 1),
                "refresh must remain gated before backoff deadline"
            );
            assert!(
                entry.can_spawn_refresh(cursor + delay, 1),
                "refresh must reopen at backoff deadline"
            );
            cursor += delay;
        }

        // Clearing backoff resets failure count, next_refresh_at, and failed_at_generation.
        entry.clear_refresh_backoff();
        assert!(entry.failed_at_generation.is_none());
        assert!(entry.can_spawn_refresh(base, 1));
        assert_eq!(
            entry.record_refresh_failure(base, Some(1)),
            Duration::from_secs(1)
        );

        // Applying refreshed metadata or a revalidated leaf also clears backoff.
        RefreshedRouteMetadata::new(
            "GroupA".to_string(),
            policy_identity_key("GroupA"),
            "FINAL#0".to_string(),
            None,
            Vec::new(),
            "GroupA".to_string(),
            None,
            crate::runtime::ControlConnectionDnsDecision {
                mode: "not_required".into(),
                addresses: Vec::new(),
            },
            false,
            base + Duration::from_secs(5),
        )
        .apply_to(&destination, &mut entry);
        assert!(entry.failed_at_generation.is_none());
        assert!(entry.can_spawn_refresh(base, 1));
        assert_eq!(
            entry.record_refresh_failure(base, Some(1)),
            Duration::from_secs(1)
        );

        assert!(
            RevalidatedLeafResult::new(
                policy_identity_key("GroupA"),
                1,
                2,
                "LeafB".to_string(),
                LeafPolicy::from(Outbound::Direct),
                20,
                None,
                None,
                Vec::new(),
            )
            .apply_to(&destination, &mut entry)
            .is_some()
        );
        assert!(entry.failed_at_generation.is_none());
        assert!(entry.can_spawn_refresh(base, 2));
        assert_eq!(
            entry.record_refresh_failure(base, Some(2)),
            Duration::from_secs(1)
        );
    }

    #[test]
    fn refresh_failure_backoff_bypasses_immediately_when_generation_advances() {
        let destination = (
            UdpTargetHost::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 21))),
            443,
        );
        let mut entry = dummy_typed_route(&destination, "GroupA", 1, "LeafA", 10);
        let base = Instant::now();

        // Fail twice at G1 so backoff escalates to 2s.
        assert_eq!(
            entry.record_refresh_failure(base, Some(1)),
            Duration::from_secs(1)
        );
        assert!(!entry.can_spawn_refresh(base, 1));
        assert!(
            entry.can_spawn_refresh(base, 2),
            "advancing generation from G1 to G2 must bypass active backoff immediately"
        );

        let t1 = base + Duration::from_secs(1);
        assert_eq!(
            entry.record_refresh_failure(t1, Some(1)),
            Duration::from_secs(2)
        );
        assert!(!entry.can_spawn_refresh(t1, 1));
        assert!(entry.can_spawn_refresh(t1, 2));

        // If G2 also fails, backoff starts fresh at 1s and gates G2 until timeout or G3.
        assert_eq!(
            entry.record_refresh_failure(t1, Some(2)),
            Duration::from_secs(1)
        );
        assert_eq!(entry.failed_at_generation, Some(2));
        assert!(!entry.can_spawn_refresh(t1, 2));
        assert!(!entry.can_spawn_refresh(t1 + Duration::from_millis(999), 2));
        assert!(entry.can_spawn_refresh(t1 + Duration::from_secs(1), 2));
        assert!(
            entry.can_spawn_refresh(t1, 3),
            "advancing generation from G2 to G3 must bypass G2 backoff immediately"
        );
    }

    #[tokio::test]
    async fn failing_background_refresh_backs_off_without_blocking_forwarding() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (relay_a_port, mut relay_a_rx, relay_a_task) =
                super::super::tests::spawn_ss_none_sink().await;
            let env = super::super::tests::TestInboundEnv::load(
                "spike-socks5-udp-refresh-backoff",
                &format!(
                    "[General]\n\
                     udp-policy-not-supported-behaviour = REJECT\n\
                     [Proxy]\n\
                     RelayA = ss, 127.0.0.1, {relay_a_port}, encrypt-method=none, password=mock-secret, udp-relay=true\n\
                     NoUdp = http, 127.0.0.1, 18080\n\
                     [Rule]\n\
                     DOMAIN,backoff.example.test,NoUdp\n\
                     FINAL,RelayA\n"
                ),
            )
            .await;
            let mut state = AssociationRuntimeState::default();

            // 1. Warm up a real RelayA route & session, then seed an expired cached route
            //    for `backoff.example.test` whose rule now fails UDP resolution (`NoUdp`).
            env.dispatch(&mut state, "warmup.example.test", 443, b"warm");
            env.drain(&mut state).await;
            assert_eq!(relay_a_rx.recv().await.unwrap(), b"warm");

            let seeded = state
                .cached_route_for_test("warmup.example.test", 443)
                .unwrap()
                .clone();
            let generation = seeded.root_generation;
            state.insert_cached_route_for_test("backoff.example.test", 443, seeded);
            state.expire_cached_route_for_test(
                "backoff.example.test",
                443,
                UDP_ROUTE_CACHE_TTL + Duration::from_secs(1),
            );

            // 2. First packet spawns one refresh and forwards immediately.
            env.dispatch(&mut state, "backoff.example.test", 443, b"pkt-1");
            assert_eq!(state.refreshing.len(), 1);
            assert_eq!(relay_a_rx.recv().await.unwrap(), b"pkt-1");

            // 3. Draining completes the failing refresh and arms the 1s backoff.
            env.drain(&mut state).await;
            assert!(state.refreshing.is_empty());
            let dest = (UdpTargetHost::Domain(Arc::from("backoff.example.test")), 443);
            assert!(
                !state
                    .route_cache
                    .get(&dest)
                    .unwrap()
                    .can_spawn_refresh(Instant::now(), generation)
            );

            // 4. Subsequent burst continues forwarding without spawning new refreshes.
            for seq in 2..=12u32 {
                env.dispatch(&mut state, "backoff.example.test", 443, &seq.to_be_bytes());
                assert!(
                    state.refreshing.is_empty(),
                    "backed-off destination must not respawn refresh on packet {seq}"
                );
                assert_eq!(relay_a_rx.recv().await.unwrap(), seq.to_be_bytes());
            }

            // 5. After backoff expires, next packet spawns another attempt, fails, and
            //    doubles backoff to 2s without dropping traffic.
            state.route_cache.get_mut(&dest).unwrap().next_refresh_at =
                Some(Instant::now() - Duration::from_millis(1));
            env.dispatch(&mut state, "backoff.example.test", 443, b"pkt-retry");
            assert_eq!(state.refreshing.len(), 1);
            assert_eq!(relay_a_rx.recv().await.unwrap(), b"pkt-retry");
            env.drain(&mut state).await;
            assert!(state.refreshing.is_empty());
            let entry = state.route_cache.get(&dest).unwrap();
            assert_eq!(entry.refresh_failures, 2);
            assert!(!entry.can_spawn_refresh(Instant::now() + Duration::from_secs(1), generation));

            // 6. Panicking refresh tasks (`JoinError`) also attribute and record backoff.
            state
                .route_cache
                .get_mut(&dest)
                .unwrap()
                .clear_refresh_backoff();
            state
                .refreshing
                .spawn(dest.clone(), generation, async move {
                    panic!("simulated refresh panic");
                })
                .unwrap();
            let joined = state.refreshing.join_next().await;
            state.complete_refresh(joined, env.engine());
            assert!(state.refreshing.is_empty());
            let entry = state.route_cache.get(&dest).unwrap();
            assert_eq!(entry.refresh_failures, 1);
            assert_eq!(entry.failed_at_generation, Some(generation));
            assert!(!entry.can_spawn_refresh(Instant::now(), generation));

            state.shutdown().await;
            relay_a_task.abort();
            env.cleanup().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn generation_advance_bypasses_active_refresh_backoff_immediately() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (relay_a_port, mut relay_a_rx, relay_a_task) =
                super::super::tests::spawn_ss_none_sink().await;
            let (relay_b_port, mut relay_b_rx, relay_b_task) =
                super::super::tests::spawn_ss_none_sink().await;
            let env = super::super::tests::TestInboundEnv::load(
                "spike-socks5-udp-gen-bypass-backoff",
                &format!(
                    "[General]\n\
                     udp-policy-not-supported-behaviour = REJECT\n\
                     [Proxy]\n\
                     RelayA = ss, 127.0.0.1, {relay_a_port}, encrypt-method=none, password=mock-secret, udp-relay=true\n\
                     RelayB = ss, 127.0.0.1, {relay_b_port}, encrypt-method=none, password=mock-secret, udp-relay=true\n\
                     NoUdp = http, 127.0.0.1, 18080\n\
                     [Proxy Group]\n\
                     Select = select, RelayA, NoUdp, RelayB\n\
                     [Rule]\n\
                     FINAL,Select\n"
                ),
            )
            .await;
            env.engine().select_member("Select", "RelayA").await.unwrap();
            let mut state = AssociationRuntimeState::default();
            let dest = (UdpTargetHost::Domain(Arc::from("switch.example.test")), 443);
            let select_key = policy_identity_key("Select");

            // 1. Establish the flow on RelayA via Select.
            env.dispatch(&mut state, "switch.example.test", 443, b"init");
            env.drain(&mut state).await;
            assert_eq!(relay_a_rx.recv().await.unwrap(), b"init");

            // 2. Switch Select to NoUdp (G1): leaf revalidation fails and arms 1s backoff at G1.
            env.engine().select_member("Select", "NoUdp").await.unwrap();
            let gen_no_udp = env
                .engine()
                .policy_generation_by_key(&select_key)
                .unwrap();
            env.dispatch(&mut state, "switch.example.test", 443, b"fail-g1");
            assert_eq!(state.refreshing.len(), 1);
            assert_eq!(relay_a_rx.recv().await.unwrap(), b"fail-g1");
            env.drain(&mut state).await;
            assert!(state.refreshing.is_empty());
            let entry = state.route_cache.get(&dest).unwrap();
            assert_eq!(entry.failed_at_generation, Some(gen_no_udp));
            assert!(!entry.can_spawn_refresh(Instant::now(), gen_no_udp));

            // While generation stays at G1, packets keep forwarding without respawning.
            env.dispatch(&mut state, "switch.example.test", 443, b"backed-off");
            assert!(state.refreshing.is_empty());
            assert_eq!(relay_a_rx.recv().await.unwrap(), b"backed-off");

            // 3. User switches Select to RelayB (G2) while backoff is still active:
            //    the very next packet must immediately spawn leaf revalidation.
            env.engine().select_member("Select", "RelayB").await.unwrap();
            let gen_relay_b = env
                .engine()
                .policy_generation_by_key(&select_key)
                .unwrap();
            assert_ne!(gen_relay_b, gen_no_udp);
            env.dispatch(&mut state, "switch.example.test", 443, b"trigger-g2");
            assert_eq!(
                state.refreshing.len(),
                1,
                "generation advance must bypass active backoff on the very next packet"
            );
            assert_eq!(relay_a_rx.recv().await.unwrap(), b"trigger-g2");
            env.drain(&mut state).await;
            assert_eq!(
                state
                    .cached_route_for_test("switch.example.test", 443)
                    .unwrap()
                    .leaf_name,
                "RelayB"
            );
            assert!(
                state
                    .route_cache
                    .get(&dest)
                    .unwrap()
                    .failed_at_generation
                    .is_none()
            );

            env.dispatch(&mut state, "switch.example.test", 443, b"on-relay-b");
            env.drain(&mut state).await;
            assert_eq!(relay_b_rx.recv().await.unwrap(), b"on-relay-b");

            // 4. In-flight generation race on TTL-expired route: a slow failing refresh
            //    spawned at G3 completes AFTER Select advances to G4 (RelayA). Because
            //    backoff records spawn_generation (G3), the very next packet at G4 retries
            //    immediately instead of waiting for G3's backoff window.
            state.expire_cached_route_for_test(
                "switch.example.test",
                443,
                UDP_ROUTE_CACHE_TTL + Duration::from_secs(1),
            );
            env.engine().select_member("Select", "NoUdp").await.unwrap();
            let gen_in_flight = env
                .engine()
                .policy_generation_by_key(&select_key)
                .unwrap();
            let (release_tx, release_rx) = oneshot::channel::<()>();
            state
                .refreshing
                .spawn(dest.clone(), gen_in_flight, async move {
                    let _ = release_rx.await;
                    bail!("simulated slow refresh failure at stale generation")
                })
                .unwrap();

            // Advance to RelayA (G4) while the doomed G3 refresh is still in flight.
            env.engine().select_member("Select", "RelayA").await.unwrap();
            let gen_relay_a = env
                .engine()
                .policy_generation_by_key(&select_key)
                .unwrap();
            assert_ne!(gen_relay_a, gen_in_flight);

            release_tx.send(()).unwrap();
            env.drain(&mut state).await;
            assert!(state.refreshing.is_empty());
            let entry = state.route_cache.get(&dest).unwrap();
            assert_eq!(entry.failed_at_generation, Some(gen_in_flight));
            assert!(entry.can_spawn_refresh(Instant::now(), gen_relay_a));

            env.dispatch(&mut state, "switch.example.test", 443, b"trigger-g4");
            assert_eq!(
                state.refreshing.len(),
                1,
                "stale in-flight failure from G3 must not block TTL refresh at G4"
            );
            assert_eq!(relay_b_rx.recv().await.unwrap(), b"trigger-g4");
            env.drain(&mut state).await;
            assert_eq!(
                state
                    .cached_route_for_test("switch.example.test", 443)
                    .unwrap()
                    .leaf_name,
                "RelayA"
            );

            env.dispatch(&mut state, "switch.example.test", 443, b"back-on-relay-a");
            env.drain(&mut state).await;
            assert_eq!(relay_a_rx.recv().await.unwrap(), b"back-on-relay-a");

            state.shutdown().await;
            relay_a_task.abort();
            relay_b_task.abort();
            env.cleanup().await;
        })
        .await
        .unwrap();
    }
}
