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

type OpenedUdpSession = (SessionKey, Result<UdpSessionHandle>);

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
            .any(|entry| udp_session_key(key.client, entry.route()) == key)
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

    #[cfg(test)]
    pub(super) fn apply_to_cached(self, cached: &mut CachedUdpRoute) {
        cached.policy = self.policy;
        cached.policy_key = self.policy_key;
        cached.rule = self.rule;
        cached.rule_value = self.rule_value;
        cached.matched_sub_rules = self.matched_sub_rules;
        cached.group = self.group;
        cached.proxy_target =
            (!matches!(cached.leaf.outbound, Outbound::Direct | Outbound::Reject(_)))
                .then_some(self.proxy_target)
                .flatten();
        cached.dns = self.dns;
        cached.pre_matching = self.pre_matching;
        cached.resolved_at = self.resolved_at;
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
        if entry.route().policy_key != self.expected_policy_key {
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
        if entry.route().policy_key != policy_key
            || entry.route().root_generation != self.expected_root_generation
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

/// Legacy test-facing opening tracker retained for `udp_relay::tests`.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct OpeningUdpSessions {
    queued: HashMap<SessionKey, OpeningUdpSession>,
    tasks: JoinSet<OpenedUdpSession>,
}

#[cfg(test)]
struct OpeningUdpSession {
    task: tokio::task::Id,
    packets: Vec<UdpSessionPacket>,
}

#[cfg(test)]
impl OpeningUdpSessions {
    pub(crate) fn len(&self) -> usize {
        self.queued.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    pub(crate) fn contains(&self, key: &SessionKey) -> bool {
        self.queued.contains_key(key)
    }

    pub(crate) fn queue(&mut self, key: &SessionKey, packet: UdpSessionPacket) -> Result<()> {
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

    pub(crate) fn spawn<F>(&mut self, key: SessionKey, first: UdpSessionPacket, open: F)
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
            OpeningUdpSession {
                task,
                packets: vec![first],
            },
        );
    }

    /// The next finished open. Pending forever while nothing is opening.
    pub(crate) async fn join_next(&mut self) -> Result<OpenedUdpSession, tokio::task::JoinError> {
        match self.tasks.join_next().await {
            Some(joined) => joined,
            None => std::future::pending().await,
        }
    }

    /// Installs a finished open and sends its queued packets. A transport no
    /// cached route refers to any more, because the route changed while it
    /// was opening, is dropped as the retirement sweeps would have done.
    pub(crate) fn complete(
        &mut self,
        joined: Result<OpenedUdpSession, tokio::task::JoinError>,
        route_cache: &HashMap<(String, u16), CachedUdpRoute>,
        sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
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
            .any(|route| udp_session_key(key.client, route) == key)
        {
            debug!(
                dropped = opening.packets.len(),
                "socks5 udp session route changed while opening"
            );
            return;
        }
        for (host, port, payload) in opening.packets {
            match handle.try_send(host, port, payload) {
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
        sessions.insert(key, handle);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::sync::oneshot;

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
}
