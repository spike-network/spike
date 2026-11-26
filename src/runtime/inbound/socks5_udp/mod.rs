//! SOCKS5 UDP ASSOCIATE inbound handler and route/session cache.

#[cfg(test)]
pub(crate) mod opening;
#[cfg(not(test))]
mod opening;
mod quic_hello;

use crate::runtime::group::{PolicyEngine, UdpGroupChoice, policy_identity_key};
use crate::runtime::inbound::{
    InboundCtx, base_meta, connection_dns_decision, group_for_policy, proxy_target_host,
};
use crate::runtime::network::classify_udp_protocol;
use crate::runtime::outbound::Outbound;
use crate::runtime::policy::LeafPolicy;
use crate::runtime::stats::ConnectionLog;
use crate::runtime::udp_relay::{
    UDP_ROUTE_CACHE_TTL, UdpReplySink, UdpSessionHandle, UdpSessionLog, UdpSessionPacket,
    UdpSessionRoute, open_udp_session, parse_socks5_udp,
};
use anyhow::{Context, Result, bail};
use opening::OpeningUdpSessions;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct SessionKey {
    pub(crate) client: SocketAddr,
    pub(crate) protocol: &'static str,
    pub(crate) transport: Arc<UdpTransportIdentity>,
}

#[derive(Debug, PartialEq, Eq, Hash)]
pub(crate) struct UdpTransportIdentity {
    pub(crate) policy_key: String,
    pub(crate) leaf_name: String,
    pub(crate) leaf_generation: u64,
    pub(crate) smart_group: Option<String>,
    pub(crate) smart_target_host: Option<String>,
}

/// Cached rule match and concrete leaf for one `(dest_host, dest_port)`.
#[derive(Clone)]
pub(crate) struct CachedUdpRoute {
    pub(crate) policy: String,
    pub(crate) policy_key: String,
    pub(crate) rule: String,
    pub(crate) rule_value: Option<String>,
    pub(crate) matched_sub_rules: Vec<String>,
    pub(crate) group: String,
    pub(crate) leaf_name: String,
    pub(crate) leaf: LeafPolicy,
    pub(crate) smart_group: Option<String>,
    pub(crate) smart_target_host: Option<String>,
    pub(crate) proxy_target: Option<crate::runtime::dns::LocalProxyTarget>,
    pub(crate) group_choices: Vec<UdpGroupChoice>,
    pub(crate) dns: crate::runtime::ControlConnectionDnsDecision,
    pub(crate) pre_matching: bool,
    pub(crate) root_generation: u64,
    pub(crate) leaf_generation: u64,
    pub(crate) protocol: &'static str,
    pub(crate) resolved_at: Instant,
    pub(crate) transport_identity: Arc<UdpTransportIdentity>,
}

pub(crate) const MAX_SESSIONS_PER_ASSOCIATE: usize = 256;
const SOCKS5_ASSOCIATE_INGRESS_QUEUE_SIZE: usize = 256;
pub(crate) const MAX_ROUTE_CACHE_ENTRIES: usize = 512;

/// Handle SOCKS5 UDP ASSOCIATE after the TCP control channel is established.
pub async fn run_socks5_udp_associate<C>(
    control_tcp: C,
    peer: SocketAddr,
    requested_udp_port: u16,
    sock: UdpSocket,
    ctx: InboundCtx,
    engine: Arc<PolicyEngine>,
    conn_log: Arc<ConnectionLog>,
) -> Result<()>
where
    C: AsyncRead + Unpin,
{
    let local = sock.local_addr()?;
    info!(%peer, %local, "SOCKS5 UDP ASSOCIATE ready");

    let sock = Arc::new(sock);
    let metrics = engine.runtime_metrics();
    let ingress = metrics.meter_udp_socket(&sock);
    let mut control = control_tcp;
    let mut ctrl_buf = [0u8; 1];
    let mut buf = vec![0u8; 65535];
    let mut client_source = (requested_udp_port != 0)
        .then(|| SocketAddr::new(peer.ip().to_canonical(), requested_udp_port));
    let (packet_tx, mut packet_rx) =
        mpsc::channel::<(Vec<u8>, SocketAddr)>(SOCKS5_ASSOCIATE_INGRESS_QUEUE_SIZE);
    let (stop_tx, mut stop_rx) = oneshot::channel();
    let worker_socket = Arc::clone(&sock);
    let mut worker = tokio::spawn(async move {
        let mut state = AssociationState::default();
        let mut quic_hellos = quic_hello::QuicHelloGate::default();
        'worker: loop {
            let packet = tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                opened = state.opening.join_next(), if !state.opening.is_empty() => {
                    state.opening.complete(opened, &state.route_cache, &mut state.sessions);
                    continue;
                }
                packet = packet_rx.recv() => {
                    let Some(packet) = packet else { break; };
                    packet
                }
            };
            let (packet, from) = packet;
            ctx.activity.mark();
            for packet in quic_hellos.admit(&ctx.http_inspect, from.ip(), packet) {
                let handled = tokio::select! {
                    biased;
                    _ = &mut stop_rx => break 'worker,
                    handled = handle_client_udp(
                        &worker_socket,
                        &packet,
                        from,
                        &ctx,
                        &engine,
                        &conn_log,
                        &mut state,
                    ) => handled,
                };
                if let Err(error) = handled {
                    debug!(error = %error, "socks5 udp packet drop");
                }
            }
        }
        // Dropping the set aborts unfinished opens; a finished but unclaimed
        // handle reaps its own session on drop.
        let AssociationState {
            mut sessions,
            opening,
            ..
        } = state;
        drop(opening);
        abort_udp_sessions(&mut sessions).await;
    });

    loop {
        tokio::select! {
            result = &mut worker => {
                result.context("SOCKS5 UDP association worker failed")?;
                bail!("SOCKS5 UDP association worker stopped unexpectedly");
            }
            r = control.read(&mut ctrl_buf) => {
                if matches!(r, Ok(0) | Err(_)) {
                    debug!(%peer, "socks5 udp control closed");
                    break;
                }
            }
            r = ingress.recv_from(&mut buf) => {
                let (n, from) = match r {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(error = %e, "socks5 udp recv");
                        continue;
                    }
                };
                if !bind_udp_source(peer, &mut client_source, from) {
                    warn!(%peer, %from, "drop UDP packet outside SOCKS5 association");
                    continue;
                }
                match packet_tx.try_send((buf[..n].to_vec(), from)) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        debug!(%from, "dropping SOCKS5 UDP packet because the association queue is full");
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        bail!("SOCKS5 UDP association worker stopped unexpectedly");
                    }
                }
            }
        }
    }
    drop(packet_tx);
    let _ = stop_tx.send(());
    worker
        .await
        .context("SOCKS5 UDP association worker failed")?;
    Ok(())
}

pub(crate) async fn abort_udp_sessions(sessions: &mut HashMap<SessionKey, UdpSessionHandle>) {
    abort_udp_session_handles(sessions.drain().map(|(_, session)| session)).await;
}

async fn abort_udp_session_handles(handles: impl IntoIterator<Item = UdpSessionHandle>) {
    // Start every bounded reaper before awaiting any of them. Dropping this
    // future only detaches the JoinHandles; Tokio keeps the owned reapers
    // running, so ConnectionLog cleanup remains cancellation-safe.
    let reapers = handles
        .into_iter()
        .map(|handle| handle.begin_abort().spawn_reaper())
        .collect::<Vec<_>>();
    for reaper in reapers {
        let _ = reaper.await;
    }
}

pub(crate) async fn reap_closed_udp_sessions(sessions: &mut HashMap<SessionKey, UdpSessionHandle>) {
    let closed = sessions
        .iter()
        .filter(|(_, handle)| handle.is_closed())
        .map(|(key, _)| key.clone())
        .collect::<Vec<_>>();
    let reapers = closed
        .into_iter()
        .filter_map(|key| sessions.remove(&key))
        .map(|handle| handle.begin_reap().spawn_reaper())
        .collect::<Vec<_>>();
    for reaper in reapers {
        let _ = reaper.await;
    }
}

/// Sessions still opening count against the capacity too.
pub(crate) async fn reclaim_closed_udp_sessions_at_capacity(
    sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
    opening: usize,
) -> bool {
    if sessions.len() + opening < MAX_SESSIONS_PER_ASSOCIATE {
        return true;
    }
    reap_closed_udp_sessions(sessions).await;
    sessions.len() + opening < MAX_SESSIONS_PER_ASSOCIATE
}

pub(crate) fn active_udp_session<'a>(
    sessions: &'a HashMap<SessionKey, UdpSessionHandle>,
    key: &SessionKey,
) -> Option<&'a UdpSessionHandle> {
    sessions.get(key).filter(|handle| !handle.is_closed())
}

pub(crate) async fn reap_inactive_udp_session(
    sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
    key: &SessionKey,
) -> bool {
    let Some(handle) = sessions.remove(key) else {
        return false;
    };
    debug_assert!(handle.is_closed());
    let _ = handle.begin_reap().spawn_reaper().await;
    true
}

pub(crate) fn bind_udp_source(
    control_peer: SocketAddr,
    bound_source: &mut Option<SocketAddr>,
    candidate: SocketAddr,
) -> bool {
    let control_ip = control_peer.ip().to_canonical();
    let candidate_ip = candidate.ip().to_canonical();
    if candidate_ip != control_ip {
        return false;
    }
    match bound_source {
        Some(bound) => {
            bound.port() == candidate.port() && bound.ip().to_canonical() == candidate_ip
        }
        None => {
            *bound_source = Some(candidate);
            true
        }
    }
}

/// Worker-owned session and route state for one SOCKS5 UDP association.
#[derive(Default)]
pub(crate) struct AssociationState {
    pub(crate) sessions: HashMap<SessionKey, UdpSessionHandle>,
    pub(crate) route_cache: HashMap<(String, u16), CachedUdpRoute>,
    pub(crate) pending_policy_sweeps: HashSet<String>,
    pub(crate) opening: OpeningUdpSessions,
}

pub(crate) async fn handle_client_udp(
    sock: &Arc<UdpSocket>,
    packet: &[u8],
    from: SocketAddr,
    ctx: &InboundCtx,
    engine: &Arc<PolicyEngine>,
    conn_log: &Arc<ConnectionLog>,
    state: &mut AssociationState,
) -> Result<()> {
    let AssociationState {
        sessions,
        route_cache,
        pending_policy_sweeps,
        opening,
    } = state;
    let (host, port, payload) = parse_socks5_udp(packet)?;
    let cache_key = (host.clone(), port);
    let mut sweep_sessions = false;
    let mut sweep_association_sessions = false;
    let mut reconcile_policy_keys = Vec::new();
    let fresh = route_cache
        .get(&cache_key)
        .is_some_and(|cached| cached.resolved_at.elapsed() < UDP_ROUTE_CACHE_TTL);
    if !fresh {
        let protocol = route_cache.get(&cache_key).map_or_else(
            || classify_udp_protocol(payload, port),
            |route| route.protocol,
        );
        let meta = base_meta(from, ctx.in_port, &host, port, protocol);
        let matched = ctx.resolve_policy(meta).await;
        let policy = matched.policy;
        let group = group_for_policy(engine, &policy);
        let root_generation = engine
            .policy_generation(&policy)
            .with_context(|| format!("unknown UDP policy `{policy}`"))?;
        let leaf_is_current =
            cached_leaf_is_current(route_cache.get(&cache_key), &policy, root_generation);
        if leaf_is_current {
            // TTL expiry refreshes the rule match, not an otherwise-sticky
            // load-balance/smart choice for the active UDP flow.
            let cached = route_cache
                .get_mut(&cache_key)
                .context("matched UDP route cache entry disappeared")?;
            cached.policy = policy;
            cached.policy_key = policy_identity_key(&cached.policy);
            cached.rule = matched.rule;
            cached.dns = connection_dns_decision(&host, &matched.resolved_addresses);
            cached.pre_matching = matched.pre_matching_reject;
            cached.group = group;
            cached.proxy_target =
                (!matches!(cached.leaf.outbound, Outbound::Direct | Outbound::Reject(_)))
                    .then_some(matched.proxy_target)
                    .flatten();
            cached.resolved_at = Instant::now();
        } else {
            // Record the generation before resolving. If state changes during
            // the await, the stored generation is already stale and the next
            // packet refreshes the leaf.
            let previous_choices = route_cache
                .get(&cache_key)
                .filter(|route| route.policy == policy)
                .map(|route| route.group_choices.clone());
            let resolved = if let Some(previous) = previous_choices {
                engine
                    .revalidate_datagram_leaf(&policy, &host, &previous)
                    .await?
            } else {
                engine
                    .resolve_datagram_leaf_with_resolver(&policy, &host, Some(Arc::clone(&ctx.dns)))
                    .await?
            };
            let leaf_generation = engine
                .policy_generation(&resolved.leaf_name)
                .with_context(|| format!("unknown UDP leaf `{}`", resolved.leaf_name))?;
            let smart_target_host = resolved
                .smart_group
                .as_ref()
                .map(|_| host.to_ascii_lowercase());
            let proxy_target = (!matches!(
                resolved.leaf.outbound,
                Outbound::Direct | Outbound::Reject(_)
            ))
            .then_some(matched.proxy_target)
            .flatten();
            let policy_key = policy_identity_key(&policy);
            if let Some(previous) = route_cache.get(&cache_key)
                && previous.policy_key != policy_key
            {
                let previous_policy_key = previous.policy_key.clone();
                pending_policy_sweeps.insert(previous_policy_key.clone());
                reconcile_policy_keys.push(previous_policy_key);
                sweep_association_sessions = true;
            }
            if !route_cache.contains_key(&cache_key) && route_cache.len() >= MAX_ROUTE_CACHE_ENTRIES
            {
                if let Some(evicted) = reclaim_udp_route_cache_capacity(route_cache) {
                    pending_policy_sweeps.insert(evicted.policy_key.clone());
                    reconcile_policy_keys.push(evicted.policy_key);
                }
                sweep_association_sessions = true;
            }
            route_cache.insert(
                cache_key.clone(),
                CachedUdpRoute {
                    dns: connection_dns_decision(&host, &matched.resolved_addresses),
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
                },
            );
            sweep_sessions = true;
        }
    } else {
        let cached = route_cache
            .get_mut(&cache_key)
            .context("fresh UDP route cache entry disappeared")?;
        sweep_sessions = refresh_cached_udp_leaf(engine, cached, &host).await?;
    }
    if sweep_sessions {
        let policy_key = route_cache[&cache_key].policy_key.clone();
        pending_policy_sweeps.insert(policy_key.clone());
        reconcile_policy_keys.push(policy_key);
    }
    reconcile_policy_keys.extend(pending_policy_sweeps.iter().cloned());
    if !reconcile_policy_keys.is_empty() {
        reconcile_policy_keys.sort_unstable();
        reconcile_policy_keys.dedup();
        reconcile_pending_policy_sessions(
            engine,
            from,
            route_cache,
            sessions,
            pending_policy_sweeps,
            reconcile_policy_keys,
        )
        .await;
    }
    if sweep_association_sessions {
        retire_unreferenced_association_sessions(from, route_cache, sessions).await;
    }

    let route = &route_cache[&cache_key];
    let key = udp_session_key(from, route);
    let wire_host = proxy_target_host(&host, route.proxy_target.as_ref(), &route.leaf.outbound);

    if let Some(handle) = active_udp_session(sessions, &key) {
        if !handle.try_send(wire_host, port, payload.to_vec())? {
            debug!(%from, %host, port, "dropping SOCKS5 UDP packet because the session queue is full");
        }
        return Ok(());
    }
    if opening.contains(&key) {
        return opening.queue(&key, (wire_host, port, payload.to_vec()));
    }

    // Only the current key is checked on the packet hot path. If it closed,
    // reap its real outcome before replacing it; unrelated sessions are
    // scanned only when the association reaches its hard capacity.
    reap_inactive_udp_session(sessions, &key).await;
    if !reclaim_closed_udp_sessions_at_capacity(sessions, opening.len()).await {
        bail!("too many UDP sessions for this association");
    }

    // The transport opens off the worker: a slow proxy handshake must not
    // hold packets of the association's established sessions behind it.
    let open = open_udp_session(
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
            protocol: route.protocol,
            process: ctx.process.clone(),
            client: None,
        },
        UdpSessionRoute {
            preferred_source_port: None,
            engine: Arc::clone(engine),
            resolver: Arc::clone(&ctx.dns),
            policy: route.policy.clone(),
            group: route.group.clone(),
            rule: route.rule.clone(),
            rule_value: route.rule_value.clone(),
            matched_sub_rules: route.matched_sub_rules.clone(),
            leaf_name: route.leaf_name.clone(),
            leaf: route.leaf.clone(),
            smart_group: route.smart_group.clone(),
            smart_target_host: host.clone(),
            group_choices: route.group_choices.clone(),
            dns: route.dns.clone(),
            pre_matching: route.pre_matching,
        },
        conn_log.clone(),
        ctx.udp_session_idle_timeout,
        engine.dial_options(),
        None,
    );
    opening.spawn(key, (wire_host, port, payload.to_vec()), open);
    Ok(())
}

pub(crate) async fn reconcile_pending_policy_sessions(
    engine: &Arc<PolicyEngine>,
    from: SocketAddr,
    route_cache: &mut HashMap<(String, u16), CachedUdpRoute>,
    sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
    pending_policy_sweeps: &mut HashSet<String>,
    policy_keys: Vec<String>,
) {
    // Persist every intent before the first await. If one policy refresh
    // errors or this packet future is cancelled, later keys still retry on a
    // subsequent association packet instead of losing their sweep request.
    pending_policy_sweeps.extend(policy_keys.iter().cloned());
    for policy_key in policy_keys {
        if let Err(error) = reconcile_policy_sessions(
            engine,
            from,
            &policy_key,
            route_cache,
            sessions,
            pending_policy_sweeps,
        )
        .await
        {
            debug!(%policy_key, %error, "defer UDP policy session reconciliation");
        }
    }
}

pub(crate) fn evict_oldest_udp_route(
    route_cache: &mut HashMap<(String, u16), CachedUdpRoute>,
) -> Option<CachedUdpRoute> {
    let oldest = route_cache
        .iter()
        .min_by_key(|(_, route)| route.resolved_at)
        .map(|(destination, _)| destination.clone())?;
    route_cache.remove(&oldest)
}

pub(crate) fn reclaim_udp_route_cache_capacity(
    route_cache: &mut HashMap<(String, u16), CachedUdpRoute>,
) -> Option<CachedUdpRoute> {
    (route_cache.len() >= MAX_ROUTE_CACHE_ENTRIES)
        .then(|| evict_oldest_udp_route(route_cache))
        .flatten()
}

pub(crate) async fn refresh_cached_udp_leaf(
    engine: &Arc<PolicyEngine>,
    route: &mut CachedUdpRoute,
    host: &str,
) -> Result<bool> {
    let root_generation = engine
        .policy_generation_by_key(&route.policy_key)
        .with_context(|| format!("unknown UDP policy `{}`", route.policy))?;
    if route.root_generation == root_generation {
        return Ok(false);
    }
    let resolved = engine
        .revalidate_datagram_leaf(&route.policy, host, &route.group_choices)
        .await?;
    let leaf_generation = engine
        .policy_generation(&resolved.leaf_name)
        .with_context(|| format!("unknown UDP leaf `{}`", resolved.leaf_name))?;
    route.leaf_name = resolved.leaf_name;
    route.leaf = resolved.leaf;
    route.smart_group = resolved.smart_group;
    route.smart_target_host = route
        .smart_group
        .as_ref()
        .map(|_| host.to_ascii_lowercase());
    route.group_choices = resolved.group_choices;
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
    // Even when the concrete leaf remains sticky, callers must run a stable
    // policy-wide sweep so sessions for other destinations are not stranded.
    Ok(true)
}

/// Revalidate every cached destination for one root policy before retiring
/// sessions. A generation bump may leave Smart/load-balance choices sticky,
/// so treating not-yet-refreshed entries as unreferenced would interrupt live
/// flows whose concrete transport did not change.
#[cfg(test)]
pub(crate) async fn refresh_cached_policy_routes(
    engine: &Arc<PolicyEngine>,
    policy: &str,
    route_cache: &mut HashMap<(String, u16), CachedUdpRoute>,
) -> Result<bool> {
    refresh_cached_policy_routes_by_key(engine, &policy_identity_key(policy), route_cache).await
}

async fn refresh_cached_policy_routes_by_key(
    engine: &Arc<PolicyEngine>,
    policy_key: &str,
    route_cache: &mut HashMap<(String, u16), CachedUdpRoute>,
) -> Result<bool> {
    let generation = engine
        .policy_generation_by_key(policy_key)
        .with_context(|| format!("unknown UDP policy key `{policy_key}`"))?;
    let stale = route_cache
        .iter()
        .filter(|(_, route)| route.policy_key == policy_key && route.root_generation != generation)
        .map(|(destination, _)| destination.clone())
        .collect::<Vec<_>>();

    for destination in stale {
        let host = destination.0.clone();
        let route = route_cache
            .get_mut(&destination)
            .context("cached UDP route disappeared during policy refresh")?;
        refresh_cached_udp_leaf(engine, route, &host).await?;
    }

    // Generations only increase, so a different value means selection/health
    // changed during the batch. Skip retirement rather than judging a mixed
    // snapshot; the next packet retries with the new stable generation.
    Ok(engine.policy_generation_by_key(policy_key) == Some(generation))
}

pub(crate) async fn reconcile_policy_sessions(
    engine: &Arc<PolicyEngine>,
    from: SocketAddr,
    policy_key: &str,
    route_cache: &mut HashMap<(String, u16), CachedUdpRoute>,
    sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
    pending_policy_sweeps: &mut HashSet<String>,
) -> Result<()> {
    let has_routes = route_cache
        .values()
        .any(|route| route.policy_key == policy_key);
    if !has_routes || refresh_cached_policy_routes_by_key(engine, policy_key, route_cache).await? {
        retire_unreferenced_policy_sessions_by_key(from, policy_key, route_cache, sessions).await;
        pending_policy_sweeps.remove(policy_key);
    } else {
        // Policy-level dirtiness survives TTL rematches and destination cache
        // updates. The next packet for any destination under this policy will
        // retry the stable batch before another retirement decision.
        pending_policy_sweeps.insert(policy_key.to_string());
    }
    Ok(())
}

pub(crate) fn cached_leaf_is_current(
    route: Option<&CachedUdpRoute>,
    policy: &str,
    root_generation: u64,
) -> bool {
    route.is_some_and(|route| route.policy == policy && route.root_generation == root_generation)
}

pub(crate) fn udp_session_key(from: SocketAddr, route: &CachedUdpRoute) -> SessionKey {
    SessionKey {
        client: from,
        protocol: route.protocol,
        transport: Arc::clone(&route.transport_identity),
    }
}

#[cfg(test)]
pub(crate) async fn retire_unreferenced_policy_sessions(
    from: SocketAddr,
    policy: &str,
    route_cache: &HashMap<(String, u16), CachedUdpRoute>,
    sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
) {
    let policy_key = policy_identity_key(policy);
    retire_unreferenced_policy_sessions_by_key(from, &policy_key, route_cache, sessions).await;
}

async fn retire_unreferenced_policy_sessions_by_key(
    from: SocketAddr,
    policy_key: &str,
    route_cache: &HashMap<(String, u16), CachedUdpRoute>,
    sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
) {
    let referenced = route_cache
        .values()
        .filter(|route| route.policy_key == policy_key)
        .map(|route| udp_session_key(from, route))
        .collect::<std::collections::HashSet<_>>();
    let stale = sessions
        .keys()
        .filter(|key| {
            key.client == from
                && key.transport.policy_key == policy_key
                && !referenced.contains(*key)
        })
        .cloned()
        .collect::<Vec<_>>();
    let handles = stale
        .into_iter()
        .filter_map(|key| sessions.remove(&key))
        .collect::<Vec<_>>();
    // Superseded transports must not linger until the idle timeout. Begin all
    // aborts first and reap them concurrently under the same bounded grace,
    // so a full 256-session association cannot accumulate 256 deadlines.
    abort_udp_session_handles(handles).await;
}

pub(crate) async fn retire_unreferenced_association_sessions(
    from: SocketAddr,
    route_cache: &HashMap<(String, u16), CachedUdpRoute>,
    sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
) {
    let referenced = route_cache
        .values()
        .map(|route| udp_session_key(from, route))
        .collect::<std::collections::HashSet<_>>();
    let stale = sessions
        .keys()
        .filter(|key| key.client == from && !referenced.contains(*key))
        .cloned()
        .collect::<Vec<_>>();
    let handles = stale
        .into_iter()
        .filter_map(|key| sessions.remove(&key))
        .collect::<Vec<_>>();
    abort_udp_session_handles(handles).await;
}
