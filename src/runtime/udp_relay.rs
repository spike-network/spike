//! SOCKS5 UDP ASSOCIATE inbound + multiplexed UDP outbound sessions.
//!
//! One TCP control channel owns a UDP socket. Client datagrams are demuxed by
//! `(client_addr, policy, detected_protocol)` into long-lived outbound sessions
//! that carry many packets (and destinations) until the control channel closes or idle.
//!
//! Outbounds: DIRECT, SS AEAD-2017 / SS2022, SOCKS5 / SOCKS5-TLS, Trojan
//! (+ optional WS), Hysteria2, TUIC, VMess, AnyTLS UoT v2, and HTTP/2
//! CONNECT-UDP capsules, and MASQUE CONNECT-UDP over HTTP/3 Datagrams.

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench;
mod cache;
mod opening;
mod outbound_sessions;
mod quic_hello;
mod session;

pub(crate) use crate::runtime::transport::PolicyDatagram;
use cache::*;
use opening::OpeningUdpSessions;
use outbound_sessions::*;
#[allow(unused_imports)] // Preserve the existing crate-local helper path.
pub(crate) use outbound_sessions::{is_quic_initial, session_socks5};
use session::*;
pub(crate) use session::{
    UdpReplySink, UdpSessionHandle, UdpSessionLog, UdpSessionPacket, UdpSessionRoute,
};

use crate::runtime::capture::tproxy::TproxyUdpReplySocket;
use crate::runtime::dns::{DnsCacheToken, DnsResolver};
use crate::runtime::group::{PolicyEngine, UdpGroupChoice, policy_identity_key};
use crate::runtime::inbound::{InboundCtx, base_meta, group_for_policy, proxy_target_host};
use crate::runtime::outbound::hysteria2::{
    Hy2Config, connect_hysteria2_udp, connect_hysteria2_udp_over_policy,
};
use crate::runtime::outbound::shadow_tls::ShadowTlsConfig;
use crate::runtime::outbound::ss::{
    Ss2022UdpSession, SsAead2017Udp, SsMethod, SsStreamUdp, encode_addr, parse_addr,
};
use crate::runtime::outbound::tuic::{TuicConfig, connect_tuic_udp, connect_tuic_udp_over_policy};
use crate::runtime::outbound::{DialOptions, Outbound};
use crate::runtime::policy::LeafPolicy;
use crate::runtime::router::classify_udp_protocol;
use crate::runtime::stats::{ConnectionLog, format_error_chain};
use crate::runtime::stream::AnyStream;
use anyhow::{Context, Result, bail};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{OwnedSemaphorePermit, mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{Instrument, debug, info, warn};

const MAX_SESSIONS_PER_ASSOCIATE: usize = 256;
const SOCKS5_ASSOCIATE_INGRESS_QUEUE_SIZE: usize = 256;
const MAX_ROUTE_CACHE_ENTRIES: usize = 512;
// Short TTL keeps rule matching off the hot path while still refreshing
// time-dependent routing inputs. Group state uses an explicit generation.
pub(crate) const UDP_ROUTE_CACHE_TTL: Duration = Duration::from_secs(5);
const DIRECT_ADDRESS_CACHE_POSITIVE_TTL: Duration = Duration::from_secs(60);
const DIRECT_ADDRESS_CACHE_NEGATIVE_TTL: Duration = Duration::from_secs(5);
const MAX_DIRECT_ADDRESS_CACHE_ENTRIES: usize = 512;
const MAX_DIRECT_ADDRESSES_PER_DESTINATION: usize = 32;
const MAX_SNELL_QPM_FLOWS_PER_SESSION: usize = 256;
const MAX_VMESS_UDP_FLOWS_PER_SESSION: usize = 256;
const MAX_H2_CONNECT_UDP_FLOWS_PER_SESSION: usize = 256;
const MAX_MASQUE_CONNECT_UDP_FLOWS_PER_SESSION: usize = 256;
const UDP_SESSION_SHUTDOWN_GRACE: Duration = Duration::from_millis(250);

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
    let mut client_source =
        (requested_udp_port != 0).then(|| SocketAddr::new(peer.ip(), requested_udp_port));
    let (packet_tx, mut packet_rx) =
        mpsc::channel::<(Vec<u8>, SocketAddr)>(SOCKS5_ASSOCIATE_INGRESS_QUEUE_SIZE);
    let (stop_tx, mut stop_rx) = oneshot::channel();
    let worker_socket = Arc::clone(&sock);
    let mut worker = tokio::spawn(async move {
        let mut sessions: HashMap<SessionKey, UdpSessionHandle> = HashMap::new();
        let mut route_cache: HashMap<(String, u16), CachedUdpRoute> = HashMap::new();
        let mut pending_policy_sweeps = HashSet::new();
        let mut opening = OpeningUdpSessions::default();
        let mut quic_hellos = quic_hello::QuicHelloGate::default();
        'worker: loop {
            let packet = tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                opened = opening.join_next(), if !opening.is_empty() => {
                    opening.complete(opened, &route_cache, &mut sessions);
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
                        &mut sessions,
                        &mut route_cache,
                        &mut pending_policy_sweeps,
                        &mut opening,
                    ) => handled,
                };
                if let Err(error) = handled {
                    debug!(error = %error, "socks5 udp packet drop");
                }
            }
        }
        // Dropping the set aborts unfinished opens; a finished but unclaimed
        // handle reaps its own session on drop.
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

async fn abort_udp_sessions(sessions: &mut HashMap<SessionKey, UdpSessionHandle>) {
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

async fn reap_closed_udp_sessions(sessions: &mut HashMap<SessionKey, UdpSessionHandle>) {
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
async fn reclaim_closed_udp_sessions_at_capacity(
    sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
    opening: usize,
) -> bool {
    if sessions.len() + opening < MAX_SESSIONS_PER_ASSOCIATE {
        return true;
    }
    reap_closed_udp_sessions(sessions).await;
    sessions.len() + opening < MAX_SESSIONS_PER_ASSOCIATE
}

fn active_udp_session<'a>(
    sessions: &'a HashMap<SessionKey, UdpSessionHandle>,
    key: &SessionKey,
) -> Option<&'a UdpSessionHandle> {
    sessions.get(key).filter(|handle| !handle.is_closed())
}

async fn reap_inactive_udp_session(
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

fn bind_udp_source(
    control_peer: SocketAddr,
    bound_source: &mut Option<SocketAddr>,
    candidate: SocketAddr,
) -> bool {
    if candidate.ip() != control_peer.ip() {
        return false;
    }
    match bound_source {
        Some(bound) => *bound == candidate,
        None => {
            *bound_source = Some(candidate);
            true
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_client_udp(
    sock: &Arc<UdpSocket>,
    packet: &[u8],
    from: SocketAddr,
    ctx: &InboundCtx,
    engine: &Arc<PolicyEngine>,
    conn_log: &Arc<ConnectionLog>,
    sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
    route_cache: &mut HashMap<(String, u16), CachedUdpRoute>,
    pending_policy_sweeps: &mut HashSet<String>,
    opening: &mut OpeningUdpSessions,
) -> Result<()> {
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
            cached.dns = crate::runtime::inbound::connection_dns_decision(
                &host,
                &matched.resolved_addresses,
            );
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
                .filter(|route| route.policy.eq_ignore_ascii_case(&policy))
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
                    dns: crate::runtime::inbound::connection_dns_decision(
                        &host,
                        &matched.resolved_addresses,
                    ),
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
    let wire_host = proxy_target_host(&host, route.proxy_target, &route.leaf.outbound);

    if let Some(handle) = active_udp_session(sessions, &key) {
        return handle.try_send(wire_host, port, payload.to_vec());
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

async fn reconcile_pending_policy_sessions(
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

fn evict_oldest_udp_route(
    route_cache: &mut HashMap<(String, u16), CachedUdpRoute>,
) -> Option<CachedUdpRoute> {
    let oldest = route_cache
        .iter()
        .min_by_key(|(_, route)| route.resolved_at)
        .map(|(destination, _)| destination.clone())?;
    route_cache.remove(&oldest)
}

fn reclaim_udp_route_cache_capacity(
    route_cache: &mut HashMap<(String, u16), CachedUdpRoute>,
) -> Option<CachedUdpRoute> {
    (route_cache.len() >= MAX_ROUTE_CACHE_ENTRIES)
        .then(|| evict_oldest_udp_route(route_cache))
        .flatten()
}

async fn refresh_cached_udp_leaf(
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
async fn refresh_cached_policy_routes(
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

async fn reconcile_policy_sessions(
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

fn cached_leaf_is_current(
    route: Option<&CachedUdpRoute>,
    policy: &str,
    root_generation: u64,
) -> bool {
    route.is_some_and(|route| {
        route.policy.eq_ignore_ascii_case(policy) && route.root_generation == root_generation
    })
}

fn udp_session_key(from: SocketAddr, route: &CachedUdpRoute) -> SessionKey {
    SessionKey {
        client: from,
        protocol: route.protocol,
        transport: Arc::clone(&route.transport_identity),
    }
}

#[cfg(test)]
async fn retire_unreferenced_policy_sessions(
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

async fn retire_unreferenced_association_sessions(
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

pub(crate) async fn open_udp_session(
    reply_sink: UdpReplySink,
    log: UdpSessionLog,
    route: UdpSessionRoute,
    conn_log: Arc<ConnectionLog>,
    idle_timeout: Duration,
    dial_options: DialOptions,
    permit: Option<OwnedSemaphorePermit>,
) -> Result<UdpSessionHandle> {
    let UdpSessionRoute {
        preferred_source_port,
        engine,
        resolver,
        policy,
        group,
        rule,
        rule_value,
        matched_sub_rules,
        leaf_name,
        leaf,
        smart_group,
        smart_target_host,
        group_choices,
        dns,
        pre_matching,
    } = route;
    if let Outbound::Reject(reject) = &leaf.outbound {
        return Err(crate::runtime::reject::RejectError::new(*reject).into());
    }
    let suppress_smart_failure = Arc::new(AtomicBool::new(false));
    let wake_epoch = crate::runtime::network::transport_wake_epoch();
    let mut datagram = open_leaf_datagram(
        &engine,
        &leaf_name,
        leaf,
        vec![policy.clone()],
        idle_timeout,
        dial_options,
        OpenDatagramContext {
            preferred_source_port,
            smart: smart_group.map(|group| SmartDatagramContext {
                group,
                target_host: smart_target_host,
            }),
            resolvers: DatagramResolvers {
                target: Some(Arc::clone(&resolver)),
                probe: Some(resolver),
                suppress_smart_failure: Arc::clone(&suppress_smart_failure),
            },
        },
    )
    .await?;
    let (tx, rx) = mpsc::channel::<UdpSessionPacket>(256);
    let (stop, mut stopped) = oneshot::channel();
    let outcome = Arc::new(Mutex::new(None));
    let task_outcome = Arc::clone(&outcome);
    let mut connection = conn_log
        .start(log.peer, log.host, log.port, policy.clone(), log.kind)
        .await;
    let cid = connection.id();
    if log.protocol != "UDP" {
        conn_log.set_protocol(cid, log.protocol).await;
    }
    // Register before checking the epoch: a wake after this check is covered
    // by the connection cutoff, and a wake during dial/admission is caught here.
    if wake_epoch != crate::runtime::network::transport_wake_epoch() {
        suppress_smart_failure.store(true, Ordering::Release);
        conn_log.cancel_for_system_wake(cid).await;
        bail!(crate::runtime::stats::CONNECTION_SYSTEM_WAKE_ERROR);
    }
    let process = log.process.recorded();
    conn_log.set_process_metadata(cid, process.clone()).await;
    log.process.backfill(&conn_log, cid, &process);
    conn_log.set_client_metadata(cid, log.client).await;
    let mut policy_chain = vec![policy.clone()];
    for choice in &group_choices {
        if !policy_chain
            .last()
            .is_some_and(|name| name.eq_ignore_ascii_case(&choice.group))
        {
            policy_chain.push(choice.group.clone());
        }
        if !policy_chain
            .last()
            .is_some_and(|name| name.eq_ignore_ascii_case(&choice.member))
        {
            policy_chain.push(choice.member.clone());
        }
    }
    if !policy_chain
        .last()
        .is_some_and(|name| name.eq_ignore_ascii_case(&leaf_name))
    {
        policy_chain.push(leaf_name.clone());
    }
    let mut route_decision = crate::runtime::ControlConnectionRouteDecision::from_policy_chain(
        policy_chain,
        Some(leaf_name.clone()),
    );
    for step in &mut route_decision.group_steps {
        step.manual = group_choices
            .iter()
            .find(|choice| choice.group.eq_ignore_ascii_case(&step.group))
            .map(|choice| choice.manual);
    }
    conn_log
        .record_decision_trace(
            cid,
            crate::runtime::ControlConnectionDecisionTrace {
                rule: rule.clone(),
                rule_value,
                matched_sub_rules,
                rule_policy: policy.clone(),
                pre_matching,
                dns,
                route: route_decision,
            },
        )
        .await;
    connection.delegate_drop_cleanup();
    let task_conn_log = Arc::clone(&conn_log);
    let activity = connection.activity_marker();
    let task_suppress_smart_failure = Arc::clone(&suppress_smart_failure);
    let span = tracing::error_span!(
        "data_plane",
        connection = cid,
        group = %group,
        policy = %leaf_name,
        rule = %rule
    );

    let task = tokio::spawn(
        async move {
            let _permit = permit;
            info!(leaf = %leaf_name, kind = log.kind, "UDP session");
            let mut rx = rx;
            let operation = async {
                let mut idle = IdleTimer::new(idle_timeout);
                loop {
                    tokio::select! {
                        message = rx.recv() => {
                            let Some((host, port, payload)) = message else {
                                break;
                            };
                            activity.mark();
                            activity.add_upload_bytes(payload.len());
                            datagram.send(host, port, payload).await?;
                        }
                        reply = datagram.recv() => {
                            let (host, port, payload) = reply?;
                            activity.mark();
                            activity.add_download_bytes(payload.len());
                            activity.record_first_remote_byte();
                            reply_sink.send_owned(host, port, payload).await?;
                        }
                        _ = idle.restart() => {
                            if rx.is_empty() {
                                break;
                            }
                        }
                        _ = &mut stopped => break,
                    }
                }
                Ok(())
            };
            let result = connection.run(operation).await;
            if connection.system_wake_requested() {
                task_suppress_smart_failure.store(true, Ordering::Release);
            }
            let outcome = UdpSessionOutcome {
                ok: result.is_ok(),
                error: result.err().as_ref().map(format_error_chain),
            };
            *task_outcome
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(outcome.clone());
            // Publish the outcome and release transport resources before
            // closing the receiver. Another runtime worker can observe
            // `tx.is_closed()` immediately.
            drop(datagram);
            drop(reply_sink);
            drop(stopped);
            drop(_permit);
            drop(rx);
            task_conn_log.finish(cid, outcome.ok, outcome.error).await;
        }
        .instrument(span),
    );

    Ok(UdpSessionHandle {
        tx: Some(tx),
        stop: Some(stop),
        task: Some(task),
        suppress_smart_failure,
        tracking: Some(UdpSessionTracking {
            conn_log,
            id: cid,
            outcome,
        }),
    })
}

pub(crate) fn open_policy_datagram<'a>(
    engine: &'a Arc<PolicyEngine>,
    policy: &'a str,
    target_host: &'a str,
    chain: Vec<String>,
    idle_timeout: Duration,
    dial_options: DialOptions,
    probe_resolver: Option<Arc<DnsResolver>>,
) -> PolicyDatagramFuture<'a> {
    open_policy_datagram_inner(
        engine,
        policy,
        target_host,
        chain,
        idle_timeout,
        dial_options,
        DatagramResolvers {
            target: None,
            probe: probe_resolver,
            suppress_smart_failure: Arc::new(AtomicBool::new(false)),
        },
    )
}

/// Open an already resolved concrete leaf for a group-scoped health probe.
pub(crate) async fn open_leaf_probe_datagram(
    engine: &Arc<PolicyEngine>,
    leaf_name: &str,
    leaf: LeafPolicy,
    chain: Vec<String>,
    idle_timeout: Duration,
    dial_options: DialOptions,
    probe_resolver: Option<Arc<DnsResolver>>,
) -> Result<PolicyDatagram> {
    if leaf.outbound.is_reject() || !leaf.outbound.udp_capable() {
        bail!("policy `{leaf_name}` does not support UDP relay");
    }
    open_leaf_datagram(
        engine,
        leaf_name,
        leaf,
        chain,
        idle_timeout,
        dial_options,
        OpenDatagramContext {
            preferred_source_port: None,
            smart: None,
            resolvers: DatagramResolvers {
                target: None,
                probe: probe_resolver,
                suppress_smart_failure: Arc::new(AtomicBool::new(true)),
            },
        },
    )
    .await
}

fn open_policy_datagram_inner<'a>(
    engine: &'a Arc<PolicyEngine>,
    policy: &'a str,
    target_host: &'a str,
    mut chain: Vec<String>,
    idle_timeout: Duration,
    dial_options: DialOptions,
    resolvers: DatagramResolvers,
) -> PolicyDatagramFuture<'a> {
    Box::pin(async move {
        if chain
            .iter()
            .any(|visited| visited.eq_ignore_ascii_case(policy))
        {
            chain.push(policy.to_string());
            bail!("UDP policy chain cycle: {}", chain.join(" -> "));
        }
        if chain.len() >= 64 {
            bail!("UDP policy chain is deeper than 64 nodes at `{policy}`");
        }
        chain.push(policy.to_string());
        let resolved = engine
            .resolve_datagram_leaf_with_resolver(policy, target_host, resolvers.probe.clone())
            .await?;
        open_leaf_datagram(
            engine,
            &resolved.leaf_name,
            resolved.leaf,
            chain,
            idle_timeout,
            dial_options,
            OpenDatagramContext {
                preferred_source_port: None,
                smart: resolved.smart_group.map(|group| SmartDatagramContext {
                    group,
                    target_host: target_host.to_string(),
                }),
                resolvers,
            },
        )
        .await
    })
}

async fn open_leaf_datagram(
    engine: &Arc<PolicyEngine>,
    leaf_name: &str,
    leaf: LeafPolicy,
    chain: Vec<String>,
    idle_timeout: Duration,
    dial_options: DialOptions,
    context: OpenDatagramContext,
) -> Result<PolicyDatagram> {
    crate::runtime::dns::ConnectorDnsContext::scope_proxy_resolver(
        context.resolvers.probe.clone(),
        open_leaf_datagram_inner(
            engine,
            leaf_name,
            leaf,
            chain,
            idle_timeout,
            dial_options,
            context,
        ),
    )
    .await
}

async fn open_leaf_datagram_inner(
    engine: &Arc<PolicyEngine>,
    leaf_name: &str,
    leaf: LeafPolicy,
    mut chain: Vec<String>,
    idle_timeout: Duration,
    dial_options: DialOptions,
    context: OpenDatagramContext,
) -> Result<PolicyDatagram> {
    let OpenDatagramContext {
        preferred_source_port,
        smart,
        resolvers,
    } = context;
    let suppress_smart_failure = Arc::clone(&resolvers.suppress_smart_failure);
    if !chain
        .last()
        .is_some_and(|policy| policy.eq_ignore_ascii_case(leaf_name))
    {
        if chain
            .iter()
            .any(|policy| policy.eq_ignore_ascii_case(leaf_name))
        {
            chain.push(leaf_name.to_string());
            bail!("UDP policy chain cycle: {}", chain.join(" -> "));
        }
        chain.push(leaf_name.to_string());
    }
    if let Outbound::Reject(reject) = &leaf.outbound {
        return Err(crate::runtime::reject::RejectError::new(*reject).into());
    }
    match &leaf.outbound {
        Outbound::Socks5 {
            udp_relay: false, ..
        } => bail!("SOCKS5 UDP relay is disabled for policy `{leaf_name}`"),
        Outbound::Shadowsocks {
            plugin: Some(_), ..
        } => bail!("classic SIP003 plugins carry TCP only for policy `{leaf_name}`"),
        Outbound::Shadowsocks {
            udp_relay: false, ..
        } => bail!("Shadowsocks UDP relay is disabled for policy `{leaf_name}`"),
        Outbound::H2Connect {
            udp_relay: false, ..
        } => bail!("h2-connect UDP relay is disabled for policy `{leaf_name}`"),
        _ => {}
    }
    let opts = leaf.physical_dial_options(dial_options);

    let wireguard_session = if let Outbound::WireGuard(config) = &leaf.outbound {
        let underlying = config
            .transport_underlying(leaf.underlying.as_deref())
            .map(str::to_string);
        if let Some(underlying) = underlying.as_deref()
            && let Some(cycle_start) = chain
                .iter()
                .position(|visited| visited.eq_ignore_ascii_case(underlying))
        {
            let mut cycle = chain[cycle_start..].to_vec();
            cycle.push(underlying.to_string());
            bail!("policy chain cycle: {}", cycle.join(" -> "));
        }
        let scope = engine.reusable_transport_scope(leaf_name, underlying.as_deref());
        let config = Arc::clone(config);
        Some(
            crate::runtime::outbound::wireguard::session_reused(
                scope,
                Arc::clone(&config),
                opts.physical_identity(),
                opts.ecn,
                Some(engine.peer_inbound_slot()),
                || async {
                    if let Some(underlying) = underlying.as_deref() {
                        let mut transports = Vec::with_capacity(config.peers().len());
                        for peer in config.peers() {
                            let datagram = open_policy_datagram_inner(
                                engine,
                                underlying,
                                peer.endpoint_host(),
                                chain.clone(),
                                idle_timeout,
                                dial_options,
                                DatagramResolvers {
                                    target: None,
                                    probe: resolvers.probe.clone(),
                                    suppress_smart_failure: Arc::clone(
                                        &resolvers.suppress_smart_failure,
                                    ),
                                },
                            )
                            .await
                            .with_context(|| {
                                format!(
                                    "WireGuard underlying-proxy `{underlying}` to {}:{}",
                                    peer.endpoint_host(),
                                    peer.endpoint_port()
                                )
                            })?;
                            transports.push(
                                crate::runtime::outbound::wireguard::PeerTransport::Policy(
                                    datagram,
                                ),
                            );
                        }
                        Ok(transports)
                    } else {
                        crate::runtime::outbound::wireguard::prepare_direct_transports(
                            &config,
                            resolvers.probe.clone(),
                            engine.runtime_metrics(),
                        )
                        .await
                    }
                },
            )
            .await?,
        )
    } else {
        None
    };

    let tailscale_session = if let Outbound::Tailscale(config) = &leaf.outbound {
        if leaf.shadow_tls.is_some() {
            bail!("Tailscale policy `{leaf_name}` cannot use ShadowTLS");
        }
        let underlying = leaf
            .underlying
            .as_deref()
            .filter(|underlying| !underlying.eq_ignore_ascii_case("DIRECT"))
            .map(str::to_string);
        let scope = engine.reusable_transport_scope(leaf_name, underlying.as_deref());
        let underlying_dial = underlying.map(|underlying| {
            let engine = Arc::downgrade(engine);
            let chain = chain.clone();
            let probe_resolver = resolvers.probe.clone();
            Arc::new(move |host: String, port: u16| {
                let engine = engine.clone();
                let underlying = underlying.clone();
                let chain = chain.clone();
                let probe_resolver = probe_resolver.clone();
                Box::pin(async move {
                    let engine = engine
                        .upgrade()
                        .context("Tailscale policy engine stopped")?;
                    engine
                        .dial_chained(&underlying, &host, port, chain, probe_resolver)
                        .await
                })
                    as std::pin::Pin<
                        Box<
                            dyn std::future::Future<
                                    Output = Result<crate::runtime::stream::AnyStream>,
                                > + Send
                                + 'static,
                        >,
                    >
            }) as crate::runtime::outbound::tailscale::UnderlyingDial
        });
        Some(
            crate::runtime::outbound::tailscale::session_reused(
                scope,
                Arc::clone(config),
                engine.runtime_directories(),
                opts,
                underlying_dial,
                engine.tailscale_route_sink(leaf_name, config),
                engine.tailscale_control_dial(leaf_name),
            )
            .await?,
        )
    } else {
        None
    };

    let external_process = if let Outbound::External(config) = &leaf.outbound {
        if !config.udp_relay() {
            bail!("external policy `{leaf_name}` requires udp-relay=true for UDP");
        }
        if leaf.underlying.is_some() {
            bail!("external policy `{leaf_name}` cannot use underlying-proxy");
        }
        if leaf.shadow_tls.is_some() {
            bail!("external policy `{leaf_name}` cannot use ShadowTLS");
        }
        Some(
            crate::runtime::outbound::external::process_reused(
                format!("{:p}:{leaf_name}", Arc::as_ptr(engine)),
                Arc::clone(config),
                engine.runtime_directories(),
            )
            .await?,
        )
    } else {
        None
    };

    let prepared = if wireguard_session.is_some()
        || tailscale_session.is_some()
        || external_process.is_some()
    {
        PreparedUnderlying::None
    } else if let Some(underlying) = leaf.underlying.as_deref() {
        if let Some(cycle_start) = chain
            .iter()
            .position(|visited| visited.eq_ignore_ascii_case(underlying))
        {
            let mut cycle = chain[cycle_start..].to_vec();
            cycle.push(underlying.to_string());
            bail!("policy chain cycle: {}", cycle.join(" -> "));
        }
        // The target resolver belongs to the original user destination. An
        // underlying policy dials a proxy endpoint instead, so clear only that
        // resolver to preserve bootstrap semantics. The probe resolver remains
        // available for health checks of groups expanded below this boundary.
        match &leaf.outbound {
            Outbound::Shadowsocks { server, .. } => PreparedUnderlying::Datagram(
                open_policy_datagram_inner(
                    engine,
                    underlying,
                    server,
                    chain,
                    idle_timeout,
                    dial_options,
                    DatagramResolvers {
                        target: None,
                        probe: resolvers.probe.clone(),
                        suppress_smart_failure: Arc::clone(&resolvers.suppress_smart_failure),
                    },
                )
                .await
                .with_context(|| {
                    format!("UDP underlying-proxy `{underlying}` for `{leaf_name}`")
                })?,
            ),
            Outbound::Hysteria2 { server, .. } => PreparedUnderlying::Datagram(
                open_policy_datagram_inner(
                    engine,
                    underlying,
                    server,
                    chain,
                    idle_timeout,
                    dial_options,
                    DatagramResolvers {
                        target: None,
                        probe: resolvers.probe.clone(),
                        suppress_smart_failure: Arc::clone(&resolvers.suppress_smart_failure),
                    },
                )
                .await
                .with_context(|| {
                    format!("UDP underlying-proxy `{underlying}` for `{leaf_name}`")
                })?,
            ),
            Outbound::Tuic { server, .. } => PreparedUnderlying::Datagram(
                open_policy_datagram_inner(
                    engine,
                    underlying,
                    server,
                    chain,
                    idle_timeout,
                    dial_options,
                    DatagramResolvers {
                        target: None,
                        probe: resolvers.probe.clone(),
                        suppress_smart_failure: Arc::clone(&resolvers.suppress_smart_failure),
                    },
                )
                .await
                .with_context(|| {
                    format!("UDP underlying-proxy `{underlying}` for `{leaf_name}`")
                })?,
            ),
            Outbound::Masque {
                server,
                port_hopping,
                ..
            } => {
                if port_hopping.is_some() {
                    bail!("MASQUE port-hopping cannot be combined with underlying-proxy");
                }
                PreparedUnderlying::DatagramDial(
                    DatagramUnderlying {
                        engine: Arc::clone(engine),
                        policy: underlying.to_string(),
                        server: server.clone(),
                        chain,
                        idle_timeout,
                        dial_options,
                        resolvers: DatagramResolvers {
                            target: None,
                            probe: resolvers.probe.clone(),
                            suppress_smart_failure: Arc::clone(&resolvers.suppress_smart_failure),
                        },
                    }
                    .into_dialer(),
                )
            }
            Outbound::Socks5 { server, port, .. } => {
                let control = engine
                    .dial_chained(
                        underlying,
                        server,
                        *port,
                        chain.clone(),
                        resolvers.probe.clone(),
                    )
                    .await
                    .with_context(|| {
                        format!("SOCKS5 control underlying-proxy `{underlying}` for `{leaf_name}`")
                    })?;
                let datagram = open_policy_datagram_inner(
                    engine,
                    underlying,
                    server,
                    chain,
                    idle_timeout,
                    dial_options,
                    DatagramResolvers {
                        target: None,
                        probe: resolvers.probe.clone(),
                        suppress_smart_failure: Arc::clone(&resolvers.suppress_smart_failure),
                    },
                )
                .await
                .with_context(|| {
                    format!("SOCKS5 datagram underlying-proxy `{underlying}` for `{leaf_name}`")
                })?;
                PreparedUnderlying::Socks5 { control, datagram }
            }
            Outbound::Trojan { server, port, .. } => PreparedUnderlying::Stream(StreamUnderlying {
                engine: Arc::clone(engine),
                policy: underlying.to_string(),
                server: server.clone(),
                port: *port,
                chain,
                probe_resolver: resolvers.probe.clone(),
                reuse_scope: engine.reusable_transport_scope(leaf_name, Some(underlying)),
                datagram: None,
            }),
            Outbound::Snell {
                server,
                port,
                udp_port,
                version: 5,
                ..
            } => {
                let datagram = DatagramUnderlying {
                    engine: Arc::clone(engine),
                    policy: underlying.to_string(),
                    server: server.clone(),
                    chain: chain.clone(),
                    idle_timeout,
                    dial_options,
                    resolvers: DatagramResolvers {
                        target: None,
                        probe: resolvers.probe.clone(),
                        suppress_smart_failure: Arc::clone(&resolvers.suppress_smart_failure),
                    },
                };
                PreparedUnderlying::Stream(StreamUnderlying {
                    engine: Arc::clone(engine),
                    policy: underlying.to_string(),
                    server: server.clone(),
                    port: udp_port.unwrap_or(*port),
                    chain,
                    probe_resolver: resolvers.probe.clone(),
                    reuse_scope: engine.reusable_transport_scope(leaf_name, Some(underlying)),
                    datagram: Some(datagram),
                })
            }
            Outbound::Snell {
                server,
                port,
                udp_port,
                ..
            }
            | Outbound::SnellV6 {
                server,
                port,
                udp_port,
                ..
            } => PreparedUnderlying::Stream(StreamUnderlying {
                engine: Arc::clone(engine),
                policy: underlying.to_string(),
                server: server.clone(),
                port: udp_port.unwrap_or(*port),
                chain,
                probe_resolver: resolvers.probe.clone(),
                reuse_scope: engine.reusable_transport_scope(leaf_name, Some(underlying)),
                datagram: None,
            }),
            Outbound::Vmess { server, port, .. }
            | Outbound::AnyTls { server, port, .. }
            | Outbound::H2Connect { server, port, .. } => {
                PreparedUnderlying::Stream(StreamUnderlying {
                    engine: Arc::clone(engine),
                    policy: underlying.to_string(),
                    server: server.clone(),
                    port: *port,
                    chain,
                    probe_resolver: resolvers.probe.clone(),
                    reuse_scope: engine.reusable_transport_scope(leaf_name, Some(underlying)),
                    datagram: None,
                })
            }
            _ => bail!(
                "UDP policy `{leaf_name}` cannot use underlying-proxy `{underlying}` with its current transport"
            ),
        }
    } else {
        PreparedUnderlying::None
    };

    let (tx, rx) = mpsc::channel::<UdpSessionPacket>(256);
    let (reply_tx, reply_rx) = mpsc::channel::<UdpSessionPacket>(256);
    let (done_tx, done) = oneshot::channel();
    let session = PreparedOutboundSession {
        preferred_source_port,
        metrics: engine.runtime_metrics(),
        outbound: leaf.outbound,
        shadow_tls: leaf.shadow_tls,
        underlying: prepared,
        reuse_scope: engine.reusable_transport_scope(leaf_name, leaf.underlying.as_deref()),
        idle_timeout,
        opts,
        resolver: resolvers.target,
        wireguard_session,
        tailscale_session,
        external_process,
    };
    let task = crate::runtime::dns::spawn_connector_task(
        crate::runtime::dns::inherit_connector_dns(async move {
            let result = run_outbound_session(session, UdpReplySink::Channel(reply_tx), rx).await;
            let _ = done_tx.send(result);
        }),
    );
    let mut datagram = PolicyDatagram::new(tx, reply_rx, done, task);
    if let Some(context) = smart {
        datagram = datagram.with_observer(Box::new(SmartDatagramObserver {
            engine: Arc::downgrade(engine),
            group: context.group,
            member: leaf_name.to_string(),
            target_host: context.target_host,
            first_sent_at: None,
            feedback_reported: false,
            suppress_failure: Arc::clone(&suppress_smart_failure),
        }));
    }
    Ok(datagram)
}

// --- framing helpers ---

fn parse_socks5_udp(packet: &[u8]) -> Result<(String, u16, &[u8])> {
    if packet.len() < 4 {
        bail!("socks5 udp short");
    }
    if packet[2] != 0 {
        bail!("socks5 udp frag not supported");
    }
    let atyp = packet[3];
    let (host, port, rest) = parse_socks_addr_at(&packet[4..], atyp)?;
    Ok((host, port, rest))
}

fn encode_socks5_udp(host: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0, 0, 0];
    out.extend_from_slice(&encode_socks_addr(host, port).unwrap_or_else(|_| {
        let mut v = vec![0x03, host.len() as u8];
        v.extend_from_slice(host.as_bytes());
        v.extend_from_slice(&port.to_be_bytes());
        v
    }));
    out.extend_from_slice(payload);
    out
}

/// Same packet as `encode_socks5_udp` for the text form of `source`.
fn encode_socks5_udp_from(source: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + 1 + 16 + 2 + payload.len());
    out.extend_from_slice(&[0, 0, 0]);
    match source.ip() {
        IpAddr::V4(ip) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(0x04);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&source.port().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn encode_socks_addr(host: &str, port: u16) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else {
        let b = host.as_bytes();
        out.push(0x03);
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

fn parse_socks_addr_at(buf: &[u8], atyp: u8) -> Result<(String, u16, &[u8])> {
    match atyp {
        0x01 => {
            if buf.len() < 6 {
                bail!("ipv4 short");
            }
            let host = format!("{}.{}.{}.{}", buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok((host, port, &buf[6..]))
        }
        0x03 => {
            if buf.is_empty() {
                bail!("domain short");
            }
            let len = buf[0] as usize;
            if buf.len() < 1 + len + 2 {
                bail!("domain short");
            }
            let host = String::from_utf8_lossy(&buf[1..1 + len]).into_owned();
            let port = u16::from_be_bytes([buf[1 + len], buf[2 + len]]);
            Ok((host, port, &buf[3 + len..]))
        }
        0x04 => {
            if buf.len() < 18 {
                bail!("ipv6 short");
            }
            let mut a = [0u8; 16];
            a.copy_from_slice(&buf[..16]);
            let host = std::net::Ipv6Addr::from(a).to_string();
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok((host, port, &buf[18..]))
        }
        _ => bail!("bad atyp {atyp}"),
    }
}

async fn read_socks_addr_stream(stream: &mut AnyStream, atyp: u8) -> Result<(String, u16)> {
    match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            Ok((
                format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]),
                u16::from_be_bytes(p),
            ))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            Ok((
                String::from_utf8_lossy(&name).into_owned(),
                u16::from_be_bytes(p),
            ))
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            Ok((
                std::net::Ipv6Addr::from(b).to_string(),
                u16::from_be_bytes(p),
            ))
        }
        _ => bail!("bad atyp"),
    }
}

#[cfg(test)]
mod tests;
