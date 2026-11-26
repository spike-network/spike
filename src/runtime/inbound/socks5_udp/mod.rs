//! SOCKS5 UDP ASSOCIATE inbound handler and route/session cache.

mod opening;
mod quic_hello;

#[cfg(test)]
pub(crate) use opening::OPENING_QUEUE_MAX;

use crate::runtime::dns::LocalProxyTarget;
use crate::runtime::group::{PolicyEngine, UdpGroupChoice, policy_identity_key};
use crate::runtime::inbound::{
    InboundCtx, ResolvedPolicy, base_meta, connection_dns_decision, group_for_policy,
};
use crate::runtime::network::classify_udp_protocol;
use crate::runtime::outbound::{Outbound, ResolvedAddresses};
use crate::runtime::policy::LeafPolicy;
use crate::runtime::stats::ConnectionLog;
use crate::runtime::udp_relay::{
    UDP_ROUTE_CACHE_TTL, UdpReplySink, UdpSessionHandle, UdpSessionLog, UdpSessionRoute,
    open_udp_session,
};
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use opening::{
    PendingPolicyReconciles, PendingRouteRefreshes, PendingRouteResolutions, QueuedDatagram,
    RevalidatedLeafResult, RouteResolutionOutcome, TypedOpeningSessions, resolve_route_async,
    revalidate_policy_routes_async,
};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

/// Typed SOCKS5 UDP destination host so IPv4/IPv6 targets never round-trip
/// through heap-allocated `String` formatting and re-parsing inside `socks5_udp`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum UdpTargetHost {
    Ip(IpAddr),
    Domain(Arc<str>),
}

pub(super) type UdpDestination = (UdpTargetHost, u16);

struct IpStackBuf {
    buf: [u8; 48],
    len: usize,
}

impl IpStackBuf {
    fn new() -> Self {
        Self {
            buf: [0u8; 48],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        // Only ASCII digits, dots, and hex colons are written via `IpAddr`'s `Display`.
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or_default()
    }
}

impl fmt::Write for IpStackBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let next = self.len + bytes.len();
        if next > self.buf.len() {
            return Err(fmt::Error);
        }
        self.buf[self.len..next].copy_from_slice(bytes);
        self.len = next;
        Ok(())
    }
}

impl UdpTargetHost {
    pub(super) fn with_str<R>(&self, f: impl FnOnce(&str) -> R) -> R {
        match self {
            Self::Domain(domain) => f(domain),
            Self::Ip(ip) => {
                let mut buf = IpStackBuf::new();
                let _ = fmt::Write::write_fmt(&mut buf, format_args!("{ip}"));
                f(buf.as_str())
            }
        }
    }

    pub(super) fn dns_decision(
        &self,
        resolved_addresses: &ResolvedAddresses,
    ) -> crate::runtime::ControlConnectionDnsDecision {
        match self {
            Self::Ip(_) => crate::runtime::ControlConnectionDnsDecision {
                mode: "not_required".into(),
                addresses: Vec::new(),
            },
            Self::Domain(domain) => connection_dns_decision(domain, resolved_addresses),
        }
    }

    pub(super) fn smart_target_host(&self) -> String {
        match self {
            Self::Ip(ip) => ip.to_string(),
            Self::Domain(domain) => domain.to_ascii_lowercase(),
        }
    }

    #[cfg(test)]
    fn from_host_str(host: &str) -> Self {
        match host.parse::<IpAddr>() {
            Ok(ip) => Self::Ip(ip),
            Err(_) => Self::Domain(Arc::from(host)),
        }
    }
}

impl fmt::Display for UdpTargetHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => fmt::Display::fmt(ip, f),
            Self::Domain(domain) => f.write_str(domain),
        }
    }
}

/// A parsed SOCKS5 UDP datagram carrying a typed host and `Bytes` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedSocks5Datagram {
    host: UdpTargetHost,
    port: u16,
    payload: Bytes,
}

impl ParsedSocks5Datagram {
    fn parse_slice(packet: &[u8]) -> Result<Self> {
        let (host, port, payload) = parse_socks5_udp_target(packet)?;
        // Backing `Bytes` with a uniquely-owned `Vec<u8>` lets `Vec::from(payload)`
        // at the `udp_relay` boundary reclaim the buffer without a second copy.
        Ok(Self {
            host,
            port,
            payload: Bytes::from(payload.to_vec()),
        })
    }

    #[cfg(test)]
    pub(super) fn from_parts(host: UdpTargetHost, port: u16, payload: Bytes) -> Self {
        Self {
            host,
            port,
            payload,
        }
    }

    pub(super) fn host(&self) -> &UdpTargetHost {
        &self.host
    }

    pub(super) fn port(&self) -> u16 {
        self.port
    }

    pub(super) fn payload(&self) -> &[u8] {
        &self.payload
    }

    fn into_parts(self) -> (UdpTargetHost, u16, Bytes) {
        (self.host, self.port, self.payload)
    }
}

fn parse_socks5_udp_target(packet: &[u8]) -> Result<(UdpTargetHost, u16, &[u8])> {
    if packet.len() < 4 {
        bail!("socks5 udp short");
    }
    if packet[2] != 0 {
        bail!("socks5 udp frag not supported");
    }
    let atyp = packet[3];
    let buf = &packet[4..];
    match atyp {
        0x01 => {
            if buf.len() < 6 {
                bail!("ipv4 short");
            }
            let ip = IpAddr::V4(Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]));
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok((UdpTargetHost::Ip(ip), port, &buf[6..]))
        }
        0x03 => {
            if buf.is_empty() {
                bail!("domain short");
            }
            let len = usize::from(buf[0]);
            if buf.len() < 1 + len + 2 {
                bail!("domain short");
            }
            let raw = &buf[1..1 + len];
            let host = match std::str::from_utf8(raw) {
                Ok(text) => match text.parse::<IpAddr>() {
                    Ok(ip) => UdpTargetHost::Ip(ip),
                    Err(_) => UdpTargetHost::Domain(Arc::from(text)),
                },
                Err(_) => UdpTargetHost::Domain(Arc::from(String::from_utf8_lossy(raw).as_ref())),
            };
            let port = u16::from_be_bytes([buf[1 + len], buf[2 + len]]);
            Ok((host, port, &buf[3 + len..]))
        }
        0x04 => {
            if buf.len() < 18 {
                bail!("ipv6 short");
            }
            let octets: [u8; 16] = buf[..16].try_into().expect("ipv6 slice length checked");
            let ip = IpAddr::V6(Ipv6Addr::from(octets));
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok((UdpTargetHost::Ip(ip), port, &buf[18..]))
        }
        _ => bail!("bad atyp {atyp}"),
    }
}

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
    pub(crate) proxy_target: Option<LocalProxyTarget>,
    pub(crate) group_choices: Vec<UdpGroupChoice>,
    pub(crate) dns: crate::runtime::ControlConnectionDnsDecision,
    pub(crate) pre_matching: bool,
    pub(crate) root_generation: u64,
    pub(crate) leaf_generation: u64,
    pub(crate) protocol: &'static str,
    pub(crate) resolved_at: Instant,
    pub(crate) transport_identity: Arc<UdpTransportIdentity>,
}

/// Cached route plus its pre-formatted `udp_relay` wire host so established
/// datagrams do not re-format `IpAddr` to `String` on every packet.
pub(super) struct TypedCachedRoute {
    route: CachedUdpRoute,
    wire_host: String,
}

impl TypedCachedRoute {
    pub(super) fn new(host: &UdpTargetHost, route: CachedUdpRoute) -> Self {
        let wire_host = compute_wire_host(host, route.proxy_target.as_ref(), &route.leaf.outbound);
        Self { route, wire_host }
    }

    pub(super) fn route(&self) -> &CachedUdpRoute {
        &self.route
    }

    #[cfg(test)]
    fn set_resolved_at_for_test(&mut self, resolved_at: Instant) {
        self.route.resolved_at = resolved_at;
    }

    fn wire_host(&self) -> &str {
        &self.wire_host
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

#[allow(clippy::too_many_arguments)]
fn open_socks5_udp_session(
    sock: &Arc<UdpSocket>,
    from: SocketAddr,
    host: String,
    port: u16,
    route: &CachedUdpRoute,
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
            smart_target_host: host,
            group_choices: route.group_choices.clone(),
            dns: route.dns.clone(),
            pre_matching: route.pre_matching,
        },
        conn_log.clone(),
        ctx.udp_session_idle_timeout,
        engine.dial_options(),
        None,
    )
}

pub(crate) const MAX_SESSIONS_PER_ASSOCIATE: usize = 256;
pub(crate) const MAX_ROUTE_CACHE_ENTRIES: usize = 512;

pub(super) fn push_reaper(reapers: &mut Vec<JoinHandle<()>>, reaper: JoinHandle<()>) {
    reapers.retain(|handle| !handle.is_finished());
    reapers.push(reaper);
}

fn reap_closed_session_nonblocking(
    sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
    reapers: &mut Vec<JoinHandle<()>>,
    key: &SessionKey,
) -> bool {
    if sessions.get(key).is_some_and(UdpSessionHandle::is_closed)
        && let Some(handle) = sessions.remove(key)
    {
        push_reaper(reapers, handle.begin_reap().spawn_reaper());
        return true;
    }
    false
}

fn reap_closed_sessions_at_capacity_nonblocking(
    sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
    opening: usize,
    reapers: &mut Vec<JoinHandle<()>>,
) -> bool {
    if sessions.len() + opening < MAX_SESSIONS_PER_ASSOCIATE {
        return true;
    }
    let closed = sessions
        .iter()
        .filter(|(_, handle)| handle.is_closed())
        .map(|(key, _)| key.clone())
        .collect::<Vec<_>>();
    for key in closed {
        if let Some(handle) = sessions.remove(&key) {
            push_reaper(reapers, handle.begin_reap().spawn_reaper());
        }
    }
    sessions.len() + opening < MAX_SESSIONS_PER_ASSOCIATE
}

#[derive(Default)]
pub(crate) struct AssociationRuntimeState {
    sessions: HashMap<SessionKey, UdpSessionHandle>,
    route_cache: HashMap<UdpDestination, TypedCachedRoute>,
    pending_policy_sweeps: HashSet<String>,
    opening: TypedOpeningSessions,
    resolving: PendingRouteResolutions,
    refreshing: PendingRouteRefreshes,
    reconciling: PendingPolicyReconciles,
    reapers: Vec<JoinHandle<()>>,
}

impl AssociationRuntimeState {
    fn dispatch_datagram(
        &mut self,
        sock: &Arc<UdpSocket>,
        from: SocketAddr,
        datagram: ParsedSocks5Datagram,
        ctx: &InboundCtx,
        engine: &Arc<PolicyEngine>,
        conn_log: &Arc<ConnectionLog>,
    ) {
        let (host, port, payload) = datagram.into_parts();
        let destination = (host, port);

        if self.resolving.contains(&destination) {
            if let Err(error) = self.resolving.queue(&destination, from, payload) {
                debug!(error = %error, "socks5 udp packet drop");
            }
            return;
        }

        if let Some(cached) = self.route_cache.get(&destination) {
            let route = cached.route();
            if let Some(root_generation) = engine.policy_generation_by_key(&route.policy_key) {
                let fresh = route.resolved_at.elapsed() < UDP_ROUTE_CACHE_TTL;
                if !fresh {
                    if !self.refreshing.contains(&destination) {
                        let existing = Some((
                            route.policy.clone(),
                            route.root_generation,
                            route.group_choices.clone(),
                            route.protocol,
                        ));
                        let protocol = route.protocol;
                        let task_ctx = ctx.clone();
                        let task_engine = Arc::clone(engine);
                        let task_host = destination.0.clone();
                        if let Err(error) = self.refreshing.spawn(destination.clone(), async move {
                            resolve_route_async(
                                task_ctx,
                                task_engine,
                                from,
                                task_host,
                                port,
                                protocol,
                                existing,
                            )
                            .await
                        }) {
                            debug!(error = %error, "defer socks5 udp background route refresh");
                        }
                    }
                } else if route.root_generation != root_generation {
                    self.maybe_spawn_leaf_revalidation(&destination, engine);
                }
                if !self.pending_policy_sweeps.is_empty() {
                    self.schedule_pending_policy_reconciles(engine);
                }
                self.dispatch_with_cached_route(
                    &destination,
                    from,
                    payload,
                    sock,
                    ctx,
                    engine,
                    conn_log,
                );
                return;
            }
        }

        // Cold cache miss (or cached policy no longer exists in engine): offload
        // async policy/DNS resolution and leaf resolution so other flows on this
        // association never stall.
        let protocol = self.route_cache.get(&destination).map_or_else(
            || classify_udp_protocol(&payload, port),
            |e| e.route().protocol,
        );
        let task_ctx = ctx.clone();
        let task_engine = Arc::clone(engine);
        let task_host = destination.0.clone();
        if let Err(error) = self
            .resolving
            .spawn(destination, from, payload, async move {
                resolve_route_async(task_ctx, task_engine, from, task_host, port, protocol, None)
                    .await
            })
        {
            debug!(error = %error, "socks5 udp packet drop");
        }
    }

    fn maybe_spawn_leaf_revalidation(
        &mut self,
        destination: &UdpDestination,
        engine: &Arc<PolicyEngine>,
    ) -> bool {
        let Some(cached) = self.route_cache.get(destination) else {
            return false;
        };
        let route = cached.route();
        let Some(root_generation) = engine.policy_generation_by_key(&route.policy_key) else {
            return false;
        };
        if route.root_generation == root_generation {
            return false;
        }
        if self.refreshing.contains(destination) {
            return true;
        }
        let policy = route.policy.clone();
        let policy_key = route.policy_key.clone();
        let expected_root_generation = route.root_generation;
        let group_choices = route.group_choices.clone();
        let task_engine = Arc::clone(engine);
        let task_host = destination.0.clone();
        if let Err(error) = self.refreshing.spawn(destination.clone(), async move {
            let host_str = task_host.to_string();
            let resolved = task_engine
                .revalidate_datagram_leaf(&policy, &host_str, &group_choices)
                .await?;
            let leaf_generation = task_engine
                .policy_generation(&resolved.leaf_name)
                .with_context(|| format!("unknown UDP leaf `{}`", resolved.leaf_name))?;
            let smart_target_host = resolved
                .smart_group
                .as_ref()
                .map(|_| task_host.smart_target_host());
            Ok(RouteResolutionOutcome::RevalidatedLeaf(Box::new(
                RevalidatedLeafResult::new(
                    policy_key,
                    expected_root_generation,
                    root_generation,
                    resolved.leaf_name,
                    resolved.leaf,
                    leaf_generation,
                    resolved.smart_group,
                    smart_target_host,
                    resolved.group_choices,
                ),
            )))
        }) {
            debug!(error = %error, "defer socks5 udp background leaf revalidation");
            return false;
        }
        true
    }

    fn apply_route_resolution_outcome(
        &mut self,
        destination: &UdpDestination,
        outcome: RouteResolutionOutcome,
        engine: &Arc<PolicyEngine>,
    ) -> bool {
        let mut sweep_association_sessions = false;
        match outcome {
            RouteResolutionOutcome::RefreshMetadata(metadata) => {
                if let Some(entry) = self.route_cache.get_mut(destination) {
                    metadata.apply_to(destination, entry);
                } else {
                    debug!("socks5 udp cached route evicted while refreshing");
                    return false;
                }
            }
            RouteResolutionOutcome::Install(entry) => {
                let new_policy_key = entry.route().policy_key.clone();
                if let Some(previous) = self.route_cache.get_mut(destination)
                    && previous.route().policy_key == new_policy_key
                    && previous.route().root_generation > entry.route().root_generation
                {
                    let route = entry.route;
                    previous.apply_refreshed_metadata(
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
                } else {
                    if let Some(previous) = self.route_cache.get(destination)
                        && previous.route().policy_key != new_policy_key
                    {
                        self.pending_policy_sweeps
                            .insert(previous.route().policy_key.clone());
                        sweep_association_sessions = true;
                    }
                    if !self.route_cache.contains_key(destination)
                        && self.route_cache.len() >= MAX_ROUTE_CACHE_ENTRIES
                    {
                        if let Some(evicted) = evict_oldest_typed_route(&mut self.route_cache) {
                            self.pending_policy_sweeps
                                .insert(evicted.route().policy_key.clone());
                        }
                        sweep_association_sessions = true;
                    }
                    self.route_cache.insert(destination.clone(), *entry);
                    self.pending_policy_sweeps.insert(new_policy_key);
                }
            }
            RouteResolutionOutcome::RevalidatedLeaf(revalidated) => {
                if let Some(entry) = self.route_cache.get_mut(destination) {
                    if let Some(policy_key) = revalidated.apply_to(destination, entry) {
                        self.pending_policy_sweeps.insert(policy_key);
                    }
                } else {
                    debug!("socks5 udp cached route evicted while revalidating");
                    return false;
                }
            }
        }

        if !self.pending_policy_sweeps.is_empty() {
            self.schedule_pending_policy_reconciles(engine);
        }
        if sweep_association_sessions {
            self.retire_unreferenced_sessions_nonblocking(None);
        }
        true
    }

    fn complete_resolution(
        &mut self,
        joined: Result<opening::CompletedRouteResolution, tokio::task::JoinError>,
        sock: &Arc<UdpSocket>,
        ctx: &InboundCtx,
        engine: &Arc<PolicyEngine>,
        conn_log: &Arc<ConnectionLog>,
    ) {
        let Some((destination, outcome, packets)) = self.resolving.take_completed(joined) else {
            return;
        };
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(error) => {
                debug!(
                    error = %error,
                    dropped = packets.len(),
                    "socks5 udp packet drop"
                );
                return;
            }
        };

        if !self.apply_route_resolution_outcome(&destination, outcome, engine) {
            return;
        }

        for (from, payload) in packets {
            self.dispatch_with_cached_route(
                &destination,
                from,
                payload,
                sock,
                ctx,
                engine,
                conn_log,
            );
        }
    }

    fn complete_refresh(
        &mut self,
        joined: Result<opening::CompletedRouteResolution, tokio::task::JoinError>,
        engine: &Arc<PolicyEngine>,
    ) {
        let Some((destination, outcome)) = self.refreshing.take_completed(joined) else {
            return;
        };
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(error) => {
                debug!(error = %error, "socks5 udp background route refresh failed");
                return;
            }
        };
        let _ = self.apply_route_resolution_outcome(&destination, outcome, engine);
    }

    fn complete_opening(
        &mut self,
        opened: Result<(SessionKey, Result<UdpSessionHandle>), tokio::task::JoinError>,
    ) {
        self.opening.complete(
            opened,
            &self.route_cache,
            &mut self.sessions,
            &mut self.reapers,
        );
    }

    fn complete_reconcile(
        &mut self,
        joined: Result<opening::CompletedPolicyReconcile, tokio::task::JoinError>,
        engine: &Arc<PolicyEngine>,
    ) {
        let Some(completed) = self.reconciling.take_completed(joined) else {
            return;
        };
        let (policy_key, target_generation, outcome) = completed.into_parts();
        let updates = match outcome {
            Ok(updates) => updates,
            Err(error) => {
                debug!(%policy_key, %error, "defer UDP policy session reconciliation");
                return;
            }
        };
        for update in updates {
            update.apply_if_matching(&policy_key, &mut self.route_cache);
        }
        let has_remaining_stale = self.route_cache.values().any(|entry| {
            entry.route().policy_key == policy_key
                && entry.route().root_generation != target_generation
        });
        if !has_remaining_stale
            && engine.policy_generation_by_key(&policy_key) == Some(target_generation)
        {
            self.retire_unreferenced_sessions_nonblocking(Some(&policy_key));
            self.pending_policy_sweeps.remove(&policy_key);
        } else if engine
            .policy_generation_by_key(&policy_key)
            .is_some_and(|current| current != target_generation)
        {
            self.schedule_pending_policy_reconciles(engine);
        }
    }

    fn schedule_pending_policy_reconciles(&mut self, engine: &Arc<PolicyEngine>) {
        let mut policy_keys = self
            .pending_policy_sweeps
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        policy_keys.sort_unstable();
        for policy_key in policy_keys {
            if self.reconciling.contains(&policy_key) {
                continue;
            }
            let has_routes = self
                .route_cache
                .values()
                .any(|entry| entry.route().policy_key == policy_key);
            if !has_routes {
                self.retire_unreferenced_sessions_nonblocking(Some(&policy_key));
                self.pending_policy_sweeps.remove(&policy_key);
                continue;
            }
            let Some(generation) = engine.policy_generation_by_key(&policy_key) else {
                debug!(%policy_key, "defer UDP policy session reconciliation: unknown policy key");
                continue;
            };
            let stale = self
                .route_cache
                .iter()
                .filter(|(_, entry)| {
                    entry.route().policy_key == policy_key
                        && entry.route().root_generation != generation
                })
                .map(|(dest, entry)| {
                    let route = entry.route();
                    (
                        dest.clone(),
                        route.policy.clone(),
                        route.root_generation,
                        route.group_choices.clone(),
                    )
                })
                .collect::<Vec<_>>();
            if stale.is_empty() {
                self.retire_unreferenced_sessions_nonblocking(Some(&policy_key));
                self.pending_policy_sweeps.remove(&policy_key);
                continue;
            }
            let task_engine = Arc::clone(engine);
            self.reconciling.spawn(
                policy_key,
                generation,
                revalidate_policy_routes_async(task_engine, generation, stale),
            );
        }
    }

    fn retire_unreferenced_sessions_nonblocking(&mut self, policy_key: Option<&str>) {
        let referenced = self
            .route_cache
            .values()
            .filter(|entry| policy_key.is_none_or(|key| entry.route().policy_key == key))
            .map(|entry| {
                let route = entry.route();
                (route.protocol, route.transport_identity.as_ref())
            })
            .collect::<HashSet<_>>();
        let stale = self
            .sessions
            .keys()
            .filter(|key| {
                policy_key.is_none_or(|pk| key.transport.policy_key == pk)
                    && !referenced.contains(&(key.protocol, key.transport.as_ref()))
            })
            .cloned()
            .collect::<Vec<_>>();
        for key in stale {
            if let Some(handle) = self.sessions.remove(&key) {
                push_reaper(&mut self.reapers, handle.begin_abort().spawn_reaper());
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_with_cached_route(
        &mut self,
        destination: &UdpDestination,
        from: SocketAddr,
        payload: Bytes,
        sock: &Arc<UdpSocket>,
        ctx: &InboundCtx,
        engine: &Arc<PolicyEngine>,
        conn_log: &Arc<ConnectionLog>,
    ) {
        let Some(entry) = self.route_cache.get(destination) else {
            return;
        };
        let route = entry.route();
        let port = destination.1;
        let key = udp_session_key(from, route);
        let wire_host = entry.wire_host().to_owned();

        if let Some(handle) = active_udp_session(&self.sessions, &key) {
            match handle.try_send(wire_host, port, Vec::from(payload)) {
                Ok(true) => {}
                Ok(false) => {
                    debug!(
                        %from,
                        host = %destination.0,
                        port,
                        "dropping SOCKS5 UDP packet because the session queue is full"
                    );
                }
                Err(error) => debug!(error = %error, "socks5 udp packet drop"),
            }
            return;
        }
        if self.opening.contains(&key) {
            if let Err(error) = self
                .opening
                .queue(&key, QueuedDatagram::new(wire_host, port, payload))
            {
                debug!(error = %error, "socks5 udp packet drop");
            }
            return;
        }
        if let Outbound::Reject(reject) = &route.leaf.outbound {
            debug!(%from, host = %destination.0, port, %reject, "socks5 udp packet drop");
            return;
        }

        // Only the current key is checked on the hot path; closed sessions are
        // retired non-blockingly via `self.reapers` so a slow reaper never
        // stalls other flows on this association.
        reap_closed_session_nonblocking(&mut self.sessions, &mut self.reapers, &key);
        if !reap_closed_sessions_at_capacity_nonblocking(
            &mut self.sessions,
            self.opening.len(),
            &mut self.reapers,
        ) {
            debug!(
                %from,
                host = %destination.0,
                port,
                "socks5 udp packet drop: too many UDP sessions for this association"
            );
            return;
        }

        let open = open_socks5_udp_session(
            sock,
            from,
            destination.0.to_string(),
            port,
            route,
            ctx,
            engine,
            conn_log,
        );
        self.opening
            .spawn(key, QueuedDatagram::new(wire_host, port, payload), open);
    }

    fn has_background_work(&self) -> bool {
        !self.opening.is_empty()
            || !self.resolving.is_empty()
            || !self.refreshing.is_empty()
            || !self.reconciling.is_empty()
    }

    async fn step_background(
        &mut self,
        sock: &Arc<UdpSocket>,
        ctx: &InboundCtx,
        engine: &Arc<PolicyEngine>,
        conn_log: &Arc<ConnectionLog>,
    ) {
        tokio::select! {
            opened = self.opening.join_next(), if !self.opening.is_empty() => {
                self.complete_opening(opened);
            }
            resolved = self.resolving.join_next(), if !self.resolving.is_empty() => {
                self.complete_resolution(resolved, sock, ctx, engine, conn_log);
            }
            refreshed = self.refreshing.join_next(), if !self.refreshing.is_empty() => {
                self.complete_refresh(refreshed, engine);
            }
            reconciled = self.reconciling.join_next(), if !self.reconciling.is_empty() => {
                self.complete_reconcile(reconciled, engine);
            }
        }
    }

    pub(crate) async fn shutdown(self) {
        let Self {
            mut sessions,
            opening,
            resolving,
            refreshing,
            reconciling,
            mut reapers,
            ..
        } = self;
        // Dropping the JoinSets aborts unfinished resolutions, background
        // refreshes, reconciliations, and session opens immediately; any
        // finished but unclaimed handle reaps its own session on drop.
        drop(resolving);
        drop(refreshing);
        drop(reconciling);
        drop(opening);
        // Start every bounded reaper before awaiting any of them so a full
        // association retires concurrently under a single grace window.
        reapers.extend(
            sessions
                .drain()
                .map(|(_, handle)| handle.begin_abort().spawn_reaper()),
        );
        for reaper in reapers {
            let _ = reaper.await;
        }
    }
}

#[cfg(test)]
impl AssociationRuntimeState {
    pub(crate) fn dispatch_encoded_datagram_for_test(
        &mut self,
        sock: &Arc<UdpSocket>,
        packet: &[u8],
        from: SocketAddr,
        ctx: &InboundCtx,
        engine: &Arc<PolicyEngine>,
        conn_log: &Arc<ConnectionLog>,
    ) -> Result<()> {
        let datagram = ParsedSocks5Datagram::parse_slice(packet)?;
        self.dispatch_datagram(sock, from, datagram, ctx, engine, conn_log);
        Ok(())
    }

    pub(crate) async fn drain_background_for_test(
        &mut self,
        sock: &Arc<UdpSocket>,
        ctx: &InboundCtx,
        engine: &Arc<PolicyEngine>,
        conn_log: &Arc<ConnectionLog>,
    ) {
        while self.has_background_work() {
            self.step_background(sock, ctx, engine, conn_log).await;
        }
    }

    async fn drain_refresh_and_reconcile_for_test(&mut self, engine: &Arc<PolicyEngine>) {
        while !self.refreshing.is_empty() || !self.reconciling.is_empty() {
            tokio::select! {
                refreshed = self.refreshing.join_next(), if !self.refreshing.is_empty() => {
                    self.complete_refresh(refreshed, engine);
                }
                reconciled = self.reconciling.join_next(), if !self.reconciling.is_empty() => {
                    self.complete_reconcile(reconciled, engine);
                }
            }
        }
    }

    pub(crate) async fn revalidate_cached_route_for_test(
        &mut self,
        host: &str,
        port: u16,
        engine: &Arc<PolicyEngine>,
    ) -> bool {
        let destination = (UdpTargetHost::from_host_str(host), port);
        let spawned = self.maybe_spawn_leaf_revalidation(&destination, engine);
        self.drain_refresh_and_reconcile_for_test(engine).await;
        spawned
    }

    pub(crate) async fn reconcile_policies_for_test(
        &mut self,
        engine: &Arc<PolicyEngine>,
        policy_keys: impl IntoIterator<Item = String>,
    ) {
        self.pending_policy_sweeps.extend(policy_keys);
        self.schedule_pending_policy_reconciles(engine);
        self.drain_refresh_and_reconcile_for_test(engine).await;
    }

    pub(crate) async fn install_route_for_test(
        &mut self,
        engine: &Arc<PolicyEngine>,
        host: &str,
        port: u16,
        route: CachedUdpRoute,
    ) {
        let destination = (UdpTargetHost::from_host_str(host), port);
        let entry = TypedCachedRoute::new(&destination.0, route);
        let _ = self.apply_route_resolution_outcome(
            &destination,
            RouteResolutionOutcome::Install(Box::new(entry)),
            engine,
        );
        self.drain_refresh_and_reconcile_for_test(engine).await;
    }

    pub(crate) fn retire_unreferenced_sessions_for_test(&mut self, policy_key: Option<&str>) {
        self.retire_unreferenced_sessions_nonblocking(policy_key);
    }

    pub(crate) fn reap_closed_session_for_test(&mut self, key: &SessionKey) -> bool {
        reap_closed_session_nonblocking(&mut self.sessions, &mut self.reapers, key)
    }

    pub(crate) fn reap_closed_at_capacity_for_test(&mut self) -> bool {
        reap_closed_sessions_at_capacity_nonblocking(
            &mut self.sessions,
            self.opening.len(),
            &mut self.reapers,
        )
    }

    pub(crate) fn insert_cached_route_for_test(
        &mut self,
        host: &str,
        port: u16,
        route: CachedUdpRoute,
    ) {
        let destination = (UdpTargetHost::from_host_str(host), port);
        let entry = TypedCachedRoute::new(&destination.0, route);
        self.route_cache.insert(destination, entry);
    }

    pub(crate) fn cached_route_for_test(&self, host: &str, port: u16) -> Option<&CachedUdpRoute> {
        let destination = (UdpTargetHost::from_host_str(host), port);
        self.route_cache
            .get(&destination)
            .map(TypedCachedRoute::route)
    }

    pub(crate) fn expire_cached_route_for_test(&mut self, host: &str, port: u16, age: Duration) {
        let destination = (UdpTargetHost::from_host_str(host), port);
        if let Some(entry) = self.route_cache.get_mut(&destination) {
            entry.set_resolved_at_for_test(Instant::now() - age);
        }
    }

    pub(crate) fn route_cache_len_for_test(&self) -> usize {
        self.route_cache.len()
    }

    pub(crate) fn route_cache_has_policy_for_test(&self, policy: &str) -> bool {
        self.route_cache
            .values()
            .any(|entry| entry.route().policy == policy)
    }

    pub(crate) fn insert_session_for_test(&mut self, key: SessionKey, handle: UdpSessionHandle) {
        self.sessions.insert(key, handle);
    }

    pub(crate) fn contains_session_for_test(&self, key: &SessionKey) -> bool {
        self.sessions.contains_key(key)
    }

    pub(crate) fn active_session_for_test(&self, key: &SessionKey) -> Option<&UdpSessionHandle> {
        active_udp_session(&self.sessions, key)
    }

    pub(crate) fn session_is_closed_for_test(&self, key: &SessionKey) -> bool {
        self.sessions
            .get(key)
            .is_some_and(UdpSessionHandle::is_closed)
    }

    pub(crate) fn session_count_for_test(&self) -> usize {
        self.sessions.len()
    }

    pub(crate) fn pending_policy_sweeps_for_test(&self) -> &HashSet<String> {
        &self.pending_policy_sweeps
    }

    pub(crate) fn spawn_opening_for_test<F>(
        &mut self,
        key: SessionKey,
        host: String,
        port: u16,
        payload: Vec<u8>,
        open: F,
    ) where
        F: Future<Output = Result<UdpSessionHandle>> + Send + 'static,
    {
        self.opening.spawn(
            key,
            QueuedDatagram::new(host, port, Bytes::from(payload)),
            open,
        );
    }

    pub(crate) fn queue_opening_for_test(
        &mut self,
        key: &SessionKey,
        host: String,
        port: u16,
        payload: Vec<u8>,
    ) -> Result<()> {
        self.opening
            .queue(key, QueuedDatagram::new(host, port, Bytes::from(payload)))
    }

    pub(crate) fn is_opening_for_test(&self, key: &SessionKey) -> bool {
        self.opening.contains(key)
    }

    pub(crate) fn opening_len_for_test(&self) -> usize {
        self.opening.len()
    }

    pub(crate) async fn step_opening_for_test(&mut self) {
        let opened = self.opening.join_next().await;
        self.complete_opening(opened);
    }

    pub(crate) fn has_background_work_for_test(&self) -> bool {
        self.has_background_work()
    }
}

fn evict_oldest_typed_route(
    route_cache: &mut HashMap<UdpDestination, TypedCachedRoute>,
) -> Option<TypedCachedRoute> {
    let oldest = route_cache
        .iter()
        .min_by_key(|(_, entry)| entry.route().resolved_at)
        .map(|(destination, _)| destination.clone())?;
    route_cache.remove(&oldest)
}

fn sync_hello_timer(
    timer: &mut Option<(Instant, Pin<Box<tokio::time::Sleep>>)>,
    next_expiry: Option<Instant>,
) {
    match next_expiry {
        None => {
            *timer = None;
        }
        Some(deadline) => {
            if timer.as_ref().is_some_and(|(armed, _)| *armed == deadline) {
                return;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let target = tokio::time::Instant::now() + remaining;
            match timer {
                Some((armed, sleep)) => {
                    *armed = deadline;
                    sleep.as_mut().reset(target);
                }
                None => {
                    *timer = Some((deadline, Box::pin(tokio::time::sleep_until(target))));
                }
            }
        }
    }
}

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
    let mut state = AssociationRuntimeState::default();
    let mut quic_hellos = quic_hello::QuicHelloGate::default();
    let mut hello_timer: Option<(Instant, Pin<Box<tokio::time::Sleep>>)> = None;

    loop {
        sync_hello_timer(&mut hello_timer, quic_hellos.next_expiry());
        tokio::select! {
            r = control.read(&mut ctrl_buf) => {
                if matches!(r, Ok(0) | Err(_)) {
                    debug!(%peer, "socks5 udp control closed");
                    break;
                }
            }
            _ = state.step_background(&sock, &ctx, &engine, &conn_log), if state.has_background_work() => {}
            _ = async {
                hello_timer
                    .as_mut()
                    .expect("hello timer armed")
                    .1
                    .as_mut()
                    .await;
            }, if hello_timer.is_some() => {
                for (from, datagram) in quic_hellos.flush_expired() {
                    ctx.activity.mark();
                    state.dispatch_datagram(&sock, from, datagram, &ctx, &engine, &conn_log);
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
                ctx.activity.mark();
                let datagram = match ParsedSocks5Datagram::parse_slice(&buf[..n]) {
                    Ok(datagram) => datagram,
                    Err(error) => {
                        debug!(error = %error, "socks5 udp packet drop");
                        continue;
                    }
                };
                for (datagram_from, datagram) in quic_hellos.admit(&ctx.http_inspect, from, datagram)
                {
                    state.dispatch_datagram(&sock, datagram_from, datagram, &ctx, &engine, &conn_log);
                }
            }
        }
    }

    state.shutdown().await;
    Ok(())
}

fn active_udp_session<'a>(
    sessions: &'a HashMap<SessionKey, UdpSessionHandle>,
    key: &SessionKey,
) -> Option<&'a UdpSessionHandle> {
    sessions.get(key).filter(|handle| !handle.is_closed())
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

pub(crate) fn udp_session_key(from: SocketAddr, route: &CachedUdpRoute) -> SessionKey {
    SessionKey {
        client: from,
        protocol: route.protocol,
        transport: Arc::clone(&route.transport_identity),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::snapshot::{RuntimeStores, load_snapshot};
    use crate::runtime::udp_relay::{encode_socks5_udp, parse_socks5_udp};
    use std::path::PathBuf;
    use tokio::sync::{mpsc, oneshot};

    struct TestInboundEnv {
        root: PathBuf,
        stores: RuntimeStores,
        engine: Arc<PolicyEngine>,
        ctx: InboundCtx,
        conn_log: Arc<ConnectionLog>,
        sock: Arc<UdpSocket>,
        from: SocketAddr,
    }

    impl TestInboundEnv {
        async fn load(prefix: &str, profile_body: &str) -> Self {
            let root = std::env::temp_dir().join(format!("{prefix}-{:x}", rand::random::<u64>()));
            let directories = crate::runtime::RuntimeDirectories {
                cache_dir: root.join("cache"),
                state_dir: root.join("state"),
                runtime_dir: root.join("run"),
            };
            directories.prepare().unwrap();
            let profile = root.join("profile.conf");
            std::fs::write(&profile, profile_body).unwrap();
            let stores = RuntimeStores::open(&profile, &directories.state_dir).await;
            let snapshot = load_snapshot(
                &profile,
                Vec::new(),
                &stores,
                &directories,
                crate::runtime::snapshot::StartupSnapshotOptions::new(
                    &Default::default(),
                    &crate::runtime::listen::ListenerSecurityConfig::new(Default::default(), false),
                    &crate::runtime::stats::RuntimeMetrics::new(),
                ),
            )
            .await
            .unwrap();
            let conn_log = ConnectionLog::new(16);
            let (activity, _idle) = crate::runtime::inbound::ConnectionActivity::channel();
            let ctx = InboundCtx {
                router: Arc::clone(&snapshot.router),
                general: Arc::clone(&snapshot.general),
                dns: Arc::clone(&snapshot.dns),
                geoip: Arc::clone(&snapshot.geoip),
                proxy_auth: None,
                in_port: 0,
                activity,
                udp_session_idle_timeout: Duration::from_secs(30),
                http_inspect: Arc::clone(&snapshot.http_inspect),
                http_capture: conn_log.http_capture(),
                process: crate::runtime::process::ProcessMetadata::default(),
            };
            let sock = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
            Self {
                root,
                stores,
                engine: Arc::clone(&snapshot.engine),
                ctx,
                conn_log,
                sock,
                from: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41_000),
            }
        }

        fn dispatch(
            &self,
            state: &mut AssociationRuntimeState,
            host: &str,
            port: u16,
            payload: &[u8],
        ) {
            let packet = encode_socks5_udp(host, port, payload).unwrap();
            state
                .dispatch_encoded_datagram_for_test(
                    &self.sock,
                    &packet,
                    self.from,
                    &self.ctx,
                    &self.engine,
                    &self.conn_log,
                )
                .unwrap();
        }

        async fn drain(&self, state: &mut AssociationRuntimeState) {
            state
                .drain_background_for_test(&self.sock, &self.ctx, &self.engine, &self.conn_log)
                .await;
        }

        async fn cleanup(self) {
            self.stores.fake_ip.prepare_retirement().await.commit();
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn parse_dns_question(query: &[u8]) -> Option<(String, u16, usize)> {
        if query.len() < 12 {
            return None;
        }
        let mut cursor = 12;
        let mut labels = Vec::new();
        while cursor < query.len() {
            let label_len = usize::from(query[cursor]);
            cursor += 1;
            if label_len == 0 {
                break;
            }
            if cursor + label_len > query.len() {
                return None;
            }
            labels.push(std::str::from_utf8(&query[cursor..cursor + label_len]).ok()?);
            cursor += label_len;
        }
        if cursor + 4 > query.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([query[cursor], query[cursor + 1]]);
        Some((labels.join("."), qtype, cursor + 4))
    }

    fn build_dns_reply(query: &[u8], answer_ipv4: Option<[u8; 4]>) -> Option<Vec<u8>> {
        let (_, qtype, question_end) = parse_dns_question(query)?;
        let mut reply = Vec::with_capacity(question_end + 16);
        reply.extend_from_slice(&query[..question_end]);
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[4..6].copy_from_slice(&1u16.to_be_bytes());
        reply[6..8].copy_from_slice(&0u16.to_be_bytes());
        reply[8..12].copy_from_slice(&[0; 4]);
        if qtype == 1
            && let Some(octets) = answer_ipv4
        {
            reply[6..8].copy_from_slice(&1u16.to_be_bytes());
            reply.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
            reply.extend_from_slice(&60u32.to_be_bytes());
            reply.extend_from_slice(&4u16.to_be_bytes());
            reply.extend_from_slice(&octets);
        }
        Some(reply)
    }

    async fn spawn_ss_none_sink() -> (u16, mpsc::UnboundedReceiver<Vec<u8>>, JoinHandle<()>) {
        let sock = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let port = sock.local_addr().unwrap().port();
        let (tx, rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, _)) = sock.recv_from(&mut buf).await {
                let mut framed = Vec::with_capacity(3 + n);
                framed.extend_from_slice(&[0, 0, 0]);
                framed.extend_from_slice(&buf[..n]);
                if let Ok((_, _, payload)) = parse_socks5_udp(&framed) {
                    let _ = tx.send(payload.to_vec());
                }
            }
        });
        (port, rx, task)
    }

    #[test]
    fn parse_socks5_udp_target_handles_ipv4_ipv6_domain_and_invalid_frames() {
        let v4 = encode_socks5_udp("192.0.2.42", 5353, b"v4-body").unwrap();
        let parsed_v4 = ParsedSocks5Datagram::parse_slice(&v4).unwrap();
        assert_eq!(
            parsed_v4.host(),
            &UdpTargetHost::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)))
        );
        assert_eq!(parsed_v4.port(), 5353);
        assert_eq!(parsed_v4.payload(), b"v4-body");
        assert_eq!(parsed_v4.host().with_str(str::to_owned), "192.0.2.42");

        let v6 = encode_socks5_udp("2001:db8::42", 443, b"v6-body").unwrap();
        let parsed_v6 = ParsedSocks5Datagram::parse_slice(&v6).unwrap();
        assert_eq!(
            parsed_v6.host(),
            &UdpTargetHost::Ip(IpAddr::V6("2001:db8::42".parse().unwrap()))
        );
        assert_eq!(parsed_v6.port(), 443);
        assert_eq!(parsed_v6.payload(), b"v6-body");
        assert_eq!(parsed_v6.host().with_str(str::to_owned), "2001:db8::42");

        let domain = encode_socks5_udp("api.example.test", 8443, b"dom-body").unwrap();
        let parsed_dom = ParsedSocks5Datagram::parse_slice(&domain).unwrap();
        assert_eq!(
            parsed_dom.host(),
            &UdpTargetHost::Domain(Arc::from("api.example.test"))
        );
        assert_eq!(parsed_dom.port(), 8443);
        assert_eq!(parsed_dom.payload(), b"dom-body");

        // Reject short, fragmented, and bad ATYP frames.
        assert!(ParsedSocks5Datagram::parse_slice(&[0, 0, 0]).is_err());
        assert!(ParsedSocks5Datagram::parse_slice(&[0, 0, 1, 1, 192, 0, 2, 1, 0, 53]).is_err());
        assert!(ParsedSocks5Datagram::parse_slice(&[0, 0, 0, 9, 0, 0]).is_err());
    }

    #[tokio::test]
    async fn slow_dns_policy_resolution_does_not_block_established_destination_and_cancels_cleanly()
    {
        tokio::time::timeout(Duration::from_secs(5), async {
            let dns_sock = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
            let dns_port = dns_sock.local_addr().unwrap().port();
            let (slow_seen_tx, slow_seen_rx) = oneshot::channel::<()>();
            let (release_slow_tx, mut release_slow_rx) = oneshot::channel::<()>();
            let (cancel_seen_tx, cancel_seen_rx) = oneshot::channel::<()>();
            let dns_task = tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let mut slow_seen_tx = Some(slow_seen_tx);
                let mut cancel_seen_tx = Some(cancel_seen_tx);
                let mut held_slow: Vec<(Vec<u8>, SocketAddr)> = Vec::new();
                let mut released = false;

                loop {
                    tokio::select! {
                        _ = &mut release_slow_rx, if !released => {
                            released = true;
                            for (query, peer) in held_slow.drain(..) {
                                if let Some(reply) = build_dns_reply(&query, Some([127, 0, 0, 1])) {
                                    let _ = dns_sock.send_to(&reply, peer).await;
                                }
                            }
                        }
                        recv = dns_sock.recv_from(&mut buf) => {
                            let Ok((n, peer)) = recv else { break; };
                            let query = buf[..n].to_vec();
                            let name = parse_dns_question(&query).map(|q| q.0).unwrap_or_default();
                            if name.eq_ignore_ascii_case("slow.example.test") {
                                if let Some(tx) = slow_seen_tx.take() {
                                    let _ = tx.send(());
                                }
                                if released {
                                    if let Some(reply) = build_dns_reply(&query, Some([127, 0, 0, 1])) {
                                        let _ = dns_sock.send_to(&reply, peer).await;
                                    }
                                } else {
                                    held_slow.push((query, peer));
                                }
                            } else if name.eq_ignore_ascii_case("cancel.example.test") {
                                if let Some(tx) = cancel_seen_tx.take() {
                                    let _ = tx.send(());
                                }
                            } else if let Some(reply) = build_dns_reply(&query, Some([192, 0, 2, 1])) {
                                let _ = dns_sock.send_to(&reply, peer).await;
                            }
                        }
                    }
                }
            });

            let echo_b = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
            let echo_b_port = echo_b.local_addr().unwrap().port();
            let echo_b_task = tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok((n, peer)) = echo_b.recv_from(&mut buf).await {
                    let _ = echo_b.send_to(&buf[..n], peer).await;
                }
            });

            let echo_a = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
            let echo_a_port = echo_a.local_addr().unwrap().port();
            let (a_tx, mut a_rx) = mpsc::channel::<Vec<u8>>(8);
            let echo_a_task = tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok((n, peer)) = echo_a.recv_from(&mut buf).await {
                    let _ = a_tx.send(buf[..n].to_vec()).await;
                    let _ = echo_a.send_to(&buf[..n], peer).await;
                }
            });

            let env = TestInboundEnv::load(
                "spike-socks5-udp-async-dns",
                &format!(
                    "[General]\ndns-server = 127.0.0.1:{dns_port}\n\
                     [Rule]\nIP-CIDR,192.0.2.0/24,DIRECT\nFINAL,DIRECT\n"
                ),
            )
            .await;
            let association = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
            let association_addr = association.local_addr().unwrap();
            let client = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
            let (control, control_client) = tokio::io::duplex(64);
            let relay = tokio::spawn(run_socks5_udp_associate(
                control,
                client.local_addr().unwrap(),
                0,
                association,
                env.ctx.clone(),
                Arc::clone(&env.engine),
                Arc::clone(&env.conn_log),
            ));

            let send_and_expect_echo_b = |payload: &'static [u8]| {
                let client = &client;
                async move {
                    client
                        .send_to(
                            &encode_socks5_udp("127.0.0.1", echo_b_port, payload).unwrap(),
                            association_addr,
                        )
                        .await
                        .unwrap();
                    let mut reply = [0u8; 2048];
                    let length =
                        tokio::time::timeout(Duration::from_millis(500), client.recv(&mut reply))
                            .await
                            .expect("established destination B blocked behind slow DNS for A")
                            .unwrap();
                    let (host, port, echoed) = parse_socks5_udp(&reply[..length]).unwrap();
                    assert_eq!(
                        (host.as_str(), port, echoed),
                        ("127.0.0.1", echo_b_port, payload)
                    );
                }
            };

            send_and_expect_echo_b(b"b-before").await;
            client
                .send_to(
                    &encode_socks5_udp("slow.example.test", echo_a_port, b"a-first").unwrap(),
                    association_addr,
                )
                .await
                .unwrap();
            slow_seen_rx.await.unwrap();
            client
                .send_to(
                    &encode_socks5_udp("slow.example.test", echo_a_port, b"a-second").unwrap(),
                    association_addr,
                )
                .await
                .unwrap();
            send_and_expect_echo_b(b"b-during-1").await;
            send_and_expect_echo_b(b"b-during-2").await;

            release_slow_tx.send(()).unwrap();
            assert_eq!(a_rx.recv().await.unwrap(), b"a-first");
            assert_eq!(a_rx.recv().await.unwrap(), b"a-second");
            let mut reply = [0u8; 2048];
            for _ in 0..2 {
                let _ = client.recv(&mut reply).await.unwrap();
            }

            client
                .send_to(
                    &encode_socks5_udp("cancel.example.test", 53, b"cancel-me").unwrap(),
                    association_addr,
                )
                .await
                .unwrap();
            cancel_seen_rx.await.unwrap();

            drop(control_client);
            tokio::time::timeout(Duration::from_secs(2), relay)
                .await
                .expect("association did not cancel stalled resolution on control close")
                .unwrap()
                .unwrap();

            dns_task.abort();
            echo_a_task.abort();
            echo_b_task.abort();
            env.cleanup().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn expired_route_forwards_burst_without_stall_while_refreshing_in_background() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let dns_sock = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
            let dns_port = dns_sock.local_addr().unwrap().port();
            let (refresh_seen_tx, refresh_seen_rx) = oneshot::channel::<()>();
            let (release_refresh_tx, mut release_refresh_rx) = oneshot::channel::<()>();
            let (switch_seen_tx, switch_seen_rx) = oneshot::channel::<()>();
            let (release_switch_tx, mut release_switch_rx) = oneshot::channel::<()>();
            let dns_task = tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let mut seen = [Some(refresh_seen_tx), Some(switch_seen_tx)];
                let mut held: [Vec<(Vec<u8>, SocketAddr)>; 2] = [Vec::new(), Vec::new()];
                let mut released = [false, false];
                let mut stage: usize = 0;
                let answers = [[192, 0, 2, 42], [198, 51, 100, 42]];
                let reply = |q: &[u8], ip: Option<[u8; 4]>| build_dns_reply(q, ip);

                loop {
                    tokio::select! {
                        _ = &mut release_refresh_rx, if !released[0] => {
                            released[0] = true;
                            for (q, peer) in held[0].drain(..) {
                                if let Some(r) = reply(&q, Some(answers[0])) { let _ = dns_sock.send_to(&r, peer).await; }
                            }
                        }
                        _ = &mut release_switch_rx, if !released[1] => {
                            released[1] = true;
                            for (q, peer) in held[1].drain(..) {
                                if let Some(r) = reply(&q, Some(answers[1])) { let _ = dns_sock.send_to(&r, peer).await; }
                            }
                        }
                        recv = dns_sock.recv_from(&mut buf) => {
                            let Ok((n, peer)) = recv else { break; };
                            let query = buf[..n].to_vec();
                            let Some((name, qtype, _)) = parse_dns_question(&query) else { continue; };
                            if !name.eq_ignore_ascii_case("refresh.example.test") || qtype != 1 {
                                if let Some(r) = reply(&query, (qtype == 1).then_some([203, 0, 113, 1])) {
                                    let _ = dns_sock.send_to(&r, peer).await;
                                }
                                continue;
                            }
                            if stage == 0 {
                                stage = 1;
                                if let Some(r) = reply(&query, Some([203, 0, 113, 1])) {
                                    let _ = dns_sock.send_to(&r, peer).await;
                                }
                                continue;
                            }
                            let slot = (stage - 1).min(1);
                            stage = 2;
                            if let Some(tx) = seen[slot].take() { let _ = tx.send(()); }
                            if released[slot] {
                                if let Some(r) = reply(&query, Some(answers[slot])) {
                                    let _ = dns_sock.send_to(&r, peer).await;
                                }
                            } else {
                                held[slot].push((query, peer));
                            }
                        }
                    }
                }
            });

            let (relay_a_port, mut relay_a_rx, relay_a_task) = spawn_ss_none_sink().await;
            let (relay_b_port, mut relay_b_rx, relay_b_task) = spawn_ss_none_sink().await;
            let env = TestInboundEnv::load(
                "spike-socks5-udp-swr",
                &format!(
                    "[General]\ndns-server = 127.0.0.1:{dns_port}\n\
                     [Proxy]\n\
                     RelayA = ss, 127.0.0.1, {relay_a_port}, encrypt-method=none, password=mock-secret, udp-relay=true\n\
                     RelayB = ss, 127.0.0.1, {relay_b_port}, encrypt-method=none, password=mock-secret, udp-relay=true\n\
                     [Rule]\nIP-CIDR,192.0.2.0/24,RelayA\nIP-CIDR,198.51.100.0/24,RelayB\nFINAL,RelayA\n"
                ),
            )
            .await;
            let mut state = AssociationRuntimeState::default();

            // 1. Establish the flow on RelayA via FINAL.
            env.dispatch(&mut state, "refresh.example.test", 443, &0u32.to_be_bytes());
            env.drain(&mut state).await;
            assert_eq!(relay_a_rx.recv().await.unwrap(), 0u32.to_be_bytes());
            assert_eq!(state.cached_route_for_test("refresh.example.test", 443).unwrap().rule, "FINAL#2");

            // 2. Expire TTL and flush DNS so background refresh stalls on DNS.
            //    Send 40 packets (> 32 > OPENING_QUEUE_MAX = 16) during the delay and
            //    verify every packet forwards immediately in order with zero drops.
            env.ctx.dns.flush().await.unwrap();
            state.expire_cached_route_for_test("refresh.example.test", 443, UDP_ROUTE_CACHE_TTL + Duration::from_secs(1));
            let expired_at = state.cached_route_for_test("refresh.example.test", 443).unwrap().resolved_at;
            let mut refresh_seen_rx = Some(refresh_seen_rx);
            for seq in 1..=40u32 {
                env.dispatch(&mut state, "refresh.example.test", 443, &seq.to_be_bytes());
                if let Some(rx) = refresh_seen_rx.take() {
                    rx.await.unwrap();
                }
                let received = tokio::time::timeout(Duration::from_millis(500), relay_a_rx.recv())
                    .await
                    .expect("established flow stalled behind TTL refresh")
                    .unwrap();
                assert_eq!(received, seq.to_be_bytes());
            }
            assert!(state.resolving.is_empty());
            assert_eq!(state.refreshing.len(), 1);

            // 3. Release DNS refresh -> RefreshMetadata updates `resolved_at` and rule.
            release_refresh_tx.send(()).unwrap();
            env.drain(&mut state).await;
            let refreshed = state.cached_route_for_test("refresh.example.test", 443).unwrap();
            assert!(refreshed.resolved_at > expired_at && refreshed.resolved_at.elapsed() < UDP_ROUTE_CACHE_TTL);
            assert_eq!(refreshed.rule, "IP-CIDR#0");
            assert_eq!(state.session_count_for_test(), 1);

            // 4. Expire again and change DNS to match RelayB -> Install switches cleanly.
            env.ctx.dns.flush().await.unwrap();
            state.expire_cached_route_for_test("refresh.example.test", 443, UDP_ROUTE_CACHE_TTL + Duration::from_secs(1));
            env.dispatch(&mut state, "refresh.example.test", 443, &41u32.to_be_bytes());
            switch_seen_rx.await.unwrap();
            assert_eq!(relay_a_rx.recv().await.unwrap(), 41u32.to_be_bytes());

            release_switch_tx.send(()).unwrap();
            env.drain(&mut state).await;
            assert_eq!(state.cached_route_for_test("refresh.example.test", 443).unwrap().leaf_name, "RelayB");
            assert_eq!(state.session_count_for_test(), 0);

            env.dispatch(&mut state, "refresh.example.test", 443, &42u32.to_be_bytes());
            env.drain(&mut state).await;
            assert_eq!(relay_b_rx.recv().await.unwrap(), 42u32.to_be_bytes());

            state.shutdown().await;
            dns_task.abort();
            relay_a_task.abort();
            relay_b_task.abort();
            env.cleanup().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn generation_stale_route_forwards_without_stall_while_revalidating_leaf() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (relay_a_port, mut relay_a_rx, relay_a_task) = spawn_ss_none_sink().await;
            let (relay_b_port, mut relay_b_rx, relay_b_task) = spawn_ss_none_sink().await;
            let env = TestInboundEnv::load(
                "spike-socks5-udp-gen-swr",
                &format!(
                    "[Proxy]\n\
                     RelayA = ss, 127.0.0.1, {relay_a_port}, encrypt-method=none, password=mock-secret, udp-relay=true\n\
                     RelayB = ss, 127.0.0.1, {relay_b_port}, encrypt-method=none, password=mock-secret, udp-relay=true\n\
                     [Proxy Group]\nSelect = select, RelayA, RelayB\n[Rule]\nFINAL,Select\n"
                ),
            )
            .await;
            env.engine.select_member("Select", "RelayA").await.unwrap();
            let mut state = AssociationRuntimeState::default();

            env.dispatch(&mut state, "gen.example.test", 443, b"init");
            env.drain(&mut state).await;
            assert_eq!(relay_a_rx.recv().await.unwrap(), b"init");

            env.engine.select_member("Select", "RelayB").await.unwrap();
            for seq in 1..=20u32 {
                env.dispatch(&mut state, "gen.example.test", 443, &seq.to_be_bytes());
                assert_eq!(relay_a_rx.recv().await.unwrap(), seq.to_be_bytes());
            }
            assert!(state.resolving.is_empty());
            assert_eq!(state.refreshing.len(), 1);

            env.drain(&mut state).await;
            assert_eq!(state.cached_route_for_test("gen.example.test", 443).unwrap().leaf_name, "RelayB");
            assert_eq!(state.session_count_for_test(), 0);

            env.dispatch(&mut state, "gen.example.test", 443, b"after-switch");
            env.drain(&mut state).await;
            assert_eq!(relay_b_rx.recv().await.unwrap(), b"after-switch");

            state.shutdown().await;
            relay_a_task.abort();
            relay_b_task.abort();
            env.cleanup().await;
        })
        .await
        .unwrap();
    }
}
