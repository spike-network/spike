//! SOCKS5 UDP ASSOCIATE inbound handler and route/session cache.

#[cfg(test)]
pub(crate) mod opening;
#[cfg(not(test))]
mod opening;
mod quic_hello;

use crate::runtime::dns::LocalProxyTarget;
use crate::runtime::group::{PolicyEngine, UdpGroupChoice, policy_identity_key};
#[cfg(test)]
use crate::runtime::inbound::proxy_target_host;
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
#[cfg(test)]
use crate::runtime::udp_relay::{UdpSessionPacket, parse_socks5_udp};
use anyhow::{Context, Result, bail};
use bytes::Bytes;
#[cfg(test)]
use opening::OpeningUdpSessions;
use opening::{
    PendingPolicyReconciles, PendingRouteResolutions, QueuedDatagram, RevalidatedLeafResult,
    RouteResolutionOutcome, TypedOpeningSessions, resolve_route_async,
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
    fn into_route(self) -> CachedUdpRoute {
        self.route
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
struct AssociationRuntimeState {
    sessions: HashMap<SessionKey, UdpSessionHandle>,
    route_cache: HashMap<UdpDestination, TypedCachedRoute>,
    pending_policy_sweeps: HashSet<String>,
    opening: TypedOpeningSessions,
    resolving: PendingRouteResolutions,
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
            let fresh = route.resolved_at.elapsed() < UDP_ROUTE_CACHE_TTL;
            if fresh {
                match engine.policy_generation_by_key(&route.policy_key) {
                    Some(root_generation) if route.root_generation == root_generation => {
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
                    Some(root_generation) => {
                        let policy = route.policy.clone();
                        let policy_key = route.policy_key.clone();
                        let group_choices = route.group_choices.clone();
                        let task_engine = Arc::clone(engine);
                        let task_host = destination.0.clone();
                        if let Err(error) =
                            self.resolving
                                .spawn(destination, from, payload, async move {
                                    let host_str = task_host.to_string();
                                    let resolved = task_engine
                                        .revalidate_datagram_leaf(
                                            &policy,
                                            &host_str,
                                            &group_choices,
                                        )
                                        .await?;
                                    let leaf_generation = task_engine
                                        .policy_generation(&resolved.leaf_name)
                                        .with_context(|| {
                                            format!("unknown UDP leaf `{}`", resolved.leaf_name)
                                        })?;
                                    let smart_target_host = resolved
                                        .smart_group
                                        .as_ref()
                                        .map(|_| task_host.smart_target_host());
                                    Ok(RouteResolutionOutcome::RevalidatedLeaf(Box::new(
                                        RevalidatedLeafResult::new(
                                            policy_key,
                                            root_generation,
                                            resolved.leaf_name,
                                            resolved.leaf,
                                            leaf_generation,
                                            resolved.smart_group,
                                            smart_target_host,
                                            resolved.group_choices,
                                        ),
                                    )))
                                })
                        {
                            debug!(error = %error, "socks5 udp packet drop");
                        }
                        return;
                    }
                    None => {
                        debug!(
                            policy = %route.policy,
                            "socks5 udp packet drop: unknown UDP policy"
                        );
                        return;
                    }
                }
            }
        }

        // Route cache miss or TTL expiry: offload async policy/DNS resolution
        // and leaf resolution so other flows on this association never stall.
        let existing = self.route_cache.get(&destination).map(|entry| {
            let route = entry.route();
            (
                route.policy.clone(),
                route.root_generation,
                route.group_choices.clone(),
                route.protocol,
            )
        });
        let protocol = existing
            .as_ref()
            .map_or_else(|| classify_udp_protocol(&payload, port), |e| e.3);
        let task_ctx = ctx.clone();
        let task_engine = Arc::clone(engine);
        let task_host = destination.0.clone();
        if let Err(error) = self
            .resolving
            .spawn(destination, from, payload, async move {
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
            })
        {
            debug!(error = %error, "socks5 udp packet drop");
        }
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

        let mut sweep_association_sessions = false;
        match outcome {
            RouteResolutionOutcome::RefreshMetadata(metadata) => {
                if let Some(entry) = self.route_cache.get_mut(&destination) {
                    metadata.apply_to(&destination, entry);
                } else {
                    debug!(
                        dropped = packets.len(),
                        "socks5 udp cached route evicted while refreshing"
                    );
                    return;
                }
            }
            RouteResolutionOutcome::Install(entry) => {
                let new_policy_key = entry.route().policy_key.clone();
                if let Some(previous) = self.route_cache.get(&destination)
                    && previous.route().policy_key != new_policy_key
                {
                    self.pending_policy_sweeps
                        .insert(previous.route().policy_key.clone());
                    sweep_association_sessions = true;
                }
                if !self.route_cache.contains_key(&destination)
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
            RouteResolutionOutcome::RevalidatedLeaf(revalidated) => {
                if let Some(entry) = self.route_cache.get_mut(&destination) {
                    if let Some(policy_key) = revalidated.apply_to(&destination, entry) {
                        self.pending_policy_sweeps.insert(policy_key);
                    }
                } else {
                    debug!(
                        dropped = packets.len(),
                        "socks5 udp cached route evicted while revalidating"
                    );
                    return;
                }
            }
        }

        if !self.pending_policy_sweeps.is_empty() {
            self.schedule_pending_policy_reconciles(engine);
        }
        if sweep_association_sessions {
            self.retire_unreferenced_sessions_nonblocking(None);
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
        if self
            .sessions
            .get(&key)
            .is_some_and(UdpSessionHandle::is_closed)
            && let Some(handle) = self.sessions.remove(&key)
        {
            push_reaper(&mut self.reapers, handle.begin_reap().spawn_reaper());
        }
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
        !self.opening.is_empty() || !self.resolving.is_empty() || !self.reconciling.is_empty()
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
            reconciled = self.reconciling.join_next(), if !self.reconciling.is_empty() => {
                self.complete_reconcile(reconciled, engine);
            }
        }
    }

    async fn shutdown(self) {
        let Self {
            mut sessions,
            opening,
            resolving,
            reconciling,
            mut reapers,
            ..
        } = self;
        // Dropping the JoinSets aborts unfinished resolutions, reconciliations,
        // and session opens immediately; any finished but unclaimed handle
        // reaps its own session on drop.
        drop(resolving);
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
                for datagram in quic_hellos.admit(&ctx.http_inspect, from, datagram) {
                    state.dispatch_datagram(&sock, from, datagram, &ctx, &engine, &conn_log);
                }
            }
        }
    }

    state.shutdown().await;
    Ok(())
}

pub(crate) fn active_udp_session<'a>(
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

#[cfg(test)]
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

// --- Test-facing legacy helpers used directly by `udp_relay::tests` ---

#[cfg(test)]
pub(crate) async fn abort_udp_sessions(sessions: &mut HashMap<SessionKey, UdpSessionHandle>) {
    abort_udp_session_handles(sessions.drain().map(|(_, session)| session)).await;
}

#[cfg(test)]
async fn abort_udp_session_handles(handles: impl IntoIterator<Item = UdpSessionHandle>) {
    let reapers = handles
        .into_iter()
        .map(|handle| handle.begin_abort().spawn_reaper())
        .collect::<Vec<_>>();
    for reaper in reapers {
        let _ = reaper.await;
    }
}

#[cfg(test)]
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
#[cfg(test)]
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

#[cfg(test)]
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

/// Worker-owned session and route state for unit tests exercising synchronous
/// step-by-step packet handling.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct AssociationState {
    pub(crate) sessions: HashMap<SessionKey, UdpSessionHandle>,
    pub(crate) route_cache: HashMap<(String, u16), CachedUdpRoute>,
    pub(crate) pending_policy_sweeps: HashSet<String>,
    pub(crate) opening: OpeningUdpSessions,
}

#[cfg(test)]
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
        let existing = route_cache.get(&cache_key).map(|route| {
            (
                route.policy.clone(),
                route.root_generation,
                route.group_choices.clone(),
                route.protocol,
            )
        });
        let protocol = existing
            .as_ref()
            .map_or_else(|| classify_udp_protocol(payload, port), |e| e.3);
        let outcome = resolve_route_async(
            ctx.clone(),
            Arc::clone(engine),
            from,
            UdpTargetHost::from_host_str(&host),
            port,
            protocol,
            existing,
        )
        .await?;
        match outcome {
            RouteResolutionOutcome::RefreshMetadata(metadata) => {
                let cached = route_cache
                    .get_mut(&cache_key)
                    .context("matched UDP route cache entry disappeared")?;
                metadata.apply_to_cached(cached);
            }
            RouteResolutionOutcome::Install(entry) => {
                let route = entry.into_route();
                if let Some(previous) = route_cache.get(&cache_key)
                    && previous.policy_key != route.policy_key
                {
                    let previous_policy_key = previous.policy_key.clone();
                    pending_policy_sweeps.insert(previous_policy_key.clone());
                    reconcile_policy_keys.push(previous_policy_key);
                    sweep_association_sessions = true;
                }
                if !route_cache.contains_key(&cache_key)
                    && route_cache.len() >= MAX_ROUTE_CACHE_ENTRIES
                {
                    if let Some(evicted) = reclaim_udp_route_cache_capacity(route_cache) {
                        pending_policy_sweeps.insert(evicted.policy_key.clone());
                        reconcile_policy_keys.push(evicted.policy_key);
                    }
                    sweep_association_sessions = true;
                }
                route_cache.insert(cache_key.clone(), route);
                sweep_sessions = true;
            }
            RouteResolutionOutcome::RevalidatedLeaf(_) => unreachable!(),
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

    reap_inactive_udp_session(sessions, &key).await;
    if !reclaim_closed_udp_sessions_at_capacity(sessions, opening.len()).await {
        bail!("too many UDP sessions for this association");
    }

    let open = open_socks5_udp_session(sock, from, host, port, route, ctx, engine, conn_log);
    opening.spawn(key, (wire_host, port, payload.to_vec()), open);
    Ok(())
}

#[cfg(test)]
pub(crate) async fn reconcile_pending_policy_sessions(
    engine: &Arc<PolicyEngine>,
    from: SocketAddr,
    route_cache: &mut HashMap<(String, u16), CachedUdpRoute>,
    sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
    pending_policy_sweeps: &mut HashSet<String>,
    policy_keys: Vec<String>,
) {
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

#[cfg(test)]
pub(crate) fn evict_oldest_udp_route(
    route_cache: &mut HashMap<(String, u16), CachedUdpRoute>,
) -> Option<CachedUdpRoute> {
    let oldest = route_cache
        .iter()
        .min_by_key(|(_, route)| route.resolved_at)
        .map(|(destination, _)| destination.clone())?;
    route_cache.remove(&oldest)
}

#[cfg(test)]
pub(crate) fn reclaim_udp_route_cache_capacity(
    route_cache: &mut HashMap<(String, u16), CachedUdpRoute>,
) -> Option<CachedUdpRoute> {
    (route_cache.len() >= MAX_ROUTE_CACHE_ENTRIES)
        .then(|| evict_oldest_udp_route(route_cache))
        .flatten()
}

#[cfg(test)]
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
    let smart_target_host = resolved
        .smart_group
        .as_ref()
        .map(|_| host.to_ascii_lowercase());
    apply_leaf_update_to_route(
        route,
        root_generation,
        resolved.leaf_name,
        resolved.leaf,
        leaf_generation,
        resolved.smart_group,
        smart_target_host,
        resolved.group_choices,
    );
    Ok(true)
}

#[cfg(test)]
pub(crate) async fn refresh_cached_policy_routes(
    engine: &Arc<PolicyEngine>,
    policy: &str,
    route_cache: &mut HashMap<(String, u16), CachedUdpRoute>,
) -> Result<bool> {
    refresh_cached_policy_routes_by_key(engine, &policy_identity_key(policy), route_cache).await
}

#[cfg(test)]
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

    Ok(engine.policy_generation_by_key(policy_key) == Some(generation))
}

#[cfg(test)]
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
        pending_policy_sweeps.insert(policy_key.to_string());
    }
    Ok(())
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

#[cfg(test)]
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
        .collect::<HashSet<_>>();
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
    abort_udp_session_handles(handles).await;
}

#[cfg(test)]
pub(crate) async fn retire_unreferenced_association_sessions(
    from: SocketAddr,
    route_cache: &HashMap<(String, u16), CachedUdpRoute>,
    sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
) {
    let referenced = route_cache
        .values()
        .map(|route| udp_session_key(from, route))
        .collect::<HashSet<_>>();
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::udp_relay::encode_socks5_udp;
    use tokio::sync::oneshot;

    fn build_dns_reply(query: &[u8], answer_ipv4: Option<[u8; 4]>) -> Option<Vec<u8>> {
        if query.len() < 12 {
            return None;
        }
        let mut cursor = 12;
        while cursor < query.len() {
            let label_len = usize::from(query[cursor]);
            cursor += 1;
            if label_len == 0 {
                break;
            }
            cursor += label_len;
        }
        if cursor + 4 > query.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([query[cursor], query[cursor + 1]]);
        let question_end = cursor + 4;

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

    fn parse_dns_qname(query: &[u8]) -> Option<String> {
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
        Some(labels.join("."))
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
        use crate::runtime::snapshot::{RuntimeStores, load_snapshot};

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
                            let name = parse_dns_qname(&query).unwrap_or_default();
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
                                // Intentionally hold until association closes.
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
            let (a_tx, mut a_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
            let echo_a_task = tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok((n, peer)) = echo_a.recv_from(&mut buf).await {
                    let _ = a_tx.send(buf[..n].to_vec()).await;
                    let _ = echo_a.send_to(&buf[..n], peer).await;
                }
            });

            let root = std::env::temp_dir().join(format!(
                "spike-socks5-udp-async-dns-{:x}",
                rand::random::<u64>()
            ));
            let directories = crate::runtime::RuntimeDirectories {
                cache_dir: root.join("cache"),
                state_dir: root.join("state"),
                runtime_dir: root.join("run"),
            };
            directories.prepare().unwrap();
            let profile = root.join("profile.conf");
            std::fs::write(
                &profile,
                format!(
                    "[General]\ndns-server = 127.0.0.1:{dns_port}\n\
                     [Rule]\nIP-CIDR,192.0.2.0/24,DIRECT\nFINAL,DIRECT\n"
                ),
            )
            .unwrap();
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
            let association = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
            let association_addr = association.local_addr().unwrap();
            let client = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
            let (control, control_client) = tokio::io::duplex(64);
            let relay = tokio::spawn(run_socks5_udp_associate(
                control,
                client.local_addr().unwrap(),
                0,
                association,
                ctx,
                Arc::clone(&snapshot.engine),
                Arc::clone(&conn_log),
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

            // 1. Establish destination B first.
            send_and_expect_echo_b(b"b-before").await;

            // 2. Send two datagrams to destination A whose policy/DNS lookup stalls.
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

            // 3. While destination A's DNS resolution is stalled, destination B continues
            // forwarding without head-of-line blocking.
            send_and_expect_echo_b(b"b-during-1").await;
            send_and_expect_echo_b(b"b-during-2").await;

            // 4. Release DNS for destination A and verify queued datagrams arrive in order.
            release_slow_tx.send(()).unwrap();
            assert_eq!(a_rx.recv().await.unwrap(), b"a-first");
            assert_eq!(a_rx.recv().await.unwrap(), b"a-second");

            // Drain echoed replies for A from client socket so control close is exercised cleanly.
            let mut reply = [0u8; 2048];
            for _ in 0..2 {
                let _ = client.recv(&mut reply).await.unwrap();
            }

            // 5. Start a permanently stalled DNS resolution, then close TCP control:
            // association must abort the pending resolution and exit promptly.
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
            stores.fake_ip.prepare_retirement().await.commit();
            let _ = std::fs::remove_dir_all(&root);
        })
        .await
        .unwrap();
    }
}
