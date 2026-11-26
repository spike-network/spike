//! Shared cleanup helpers for the Linux transparent UDP session tables.

use crate::runtime::capture::CaptureSnapshot;
use crate::runtime::capture::tproxy::TproxyUdpReplySocket;
use crate::runtime::group::{UdpGroupChoice, policy_identity_key};
use crate::runtime::http_inspect::{QuicHello, QuicHelloAssembler};
use crate::runtime::inbound::{group_for_policy, proxy_target_host};
use crate::runtime::network::tun_packet::{TunPacketSink, TunUdpFlow};
use crate::runtime::router::{RequestMeta, classify_udp_protocol};
use crate::runtime::stats::ConnectionLog;
use crate::runtime::udp_relay::{
    UDP_ROUTE_CACHE_TTL, UdpReplySink, UdpSessionHandle, UdpSessionLog, UdpSessionPacket,
    UdpSessionRoute, open_udp_session,
};
use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::{JoinHandle, JoinSet};

const UDP_SESSION_QUEUE_SIZE: usize = 256;
const PENDING_QUEUE_MAX: usize = 16;
const MAX_PENDING_FLOWS: usize = 256;
const PENDING_FLOW_MAX_AGE: Duration = Duration::from_secs(30);
const QUIC_HELLO_ASSEMBLY_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TransparentUdpRouteIdentity {
    pub(crate) revision: u64,
    pub(crate) policy: String,
    pub(crate) leaf_name: String,
    pub(crate) leaf_generation: u64,
    pub(crate) smart_group: Option<String>,
    pub(crate) smart_target_host: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct TransparentUdpRouteState {
    pub(crate) identity: TransparentUdpRouteIdentity,
    pub(crate) root_generation: u64,
    pub(crate) group_choices: Vec<UdpGroupChoice>,
    pub(crate) host: String,
    pub(crate) protocol: &'static str,
    pub(crate) resolved_at: Instant,
}

impl TransparentUdpRouteState {
    pub(crate) fn is_fresh(&self, revision: u64, root_generation: u64) -> bool {
        self.identity.revision == revision
            && self.root_generation == root_generation
            && self.resolved_at.elapsed() < UDP_ROUTE_CACHE_TTL
    }

    pub(crate) fn leaf_is_current(
        &self,
        revision: u64,
        policy: &str,
        root_generation: u64,
    ) -> bool {
        self.identity.revision == revision
            && self.identity.policy == policy
            && self.root_generation == root_generation
    }

    pub(crate) fn same_transport(&self, other: &Self) -> bool {
        self.identity == other.identity
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct TransparentUdpFlow {
    pub(crate) source: SocketAddr,
    pub(crate) destination: SocketAddr,
}

#[derive(Clone)]
pub(crate) enum TransparentUdpCapture {
    Tun(TunPacketSink),
    Tproxy,
    /// Flows that WireGuard peers send through this node; replies are
    /// encapsulated back to the peer.
    WireGuard(TunPacketSink),
}

impl TransparentUdpCapture {
    fn label(&self) -> &'static str {
        match self {
            Self::Tun(_) => "TUN",
            Self::Tproxy => "TPROXY",
            Self::WireGuard(_) => "WireGuard",
        }
    }

    fn session_kind(&self) -> &'static str {
        match self {
            Self::Tun(_) => "tun-udp-session",
            Self::Tproxy => "tproxy-udp-session",
            Self::WireGuard(_) => "wireguard-udp-session",
        }
    }

    fn reply_sink(
        &self,
        flow: TransparentUdpFlow,
        traffic: spike_transport::UdpTrafficContext,
    ) -> Result<(UdpReplySink, Option<JoinHandle<()>>)> {
        match self {
            Self::Tun(packet_sink) | Self::WireGuard(packet_sink) => {
                let (reply_tx, mut reply_rx) =
                    mpsc::channel::<UdpSessionPacket>(UDP_SESSION_QUEUE_SIZE);
                let sink = packet_sink.clone();
                let replies = tokio::spawn(async move {
                    let tun_flow = TunUdpFlow {
                        source: flow.source,
                        destination: flow.destination,
                    };
                    while let Some((_host, _port, payload)) = reply_rx.recv().await {
                        if let Err(error) = sink.send_udp_reply(tun_flow, &payload).await {
                            tracing::debug!(
                                source = %flow.source,
                                destination = %flow.destination,
                                error = %error,
                                "dropping TUN UDP reply"
                            );
                        }
                    }
                });
                Ok((UdpReplySink::Channel(reply_tx), Some(replies)))
            }
            Self::Tproxy => Ok((
                UdpReplySink::Transparent(Arc::new(TproxyUdpReplySocket::bind(
                    flow.destination,
                    flow.source,
                    traffic,
                )?)),
                None,
            )),
        }
    }

    async fn respond_to_reject(
        &self,
        general: &crate::runtime::general::GeneralSettings,
        flow: TransparentUdpFlow,
        payload: &[u8],
        host: &str,
        policy: crate::runtime::reject::RejectPolicy,
    ) -> Result<()> {
        if let Self::Tun(packet_sink) | Self::WireGuard(packet_sink) = self
            && matches!(
                general.reject_tracker.decide(policy, host),
                crate::runtime::reject::RejectDecision::Respond(_)
            )
        {
            packet_sink
                .send_udp_admin_prohibited(
                    TunUdpFlow {
                        source: flow.source,
                        destination: flow.destination,
                    },
                    payload,
                )
                .await?;
        }
        Ok(())
    }
}

struct ManagedSession {
    route: TransparentUdpRouteState,
    outbound: UdpSessionHandle,
    replies: Option<JoinHandle<()>>,
}

impl ManagedSession {
    fn is_closed(&self) -> bool {
        self.outbound.is_closed()
    }

    async fn shutdown(self) {
        self.outbound.shutdown().await;
        if let Some(replies) = self.replies {
            replies.abort();
            let _ = replies.await;
        }
    }
}

struct PendingHello {
    assembler: QuicHelloAssembler,
    context: EstablishContext,
}

struct PendingFlow {
    queued: Vec<Vec<u8>>,
    started: Instant,
    /// A QUIC ClientHello still arriving; routing waits for the rest of it.
    hello: Option<PendingHello>,
}

impl PendingFlow {
    fn new() -> Self {
        Self {
            queued: Vec::new(),
            started: Instant::now(),
            hello: None,
        }
    }

    fn queue(&mut self, payload: Vec<u8>) -> Result<()> {
        if self.queued.len() >= PENDING_QUEUE_MAX {
            bail!("transparent UDP pending-session queue is full");
        }
        self.queued.push(payload);
        Ok(())
    }

    fn hello_timed_out(&self) -> bool {
        self.hello.is_some() && self.started.elapsed() >= QUIC_HELLO_ASSEMBLY_TIMEOUT
    }

    fn is_expired(&self) -> bool {
        self.hello.is_none() && self.started.elapsed() >= PENDING_FLOW_MAX_AGE
    }
}

enum EstablishOutcome {
    Blocked,
    Refresh {
        policy_key: String,
        host: String,
    },
    Route(TransparentUdpRouteState),
    Session(
        TransparentUdpRouteState,
        UdpSessionHandle,
        Option<JoinHandle<()>>,
        Option<String>,
    ),
}

pub(crate) struct TransparentUdpSessionTable {
    capture: TransparentUdpCapture,
    sessions: HashMap<TransparentUdpFlow, ManagedSession>,
    /// Preserved QUIC ClientHello SNI for active flows so route refreshes probe
    /// the original SNI instead of falling back to a literal destination IP.
    session_quic_snis: HashMap<TransparentUdpFlow, String>,
    pending: HashMap<TransparentUdpFlow, PendingFlow>,
    establishing: JoinSet<(TransparentUdpFlow, Result<EstablishOutcome>)>,
    reapers: JoinSet<()>,
}

impl TransparentUdpSessionTable {
    pub(crate) fn new(capture: TransparentUdpCapture) -> Self {
        Self {
            capture,
            sessions: HashMap::new(),
            session_quic_snis: HashMap::new(),
            pending: HashMap::new(),
            establishing: JoinSet::new(),
            reapers: JoinSet::new(),
        }
    }

    pub(crate) fn has_state(&self) -> bool {
        !self.sessions.is_empty() || !self.pending.is_empty()
    }

    pub(crate) fn maintain(&mut self) {
        let reapers = &mut self.reapers;
        prune_closed_sessions(&mut self.sessions, ManagedSession::is_closed, |session| {
            retire_session(reapers, session);
        });
        self.session_quic_snis
            .retain(|flow, _| self.sessions.contains_key(flow));
        self.flush_expired_hellos();
        self.pending.retain(|_, flow| !flow.is_expired());
    }

    pub(crate) fn spawn_auxiliary(&mut self, task: impl Future<Output = ()> + Send + 'static) {
        self.reapers.spawn(task);
    }

    pub(crate) fn handle_datagram(
        &mut self,
        flow: TransparentUdpFlow,
        payload: Vec<u8>,
        context: UdpDatagramContext<'_>,
    ) -> Result<()> {
        let snapshot = &context.snapshot;
        let reapers = &mut self.reapers;
        if retire_closed_flow(
            &mut self.sessions,
            &flow,
            ManagedSession::is_closed,
            |session| retire_session(reapers, session),
        ) {
            self.session_quic_snis.remove(&flow);
        }
        let port = flow.destination.port();
        if let Some(session) = self.sessions.get(&flow) {
            let route = &session.route;
            let fresh = snapshot
                .engine()
                .policy_generation_by_key(&route.identity.policy)
                .is_some_and(|generation| route.is_fresh(snapshot.revision(), generation));
            let host = route.host.clone();
            // Only a refresh needs its own copy of the route. Copying it for
            // every packet would allocate each identity string and group
            // choice per datagram of an established flow.
            let previous = (!fresh && !self.pending.contains_key(&flow)).then(|| route.clone());
            if let Some(previous) = previous {
                let request = EstablishRequest {
                    protocol: previous.protocol,
                    previous: Some(previous),
                    first_payload: Vec::new(),
                    quic_sni: self.session_quic_snis.get(&flow).cloned(),
                };
                let _ = self.spawn_establish(flow, context, request);
            }
            return self.send_packet(flow, host, port, payload);
        }
        if let Some(pending) = self.pending.get_mut(&flow) {
            let hello = pending
                .hello
                .as_mut()
                .map(|hello| hello.assembler.push(&payload));
            let hello_timed_out = pending.hello_timed_out();
            pending.queue(payload)?;
            let completed = match hello {
                Some(QuicHello::Incomplete) if !hello_timed_out => {
                    if let Some(pending_hello) = pending.hello.as_mut() {
                        pending_hello.context = context.into_establish();
                    }
                    return Ok(());
                }
                Some(hello) => hello,
                None => return Ok(()),
            };
            // The ClientHello is whole, unreadable, or timed out waiting for
            // remaining Initial packets, so routing can start.
            let gathered = self
                .pending
                .remove(&flow)
                .context("pending transparent UDP flow disappeared")?;
            let first_payload = gathered.queued[0].clone();
            let request = EstablishRequest {
                protocol: classify_udp_protocol(&first_payload, port),
                previous: None,
                first_payload,
                quic_sni: hello_sni(completed),
            };
            self.spawn_establish(flow, context, request)?;
            self.pending
                .get_mut(&flow)
                .context("pending transparent UDP flow disappeared")?
                .queued = gathered.queued;
            return Ok(());
        }
        self.maintain();
        let protocol = classify_udp_protocol(&payload, port);
        let mut quic_sni = None;
        if protocol == "QUIC" && crate::runtime::udp_relay::is_quic_initial(&payload) {
            let mut assembler = QuicHelloAssembler::default();
            match assembler.push(&payload) {
                QuicHello::Incomplete => {
                    // A ClientHello spanning several Initial packets is
                    // gathered before routing, so decisions see its SNI.
                    ensure_establish_capacity(self.pending.len(), self.establishing.len())?;
                    let mut pending = PendingFlow::new();
                    pending.hello = Some(PendingHello {
                        assembler,
                        context: context.into_establish(),
                    });
                    pending.queue(payload)?;
                    self.pending.insert(flow, pending);
                    return Ok(());
                }
                hello => quic_sni = hello_sni(hello),
            }
        }
        let request = EstablishRequest {
            protocol,
            previous: None,
            first_payload: payload.clone(),
            quic_sni,
        };
        self.spawn_establish(flow, context, request)?;
        self.pending
            .get_mut(&flow)
            .context("pending transparent UDP flow disappeared")?
            .queue(payload)
    }

    fn flush_expired_hellos(&mut self) {
        let expired: Vec<_> = self
            .pending
            .extract_if(|_, flow| flow.hello_timed_out())
            .collect();
        for (flow, gathered) in expired {
            let Some(hello) = gathered.hello else {
                continue;
            };
            let Some(first_payload) = gathered.queued.first().cloned() else {
                continue;
            };
            let port = flow.destination.port();
            let request = EstablishRequest {
                protocol: classify_udp_protocol(&first_payload, port),
                previous: None,
                first_payload,
                quic_sni: None,
            };
            if let Err(error) = self.spawn_establish_with_context(flow, hello.context, request) {
                tracing::debug!(
                    capture = self.capture.label(),
                    source = %flow.source,
                    destination = %flow.destination,
                    error = %error,
                    "dropping timed-out QUIC ClientHello flow"
                );
                continue;
            }
            if let Some(pending) = self.pending.get_mut(&flow) {
                pending.queued = gathered.queued;
            }
        }
    }

    fn spawn_establish(
        &mut self,
        flow: TransparentUdpFlow,
        context: UdpDatagramContext<'_>,
        request: EstablishRequest,
    ) -> Result<()> {
        self.spawn_establish_with_context(flow, context.into_establish(), request)
    }

    fn spawn_establish_with_context(
        &mut self,
        flow: TransparentUdpFlow,
        context: EstablishContext,
        request: EstablishRequest,
    ) -> Result<()> {
        ensure_establish_capacity(self.pending.len(), self.establishing.len())?;
        self.pending.insert(flow, PendingFlow::new());
        let capture = self.capture.clone();
        self.establishing.spawn(async move {
            let outcome = operation_with_timeout(
                PENDING_FLOW_MAX_AGE,
                establish_session(capture, flow, context, request),
            )
            .await;
            (flow, outcome)
        });
        Ok(())
    }

    fn send_packet(
        &mut self,
        flow: TransparentUdpFlow,
        host: String,
        port: u16,
        payload: Vec<u8>,
    ) -> Result<()> {
        let result = self
            .sessions
            .get(&flow)
            .context("transparent UDP session disappeared")?
            .outbound
            .try_send(host, port, payload);
        match result {
            Ok(true) => Ok(()),
            Ok(false) => {
                tracing::debug!(
                    capture = self.capture.label(),
                    source = %flow.source,
                    destination = %flow.destination,
                    "dropping transparent UDP datagram because the session queue is full"
                );
                Ok(())
            }
            Err(error) => {
                if let Some(session) = self.sessions.remove(&flow) {
                    retire_session(&mut self.reapers, session);
                }
                self.session_quic_snis.remove(&flow);
                Err(error)
            }
        }
    }

    pub(crate) async fn run_next_background(&mut self) {
        let hello_timeout = self
            .pending
            .values()
            .filter(|flow| flow.hello.is_some())
            .map(|flow| QUIC_HELLO_ASSEMBLY_TIMEOUT.saturating_sub(flow.started.elapsed()))
            .min();
        tokio::select! {
            completed = self.establishing.join_next(), if !self.establishing.is_empty() => {
                match completed {
                    Some(Ok((flow, outcome))) => self.apply_establish_outcome(flow, outcome),
                    Some(Err(error)) => tracing::debug!(
                        capture = self.capture.label(),
                        error = %error,
                        "transparent UDP establish task failed"
                    ),
                    None => {}
                }
            }
            completed = self.reapers.join_next(), if !self.reapers.is_empty() => {
                if let Some(Err(error)) = completed {
                    tracing::debug!(
                        capture = self.capture.label(),
                        error = %error,
                        "transparent UDP session reaper failed"
                    );
                }
            }
            _ = async {
                tokio::time::sleep(
                    hello_timeout.expect("enabled select branch has a QUIC hello timeout"),
                )
                .await;
            }, if hello_timeout.is_some() => {
                self.flush_expired_hellos();
                self.pending.retain(|_, flow| !flow.is_expired());
            }
            else => std::future::pending::<()>().await,
        }
    }

    fn apply_establish_outcome(
        &mut self,
        flow: TransparentUdpFlow,
        outcome: Result<EstablishOutcome>,
    ) {
        let Some(pending) = self.pending.remove(&flow) else {
            return;
        };
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(error) => {
                tracing::debug!(
                    capture = self.capture.label(),
                    error = %error,
                    "dropping transparent UDP flow: establishment failed"
                );
                return;
            }
        };
        match outcome {
            EstablishOutcome::Blocked => {
                if let Some(session) = self.sessions.remove(&flow) {
                    retire_session(&mut self.reapers, session);
                }
                self.session_quic_snis.remove(&flow);
                return;
            }
            EstablishOutcome::Refresh { policy_key, host } => {
                let Some(session) = self.sessions.get_mut(&flow) else {
                    return;
                };
                session.route.identity.policy = policy_key;
                session.route.host = host;
                session.route.resolved_at = Instant::now();
            }
            EstablishOutcome::Route(route) => {
                let Some(session) = self.sessions.get_mut(&flow) else {
                    return;
                };
                session.route = route;
            }
            EstablishOutcome::Session(route, outbound, replies, quic_sni) => {
                if let Some(replaced) = self.sessions.remove(&flow) {
                    retire_session(&mut self.reapers, replaced);
                }
                if let Some(sni) = quic_sni {
                    self.session_quic_snis.insert(flow, sni);
                } else {
                    self.session_quic_snis.remove(&flow);
                }
                self.sessions.insert(
                    flow,
                    ManagedSession {
                        route,
                        outbound,
                        replies,
                    },
                );
            }
        }
        let port = flow.destination.port();
        for payload in pending.queued {
            let Some(host) = self
                .sessions
                .get(&flow)
                .map(|session| session.route.host.clone())
            else {
                return;
            };
            if self.send_packet(flow, host, port, payload).is_err() {
                return;
            }
        }
    }

    pub(crate) async fn shutdown(mut self) {
        self.establishing.shutdown().await;
        self.session_quic_snis.clear();
        for (_, session) in self.sessions.drain() {
            retire_session(&mut self.reapers, session);
        }
        while let Some(result) = self.reapers.join_next().await {
            if let Err(error) = result {
                tracing::debug!(
                    capture = self.capture.label(),
                    error = %error,
                    "transparent UDP session reaper failed during shutdown"
                );
            }
        }
    }
}

fn retire_session(reapers: &mut JoinSet<()>, session: ManagedSession) {
    reapers.spawn(session.shutdown());
}

fn hello_sni(hello: QuicHello) -> Option<String> {
    match hello {
        QuicHello::Sni(sni) => Some(sni),
        QuicHello::Incomplete | QuicHello::Unavailable => None,
    }
}

fn ensure_establish_capacity(pending: usize, establishing: usize) -> Result<()> {
    if pending >= MAX_PENDING_FLOWS || establishing >= MAX_PENDING_FLOWS {
        bail!("transparent UDP pending-flow limit ({MAX_PENDING_FLOWS}) reached");
    }
    Ok(())
}

async fn operation_with_timeout<F, T>(deadline: Duration, operation: F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    tokio::time::timeout(deadline, operation)
        .await
        .map_err(|_| anyhow::anyhow!("transparent UDP operation timed out after {deadline:?}"))?
}

/// Shared state a captured datagram is routed against. The connection log
/// and semaphore stay borrowed so established flows clone nothing per packet.
pub(crate) struct UdpDatagramContext<'a> {
    pub(crate) snapshot: Arc<dyn CaptureSnapshot>,
    pub(crate) conn_log: &'a Arc<ConnectionLog>,
    pub(crate) semaphore: &'a Arc<Semaphore>,
    pub(crate) idle_timeout: Duration,
    pub(crate) client_scope: crate::runtime::capture::gateway::GatewayClientScope,
}

impl UdpDatagramContext<'_> {
    fn into_establish(self) -> EstablishContext {
        EstablishContext {
            snapshot: self.snapshot,
            conn_log: Arc::clone(self.conn_log),
            semaphore: Arc::clone(self.semaphore),
            idle_timeout: self.idle_timeout,
            client_scope: self.client_scope,
        }
    }
}

/// The owned form of [`UdpDatagramContext`] an establish task carries.
struct EstablishContext {
    snapshot: Arc<dyn CaptureSnapshot>,
    conn_log: Arc<ConnectionLog>,
    semaphore: Arc<Semaphore>,
    idle_timeout: Duration,
    client_scope: crate::runtime::capture::gateway::GatewayClientScope,
}

/// How a new or refreshed flow starts: its classified protocol, the route it
/// replaces, and what the first datagram revealed.
struct EstablishRequest {
    protocol: &'static str,
    previous: Option<TransparentUdpRouteState>,
    first_payload: Vec<u8>,
    quic_sni: Option<String>,
}

async fn establish_session(
    capture: TransparentUdpCapture,
    flow: TransparentUdpFlow,
    context: EstablishContext,
    request: EstablishRequest,
) -> Result<EstablishOutcome> {
    let EstablishContext {
        snapshot,
        conn_log,
        semaphore,
        idle_timeout,
        client_scope,
    } = context;
    let EstablishRequest {
        protocol,
        previous,
        first_payload,
        quic_sni,
    } = request;
    let source = flow.source;
    let destination = flow.destination;
    let dns_target = snapshot
        .dns()
        .transparent_target(source.ip(), destination.ip())
        .await;
    let host = dns_target.host.clone();
    let gateway_interfaces = snapshot
        .gateway()
        .map(|gateway| gateway.interfaces())
        .unwrap_or_default();
    let (process, mut client_metadata) = tokio::join!(
        snapshot.process_metadata().resolve_for_routing(
            snapshot.router().observes_process(),
            crate::runtime::process::TransportProtocol::Udp,
            source,
            destination,
            client_scope,
        ),
        snapshot
            .client_metadata()
            .resolve(source.ip(), client_scope, gateway_interfaces),
    );
    snapshot.devices().enrich(&mut client_metadata);
    let mut meta = RequestMeta {
        host: host.clone(),
        port: destination.port(),
        ip: dns_target.ip,
        src_ip: Some(source.ip()),
        src_port: Some(source.port()),
        protocol: Some(protocol.into()),
        network_ssid: snapshot.router().network_ssid(),
        ..Default::default()
    };
    process.apply_to_request(&mut meta);
    client_metadata.apply_to_request(&mut meta);
    let route = crate::runtime::inbound::resolve_policy_meta_with_metadata(
        snapshot.general(),
        snapshot.router(),
        snapshot.dns(),
        snapshot.geoip(),
        meta,
        process.recorded(),
        Some(client_metadata.control()),
    )
    .await;
    let proxy_target = route.proxy_target;
    if let Some(policy) = crate::runtime::reject::RejectPolicy::from_name(&route.policy) {
        capture
            .respond_to_reject(snapshot.general(), flow, &first_payload, &host, policy)
            .await?;
        return Ok(EstablishOutcome::Blocked);
    }
    let root_generation = snapshot
        .engine()
        .policy_generation(&route.policy)
        .with_context(|| format!("unknown UDP policy `{}`", route.policy))?;
    if previous.as_ref().is_some_and(|previous| {
        previous.leaf_is_current(snapshot.revision(), &route.policy, root_generation)
    }) {
        let wire_host = previous
            .as_ref()
            .and_then(|state| snapshot.engine().find_leaf(&state.identity.leaf_name))
            .map_or_else(
                || host.clone(),
                |leaf| proxy_target_host(&host, proxy_target.as_ref(), &leaf.outbound),
            );
        return Ok(EstablishOutcome::Refresh {
            policy_key: policy_identity_key(&route.policy),
            host: wire_host,
        });
    }
    let group = group_for_policy(snapshot.engine(), &route.policy);
    let previous_choices = previous
        .as_ref()
        .filter(|state| {
            state.identity.revision == snapshot.revision() && state.identity.policy == route.policy
        })
        .map(|state| state.group_choices.clone());
    let resolved = if let Some(choices) = previous_choices {
        snapshot
            .engine()
            .revalidate_datagram_leaf(&route.policy, &host, &choices)
            .await?
    } else {
        snapshot
            .engine()
            .resolve_datagram_leaf_with_resolver(
                &route.policy,
                &host,
                Some(Arc::clone(snapshot.dns())),
            )
            .await?
    };
    if let crate::runtime::outbound::Outbound::Reject(policy) = &resolved.leaf.outbound {
        capture
            .respond_to_reject(snapshot.general(), flow, &first_payload, &host, *policy)
            .await?;
        return Ok(EstablishOutcome::Blocked);
    }
    match resolved
        .leaf
        .transparent_udp_quic_action(snapshot.general().block_quic, protocol)
    {
        crate::runtime::general::QuicAction::Allow => {}
        crate::runtime::general::QuicAction::Block => {
            tracing::debug!(
                capture = capture.label(),
                policy = %route.policy,
                leaf = %resolved.leaf_name,
                "blocked transparent QUIC datagram"
            );
            return Ok(EstablishOutcome::Blocked);
        }
        crate::runtime::general::QuicAction::Adaptive => {
            let is_refresh = previous.is_some();
            let handshake = crate::runtime::udp_relay::is_quic_initial(&first_payload);
            let probe_host = (handshake || is_refresh)
                .then(|| quic_sni.clone())
                .flatten()
                .unwrap_or_else(|| host.clone());
            let verdict = crate::runtime::adaptive_quic::detector().decide(&probe_host, handshake);
            let blocked = if is_refresh {
                // On route refresh of an active session, `first_payload` is
                // empty so `decide(..., false)` returns `NotHandshake` whenever
                // the probe entry is absent or evicted from the LRU. Only block
                // on an explicit `Block` verdict (or unconditional
                // `QuicAction::Block` / `REJECT` handled above), never on
                // `NotHandshake` or `Probing`.
                verdict == crate::runtime::adaptive_quic::AdaptiveQuicVerdict::Block
            } else {
                verdict.blocks()
            };
            if blocked {
                tracing::debug!(
                    capture = capture.label(),
                    policy = %route.policy,
                    leaf = %resolved.leaf_name,
                    host = %probe_host,
                    ?verdict,
                    "blocked transparent QUIC datagram (adaptive)"
                );
                return Ok(EstablishOutcome::Blocked);
            }
        }
    }
    if protocol.eq_ignore_ascii_case("QUIC")
        && snapshot.http_inspect().should_drop_quic(
            source.ip(),
            &host,
            destination.port(),
            quic_sni.as_deref(),
        )
    {
        tracing::debug!(
            capture = capture.label(),
            %host,
            port = destination.port(),
            "blocked transparent QUIC datagram (MITM auto-quic-block)"
        );
        return Ok(EstablishOutcome::Blocked);
    }
    let leaf_generation = snapshot
        .engine()
        .policy_generation(&resolved.leaf_name)
        .with_context(|| format!("unknown UDP leaf `{}`", resolved.leaf_name))?;
    let wire_host = proxy_target_host(&host, proxy_target.as_ref(), &resolved.leaf.outbound);
    let smart_target_host = resolved
        .smart_group
        .as_ref()
        .map(|_| host.to_ascii_lowercase());
    let session_route = TransparentUdpRouteState {
        identity: TransparentUdpRouteIdentity {
            revision: snapshot.revision(),
            policy: policy_identity_key(&route.policy),
            leaf_name: resolved.leaf_name.clone(),
            leaf_generation,
            smart_group: resolved.smart_group.clone(),
            smart_target_host,
        },
        root_generation,
        group_choices: resolved.group_choices.clone(),
        host: wire_host,
        protocol,
        resolved_at: Instant::now(),
    };
    if previous
        .as_ref()
        .is_some_and(|state| state.same_transport(&session_route))
    {
        return Ok(EstablishOutcome::Route(session_route));
    }
    let permit = semaphore.try_acquire_owned().map_err(|_| {
        anyhow::anyhow!("connection limit reached for {} UDP flow", capture.label())
    })?;
    let (reply_sink, replies) =
        capture.reply_sink(flow, conn_log.runtime_metrics().udp_traffic_context())?;
    let outbound = match open_udp_session(
        reply_sink,
        UdpSessionLog {
            peer: source.to_string(),
            host: host.clone(),
            port: destination.port(),
            kind: capture.session_kind(),
            protocol,
            process,
            client: route.client.clone(),
        },
        UdpSessionRoute {
            preferred_source_port: matches!(capture, TransparentUdpCapture::WireGuard(_))
                .then_some(flow.source.port()),
            dns: crate::runtime::inbound::connection_dns_decision(&host, &route.resolved_addresses),
            pre_matching: route.pre_matching_reject,
            engine: Arc::clone(snapshot.engine()),
            resolver: Arc::clone(snapshot.dns()),
            policy: route.policy,
            group,
            rule: route.rule,
            rule_value: route.rule_value,
            matched_sub_rules: route.matched_sub_rules,
            leaf_name: resolved.leaf_name,
            leaf: resolved.leaf,
            smart_group: resolved.smart_group,
            group_choices: resolved.group_choices,
            smart_target_host: host,
        },
        conn_log,
        idle_timeout,
        snapshot.engine().dial_options(),
        Some(permit),
    )
    .await
    {
        Ok(outbound) => outbound,
        Err(error) => {
            if let Some(replies) = replies {
                replies.abort();
            }
            return Err(error);
        }
    };
    Ok(EstablishOutcome::Session(
        session_route,
        outbound,
        replies,
        quic_sni,
    ))
}

pub(crate) const CLOSED_SESSION_PRUNE_INTERVAL: Duration = Duration::from_secs(30);

/// Retire the current flow when its transport has already closed.
///
/// Keeping this lookup separate from the table-wide maintenance pass makes
/// the steady-state packet path independent of the number of other flows.
pub(crate) fn retire_closed_flow<K, V>(
    sessions: &mut HashMap<K, V>,
    flow: &K,
    is_closed: impl FnOnce(&V) -> bool,
    retire: impl FnOnce(V),
) -> bool
where
    K: Eq + Hash,
{
    if !sessions.get(flow).is_some_and(is_closed) {
        return false;
    }

    if let Some(session) = sessions.remove(flow) {
        retire(session);
        true
    } else {
        false
    }
}

/// Retire every closed session without allocating a temporary key list.
///
/// Callers use this only before opening a new transport or from their
/// low-frequency maintenance tick; it must not run for every packet.
pub(crate) fn prune_closed_sessions<K, V>(
    sessions: &mut HashMap<K, V>,
    mut is_closed: impl FnMut(&V) -> bool,
    mut retire: impl FnMut(V),
) where
    K: Eq + Hash,
{
    for (_, session) in sessions.extract_if(|_, session| is_closed(session)) {
        retire(session);
    }
}

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::group::policy_identity_key;
    use std::cell::Cell;

    fn route_state() -> TransparentUdpRouteState {
        TransparentUdpRouteState {
            identity: TransparentUdpRouteIdentity {
                revision: 7,
                policy: "G".into(),
                leaf_name: "DIRECT".into(),
                leaf_generation: 3,
                smart_group: None,
                smart_target_host: None,
            },
            root_generation: 11,
            group_choices: Vec::new(),
            host: "example.com".into(),
            protocol: "UDP",
            resolved_at: Instant::now(),
        }
    }

    #[test]
    fn route_reuses_leaf_until_revision_or_generation_changes() {
        let mut route = route_state();
        assert!(route.is_fresh(7, 11));
        assert!(route.leaf_is_current(7, "G", 11));

        route.resolved_at = Instant::now() - UDP_ROUTE_CACHE_TTL;
        assert!(!route.is_fresh(7, 11));
        assert!(
            route.leaf_is_current(7, "G", 11),
            "rule TTL must not advance a sticky group cursor"
        );
        assert!(!route.leaf_is_current(8, "G", 11));
        assert!(!route.leaf_is_current(7, "G", 12));
        assert!(!route.leaf_is_current(7, "Other", 11));

        let mut changed_root = route_state();
        changed_root.root_generation = 12;
        assert!(route.same_transport(&changed_root));

        let mut changed_leaf = route_state();
        changed_leaf.identity.leaf_generation = 4;
        assert!(!route.same_transport(&changed_leaf));

        let mut changed_smart_context = route_state();
        changed_smart_context.identity.smart_group = Some("Adaptive".into());
        changed_smart_context.identity.smart_target_host = Some("example.com".into());
        assert!(!route.same_transport(&changed_smart_context));

        let mut mixed_case = route_state();
        mixed_case.identity.policy = policy_identity_key("MixedCaseGroup");
        assert_ne!(
            policy_identity_key("mIXEDcASEgROUP"),
            mixed_case.identity.policy
        );
        assert!(mixed_case.leaf_is_current(7, "MixedCaseGroup", 11));
        assert!(!mixed_case.leaf_is_current(7, "MIXEDCASEGROUP", 11));
    }

    #[derive(Debug)]
    struct TestSession {
        closed: bool,
    }

    #[test]
    fn active_flow_packets_only_probe_the_current_session() {
        const OTHER_SESSIONS: usize = 1_024;
        const PACKETS: usize = 64;

        let active_flow = 0_u32;
        let mut sessions = HashMap::from([(active_flow, TestSession { closed: false })]);
        sessions.extend((1..=OTHER_SESSIONS as u32).map(|flow| {
            (
                flow,
                TestSession {
                    closed: flow % 2 == 0,
                },
            )
        }));
        let probes = Cell::new(0);

        for _ in 0..PACKETS {
            assert!(!retire_closed_flow(
                &mut sessions,
                &active_flow,
                |session| {
                    probes.set(probes.get() + 1);
                    session.closed
                },
                |_| panic!("active session must not be retired"),
            ));
        }

        assert_eq!(probes.get(), PACKETS);
        assert_eq!(sessions.len(), OTHER_SESSIONS + 1);
    }

    #[test]
    fn new_flow_prune_retires_all_closed_sessions() {
        let mut sessions = HashMap::from([
            (1_u32, TestSession { closed: true }),
            (2, TestSession { closed: false }),
            (3, TestSession { closed: true }),
        ]);
        let probes = Cell::new(0);
        let retired = Cell::new(0);

        prune_closed_sessions(
            &mut sessions,
            |session| {
                probes.set(probes.get() + 1);
                session.closed
            },
            |_| retired.set(retired.get() + 1),
        );

        assert_eq!(probes.get(), 3);
        assert_eq!(retired.get(), 2);
        assert_eq!(sessions.len(), 1);
        assert!(sessions.contains_key(&2));
    }

    #[test]
    fn pending_flow_queue_is_bounded() {
        let mut flow = PendingFlow::new();
        for _ in 0..PENDING_QUEUE_MAX {
            flow.queue(vec![0_u8; 8]).unwrap();
        }
        assert!(flow.queue(vec![0_u8; 8]).is_err());
        assert_eq!(flow.queued.len(), PENDING_QUEUE_MAX);
    }

    #[test]
    fn pending_flow_and_task_counts_share_a_global_limit() {
        assert!(ensure_establish_capacity(MAX_PENDING_FLOWS - 1, MAX_PENDING_FLOWS - 1).is_ok());
        assert!(ensure_establish_capacity(MAX_PENDING_FLOWS, 0).is_err());
        assert!(ensure_establish_capacity(0, MAX_PENDING_FLOWS).is_err());
    }

    #[tokio::test]
    async fn pending_flow_operations_have_a_deadline() {
        let outcome = operation_with_timeout(
            Duration::from_millis(1),
            std::future::pending::<Result<()>>(),
        )
        .await;
        assert!(outcome.unwrap_err().to_string().contains("timed out"));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    mod process_lookup {
        use super::*;
        use crate::runtime::capture::gateway::GatewayClientScope;
        use crate::runtime::process::{LookupFlow, ProcessMetadata, ProcessMetadataResolver};
        use crate::runtime::snapshot::{RuntimeStores, load_snapshot};
        use std::sync::atomic::{AtomicBool, Ordering};

        static SCAN_RELEASED: AtomicBool = AtomicBool::new(false);

        fn immediate_scan(flows: &[LookupFlow]) -> Vec<ProcessMetadata> {
            let app = ProcessMetadata {
                pid: Some(4242),
                name: Some("scripted-app".into()),
                lookup: "matched".into(),
                ..ProcessMetadata::default()
            };
            vec![app; flows.len()]
        }

        /// Holds the scan until the test releases it, as a slow socket table would.
        fn gated_scan(flows: &[LookupFlow]) -> Vec<ProcessMetadata> {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !SCAN_RELEASED.load(Ordering::Acquire) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            immediate_scan(flows)
        }

        struct ScriptedRuntime {
            root: std::path::PathBuf,
            stores: RuntimeStores,
            snapshot: Arc<crate::runtime::snapshot::RuntimeSnapshot>,
        }

        impl ScriptedRuntime {
            async fn new(rules: &str, scan: fn(&[LookupFlow]) -> Vec<ProcessMetadata>) -> Self {
                let root = std::env::temp_dir()
                    .join(format!("spike-udp-establish-{:x}", rand::random::<u64>()));
                std::fs::create_dir_all(&root).unwrap();
                let profile = root.join("profile.conf");
                std::fs::write(&profile, rules).unwrap();
                let directories = crate::runtime::RuntimeDirectories {
                    cache_dir: root.join("cache"),
                    state_dir: root.join("state"),
                    runtime_dir: root.join("run"),
                };
                directories.prepare().unwrap();
                let stores = RuntimeStores::open(&profile, &directories.state_dir).await;
                let mut snapshot = load_snapshot(
                    &profile,
                    Vec::new(),
                    &stores,
                    &directories,
                    crate::runtime::snapshot::StartupSnapshotOptions::new(
                        &Default::default(),
                        &crate::runtime::listen::ListenerSecurityConfig::new(
                            Default::default(),
                            false,
                        ),
                        &crate::runtime::stats::RuntimeMetrics::new(),
                    ),
                )
                .await
                .unwrap();
                Arc::get_mut(&mut snapshot)
                    .expect("snapshot is not shared yet")
                    .process_metadata = Arc::new(ProcessMetadataResolver::scripted(
                    scan,
                    Duration::from_secs(30),
                ));
                Self {
                    root,
                    stores,
                    snapshot,
                }
            }

            async fn establish(&self, conn_log: &Arc<ConnectionLog>) -> EstablishOutcome {
                let (sink, _written) = TunPacketSink::for_test(1500);
                let establish = establish_session(
                    TransparentUdpCapture::Tun(sink),
                    TransparentUdpFlow {
                        source: "127.0.0.1:40000".parse().unwrap(),
                        destination: "192.0.2.1:9".parse().unwrap(),
                    },
                    EstablishContext {
                        snapshot: Arc::clone(&self.snapshot)
                            as Arc<dyn crate::runtime::capture::CaptureSnapshot>,
                        conn_log: Arc::clone(conn_log),
                        semaphore: Arc::new(Semaphore::new(1)),
                        idle_timeout: Duration::from_secs(30),
                        client_scope: GatewayClientScope::Local,
                    },
                    EstablishRequest {
                        protocol: "UDP",
                        previous: None,
                        first_payload: b"ping".to_vec(),
                        quic_sni: None,
                    },
                );
                tokio::time::timeout(Duration::from_secs(5), establish)
                    .await
                    .expect("establishing waited for the process scan")
                    .unwrap()
            }

            async fn close(self) {
                self.stores.fake_ip.prepare_retirement().await.commit();
                std::fs::remove_dir_all(self.root).unwrap();
            }
        }

        #[tokio::test]
        async fn transparent_udp_records_first_packet_protocol_across_route_refresh() {
            let runtime = ScriptedRuntime::new(
                "[Rule]\nPROTOCOL,STUN,DIRECT\nPROTOCOL,QUIC,DIRECT\nFINAL,DIRECT\n",
                immediate_scan,
            )
            .await;
            let conn_log = ConnectionLog::new(16);
            let semaphore = Arc::new(Semaphore::new(4));
            let (sink, _written) = TunPacketSink::for_test(1500);
            let mut table = TransparentUdpSessionTable::new(TransparentUdpCapture::Tun(sink));
            let mut stun = vec![0; 20];
            stun[1] = 1;
            stun[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
            let packets = [stun, vec![0xc0, 0, 0, 0, 1, 0, 0], b"ordinary".to_vec()];
            let targets = (0..3)
                .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
                .collect::<Vec<_>>();
            for (index, payload) in packets.into_iter().enumerate() {
                let flow = TransparentUdpFlow {
                    source: "127.0.0.1:40000".parse().unwrap(),
                    destination: targets[index].local_addr().unwrap(),
                };
                for payload in [payload, b"later ordinary packet".to_vec()] {
                    table
                        .handle_datagram(
                            flow,
                            payload,
                            crate::runtime::capture::udp_session_table::UdpDatagramContext {
                                snapshot: Arc::clone(&runtime.snapshot) as Arc<dyn CaptureSnapshot>,
                                conn_log: &conn_log,
                                semaphore: &semaphore,
                                idle_timeout: Duration::from_secs(30),
                                client_scope: GatewayClientScope::Local,
                            },
                        )
                        .unwrap();
                    let (completed, outcome) = tokio::time::timeout(
                        Duration::from_secs(5),
                        table.establishing.join_next(),
                    )
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                    assert!(outcome.is_ok(), "{}", outcome.err().unwrap());
                    table.apply_establish_outcome(completed, outcome);
                    let (_, live) = conn_log.snapshot_live().await;
                    let record = live
                        .iter()
                        .find(|row| row.port == flow.destination.port())
                        .unwrap();
                    assert_eq!(
                        record.protocol.as_deref(),
                        [Some("STUN"), Some("QUIC"), None][index]
                    );
                    assert_eq!(
                        record.decision_trace.as_ref().unwrap().rule,
                        ["PROTOCOL#0", "PROTOCOL#1", "FINAL#2"][index]
                    );
                    assert_eq!(
                        record
                            .decision_trace
                            .as_ref()
                            .unwrap()
                            .rule_value
                            .as_deref(),
                        [Some("STUN"), Some("QUIC"), None][index]
                    );
                    table.sessions.get_mut(&flow).unwrap().route.resolved_at =
                        Instant::now() - UDP_ROUTE_CACHE_TTL;
                }
            }
            assert_eq!(conn_log.metrics().await.live, 3);
            table.shutdown().await;
            assert_eq!(conn_log.metrics().await.live, 0);
            runtime.close().await;
        }

        #[tokio::test]
        async fn adaptive_quic_blocks_established_packets_and_probes_handshakes() {
            let runtime = ScriptedRuntime::new(
                "[Proxy]\nAdaptive = direct, block-quic=adaptive\n[Rule]\nFINAL,Adaptive\n",
                immediate_scan,
            )
            .await;
            let conn_log = ConnectionLog::new(16);
            let semaphore = Arc::new(Semaphore::new(4));
            let (sink, _written) = TunPacketSink::for_test(1500);
            let mut table = TransparentUdpSessionTable::new(TransparentUdpCapture::Tun(sink));
            let flow = TransparentUdpFlow {
                source: "127.0.0.1:40001".parse().unwrap(),
                destination: "127.0.0.1:443".parse().unwrap(),
            };
            let mut initial = vec![0xc0, 0, 0, 0, 1, 0, 0];
            initial.resize(1200, 0);
            for payload in [vec![0x41, 0x01, 0x02], initial] {
                table
                    .handle_datagram(
                        flow,
                        payload,
                        crate::runtime::capture::udp_session_table::UdpDatagramContext {
                            snapshot: Arc::clone(&runtime.snapshot) as Arc<dyn CaptureSnapshot>,
                            conn_log: &conn_log,
                            semaphore: &semaphore,
                            idle_timeout: Duration::from_secs(30),
                            client_scope: GatewayClientScope::Local,
                        },
                    )
                    .unwrap();
                let (completed, outcome) =
                    tokio::time::timeout(Duration::from_secs(5), table.establishing.join_next())
                        .await
                        .unwrap()
                        .unwrap()
                        .unwrap();
                assert!(matches!(outcome, Ok(EstablishOutcome::Blocked)));
                table.apply_establish_outcome(completed, outcome);
                assert!(!table.has_state(), "a blocked QUIC flow keeps no state");
            }
            assert_eq!(conn_log.metrics().await.live, 0);
            table.shutdown().await;
            runtime.close().await;
        }

        #[tokio::test]
        async fn split_quic_client_hello_is_gathered_before_routing() {
            let runtime = ScriptedRuntime::new("[Rule]\nFINAL,DIRECT\n", immediate_scan).await;
            let conn_log = ConnectionLog::new(16);
            let semaphore = Arc::new(Semaphore::new(4));
            let (sink, _written) = TunPacketSink::for_test(1500);
            let mut table = TransparentUdpSessionTable::new(TransparentUdpCapture::Tun(sink));
            let flow = TransparentUdpFlow {
                source: "127.0.0.1:40002".parse().unwrap(),
                destination: "127.0.0.1:443".parse().unwrap(),
            };
            let (first, second) =
                crate::runtime::http_inspect::quic_test_packets::split_initials(1);
            let handle = |table: &mut TransparentUdpSessionTable, payload: &Vec<u8>| {
                table
                    .handle_datagram(
                        flow,
                        payload.clone(),
                        crate::runtime::capture::udp_session_table::UdpDatagramContext {
                            snapshot: Arc::clone(&runtime.snapshot) as Arc<dyn CaptureSnapshot>,
                            conn_log: &conn_log,
                            semaphore: &semaphore,
                            idle_timeout: Duration::from_secs(30),
                            client_scope: GatewayClientScope::Local,
                        },
                    )
                    .unwrap();
            };
            handle(&mut table, &first);
            assert!(table.establishing.is_empty(), "routing waits for the hello");
            assert!(table.pending[&flow].hello.is_some());

            handle(&mut table, &second);
            assert_eq!(table.establishing.len(), 1);
            let pending = &table.pending[&flow];
            assert!(pending.hello.is_none());
            assert_eq!(pending.queued, [first, second]);
            table.shutdown().await;
            runtime.close().await;
        }

        #[tokio::test]
        async fn unobserved_process_lookup_does_not_hold_a_new_flow() {
            let runtime = ScriptedRuntime::new("[Rule]\nFINAL,DIRECT\n", gated_scan).await;
            assert!(!runtime.snapshot.router.observes_process());
            let conn_log = ConnectionLog::new(16);
            let EstablishOutcome::Session(_, session, replies, _) =
                runtime.establish(&conn_log).await
            else {
                panic!("a DIRECT flow must open a session");
            };
            let (_, live) = conn_log.snapshot_live().await;
            assert!(live[0].process.is_none(), "the scan is still held");

            SCAN_RELEASED.store(true, Ordering::Release);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let recorded = loop {
                let (_, live) = conn_log.snapshot_live().await;
                if let Some(process) = live[0].process.clone() {
                    break process;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "process was not backfilled"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            };
            assert_eq!(recorded.pid, Some(4242));
            assert_eq!(recorded.name.as_deref(), Some("scripted-app"));
            session.shutdown().await;
            if let Some(replies) = replies {
                replies.abort();
            }
            runtime.close().await;
        }

        #[tokio::test]
        async fn process_rules_see_the_lookup_before_routing_a_new_flow() {
            let runtime = ScriptedRuntime::new(
                "[Rule]\nPROCESS-NAME,scripted-app,REJECT\nFINAL,DIRECT\n",
                immediate_scan,
            )
            .await;
            let conn_log = ConnectionLog::new(16);
            assert!(
                matches!(
                    runtime.establish(&conn_log).await,
                    EstablishOutcome::Blocked
                ),
                "the PROCESS-NAME rule must see the scanned process"
            );
            runtime.close().await;
        }

        #[tokio::test]
        async fn established_flow_refreshes_a_stale_route_once_and_keeps_sending() {
            let runtime = ScriptedRuntime::new("[Rule]\nFINAL,DIRECT\n", immediate_scan).await;
            let snapshot = &runtime.snapshot;
            let conn_log = ConnectionLog::new(16);
            let semaphore = Arc::new(Semaphore::new(1));
            let flow = TransparentUdpFlow {
                source: "127.0.0.1:40000".parse().unwrap(),
                destination: "192.0.2.1:9".parse().unwrap(),
            };
            let mut route = route_state();
            route.identity.revision = snapshot.revision;
            route.identity.policy = policy_identity_key("DIRECT");
            route.root_generation = snapshot.engine.policy_generation("DIRECT").unwrap();
            let (tx, mut packets) = mpsc::channel(4);
            let mut table = TransparentUdpSessionTable::new(TransparentUdpCapture::Tproxy);
            table.sessions.insert(
                flow,
                ManagedSession {
                    route,
                    outbound: UdpSessionHandle::detached(tx),
                    replies: None,
                },
            );
            let send = |table: &mut TransparentUdpSessionTable, payload: &[u8]| {
                table
                    .handle_datagram(
                        flow,
                        payload.to_vec(),
                        crate::runtime::capture::udp_session_table::UdpDatagramContext {
                            snapshot: Arc::clone(snapshot) as Arc<dyn CaptureSnapshot>,
                            conn_log: &conn_log,
                            semaphore: &semaphore,
                            idle_timeout: Duration::from_secs(30),
                            client_scope: GatewayClientScope::Local,
                        },
                    )
                    .unwrap();
            };

            send(&mut table, b"fresh");
            assert!(table.pending.is_empty() && table.establishing.is_empty());
            assert_eq!(
                packets.try_recv().unwrap(),
                ("example.com".to_string(), 9, b"fresh".to_vec())
            );

            table.sessions.get_mut(&flow).unwrap().route.resolved_at =
                Instant::now() - UDP_ROUTE_CACHE_TTL;
            send(&mut table, b"stale");
            send(&mut table, b"again");
            assert!(table.pending.contains_key(&flow));
            assert_eq!(
                table.establishing.len(),
                1,
                "a pending refresh covers later packets of the stale route"
            );
            for payload in [b"stale", b"again"] {
                assert_eq!(
                    packets.try_recv().unwrap(),
                    ("example.com".to_string(), 9, payload.to_vec()),
                    "the current session keeps carrying packets during the refresh"
                );
            }
            table.shutdown().await;
            runtime.close().await;
        }

        #[tokio::test]
        async fn blocked_refresh_removes_and_retires_existing_udp_session() {
            tokio::time::timeout(Duration::from_secs(5), async {
                let runtime = ScriptedRuntime::new("[Rule]\nFINAL,REJECT\n", immediate_scan).await;
                let conn_log = ConnectionLog::new(16);
                let semaphore = Arc::new(Semaphore::new(2));
                let flow = TransparentUdpFlow {
                    source: "192.0.2.10:40010".parse().unwrap(),
                    destination: "198.51.100.1:443".parse().unwrap(),
                };
                let mut route = route_state();
                route.resolved_at = Instant::now() - UDP_ROUTE_CACHE_TTL;
                let (tx, mut packets) = mpsc::channel(4);
                let mut table = TransparentUdpSessionTable::new(TransparentUdpCapture::Tproxy);
                table.sessions.insert(
                    flow,
                    ManagedSession {
                        route,
                        outbound: UdpSessionHandle::detached(tx),
                        replies: None,
                    },
                );

                table
                    .handle_datagram(
                        flow,
                        b"trigger-refresh".to_vec(),
                        UdpDatagramContext {
                            snapshot: Arc::clone(&runtime.snapshot) as Arc<dyn CaptureSnapshot>,
                            conn_log: &conn_log,
                            semaphore: &semaphore,
                            idle_timeout: Duration::from_secs(30),
                            client_scope: GatewayClientScope::Local,
                        },
                    )
                    .unwrap();
                let (completed, outcome) = table.establishing.join_next().await.unwrap().unwrap();
                assert!(matches!(outcome, Ok(EstablishOutcome::Blocked)));
                table.apply_establish_outcome(completed, outcome);
                assert!(
                    !table.sessions.contains_key(&flow),
                    "Blocked refresh must remove the previously active session"
                );
                table.shutdown().await;
                assert!(packets.recv().await.is_some());
                assert!(packets.recv().await.is_none());
                runtime.close().await;
            })
            .await
            .unwrap();
        }

        #[tokio::test]
        async fn full_udp_queue_preserves_session_while_closed_retires_it() {
            tokio::time::timeout(Duration::from_secs(5), async {
                let runtime = ScriptedRuntime::new("[Rule]\nFINAL,DIRECT\n", immediate_scan).await;
                let snapshot = &runtime.snapshot;
                let conn_log = ConnectionLog::new(16);
                let semaphore = Arc::new(Semaphore::new(1));
                let flow = TransparentUdpFlow {
                    source: "192.0.2.10:40011".parse().unwrap(),
                    destination: "198.51.100.2:443".parse().unwrap(),
                };
                let mut route = route_state();
                route.identity.revision = snapshot.revision;
                route.identity.policy = policy_identity_key("DIRECT");
                route.root_generation = snapshot.engine.policy_generation("DIRECT").unwrap();
                route.host = "mock.example.test".into();
                let (tx, mut packets) = mpsc::channel(1);
                let mut table = TransparentUdpSessionTable::new(TransparentUdpCapture::Tproxy);
                table.sessions.insert(
                    flow,
                    ManagedSession {
                        route,
                        outbound: UdpSessionHandle::detached(tx),
                        replies: None,
                    },
                );
                let ctx = || UdpDatagramContext {
                    snapshot: Arc::clone(snapshot) as Arc<dyn CaptureSnapshot>,
                    conn_log: &conn_log,
                    semaphore: &semaphore,
                    idle_timeout: Duration::from_secs(30),
                    client_scope: GatewayClientScope::Local,
                };

                table
                    .handle_datagram(flow, b"first".to_vec(), ctx())
                    .unwrap();
                // Queue is full (capacity 1): excess datagram drops without retiring the session.
                table
                    .handle_datagram(flow, b"dropped-on-full".to_vec(), ctx())
                    .unwrap();
                assert!(table.sessions.contains_key(&flow));
                assert_eq!(packets.try_recv().unwrap().2, b"first");
                assert!(packets.try_recv().is_err());

                // Drained queue works again on the same preserved session.
                table
                    .handle_datagram(flow, b"after-drain".to_vec(), ctx())
                    .unwrap();
                assert_eq!(packets.try_recv().unwrap().2, b"after-drain");

                // Closed receiver retires the session on send_packet error.
                drop(packets);
                assert!(
                    table
                        .send_packet(flow, "mock.example.test".into(), 443, b"gone".to_vec())
                        .is_err()
                );
                assert!(!table.sessions.contains_key(&flow));
                table.shutdown().await;
                runtime.close().await;
            })
            .await
            .unwrap();
        }

        #[tokio::test]
        async fn adaptive_quic_refresh_preserves_active_session_and_reject_retires_it() {
            tokio::time::timeout(Duration::from_secs(5), async {
                let adaptive_runtime = ScriptedRuntime::new(
                    "[Proxy]\nAdaptive = direct, block-quic=adaptive\n[Rule]\nFINAL,Adaptive\n",
                    immediate_scan,
                )
                .await;
                let strict_block_runtime = ScriptedRuntime::new(
                    "[Proxy]\nStrict = direct, block-quic=on\n[Rule]\nFINAL,Strict\n",
                    immediate_scan,
                )
                .await;
                let reject_runtime =
                    ScriptedRuntime::new("[Rule]\nFINAL,REJECT\n", immediate_scan).await;
                let conn_log = ConnectionLog::new(16);
                let semaphore = Arc::new(Semaphore::new(4));
                let flow = TransparentUdpFlow {
                    source: "192.0.2.10:40020".parse().unwrap(),
                    destination: "198.51.100.77:443".parse().unwrap(),
                };
                // Record an explicit adaptive block against the literal IP host
                // while leaving the session's SNI absent (simulating LRU
                // eviction / host != sni). Refresh must probe the preserved SNI
                // and treat `NotHandshake` as allow rather than killing the live flow.
                crate::runtime::adaptive_quic::detector().note_tcp("198.51.100.77");
                assert_eq!(
                    crate::runtime::adaptive_quic::detector().decide("198.51.100.77", true),
                    crate::runtime::adaptive_quic::AdaptiveQuicVerdict::Block
                );
                let sni = "media-adaptive-refresh.example.test";
                let policy_key = policy_identity_key("Adaptive");
                let leaf_gen = adaptive_runtime
                    .snapshot
                    .engine
                    .policy_generation("Adaptive")
                    .unwrap();
                let mut route = TransparentUdpRouteState {
                    identity: TransparentUdpRouteIdentity {
                        revision: adaptive_runtime.snapshot.revision,
                        policy: policy_key,
                        leaf_name: "Adaptive".into(),
                        leaf_generation: leaf_gen,
                        smart_group: None,
                        smart_target_host: None,
                    },
                    // Force a policy generation mismatch so establish_session
                    // skips the leaf_is_current fast path and runs QuicAction::Adaptive.
                    root_generation: leaf_gen.wrapping_sub(1),
                    group_choices: Vec::new(),
                    host: "198.51.100.77".into(),
                    protocol: "QUIC",
                    resolved_at: Instant::now() - UDP_ROUTE_CACHE_TTL,
                };
                let (tx, mut packets) = mpsc::channel(8);
                let mut table = TransparentUdpSessionTable::new(TransparentUdpCapture::Tproxy);
                table.sessions.insert(
                    flow,
                    ManagedSession {
                        route: route.clone(),
                        outbound: UdpSessionHandle::detached(tx),
                        replies: None,
                    },
                );
                table.session_quic_snis.insert(flow, sni.into());

                // 1. Adaptive QUIC refresh with host != sni and NotHandshake must keep session alive.
                table
                    .handle_datagram(
                        flow,
                        b"active-quic-frame".to_vec(),
                        UdpDatagramContext {
                            snapshot: Arc::clone(&adaptive_runtime.snapshot)
                                as Arc<dyn CaptureSnapshot>,
                            conn_log: &conn_log,
                            semaphore: &semaphore,
                            idle_timeout: Duration::from_secs(30),
                            client_scope: GatewayClientScope::Local,
                        },
                    )
                    .unwrap();
                let (completed, outcome) = table.establishing.join_next().await.unwrap().unwrap();
                assert!(
                    matches!(outcome, Ok(EstablishOutcome::Route(_))),
                    "adaptive QUIC refresh must keep the active session alive"
                );
                table.apply_establish_outcome(completed, outcome);
                assert!(table.sessions.contains_key(&flow));
                assert_eq!(
                    table.session_quic_snis.get(&flow).map(String::as_str),
                    Some(sni)
                );
                assert_eq!(packets.try_recv().unwrap().2, b"active-quic-frame");

                // 2. Refresh to unconditional `block-quic=on` must retire the active session.
                table.sessions.get_mut(&flow).unwrap().route.resolved_at =
                    Instant::now() - UDP_ROUTE_CACHE_TTL;
                table
                    .handle_datagram(
                        flow,
                        b"trigger-strict-block".to_vec(),
                        UdpDatagramContext {
                            snapshot: Arc::clone(&strict_block_runtime.snapshot)
                                as Arc<dyn CaptureSnapshot>,
                            conn_log: &conn_log,
                            semaphore: &semaphore,
                            idle_timeout: Duration::from_secs(30),
                            client_scope: GatewayClientScope::Local,
                        },
                    )
                    .unwrap();
                let (completed, outcome) = table.establishing.join_next().await.unwrap().unwrap();
                assert!(matches!(outcome, Ok(EstablishOutcome::Blocked)));
                table.apply_establish_outcome(completed, outcome);
                assert!(!table.sessions.contains_key(&flow));
                assert!(!table.session_quic_snis.contains_key(&flow));

                // 3. Re-insert active session and verify explicit REJECT refresh still retires it.
                let (tx2, _packets2) = mpsc::channel(4);
                route.resolved_at = Instant::now() - UDP_ROUTE_CACHE_TTL;
                table.sessions.insert(
                    flow,
                    ManagedSession {
                        route,
                        outbound: UdpSessionHandle::detached(tx2),
                        replies: None,
                    },
                );
                table.session_quic_snis.insert(flow, sni.into());
                table
                    .handle_datagram(
                        flow,
                        b"trigger-reject".to_vec(),
                        UdpDatagramContext {
                            snapshot: Arc::clone(&reject_runtime.snapshot)
                                as Arc<dyn CaptureSnapshot>,
                            conn_log: &conn_log,
                            semaphore: &semaphore,
                            idle_timeout: Duration::from_secs(30),
                            client_scope: GatewayClientScope::Local,
                        },
                    )
                    .unwrap();
                let (completed, outcome) = table.establishing.join_next().await.unwrap().unwrap();
                assert!(matches!(outcome, Ok(EstablishOutcome::Blocked)));
                table.apply_establish_outcome(completed, outcome);
                assert!(
                    !table.sessions.contains_key(&flow),
                    "explicit REJECT refresh must retire the active QUIC session"
                );
                assert!(!table.session_quic_snis.contains_key(&flow));

                table.shutdown().await;
                adaptive_runtime.close().await;
                strict_block_runtime.close().await;
                reject_runtime.close().await;
            })
            .await
            .unwrap();
        }

        #[tokio::test]
        async fn incomplete_quic_client_hello_uses_short_assembly_timeout() {
            tokio::time::timeout(Duration::from_secs(5), async {
                let runtime = ScriptedRuntime::new("[Rule]\nFINAL,DIRECT\n", immediate_scan).await;
                let conn_log = ConnectionLog::new(16);
                let semaphore = Arc::new(Semaphore::new(4));
                let (sink, _written) = TunPacketSink::for_test(1500);
                let mut table = TransparentUdpSessionTable::new(TransparentUdpCapture::Tun(sink));
                let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let quic_flow = TransparentUdpFlow {
                    source: "127.0.0.1:40012".parse().unwrap(),
                    destination: target.local_addr().unwrap(),
                };
                let maintain_target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let maintain_flow = TransparentUdpFlow {
                    source: "127.0.0.1:40014".parse().unwrap(),
                    destination: maintain_target.local_addr().unwrap(),
                };
                let normal_flow = TransparentUdpFlow {
                    source: "192.0.2.10:40013".parse().unwrap(),
                    destination: "198.51.100.4:53".parse().unwrap(),
                };
                let (first, _second) =
                    crate::runtime::http_inspect::quic_test_packets::split_initials(1);
                let ctx = || UdpDatagramContext {
                    snapshot: Arc::clone(&runtime.snapshot) as Arc<dyn CaptureSnapshot>,
                    conn_log: &conn_log,
                    semaphore: &semaphore,
                    idle_timeout: Duration::from_secs(30),
                    client_scope: GatewayClientScope::Local,
                };
                table
                    .handle_datagram(quic_flow, first.clone(), ctx())
                    .unwrap();
                assert!(table.establishing.is_empty());
                assert!(table.pending[&quic_flow].hello.is_some());
                table.pending.insert(normal_flow, PendingFlow::new());
                let aged = Instant::now() - QUIC_HELLO_ASSEMBLY_TIMEOUT - Duration::from_millis(50);
                table.pending.get_mut(&quic_flow).unwrap().started = aged;
                table.pending.get_mut(&normal_flow).unwrap().started = aged;

                // run_next_background fires the hello timeout branch and spawns
                // establishment with quic_sni: None instead of dropping the flow.
                table.run_next_background().await;
                assert_eq!(
                    table.establishing.len(),
                    1,
                    "expired incomplete QUIC ClientHello must spawn establishment"
                );
                assert!(table.pending[&quic_flow].hello.is_none());
                assert_eq!(
                    table.pending[&quic_flow].queued,
                    std::slice::from_ref(&first)
                );
                assert!(
                    table.pending.contains_key(&normal_flow),
                    "non-hello pending flow must keep PENDING_FLOW_MAX_AGE"
                );

                // Completing establishment opens the session without SNI and forwards
                // the queued Initial packet to the destination.
                table.run_next_background().await;
                assert!(table.sessions.contains_key(&quic_flow));
                assert!(!table.session_quic_snis.contains_key(&quic_flow));
                let mut received = vec![0_u8; first.len() + 64];
                let len = target.recv(&mut received).await.unwrap();
                assert_eq!(&received[..len], first.as_slice());

                // maintain() must also flush timed-out incomplete hello flows into establishing.
                table
                    .handle_datagram(maintain_flow, first.clone(), ctx())
                    .unwrap();
                table.pending.get_mut(&maintain_flow).unwrap().started = aged;
                table.maintain();
                assert_eq!(table.establishing.len(), 1);
                assert!(table.pending[&maintain_flow].hello.is_none());
                table.run_next_background().await;
                assert!(table.sessions.contains_key(&maintain_flow));
                let len = maintain_target.recv(&mut received).await.unwrap();
                assert_eq!(&received[..len], first.as_slice());

                table.shutdown().await;
                runtime.close().await;
            })
            .await
            .unwrap();
        }
    }
}
