//! Shared cleanup helpers for the Linux transparent UDP session tables.

use crate::runtime::capture::CaptureSnapshot;
use crate::runtime::capture::tproxy::TproxyUdpReplyPool;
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
/// Shortest idle time a captured QUIC flow keeps its session. Clients resume quiet
/// QUIC connections after minutes, and servers that route by address and port drop
/// packets from the new source port a fresh session would use.
const QUIC_SESSION_MIN_IDLE: Duration = Duration::from_secs(180);

/// Idle timeout of a captured flow: the configured one, raised for QUIC.
fn session_idle_timeout(protocol: &str, configured: Duration) -> Duration {
    if protocol == "QUIC" {
        configured.max(QUIC_SESSION_MIN_IDLE)
    } else {
        configured
    }
}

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
    Tproxy(Arc<TproxyUdpReplyPool>),
    /// Flows that WireGuard peers send through this node; replies are
    /// encapsulated back to the peer.
    WireGuard(TunPacketSink),
}

impl TransparentUdpCapture {
    fn label(&self) -> &'static str {
        match self {
            Self::Tun(_) => "TUN",
            Self::Tproxy(_) => "TPROXY",
            Self::WireGuard(_) => "WireGuard",
        }
    }

    fn session_kind(&self) -> &'static str {
        match self {
            Self::Tun(_) => "tun-udp-session",
            Self::Tproxy(_) => "tproxy-udp-session",
            Self::WireGuard(_) => "wireguard-udp-session",
        }
    }

    fn reply_sink(
        &self,
        flow: TransparentUdpFlow,
        traffic: spike_transport::UdpTrafficContext,
        ingress_interface: u32,
    ) -> Result<(UdpReplySink, Option<JoinHandle<()>>)> {
        match self {
            Self::Tun(packet_sink) | Self::WireGuard(packet_sink) => {
                let _ = (traffic, ingress_interface);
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
            Self::Tproxy(reply_pool) => {
                let socket = reply_pool.reply_socket(
                    flow.destination,
                    flow.source,
                    traffic,
                    ingress_interface,
                )?;
                Ok((UdpReplySink::Transparent(Arc::new(socket)), None))
            }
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
    ingress_interface: u32,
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

    #[cfg(feature = "bench-internals")]
    pub(crate) fn insert_established_bench_session(
        &mut self,
        flow: TransparentUdpFlow,
        route: TransparentUdpRouteState,
    ) -> mpsc::Receiver<UdpSessionPacket> {
        let (tx, packets) = mpsc::channel(UDP_SESSION_QUEUE_SIZE);
        self.sessions.insert(
            flow,
            ManagedSession {
                route,
                outbound: UdpSessionHandle::detached(tx),
                replies: None,
            },
        );
        packets
    }

    #[cfg(feature = "bench-internals")]
    pub(crate) fn refresh_bench_route_timestamps(&mut self) {
        for session in self.sessions.values_mut() {
            session.route.resolved_at = Instant::now();
        }
    }

    #[cfg(feature = "bench-internals")]
    pub(crate) fn has_pending_flows(&self) -> bool {
        !self.pending.is_empty()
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
        self.handle_datagram_with_interface(flow, payload, 0, context)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn handle_tproxy_datagram(
        &mut self,
        flow: TransparentUdpFlow,
        payload: Vec<u8>,
        ingress_interface: u32,
        context: UdpDatagramContext<'_>,
    ) -> Result<()> {
        self.handle_datagram_with_interface(flow, payload, ingress_interface, context)
    }

    fn handle_datagram_with_interface(
        &mut self,
        flow: TransparentUdpFlow,
        payload: Vec<u8>,
        ingress_interface: u32,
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
                    ingress_interface,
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
                        pending_hello.ingress_interface = ingress_interface;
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
                ingress_interface,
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
                        ingress_interface,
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
            ingress_interface,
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
                ingress_interface: hello.ingress_interface,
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
    ingress_interface: u32,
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
        ingress_interface,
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
    let (reply_sink, replies) = capture.reply_sink(
        flow,
        conn_log.runtime_metrics().udp_traffic_context(),
        ingress_interface,
    )?;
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
        session_idle_timeout(protocol, idle_timeout),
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

#[cfg(test)]
mod tests;
