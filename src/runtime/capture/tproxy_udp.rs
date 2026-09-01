//! Bounded IPv4/IPv6 UDP sessions accepted through Linux TPROXY sockets.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::runtime::capture::tproxy::{
    TproxyUdpDatagram, TproxyUdpReplyPool, TproxyUdpReplySocket, recv_tproxy_udp,
};
use crate::runtime::capture::udp_session_table::{
    CLOSED_SESSION_PRUNE_INTERVAL, prune_closed_sessions, retire_closed_flow,
};
use crate::runtime::control::RuntimeSnapshot;
use crate::runtime::control::readiness::RuntimeComponentGuard;
use crate::runtime::group::{UdpGroupChoice, policy_identity_key};
use crate::runtime::inbound::{group_for_policy, proxy_target_host};
use crate::runtime::router::{RequestMeta, classify_udp_protocol};
use crate::runtime::stats::ConnectionLog;
use crate::runtime::udp_relay::{
    UDP_ROUTE_CACHE_TTL, UdpReplySink, UdpSessionHandle, UdpSessionLog, UdpSessionRoute,
    open_udp_session,
};
use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};

enum ManagerCommand {
    StopAccepting(oneshot::Sender<()>),
    Shutdown,
}

pub(crate) struct TproxyUdpRuntime {
    commands: mpsc::UnboundedSender<ManagerCommand>,
    task: JoinHandle<Result<()>>,
    accepting: bool,
}

impl TproxyUdpRuntime {
    pub(crate) fn start(
        socket: UdpSocket,
        state: Arc<ArcSwap<RuntimeSnapshot>>,
        conn_log: Arc<ConnectionLog>,
        semaphore: Arc<Semaphore>,
        idle_timeout: Duration,
        readiness_guard: RuntimeComponentGuard,
    ) -> Self {
        let (commands, command_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let _readiness_guard = readiness_guard;
            run_manager(socket, state, conn_log, semaphore, idle_timeout, command_rx).await
        });
        Self {
            commands,
            task,
            accepting: true,
        }
    }

    pub(crate) async fn stop_accepting(&mut self) -> Result<()> {
        if !self.accepting {
            return Ok(());
        }
        let (acknowledge, acknowledged) = oneshot::channel();
        self.commands
            .send(ManagerCommand::StopAccepting(acknowledge))
            .map_err(|_| anyhow::anyhow!("Linux TPROXY UDP manager stopped unexpectedly"))?;
        acknowledged
            .await
            .context("Linux TPROXY UDP manager stopped before quiescing sessions")?;
        self.accepting = false;
        Ok(())
    }

    pub(crate) async fn shutdown(self) -> Result<()> {
        let _ = self.commands.send(ManagerCommand::Shutdown);
        self.task
            .await
            .context("join Linux TPROXY UDP manager task")??;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionRouteIdentity {
    revision: u64,
    policy: String,
    leaf_name: String,
    leaf_generation: u64,
    smart_group: Option<String>,
    smart_target_host: Option<String>,
}

#[derive(Debug, Clone)]
struct SessionRouteState {
    identity: SessionRouteIdentity,
    root_generation: u64,
    group_choices: Vec<UdpGroupChoice>,
    host: String,
    protocol: &'static str,
    resolved_at: Instant,
}

impl SessionRouteState {
    fn is_fresh(&self, revision: u64, root_generation: u64) -> bool {
        self.identity.revision == revision
            && self.root_generation == root_generation
            && self.resolved_at.elapsed() < UDP_ROUTE_CACHE_TTL
    }

    fn leaf_is_current(&self, revision: u64, policy: &str, root_generation: u64) -> bool {
        self.identity.revision == revision
            && self.identity.policy.eq_ignore_ascii_case(policy)
            && self.root_generation == root_generation
    }

    fn same_transport(&self, other: &Self) -> bool {
        self.identity == other.identity
    }
}

struct ManagedSession {
    route: SessionRouteState,
    outbound: UdpSessionHandle,
}

impl ManagedSession {
    fn is_closed(&self) -> bool {
        self.outbound.is_closed()
    }

    async fn shutdown(self) {
        self.outbound.shutdown().await;
    }
}

fn retire_session(reapers: &mut JoinSet<()>, session: ManagedSession) {
    reapers.spawn(session.shutdown());
}

/// Datagrams buffered per flow while its session is established off the
/// manager task. Bounded so a stalled dial cannot grow memory.
const PENDING_QUEUE_MAX: usize = 16;
/// Global cap for route-resolution/dial tasks and their pending-flow queues.
/// Existing sessions continue on their last route while this cap is full.
const MAX_PENDING_FLOWS: usize = 256;
/// Safety net for establish tasks that die without reporting (panic):
/// pending flows older than this are dropped by the maintenance tick.
const PENDING_FLOW_MAX_AGE: Duration = Duration::from_secs(30);

struct PendingFlow {
    queued: Vec<Vec<u8>>,
    started: Instant,
}

impl PendingFlow {
    fn queue(&mut self, payload: Vec<u8>) -> Result<()> {
        if self.queued.len() >= PENDING_QUEUE_MAX {
            bail!("TPROXY UDP pending-session queue is full");
        }
        self.queued.push(payload);
        Ok(())
    }
}

/// Result of the background route-resolution/dial for one flow.
enum EstablishOutcome {
    /// The resolved policy deliberately drops QUIC for this flow.
    Blocked,
    /// The leaf is still current: bump the route policy key, host, and TTL.
    Refresh { policy_key: String, host: String },
    /// Same transport identity: only the route metadata moved.
    Route(SessionRouteState),
    /// A transport was dialed, for a new flow or replacing the old one.
    Session(SessionRouteState, UdpSessionHandle),
}

fn send_session_packet(
    flow: TransparentUdpFlow,
    host: String,
    port: u16,
    payload: Vec<u8>,
    sessions: &mut HashMap<TransparentUdpFlow, ManagedSession>,
    reapers: &mut JoinSet<()>,
) -> Result<()> {
    let result = sessions
        .get(&flow)
        .context("TPROXY UDP session disappeared")?
        .outbound
        .try_send(host, port, payload);
    if result.is_err()
        && let Some(session) = sessions.remove(&flow)
    {
        retire_session(reapers, session);
    }
    result
}

async fn run_manager(
    socket: UdpSocket,
    state: Arc<ArcSwap<RuntimeSnapshot>>,
    conn_log: Arc<ConnectionLog>,
    semaphore: Arc<Semaphore>,
    idle_timeout: Duration,
    mut commands: mpsc::UnboundedReceiver<ManagerCommand>,
) -> Result<()> {
    let mut sessions = HashMap::new();
    let mut pending: HashMap<TransparentUdpFlow, PendingFlow> = HashMap::new();
    let mut establishing: JoinSet<(TransparentUdpFlow, Result<EstablishOutcome>)> = JoinSet::new();
    let mut reapers = JoinSet::new();
    let dns_permits = Arc::new(Semaphore::new(crate::runtime::dns::MAX_HIJACK_INFLIGHT));
    let dns_reply_pool = Arc::new(TproxyUdpReplyPool::default());
    let mut maintenance = tokio::time::interval(CLOSED_SESSION_PRUNE_INTERVAL);
    maintenance.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut accepting = true;
    let mut recv_buf = vec![0_u8; u16::MAX as usize];
    let listener_port = socket
        .local_addr()
        .context("read transparent UDP listener address")?
        .port();
    tracing::info!("Linux TPROXY UDP session manager started");

    let outcome = loop {
        tokio::select! {
            biased;
            command = commands.recv() => {
                match command {
                    Some(ManagerCommand::StopAccepting(acknowledge)) => {
                        accepting = false;
                        let _ = acknowledge.send(());
                    }
                    Some(ManagerCommand::Shutdown) | None => break Ok(()),
                }
            }
            _ = maintenance.tick(), if !sessions.is_empty() || !pending.is_empty() => {
                prune_closed_sessions(
                    &mut sessions,
                    ManagedSession::is_closed,
                    |session| retire_session(&mut reapers, session),
                );
                pending.retain(|_, flow| flow.started.elapsed() < PENDING_FLOW_MAX_AGE);
            }
            completed = establishing.join_next(), if !establishing.is_empty() => {
                match completed {
                    Some(Ok((flow, outcome))) => apply_establish_outcome(
                        flow,
                        outcome,
                        &mut sessions,
                        &mut pending,
                        &mut reapers,
                    ),
                    Some(Err(error)) => {
                        tracing::debug!(error = %error, "TPROXY UDP establish task failed");
                    }
                    None => {}
                }
            }
            datagram = recv_tproxy_udp(&socket, &mut recv_buf, listener_port), if accepting => {
                let datagram = match datagram {
                    Ok(datagram) => datagram,
                    Err(error) => {
                        tracing::debug!(error = %error, "dropping malformed TPROXY UDP datagram");
                        continue;
                    }
                };
                let snapshot = state.load_full();
                let Some(gateway) = snapshot.gateway.as_ref() else {
                    tracing::error!(
                        source = %datagram.source,
                        destination = %datagram.destination,
                        "TPROXY UDP datagram has no gateway policy"
                    );
                    continue;
                };
                let client_scope = match gateway
                    .authorize(
                        datagram.source,
                        datagram.destination,
                        "TPROXY",
                    )
                {
                    Ok(scope) => scope,
                    Err(_) => continue,
                };
                if snapshot
                    .dns
                    .should_hijack(datagram.destination)
                {
                    let permit = match Arc::clone(&dns_permits).try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            tracing::debug!(
                                source = %datagram.source,
                                destination = %datagram.destination,
                                "dropping TPROXY DNS query at concurrency limit"
                            );
                            continue;
                        }
                    };
                    let resolver = Arc::clone(&snapshot.dns);
                    let reply_pool = Arc::clone(&dns_reply_pool);
                    reapers.spawn(async move {
                        let _permit = permit;
                        match crate::runtime::dns::answer_udp_query_for_client(
                            &resolver,
                            &datagram.payload,
                            u16::MAX as usize,
                            datagram.source,
                        ).await {
                            Ok(Some(response)) => {
                                if let Err(error) = reply_pool.send(
                                    datagram.destination,
                                    datagram.source,
                                    &response,
                                ).await {
                                    tracing::debug!(error = %error, "dropping TPROXY DNS reply");
                                }
                            }
                            Ok(None) => {}
                            Err(error) => {
                                tracing::debug!(error = %error, "dropping malformed TPROXY DNS query");
                            }
                        }
                    });
                    continue;
                }
                if let Err(error) = handle_datagram(
                    datagram,
                    snapshot,
                    &conn_log,
                    &semaphore,
                    idle_timeout,
                    &mut sessions,
                    &mut pending,
                    &mut establishing,
                    &mut reapers,
                    client_scope,
                ) {
                    tracing::debug!(error = %error, "dropping TPROXY UDP datagram");
                }
            }
            completed = reapers.join_next(), if !reapers.is_empty() => {
                if let Some(Err(error)) = completed {
                    tracing::debug!(error = %error, "TPROXY UDP session reaper failed");
                }
            }
        }
    };

    // Unclaimed establish outcomes carry live session handles; aborting the
    // tasks drops them, and UdpSessionHandle::drop reaps the transport.
    establishing.shutdown().await;
    for (_, session) in sessions.drain() {
        retire_session(&mut reapers, session);
    }
    while let Some(result) = reapers.join_next().await {
        if let Err(error) = result {
            tracing::debug!(error = %error, "TPROXY UDP session reaper failed during shutdown");
        }
    }
    tracing::info!("Linux TPROXY UDP session manager stopped");
    outcome
}

/// Dispatches one datagram without awaiting route resolution or dialing:
/// those run in per-flow establish tasks so one slow dial cannot stall the
/// whole capture plane.
#[allow(clippy::too_many_arguments)]
fn handle_datagram(
    datagram: TproxyUdpDatagram,
    snapshot: Arc<RuntimeSnapshot>,
    conn_log: &Arc<ConnectionLog>,
    semaphore: &Arc<Semaphore>,
    idle_timeout: Duration,
    sessions: &mut HashMap<TransparentUdpFlow, ManagedSession>,
    pending: &mut HashMap<TransparentUdpFlow, PendingFlow>,
    establishing: &mut JoinSet<(TransparentUdpFlow, Result<EstablishOutcome>)>,
    reapers: &mut JoinSet<()>,
    client_scope: crate::runtime::capture::gateway::GatewayClientScope,
) -> Result<()> {
    let flow = TransparentUdpFlow {
        source: datagram.source,
        destination: datagram.destination,
    };
    retire_closed_flow(sessions, &flow, ManagedSession::is_closed, |session| {
        retire_session(reapers, session);
    });
    let port = datagram.destination.port();
    if let Some(session) = sessions.get(&flow) {
        let fresh = snapshot
            .engine
            .policy_generation_by_key(&session.route.identity.policy)
            .is_some_and(|generation| session.route.is_fresh(snapshot.revision, generation));
        if !fresh && !pending.contains_key(&flow) {
            // Refresh in the background; the packet below still travels the
            // stale route, which UDP_ROUTE_CACHE_TTL already tolerates.
            let _ = spawn_establish(
                datagram.source,
                datagram.destination,
                session.route.protocol,
                flow,
                snapshot,
                conn_log,
                semaphore,
                idle_timeout,
                Some(session.route.clone()),
                client_scope,
                Vec::new(),
                pending,
                establishing,
            );
        }
        let host = session.route.host.clone();
        return send_session_packet(flow, host, port, datagram.payload, sessions, reapers);
    }
    if let Some(pending_flow) = pending.get_mut(&flow) {
        return pending_flow.queue(datagram.payload);
    }
    prune_closed_sessions(sessions, ManagedSession::is_closed, |session| {
        retire_session(reapers, session);
    });
    spawn_establish(
        datagram.source,
        datagram.destination,
        classify_udp_protocol(&datagram.payload, port),
        flow,
        snapshot,
        conn_log,
        semaphore,
        idle_timeout,
        None,
        client_scope,
        datagram.payload.clone(),
        pending,
        establishing,
    )?;
    pending
        .get_mut(&flow)
        .context("pending TPROXY UDP flow disappeared")?
        .queue(datagram.payload)
}

#[allow(clippy::too_many_arguments)]
fn spawn_establish(
    source: SocketAddr,
    destination: SocketAddr,
    protocol: &'static str,
    flow: TransparentUdpFlow,
    snapshot: Arc<RuntimeSnapshot>,
    conn_log: &Arc<ConnectionLog>,
    semaphore: &Arc<Semaphore>,
    idle_timeout: Duration,
    previous: Option<SessionRouteState>,
    client_scope: crate::runtime::capture::gateway::GatewayClientScope,
    first_payload: Vec<u8>,
    pending: &mut HashMap<TransparentUdpFlow, PendingFlow>,
    establishing: &mut JoinSet<(TransparentUdpFlow, Result<EstablishOutcome>)>,
) -> Result<()> {
    ensure_establish_capacity(pending.len(), establishing.len())?;
    pending.insert(
        flow,
        PendingFlow {
            queued: Vec::new(),
            started: Instant::now(),
        },
    );
    let conn_log = Arc::clone(conn_log);
    let semaphore = Arc::clone(semaphore);
    establishing.spawn(async move {
        let outcome = establish_with_timeout(
            PENDING_FLOW_MAX_AGE,
            establish_session(
                source,
                destination,
                protocol,
                snapshot,
                conn_log,
                semaphore,
                idle_timeout,
                previous,
                client_scope,
                first_payload,
            ),
        )
        .await;
        (flow, outcome)
    });
    Ok(())
}

fn ensure_establish_capacity(pending: usize, establishing: usize) -> Result<()> {
    if pending >= MAX_PENDING_FLOWS || establishing >= MAX_PENDING_FLOWS {
        bail!("TPROXY UDP pending-flow limit ({MAX_PENDING_FLOWS}) reached");
    }
    Ok(())
}

async fn establish_with_timeout<F>(deadline: Duration, establish: F) -> Result<EstablishOutcome>
where
    F: Future<Output = Result<EstablishOutcome>>,
{
    tokio::time::timeout(deadline, establish)
        .await
        .map_err(|_| {
            anyhow::anyhow!("TPROXY UDP flow establishment timed out after {deadline:?}")
        })?
}

/// Resolves the route and, when the transport changed, dials the outbound.
/// Runs off the manager task; only this flow waits on it.
#[allow(clippy::too_many_arguments)]
async fn establish_session(
    source: SocketAddr,
    destination: SocketAddr,
    protocol: &'static str,
    snapshot: Arc<RuntimeSnapshot>,
    conn_log: Arc<ConnectionLog>,
    semaphore: Arc<Semaphore>,
    idle_timeout: Duration,
    previous: Option<SessionRouteState>,
    client_scope: crate::runtime::capture::gateway::GatewayClientScope,
    first_payload: Vec<u8>,
) -> Result<EstablishOutcome> {
    let dns_target = snapshot
        .dns
        .transparent_target(source.ip(), destination.ip())
        .await;
    let host = dns_target.host.clone();
    let gateway_interfaces = snapshot
        .gateway
        .as_ref()
        .map(|gateway| gateway.plan().interfaces.as_slice())
        .unwrap_or_default();
    let (process, mut client_metadata) = tokio::join!(
        snapshot.process_metadata.resolve(
            crate::runtime::process::TransportProtocol::Udp,
            source,
            destination,
            client_scope,
        ),
        snapshot
            .client_metadata
            .resolve(source.ip(), client_scope, gateway_interfaces),
    );
    snapshot.devices.enrich(&mut client_metadata);
    let mut meta = RequestMeta {
        host: host.clone(),
        port: destination.port(),
        ip: dns_target.ip,
        src_ip: Some(source.ip()),
        src_port: Some(source.port()),
        protocol: Some(protocol.into()),
        network_ssid: std::env::var("SPIKE_SSID")
            .ok()
            .filter(|value| !value.is_empty()),
        ..Default::default()
    };
    process.apply_to_request(&mut meta);
    client_metadata.apply_to_request(&mut meta);
    let route = crate::runtime::inbound::resolve_policy_meta_with_metadata(
        &snapshot.general,
        &snapshot.router,
        &snapshot.dns,
        &snapshot.geoip,
        meta,
        Some(process.control()),
        Some(client_metadata.control()),
    )
    .await;
    let proxy_target = route.proxy_target;
    if crate::runtime::general::GeneralSettings::is_reject_policy(&route.policy) {
        bail!("udp rejected by policy `{}`", route.policy);
    }
    let root_generation = snapshot
        .engine
        .policy_generation(&route.policy)
        .with_context(|| format!("unknown UDP policy `{}`", route.policy))?;
    if previous.as_ref().is_some_and(|previous| {
        previous.leaf_is_current(snapshot.revision, &route.policy, root_generation)
    }) {
        let wire_host = previous
            .as_ref()
            .and_then(|state| snapshot.engine.table().find_leaf(&state.identity.leaf_name))
            .map_or_else(
                || host.clone(),
                |leaf| proxy_target_host(&host, proxy_target, &leaf.outbound),
            );
        return Ok(EstablishOutcome::Refresh {
            policy_key: policy_identity_key(&route.policy),
            host: wire_host,
        });
    }
    let group = group_for_policy(&snapshot.engine, &route.policy);
    let previous_choices = previous
        .as_ref()
        .filter(|state| {
            state.identity.revision == snapshot.revision
                && state.identity.policy.eq_ignore_ascii_case(&route.policy)
        })
        .map(|state| state.group_choices.clone());
    let resolved = if let Some(choices) = previous_choices {
        snapshot
            .engine
            .revalidate_datagram_leaf(&route.policy, &host, &choices)
            .await?
    } else {
        snapshot
            .engine
            .resolve_datagram_leaf_with_resolver(
                &route.policy,
                &host,
                Some(Arc::clone(&snapshot.dns)),
            )
            .await?
    };
    if snapshot
        .general
        .blocks_transparent_udp(protocol, &resolved.leaf)
    {
        tracing::debug!(
            policy = %route.policy,
            leaf = %resolved.leaf_name,
            "blocked transparent QUIC datagram"
        );
        return Ok(EstablishOutcome::Blocked);
    }
    if protocol.eq_ignore_ascii_case("QUIC")
        && snapshot.http_inspect.should_drop_quic(
            source.ip(),
            &host,
            destination.port(),
            &first_payload,
        )
    {
        tracing::debug!(
            %host,
            port = destination.port(),
            "blocked transparent QUIC datagram (MITM auto-quic-block)"
        );
        return Ok(EstablishOutcome::Blocked);
    }
    let leaf_generation = snapshot
        .engine
        .policy_generation(&resolved.leaf_name)
        .with_context(|| format!("unknown UDP leaf `{}`", resolved.leaf_name))?;
    let wire_host = proxy_target_host(&host, proxy_target, &resolved.leaf.outbound);
    let smart_target_host = resolved
        .smart_group
        .as_ref()
        .map(|_| host.to_ascii_lowercase());
    let session_route = SessionRouteState {
        identity: SessionRouteIdentity {
            revision: snapshot.revision,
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
    let permit = semaphore
        .try_acquire_owned()
        .map_err(|_| anyhow::anyhow!("connection limit reached for TPROXY UDP flow"))?;
    let reply = Arc::new(TproxyUdpReplySocket::bind(destination, source)?);
    let outbound = open_udp_session(
        UdpReplySink::Transparent(reply),
        UdpSessionLog {
            peer: source.to_string(),
            host: host.clone(),
            port: destination.port(),
            kind: "tproxy-udp-session",
            process: route.process.clone(),
            client: route.client.clone(),
        },
        UdpSessionRoute {
            dns: crate::runtime::inbound::connection_dns_decision(&host, &route.resolved_addresses),
            pre_matching: route.pre_matching_reject,
            engine: Arc::clone(&snapshot.engine),
            resolver: Arc::clone(&snapshot.dns),
            policy: route.policy,
            group,
            rule: route.rule,
            leaf_name: resolved.leaf_name,
            leaf: resolved.leaf,
            smart_group: resolved.smart_group,
            group_choices: resolved.group_choices,
            smart_target_host: host,
        },
        conn_log,
        idle_timeout,
        snapshot.engine.dial_options(),
        Some(permit),
    )
    .await?;
    Ok(EstablishOutcome::Session(session_route, outbound))
}

/// Installs an establish outcome and flushes the datagrams queued while the
/// flow was pending. A vanished target session just drops the queue: the
/// next datagram restarts establishment, matching UDP loss semantics.
fn apply_establish_outcome(
    flow: TransparentUdpFlow,
    outcome: Result<EstablishOutcome>,
    sessions: &mut HashMap<TransparentUdpFlow, ManagedSession>,
    pending: &mut HashMap<TransparentUdpFlow, PendingFlow>,
    reapers: &mut JoinSet<()>,
) {
    let Some(pending_flow) = pending.remove(&flow) else {
        return;
    };
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(error) => {
            tracing::debug!(error = %error, "dropping TPROXY UDP flow: establishment failed");
            return;
        }
    };
    match outcome {
        EstablishOutcome::Blocked => return,
        EstablishOutcome::Refresh { policy_key, host } => {
            let Some(session) = sessions.get_mut(&flow) else {
                return;
            };
            session.route.identity.policy = policy_key;
            session.route.host = host;
            session.route.resolved_at = Instant::now();
        }
        EstablishOutcome::Route(route) => {
            let Some(session) = sessions.get_mut(&flow) else {
                return;
            };
            session.route = route;
        }
        EstablishOutcome::Session(route, outbound) => {
            if let Some(replaced) = sessions.remove(&flow) {
                retire_session(reapers, replaced);
            }
            sessions.insert(flow, ManagedSession { route, outbound });
        }
    }
    let port = flow.destination.port();
    for payload in pending_flow.queued {
        let Some(host) = sessions
            .get(&flow)
            .map(|session| session.route.host.clone())
        else {
            return;
        };
        if send_session_packet(flow, host, port, payload, sessions, reapers).is_err() {
            return;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TransparentUdpFlow {
    source: SocketAddr,
    destination: SocketAddr,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route_state() -> SessionRouteState {
        SessionRouteState {
            identity: SessionRouteIdentity {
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
    fn pending_flow_queue_is_bounded() {
        let mut flow = PendingFlow {
            queued: Vec::new(),
            started: Instant::now(),
        };
        for _ in 0..PENDING_QUEUE_MAX {
            flow.queue(vec![0u8; 8]).unwrap();
        }
        assert!(
            flow.queue(vec![0u8; 8]).is_err(),
            "a stalled dial must not grow the queue without bound"
        );
        assert_eq!(flow.queued.len(), PENDING_QUEUE_MAX);
    }

    #[test]
    fn pending_flow_and_task_counts_share_a_global_limit() {
        assert!(ensure_establish_capacity(MAX_PENDING_FLOWS - 1, MAX_PENDING_FLOWS - 1).is_ok());
        assert!(ensure_establish_capacity(MAX_PENDING_FLOWS, 0).is_err());
        assert!(ensure_establish_capacity(0, MAX_PENDING_FLOWS).is_err());
    }

    #[tokio::test]
    async fn pending_flow_establishment_has_a_deadline() {
        let outcome = establish_with_timeout(
            Duration::from_millis(1),
            std::future::pending::<Result<EstablishOutcome>>(),
        )
        .await;
        let Err(error) = outcome else {
            panic!("stalled establishment unexpectedly completed");
        };
        assert!(error.to_string().contains("timed out"), "{error:#}");
    }

    #[test]
    fn tproxy_session_route_reuses_leaf_until_revision_or_generation_changes() {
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
        let first_packet_key = mixed_case.identity.policy.clone();
        mixed_case.identity.policy = policy_identity_key("mIXEDcASEgROUP");
        assert_eq!(mixed_case.identity.policy, first_packet_key);
        assert!(mixed_case.leaf_is_current(7, "MIXEDCASEGROUP", 11));
    }
}
