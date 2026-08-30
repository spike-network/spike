//! Bounded dual-stack UDP sessions captured by the Linux TUN driver.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::runtime::capture::tun_tcp::{TunPacketSink, TunUdpDatagram, TunUdpFlow, TunUdpIo};
use crate::runtime::capture::udp_session_table::{prune_closed_sessions, retire_closed_flow};
use crate::runtime::control::RuntimeSnapshot;
use crate::runtime::control::readiness::RuntimeComponentGuard;
use crate::runtime::group::{UdpGroupChoice, policy_identity_key};
use crate::runtime::inbound::{group_for_policy, proxy_target_host};
use crate::runtime::router::{RequestMeta, classify_udp_protocol};
use crate::runtime::stats::ConnectionLog;
use crate::runtime::udp_relay::{
    UDP_ROUTE_CACHE_TTL, UdpReplySink, UdpSessionHandle, UdpSessionLog, UdpSessionPacket,
    UdpSessionRoute, open_udp_session,
};
use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};

const UDP_SESSION_QUEUE_SIZE: usize = 256;
const PENDING_QUEUE_MAX: usize = 16;
const MAX_PENDING_FLOWS: usize = 256;
const PENDING_FLOW_MAX_AGE: Duration = Duration::from_secs(30);
enum ManagerCommand {
    StopAccepting(oneshot::Sender<()>),
    Shutdown,
}

pub(crate) struct TunUdpRuntime {
    commands: mpsc::UnboundedSender<ManagerCommand>,
    task: JoinHandle<Result<()>>,
    accepting: bool,
}

impl TunUdpRuntime {
    pub(crate) fn start(
        io: TunUdpIo,
        state: Arc<ArcSwap<RuntimeSnapshot>>,
        conn_log: Arc<ConnectionLog>,
        semaphore: Arc<Semaphore>,
        idle_timeout: Duration,
        readiness_guard: RuntimeComponentGuard,
    ) -> Self {
        let (commands, command_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let _readiness_guard = readiness_guard;
            run_manager(io, state, conn_log, semaphore, idle_timeout, command_rx).await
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
            .map_err(|_| anyhow::anyhow!("TUN UDP manager stopped unexpectedly"))?;
        acknowledged
            .await
            .context("TUN UDP manager stopped before quiescing sessions")?;
        self.accepting = false;
        Ok(())
    }

    pub(crate) async fn shutdown(self) -> Result<()> {
        let _ = self.commands.send(ManagerCommand::Shutdown);
        self.task.await.context("join TUN UDP manager task")??;
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
struct SessionRouteIdentity {
    revision: u64,
    policy: String,
    leaf_name: String,
    leaf_generation: u64,
    smart_group: Option<String>,
    smart_target_host: Option<String>,
}

#[derive(Debug)]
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
    replies: JoinHandle<()>,
}

struct FlowMessage {
    datagram: TunUdpDatagram,
    snapshot: Arc<RuntimeSnapshot>,
    client_scope: crate::runtime::capture::gateway::GatewayClientScope,
}

impl ManagedSession {
    fn is_closed(&self) -> bool {
        self.outbound.is_closed()
    }

    async fn shutdown(self) {
        self.outbound.shutdown().await;
        self.replies.abort();
        let _ = self.replies.await;
    }
}

fn retire_session(reapers: &mut JoinSet<()>, session: ManagedSession) {
    reapers.spawn(session.shutdown());
}

fn send_session_packet(
    flow: TunUdpFlow,
    host: String,
    port: u16,
    payload: Vec<u8>,
    sessions: &mut HashMap<TunUdpFlow, ManagedSession>,
    reapers: &mut JoinSet<()>,
) -> Result<()> {
    let result = sessions
        .get(&flow)
        .context("TUN UDP session disappeared")?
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
    io: TunUdpIo,
    state: Arc<ArcSwap<RuntimeSnapshot>>,
    conn_log: Arc<ConnectionLog>,
    semaphore: Arc<Semaphore>,
    idle_timeout: Duration,
    mut commands: mpsc::UnboundedReceiver<ManagerCommand>,
) -> Result<()> {
    let TunUdpIo {
        mut incoming,
        packet_sink,
    } = io;
    let mut flows = HashMap::<TunUdpFlow, mpsc::Sender<FlowMessage>>::new();
    let mut workers = JoinSet::<(TunUdpFlow, Result<()>)>::new();
    let mut reapers = JoinSet::new();
    let dns_permits = Arc::new(Semaphore::new(crate::runtime::dns::MAX_HIJACK_INFLIGHT));
    let mut accepting = true;
    tracing::info!("TUN UDP session manager started");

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
            completed = workers.join_next(), if !workers.is_empty() => {
                match completed {
                    Some(Ok((flow, Ok(())))) => {
                        flows.remove(&flow);
                    }
                    Some(Ok((flow, Err(error)))) => {
                        flows.remove(&flow);
                        tracing::debug!(
                            source = %flow.source,
                            destination = %flow.destination,
                            %error,
                            "TUN UDP flow worker stopped"
                        );
                    }
                    Some(Err(error)) => {
                        tracing::debug!(%error, "TUN UDP flow worker failed");
                    }
                    None => {}
                }
            }
            datagram = incoming.recv(), if accepting => {
                let Some(datagram) = datagram else {
                    break Err(anyhow::anyhow!("TUN UDP ingress stopped unexpectedly"));
                };
                let snapshot = state.load_full();
                let Some(gateway) = snapshot.gateway.as_ref() else {
                    tracing::error!(
                        source = %datagram.flow.source,
                        destination = %datagram.flow.destination,
                        "TUN UDP datagram has no gateway policy"
                    );
                    continue;
                };
                let client_scope = match gateway
                    .authorize(
                        datagram.flow.source,
                        datagram.flow.destination,
                        "TUN",
                    )
                {
                    Ok(scope) => scope,
                    Err(_) => continue,
                };
                if snapshot
                    .dns
                    .should_hijack(datagram.flow.destination)
                {
                    let permit = match Arc::clone(&dns_permits).try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            tracing::debug!(
                                source = %datagram.flow.source,
                                destination = %datagram.flow.destination,
                                "dropping TUN DNS query at concurrency limit"
                            );
                            continue;
                        }
                    };
                    let resolver = Arc::clone(&snapshot.dns);
                    let sink = packet_sink.clone();
                    reapers.spawn(async move {
                        let _permit = permit;
                        match crate::runtime::dns::answer_udp_query_for_client(
                            &resolver,
                            &datagram.payload,
                            sink.max_udp_payload(),
                            datagram.flow.source,
                        ).await {
                            Ok(Some(response)) => {
                                if let Err(error) = sink.send_udp_reply(datagram.flow, &response).await {
                                    tracing::debug!(error = %error, "dropping TUN DNS reply");
                                }
                            }
                            Ok(None) => {}
                            Err(error) => {
                                tracing::debug!(error = %error, "dropping malformed TUN DNS query");
                            }
                        }
                    });
                    continue;
                }
                let flow = datagram.flow;
                let sender = match flows.get(&flow) {
                    Some(sender) => sender.clone(),
                    None => {
                        if let Err(error) = ensure_flow_capacity(flows.len(), workers.len()) {
                            tracing::debug!(%error, "dropping TUN UDP datagram");
                            continue;
                        }
                        let (sender, receiver) = mpsc::channel(PENDING_QUEUE_MAX);
                        let worker_conn_log = Arc::clone(&conn_log);
                        let worker_semaphore = Arc::clone(&semaphore);
                        let worker_sink = packet_sink.clone();
                        workers.spawn(async move {
                            let result = run_flow_worker(
                                receiver,
                                worker_conn_log,
                                worker_semaphore,
                                idle_timeout,
                                worker_sink,
                            )
                            .await;
                            (flow, result)
                        });
                        flows.insert(flow, sender.clone());
                        sender
                    }
                };
                if let Err(error) = sender.try_send(FlowMessage {
                    datagram,
                    snapshot,
                    client_scope,
                }) {
                    if matches!(error, mpsc::error::TrySendError::Closed(_)) {
                        flows.remove(&flow);
                    }
                    tracing::debug!(
                        source = %flow.source,
                        destination = %flow.destination,
                        "dropping TUN UDP datagram: flow queue is unavailable"
                    );
                }
            }
            completed = reapers.join_next(), if !reapers.is_empty() => {
                if let Some(Err(error)) = completed {
                    tracing::debug!(error = %error, "TUN UDP session reaper failed");
                }
            }
        }
    };

    flows.clear();
    while let Some(result) = workers.join_next().await {
        if let Ok((_, Err(error))) = result {
            tracing::debug!(%error, "TUN UDP flow worker failed during shutdown");
        }
    }
    while let Some(result) = reapers.join_next().await {
        if let Err(error) = result {
            tracing::debug!(error = %error, "TUN UDP session reaper failed during shutdown");
        }
    }
    tracing::info!("TUN UDP session manager stopped");
    outcome
}

fn ensure_flow_capacity(flows: usize, workers: usize) -> Result<()> {
    if flows >= MAX_PENDING_FLOWS || workers >= MAX_PENDING_FLOWS {
        anyhow::bail!("TUN UDP pending-flow limit ({MAX_PENDING_FLOWS}) reached");
    }
    Ok(())
}

async fn flow_operation_with_timeout<F, T>(deadline: Duration, operation: F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    tokio::time::timeout(deadline, operation)
        .await
        .map_err(|_| anyhow::anyhow!("TUN UDP flow operation timed out after {deadline:?}"))?
}

#[cfg(test)]
mod flow_worker_tests {
    use super::*;

    #[test]
    fn pending_tun_udp_flows_are_globally_bounded() {
        assert!(ensure_flow_capacity(MAX_PENDING_FLOWS - 1, MAX_PENDING_FLOWS - 1).is_ok());
        assert!(ensure_flow_capacity(MAX_PENDING_FLOWS, 0).is_err());
        assert!(ensure_flow_capacity(0, MAX_PENDING_FLOWS).is_err());
    }

    #[tokio::test]
    async fn tun_udp_flow_operations_have_a_deadline() {
        let result = flow_operation_with_timeout(
            Duration::from_millis(1),
            std::future::pending::<Result<()>>(),
        )
        .await;
        assert!(result.unwrap_err().to_string().contains("timed out"));
    }
}

async fn run_flow_worker(
    mut messages: mpsc::Receiver<FlowMessage>,
    conn_log: Arc<ConnectionLog>,
    semaphore: Arc<Semaphore>,
    idle_timeout: Duration,
    packet_sink: TunPacketSink,
) -> Result<()> {
    let mut sessions = HashMap::<TunUdpFlow, ManagedSession>::new();
    let mut reapers = JoinSet::new();

    let outcome = loop {
        tokio::select! {
            message = messages.recv() => {
                let Some(message) = message else { break Ok(()); };
                if let Err(error) = flow_operation_with_timeout(
                    PENDING_FLOW_MAX_AGE,
                    handle_datagram(
                        message.datagram,
                        message.snapshot,
                        &conn_log,
                        &semaphore,
                        idle_timeout,
                        &packet_sink,
                        &mut sessions,
                        &mut reapers,
                        message.client_scope,
                    ),
                ).await {
                    tracing::debug!(%error, "dropping TUN UDP datagram");
                }
            }
            completed = reapers.join_next(), if !reapers.is_empty() => {
                if let Some(Err(error)) = completed {
                    tracing::debug!(%error, "TUN UDP session reaper failed");
                }
            }
            _ = tokio::time::sleep(idle_timeout) => {
                if messages.is_empty() { break Ok(()); }
            }
        }
    };

    for (_, session) in sessions.drain() {
        retire_session(&mut reapers, session);
    }
    while let Some(result) = reapers.join_next().await {
        if let Err(error) = result {
            tracing::debug!(%error, "TUN UDP session reaper failed during flow shutdown");
        }
    }
    outcome
}

#[allow(clippy::too_many_arguments)]
async fn handle_datagram(
    datagram: TunUdpDatagram,
    snapshot: Arc<RuntimeSnapshot>,
    conn_log: &Arc<ConnectionLog>,
    semaphore: &Arc<Semaphore>,
    idle_timeout: Duration,
    packet_sink: &TunPacketSink,
    sessions: &mut HashMap<TunUdpFlow, ManagedSession>,
    reapers: &mut JoinSet<()>,
    client_scope: crate::runtime::capture::gateway::GatewayClientScope,
) -> Result<()> {
    retire_closed_flow(
        sessions,
        &datagram.flow,
        ManagedSession::is_closed,
        |session| retire_session(reapers, session),
    );

    let destination = datagram.flow.destination;
    if let Some(host) = sessions
        .get(&datagram.flow)
        .filter(|session| {
            snapshot
                .engine
                .policy_generation_by_key(&session.route.identity.policy)
                .is_some_and(|generation| session.route.is_fresh(snapshot.revision, generation))
        })
        .map(|session| session.route.host.clone())
    {
        return send_session_packet(
            datagram.flow,
            host,
            destination.port(),
            datagram.payload,
            sessions,
            reapers,
        );
    }

    let fake_domain = snapshot.dns.fake_ip_domain(destination.ip()).await;
    let host = fake_domain
        .clone()
        .unwrap_or_else(|| destination.ip().to_string());
    let protocol = sessions.get(&datagram.flow).map_or_else(
        || classify_udp_protocol(&datagram.payload, destination.port()),
        |session| session.route.protocol,
    );
    let gateway_interfaces = snapshot
        .gateway
        .as_ref()
        .map(|gateway| gateway.plan().interfaces.as_slice())
        .unwrap_or_default();
    let (process, mut client_metadata) = tokio::join!(
        snapshot.process_metadata.resolve(
            crate::runtime::process::TransportProtocol::Udp,
            datagram.flow.source,
            destination,
            client_scope,
        ),
        snapshot.client_metadata.resolve(
            datagram.flow.source.ip(),
            client_scope,
            gateway_interfaces,
        ),
    );
    snapshot.devices.enrich(&mut client_metadata);
    let mut meta = RequestMeta {
        host: host.clone(),
        port: destination.port(),
        ip: fake_domain.is_none().then_some(destination.ip()),
        src_ip: Some(datagram.flow.source.ip()),
        src_port: Some(datagram.flow.source.port()),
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
    if let Some(policy) = crate::runtime::reject::RejectPolicy::from_name(&route.policy) {
        respond_to_rejected_udp(
            &snapshot.general,
            packet_sink,
            datagram.flow,
            &datagram.payload,
            &host,
            policy,
        )
        .await?;
        return Ok(());
    }
    let root_generation = snapshot
        .engine
        .policy_generation(&route.policy)
        .with_context(|| format!("unknown UDP policy `{}`", route.policy))?;
    if sessions.get(&datagram.flow).is_some_and(|session| {
        session
            .route
            .leaf_is_current(snapshot.revision, &route.policy, root_generation)
    }) {
        let session = sessions
            .get_mut(&datagram.flow)
            .context("matched TUN UDP session disappeared")?;
        let wire_host = snapshot
            .engine
            .table()
            .find_leaf(&session.route.identity.leaf_name)
            .map_or_else(
                || host.clone(),
                |leaf| proxy_target_host(&host, proxy_target, &leaf.outbound),
            );
        session.route.identity.policy = policy_identity_key(&route.policy);
        session.route.host = wire_host.clone();
        session.route.resolved_at = Instant::now();
        return send_session_packet(
            datagram.flow,
            wire_host,
            destination.port(),
            datagram.payload,
            sessions,
            reapers,
        );
    }
    let group = group_for_policy(&snapshot.engine, &route.policy);
    let previous_choices = sessions
        .get(&datagram.flow)
        .filter(|session| {
            session.route.identity.revision == snapshot.revision
                && session
                    .route
                    .identity
                    .policy
                    .eq_ignore_ascii_case(&route.policy)
        })
        .map(|session| session.route.group_choices.clone());
    let resolved = if let Some(previous) = previous_choices {
        snapshot
            .engine
            .revalidate_datagram_leaf(&route.policy, &host, &previous)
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
    if let crate::runtime::outbound::Outbound::Reject(policy) = &resolved.leaf.outbound {
        respond_to_rejected_udp(
            &snapshot.general,
            packet_sink,
            datagram.flow,
            &datagram.payload,
            &host,
            *policy,
        )
        .await?;
        return Ok(());
    }
    if snapshot
        .general
        .blocks_transparent_udp(protocol, &resolved.leaf)
    {
        tracing::debug!(
            policy = %route.policy,
            leaf = %resolved.leaf_name,
            "blocked transparent QUIC datagram"
        );
        return Ok(());
    }
    if protocol.eq_ignore_ascii_case("QUIC")
        && snapshot.http_inspect.should_drop_quic(
            datagram.flow.source.ip(),
            &host,
            destination.port(),
            &datagram.payload,
        )
    {
        tracing::debug!(
            %host,
            port = destination.port(),
            "blocked transparent QUIC datagram (MITM auto-quic-block)"
        );
        return Ok(());
    }
    let wire_host = proxy_target_host(&host, proxy_target, &resolved.leaf.outbound);
    let leaf_generation = snapshot
        .engine
        .policy_generation(&resolved.leaf_name)
        .with_context(|| format!("unknown UDP leaf `{}`", resolved.leaf_name))?;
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
        host: wire_host.clone(),
        protocol,
        resolved_at: Instant::now(),
    };

    if sessions
        .get(&datagram.flow)
        .is_some_and(|session| !session.route.same_transport(&session_route))
        && let Some(session) = sessions.remove(&datagram.flow)
    {
        retire_session(reapers, session);
    }

    if let Some(session) = sessions.get_mut(&datagram.flow) {
        session.route = session_route;
    } else {
        prune_closed_sessions(sessions, ManagedSession::is_closed, |session| {
            retire_session(reapers, session);
        });
        let permit = Arc::clone(semaphore)
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!("connection limit reached for TUN UDP flow"))?;
        let (reply_tx, mut reply_rx) = mpsc::channel::<UdpSessionPacket>(UDP_SESSION_QUEUE_SIZE);
        let outbound = open_udp_session(
            UdpReplySink::Channel(reply_tx),
            UdpSessionLog {
                peer: datagram.flow.source.to_string(),
                host: host.clone(),
                port: destination.port(),
                kind: "tun-udp-session",
                process: route.process.clone(),
                client: route.client.clone(),
            },
            UdpSessionRoute {
                dns: crate::runtime::inbound::connection_dns_decision(
                    &host,
                    &route.resolved_addresses,
                ),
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
                smart_target_host: host.clone(),
            },
            Arc::clone(conn_log),
            idle_timeout,
            snapshot.engine.dial_options(),
            Some(permit),
        )
        .await?;
        let flow = datagram.flow;
        let sink = packet_sink.clone();
        let replies = tokio::spawn(async move {
            while let Some((_host, _port, payload)) = reply_rx.recv().await {
                if let Err(error) = sink.send_udp_reply(flow, &payload).await {
                    tracing::debug!(
                        source = %flow.source,
                        destination = %flow.destination,
                        error = %error,
                        "dropping TUN UDP reply"
                    );
                }
            }
        });
        sessions.insert(
            datagram.flow,
            ManagedSession {
                route: session_route,
                outbound,
                replies,
            },
        );
    }
    send_session_packet(
        datagram.flow,
        wire_host,
        destination.port(),
        datagram.payload,
        sessions,
        reapers,
    )
}

async fn respond_to_rejected_udp(
    general: &crate::runtime::general::GeneralSettings,
    packet_sink: &TunPacketSink,
    flow: TunUdpFlow,
    payload: &[u8],
    host: &str,
    policy: crate::runtime::reject::RejectPolicy,
) -> Result<()> {
    match general.reject_tracker.decide(policy, host) {
        crate::runtime::reject::RejectDecision::Drop => {}
        crate::runtime::reject::RejectDecision::Respond(_) => {
            packet_sink.send_udp_admin_prohibited(flow, payload).await?;
        }
    }
    Ok(())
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
    fn tun_session_route_reuses_leaf_until_revision_or_generation_changes() {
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
        // TTL/rule refresh writes through the same normalization used when a
        // route is created, so the next packet keeps the borrowed O(1) lookup.
        mixed_case.identity.policy = policy_identity_key("mIXEDcASEgROUP");
        assert_eq!(mixed_case.identity.policy, first_packet_key);
        assert!(mixed_case.leaf_is_current(7, "MIXEDCASEGROUP", 11));
    }
}
