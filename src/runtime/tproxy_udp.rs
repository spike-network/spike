//! Bounded IPv4 UDP sessions accepted through a Linux TPROXY socket.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::runtime::control::RuntimeSnapshot;
use crate::runtime::inbound::{group_for_policy, resolve_policy_meta};
use crate::runtime::readiness::RuntimeComponentGuard;
use crate::runtime::router::RequestMeta;
use crate::runtime::stats::ConnectionLog;
use crate::runtime::tproxy::{
    TproxyUdpDatagram, TproxyUdpReplySocket, recv_tproxy_udp, send_tproxy_udp_reply,
};
use crate::runtime::udp_relay::{
    UdpReplySink, UdpSessionHandle, UdpSessionLog, UdpSessionRoute, open_udp_session,
};
use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use std::collections::{HashMap, hash_map::Entry};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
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
}

struct ManagedSession {
    route: SessionRouteIdentity,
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

async fn run_manager(
    socket: UdpSocket,
    state: Arc<ArcSwap<RuntimeSnapshot>>,
    conn_log: Arc<ConnectionLog>,
    semaphore: Arc<Semaphore>,
    idle_timeout: Duration,
    mut commands: mpsc::UnboundedReceiver<ManagerCommand>,
) -> Result<()> {
    let mut sessions = HashMap::new();
    let mut reapers = JoinSet::new();
    let dns_permits = Arc::new(Semaphore::new(crate::runtime::dns::MAX_HIJACK_INFLIGHT));
    let mut accepting = true;
    tracing::info!("Linux TPROXY IPv4 UDP session manager started");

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
            datagram = recv_tproxy_udp(&socket), if accepting => {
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
                if gateway
                    .authorize(
                        SocketAddr::V4(datagram.source),
                        SocketAddr::V4(datagram.destination),
                        "TPROXY",
                    )
                    .is_err()
                {
                    continue;
                }
                if snapshot
                    .dns
                    .should_hijack(SocketAddr::V4(datagram.destination))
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
                    reapers.spawn(async move {
                        let _permit = permit;
                        match crate::runtime::dns::answer_udp_query(
                            &resolver,
                            &datagram.payload,
                            u16::MAX as usize,
                        ).await {
                            Ok(response) => {
                                if let Err(error) = send_tproxy_udp_reply(
                                    datagram.destination,
                                    datagram.source,
                                    &response,
                                ).await {
                                    tracing::debug!(error = %error, "dropping TPROXY DNS reply");
                                }
                            }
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
                    &mut reapers,
                ).await {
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

    for (_, session) in sessions.drain() {
        retire_session(&mut reapers, session);
    }
    while let Some(result) = reapers.join_next().await {
        if let Err(error) = result {
            tracing::debug!(error = %error, "TPROXY UDP session reaper failed during shutdown");
        }
    }
    tracing::info!("Linux TPROXY IPv4 UDP session manager stopped");
    outcome
}

#[allow(clippy::too_many_arguments)]
async fn handle_datagram(
    datagram: TproxyUdpDatagram,
    snapshot: Arc<RuntimeSnapshot>,
    conn_log: &Arc<ConnectionLog>,
    semaphore: &Arc<Semaphore>,
    idle_timeout: Duration,
    sessions: &mut HashMap<TransparentUdpFlow, ManagedSession>,
    reapers: &mut JoinSet<()>,
) -> Result<()> {
    let closed_flows = sessions
        .iter()
        .filter_map(|(flow, session)| session.is_closed().then_some(*flow))
        .collect::<Vec<_>>();
    for flow in closed_flows {
        if let Some(session) = sessions.remove(&flow) {
            retire_session(reapers, session);
        }
    }

    let flow = TransparentUdpFlow {
        source: datagram.source,
        destination: datagram.destination,
    };
    let destination = SocketAddr::V4(datagram.destination);
    let fake_domain = snapshot.dns.fake_ip_domain(destination.ip()).await;
    let host = fake_domain
        .clone()
        .unwrap_or_else(|| destination.ip().to_string());
    let meta = RequestMeta {
        host: host.clone(),
        port: destination.port(),
        ip: fake_domain.is_none().then_some(destination.ip()),
        src_ip: Some(IpAddr::V4(*datagram.source.ip())),
        protocol: Some("UDP".into()),
        network_ssid: std::env::var("SPIKE_SSID")
            .ok()
            .filter(|value| !value.is_empty()),
        ..Default::default()
    };
    let route = resolve_policy_meta(
        &snapshot.general,
        &snapshot.router,
        &snapshot.dns,
        &snapshot.geoip,
        meta,
    )
    .await;
    if crate::runtime::general::GeneralSettings::is_reject_policy(&route.policy) {
        bail!("udp rejected by policy `{}`", route.policy);
    }
    let group = group_for_policy(&snapshot.engine, &route.policy);
    let resolved = snapshot
        .engine
        .resolve_udp_leaf(&route.policy, &host)
        .await?;
    let identity = SessionRouteIdentity {
        revision: snapshot.revision,
        policy: route.policy.clone(),
        leaf_name: resolved.leaf_name.clone(),
    };

    if sessions
        .get(&flow)
        .is_some_and(|session| session.route != identity)
        && let Some(session) = sessions.remove(&flow)
    {
        retire_session(reapers, session);
    }

    if let Entry::Vacant(entry) = sessions.entry(flow) {
        let permit = Arc::clone(semaphore)
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!("connection limit reached for TPROXY UDP flow"))?;
        let reply = Arc::new(TproxyUdpReplySocket::bind(
            datagram.destination,
            datagram.source,
        )?);
        let outbound = open_udp_session(
            UdpReplySink::Transparent(reply),
            UdpSessionLog {
                peer: datagram.source.to_string(),
                host: host.clone(),
                port: destination.port(),
                kind: "tproxy-udp-session",
            },
            UdpSessionRoute {
                engine: Arc::clone(&snapshot.engine),
                policy: route.policy,
                group,
                rule: route.rule,
                leaf_name: resolved.leaf_name,
                leaf: resolved.leaf,
                smart_group: resolved.smart_group,
                smart_target_host: host.clone(),
            },
            Arc::clone(conn_log),
            idle_timeout,
            snapshot.engine.dial_options(),
            Some(permit),
        )
        .await?;
        entry.insert(ManagedSession {
            route: identity,
            outbound,
        });
    }

    let session = sessions
        .get(&flow)
        .context("new TPROXY UDP session disappeared")?;
    if let Err(error) = session
        .outbound
        .try_send(host, destination.port(), datagram.payload)
    {
        if let Some(session) = sessions.remove(&flow) {
            retire_session(reapers, session);
        }
        return Err(error);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TransparentUdpFlow {
    source: std::net::SocketAddrV4,
    destination: std::net::SocketAddrV4,
}
