//! Bounded IPv4/IPv6 UDP sessions accepted through Linux TPROXY sockets.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::runtime::capture::CaptureSnapshot;
use crate::runtime::capture::tproxy::{TproxyUdpReplyPool, recv_tproxy_udp};
use crate::runtime::capture::udp_session_table::{
    CLOSED_SESSION_PRUNE_INTERVAL, TransparentUdpCapture, TransparentUdpFlow,
    TransparentUdpSessionTable,
};
use crate::runtime::observability::readiness::RuntimeComponentGuard;
use crate::runtime::stats::ConnectionLog;
use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;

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
    pub(crate) fn start<S: CaptureSnapshot>(
        socket: UdpSocket,
        state: Arc<ArcSwap<S>>,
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

async fn run_manager<S: CaptureSnapshot>(
    socket: UdpSocket,
    state: Arc<ArcSwap<S>>,
    conn_log: Arc<ConnectionLog>,
    semaphore: Arc<Semaphore>,
    idle_timeout: Duration,
    mut commands: mpsc::UnboundedReceiver<ManagerCommand>,
) -> Result<()> {
    let mut sessions = TransparentUdpSessionTable::new(TransparentUdpCapture::Tproxy);
    let dns_permits = Arc::new(Semaphore::new(crate::runtime::dns::MAX_HIJACK_INFLIGHT));
    let dns_reply_pool = Arc::new(TproxyUdpReplyPool::default());
    let mut maintenance = tokio::time::interval(CLOSED_SESSION_PRUNE_INTERVAL);
    maintenance.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut accepting = true;
    let mut recv_buf = vec![0_u8; u16::MAX as usize];
    #[cfg(target_os = "linux")]
    let traffic = conn_log.runtime_metrics().udp_traffic_context();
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
            _ = maintenance.tick(), if sessions.has_state() => sessions.maintain(),
            _ = sessions.run_next_background() => {}
            datagram = recv_tproxy_udp(&socket, &mut recv_buf, listener_port), if accepting => {
                let datagram = match datagram {
                    Ok(datagram) => datagram,
                    Err(error) => {
                        tracing::debug!(error = %error, "dropping malformed TPROXY UDP datagram");
                        continue;
                    }
                };
                #[cfg(target_os = "linux")]
                traffic.received_on_index(datagram.ingress_interface, datagram.payload.len());
                let snapshot = state.load_full();
                let Some(gateway) = snapshot.gateway() else {
                    tracing::error!(
                        source = %datagram.source,
                        destination = %datagram.destination,
                        "TPROXY UDP datagram has no gateway policy"
                    );
                    continue;
                };
                let client_scope = match gateway.authorize(
                    datagram.source,
                    datagram.destination,
                    "TPROXY",
                ) {
                    Ok(scope) => scope,
                    Err(_) => continue,
                };
                if snapshot.dns().should_hijack(datagram.destination)
                    || snapshot.engine().table().is_tunnel_self_dns(datagram.destination)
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
                    let resolver = Arc::clone(snapshot.dns());
                    let reply_pool = Arc::clone(&dns_reply_pool);
                    #[cfg(target_os = "linux")]
                    let traffic = traffic.clone();
                    sessions.spawn_auxiliary(async move {
                        let _permit = permit;
                        match crate::runtime::dns::answer_udp_query_for_client(
                            &resolver,
                            &datagram.payload,
                            u16::MAX as usize,
                            datagram.source,
                        ).await {
                            Ok(Some(response)) => {
                                match reply_pool.send(
                                    datagram.destination,
                                    datagram.source,
                                    &response,
                                ).await {
                                    // Like the DNS hijack listener, the reply counts
                                    // on the query's ingress interface.
                                    #[cfg(target_os = "linux")]
                                    Ok(()) => traffic
                                        .sent_on_index(datagram.ingress_interface, response.len()),
                                    #[cfg(not(target_os = "linux"))]
                                    Ok(()) => {}
                                    Err(error) => {
                                        tracing::debug!(error = %error, "dropping TPROXY DNS reply");
                                    }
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
                let flow = TransparentUdpFlow {
                    source: datagram.source,
                    destination: datagram.destination,
                };
                let snapshot: Arc<dyn CaptureSnapshot> = snapshot;
                if let Err(error) = sessions.handle_datagram(flow, datagram.payload, crate::runtime::capture::udp_session_table::UdpDatagramContext { snapshot, conn_log: &conn_log, semaphore: &semaphore, idle_timeout, client_scope }) {
                    tracing::debug!(error = %error, "dropping TPROXY UDP datagram");
                }
            }
        }
    };

    sessions.shutdown().await;
    tracing::info!("Linux TPROXY UDP session manager stopped");
    outcome
}
