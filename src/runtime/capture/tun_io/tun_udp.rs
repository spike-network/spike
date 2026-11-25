//! Bounded dual-stack UDP sessions captured by the Linux TUN driver.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::runtime::capture::CaptureSnapshot;
use crate::runtime::capture::tun_tcp::TunUdpIo;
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
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;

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
    pub(crate) fn start<S: CaptureSnapshot>(
        io: TunUdpIo,
        state: Arc<ArcSwap<S>>,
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

async fn run_manager<S: CaptureSnapshot>(
    io: TunUdpIo,
    state: Arc<ArcSwap<S>>,
    conn_log: Arc<ConnectionLog>,
    semaphore: Arc<Semaphore>,
    idle_timeout: Duration,
    mut commands: mpsc::UnboundedReceiver<ManagerCommand>,
) -> Result<()> {
    let TunUdpIo {
        mut incoming,
        packet_sink,
    } = io;
    let mut sessions =
        TransparentUdpSessionTable::new(TransparentUdpCapture::Tun(packet_sink.clone()));
    let dns_permits = Arc::new(Semaphore::new(crate::runtime::dns::MAX_HIJACK_INFLIGHT));
    let mut maintenance = tokio::time::interval(CLOSED_SESSION_PRUNE_INTERVAL);
    maintenance.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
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
            _ = maintenance.tick(), if sessions.has_state() => sessions.maintain(),
            _ = sessions.run_next_background() => {}
            datagram = incoming.recv(), if accepting => {
                let Some(datagram) = datagram else {
                    break Err(anyhow::anyhow!("TUN UDP ingress stopped unexpectedly"));
                };
                let snapshot = state.load_full();
                let Some(gateway) = snapshot.gateway() else {
                    tracing::error!(
                        source = %datagram.flow.source,
                        destination = %datagram.flow.destination,
                        "TUN UDP datagram has no gateway policy"
                    );
                    continue;
                };
                let client_scope = match gateway.authorize(
                    datagram.flow.source,
                    datagram.flow.destination,
                    "TUN",
                ) {
                    Ok(scope) => scope,
                    Err(_) => continue,
                };
                if snapshot.dns().should_hijack(datagram.flow.destination)
                    || snapshot
                        .engine()
                        .table()
                        .is_tunnel_self_dns(datagram.flow.destination)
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
                    let resolver = Arc::clone(snapshot.dns());
                    let sink = packet_sink.clone();
                    sessions.spawn_auxiliary(async move {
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
                let flow = TransparentUdpFlow {
                    source: datagram.flow.source,
                    destination: datagram.flow.destination,
                };
                let snapshot: Arc<dyn CaptureSnapshot> = snapshot;
                if let Err(error) = sessions.handle_datagram(flow, datagram.payload, crate::runtime::capture::udp_session_table::UdpDatagramContext { snapshot, conn_log: &conn_log, semaphore: &semaphore, idle_timeout, client_scope }) {
                    tracing::debug!(error = %error, "dropping TUN UDP datagram");
                }
            }
        }
    };

    sessions.shutdown().await;
    tracing::info!("TUN UDP session manager stopped");
    outcome
}
