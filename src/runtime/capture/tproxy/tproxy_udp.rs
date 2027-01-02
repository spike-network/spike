//! Bounded IPv4/IPv6 UDP sessions accepted through Linux TPROXY sockets.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::runtime::capture::CaptureSnapshot;
use crate::runtime::capture::tproxy::{
    TPROXY_UDP_RECV_BATCH_SIZE, TproxyUdpDatagram, TproxyUdpRecvBatch, TproxyUdpReplyPool,
    recv_tproxy_udp_batch, try_recv_tproxy_udp_batch,
};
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

const TPROXY_RECV_BACKOFF_MAX: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TproxyRecvErrorAction {
    Continue,
    Backoff(Duration),
    Abort,
}

fn classify_tproxy_recv_error(
    error: &anyhow::Error,
    consecutive_errors: &mut u32,
) -> TproxyRecvErrorAction {
    if let Some(io_error) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>())
    {
        #[cfg(unix)]
        if matches!(
            io_error.raw_os_error(),
            Some(libc::EBADF) | Some(libc::ENOTSOCK) | Some(libc::EFAULT)
        ) {
            return TproxyRecvErrorAction::Abort;
        }
        if io_error.kind() == std::io::ErrorKind::InvalidData {
            *consecutive_errors = 0;
            return TproxyRecvErrorAction::Continue;
        }
    }
    let shift = (*consecutive_errors).min(8);
    *consecutive_errors = consecutive_errors.saturating_add(1);
    let delay = Duration::from_millis(1_u64 << shift).min(TPROXY_RECV_BACKOFF_MAX);
    TproxyRecvErrorAction::Backoff(delay)
}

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

const TPROXY_UDP_BATCH_ROUNDS: usize = 2;

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn dispatch_tproxy_datagram<S: CaptureSnapshot>(
    datagram: TproxyUdpDatagram,
    snapshot: &Arc<S>,
    traffic: &spike_transport::UdpTrafficContext,
    dns_permits: &Arc<Semaphore>,
    reply_pool: &Arc<TproxyUdpReplyPool>,
    sessions: &mut TransparentUdpSessionTable,
    conn_log: &Arc<ConnectionLog>,
    semaphore: &Arc<Semaphore>,
    idle_timeout: Duration,
) {
    traffic.received_on_index(datagram.ingress_interface, datagram.payload.len());
    dispatch_tproxy_datagram_inner(
        datagram,
        snapshot,
        Some(traffic),
        dns_permits,
        reply_pool,
        sessions,
        conn_log,
        semaphore,
        idle_timeout,
    );
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
fn dispatch_tproxy_datagram<S: CaptureSnapshot>(
    datagram: TproxyUdpDatagram,
    snapshot: &Arc<S>,
    dns_permits: &Arc<Semaphore>,
    reply_pool: &Arc<TproxyUdpReplyPool>,
    sessions: &mut TransparentUdpSessionTable,
    conn_log: &Arc<ConnectionLog>,
    semaphore: &Arc<Semaphore>,
    idle_timeout: Duration,
) {
    dispatch_tproxy_datagram_inner(
        datagram,
        snapshot,
        dns_permits,
        reply_pool,
        sessions,
        conn_log,
        semaphore,
        idle_timeout,
    );
}

#[allow(clippy::too_many_arguments)]
fn dispatch_tproxy_datagram_inner<S: CaptureSnapshot>(
    datagram: TproxyUdpDatagram,
    snapshot: &Arc<S>,
    #[cfg(target_os = "linux")] traffic: Option<&spike_transport::UdpTrafficContext>,
    dns_permits: &Arc<Semaphore>,
    reply_pool: &Arc<TproxyUdpReplyPool>,
    sessions: &mut TransparentUdpSessionTable,
    conn_log: &Arc<ConnectionLog>,
    semaphore: &Arc<Semaphore>,
    idle_timeout: Duration,
) {
    let Some(gateway) = snapshot.gateway() else {
        tracing::error!(
            source = %datagram.source,
            destination = %datagram.destination,
            "TPROXY UDP datagram has no gateway policy"
        );
        return;
    };
    let Ok(client_scope) = gateway.authorize(datagram.source, datagram.destination, "TPROXY")
    else {
        return;
    };
    if snapshot.dns().should_hijack(datagram.destination)
        || snapshot.engine().is_tunnel_self_dns(datagram.destination)
    {
        let permit = match Arc::clone(dns_permits).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                tracing::debug!(
                    source = %datagram.source,
                    destination = %datagram.destination,
                    "dropping TPROXY DNS query at concurrency limit"
                );
                return;
            }
        };
        let resolver = Arc::clone(snapshot.dns());
        let reply_pool = Arc::clone(reply_pool);
        #[cfg(target_os = "linux")]
        let traffic = traffic.cloned();
        sessions.spawn_auxiliary(async move {
            let _permit = permit;
            match crate::runtime::dns::answer_udp_query_for_client(
                &resolver,
                &datagram.payload,
                u16::MAX as usize,
                datagram.source,
            )
            .await
            {
                Ok(Some(response)) => {
                    match reply_pool
                        .send(datagram.destination, datagram.source, &response)
                        .await
                    {
                        // Like the DNS hijack listener, the reply counts
                        // on the query's ingress interface.
                        #[cfg(target_os = "linux")]
                        Ok(()) => {
                            if let Some(traffic) = &traffic {
                                traffic.sent_on_index(datagram.ingress_interface, response.len());
                            }
                        }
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
        return;
    }
    let flow = TransparentUdpFlow {
        source: datagram.source,
        destination: datagram.destination,
    };
    #[cfg(target_os = "linux")]
    let ingress_interface = datagram.ingress_interface;
    #[cfg(not(target_os = "linux"))]
    let ingress_interface = 0;
    let snapshot: Arc<dyn CaptureSnapshot> = Arc::clone(snapshot) as Arc<dyn CaptureSnapshot>;
    if let Err(error) = sessions.handle_tproxy_datagram(
        flow,
        datagram.payload,
        ingress_interface,
        crate::runtime::capture::udp_session_table::UdpDatagramContext {
            snapshot,
            conn_log,
            semaphore,
            idle_timeout,
            client_scope,
        },
    ) {
        tracing::debug!(error = %error, "dropping TPROXY UDP datagram");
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
    let reply_pool = Arc::new(TproxyUdpReplyPool::default());
    let mut sessions =
        TransparentUdpSessionTable::new(TransparentUdpCapture::Tproxy(Arc::clone(&reply_pool)));
    let dns_permits = Arc::new(Semaphore::new(crate::runtime::dns::MAX_HIJACK_INFLIGHT));
    let mut maintenance = tokio::time::interval(CLOSED_SESSION_PRUNE_INTERVAL);
    maintenance.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut accepting = true;
    let mut recv_batch = TproxyUdpRecvBatch::new();
    let mut received = Vec::with_capacity(TPROXY_UDP_RECV_BATCH_SIZE);
    let mut consecutive_recv_errors = 0_u32;
    let mut recv_backing_off = false;
    let recv_backoff = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(recv_backoff);
    #[cfg(target_os = "linux")]
    let traffic = conn_log.runtime_metrics().udp_traffic_context();
    let listener_port = socket
        .local_addr()
        .context("read transparent UDP listener address")?
        .port();
    tracing::info!("Linux TPROXY UDP session manager started");

    let outcome = 'manager: loop {
        tokio::select! {
            biased;
            command = commands.recv() => {
                match command {
                    Some(ManagerCommand::StopAccepting(acknowledge)) => {
                        accepting = false;
                        let _ = acknowledge.send(());
                    }
                    Some(ManagerCommand::Shutdown) | None => break 'manager Ok(()),
                }
            }
            _ = maintenance.tick(), if sessions.has_state() => sessions.maintain(),
            _ = sessions.run_next_background() => {}
            _ = &mut recv_backoff, if recv_backing_off => {
                recv_backing_off = false;
            }
            batch_res = recv_tproxy_udp_batch(&socket, &mut recv_batch, listener_port, &mut received), if accepting && !recv_backing_off => {
                if let Err(error) = batch_res {
                    match classify_tproxy_recv_error(&error, &mut consecutive_recv_errors) {
                        TproxyRecvErrorAction::Continue => {
                            tracing::debug!(error = %error, "dropping malformed TPROXY UDP datagram");
                            continue;
                        }
                        TproxyRecvErrorAction::Backoff(delay) => {
                            tracing::warn!(
                                error = %error,
                                consecutive_errors = consecutive_recv_errors,
                                backoff_ms = delay.as_millis(),
                                "TPROXY UDP recv failed; backing off"
                            );
                            recv_backoff.as_mut().reset(tokio::time::Instant::now() + delay);
                            recv_backing_off = true;
                            continue;
                        }
                        TproxyRecvErrorAction::Abort => {
                            tracing::error!(error = %error, "permanent TPROXY UDP recv failure; stopping manager");
                            break 'manager Err(error);
                        }
                    }
                }
                let snapshot = state.load_full();
                for round in 0..TPROXY_UDP_BATCH_ROUNDS {
                    if round > 0 {
                        tokio::task::consume_budget().await;
                        match try_recv_tproxy_udp_batch(&socket, &mut recv_batch, listener_port, &mut received) {
                            Ok(0) => break,
                            Ok(_) => {}
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                            Err(error) => {
                                let error = anyhow::Error::new(error);
                                match classify_tproxy_recv_error(&error, &mut consecutive_recv_errors) {
                                    TproxyRecvErrorAction::Continue => {
                                        tracing::debug!(error = %error, "dropping malformed TPROXY UDP datagram");
                                        continue;
                                    }
                                    TproxyRecvErrorAction::Backoff(delay) => {
                                        tracing::warn!(
                                            error = %error,
                                            consecutive_errors = consecutive_recv_errors,
                                            backoff_ms = delay.as_millis(),
                                            "TPROXY UDP recv failed; backing off"
                                        );
                                        recv_backoff
                                            .as_mut()
                                            .reset(tokio::time::Instant::now() + delay);
                                        recv_backing_off = true;
                                        break;
                                    }
                                    TproxyRecvErrorAction::Abort => {
                                        tracing::error!(error = %error, "permanent TPROXY UDP recv failure; stopping manager");
                                        break 'manager Err(error);
                                    }
                                }
                            }
                        }
                    }
                    let got = received.len();
                    for item in received.drain(..) {
                        match item {
                            Ok(datagram) => {
                                consecutive_recv_errors = 0;
                                #[cfg(target_os = "linux")]
                                dispatch_tproxy_datagram(
                                    datagram,
                                    &snapshot,
                                    &traffic,
                                    &dns_permits,
                                    &reply_pool,
                                    &mut sessions,
                                    &conn_log,
                                    &semaphore,
                                    idle_timeout,
                                );
                                #[cfg(not(target_os = "linux"))]
                                dispatch_tproxy_datagram(
                                    datagram,
                                    &snapshot,
                                    &dns_permits,
                                    &reply_pool,
                                    &mut sessions,
                                    &conn_log,
                                    &semaphore,
                                    idle_timeout,
                                );
                            }
                            Err(error) => {
                                let error = anyhow::Error::new(error);
                                match classify_tproxy_recv_error(&error, &mut consecutive_recv_errors) {
                                    TproxyRecvErrorAction::Continue => {
                                        tracing::debug!(error = %error, "dropping malformed TPROXY UDP datagram");
                                    }
                                    TproxyRecvErrorAction::Backoff(delay) => {
                                        tracing::warn!(
                                            error = %error,
                                            consecutive_errors = consecutive_recv_errors,
                                            backoff_ms = delay.as_millis(),
                                            "TPROXY UDP recv failed; backing off"
                                        );
                                        recv_backoff
                                            .as_mut()
                                            .reset(tokio::time::Instant::now() + delay);
                                        recv_backing_off = true;
                                    }
                                    TproxyRecvErrorAction::Abort => {
                                        tracing::error!(error = %error, "permanent TPROXY UDP recv failure; stopping manager");
                                        break 'manager Err(error);
                                    }
                                }
                            }
                        }
                    }
                    if got < TPROXY_UDP_RECV_BATCH_SIZE || recv_backing_off {
                        break;
                    }
                }
            }
        }
    };

    sessions.shutdown().await;
    tracing::info!("Linux TPROXY UDP session manager stopped");
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recv_error_classifier_aborts_permanent_errors_and_backs_off_repeated_failures() {
        let mut consecutive = 0_u32;

        #[cfg(unix)]
        {
            let ebadf = anyhow::Error::new(std::io::Error::from_raw_os_error(libc::EBADF));
            assert_eq!(
                classify_tproxy_recv_error(&ebadf, &mut consecutive),
                TproxyRecvErrorAction::Abort
            );
            let enotsock = anyhow::Error::new(std::io::Error::from_raw_os_error(libc::ENOTSOCK));
            assert_eq!(
                classify_tproxy_recv_error(&enotsock, &mut consecutive),
                TproxyRecvErrorAction::Abort
            );
        }

        let mut last_delay = Duration::ZERO;
        for _ in 0..12 {
            let transient = anyhow::Error::new(std::io::Error::other("mock-transient"));
            let TproxyRecvErrorAction::Backoff(delay) =
                classify_tproxy_recv_error(&transient, &mut consecutive)
            else {
                panic!("expected bounded backoff on repeated errors");
            };
            assert!(delay >= last_delay);
            assert!(delay <= TPROXY_RECV_BACKOFF_MAX);
            last_delay = delay;
        }
        assert_eq!(last_delay, TPROXY_RECV_BACKOFF_MAX);

        let malformed = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "mock-truncated",
        ));
        assert_eq!(
            classify_tproxy_recv_error(&malformed, &mut consecutive),
            TproxyRecvErrorAction::Continue
        );
        assert_eq!(consecutive, 0);
    }
}
