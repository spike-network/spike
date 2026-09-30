use super::*;

pub(crate) use crate::runtime::transport::datagram::UdpSessionPacket;
use crate::runtime::transport::datagram::{DatagramFeedback, DatagramObserver};

pub(super) type PolicyDatagramFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<PolicyDatagram>> + Send + 'a>>;

/// Idle deadline of one UDP session loop. Each `select!` turn pushes the
/// session's one timer back by the idle timeout, instead of registering a new
/// timer with the runtime for every datagram and dropping it again.
pub(super) struct IdleTimer {
    timeout: Duration,
    sleep: std::pin::Pin<Box<tokio::time::Sleep>>,
}

impl IdleTimer {
    pub(super) fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            sleep: Box::pin(tokio::time::sleep(timeout)),
        }
    }

    /// Completes once the timeout passes without another call.
    pub(super) fn restart(&mut self) -> &mut std::pin::Pin<Box<tokio::time::Sleep>> {
        self.sleep
            .as_mut()
            .reset(tokio::time::Instant::now() + self.timeout);
        &mut self.sleep
    }
}

pub(crate) struct UdpSessionHandle {
    pub(super) tx: Option<mpsc::Sender<UdpSessionPacket>>,
    pub(super) stop: Option<oneshot::Sender<()>>,
    pub(super) task: Option<JoinHandle<()>>,
    pub(super) suppress_smart_failure: Arc<AtomicBool>,
    pub(super) tracking: Option<UdpSessionTracking>,
}

pub(super) struct UdpSessionTracking {
    pub(super) conn_log: Arc<ConnectionLog>,
    pub(super) id: u64,
    pub(super) outcome: Arc<Mutex<Option<UdpSessionOutcome>>>,
}

#[derive(Clone)]
pub(super) struct UdpSessionOutcome {
    pub(super) ok: bool,
    pub(super) error: Option<String>,
}

pub(super) struct ReapingUdpSession {
    task: JoinHandle<()>,
    tracking: Option<UdpSessionTracking>,
    intentional: bool,
}

impl UdpSessionHandle {
    pub(crate) fn is_closed(&self) -> bool {
        self.tx.as_ref().is_none_or(mpsc::Sender::is_closed)
    }

    pub(crate) fn try_send(&self, host: String, port: u16, payload: Vec<u8>) -> Result<()> {
        self.tx
            .as_ref()
            .context("udp session is closed")?
            .try_send((host, port, payload))
            .map_err(|_| anyhow::anyhow!("udp session channel full or closed"))
    }

    /// A handle whose packets queue on `tx` with no session task behind it.
    #[cfg(any(test, feature = "bench-internals"))]
    pub(crate) fn detached(tx: mpsc::Sender<UdpSessionPacket>) -> Self {
        Self {
            tx: Some(tx),
            stop: None,
            task: None,
            suppress_smart_failure: Arc::new(AtomicBool::new(false)),
            tracking: None,
        }
    }

    pub(crate) async fn shutdown(mut self) {
        let Some(reaping) = self.take_reaping(true, false) else {
            return;
        };
        // The owned reaper survives cancellation of the caller. Otherwise a
        // cancelled manager shutdown could detach the task and lose tracking.
        let reaper = reaping.spawn_reaper();
        let _ = reaper.await;
    }

    /// Retire a superseded route immediately without creating a detached
    /// reaper task. This is used by SOCKS route churn, where repeated pinning
    /// could otherwise accumulate shutdown futures behind a stuck send.
    #[cfg(test)]
    pub(super) async fn abort(self) {
        let _ = self.begin_abort().spawn_reaper().await;
    }

    pub(super) fn begin_abort(mut self) -> ReapingUdpSession {
        self.take_reaping(true, true)
            .expect("live UDP session handle must own its task")
    }

    pub(super) fn begin_reap(mut self) -> ReapingUdpSession {
        self.take_reaping(false, false)
            .expect("closed UDP session handle must own its task")
    }

    fn take_reaping(
        &mut self,
        intentional: bool,
        abort_immediately: bool,
    ) -> Option<ReapingUdpSession> {
        if intentional {
            self.suppress_smart_failure.store(true, Ordering::Release);
        }
        drop(self.tx.take());
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let task = self.task.take()?;
        if abort_immediately {
            task.abort();
        }
        Some(ReapingUdpSession {
            task,
            tracking: self.tracking.take(),
            intentional,
        })
    }
}

impl Drop for UdpSessionHandle {
    fn drop(&mut self) {
        let Some(reaping) = self.take_reaping(true, true) else {
            return;
        };
        // Dropping a HashMap, an unpolled shutdown future, or a cancelled
        // packet handler must not detach the transport or leak its live
        // ConnectionLog entry. The reaper is strictly bounded.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(reaping.finish());
        }
    }
}

impl ReapingUdpSession {
    async fn finish(mut self) {
        let task_result =
            match tokio::time::timeout(UDP_SESSION_SHUTDOWN_GRACE, &mut self.task).await {
                Ok(result) => Some(result),
                Err(_) => {
                    self.task.abort();
                    tokio::time::timeout(UDP_SESSION_SHUTDOWN_GRACE, &mut self.task)
                        .await
                        .ok()
                }
            };
        finish_udp_session_tracking(self.tracking, self.intentional, task_result).await;
    }

    pub(super) fn spawn_reaper(self) -> JoinHandle<()> {
        tokio::spawn(self.finish())
    }
}

pub(super) async fn finish_udp_session_tracking(
    tracking: Option<UdpSessionTracking>,
    intentional: bool,
    task_result: Option<Result<(), tokio::task::JoinError>>,
) {
    if let Some(tracking) = tracking {
        // The session task normally finishes its own record. `finish` is
        // idempotent, so this also closes the live entry if cancellation
        // aborted the task before it reached its epilogue.
        let outcome = tracking
            .outcome
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let (ok, error) = if let Some(outcome) = outcome {
            (outcome.ok, outcome.error)
        } else if let Some(Err(error)) = task_result.as_ref()
            && error.is_panic()
        {
            (false, Some(format!("UDP session task panicked: {error}")))
        } else if intentional {
            (true, None)
        } else {
            let detail = match task_result {
                Some(Err(error)) => format!(": {error}"),
                Some(Ok(())) => " without reporting an outcome".to_string(),
                None => " and did not stop before the cleanup deadline".to_string(),
            };
            (
                false,
                Some(format!("UDP session task stopped unexpectedly{detail}")),
            )
        };
        tracking.conn_log.finish(tracking.id, ok, error).await;
    }
}

pub(super) struct SmartDatagramObserver {
    pub(super) engine: Weak<PolicyEngine>,
    pub(super) group: String,
    pub(super) member: String,
    pub(super) target_host: String,
    pub(super) first_sent_at: Option<Instant>,
    pub(super) feedback_reported: bool,
    pub(super) suppress_failure: Arc<AtomicBool>,
}

impl DatagramObserver for SmartDatagramObserver {
    fn sent(&mut self) {
        if self.first_sent_at.is_none() {
            self.first_sent_at = Some(Instant::now());
        }
    }

    fn response_timeout(&self) -> Option<Duration> {
        (!self.feedback_reported)
            .then_some(self.first_sent_at)
            .flatten()
            .map(|sent_at| {
                crate::runtime::group::SMART_SILENT_RESPONSE_TIMEOUT
                    .saturating_sub(sent_at.elapsed())
            })
    }

    fn success(&mut self) -> Option<DatagramFeedback<'_>> {
        if self.feedback_reported {
            return None;
        }
        self.feedback_reported = true;
        let delay = self.first_sent_at.unwrap_or_else(Instant::now).elapsed();
        let engine = self.engine.upgrade()?;
        Some(Box::pin(async move {
            engine
                .record_smart_first_rx(&self.group, &self.member, &self.target_host, "UDP", delay)
                .await;
        }))
    }

    fn failure(&mut self) -> Option<DatagramFeedback<'_>> {
        if self.feedback_reported
            || self.first_sent_at.is_none()
            || self.suppress_failure.load(Ordering::Acquire)
        {
            return None;
        }
        self.feedback_reported = true;
        let engine = self.engine.upgrade()?;
        Some(Box::pin(async move {
            engine
                .record_smart_failure(&self.group, &self.member, &self.target_host, "UDP")
                .await;
        }))
    }
}

pub(super) struct SmartDatagramContext {
    pub(super) group: String,
    pub(super) target_host: String,
}

#[derive(Clone, Default)]
pub(super) struct DatagramResolvers {
    pub(super) target: Option<Arc<DnsResolver>>,
    pub(super) probe: Option<Arc<DnsResolver>>,
    pub(super) suppress_smart_failure: Arc<AtomicBool>,
}

pub(super) struct OpenDatagramContext {
    pub(super) smart: Option<SmartDatagramContext>,
    pub(super) resolvers: DatagramResolvers,
}

// Keep the existing inline stream route; the observer extraction only shrinks datagrams.
#[allow(clippy::large_enum_variant)]
pub(super) enum PreparedUnderlying {
    None,
    Datagram(PolicyDatagram),
    DatagramDial(crate::runtime::outbound::h3_connect::PolicyDatagramDial),
    Stream(StreamUnderlying),
    Socks5 {
        control: AnyStream,
        datagram: PolicyDatagram,
    },
}

#[derive(Clone)]
pub(super) struct StreamUnderlying {
    pub(super) engine: Arc<PolicyEngine>,
    pub(super) policy: String,
    pub(super) server: String,
    pub(super) port: u16,
    pub(super) chain: Vec<String>,
    pub(super) probe_resolver: Option<Arc<DnsResolver>>,
    pub(super) reuse_scope: String,
    pub(super) datagram: Option<DatagramUnderlying>,
}

impl StreamUnderlying {
    pub(super) async fn dial(&self) -> Result<AnyStream> {
        self.engine
            .dial_chained(
                &self.policy,
                &self.server,
                self.port,
                self.chain.clone(),
                self.probe_resolver.clone(),
            )
            .await
            .with_context(|| {
                format!(
                    "stream underlying-proxy `{}` to {}:{}",
                    self.policy, self.server, self.port
                )
            })
    }
}

pub(super) async fn dial_shadowable_stream(
    underlying: Option<&StreamUnderlying>,
    server: &str,
    port: u16,
    shadow_tls: Option<&ShadowTlsConfig>,
    opts: DialOptions,
) -> Result<AnyStream> {
    let stream = match underlying {
        Some(underlying) => underlying.dial().await?,
        None => AnyStream::new(
            crate::runtime::outbound::tcp_connect(server, port, opts)
                .await
                .with_context(|| format!("connect stream proxy {server}:{port}"))?,
        ),
    };
    match shadow_tls {
        Some(config) => {
            crate::runtime::outbound::shadow_tls::wrap(stream, server, config, opts.timeout)
                .await
                .with_context(|| {
                    format!(
                        "ShadowTLS v{} UDP transport to {server}:{port}",
                        config.version().as_u8()
                    )
                })
        }
        None => Ok(stream),
    }
}

#[derive(Clone)]
pub(super) struct DatagramUnderlying {
    pub(super) engine: Arc<PolicyEngine>,
    pub(super) policy: String,
    pub(super) server: String,
    pub(super) chain: Vec<String>,
    pub(super) idle_timeout: Duration,
    pub(super) dial_options: DialOptions,
    pub(super) resolvers: DatagramResolvers,
}

impl DatagramUnderlying {
    pub(super) async fn udp_capable(&self) -> Result<bool> {
        let resolved = self
            .engine
            .resolve_udp_leaf_with_resolver(
                &self.policy,
                &self.server,
                self.resolvers.probe.clone(),
            )
            .await?;
        Ok(resolved.leaf.outbound.udp_capable())
    }

    pub(super) async fn dial(&self) -> Result<PolicyDatagram> {
        open_policy_datagram_inner(
            &self.engine,
            &self.policy,
            &self.server,
            self.chain.clone(),
            self.idle_timeout,
            self.dial_options,
            self.resolvers.clone(),
        )
        .await
        .with_context(|| {
            format!(
                "datagram underlying-proxy `{}` to {}",
                self.policy, self.server
            )
        })
    }

    pub(super) fn into_dialer(self) -> crate::runtime::outbound::h3_connect::PolicyDatagramDial {
        Arc::new(move || {
            let underlying = self.clone();
            Box::pin(async move { underlying.dial().await })
        })
    }
}

pub(crate) struct UdpSessionRoute {
    pub engine: Arc<PolicyEngine>,
    pub resolver: Arc<DnsResolver>,
    pub policy: String,
    pub group: String,
    pub rule: String,
    pub leaf_name: String,
    pub leaf: LeafPolicy,
    pub smart_group: Option<String>,
    pub smart_target_host: String,
    pub group_choices: Vec<UdpGroupChoice>,
    pub dns: crate::runtime::ControlConnectionDnsDecision,
    pub pre_matching: bool,
}

pub(crate) struct UdpSessionLog {
    pub peer: String,
    pub host: String,
    pub port: u16,
    pub kind: &'static str,
    /// A lookup still pending when the session opens fills the record in later.
    pub process: crate::runtime::process::ProcessMetadata,
    pub client: Option<crate::runtime::ControlClientMetadata>,
}

#[derive(Clone)]
pub(crate) enum UdpReplySink {
    Socks5 {
        socket: Arc<UdpSocket>,
        client: SocketAddr,
    },
    Channel(mpsc::Sender<UdpSessionPacket>),
    Transparent(Arc<TproxyUdpReplySocket>),
}

impl UdpReplySink {
    pub(super) async fn send(&self, host: &str, port: u16, payload: &[u8]) -> Result<()> {
        match self {
            Self::Socks5 { socket, client } => {
                let packet = encode_socks5_udp(host, port, payload);
                match socket.try_send_to(&packet, *client) {
                    Ok(written) if written == packet.len() => {}
                    Ok(written) => bail!(
                        "short SOCKS5 UDP reply: wrote {written} of {} bytes",
                        packet.len()
                    ),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        debug!(%host, port, "dropping SOCKS5 UDP reply because the socket is full");
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            Self::Channel(sender) => {
                match sender.try_send((host.to_string(), port, payload.to_vec())) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        debug!(%host, port, "dropping UDP reply because the bounded channel is full");
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        bail!("udp reply channel closed");
                    }
                }
            }
            Self::Transparent(socket) => {
                if !socket.try_send(payload)? {
                    debug!(%host, port, "dropping transparent UDP reply because the socket is full");
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod reply_sink_tests {
    use super::*;

    #[tokio::test]
    async fn full_reply_channel_drops_without_blocking() {
        let (sender, mut receiver) = mpsc::channel(1);
        sender
            .try_send(("first.example.test".into(), 53, vec![1]))
            .unwrap();
        let sink = UdpReplySink::Channel(sender);

        sink.send("second.example.test", 53, &[2]).await.unwrap();

        assert_eq!(
            receiver.recv().await.unwrap(),
            ("first.example.test".into(), 53, vec![1])
        );
        assert!(receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn closed_reply_channel_remains_an_error() {
        let (sender, receiver) = mpsc::channel(1);
        drop(receiver);
        let error = UdpReplySink::Channel(sender)
            .send("closed.example.test", 53, &[1])
            .await
            .unwrap_err();
        assert!(error.to_string().contains("channel closed"));
    }
}
