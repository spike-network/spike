use super::*;

pub(crate) type UdpSessionPacket = (String, u16, Vec<u8>);

pub(super) type PolicyDatagramFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<PolicyDatagram>> + Send + 'a>>;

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

/// Bidirectional datagram session provided by one resolved policy leaf.
///
/// Each packet retains its destination/source address and message boundary, so
/// another UDP-capable outbound can use this session as its transport.
pub(crate) struct PolicyDatagram {
    pub(super) tx: mpsc::Sender<UdpSessionPacket>,
    pub(super) rx: mpsc::Receiver<UdpSessionPacket>,
    pub(super) done: oneshot::Receiver<Result<()>>,
    pub(super) task: JoinHandle<()>,
    pub(super) smart_observer: Option<SmartDatagramObserver>,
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

impl PolicyDatagram {
    #[cfg(test)]
    pub(crate) async fn loopback_for_test() -> Result<Self> {
        let socket = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let (tx, mut requests) = mpsc::channel::<UdpSessionPacket>(64);
        let (replies, rx) = mpsc::channel::<UdpSessionPacket>(64);
        let (done_tx, done) = oneshot::channel();
        let task = tokio::spawn(async move {
            let result = async {
                let mut buffer = vec![0_u8; 65_535];
                loop {
                    tokio::select! {
                        request = requests.recv() => {
                            let Some((_host, port, payload)) = request else {
                                return Ok(());
                            };
                            socket
                                .send_to(&payload, (std::net::Ipv4Addr::LOCALHOST, port))
                                .await?;
                        }
                        received = socket.recv_from(&mut buffer) => {
                            let (length, peer) = received?;
                            replies
                                .send((peer.ip().to_string(), peer.port(), buffer[..length].to_vec()))
                                .await
                                .map_err(|_| anyhow::anyhow!("test policy datagram receiver closed"))?;
                        }
                    }
                }
            }
            .await;
            let _ = done_tx.send(result);
        });
        Ok(Self {
            tx,
            rx,
            done,
            task,
            smart_observer: None,
        })
    }

    pub(crate) async fn send(&mut self, host: String, port: u16, payload: Vec<u8>) -> Result<()> {
        if let Some(observer) = self.smart_observer.as_mut()
            && observer.first_sent_at.is_none()
        {
            observer.first_sent_at = Some(Instant::now());
        }
        let result = self
            .tx
            .send((host, port, payload))
            .await
            .map_err(|_| anyhow::anyhow!("policy datagram transport closed"));
        if result.is_err() {
            self.report_smart_failure().await;
        }
        result
    }

    pub(crate) async fn recv(&mut self) -> Result<UdpSessionPacket> {
        loop {
            let silent_remaining = self.smart_observer.as_ref().and_then(|observer| {
                (!observer.feedback_reported)
                    .then_some(observer.first_sent_at)
                    .flatten()
                    .map(|sent_at| {
                        crate::runtime::group::SMART_SILENT_RESPONSE_TIMEOUT
                            .saturating_sub(sent_at.elapsed())
                    })
            });
            let packet = if let Some(remaining) = silent_remaining {
                tokio::select! {
                    packet = self.rx.recv() => packet,
                    () = tokio::time::sleep(remaining) => {
                        self.report_smart_failure().await;
                        continue;
                    }
                }
            } else {
                self.rx.recv().await
            };
            if let Some(packet) = packet {
                self.report_smart_success().await;
                return Ok(packet);
            }
            break;
        }
        match (&mut self.done).await {
            // Every policy layer owns the same idle timeout. A clean inner
            // timeout must remain quiescent until the caller's timeout wins;
            // translating it into an error makes nested sessions race and
            // records successful UDP flows as failed.
            Ok(Ok(())) => std::future::pending().await,
            Ok(Err(error)) => {
                self.report_smart_failure().await;
                Err(error)
            }
            Err(_) => {
                self.report_smart_failure().await;
                bail!("policy datagram transport task stopped unexpectedly")
            }
        }
    }

    async fn report_smart_success(&mut self) {
        let Some(observer) = self.smart_observer.as_mut() else {
            return;
        };
        if observer.feedback_reported {
            return;
        }
        observer.feedback_reported = true;
        let delay = observer
            .first_sent_at
            .unwrap_or_else(Instant::now)
            .elapsed();
        let Some(engine) = observer.engine.upgrade() else {
            return;
        };
        engine
            .record_smart_first_rx(
                &observer.group,
                &observer.member,
                &observer.target_host,
                "UDP",
                delay,
            )
            .await;
    }

    async fn report_smart_failure(&mut self) {
        let Some(observer) = self.smart_observer.as_mut() else {
            return;
        };
        if observer.feedback_reported
            || observer.first_sent_at.is_none()
            || observer.suppress_failure.load(Ordering::Acquire)
        {
            return;
        }
        observer.feedback_reported = true;
        let Some(engine) = observer.engine.upgrade() else {
            return;
        };
        engine
            .record_smart_failure(
                &observer.group,
                &observer.member,
                &observer.target_host,
                "UDP",
            )
            .await;
    }
}

impl Drop for PolicyDatagram {
    fn drop(&mut self) {
        self.task.abort();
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
    pub process: Option<crate::runtime::ControlProcessMetadata>,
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
