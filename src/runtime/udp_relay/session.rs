use super::*;

pub(crate) use crate::runtime::transport::datagram::UdpSessionPacket;
use crate::runtime::transport::datagram::{DatagramFeedback, DatagramObserver};

pub(super) type PolicyDatagramFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<PolicyDatagram>> + Send + 'a>>;

/// Idle deadline of one UDP session loop. Each `select!` turn advances the
/// logical deadline in place without touching the runtime timer wheel; the
/// single underlying `Sleep` is only reset when it actually fires and the
/// session has seen activity since it was armed.
pub(super) struct IdleTimer {
    timeout: Duration,
    deadline: tokio::time::Instant,
    sleep: std::pin::Pin<Box<tokio::time::Sleep>>,
}

impl IdleTimer {
    pub(super) fn new(timeout: Duration) -> Self {
        let deadline = tokio::time::Instant::now() + timeout;
        Self {
            timeout,
            deadline,
            sleep: Box::pin(tokio::time::sleep_until(deadline)),
        }
    }

    /// Extends the idle deadline without rescheduling the timer wheel and
    /// completes once the timeout passes without another call.
    pub(super) fn restart(&mut self) -> IdleWait<'_> {
        self.deadline = tokio::time::Instant::now() + self.timeout;
        IdleWait { timer: self }
    }
}

pub(super) struct IdleWait<'a> {
    timer: &'a mut IdleTimer,
}

impl std::future::Future for IdleWait<'_> {
    type Output = ();

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        loop {
            if self.timer.sleep.as_mut().poll(cx).is_pending() {
                return std::task::Poll::Pending;
            }
            let now = tokio::time::Instant::now();
            if self.timer.deadline > now {
                let deadline = self.timer.deadline;
                self.timer.sleep.as_mut().reset(deadline);
                continue;
            }
            return std::task::Poll::Ready(());
        }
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

pub(crate) struct ReapingUdpSession {
    task: JoinHandle<()>,
    tracking: Option<UdpSessionTracking>,
    intentional: bool,
}

impl UdpSessionHandle {
    pub(crate) fn is_closed(&self) -> bool {
        self.tx.as_ref().is_none_or(mpsc::Sender::is_closed)
    }

    /// Enqueues a datagram without blocking.
    ///
    /// Returns `Ok(true)` if queued, `Ok(false)` if dropped because the bounded
    /// session queue is full, or `Err` if the session is closed.
    pub(crate) fn try_send(&self, host: String, port: u16, payload: Vec<u8>) -> Result<bool> {
        let tx = self.tx.as_ref().context("udp session is closed")?;
        match tx.try_send((host, port, payload)) {
            Ok(()) => Ok(true),
            Err(mpsc::error::TrySendError::Full(_)) => Ok(false),
            Err(mpsc::error::TrySendError::Closed(_)) => bail!("udp session is closed"),
        }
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

    pub(crate) fn begin_abort(mut self) -> ReapingUdpSession {
        self.take_reaping(true, true)
            .expect("live UDP session handle must own its task")
    }

    pub(crate) fn begin_reap(mut self) -> ReapingUdpSession {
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

    pub(crate) fn spawn_reaper(self) -> JoinHandle<()> {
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
    pub(super) preferred_source_port: Option<u16>,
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
    pub(super) probe_resolver: Option<Arc<DnsResolver>>,
    pub(super) open: crate::runtime::outbound::h3_connect::PolicyDatagramDial,
}

impl DatagramUnderlying {
    pub(super) async fn udp_capable(&self) -> Result<bool> {
        let resolved = self
            .engine
            .resolve_udp_leaf_with_resolver(&self.policy, &self.server, self.probe_resolver.clone())
            .await?;
        Ok(resolved.leaf.outbound.udp_capable())
    }

    pub(super) async fn dial(&self) -> Result<PolicyDatagram> {
        (self.open)().await
    }
}

pub(crate) struct UdpSessionRoute {
    pub preferred_source_port: Option<u16>,
    pub engine: Arc<PolicyEngine>,
    pub resolver: Arc<DnsResolver>,
    pub policy: String,
    pub group: String,
    pub rule: String,
    pub rule_value: Option<String>,
    pub matched_sub_rules: Vec<String>,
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
    pub protocol: &'static str,
    /// A lookup still pending when the session opens fills the record in later.
    pub process: crate::runtime::process::ProcessMetadata,
    pub client: Option<crate::runtime::ControlClientMetadata>,
}

#[derive(Clone)]
pub(crate) enum UdpReplySink {
    Socks5 {
        socket: Arc<UdpSocket>,
        client: SocketAddr,
        metrics: Arc<crate::runtime::stats::RuntimeMetrics>,
        meter: crate::runtime::stats::CachedUdpTargetMeter,
        activity: crate::runtime::stats::activity::ConnectionActivity,
    },
    Channel(mpsc::Sender<UdpSessionPacket>),
    Transparent(Arc<TproxyUdpReplySocket>),
}

impl UdpReplySink {
    pub(super) async fn send(&self, host: &str, port: u16, payload: &[u8]) -> Result<()> {
        match self {
            Self::Socks5 {
                socket,
                client,
                metrics,
                meter,
                activity,
            } => {
                let packet = encode_socks5_udp(host, port, payload)?;
                send_socks5_reply(
                    socket, metrics, meter, activity, *client, &packet, &host, port,
                )
            }
            Self::Channel(sender) => {
                send_channel_reply(sender, (host.to_string(), port, payload.to_vec()))
            }
            Self::Transparent(socket) => send_transparent_reply(socket, payload, &host, port),
        }
    }

    /// Sends a reply the session already owns. A channel sink takes the host
    /// and payload as they are instead of copying them.
    pub(super) async fn send_owned(&self, host: String, port: u16, payload: Vec<u8>) -> Result<()> {
        match self {
            Self::Channel(sender) => send_channel_reply(sender, (host, port, payload)),
            _ => self.send(&host, port, &payload).await,
        }
    }

    /// Sends a reply from a socket address. Only a channel sink carries the
    /// source as text; the others never format it.
    pub(super) async fn send_from(&self, source: SocketAddr, payload: &[u8]) -> Result<()> {
        match self {
            Self::Socks5 {
                socket,
                client,
                metrics,
                meter,
                activity,
            } => send_socks5_reply(
                socket,
                metrics,
                meter,
                activity,
                *client,
                &encode_socks5_udp_from(source, payload),
                &source.ip(),
                source.port(),
            ),
            Self::Channel(sender) => send_channel_reply(
                sender,
                (source.ip().to_string(), source.port(), payload.to_vec()),
            ),
            Self::Transparent(socket) => {
                send_transparent_reply(socket, payload, &source.ip(), source.port())
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn send_socks5_reply(
    socket: &UdpSocket,
    metrics: &crate::runtime::stats::RuntimeMetrics,
    meter: &crate::runtime::stats::CachedUdpTargetMeter,
    activity: &crate::runtime::stats::activity::ConnectionActivity,
    client: SocketAddr,
    packet: &[u8],
    host: &dyn std::fmt::Display,
    port: u16,
) -> Result<()> {
    match metrics.try_send_udp_to_cached(socket, packet, client, meter) {
        Ok(written) if written == packet.len() => {
            activity.mark();
        }
        Ok(written) => bail!(
            "short SOCKS5 UDP reply: wrote {written} of {} bytes",
            packet.len()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
            debug!(%host, port, "dropping SOCKS5 UDP reply because the socket is full");
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn send_channel_reply(
    sender: &mpsc::Sender<UdpSessionPacket>,
    reply: UdpSessionPacket,
) -> Result<()> {
    match sender.try_send(reply) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full((host, port, _))) => {
            debug!(%host, port, "dropping UDP reply because the bounded channel is full");
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            bail!("udp reply channel closed");
        }
    }
    Ok(())
}

fn send_transparent_reply(
    socket: &TproxyUdpReplySocket,
    payload: &[u8],
    host: &dyn std::fmt::Display,
    port: u16,
) -> Result<()> {
    if !socket.try_send(payload)? {
        debug!(%host, port, "dropping transparent UDP reply because the socket is full");
    }
    Ok(())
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

    #[tokio::test]
    async fn owned_and_source_replies_match_text_replies() {
        let (sender, mut receiver) = mpsc::channel(4);
        let sink = UdpReplySink::Channel(sender);
        let source: SocketAddr = "[2001:db8::1]:5353".parse().unwrap();

        sink.send_owned("owned.example.test".into(), 53, vec![1])
            .await
            .unwrap();
        sink.send_from(source, &[2]).await.unwrap();

        assert_eq!(
            receiver.recv().await.unwrap(),
            ("owned.example.test".into(), 53, vec![1])
        );
        assert_eq!(
            receiver.recv().await.unwrap(),
            ("2001:db8::1".into(), 5353, vec![2])
        );
    }

    #[test]
    fn socks5_reply_from_source_matches_text_encoding() {
        for source in [
            "192.0.2.7:53",
            "[2001:db8::7]:443",
            "[::ffff:192.0.2.7]:8080",
        ] {
            let source: SocketAddr = source.parse().unwrap();
            assert_eq!(
                encode_socks5_udp_from(source, b"payload"),
                encode_socks5_udp(&source.ip().to_string(), source.port(), b"payload").unwrap(),
                "{source}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn socks5_reply_sink_refreshes_connection_activity() {
        let sender_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (activity, signal) = crate::runtime::stats::activity::ConnectionActivity::channel();
        let initial = signal.last_activity();

        tokio::time::advance(Duration::from_millis(5)).await;
        let sink = UdpReplySink::Socks5 {
            socket: sender_socket,
            client: client_socket.local_addr().unwrap(),
            metrics: crate::runtime::stats::RuntimeMetrics::new(),
            meter: Default::default(),
            activity,
        };
        tokio::time::timeout(
            Duration::from_secs(2),
            sink.send("mock.example.test", 53, b"mock-reply"),
        )
        .await
        .unwrap()
        .unwrap();
        let after_send = signal.last_activity();
        assert!(after_send > initial);

        tokio::time::advance(Duration::from_millis(5)).await;
        tokio::time::timeout(
            Duration::from_secs(2),
            sink.send_from("192.0.2.7:53".parse().unwrap(), b"mock-reply-2"),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(signal.last_activity() > after_send);
    }

    #[test]
    fn udp_session_handle_try_send_distinguishes_full_from_closed() {
        let (tx, mut rx) = mpsc::channel(1);
        let handle = UdpSessionHandle::detached(tx);
        assert!(
            handle
                .try_send("mock.example.test".into(), 443, b"one".to_vec())
                .unwrap()
        );
        assert!(
            !handle
                .try_send("mock.example.test".into(), 443, b"two".to_vec())
                .unwrap(),
            "full channel must return Ok(false) without reporting closed"
        );
        assert_eq!(rx.try_recv().unwrap().2, b"one");
        drop(rx);
        assert!(
            handle
                .try_send("mock.example.test".into(), 443, b"three".to_vec())
                .is_err(),
            "closed channel must return Err"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn lazy_idle_timer_defers_sleep_reset_and_supports_select_cancellation() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let timeout = Duration::from_millis(500);
            let mut idle = IdleTimer::new(timeout);
            let initial_sleep_deadline = idle.sleep.deadline();

            // Extending the deadline before the armed sleep fires must not mutate
            // the runtime timer wheel.
            tokio::time::advance(Duration::from_millis(200)).await;
            {
                let mut wait = idle.restart();
                assert_eq!(
                    wait.timer.sleep.deadline(),
                    initial_sleep_deadline,
                    "restart must not reschedule the underlying Sleep eagerly"
                );
                assert!(
                    std::future::poll_fn(|cx| std::task::Poll::Ready(
                        std::pin::Pin::new(&mut wait).poll(cx)
                    ))
                    .await
                    .is_pending()
                );
            }

            // Simulate a cancel-safe `tokio::select!` loop where traffic extends
            // the deadline past the initial 500ms sleep, then stops so idle fires
            // at t = 900ms (500ms after the packet at t = 400ms).
            let (tx, mut rx) = mpsc::channel::<u8>(4);
            let t_start = tokio::time::Instant::now();
            tokio::time::advance(Duration::from_millis(200)).await; // t = 400ms
            tx.send(1).await.unwrap();

            let mut received = 0u8;
            let mut expired_once = false;
            loop {
                tokio::select! {
                    msg = rx.recv() => {
                        received += msg.unwrap();
                    }
                    _ = idle.restart() => {
                        if !expired_once {
                            // First expiry should occur at t = 900ms (500ms after packet at t = 400ms),
                            // which is 700ms after t_start (t = 200ms).
                            assert_eq!(
                                tokio::time::Instant::now().duration_since(t_start),
                                Duration::from_millis(700)
                            );
                            expired_once = true;
                            // Re-arming after expiry (e.g., when rx was not empty) must
                            // wait another full timeout before firing again.
                            continue;
                        }
                        assert_eq!(
                            tokio::time::Instant::now().duration_since(t_start),
                            Duration::from_millis(1200)
                        );
                        break;
                    }
                }
            }
            assert_eq!(received, 1);
            assert!(expired_once);
        })
        .await
        .unwrap();
    }
}
