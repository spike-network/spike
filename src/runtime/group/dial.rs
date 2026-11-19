use super::*;

pub(super) fn attach_outbound_route(
    mut stream: AnyStream,
    node: &str,
    policy_chain: Vec<String>,
) -> AnyStream {
    stream.set_outbound_route(policy_chain, node.to_string());
    stream
}

pub(super) fn finish_outbound_route(
    result: Result<AnyStream>,
    node: &str,
    policy_chain: Vec<String>,
) -> Result<AnyStream> {
    match result {
        Ok(stream) => Ok(attach_outbound_route(stream, node, policy_chain)),
        Err(error) => Err(error),
    }
}

pub(super) type SmartDialOutcome = (
    String,
    Duration,
    Result<AnyStream>,
    TcpRetransmissionTelemetry,
);
pub(super) type SmartHttpDialOutcome = (
    String,
    Duration,
    Result<HttpDial>,
    TcpRetransmissionTelemetry,
);

/// The target each smart group attempt dials, shared by every member raced.
pub(super) struct SmartDialRequest<'a> {
    pub(super) target_host: &'a str,
    pub(super) target_port: u16,
    pub(super) chain: &'a [String],
    pub(super) attempt_timeout: Duration,
    pub(super) dial_context: &'a DialContext,
}

pub(super) fn spawn_smart_dial(
    attempts: &mut tokio::task::JoinSet<SmartDialOutcome>,
    engine: &Arc<PolicyEngine>,
    member: String,
    request: &SmartDialRequest<'_>,
) {
    let engine = Arc::clone(engine);
    let target_host = request.target_host.to_string();
    let target_port = request.target_port;
    let chain = request.chain.to_vec();
    let attempt_timeout = request.attempt_timeout;
    let dial_context = request.dial_context.clone();
    crate::runtime::dns::spawn_connector_task_in(
        attempts,
        ProbeAdmission::inherit(async move {
            let started = Instant::now();
            let (result, telemetry) = outbound::tcp_retransmission::collect(async {
                timeout(
                    attempt_timeout,
                    engine.dial_group_member(
                        &member,
                        &target_host,
                        target_port,
                        chain,
                        dial_context,
                    ),
                )
                .await
                .map_err(|_| anyhow::anyhow!("smart connector timed out after {attempt_timeout:?}"))
                .and_then(|result| result)
            })
            .await;
            (member, started.elapsed(), result, telemetry)
        }),
    );
}

pub(super) fn spawn_smart_http_dial(
    attempts: &mut tokio::task::JoinSet<SmartHttpDialOutcome>,
    engine: &Arc<PolicyEngine>,
    member: String,
    request: &SmartDialRequest<'_>,
) {
    let engine = Arc::clone(engine);
    let target_host = request.target_host.to_string();
    let target_port = request.target_port;
    let chain = request.chain.to_vec();
    let attempt_timeout = request.attempt_timeout;
    let dial_context = request.dial_context.clone();
    crate::runtime::dns::spawn_connector_task_in(
        attempts,
        ProbeAdmission::inherit(async move {
            let started = Instant::now();
            let (result, telemetry) = outbound::tcp_retransmission::collect(async {
                match engine.table.find_leaf(&member) {
                    Some(_) => timeout(
                        attempt_timeout,
                        engine.dial_http_group_member(
                            &member,
                            &target_host,
                            target_port,
                            chain,
                            dial_context,
                        ),
                    )
                    .await
                    .map_err(|_| {
                        anyhow::anyhow!("smart HTTP connector timed out after {attempt_timeout:?}")
                    })
                    .and_then(|result| result),
                    None => Err(anyhow::anyhow!(
                        "smart group member `{member}` is not a leaf policy"
                    )),
                }
            })
            .await;
            (member, started.elapsed(), result, telemetry)
        }),
    );
}

pub(super) fn push_unique_member(
    members: &mut Vec<String>,
    ordered_members: &mut HashSet<String>,
    member: String,
) {
    if ordered_members.insert(policy_identity_key(&member)) {
        members.push(member);
    }
}

pub(super) fn smart_site_key(group: &str, target_host: &str, protocol: &str) -> String {
    format!(
        "{}\0{}\0{}",
        group,
        protocol.to_ascii_uppercase(),
        target_host.to_ascii_lowercase()
    )
}

/// Destination records are kept per member, so one destination can hold a
/// failed observation for one member and successful ones for others.
pub(super) fn smart_site_member_key(site_key: &str, member: &str) -> String {
    format!("{site_key}\0{}", member)
}

pub(super) fn ewma(previous: Option<f64>, sample: f64, alpha: f64) -> f64 {
    previous.map_or(sample, |previous| previous * (1.0 - alpha) + sample * alpha)
}

pub(super) fn round_metric(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

pub(super) struct SmartObservedStream {
    pub(super) inner: AnyStream,
    pub(super) feedback: tokio::sync::mpsc::Sender<SmartStreamFeedback>,
    pub(super) group: String,
    pub(super) member: String,
    pub(super) target_host: String,
    pub(super) protocol: &'static str,
    pub(super) connected_at: Instant,
    pub(super) first_write_at: Option<Instant>,
    pub(super) silent_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    pub(super) feedback_reported: bool,
    pub(super) telemetry: Option<TcpRetransmissionTelemetry>,
}

pub(super) enum SmartStreamFeedback {
    Success {
        group: String,
        member: String,
        target_host: String,
        protocol: &'static str,
        delay: Duration,
        retransmission: Option<TcpRetransmissionObservation>,
    },
    Failure {
        group: String,
        member: String,
        target_host: String,
        protocol: &'static str,
        retransmission: Option<TcpRetransmissionObservation>,
    },
}

impl SmartObservedStream {
    fn take_retransmission_observation(&mut self) -> Option<TcpRetransmissionObservation> {
        self.telemetry
            .take()
            .map(|mut telemetry| telemetry.observe())
    }

    fn report_success(&mut self) {
        if self.feedback_reported {
            return;
        }
        self.feedback_reported = true;
        let delay = self.first_write_at.unwrap_or(self.connected_at).elapsed();
        let retransmission = self.take_retransmission_observation();
        let feedback = SmartStreamFeedback::Success {
            group: self.group.clone(),
            member: self.member.clone(),
            target_host: self.target_host.clone(),
            protocol: self.protocol,
            delay,
            retransmission,
        };
        if let Err(error) = self.feedback.try_send(feedback) {
            debug!(%error, "dropping smart stream success feedback");
        }
    }

    fn report_failure(&mut self) {
        if self.feedback_reported {
            return;
        }
        self.feedback_reported = true;
        let retransmission = self.take_retransmission_observation();
        let feedback = SmartStreamFeedback::Failure {
            group: self.group.clone(),
            member: self.member.clone(),
            target_host: self.target_host.clone(),
            protocol: self.protocol,
            retransmission,
        };
        if let Err(error) = self.feedback.try_send(feedback) {
            debug!(%error, "dropping smart stream failure feedback");
        }
    }
}

impl AsyncRead for SmartObservedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let filled_before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > filled_before {
                    self.report_success();
                } else if self.first_write_at.is_some() {
                    self.report_failure();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                self.report_failure();
                Poll::Ready(Err(error))
            }
            Poll::Pending => {
                if !self.feedback_reported
                    && let Some(deadline) = self.silent_deadline.as_mut()
                    && deadline.as_mut().poll(cx).is_ready()
                {
                    self.report_failure();
                }
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for SmartObservedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(written)) => {
                if written > 0 && self.first_write_at.is_none() {
                    self.first_write_at = Some(Instant::now());
                    self.silent_deadline =
                        Some(Box::pin(tokio::time::sleep(SMART_SILENT_RESPONSE_TIMEOUT)));
                }
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(error)) => {
                self.report_failure();
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
