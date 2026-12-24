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

pub(super) struct SmartObservedStream {
    pub(super) inner: AnyStream,
    pub(super) feedback: tokio::sync::mpsc::Sender<SmartStreamFeedback>,
    pub(super) group: String,
    pub(super) member: String,
    pub(super) target_host: String,
    pub(super) protocol: &'static str,
    /// Stream times are read from the runtime clock, which tests can pause.
    pub(super) connected_at: tokio::time::Instant,
    /// Set when the client first offers data, even if that write is still
    /// pending (for example a deferred fast-open connect).
    pub(super) client_wrote: bool,
    /// When the first write was accepted; the base of the response delay.
    pub(super) first_write_at: Option<tokio::time::Instant>,
    pub(super) silent_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    pub(super) feedback_reported: bool,
    pub(super) telemetry: Option<TcpRetransmissionTelemetry>,
    pub(super) transfer: SmartTransferMeter,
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
    /// A downstream burst delivered its first MiB in `elapsed`.
    Transfer {
        group: String,
        member: String,
        target_host: String,
        protocol: &'static str,
        elapsed: Duration,
    },
}

impl SmartObservedStream {
    pub(super) fn new(
        inner: AnyStream,
        feedback: tokio::sync::mpsc::Sender<SmartStreamFeedback>,
        group: String,
        member: String,
        target_host: String,
        protocol: &'static str,
        telemetry: Option<TcpRetransmissionTelemetry>,
    ) -> Self {
        Self {
            inner,
            feedback,
            group,
            member,
            target_host,
            protocol,
            connected_at: tokio::time::Instant::now(),
            client_wrote: false,
            first_write_at: None,
            silent_deadline: None,
            feedback_reported: false,
            telemetry,
            transfer: SmartTransferMeter::default(),
        }
    }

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

    fn report_transfer(&mut self, elapsed: Duration) {
        let feedback = SmartStreamFeedback::Transfer {
            group: self.group.clone(),
            member: self.member.clone(),
            target_host: self.target_host.clone(),
            protocol: self.protocol,
            elapsed,
        };
        // Like the other feedback, a sample is dropped when the queue is full;
        // that only delays a verdict.
        if let Err(error) = self.feedback.try_send(feedback) {
            debug!(%error, "dropping smart stream transfer feedback");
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
        self.transfer
            .read_requested(|| tokio::time::Instant::now().into_std());
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let received = buf.filled().len() - filled_before;
                if received > 0 {
                    self.report_success();
                    if let Some(elapsed) = self
                        .transfer
                        .data_received(received, tokio::time::Instant::now().into_std())
                    {
                        self.report_transfer(elapsed);
                    }
                } else if self.client_wrote {
                    self.report_failure();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                // Like EOF, an error on a connection the client never wrote to
                // (for example an unused browser preconnection) says nothing
                // about the member.
                if self.client_wrote {
                    self.report_failure();
                }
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
        if !buf.is_empty() && !self.client_wrote {
            self.client_wrote = true;
            self.silent_deadline =
                Some(Box::pin(tokio::time::sleep(SMART_SILENT_RESPONSE_TIMEOUT)));
        }
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(written)) => {
                if written > 0 && self.first_write_at.is_none() {
                    self.first_write_at = Some(tokio::time::Instant::now());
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
