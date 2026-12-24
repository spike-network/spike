//! Bounded datagram transport with task ownership and optional policy feedback.

use anyhow::{Result, bail};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
#[cfg(any(test, feature = "test-support"))]
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Notify, mpsc, oneshot};
use tokio::task::JoinHandle;

pub type UdpSessionPacket = (String, u16, Vec<u8>);
pub type DatagramFeedback<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
type SharedObserver = Option<Arc<Mutex<Box<dyn DatagramObserver>>>>;

/// Policy-owned observation only; transport does not select or mutate routes.
/// Returning no feedback avoids allocating futures after the first observation.
pub trait DatagramObserver: Send + Sync {
    fn sent(&mut self);
    fn response_timeout(&self) -> Option<Duration>;
    fn success(&mut self) -> Option<DatagramFeedback<'_>>;
    fn failure(&mut self) -> Option<DatagramFeedback<'_>>;
}

struct PolicyDatagramTask(JoinHandle<()>);

impl Drop for PolicyDatagramTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Bidirectional datagram session provided by one resolved policy leaf.
///
/// Each packet retains its destination/source address and message boundary, so
/// another UDP-capable outbound can use this session as its transport.
pub struct PolicyDatagram {
    tx: mpsc::Sender<UdpSessionPacket>,
    rx: mpsc::Receiver<UdpSessionPacket>,
    done: Option<oneshot::Receiver<Result<()>>>,
    task: PolicyDatagramTask,
    observer: Option<Box<dyn DatagramObserver>>,
}

/// Sending half of a split [`PolicyDatagram`].
pub struct PolicyDatagramSender {
    tx: mpsc::Sender<UdpSessionPacket>,
    observer: SharedObserver,
    first_send_notify: Arc<Notify>,
    _task: Arc<PolicyDatagramTask>,
}

/// Receiving half of a split [`PolicyDatagram`].
pub struct PolicyDatagramReceiver {
    rx: mpsc::Receiver<UdpSessionPacket>,
    done: Option<oneshot::Receiver<Result<()>>>,
    observer: SharedObserver,
    first_send_notify: Arc<Notify>,
    _task: Arc<PolicyDatagramTask>,
}

impl PolicyDatagram {
    /// Take ownership of the bounded packet channels and their worker task.
    /// Dropping this transport aborts the worker; completion errors surface on receive.
    pub fn new(
        tx: mpsc::Sender<UdpSessionPacket>,
        rx: mpsc::Receiver<UdpSessionPacket>,
        done: oneshot::Receiver<Result<()>>,
        task: JoinHandle<()>,
    ) -> Self {
        Self {
            tx,
            rx,
            done: Some(done),
            task: PolicyDatagramTask(task),
            observer: None,
        }
    }

    /// Split into independent send and receive halves so backpressure in one
    /// direction cannot block progress in the other.
    pub fn split(self) -> (PolicyDatagramSender, PolicyDatagramReceiver) {
        let Self {
            tx,
            rx,
            done,
            task,
            observer,
        } = self;
        let task = Arc::new(task);
        let observer = observer.map(|observer| Arc::new(Mutex::new(observer)));
        let first_send_notify = Arc::new(Notify::new());
        (
            PolicyDatagramSender {
                tx,
                observer: observer.clone(),
                first_send_notify: Arc::clone(&first_send_notify),
                _task: Arc::clone(&task),
            },
            PolicyDatagramReceiver {
                rx,
                done,
                observer,
                first_send_notify,
                _task: task,
            },
        )
    }

    /// Attach policy-owned feedback without changing the transport's route.
    pub fn with_observer(mut self, observer: Box<dyn DatagramObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub async fn loopback_for_test() -> Result<Self> {
        let socket = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let (tx, mut requests) = mpsc::channel::<UdpSessionPacket>(64);
        let (replies, rx) = mpsc::channel::<UdpSessionPacket>(64);
        let (done_tx, done) = oneshot::channel();
        let task = crate::tasks::spawn(async move {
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
        Ok(Self::new(tx, rx, done, task))
    }

    pub async fn send(&mut self, host: String, port: u16, payload: Vec<u8>) -> Result<()> {
        if let Some(observer) = self.observer.as_mut() {
            observer.sent();
        }
        let result = self
            .tx
            .send((host, port, payload))
            .await
            .map_err(|_| anyhow::anyhow!("policy datagram transport closed"));
        if result.is_err() {
            self.report_failure().await;
        }
        result
    }

    pub async fn recv(&mut self) -> Result<UdpSessionPacket> {
        loop {
            let silent_remaining = self
                .observer
                .as_ref()
                .and_then(|observer| observer.response_timeout());
            let packet = if let Some(remaining) = silent_remaining {
                tokio::select! {
                    packet = self.rx.recv() => packet,
                    () = tokio::time::sleep(remaining) => {
                        self.report_failure().await;
                        continue;
                    }
                }
            } else {
                self.rx.recv().await
            };
            if let Some(packet) = packet {
                self.report_success().await;
                return Ok(packet);
            }
            break;
        }
        let outcome = match self.done.as_mut() {
            Some(done) => {
                let outcome = done.await;
                self.done = None;
                outcome
            }
            None => bail!("policy datagram transport closed"),
        };
        match outcome {
            // Every policy layer owns the same idle timeout. A clean inner
            // timeout must remain quiescent until the caller's timeout wins;
            // translating it into an error makes nested sessions race and
            // records successful UDP flows as failed.
            Ok(Ok(())) => std::future::pending().await,
            Ok(Err(error)) => {
                self.report_failure().await;
                Err(error)
            }
            Err(_) => {
                self.report_failure().await;
                bail!("policy datagram transport task stopped unexpectedly")
            }
        }
    }

    async fn report_success(&mut self) {
        if let Some(observer) = self.observer.as_mut()
            && let Some(feedback) = observer.success()
        {
            feedback.await;
        }
    }

    async fn report_failure(&mut self) {
        if let Some(observer) = self.observer.as_mut()
            && let Some(feedback) = observer.failure()
        {
            feedback.await;
        }
    }
}

impl PolicyDatagramSender {
    pub async fn send(&mut self, host: String, port: u16, payload: Vec<u8>) -> Result<()> {
        if let Some(observer) = &self.observer {
            let mut guard = observer.lock().await;
            let had_timeout = guard.response_timeout().is_some();
            guard.sent();
            let armed = !had_timeout && guard.response_timeout().is_some();
            drop(guard);
            if armed {
                self.first_send_notify.notify_waiters();
            }
        }
        let result = self
            .tx
            .send((host, port, payload))
            .await
            .map_err(|_| anyhow::anyhow!("policy datagram transport closed"));
        if result.is_err() {
            report_shared_failure(&self.observer).await;
        }
        result
    }
}

impl PolicyDatagramReceiver {
    pub async fn recv(&mut self) -> Result<UdpSessionPacket> {
        loop {
            let notified = self.first_send_notify.notified();
            tokio::pin!(notified);
            let silent_remaining = if let Some(observer) = &self.observer {
                // Register before reading `response_timeout()` so a concurrent
                // first outbound send cannot race between observing `None` and
                // waiting in `select!`.
                notified.as_mut().enable();
                observer.lock().await.response_timeout()
            } else {
                None
            };
            let packet = if let Some(remaining) = silent_remaining {
                tokio::select! {
                    packet = self.rx.recv() => packet,
                    () = tokio::time::sleep(remaining) => {
                        report_shared_failure(&self.observer).await;
                        continue;
                    }
                }
            } else if self.observer.is_some() {
                tokio::select! {
                    packet = self.rx.recv() => packet,
                    () = &mut notified => continue,
                }
            } else {
                self.rx.recv().await
            };
            if let Some(packet) = packet {
                report_shared_success(&self.observer).await;
                return Ok(packet);
            }
            break;
        }
        let outcome = match self.done.as_mut() {
            Some(done) => {
                let outcome = done.await;
                self.done = None;
                outcome
            }
            None => bail!("policy datagram transport closed"),
        };
        match outcome {
            Ok(Ok(())) => std::future::pending().await,
            Ok(Err(error)) => {
                report_shared_failure(&self.observer).await;
                Err(error)
            }
            Err(_) => {
                report_shared_failure(&self.observer).await;
                bail!("policy datagram transport task stopped unexpectedly")
            }
        }
    }
}

async fn report_shared_success(observer: &SharedObserver) {
    if let Some(observer) = observer {
        let mut guard = observer.lock().await;
        if let Some(feedback) = guard.success() {
            feedback.await;
        }
    }
}

async fn report_shared_failure(observer: &SharedObserver) {
    if let Some(observer) = observer {
        let mut guard = observer.lock().await;
        if let Some(feedback) = guard.failure() {
            feedback.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        datagram: PolicyDatagram,
        requests: mpsc::Receiver<UdpSessionPacket>,
        replies: mpsc::Sender<UdpSessionPacket>,
        completion: oneshot::Sender<Result<()>>,
    }

    fn fixture() -> Fixture {
        let (tx, requests) = mpsc::channel(1);
        let (replies, rx) = mpsc::channel(1);
        let (completion, done) = oneshot::channel();
        Fixture {
            datagram: PolicyDatagram::new(tx, rx, done, tokio::spawn(std::future::pending())),
            requests,
            replies,
            completion,
        }
    }

    #[tokio::test]
    async fn bounded_send_preserves_packets_when_a_pending_send_is_cancelled() {
        let mut fixture = fixture();
        fixture
            .datagram
            .send("first.example.test".into(), 53, vec![1])
            .await
            .unwrap();
        let mut pending = Box::pin(fixture.datagram.send(
            "cancelled.example.test".into(),
            54,
            vec![2],
        ));
        assert!(futures_util::poll!(&mut pending).is_pending());
        drop(pending);
        assert_eq!(
            fixture.requests.recv().await.unwrap(),
            ("first.example.test".into(), 53, vec![1])
        );
        assert!(fixture.requests.try_recv().is_err());
        fixture
            .datagram
            .send("last.example.test".into(), 55, vec![])
            .await
            .unwrap();
        assert_eq!(
            fixture.requests.recv().await.unwrap(),
            ("last.example.test".into(), 55, vec![])
        );
    }

    #[tokio::test]
    async fn cancelled_receive_preserves_the_next_packet_boundary() {
        let mut fixture = fixture();
        let mut pending = Box::pin(fixture.datagram.recv());
        assert!(futures_util::poll!(&mut pending).is_pending());
        drop(pending);
        for packet in [
            ("one.example.test".into(), 53, vec![]),
            ("two.example.test".into(), 54, vec![1, 2]),
        ] {
            fixture.replies.send(packet.clone()).await.unwrap();
            assert_eq!(fixture.datagram.recv().await.unwrap(), packet);
        }
    }

    #[tokio::test]
    async fn failed_and_unexpected_task_completion_remain_errors() {
        let Fixture {
            mut datagram,
            replies,
            completion,
            ..
        } = fixture();
        drop(replies);
        completion
            .send(Err(anyhow::anyhow!("mock transport failure")))
            .unwrap();
        assert_eq!(
            datagram.recv().await.unwrap_err().to_string(),
            "mock transport failure"
        );

        let Fixture {
            mut datagram,
            replies,
            completion,
            ..
        } = fixture();
        drop(replies);
        drop(completion);
        assert!(
            datagram
                .recv()
                .await
                .unwrap_err()
                .to_string()
                .contains("stopped unexpectedly")
        );
    }

    #[tokio::test]
    async fn dropping_datagram_aborts_the_owned_task() {
        struct NotifyDrop(Option<oneshot::Sender<()>>);
        impl Drop for NotifyDrop {
            fn drop(&mut self) {
                let _ = self.0.take().unwrap().send(());
            }
        }
        let mut fixture = fixture();
        fixture.datagram.task.0.abort();
        let (dropped, notified) = oneshot::channel();
        let guard = NotifyDrop(Some(dropped));
        fixture.datagram.task = PolicyDatagramTask(tokio::spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        }));
        drop(fixture.datagram);
        tokio::time::timeout(Duration::from_secs(1), notified)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn recalling_recv_after_completion_returns_error_without_panicking() {
        tokio::time::timeout(Duration::from_secs(5), async {
            // Unsplit PolicyDatagram
            let Fixture {
                mut datagram,
                replies,
                completion,
                ..
            } = fixture();
            drop(replies);
            // Cancelling while `done` is still pending must preserve the completion error.
            let mut pending = Box::pin(datagram.recv());
            assert!(futures_util::poll!(&mut pending).is_pending());
            drop(pending);
            completion
                .send(Err(anyhow::anyhow!("mock first failure")))
                .unwrap();
            assert_eq!(
                datagram.recv().await.unwrap_err().to_string(),
                "mock first failure"
            );
            assert!(
                datagram
                    .recv()
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("closed")
            );

            // Split PolicyDatagramReceiver
            let Fixture {
                datagram,
                replies,
                completion,
                ..
            } = fixture();
            let (_sender, mut receiver) = datagram.split();
            drop(replies);
            completion
                .send(Err(anyhow::anyhow!("mock split failure")))
                .unwrap();
            assert_eq!(
                receiver.recv().await.unwrap_err().to_string(),
                "mock split failure"
            );
            assert!(
                receiver
                    .recv()
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("closed")
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn split_receiver_arms_silent_timeout_when_recv_starts_before_first_send() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::time::Instant;

        struct SilentObserver {
            timeout: Duration,
            first_sent_at: Option<Instant>,
            feedback_reported: bool,
            failures: Arc<AtomicUsize>,
            failure_tx: Option<oneshot::Sender<()>>,
        }

        impl DatagramObserver for SilentObserver {
            fn sent(&mut self) {
                if self.first_sent_at.is_none() {
                    self.first_sent_at = Some(Instant::now());
                }
            }

            fn response_timeout(&self) -> Option<Duration> {
                (!self.feedback_reported)
                    .then_some(self.first_sent_at)
                    .flatten()
                    .map(|sent_at| self.timeout.saturating_sub(sent_at.elapsed()))
            }

            fn success(&mut self) -> Option<DatagramFeedback<'_>> {
                self.feedback_reported = true;
                None
            }

            fn failure(&mut self) -> Option<DatagramFeedback<'_>> {
                if self.feedback_reported || self.first_sent_at.is_none() {
                    return None;
                }
                self.feedback_reported = true;
                let failures = Arc::clone(&self.failures);
                let tx = self.failure_tx.take();
                Some(Box::pin(async move {
                    failures.fetch_add(1, Ordering::SeqCst);
                    if let Some(tx) = tx {
                        let _ = tx.send(());
                    }
                }))
            }
        }

        tokio::time::timeout(Duration::from_secs(5), async {
            let Fixture {
                datagram,
                mut requests,
                replies,
                completion,
            } = fixture();
            let failures = Arc::new(AtomicUsize::new(0));
            let (failure_tx, failure_rx) = oneshot::channel();
            let datagram = datagram.with_observer(Box::new(SilentObserver {
                timeout: Duration::from_millis(50),
                first_sent_at: None,
                feedback_reported: false,
                failures: Arc::clone(&failures),
                failure_tx: Some(failure_tx),
            }));
            let (mut sender, mut receiver) = datagram.split();

            // Start recv() BEFORE the first outbound send while response_timeout() is None,
            // and wait past the silent timeout.
            let recv_task = tokio::spawn(async move { receiver.recv().await });
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(
                failures.load(Ordering::SeqCst),
                0,
                "silent failure must not fire before the first outbound send"
            );

            // First outbound send must wake the parked receiver and arm the silent timeout.
            sender
                .send("silent.example.test".into(), 443, b"mock-initial".to_vec())
                .await
                .unwrap();
            let sent = requests.recv().await.unwrap();
            assert_eq!(sent.0, "silent.example.test");

            tokio::time::timeout(Duration::from_secs(2), failure_rx)
                .await
                .expect("silent failure observer did not fire after first send")
                .unwrap();
            assert_eq!(failures.load(Ordering::SeqCst), 1);

            // A subsequent reply still delivers normally without duplicating failure feedback.
            replies
                .send(("silent.example.test".into(), 443, b"late-reply".to_vec()))
                .await
                .unwrap();
            let got = recv_task.await.unwrap().unwrap();
            assert_eq!(got.2, b"late-reply");
            assert_eq!(failures.load(Ordering::SeqCst), 1);
            drop(completion);
        })
        .await
        .unwrap();
    }
}
