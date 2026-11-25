//! Bounded datagram transport with task ownership and optional policy feedback.

use anyhow::{Result, bail};
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;
#[cfg(any(test, feature = "test-support"))]
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

pub type UdpSessionPacket = (String, u16, Vec<u8>);
pub type DatagramFeedback<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// Policy-owned observation only; transport does not select or mutate routes.
/// Returning no feedback avoids allocating futures after the first observation.
pub trait DatagramObserver: Send + Sync {
    fn sent(&mut self);
    fn response_timeout(&self) -> Option<Duration>;
    fn success(&mut self) -> Option<DatagramFeedback<'_>>;
    fn failure(&mut self) -> Option<DatagramFeedback<'_>>;
}

/// Bidirectional datagram session provided by one resolved policy leaf.
///
/// Each packet retains its destination/source address and message boundary, so
/// another UDP-capable outbound can use this session as its transport.
pub struct PolicyDatagram {
    tx: mpsc::Sender<UdpSessionPacket>,
    rx: mpsc::Receiver<UdpSessionPacket>,
    done: oneshot::Receiver<Result<()>>,
    task: JoinHandle<()>,
    observer: Option<Box<dyn DatagramObserver>>,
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
            done,
            task,
            observer: None,
        }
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
        match (&mut self.done).await {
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

impl Drop for PolicyDatagram {
    fn drop(&mut self) {
        self.task.abort();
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
        fixture.datagram.task.abort();
        let (dropped, notified) = oneshot::channel();
        let guard = NotifyDrop(Some(dropped));
        fixture.datagram.task = tokio::spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });
        drop(fixture.datagram);
        tokio::time::timeout(Duration::from_secs(1), notified)
            .await
            .unwrap()
            .unwrap();
    }
}
