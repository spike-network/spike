//! Quinn UDP socket backed by a recursively resolved policy datagram.

use quinn::{AsyncUdpSocket, UdpPoller};
use spike_transport::PolicyDatagram;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

const POLICY_PACKET_QUEUE_CAPACITY: usize = 256;
type OutgoingPacket = (u16, Vec<u8>);
type ReserveFuture = Pin<
    Box<
        dyn Future<Output = Result<mpsc::OwnedPermit<OutgoingPacket>, mpsc::error::SendError<()>>>
            + Send
            + Sync,
    >,
>;

/// Adapts message-preserving policy I/O to Quinn's abstract UDP socket.
///
/// Quinn invokes `try_send` synchronously, so outgoing QUIC packets are queued
/// to a driver task. That task is the sole owner of the policy datagram and
/// concurrently forwards replies back into `poll_recv`.
pub struct PolicyUdpSocket {
    outgoing: mpsc::Sender<OutgoingPacket>,
    incoming: Mutex<mpsc::Receiver<Vec<u8>>>,
    driver_error: Arc<Mutex<Option<String>>>,
    peer: SocketAddr,
    local: SocketAddr,
    task: JoinHandle<()>,
}

impl PolicyUdpSocket {
    pub fn new(datagram: PolicyDatagram, server: String, peer: SocketAddr) -> Arc<Self> {
        let (outgoing, mut outgoing_rx) =
            mpsc::channel::<OutgoingPacket>(POLICY_PACKET_QUEUE_CAPACITY);
        let (incoming_tx, incoming) = mpsc::channel::<Vec<u8>>(POLICY_PACKET_QUEUE_CAPACITY);
        let driver_error = Arc::new(Mutex::new(None));
        let task_error = Arc::clone(&driver_error);
        let (mut sender, mut receiver) = datagram.split();
        let task = spike_transport::tasks::spawn(async move {
            // Run outgoing sends and incoming receives as independent concurrent
            // futures so a full lower send queue can never block draining replies.
            let send_loop = async {
                while let Some((destination_port, packet)) = outgoing_rx.recv().await {
                    sender
                        .send(server.clone(), destination_port, packet)
                        .await?;
                }
                Ok::<(), anyhow::Error>(())
            };
            let recv_loop = async {
                loop {
                    let (_host, _port, packet) = receiver.recv().await?;
                    match incoming_tx.try_send(packet) {
                        Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    }
                }
                Ok::<(), anyhow::Error>(())
            };
            let result = tokio::select! {
                result = send_loop => result,
                result = recv_loop => result,
            };
            if let Err(error) = result
                && let Ok(mut stored) = task_error.lock()
            {
                *stored = Some(error.to_string());
            }
        });
        let local = if peer.is_ipv4() {
            SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)
        } else {
            SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0)
        };
        Arc::new(Self {
            outgoing,
            incoming: Mutex::new(incoming),
            driver_error,
            peer,
            local,
            task,
        })
    }

    fn closed_error(&self) -> io::Error {
        driver_closed_error(&self.driver_error)
    }
}

fn driver_closed_error(driver_error: &Mutex<Option<String>>) -> io::Error {
    let message = driver_error
        .lock()
        .ok()
        .and_then(|error| error.clone())
        .unwrap_or_else(|| "policy datagram transport closed".to_string());
    io::Error::new(io::ErrorKind::ConnectionAborted, message)
}

impl std::fmt::Debug for PolicyUdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyUdpSocket")
            .field("peer", &self.peer)
            .finish()
    }
}

impl AsyncUdpSocket for PolicyUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ChannelWritable {
            outgoing: self.outgoing.clone(),
            driver_error: Arc::clone(&self.driver_error),
            reserve: None,
        })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        if transmit.destination.ip() != self.peer.ip() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "policy UDP socket peer is {}, got {}",
                    self.peer, transmit.destination
                ),
            ));
        }

        if let Some(segment_size) = transmit.segment_size {
            if segment_size == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "policy UDP segment size must be non-zero",
                ));
            }
            let segment_count = transmit.contents.len().div_ceil(segment_size);
            let permits =
                self.outgoing
                    .try_reserve_many(segment_count)
                    .map_err(|error| match error {
                        mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock.into(),
                        mpsc::error::TrySendError::Closed(_) => self.closed_error(),
                    })?;
            for (permit, segment) in permits.zip(transmit.contents.chunks(segment_size)) {
                permit.send((transmit.destination.port(), segment.to_vec()));
            }
        } else {
            let permit = self.outgoing.try_reserve().map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock.into(),
                mpsc::error::TrySendError::Closed(_) => self.closed_error(),
            })?;
            permit.send((transmit.destination.port(), transmit.contents.to_vec()));
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut incoming = self
            .incoming
            .lock()
            .map_err(|_| io::Error::other("policy UDP receive lock poisoned"))?;
        loop {
            match Pin::new(&mut *incoming).poll_recv(cx) {
                Poll::Ready(Some(packet)) => {
                    if packet.len() > bufs[0].len() {
                        continue;
                    }
                    let length = packet.len();
                    bufs[0][..length].copy_from_slice(&packet);
                    meta[0] = quinn::udp::RecvMeta {
                        addr: self.peer,
                        len: length,
                        stride: length,
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
                Poll::Ready(None) => return Poll::Ready(Err(self.closed_error())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }
}

impl Drop for PolicyUdpSocket {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct ChannelWritable {
    outgoing: mpsc::Sender<OutgoingPacket>,
    driver_error: Arc<Mutex<Option<String>>>,
    reserve: Option<ReserveFuture>,
}

impl std::fmt::Debug for ChannelWritable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ChannelWritable")
    }
}

impl UdpPoller for ChannelWritable {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.reserve.is_none() {
            let outgoing = self.outgoing.clone();
            self.reserve = Some(Box::pin(async move { outgoing.reserve_owned().await }));
        }
        let reserve = self.reserve.as_mut().unwrap();
        match reserve.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(permit)) => {
                self.reserve = None;
                drop(permit);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                self.reserve = None;
                Poll::Ready(Err(driver_closed_error(&self.driver_error)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use std::future::{pending, poll_fn};
    use std::time::Duration;
    use tokio::sync::{mpsc, oneshot};

    #[tokio::test]
    async fn quinn_socket_applies_bounded_policy_backpressure() {
        use quinn::AsyncUdpSocket;

        let (session_tx, mut session_rx) = mpsc::channel(1);
        let (reply_tx, reply_rx) = mpsc::channel(1);
        let (done_tx, done) = oneshot::channel::<Result<()>>();
        let task = tokio::spawn(async move {
            let _guards = (reply_tx, done_tx);
            pending::<()>().await;
        });
        let datagram = PolicyDatagram::new(session_tx, reply_rx, done, task);
        let peer: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let socket = PolicyUdpSocket::new(datagram, "proxy.example.test".into(), peer);
        let single = quinn::udp::Transmit {
            destination: peer,
            ecn: None,
            contents: b"x",
            segment_size: None,
            src_ip: None,
        };

        for _ in 0..POLICY_PACKET_QUEUE_CAPACITY - 1 {
            socket.try_send(&single).unwrap();
        }
        let segmented = quinn::udp::Transmit {
            destination: peer,
            ecn: None,
            contents: b"ab",
            segment_size: Some(1),
            src_ip: None,
        };
        assert_eq!(
            socket.try_send(&segmented).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "a segmented transmit must reserve its whole batch"
        );
        socket.try_send(&single).unwrap();
        assert_eq!(
            socket.try_send(&single).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );

        let mut poller = Arc::clone(&socket).create_io_poller();
        tokio::time::timeout(
            Duration::from_secs(1),
            poll_fn(|cx| poller.as_mut().poll_writable(cx)),
        )
        .await
        .expect("writable poller was not woken")
        .unwrap();
        socket.try_send(&single).unwrap();

        let sent = tokio::time::timeout(Duration::from_secs(1), session_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sent.0, "proxy.example.test");
        assert_eq!(sent.1, peer.port());
        assert_eq!(sent.2, b"x");
    }

    #[tokio::test(start_paused = true)]
    async fn quinn_socket_keeps_sending_when_policy_receive_queue_is_full() {
        use quinn::AsyncUdpSocket;

        let (session_tx, mut session_rx) = mpsc::channel(1);
        let (reply_tx, reply_rx) = mpsc::channel(POLICY_PACKET_QUEUE_CAPACITY + 1);
        let (done_tx, done) = oneshot::channel::<Result<()>>();
        let task = tokio::spawn(async move {
            let _done_tx = done_tx;
            pending::<()>().await;
        });
        let datagram = PolicyDatagram::new(session_tx, reply_rx, done, task);
        let peer: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let socket = PolicyUdpSocket::new(datagram, "proxy.example.test".into(), peer);

        for _ in 0..=POLICY_PACKET_QUEUE_CAPACITY {
            reply_tx
                .send(("proxy.example.test".into(), peer.port(), vec![0]))
                .await
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;

        socket
            .try_send(&quinn::udp::Transmit {
                destination: peer,
                ecn: None,
                contents: b"quic ack",
                segment_size: None,
                src_ip: None,
            })
            .unwrap();
        let sent = tokio::time::timeout(Duration::from_secs(1), session_rx.recv())
            .await
            .expect("full receive queue blocked policy datagram sends")
            .unwrap();
        assert_eq!(sent.2, b"quic ack");
    }

    #[tokio::test(start_paused = true)]
    async fn quinn_socket_keeps_receiving_when_policy_send_queue_is_full() {
        use quinn::AsyncUdpSocket;

        tokio::time::timeout(Duration::from_secs(5), async {
            let (session_tx, _session_rx) = mpsc::channel(1);
            let (reply_tx, reply_rx) = mpsc::channel(4);
            let (done_tx, done) = oneshot::channel::<Result<()>>();
            let task = tokio::spawn(async move {
                let _done_tx = done_tx;
                pending::<()>().await;
            });
            let datagram = PolicyDatagram::new(session_tx, reply_rx, done, task);
            let peer: SocketAddr = "198.51.100.1:443".parse().unwrap();
            let socket = PolicyUdpSocket::new(datagram, "proxy.example.test".into(), peer);
            let transmit = quinn::udp::Transmit {
                destination: peer,
                ecn: None,
                contents: b"blocked-send",
                segment_size: None,
                src_ip: None,
            };

            // Saturate the downstream session_tx (cap=1) so the send loop is
            // blocked awaiting downstream send capacity.
            socket.try_send(&transmit).unwrap();
            socket.try_send(&transmit).unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;

            // Incoming replies must still flow without deadlocking on the blocked send.
            reply_tx
                .send((
                    "proxy.example.test".into(),
                    peer.port(),
                    b"reply-ok".to_vec(),
                ))
                .await
                .unwrap();

            let mut buf = [0u8; 64];
            let mut meta = [quinn::udp::RecvMeta::default()];
            let count =
                poll_fn(|cx| socket.poll_recv(cx, &mut [io::IoSliceMut::new(&mut buf)], &mut meta))
                    .await
                    .unwrap();
            assert_eq!(count, 1);
            assert_eq!(&buf[..meta[0].len], b"reply-ok");
            assert_eq!(meta[0].stride, b"reply-ok".len());
        })
        .await
        .expect("full policy send queue deadlocked poll_recv");
    }

    #[tokio::test]
    async fn quinn_socket_drops_oversized_incoming_datagrams_without_truncating() {
        use quinn::AsyncUdpSocket;

        tokio::time::timeout(Duration::from_secs(5), async {
            let (session_tx, _session_rx) = mpsc::channel(4);
            let (reply_tx, reply_rx) = mpsc::channel(4);
            let (done_tx, done) = oneshot::channel::<Result<()>>();
            let task = tokio::spawn(async move {
                let _done_tx = done_tx;
                pending::<()>().await;
            });
            let datagram = PolicyDatagram::new(session_tx, reply_rx, done, task);
            let peer: SocketAddr = "198.51.100.2:443".parse().unwrap();
            let socket = PolicyUdpSocket::new(datagram, "proxy.example.test".into(), peer);

            reply_tx
                .send(("proxy.example.test".into(), peer.port(), vec![0xaa; 32]))
                .await
                .unwrap();
            reply_tx
                .send(("proxy.example.test".into(), peer.port(), b"good".to_vec()))
                .await
                .unwrap();

            let mut small_buf = [0u8; 8];
            let mut meta = [quinn::udp::RecvMeta::default()];
            let count = poll_fn(|cx| {
                socket.poll_recv(cx, &mut [io::IoSliceMut::new(&mut small_buf)], &mut meta)
            })
            .await
            .unwrap();
            assert_eq!(count, 1);
            assert_eq!(&small_buf[..meta[0].len], b"good");
            assert_eq!(meta[0].stride, 4);
        })
        .await
        .expect("oversized datagram drop test timed out");
    }
}
