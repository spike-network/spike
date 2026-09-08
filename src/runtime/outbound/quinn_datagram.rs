//! Quinn UDP socket backed by a recursively resolved policy datagram.

use crate::runtime::transport::PolicyDatagram;
use quinn::{AsyncUdpSocket, UdpPoller};
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

pub(crate) const POLICY_PACKET_QUEUE_CAPACITY: usize = 256;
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
pub(crate) struct PolicyUdpSocket {
    outgoing: mpsc::Sender<OutgoingPacket>,
    incoming: Mutex<mpsc::Receiver<Vec<u8>>>,
    driver_error: Arc<Mutex<Option<String>>>,
    peer: SocketAddr,
    local: SocketAddr,
    task: JoinHandle<()>,
}

impl PolicyUdpSocket {
    pub(crate) fn new(mut datagram: PolicyDatagram, server: String, peer: SocketAddr) -> Arc<Self> {
        let (outgoing, mut outgoing_rx) =
            mpsc::channel::<OutgoingPacket>(POLICY_PACKET_QUEUE_CAPACITY);
        let (incoming_tx, incoming) = mpsc::channel::<Vec<u8>>(POLICY_PACKET_QUEUE_CAPACITY);
        let driver_error = Arc::new(Mutex::new(None));
        let task_error = Arc::clone(&driver_error);
        let task = tokio::spawn(async move {
            let result: anyhow::Result<()> = async {
                loop {
                    tokio::select! {
                        packet = outgoing_rx.recv() => {
                            let Some((destination_port, packet)) = packet else { break; };
                            datagram.send(server.clone(), destination_port, packet).await?;
                        }
                        reply = datagram.recv() => {
                            let (_host, _port, packet) = reply?;
                            match incoming_tx.try_send(packet) {
                                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                                Err(mpsc::error::TrySendError::Closed(_)) => break,
                            }
                        }
                    }
                }
                Ok(())
            }
            .await;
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
        match Pin::new(&mut *incoming).poll_recv(cx) {
            Poll::Ready(Some(packet)) => {
                let length = packet.len().min(bufs[0].len());
                bufs[0][..length].copy_from_slice(&packet[..length]);
                meta[0] = quinn::udp::RecvMeta {
                    addr: self.peer,
                    len: length,
                    stride: length,
                    ecn: None,
                    dst_ip: None,
                };
                Poll::Ready(Ok(1))
            }
            Poll::Ready(None) => Poll::Ready(Err(self.closed_error())),
            Poll::Pending => Poll::Pending,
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
