//! Quinn UDP socket backed by a recursively resolved policy datagram.

use crate::runtime::udp_relay::PolicyDatagram;
use quinn::{AsyncUdpSocket, UdpPoller};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Adapts message-preserving policy I/O to Quinn's abstract UDP socket.
///
/// Quinn invokes `try_send` synchronously, so outgoing QUIC packets are queued
/// to a driver task. That task is the sole owner of the policy datagram and
/// concurrently forwards replies back into `poll_recv`.
pub(crate) struct PolicyUdpSocket {
    outgoing: mpsc::UnboundedSender<(u16, Vec<u8>)>,
    incoming: Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    driver_error: Arc<Mutex<Option<String>>>,
    peer: SocketAddr,
    local: SocketAddr,
    task: JoinHandle<()>,
}

impl PolicyUdpSocket {
    pub(crate) fn new(mut datagram: PolicyDatagram, server: String, peer: SocketAddr) -> Arc<Self> {
        let (outgoing, mut outgoing_rx) = mpsc::unbounded_channel::<(u16, Vec<u8>)>();
        let (incoming_tx, incoming) = mpsc::unbounded_channel::<Vec<u8>>();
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
                            if incoming_tx.send(packet).is_err() {
                                break;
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
        let message = self
            .driver_error
            .lock()
            .ok()
            .and_then(|error| error.clone())
            .unwrap_or_else(|| "policy datagram transport closed".to_string());
        io::Error::new(io::ErrorKind::ConnectionAborted, message)
    }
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
        Box::pin(AlwaysWritable)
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
            for segment in transmit.contents.chunks(segment_size) {
                self.outgoing
                    .send((transmit.destination.port(), segment.to_vec()))
                    .map_err(|_| self.closed_error())?;
            }
        } else {
            self.outgoing
                .send((transmit.destination.port(), transmit.contents.to_vec()))
                .map_err(|_| self.closed_error())?;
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

#[derive(Debug)]
struct AlwaysWritable;

impl UdpPoller for AlwaysWritable {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
