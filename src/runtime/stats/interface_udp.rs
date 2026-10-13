use super::interface_traffic::InterfaceTraffic;
use std::io;
use std::net::SocketAddr;
use tokio::net::UdpSocket;

/// A session borrows its original physical socket and its engine's counters.
pub(crate) struct MeteredUdpSocket<'a> {
    socket: &'a UdpSocket,
    #[cfg(target_os = "macos")]
    traffic: &'a InterfaceTraffic,
    #[cfg(target_os = "macos")]
    receiver: Option<spike_transport::UdpInterfaceReceiver<'a>>,
}

impl<'a> MeteredUdpSocket<'a> {
    pub(crate) fn physical_socket(&self) -> &UdpSocket {
        self.socket
    }

    pub(super) fn new(socket: &'a UdpSocket, traffic: &'a InterfaceTraffic) -> Self {
        #[cfg(target_os = "macos")]
        {
            let receiver = spike_transport::UdpInterfaceReceiver::new(socket)
                .map_err(
                    |error| tracing::debug!(%error, "UDP ingress interface metadata unavailable"),
                )
                .ok();
            Self {
                socket,
                traffic,
                receiver,
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = traffic;
            Self { socket }
        }
    }

    // Sessions serialize sends. Observe immediately after the successful
    // syscall, before another destination can change the socket's stored route.
    pub(crate) async fn send_to(
        &self,
        buffer: &[u8],
        destination: &SocketAddr,
    ) -> io::Result<usize> {
        let bytes = self.socket.send_to(buffer, destination).await?;
        #[cfg(target_os = "macos")]
        self.traffic.observe_udp_sent(self.socket, bytes);
        Ok(bytes)
    }

    pub(crate) async fn readable(&self) -> io::Result<()> {
        self.socket.readable().await
    }

    pub(crate) async fn send(&self, buffer: &[u8]) -> io::Result<usize> {
        let bytes = self.socket.send(buffer).await?;
        #[cfg(target_os = "macos")]
        self.traffic.observe_udp_sent(self.socket, bytes);
        Ok(bytes)
    }

    pub(crate) async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        self.recv_from(buffer).await.map(|(bytes, _)| bytes)
    }

    pub(crate) async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            self.readable().await?;
            match self.try_recv_from(buffer) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return result,
            }
        }
    }

    pub(crate) fn try_recv_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        #[cfg(target_os = "macos")]
        {
            let (bytes, source, interface) = match &self.receiver {
                Some(receiver) => {
                    let packet = receiver.try_recv_from(buffer)?;
                    (
                        packet.bytes,
                        packet.source,
                        packet.interface.map(|interface| interface.name),
                    )
                }
                None => {
                    let (bytes, source) = self.socket.try_recv_from(buffer)?;
                    (bytes, source, None)
                }
            };
            self.traffic.record_udp(interface, bytes, true);
            Ok((bytes, source))
        }
        #[cfg(not(target_os = "macos"))]
        {
            self.socket.try_recv_from(buffer)
        }
    }
}

#[cfg(target_os = "macos")]
impl InterfaceTraffic {
    fn observe_udp_sent(&self, socket: &UdpSocket, bytes: usize) {
        use std::os::fd::AsFd;
        let interface = spike_transport::last_outbound_interface(socket.as_fd())
            .ok()
            .flatten()
            .map(|interface| interface.name);
        self.record_udp(interface, bytes, false);
    }
}

#[cfg(target_os = "macos")]
impl spike_transport::UdpTrafficObserver for InterfaceTraffic {
    fn received(&self, interface: Option<&str>, bytes: usize) {
        self.record_udp(interface.map(str::to_owned), bytes, true);
    }

    fn sent(&self, socket: &UdpSocket, bytes: usize) {
        self.observe_udp_sent(socket, bytes);
    }
}

impl super::RuntimeMetrics {
    pub(crate) fn try_send_udp_to(
        &self,
        socket: &UdpSocket,
        buffer: &[u8],
        destination: SocketAddr,
    ) -> io::Result<usize> {
        let bytes = socket.try_send_to(buffer, destination)?;
        #[cfg(target_os = "macos")]
        self.interface_traffic.observe_udp_sent(socket, bytes);
        Ok(bytes)
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use crate::runtime::stats::RuntimeMetrics;
    use spike_transport::PhysicalTrafficSnapshot;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    async fn receive(socket: &MeteredUdpSocket<'_>, buffer: &mut [u8]) -> (usize, SocketAddr) {
        tokio::time::timeout(Duration::from_secs(3), socket.recv_from(buffer))
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn udp_counts_actual_ipv4_and_ipv6_io_without_counting_unscoped_peers() {
        let metrics = RuntimeMetrics::new();
        let other = RuntimeMetrics::new();
        for address in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let raw = UdpSocket::bind(SocketAddr::new(address, 0)).await.unwrap();
            let socket = metrics.meter_udp_socket(&raw);
            let peer = UdpSocket::bind(SocketAddr::new(address, 0)).await.unwrap();
            peer.send_to(b"first", raw.local_addr().unwrap())
                .await
                .unwrap();
            let mut buffer = [0; 32];
            let (bytes, source) = receive(&socket, &mut buffer).await;
            assert_eq!(&buffer[..bytes], b"first");
            assert_eq!(source, peer.local_addr().unwrap());
            socket.send_to(b"reply", &source).await.unwrap();
            let (bytes, _) =
                tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut buffer))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&buffer[..bytes], b"reply");
        }
        let observed = metrics.interface_traffic_snapshot();
        assert_eq!(
            observed.interfaces,
            vec![(
                "lo0".into(),
                PhysicalTrafficSnapshot {
                    received_bytes: 10,
                    sent_bytes: 10
                }
            )]
        );
        assert_eq!(observed.unattributed, PhysicalTrafficSnapshot::default());
        assert_eq!(
            observed.udp_unattributed,
            PhysicalTrafficSnapshot::default()
        );
        assert!(other.interface_traffic_snapshot().interfaces.is_empty());
    }

    #[tokio::test]
    async fn connected_udp_keeps_receive_boundaries_cancellation_and_actual_byte_counts() {
        let metrics = RuntimeMetrics::new();
        for address in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let raw = UdpSocket::bind(SocketAddr::new(address, 0)).await.unwrap();
            let peer = UdpSocket::bind(SocketAddr::new(address, 0)).await.unwrap();
            raw.connect(peer.local_addr().unwrap()).await.unwrap();
            let socket = metrics.meter_udp_socket(&raw);
            let mut buffer = [0; 32];
            let mut pending = Box::pin(socket.recv(&mut buffer));
            assert!(futures_util::poll!(&mut pending).is_pending());
            drop(pending);
            let before = metrics.interface_traffic_snapshot();
            assert!(socket.send(&vec![0; 65536]).await.is_err());
            assert_eq!(metrics.interface_traffic_snapshot(), before);
            for payload in [b"".as_slice(), b"ping"] {
                assert_eq!(socket.send(payload).await.unwrap(), payload.len());
                let (bytes, source) =
                    tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut buffer))
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!(
                    (&buffer[..bytes], source),
                    (payload, raw.local_addr().unwrap())
                );
                peer.send_to(payload, source).await.unwrap();
                let bytes = tokio::time::timeout(Duration::from_secs(3), socket.recv(&mut buffer))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&buffer[..bytes], payload);
            }
        }
        let observed = metrics.interface_traffic_snapshot();
        assert_eq!(
            observed.interfaces,
            vec![(
                "lo0".into(),
                PhysicalTrafficSnapshot {
                    sent_bytes: 8,
                    received_bytes: 8
                },
            )]
        );
        assert_eq!(
            observed.udp_unattributed,
            PhysicalTrafficSnapshot::default()
        );
    }

    #[tokio::test]
    async fn udp_nonblocking_replies_count_only_successful_socket_bytes() {
        let metrics = RuntimeMetrics::new();
        for address in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let socket = UdpSocket::bind(SocketAddr::new(address, 0)).await.unwrap();
            let peer = UdpSocket::bind(SocketAddr::new(address, 0)).await.unwrap();
            let destination = peer.local_addr().unwrap();
            socket.writable().await.unwrap();
            let before = metrics.interface_traffic_snapshot();
            assert!(
                metrics
                    .try_send_udp_to(&socket, &vec![0; 65536], destination)
                    .is_err()
            );
            assert_eq!(metrics.interface_traffic_snapshot(), before);
            let mut buffer = [0; 32];
            for payload in [b"".as_slice(), b"framed"] {
                assert_eq!(
                    metrics
                        .try_send_udp_to(&socket, payload, destination)
                        .unwrap(),
                    payload.len()
                );
                let (bytes, source) =
                    tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut buffer))
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!(&buffer[..bytes], payload);
                assert_eq!(source, socket.local_addr().unwrap());
            }
        }
        let observed = metrics.interface_traffic_snapshot();
        assert_eq!(
            observed.interfaces,
            vec![(
                "lo0".into(),
                PhysicalTrafficSnapshot {
                    sent_bytes: 12,
                    received_bytes: 0
                },
            )]
        );
        assert_eq!(
            observed.udp_unattributed,
            PhysicalTrafficSnapshot::default()
        );
    }

    #[tokio::test]
    async fn unavailable_udp_metadata_does_not_use_the_sockets_last_outbound_interface() {
        let traffic = InterfaceTraffic::default();
        let raw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = MeteredUdpSocket {
            socket: &raw,
            traffic: &traffic,
            receiver: None,
        };
        socket
            .send_to(b"sent", &peer.local_addr().unwrap())
            .await
            .unwrap();
        peer.send_to(b"unknown", raw.local_addr().unwrap())
            .await
            .unwrap();
        let mut buffer = [0; 16];
        let (bytes, source) = receive(&socket, &mut buffer).await;
        assert_eq!(&buffer[..bytes], b"unknown");
        assert_eq!(source, peer.local_addr().unwrap());
        let observed = traffic.snapshot();
        assert_eq!(
            observed.interfaces,
            vec![(
                "lo0".into(),
                PhysicalTrafficSnapshot {
                    received_bytes: 0,
                    sent_bytes: 4
                }
            )]
        );
        assert_eq!(observed.udp_unattributed.received_bytes, 7);
        assert_eq!(observed.unattributed, PhysicalTrafficSnapshot::default());
    }

    #[tokio::test]
    async fn udp_empty_truncated_pending_and_failed_io_preserve_boundaries_and_counts() {
        let metrics = RuntimeMetrics::new();
        let raw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = metrics.meter_udp_socket(&raw);
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buffer = [0; 2];
        let mut pending = Box::pin(socket.recv_from(&mut buffer));
        assert!(futures_util::poll!(&mut pending).is_pending());
        drop(pending);
        assert_eq!(
            socket.try_recv_from(&mut buffer).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(
            socket
                .send_to(&vec![0; 65536], &peer.local_addr().unwrap())
                .await
                .is_err()
        );
        assert!(metrics.interface_traffic_snapshot().interfaces.is_empty());
        for payload in [b"".as_slice(), b"long", b"ok"] {
            peer.send_to(payload, raw.local_addr().unwrap())
                .await
                .unwrap();
            let (bytes, _) = receive(&socket, &mut buffer).await;
            assert_eq!(
                &buffer[..bytes],
                &payload[..payload.len().min(buffer.len())]
            );
        }
        assert_eq!(
            socket.try_recv_from(&mut buffer).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            metrics.interface_traffic_snapshot().interfaces,
            vec![(
                "lo0".into(),
                PhysicalTrafficSnapshot {
                    received_bytes: 4,
                    sent_bytes: 0
                }
            )]
        );
    }

    #[test]
    fn udp_label_overflow_stays_separate_from_tcp_unattributed_bytes() {
        let traffic = InterfaceTraffic::default();
        for index in 0..128 {
            traffic.record_udp(Some(format!("mock{index}")), 1, false);
        }
        traffic.record_udp(Some("overflow".into()), 3, false);
        traffic.record_udp(None, 5, true);
        traffic.record_udp(Some("mock0".into()), 7, false);
        let observed = traffic.snapshot();
        assert_eq!(observed.interfaces.len(), 128);
        assert_eq!(observed.interfaces[0].1.sent_bytes, 8);
        assert_eq!(
            observed.udp_unattributed,
            PhysicalTrafficSnapshot {
                received_bytes: 5,
                sent_bytes: 3
            }
        );
        assert_eq!(observed.unattributed, PhysicalTrafficSnapshot::default());
    }
}
