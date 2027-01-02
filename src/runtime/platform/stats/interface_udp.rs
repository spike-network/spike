#[cfg(any(target_os = "macos", target_os = "linux", windows))]
use super::interface_traffic::{InterfaceTraffic, socket_interface};
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
use arc_swap::ArcSwapOption;
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
use spike_transport::PhysicalTrafficCounters;
use std::io;
use std::net::SocketAddr;
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
use std::sync::Arc;
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
const UDP_COUNTER_CACHE_TTL: Duration = Duration::from_secs(5);

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
struct CachedUdpCounters {
    counters: Arc<PhysicalTrafficCounters>,
    resolved_at: Instant,
}

/// Lock-free per-target physical counter cache for repeated UDP replies to a
/// fixed destination (such as a SOCKS5 UDP associate client).
#[derive(Clone, Default)]
pub(crate) struct CachedUdpTargetMeter {
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    cached: Arc<ArcSwapOption<CachedUdpCounters>>,
}

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
impl InterfaceTraffic {
    fn resolve_udp_sent_counters(
        &self,
        socket: &UdpSocket,
        destination: Option<SocketAddr>,
    ) -> Arc<PhysicalTrafficCounters> {
        #[cfg(unix)]
        let interface = {
            use std::os::fd::AsFd;
            socket_interface(socket.as_fd(), destination)
        };
        #[cfg(windows)]
        let interface = {
            use std::os::windows::io::AsSocket;
            socket_interface(socket.as_socket(), destination)
        };
        interface
            .and_then(|name| self.counters_for_interface(&name))
            .unwrap_or_else(|| self.udp_unattributed_counters())
    }

    fn observe_udp_sent(&self, socket: &UdpSocket, destination: Option<SocketAddr>, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.resolve_udp_sent_counters(socket, destination)
            .sent(bytes);
    }

    fn observe_udp_sent_cached(
        &self,
        socket: &UdpSocket,
        destination: SocketAddr,
        bytes: usize,
        cache: &CachedUdpTargetMeter,
    ) {
        if bytes == 0 {
            return;
        }
        let now = Instant::now();
        let guard = cache.cached.load();
        if let Some(cached) = guard.as_deref()
            && now.saturating_duration_since(cached.resolved_at) < UDP_COUNTER_CACHE_TTL
        {
            cached.counters.sent(bytes);
            return;
        }
        drop(guard);
        let counters = self.resolve_udp_sent_counters(socket, Some(destination));
        counters.sent(bytes);
        cache.cached.store(Some(Arc::new(CachedUdpCounters {
            counters,
            resolved_at: now,
        })));
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
impl spike_transport::UdpTrafficObserver for InterfaceTraffic {
    fn received(&self, interface: Option<&str>, bytes: usize) {
        self.record_udp(interface.map(str::to_owned), bytes, true);
    }

    fn sent(&self, socket: &UdpSocket, destination: Option<SocketAddr>, bytes: usize) {
        self.observe_udp_sent(socket, destination, bytes);
    }

    fn sent_on(&self, interface: Option<&str>, bytes: usize) {
        self.record_udp(interface.map(str::to_owned), bytes, false);
    }
}

impl super::RuntimeMetrics {
    pub(crate) fn try_send_udp_to_cached(
        &self,
        socket: &UdpSocket,
        buffer: &[u8],
        destination: SocketAddr,
        cache: &CachedUdpTargetMeter,
    ) -> io::Result<usize> {
        let bytes = socket.try_send_to(buffer, destination)?;
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        self.interface_traffic
            .observe_udp_sent_cached(socket, destination, bytes, cache);
        #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
        let _ = cache;
        Ok(bytes)
    }
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests {
    use super::*;
    use crate::runtime::stats::RuntimeMetrics;
    use crate::runtime::stats::interface_traffic::LOOPBACK_INTERFACE;
    use spike_transport::MeteredUdpSocket;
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
                LOOPBACK_INTERFACE.into(),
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
                LOOPBACK_INTERFACE.into(),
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
            let cache = CachedUdpTargetMeter::default();
            socket.writable().await.unwrap();
            let before = metrics.interface_traffic_snapshot();
            assert!(
                metrics
                    .try_send_udp_to_cached(&socket, &vec![0; 65536], destination, &cache)
                    .is_err()
            );
            assert_eq!(metrics.interface_traffic_snapshot(), before);
            let mut buffer = [0; 32];
            for payload in [b"".as_slice(), b"framed"] {
                assert_eq!(
                    metrics
                        .try_send_udp_to_cached(&socket, payload, destination, &cache)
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
                LOOPBACK_INTERFACE.into(),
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
        use std::os::fd::AsRawFd;
        use std::sync::Arc;
        let traffic = Arc::new(InterfaceTraffic::default());
        let raw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let context = spike_transport::UdpTrafficContext::new(traffic.clone());
        let socket = context.meter(&raw);
        let disabled: libc::c_int = 0;
        #[cfg(target_os = "macos")]
        let option = libc::IP_RECVIF;
        #[cfg(target_os = "linux")]
        let option = libc::IP_PKTINFO;
        // SAFETY: the live IPv4 socket takes one C int for the interface option.
        let result = unsafe {
            libc::setsockopt(
                raw.as_raw_fd(),
                libc::IPPROTO_IP,
                option,
                (&disabled as *const libc::c_int).cast(),
                std::mem::size_of_val(&disabled) as libc::socklen_t,
            )
        };
        assert_eq!(result, 0, "{}", io::Error::last_os_error());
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
                LOOPBACK_INTERFACE.into(),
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
                LOOPBACK_INTERFACE.into(),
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
