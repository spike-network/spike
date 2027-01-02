use arc_swap::ArcSwap;
use spike_transport::{
    CounterResolution, PhysicalTrafficCounters, PhysicalTrafficSnapshot, StreamTrafficObserver,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio::net::TcpStream;

#[cfg(any(target_os = "macos", target_os = "linux", windows, test))]
const MAX_INTERFACE_TRAFFIC_KEYS: usize = 128;

/// Retained by RuntimeMetrics across reloads, never persisted. Labels are only
/// taken from verified OS socket metadata or route decisions, not configuration.
#[derive(Debug, Default)]
pub(super) struct InterfaceTraffic {
    interfaces: ArcSwap<BTreeMap<String, Arc<PhysicalTrafficCounters>>>,
    insert_lock: Mutex<()>,
    unattributed: Arc<PhysicalTrafficCounters>,
    udp_unattributed: Arc<PhysicalTrafficCounters>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct InterfaceTrafficSnapshot {
    pub interfaces: Vec<(String, PhysicalTrafficSnapshot)>,
    pub unattributed: PhysicalTrafficSnapshot,
    pub udp_unattributed: PhysicalTrafficSnapshot,
}

impl InterfaceTraffic {
    pub(super) fn snapshot(&self) -> InterfaceTrafficSnapshot {
        let interfaces = self.interfaces.load();
        InterfaceTrafficSnapshot {
            interfaces: interfaces
                .iter()
                .map(|(name, counters)| (name.clone(), counters.snapshot()))
                .collect(),
            unattributed: self.unattributed.snapshot(),
            udp_unattributed: self.udp_unattributed.snapshot(),
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux", windows, test))]
    pub(super) fn counters_for_interface(
        &self,
        name: &str,
    ) -> Option<Arc<PhysicalTrafficCounters>> {
        if let Some(counters) = self.interfaces.load().get(name) {
            return Some(Arc::clone(counters));
        }
        let _guard = self
            .insert_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = self.interfaces.load();
        if let Some(counters) = current.get(name) {
            return Some(Arc::clone(counters));
        }
        if current.len() == MAX_INTERFACE_TRAFFIC_KEYS {
            return None;
        }
        let counters = Arc::new(PhysicalTrafficCounters::default());
        let mut next = (**current).clone();
        next.insert(name.to_owned(), Arc::clone(&counters));
        self.interfaces.store(Arc::new(next));
        Some(counters)
    }

    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    pub(super) fn udp_unattributed_counters(&self) -> Arc<PhysicalTrafficCounters> {
        Arc::clone(&self.udp_unattributed)
    }

    #[cfg(any(target_os = "macos", target_os = "linux", windows, test))]
    fn record(&self, interface: Option<&str>, bytes: usize, received: bool) {
        self.record_with_fallback(interface, bytes, received, &self.unattributed);
    }

    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    pub(super) fn record_udp(&self, interface: Option<String>, bytes: usize, received: bool) {
        self.record_with_fallback(
            interface.as_deref(),
            bytes,
            received,
            &self.udp_unattributed,
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux", windows, test))]
    fn record_with_fallback(
        &self,
        interface: Option<&str>,
        bytes: usize,
        received: bool,
        fallback: &PhysicalTrafficCounters,
    ) {
        if bytes == 0 {
            return;
        }
        let counters = interface.and_then(|name| self.counters_for_interface(name));
        let counters = counters.as_deref().unwrap_or(fallback);
        if received {
            counters.received(bytes);
        } else {
            counters.sent(bytes);
        }
    }

    fn resolve_tcp_counters(&self, stream: &TcpStream) -> CounterResolution {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            use std::os::fd::AsFd;
            let counters = socket_interface(stream.as_fd(), None)
                .and_then(|interface| self.counters_for_interface(&interface))
                .unwrap_or_else(|| Arc::clone(&self.unattributed));
            CounterResolution::Resolved(counters)
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsSocket;
            let counters = socket_interface(stream.as_socket(), None)
                .and_then(|interface| self.counters_for_interface(&interface))
                .unwrap_or_else(|| Arc::clone(&self.unattributed));
            CounterResolution::Resolved(counters)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
        {
            let _ = stream;
            CounterResolution::Unresolved
        }
    }

    fn observe(&self, stream: &TcpStream, bytes: usize, received: bool) {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            use std::os::fd::AsFd;
            let interface = socket_interface(stream.as_fd(), None);
            self.record(interface.as_deref(), bytes, received);
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsSocket;
            let interface = socket_interface(stream.as_socket(), None);
            self.record(interface.as_deref(), bytes, received);
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
        {
            let _ = (stream, bytes, received);
        }
    }
}

impl StreamTrafficObserver<TcpStream> for InterfaceTraffic {
    fn received(&self, stream: &TcpStream, bytes: usize) {
        self.observe(stream, bytes, true);
    }

    fn sent(&self, stream: &TcpStream, bytes: usize) {
        self.observe(stream, bytes, false);
    }

    fn resolve_counters(&self, stream: &TcpStream) -> CounterResolution {
        self.resolve_tcp_counters(stream)
    }
}

/// macOS reports the socket's last outbound interface after the send. Linux
/// keeps no such record, so it uses the kernel route for the socket's own keys.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(super) fn socket_interface(
    socket: std::os::fd::BorrowedFd<'_>,
    destination: Option<std::net::SocketAddr>,
) -> Option<String> {
    #[cfg(target_os = "macos")]
    let interface = {
        let _ = destination;
        spike_transport::last_outbound_interface(socket)
    };
    #[cfg(target_os = "linux")]
    let interface = spike_transport::routed_interface(socket, destination);
    interface.ok().flatten().map(|interface| interface.name)
}

#[cfg(windows)]
pub(super) fn socket_interface(
    socket: std::os::windows::io::BorrowedSocket<'_>,
    destination: Option<std::net::SocketAddr>,
) -> Option<String> {
    spike_transport::routed_interface(socket, destination)
        .ok()
        .flatten()
        .map(|interface| interface.name)
}

#[cfg(test)]
pub(crate) const LOOPBACK_INTERFACE: &str = if cfg!(target_os = "linux") {
    "lo"
} else {
    "lo0"
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_bounded_without_discarding_existing_totals_or_faking_a_route() {
        let traffic = InterfaceTraffic::default();
        for index in 0..MAX_INTERFACE_TRAFFIC_KEYS {
            let name = format!("mock{index}");
            traffic.record(Some(&name), 2, false);
        }
        traffic.record(Some("overflow"), 3, true);
        traffic.record(None, 4, false);
        traffic.record(Some("mock0"), 5, true);
        traffic.record(Some("zero"), 0, true);
        let snapshot = traffic.snapshot();
        assert_eq!(snapshot.interfaces.len(), MAX_INTERFACE_TRAFFIC_KEYS);
        assert_eq!(snapshot.interfaces[0].0, "mock0");
        assert_eq!(
            snapshot.interfaces[0].1,
            PhysicalTrafficSnapshot {
                received_bytes: 5,
                sent_bytes: 2
            }
        );
        assert_eq!(
            snapshot.unattributed,
            PhysicalTrafficSnapshot {
                received_bytes: 3,
                sent_bytes: 4
            }
        );
    }

    #[test]
    fn a_new_owner_does_not_restore_physical_traffic_from_another_owner() {
        let traffic = InterfaceTraffic::default();
        traffic.record(Some("mock0"), 8, false);
        let second = InterfaceTraffic::default();
        assert_eq!(second.snapshot(), InterfaceTrafficSnapshot::default());
        assert_eq!(traffic.snapshot().interfaces[0].1.sent_bytes, 8);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn resolve_counters_reuses_physical_counter_handle_across_steady_state_io() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::time::timeout(Duration::from_secs(5), async {
            let traffic = Arc::new(InterfaceTraffic::default());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let raw = TcpStream::connect(address).await.unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();

            let CounterResolution::Resolved(first) = traffic.resolve_counters(&raw) else {
                panic!("loopback TCP socket resolves an interface counter handle");
            };
            let CounterResolution::Resolved(second) = traffic.resolve_counters(&raw) else {
                panic!("repeated lookup returns the same interface counter handle");
            };
            assert!(Arc::ptr_eq(&first, &second));

            let context = spike_transport::TcpTrafficContext::new(Arc::clone(&traffic) as Arc<_>);
            let mut metered = context.meter(raw);
            for chunk in [b"alpha".as_slice(), b"beta", b"gamma"] {
                metered.write_all(chunk).await.unwrap();
                let mut echoed = vec![0; chunk.len()];
                peer.read_exact(&mut echoed).await.unwrap();
                assert_eq!(echoed, chunk);
                peer.write_all(chunk).await.unwrap();
                metered.read_exact(&mut echoed).await.unwrap();
                assert_eq!(echoed, chunk);
            }
            assert_eq!(
                first.snapshot(),
                PhysicalTrafficSnapshot {
                    received_bytes: 14,
                    sent_bytes: 14
                }
            );
            assert_eq!(
                traffic.snapshot().interfaces,
                vec![(
                    LOOPBACK_INTERFACE.into(),
                    PhysicalTrafficSnapshot {
                        received_bytes: 14,
                        sent_bytes: 14
                    }
                )]
            );
            assert_eq!(
                traffic.snapshot().unattributed,
                PhysicalTrafficSnapshot::default()
            );
        })
        .await
        .unwrap();
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn half_close_and_buffered_response_at_eof_keep_physical_byte_accounting() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let traffic = Arc::new(InterfaceTraffic::default());
        let context = spike_transport::TcpTrafficContext::new(traffic.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut stream = context
            .scope(crate::runtime::outbound::tcp_connect(
                "127.0.0.1",
                port,
                Default::default(),
            ))
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        stream.write_all(b"request").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut request = Vec::new();
        peer.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"request");
        peer.write_all(b"response").await.unwrap();
        drop(peer);
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"response");
        let observed = traffic.snapshot();
        assert_eq!(
            observed.interfaces,
            vec![(
                LOOPBACK_INTERFACE.into(),
                PhysicalTrafficSnapshot {
                    received_bytes: 8,
                    sent_bytes: 7
                }
            )]
        );
        assert_eq!(observed.unattributed, PhysicalTrafficSnapshot::default());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn resolve_counters_caches_unattributed_handle_when_interface_labels_overflow() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::time::timeout(Duration::from_secs(5), async {
            let traffic = Arc::new(InterfaceTraffic::default());
            for index in 0..MAX_INTERFACE_TRAFFIC_KEYS {
                let name = format!("mock{index}");
                traffic.record(Some(&name), 1, false);
            }
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let raw = TcpStream::connect(address).await.unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();

            let CounterResolution::Resolved(resolved) = traffic.resolve_counters(&raw) else {
                panic!("label overflow must resolve to the shared unattributed counter handle");
            };
            assert!(Arc::ptr_eq(&resolved, &traffic.unattributed));

            let context = spike_transport::TcpTrafficContext::new(Arc::clone(&traffic) as Arc<_>);
            let mut metered = context.meter(raw);
            for chunk in [b"one".as_slice(), b"two"] {
                metered.write_all(chunk).await.unwrap();
                let mut echoed = [0; 3];
                peer.read_exact(&mut echoed).await.unwrap();
                assert_eq!(&echoed, chunk);
                peer.write_all(chunk).await.unwrap();
                metered.read_exact(&mut echoed).await.unwrap();
                assert_eq!(&echoed, chunk);
            }

            let observed = traffic.snapshot();
            assert_eq!(observed.interfaces.len(), MAX_INTERFACE_TRAFFIC_KEYS);
            assert_eq!(
                observed.unattributed,
                PhysicalTrafficSnapshot {
                    received_bytes: 6,
                    sent_bytes: 6,
                }
            );
        })
        .await
        .unwrap();
    }
}
