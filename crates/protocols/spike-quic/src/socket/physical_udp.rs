//! Native desktop Quinn I/O with engine-owned physical byte observations.

use quinn::udp::{EcnCodepoint, RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use spike_transport::{UdpInterfaceReceiver, UdpTrafficContext};
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};
use tokio::io::Interest;
use tokio::net::UdpSocket;

pub(crate) struct PhysicalUdpSocket {
    io: UdpSocket,
    state: UdpSocketState,
    traffic: UdpTrafficContext,
    ingress_metadata: bool,
    last_send_error: Mutex<Option<Instant>>,
}

impl PhysicalUdpSocket {
    pub(crate) fn new(socket: std::net::UdpSocket, traffic: UdpTrafficContext) -> io::Result<Self> {
        let state = UdpSocketState::new((&socket).into())?;
        let io = UdpSocket::from_std(socket)?;
        // Linux keeps quinn-udp's batched GRO receive; the single-message
        // metadata path would trade throughput for ingress labels.
        let ingress_metadata = cfg!(any(target_os = "macos", windows))
            && UdpInterfaceReceiver::new(&io)
                .map_err(
                    |error| tracing::debug!(%error, "QUIC ingress interface metadata unavailable"),
                )
                .is_ok();
        Ok(Self {
            io,
            state,
            traffic,
            ingress_metadata,
            last_send_error: Mutex::new(None),
        })
    }

    fn receive(&self, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> io::Result<usize> {
        if !self.ingress_metadata {
            let count = self.io.try_io(Interest::READABLE, || {
                self.state.recv((&self.io).into(), bufs, meta)
            })?;
            for packet in &meta[..count] {
                self.traffic.received(None, packet.len);
            }
            return Ok(count);
        }
        loop {
            let packet = match UdpInterfaceReceiver::try_recv_from_prepared(&self.io, &mut bufs[0])
            {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            self.traffic.received(
                packet
                    .interface
                    .as_ref()
                    .map(|interface| interface.name.as_str()),
                packet.bytes,
            );
            // Quinn's native single-message path consumes but never delivers
            // truncated payloads. Physical observations still retain the read.
            // Lost Windows ancillary data may hide a URO stride. Keep physical
            // byte observations, but do not merge coalesced datagrams for Quinn.
            if packet.payload_truncated || (cfg!(windows) && packet.metadata_truncated) {
                continue;
            }
            #[cfg(windows)]
            let stride = packet.segment_size.unwrap_or(packet.bytes);
            #[cfg(not(windows))]
            let stride = packet.bytes;
            meta[0] = RecvMeta {
                addr: packet.source,
                len: packet.bytes,
                stride,
                ecn: packet.traffic_class.and_then(EcnCodepoint::from_bits),
                dst_ip: packet.destination,
            };
            return Ok(1);
        }
    }

    fn log_send_error(&self, error: &io::Error) {
        let now = Instant::now();
        let mut last = self
            .last_send_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.is_none_or(|last| now.saturating_duration_since(last) > Duration::from_secs(60)) {
            *last = Some(now);
            tracing::warn!(%error, "QUIC UDP send failed");
        }
    }
}

impl std::fmt::Debug for PhysicalUdpSocket {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PhysicalUdpSocket")
            .field("io", &self.io)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for PhysicalUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(WritePoller {
            socket: self,
            readiness: None,
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.io.try_io(Interest::WRITABLE, || {
            match self.state.try_send((&self.io).into(), transmit) {
                Ok(()) => {
                    self.traffic.sent(
                        &self.io,
                        Some(transmit.destination),
                        transmit.contents.len(),
                    );
                    Ok(())
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => Err(error),
                // Preserve Quinn's non-fatal UDP/MTU-probe behavior, but never
                // count bytes when the underlying syscall rejected the send.
                Err(error) => {
                    #[cfg(unix)]
                    let message_size_error = libc::EMSGSIZE;
                    #[cfg(windows)]
                    let message_size_error = 10040; // Winsock WSAEMSGSIZE.
                    if error.raw_os_error() != Some(message_size_error) {
                        self.log_send_error(&error);
                    }
                    Ok(())
                }
            }
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            match self.receive(bufs, meta) {
                Ok(count) => return Poll::Ready(Ok(count)),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) if is_fatal_recv_error(&error) => return Poll::Ready(Err(error)),
                Err(error) => {
                    tracing::debug!(%error, "ignoring transient QUIC UDP receive error");
                    continue;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.state.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.state.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.state.gro_segments()
    }
}

fn is_fatal_recv_error(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput | io::ErrorKind::PermissionDenied
    ) {
        return true;
    }
    #[cfg(unix)]
    if matches!(error.raw_os_error(), Some(libc::EBADF | libc::ENOTSOCK)) {
        return true;
    }
    #[cfg(windows)]
    if matches!(error.raw_os_error(), Some(10038)) {
        // Winsock WSAENOTSOCK.
        return true;
    }
    false
}

type Readiness = Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>;

struct WritePoller {
    socket: Arc<PhysicalUdpSocket>,
    readiness: Option<Readiness>,
}

impl std::fmt::Debug for WritePoller {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WritePoller")
            .finish_non_exhaustive()
    }
}

impl UdpPoller for WritePoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let future = this.readiness.get_or_insert_with(|| {
            let socket = Arc::clone(&this.socket);
            Box::pin(async move { socket.io.writable().await })
        });
        let result = future.as_mut().poll(cx);
        if result.is_ready() {
            this.readiness.take();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "macos")]
    use quinn::Runtime;
    #[cfg(target_os = "macos")]
    use spike_transport::PhysicalTrafficSnapshot;
    use spike_transport::{PhysicalTrafficCounters, UdpTrafficObserver};
    use std::future::poll_fn;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::task::Waker;

    #[derive(Default)]
    struct Observer {
        counters: PhysicalTrafficCounters,
        interfaces: Mutex<Vec<Option<String>>>,
    }

    impl UdpTrafficObserver for Observer {
        fn received(&self, interface: Option<&str>, bytes: usize) {
            self.counters.received(bytes);
            self.interfaces
                .lock()
                .unwrap()
                .push(interface.map(str::to_owned));
        }
        fn sent(&self, _: &UdpSocket, _: Option<std::net::SocketAddr>, bytes: usize) {
            self.counters.sent(bytes);
        }
        fn sent_on(&self, _: Option<&str>, bytes: usize) {
            self.counters.sent(bytes);
        }
    }

    fn raw(address: IpAddr) -> std::net::UdpSocket {
        let socket = std::net::UdpSocket::bind(SocketAddr::new(address, 0)).unwrap();
        socket.set_nonblocking(true).unwrap();
        socket
    }

    async fn send(socket: Arc<dyn AsyncUdpSocket>, transmit: &Transmit<'_>) {
        let mut poller = socket.clone().create_io_poller();
        poll_fn(|cx| poller.as_mut().poll_writable(cx))
            .await
            .unwrap();
        loop {
            match socket.try_send(transmit) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    poll_fn(|cx| poller.as_mut().poll_writable(cx))
                        .await
                        .unwrap();
                }
                result => return result.unwrap(),
            }
        }
    }

    async fn receive(socket: &dyn AsyncUdpSocket, buffer: &mut [u8]) -> RecvMeta {
        let mut meta = [RecvMeta::default()];
        let count = poll_fn(|cx| socket.poll_recv(cx, &mut [IoSliceMut::new(buffer)], &mut meta))
            .await
            .unwrap();
        assert_eq!(count, 1);
        meta[0]
    }

    // Linux keeps batched GRO receive without per-packet interface metadata.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn native_runtime_keeps_ipv4_ipv6_ecn_destination_and_actual_wire_bytes() {
        tokio::time::timeout(Duration::from_secs(5), async {
            // Current Apple backend is single-message, not GSO/GRO batching.
            assert_eq!(quinn::udp::BATCH_SIZE, 1);
            let observer = Arc::new(Observer::default());
            for address in [
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ] {
                let wildcard = if address.is_ipv4() {
                    Ipv4Addr::UNSPECIFIED.into()
                } else {
                    Ipv6Addr::UNSPECIFIED.into()
                };
                let runtime = UdpTrafficContext::new(observer.clone())
                    .scope(async { crate::runtime::default_runtime().unwrap() })
                    .await;
                // Wrapping after leaving the scope must retain the captured owner.
                let socket = runtime.wrap_udp_socket(raw(wildcard)).unwrap();
                let baseline = quinn::TokioRuntime.wrap_udp_socket(raw(wildcard)).unwrap();
                assert_eq!(
                    socket.max_transmit_segments(),
                    baseline.max_transmit_segments()
                );
                assert_eq!(
                    socket.max_receive_segments(),
                    baseline.max_receive_segments()
                );
                assert_eq!(socket.may_fragment(), baseline.may_fragment());
                let peer_raw = raw(address);
                let _state = UdpSocketState::new((&peer_raw).into()).unwrap();
                let peer = UdpSocket::from_std(peer_raw).unwrap();
                let receiver = UdpInterfaceReceiver::new(&peer).unwrap();
                for ecn in [
                    None,
                    Some(EcnCodepoint::Ect0),
                    Some(EcnCodepoint::Ect1),
                    Some(EcnCodepoint::Ce),
                ] {
                    send(
                        socket.clone(),
                        &Transmit {
                            destination: peer.local_addr().unwrap(),
                            ecn,
                            contents: b"wire",
                            segment_size: None,
                            src_ip: Some(address),
                        },
                    )
                    .await;
                    let mut buffer = [0; 32];
                    let packet = receiver.recv_from(&mut buffer).await.unwrap();
                    assert_eq!(&buffer[..packet.bytes], b"wire");
                    assert_eq!(packet.destination, Some(address));
                    assert_eq!(packet.traffic_class.and_then(EcnCodepoint::from_bits), ecn);
                    if address.is_ipv4() {
                        peer.set_tos_v4(ecn.map_or(0, |code| code as u32)).unwrap();
                    } else {
                        peer.set_tclass_v6(ecn.map_or(0, |code| code as u32))
                            .unwrap();
                    }
                    peer.send_to(b"return", packet.source).await.unwrap();
                    let metadata = receive(socket.as_ref(), &mut buffer).await;
                    assert_eq!(&buffer[..metadata.len], b"return");
                    assert_eq!(metadata.stride, 6);
                    assert_eq!(metadata.ecn, ecn);
                    assert_eq!(metadata.dst_ip, Some(address));
                    assert_eq!(metadata.addr, peer.local_addr().unwrap());
                }
                let before = observer.counters.snapshot();
                send(
                    socket.clone(),
                    &Transmit {
                        destination: peer.local_addr().unwrap(),
                        ecn: None,
                        contents: &vec![0; 65536],
                        segment_size: None,
                        src_ip: None,
                    },
                )
                .await;
                assert_eq!(observer.counters.snapshot(), before);
            }
            assert_eq!(
                observer.counters.snapshot(),
                PhysicalTrafficSnapshot {
                    sent_bytes: 32,
                    received_bytes: 48
                }
            );
            assert!(
                observer
                    .interfaces
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|interface| interface.as_deref() == Some("lo0"))
            );
            assert!(!spike_transport::tasks::WorkerContext::capture().has_context());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn truncated_packet_is_counted_but_not_delivered_or_spun_on() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let observer = Arc::new(Observer::default());
            let socket = PhysicalUdpSocket::new(
                raw(Ipv4Addr::LOCALHOST.into()),
                UdpTrafficContext::new(observer.clone()),
            )
            .unwrap();
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            peer.send_to(&[0; 32], socket.local_addr().unwrap())
                .await
                .unwrap();
            socket.io.readable().await.unwrap();
            let mut buffer = [0; 3];
            let mut metadata = [RecvMeta::default()];
            let mut cx = Context::from_waker(Waker::noop());
            assert!(
                socket
                    .poll_recv(&mut cx, &mut [IoSliceMut::new(&mut buffer)], &mut metadata)
                    .is_pending()
            );
            assert_eq!(observer.counters.snapshot().received_bytes, 3);
            peer.send_to(b"ok", socket.local_addr().unwrap())
                .await
                .unwrap();
            let packet = receive(&socket, &mut buffer).await;
            assert_eq!(&buffer[..packet.len], b"ok");
            assert_eq!(observer.counters.snapshot().received_bytes, 5);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn metadata_failure_falls_back_without_losing_ecn_or_faking_an_interface() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let observer = Arc::new(Observer::default());
            let mut socket = PhysicalUdpSocket::new(
                raw(Ipv6Addr::LOCALHOST.into()),
                UdpTrafficContext::new(observer.clone()),
            )
            .unwrap();
            socket.ingress_metadata = false;
            let peer = Arc::new(
                PhysicalUdpSocket::new(
                    raw(Ipv6Addr::LOCALHOST.into()),
                    UdpTrafficContext::default(),
                )
                .unwrap(),
            );
            send(
                peer,
                &Transmit {
                    destination: socket.local_addr().unwrap(),
                    ecn: Some(EcnCodepoint::Ce),
                    contents: b"fallback",
                    segment_size: None,
                    src_ip: None,
                },
            )
            .await;
            let mut buffer = [0; 32];
            let meta = receive(&socket, &mut buffer).await;
            assert_eq!(&buffer[..meta.len], b"fallback");
            assert_eq!(meta.ecn, Some(EcnCodepoint::Ce));
            assert_eq!(meta.dst_ip, Some(Ipv6Addr::LOCALHOST.into()));
            assert_eq!(observer.counters.snapshot().received_bytes, 8);
            assert_eq!(*observer.interfaces.lock().unwrap(), vec![None]);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn real_quic_handshake_and_datagrams_keep_independent_socket_owners() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let certificate =
                rcgen::generate_simple_self_signed(vec!["proxy.example.test".into()]).unwrap();
            let server_config = quinn::ServerConfig::with_single_cert(
                vec![certificate.cert.der().clone()],
                rustls_pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(certificate.cert.der().clone()).unwrap();
            let client_config =
                quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
            let client_owner = Arc::new(Observer::default());
            let server_owner = Arc::new(Observer::default());
            let make_runtime = |owner: Arc<Observer>| async move {
                UdpTrafficContext::new(owner)
                    .scope(async { crate::runtime::default_runtime().unwrap() })
                    .await
            };
            let server_runtime = make_runtime(server_owner.clone()).await;
            let server = quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                Some(server_config),
                server_runtime
                    .wrap_udp_socket(raw(Ipv4Addr::LOCALHOST.into()))
                    .unwrap(),
                server_runtime,
            )
            .unwrap();
            let client_runtime = make_runtime(client_owner.clone()).await;
            let mut client = quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                client_runtime
                    .wrap_udp_socket(raw(Ipv4Addr::LOCALHOST.into()))
                    .unwrap(),
                client_runtime,
            )
            .unwrap();
            client.set_default_client_config(client_config);
            let (client_connection, server_connection) = tokio::join!(
                async {
                    client
                        .connect(server.local_addr().unwrap(), "proxy.example.test")
                        .unwrap()
                        .await
                        .unwrap()
                },
                async { server.accept().await.unwrap().await.unwrap() },
            );
            client_connection
                .send_datagram(bytes::Bytes::from_static(b"payload"))
                .unwrap();
            assert_eq!(
                server_connection.read_datagram().await.unwrap().as_ref(),
                b"payload"
            );
            server_connection
                .send_datagram(bytes::Bytes::from_static(b"reply"))
                .unwrap();
            assert_eq!(
                client_connection.read_datagram().await.unwrap().as_ref(),
                b"reply"
            );
            for owner in [&client_owner, &server_owner] {
                let observed = owner.counters.snapshot();
                assert!(observed.sent_bytes >= 1200, "{observed:?}");
                assert!(observed.received_bytes > 7, "{observed:?}");
            }
            client.close(0u32.into(), b"done");
            server.close(0u32.into(), b"done");
            tokio::join!(client.wait_idle(), server.wait_idle());
            assert!(!spike_transport::tasks::WorkerContext::capture().has_context());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn write_poller_retains_pending_future_and_is_reusable() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct ReadinessProbe {
            polls: Arc<AtomicUsize>,
            drops: Arc<AtomicUsize>,
        }
        impl Future for ReadinessProbe {
            type Output = io::Result<()>;
            fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
                if self.polls.fetch_add(1, Ordering::Relaxed) < 2 {
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(()))
                }
            }
        }
        impl Drop for ReadinessProbe {
            fn drop(&mut self) {
                self.drops.fetch_add(1, Ordering::Relaxed);
            }
        }
        let socket = Arc::new(
            PhysicalUdpSocket::new(
                raw(Ipv4Addr::LOCALHOST.into()),
                UdpTrafficContext::default(),
            )
            .unwrap(),
        );
        let polls = Arc::new(AtomicUsize::new(0));
        let drops = Arc::new(AtomicUsize::new(0));
        let mut poller = Box::pin(WritePoller {
            socket: socket.clone(),
            readiness: Some(Box::pin(ReadinessProbe {
                polls: polls.clone(),
                drops: drops.clone(),
            })),
        });
        let mut cx = Context::from_waker(Waker::noop());
        assert!(poller.as_mut().poll_writable(&mut cx).is_pending());
        assert!(poller.as_mut().poll_writable(&mut cx).is_pending());
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        assert!(poller.as_mut().poll_writable(&mut cx).is_ready());
        assert_eq!(polls.load(Ordering::Relaxed), 3);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert!(poller.readiness.is_none());
        let mut independent = socket.create_io_poller();
        let (first, second) = tokio::join!(
            poll_fn(|cx| poller.as_mut().poll_writable(cx)),
            poll_fn(|cx| independent.as_mut().poll_writable(cx)),
        );
        first.unwrap();
        second.unwrap();
        poll_fn(|cx| poller.as_mut().poll_writable(cx))
            .await
            .unwrap();
    }

    #[test]
    fn transient_udp_recv_errors_are_not_treated_as_fatal() {
        for kind in [
            io::ErrorKind::WouldBlock,
            io::ErrorKind::Interrupted,
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::HostUnreachable,
            io::ErrorKind::NetworkUnreachable,
            io::ErrorKind::InvalidData,
        ] {
            assert!(
                !is_fatal_recv_error(&io::Error::from(kind)),
                "{kind:?} should be treated as transient"
            );
        }
        for kind in [
            io::ErrorKind::Unsupported,
            io::ErrorKind::InvalidInput,
            io::ErrorKind::PermissionDenied,
        ] {
            assert!(
                is_fatal_recv_error(&io::Error::from(kind)),
                "{kind:?} should be treated as fatal"
            );
        }
    }
}
