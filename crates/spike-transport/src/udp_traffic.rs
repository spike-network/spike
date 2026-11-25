//! Optional observations owned by the runtime using a physical UDP socket.

use std::cell::RefCell;
use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll};
#[cfg(any(target_os = "linux", windows))]
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

/// Linux and Windows attribute sent datagrams by a kernel route decision,
/// rather than macOS's last-outbound observation. One lookup per socket and
/// destination per interval keeps steady flows off the per-datagram path.
#[cfg(any(target_os = "linux", windows))]
const SENT_ROUTE_INTERVAL: Duration = Duration::from_secs(1);

#[cfg(any(target_os = "linux", windows))]
struct SentRoute {
    destination: Option<SocketAddr>,
    resolved_at: Instant,
    interface: Option<String>,
}

pub trait UdpTrafficObserver: Send + Sync {
    /// Interface comes from this packet's kernel metadata, never a route guess.
    fn received(&self, interface: Option<&str>, bytes: usize);
    /// `destination` is the explicit send target; `None` means the socket's
    /// connected peer.
    fn sent(&self, socket: &UdpSocket, destination: Option<SocketAddr>, bytes: usize);
    /// The caller names the interface itself, because the sending socket's
    /// own keys cannot be routed (for example a transparent reply source).
    fn sent_on(&self, interface: Option<&str>, bytes: usize);
}

thread_local! {
    static OBSERVER: RefCell<Option<Arc<dyn UdpTrafficObserver>>> = const { RefCell::new(None) };
}

#[derive(Clone, Default)]
pub struct UdpTrafficContext(Option<Arc<dyn UdpTrafficObserver>>);

impl UdpTrafficContext {
    pub fn new(observer: Arc<dyn UdpTrafficObserver>) -> Self {
        Self(Some(observer))
    }

    pub fn capture() -> Self {
        Self(OBSERVER.with(|slot| slot.borrow().clone()))
    }

    pub fn is_scoped(&self) -> bool {
        self.0.is_some()
    }

    pub fn meter<'a>(&self, socket: &'a UdpSocket) -> MeteredUdpSocket<'a> {
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        let receiver = if self.is_scoped() {
            crate::UdpInterfaceReceiver::new(socket)
                .map_err(
                    |error| tracing::debug!(%error, "UDP ingress interface metadata unavailable"),
                )
                .ok()
        } else {
            None
        };
        MeteredUdpSocket {
            socket,
            traffic: self.clone(),
            #[cfg(any(target_os = "macos", target_os = "linux", windows))]
            receiver,
            #[cfg(any(target_os = "linux", windows))]
            sent_route: std::sync::Mutex::new(None),
        }
    }

    pub fn received(&self, interface: Option<&str>, bytes: usize) {
        if let Some(observer) = &self.0 {
            observer.received(interface, bytes);
        }
    }

    pub fn sent(&self, socket: &UdpSocket, destination: Option<SocketAddr>, bytes: usize) {
        if let Some(observer) = &self.0 {
            observer.sent(socket, destination, bytes);
        }
    }

    /// Counts bytes received on the interface with this kernel index.
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    pub fn received_on_index(&self, index: u32, bytes: usize) {
        if let Some(observer) = &self.0 {
            observer.received(interface_name(index).as_deref(), bytes);
        }
    }

    /// Counts bytes sent on the interface with this kernel index.
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    pub fn sent_on_index(&self, index: u32, bytes: usize) {
        if let Some(observer) = &self.0 {
            observer.sent_on(interface_name(index).as_deref(), bytes);
        }
    }

    pub(crate) fn enter(&self) -> UdpTrafficGuard {
        UdpTrafficGuard {
            previous: OBSERVER.with(|slot| slot.replace(self.0.clone())),
            _thread: PhantomData,
        }
    }

    /// Running a future under a UDP traffic context keeps the current worker scope.
    pub async fn scope<F: Future>(&self, future: F) -> F::Output {
        if !self.is_scoped() && !Self::capture().is_scoped() {
            return future.await;
        }
        ScopedUdpTrafficFuture {
            future: Some(Box::pin(future)),
            traffic: self.clone(),
        }
        .await
    }
}

struct ScopedUdpTrafficFuture<F> {
    future: Option<Pin<Box<F>>>,
    traffic: UdpTrafficContext,
}

impl<F: Future> Future for ScopedUdpTrafficFuture<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let _guard = this.traffic.enter();
        let result = this
            .future
            .as_mut()
            .expect("scoped UDP traffic future")
            .as_mut()
            .poll(cx);
        if result.is_ready() {
            this.future.take();
        }
        result
    }
}

impl<F> Drop for ScopedUdpTrafficFuture<F> {
    fn drop(&mut self) {
        if self.future.is_some() {
            let _guard = self.traffic.enter();
            self.future.take();
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
fn interface_name(index: u32) -> Option<String> {
    crate::socket_interface::interface_from_index(index)
        .map_err(|error| tracing::debug!(%error, index, "UDP interface name unavailable"))
        .ok()
        .flatten()
        .map(|interface| interface.name)
}

pub(crate) struct UdpTrafficGuard {
    previous: Option<Arc<dyn UdpTrafficObserver>>,
    _thread: PhantomData<Rc<()>>,
}

impl Drop for UdpTrafficGuard {
    fn drop(&mut self) {
        OBSERVER.with(|slot| *slot.borrow_mut() = self.previous.take());
    }
}

/// Borrows the original physical socket and retains only its owning observer.
/// Counts successful socket I/O below any protocol framing or validation.
pub struct MeteredUdpSocket<'a> {
    socket: &'a UdpSocket,
    traffic: UdpTrafficContext,
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    receiver: Option<crate::UdpInterfaceReceiver<'a>>,
    #[cfg(any(target_os = "linux", windows))]
    sent_route: std::sync::Mutex<Option<SentRoute>>,
}

impl MeteredUdpSocket<'_> {
    pub fn physical_socket(&self) -> &UdpSocket {
        self.socket
    }

    pub async fn send_to(&self, buffer: &[u8], destination: &SocketAddr) -> io::Result<usize> {
        let bytes = self.socket.send_to(buffer, destination).await?;
        self.sent(Some(*destination), bytes);
        Ok(bytes)
    }

    pub async fn send(&self, buffer: &[u8]) -> io::Result<usize> {
        let bytes = self.socket.send(buffer).await?;
        self.sent(None, bytes);
        Ok(bytes)
    }

    fn sent(&self, destination: Option<SocketAddr>, bytes: usize) {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(observer) = &self.traffic.0 {
            observer.sent_on(self.sent_interface(destination).as_deref(), bytes);
            return;
        }
        self.traffic.sent(self.socket, destination, bytes);
    }

    #[cfg(any(target_os = "linux", windows))]
    fn sent_interface(&self, destination: Option<SocketAddr>) -> Option<String> {
        let now = Instant::now();
        let mut route = self
            .sent_route
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(route) = route.as_ref()
            && route.destination == destination
            && now.saturating_duration_since(route.resolved_at) < SENT_ROUTE_INTERVAL
        {
            return route.interface.clone();
        }
        #[cfg(target_os = "linux")]
        let socket = {
            use std::os::fd::AsFd;
            self.socket.as_fd()
        };
        #[cfg(windows)]
        let socket = {
            use std::os::windows::io::AsSocket;
            self.socket.as_socket()
        };
        let interface = crate::routed_interface(socket, destination)
            .ok()
            .flatten()
            .map(|interface| interface.name);
        *route = Some(SentRoute {
            destination,
            resolved_at: now,
            interface: interface.clone(),
        });
        interface
    }

    pub async fn readable(&self) -> io::Result<()> {
        self.socket.readable().await
    }

    pub async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        self.recv_from(buffer).await.map(|(bytes, _)| bytes)
    }

    pub async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            self.readable().await?;
            match self.try_recv_from(buffer) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return result,
            }
        }
    }

    pub fn try_recv_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        if let Some(receiver) = &self.receiver {
            let packet = receiver.try_recv_from(buffer)?;
            self.traffic.received(
                packet
                    .interface
                    .as_ref()
                    .map(|interface| interface.name.as_str()),
                packet.bytes,
            );
            return Ok((packet.bytes, packet.source));
        }
        let (bytes, source) = self.socket.try_recv_from(buffer)?;
        self.traffic.received(None, bytes);
        Ok((bytes, source))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasks::{self, WorkerContext};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Observer(AtomicUsize);

    impl UdpTrafficObserver for Observer {
        fn received(&self, _: Option<&str>, bytes: usize) {
            self.0.fetch_add(bytes, Ordering::Relaxed);
        }
        fn sent(&self, _: &UdpSocket, _: Option<SocketAddr>, _: usize) {}
        fn sent_on(&self, _: Option<&str>, _: usize) {}
    }

    fn received(bytes: usize) {
        UdpTrafficContext::capture().received(None, bytes);
    }

    #[tokio::test]
    async fn nested_owners_and_empty_scopes_restore_udp_telemetry() {
        let first = Arc::new(Observer::default());
        let second = Arc::new(Observer::default());
        UdpTrafficContext::new(first.clone())
            .scope(async {
                received(1);
                UdpTrafficContext::new(second.clone())
                    .scope(async { received(2) })
                    .await;
                UdpTrafficContext::default()
                    .scope(async { received(4) })
                    .await;
                WorkerContext::default().scope(async { received(8) }).await;
                received(16);
            })
            .await;
        received(32);
        assert_eq!(first.0.load(Ordering::Relaxed), 17);
        assert_eq!(second.0.load(Ordering::Relaxed), 2);
        assert!(!WorkerContext::capture().has_context());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn index_observations_name_the_interface_and_skip_unscoped_contexts() {
        #[derive(Default)]
        struct Recorder(std::sync::Mutex<Vec<(bool, Option<String>, usize)>>);
        impl UdpTrafficObserver for Recorder {
            fn received(&self, interface: Option<&str>, bytes: usize) {
                let interface = interface.map(str::to_owned);
                self.0.lock().unwrap().push((true, interface, bytes));
            }
            fn sent(&self, _: &UdpSocket, _: Option<SocketAddr>, _: usize) {}
            fn sent_on(&self, interface: Option<&str>, bytes: usize) {
                let interface = interface.map(str::to_owned);
                self.0.lock().unwrap().push((false, interface, bytes));
            }
        }
        let loopback = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let name = std::ffi::CString::new(loopback).unwrap();
        // SAFETY: `name` is a live NUL-terminated string for the call.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        assert_ne!(index, 0);
        let recorder = Arc::new(Recorder::default());
        let context = UdpTrafficContext::new(recorder.clone());
        context.received_on_index(index, 3);
        context.sent_on_index(index, 5);
        context.sent_on_index(0, 7);
        UdpTrafficContext::default().received_on_index(index, 11);
        assert_eq!(
            *recorder.0.lock().unwrap(),
            [
                (true, Some(loopback.to_owned()), 3),
                (false, Some(loopback.to_owned()), 5),
                (false, None, 7),
            ]
        );
    }

    #[tokio::test]
    async fn late_async_and_blocking_workers_keep_the_captured_udp_owner() {
        let observer = Arc::new(Observer::default());
        let context = UdpTrafficContext::new(observer.clone())
            .scope(async { WorkerContext::capture() })
            .await;
        assert!(!context.is_scoped());
        assert!(context.has_context());
        context
            .spawn(async {
                received(3);
                tasks::spawn(async { received(4) }).await.unwrap();
            })
            .await
            .unwrap();
        context
            .spawn_blocking(|| received(5))
            .unwrap()
            .await
            .unwrap();
        assert_eq!(observer.0.load(Ordering::Relaxed), 12);
        assert!(!WorkerContext::capture().has_context());
    }

    #[tokio::test]
    async fn pending_and_cancelled_futures_restore_context_after_capture_destruction() {
        struct DropProbe;
        impl Drop for DropProbe {
            fn drop(&mut self) {
                received(9);
            }
        }
        let observer = Arc::new(Observer::default());
        let context = UdpTrafficContext::new(observer.clone());
        let mut future = Box::pin(context.scope(async {
            let _probe = DropProbe;
            std::future::pending::<()>().await;
        }));
        assert!(futures_util::poll!(&mut future).is_pending());
        assert!(!WorkerContext::capture().has_context());
        drop(future);
        assert_eq!(observer.0.load(Ordering::Relaxed), 9);
        assert!(!WorkerContext::capture().has_context());
    }
}
