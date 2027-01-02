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
#[cfg(any(target_os = "linux", windows, test))]
use std::time::Duration;
// Sent routes are stamped with the runtime clock.
use tokio::net::UdpSocket;
#[cfg(any(target_os = "linux", windows, test))]
use tokio::time::Instant;

/// Linux and Windows attribute sent datagrams by a kernel route decision,
/// rather than macOS's last-outbound observation. One lookup per socket and
/// destination per interval keeps steady flows off the per-datagram path.
#[cfg(any(target_os = "linux", windows, test))]
const SENT_ROUTE_INTERVAL: Duration = Duration::from_secs(1);
#[cfg(any(target_os = "linux", windows, test))]
const SENT_ROUTE_CAPACITY: usize = 8;

#[cfg(any(target_os = "linux", windows, test))]
#[derive(Debug, Clone)]
struct SentRoute {
    destination: Option<SocketAddr>,
    resolved_at: Instant,
    interface: Option<Arc<str>>,
}

#[cfg(any(target_os = "linux", windows, test))]
#[derive(Debug, Default)]
struct SentRouteCache {
    /// Stored in MRU order: index 0 is the most recently accessed entry.
    entries: [Option<SentRoute>; SENT_ROUTE_CAPACITY],
    len: usize,
}

#[cfg(any(target_os = "linux", windows, test))]
impl SentRouteCache {
    fn get(&mut self, destination: Option<SocketAddr>, now: Instant) -> Option<Option<Arc<str>>> {
        for index in 0..self.len {
            let Some(entry) = self.entries[index].as_ref() else {
                continue;
            };
            if entry.destination != destination {
                continue;
            }
            if now.saturating_duration_since(entry.resolved_at) < SENT_ROUTE_INTERVAL {
                let interface = entry.interface.clone();
                if index > 0 {
                    self.entries[..=index].rotate_right(1);
                }
                return Some(interface);
            }
            self.entries[index..self.len].rotate_left(1);
            self.len -= 1;
            self.entries[self.len] = None;
            return None;
        }
        None
    }

    fn insert(
        &mut self,
        destination: Option<SocketAddr>,
        interface: Option<Arc<str>>,
        now: Instant,
    ) {
        for index in 0..self.len {
            if let Some(existing) = self.entries[index].as_mut()
                && existing.destination == destination
            {
                if now >= existing.resolved_at {
                    existing.resolved_at = now;
                    existing.interface = interface;
                }
                if index > 0 {
                    self.entries[..=index].rotate_right(1);
                }
                return;
            }
        }
        let route = SentRoute {
            destination,
            resolved_at: now,
            interface,
        };
        if self.len < SENT_ROUTE_CAPACITY {
            self.entries[self.len] = Some(route);
            self.len += 1;
            self.entries[..self.len].rotate_right(1);
            return;
        }
        let evict = (0..self.len)
            .rev()
            .find(|&index| {
                self.entries[index].as_ref().is_some_and(|entry| {
                    now.saturating_duration_since(entry.resolved_at) >= SENT_ROUTE_INTERVAL
                })
            })
            .unwrap_or(self.len - 1);
        self.entries[evict] = Some(route);
        self.entries[..=evict].rotate_right(1);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.len
    }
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
            sent_route: std::sync::Mutex::new(SentRouteCache::default()),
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
fn interface_name(index: u32) -> Option<Arc<str>> {
    crate::socket_interface::interface_name_from_index(index)
        .map_err(|error| tracing::debug!(%error, index, "UDP interface name unavailable"))
        .ok()
        .flatten()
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
    sent_route: std::sync::Mutex<SentRouteCache>,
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
            let interface = self.sent_interface(destination);
            observer.sent_on(interface.as_deref(), bytes);
            return;
        }
        self.traffic.sent(self.socket, destination, bytes);
    }

    #[cfg(any(target_os = "linux", windows))]
    fn sent_interface(&self, destination: Option<SocketAddr>) -> Option<Arc<str>> {
        let now = Instant::now();
        if let Some(interface) = self
            .sent_route
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(destination, now)
        {
            return interface;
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
            .map(|interface| Arc::<str>::from(interface.name));
        self.sent_route
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(destination, interface.clone(), now);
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
            let (bytes, source, interface) = receiver.try_recv_from_interface_name(buffer)?;
            self.traffic.received(interface.as_deref(), bytes);
            return Ok((bytes, source));
        }
        let (bytes, source) = self.socket.try_recv_from(buffer)?;
        self.traffic.received(None, bytes);
        Ok((bytes, source))
    }

    /// Receive up to `buffers.len()` datagrams in one readiness wake.
    /// Uses `recvmmsg(2)` on Linux and nonblocking draining elsewhere.
    pub async fn recv_from_batch(
        &self,
        buffers: &mut [Vec<u8>],
        out: &mut Vec<(usize, SocketAddr)>,
    ) -> io::Result<usize> {
        loop {
            self.readable().await?;
            match self.try_recv_from_batch(buffers, out) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return result,
            }
        }
    }

    pub fn try_recv_from_batch(
        &self,
        buffers: &mut [Vec<u8>],
        out: &mut Vec<(usize, SocketAddr)>,
    ) -> io::Result<usize> {
        out.clear();
        if buffers.is_empty() {
            return Ok(0);
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(receiver) = &self.receiver {
                let mut raw = Vec::with_capacity(buffers.len().min(32));
                receiver.try_recv_from_batch_interface_names(buffers, &mut raw)?;
                for (bytes, source, interface) in raw {
                    self.traffic.received(interface.as_deref(), bytes);
                    out.push((bytes, source));
                }
                return Ok(out.len());
            }
            let received = self.socket.try_io(tokio::io::Interest::READABLE, || {
                recvmmsg_plain(self.socket, buffers, out)
            })?;
            let mut total = 0usize;
            for &(bytes, _) in out.iter() {
                total = total.saturating_add(bytes);
            }
            if total > 0 {
                self.traffic.received(None, total);
            }
            return Ok(received);
        }
        #[cfg(not(target_os = "linux"))]
        {
            for buf in buffers.iter_mut() {
                match self.try_recv_from(buf) {
                    Ok(item) => out.push(item),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock && !out.is_empty() => {
                        break;
                    }
                    Err(error) => return Err(error),
                }
            }
            Ok(out.len())
        }
    }

    /// Send up to `packets.len()` datagrams on a connected UDP socket.
    /// Uses `sendmmsg(2)` on Linux and nonblocking sends elsewhere.
    pub async fn send_batch(&self, packets: &[Vec<u8>]) -> io::Result<usize> {
        if packets.is_empty() {
            return Ok(0);
        }
        if packets.len() == 1 {
            self.send(&packets[0]).await?;
            return Ok(1);
        }
        loop {
            self.socket.writable().await?;
            match self.try_send_batch(packets) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return result,
            }
        }
    }

    pub fn try_send_batch(&self, packets: &[Vec<u8>]) -> io::Result<usize> {
        if packets.is_empty() {
            return Ok(0);
        }
        #[cfg(target_os = "linux")]
        {
            let (sent_count, total_bytes) =
                self.socket.try_io(tokio::io::Interest::WRITABLE, || {
                    sendmmsg_connected(self.socket, packets)
                })?;
            if total_bytes > 0 {
                self.sent(None, total_bytes);
            }
            return Ok(sent_count);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut sent_count = 0usize;
            let mut total_bytes = 0usize;
            for packet in packets {
                match self.socket.try_send(packet) {
                    Ok(bytes) => {
                        sent_count += 1;
                        total_bytes = total_bytes.saturating_add(bytes);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock && sent_count > 0 => {
                        break;
                    }
                    Err(error) => {
                        if total_bytes > 0 {
                            self.sent(None, total_bytes);
                        }
                        return Err(error);
                    }
                }
            }
            if total_bytes > 0 {
                self.sent(None, total_bytes);
            }
            Ok(sent_count)
        }
    }
}

#[cfg(target_os = "linux")]
fn recvmmsg_plain(
    socket: &UdpSocket,
    buffers: &mut [Vec<u8>],
    out: &mut Vec<(usize, SocketAddr)>,
) -> io::Result<usize> {
    use socket2::{SockAddr, SockAddrStorage};
    use std::os::fd::AsRawFd;

    const MAX_BATCH: usize = 32;
    let count = buffers.len().min(MAX_BATCH);
    if count == 0 {
        return Ok(0);
    }
    let mut sources: [SockAddrStorage; MAX_BATCH] =
        std::array::from_fn(|_| SockAddrStorage::zeroed());
    let mut iovecs = [libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; MAX_BATCH];
    // SAFETY: all-zero mmsghdr is valid before initializing fields.
    let mut headers: [libc::mmsghdr; MAX_BATCH] = unsafe { std::mem::zeroed() };
    for i in 0..count {
        iovecs[i] = libc::iovec {
            iov_base: buffers[i].as_mut_ptr().cast(),
            iov_len: buffers[i].len(),
        };
        let hdr = &mut headers[i].msg_hdr;
        hdr.msg_name = (&mut sources[i] as *mut SockAddrStorage).cast();
        hdr.msg_namelen = sources[i].size_of();
        hdr.msg_iov = &mut iovecs[i];
        hdr.msg_iovlen = 1 as _;
    }
    // SAFETY: all arrays live for the duration of recvmmsg and hold at least
    // `count` initialized entries.
    let received = unsafe {
        libc::recvmmsg(
            socket.as_raw_fd(),
            headers.as_mut_ptr(),
            count as libc::c_uint,
            libc::MSG_DONTWAIT as _,
            std::ptr::null_mut(),
        )
    };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    let received = received as usize;
    out.clear();
    for i in 0..received {
        let hdr = &headers[i].msg_hdr;
        let bytes = headers[i].msg_len as usize;
        let source_storage = std::mem::replace(&mut sources[i], SockAddrStorage::zeroed());
        // SAFETY: recvmmsg populated source sockaddr up to msg_namelen.
        if let Some(source) =
            (unsafe { SockAddr::new(source_storage, hdr.msg_namelen) }).as_socket()
        {
            out.push((bytes, source));
        }
    }
    Ok(out.len())
}

#[cfg(target_os = "linux")]
fn sendmmsg_connected(socket: &UdpSocket, packets: &[Vec<u8>]) -> io::Result<(usize, usize)> {
    use std::os::fd::AsRawFd;

    const MAX_BATCH: usize = 32;
    let count = packets.len().min(MAX_BATCH);
    if count == 0 {
        return Ok((0, 0));
    }
    let mut iovecs = [libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; MAX_BATCH];
    // SAFETY: all-zero mmsghdr is valid before initializing fields.
    let mut headers: [libc::mmsghdr; MAX_BATCH] = unsafe { std::mem::zeroed() };
    for i in 0..count {
        iovecs[i] = libc::iovec {
            iov_base: packets[i].as_ptr().cast_mut().cast(),
            iov_len: packets[i].len(),
        };
        let hdr = &mut headers[i].msg_hdr;
        hdr.msg_iov = &mut iovecs[i];
        hdr.msg_iovlen = 1 as _;
    }
    // SAFETY: all arrays and packet slices live for the duration of sendmmsg.
    let sent = unsafe {
        libc::sendmmsg(
            socket.as_raw_fd(),
            headers.as_mut_ptr(),
            count as libc::c_uint,
            libc::MSG_DONTWAIT as _,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    let sent = sent as usize;
    let mut total_bytes = 0usize;
    for header in &headers[..sent] {
        total_bytes = total_bytes.saturating_add(header.msg_len as usize);
    }
    Ok((sent, total_bytes))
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

    fn at(start: Instant, millis: u64) -> Instant {
        start + Duration::from_millis(millis)
    }

    fn test_destination(last_octet: u8) -> Option<SocketAddr> {
        Some(SocketAddr::from(([192, 0, 2, last_octet], 443)))
    }

    #[tokio::test(start_paused = true)]
    async fn sent_route_cache_holds_multiple_destinations_and_reuses_arc() {
        let mut cache = SentRouteCache::default();
        let start = Instant::now();
        let eth0: Arc<str> = Arc::from("eth0");
        let wg0: Arc<str> = Arc::from("wg0");
        let ipv6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();

        cache.insert(None, None, start);
        cache.insert(Some(ipv6), Some(Arc::clone(&wg0)), start);
        for octet in 1..=6 {
            cache.insert(test_destination(octet), Some(Arc::clone(&eth0)), start);
        }
        assert_eq!(cache.len(), SENT_ROUTE_CAPACITY);

        let now = at(start, 500);
        // Cached negative (unattributed) route hits as Some(None), distinct from miss None.
        assert_eq!(cache.get(None, now), Some(None));
        let hit_ipv6 = cache.get(Some(ipv6), now).unwrap().unwrap();
        assert!(Arc::ptr_eq(&hit_ipv6, &wg0));
        for octet in 1..=6 {
            let hit = cache.get(test_destination(octet), now).unwrap().unwrap();
            assert!(Arc::ptr_eq(&hit, &eth0));
        }
        assert_eq!(
            cache.get(Some("198.51.100.1:53".parse().unwrap()), now),
            None
        );
    }

    #[tokio::test(start_paused = true)]
    async fn sent_route_cache_evicts_least_recently_used_slot() {
        let mut cache = SentRouteCache::default();
        let start = Instant::now();
        let eth0: Arc<str> = Arc::from("eth0");
        let eth1: Arc<str> = Arc::from("eth1");

        for octet in 1..=8 {
            cache.insert(test_destination(octet), Some(Arc::clone(&eth0)), start);
        }
        assert_eq!(cache.len(), 8);

        // Touch the oldest entry (192.0.2.1) so 192.0.2.2 becomes the LRU slot.
        let now = at(start, 100);
        assert_eq!(
            cache.get(test_destination(1), now).flatten().as_deref(),
            Some("eth0")
        );

        let ninth: SocketAddr = "198.51.100.1:443".parse().unwrap();
        cache.insert(Some(ninth), Some(Arc::clone(&eth1)), now);
        assert_eq!(cache.len(), 8);

        assert_eq!(cache.get(test_destination(2), now), None);
        assert_eq!(
            cache.get(test_destination(1), now).flatten().as_deref(),
            Some("eth0")
        );
        for octet in 3..=8 {
            assert_eq!(
                cache.get(test_destination(octet), now).flatten().as_deref(),
                Some("eth0")
            );
        }
        let hit_ninth = cache.get(Some(ninth), now).unwrap().unwrap();
        assert!(Arc::ptr_eq(&hit_ninth, &eth1));
    }

    #[tokio::test(start_paused = true)]
    async fn sent_route_cache_expires_entries_and_reclaims_expired_before_fresh() {
        let mut cache = SentRouteCache::default();
        let start = Instant::now();
        let eth0: Arc<str> = Arc::from("eth0");
        let eth1: Arc<str> = Arc::from("eth1");

        cache.insert(test_destination(1), Some(Arc::clone(&eth0)), at(start, 0));
        for octet in 2..=8 {
            cache.insert(
                test_destination(octet),
                Some(Arc::clone(&eth0)),
                at(start, 500),
            );
        }

        // Still fresh at 999ms; accessing promotes 192.0.2.1 to MRU index 0.
        assert_eq!(
            cache
                .get(test_destination(1), at(start, 999))
                .flatten()
                .as_deref(),
            Some("eth0")
        );

        // At 1000ms, 192.0.2.1 is expired even though it sits at index 0.
        // Inserting a new destination must reclaim it rather than evicting a fresh slot.
        let fresh: SocketAddr = "203.0.113.1:53".parse().unwrap();
        cache.insert(Some(fresh), Some(Arc::clone(&eth1)), at(start, 1_000));
        assert_eq!(cache.len(), 8);
        assert_eq!(cache.get(test_destination(1), at(start, 1_000)), None);
        assert_eq!(
            cache
                .get(Some(fresh), at(start, 1_000))
                .flatten()
                .as_deref(),
            Some("eth1")
        );
        for octet in 2..=8 {
            assert_eq!(
                cache
                    .get(test_destination(octet), at(start, 1_000))
                    .flatten()
                    .as_deref(),
                Some("eth0")
            );
        }

        // Direct lookup on an expired entry removes it cleanly.
        assert_eq!(cache.get(test_destination(2), at(start, 1_500)), None);
        assert_eq!(cache.len(), 7);
    }

    #[tokio::test(start_paused = true)]
    async fn sent_route_cache_refreshing_existing_destination_updates_in_place() {
        let mut cache = SentRouteCache::default();
        let start = Instant::now();
        let eth0: Arc<str> = Arc::from("eth0");
        let utun0: Arc<str> = Arc::from("utun0");

        for octet in 1..=8 {
            cache.insert(test_destination(octet), Some(Arc::clone(&eth0)), start);
        }
        cache.insert(
            test_destination(4),
            Some(Arc::clone(&utun0)),
            at(start, 200),
        );
        assert_eq!(cache.len(), 8);

        let now = at(start, 300);
        let refreshed = cache.get(test_destination(4), now).unwrap().unwrap();
        assert!(Arc::ptr_eq(&refreshed, &utun0));
        for octet in [1, 2, 3, 5, 6, 7, 8] {
            assert_eq!(
                cache.get(test_destination(octet), now).flatten().as_deref(),
                Some("eth0")
            );
        }
    }
}
