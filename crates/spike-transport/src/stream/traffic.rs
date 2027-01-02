//! Byte observations at a physical transport boundary, before proxy decoding.

use arc_swap::ArcSwapOption;
use std::cell::RefCell;
use std::future::Future;
use std::io::{self, IoSlice};
use std::marker::PhantomData;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// Coarse refresh interval for lazily cached physical interface counters.
const COUNTER_CACHE_TTL: Duration = Duration::from_secs(5);

/// Outcome of attempting to resolve a reusable counter handle for a stream.
#[derive(Debug, Clone)]
pub enum CounterResolution {
    /// Observer does not expose static counter handles; invoke dynamic `received`/`sent`.
    Dynamic,
    /// Observer attempted resolution and found a physical interface counter handle.
    Resolved(Arc<PhysicalTrafficCounters>),
    /// Observer attempted resolution and found no physical interface (cache negative
    /// result for TTL and skip dynamic fallback).
    Unresolved,
}

/// The owning engine supplies attribution; the stream reports successful I/O
/// while still borrowing the physical socket, below TLS and proxy framing.
pub trait StreamTrafficObserver<T>: Send + Sync {
    fn received(&self, stream: &T, bytes: usize);
    fn sent(&self, stream: &T, bytes: usize);

    /// Optionally resolve a reusable counter handle for `stream`.
    /// When [`CounterResolution::Resolved`], [`MeteredStream`] caches the handle
    /// across steady-state I/O instead of invoking `received` / `sent` on every poll.
    /// When [`CounterResolution::Unresolved`], [`MeteredStream`] caches the negative
    /// result for the TTL window and skips `received` / `sent` until expiry.
    fn resolve_counters(&self, _stream: &T) -> CounterResolution {
        CounterResolution::Dynamic
    }
}

thread_local! {
    static TCP_OBSERVER: RefCell<Option<Arc<dyn StreamTrafficObserver<TcpStream>>>> =
        const { RefCell::new(None) };
}

#[derive(Clone, Default)]
pub struct TcpTrafficContext(Option<Arc<dyn StreamTrafficObserver<TcpStream>>>);

impl TcpTrafficContext {
    pub fn new(observer: Arc<dyn StreamTrafficObserver<TcpStream>>) -> Self {
        Self(Some(observer))
    }

    pub fn capture() -> Self {
        Self(TCP_OBSERVER.with(|slot| slot.borrow().clone()))
    }

    pub fn is_scoped(&self) -> bool {
        self.0.is_some()
    }

    pub fn meter(&self, stream: TcpStream) -> MeteredStream<TcpStream> {
        MeteredStream {
            inner: stream,
            observer: self.0.clone().map(StreamObserver::Dynamic),
            cached: ArcSwapOption::empty(),
        }
    }

    pub(crate) fn meter_mapped<T>(
        &self,
        stream: T,
        wrap: impl FnOnce(
            Arc<dyn StreamTrafficObserver<TcpStream>>,
        ) -> Arc<dyn StreamTrafficObserver<T>>,
    ) -> MeteredStream<T> {
        MeteredStream {
            inner: stream,
            observer: self
                .0
                .clone()
                .map(|observer| StreamObserver::Dynamic(wrap(observer))),
            cached: ArcSwapOption::empty(),
        }
    }

    pub(crate) fn enter(&self) -> TcpTrafficGuard {
        TcpTrafficGuard {
            previous: TCP_OBSERVER.with(|slot| slot.replace(self.0.clone())),
            _thread: PhantomData,
        }
    }

    /// Running a future under a TCP traffic context keeps the current worker scope.
    pub async fn scope<F: Future>(&self, future: F) -> F::Output {
        if !self.is_scoped() && !Self::capture().is_scoped() {
            return future.await;
        }
        ScopedTcpTrafficFuture {
            future: Some(Box::pin(future)),
            traffic: self.clone(),
        }
        .await
    }
}

struct ScopedTcpTrafficFuture<F> {
    future: Option<Pin<Box<F>>>,
    traffic: TcpTrafficContext,
}

impl<F: Future> Future for ScopedTcpTrafficFuture<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let _guard = this.traffic.enter();
        let result = this
            .future
            .as_mut()
            .expect("scoped TCP traffic future")
            .as_mut()
            .poll(cx);
        if result.is_ready() {
            this.future.take();
        }
        result
    }
}

impl<F> Drop for ScopedTcpTrafficFuture<F> {
    fn drop(&mut self) {
        if self.future.is_some() {
            let _guard = self.traffic.enter();
            self.future.take();
        }
    }
}

pub(crate) struct TcpTrafficGuard {
    previous: Option<Arc<dyn StreamTrafficObserver<TcpStream>>>,
    _thread: PhantomData<Rc<()>>,
}

impl Drop for TcpTrafficGuard {
    fn drop(&mut self) {
        TCP_OBSERVER.with(|slot| *slot.borrow_mut() = self.previous.take());
    }
}

/// Per-interface counter shards; each shard occupies a 128-byte cache line
/// (Apple silicon line size and an x86 prefetched line pair).
const PHYSICAL_COUNTER_SHARDS: usize = 32;

#[repr(align(128))]
#[derive(Debug, Default)]
struct AlignedAtomicU64(AtomicU64);

struct ShardedCounter {
    shards: [AlignedAtomicU64; PHYSICAL_COUNTER_SHARDS],
}

impl Default for ShardedCounter {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| AlignedAtomicU64::default()),
        }
    }
}

impl std::fmt::Debug for ShardedCounter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("ShardedCounter")
            .field(&self.load())
            .finish()
    }
}

impl ShardedCounter {
    #[inline]
    fn add(&self, bytes: u64) {
        add_bytes(&self.shards[physical_counter_shard()].0, bytes);
    }

    fn load(&self) -> u64 {
        self.shards.iter().fold(0_u64, |total, shard| {
            total.saturating_add(shard.0.load(Ordering::Relaxed))
        })
    }
}

/// Shard of the calling thread, assigned round-robin on first use.
#[inline]
fn physical_counter_shard() -> usize {
    static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static SHARD: usize = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) % PHYSICAL_COUNTER_SHARDS;
    }
    SHARD.with(|shard| *shard)
}

/// A runtime owns these counters and associates them with a verified interface.
/// They are never global or persisted. Multiple sockets on that interface share
/// the same handle; another engine must use its own handle.
#[derive(Debug, Default)]
pub struct PhysicalTrafficCounters {
    received: ShardedCounter,
    sent: ShardedCounter,
}

const _: () = {
    assert!(std::mem::align_of::<PhysicalTrafficCounters>() >= 64);
    assert!(
        std::mem::offset_of!(PhysicalTrafficCounters, received)
            .abs_diff(std::mem::offset_of!(PhysicalTrafficCounters, sent))
            >= 64
    );
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PhysicalTrafficSnapshot {
    pub received_bytes: u64,
    pub sent_bytes: u64,
}

impl PhysicalTrafficCounters {
    /// Record only bytes actually returned by the physical socket's receive.
    pub fn received(&self, bytes: usize) {
        self.received.add(bytes as u64);
    }

    /// Record only bytes accepted by the physical socket's send, not queued
    /// plaintext, attempted writes, or another layer of a proxy chain.
    pub fn sent(&self, bytes: usize) {
        self.sent.add(bytes as u64);
    }

    pub fn snapshot(&self) -> PhysicalTrafficSnapshot {
        PhysicalTrafficSnapshot {
            received_bytes: self.received.load(),
            sent_bytes: self.sent.load(),
        }
    }
}

fn add_bytes(counter: &AtomicU64, bytes: u64) {
    if bytes == 0 {
        return;
    }
    let previous = counter.fetch_add(bytes, Ordering::Relaxed);
    if previous.checked_add(bytes).is_none() {
        counter.store(u64::MAX, Ordering::Relaxed);
    }
}

struct CachedCounters {
    counters: Option<Arc<PhysicalTrafficCounters>>,
    resolved_at: Instant,
}

/// Wrap the physical stream once, below TLS, framing and proxy chains. Counts
/// are successful socket I/O bytes, not IP/TCP headers or retransmissions.
/// Attribution belongs to the owning observer; this wrapper never selects routes.
pub struct MeteredStream<T> {
    inner: T,
    observer: Option<StreamObserver<T>>,
    cached: ArcSwapOption<CachedCounters>,
}

enum StreamObserver<T> {
    Counters(Arc<PhysicalTrafficCounters>),
    Dynamic(Arc<dyn StreamTrafficObserver<T>>),
}

impl<T: std::fmt::Debug> std::fmt::Debug for MeteredStream<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MeteredStream")
            .field("inner", &self.inner)
            .field("metered", &self.observer.is_some())
            .finish()
    }
}

impl<T> MeteredStream<T> {
    pub fn new(inner: T, counters: Arc<PhysicalTrafficCounters>) -> Self {
        Self {
            inner,
            observer: Some(StreamObserver::Counters(counters)),
            cached: ArcSwapOption::empty(),
        }
    }

    pub fn get_ref(&self) -> &T {
        &self.inner
    }

    /// Account successful kernel-side reads that bypass poll_read.
    #[cfg(any(target_os = "linux", test))]
    pub fn record_received(&self, bytes: usize) {
        self.record_io(bytes, true);
    }

    /// Account successful kernel-side writes that bypass poll_write.
    #[cfg(any(target_os = "linux", test))]
    pub fn record_sent(&self, bytes: usize) {
        self.record_io(bytes, false);
    }

    fn record_io(&self, bytes: usize, received: bool) {
        if bytes == 0 {
            return;
        }
        match &self.observer {
            None => {}
            Some(StreamObserver::Counters(counters)) => {
                if received {
                    counters.received(bytes);
                } else {
                    counters.sent(bytes);
                }
            }
            Some(StreamObserver::Dynamic(observer)) => {
                let now = Instant::now();
                let guard = self.cached.load();
                if let Some(cached) = guard.as_deref()
                    && now.saturating_duration_since(cached.resolved_at) < COUNTER_CACHE_TTL
                {
                    if let Some(counters) = &cached.counters {
                        if received {
                            counters.received(bytes);
                        } else {
                            counters.sent(bytes);
                        }
                    }
                    return;
                }
                let had_cached = guard.is_some();
                drop(guard);
                match observer.resolve_counters(&self.inner) {
                    CounterResolution::Dynamic => {
                        if had_cached {
                            self.cached.store(None);
                        }
                        if received {
                            observer.received(&self.inner, bytes);
                        } else {
                            observer.sent(&self.inner, bytes);
                        }
                    }
                    CounterResolution::Resolved(counters) => {
                        if received {
                            counters.received(bytes);
                        } else {
                            counters.sent(bytes);
                        }
                        self.cached.store(Some(Arc::new(CachedCounters {
                            counters: Some(counters),
                            resolved_at: now,
                        })));
                    }
                    CounterResolution::Unresolved => {
                        self.cached.store(Some(Arc::new(CachedCounters {
                            counters: None,
                            resolved_at: now,
                        })));
                    }
                }
            }
        }
    }

    fn received(&mut self, bytes: usize) {
        self.record_io(bytes, true);
    }

    fn sent(&mut self, bytes: usize) {
        self.record_io(bytes, false);
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for MeteredStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buffer.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buffer);
        if matches!(result, Poll::Ready(Ok(()))) {
            this.received(buffer.filled().len() - before);
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for MeteredStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buffer);
        if let Poll::Ready(Ok(bytes)) = result {
            this.sent(bytes);
        }
        result
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write_vectored(cx, buffers);
        if let Poll::Ready(Ok(bytes)) = result {
            this.sent(bytes);
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Default)]
    struct Observer(PhysicalTrafficCounters);

    impl StreamTrafficObserver<TcpStream> for Observer {
        fn received(&self, _: &TcpStream, bytes: usize) {
            self.0.received(bytes);
        }

        fn sent(&self, _: &TcpStream, bytes: usize) {
            self.0.sent(bytes);
        }
    }

    async fn scoped_exchange(payload: &[u8]) {
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let peer = tokio::spawn(async move {
                let (mut peer, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                peer.read_to_end(&mut bytes).await.unwrap();
                peer.write_all(&bytes).await.unwrap();
            });
            let socket = TcpStream::connect(address).await.unwrap();
            let mut stream = TcpTrafficContext::capture().meter(socket);
            stream.write_all(payload).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, payload);
            drop(stream);
            peer.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn tcp_connection_keeps_the_captured_observer_during_fast_open_io() {
        let observer = Arc::new(Observer::default());
        let context = TcpTrafficContext::new(observer.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            socket.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"request");
            socket.write_all(b"reply").await.unwrap();
        });
        let mut stream = context
            .scope(async {
                let options = crate::DialOptions::default();
                #[cfg(target_os = "macos")]
                let options = options.with_tcp_settings(true, None);
                let socket = crate::connect_candidates(
                    "loopback.example.test",
                    address.port(),
                    vec![address],
                    options,
                )
                .await
                .unwrap();
                TcpTrafficContext::capture().meter_connection(socket)
            })
            .await;
        drop(context);
        assert!(!TcpTrafficContext::capture().is_scoped());
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            stream.write_all(b"request").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"reply");
            server.await.unwrap();
        })
        .await
        .unwrap();
        assert_eq!(
            observer.0.snapshot(),
            PhysicalTrafficSnapshot {
                sent_bytes: 7,
                received_bytes: 5
            }
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tcp_contexts_do_not_count_other_owners_or_unscoped_io() {
        let first = Arc::new(Observer::default());
        let second = Arc::new(Observer::default());
        let first_context = TcpTrafficContext::new(first.clone());
        let second_context = TcpTrafficContext::new(second.clone());
        tokio::join!(
            first_context.scope(scoped_exchange(b"first")),
            second_context.scope(scoped_exchange(b"second")),
            scoped_exchange(b"unscoped"),
        );
        assert_eq!(
            first.0.snapshot(),
            PhysicalTrafficSnapshot {
                received_bytes: 5,
                sent_bytes: 5
            }
        );
        assert_eq!(
            second.0.snapshot(),
            PhysicalTrafficSnapshot {
                received_bytes: 6,
                sent_bytes: 6
            }
        );
        assert!(!TcpTrafficContext::capture().is_scoped());
    }

    #[tokio::test]
    async fn tcp_stream_keeps_its_observer_after_the_dial_scope_finishes() {
        let observer = Arc::new(Observer::default());
        let context = TcpTrafficContext::new(observer.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut stream = context
            .scope(async {
                TcpTrafficContext::capture().meter(TcpStream::connect(address).await.unwrap())
            })
            .await;
        drop(context);
        assert!(!TcpTrafficContext::capture().is_scoped());
        let (mut peer, _) = listener.accept().await.unwrap();
        stream.write_all(b"after").await.unwrap();
        let mut payload = [0; 5];
        peer.read_exact(&mut payload).await.unwrap();
        peer.write_all(&payload).await.unwrap();
        stream.read_exact(&mut payload).await.unwrap();
        drop(stream);
        assert_eq!(peer.read(&mut payload).await.unwrap(), 0);
        assert_eq!(
            observer.0.snapshot(),
            PhysicalTrafficSnapshot {
                received_bytes: 5,
                sent_bytes: 5
            }
        );
    }

    #[tokio::test]
    async fn captured_workers_keep_the_observer_after_the_parent_scope_finishes() {
        let observer = Arc::new(Observer::default());
        let context = TcpTrafficContext::new(observer.clone());
        let worker = context
            .scope(async { crate::tasks::WorkerContext::capture() })
            .await;
        assert!(
            !worker.is_scoped(),
            "traffic must not impersonate worker admission"
        );
        assert!(!TcpTrafficContext::capture().is_scoped());
        worker.spawn(scoped_exchange(b"worker")).await.unwrap();
        let mut tasks = tokio::task::JoinSet::new();
        worker.spawn_in(&mut tasks, scoped_exchange(b"join"));
        tasks.join_next().await.unwrap().unwrap();
        assert!(
            worker
                .spawn_blocking(|| TcpTrafficContext::capture().is_scoped())
                .unwrap()
                .await
                .unwrap()
        );
        assert!(!TcpTrafficContext::capture().is_scoped());
        assert_eq!(
            observer.0.snapshot(),
            PhysicalTrafficSnapshot {
                received_bytes: 10,
                sent_bytes: 10
            }
        );
    }

    #[tokio::test]
    async fn traffic_context_is_restored_after_pending_and_cancellation_including_destruction() {
        use std::sync::atomic::AtomicBool;
        struct DropProbe(Arc<AtomicBool>);
        impl Drop for DropProbe {
            fn drop(&mut self) {
                self.0
                    .store(TcpTrafficContext::capture().is_scoped(), Ordering::Relaxed);
            }
        }
        let observer = Arc::new(Observer::default());
        let context = TcpTrafficContext::new(observer);
        let dropped_in_context = Arc::new(AtomicBool::new(false));
        let probe = DropProbe(Arc::clone(&dropped_in_context));
        let mut future = Box::pin(context.scope(async move {
            let _probe = probe;
            std::future::pending::<()>().await;
        }));
        assert!(futures_util::poll!(&mut future).is_pending());
        assert!(!TcpTrafficContext::capture().is_scoped());
        drop(future);
        assert!(dropped_in_context.load(Ordering::Relaxed));
        assert!(!TcpTrafficContext::capture().is_scoped());
    }

    struct PrivateScope;
    struct Receipt;
    impl crate::tasks::WorkerReceipt for Receipt {
        fn attach(&self, _: tokio::task::AbortHandle) {}
    }
    impl crate::tasks::WorkerScope for PrivateScope {
        fn reserve(self: Arc<Self>) -> anyhow::Result<Arc<dyn crate::tasks::WorkerReceipt>> {
            Ok(Arc::new(Receipt))
        }
        fn enter(self: Arc<Self>) -> Box<dyn crate::tasks::ScopeGuard> {
            Box::new(())
        }
    }

    #[tokio::test]
    async fn explicit_private_workers_and_empty_scopes_do_not_inherit_an_engine_observer() {
        let observer = Arc::new(Observer::default());
        let context = TcpTrafficContext::new(observer.clone());
        context
            .scope(async {
                assert!(TcpTrafficContext::capture().is_scoped());
                let private = crate::tasks::WorkerContext::new(Arc::new(PrivateScope));
                private
                    .scope(async {
                        assert!(crate::tasks::WorkerContext::capture().is_scoped());
                        assert!(!TcpTrafficContext::capture().is_scoped());
                        scoped_exchange(b"private").await;
                    })
                    .await;
                assert!(TcpTrafficContext::capture().is_scoped());
                TcpTrafficContext::default()
                    .scope(scoped_exchange(b"empty"))
                    .await;
                assert!(TcpTrafficContext::capture().is_scoped());
            })
            .await;
        assert_eq!(observer.0.snapshot(), PhysicalTrafficSnapshot::default());
    }

    #[tokio::test]
    async fn partial_io_pending_cancellation_and_half_close_count_once() {
        let counters = Arc::new(PhysicalTrafficCounters::default());
        let (socket, mut peer) = tokio::io::duplex(1);
        let mut stream = MeteredStream::new(socket, Arc::clone(&counters));
        stream.write_all(b"a").await.unwrap();
        let mut pending = Box::pin(stream.write_all(b"cancelled"));
        assert!(futures_util::poll!(&mut pending).is_pending());
        drop(pending);
        assert_eq!(counters.snapshot().sent_bytes, 1);
        assert_eq!(peer.read_u8().await.unwrap(), b'a');

        let mut pending = Box::pin(stream.read_u8());
        assert!(futures_util::poll!(&mut pending).is_pending());
        drop(pending);
        assert_eq!(counters.snapshot().received_bytes, 0);

        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            let send = async {
                stream.write_all(b"request").await.unwrap();
                stream.flush().await.unwrap();
                stream.shutdown().await.unwrap();
                let mut response = Vec::new();
                stream.read_to_end(&mut response).await.unwrap();
                assert_eq!(response, b"response");
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            };
            let reply = async {
                let mut request = Vec::new();
                peer.read_to_end(&mut request).await.unwrap();
                assert_eq!(request, b"request");
                peer.write_all(b"response").await.unwrap();
                peer.shutdown().await.unwrap();
            };
            tokio::join!(send, reply);
        })
        .await
        .unwrap();
        drop(stream);
        assert_eq!(
            counters.snapshot(),
            PhysicalTrafficSnapshot {
                received_bytes: 8,
                sent_bytes: 8
            }
        );
    }

    #[tokio::test]
    async fn cancelled_partial_write_counts_only_the_prefix_already_sent() {
        let counters = Arc::new(PhysicalTrafficCounters::default());
        let (socket, mut peer) = tokio::io::duplex(2);
        let mut stream = MeteredStream::new(socket, Arc::clone(&counters));
        let mut pending = Box::pin(stream.write_all(b"abcd"));
        assert!(futures_util::poll!(&mut pending).is_pending());
        drop(pending);
        assert_eq!(counters.snapshot().sent_bytes, 2);
        let mut bytes = [0; 2];
        peer.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ab");
        stream.write_all(b"ef").await.unwrap();
        peer.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ef");
        assert_eq!(counters.snapshot().sent_bytes, 4);
    }

    #[tokio::test]
    async fn nested_logical_streams_do_not_add_another_observation_layer() {
        let counters = Arc::new(PhysicalTrafficCounters::default());
        let (socket, mut peer) = tokio::io::duplex(64);
        let mut stream = crate::AnyStream::new(crate::AnyStream::new(MeteredStream::new(
            socket,
            Arc::clone(&counters),
        )));
        stream.write_all(b"framing:body").await.unwrap();
        let mut bytes = [0; 12];
        peer.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"framing:body");
        peer.write_all(b"reply").await.unwrap();
        let mut reply = [0; 5];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
        assert_eq!(
            counters.snapshot(),
            PhysicalTrafficSnapshot {
                received_bytes: 5,
                sent_bytes: 12
            }
        );
    }

    #[tokio::test]
    async fn real_udp_records_successful_physical_io_without_counting_the_peer() {
        let counters = PhysicalTrafficCounters::default();
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sent = socket
            .send_to(b"datagram", peer.local_addr().unwrap())
            .await
            .unwrap();
        counters.sent(sent);
        let mut buffer = [0; 16];
        let (received, address) = peer.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..received], b"datagram");
        peer.send_to(b"response", address).await.unwrap();
        let (received, _) = socket.recv_from(&mut buffer).await.unwrap();
        counters.received(received);
        assert_eq!(&buffer[..received], b"response");
        assert_eq!(
            counters.snapshot(),
            PhysicalTrafficSnapshot {
                received_bytes: 8,
                sent_bytes: 8
            }
        );
    }

    #[tokio::test]
    async fn read_buf_counts_only_new_bytes_and_errors_add_nothing() {
        let counters = Arc::new(PhysicalTrafficCounters::default());
        let (socket, mut peer) = tokio::io::duplex(8);
        let mut stream = MeteredStream::new(socket, Arc::clone(&counters));
        peer.write_all(b"new").await.unwrap();
        let mut storage = [0; 8];
        let mut buffer = ReadBuf::new(&mut storage);
        buffer.put_slice(b"old");
        std::future::poll_fn(|cx| Pin::new(&mut stream).poll_read(cx, &mut buffer))
            .await
            .unwrap();
        assert_eq!(buffer.filled(), b"oldnew");
        assert_eq!(counters.snapshot().received_bytes, 3);
        drop(peer);
        assert!(stream.write_all(b"failed").await.is_err());
        assert_eq!(counters.snapshot().sent_bytes, 0);
    }

    #[tokio::test]
    async fn real_tcp_sockets_share_only_their_explicit_counter_owner() {
        let first = Arc::new(PhysicalTrafficCounters::default());
        let other = Arc::new(PhysicalTrafficCounters::default());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = [0; 3];
                socket.read_exact(&mut bytes).await.unwrap();
                socket.write_all(&bytes).await.unwrap();
                socket.shutdown().await.unwrap();
            }
        });
        for counters in [Arc::clone(&first), Arc::clone(&first), Arc::clone(&other)] {
            let socket = tokio::net::TcpStream::connect(address).await.unwrap();
            let mut stream = MeteredStream::new(socket, counters);
            assert_eq!(stream.get_ref().peer_addr().unwrap(), address);
            stream.write_all(b"abc").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"abc");
        }
        server.await.unwrap();
        assert_eq!(
            first.snapshot(),
            PhysicalTrafficSnapshot {
                received_bytes: 6,
                sent_bytes: 6
            }
        );
        assert_eq!(
            other.snapshot(),
            PhysicalTrafficSnapshot {
                received_bytes: 3,
                sent_bytes: 3
            }
        );
        assert_eq!(
            PhysicalTrafficCounters::default().snapshot(),
            PhysicalTrafficSnapshot::default()
        );
    }

    #[test]
    fn saturation_and_concurrent_datagram_observations_do_not_wrap_or_lose_bytes() {
        let counters = Arc::new(PhysicalTrafficCounters::default());
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let counters = Arc::clone(&counters);
                scope.spawn(move || {
                    for _ in 0..1000 {
                        counters.sent(11);
                        counters.received(7);
                    }
                });
            }
        });
        assert_eq!(
            counters.snapshot(),
            PhysicalTrafficSnapshot {
                received_bytes: 56_000,
                sent_bytes: 88_000
            }
        );
        let shard = physical_counter_shard();
        counters.sent.shards[shard]
            .0
            .store(u64::MAX - 1, Ordering::Relaxed);
        counters.received.shards[shard]
            .0
            .store(u64::MAX, Ordering::Relaxed);
        counters.sent(2);
        counters.received(1);
        counters.sent(0);
        counters.received(0);
        assert_eq!(
            counters.snapshot(),
            PhysicalTrafficSnapshot {
                received_bytes: u64::MAX,
                sent_bytes: u64::MAX
            }
        );
    }

    #[test]
    fn physical_traffic_counters_separate_received_and_sent_cache_lines() {
        assert!(std::mem::align_of::<PhysicalTrafficCounters>() >= 64);
        assert!(
            std::mem::offset_of!(PhysicalTrafficCounters, received)
                .abs_diff(std::mem::offset_of!(PhysicalTrafficCounters, sent))
                >= 64
        );
    }

    struct CachingObserver {
        resolution: std::sync::Mutex<CounterResolution>,
        fallback: PhysicalTrafficCounters,
        resolve_calls: std::sync::atomic::AtomicUsize,
        fallback_received: std::sync::atomic::AtomicUsize,
        fallback_sent: std::sync::atomic::AtomicUsize,
    }

    impl CachingObserver {
        fn new(initial: CounterResolution) -> Self {
            Self {
                resolution: std::sync::Mutex::new(initial),
                fallback: PhysicalTrafficCounters::default(),
                resolve_calls: std::sync::atomic::AtomicUsize::new(0),
                fallback_received: std::sync::atomic::AtomicUsize::new(0),
                fallback_sent: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn set_resolution(&self, resolution: CounterResolution) {
            *self.resolution.lock().unwrap() = resolution;
        }
    }

    impl StreamTrafficObserver<TcpStream> for CachingObserver {
        fn received(&self, _: &TcpStream, bytes: usize) {
            self.fallback_received.fetch_add(1, Ordering::Relaxed);
            self.fallback.received(bytes);
        }

        fn sent(&self, _: &TcpStream, bytes: usize) {
            self.fallback_sent.fetch_add(1, Ordering::Relaxed);
            self.fallback.sent(bytes);
        }

        fn resolve_counters(&self, _: &TcpStream) -> CounterResolution {
            self.resolve_calls.fetch_add(1, Ordering::Relaxed);
            self.resolution.lock().unwrap().clone()
        }
    }

    #[tokio::test]
    async fn metered_stream_caches_resolved_counters_across_steady_state_io() {
        tokio::time::timeout(Duration::from_secs(5), async {
            // Part 1: MeteredStream<TcpStream> lazily resolves, caches steady-state I/O,
            // and refreshes only after COUNTER_CACHE_TTL elapses.
            let observer = Arc::new(CachingObserver::new(CounterResolution::Dynamic));
            let context = TcpTrafficContext::new(Arc::clone(&observer) as Arc<_>);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let socket = TcpStream::connect(address).await.unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut stream = context.meter(socket);

            // Dynamic initially: resolves as Dynamic and falls back to observer.sent.
            stream.write_all(b"ab").await.unwrap();
            let mut buf = [0; 2];
            peer.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ab");
            assert_eq!(observer.resolve_calls.load(Ordering::Relaxed), 1);
            assert_eq!(observer.fallback_sent.load(Ordering::Relaxed), 1);
            assert_eq!(observer.fallback.snapshot().sent_bytes, 2);

            // Once resolved, steady-state writes/vectored writes/reads reuse cached handle.
            let first = Arc::new(PhysicalTrafficCounters::default());
            observer.set_resolution(CounterResolution::Resolved(Arc::clone(&first)));

            stream.write_all(b"cde").await.unwrap();
            let vectored_written = stream
                .write_vectored(&[IoSlice::new(b"fg"), IoSlice::new(b"hi")])
                .await
                .unwrap();
            assert_eq!(vectored_written, 4);
            let mut got = [0; 7];
            peer.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"cdefghi");

            for reply in [b"one".as_slice(), b"two", b"thr"] {
                peer.write_all(reply).await.unwrap();
                let mut rx = [0; 3];
                stream.read_exact(&mut rx).await.unwrap();
                assert_eq!(&rx, reply);
            }

            assert_eq!(observer.resolve_calls.load(Ordering::Relaxed), 2);
            assert_eq!(observer.fallback_sent.load(Ordering::Relaxed), 1);
            assert_eq!(observer.fallback_received.load(Ordering::Relaxed), 0);
            assert_eq!(
                first.snapshot(),
                PhysicalTrafficSnapshot {
                    sent_bytes: 7,
                    received_bytes: 9,
                }
            );

            // Aging past COUNTER_CACHE_TTL triggers a single lazy refresh.
            let second = Arc::new(PhysicalTrafficCounters::default());
            observer.set_resolution(CounterResolution::Resolved(Arc::clone(&second)));
            let expired = stream.cached.load().as_ref().unwrap().resolved_at
                - (COUNTER_CACHE_TTL + Duration::from_millis(10));
            stream.cached.store(Some(Arc::new(CachedCounters {
                counters: stream.cached.load().as_ref().unwrap().counters.clone(),
                resolved_at: expired,
            })));

            stream.write_all(b"xy").await.unwrap();
            let mut two = [0; 2];
            peer.read_exact(&mut two).await.unwrap();
            assert_eq!(&two, b"xy");
            peer.write_all(b"zq").await.unwrap();
            stream.read_exact(&mut two).await.unwrap();
            assert_eq!(&two, b"zq");

            assert_eq!(observer.resolve_calls.load(Ordering::Relaxed), 3);
            assert_eq!(observer.fallback_sent.load(Ordering::Relaxed), 1);
            assert_eq!(observer.fallback_received.load(Ordering::Relaxed), 0);
            assert_eq!(
                second.snapshot(),
                PhysicalTrafficSnapshot {
                    sent_bytes: 2,
                    received_bytes: 2,
                }
            );

            // Part 2: MeteredStream<TcpConnection> forwards resolve_counters and caches too.
            let conn_counters = Arc::new(PhysicalTrafficCounters::default());
            let conn_observer = Arc::new(CachingObserver::new(CounterResolution::Resolved(
                Arc::clone(&conn_counters),
            )));
            let conn_context = TcpTrafficContext::new(Arc::clone(&conn_observer) as Arc<_>);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let connection = crate::connect_candidates(
                "loopback.example.test",
                address.port(),
                vec![address],
                crate::DialOptions::default(),
            )
            .await
            .unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut metered = conn_context.meter_connection(connection);

            for chunk in [b"111".as_slice(), b"222", b"333"] {
                metered.write_all(chunk).await.unwrap();
                let mut rx = [0; 3];
                peer.read_exact(&mut rx).await.unwrap();
                assert_eq!(&rx, chunk);
                peer.write_all(chunk).await.unwrap();
                metered.read_exact(&mut rx).await.unwrap();
                assert_eq!(&rx, chunk);
            }

            assert_eq!(conn_observer.resolve_calls.load(Ordering::Relaxed), 1);
            assert_eq!(conn_observer.fallback_sent.load(Ordering::Relaxed), 0);
            assert_eq!(conn_observer.fallback_received.load(Ordering::Relaxed), 0);
            assert_eq!(
                conn_counters.snapshot(),
                PhysicalTrafficSnapshot {
                    sent_bytes: 9,
                    received_bytes: 9,
                }
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn metered_stream_caches_unresolved_resolution_and_retries_after_ttl() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let observer = Arc::new(CachingObserver::new(CounterResolution::Unresolved));
            let context = TcpTrafficContext::new(Arc::clone(&observer) as Arc<_>);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let socket = TcpStream::connect(address).await.unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut stream = context.meter(socket);

            // Multiple writes (including vectored) and reads during TTL invoke
            // resolve_counters exactly once and never call received/sent fallback.
            stream.write_all(b"ab").await.unwrap();
            let vectored = stream
                .write_vectored(&[IoSlice::new(b"cd"), IoSlice::new(b"ef")])
                .await
                .unwrap();
            assert_eq!(vectored, 4);
            let mut buf = [0; 6];
            peer.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"abcdef");

            for reply in [b"one".as_slice(), b"two"] {
                peer.write_all(reply).await.unwrap();
                let mut rx = [0; 3];
                stream.read_exact(&mut rx).await.unwrap();
                assert_eq!(&rx, reply);
            }

            assert_eq!(observer.resolve_calls.load(Ordering::Relaxed), 1);
            assert_eq!(observer.fallback_sent.load(Ordering::Relaxed), 0);
            assert_eq!(observer.fallback_received.load(Ordering::Relaxed), 0);
            assert_eq!(
                observer.fallback.snapshot(),
                PhysicalTrafficSnapshot::default()
            );
            assert!(
                stream
                    .cached
                    .load()
                    .as_deref()
                    .is_some_and(|cached| cached.counters.is_none())
            );

            // Aging past COUNTER_CACHE_TTL retries resolution; still Unresolved caches again.
            let expired = stream.cached.load().as_ref().unwrap().resolved_at
                - (COUNTER_CACHE_TTL + Duration::from_millis(10));
            stream.cached.store(Some(Arc::new(CachedCounters {
                counters: None,
                resolved_at: expired,
            })));
            stream.write_all(b"gh").await.unwrap();
            let mut two = [0; 2];
            peer.read_exact(&mut two).await.unwrap();
            assert_eq!(&two, b"gh");
            peer.write_all(b"ij").await.unwrap();
            stream.read_exact(&mut two).await.unwrap();
            assert_eq!(&two, b"ij");

            assert_eq!(observer.resolve_calls.load(Ordering::Relaxed), 2);
            assert_eq!(observer.fallback_sent.load(Ordering::Relaxed), 0);
            assert_eq!(observer.fallback_received.load(Ordering::Relaxed), 0);

            // After another TTL expiry, transitioning to Resolved starts counting directly.
            let recovered = Arc::new(PhysicalTrafficCounters::default());
            observer.set_resolution(CounterResolution::Resolved(Arc::clone(&recovered)));
            let expired = stream.cached.load().as_ref().unwrap().resolved_at
                - (COUNTER_CACHE_TTL + Duration::from_millis(10));
            stream.cached.store(Some(Arc::new(CachedCounters {
                counters: None,
                resolved_at: expired,
            })));

            stream.write_all(b"klm").await.unwrap();
            let mut three = [0; 3];
            peer.read_exact(&mut three).await.unwrap();
            assert_eq!(&three, b"klm");
            peer.write_all(b"nop").await.unwrap();
            stream.read_exact(&mut three).await.unwrap();
            assert_eq!(&three, b"nop");

            assert_eq!(observer.resolve_calls.load(Ordering::Relaxed), 3);
            assert_eq!(observer.fallback_sent.load(Ordering::Relaxed), 0);
            assert_eq!(observer.fallback_received.load(Ordering::Relaxed), 0);
            assert_eq!(
                recovered.snapshot(),
                PhysicalTrafficSnapshot {
                    sent_bytes: 3,
                    received_bytes: 3,
                }
            );

            // MeteredStream<TcpConnection> also caches Unresolved without fallback.
            let conn_observer = Arc::new(CachingObserver::new(CounterResolution::Unresolved));
            let conn_context = TcpTrafficContext::new(Arc::clone(&conn_observer) as Arc<_>);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let connection = crate::connect_candidates(
                "loopback.example.test",
                address.port(),
                vec![address],
                crate::DialOptions::default(),
            )
            .await
            .unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut metered = conn_context.meter_connection(connection);

            for chunk in [b"11".as_slice(), b"22"] {
                metered.write_all(chunk).await.unwrap();
                peer.read_exact(&mut two).await.unwrap();
                assert_eq!(&two, chunk);
                peer.write_all(chunk).await.unwrap();
                metered.read_exact(&mut two).await.unwrap();
                assert_eq!(&two, chunk);
            }

            assert_eq!(conn_observer.resolve_calls.load(Ordering::Relaxed), 1);
            assert_eq!(conn_observer.fallback_sent.load(Ordering::Relaxed), 0);
            assert_eq!(conn_observer.fallback_received.load(Ordering::Relaxed), 0);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn metered_stream_invokes_dynamic_observer_on_every_io() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let observer = Arc::new(CachingObserver::new(CounterResolution::Dynamic));
            let context = TcpTrafficContext::new(Arc::clone(&observer) as Arc<_>);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let socket = TcpStream::connect(address).await.unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut stream = context.meter(socket);

            for chunk in [b"aa".as_slice(), b"bb"] {
                stream.write_all(chunk).await.unwrap();
                let mut rx = [0; 2];
                peer.read_exact(&mut rx).await.unwrap();
                assert_eq!(&rx, chunk);
            }
            let vectored = stream
                .write_vectored(&[IoSlice::new(b"cc"), IoSlice::new(b"dd")])
                .await
                .unwrap();
            assert_eq!(vectored, 4);
            let mut four = [0; 4];
            peer.read_exact(&mut four).await.unwrap();
            assert_eq!(&four, b"ccdd");

            for reply in [b"111".as_slice(), b"222", b"333"] {
                peer.write_all(reply).await.unwrap();
                let mut rx = [0; 3];
                stream.read_exact(&mut rx).await.unwrap();
                assert_eq!(&rx, reply);
            }

            assert!(stream.cached.load().is_none());
            assert_eq!(observer.resolve_calls.load(Ordering::Relaxed), 6);
            assert_eq!(observer.fallback_sent.load(Ordering::Relaxed), 3);
            assert_eq!(observer.fallback_received.load(Ordering::Relaxed), 3);
            assert_eq!(
                observer.fallback.snapshot(),
                PhysicalTrafficSnapshot {
                    sent_bytes: 8,
                    received_bytes: 9,
                }
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn vectored_writes_preserve_capability_and_count_accepted_prefix() {
        let counters = Arc::new(PhysicalTrafficCounters::default());
        let (socket, mut peer) = tokio::io::duplex(4);
        let vectored = socket.is_write_vectored();
        let mut stream = MeteredStream::new(socket, Arc::clone(&counters));
        assert_eq!(stream.is_write_vectored(), vectored);
        let written = stream
            .write_vectored(&[IoSlice::new(b"ab"), IoSlice::new(b"cdef")])
            .await
            .unwrap();
        assert_eq!(written, 4);
        assert_eq!(counters.snapshot().sent_bytes, 4);
        let mut bytes = [0; 4];
        peer.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"abcd");
    }

    #[tokio::test]
    async fn shared_recording_populates_and_refreshes_cached_counters() {
        let first = Arc::new(PhysicalTrafficCounters::default());
        let observer = Arc::new(CachingObserver::new(CounterResolution::Resolved(
            Arc::clone(&first),
        )));
        let context = TcpTrafficContext::new(Arc::clone(&observer) as Arc<_>);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let socket = TcpStream::connect(address).await.unwrap();
        let (_peer, _) = listener.accept().await.unwrap();
        let stream = context.meter(socket);

        // Kernel-side splice accounting only has &self, yet must populate the cache on
        // the first chunk and avoid dynamic observer calls on subsequent chunks.
        for _ in 0..10 {
            stream.record_received(65_536);
            stream.record_sent(32_768);
        }
        assert_eq!(observer.resolve_calls.load(Ordering::Relaxed), 1);
        assert_eq!(observer.fallback_received.load(Ordering::Relaxed), 0);
        assert_eq!(observer.fallback_sent.load(Ordering::Relaxed), 0);
        assert_eq!(
            first.snapshot(),
            PhysicalTrafficSnapshot {
                received_bytes: 655_360,
                sent_bytes: 327_680,
            }
        );

        // Expiring the TTL refreshes the shared cache once.
        let second = Arc::new(PhysicalTrafficCounters::default());
        observer.set_resolution(CounterResolution::Resolved(Arc::clone(&second)));
        let expired = stream.cached.load().as_ref().unwrap().resolved_at
            - (COUNTER_CACHE_TTL + Duration::from_millis(10));
        stream.cached.store(Some(Arc::new(CachedCounters {
            counters: Some(Arc::clone(&first)),
            resolved_at: expired,
        })));

        stream.record_received(1024);
        stream.record_sent(2048);
        assert_eq!(observer.resolve_calls.load(Ordering::Relaxed), 2);
        assert_eq!(observer.fallback_received.load(Ordering::Relaxed), 0);
        assert_eq!(observer.fallback_sent.load(Ordering::Relaxed), 0);
        assert_eq!(
            second.snapshot(),
            PhysicalTrafficSnapshot {
                received_bytes: 1024,
                sent_bytes: 2048,
            }
        );
    }
}
