//! Byte observations at a physical transport boundary, before proxy decoding.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A runtime owns these counters and associates them with a verified interface.
/// They are never global or persisted. Multiple sockets on that interface share
/// the same handle; another engine must use its own handle.
#[derive(Debug, Default)]
pub struct PhysicalTrafficCounters {
    received: AtomicU64,
    sent: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PhysicalTrafficSnapshot {
    pub received_bytes: u64,
    pub sent_bytes: u64,
}

impl PhysicalTrafficCounters {
    /// Record only bytes actually returned by the physical socket's receive.
    pub fn received(&self, bytes: usize) {
        saturating_add(&self.received, bytes as u64);
    }

    /// Record only bytes accepted by the physical socket's send, not queued
    /// plaintext, attempted writes, or another layer of a proxy chain.
    pub fn sent(&self, bytes: usize) {
        saturating_add(&self.sent, bytes as u64);
    }

    pub fn snapshot(&self) -> PhysicalTrafficSnapshot {
        PhysicalTrafficSnapshot {
            received_bytes: self.received.load(Ordering::Relaxed),
            sent_bytes: self.sent.load(Ordering::Relaxed),
        }
    }
}

fn saturating_add(counter: &AtomicU64, bytes: u64) {
    if bytes != 0 {
        let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |previous| {
            Some(previous.saturating_add(bytes))
        });
    }
}

/// Wrap the physical stream once, below TLS, framing and proxy chains. Counts
/// are successful socket I/O bytes, not IP/TCP headers or retransmissions.
/// This wrapper neither identifies interfaces nor selects routes.
#[derive(Debug)]
pub struct MeteredStream<T> {
    inner: T,
    counters: Arc<PhysicalTrafficCounters>,
}

impl<T> MeteredStream<T> {
    pub fn new(inner: T, counters: Arc<PhysicalTrafficCounters>) -> Self {
        Self { inner, counters }
    }

    pub fn get_ref(&self) -> &T {
        &self.inner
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
            this.counters.received(buffer.filled().len() - before);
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
            this.counters.sent(bytes);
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
            this.counters.sent(bytes);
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
        counters.sent.store(u64::MAX - 1, Ordering::Relaxed);
        counters.received.store(u64::MAX, Ordering::Relaxed);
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
}
