//! Type-erased duplex stream for plain and encrypted outbounds.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub fn finish_pending_write(
    pending: &mut Option<Vec<u8>>,
    buf: &[u8],
    protocol: &str,
) -> std::io::Result<usize> {
    let plain = pending
        .as_ref()
        .expect("pending plaintext exists for completed write");
    if !buf.starts_with(plain) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{protocol} write buffer changed while a previous write was pending"),
        ));
    }
    let accepted = plain.len();
    *pending = None;
    Ok(accepted)
}

/// Object-safe async read + write.
#[cfg(not(target_os = "linux"))]
pub trait AsyncRw: AsyncRead + AsyncWrite + Unpin + Send {}
#[cfg(not(target_os = "linux"))]
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncRw for T {}

#[cfg(target_os = "linux")]
pub trait AsyncRw: AsyncRead + AsyncWrite + Unpin + Send + std::any::Any {}
#[cfg(target_os = "linux")]
impl<T: AsyncRead + AsyncWrite + Unpin + Send + std::any::Any> AsyncRw for T {}

/// Outbound (or relay) stream that may be TCP, TLS, or AEAD-wrapped.
pub struct AnyStream {
    inner: Box<dyn AsyncRw>,
    route: Option<OutboundRoute>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundRoute {
    policy_chain: Vec<String>,
    node: String,
}

impl OutboundRoute {
    pub fn policy_chain(&self) -> &[String] {
        &self.policy_chain
    }

    pub fn node(&self) -> &str {
        &self.node
    }

    pub fn into_parts(self) -> (Vec<String>, String) {
        (self.policy_chain, self.node)
    }
}

/// Format a dial path as `A -> B -> Leaf (via U1::U2::U3)`.
///
/// `policy_chain` is the flat hop list recorded during dial (entry groups,
/// selected members, exit leaf, then any `underlying-proxy` hops). `node` is
/// the outer exit leaf that dials the target; hops after it become the `via`
/// segment joined with `::`.
///
/// Used by unit tests and as the shared formatter for dial-time chains.
#[cfg_attr(not(test), allow(dead_code))]
pub fn format_route_chain(policy_chain: &[String], node: &str) -> String {
    if policy_chain.is_empty() {
        return node.to_string();
    }
    let node_idx = policy_chain
        .iter()
        .rposition(|hop| hop.eq_ignore_ascii_case(node));
    match node_idx {
        Some(idx) if idx + 1 < policy_chain.len() => {
            let primary = policy_chain[..=idx].join(" -> ");
            let via = policy_chain[idx + 1..].join("::");
            format!("{primary} (via {via})")
        }
        _ => policy_chain.join(" -> "),
    }
}

impl AnyStream {
    pub fn new<T: AsyncRw + 'static>(inner: T) -> Self {
        Self {
            inner: Box::new(inner),
            route: None,
        }
    }

    pub fn set_outbound_route(&mut self, policy_chain: Vec<String>, node: String) {
        self.route = Some(OutboundRoute { policy_chain, node });
    }

    pub fn outbound_route(&self) -> Option<&OutboundRoute> {
        self.route.as_ref()
    }

    pub fn outbound_policy_chain(&self) -> Vec<String> {
        self.route
            .as_ref()
            .map(|route| route.policy_chain().to_vec())
            .unwrap_or_default()
    }

    pub fn outbound_policy_chain_or(&self, fallback: &[String]) -> Vec<String> {
        self.route
            .as_ref()
            .map(|route| route.policy_chain().to_vec())
            .filter(|hops| !hops.is_empty())
            .unwrap_or_else(|| fallback.to_vec())
    }

    pub fn outbound_route_parts(&self) -> Option<(Vec<String>, String)> {
        self.route
            .as_ref()
            .map(|route| (route.policy_chain().to_vec(), route.node().to_owned()))
    }

    pub fn describe_outbound_route(&self, fallback: &str) -> (String, String) {
        match &self.route {
            Some(route) => (route.node().to_owned(), route.policy_chain().join(" -> ")),
            None => (fallback.to_owned(), fallback.to_owned()),
        }
    }

    pub fn format_outbound_route(&self) -> Option<(Vec<String>, String, String)> {
        self.route.as_ref().map(|route| {
            let formatted = format_route_chain(route.policy_chain(), route.node());
            (
                route.policy_chain().to_vec(),
                route.node().to_owned(),
                formatted,
            )
        })
    }

    /// Inspect only the outer adapter; never unwrap encryption or transformations.
    #[cfg(target_os = "linux")]
    pub fn inner_any(&self) -> &dyn std::any::Any {
        &*self.inner
    }

    #[cfg(target_os = "linux")]
    pub fn into_any(self) -> Box<dyn std::any::Any + Send> {
        self.inner
    }
}

impl AsyncRead for AnyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for AnyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

/// Zero-cost stream wrapper that keeps a guard alive until after the stream drops.
///
/// Rust drops struct fields in declaration order, so `inner` is dropped before `_guard`.
pub struct GuardedStream<S, G> {
    inner: S,
    _guard: G,
}

impl<S, G> GuardedStream<S, G> {
    pub fn new(inner: S, guard: G) -> Self {
        Self {
            inner,
            _guard: guard,
        }
    }
}

impl<S: AsyncRead + Unpin, G: Unpin> AsyncRead for GuardedStream<S, G> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin, G: Unpin> AsyncWrite for GuardedStream<S, G> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consuming_route_parts_preserves_owned_allocations() {
        let route = OutboundRoute {
            policy_chain: vec!["Entry".into(), "DIRECT".into()],
            node: "DIRECT".into(),
        };
        let chain_ptr = route.policy_chain().as_ptr();
        let node_ptr = route.node().as_ptr();
        let (chain, node) = route.into_parts();
        assert_eq!(chain.as_ptr(), chain_ptr);
        assert_eq!(node.as_ptr(), node_ptr);
        assert_eq!(chain, ["Entry", "DIRECT"]);
        assert_eq!(node, "DIRECT");
    }

    #[tokio::test]
    async fn fragmented_stream_preserves_pending_io_and_half_close() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client, server) = tokio::io::duplex(1);
        let mut client = AnyStream::new(client);
        let mut server = AnyStream::new(server);
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            let send = async {
                client.write_all(b"request").await.unwrap();
                client.shutdown().await.unwrap();
                let mut response = Vec::new();
                client.read_to_end(&mut response).await.unwrap();
                assert_eq!(response, b"response");
            };
            let reply = async {
                let mut request = Vec::new();
                server.read_to_end(&mut request).await.unwrap();
                assert_eq!(request, b"request");
                server.write_all(b"response").await.unwrap();
                server.shutdown().await.unwrap();
            };
            tokio::join!(send, reply);
        })
        .await
        .unwrap();
    }

    #[test]
    fn format_route_chain_splits_underlying_with_via() {
        let chain = ["Entry", "Group", "Exit", "Relay", "Hop", "Leaf"]
            .map(String::from)
            .to_vec();
        assert_eq!(
            format_route_chain(&chain, "Exit"),
            "Entry -> Group -> Exit (via Relay::Hop::Leaf)"
        );
    }

    #[test]
    fn format_route_chain_without_underlying_is_arrows_only() {
        let chain = vec!["Entry".into(), "DIRECT".into()];
        assert_eq!(format_route_chain(&chain, "DIRECT"), "Entry -> DIRECT");
    }

    #[tokio::test]
    async fn any_stream_forwards_vectored_writes_and_capability() {
        use std::sync::{Arc, Mutex};
        use std::time::Duration;
        use tokio::io::AsyncWriteExt;

        #[derive(Default)]
        struct ProbeState {
            write_calls: usize,
            vectored_calls: usize,
            slice_counts: Vec<usize>,
            written: Vec<u8>,
        }

        struct VectoredProbe {
            vectored: bool,
            state: Arc<Mutex<ProbeState>>,
        }

        impl AsyncRead for VectoredProbe {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for VectoredProbe {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let mut state = self.state.lock().unwrap();
                state.write_calls += 1;
                state.written.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_write_vectored(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                bufs: &[io::IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                let mut state = self.state.lock().unwrap();
                state.vectored_calls += 1;
                state.slice_counts.push(bufs.len());
                let mut total = 0;
                for slice in bufs {
                    state.written.extend_from_slice(slice);
                    total += slice.len();
                }
                Poll::Ready(Ok(total))
            }

            fn is_write_vectored(&self) -> bool {
                self.vectored
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        tokio::time::timeout(Duration::from_secs(5), async {
            let state = Arc::new(Mutex::new(ProbeState::default()));
            let mut stream = AnyStream::new(VectoredProbe {
                vectored: true,
                state: Arc::clone(&state),
            });
            assert!(stream.is_write_vectored());
            let written = stream
                .write_vectored(&[io::IoSlice::new(b"head-"), io::IoSlice::new(b"body")])
                .await
                .unwrap();
            assert_eq!(written, 9);
            {
                let recorded = state.lock().unwrap();
                assert_eq!(recorded.write_calls, 0);
                assert_eq!(recorded.vectored_calls, 1);
                assert_eq!(recorded.slice_counts, [2]);
                assert_eq!(recorded.written, b"head-body");
            }

            let non_vectored = AnyStream::new(VectoredProbe {
                vectored: false,
                state: Arc::new(Mutex::new(ProbeState::default())),
            });
            assert!(!non_vectored.is_write_vectored());
        })
        .await
        .unwrap();
    }
}
