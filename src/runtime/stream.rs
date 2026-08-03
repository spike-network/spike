//! Type-erased duplex stream for plain and encrypted outbounds.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Object-safe async read + write.
pub trait AsyncRw: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncRw for T {}

/// Outbound (or relay) stream that may be TCP, TLS, or AEAD-wrapped.
pub struct AnyStream {
    inner: Box<dyn AsyncRw>,
    route: Option<OutboundRoute>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OutboundRoute {
    pub policy_chain: Vec<String>,
    pub node: String,
}

impl AnyStream {
    pub fn new<T: AsyncRw + 'static>(inner: T) -> Self {
        Self {
            inner: Box::new(inner),
            route: None,
        }
    }

    pub(crate) fn set_outbound_route(&mut self, policy_chain: Vec<String>, node: String) {
        self.route = Some(OutboundRoute { policy_chain, node });
    }

    pub(crate) fn outbound_route(&self) -> Option<&OutboundRoute> {
        self.route.as_ref()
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

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}
