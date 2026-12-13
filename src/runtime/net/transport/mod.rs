//! Compatibility paths for shared transport mechanics.
//!
//! Implementations live in `spike-transport`; routing, resolution and policy
//! state stay in core. These modules preserve the existing crate-local paths
//! while keeping the transport crate independent from core.

pub(crate) mod datagram {
    pub(crate) use spike_transport::UdpSessionPacket;
    pub(crate) use spike_transport::{DatagramFeedback, DatagramObserver, PolicyDatagram};
}

pub(crate) mod socket {
    #[cfg(test)]
    pub(crate) use spike_transport::interleave_address_families;
    pub(crate) use spike_transport::{
        MAX_TCP_DIAL_CANDIDATES, PhysicalDialIdentity, bind_udp_socket, connect_candidates,
        interface_index_by_name, interleave_families_limited, order_dial_candidates,
    };
}

pub(crate) mod tcp_retransmission {
    pub(crate) use spike_transport::{
        TcpRetransmissionObservation, TcpRetransmissionSample, TcpRetransmissionSource,
        TcpRetransmissionTelemetry, collect,
    };
}

pub(crate) mod tls {
    #[cfg(test)]
    pub(crate) use spike_transport::cached_tls_config_alpn_with_identity;
    pub(crate) use spike_transport::{
        ClientFingerprint, TlsClientIdentity, TlsConfig, TlsSettings, cached_tls_config_alpn,
        resolve_sni, wrap_tls_stream_negotiated, wrap_tls_stream_proxy_configured,
        wrap_tls_stream_proxy_configured_with_identity,
    };
}

pub(crate) use datagram::PolicyDatagram;

use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Stream that replays a previously peeked prefix, then the inner I/O.
pub(crate) struct PrefixedStream<S> {
    inner: S,
    prefix: Vec<u8>,
}

impl<S> PrefixedStream<S> {
    pub(crate) fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self { inner, prefix }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn get_ref(&self) -> &S {
        &self.inner
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn take_prefix(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.prefix)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let read = self.prefix.len().min(buffer.remaining());
            buffer.put_slice(&self.prefix[..read]);
            self.prefix.drain(..read);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, buffer)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(context, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}
