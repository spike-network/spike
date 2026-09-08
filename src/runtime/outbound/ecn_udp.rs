//! Quinn UDP adapter for explicit ECN policy handling.

use super::EcnMode;
use std::net::SocketAddr;
use std::sync::Arc;

pub(crate) struct EcnUdpSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    mode: EcnMode,
}

impl EcnUdpSocket {
    pub(crate) fn wrap(
        inner: Arc<dyn quinn::AsyncUdpSocket>,
        mode: EcnMode,
    ) -> Arc<dyn quinn::AsyncUdpSocket> {
        if !mode.enables_quic() {
            Arc::new(Self { inner, mode })
        } else {
            inner
        }
    }
}

impl std::fmt::Debug for EcnUdpSocket {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EcnUdpSocket")
            .field("mode", &self.mode)
            .finish()
    }
}

impl quinn::AsyncUdpSocket for EcnUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> std::io::Result<()> {
        self.inner.try_send(&quinn::udp::Transmit {
            destination: transmit.destination,
            ecn: None,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
        })
    }

    fn poll_recv(
        &self,
        context: &mut std::task::Context<'_>,
        buffers: &mut [std::io::IoSliceMut<'_>],
        metadata: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.inner.poll_recv(context, buffers, metadata) {
            std::task::Poll::Ready(Ok(count)) => {
                for item in &mut metadata[..count] {
                    item.ecn = None;
                }
                std::task::Poll::Ready(Ok(count))
            }
            other => other,
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}
