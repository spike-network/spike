//! Quinn worker ownership supplied by the embedding transport runtime.

use spike_transport::tasks::WorkerContext;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

struct ScopedRuntime {
    inner: Arc<dyn quinn::Runtime>,
    context: WorkerContext,
    #[cfg(any(target_os = "macos", windows))]
    udp_traffic: spike_transport::UdpTrafficContext,
}

impl std::fmt::Debug for ScopedRuntime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ScopedQuinnRuntime")
            .finish_non_exhaustive()
    }
}

impl quinn::Runtime for ScopedRuntime {
    fn new_timer(&self, instant: Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        self.inner.new_timer(instant)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        drop(self.context.spawn(future));
    }

    fn wrap_udp_socket(
        &self,
        socket: std::net::UdpSocket,
    ) -> std::io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        #[cfg(any(target_os = "macos", windows))]
        if self.udp_traffic.is_scoped() {
            return Ok(Arc::new(super::physical_udp::PhysicalUdpSocket::new(
                socket,
                self.udp_traffic.clone(),
            )?));
        }
        self.inner.wrap_udp_socket(socket)
    }

    fn now(&self) -> Instant {
        self.inner.now()
    }
}

/// Capture before constructing an endpoint. Its internal Quinn jobs may start
/// after the caller leaves this scope; unscoped runtimes remain unchanged.
pub fn default_runtime() -> Option<Arc<dyn quinn::Runtime>> {
    let inner = quinn::default_runtime()?;
    let context = WorkerContext::capture();
    if context.has_context() {
        Some(Arc::new(ScopedRuntime {
            inner,
            context,
            #[cfg(any(target_os = "macos", windows))]
            udp_traffic: spike_transport::UdpTrafficContext::capture(),
        }))
    } else {
        Some(inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spike_transport::{StreamTrafficObserver, TcpTrafficContext};
    use tokio::net::TcpStream;

    struct Observer;
    impl StreamTrafficObserver<TcpStream> for Observer {
        fn received(&self, _: &TcpStream, _: usize) {}
        fn sent(&self, _: &TcpStream, _: usize) {}
    }

    #[tokio::test]
    async fn runtime_workers_inherit_telemetry_without_impersonating_editor_admission() {
        let context = TcpTrafficContext::new(Arc::new(Observer));
        let runtime = context.scope(async { default_runtime().unwrap() }).await;
        assert!(!WorkerContext::capture().has_context());
        let (send, receive) = tokio::sync::oneshot::channel();
        runtime.spawn(Box::pin(async move {
            assert!(!WorkerContext::capture().is_scoped());
            send.send(TcpTrafficContext::capture().is_scoped()).unwrap();
        }));
        assert!(receive.await.unwrap());
        assert!(!WorkerContext::capture().has_context());
    }
}
