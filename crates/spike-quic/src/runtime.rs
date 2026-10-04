//! Quinn worker ownership supplied by the embedding transport runtime.

use spike_transport::tasks::WorkerContext;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

struct ScopedRuntime {
    inner: Arc<dyn quinn::Runtime>,
    context: WorkerContext,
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
    if context.is_scoped() {
        Some(Arc::new(ScopedRuntime { inner, context }))
    } else {
        Some(inner)
    }
}
