use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

/// Owned future returned by a QUIC protocol resolver callback.
pub type ResolveFuture = Pin<Box<dyn Future<Output = anyhow::Result<Vec<SocketAddr>>> + Send>>;

/// Resolver callback supplied by core; the QUIC crate has no fallback lookup.
pub type Resolver =
    Arc<dyn Fn(String, u16, spike_transport::DialOptions) -> ResolveFuture + Send + Sync>;
