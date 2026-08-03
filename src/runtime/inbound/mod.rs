mod http;
mod mixed;
mod socks5;

pub(crate) use http::relay;
pub use mixed::handle_connection;

use crate::runtime::ProxyAuth;
use crate::runtime::dns::DnsResolver;
use crate::runtime::general::GeneralSettings;
use crate::runtime::geoip::GeoDb;
use crate::runtime::group::PolicyEngine;
use crate::runtime::router::{RequestMeta, Router};
use crate::runtime::stats::ConnectionActivityMarker;
use crate::runtime::stream::AnyStream;
use anyhow::Result;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio::time::Instant;

/// Resolve policy with full request context.
pub(crate) struct ResolvedPolicy {
    pub policy: String,
    pub rule: String,
}

pub(crate) async fn resolve_policy_meta(
    general: &GeneralSettings,
    router: &Router,
    dns: &DnsResolver,
    geoip: &GeoDb,
    meta: RequestMeta,
) -> ResolvedPolicy {
    if let Some(p) = general.pre_rule_policy(&meta.host) {
        return ResolvedPolicy {
            policy: p.to_string(),
            rule: "PRE-RULE".into(),
        };
    }
    let detail = router.match_meta_async(meta, Some(dns), Some(geoip)).await;
    ResolvedPolicy {
        rule: match detail.rule_index {
            Some(index) => format!("{}#{index}", detail.rule_type),
            None => detail.rule_type,
        },
        policy: detail.policy,
    }
}

pub(crate) fn group_for_policy(engine: &PolicyEngine, policy: &str) -> String {
    engine
        .table()
        .find_group(policy)
        .map(|group| group.name.clone())
        .unwrap_or_default()
}

pub(crate) fn record_data_plane_route(
    connection: u64,
    engine: &PolicyEngine,
    route: &ResolvedPolicy,
) {
    let group = group_for_policy(engine, &route.policy);
    let span = tracing::Span::current();
    span.record("connection", connection);
    span.record("group", tracing::field::display(group.as_str()));
    span.record("policy", tracing::field::display(route.policy.as_str()));
    span.record("rule", tracing::field::display(route.rule.as_str()));
}

pub(crate) fn log_outbound_connected(stream: &AnyStream) {
    let Some(route) = stream.outbound_route() else {
        tracing::info!("outbound connected");
        return;
    };
    let policy_chain = route.policy_chain.join(" -> ");
    tracing::Span::current().record(
        "policy_chain",
        tracing::field::display(policy_chain.as_str()),
    );
    tracing::info!(node = %route.node, "outbound connected");
}

/// Build meta from peer + destination.
pub(crate) fn base_meta(
    peer: SocketAddr,
    in_port: u16,
    host: &str,
    port: u16,
    protocol: &str,
) -> RequestMeta {
    RequestMeta {
        host: host.to_string(),
        port,
        src_ip: Some(peer.ip()),
        in_port: Some(in_port),
        protocol: Some(protocol.to_ascii_uppercase()),
        network_ssid: std::env::var("SPIKE_SSID").ok().filter(|s| !s.is_empty()),
        ..Default::default()
    }
}

/// Shared context for inbound handlers.
#[derive(Clone)]
pub(crate) struct InboundCtx {
    pub router: Arc<Router>,
    pub general: Arc<GeneralSettings>,
    pub dns: Arc<DnsResolver>,
    pub geoip: Arc<GeoDb>,
    pub proxy_auth: Option<ProxyAuth>,
    pub in_port: u16,
    pub activity: ConnectionActivity,
    pub udp_session_idle_timeout: Duration,
}

#[derive(Clone)]
pub(crate) struct ConnectionActivity {
    sender: watch::Sender<Instant>,
    connection_marker: Arc<std::sync::OnceLock<ConnectionActivityMarker>>,
    connection_id: Arc<std::sync::OnceLock<u64>>,
}

impl ConnectionActivity {
    pub(crate) fn channel() -> (Self, watch::Receiver<Instant>) {
        let (sender, receiver) = watch::channel(Instant::now());
        (
            Self {
                sender,
                connection_marker: Arc::new(std::sync::OnceLock::new()),
                connection_id: Arc::new(std::sync::OnceLock::new()),
            },
            receiver,
        )
    }

    pub(crate) fn bind(&self, connection_id: u64, marker: ConnectionActivityMarker) {
        marker.mark();
        let _ = self.connection_marker.set(marker);
        let _ = self.connection_id.set(connection_id);
    }

    pub(crate) fn connection_id(&self) -> Option<u64> {
        self.connection_id.get().copied()
    }

    pub(crate) fn mark(&self) {
        self.sender.send_replace(Instant::now());
        if let Some(marker) = self.connection_marker.get() {
            marker.mark();
        }
    }
}

pub(crate) struct ActivityStream<S> {
    inner: S,
    activity: ConnectionActivity,
}

impl<S> ActivityStream<S> {
    pub(crate) fn new(inner: S, activity: ConnectionActivity) -> Self {
        Self { inner, activity }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ActivityStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let filled = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(&result, Poll::Ready(Ok(()))) && buf.filled().len() > filled {
            this.activity.mark();
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ActivityStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if matches!(&result, Poll::Ready(Ok(written)) if *written > 0) {
            this.activity.mark();
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub(crate) async fn enforce_idle_timeout<F, T>(
    operation: F,
    activity: watch::Receiver<Instant>,
    timeout: Duration,
) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    tokio::select! {
        biased;
        result = operation => result,
        _ = wait_for_idle(activity, timeout) => {
            Err(TcpIdleTimeout { timeout }.into())
        }
    }
}

#[derive(Debug)]
struct TcpIdleTimeout {
    timeout: Duration,
}

impl fmt::Display for TcpIdleTimeout {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "TCP connection idle timeout after {} ms",
            self.timeout.as_millis()
        )
    }
}

impl std::error::Error for TcpIdleTimeout {}

pub(crate) fn idle_timeout_duration(error: &anyhow::Error) -> Option<Duration> {
    error
        .downcast_ref::<TcpIdleTimeout>()
        .map(|timeout| timeout.timeout)
}

async fn wait_for_idle(mut activity: watch::Receiver<Instant>, timeout: Duration) {
    loop {
        let deadline = *activity.borrow_and_update() + timeout;
        match tokio::time::timeout_at(deadline, activity.changed()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => std::future::pending::<()>().await,
            Err(_) => {
                let last_activity = *activity.borrow_and_update();
                if Instant::now().saturating_duration_since(last_activity) >= timeout {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn idle_timeout_closes_an_inactive_stream() {
        let (stream, _peer) = tokio::io::duplex(16);
        let (activity, receiver) = ConnectionActivity::channel();
        let mut stream = ActivityStream::new(stream, activity);

        let result = enforce_idle_timeout(
            async move {
                let mut byte = [0u8; 1];
                stream.read_exact(&mut byte).await?;
                Ok(())
            },
            receiver,
            Duration::from_millis(20),
        )
        .await;

        assert!(format!("{:#}", result.unwrap_err()).contains("idle timeout after 20 ms"));
    }

    #[tokio::test]
    async fn activity_resets_the_idle_deadline() {
        let (stream, mut peer) = tokio::io::duplex(16);
        let (activity, receiver) = ConnectionActivity::channel();
        let mut stream = ActivityStream::new(stream, activity);
        let reader = enforce_idle_timeout(
            async move {
                let mut bytes = [0u8; 3];
                stream.read_exact(&mut bytes).await?;
                Ok(bytes)
            },
            receiver,
            Duration::from_millis(150),
        );
        let writer = async move {
            for byte in [1u8, 2, 3] {
                tokio::time::sleep(Duration::from_millis(80)).await;
                peer.write_all(&[byte]).await.unwrap();
            }
        };

        let (result, ()) = tokio::join!(reader, writer);
        assert_eq!(result.unwrap(), [1, 2, 3]);
    }
}
