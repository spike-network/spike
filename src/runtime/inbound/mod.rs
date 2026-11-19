mod http;
mod mixed;
pub(crate) mod mtproto;
pub(crate) mod port_forwarding;
mod socks5;

#[cfg(all(test, target_os = "linux"))]
pub(crate) use http::BufferedStream;
pub(crate) use http::accepts_request_head;
pub use http::run_inspect_session;
pub use mixed::{ListenerSettings, handle_connection};

use crate::runtime::ProxyAuth;
use crate::runtime::dns::{DnsResolver, LocalProxyTarget};
use crate::runtime::general::GeneralSettings;
use crate::runtime::geoip::GeoDb;
use crate::runtime::group::PolicyEngine;
use crate::runtime::outbound::Outbound;
use crate::runtime::outbound::ResolvedAddresses;
use crate::runtime::process::ProcessMetadata;
use crate::runtime::router::{RequestMeta, Router};
use crate::runtime::stats::{
    ConnectionActivityMarker, ConnectionLog, ResolvedRouteIdentity, TrackedConnection,
};
use anyhow::Result;
use arc_swap::ArcSwapOption;
use spike_transport::{AnyStream, format_route_chain};
use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio::time::Instant;

/// Resolve policy with full request context.
pub struct ResolvedPolicy {
    pub evaluation_duration: Option<Duration>,
    pub policy: String,
    pub always_capture: Option<String>,
    pub rule: String,
    pub rule_value: Option<String>,
    pub matched_sub_rules: Vec<String>,
    pub pre_matching_reject: bool,
    /// Complete resolution state from rule matching. `Resolved([])` means the
    /// configured resolver failed and DIRECT must not retry through system DNS.
    pub resolved_addresses: ResolvedAddresses,
    /// A local `[Host]` address or alias target to encode in the final proxy
    /// protocol while retaining the original hostname for rule and group
    /// selection.
    pub proxy_target: Option<LocalProxyTarget>,
    /// Best-effort process metadata supplied by transparent inbounds.
    pub process: Option<crate::runtime::ControlProcessMetadata>,
    /// Best-effort same-L2 client metadata supplied by gateway inbounds.
    pub client: Option<crate::runtime::ControlClientMetadata>,
}

fn resolved_policy_from_detail(
    detail: crate::runtime::router::MatchDetail,
    dns: &Arc<DnsResolver>,
    pre_matching: bool,
    proxy_target: Option<LocalProxyTarget>,
    process: Option<crate::runtime::ControlProcessMetadata>,
    client: Option<crate::runtime::ControlClientMetadata>,
) -> ResolvedPolicy {
    let resolved_addresses = if detail.resolved_addresses.is_unresolved() {
        ResolvedAddresses::deferred(Arc::clone(dns))
    } else {
        detail.resolved_addresses
    };
    ResolvedPolicy {
        evaluation_duration: None,
        rule: match detail.rule_index {
            Some(index) => format!("{}#{index}", detail.rule_type),
            None => detail.rule_type,
        },
        resolved_addresses,
        rule_value: detail.rule_value,
        matched_sub_rules: detail.matched_sub_rules,
        pre_matching_reject: pre_matching,
        policy: detail.policy,
        always_capture: detail.always_capture,
        proxy_target,
        process,
        client,
    }
}

#[cfg_attr(not(feature = "scripting"), allow(dead_code))]
pub async fn resolve_policy_meta(
    general: &GeneralSettings,
    router: &Router,
    dns: &Arc<DnsResolver>,
    geoip: &GeoDb,
    meta: RequestMeta,
) -> ResolvedPolicy {
    resolve_policy_meta_inner(general, router, dns, geoip, meta, None, None).await
}

/// Client inbounds route through here so metered network mode applies before
/// any profile semantics, including skip-proxy and pre-matching rules.
pub(crate) async fn resolve_policy_meta_with_metadata(
    general: &GeneralSettings,
    router: &Router,
    dns: &Arc<DnsResolver>,
    geoip: &GeoDb,
    meta: RequestMeta,
    process: Option<crate::runtime::ControlProcessMetadata>,
    client: Option<crate::runtime::ControlClientMetadata>,
) -> ResolvedPolicy {
    let started = Instant::now();
    if meta
        .protocol
        .as_deref()
        .is_some_and(|protocol| matches!(protocol, "TCP" | "HTTP" | "HTTPS"))
    {
        // Adaptive QUIC blocking treats a TCP connection to the same host,
        // by destination or TLS SNI, as the client falling back from QUIC.
        let detector = crate::runtime::adaptive_quic::detector();
        detector.note_tcp(&meta.host);
        if let Some(sni) = meta
            .tls_sni
            .as_deref()
            .filter(|sni| !sni.eq_ignore_ascii_case(&meta.host))
        {
            detector.note_tcp(sni);
        }
    }
    if let Some(mode) = router.metered_mode()
        && !mode.allows(meta.process_path.as_deref())
    {
        return ResolvedPolicy {
            evaluation_duration: Some(started.elapsed()),
            policy: "REJECT".into(),
            always_capture: None,
            rule: "CELLULAR-MODE".into(),
            rule_value: None,
            matched_sub_rules: Vec::new(),
            pre_matching_reject: false,
            resolved_addresses: ResolvedAddresses::deferred(Arc::clone(dns)),
            proxy_target: None,
            process,
            client,
        };
    }
    let mut route =
        resolve_policy_meta_inner(general, router, dns, geoip, meta, process, client).await;
    route.evaluation_duration = Some(started.elapsed());
    route
}

async fn resolve_policy_meta_inner(
    general: &GeneralSettings,
    router: &Router,
    dns: &Arc<DnsResolver>,
    geoip: &GeoDb,
    meta: RequestMeta,
    process: Option<crate::runtime::ControlProcessMetadata>,
    client: Option<crate::runtime::ControlClientMetadata>,
) -> ResolvedPolicy {
    if general.skip_proxy_enabled
        && general
            .skip_proxy
            .iter()
            .any(|pattern| pattern.matches(&meta.host))
    {
        return ResolvedPolicy {
            evaluation_duration: None,
            policy: "DIRECT".into(),
            always_capture: None,
            rule: "SKIP-PROXY".into(),
            rule_value: None,
            matched_sub_rules: Vec::new(),
            pre_matching_reject: false,
            resolved_addresses: ResolvedAddresses::deferred(Arc::clone(dns)),
            proxy_target: None,
            process,
            client,
        };
    }
    let proxy_target = general
        .use_local_host_item_for_proxy
        .then(|| dns.local_proxy_target(&meta.host))
        .flatten();
    if let Some(detail) = router.match_pre_matching(&meta, Some(geoip)) {
        router.record_rule_use(&detail);
        return resolved_policy_from_detail(detail, dns, true, proxy_target, process, client);
    }
    let detail = router.match_meta_async(meta, Some(dns), Some(geoip)).await;
    router.record_rule_use(&detail);
    resolved_policy_from_detail(detail, dns, false, proxy_target, process, client)
}

pub(crate) fn group_for_policy(engine: &PolicyEngine, policy: &str) -> String {
    engine
        .table()
        .find_group(policy)
        .map(|group| group.name.clone())
        .unwrap_or_default()
}

pub(crate) fn proxy_target_host(
    original_host: &str,
    proxy_target: Option<&LocalProxyTarget>,
    outbound: &Outbound,
) -> String {
    if matches!(outbound, Outbound::Direct | Outbound::Reject(_)) {
        original_host.to_string()
    } else {
        proxy_target.map_or_else(|| original_host.to_string(), ToString::to_string)
    }
}

/// Seed inexpensive data-plane span fields after rule match. The real route
/// chain is recorded only after dial succeeds, avoiding a second recursive
/// policy resolution on every connection.
pub(crate) fn connection_dns_decision(
    target_host: &str,
    resolved_addresses: &ResolvedAddresses,
) -> crate::runtime::ControlConnectionDnsDecision {
    let (mode, addresses) = if target_host.parse::<IpAddr>().is_ok() {
        ("not_required", Vec::new())
    } else if let Some(addresses) = resolved_addresses.addresses() {
        let addresses = addresses
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        if addresses.is_empty() {
            ("failed", addresses)
        } else {
            ("resolved", addresses)
        }
    } else {
        ("deferred", Vec::new())
    };
    crate::runtime::ControlConnectionDnsDecision {
        mode: mode.into(),
        addresses,
    }
}

pub(crate) async fn record_data_plane_request(
    engine: &PolicyEngine,
    conn_log: &ConnectionLog,
    connection: u64,
    route: &ResolvedPolicy,
    target_host: &str,
) {
    let span = tracing::Span::current();
    span.record("connection", connection);
    span.record("host", tracing::field::display(target_host));
    span.record("rule", tracing::field::display(route.rule.as_str()));
    if let Some(duration) = route.evaluation_duration {
        conn_log.record_rule_timing(connection, duration).await;
    }
    conn_log
        .record_decision_trace(
            connection,
            crate::runtime::ControlConnectionDecisionTrace {
                rule: route.rule.clone(),
                rule_value: route.rule_value.clone(),
                matched_sub_rules: route.matched_sub_rules.clone(),
                rule_policy: route.policy.clone(),
                pre_matching: route.pre_matching_reject,
                dns: connection_dns_decision(target_host, &route.resolved_addresses),
                route: preview_route_decision(engine, &route.policy, target_host).await,
            },
        )
        .await;
}

/// The route current group selections lead to, so the trace names the node before the dial
/// confirms it; the dial's own route replaces it once the connection is established.
async fn preview_route_decision(
    engine: &PolicyEngine,
    policy: &str,
    target_host: &str,
) -> crate::runtime::ControlConnectionRouteDecision {
    let preview = engine.explain_policy(policy, target_host, "TCP").await;
    if preview.error.is_some() || preview.policy_chain.is_empty() {
        return crate::runtime::ControlConnectionRouteDecision::from_policy_chain(
            vec![policy.to_string()],
            None,
        );
    }
    // Built-in leaves such as DIRECT end the chain and are the node the dial reports.
    let node = preview
        .final_node
        .or_else(|| preview.policy_chain.last().cloned());
    crate::runtime::ControlConnectionRouteDecision::from_policy_chain(preview.policy_chain, node)
}

/// Record the entry policy when no concrete outbound stream was produced.
pub(crate) fn record_data_plane_fallback_chain(policy: &str) {
    tracing::Span::current().record("chain", tracing::field::display(policy));
}

/// Snapshot dial-time exit leaf/chain (AnyStream is !Sync; call before await).
pub(crate) fn outbound_route_snapshot(
    stream: &AnyStream,
) -> Option<(ResolvedRouteIdentity, String)> {
    stream.outbound_route().map(|route| {
        let chain = format_route_chain(route.policy_chain(), route.node());
        (
            ResolvedRouteIdentity {
                policy_chain: route.policy_chain().to_vec(),
                node: route.node().to_string(),
            },
            chain,
        )
    })
}

/// Record dial-time exit leaf/chain for mismatch kills and emit debug log.
pub(crate) async fn log_outbound_connected(
    engine: &PolicyEngine,
    conn_log: &ConnectionLog,
    connection_id: u64,
    resolved: Option<(ResolvedRouteIdentity, String)>,
) {
    // Record `chain` exactly once: tracing's text formatter appends duplicate
    // keys when a span field is updated more than once.
    if let Some((identity, chain)) = resolved {
        tracing::Span::current().record("chain", tracing::field::display(chain.as_str()));
        if let Some(recorded) = conn_log
            .record_resolved_route(connection_id, identity, chain)
            .await
        {
            engine.retest_pending_active_route(recorded).await;
        }
    }
    tracing::debug!("outbound connected");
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
        src_port: Some(peer.port()),
        in_port: Some(in_port),
        protocol: Some(protocol.to_ascii_uppercase()),
        network_ssid: crate::runtime::network::launch_ssid(),
        ..Default::default()
    }
}

/// Shared context for inbound handlers.
#[derive(Clone)]
pub struct InboundCtx {
    pub router: Arc<Router>,
    pub general: Arc<GeneralSettings>,
    pub dns: Arc<DnsResolver>,
    pub geoip: Arc<GeoDb>,
    pub proxy_auth: Option<ProxyAuth>,
    pub in_port: u16,
    pub activity: ConnectionActivity,
    pub udp_session_idle_timeout: Duration,
    pub http_inspect: Arc<crate::runtime::http_inspect::HttpInspectConfig>,
    pub http_capture: Arc<crate::runtime::http_capture::HttpCaptureStore>,
    pub process: ProcessMetadata,
}

impl InboundCtx {
    pub(crate) async fn resolve_policy(&self, mut meta: RequestMeta) -> ResolvedPolicy {
        self.process.apply_to_request(&mut meta);
        resolve_policy_meta_with_metadata(
            &self.general,
            &self.router,
            &self.dns,
            &self.geoip,
            meta,
            self.process.recorded(),
            None,
        )
        .await
    }

    pub(crate) async fn start_connection(
        &self,
        conn_log: &Arc<ConnectionLog>,
        peer: String,
        host: String,
        port: u16,
        policy: String,
        kind: &str,
    ) -> TrackedConnection {
        let connection = conn_log.start(peer, host, port, policy, kind).await;
        let recorded = self.process.recorded();
        conn_log
            .set_process_metadata(connection.id(), recorded.clone())
            .await;
        self.process.backfill(conn_log, connection.id(), &recorded);
        connection
    }
}

#[derive(Clone)]
pub struct ConnectionActivity {
    sender: watch::Sender<Instant>,
    connection_marker: Arc<ArcSwapOption<ConnectionActivityMarker>>,
    pending_upload_bytes: Arc<std::sync::atomic::AtomicU64>,
    pending_modified: Arc<std::sync::atomic::AtomicBool>,
    connection_id: Arc<std::sync::atomic::AtomicU64>,
    epoch: Instant,
    last_activity_us: Arc<std::sync::atomic::AtomicU64>,
    last_sent_us: Arc<std::sync::atomic::AtomicU64>,
}

/// Idle deadlines are computed from the exact atomic timestamp; the watch
/// channel only wakes `wait_for_idle`, so notifications can be coalesced.
const MARK_THROTTLE_US: u64 = 100_000;

/// Accurate idle signal: exact last-activity timestamp plus a (throttled)
/// watch used purely as a wakeup.
pub struct IdleSignal {
    receiver: watch::Receiver<Instant>,
    epoch: Instant,
    last_activity_us: Arc<std::sync::atomic::AtomicU64>,
}

impl IdleSignal {
    pub(crate) fn last_activity(&self) -> Instant {
        let elapsed = self
            .last_activity_us
            .load(std::sync::atomic::Ordering::Relaxed);
        self.epoch + Duration::from_micros(elapsed)
    }
}

impl ConnectionActivity {
    pub fn channel() -> (Self, IdleSignal) {
        let epoch = Instant::now();
        let (sender, receiver) = watch::channel(epoch);
        let last_activity_us = Arc::new(std::sync::atomic::AtomicU64::new(0));
        (
            Self {
                sender,
                connection_marker: Arc::new(ArcSwapOption::empty()),
                pending_upload_bytes: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                pending_modified: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                connection_id: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                epoch,
                last_activity_us: Arc::clone(&last_activity_us),
                last_sent_us: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            },
            IdleSignal {
                receiver,
                epoch,
                last_activity_us,
            },
        )
    }

    pub(crate) fn bind(&self, connection_id: u64, marker: ConnectionActivityMarker) {
        marker.mark();
        self.connection_marker.store(Some(Arc::new(marker)));
        self.flush_pending_upload_bytes();
        self.flush_pending_modified();
        self.connection_id
            .store(connection_id, std::sync::atomic::Ordering::Release);
    }

    pub(crate) fn clear_binding(&self) {
        self.connection_marker.store(None);
        self.pending_modified
            .store(false, std::sync::atomic::Ordering::Relaxed);
        self.connection_id
            .store(0, std::sync::atomic::Ordering::Release);
    }

    pub(crate) fn connection_id(&self) -> Option<u64> {
        match self
            .connection_id
            .load(std::sync::atomic::Ordering::Acquire)
        {
            0 => None,
            connection_id => Some(connection_id),
        }
    }

    pub(crate) fn mark(&self) {
        use std::sync::atomic::Ordering;
        let now = Instant::now();
        let elapsed_us = now.duration_since(self.epoch).as_micros() as u64;
        self.record_elapsed_us(elapsed_us);
        let marker = self.connection_marker.load();
        if let Some(marker) = marker.as_ref() {
            marker.mark();
        }
        let last_sent = self.last_sent_us.load(Ordering::Relaxed);
        if elapsed_us.saturating_sub(last_sent) >= MARK_THROTTLE_US
            && self
                .last_sent_us
                .compare_exchange(last_sent, elapsed_us, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.sender.send_replace(now);
        }
    }

    fn record_elapsed_us(&self, elapsed_us: u64) {
        use std::sync::atomic::Ordering;
        // Client and remote halves mark the same connection concurrently. A
        // delayed older call must not overwrite a newer activity timestamp.
        // Reading first skips the write when the other half already stored a
        // time at least as new, so the halves don't pull the line from each
        // other on every chunk.
        if elapsed_us > self.last_activity_us.load(Ordering::Relaxed) {
            self.last_activity_us
                .fetch_max(elapsed_us, Ordering::Relaxed);
        }
    }

    pub(crate) fn add_upload_bytes(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let marker = self.connection_marker.load();
        if let Some(marker) = marker.as_ref() {
            marker.add_upload_bytes(bytes);
            return;
        }
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        let _ = self.pending_upload_bytes.try_update(
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
            |current| Some(current.saturating_add(bytes)),
        );
        self.flush_pending_upload_bytes();
    }

    /// Marks the bound connection as modified by a rewrite, map-local rule or
    /// script. A change made before the connection exists is kept until
    /// `bind`.
    pub(crate) fn mark_modified(&self) {
        self.pending_modified
            .store(true, std::sync::atomic::Ordering::Release);
        self.flush_pending_modified();
    }

    fn flush_pending_modified(&self) {
        let marker = self.connection_marker.load();
        let Some(marker) = marker.as_ref() else {
            return;
        };
        if self
            .pending_modified
            .swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            marker.mark_modified();
        }
    }

    fn flush_pending_upload_bytes(&self) {
        let marker = self.connection_marker.load();
        let Some(marker) = marker.as_ref() else {
            return;
        };
        let pending = self
            .pending_upload_bytes
            .swap(0, std::sync::atomic::Ordering::AcqRel);
        if pending > 0 {
            marker.add_upload_bytes(usize::try_from(pending).unwrap_or(usize::MAX));
        }
    }
}

pub(crate) struct ActivityStream<S> {
    inner: S,
    activity: ConnectionActivity,
    role: ActivityStreamRole,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActivityStreamRole {
    Client,
    Remote,
}

impl<S> ActivityStream<S> {
    pub(crate) fn new(inner: S, activity: ConnectionActivity) -> Self {
        Self {
            inner,
            activity,
            role: ActivityStreamRole::Client,
        }
    }

    pub(crate) fn remote(inner: S, activity: ConnectionActivity) -> Self {
        Self {
            inner,
            activity,
            role: ActivityStreamRole::Remote,
        }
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
    /// Replace the wrapped stream while keeping its activity accounting.
    pub(crate) fn map_inner<T>(self, map: impl FnOnce(S) -> T) -> ActivityStream<T> {
        ActivityStream {
            inner: map(self.inner),
            activity: self.activity,
            role: self.role,
        }
    }

    pub(crate) fn record_read(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.activity.mark();
        match self.role {
            ActivityStreamRole::Client => self.activity.add_upload_bytes(bytes),
            ActivityStreamRole::Remote => {
                let marker = self.activity.connection_marker.load();
                if let Some(marker) = marker.as_ref() {
                    marker.record_first_remote_byte();
                }
            }
        }
    }

    pub(crate) fn record_write(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.activity.mark();
        if self.role == ActivityStreamRole::Client {
            let marker = self.activity.connection_marker.load();
            if let Some(marker) = marker.as_ref() {
                marker.add_download_bytes(bytes);
            }
        }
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
            this.record_read(buf.filled().len() - filled);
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
        if let Poll::Ready(Ok(written)) = &result {
            this.record_write(*written);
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
    activity: IdleSignal,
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

async fn wait_for_idle(mut signal: IdleSignal, timeout: Duration) {
    loop {
        let deadline = signal
            .last_activity()
            .max(*signal.receiver.borrow_and_update())
            + timeout;
        match tokio::time::timeout_at(deadline, signal.receiver.changed()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => std::future::pending::<()>().await,
            Err(_) => {
                if Instant::now().saturating_duration_since(signal.last_activity()) >= timeout {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};
    use crate::runtime::dns::DnsConfig;
    use crate::runtime::general::GeneralSettings;
    use crate::runtime::geoip::GeoDb;
    use crate::runtime::policy::PolicyTable;
    use crate::runtime::router::{RequestMeta, Router};
    use crate::runtime::stats::ConnectionLog;
    use std::io::Cursor;
    use std::path::PathBuf;
    use std::sync::Mutex as StdMutex;
    use std::task::Poll;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn connection_trace_retains_matched_rule_operand_after_router_replacement() {
        let profile = parse_str(
            "[Rule]\nDOMAIN-SUFFIX,example.test,DIRECT\nFINAL,REJECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let general = GeneralSettings::from_profile(&profile);
        let dns = DnsResolver::new(DnsConfig::from_general(&profile, &general));
        let router = Router::from_profile(&profile, PathBuf::from("."));
        let route = resolve_policy_meta(
            &general,
            &router,
            &dns,
            &GeoDb::empty(),
            RequestMeta {
                host: "www.example.test".into(),
                port: 443,
                ..Default::default()
            },
        )
        .await;
        drop(router);
        assert_eq!(route.rule_value.as_deref(), Some("example.test"));
        let log = ConnectionLog::new(10);
        let connection = log
            .start(
                "127.0.0.1:50000".into(),
                "www.example.test".into(),
                443,
                "DIRECT".into(),
                "http",
            )
            .await;
        let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
        record_data_plane_request(&engine, &log, connection.id(), &route, "www.example.test").await;
        let trace = log.snapshot().await.1[0].decision_trace.clone().unwrap();
        assert_eq!(trace.rule, "DOMAIN-SUFFIX#0");
        assert_eq!(trace.rule_value.as_deref(), Some("example.test"));
    }

    #[tokio::test]
    async fn connection_trace_names_the_selected_node_before_the_dial() {
        let profile = parse_str(
            "[Proxy]\nnode-a = http, 192.0.2.10, 8080\nnode-b = http, 192.0.2.11, 8080\n\
             [Proxy Group]\nProxy = select, node-a, node-b\nLocal = select, DIRECT, node-a\n\
             [Rule]\nDOMAIN-SUFFIX,local.example.test,Local\nFINAL,Proxy\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let general = GeneralSettings::from_profile(&profile);
        let dns = DnsResolver::new(DnsConfig::from_general(&profile, &general));
        let router = Router::from_profile(&profile, PathBuf::from("."));
        let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
        let log = ConnectionLog::new(10);
        for (host, chain, node) in [
            ("www.example.test", ["Proxy", "node-a"], "node-a"),
            ("www.local.example.test", ["Local", "DIRECT"], "DIRECT"),
        ] {
            let route = resolve_policy_meta(
                &general,
                &router,
                &dns,
                &GeoDb::empty(),
                RequestMeta {
                    host: host.into(),
                    port: 443,
                    ..Default::default()
                },
            )
            .await;
            let connection = log
                .start(
                    "127.0.0.1:50000".into(),
                    host.into(),
                    443,
                    route.policy.clone(),
                    "http",
                )
                .await;
            record_data_plane_request(&engine, &log, connection.id(), &route, host).await;
            let view = log
                .snapshot()
                .await
                .1
                .into_iter()
                .find(|view| view.id == connection.id())
                .unwrap();
            assert_eq!(view.policy, chain[0], "the rule's policy stays the group");
            let trace = view.decision_trace.unwrap();
            assert_eq!(trace.route.policy_chain, chain);
            assert_eq!(trace.route.node.as_deref(), Some(node));
        }
    }

    #[tokio::test]
    async fn policy_resolution_keeps_proxy_host_rewrite_opt_in() {
        let disabled_profile = parse_str(
            "[Host]\norigin.example.test = 192.0.2.70\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let disabled_general = GeneralSettings::from_profile(&disabled_profile);
        let disabled_dns = DnsResolver::new(DnsConfig::from_general(
            &disabled_profile,
            &disabled_general,
        ));
        let disabled_router = Router::from_profile(&disabled_profile, PathBuf::from("."));
        let disabled = resolve_policy_meta(
            &disabled_general,
            &disabled_router,
            &disabled_dns,
            &GeoDb::empty(),
            RequestMeta {
                host: "origin.example.test".into(),
                port: 443,
                protocol: Some("HTTPS".into()),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(disabled.proxy_target, None);

        let enabled_profile = parse_str(
            "[General]\nuse-local-host-item-for-proxy = true\n\
             [Host]\norigin.example.test = 192.0.2.70\n\
             alias.example.test = target.example.test\n\
             named.example.test = Target.Example.Test, server:192.0.2.53\n\
             *.wild.example.test = wild-target.example.test\n\
             resolver.example.test = server:192.0.2.53\n\
             [Rule]\nDOMAIN,alias.example.test,DIRECT\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let enabled_general = GeneralSettings::from_profile(&enabled_profile);
        let enabled_dns =
            DnsResolver::new(DnsConfig::from_general(&enabled_profile, &enabled_general));
        let enabled_router = Router::from_profile(&enabled_profile, PathBuf::from("."));
        let geoip = GeoDb::empty();
        let resolve = |host: &str| {
            resolve_policy_meta(
                &enabled_general,
                &enabled_router,
                &enabled_dns,
                &geoip,
                RequestMeta {
                    host: host.into(),
                    port: 443,
                    protocol: Some("HTTPS".into()),
                    ..Default::default()
                },
            )
        };
        let hostname = |name: &str| Some(LocalProxyTarget::Hostname(name.into()));
        assert_eq!(
            resolve("origin.example.test").await.proxy_target,
            Some(LocalProxyTarget::Address("192.0.2.70".parse().unwrap()))
        );
        let alias = resolve("alias.example.test").await;
        assert_eq!(alias.proxy_target, hostname("target.example.test"));
        assert_eq!(
            alias.rule_value.as_deref(),
            Some("alias.example.test"),
            "rules still match the original hostname"
        );
        assert_eq!(
            resolve("named.example.test").await.proxy_target,
            hostname("target.example.test")
        );
        assert_eq!(
            resolve("one.wild.example.test").await.proxy_target,
            hostname("wild-target.example.test")
        );
        assert_eq!(resolve("resolver.example.test").await.proxy_target, None);
        assert_eq!(resolve("unmapped.example.test").await.proxy_target, None);
    }

    #[tokio::test]
    async fn metered_mode_rejects_client_flows_before_skip_proxy_and_rules() {
        let profile = parse_str(
            "[General]\nskip-proxy = *.example.test\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let general = GeneralSettings::from_profile(&profile);
        let dns = DnsResolver::new(DnsConfig::from_general(&profile, &general));
        let router = Router::from_profile(&profile, PathBuf::from("."));
        let (application, executable, other) = if cfg!(windows) {
            (
                r"C:\Program Files\Mock",
                r"C:\Program Files\Mock\mock.exe",
                r"C:\Tools\mock-tool.exe",
            )
        } else {
            (
                "/Applications/Mock.app",
                "/Applications/Mock.app/Contents/MacOS/Mock",
                "/usr/bin/mock-tool",
            )
        };
        let mode = Arc::new(crate::runtime::metered::MeteredMode::default());
        mode.set_allowed_process_paths(vec![application.into()])
            .unwrap();
        router.attach_metered_mode(Some(Arc::clone(&mode)));
        let meta = |process_path: Option<&str>| RequestMeta {
            host: "www.example.test".into(),
            port: 443,
            process_path: process_path.map(Into::into),
            ..Default::default()
        };
        let geoip = GeoDb::empty();
        let resolve = |meta| {
            resolve_policy_meta_with_metadata(&general, &router, &dns, &geoip, meta, None, None)
        };

        assert!(!router.observes_process());
        assert_eq!(resolve(meta(None)).await.rule, "SKIP-PROXY");

        mode.set_enabled(true);
        assert!(router.observes_process());
        for path in [None, Some(other)] {
            let route = resolve(meta(path)).await;
            assert_eq!(
                (route.policy.as_str(), route.rule.as_str()),
                ("REJECT", "CELLULAR-MODE")
            );
        }
        let allowed = resolve(meta(Some(executable))).await;
        assert_eq!(allowed.rule, "SKIP-PROXY");
        // Runtime-owned requests such as script HTTP clients are not gated.
        let owned = resolve_policy_meta(&general, &router, &dns, &geoip, meta(None)).await;
        assert_eq!(owned.rule, "SKIP-PROXY");
        assert_eq!(mode.status().rejected_connections, 2);
    }

    #[test]
    fn proxy_target_host_preserves_direct_destinations() {
        let address = LocalProxyTarget::Address("192.0.2.80".parse().unwrap());
        let alias = LocalProxyTarget::Hostname("target.example.test".into());
        for mapped in [&address, &alias] {
            assert_eq!(
                proxy_target_host("origin.example.test", Some(mapped), &Outbound::Direct),
                "origin.example.test"
            );
        }
        let http = Outbound::Http {
            server: "proxy.example.test".into(),
            port: 8080,
            username: None,
            password: None,
            tls: false,
            sni: None,
            skip_cert_verify: false,
            server_cert_fingerprint_sha256: None,
            alpn: Vec::new(),
            client_identity: None,
            server_cert_verify_name: None,
            always_use_connect: true,
            headers: None,
        };
        assert_eq!(
            proxy_target_host("origin.example.test", None, &http),
            "origin.example.test"
        );
        assert_eq!(
            proxy_target_host("origin.example.test", Some(&address), &http),
            "192.0.2.80"
        );
        assert_eq!(
            proxy_target_host("origin.example.test", Some(&alias), &http),
            "target.example.test"
        );
    }

    struct PartialIo {
        input: Cursor<Vec<u8>>,
        output: Arc<StdMutex<Vec<u8>>>,
        max_write: usize,
    }

    impl AsyncRead for PartialIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let available = buf.initialize_unfilled();
            let read = std::io::Read::read(&mut self.input, available)?;
            buf.advance(read);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for PartialIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let written = buf.len().min(self.max_write);
            self.output
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .extend_from_slice(&buf[..written]);
            Poll::Ready(Ok(written))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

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

    #[test]
    fn out_of_order_activity_marks_do_not_move_the_deadline_backwards() {
        let (activity, signal) = ConnectionActivity::channel();
        activity.record_elapsed_us(200_000);
        activity.record_elapsed_us(100_000);

        assert_eq!(
            signal.last_activity(),
            activity.epoch + Duration::from_millis(200)
        );
    }

    #[tokio::test]
    async fn client_traffic_counts_partial_writes_and_eof_once() {
        let log = ConnectionLog::new(16);
        let connection = log
            .start(
                "127.0.0.1:1000".into(),
                "example.test".into(),
                443,
                "DIRECT".into(),
                "connect",
            )
            .await;
        let id = connection.id();
        let (activity, _receiver) = ConnectionActivity::channel();
        activity.bind(id, connection.activity_marker());
        let output = Arc::new(StdMutex::new(Vec::new()));
        let mut stream = ActivityStream::new(
            PartialIo {
                input: Cursor::new(b"upload".to_vec()),
                output: Arc::clone(&output),
                max_write: 2,
            },
            activity,
        );

        let mut input = Vec::new();
        stream.read_to_end(&mut input).await.unwrap();
        stream.write_all(b"download").await.unwrap();
        assert_eq!(input, b"upload");
        assert_eq!(
            output
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_slice(),
            b"download"
        );

        let (_, live, _) = log.snapshot().await;
        assert_eq!(live[0].upload_bytes, 6);
        assert_eq!(live[0].download_bytes, 8);
        let metrics = log.metrics().await;
        assert_eq!(metrics.active_upload_bytes, 6);
        assert_eq!(metrics.active_download_bytes, 8);
        let traffic = log.runtime_metrics().traffic_snapshot();
        assert_eq!(traffic.upload_bytes_total, 6);
        assert_eq!(traffic.download_bytes_total, 8);

        log.finish(id, true, None).await;
        let (_, live, recent) = log.snapshot().await;
        assert!(live.is_empty());
        assert_eq!(recent[0].upload_bytes, 6);
        assert_eq!(recent[0].download_bytes, 8);
    }

    #[tokio::test]
    async fn client_traffic_read_before_binding_is_flushed_once() {
        let log = ConnectionLog::new(16);
        let connection = log
            .start(
                "127.0.0.1:1000".into(),
                "example.test".into(),
                443,
                "DIRECT".into(),
                "connect",
            )
            .await;
        let (activity, _receiver) = ConnectionActivity::channel();
        let mut stream =
            ActivityStream::new(Cursor::new(b"prefetched upload".to_vec()), activity.clone());
        let mut input = Vec::new();
        stream.read_to_end(&mut input).await.unwrap();

        activity.bind(connection.id(), connection.activity_marker());
        activity.bind(connection.id(), connection.activity_marker());

        let (_, live, _) = log.snapshot().await;
        assert_eq!(input, b"prefetched upload");
        assert_eq!(live[0].upload_bytes, input.len() as u64);
        assert_eq!(
            log.runtime_metrics().traffic_snapshot().upload_bytes_total,
            input.len() as u64
        );
    }

    #[tokio::test]
    async fn first_remote_byte_is_observed_once_for_a_long_lived_stream() {
        let log = ConnectionLog::new(16);
        let connection = log
            .start(
                "127.0.0.1:1000".into(),
                "example.test".into(),
                443,
                "DIRECT".into(),
                "connect",
            )
            .await;
        let (activity, _receiver) = ConnectionActivity::channel();
        activity.bind(connection.id(), connection.activity_marker());
        let (stream, mut peer) = tokio::io::duplex(16);
        let mut stream = ActivityStream::remote(stream, activity);

        peer.write_all(b"a").await.unwrap();
        let mut first = [0_u8; 1];
        stream.read_exact(&mut first).await.unwrap();
        peer.write_all(b"bc").await.unwrap();
        let mut rest = [0_u8; 2];
        stream.read_exact(&mut rest).await.unwrap();

        let latency = log.runtime_metrics().latency_snapshot();
        assert_eq!(latency.first_remote_byte.count, 1);
        assert_eq!(latency.first_remote_byte.buckets.last().copied(), Some(1));
    }

    #[tokio::test]
    async fn connection_activity_can_be_rebound_between_http_requests() {
        let log = ConnectionLog::new(16);
        let first = log
            .start(
                "127.0.0.1:1000".into(),
                "first.example.test".into(),
                80,
                "DIRECT".into(),
                "http",
            )
            .await;
        let second = log
            .start(
                "127.0.0.1:1000".into(),
                "second.example.test".into(),
                80,
                "DIRECT".into(),
                "http",
            )
            .await;
        let (activity, _receiver) = ConnectionActivity::channel();

        activity.bind(first.id(), first.activity_marker());
        activity.add_upload_bytes(11);
        activity.bind(second.id(), second.activity_marker());
        activity.add_upload_bytes(22);
        activity.clear_binding();
        activity.add_upload_bytes(44);

        let (_, live, _) = log.snapshot().await;
        let first_record = live.iter().find(|record| record.id == first.id()).unwrap();
        let second_record = live.iter().find(|record| record.id == second.id()).unwrap();
        assert_eq!(first_record.upload_bytes, 11);
        assert_eq!(second_record.upload_bytes, 22);
        assert_eq!(activity.connection_id(), None);
    }
}
