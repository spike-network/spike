//! HTTP proxy (CONNECT + absolute-form requests).

#[cfg(test)]
mod h2_tests;
mod origin_pool;

mod mitm;
mod rewrite;
mod wire;
use crate::runtime::ProxyAuth;
use crate::runtime::group::{HttpForwardMetadata, PolicyEngine};
use crate::runtime::http_inspect::{BodyDirection, InspectAction, UrlRewriteOutcome};
use crate::runtime::inbound::{
    ActivityStream, InboundCtx, base_meta, log_outbound_connected, outbound_route_snapshot,
    record_data_plane_fallback_chain, record_data_plane_request,
};
use crate::runtime::outbound::ResolvedAddresses;
use crate::runtime::reject::{RejectDecision, RejectPolicy};
use crate::runtime::relay::{RelayObservers, relay, relay_observing};
use crate::runtime::router::{MatchedHttpScript, MockHttpResponse};
use crate::runtime::stats::{ConnectionLog, format_error_chain};
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use futures_util::{StreamExt, stream};
use http_body_util::{BodyExt, Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::body::Frame;
use origin_pool::MitmOriginPool;
use spike_transport::AnyStream;
use std::collections::HashSet;
use std::convert::Infallible;
use std::future::Future;
use std::io;
#[cfg(test)]
use std::io::Cursor;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tracing::{info, warn};

const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_MITM_H2_STREAMS: usize = 32;
const REQUEST_REWRITE_BODY: usize = BodyDirection::Request.rewrite_limit();
const RESPONSE_REWRITE_BODY: usize = BodyDirection::Response.rewrite_limit();

tokio::task_local! {
    /// Whether a rewrite, mock or map-local rule, or script changed the HTTP
    /// exchange being served. Scoped per HTTP/1 client stream and per HTTP/2
    /// stream, and cleared before each HTTP/1 request.
    static EXCHANGE_MODIFIED: std::cell::Cell<bool>;
}

/// Runs `future` with its own exchange modification flag.
async fn with_exchange_scope<F: Future>(future: F) -> F::Output {
    EXCHANGE_MODIFIED
        .scope(std::cell::Cell::new(false), future)
        .await
}

/// Marks the connection and the current exchange as modified.
fn mark_exchange_modified(activity: &crate::runtime::inbound::ConnectionActivity) {
    activity.mark_modified();
    let _ = EXCHANGE_MODIFIED.try_with(|modified| modified.set(true));
}

fn exchange_modified() -> bool {
    EXCHANGE_MODIFIED
        .try_with(std::cell::Cell::get)
        .unwrap_or(false)
}

fn start_exchange() {
    let _ = EXCHANGE_MODIFIED.try_with(|modified| modified.set(false));
}

#[cfg(test)]
struct AbortOnDrop(tokio::task::JoinHandle<()>);

#[cfg(test)]
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

type OriginRequestBody = UnsyncBoxBody<Bytes, io::Error>;
type InspectOriginStream = BufferedStream<ActivityStream<AnyStream>>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct InspectOriginKey {
    host: String,
    port: u16,
    policy: String,
    resolved_addresses: InspectResolvedAddressesKey,
    proxy_target: Option<crate::runtime::dns::LocalProxyTarget>,
    tls: bool,
    skip_cert_verify: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum InspectResolvedAddressesKey {
    Unresolved,
    Deferred(usize),
    Resolved {
        addresses: Vec<IpAddr>,
        allow_selected_ipv6: bool,
    },
}

impl InspectResolvedAddressesKey {
    fn from_resolved(addresses: &ResolvedAddresses) -> Self {
        match addresses {
            ResolvedAddresses::Unresolved => Self::Unresolved,
            ResolvedAddresses::Deferred(resolver) => {
                Self::Deferred(Arc::as_ptr(resolver) as *const () as usize)
            }
            ResolvedAddresses::Resolved {
                addresses,
                allow_selected_ipv6,
            } => Self::Resolved {
                addresses: addresses.to_vec(),
                allow_selected_ipv6: *allow_selected_ipv6,
            },
        }
    }
}

pub(crate) struct BufferedStream<S> {
    inner: S,
    buffered: Vec<u8>,
    /// Raw bytes consumed while recording, so a body can be pushed back.
    recorded: Option<Vec<u8>>,
}

impl<S> BufferedStream<S> {
    pub(crate) fn new(inner: S, buffered: &[u8]) -> Self {
        Self {
            inner,
            buffered: buffered.to_vec(),
            recorded: None,
        }
    }

    pub(crate) fn start_recording(&mut self) {
        self.recorded = Some(Vec::new());
    }

    fn stop_recording(&mut self) -> Vec<u8> {
        self.recorded.take().unwrap_or_default()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn into_relay_prefix(
        self,
    ) -> std::result::Result<crate::runtime::http_inspect::PrefixedStream<S>, Self> {
        if self.recorded.is_some() {
            return Err(self);
        }
        Ok(crate::runtime::http_inspect::PrefixedStream::new(
            self.inner,
            self.buffered,
        ))
    }

    /// Returns consumed bytes to the front of the stream.
    fn unread(&mut self, mut bytes: Vec<u8>) {
        bytes.append(&mut self.buffered);
        self.buffered = bytes;
    }

    fn has_buffered(&self) -> bool {
        !self.buffered.is_empty()
    }

    fn consume_buffered(&mut self, count: usize) -> Vec<u8> {
        let bytes: Vec<u8> = self.buffered.drain(..count).collect();
        if let Some(recorded) = self.recorded.as_mut() {
            recorded.extend_from_slice(&bytes);
        }
        bytes
    }

    /// Whether a kept-alive connection can carry the next request: nothing is
    /// buffered or waiting to be read and the peer has not closed. Bytes left
    /// over from the previous response, such as a body sent after a response
    /// that must not have one, would otherwise be read as the next response.
    fn is_idle(&mut self) -> bool
    where
        S: AsyncRead + Unpin,
    {
        if !self.buffered.is_empty() {
            return false;
        }
        let mut byte = [0u8; 1];
        let mut buffer = ReadBuf::new(&mut byte);
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        std::pin::Pin::new(&mut self.inner)
            .poll_read(&mut context, &mut buffer)
            .is_pending()
    }

    async fn read_header_block(&mut self) -> Result<Option<Vec<u8>>>
    where
        S: AsyncRead + Unpin,
    {
        let mut scan_offset = 0usize;
        loop {
            let search_end = self.buffered.len().min(MAX_HTTP_HEADER_BYTES);
            if scan_offset < search_end
                && let Some(rel_end) = find_header_end(&self.buffered[scan_offset..search_end])
            {
                let header_end = scan_offset + rel_end;
                return Ok(Some(self.buffered.drain(..header_end).collect()));
            }
            if self.buffered.len() >= MAX_HTTP_HEADER_BYTES {
                bail!("HTTP headers too large");
            }
            scan_offset = self.buffered.len().saturating_sub(3);
            let mut bytes = [0u8; 4096];
            let read = self.inner.read(&mut bytes).await?;
            if read == 0 {
                if self.buffered.is_empty() {
                    return Ok(None);
                }
                bail!("peer closed before HTTP headers complete");
            }
            self.buffered.extend_from_slice(&bytes[..read]);
        }
    }

    async fn read_crlf_line(&mut self, max_len: usize) -> Result<Vec<u8>>
    where
        S: AsyncRead + Unpin,
    {
        let max_bytes = max_len.saturating_add(2);
        let mut scan_offset = 0usize;
        loop {
            let search_end = self.buffered.len().min(max_bytes);
            if scan_offset < search_end
                && let Some(rel_end) = self.buffered[scan_offset..search_end]
                    .windows(2)
                    .position(|window| window == b"\r\n")
            {
                let line_end = scan_offset + rel_end;
                let mut line = self.consume_buffered(line_end + 2);
                line.truncate(line_end);
                return Ok(line);
            }
            if self.buffered.len() >= max_bytes {
                bail!("HTTP body line too large");
            }
            scan_offset = self.buffered.len().saturating_sub(1);
            let mut bytes = [0u8; 4096];
            let read = self.inner.read(&mut bytes).await?;
            if read == 0 {
                bail!("peer closed before HTTP body completed");
            }
            self.buffered.extend_from_slice(&bytes[..read]);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for BufferedStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.buffered.is_empty() {
            let read = self.buffered.len().min(buffer.remaining());
            let this = &mut *self;
            buffer.put_slice(&this.buffered[..read]);
            if let Some(recorded) = this.recorded.as_mut() {
                recorded.extend_from_slice(&this.buffered[..read]);
            }
            this.buffered.drain(..read);
            return std::task::Poll::Ready(Ok(()));
        }
        let start = buffer.filled().len();
        let this = &mut *self;
        let poll = std::pin::Pin::new(&mut this.inner).poll_read(context, buffer);
        if let (std::task::Poll::Ready(Ok(())), Some(recorded)) = (&poll, this.recorded.as_mut()) {
            recorded.extend_from_slice(&buffer.filled()[start..]);
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for BufferedStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(context, buffer)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(context, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

pub async fn handle_http<S>(
    client: S,
    peer: SocketAddr,
    first: &[u8],
    ctx: InboundCtx,
    engine: Arc<PolicyEngine>,
    conn_log: Arc<ConnectionLog>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // The scope would otherwise hold this large future twice.
    with_exchange_scope(Box::pin(serve_http_requests(
        client, peer, first, ctx, engine, conn_log,
    )))
    .await
}

async fn serve_http_requests<S>(
    client: S,
    peer: SocketAddr,
    first: &[u8],
    ctx: InboundCtx,
    engine: Arc<PolicyEngine>,
    conn_log: Arc<ConnectionLog>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut client = BufferedStream::new(client, first);
    let mut served = false;
    loop {
        let header_block = if served {
            // Later requests must follow the active profile, so an idle
            // keep-alive connection closes once its snapshot is replaced.
            tokio::select! {
                biased;
                header_block = client.read_header_block() => header_block?,
                () = engine.retired() => return Ok(()),
            }
        } else {
            client.read_header_block().await?
        };
        let Some(header_bytes) = header_block else {
            return Ok(());
        };
        served = true;
        start_exchange();

        let header_text = std::str::from_utf8(&header_bytes).context("HTTP headers not utf-8")?;
        let mut lines = header_text.split("\r\n");
        let request_line = lines.next().unwrap_or("");
        let (method, mut target, version) = match parse_request_line(request_line) {
            Ok(parsed) => parsed,
            Err(e) => {
                warn!(%peer, error = %e, "invalid HTTP request line");
                write_empty_response(&mut client, 400, "Bad Request").await?;
                return Ok(());
            }
        };

        let header_lines: Vec<&str> = lines.collect();
        let mut headers = match parse_request_headers(&header_lines) {
            Ok(headers) => headers,
            Err(e) => {
                warn!(%peer, error = %e, "invalid HTTP request headers");
                write_empty_response(&mut client, 400, "Bad Request").await?;
                return Ok(());
            }
        };
        if let Some(auth) = &ctx.proxy_auth
            && !proxy_basic_ok(&headers.fields, auth)
        {
            client
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n\
Proxy-Authenticate: Basic realm=\"spike\"\r\n\
Content-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await?;
            client.flush().await?;
            return Ok(());
        }
        if !method.eq_ignore_ascii_case("CONNECT")
            && let Err(error) = apply_plaintext_rewrites(&ctx, &mut target, &mut headers)
        {
            if let Some(response) = error.downcast_ref::<EarlyHttpResponse>() {
                capture_early_response(
                    &ctx.http_capture,
                    &method,
                    &target,
                    &headers,
                    None,
                    response,
                )
                .await;
                client.write_all(&response.bytes()).await?;
                client.flush().await?;
                return Ok(());
            }
            warn!(%peer, error = %error, "HTTP rewrite failed");
            write_empty_response(&mut client, 400, "Bad Request").await?;
            return Ok(());
        }
        let original_request_body = headers.body;
        let mut original_request_body_consumed = !original_request_body.has_body();
        let mut request_body = None;
        if !method.eq_ignore_ascii_case("CONNECT") {
            request_body =
                take_rewritten_request_body(&ctx, &target, &mut client, &mut headers).await?;
            original_request_body_consumed |= request_body.is_some();
            match apply_request_script(&ctx, &method, &mut target, &mut headers, &mut request_body)
                .await
            {
                Ok(Some(mapped)) => {
                    capture_mock_response(
                        &ctx.http_capture,
                        &method,
                        &target,
                        &headers,
                        request_body.as_deref(),
                        &mapped,
                    )
                    .await;
                    client.write_all(&mock_http_bytes(&mapped)).await?;
                    client.flush().await?;
                    return Ok(());
                }
                Ok(None) => {}
                Err(error) => {
                    if let Some(response) = error.downcast_ref::<EarlyHttpResponse>() {
                        capture_early_response(
                            &ctx.http_capture,
                            &method,
                            &target,
                            &headers,
                            request_body.as_deref(),
                            response,
                        )
                        .await;
                        client.write_all(&response.bytes()).await?;
                        client.flush().await?;
                        return Ok(());
                    }
                    warn!(%peer, error = %error, "HTTP script failed");
                    write_empty_response(&mut client, 400, "Bad Request").await?;
                    return Ok(());
                }
            }
        }
        if method.eq_ignore_ascii_case("CONNECT") {
            if !matches!(
                headers.body,
                RequestBodyKind::None | RequestBodyKind::ContentLength(0)
            ) {
                write_empty_response(&mut client, 400, "Bad Request").await?;
                return Ok(());
            }
            let (host, port) = match split_host_port(&target, 443) {
                Ok(parts) => parts,
                Err(e) => {
                    warn!(%peer, error = %e, "invalid CONNECT authority");
                    write_empty_response(&mut client, 400, "Bad Request").await?;
                    return Ok(());
                }
            };
            let mut meta = base_meta(peer, ctx.in_port, &host, port, "HTTPS");
            meta.user_agent = headers.first_value("user-agent").map(str::to_string);
            meta.http_host = headers
                .first_value("host")
                .and_then(|value| split_host_port(value, port).ok())
                .map(|(host, _)| host);
            let route = ctx.resolve_policy(meta).await;
            let policy_name = route.policy.clone();
            let mut connection = ctx
                .start_connection(
                    &conn_log,
                    peer.to_string(),
                    host.clone(),
                    port,
                    policy_name.clone(),
                    "connect",
                )
                .await;
            let cid = connection.id();
            ctx.activity.bind(cid, connection.activity_marker());
            conn_log
                .record_http_request(cid, method.clone(), target.clone())
                .await;
            record_data_plane_request(&engine, &conn_log, cid, &route, &host).await;
            if let Some(policy) = crate::runtime::reject::RejectPolicy::from_name(&policy_name) {
                record_data_plane_fallback_chain(&policy_name);
                info!(%peer, %host, port, id = cid, "HTTP CONNECT");
                finish_connect_reject(&mut client, &ctx, &host, policy).await;
                conn_log
                    .finish(cid, false, Some(format!("rejected by {policy}")))
                    .await;
                return Ok(());
            }
            let intercept = ctx.http_inspect.mitm_enabled()
                && (ctx
                    .http_inspect
                    .should_mitm_intercept(peer.ip(), &host, port)
                    || ctx.http_capture.auto_mitm_enabled_for(&host).await);
            if intercept {
                info!(%peer, %host, port, id = cid, "HTTP CONNECT MITM");
                // Only a TLS client can complete the interception handshake.
                conn_log.set_protocol(cid, "HTTPS").await;
                // Boxed so that only intercepted connections pay for it.
                let result = connection
                    .run(Box::pin(mitm_connect_session(
                        &ctx,
                        &engine,
                        &mut client,
                        peer,
                        &host,
                        port,
                    )))
                    .await;
                let killed = connection.kill_requested();
                conn_log
                    .finish(
                        cid,
                        result.is_ok(),
                        result.as_ref().err().map(format_error_chain),
                    )
                    .await;
                if !killed {
                    result?;
                }
                return Ok(());
            }
            match connection
                .run(engine.dial_with_resolution(
                    &policy_name,
                    &host,
                    port,
                    route.resolved_addresses,
                    Some(Arc::clone(&ctx.dns)),
                    route.proxy_target,
                ))
                .await
            {
                Ok(remote) => {
                    let resolved = outbound_route_snapshot(&remote);
                    log_outbound_connected(&engine, &conn_log, cid, resolved).await;
                    info!(%peer, %host, port, id = cid, "HTTP CONNECT");
                    let remote = ActivityStream::remote(remote, ctx.activity.clone());
                    let result = connection
                        .run(async {
                            client
                                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                                .await?;
                            client.flush().await?;
                            // Once the handshake is complete, non-recording read-ahead
                            // is an identity prefix, not an HTTP inspection adapter.
                            let observers = RelayObservers::record(&conn_log, cid, true);
                            #[cfg(target_os = "linux")]
                            let client = match client.into_relay_prefix() {
                                Ok(client) => {
                                    return relay_observing(client, remote, observers).await;
                                }
                                Err(client) => client,
                            };
                            relay_observing(client, remote, observers).await
                        })
                        .await;
                    let killed = connection.kill_requested();
                    conn_log
                        .finish(
                            cid,
                            result.is_ok(),
                            result.as_ref().err().map(format_error_chain),
                        )
                        .await;
                    if !killed {
                        result?;
                    }
                }
                Err(error) if connection.kill_requested() => {
                    record_data_plane_fallback_chain(&policy_name);
                    conn_log
                        .finish(cid, false, Some(format_error_chain(&error)))
                        .await;
                }
                Err(error) => {
                    record_data_plane_fallback_chain(&policy_name);
                    if let Some(policy) = crate::runtime::reject::policy_from_error(&error) {
                        finish_connect_reject(&mut client, &ctx, &host, policy).await;
                        conn_log
                            .finish(cid, false, Some(format_error_chain(&error)))
                            .await;
                        return Ok(());
                    }
                    let detail = format_error_chain(&error);
                    warn!(error = %detail, %policy_name, id = cid, "CONNECT dial failed");
                    write_error_response(
                        &mut client,
                        502,
                        "Bad Gateway",
                        ctx.general.show_error_page,
                        &host,
                        &policy_name,
                        &detail,
                    )
                    .await?;
                    conn_log.finish(cid, false, Some(detail)).await;
                }
            }
            return Ok(());
        }

        if version == "HTTP/1.0" && headers.body == RequestBodyKind::Chunked {
            write_empty_response(&mut client, 400, "Bad Request").await?;
            return Ok(());
        }
        if headers.upgrade_requested && version != "HTTP/1.1" {
            write_empty_response(&mut client, 400, "Bad Request").await?;
            return Ok(());
        }

        let (host, port, path) = match parse_absolute_url(&target, headers.upgrade_requested) {
            Ok(parts) => parts,
            Err(e) => {
                warn!(%peer, error = %e, "invalid absolute HTTP target");
                write_empty_response(&mut client, 400, "Bad Request").await?;
                return Ok(());
            }
        };
        if write_map_local_response(
            &ctx,
            &mut client,
            &method,
            &headers,
            &target,
            MapLocalRequestBody {
                original: original_request_body,
                original_consumed: original_request_body_consumed,
                rewritten: request_body.as_deref(),
            },
        )
        .await?
        {
            return Ok(());
        }
        let mut meta = base_meta(
            peer,
            ctx.in_port,
            &host,
            port,
            if port == 443 { "HTTPS" } else { "HTTP" },
        );
        meta.url = Some(target.clone());
        meta.user_agent = headers.first_value("user-agent").map(str::to_string);
        meta.http_host = headers
            .first_value("host")
            .and_then(|value| split_host_port(value, port).ok())
            .map(|(host, _)| host);
        let route = ctx.resolve_policy(meta).await;
        let policy_name = route.policy.clone();
        let mut connection = ctx
            .start_connection(
                &conn_log,
                peer.to_string(),
                host.clone(),
                port,
                policy_name.clone(),
                "http",
            )
            .await;
        let cid = connection.id();
        ctx.activity.bind(cid, connection.activity_marker());
        conn_log
            .record_http_request(cid, method.clone(), target.clone())
            .await;
        let capture_store = conn_log.http_capture();
        let capture_id = capture_store
            .begin(crate::runtime::http_capture::HttpCaptureBegin {
                capture_session: route.always_capture.clone(),
                connection_id: Some(cid),
                method: method.clone(),
                url: target.clone(),
                request_headers: capture_headers(&headers.fields),
                policy: Some(policy_name.clone()),
                process: route.process.clone(),
                client: route.client.clone(),
                modified: exchange_modified(),
            })
            .await;
        record_data_plane_request(&engine, &conn_log, cid, &route, &host).await;
        if let Some(policy) = crate::runtime::reject::RejectPolicy::from_name(&policy_name) {
            record_data_plane_fallback_chain(&policy_name);
            info!(%peer, %method, %host, port, id = cid, "HTTP request");
            if let Some(response) =
                finish_http_reject(&mut client, &ctx, &host, &policy_name, policy).await?
            {
                complete_generated_capture(capture_id, &capture_store, &response).await;
            } else if let Some(id) = capture_id {
                capture_store.fail(id, "dropped by policy").await;
            }
            conn_log
                .finish(cid, false, Some(format!("rejected by {policy}")))
                .await;
            return Ok(());
        }
        let keep_alive = match connection
            .run(engine.dial_http_with_resolution(
                &policy_name,
                &host,
                port,
                route.resolved_addresses,
                Some(Arc::clone(&ctx.dns)),
                route.proxy_target,
            ))
            .await
        {
            Ok(dial) => {
                let resolved = outbound_route_snapshot(&dial.stream);
                log_outbound_connected(&engine, &conn_log, cid, resolved).await;
                info!(%peer, %method, %host, port, id = cid, "HTTP request");
                let mut remote = BufferedStream::new(
                    ActivityStream::remote(dial.stream, ctx.activity.clone()),
                    &[],
                );
                let out = match dial.forward {
                    Some(forward) => {
                        let proxy_target = forward
                            .proxy_target
                            .as_ref()
                            .map(|proxy_target| absolute_target_with_host(&target, proxy_target))
                            .transpose()?
                            .unwrap_or_else(|| target.clone());
                        build_proxy_request_head(
                            &method,
                            &proxy_target,
                            &version,
                            &host,
                            port,
                            &headers,
                            &forward,
                        )
                    }
                    None => build_origin_request_head(
                        &method, &path, &version, &host, port, &headers, false,
                    ),
                };
                let response: Result<HttpResponseOutcome> = connection
                    .run(async {
                        remote.write_all(out.as_bytes()).await?;
                        if headers.expect_continue && headers.body.has_body() {
                            client.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
                            client.flush().await?;
                        }
                        write_or_forward_request_body(
                            &mut client,
                            &mut remote,
                            &headers,
                            original_request_body,
                            original_request_body_consumed,
                            request_body.as_deref(),
                            capture_id.map(|id| (Arc::clone(&capture_store), id)),
                        )
                        .await?;
                        forward_http_response(
                            &mut remote,
                            &mut client,
                            &method,
                            &version,
                            &headers,
                            ForwardResponseOptions {
                                request_url: Some(target.as_str()),
                                ctx: Some(&ctx),
                                preserve_origin: false,
                                capture: capture_id.map(|id| (Arc::clone(&capture_store), id)),
                            },
                        )
                        .await
                    })
                    .await;
                match response {
                    Ok(HttpResponseOutcome::Upgrade) => {
                        let result = connection.run(relay(client, remote)).await;
                        let killed = connection.kill_requested();
                        conn_log
                            .finish(
                                cid,
                                result.is_ok(),
                                result.as_ref().err().map(format_error_chain),
                            )
                            .await;
                        if !killed {
                            result?;
                        }
                        return Ok(());
                    }
                    Ok(HttpResponseOutcome::Complete {
                        downstream_keep_alive,
                        ..
                    }) => {
                        let _ = remote.shutdown().await;
                        conn_log.finish(cid, true, None).await;
                        downstream_keep_alive
                    }
                    Err(error) => {
                        let _ = remote.shutdown().await;
                        if let Some(id) = capture_id {
                            capture_store.fail(id, format_error_chain(&error)).await;
                        }
                        let killed = connection.kill_requested();
                        conn_log
                            .finish(cid, false, Some(format_error_chain(&error)))
                            .await;
                        if killed {
                            return Ok(());
                        }
                        return Err(error);
                    }
                }
            }
            Err(error) if connection.kill_requested() => {
                record_data_plane_fallback_chain(&policy_name);
                if let Some(id) = capture_id {
                    capture_store.fail(id, format_error_chain(&error)).await;
                }
                conn_log
                    .finish(cid, false, Some(format_error_chain(&error)))
                    .await;
                return Ok(());
            }
            Err(error) => {
                record_data_plane_fallback_chain(&policy_name);
                if let Some(policy) = crate::runtime::reject::policy_from_error(&error) {
                    if let Some(response) =
                        finish_http_reject(&mut client, &ctx, &host, &policy_name, policy).await?
                    {
                        complete_generated_capture(capture_id, &capture_store, &response).await;
                    } else if let Some(id) = capture_id {
                        capture_store.fail(id, format_error_chain(&error)).await;
                    }
                    conn_log
                        .finish(cid, false, Some(format_error_chain(&error)))
                        .await;
                    return Ok(());
                }
                let detail = format_error_chain(&error);
                warn!(error = %detail, %policy_name, id = cid, "HTTP dial failed");
                let response = write_error_response(
                    &mut client,
                    502,
                    "Bad Gateway",
                    ctx.general.show_error_page,
                    &host,
                    &policy_name,
                    &detail,
                )
                .await?;
                complete_generated_capture(capture_id, &capture_store, &response).await;
                conn_log.finish(cid, false, Some(detail)).await;
                return Ok(());
            }
        };
        ctx.activity.clear_binding();
        if !keep_alive {
            return Ok(());
        }
    }
}

pub use mitm::run_inspect_session;
use mitm::*;
use rewrite::*;
pub(crate) use wire::accepts_request_head;
use wire::*;

#[cfg(test)]
mod tests;
