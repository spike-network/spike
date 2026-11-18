//! HTTP proxy (CONNECT + absolute-form requests).

mod first_chunk;
#[cfg(test)]
mod h2_tests;
mod origin_pool;
#[cfg(all(target_os = "linux", feature = "bench-internals"))]
pub(super) mod relay_bench;
#[cfg(target_os = "linux")]
mod splice;

use crate::runtime::ProxyAuth;
use crate::runtime::group::{HttpForwardMetadata, PolicyEngine};
use crate::runtime::http_inspect::{BodyDirection, InspectAction, UrlRewriteOutcome};
use crate::runtime::inbound::{
    ActivityStream, InboundCtx, base_meta, log_outbound_connected, outbound_route_snapshot,
    record_data_plane_fallback_chain, record_data_plane_request,
};
use crate::runtime::outbound::ResolvedAddresses;
use crate::runtime::reject::{RejectDecision, RejectPolicy};
use crate::runtime::script::ScriptKind;
use crate::runtime::stats::{ConnectionLog, format_error_chain};
use crate::runtime::stream::AnyStream;
use anyhow::{Context, Result, bail};
use bytes::Bytes;
#[cfg(target_os = "linux")]
use first_chunk::FirstChunk;
pub(crate) use first_chunk::RelayObservers;
use futures_util::{StreamExt, stream};
use http_body_util::{BodyExt, Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::body::Frame;
use origin_pool::MitmOriginPool;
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
            ResolvedAddresses::Deferred(resolver) => Self::Deferred(Arc::as_ptr(resolver) as usize),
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

struct BufferedStream<S> {
    inner: S,
    buffered: Vec<u8>,
    /// Raw bytes consumed while recording, so a body can be pushed back.
    recorded: Option<Vec<u8>>,
}

impl<S> BufferedStream<S> {
    fn new(inner: S, buffered: &[u8]) -> Self {
        Self {
            inner,
            buffered: buffered.to_vec(),
            recorded: None,
        }
    }

    fn start_recording(&mut self) {
        self.recorded = Some(Vec::new());
    }

    fn stop_recording(&mut self) -> Vec<u8> {
        self.recorded.take().unwrap_or_default()
    }

    #[cfg(target_os = "linux")]
    fn into_relay_prefix(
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
        loop {
            if let Some(header_end) = find_header_end(&self.buffered) {
                return Ok(Some(self.buffered.drain(..header_end).collect()));
            }
            if self.buffered.len() >= MAX_HTTP_HEADER_BYTES {
                bail!("HTTP headers too large");
            }
            let mut bytes = [0u8; 4096];
            let read = self.inner.read(&mut bytes).await?;
            if read == 0 {
                if self.buffered.is_empty() {
                    return Ok(None);
                }
                bail!("peer closed before HTTP headers complete");
            }
            self.buffered.extend_from_slice(&bytes[..read]);
            if self.buffered.len() > MAX_HTTP_HEADER_BYTES {
                bail!("HTTP headers too large");
            }
        }
    }

    async fn read_crlf_line(&mut self, max_len: usize) -> Result<Vec<u8>>
    where
        S: AsyncRead + Unpin,
    {
        loop {
            if let Some(line_end) = self
                .buffered
                .windows(2)
                .position(|window| window == b"\r\n")
            {
                if line_end > max_len {
                    bail!("HTTP body line too large");
                }
                let mut line = self.consume_buffered(line_end + 2);
                line.truncate(line_end);
                return Ok(line);
            }
            if self.buffered.len() >= max_len.saturating_add(2) {
                bail!("HTTP body line too large");
            }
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
            let bytes = self.consume_buffered(read);
            buffer.put_slice(&bytes);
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
    with_exchange_scope(serve_http_requests(
        client, peer, first, ctx, engine, conn_log,
    ))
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
            let (host, port) = split_host_port(&target, 443)?;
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
                    .mitm
                    .as_ref()
                    .is_some_and(|mitm| mitm.should_intercept(peer.ip(), &host, port))
                    || ctx.http_capture.auto_mitm_enabled_for(&host).await);
            if intercept {
                info!(%peer, %host, port, id = cid, "HTTP CONNECT MITM");
                // Only a TLS client can complete the interception handshake.
                conn_log.set_protocol(cid, "HTTPS").await;
                let result = connection
                    .run(mitm_connect_session(
                        &ctx,
                        &engine,
                        &mut client,
                        peer,
                        &host,
                        port,
                    ))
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

#[derive(Debug, Clone)]
struct HeaderField {
    name: String,
    value: String,
}

fn capture_headers(fields: &[HeaderField]) -> Vec<crate::runtime::ControlHttpCaptureHeader> {
    fields
        .iter()
        .map(|field| crate::runtime::ControlHttpCaptureHeader {
            name: field.name.clone(),
            value: field.value.clone(),
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestBodyKind {
    None,
    ContentLength(u64),
    Chunked,
}

impl RequestBodyKind {
    fn has_body(self) -> bool {
        !matches!(self, Self::None | Self::ContentLength(0))
    }
}

#[derive(Debug, Clone)]
struct ParsedRequestHeaders {
    fields: Vec<HeaderField>,
    body: RequestBodyKind,
    expect_continue: bool,
    upgrade_requested: bool,
    upgrade_protocols: Vec<String>,
    connection_tokens: HashSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseBodyKind {
    None,
    ContentLength(u64),
    Chunked,
    UntilEof,
}

#[derive(Debug, Clone)]
struct ParsedResponseHead {
    status_line: String,
    status: u16,
    fields: Vec<HeaderField>,
    body: ResponseBodyKind,
    upgrade_protocols: Vec<String>,
    connection_tokens: HashSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpResponseOutcome {
    Complete {
        downstream_keep_alive: bool,
        origin_keep_alive: bool,
    },
    Upgrade,
}

#[derive(Clone, Default)]
struct ForwardResponseOptions<'a> {
    request_url: Option<&'a str>,
    ctx: Option<&'a InboundCtx>,
    preserve_origin: bool,
    capture: Option<(Arc<crate::runtime::http_capture::HttpCaptureStore>, u64)>,
}

impl ParsedRequestHeaders {
    fn first_value(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|field| field.name.eq_ignore_ascii_case(name))
            .map(|field| field.value.as_str())
    }

    fn pairs(&self) -> Vec<(String, String)> {
        self.fields
            .iter()
            .map(|field| (field.name.clone(), field.value.clone()))
            .collect()
    }

    fn set_pairs(&mut self, pairs: Vec<(String, String)>) {
        self.fields = pairs
            .into_iter()
            .map(|(name, value)| HeaderField { name, value })
            .collect();
    }

    fn set_content_length(&mut self, length: u64) {
        self.body = RequestBodyKind::ContentLength(length);
        self.fields.retain(|field| {
            !field.name.eq_ignore_ascii_case("content-length")
                && !field.name.eq_ignore_ascii_case("transfer-encoding")
        });
        self.fields.push(HeaderField {
            name: "Content-Length".into(),
            value: length.to_string(),
        });
    }

    fn set_or_replace_host(&mut self, host: &str, port: u16, implicit_port: u16) {
        let value = if port == implicit_port {
            host.to_string()
        } else if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        if let Some(field) = self
            .fields
            .iter_mut()
            .find(|field| field.name.eq_ignore_ascii_case("host"))
        {
            field.value = value;
        } else {
            self.fields.push(HeaderField {
                name: "Host".into(),
                value,
            });
        }
    }
}

fn request_allows_persistence(version: &str, headers: &ParsedRequestHeaders) -> bool {
    if headers.connection_tokens.contains("close") {
        return false;
    }
    version == "HTTP/1.1" || headers.connection_tokens.contains("keep-alive")
}

fn response_allows_persistence(response: &ParsedResponseHead) -> bool {
    if response.connection_tokens.contains("close") {
        return false;
    }
    response.status_line.starts_with("HTTP/1.1 ")
        || response.connection_tokens.contains("keep-alive")
}

fn parse_response_head(bytes: &[u8], request_method: &str) -> Result<ParsedResponseHead> {
    let text = std::str::from_utf8(bytes).context("HTTP response headers not utf-8")?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().context("missing HTTP response status line")?;
    let mut status_parts = status_line.splitn(3, ' ');
    let version = status_parts.next().unwrap_or("");
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        bail!("unsupported HTTP response version `{version}`");
    }
    let status_text = status_parts
        .next()
        .context("missing HTTP response status")?;
    if status_text.len() != 3 || !status_text.bytes().all(|byte| byte.is_ascii_digit()) {
        bail!("invalid HTTP response status");
    }
    let status = status_text
        .parse::<u16>()
        .context("invalid HTTP response status")?;
    if !(100..=999).contains(&status) {
        bail!("invalid HTTP response status");
    }

    let header_lines: Vec<&str> = lines.collect();
    if header_lines.len() > 256 {
        bail!("too many HTTP response headers");
    }
    let fields = parse_header_fields(&header_lines)?;

    let content_lengths: Vec<&str> = fields
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("content-length"))
        .map(|field| field.value.as_str())
        .collect();
    if content_lengths.len() > 1 {
        bail!("multiple response Content-Length headers are not accepted");
    }
    let content_length = content_lengths
        .first()
        .map(|raw| {
            if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
                bail!("invalid response Content-Length");
            }
            raw.parse::<u64>()
                .context("response Content-Length out of range")
        })
        .transpose()?;
    let transfer_encodings: Vec<&str> = fields
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("transfer-encoding"))
        .map(|field| field.value.as_str())
        .collect();
    if transfer_encodings.len() > 1 {
        bail!("multiple response Transfer-Encoding headers are not accepted");
    }
    let chunked = match transfer_encodings.first() {
        Some(value) if value.eq_ignore_ascii_case("chunked") => true,
        Some(_) => bail!("unsupported response Transfer-Encoding"),
        None => false,
    };
    if content_length.is_some() && chunked {
        bail!("response Content-Length and Transfer-Encoding cannot be combined");
    }

    let mut connection_tokens = HashSet::new();
    for field in fields.iter().filter(|field| {
        field.name.eq_ignore_ascii_case("connection")
            || field.name.eq_ignore_ascii_case("proxy-connection")
    }) {
        for token in field.value.split(',') {
            let token = token.trim();
            if !is_http_token(token) {
                bail!("invalid response Connection header token");
            }
            connection_tokens.insert(token.to_ascii_lowercase());
        }
    }

    let body = if response_has_no_body(request_method, status) {
        ResponseBodyKind::None
    } else if chunked {
        ResponseBodyKind::Chunked
    } else if let Some(length) = content_length {
        ResponseBodyKind::ContentLength(length)
    } else {
        ResponseBodyKind::UntilEof
    };
    let upgrade_protocols = if status == 101 {
        parse_upgrade_protocols(&fields)?
    } else {
        Vec::new()
    };
    Ok(ParsedResponseHead {
        status_line: status_line.to_string(),
        status,
        fields,
        body,
        upgrade_protocols,
        connection_tokens,
    })
}

fn parse_upgrade_protocols(fields: &[HeaderField]) -> Result<Vec<String>> {
    let mut protocols = Vec::new();
    for field in fields
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("upgrade"))
    {
        for value in field.value.split(',') {
            let value = value.trim();
            let valid = value.split_once('/').map_or_else(
                || is_http_token(value),
                |(name, version)| {
                    is_http_token(name) && is_http_token(version) && !version.contains('/')
                },
            );
            if !valid {
                bail!("invalid Upgrade protocol");
            }
            protocols.push(value.to_string());
        }
    }
    Ok(protocols)
}

fn validate_upgrade_response(
    response: &ParsedResponseHead,
    request: &ParsedRequestHeaders,
) -> Result<()> {
    if !request.upgrade_requested {
        bail!("unexpected HTTP 101 response");
    }
    if !response.connection_tokens.contains("upgrade") {
        bail!("HTTP 101 response is missing `Connection: Upgrade`");
    }
    let [selected] = response.upgrade_protocols.as_slice() else {
        bail!("HTTP 101 response must select exactly one Upgrade protocol");
    };
    if !request
        .upgrade_protocols
        .iter()
        .any(|offered| offered.eq_ignore_ascii_case(selected))
    {
        bail!("HTTP 101 response selected an unoffered Upgrade protocol");
    }
    Ok(())
}

fn build_downstream_response_head(
    response: &ParsedResponseHead,
    keep_alive: Option<bool>,
) -> String {
    let mut head = format!("{}\r\n", response.status_line);
    for field in &response.fields {
        let name = field.name.to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "connection" | "proxy-connection" | "keep-alive" | "upgrade"
        ) || response.connection_tokens.contains(&name)
        {
            continue;
        }
        head.push_str(&field.name);
        head.push_str(": ");
        head.push_str(&field.value);
        head.push_str("\r\n");
    }
    match keep_alive {
        Some(true) => head.push_str("Connection: keep-alive\r\n"),
        Some(false) => head.push_str("Connection: close\r\n"),
        None => {}
    }
    head.push_str("\r\n");
    head
}

fn build_downstream_upgrade_head(response: &ParsedResponseHead) -> String {
    let mut head = format!("{}\r\n", response.status_line);
    for field in &response.fields {
        let name = field.name.to_ascii_lowercase();
        if name == "upgrade" {
            head.push_str(&field.name);
            head.push_str(": ");
            head.push_str(&field.value);
            head.push_str("\r\n");
            continue;
        }
        if matches!(
            name.as_str(),
            "connection"
                | "proxy-connection"
                | "keep-alive"
                | "content-length"
                | "transfer-encoding"
        ) || response.connection_tokens.contains(&name)
        {
            continue;
        }
        head.push_str(&field.name);
        head.push_str(": ");
        head.push_str(&field.value);
        head.push_str("\r\n");
    }
    head.push_str("Connection: Upgrade\r\n\r\n");
    head
}

fn response_has_no_body(method: &str, status: u16) -> bool {
    method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || matches!(status, 204 | 304)
}

async fn forward_http_response<R, S>(
    remote: &mut BufferedStream<R>,
    client: &mut BufferedStream<S>,
    request_method: &str,
    request_version: &str,
    request_headers: &ParsedRequestHeaders,
    options: ForwardResponseOptions<'_>,
) -> Result<HttpResponseOutcome>
where
    R: AsyncRead + Unpin,
    S: AsyncWrite + Unpin,
{
    let request_url = options.request_url;
    let ctx = options.ctx;
    let mut informational = 0usize;
    loop {
        let response_bytes = remote
            .read_header_block()
            .await?
            .context("remote closed before HTTP response headers")?;
        let mut response = parse_response_head(&response_bytes, request_method)?;
        if (100..200).contains(&response.status) && response.status != 101 {
            informational += 1;
            if informational > 16 {
                bail!("too many informational HTTP responses");
            }
            client
                .write_all(build_downstream_response_head(&response, None).as_bytes())
                .await?;
            client.flush().await?;
            continue;
        }
        apply_response_rewrites(ctx, request_url.unwrap_or(""), &mut response)?;
        let response_script = ctx.and_then(|ctx| {
            matching_http_script(ctx, ScriptKind::HttpResponse, request_url.unwrap_or(""))
        });
        let response_script_needs_body = response_script
            .as_ref()
            .is_some_and(|script| script.requires_body);
        if response_script.is_some() && !response_script_needs_body {
            let _ = apply_response_script(
                ctx,
                request_url.unwrap_or(""),
                &mut response,
                Vec::new(),
                &mut Vec::new(),
            )
            .await?;
        }
        let (buffered, mut chunked_prefix) = match take_rewritten_response_body(
            ctx,
            request_url.unwrap_or(""),
            remote,
            &mut response,
        )
        .await?
        {
            Some(BufferedResponseBody::Inspectable(body, trailers)) => {
                (Some((body, trailers, true)), None)
            }
            Some(BufferedResponseBody::Passthrough(body, trailers)) => {
                (Some((body, trailers, false)), None)
            }
            Some(BufferedResponseBody::Overflow { prefix, next_chunk }) => {
                (None, Some((prefix, next_chunk)))
            }
            None => (None, None),
        };
        if let Some((rewritten, mut trailers, inspectable)) = buffered {
            let rewritten = if inspectable && response_script_needs_body {
                apply_response_script(
                    ctx,
                    request_url.unwrap_or(""),
                    &mut response,
                    rewritten,
                    &mut trailers,
                )
                .await?
            } else {
                rewritten
            };
            let self_delimited = true;
            let downstream_keep_alive =
                request_allows_persistence(request_version, request_headers) && self_delimited;
            let origin_keep_alive =
                options.preserve_origin && self_delimited && response_allows_persistence(&response);
            // Trailers need chunked framing, which HTTP/1.0 clients cannot read.
            let send_trailers = !trailers.is_empty() && request_version == "HTTP/1.1";
            if send_trailers {
                response.set_chunked();
            }
            complete_captured_response(options.capture.as_ref(), &response).await;
            client
                .write_all(
                    build_downstream_response_head(&response, Some(downstream_keep_alive))
                        .as_bytes(),
                )
                .await?;
            if send_trailers {
                if !rewritten.is_empty() {
                    client
                        .write_all(format!("{:x}\r\n", rewritten.len()).as_bytes())
                        .await?;
                    client.write_all(&rewritten).await?;
                    client.write_all(b"\r\n").await?;
                }
                client.write_all(b"0\r\n").await?;
                client
                    .write_all(serialize_trailers(&trailers).as_bytes())
                    .await?;
                capture_response_trailers(options.capture.as_ref(), &trailers).await;
            } else {
                client.write_all(&rewritten).await?;
            }
            client.flush().await?;
            if let Some((capture, id)) = options.capture.as_ref() {
                let budget = capture.body_budget().await;
                let stored = rewritten.len().min(budget);
                capture
                    .record_response_body(
                        *id,
                        &rewritten[..stored],
                        rewritten.len() as u64,
                        stored < rewritten.len(),
                    )
                    .await;
            }
            return Ok(HttpResponseOutcome::Complete {
                downstream_keep_alive,
                origin_keep_alive,
            });
        }
        if response.status == 101 {
            validate_upgrade_response(&response, request_headers)?;
            complete_captured_response(options.capture.as_ref(), &response).await;
            client
                .write_all(build_downstream_upgrade_head(&response).as_bytes())
                .await?;
            client.flush().await?;
            return Ok(HttpResponseOutcome::Upgrade);
        }

        let self_delimited = response.body != ResponseBodyKind::UntilEof;
        let downstream_keep_alive =
            request_allows_persistence(request_version, request_headers) && self_delimited;
        let origin_keep_alive =
            options.preserve_origin && self_delimited && response_allows_persistence(&response);
        complete_captured_response(options.capture.as_ref(), &response).await;
        client
            .write_all(
                build_downstream_response_head(&response, Some(downstream_keep_alive)).as_bytes(),
            )
            .await?;
        let mut captured = match options.capture.as_ref() {
            Some((capture, id)) => capture.body_writer(*id, false).await,
            None => None,
        };
        match response.body {
            ResponseBodyKind::None => {}
            ResponseBodyKind::ContentLength(length) => {
                if let Some(captured) = captured.as_mut() {
                    forward_content_length_captured(remote, client, length, captured)
                        .await
                        .map_err(|error| {
                            anyhow::anyhow!(
                                "remote closed before response Content-Length body completed: {error:#}"
                            )
                        })?;
                } else {
                    let copied = tokio::io::copy(&mut (&mut *remote).take(length), client).await?;
                    if copied != length {
                        bail!("remote closed before response Content-Length body completed");
                    }
                }
            }
            ResponseBodyKind::Chunked => {
                let trailers = match chunked_prefix.take() {
                    Some((prefix, next_chunk)) => {
                        resume_chunked_body_captured(
                            remote,
                            client,
                            &prefix,
                            next_chunk,
                            captured.as_mut(),
                        )
                        .await?
                    }
                    None => {
                        forward_chunked_body_captured(remote, client, captured.as_mut()).await?
                    }
                };
                capture_response_trailers(options.capture.as_ref(), &trailers).await;
            }
            ResponseBodyKind::UntilEof => {
                if let Some(captured) = captured.as_mut() {
                    forward_until_eof_captured(remote, client, captured).await?;
                } else {
                    tokio::io::copy(remote, client).await?;
                }
            }
        }
        // The client may read the next response or keep the connection
        // open, so nothing else would push out bytes a TLS writer staged.
        client.flush().await?;
        record_captured_response_body(options.capture.clone(), captured).await;
        return Ok(HttpResponseOutcome::Complete {
            downstream_keep_alive,
            origin_keep_alive,
        });
    }
}

async fn capture_response_trailers(
    capture: Option<&(Arc<crate::runtime::http_capture::HttpCaptureStore>, u64)>,
    trailers: &[HeaderField],
) {
    if let Some((store, id)) = capture
        && !trailers.is_empty()
    {
        store
            .record_response_trailers(*id, capture_headers(trailers))
            .await;
    }
}

async fn complete_captured_response(
    capture: Option<&(Arc<crate::runtime::http_capture::HttpCaptureStore>, u64)>,
    response: &ParsedResponseHead,
) {
    if let Some((store, id)) = capture {
        store
            .complete(
                *id,
                response.status,
                capture_headers(&response.fields),
                exchange_modified(),
            )
            .await;
    }
}

async fn record_captured_response_body(
    _capture: Option<(Arc<crate::runtime::http_capture::HttpCaptureStore>, u64)>,
    captured: Option<crate::runtime::http_capture::HttpCaptureBodyWriter>,
) {
    if let Some(captured) = captured {
        captured.finish().await;
    }
}

/// Whether the HTTP engine can serve a sniffed transparent request: the
/// prefix holds a complete request head that parses and is not a tunnel.
pub(crate) fn accepts_request_head(prefix: &[u8]) -> bool {
    let Some(end) = prefix.windows(4).position(|window| window == b"\r\n\r\n") else {
        return false;
    };
    let Ok(head) = std::str::from_utf8(&prefix[..end]) else {
        return false;
    };
    let mut lines = head.split("\r\n");
    parse_request_line(lines.next().unwrap_or("")).is_ok_and(|(method, _, _)| {
        !method.eq_ignore_ascii_case("CONNECT")
            && parse_request_headers(&lines.collect::<Vec<_>>()).is_ok()
    })
}

fn parse_request_line(line: &str) -> Result<(String, String, String)> {
    let mut parts = line.split_whitespace();
    let method = parts.next().context("missing HTTP method")?;
    let target = parts.next().context("missing HTTP request target")?;
    let version = parts.next().context("missing HTTP version")?;
    if parts.next().is_some() {
        bail!("too many fields in HTTP request line");
    }
    if !is_http_token(method) {
        bail!("invalid HTTP method");
    }
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        bail!("unsupported HTTP version `{version}`");
    }
    Ok((method.to_string(), target.to_string(), version.to_string()))
}

fn parse_request_headers(lines: &[&str]) -> Result<ParsedRequestHeaders> {
    if lines.len() > 256 {
        bail!("too many HTTP headers");
    }
    let fields = parse_header_fields(lines)?;

    let content_lengths: Vec<&str> = fields
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("content-length"))
        .map(|field| field.value.as_str())
        .collect();
    if content_lengths.len() > 1 {
        bail!("multiple Content-Length headers are not accepted");
    }
    let content_length = content_lengths
        .first()
        .map(|raw| {
            if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
                bail!("invalid Content-Length");
            }
            raw.parse::<u64>().context("Content-Length out of range")
        })
        .transpose()?;

    let transfer_encodings: Vec<&str> = fields
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("transfer-encoding"))
        .map(|field| field.value.as_str())
        .collect();
    if transfer_encodings.len() > 1 {
        bail!("multiple Transfer-Encoding headers are not accepted");
    }
    let chunked = match transfer_encodings.first() {
        Some(value) if value.eq_ignore_ascii_case("chunked") => true,
        Some(_) => bail!("unsupported Transfer-Encoding"),
        None => false,
    };
    if content_length.is_some() && chunked {
        bail!("Content-Length and Transfer-Encoding cannot be combined");
    }
    let body = if chunked {
        RequestBodyKind::Chunked
    } else if let Some(length) = content_length {
        RequestBodyKind::ContentLength(length)
    } else {
        RequestBodyKind::None
    };

    if body != RequestBodyKind::Chunked
        && fields
            .iter()
            .any(|field| field.name.eq_ignore_ascii_case("trailer"))
    {
        bail!("Trailer requires chunked Transfer-Encoding");
    }

    let mut connection_tokens = HashSet::new();
    for field in fields.iter().filter(|field| {
        field.name.eq_ignore_ascii_case("connection")
            || field.name.eq_ignore_ascii_case("proxy-connection")
    }) {
        for token in field.value.split(',') {
            let token = token.trim();
            if !is_http_token(token) {
                bail!("invalid Connection header token");
            }
            connection_tokens.insert(token.to_ascii_lowercase());
        }
    }

    let expect_values: Vec<&str> = fields
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("expect"))
        .map(|field| field.value.as_str())
        .collect();
    if expect_values
        .iter()
        .any(|value| !value.eq_ignore_ascii_case("100-continue"))
    {
        bail!("unsupported Expect header");
    }
    let expect_continue = !expect_values.is_empty();
    let mut upgrade_protocols = parse_upgrade_protocols(&fields)?;
    // Upgrade only applies to the immediate connection, so a request missing
    // either half is an ordinary request; forwarding drops both hop headers.
    let upgrade_requested = connection_tokens.contains("upgrade") && !upgrade_protocols.is_empty();
    if !upgrade_requested {
        upgrade_protocols.clear();
    }

    Ok(ParsedRequestHeaders {
        fields,
        body,
        expect_continue,
        upgrade_requested,
        upgrade_protocols,
        connection_tokens,
    })
}

/// Parses a header block, joining obsolete folded continuation lines onto the
/// previous field with a single space. Heads are always re-serialized from
/// the parsed fields, so the fold never reaches the other side.
fn parse_header_fields(lines: &[&str]) -> Result<Vec<HeaderField>> {
    let mut fields: Vec<HeaderField> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            let field = fields
                .last_mut()
                .context("folded HTTP header continuation without a field")?;
            let continuation = line.trim_matches([' ', '\t']);
            check_header_value(continuation)?;
            if !continuation.is_empty() {
                if !field.value.is_empty() {
                    field.value.push(' ');
                }
                field.value.push_str(continuation);
            }
            continue;
        }
        fields.push(parse_header_field(line)?);
    }
    Ok(fields)
}

fn check_header_value(value: &str) -> Result<()> {
    if value
        .bytes()
        .any(|byte| (byte < b' ' && byte != b'\t') || byte == 0x7f)
    {
        bail!("invalid control byte in HTTP header value");
    }
    Ok(())
}

fn parse_header_field(line: &str) -> Result<HeaderField> {
    if line.starts_with([' ', '\t']) {
        bail!("obsolete folded HTTP header");
    }
    let (name, raw_value) = line.split_once(':').context("malformed HTTP header")?;
    if !is_http_token(name) {
        bail!("invalid HTTP header name");
    }
    let value = raw_value.trim().to_string();
    check_header_value(&value)?;
    Ok(HeaderField {
        name: name.to_string(),
        value,
    })
}

fn is_http_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn build_origin_request_head(
    method: &str,
    path: &str,
    version: &str,
    host: &str,
    port: u16,
    headers: &ParsedRequestHeaders,
    preserve_origin: bool,
) -> String {
    let mut out = format!("{method} {path} {version}\r\n");
    for field in &headers.fields {
        let name = field.name.to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "host"
                | "content-length"
                | "transfer-encoding"
                | "proxy-connection"
                | "proxy-authorization"
                | "connection"
                | "keep-alive"
                | "te"
                | "upgrade"
                | "expect"
        ) || headers.connection_tokens.contains(&name)
        {
            continue;
        }
        out.push_str(&field.name);
        out.push_str(": ");
        out.push_str(&field.value);
        out.push_str("\r\n");
    }
    out.push_str("Host: ");
    out.push_str(&host_header_value(host, port));
    out.push_str("\r\n");
    match headers.body {
        RequestBodyKind::None => {}
        RequestBodyKind::ContentLength(length) => {
            out.push_str(&format!("Content-Length: {length}\r\n"));
        }
        RequestBodyKind::Chunked => out.push_str("Transfer-Encoding: chunked\r\n"),
    }
    if headers.upgrade_requested {
        append_upgrade_request_headers(&mut out, headers);
    } else if preserve_origin {
        if version == "HTTP/1.0" {
            out.push_str("Connection: keep-alive\r\n");
        }
    } else {
        out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");
    out
}

fn append_upgrade_request_headers(out: &mut String, headers: &ParsedRequestHeaders) {
    for field in headers
        .fields
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("upgrade"))
    {
        out.push_str(&field.name);
        out.push_str(": ");
        out.push_str(&field.value);
        out.push_str("\r\n");
    }
    out.push_str("Connection: Upgrade\r\n");
}

fn build_proxy_request_head(
    method: &str,
    absolute_target: &str,
    version: &str,
    host: &str,
    port: u16,
    headers: &ParsedRequestHeaders,
    forward: &HttpForwardMetadata,
) -> String {
    let replacements: HashSet<String> = forward
        .headers
        .iter()
        .map(|header| header.name.to_ascii_lowercase())
        .collect();
    let mut out = format!("{method} {absolute_target} {version}\r\n");
    for field in &headers.fields {
        let name = field.name.to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "host"
                | "content-length"
                | "transfer-encoding"
                | "proxy-connection"
                | "proxy-authorization"
                | "connection"
                | "keep-alive"
                | "te"
                | "upgrade"
                | "expect"
        ) || headers.connection_tokens.contains(&name)
            || replacements.contains(&name)
        {
            continue;
        }
        out.push_str(&field.name);
        out.push_str(": ");
        out.push_str(&field.value);
        out.push_str("\r\n");
    }
    if !replacements.contains("host") {
        out.push_str("Host: ");
        out.push_str(&host_header_value(host, port));
        out.push_str("\r\n");
    }
    if !replacements.contains("content-length") && !replacements.contains("transfer-encoding") {
        match headers.body {
            RequestBodyKind::None => {}
            RequestBodyKind::ContentLength(length) => {
                out.push_str(&format!("Content-Length: {length}\r\n"));
            }
            RequestBodyKind::Chunked => out.push_str("Transfer-Encoding: chunked\r\n"),
        }
    }
    if !replacements.contains("proxy-authorization")
        && let (Some(username), Some(password)) =
            (forward.username.as_deref(), forward.password.as_deref())
    {
        let token =
            crate::runtime::outbound::base64_encode_basic(&format!("{username}:{password}"));
        out.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    for header in &forward.headers {
        if headers.upgrade_requested
            && matches!(
                header.name.to_ascii_lowercase().as_str(),
                "connection" | "proxy-connection" | "keep-alive" | "te" | "upgrade"
            )
        {
            continue;
        }
        out.push_str(&header.name);
        out.push_str(": ");
        out.push_str(&header.value);
        out.push_str("\r\n");
    }
    if headers.upgrade_requested {
        append_upgrade_request_headers(&mut out, headers);
    } else if !replacements.contains("connection") {
        out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");
    out
}

fn absolute_target_with_host(
    target: &str,
    proxy_target: &crate::runtime::dns::LocalProxyTarget,
) -> Result<String> {
    let mut url = reqwest::Url::parse(target).context("invalid absolute HTTP target")?;
    match proxy_target {
        crate::runtime::dns::LocalProxyTarget::Address(address) => url.set_ip_host(*address),
        crate::runtime::dns::LocalProxyTarget::Hostname(host) => {
            url.set_host(Some(host)).map_err(|_| ())
        }
    }
    .map_err(|_| anyhow::anyhow!("cannot replace absolute HTTP target host"))?;
    Ok(url.to_string())
}

fn host_header_value(host: &str, port: u16) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == 80 {
        host
    } else {
        format!("{host}:{port}")
    }
}

async fn forward_content_length<R, W>(client: &mut R, remote: &mut W, length: u64) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let copied = tokio::io::copy(&mut (&mut *client).take(length), remote).await?;
    if copied != length {
        bail!("client closed before Content-Length body completed");
    }
    Ok(())
}

async fn forward_content_length_captured<R, W>(
    client: &mut R,
    remote: &mut W,
    length: u64,
    capture: &mut crate::runtime::http_capture::HttpCaptureBodyWriter,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut remaining = length;
    let mut buffer = [0_u8; 16 * 1024];
    while remaining > 0 {
        let wanted = usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
        let read = client.read(&mut buffer[..wanted]).await?;
        if read == 0 {
            bail!("client closed before Content-Length body completed");
        }
        remote.write_all(&buffer[..read]).await?;
        capture.observe(&buffer[..read]).await;
        remaining = remaining.saturating_sub(read as u64);
    }
    Ok(())
}

async fn forward_until_eof_captured<R, W>(
    source: &mut R,
    destination: &mut W,
    capture: &mut crate::runtime::http_capture::HttpCaptureBodyWriter,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let read = source.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        destination.write_all(&buffer[..read]).await?;
        capture.observe(&buffer[..read]).await;
    }
}

async fn forward_chunked_body<S, W>(client: &mut BufferedStream<S>, remote: &mut W) -> Result<()>
where
    S: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    forward_chunked_body_captured(client, remote, None)
        .await
        .map(drop)
}

/// Forwards a chunked body and returns the trailer fields that ended it.
async fn forward_chunked_body_captured<S, W>(
    client: &mut BufferedStream<S>,
    remote: &mut W,
    mut capture: Option<&mut crate::runtime::http_capture::HttpCaptureBodyWriter>,
) -> Result<Vec<HeaderField>>
where
    S: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let size = read_chunk_size(client).await?;
        remote.write_all(format!("{size:x}\r\n").as_bytes()).await?;
        if size == 0 {
            let trailers = read_chunk_trailers(client).await?;
            remote
                .write_all(serialize_trailers(&trailers).as_bytes())
                .await?;
            return Ok(trailers);
        }
        forward_chunk_data(client, remote, size, capture.as_deref_mut()).await?;
        remote.write_all(b"\r\n").await?;
    }
}

const MAX_CHUNK_LINE: usize = 8 * 1024;

async fn read_chunk_size<S>(client: &mut BufferedStream<S>) -> Result<u64>
where
    S: AsyncRead + Unpin,
{
    let line = client.read_crlf_line(MAX_CHUNK_LINE).await?;
    let line_text = std::str::from_utf8(&line).context("chunk line is not UTF-8")?;
    let size_text = line_text
        .split_once(';')
        .map_or(line_text, |(size, _)| size);
    let size_text = size_text.trim();
    if size_text.is_empty() || !size_text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("invalid chunk size");
    }
    u64::from_str_radix(size_text, 16).context("chunk size out of range")
}

/// The trailer section after the last-chunk line, including the final CRLF.
fn serialize_trailers(trailers: &[HeaderField]) -> String {
    let mut text = String::new();
    for field in trailers {
        text.push_str(&field.name);
        text.push_str(": ");
        text.push_str(&field.value);
        text.push_str("\r\n");
    }
    text.push_str("\r\n");
    text
}

/// Checks a trailer field from the origin or a script: a valid field that does
/// not carry framing or routing information.
fn validated_trailer(name: String, value: String) -> Result<HeaderField> {
    if !is_http_token(&name) {
        bail!("invalid HTTP trailer name");
    }
    if matches!(
        name.to_ascii_lowercase().as_str(),
        "content-length" | "transfer-encoding" | "host" | "connection" | "proxy-connection"
    ) {
        bail!("prohibited chunk trailer `{name}`");
    }
    check_header_value(&value)?;
    Ok(HeaderField { name, value })
}

fn field_pairs(fields: &[HeaderField]) -> Vec<(String, String)> {
    fields
        .iter()
        .map(|field| (field.name.clone(), field.value.clone()))
        .collect()
}

/// Reads and validates the trailer fields after the last chunk.
async fn read_chunk_trailers<S>(client: &mut BufferedStream<S>) -> Result<Vec<HeaderField>>
where
    S: AsyncRead + Unpin,
{
    const MAX_TRAILER_BYTES: usize = 64 * 1024;
    const MAX_TRAILER_FIELDS: usize = 256;

    let mut trailers = Vec::new();
    let mut trailer_bytes = 0usize;
    loop {
        let trailer = client.read_crlf_line(MAX_CHUNK_LINE).await?;
        trailer_bytes = trailer_bytes.saturating_add(trailer.len() + 2);
        if trailer_bytes > MAX_TRAILER_BYTES {
            bail!("HTTP chunk trailers too large");
        }
        if trailer.is_empty() {
            return Ok(trailers);
        }
        if trailers.len() >= MAX_TRAILER_FIELDS {
            bail!("too many HTTP chunk trailers");
        }
        let trailer_text = std::str::from_utf8(&trailer).context("chunk trailer is not UTF-8")?;
        let field = parse_header_field(trailer_text)?;
        trailers.push(validated_trailer(field.name, field.value)?);
    }
}

/// Copies one chunk's data and consumes its CRLF terminator; the caller writes
/// the downstream terminator.
async fn forward_chunk_data<S, W>(
    client: &mut BufferedStream<S>,
    remote: &mut W,
    size: u64,
    mut capture: Option<&mut crate::runtime::http_capture::HttpCaptureBodyWriter>,
) -> Result<()>
where
    S: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut remaining = size;
    let mut buffer = [0_u8; 16 * 1024];
    while remaining > 0 {
        let wanted = usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
        let read = client.read(&mut buffer[..wanted]).await?;
        if read == 0 {
            bail!("client closed before chunk completed");
        }
        remote.write_all(&buffer[..read]).await?;
        if let Some(capture) = capture.as_deref_mut() {
            capture.observe(&buffer[..read]).await;
        }
        remaining = remaining.saturating_sub(read as u64);
    }
    read_chunk_terminator(client).await
}

async fn read_chunk_terminator<S>(client: &mut BufferedStream<S>) -> Result<()>
where
    S: AsyncRead + Unpin,
{
    let mut terminator = [0u8; 2];
    client.read_exact(&mut terminator).await?;
    if terminator != *b"\r\n" {
        bail!("invalid chunk terminator");
    }
    Ok(())
}

enum ChunkedBody {
    /// The body and its trailer fields.
    Complete(Vec<u8>, Vec<HeaderField>),
    /// The data read so far, and the size of the next chunk whose data is still unread.
    Overflow { prefix: Vec<u8>, next_chunk: u64 },
}

/// Reads a chunked body and its trailers into memory, unless it exceeds `limit`.
async fn read_chunked_body_limited<S>(
    client: &mut BufferedStream<S>,
    limit: usize,
) -> Result<ChunkedBody>
where
    S: AsyncRead + Unpin,
{
    let mut body = Vec::new();
    loop {
        let size = read_chunk_size(client).await?;
        if size == 0 {
            let trailers = read_chunk_trailers(client).await?;
            return Ok(ChunkedBody::Complete(body, trailers));
        }
        if (body.len() as u64).saturating_add(size) > limit as u64 {
            return Ok(ChunkedBody::Overflow {
                prefix: body,
                next_chunk: size,
            });
        }
        let start = body.len();
        body.resize(start + size as usize, 0);
        client.read_exact(&mut body[start..]).await?;
        read_chunk_terminator(client).await?;
    }
}

/// Forwards a chunked body whose first `prefix` bytes were already buffered.
async fn resume_chunked_body_captured<S, W>(
    client: &mut BufferedStream<S>,
    remote: &mut W,
    prefix: &[u8],
    next_chunk: u64,
    mut capture: Option<&mut crate::runtime::http_capture::HttpCaptureBodyWriter>,
) -> Result<Vec<HeaderField>>
where
    S: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if !prefix.is_empty() {
        remote
            .write_all(format!("{:x}\r\n", prefix.len()).as_bytes())
            .await?;
        remote.write_all(prefix).await?;
        remote.write_all(b"\r\n").await?;
        if let Some(capture) = capture.as_deref_mut() {
            capture.observe(prefix).await;
        }
    }
    remote
        .write_all(format!("{next_chunk:x}\r\n").as_bytes())
        .await?;
    forward_chunk_data(client, remote, next_chunk, capture.as_deref_mut()).await?;
    remote.write_all(b"\r\n").await?;
    forward_chunked_body_captured(client, remote, capture).await
}

async fn write_empty_response<S>(client: &mut S, status: u16, reason: &str) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let response =
        format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    client.write_all(response.as_bytes()).await?;
    Ok(())
}

async fn finish_connect_reject<S>(
    client: &mut S,
    ctx: &InboundCtx,
    host: &str,
    policy: RejectPolicy,
) where
    S: AsyncWrite + Unpin,
{
    match ctx.general.reject_tracker.decide(policy, host) {
        RejectDecision::Drop => crate::runtime::reject::hold_drop().await,
        RejectDecision::Respond(_) => {
            // REJECT-TINYGIF applies only to ordinary HTTP traffic. A CONNECT
            // tunnel is rejected at the HTTP proxy protocol layer.
            let _ = client
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    }
}

async fn finish_http_reject<S>(
    client: &mut S,
    ctx: &InboundCtx,
    host: &str,
    policy_name: &str,
    policy: RejectPolicy,
) -> Result<Option<GeneratedHttpResponse>>
where
    S: AsyncWrite + Unpin,
{
    match ctx.general.reject_tracker.decide(policy, host) {
        RejectDecision::Drop => {
            crate::runtime::reject::hold_drop().await;
            Ok(None)
        }
        RejectDecision::Respond(RejectPolicy::TinyGif | RejectPolicy::Image) => {
            write_content_response(client, "image/gif", TINY_TRANSPARENT_GIF)
                .await
                .map(Some)
        }
        RejectDecision::Respond(RejectPolicy::Dictionary) => {
            write_content_response(client, "application/json", b"{}")
                .await
                .map(Some)
        }
        RejectDecision::Respond(RejectPolicy::Array) => {
            write_content_response(client, "application/json", b"[]")
                .await
                .map(Some)
        }
        RejectDecision::Respond(RejectPolicy::Video | RejectPolicy::NoVideo) => {
            write_content_response(client, "video/mp4", &[])
                .await
                .map(Some)
        }
        RejectDecision::Respond(RejectPolicy::Reject | RejectPolicy::NoDrop) => {
            write_error_response(
                client,
                403,
                "Forbidden",
                ctx.general.show_error_page_for_reject,
                host,
                policy_name,
                "rejected by policy",
            )
            .await
            .map(Some)
        }
        RejectDecision::Respond(RejectPolicy::Drop) => unreachable!("DROP never responds"),
    }
}

const TINY_TRANSPARENT_GIF: &[u8] = b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff!\xf9\x04\x01\0\0\0\0,\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0;";

struct GeneratedHttpResponse {
    status: u16,
    headers: Vec<crate::runtime::ControlHttpCaptureHeader>,
    body: Vec<u8>,
}

async fn write_content_response<S>(
    client: &mut S,
    content_type: &str,
    body: &[u8],
) -> Result<GeneratedHttpResponse>
where
    S: AsyncWrite + Unpin,
{
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    client.write_all(head.as_bytes()).await?;
    client.write_all(body).await?;
    Ok(GeneratedHttpResponse {
        status: 200,
        headers: vec![
            crate::runtime::ControlHttpCaptureHeader {
                name: "Content-Type".into(),
                value: content_type.into(),
            },
            crate::runtime::ControlHttpCaptureHeader {
                name: "Content-Length".into(),
                value: body.len().to_string(),
            },
        ],
        body: body.to_vec(),
    })
}

fn proxy_basic_ok(headers: &[HeaderField], auth: &ProxyAuth) -> bool {
    let mut fields = headers
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("proxy-authorization"));
    let Some(field) = fields.next() else {
        return false;
    };
    if fields.next().is_some() {
        return false;
    }
    let Some((scheme, token)) = field.value.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return false;
    }
    let Some(decoded) = crate::runtime::auth::decode_basic_credentials(token.trim()) else {
        return false;
    };
    auth.verify_http(&decoded)
}

async fn write_error_response<S>(
    client: &mut S,
    status: u16,
    reason: &str,
    show_page: bool,
    host: &str,
    policy: &str,
    detail: &str,
) -> Result<GeneratedHttpResponse>
where
    S: AsyncWrite + Unpin,
{
    let (content_type, body) = if show_page {
        let title = if status == 403 {
            "Request rejected"
        } else {
            "Proxy error"
        };
        let host = escape_html(host);
        let policy = escape_html(policy);
        let detail = escape_html(detail);
        let body = format!(
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{title}</title></head>\
<body style=\"font-family:system-ui;padding:2rem\">\
<h1>{title}</h1>\
<p>Host <code>{host}</code> · policy <code>{policy}</code></p>\
<p style=\"color:#666\"><code>{detail}</code></p>\
<p style=\"color:#999\">spike</p></body></html>"
        );
        let resp = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        client.write_all(resp.as_bytes()).await?;
        (Some("text/html; charset=utf-8"), body.into_bytes())
    } else {
        let resp =
            format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        client.write_all(resp.as_bytes()).await?;
        (None, Vec::new())
    };
    let mut headers = vec![crate::runtime::ControlHttpCaptureHeader {
        name: "Content-Length".into(),
        value: body.len().to_string(),
    }];
    if let Some(content_type) = content_type {
        headers.insert(
            0,
            crate::runtime::ControlHttpCaptureHeader {
                name: "Content-Type".into(),
                value: content_type.into(),
            },
        );
    }
    Ok(GeneratedHttpResponse {
        status,
        headers,
        body,
    })
}

async fn complete_generated_capture(
    id: Option<u64>,
    store: &Arc<crate::runtime::http_capture::HttpCaptureStore>,
    response: &GeneratedHttpResponse,
) {
    let Some(id) = id else { return };
    store
        .complete(
            id,
            response.status,
            response.headers.clone(),
            exchange_modified(),
        )
        .await;
    if !response.body.is_empty() {
        let budget = store.body_budget().await;
        let stored = response.body.len().min(budget);
        store
            .record_response_body(
                id,
                &response.body[..stored],
                response.body.len() as u64,
                stored < response.body.len(),
            )
            .await;
    }
}

fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

/// Copy one direction until EOF, then signal EOF on the write side so the
/// peer observes a clean shutdown instead of hanging on an open connection.
const INITIAL_RELAY_BUFFER_SIZE: usize = 8 * 1024;
/// Bytes the splice relay peeks for first-chunk observers; enough for a banner line.
#[cfg(target_os = "linux")]
const FIRST_CHUNK_PEEK: usize = 512;
const MAX_RELAY_BUFFER_SIZE: usize = 32 * 1024;
const SNELL_HALF_CLOSE_GRACE: std::time::Duration = std::time::Duration::from_millis(25);

async fn copy_then_shutdown<R, W>(read: &mut R, write: &mut W) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // Keep idle and low-volume connections cheap, while allowing sustained
    // transfers to grow to the larger throughput-oriented buffer.
    let mut buf = vec![0u8; INITIAL_RELAY_BUFFER_SIZE];
    let mut unflushed = false;
    loop {
        let n = read_or_flush(read, write, &mut buf, &mut unflushed).await?;
        if n == 0 {
            break;
        }
        write
            .write_all(&buf[..n])
            .await
            .map_err(|error| relay_io_error("write", error))?;
        unflushed = true;
        if n == buf.len() && buf.len() < MAX_RELAY_BUFFER_SIZE {
            buf.resize((buf.len() * 2).min(MAX_RELAY_BUFFER_SIZE), 0);
        }
    }
    write
        .shutdown()
        .await
        .map_err(|error| relay_io_error("shutdown", error))
}

/// Read the next chunk, flushing `write` whenever the reader has nothing
/// ready. Writers such as TLS streams report bytes as written while they
/// still sit in a record buffer behind a full socket; without this flush
/// they would wait for the next chunk, which never comes while the peer
/// waits for a response.
async fn read_or_flush<R, W>(
    read: &mut R,
    write: &mut W,
    buf: &mut [u8],
    unflushed: &mut bool,
) -> std::io::Result<usize>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    std::future::poll_fn(|context| {
        let mut read_buf = ReadBuf::new(&mut *buf);
        match std::pin::Pin::new(&mut *read).poll_read(context, &mut read_buf) {
            std::task::Poll::Ready(Ok(())) => std::task::Poll::Ready(Ok(read_buf.filled().len())),
            std::task::Poll::Ready(Err(error)) => {
                std::task::Poll::Ready(Err(relay_io_error("read", error)))
            }
            std::task::Poll::Pending => {
                if *unflushed {
                    match std::pin::Pin::new(&mut *write).poll_flush(context) {
                        std::task::Poll::Ready(Ok(())) => *unflushed = false,
                        std::task::Poll::Ready(Err(error)) => {
                            return std::task::Poll::Ready(Err(relay_io_error("flush", error)));
                        }
                        std::task::Poll::Pending => {}
                    }
                }
                std::task::Poll::Pending
            }
        }
    })
    .await
}

fn relay_io_error(stage: &'static str, error: std::io::Error) -> std::io::Error {
    let kind = error.kind();
    std::io::Error::new(
        kind,
        RelayIoStageError {
            stage,
            source: error,
        },
    )
}

#[derive(Debug)]
struct RelayIoStageError {
    stage: &'static str,
    source: std::io::Error,
}

impl std::fmt::Display for RelayIoStageError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} failed: {}", self.stage, self.source)
    }
}

impl std::error::Error for RelayIoStageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

pub async fn relay<A, B>(a: A, b: B) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    relay_observing(a, b, RelayObservers::default()).await
}

/// [`relay`] that also shows the first chunk in each direction to `observers`.
pub(crate) async fn relay_observing<A, B>(a: A, b: B, observers: RelayObservers) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    #[cfg(target_os = "linux")]
    if let Some(pipes) = splice::prepare(&a, &b) {
        return finish_relay_tasks(splice::tasks(a, b, pipes, observers)).await;
    }
    relay_copy(a, b, observers).await
}

async fn relay_copy<A, B>(a: A, b: B, observers: RelayObservers) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Two independent tasks, one per direction. An outbound read can stay
    // pending until request bytes flow (e.g. a VMess/Hysteria2 response header
    // the server only sends after the first request data); each direction
    // makes progress on its own task while the other waits.
    let (a_read, mut a_write) = tokio::io::split(a);
    let mut a_read = first_chunk::ObserveFirst::new(a_read, observers.upload);
    let (b_read, mut b_write) = tokio::io::split(b);
    let mut b_read = first_chunk::ObserveFirst::new(b_read, observers.download);
    tracing::debug!("relay: spawning two copy tasks");
    let client_to_remote =
        tokio::spawn(async move { copy_then_shutdown(&mut a_read, &mut b_write).await });
    let remote_to_client =
        tokio::spawn(async move { copy_then_shutdown(&mut b_read, &mut a_write).await });
    finish_relay_tasks(RelayTasks {
        client_to_remote,
        remote_to_client,
    })
    .await
}

async fn finish_relay_tasks(mut tasks: RelayTasks) -> Result<()> {
    let first = tokio::select! {
        biased;
        result = &mut tasks.client_to_remote => FirstRelayTask::ClientToRemote(result),
        result = &mut tasks.remote_to_client => FirstRelayTask::RemoteToClient(result),
    };
    match first {
        FirstRelayTask::ClientToRemote(result) => {
            match finish_relay_task("client->remote", result, false) {
                Ok(RelayTaskCompletion::CleanEof) => {
                    let result = (&mut tasks.remote_to_client).await;
                    finish_relay_task("remote->client", result, true).map(|_| ())
                }
                Ok(RelayTaskCompletion::ExpectedDisconnect) => {
                    abort_relay_task(&mut tasks.remote_to_client).await;
                    Ok(())
                }
                Err(error) => {
                    abort_relay_task(&mut tasks.remote_to_client).await;
                    Err(error)
                }
            }
        }
        FirstRelayTask::RemoteToClient(result) => {
            let is_snell_reply_error = relay_task_has_snell_reply_error(&result);
            match finish_relay_task("remote->client", result, false) {
                Ok(RelayTaskCompletion::CleanEof) => {
                    let result = (&mut tasks.client_to_remote).await;
                    finish_relay_task("client->remote", result, false).map(|_| ())
                }
                Ok(RelayTaskCompletion::ExpectedDisconnect) => {
                    abort_relay_task(&mut tasks.client_to_remote).await;
                    Ok(())
                }
                Err(error) if is_snell_reply_error => {
                    finish_snell_reply_race(error, &mut tasks.client_to_remote).await
                }
                Err(error) => {
                    abort_relay_task(&mut tasks.client_to_remote).await;
                    Err(error)
                }
            }
        }
    }
}

enum FirstRelayTask {
    ClientToRemote(std::result::Result<std::io::Result<()>, tokio::task::JoinError>),
    RemoteToClient(std::result::Result<std::io::Result<()>, tokio::task::JoinError>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelayTaskCompletion {
    CleanEof,
    ExpectedDisconnect,
}

async fn abort_relay_task(task: &mut tokio::task::JoinHandle<std::io::Result<()>>) {
    task.abort();
    // Stream adapters return Pending instead of blocking inside a poll, so the
    // aborted task stops at its next scheduling point. Waiting for it means
    // the peer stream is dropped before the relay result is reported.
    let _ = task.await;
}

async fn finish_snell_reply_race(
    snell_error: anyhow::Error,
    client_to_remote: &mut tokio::task::JoinHandle<std::io::Result<()>>,
) -> Result<()> {
    let client_result =
        match tokio::time::timeout(SNELL_HALF_CLOSE_GRACE, &mut *client_to_remote).await {
            Ok(result) => result,
            Err(_) => {
                abort_relay_task(client_to_remote).await;
                return Err(snell_error);
            }
        };
    match finish_relay_task("client->remote", client_result, false) {
        Ok(RelayTaskCompletion::CleanEof) => Ok(()),
        Ok(RelayTaskCompletion::ExpectedDisconnect) => Err(snell_error),
        Err(client_error) => Err(client_error),
    }
}

fn relay_task_has_snell_reply_error(
    result: &std::result::Result<std::io::Result<()>, tokio::task::JoinError>,
) -> bool {
    matches!(result, Ok(Err(error)) if crate::runtime::outbound::snell::is_reply_error(error))
}

fn finish_relay_task(
    direction: &'static str,
    result: std::result::Result<std::io::Result<()>, tokio::task::JoinError>,
    peer_closed: bool,
) -> Result<RelayTaskCompletion> {
    let result = result.with_context(|| format!("relay {direction} task failed"))?;
    match result {
        Ok(()) => Ok(RelayTaskCompletion::CleanEof),
        Err(error) if is_expected_relay_close(&error) => {
            tracing::debug!(direction, error = %error, "relay peer closed");
            Ok(RelayTaskCompletion::ExpectedDisconnect)
        }
        Err(error) if peer_closed && crate::runtime::outbound::snell::is_reply_error(&error) => {
            tracing::debug!(direction, error = %error, "relay peer cancelled during Snell reply");
            Ok(RelayTaskCompletion::ExpectedDisconnect)
        }
        Err(error) => Err(error).with_context(|| format!("relay {direction} I/O failed")),
    }
}

fn is_expected_relay_close(error: &std::io::Error) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(source) = current {
        if let Some(io_error) = source.downcast_ref::<std::io::Error>() {
            if matches!(
                io_error.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::NotConnected
            ) {
                return true;
            }
            // Many peers (and middleboxes) drop TLS without a close_notify
            // alert. rustls surfaces that as UnexpectedEof with this text;
            // treat it as a normal peer hang-up, not a connection failure.
            if is_tls_abrupt_close(io_error) {
                return true;
            }
        }
        if is_tls_abrupt_close_message(&source.to_string()) {
            return true;
        }
        current = source.source();
    }
    false
}

fn is_tls_abrupt_close(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::UnexpectedEof
        && is_tls_abrupt_close_message(&error.to_string())
}

fn is_tls_abrupt_close_message(message: &str) -> bool {
    message.contains("close_notify") || message.contains("close notify")
}

struct RelayTasks {
    client_to_remote: tokio::task::JoinHandle<std::io::Result<()>>,
    remote_to_client: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Drop for RelayTasks {
    fn drop(&mut self) {
        self.client_to_remote.abort();
        self.remote_to_client.abort();
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn first_invalid_authority_character(target: &str) -> Option<(usize, char)> {
    target.char_indices().find(|&(_, character)| {
        !(character.is_ascii_alphanumeric()
            || matches!(
                character,
                '-' | '.'
                    | '_'
                    | '~'
                    | '!'
                    | '$'
                    | '&'
                    | '\''
                    | '('
                    | ')'
                    | '*'
                    | '+'
                    | ','
                    | ';'
                    | '='
                    | ':'
                    | '['
                    | ']'
                    | '%'
                    | '@'
            ))
    })
}

fn escaped_authority_for_log(target: &str) -> String {
    const MAX_LOGGED_CHARACTERS: usize = 256;

    let mut escaped = String::new();
    for (index, character) in target.chars().enumerate() {
        if index == MAX_LOGGED_CHARACTERS {
            escaped.push_str("...");
            break;
        }
        escaped.extend(character.escape_default());
    }
    escaped
}

fn split_host_port(target: &str, default_port: u16) -> Result<(String, u16)> {
    if target.contains('@') {
        bail!("userinfo is not allowed in an HTTP authority");
    }
    let authority: http::uri::Authority = target.parse().map_err(|error| {
        if let Some((offset, character)) = first_invalid_authority_character(target) {
            let escaped = character.escape_default().collect::<String>();
            let authority = escaped_authority_for_log(target);
            anyhow::anyhow!(
                "invalid HTTP authority `{authority}`: invalid character `{escaped}` (U+{:04X}) at byte {offset}: {error}",
                u32::from(character)
            )
        } else {
            anyhow::Error::new(error).context("invalid HTTP authority")
        }
    })?;
    let explicit_port = if let Some(bracketed) = target.strip_prefix('[') {
        let end = bracketed.find(']').context("unterminated IPv6 authority")?;
        let suffix = &bracketed[end + 1..];
        if suffix.is_empty() {
            None
        } else {
            Some(
                suffix
                    .strip_prefix(':')
                    .context("invalid IPv6 authority suffix")?,
            )
        }
    } else {
        if target.bytes().filter(|byte| *byte == b':').count() > 1 {
            bail!("IPv6 authorities must use brackets");
        }
        target.rsplit_once(':').map(|(_, port)| port)
    };
    let port = match explicit_port {
        Some(raw) if !raw.is_empty() && raw.bytes().all(|byte| byte.is_ascii_digit()) => raw
            .parse::<u16>()
            .context("HTTP authority port is out of range")?,
        Some(_) => bail!("invalid HTTP authority port"),
        None => default_port,
    };
    let host = unbracket_uri_host(authority.host());
    if host.is_empty() {
        bail!("HTTP authority host is empty");
    }
    Ok((host.to_string(), port))
}

#[cfg(test)]
#[test]
fn invalid_http_authority_reports_the_safely_escaped_value() {
    const TARGET: &str = "private.example.test/path:443";
    let error = split_host_port(TARGET, 443).unwrap_err().to_string();

    assert!(
        error.contains("invalid HTTP authority `private.example.test/path:443`"),
        "{error}"
    );
    assert!(error.contains("`/` (U+002F) at byte 20"), "{error}");

    let control_error = split_host_port("example.test:\r443", 443)
        .unwrap_err()
        .to_string();
    assert!(
        control_error.contains("invalid HTTP authority `example.test:\\r443`"),
        "{control_error}"
    );
    assert!(
        control_error.contains("`\\r` (U+000D) at byte 13"),
        "{control_error}"
    );
    assert!(!control_error.contains('\r'), "{control_error:?}");
}

fn parse_absolute_url(url: &str, allow_websocket: bool) -> Result<(String, u16, String)> {
    let parsed = reqwest::Url::parse(url.trim()).context("invalid absolute HTTP URL")?;
    if parsed.scheme() != "http"
        && parsed.scheme() != "https"
        && !(allow_websocket && parsed.scheme() == "ws")
    {
        bail!("non-CONNECT proxy requests only support `http`, `https`, or `ws` with Upgrade");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("userinfo is not allowed in an HTTP request target");
    }
    if parsed.fragment().is_some() {
        bail!("fragments are not allowed in an HTTP request target");
    }
    let host = unbracket_uri_host(parsed.host_str().context("HTTP URL has no host")?).to_string();
    let port = parsed
        .port()
        .unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
    let mut path = parsed.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(query) = parsed.query() {
        path.push('?');
        path.push_str(query);
    }
    Ok((host, port, path))
}

#[derive(Debug)]
struct EarlyHttpResponse {
    status: u16,
    reason: &'static str,
    location: Option<String>,
}

impl EarlyHttpResponse {
    fn reject() -> Self {
        Self {
            status: 404,
            reason: "Not Found",
            location: None,
        }
    }

    fn redirect(status: u16, location: String) -> Self {
        Self {
            status,
            reason: if status == 307 {
                "Temporary Redirect"
            } else {
                "Found"
            },
            location: Some(location),
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut response = format!("HTTP/1.1 {} {}\r\n", self.status, self.reason);
        if let Some(location) = &self.location {
            response.push_str("Location: ");
            response.push_str(location);
            response.push_str("\r\n");
        }
        response.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
        response.into_bytes()
    }
}

impl std::fmt::Display for EarlyHttpResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "early HTTP {} {}", self.status, self.reason)
    }
}

impl std::error::Error for EarlyHttpResponse {}

async fn capture_early_response(
    store: &Arc<crate::runtime::http_capture::HttpCaptureStore>,
    method: &str,
    url: &str,
    headers: &ParsedRequestHeaders,
    request_body: Option<&[u8]>,
    response: &EarlyHttpResponse,
) {
    let mut response_headers = vec![crate::runtime::ControlHttpCaptureHeader {
        name: "Content-Length".into(),
        value: "0".into(),
    }];
    if let Some(location) = &response.location {
        response_headers.push(crate::runtime::ControlHttpCaptureHeader {
            name: "Location".into(),
            value: location.clone(),
        });
    }
    capture_synthetic_response(
        store,
        method,
        url,
        headers,
        request_body,
        response.status,
        response_headers,
        &[],
    )
    .await;
}

async fn capture_mock_response(
    store: &Arc<crate::runtime::http_capture::HttpCaptureStore>,
    method: &str,
    url: &str,
    headers: &ParsedRequestHeaders,
    request_body: Option<&[u8]>,
    response: &crate::runtime::script::MockHttpResponse,
) {
    let mut response_headers = response
        .headers
        .iter()
        .map(|(name, value)| crate::runtime::ControlHttpCaptureHeader {
            name: name.clone(),
            value: value.clone(),
        })
        .collect::<Vec<_>>();
    if !response_headers
        .iter()
        .any(|header| header.name.eq_ignore_ascii_case("content-length"))
    {
        response_headers.push(crate::runtime::ControlHttpCaptureHeader {
            name: "Content-Length".into(),
            value: response.body.len().to_string(),
        });
    }
    let id = capture_synthetic_response(
        store,
        method,
        url,
        headers,
        request_body,
        response.status,
        response_headers,
        &response.body,
    )
    .await;
    if let Some(id) = id {
        store
            .record_response_trailers(
                id,
                response
                    .trailers
                    .iter()
                    .map(|(name, value)| crate::runtime::ControlHttpCaptureHeader {
                        name: name.clone(),
                        value: value.clone(),
                    })
                    .collect(),
            )
            .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn capture_synthetic_response(
    store: &Arc<crate::runtime::http_capture::HttpCaptureStore>,
    method: &str,
    url: &str,
    headers: &ParsedRequestHeaders,
    request_body: Option<&[u8]>,
    status: u16,
    response_headers: Vec<crate::runtime::ControlHttpCaptureHeader>,
    response_body: &[u8],
) -> Option<u64> {
    let id = store
        .begin(crate::runtime::http_capture::HttpCaptureBegin {
            capture_session: None,
            connection_id: None,
            method: method.to_string(),
            url: url.to_string(),
            request_headers: capture_headers(&headers.fields),
            policy: None,
            process: None,
            client: None,
            modified: true,
        })
        .await?;
    if let Some(body) = request_body {
        let budget = store.body_budget().await;
        let stored = body.len().min(budget);
        store
            .record_request_body(id, &body[..stored], body.len() as u64, stored < body.len())
            .await;
    }
    store.complete(id, status, response_headers, true).await;
    if !response_body.is_empty() {
        let budget = store.body_budget().await;
        let stored = response_body.len().min(budget);
        store
            .record_response_body(
                id,
                &response_body[..stored],
                response_body.len() as u64,
                stored < response_body.len(),
            )
            .await;
    }
    Some(id)
}

fn mock_http_bytes(mapped: &crate::runtime::script::MockHttpResponse) -> Vec<u8> {
    let mut response = format!("HTTP/1.1 {} \r\n", mapped.status);
    let mut has_length = false;
    for (name, value) in &mapped.headers {
        if name.eq_ignore_ascii_case("content-length") {
            has_length = true;
        }
        response.push_str(name);
        response.push_str(": ");
        response.push_str(value);
        response.push_str("\r\n");
    }
    if !has_length {
        response.push_str(&format!("Content-Length: {}\r\n", mapped.body.len()));
    }
    response.push_str("Connection: close\r\n\r\n");
    let mut bytes = response.into_bytes();
    bytes.extend_from_slice(&mapped.body);
    bytes
}

fn has_non_identity_content_encoding(fields: &[HeaderField]) -> bool {
    fields.iter().any(|field| {
        field.name.eq_ignore_ascii_case("content-encoding")
            && !field.value.trim().is_empty()
            && !field.value.eq_ignore_ascii_case("identity")
    })
}

#[derive(Clone, Copy)]
struct MapLocalRequestBody<'a> {
    original: RequestBodyKind,
    original_consumed: bool,
    rewritten: Option<&'a [u8]>,
}

async fn write_map_local_response<S>(
    ctx: &InboundCtx,
    client: &mut BufferedStream<S>,
    method: &str,
    headers: &ParsedRequestHeaders,
    url: &str,
    body: MapLocalRequestBody<'_>,
) -> Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(mapped) = ctx.http_inspect.map_local.resolve(url).await? else {
        return Ok(false);
    };
    mark_exchange_modified(&ctx.activity);
    let capture_id = ctx
        .http_capture
        .begin(crate::runtime::http_capture::HttpCaptureBegin {
            capture_session: None,
            connection_id: None,
            method: method.to_string(),
            url: url.to_string(),
            request_headers: capture_headers(&headers.fields),
            policy: None,
            process: None,
            client: None,
            modified: true,
        })
        .await;
    write_or_forward_request_body(
        client,
        &mut tokio::io::sink(),
        headers,
        body.original,
        body.original_consumed,
        body.rewritten,
        capture_id.map(|id| (Arc::clone(&ctx.http_capture), id)),
    )
    .await?;
    if let Some(id) = capture_id {
        let mut fields = mapped
            .headers
            .iter()
            .map(|(name, value)| crate::runtime::ControlHttpCaptureHeader {
                name: name.clone(),
                value: value.clone(),
            })
            .collect::<Vec<_>>();
        if !fields
            .iter()
            .any(|field| field.name.eq_ignore_ascii_case("content-length"))
        {
            fields.push(crate::runtime::ControlHttpCaptureHeader {
                name: "Content-Length".into(),
                value: mapped.body.len().to_string(),
            });
        }
        ctx.http_capture
            .complete(id, mapped.status, fields, true)
            .await;
        let budget = ctx.http_capture.body_budget().await;
        let response_body = mapped.body_for_method(method);
        let stored = response_body.len().min(budget);
        ctx.http_capture
            .record_response_body(
                id,
                &response_body[..stored],
                response_body.len() as u64,
                stored < response_body.len(),
            )
            .await;
    }
    client.write_all(&mapped.bytes(method)).await?;
    Ok(true)
}

async fn discard_request_body_kind<S>(
    client: &mut BufferedStream<S>,
    body: RequestBodyKind,
) -> Result<()>
where
    S: AsyncRead + Unpin,
{
    match body {
        RequestBodyKind::None | RequestBodyKind::ContentLength(0) => {}
        RequestBodyKind::ContentLength(length) => {
            tokio::io::copy(&mut (&mut *client).take(length), &mut tokio::io::sink()).await?;
        }
        RequestBodyKind::Chunked => {
            forward_chunked_body(client, &mut tokio::io::sink()).await?;
        }
    }
    Ok(())
}

fn can_buffer_request_body(headers: &ParsedRequestHeaders) -> bool {
    !headers.upgrade_requested
}

fn matching_http_script(
    ctx: &InboundCtx,
    kind: ScriptKind,
    url: &str,
) -> Option<crate::runtime::script::ScriptDefinition> {
    ctx.router
        .current_script_runtime()?
        .first_matching(kind, url)
        .cloned()
}

/// Buffers a request body for Body Rewrite and `requires-body` scripts.
///
/// Chunked framing and gzip / deflate / br content codings are removed and
/// the body is forwarded with Content-Length. A body that cannot be inspected
/// (oversized for a rewrite, or an unsupported or invalid coding) is pushed
/// back and forwarded unchanged; a `requires-body` script never sees it.
async fn take_rewritten_request_body<S>(
    ctx: &InboundCtx,
    url: &str,
    client: &mut BufferedStream<S>,
    headers: &mut ParsedRequestHeaders,
) -> Result<Option<Vec<u8>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let script = matching_http_script(ctx, ScriptKind::HttpRequest, url);
    let script = script.as_ref().filter(|script| script.requires_body);
    let rewrite_wants = ctx.http_inspect.body.wants(BodyDirection::Request, url);
    if script.is_none() && !rewrite_wants {
        return Ok(None);
    }
    if !can_buffer_request_body(headers) {
        return Ok(None);
    }
    let limit = script.map_or(REQUEST_REWRITE_BODY, |script| script.max_size);
    let exceeded = || match script {
        Some(script) => Err(anyhow::anyhow!(
            "http-request script `{}` body exceeds max-size {}",
            script.name,
            script.max_size
        )),
        None => Ok(None),
    };
    if let RequestBodyKind::ContentLength(length) = headers.body
        && length > limit as u64
    {
        return exceeded();
    }
    if headers.expect_continue && headers.body.has_body() {
        // The body is needed before the origin is chosen; accept it here.
        client.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
        client.flush().await?;
        headers.expect_continue = false;
    }
    client.start_recording();
    let body = match headers.body {
        RequestBodyKind::None => Ok(ChunkedBody::Complete(Vec::new(), Vec::new())),
        RequestBodyKind::ContentLength(length) => {
            let mut body = vec![0u8; usize::try_from(length).context("request body too large")?];
            client
                .read_exact(&mut body)
                .await
                .map(|_| ChunkedBody::Complete(body, Vec::new()))
                .map_err(Into::into)
        }
        RequestBodyKind::Chunked => read_chunked_body_limited(client, limit).await,
    };
    let raw = client.stop_recording();
    let mut body = match body? {
        // A rewritten request is re-sent with Content-Length, without trailers.
        ChunkedBody::Complete(body, _) => body,
        ChunkedBody::Overflow { .. } => {
            client.unread(raw);
            return exceeded();
        }
    };
    if has_non_identity_content_encoding(&headers.fields) {
        let Some(decoded) = decode_content_codings(&headers.fields, &body, limit) else {
            // Unsupported or invalid coding: forward the original bytes as-is.
            client.unread(raw);
            return Ok(None);
        };
        headers
            .fields
            .retain(|field| !field.name.eq_ignore_ascii_case("content-encoding"));
        body = decoded;
    }
    if rewrite_wants
        && body.len() <= REQUEST_REWRITE_BODY
        && ctx
            .http_inspect
            .body
            .apply(BodyDirection::Request, url, &mut body)
    {
        mark_exchange_modified(&ctx.activity);
    }
    headers.set_content_length(body.len() as u64);
    Ok(Some(body))
}

async fn write_or_forward_request_body<R, S>(
    client: &mut BufferedStream<S>,
    remote: &mut R,
    headers: &ParsedRequestHeaders,
    original_body: RequestBodyKind,
    original_body_consumed: bool,
    rewritten: Option<&[u8]>,
    capture: Option<(Arc<crate::runtime::http_capture::HttpCaptureStore>, u64)>,
) -> Result<()>
where
    R: AsyncWrite + Unpin,
    S: AsyncRead + Unpin,
{
    let mut captured = match capture.as_ref() {
        Some((store, id)) => store.body_writer(*id, true).await,
        None => None,
    };
    if let Some(body) = rewritten {
        if !original_body_consumed {
            discard_request_body_kind(client, original_body).await?;
        }
        remote.write_all(body).await?;
        remote.flush().await?;
        if let Some(captured) = captured.as_mut() {
            captured.observe(body).await;
        }
        record_captured_request_body(capture, captured).await;
        return Ok(());
    }
    match headers.body {
        RequestBodyKind::None => {}
        RequestBodyKind::ContentLength(length) => {
            if let Some(captured) = captured.as_mut() {
                forward_content_length_captured(client, remote, length, captured).await?;
            } else {
                forward_content_length(client, remote, length).await?;
            }
        }
        RequestBodyKind::Chunked => {
            forward_chunked_body_captured(client, remote, captured.as_mut()).await?;
        }
    }
    // The caller reads the response next; push out the request head and
    // body even when a TLS writer staged them behind a full socket.
    remote.flush().await?;
    record_captured_request_body(capture, captured).await;
    Ok(())
}

async fn record_captured_request_body(
    _capture: Option<(Arc<crate::runtime::http_capture::HttpCaptureStore>, u64)>,
    captured: Option<crate::runtime::http_capture::HttpCaptureBodyWriter>,
) {
    if let Some(captured) = captured {
        captured.finish().await;
    }
}

enum BufferedResponseBody {
    /// Decoded body after Body Rewrite, and the origin's trailers; a
    /// `requires-body` script may replace either.
    Inspectable(Vec<u8>, Vec<HeaderField>),
    /// Complete body whose content coding could not be removed, and its
    /// trailers; sent unchanged.
    Passthrough(Vec<u8>, Vec<HeaderField>),
    /// Chunked body that exceeded the limit; the rest is streamed unchanged.
    Overflow { prefix: Vec<u8>, next_chunk: u64 },
}

async fn take_rewritten_response_body<R>(
    ctx: Option<&InboundCtx>,
    url: &str,
    remote: &mut BufferedStream<R>,
    response: &mut ParsedResponseHead,
) -> Result<Option<BufferedResponseBody>>
where
    R: AsyncRead + Unpin,
{
    let Some(ctx) = ctx else {
        return Ok(None);
    };
    if response.body == ResponseBodyKind::None {
        return Ok(None);
    }
    let script = matching_http_script(ctx, ScriptKind::HttpResponse, url);
    let script_wants = script.as_ref().is_some_and(|script| script.requires_body);
    let rewrite_wants = ctx.http_inspect.body.wants(BodyDirection::Response, url);
    if !script_wants && !rewrite_wants {
        return Ok(None);
    }
    let limit = match script.as_ref().filter(|script| script.requires_body) {
        Some(script) => script.max_size,
        None => RESPONSE_REWRITE_BODY,
    };
    let (raw, trailers) = match response.body {
        ResponseBodyKind::None => (Vec::new(), Vec::new()),
        ResponseBodyKind::ContentLength(length) => {
            if length > limit as u64 {
                return Ok(None);
            }
            let mut body = vec![0u8; usize::try_from(length).context("response body too large")?];
            remote.read_exact(&mut body).await?;
            (body, Vec::new())
        }
        ResponseBodyKind::Chunked => match read_chunked_body_limited(remote, limit).await? {
            ChunkedBody::Complete(body, trailers) => (body, trailers),
            ChunkedBody::Overflow { prefix, next_chunk } => {
                return Ok(Some(BufferedResponseBody::Overflow { prefix, next_chunk }));
            }
        },
        ResponseBodyKind::UntilEof => return Ok(None),
    };
    let mut body = if has_non_identity_content_encoding(&response.fields) {
        match decode_content_codings(&response.fields, &raw, limit) {
            Some(decoded) => {
                response
                    .fields
                    .retain(|field| !field.name.eq_ignore_ascii_case("content-encoding"));
                decoded
            }
            None => {
                response.set_content_length(raw.len() as u64);
                return Ok(Some(BufferedResponseBody::Passthrough(raw, trailers)));
            }
        }
    } else {
        raw
    };
    if rewrite_wants
        && body.len() <= RESPONSE_REWRITE_BODY
        && ctx
            .http_inspect
            .body
            .apply(BodyDirection::Response, url, &mut body)
    {
        mark_exchange_modified(&ctx.activity);
    }
    response.set_content_length(body.len() as u64);
    Ok(Some(BufferedResponseBody::Inspectable(body, trailers)))
}

fn decode_content_codings(fields: &[HeaderField], body: &[u8], limit: usize) -> Option<Vec<u8>> {
    let codings = fields
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("content-encoding"))
        .map(|field| field.value.as_str())
        .collect::<Vec<_>>()
        .join(",");
    crate::runtime::http_inspect::content_coding::decode(&codings, body, limit)
}

impl ParsedResponseHead {
    fn set_chunked(&mut self) {
        self.body = ResponseBodyKind::Chunked;
        self.fields.retain(|field| {
            !field.name.eq_ignore_ascii_case("content-length")
                && !field.name.eq_ignore_ascii_case("transfer-encoding")
        });
        self.fields.push(HeaderField {
            name: "Transfer-Encoding".into(),
            value: "chunked".into(),
        });
    }

    fn pairs(&self) -> Vec<(String, String)> {
        self.fields
            .iter()
            .map(|field| (field.name.clone(), field.value.clone()))
            .collect()
    }

    fn set_content_length(&mut self, length: u64) {
        self.body = ResponseBodyKind::ContentLength(length);
        self.fields.retain(|field| {
            !field.name.eq_ignore_ascii_case("content-length")
                && !field.name.eq_ignore_ascii_case("transfer-encoding")
        });
        self.fields.push(HeaderField {
            name: "Content-Length".into(),
            value: length.to_string(),
        });
    }
}

async fn apply_request_script(
    ctx: &InboundCtx,
    method: &str,
    target: &mut String,
    headers: &mut ParsedRequestHeaders,
    body: &mut Option<Vec<u8>>,
) -> Result<Option<crate::runtime::script::MockHttpResponse>> {
    let Some(runtime) = ctx.router.current_script_runtime() else {
        return Ok(None);
    };
    let pairs = headers.pairs();
    let Some(result) = runtime
        .run_http_request(target, method, &pairs, body.as_deref())
        .await?
    else {
        return Ok(None);
    };
    if result.abort {
        return Err(EarlyHttpResponse::reject().into());
    }
    if let Some(response) = result.response {
        mark_exchange_modified(&ctx.activity);
        return Ok(Some(response));
    }
    if result.url != *target {
        mark_exchange_modified(&ctx.activity);
        let (host, port, _) = parse_absolute_url(&result.url, headers.upgrade_requested)?;
        let implicit = if result.url.starts_with("https://") {
            443
        } else {
            80
        };
        headers.set_or_replace_host(&host, port, implicit);
        *target = result.url;
    }
    if !result.headers.is_empty() && result.headers != pairs {
        mark_exchange_modified(&ctx.activity);
        headers.set_pairs(result.headers);
    }
    if let Some(next_body) = result.body {
        if body.as_deref() != Some(next_body.as_slice()) {
            mark_exchange_modified(&ctx.activity);
        }
        headers.set_content_length(next_body.len() as u64);
        *body = Some(next_body);
    }
    Ok(None)
}

/// Runs the response script on a buffered body. A `requires-body` script also
/// reads `$response.trailers`, and returned trailers replace `trailers`.
async fn apply_response_script(
    ctx: Option<&InboundCtx>,
    url: &str,
    response: &mut ParsedResponseHead,
    body: Vec<u8>,
    trailers: &mut Vec<HeaderField>,
) -> Result<Vec<u8>> {
    Ok(
        apply_response_script_optional(ctx, url, response, Some(body), Some(trailers))
            .await?
            .unwrap_or_default(),
    )
}

async fn apply_response_script_optional(
    ctx: Option<&InboundCtx>,
    url: &str,
    response: &mut ParsedResponseHead,
    body: Option<Vec<u8>>,
    trailers: Option<&mut Vec<HeaderField>>,
) -> Result<Option<Vec<u8>>> {
    let Some(ctx) = ctx else {
        return Ok(body);
    };
    let Some(runtime) = ctx.router.current_script_runtime() else {
        return Ok(body);
    };
    let Some(result) = runtime
        .run_http_response(
            url,
            response.status,
            &response.pairs(),
            body.as_deref(),
            &trailers
                .as_deref()
                .map(|trailers| field_pairs(trailers))
                .unwrap_or_default(),
        )
        .await?
    else {
        return Ok(body);
    };
    if result.abort {
        bail!("http-response script aborted the connection");
    }
    if let Some(status) = result.status
        && status != response.status
    {
        mark_exchange_modified(&ctx.activity);
        response.status = status;
        response.status_line = format!("HTTP/1.1 {status}");
    }
    if let Some(headers) = result.headers {
        if headers != response.pairs() {
            mark_exchange_modified(&ctx.activity);
        }
        response.fields = headers
            .into_iter()
            .map(|(name, value)| HeaderField { name, value })
            .collect();
    }
    if let (Some(trailers), Some(replacement)) = (trailers, result.trailers) {
        *trailers = replacement
            .into_iter()
            .map(|(name, value)| validated_trailer(name, value))
            .collect::<Result<_>>()
            .context("http-response script returned invalid trailers")?;
    }
    if let Some(next_body) = result.body {
        if body.as_deref() != Some(next_body.as_slice()) {
            mark_exchange_modified(&ctx.activity);
        }
        response.set_content_length(next_body.len() as u64);
        return Ok(Some(next_body));
    }
    Ok(body)
}

fn apply_plaintext_rewrites(
    ctx: &InboundCtx,
    target: &mut String,
    headers: &mut ParsedRequestHeaders,
) -> Result<()> {
    if ctx
        .router
        .current_script_runtime()
        .is_some_and(|runtime| !runtime.rewrite_enabled())
    {
        return Ok(());
    }
    if !ctx.http_inspect.enabled() {
        return Ok(());
    }
    let original = headers.pairs();
    let mut fields = original.clone();
    ctx.http_inspect
        .rewrite
        .apply_request_headers(target, &mut fields)?;
    if fields != original {
        mark_exchange_modified(&ctx.activity);
        headers.set_pairs(fields);
    }
    match ctx
        .http_inspect
        .rewrite
        .apply_url_rewrite(target, headers.first_value("host"), None)
    {
        UrlRewriteOutcome::Unchanged => Ok(()),
        UrlRewriteOutcome::Reject => Err(EarlyHttpResponse::reject().into()),
        UrlRewriteOutcome::Redirect { status, location } => {
            mark_exchange_modified(&ctx.activity);
            Err(EarlyHttpResponse::redirect(status, location).into())
        }
        UrlRewriteOutcome::Header { url } => {
            let (host, port, _) = parse_absolute_url(&url, headers.upgrade_requested)?;
            let implicit = if url.starts_with("https://") { 443 } else { 80 };
            headers.set_or_replace_host(&host, port, implicit);
            *target = url;
            mark_exchange_modified(&ctx.activity);
            Ok(())
        }
    }
}

fn apply_response_rewrites(
    ctx: Option<&InboundCtx>,
    url: &str,
    response: &mut ParsedResponseHead,
) -> Result<()> {
    let Some(ctx) = ctx else {
        return Ok(());
    };
    if ctx.http_inspect.rewrite.headers.is_empty() {
        return Ok(());
    }
    let original: Vec<_> = response
        .fields
        .iter()
        .map(|field| (field.name.clone(), field.value.clone()))
        .collect();
    let mut fields = original.clone();
    ctx.http_inspect
        .rewrite
        .apply_response_headers(url, &mut fields)?;
    if fields != original {
        mark_exchange_modified(&ctx.activity);
        response.fields = fields
            .into_iter()
            .map(|(name, value)| HeaderField { name, value })
            .collect();
    }
    Ok(())
}

async fn mitm_connect_session<S>(
    ctx: &InboundCtx,
    engine: &Arc<PolicyEngine>,
    client: &mut BufferedStream<S>,
    peer: SocketAddr,
    host: &str,
    port: u16,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    mitm_tls_session(ctx, engine, client, &[], peer, host, port).await
}

pub async fn run_inspect_session<S>(
    ctx: &InboundCtx,
    engine: &Arc<PolicyEngine>,
    client: S,
    prefix: &[u8],
    peer: SocketAddr,
    action: InspectAction,
    port: u16,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match action {
        InspectAction::MitmTls { host } => {
            mitm_tls_session(ctx, engine, client, prefix, peer, &host, port).await
        }
        InspectAction::InspectHttp { host } => {
            inspect_plaintext_http_session(ctx, engine, client, prefix, peer, &host, port).await
        }
        InspectAction::None => {
            bail!("inspect session started without an intercept action")
        }
    }
}

pub(crate) async fn mitm_tls_session<S>(
    ctx: &InboundCtx,
    engine: &Arc<PolicyEngine>,
    client: S,
    prefix: &[u8],
    peer: SocketAddr,
    host: &str,
    port: u16,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mitm = ctx
        .http_inspect
        .mitm
        .as_ref()
        .context("MITM session started without a CA")?;
    let acceptor = tokio_rustls::TlsAcceptor::from(mitm.server_config(host).await?);
    let tls = acceptor
        .accept(BufferedStream::new(client, prefix))
        .await
        .context("MITM TLS handshake")?;
    let negotiated_h2 = mitm.http2_enabled()
        && tls
            .get_ref()
            .1
            .alpn_protocol()
            .is_some_and(|alpn| alpn == b"h2");
    if negotiated_h2 {
        mitm_h2_session(ctx, engine, tls, peer, host, port).await
    } else {
        inspect_origin_http(ctx, engine, tls, peer, host, port, true).await
    }
}

async fn mitm_h2_session<S>(
    ctx: &InboundCtx,
    engine: &Arc<PolicyEngine>,
    tls: S,
    peer: SocketAddr,
    host: &str,
    port: u16,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let origin_pool = Arc::new(MitmOriginPool::new());
    let mut connection = h2::server::Builder::new()
        .max_concurrent_streams(MAX_MITM_H2_STREAMS as u32)
        .handshake::<_, bytes::Bytes>(tls)
        .await
        .context("MITM HTTP/2 handshake")?;
    serve_mitm_h2_streams(&mut connection, |request, respond| {
        let origin_pool = Arc::clone(&origin_pool);
        async move {
            if let Err(error) = with_exchange_scope(handle_h2_stream(
                ctx,
                engine,
                &origin_pool,
                request,
                respond,
                peer,
                (host, port),
            ))
            .await
            {
                warn!(%peer, %host, port, error = %error, "MITM HTTP/2 stream failed");
            }
        }
    })
    .await
}

async fn serve_mitm_h2_streams<T, H, F>(
    connection: &mut h2::server::Connection<T, Bytes>,
    mut handle: H,
) -> Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin,
    H: FnMut(http::Request<h2::RecvStream>, h2::server::SendResponse<Bytes>) -> F,
    F: Future<Output = ()>,
{
    let mut streams = futures_util::stream::FuturesUnordered::new();
    let mut accepting = true;
    while accepting || !streams.is_empty() {
        tokio::select! {
            request = connection.accept(), if accepting => {
                match request {
                    Some(request) => {
                        let (request, respond) = request.context("MITM HTTP/2 request")?;
                        streams.push(handle(request, respond));
                    }
                    None => accepting = false,
                }
            }
            Some(()) = streams.next(), if !streams.is_empty() => {}
        }
    }
    Ok(())
}

async fn handle_h2_stream(
    ctx: &InboundCtx,
    engine: &Arc<PolicyEngine>,
    origin_pool: &MitmOriginPool,
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<bytes::Bytes>,
    peer: SocketAddr,
    default_origin: (&str, u16),
) -> Result<()> {
    let (default_host, default_port) = default_origin;
    let (parts, mut recv_body) = request.into_parts();
    let method = parts.method.as_str().to_string();
    if method.eq_ignore_ascii_case("CONNECT") {
        respond.send_reset(h2::Reason::INTERNAL_ERROR);
        bail!("HTTP/2 CONNECT is not supported during MITM");
    }
    let mut headers = headers_from_http(parts.headers);
    let mut request_url = h2_request_url(
        &parts.uri,
        headers.first_value("host"),
        default_host,
        default_port,
    );
    if let Err(error) = apply_plaintext_rewrites(ctx, &mut request_url, &mut headers) {
        if let Some(response) = error.downcast_ref::<EarlyHttpResponse>() {
            capture_early_response(
                &ctx.http_capture,
                &method,
                &request_url,
                &headers,
                None,
                response,
            )
            .await;
            send_h2_early(&mut respond, response).await?;
            return Ok(());
        }
        return Err(error);
    }
    let script = matching_http_script(ctx, ScriptKind::HttpRequest, &request_url);
    let rewrite_wants = ctx
        .http_inspect
        .body
        .wants(BodyDirection::Request, &request_url);
    let body_limit = match (
        script.as_ref().filter(|script| script.requires_body),
        rewrite_wants,
    ) {
        (Some(script), true) => Some(script.max_size.max(REQUEST_REWRITE_BODY)),
        (Some(script), false) => Some(script.max_size),
        (None, true) => Some(REQUEST_REWRITE_BODY),
        (None, false) => None,
    };
    // Bytes already read from the client that are forwarded without inspection.
    let mut passthrough = None;
    let mut request_body = if let Some(limit) = body_limit {
        let required = script.as_ref().filter(|script| script.requires_body);
        match drain_h2_body_limited(&mut recv_body, limit).await? {
            H2Body::Complete(body)
                if required.is_some_and(|script| body.len() > script.max_size) =>
            {
                let script = required.expect("checked above");
                bail!(
                    "http-request script `{}` body exceeds max-size {}",
                    script.name,
                    script.max_size
                );
            }
            H2Body::Complete(body) if has_non_identity_content_encoding(&headers.fields) => {
                match decode_content_codings(&headers.fields, &body, limit) {
                    Some(decoded) => {
                        headers
                            .fields
                            .retain(|field| !field.name.eq_ignore_ascii_case("content-encoding"));
                        Some(decoded)
                    }
                    None => {
                        passthrough = Some(body);
                        None
                    }
                }
            }
            H2Body::Complete(body) => Some(body),
            H2Body::Overflow(_) if let Some(script) = required => {
                bail!(
                    "http-request script `{}` body exceeds max-size {}",
                    script.name,
                    script.max_size
                );
            }
            H2Body::Overflow(prefix) => {
                passthrough = Some(prefix);
                None
            }
        }
    } else {
        None
    };
    if rewrite_wants
        && let Some(body) = request_body.as_mut()
        && body.len() <= REQUEST_REWRITE_BODY
        && ctx
            .http_inspect
            .body
            .apply(BodyDirection::Request, &request_url, body)
    {
        mark_exchange_modified(&ctx.activity);
    }
    match apply_request_script(
        ctx,
        &method,
        &mut request_url,
        &mut headers,
        &mut request_body,
    )
    .await
    {
        Ok(Some(mapped)) => {
            capture_mock_response(
                &ctx.http_capture,
                &method,
                &request_url,
                &headers,
                request_body.as_deref(),
                &mapped,
            )
            .await;
            send_h2_mock(&mut respond, mapped).await?;
            return Ok(());
        }
        Ok(None) => {}
        Err(error) => {
            if let Some(response) = error.downcast_ref::<EarlyHttpResponse>() {
                capture_early_response(
                    &ctx.http_capture,
                    &method,
                    &request_url,
                    &headers,
                    request_body.as_deref(),
                    response,
                )
                .await;
                send_h2_early(&mut respond, response).await?;
                return Ok(());
            }
            return Err(error);
        }
    }
    if let Some(mapped) = ctx.http_inspect.map_local.resolve(&request_url).await? {
        mark_exchange_modified(&ctx.activity);
        let capture_id = ctx
            .http_capture
            .begin(crate::runtime::http_capture::HttpCaptureBegin {
                capture_session: None,
                connection_id: None,
                method: method.clone(),
                url: request_url.clone(),
                request_headers: capture_headers(&headers.fields),
                policy: None,
                process: None,
                client: None,
                modified: true,
            })
            .await;
        if let Some(id) = capture_id {
            if let Some(body) = request_body.as_deref() {
                let budget = ctx.http_capture.body_budget().await;
                let stored = body.len().min(budget);
                ctx.http_capture
                    .record_request_body(
                        id,
                        &body[..stored],
                        body.len() as u64,
                        stored < body.len(),
                    )
                    .await;
            } else {
                capture_discarded_h2_body(&ctx.http_capture, id, &mut recv_body).await?;
            }
            let mut response_headers = mapped
                .headers
                .iter()
                .map(|(name, value)| crate::runtime::ControlHttpCaptureHeader {
                    name: name.clone(),
                    value: value.clone(),
                })
                .collect::<Vec<_>>();
            if !response_headers
                .iter()
                .any(|header| header.name.eq_ignore_ascii_case("content-length"))
            {
                response_headers.push(crate::runtime::ControlHttpCaptureHeader {
                    name: "Content-Length".into(),
                    value: mapped.body.len().to_string(),
                });
            }
            ctx.http_capture
                .complete(id, mapped.status, response_headers, true)
                .await;
            let budget = ctx.http_capture.body_budget().await;
            let response_body = mapped.body_for_method(&method);
            let stored = response_body.len().min(budget);
            ctx.http_capture
                .record_response_body(
                    id,
                    &response_body[..stored],
                    response_body.len() as u64,
                    stored < response_body.len(),
                )
                .await;
        } else if request_body.is_none() {
            discard_h2_body(&mut recv_body).await?;
        }
        send_h2_mapped(&mut respond, &mapped, &method).await?;
        return Ok(());
    }
    if let Some(body) = request_body.as_ref() {
        headers.set_content_length(body.len() as u64);
    }
    let (dest_host, dest_port, path) = parse_absolute_url(&request_url, headers.upgrade_requested)?;
    let mut meta = base_meta(peer, ctx.in_port, &dest_host, dest_port, "HTTPS");
    meta.url = Some(request_url.clone());
    meta.user_agent = headers.first_value("user-agent").map(str::to_string);
    meta.http_host = headers
        .first_value("host")
        .and_then(|value| split_host_port(value, dest_port).ok())
        .map(|(host, _)| host);
    let route = ctx.resolve_policy(meta).await;
    let capture_id = ctx
        .http_capture
        .begin(crate::runtime::http_capture::HttpCaptureBegin {
            capture_session: route.always_capture.clone(),
            connection_id: None,
            method: method.clone(),
            url: request_url.clone(),
            request_headers: capture_headers(&headers.fields),
            policy: Some(route.policy.clone()),
            process: route.process.clone(),
            client: route.client.clone(),
            modified: exchange_modified(),
        })
        .await;
    let captured_request_body = request_body.clone();
    let body = match request_body.take() {
        Some(body) => full_origin_body(body),
        None => {
            streaming_origin_body(
                passthrough.take().unwrap_or_default(),
                recv_body,
                capture_id.map(|id| (Arc::clone(&ctx.http_capture), id)),
            )
            .await
        }
    };
    if let (Some(id), Some(body)) = (capture_id, captured_request_body.as_deref()) {
        let budget = ctx.http_capture.body_budget().await;
        let stored = body.len().min(budget);
        ctx.http_capture
            .record_request_body(id, &body[..stored], body.len() as u64, stored < body.len())
            .await;
    }
    let skip = ctx
        .http_inspect
        .mitm
        .as_ref()
        .is_some_and(|mitm| mitm.skip_server_cert_verify);
    let origin_key = InspectOriginKey {
        host: dest_host.clone(),
        port: dest_port,
        policy: route.policy.clone(),
        resolved_addresses: InspectResolvedAddressesKey::from_resolved(&route.resolved_addresses),
        proxy_target: route.proxy_target,
        tls: true,
        skip_cert_verify: skip,
    };
    let request =
        build_hyper_origin_request(&method, &dest_host, dest_port, &path, &headers, body, true)?;
    let origin_response = match origin_pool
        .send(ctx, engine, origin_key, route.resolved_addresses, request)
        .await
    {
        Ok(response) => response,
        Err(error) => {
            if let Some(id) = capture_id {
                ctx.http_capture.fail(id, format_error_chain(&error)).await;
            }
            return Err(error);
        }
    };
    forward_mitm_h2_origin_response(
        ctx,
        &request_url,
        &method,
        origin_response,
        &mut respond,
        capture_id,
    )
    .await
}

async fn forward_mitm_h2_origin_response(
    ctx: &InboundCtx,
    request_url: &str,
    method: &str,
    origin_response: http::Response<hyper::body::Incoming>,
    respond: &mut h2::server::SendResponse<Bytes>,
    capture_id: Option<u64>,
) -> Result<()> {
    let result = forward_mitm_h2_origin_response_inner(
        ctx,
        request_url,
        method,
        origin_response,
        respond,
        capture_id,
    )
    .await;
    if let Err(error) = &result {
        respond.send_reset(h2::Reason::INTERNAL_ERROR);
        if let Some(id) = capture_id {
            ctx.http_capture
                .fail_response(id, format_error_chain(error))
                .await;
        }
    }
    result
}

async fn forward_mitm_h2_origin_response_inner(
    ctx: &InboundCtx,
    request_url: &str,
    method: &str,
    origin_response: http::Response<hyper::body::Incoming>,
    respond: &mut h2::server::SendResponse<Bytes>,
    capture_id: Option<u64>,
) -> Result<()> {
    let (parts, mut origin_body) = origin_response.into_parts();
    let status = parts.status.as_u16();
    let has_body = !response_has_no_body(method, status);
    let fields = response_fields(&parts.headers);
    let mut response = ParsedResponseHead {
        status_line: format!("HTTP/1.1 {status}"),
        status,
        fields,
        body: response_body_kind(&parts.headers),
        upgrade_protocols: Vec::new(),
        connection_tokens: HashSet::new(),
    };
    apply_response_rewrites(Some(ctx), request_url, &mut response)?;
    let encoded = has_non_identity_content_encoding(&response.fields);
    let content_length = header_content_length(&parts.headers);
    let response_script = matching_http_script(ctx, ScriptKind::HttpResponse, request_url);
    let script_wants = has_body
        && response_script
            .as_ref()
            .is_some_and(|script| script.requires_body)
        && content_length.is_none_or(|length| {
            response_script
                .as_ref()
                .is_some_and(|script| length <= script.max_size as u64)
        });
    let rewrite_wants = has_body
        && ctx
            .http_inspect
            .body
            .wants(BodyDirection::Response, request_url)
        && content_length.is_none_or(|length| length <= RESPONSE_REWRITE_BODY as u64);

    if response_script
        .as_ref()
        .is_some_and(|script| !script.requires_body)
        && let Some(body) =
            apply_response_script_optional(Some(ctx), request_url, &mut response, None, None)
                .await?
    {
        if let Some(id) = capture_id {
            ctx.http_capture
                .complete(
                    id,
                    response.status,
                    capture_headers(&response.fields),
                    exchange_modified(),
                )
                .await;
            let budget = ctx.http_capture.body_budget().await;
            let stored = body.len().min(budget);
            ctx.http_capture
                .record_response_body(id, &body[..stored], body.len() as u64, stored < body.len())
                .await;
        }
        return send_h2_response(respond, response.status, &response.fields, body).await;
    }

    if !has_body {
        if let Some(id) = capture_id {
            ctx.http_capture
                .complete(
                    id,
                    response.status,
                    capture_headers(&response.fields),
                    exchange_modified(),
                )
                .await;
            ctx.http_capture
                .record_response_body(id, &[], 0, false)
                .await;
        }
        return send_h2_response(respond, response.status, &response.fields, Vec::new()).await;
    }

    let buffer_limit = match (
        response_script.as_ref().filter(|_| script_wants),
        rewrite_wants,
    ) {
        (Some(script), true) => Some(script.max_size.max(RESPONSE_REWRITE_BODY)),
        (Some(script), false) => Some(script.max_size),
        (None, true) => Some(RESPONSE_REWRITE_BODY),
        (None, false) => None,
    };
    if let Some(limit) = buffer_limit {
        match collect_hyper_body_limited(&mut origin_body, limit).await? {
            LimitedBody::Complete(mut body, mut trailers) => {
                let inspectable = !encoded
                    || match decode_content_codings(&response.fields, &body, limit) {
                        Some(decoded) => {
                            response.fields.retain(|field| {
                                !field.name.eq_ignore_ascii_case("content-encoding")
                            });
                            body = decoded;
                            true
                        }
                        None => false,
                    };
                if inspectable
                    && rewrite_wants
                    && ctx
                        .http_inspect
                        .body
                        .apply(BodyDirection::Response, request_url, &mut body)
                {
                    mark_exchange_modified(&ctx.activity);
                }
                if inspectable && script_wants {
                    body = apply_response_script(
                        Some(ctx),
                        request_url,
                        &mut response,
                        body,
                        &mut trailers,
                    )
                    .await?;
                } else {
                    response.set_content_length(body.len() as u64);
                }
                if let Some(id) = capture_id {
                    ctx.http_capture
                        .complete(
                            id,
                            response.status,
                            capture_headers(&response.fields),
                            exchange_modified(),
                        )
                        .await;
                    let budget = ctx.http_capture.body_budget().await;
                    let stored = body.len().min(budget);
                    ctx.http_capture
                        .record_response_body(
                            id,
                            &body[..stored],
                            body.len() as u64,
                            stored < body.len(),
                        )
                        .await;
                }
                send_h2_response_with_trailers(
                    respond,
                    response.status,
                    &response.fields,
                    body,
                    &trailers,
                )
                .await?;
                if let Some(id) = capture_id {
                    capture_response_trailers(
                        Some(&(Arc::clone(&ctx.http_capture), id)),
                        &trailers,
                    )
                    .await;
                }
                Ok(())
            }
            LimitedBody::Overflow(prefix) => {
                if let Some(id) = capture_id {
                    ctx.http_capture
                        .complete(
                            id,
                            response.status,
                            capture_headers(&response.fields),
                            exchange_modified(),
                        )
                        .await;
                }
                send_h2_streaming_response(
                    respond,
                    response.status,
                    &response.fields,
                    prefix,
                    &mut origin_body,
                    capture_id.map(|id| (Arc::clone(&ctx.http_capture), id)),
                )
                .await
            }
        }
    } else {
        if let Some(id) = capture_id {
            ctx.http_capture
                .complete(
                    id,
                    response.status,
                    capture_headers(&response.fields),
                    exchange_modified(),
                )
                .await;
        }
        send_h2_streaming_response(
            respond,
            response.status,
            &response.fields,
            Vec::new(),
            &mut origin_body,
            capture_id.map(|id| (Arc::clone(&ctx.http_capture), id)),
        )
        .await
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn full_origin_body(body: Vec<u8>) -> OriginRequestBody {
    Full::new(Bytes::from(body))
        .map_err(|never: Infallible| match never {})
        .boxed_unsync()
}

/// Streams the remaining client body, after any `prefix` already read from it.
async fn streaming_origin_body(
    prefix: Vec<u8>,
    recv: h2::RecvStream,
    capture: Option<(Arc<crate::runtime::http_capture::HttpCaptureStore>, u64)>,
) -> OriginRequestBody {
    let mut captured = match capture.as_ref() {
        Some((store, id)) => store.body_writer(*id, true).await,
        None => None,
    };
    if let Some(captured) = captured.as_mut() {
        captured.observe(&prefix).await;
    }
    let prefix = (!prefix.is_empty()).then(|| Ok(Frame::data(Bytes::from(prefix))));
    let body = stream::try_unfold(
        (recv, capture, captured),
        |(mut recv, capture, mut captured)| async move {
            let Some(chunk) = recv.data().await.transpose().map_err(io::Error::other)? else {
                record_captured_request_body(capture, captured).await;
                return Ok(None);
            };
            recv.flow_control()
                .release_capacity(chunk.len())
                .map_err(io::Error::other)?;
            if let Some(captured) = captured.as_mut() {
                captured.observe(&chunk).await;
            }
            Ok::<_, io::Error>(Some((Frame::data(chunk), (recv, capture, captured))))
        },
    );
    StreamBody::new(stream::iter(prefix).chain(body)).boxed_unsync()
}

fn build_hyper_origin_request(
    method: &str,
    dest_host: &str,
    dest_port: u16,
    path: &str,
    headers: &ParsedRequestHeaders,
    body: OriginRequestBody,
    http2: bool,
) -> Result<http::Request<OriginRequestBody>> {
    let authority = if dest_port == 443 {
        dest_host.to_string()
    } else if dest_host.contains(':') {
        format!("[{dest_host}]:{dest_port}")
    } else {
        format!("{dest_host}:{dest_port}")
    };
    let uri = if http2 {
        format!("https://{authority}{path}")
    } else {
        path.to_string()
    };
    let mut builder = http::Request::builder().method(method).uri(uri);
    if !http2 {
        builder = builder.header(http::header::HOST, &authority);
    }
    for field in &headers.fields {
        let name = field.name.to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "host"
                | "connection"
                | "keep-alive"
                | "proxy-connection"
                | "transfer-encoding"
                | "upgrade"
        ) {
            continue;
        }
        builder = builder.header(field.name.as_str(), field.value.as_str());
    }
    builder.body(body).context("MITM origin request")
}

fn response_fields(headers: &http::HeaderMap) -> Vec<HeaderField> {
    headers
        .iter()
        .map(|(name, value)| HeaderField {
            name: name.as_str().to_string(),
            value: String::from_utf8_lossy(value.as_bytes()).into_owned(),
        })
        .collect()
}

fn header_content_length(headers: &http::HeaderMap) -> Option<u64> {
    headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
}

fn response_body_kind(headers: &http::HeaderMap) -> ResponseBodyKind {
    header_content_length(headers)
        .map(ResponseBodyKind::ContentLength)
        .unwrap_or(ResponseBodyKind::UntilEof)
}

enum LimitedBody {
    /// The body and its trailer fields.
    Complete(Vec<u8>, Vec<HeaderField>),
    Overflow(Vec<u8>),
}

async fn collect_hyper_body_limited(
    body: &mut hyper::body::Incoming,
    limit: usize,
) -> Result<LimitedBody> {
    let mut collected = Vec::new();
    let mut trailers = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.context("MITM origin response body incomplete")?;
        if let Some(data) = frame.data_ref() {
            collected.extend_from_slice(data);
            if collected.len() > limit {
                return Ok(LimitedBody::Overflow(collected));
            }
        } else if let Some(fields) = frame.trailers_ref() {
            trailers.extend(response_fields(fields));
        }
    }
    Ok(LimitedBody::Complete(collected, trailers))
}

fn h2_request_url(
    uri: &http::Uri,
    host_header: Option<&str>,
    default_host: &str,
    default_port: u16,
) -> String {
    if uri.scheme_str().is_some() && uri.authority().is_some() {
        return uri.to_string();
    }
    let authority = uri
        .authority()
        .map(|authority| authority.as_str().to_string())
        .or_else(|| host_header.map(str::to_string))
        .unwrap_or_else(|| {
            if default_port == 443 {
                default_host.to_string()
            } else {
                format!("{default_host}:{default_port}")
            }
        });
    let path = uri
        .path_and_query()
        .map(|path| path.as_str().to_string())
        .filter(|path| !path.is_empty())
        .unwrap_or_else(|| "/".into());
    format!("https://{authority}{path}")
}

fn headers_from_http(headers: http::HeaderMap) -> ParsedRequestHeaders {
    let fields = headers
        .iter()
        .filter(|(name, _)| !name.as_str().starts_with(':'))
        .map(|(name, value)| HeaderField {
            name: name.as_str().to_string(),
            value: String::from_utf8_lossy(value.as_bytes()).into_owned(),
        })
        .collect();
    let mut parsed = parse_request_headers(&[]).unwrap_or(ParsedRequestHeaders {
        fields: Vec::new(),
        body: RequestBodyKind::None,
        expect_continue: false,
        upgrade_requested: false,
        upgrade_protocols: Vec::new(),
        connection_tokens: HashSet::new(),
    });
    parsed.fields = fields;
    parsed.body = RequestBodyKind::None;
    parsed
}

enum H2Body {
    Complete(Vec<u8>),
    /// Data read before the limit was crossed; the stream still has more.
    Overflow(Vec<u8>),
}

async fn drain_h2_body_limited(recv: &mut h2::RecvStream, limit: usize) -> Result<H2Body> {
    let mut body = Vec::new();
    while let Some(chunk) = recv.data().await {
        let chunk = chunk.context("MITM HTTP/2 request body")?;
        let released = chunk.len();
        body.extend_from_slice(&chunk);
        let _ = recv.flow_control().release_capacity(released);
        if body.len() > limit {
            return Ok(H2Body::Overflow(body));
        }
    }
    Ok(H2Body::Complete(body))
}

async fn discard_h2_body(recv: &mut h2::RecvStream) -> Result<()> {
    while let Some(chunk) = recv.data().await {
        let chunk = chunk.context("MITM HTTP/2 request body")?;
        recv.flow_control()
            .release_capacity(chunk.len())
            .context("release MITM HTTP/2 request capacity")?;
    }
    Ok(())
}

async fn capture_discarded_h2_body(
    store: &Arc<crate::runtime::http_capture::HttpCaptureStore>,
    id: u64,
    recv: &mut h2::RecvStream,
) -> Result<()> {
    let Some(mut captured) = store.body_writer(id, true).await else {
        return discard_h2_body(recv).await;
    };
    while let Some(chunk) = recv.data().await {
        let chunk = chunk.context("MITM HTTP/2 request body")?;
        captured.observe(&chunk).await;
        recv.flow_control()
            .release_capacity(chunk.len())
            .context("release MITM HTTP/2 request capacity")?;
    }
    captured.finish().await;
    Ok(())
}

async fn send_h2_early(
    respond: &mut h2::server::SendResponse<bytes::Bytes>,
    response: &EarlyHttpResponse,
) -> Result<()> {
    let fields = response
        .location
        .as_ref()
        .map(|location| {
            vec![HeaderField {
                name: "location".into(),
                value: location.clone(),
            }]
        })
        .unwrap_or_default();
    send_h2_response(respond, response.status, &fields, Vec::new()).await
}

async fn send_h2_mapped(
    respond: &mut h2::server::SendResponse<bytes::Bytes>,
    mapped: &crate::runtime::http_inspect::map_local::MappedResponse,
    method: &str,
) -> Result<()> {
    let mut fields = mapped
        .headers
        .iter()
        .map(|(name, value)| HeaderField {
            name: name.clone(),
            value: value.clone(),
        })
        .collect::<Vec<_>>();
    if !fields
        .iter()
        .any(|field| field.name.eq_ignore_ascii_case("content-length"))
    {
        fields.push(HeaderField {
            name: "content-length".into(),
            value: mapped.body.len().to_string(),
        });
    }
    send_h2_response(
        respond,
        mapped.status,
        &fields,
        mapped.body_for_method(method).to_vec(),
    )
    .await
}

/// Sends a script mock response, including its trailer section, which lets a
/// gRPC mock return `grpc-status` / `grpc-message`.
async fn send_h2_mock(
    respond: &mut h2::server::SendResponse<bytes::Bytes>,
    mapped: crate::runtime::script::MockHttpResponse,
) -> Result<()> {
    let fields = |pairs: &[(String, String)]| {
        pairs
            .iter()
            .map(|(name, value)| HeaderField {
                name: name.clone(),
                value: value.clone(),
            })
            .collect::<Vec<_>>()
    };
    send_h2_response_with_trailers(
        respond,
        mapped.status,
        &fields(&mapped.headers),
        mapped.body,
        &fields(&mapped.trailers),
    )
    .await
}

async fn send_h2_response(
    respond: &mut h2::server::SendResponse<bytes::Bytes>,
    status: u16,
    fields: &[HeaderField],
    body: Vec<u8>,
) -> Result<()> {
    send_h2_response_with_trailers(respond, status, fields, body, &[]).await
}

async fn send_h2_response_with_trailers(
    respond: &mut h2::server::SendResponse<bytes::Bytes>,
    status: u16,
    fields: &[HeaderField],
    body: Vec<u8>,
    trailers: &[HeaderField],
) -> Result<()> {
    let trailer_map = h2_trailer_map(trailers)?;
    let ends_with_body = trailer_map.is_none();
    let mut send = start_h2_response(respond, status, fields, body.is_empty() && ends_with_body)?;
    if !body.is_empty() {
        send_h2_bytes(&mut send, Bytes::from(body), ends_with_body).await?;
    }
    if let Some(trailers) = trailer_map {
        send.send_trailers(trailers)
            .context("MITM HTTP/2 send trailers")?;
    }
    Ok(())
}

fn h2_trailer_map(trailers: &[HeaderField]) -> Result<Option<http::HeaderMap>> {
    if trailers.is_empty() {
        return Ok(None);
    }
    let mut map = http::HeaderMap::with_capacity(trailers.len());
    for field in trailers {
        let name = http::HeaderName::from_bytes(field.name.as_bytes())
            .with_context(|| format!("invalid HTTP/2 trailer name `{}`", field.name))?;
        let value = http::HeaderValue::from_str(&field.value)
            .with_context(|| format!("invalid HTTP/2 trailer value for `{}`", field.name))?;
        map.append(name, value);
    }
    Ok(Some(map))
}

fn start_h2_response(
    respond: &mut h2::server::SendResponse<Bytes>,
    status: u16,
    fields: &[HeaderField],
    end_stream: bool,
) -> Result<h2::SendStream<Bytes>> {
    let mut builder = http::Response::builder().status(status);
    for field in fields {
        if field.name.eq_ignore_ascii_case("connection")
            || field.name.eq_ignore_ascii_case("transfer-encoding")
            || field.name.eq_ignore_ascii_case("keep-alive")
        {
            continue;
        }
        builder = builder.header(field.name.as_str(), field.value.as_str());
    }
    let response = builder.body(()).context("MITM HTTP/2 response")?;
    respond
        .send_response(response, end_stream)
        .context("MITM HTTP/2 send response")
}

async fn send_h2_streaming_response(
    respond: &mut h2::server::SendResponse<Bytes>,
    status: u16,
    fields: &[HeaderField],
    prefix: Vec<u8>,
    body: &mut hyper::body::Incoming,
    capture: Option<(Arc<crate::runtime::http_capture::HttpCaptureStore>, u64)>,
) -> Result<()> {
    let mut captured = match capture.as_ref() {
        Some((store, id)) => store.body_writer(*id, false).await,
        None => None,
    };
    let mut send = start_h2_response(respond, status, fields, false)?;
    if !prefix.is_empty() {
        if let Some(captured) = captured.as_mut() {
            captured.observe(&prefix).await;
        }
        send_h2_bytes(&mut send, Bytes::from(prefix), false).await?;
    }
    while let Some(frame) = body.frame().await {
        let frame = match frame.context("MITM origin response body incomplete") {
            Ok(frame) => frame,
            Err(error) => {
                if let Some(captured) = captured.take() {
                    captured.finish_incomplete().await;
                }
                return Err(error);
            }
        };
        if let Some(data) = frame.data_ref() {
            if let Some(captured) = captured.as_mut() {
                captured.observe(data).await;
            }
            send_h2_bytes(&mut send, data.clone(), false).await?;
        } else if let Some(trailers) = frame.trailers_ref() {
            send.send_trailers(trailers.clone())
                .context("MITM HTTP/2 send trailers")?;
            capture_response_trailers(capture.as_ref(), &response_fields(trailers)).await;
            record_captured_response_body(capture, captured).await;
            return Ok(());
        }
    }
    send_h2_bytes(&mut send, Bytes::new(), true).await?;
    record_captured_response_body(capture, captured).await;
    Ok(())
}

async fn send_h2_bytes(
    send: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    end_stream: bool,
) -> Result<()> {
    if data.is_empty() {
        if end_stream {
            send.send_data(data, true)
                .context("MITM HTTP/2 finish body")?;
        }
        return Ok(());
    }
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let capacity = std::future::poll_fn(|context| send.poll_capacity(context))
            .await
            .context("MITM HTTP/2 response stream closed")?
            .context("MITM HTTP/2 response capacity")?;
        if capacity == 0 {
            continue;
        }
        let chunk = data.split_to(capacity.min(data.len()));
        let end = end_stream && data.is_empty();
        send.send_data(chunk, end)
            .context("MITM HTTP/2 send body")?;
    }
    Ok(())
}

pub(crate) async fn inspect_plaintext_http_session<S>(
    ctx: &InboundCtx,
    engine: &Arc<PolicyEngine>,
    client: S,
    prefix: &[u8],
    peer: SocketAddr,
    host: &str,
    port: u16,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    inspect_origin_http(
        ctx,
        engine,
        BufferedStream::new(client, prefix),
        peer,
        host,
        port,
        false,
    )
    .await
}

async fn inspect_origin_http<S>(
    ctx: &InboundCtx,
    engine: &Arc<PolicyEngine>,
    client: S,
    peer: SocketAddr,
    host: &str,
    port: u16,
    origin_tls: bool,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    with_exchange_scope(inspect_origin_http_requests(
        ctx, engine, client, peer, host, port, origin_tls,
    ))
    .await
}

async fn inspect_origin_http_requests<S>(
    ctx: &InboundCtx,
    engine: &Arc<PolicyEngine>,
    client: S,
    peer: SocketAddr,
    host: &str,
    port: u16,
    origin_tls: bool,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let skip = ctx
        .http_inspect
        .mitm
        .as_ref()
        .is_some_and(|mitm| mitm.skip_server_cert_verify);
    let scheme = if origin_tls { "https" } else { "http" };
    let protocol = if origin_tls { "HTTPS" } else { "HTTP" };
    let mut client = BufferedStream::new(client, &[]);
    let mut first_request = true;
    let mut reusable_origin: Option<(InspectOriginKey, InspectOriginStream)> = None;
    loop {
        let Some(header_bytes) = client.read_header_block().await? else {
            if first_request && origin_tls {
                info!(
                    %host,
                    port,
                    "MITM client closed after TLS handshake; host is likely protected by certificate pinning"
                );
            }
            return Ok(());
        };
        first_request = false;
        start_exchange();
        let header_text = std::str::from_utf8(&header_bytes).context("HTTP headers not utf-8")?;
        let mut lines = header_text.split("\r\n");
        let request_line = lines.next().unwrap_or("");
        let (method, target, version) = parse_request_line(request_line)?;
        if method.eq_ignore_ascii_case("CONNECT") {
            write_empty_response(&mut client, 400, "Bad Request").await?;
            return Ok(());
        }
        let mut headers = parse_request_headers(&lines.collect::<Vec<_>>())?;
        let mut request_url = if target.starts_with('/') {
            let implicit_port = if origin_tls { 443 } else { 80 };
            let authority = if port == implicit_port {
                host.to_string()
            } else if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            format!("{scheme}://{authority}{target}")
        } else {
            target.clone()
        };
        if let Err(error) = apply_plaintext_rewrites(ctx, &mut request_url, &mut headers) {
            if let Some(response) = error.downcast_ref::<EarlyHttpResponse>() {
                capture_early_response(
                    &ctx.http_capture,
                    &method,
                    &request_url,
                    &headers,
                    None,
                    response,
                )
                .await;
                client.write_all(&response.bytes()).await?;
                return Ok(());
            }
            return Err(error);
        }
        let original_request_body = headers.body;
        let mut request_body =
            take_rewritten_request_body(ctx, &request_url, &mut client, &mut headers).await?;
        let original_request_body_consumed =
            request_body.is_some() || !original_request_body.has_body();
        match apply_request_script(
            ctx,
            &method,
            &mut request_url,
            &mut headers,
            &mut request_body,
        )
        .await
        {
            Ok(Some(mapped)) => {
                capture_mock_response(
                    &ctx.http_capture,
                    &method,
                    &request_url,
                    &headers,
                    request_body.as_deref(),
                    &mapped,
                )
                .await;
                client.write_all(&mock_http_bytes(&mapped)).await?;
                return Ok(());
            }
            Ok(None) => {}
            Err(error) => {
                if let Some(response) = error.downcast_ref::<EarlyHttpResponse>() {
                    capture_early_response(
                        &ctx.http_capture,
                        &method,
                        &request_url,
                        &headers,
                        request_body.as_deref(),
                        response,
                    )
                    .await;
                    client.write_all(&response.bytes()).await?;
                    return Ok(());
                }
                return Err(error);
            }
        }
        if write_map_local_response(
            ctx,
            &mut client,
            &method,
            &headers,
            &request_url,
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
        let (dest_host, dest_port, path) =
            parse_absolute_url(&request_url, headers.upgrade_requested)?;
        let mut meta = base_meta(peer, ctx.in_port, &dest_host, dest_port, protocol);
        meta.url = Some(request_url.clone());
        meta.user_agent = headers.first_value("user-agent").map(str::to_string);
        meta.http_host = headers
            .first_value("host")
            .and_then(|value| split_host_port(value, dest_port).ok())
            .map(|(host, _)| host);
        let route = ctx.resolve_policy(meta).await;
        let capture_id = ctx
            .http_capture
            .begin(crate::runtime::http_capture::HttpCaptureBegin {
                capture_session: route.always_capture.clone(),
                connection_id: None,
                method: method.clone(),
                url: request_url.clone(),
                request_headers: capture_headers(&headers.fields),
                policy: Some(route.policy.clone()),
                process: route.process.clone(),
                client: route.client.clone(),
                modified: exchange_modified(),
            })
            .await;
        let capture = capture_id.map(|id| (Arc::clone(&ctx.http_capture), id));
        let origin_key = InspectOriginKey {
            host: dest_host.clone(),
            port: dest_port,
            policy: route.policy.clone(),
            resolved_addresses: InspectResolvedAddressesKey::from_resolved(
                &route.resolved_addresses,
            ),
            proxy_target: route.proxy_target.clone(),
            tls: origin_tls,
            skip_cert_verify: skip,
        };
        let reused = match reusable_origin.take() {
            Some((existing_key, mut remote)) => {
                if existing_key == origin_key && remote.is_idle() {
                    Some(remote)
                } else {
                    let _ = remote.shutdown().await;
                    None
                }
            }
            None => None,
        };
        let remote_result: Result<InspectOriginStream> = match reused {
            Some(remote) => Ok(remote),
            None => {
                dial_inspect_origin(
                    ctx,
                    engine,
                    &origin_key,
                    route.resolved_addresses,
                    route.proxy_target,
                )
                .await
            }
        };
        let mut remote = match remote_result {
            Ok(remote) => remote,
            Err(error) => {
                // Answer the waiting request like the HTTP proxy does, then
                // report the failure for the connection log.
                if let Some(policy) = crate::runtime::reject::policy_from_error(&error) {
                    if let Some(response) =
                        finish_http_reject(&mut client, ctx, &dest_host, &route.policy, policy)
                            .await?
                    {
                        complete_generated_capture(capture_id, &ctx.http_capture, &response).await;
                        return Err(error);
                    }
                } else {
                    let detail = format_error_chain(&error);
                    warn!(error = %detail, policy = %route.policy, "HTTP dial failed");
                    let response = write_error_response(
                        &mut client,
                        502,
                        "Bad Gateway",
                        ctx.general.show_error_page,
                        &dest_host,
                        &route.policy,
                        &detail,
                    )
                    .await?;
                    complete_generated_capture(capture_id, &ctx.http_capture, &response).await;
                    return Err(error);
                }
                if let Some(id) = capture_id {
                    ctx.http_capture.fail(id, format_error_chain(&error)).await;
                }
                return Err(error);
            }
        };
        let out = build_origin_request_head(
            &method, &path, &version, &dest_host, dest_port, &headers, true,
        );
        if let Err(error) = remote.write_all(out.as_bytes()).await {
            if let Some(id) = capture_id {
                ctx.http_capture.fail(id, error.to_string()).await;
            }
            return Err(error.into());
        }
        if headers.expect_continue && headers.body.has_body() {
            // The origin never sees Expect; let the client send its body now.
            client.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
            client.flush().await?;
        }
        if let Err(error) = write_or_forward_request_body(
            &mut client,
            &mut remote,
            &headers,
            original_request_body,
            original_request_body_consumed,
            request_body.as_deref(),
            capture.clone(),
        )
        .await
        {
            if let Some(id) = capture_id {
                ctx.http_capture.fail(id, format_error_chain(&error)).await;
            }
            return Err(error);
        }
        let response = forward_http_response(
            &mut remote,
            &mut client,
            &method,
            &version,
            &headers,
            ForwardResponseOptions {
                request_url: Some(request_url.as_str()),
                ctx: Some(ctx),
                preserve_origin: true,
                capture,
            },
        )
        .await;
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                if let Some(id) = capture_id {
                    ctx.http_capture.fail(id, format_error_chain(&error)).await;
                }
                return Err(error);
            }
        };
        match response {
            HttpResponseOutcome::Upgrade => {
                tokio::io::copy_bidirectional(&mut client, &mut remote).await?;
                return Ok(());
            }
            HttpResponseOutcome::Complete {
                downstream_keep_alive,
                origin_keep_alive,
            } => {
                if origin_keep_alive {
                    reusable_origin = Some((origin_key, remote));
                } else {
                    let _ = remote.shutdown().await;
                }
                if !downstream_keep_alive {
                    return Ok(());
                }
            }
        }
    }
}

async fn dial_inspect_origin(
    ctx: &InboundCtx,
    engine: &Arc<PolicyEngine>,
    key: &InspectOriginKey,
    resolved_addresses: ResolvedAddresses,
    proxy_target: Option<crate::runtime::dns::LocalProxyTarget>,
) -> Result<InspectOriginStream> {
    let stream = engine
        .dial_with_resolution(
            &key.policy,
            &key.host,
            key.port,
            resolved_addresses,
            Some(Arc::clone(&ctx.dns)),
            proxy_target,
        )
        .await?;
    let stream = if key.tls {
        crate::runtime::transport::tls::wrap_tls_stream_proxy_configured(
            stream,
            &key.host,
            Some(&key.host),
            key.skip_cert_verify,
            None,
            &["http/1.1".into()],
            None,
        )
        .await?
    } else {
        stream
    };
    Ok(BufferedStream::new(
        ActivityStream::remote(stream, ctx.activity.clone()),
        &[],
    ))
}

fn unbracket_uri_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
}

#[cfg(test)]
mod tests;
