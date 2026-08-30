//! HTTP proxy (CONNECT + absolute-form requests).

use crate::runtime::ProxyAuth;
use crate::runtime::group::{HttpForwardMetadata, PolicyEngine};
use crate::runtime::http_inspect::{
    BodyDirection, InspectAction, UrlRewriteOutcome, body::MAX_REWRITE_BODY,
};
use crate::runtime::inbound::{
    ActivityStream, InboundCtx, base_meta, log_outbound_connected, outbound_route_snapshot,
    record_data_plane_fallback_chain, record_data_plane_request,
};
use crate::runtime::reject::{RejectDecision, RejectPolicy};
use crate::runtime::script::ScriptKind;
use crate::runtime::stats::{ConnectionLog, format_error_chain};
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use futures_util::{StreamExt, stream};
use http_body_util::{BodyExt, Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::body::Frame;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::collections::HashSet;
use std::convert::Infallible;
use std::future::Future;
use std::io;
#[cfg(test)]
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tracing::{info, warn};

const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_MITM_H2_STREAMS: usize = 32;

type OriginRequestBody = UnsyncBoxBody<Bytes, io::Error>;

struct BufferedStream<S> {
    inner: S,
    buffered: Vec<u8>,
    buffered_reads: usize,
}

impl<S> BufferedStream<S> {
    fn new(inner: S, buffered: &[u8]) -> Self {
        Self {
            inner,
            buffered: buffered.to_vec(),
            buffered_reads: 0,
        }
    }

    fn take_buffered_reads(&mut self) -> usize {
        std::mem::take(&mut self.buffered_reads)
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
                let line = self.buffered.drain(..line_end).collect();
                self.buffered.drain(..2);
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
            buffer.put_slice(&self.buffered[..read]);
            self.buffered.drain(..read);
            self.buffered_reads = self.buffered_reads.saturating_add(read);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(context, buffer)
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
    let mut client = BufferedStream::new(client, first);
    loop {
        let Some(header_bytes) = client.read_header_block().await? else {
            return Ok(());
        };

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
                    client.write_all(&mock_http_bytes(&mapped)).await?;
                    return Ok(());
                }
                Ok(None) => {}
                Err(error) => {
                    if let Some(response) = error.downcast_ref::<EarlyHttpResponse>() {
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
            record_data_plane_request(&conn_log, cid, &route, &host).await;
            if let Some(policy) = crate::runtime::reject::RejectPolicy::from_name(&policy_name) {
                record_data_plane_fallback_chain(&policy_name);
                info!(%peer, %host, port, id = cid, "HTTP CONNECT");
                finish_connect_reject(&mut client, &ctx, &host, policy).await;
                conn_log
                    .finish(cid, false, Some(format!("rejected by {policy}")))
                    .await;
                return Ok(());
            }
            let intercept = ctx
                .http_inspect
                .mitm
                .as_ref()
                .is_some_and(|mitm| mitm.should_intercept(peer.ip(), &host, port));
            if intercept {
                info!(%peer, %host, port, id = cid, "HTTP CONNECT MITM");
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
                            ctx.activity.add_upload_bytes(client.buffered.len());
                            relay(client, remote).await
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
        if write_map_local_response(&ctx, &mut client, &headers, &target).await? {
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
        record_data_plane_request(&conn_log, cid, &route, &host).await;
        if let Some(policy) = crate::runtime::reject::RejectPolicy::from_name(&policy_name) {
            record_data_plane_fallback_chain(&policy_name);
            info!(%peer, %method, %host, port, id = cid, "HTTP request");
            finish_http_reject(&mut client, &ctx, &host, &policy_name, policy).await?;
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
                            .map(|address| absolute_target_with_host(&target, address))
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
                    None => {
                        build_origin_request_head(&method, &path, &version, &host, port, &headers)
                    }
                };
                let response: Result<HttpResponseOutcome> = connection
                    .run(async {
                        remote.write_all(out.as_bytes()).await?;
                        if headers.expect_continue && headers.body.has_body() {
                            client.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
                        }
                        write_or_forward_request_body(
                            &ctx,
                            &mut client,
                            &mut remote,
                            &headers,
                            original_request_body,
                            original_request_body_consumed,
                            request_body.as_deref(),
                        )
                        .await?;
                        forward_http_response(
                            &mut remote,
                            &mut client,
                            &method,
                            &version,
                            &headers,
                            Some(target.as_str()),
                            Some(&ctx),
                        )
                        .await
                    })
                    .await;
                match response {
                    Ok(HttpResponseOutcome::Upgrade) => {
                        ctx.activity.add_upload_bytes(client.buffered.len());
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
                    Ok(HttpResponseOutcome::Complete { keep_alive }) => {
                        let _ = remote.shutdown().await;
                        conn_log.finish(cid, true, None).await;
                        keep_alive
                    }
                    Err(error) => {
                        let _ = remote.shutdown().await;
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
                conn_log
                    .finish(cid, false, Some(format_error_chain(&error)))
                    .await;
                return Ok(());
            }
            Err(error) => {
                record_data_plane_fallback_chain(&policy_name);
                if let Some(policy) = crate::runtime::reject::policy_from_error(&error) {
                    finish_http_reject(&mut client, &ctx, &host, &policy_name, policy).await?;
                    conn_log
                        .finish(cid, false, Some(format_error_chain(&error)))
                        .await;
                    return Ok(());
                }
                let detail = format_error_chain(&error);
                warn!(error = %detail, %policy_name, id = cid, "HTTP dial failed");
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
    Complete { keep_alive: bool },
    Upgrade,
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
    let mut fields = Vec::new();
    for line in header_lines {
        if !line.is_empty() {
            fields.push(parse_header_field(line)?);
        }
    }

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

    let body = if request_method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || matches!(status, 204 | 304)
    {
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

async fn forward_http_response<R, S>(
    remote: &mut BufferedStream<R>,
    client: &mut BufferedStream<S>,
    request_method: &str,
    request_version: &str,
    request_headers: &ParsedRequestHeaders,
    request_url: Option<&str>,
    ctx: Option<&InboundCtx>,
) -> Result<HttpResponseOutcome>
where
    R: AsyncRead + Unpin,
    S: AsyncWrite + Unpin,
{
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
            let _ =
                apply_response_script(ctx, request_url.unwrap_or(""), &mut response, Vec::new())
                    .await?;
        }
        if let Some(rewritten) =
            take_rewritten_response_body(ctx, request_url.unwrap_or(""), remote, &mut response)
                .await?
        {
            let rewritten = if response_script_needs_body {
                apply_response_script(ctx, request_url.unwrap_or(""), &mut response, rewritten)
                    .await?
            } else {
                rewritten
            };
            let self_delimited = true;
            let keep_alive =
                request_allows_persistence(request_version, request_headers) && self_delimited;
            client
                .write_all(build_downstream_response_head(&response, Some(keep_alive)).as_bytes())
                .await?;
            client.write_all(&rewritten).await?;
            return Ok(HttpResponseOutcome::Complete { keep_alive });
        }
        if response.status == 101 {
            validate_upgrade_response(&response, request_headers)?;
            client
                .write_all(build_downstream_upgrade_head(&response).as_bytes())
                .await?;
            return Ok(HttpResponseOutcome::Upgrade);
        }

        let self_delimited = response.body != ResponseBodyKind::UntilEof;
        let keep_alive =
            request_allows_persistence(request_version, request_headers) && self_delimited;
        client
            .write_all(build_downstream_response_head(&response, Some(keep_alive)).as_bytes())
            .await?;
        match response.body {
            ResponseBodyKind::None => {}
            ResponseBodyKind::ContentLength(length) => {
                let copied = tokio::io::copy(&mut (&mut *remote).take(length), client).await?;
                if copied != length {
                    bail!("remote closed before response Content-Length body completed");
                }
            }
            ResponseBodyKind::Chunked => forward_chunked_body(remote, client).await?,
            ResponseBodyKind::UntilEof => {
                tokio::io::copy(remote, client).await?;
            }
        }
        return Ok(HttpResponseOutcome::Complete { keep_alive });
    }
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
    let mut fields = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        fields.push(parse_header_field(line)?);
    }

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
    let upgrade_protocols = parse_upgrade_protocols(&fields)?;
    let connection_upgrade = connection_tokens.contains("upgrade");
    if connection_upgrade != !upgrade_protocols.is_empty() {
        bail!("Upgrade requires both the Upgrade header and `Connection: Upgrade`");
    }
    let upgrade_requested = connection_upgrade;

    Ok(ParsedRequestHeaders {
        fields,
        body,
        expect_continue,
        upgrade_requested,
        upgrade_protocols,
        connection_tokens,
    })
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
    if value
        .bytes()
        .any(|byte| (byte < b' ' && byte != b'\t') || byte == 0x7f)
    {
        bail!("invalid control byte in HTTP header value");
    }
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

fn absolute_target_with_host(target: &str, address: std::net::IpAddr) -> Result<String> {
    let mut url = reqwest::Url::parse(target).context("invalid absolute HTTP target")?;
    url.set_ip_host(address)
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

async fn forward_chunked_body<S, W>(client: &mut BufferedStream<S>, remote: &mut W) -> Result<()>
where
    S: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    const MAX_CHUNK_LINE: usize = 8 * 1024;
    const MAX_TRAILER_BYTES: usize = 64 * 1024;
    const MAX_TRAILER_FIELDS: usize = 256;

    loop {
        let line = client.read_crlf_line(MAX_CHUNK_LINE).await?;
        let line_text = std::str::from_utf8(&line).context("chunk line is not UTF-8")?;
        let size_text = line_text
            .split_once(';')
            .map_or(line_text, |(size, _)| size);
        let size_text = size_text.trim();
        if size_text.is_empty() || !size_text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            bail!("invalid chunk size");
        }
        let size = u64::from_str_radix(size_text, 16).context("chunk size out of range")?;
        remote.write_all(format!("{size:x}\r\n").as_bytes()).await?;

        if size == 0 {
            let mut trailer_bytes = 0usize;
            let mut trailer_fields = 0usize;
            loop {
                let trailer = client.read_crlf_line(MAX_CHUNK_LINE).await?;
                trailer_bytes = trailer_bytes.saturating_add(trailer.len() + 2);
                if trailer_bytes > MAX_TRAILER_BYTES {
                    bail!("HTTP chunk trailers too large");
                }
                if trailer.is_empty() {
                    remote.write_all(b"\r\n").await?;
                    return Ok(());
                }
                trailer_fields += 1;
                if trailer_fields > MAX_TRAILER_FIELDS {
                    bail!("too many HTTP chunk trailers");
                }
                let trailer_text =
                    std::str::from_utf8(&trailer).context("chunk trailer is not UTF-8")?;
                let field = parse_header_field(trailer_text)?;
                if matches!(
                    field.name.to_ascii_lowercase().as_str(),
                    "content-length"
                        | "transfer-encoding"
                        | "host"
                        | "connection"
                        | "proxy-connection"
                ) {
                    bail!("prohibited chunk trailer `{}`", field.name);
                }
                remote.write_all(&trailer).await?;
                remote.write_all(b"\r\n").await?;
            }
        }

        let copied = tokio::io::copy(&mut (&mut *client).take(size), remote).await?;
        if copied != size {
            bail!("client closed before chunk completed");
        }
        let mut terminator = [0u8; 2];
        client.read_exact(&mut terminator).await?;
        if terminator != *b"\r\n" {
            bail!("invalid chunk terminator");
        }
        remote.write_all(b"\r\n").await?;
    }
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
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    match ctx.general.reject_tracker.decide(policy, host) {
        RejectDecision::Drop => {
            crate::runtime::reject::hold_drop().await;
            Ok(())
        }
        RejectDecision::Respond(RejectPolicy::TinyGif | RejectPolicy::Image) => {
            write_content_response(client, "image/gif", TINY_TRANSPARENT_GIF).await
        }
        RejectDecision::Respond(RejectPolicy::Dictionary) => {
            write_content_response(client, "application/json", b"{}").await
        }
        RejectDecision::Respond(RejectPolicy::Array) => {
            write_content_response(client, "application/json", b"[]").await
        }
        RejectDecision::Respond(RejectPolicy::Video | RejectPolicy::NoVideo) => {
            write_content_response(client, "video/mp4", &[]).await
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
        }
        RejectDecision::Respond(RejectPolicy::Drop) => unreachable!("DROP never responds"),
    }
}

const TINY_TRANSPARENT_GIF: &[u8] = b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff!\xf9\x04\x01\0\0\0\0,\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0;";

async fn write_content_response<S>(client: &mut S, content_type: &str, body: &[u8]) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    client.write_all(head.as_bytes()).await?;
    client.write_all(body).await?;
    Ok(())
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
    let Ok(decoded) = b64_decode_std(token.trim()) else {
        return false;
    };
    let Some((username, password)) = decoded.split_once(':') else {
        return false;
    };
    auth.verify(username, password)
}

fn b64_decode_std(input: &str) -> Result<String, ()> {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    for c in input.bytes() {
        if c == b'=' {
            break;
        }
        let v = T.iter().position(|&x| x == c).ok_or(())? as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    String::from_utf8(bytes).map_err(|_| ())
}

async fn write_error_response<S>(
    client: &mut S,
    status: u16,
    reason: &str,
    show_page: bool,
    host: &str,
    policy: &str,
    detail: &str,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    if show_page {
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
    } else {
        let resp =
            format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        client.write_all(resp.as_bytes()).await?;
    }
    Ok(())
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
const MAX_RELAY_BUFFER_SIZE: usize = 32 * 1024;
const RELAY_TASK_ABORT_GRACE: std::time::Duration = std::time::Duration::from_millis(25);
const SNELL_HALF_CLOSE_GRACE: std::time::Duration = std::time::Duration::from_millis(25);

async fn copy_then_shutdown<R, W>(read: &mut R, write: &mut W) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // Keep idle and low-volume connections cheap, while allowing sustained
    // transfers to grow to the larger throughput-oriented buffer.
    let mut buf = vec![0u8; INITIAL_RELAY_BUFFER_SIZE];
    loop {
        let n = read
            .read(&mut buf)
            .await
            .map_err(|error| relay_io_error("read", error))?;
        if n == 0 {
            break;
        }
        write
            .write_all(&buf[..n])
            .await
            .map_err(|error| relay_io_error("write", error))?;
        if n == buf.len() && buf.len() < MAX_RELAY_BUFFER_SIZE {
            buf.resize((buf.len() * 2).min(MAX_RELAY_BUFFER_SIZE), 0);
        }
    }
    write
        .shutdown()
        .await
        .map_err(|error| relay_io_error("shutdown", error))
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
    // Two independent tasks instead of copy_bidirectional: outbound poll_read
    // blocks in place (e.g. waiting for a VMess/Hysteria2 response header that
    // the server only flushes once request bytes flow), and copy_bidirectional
    // polls both directions from one task, so a blocked read would starve the
    // write side and deadlock request/response exchange.
    let (mut a_read, mut a_write) = tokio::io::split(a);
    let (mut b_read, mut b_write) = tokio::io::split(b);
    tracing::debug!("relay: spawning two copy tasks");
    let client_to_remote =
        tokio::spawn(async move { copy_then_shutdown(&mut a_read, &mut b_write).await });
    let remote_to_client =
        tokio::spawn(async move { copy_then_shutdown(&mut b_read, &mut a_write).await });
    let mut tasks = RelayTasks {
        client_to_remote,
        remote_to_client,
    };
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
    // Cooperative I/O tasks normally stop immediately, but some protocol
    // adapters can block inside a single poll. Never turn an already-known
    // relay result into another unbounded wait while reclaiming its peer.
    let _ = tokio::time::timeout(RELAY_TASK_ABORT_GRACE, task).await;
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

#[cfg(test)]
fn finish_relay_tasks(
    client_to_remote: std::result::Result<std::io::Result<()>, tokio::task::JoinError>,
    remote_to_client: std::result::Result<std::io::Result<()>, tokio::task::JoinError>,
) -> Result<()> {
    let client_closed = relay_task_ended_normally(&client_to_remote);
    finish_relay_task("client->remote", client_to_remote, false)?;
    finish_relay_task("remote->client", remote_to_client, client_closed).map(|_| ())
}

#[cfg(test)]
fn relay_task_ended_normally(
    result: &std::result::Result<std::io::Result<()>, tokio::task::JoinError>,
) -> bool {
    matches!(result, Ok(Ok(())))
        || matches!(result, Ok(Err(error)) if is_expected_relay_close(error))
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

fn split_host_port(target: &str, default_port: u16) -> Result<(String, u16)> {
    if target.contains('@') {
        bail!("userinfo is not allowed in an HTTP authority");
    }
    let authority: http::uri::Authority = target.parse().context("invalid HTTP authority")?;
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

async fn write_map_local_response<S>(
    ctx: &InboundCtx,
    client: &mut BufferedStream<S>,
    headers: &ParsedRequestHeaders,
    url: &str,
) -> Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(mapped) = ctx.http_inspect.map_local.resolve(url).await? else {
        return Ok(false);
    };
    discard_request_body(client, headers).await?;
    client.write_all(&mapped.bytes()).await?;
    Ok(true)
}

async fn discard_request_body<S>(
    client: &mut BufferedStream<S>,
    headers: &ParsedRequestHeaders,
) -> Result<()>
where
    S: AsyncRead + Unpin,
{
    discard_request_body_kind(client, headers.body).await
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
    !headers.expect_continue
        && !headers.upgrade_requested
        && !has_non_identity_content_encoding(&headers.fields)
        && !matches!(headers.body, RequestBodyKind::Chunked)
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

async fn take_rewritten_request_body<S>(
    ctx: &InboundCtx,
    url: &str,
    client: &mut BufferedStream<S>,
    headers: &mut ParsedRequestHeaders,
) -> Result<Option<Vec<u8>>>
where
    S: AsyncRead + Unpin,
{
    let script = matching_http_script(ctx, ScriptKind::HttpRequest, url);
    let script_wants = script.as_ref().is_some_and(|script| script.requires_body);
    let rewrite_wants = ctx.http_inspect.body.wants(BodyDirection::Request, url);
    if !script_wants && !rewrite_wants {
        return Ok(None);
    }
    if !can_buffer_request_body(headers) {
        return Ok(None);
    }
    let length = match headers.body {
        RequestBodyKind::None | RequestBodyKind::ContentLength(0) => 0,
        RequestBodyKind::ContentLength(length) => length,
        RequestBodyKind::Chunked => return Ok(None),
    };
    if let Some(script) = script.as_ref().filter(|script| script.requires_body)
        && length as usize > script.max_size
    {
        bail!(
            "http-request script `{}` body exceeds max-size {}",
            script.name,
            script.max_size
        );
    }
    if rewrite_wants && !script_wants && length as usize > MAX_REWRITE_BODY {
        return Ok(None);
    }
    let mut body = match headers.body {
        RequestBodyKind::None | RequestBodyKind::ContentLength(0) => Vec::new(),
        RequestBodyKind::ContentLength(length) => {
            let mut body = vec![0u8; usize::try_from(length).context("request body too large")?];
            client.read_exact(&mut body).await?;
            body
        }
        RequestBodyKind::Chunked => return Ok(None),
    };
    if rewrite_wants && body.len() <= MAX_REWRITE_BODY {
        ctx.http_inspect
            .body
            .apply(BodyDirection::Request, url, &mut body);
    }
    headers.set_content_length(body.len() as u64);
    Ok(Some(body))
}

async fn write_or_forward_request_body<R, S>(
    ctx: &InboundCtx,
    client: &mut BufferedStream<S>,
    remote: &mut BufferedStream<R>,
    headers: &ParsedRequestHeaders,
    original_body: RequestBodyKind,
    original_body_consumed: bool,
    rewritten: Option<&[u8]>,
) -> Result<()>
where
    R: AsyncWrite + Unpin,
    S: AsyncRead + Unpin,
{
    if let Some(body) = rewritten {
        if !original_body_consumed {
            discard_request_body_kind(client, original_body).await?;
        }
        remote.write_all(body).await?;
        ctx.activity.add_upload_bytes(body.len());
        return Ok(());
    }
    match headers.body {
        RequestBodyKind::None => {}
        RequestBodyKind::ContentLength(length) => {
            forward_content_length(client, remote, length).await?;
            ctx.activity.add_upload_bytes(client.take_buffered_reads());
        }
        RequestBodyKind::Chunked => {
            forward_chunked_body(client, remote).await?;
            ctx.activity.add_upload_bytes(client.take_buffered_reads());
        }
    }
    Ok(())
}

async fn take_rewritten_response_body<R>(
    ctx: Option<&InboundCtx>,
    url: &str,
    remote: &mut BufferedStream<R>,
    response: &mut ParsedResponseHead,
) -> Result<Option<Vec<u8>>>
where
    R: AsyncRead + Unpin,
{
    let Some(ctx) = ctx else {
        return Ok(None);
    };
    let script = matching_http_script(ctx, ScriptKind::HttpResponse, url);
    let script_wants = script.as_ref().is_some_and(|script| script.requires_body);
    let rewrite_wants = ctx.http_inspect.body.wants(BodyDirection::Response, url);
    if !script_wants && !rewrite_wants {
        return Ok(None);
    }
    if has_non_identity_content_encoding(&response.fields) {
        return Ok(None);
    }
    let length = match response.body {
        ResponseBodyKind::None => 0,
        ResponseBodyKind::ContentLength(length) => length,
        _ => return Ok(None),
    };
    if let Some(script) = script.as_ref().filter(|script| script.requires_body)
        && length as usize > script.max_size
    {
        return Ok(None);
    }
    if rewrite_wants && !script_wants && length as usize > MAX_REWRITE_BODY {
        return Ok(None);
    }
    let mut body = match response.body {
        ResponseBodyKind::None => Vec::new(),
        ResponseBodyKind::ContentLength(length) => {
            let mut body = vec![0u8; usize::try_from(length).context("response body too large")?];
            remote.read_exact(&mut body).await?;
            body
        }
        _ => return Ok(None),
    };
    if rewrite_wants && body.len() <= MAX_REWRITE_BODY {
        ctx.http_inspect
            .body
            .apply(BodyDirection::Response, url, &mut body);
    }
    response.set_content_length(body.len() as u64);
    Ok(Some(body))
}

impl ParsedResponseHead {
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
        return Ok(Some(response));
    }
    if result.url != *target {
        let (host, port, _) = parse_absolute_url(&result.url, headers.upgrade_requested)?;
        let implicit = if result.url.starts_with("https://") {
            443
        } else {
            80
        };
        headers.set_or_replace_host(&host, port, implicit);
        *target = result.url;
    }
    if !result.headers.is_empty() {
        headers.set_pairs(result.headers);
    }
    if let Some(next_body) = result.body {
        headers.set_content_length(next_body.len() as u64);
        *body = Some(next_body);
    }
    Ok(None)
}

async fn apply_response_script(
    ctx: Option<&InboundCtx>,
    url: &str,
    response: &mut ParsedResponseHead,
    body: Vec<u8>,
) -> Result<Vec<u8>> {
    Ok(
        apply_response_script_optional(ctx, url, response, Some(body))
            .await?
            .unwrap_or_default(),
    )
}

async fn apply_response_script_optional(
    ctx: Option<&InboundCtx>,
    url: &str,
    response: &mut ParsedResponseHead,
    body: Option<Vec<u8>>,
) -> Result<Option<Vec<u8>>> {
    let Some(ctx) = ctx else {
        return Ok(body);
    };
    let Some(runtime) = ctx.router.current_script_runtime() else {
        return Ok(body);
    };
    let Some(result) = runtime
        .run_http_response(url, response.status, &response.pairs(), body.as_deref())
        .await?
    else {
        return Ok(body);
    };
    if result.abort {
        bail!("http-response script aborted the connection");
    }
    if let Some(status) = result.status {
        response.status = status;
        response.status_line = format!("HTTP/1.1 {status}");
    }
    if let Some(headers) = result.headers {
        response.fields = headers
            .into_iter()
            .map(|(name, value)| HeaderField { name, value })
            .collect();
    }
    if let Some(body) = result.body {
        response.set_content_length(body.len() as u64);
        return Ok(Some(body));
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
    let mut fields = headers.pairs();
    ctx.http_inspect
        .rewrite
        .apply_request_headers(target, &mut fields)?;
    headers.set_pairs(fields);
    match ctx
        .http_inspect
        .rewrite
        .apply_url_rewrite(target, headers.first_value("host"), None)
    {
        UrlRewriteOutcome::Unchanged => Ok(()),
        UrlRewriteOutcome::Reject => Err(EarlyHttpResponse::reject().into()),
        UrlRewriteOutcome::Redirect { status, location } => {
            Err(EarlyHttpResponse::redirect(status, location).into())
        }
        UrlRewriteOutcome::Header { url } => {
            let (host, port, _) = parse_absolute_url(&url, headers.upgrade_requested)?;
            let implicit = if url.starts_with("https://") { 443 } else { 80 };
            headers.set_or_replace_host(&host, port, implicit);
            *target = url;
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
    let mut fields = response
        .fields
        .iter()
        .map(|field| (field.name.clone(), field.value.clone()))
        .collect();
    ctx.http_inspect
        .rewrite
        .apply_response_headers(url, &mut fields)?;
    response.fields = fields
        .into_iter()
        .map(|(name, value)| HeaderField { name, value })
        .collect();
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

pub(crate) async fn run_inspect_session<S>(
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
    let acceptor = tokio_rustls::TlsAcceptor::from(mitm.server_config(host)?);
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
    let mut connection = h2::server::Builder::new()
        .max_concurrent_streams(MAX_MITM_H2_STREAMS as u32)
        .handshake::<_, bytes::Bytes>(tls)
        .await
        .context("MITM HTTP/2 handshake")?;
    serve_mitm_h2_streams(&mut connection, |request, respond| async move {
        if let Err(error) = handle_h2_stream(ctx, engine, request, respond, peer, host, port).await
        {
            warn!(%peer, %host, port, error = %error, "MITM HTTP/2 stream failed");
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
            request = connection.accept(), if accepting && streams.len() < MAX_MITM_H2_STREAMS => {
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
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<bytes::Bytes>,
    peer: SocketAddr,
    default_host: &str,
    default_port: u16,
) -> Result<()> {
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
        (Some(script), true) => Some(script.max_size.max(MAX_REWRITE_BODY)),
        (Some(script), false) => Some(script.max_size),
        (None, true) => Some(MAX_REWRITE_BODY),
        (None, false) => None,
    };
    let mut request_body = if let Some(limit) = body_limit {
        let body = drain_h2_body_limited(&mut recv_body, limit).await?;
        if let Some(script) = script.as_ref().filter(|script| script.requires_body)
            && body.len() > script.max_size
        {
            bail!(
                "http-request script `{}` body exceeds max-size {}",
                script.name,
                script.max_size
            );
        }
        Some(body)
    } else {
        None
    };
    if rewrite_wants
        && let Some(body) = request_body.as_mut()
        && body.len() <= MAX_REWRITE_BODY
    {
        ctx.http_inspect
            .body
            .apply(BodyDirection::Request, &request_url, body);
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
            send_h2_response(
                &mut respond,
                mapped.status,
                &mapped
                    .headers
                    .iter()
                    .map(|(name, value)| HeaderField {
                        name: name.clone(),
                        value: value.clone(),
                    })
                    .collect::<Vec<_>>(),
                mapped.body,
            )
            .await?;
            return Ok(());
        }
        Ok(None) => {}
        Err(error) => {
            if let Some(response) = error.downcast_ref::<EarlyHttpResponse>() {
                send_h2_early(&mut respond, response).await?;
                return Ok(());
            }
            return Err(error);
        }
    }
    if let Some(mapped) = ctx.http_inspect.map_local.resolve(&request_url).await? {
        if request_body.is_none() {
            let _ = discard_h2_body(&mut recv_body).await;
        }
        send_h2_mapped(&mut respond, &mapped).await?;
        return Ok(());
    }
    if let Some(body) = request_body.as_ref() {
        headers.set_content_length(body.len() as u64);
    }
    let body = match request_body.take() {
        Some(body) => full_origin_body(body),
        None => streaming_origin_body(recv_body),
    };
    let (dest_host, dest_port, path) = parse_absolute_url(&request_url, headers.upgrade_requested)?;
    let mut meta = base_meta(peer, ctx.in_port, &dest_host, dest_port, "HTTPS");
    meta.url = Some(request_url.clone());
    meta.user_agent = headers.first_value("user-agent").map(str::to_string);
    meta.http_host = headers
        .first_value("host")
        .and_then(|value| split_host_port(value, dest_port).ok())
        .map(|(host, _)| host);
    let route = ctx.resolve_policy(meta).await;
    let stream = engine
        .dial_with_resolution(
            &route.policy,
            &dest_host,
            dest_port,
            route.resolved_addresses,
            Some(Arc::clone(&ctx.dns)),
            route.proxy_target,
        )
        .await?;
    let skip = ctx
        .http_inspect
        .mitm
        .as_ref()
        .is_some_and(|mitm| mitm.skip_server_cert_verify);
    let (stream, negotiated) = crate::runtime::outbound::trojan::wrap_tls_stream_negotiated(
        stream,
        &dest_host,
        Some(&dest_host),
        skip,
        &["h2".into(), "http/1.1".into()],
    )
    .await?;
    let stream = ActivityStream::remote(stream, ctx.activity.clone());
    let (origin_response, _driver) = if negotiated.as_deref() == Some(b"h2") {
        fetch_origin_http2(
            stream, &method, &dest_host, dest_port, &path, &headers, body,
        )
        .await?
    } else {
        fetch_origin_http1(
            stream, &method, &dest_host, dest_port, &path, &headers, body,
        )
        .await?
    };
    let (parts, mut origin_body) = origin_response.into_parts();
    let status = parts.status.as_u16();
    let fields = response_fields(&parts.headers);
    let mut response = ParsedResponseHead {
        status_line: format!("HTTP/1.1 {status}"),
        status,
        fields,
        body: response_body_kind(&parts.headers),
        upgrade_protocols: Vec::new(),
        connection_tokens: HashSet::new(),
    };
    apply_response_rewrites(Some(ctx), &request_url, &mut response)?;
    let encoded = has_non_identity_content_encoding(&response.fields);
    let content_length = header_content_length(&parts.headers);
    let response_script = matching_http_script(ctx, ScriptKind::HttpResponse, &request_url);
    let script_wants = !encoded
        && response_script
            .as_ref()
            .is_some_and(|script| script.requires_body)
        && content_length.is_none_or(|length| {
            response_script
                .as_ref()
                .is_some_and(|script| length <= script.max_size as u64)
        });
    let rewrite_wants = !encoded
        && ctx
            .http_inspect
            .body
            .wants(BodyDirection::Response, &request_url)
        && content_length.is_none_or(|length| length <= MAX_REWRITE_BODY as u64);

    if response_script
        .as_ref()
        .is_some_and(|script| !script.requires_body)
        && let Some(body) =
            apply_response_script_optional(Some(ctx), &request_url, &mut response, None).await?
    {
        return send_h2_response(&mut respond, response.status, &response.fields, body).await;
    }

    let buffer_limit = match (
        response_script.as_ref().filter(|_| script_wants),
        rewrite_wants,
    ) {
        (Some(script), true) => Some(script.max_size.max(MAX_REWRITE_BODY)),
        (Some(script), false) => Some(script.max_size),
        (None, true) => Some(MAX_REWRITE_BODY),
        (None, false) => None,
    };
    if let Some(limit) = buffer_limit {
        match collect_hyper_body_limited(&mut origin_body, limit).await? {
            LimitedBody::Complete(mut body) => {
                if rewrite_wants {
                    ctx.http_inspect
                        .body
                        .apply(BodyDirection::Response, &request_url, &mut body);
                }
                if script_wants {
                    body =
                        apply_response_script(Some(ctx), &request_url, &mut response, body).await?;
                } else {
                    response.set_content_length(body.len() as u64);
                }
                send_h2_response(&mut respond, response.status, &response.fields, body).await
            }
            LimitedBody::Overflow(prefix) => {
                send_h2_streaming_response(
                    &mut respond,
                    response.status,
                    &response.fields,
                    prefix,
                    &mut origin_body,
                )
                .await
            }
        }
    } else {
        send_h2_streaming_response(
            &mut respond,
            response.status,
            &response.fields,
            Vec::new(),
            &mut origin_body,
        )
        .await
    }
}

async fn fetch_origin_http1<S>(
    stream: S,
    method: &str,
    dest_host: &str,
    dest_port: u16,
    path: &str,
    headers: &ParsedRequestHeaders,
    body: OriginRequestBody,
) -> Result<(http::Response<hyper::body::Incoming>, AbortOnDrop)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(stream))
        .await
        .context("MITM origin HTTP/1.1 handshake")?;
    let driver = AbortOnDrop(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let request =
        build_hyper_origin_request(method, dest_host, dest_port, path, headers, body, false)?;
    let response = sender
        .send_request(request)
        .await
        .context("MITM origin HTTP/1.1 request")?;
    Ok((response, driver))
}

async fn fetch_origin_http2<S>(
    stream: S,
    method: &str,
    dest_host: &str,
    dest_port: u16,
    path: &str,
    headers: &ParsedRequestHeaders,
    body: OriginRequestBody,
) -> Result<(http::Response<hyper::body::Incoming>, AbortOnDrop)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .context("MITM origin HTTP/2 handshake")?;
    let driver = AbortOnDrop(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let request =
        build_hyper_origin_request(method, dest_host, dest_port, path, headers, body, true)?;
    let response = sender
        .send_request(request)
        .await
        .context("MITM origin HTTP/2 request")?;
    Ok((response, driver))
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

fn streaming_origin_body(recv: h2::RecvStream) -> OriginRequestBody {
    let body = stream::try_unfold(recv, |mut recv| async move {
        let Some(chunk) = recv.data().await.transpose().map_err(io::Error::other)? else {
            return Ok(None);
        };
        recv.flow_control()
            .release_capacity(chunk.len())
            .map_err(io::Error::other)?;
        Ok::<_, io::Error>(Some((Frame::data(chunk), recv)))
    });
    StreamBody::new(body).boxed_unsync()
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
    Complete(Vec<u8>),
    Overflow(Vec<u8>),
}

async fn collect_hyper_body_limited(
    body: &mut hyper::body::Incoming,
    limit: usize,
) -> Result<LimitedBody> {
    let mut collected = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.context("MITM origin response body")?;
        if let Some(data) = frame.data_ref() {
            collected.extend_from_slice(data);
            if collected.len() > limit {
                return Ok(LimitedBody::Overflow(collected));
            }
        }
    }
    Ok(LimitedBody::Complete(collected))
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

async fn drain_h2_body_limited(recv: &mut h2::RecvStream, limit: usize) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = recv.data().await {
        let chunk = chunk.context("MITM HTTP/2 request body")?;
        if body.len().saturating_add(chunk.len()) > limit {
            bail!("MITM HTTP/2 request body exceeds {limit} bytes");
        }
        let released = chunk.len();
        body.extend_from_slice(&chunk);
        let _ = recv.flow_control().release_capacity(released);
    }
    Ok(body)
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
) -> Result<()> {
    let fields = mapped
        .headers
        .iter()
        .map(|(name, value)| HeaderField {
            name: name.clone(),
            value: value.clone(),
        })
        .collect::<Vec<_>>();
    send_h2_response(respond, mapped.status, &fields, mapped.body.clone()).await
}

async fn send_h2_response(
    respond: &mut h2::server::SendResponse<bytes::Bytes>,
    status: u16,
    fields: &[HeaderField],
    body: Vec<u8>,
) -> Result<()> {
    let mut send = start_h2_response(respond, status, fields, body.is_empty())?;
    if !body.is_empty() {
        send_h2_bytes(&mut send, Bytes::from(body), true).await?;
    }
    Ok(())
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
) -> Result<()> {
    let mut send = start_h2_response(respond, status, fields, false)?;
    if !prefix.is_empty() {
        send_h2_bytes(&mut send, Bytes::from(prefix), false).await?;
    }
    while let Some(frame) = body.frame().await {
        let frame = frame.context("MITM origin response body")?;
        if let Some(data) = frame.data_ref() {
            send_h2_bytes(&mut send, data.clone(), false).await?;
        } else if let Some(trailers) = frame.trailers_ref() {
            send.send_trailers(trailers.clone())
                .context("MITM HTTP/2 send trailers")?;
            return Ok(());
        }
    }
    send_h2_bytes(&mut send, Bytes::new(), true).await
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
    let skip = ctx
        .http_inspect
        .mitm
        .as_ref()
        .is_some_and(|mitm| mitm.skip_server_cert_verify);
    let scheme = if origin_tls { "https" } else { "http" };
    let protocol = if origin_tls { "HTTPS" } else { "HTTP" };
    let mut client = BufferedStream::new(client, &[]);
    let mut first_request = true;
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
                client.write_all(&mock_http_bytes(&mapped)).await?;
                return Ok(());
            }
            Ok(None) => {}
            Err(error) => {
                if let Some(response) = error.downcast_ref::<EarlyHttpResponse>() {
                    client.write_all(&response.bytes()).await?;
                    return Ok(());
                }
                return Err(error);
            }
        }
        if write_map_local_response(ctx, &mut client, &headers, &request_url).await? {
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
        let stream = engine
            .dial_with_resolution(
                &route.policy,
                &dest_host,
                dest_port,
                route.resolved_addresses,
                Some(Arc::clone(&ctx.dns)),
                route.proxy_target,
            )
            .await?;
        let stream = if origin_tls {
            crate::runtime::outbound::trojan::wrap_tls_stream_proxy_configured(
                stream,
                &dest_host,
                Some(&dest_host),
                skip,
                None,
                &["http/1.1".into()],
                None,
            )
            .await?
        } else {
            stream
        };
        let mut remote =
            BufferedStream::new(ActivityStream::remote(stream, ctx.activity.clone()), &[]);
        let out =
            build_origin_request_head(&method, &path, &version, &dest_host, dest_port, &headers);
        remote.write_all(out.as_bytes()).await?;
        write_or_forward_request_body(
            ctx,
            &mut client,
            &mut remote,
            &headers,
            original_request_body,
            original_request_body_consumed,
            request_body.as_deref(),
        )
        .await?;
        match forward_http_response(
            &mut remote,
            &mut client,
            &method,
            &version,
            &headers,
            Some(request_url.as_str()),
            Some(ctx),
        )
        .await?
        {
            HttpResponseOutcome::Upgrade => {
                tokio::io::copy_bidirectional(&mut client, &mut remote).await?;
                return Ok(());
            }
            HttpResponseOutcome::Complete { keep_alive } => {
                let _ = remote.shutdown().await;
                if !keep_alive {
                    return Ok(());
                }
            }
        }
    }
}

fn unbracket_uri_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn mitm_h2_streams_are_processed_concurrently() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let release = Arc::new(tokio::sync::Notify::new());
        let server_release = Arc::clone(&release);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::Builder::new()
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            serve_mitm_h2_streams(&mut connection, move |request, mut respond| {
                let release = Arc::clone(&server_release);
                async move {
                    if request.uri().path() == "/stall" {
                        release.notified().await;
                    }
                    send_h2_response(&mut respond, 200, &[], b"ok".to_vec())
                        .await
                        .unwrap();
                }
            })
            .await
            .unwrap();
        });
        let (mut sender, connection) = h2::client::handshake(client_io).await.unwrap();
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let stalled = http::Request::get("https://example.test/stall")
            .body(())
            .unwrap();
        let (stalled_response, _) = sender.send_request(stalled, true).unwrap();
        sender = sender.ready().await.unwrap();
        let fast = http::Request::get("https://example.test/fast")
            .body(())
            .unwrap();
        let (fast_response, _) = sender.send_request(fast, true).unwrap();
        let fast_response =
            tokio::time::timeout(std::time::Duration::from_millis(250), fast_response)
                .await
                .expect("fast stream was serialized behind stalled stream")
                .unwrap();
        assert_eq!(fast_response.status(), 200);
        release.notify_one();
        assert_eq!(stalled_response.await.unwrap().status(), 200);
        drop(sender);
        driver.abort();
        server.abort();
    }

    #[tokio::test]
    async fn h2_response_sends_body_larger_than_rewrite_limit() {
        let size = MAX_REWRITE_BODY + 64 * 1024;
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::Builder::new()
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            serve_mitm_h2_streams(&mut connection, move |_, mut respond| async move {
                send_h2_response(&mut respond, 200, &[], vec![0x5a; size])
                    .await
                    .unwrap();
            })
            .await
            .unwrap();
        });
        let (mut sender, connection) = h2::client::handshake(client_io).await.unwrap();
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = http::Request::get("https://example.test/large")
            .body(())
            .unwrap();
        let (response, _) = sender.send_request(request, true).unwrap();
        let mut body = response.await.unwrap().into_body();
        let mut received = 0usize;
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            received += chunk.len();
            body.flow_control().release_capacity(chunk.len()).unwrap();
        }
        assert_eq!(received, size);
        drop(sender);
        driver.abort();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn tinygif_reject_writes_a_valid_one_pixel_gif() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        write_content_response(&mut server, "image/gif", TINY_TRANSPARENT_GIF)
            .await
            .unwrap();
        drop(server);
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let split = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(
            response[..split]
                .windows(23)
                .any(|window| { window.eq_ignore_ascii_case(b"Content-Type: image/gif") })
        );
        assert_eq!(&response[split + 4..], TINY_TRANSPARENT_GIF);
        assert_eq!(&TINY_TRANSPARENT_GIF[..6], b"GIF89a");
    }

    #[tokio::test]
    async fn reject_content_extensions_have_distinct_http_bodies() {
        for (content_type, body) in [
            ("application/json", b"{}".as_slice()),
            ("application/json", b"[]".as_slice()),
            ("video/mp4", b"".as_slice()),
        ] {
            let (mut client, mut server) = tokio::io::duplex(512);
            write_content_response(&mut server, content_type, body)
                .await
                .unwrap();
            drop(server);
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert!(
                response
                    .windows(body.len().max(1))
                    .any(|window| { body.is_empty() || window == body })
            );
            assert!(String::from_utf8_lossy(&response).contains(content_type));
        }
    }

    struct FailingStream;

    struct ResettingStream;

    struct WrappedResettingStream;

    #[derive(Clone, Copy)]
    enum RelayTestCompletion {
        CleanEof,
        Error(&'static str),
        ExpectedDisconnect,
        SnellReply,
    }

    enum RelayTestRead {
        Pending,
        Panic,
        Complete(RelayTestCompletion),
        Delayed {
            delay: std::time::Duration,
            sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
            completion: RelayTestCompletion,
        },
        Block {
            started: Arc<AtomicBool>,
            release: Arc<AtomicBool>,
        },
        FailAfterPeerStarts {
            peer_started: Arc<AtomicBool>,
        },
    }

    struct RelayTestStream {
        read: RelayTestRead,
        dropped: Option<Arc<AtomicBool>>,
    }

    impl RelayTestStream {
        fn pending(dropped: Arc<AtomicBool>) -> Self {
            Self {
                read: RelayTestRead::Pending,
                dropped: Some(dropped),
            }
        }

        fn panicking() -> Self {
            Self {
                read: RelayTestRead::Panic,
                dropped: None,
            }
        }

        fn complete(completion: RelayTestCompletion) -> Self {
            Self {
                read: RelayTestRead::Complete(completion),
                dropped: None,
            }
        }

        fn delayed(completion: RelayTestCompletion) -> Self {
            Self {
                read: RelayTestRead::Delayed {
                    delay: std::time::Duration::from_millis(5),
                    sleep: None,
                    completion,
                },
                dropped: None,
            }
        }

        fn blocking(
            started: Arc<AtomicBool>,
            release: Arc<AtomicBool>,
            dropped: Arc<AtomicBool>,
        ) -> Self {
            Self {
                read: RelayTestRead::Block { started, release },
                dropped: Some(dropped),
            }
        }

        fn fail_after_peer_starts(peer_started: Arc<AtomicBool>) -> Self {
            Self {
                read: RelayTestRead::FailAfterPeerStarts { peer_started },
                dropped: None,
            }
        }
    }

    #[test]
    fn basic_proxy_auth_is_case_insensitive_and_rejects_duplicates() {
        let auth = ProxyAuth::new("alice", "s3cret");
        let header = HeaderField {
            name: "Proxy-Authorization".into(),
            value: "bAsIc YWxpY2U6czNjcmV0".into(),
        };
        assert!(proxy_basic_ok(std::slice::from_ref(&header), &auth));
        assert!(!proxy_basic_ok(&[header.clone(), header], &auth));
    }

    impl AsyncRead for FailingStream {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
            _buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(std::io::Error::other("synthetic read failure")))
        }
    }

    impl AsyncWrite for FailingStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
            buffer: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buffer.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for RelayTestStream {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
            _buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match &mut self.read {
                RelayTestRead::Pending => std::task::Poll::Pending,
                RelayTestRead::Panic => panic!("synthetic read panic"),
                RelayTestRead::Complete(completion) => poll_relay_test_completion(*completion),
                RelayTestRead::Delayed {
                    delay,
                    sleep,
                    completion,
                } => {
                    let sleep = sleep
                        .get_or_insert_with(|| Box::pin(tokio::time::sleep(*delay)))
                        .as_mut();
                    if std::future::Future::poll(sleep, context).is_pending() {
                        return std::task::Poll::Pending;
                    }
                    poll_relay_test_completion(*completion)
                }
                RelayTestRead::Block { started, release } => {
                    started.store(true, Ordering::Release);
                    while !release.load(Ordering::Acquire) {
                        std::thread::yield_now();
                    }
                    std::task::Poll::Pending
                }
                RelayTestRead::FailAfterPeerStarts { peer_started } => {
                    while !peer_started.load(Ordering::Acquire) {
                        std::thread::yield_now();
                    }
                    std::task::Poll::Ready(Err(std::io::Error::other(
                        "synthetic coordinated read failure",
                    )))
                }
            }
        }
    }

    fn poll_relay_test_completion(
        completion: RelayTestCompletion,
    ) -> std::task::Poll<std::io::Result<()>> {
        match completion {
            RelayTestCompletion::CleanEof => std::task::Poll::Ready(Ok(())),
            RelayTestCompletion::Error(message) => {
                std::task::Poll::Ready(Err(std::io::Error::other(message)))
            }
            RelayTestCompletion::ExpectedDisconnect => std::task::Poll::Ready(Err(
                std::io::Error::from(std::io::ErrorKind::ConnectionReset),
            )),
            RelayTestCompletion::SnellReply => std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                crate::runtime::outbound::snell::ReplyError::Closed,
            ))),
        }
    }

    impl AsyncWrite for RelayTestStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
            buffer: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buffer.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl Drop for RelayTestStream {
        fn drop(&mut self) {
            if let Some(dropped) = &self.dropped {
                dropped.store(true, Ordering::SeqCst);
            }
        }
    }

    impl AsyncRead for ResettingStream {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
            _buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(std::io::Error::from(
                std::io::ErrorKind::ConnectionReset,
            )))
        }
    }

    impl AsyncWrite for ResettingStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
            buffer: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buffer.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for WrappedResettingStream {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
            _buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let reset = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
            let wrapped = anyhow::Error::new(reset).context("wrapped protocol read");
            std::task::Poll::Ready(Err(std::io::Error::other(wrapped)))
        }
    }

    impl AsyncWrite for WrappedResettingStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
            buffer: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buffer.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    struct BufferRecordingReader {
        remaining: usize,
        requested: Arc<std::sync::Mutex<Vec<usize>>>,
    }

    impl AsyncRead for BufferRecordingReader {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
            buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.requested
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(buffer.remaining());
            let read = self.remaining.min(buffer.remaining());
            static ZEROES: [u8; MAX_RELAY_BUFFER_SIZE] = [0; MAX_RELAY_BUFFER_SIZE];
            buffer.put_slice(&ZEROES[..read]);
            self.remaining -= read;
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn rejects_ambiguous_request_framing() {
        assert!(
            parse_request_headers(&["Content-Length: 4", "Transfer-Encoding: chunked"])
                .unwrap_err()
                .to_string()
                .contains("cannot be combined")
        );
        assert!(
            parse_request_headers(&["Content-Length: 4", "Content-Length: 4"])
                .unwrap_err()
                .to_string()
                .contains("multiple Content-Length")
        );
        assert!(
            parse_request_headers(&["Transfer-Encoding: gzip, chunked"])
                .unwrap_err()
                .to_string()
                .contains("unsupported Transfer-Encoding")
        );
    }

    #[test]
    fn origin_head_rewrites_authority_and_hop_headers() {
        let headers = parse_request_headers(&[
            "Host: attacker.invalid",
            "Proxy-Authorization: Basic c2VjcmV0",
            "Connection: X-Hop, keep-alive",
            "X-Hop: do-not-forward",
            "Content-Length: 4",
            "X-End-To-End: keep",
        ])
        .unwrap();
        let head = build_origin_request_head(
            "POST",
            "/submit?x=1",
            "HTTP/1.1",
            "origin.example",
            8080,
            &headers,
        );

        assert!(head.starts_with("POST /submit?x=1 HTTP/1.1\r\n"));
        assert!(head.contains("Host: origin.example:8080\r\n"));
        assert!(head.contains("Content-Length: 4\r\n"));
        assert!(head.contains("X-End-To-End: keep\r\n"));
        assert!(head.ends_with("Connection: close\r\n\r\n"));
        assert!(!head.contains("attacker.invalid"));
        assert!(!head.contains("Proxy-Authorization"));
        assert!(!head.contains("X-Hop"));
    }

    #[test]
    fn proxy_head_keeps_absolute_form_and_replaces_configured_headers() {
        let headers = parse_request_headers(&[
            "Host: origin.example",
            "X-Client: old",
            "Proxy-Authorization: Basic client-credentials",
        ])
        .unwrap();
        let forward = HttpForwardMetadata {
            username: Some("alice".into()),
            password: Some("secret".into()),
            headers: crate::runtime::outbound::proxy_headers::parse_and_expand(Some(
                "Host: camouflage.example;X-Client: new;X-Padding: <random-string(16)>",
            ))
            .unwrap(),
            proxy_target: None,
        };
        let head = build_proxy_request_head(
            "GET",
            "http://origin.example/a?b=1",
            "HTTP/1.1",
            "origin.example",
            80,
            &headers,
            &forward,
        );

        assert!(head.starts_with("GET http://origin.example/a?b=1 HTTP/1.1\r\n"));
        assert_eq!(head.matches("Host:").count(), 1);
        assert!(head.contains("Host: camouflage.example\r\n"));
        assert_eq!(head.matches("X-Client:").count(), 1);
        assert!(head.contains("X-Client: new\r\n"));
        assert!(head.contains("Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n"));
        let padding = head
            .lines()
            .find_map(|line| line.strip_prefix("X-Padding: "))
            .unwrap();
        assert_eq!(padding.len(), 16);
        assert!(!head.contains("client-credentials"));
    }

    #[test]
    fn absolute_proxy_target_replaces_url_host_only() {
        assert_eq!(
            absolute_target_with_host(
                "http://origin.example:8080/a?b=1",
                "192.0.2.7".parse().unwrap(),
            )
            .unwrap(),
            "http://192.0.2.7:8080/a?b=1"
        );
        assert_eq!(
            absolute_target_with_host("https://origin.example/a", "2001:db8::7".parse().unwrap(),)
                .unwrap(),
            "https://[2001:db8::7]/a"
        );
    }

    #[tokio::test]
    async fn content_length_does_not_forward_a_following_request() {
        let mut client = BufferedStream::new(
            Cursor::new(Vec::<u8>::new()),
            b"abcGET /second HTTP/1.1\r\n\r\n",
        );
        let (mut remote_writer, mut remote_reader) = tokio::io::duplex(64);

        forward_content_length(&mut client, &mut remote_writer, 3)
            .await
            .unwrap();
        drop(remote_writer);
        let mut forwarded = Vec::new();
        remote_reader.read_to_end(&mut forwarded).await.unwrap();

        assert_eq!(forwarded, b"abc");
        assert_eq!(client.buffered, b"GET /second HTTP/1.1\r\n\r\n");
    }

    #[tokio::test]
    async fn chunked_body_stops_at_the_terminal_chunk() {
        let initial =
            b"4;ignored=yes\r\nWiki\r\n0\r\nX-Test: yes\r\n\r\nGET /second HTTP/1.1\r\n\r\n"
                .to_vec();
        let mut client = BufferedStream::new(Cursor::new(Vec::<u8>::new()), &initial);
        let (mut remote_writer, mut remote_reader) = tokio::io::duplex(128);

        forward_chunked_body(&mut client, &mut remote_writer)
            .await
            .unwrap();
        drop(remote_writer);
        let mut forwarded = Vec::new();
        remote_reader.read_to_end(&mut forwarded).await.unwrap();

        assert_eq!(forwarded, b"4\r\nWiki\r\n0\r\nX-Test: yes\r\n\r\n");
        assert_eq!(client.buffered, b"GET /second HTTP/1.1\r\n\r\n");
    }

    #[tokio::test]
    async fn replacement_body_drain_preserves_the_next_request() {
        for (body, initial) in [
            (
                RequestBodyKind::ContentLength(3),
                b"abcGET /second HTTP/1.1\r\n\r\n".as_slice(),
            ),
            (
                RequestBodyKind::Chunked,
                b"3\r\nabc\r\n0\r\n\r\nGET /second HTTP/1.1\r\n\r\n".as_slice(),
            ),
        ] {
            let mut client = BufferedStream::new(Cursor::new(Vec::<u8>::new()), initial);

            discard_request_body_kind(&mut client, body).await.unwrap();

            assert_eq!(client.buffered, b"GET /second HTTP/1.1\r\n\r\n");
        }
    }

    async fn forwarded_response(
        response: &[u8],
        method: &str,
        version: &str,
        request_headers: &[&str],
    ) -> Result<(bool, Vec<u8>)> {
        let headers = parse_request_headers(request_headers)?;
        let mut remote = BufferedStream::new(Cursor::new(response.to_vec()), &[]);
        let (client_stream, mut client_reader) = tokio::io::duplex(4096);
        let mut client = BufferedStream::new(client_stream, &[]);
        let outcome = forward_http_response(
            &mut remote,
            &mut client,
            method,
            version,
            &headers,
            None,
            None,
        )
        .await?;
        let HttpResponseOutcome::Complete { keep_alive } = outcome else {
            bail!("test expected an ordinary HTTP response");
        };
        drop(client);
        let mut output = Vec::new();
        client_reader.read_to_end(&mut output).await?;
        Ok((keep_alive, output))
    }

    #[tokio::test]
    async fn self_delimited_responses_keep_the_client_connection_alive() {
        let (content_length_keep_alive, content_length) = forwarded_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\none",
            "GET",
            "HTTP/1.1",
            &["Host: origin.example.test"],
        )
        .await
        .unwrap();
        assert!(content_length_keep_alive);
        assert!(content_length.starts_with(
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: keep-alive\r\n\r\none"
        ));

        let (chunked_keep_alive, chunked) = forwarded_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\ntwo\r\n0\r\n\r\n",
            "GET",
            "HTTP/1.1",
            &["Host: origin.example.test"],
        )
        .await
        .unwrap();
        assert!(chunked_keep_alive);
        assert!(chunked.ends_with(b"\r\n\r\n3\r\ntwo\r\n0\r\n\r\n"));
    }

    #[tokio::test]
    async fn persistence_respects_request_version_and_connection_close() {
        for (version, headers) in [
            ("HTTP/1.0", vec!["Host: origin.example.test"]),
            (
                "HTTP/1.1",
                vec!["Host: origin.example.test", "Connection: close"],
            ),
        ] {
            let (keep_alive, output) =
                forwarded_response(b"HTTP/1.1 204 No Content\r\n\r\n", "GET", version, &headers)
                    .await
                    .unwrap();
            assert!(!keep_alive);
            assert!(output.ends_with(b"Connection: close\r\n\r\n"));
        }

        let (keep_alive, _) = forwarded_response(
            b"HTTP/1.1 204 No Content\r\n\r\n",
            "GET",
            "HTTP/1.0",
            &["Host: origin.example.test", "Connection: keep-alive"],
        )
        .await
        .unwrap();
        assert!(keep_alive);
    }

    #[tokio::test]
    async fn close_delimited_response_closes_the_client_connection() {
        let (keep_alive, output) = forwarded_response(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody-to-eof",
            "GET",
            "HTTP/1.1",
            &["Host: origin.example.test"],
        )
        .await
        .unwrap();

        assert!(!keep_alive);
        assert!(
            output
                .windows(19)
                .any(|part| part == b"Connection: close\r\n")
        );
        assert!(output.ends_with(b"body-to-eof"));
    }

    #[tokio::test]
    async fn head_response_never_consumes_a_body() {
        let (keep_alive, output) = forwarded_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n",
            "HEAD",
            "HTTP/1.1",
            &["Host: origin.example.test"],
        )
        .await
        .unwrap();

        assert!(keep_alive);
        assert!(output.ends_with(b"Connection: keep-alive\r\n\r\n"));
    }

    #[test]
    fn upgrade_requests_require_both_control_headers() {
        assert!(
            parse_request_headers(&["Host: origin.example.test", "Connection: Upgrade",]).is_err()
        );
        assert!(
            parse_request_headers(&["Host: origin.example.test", "Upgrade: websocket",]).is_err()
        );
        let headers = parse_request_headers(&[
            "Host: origin.example.test",
            "Connection: keep-alive, Upgrade",
            "Upgrade: websocket",
        ])
        .unwrap();
        assert!(headers.upgrade_requested);
        assert_eq!(headers.upgrade_protocols, ["websocket"]);
    }

    #[test]
    fn upgrade_request_head_keeps_only_required_hop_headers() {
        let headers = parse_request_headers(&[
            "Host: origin.example.test",
            "Connection: Upgrade, X-Remove",
            "Upgrade: websocket",
            "X-Remove: private",
            "Sec-WebSocket-Key: synthetic-key",
            "Proxy-Authorization: Basic ignored",
        ])
        .unwrap();
        let head = build_origin_request_head(
            "GET",
            "/socket",
            "HTTP/1.1",
            "origin.example.test",
            80,
            &headers,
        );

        assert!(head.contains("Upgrade: websocket\r\n"));
        assert!(head.contains("Connection: Upgrade\r\n"));
        assert!(head.contains("Sec-WebSocket-Key: synthetic-key\r\n"));
        assert!(!head.contains("X-Remove"));
        assert!(!head.contains("Proxy-Authorization"));
    }

    #[tokio::test]
    async fn valid_switching_protocols_preserves_early_remote_bytes() {
        let headers = parse_request_headers(&[
            "Host: origin.example.test",
            "Connection: Upgrade",
            "Upgrade: websocket",
        ])
        .unwrap();
        let response = b"HTTP/1.1 101 Switching Protocols\r\n\
                         Connection: Upgrade, X-Remove\r\n\
                         Upgrade: WebSocket\r\n\
                         X-Remove: private\r\n\
                         Sec-WebSocket-Accept: synthetic-accept\r\n\r\n\
                         early-payload";
        let mut remote = BufferedStream::new(Cursor::new(response.to_vec()), &[]);
        let (client_stream, mut client_reader) = tokio::io::duplex(4096);
        let mut client = BufferedStream::new(client_stream, &[]);

        let outcome = forward_http_response(
            &mut remote,
            &mut client,
            "GET",
            "HTTP/1.1",
            &headers,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(outcome, HttpResponseOutcome::Upgrade);
        assert_eq!(remote.buffered, b"early-payload");
        drop(client);
        let mut downstream = Vec::new();
        client_reader.read_to_end(&mut downstream).await.unwrap();
        let downstream = String::from_utf8(downstream).unwrap();
        assert!(downstream.contains("Upgrade: WebSocket\r\n"));
        assert!(downstream.contains("Connection: Upgrade\r\n"));
        assert!(downstream.contains("Sec-WebSocket-Accept: synthetic-accept\r\n"));
        assert!(!downstream.contains("X-Remove"));
    }

    #[tokio::test]
    async fn invalid_switching_protocols_response_is_rejected() {
        let headers = parse_request_headers(&[
            "Host: origin.example.test",
            "Connection: Upgrade",
            "Upgrade: websocket",
        ])
        .unwrap();
        for response in [
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n".as_slice(),
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: other\r\n\r\n"
                .as_slice(),
        ] {
            let mut remote = BufferedStream::new(Cursor::new(response.to_vec()), &[]);
            let (client_stream, _client_reader) = tokio::io::duplex(4096);
            let mut client = BufferedStream::new(client_stream, &[]);
            assert!(
                forward_http_response(
                    &mut remote,
                    &mut client,
                    "GET",
                    "HTTP/1.1",
                    &headers,
                    None,
                    None,
                )
                .await
                .is_err()
            );
        }
    }

    #[test]
    fn absolute_target_is_hardened_and_keeps_query() {
        let (host, port, path) = parse_absolute_url("http://example.com?x=1", false).unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(port, 80);
        assert_eq!(path, "/?x=1");
        assert_eq!(
            parse_absolute_url("https://example.com/", false).unwrap(),
            ("example.com".to_string(), 443, "/".to_string())
        );
        assert!(parse_absolute_url("ws://example.com/socket", false).is_err());
        assert_eq!(
            parse_absolute_url("ws://example.com/socket", true).unwrap(),
            ("example.com".to_string(), 80, "/socket".to_string())
        );
        assert!(parse_absolute_url("http://user@example.com/", false).is_err());
        assert!(split_host_port("example.com:99999", 443).is_err());
    }

    #[test]
    fn connect_authority_normalizes_ipv6_literals() {
        assert_eq!(
            split_host_port("[2001:db8::1]:8443", 443).unwrap(),
            ("2001:db8::1".to_string(), 8443)
        );
        assert_eq!(
            parse_absolute_url("http://[2001:db8::1]:8080/", false).unwrap(),
            ("2001:db8::1".to_string(), 8080, "/".to_string())
        );
    }

    #[test]
    fn error_page_values_are_html_escaped() {
        assert_eq!(
            escape_html(r#"<img src=x onerror="alert('x')">&"#),
            "&lt;img src=x onerror=&quot;alert(&#39;x&#39;)&quot;&gt;&amp;"
        );
    }

    #[tokio::test]
    async fn relay_propagates_io_errors() {
        let error = relay(FailingStream, FailingStream).await.unwrap_err();
        assert!(format!("{error:#}").contains("relay client->remote I/O failed"));
        assert!(format!("{error:#}").contains("read failed"));
        assert!(format!("{error:#}").contains("synthetic read failure"));
    }

    #[tokio::test]
    async fn relay_io_errors_abort_pending_peer_tasks() {
        let dropped = Arc::new(AtomicBool::new(false));
        let pending = RelayTestStream::pending(Arc::clone(&dropped));

        let error = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            relay(FailingStream, pending),
        )
        .await
        .expect("relay should not wait for the pending peer task")
        .unwrap_err();

        assert!(format!("{error:#}").contains("relay client->remote I/O failed"));
        assert!(format!("{error:#}").contains("synthetic read failure"));
        assert!(dropped.load(Ordering::SeqCst));

        let dropped = Arc::new(AtomicBool::new(false));
        let pending = RelayTestStream::pending(Arc::clone(&dropped));
        let error = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            relay(pending, FailingStream),
        )
        .await
        .expect("relay should not wait for the pending peer task")
        .unwrap_err();

        assert!(format!("{error:#}").contains("relay remote->client I/O failed"));
        assert!(format!("{error:#}").contains("synthetic read failure"));
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn relay_join_error_aborts_pending_peer_task() {
        let dropped = Arc::new(AtomicBool::new(false));
        let pending = RelayTestStream::pending(Arc::clone(&dropped));

        let error = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            relay(RelayTestStream::panicking(), pending),
        )
        .await
        .expect("relay should not wait for the pending peer task")
        .unwrap_err();

        assert!(format!("{error:#}").contains("relay client->remote task failed"));
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relay_error_does_not_wait_forever_for_a_blocked_peer_poll() {
        let started = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let failing = RelayTestStream::fail_after_peer_starts(Arc::clone(&started));
        let blocking =
            RelayTestStream::blocking(started, Arc::clone(&release), Arc::clone(&dropped));

        let result = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            relay(failing, blocking),
        )
        .await;
        release.store(true, Ordering::Release);
        let error = result
            .expect("relay should bound cleanup of a non-cooperative peer task")
            .unwrap_err();
        assert!(format!("{error:#}").contains("relay client->remote I/O failed"));
        assert!(format!("{error:#}").contains("synthetic coordinated read failure"));

        tokio::time::timeout(std::time::Duration::from_millis(250), async {
            while !dropped.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the aborted task should be reclaimed after its blocked poll returns");
    }

    #[tokio::test]
    async fn relay_waits_for_reverse_data_after_clean_half_close() {
        let (relay_client, mut client) = tokio::io::duplex(64);
        let (relay_remote, mut remote) = tokio::io::duplex(64);
        let relay_task = tokio::spawn(relay(relay_client, relay_remote));

        client.shutdown().await.unwrap();
        remote
            .write_all(b"response after request EOF")
            .await
            .unwrap();
        remote.shutdown().await.unwrap();

        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"response after request EOF");
        tokio::time::timeout(std::time::Duration::from_millis(250), relay_task)
            .await
            .expect("relay should finish after the reverse direction closes")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn relay_accepts_common_peer_disconnects() {
        relay(ResettingStream, ResettingStream).await.unwrap();
        relay(WrappedResettingStream, WrappedResettingStream)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn relay_expected_disconnect_aborts_pending_peer_task() {
        let dropped = Arc::new(AtomicBool::new(false));
        let pending = RelayTestStream::pending(Arc::clone(&dropped));

        tokio::time::timeout(
            std::time::Duration::from_millis(250),
            relay(ResettingStream, pending),
        )
        .await
        .expect("an expected disconnect should terminate the relay")
        .unwrap();
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn relay_buffer_grows_only_for_sustained_full_reads() {
        let small_requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut small = BufferRecordingReader {
            remaining: 1,
            requested: Arc::clone(&small_requests),
        };
        copy_then_shutdown(&mut small, &mut tokio::io::sink())
            .await
            .unwrap();
        assert_eq!(
            *small_requests
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
            [INITIAL_RELAY_BUFFER_SIZE, INITIAL_RELAY_BUFFER_SIZE]
        );

        let large_requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut large = BufferRecordingReader {
            remaining: MAX_RELAY_BUFFER_SIZE * 2,
            requested: Arc::clone(&large_requests),
        };
        copy_then_shutdown(&mut large, &mut tokio::io::sink())
            .await
            .unwrap();
        let requests = large_requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert_eq!(
            &requests[..3],
            &[
                INITIAL_RELAY_BUFFER_SIZE,
                INITIAL_RELAY_BUFFER_SIZE * 2,
                MAX_RELAY_BUFFER_SIZE,
            ]
        );
        assert!(requests.iter().all(|size| *size <= MAX_RELAY_BUFFER_SIZE));
    }

    #[test]
    fn relay_accepts_snell_eof_after_client_closes() {
        let client_to_remote = Ok(Ok(()));
        let remote_to_client = Ok(Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            crate::runtime::outbound::snell::ReplyError::Closed,
        )));

        finish_relay_tasks(client_to_remote, remote_to_client).unwrap();
    }

    #[test]
    fn relay_accepts_tls_close_without_close_notify() {
        let client_to_remote = Ok(Ok(()));
        let remote_to_client = Ok(Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "peer closed connection without sending TLS close_notify: \
             https://docs.rs/rustls/latest/rustls/manual/_03_howto/index.html#unexpected-eof",
        )));

        finish_relay_tasks(client_to_remote, remote_to_client).unwrap();
        assert!(is_expected_relay_close(&std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "peer closed connection without sending TLS close_notify"
        )));
        // Plain UnexpectedEof (e.g. truncated frame) stays a hard error.
        assert!(!is_expected_relay_close(&std::io::Error::from(
            std::io::ErrorKind::UnexpectedEof
        )));
    }

    #[test]
    fn relay_accepts_snell_rejection_after_client_closes() {
        let client_to_remote = Ok(Ok(()));
        let remote_to_client = Ok(Err(std::io::Error::other(
            crate::runtime::outbound::snell::ReplyError::Rejected,
        )));

        finish_relay_tasks(client_to_remote, remote_to_client).unwrap();
    }

    #[test]
    fn relay_rejects_snell_eof_while_client_is_open() {
        let remote_to_client = Ok(Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            crate::runtime::outbound::snell::ReplyError::Closed,
        )));

        let error = finish_relay_task("remote->client", remote_to_client, false).unwrap_err();
        assert!(format!("{error:#}").contains("snell closed before reply"));
    }

    #[tokio::test]
    async fn relay_accepts_snell_reply_when_client_eof_completes_first() {
        tokio::time::timeout(
            std::time::Duration::from_millis(250),
            relay(
                RelayTestStream::complete(RelayTestCompletion::CleanEof),
                RelayTestStream::delayed(RelayTestCompletion::SnellReply),
            ),
        )
        .await
        .expect("relay should finish after the delayed Snell reply")
        .unwrap();
    }

    #[tokio::test]
    async fn relay_accepts_snell_reply_when_client_eof_completes_during_grace() {
        tokio::time::timeout(
            std::time::Duration::from_millis(250),
            relay(
                RelayTestStream::delayed(RelayTestCompletion::CleanEof),
                RelayTestStream::complete(RelayTestCompletion::SnellReply),
            ),
        )
        .await
        .expect("relay should bound the Snell half-close grace")
        .unwrap();
    }

    #[tokio::test]
    async fn relay_prefers_client_error_over_an_earlier_snell_reply() {
        let error = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            relay(
                RelayTestStream::delayed(RelayTestCompletion::Error(
                    "synthetic delayed client failure",
                )),
                RelayTestStream::complete(RelayTestCompletion::SnellReply),
            ),
        )
        .await
        .expect("relay should bound the Snell half-close grace")
        .unwrap_err();

        assert!(format!("{error:#}").contains("relay client->remote I/O failed"));
        assert!(format!("{error:#}").contains("synthetic delayed client failure"));
    }

    #[tokio::test]
    async fn relay_keeps_snell_error_after_client_disconnects_during_grace() {
        let error = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            relay(
                RelayTestStream::delayed(RelayTestCompletion::ExpectedDisconnect),
                RelayTestStream::complete(RelayTestCompletion::SnellReply),
            ),
        )
        .await
        .expect("relay should bound the Snell half-close grace")
        .unwrap_err();

        assert!(format!("{error:#}").contains("relay remote->client I/O failed"));
        assert!(format!("{error:#}").contains("snell closed before reply"));
    }

    #[tokio::test]
    async fn relay_snell_reply_does_not_wait_for_permanently_pending_client() {
        let dropped = Arc::new(AtomicBool::new(false));
        let pending = RelayTestStream::pending(Arc::clone(&dropped));
        let error = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            relay(
                pending,
                RelayTestStream::complete(RelayTestCompletion::SnellReply),
            ),
        )
        .await
        .expect("relay should not wait indefinitely for a client half-close")
        .unwrap_err();

        assert!(format!("{error:#}").contains("relay remote->client I/O failed"));
        assert!(format!("{error:#}").contains("snell closed before reply"));
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn cancelling_relay_closes_both_streams() {
        let (left, mut left_peer) = tokio::io::duplex(64);
        let (right, mut right_peer) = tokio::io::duplex(64);
        let task = tokio::spawn(relay(left, right));
        tokio::task::yield_now().await;

        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());

        let mut byte = [0_u8; 1];
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(1), left_peer.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert_eq!(
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                right_peer.read(&mut byte)
            )
            .await
            .unwrap()
            .unwrap(),
            0
        );
    }
}
