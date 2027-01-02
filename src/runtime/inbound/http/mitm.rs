use super::*;

pub(super) async fn mitm_connect_session<S>(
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
    client.flush().await?;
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

const MITM_H2_INITIAL_STREAM_WINDOW: u32 = 2 * 1024 * 1024;
const MITM_H2_INITIAL_CONNECTION_WINDOW: u32 = 8 * 1024 * 1024;
const MITM_H2_MAX_FRAME_SIZE: u32 = 64 * 1024;

pub(super) async fn mitm_h2_session<S>(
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
        .initial_window_size(MITM_H2_INITIAL_STREAM_WINDOW)
        .initial_connection_window_size(MITM_H2_INITIAL_CONNECTION_WINDOW)
        .max_frame_size(MITM_H2_MAX_FRAME_SIZE)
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

pub(super) async fn serve_mitm_h2_streams<T, H, F>(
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

pub(super) async fn handle_h2_stream(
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
    let script = matching_http_script(ctx, false, &request_url);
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
    if let Some(mapped) = ctx.http_inspect.resolve_map_local(&request_url).await? {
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
    // A client that went away while rules were evaluated gets no upstream request.
    let route = match unless_h2_client_gone(&mut respond, ctx.resolve_policy(meta)).await {
        Ok(route) => route,
        Err(gone) => {
            tracing::debug!(%peer, host = %dest_host, port = dest_port, "MITM HTTP/2 request dropped: {gone}");
            return Ok(());
        }
    };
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
    // The origin setup can outlast the client too; dropping the send cancels
    // the setup or the upstream stream.
    let sent = unless_h2_client_gone(
        &mut respond,
        origin_pool.send(ctx, engine, origin_key, route.resolved_addresses, request),
    )
    .await;
    let origin_response = match sent {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => {
            if let Some(id) = capture_id {
                ctx.http_capture.fail(id, format_error_chain(&error)).await;
            }
            return Err(error);
        }
        Err(gone) => {
            tracing::debug!(%peer, host = %dest_host, port = dest_port, "MITM HTTP/2 request dropped: {gone}");
            if let Some(id) = capture_id {
                ctx.http_capture.fail(id, gone).await;
            }
            return Ok(());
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

pub(super) async fn forward_mitm_h2_origin_response(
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

pub(super) async fn forward_mitm_h2_origin_response_inner(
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
    let response_script = matching_http_script(ctx, true, request_url);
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

pub(super) fn full_origin_body(body: Vec<u8>) -> OriginRequestBody {
    Full::new(Bytes::from(body))
        .map_err(|never: Infallible| match never {})
        .boxed_unsync()
}

/// Streams the remaining client body, after any `prefix` already read from it.
pub(super) async fn streaming_origin_body(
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

pub(super) fn build_hyper_origin_request(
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

pub(super) fn response_fields(headers: &http::HeaderMap) -> Vec<HeaderField> {
    headers
        .iter()
        .map(|(name, value)| HeaderField {
            name: name.as_str().to_string(),
            value: String::from_utf8_lossy(value.as_bytes()).into_owned(),
        })
        .collect()
}

pub(super) fn header_content_length(headers: &http::HeaderMap) -> Option<u64> {
    headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
}

pub(super) fn response_body_kind(headers: &http::HeaderMap) -> ResponseBodyKind {
    header_content_length(headers)
        .map(ResponseBodyKind::ContentLength)
        .unwrap_or(ResponseBodyKind::UntilEof)
}

pub(super) enum LimitedBody {
    /// The body and its trailer fields.
    Complete(Vec<u8>, Vec<HeaderField>),
    Overflow(Vec<u8>),
}

pub(super) async fn collect_hyper_body_limited(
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

pub(super) fn h2_request_url(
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

pub(super) fn headers_from_http(headers: http::HeaderMap) -> ParsedRequestHeaders {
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

pub(super) enum H2Body {
    Complete(Vec<u8>),
    /// Data read before the limit was crossed; the stream still has more.
    Overflow(Vec<u8>),
}

pub(super) async fn drain_h2_body_limited(
    recv: &mut h2::RecvStream,
    limit: usize,
) -> Result<H2Body> {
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

pub(super) async fn discard_h2_body(recv: &mut h2::RecvStream) -> Result<()> {
    while let Some(chunk) = recv.data().await {
        let chunk = chunk.context("MITM HTTP/2 request body")?;
        recv.flow_control()
            .release_capacity(chunk.len())
            .context("release MITM HTTP/2 request capacity")?;
    }
    Ok(())
}

pub(super) async fn capture_discarded_h2_body(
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

/// Runs `work` unless the client resets the stream or its connection closes
/// first; then `work` is dropped and the error says why.
pub(super) async fn unless_h2_client_gone<T>(
    respond: &mut h2::server::SendResponse<Bytes>,
    work: impl Future<Output = T>,
) -> std::result::Result<T, String> {
    tokio::select! {
        biased;
        gone = std::future::poll_fn(|cx| respond.poll_reset(cx)) => Err(match gone {
            // The reason may come from the client, a GOAWAY or h2 itself.
            Ok(reason) => format!("HTTP/2 stream reset ({reason:?})"),
            Err(error) => format!("HTTP/2 client connection closed: {error}"),
        }),
        value = work => Ok(value),
    }
}

pub(super) async fn send_h2_early(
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

pub(super) async fn send_h2_mapped(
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
pub(super) async fn send_h2_mock(
    respond: &mut h2::server::SendResponse<bytes::Bytes>,
    mapped: MockHttpResponse,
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

pub(super) async fn send_h2_response(
    respond: &mut h2::server::SendResponse<bytes::Bytes>,
    status: u16,
    fields: &[HeaderField],
    body: Vec<u8>,
) -> Result<()> {
    send_h2_response_with_trailers(respond, status, fields, body, &[]).await
}

pub(super) async fn send_h2_response_with_trailers(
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

pub(super) fn h2_trailer_map(trailers: &[HeaderField]) -> Result<Option<http::HeaderMap>> {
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

pub(super) fn start_h2_response(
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

pub(super) async fn send_h2_streaming_response(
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

pub(super) async fn send_h2_bytes(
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

pub(super) async fn inspect_origin_http<S>(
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

pub(super) async fn inspect_origin_http_requests<S>(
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
    let mut client = BufferedStream::new(client, &[]);
    let served =
        serve_origin_http_requests(ctx, engine, &mut client, peer, host, port, origin_tls).await;
    // Close the write half before dropping the client: a captured TUN flow
    // dropped without it is reset, losing an answer still queued to send.
    let _ = client.shutdown().await;
    served
}

async fn serve_origin_http_requests<S>(
    ctx: &InboundCtx,
    engine: &Arc<PolicyEngine>,
    client: &mut BufferedStream<S>,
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
    let mut first_request = true;
    // The kept-alive origin, its key and the network path generation it was dialed under.
    let mut reusable_origin: Option<(InspectOriginKey, u64, InspectOriginStream)> = None;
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
            write_empty_response(&mut *client, 400, "Bad Request").await?;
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
                client.flush().await?;
                return Ok(());
            }
            return Err(error);
        }
        let original_request_body = headers.body;
        let mut request_body =
            take_rewritten_request_body(ctx, &request_url, &mut *client, &mut headers).await?;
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
                client.flush().await?;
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
                    client.flush().await?;
                    return Ok(());
                }
                return Err(error);
            }
        }
        if write_map_local_response(
            ctx,
            &mut *client,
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
        let network_path = crate::runtime::network::path_generation();
        let reused = match reusable_origin.take() {
            Some((existing_key, dialed, mut remote)) => {
                // After a network change the kept connection may never answer.
                if existing_key == origin_key && dialed == network_path && remote.is_idle() {
                    Some((dialed, remote))
                } else {
                    let _ = remote.shutdown().await;
                    None
                }
            }
            None => None,
        };
        let (dialed, remote_result): (u64, Result<InspectOriginStream>) = match reused {
            Some((dialed, remote)) => (dialed, Ok(remote)),
            None => (
                network_path,
                dial_inspect_origin(
                    ctx,
                    engine,
                    &origin_key,
                    route.resolved_addresses,
                    route.proxy_target,
                )
                .await,
            ),
        };
        let mut remote = match remote_result {
            Ok(remote) => remote,
            Err(error) => {
                // Answer the waiting request like the HTTP proxy does, then
                // report the failure for the connection log.
                if let Some(policy) = crate::runtime::reject::policy_from_error(&error) {
                    if let Some(response) =
                        finish_http_reject(&mut *client, ctx, &dest_host, &route.policy, policy)
                            .await?
                    {
                        complete_generated_capture(capture_id, &ctx.http_capture, &response).await;
                        return Err(error);
                    }
                } else {
                    let detail = format_error_chain(&error);
                    warn!(error = %detail, policy = %route.policy, "HTTP dial failed");
                    let response = write_error_response(
                        &mut *client,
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
            &mut *client,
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
            &mut *client,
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
                tokio::io::copy_bidirectional(&mut *client, &mut remote).await?;
                return Ok(());
            }
            HttpResponseOutcome::Complete {
                downstream_keep_alive,
                origin_keep_alive,
            } => {
                if origin_keep_alive {
                    reusable_origin = Some((origin_key, dialed, remote));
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

pub(super) async fn dial_inspect_origin(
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
