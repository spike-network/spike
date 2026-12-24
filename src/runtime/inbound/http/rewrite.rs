use super::*;

pub(super) async fn forward_http_response<R, S>(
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
        let response_script =
            ctx.and_then(|ctx| matching_http_script(ctx, true, request_url.unwrap_or("")));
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
                        if !remote.has_buffered() {
                            client.flush().await?;
                        }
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

pub(super) async fn capture_response_trailers(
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

pub(super) async fn complete_captured_response(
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

pub(super) async fn record_captured_response_body(
    _capture: Option<(Arc<crate::runtime::http_capture::HttpCaptureStore>, u64)>,
    captured: Option<crate::runtime::http_capture::HttpCaptureBodyWriter>,
) {
    if let Some(captured) = captured {
        captured.finish().await;
    }
}

#[derive(Debug)]
pub(super) struct EarlyHttpResponse {
    pub(super) status: u16,
    pub(super) reason: &'static str,
    pub(super) location: Option<String>,
}

impl EarlyHttpResponse {
    pub(super) fn reject() -> Self {
        Self {
            status: 404,
            reason: "Not Found",
            location: None,
        }
    }

    pub(super) fn redirect(status: u16, location: String) -> Self {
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

    pub(super) fn bytes(&self) -> Vec<u8> {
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

pub(super) async fn capture_early_response(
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
        SyntheticResponse {
            status: response.status,
            headers: response_headers,
            body: &[],
        },
    )
    .await;
}

pub(super) async fn capture_mock_response(
    store: &Arc<crate::runtime::http_capture::HttpCaptureStore>,
    method: &str,
    url: &str,
    headers: &ParsedRequestHeaders,
    request_body: Option<&[u8]>,
    response: &MockHttpResponse,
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
        SyntheticResponse {
            status: response.status,
            headers: response_headers,
            body: &response.body,
        },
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

/// A locally generated HTTP response recorded in place of an upstream one.
pub(super) struct SyntheticResponse<'a> {
    pub(super) status: u16,
    pub(super) headers: Vec<crate::runtime::ControlHttpCaptureHeader>,
    pub(super) body: &'a [u8],
}

pub(super) async fn capture_synthetic_response(
    store: &Arc<crate::runtime::http_capture::HttpCaptureStore>,
    method: &str,
    url: &str,
    headers: &ParsedRequestHeaders,
    request_body: Option<&[u8]>,
    response: SyntheticResponse<'_>,
) -> Option<u64> {
    let SyntheticResponse {
        status,
        headers: response_headers,
        body: response_body,
    } = response;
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

pub(super) fn mock_http_bytes(mapped: &MockHttpResponse) -> Vec<u8> {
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

pub(super) fn has_non_identity_content_encoding(fields: &[HeaderField]) -> bool {
    fields.iter().any(|field| {
        field.name.eq_ignore_ascii_case("content-encoding")
            && !field.value.trim().is_empty()
            && !field.value.eq_ignore_ascii_case("identity")
    })
}

#[derive(Clone, Copy)]
pub(super) struct MapLocalRequestBody<'a> {
    pub(super) original: RequestBodyKind,
    pub(super) original_consumed: bool,
    pub(super) rewritten: Option<&'a [u8]>,
}

pub(super) async fn write_map_local_response<S>(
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
    let Some(mapped) = ctx.http_inspect.resolve_map_local(url).await? else {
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
    client.flush().await?;
    Ok(true)
}

pub(super) async fn discard_request_body_kind<S>(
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

pub(super) fn can_buffer_request_body(headers: &ParsedRequestHeaders) -> bool {
    !headers.upgrade_requested
}

pub(super) fn matching_http_script(
    ctx: &InboundCtx,
    is_response: bool,
    url: &str,
) -> Option<MatchedHttpScript> {
    ctx.router
        .current_script_runtime()?
        .match_http_script(is_response, url)
}

/// Buffers a request body for Body Rewrite and `requires-body` scripts.
///
/// Chunked framing and gzip / deflate / br content codings are removed and
/// the body is forwarded with Content-Length. A body that cannot be inspected
/// (oversized for a rewrite, or an unsupported or invalid coding) is pushed
/// back and forwarded unchanged; a `requires-body` script never sees it.
pub(super) async fn take_rewritten_request_body<S>(
    ctx: &InboundCtx,
    url: &str,
    client: &mut BufferedStream<S>,
    headers: &mut ParsedRequestHeaders,
) -> Result<Option<Vec<u8>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let script = matching_http_script(ctx, false, url);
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

pub(super) async fn write_or_forward_request_body<R, S>(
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

pub(super) async fn record_captured_request_body(
    _capture: Option<(Arc<crate::runtime::http_capture::HttpCaptureStore>, u64)>,
    captured: Option<crate::runtime::http_capture::HttpCaptureBodyWriter>,
) {
    if let Some(captured) = captured {
        captured.finish().await;
    }
}

pub(super) enum BufferedResponseBody {
    /// Decoded body after Body Rewrite, and the origin's trailers; a
    /// `requires-body` script may replace either.
    Inspectable(Vec<u8>, Vec<HeaderField>),
    /// Complete body whose content coding could not be removed, and its
    /// trailers; sent unchanged.
    Passthrough(Vec<u8>, Vec<HeaderField>),
    /// Chunked body that exceeded the limit; the rest is streamed unchanged.
    Overflow { prefix: Vec<u8>, next_chunk: u64 },
}

pub(super) async fn take_rewritten_response_body<R>(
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
    let script = matching_http_script(ctx, true, url);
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

pub(super) fn decode_content_codings(
    fields: &[HeaderField],
    body: &[u8],
    limit: usize,
) -> Option<Vec<u8>> {
    let codings = fields
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("content-encoding"))
        .map(|field| field.value.as_str())
        .collect::<Vec<_>>()
        .join(",");
    crate::runtime::http_inspect::content_coding::decode(&codings, body, limit)
}

pub(super) async fn apply_request_script(
    ctx: &InboundCtx,
    method: &str,
    target: &mut String,
    headers: &mut ParsedRequestHeaders,
    body: &mut Option<Vec<u8>>,
) -> Result<Option<MockHttpResponse>> {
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
pub(super) async fn apply_response_script(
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

pub(super) async fn apply_response_script_optional(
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
        let next_trailers = replacement
            .into_iter()
            .map(|(name, value)| validated_trailer(name, value))
            .collect::<Result<Vec<_>>>()
            .context("http-response script returned invalid trailers")?;
        if field_pairs(&next_trailers) != field_pairs(trailers) {
            mark_exchange_modified(&ctx.activity);
        }
        *trailers = next_trailers;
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

pub(super) fn apply_plaintext_rewrites(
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

pub(super) fn apply_response_rewrites(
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
