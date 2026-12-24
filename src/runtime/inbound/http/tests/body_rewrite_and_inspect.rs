use super::*;

fn gzip_body(data: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn chunked(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for part in parts {
        body.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
        body.extend_from_slice(part);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(b"0\r\nX-Mock-Trailer: yes\r\n\r\n");
    body
}

/// Forwards one HTTP/1 response through the Body Rewrite fixture and returns
/// the downstream bytes and what remained buffered from the origin.
async fn forward_rewritten_h1(ctx: &InboundCtx, head: &str, body: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let next = b"HTTP/1.1 204 No Content\r\n\r\n";
    let mut upstream = head.as_bytes().to_vec();
    upstream.extend_from_slice(body);
    upstream.extend_from_slice(next);
    let mut remote = BufferedStream::new(Cursor::new(Vec::<u8>::new()), &upstream);
    // Sized so the whole response fits before the test starts reading.
    let (client_stream, mut reader) = tokio::io::duplex(upstream.len() + 64 * 1024);
    let mut client = BufferedStream::new(client_stream, &[]);
    forward_http_response(
        &mut remote,
        &mut client,
        "GET",
        "HTTP/1.1",
        &parse_request_headers(&[]).unwrap(),
        ForwardResponseOptions {
            request_url: Some("http://response.example.test/check"),
            ctx: Some(ctx),
            preserve_origin: true,
            capture: None,
        },
    )
    .await
    .unwrap();
    drop(client);
    let mut output = Vec::new();
    reader.read_to_end(&mut output).await.unwrap();
    assert_eq!(remote.buffered, next);
    (output, remote.buffered.to_vec())
}

fn split_head(output: &[u8]) -> (String, &[u8]) {
    let end = output
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap()
        + 4;
    (
        String::from_utf8(output[..end].to_vec()).unwrap(),
        &output[end..],
    )
}

#[tokio::test]
async fn response_body_rewrite_decodes_chunked_and_compressed_bodies() {
    let (_fixture, ctx) = response_rewrite_context(false).await;
    let gzip = gzip_body(b"original");
    let zstd = zstd::stream::encode_all(&b"original"[..], 1).unwrap();
    let cases: [(&str, Vec<u8>); 4] = [
        (
            "Transfer-Encoding: chunked\r\n",
            chunked(&[b"orig", b"inal"]),
        ),
        (
            &format!(
                "Content-Encoding: gzip\r\nContent-Length: {}\r\n",
                gzip.len()
            ),
            gzip.clone(),
        ),
        (
            "Content-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n",
            chunked(&[&gzip[..5], &gzip[5..]]),
        ),
        (
            "Content-Encoding: zstd\r\nTransfer-Encoding: chunked\r\n",
            chunked(&[&zstd]),
        ),
    ];
    for (framing, body) in cases {
        let head = format!("HTTP/1.1 200 Mock\r\nX-Step: original\r\n{framing}\r\n");
        let was_chunked = framing.contains("chunked");
        let (output, _) = forward_rewritten_h1(&ctx, &head, &body).await;
        let (head, body) = split_head(&output);
        assert!(head.contains("X-Step: second\r\n"), "{head}");
        let lower = head.to_ascii_lowercase();
        assert!(!lower.contains("content-encoding"), "{head}");
        if was_chunked {
            // The origin's trailers survive the buffered rewrite.
            assert!(head.contains("Transfer-Encoding: chunked\r\n"), "{head}");
            assert!(!lower.contains("content-length"), "{head}");
            assert_eq!(body, b"5\r\nfinal\r\n0\r\nX-Mock-Trailer: yes\r\n\r\n");
        } else {
            assert!(head.contains("Content-Length: 5\r\n"), "{head}");
            assert!(!lower.contains("transfer-encoding"), "{head}");
            assert_eq!(body, b"final");
        }
    }
}

#[tokio::test]
async fn response_body_rewrite_passes_through_undecodable_and_oversized_bodies() {
    let (_fixture, ctx) = response_rewrite_context(false).await;

    let head = "HTTP/1.1 200 Mock\r\nContent-Encoding: compress\r\nContent-Length: 8\r\n\r\n";
    let (output, _) = forward_rewritten_h1(&ctx, head, b"original").await;
    let (head, body) = split_head(&output);
    assert!(head.contains("Content-Encoding: compress\r\n"), "{head}");
    assert!(head.contains("Content-Length: 8\r\n"), "{head}");
    assert_eq!(body, b"original");

    let large = vec![b'x'; RESPONSE_REWRITE_BODY];
    let upstream = chunked(&[b"original", &large]);
    let head = "HTTP/1.1 200 Mock\r\nTransfer-Encoding: chunked\r\n\r\n";
    let (output, _) = forward_rewritten_h1(&ctx, head, &upstream).await;
    let (head, body) = split_head(&output);
    assert!(head.contains("Transfer-Encoding: chunked\r\n"), "{head}");
    assert_eq!(body, upstream.as_slice());
}

#[tokio::test]
async fn h2_origin_response_body_rewrite_decodes_compressed_bodies() {
    use http_body_util::Empty;
    use hyper_util::rt::TokioIo;

    let (_fixture, ctx) = response_rewrite_context(false).await;
    let url = "http://response.example.test/check";
    let (origin_io, mut origin_peer) = tokio::io::duplex(4096);
    let origin = tokio::spawn(async move {
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(origin_peer.read_u8().await.unwrap());
        }
        let body = gzip_body(b"original");
        let head = "HTTP/1.1 200 Mock\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\
                    Trailer: X-Mock-Trailer\r\nConnection: close\r\n\r\n";
        origin_peer.write_all(head.as_bytes()).await.unwrap();
        origin_peer.write_all(&chunked(&[&body])).await.unwrap();
        origin_peer.shutdown().await.unwrap();
    });
    let (mut origin_sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(origin_io))
            .await
            .unwrap();
    let _origin_driver = AbortOnDrop(tokio::spawn(async move {
        connection.await.unwrap();
    }));
    let response = origin_sender
        .send_request(
            http::Request::get("/check")
                .header("Host", "response.example.test")
                .header("TE", "trailers")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    let server_ctx = Arc::clone(&ctx);
    let mut response = Some(response);
    let mut h2 = H2DuplexHarness::spawn_mitm(4096, move |_, mut respond| {
        let response = response.take().unwrap();
        let ctx = Arc::clone(&server_ctx);
        async move {
            forward_mitm_h2_origin_response(&ctx, url, "GET", response, &mut respond, None)
                .await
                .unwrap();
        }
    })
    .await;
    let response = h2
        .send_empty(http::Request::get(url).body(()).unwrap())
        .await;
    assert!(response.headers().get("content-encoding").is_none());
    assert_eq!(response.headers()["content-length"], "5");
    let mut body = response.into_body();
    let received = read_h2_body(&mut body).await;
    assert_eq!(received, b"final");
    // Buffering the body for the rewrite keeps the origin's trailers.
    let trailers = body.trailers().await.unwrap().unwrap();
    assert_eq!(trailers["x-mock-trailer"], "yes");
    h2.finish().await;
    origin.await.unwrap();
}

/// Buffers one HTTP/1 request body through the Body Rewrite fixture. Returns
/// the inspected body, the rewritten headers, the client bytes left unread and
/// what was written back to the client.
async fn take_rewritten_h1(
    ctx: &InboundCtx,
    fields: &[&str],
    body: &[u8],
) -> (Option<Vec<u8>>, ParsedRequestHeaders, Vec<u8>, Vec<u8>) {
    // Sized so the whole request fits before the body is taken.
    let (client_io, mut peer) = tokio::io::duplex(body.len() + 64 * 1024);
    peer.write_all(body).await.unwrap();
    peer.write_all(b"NEXT").await.unwrap();
    peer.shutdown().await.unwrap();
    let mut client = BufferedStream::new(client_io, &[]);
    let mut headers = parse_request_headers(fields).unwrap();
    let inspected = take_rewritten_request_body(
        ctx,
        "http://request.example.test/upload",
        &mut client,
        &mut headers,
    )
    .await
    .unwrap();
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).await.unwrap();
    drop(client);
    let mut written = Vec::new();
    peer.read_to_end(&mut written).await.unwrap();
    (inspected, headers, rest, written)
}

#[tokio::test]
async fn request_body_rewrite_decodes_chunked_compressed_and_expect_bodies() {
    let (_fixture, ctx) = response_rewrite_context(false).await;
    let gzip = gzip_body(b"original");
    let gzip_length = format!("Content-Length: {}", gzip.len());
    let zstd = zstd::stream::encode_all(&b"original"[..], 1).unwrap();
    let zstd_length = format!("Content-Length: {}", zstd.len());
    let cases: [(Vec<&str>, Vec<u8>, &[u8]); 5] = [
        (
            vec!["Transfer-Encoding: chunked"],
            chunked(&[b"orig", b"inal"]),
            b"",
        ),
        (
            vec!["Content-Encoding: gzip", &gzip_length],
            gzip.clone(),
            b"",
        ),
        (
            vec!["Content-Encoding: gzip", "Transfer-Encoding: chunked"],
            chunked(&[&gzip[..5], &gzip[5..]]),
            b"",
        ),
        (
            vec!["Content-Encoding: zstd", &zstd_length],
            zstd.clone(),
            b"",
        ),
        (
            vec!["Expect: 100-continue", "Content-Length: 8"],
            b"original".to_vec(),
            b"HTTP/1.1 100 Continue\r\n\r\n",
        ),
    ];
    for (mut fields, body, interim) in cases {
        fields.push("Host: request.example.test");
        let (inspected, headers, rest, written) = take_rewritten_h1(&ctx, &fields, &body).await;
        assert_eq!(inspected.as_deref(), Some(&b"final"[..]), "{fields:?}");
        assert_eq!(headers.body, RequestBodyKind::ContentLength(5));
        assert!(!headers.expect_continue);
        assert!(headers.first_value("content-encoding").is_none());
        assert!(headers.first_value("transfer-encoding").is_none());
        assert_eq!(rest, b"NEXT");
        assert_eq!(written, interim);
    }
}

#[tokio::test]
async fn request_body_rewrite_leaves_undecodable_and_oversized_bodies_unread() {
    let (_fixture, ctx) = response_rewrite_context(false).await;
    let large = vec![b'x'; REQUEST_REWRITE_BODY];
    let cases: [(&[&str], Vec<u8>); 2] = [
        (
            &["Content-Encoding: compress", "Content-Length: 8"],
            b"original".to_vec(),
        ),
        (
            &["Transfer-Encoding: chunked"],
            chunked(&[b"original", &large]),
        ),
    ];
    for (fields, body) in cases {
        let original = parse_request_headers(fields).unwrap();
        let (inspected, headers, rest, written) = take_rewritten_h1(&ctx, fields, &body).await;
        assert!(inspected.is_none());
        assert_eq!(headers.body, original.body);
        assert_eq!(headers.fields.len(), original.fields.len());
        assert_eq!(rest, [body.as_slice(), b"NEXT"].concat());
        assert!(written.is_empty());
    }
}

#[tokio::test]
async fn h2_request_body_overflow_streams_the_buffered_prefix_first() {
    let mut h2 = H2DuplexHarness::spawn_raw(64 * 1024, |server_io| async move {
        let mut connection = h2::server::Builder::new()
            .handshake::<_, Bytes>(server_io)
            .await
            .unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        let driver = tokio::spawn(async move { while connection.accept().await.is_some() {} });
        let mut recv = request.into_body();
        let H2Body::Overflow(prefix) = drain_h2_body_limited(&mut recv, 4).await.unwrap() else {
            panic!("body within limit");
        };
        assert!(prefix.len() > 4);
        let body = streaming_origin_body(prefix, recv, None)
            .await
            .collect()
            .await
            .unwrap()
            .to_bytes();
        respond
            .send_response(http::Response::new(()), true)
            .unwrap();
        (body, AbortOnDrop(driver))
    })
    .await;
    let (response, mut stream) = h2
        .sender
        .send_request(
            http::Request::post("https://request.example.test/upload")
                .body(())
                .unwrap(),
            false,
        )
        .unwrap();
    for part in [&b"orig"[..], b"inal", b"-tail"] {
        stream.send_data(Bytes::from_static(part), false).unwrap();
    }
    stream.send_data(Bytes::new(), true).unwrap();
    response.await.unwrap();
    let (body, _server_driver) = h2.finish().await;
    assert_eq!(body, &b"original-tail"[..]);
}

#[tokio::test]
async fn captures_record_response_trailers_for_streamed_and_buffered_bodies() {
    let (_fixture, ctx) = response_rewrite_context(false).await;
    let capture = &ctx.http_capture;
    // The first URL streams the body; the second is buffered by Body Rewrite.
    for url in [
        "http://plain.example.test/check",
        "http://response.example.test/check",
    ] {
        let id = capture
            .begin(crate::runtime::http_capture::HttpCaptureBegin {
                capture_session: None,
                connection_id: None,
                method: "GET".into(),
                url: url.into(),
                request_headers: Vec::new(),
                policy: None,
                process: None,
                client: None,
                modified: false,
            })
            .await
            .unwrap();
        let mut upstream = b"HTTP/1.1 200 Mock\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        upstream.extend_from_slice(&chunked(&[b"original"]));
        let mut remote = BufferedStream::new(Cursor::new(Vec::<u8>::new()), &upstream);
        let (client_stream, mut reader) = tokio::io::duplex(4096);
        let mut client = BufferedStream::new(client_stream, &[]);
        with_exchange_scope(forward_http_response(
            &mut remote,
            &mut client,
            "GET",
            "HTTP/1.1",
            &parse_request_headers(&[]).unwrap(),
            ForwardResponseOptions {
                request_url: Some(url),
                ctx: Some(&ctx),
                preserve_origin: true,
                capture: Some((Arc::clone(capture), id)),
            },
        ))
        .await
        .unwrap();
        drop(client);
        let mut output = String::new();
        reader.read_to_string(&mut output).await.unwrap();
        assert!(
            output.ends_with("0\r\nX-Mock-Trailer: yes\r\n\r\n"),
            "{output}"
        );
        let record = capture.record(id).await.unwrap();
        assert_eq!(record.response_trailers.len(), 1, "{url}");
        assert_eq!(record.modified, url.contains("response."), "{url}");
        assert_eq!(record.response_trailers[0].name, "X-Mock-Trailer");
        assert_eq!(record.response_trailers[0].value, "yes");
    }
}

#[cfg(feature = "scripting")]
#[tokio::test]
async fn response_script_receives_decoded_chunked_gzip_body() {
    let (_fixture, ctx) = response_rewrite_context(true).await;
    let gzip = gzip_body(b"original");
    let head = "HTTP/1.1 200 Mock\r\nX-Step: original\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n";
    let (output, _) = forward_rewritten_h1(&ctx, head, &chunked(&[&gzip])).await;
    let (head, body) = split_head(&output);
    assert!(
        !head.to_ascii_lowercase().contains("content-encoding"),
        "{head}"
    );
    // The script read `$response.trailers` and replaced the trailer section.
    assert!(head.contains("Transfer-Encoding: chunked\r\n"), "{head}");
    assert_eq!(
        body,
        b"c\r\nfinal-script\r\n0\r\nX-Script-Trailer: saw-yes\r\n\r\n"
    );
}

#[cfg(feature = "scripting")]
#[tokio::test]
async fn response_script_changing_only_trailers_marks_exchange_modified() {
    let harness = TestSnapshotHarness::load_with_setup("spike-trailer-only-script", |root| {
        let script = root.join("TrailerOnly.js");
        std::fs::write(
            &script,
            r#"$done({trailers: {"X-Script-Trailer": "changed"}});"#,
        )
        .unwrap();
        format!(
            "[General]\ndns-server=192.0.2.53\n\
             [Script]\nTrailerOnly = type=http-response,pattern=^http://trailer-only.example.test/,script-path={},requires-body=true\n\
             [Rule]\nFINAL,DIRECT\n",
            script.display()
        )
    })
    .await;
    let ctx = harness.http_inbound_ctx();
    let log = ConnectionLog::new(16);
    let connection = log
        .start(
            "127.0.0.1:1000".into(),
            "trailer-only.example.test".into(),
            80,
            "DIRECT".into(),
            "http",
        )
        .await;
    ctx.activity
        .bind(connection.id(), connection.activity_marker());
    let mut response = ParsedResponseHead {
        status: 200,
        status_line: "HTTP/1.1 200 OK".into(),
        fields: vec![HeaderField {
            name: "Transfer-Encoding".into(),
            value: "chunked".into(),
        }],
        body: ResponseBodyKind::Chunked,
        upgrade_protocols: Vec::new(),
        connection_tokens: HashSet::new(),
    };
    let mut trailers = vec![HeaderField {
        name: "X-Mock-Trailer".into(),
        value: "original".into(),
    }];
    let _ = apply_response_script(
        Some(&ctx),
        "http://trailer-only.example.test/item",
        &mut response,
        Vec::new(),
        &mut trailers,
    )
    .await
    .unwrap();
    ctx.activity.clear_binding();
    assert_eq!(trailers.len(), 1);
    assert_eq!(trailers[0].name, "X-Script-Trailer");
    assert_eq!(trailers[0].value, "changed");
    let (_, live, _) = log.snapshot().await;
    assert!(
        live.iter()
            .any(|entry| entry.id == connection.id() && entry.modified),
        "changing response trailers must mark exchange modified"
    );
}

#[tokio::test]
async fn retired_engine_closes_idle_keep_alive_client_connections() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let harness = TestSnapshotHarness::load(
        "spike-retired-keep-alive",
        "[General]\ndns-server=192.0.2.53\n[Rule]\nFINAL,DIRECT\n",
    )
    .await;
    let snapshot = &harness.snapshot;
    let ctx = harness.http_inbound_ctx();
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = origin.local_addr().unwrap();
    let origin = tokio::spawn(async move {
        loop {
            let (mut stream, _) = origin.accept().await.unwrap();
            tokio::spawn(async move {
                let mut request = vec![0; 1024];
                while stream.read(&mut request).await.is_ok_and(|read| read > 0) {
                    if stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let engine = Arc::clone(&snapshot.engine);
    let handler = tokio::spawn(handle_http(
        server,
        "127.0.0.1:1000".parse().unwrap(),
        &[],
        ctx,
        engine,
        ConnectionLog::new(16),
    ));
    // A second exchange on the same client connection proves it is kept
    // alive before the engine retires.
    let mut response = vec![0; 1024];
    for _ in 0..2 {
        client
            .write_all(
                format!("GET http://{address}/ HTTP/1.1\r\nHost: {address}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let read = client.read(&mut response).await.unwrap();
        assert!(response[..read].starts_with(b"HTTP/1.1 200 OK"));
        assert!(response[..read].ends_with(b"ok"));
    }
    assert!(!handler.is_finished(), "keep-alive client was closed early");

    snapshot.engine.retire();

    tokio::time::timeout(std::time::Duration::from_secs(2), handler)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(client.read(&mut response).await.unwrap(), 0);
    origin.abort();
}

#[tokio::test]
async fn inspected_http_dial_failure_returns_error_page() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let harness = TestSnapshotHarness::load(
        "spike-inspect-dial-failure",
        "[General]\ndns-server=192.0.2.53\n[Rule]\nFINAL,DIRECT\n",
    )
    .await;
    let snapshot = &harness.snapshot;
    let ctx = harness.http_inbound_ctx();
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let (mut client, server) = tokio::io::duplex(1 << 16);
    client
        .write_all(b"GET /online HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let result = inspect_plaintext_http_session(
        &ctx,
        &snapshot.engine,
        server,
        &[],
        "127.0.0.1:1000".parse().unwrap(),
        "127.0.0.1",
        closed.port(),
    )
    .await;
    assert!(result.is_err(), "dial failure should still be reported");
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
        "{response}"
    );
}

#[tokio::test]
async fn inspect_session_closes_the_client_so_a_queued_answer_is_sent() {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, ReadBuf};

    /// Like a captured TUN flow: writes wait in a queue that only a shutdown
    /// sends, and dropping the stream discards them.
    struct QueuedUntilShutdown {
        inner: tokio::io::DuplexStream,
        queued: Vec<u8>,
    }

    impl AsyncRead for QueuedUntilShutdown {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for QueuedUntilShutdown {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.queued.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            while !self.queued.is_empty() {
                let this = &mut *self;
                let written =
                    std::task::ready!(Pin::new(&mut this.inner).poll_write(cx, &this.queued))?;
                this.queued.drain(..written);
            }
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    let harness = TestSnapshotHarness::load(
        "spike-inspect-close-answer",
        "[General]\ndns-server=192.0.2.53\n[Rule]\nFINAL,DIRECT\n",
    )
    .await;
    let snapshot = &harness.snapshot;
    let ctx = harness.http_inbound_ctx();
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let origin_task = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let mut request = Vec::new();
        let mut byte = [0u8; 1];
        while !request.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte).await.unwrap() == 0 {
                return;
            }
            request.push(byte[0]);
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });

    let (mut client, server) = tokio::io::duplex(1 << 16);
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let server = QueuedUntilShutdown {
        inner: server,
        queued: Vec::new(),
    };
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        inspect_plaintext_http_session(
            &ctx,
            &snapshot.engine,
            server,
            &[],
            "127.0.0.1:1000".parse().unwrap(),
            "127.0.0.1",
            origin_port,
        ),
    )
    .await
    .expect("the session ends after a closing response");
    result.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response:?}");
    assert!(response.ends_with("\r\n\r\nok"), "{response:?}");
    origin_task.await.unwrap();
}

#[tokio::test]
async fn inspect_session_redials_after_a_body_sent_with_a_304() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    async fn read_until(stream: &mut (impl AsyncRead + Unpin), marker: &[u8]) -> Vec<u8> {
        let mut seen = Vec::new();
        let mut byte = [0u8; 1];
        while !seen.ends_with(marker) {
            let read = stream.read(&mut byte).await.unwrap();
            assert_ne!(
                read,
                0,
                "closed before {:?}",
                String::from_utf8_lossy(marker)
            );
            seen.push(byte[0]);
        }
        seen
    }

    let harness = TestSnapshotHarness::load(
        "spike-inspect-304-body",
        "[General]\ndns-server=192.0.2.53\n[Rule]\nFINAL,DIRECT\n",
    )
    .await;
    let snapshot = &harness.snapshot;
    let ctx = harness.http_inbound_ctx();

    // The origin answers a revalidation with a 304 followed by a body, as
    // some embedded web servers do, and keeps the connection open.
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let origin_accepted = Arc::clone(&accepted);
    let origin_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = origin.accept().await.unwrap();
            origin_accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                loop {
                    let mut request = Vec::new();
                    let mut byte = [0u8; 1];
                    while !request.ends_with(b"\r\n\r\n") {
                        if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                            return;
                        }
                        request.push(byte[0]);
                    }
                    let response: &[u8] = if request.starts_with(b"GET /cached ") {
                        b"HTTP/1.1 304 Not Modified\r\nETag: \"mock\"\r\n\r\n<html>stale</html>"
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfresh"
                    };
                    if stream.write_all(response).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let (mut client, server) = tokio::io::duplex(1 << 16);
    let session = tokio::spawn({
        let engine = Arc::clone(&snapshot.engine);
        async move {
            inspect_plaintext_http_session(
                &ctx,
                &engine,
                server,
                &[],
                "127.0.0.1:1000".parse().unwrap(),
                "127.0.0.1",
                origin_port,
            )
            .await
        }
    });
    let exchange = async {
        client
            .write_all(b"GET /cached HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let first = read_until(&mut client, b"\r\n\r\n").await;
        assert!(first.starts_with(b"HTTP/1.1 304 Not Modified\r\n"));
        // The stray body arrives in the same write as the 304 headers, so the
        // kept origin connection already holds unread bytes.
        client
            .write_all(b"GET /fresh HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let second = read_until(&mut client, b"fresh").await;
        assert!(
            second.starts_with(b"HTTP/1.1 200 OK\r\n"),
            "{}",
            String::from_utf8_lossy(&second)
        );
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), exchange)
        .await
        .expect("both responses arrive");
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 2);
    drop(client);
    session.await.unwrap().unwrap();
    origin_task.abort();
}

#[tokio::test]
async fn decrypted_https_requests_match_url_and_user_agent_rules() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let harness = TestSnapshotHarness::load(
        "spike-inspect-http-rules",
        "[General]\ndns-server=192.0.2.53\n[Rule]\n\
         URL-REGEX,^https://web\\.example\\.test/url-only,REJECT-DICT\n\
         USER-AGENT,MockAgent*,REJECT-ARRAY\n\
         FINAL,REJECT-TINYGIF\n",
    )
    .await;
    let snapshot = &harness.snapshot;
    let ctx = harness.http_inbound_ctx();

    for (path, agent, expected) in [
        ("/url-only", "Other/1", "\r\n\r\n{}"),
        ("/other", "MockAgent/1", "\r\n\r\n[]"),
        ("/other", "Other/1", "\r\n\r\nGIF89a"),
    ] {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        client
            .write_all(
                format!(
                    "GET {path} HTTP/1.1\r\nHost: web.example.test\r\nUser-Agent: {agent}\r\n\
                     Connection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        // The decrypted MITM stream is served as HTTPS origin traffic.
        let _ = inspect_origin_http(
            &ctx,
            &snapshot.engine,
            server,
            "127.0.0.1:1000".parse().unwrap(),
            "web.example.test",
            443,
            true,
        )
        .await;
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.contains(expected), "{path} {agent}: {response}");
    }
}

#[tokio::test]
async fn capture_records_report_modified_exchanges_per_request() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let harness = TestSnapshotHarness::load_with_setup("spike-capture-modified", |root| {
        std::fs::write(root.join("mock.txt"), "mock").unwrap();
        "[General]\ndns-server=192.0.2.53\n\
         [Header Rewrite]\n\
         http-request ^http://127.0.0.1:19483/edited header-add X-Mock yes\n\
         [Map Local]\n\
         ^http://127.0.0.1:19483/mapped data=mock.txt\n\
         [Rule]\nFINAL,DIRECT\n"
            .to_string()
    })
    .await;
    let snapshot = &harness.snapshot;
    let (ctx, capture) = harness.http_inbound_ctx_with_capture(false).await;
    let origin = tokio::net::TcpListener::bind("127.0.0.1:19483")
        .await
        .unwrap();
    let origin = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let mut seen = Vec::new();
        for _ in 0..2 {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            seen.push(String::from_utf8(head).unwrap());
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        }
        seen
    });

    // A modified request followed by an unmodified one on the same
    // keep-alive connection, then a map-local answer.
    let (mut client, server) = tokio::io::duplex(1 << 16);
    client
        .write_all(
            b"GET /edited HTTP/1.1\r\nHost: 127.0.0.1:19483\r\n\r\n\
              GET /plain HTTP/1.1\r\nHost: 127.0.0.1:19483\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    inspect_origin_http(
        &ctx,
        &snapshot.engine,
        server,
        "127.0.0.1:1000".parse().unwrap(),
        "127.0.0.1",
        19483,
        false,
    )
    .await
    .unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert_eq!(
        String::from_utf8_lossy(&response).matches("200 OK").count(),
        2
    );
    let seen = origin.await.unwrap();
    assert!(seen[0].contains("X-Mock: yes\r\n"), "{}", seen[0]);
    assert!(!seen[1].contains("X-Mock"), "{}", seen[1]);

    let (mut client, server) = tokio::io::duplex(1 << 16);
    client
        .write_all(b"GET /mapped HTTP/1.1\r\nHost: 127.0.0.1:19483\r\n\r\n")
        .await
        .unwrap();
    inspect_origin_http(
        &ctx,
        &snapshot.engine,
        server,
        "127.0.0.1:1000".parse().unwrap(),
        "127.0.0.1",
        19483,
        false,
    )
    .await
    .unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(response.ends_with(b"mock"));

    let records = capture.records().await.records;
    let flags = records
        .iter()
        .map(|record| (record.url.rsplit('/').next().unwrap(), record.modified))
        .collect::<Vec<_>>();
    assert_eq!(
        flags,
        vec![("edited", true), ("plain", false), ("mapped", true)]
    );
    let changes = capture.changes(None).await;
    assert!(
        changes
            .records
            .iter()
            .all(|record| record.modified == !record.url.ends_with("/plain"))
    );
}

#[tokio::test]
async fn connect_tunnel_records_the_protocol_and_application_of_its_first_bytes() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let harness = TestSnapshotHarness::load(
        "spike-connect-protocol",
        "[General]\ndns-server=192.0.2.53\n[Rule]\nFINAL,DIRECT\n",
    )
    .await;
    let snapshot = &harness.snapshot;
    let ctx = harness.http_inbound_ctx();
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = origin.local_addr().unwrap();
    let origin = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        stream.write_all(b"SSH-2.0-mock-server\r\n").await.unwrap();
        let mut hello = [0; 14];
        stream.read_exact(&mut hello).await.unwrap();
        hello
    });
    let conn_log = ConnectionLog::new(16);
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let handler = tokio::spawn(handle_http(
        server,
        "127.0.0.1:1000".parse().unwrap(),
        &[],
        ctx,
        Arc::clone(&snapshot.engine),
        Arc::clone(&conn_log),
    ));
    client
        .write_all(format!("CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut established = [0; 39];
    client.read_exact(&mut established).await.unwrap();
    assert_eq!(&established, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    let (_, live, _) = conn_log.snapshot().await;
    assert_eq!(live[0].protocol, None);
    assert_eq!(live[0].http.as_ref().unwrap().method, "CONNECT");

    let mut banner = [0; 21];
    client.read_exact(&mut banner).await.unwrap();
    assert_eq!(&banner, b"SSH-2.0-mock-server\r\n");
    client.write_all(b"SSH-2.0-mock\r\n").await.unwrap();
    assert_eq!(origin.await.unwrap(), *b"SSH-2.0-mock\r\n");
    let live = tokio::time::timeout(std::time::Duration::from_secs(1), async {
        loop {
            let live = conn_log.snapshot().await.1;
            if live[0].protocol.is_some() {
                break live;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the tunnel records its protocol");
    assert_eq!(live[0].protocol.as_deref(), Some("TCP"));
    assert_eq!(live[0].application.as_deref(), Some("SSH"));
    assert_eq!(live[0].http.as_ref().unwrap().method, "CONNECT");

    drop(client);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), handler).await;
}

#[test]
fn folded_header_lines_join_the_previous_field() {
    let headers = parse_request_headers(&[
        "Host: origin.example.test",
        "X-Long: first",
        " second",
        "\t  third  ",
        "X-Empty:",
        " tail",
    ])
    .unwrap();
    let value = |name: &str| {
        headers
            .fields
            .iter()
            .find(|field| field.name == name)
            .map(|field| field.value.as_str())
    };
    assert_eq!(value("X-Long"), Some("first second third"));
    assert_eq!(value("X-Empty"), Some("tail"));
    assert_eq!(headers.fields.len(), 3);
    assert!(parse_request_headers(&[" orphan", "Host: origin.example.test"]).is_err());
    assert!(parse_request_headers(&["X-Long: first", " bad\u{7f}"]).is_err());

    let response = parse_response_head(
        b"HTTP/1.1 200 OK\r\nX-Note: one\r\n two\r\nContent-Length: 0\r\n\r\n",
        "GET",
    )
    .unwrap();
    assert_eq!(response.fields[0].value, "one two");
    assert_eq!(response.body, ResponseBodyKind::ContentLength(0));
}

#[tokio::test]
async fn mitm_origin_setup_times_out_when_the_tls_handshake_never_answers() {
    let harness = TestSnapshotHarness::load(
        "spike-mitm-origin-timeout",
        "[General]\ndns-server=192.0.2.53\n[Rule]\nFINAL,DIRECT\n",
    )
    .await;
    let snapshot = &harness.snapshot;
    let ctx = harness.http_inbound_ctx();
    let engine = PolicyEngine::with_dial_opts(
        snapshot.engine.table().clone(),
        crate::runtime::outbound::DialOptions {
            timeout: std::time::Duration::from_millis(300),
            ..snapshot.engine.dial_options()
        },
    );

    // Accept TCP connections but never answer the TLS ClientHello.
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = origin.local_addr().unwrap();
    let held = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = origin.accept().await {
            held.push(stream);
        }
    });

    let pool = origin_pool::MitmOriginPool::new();
    let key = InspectOriginKey {
        host: address.ip().to_string(),
        port: address.port(),
        policy: "DIRECT".into(),
        resolved_addresses: InspectResolvedAddressesKey::Unresolved,
        proxy_target: None,
        tls: true,
        skip_cert_verify: true,
    };
    let request = || {
        http::Request::builder()
            .uri(format!("https://{address}/"))
            .body(full_origin_body(Vec::new()))
            .unwrap()
    };
    let send = |request| {
        pool.send(
            &ctx,
            &engine,
            key.clone(),
            crate::runtime::outbound::ResolvedAddresses::Unresolved,
            request,
        )
    };
    let (first, second) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(send(request()), send(request()))
    })
    .await
    .expect("origin setup must not wait forever");
    let first = first.expect_err("a stalled TLS handshake must fail");
    assert!(format!("{first:#}").contains("timed out"), "{first:#}");
    assert!(second.is_err(), "the waiting request must not hang");
    held.abort();
}

#[tokio::test]
async fn mitm_h2_requests_whose_client_left_are_not_sent_upstream() {
    use std::time::Duration;

    // A DNS server that never answers keeps rule evaluation pending.
    let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_address = dns.local_addr().unwrap();
    let (query_tx, mut query_rx) = tokio::sync::mpsc::unbounded_channel();
    let _dns = AbortOnDrop(tokio::spawn(async move {
        let mut buffer = [0; 512];
        while dns.recv_from(&mut buffer).await.is_ok() {
            let _ = query_tx.send(());
        }
    }));
    // An origin that never answers the TLS handshake keeps the origin setup pending.
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_address = origin.local_addr().unwrap();
    let (accepted_tx, mut accepted_rx) = tokio::sync::mpsc::unbounded_channel();
    let _origin = AbortOnDrop(tokio::spawn(async move {
        while let Ok((stream, _)) = origin.accept().await {
            let _ = accepted_tx.send(stream);
        }
    }));

    let harness = TestSnapshotHarness::load(
        "spike-mitm-h2-client-gone",
        &format!(
            "[General]\ndns-server={dns_address}\n\
             [Rule]\nIP-CIDR,198.51.100.0/24,DIRECT\nFINAL,DIRECT\n"
        ),
    )
    .await;
    let (ctx, capture) = harness.http_inbound_ctx_with_capture(false).await;
    let engine = Arc::clone(&harness.snapshot.engine);
    let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut h2 = H2DuplexHarness::spawn_raw(1 << 16, move |server_io| async move {
        let origin_pool = MitmOriginPool::new();
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        serve_mitm_h2_streams(&mut connection, |request, respond| {
            let (ctx, engine, origin_pool) = (&ctx, &engine, &origin_pool);
            let done_tx = done_tx.clone();
            async move {
                let result = with_exchange_scope(handle_h2_stream(
                    ctx,
                    engine,
                    origin_pool,
                    request,
                    respond,
                    "127.0.0.1:1000".parse().unwrap(),
                    ("example.test", 443),
                ))
                .await;
                done_tx
                    .send(result.map_err(|error| format!("{error:#}")))
                    .unwrap();
            }
        })
        .await
        .unwrap();
    })
    .await;

    // The client resets while its rule waits for a DNS answer.
    let request = http::Request::get("https://mock-rules.example.test/")
        .body(())
        .unwrap();
    let (_response, mut stream) = h2.sender.send_request(request, true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), query_rx.recv())
        .await
        .expect("the rule's DNS query timed out");
    stream.send_reset(h2::Reason::CANCEL);
    let result = tokio::time::timeout(Duration::from_secs(2), done_rx.recv())
        .await
        .expect("dropping the request timed out");
    assert_eq!(result, Some(Ok(())));
    assert!(
        capture.records().await.records.is_empty(),
        "a request dropped during rule evaluation never starts"
    );

    // The client resets while the origin setup is pending.
    h2.sender = h2.sender.ready().await.unwrap();
    let request = http::Request::get(format!("https://{origin_address}/mock"))
        .body(())
        .unwrap();
    let (_response, mut stream) = h2.sender.send_request(request, true).unwrap();
    let mut upstream = tokio::time::timeout(Duration::from_secs(5), accepted_rx.recv())
        .await
        .expect("the origin connection timed out")
        .unwrap();
    stream.send_reset(h2::Reason::CANCEL);
    let result = tokio::time::timeout(Duration::from_secs(2), done_rx.recv())
        .await
        .expect("dropping the request timed out");
    assert_eq!(result, Some(Ok(())));
    let records = capture.records().await.records;
    assert_eq!(records.len(), 1);
    let error = records[0].error.as_deref().unwrap_or_default();
    assert!(error.contains("HTTP/2 stream reset (CANCEL)"), "{error}");
    let mut handshake = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), upstream.read_to_end(&mut handshake))
        .await
        .expect("closing the origin setup timed out")
        .unwrap();
    h2.abort();
}
