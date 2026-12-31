use super::*;
use crate::runtime::inbound::{ActivityStream, ConnectionActivity};
use crate::runtime::relay::tests::FlushGatedWriter;
use crate::runtime::test_harness::TestSnapshotHarness;

mod body_rewrite_and_inspect;
mod completeness;
mod wire_edges;

struct H2DuplexHarness<T = ()> {
    sender: h2::client::SendRequest<Bytes>,
    driver: AbortOnDrop,
    server: tokio::task::JoinHandle<T>,
}

impl H2DuplexHarness<()> {
    async fn spawn_mitm<F, Fut>(duplex_buf: usize, handler: F) -> Self
    where
        F: FnMut(http::Request<h2::RecvStream>, h2::server::SendResponse<Bytes>) -> Fut
            + Send
            + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        Self::spawn_raw(duplex_buf, move |server_io| async move {
            let mut connection = h2::server::Builder::new()
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            serve_mitm_h2_streams(&mut connection, handler)
                .await
                .unwrap();
        })
        .await
    }
}

impl<T: Send + 'static> H2DuplexHarness<T> {
    async fn spawn_raw<F, Fut>(duplex_buf: usize, serve: F) -> Self
    where
        F: FnOnce(tokio::io::DuplexStream) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = T> + Send + 'static,
    {
        let (client_io, server_io) = tokio::io::duplex(duplex_buf);
        let server = tokio::spawn(serve(server_io));
        let (sender, connection) = h2::client::handshake(client_io).await.unwrap();
        let driver = AbortOnDrop(tokio::spawn(async move {
            let _ = connection.await;
        }));
        Self {
            sender,
            driver,
            server,
        }
    }

    async fn send_empty(&mut self, request: http::Request<()>) -> http::Response<h2::RecvStream> {
        let mut sender = self.sender.clone().ready().await.unwrap();
        let (response, _) = sender.send_request(request, true).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), response)
            .await
            .unwrap()
            .unwrap()
    }

    async fn finish(self) -> T {
        drop(self.sender);
        drop(self.driver);
        self.server.await.unwrap()
    }

    fn abort(self) {
        drop(self.sender);
        drop(self.driver);
        self.server.abort();
    }
}

async fn read_h2_body(body: &mut h2::RecvStream) -> Vec<u8> {
    let mut received = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        received.extend_from_slice(&chunk);
        body.flow_control().release_capacity(chunk.len()).unwrap();
    }
    received
}

#[tokio::test]
async fn mapped_h2_head_preserves_representation_length_without_body() {
    for method in ["GET", "HEAD"] {
        let mut h2 = H2DuplexHarness::spawn_mitm(16 * 1024, |request, mut respond| async move {
            let mapped = crate::runtime::http_inspect::map_local::MappedResponse {
                status: 203,
                headers: vec![("content-type".into(), "text/plain".into())],
                body: b"mock-body".to_vec(),
            };
            send_h2_mapped(&mut respond, &mapped, request.method().as_str())
                .await
                .unwrap();
        })
        .await;
        let request = http::Request::builder()
            .method(method)
            .uri("https://mock.example.test/mapped")
            .body(())
            .unwrap();
        let response = h2.send_empty(request).await;
        assert_eq!(response.status(), 203);
        assert_eq!(response.headers()["content-length"], "9");
        let mut body = response.into_body();
        let received = read_h2_body(&mut body).await;
        assert_eq!(
            received,
            if method == "HEAD" {
                &b""[..]
            } else {
                &b"mock-body"[..]
            }
        );
        h2.finish().await;
    }
}

#[tokio::test]
async fn h2_script_mock_sends_grpc_trailers() {
    for body in [Vec::new(), b"\0\0\0\0\0".to_vec()] {
        let mut mock_body = Some(body.clone());
        let mut h2 = H2DuplexHarness::spawn_mitm(16 * 1024, move |_, mut respond| {
            let body = mock_body.take().unwrap();
            async move {
                let mapped = crate::runtime::script::MockHttpResponse {
                    status: 200,
                    headers: vec![("content-type".into(), "application/grpc".into())],
                    body,
                    trailers: vec![
                        ("grpc-status".into(), "12".into()),
                        ("grpc-message".into(), "mock".into()),
                    ],
                };
                send_h2_mock(&mut respond, mapped).await.unwrap();
            }
        })
        .await;
        let request = http::Request::post("https://mock.example.test/svc/Method")
            .body(())
            .unwrap();
        let response = h2.send_empty(request).await;
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["content-type"], "application/grpc");
        let mut stream = response.into_body();
        let received = read_h2_body(&mut stream).await;
        assert_eq!(received, body);
        let trailers = stream.trailers().await.unwrap().expect("trailers");
        assert_eq!(trailers["grpc-status"], "12");
        assert_eq!(trailers["grpc-message"], "mock");
        h2.finish().await;
    }
}

#[tokio::test]
async fn mitm_h2_streams_are_processed_concurrently() {
    let release = Arc::new(tokio::sync::Notify::new());
    let server_release = Arc::clone(&release);
    let mut h2 = H2DuplexHarness::spawn_mitm(256 * 1024, move |request, mut respond| {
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
    .await;
    let stalled = http::Request::get("https://example.test/stall")
        .body(())
        .unwrap();
    let (stalled_response, _) = h2.sender.send_request(stalled, true).unwrap();
    h2.sender = h2.sender.ready().await.unwrap();
    let fast = http::Request::get("https://example.test/fast")
        .body(())
        .unwrap();
    let (fast_response, _) = h2.sender.send_request(fast, true).unwrap();
    let fast_response = tokio::time::timeout(std::time::Duration::from_millis(250), fast_response)
        .await
        .expect("fast stream was serialized behind stalled stream")
        .unwrap();
    assert_eq!(fast_response.status(), 200);
    release.notify_one();
    assert_eq!(stalled_response.await.unwrap().status(), 200);
    h2.abort();
}

#[tokio::test]
async fn h2_response_sends_body_larger_than_rewrite_limit() {
    let size = RESPONSE_REWRITE_BODY + 64 * 1024;
    let mut h2 = H2DuplexHarness::spawn_mitm(256 * 1024, move |_, mut respond| async move {
        send_h2_response(&mut respond, 200, &[], vec![0x5a; size])
            .await
            .unwrap();
    })
    .await;
    let request = http::Request::get("https://example.test/large")
        .body(())
        .unwrap();
    let response = h2.send_empty(request).await;
    let mut body = response.into_body();
    let received = read_h2_body(&mut body).await;
    assert_eq!(received.len(), size);
    h2.finish().await;
}

#[tokio::test]
async fn chunked_request_buffering_counts_client_bytes_once() {
    let payload = b"4\r\ntest\r\n0\r\n\r\n";
    let log = ConnectionLog::new(16);
    let connection = log
        .start(
            "127.0.0.1:1000".into(),
            "example.test".into(),
            80,
            "DIRECT".into(),
            "http",
        )
        .await;
    let (activity, _receiver) = ConnectionActivity::channel();
    activity.bind(connection.id(), connection.activity_marker());

    let (client_io, mut client_peer) = tokio::io::duplex(1024);
    client_peer.write_all(payload).await.unwrap();
    client_peer.shutdown().await.unwrap();
    let mut client = BufferedStream::new(ActivityStream::new(client_io, activity), &[]);
    let (remote_io, mut remote_peer) = tokio::io::duplex(1024);
    let mut remote = BufferedStream::new(remote_io, &[]);
    let headers =
        parse_request_headers(&["Host: example.test", "Transfer-Encoding: chunked"]).unwrap();

    write_or_forward_request_body(
        &mut client,
        &mut remote,
        &headers,
        headers.body,
        false,
        None,
        None,
    )
    .await
    .unwrap();
    drop(remote);
    let mut forwarded = Vec::new();
    remote_peer.read_to_end(&mut forwarded).await.unwrap();

    let (_, live, _) = log.snapshot().await;
    assert_eq!(forwarded, payload);
    assert_eq!(live[0].upload_bytes, payload.len() as u64);
    assert_eq!(
        log.runtime_metrics().traffic_snapshot().upload_bytes_total,
        payload.len() as u64
    );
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

#[test]
fn listener_basic_auth_matches_complete_case_sensitive_material() {
    use base64::Engine as _;
    for credential in ["mock-secret", "mock-user:mock-pass:with-colon"] {
        let auth = ProxyAuth::for_http_listener(credential.to_string());
        let header = HeaderField {
            name: "Proxy-Authorization".into(),
            value: format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(credential)
            ),
        };
        assert!(proxy_basic_ok(std::slice::from_ref(&header), &auth));
        assert!(!proxy_basic_ok(&[header.clone(), header], &auth));
        let wrong = HeaderField {
            name: "Proxy-Authorization".into(),
            value: format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(credential.to_uppercase())
            ),
        };
        assert!(!proxy_basic_ok(&[wrong], &auth));
        assert!(!proxy_basic_ok(&[], &auth));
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
        false,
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
    use crate::runtime::dns::LocalProxyTarget;
    let address = |text: &str| LocalProxyTarget::Address(text.parse().unwrap());
    assert_eq!(
        absolute_target_with_host("http://origin.example:8080/a?b=1", &address("192.0.2.7"))
            .unwrap(),
        "http://192.0.2.7:8080/a?b=1"
    );
    assert_eq!(
        absolute_target_with_host("https://origin.example/a", &address("2001:db8::7")).unwrap(),
        "https://[2001:db8::7]/a"
    );
    assert_eq!(
        absolute_target_with_host(
            "http://origin.example.test:8080/a?b=1",
            &LocalProxyTarget::Hostname("target.example.test".into()),
        )
        .unwrap(),
        "http://target.example.test:8080/a?b=1"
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
        b"4;ignored=yes\r\nWiki\r\n0\r\nX-Test: yes\r\n\r\nGET /second HTTP/1.1\r\n\r\n".to_vec();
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
        ForwardResponseOptions::default(),
    )
    .await?;
    let HttpResponseOutcome::Complete {
        downstream_keep_alive,
        ..
    } = outcome
    else {
        bail!("test expected an ordinary HTTP response");
    };
    drop(client);
    let mut output = Vec::new();
    client_reader.read_to_end(&mut output).await?;
    Ok((downstream_keep_alive, output))
}

async fn response_rewrite_context(with_script: bool) -> (TestSnapshotHarness, Arc<InboundCtx>) {
    let harness = TestSnapshotHarness::load_with_setup("spike-response-rewrite", |root| {
        let mut source = "[General]\ndns-server=192.0.2.53\n\
            [Header Rewrite]\n\
            http-response ^http://response.example.test/ header-replace X-Step first\n\
            http-response ^http://response.example.test/ header-replace X-Step second\n\
            [Body Rewrite]\n\
            http-response ^http://response.example.test/ original intermediate\n\
            http-response ^http://response.example.test/ intermediate final\n\
            http-request ^http://request.example.test/ original final\n\
            [Rule]\nFINAL,DIRECT\n"
            .to_string();
        if with_script {
            let script = root.join("Response.js");
            std::fs::write(&script, r#"
                const step = Object.keys($response.headers).find(name => name.toLowerCase() === "x-step");
                if ($response.headers[step] !== "second" || $response.body !== "final") {
                    throw new Error("response rewrite order mismatch");
                }
                const result = {body: "final-script", headers: {...$response.headers, "X-Script": "yes"}};
                const trailer = Object.keys($response.trailers).find(name => name.toLowerCase() === "x-mock-trailer");
                if (trailer) {
                    result.trailers = {"X-Script-Trailer": "saw-" + $response.trailers[trailer]};
                }
                $done(result);
            "#).unwrap();
            source.push_str(&format!(
                "[Script]\nResponse = type=http-response,pattern=^http://response.example.test/,script-path={},requires-body=true\n",
                script.display()
            ));
        }
        source
    })
    .await;
    let (ctx, _) = harness.http_inbound_ctx_with_capture(true).await;
    (harness, Arc::new(ctx))
}

#[tokio::test]
async fn header_rewrites_mark_only_the_changed_connection_as_modified() {
    let (_fixture, ctx) = response_rewrite_context(false).await;
    let log = ConnectionLog::new(16);
    let mut modified = Vec::new();
    for url in [
        "http://response.example.test/check",
        "http://other.example.test/check",
    ] {
        let connection = log
            .start(
                "127.0.0.1:1000".into(),
                "example.test".into(),
                80,
                "DIRECT".into(),
                "http",
            )
            .await;
        ctx.activity
            .bind(connection.id(), connection.activity_marker());
        let mut response = ParsedResponseHead {
            status_line: "HTTP/1.1 200 OK".into(),
            status: 200,
            fields: vec![HeaderField {
                name: "X-Step".into(),
                value: "original".into(),
            }],
            body: ResponseBodyKind::None,
            upgrade_protocols: Vec::new(),
            connection_tokens: HashSet::new(),
        };
        apply_response_rewrites(Some(&ctx), url, &mut response).unwrap();
        ctx.activity.clear_binding();
        modified.push(connection.id());
    }
    let (_, live, _) = log.snapshot().await;
    let flag = |id: u64| live.iter().find(|c| c.id == id).unwrap().modified;
    assert!(flag(modified[0]));
    assert!(!flag(modified[1]));

    log.finish(modified[0], true, None).await;
    let (_, _, recent) = log.snapshot().await;
    assert!(recent.iter().any(|c| c.id == modified[0] && c.modified));
}

#[tokio::test]
async fn a_change_before_the_connection_starts_is_kept_until_bind() {
    let log = ConnectionLog::new(16);
    let (activity, _receiver) = ConnectionActivity::channel();
    let mut ids = Vec::new();
    for mark in [true, false] {
        if mark {
            activity.mark_modified();
        }
        let connection = log
            .start(
                "127.0.0.1:1000".into(),
                "example.test".into(),
                80,
                "DIRECT".into(),
                "http",
            )
            .await;
        activity.bind(connection.id(), connection.activity_marker());
        activity.clear_binding();
        ids.push(connection.id());
    }
    let (_, live, _) = log.snapshot().await;
    let flag = |id: u64| live.iter().find(|c| c.id == id).unwrap().modified;
    assert!(flag(ids[0]));
    assert!(!flag(ids[1]));
}

#[tokio::test]
async fn response_rewrites_capture_final_headers_and_body_without_consuming_next_response() {
    use base64::Engine as _;

    let (fixture, ctx) = response_rewrite_context(false).await;
    let profile = fixture.root.join("Profile.conf");
    let source = std::fs::read_to_string(&profile).unwrap();
    let capture = &ctx.http_capture;
    let url = "http://response.example.test/check";
    let next = b"HTTP/1.1 204 No Content\r\n\r\n";
    for (method, status) in [("GET", 200), ("HEAD", 200), ("GET", 304)] {
        let has_body = method == "GET" && status == 200;
        let id = capture
            .begin(crate::runtime::http_capture::HttpCaptureBegin {
                capture_session: None,
                connection_id: None,
                method: method.into(),
                url: url.into(),
                request_headers: Vec::new(),
                policy: None,
                process: None,
                client: None,
                modified: false,
            })
            .await
            .unwrap();
        let mut upstream =
            format!("HTTP/1.1 {status} Mock\r\nX-Step: original\r\nContent-Length: 8\r\n\r\n")
                .into_bytes();
        if has_body {
            upstream.extend_from_slice(b"original");
        }
        upstream.extend_from_slice(next);
        let mut remote = BufferedStream::new(Cursor::new(Vec::<u8>::new()), &upstream);
        let (client_stream, mut reader) = tokio::io::duplex(4096);
        let mut client = BufferedStream::new(client_stream, &[]);
        let outcome = with_exchange_scope(forward_http_response(
            &mut remote,
            &mut client,
            method,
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
        assert!(matches!(
            outcome,
            HttpResponseOutcome::Complete {
                downstream_keep_alive: true,
                origin_keep_alive: true,
            }
        ));
        drop(client);
        let mut output = String::new();
        reader.read_to_string(&mut output).await.unwrap();
        let expected_body = if has_body { "final" } else { "" };
        let expected_length = if has_body { "5" } else { "8" };
        assert!(output.contains("X-Step: second\r\n"));
        assert!(output.contains(&format!("Content-Length: {expected_length}\r\n")));
        assert!(output.ends_with(&format!("\r\n\r\n{expected_body}")));
        assert_eq!(remote.buffered, next);
        let record = capture.record(id).await.unwrap();
        assert!(record.error.is_none());
        assert!(record.modified, "{method} {status}");
        assert_eq!(record.status_code, Some(status));
        for (name, value) in [("X-Step", "second"), ("Content-Length", expected_length)] {
            assert!(
                record.response_headers.iter().any(|header| {
                    header.name.eq_ignore_ascii_case(name) && header.value == value
                })
            );
        }
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(record.response_body_base64.unwrap_or_default())
                .unwrap(),
            expected_body.as_bytes(),
        );
    }
    assert_eq!(std::fs::read_to_string(profile).unwrap(), source);
}

#[cfg(feature = "scripting")]
#[tokio::test]
async fn h2_origin_response_rewrites_preserve_bodyless_lengths_and_capture_final_output() {
    use base64::Engine as _;
    use http_body_util::Empty;
    use hyper_util::rt::TokioIo;

    let (fixture, ctx) = response_rewrite_context(true).await;
    let profile = fixture.root.join("Profile.conf");
    let original = std::fs::read_to_string(&profile).unwrap();
    let url = "http://response.example.test/check";
    for (method, status) in [("GET", 200), ("HEAD", 200), ("GET", 304)] {
        let has_body = method == "GET" && status == 200;
        let capture = &ctx.http_capture;
        let id = capture
            .begin(crate::runtime::http_capture::HttpCaptureBegin {
                capture_session: None,
                connection_id: None,
                method: method.into(),
                url: url.into(),
                request_headers: Vec::new(),
                policy: None,
                process: None,
                client: None,
                modified: false,
            })
            .await
            .unwrap();
        let (origin_io, mut origin_peer) = tokio::io::duplex(4096);
        let origin = tokio::spawn(async move {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(origin_peer.read_u8().await.unwrap());
            }
            assert!(request.starts_with(format!("{method} /check HTTP/1.1\r\n").as_bytes()));
            let head = format!(
                "HTTP/1.1 {status} Mock\r\nContent-Length: 8\r\nX-Step: original\r\nConnection: close\r\n\r\n"
            );
            origin_peer.write_all(head.as_bytes()).await.unwrap();
            if has_body {
                origin_peer.write_all(b"original").await.unwrap();
            }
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
                http::Request::builder()
                    .method(method)
                    .uri("/check")
                    .header("Host", "response.example.test")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        let server_ctx = Arc::clone(&ctx);
        let mut response = Some(response);
        let mut h2 = H2DuplexHarness::spawn_mitm(4096, move |request, mut respond| {
            let response = response.take().unwrap();
            let ctx = Arc::clone(&server_ctx);
            with_exchange_scope(async move {
                assert_eq!(request.method().as_str(), method);
                forward_mitm_h2_origin_response(
                    &ctx,
                    url,
                    method,
                    response,
                    &mut respond,
                    Some(id),
                )
                .await
                .unwrap();
            })
        })
        .await;
        let response = h2
            .send_empty(
                http::Request::builder()
                    .method(method)
                    .uri(url)
                    .body(())
                    .unwrap(),
            )
            .await;
        let expected_body = if has_body { "final-script" } else { "" };
        let expected_length = if has_body { "12" } else { "8" };
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(response.headers()["x-step"], "second");
        assert_eq!(response.headers().get("x-script").is_some(), has_body);
        assert_eq!(response.headers()["content-length"], expected_length);
        let mut body = response.into_body();
        let received = read_h2_body(&mut body).await;
        assert_eq!(received, expected_body.as_bytes());
        let record = capture.record(id).await.unwrap();
        assert!(record.error.is_none());
        assert!(record.modified, "{method} {status}");
        assert_eq!(record.status_code, Some(status));
        assert_eq!(record.response_headers.iter().any(|header| header.name.eq_ignore_ascii_case("x-script") && header.value == "yes"), has_body);
        for (name, value) in [("X-Step", "second"), ("Content-Length", expected_length)] {
            assert!(
                record.response_headers.iter().any(|header| {
                    header.name.eq_ignore_ascii_case(name) && header.value == value
                })
            );
        }
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(record.response_body_base64.unwrap_or_default())
                .unwrap(),
            expected_body.as_bytes(),
        );
        h2.finish().await;
        origin.await.unwrap();
    }
    assert_eq!(std::fs::read_to_string(profile).unwrap(), original);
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
    assert!(
        content_length.starts_with(
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: keep-alive\r\n\r\none"
        )
    );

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
fn incomplete_upgrade_requests_are_ordinary_requests() {
    for incomplete in ["Connection: Upgrade", "Upgrade: websocket"] {
        let headers = parse_request_headers(&["Host: origin.example.test", incomplete]).unwrap();
        assert!(!headers.upgrade_requested);
        assert!(headers.upgrade_protocols.is_empty());
        let head = build_origin_request_head(
            "POST",
            "/",
            "HTTP/1.1",
            "origin.example.test",
            80,
            &headers,
            true,
        );
        assert!(!head.to_ascii_lowercase().contains("upgrade"), "{head}");
    }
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
fn sniffed_request_heads_reach_the_engine_only_when_they_parse() {
    assert!(accepts_request_head(
        b"POST /upload HTTP/1.1\r\nHost: web.example.test\r\nContent-Length: 4\r\n\r\nbody"
    ));
    for rejected in [
        &b"POST /upload HTTP/1.1\r\nHost: web.example.test\r\n"[..],
        b"CONNECT web.example.test:80 HTTP/1.1\r\nHost: web.example.test:80\r\n\r\n",
        b"POST /upload HTTP/1.1\r\nHost: web.example.test\r\nExpect: custom\r\n\r\n",
        b"POST /upload HTTP/1.1\r\nHost: web.example.test\r\nX-Bad\r\n\r\n",
        b"POST /upload HTTP/1.1\r\nHost: \xff\r\n\r\n",
    ] {
        assert!(!accepts_request_head(rejected), "{rejected:?}");
    }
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
        false,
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
        ForwardResponseOptions::default(),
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
async fn forwarded_responses_flush_the_client_before_returning() {
    let delivered = Arc::new(std::sync::Mutex::new(Vec::new()));
    let flush_gated_client = || {
        BufferedStream::new(
            FlushGatedWriter {
                staged: Vec::new(),
                delivered: Arc::clone(&delivered),
            },
            &[],
        )
    };
    let take_delivered = || {
        std::mem::take(
            &mut *delivered
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    };

    let plain = parse_request_headers(&["Host: origin.example.test"]).unwrap();
    let mut remote = BufferedStream::new(
        Cursor::new(
            b"HTTP/1.1 103 Early Hints\r\n\r\n\
              HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
              3\r\none\r\n0\r\n\r\n"
                .to_vec(),
        ),
        &[],
    );
    let mut client = flush_gated_client();
    let outcome = forward_http_response(
        &mut remote,
        &mut client,
        "GET",
        "HTTP/1.1",
        &plain,
        ForwardResponseOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(outcome, HttpResponseOutcome::Complete { .. }));
    let downstream = take_delivered();
    assert!(downstream.starts_with(b"HTTP/1.1 103 Early Hints\r\n"));
    assert!(downstream.ends_with(b"3\r\none\r\n0\r\n\r\n"));

    let upgrade = parse_request_headers(&[
        "Host: origin.example.test",
        "Connection: Upgrade",
        "Upgrade: websocket",
    ])
    .unwrap();
    let mut remote = BufferedStream::new(
        Cursor::new(
            b"HTTP/1.1 101 Switching Protocols\r\n\
              Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
                .to_vec(),
        ),
        &[],
    );
    let mut client = flush_gated_client();
    let outcome = forward_http_response(
        &mut remote,
        &mut client,
        "GET",
        "HTTP/1.1",
        &upgrade,
        ForwardResponseOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(outcome, HttpResponseOutcome::Upgrade);
    assert!(take_delivered().starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
}

#[tokio::test]
async fn forwarded_request_bodies_flush_the_remote() {
    let delivered = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut remote = FlushGatedWriter {
        staged: Vec::new(),
        delivered: Arc::clone(&delivered),
    };
    let mut client = BufferedStream::new(Cursor::new(b"4\r\nbody\r\n0\r\n\r\n".to_vec()), &[]);
    let headers =
        parse_request_headers(&["Host: origin.example.test", "Transfer-Encoding: chunked"])
            .unwrap();

    write_or_forward_request_body(
        &mut client,
        &mut remote,
        &headers,
        headers.body,
        false,
        None,
        None,
    )
    .await
    .unwrap();

    assert_eq!(
        delivered
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_slice(),
        b"4\r\nbody\r\n0\r\n\r\n"
    );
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
                ForwardResponseOptions::default(),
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
async fn generated_error_response_reports_the_exact_captured_payload() {
    let mut wire = Vec::new();
    let response = write_error_response(
        &mut wire,
        502,
        "Bad Gateway",
        true,
        "example.test",
        "Proxy",
        "origin reset",
    )
    .await
    .unwrap();

    assert_eq!(response.status, 502);
    assert!(response.body.starts_with(b"<!DOCTYPE html>"));
    assert!(response.headers.iter().any(|header| {
        header.name.eq_ignore_ascii_case("content-length")
            && header.value == response.body.len().to_string()
    }));
    let wire = String::from_utf8(wire).unwrap();
    assert!(wire.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
    assert!(wire.ends_with(std::str::from_utf8(&response.body).unwrap()));
}

#[test]
fn connection_futures_reserve_no_room_for_large_optional_sessions() {
    use crate::runtime::test_harness::{future_size, unused};
    type Client = ActivityStream<spike_transport::MeteredStream<tokio::net::TcpStream>>;

    let handler = future_size(|| {
        handle_http::<Client>(unused(), unused(), unused(), unused(), unused(), unused())
    });
    assert!(handler < 4096, "HTTP handler takes {handler} bytes");
    let requests = future_size(|| {
        serve_http_requests::<Client>(unused(), unused(), unused(), unused(), unused(), unused())
    });
    assert!(requests < 64 * 1024, "HTTP requests take {requests} bytes");
}
