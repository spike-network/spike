use super::*;
use crate::runtime::inbound::{ActivityStream, ConnectionActivity};
use std::sync::atomic::{AtomicBool, Ordering};

mod completeness;

#[tokio::test]
async fn mapped_h2_head_preserves_representation_length_without_body() {
    for method in ["GET", "HEAD"] {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::Builder::new()
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            serve_mitm_h2_streams(&mut connection, move |request, mut respond| async move {
                let mapped = crate::runtime::http_inspect::map_local::MappedResponse {
                    status: 203,
                    headers: vec![("content-type".into(), "text/plain".into())],
                    body: b"mock-body".to_vec(),
                };
                send_h2_mapped(&mut respond, &mapped, request.method().as_str())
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
        let request = http::Request::builder()
            .method(method)
            .uri("https://mock.example.test/mapped")
            .body(())
            .unwrap();
        let (response, _) = sender.send_request(request, true).unwrap();
        let response = tokio::time::timeout(std::time::Duration::from_secs(5), response)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), 203);
        assert_eq!(response.headers()["content-length"], "9");
        let mut body = response.into_body();
        let mut received = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            received.extend_from_slice(&chunk);
            body.flow_control().release_capacity(chunk.len()).unwrap();
        }
        assert_eq!(
            received,
            if method == "HEAD" {
                &b""[..]
            } else {
                &b"mock-body"[..]
            }
        );
        drop(sender);
        driver.abort();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn h2_script_mock_sends_grpc_trailers() {
    for body in [Vec::new(), b"\0\0\0\0\0".to_vec()] {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let mock_body = body.clone();
        let server = tokio::spawn(async move {
            let mut connection = h2::server::Builder::new()
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            let mut mock_body = Some(mock_body);
            serve_mitm_h2_streams(&mut connection, move |_, mut respond| {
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
            .await
            .unwrap();
        });
        let (mut sender, connection) = h2::client::handshake(client_io).await.unwrap();
        let driver = AbortOnDrop(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let request = http::Request::post("https://mock.example.test/svc/Method")
            .body(())
            .unwrap();
        let (response, _) = sender.send_request(request, true).unwrap();
        let response = tokio::time::timeout(std::time::Duration::from_secs(5), response)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["content-type"], "application/grpc");
        let mut stream = response.into_body();
        let mut received = Vec::new();
        while let Some(chunk) = stream.data().await {
            let chunk = chunk.unwrap();
            received.extend_from_slice(&chunk);
            stream.flow_control().release_capacity(chunk.len()).unwrap();
        }
        assert_eq!(received, body);
        let trailers = stream.trailers().await.unwrap().expect("trailers");
        assert_eq!(trailers["grpc-status"], "12");
        assert_eq!(trailers["grpc-message"], "mock");
        drop(sender);
        drop(driver);
        server.await.unwrap();
    }
}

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
    let fast_response = tokio::time::timeout(std::time::Duration::from_millis(250), fast_response)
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
    let size = RESPONSE_REWRITE_BODY + 64 * 1024;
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

/// Accepts every write into a staging buffer and only delivers it on flush,
/// like a TLS stream whose socket would block.
struct FlushGatedWriter {
    staged: Vec<u8>,
    delivered: Arc<std::sync::Mutex<Vec<u8>>>,
}

impl AsyncWrite for FlushGatedWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.staged.extend_from_slice(buffer);
        std::task::Poll::Ready(Ok(buffer.len()))
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let staged = std::mem::take(&mut self.staged);
        self.delivered
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .extend_from_slice(&staged);
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.poll_flush(context)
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

struct ResponseRewriteFixture(std::path::PathBuf);

impl Drop for ResponseRewriteFixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

async fn response_rewrite_context(with_script: bool) -> (ResponseRewriteFixture, Arc<InboundCtx>) {
    use crate::runtime::snapshot::{RuntimeStores, load_snapshot};

    let fixture = ResponseRewriteFixture(std::env::temp_dir().join(format!(
        "spike-response-rewrite-{:032x}",
        rand::random::<u128>()
    )));
    let directories = crate::runtime::RuntimeDirectories {
        cache_dir: fixture.0.join("cache"),
        state_dir: fixture.0.join("state"),
        runtime_dir: fixture.0.join("run"),
    };
    directories.prepare().unwrap();
    let profile = fixture.0.join("Profile.conf");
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
        let script = fixture.0.join("Response.js");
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
    std::fs::write(&profile, &source).unwrap();
    let stores = RuntimeStores::open(&profile, &directories.state_dir).await;
    let snapshot = load_snapshot(
        &profile,
        Vec::new(),
        &stores,
        &directories,
        &Default::default(),
        None,
        &crate::runtime::listen::ListenerSecurityConfig::new(Default::default(), false),
        None,
        false,
        None,
        &crate::runtime::stats::RuntimeMetrics::new(),
        false,
    )
    .await
    .unwrap();
    let capture = Arc::new(crate::runtime::http_capture::HttpCaptureStore::new(
        fixture.0.join("capture"),
    ));
    capture
        .configure(crate::runtime::ControlHttpCaptureSettings {
            enabled: true,
            capture_bodies: true,
            ..Default::default()
        })
        .await
        .unwrap();
    let ctx = Arc::new(InboundCtx {
        router: Arc::clone(&snapshot.router),
        general: Arc::clone(&snapshot.general),
        dns: Arc::clone(&snapshot.dns),
        geoip: Arc::clone(&snapshot.geoip),
        proxy_auth: None,
        in_port: 0,
        activity: ConnectionActivity::channel().0,
        udp_session_idle_timeout: std::time::Duration::from_secs(60),
        http_inspect: Arc::clone(&snapshot.http_inspect),
        http_capture: Arc::clone(&capture),
        process: Default::default(),
    });
    (fixture, ctx)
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
    let profile = fixture.0.join("Profile.conf");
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
    let profile = fixture.0.join("Profile.conf");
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
        let (client_io, server_io) = tokio::io::duplex(4096);
        let server_ctx = Arc::clone(&ctx);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::Builder::new()
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            let mut response = Some(response);
            serve_mitm_h2_streams(&mut connection, move |request, mut respond| {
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
            .await
            .unwrap();
        });
        let (mut sender, connection) = h2::client::handshake(client_io).await.unwrap();
        let driver = AbortOnDrop(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let (response, _) = sender
            .send_request(
                http::Request::builder()
                    .method(method)
                    .uri(url)
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        let response = tokio::time::timeout(std::time::Duration::from_secs(5), response)
            .await
            .unwrap()
            .unwrap();
        let expected_body = if has_body { "final-script" } else { "" };
        let expected_length = if has_body { "12" } else { "8" };
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(response.headers()["x-step"], "second");
        assert_eq!(response.headers().get("x-script").is_some(), has_body);
        assert_eq!(response.headers()["content-length"], expected_length);
        let mut body = response.into_body();
        let mut received = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap_or_else(|error| panic!("{method} {status}: {error}"));
            received.extend_from_slice(&chunk);
            body.flow_control().release_capacity(chunk.len()).unwrap();
        }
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
        drop(sender);
        drop(driver);
        server.await.unwrap();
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
async fn relay_error_reclaims_the_peer_after_its_in_flight_poll_returns() {
    let started = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let dropped = Arc::new(AtomicBool::new(false));
    let failing = RelayTestStream::fail_after_peer_starts(Arc::clone(&started));
    let blocking = RelayTestStream::blocking(
        Arc::clone(&started),
        Arc::clone(&release),
        Arc::clone(&dropped),
    );
    let releaser = {
        let started = Arc::clone(&started);
        let release = Arc::clone(&release);
        std::thread::spawn(move || {
            while !started.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            std::thread::sleep(std::time::Duration::from_millis(40));
            release.store(true, Ordering::Release);
        })
    };

    let result =
        tokio::time::timeout(std::time::Duration::from_secs(5), relay(failing, blocking)).await;
    release.store(true, Ordering::Release);
    releaser.join().unwrap();
    let error = result
        .expect("relay should finish once the in-flight peer poll returns")
        .unwrap_err();
    assert!(format!("{error:#}").contains("relay client->remote I/O failed"));
    assert!(format!("{error:#}").contains("synthetic coordinated read failure"));
    assert!(
        dropped.load(Ordering::SeqCst),
        "the aborted peer must be dropped before the relay result is reported"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_reclaims_pending_peers_before_returning_on_a_multi_thread_runtime() {
    for _ in 0..64 {
        let dropped = Arc::new(AtomicBool::new(false));
        let pending = RelayTestStream::pending(Arc::clone(&dropped));
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            relay(FailingStream, pending),
        )
        .await
        .expect("relay should not wait for the pending peer task")
        .unwrap_err();
        assert!(format!("{error:#}").contains("relay client->remote I/O failed"));
        assert!(dropped.load(Ordering::SeqCst));

        let dropped = Arc::new(AtomicBool::new(false));
        let pending = RelayTestStream::pending(Arc::clone(&dropped));
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            relay(pending, FailingStream),
        )
        .await
        .expect("relay should not wait for the pending peer task")
        .unwrap_err();
        assert!(format!("{error:#}").contains("relay remote->client I/O failed"));
        assert!(dropped.load(Ordering::SeqCst));
    }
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

#[tokio::test]
async fn relay_flushes_buffered_writes_while_reader_waits() {
    let (mut client, mut client_side) = tokio::io::duplex(1024);
    let delivered = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut remote = FlushGatedWriter {
        staged: Vec::new(),
        delivered: Arc::clone(&delivered),
    };
    let copy = tokio::spawn(async move { copy_then_shutdown(&mut client_side, &mut remote).await });

    // The client sends a request and then waits for the response without
    // closing, so no later chunk or shutdown can push the staged bytes out.
    client.write_all(b"request").await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        loop {
            let complete = delivered
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_slice()
                == b"request";
            if complete {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("staged bytes should be flushed while the reader waits");

    drop(client);
    copy.await.unwrap().unwrap();
}

#[test]
fn relay_accepts_snell_eof_after_client_closes() {
    let remote_to_client = Ok(Err(std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        crate::runtime::outbound::snell::ReplyError::Closed,
    )));

    finish_relay_task("remote->client", remote_to_client, true).unwrap();
}

#[test]
fn relay_accepts_tls_close_without_close_notify() {
    let remote_to_client = Ok(Err(std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        "peer closed connection without sending TLS close_notify: \
             https://docs.rs/rustls/latest/rustls/manual/_03_howto/index.html#unexpected-eof",
    )));

    finish_relay_task("remote->client", remote_to_client, true).unwrap();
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
    let remote_to_client = Ok(Err(std::io::Error::other(
        crate::runtime::outbound::snell::ReplyError::Rejected,
    )));

    finish_relay_task("remote->client", remote_to_client, true).unwrap();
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
    let (client_io, server_io) = tokio::io::duplex(4096);
    let server_ctx = Arc::clone(&ctx);
    let server = tokio::spawn(async move {
        let mut connection = h2::server::Builder::new()
            .handshake::<_, Bytes>(server_io)
            .await
            .unwrap();
        let mut response = Some(response);
        serve_mitm_h2_streams(&mut connection, move |_, mut respond| {
            let response = response.take().unwrap();
            let ctx = Arc::clone(&server_ctx);
            async move {
                forward_mitm_h2_origin_response(&ctx, url, "GET", response, &mut respond, None)
                    .await
                    .unwrap();
            }
        })
        .await
        .unwrap();
    });
    let (mut sender, connection) = h2::client::handshake(client_io).await.unwrap();
    let driver = AbortOnDrop(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let (response, _) = sender
        .send_request(http::Request::get(url).body(()).unwrap(), true)
        .unwrap();
    let response = tokio::time::timeout(std::time::Duration::from_secs(5), response)
        .await
        .unwrap()
        .unwrap();
    assert!(response.headers().get("content-encoding").is_none());
    assert_eq!(response.headers()["content-length"], "5");
    let mut body = response.into_body();
    let mut received = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        received.extend_from_slice(&chunk);
        body.flow_control().release_capacity(chunk.len()).unwrap();
    }
    assert_eq!(received, b"final");
    // Buffering the body for the rewrite keeps the origin's trailers.
    let trailers = body.trailers().await.unwrap().unwrap();
    assert_eq!(trailers["x-mock-trailer"], "yes");
    drop(sender);
    drop(driver);
    server.await.unwrap();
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
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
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
    });
    let (mut sender, connection) = h2::client::handshake(client_io).await.unwrap();
    let driver = AbortOnDrop(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let (response, mut stream) = sender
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
    let (body, _server_driver) = server.await.unwrap();
    assert_eq!(body, &b"original-tail"[..]);
    drop(sender);
    drop(driver);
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

#[tokio::test]
async fn retired_engine_closes_idle_keep_alive_client_connections() {
    use crate::runtime::snapshot::{RuntimeStores, load_snapshot};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let fixture = ResponseRewriteFixture(std::env::temp_dir().join(format!(
        "spike-retired-keep-alive-{:032x}",
        rand::random::<u128>()
    )));
    let directories = crate::runtime::RuntimeDirectories {
        cache_dir: fixture.0.join("cache"),
        state_dir: fixture.0.join("state"),
        runtime_dir: fixture.0.join("run"),
    };
    directories.prepare().unwrap();
    let profile = fixture.0.join("Profile.conf");
    std::fs::write(
        &profile,
        "[General]\ndns-server=192.0.2.53\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let stores = RuntimeStores::open(&profile, &directories.state_dir).await;
    let snapshot = load_snapshot(
        &profile,
        Vec::new(),
        &stores,
        &directories,
        &Default::default(),
        None,
        &crate::runtime::listen::ListenerSecurityConfig::new(Default::default(), false),
        None,
        false,
        None,
        &crate::runtime::stats::RuntimeMetrics::new(),
        false,
    )
    .await
    .unwrap();
    let ctx = InboundCtx {
        router: Arc::clone(&snapshot.router),
        general: Arc::clone(&snapshot.general),
        dns: Arc::clone(&snapshot.dns),
        geoip: Arc::clone(&snapshot.geoip),
        proxy_auth: None,
        in_port: 0,
        activity: ConnectionActivity::channel().0,
        udp_session_idle_timeout: std::time::Duration::from_secs(60),
        http_inspect: Arc::clone(&snapshot.http_inspect),
        http_capture: Arc::new(crate::runtime::http_capture::HttpCaptureStore::new(
            fixture.0.join("capture"),
        )),
        process: Default::default(),
    };
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = origin.local_addr().unwrap();
    let origin = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let mut request = vec![0; 1024];
        let _ = stream.read(&mut request).await.unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        stream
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
    client
        .write_all(format!("GET http://{address}/ HTTP/1.1\r\nHost: {address}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut response = vec![0; 1024];
    let read = client.read(&mut response).await.unwrap();
    assert!(response[..read].starts_with(b"HTTP/1.1 200 OK"));
    assert!(response[..read].ends_with(b"ok"));
    let _origin = origin.await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(!handler.is_finished(), "keep-alive client was closed early");

    snapshot.engine.retire();

    tokio::time::timeout(std::time::Duration::from_secs(2), handler)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(client.read(&mut response).await.unwrap(), 0);
}

#[tokio::test]
async fn inspected_http_dial_failure_returns_error_page() {
    use crate::runtime::snapshot::{RuntimeStores, load_snapshot};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let fixture = ResponseRewriteFixture(std::env::temp_dir().join(format!(
        "spike-inspect-dial-failure-{:032x}",
        rand::random::<u128>()
    )));
    let directories = crate::runtime::RuntimeDirectories {
        cache_dir: fixture.0.join("cache"),
        state_dir: fixture.0.join("state"),
        runtime_dir: fixture.0.join("run"),
    };
    directories.prepare().unwrap();
    let profile = fixture.0.join("Profile.conf");
    std::fs::write(
        &profile,
        "[General]\ndns-server=192.0.2.53\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let stores = RuntimeStores::open(&profile, &directories.state_dir).await;
    let snapshot = load_snapshot(
        &profile,
        Vec::new(),
        &stores,
        &directories,
        &Default::default(),
        None,
        &crate::runtime::listen::ListenerSecurityConfig::new(Default::default(), false),
        None,
        false,
        None,
        &crate::runtime::stats::RuntimeMetrics::new(),
        false,
    )
    .await
    .unwrap();
    let ctx = InboundCtx {
        router: Arc::clone(&snapshot.router),
        general: Arc::clone(&snapshot.general),
        dns: Arc::clone(&snapshot.dns),
        geoip: Arc::clone(&snapshot.geoip),
        proxy_auth: None,
        in_port: 0,
        activity: ConnectionActivity::channel().0,
        udp_session_idle_timeout: std::time::Duration::from_secs(60),
        http_inspect: Arc::clone(&snapshot.http_inspect),
        http_capture: Arc::new(crate::runtime::http_capture::HttpCaptureStore::new(
            fixture.0.join("capture"),
        )),
        process: Default::default(),
    };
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
async fn inspect_session_redials_after_a_body_sent_with_a_304() {
    use crate::runtime::snapshot::{RuntimeStores, load_snapshot};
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

    let fixture = ResponseRewriteFixture(std::env::temp_dir().join(format!(
        "spike-inspect-304-body-{:032x}",
        rand::random::<u128>()
    )));
    let directories = crate::runtime::RuntimeDirectories {
        cache_dir: fixture.0.join("cache"),
        state_dir: fixture.0.join("state"),
        runtime_dir: fixture.0.join("run"),
    };
    directories.prepare().unwrap();
    let profile = fixture.0.join("Profile.conf");
    std::fs::write(
        &profile,
        "[General]\ndns-server=192.0.2.53\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let stores = RuntimeStores::open(&profile, &directories.state_dir).await;
    let snapshot = load_snapshot(
        &profile,
        Vec::new(),
        &stores,
        &directories,
        &Default::default(),
        None,
        &crate::runtime::listen::ListenerSecurityConfig::new(Default::default(), false),
        None,
        false,
        None,
        &crate::runtime::stats::RuntimeMetrics::new(),
        false,
    )
    .await
    .unwrap();
    let ctx = InboundCtx {
        router: Arc::clone(&snapshot.router),
        general: Arc::clone(&snapshot.general),
        dns: Arc::clone(&snapshot.dns),
        geoip: Arc::clone(&snapshot.geoip),
        proxy_auth: None,
        in_port: 0,
        activity: ConnectionActivity::channel().0,
        udp_session_idle_timeout: std::time::Duration::from_secs(60),
        http_inspect: Arc::clone(&snapshot.http_inspect),
        http_capture: Arc::new(crate::runtime::http_capture::HttpCaptureStore::new(
            fixture.0.join("capture"),
        )),
        process: Default::default(),
    };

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
        // Let the stray body reach the kept-alive origin connection.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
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
    use crate::runtime::snapshot::{RuntimeStores, load_snapshot};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let fixture = ResponseRewriteFixture(std::env::temp_dir().join(format!(
        "spike-inspect-http-rules-{:032x}",
        rand::random::<u128>()
    )));
    let directories = crate::runtime::RuntimeDirectories {
        cache_dir: fixture.0.join("cache"),
        state_dir: fixture.0.join("state"),
        runtime_dir: fixture.0.join("run"),
    };
    directories.prepare().unwrap();
    let profile = fixture.0.join("Profile.conf");
    std::fs::write(
        &profile,
        "[General]\ndns-server=192.0.2.53\n[Rule]\n\
         URL-REGEX,^https://web\\.example\\.test/url-only,REJECT-DICT\n\
         USER-AGENT,MockAgent*,REJECT-ARRAY\n\
         FINAL,REJECT-TINYGIF\n",
    )
    .unwrap();
    let stores = RuntimeStores::open(&profile, &directories.state_dir).await;
    let snapshot = load_snapshot(
        &profile,
        Vec::new(),
        &stores,
        &directories,
        &Default::default(),
        None,
        &crate::runtime::listen::ListenerSecurityConfig::new(Default::default(), false),
        None,
        false,
        None,
        &crate::runtime::stats::RuntimeMetrics::new(),
        false,
    )
    .await
    .unwrap();
    let ctx = InboundCtx {
        router: Arc::clone(&snapshot.router),
        general: Arc::clone(&snapshot.general),
        dns: Arc::clone(&snapshot.dns),
        geoip: Arc::clone(&snapshot.geoip),
        proxy_auth: None,
        in_port: 0,
        activity: ConnectionActivity::channel().0,
        udp_session_idle_timeout: std::time::Duration::from_secs(60),
        http_inspect: Arc::clone(&snapshot.http_inspect),
        http_capture: Arc::new(crate::runtime::http_capture::HttpCaptureStore::new(
            fixture.0.join("capture"),
        )),
        process: Default::default(),
    };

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
    use crate::runtime::snapshot::{RuntimeStores, load_snapshot};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let fixture = ResponseRewriteFixture(std::env::temp_dir().join(format!(
        "spike-capture-modified-{:032x}",
        rand::random::<u128>()
    )));
    let directories = crate::runtime::RuntimeDirectories {
        cache_dir: fixture.0.join("cache"),
        state_dir: fixture.0.join("state"),
        runtime_dir: fixture.0.join("run"),
    };
    directories.prepare().unwrap();
    let profile = fixture.0.join("Profile.conf");
    std::fs::write(fixture.0.join("mock.txt"), "mock").unwrap();
    std::fs::write(
        &profile,
        "[General]\ndns-server=192.0.2.53\n\
         [Header Rewrite]\n\
         http-request ^http://127.0.0.1:19483/edited header-add X-Mock yes\n\
         [Map Local]\n\
         ^http://127.0.0.1:19483/mapped data=mock.txt\n\
         [Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let stores = RuntimeStores::open(&profile, &directories.state_dir).await;
    let snapshot = load_snapshot(
        &profile,
        Vec::new(),
        &stores,
        &directories,
        &Default::default(),
        None,
        &crate::runtime::listen::ListenerSecurityConfig::new(Default::default(), false),
        None,
        false,
        None,
        &crate::runtime::stats::RuntimeMetrics::new(),
        false,
    )
    .await
    .unwrap();
    let capture = Arc::new(crate::runtime::http_capture::HttpCaptureStore::new(
        fixture.0.join("capture"),
    ));
    capture
        .configure(crate::runtime::ControlHttpCaptureSettings {
            enabled: true,
            ..Default::default()
        })
        .await
        .unwrap();
    let ctx = InboundCtx {
        router: Arc::clone(&snapshot.router),
        general: Arc::clone(&snapshot.general),
        dns: Arc::clone(&snapshot.dns),
        geoip: Arc::clone(&snapshot.geoip),
        proxy_auth: None,
        in_port: 0,
        activity: ConnectionActivity::channel().0,
        udp_session_idle_timeout: std::time::Duration::from_secs(60),
        http_inspect: Arc::clone(&snapshot.http_inspect),
        http_capture: Arc::clone(&capture),
        process: Default::default(),
    };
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
    use crate::runtime::snapshot::{RuntimeStores, load_snapshot};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let fixture = ResponseRewriteFixture(std::env::temp_dir().join(format!(
        "spike-connect-protocol-{:032x}",
        rand::random::<u128>()
    )));
    let directories = crate::runtime::RuntimeDirectories {
        cache_dir: fixture.0.join("cache"),
        state_dir: fixture.0.join("state"),
        runtime_dir: fixture.0.join("run"),
    };
    directories.prepare().unwrap();
    let profile = fixture.0.join("Profile.conf");
    std::fs::write(
        &profile,
        "[General]\ndns-server=192.0.2.53\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let stores = RuntimeStores::open(&profile, &directories.state_dir).await;
    let snapshot = load_snapshot(
        &profile,
        Vec::new(),
        &stores,
        &directories,
        &Default::default(),
        None,
        &crate::runtime::listen::ListenerSecurityConfig::new(Default::default(), false),
        None,
        false,
        None,
        &crate::runtime::stats::RuntimeMetrics::new(),
        false,
    )
    .await
    .unwrap();
    let ctx = InboundCtx {
        router: Arc::clone(&snapshot.router),
        general: Arc::clone(&snapshot.general),
        dns: Arc::clone(&snapshot.dns),
        geoip: Arc::clone(&snapshot.geoip),
        proxy_auth: None,
        in_port: 0,
        activity: ConnectionActivity::channel().0,
        udp_session_idle_timeout: std::time::Duration::from_secs(60),
        http_inspect: Arc::clone(&snapshot.http_inspect),
        http_capture: Arc::new(crate::runtime::http_capture::HttpCaptureStore::new(
            fixture.0.join("capture"),
        )),
        process: Default::default(),
    };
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
    let mut live = Vec::new();
    for _ in 0..100 {
        live = conn_log.snapshot().await.1;
        if live[0].protocol.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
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
