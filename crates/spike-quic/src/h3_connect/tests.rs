use super::*;
use http::{Method, Response, StatusCode};
use quinn::crypto::rustls::QuicServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type TestH3ServerConn = h3::server::Connection<h3_quinn::Connection, Bytes>;
type TestH3RequestStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

fn test_endpoint_with_transport(transport: Option<quinn::TransportConfig>) -> quinn::Endpoint {
    let certified = rcgen::generate_simple_self_signed(vec!["proxy.example.test".into()]).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certified.cert.der().clone()],
            rustls_pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der())
                .into(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut server =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
    if let Some(transport) = transport {
        server.transport_config(Arc::new(transport));
    }
    quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap()
}

fn test_endpoint() -> quinn::Endpoint {
    test_endpoint_with_transport(None)
}

fn test_config(port: u16) -> H3ConnectConfig {
    H3ConnectConfig {
        server: "127.0.0.1".into(),
        port,
        username: None,
        password: None,
        sni: Some("proxy.example.test".into()),
        skip_cert_verify: true,
        server_cert_fingerprint_sha256: None,
        client_identity: None,
        server_cert_verify_name: None,
        headers: None,
        max_streams: 2,
        alpn: Vec::new(),
        port_hopping: None,
        client_random: None,
    }
}

impl H3ConnectConfig {
    fn with_server(mut self, server: &str) -> Self {
        self.server = server.into();
        self
    }

    fn with_auth(mut self, username: &str, password: &str) -> Self {
        self.username = Some(username.into());
        self.password = Some(password.into());
        self
    }

    fn with_headers(mut self, headers: &str) -> Self {
        self.headers = Some(headers.into());
        self
    }

    fn with_max_streams(mut self, max_streams: usize) -> Self {
        self.max_streams = max_streams;
        self
    }

    fn without_sni(mut self) -> Self {
        self.sni = None;
        self
    }
}

async fn with_timeout<F: Future>(secs: u64, msg: &str, fut: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(secs), fut)
        .await
        .expect(msg)
}

fn spawn_h3_server_with<F, Fut, T>(
    endpoint: quinn::Endpoint,
    handler: F,
) -> (u16, tokio::task::JoinHandle<T>)
where
    F: FnOnce(quinn::Endpoint) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let port = endpoint.local_addr().unwrap().port();
    let handle = tokio::spawn(handler(endpoint));
    (port, handle)
}

fn spawn_h3_server<F, Fut, T>(handler: F) -> (u16, tokio::task::JoinHandle<T>)
where
    F: FnOnce(quinn::Endpoint) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    spawn_h3_server_with(test_endpoint(), handler)
}

async fn accept_h3_connection(endpoint: &quinn::Endpoint) -> (quinn::Connection, TestH3ServerConn) {
    let connection = endpoint
        .accept()
        .await
        .expect("client did not connect")
        .await
        .expect("QUIC handshake failed");
    let guard = connection.clone();
    let h3 = h3::server::Connection::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    (guard, h3)
}

async fn accept_h3_connection_with(
    endpoint: &quinn::Endpoint,
    extended_connect: bool,
    datagram: bool,
) -> (quinn::Connection, TestH3ServerConn) {
    let connection = endpoint
        .accept()
        .await
        .expect("client did not connect")
        .await
        .expect("QUIC handshake failed");
    let guard = connection.clone();
    let mut builder = h3::server::builder();
    builder
        .enable_extended_connect(extended_connect)
        .enable_datagram(datagram);
    let h3 = builder
        .build(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    (guard, h3)
}

async fn accept_h3_request(
    h3: &mut TestH3ServerConn,
    expect_msg: &str,
) -> (http::Request<()>, TestH3RequestStream) {
    let resolver = h3.accept().await.unwrap().expect(expect_msg);
    resolver.resolve_request().await.unwrap()
}

async fn send_ok(stream: &mut TestH3RequestStream) {
    stream
        .send_response(Response::builder().status(StatusCode::OK).body(()).unwrap())
        .await
        .unwrap();
}

async fn read_h3_stream_data(stream: &mut TestH3RequestStream) -> Vec<u8> {
    let mut received = Vec::new();
    while let Some(mut data) = stream.recv_data().await.unwrap() {
        while data.has_remaining() {
            let chunk = data.chunk();
            received.extend_from_slice(chunk);
            let length = chunk.len();
            data.advance(length);
        }
    }
    received
}

async fn echo_h3_stream(stream: &mut TestH3RequestStream) {
    let received = read_h3_stream_data(stream).await;
    stream.send_data(Bytes::from(received)).await.unwrap();
    stream.finish().await.unwrap();
}

async fn connect_test_session(config: &H3ConnectConfig) -> Arc<H3Session> {
    Arc::new(
        H3Session::connect_with(
            config,
            DialOptions::default(),
            None,
            false,
            test_telemetry(),
            &test_resolver(),
        )
        .await
        .unwrap(),
    )
}

#[tokio::test]
async fn buffered_writer_accepts_multiple_frames_before_the_consumer_runs() {
    let (tx, mut rx) = mpsc::channel(2);
    let mut writer = PollSender::new(tx);

    let first = std::future::poll_fn(|cx| poll_buffered_write(&mut writer, cx, b"first"))
        .await
        .unwrap();
    let second = std::future::poll_fn(|cx| poll_buffered_write(&mut writer, cx, b"second"))
        .await
        .unwrap();

    assert_eq!(first, 5);
    assert_eq!(second, 6);
    match rx.recv().await.unwrap() {
        WriteMessage::Data(data) => assert_eq!(data, b"first".as_slice()),
        _ => panic!("expected first buffered DATA frame"),
    }
    match rx.recv().await.unwrap() {
        WriteMessage::Data(data) => assert_eq!(data, b"second".as_slice()),
        _ => panic!("expected second buffered DATA frame"),
    }
}

#[tokio::test]
async fn reuses_one_h3_session_and_relays_connect_streams() {
    with_timeout(8, "HTTP/3 CONNECT reuse test timed out", async {
        let (port, server) = spawn_h3_server(|endpoint| async move {
            let (connection_guard, mut h3) = accept_h3_connection(&endpoint).await;
            for expected in [b"first".as_slice(), b"second".as_slice()] {
                let (request, mut stream) =
                    accept_h3_request(&mut h3, "missing CONNECT request").await;
                assert_eq!(request.method(), Method::CONNECT);
                assert_eq!(
                    request.uri().authority().unwrap(),
                    "target.example.test:443"
                );
                assert_eq!(
                    request.headers()[http::header::USER_AGENT],
                    "spike trust-tunnel"
                );
                assert_eq!(request.headers()["x-spike-test"], "reusable");
                assert_eq!(
                    request.headers()[http::header::PROXY_AUTHORIZATION],
                    "Basic bW9jay11c2VyOm1vY2stcGFzcw=="
                );
                send_ok(&mut stream).await;
                let received = read_h3_stream_data(&mut stream).await;
                assert_eq!(received, expected);
                stream.send_data(Bytes::from(received)).await.unwrap();
                stream.finish().await.unwrap();
            }
            (endpoint, connection_guard, h3)
        });

        let config = test_config(port)
            .with_auth("mock-user", "mock-pass")
            .with_headers("X-Spike-Test: reusable");
        for payload in [b"first".as_slice(), b"second".as_slice()] {
            let request =
                tcp_connect_request("target.example.test", 443, Some("spike trust-tunnel"))
                    .unwrap();
            let mut stream =
                open_stream(&config, "h3-connect-test", request, DialOptions::default())
                    .await
                    .unwrap();
            stream.write_all(payload).await.unwrap();
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            stream.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, payload);
        }
        server.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn removing_session_closes_transport_with_concurrent_owner() {
    with_timeout(8, "HTTP/3 retirement test timed out", async {
        let (connected_tx, connected_rx) = oneshot::channel();
        let (port, server) = spawn_h3_server(|endpoint| async move {
            let (connection_guard, _h3) = accept_h3_connection(&endpoint).await;
            connected_tx.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(2), connection_guard.closed())
                .await
                .expect("retired HTTP/3 transport stayed open");
        });

        let config = test_config(port);
        let session = connect_test_session(&config).await;
        connected_rx.await.unwrap();

        let concurrent_owner = Arc::clone(&session);
        let pool = H3SessionPool::new(test_telemetry(), test_resolver());
        pool.sessions.lock().await.push_back(session);
        pool.remove(&concurrent_owner).await;

        server.await.unwrap();
        drop(concurrent_owner);
    })
    .await;
}

#[tokio::test]
async fn invalidating_transport_generation_retires_pooled_siblings() {
    with_timeout(8, "HTTP/3 generation invalidation test timed out", async {
        let (ready_tx, ready_rx) = oneshot::channel();
        let (port, server) = spawn_h3_server(|endpoint| async move {
            let mut connections = Vec::new();
            let mut h3_connections = Vec::new();
            for _ in 0..2 {
                let (connection, h3) = accept_h3_connection(&endpoint).await;
                connections.push(connection);
                h3_connections.push(h3);
            }
            ready_tx.send(()).unwrap();
            for connection in &connections {
                tokio::time::timeout(Duration::from_secs(2), connection.closed())
                    .await
                    .expect("invalidated HTTP/3 sibling stayed open");
            }
            (endpoint, h3_connections)
        });

        let config = test_config(port);
        let first = connect_test_session(&config).await;
        let second = connect_test_session(&config).await;
        ready_rx.await.unwrap();

        let pool = H3SessionPool::new(test_telemetry(), test_resolver());
        pool.sessions
            .lock()
            .await
            .extend([Arc::clone(&first), Arc::clone(&second)]);
        pool.invalidate_transport_generation(&first).await;

        assert_eq!(pool.generation.load(Ordering::Acquire), 1);
        assert!(pool.sessions.lock().await.is_empty());
        assert!(!first.alive());
        assert!(!second.alive());
        server.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn retires_surplus_sessions_after_idle_grace() {
    with_timeout(8, "HTTP/3 surplus retirement test timed out", async {
        let (ready_tx, ready_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let (port, server) = spawn_h3_server(|endpoint| async move {
            let mut connections = Vec::new();
            let mut h3_connections = Vec::new();
            for _ in 0..2 {
                let (connection, h3) = accept_h3_connection(&endpoint).await;
                connections.push(connection);
                h3_connections.push(h3);
            }
            ready_tx.send(()).unwrap();
            release_rx.await.unwrap();
            (endpoint, connections, h3_connections)
        });

        let config = test_config(port);
        let first = connect_test_session(&config).await;
        let second = connect_test_session(&config).await;
        ready_rx.await.unwrap();

        let pool = Arc::new(H3SessionPool::new(test_telemetry(), test_resolver()));
        pool.sessions
            .lock()
            .await
            .extend([Arc::clone(&first), Arc::clone(&second)]);
        let first_lease = H3SessionLease::acquire(Arc::clone(&first), pool.reaper()).unwrap();
        let second_lease = H3SessionLease::acquire(Arc::clone(&second), pool.reaper()).unwrap();
        drop(second_lease);

        tokio::time::timeout(Duration::from_secs(2), second.connection.closed())
            .await
            .expect("surplus idle HTTP/3 session stayed open");
        // The reaper closes the surplus session while it holds the pool lock,
        // so the lock is next free once the pool has dropped it.
        assert_eq!(pool.sessions.lock().await.len(), 1);
        assert!(first.alive());
        assert!(!second.alive());
        drop(first_lease);

        for session in pool.sessions.lock().await.drain(..) {
            session.retire("test cleanup");
        }
        release_tx.send(()).unwrap();
        server.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn rebuilds_h3_session_after_request_transport_failure() {
    with_timeout(
        8,
        "HTTP/3 request transport recovery test timed out",
        async {
            let (port, server) = spawn_h3_server(|endpoint| async move {
                let (first_guard, mut first_h3) = accept_h3_connection(&endpoint).await;
                let _ = accept_h3_request(&mut first_h3, "missing first CONNECT request").await;
                first_guard.close(0_u32.into(), b"replace transport");
                drop(first_h3);

                let (second_guard, mut second_h3) = accept_h3_connection(&endpoint).await;
                let (request, mut stream) =
                    accept_h3_request(&mut second_h3, "missing replacement CONNECT request").await;
                assert_eq!(request.method(), Method::CONNECT);
                send_ok(&mut stream).await;
                echo_h3_stream(&mut stream).await;
                (endpoint, second_guard, second_h3)
            });

            let config = test_config(port).with_max_streams(1);
            let request = tcp_connect_request("target.example.test", 443, None).unwrap();
            let mut stream = open_stream(
                &config,
                "h3-request-transport-rebuild-test",
                request,
                DialOptions::default(),
            )
            .await
            .unwrap();
            stream.write_all(b"replacement").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            stream.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, b"replacement");
            server.await.unwrap();
        },
    )
    .await;
}

#[tokio::test]
async fn stream_flush_reports_transport_shutdown() {
    with_timeout(8, "HTTP/3 CONNECT flush failure test timed out", async {
        let (close_tx, close_rx) = oneshot::channel();
        let (port, server) = spawn_h3_server(|endpoint| async move {
            let (connection_guard, mut h3) = accept_h3_connection(&endpoint).await;
            let (_, mut stream) = accept_h3_request(&mut h3, "missing CONNECT request").await;
            send_ok(&mut stream).await;
            close_rx.await.unwrap();
            connection_guard.close(0_u32.into(), b"close before DATA");
            (endpoint, connection_guard, h3, stream)
        });

        let config = test_config(port).with_max_streams(1);
        let request = tcp_connect_request("target.example.test", 443, None).unwrap();
        let mut stream = open_stream(
            &config,
            "h3-stream-write-failure-test",
            request,
            DialOptions::default(),
        )
        .await
        .unwrap();
        close_tx.send(()).unwrap();
        // The read side reports the peer's close once it has arrived.
        let mut probe = [0u8; 1];
        let observed = stream.read(&mut probe).await;
        assert!(
            matches!(observed, Err(_) | Ok(0)),
            "read after transport close returned {observed:?}"
        );
        let error = match stream.write_all(b"must fail").await {
            Ok(()) => stream.flush().await.unwrap_err(),
            Err(error) => error,
        };
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::Other
            ),
            "unexpected write error: {error}"
        );
        server.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn pooled_request_timeout_preserves_established_streams() {
    with_timeout(8, "pooled HTTP/3 timeout isolation test timed out", async {
        let (port, server) = spawn_h3_server(|endpoint| async move {
            let (first_guard, mut first_h3) = accept_h3_connection(&endpoint).await;
            let (_, mut established) =
                accept_h3_request(&mut first_h3, "missing established CONNECT request").await;
            send_ok(&mut established).await;
            let established_task = tokio::spawn(async move {
                echo_h3_stream(&mut established).await;
            });

            let (_, mut slow) =
                accept_h3_request(&mut first_h3, "missing slow CONNECT request").await;
            // Hold the response until the client gives up and ends the request.
            let _ = slow.recv_data().await;
            drop(slow);

            let (replacement_guard, mut replacement_h3) = accept_h3_connection(&endpoint).await;
            let (_, mut replacement_stream) =
                accept_h3_request(&mut replacement_h3, "missing replacement CONNECT request").await;
            send_ok(&mut replacement_stream).await;

            established_task.await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), first_guard.closed())
                .await
                .expect("retired HTTP/3 session stayed open after its last stream");
            (
                endpoint,
                first_guard,
                first_h3,
                replacement_guard,
                replacement_h3,
            )
        });

        let config = test_config(port);
        let mut established = open_stream(
            &config,
            "h3-pooled-timeout-preserves-streams-test",
            tcp_connect_request("established.example.test", 443, None).unwrap(),
            DialOptions::default(),
        )
        .await
        .unwrap();
        let replacement_config = config.clone();
        let replacement = tokio::spawn(async move {
            open_stream(
                &replacement_config,
                "h3-pooled-timeout-preserves-streams-test",
                tcp_connect_request("slow.example.test", 443, None).unwrap(),
                DialOptions::default(),
            )
            .await
            .unwrap()
        })
        .await
        .unwrap();

        established.write_all(b"still-alive").await.unwrap();
        established.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        established.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"still-alive");
        drop(established);
        drop(replacement);
        server.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn fresh_session_request_timeout_redials_direct_transport() {
    with_timeout(4, "fresh HTTP/3 redial test timed out", async {
        let (port, server) = spawn_h3_server(|endpoint| async move {
            let (first_guard, mut first_h3) = accept_h3_connection(&endpoint).await;
            let _ = accept_h3_request(&mut first_h3, "missing first CONNECT request").await;
            first_guard.close(0_u32.into(), b"replace transport");
            drop(first_h3);

            let (replacement_guard, mut replacement_h3) = accept_h3_connection(&endpoint).await;
            let (_, mut slow) = accept_h3_request(
                &mut replacement_h3,
                "missing slow replacement CONNECT request",
            )
            .await;
            // Hold the response until the client gives up and ends the request.
            let _ = slow.recv_data().await;
            drop(slow);
            drop(replacement_h3);

            let (retry_guard, mut retry_h3) = accept_h3_connection(&endpoint).await;
            let (_, mut stream) =
                accept_h3_request(&mut retry_h3, "missing second replacement CONNECT request")
                    .await;
            send_ok(&mut stream).await;
            echo_h3_stream(&mut stream).await;
            (
                endpoint,
                first_guard,
                replacement_guard,
                retry_guard,
                retry_h3,
            )
        });

        let config = test_config(port).with_max_streams(1);
        let opts = DialOptions {
            timeout: Duration::from_millis(300),
            ..DialOptions::default()
        };
        let mut stream = open_stream(
            &config,
            "h3-fresh-request-retry-test",
            tcp_connect_request("target.example.test", 443, None).unwrap(),
            opts,
        )
        .await
        .unwrap();
        stream.write_all(b"replacement-retry").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"replacement-retry");
        server.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn relays_connect_udp_over_http_datagrams() {
    with_timeout(8, "HTTP/3 CONNECT-UDP test timed out", async {
        let (finished_tx, finished_rx) = oneshot::channel();
        let (port, server) = spawn_h3_server(|endpoint| async move {
            let (datagram_connection, mut h3) =
                accept_h3_connection_with(&endpoint, true, true).await;
            let mut streams = Vec::new();
            for expected_path in [
                "/.well-known/masque/udp/dns.example.test/53/",
                "/.well-known/masque/udp/time.example.test/123/",
            ] {
                let (request, mut stream) =
                    accept_h3_request(&mut h3, "missing CONNECT request").await;
                assert_eq!(request.method(), Method::CONNECT);
                assert_eq!(
                    request.extensions().get::<h3::ext::Protocol>(),
                    Some(&h3::ext::Protocol::CONNECT_UDP)
                );
                assert_eq!(request.uri().path(), expected_path);
                assert_eq!(request.headers()["capsule-protocol"], "?1");
                assert_eq!(
                    request.headers()[http::header::PROXY_AUTHORIZATION],
                    "Basic bW9jay11c2VyOm1vY2stcGFzcw=="
                );
                send_ok(&mut stream).await;
                streams.push(stream);
            }

            let mut received = Vec::new();
            for _ in 0..2 {
                let datagram = datagram_connection.read_datagram().await.unwrap();
                let (quarter_stream_id, context_id, payload) =
                    crate::connect_udp::decode_http_datagram(&datagram).unwrap();
                assert_eq!(context_id, 0);
                received.push((quarter_stream_id, payload.to_vec()));
            }
            for (quarter_stream_id, payload) in received.into_iter().rev() {
                let response = if payload == b"dns-query" {
                    b"dns-response".as_slice()
                } else {
                    assert_eq!(payload, b"time-query");
                    b"time-response".as_slice()
                };
                datagram_connection
                    .send_datagram(
                        crate::connect_udp::encode_http_datagram(quarter_stream_id, 0, response)
                            .unwrap(),
                    )
                    .unwrap();
            }
            let _ = finished_rx.await;
            (endpoint, datagram_connection, h3, streams)
        });

        let config = test_config(port)
            .with_auth("mock-user", "mock-pass")
            .with_max_streams(0);
        let dns_tunnel = open_connect_udp(
            &config,
            "masque-connect-udp-test",
            "dns.example.test",
            53,
            DialOptions::default(),
        )
        .await
        .unwrap();
        let time_tunnel = open_connect_udp(
            &config,
            "masque-connect-udp-test",
            "time.example.test",
            123,
            DialOptions::default(),
        )
        .await
        .unwrap();
        let session = Arc::clone(dns_tunnel.guard.session.session());
        assert_eq!(session.streams.available_permits(), DEFAULT_MAX_STREAMS - 2);
        assert_eq!(session.datagram_flows.read().unwrap().len(), 2);
        let (dns_writer, mut dns_reader) = dns_tunnel.split();
        let (time_writer, mut time_reader) = time_tunnel.split();
        dns_writer.send_datagram(b"dns-query").unwrap();
        time_writer.send_datagram(b"time-query").unwrap();
        assert_eq!(dns_reader.recv_datagram().await.unwrap(), b"dns-response");
        assert_eq!(time_reader.recv_datagram().await.unwrap(), b"time-response");
        drop(dns_writer);
        drop(dns_reader);
        drop(time_writer);
        drop(time_reader);
        assert!(session.datagram_flows.read().unwrap().is_empty());
        assert_eq!(session.streams.available_permits(), DEFAULT_MAX_STREAMS);
        let _ = finished_tx.send(());
        server.await.unwrap();
    })
    .await;
}

#[test]
fn session_queue_retains_only_the_newest_bounded_entries() {
    let mut queue = VecDeque::from([1, 2, 3]);
    push_bounded(&mut queue, 4, 3);
    assert_eq!(queue, VecDeque::from([2, 3, 4]));
}

#[tokio::test]
async fn reuses_policy_datagram_session_across_connect_udp_flows() {
    with_timeout(8, "HTTP/3 policy datagram reuse test timed out", async {
        let (finished_tx, finished_rx) = oneshot::channel();
        let (port, server) = spawn_h3_server(|endpoint| async move {
            let (datagram_connection, mut h3) =
                accept_h3_connection_with(&endpoint, true, true).await;
            let mut streams = Vec::new();
            for _ in 0..2 {
                let (request, mut stream) =
                    accept_h3_request(&mut h3, "missing CONNECT request").await;
                assert_eq!(
                    request.extensions().get::<h3::ext::Protocol>(),
                    Some(&h3::ext::Protocol::CONNECT_UDP)
                );
                send_ok(&mut stream).await;
                streams.push(stream);
            }

            for _ in 0..2 {
                let datagram = datagram_connection.read_datagram().await.unwrap();
                datagram_connection.send_datagram(datagram).unwrap();
            }
            let _ = finished_rx.await;
            (endpoint, datagram_connection, h3, streams)
        });

        let config = test_config(port)
            .with_server("proxy.example.test")
            .with_max_streams(0);
        let dial_count = Arc::new(AtomicUsize::new(0));
        let dial: PolicyDatagramDial = Arc::new({
            let dial_count = Arc::clone(&dial_count);
            move || {
                let dial_count = Arc::clone(&dial_count);
                Box::pin(async move {
                    dial_count.fetch_add(1, Ordering::Relaxed);
                    PolicyDatagram::loopback_for_test().await
                })
            }
        });
        let first = open_connect_udp_over_policy_dial(
            &config,
            "masque-policy-datagram-test",
            "dns.example.test",
            53,
            DialOptions::default(),
            Arc::clone(&dial),
        )
        .await
        .unwrap();
        let second = open_connect_udp_over_policy_dial(
            &config,
            "masque-policy-datagram-test",
            "time.example.test",
            123,
            DialOptions::default(),
            dial,
        )
        .await
        .unwrap();
        let (first_writer, mut first_reader) = first.split();
        let (second_writer, mut second_reader) = second.split();
        first_writer.send_datagram(b"first").unwrap();
        second_writer.send_datagram(b"second").unwrap();
        assert_eq!(first_reader.recv_datagram().await.unwrap(), b"first");
        assert_eq!(second_reader.recv_datagram().await.unwrap(), b"second");
        assert_eq!(dial_count.load(Ordering::Relaxed), 1);
        let _ = finished_tx.send(());
        server.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn relays_connect_stream_over_policy_datagram() {
    with_timeout(8, "HTTP/3 CONNECT policy datagram test timed out", async {
        let (port, server) = spawn_h3_server(|endpoint| async move {
            let (connection_guard, mut h3) = accept_h3_connection(&endpoint).await;
            let (request, mut stream) = accept_h3_request(&mut h3, "missing CONNECT request").await;
            assert_eq!(request.method(), Method::CONNECT);
            assert_eq!(
                request.uri().authority().unwrap(),
                "target.example.test:443"
            );
            send_ok(&mut stream).await;
            echo_h3_stream(&mut stream).await;
            (endpoint, connection_guard, h3)
        });

        let config = test_config(port)
            .with_server("proxy.example.test")
            .with_max_streams(1);
        let request = tcp_connect_request("target.example.test", 443, None).unwrap();
        let underlying = PolicyDatagram::loopback_for_test().await.unwrap();
        let mut stream = open_stream_over_policy(
            &config,
            "h3-connect-policy-datagram-test",
            request,
            DialOptions::default(),
            underlying,
        )
        .await
        .unwrap();
        stream.write_all(b"through-policy").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"through-policy");
        server.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn injected_resolver_forwards_arguments_and_selects_first_address() {
    let seen = Arc::new(std::sync::Mutex::new(None));
    let resolver: Resolver = {
        let seen = Arc::clone(&seen);
        Arc::new(move |host, port, opts| {
            let seen = Arc::clone(&seen);
            Box::pin(async move {
                *seen.lock().unwrap() = Some((host, port, opts.ipv6));
                Ok(vec![
                    "127.0.0.1:443".parse().unwrap(),
                    "127.0.0.2:443".parse().unwrap(),
                ])
            })
        })
    };
    let address = resolve_addr(
        &resolver,
        "origin.example.test",
        443,
        DialOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(address, "127.0.0.1:443".parse().unwrap());
    assert_eq!(
        seen.lock().unwrap().as_ref().unwrap(),
        &("origin.example.test".to_string(), 443, false)
    );

    let empty: Resolver = Arc::new(|_host, _port, _opts| Box::pin(async { Ok(Vec::new()) }));
    let error = resolve_addr(&empty, "empty.example.test", 8443, DialOptions::default())
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "no address for empty.example.test:8443");
}

#[tokio::test]
async fn independent_clients_isolate_scope_caches_and_telemetry() {
    let telemetry_a: &'static PoolTelemetry =
        Box::leak(Box::new(PoolTelemetry::new("h3-connect", 128, 16, true)));
    let telemetry_b: &'static PoolTelemetry =
        Box::leak(Box::new(PoolTelemetry::new("h3-connect", 128, 16, true)));
    let resolver = test_resolver();
    let client_a = H3Client::new(telemetry_a, Arc::clone(&resolver));
    let client_b = H3Client::new(telemetry_b, resolver);
    let config = test_config(443).without_sni().with_max_streams(0);
    let opts = DialOptions::default();
    let key = H3SessionKey {
        scope: "owner-isolation".into(),
        config,
        ipv6: opts.ipv6,
        ip_version: opts.ip_version,
        interface: opts.interface,
        ecn: opts.ecn,
        policy_transport: false,
        handshake_timeout: None,
    };
    client_a
        .sessions
        .get_or_try_init(key.clone(), || async {
            Ok::<_, anyhow::Error>(Arc::new(H3SessionPool::new(
                telemetry_a,
                Arc::clone(&client_a.resolver),
            )))
        })
        .await
        .unwrap();
    client_b
        .sessions
        .get_or_try_init(key, || async {
            Ok::<_, anyhow::Error>(Arc::new(H3SessionPool::new(
                telemetry_b,
                Arc::clone(&client_b.resolver),
            )))
        })
        .await
        .unwrap();

    assert_eq!(telemetry_a.snapshot().keys, 1);
    assert_eq!(telemetry_b.snapshot().keys, 1);
    assert_eq!(telemetry_a.snapshot().sessions, 0);
    assert_eq!(telemetry_b.snapshot().sessions, 0);
    client_a.clear_session_scopes("owner-isolation");
    assert_eq!(telemetry_a.snapshot().keys, 0);
    assert_eq!(telemetry_b.snapshot().keys, 1);
    assert_eq!(telemetry_a.snapshot().sessions, 0);
    assert_eq!(telemetry_b.snapshot().sessions, 0);
}

#[test]
fn connect_request_brackets_ipv6_authority() {
    let request = tcp_connect_request("[2001:db8::1]", 443, None).unwrap();
    assert_eq!(request.uri().authority().unwrap(), "[2001:db8::1]:443");
}

#[tokio::test]
async fn connect_udp_fails_fast_without_rebuilding_when_extended_connect_unsupported() {
    with_timeout(
        5,
        "SETTINGS_ENABLE_CONNECT_PROTOCOL capability test timed out",
        async {
            let accepted = Arc::new(AtomicUsize::new(0));
            let accepted_server = Arc::clone(&accepted);
            let (done_tx, done_rx) = oneshot::channel();
            let (port, server) = spawn_h3_server(|endpoint| async move {
                let (connection, h3) = accept_h3_connection_with(&endpoint, false, true).await;
                accepted_server.fetch_add(1, Ordering::SeqCst);
                let _ = done_rx.await;
                (endpoint, connection, h3)
            });

            let config = test_config(port);
            let err = open_connect_udp(
                &config,
                "masque-no-extended-connect-test",
                "dns.example.test",
                53,
                DialOptions::default(),
            )
            .await
            .err()
            .expect("server without SETTINGS_ENABLE_CONNECT_PROTOCOL must fail");
            assert!(
                err.downcast_ref::<UnsupportedCapability>().is_some(),
                "expected UnsupportedCapability, got {err:#}"
            );
            assert_eq!(
                accepted.load(Ordering::SeqCst),
                1,
                "missing capability must not nuke the pool and redial"
            );
            let _ = done_tx.send(());
            server.await.unwrap();
        },
    )
    .await;
}

#[tokio::test]
async fn connect_udp_receives_rfc9297_datagram_capsules_on_request_stream() {
    with_timeout(5, "CONNECT-UDP capsule delivery test timed out", async {
        let (done_tx, done_rx) = oneshot::channel();
        let (port, server) = spawn_h3_server(|endpoint| async move {
            let (connection, mut h3) = accept_h3_connection_with(&endpoint, true, true).await;
            let (_, mut stream) = accept_h3_request(&mut h3, "missing CONNECT-UDP request").await;
            send_ok(&mut stream).await;

            // Send an unknown capsule followed by a DATAGRAM capsule (context_id = 0)
            // over the HTTP/3 request stream DATA frame.
            let mut frame = vec![0x2a, 0x03, b'e', b'x', b't'];
            frame.extend_from_slice(
                &crate::connect_udp::encode_datagram_capsule(b"capsule-payload").unwrap(),
            );
            stream.send_data(Bytes::from(frame)).await.unwrap();
            let _ = done_rx.await;
            (endpoint, connection, h3, stream)
        });

        let config = test_config(port);
        let tunnel = open_connect_udp(
            &config,
            "masque-capsule-delivery-test",
            "dns.example.test",
            53,
            DialOptions::default(),
        )
        .await
        .unwrap();
        let (_tx, mut rx) = tunnel.split();
        assert_eq!(rx.recv_datagram().await.unwrap(), b"capsule-payload");
        let _ = done_tx.send(());
        server.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn dropping_connect_stream_drains_accepted_writes_before_finishing() {
    with_timeout(5, "H3ConnectStream drop drain test timed out", async {
        let (received_tx, received_rx) = oneshot::channel();
        let (port, server) = spawn_h3_server(|endpoint| async move {
            let (connection, mut h3) = accept_h3_connection(&endpoint).await;
            let (_, mut stream) = accept_h3_request(&mut h3, "missing CONNECT request").await;
            send_ok(&mut stream).await;
            let received = read_h3_stream_data(&mut stream).await;
            let _ = received_tx.send(received);
            (endpoint, connection, h3, stream)
        });

        let config = test_config(port);
        let mut stream = open_stream(
            &config,
            "h3-drop-drain-test",
            tcp_connect_request("target.example.test", 443, None).unwrap(),
            DialOptions::default(),
        )
        .await
        .unwrap();
        stream.write_all(b"accepted-before-drop").await.unwrap();
        // Drop without calling flush() or shutdown(); accepted writes must still drain.
        drop(stream);

        let received = received_rx.await.unwrap();
        assert_eq!(received, b"accepted-before-drop");
        server.await.unwrap();
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn dropping_connect_stream_bounds_in_flight_stalled_send_data() {
    with_timeout(
        5,
        "H3ConnectStream stalled send_data drop test timed out",
        async {
            // Build a server with a tiny QUIC flow-control window and never call recv_data(),
            // forcing H3ConnectStream's write task to stall inside send.send_data(...).await.
            let mut transport = quinn::TransportConfig::default();
            transport.stream_receive_window(quinn::VarInt::from_u32(4096));
            transport.receive_window(quinn::VarInt::from_u32(4096));
            let clock = spike_transport::test_clock::hold_paused_clock();
            let endpoint = test_endpoint_with_transport(Some(transport));
            let (done_tx, done_rx) = oneshot::channel();

            let (port, server) = spawn_h3_server_with(endpoint, |endpoint| async move {
                let (connection, mut h3) = accept_h3_connection(&endpoint).await;
                let (_, mut stream) = accept_h3_request(&mut h3, "missing CONNECT request").await;
                send_ok(&mut stream).await;
                // Intentionally never drain recv_data() so peer flow control stays stalled.
                let _ = done_rx.await;
                (endpoint, connection, h3, stream)
            });

            let config = test_config(port);
            let session = connect_test_session(&config).await;
            let mut sender = session.sender.clone();
            let mut request_stream = sender
                .send_request(tcp_connect_request("target.example.test", 443, None).unwrap())
                .await
                .unwrap();
            let response = request_stream.recv_response().await.unwrap();
            assert!(response.status().is_success());

            let permit = Arc::new(Semaphore::new(1)).acquire_owned().await.unwrap();
            let lease =
                H3SessionLease::acquire(Arc::clone(&session), H3SurplusReaper::default()).unwrap();
            let drop_timeout = Duration::from_millis(80);
            let (mut stream, write_task) =
                H3ConnectStream::new_with_drop_timeout(request_stream, permit, lease, drop_timeout);

            // Push more than the 4 KiB flow-control window so send_data() blocks in-flight.
            let chunk = vec![0x5au8; 16 * 1024];
            stream.write_all(&chunk).await.unwrap();
            // QUIC announces the stall once the peer's window is used up.
            while {
                let sent = session.connection.stats().frame_tx;
                sent.data_blocked + sent.stream_data_blocked == 0
            } {
                tokio::task::yield_now().await;
            }
            assert!(
                !write_task.is_finished(),
                "write task must still be stalled on peer flow control before stream drop"
            );

            let dropped_at = tokio::time::Instant::now();
            drop(stream);
            drop(clock);

            tokio::time::timeout(Duration::from_secs(2), write_task)
                .await
                .expect(
                    "detached write task hung forever after stream drop while stalled in send_data",
                )
                .unwrap();
            assert!(
                dropped_at.elapsed() >= drop_timeout,
                "write task must honor drop drain timeout rather than aborting immediately"
            );

            let _ = done_tx.send(());
            server.await.unwrap();
        },
    )
    .await;
}

#[test]
fn transport_config_sets_high_bdp_windows_and_disables_server_bidi_streams() {
    let direct = format!("{:?}", make_transport_config(false, None));
    assert!(
        direct.contains(&format!(
            "stream_receive_window: {:?},",
            quinn::VarInt::from_u32(8 * 1024 * 1024)
        )),
        "{direct}"
    );
    assert!(
        direct.contains(&format!(
            "receive_window: {:?},",
            quinn::VarInt::from_u32(32 * 1024 * 1024)
        )),
        "{direct}"
    );
    assert!(
        direct.contains(&format!("send_window: {},", 32u64 * 1024 * 1024)),
        "{direct}"
    );
    assert!(
        direct.contains(&format!(
            "max_concurrent_bidi_streams: {:?},",
            quinn::VarInt::from_u32(0)
        )),
        "{direct}"
    );
    assert!(
        !direct.contains(&format!(
            "max_concurrent_uni_streams: {:?},",
            quinn::VarInt::from_u32(0)
        )),
        "H3 control/QPACK uni streams must remain enabled: {direct}"
    );
    assert!(
        direct.contains(&format!(
            "keep_alive_interval: Some({:?}),",
            crate::session::LIVENESS_KEEP_ALIVE_INTERVAL
        )),
        "{direct}"
    );

    let policy = format!("{:?}", make_transport_config(true, None));
    assert!(
        policy.contains(&format!("initial_mtu: {POLICY_QUIC_MTU},")),
        "{policy}"
    );
    assert!(
        policy.contains(&format!("min_mtu: {POLICY_QUIC_MTU},")),
        "{policy}"
    );
    assert!(policy.contains("mtu_discovery_config: None,"), "{policy}");
}

#[tokio::test]
async fn client_disables_server_bidi_streams_while_allowing_h3_uni_streams() {
    with_timeout(5, "H3 stream limit test timed out", async {
        let (checked_tx, checked_rx) = oneshot::channel();
        let (done_tx, done_rx) = oneshot::channel();
        let (port, server) = spawn_h3_server(|endpoint| async move {
            let (raw_connection, h3) = accept_h3_connection(&endpoint).await;
            assert!(
                raw_connection.open_uni().await.is_ok(),
                "H3 client must still allow server-initiated uni streams"
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(100), raw_connection.open_bi())
                    .await
                    .is_err(),
                "H3 client must advertise zero server-initiated bidi streams"
            );
            let _ = checked_tx.send(());
            let _ = done_rx.await;
            (endpoint, raw_connection, h3)
        });

        let config = test_config(port);
        let _session = connect_test_session(&config).await;
        checked_rx.await.unwrap();
        let _ = done_tx.send(());
        server.await.unwrap();
    })
    .await;
}
