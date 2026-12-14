use super::*;
use crate::profile::{ParseOptions, parse_str};
use crate::runtime::dns::{DnsConfig, DnsResolver};
use crate::runtime::general::GeneralSettings;
use crate::runtime::geoip::GeoDb;
use crate::runtime::http_capture::HttpCaptureStore;
use crate::runtime::http_inspect::HttpInspectConfig;
use crate::runtime::inbound::ConnectionActivity;
use crate::runtime::inbound::http::{InspectResolvedAddressesKey, full_origin_body};
use crate::runtime::policy::PolicyTable;
use crate::runtime::process::ProcessMetadata;
use crate::runtime::router::Router;
use bytes::Bytes;
use http_body_util::BodyExt;
use std::path::PathBuf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Barrier, Notify};

fn test_pool_deps() -> (InboundCtx, Arc<PolicyEngine>) {
    let profile = parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
    let general = Arc::new(GeneralSettings::from_profile(&profile));
    let dns = DnsResolver::new(DnsConfig::from_general(&profile, &general));
    let router = Arc::new(Router::from_profile(&profile, PathBuf::from(".")));
    let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
    let ctx = InboundCtx {
        router,
        general,
        dns,
        geoip: GeoDb::empty(),
        proxy_auth: None,
        in_port: 0,
        activity: ConnectionActivity::channel().0,
        udp_session_idle_timeout: Duration::from_secs(30),
        http_inspect: Arc::new(HttpInspectConfig::default()),
        http_capture: Arc::new(HttpCaptureStore::new(std::env::temp_dir().join(format!(
            "spike-origin-pool-test-{:032x}",
            rand::random::<u128>()
        )))),
        process: ProcessMetadata::default(),
    };
    (ctx, engine)
}

fn test_key(host: &str) -> InspectOriginKey {
    resolved_test_key(host, 443, &ResolvedAddresses::Unresolved)
}

fn resolved_test_key(host: &str, port: u16, resolved: &ResolvedAddresses) -> InspectOriginKey {
    InspectOriginKey {
        host: host.into(),
        port,
        policy: "DIRECT".into(),
        resolved_addresses: InspectResolvedAddressesKey::from_resolved(resolved),
        proxy_target: None,
        tls: true,
        skip_cert_verify: true,
    }
}

async fn read_http_head(io: &mut (impl tokio::io::AsyncRead + Unpin)) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(io.read_u8().await.ok()?);
    }
    Some(head)
}

async fn collect_body(response: OriginResponse) -> Bytes {
    tokio::time::timeout(Duration::from_secs(2), response.into_body().collect())
        .await
        .expect("response body should finish")
        .unwrap()
        .to_bytes()
}

async fn insert_idle_h2(
    pool: &MitmOriginPool,
    key: &InspectOriginKey,
    sender: hyper::client::conn::http2::SendRequest<OriginRequestBody>,
    driver: tokio::task::JoinHandle<()>,
) -> Arc<OriginDriver> {
    let permit = Arc::clone(&pool.inner.capacity)
        .acquire_owned()
        .await
        .unwrap();
    let driver = Arc::new(OriginDriver {
        driver,
        _permit: permit,
    });
    pool.inner.state.lock().await.insert_test_h2(
        key.clone(),
        H2OriginConnection {
            sender,
            driver: Arc::clone(&driver),
            path: pool.inner.path.load(Ordering::Acquire),
        },
        Instant::now(),
    );
    driver
}

async fn insert_idle_h1(
    pool: &MitmOriginPool,
    key: &InspectOriginKey,
    sender: hyper::client::conn::http1::SendRequest<OriginRequestBody>,
    driver: tokio::task::JoinHandle<()>,
) {
    let permit = Arc::clone(&pool.inner.capacity)
        .acquire_owned()
        .await
        .unwrap();
    pool.inner.state.lock().await.return_idle_h1(
        key.clone(),
        H1OriginConnection {
            sender,
            driver: OriginDriver {
                driver,
                _permit: permit,
            },
            path: pool.inner.path.load(Ordering::Acquire),
        },
        Instant::now(),
        pool.inner.path.load(Ordering::Acquire),
    );
}

fn test_tls_acceptor(host: &str, alpn: &[&[u8]]) -> tokio_rustls::TlsAcceptor {
    let certified = rcgen::generate_simple_self_signed(vec![host.into()]).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certified.cert.der().clone()],
            rustls_pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der())
                .into(),
        )
        .unwrap();
    config.alpn_protocols = alpn.iter().map(|proto| proto.to_vec()).collect();
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

#[tokio::test]
async fn evicting_pool_entry_preserves_active_streaming_h2_and_h1_bodies() {
    let (ctx, engine) = test_pool_deps();

    // HTTP/2 streaming body survives pool eviction and pool drop.
    {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let release = Arc::new(Notify::new());
        let server_release = Arc::clone(&release);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let mut held = None;
            while let Some(Ok((_req, mut respond))) = conn.accept().await {
                let mut send = respond
                    .send_response(http::Response::new(()), false)
                    .unwrap();
                send.send_data(Bytes::from_static(b"mock-h2-part1-"), false)
                    .unwrap();
                let release = Arc::clone(&server_release);
                held = Some(tokio::spawn(async move {
                    release.notified().await;
                    send.send_data(Bytes::from_static(b"part2"), true).unwrap();
                }));
            }
            if let Some(task) = held {
                let _ = task.await;
            }
        });

        let (sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client_io))
                .await
                .unwrap();
        let driver_done = Arc::new(Notify::new());
        let driver_done_tx = Arc::clone(&driver_done);
        let driver = tokio::spawn(async move {
            let _ = connection.await;
            driver_done_tx.notify_one();
        });

        let pool = MitmOriginPool::new();
        let key = test_key("stream-h2.example.test");
        let _driver = insert_idle_h2(&pool, &key, sender, driver).await;

        let request = http::Request::builder()
            .uri("https://stream-h2.example.test/events")
            .body(full_origin_body(Vec::new()))
            .unwrap();
        let response = tokio::time::timeout(
            Duration::from_secs(2),
            pool.send(
                &ctx,
                &engine,
                key.clone(),
                ResolvedAddresses::Unresolved,
                request,
            ),
        )
        .await
        .unwrap()
        .unwrap();

        // Simulate idle eviction / LRU eviction / pool drop while body is still open.
        pool.inner.state.lock().await.remove(&key);
        drop(pool);
        tokio::task::yield_now().await;

        release.notify_one();
        let body = collect_body(response).await;
        assert_eq!(body.as_ref(), b"mock-h2-part1-part2");

        tokio::time::timeout(Duration::from_secs(2), driver_done.notified())
            .await
            .expect("H2 driver should exit naturally once body and sender drop");
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    }

    // HTTP/1.1 streaming body also survives pool eviction.
    {
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let release = Arc::new(Notify::new());
        let server_release = Arc::clone(&release);
        let server = tokio::spawn(async move {
            read_http_head(&mut server_io).await.unwrap();
            server_io
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\ne\r\nmock-h1-part1-\r\n",
                )
                .await
                .unwrap();
            server_release.notified().await;
            server_io
                .write_all(b"5\r\npart2\r\n0\r\n\r\n")
                .await
                .unwrap();
        });

        let (sender, connection) = hyper::client::conn::http1::Builder::new()
            .handshake(TokioIo::new(client_io))
            .await
            .unwrap();
        let driver_done = Arc::new(Notify::new());
        let driver_done_tx = Arc::clone(&driver_done);
        let driver = tokio::spawn(async move {
            let _ = connection.await;
            driver_done_tx.notify_one();
        });

        let pool = MitmOriginPool::new();
        let key = test_key("stream-h1.example.test");
        insert_idle_h1(&pool, &key, sender, driver).await;

        let request = http::Request::builder()
            .uri("https://stream-h1.example.test/events")
            .body(full_origin_body(Vec::new()))
            .unwrap();
        let response = tokio::time::timeout(
            Duration::from_secs(2),
            pool.send(
                &ctx,
                &engine,
                key.clone(),
                ResolvedAddresses::Unresolved,
                request,
            ),
        )
        .await
        .unwrap()
        .unwrap();

        pool.inner.state.lock().await.remove(&key);
        drop(pool);
        tokio::task::yield_now().await;

        release.notify_one();
        let body = collect_body(response).await;
        assert_eq!(body.as_ref(), b"mock-h1-part1-part2");

        tokio::time::timeout(Duration::from_secs(2), driver_done.notified())
            .await
            .expect("H1 driver should exit naturally once body and sender drop");
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    }
}

#[tokio::test]
async fn h2_stream_reset_keeps_healthy_pooled_connection_while_closed_connection_invalidates() {
    let (ctx, engine) = test_pool_deps();
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let release_stream = Arc::new(Notify::new());
    let server_release = Arc::clone(&release_stream);
    let drop_conn = Arc::new(Notify::new());
    let server_drop = Arc::clone(&drop_conn);

    let server = tokio::spawn(async move {
        let mut conn = h2::server::handshake(server_io).await.unwrap();
        let mut held_send = None;
        loop {
            tokio::select! {
                _ = server_drop.notified() => break,
                next = conn.accept() => {
                    let Some(Ok((req, mut respond))) = next else { break; };
                    match req.uri().path() {
                        "/stream" => {
                            let mut send = respond
                                .send_response(http::Response::new(()), false)
                                .unwrap();
                            send.send_data(Bytes::from_static(b"mock-live-"), false).unwrap();
                            let release = Arc::clone(&server_release);
                            held_send = Some(tokio::spawn(async move {
                                release.notified().await;
                                send.send_data(Bytes::from_static(b"done"), true).unwrap();
                            }));
                        }
                        "/reset" => {
                            respond.send_reset(h2::Reason::REFUSED_STREAM);
                        }
                        "/after" => {
                            let mut send = respond
                                .send_response(http::Response::new(()), false)
                                .unwrap();
                            send.send_data(Bytes::from_static(b"mock-reused"), true).unwrap();
                        }
                        _ => unreachable!(),
                    }
                }
            }
        }
        if let Some(task) = held_send {
            let _ = task.await;
        }
    });

    let (sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client_io))
            .await
            .unwrap();
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });

    let pool = MitmOriginPool::new();
    let key = test_key("h2-mux.example.test");
    let original_sender = sender.clone();
    let original_driver = insert_idle_h2(&pool, &key, sender, driver).await;

    let send_path = |path: &str| {
        let req = http::Request::builder()
            .uri(format!("https://h2-mux.example.test{path}"))
            .body(full_origin_body(Vec::new()))
            .unwrap();
        tokio::time::timeout(
            Duration::from_secs(2),
            pool.send(
                &ctx,
                &engine,
                key.clone(),
                ResolvedAddresses::Unresolved,
                req,
            ),
        )
    };

    let live_response = send_path("/stream").await.unwrap().unwrap();
    let reset_err = send_path("/reset").await.unwrap().unwrap_err();
    assert!(format!("{reset_err:#}").contains("HTTP/2"), "{reset_err:#}");

    // The healthy H2 connection must remain pooled after a stream-level reset.
    assert!(
        pool.inner
            .state
            .lock()
            .await
            .has_h2_driver(&key, &original_driver),
        "healthy HTTP/2 connection was evicted on stream-scoped error"
    );

    let after_response = send_path("/after").await.unwrap().unwrap();
    let after_body = collect_body(after_response).await;
    assert_eq!(after_body.as_ref(), b"mock-reused");

    release_stream.notify_one();
    let live_body = collect_body(live_response).await;
    assert_eq!(live_body.as_ref(), b"mock-live-done");

    // Now close the server connection and confirm a closed H2 connection IS invalidated.
    drop_conn.notify_one();
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !original_driver.driver.is_finished() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(original_sender.is_closed() || original_driver.driver.is_finished());
    pool.invalidate_h2(&key, &original_driver).await;
    assert!(!pool.inner.state.lock().await.contains_key(&key));
}

#[tokio::test]
async fn concurrent_h2_requests_multiplex_without_mutex_serialization() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (ctx, engine) = test_pool_deps();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let concurrent_count = 4usize;
        let barrier = Arc::new(Barrier::new(concurrent_count));
        let server_barrier = Arc::clone(&barrier);

        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let mut handlers = Vec::new();
            while let Some(Ok((req, mut respond))) = conn.accept().await {
                let path = req.uri().path().to_string();
                let barrier = Arc::clone(&server_barrier);
                handlers.push(tokio::spawn(async move {
                    // Do not send response headers until all concurrent requests
                    // arrive on this single multiplexed H2 connection.
                    barrier.wait().await;
                    let mut send = respond
                        .send_response(http::Response::new(()), false)
                        .unwrap();
                    send.send_data(Bytes::from(format!("ok:{path}")), true)
                        .unwrap();
                }));
                if handlers.len() == concurrent_count {
                    break;
                }
            }
            for handler in handlers {
                handler.await.unwrap();
            }
            // Keep the H2 driver ticking while clients finish reading frames.
            while let Some(Ok(_)) = conn.accept().await {}
        });

        let (sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client_io))
                .await
                .unwrap();
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });

        let pool = MitmOriginPool::new();
        let key = test_key("h2-concurrent.example.test");
        // H2 `SendRequest` is stored directly (Clone + lock-free, no Mutex wrapper).
        let direct_sender: hyper::client::conn::http2::SendRequest<OriginRequestBody> =
            sender.clone();
        assert!(!direct_sender.is_closed());
        let original_driver = insert_idle_h2(&pool, &key, sender, driver).await;

        let mut futures = Vec::with_capacity(concurrent_count);
        for idx in 0..concurrent_count {
            let pool_ref = &pool;
            let ctx_ref = &ctx;
            let engine_ref = &engine;
            let key_clone = key.clone();
            futures.push(async move {
                let req = http::Request::builder()
                    .uri(format!("https://h2-concurrent.example.test/item-{idx}"))
                    .body(full_origin_body(Vec::new()))
                    .unwrap();
                let resp = pool_ref
                    .send(
                        ctx_ref,
                        engine_ref,
                        key_clone,
                        ResolvedAddresses::Unresolved,
                        req,
                    )
                    .await
                    .unwrap();
                let body = resp.into_body().collect().await.unwrap().to_bytes();
                (idx, body)
            });
        }

        let results = futures_util::future::join_all(futures).await;
        for (idx, body) in results {
            assert_eq!(body.as_ref(), format!("ok:/item-{idx}").as_bytes());
        }

        // Still using the exact same single pooled H2 connection.
        assert!(
            pool.inner
                .state
                .lock()
                .await
                .has_h2_driver(&key, &original_driver),
            "expected pooled H2 connection to remain present"
        );
        drop(direct_sender);
        drop(pool);
        let _ = server.await;
    })
    .await
    .expect("concurrent H2 requests should multiplex without timeout");
}

#[tokio::test]
async fn h1_pool_supports_concurrent_requests_reuse_and_bounded_idle_cap() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (ctx, engine) = test_pool_deps();
        let host = "h1-pool.example.test";
        let acceptor = test_tls_acceptor(host, &[b"http/1.1"]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let accepted_conns = Arc::new(AtomicUsize::new(0));
        let wave1_barrier = Arc::new(Barrier::new(2));
        let wave2_barrier = Arc::new(Barrier::new(2));
        let cap_count = MAX_IDLE_H1_CONNECTIONS_PER_ORIGIN + 2;
        let wave3_barrier = Arc::new(Barrier::new(cap_count));

        let server_conns = Arc::clone(&accepted_conns);
        let server_w1 = Arc::clone(&wave1_barrier);
        let server_w2 = Arc::clone(&wave2_barrier);
        let server_w3 = Arc::clone(&wave3_barrier);
        let server = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let conn_id = server_conns.fetch_add(1, Ordering::SeqCst) + 1;
                let acceptor = acceptor.clone();
                let w1 = Arc::clone(&server_w1);
                let w2 = Arc::clone(&server_w2);
                let w3 = Arc::clone(&server_w3);
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    loop {
                        let Some(head) = read_http_head(&mut tls).await else {
                            return;
                        };
                        let head_str = String::from_utf8_lossy(&head);
                        let path = head_str
                            .lines()
                            .next()
                            .and_then(|line| line.split_whitespace().nth(1))
                            .unwrap_or("/");
                        if path.starts_with("/wave1/") {
                            w1.wait().await;
                        } else if path.starts_with("/wave2/") {
                            w2.wait().await;
                        } else if path.starts_with("/wave3/") {
                            w3.wait().await;
                        }
                        let close = path == "/close";
                        let payload = format!("conn={conn_id};path={path}");
                        let conn_header = if close { "close" } else { "keep-alive" };
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: {conn_header}\r\n\r\n{payload}",
                            payload.len()
                        );
                        if tls.write_all(response.as_bytes()).await.is_err() {
                            return;
                        }
                        let _ = tls.flush().await;
                        if close {
                            let _ = tls.shutdown().await;
                            return;
                        }
                    }
                });
            }
        });

        let pool = MitmOriginPool::new();
        let resolved = ResolvedAddresses::selected_endpoint(addr.ip());
        let key = resolved_test_key(host, addr.port(), &resolved);

        let send_get = |path: String| {
            let pool_ref = &pool;
            let ctx_ref = &ctx;
            let engine_ref = &engine;
            let key_clone = key.clone();
            let resolved_clone = resolved.clone();
            async move {
                let req = http::Request::builder()
                    .uri(format!("https://{host}:{}{path}", addr.port()))
                    .body(full_origin_body(Vec::new()))
                    .unwrap();
                let resp = pool_ref
                    .send(ctx_ref, engine_ref, key_clone, resolved_clone, req)
                    .await
                    .unwrap();
                let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                String::from_utf8(bytes.to_vec()).unwrap()
            }
        };

        // Wave 1: two concurrent H1 requests must proceed simultaneously across
        // two separate connections (a 1-connection serialized pool would deadlock
        // on the 2-party server barrier).
        let (r1, r2) = tokio::join!(
            send_get("/wave1/a".into()),
            send_get("/wave1/b".into()),
        );
        assert!(r1.ends_with(";path=/wave1/a"), "{r1}");
        assert!(r2.ends_with(";path=/wave1/b"), "{r2}");
        assert_eq!(accepted_conns.load(Ordering::SeqCst), 2);

        // Wave 2: two more concurrent requests reuse the 2 keep-alive connections
        // with ZERO new dials.
        let (r3, r4) = tokio::join!(
            send_get("/wave2/a".into()),
            send_get("/wave2/b".into()),
        );
        assert!(r3.ends_with(";path=/wave2/a"), "{r3}");
        assert!(r4.ends_with(";path=/wave2/b"), "{r4}");
        assert_eq!(
            accepted_conns.load(Ordering::SeqCst),
            2,
            "concurrent keep-alive H1 requests should reuse pooled connections"
        );

        // Immediate sequential requests also reuse keep-alive connections without
        // opening any new TCP/TLS connection.
        let s1 = send_get("/seq/1".into()).await;
        let s2 = send_get("/seq/2".into()).await;
        assert!(s1.ends_with(";path=/seq/1"), "{s1}");
        assert!(s2.ends_with(";path=/seq/2"), "{s2}");
        assert_eq!(accepted_conns.load(Ordering::SeqCst), 2);

        // A `Connection: close` response drops only that one H1 connection,
        // leaving the healthy sibling connection reusable.
        let closed = send_get("/close".into()).await;
        assert!(closed.ends_with(";path=/close"), "{closed}");
        let after_close = send_get("/seq/after-close".into()).await;
        assert!(after_close.ends_with(";path=/seq/after-close"), "{after_close}");
        assert_eq!(
            accepted_conns.load(Ordering::SeqCst),
            2,
            "closing one H1 connection must leave its healthy sibling reusable"
        );

        // Wave 3: more concurrent requests than MAX_IDLE_H1_CONNECTIONS_PER_ORIGIN
        // all run concurrently, and returned idle connections are bounded by
        // MAX_IDLE_H1_CONNECTIONS_PER_ORIGIN without leaking semaphore permits.
        let wave3_futs: Vec<_> = (0..cap_count)
            .map(|idx| send_get(format!("/wave3/{idx}")))
            .collect();
        let wave3_results = futures_util::future::join_all(wave3_futs).await;
        for (idx, body) in wave3_results.iter().enumerate() {
            assert!(body.ends_with(&format!(";path=/wave3/{idx}")), "{body}");
        }

        // Wait briefly for background returner tasks to settle idle/in-flight state.
        loop {
            let settled = {
                let mut state = pool.inner.state.lock().await;
                state.prune_expired(Instant::now(), pool.inner.path.load(Ordering::Acquire));
                state.h1_in_flight_is_empty(&key)
            };
            if settled {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let idle_len = pool
            .inner
            .state
            .lock()
            .await
            .h1_idle_len(&key)
            .expect("expected H1 pool entry");
        assert_eq!(idle_len, MAX_IDLE_H1_CONNECTIONS_PER_ORIGIN);
        assert_eq!(
            pool.inner.capacity.available_permits(),
            MAX_MITM_ORIGIN_CONNECTIONS - idle_len
        );

        server.abort();
    })
    .await
    .expect("H1 multi-connection pool test should complete without timeout");
}

async fn poll_once<F: Future + Unpin>(fut: &mut F) -> Poll<F::Output> {
    std::future::poll_fn(|cx| Poll::Ready(std::pin::Pin::new(&mut *fut).poll(cx))).await
}

#[tokio::test]
async fn pooled_h1_unsent_keepalive_close_retries_once_without_retrying_sent_request() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (ctx, engine) = test_pool_deps();
        let host = "h1-retry.example.test";
        let acceptor = test_tls_acceptor(host, &[b"http/1.1"]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let server_accepted = Arc::clone(&accepted);
        let server = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let id = server_accepted.fetch_add(1, Ordering::SeqCst) + 1;
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let Some(_) = read_http_head(&mut tls).await else {
                        return;
                    };
                    let mut body = [0u8; 14];
                    if tls.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let out = format!("conn={id};body={}", String::from_utf8_lossy(&body));
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                        out.len()
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });

        let pool = MitmOriginPool::new();
        let resolved = ResolvedAddresses::selected_endpoint(addr.ip());
        let key = resolved_test_key(host, addr.port(), &resolved);
        let post_req = |path: &str, body: &[u8]| {
            http::Request::builder()
                .method(http::Method::POST)
                .uri(format!("https://{host}:{}{path}", addr.port()))
                .body(full_origin_body(body.to_vec()))
                .unwrap()
        };

        // 1. Pooled idle H1 connection passes `ready()`, then peer FIN closes it before
        // hyper starts writing the queued request -> retries once on a fresh connection.
        let (client_io, server_io) = tokio::io::duplex(4096);
        let (sender, conn) = hyper::client::conn::http1::Builder::new()
            .handshake(TokioIo::new(client_io))
            .await
            .unwrap();
        let (primed, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let (primed_tx, release_rx) = (Arc::clone(&primed), Arc::clone(&release));
        let driver = tokio::spawn(async move {
            let mut conn = Box::pin(conn);
            let _ = poll_once(&mut conn).await;
            primed_tx.notify_one();
            release_rx.notified().await;
            let _ = conn.await;
        });
        primed.notified().await;
        insert_idle_h1(&pool, &key, sender, driver).await;
        drop(server_io);

        let mut send_fut = Box::pin(pool.send(
            &ctx,
            &engine,
            key.clone(),
            resolved.clone(),
            post_req("/retry", b"payload-intact"),
        ));
        assert!(poll_once(&mut send_fut).await.is_pending());
        release.notify_one();
        let resp = send_fut.await.expect("unsent pooled H1 request must retry");
        assert_eq!(resp.status(), http::StatusCode::OK);
        assert_eq!(
            collect_body(resp).await.as_ref(),
            b"conn=1;body=payload-intact"
        );
        assert_eq!(accepted.load(Ordering::SeqCst), 1);

        // 2. Peer closes AFTER reading request head -> bytes were sent, must NOT retry.
        let (client_io2, mut server_io2) = tokio::io::duplex(4096);
        let (sender2, conn2) = hyper::client::conn::http1::Builder::new()
            .handshake(TokioIo::new(client_io2))
            .await
            .unwrap();
        let driver2 = tokio::spawn(async move {
            let _ = conn2.await;
        });
        let peer_drop = tokio::spawn(async move {
            read_http_head(&mut server_io2).await.unwrap();
            drop(server_io2);
        });
        insert_idle_h1(&pool, &key, sender2, driver2).await;
        let err = pool
            .send(
                &ctx,
                &engine,
                key,
                resolved,
                post_req("/sent", b"once-only"),
            )
            .await
            .expect_err("sent request must not retry");
        assert!(format!("{err:#}").contains("HTTP/1.1"), "{err:#}");
        peer_drop.await.unwrap();
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        server.abort();
    })
    .await
    .expect("H1 pooled keep-alive retry test should complete without timeout");
}

#[tokio::test]
async fn network_change_retires_pooled_origins_but_lets_requests_in_progress_finish() {
    let (ctx, engine) = test_pool_deps();
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let release = Arc::new(Notify::new());
    let server_release = Arc::clone(&release);
    let server = tokio::spawn(async move {
        let mut conn = h2::server::handshake(server_io).await.unwrap();
        let mut held = None;
        while let Some(Ok((_, mut respond))) = conn.accept().await {
            let mut send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            send.send_data(Bytes::from_static(b"mock-live-"), false)
                .unwrap();
            let release = Arc::clone(&server_release);
            held = Some(tokio::spawn(async move {
                release.notified().await;
                send.send_data(Bytes::from_static(b"done"), true).unwrap();
            }));
        }
        if let Some(task) = held {
            let _ = task.await;
        }
    });
    let (sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client_io))
            .await
            .unwrap();
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let pool = MitmOriginPool::new();
    let key = test_key("h2-path.example.test");
    let pooled = insert_idle_h2(&pool, &key, sender, driver).await;
    let request = http::Request::builder()
        .uri("https://h2-path.example.test/stream")
        .body(full_origin_body(Vec::new()))
        .unwrap();
    let live = tokio::time::timeout(
        Duration::from_secs(2),
        pool.send(
            &ctx,
            &engine,
            key.clone(),
            ResolvedAddresses::Unresolved,
            request,
        ),
    )
    .await
    .unwrap()
    .unwrap();

    let (h1_client, _h1_server) = tokio::io::duplex(1024);
    let (h1_sender, h1_connection) =
        hyper::client::conn::http1::handshake::<_, OriginRequestBody>(TokioIo::new(h1_client))
            .await
            .unwrap();
    let h1_driver = tokio::spawn(async move {
        let _ = h1_connection.await;
    });
    let h1_key = test_key("h1-path.example.test");
    insert_idle_h1(&pool, &h1_key, h1_sender, h1_driver).await;
    assert_eq!(pool.inner.state.lock().await.h1_idle_len(&h1_key), Some(1));

    pool.inner.path.fetch_add(1, Ordering::AcqRel);
    {
        let mut state = pool.inner.state.lock().await;
        // New requests open a fresh connection instead of the pooled ones.
        assert!(matches!(
            state.try_checkout(&key, &pool.inner, Instant::now()),
            PoolAction::ConnectInitial(_)
        ));
        assert!(!state.has_h2_driver(&key, &pooled));
        assert!(!state.contains_key(&h1_key));
    }

    release.notify_one();
    assert_eq!(collect_body(live).await.as_ref(), b"mock-live-done");
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}
