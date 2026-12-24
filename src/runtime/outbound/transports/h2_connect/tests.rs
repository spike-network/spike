use super::*;
use bytes::BytesMut;
use http::{Response, StatusCode};

#[test]
fn uri_components_encode_ipv6_and_path_delimiters() {
    assert_eq!(endpoint_authority("2001:db8::1", 443), "[2001:db8::1]:443");
    assert_eq!(
        endpoint_authority("[2001:db8::1]", 443),
        "[2001:db8::1]:443"
    );
}

#[test]
fn pool_identity_includes_scope_verify_name_and_physical_dial() {
    let mut config = H2ConnectConfig {
        server: "proxy.example.test".into(),
        port: 443,
        username: None,
        password: None,
        sni: None,
        skip_cert_verify: false,
        server_cert_fingerprint_sha256: None,
        alpn: vec!["h2".into()],
        client_identity: None,
        server_cert_verify_name: Some("verify-a.example.test".into()),
        client_fingerprint: Default::default(),
        headers: None,
        max_streams: 3,
        trust_tunnel: false,
        client_random: None,
    };
    let options = crate::runtime::outbound::DialOptions::default();
    let base = pool_key(&config, options, "engine-a:generation-1");
    assert_ne!(base, pool_key(&config, options, "engine-a:generation-2"));

    config.server_cert_verify_name = Some("verify-b.example.test".into());
    assert_ne!(base, pool_key(&config, options, "engine-a:generation-1"));
    config.server_cert_verify_name = Some("verify-a.example.test".into());
    config.client_fingerprint = crate::runtime::transport::tls::ClientFingerprint::Chromium155;
    assert_ne!(base, pool_key(&config, options, "engine-a:generation-1"));
    config.client_fingerprint = Default::default();

    let mut different_dial = options;
    different_dial.tos = Some(32);
    config.server_cert_verify_name = Some("verify-a.example.test".into());
    assert_ne!(
        base,
        pool_key(&config, different_dial, "engine-a:generation-1")
    );
}

#[tokio::test]
async fn extended_connect_uses_masque_path_and_capsule_protocol() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (stop_server, wait_for_client) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut builder = h2::server::Builder::new();
        builder.enable_connect_protocol();
        let mut connection = builder.handshake(server_io).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        let handler = tokio::spawn(async move {
            assert_eq!(request.method(), Method::CONNECT);
            assert_eq!(
                request
                    .extensions()
                    .get::<h2::ext::Protocol>()
                    .unwrap()
                    .as_str(),
                "connect-udp"
            );
            assert_eq!(request.uri().scheme_str(), Some("https"));
            assert_eq!(
                request.uri().authority().unwrap().as_str(),
                "proxy.example.test:443"
            );
            assert_eq!(
                request.uri().path(),
                "/.well-known/masque/udp/target.example.test/53/"
            );
            assert_eq!(request.headers()["capsule-protocol"], "?1");
            assert_eq!(
                request.headers()["proxy-authorization"],
                "Basic bW9jay11c2VyOm1vY2stcGFzcw=="
            );
            assert_eq!(request.headers()["x-spike-test"], "enabled");

            let mut response = Response::builder()
                .status(StatusCode::OK)
                .header("capsule-protocol", "?1")
                .body(())
                .unwrap();
            response.version_mut().clone_from(&Version::HTTP_2);
            let mut send = respond.send_response(response, false).unwrap();
            let mut body = request.into_body();
            let mut request_body = BytesMut::new();
            while request_body.len() < 12 {
                let data = body.data().await.unwrap().unwrap();
                body.flow_control().release_capacity(data.len()).unwrap();
                request_body.extend_from_slice(&data);
            }
            send.send_data(request_body.split_to(1).freeze(), false)
                .unwrap();
            send.send_data(request_body.freeze(), true).unwrap();
        });

        tokio::select! {
            _ = wait_for_client => {}
            request = connection.accept() => {
                panic!("unexpected second h2 request: {request:?}");
            }
        }
        handler.await.unwrap();
    });

    let config = H2ConnectConfig {
        server: "proxy.example.test".into(),
        port: 443,
        username: Some("mock-user".into()),
        password: Some("mock-pass".into()),
        sni: None,
        skip_cert_verify: false,
        server_cert_fingerprint_sha256: None,
        alpn: vec!["h2".into()],
        client_identity: None,
        server_cert_verify_name: None,
        client_fingerprint: Default::default(),
        headers: Some("X-Spike-Test:enabled".into()),
        max_streams: 3,
        trust_tunnel: false,
        client_random: None,
    };
    let session = H2Session::from_h2_io(&config, client_io).await.unwrap();
    let reservation = session.try_reserve(3).unwrap();
    let tunnel = session
        .open_udp_tunnel(
            "target.example.test",
            53,
            reservation,
            DEFAULT_HANDSHAKE_TIMEOUT,
        )
        .await
        .unwrap();
    let (mut writer, mut reader) = tunnel.split();
    writer.send_datagram(b"dns-query").await.unwrap();
    drop(writer);
    assert_eq!(reader.recv_datagram().await.unwrap(), b"dns-query");
    stop_server.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn goaway_marks_session_unavailable_for_reuse() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        connection.graceful_shutdown();
        let _ = connection.accept().await;
    });
    let config = H2ConnectConfig {
        server: "proxy.example.test".into(),
        port: 443,
        username: None,
        password: None,
        sni: None,
        skip_cert_verify: false,
        server_cert_fingerprint_sha256: None,
        alpn: vec!["h2".into()],
        client_identity: None,
        server_cert_verify_name: None,
        client_fingerprint: Default::default(),
        headers: None,
        max_streams: 3,
        trust_tunnel: false,
        client_random: None,
    };
    let session = H2Session::from_h2_io(&config, client_io).await.unwrap();
    let reservation = session.try_reserve(3).unwrap();
    let error = match session
        .open_tunnel(
            "target.example.test",
            443,
            reservation,
            DEFAULT_HANDSHAKE_TIMEOUT,
        )
        .await
    {
        Ok(_) => panic!("h2 stream unexpectedly opened after GOAWAY"),
        Err(error) => error,
    };
    assert!(
        error.to_string().contains("h2") || error.to_string().contains("connection"),
        "{error:#}"
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while session.alive() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("h2 client driver did not observe GOAWAY");
    server.await.unwrap();
}

#[tokio::test]
async fn h2_peer_disconnect_releases_a_flow_control_blocked_write() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (disconnect, closed) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut builder = h2::server::Builder::new();
        builder.initial_window_size(0);
        let mut connection = builder.handshake::<_, Bytes>(server_io).await.unwrap();
        let (request, mut response) = connection.accept().await.unwrap().unwrap();
        let send = response
            .send_response(http::Response::new(()), false)
            .unwrap();
        tokio::select! { _ = closed => {}, _ = connection.accept() => {} }
        drop((request, send));
    });
    let session = H2Session::from_h2_io(&test_config(), client_io)
        .await
        .unwrap();
    let mut tunnel = session
        .open_tunnel(
            "target.example.test",
            443,
            session.try_reserve(3).unwrap(),
            DEFAULT_HANDSHAKE_TIMEOUT,
        )
        .await
        .unwrap();
    let write = async {
        use tokio::io::AsyncWriteExt;
        tunnel.write_all(b"blocked write").await
    };
    tokio::pin!(write);
    assert!(futures_util::poll!(&mut write).is_pending());
    disconnect.send(()).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), write)
            .await
            .unwrap()
            .is_err()
    );
    server.await.unwrap();
}

fn test_config() -> H2ConnectConfig {
    H2ConnectConfig {
        server: "proxy.example.test".into(),
        port: 443,
        username: None,
        password: None,
        sni: None,
        skip_cert_verify: false,
        server_cert_fingerprint_sha256: None,
        alpn: vec!["h2".into()],
        client_identity: None,
        server_cert_verify_name: None,
        client_fingerprint: Default::default(),
        headers: None,
        max_streams: 3,
        trust_tunnel: false,
        client_random: None,
    }
}

#[tokio::test]
async fn h2_tunnel_handles_zero_byte_and_leftover_capacity_writes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::time::timeout(Duration::from_secs(5), async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let handler = tokio::spawn(async move {
                assert_eq!(request.method(), Method::CONNECT);
                assert_eq!(
                    request.uri().authority().unwrap().as_str(),
                    "[2001:db8::1]:443"
                );
                let response = Response::builder().status(StatusCode::OK).body(()).unwrap();
                let mut send = respond.send_response(response, false).unwrap();
                let mut body = request.into_body();
                let mut received = Vec::new();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.unwrap();
                    body.flow_control().release_capacity(chunk.len()).unwrap();
                    received.extend_from_slice(&chunk);
                }
                let mut remaining = Bytes::from(received);
                while !remaining.is_empty() {
                    send.reserve_capacity(remaining.len());
                    let cap = poll_fn(|cx| send.poll_capacity(cx)).await.unwrap().unwrap();
                    let piece = remaining.split_to(cap.min(remaining.len()));
                    send.send_data(piece, remaining.is_empty()).unwrap();
                }
            });
            while connection.accept().await.is_some() {}
            handler.await.unwrap();
        });

        let config = test_config();
        let session = H2Session::from_h2_io(&config, client_io).await.unwrap();
        let reservation = session.try_reserve(3).unwrap();
        let mut tunnel = session
            .open_tunnel("[2001:db8::1]", 443, reservation, Duration::from_secs(2))
            .await
            .unwrap();

        // Zero-byte write must return immediately without deadlocking.
        assert_eq!(tunnel.write(&[]).await.unwrap(), 0);

        // Zero-byte read buffer must return immediately.
        assert_eq!(tunnel.read(&mut []).await.unwrap(), 0);

        // Multi-write payload spanning > initial window exercises reserve + leftover capacity.
        let first = b"hello-";
        let second = vec![0x42u8; 40 * 1024];
        tunnel.write_all(first).await.unwrap();
        tunnel.write_all(&second).await.unwrap();
        tunnel.shutdown().await.unwrap();

        let mut echoed = Vec::new();
        tunnel.read_to_end(&mut echoed).await.unwrap();
        let mut expected = first.to_vec();
        expected.extend_from_slice(&second);
        assert_eq!(echoed, expected);

        drop(tunnel);
        drop(session);
        server.await.unwrap();
    })
    .await
    .expect("h2 tunnel write/read timed out");
}

#[tokio::test]
async fn h2_tunnel_poll_write_uses_leftover_capacity_without_pending() {
    use std::task::Waker;

    tokio::time::timeout(Duration::from_secs(5), async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let handler = tokio::spawn(async move {
                let response = Response::builder().status(StatusCode::OK).body(()).unwrap();
                let mut send = respond.send_response(response, false).unwrap();
                let mut body = request.into_body();
                let mut received = Vec::new();
                while received.len() < 8 {
                    let chunk = body.data().await.unwrap().unwrap();
                    body.flow_control().release_capacity(chunk.len()).unwrap();
                    received.extend_from_slice(&chunk);
                }
                assert_eq!(received, b"fourmore");
                send.send_data(Bytes::new(), true).unwrap();
            });
            while connection.accept().await.is_some() {}
            handler.await.unwrap();
        });

        let (sender, conn) = h2::client::handshake(client_io).await.unwrap();
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut ready = sender.clone().ready().await.unwrap();
        let req = Request::builder()
            .method(Method::CONNECT)
            .uri("target.example.test:443")
            .body(())
            .unwrap();
        let (resp, mut send) = ready.send_request(req, false).unwrap();
        let resp = resp.await.unwrap();
        // Pre-reserve more capacity than the first write so leftover capacity remains.
        send.reserve_capacity(32);
        let _ = poll_fn(|cx| send.poll_capacity(cx)).await;
        assert!(send.capacity() >= 8);

        let mut tunnel = H2Tunnel {
            send: Some(send),
            recv: resp.into_body(),
            read_buf: Bytes::new(),
            read_pos: 0,
            _reservation: H2StreamReservation {
                active: Arc::new(AtomicUsize::new(1)),
                activity: Arc::new(H2SessionActivity::new(H2_POOL_IDLE_TTL)),
                counted: false,
            },
        };
        let waker = Waker::noop();
        let mut cx = TaskContext::from_waker(waker);
        assert!(matches!(
            Pin::new(&mut tunnel).poll_write(&mut cx, b"four"),
            Poll::Ready(Ok(4))
        ));
        assert!(tunnel.send.as_ref().unwrap().capacity() >= 4);
        assert!(matches!(
            Pin::new(&mut tunnel).poll_write(&mut cx, b"more"),
            Poll::Ready(Ok(4))
        ));
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tunnel.shutdown().await.unwrap();
        let mut eof = Vec::new();
        tunnel.read_to_end(&mut eof).await.unwrap();
        assert!(eof.is_empty());
        drop(tunnel);
        drop(sender);
        drop(ready);
        server.await.unwrap();
        driver.await.unwrap();
    })
    .await
    .expect("h2 leftover-capacity write test timed out");
}

#[tokio::test]
async fn pool_eviction_prefers_idle_session_over_active_tunnel() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (c1, s1) = tokio::io::duplex(16 * 1024);
        let (c2, s2) = tokio::io::duplex(16 * 1024);
        let h1 = tokio::spawn(async move {
            let mut conn = h2::server::handshake(s1).await.unwrap();
            let _ = conn.accept().await;
        });
        let h2_srv = tokio::spawn(async move {
            let mut conn = h2::server::handshake(s2).await.unwrap();
            let _ = conn.accept().await;
        });

        let config = test_config();
        let active_session = Arc::new(H2Session::from_h2_io(&config, c1).await.unwrap());
        let idle_session = Arc::new(H2Session::from_h2_io(&config, c2).await.unwrap());
        // Hold a stream reservation without holding an extra Arc<H2Session> clone,
        // matching how H2Tunnel stores only H2StreamReservation.
        let _reservation = active_session.try_reserve(3).unwrap();
        assert_eq!(Arc::strong_count(&active_session), 1);

        let opts = crate::runtime::outbound::DialOptions::default();
        let active_key = pool_key(&config, opts, "scope-active");
        let idle_key = pool_key(&config, opts, "scope-idle");

        let older = Instant::now();
        let newer = older + Duration::from_secs(10);
        let mut map = std::collections::HashMap::new();
        map.insert(
            active_key.clone(),
            VecDeque::from([PoolEntry {
                session: active_session,
                last_used: older,
            }]),
        );
        map.insert(
            idle_key.clone(),
            VecDeque::from([PoolEntry {
                session: idle_session,
                last_used: newer,
            }]),
        );

        assert_eq!(eviction_candidate(&map), Some(idle_key));
        drop(map);
        h1.await.unwrap();
        h2_srv.await.unwrap();
    })
    .await
    .expect("pool eviction test timed out");
}

#[tokio::test]
async fn stream_reset_does_not_mark_h2_session_dead() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.unwrap();
            // Reject first stream with RST_STREAM (stream-level error).
            let (_req1, mut respond1) = connection.accept().await.unwrap().unwrap();
            respond1.send_reset(h2::Reason::REFUSED_STREAM);

            // Accept second stream on the same H2 connection.
            let (_req2, mut respond2) = connection.accept().await.unwrap().unwrap();
            let response = Response::builder().status(StatusCode::OK).body(()).unwrap();
            let mut send = respond2.send_response(response, false).unwrap();
            send.send_data(Bytes::new(), true).unwrap();
            let _ = connection.accept().await;
        });

        let config = test_config();
        let session = H2Session::from_h2_io(&config, client_io).await.unwrap();

        let r1 = session.try_reserve(3).unwrap();
        let err = session
            .open_tunnel("target.example.test", 443, r1, Duration::from_secs(2))
            .await
            .err()
            .expect("first stream should fail with RST_STREAM");
        assert!(err.to_string().contains("h2 CONNECT response"), "{err:#}");
        assert!(
            session.alive(),
            "stream-level RST_STREAM must keep session alive"
        );

        let r2 = session.try_reserve(3).unwrap();
        let tunnel = session
            .open_tunnel("target.example.test", 443, r2, Duration::from_secs(2))
            .await
            .expect("second stream on same session should succeed");
        drop(tunnel);
        drop(session);
        server.await.unwrap();
    })
    .await
    .expect("stream reset test timed out");
}

#[tokio::test]
async fn open_tunnel_times_out_stalled_response_without_hanging() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.unwrap();
            let (_req, _respond) = connection.accept().await.unwrap().unwrap();
            let _ = stop_rx.await;
        });

        let config = test_config();
        let session = H2Session::from_h2_io(&config, client_io).await.unwrap();
        let reservation = session.try_reserve(3).unwrap();
        let err = session
            .open_tunnel(
                "target.example.test",
                443,
                reservation,
                Duration::from_millis(50),
            )
            .await
            .err()
            .expect("stalled CONNECT response should time out");
        assert!(err.to_string().contains("timed out"), "{err:#}");
        let _ = stop_tx.send(());
        drop(session);
        server.await.unwrap();
    })
    .await
    .expect("timeout test exceeded outer bound");
}

#[tokio::test]
async fn high_bdp_windows_allow_large_in_flight_transfer_before_client_reads() {
    use tokio::io::AsyncReadExt;

    tokio::time::timeout(Duration::from_secs(5), async {
        // Transfer 512 KiB before the client starts reading; default 64 KiB
        // HTTP/2 windows would stall here, whereas our 2 MiB stream / 8 MiB
        // connection window admits the entire payload immediately.
        let payload_len = 512 * 1024;
        let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
        let server_payload = payload.clone();
        let (client_io, server_io) = tokio::io::duplex(payload_len + 64 * 1024);
        let (sent_all_tx, sent_all_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.unwrap();
            let (_request, mut respond) = connection.accept().await.unwrap().unwrap();
            let handler = tokio::spawn(async move {
                let response = Response::builder().status(StatusCode::OK).body(()).unwrap();
                let mut send = respond.send_response(response, false).unwrap();
                let mut remaining = Bytes::from(server_payload);
                while !remaining.is_empty() {
                    send.reserve_capacity(remaining.len());
                    let cap = poll_fn(|cx| send.poll_capacity(cx)).await.unwrap().unwrap();
                    let piece = remaining.split_to(cap.min(remaining.len()));
                    send.send_data(piece, remaining.is_empty()).unwrap();
                }
                let _ = sent_all_tx.send(());
            });
            while connection.accept().await.is_some() {}
            handler.await.unwrap();
        });

        let config = test_config();
        let session = H2Session::from_h2_io(&config, client_io).await.unwrap();
        let reservation = session.try_reserve(3).unwrap();
        let mut tunnel = session
            .open_tunnel(
                "target.example.test",
                443,
                reservation,
                Duration::from_secs(2),
            )
            .await
            .unwrap();

        // Server must be able to push all 512 KiB BEFORE the client calls read().
        sent_all_rx
            .await
            .expect("server stalled on flow control window < 512 KiB");

        let mut received = Vec::with_capacity(payload_len);
        tunnel.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, payload);

        drop(tunnel);
        let driver = session.into_driver();
        driver.await.unwrap();
        server.await.unwrap();
    })
    .await
    .expect("high-BDP window transfer test timed out");
}

#[tokio::test(start_paused = true)]
async fn keepalive_pings_healthy_peer_and_exits_cleanly_when_senders_drop() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.unwrap();
            while connection.accept().await.is_some() {}
        });

        let config = test_config();
        let session = H2Session::from_h2_io_with_keepalive(
            &config,
            client_io,
            Duration::from_millis(25),
            Duration::from_millis(200),
            H2_POOL_IDLE_TTL,
        )
        .await
        .unwrap();

        // Survive multiple keepalive PING/PONG intervals while idle.
        tokio::time::sleep(Duration::from_millis(90)).await;
        assert!(
            session.alive(),
            "healthy session should remain alive across keepalive PING/PONG rounds"
        );

        // Dropping all senders must let the background driver exit immediately
        // without waiting for another keepalive interval.
        let driver = session.into_driver();
        tokio::time::timeout(Duration::from_secs(1), driver)
            .await
            .expect("h2 driver with keepalive hung after senders dropped")
            .unwrap();
        server.await.unwrap();
    })
    .await
    .expect("keepalive healthy + clean exit test timed out");
}

#[tokio::test(start_paused = true)]
async fn keepalive_marks_session_dead_on_ping_timeout() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let _connection = h2::server::handshake(server_io).await.unwrap();
            // Deliberately stop polling `_connection` to blackhole keepalive PINGs.
            let _ = release_rx.await;
        });

        let config = test_config();
        let session = H2Session::from_h2_io_with_keepalive(
            &config,
            client_io,
            Duration::from_millis(20),
            Duration::from_millis(60),
            H2_POOL_IDLE_TTL,
        )
        .await
        .unwrap();

        while session.alive() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!session.alive());

        let _ = release_tx.send(());
        drop(session);
        server.await.unwrap();
    })
    .await
    .expect("keepalive ping timeout test timed out");
}

#[tokio::test]
async fn atomic_pool_counters_track_inserts_pruning_and_scope_clear() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let scope = format!("mock-atomic-metrics-{}", rand::random::<u64>());
        let (c1, s1) = tokio::io::duplex(16 * 1024);
        let h1 = tokio::spawn(async move {
            let mut conn = h2::server::handshake(s1).await.unwrap();
            let _ = conn.accept().await;
        });

        let config = test_config();
        let opts = crate::runtime::outbound::DialOptions::default();
        let key = pool_key(&config, opts, &scope);
        let session = Arc::new(H2Session::from_h2_io(&config, c1).await.unwrap());

        {
            let mut map = pool().lock().unwrap();
            map.entry(key.clone()).or_default().push_back(PoolEntry {
                session: Arc::clone(&session),
                last_used: Instant::now(),
            });
            POOLED_SESSIONS.fetch_add(1, Ordering::Relaxed);
            publish_pool_metrics(map.len());
        }

        let (reused, reservation) = pooled_session_with_capacity(&key, 3).unwrap();
        assert!(Arc::ptr_eq(&reused, &session));
        assert_eq!(session.active_streams(), 1);
        assert!(ACTIVE_STREAMS.load(Ordering::Relaxed) >= 1);
        drop(reservation);
        assert_eq!(session.active_streams(), 0);

        // Marking dead causes lookup to prune the session and decrement POOLED_SESSIONS.
        session.mark_dead();
        assert!(pooled_session_with_capacity(&key, 3).is_none());
        {
            let map = pool().lock().unwrap();
            assert!(!map.contains_key(&key));
            let expected_total: usize = map.values().map(VecDeque::len).sum();
            assert_eq!(POOLED_SESSIONS.load(Ordering::Relaxed), expected_total);
        }

        // Re-insert and confirm `clear_session_scopes` removes the scope and updates POOLED_SESSIONS.
        {
            let mut map = pool().lock().unwrap();
            map.entry(key.clone()).or_default().push_back(PoolEntry {
                session: Arc::clone(&session),
                last_used: Instant::now(),
            });
            POOLED_SESSIONS.fetch_add(1, Ordering::Relaxed);
            publish_pool_metrics(map.len());
        }
        clear_session_scopes(&scope);
        {
            let map = pool().lock().unwrap();
            assert!(!map.contains_key(&key));
            let expected_total: usize = map.values().map(VecDeque::len).sum();
            assert_eq!(POOLED_SESSIONS.load(Ordering::Relaxed), expected_total);
        }
        drop(reused);
        drop(session);
        h1.await.unwrap();
    })
    .await
    .expect("atomic pool metrics test timed out");
}

#[tokio::test(start_paused = true)]
async fn idle_session_expires_after_ttl_instead_of_pinging_indefinitely() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.unwrap();
            while connection.accept().await.is_some() {}
        });

        let config = test_config();
        let session = H2Session::from_h2_io_with_keepalive(
            &config,
            client_io,
            Duration::from_millis(20),
            Duration::from_millis(200),
            Duration::from_millis(70),
        )
        .await
        .unwrap();

        // Active stream must keep the session alive past idle_ttl.
        let reservation = session.try_reserve(3).unwrap();
        tokio::time::sleep(Duration::from_millis(95)).await;
        assert!(
            session.alive(),
            "active stream must prevent idle TTL expiration"
        );
        drop(reservation);

        // Once active == 0, driver must expire after idle_ttl (even with healthy
        // 20ms keepalive PING/PONG traffic) and close the connection cleanly.
        while session.alive() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!session.alive());

        // Driver closed the underlying H2 IO even while `session` is still held.
        server.await.unwrap();
        let driver = session.into_driver();
        driver.await.unwrap();
    })
    .await
    .expect("idle TTL driver expiration test timed out");
}

#[tokio::test(start_paused = true)]
async fn pooled_session_prunes_idle_expired_entry() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let scope = format!("mock-idle-ttl-prune-{}", rand::random::<u64>());
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let _ = conn.accept().await;
        });

        let config = test_config();
        let opts = crate::runtime::outbound::DialOptions::default();
        let key = pool_key(&config, opts, &scope);
        let session = Arc::new(H2Session::from_h2_io(&config, client_io).await.unwrap());

        {
            let mut map = pool().lock().unwrap();
            map.entry(key.clone()).or_default().push_back(PoolEntry {
                session: Arc::clone(&session),
                last_used: Instant::now(),
            });
            POOLED_SESSIONS.fetch_add(1, Ordering::Relaxed);
            publish_pool_metrics(map.len());
        }

        // Wait briefly, then shrink idle TTL below elapsed idle time while the
        // background driver is still sleeping on the original 30s/90s schedule.
        tokio::time::sleep(Duration::from_millis(25)).await;
        session.set_idle_ttl(Duration::from_millis(10));
        assert!(session.alive());
        assert!(session.is_idle_expired());

        assert!(pooled_session_with_capacity(&key, 3).is_none());
        assert!(
            !session.alive(),
            "lookup must mark idle-expired pooled session dead"
        );
        {
            let map = pool().lock().unwrap();
            assert!(!map.contains_key(&key));
            let expected_total: usize = map.values().map(VecDeque::len).sum();
            assert_eq!(POOLED_SESSIONS.load(Ordering::Relaxed), expected_total);
        }

        drop(session);
        server.await.unwrap();
    })
    .await
    .expect("pool idle TTL pruning test timed out");
}

#[tokio::test(start_paused = true)]
async fn downlink_traffic_keeps_busy_session_alive_across_delayed_pong_and_stalled_peer_times_out()
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::time::timeout(Duration::from_secs(5), async {
        let (client_io, bridge_client) = tokio::io::duplex(64 * 1024);
        let (bridge_server, server_io) = tokio::io::duplex(64 * 1024);

        let hold_pongs = Arc::new(AtomicBool::new(true));
        let send_data = Arc::new(AtomicBool::new(true));
        let stop_server = Arc::new(AtomicBool::new(false));
        let held_pongs = Arc::new(AtomicUsize::new(0));
        let forwarded_pongs = Arc::new(AtomicUsize::new(0));

        let relay = {
            let hold_pongs = Arc::clone(&hold_pongs);
            let held_pongs = Arc::clone(&held_pongs);
            let forwarded_pongs = Arc::clone(&forwarded_pongs);
            tokio::spawn(async move {
                let (mut c_read, mut c_write) = tokio::io::split(bridge_client);
                let (mut s_read, mut s_write) = tokio::io::split(bridge_server);
                let c_to_s = tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut c_read, &mut s_write).await;
                    let _ = s_write.shutdown().await;
                });
                let s_to_c = tokio::spawn(async move {
                    let mut buffered_pongs: Vec<Vec<u8>> = Vec::new();
                    let mut hdr = [0u8; 9];
                    while s_read.read_exact(&mut hdr).await.is_ok() {
                        let len = u32::from_be_bytes([0, hdr[0], hdr[1], hdr[2]]) as usize;
                        let mut frame = vec![0u8; 9 + len];
                        frame[..9].copy_from_slice(&hdr);
                        if len > 0 && s_read.read_exact(&mut frame[9..]).await.is_err() {
                            break;
                        }
                        if !hold_pongs.load(Ordering::Acquire) && !buffered_pongs.is_empty() {
                            for pong in buffered_pongs.drain(..) {
                                if c_write.write_all(&pong).await.is_err() {
                                    return;
                                }
                                forwarded_pongs.fetch_add(1, Ordering::Release);
                            }
                        }
                        let is_pong = hdr[3] == 0x06 && (hdr[4] & 0x01) != 0;
                        if is_pong && hold_pongs.load(Ordering::Acquire) {
                            buffered_pongs.push(frame);
                            held_pongs.fetch_add(1, Ordering::Release);
                        } else {
                            if c_write.write_all(&frame).await.is_err() {
                                break;
                            }
                            if is_pong {
                                forwarded_pongs.fetch_add(1, Ordering::Release);
                            }
                        }
                    }
                    let _ = c_write.shutdown().await;
                });
                let _ = tokio::join!(c_to_s, s_to_c);
            })
        };

        let server = {
            let send_data = Arc::clone(&send_data);
            let stop_server = Arc::clone(&stop_server);
            tokio::spawn(async move {
                let mut connection = h2::server::handshake(server_io).await.unwrap();
                let (_req, mut respond) = connection.accept().await.unwrap().unwrap();
                let handler_stop = Arc::clone(&stop_server);
                let handler = tokio::spawn(async move {
                    let response = Response::builder().status(StatusCode::OK).body(()).unwrap();
                    let mut send = respond.send_response(response, false).unwrap();
                    let chunk = Bytes::from(vec![0x5Au8; 1024]);
                    while !handler_stop.load(Ordering::Acquire) {
                        if send_data.load(Ordering::Acquire) {
                            send.reserve_capacity(chunk.len());
                            match poll_fn(|cx| send.poll_capacity(cx)).await {
                                Some(Ok(cap)) if cap > 0 => {
                                    let piece = chunk.slice(..cap.min(chunk.len()));
                                    if send.send_data(piece, false).is_err() {
                                        break;
                                    }
                                }
                                _ => break,
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                });
                while connection.accept().await.is_some() {}
                stop_server.store(true, Ordering::Release);
                handler.await.unwrap();
            })
        };

        let config = test_config();
        let session = H2Session::from_h2_io_with_keepalive(
            &config,
            client_io,
            Duration::from_millis(25),
            Duration::from_millis(50),
            H2_POOL_IDLE_TTL,
        )
        .await
        .unwrap();
        let reservation = session.try_reserve(3).unwrap();
        let mut tunnel = session
            .open_tunnel(
                "target.example.test",
                443,
                reservation,
                Duration::from_secs(2),
            )
            .await
            .unwrap();

        let rx_total = Arc::new(AtomicUsize::new(0));
        let reader = {
            let rx_total = Arc::clone(&rx_total);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = tunnel.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    rx_total.fetch_add(n, Ordering::Release);
                }
            })
        };

        // Phase 1: PONG is held while active downlink DATA arrives across >2 PING
        // timeout windows; session must stay alive and keep streaming cleanly.
        while held_pongs.load(Ordering::Acquire) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(140)).await;
        assert!(
            session.alive(),
            "active downlink traffic must keep session alive when PONG is delayed"
        );
        assert!(rx_total.load(Ordering::Acquire) > 0);

        // Phase 2: release delayed PONG; driver must clear pending PING and complete
        // a subsequent PING/PONG round-trip without SendPingWhilePending errors.
        hold_pongs.store(false, Ordering::Release);
        while forwarded_pongs.load(Ordering::Acquire) < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(session.alive());

        // Phase 3: withhold PONG AND stop downlink DATA; a truly stalled peer with
        // zero inbound bytes must still time out and mark the session dead.
        hold_pongs.store(true, Ordering::Release);
        send_data.store(false, Ordering::Release);
        while session.alive() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!session.alive());

        stop_server.store(true, Ordering::Release);
        drop(session);
        let _ = tokio::join!(reader, relay, server);
    })
    .await
    .expect("downlink RX liveness + stalled peer timeout test timed out");
}
