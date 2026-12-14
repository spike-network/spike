use super::*;

#[tokio::test]
async fn outbound_pooled_doq_and_doh3_evict_blackholed_sessions_and_redial() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let doq_test = async {
            let endpoint = encrypted_quic_test_endpoint("mock-outbound-doq.example.test", b"doq");
            let port = endpoint.local_addr().unwrap().port();
            let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let server_connections = Arc::clone(&connections);
            let server = tokio::spawn(async move {
                let incoming1 = endpoint.accept().await.expect("first outbound DoQ");
                server_connections.fetch_add(1, Ordering::SeqCst);
                let conn1 = incoming1.await.unwrap();
                let (mut send1, mut recv1) = conn1.accept_bi().await.unwrap();
                let len1 = recv1.read_u16().await.unwrap() as usize;
                let mut q1 = vec![0; len1];
                recv1.read_exact(&mut q1).await.unwrap();
                let r1 = a_response(&q1, Ipv4Addr::new(198, 51, 100, 71));
                send1
                    .write_all(&(r1.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                send1.write_all(&r1).await.unwrap();
                send1.finish().unwrap();
                let _ = send1.stopped().await;

                // Accept second query on conn1 and hold it silently (blackhole).
                let held = conn1.accept_bi().await.unwrap();

                let incoming2 = endpoint.accept().await.expect("second outbound DoQ");
                server_connections.fetch_add(1, Ordering::SeqCst);
                let conn2 = incoming2.await.unwrap();
                let (mut send2, mut recv2) = conn2.accept_bi().await.unwrap();
                let len2 = recv2.read_u16().await.unwrap() as usize;
                let mut q2 = vec![0; len2];
                recv2.read_exact(&mut q2).await.unwrap();
                let r2 = a_response(&q2, Ipv4Addr::new(198, 51, 100, 72));
                send2
                    .write_all(&(r2.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                send2.write_all(&r2).await.unwrap();
                send2.finish().unwrap();
                let _ = send2.stopped().await;
                (endpoint, conn1, conn2, held)
            });

            let upstream = EncryptedUpstream::Doq {
                host: "mock-outbound-doq.example.test".into(),
                port,
            };
            let resolver = outbound_resolver(
                DnsConfig {
                    follow_outbound: true,
                    skip_cert_verify: true,
                    static_hosts: loopback_static_host("mock-outbound-doq.example.test"),
                    ..test_encrypted_config(vec![upstream.clone()])
                },
                "[Rule]\nPROTOCOL,DOQ,DIRECT\nFINAL,REJECT\n",
                None,
            )
            .await;

            let q1 = build_query("outbound-doq-warm.example.test", 1).unwrap();
            assert_eq!(
                resolver
                    .exchange_validated(&upstream, &q1, 1)
                    .await
                    .unwrap()
                    .ips,
                vec![IpAddr::from([198, 51, 100, 71])]
            );
            let q2 = build_query("outbound-doq-blackhole.example.test", 1).unwrap();
            assert_eq!(
                resolver
                    .exchange_validated(&upstream, &q2, 1)
                    .await
                    .unwrap()
                    .ips,
                vec![IpAddr::from([198, 51, 100, 72])]
            );
            let _keep = server.await.unwrap();
            assert_eq!(connections.load(Ordering::SeqCst), 2);
        };

        let doh3_test = async {
            let endpoint = encrypted_quic_test_endpoint("mock-outbound-doh3.example.test", b"h3");
            let port = endpoint.local_addr().unwrap().port();
            let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let server_connections = Arc::clone(&connections);
            let server = tokio::spawn(async move {
                let incoming1 = endpoint.accept().await.expect("first outbound DoH3");
                server_connections.fetch_add(1, Ordering::SeqCst);
                let conn1 = incoming1.await.unwrap();
                let conn1_guard = conn1.clone();
                let mut h3_1 = h3::server::Connection::new(h3_quinn::Connection::new(conn1))
                    .await
                    .unwrap();
                let req1 = h3_1.accept().await.unwrap().unwrap();
                let (_r, mut s1) = req1.resolve_request().await.unwrap();
                let mut q1 = Vec::new();
                while let Some(mut chunk) = s1.recv_data().await.unwrap() {
                    while chunk.has_remaining() {
                        let bytes = chunk.chunk();
                        q1.extend_from_slice(bytes);
                        let len = bytes.len();
                        chunk.advance(len);
                    }
                }
                let r1 = a_response(&q1, Ipv4Addr::new(198, 51, 100, 81));
                s1.send_response(
                    http::Response::builder()
                        .status(http::StatusCode::OK)
                        .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
                s1.send_data(Bytes::from(r1)).await.unwrap();
                s1.finish().await.unwrap();

                // Accept second query on conn1 and hold it silently (blackhole).
                let held = h3_1.accept().await.unwrap().unwrap();
                let (_r2, held_stream) = held.resolve_request().await.unwrap();

                let incoming2 = endpoint.accept().await.expect("second outbound DoH3");
                server_connections.fetch_add(1, Ordering::SeqCst);
                let conn2 = incoming2.await.unwrap();
                let conn2_guard = conn2.clone();
                let mut h3_2 = h3::server::Connection::new(h3_quinn::Connection::new(conn2))
                    .await
                    .unwrap();
                let req2 = h3_2.accept().await.unwrap().unwrap();
                let (_r3, mut s2) = req2.resolve_request().await.unwrap();
                let mut q2 = Vec::new();
                while let Some(mut chunk) = s2.recv_data().await.unwrap() {
                    while chunk.has_remaining() {
                        let bytes = chunk.chunk();
                        q2.extend_from_slice(bytes);
                        let len = bytes.len();
                        chunk.advance(len);
                    }
                }
                let r2 = a_response(&q2, Ipv4Addr::new(198, 51, 100, 82));
                s2.send_response(
                    http::Response::builder()
                        .status(http::StatusCode::OK)
                        .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
                s2.send_data(Bytes::from(r2)).await.unwrap();
                s2.finish().await.unwrap();
                (endpoint, conn1_guard, h3_1, conn2_guard, h3_2, held_stream)
            });

            let upstream = EncryptedUpstream::Doh3 {
                url: format!("h3://mock-outbound-doh3.example.test:{port}/dns-query"),
            };
            let resolver = outbound_resolver(
                DnsConfig {
                    follow_outbound: true,
                    skip_cert_verify: true,
                    static_hosts: loopback_static_host("mock-outbound-doh3.example.test"),
                    ..test_encrypted_config(vec![upstream.clone()])
                },
                "[Rule]\nPROTOCOL,DOH3,DIRECT\nFINAL,REJECT\n",
                None,
            )
            .await;

            let q1 = build_query("outbound-doh3-warm.example.test", 1).unwrap();
            assert_eq!(
                resolver
                    .exchange_validated(&upstream, &q1, 1)
                    .await
                    .unwrap()
                    .ips,
                vec![IpAddr::from([198, 51, 100, 81])]
            );
            let q2 = build_query("outbound-doh3-blackhole.example.test", 1).unwrap();
            assert_eq!(
                resolver
                    .exchange_validated(&upstream, &q2, 1)
                    .await
                    .unwrap()
                    .ips,
                vec![IpAddr::from([198, 51, 100, 82])]
            );
            let _keep = server.await.unwrap();
            assert_eq!(connections.load(Ordering::SeqCst), 2);
        };

        tokio::join!(doq_test, doh3_test);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn outbound_doh3_normalizes_ipv6_literal_and_trailing_dot_host_for_routing() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // 1. Bracketed IPv6 literal must be routed as `2001:db8::53` so IP-CIDR6 matches
        //    during unresolved route lookup instead of falling through to FINAL.
        let ipv6_upstream = EncryptedUpstream::Doh3 {
            url: "h3://[2001:db8::53]/dns-query".to_string(),
        };
        let ipv6_resolver = outbound_resolver(
            DnsConfig {
                ipv6: true,
                follow_outbound: true,
                skip_cert_verify: true,
                ..test_encrypted_config(vec![ipv6_upstream.clone()])
            },
            "[Rule]\nIP-CIDR6,2001:db8::/32,REJECT,no-resolve\nFINAL,DIRECT\n",
            None,
        )
        .await;
        let query = build_query("ipv6-doh3-route.example.test", 1).unwrap();
        let err = ipv6_resolver
            .exchange_validated(&ipv6_upstream, &query, 1)
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("rejected"),
            "expected IP-CIDR6 REJECT for normalized IPv6 DoH3 literal, got: {err:#}"
        );

        // 2. Trailing-dot host in DoH3 URL must be routed using the normalized host
        //    (without the trailing dot), including exact host checks in rule scripts.
        let endpoint = encrypted_quic_test_endpoint("mock-doh3-dot.example.test", b"h3");
        let port = endpoint.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let incoming = endpoint.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            let mut h3 = h3::server::builder()
                .build::<_, Bytes>(h3_quinn::Connection::new(conn))
                .await
                .unwrap();
            let resolver = h3.accept().await.unwrap().unwrap();
            let (_req, mut stream) = resolver.resolve_request().await.unwrap();
            let mut body = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                body.extend_from_slice(chunk.chunk());
                chunk.advance(chunk.remaining());
            }
            let reply = a_response(&body, Ipv4Addr::new(198, 51, 100, 91));
            stream
                .send_response(
                    hyper::Response::builder()
                        .status(200)
                        .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            stream.send_data(Bytes::from(reply)).await.unwrap();
            stream.finish().await.unwrap();
            (endpoint, h3)
        });

        let trailing_dot_upstream = EncryptedUpstream::Doh3 {
            url: format!("h3://mock-doh3-dot.example.test.:{port}/dns-query"),
        };
        let dot_resolver = outbound_resolver(
            DnsConfig {
                follow_outbound: true,
                skip_cert_verify: true,
                static_hosts: loopback_static_host("mock-doh3-dot.example.test"),
                ..test_encrypted_config(vec![trailing_dot_upstream.clone()])
            },
            "[Rule]\nDOMAIN,mock-doh3-dot.example.test,DIRECT\nFINAL,REJECT\n",
            None,
        )
        .await;

        let dot_query = build_query("trailing-dot-doh3.example.test", 1).unwrap();
        assert_eq!(
            dot_resolver
                .exchange_validated(&trailing_dot_upstream, &dot_query, 1)
                .await
                .unwrap()
                .ips,
            vec![IpAddr::from([198, 51, 100, 91])]
        );
        let _keep = server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pooled_doq_and_doh3_sessions_close_and_evict_when_idle() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let doq_test = async {
            let endpoint = encrypted_quic_test_endpoint("mock-doq-idle.example.test", b"doq");
            let port = endpoint.local_addr().unwrap().port();
            let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let server_connections = Arc::clone(&connections);
            let conn1_closed = Arc::new(tokio::sync::Notify::new());
            let server_conn1_closed = Arc::clone(&conn1_closed);

            let server = tokio::spawn(async move {
                let incoming1 = endpoint.accept().await.expect("first DoQ client");
                server_connections.fetch_add(1, Ordering::SeqCst);
                let conn1 = incoming1.await.expect("first DoQ handshake");
                for _ in 0..2 {
                    let (mut send, mut recv) = conn1.accept_bi().await.unwrap();
                    let len = recv.read_u16().await.unwrap() as usize;
                    let mut q = vec![0; len];
                    recv.read_exact(&mut q).await.unwrap();
                    let resp = a_response(&q, Ipv4Addr::new(192, 0, 2, 11));
                    send.write_all(&(resp.len() as u16).to_be_bytes())
                        .await
                        .unwrap();
                    send.write_all(&resp).await.unwrap();
                    send.finish().unwrap();
                    let _ = send.stopped().await;
                }
                // Wait for the client's idle reaper to close conn1 with no further queries.
                let close_err = conn1.closed().await;
                assert!(
                    matches!(
                        close_err,
                        quinn::ConnectionError::ApplicationClosed(ref frame)
                            if frame.reason.as_ref() == b"idle"
                    ),
                    "expected idle close on DoQ conn1, got {close_err:?}"
                );
                server_conn1_closed.notify_one();

                let incoming2 = endpoint.accept().await.expect("second DoQ client");
                server_connections.fetch_add(1, Ordering::SeqCst);
                let conn2 = incoming2.await.expect("second DoQ handshake");
                let (mut send, mut recv) = conn2.accept_bi().await.unwrap();
                let len = recv.read_u16().await.unwrap() as usize;
                let mut q = vec![0; len];
                recv.read_exact(&mut q).await.unwrap();
                let resp = a_response(&q, Ipv4Addr::new(192, 0, 2, 12));
                send.write_all(&(resp.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                send.write_all(&resp).await.unwrap();
                send.finish().unwrap();
                let _ = send.stopped().await;
                // Dropping the resolver must also close conn2 promptly.
                let _ = conn2.closed().await;
                endpoint
            });

            let upstream = EncryptedUpstream::Doq {
                host: "mock-doq-idle.example.test".into(),
                port,
            };
            let resolver = DnsResolver::new(DnsConfig {
                skip_cert_verify: true,
                static_hosts: loopback_static_host("mock-doq-idle.example.test"),
                ..test_encrypted_config(vec![upstream.clone()])
            });
            assert_eq!(resolver.quic_pool_idle_ttl(), Duration::from_secs(90));
            resolver.set_quic_pool_idle_ttl(Duration::from_millis(80));

            let q1 = build_query("doq-idle-1.example.test", 1).unwrap();
            assert_eq!(
                resolver
                    .exchange_validated(&upstream, &q1, 1)
                    .await
                    .unwrap()
                    .ips,
                vec![IpAddr::from([192, 0, 2, 11])]
            );
            assert_eq!(resolver.quic_pool_tracked_counts(), (1, 0));

            // A query before the idle TTL refreshes last_used and reuses conn1.
            tokio::time::sleep(Duration::from_millis(35)).await;
            let q2 = build_query("doq-idle-2.example.test", 1).unwrap();
            assert_eq!(
                resolver
                    .exchange_validated(&upstream, &q2, 1)
                    .await
                    .unwrap()
                    .ips,
                vec![IpAddr::from([192, 0, 2, 11])]
            );
            assert_eq!(connections.load(Ordering::SeqCst), 1);

            // With no further queries, the active reaper closes and evicts conn1.
            conn1_closed.notified().await;
            while resolver.quic_pool_tracked_counts().0 != 0 || resolver.quic_pool_reaper_running()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }

            // A new query after idle eviction dials a fresh DoQ connection.
            resolver.set_quic_pool_idle_ttl(Duration::from_secs(90));
            let q3 = build_query("doq-idle-3.example.test", 1).unwrap();
            assert_eq!(
                resolver
                    .exchange_validated(&upstream, &q3, 1)
                    .await
                    .unwrap()
                    .ips,
                vec![IpAddr::from([192, 0, 2, 12])]
            );
            assert_eq!(connections.load(Ordering::SeqCst), 2);
            assert_eq!(Arc::strong_count(&resolver), 1);
            drop(resolver);
            let _ep = server.await.unwrap();
        };

        let doh3_test = async {
            let endpoint = encrypted_quic_test_endpoint("mock-doh3-idle.example.test", b"h3");
            let port = endpoint.local_addr().unwrap().port();
            let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let server_connections = Arc::clone(&connections);
            let conn1_closed = Arc::new(tokio::sync::Notify::new());
            let server_conn1_closed = Arc::clone(&conn1_closed);

            let server = tokio::spawn(async move {
                let incoming1 = endpoint.accept().await.expect("first DoH3 client");
                server_connections.fetch_add(1, Ordering::SeqCst);
                let conn1 = incoming1.await.expect("first DoH3 handshake");
                let conn1_guard = conn1.clone();
                let mut h3_1 = h3::server::Connection::new(h3_quinn::Connection::new(conn1))
                    .await
                    .unwrap();
                for _ in 0..2 {
                    let req = h3_1.accept().await.unwrap().expect("DoH3 request");
                    let (_r, mut stream) = req.resolve_request().await.unwrap();
                    let mut q = Vec::new();
                    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                        while chunk.has_remaining() {
                            let bytes = chunk.chunk();
                            q.extend_from_slice(bytes);
                            let len = bytes.len();
                            chunk.advance(len);
                        }
                    }
                    let resp = a_response(&q, Ipv4Addr::new(192, 0, 2, 21));
                    stream
                        .send_response(
                            http::Response::builder()
                                .status(http::StatusCode::OK)
                                .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                                .body(())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    stream.send_data(Bytes::from(resp)).await.unwrap();
                    stream.finish().await.unwrap();
                }
                let close_err = conn1_guard.closed().await;
                assert!(
                    matches!(
                        close_err,
                        quinn::ConnectionError::ApplicationClosed(ref frame)
                            if frame.reason.as_ref() == b"idle"
                    ),
                    "expected idle close on DoH3 conn1, got {close_err:?}"
                );
                server_conn1_closed.notify_one();

                let incoming2 = endpoint.accept().await.expect("second DoH3 client");
                server_connections.fetch_add(1, Ordering::SeqCst);
                let conn2 = incoming2.await.expect("second DoH3 handshake");
                let conn2_guard = conn2.clone();
                let mut h3_2 = h3::server::Connection::new(h3_quinn::Connection::new(conn2))
                    .await
                    .unwrap();
                let req = h3_2.accept().await.unwrap().expect("second DoH3 request");
                let (_r, mut stream) = req.resolve_request().await.unwrap();
                let mut q = Vec::new();
                while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                    while chunk.has_remaining() {
                        let bytes = chunk.chunk();
                        q.extend_from_slice(bytes);
                        let len = bytes.len();
                        chunk.advance(len);
                    }
                }
                let resp = a_response(&q, Ipv4Addr::new(192, 0, 2, 22));
                stream
                    .send_response(
                        http::Response::builder()
                            .status(http::StatusCode::OK)
                            .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                            .body(())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                stream.send_data(Bytes::from(resp)).await.unwrap();
                stream.finish().await.unwrap();
                let _ = conn2_guard.closed().await;
                (endpoint, h3_1, h3_2)
            });

            let upstream = EncryptedUpstream::Doh3 {
                url: format!("h3://mock-doh3-idle.example.test:{port}/dns-query"),
            };
            let resolver = DnsResolver::new(DnsConfig {
                skip_cert_verify: true,
                static_hosts: loopback_static_host("mock-doh3-idle.example.test"),
                ..test_encrypted_config(vec![upstream.clone()])
            });
            assert_eq!(resolver.quic_pool_idle_ttl(), Duration::from_secs(90));
            resolver.set_quic_pool_idle_ttl(Duration::from_millis(80));

            let q1 = build_query("doh3-idle-1.example.test", 1).unwrap();
            assert_eq!(
                resolver
                    .exchange_validated(&upstream, &q1, 1)
                    .await
                    .unwrap()
                    .ips,
                vec![IpAddr::from([192, 0, 2, 21])]
            );
            assert_eq!(resolver.quic_pool_tracked_counts(), (0, 1));

            tokio::time::sleep(Duration::from_millis(35)).await;
            let q2 = build_query("doh3-idle-2.example.test", 1).unwrap();
            assert_eq!(
                resolver
                    .exchange_validated(&upstream, &q2, 1)
                    .await
                    .unwrap()
                    .ips,
                vec![IpAddr::from([192, 0, 2, 21])]
            );
            assert_eq!(connections.load(Ordering::SeqCst), 1);

            conn1_closed.notified().await;
            while resolver.quic_pool_tracked_counts().1 != 0 || resolver.quic_pool_reaper_running()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }

            resolver.set_quic_pool_idle_ttl(Duration::from_secs(90));
            let q3 = build_query("doh3-idle-3.example.test", 1).unwrap();
            assert_eq!(
                resolver
                    .exchange_validated(&upstream, &q3, 1)
                    .await
                    .unwrap()
                    .ips,
                vec![IpAddr::from([192, 0, 2, 22])]
            );
            assert_eq!(connections.load(Ordering::SeqCst), 2);
            assert_eq!(Arc::strong_count(&resolver), 1);
            drop(resolver);
            let _keep = server.await.unwrap();
        };

        tokio::join!(doq_test, doh3_test);
    })
    .await
    .unwrap();
}

struct WriteCountingStream<S> {
    inner: S,
    writes: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

impl<S> WriteCountingStream<S> {
    fn new(inner: S) -> (Self, Arc<std::sync::Mutex<Vec<Vec<u8>>>>) {
        let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
        (
            Self {
                inner,
                writes: Arc::clone(&writes),
            },
            writes,
        )
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for WriteCountingStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WriteCountingStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let result = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(written)) = &result
            && *written > 0
        {
            self.writes.lock().unwrap().push(buf[..*written].to_vec());
        }
        result
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn tcp_dot_and_doq_send_length_and_query_in_single_write() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // 1. TCP: both stack fast path and >512B heap fallback write [len_be, query] in one call.
        let small_query = build_query("single-write.example.test", 1).unwrap();
        let mut large_query = build_query("large-frame.example.test", 1).unwrap();
        large_query[10..12].copy_from_slice(&1u16.to_be_bytes());
        large_query.push(0);
        large_query.extend_from_slice(&41u16.to_be_bytes());
        large_query.extend_from_slice(&EDNS0_UDP_PAYLOAD_SIZE.to_be_bytes());
        large_query.extend_from_slice(&0u32.to_be_bytes());
        large_query.extend_from_slice(&540u16.to_be_bytes());
        large_query.extend(std::iter::repeat_n(0u8, 540));
        assert!(large_query.len() > 512);

        for query in [&small_query, &large_query] {
            let (client_io, mut server_io) = tokio::io::duplex(4096);
            let (mut counted, writes) = WriteCountingStream::new(client_io);
            let server = tokio::spawn(async move {
                let wire = read_dot_query(&mut server_io).await;
                let reply = a_response(&wire, Ipv4Addr::new(192, 0, 2, 60));
                server_io.write_u16(reply.len() as u16).await.unwrap();
                server_io.write_all(&reply).await.unwrap();
                server_io.flush().await.unwrap();
            });
            let reply = dns_tcp_exchange(&mut counted, query).await.unwrap();
            validate_dns_response(query, &reply).unwrap();
            server.await.unwrap();

            let recorded = writes.lock().unwrap();
            assert_eq!(
                recorded.len(),
                1,
                "TCP DNS must coalesce length prefix and query into one write"
            );
            assert_eq!(&recorded[0][..2], &(query.len() as u16).to_be_bytes());
            assert_eq!(&recorded[0][2..], query.as_slice());
        }

        // 2. DoT: one TLS record / one underlying transport write after handshake.
        let (client_io, server_io) = tokio::io::duplex(8192);
        let (counted_client, dot_writes) = WriteCountingStream::new(client_io);
        let acceptor = dot_test_acceptor();
        let connector = tokio_rustls::TlsConnector::from(build_tls_client(true).unwrap());
        let server_name = rustls_pki_types::ServerName::try_from("dot.test".to_string()).unwrap();
        let (client_tls, server_tls) = tokio::join!(
            connector.connect(server_name, counted_client),
            acceptor.accept(server_io),
        );
        let mut client_tls = client_tls.unwrap();
        let mut server_tls = server_tls.unwrap();
        dot_writes.lock().unwrap().clear();

        let expected_dot_len = small_query.len() + 2;
        let dot_server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let read = server_tls.read(&mut buf).await.unwrap();
            assert_eq!(
                read, expected_dot_len,
                "DoT peer must receive [len_be, query] in a single TLS record"
            );
            let reply = a_response(&buf[2..read], Ipv4Addr::new(192, 0, 2, 61));
            server_tls.write_u16(reply.len() as u16).await.unwrap();
            server_tls.write_all(&reply).await.unwrap();
            server_tls.flush().await.unwrap();
        });
        let dot_reply = dns_tcp_exchange(&mut client_tls, &small_query)
            .await
            .unwrap();
        validate_dns_response(&small_query, &dot_reply).unwrap();
        dot_server.await.unwrap();
        assert_eq!(
            dot_writes.lock().unwrap().len(),
            1,
            "DoT query must emit a single underlying TLS record write"
        );

        // 3. DoQ: single write with zeroed TXID (stack & heap) and single QUIC stream chunk.
        for query in [&small_query, &large_query] {
            let (client_io, mut server_io) = tokio::io::duplex(4096);
            let (mut counted, writes) = WriteCountingStream::new(client_io);
            let reader = tokio::spawn(async move {
                let mut buf = Vec::new();
                server_io.read_to_end(&mut buf).await.unwrap();
                buf
            });
            write_doq_query_frame(&mut counted, query).await.unwrap();
            counted.shutdown().await.unwrap();
            let received = reader.await.unwrap();
            let recorded = writes.lock().unwrap();
            assert_eq!(
                recorded.len(),
                1,
                "DoQ framing must send length and query in one write"
            );
            assert_eq!(recorded[0], received);
            assert_eq!(&recorded[0][..2], &(query.len() as u16).to_be_bytes());
            assert_eq!(&recorded[0][2..4], &[0, 0]);
            assert_eq!(&recorded[0][4..], &query[2..]);
        }

        let endpoint = encrypted_quic_test_endpoint("mock-doq-single.example.test", b"doq");
        let port = endpoint.local_addr().unwrap().port();
        let expected_doq_query = small_query.clone();
        let doq_server = tokio::spawn(async move {
            let incoming = endpoint.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let first_chunk = recv
                .read_chunk(usize::MAX, true)
                .await
                .unwrap()
                .expect("missing DoQ query chunk");
            assert_eq!(first_chunk.bytes.len(), expected_doq_query.len() + 2);
            assert_eq!(
                &first_chunk.bytes[..2],
                &(expected_doq_query.len() as u16).to_be_bytes()
            );
            assert_eq!(&first_chunk.bytes[2..4], &[0, 0]);
            assert_eq!(&first_chunk.bytes[4..], &expected_doq_query[2..]);
            assert!(recv.read_chunk(16, true).await.unwrap().is_none());

            let mut reply = a_response(&first_chunk.bytes[2..], Ipv4Addr::new(192, 0, 2, 62));
            reply[0..2].fill(0);
            let mut framed = Vec::with_capacity(reply.len() + 2);
            framed.extend_from_slice(&(reply.len() as u16).to_be_bytes());
            framed.extend_from_slice(&reply);
            send.write_all(&framed).await.unwrap();
            send.finish().unwrap();
            let _ = conn.closed().await;
            endpoint
        });
        let session = connect_doq_direct(
            "mock-doq-single.example.test",
            port,
            true,
            ResolvedAddresses::resolved([IpAddr::V4(Ipv4Addr::LOCALHOST)]),
            None,
        )
        .await
        .unwrap();
        let doq_reply = doq_exchange(&session.connection, &small_query)
            .await
            .unwrap();
        validate_dns_response(&small_query, &doq_reply).unwrap();
        assert_eq!(
            parse_answers(&doq_reply, 1).unwrap().ips,
            vec![IpAddr::from([192, 0, 2, 62])]
        );
        session.connection.close(0u32.into(), b"done");
        let _endpoint = doq_server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_dns_appends_edns0_1232_accepts_large_replies_and_retries_on_formerr_or_badvers() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // 1. Helper appends a single 1232B OPT RR and does not duplicate an existing OPT.
        let base_query = build_query("edns-helper.example.test", 1).unwrap();
        let edns_query = append_edns0_opt(&base_query).expect("appends OPT");
        assert_eq!(edns_query.len(), base_query.len() + 11);
        assert_eq!(u16::from_be_bytes([edns_query[10], edns_query[11]]), 1);
        assert_eq!(
            &edns_query[base_query.len()..],
            &[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(dns_udp_payload_limit(&edns_query).unwrap(), 1232);
        assert!(append_edns0_opt(&edns_query).is_none());

        // 2. Outbound UDP advertises EDNS0 1232B and accepts >512B response without truncation.
        let (large_addr, large_task) = spawn_udp_dns_once(|req| {
            assert_eq!(u16::from_be_bytes([req[10], req[11]]), 1);
            assert_eq!(dns_udp_payload_limit(req).unwrap(), 1232);

            let mut reply = empty_response(req);
            reply[6..8].copy_from_slice(&60u16.to_be_bytes());
            reply[10..12].copy_from_slice(&1u16.to_be_bytes());
            for last in 1..=60u8 {
                append_a_answer(&mut reply, Ipv4Addr::new(198, 51, 100, last), 60);
            }
            // Append matching OPT RR in AR section.
            reply.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
            assert!(reply.len() > 950);
            reply
        })
        .await;
        let large_answer = query_udp(large_addr, "large-edns.example.test", false, None)
            .await
            .unwrap();
        assert_eq!(large_answer.ips.len(), 60);
        assert_eq!(large_answer.ips[0], IpAddr::from([198, 51, 100, 1]));
        assert_eq!(large_answer.ips[59], IpAddr::from([198, 51, 100, 60]));
        large_task.await.unwrap();

        // 3. FORMERR (RCODE=1, even with QDCOUNT=0) triggers a single non-EDNS0 retry.
        let formerr_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let formerr_addr = formerr_server.local_addr().unwrap();
        let formerr_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len1, peer1) = formerr_server.recv_from(&mut buf).await.unwrap();
            assert_eq!(u16::from_be_bytes([buf[10], buf[11]]), 1);
            let txid = [buf[0], buf[1]];
            let mut formerr = [0u8; 12];
            formerr[0..2].copy_from_slice(&txid);
            formerr[2..4].copy_from_slice(&0x8181u16.to_be_bytes()); // QR=1, RCODE=1 (FORMERR)
            formerr_server.send_to(&formerr, peer1).await.unwrap();

            let (len2, peer2) = formerr_server.recv_from(&mut buf).await.unwrap();
            assert_eq!(len2 + 11, len1);
            assert_eq!(u16::from_be_bytes([buf[10], buf[11]]), 0);
            assert_eq!(&buf[0..2], &txid);
            let reply = a_response(&buf[..len2], Ipv4Addr::new(198, 51, 100, 71));
            formerr_server.send_to(&reply, peer2).await.unwrap();
        });
        let formerr_answer = query_udp(formerr_addr, "formerr.example.test", false, None)
            .await
            .unwrap();
        assert_eq!(formerr_answer.ips, vec![IpAddr::from([198, 51, 100, 71])]);
        formerr_task.await.unwrap();

        // 4. BADVERS (extended RCODE=16 via OPT TTL upper byte = 1) triggers a single retry.
        let badvers_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let badvers_addr = badvers_server.local_addr().unwrap();
        let badvers_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len1, peer1) = badvers_server.recv_from(&mut buf).await.unwrap();
            assert_eq!(u16::from_be_bytes([buf[10], buf[11]]), 1);
            let mut badvers = empty_response(&buf[..len1]);
            badvers[10..12].copy_from_slice(&1u16.to_be_bytes());
            // OPT RR with EXTENDED-RCODE=1 (TTL upper 8 bits => (1<<4)|0 = 16 = BADVERS).
            badvers.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0x01, 0, 0, 0, 0, 0]);
            assert_eq!(dns_response_extended_rcode(&badvers), 16);
            assert!(validate_dns_response(&buf[..len1], &badvers).is_err());
            badvers_server.send_to(&badvers, peer1).await.unwrap();

            let (len2, peer2) = badvers_server.recv_from(&mut buf).await.unwrap();
            assert_eq!(len2 + 11, len1);
            assert_eq!(u16::from_be_bytes([buf[10], buf[11]]), 0);
            let reply = a_response(&buf[..len2], Ipv4Addr::new(198, 51, 100, 72));
            badvers_server.send_to(&reply, peer2).await.unwrap();
        });
        let badvers_answer = query_udp(badvers_addr, "badvers.example.test", false, None)
            .await
            .unwrap();
        assert_eq!(badvers_answer.ips, vec![IpAddr::from([198, 51, 100, 72])]);
        badvers_task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn truncated_udp_tcp_fallback_reuses_plain_tcp_pool_and_validates_responses() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (tcp, udp) = bind_tcp_udp_pair(IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
        let server_addr = tcp.local_addr().unwrap();
        let tcp_accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepts = Arc::clone(&tcp_accepts);

        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..5 {
                let (len, peer) = udp.recv_from(&mut buf).await.unwrap();
                let mut truncated = empty_response(&buf[..len]);
                truncated[2] |= 0x02; // TC=1
                udp.send_to(&truncated, peer).await.unwrap();
            }
        });

        let tcp_task = tokio::spawn(async move {
            // Connection 1: serves two truncated queries on one pooled stream,
            // then returns a mismatched TXID on the third so the pool redials.
            let (mut conn1, _) = tcp.accept().await.unwrap();
            accepts.fetch_add(1, Ordering::SeqCst);
            for ip_last in [81u8, 82] {
                let query = read_dot_query(&mut conn1).await;
                let reply = a_response(&query, Ipv4Addr::new(192, 0, 2, ip_last));
                conn1.write_u16(reply.len() as u16).await.unwrap();
                conn1.write_all(&reply).await.unwrap();
                conn1.flush().await.unwrap();
            }
            let bad_query = read_dot_query(&mut conn1).await;
            let mut mismatched = a_response(&bad_query, Ipv4Addr::new(192, 0, 2, 99));
            mismatched[0] ^= 0xff;
            conn1.write_u16(mismatched.len() as u16).await.unwrap();
            conn1.write_all(&mismatched).await.unwrap();
            conn1.flush().await.unwrap();
            drop(conn1);

            // Connection 2: serves the retry, then sends an invalid TC=1 TCP reply
            // which validate_dns_response must reject without pooling conn2 back.
            let (mut conn2, _) = tcp.accept().await.unwrap();
            accepts.fetch_add(1, Ordering::SeqCst);
            let retry_query = read_dot_query(&mut conn2).await;
            let retry_reply = a_response(&retry_query, Ipv4Addr::new(192, 0, 2, 83));
            conn2.write_u16(retry_reply.len() as u16).await.unwrap();
            conn2.write_all(&retry_reply).await.unwrap();
            conn2.flush().await.unwrap();

            let invalid_query = read_dot_query(&mut conn2).await;
            let mut tc_on_tcp = a_response(&invalid_query, Ipv4Addr::new(192, 0, 2, 84));
            tc_on_tcp[2] |= 0x02;
            conn2.write_u16(tc_on_tcp.len() as u16).await.unwrap();
            conn2.write_all(&tc_on_tcp).await.unwrap();
            conn2.flush().await.unwrap();

            // Connection 3: proves conn2 was evicted after validation failure.
            let (mut conn3, _) = tcp.accept().await.unwrap();
            accepts.fetch_add(1, Ordering::SeqCst);
            let final_query = read_dot_query(&mut conn3).await;
            let final_reply = a_response(&final_query, Ipv4Addr::new(192, 0, 2, 85));
            conn3.write_u16(final_reply.len() as u16).await.unwrap();
            conn3.write_all(&final_reply).await.unwrap();
            conn3.flush().await.unwrap();
            drop(conn2);
        });

        let resolver = DnsResolver::new(test_udp_config(vec![server_addr]));

        assert_eq!(
            resolver.resolve("first-tc.example.test").await,
            vec![IpAddr::from([192, 0, 2, 81])]
        );
        assert_eq!(tcp_accepts.load(Ordering::SeqCst), 1);

        assert_eq!(
            resolver.resolve("second-tc.example.test").await,
            vec![IpAddr::from([192, 0, 2, 82])]
        );
        assert_eq!(
            tcp_accepts.load(Ordering::SeqCst),
            1,
            "second TC=1 fallback must reuse pooled PlainTcpPool stream"
        );

        assert_eq!(
            resolver.resolve("reconnect-tc.example.test").await,
            vec![IpAddr::from([192, 0, 2, 83])]
        );
        assert_eq!(tcp_accepts.load(Ordering::SeqCst), 2);

        assert!(resolver.resolve("bad-tcp.example.test").await.is_empty());
        assert_eq!(tcp_accepts.load(Ordering::SeqCst), 2);

        assert_eq!(
            resolver.resolve("after-evict.example.test").await,
            vec![IpAddr::from([192, 0, 2, 85])]
        );
        assert_eq!(tcp_accepts.load(Ordering::SeqCst), 3);

        udp_task.await.unwrap();
        tcp_task.await.unwrap();
    })
    .await
    .unwrap();
}

fn large_txt_response(query: &[u8], record_count: u16, chunk_len: u8) -> Vec<u8> {
    let mut response = empty_response(query);
    response[6..8].copy_from_slice(&record_count.to_be_bytes());
    let rdlength = u16::from(chunk_len) + 1;
    for index in 0..record_count {
        response.extend_from_slice(&[
            0xc0, 0x0c, // question-name pointer
            0x00, 0x10, // TXT
            0x00, 0x01, // IN
            0x00, 0x00, 0x00, 0x3c, // 60s TTL
        ]);
        response.extend_from_slice(&rdlength.to_be_bytes());
        response.push(chunk_len);
        let fill = b'a' + (index % 26) as u8;
        response.extend(std::iter::repeat_n(fill, usize::from(chunk_len)));
    }
    response
}

#[tokio::test]
async fn udp_relay_edns0_over_4096_receives_large_non_tc_reply() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let base_query = build_query("large-edns-relay.example.test", 16).unwrap();
        assert_eq!(edns0_udp_payload_size(&base_query), None);
        assert_eq!(edns0_udp_payload_size(&base_query[..8]), None);
        assert_eq!(
            edns0_udp_payload_size(&add_edns(base_query.clone(), 4096)),
            Some(4096)
        );
        // OPT after a non-OPT additional record is still discovered.
        let mut with_extra_ar = base_query.clone();
        with_extra_ar[10..12].copy_from_slice(&2u16.to_be_bytes());
        append_a_answer(&mut with_extra_ar, Ipv4Addr::new(192, 0, 2, 10), 60);
        with_extra_ar.extend_from_slice(&[0, 0, 41, 0x20, 0x00, 0, 0, 0, 0, 0, 0]);
        assert_eq!(edns0_udp_payload_size(&with_extra_ar), Some(8192));

        let query = add_edns(base_query, 8192);
        assert_eq!(edns0_udp_payload_size(&query), Some(8192));

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = upstream.local_addr().unwrap();
        let expected_query = query.clone();
        let server_task = tokio::spawn(async move {
            let mut buf = [0_u8; 512];
            let (len, peer) = upstream.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..len], expected_query.as_slice());
            let reply = large_txt_response(&buf[..len], 24, 200);
            assert!(reply.len() > 5000, "reply length was {}", reply.len());
            assert_eq!(u16::from_be_bytes([reply[2], reply[3]]) & 0x0200, 0);
            upstream.send_to(&reply, peer).await.unwrap();
            reply
        });

        let response = udp_exchange_message(server_addr, &query, None)
            .await
            .unwrap();
        let expected_reply = server_task.await.unwrap();
        assert_eq!(response, expected_reply);
        assert!(response.len() > 5000);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 24);
        assert!(!validate_dns_response_for_relay(&query, &response, false).unwrap());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_relay_without_large_edns0_falls_back_to_tcp_on_truncated_4096_datagram() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (tcp, udp) = bind_tcp_udp_pair(IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
        let server_addr = tcp.local_addr().unwrap();
        let tcp_accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_accepts = Arc::clone(&tcp_accepts);

        let plain_query = build_query("overflow-plain.example.test", 16).unwrap();
        let edns_4096_query = add_edns(
            build_query("truncated-4096.example.test", 16).unwrap(),
            MAX_UDP_DNS_PAYLOAD as u16,
        );
        let short_malformed_query = build_query("short-malformed.example.test", 16).unwrap();

        let expected_plain_reply = large_txt_response(&plain_query, 24, 200);
        let expected_4096_reply = large_txt_response(&edns_4096_query, 24, 200);
        assert!(expected_plain_reply.len() > 5000);
        assert!(expected_4096_reply.len() > 5000);

        let udp_plain_reply = expected_plain_reply.clone();
        let udp_4096_reply = expected_4096_reply.clone();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0_u8; 512];
            // 1. No OPT: upstream overflows >4096 B UDP without TC; kernel truncates at 4096 B.
            let (len1, peer1) = udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(edns0_udp_payload_size(&buf[..len1]), None);
            udp.send_to(&udp_plain_reply, peer1).await.unwrap();

            // 2. OPT=4096: upstream sends a literal 4096 B truncated non-TC datagram.
            let (len2, peer2) = udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(
                edns0_udp_payload_size(&buf[..len2]),
                Some(MAX_UDP_DNS_PAYLOAD as u16)
            );
            udp.send_to(&udp_4096_reply[..MAX_UDP_DNS_PAYLOAD], peer2)
                .await
                .unwrap();

            // 3. No OPT + short (<4096 B) malformed datagram: must fail without TCP retry.
            let (len3, peer3) = udp.recv_from(&mut buf).await.unwrap();
            let short_corrupt = large_txt_response(&buf[..len3], 4, 40);
            udp.send_to(&short_corrupt[..100], peer3).await.unwrap();
        });

        let tcp_plain_reply = expected_plain_reply.clone();
        let tcp_4096_reply = expected_4096_reply.clone();
        let tcp_plain_query = plain_query.clone();
        let tcp_4096_query = edns_4096_query.clone();
        let tcp_task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = tcp.accept().await.unwrap();
                let count = server_accepts.fetch_add(1, Ordering::SeqCst);
                let wire_query = read_dot_query(&mut stream).await;
                let reply = if count == 0 {
                    assert_eq!(wire_query, tcp_plain_query);
                    &tcp_plain_reply
                } else {
                    assert_eq!(wire_query, tcp_4096_query);
                    &tcp_4096_reply
                };
                stream.write_u16(reply.len() as u16).await.unwrap();
                stream.write_all(reply).await.unwrap();
                stream.flush().await.unwrap();
            }
        });

        let plain_response = udp_exchange_message(server_addr, &plain_query, None)
            .await
            .unwrap();
        assert_eq!(plain_response, expected_plain_reply);
        assert_eq!(tcp_accepts.load(Ordering::SeqCst), 1);

        let edns_4096_response = udp_exchange_message(server_addr, &edns_4096_query, None)
            .await
            .unwrap();
        assert_eq!(edns_4096_response, expected_4096_reply);
        assert_eq!(tcp_accepts.load(Ordering::SeqCst), 2);

        assert!(
            udp_exchange_message(server_addr, &short_malformed_query, None)
                .await
                .is_err()
        );
        assert_eq!(
            tcp_accepts.load(Ordering::SeqCst),
            2,
            "short malformed UDP reply must not trigger TCP fallback"
        );

        udp_task.await.unwrap();
        tcp_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_relay_4096_mismatched_txid_or_query_bit_fails_without_tcp_fallback() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (tcp, udp) = bind_tcp_udp_pair(IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
        let server_addr = tcp.local_addr().unwrap();
        let tcp_connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_connections = Arc::clone(&tcp_connections);

        let mismatched_txid_query = build_query("stale-txid-4096.example.test", 16).unwrap();
        let qr_zero_query = build_query("qr-zero-4096.example.test", 16).unwrap();

        let udp_task = tokio::spawn(async move {
            let mut buf = [0_u8; 512];
            // 1. 4096 B reply with QR=1 but mismatched TXID must not trigger TCP fallback.
            let (len1, peer1) = udp.recv_from(&mut buf).await.unwrap();
            let mut bad_txid_reply = large_txt_response(&buf[..len1], 24, 200);
            bad_txid_reply.truncate(MAX_UDP_DNS_PAYLOAD);
            bad_txid_reply[0] ^= 0xff;
            assert_eq!(bad_txid_reply.len(), MAX_UDP_DNS_PAYLOAD);
            udp.send_to(&bad_txid_reply, peer1).await.unwrap();

            // 2. 4096 B packet with matching TXID but QR=0 must not trigger TCP fallback.
            let (len2, peer2) = udp.recv_from(&mut buf).await.unwrap();
            let mut qr_zero_reply = large_txt_response(&buf[..len2], 24, 200);
            qr_zero_reply.truncate(MAX_UDP_DNS_PAYLOAD);
            qr_zero_reply[2] &= !0x80;
            assert_eq!(qr_zero_reply.len(), MAX_UDP_DNS_PAYLOAD);
            udp.send_to(&qr_zero_reply, peer2).await.unwrap();
        });

        let tcp_task = tokio::spawn(async move {
            loop {
                let Ok((_stream, _)) = tcp.accept().await else {
                    break;
                };
                server_connections.fetch_add(1, Ordering::SeqCst);
            }
        });

        let err1 = udp_exchange_message(server_addr, &mismatched_txid_query, None)
            .await
            .expect_err("4096 B reply with mismatched TXID must fail");
        assert!(
            err1.to_string().contains("transaction ID mismatch"),
            "unexpected error for mismatched TXID: {err1:#}"
        );
        assert_eq!(
            tcp_connections.load(Ordering::SeqCst),
            0,
            "mismatched-TXID 4096 B UDP reply must not trigger TCP fallback"
        );

        let err2 = udp_exchange_message(server_addr, &qr_zero_query, None)
            .await
            .expect_err("4096 B packet with QR=0 must fail");
        assert!(
            err2.to_string().contains("missing the response bit"),
            "unexpected error for QR=0 packet: {err2:#}"
        );
        assert_eq!(
            tcp_connections.load(Ordering::SeqCst),
            0,
            "QR=0 4096 B UDP packet must not trigger TCP fallback"
        );

        udp_task.await.unwrap();
        tcp_task.abort();
    })
    .await
    .unwrap();
}
