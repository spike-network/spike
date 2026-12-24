use super::*;

#[tokio::test]
async fn vless_session_opens_one_framed_tunnel_per_destination() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut tunnels = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            tunnels.push(tokio::spawn(async move {
                // Version, id, empty addons, UDP command, port, domain.
                let mut fixed = [0u8; 22];
                stream.read_exact(&mut fixed).await.unwrap();
                assert_eq!((fixed[0], fixed[16], fixed[17], fixed[18]), (0, 1, 0, 2));
                let target_port = u16::from_be_bytes([fixed[19], fixed[20]]);
                assert_eq!(fixed[21], 2);
                let mut name = vec![0u8; usize::from(stream.read_u8().await.unwrap())];
                stream.read_exact(&mut name).await.unwrap();
                stream.write_all(&[0, 0]).await.unwrap();
                let mut payload = vec![0u8; usize::from(stream.read_u16().await.unwrap())];
                stream.read_exact(&mut payload).await.unwrap();
                let reply = format!(
                    "{}:{target_port}:{}",
                    String::from_utf8(name).unwrap(),
                    String::from_utf8(payload).unwrap()
                );
                stream.write_u16(reply.len() as u16).await.unwrap();
                stream.write_all(reply.as_bytes()).await.unwrap();
                let mut rest = Vec::new();
                stream.read_to_end(&mut rest).await.unwrap();
            }));
        }
        for tunnel in tunnels {
            tunnel.await.unwrap();
        }
    });
    let Outbound::Vless(config) = crate::runtime::policy::outbound_from_proxy_body(&format!(
        "vless, 127.0.0.1, {port}, username=00000000-0000-0000-0000-000000000001"
    ))
    .unwrap() else {
        panic!("expected vless");
    };
    let (reply_tx, mut reply_rx) = mpsc::channel(8);
    let (sender, receiver) = mpsc::channel(8);
    let session = tokio::spawn(session_vless(
        UdpReplySink::Channel(reply_tx),
        Arc::from(config),
        None,
        None,
        DialOptions::default(),
        receiver,
        Duration::from_secs(5),
    ));
    for (host, port) in [("one.example.test", 53), ("two.example.test", 443)] {
        sender
            .send((host.into(), port, b"ping".to_vec()))
            .await
            .unwrap();
    }
    let mut replies = Vec::new();
    for _ in 0..2 {
        let (host, port, payload) = tokio::time::timeout(Duration::from_secs(5), reply_rx.recv())
            .await
            .unwrap()
            .unwrap();
        replies.push((host, port, String::from_utf8(payload).unwrap()));
    }
    replies.sort();
    assert_eq!(
        replies,
        [
            (
                "one.example.test".into(),
                53,
                "one.example.test:53:ping".into()
            ),
            (
                "two.example.test".into(),
                443,
                "two.example.test:443:ping".into()
            ),
        ]
    );
    drop(sender);
    tokio::time::timeout(Duration::from_secs(5), session)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn destination_flows_do_not_deadlock_when_both_channels_are_full() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (reply_tx, mut reply_rx) = mpsc::channel(1);
        let (sender, receiver) = mpsc::channel(64);
        let (stalled_entered_tx, stalled_entered_rx) = oneshot::channel();
        let (healthy_seen_tx, healthy_seen_rx) = oneshot::channel();
        let stalled_entered = Arc::new(Mutex::new(Some(stalled_entered_tx)));
        let healthy_seen = Arc::new(Mutex::new(Some(healthy_seen_tx)));

        let session = tokio::spawn(run_destination_flows(
            "mock-udp",
            8,
            1,
            UdpReplySink::Channel(reply_tx),
            receiver,
            Duration::from_secs(5),
            move |destination, mut flow_rx, replies| {
                let stalled_entered = Arc::clone(&stalled_entered);
                let healthy_seen = Arc::clone(&healthy_seen);
                async move {
                    if destination.0 == "stalled.example.test" {
                        if let Some(tx) = stalled_entered.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        for index in 0..300u16 {
                            let _ = replies.try_send((
                                destination.0.clone(),
                                destination.1,
                                index.to_be_bytes().to_vec(),
                            ));
                        }
                        std::future::pending::<()>().await;
                        Ok(())
                    } else {
                        let first = flow_rx.recv().await.expect("healthy datagram");
                        if let Some(tx) = healthy_seen.lock().unwrap().take() {
                            let _ = tx.send(first);
                        }
                        Ok(())
                    }
                }
            },
        ));

        sender
            .send(("stalled.example.test".into(), 443, b"mock-0".to_vec()))
            .await
            .unwrap();
        stalled_entered_rx.await.unwrap();
        for index in 1..=16u8 {
            sender
                .send(("stalled.example.test".into(), 443, vec![index]))
                .await
                .unwrap();
        }
        sender
            .send(("healthy.example.test".into(), 53, b"mock-ping".to_vec()))
            .await
            .unwrap();

        assert_eq!(healthy_seen_rx.await.unwrap(), b"mock-ping");
        assert!(reply_rx.recv().await.is_some());

        drop(sender);
        session.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn destination_flows_remove_closed_flow_and_reopen_on_next_datagram() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (reply_tx, mut reply_rx) = mpsc::channel(8);
        let (sender, receiver) = mpsc::channel(8);
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (first_closed_tx, first_closed_rx) = oneshot::channel();
        let first_closed = Arc::new(Mutex::new(Some(first_closed_tx)));

        let session = tokio::spawn(run_destination_flows(
            "mock-udp",
            4,
            2,
            UdpReplySink::Channel(reply_tx),
            receiver,
            Duration::from_secs(5),
            move |destination, mut flow_rx, replies| {
                let attempt = attempts.fetch_add(1, Ordering::AcqRel);
                let first_closed = Arc::clone(&first_closed);
                async move {
                    if attempt == 0 {
                        drop(flow_rx);
                        if let Some(tx) = first_closed.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        return Ok(());
                    }
                    while let Some(payload) = flow_rx.recv().await {
                        let _ = replies.try_send((destination.0.clone(), destination.1, payload));
                    }
                    Ok(())
                }
            },
        ));

        sender
            .send(("reopen.example.test".into(), 53, b"mock-first".to_vec()))
            .await
            .unwrap();
        first_closed_rx.await.unwrap();
        tokio::task::yield_now().await;

        sender
            .send(("reopen.example.test".into(), 53, b"mock-second".to_vec()))
            .await
            .unwrap();
        let reply = reply_rx.recv().await.unwrap();
        assert_eq!(
            reply,
            ("reopen.example.test".into(), 53, b"mock-second".to_vec())
        );

        drop(sender);
        session.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn destination_flows_slow_and_failing_siblings_do_not_stall_healthy_flow() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (reply_tx, mut reply_rx) = mpsc::channel(8);
        let (sender, receiver) = mpsc::channel(8);

        let session = tokio::spawn(run_destination_flows(
            "mock-masque",
            8,
            8,
            UdpReplySink::Channel(reply_tx),
            receiver,
            Duration::from_secs(5),
            move |destination, mut flow_rx, replies| async move {
                match destination.0.as_str() {
                    "slow.example.test" => {
                        std::future::pending::<()>().await;
                        Ok(())
                    }
                    "fail.example.test" => bail!("mock-destination-open-failed"),
                    _ => {
                        while let Some(payload) = flow_rx.recv().await {
                            let _ =
                                replies.try_send((destination.0.clone(), destination.1, payload));
                        }
                        Ok(())
                    }
                }
            },
        ));

        sender
            .send(("slow.example.test".into(), 443, b"mock-slow".to_vec()))
            .await
            .unwrap();
        sender
            .send(("fail.example.test".into(), 443, b"mock-fail".to_vec()))
            .await
            .unwrap();
        sender
            .send(("healthy.example.test".into(), 443, b"mock-ok-1".to_vec()))
            .await
            .unwrap();
        assert_eq!(
            reply_rx.recv().await.unwrap(),
            ("healthy.example.test".into(), 443, b"mock-ok-1".to_vec())
        );

        sender
            .send(("healthy.example.test".into(), 443, b"mock-ok-2".to_vec()))
            .await
            .unwrap();
        assert_eq!(
            reply_rx.recv().await.unwrap(),
            ("healthy.example.test".into(), 443, b"mock-ok-2".to_vec())
        );

        drop(sender);
        session.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vmess_udp_tunnel_drops_reply_when_reply_channel_is_full_without_stalling_writes() {
    tokio::time::timeout(Duration::from_secs(5), async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client, mut peer) = tokio::io::duplex(1024);
        let (send, receive) = mpsc::channel(4);
        let (reply_send, mut replies) = mpsc::channel(1);
        reply_send
            .try_send((
                "occupied.example.test".into(),
                53,
                b"mock-occupied".to_vec(),
            ))
            .unwrap();

        let flow = tokio::spawn(drive_vmess_udp_tunnel(
            AnyStream::new(client),
            ("example.test".to_string(), 53),
            receive,
            reply_send,
        ));

        peer.write_all(b"mock-dropped-reply").await.unwrap();
        tokio::task::yield_now().await;

        send.send(b"mock-outbound".to_vec()).await.unwrap();
        let mut received = [0u8; 13];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"mock-outbound");

        assert_eq!(
            replies.recv().await.unwrap(),
            (
                "occupied.example.test".into(),
                53,
                b"mock-occupied".to_vec()
            )
        );
        assert!(replies.try_recv().is_err());

        drop(send);
        flow.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn masque_session_slow_or_failing_destination_does_not_stall_or_stop_session() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let config = crate::runtime::outbound::h3_connect::H3ConnectConfig {
            server: "192.0.2.10".into(),
            port: 443,
            username: None,
            password: None,
            sni: Some("proxy.example.test".into()),
            skip_cert_verify: true,
            server_cert_fingerprint_sha256: None,
            client_identity: None,
            server_cert_verify_name: None,
            headers: None,
            max_streams: 0,
            alpn: Vec::new(),
            port_hopping: None,
            client_random: None,
        };

        // Part 1: a stalled per-destination dial must not block rx or shutdown.
        let slow_dial: crate::runtime::outbound::h3_connect::PolicyDatagramDial =
            Arc::new(|| Box::pin(std::future::pending()));
        let (reply_tx, _reply_rx) = mpsc::channel(8);
        let (sender, receiver) = mpsc::channel(8);
        let slow_session = tokio::spawn(session_masque_connect_udp(
            UdpReplySink::Channel(reply_tx),
            config.clone(),
            "mock-masque-slow".into(),
            Some(slow_dial),
            DialOptions {
                timeout: Duration::from_secs(30),
                ..Default::default()
            },
            receiver,
            Duration::from_secs(30),
        ));

        sender
            .send(("slow-1.example.test".into(), 443, b"mock-1".to_vec()))
            .await
            .unwrap();
        sender
            .send(("slow-2.example.test".into(), 443, b"mock-2".to_vec()))
            .await
            .unwrap();
        drop(sender);
        slow_session.await.unwrap().unwrap();

        // Part 2: a failing per-destination dial must not stop the MASQUE session.
        let (failed_tx, mut failed_rx) = mpsc::unbounded_channel();
        let failing_dial: crate::runtime::outbound::h3_connect::PolicyDatagramDial =
            Arc::new(move || {
                let failed = failed_tx.clone();
                Box::pin(async move {
                    let _ = failed.send(());
                    bail!("mock-masque-dial-failed")
                })
            });
        let (reply_tx, _reply_rx) = mpsc::channel(8);
        let (sender, receiver) = mpsc::channel(8);
        let failing_session = tokio::spawn(session_masque_connect_udp(
            UdpReplySink::Channel(reply_tx),
            config,
            "mock-masque-fail".into(),
            Some(failing_dial),
            DialOptions {
                timeout: Duration::from_secs(5),
                ..Default::default()
            },
            receiver,
            Duration::from_secs(5),
        ));

        sender
            .send(("fail.example.test".into(), 443, b"mock-fail".to_vec()))
            .await
            .unwrap();
        failed_rx.recv().await.unwrap();
        // The session still dials the next destination after the first failure.
        sender
            .send(("fail-2.example.test".into(), 443, b"mock-fail-2".to_vec()))
            .await
            .unwrap();
        failed_rx.recv().await.unwrap();
        assert!(
            !failing_session.is_finished(),
            "a single failed MASQUE destination dial must not stop the session"
        );
        drop(sender);
        failing_session.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn snell_v5_quic_proxy_flow_idles_out_and_releases_flow_slot() {
    // Real loopback sockets carry the datagrams, so only `advance` may move
    // the paused clock.
    let _clock = crate::runtime::test_harness::hold_paused_clock();
    with_timeout(Duration::from_secs(5), async {
        let (server, sender, mut reply_rx, session) = spawn_snell_v5_quic_proxy_session(
            32,
            Duration::from_millis(80),
            SnellV5SessionLimits::new(4, 2),
        )
        .await;

        let mut initial = vec![0xc0, 0, 0, 0, 1];
        initial.resize(1200, 0);
        let mut buffer = [0u8; 4096];

        // Open two QUIC flows up to max_quic_flows = 2.
        sender
            .send(("idle.example.test".into(), 443, initial.clone()))
            .await
            .unwrap();
        let (_, peer_idle) = server.recv_from(&mut buffer).await.unwrap();
        server.send_to(b"mock-reply-idle", peer_idle).await.unwrap();
        assert_eq!(
            reply_rx.recv().await.unwrap(),
            ("idle.example.test".into(), 443, b"mock-reply-idle".to_vec())
        );

        sender
            .send(("active.example.test".into(), 443, initial.clone()))
            .await
            .unwrap();
        let (_, peer_active) = server.recv_from(&mut buffer).await.unwrap();
        assert_ne!(peer_idle, peer_active);
        server
            .send_to(b"mock-reply-active", peer_active)
            .await
            .unwrap();
        assert_eq!(
            reply_rx.recv().await.unwrap(),
            (
                "active.example.test".into(),
                443,
                b"mock-reply-active".to_vec()
            )
        );

        // Keep the second flow (and the outer session) active while the first idles out.
        for _ in 0..5 {
            tokio::time::advance(Duration::from_millis(30)).await;
            sender
                .send(("active.example.test".into(), 443, b"\x40mock-keep".to_vec()))
                .await
                .unwrap();
            let (len, from) = server.recv_from(&mut buffer).await.unwrap();
            assert_eq!(
                (&buffer[..len], from),
                (b"\x40mock-keep".as_slice(), peer_active)
            );
        }

        assert!(
            !session.is_finished(),
            "idle exit of one QUIC proxy flow must not terminate the session"
        );

        // A third QUIC destination succeeds because the idle flow released its slot.
        sender
            .send(("reclaimed.example.test".into(), 443, initial))
            .await
            .unwrap();
        let (_, peer_reclaimed) = server.recv_from(&mut buffer).await.unwrap();
        assert_ne!(peer_reclaimed, peer_active);
        server
            .send_to(b"mock-reply-reclaimed", peer_reclaimed)
            .await
            .unwrap();
        assert_eq!(
            reply_rx.recv().await.unwrap(),
            (
                "reclaimed.example.test".into(),
                443,
                b"mock-reply-reclaimed".to_vec()
            )
        );

        drop(sender);
        session.await.unwrap().unwrap();
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn snell_v5_destination_table_bounds_and_evicts_idle_entries() {
    let idle_timeout = Duration::from_secs(10);
    let mut table = SnellV5DestinationTable::new(3, 2);
    let t0 = tokio::time::Instant::now();
    let d1 = ("one.example.test".to_string(), 53);
    let d2 = ("two.example.test".to_string(), 53);
    let d3 = ("three.example.test".to_string(), 53);
    let d4 = ("four.example.test".to_string(), 53);
    let d5 = ("five.example.test".to_string(), 53);

    table.insert_udp_over_tcp(d1.clone(), t0, idle_timeout);
    tokio::time::advance(Duration::from_secs(2)).await;
    table.insert_udp_over_tcp(d2.clone(), tokio::time::Instant::now(), idle_timeout);
    tokio::time::advance(Duration::from_secs(2)).await;
    table.insert_udp_over_tcp(d3.clone(), tokio::time::Instant::now(), idle_timeout);
    assert_eq!(table.len(), 3);
    assert_eq!(table.quic_proxy_flow_count(), 0);

    // Exceeding capacity within idle_timeout evicts the oldest entry (d1).
    tokio::time::advance(Duration::from_secs(1)).await;
    table.insert_udp_over_tcp(d4.clone(), tokio::time::Instant::now(), idle_timeout);
    assert_eq!(table.len(), 3);
    assert!(!table.contains(&d1));
    assert!(table.contains(&d2));
    assert!(table.contains(&d3));
    assert!(table.contains(&d4));

    // Advancing past idle_timeout prunes all expired entries before inserting d5.
    tokio::time::advance(Duration::from_secs(11)).await;
    table.insert_udp_over_tcp(d5.clone(), tokio::time::Instant::now(), idle_timeout);
    assert_eq!(table.len(), 1);
    assert!(table.contains(&d5));
}

#[tokio::test]
async fn direct_session_drops_packet_on_resolve_failure_and_keeps_serving() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        let (reply_tx, mut reply_rx) = mpsc::channel(4);
        let (sender, receiver) = mpsc::channel(4);
        let session = tokio::spawn(session_direct(
            UdpReplySink::Channel(reply_tx),
            receiver,
            Duration::from_secs(5),
            DialOptions {
                ipv6: false,
                ..Default::default()
            },
            None,
            crate::runtime::stats::RuntimeMetrics::new(),
            None,
        ));

        // Literal IPv6 with ipv6=false makes resolve_addresses return Err immediately.
        sender
            .send(("2001:db8::1".into(), 53, b"mock-dropped".to_vec()))
            .await
            .unwrap();
        sender
            .send(("127.0.0.1".into(), echo_port, b"mock-ipv4-ok".to_vec()))
            .await
            .unwrap();

        let mut buf = [0u8; 64];
        let (len, peer) = echo.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"mock-ipv4-ok");
        echo.send_to(b"mock-ipv4-reply", peer).await.unwrap();

        let reply = reply_rx.recv().await.unwrap();
        assert_eq!(
            reply,
            ("127.0.0.1".into(), echo_port, b"mock-ipv4-reply".to_vec())
        );

        drop(sender);
        session.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn direct_ipv6_bind_degrades_only_for_unavailable_errors() {
    assert_eq!(degrade_unavailable_ipv6_bind(Ok(42)).unwrap(), Some(42));

    let addr_not_avail: Result<()> = Err(anyhow::Error::new(std::io::Error::from(
        std::io::ErrorKind::AddrNotAvailable,
    ))
    .context("bind UDP socket [::]:0"));
    assert_eq!(degrade_unavailable_ipv6_bind(addr_not_avail).unwrap(), None);

    let unsupported: Result<()> = Err(anyhow::Error::new(std::io::Error::from(
        std::io::ErrorKind::Unsupported,
    ))
    .context("create UDP socket"));
    assert_eq!(degrade_unavailable_ipv6_bind(unsupported).unwrap(), None);

    #[cfg(unix)]
    for errno in [
        libc::EAFNOSUPPORT,
        libc::EPROTONOSUPPORT,
        libc::EADDRNOTAVAIL,
    ] {
        let error: Result<()> = Err(anyhow::Error::new(std::io::Error::from_raw_os_error(errno))
            .context("create UDP socket"));
        assert_eq!(degrade_unavailable_ipv6_bind(error).unwrap(), None);
    }

    let permission_denied: Result<()> = Err(anyhow::Error::new(std::io::Error::from(
        std::io::ErrorKind::PermissionDenied,
    ))
    .context("bind UDP socket [::]:0"));
    assert!(degrade_unavailable_ipv6_bind(permission_denied).is_err());
}

#[test]
fn socks5_and_snell_udp_encoding_reject_empty_and_oversized_hosts() {
    let max_host = "a".repeat(255);
    let oversized_host = "a".repeat(256);

    assert!(encode_socks5_udp("", 53, b"mock").is_err());
    assert!(encode_socks5_udp(&oversized_host, 53, b"mock").is_err());
    let encoded_socks = encode_socks5_udp(&max_host, 53, b"mock").unwrap();
    let (decoded_host, decoded_port, decoded_payload) = parse_socks5_udp(&encoded_socks).unwrap();
    assert_eq!(
        (decoded_host, decoded_port, decoded_payload),
        (max_host.clone(), 53, b"mock".as_slice())
    );

    assert!(encode_snell_udp("", 53, b"mock").is_err());
    assert!(encode_snell_udp(&oversized_host, 53, b"mock").is_err());
    let encoded_snell = encode_snell_udp(&max_host, 53, b"mock").unwrap();
    assert_eq!(encoded_snell[0], 0x01);
    assert_eq!(encoded_snell[1], 255);
    assert_eq!(&encoded_snell[2..257], max_host.as_bytes());
}

#[tokio::test]
async fn socks5_session_falls_back_to_server_on_unspecified_ipv6_bind_address() {
    tokio::time::timeout(Duration::from_secs(5), async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay.local_addr().unwrap().port();
        let (client_control, mut server_control) = tokio::io::duplex(256);

        let server_task = tokio::spawn(async move {
            let mut greeting = [0u8; 3];
            server_control.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            server_control.write_all(&[0x05, 0x00]).await.unwrap();

            let mut assoc = [0u8; 10];
            server_control.read_exact(&mut assoc).await.unwrap();
            assert_eq!(&assoc[..4], &[0x05, 0x03, 0x00, 0x01]);

            // Reply with IPv6 unspecified address (::) and the local relay port.
            let mut reply = vec![0x05, 0x00, 0x00, 0x04];
            reply.extend_from_slice(&[0u8; 16]);
            reply.extend_from_slice(&relay_port.to_be_bytes());
            server_control.write_all(&reply).await.unwrap();

            let mut packet = [0u8; 256];
            let (len, peer) = relay.recv_from(&mut packet).await.unwrap();
            let (host, port, payload) = parse_socks5_udp(&packet[..len]).unwrap();
            assert_eq!(
                (host.as_str(), port, payload),
                ("origin.example.test", 53, b"mock-q".as_slice())
            );
            let resp = encode_socks5_udp(&host, port, b"mock-a").unwrap();
            relay.send_to(&resp, peer).await.unwrap();

            let mut eof = [0u8; 1];
            assert_eq!(server_control.read(&mut eof).await.unwrap(), 0);
        });

        let (reply_tx, mut reply_rx) = mpsc::channel(4);
        let (sender, receiver) = mpsc::channel(4);
        let session = tokio::spawn(session_socks5(
            UdpReplySink::Channel(reply_tx),
            Socks5UdpServer::plain("127.0.0.1", 1080),
            Socks5UdpTransport {
                control: Some(AnyStream::new(client_control)),
                ..Socks5UdpTransport::default()
            },
            DialOptions::default(),
            receiver,
            Duration::from_secs(5),
            crate::runtime::stats::RuntimeMetrics::new(),
        ));

        sender
            .send(("origin.example.test".into(), 53, b"mock-q".to_vec()))
            .await
            .unwrap();
        assert_eq!(
            reply_rx.recv().await.unwrap(),
            ("origin.example.test".into(), 53, b"mock-a".to_vec())
        );

        drop(sender);
        session.await.unwrap().unwrap();
        server_task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks5_session_rejects_bad_versions_and_invalid_credentials() {
    tokio::time::timeout(Duration::from_secs(5), async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Bad auth subnegotiation version (ar[0] != 0x01).
        let (client_control, mut server_control) = tokio::io::duplex(256);
        let server = tokio::spawn(async move {
            let mut greeting = [0u8; 3];
            server_control.read_exact(&mut greeting).await.unwrap();
            server_control.write_all(&[0x05, 0x02]).await.unwrap();
            let mut auth = [0u8; 3 + 9 + 9];
            server_control.read_exact(&mut auth).await.unwrap();
            server_control.write_all(&[0x02, 0x00]).await.unwrap();
        });
        let (reply_tx, _reply_rx) = mpsc::channel(1);
        let (_sender, receiver) = mpsc::channel(1);
        let err = session_socks5(
            UdpReplySink::Channel(reply_tx),
            Socks5UdpServer {
                server: "127.0.0.1",
                port: 1080,
                user: Some("mock-user"),
                pass: Some("mock-pass"),
                ..Socks5UdpServer::default()
            },
            Socks5UdpTransport {
                control: Some(AnyStream::new(client_control)),
                ..Socks5UdpTransport::default()
            },
            DialOptions::default(),
            receiver,
            Duration::from_secs(5),
            crate::runtime::stats::RuntimeMetrics::new(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("bad auth ver"), "{err}");
        server.await.unwrap();

        // 2. Bad UDP ASSOCIATE reply version (hdr[0] != 0x05).
        let (client_control, mut server_control) = tokio::io::duplex(256);
        let server = tokio::spawn(async move {
            let mut greeting = [0u8; 3];
            server_control.read_exact(&mut greeting).await.unwrap();
            server_control.write_all(&[0x05, 0x00]).await.unwrap();
            let mut assoc = [0u8; 10];
            server_control.read_exact(&mut assoc).await.unwrap();
            server_control.write_all(&[0x04, 0x00]).await.unwrap();
        });
        let (reply_tx, _reply_rx) = mpsc::channel(1);
        let (_sender, receiver) = mpsc::channel(1);
        let err = session_socks5(
            UdpReplySink::Channel(reply_tx),
            Socks5UdpServer::plain("127.0.0.1", 1080),
            Socks5UdpTransport {
                control: Some(AnyStream::new(client_control)),
                ..Socks5UdpTransport::default()
            },
            DialOptions::default(),
            receiver,
            Duration::from_secs(5),
            crate::runtime::stats::RuntimeMetrics::new(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("bad udp associate ver"), "{err}");
        server.await.unwrap();

        // 3. Empty or >255-byte username/password rejected before sending truncated lengths.
        let oversized = "u".repeat(256);
        for (user, pass) in [
            (Some(""), Some("mock-pass")),
            (Some("mock-user"), Some("")),
            (Some(oversized.as_str()), Some("mock-pass")),
            (Some("mock-user"), Some(oversized.as_str())),
        ] {
            let (client_control, mut server_control) = tokio::io::duplex(256);
            let server = tokio::spawn(async move {
                let mut greeting = [0u8; 3];
                server_control.read_exact(&mut greeting).await.unwrap();
                server_control.write_all(&[0x05, 0x02]).await.unwrap();
            });
            let (reply_tx, _reply_rx) = mpsc::channel(1);
            let (_sender, receiver) = mpsc::channel(1);
            let err = session_socks5(
                UdpReplySink::Channel(reply_tx),
                Socks5UdpServer {
                    server: "127.0.0.1",
                    port: 1080,
                    user,
                    pass,
                    ..Socks5UdpServer::default()
                },
                Socks5UdpTransport {
                    control: Some(AnyStream::new(client_control)),
                    ..Socks5UdpTransport::default()
                },
                DialOptions::default(),
                receiver,
                Duration::from_secs(5),
                crate::runtime::stats::RuntimeMetrics::new(),
            )
            .await
            .unwrap_err();
            assert!(
                err.to_string().contains("non-empty") || err.to_string().contains("255 bytes"),
                "{err}"
            );
            server.await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn session_ss_survives_transient_icmp_connection_refused() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let engine = engine_from_profile(&format!(
            "[Proxy]\nLeaf = ss, 127.0.0.1, {port}, encrypt-method=none, password=mock-secret, udp-relay=true\n"
        ));
        let mut datagram = open_policy_datagram(
            &engine,
            "Leaf",
            "origin.example.test",
            Vec::new(),
            Duration::from_secs(2),
            engine.dial_options(),
            None,
        )
        .await
        .unwrap();

        // Send while no listener is bound on `port` to provoke ICMP Port Unreachable
        // (ConnectionRefused) on the connected UDP socket's recv path.
        datagram
            .send("origin.example.test".into(), 53, b"mock-probe".to_vec())
            .await
            .unwrap();
        // Drive the receive path over the queued error; it must not surface.
        assert!(
            tokio::time::timeout(Duration::from_millis(40), datagram.recv())
                .await
                .is_err(),
            "transient ICMP ConnectionRefused must not end the receive path"
        );

        // Bind a server on the same port and confirm the same session still relays traffic.
        let server = UdpSocket::bind(("127.0.0.1", port)).await.unwrap();
        let server_task = tokio::spawn(async move {
            let mut crypto = SsUdpCrypto::new(SsMethod::None, "").unwrap();
            let mut buf = [0u8; 2048];
            let (len, peer) = server.recv_from(&mut buf).await.unwrap();
            let (host, target_port, payload) = crypto.open(&buf[..len]).unwrap();
            assert_eq!(
                (host.as_str(), target_port, payload.as_slice()),
                ("origin.example.test", 53, b"mock-after-icmp".as_slice())
            );
            let reply = crypto.seal(&host, target_port, b"mock-reply").unwrap();
            server.send_to(&reply, peer).await.unwrap();
        });

        // Retry send up to 3 times in case the OS queued a second ECONNREFUSED on send.
        let mut received = None;
        for _ in 0..3 {
            datagram
                .send(
                    "origin.example.test".into(),
                    53,
                    b"mock-after-icmp".to_vec(),
                )
                .await
                .expect("transient ICMP ConnectionRefused must not tear down Shadowsocks UDP session");
            if let Ok(reply) = tokio::time::timeout(Duration::from_millis(250), datagram.recv()).await
            {
                received = Some(reply.expect("Shadowsocks UDP session failed after ICMP error"));
                break;
            }
        }
        assert_eq!(
            received,
            Some(("origin.example.test".into(), 53, b"mock-reply".to_vec()))
        );
        drop(datagram);
        server_task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn snell_v5_quic_proxy_split_client_hello_uses_single_socket() {
    with_timeout(Duration::from_secs(5), async {
        // 1. Direct QUIC Proxy Mode branch.
        let target_host = "split-hello.example.test";
        let envelope_overhead = 61 + target_host.len();
        let (server, sender, mut reply_rx, session) = spawn_snell_v5_quic_proxy_session(
            16,
            Duration::from_secs(2),
            SnellV5SessionLimits::new(4, 2)
                .with_quic_rebind_delay(Duration::from_secs(1), Duration::from_secs(4)),
        )
        .await;

        let mut initial_part_1 = vec![0xc0, 0, 0, 0, 1, 0x11];
        initial_part_1.resize(1200, 0x11);
        let mut initial_part_2 = vec![0xc0, 0, 0, 0, 1, 0x22];
        initial_part_2.resize(1240, 0x22);
        let handshake_pkt = b"\xe0\x00\x00\x00\x01mock-handshake".to_vec();
        let mut buffer = [0u8; 4096];

        // Send a 2-datagram split ClientHello back-to-back before any server reply.
        sender
            .send((target_host.into(), 443, initial_part_1.clone()))
            .await
            .unwrap();
        sender
            .send((target_host.into(), 443, initial_part_2.clone()))
            .await
            .unwrap();

        let (len_1, peer_1) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(len_1, initial_part_1.len() + envelope_overhead);
        assert_ne!(&buffer[..len_1], initial_part_1.as_slice());

        let (len_2, peer_2) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(
            peer_2, peer_1,
            "back-to-back split ClientHello Initial #2 must stay on the same socket"
        );
        assert_eq!(
            &buffer[..len_2],
            initial_part_2.as_slice(),
            "back-to-back split ClientHello Initial #2 must be sent raw without re-enveloping"
        );

        // Server receives both fragments on the single session and completes handshake.
        server
            .send_to(b"mock-server-hello", peer_1)
            .await
            .unwrap();
        assert_eq!(
            reply_rx.recv().await.unwrap(),
            (target_host.into(), 443, b"mock-server-hello".to_vec())
        );

        sender
            .send((target_host.into(), 443, handshake_pkt.clone()))
            .await
            .unwrap();
        let (len_hs, peer_hs) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(peer_hs, peer_1);
        assert_eq!(&buffer[..len_hs], handshake_pkt.as_slice());

        server
            .send_to(b"mock-handshake-done", peer_1)
            .await
            .unwrap();
        assert_eq!(
            reply_rx.recv().await.unwrap(),
            (target_host.into(), 443, b"mock-handshake-done".to_vec())
        );

        drop(sender);
        session.await.unwrap().unwrap();

        // 2. Underlying-policy QUIC Proxy Mode branch (`Policy`).
        let policy_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let policy_port = policy_server.local_addr().unwrap().port();
        let engine = engine_from_profile(&format!(
            "[Proxy]\nLeaf = snell, 127.0.0.1, {policy_port}, psk=mock-secret, version=5, underlying-proxy=DIRECT\n"
        ));
        let mut datagram = open_policy_datagram(
            &engine,
            "Leaf",
            target_host,
            Vec::new(),
            Duration::from_secs(2),
            engine.dial_options(),
            None,
        )
        .await
        .unwrap();

        datagram
            .send(target_host.into(), 443, initial_part_1.clone())
            .await
            .unwrap();
        datagram
            .send(target_host.into(), 443, initial_part_2.clone())
            .await
            .unwrap();

        let (len_p1, policy_peer_1) = policy_server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(len_p1, initial_part_1.len() + envelope_overhead);
        assert_ne!(&buffer[..len_p1], initial_part_1.as_slice());

        let (len_p2, policy_peer_2) = policy_server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(
            policy_peer_2, policy_peer_1,
            "underlying-policy split ClientHello Initial #2 must stay on the same socket"
        );
        assert_eq!(&buffer[..len_p2], initial_part_2.as_slice());

        policy_server
            .send_to(b"mock-policy-server-hello", policy_peer_1)
            .await
            .unwrap();
        assert_eq!(
            datagram.recv().await.unwrap(),
            (target_host.into(), 443, b"mock-policy-server-hello".to_vec())
        );
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn snell_v5_quic_proxy_rebinds_and_re_envelopes_retransmitted_initial_after_loss() {
    // Real loopback sockets carry the datagrams, so only `advance` may move
    // the paused clock.
    let _clock = crate::runtime::test_harness::hold_paused_clock();
    with_timeout(Duration::from_secs(5), async {
        let target_host = "retransmit.example.test";
        // Snell v5 QPM envelope overhead: 16B salt + (7B header + 16B tag)
        // + (4B request header + host.len() + 2B port + 16B tag) = 61 + host.len().
        let envelope_overhead = 61 + target_host.len();
        let (server, sender, mut reply_rx, session) = spawn_snell_v5_quic_proxy_session(
            16,
            Duration::from_secs(2),
            SnellV5SessionLimits::new(4, 2)
                .with_quic_rebind_delay(Duration::from_millis(30), Duration::from_millis(120)),
        )
        .await;

        let mut initial_1 = vec![0xc0, 0, 0, 0, 1, 0x11];
        initial_1.resize(1200, 0x11);
        let mut initial_2 = vec![0xc0, 0, 0, 0, 1, 0x22];
        initial_2.resize(1240, 0x22);
        let mut zero_rtt = vec![0xd0, 0, 0, 0, 1, 0x33];
        zero_rtt.resize(128, 0x33);
        let mut initial_pto = vec![0xc0, 0, 0, 0, 1, 0x44];
        initial_pto.resize(1200, 0x44);
        let mut initial_ack = vec![0xc0, 0, 0, 0, 1, 0x55];
        initial_ack.resize(64, 0x55);
        let one_rtt = b"\x40mock-1rtt-payload".to_vec();

        let mut buffer = [0u8; 4096];

        // 1. Split 2-packet ClientHello arrives on socket #1; datagram #1 is dropped
        //    by the network/server without a reply, datagram #2 stays raw on socket #1.
        sender
            .send((target_host.into(), 443, initial_1.clone()))
            .await
            .unwrap();
        sender
            .send((target_host.into(), 443, initial_2.clone()))
            .await
            .unwrap();
        let (len_1, peer_1) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(len_1, initial_1.len() + envelope_overhead);
        assert_ne!(&buffer[..len_1], initial_1.as_slice());

        let (len_2, peer_1_split) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(peer_1_split, peer_1);
        assert_eq!(&buffer[..len_2], initial_2.as_slice());

        // 2. A non-Initial datagram (e.g. QUIC v1 0-RTT) sent before establishment
        //    stays raw on socket #1 rather than rebinding spuriously.
        sender
            .send((target_host.into(), 443, zero_rtt.clone()))
            .await
            .unwrap();
        let (len_0rtt, peer_0rtt) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(peer_0rtt, peer_1);
        assert_eq!(&buffer[..len_0rtt], zero_rtt.as_slice());

        // 3. After waiting past the initial 30ms rebind cooldown, the QUIC client's
        //    PTO-retransmitted Initial binds a fresh UDP socket and replays both
        //    buffered Initials in order: packet #1 enveloped, packet #2 raw.
        tokio::time::advance(Duration::from_millis(45)).await;
        sender
            .send((target_host.into(), 443, initial_1.clone()))
            .await
            .unwrap();
        let (len_rebound_1, peer_2) = server.recv_from(&mut buffer).await.unwrap();
        assert_ne!(
            peer_2, peer_1,
            "retransmitted Initial after cooldown must rebind a fresh UDP socket"
        );
        assert_eq!(len_rebound_1, initial_1.len() + envelope_overhead);
        assert_ne!(&buffer[..len_rebound_1], initial_1.as_slice());

        let (len_rebound_2, peer_2_split) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(peer_2_split, peer_2);
        assert_eq!(&buffer[..len_rebound_2], initial_2.as_slice());

        // 4. Immediately sending another Initial within the doubled 60ms backoff
        //    cooldown stays raw on socket #2 without rebinding again.
        sender
            .send((target_host.into(), 443, initial_pto.clone()))
            .await
            .unwrap();
        let (len_cooldown, peer_cooldown) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(peer_cooldown, peer_2);
        assert_eq!(&buffer[..len_cooldown], initial_pto.as_slice());

        // 5. Server accepts the fresh session on socket #2 and replies.
        server
            .send_to(b"mock-server-initial", peer_2)
            .await
            .unwrap();
        assert_eq!(
            reply_rx.recv().await.unwrap(),
            (target_host.into(), 443, b"mock-server-initial".to_vec())
        );

        // 6. Once established, subsequent Initial ACKs (even after waiting past the
        //    rebind delay) and 1-RTT packets go out raw on socket #2 without rebinding.
        tokio::time::advance(Duration::from_millis(75)).await;
        sender
            .send((target_host.into(), 443, initial_ack.clone()))
            .await
            .unwrap();
        let (len_ack, peer_ack) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(peer_ack, peer_2);
        assert_eq!(&buffer[..len_ack], initial_ack.as_slice());

        sender
            .send((target_host.into(), 443, one_rtt.clone()))
            .await
            .unwrap();
        let (len_1rtt, peer_1rtt) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(peer_1rtt, peer_2);
        assert_eq!(&buffer[..len_1rtt], one_rtt.as_slice());

        server.send_to(b"mock-server-1rtt", peer_2).await.unwrap();
        assert_eq!(
            reply_rx.recv().await.unwrap(),
            (target_host.into(), 443, b"mock-server-1rtt".to_vec())
        );

        drop(sender);
        session.await.unwrap().unwrap();
    })
    .await;
}
