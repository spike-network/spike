use super::*;
use std::sync::atomic::AtomicUsize;

#[tokio::test]
async fn open_stream_sends_socks_addr_before_synack_wait() {
    // If the client waited for SYNACK before sending the address, this
    // would hang until the configured timeout. Completing quickly proves order.
    let (client, server) = tokio::io::duplex(4096);
    tokio::spawn(test_support::run_fake_anytls_server(server));
    let session = Session::from_raw(AnyStream::new(tokio::io::BufStream::new(client)), "secret")
        .await
        .unwrap();
    let reservation = session.try_reserve_stream().unwrap();
    let started = std::time::Instant::now();
    let stream = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        session.open_stream("example.com", 443, Duration::from_secs(2), reservation),
    )
    .await
    .expect("open_stream must not deadlock waiting for SYNACK before SocksAddr")
    .unwrap();
    assert!(started.elapsed() < std::time::Duration::from_millis(500));
    drop(stream);
}

#[tokio::test]
async fn open_stream_uses_caller_synack_timeout_for_v1_servers() {
    let (client, mut server) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        let mut authentication = [0_u8; 64];
        server.read_exact(&mut authentication).await.unwrap();
        let (command, _, _) = read_frame(&mut server).await.unwrap();
        assert_eq!(command, CMD_SETTINGS);
        let (command, sid, _) = read_frame(&mut server).await.unwrap();
        assert_eq!(command, CMD_SYN);
        let (command, data_sid, data) = read_frame(&mut server).await.unwrap();
        assert_eq!(command, CMD_PSH);
        assert_eq!(data_sid, sid);
        assert!(!data.is_empty());
        tokio::time::sleep(Duration::from_secs(1)).await;
    });

    let session = Session::from_raw(AnyStream::new(client), "secret")
        .await
        .unwrap();
    let reservation = session.try_reserve_stream().unwrap();
    let started = Instant::now();
    let stream = tokio::time::timeout(
        Duration::from_millis(250),
        session.open_stream("example.com", 443, Duration::from_millis(20), reservation),
    )
    .await
    .expect("v1 compatibility wait must use the caller timeout")
    .unwrap();
    assert!(started.elapsed() < Duration::from_millis(250));
    drop(stream);
}

#[tokio::test]
async fn dropping_session_closes_transport_halves() {
    let (client, mut server) = tokio::io::duplex(4096);
    let session = Session::from_raw(AnyStream::new(client), "secret")
        .await
        .unwrap();

    drop(session);

    let mut wire = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), server.read_to_end(&mut wire))
        .await
        .expect("dropping the session must stop its transport tasks")
        .unwrap();
    assert!(!wire.is_empty());
}

#[tokio::test]
async fn uot_request_is_early_data_before_synack_wait() {
    let (client, mut server) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        let mut authentication = [0_u8; 64];
        server.read_exact(&mut authentication).await.unwrap();
        let (command, _, _) = read_frame(&mut server).await.unwrap();
        assert_eq!(command, CMD_SETTINGS);
        let (command, sid, _) = read_frame(&mut server).await.unwrap();
        assert_eq!(command, CMD_SYN);
        let (command, data_sid, data) = read_frame(&mut server).await.unwrap();
        assert_eq!(command, CMD_PSH);
        assert_eq!(data_sid, sid);

        let mut expected = Vec::new();
        append_socks_addr(&mut expected, UOT_V2_MAGIC_HOST, 0).unwrap();
        expected.extend_from_slice(&encode_uot_request());
        assert_eq!(data, expected);

        server
            .write_all(&build_frame(CMD_SYNACK, sid, &[]))
            .await
            .unwrap();
    });

    let session = Session::from_raw(AnyStream::new(client), "secret")
        .await
        .unwrap();
    let reservation = session.try_reserve_stream().unwrap();
    tokio::time::timeout(
        std::time::Duration::from_millis(500),
        session.open_uot_stream(Duration::from_millis(500), reservation),
    )
    .await
    .expect("UoT open must not wait for the optimistic SYNACK timeout")
    .unwrap();
}

#[test]
fn uot_datagram_encodes_packet_mode_address_families() {
    assert_eq!(
        encode_uot_datagram("192.0.2.1", 53, b"v4").unwrap(),
        [&[0x00, 192, 0, 2, 1, 0, 53, 0, 2], b"v4".as_slice(),].concat()
    );
    assert_eq!(
        encode_uot_datagram("dns.example.test", 5353, b"domain").unwrap(),
        [
            &[0x02, 16],
            b"dns.example.test".as_slice(),
            &[0x14, 0xe9, 0, 6],
            b"domain".as_slice(),
        ]
        .concat()
    );
    let ipv6 = encode_uot_datagram("2001:db8::1", 443, b"v6").unwrap();
    assert_eq!(ipv6[0], 0x01);
    assert_eq!(&ipv6[17..], &[0x01, 0xbb, 0, 2, b'v', b'6']);
}

#[tokio::test]
async fn uot_datagram_reader_preserves_fragmented_packet_boundaries() {
    let first =
        encode_uot_datagram("echo.example.test", 9000, b"first").expect("encode first packet");
    let second = encode_uot_datagram("2001:db8::7", 9001, b"second").expect("encode second packet");
    let wire = [first, second].concat();
    let (mut writer, mut reader) = tokio::io::duplex(8);
    tokio::spawn(async move {
        for chunk in wire.chunks(3) {
            writer.write_all(chunk).await.unwrap();
        }
    });

    assert_eq!(
        read_uot_datagram(&mut reader).await.unwrap(),
        ("echo.example.test".to_string(), 9000, b"first".to_vec())
    );
    assert_eq!(
        read_uot_datagram(&mut reader).await.unwrap(),
        ("2001:db8::7".to_string(), 9001, b"second".to_vec())
    );
}

#[tokio::test]
async fn uot_datagram_reader_rejects_unknown_address_family() {
    let mut input = &[0xff_u8][..];
    let error = read_uot_datagram(&mut input).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("unsupported AnyTLS UoT address family 0xff"),
        "{error:#}"
    );
}

#[test]
fn socks_addr_domain() {
    let mut v = Vec::new();
    append_socks_addr(&mut v, "example.com", 443).unwrap();
    assert_eq!(v[0], 0x03);
    assert_eq!(v[1], 11);
}

#[test]
fn frame_roundtrip_shape() {
    // SYN frame header only
    let mut frame = Vec::new();
    frame.push(CMD_SYN);
    frame.extend_from_slice(&1u32.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    assert_eq!(frame.len(), 7);
    assert_eq!(frame[0], CMD_SYN);
}

#[tokio::test]
async fn inbound_backpressure_preserves_large_response_and_fin() {
    const FRAME_COUNT: usize = READ_QUEUE_FRAMES_PER_STREAM + 8;
    const FRAME_BYTES: usize = 1024;

    let (client, mut server) = tokio::io::duplex(4096);
    let server_task = tokio::spawn(async move {
        let mut authentication = [0_u8; 64];
        server.read_exact(&mut authentication).await.unwrap();
        let (command, _, _) = read_frame(&mut server).await.unwrap();
        assert_eq!(command, CMD_SETTINGS);
        let (command, sid, _) = read_frame(&mut server).await.unwrap();
        assert_eq!(command, CMD_SYN);
        let (command, data_sid, data) = read_frame(&mut server).await.unwrap();
        assert_eq!(command, CMD_PSH);
        assert_eq!(data_sid, sid);
        assert!(!data.is_empty());

        server
            .write_all(&build_frame(CMD_SYNACK, sid, &[]))
            .await
            .unwrap();
        for index in 0..FRAME_COUNT {
            let payload = vec![index as u8; FRAME_BYTES];
            server
                .write_all(&build_frame(CMD_PSH, sid, &payload))
                .await
                .unwrap();
        }
        server
            .write_all(&build_frame(CMD_FIN, sid, &[]))
            .await
            .unwrap();
    });

    let session = Session::from_raw(AnyStream::new(client), "secret")
        .await
        .unwrap();
    let reservation = session.try_reserve_stream().unwrap();
    let mut stream = session
        .open_stream(
            "large-response.example.test",
            443,
            Duration::from_secs(1),
            reservation,
        )
        .await
        .unwrap();

    // Let the server outrun the consumer and fill the per-stream queue.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut received))
        .await
        .expect("backpressured response must finish")
        .unwrap();
    server_task.await.unwrap();

    let expected = (0..FRAME_COUNT)
        .flat_map(|index| std::iter::repeat_n(index as u8, FRAME_BYTES))
        .collect::<Vec<_>>();
    assert_eq!(received, expected);
}

#[tokio::test]
async fn inbound_stream_limit_backpressures_without_dropping_frames() {
    let (write_tx, _write_rx) = mpsc::unbounded_channel();
    let write = WritePipe {
        tx: write_tx,
        permits: Arc::new(Semaphore::new(4)),
        waiters: Arc::new(Mutex::new(Vec::new())),
        write_dead: Arc::new(AtomicBool::new(false)),
    };
    let streams = Mutex::new(HashMap::new());
    let pending = Mutex::new(HashMap::new());
    let heartbeats = Mutex::new(Vec::new());
    let active = Arc::new(AtomicUsize::new(1));
    let last_used = Arc::new(Mutex::new(Instant::now()));
    let read_permits = Arc::new(Semaphore::new(4));
    let close_reason = Arc::new(Mutex::new(None));
    let (tx, mut rx) = mpsc::channel(1);
    streams.lock().unwrap().insert(
        1,
        StreamEntry {
            tx,
            close_reason: close_reason.clone(),
            _reservation: StreamReservation {
                active: Arc::clone(&active),
                last_used: Arc::clone(&last_used),
            },
        },
    );
    let dead = AtomicBool::new(false);
    let peer_v2 = AtomicBool::new(false);
    let state = DispatchState {
        streams: &streams,
        pending: &pending,
        heartbeats: &heartbeats,
        read_permits: &read_permits,
        write: &write,
        dead: &dead,
        peer_v2: &peer_v2,
    };

    dispatch(CMD_PSH, 1, vec![1], &state).await.unwrap();
    let mut second = Box::pin(dispatch(CMD_PSH, 1, vec![2], &state));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut second)
            .await
            .is_err(),
        "a full per-stream queue must apply backpressure"
    );
    assert!(streams.lock().unwrap().contains_key(&1));
    assert_eq!(active.load(Ordering::Relaxed), 1);
    assert!(close_reason.lock().unwrap().is_none());

    let StreamMsg::Data(first) = rx.recv().await.unwrap() else {
        panic!("expected first queued frame");
    };
    assert_eq!(first.data, [1]);
    drop(first);
    tokio::time::timeout(Duration::from_secs(1), &mut second)
        .await
        .expect("second frame must resume after capacity is released")
        .unwrap();
    drop(second);

    let mut fin = Box::pin(dispatch(CMD_FIN, 1, Vec::new(), &state));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut fin)
            .await
            .is_err(),
        "FIN must wait behind queued data"
    );
    let StreamMsg::Data(second) = rx.recv().await.unwrap() else {
        panic!("expected second queued frame");
    };
    assert_eq!(second.data, [2]);
    drop(second);
    tokio::time::timeout(Duration::from_secs(1), &mut fin)
        .await
        .expect("FIN must resume after queued data is consumed")
        .unwrap();
    drop(fin);
    assert!(matches!(rx.recv().await, Some(StreamMsg::Fin)));
}

#[tokio::test]
async fn inbound_session_limit_backpressures_without_dropping_other_streams() {
    let (write_tx, _write_rx) = mpsc::unbounded_channel();
    let write = WritePipe {
        tx: write_tx,
        permits: Arc::new(Semaphore::new(4)),
        waiters: Arc::new(Mutex::new(Vec::new())),
        write_dead: Arc::new(AtomicBool::new(false)),
    };
    let streams = Mutex::new(HashMap::new());
    let pending = Mutex::new(HashMap::new());
    let heartbeats = Mutex::new(Vec::new());
    let active = Arc::new(AtomicUsize::new(2));
    let last_used = Arc::new(Mutex::new(Instant::now()));
    let read_permits = Arc::new(Semaphore::new(1));
    let first_reason = Arc::new(Mutex::new(None));
    let second_reason = Arc::new(Mutex::new(None));
    let (first_tx, mut first_rx) = mpsc::channel(1);
    let (second_tx, mut second_rx) = mpsc::channel(1);
    streams.lock().unwrap().insert(
        1,
        StreamEntry {
            tx: first_tx,
            close_reason: first_reason,
            _reservation: StreamReservation {
                active: Arc::clone(&active),
                last_used: Arc::clone(&last_used),
            },
        },
    );
    streams.lock().unwrap().insert(
        2,
        StreamEntry {
            tx: second_tx,
            close_reason: second_reason.clone(),
            _reservation: StreamReservation {
                active: Arc::clone(&active),
                last_used: Arc::clone(&last_used),
            },
        },
    );
    let dead = AtomicBool::new(false);
    let peer_v2 = AtomicBool::new(false);
    let state = DispatchState {
        streams: &streams,
        pending: &pending,
        heartbeats: &heartbeats,
        read_permits: &read_permits,
        write: &write,
        dead: &dead,
        peer_v2: &peer_v2,
    };

    dispatch(CMD_PSH, 1, vec![1], &state).await.unwrap();
    let mut second = Box::pin(dispatch(CMD_PSH, 2, vec![2], &state));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut second)
            .await
            .is_err(),
        "a full session queue must apply backpressure"
    );

    assert!(streams.lock().unwrap().contains_key(&1));
    assert!(streams.lock().unwrap().contains_key(&2));
    assert_eq!(active.load(Ordering::Relaxed), 2);
    assert!(second_reason.lock().unwrap().is_none());
    let StreamMsg::Data(first) = first_rx.recv().await.unwrap() else {
        panic!("expected first-stream data");
    };
    assert_eq!(first.data, [1]);
    drop(first);
    tokio::time::timeout(Duration::from_secs(1), &mut second)
        .await
        .expect("second stream must resume after session capacity is released")
        .unwrap();
    drop(second);
    let StreamMsg::Data(second) = second_rx.recv().await.unwrap() else {
        panic!("expected second-stream data");
    };
    assert_eq!(second.data, [2]);
}

#[tokio::test]
async fn write_queue_permits_are_held_until_the_writer_drains() {
    let (tx, mut rx) = mpsc::unbounded_channel::<(Option<OwnedSemaphorePermit>, Vec<u8>)>();
    let pipe = WritePipe {
        tx,
        permits: Arc::new(Semaphore::new(4)),
        waiters: Arc::new(Mutex::new(Vec::new())),
        write_dead: Arc::new(AtomicBool::new(false)),
    };

    for _ in 0..4 {
        pipe.send_frame(CMD_PSH, 1, &[0xA5; 16]).await.unwrap();
    }
    // All permits are parked in the queue; the next frame must wait.
    assert!(pipe.permits.try_acquire().is_err());
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(50),
            pipe.send_frame(CMD_PSH, 1, &[0xA5; 16]),
        )
        .await
        .is_err(),
        "send_frame must block while the queue holds every permit"
    );

    // Simulate the writer flushing one frame: the permit comes back.
    let (permit, _frame) = rx.recv().await.unwrap();
    drop(permit);
    pipe.send_frame(CMD_PSH, 1, &[0xA5; 16]).await.unwrap();
}

#[tokio::test]
async fn half_close_preserves_queued_and_future_inbound_data() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client, mut server) = tokio::io::duplex(8192);
        let server_task = tokio::spawn(async move {
            let mut auth = [0u8; 64];
            server.read_exact(&mut auth).await.unwrap();
            let (cmd, _, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_SETTINGS);
            server
                .write_all(&build_frame(CMD_SERVER_SETTINGS, 0, b"v=2\n"))
                .await
                .unwrap();
            let (cmd, sid, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_SYN);
            let (cmd, data_sid, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_PSH);
            assert_eq!(data_sid, sid);
            server
                .write_all(&build_frame(CMD_SYNACK, sid, &[]))
                .await
                .unwrap();
            // Queue inbound data BEFORE client half-closes.
            server
                .write_all(&build_frame(CMD_PSH, sid, b"before-fin|"))
                .await
                .unwrap();
            let (cmd, req_sid, req) = read_frame(&mut server).await.unwrap();
            assert_eq!(
                (cmd, req_sid, req),
                (CMD_PSH, sid, b"mock-request".to_vec())
            );
            let (cmd, fin_sid, _) = read_frame(&mut server).await.unwrap();
            assert_eq!((cmd, fin_sid), (CMD_FIN, sid));
            // Send additional inbound data AFTER client's CMD_FIN.
            server
                .write_all(&build_frame(CMD_PSH, sid, b"after-fin"))
                .await
                .unwrap();
            server
                .write_all(&build_frame(CMD_FIN, sid, &[]))
                .await
                .unwrap();
        });

        let session = Session::from_raw(AnyStream::new(client), "mock-secret")
            .await
            .unwrap();
        let reservation = session.try_reserve_stream().unwrap();
        let mut stream = session
            .open_stream("example.test", 443, Duration::from_secs(2), reservation)
            .await
            .unwrap();

        stream.write_all(b"mock-request").await.unwrap();
        stream.shutdown().await.unwrap();

        let err = stream.write_all(b"late").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"before-fin|after-fin");
        server_task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn open_stream_cancellation_sends_fin_and_frees_slot() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client, mut server) = tokio::io::duplex(8192);
        let (syn_seen_tx, syn_seen_rx) = oneshot::channel();
        let (fin_seen_tx, fin_seen_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            let mut auth = [0u8; 64];
            server.read_exact(&mut auth).await.unwrap();
            let (cmd, _, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_SETTINGS);
            let (cmd, sid, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_SYN);
            let (cmd, data_sid, _) = read_frame(&mut server).await.unwrap();
            assert_eq!((cmd, data_sid), (CMD_PSH, sid));
            let _ = syn_seen_tx.send(sid);
            let (cmd, fin_sid, _) = read_frame(&mut server).await.unwrap();
            assert_eq!((cmd, fin_sid), (CMD_FIN, sid));
            let _ = fin_seen_tx.send(());
        });

        let session = Session::from_raw(AnyStream::new(client), "mock-secret")
            .await
            .unwrap();
        let reservation = session.try_reserve_stream().unwrap();
        assert_eq!(session.stream_count(), 1);

        {
            let open =
                session.open_stream("example.test", 443, Duration::from_secs(10), reservation);
            tokio::pin!(open);
            tokio::select! {
                _ = &mut open => panic!("open_stream unexpectedly resolved before SYNACK"),
                sid = syn_seen_rx => {
                    assert!(sid.unwrap() > 0);
                }
            }
        }
        // Dropping the pinned future cancels open_stream; slot must be freed and CMD_FIN sent.
        assert_eq!(session.stream_count(), 0);
        fin_seen_rx.await.unwrap();
        server_task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn control_frames_are_delivered_under_saturated_write_permits() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (tx, mut rx) = mpsc::unbounded_channel::<(Option<OwnedSemaphorePermit>, Vec<u8>)>();
        let pipe = WritePipe {
            tx,
            permits: Arc::new(Semaphore::new(2)),
            waiters: Arc::new(Mutex::new(Vec::new())),
            write_dead: Arc::new(AtomicBool::new(false)),
        };

        pipe.send_frame(CMD_PSH, 1, b"one").await.unwrap();
        pipe.send_frame(CMD_PSH, 1, b"two").await.unwrap();
        assert_eq!(pipe.permits.available_permits(), 0);

        // Control frames must bypass data permit exhaustion and preserve FIFO order.
        pipe.send_control_frame(CMD_FIN, 1, &[]).unwrap();
        pipe.send_control_frame(CMD_HEART_RESP, 0, &[]).unwrap();

        let mut cmds = Vec::new();
        for _ in 0..4 {
            let (_permit, frame) = rx.recv().await.unwrap();
            cmds.push(frame[0]);
        }
        assert_eq!(cmds, vec![CMD_PSH, CMD_PSH, CMD_FIN, CMD_HEART_RESP]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn partial_write_returns_ready_and_reader_exit_wakes_parked_writer() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut auth = [0u8; 64];
            server.read_exact(&mut auth).await.unwrap();
            let _ = read_frame(&mut server).await.unwrap();
            let (_, sid, _) = read_frame(&mut server).await.unwrap();
            let _ = read_frame(&mut server).await.unwrap();
            server
                .write_all(&build_frame(CMD_SYNACK, sid, &[]))
                .await
                .unwrap();
            server
        });

        let session = Session::from_raw(AnyStream::new(client), "mock-secret")
            .await
            .unwrap();
        let reservation = session.try_reserve_stream().unwrap();
        let mut stream = session
            .open_stream("example.test", 443, Duration::from_secs(2), reservation)
            .await
            .unwrap();
        let server = server_task.await.unwrap();

        // Hold all but 1 data permit so a 2-chunk buffer partially enqueues 1 chunk.
        let held = session
            .write
            .permits
            .clone()
            .acquire_many_owned(WRITE_QUEUE_FRAMES - 1)
            .await
            .unwrap();
        let two_chunks = vec![0x42u8; 0xFFFF + 128];
        let mut cx = TaskContext::from_waker(std::task::Waker::noop());
        let first_write = Pin::new(&mut stream).poll_write(&mut cx, &two_chunks);
        assert!(
            matches!(first_write, Poll::Ready(Ok(0xFFFF))),
            "partial enqueue must return Poll::Ready(Ok(off)), got {first_write:?}"
        );

        // Now exhaust the last permit too so the next write parks; dropping server
        // closes the reader and must wake the parked writer with BrokenPipe.
        let last_permit = session.write.permits.clone().try_acquire_owned().ok();
        assert_eq!(session.write.permits.available_permits(), 0);
        let mut write_fut = Box::pin(stream.write(b"blocked"));
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut write_fut)
                .await
                .is_err(),
            "writer should park when permits are exhausted"
        );
        drop(server);
        let err = write_fut.await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        drop((held, last_permit));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cmd_fin_and_cmd_alert_resolve_pending_open_immediately() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // Case 1: CMD_FIN before SYNACK resolves pending open immediately as Rejected.
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut auth = [0u8; 64];
            server.read_exact(&mut auth).await.unwrap();
            let _ = read_frame(&mut server).await.unwrap();
            let (cmd, sid, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_SYN);
            let _ = read_frame(&mut server).await.unwrap();
            server
                .write_all(&build_frame(CMD_FIN, sid, &[]))
                .await
                .unwrap();
            std::future::pending::<()>().await;
        });
        let session = Session::from_raw(AnyStream::new(client), "mock-secret")
            .await
            .unwrap();
        let reservation = session.try_reserve_stream().unwrap();
        let err = session
            .open_stream("example.test", 443, Duration::from_secs(10), reservation)
            .await
            .err()
            .expect("CMD_FIN before SYNACK must fail open_stream");
        assert!(matches!(err, AnyTlsOpenError::Rejected(_)), "{err:?}");
        assert!(err.to_string().contains("closed before SYNACK"), "{err:#}");
        assert!(session.alive());
        assert_eq!(session.stream_count(), 0);
        server_task.abort();

        // Case 2: CMD_ALERT resolves pending open as Transport with alert text and marks dead.
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut auth = [0u8; 64];
            server.read_exact(&mut auth).await.unwrap();
            let _ = read_frame(&mut server).await.unwrap();
            let (cmd, _, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_SYN);
            let _ = read_frame(&mut server).await.unwrap();
            server
                .write_all(&build_frame(CMD_ALERT, 0, b"mock-server-alert"))
                .await
                .unwrap();
            std::future::pending::<()>().await;
        });
        let session = Session::from_raw(AnyStream::new(client), "mock-secret")
            .await
            .unwrap();
        let reservation = session.try_reserve_stream().unwrap();
        let err = session
            .open_stream("example.test", 443, Duration::from_secs(10), reservation)
            .await
            .err()
            .expect("CMD_ALERT must fail pending open_stream");
        assert!(matches!(err, AnyTlsOpenError::Transport(_)), "{err:?}");
        assert!(err.to_string().contains("mock-server-alert"), "{err:#}");
        assert!(!session.alive());
        assert_eq!(session.stream_count(), 0);
        server_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn v2_synack_timeout_preserves_sibling_stream_and_live_session() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client, mut server) = tokio::io::duplex(8192);
        let (fin_seen_tx, fin_seen_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            let mut auth = [0u8; 64];
            server.read_exact(&mut auth).await.unwrap();
            let (cmd, _, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_SETTINGS);
            server
                .write_all(&build_frame(CMD_SERVER_SETTINGS, 0, b"v=2\n"))
                .await
                .unwrap();

            let mut waiting_addr = std::collections::HashSet::new();
            let mut first_sid = None;
            let mut slow_sid = None;
            let mut fin_seen_tx = Some(fin_seen_tx);
            while let Ok((cmd, sid, data)) = read_frame(&mut server).await {
                match cmd {
                    CMD_SYN => {
                        waiting_addr.insert(sid);
                    }
                    CMD_PSH if waiting_addr.remove(&sid) => {
                        if first_sid.is_none() {
                            first_sid = Some(sid);
                            server
                                .write_all(&build_frame(CMD_SYNACK, sid, &[]))
                                .await
                                .unwrap();
                        } else {
                            // Slow destination: deliberately withhold CMD_SYNACK.
                            slow_sid = Some(sid);
                        }
                    }
                    CMD_PSH if Some(sid) == first_sid => {
                        server
                            .write_all(&build_frame(CMD_PSH, sid, &data))
                            .await
                            .unwrap();
                    }
                    CMD_FIN if Some(sid) == slow_sid => {
                        if let Some(tx) = fin_seen_tx.take() {
                            let _ = tx.send(sid);
                        }
                    }
                    CMD_HEART_REQ => {
                        server
                            .write_all(&build_frame(CMD_HEART_RESP, sid, &[]))
                            .await
                            .unwrap();
                    }
                    _ => {}
                }
            }
        });

        let session = Session::from_raw(AnyStream::new(client), "mock-secret")
            .await
            .unwrap();
        let r1 = session.try_reserve_stream().unwrap();
        let mut sibling = session
            .open_stream("sibling.example.test", 443, Duration::from_secs(2), r1)
            .await
            .unwrap();
        assert!(session.peer_v2.load(Ordering::Acquire));

        let r2 = session.try_reserve_stream().unwrap();
        let err = session
            .open_stream("slow.example.test", 443, Duration::from_millis(40), r2)
            .await
            .err()
            .expect("v2 SYNACK timeout must return error");
        assert!(matches!(err, AnyTlsOpenError::SynAckTimeout), "{err:?}");
        assert!(err.to_string().contains("v2 SYNACK timed out"), "{err:#}");
        assert!(
            session.alive(),
            "single stream SYNACK timeout must not kill healthy session"
        );
        assert_eq!(session.stream_count(), 1);
        fin_seen_rx.await.unwrap();

        assert!(
            session.probe_liveness(Duration::from_secs(1)).await,
            "healthy v2 session must pass heartbeat liveness probe"
        );
        assert!(session.alive());

        // Sibling stream remains fully operational after the slow stream timed out.
        sibling.write_all(b"mock-sibling-ping").await.unwrap();
        let mut echoed = [0u8; 17];
        sibling.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"mock-sibling-ping");

        drop(sibling);
        drop(session);
        server_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unresponsive_session_fails_heartbeat_probe_and_retires() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client, mut server) = tokio::io::duplex(4096);
        let (fin_seen_tx, fin_seen_rx) = oneshot::channel();
        let (heart_seen_tx, heart_seen_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            let mut auth = [0u8; 64];
            server.read_exact(&mut auth).await.unwrap();
            let (cmd, _, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_SETTINGS);
            server
                .write_all(&build_frame(CMD_SERVER_SETTINGS, 0, b"v=2\n"))
                .await
                .unwrap();
            let (cmd, sid, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_SYN);
            let (cmd, data_sid, _) = read_frame(&mut server).await.unwrap();
            assert_eq!((cmd, data_sid), (CMD_PSH, sid));
            // Withhold CMD_SYNACK; observe CMD_FIN for the timed-out stream.
            let (cmd, fin_sid, _) = read_frame(&mut server).await.unwrap();
            assert_eq!((cmd, fin_sid), (CMD_FIN, sid));
            let _ = fin_seen_tx.send(());
            // Observe CMD_HEART_REQ but deliberately withhold CMD_HEART_RESP.
            let (cmd, _, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_HEART_REQ);
            let _ = heart_seen_tx.send(());
            std::future::pending::<()>().await;
        });

        let session = Session::from_raw(AnyStream::new(client), "mock-secret")
            .await
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        while !session.peer_v2.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline, "peer_v2 was never observed");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let reservation = session.try_reserve_stream().unwrap();
        let err = session
            .open_stream("example.test", 443, Duration::from_millis(40), reservation)
            .await
            .err()
            .expect("v2 SYNACK timeout must return error");
        assert!(matches!(err, AnyTlsOpenError::SynAckTimeout), "{err:?}");
        assert!(session.alive());
        assert_eq!(session.stream_count(), 0);
        fin_seen_rx.await.unwrap();

        assert!(
            !session.probe_liveness(Duration::from_millis(40)).await,
            "unresponsive session must fail heartbeat probe"
        );
        heart_seen_rx.await.unwrap();
        assert!(!session.alive());
        server_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn probe_liveness_stays_alive_when_inbound_data_arrives_without_heart_resp() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client, mut server) = tokio::io::duplex(8192);
        let (heart_seen_tx, heart_seen_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            let mut auth = [0u8; 64];
            server.read_exact(&mut auth).await.unwrap();
            let (cmd, _, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_SETTINGS);
            server
                .write_all(&build_frame(CMD_SERVER_SETTINGS, 0, b"v=2\n"))
                .await
                .unwrap();

            let (cmd, sibling_sid, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_SYN);
            let (cmd, addr_sid, _) = read_frame(&mut server).await.unwrap();
            assert_eq!((cmd, addr_sid), (CMD_PSH, sibling_sid));
            server
                .write_all(&build_frame(CMD_SYNACK, sibling_sid, &[]))
                .await
                .unwrap();

            // Observe CMD_HEART_REQ but withhold CMD_HEART_RESP (simulating
            // queued control response behind heavy downlink traffic). Sending
            // inbound CMD_PSH frames on the sibling stream during the probe
            // window must keep the session alive.
            let (cmd, _, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_HEART_REQ);
            let _ = heart_seen_tx.send(());
            server
                .write_all(&build_frame(CMD_PSH, sibling_sid, b"downlink-chunk-1"))
                .await
                .unwrap();

            // Continue echoing sibling traffic after probe_liveness finishes.
            let (cmd, echo_sid, payload) = read_frame(&mut server).await.unwrap();
            assert_eq!((cmd, echo_sid), (CMD_PSH, sibling_sid));
            server
                .write_all(&build_frame(CMD_PSH, sibling_sid, &payload))
                .await
                .unwrap();
            server
                .write_all(&build_frame(CMD_FIN, sibling_sid, &[]))
                .await
                .unwrap();
        });

        let session = Session::from_raw(AnyStream::new(client), "mock-secret")
            .await
            .unwrap();
        let reservation = session.try_reserve_stream().unwrap();
        let mut sibling = session
            .open_stream(
                "downlink.example.test",
                443,
                Duration::from_secs(2),
                reservation,
            )
            .await
            .unwrap();

        assert!(
            session.probe_liveness(Duration::from_millis(80)).await,
            "active inbound downlink frames during probe window must keep session alive"
        );
        heart_seen_rx.await.unwrap();
        assert!(session.alive());
        assert_eq!(session.stream_count(), 1);

        // Sibling stream must receive both the in-probe downlink chunk and
        // subsequent bidirectional traffic cleanly.
        let mut first_chunk = [0u8; 16];
        sibling.read_exact(&mut first_chunk).await.unwrap();
        assert_eq!(&first_chunk, b"downlink-chunk-1");

        sibling.write_all(b"sibling-echo-ok").await.unwrap();
        let mut rest = Vec::new();
        sibling.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"sibling-echo-ok");

        drop(sibling);
        drop(session);
        server_task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn probe_liveness_retires_silent_session_after_earlier_inbound_traffic() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client, mut server) = tokio::io::duplex(8192);
        let (heart_seen_tx, heart_seen_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            let mut auth = [0u8; 64];
            server.read_exact(&mut auth).await.unwrap();
            let (cmd, _, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_SETTINGS);
            server
                .write_all(&build_frame(CMD_SERVER_SETTINGS, 0, b"v=2\n"))
                .await
                .unwrap();

            let (cmd, sibling_sid, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_SYN);
            let (cmd, addr_sid, _) = read_frame(&mut server).await.unwrap();
            assert_eq!((cmd, addr_sid), (CMD_PSH, sibling_sid));
            server
                .write_all(&build_frame(CMD_SYNACK, sibling_sid, &[]))
                .await
                .unwrap();
            // Deliver inbound traffic BEFORE the liveness probe starts.
            server
                .write_all(&build_frame(CMD_PSH, sibling_sid, b"prior-frame"))
                .await
                .unwrap();

            // Once CMD_HEART_REQ arrives, stall completely (zero inbound frames).
            let (cmd, _, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_HEART_REQ);
            let _ = heart_seen_tx.send(());
            std::future::pending::<()>().await;
        });

        let session = Session::from_raw(AnyStream::new(client), "mock-secret")
            .await
            .unwrap();
        let reservation = session.try_reserve_stream().unwrap();
        let mut sibling = session
            .open_stream(
                "stalled.example.test",
                443,
                Duration::from_secs(2),
                reservation,
            )
            .await
            .unwrap();

        let mut prior = [0u8; 11];
        sibling.read_exact(&mut prior).await.unwrap();
        assert_eq!(&prior, b"prior-frame");

        assert!(
            !session.probe_liveness(Duration::from_millis(60)).await,
            "silent session with zero inbound frames during probe window must fail liveness"
        );
        heart_seen_rx.await.unwrap();
        assert!(!session.alive());

        let write_err = sibling.write_all(b"after-death").await.unwrap_err();
        assert_eq!(write_err.kind(), io::ErrorKind::BrokenPipe);

        drop(sibling);
        drop(session);
        server_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn probe_liveness_does_not_treat_cmd_alert_as_liveness() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut auth = [0u8; 64];
            server.read_exact(&mut auth).await.unwrap();
            let (cmd, _, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_SETTINGS);
            let (cmd, _, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_HEART_REQ);
            server
                .write_all(&build_frame(CMD_ALERT, 0, b"mock-probe-alert"))
                .await
                .unwrap();
            std::future::pending::<()>().await;
        });

        let session = Session::from_raw(AnyStream::new(client), "mock-secret")
            .await
            .unwrap();
        assert!(
            !session.probe_liveness(Duration::from_secs(1)).await,
            "CMD_ALERT during liveness probe must mark session dead"
        );
        assert!(!session.alive());
        server_task.abort();
    })
    .await
    .unwrap();
}
