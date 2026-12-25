use super::*;
use std::sync::atomic::AtomicUsize;

async fn with_timeout<F: std::future::Future>(secs: u64, fut: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(secs), fut)
        .await
        .unwrap()
}

async fn server_send_frame(
    server: &mut tokio::io::DuplexStream,
    cmd: u8,
    sid: u32,
    payload: &[u8],
) {
    server
        .write_all(&build_frame(cmd, sid, payload))
        .await
        .unwrap();
}

async fn server_accept_handshake(server: &mut tokio::io::DuplexStream) -> Vec<u8> {
    let mut auth = [0_u8; 64];
    server.read_exact(&mut auth).await.unwrap();
    let (cmd, _, payload) = read_frame(server).await.unwrap();
    assert_eq!(cmd, CMD_SETTINGS);
    payload
}

async fn server_accept_v2_handshake(server: &mut tokio::io::DuplexStream) {
    server_accept_handshake(server).await;
    server_send_frame(server, CMD_SERVER_SETTINGS, 0, b"v=2\n").await;
}

async fn server_accept_stream(server: &mut tokio::io::DuplexStream) -> (u32, Vec<u8>) {
    let (cmd, sid, _) = read_frame(server).await.unwrap();
    assert_eq!(cmd, CMD_SYN);
    let (cmd, data_sid, data) = read_frame(server).await.unwrap();
    assert_eq!((cmd, data_sid), (CMD_PSH, sid));
    (sid, data)
}

async fn server_accept_and_synack_stream(server: &mut tokio::io::DuplexStream) -> (u32, Vec<u8>) {
    let (sid, data) = server_accept_stream(server).await;
    server_send_frame(server, CMD_SYNACK, sid, &[]).await;
    (sid, data)
}

async fn server_accept_n_streams(server: &mut tokio::io::DuplexStream, count: usize) -> Vec<u32> {
    let mut sids = Vec::with_capacity(count);
    let mut waiting_addr = std::collections::HashSet::new();
    while sids.len() < count {
        let (cmd, sid, _) = read_frame(server).await.unwrap();
        match cmd {
            CMD_SYN => {
                waiting_addr.insert(sid);
            }
            CMD_PSH if waiting_addr.remove(&sid) => {
                sids.push(sid);
                server_send_frame(server, CMD_SYNACK, sid, &[]).await;
            }
            _ => {}
        }
    }
    sids
}

async fn open_test_session<S>(transport: S, secret: &str) -> Arc<Session>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    Session::from_raw(AnyStream::new(transport), secret)
        .await
        .unwrap()
}

async fn try_open_test_stream(
    session: &Arc<Session>,
    host: &str,
    timeout: Duration,
) -> std::result::Result<MuxStream, AnyTlsOpenError> {
    let reservation = session.try_reserve_stream().unwrap();
    session.open_stream(host, 443, timeout, reservation).await
}

async fn open_test_stream(session: &Arc<Session>, host: &str, timeout: Duration) -> MuxStream {
    try_open_test_stream(session, host, timeout).await.unwrap()
}

fn test_write_pipe(
    permits: usize,
) -> (
    WritePipe,
    mpsc::UnboundedReceiver<Vec<u8>>,
    mpsc::UnboundedReceiver<QueuedDataFrame>,
) {
    let (control_tx, control_rx) = mpsc::unbounded_channel();
    let (data_tx, data_rx) = mpsc::unbounded_channel();
    let pipe = WritePipe {
        control_tx,
        data_tx,
        permits: Arc::new(Semaphore::new(permits)),
        write_notify: Arc::new(Notify::new()),
        write_dead: Arc::new(AtomicBool::new(false)),
    };
    (pipe, control_rx, data_rx)
}

fn insert_test_stream(
    streams: &Mutex<HashMap<u32, StreamEntry>>,
    sid: u32,
    budget: usize,
    active: &Arc<AtomicUsize>,
    last_used: &Arc<Mutex<Instant>>,
) -> (
    mpsc::UnboundedReceiver<StreamMsg>,
    Arc<Mutex<Option<String>>>,
) {
    let close_reason = Arc::new(Mutex::new(None));
    let (tx, rx) = mpsc::unbounded_channel();
    streams.lock().unwrap().insert(
        sid,
        StreamEntry {
            tx: Some(tx),
            read_budget: ReadBudget::new(budget),
            close_reason: Arc::clone(&close_reason),
            _reservation: StreamReservation {
                active: Arc::clone(active),
                last_used: Arc::clone(last_used),
            },
        },
    );
    (rx, close_reason)
}

#[tokio::test(start_paused = true)]
async fn open_stream_sends_socks_addr_before_synack_wait() {
    // If the client waited for SYNACK before sending the address, this would
    // hang until the configured timeout. The paused clock moves only when every
    // task waits on a timer, so completing without it moving proves order.
    let (client, server) = tokio::io::duplex(4096);
    tokio::spawn(test_support::run_fake_anytls_server(server));
    let session = open_test_session(tokio::io::BufStream::new(client), "secret").await;
    let started = tokio::time::Instant::now();
    let stream = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        try_open_test_stream(&session, "example.com", Duration::from_secs(2)),
    )
    .await
    .expect("open_stream must not deadlock waiting for SYNACK before SocksAddr")
    .unwrap();
    assert!(started.elapsed() < std::time::Duration::from_millis(500));
    drop(stream);
}

#[tokio::test(start_paused = true)]
async fn open_stream_uses_caller_synack_timeout_for_v1_servers() {
    let (client, mut server) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        server_accept_handshake(&mut server).await;
        let (_sid, data) = server_accept_stream(&mut server).await;
        assert!(!data.is_empty());
        // A v1 server never answers with SYNACK; stay connected and silent.
        std::future::pending::<()>().await;
    });

    let session = open_test_session(client, "secret").await;
    let started = tokio::time::Instant::now();
    let stream = tokio::time::timeout(
        Duration::from_millis(250),
        try_open_test_stream(&session, "example.com", Duration::from_millis(20)),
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
    let session = open_test_session(client, "secret").await;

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
        server_accept_handshake(&mut server).await;
        let (sid, data) = server_accept_stream(&mut server).await;

        let mut expected = Vec::new();
        append_socks_addr(&mut expected, UOT_V2_MAGIC_HOST, 0).unwrap();
        expected.extend_from_slice(&encode_uot_request());
        assert_eq!(data, expected);

        server_send_frame(&mut server, CMD_SYNACK, sid, &[]).await;
    });

    let session = open_test_session(client, "secret").await;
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

#[tokio::test(start_paused = true)]
async fn inbound_backpressure_preserves_large_response_and_fin() {
    const FRAME_BYTES: usize = 16 * 1024;
    const FRAME_COUNT: usize = (READ_QUEUE_BYTES_PER_STREAM / FRAME_BYTES) + 8;

    let (client, mut server) = tokio::io::duplex(4096);
    let server_task = tokio::spawn(async move {
        server_accept_handshake(&mut server).await;
        let (sid, data) = server_accept_and_synack_stream(&mut server).await;
        assert!(!data.is_empty());
        for index in 0..FRAME_COUNT {
            let payload = vec![index as u8; FRAME_BYTES];
            server_send_frame(&mut server, CMD_PSH, sid, &payload).await;
        }
        server_send_frame(&mut server, CMD_FIN, sid, &[]).await;
    });

    let session = open_test_session(client, "secret").await;
    let mut stream = open_test_stream(
        &session,
        "large-response.example.test",
        Duration::from_secs(1),
    )
    .await;

    // The paused clock lets this sleep end only once every task is blocked:
    // the server has outrun the consumer and filled the per-stream byte budget.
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
    let (write, _control_rx, _data_rx) = test_write_pipe(4);
    let streams = Mutex::new(HashMap::new());
    let pending = Mutex::new(HashMap::new());
    let heartbeats = Mutex::new(Vec::new());
    let active = Arc::new(AtomicUsize::new(1));
    let last_used = Arc::new(Mutex::new(Instant::now()));
    let read_budget = ReadBudget::new(4);
    let (mut rx, close_reason) = insert_test_stream(&streams, 1, 1, &active, &last_used);
    let dead = AtomicBool::new(false);
    let peer_v2 = AtomicBool::new(false);
    let state = DispatchState {
        streams: &streams,
        pending: &pending,
        heartbeats: &heartbeats,
        read_budget: &read_budget,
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
        "a full per-stream byte budget must apply backpressure"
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

    // FIN has 0 payload bytes and queues strictly behind earlier data in FIFO order.
    dispatch(CMD_FIN, 1, Vec::new(), &state).await.unwrap();
    let StreamMsg::Data(second) = rx.recv().await.unwrap() else {
        panic!("expected second queued frame before FIN");
    };
    assert_eq!(second.data, [2]);
    drop(second);
    assert!(matches!(rx.recv().await, Some(StreamMsg::Fin)));
}

#[tokio::test]
async fn inbound_session_limit_backpressures_without_dropping_other_streams() {
    let (write, _control_rx, _data_rx) = test_write_pipe(4);
    let streams = Mutex::new(HashMap::new());
    let pending = Mutex::new(HashMap::new());
    let heartbeats = Mutex::new(Vec::new());
    let active = Arc::new(AtomicUsize::new(2));
    let last_used = Arc::new(Mutex::new(Instant::now()));
    let read_budget = ReadBudget::new(1);
    let (mut first_rx, _first_reason) = insert_test_stream(&streams, 1, 4, &active, &last_used);
    let (mut second_rx, second_reason) = insert_test_stream(&streams, 2, 4, &active, &last_used);
    let dead = AtomicBool::new(false);
    let peer_v2 = AtomicBool::new(false);
    let state = DispatchState {
        streams: &streams,
        pending: &pending,
        heartbeats: &heartbeats,
        read_budget: &read_budget,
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
        "a full session byte budget must apply backpressure"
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
    let (pipe, _control_rx, mut data_rx) = test_write_pipe(4);
    let queued = Arc::new(AtomicUsize::new(0));

    for _ in 0..4 {
        pipe.send_frame(CMD_PSH, 1, &[0xA5; 16], &queued)
            .await
            .unwrap();
    }
    // All permits are parked in the queue; the next frame must wait.
    assert!(pipe.permits.try_acquire().is_err());
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(50),
            pipe.send_frame(CMD_PSH, 1, &[0xA5; 16], &queued),
        )
        .await
        .is_err(),
        "send_frame must block while the queue holds every permit"
    );

    // Simulate the writer flushing one frame: the permit comes back.
    let item = data_rx.recv().await.unwrap();
    drop(item.permit);
    pipe.send_frame(CMD_PSH, 1, &[0xA5; 16], &queued)
        .await
        .unwrap();
}

#[tokio::test]
async fn half_close_preserves_queued_and_future_inbound_data() {
    with_timeout(5, async {
        let (client, mut server) = tokio::io::duplex(8192);
        let server_task = tokio::spawn(async move {
            server_accept_v2_handshake(&mut server).await;
            let (sid, _) = server_accept_and_synack_stream(&mut server).await;
            // Queue inbound data BEFORE client half-closes.
            server_send_frame(&mut server, CMD_PSH, sid, b"before-fin|").await;
            let (cmd, req_sid, req) = read_frame(&mut server).await.unwrap();
            assert_eq!(
                (cmd, req_sid, req),
                (CMD_PSH, sid, b"mock-request".to_vec())
            );
            let (cmd, fin_sid, _) = read_frame(&mut server).await.unwrap();
            assert_eq!((cmd, fin_sid), (CMD_FIN, sid));
            // Send additional inbound data AFTER client's CMD_FIN.
            server_send_frame(&mut server, CMD_PSH, sid, b"after-fin").await;
            server_send_frame(&mut server, CMD_FIN, sid, &[]).await;
        });

        let session = open_test_session(client, "mock-secret").await;
        let mut stream = open_test_stream(&session, "example.test", Duration::from_secs(2)).await;

        stream.write_all(b"mock-request").await.unwrap();
        stream.shutdown().await.unwrap();

        let err = stream.write_all(b"late").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"before-fin|after-fin");
        server_task.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn open_stream_cancellation_sends_fin_and_frees_slot() {
    with_timeout(5, async {
        let (client, mut server) = tokio::io::duplex(8192);
        let (syn_seen_tx, syn_seen_rx) = oneshot::channel();
        let (fin_seen_tx, fin_seen_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            server_accept_handshake(&mut server).await;
            let (sid, _) = server_accept_stream(&mut server).await;
            let _ = syn_seen_tx.send(sid);
            let (cmd, fin_sid, _) = read_frame(&mut server).await.unwrap();
            assert_eq!((cmd, fin_sid), (CMD_FIN, sid));
            let _ = fin_seen_tx.send(());
        });

        let session = open_test_session(client, "mock-secret").await;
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
    .await;
}

#[tokio::test]
async fn control_frames_are_delivered_under_saturated_write_permits() {
    with_timeout(5, async {
        let (pipe, mut control_rx, mut data_rx) = test_write_pipe(2);
        let stream1_queued = Arc::new(AtomicUsize::new(0));
        let stream2_queued = Arc::new(AtomicUsize::new(0));

        pipe.send_frame(CMD_PSH, 1, b"one", &stream1_queued)
            .await
            .unwrap();
        pipe.send_frame(CMD_PSH, 1, b"two", &stream1_queued)
            .await
            .unwrap();
        assert_eq!(pipe.permits.available_permits(), 0);

        // Stream 1 has queued PSH frames: its CMD_FIN bypasses permits while
        // staying in FIFO order behind stream 1's data.
        pipe.send_stream_fin(1, &stream1_queued).unwrap();
        // Stream 2 has no queued data and CMD_HEART_RESP is session-level:
        // both bypass permits on the priority control channel.
        pipe.send_stream_fin(2, &stream2_queued).unwrap();
        pipe.send_control_frame(CMD_HEART_RESP, 0, &[]).unwrap();

        let mut data_cmds = Vec::new();
        for _ in 0..3 {
            let item = data_rx.recv().await.unwrap();
            data_cmds.push(item.frame[0]);
        }
        assert_eq!(data_cmds, vec![CMD_PSH, CMD_PSH, CMD_FIN]);

        let mut ctrl_cmds = Vec::new();
        for _ in 0..2 {
            let frame = control_rx.recv().await.unwrap();
            ctrl_cmds.push(frame[0]);
        }
        assert_eq!(ctrl_cmds, vec![CMD_FIN, CMD_HEART_RESP]);
    })
    .await;
}

#[tokio::test]
async fn partial_write_returns_ready_and_reader_exit_wakes_parked_writer() {
    with_timeout(5, async {
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            server_accept_handshake(&mut server).await;
            let _ = server_accept_and_synack_stream(&mut server).await;
            server
        });

        let session = open_test_session(client, "mock-secret").await;
        let mut stream = open_test_stream(&session, "example.test", Duration::from_secs(2)).await;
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
    .await;
}

#[tokio::test]
async fn cmd_fin_and_cmd_alert_resolve_pending_open_immediately() {
    with_timeout(5, async {
        // Case 1: CMD_FIN before SYNACK resolves pending open immediately as Rejected.
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            server_accept_handshake(&mut server).await;
            let (sid, _) = server_accept_stream(&mut server).await;
            server_send_frame(&mut server, CMD_FIN, sid, &[]).await;
            std::future::pending::<()>().await;
        });
        let session = open_test_session(client, "mock-secret").await;
        let err = try_open_test_stream(&session, "example.test", Duration::from_secs(10))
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
            server_accept_handshake(&mut server).await;
            let _ = server_accept_stream(&mut server).await;
            server_send_frame(&mut server, CMD_ALERT, 0, b"mock-server-alert").await;
            std::future::pending::<()>().await;
        });
        let session = open_test_session(client, "mock-secret").await;
        let err = try_open_test_stream(&session, "example.test", Duration::from_secs(10))
            .await
            .err()
            .expect("CMD_ALERT must fail pending open_stream");
        assert!(matches!(err, AnyTlsOpenError::Transport(_)), "{err:?}");
        assert!(err.to_string().contains("mock-server-alert"), "{err:#}");
        assert!(!session.alive());
        assert_eq!(session.stream_count(), 0);
        server_task.abort();
    })
    .await;
}

#[tokio::test]
async fn v2_synack_timeout_preserves_sibling_stream_and_live_session() {
    with_timeout(5, async {
        let (client, mut server) = tokio::io::duplex(8192);
        let (fin_seen_tx, fin_seen_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            server_accept_v2_handshake(&mut server).await;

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
                            server_send_frame(&mut server, CMD_SYNACK, sid, &[]).await;
                        } else {
                            // Slow destination: deliberately withhold CMD_SYNACK.
                            slow_sid = Some(sid);
                        }
                    }
                    CMD_PSH if Some(sid) == first_sid => {
                        server_send_frame(&mut server, CMD_PSH, sid, &data).await;
                    }
                    CMD_FIN if Some(sid) == slow_sid => {
                        if let Some(tx) = fin_seen_tx.take() {
                            let _ = tx.send(sid);
                        }
                    }
                    CMD_HEART_REQ => {
                        server_send_frame(&mut server, CMD_HEART_RESP, sid, &[]).await;
                    }
                    _ => {}
                }
            }
        });

        let session = open_test_session(client, "mock-secret").await;
        let mut sibling =
            open_test_stream(&session, "sibling.example.test", Duration::from_secs(2)).await;
        assert!(session.peer_v2.load(Ordering::Acquire));

        let err = try_open_test_stream(&session, "slow.example.test", Duration::from_millis(40))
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
    .await;
}

#[tokio::test(start_paused = true)]
async fn unresponsive_session_fails_heartbeat_probe_and_retires() {
    with_timeout(5, async {
        let (client, mut server) = tokio::io::duplex(4096);
        let (fin_seen_tx, fin_seen_rx) = oneshot::channel();
        let (heart_seen_tx, heart_seen_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            server_accept_v2_handshake(&mut server).await;
            let (sid, _) = server_accept_stream(&mut server).await;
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

        let session = open_test_session(client, "mock-secret").await;
        // The paused clock fires the SYNACK timeout only once every task is
        // idle, after the session has read the settings that mark a v2 peer.
        let err = try_open_test_stream(&session, "example.test", Duration::from_millis(40))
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
    .await;
}

#[tokio::test]
async fn probe_liveness_stays_alive_when_inbound_data_arrives_without_heart_resp() {
    with_timeout(5, async {
        let (client, mut server) = tokio::io::duplex(8192);
        let (heart_seen_tx, heart_seen_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            server_accept_v2_handshake(&mut server).await;
            let (sibling_sid, _) = server_accept_and_synack_stream(&mut server).await;

            // Observe CMD_HEART_REQ but withhold CMD_HEART_RESP (simulating
            // queued control response behind heavy downlink traffic). Sending
            // inbound CMD_PSH frames on the sibling stream during the probe
            // window must keep the session alive.
            let (cmd, _, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_HEART_REQ);
            let _ = heart_seen_tx.send(());
            server_send_frame(&mut server, CMD_PSH, sibling_sid, b"downlink-chunk-1").await;

            // Continue echoing sibling traffic after probe_liveness finishes.
            let (cmd, echo_sid, payload) = read_frame(&mut server).await.unwrap();
            assert_eq!((cmd, echo_sid), (CMD_PSH, sibling_sid));
            server_send_frame(&mut server, CMD_PSH, sibling_sid, &payload).await;
            server_send_frame(&mut server, CMD_FIN, sibling_sid, &[]).await;
        });

        let session = open_test_session(client, "mock-secret").await;
        let mut sibling =
            open_test_stream(&session, "downlink.example.test", Duration::from_secs(2)).await;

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
    .await;
}

#[tokio::test]
async fn probe_liveness_retires_silent_session_after_earlier_inbound_traffic() {
    with_timeout(5, async {
        let (client, mut server) = tokio::io::duplex(8192);
        let (heart_seen_tx, heart_seen_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            server_accept_v2_handshake(&mut server).await;
            let (sibling_sid, _) = server_accept_and_synack_stream(&mut server).await;
            // Deliver inbound traffic BEFORE the liveness probe starts.
            server_send_frame(&mut server, CMD_PSH, sibling_sid, b"prior-frame").await;

            // Once CMD_HEART_REQ arrives, stall completely (zero inbound frames).
            let (cmd, _, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_HEART_REQ);
            let _ = heart_seen_tx.send(());
            std::future::pending::<()>().await;
        });

        let session = open_test_session(client, "mock-secret").await;
        let mut sibling =
            open_test_stream(&session, "stalled.example.test", Duration::from_secs(2)).await;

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
    .await;
}

#[tokio::test]
async fn probe_liveness_does_not_treat_cmd_alert_as_liveness() {
    with_timeout(5, async {
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            server_accept_handshake(&mut server).await;
            let (cmd, _, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(cmd, CMD_HEART_REQ);
            server_send_frame(&mut server, CMD_ALERT, 0, b"mock-probe-alert").await;
            std::future::pending::<()>().await;
        });

        let session = open_test_session(client, "mock-secret").await;
        assert!(
            !session.probe_liveness(Duration::from_secs(1)).await,
            "CMD_ALERT during liveness probe must mark session dead"
        );
        assert!(!session.alive());
        server_task.abort();
    })
    .await;
}

struct WriteGate {
    paused: AtomicBool,
    resume_notify: Arc<Notify>,
    parked_notify: Notify,
    parked_count: AtomicUsize,
    write_calls: AtomicUsize,
    flush_calls: AtomicUsize,
    flushed_notify: Notify,
}

impl WriteGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            paused: AtomicBool::new(false),
            resume_notify: Arc::new(Notify::new()),
            parked_notify: Notify::new(),
            parked_count: AtomicUsize::new(0),
            write_calls: AtomicUsize::new(0),
            flush_calls: AtomicUsize::new(0),
            flushed_notify: Notify::new(),
        })
    }

    fn pause(&self) {
        self.parked_count.store(0, Ordering::Release);
        self.paused.store(true, Ordering::Release);
    }

    async fn wait_until_parked(&self) {
        loop {
            let notified = self.parked_notify.notified();
            if self.parked_count.load(Ordering::Acquire) > 0 {
                return;
            }
            notified.await;
        }
    }

    async fn wait_for_flush(&self, msg: &str) {
        let flushed = async {
            loop {
                let notified = self.flushed_notify.notified();
                if self.flush_calls.load(Ordering::Acquire) > 0 {
                    return;
                }
                notified.await;
            }
        };
        tokio::time::timeout(Duration::from_secs(1), flushed)
            .await
            .expect(msg);
    }

    fn resume(&self) {
        self.paused.store(false, Ordering::Release);
        self.resume_notify.notify_waiters();
    }

    fn reset_counts(&self) {
        self.write_calls.store(0, Ordering::Release);
        self.flush_calls.store(0, Ordering::Release);
    }
}

struct CountingStream {
    inner: tokio::io::DuplexStream,
    gate: Arc<WriteGate>,
    waiter: Option<Pin<Box<OwnedNotified>>>,
}

impl CountingStream {
    fn new(inner: tokio::io::DuplexStream, gate: Arc<WriteGate>) -> Self {
        Self {
            inner,
            gate,
            waiter: None,
        }
    }
}

impl AsyncRead for CountingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for CountingStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while this.gate.paused.load(Ordering::Acquire) {
            let waiter = this.waiter.get_or_insert_with(|| {
                Box::pin(Arc::clone(&this.gate.resume_notify).notified_owned())
            });
            if waiter.as_mut().poll(cx).is_ready() {
                this.waiter = None;
                continue;
            }
            if !this.gate.paused.load(Ordering::Acquire) {
                this.waiter = None;
                break;
            }
            this.gate.parked_count.fetch_add(1, Ordering::AcqRel);
            this.gate.parked_notify.notify_waiters();
            return Poll::Pending;
        }
        this.waiter = None;
        let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = poll
            && n > 0
        {
            this.gate.write_calls.fetch_add(1, Ordering::AcqRel);
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_flush(cx);
        if matches!(poll, Poll::Ready(Ok(()))) {
            self.gate.flush_calls.fetch_add(1, Ordering::AcqRel);
            self.gate.flushed_notify.notify_waiters();
        }
        poll
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn auth_and_settings_coalesces_into_single_write_and_flush() {
    with_timeout(5, async {
        let (client, mut server) = tokio::io::duplex(8192);
        let gate = WriteGate::new();
        let session = open_test_session(
            CountingStream::new(client, Arc::clone(&gate)),
            "mock-secret",
        )
        .await;

        assert_eq!(
            gate.write_calls.load(Ordering::Acquire),
            1,
            "auth + CMD_SETTINGS must coalesce into a single write_all call"
        );
        assert_eq!(
            gate.flush_calls.load(Ordering::Acquire),
            1,
            "auth + CMD_SETTINGS must flush exactly once"
        );

        let mut auth = [0u8; 64];
        server.read_exact(&mut auth).await.unwrap();
        let (cmd, sid, payload) = read_frame(&mut server).await.unwrap();
        assert_eq!((cmd, sid), (CMD_SETTINGS, 0));
        let text = std::str::from_utf8(&payload).unwrap();
        assert!(text.contains("v=2\n"), "{text}");
        drop(session);
    })
    .await;
}

#[tokio::test]
async fn writer_coalesces_queued_frames_prioritizes_control_and_flushes_on_drain() {
    with_timeout(5, async {
        let (client, mut server) = tokio::io::duplex(512 * 1024);
        let gate = WriteGate::new();
        let (part_a_done_tx, part_a_done_rx) = oneshot::channel();
        let (part_b_done_tx, part_b_done_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            server_accept_handshake(&mut server).await;
            let (sid, _) = server_accept_and_synack_stream(&mut server).await;

            // Part A: priming frame, then priority CMD_HEART_REQ ahead of 20 queued CMD_PSH frames.
            let (cmd, p_sid, payload) = read_frame(&mut server).await.unwrap();
            assert_eq!((cmd, p_sid, payload), (CMD_PSH, sid, b"prime-a".to_vec()));
            let (cmd, h_sid, _) = read_frame(&mut server).await.unwrap();
            assert_eq!(
                (cmd, h_sid),
                (CMD_HEART_REQ, 0),
                "priority control frame must precede queued data frames"
            );
            for idx in 0..20u8 {
                let (cmd, d_sid, data) = read_frame(&mut server).await.unwrap();
                assert_eq!((cmd, d_sid), (CMD_PSH, sid));
                assert_eq!(data, vec![idx; 100]);
            }
            let _ = part_a_done_tx.send(());

            // Part B: priming frame + 12 * 16 KiB (> 64 KiB batch cap).
            let (cmd, p_sid, payload) = read_frame(&mut server).await.unwrap();
            assert_eq!((cmd, p_sid, payload), (CMD_PSH, sid, b"prime-b".to_vec()));
            for idx in 0..12u8 {
                let (cmd, d_sid, data) = read_frame(&mut server).await.unwrap();
                assert_eq!((cmd, d_sid), (CMD_PSH, sid));
                assert_eq!(data.len(), 16 * 1024);
                assert!(data.iter().all(|&b| b == idx));
            }
            let _ = part_b_done_tx.send(());
        });

        let session = open_test_session(
            CountingStream::new(client, Arc::clone(&gate)),
            "mock-secret",
        )
        .await;
        let mut stream =
            open_test_stream(&session, "coalesce.example.test", Duration::from_secs(2)).await;

        // Part A: pause the underlying writer on a priming frame so all 20 data
        // frames and the subsequent CMD_HEART_REQ sit ready in the queues.
        gate.reset_counts();
        gate.pause();
        stream.write_all(b"prime-a").await.unwrap();
        gate.wait_until_parked().await;
        for idx in 0..20u8 {
            stream.write_all(&[idx; 100]).await.unwrap();
        }
        session
            .write
            .send_control_frame(CMD_HEART_REQ, 0, &[])
            .unwrap();
        gate.resume();
        part_a_done_rx.await.unwrap();
        // Wait for the trailing flush after the final write completes.
        gate.wait_for_flush("writer never flushed on drain").await;
        assert_eq!(
            gate.write_calls.load(Ordering::Acquire),
            2,
            "1 priming write + 1 coalesced batch for all 21 queued frames"
        );
        assert_eq!(
            gate.flush_calls.load(Ordering::Acquire),
            1,
            "writer must flush only once after both queues drain"
        );

        // Part B: queue > 64 KiB (192 KiB across 12 frames) and verify multi-batch
        // coalescing with drain-only flush.
        gate.reset_counts();
        gate.pause();
        stream.write_all(b"prime-b").await.unwrap();
        gate.wait_until_parked().await;
        for idx in 0..12u8 {
            stream.write_all(&vec![idx; 16 * 1024]).await.unwrap();
        }
        gate.resume();
        part_b_done_rx.await.unwrap();
        gate.wait_for_flush("writer never flushed on multi-batch drain")
            .await;
        let writes = gate.write_calls.load(Ordering::Acquire);
        assert!(
            writes <= 6,
            "12x16 KiB + prime should coalesce into <=6 batched writes, got {writes}"
        );
        assert_eq!(
            gate.flush_calls.load(Ordering::Acquire),
            1,
            "multi-batch drain must flush only once when queues become empty"
        );

        drop(stream);
        drop(session);
        server_task.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn cmd_waste_frames_including_over_4kib_drain_cleanly() {
    with_timeout(5, async {
        let (client, mut server) = tokio::io::duplex(128 * 1024);
        let (done_tx, done_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            server_accept_handshake(&mut server).await;
            let (sid, _) = server_accept_and_synack_stream(&mut server).await;

            for waste_len in [0usize, 128, 4096, 10_000, u16::MAX as usize] {
                let waste = vec![0x5Au8; waste_len];
                server_send_frame(&mut server, CMD_WASTE, 0, &waste).await;
            }
            server_send_frame(&mut server, CMD_PSH, sid, b"after-large-waste|").await;
            server_send_frame(&mut server, CMD_WASTE, 0, &vec![0xA5u8; 9_000]).await;
            server_send_frame(&mut server, CMD_PSH, sid, b"tail-ok").await;
            server_send_frame(&mut server, CMD_FIN, sid, &[]).await;
            let _ = done_rx.await;
        });

        let session = open_test_session(client, "mock-secret").await;
        let mut stream =
            open_test_stream(&session, "waste.example.test", Duration::from_secs(2)).await;

        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"after-large-waste|tail-ok");
        assert!(session.alive());
        assert!(
            session.rx_frames.load(Ordering::Acquire) >= 9,
            "waste and data frames must both count toward rx_frames"
        );

        let _ = done_tx.send(());
        drop(stream);
        drop(session);
        server_task.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn byte_read_queue_allows_many_small_frames_and_backpressures_above_256kib() {
    with_timeout(5, async {
        const SMALL_FRAME_COUNT: usize = 64;
        const SMALL_FRAME_BYTES: usize = 100;
        const LARGE_FRAME_BYTES: usize = 32 * 1024;
        const FULL_BUDGET_FRAMES: usize = READ_QUEUE_BYTES_PER_STREAM / LARGE_FRAME_BYTES;

        let (client, mut server) = tokio::io::duplex(1024 * 1024);
        let server_task = tokio::spawn(async move {
            server_accept_handshake(&mut server).await;
            let sids = server_accept_n_streams(&mut server, 2).await;
            let (s1, s2) = (sids[0], sids[1]);

            // Part A: 64 x 100B frames on s1 (6.4 KiB << 256 KiB) followed by a
            // frame on sibling stream s2 must not stall the reader.
            for idx in 0..SMALL_FRAME_COUNT {
                server_send_frame(&mut server, CMD_PSH, s1, &[idx as u8; SMALL_FRAME_BYTES]).await;
            }
            server_send_frame(&mut server, CMD_PSH, s2, b"sibling-unblocked").await;

            // Wait for client signal on s2 before sending > 256 KiB to s1.
            let (cmd, sig_sid, sig) = read_frame(&mut server).await.unwrap();
            assert_eq!((cmd, sig_sid, sig), (CMD_PSH, s2, b"go-part-b".to_vec()));

            // Part B: fill s1's exact 256 KiB budget + 1 overflow frame, then a sibling marker.
            for idx in 0..=FULL_BUDGET_FRAMES {
                let payload = vec![(idx as u8).wrapping_add(0x40); LARGE_FRAME_BYTES];
                server_send_frame(&mut server, CMD_PSH, s1, &payload).await;
            }
            server_send_frame(&mut server, CMD_PSH, s2, b"after-backpressure").await;
            server_send_frame(&mut server, CMD_FIN, s1, &[]).await;
            server_send_frame(&mut server, CMD_FIN, s2, &[]).await;
        });

        let session = open_test_session(client, "mock-secret").await;
        let mut s1 =
            open_test_stream(&session, "stream1.example.test", Duration::from_secs(2)).await;
        let mut s2 =
            open_test_stream(&session, "stream2.example.test", Duration::from_secs(2)).await;

        // Part A: sibling s2 receives immediately even while all 64 small frames sit unread in s1.
        let mut marker = [0u8; 17];
        s2.read_exact(&mut marker).await.unwrap();
        assert_eq!(&marker, b"sibling-unblocked");

        let mut small_buf = vec![0u8; SMALL_FRAME_COUNT * SMALL_FRAME_BYTES];
        s1.read_exact(&mut small_buf).await.unwrap();
        let expected_small = (0..SMALL_FRAME_COUNT)
            .flat_map(|idx| std::iter::repeat_n(idx as u8, SMALL_FRAME_BYTES))
            .collect::<Vec<_>>();
        assert_eq!(small_buf, expected_small);

        // Part B: exceed 256 KiB on s1 and verify backpressure blocks the overflow frame
        // until s1 consumes data.
        s2.write_all(b"go-part-b").await.unwrap();
        let mut after_marker = [0u8; 18];
        let mut sibling_read = Box::pin(s2.read_exact(&mut after_marker));
        assert!(
            tokio::time::timeout(Duration::from_millis(60), &mut sibling_read)
                .await
                .is_err(),
            "overflowing 256 KiB per-stream byte budget must apply backpressure"
        );

        // Consuming one 32 KiB frame frees budget for the overflow frame and unblocks s2.
        let mut first_large = vec![0u8; LARGE_FRAME_BYTES];
        s1.read_exact(&mut first_large).await.unwrap();
        assert!(first_large.iter().all(|&b| b == 0x40));
        sibling_read.await.unwrap();
        assert_eq!(&after_marker, b"after-backpressure");

        let mut rest_s1 = Vec::new();
        s1.read_to_end(&mut rest_s1).await.unwrap();
        assert_eq!(rest_s1.len(), FULL_BUDGET_FRAMES * LARGE_FRAME_BYTES);
        let (chunks, remainder) = rest_s1.as_chunks::<LARGE_FRAME_BYTES>();
        assert!(remainder.is_empty());
        for (chunk_idx, chunk) in chunks.iter().enumerate() {
            let expected_byte = ((chunk_idx + 1) as u8).wrapping_add(0x40);
            assert!(chunk.iter().all(|&b| b == expected_byte));
        }

        drop((s1, s2, session));
        server_task.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn dropping_backpressured_stream_unblocks_reader_for_sibling_streams() {
    with_timeout(5, async {
        const LARGE_FRAME_BYTES: usize = 32 * 1024;
        const OVERFLOW_FRAMES: usize = (READ_QUEUE_BYTES_PER_STREAM / LARGE_FRAME_BYTES) + 2;

        let (client, mut server) = tokio::io::duplex(1024 * 1024);
        let (done_tx, done_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            server_accept_handshake(&mut server).await;
            let sids = server_accept_n_streams(&mut server, 2).await;
            let (s1, s2) = (sids[0], sids[1]);
            let overflow_payload = vec![0xCCu8; LARGE_FRAME_BYTES];
            for _ in 0..OVERFLOW_FRAMES {
                server_send_frame(&mut server, CMD_PSH, s1, &overflow_payload).await;
            }
            server_send_frame(&mut server, CMD_PSH, s2, b"sibling-survived").await;
            server_send_frame(&mut server, CMD_FIN, s2, &[]).await;
            let _ = done_rx.await;
        });

        let session = open_test_session(client, "mock-secret").await;
        let s1 = open_test_stream(&session, "dropped.example.test", Duration::from_secs(2)).await;
        let mut s2 =
            open_test_stream(&session, "sibling.example.test", Duration::from_secs(2)).await;

        let mut received = Vec::new();
        let mut s2_read = Box::pin(s2.read_to_end(&mut received));
        assert!(
            tokio::time::timeout(Duration::from_millis(60), &mut s2_read)
                .await
                .is_err(),
            "reader should be paused on s1's full byte budget before s1 is dropped"
        );

        // Dropping s1 closes its per-stream semaphore and must unblock the reader
        // without killing the shared session or sibling stream s2.
        drop(s1);
        s2_read.await.unwrap();
        assert_eq!(received, b"sibling-survived");
        assert!(session.alive());

        let _ = done_tx.send(());
        drop((s2, session));
        server_task.await.unwrap();
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn notify_wakes_multiple_parked_writers_without_lost_wakeups() {
    with_timeout(5, async {
        let (client, mut server) = tokio::io::duplex(256 * 1024);
        let gate = WriteGate::new();
        let server_task = tokio::spawn(async move {
            server_accept_handshake(&mut server).await;

            let mut waiting_addr = std::collections::HashSet::new();
            let mut received_data = 0usize;
            while let Ok((cmd, sid, data)) = read_frame(&mut server).await {
                match cmd {
                    CMD_SYN => {
                        waiting_addr.insert(sid);
                    }
                    CMD_PSH if waiting_addr.remove(&sid) => {
                        server_send_frame(&mut server, CMD_SYNACK, sid, &[]).await;
                    }
                    CMD_PSH if data == b"woken-payload" => {
                        received_data += 1;
                        if received_data == 4 {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            assert_eq!(received_data, 4);
        });

        let session = open_test_session(
            CountingStream::new(client, Arc::clone(&gate)),
            "mock-secret",
        )
        .await;
        let mut streams = Vec::new();
        for idx in 0..4 {
            let stream = open_test_stream(
                &session,
                &format!("writer-{idx}.example.test"),
                Duration::from_secs(2),
            )
            .await;
            streams.push(stream);
        }

        // Pause the writer task while 4 priming frames hold 4 permits, then hold
        // every remaining permit so all 4 concurrent writers park on Notify.
        gate.pause();
        for stream in &mut streams {
            stream.write_all(b"prime").await.unwrap();
        }
        gate.wait_until_parked().await;
        let remaining = session.write.permits.available_permits() as u32;
        assert!(remaining < WRITE_QUEUE_FRAMES);
        let held = session
            .write
            .permits
            .clone()
            .acquire_many_owned(remaining)
            .await
            .unwrap();
        assert_eq!(session.write.permits.available_permits(), 0);

        let mut tasks = Vec::new();
        for mut stream in streams {
            tasks.push(tokio::spawn(async move {
                stream.write_all(b"woken-payload").await.unwrap();
                stream
            }));
        }

        // The paused clock ends this sleep only once every writer has parked.
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            tasks.iter().all(|task| !task.is_finished()),
            "all writers should remain parked while write permits are exhausted"
        );

        // Resuming the writer task drains the 4 priming frames and wakes all 4
        // parked writers via the real Notify::notify_one path.
        gate.resume();
        for task in tasks {
            let stream = task.await.unwrap();
            drop(stream);
        }
        drop(held);
        server_task.await.unwrap();
        drop(session);
    })
    .await;
}
