use super::*;
use crate::runtime::relay::{finish_relay_tasks, relay, relay_copy};
use crate::runtime::{
    http_inspect::PrefixedStream,
    inbound::{ActivityStream, ConnectionActivity, enforce_idle_timeout, idle_timeout_duration},
    stats::ConnectionLog,
};
use spike_transport::{AnyStream, MeteredStream, PhysicalTrafficCounters, TcpConnection};
use std::{
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
};

async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (first, second) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    (first.unwrap(), second.unwrap().0)
}

#[derive(Clone, Default)]
struct Observed {
    fail: Option<Step>,
    failed: Arc<AtomicBool>,
    spliced: Arc<AtomicUsize>,
}
impl Calls for Observed {
    fn splice(&self, step: Step, from: RawFd, to: RawFd, bytes: usize) -> io::Result<usize> {
        if self.fail == Some(step) && !self.failed.swap(true, Ordering::SeqCst) {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let count = Kernel.splice(step, from, to, bytes)?;
        self.spliced.fetch_add(count, Ordering::Relaxed);
        Ok(count)
    }
}
#[derive(Clone, Copy)]
enum Mode {
    Copy,
    Splice,
    PipeFailure,
}

async fn run<A, B>(a: A, b: B, mode: Mode, calls: Observed) -> anyhow::Result<()>
where
    A: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    B: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    assert!(raw::supported(&a) && raw::supported(&b));
    if matches!(mode, Mode::Copy) {
        return relay_copy(a, b, Default::default()).await;
    }
    let pipes = prepare_with(&a, &b, || {
        if matches!(mode, Mode::PipeFailure) {
            Err(io::Error::from_raw_os_error(libc::ENOSYS))
        } else {
            Pipe::new()
        }
    });
    match pipes {
        Some(pipes) => finish_relay_tasks(tasks_with(a, b, pipes, calls, Default::default())).await,
        None => relay_copy(a, b, Default::default()).await,
    }
}

async fn exchange(mode: Mode, outside_prefix: bool, calls: Observed) -> [u64; 6] {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (mut peer, client) = pair().await;
        let (remote, mut origin) = pair().await;
        let log = ConnectionLog::new(1);
        let connection = log
            .start(
                "192.0.2.1".into(),
                "example.test".into(),
                443,
                "DIRECT".into(),
                "mock-splice",
            )
            .await;
        let (activity, _idle) = ConnectionActivity::channel();
        activity.bind(connection.id(), connection.activity_marker());
        let inbound = Arc::new(PhysicalTrafficCounters::default());
        let outbound = Arc::new(PhysicalTrafficCounters::default());
        let mut client = MeteredStream::new(client, inbound.clone());
        let prefix = b"mock-prefix".to_vec();
        peer.write_all(&prefix).await.unwrap();
        let mut consumed = vec![0; prefix.len()];
        let prefix_for_origin = prefix.clone();
        let upload = vec![0x5A; 2 * 1024 * 1024 + 17];
        let download = vec![0xA5; 2 * 1024 * 1024 + 31];
        let sizes = (upload.len(), download.len());
        let send = tokio::spawn(async move {
            peer.write_all(&upload).await.unwrap();
            peer.shutdown().await.unwrap();
            let mut reply = Vec::new();
            peer.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, vec![0xA5; sizes.1]);
        });
        let server = tokio::spawn(async move {
            let mut request = Vec::new();
            origin.read_to_end(&mut request).await.unwrap();
            assert_eq!(&request[..prefix_for_origin.len()], prefix_for_origin);
            assert_eq!(&request[prefix_for_origin.len()..], vec![0x5A; sizes.0]);
            origin.write_all(&download).await.unwrap();
            origin.shutdown().await.unwrap();
        });
        let remote = ActivityStream::remote(
            AnyStream::new(MeteredStream::new(
                TcpConnection::from(remote),
                outbound.clone(),
            )),
            activity.clone(),
        );
        if outside_prefix {
            let mut client = ActivityStream::new(client, activity);
            client.read_exact(&mut consumed).await.unwrap();
            run(PrefixedStream::new(client, consumed), remote, mode, calls)
                .await
                .unwrap();
        } else {
            client.read_exact(&mut consumed).await.unwrap();
            run(
                ActivityStream::new(PrefixedStream::new(client, consumed), activity),
                remote,
                mode,
                calls,
            )
            .await
            .unwrap();
        }
        send.await.unwrap();
        server.await.unwrap();
        let (_, live) = log.snapshot_live().await;
        let traffic = log.runtime_metrics().traffic_snapshot();
        assert_eq!(
            log.runtime_metrics()
                .latency_snapshot()
                .first_remote_byte
                .count,
            1
        );
        let up = (sizes.0 + prefix.len()) as u64;
        let down = sizes.1 as u64;
        assert_eq!((live[0].upload_bytes, live[0].download_bytes), (up, down));
        assert_eq!(
            (traffic.upload_bytes_total, traffic.download_bytes_total),
            (up, down)
        );
        [
            inbound.snapshot().received_bytes,
            inbound.snapshot().sent_bytes,
            outbound.snapshot().received_bytes,
            outbound.snapshot().sent_bytes,
            live[0].upload_bytes,
            live[0].download_bytes,
        ]
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn connect_read_ahead_is_eligible_only_after_recording_has_stopped() {
    let (client, _peer) = pair().await;
    let buffered = crate::runtime::inbound::BufferedStream::new(client, b"mock-read-ahead");
    let mut prefixed = match buffered.into_relay_prefix() {
        Ok(stream) => stream,
        Err(_) => panic!("plain read-ahead should be eligible"),
    };
    assert!(raw::supported(&prefixed));
    assert_eq!(prefixed.take_prefix(), b"mock-read-ahead");
    let (client, _peer) = pair().await;
    let mut recording = crate::runtime::inbound::BufferedStream::new(client, b"mock-recorded");
    recording.start_recording();
    assert!(recording.into_relay_prefix().is_err());
}

#[tokio::test]
async fn bulk_both_directions_prefixes_half_close_and_accounting_match_copy() {
    for outside_prefix in [false, true] {
        let expected = exchange(Mode::Copy, outside_prefix, Observed::default()).await;
        let calls = Observed::default();
        assert_eq!(
            exchange(Mode::Splice, outside_prefix, calls.clone()).await,
            expected
        );
        assert!(calls.spliced.load(Ordering::Relaxed) > 4 * 1024 * 1024);
        assert_eq!(
            exchange(Mode::PipeFailure, outside_prefix, Observed::default()).await,
            expected
        );
        for step in [Step::Read, Step::Write] {
            let calls = Observed {
                fail: Some(step),
                ..Default::default()
            };
            assert_eq!(
                exchange(Mode::Splice, outside_prefix, calls.clone()).await,
                expected
            );
            assert!(calls.failed.load(Ordering::SeqCst));
        }
    }
}

#[tokio::test]
async fn remote_half_close_still_allows_client_upload() {
    let (mut peer, client) = pair().await;
    let (remote, mut origin) = pair().await;
    let relay = tokio::spawn(relay(client, AnyStream::new(remote)));
    origin.shutdown().await.unwrap();
    let mut reply = Vec::new();
    peer.read_to_end(&mut reply).await.unwrap();
    assert!(reply.is_empty());
    let payload = vec![0x5A; 256 * 1024];
    let send = tokio::spawn(async move {
        peer.write_all(&payload).await.unwrap();
        peer.shutdown().await.unwrap();
    });
    let mut upload = Vec::new();
    origin.read_to_end(&mut upload).await.unwrap();
    assert_eq!(upload, vec![0x5A; 256 * 1024]);
    send.await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), relay)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn idle_timeout_and_control_termination_drop_both_socket_owners() {
    for kill in [false, true] {
        let (mut peer, client) = pair().await;
        let (remote, mut origin) = pair().await;
        let log = ConnectionLog::new(1);
        let mut connection = log
            .start(
                "192.0.2.1".into(),
                "example.test".into(),
                443,
                "DIRECT".into(),
                "mock-idle",
            )
            .await;
        let id = connection.id();
        let (activity, idle) = ConnectionActivity::channel();
        activity.bind(id, connection.activity_marker());
        let relay = tokio::spawn(async move {
            connection
                .run(enforce_idle_timeout(
                    relay(
                        ActivityStream::new(client, activity.clone()),
                        ActivityStream::remote(AnyStream::new(remote), activity),
                    ),
                    idle,
                    Duration::from_millis(30),
                ))
                .await
        });
        if kill {
            let _ = log.kill(id).await;
        }
        let error = tokio::time::timeout(Duration::from_secs(1), relay)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(idle_timeout_duration(&error).is_none(), kill);
        let mut byte = [0];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), peer.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), origin.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
}

#[tokio::test(start_paused = true)]
async fn splice_progress_marks_exact_activity_time() {
    let (mut peer, client) = pair().await;
    let (remote, mut origin) = pair().await;
    let (activity, idle) = ConnectionActivity::channel();
    let relay = tokio::spawn(relay(
        ActivityStream::new(client, activity.clone()),
        ActivityStream::remote(AnyStream::new(remote), activity),
    ));
    tokio::time::advance(Duration::from_secs(2)).await;
    peer.write_all(b"upload").await.unwrap();
    let mut upload = [0; 6];
    origin.read_exact(&mut upload).await.unwrap();
    assert_eq!(idle.last_activity(), tokio::time::Instant::now());
    tokio::time::advance(Duration::from_secs(2)).await;
    origin.write_all(b"reply").await.unwrap();
    let mut reply = [0; 5];
    peer.read_exact(&mut reply).await.unwrap();
    assert_eq!(idle.last_activity(), tokio::time::Instant::now());
    peer.shutdown().await.unwrap();
    origin.shutdown().await.unwrap();
    relay.await.unwrap().unwrap();
}

struct Transform(TcpStream);
impl AsyncRead for Transform {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.0).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) {
            for byte in &mut buf.filled_mut()[before..] {
                *byte ^= 0x55;
            }
        }
        result
    }
}
impl AsyncWrite for Transform {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn unknown_transforming_adapters_never_expose_their_inner_socket() {
    let (mut peer, client) = pair().await;
    let (remote, mut origin) = pair().await;
    let client = AnyStream::new(Transform(client));
    assert!(
        prepare_with(&client, &remote, || panic!(
            "ineligible flows must not allocate pipes"
        ))
        .is_none()
    );
    let relay = tokio::spawn(relay(client, remote));
    peer.write_all(b"request").await.unwrap();
    peer.shutdown().await.unwrap();
    let mut received = Vec::new();
    origin.read_to_end(&mut received).await.unwrap();
    assert_eq!(
        received,
        b"request"
            .iter()
            .map(|byte| byte ^ 0x55)
            .collect::<Vec<_>>()
    );
    origin.shutdown().await.unwrap();
    relay.await.unwrap().unwrap();
}

#[test]
fn fallback_errors_do_not_hide_connection_or_descriptor_failures() {
    for code in [
        libc::EINVAL,
        libc::ENOSYS,
        libc::EOPNOTSUPP,
        libc::EPERM,
        libc::EACCES,
    ] {
        assert!(unsupported(&io::Error::from_raw_os_error(code)));
    }
    for code in [libc::EBADF, libc::ECONNRESET, libc::EPIPE] {
        assert!(!unsupported(&io::Error::from_raw_os_error(code)));
    }
}

#[tokio::test]
async fn peer_reset_keeps_expected_disconnect_classification_and_stops_the_other_direction() {
    let (peer, client) = pair().await;
    let (remote, mut origin) = pair().await;
    let relay = tokio::spawn(relay(client, remote));
    socket2::SockRef::from(&peer)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(peer);
    tokio::time::timeout(Duration::from_secs(1), relay)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), origin.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn first_chunks_are_the_replayed_prefix_or_peeked_socket_bytes_once() {
    fn capture() -> (Arc<std::sync::Mutex<Vec<Vec<u8>>>>, FirstChunk) {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        (
            seen,
            Box::new(move |chunk: &[u8]| sink.lock().unwrap().push(chunk.to_vec())),
        )
    }
    for prefix in [&b""[..], b"GET / HTTP/1.1\r\n"] {
        let (mut peer, client) = pair().await;
        let (remote, mut origin) = pair().await;
        let (uploads, upload) = capture();
        let (downloads, download) = capture();
        let client = PrefixedStream::new(client, prefix.to_vec());
        let pipes = prepare(&client, &remote).expect("raw sockets splice");
        let relay = tokio::spawn(finish_relay_tasks(tasks(
            client,
            remote,
            pipes,
            RelayObservers {
                upload: Some(upload),
                download: Some(download),
            },
        )));
        peer.write_all(b"\x16\x03\x01payload").await.unwrap();
        peer.shutdown().await.unwrap();
        let mut received = Vec::new();
        origin.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, [prefix, b"\x16\x03\x01payload"].concat());
        origin.write_all(b"SSH-2.0-mock\r\n").await.unwrap();
        origin.shutdown().await.unwrap();
        let mut answer = Vec::new();
        peer.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer, b"SSH-2.0-mock\r\n");
        relay.await.unwrap().unwrap();
        let uploads = uploads.lock().unwrap();
        assert_eq!(uploads.len(), 1);
        let expected = if prefix.is_empty() {
            &b"\x16\x03\x01payload"[..]
        } else {
            prefix
        };
        assert!(expected.starts_with(&uploads[0]), "{:?}", uploads[0]);
        let downloads = downloads.lock().unwrap();
        assert_eq!(downloads.len(), 1);
        assert!(b"SSH-2.0-mock\r\n".starts_with(&downloads[0]));
    }
}

#[tokio::test]
async fn pooled_real_pipes_are_reused_across_clean_splice_relays_with_no_data_leak() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let pool = SplicePipePool::<Pipe>::new(2, 4, Duration::from_secs(60));
        let allocations = Arc::new(AtomicUsize::new(0));
        let make = || {
            allocations.fetch_add(1, Ordering::AcqRel);
            Pipe::new()
        };

        for (round, payload) in [
            (1_usize, b"FIRST-CONNECTION-SECRET-PAYLOAD".as_slice()),
            (2_usize, b"second-connection-clean-data".as_slice()),
        ] {
            let (mut peer, client) = pair().await;
            let (remote, mut origin) = pair().await;
            let pipes = prepare_with_pool(&client, &remote, &pool, make)
                .expect("pool has budget for real splice pipes");
            let relay = tokio::spawn(finish_relay_tasks(tasks_with(
                client,
                remote,
                pipes,
                Kernel,
                Default::default(),
            )));
            peer.write_all(payload).await.unwrap();
            peer.shutdown().await.unwrap();
            let mut received = Vec::new();
            origin.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, payload, "round {round} upload mismatch");
            origin.write_all(payload).await.unwrap();
            origin.shutdown().await.unwrap();
            let mut reply = Vec::new();
            peer.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, payload, "round {round} download mismatch");
            relay.await.unwrap().unwrap();
            assert_eq!(pool.active_pairs(), 0);
            assert_eq!(pool.idle_len(), 2);
        }

        assert_eq!(
            allocations.load(Ordering::Acquire),
            2,
            "second clean splice connection must reuse the two pooled pipes without pipe2()"
        );
    })
    .await
    .expect("pooled real splice reuse test timed out");
}

#[tokio::test]
async fn budget_exhaustion_falls_back_gracefully_to_buffered_copy() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let pool = SplicePipePool::<Pipe>::new(1, 2, Duration::from_secs(60));
        let allocations = Arc::new(AtomicUsize::new(0));
        let make = || {
            allocations.fetch_add(1, Ordering::AcqRel);
            Pipe::new()
        };

        let (mut peer1, client1) = pair().await;
        let (remote1, mut origin1) = pair().await;
        let pipes1 =
            prepare_with_pool(&client1, &remote1, &pool, make).expect("first connection splices");
        assert_eq!(pool.active_pairs(), 1);
        assert_eq!(pool.available_pairs(), 0);

        // Second connection hits exhausted splice budget and falls back cleanly to relay_copy.
        let (mut peer2, client2) = pair().await;
        let (remote2, mut origin2) = pair().await;
        assert!(prepare_with_pool(&client2, &remote2, &pool, make).is_none());
        let fallback_relay = tokio::spawn(relay_copy(client2, remote2, Default::default()));
        peer2.write_all(b"fallback-upload").await.unwrap();
        peer2.shutdown().await.unwrap();
        let mut fallback_up = Vec::new();
        origin2.read_to_end(&mut fallback_up).await.unwrap();
        assert_eq!(fallback_up, b"fallback-upload");
        origin2.write_all(b"fallback-download").await.unwrap();
        origin2.shutdown().await.unwrap();
        let mut fallback_down = Vec::new();
        peer2.read_to_end(&mut fallback_down).await.unwrap();
        assert_eq!(fallback_down, b"fallback-download");
        fallback_relay.await.unwrap().unwrap();

        // Finish connection 1 and confirm the freed permit + clean pipes are reused.
        let relay1 = tokio::spawn(finish_relay_tasks(tasks_with(
            client1,
            remote1,
            pipes1,
            Kernel,
            Default::default(),
        )));
        peer1.write_all(b"first-upload").await.unwrap();
        peer1.shutdown().await.unwrap();
        let mut up1 = Vec::new();
        origin1.read_to_end(&mut up1).await.unwrap();
        assert_eq!(up1, b"first-upload");
        origin1.shutdown().await.unwrap();
        relay1.await.unwrap().unwrap();
        assert_eq!(pool.active_pairs(), 0);
        assert_eq!(pool.idle_len(), 2);

        let (_peer3, client3) = pair().await;
        let (remote3, _origin3) = pair().await;
        let pipes3 =
            prepare_with_pool(&client3, &remote3, &pool, make).expect("reacquired splice budget");
        drop(pipes3);
        assert_eq!(allocations.load(Ordering::Acquire), 2);
    })
    .await
    .expect("budget exhaustion fallback test timed out");
}

#[derive(Clone)]
struct StallOnWrite {
    stalled: Arc<tokio::sync::Notify>,
    notified: Arc<AtomicBool>,
}

impl Calls for StallOnWrite {
    fn splice(&self, step: Step, from: RawFd, to: RawFd, bytes: usize) -> io::Result<usize> {
        match step {
            Step::Read => Kernel.splice(step, from, to, bytes),
            Step::Write => {
                if !self.notified.swap(true, Ordering::SeqCst) {
                    self.stalled.notify_one();
                }
                Err(io::Error::from(io::ErrorKind::WouldBlock))
            }
        }
    }
}

#[tokio::test]
async fn aborted_splice_with_unread_pipe_bytes_drops_dirty_pipe_instead_of_pooling() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let pool = SplicePipePool::<Pipe>::new(2, 4, Duration::from_secs(60));
        let allocations = Arc::new(AtomicUsize::new(0));
        let make = || {
            allocations.fetch_add(1, Ordering::AcqRel);
            Pipe::new()
        };

        let (mut peer1, client1) = pair().await;
        let (remote1, _origin1) = pair().await;
        let pipes1 = prepare_with_pool(&client1, &remote1, &pool, make).expect("pair 1");
        let stalled = Arc::new(tokio::sync::Notify::new());
        let calls = StallOnWrite {
            stalled: Arc::clone(&stalled),
            notified: Arc::new(AtomicBool::new(false)),
        };
        let relay1 = tokio::spawn(finish_relay_tasks(tasks_with(
            client1,
            remote1,
            pipes1,
            calls,
            Default::default(),
        )));

        // Write secret bytes that enter the upload kernel pipe and stall before Step::Write.
        peer1
            .write_all(b"UNREAD-PIPE-SECRET-DO-NOT-LEAK")
            .await
            .unwrap();
        stalled.notified().await;
        relay1.abort();
        let _ = relay1.await;

        // Wait briefly for aborted child direction tasks to finish dropping their pipes.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while pool.active_pairs() > 0 {
            assert!(std::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // At most the untouched download pipe may be pooled; the dirty upload pipe MUST be dropped.
        assert!(
            pool.idle_len() <= 1,
            "dirty upload pipe must be closed, got idle_len={}",
            pool.idle_len()
        );

        // Next connection must allocate a fresh pipe for the dropped slot and observe zero leaked bytes.
        let (mut peer2, client2) = pair().await;
        let (remote2, mut origin2) = pair().await;
        let pipes2 = prepare_with_pool(&client2, &remote2, &pool, make).expect("pair 2");
        assert!(
            allocations.load(Ordering::Acquire) >= 3,
            "dirty pipe must not be reused"
        );
        let relay2 = tokio::spawn(finish_relay_tasks(tasks_with(
            client2,
            remote2,
            pipes2,
            Kernel,
            Default::default(),
        )));
        peer2.write_all(b"clean-after-abort").await.unwrap();
        peer2.shutdown().await.unwrap();
        let mut received = Vec::new();
        origin2.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"clean-after-abort");
        origin2.shutdown().await.unwrap();
        relay2.await.unwrap().unwrap();
    })
    .await
    .expect("aborted dirty pipe test timed out");
}

#[tokio::test]
async fn splice_io_error_drops_pipe_instead_of_pooling() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let pool = SplicePipePool::<Pipe>::new(2, 4, Duration::from_secs(60));
        let allocations = Arc::new(AtomicUsize::new(0));
        let make = || {
            allocations.fetch_add(1, Ordering::AcqRel);
            Pipe::new()
        };

        let (mut peer, client) = pair().await;
        let (remote, mut origin) = pair().await;
        let pipes = prepare_with_pool(&client, &remote, &pool, make).expect("pair");
        let calls = Observed {
            fail: Some(Step::Write),
            ..Default::default()
        };
        let relay = tokio::spawn(finish_relay_tasks(tasks_with(
            client,
            remote,
            pipes,
            calls.clone(),
            Default::default(),
        )));
        peer.write_all(b"trigger-write-fallback").await.unwrap();
        peer.shutdown().await.unwrap();
        let mut received = Vec::new();
        origin.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"trigger-write-fallback");
        origin.shutdown().await.unwrap();
        relay.await.unwrap().unwrap();

        assert!(calls.failed.load(Ordering::SeqCst));
        assert_eq!(pool.active_pairs(), 0);
        // The upload pipe hit EINVAL on Step::Write and was drained to 0, yet MUST still be dropped.
        assert!(
            pool.idle_len() <= 1,
            "errored pipe must be closed instead of pooled, got idle_len={}",
            pool.idle_len()
        );
        assert_eq!(allocations.load(Ordering::Acquire), 2);
        let (_peer2, client2) = pair().await;
        let (remote2, _origin2) = pair().await;
        let pipes2 = prepare_with_pool(&client2, &remote2, &pool, make).expect("pair 2");
        assert!(
            allocations.load(Ordering::Acquire) >= 3,
            "errored pipe must not be reused"
        );
        drop(pipes2);
    })
    .await
    .expect("errored pipe drop test timed out");
}

#[tokio::test]
async fn ktls_tls13_stream_splices_bidirectionally_and_handles_control_records() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["ktls.example.test".into()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der());
    let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.der().clone()], key.into())
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

    let (mut peer, client) = pair().await;
    let (remote_tcp, origin_tcp) = pair().await;
    let outbound_counters = Arc::new(PhysicalTrafficCounters::default());
    let remote_metered = AnyStream::new(MeteredStream::new(remote_tcp, outbound_counters.clone()));

    let server_task = tokio::spawn(async move {
        let mut tls_server = acceptor.accept(origin_tcp).await.unwrap();
        let mut received = vec![0_u8; 512 * 1024];
        tls_server.read_exact(&mut received).await.unwrap();
        let reply: Vec<u8> = received.iter().map(|b| b ^ 0x5A).collect();
        tls_server.write_all(&reply).await.unwrap();
        tls_server.shutdown().await.unwrap();
        received
    });

    let remote_tls = spike_transport::wrap_tls_stream_proxy_configured(
        remote_metered,
        "ktls.example.test",
        Some("ktls.example.test"),
        true,
        None,
        &[],
        None,
    )
    .await
    .unwrap();

    let is_ktls = raw::supported(&remote_tls);
    if std::env::var_os("SPIKE_DISABLE_KTLS").is_none() {
        // On kernels with `tls` module loaded, kTLS upgrades the raw TCP stream
        // so `splice(2)` recognizes it directly.
        if is_ktls {
            assert!(prepare(&client, &remote_tls).is_some());
        }
    }

    let relay_task = tokio::spawn(relay(client, remote_tls));
    let payload: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 251) as u8).collect();
    let expected_reply: Vec<u8> = payload.iter().map(|b| b ^ 0x5A).collect();

    let send_payload = payload.clone();
    let writer = tokio::spawn(async move {
        peer.write_all(&send_payload).await.unwrap();
        peer.shutdown().await.unwrap();
        let mut reply = Vec::new();
        peer.read_to_end(&mut reply).await.unwrap();
        reply
    });

    let (server_received, client_reply, relay_res) =
        tokio::time::timeout(Duration::from_secs(10), async {
            let (s, c, r) = tokio::join!(server_task, writer, relay_task);
            (s.unwrap(), c.unwrap(), r.unwrap())
        })
        .await
        .expect("kTLS splice bidirectional relay timed out");

    relay_res.unwrap();
    assert_eq!(server_received, payload);
    assert_eq!(client_reply, expected_reply);
}

#[tokio::test]
async fn ktls_tls13_rejects_unauthenticated_tcp_eof_and_handles_early_close_notify() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["ktls-eof.example.test".into()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der());
    let server_config = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key.into())
        .unwrap(),
    );
    let acceptor = tokio_rustls::TlsAcceptor::from(server_config);

    // 1. Peer closes TCP immediately without sending TLS close_notify:
    // both direct AsyncRead on KtlsStream and raw splice direction must fail with UnexpectedEof.
    let (mut peer, client) = pair().await;
    let (remote_tcp, origin_tcp) = pair().await;
    let trunc_acceptor = acceptor.clone();
    let trunc_server = tokio::spawn(async move {
        let mut tls_server = trunc_acceptor.accept(origin_tcp).await.unwrap();
        tls_server.write_all(b"partial-payload").await.unwrap();
        tls_server.flush().await.unwrap();
        // Drop without calling shutdown() -> TCP FIN without TLS close_notify.
        drop(tls_server);
    });
    let remote_tls = spike_transport::wrap_tls_stream_proxy_configured(
        AnyStream::new(remote_tcp),
        "ktls-eof.example.test",
        Some("ktls-eof.example.test"),
        true,
        None,
        &[],
        None,
    )
    .await
    .unwrap();
    let reader_task = tokio::spawn(async move {
        let _ = peer.shutdown().await;
        let mut buf = Vec::new();
        let _ = peer.read_to_end(&mut buf).await;
        buf
    });
    let trunc_err = match prepare(&client, &remote_tls) {
        Some(pipes) => {
            let mut tasks = tasks_with(client, remote_tls, pipes, Kernel, Default::default());
            let dir_res = tokio::time::timeout(Duration::from_secs(5), &mut tasks.remote_to_client)
                .await
                .expect("truncated kTLS splice timed out")
                .unwrap();
            tasks.client_to_remote.abort();
            let _ = (&mut tasks.client_to_remote).await;
            dir_res.expect_err("unauthenticated TCP EOF must not look like clean TLS EOF")
        }
        None => {
            // Userspace rustls fallback path: verify direct read_to_end returns UnexpectedEof.
            drop(client);
            let mut remote_tls = remote_tls;
            let mut buf = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), remote_tls.read_to_end(&mut buf))
                .await
                .expect("truncated TLS read timed out")
                .expect_err("unauthenticated TCP EOF must fail with UnexpectedEof")
        }
    };
    trunc_server.await.unwrap();
    let _ = reader_task.await;
    assert_eq!(
        trunc_err.kind(),
        io::ErrorKind::UnexpectedEof,
        "expected UnexpectedEof, got: {trunc_err}"
    );

    // 2. Peer sends close_notify before any application data while keeping TCP open:
    // first_chunk peek path must shut down cleanly instead of hanging.
    let (mut peer, client) = pair().await;
    let (remote_tcp, origin_tcp) = pair().await;
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let close_server = tokio::spawn(async move {
        let mut tls_server = acceptor.accept(origin_tcp).await.unwrap();
        tls_server.shutdown().await.unwrap();
        // Keep TCP socket open until client observes clean EOF.
        let _ = release_rx.await;
    });
    let remote_tls = spike_transport::wrap_tls_stream_proxy_configured(
        AnyStream::new(remote_tcp),
        "ktls-eof.example.test",
        Some("ktls-eof.example.test"),
        true,
        None,
        &[],
        None,
    )
    .await
    .unwrap();
    let observed = Arc::new(AtomicBool::new(false));
    let observed_clone = Arc::clone(&observed);
    let observers = RelayObservers {
        upload: None,
        download: Some(Box::new(move |_| {
            observed_clone.store(true, Ordering::SeqCst);
        })),
    };
    let mut dir = match prepare(&client, &remote_tls) {
        Some(pipes) => tokio::spawn(async move {
            finish_relay_tasks(tasks_with(client, remote_tls, pipes, Kernel, observers)).await
        }),
        None => tokio::spawn(async move { relay_copy(client, remote_tls, observers).await }),
    };
    let client_eof = tokio::time::timeout(Duration::from_secs(5), async {
        let mut buf = Vec::new();
        peer.read_to_end(&mut buf).await.unwrap();
        peer.shutdown().await.unwrap();
        buf
    })
    .await
    .expect("peer close_notify with open TCP must not hang first_chunk peek");
    assert!(client_eof.is_empty());
    let _ = release_tx.send(());
    let rel_res = tokio::time::timeout(Duration::from_secs(5), &mut dir)
        .await
        .expect("relay did not exit after close_notify")
        .unwrap();
    rel_res.unwrap();
    close_server.await.unwrap();
}
