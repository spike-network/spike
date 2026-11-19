use super::*;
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
        return super::super::relay_copy(a, b, Default::default()).await;
    }
    let pipes = prepare_with(&a, &b, || {
        if matches!(mode, Mode::PipeFailure) {
            Err(io::Error::from_raw_os_error(libc::ENOSYS))
        } else {
            Pipe::new()
        }
    });
    match pipes {
        Some(pipes) => {
            super::super::finish_relay_tasks(tasks_with(a, b, pipes, calls, Default::default()))
                .await
        }
        None => super::super::relay_copy(a, b, Default::default()).await,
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
    let relay = tokio::spawn(super::super::relay(client, AnyStream::new(remote)));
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
                    super::super::relay(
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
    let relay = tokio::spawn(super::super::relay(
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
    let relay = tokio::spawn(super::super::relay(client, remote));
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
    let relay = tokio::spawn(super::super::relay(client, remote));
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
        let relay = tokio::spawn(super::super::finish_relay_tasks(tasks(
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
