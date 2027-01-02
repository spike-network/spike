use super::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::AsyncReadExt;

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
        sleep: std::pin::Pin<Box<tokio::time::Sleep>>,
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

    fn delayed(completion: RelayTestCompletion, sleep: tokio::time::Sleep) -> Self {
        Self {
            read: RelayTestRead::Delayed {
                sleep: Box::pin(sleep),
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
            RelayTestRead::Delayed { sleep, completion } => {
                if std::future::Future::poll(sleep.as_mut(), context).is_pending() {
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
pub(crate) struct FlushGatedWriter {
    pub(crate) staged: Vec<u8>,
    pub(crate) delivered: Arc<std::sync::Mutex<Vec<u8>>>,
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
    struct ReleaseOnDrop(Arc<AtomicBool>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }
    let release_guard = ReleaseOnDrop(Arc::clone(&release));

    // `finish_relay_tasks` coordinates two spawned tasks (used by Linux splice);
    // verify abort waits for an in-flight peer poll on another worker thread
    // before dropping the peer stream.
    let (mut a_read, mut a_write) = tokio::io::split(failing);
    let (mut b_read, mut b_write) = tokio::io::split(blocking);
    // The peer poll holds its worker until released, so the failing side
    // spawned after it starts can only run on the other worker. Spawned
    // together, both could land on one worker, where the failing side would
    // spin forever waiting for a peer queued behind it.
    let remote_to_client =
        tokio::spawn(async move { copy_then_shutdown(&mut b_read, &mut a_write).await });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !started.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the peer poll should start");
    let tasks = RelayTasks {
        client_to_remote: tokio::spawn(async move {
            copy_then_shutdown(&mut a_read, &mut b_write).await
        }),
        remote_to_client,
    };
    // The failing side returns only after the peer poll is in flight.
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !tasks.client_to_remote.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the failing side should finish while the peer poll blocks");
    let mut finish = Box::pin(finish_relay_tasks(tasks));
    // The first poll takes the failure and aborts the peer, whose poll is
    // still running on the other worker.
    assert!(futures_util::poll!(finish.as_mut()).is_pending());
    assert!(!dropped.load(Ordering::SeqCst));
    drop(release_guard);
    let error = tokio::time::timeout(std::time::Duration::from_secs(5), finish)
        .await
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
        remaining: MAX_RELAY_BUFFER_SIZE * 4,
        requested: Arc::clone(&large_requests),
    };
    copy_then_shutdown(&mut large, &mut tokio::io::sink())
        .await
        .unwrap();
    let requests = large_requests
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    assert_eq!(
        &requests[..5],
        &[
            INITIAL_RELAY_BUFFER_SIZE,
            INITIAL_RELAY_BUFFER_SIZE * 2,
            INITIAL_RELAY_BUFFER_SIZE * 4,
            INITIAL_RELAY_BUFFER_SIZE * 8,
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
            tokio::task::yield_now().await;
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

/// A delayed read completes inside the 25 ms Snell half-close grace.
const READ_DELAY: std::time::Duration = std::time::Duration::from_millis(5);

#[tokio::test(start_paused = true)]
async fn relay_accepts_snell_reply_when_client_eof_completes_first() {
    tokio::time::timeout(
        std::time::Duration::from_millis(250),
        relay(
            RelayTestStream::complete(RelayTestCompletion::CleanEof),
            RelayTestStream::delayed(
                RelayTestCompletion::SnellReply,
                tokio::time::sleep(READ_DELAY),
            ),
        ),
    )
    .await
    .expect("relay should finish after the delayed Snell reply")
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn relay_accepts_snell_reply_when_client_eof_completes_during_grace() {
    tokio::time::timeout(
        std::time::Duration::from_millis(250),
        relay(
            RelayTestStream::delayed(
                RelayTestCompletion::CleanEof,
                tokio::time::sleep(READ_DELAY),
            ),
            RelayTestStream::complete(RelayTestCompletion::SnellReply),
        ),
    )
    .await
    .expect("relay should bound the Snell half-close grace")
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn relay_prefers_client_error_over_an_earlier_snell_reply() {
    let error = tokio::time::timeout(
        std::time::Duration::from_millis(250),
        relay(
            RelayTestStream::delayed(
                RelayTestCompletion::Error("synthetic delayed client failure"),
                tokio::time::sleep(READ_DELAY),
            ),
            RelayTestStream::complete(RelayTestCompletion::SnellReply),
        ),
    )
    .await
    .expect("relay should bound the Snell half-close grace")
    .unwrap_err();

    assert!(format!("{error:#}").contains("relay client->remote I/O failed"));
    assert!(format!("{error:#}").contains("synthetic delayed client failure"));
}

#[tokio::test(start_paused = true)]
async fn relay_keeps_snell_error_after_client_disconnects_during_grace() {
    let error = tokio::time::timeout(
        std::time::Duration::from_millis(250),
        relay(
            RelayTestStream::delayed(
                RelayTestCompletion::ExpectedDisconnect,
                tokio::time::sleep(READ_DELAY),
            ),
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

#[test]
fn wrapped_peer_resets_are_expected_closes() {
    use std::io::{Error, ErrorKind};
    let reset = || Error::from(ErrorKind::ConnectionReset);
    // A transport adapter that wraps the socket error without keeping its kind.
    let wrapped = Error::other(reset());
    assert!(super::is_expected_relay_close(&wrapped), "{wrapped}");
    let nested = super::relay_io_error("read", Error::other(Error::other(reset())));
    assert!(super::is_expected_relay_close(&nested), "{nested}");
    let anyhow_wrapped = Error::other(anyhow::Error::new(reset()).context("decrypt"));
    assert!(
        super::is_expected_relay_close(&anyhow_wrapped),
        "{anyhow_wrapped}"
    );
    assert!(!super::is_expected_relay_close(&Error::other(Error::from(
        ErrorKind::InvalidData
    ))));
}

/// Yields a payload chunk immediately followed on the next poll (without
/// returning `Pending`) by EOF or a read error.
struct ChunkThenFinishReader {
    chunk: Option<Vec<u8>>,
    finish: Option<std::io::Result<()>>,
}

impl AsyncRead for ChunkThenFinishReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if let Some(chunk) = self.chunk.take() {
            buffer.put_slice(&chunk);
            return std::task::Poll::Ready(Ok(()));
        }
        match self.finish.take() {
            Some(Ok(())) | None => std::task::Poll::Ready(Ok(())),
            Some(Err(error)) => std::task::Poll::Ready(Err(error)),
        }
    }
}

/// Only flushes staged bytes in `poll_flush`, never in `poll_shutdown`, so
/// callers that skip `flush()` before `shutdown()` or error return lose data.
struct StrictFlushOnlyWriter {
    staged: Vec<u8>,
    delivered: Arc<std::sync::Mutex<Vec<u8>>>,
    flushed_before_shutdown: Arc<AtomicBool>,
    shutdown_called: Arc<AtomicBool>,
}

impl AsyncWrite for StrictFlushOnlyWriter {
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
        if !self.shutdown_called.load(Ordering::SeqCst) {
            self.flushed_before_shutdown.store(true, Ordering::SeqCst);
        }
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.shutdown_called.store(true, Ordering::SeqCst);
        std::task::Poll::Ready(Ok(()))
    }
}

struct ReadWritePair<R, W> {
    read: R,
    write: W,
}

impl<R: AsyncRead + Unpin, W: Unpin> AsyncRead for ReadWritePair<R, W> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.read).poll_read(context, buffer)
    }
}

impl<R: Unpin, W: AsyncWrite + Unpin> AsyncWrite for ReadWritePair<R, W> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.write).poll_write(context, buffer)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.write).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.write).poll_shutdown(context)
    }
}

#[tokio::test]
async fn copy_then_shutdown_flushes_buffered_writes_before_returning_read_error() {
    let cases = [
        std::io::Error::from(std::io::ErrorKind::ConnectionReset),
        std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "peer closed connection without sending TLS close_notify",
        ),
        std::io::Error::other("synthetic mock read failure"),
    ];
    for error in cases {
        let mut reader = ChunkThenFinishReader {
            chunk: Some(b"mock-tail-bytes".to_vec()),
            finish: Some(Err(error)),
        };
        let delivered = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut writer = StrictFlushOnlyWriter {
            staged: Vec::new(),
            delivered: Arc::clone(&delivered),
            flushed_before_shutdown: Arc::new(AtomicBool::new(false)),
            shutdown_called: Arc::new(AtomicBool::new(false)),
        };

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            copy_then_shutdown(&mut reader, &mut writer),
        )
        .await
        .expect("copy_then_shutdown should not hang");
        assert!(result.is_err());
        assert_eq!(
            delivered
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_slice(),
            b"mock-tail-bytes"
        );
    }
}

#[tokio::test]
async fn copy_then_shutdown_flushes_buffered_writes_before_shutdown_on_eof() {
    let mut reader = ChunkThenFinishReader {
        chunk: Some(b"mock-eof-tail".to_vec()),
        finish: Some(Ok(())),
    };
    let delivered = Arc::new(std::sync::Mutex::new(Vec::new()));
    let flushed_before_shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_called = Arc::new(AtomicBool::new(false));
    let mut writer = StrictFlushOnlyWriter {
        staged: Vec::new(),
        delivered: Arc::clone(&delivered),
        flushed_before_shutdown: Arc::clone(&flushed_before_shutdown),
        shutdown_called: Arc::clone(&shutdown_called),
    };

    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        copy_then_shutdown(&mut reader, &mut writer),
    )
    .await
    .expect("copy_then_shutdown should not hang")
    .unwrap();

    assert!(flushed_before_shutdown.load(Ordering::SeqCst));
    assert!(shutdown_called.load(Ordering::SeqCst));
    assert_eq!(
        delivered
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_slice(),
        b"mock-eof-tail"
    );
}

#[tokio::test]
async fn relay_flushes_tail_bytes_on_tls_abrupt_close_without_close_notify() {
    let delivered = Arc::new(std::sync::Mutex::new(Vec::new()));
    let client = ReadWritePair {
        read: RelayTestStream::pending(Arc::new(AtomicBool::new(false))),
        write: StrictFlushOnlyWriter {
            staged: Vec::new(),
            delivered: Arc::clone(&delivered),
            flushed_before_shutdown: Arc::new(AtomicBool::new(false)),
            shutdown_called: Arc::new(AtomicBool::new(false)),
        },
    };
    let remote = ReadWritePair {
        read: ChunkThenFinishReader {
            chunk: Some(b"mock-final-tls-payload".to_vec()),
            finish: Some(Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "peer closed connection without sending TLS close_notify",
            ))),
        },
        write: tokio::io::sink(),
    };

    tokio::time::timeout(std::time::Duration::from_secs(2), relay(client, remote))
        .await
        .expect("relay should complete on abrupt TLS close")
        .unwrap();

    assert_eq!(
        delivered
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_slice(),
        b"mock-final-tls-payload"
    );
}

/// Writer that stages bytes in `poll_write` and requires one `Poll::Pending`
/// cycle in `poll_flush` before delivering them, exercising async flush state
/// transitions (`FlushingForError` / `FlushingForShutdown` / `read_or_flush`).
struct AsyncPendingFlushWriter {
    staged: Vec<u8>,
    delivered: Arc<std::sync::Mutex<Vec<u8>>>,
    pending_flushes_remaining: usize,
}

impl AsyncWrite for AsyncPendingFlushWriter {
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
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.pending_flushes_remaining > 0 {
            self.pending_flushes_remaining -= 1;
            context.waker().wake_by_ref();
            return std::task::Poll::Pending;
        }
        let staged = std::mem::take(&mut self.staged);
        self.delivered
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .extend_from_slice(&staged);
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn single_task_relay_full_duplex_tiny_buffers_and_asymmetric_half_close() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        // 1) Simultaneous full-duplex transfer under tiny 32-byte duplex buffers
        //    on a single-threaded runtime + first-chunk observation + client-first
        //    asymmetric half-close.
        let (relay_client, client) = tokio::io::duplex(32);
        let (relay_remote, remote) = tokio::io::duplex(32);

        let observed_upload = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let observed_download = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let upload_sink = Arc::clone(&observed_upload);
        let download_sink = Arc::clone(&observed_download);
        let observers = RelayObservers {
            upload: Some(Box::new(move |chunk: &[u8]| {
                upload_sink
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(chunk.to_vec());
            })),
            download: Some(Box::new(move |chunk: &[u8]| {
                download_sink
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(chunk.to_vec());
            })),
        };

        let relay_task = tokio::spawn(relay_observing(relay_client, relay_remote, observers));

        let upload_payload: Vec<u8> = (0..(96 * 1024 + 19))
            .map(|i| ((i * 31 + 7) & 0xff) as u8)
            .collect();
        let download_first: Vec<u8> = (0..(64 * 1024 + 13))
            .map(|i| ((i * 17 + 11) & 0xff) as u8)
            .collect();
        let download_after_eof: Vec<u8> = (0..(32 * 1024 + 5))
            .map(|i| ((i * 23 + 3) & 0xff) as u8)
            .collect();

        let (mut client_read, mut client_write) = tokio::io::split(client);
        let (mut remote_read, mut remote_write) = tokio::io::split(remote);

        let expected_upload = upload_payload.clone();
        let expected_upload_prefix = upload_payload[..64].to_vec();
        let expected_download = [download_first.as_slice(), download_after_eof.as_slice()].concat();

        let client_writer = tokio::spawn(async move {
            client_write.write_all(&upload_payload).await.unwrap();
            client_write.shutdown().await.unwrap();
        });
        let client_reader = tokio::spawn(async move {
            let mut got = Vec::new();
            client_read.read_to_end(&mut got).await.unwrap();
            got
        });
        let remote_peer = tokio::spawn(async move {
            // Stream first download chunk concurrently while reading client upload.
            let write_first = tokio::spawn(async move {
                remote_write.write_all(&download_first).await.unwrap();
                remote_write
            });
            let mut got_upload = Vec::new();
            remote_read.read_to_end(&mut got_upload).await.unwrap();
            assert_eq!(got_upload, expected_upload);
            // Only after observing client's clean half-close EOF, send the tail
            // response and close the reverse direction.
            let mut remote_write = write_first.await.unwrap();
            remote_write.write_all(&download_after_eof).await.unwrap();
            remote_write.shutdown().await.unwrap();
        });

        client_writer.await.unwrap();
        remote_peer.await.unwrap();
        let got_download = client_reader.await.unwrap();
        assert_eq!(got_download, expected_download);
        relay_task.await.unwrap().unwrap();

        {
            let uploads = observed_upload
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            assert_eq!(uploads.len(), 1);
            assert!(expected_upload_prefix.starts_with(&uploads[0]));
            assert!(!uploads[0].is_empty());

            let downloads = observed_download
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            assert_eq!(downloads.len(), 1);
            assert!(expected_download.starts_with(&downloads[0]));
            assert!(!downloads[0].is_empty());
        }

        // 2) Reverse asymmetric half-close: remote closes first, then client
        //    streams a bulk upload through tiny 24-byte buffers.
        let (relay_client, mut client) = tokio::io::duplex(24);
        let (relay_remote, mut remote) = tokio::io::duplex(24);
        let relay_task = tokio::spawn(relay(relay_client, relay_remote));

        remote.write_all(b"banner-then-eof").await.unwrap();
        remote.shutdown().await.unwrap();
        let mut banner = Vec::new();
        client.read_to_end(&mut banner).await.unwrap();
        assert_eq!(banner, b"banner-then-eof");

        let post_close_upload: Vec<u8> = (0..(48 * 1024 + 7))
            .map(|i| ((i * 13 + 5) & 0xff) as u8)
            .collect();
        let expected_post_close = post_close_upload.clone();
        let uploader = tokio::spawn(async move {
            client.write_all(&post_close_upload).await.unwrap();
            client.shutdown().await.unwrap();
        });
        let mut got_post_close = Vec::new();
        remote.read_to_end(&mut got_post_close).await.unwrap();
        uploader.await.unwrap();
        assert_eq!(got_post_close, expected_post_close);
        relay_task.await.unwrap().unwrap();
    })
    .await
    .expect("full-duplex tiny-buffer relay must not deadlock or time out");
}

#[tokio::test]
async fn single_task_relay_flushes_tail_bytes_on_expected_disconnect_and_grows_buffer() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        // 1) Flush-on-expected-disconnect (including async Pending flush) in both
        //    client->remote and remote->client directions.
        for disconnect in [
            std::io::Error::from(std::io::ErrorKind::ConnectionReset),
            std::io::Error::from(std::io::ErrorKind::BrokenPipe),
            std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "peer closed connection without sending TLS close_notify",
            ),
        ] {
            let delivered = Arc::new(std::sync::Mutex::new(Vec::new()));
            let client = ReadWritePair {
                read: ChunkThenFinishReader {
                    chunk: Some(b"client-tail-before-reset".to_vec()),
                    finish: Some(Err(disconnect)),
                },
                write: tokio::io::sink(),
            };
            let remote = ReadWritePair {
                read: RelayTestStream::pending(Arc::new(AtomicBool::new(false))),
                write: AsyncPendingFlushWriter {
                    staged: Vec::new(),
                    delivered: Arc::clone(&delivered),
                    pending_flushes_remaining: 2,
                },
            };
            relay(client, remote).await.unwrap();
            assert_eq!(
                delivered
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .as_slice(),
                b"client-tail-before-reset"
            );
        }

        // 2) Flush-while-reader-waits directly through single-task relay.
        let (mut peer, client_side) = tokio::io::duplex(256);
        let delivered = Arc::new(std::sync::Mutex::new(Vec::new()));
        let remote = ReadWritePair {
            read: RelayTestStream::pending(Arc::new(AtomicBool::new(false))),
            write: FlushGatedWriter {
                staged: Vec::new(),
                delivered: Arc::clone(&delivered),
            },
        };
        let relay_task = tokio::spawn(relay(client_side, remote));
        peer.write_all(b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")
            .await
            .unwrap();
        loop {
            let ready = delivered
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_slice()
                == b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";
            if ready {
                break;
            }
            tokio::task::yield_now().await;
        }
        relay_task.abort();
        let _ = relay_task.await;

        // 3) Adaptive buffer growth (8 KiB -> 16 KiB -> ... -> 128 KiB) directly through relay.
        let requested = Arc::new(std::sync::Mutex::new(Vec::new()));
        let client = ReadWritePair {
            read: BufferRecordingReader {
                remaining: MAX_RELAY_BUFFER_SIZE * 4,
                requested: Arc::clone(&requested),
            },
            write: tokio::io::sink(),
        };
        let remote = ReadWritePair {
            read: tokio::io::empty(),
            write: tokio::io::sink(),
        };
        relay(client, remote).await.unwrap();
        let sizes = requested
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert_eq!(
            &sizes[..5],
            &[
                INITIAL_RELAY_BUFFER_SIZE,
                INITIAL_RELAY_BUFFER_SIZE * 2,
                INITIAL_RELAY_BUFFER_SIZE * 4,
                INITIAL_RELAY_BUFFER_SIZE * 8,
                MAX_RELAY_BUFFER_SIZE,
            ]
        );
        assert!(sizes.iter().all(|size| *size <= MAX_RELAY_BUFFER_SIZE));
    })
    .await
    .expect("expected-disconnect flush and buffer growth test should finish within 5s");
}

#[tokio::test]
async fn single_task_relay_fairness_and_coop_yield_under_saturated_streams() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let upload_sizes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let download_sizes = Arc::new(std::sync::Mutex::new(Vec::new()));
        // Large enough (~8 MiB each) to span hundreds of chunks and multiple coop
        // budgets on a single-threaded Tokio runtime.
        let total_per_direction = MAX_RELAY_BUFFER_SIZE * 256;
        let client = ReadWritePair {
            read: BufferRecordingReader {
                remaining: total_per_direction,
                requested: Arc::clone(&upload_sizes),
            },
            write: tokio::io::sink(),
        };
        let remote = ReadWritePair {
            read: BufferRecordingReader {
                remaining: total_per_direction,
                requested: Arc::clone(&download_sizes),
            },
            write: tokio::io::sink(),
        };

        let relay_done = Arc::new(AtomicBool::new(false));
        let sibling_ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sibling = {
            let relay_done = Arc::clone(&relay_done);
            let sibling_ticks = Arc::clone(&sibling_ticks);
            tokio::spawn(async move {
                while !relay_done.load(Ordering::Acquire) {
                    sibling_ticks.fetch_add(1, Ordering::Relaxed);
                    tokio::task::yield_now().await;
                }
            })
        };

        // Let the sibling enter the run queue alongside the relay task.
        tokio::task::yield_now().await;
        relay(client, remote).await.unwrap();
        relay_done.store(true, Ordering::Release);
        sibling.await.unwrap();

        assert!(
            sibling_ticks.load(Ordering::Relaxed) >= 2,
            "tight single-task relay must yield via tokio::task::coop so sibling tasks run"
        );
        assert!(
            upload_sizes
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .len()
                > 256
        );
        assert!(
            download_sizes
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .len()
                > 256
        );
    })
    .await
    .expect("saturated single-task relay must yield fairly and finish within 5s");
}
