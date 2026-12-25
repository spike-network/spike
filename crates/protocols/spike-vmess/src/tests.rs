use super::*;
// RustCrypto stays in the tests as a reference independent of ring.
use aes_gcm::aead::Aead;
use aes_gcm::{Aes128Gcm, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use std::collections::VecDeque;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::task::Waker;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

#[test]
fn aead_nonce_counter_rejects_wraparound() {
    let iv = [0x5a; 16];
    let last = VmessStream::checked_aead_nonce(u16::MAX as u32, &iv).unwrap();
    assert_eq!(&last[..2], &u16::MAX.to_be_bytes());

    let error = VmessStream::checked_aead_nonce(u16::MAX as u32 + 1, &iv).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[derive(Clone)]
enum WriteAction {
    Limit(usize),
    PendingOnce,
    PendingForever,
    Gate(Arc<IoGate>),
    Error(io::ErrorKind),
}

struct IoGate {
    ready: AtomicBool,
    polls: AtomicUsize,
    waker: Mutex<Option<Waker>>,
}

impl IoGate {
    fn closed() -> Arc<Self> {
        Arc::new(Self {
            ready: AtomicBool::new(false),
            polls: AtomicUsize::new(0),
            waker: Mutex::new(None),
        })
    }

    fn poll(&self, cx: &TaskContext<'_>) -> bool {
        self.polls.fetch_add(1, Ordering::SeqCst);
        if self.ready.load(Ordering::SeqCst) {
            true
        } else {
            *self.waker.lock().unwrap() = Some(cx.waker().clone());
            false
        }
    }

    fn open(&self) {
        self.ready.store(true, Ordering::SeqCst);
        if let Some(waker) = self.waker.lock().unwrap().take() {
            waker.wake();
        }
    }
}

struct TestIoState {
    wire: Vec<u8>,
    writes: VecDeque<WriteAction>,
    flush_error: Option<io::ErrorKind>,
    shutdown_error: Option<io::ErrorKind>,
    flush_gate: Option<Arc<IoGate>>,
    read_gate: Option<Arc<IoGate>>,
    flushes: usize,
    shutdowns: usize,
    reads: usize,
}

struct TestIo {
    state: Arc<Mutex<TestIoState>>,
    write_polled: Arc<Notify>,
    dropped: Arc<AtomicBool>,
}

impl Drop for TestIo {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

impl AsyncRead for TestIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let gate = {
            let mut state = self.state.lock().unwrap();
            state.reads += 1;
            state.read_gate.clone()
        };
        if gate.as_ref().is_some_and(|gate| gate.poll(cx)) {
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }
}

impl AsyncWrite for TestIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write_polled.notify_one();
        let mut state = self.state.lock().unwrap();
        let action = state
            .writes
            .pop_front()
            .unwrap_or(WriteAction::Limit(usize::MAX));
        match action {
            WriteAction::Limit(limit) => {
                let written = buf.len().min(limit);
                state.wire.extend_from_slice(&buf[..written]);
                Poll::Ready(Ok(written))
            }
            WriteAction::PendingOnce => Poll::Pending,
            WriteAction::PendingForever => {
                state.writes.push_front(WriteAction::PendingForever);
                Poll::Pending
            }
            WriteAction::Gate(gate) => {
                if gate.poll(cx) {
                    state.wire.extend_from_slice(buf);
                    Poll::Ready(Ok(buf.len()))
                } else {
                    state.writes.push_front(WriteAction::Gate(gate));
                    Poll::Pending
                }
            }
            WriteAction::Error(kind) => Poll::Ready(Err(io::Error::new(kind, "test write error"))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let (error, gate) = {
            let mut state = self.state.lock().unwrap();
            state.flushes += 1;
            (state.flush_error, state.flush_gate.clone())
        };
        if gate.as_ref().is_some_and(|gate| !gate.poll(cx)) {
            return Poll::Pending;
        }
        match error {
            Some(kind) => Poll::Ready(Err(io::Error::new(kind, "test flush error"))),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let mut state = self.state.lock().unwrap();
        state.shutdowns += 1;
        match state.shutdown_error {
            Some(kind) => Poll::Ready(Err(io::Error::new(kind, "test shutdown error"))),
            None => Poll::Ready(Ok(())),
        }
    }
}

fn test_stream(
    writes: impl IntoIterator<Item = WriteAction>,
    flush_error: Option<io::ErrorKind>,
    shutdown_error: Option<io::ErrorKind>,
) -> (
    VmessStream,
    Arc<Mutex<TestIoState>>,
    Arc<Notify>,
    Arc<AtomicBool>,
) {
    let state = Arc::new(Mutex::new(TestIoState {
        wire: Vec::new(),
        writes: writes.into_iter().collect(),
        flush_error,
        shutdown_error,
        flush_gate: None,
        read_gate: None,
        flushes: 0,
        shutdowns: 0,
        reads: 0,
    }));
    let write_polled = Arc::new(Notify::new());
    let dropped = Arc::new(AtomicBool::new(false));
    let inner = TestIo {
        state: Arc::clone(&state),
        write_polled: Arc::clone(&write_polled),
        dropped: Arc::clone(&dropped),
    };
    (
        VmessStream {
            inner: AnyStream::new(inner),
            write_aead: VmessAead::new(VmessSecurity::Aes128Gcm, &[0x11; 16]).unwrap(),
            read_aead: VmessAead::new(VmessSecurity::Aes128Gcm, &[0x33; 16]).unwrap(),
            req_iv: [0x22; 16],
            resp_key: [0x33; 16],
            resp_iv: [0x44; 16],
            resp_header: 0,
            packet_mode: false,
            read_state: ReadState::Eof,
            write_count: 0,
            read_count: 0,
            rx_wire: RxWireBuf::new(),
            tx_wire: Vec::new(),
            read_buf: Vec::new(),
            read_pos: 0,
            read_waker: None,
            write_waker: None,
            combined_waker_cache: None,
            pending_frame: None,
            write_poison: None,
            read_poison: None,
            shutdown_state: ShutdownState::Open,
        },
        state,
        write_polled,
        dropped,
    )
}

fn decrypt_frames(wire: &[u8]) -> Vec<Vec<u8>> {
    let key = [0x11; 16];
    let iv = [0x22; 16];
    let aead = Aes128Gcm::new_from_slice(&key).unwrap();
    let mut frames = Vec::new();
    let mut offset = 0;
    let mut count = 0u16;
    while offset < wire.len() {
        let ciphertext_len = u16::from_be_bytes([wire[offset], wire[offset + 1]]) as usize;
        offset += 2;
        let end = offset + ciphertext_len;
        let nonce = VmessStream::aead_nonce(count, &iv);
        frames.push(aead.decrypt((&nonce).into(), &wire[offset..end]).unwrap());
        count = count.wrapping_add(1);
        offset = end;
    }
    frames
}

fn test_context() -> TaskContext<'static> {
    TaskContext::from_waker(Waker::noop())
}

#[test]
fn uuid_parse() {
    let u = parse_uuid("0233d11c-15a4-47d3-ade3-48ffca0ce119").unwrap();
    assert_eq!(u[0], 0x02);
    assert_eq!(u[15], 0x19);
}

#[test]
fn cmd_key_len() {
    let u = parse_uuid("0233d11c-15a4-47d3-ade3-48ffca0ce119").unwrap();
    let k = cmd_key(&u);
    assert_eq!(k.len(), 16);
}

#[test]
fn kdf_matches_v2ray_reference_vector() {
    // From v2fly/v2ray-core proxy/vmess/aead/kdf_test.go TestKDFValue.
    let out = kdf(
        b"Demo Key for KDF Value Test",
        &[
            b"Demo Path for KDF Value Test",
            b"Demo Path for KDF Value Test2",
            b"Demo Path for KDF Value Test3",
        ],
    );
    assert_eq!(
        hex::encode(out),
        "53e9d7e1bd7bd25022b71ead07d8a596efc8a845c7888652fd684b4903dc8892"
    );
}

#[test]
fn accepted_write_is_owned_and_resumes_without_reencoding() {
    let (mut stream, state, _, _) = test_stream(
        [WriteAction::Limit(5), WriteAction::PendingOnce],
        None,
        None,
    );
    let payload = b"one vmess payload";
    let mut cx = test_context();

    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, payload),
        Poll::Ready(Ok(written)) if written == payload.len()
    ));
    assert_eq!(stream.write_count, 1);
    assert!(state.lock().unwrap().wire.is_empty());

    assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
    assert_eq!(state.lock().unwrap().wire.len(), 5);
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(stream.write_count, 1);
    assert_eq!(
        decrypt_frames(&state.lock().unwrap().wire),
        vec![payload.to_vec()]
    );
}

#[test]
fn write_cancelled_before_takeover_is_not_sent() {
    let (mut stream, state, _, _) = test_stream([WriteAction::PendingOnce], None, None);
    let mut cx = test_context();

    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, b"owned"),
        Poll::Ready(Ok(written)) if written == b"owned".len()
    ));
    assert!(
        Pin::new(&mut stream)
            .poll_write(&mut cx, b"cancelled-before-takeover")
            .is_pending()
    );
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(stream.write_count, 1);
    assert_eq!(
        decrypt_frames(&state.lock().unwrap().wire),
        vec![b"owned".to_vec()]
    );
}

#[test]
fn large_write_accepts_only_one_maximum_payload() {
    let (mut stream, state, _, _) = test_stream([], None, None);
    let payload = vec![0x5a; MAX_BODY_PLAINTEXT + 31];
    let mut cx = test_context();

    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, &payload),
        Poll::Ready(Ok(written)) if written == MAX_BODY_PLAINTEXT
    ));
    assert_eq!(stream.write_count, 1);
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(
        decrypt_frames(&state.lock().unwrap().wire),
        [payload[..MAX_BODY_PLAINTEXT].to_vec()]
    );
}

#[test]
fn write_zero_is_reported() {
    let (mut stream, _, _, _) = test_stream([WriteAction::Limit(0)], None, None);
    let mut cx = test_context();

    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, b"payload"),
        Poll::Ready(Ok(7))
    ));
    let Poll::Ready(Err(error)) = Pin::new(&mut stream).poll_flush(&mut cx) else {
        panic!("expected deferred write-zero error");
    };
    assert_eq!(error.kind(), io::ErrorKind::WriteZero);
}

#[tokio::test]
async fn udp_writes_preserve_datagram_frame_boundaries() {
    let (mut stream, state, _, _) = test_stream([], None, None);
    stream.packet_mode = true;

    stream.write_all(b"abc").await.unwrap();
    stream.write_all(b"abcdef").await.unwrap();
    stream.flush().await.unwrap();

    assert_eq!(
        decrypt_frames(&state.lock().unwrap().wire),
        vec![b"abc".to_vec(), b"abcdef".to_vec()]
    );
}

#[test]
fn udp_reads_preserve_datagram_frame_boundaries_during_buffer_growth() {
    let (mut stream, _, _, _) = test_stream([], None, None);
    stream.packet_mode = true;
    stream.read_state = ReadState::ChunkLen;
    stream.read_buf = vec![0x5a; 4096];
    let mut cx = test_context();
    let mut small = [0u8; 2048];
    let mut small_buf = ReadBuf::new(&mut small);

    let Poll::Ready(Err(error)) = Pin::new(&mut stream).poll_read(&mut cx, &mut small_buf) else {
        panic!("expected a small UDP receive buffer to be rejected");
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(stream.read_pos, 0);
    assert!(small_buf.filled().is_empty());

    let mut full = [0u8; 4096];
    let mut full_buf = ReadBuf::new(&mut full);
    assert!(matches!(
        Pin::new(&mut stream).poll_read(&mut cx, &mut full_buf),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(full_buf.filled(), &[0x5a; 4096]);
    assert!(stream.read_buf.is_empty());
}

#[test]
fn udp_maximum_datagram_is_one_frame_and_oversize_has_no_side_effects() {
    let (mut stream, state, _, _) = test_stream([], None, None);
    stream.packet_mode = true;
    let mut cx = test_context();
    let oversized = vec![0x41; MAX_BODY_PLAINTEXT + 1];

    let Poll::Ready(Err(error)) = Pin::new(&mut stream).poll_write(&mut cx, &oversized) else {
        panic!("expected oversized VMess UDP datagram to be rejected");
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(stream.write_count, 0);
    assert!(stream.pending_frame.is_none());
    assert!(state.lock().unwrap().wire.is_empty());

    let maximum = vec![0x5a; MAX_BODY_PLAINTEXT];
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, &maximum),
        Poll::Ready(Ok(written)) if written == maximum.len()
    ));
    assert_eq!(stream.write_count, 1);
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(decrypt_frames(&state.lock().unwrap().wire), vec![maximum]);
}

#[test]
fn udp_oversize_does_not_touch_an_existing_partial_frame() {
    let (mut stream, state, _, _) = test_stream(
        [WriteAction::Limit(5), WriteAction::PendingOnce],
        None,
        None,
    );
    stream.packet_mode = true;
    let mut cx = test_context();
    let first = b"existing datagram";

    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, first),
        Poll::Ready(Ok(written)) if written == first.len()
    ));
    assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
    let offset = stream.pending_frame.as_ref().unwrap().offset;
    let wire_before = state.lock().unwrap().wire.clone();
    let count_before = stream.write_count;

    let oversized = vec![0x42; MAX_BODY_PLAINTEXT + 1];
    let Poll::Ready(Err(error)) = Pin::new(&mut stream).poll_write(&mut cx, &oversized) else {
        panic!("expected oversized VMess UDP datagram to be rejected");
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(stream.write_count, count_before);
    assert_eq!(stream.pending_frame.as_ref().unwrap().offset, offset);
    assert_eq!(state.lock().unwrap().wire, wire_before);

    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(
        decrypt_frames(&state.lock().unwrap().wire),
        vec![first.to_vec()]
    );
}

#[tokio::test]
async fn tcp_write_all_preserves_bytes_across_frames() {
    let (mut stream, state, _, _) = test_stream([], None, None);
    let payload = vec![0x5a; MAX_BODY_PLAINTEXT * 2 + 31];

    stream.write_all(&payload).await.unwrap();
    stream.flush().await.unwrap();

    let frames = decrypt_frames(&state.lock().unwrap().wire);
    assert_eq!(frames.len(), 3);
    assert!(frames.iter().all(|frame| frame.len() <= MAX_BODY_PLAINTEXT));
    assert_eq!(frames.concat(), payload);
}

#[tokio::test]
async fn write_all_without_flush_is_drained_before_read() {
    let (mut stream, state, _, _) = test_stream([], None, None);
    stream.read_state = ReadState::RespLen;

    stream.write_all(b"request before response").await.unwrap();
    let mut response = [0u8; 1];
    let mut read_buf = ReadBuf::new(&mut response);
    let mut cx = test_context();
    assert!(
        Pin::new(&mut stream)
            .poll_read(&mut cx, &mut read_buf)
            .is_pending()
    );

    assert_eq!(
        decrypt_frames(&state.lock().unwrap().wire),
        vec![b"request before response".to_vec()]
    );
}

#[tokio::test]
async fn pending_write_wakes_split_reader_to_drive_request() {
    let gate = IoGate::closed();
    let (mut stream, state, _, _) = test_stream([WriteAction::Gate(Arc::clone(&gate))], None, None);
    stream.read_state = ReadState::RespLen;
    let (mut read, mut write) = tokio::io::split(stream);
    let reader = tokio::spawn(async move {
        let mut response = [0u8; 1];
        read.read(&mut response).await
    });

    tokio::time::timeout(Duration::from_millis(250), async {
        while state.lock().unwrap().reads == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("split reader was not polled");

    let payload = vec![0x5a; MAX_BODY_PLAINTEXT + 31];
    let writer_payload = payload.clone();
    let writer = tokio::spawn(async move { write.write_all(&writer_payload).await });
    tokio::time::timeout(Duration::from_millis(250), async {
        while gate.polls.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("pending frame was not polled by both writer and takeover reader");
    assert!(!writer.is_finished());

    gate.open();
    tokio::time::timeout(Duration::from_millis(250), writer)
        .await
        .expect("split writer was not woken after the gate opened")
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_millis(250), async {
        while state.lock().unwrap().wire.len() < payload.len() + 36 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("split reader did not drain all accepted frames");

    let frames = decrypt_frames(&state.lock().unwrap().wire);
    assert_eq!(frames.len(), 2);
    assert_eq!(frames.concat(), payload);
    reader.abort();
    assert!(reader.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn split_flush_survives_reader_takeover_then_abort() {
    let gate = IoGate::closed();
    let (mut stream, state, _, _) = test_stream([WriteAction::Gate(Arc::clone(&gate))], None, None);
    stream.read_state = ReadState::RespLen;
    let (mut read, mut write) = tokio::io::split(stream);
    let reader = tokio::spawn(async move {
        let mut response = [0u8; 1];
        read.read(&mut response).await
    });
    tokio::time::timeout(Duration::from_millis(250), async {
        while state.lock().unwrap().reads == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("split reader was not registered");

    let payload = b"flush takeover".to_vec();
    let writer = tokio::spawn(async move {
        write.write_all(&payload).await?;
        write.flush().await
    });
    tokio::time::timeout(Duration::from_millis(250), async {
        while gate.polls.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("reader did not take over the pending flush frame");

    reader.abort();
    assert!(reader.await.unwrap_err().is_cancelled());
    gate.open();
    tokio::time::timeout(Duration::from_millis(250), writer)
        .await
        .expect("active writer was not woken after reader cancellation")
        .unwrap()
        .unwrap();
    assert_eq!(
        decrypt_frames(&state.lock().unwrap().wire),
        vec![b"flush takeover".to_vec()]
    );
}

#[tokio::test]
async fn split_shutdown_survives_reader_takeover() {
    let gate = IoGate::closed();
    let (mut stream, state, _, _) = test_stream([WriteAction::Gate(Arc::clone(&gate))], None, None);
    stream.read_state = ReadState::RespLen;
    let (mut read, mut write) = tokio::io::split(stream);
    let reader = tokio::spawn(async move {
        let mut response = [0u8; 1];
        read.read(&mut response).await
    });
    tokio::time::timeout(Duration::from_millis(250), async {
        while state.lock().unwrap().reads == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("split reader was not registered");

    let writer = tokio::spawn(async move {
        write.write_all(b"shutdown takeover").await?;
        write.shutdown().await
    });
    tokio::time::timeout(Duration::from_millis(250), async {
        while gate.polls.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("reader did not take over the pending shutdown frame");
    gate.open();
    tokio::time::timeout(Duration::from_millis(250), writer)
        .await
        .expect("shutdown writer was not woken")
        .unwrap()
        .unwrap();
    reader.abort();
    assert!(reader.await.unwrap_err().is_cancelled());
    assert_eq!(
        decrypt_frames(&state.lock().unwrap().wire),
        vec![b"shutdown takeover".to_vec(), Vec::new()]
    );
}

#[tokio::test]
async fn ws_like_read_poll_cannot_steal_flush_wakeup() {
    let gate = IoGate::closed();
    let (mut stream, state, _, _) = test_stream([], None, None);
    stream.read_state = ReadState::RespLen;
    {
        let mut state = state.lock().unwrap();
        state.flush_gate = Some(Arc::clone(&gate));
        state.read_gate = Some(Arc::clone(&gate));
    }
    let (mut read, mut write) = tokio::io::split(stream);
    let reader = tokio::spawn(async move {
        let mut response = [0u8; 1];
        read.read(&mut response).await
    });
    tokio::time::timeout(Duration::from_millis(250), async {
        while gate.polls.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("reader did not enter the WS-like inner read");

    let writer = tokio::spawn(async move {
        write.write_all(b"ws-like flush").await?;
        write.flush().await
    });
    tokio::time::timeout(Duration::from_millis(250), async {
        while gate.polls.load(Ordering::SeqCst) < 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("reader did not overwrite the inner flush waiter");

    reader.abort();
    assert!(reader.await.unwrap_err().is_cancelled());
    gate.open();
    tokio::time::timeout(Duration::from_millis(250), writer)
        .await
        .expect("combined waker did not preserve the flush waiter")
        .unwrap()
        .unwrap();
}

#[test]
fn cancelled_shutdown_eof_can_be_drained_by_read() {
    let (mut stream, state, _, _) = test_stream([WriteAction::PendingOnce], None, None);
    stream.read_state = ReadState::RespLen;
    let mut cx = test_context();

    assert!(Pin::new(&mut stream).poll_shutdown(&mut cx).is_pending());
    assert_eq!(stream.shutdown_state, ShutdownState::WriteEof);
    assert_eq!(stream.write_count, 1);
    assert!(
        stream
            .pending_frame
            .as_ref()
            .is_some_and(|pending| pending.kind == PendingFrameKind::Eof)
    );

    let mut response = [0u8; 1];
    let mut read_buf = ReadBuf::new(&mut response);
    assert!(
        Pin::new(&mut stream)
            .poll_read(&mut cx, &mut read_buf)
            .is_pending()
    );
    assert!(stream.pending_frame.is_none());
    assert_eq!(stream.shutdown_state, ShutdownState::Flush);
    assert!(matches!(
        Pin::new(&mut stream).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(stream.write_count, 1);
    assert_eq!(
        decrypt_frames(&state.lock().unwrap().wire),
        vec![Vec::<u8>::new()]
    );
}

#[test]
fn chacha_frames_match_the_reference_implementation() {
    let (mut stream, ..) = test_stream([], None, None);
    stream.write_aead = VmessAead::new(VmessSecurity::Chacha20Poly1305, &[0x11; 16]).unwrap();
    let reference = ChaCha20Poly1305::new((&chacha_key(&[0x11; 16])).into());
    for (count, payload) in [&b"first"[..], b"second"].into_iter().enumerate() {
        stream
            .encode_frame(payload, PendingFrameKind::Data)
            .unwrap();
        let wire = &stream.tx_wire;
        assert_eq!(
            usize::from(u16::from_be_bytes([wire[0], wire[1]])),
            wire.len() - 2
        );
        let nonce = VmessStream::aead_nonce(count as u16, &stream.req_iv);
        assert_eq!(
            reference.decrypt((&nonce).into(), &wire[2..]).unwrap(),
            payload
        );
    }
}

#[tokio::test]
async fn aead_response_header_and_chacha_frames_decode() {
    let (client, mut server) = tokio::io::duplex(4096);
    let (mut stream, ..) = test_stream([], None, None);
    stream.inner = AnyStream::new(client);
    stream.read_aead = VmessAead::new(VmessSecurity::Chacha20Poly1305, &stream.resp_key).unwrap();
    stream.resp_header = 0x7a;
    stream.read_state = ReadState::RespLen;

    // The server side is sealed with RustCrypto, independent of ring.
    let header = [0x7a, 0, 0, 0];
    let len_key = kdf16(&stream.resp_key, &[b"AEAD Resp Header Len Key"]);
    let len_iv = kdf12(&stream.resp_iv, &[b"AEAD Resp Header Len IV"]);
    let mut wire = Aes128Gcm::new_from_slice(&len_key)
        .unwrap()
        .encrypt((&len_iv).into(), &(header.len() as u16).to_be_bytes()[..])
        .unwrap();
    let header_key = kdf16(&stream.resp_key, &[b"AEAD Resp Header Key"]);
    let header_iv = kdf12(&stream.resp_iv, &[b"AEAD Resp Header IV"]);
    wire.extend(
        Aes128Gcm::new_from_slice(&header_key)
            .unwrap()
            .encrypt((&header_iv).into(), &header[..])
            .unwrap(),
    );
    let body = ChaCha20Poly1305::new((&chacha_key(&stream.resp_key)).into());
    for (count, chunk) in [&b"pong"[..], b""].into_iter().enumerate() {
        let nonce = VmessStream::aead_nonce(count as u16, &stream.resp_iv);
        let ciphertext = body.encrypt((&nonce).into(), chunk).unwrap();
        wire.extend_from_slice(&(ciphertext.len() as u16).to_be_bytes());
        wire.extend_from_slice(&ciphertext);
    }
    server.write_all(&wire).await.unwrap();

    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, b"pong");
}

#[test]
fn aead_eof_and_read_errors_are_sticky() {
    let (mut eof_stream, _, _, _) = test_stream([], None, None);
    let aead = Aes128Gcm::new_from_slice(&eof_stream.resp_key).unwrap();
    let nonce = VmessStream::aead_nonce(0, &eof_stream.resp_iv);
    let ciphertext = aead.encrypt((&nonce).into(), &[][..]).unwrap();
    eof_stream.read_state = ReadState::ChunkBody {
        len: ciphertext.len(),
    };
    eof_stream.rx_wire = RxWireBuf::from_vec(ciphertext);
    let mut cx = test_context();
    let mut byte = [0u8; 1];
    let mut read_buf = ReadBuf::new(&mut byte);
    assert!(matches!(
        Pin::new(&mut eof_stream).poll_read(&mut cx, &mut read_buf),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(eof_stream.read_count, 1);
    eof_stream.write_poison = Some(StoredIoError {
        kind: io::ErrorKind::BrokenPipe,
        message: "later write failure".to_string(),
    });
    let mut read_buf = ReadBuf::new(&mut byte);
    assert!(matches!(
        Pin::new(&mut eof_stream).poll_read(&mut cx, &mut read_buf),
        Poll::Ready(Ok(()))
    ));

    let (mut failed, _, _, _) = test_stream([], None, None);
    failed.read_state = ReadState::ChunkBody { len: 16 };
    failed.rx_wire = RxWireBuf::from_vec(vec![0; 16]);
    let mut read_buf = ReadBuf::new(&mut byte);
    let Poll::Ready(Err(first)) = Pin::new(&mut failed).poll_read(&mut cx, &mut read_buf) else {
        panic!("expected AEAD authentication failure");
    };
    assert_eq!(failed.read_count, 0);
    let mut read_buf = ReadBuf::new(&mut byte);
    let Poll::Ready(Err(second)) = Pin::new(&mut failed).poll_read(&mut cx, &mut read_buf) else {
        panic!("expected sticky AEAD authentication failure");
    };
    assert_eq!(failed.read_count, 0);
    assert_eq!(first.kind(), second.kind());
    assert_eq!(first.to_string(), second.to_string());
}

#[test]
fn shutdown_drains_data_and_sends_eof_once() {
    let (mut stream, state, _, _) = test_stream(
        [WriteAction::Limit(4), WriteAction::PendingOnce],
        None,
        None,
    );
    let payload = b"pending data";
    let mut cx = test_context();

    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, payload),
        Poll::Ready(Ok(written)) if written == payload.len()
    ));
    assert!(Pin::new(&mut stream).poll_shutdown(&mut cx).is_pending());
    assert!(matches!(
        Pin::new(&mut stream).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        Pin::new(&mut stream).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(stream.write_count, 2);
    let state = state.lock().unwrap();
    assert_eq!(
        decrypt_frames(&state.wire),
        vec![payload.to_vec(), Vec::new()]
    );
    assert_eq!(state.flushes, 1);
    assert_eq!(state.shutdowns, 1);
}

#[test]
fn shutdown_resumes_a_partial_eof_frame_without_reencoding() {
    let (mut stream, state, _, _) = test_stream(
        [WriteAction::Limit(4), WriteAction::PendingOnce],
        None,
        None,
    );
    let mut cx = test_context();

    assert!(Pin::new(&mut stream).poll_shutdown(&mut cx).is_pending());
    assert_eq!(stream.write_count, 1);
    assert!(matches!(
        Pin::new(&mut stream).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        Pin::new(&mut stream).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(stream.write_count, 1);
    assert_eq!(
        decrypt_frames(&state.lock().unwrap().wire),
        vec![Vec::<u8>::new()]
    );
}

#[test]
fn shutdown_propagates_write_flush_and_shutdown_errors() {
    let mut cx = test_context();
    let (mut write_error, _, _, _) =
        test_stream([WriteAction::Error(io::ErrorKind::BrokenPipe)], None, None);
    let Poll::Ready(Err(error)) = Pin::new(&mut write_error).poll_shutdown(&mut cx) else {
        panic!("expected EOF write error");
    };
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);

    let (mut flush_error, _, _, _) = test_stream([], Some(io::ErrorKind::ConnectionReset), None);
    let Poll::Ready(Err(error)) = Pin::new(&mut flush_error).poll_shutdown(&mut cx) else {
        panic!("expected flush error");
    };
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);

    let (mut shutdown_error, _, _, _) = test_stream([], None, Some(io::ErrorKind::NotConnected));
    let Poll::Ready(Err(error)) = Pin::new(&mut shutdown_error).poll_shutdown(&mut cx) else {
        panic!("expected shutdown error");
    };
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
}

#[tokio::test]
async fn permanently_pending_write_is_abortable() {
    let (mut stream, _, write_polled, dropped) =
        test_stream([WriteAction::PendingForever], None, None);
    let task = tokio::spawn(async move {
        stream.write_all(b"accepted").await?;
        stream.flush().await
    });

    tokio::time::timeout(Duration::from_millis(250), write_polled.notified())
        .await
        .expect("write was not polled");
    task.abort();
    let error = tokio::time::timeout(Duration::from_millis(250), task)
        .await
        .expect("aborted write did not join")
        .expect_err("aborted write unexpectedly completed");
    assert!(error.is_cancelled());
    assert!(dropped.load(Ordering::SeqCst));
}

#[tokio::test]
async fn legacy_handshake_and_response_flow() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // A tiny transport forces both the request and response through
    // partial reads/writes instead of hiding state-machine bugs.
    let (client, mut server) = tokio::io::duplex(8);
    let uuid = [0x02u8, 0x33, 0xd1, 0x1c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let client_task = tokio::spawn(async move {
        let mut stream =
            dial_vmess_legacy_over_cmd(AnyStream::new(client), &uuid, "origin.test", 443, CMD_TCP)
                .await
                .unwrap();
        // Echo a payload and read the response.
        stream.write_all(b"ping").await.unwrap();
        let mut out = [0u8; 8];
        let n = stream.read(&mut out).await.unwrap();
        stream.shutdown().await.unwrap();
        (out[..n].to_vec(), n)
    });

    // 1. Read the 16-byte authentication ID and CFB-encrypted header/body.
    let mut auth_id = [0u8; 16];
    server.read_exact(&mut auth_id).await.unwrap();
    let mut enc = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        match tokio::time::timeout(
            std::time::Duration::from_millis(200),
            server.read(&mut chunk),
        )
        .await
        {
            Ok(Ok(n)) if n > 0 => enc.extend_from_slice(&chunk[..n]),
            _ => break,
        }
    }
    assert!(enc.len() >= 42, "header too short: {}", enc.len());

    // Recover the request key/iv from the decrypted header.
    let cmd_key = cmd_key(&uuid);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap();
    let mut header = None;
    for candidate in [
        ts.saturating_sub(2),
        ts.saturating_sub(1),
        ts,
        ts.saturating_add(1),
        ts.saturating_add(2),
    ] {
        if auth_id != legacy_auth_id(&uuid, candidate) {
            continue;
        }
        let mut h = Md5::new();
        for _ in 0..4 {
            h.update(candidate.to_be_bytes());
        }
        let iv: [u8; 16] = h.finalize().into();
        let mut try_header = enc.clone();
        Cfb128::new(&cmd_key, &iv).apply(&mut try_header, false);
        if try_header[0] == 1 && try_header.len() >= 42 {
            // Header layout: version(1)+iv(16)+key(16)+resp(1)+opt(1)
            // +sec(1)+reserved(1)+cmd(1)+port(2)+addr(1+1+11)
            // = 53 bytes, then padding, then the fnv1a checksum (4).
            let padding = (try_header[35] >> 4) as usize;
            let body_end = 53 + padding;
            if body_end + 4 <= try_header.len() {
                let stored =
                    u32::from_be_bytes(try_header[body_end..body_end + 4].try_into().unwrap());
                if stored == fnv1a32(&try_header[..body_end]) {
                    header = Some(try_header[..body_end + 4].to_vec());
                    break;
                }
            }
        }
    }
    let header = header.expect("failed to decrypt legacy header");
    assert_eq!(header[0], 1, "version");
    assert_eq!(header[34], OPT_S, "option");
    assert_eq!(header[35] & 0x0f, SEC_LEGACY, "security");
    assert_eq!(header[37], CMD_TCP, "command");
    assert_eq!(&header[38..40], &443u16.to_be_bytes());
    assert_eq!(header[40], ADDR_DOMAIN);
    assert_eq!(header[41], 11); // domain length
    assert_eq!(&header[42..42 + 11], b"origin.test");

    let mut request_body = enc[header.len()..].to_vec();
    let req_key: [u8; 16] = header[17..33].try_into().unwrap();
    let req_iv: [u8; 16] = header[1..17].try_into().unwrap();
    let mut request_cfb = Cfb128::new(&req_key, &req_iv);
    request_cfb.apply(&mut request_body, false);
    assert_eq!(u16::from_be_bytes(request_body[..2].try_into().unwrap()), 8);
    assert_eq!(
        u32::from_be_bytes(request_body[2..6].try_into().unwrap()),
        fnv1a32(b"ping")
    );
    assert_eq!(&request_body[6..10], b"ping");

    // 2. Write a response: CFB(resp_key=md5(req_key), resp_iv=md5(req_iv))
    //    with the 4B header then a checksummed standard-format chunk.
    let mut resp_key = Md5::new();
    resp_key.update(req_key);
    let resp_key: [u8; 16] = resp_key.finalize().into();
    let mut resp_iv = Md5::new();
    resp_iv.update(req_iv);
    let resp_iv: [u8; 16] = resp_iv.finalize().into();
    let mut resp_cfb = Cfb128::new(&resp_key, &resp_iv);
    let mut wire = Vec::new();
    let mut hdr = [header[33], 0x00, 0x00, 0x00]; // client's resp byte + reserved + cmd len 0
    resp_cfb.apply(&mut hdr, true);
    wire.extend_from_slice(&hdr);
    let mut body = Vec::new();
    body.extend_from_slice(&8u16.to_be_bytes());
    body.extend_from_slice(&fnv1a32(b"pong").to_be_bytes());
    body.extend_from_slice(b"pong");
    resp_cfb.apply(&mut body, true);
    wire.extend_from_slice(&body);
    for byte in wire {
        server.write_all(&[byte]).await.unwrap();
        tokio::task::yield_now().await;
    }

    let (out, n) = client_task.await.unwrap();
    assert_eq!(n, 4);
    assert_eq!(out, b"pong");

    let mut eof = [0u8; 6];
    server.read_exact(&mut eof).await.unwrap();
    request_cfb.apply(&mut eof, false);
    assert_eq!(u16::from_be_bytes(eof[..2].try_into().unwrap()), 4);
    assert_eq!(
        u32::from_be_bytes(eof[2..].try_into().unwrap()),
        fnv1a32(&[])
    );
}

async fn read_aead_request_command<R: tokio::io::AsyncRead + Unpin>(server: &mut R) -> u8 {
    let uuid = parse_uuid("0233d11c-15a4-47d3-ade3-48ffca0ce119").unwrap();
    let cmd_key = cmd_key(&uuid);
    let mut auth_id = [0u8; 16];
    server.read_exact(&mut auth_id).await.unwrap();

    let mut len_ct = [0u8; 18];
    server.read_exact(&mut len_ct).await.unwrap();
    let mut header_nonce = [0u8; 8];
    server.read_exact(&mut header_nonce).await.unwrap();
    let len_key = kdf16(
        &cmd_key,
        &[b"VMess Header AEAD Key_Length", &auth_id, &header_nonce],
    );
    let len_iv = kdf12(
        &cmd_key,
        &[b"VMess Header AEAD Nonce_Length", &auth_id, &header_nonce],
    );
    let len_aead = Aes128Gcm::new_from_slice(&len_key).unwrap();
    let len_pt = len_aead
        .decrypt(
            (&len_iv).into(),
            aes_gcm::aead::Payload {
                msg: len_ct.as_ref(),
                aad: &auth_id,
            },
        )
        .unwrap();
    let header_len = u16::from_be_bytes(len_pt[..2].try_into().unwrap()) as usize;

    let mut header_ct = vec![0u8; header_len + 16];
    server.read_exact(&mut header_ct).await.unwrap();
    let header_key = kdf16(
        &cmd_key,
        &[b"VMess Header AEAD Key", &auth_id, &header_nonce],
    );
    let header_iv = kdf12(
        &cmd_key,
        &[b"VMess Header AEAD Nonce", &auth_id, &header_nonce],
    );
    let header_aead = Aes128Gcm::new_from_slice(&header_key).unwrap();
    let header = header_aead
        .decrypt(
            (&header_iv).into(),
            aes_gcm::aead::Payload {
                msg: header_ct.as_ref(),
                aad: &auth_id,
            },
        )
        .unwrap();
    header[37]
}

#[tokio::test]
async fn pure_entrypoints_encode_distinct_commands() {
    let (tcp_client, mut tcp_server) = tokio::io::duplex(4096);
    let _tcp = dial_vmess_over(
        AnyStream::new(tcp_client),
        "0233d11c-15a4-47d3-ade3-48ffca0ce119",
        VmessSecurity::Aes128Gcm,
        "origin.test",
        443,
        false,
    )
    .await
    .unwrap();
    assert_eq!(read_aead_request_command(&mut tcp_server).await, CMD_TCP);

    let (udp_client, mut udp_server) = tokio::io::duplex(4096);
    let _udp = dial_vmess_udp_over(
        AnyStream::new(udp_client),
        "0233d11c-15a4-47d3-ade3-48ffca0ce119",
        VmessSecurity::Aes128Gcm,
        "origin.test",
        53,
        false,
    )
    .await
    .unwrap();
    assert_eq!(read_aead_request_command(&mut udp_server).await, CMD_UDP);
}

#[test]
fn parse_uuid_rejects_multibyte_utf8_without_panicking() {
    // 16 two-byte UTF-8 characters = 32 bytes, previously sliced mid-character and panicked.
    assert!(parse_uuid(&"é".repeat(16)).is_err());
    // 10 three-byte characters + 2 ASCII bytes = 32 bytes.
    assert!(parse_uuid(&format!("{}aa", "中".repeat(10))).is_err());
    assert!(parse_uuid("0233d11c-15a4-47d3-ade3-48ffca0ce11z").is_err());
}

#[test]
fn aead_rejects_unauthenticated_zero_and_short_chunk_lengths() {
    let mut cx = test_context();
    for bad_len in [0u16, 1, (TAG_LEN - 1) as u16, 0x4001] {
        let (mut stream, _, _, _) = test_stream([], None, None);
        stream.read_state = ReadState::ChunkLen;
        stream.rx_wire = RxWireBuf::from_vec(bad_len.to_be_bytes().to_vec());
        let mut out = [0u8; 8];
        let mut rb = ReadBuf::new(&mut out);
        let Poll::Ready(Err(error)) = Pin::new(&mut stream).poll_read(&mut cx, &mut rb) else {
            panic!("expected InvalidData for AEAD chunk length {bad_len}");
        };
        assert_eq!(
            error.kind(),
            io::ErrorKind::InvalidData,
            "bad length {bad_len}"
        );
    }
}

#[tokio::test]
async fn dial_flushes_request_header_for_aead_and_legacy() {
    for legacy in [false, true] {
        let state = Arc::new(Mutex::new(TestIoState {
            wire: Vec::new(),
            writes: VecDeque::new(),
            flush_error: None,
            shutdown_error: None,
            flush_gate: None,
            read_gate: None,
            flushes: 0,
            shutdowns: 0,
            reads: 0,
        }));
        let inner = TestIo {
            state: Arc::clone(&state),
            write_polled: Arc::new(Notify::new()),
            dropped: Arc::new(AtomicBool::new(false)),
        };
        let _stream = dial_vmess_over(
            AnyStream::new(inner),
            "0233d11c-15a4-47d3-ade3-48ffca0ce119",
            VmessSecurity::Aes128Gcm,
            "origin.example.test",
            443,
            legacy,
        )
        .await
        .unwrap();
        let recorded = state.lock().unwrap();
        assert!(!recorded.wire.is_empty(), "legacy={legacy}");
        assert_eq!(recorded.flushes, 1, "legacy={legacy} must flush on dial");
    }
}

#[tokio::test]
async fn read_drains_buffered_bytes_and_ignores_write_poison() {
    let mut cx = test_context();

    // 1. Buffered bytes are served before a sticky read_poison fires.
    let (mut buffered, _, _, _) = test_stream([], None, None);
    buffered.read_buf = b"buffered".to_vec();
    buffered.read_pos = 0;
    buffered.read_state = ReadState::ChunkLen;
    buffered.read_poison = Some(StoredIoError {
        kind: io::ErrorKind::InvalidData,
        message: "later read error".to_string(),
    });
    let mut first = [0u8; 4];
    let mut rb1 = ReadBuf::new(&mut first);
    assert!(matches!(
        Pin::new(&mut buffered).poll_read(&mut cx, &mut rb1),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb1.filled(), b"buff");
    let mut second = [0u8; 8];
    let mut rb2 = ReadBuf::new(&mut second);
    assert!(matches!(
        Pin::new(&mut buffered).poll_read(&mut cx, &mut rb2),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb2.filled(), b"ered");
    let mut third = [0u8; 8];
    let mut rb3 = ReadBuf::new(&mut third);
    let Poll::Ready(Err(error)) = Pin::new(&mut buffered).poll_read(&mut cx, &mut rb3) else {
        panic!("expected read_poison after buffered bytes drained");
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);

    // 2. Write-side errors do not poison reads of incoming AEAD frames.
    let (client, mut server) = tokio::io::duplex(4096);
    let (mut stream, ..) = test_stream([], None, None);
    stream.inner = AnyStream::new(client);
    stream.read_state = ReadState::ChunkLen;
    stream.write_poison = Some(StoredIoError {
        kind: io::ErrorKind::BrokenPipe,
        message: "write side closed".to_string(),
    });
    let aead = Aes128Gcm::new_from_slice(&stream.resp_key).unwrap();
    let nonce = VmessStream::aead_nonce(0, &stream.resp_iv);
    let ct = aead
        .encrypt((&nonce).into(), &b"still-readable"[..])
        .unwrap();
    let mut wire = (ct.len() as u16).to_be_bytes().to_vec();
    wire.extend_from_slice(&ct);
    let eof_nonce = VmessStream::aead_nonce(1, &stream.resp_iv);
    let eof_ct = aead.encrypt((&eof_nonce).into(), &[][..]).unwrap();
    wire.extend_from_slice(&(eof_ct.len() as u16).to_be_bytes());
    wire.extend_from_slice(&eof_ct);
    server.write_all(&wire).await.unwrap();

    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, b"still-readable");
}

#[test]
fn clearing_ready_wakers_invalidates_combined_waker_cache() {
    struct CountingWake(AtomicUsize);

    impl std::task::Wake for CountingWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let write_hits = Arc::new(CountingWake(AtomicUsize::new(0)));
    let write_waker = Waker::from(Arc::clone(&write_hits));
    let mut write_cx = TaskContext::from_waker(&write_waker);

    let (mut stream, _, _, _) = test_stream([], None, None);
    // Ready write registers write_waker, builds/uses cache on flush, then must clear cache.
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut write_cx, b"mock-data"),
        Poll::Ready(Ok(9))
    ));
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut write_cx),
        Poll::Ready(Ok(()))
    ));
    assert!(stream.write_waker.is_none());
    assert!(stream.combined_waker_cache.is_none());

    // Building a new combined waker must not wake the already-completed write waker.
    stream.combined_waker().wake_by_ref();
    assert_eq!(write_hits.0.load(Ordering::SeqCst), 0);
}

#[test]
fn legacy_stream_enforces_packet_mode_limit_clears_pending_write_plain_and_handles_zero_read() {
    let state = Arc::new(Mutex::new(TestIoState {
        wire: Vec::new(),
        writes: VecDeque::from([WriteAction::Limit(3), WriteAction::PendingOnce]),
        flush_error: None,
        shutdown_error: None,
        flush_gate: None,
        read_gate: None,
        flushes: 0,
        shutdowns: 0,
        reads: 0,
    }));
    let inner = TestIo {
        state: Arc::clone(&state),
        write_polled: Arc::new(Notify::new()),
        dropped: Arc::new(AtomicBool::new(false)),
    };
    let mut stream = VmessStreamLegacy {
        inner: AnyStream::new(inner),
        enc: Cfb128::new(&[0x11; 16], &[0x22; 16]),
        dec: Some(Cfb128::new(&[0x33; 16], &[0x44; 16])),
        resp_header: 0,
        packet_mode: true,
        state: LegacyReadState::RespHeader,
        rx_wire: RxWireBuf::new(),
        tx_wire: Vec::new(),
        tx_offset: 0,
        read_buf: Vec::new(),
        read_pos: 0,
        pending_frame: None,
        pending_write_plain: None,
        flushed_write_plain: None,
        write_poison: None,
        read_poison: None,
        shutdown_state: LegacyShutdownState::Open,
    };
    let mut cx = test_context();

    // Zero-length read returns Ready(Ok(())) without polling the inner transport.
    let mut empty = [];
    let mut empty_rb = ReadBuf::new(&mut empty);
    assert!(matches!(
        Pin::new(&mut stream).poll_read(&mut cx, &mut empty_rb),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(state.lock().unwrap().reads, 0);

    // Oversized UDP datagram is rejected with InvalidInput.
    let oversized = vec![0x5a; MAX_LEGACY_BODY_PLAINTEXT + 1];
    let Poll::Ready(Err(error)) = Pin::new(&mut stream).poll_write(&mut cx, &oversized) else {
        panic!("expected InvalidInput for oversized legacy UDP datagram");
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(stream.pending_frame.is_none());

    // Pending write drained by poll_flush clears pending_write_plain so a new write succeeds.
    assert!(
        Pin::new(&mut stream)
            .poll_write(&mut cx, b"first")
            .is_pending()
    );
    assert!(stream.pending_write_plain.is_some());
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert!(stream.pending_write_plain.is_none());
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, b"second"),
        Poll::Ready(Ok(6))
    ));
}

#[test]
fn legacy_pending_flush_retry_same_buffer_sends_only_once() {
    let state = Arc::new(Mutex::new(TestIoState {
        wire: Vec::new(),
        writes: VecDeque::from([WriteAction::Limit(3), WriteAction::PendingOnce]),
        flush_error: None,
        shutdown_error: None,
        flush_gate: None,
        read_gate: None,
        flushes: 0,
        shutdowns: 0,
        reads: 0,
    }));
    let inner = TestIo {
        state: Arc::clone(&state),
        write_polled: Arc::new(Notify::new()),
        dropped: Arc::new(AtomicBool::new(false)),
    };
    let mut stream = VmessStreamLegacy {
        inner: AnyStream::new(inner),
        enc: Cfb128::new(&[0x11; 16], &[0x22; 16]),
        dec: Some(Cfb128::new(&[0x33; 16], &[0x44; 16])),
        resp_header: 0,
        packet_mode: false,
        state: LegacyReadState::RespHeader,
        rx_wire: RxWireBuf::new(),
        tx_wire: Vec::new(),
        tx_offset: 0,
        read_buf: Vec::new(),
        read_pos: 0,
        pending_frame: None,
        pending_write_plain: None,
        flushed_write_plain: None,
        write_poison: None,
        read_poison: None,
        shutdown_state: LegacyShutdownState::Open,
    };
    let mut cx = test_context();

    assert!(
        Pin::new(&mut stream)
            .poll_write(&mut cx, b"mock-once")
            .is_pending()
    );
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    let wire_len_after_flush = state.lock().unwrap().wire.len();

    // Retrying poll_write with the same buffer acknowledges it without re-sending.
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, b"mock-once"),
        Poll::Ready(Ok(9))
    ));
    assert_eq!(state.lock().unwrap().wire.len(), wire_len_after_flush);

    // Subsequent distinct write still transmits normally.
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, b"next"),
        Poll::Ready(Ok(4))
    ));
    assert!(state.lock().unwrap().wire.len() > wire_len_after_flush);
}

#[test]
fn append_addr_strips_ipv6_brackets_and_rejects_empty_host() {
    let mut out = Vec::new();
    append_addr(&mut out, "[2001:db8::1]").unwrap();
    assert_eq!(out[0], ADDR_IPV6);
    assert_eq!(out.len(), 1 + 16);

    assert!(append_addr(&mut Vec::new(), "").is_err());
    assert!(append_addr(&mut Vec::new(), "[]").is_err());
}

fn encode_aead_server_frames(key: &[u8; 16], iv: &[u8; 16], chunks: &[&[u8]]) -> Vec<u8> {
    let aead = Aes128Gcm::new_from_slice(key).unwrap();
    let mut wire = Vec::new();
    for (count, chunk) in chunks.iter().enumerate() {
        let nonce = VmessStream::aead_nonce(count as u16, iv);
        let ct = aead.encrypt((&nonce).into(), *chunk).unwrap();
        wire.extend_from_slice(&(ct.len() as u16).to_be_bytes());
        wire.extend_from_slice(&ct);
    }
    wire
}

fn encode_legacy_server_frames(key: &[u8; 16], iv: &[u8; 16], chunks: &[&[u8]]) -> Vec<u8> {
    let mut cfb = Cfb128::new(key, iv);
    let mut wire = Vec::new();
    for chunk in chunks {
        let mut frame = Vec::with_capacity(6 + chunk.len());
        frame.extend_from_slice(&((4 + chunk.len()) as u16).to_be_bytes());
        frame.extend_from_slice(&fnv1a32(chunk).to_be_bytes());
        frame.extend_from_slice(chunk);
        cfb.apply(&mut frame, true);
        wire.extend_from_slice(&frame);
    }
    wire
}

#[tokio::test]
async fn tcp_rx_coalesces_multiple_aead_frames_into_single_32k_read() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // 1. Two full MAX_BODY_PLAINTEXT frames (32,770 wire bytes) fit in one
        //    read-ahead chunk and coalesce into a single 32 KiB poll_read.
        let (client, mut server) = tokio::io::duplex(128 * 1024);
        let (mut stream, ..) = test_stream([], None, None);
        stream.inner = AnyStream::new(client);
        stream.read_state = ReadState::ChunkLen;

        let f1 = vec![0x11u8; MAX_BODY_PLAINTEXT];
        let f2 = vec![0x22u8; MAX_BODY_PLAINTEXT];
        let f3 = vec![0x33u8; 256];
        let wire =
            encode_aead_server_frames(&stream.resp_key, &stream.resp_iv, &[&f1, &f2, &f3, &[]]);
        server.write_all(&wire).await.unwrap();

        let mut buf = vec![0u8; 32 * 1024];
        let n1 = stream.read(&mut buf).await.unwrap();
        assert_eq!(n1, MAX_BODY_PLAINTEXT * 2);
        assert_eq!(&buf[..MAX_BODY_PLAINTEXT], f1.as_slice());
        assert_eq!(&buf[MAX_BODY_PLAINTEXT..n1], f2.as_slice());

        let n2 = stream.read(&mut buf).await.unwrap();
        assert_eq!(n2, f3.len());
        assert_eq!(&buf[..n2], f3.as_slice());
        assert_eq!(stream.read(&mut buf).await.unwrap(), 0);

        // 2. Four 8 KiB frames plus a trailing 4 KiB frame fill the entire 32 KiB
        //    caller buffer on the first poll_read so relay_copy can scale to 32 KiB.
        let (client2, mut server2) = tokio::io::duplex(128 * 1024);
        let (mut stream2, ..) = test_stream([], None, None);
        stream2.inner = AnyStream::new(client2);
        stream2.read_state = ReadState::ChunkLen;

        let a = vec![0xa1u8; 8 * 1024];
        let b = vec![0xb2u8; 8 * 1024];
        let c = vec![0xc3u8; 8 * 1024];
        let d = vec![0xd4u8; 8 * 1024];
        let e = vec![0xe5u8; 4 * 1024];
        let wire2 = encode_aead_server_frames(
            &stream2.resp_key,
            &stream2.resp_iv,
            &[&a, &b, &c, &d, &e, &[]],
        );
        server2.write_all(&wire2).await.unwrap();

        let mut out = Vec::new();
        let first = stream2.read(&mut buf).await.unwrap();
        assert_eq!(first, 32 * 1024);
        out.extend_from_slice(&buf[..first]);
        stream2.read_to_end(&mut out).await.unwrap();
        let mut expected = Vec::new();
        for chunk in [&a, &b, &c, &d, &e] {
            expected.extend_from_slice(chunk);
        }
        assert_eq!(out, expected);
    })
    .await
    .expect("timed out");
}

#[tokio::test]
async fn udp_packet_mode_delivers_strictly_one_aead_frame_per_read_even_with_32k_buffer() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let (mut stream, ..) = test_stream([], None, None);
        stream.inner = AnyStream::new(client);
        stream.packet_mode = true;
        stream.read_state = ReadState::ChunkLen;

        let big = vec![0x77u8; 2048];
        let wire = encode_aead_server_frames(
            &stream.resp_key,
            &stream.resp_iv,
            &[b"datagram-one", b"datagram-two-longer", &big, b"tail"],
        );
        server.write_all(&wire).await.unwrap();

        let mut buf = vec![0u8; 32 * 1024];
        let n1 = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n1], b"datagram-one");
        let n2 = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n2], b"datagram-two-longer");

        // Undersized read directly from rx_wire fails without poisoning and
        // preserves the full datagram for a larger retry buffer.
        let mut small = [0u8; 512];
        let err = stream.read(&mut small).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let n3 = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n3], big.as_slice());

        let n4 = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n4], b"tail");
    })
    .await
    .expect("timed out");
}

#[test]
fn tcp_rx_coalescing_delivers_valid_frames_before_later_corrupt_frame() {
    let (mut stream, ..) = test_stream([], None, None);
    stream.read_state = ReadState::ChunkLen;

    let mut wire = encode_aead_server_frames(&stream.resp_key, &stream.resp_iv, &[b"valid-first"]);
    // Append a second frame with a valid length prefix but a corrupt tag.
    wire.extend_from_slice(&(20u16).to_be_bytes());
    wire.extend_from_slice(&[0xffu8; 20]);
    stream.rx_wire = RxWireBuf::from_vec(wire);

    let mut cx = test_context();
    let mut out = [0u8; 1024];
    let mut rb = ReadBuf::new(&mut out);
    assert!(matches!(
        Pin::new(&mut stream).poll_read(&mut cx, &mut rb),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb.filled(), b"valid-first");

    let mut rb2 = ReadBuf::new(&mut out);
    let Poll::Ready(Err(err)) = Pin::new(&mut stream).poll_read(&mut cx, &mut rb2) else {
        panic!("expected sticky error on follow-up read");
    };
    assert_eq!(err.kind(), io::ErrorKind::Other);
}

#[tokio::test]
async fn persistent_buffers_reuse_capacity_across_reads_and_writes() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // 1. AEAD TX buffer capacity and allocation address stay stable across writes.
        let (mut tx_stream, state, ..) = test_stream([], None, None);
        let payload = vec![0x4au8; MAX_BODY_PLAINTEXT];
        tx_stream.write_all(&payload).await.unwrap();
        tx_stream.flush().await.unwrap();
        let tx_ptr = tx_stream.tx_wire.as_ptr();
        let tx_cap = tx_stream.tx_wire.capacity();
        assert!(tx_cap >= MAX_BODY_PLAINTEXT + TAG_LEN + 2);
        for _ in 0..7 {
            tx_stream.write_all(&payload).await.unwrap();
            tx_stream.flush().await.unwrap();
            assert_eq!(tx_stream.tx_wire.as_ptr(), tx_ptr);
            assert_eq!(tx_stream.tx_wire.capacity(), tx_cap);
        }
        assert_eq!(decrypt_frames(&state.lock().unwrap().wire).len(), 8);

        // 2. AEAD RX wire buffer reuses capacity across multiple 32 KiB reads.
        let (client, mut server) = tokio::io::duplex(256 * 1024);
        let (mut rx_stream, ..) = test_stream([], None, None);
        rx_stream.inner = AnyStream::new(client);
        rx_stream.read_state = ReadState::ChunkLen;
        let frames: Vec<&[u8]> = std::iter::repeat_n(payload.as_slice(), 8)
            .chain(std::iter::once(&[][..]))
            .collect();
        let wire = encode_aead_server_frames(&rx_stream.resp_key, &rx_stream.resp_iv, &frames);
        server.write_all(&wire).await.unwrap();

        let mut buf = vec![0u8; 32 * 1024];
        let mut total = 0usize;
        let n = rx_stream.read(&mut buf).await.unwrap();
        assert_eq!(n, MAX_BODY_PLAINTEXT * 2);
        total += n;
        let rx_ptr = rx_stream.rx_wire.buf.as_ptr();
        let rx_cap = rx_stream.rx_wire.buf.capacity();
        assert!(rx_cap >= RX_READ_CHUNK);
        loop {
            let n = rx_stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            total += n;
            assert_eq!(rx_stream.rx_wire.buf.as_ptr(), rx_ptr);
            assert_eq!(rx_stream.rx_wire.buf.capacity(), rx_cap);
        }
        assert_eq!(total, MAX_BODY_PLAINTEXT * 8);

        // 3. Legacy stream reuses TX/RX buffers, coalesces TCP chunks, and
        //    preserves UDP single-datagram boundaries.
        let (lclient, mut lserver) = tokio::io::duplex(128 * 1024);
        let mut legacy = VmessStreamLegacy {
            inner: AnyStream::new(lclient),
            enc: Cfb128::new(&[0x11; 16], &[0x22; 16]),
            dec: Some(Cfb128::new(&[0x33; 16], &[0x44; 16])),
            resp_header: 0,
            packet_mode: false,
            state: LegacyReadState::ChunkLen,
            rx_wire: RxWireBuf::new(),
            tx_wire: Vec::new(),
            tx_offset: 0,
            read_buf: Vec::new(),
            read_pos: 0,
            pending_frame: None,
            pending_write_plain: None,
            flushed_write_plain: None,
            write_poison: None,
            read_poison: None,
            shutdown_state: LegacyShutdownState::Open,
        };
        let lwire = encode_legacy_server_frames(
            &[0x33; 16],
            &[0x44; 16],
            &[b"legacy-1|", b"legacy-2|", &[]],
        );
        lserver.write_all(&lwire).await.unwrap();
        let n = legacy.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"legacy-1|legacy-2|");
        assert_eq!(legacy.read(&mut buf).await.unwrap(), 0);

        legacy.write_all(&payload).await.unwrap();
        let ltx_ptr = legacy.tx_wire.as_ptr();
        let ltx_cap = legacy.tx_wire.capacity();
        legacy.write_all(&payload).await.unwrap();
        assert_eq!(legacy.tx_wire.as_ptr(), ltx_ptr);
        assert_eq!(legacy.tx_wire.capacity(), ltx_cap);
        assert!(legacy.pending_write_plain.is_none());

        // Legacy UDP packet_mode delivers one frame per poll_read.
        let (uclient, mut userver) = tokio::io::duplex(64 * 1024);
        let mut legacy_udp = VmessStreamLegacy {
            inner: AnyStream::new(uclient),
            enc: Cfb128::new(&[0x11; 16], &[0x22; 16]),
            dec: Some(Cfb128::new(&[0x33; 16], &[0x44; 16])),
            resp_header: 0,
            packet_mode: true,
            state: LegacyReadState::ChunkLen,
            rx_wire: RxWireBuf::new(),
            tx_wire: Vec::new(),
            tx_offset: 0,
            read_buf: Vec::new(),
            read_pos: 0,
            pending_frame: None,
            pending_write_plain: None,
            flushed_write_plain: None,
            write_poison: None,
            read_poison: None,
            shutdown_state: LegacyShutdownState::Open,
        };
        let uwire = encode_legacy_server_frames(&[0x33; 16], &[0x44; 16], &[b"d1", b"d2"]);
        userver.write_all(&uwire).await.unwrap();
        let n1 = legacy_udp.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n1], b"d1");
        let n2 = legacy_udp.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n2], b"d2");
    })
    .await
    .expect("timed out");
}

#[test]
fn ready_writes_do_not_allocate_combined_waker_or_spuriously_wake_parked_reader() {
    struct CountingWake(AtomicUsize);

    impl std::task::Wake for CountingWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let read_hits = Arc::new(CountingWake(AtomicUsize::new(0)));
    let read_waker = Waker::from(Arc::clone(&read_hits));
    let write_hits = Arc::new(CountingWake(AtomicUsize::new(0)));
    let write_waker = Waker::from(Arc::clone(&write_hits));
    let mut write_cx = TaskContext::from_waker(&write_waker);

    let (mut stream, ..) = test_stream([], None, None);
    stream.read_waker = Some(read_waker.clone());

    // Transitioning pending_frame None -> Some wakes the parked split reader once.
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut write_cx, b"chunk-0"),
        Poll::Ready(Ok(7))
    ));
    assert_eq!(read_hits.0.load(Ordering::SeqCst), 1);
    assert!(stream.combined_waker_cache.is_none());
    assert!(stream.write_waker.is_none());

    // Simulate the reader re-parking while the writer continues streaming
    // synchronously: no spurious wake_read and no CombinedIoWake allocation.
    stream.read_waker = Some(read_waker);
    for _ in 0..5 {
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut write_cx, b"stream-chunk"),
            Poll::Ready(Ok(12))
        ));
        assert_eq!(read_hits.0.load(Ordering::SeqCst), 1);
        assert!(stream.combined_waker_cache.is_none());
        assert!(stream.write_waker.is_none());
    }
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut write_cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(read_hits.0.load(Ordering::SeqCst), 1);
    assert!(stream.combined_waker_cache.is_none());
    assert!(stream.write_waker.is_none());
}

#[cfg(feature = "bench-internals")]
#[test]
fn bench_helpers_round_trip_both_ciphers() {
    let payload = vec![0xa5u8; 16 * 1024 - 16];
    for security in ["aes-128-gcm", "chacha20-ietf-poly1305"] {
        assert_eq!(
            bench::encode_frames(security, &payload, 8),
            (payload.len() + TAG_LEN + 2) * 8
        );
        let wire = bench::wire_frames(security, &payload, 8);
        assert_eq!(bench::decode_frames(security, wire), payload.len() * 8);
    }
}
