use super::*;
use aes_gcm::{
    Aes128Gcm,
    aead::{Aead, KeyInit},
};
use std::sync::{Arc, Mutex};
use tokio::io::AsyncWriteExt;
use tokio::io::DuplexStream;

const PSK: &[u8] = b"mock-secret";
const EXPORTER: [u8; 32] = [0x31; 32];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn identity_v2_matches_documented_synthetic_vector() {
    let exporter = std::array::from_fn(|i| i as u8);
    let nonce = std::array::from_fn(|i| 0xa0 + i as u8);
    assert_eq!(
        hex(&identity(b"test-psk-2026", &exporter, &nonce).unwrap()),
        concat!(
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
            "444c534e49443032",
            "0494ed911b162dc772388b2de2a92fdd",
            "53c9a6fc01e213a447210cefa2537d51"
        )
    );
}

fn cipher(salt: &[u8]) -> Aes128Gcm {
    Aes128Gcm::new_from_slice(&crate::snell_kdf(PSK, salt).unwrap()).unwrap()
}
fn next(nonce: &mut [u8; 12]) -> [u8; 12] {
    let value = *nonce;
    crate::incr_nonce(nonce);
    value
}

async fn frame(
    reader: &mut (impl AsyncRead + Unpin),
    cipher: &Aes128Gcm,
    nonce: &mut [u8; 12],
) -> (Vec<u8>, usize) {
    let mut header = [0; 23];
    reader.read_exact(&mut header).await.unwrap();
    let header = cipher
        .decrypt((&next(nonce)).into(), header.as_ref())
        .unwrap();
    assert_eq!(&header[..3], &[4, 0, 0]);
    let padding = u16::from_be_bytes([header[3], header[4]]) as usize;
    let size = u16::from_be_bytes([header[5], header[6]]) as usize;
    if size == 0 {
        assert_eq!(padding, 0);
        return (vec![], 0);
    }
    let mut body = vec![0; padding + size + 16];
    reader.read_exact(&mut body).await.unwrap();
    let (pad, payload) = body.split_at_mut(padding);
    crate::v4_v5::swap_padding(pad, payload);
    (
        cipher
            .decrypt((&next(nonce)).into(), payload.as_ref())
            .unwrap(),
        padding,
    )
}

struct Peer {
    raw: DuplexStream,
    read: Aes128Gcm,
    write: Aes128Gcm,
    rn: [u8; 12],
    wn: [u8; 12],
    salt_sent: bool,
}
impl Peer {
    async fn accept(mut raw: DuplexStream) -> Self {
        let mut preface = [0; 56];
        raw.read_exact(&mut preface).await.unwrap();
        let nonce: [u8; 16] = preface[..16].try_into().unwrap();
        assert_eq!(preface, identity(PSK, &EXPORTER, &nonce).unwrap());
        Self {
            raw,
            read: cipher(&nonce),
            write: cipher(&[0x22; 16]),
            rn: [0; 12],
            wn: [0; 12],
            salt_sent: false,
        }
    }
    async fn read(&mut self) -> Vec<u8> {
        frame(&mut self.raw, &self.read, &mut self.rn).await.0
    }
    async fn send(&mut self, payload: &[u8]) {
        let mut header = [0; 7];
        header[0] = 4;
        header[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        let mut wire = vec![];
        if !self.salt_sent {
            wire.extend([0x22; 16]);
            self.salt_sent = true;
        }
        wire.extend(
            self.write
                .encrypt((&next(&mut self.wn)).into(), header.as_ref())
                .unwrap(),
        );
        if !payload.is_empty() {
            wire.extend(
                self.write
                    .encrypt((&next(&mut self.wn)).into(), payload)
                    .unwrap(),
            );
        }
        self.raw.write_all(&wire).await.unwrap();
    }
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<Vec<u8>>>>);
impl AsyncRead for Capture {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}
impl AsyncWrite for Capture {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.lock().unwrap().push(bytes.to_vec());
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn first_flight_is_one_write_without_duplicate_salt_and_plain_v4_stays_unchanged() {
    for reuse in [false, true] {
        let capture = Capture::default();
        let _conn = EchConn::connect(
            AnyStream::new(capture.clone()),
            PSK,
            &EXPORTER,
            "example.test",
            443,
            reuse,
        )
        .await
        .unwrap();
        let writes = capture.0.lock().unwrap().clone();
        assert_eq!(writes.len(), 1);
        let nonce: [u8; 16] = writes[0][..16].try_into().unwrap();
        assert_eq!(&writes[0][..56], &identity(PSK, &EXPORTER, &nonce).unwrap());
        let mut wire = &writes[0][56..];
        let (request, padding) = frame(&mut wire, &cipher(&nonce), &mut [0; 12]).await;
        assert_eq!(
            request,
            [
                vec![1, if reuse { 5 } else { 1 }, 0, 12],
                b"example.test".to_vec(),
                vec![1, 187]
            ]
            .concat()
        );
        assert!((1..=0x491 - request.len()).contains(&padding));
        assert!(wire.is_empty());
    }
    let capture = Capture::default();
    let _plain = crate::dial_snell_over(
        AnyStream::new(capture.clone()),
        "mock-secret",
        4,
        false,
        "example.test",
        443,
    )
    .await
    .unwrap();
    let writes = capture.0.lock().unwrap().clone();
    assert_eq!(writes.len(), 1);
    let mut wire = &writes[0][16..];
    let (request, padding) = frame(&mut wire, &cipher(&writes[0][..16]), &mut [0; 12]).await;
    assert_eq!(&request[..4], &[1, 1, 0, 12]);
    assert!((256..512).contains(&padding));
    assert!(wire.is_empty());
}

#[tokio::test]
async fn application_can_write_before_status_and_reuse_does_not_repeat_identity() {
    let (client, server) = tokio::io::duplex(8192);
    let task = tokio::spawn(async move {
        let mut peer = Peer::accept(server).await;
        assert_eq!(peer.read().await[1], 5);
        assert_eq!(peer.read().await, b"mock payload"); // no status sent yet
        peer.send(b"\0mock reply").await;
        assert!(peer.read().await.is_empty());
        peer.send(&[]).await;
        assert_eq!(peer.read().await[1], 5);
        peer.send(b"\0second reply").await;
        assert!(peer.read().await.is_empty());
        peer.send(&[]).await;
        // Hold open until the test has checked the idle input probe.
        std::future::pending::<()>().await;
    });
    let mut conn = EchConn::connect(
        AnyStream::new(client),
        PSK,
        &EXPORTER,
        "example.test",
        443,
        true,
    )
    .await
    .unwrap();
    conn.write_all(b"mock payload").await.unwrap();
    conn.flush().await.unwrap();
    let mut reply = [0; 10];
    conn.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"mock reply");
    conn.shutdown().await.unwrap();
    conn.finish_reuse().await.unwrap();
    conn.begin_reuse("other.example.test", 443).await.unwrap();
    let mut reply = [0; 12];
    conn.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"second reply");
    conn.shutdown().await.unwrap();
    conn.finish_reuse().await.unwrap();
    task.abort();
}

#[tokio::test]
async fn fragmented_rejection_is_visible_without_peer_supplied_message() {
    for response in [vec![2, 7, 4, b'm', b'o', b'c', b'k'], vec![1], vec![99]] {
        let (client, server) = tokio::io::duplex(8192);
        let task = tokio::spawn(async move {
            let mut peer = Peer::accept(server).await;
            peer.read().await;
            for byte in response {
                peer.send(&[byte]).await;
            }
        });
        let mut conn = EchConn::connect(
            AnyStream::new(client),
            PSK,
            &EXPORTER,
            "example.test",
            443,
            false,
        )
        .await
        .unwrap();
        let error = conn.read(&mut [0; 64]).await.unwrap_err();
        assert!(crate::is_reply_error(&error));
        assert!(!error.to_string().contains("mock"));
        assert!(conn.read(&mut [0; 1]).await.is_err());
        task.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn close_timeout_and_unread_payload_retire_the_physical_connection() {
    for extra in [false, true] {
        let (client, server) = tokio::io::duplex(8192);
        let task = tokio::spawn(async move {
            let mut peer = Peer::accept(server).await;
            peer.read().await;
            peer.send(if extra { b"\0unread" } else { b"\0" }).await;
            assert!(peer.read().await.is_empty());
            if extra {
                peer.send(&[]).await;
            }
            std::future::pending::<()>().await;
        });
        let mut conn = EchConn::connect(
            AnyStream::new(client),
            PSK,
            &EXPORTER,
            "example.test",
            443,
            true,
        )
        .await
        .unwrap();
        conn.shutdown().await.unwrap();
        assert!(conn.finish_reuse().await.is_err());
        task.abort();
    }
}

#[tokio::test]
async fn udp_associate_has_identity_and_physical_eof_is_not_a_reuse_zero() {
    let (client, server) = tokio::io::duplex(8192);
    let task = tokio::spawn(async move {
        let mut peer = Peer::accept(server).await;
        assert_eq!(peer.read().await, [1, 6, 0]);
        peer.send(&[0, 4, 192, 0, 2, 1, 0, 53, b'x']).await;
    });
    let mut conn = EchConn::udp(AnyStream::new(client), PSK, &EXPORTER)
        .await
        .unwrap();
    let mut packet = [0; 8];
    conn.read_exact(&mut packet).await.unwrap();
    assert_eq!(packet, [4, 192, 0, 2, 1, 0, 53, b'x']);
    assert_eq!(conn.read(&mut [0; 1]).await.unwrap(), 0);
    assert!(!conn.inner.ech_zero_received());
    task.await.unwrap();
}

#[tokio::test]
async fn malformed_truncated_and_trailing_close_input_cannot_be_reused() {
    for case in 0..3 {
        let (client, server) = tokio::io::duplex(8192);
        let task = tokio::spawn(async move {
            let mut peer = Peer::accept(server).await;
            peer.read().await;
            peer.send(b"\0").await;
            assert!(peer.read().await.is_empty());
            match case {
                0 => {
                    peer.send(&[]).await;
                    peer.raw.write_all(b"x").await.unwrap();
                }
                1 => peer.raw.write_all(&[0; 23]).await.unwrap(),
                2 => peer.raw.write_all(&[0; 5]).await.unwrap(),
                _ => unreachable!(),
            }
            if case != 2 {
                std::future::pending::<()>().await;
            }
        });
        let mut conn = EchConn::connect(
            AnyStream::new(client),
            PSK,
            &EXPORTER,
            "example.test",
            443,
            true,
        )
        .await
        .unwrap();
        conn.shutdown().await.unwrap();
        assert!(conn.finish_reuse().await.is_err());
        assert!(conn.begin_reuse("example.test", 443).await.is_err());
        task.abort();
    }
}

#[tokio::test]
async fn initial_padding_does_not_underflow_when_no_budget_remains() {
    for size in [0x491, 0x492] {
        let capture = Capture::default();
        let nonce = [7; 16];
        let preface = identity(PSK, &EXPORTER, &nonce).unwrap();
        let _conn = crate::v4_v5::SnellConn::new_ech(
            AnyStream::new(capture.clone()),
            PSK,
            nonce,
            preface,
            &vec![1; size],
            false,
        )
        .await
        .unwrap();
        let writes = capture.0.lock().unwrap().clone();
        let (payload, padding) = frame(&mut &writes[0][56..], &cipher(&nonce), &mut [0; 12]).await;
        assert_eq!(payload.len(), size);
        assert_eq!(padding, 0);
    }
}

#[tokio::test]
async fn backpressure_preserves_first_flight_payload_and_exactly_one_shutdown_zero() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let (client, server) = tokio::io::duplex(1);
        let server = tokio::spawn(async move {
            let mut peer = Peer::accept(server).await;
            peer.read().await;
            let mut total = 0;
            while total < 40000 {
                total += peer.read().await.len();
            }
            assert_eq!(total, 40000);
            assert!(peer.read().await.is_empty());
            peer.send(b"\0mock reply").await;
            peer.send(&[]).await;
            std::future::pending::<()>().await;
        });
        let mut conn = EchConn::connect(
            AnyStream::new(client),
            PSK,
            &EXPORTER,
            "example.test",
            443,
            true,
        )
        .await
        .unwrap();
        conn.write_all(&vec![0x55; 40000]).await.unwrap();
        conn.shutdown().await.unwrap();
        let mut payload = vec![];
        conn.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, b"mock reply");
        conn.finish_reuse().await.unwrap();
        server.abort();
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn server_response_after_client_shutdown_exceeding_two_seconds_succeeds() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client, server) = tokio::io::duplex(8192);
        let server_task = tokio::spawn(async move {
            let mut peer = Peer::accept(server).await;
            assert_eq!(peer.read().await[1], 5);
            assert_eq!(peer.read().await, b"mock request");
            assert!(peer.read().await.is_empty());
            tokio::time::sleep(Duration::from_secs(3)).await;
            peer.send(b"\0slow response").await;
            peer.send(&[]).await;
            std::future::pending::<()>().await;
        });
        let mut conn = EchConn::connect(
            AnyStream::new(client),
            PSK,
            &EXPORTER,
            "example.test",
            443,
            true,
        )
        .await
        .unwrap();
        conn.write_all(b"mock request").await.unwrap();
        conn.shutdown().await.unwrap();
        let mut payload = Vec::new();
        conn.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, b"slow response");
        assert!(conn.try_finish_reuse_now().unwrap().is_ok());
        server_task.abort();
    })
    .await
    .unwrap();
}

struct ScriptedWrite {
    writes_seen: usize,
    mode: ScriptedWriteMode,
}

enum ScriptedWriteMode {
    PendingAfterFirst,
    FailAfterFirst,
}

impl AsyncRead for ScriptedWrite {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for ScriptedWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writes_seen += 1;
        if self.writes_seen == 1 {
            return Poll::Ready(Ok(buf.len()));
        }
        match self.mode {
            ScriptedWriteMode::PendingAfterFirst => Poll::Pending,
            ScriptedWriteMode::FailAfterFirst => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mock write failure",
            ))),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn write_during_reuse_shutdown_returns_broken_pipe_without_panic() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let io = ScriptedWrite {
            writes_seen: 0,
            mode: ScriptedWriteMode::PendingAfterFirst,
        };
        let mut conn = EchConn::connect(
            AnyStream::new(io),
            PSK,
            &EXPORTER,
            "example.test",
            443,
            true,
        )
        .await
        .unwrap();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(Pin::new(&mut conn).poll_shutdown(&mut cx).is_pending());
        let err = match Pin::new(&mut conn).poll_write(&mut cx, b"late") {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected BrokenPipe during shutdown, got {other:?}"),
        };
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn failed_reuse_shutdown_does_not_falsely_succeed_on_retry() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let io = ScriptedWrite {
            writes_seen: 0,
            mode: ScriptedWriteMode::FailAfterFirst,
        };
        let mut conn = EchConn::connect(
            AnyStream::new(io),
            PSK,
            &EXPORTER,
            "example.test",
            443,
            true,
        )
        .await
        .unwrap();
        assert!(conn.shutdown().await.is_err());
        assert!(conn.shutdown().await.is_err());
        assert!(conn.try_finish_reuse_now().unwrap().is_err());
    })
    .await
    .unwrap();
}
