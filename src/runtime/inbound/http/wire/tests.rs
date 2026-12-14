use super::*;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::Duration;

#[derive(Default)]
struct SinkState {
    staged: Vec<u8>,
    delivered: Vec<u8>,
    write_sizes: Vec<usize>,
    vectored_write_calls: usize,
    flush_calls: usize,
}

struct CountingChunkSink {
    vectored: bool,
    max_bytes: Option<usize>,
    state: Arc<Mutex<SinkState>>,
}

fn new_sink(
    vectored: bool,
    max_bytes: Option<usize>,
) -> (CountingChunkSink, Arc<Mutex<SinkState>>) {
    let state = Arc::new(Mutex::new(SinkState::default()));
    let sink = CountingChunkSink {
        vectored,
        max_bytes,
        state: Arc::clone(&state),
    };
    (sink, state)
}

impl AsyncWrite for CountingChunkSink {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut s = self.state.lock().unwrap();
        let n = self.max_bytes.unwrap_or(buf.len()).min(buf.len());
        s.write_sizes.push(n);
        s.staged.extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut s = self.state.lock().unwrap();
        s.vectored_write_calls += 1;
        let (mut rem, mut written) = (self.max_bytes.unwrap_or(usize::MAX), 0);
        for slice in bufs {
            let take = slice.len().min(rem);
            s.staged.extend_from_slice(&slice[..take]);
            written += take;
            rem -= take;
            if rem == 0 {
                break;
            }
        }
        Poll::Ready(Ok(written))
    }

    fn is_write_vectored(&self) -> bool {
        self.vectored
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut s = self.state.lock().unwrap();
        s.flush_calls += 1;
        let staged = std::mem::take(&mut s.staged);
        s.delivered.extend_from_slice(&staged);
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

struct SplitChunkReader {
    data: Vec<u8>,
    offset: usize,
    step: usize,
}

impl AsyncRead for SplitChunkReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let end = (self.offset + self.step)
            .min(self.data.len())
            .min(self.offset + buf.remaining());
        buf.put_slice(&self.data[self.offset..end]);
        self.offset = end;
        Poll::Ready(Ok(()))
    }
}

#[test]
fn format_chunk_header_matches_exact_hex_wire_format() {
    let mut buf = [0_u8; CHUNK_HEADER_MAX_LEN];
    for (value, expected) in [
        (0usize, b"0\r\n".as_slice()),
        (1, b"1\r\n"),
        (15, b"f\r\n"),
        (16, b"10\r\n"),
        (255, b"ff\r\n"),
        (4096, b"1000\r\n"),
        (65536, b"10000\r\n"),
    ] {
        assert_eq!(format_chunk_header(value, &mut buf), expected);
    }
    assert_eq!(
        format_chunk_header(usize::MAX, &mut buf),
        format!("{:x}\r\n", usize::MAX).as_bytes()
    );
}

#[tokio::test]
async fn forward_chunked_body_writes_each_chunk_in_single_call() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (chunk_b, chunk_c) = (vec![b'B'; 4096], vec![b'C'; 8192]);
        let mut wire = Vec::new();
        for part in [b"hello".as_slice(), &chunk_b, &chunk_c] {
            wire.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
            wire.extend_from_slice(part);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\nX-Digest: ok\r\n\r\n");

        for vectored in [true, false] {
            let src = SplitChunkReader {
                data: wire.clone(),
                offset: 0,
                step: 3,
            };
            let mut reader = BufferedStream::new(src, &[]);
            let (mut sink, state) = new_sink(vectored, None);
            let trailers = forward_chunked_body_captured(&mut reader, &mut sink, None)
                .await
                .unwrap();
            assert_eq!(
                (
                    trailers.len(),
                    trailers[0].name.as_str(),
                    trailers[0].value.as_str()
                ),
                (1, "X-Digest", "ok")
            );
            let s = state.lock().unwrap();
            assert!(s.staged.is_empty() && s.flush_calls >= 1);
            assert_eq!(s.delivered, wire);
            assert_eq!(
                (s.vectored_write_calls, s.write_sizes.len()),
                if vectored { (3, 1) } else { (0, 4) }
            );
        }
    })
    .await
    .expect("single-write chunked forwarding test timed out");
}

#[tokio::test]
async fn resume_chunked_body_coalesces_prefix_and_streams_large_chunks() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (prefix_small, prefix_large, next_chunk) =
            (vec![b'P'; 512], vec![b'L'; 5000], vec![b'N'; 20 * 1024]);
        for prefix in [&prefix_small, &prefix_large] {
            for vectored in [true, false] {
                let mut tail = next_chunk.clone();
                tail.extend_from_slice(b"\r\n5\r\ntrail\r\n0\r\n\r\n");
                let mut expected = format!("{:x}\r\n", prefix.len()).into_bytes();
                let hdr_len = expected.len();
                expected.extend_from_slice(prefix);
                expected.extend_from_slice(format!("\r\n{:x}\r\n", next_chunk.len()).as_bytes());
                expected.extend_from_slice(&tail);

                let mut reader = BufferedStream::new(Cursor::new(tail), &[]);
                let (mut sink, state) = new_sink(vectored, None);
                let trailers = resume_chunked_body_captured(
                    &mut reader,
                    &mut sink,
                    prefix,
                    next_chunk.len() as u64,
                    None,
                )
                .await
                .unwrap();
                assert!(trailers.is_empty());
                let s = state.lock().unwrap();
                assert!(s.staged.is_empty() && s.flush_calls >= 1);
                assert_eq!(s.delivered, expected);
                if vectored {
                    assert_eq!((s.vectored_write_calls, s.write_sizes.len()), (4, 1));
                } else {
                    assert_eq!(s.vectored_write_calls, 0);
                    let sizes: &[usize] = if prefix.len() <= SMALL_CHUNK_COALESCE_LIMIT {
                        &[hdr_len + prefix.len() + 2, 16390, 4098, 10, 5]
                    } else {
                        &[hdr_len, prefix.len(), 2, 16390, 4098, 10, 5]
                    };
                    assert_eq!(s.write_sizes, sizes);
                }
            }
        }
        let (mut sink, state) = new_sink(false, None);
        let slices = [b"ab".as_slice(), b"cd", &prefix_large, b"ef", b"gh"];
        write_coalesced_slices(&mut sink, &slices).await.unwrap();
        let s = state.lock().unwrap();
        assert_eq!(s.write_sizes, [4, prefix_large.len(), 4]);
        assert_eq!(s.staged, slices.concat());
    })
    .await
    .expect("resume chunked body test timed out");
}

#[tokio::test]
async fn vectored_partial_writes_and_streaming_flushes_stay_exact() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let partial_wire = b"5\r\nhello\r\n10\r\n0123456789abcdef\r\n0\r\n\r\n".to_vec();
        let mut reader = BufferedStream::new(Cursor::new(partial_wire.clone()), &[]);
        let (mut sink, state) = new_sink(true, Some(3));
        forward_chunked_body_captured(&mut reader, &mut sink, None)
            .await
            .unwrap();
        {
            let s = state.lock().unwrap();
            assert!(s.staged.is_empty() && s.vectored_write_calls > 2);
            assert_eq!(s.delivered, partial_wire);
        }

        let (mut producer, consumer) = tokio::io::duplex(4096);
        let (mut sink, state) = new_sink(false, None);
        let mut reader = BufferedStream::new(consumer, &[]);
        let forward = tokio::spawn(async move {
            forward_chunked_body_captured(&mut reader, &mut sink, None).await
        });
        producer.write_all(b"5\r\nhello\r\n").await.unwrap();
        loop {
            {
                let s = state.lock().unwrap();
                if s.delivered == b"5\r\nhello\r\n" {
                    assert_eq!((s.write_sizes.len(), s.flush_calls), (1, 1));
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        producer
            .write_all(b"6\r\nworld!\r\n0\r\n\r\n")
            .await
            .unwrap();
        forward.await.unwrap().unwrap();
        let s = state.lock().unwrap();
        assert!(s.staged.is_empty() && s.flush_calls >= 2);
        assert_eq!(s.delivered, b"5\r\nhello\r\n6\r\nworld!\r\n0\r\n\r\n");
        assert_eq!(s.write_sizes.len(), 3);
    })
    .await
    .expect("partial write and streaming flush test timed out");
}

#[test]
fn find_header_end_and_accepts_request_head_edge_cases() {
    assert_eq!(find_header_end(b""), None);
    assert_eq!(find_header_end(b"\r\n\r"), None);
    assert_eq!(find_header_end(b"\r\n\r\n"), Some(4));
    assert_eq!(find_header_end(b"a\r\n\r\nb\r\n\r\n"), Some(5));
    assert_eq!(find_header_end(b"GET / HTTP/1.1\r\nHost: a\r\n\r"), None);

    assert!(!accepts_request_head(b""));
    assert!(!accepts_request_head(b"\r\n\r"));
    assert!(!accepts_request_head(b"\r\n\r\n"));
    assert!(!accepts_request_head(
        b"GET / HTTP/1.1\r\nHost: example.test\r\n\r"
    ));
    assert!(accepts_request_head(
        b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\nextra\r\n\r\n"
    ));
    assert!(!accepts_request_head(
        b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n"
    ));
}
