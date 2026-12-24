use super::*;
use crate::runtime::http_inspect::map_local::MapLocalRules;
use crate::runtime::http_inspect::rewrite::RewriteRules;
use crate::runtime::inbound::ConnectionActivity;
use crate::runtime::relay::tests::FlushGatedWriter;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

/// Duplex reader paired with a flush-gated writer, mirroring a TLS stream that
/// holds written response records until `flush()` is explicitly invoked.
struct FlushGatedStream<R> {
    read: R,
    write: FlushGatedWriter,
}

impl<R: AsyncRead + Unpin> AsyncRead for FlushGatedStream<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl<R: Unpin> AsyncWrite for FlushGatedStream<R> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.write).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

/// Yields data in fixed small chunks to exercise incremental terminator scanning
/// across read boundaries.
struct StepChunkReader {
    data: Vec<u8>,
    offset: usize,
    step: usize,
}

impl AsyncRead for StepChunkReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset >= self.data.len() {
            return Poll::Ready(Ok(()));
        }
        let end = (self.offset + self.step)
            .min(self.data.len())
            .min(self.offset + buf.remaining());
        buf.put_slice(&self.data[self.offset..end]);
        self.offset = end;
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn synthetic_and_error_responses_flush_buffered_writers() {
    let delivered = Arc::new(std::sync::Mutex::new(Vec::new()));
    let make_writer = || FlushGatedWriter {
        staged: Vec::new(),
        delivered: Arc::clone(&delivered),
    };
    let take_delivered = || {
        std::mem::take(
            &mut *delivered
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    };

    tokio::time::timeout(Duration::from_secs(2), async {
        let mut w = make_writer();
        write_empty_response(&mut w, 400, "Bad Request")
            .await
            .unwrap();
        assert!(take_delivered().starts_with(b"HTTP/1.1 400 Bad Request\r\n"));

        let mut w = make_writer();
        write_content_response(&mut w, "application/json", b"{}")
            .await
            .unwrap();
        assert!(take_delivered().ends_with(b"\r\n\r\n{}"));

        for show_page in [false, true] {
            let mut w = make_writer();
            write_error_response(
                &mut w,
                502,
                "Bad Gateway",
                show_page,
                "origin.example.test",
                "DIRECT",
                "mock dial failed",
            )
            .await
            .unwrap();
            assert!(take_delivered().starts_with(b"HTTP/1.1 502 Bad Gateway\r\n"));
        }

        // Map-local response flushes before returning.
        let (_fixture, base_ctx) = response_rewrite_context(false).await;
        let map_local_profile = crate::profile::parse_str(
            "[Map Local]\n^http://mapped\\.example\\.test/ok$ data-type=text data=\"mock-local\" status-code=200\n[Rule]\nFINAL,DIRECT\n",
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        let mut inspect = (*base_ctx.http_inspect).clone();
        inspect.set_map_local(
            MapLocalRules::from_profile(&map_local_profile, std::path::Path::new(".")).unwrap(),
        );
        let mut ctx = (*base_ctx).clone();
        ctx.http_inspect = Arc::new(inspect);

        let mut buffered = BufferedStream::new(
            FlushGatedStream {
                read: Cursor::new(Vec::<u8>::new()),
                write: make_writer(),
            },
            &[],
        );
        let headers = parse_request_headers(&["Host: mapped.example.test"]).unwrap();
        let matched = write_map_local_response(
            &ctx,
            &mut buffered,
            "GET",
            &headers,
            "http://mapped.example.test/ok",
            MapLocalRequestBody {
                original: RequestBodyKind::None,
                original_consumed: true,
                rewritten: None,
            },
        )
        .await
        .unwrap();
        assert!(matched);
        assert!(take_delivered().ends_with(b"\r\n\r\nmock-local"));

        // EarlyHttpResponse flushes in both handle_http and inspect_origin_http_requests.
        let rewrite_profile = crate::profile::parse_str(
            "[URL Rewrite]\n^https?://redirect\\.example\\.test/old$ https://redirect.example.test/new 302\n[Rule]\nFINAL,DIRECT\n",
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        let mut inspect = (*base_ctx.http_inspect).clone();
        inspect.rewrite = RewriteRules::from_profile(&rewrite_profile).unwrap();
        let mut ctx = (*base_ctx).clone();
        ctx.http_inspect = Arc::new(inspect);
        let engine = PolicyEngine::new(
            crate::runtime::policy::PolicyTable::from_profile(&rewrite_profile).unwrap(),
        );
        let conn_log = ConnectionLog::new(8);

        let stream = FlushGatedStream {
            read: Cursor::new(
                b"GET http://redirect.example.test/old HTTP/1.1\r\nHost: redirect.example.test\r\n\r\n"
                    .to_vec(),
            ),
            write: make_writer(),
        };
        handle_http(
            stream,
            "192.0.2.10:50000".parse().unwrap(),
            &[],
            ctx.clone(),
            Arc::clone(&engine),
            Arc::clone(&conn_log),
        )
        .await
        .unwrap();
        let plain_early = take_delivered();
        assert!(plain_early.starts_with(b"HTTP/1.1 302 Found\r\n"));
        assert!(
            String::from_utf8_lossy(&plain_early)
                .contains("Location: https://redirect.example.test/new\r\n")
        );

        let tls_inspect_stream = FlushGatedStream {
            read: Cursor::new(
                b"GET /old HTTP/1.1\r\nHost: redirect.example.test\r\n\r\n".to_vec(),
            ),
            write: make_writer(),
        };
        inspect_origin_http_requests(
            &ctx,
            &engine,
            tls_inspect_stream,
            "192.0.2.10:50001".parse().unwrap(),
            "redirect.example.test",
            443,
            true,
        )
        .await
        .unwrap();
        let mitm_early = take_delivered();
        assert!(mitm_early.starts_with(b"HTTP/1.1 302 Found\r\n"));
    })
    .await
    .expect("synthetic response flush tests timed out");
}

#[tokio::test]
async fn streaming_chunked_body_flushes_each_chunk_immediately() {
    let (mut producer, consumer) = tokio::io::duplex(4096);
    let delivered = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut writer = FlushGatedWriter {
        staged: Vec::new(),
        delivered: Arc::clone(&delivered),
    };
    let mut reader = BufferedStream::new(consumer, &[]);

    let forward =
        tokio::spawn(
            async move { forward_chunked_body_captured(&mut reader, &mut writer, None).await },
        );

    producer.write_all(b"5\r\nhello\r\n").await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let ready = delivered
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_slice()
                == b"5\r\nhello\r\n";
            if ready {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("first chunk was not flushed before the next chunk arrived");

    producer
        .write_all(b"5\r\nworld\r\n0\r\n\r\n")
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), forward)
        .await
        .expect("chunked forwarding should finish after terminal chunk")
        .unwrap()
        .unwrap();

    assert_eq!(
        delivered
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_slice(),
        b"5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n"
    );
}

#[tokio::test]
async fn buffered_stream_reads_headers_and_lines_incrementally_at_limit_boundary() {
    tokio::time::timeout(Duration::from_secs(2), async {
        // Header block of exact MAX_HTTP_HEADER_BYTES followed immediately by
        // 8 KiB of body in a single read must succeed without losing body bytes.
        let prefix = b"POST /upload HTTP/1.1\r\nHost: origin.example.test\r\nX-Pad: ";
        let suffix = b"\r\n\r\n";
        let pad_len = MAX_HTTP_HEADER_BYTES - prefix.len() - suffix.len();
        let mut wire = Vec::with_capacity(MAX_HTTP_HEADER_BYTES + 8192);
        wire.extend_from_slice(prefix);
        wire.resize(prefix.len() + pad_len, b'a');
        wire.extend_from_slice(suffix);
        assert_eq!(wire.len(), MAX_HTTP_HEADER_BYTES);
        let body = vec![b'B'; 8192];
        wire.extend_from_slice(&body);

        let mut stream = BufferedStream::new(Cursor::new(wire), &[]);
        let header = stream.read_header_block().await.unwrap().unwrap();
        assert_eq!(header.len(), MAX_HTTP_HEADER_BYTES);
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, body);

        // Header block of MAX_HTTP_HEADER_BYTES + 1 bytes is rejected.
        let mut oversized = Vec::with_capacity(MAX_HTTP_HEADER_BYTES + 1);
        oversized.extend_from_slice(prefix);
        oversized.resize(prefix.len() + pad_len + 1, b'a');
        oversized.extend_from_slice(suffix);
        assert_eq!(oversized.len(), MAX_HTTP_HEADER_BYTES + 1);
        let mut stream = BufferedStream::new(Cursor::new(oversized), &[]);
        let err = stream.read_header_block().await.unwrap_err().to_string();
        assert!(err.contains("HTTP headers too large"), "{err}");

        // Terminator split across tiny reads is found across scan_offset boundaries.
        let split_req = b"GET /split HTTP/1.1\r\nHost: split.example.test\r\n\r\nbody".to_vec();
        let mut stream = BufferedStream::new(
            StepChunkReader {
                data: split_req,
                offset: 0,
                step: 3,
            },
            &[],
        );
        let header = stream.read_header_block().await.unwrap().unwrap();
        assert_eq!(
            header,
            b"GET /split HTTP/1.1\r\nHost: split.example.test\r\n\r\n"
        );
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"body");

        // read_crlf_line accepts exact max_len with trailing body and split CRLF.
        let mut line_wire = vec![b'x'; 16];
        line_wire.extend_from_slice(b"\r\ntrailing-payload");
        let mut stream = BufferedStream::new(
            StepChunkReader {
                data: line_wire,
                offset: 0,
                step: 3,
            },
            &[],
        );
        let line = stream.read_crlf_line(16).await.unwrap();
        assert_eq!(line, vec![b'x'; 16]);
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"trailing-payload");

        let mut too_long = vec![b'x'; 17];
        too_long.extend_from_slice(b"\r\n");
        let mut stream = BufferedStream::new(Cursor::new(too_long), &[]);
        let err = stream.read_crlf_line(16).await.unwrap_err().to_string();
        assert!(err.contains("HTTP body line too large"), "{err}");
    })
    .await
    .expect("BufferedStream boundary tests timed out");
}

#[test]
fn parse_request_line_splits_strictly_on_ascii_space() {
    assert_eq!(
        parse_request_line("GET /resource HTTP/1.1").unwrap(),
        ("GET".into(), "/resource".into(), "HTTP/1.1".into())
    );
    assert_eq!(
        parse_request_line("CONNECT origin.example.test:443 HTTP/1.1").unwrap(),
        (
            "CONNECT".into(),
            "origin.example.test:443".into(),
            "HTTP/1.1".into()
        )
    );
    for invalid in [
        "GET\t/resource\tHTTP/1.1",
        "GET  /resource HTTP/1.1",
        "GET /resource  HTTP/1.1",
        " GET /resource HTTP/1.1",
        "GET /resource HTTP/1.1 ",
        "GET /resource\tbad HTTP/1.1",
        "GET /resource\u{00a0}bad HTTP/1.1",
        "GET /resource HTTP/1.1\t",
    ] {
        assert!(parse_request_line(invalid).is_err(), "accepted {invalid:?}");
    }
}

#[tokio::test]
async fn invalid_connect_authority_returns_400_bad_request() {
    let (_fixture, base_ctx) = response_rewrite_context(false).await;
    let profile = crate::profile::parse_str(
        "[Rule]\nFINAL,DIRECT\n",
        &crate::profile::ParseOptions::default(),
    )
    .unwrap();
    let engine =
        PolicyEngine::new(crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap());
    let conn_log = ConnectionLog::new(8);
    let delivered = Arc::new(std::sync::Mutex::new(Vec::new()));
    let stream = FlushGatedStream {
        read: Cursor::new(
            b"CONNECT bad/authority:443 HTTP/1.1\r\nHost: origin.example.test\r\n\r\n".to_vec(),
        ),
        write: FlushGatedWriter {
            staged: Vec::new(),
            delivered: Arc::clone(&delivered),
        },
    };
    let mut ctx = (*base_ctx).clone();
    ctx.activity = ConnectionActivity::channel().0;

    tokio::time::timeout(
        Duration::from_secs(2),
        handle_http(
            stream,
            "192.0.2.15:50000".parse().unwrap(),
            &[],
            ctx,
            engine,
            conn_log,
        ),
    )
    .await
    .expect("invalid CONNECT handler should not hang")
    .unwrap();

    let response = delivered
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    assert!(
        response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
        "{:?}",
        String::from_utf8_lossy(&response)
    );
}
