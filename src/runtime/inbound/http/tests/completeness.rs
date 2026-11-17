use super::*;
use base64::Engine as _;
use http_body_util::Empty;
use hyper_util::rt::TokioIo;
use std::time::Duration;

#[tokio::test]
async fn h2_truncated_origin_responses_fail_the_capture_and_reset_the_stream() {
    for buffered in [false, true] {
        let (_fixture, ctx) = response_rewrite_context(false).await;
        let url = if buffered {
            "http://response.example.test/check"
        } else {
            "http://mock.example.test/check"
        };
        let id = ctx
            .http_capture
            .begin(crate::runtime::http_capture::HttpCaptureBegin {
                capture_session: None,
                connection_id: None,
                method: "GET".into(),
                url: url.into(),
                request_headers: vec![],
                policy: None,
                process: None,
                client: None,
                modified: false,
            })
            .await
            .unwrap();
        let (origin_io, mut origin_peer) = tokio::io::duplex(4096);
        let origin = tokio::spawn(async move {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(origin_peer.read_u8().await.unwrap());
            }
            origin_peer
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\nmock-cut",
                )
                .await
                .unwrap();
        });
        let (mut origin_sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(origin_io))
                .await
                .unwrap();
        let origin_driver = AbortOnDrop(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let response = origin_sender
            .send_request(http::Request::get(url).body(Empty::<Bytes>::new()).unwrap())
            .await
            .unwrap();
        let (client_io, server_io) = tokio::io::duplex(4096);
        let (outcome_tx, outcome_rx) = tokio::sync::oneshot::channel();
        let server_ctx = Arc::clone(&ctx);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.unwrap();
            let mut response = Some(response);
            let mut outcome_tx = Some(outcome_tx);
            serve_mitm_h2_streams(&mut connection, move |_, mut respond| {
                let response = response.take().unwrap();
                let outcome_tx = outcome_tx.take().unwrap();
                let ctx = Arc::clone(&server_ctx);
                async move {
                    let result = forward_mitm_h2_origin_response(
                        &ctx,
                        url,
                        "GET",
                        response,
                        &mut respond,
                        Some(id),
                    )
                    .await;
                    let _ = outcome_tx.send(result.map_err(|e| format!("{e:#}")));
                }
            })
            .await
            .unwrap();
        });
        let (mut sender, connection) = h2::client::handshake(client_io).await.unwrap();
        let driver = AbortOnDrop(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let (response, _) = sender
            .send_request(http::Request::get(url).body(()).unwrap(), true)
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            let error = match response.await {
                Err(error) => error,
                Ok(response) => {
                    let mut body = response.into_body();
                    loop {
                        match body.data().await {
                            Some(Ok(bytes)) => {
                                body.flow_control().release_capacity(bytes.len()).unwrap()
                            }
                            Some(Err(error)) => break error,
                            None => panic!("truncated response ended successfully"),
                        }
                    }
                }
            };
            assert!(error.is_reset(), "{error}");
            let error = outcome_rx.await.unwrap().unwrap_err();
            assert!(error.contains("origin response body incomplete"), "{error}");
        })
        .await
        .unwrap();
        let record = ctx.http_capture.record(id).await.unwrap();
        assert!(record.error.is_some());
        assert!(record.response_body_truncated);
        assert!(record.completed_unix_ms.is_some());
        if !buffered {
            assert_eq!(record.response_body_bytes, 8);
            assert_eq!(
                base64::engine::general_purpose::STANDARD
                    .decode(record.response_body_base64.unwrap())
                    .unwrap(),
                b"mock-cut"
            );
        }
        drop(sender);
        drop(driver);
        server.abort();
        let _ = server.await;
        origin.await.unwrap();
        drop(origin_driver);
    }
}
