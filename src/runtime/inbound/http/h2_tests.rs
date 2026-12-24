use super::{MAX_MITM_H2_STREAMS, serve_mitm_h2_streams, unless_h2_client_gone};
use bytes::Bytes;
use http::{Request, Response};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::duplex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn malformed_headers_reset_only_the_affected_h2_stream() {
    let (mut client, server_io) = duplex(16 * 1024);
    let (accepted_tx, mut accepted_rx) = tokio::sync::mpsc::channel(4);
    let server = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        serve_mitm_h2_streams(&mut connection, move |request, mut respond| {
            let accepted_tx = accepted_tx.clone();
            async move {
                accepted_tx
                    .send(respond.stream_id().as_u32())
                    .await
                    .unwrap();
                assert_eq!(request.uri().host(), Some("example.test"));
                super::send_h2_response(&mut respond, 200, &[], b"mock-ok".to_vec())
                    .await
                    .unwrap();
            }
        })
        .await
        .unwrap();
    });
    async fn frame(io: &mut tokio::io::DuplexStream, kind: u8, flags: u8, id: u32, data: &[u8]) {
        let len = data.len() as u32;
        io.write_all(&len.to_be_bytes()[1..]).await.unwrap();
        io.write_all(&[kind, flags]).await.unwrap();
        io.write_all(&id.to_be_bytes()).await.unwrap();
        io.write_all(data).await.unwrap();
    }
    client
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    frame(&mut client, 4, 0, 0, &[]).await;
    // Static HPACK pseudo-headers and an unindexed authority require no shared table.
    let mut headers = vec![0x82, 0x87, 0x84, 0x01, 12];
    headers.extend_from_slice(b"example.test");
    frame(&mut client, 1, 5, 1, &headers).await;
    // A decodable request missing :method is a stream-level message error.
    let invalid = headers[1..].to_vec();
    frame(&mut client, 1, 5, 3, &invalid).await;
    frame(&mut client, 1, 5, 5, &headers).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut completed = std::collections::HashSet::new();
        let mut reset = false;
        while completed.len() != 2 || !reset {
            let mut head = [0; 9];
            client.read_exact(&mut head).await.unwrap();
            let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
            assert!(len <= 16 * 1024);
            let id = u32::from_be_bytes(head[5..9].try_into().unwrap());
            let mut data = vec![0; len];
            client.read_exact(&mut data).await.unwrap();
            assert_ne!(head[3], 7, "malformed stream sent GOAWAY");
            if head[3] == 3 {
                assert_eq!(id, 3);
                assert_eq!(data, u32::from(h2::Reason::PROTOCOL_ERROR).to_be_bytes());
                reset = true;
            }
            if head[3] == 0 && head[4] & 1 == 1 {
                assert_eq!(data, b"mock-ok");
                completed.insert(id);
            }
        }
        assert_eq!(completed, [1, 5].into_iter().collect());
        let mut accepted = vec![
            accepted_rx.recv().await.unwrap(),
            accepted_rx.recv().await.unwrap(),
        ];
        accepted.sort_unstable();
        assert_eq!(accepted, [1, 5]);
    })
    .await
    .unwrap();
    server.abort();
    let _ = server.await;
}

async fn send_body(send: &mut h2::SendStream<Bytes>, mut data: Bytes) {
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let capacity = std::future::poll_fn(|context| send.poll_capacity(context))
            .await
            .unwrap()
            .unwrap();
        if capacity == 0 {
            continue;
        }
        let chunk = data.split_to(capacity.min(data.len()));
        let end_stream = data.is_empty();
        send.send_data(chunk, end_stream).unwrap();
    }
}

#[tokio::test]
async fn saturated_stream_set_keeps_the_connection_driver_active() {
    let (client_io, server_io) = duplex(1024 * 1024);
    let server = tokio::spawn(async move {
        let mut connection = h2::server::Builder::new()
            .max_concurrent_streams(MAX_MITM_H2_STREAMS as u32)
            .handshake::<_, Bytes>(server_io)
            .await
            .unwrap();
        serve_mitm_h2_streams(&mut connection, |_request, mut respond| async move {
            let mut send = respond.send_response(Response::new(()), false).unwrap();
            send_body(&mut send, Bytes::from(vec![0; 128 * 1024])).await;
        })
        .await
        .unwrap();
    });

    let (mut sender, connection) = h2::client::handshake(client_io).await.unwrap();
    let client = tokio::spawn(async move { connection.await.unwrap() });
    let mut responses = Vec::with_capacity(MAX_MITM_H2_STREAMS);
    for index in 0..MAX_MITM_H2_STREAMS {
        sender = sender.ready().await.unwrap();
        let request = Request::builder()
            .uri(format!("https://example.test/{index}"))
            .body(())
            .unwrap();
        let (response, _) = sender.send_request(request, true).unwrap();
        responses.push(response.await.unwrap());
    }

    let drains = responses.into_iter().map(|response| async move {
        let mut body = response.into_body();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            body.flow_control().release_capacity(chunk.len()).unwrap();
        }
    });
    tokio::time::timeout(
        Duration::from_secs(2),
        futures_util::future::join_all(drains),
    )
    .await
    .expect("HTTP/2 connection stopped processing window updates at the stream limit");

    drop(sender);
    server.abort();
    client.abort();
}

#[tokio::test]
async fn aborted_request_bodies_return_their_connection_window() {
    let (client_io, server_io) = duplex(1024 * 1024);
    let server = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        serve_mitm_h2_streams(&mut connection, |request, mut respond| async move {
            let aborted = request.uri().path() == "/abort";
            let mut body = request.into_body();
            if aborted {
                // Read without releasing capacity until the client resets the
                // stream; the reset alone must return the connection window.
                while let Some(Ok(_)) = body.data().await {}
                return;
            }
            super::discard_h2_body(&mut body).await.unwrap();
            super::send_h2_response(&mut respond, 200, &[], b"mock-ok".to_vec())
                .await
                .unwrap();
        })
        .await
        .unwrap();
    });

    let (mut sender, connection) = h2::client::handshake(client_io).await.unwrap();
    let client = tokio::spawn(async move { connection.await.unwrap() });
    let request = |path: &str| {
        Request::builder()
            .method("POST")
            .uri(format!("https://example.test{path}"))
            .body(())
            .unwrap()
    };
    tokio::time::timeout(Duration::from_secs(2), async move {
        // Together the aborted bodies exceed the default 64 KiB connection window.
        for _ in 0..4 {
            sender = sender.ready().await.unwrap();
            let (response, mut send) = sender.send_request(request("/abort"), false).unwrap();
            let mut data = Bytes::from(vec![0; 40 * 1024]);
            while !data.is_empty() {
                send.reserve_capacity(data.len());
                let capacity = std::future::poll_fn(|context| send.poll_capacity(context))
                    .await
                    .unwrap()
                    .unwrap();
                let chunk = data.split_to(capacity.min(data.len()));
                send.send_data(chunk, false).unwrap();
            }
            send.send_reset(h2::Reason::CANCEL);
            drop(response);
        }
        sender = sender.ready().await.unwrap();
        let (response, mut send) = sender.send_request(request("/final"), false).unwrap();
        send_body(&mut send, Bytes::from(vec![0; 40 * 1024])).await;
        assert_eq!(response.await.unwrap().status(), 200);
    })
    .await
    .expect("aborted HTTP/2 streams kept their connection window");

    server.abort();
    client.abort();
}

#[derive(Clone, Copy)]
enum ClientAction {
    Wait,
    Reset,
    Disconnect,
}

/// Runs one request's server work while the client does `action`. The work
/// finishes only when released, so only the client leaving can stop it early.
async fn h2_work_outcome(action: ClientAction) -> Result<&'static str, String> {
    let (client_io, server_io) = duplex(16 * 1024);
    let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel();
    let (outcome_tx, mut outcome_rx) = tokio::sync::mpsc::unbounded_channel();
    let release = Arc::new(tokio::sync::Notify::new());
    let server_release = Arc::clone(&release);
    let server = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        serve_mitm_h2_streams(&mut connection, move |_, mut respond| {
            let (started_tx, outcome_tx) = (started_tx.clone(), outcome_tx.clone());
            let release = Arc::clone(&server_release);
            async move {
                let outcome = unless_h2_client_gone(&mut respond, async {
                    started_tx.send(()).unwrap();
                    release.notified().await;
                    "mock-done"
                })
                .await;
                if outcome.is_ok() {
                    super::send_h2_response(&mut respond, 200, &[], Vec::new())
                        .await
                        .unwrap();
                }
                outcome_tx.send(outcome).unwrap();
            }
        })
        .await
        .unwrap();
    });
    let (mut sender, connection) = h2::client::handshake(client_io).await.unwrap();
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::get("https://example.test/mock-slow")
        .body(())
        .unwrap();
    let (response, mut stream) = sender.send_request(request, true).unwrap();
    started_rx.recv().await.unwrap();
    match action {
        ClientAction::Wait => {
            release.notify_one();
            assert_eq!(response.await.unwrap().status(), 200);
        }
        ClientAction::Reset => stream.send_reset(h2::Reason::CANCEL),
        ClientAction::Disconnect => driver.abort(),
    }
    let outcome = tokio::time::timeout(Duration::from_secs(2), outcome_rx.recv())
        .await
        .expect("the server work finishes or stops")
        .unwrap();
    driver.abort();
    drop(sender);
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("the server ends with the client connection")
        .unwrap();
    outcome
}

#[tokio::test]
async fn h2_work_stops_once_the_client_resets_or_disconnects() {
    // A request body already ended by the client does not count as the client leaving.
    assert_eq!(h2_work_outcome(ClientAction::Wait).await, Ok("mock-done"));
    let reset = h2_work_outcome(ClientAction::Reset).await.unwrap_err();
    assert!(reset.contains("HTTP/2 stream reset (CANCEL)"), "{reset}");
    let closed = h2_work_outcome(ClientAction::Disconnect).await.unwrap_err();
    assert!(closed.contains("connection closed"), "{closed}");
}
