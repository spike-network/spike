use super::{MAX_MITM_H2_STREAMS, serve_mitm_h2_streams};
use bytes::Bytes;
use http::{Request, Response};
use std::time::Duration;
use tokio::io::duplex;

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
