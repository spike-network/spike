use super::*;

type H3Server = h3::server::Connection<h3_quinn::Connection, Bytes>;

/// The server finishes each handshake, closes the first connection at once
/// and answers on the second one, which it returns open with the question.
async fn close_first_then_answer(
    endpoint: quinn::Endpoint,
    alpn: &'static [u8],
) -> (String, quinn::Connection, Option<H3Server>) {
    let first = endpoint
        .accept()
        .await
        .expect("first client")
        .await
        .unwrap();
    first.close(quinn::VarInt::from_u32(0), b"mock close");
    let second = endpoint
        .accept()
        .await
        .expect("second client")
        .await
        .unwrap();
    if alpn == b"doq" {
        let (mut send, mut receive) = second.accept_bi().await.unwrap();
        let length = receive.read_u16().await.unwrap() as usize;
        let mut query = vec![0; length];
        receive.read_exact(&mut query).await.unwrap();
        let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 70));
        send.write_all(&(response.len() as u16).to_be_bytes())
            .await
            .unwrap();
        send.write_all(&response).await.unwrap();
        send.finish().unwrap();
        let _ = send.stopped().await;
        return (parse_dns_question(&query).unwrap().name, second, None);
    }
    let mut h3 = h3::server::Connection::new(h3_quinn::Connection::new(second.clone()))
        .await
        .unwrap();
    let request = h3.accept().await.unwrap().expect("missing DoH3 request");
    let (_request, mut stream) = request.resolve_request().await.unwrap();
    let mut query = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
        while chunk.has_remaining() {
            let bytes = chunk.chunk();
            query.extend_from_slice(bytes);
            let length = bytes.len();
            chunk.advance(length);
        }
    }
    let response = a_response(&query, Ipv4Addr::new(203, 0, 113, 70));
    stream
        .send_response(
            http::Response::builder()
                .status(http::StatusCode::OK)
                .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    stream.send_data(Bytes::from(response)).await.unwrap();
    stream.finish().await.unwrap();
    (parse_dns_question(&query).unwrap().name, second, Some(h3))
}

/// A connection that closes right after its handshake fails the query at
/// once and a new connection answers it, well before the idle timeout.
#[tokio::test]
async fn quic_dns_connection_closed_after_handshake_redials_at_once() {
    for (host, alpn) in [
        ("mock-doq-closed.example.test", b"doq" as &'static [u8]),
        ("mock-doh3-closed.example.test", b"h3"),
    ] {
        let endpoint = encrypted_quic_test_endpoint(host, alpn);
        let port = endpoint.local_addr().unwrap().port();
        let server = tokio::spawn(close_first_then_answer(endpoint, alpn));
        let upstream = if alpn == b"doq" {
            EncryptedUpstream::Doq {
                host: host.into(),
                port,
            }
        } else {
            EncryptedUpstream::Doh3 {
                url: format!("h3://{host}:{port}/dns-query"),
            }
        };
        let resolver = DnsResolver::new(DnsConfig {
            encrypted: vec![upstream.clone()],
            skip_cert_verify: true,
            read_etc_hosts: false,
            static_hosts: HashMap::from([(host.into(), vec![Ipv4Addr::LOCALHOST.into()])]),
            ..Default::default()
        });
        let started = Instant::now();
        let query = build_query("closed.example.test", 1).unwrap();
        let answer = tokio::time::timeout(
            Duration::from_secs(5),
            resolver.exchange_validated(&upstream, &query, 1),
        )
        .await
        .expect("query waited for a closed connection")
        .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 70])]);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{host} took {:?}",
            started.elapsed()
        );
        let (name, _connection, _h3) = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(name, "closed.example.test");
    }
}
