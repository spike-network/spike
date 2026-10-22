use super::*;
use std::io::Write;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn request(url: String) -> ScriptHttpRequest {
    ScriptHttpRequest {
        method: "GET".into(),
        url,
        headers: vec![],
        body: None,
        timeout: Duration::from_secs(5),
        policy: None,
        policy_descriptor: None,
        insecure: false,
        auto_redirect: true,
        binary_mode: false,
        full_header_mode: false,
    }
}

async fn round_trip(
    mut req: ScriptHttpRequest,
    body: Vec<u8>,
    encoding: &str,
) -> (ScriptHttpResponse, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    req.url = req.url.replace("mock-port", &port.to_string());
    let headers = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Encoding: {encoding}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        while !received.ends_with(b"\r\n\r\n") {
            assert!(received.len() < 16 * 1024);
            let byte = stream.read_u8().await.unwrap();
            received.push(byte);
        }
        stream.write_all(headers.as_bytes()).await.unwrap();
        stream.write_all(&body).await.unwrap();
        String::from_utf8(received).unwrap()
    });
    let profile = crate::profile::parse_str("[Rule]\nFINAL,DIRECT\n", &Default::default()).unwrap();
    let engine = Arc::new(PolicyEngine::new(
        crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap(),
    ));
    let response = execute(req, None, Some(&engine), None, None).await;
    (
        response,
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap(),
    )
}

#[test]
fn userinfo_is_decoded_and_removed_even_with_an_explicit_authorization() {
    let url =
        reqwest::Url::parse("https://mock%2Duser:mock%40pass@example.test/path?q=mock").unwrap();
    let (clean, auth) = prepare_url(&url, &[]).unwrap();
    assert_eq!(clean.as_str(), "https://example.test/path?q=mock");
    assert_eq!(
        auth.unwrap(),
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(b"mock-user:mock@pass")
        )
    );
    let (clean, auth) = prepare_url(
        &url,
        &[("aUtHoRiZaTiOn".into(), "Bearer mock-secret".into())],
    )
    .unwrap();
    assert!(clean.username().is_empty());
    assert!(clean.password().is_none());
    assert!(auth.is_none());
}

#[tokio::test]
async fn basic_auth_is_sent_on_the_wire_and_explicit_auth_wins() {
    for explicit in [false, true] {
        let mut req = request("http://mock%2Duser:mock%40pass@127.0.0.1:mock-port/path".into());
        let expected = if explicit {
            req.headers
                .push(("aUtHoRiZaTiOn".into(), "Bearer mock-secret".into()));
            "Bearer mock-secret".to_string()
        } else {
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(b"mock-user:mock@pass")
            )
        };
        let (response, wire) = round_trip(req, b"mock-body".to_vec(), "identity").await;
        assert!(response.error.is_none(), "{:?}", response.error);
        assert!(wire.starts_with("GET /path HTTP/1.1\r\n"));
        assert_eq!(
            wire.lines()
                .filter(|line| line.to_ascii_lowercase().starts_with("authorization:"))
                .collect::<Vec<_>>(),
            vec![format!("authorization: {expected}")]
        );
        assert!(!wire.contains("mock%"));
    }
}

#[tokio::test]
async fn compressed_responses_decode_or_return_callback_error_without_body() {
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(b"mock-body").unwrap();
    let gzip = gzip.finish().unwrap();
    let (response, _) = round_trip(
        request("http://127.0.0.1:mock-port/".into()),
        gzip.clone(),
        "gzip",
    )
    .await;
    assert!(response.error.is_none());
    assert_eq!(response.data, "mock-body");
    for binary in [false, true] {
        for (encoding, body) in [
            ("gzip", b"mock-invalid".to_vec()),
            ("gzip", gzip[..gzip.len() - 4].to_vec()),
            ("br", vec![0xff]),
            ("mock-unknown", b"mock-body".to_vec()),
        ] {
            let mut req = request("http://127.0.0.1:mock-port/".into());
            req.binary_mode = binary;
            let (response, _) = round_trip(req, body, encoding).await;
            assert_eq!(
                response.error.as_deref(),
                Some("$httpClient response content decoding failed")
            );
            assert!(response.data.is_null());
            assert_eq!(response.status, 0);
        }
    }
    let mut headers = hyper::HeaderMap::new();
    headers.insert(hyper::header::CONTENT_ENCODING, "gzip".parse().unwrap());
    assert!(decode_response_body(&headers, &gzip, 8).is_err());
}
