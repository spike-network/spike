#[path = "../support/runtime.rs"]
mod runtime;

use runtime::{ReadyMode, RunningSpike as SharedRunningSpike, StderrMode};
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct RunningSpike {
    _inner: SharedRunningSpike,
    http_port: u16,
}

impl RunningSpike {
    async fn start() -> Self {
        let inner = SharedRunningSpike::builder("spike-reject-extensions")
            .profile(
                "[General]\n\
                 loglevel = error\n\
                 [Rule]\n\
                 DOMAIN,img.example.test,REJECT-IMG\n\
                 DOMAIN,dict.example.test,REJECT-DICT\n\
                 DOMAIN,array.example.test,REJECT-ARRAY\n\
                 DOMAIN,video.example.test,REJECT-VIDEO\n\
                 DOMAIN,novideo.example.test,REJECT-NOVIDEO\n\
                 FINAL,DIRECT\n",
            )
            .no_mixed_port()
            .http_port(None)
            .socks_port(None)
            .api_port(None)
            .no_profile_watch()
            .stderr_mode(StderrMode::Inherit)
            .ready_mode(ReadyMode::HttpTcp)
            .start_async()
            .await;
        let http_port = inner.http_addr().unwrap().port();
        Self {
            _inner: inner,
            http_port,
        }
    }

    async fn request(&self, request: &[u8]) -> Vec<u8> {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, self.http_port))
            .await
            .unwrap();
        stream.write_all(request).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut response))
            .await
            .expect("reject response timed out")
            .unwrap();
        response
    }
}

fn response_body(response: &[u8]) -> &[u8] {
    let offset = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("HTTP response has no header terminator");
    &response[offset + 4..]
}

#[tokio::test]
async fn compatibility_reject_policies_render_complete_http_responses() {
    let spike = RunningSpike::start().await;
    for (host, content_type, expected_body) in [
        ("img.example.test", "image/gif", None),
        (
            "dict.example.test",
            "application/json",
            Some(b"{}".as_slice()),
        ),
        (
            "array.example.test",
            "application/json",
            Some(b"[]".as_slice()),
        ),
        ("video.example.test", "video/mp4", Some(b"".as_slice())),
        ("novideo.example.test", "video/mp4", Some(b"".as_slice())),
    ] {
        let request = format!(
            "GET http://{host}/asset HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        );
        let response = spike.request(request.as_bytes()).await;
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"), "{host}");
        let head =
            String::from_utf8_lossy(&response[..response.len() - response_body(&response).len()]);
        assert!(
            head.to_ascii_lowercase()
                .contains(&format!("content-type: {content_type}")),
            "{host}: {head}"
        );
        let body = response_body(&response);
        if let Some(expected) = expected_body {
            assert_eq!(body, expected, "{host}");
        } else {
            assert!(body.starts_with(b"GIF89a"), "{host}");
        }
    }

    let response = spike
        .request(
            b"CONNECT dict.example.test:443 HTTP/1.1\r\nHost: dict.example.test:443\r\nConnection: close\r\n\r\n",
        )
        .await;
    assert!(response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
    assert!(response_body(&response).is_empty());
}
