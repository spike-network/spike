use std::net::{Ipv4Addr, TcpListener};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct RunningSpike {
    child: Child,
    root: PathBuf,
    http_port: u16,
}

impl RunningSpike {
    async fn start() -> Self {
        let root = std::env::temp_dir().join(format!(
            "spike-reject-extensions-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(root.join("state")).unwrap();
        std::fs::create_dir_all(root.join("run")).unwrap();
        let profile = root.join("profile.conf");
        std::fs::write(
            &profile,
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
        .unwrap();
        let http_port = reserve_port();
        let socks_port = reserve_port();
        let api_port = reserve_port();
        let child = Command::new(env!("CARGO_BIN_EXE_spike"))
            .args(["run", "--file"])
            .arg(&profile)
            .args([
                "--listen",
                "127.0.0.1",
                "--http-port",
                &http_port.to_string(),
                "--socks-port",
                &socks_port.to_string(),
                "--api-port",
                &api_port.to_string(),
                "--state-dir",
            ])
            .arg(root.join("state"))
            .arg("--cache-dir")
            .arg(root.join("cache"))
            .arg("--runtime-dir")
            .arg(root.join("run"))
            .arg("--no-profile-watch")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut runtime = Self {
            child,
            root,
            http_port,
        };
        for _ in 0..200 {
            if TcpStream::connect((Ipv4Addr::LOCALHOST, http_port))
                .await
                .is_ok()
            {
                return runtime;
            }
            if let Some(status) = runtime.child.try_wait().unwrap() {
                panic!("Spike exited before reject listener startup: {status}");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("reject listener did not start");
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

impl Drop for RunningSpike {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn reserve_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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
