//! End-to-end coverage for HTTP Upgrade through the explicit proxy listener.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const BASIC_AUTH: &str = "bW9jay11c2VyOm1vY2stcGFzcw==";

struct RunningSpike {
    child: Child,
    profile: PathBuf,
    address: SocketAddr,
}

impl RunningSpike {
    async fn start() -> Self {
        let port = reserve_tcp_port();
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let profile = std::env::temp_dir().join(format!(
            "spike-http-upgrade-{}-{}.conf",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(
            &profile,
            "[General]\nloglevel = error\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let child = spike_command()
            .args([
                "run",
                "--file",
                profile.to_str().unwrap(),
                "--listen",
                "127.0.0.1",
                "--http-port",
                &port.to_string(),
                "--proxy-auth",
                "mock-user:mock-pass",
                "--no-profile-watch",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut process = Self {
            child,
            profile,
            address,
        };
        for _ in 0..200 {
            if TcpStream::connect(address).await.is_ok() {
                return process;
            }
            if let Some(status) = process.child.try_wait().unwrap() {
                panic!("Spike exited before HTTP listener startup: {status}");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("Spike HTTP listener on {address} did not become ready");
    }
}

impl Drop for RunningSpike {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

fn reserve_tcp_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn read_header(stream: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < 64 * 1024, "HTTP headers exceeded test bound");
        let mut byte = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut byte))
            .await
            .expect("HTTP header read timed out")
            .unwrap();
        bytes.push(byte[0]);
    }
    bytes
}

fn upgrade_request(origin_port: u16, path: &str, authenticated: bool) -> String {
    let authorization = if authenticated {
        format!("Proxy-Authorization: Basic {BASIC_AUTH}\r\n")
    } else {
        String::new()
    };
    format!(
        "GET ws://127.0.0.1:{origin_port}{path} HTTP/1.1\r\n\
         Host: 127.0.0.1:{origin_port}\r\n\
         Connection: keep-alive, Upgrade, X-Remove\r\n\
         Upgrade: websocket\r\n\
         X-Remove: private\r\n\
         Sec-WebSocket-Key: synthetic-key\r\n\
         {authorization}\r\n"
    )
}

async fn serve_upgrade_and_rejection(listener: TcpListener) {
    let (mut upgraded, _) = listener.accept().await.unwrap();
    let request = String::from_utf8(read_header(&mut upgraded).await).unwrap();
    assert!(request.starts_with("GET /socket HTTP/1.1\r\n"));
    assert!(request.contains("Connection: Upgrade\r\n"));
    assert!(request.contains("Upgrade: websocket\r\n"));
    assert!(request.contains("Sec-WebSocket-Key: synthetic-key\r\n"));
    assert!(!request.contains("X-Remove"));
    assert!(!request.contains("Proxy-Authorization"));
    upgraded
        .write_all(
            b"HTTP/1.1 101 Switching Protocols\r\n\
              Connection: Upgrade, X-Response-Remove\r\n\
              Upgrade: WebSocket\r\n\
              X-Response-Remove: private\r\n\
              Sec-WebSocket-Accept: synthetic-accept\r\n\r\n\
              server-early",
        )
        .await
        .unwrap();
    let mut early = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(3), upgraded.read_exact(&mut early))
        .await
        .expect("early client payload timed out")
        .unwrap();
    assert_eq!(&early, b"client-early");
    upgraded.write_all(b"server-after").await.unwrap();
    let mut after = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(3), upgraded.read_exact(&mut after))
        .await
        .expect("client payload after Upgrade timed out")
        .unwrap();
    assert_eq!(&after, b"client-after");
    upgraded.write_all(b"echo-client-after").await.unwrap();
    upgraded.shutdown().await.unwrap();

    let (mut rejected, _) = listener.accept().await.unwrap();
    let request = String::from_utf8(read_header(&mut rejected).await).unwrap();
    assert!(request.starts_with("GET /reject HTTP/1.1\r\n"));
    rejected
        .write_all(
            b"HTTP/1.1 403 Forbidden\r\n\
              Content-Length: 6\r\n\
              Connection: keep-alive, X-Response-Remove\r\n\
              X-Response-Remove: private\r\n\r\n\
              denied",
        )
        .await
        .unwrap();
    rejected.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upgrade_requires_auth_and_relays_only_after_valid_switching_protocols() {
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let origin_task = tokio::spawn(serve_upgrade_and_rejection(origin));
    let spike = RunningSpike::start().await;

    let mut unauthorized = TcpStream::connect(spike.address).await.unwrap();
    unauthorized
        .write_all(upgrade_request(origin_port, "/unauthorized", false).as_bytes())
        .await
        .unwrap();
    let unauthorized_response = read_header(&mut unauthorized).await;
    assert!(unauthorized_response.starts_with(b"HTTP/1.1 407 Proxy Authentication Required\r\n"));

    let mut upgraded = TcpStream::connect(spike.address).await.unwrap();
    let mut request = upgrade_request(origin_port, "/socket", true).into_bytes();
    request.extend_from_slice(b"client-early");
    upgraded.write_all(&request).await.unwrap();
    let response = String::from_utf8(read_header(&mut upgraded).await).unwrap();
    assert!(response.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
    assert!(response.contains("Connection: Upgrade\r\n"));
    assert!(response.contains("Upgrade: WebSocket\r\n"));
    assert!(response.contains("Sec-WebSocket-Accept: synthetic-accept\r\n"));
    assert!(!response.contains("X-Response-Remove"));
    let mut server_early = [0u8; 12];
    upgraded.read_exact(&mut server_early).await.unwrap();
    assert_eq!(&server_early, b"server-early");
    let mut server_after = [0u8; 12];
    upgraded.read_exact(&mut server_after).await.unwrap();
    assert_eq!(&server_after, b"server-after");
    upgraded.write_all(b"client-after").await.unwrap();
    let mut echoed = [0u8; 17];
    upgraded.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"echo-client-after");

    let mut rejected = TcpStream::connect(spike.address).await.unwrap();
    rejected
        .write_all(upgrade_request(origin_port, "/reject", true).as_bytes())
        .await
        .unwrap();
    let mut rejection = read_header(&mut rejected).await;
    let head = String::from_utf8(rejection.clone()).unwrap();
    assert!(head.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert!(head.contains("Connection: keep-alive\r\n"));
    assert!(!head.contains("Upgrade:"));
    assert!(!head.contains("X-Response-Remove"));
    let head_len = rejection.len();
    rejection.resize(head_len + 6, 0);
    rejected
        .read_exact(&mut rejection[head_len..])
        .await
        .unwrap();
    assert!(rejection.ends_with(b"denied"));

    origin_task.await.unwrap();
}

/// Spike command with cache and state redirected to a private per-process
/// directory, so tests never read or write the developer's real directories.
fn spike_command() -> std::process::Command {
    let root = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("xdg-{}", std::process::id()));
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_spike"));
    command
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("XDG_STATE_HOME", root.join("state"));
    command
}
