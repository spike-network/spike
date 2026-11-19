//! End-to-end authentication coverage for every explicit listener kind.

use serde_json::Value;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const USERNAME: &str = "alice";
const PASSWORD: &str = "s3cret";
const BASIC_OK: &str = "YWxpY2U6czNjcmV0";
const BASIC_WRONG: &str = "YWxpY2U6d3Jvbmc=";

struct ChildGuard {
    child: Child,
    profile: PathBuf,
}

impl ChildGuard {
    fn stop_and_read_stderr(&mut self) -> String {
        let _ = self.child.kill();
        let mut stderr = String::new();
        if let Some(mut pipe) = self.child.stderr.take() {
            pipe.read_to_string(&mut stderr).unwrap();
        }
        let _ = self.child.wait();
        stderr
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

fn reserve_ports(count: usize) -> Vec<u16> {
    let listeners: Vec<_> = (0..count)
        .map(|_| std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
        .collect();
    listeners
        .iter()
        .map(|listener| listener.local_addr().unwrap().port())
        .collect()
}

fn profile(wifi_http_port: u16, wifi_socks_port: u16) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-proxy-auth-{}-{}.conf",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(
        &path,
        format!(
            "[General]\n\
             loglevel = verbose\n\
             allow-wifi-access = true\n\
             wifi-access-http-port = {wifi_http_port}\n\
             wifi-access-socks5-port = {wifi_socks_port}\n\
             [Rule]\n\
             FINAL,DIRECT\n"
        ),
    )
    .unwrap();
    path
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

async fn wait_for_listener(port: u16) {
    for _ in 0..100 {
        if TcpStream::connect(loopback(port)).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("listener on port {port} did not become ready");
}

async fn read_to_end(stream: &mut TcpStream) -> Vec<u8> {
    let mut response = Vec::new();
    let result = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut response))
        .await
        .expect("proxy response timed out");
    if let Err(error) = result {
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    }
    response
}

async fn http_connect(port: u16, upstream_port: u16, authorization: Option<&str>) -> Vec<u8> {
    let mut stream = TcpStream::connect(loopback(port)).await.unwrap();
    let authorization = authorization
        .map(|token| format!("Proxy-Authorization: Basic {token}\r\n"))
        .unwrap_or_default();
    stream
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\n\
                 Host: 127.0.0.1:{upstream_port}\r\n\
                 {authorization}\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    read_to_end(&mut stream).await
}

async fn socks_method(port: u16, methods: &[u8]) -> (TcpStream, [u8; 2]) {
    let mut stream = TcpStream::connect(loopback(port)).await.unwrap();
    let mut greeting = vec![0x05, methods.len() as u8];
    greeting.extend_from_slice(methods);
    stream.write_all(&greeting).await.unwrap();
    let mut response = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    (stream, response)
}

async fn socks_authenticate(stream: &mut TcpStream, username: &str, password: &str) -> [u8; 2] {
    let mut request = vec![0x01, username.len() as u8];
    request.extend_from_slice(username.as_bytes());
    request.push(password.len() as u8);
    request.extend_from_slice(password.as_bytes());
    stream.write_all(&request).await.unwrap();
    let mut response = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    response
}

async fn socks_connect(mut stream: TcpStream, upstream_port: u16) -> [u8; 10] {
    let [port_hi, port_lo] = upstream_port.to_be_bytes();
    stream
        .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, port_hi, port_lo])
        .await
        .unwrap();
    let mut response = [0u8; 10];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    response
}

async fn authenticated_socks_connect(port: u16, upstream_port: u16) {
    let (mut stream, method) = socks_method(port, &[0x00, 0x02]).await;
    assert_eq!(method, [0x05, 0x02]);
    assert_eq!(
        socks_authenticate(&mut stream, USERNAME, PASSWORD).await,
        [0x01, 0x00]
    );
    assert_eq!(socks_connect(stream, upstream_port).await[1], 0x00);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_credentials_protect_http_socks_mixed_and_lan_listeners() {
    let ports = reserve_ports(5);
    let [
        http_port,
        socks_port,
        mixed_port,
        wifi_http_port,
        wifi_socks_port,
    ] = ports.as_slice()
    else {
        unreachable!();
    };
    let (http_port, socks_port, mixed_port, wifi_http_port, wifi_socks_port) = (
        *http_port,
        *socks_port,
        *mixed_port,
        *wifi_http_port,
        *wifi_socks_port,
    );
    let profile = profile(wifi_http_port, wifi_socks_port);

    let effective = spike_command()
        .args([
            "effective",
            "--file",
            profile.to_str().unwrap(),
            "--proxy-auth",
            "alice:s3cret",
        ])
        .output()
        .unwrap();
    assert!(effective.status.success());
    let effective_text = String::from_utf8(effective.stdout).unwrap();
    assert!(!effective_text.contains(USERNAME));
    assert!(!effective_text.contains(PASSWORD));
    let effective_json: Value = serde_json::from_str(&effective_text).unwrap();
    assert_eq!(
        effective_json["listeners"][0]["authentication"],
        "http-basic+socks5-username-password"
    );

    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let upstream_task = tokio::spawn(async move {
        while let Ok((socket, _)) = upstream.accept().await {
            drop(socket);
        }
    });

    let child = spike_command()
        .args([
            "run",
            "--file",
            profile.to_str().unwrap(),
            "--listen",
            "127.0.0.1",
            "--http-port",
            &http_port.to_string(),
            "--socks-port",
            &socks_port.to_string(),
            "--mixed-port",
            &mixed_port.to_string(),
            "--proxy-auth",
            "alice:s3cret",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = ChildGuard { child, profile };

    for port in [
        http_port,
        socks_port,
        mixed_port,
        wifi_http_port,
        wifi_socks_port,
    ] {
        wait_for_listener(port).await;
    }

    assert!(
        http_connect(http_port, upstream_port, None)
            .await
            .starts_with(b"HTTP/1.1 407 Proxy Authentication Required\r\n")
    );
    assert!(
        http_connect(http_port, upstream_port, Some(BASIC_WRONG))
            .await
            .starts_with(b"HTTP/1.1 407 Proxy Authentication Required\r\n")
    );
    for port in [http_port, mixed_port, wifi_http_port] {
        assert!(
            http_connect(port, upstream_port, Some(BASIC_OK))
                .await
                .starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
            "HTTP authentication failed on {port}"
        );
    }

    let (_, method) = socks_method(socks_port, &[0x00]).await;
    assert_eq!(method, [0x05, 0xff]);
    let (mut wrong, method) = socks_method(socks_port, &[0x02]).await;
    assert_eq!(method, [0x05, 0x02]);
    assert_eq!(
        socks_authenticate(&mut wrong, USERNAME, "wrong").await,
        [0x01, 0x01]
    );
    for port in [socks_port, mixed_port, wifi_socks_port] {
        authenticated_socks_connect(port, upstream_port).await;
    }

    let logs = child.stop_and_read_stderr();
    for credential in [USERNAME, PASSWORD, BASIC_OK] {
        assert!(!logs.contains(credential), "logs leaked `{credential}`");
    }
    upstream_task.abort();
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
