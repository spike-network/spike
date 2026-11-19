//! End-to-end coverage for sequential requests on one explicit HTTP proxy connection.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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
            "spike-http-persistence-{}-{}.conf",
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
        stream.read_exact(&mut byte).await.unwrap();
        bytes.push(byte[0]);
    }
    bytes
}

async fn read_framed_response(stream: &mut TcpStream) -> Vec<u8> {
    let mut response = read_header(stream).await;
    let head = String::from_utf8(response.clone()).unwrap();
    let content_length = head
        .split("\r\n")
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    let head_len = response.len();
    response.resize(head_len + content_length, 0);
    stream.read_exact(&mut response[head_len..]).await.unwrap();
    response
}

async fn serve_origins(listener: TcpListener, responses: Vec<&'static [u8]>) -> Vec<String> {
    let mut requests = Vec::new();
    for response in responses {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_header(&mut stream).await;
        requests.push(
            String::from_utf8(request)
                .unwrap()
                .split("\r\n")
                .next()
                .unwrap()
                .to_string(),
        );
        stream.write_all(response).await.unwrap();
        stream.shutdown().await.unwrap();
    }
    requests
}

fn absolute_request(port: u16, path: &str, version: &str, connection: Option<&str>) -> String {
    let connection = connection
        .map(|value| format!("Connection: {value}\r\n"))
        .unwrap_or_default();
    format!(
        "GET http://127.0.0.1:{port}{path} {version}\r\n\
         Host: 127.0.0.1:{port}\r\n\
         {connection}\r\n"
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sequential_requests_reselect_targets_and_respect_response_boundaries() {
    let first_origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let first_port = first_origin.local_addr().unwrap().port();
    let second_origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let second_port = second_origin.local_addr().unwrap().port();
    let first_task = tokio::spawn(serve_origins(
        first_origin,
        vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none",
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo",
        ],
    ));
    let second_task = tokio::spawn(serve_origins(
        second_origin,
        vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nother",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nto-eof",
        ],
    ));
    let spike = RunningSpike::start().await;

    let mut client = TcpStream::connect(spike.address).await.unwrap();
    client
        .write_all(absolute_request(first_port, "/one", "HTTP/1.1", None).as_bytes())
        .await
        .unwrap();
    let first = read_framed_response(&mut client).await;
    assert!(first.ends_with(b"one"));
    assert!(String::from_utf8_lossy(&first).contains("Connection: keep-alive\r\n"));

    client
        .write_all(absolute_request(first_port, "/two", "HTTP/1.0", Some("keep-alive")).as_bytes())
        .await
        .unwrap();
    let second = read_framed_response(&mut client).await;
    assert!(second.ends_with(b"two"));
    assert!(String::from_utf8_lossy(&second).contains("Connection: keep-alive\r\n"));

    client
        .write_all(absolute_request(second_port, "/other", "HTTP/1.1", Some("close")).as_bytes())
        .await
        .unwrap();
    let third = read_framed_response(&mut client).await;
    assert!(third.ends_with(b"other"));
    assert!(String::from_utf8_lossy(&third).contains("Connection: close\r\n"));
    let mut eof = [0u8; 1];
    assert_eq!(client.read(&mut eof).await.unwrap(), 0);

    let mut close_delimited = TcpStream::connect(spike.address).await.unwrap();
    close_delimited
        .write_all(absolute_request(second_port, "/eof", "HTTP/1.1", None).as_bytes())
        .await
        .unwrap();
    let mut response = Vec::new();
    close_delimited.read_to_end(&mut response).await.unwrap();
    assert!(String::from_utf8_lossy(&response).contains("Connection: close\r\n"));
    assert!(response.ends_with(b"to-eof"));

    assert_eq!(
        first_task.await.unwrap(),
        ["GET /one HTTP/1.1", "GET /two HTTP/1.0"]
    );
    assert_eq!(
        second_task.await.unwrap(),
        ["GET /other HTTP/1.1", "GET /eof HTTP/1.1"]
    );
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
