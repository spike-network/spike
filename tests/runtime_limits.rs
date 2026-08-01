use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct ChildGuard {
    child: Child,
    profile: PathBuf,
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

fn temp_profile() -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-runtime-limits-{}-{}.conf",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(&path, "[General]\nloglevel = error\n[Rule]\nFINAL,DIRECT\n").unwrap();
    path
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

async fn wait_for_listener(port: u16) {
    for _ in 0..100 {
        if TcpStream::connect(loopback(port)).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(100)).await;
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("listener on port {port} did not become ready");
}

async fn assert_closed(stream: &mut TcpStream) {
    let mut byte = [0u8; 1];
    let result = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut byte))
        .await
        .expect("connection remained open");
    if let Ok(read) = result {
        assert_eq!(read, 0, "closed connection returned data");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_data_control_and_tcp_idle_limits_are_enforced() {
    let ports = reserve_ports(2);
    let [http_port, api_port] = ports.as_slice() else {
        unreachable!();
    };
    let (http_port, api_port) = (*http_port, *api_port);
    let profile = temp_profile();
    let child = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args([
            "run",
            "--file",
            profile.to_str().unwrap(),
            "--listen",
            "127.0.0.1",
            "--http-port",
            &http_port.to_string(),
            "--api-port",
            &api_port.to_string(),
            "--max-connections",
            "1",
            "--max-control-connections",
            "1",
            "--tcp-idle-timeout",
            "1",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _runtime = ChildGuard { child, profile };

    wait_for_listener(http_port).await;
    wait_for_listener(api_port).await;

    let mut first_data = TcpStream::connect(loopback(http_port)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut excess_data = TcpStream::connect(loopback(http_port)).await.unwrap();
    excess_data.write_all(b"G").await.unwrap();
    assert_closed(&mut excess_data).await;

    // The configured idle timeout closes the permit holder and makes room again.
    assert_closed(&mut first_data).await;
    let mut next_data = TcpStream::connect(loopback(http_port)).await.unwrap();
    next_data.write_all(b"G").await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(200), next_data.read_u8())
            .await
            .is_err(),
        "replacement data connection was not admitted"
    );

    let first_control = TcpStream::connect(loopback(api_port)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut excess_control = TcpStream::connect(loopback(api_port)).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        excess_control.read_to_end(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 503 Service Unavailable\r\n"),
        "unexpected control limit response: {}",
        String::from_utf8_lossy(&response)
    );

    drop(first_control);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut next_control = TcpStream::connect(loopback(api_port)).await.unwrap();
    next_control
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    next_control.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
}
