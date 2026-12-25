#[path = "../support/runtime.rs"]
mod runtime;

use runtime::{ChildGuard, TempRoot, reserve_ports, spike_command};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn temp_profile() -> (TempRoot, PathBuf) {
    let root = TempRoot::new("spike-runtime-limits");
    let profile = root.write_profile("[General]\nloglevel = error\n[Rule]\nFINAL,DIRECT\n");
    (root, profile)
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

/// Waits until the runtime serves `ports`. With one-connection limits a probe
/// connection would hold the very permit a test measures, so on Unix the
/// runtime's readiness notification, sent once every listener is bound, is
/// trusted on its own.
async fn wait_for_listeners(runtime: &mut ChildGuard, ports: [u16; 2]) {
    let serving = || {
        cfg!(unix)
            || ports
                .iter()
                .all(|port| std::net::TcpStream::connect(loopback(*port)).is_ok())
    };
    if let Err(reason) = runtime
        .await_ready_async("listeners", Duration::from_secs(3), serving)
        .await
    {
        panic!(
            "Spike listeners did not start: {reason}; {}",
            runtime.exit_detail()
        );
    }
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

async fn response_headers(stream: &mut TcpStream) -> Vec<u8> {
    let mut response = Vec::new();
    loop {
        let byte = stream.read_u8().await.unwrap();
        response.push(byte);
        if response.ends_with(b"\r\n\r\n") {
            return response;
        }
    }
}

async fn control_json(port: u16, path: &str) -> serde_json::Value {
    let mut stream = TcpStream::connect(loopback(port)).await.unwrap();
    stream
        .write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let body = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| &response[position + 4..])
        .unwrap();
    serde_json::from_slice(body).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_data_control_and_tcp_idle_limits_are_enforced() {
    let ports = reserve_ports(2);
    let [http_port, api_port] = ports.as_slice() else {
        unreachable!();
    };
    let (http_port, api_port) = (*http_port, *api_port);
    let (_root, profile) = temp_profile();
    let mut command = spike_command();
    command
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
        .stderr(Stdio::null());
    let mut runtime = ChildGuard::spawn(&mut command);

    wait_for_listeners(&mut runtime, [http_port, api_port]).await;

    // Each listener accepts in arrival order and takes a permit before the
    // next accept, so the connection that completed first holds the permit.
    let mut first_data = TcpStream::connect(loopback(http_port)).await.unwrap();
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

    let mut first_control = TcpStream::connect(loopback(api_port)).await.unwrap();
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

    // An idle client leaving ends its control connection; the server closes
    // its side and releases the permit in the same step.
    first_control.shutdown().await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), first_control.read_to_end(&mut rest))
        .await
        .expect("control connection stayed open after the client left")
        .unwrap();
    assert!(rest.is_empty(), "idle control connection returned data");
    let mut next_control = TcpStream::connect(loopback(api_port)).await.unwrap();
    next_control
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    next_control.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn established_idle_tunnel_finishes_without_a_failed_or_live_record() {
    let ports = reserve_ports(2);
    let [http_port, api_port] = ports.as_slice() else {
        unreachable!();
    };
    let (http_port, api_port) = (*http_port, *api_port);
    let origin = TcpListener::bind(loopback(0)).await.unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let origin_task = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        bytes
    });

    let (_root, profile) = temp_profile();
    let mut command = spike_command();
    command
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
            "--tcp-idle-timeout",
            "1",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut runtime = ChildGuard::spawn(&mut command);
    wait_for_listeners(&mut runtime, [http_port, api_port]).await;

    let mut tunnel = TcpStream::connect(loopback(http_port)).await.unwrap();
    tunnel
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let response = response_headers(&mut tunnel).await;
    assert!(response.starts_with(b"HTTP/1.1 200 Connection Established\r\n"));
    assert_closed(&mut tunnel).await;

    let connections = control_json(api_port, "/spike/connections").await;
    assert!(connections["live"].as_array().unwrap().is_empty());
    assert_eq!(connections["recent"][0]["ok"], true);
    assert_eq!(connections["recent"][0]["end_reason"], "idle_timeout");
    assert!(connections["recent"][0].get("error").is_none());
    let timeline = connections["recent"][0]["timeline"].as_array().unwrap();
    assert!(timeline.iter().any(|event| event["phase"] == "rule_dns"));
    assert!(timeline.iter().any(|event| event["phase"] == "establish"));
    assert_eq!(timeline.last().unwrap()["phase"], "active");
    assert_eq!(
        timeline.last().unwrap()["message"],
        "Disconnect: idle_timeout"
    );
    assert!(timeline.windows(2).all(|pair| {
        pair[0]["elapsed_us"].as_u64().unwrap() <= pair[1]["elapsed_us"].as_u64().unwrap()
    }));

    let metrics = control_json(api_port, "/spike/metrics.json").await;
    assert_eq!(metrics["connections"]["live"], 0);
    assert_eq!(metrics["connections"]["succeeded_total"], 1);
    assert_eq!(metrics["connections"]["failed_total"], 0);
    assert_eq!(metrics["connections"]["idle_timeouts_total"], 1);
    assert!(origin_task.await.unwrap().is_empty());
}
