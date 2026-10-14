use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

static RUNTIME_BOUNDARIES_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct ChildGuard {
    child: Child,
    profile: PathBuf,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(isolated_root(&self.profile));
        let _ = std::fs::remove_file(&self.profile);
    }
}

fn isolated_root(profile: &Path) -> PathBuf {
    profile.with_extension("dirs")
}

/// Keeps host caches such as downloaded GeoIP databases out of the runtime's
/// resource inventory and keeps test state out of the user's directories.
fn isolated_spike(profile: &Path) -> Command {
    let root = isolated_root(profile);
    let mut command = Command::new(env!("CARGO_BIN_EXE_spike"));
    command
        .arg("--cache-dir")
        .arg(root.join("cache"))
        .arg("--state-dir")
        .arg(root.join("state"))
        .arg("--runtime-dir")
        .arg(root.join("runtime"));
    command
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
        "spike-runtime-boundaries-{}-{}-{}.conf",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(
        &path,
        "[General]\nloglevel = info\n\
         [Proxy Group]\nG = select, DIRECT, REJECT\n\
         [Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    path
}

fn in_port_profile(listener_ports: &[u16], wifi_http: u16, wifi_socks: u16) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-in-port-{}-{}-{}.conf",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let rules = listener_ports
        .iter()
        .map(|port| format!("IN-PORT,{port},REJECT\n"))
        .collect::<String>();
    std::fs::write(
        &path,
        format!(
            "[General]\n\
             loglevel = error\n\
             allow-wifi-access = true\n\
             wifi-access-http-port = {wifi_http}\n\
             wifi-access-socks5-port = {wifi_socks}\n\
             [Rule]\n\
             {rules}\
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

async fn read_to_end_with_timeout(stream: &mut TcpStream) -> Vec<u8> {
    let mut response = Vec::new();
    let result = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut response))
        .await
        .expect("response timed out");
    if let Err(error) = result {
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    }
    response
}

async fn raw_control_request(port: u16, request: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(loopback(port)).await.unwrap();
    stream.write_all(request).await.unwrap();
    stream.shutdown().await.unwrap();
    read_to_end_with_timeout(&mut stream).await
}

async fn start_throughput_task(api_port: u16, body: &str) -> serde_json::Value {
    let request = format!(
        "POST /spike/throughput-tests HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let response = raw_control_request(api_port, request.as_bytes()).await;
    assert!(
        response.starts_with(b"HTTP/1.1 202 Accepted\r\n"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    serde_json::from_slice(response_body(&response)).unwrap()
}

async fn wait_for_throughput_task(api_port: u16, id: u64) -> serde_json::Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let request =
            format!("GET /spike/throughput-tests/{id} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let response = raw_control_request(api_port, request.as_bytes()).await;
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
        let task: serde_json::Value = serde_json::from_slice(response_body(&response)).unwrap();
        if matches!(
            task["status"].as_str(),
            Some("completed" | "cancelled" | "failed")
        ) {
            return task;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "throughput task did not finish: {task}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn response_body(response: &[u8]) -> &[u8] {
    let header_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("HTTP response has complete headers");
    &response[header_end + 4..]
}

async fn read_until_marker(
    stream: &mut TcpStream,
    mut received: Vec<u8>,
    marker: &[u8],
) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(3), async {
        while !received
            .windows(marker.len())
            .any(|window| window == marker)
        {
            let mut chunk = [0_u8; 1024];
            let read = stream.read(&mut chunk).await.unwrap();
            assert!(read > 0, "stream closed before marker was received");
            received.extend_from_slice(&chunk[..read]);
        }
        received
    })
    .await
    .expect("stream marker timed out")
}

async fn assert_http_in_port_rejected(listener_port: u16, upstream_port: u16) {
    let mut stream = TcpStream::connect(loopback(listener_port)).await.unwrap();
    stream
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\n\
                 Host: 127.0.0.1:{upstream_port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let response = read_to_end_with_timeout(&mut stream).await;
    assert!(
        response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"),
        "listener {listener_port} did not match IN-PORT: {}",
        String::from_utf8_lossy(&response)
    );
}

async fn assert_socks_in_port_rejected(listener_port: u16, upstream_port: u16) {
    let mut stream = TcpStream::connect(loopback(listener_port)).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut greeting))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(greeting, [0x05, 0x00]);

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
    assert_eq!(
        response[1], 0x02,
        "listener {listener_port} did not match IN-PORT"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_policy_path_fetch_does_not_block_startup_and_substitutes_direct() {
    let _test_guard = RUNTIME_BOUNDARIES_TEST_LOCK.lock().await;
    let ports = reserve_ports(3);
    let [http_port, api_port, target_port] = ports.as_slice() else {
        unreachable!();
    };
    let (http_port, api_port, target_port) = (*http_port, *api_port, *target_port);
    let profile = temp_profile();
    let stalled_provider = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let provider_port = stalled_provider.local_addr().unwrap().port();
    std::fs::write(
        &profile,
        format!(
            "[General]\nloglevel = error\n\
             [Proxy Group]\nUnavailable = select, policy-path=http://127.0.0.1:{provider_port}/provider, update-interval=1\n\
             [Rule]\nFINAL,Unavailable\n",
        ),
    )
    .unwrap();
    let child = isolated_spike(&profile)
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
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _child = ChildGuard { child, profile };

    wait_for_listener(http_port).await;
    wait_for_listener(api_port).await;

    let groups = raw_control_request(
        api_port,
        b"GET /spike/groups HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert!(groups.starts_with(b"HTTP/1.1 200 OK\r\n"));
    let groups: serde_json::Value = serde_json::from_slice(response_body(&groups)).unwrap();
    assert_eq!(groups["groups"][0]["name"], "Unavailable");
    assert_eq!(groups["groups"][0]["selected"], "SUBSTITUTE");
    assert!(
        groups["groups"][0]["members"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, target_port))
        .await
        .unwrap();
    let target_task = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let mut request = [0_u8; 1024];
        let _ = stream.read(&mut request).await.unwrap();
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });
    let response = raw_control_request(
        http_port,
        format!(
            "GET http://127.0.0.1:{target_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(
        response.starts_with(b"HTTP/1.1 204 No Content\r\n"),
        "empty policy-path group did not substitute DIRECT: {}",
        String::from_utf8_lossy(&response)
    );
    target_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_port_matches_every_explicit_listener_kind() {
    let _test_guard = RUNTIME_BOUNDARIES_TEST_LOCK.lock().await;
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

    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let upstream_task = tokio::spawn(async move {
        while let Ok((socket, _)) = upstream.accept().await {
            drop(socket);
        }
    });

    let listener_ports = [
        http_port,
        socks_port,
        mixed_port,
        wifi_http_port,
        wifi_socks_port,
    ];
    let profile = in_port_profile(&listener_ports, wifi_http_port, wifi_socks_port);
    let child = isolated_spike(&profile)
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
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _child = ChildGuard { child, profile };

    for port in listener_ports {
        wait_for_listener(port).await;
    }

    assert_http_in_port_rejected(http_port, upstream_port).await;
    assert_socks_in_port_rejected(socks_port, upstream_port).await;
    assert_http_in_port_rejected(mixed_port, upstream_port).await;
    assert_socks_in_port_rejected(mixed_port, upstream_port).await;
    assert_http_in_port_rejected(wifi_http_port, upstream_port).await;
    assert_socks_in_port_rejected(wifi_socks_port, upstream_port).await;

    upstream_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn throughput_tasks_use_profile_limits_policy_progress_and_cancellation() {
    let _test_guard = RUNTIME_BOUNDARIES_TEST_LOCK.lock().await;
    let download = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let download_port = download.local_addr().unwrap().port();
    let download_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut socket, _) = download.accept().await.unwrap();
            let request = read_until_marker(&mut socket, Vec::new(), b"\r\n\r\n").await;
            assert!(request.starts_with(b"GET /download HTTP/1.1\r\n"));
            let body = vec![0x5a; 128 * 1024];
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            socket.write_all(&body).await.unwrap();
        }
    });

    let upload = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upload_port = upload.local_addr().unwrap().port();
    let upload_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut socket, _) = upload.accept().await.unwrap();
            let request = read_until_marker(&mut socket, Vec::new(), b"\r\n\r\n").await;
            assert!(request.starts_with(b"POST /upload HTTP/1.1\r\n"));
            let head_end = request
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .unwrap()
                + 4;
            let headers = String::from_utf8_lossy(&request[..head_end]);
            let content_length = headers
                .lines()
                .find_map(|line| {
                    line.split_once(':').and_then(|(name, value)| {
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                })
                .unwrap();
            let mut received = request.len() - head_end;
            let mut buffer = [0_u8; 8192];
            while received < content_length {
                let read = socket.read(&mut buffer).await.unwrap();
                assert!(read > 0);
                received += read;
            }
            assert_eq!(received, content_length);
            socket
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
        }
    });

    let stalled = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let stalled_port = stalled.local_addr().unwrap().port();
    let stalled_task = tokio::spawn(async move {
        let mut sockets = Vec::new();
        for _ in 0..2 {
            let (socket, _) = stalled.accept().await.unwrap();
            sockets.push(socket);
        }
        std::future::pending::<()>().await;
        drop(sockets);
    });

    let limited = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let limited_port = limited.local_addr().unwrap().port();
    let limited_task = tokio::spawn(async move {
        let (mut stalled, _) = limited.accept().await.unwrap();
        let (mut filling, _) = limited.accept().await.unwrap();
        let stalled_request = read_until_marker(&mut stalled, Vec::new(), b"\r\n\r\n").await;
        let filling_request = read_until_marker(&mut filling, Vec::new(), b"\r\n\r\n").await;
        assert!(stalled_request.starts_with(b"GET /limited HTTP/1.1\r\n"));
        assert!(filling_request.starts_with(b"GET /limited HTTP/1.1\r\n"));
        stalled
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let body = vec![0x5a; 64 * 1024];
        filling
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        filling.write_all(&body).await.unwrap();

        let mut stalled_byte = [0_u8; 1];
        let mut filling_byte = [0_u8; 1];
        let (stalled_eof, filling_eof) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(5), stalled.read(&mut stalled_byte)),
            tokio::time::timeout(Duration::from_secs(5), filling.read(&mut filling_byte)),
        );
        assert_eq!(stalled_eof.unwrap().unwrap(), 0);
        assert_eq!(filling_eof.unwrap().unwrap(), 0);
    });

    let ports = reserve_ports(3);
    let [http_port, socks_port, api_port] = ports.as_slice() else {
        unreachable!();
    };
    let (http_port, socks_port, api_port) = (*http_port, *socks_port, *api_port);
    let profile = temp_profile();
    std::fs::write(
        &profile,
        format!(
            "[General]\nloglevel = error\n\
             [Testing]\n\
             download-url = http://127.0.0.1:{download_port}/download\n\
             upload-url = http://127.0.0.1:{upload_port}/upload\n\
             download-concurrency = 2\n\
             upload-concurrency = 2\n\
             download-duration-limit = 3s\n\
             upload-size-limit = 64KiB\n\
             upload-duration-limit = 3s\n\
             [Rule]\nFINAL,DIRECT\n"
        ),
    )
    .unwrap();
    let child = isolated_spike(&profile)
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
            "--api-port",
            &api_port.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _child = ChildGuard { child, profile };
    wait_for_listener(api_port).await;

    let download =
        start_throughput_task(api_port, r#"{"direction":"download","policy":"DIRECT"}"#).await;
    let download = wait_for_throughput_task(api_port, download["id"].as_u64().unwrap()).await;
    assert_eq!(download["status"], "completed");
    assert_eq!(download["bytes"], 2 * 128 * 1024);
    assert!(download["bytes_per_second"].as_u64().unwrap() > 0);
    assert_eq!(download["concurrency"], 2);

    let upload =
        start_throughput_task(api_port, r#"{"direction":"upload","policy":"DIRECT"}"#).await;
    let upload = wait_for_throughput_task(api_port, upload["id"].as_u64().unwrap()).await;
    assert_eq!(upload["status"], "completed");
    assert_eq!(upload["bytes"], 64 * 1024);

    let limited_body = format!(
        r#"{{"direction":"download","policy":"DIRECT","url":"http://127.0.0.1:{limited_port}/limited","concurrency":2,"duration_ms":60000,"byte_limit":65536}}"#
    );
    let started = tokio::time::Instant::now();
    let limited = start_throughput_task(api_port, &limited_body).await;
    let limited = wait_for_throughput_task(api_port, limited["id"].as_u64().unwrap()).await;
    assert_eq!(limited["status"], "completed");
    assert_eq!(limited["bytes"], 64 * 1024);
    assert!(started.elapsed() < Duration::from_secs(5));
    limited_task.await.unwrap();

    let cancel_body = format!(
        r#"{{"direction":"download","policy":"DIRECT","url":"http://127.0.0.1:{stalled_port}/stall","concurrency":2,"duration_ms":60000,"byte_limit":1048576}}"#
    );
    let cancelled = start_throughput_task(api_port, &cancel_body).await;
    let cancel_id = cancelled["id"].as_u64().unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let cancel_request =
        format!("DELETE /spike/throughput-tests/{cancel_id} HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let cancel = raw_control_request(api_port, cancel_request.as_bytes()).await;
    assert!(cancel.starts_with(b"HTTP/1.1 200 OK\r\n"));
    let cancelled = wait_for_throughput_task(api_port, cancel_id).await;
    assert_eq!(cancelled["status"], "cancelled");
    assert_eq!(cancelled["cancel_requested"], true);

    let tasks = raw_control_request(
        api_port,
        b"GET /spike/throughput-tests?limit=3 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    let tasks: serde_json::Value = serde_json::from_slice(response_body(&tasks)).unwrap();
    assert_eq!(tasks["schema_version"], 1);
    assert_eq!(tasks["tasks"].as_array().unwrap().len(), 3);

    let events = raw_control_request(
        api_port,
        b"GET /spike/events?limit=100 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    let events: serde_json::Value = serde_json::from_slice(response_body(&events)).unwrap();
    assert!(events["events"].as_array().unwrap().iter().any(|event| {
        event["kind"] == "throughput-test.completed"
            && event["data"]["bytes"].as_u64() == Some(64 * 1024)
    }));

    download_task.await.unwrap();
    upload_task.await.unwrap();
    stalled_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_enforces_inbound_and_control_boundaries() {
    let _test_guard = RUNTIME_BOUNDARIES_TEST_LOCK.lock().await;
    let ports = reserve_ports(3);
    let [http_port, socks_port, api_port] = ports.as_slice() else {
        unreachable!();
    };
    let (http_port, socks_port, api_port) = (*http_port, *socks_port, *api_port);
    let profile = temp_profile();
    let child = isolated_spike(&profile)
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
            "--api-port",
            &api_port.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _child = ChildGuard { child, profile };

    wait_for_listener(http_port).await;
    wait_for_listener(socks_port).await;
    wait_for_listener(api_port).await;

    // A fixed HTTP listener must not silently become an unauthenticated SOCKS endpoint.
    let mut http = TcpStream::connect(loopback(http_port)).await.unwrap();
    http.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    http.shutdown().await.unwrap();
    let response = read_to_end_with_timeout(&mut http).await;
    assert_ne!(response.as_slice(), &[0x05, 0x00]);

    // A fixed SOCKS listener must not sniff and accept HTTP.
    let mut socks = TcpStream::connect(loopback(socks_port)).await.unwrap();
    socks
        .write_all(b"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .await
        .unwrap();
    socks.shutdown().await.unwrap();
    let response = read_to_end_with_timeout(&mut socks).await;
    assert!(!response.starts_with(b"HTTP/1.1 200"));

    // Fragmented control headers/body and Expect: 100-continue must be handled exactly.
    let body = br#"{"group":"G","member":"REJECT"}"#;
    let head = format!(
        "POST /spike/select HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nExpect: 100-continue\r\n\r\n",
        body.len()
    );
    let mut api = TcpStream::connect(loopback(api_port)).await.unwrap();
    api.write_all(&head.as_bytes()[..19]).await.unwrap();
    tokio::task::yield_now().await;
    api.write_all(&head.as_bytes()[19..]).await.unwrap();
    let mut interim = vec![0; b"HTTP/1.1 100 Continue\r\n\r\n".len()];
    api.read_exact(&mut interim).await.unwrap();
    assert_eq!(interim, b"HTTP/1.1 100 Continue\r\n\r\n");
    api.write_all(&body[..7]).await.unwrap();
    tokio::task::yield_now().await;
    api.write_all(&body[7..]).await.unwrap();
    let response = read_to_end_with_timeout(&mut api).await;
    let response = String::from_utf8(response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.contains(r#""member":"REJECT""#), "{response}");

    let logs = raw_control_request(
        api_port,
        b"GET /spike/logs?limit=20 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert!(logs.starts_with(b"HTTP/1.1 200 OK\r\n"));
    let logs: serde_json::Value = serde_json::from_slice(response_body(&logs)).unwrap();
    assert_eq!(logs["schema_version"], 1);
    assert!(!logs["entries"].as_array().unwrap().is_empty());

    let events = raw_control_request(
        api_port,
        b"GET /spike/events?limit=50 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    let events: serde_json::Value = serde_json::from_slice(response_body(&events)).unwrap();
    assert!(
        events["events"].as_array().unwrap().iter().any(|event| {
            event["kind"] == "group.selected" && event["data"]["member"] == "REJECT"
        })
    );
    let sequence = events["sequence"].as_u64().unwrap();

    let mut event_stream = TcpStream::connect(loopback(api_port)).await.unwrap();
    event_stream
        .write_all(
            format!(
                "GET /spike/events/stream?after={sequence} HTTP/1.1\r\nHost: localhost\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let stream_head = read_until_marker(&mut event_stream, Vec::new(), b"\r\n\r\n").await;
    assert!(stream_head.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(
        String::from_utf8_lossy(&stream_head)
            .to_ascii_lowercase()
            .contains("content-type: text/event-stream")
    );
    let select_direct = br#"{"group":"G","member":"DIRECT"}"#;
    let select_direct_request = format!(
        "POST /spike/select HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
        select_direct.len(),
        String::from_utf8_lossy(select_direct)
    );
    let selection = raw_control_request(api_port, select_direct_request.as_bytes()).await;
    assert!(selection.starts_with(b"HTTP/1.1 200 OK\r\n"));
    let selection_json: serde_json::Value =
        serde_json::from_slice(response_body(&selection)).unwrap();
    assert!(selection_json["active_retest"].is_object());
    let event = read_until_marker(&mut event_stream, stream_head, b"event: group.selected").await;
    assert!(String::from_utf8_lossy(&event).contains(r#""member":"DIRECT""#));

    let select_retest = br#"{"member":"REJECT","retest_active":false}"#;
    let select_retest_request = format!(
        "PUT /spike/groups/G/select HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        select_retest.len(),
        String::from_utf8_lossy(select_retest)
    );
    let selection = raw_control_request(api_port, select_retest_request.as_bytes()).await;
    assert!(selection.starts_with(b"HTTP/1.1 200 OK\r\n"));
    let selection: serde_json::Value = serde_json::from_slice(response_body(&selection)).unwrap();
    assert!(selection.get("active_retest").is_none());

    let test_body = br#"{"group":"G","member":"REJECT"}"#;
    let start_test = format!(
        "POST /spike/group-tests HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        test_body.len(),
        String::from_utf8_lossy(test_body)
    );
    let started = raw_control_request(api_port, start_test.as_bytes()).await;
    assert!(started.starts_with(b"HTTP/1.1 202 Accepted\r\n"));
    let started: serde_json::Value = serde_json::from_slice(response_body(&started)).unwrap();
    let task_id = started["id"].as_u64().unwrap();
    assert_eq!(started["status"], "queued");
    assert!(
        started["task_namespace"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
    );
    assert_eq!(started["update_sequence"], 1);
    assert_eq!(started["requested_member"], "REJECT");
    assert_eq!(started["targets"][0], "REJECT");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let completed = loop {
        let request =
            format!("GET /spike/group-tests/{task_id} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let response = raw_control_request(api_port, request.as_bytes()).await;
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
        let task: serde_json::Value = serde_json::from_slice(response_body(&response)).unwrap();
        if task["status"] == "completed" {
            break task;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "group test task did not complete: {task}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(completed["total"], 1);
    assert_eq!(completed["completed"], 1);
    assert_eq!(completed["result_ok"], false);
    assert_eq!(completed["results"][0]["member"], "REJECT");
    assert_eq!(completed["results"][0]["ok"], false);
    assert!(completed["results"][0]["tested_at_unix_ms"].is_u64());
    assert!(completed["update_sequence"].as_u64().unwrap() > 1);

    let tasks = raw_control_request(
        api_port,
        b"GET /spike/group-tests?limit=1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert!(tasks.starts_with(b"HTTP/1.1 200 OK\r\n"));
    let tasks: serde_json::Value = serde_json::from_slice(response_body(&tasks)).unwrap();
    assert_eq!(tasks["schema_version"], 1);
    assert_eq!(tasks["tasks"][0]["id"], task_id);
    assert_eq!(tasks["active_tasks"].as_array().unwrap().len(), 0);

    let metrics_json = raw_control_request(
        api_port,
        b"GET /spike/metrics.json HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert!(metrics_json.starts_with(b"HTTP/1.1 200 OK\r\n"));
    let metrics_json: serde_json::Value =
        serde_json::from_slice(response_body(&metrics_json)).unwrap();
    assert_eq!(metrics_json["schema_version"], 1);
    assert_eq!(metrics_json["ok"], true);
    assert_eq!(metrics_json["revision"], 1);
    assert!(metrics_json["events"]["sequence"].as_u64().unwrap() > 0);
    assert_eq!(metrics_json["group_tests"]["completed"], 1);
    assert!(metrics_json["traffic"]["upload_bytes_total"].is_u64());
    assert!(metrics_json["traffic"]["download_bytes_total"].is_u64());
    assert!(metrics_json["traffic"]["upload_bytes_per_second"].is_u64());
    assert!(metrics_json["traffic"]["download_bytes_per_second"].is_u64());
    assert!(metrics_json["traffic"]["sampled_at_unix_ms"].is_u64());
    assert!(metrics_json["dns"]["stale_cache_entries"].is_u64());
    assert!(metrics_json["dns"]["refreshing_entries"].is_u64());
    assert!(metrics_json["dns"]["refresh_successes_total"].is_u64());
    assert!(metrics_json["dns"]["refresh_failures_total"].is_u64());
    assert_eq!(metrics_json["latency"]["group_probe"]["count"], 1);
    assert!(metrics_json["smart_tcp_retransmissions"]["samples_total"].is_u64());
    let session_pools = metrics_json["session_pools"].as_array().unwrap();
    assert_eq!(session_pools.len(), 13);
    assert!(session_pools.iter().all(|pool| {
        pool["max_keys"].as_u64().unwrap() > 0
            && pool["max_sessions_per_key"].as_u64().unwrap() > 0
            && pool["keys"].is_u64()
            && pool["sessions"].is_u64()
            && pool["reuses_total"].is_u64()
            && pool["failures_total"].is_u64()
    }));
    assert_eq!(
        metrics_json["latency"]["group_probe"]["buckets"]
            .as_array()
            .unwrap()
            .len(),
        12
    );

    let prometheus = raw_control_request(
        api_port,
        b"GET /spike/metrics HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert!(prometheus.starts_with(b"HTTP/1.1 200 OK\r\n"));
    let prometheus_headers = String::from_utf8_lossy(
        &prometheus[..prometheus
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap()],
    );
    assert!(prometheus_headers.contains("text/plain; version=0.0.4"));
    let prometheus = String::from_utf8_lossy(response_body(&prometheus));
    assert!(prometheus.contains("spike_runtime_revision 1\n"));
    assert!(prometheus.contains("spike_group_test_tasks{status=\"completed\"} 1\n"));
    assert!(prometheus.contains("spike_traffic_upload_bytes_total "));
    assert!(prometheus.contains("spike_traffic_download_bytes_total "));
    assert!(prometheus.contains("spike_traffic_upload_bytes_per_second "));
    assert!(prometheus.contains("spike_traffic_download_bytes_per_second "));
    assert!(prometheus.contains("spike_outbound_connect_duration_seconds_bucket{le=\"0.005\"}"));
    assert!(prometheus.contains("spike_first_remote_byte_duration_seconds_count "));
    assert!(prometheus.contains("spike_smart_tcp_retransmission_samples_total "));
    assert!(prometheus.contains("spike_group_probe_duration_seconds_count 1\n"));

    let provider_refresh = raw_control_request(
        api_port,
        b"POST /spike/providers/refresh HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    assert!(provider_refresh.starts_with(b"HTTP/1.1 409 Conflict\r\n"));
    let provider_refresh: serde_json::Value =
        serde_json::from_slice(response_body(&provider_refresh)).unwrap();
    assert!(
        provider_refresh["error"]
            .as_str()
            .unwrap()
            .contains("no remote")
    );

    let provider_refresh_task = raw_control_request(
        api_port,
        b"POST /spike/provider-refreshes HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    assert!(provider_refresh_task.starts_with(b"HTTP/1.1 409 Conflict\r\n"));

    let missing_provider_refresh_task = raw_control_request(
        api_port,
        b"GET /spike/provider-refreshes/999 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert!(missing_provider_refresh_task.starts_with(b"HTTP/1.1 404 Not Found\r\n"));

    for (request, status, silent_rejection_allowed) in [
        (
            "POST /spike/select HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n".to_string(),
            "400",
            true,
        ),
        (
            "POST /spike/select HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_string(),
            "400",
            false,
        ),
        (
            format!(
                "POST /spike/select HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
                1024 * 1024 + 1
            ),
            "413",
            false,
        ),
    ] {
        let response = raw_control_request(api_port, request.as_bytes()).await;
        assert!(
            (silent_rejection_allowed && response.is_empty())
                || response.starts_with(format!("HTTP/1.1 {status} ").as_bytes()),
            "request={request:?} response={}",
            String::from_utf8_lossy(&response)
        );
    }

    // A persistent proxy connection must route each absolute-form request to its own authority.
    let first_upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let first_port = first_upstream.local_addr().unwrap().port();
    let second_upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let second_port = second_upstream.local_addr().unwrap().port();
    let first_server = tokio::spawn(async move {
        let (mut socket, _) = first_upstream.accept().await.unwrap();
        let mut request = Vec::new();
        loop {
            let mut chunk = [0_u8; 1024];
            let read = socket.read(&mut chunk).await.unwrap();
            assert!(read > 0, "proxy closed before completing request headers");
            request.extend_from_slice(&chunk[..read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
            assert!(
                request.len() <= 16 * 1024,
                "forwarded headers are too large"
            );
        }
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            .await
            .unwrap();
        request
    });
    let second_server = tokio::spawn(async move {
        let (mut socket, _) = second_upstream.accept().await.unwrap();
        let mut request = Vec::new();
        loop {
            let mut chunk = [0_u8; 1024];
            let read = socket.read(&mut chunk).await.unwrap();
            assert!(read > 0, "proxy closed before completing request headers");
            request.extend_from_slice(&chunk[..read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
            assert!(
                request.len() <= 16 * 1024,
                "forwarded headers are too large"
            );
        }
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nTWO")
            .await
            .unwrap();
        request
    });

    let mut proxy = TcpStream::connect(loopback(http_port)).await.unwrap();
    let pipelined = format!(
        "GET http://127.0.0.1:{first_port}/first HTTP/1.1\r\nHost: first.invalid\r\n\r\n\
         GET http://127.0.0.1:{second_port}/second HTTP/1.1\r\nHost: second.invalid\r\n\r\n"
    );
    proxy.write_all(pipelined.as_bytes()).await.unwrap();
    proxy.shutdown().await.unwrap();
    let response = read_to_end_with_timeout(&mut proxy).await;
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert_eq!(
        response
            .windows(b"HTTP/1.1 200 OK\r\n".len())
            .filter(|window| *window == b"HTTP/1.1 200 OK\r\n")
            .count(),
        2
    );

    let first_request = tokio::time::timeout(Duration::from_secs(3), first_server)
        .await
        .unwrap()
        .unwrap();
    let first_request = String::from_utf8(first_request).unwrap();
    assert!(first_request.starts_with("GET /first HTTP/1.1\r\n"));
    assert!(first_request.contains(&format!("Host: 127.0.0.1:{first_port}\r\n")));
    assert!(!first_request.contains("/second"));
    assert!(!first_request.contains("second.invalid"));
    let second_request = tokio::time::timeout(Duration::from_secs(3), second_server)
        .await
        .unwrap()
        .unwrap();
    let second_request = String::from_utf8(second_request).unwrap();
    assert!(second_request.starts_with("GET /second HTTP/1.1\r\n"));
    assert!(second_request.contains(&format!("Host: 127.0.0.1:{second_port}\r\n")));
    assert!(!second_request.contains("/first"));
    assert!(!second_request.contains("first.invalid"));
}
