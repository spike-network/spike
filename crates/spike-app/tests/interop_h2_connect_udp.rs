#![cfg(feature = "interop-h2-connect")]

#[path = "support/interop.rs"]
mod interop;

use spike_core::runtime::h2_connect_interop::{
    ClientFingerprint, DialOptions, H2ConnectConfig, dial_h2_connect_udp,
};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const REFERENCE_GO_VERSION: &str = "go1.26.5";

struct ReferenceServer {
    child: Child,
    binary: PathBuf,
    owns_binary: bool,
    log_path: PathBuf,
    port: u16,
    certificate: PathBuf,
    private_key: PathBuf,
}

impl ReferenceServer {
    async fn start(advertise: bool, fragment_output: bool) -> Self {
        let root = interop::manifest_dir();
        let reference = root.join("testdata/interop/h2-connect-udp-reference");
        let certificate = root.join("testdata/interop/hy2-server.crt");
        let private_key = root.join("testdata/interop/hy2-server.key");
        let (binary, owns_binary) =
            if let Some(binary) = std::env::var_os("SPIKE_INTEROP_H2_CONNECT_UDP_REFERENCE") {
                let binary = PathBuf::from(binary);
                assert!(
                    binary.is_file(),
                    "prebuilt reference is not a file: {binary:?}"
                );
                (binary, false)
            } else {
                let binary = std::env::temp_dir().join(unique_name("h2-connect-udp-reference"));
                let version = Command::new("go").arg("version").output().unwrap();
                assert!(version.status.success());
                assert!(
                    String::from_utf8_lossy(&version.stdout).contains(REFERENCE_GO_VERSION),
                    "reference fixture requires {REFERENCE_GO_VERSION}: {}",
                    String::from_utf8_lossy(&version.stdout)
                );
                let build = Command::new("go")
                    .current_dir(&reference)
                    .args(["build", "-trimpath", "-o"])
                    .arg(&binary)
                    .arg(".")
                    .output()
                    .unwrap();
                assert!(
                    build.status.success(),
                    "reference build failed: {}",
                    String::from_utf8_lossy(&build.stderr)
                );
                (binary, true)
            };

        let port = reserve_tcp_port();
        let log_dir = std::env::var_os("SPIKE_INTEROP_LOG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("spike-interop-logs"));
        std::fs::create_dir_all(&log_dir).unwrap();
        let log_path = log_dir.join(unique_name("h2-connect-udp-reference.log"));
        let log = std::fs::File::create(&log_path).unwrap();
        let mut command = Command::new(&binary);
        command
            .arg(format!("127.0.0.1:{port}"))
            .arg(&certificate)
            .arg(&private_key)
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log);
        if !advertise {
            command.env("SPIKE_H2_CONNECT_UDP_NO_EXTENDED_CONNECT", "1");
        }
        if fragment_output {
            command.env("SPIKE_H2_CONNECT_UDP_FRAGMENT_OUTPUT", "1");
        }
        let child = command.spawn().unwrap();
        let mut server = Self {
            child,
            binary,
            owns_binary,
            log_path,
            port,
            certificate,
            private_key,
        };
        server.wait_until_ready().await;
        server
    }

    async fn wait_until_ready(&mut self) {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port));
        for _ in 0..200 {
            if TcpStream::connect(address).await.is_ok() {
                return;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("reference server exited during startup: {status}");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("reference server did not listen on {address}");
    }

    fn restart(&mut self) {
        self.stop_child();
        let log = std::fs::OpenOptions::new()
            .append(true)
            .open(&self.log_path)
            .unwrap();
        self.child = Command::new(&self.binary)
            .arg(format!("127.0.0.1:{}", self.port))
            .arg(&self.certificate)
            .arg(&self.private_key)
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
    }

    async fn wait_after_restart(&mut self) {
        self.wait_until_ready().await;
    }

    fn read_log(&self) -> String {
        std::fs::read_to_string(&self.log_path).unwrap()
    }

    fn stop_child(&mut self) {
        if self.child.try_wait().unwrap().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

struct SpikeProcess {
    child: Child,
    profile: PathBuf,
    socks_port: u16,
}

impl SpikeProcess {
    async fn start(reference_port: u16) -> Self {
        let profile = write_spike_profile(reference_port);
        let http_port = reserve_tcp_port();
        let socks_port = reserve_tcp_port();
        let child = Command::new(interop::spike_binary())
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
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut process = Self {
            child,
            profile,
            socks_port,
        };
        process.wait_until_ready().await;
        process
    }

    async fn wait_until_ready(&mut self) {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, self.socks_port));
        for _ in 0..200 {
            if TcpStream::connect(address).await.is_ok() {
                return;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("Spike exited before listener startup: {status}");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("Spike SOCKS5 listener on {address} did not become ready");
    }
}

impl Drop for SpikeProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

impl Drop for ReferenceServer {
    fn drop(&mut self) {
        self.stop_child();
        if self.owns_binary {
            let _ = std::fs::remove_file(&self.binary);
        }
    }
}

struct UdpEcho {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl UdpEcho {
    async fn start() -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let mut buffer = vec![0_u8; 65_535];
            while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
                if socket.send_to(&buffer[..length], peer).await.is_err() {
                    break;
                }
            }
        });
        Self { port, task }
    }
}

impl Drop for UdpEcho {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Go 1.26.5; run only in the dedicated HTTP/2 CONNECT interop job"]
async fn h2_connect_udp_interoperates_with_reference_server() {
    let mut reference = ReferenceServer::start(true, true).await;
    let first = UdpEcho::start().await;
    let second = UdpEcho::start().await;
    let config = config(reference.port, "mock-pass");
    let first_tunnel =
        dial_h2_connect_udp(&config, "127.0.0.1", first.port, DialOptions::default())
            .await
            .unwrap();
    let second_tunnel =
        dial_h2_connect_udp(&config, "127.0.0.1", second.port, DialOptions::default())
            .await
            .unwrap();
    let (mut first_send, mut first_recv) = first_tunnel.split();
    let (mut second_send, mut second_recv) = second_tunnel.split();

    first_send.send_datagram(b"first-a").await.unwrap();
    second_send.send_datagram(b"second").await.unwrap();
    first_send.send_datagram(b"first-b").await.unwrap();
    assert_eq!(first_recv.recv_datagram().await.unwrap(), b"first-a");
    assert_eq!(second_recv.recv_datagram().await.unwrap(), b"second");
    assert_eq!(first_recv.recv_datagram().await.unwrap(), b"first-b");

    drop((first_send, first_recv, second_send, second_recv));
    reference.restart();
    reference.wait_after_restart().await;
    let recovered = dial_h2_connect_udp(&config, "127.0.0.1", first.port, DialOptions::default())
        .await
        .unwrap();
    let (mut recovered_send, mut recovered_recv) = recovered.split();
    recovered_send
        .send_datagram(b"after-restart")
        .await
        .unwrap();
    assert_eq!(
        recovered_recv.recv_datagram().await.unwrap(),
        b"after-restart"
    );
    let log = reference.read_log();
    assert_eq!(
        log.matches("reference h2 CONNECT-UDP server listening")
            .count(),
        2,
        "server was not restarted exactly once: {log}"
    );
    assert!(
        connection_reused_for_two_streams(&log),
        "two targets did not share the first session: {log}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Go 1.26.5; run only in the dedicated HTTP/2 CONNECT interop job"]
async fn h2_connect_udp_rejects_auth_and_missing_extended_connect() {
    let echo = UdpEcho::start().await;
    let wrong_auth = ReferenceServer::start(true, false).await;
    let error = match dial_h2_connect_udp(
        &config(wrong_auth.port, "wrong-pass"),
        "127.0.0.1",
        echo.port,
        DialOptions::default(),
    )
    .await
    {
        Ok(_) => panic!("wrong credentials unexpectedly opened CONNECT-UDP"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("407"), "{error:#}");

    let no_setting = ReferenceServer::start(false, false).await;
    let error = match dial_h2_connect_udp(
        &config(no_setting.port, "mock-pass"),
        "127.0.0.1",
        echo.port,
        DialOptions::default(),
    )
    .await
    {
        Ok(_) => panic!("server without extended CONNECT unexpectedly succeeded"),
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("did not advertise extended CONNECT"),
        "{error:#}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Go 1.26.5; run only through the opt-in endurance runner"]
async fn h2_connect_udp_endurance() {
    let mut reference = ReferenceServer::start(true, true).await;
    let echo = UdpEcho::start().await;
    let process = SpikeProcess::start(reference.port).await;
    let mut schedule = interop::SoakSchedule::start().await;
    let concurrency = interop::soak_concurrency();
    let restart_every = interop::soak_restart_every();
    let mut restarts = 0usize;

    while schedule.should_run() {
        let iteration = schedule.iteration();
        let mut tasks = tokio::task::JoinSet::new();
        for operation in 0..concurrency {
            let socks_port = process.socks_port;
            let echo_port = echo.port;
            tasks.spawn(async move {
                let payload = format!("h2-udp-endurance-{iteration}-{operation}").into_bytes();
                assert_socks5_udp_round_trip(socks_port, echo_port, &payload).await;
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
        schedule.complete_iteration();

        if schedule.iteration().is_multiple_of(restart_every) && schedule.has_more_work() {
            reference.restart();
            reference.wait_after_restart().await;
            assert_socks5_udp_round_trip(process.socks_port, echo.port, b"restart-recovery").await;
            restarts += 1;
        }
        schedule.begin_measurement_if_ready().await;
    }
    let iterations = schedule.iteration();
    assert!(restarts > 0 || iterations <= restart_every);
    schedule.finish().await;
    drop(process);
}

async fn assert_socks5_udp_round_trip(socks_port: u16, echo_port: u16, payload: &[u8]) {
    let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))
        .await
        .unwrap();
    control.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting = [0_u8; 2];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [0x05, 0x00]);

    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let relay_port = read_socks5_reply_port(&mut control).await;
    let mut packet = vec![0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1];
    packet.extend_from_slice(&echo_port.to_be_bytes());
    packet.extend_from_slice(payload);
    client
        .send_to(&packet, (Ipv4Addr::LOCALHOST, relay_port))
        .await
        .unwrap();

    let mut response = vec![0_u8; 65_535];
    let length = tokio::time::timeout(Duration::from_secs(10), client.recv(&mut response))
        .await
        .expect("h2 CONNECT-UDP response timed out")
        .unwrap();
    response.truncate(length);
    assert!(response.len() >= 10 && response[..4] == [0x00, 0x00, 0x00, 0x01]);
    assert_eq!(&response[10..], payload);
}

async fn read_socks5_reply_port(control: &mut TcpStream) -> u16 {
    let mut head = [0_u8; 4];
    control.read_exact(&mut head).await.unwrap();
    assert_eq!(head[..3], [0x05, 0x00, 0x00]);
    let address_length = match head[3] {
        0x01 => 4,
        0x04 => 16,
        address_type => panic!("unexpected SOCKS5 reply address type {address_type}"),
    };
    let mut address_and_port = vec![0_u8; address_length + 2];
    control.read_exact(&mut address_and_port).await.unwrap();
    u16::from_be_bytes([
        address_and_port[address_length],
        address_and_port[address_length + 1],
    ])
}

fn write_spike_profile(reference_port: u16) -> PathBuf {
    let path = std::env::temp_dir().join(unique_name("spike.conf"));
    std::fs::write(
        &path,
        format!(
            "[General]\nloglevel = error\n[Proxy]\nReference = h2-connect, 127.0.0.1, {reference_port}, username=mock-user, password=mock-pass, sni=hysteria.test, skip-cert-verify=true, udp-relay=true, max-streams=8\n[Rule]\nFINAL,Reference\n"
        ),
    )
    .unwrap();
    path
}

fn config(port: u16, password: &str) -> H2ConnectConfig {
    H2ConnectConfig {
        server: "127.0.0.1".into(),
        port,
        username: Some("mock-user".into()),
        password: Some(password.into()),
        sni: Some("hysteria.test".into()),
        skip_cert_verify: true,
        server_cert_fingerprint_sha256: None,
        alpn: vec!["h2".into()],
        client_identity: None,
        server_cert_verify_name: None,
        // The profile default, matching the generated reference profile.
        client_fingerprint: ClientFingerprint::Apple26,
        headers: None,
        max_streams: 8,
        trust_tunnel: false,
        client_random: None,
    }
}

fn connection_reused_for_two_streams(log: &str) -> bool {
    let mut first = std::collections::BTreeSet::new();
    let mut second = std::collections::BTreeSet::new();
    for line in log.lines() {
        let Some(connection) = line
            .split("connection=")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
        else {
            continue;
        };
        if line.contains("stream=1 target=") {
            first.insert(connection);
        }
        if line.contains("stream=2 target=") {
            second.insert(connection);
        }
    }
    first.iter().any(|connection| second.contains(connection))
}

fn reserve_tcp_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn unique_name(suffix: &str) -> String {
    format!(
        "spike-interop-h2-connect-udp-{}-{}-{suffix}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}
