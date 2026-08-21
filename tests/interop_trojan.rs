#![cfg(feature = "interop-trojan")]

#[path = "support/interop.rs"]
mod interop;

use interop::{DockerNetwork, DockerService, DockerServiceSpec, PublishedPort};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const ORIGIN_HOST: &str = "origin.test";
const TROJAN_HOST: &str = "trojan.test";
const HOST_ECHO_NAME: &str = "host.test";
const PASSWORD: &str = "interop-password";
const WRONG_PASSWORD: &str = "wrong-password";
const UDP_ECHO_PORT: u16 = 7777;
const CONCURRENT_TCP_STREAMS: usize = 16;
const CONCURRENT_UDP_STREAMS: usize = 8;

#[derive(Clone, Copy, Debug)]
enum Transport {
    Tls,
    WebSocket,
}

impl Transport {
    fn label(self) -> &'static str {
        match self {
            Self::Tls => "TLS",
            Self::WebSocket => "WebSocket",
        }
    }

    fn profile_options(self) -> &'static str {
        match self {
            Self::Tls => "",
            Self::WebSocket => ", ws=true, ws-path=/ws",
        }
    }
}

struct SpikeProcess {
    child: Child,
    profile: PathBuf,
    http_port: u16,
    socks_port: u16,
}

impl SpikeProcess {
    async fn start(
        server_port: u16,
        password: &str,
        skip_cert_verify: bool,
        transport: Transport,
    ) -> Self {
        Self::start_configured(
            "127.0.0.1",
            server_port,
            password,
            skip_cert_verify,
            transport,
            None,
        )
        .await
    }

    async fn start_chained(underlying_port: u16) -> Self {
        Self::start_configured(
            TROJAN_HOST,
            443,
            PASSWORD,
            true,
            Transport::Tls,
            Some(underlying_port),
        )
        .await
    }

    async fn start_configured(
        server_host: &str,
        server_port: u16,
        password: &str,
        skip_cert_verify: bool,
        transport: Transport,
        underlying_port: Option<u16>,
    ) -> Self {
        let http_port = reserve_tcp_port();
        let mut socks_port = reserve_tcp_port();
        while socks_port == http_port {
            socks_port = reserve_tcp_port();
        }
        let profile = write_profile(
            server_host,
            server_port,
            password,
            skip_cert_verify,
            transport,
            underlying_port,
        );
        let tcp_idle_timeout = interop::tcp_idle_timeout_seconds();
        let child = Command::new(env!("CARGO_BIN_EXE_spike"))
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
                "--tcp-idle-timeout",
                &tcp_idle_timeout,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut process = Self {
            child,
            profile,
            http_port,
            socks_port,
        };
        process.wait_until_ready().await;
        process
    }

    async fn wait_until_ready(&mut self) {
        for port in [self.http_port, self.socks_port] {
            let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            for _ in 0..200 {
                if TcpStream::connect(address).await.is_ok() {
                    break;
                }
                if let Some(status) = self.child.try_wait().unwrap() {
                    panic!("Spike exited before listener startup: {status}");
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                TcpStream::connect(address).await.is_ok(),
                "Spike listener on {address} did not become ready"
            );
        }
    }
}

impl Drop for SpikeProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker; run only in the dedicated Trojan interop job"]
async fn trojan_tls_udp_websocket_auth_and_certificate_interoperate() {
    let network = DockerNetwork::start("trojan", false).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fixture = |name: &str| root.join("testdata/interop").join(name);

    let origin = DockerService::start(
        DockerServiceSpec::new(
            "trojan-origin",
            interop::reference_image("nginx-smoke").unwrap(),
        )
        .network(&network)
        .network_alias(ORIGIN_HOST)
        .mount_read_only(
            fixture("nginx-dual-stack.conf"),
            "/etc/nginx/conf.d/default.conf",
        ),
    )
    .unwrap();

    let plain = start_trojan_service(
        &network,
        "trojan-tls",
        fixture("trojan-go.json"),
        &fixture,
        None,
    );
    let websocket = start_trojan_service(
        &network,
        "trojan-websocket",
        fixture("trojan-go-websocket.json"),
        &fixture,
        None,
    );
    let underlying = DockerService::start(
        DockerServiceSpec::new(
            "trojan-underlying",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::tcp(8080))
        .command(["-L", "http://:8080"]),
    )
    .unwrap();
    plain.wait_for_tcp(443, Duration::from_secs(20)).unwrap();
    websocket
        .wait_for_tcp(443, Duration::from_secs(20))
        .unwrap();
    underlying
        .wait_for_tcp(8080, Duration::from_secs(20))
        .unwrap();

    let udp_echo = start_udp_echo(&network, "trojan-udp-echo");
    for (transport, service) in [(Transport::Tls, &plain), (Transport::WebSocket, &websocket)] {
        let server_port = service.host_port(PublishedPort::tcp(443)).unwrap();
        let spike = SpikeProcess::start(server_port, PASSWORD, true, transport).await;
        assert_tcp_round_trip(spike.http_port, transport.label()).await;
        assert_udp_round_trip(spike.socks_port, UDP_ECHO_PORT, transport.label()).await;
    }

    let plain_port = plain.host_port(PublishedPort::tcp(443)).unwrap();
    let wrong_password =
        SpikeProcess::start(plain_port, WRONG_PASSWORD, true, Transport::Tls).await;
    assert_wrong_password_rejected(wrong_password.http_port).await;
    drop(wrong_password);

    let verified = SpikeProcess::start(plain_port, PASSWORD, false, Transport::Tls).await;
    assert_connect_status(verified.http_port, 502, "untrusted certificate").await;
    drop(verified);

    let underlying_port = underlying.host_port(PublishedPort::tcp(8080)).unwrap();
    let resilient = SpikeProcess::start_chained(underlying_port).await;
    let mut tcp_tasks = tokio::task::JoinSet::new();
    for index in 0..CONCURRENT_TCP_STREAMS {
        let spike_port = resilient.http_port;
        tcp_tasks.spawn(async move {
            let tunnel =
                open_tcp_tunnel(spike_port, &format!("concurrent Trojan TCP {index}")).await;
            (index, tunnel)
        });
    }
    let mut concurrent_tunnels = Vec::with_capacity(CONCURRENT_TCP_STREAMS);
    while let Some(result) = tcp_tasks.join_next().await {
        concurrent_tunnels.push(result.unwrap());
    }
    concurrent_tunnels.sort_by_key(|(index, _)| *index);

    let mut udp_tasks = tokio::task::JoinSet::new();
    for index in 0..CONCURRENT_UDP_STREAMS {
        let socks_port = resilient.socks_port;
        udp_tasks.spawn(async move {
            assert_udp_round_trip(
                socks_port,
                UDP_ECHO_PORT,
                &format!("concurrent Trojan UDP {index}"),
            )
            .await;
        });
    }
    while let Some(result) = udp_tasks.join_next().await {
        result.unwrap();
    }

    let ((_, long_lived), remaining_tunnels) = concurrent_tunnels.split_first_mut().unwrap();
    assert_tcp_keepalive_round_trip(long_lived, "long-lived Trojan before idle").await;
    for (index, tunnel) in remaining_tunnels {
        assert_tcp_tunnel_round_trip(tunnel, &format!("concurrent Trojan TCP {index}")).await;
    }
    tokio::time::sleep(long_lived_idle()).await;
    assert_tcp_tunnel_round_trip(long_lived, "long-lived Trojan after idle").await;

    restart_service(&plain);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_tcp_round_trip(resilient.http_port, "Trojan after server restart").await;
    assert_udp_round_trip(
        resilient.socks_port,
        UDP_ECHO_PORT,
        "Trojan UDP after server restart",
    )
    .await;
    drop(resilient);
    let udp_log = std::fs::read_to_string(udp_echo.stop().unwrap()).unwrap();
    assert!(udp_log.contains("nicolaka/netshoot:v0.14@sha256:"));

    let plain_log = std::fs::read_to_string(plain.stop().unwrap()).unwrap();
    assert!(
        plain_log.contains("p4gefau1t/trojan-go:v0.10.6@sha256:"),
        "{plain_log}"
    );
    let websocket_log = std::fs::read_to_string(websocket.stop().unwrap()).unwrap();
    assert!(
        websocket_log.contains("p4gefau1t/trojan-go:v0.10.6@sha256:"),
        "{websocket_log}"
    );
    let underlying_log = std::fs::read_to_string(underlying.stop().unwrap()).unwrap();
    assert!(
        underlying_log.contains("gogost/gost:3.2.6@sha256:"),
        "{underlying_log}"
    );
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert!(origin_log.contains("GET / HTTP/1.1"), "{origin_log}");
    network.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Docker; run only through the opt-in endurance runner"]
async fn trojan_tcp_udp_endurance() {
    let network = DockerNetwork::start("trojan-endurance", false).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fixture = |name: &str| root.join("testdata/interop").join(name);
    let origin = DockerService::start(
        DockerServiceSpec::new(
            "trojan-endurance-origin",
            interop::reference_image("nginx-smoke").unwrap(),
        )
        .network(&network)
        .network_alias(ORIGIN_HOST)
        .mount_read_only(
            fixture("nginx-dual-stack.conf"),
            "/etc/nginx/conf.d/default.conf",
        ),
    )
    .unwrap();
    let plain_host_port = reserve_tcp_port();
    let plain = start_trojan_service(
        &network,
        "trojan-endurance-tls",
        fixture("trojan-go.json"),
        &fixture,
        Some(plain_host_port),
    );
    let websocket_host_port = reserve_tcp_port();
    let websocket = start_trojan_service(
        &network,
        "trojan-endurance-websocket",
        fixture("trojan-go-websocket.json"),
        &fixture,
        Some(websocket_host_port),
    );
    let underlying_host_port = reserve_tcp_port();
    let underlying = DockerService::start(
        DockerServiceSpec::new(
            "trojan-endurance-underlying",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish_host(
            PublishedPort::tcp(8080),
            Ipv4Addr::LOCALHOST.to_string(),
            underlying_host_port,
        )
        .command(["-L", "http://:8080"]),
    )
    .unwrap();
    plain.wait_for_tcp(443, Duration::from_secs(20)).unwrap();
    websocket
        .wait_for_tcp(443, Duration::from_secs(20))
        .unwrap();
    underlying
        .wait_for_tcp(8080, Duration::from_secs(20))
        .unwrap();

    let udp_echo = start_udp_echo(&network, "trojan-endurance-udp");
    let processes = [
        (
            "TLS",
            SpikeProcess::start(
                plain.host_port(PublishedPort::tcp(443)).unwrap(),
                PASSWORD,
                true,
                Transport::Tls,
            )
            .await,
        ),
        (
            "WebSocket",
            SpikeProcess::start(
                websocket.host_port(PublishedPort::tcp(443)).unwrap(),
                PASSWORD,
                true,
                Transport::WebSocket,
            )
            .await,
        ),
        (
            "HTTP underlying",
            SpikeProcess::start_chained(underlying.host_port(PublishedPort::tcp(8080)).unwrap())
                .await,
        ),
    ];

    let mut long_lived =
        open_tcp_tunnel(processes[2].1.http_port, "Trojan endurance live stream").await;
    assert_tcp_keepalive_round_trip(&mut long_lived, "Trojan endurance before idle").await;
    tokio::time::sleep(Duration::from_secs(interop::soak_idle_seconds())).await;
    assert_tcp_keepalive_round_trip(&mut long_lived, "Trojan endurance after idle").await;
    drop(long_lived);

    let configured_iterations = interop::soak_iterations();
    let measurement_duration = interop::soak_duration();
    let warmup_deadline =
        interop::soak_warmup_duration().map(|duration| tokio::time::Instant::now() + duration);
    let mut measurement_started = warmup_deadline.is_none();
    let mut workload_deadline = None;
    if measurement_started {
        interop::begin_soak_resource_baseline().await;
        workload_deadline =
            measurement_duration.map(|duration| tokio::time::Instant::now() + duration);
    }
    let concurrency = interop::soak_concurrency();
    let restart_every = interop::soak_restart_every();
    let mut restarts = 0usize;
    let mut iterations = 0usize;
    loop {
        let workload_finished = workload_deadline
            .map(|deadline| tokio::time::Instant::now() >= deadline)
            .unwrap_or(measurement_started && iterations >= configured_iterations);
        if iterations > 0 && workload_finished {
            break;
        }
        let iteration = iterations;
        let mut operations = tokio::task::JoinSet::new();
        for (mode, process) in &processes {
            let mode = *mode;
            for operation in 0..concurrency {
                let http_port = process.http_port;
                operations.spawn(async move {
                    assert_tcp_round_trip(
                        http_port,
                        &format!("Trojan endurance TCP {mode} {iteration}/{operation}"),
                    )
                    .await;
                });
                let socks_port = process.socks_port;
                operations.spawn(async move {
                    assert_udp_round_trip(
                        socks_port,
                        UDP_ECHO_PORT,
                        &format!("Trojan endurance UDP {mode} {iteration}/{operation}"),
                    )
                    .await;
                });
            }
        }
        while let Some(result) = operations.join_next().await {
            result.unwrap();
        }
        iterations += 1;

        let has_more_work = !measurement_started
            || workload_deadline
                .map(|deadline| tokio::time::Instant::now() < deadline)
                .unwrap_or(iterations < configured_iterations);
        if iterations.is_multiple_of(restart_every) && has_more_work {
            restart_service(&plain);
            restart_service(&websocket);
            restart_service(&underlying);
            tokio::time::sleep(Duration::from_secs(1)).await;
            for (mode, process) in &processes {
                assert_tcp_round_trip(
                    process.http_port,
                    &format!("Trojan endurance TCP {mode} restart recovery"),
                )
                .await;
                assert_udp_round_trip(
                    process.socks_port,
                    UDP_ECHO_PORT,
                    &format!("Trojan endurance UDP {mode} restart recovery"),
                )
                .await;
            }
            restarts += 1;
        }
        if !measurement_started
            && warmup_deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
        {
            interop::begin_soak_resource_baseline().await;
            measurement_started = true;
            workload_deadline =
                measurement_duration.map(|duration| tokio::time::Instant::now() + duration);
        }
    }
    assert!(restarts > 0 || iterations <= restart_every);

    interop::finish_soak_resource_window().await;

    let process_count = processes.len();
    drop(processes);
    let udp_log = std::fs::read_to_string(udp_echo.stop().unwrap()).unwrap();
    assert!(udp_log.contains("nicolaka/netshoot:v0.14@sha256:"));
    let plain_log = std::fs::read_to_string(plain.stop().unwrap()).unwrap();
    assert!(plain_log.contains("p4gefau1t/trojan-go:v0.10.6@sha256:"));
    let websocket_log = std::fs::read_to_string(websocket.stop().unwrap()).unwrap();
    assert!(websocket_log.contains("p4gefau1t/trojan-go:v0.10.6@sha256:"));
    let underlying_log = std::fs::read_to_string(underlying.stop().unwrap()).unwrap();
    assert!(underlying_log.contains("gogost/gost:3.2.6@sha256:"));
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert!(
        origin_log.matches("GET / HTTP/1.1").count()
            >= iterations * process_count * concurrency + 2,
        "{origin_log}"
    );
    network.stop().unwrap();
}

fn start_trojan_service(
    network: &DockerNetwork,
    name: &str,
    config: PathBuf,
    fixture: &impl Fn(&str) -> PathBuf,
    host_port: Option<u16>,
) -> DockerService {
    let spec = DockerServiceSpec::new(name, interop::reference_image("trojan-go").unwrap())
        .network(network)
        .network_alias(TROJAN_HOST)
        .mount_read_only(config, "/etc/trojan-go/config.json")
        .mount_read_only(fixture("trojan-server.crt"), "/etc/trojan-go/server.crt")
        .mount_read_only(fixture("trojan-server.key"), "/etc/trojan-go/server.key");
    let spec = if let Some(host_port) = host_port {
        spec.publish_host(
            PublishedPort::tcp(443),
            Ipv4Addr::LOCALHOST.to_string(),
            host_port,
        )
    } else {
        spec.publish(PublishedPort::tcp(443))
    };
    DockerService::start(spec).unwrap()
}

fn start_udp_echo(network: &DockerNetwork, name: &str) -> DockerService {
    DockerService::start(
        DockerServiceSpec::new(name, interop::reference_image("netshoot").unwrap())
            .network(network)
            .network_alias(HOST_ECHO_NAME)
            .command([
                "socat",
                "UDP4-RECVFROM:7777,fork,reuseaddr",
                "EXEC:/bin/cat",
            ]),
    )
    .unwrap()
}

fn reserve_tcp_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn long_lived_idle() -> Duration {
    std::env::var("SPIKE_INTEROP_TROJAN_IDLE_SECONDS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(Duration::from_secs(1))
}

fn restart_service(service: &DockerService) {
    let output = Command::new("docker")
        .args(["restart", service.container_id()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "docker restart failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn write_profile(
    server_host: &str,
    server_port: u16,
    password: &str,
    skip_cert_verify: bool,
    transport: Transport,
    underlying_port: Option<u16>,
) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-interop-trojan-{}-{}-{}.conf",
        transport.label().to_ascii_lowercase(),
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let underlay = underlying_port.map_or_else(String::new, |port| {
        format!("Underlay = http, 127.0.0.1, {port}\n")
    });
    let underlying =
        underlying_port.map_or_else(String::new, |_| ", underlying-proxy=Underlay".to_string());
    std::fs::write(
        &path,
        format!(
            "[General]\n\
             loglevel = error\n\
             [Proxy]\n\
             {underlay}\
             Reference = trojan, {server_host}, {server_port}, password={password}, sni={TROJAN_HOST}, skip-cert-verify={skip_cert_verify}{}{underlying}\n\
             [Rule]\n\
             FINAL,Reference\n",
            transport.profile_options()
        ),
    )
    .unwrap();
    path
}

async fn assert_tcp_round_trip(spike_port: u16, case: &str) {
    let mut stream = open_tcp_tunnel(spike_port, case).await;
    assert_tcp_tunnel_round_trip(&mut stream, case).await;
}

async fn open_tcp_tunnel(spike_port: u16, case: &str) -> TcpStream {
    let (stream, head) = connect_response(spike_port).await;
    assert_status(&head, 200, case);
    stream
}

async fn assert_tcp_tunnel_round_trip(stream: &mut TcpStream, case: &str) {
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response))
        .await
        .unwrap_or_else(|_| panic!("{case}: origin response timed out"))
        .unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 200 OK\r\n")
            && response
                .windows(b"spike-interop\n".len())
                .any(|window| window == b"spike-interop\n"),
        "{case}: {}",
        String::from_utf8_lossy(&response)
    );
}

async fn assert_tcp_keepalive_round_trip(stream: &mut TcpStream, case: &str) {
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: origin.test\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let mut chunk = [0_u8; 4096];
            let read = stream.read(&mut chunk).await.unwrap();
            assert!(read > 0, "{case}: origin closed before the response body");
            response.extend_from_slice(&chunk[..read]);
            if response
                .windows(b"spike-interop\n".len())
                .any(|window| window == b"spike-interop\n")
            {
                break;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{case}: origin response timed out"));
    assert!(
        response.starts_with(b"HTTP/1.1 200 OK\r\n"),
        "{case}: {}",
        String::from_utf8_lossy(&response)
    );
}

async fn assert_wrong_password_rejected(spike_port: u16) {
    let (mut stream, head) = connect_response(spike_port).await;
    assert_status(&head, 200, "wrong password initial tunnel");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    let read_result =
        tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response))
            .await
            .expect("Trojan-Go did not close the wrong-password connection");
    if let Err(error) = read_result {
        assert!(
            matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            ),
            "unexpected wrong-password read error: {error}"
        );
    }
    assert!(
        !response
            .windows(b"spike-interop\n".len())
            .any(|window| window == b"spike-interop\n"),
        "wrong password reached the origin: {}",
        String::from_utf8_lossy(&response)
    );
}

async fn assert_connect_status(spike_port: u16, expected: u16, case: &str) {
    let (_, head) = connect_response(spike_port).await;
    assert_status(&head, expected, case);
}

async fn connect_response(spike_port: u16) -> (TcpStream, Vec<u8>) {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, spike_port))
        .await
        .unwrap();
    stream
        .write_all(
            format!("CONNECT {ORIGIN_HOST}:80 HTTP/1.1\r\nHost: {ORIGIN_HOST}:80\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut head = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let mut chunk = [0u8; 1024];
            let read = stream.read(&mut chunk).await.unwrap();
            assert!(read > 0, "Spike closed before an HTTP response");
            head.extend_from_slice(&chunk[..read]);
            if head.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
            assert!(head.len() <= 16 * 1024, "Spike response head is too large");
        }
    })
    .await
    .expect("Spike CONNECT response timed out");
    (stream, head)
}

fn assert_status(head: &[u8], expected: u16, case: &str) {
    let head = String::from_utf8_lossy(head);
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|status| status.parse::<u16>().ok());
    assert_eq!(status, Some(expected), "{case}: {head}");
}

async fn assert_udp_round_trip(spike_port: u16, echo_port: u16, case: &str) {
    let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, spike_port))
        .await
        .unwrap();
    control.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting = [0u8; 2];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [0x05, 0x00], "{case}: greeting");

    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client_port = client.local_addr().unwrap().port();
    let mut associate = vec![0x05, 0x03, 0x00, 0x01, 127, 0, 0, 1];
    associate.extend_from_slice(&client_port.to_be_bytes());
    control.write_all(&associate).await.unwrap();
    let relay_port = read_socks5_reply_port(&mut control, case).await;

    let payload = format!("spike-trojan-udp-{case}").into_bytes();
    let mut packet = vec![0x00, 0x00, 0x00, 0x03, HOST_ECHO_NAME.len() as u8];
    packet.extend_from_slice(HOST_ECHO_NAME.as_bytes());
    packet.extend_from_slice(&echo_port.to_be_bytes());
    packet.extend_from_slice(&payload);
    client
        .send_to(&packet, (Ipv4Addr::LOCALHOST, relay_port))
        .await
        .unwrap();

    let mut response = vec![0u8; 65_535];
    let len = tokio::time::timeout(Duration::from_secs(10), client.recv(&mut response))
        .await
        .unwrap_or_else(|_| panic!("{case}: UDP response timed out"))
        .unwrap();
    response.truncate(len);
    assert_eq!(
        socks5_udp_payload(&response),
        payload,
        "{case}: UDP payload"
    );
}

async fn read_socks5_reply_port(control: &mut TcpStream, case: &str) -> u16 {
    let mut head = [0u8; 4];
    control.read_exact(&mut head).await.unwrap();
    assert_eq!(head[..3], [0x05, 0x00, 0x00], "{case} UDP ASSOCIATE");
    match head[3] {
        0x01 => {
            let mut address_and_port = [0u8; 6];
            control.read_exact(&mut address_and_port).await.unwrap();
            u16::from_be_bytes([address_and_port[4], address_and_port[5]])
        }
        0x04 => {
            let mut address_and_port = [0u8; 18];
            control.read_exact(&mut address_and_port).await.unwrap();
            u16::from_be_bytes([address_and_port[16], address_and_port[17]])
        }
        atyp => panic!("{case}: unexpected UDP ASSOCIATE address type {atyp}"),
    }
}

fn socks5_udp_payload(packet: &[u8]) -> Vec<u8> {
    assert!(packet.len() >= 4 && packet[..3] == [0x00, 0x00, 0x00]);
    let address_len = match packet[3] {
        0x01 => 4,
        0x03 => 1 + packet.get(4).copied().unwrap_or_default() as usize,
        0x04 => 16,
        atyp => panic!("unexpected SOCKS5 UDP address type {atyp}"),
    };
    let payload_offset = 4 + address_len + 2;
    assert!(packet.len() >= payload_offset);
    packet[payload_offset..].to_vec()
}
