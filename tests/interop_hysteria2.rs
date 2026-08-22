#![cfg(feature = "interop-hysteria2")]

#[path = "support/interop.rs"]
mod interop;

use interop::{DockerNetwork, DockerService, DockerServiceSpec, PublishedPort};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const ORIGIN_HOST: &str = "origin.test";
const HYSTERIA_HOST: &str = "hysteria.test";
const HOST_ECHO_NAME: &str = "host.test";
const PASSWORD: &str = "interop-password";
const HYSTERIA_PORT: u16 = 8443;
const HOP_PORT_A: u16 = 10_000;
const HOP_PORT_B: u16 = 10_001;
const SS_RELAY_PORT: u16 = 8488;

#[derive(Clone, Copy, Debug)]
enum Variant {
    Plain,
    Salamander,
}

impl Variant {
    fn label(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Salamander => "salamander",
        }
    }

    fn profile_options(self) -> &'static str {
        match self {
            Self::Plain => "",
            Self::Salamander => ", salamander-password=interop-salamander",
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
    async fn start(server_port: u16, variant: Variant) -> Self {
        Self::start_with_options(server_port, variant, PASSWORD, true, None).await
    }

    async fn start_chained(server_host: &str, server_port: u16, relay_port: u16) -> Self {
        Self::start_configured(
            server_host,
            server_port,
            Variant::Plain,
            PASSWORD,
            true,
            None,
            Some(relay_port),
        )
        .await
    }

    async fn start_with_options(
        server_port: u16,
        variant: Variant,
        password: &str,
        skip_cert_verify: bool,
        port_hopping: Option<(u16, u16)>,
    ) -> Self {
        Self::start_configured(
            "127.0.0.1",
            server_port,
            variant,
            password,
            skip_cert_verify,
            port_hopping,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)] // arguments map directly to the generated proxy fixture
    async fn start_configured(
        server_host: &str,
        server_port: u16,
        variant: Variant,
        password: &str,
        skip_cert_verify: bool,
        port_hopping: Option<(u16, u16)>,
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
            variant,
            password,
            skip_cert_verify,
            port_hopping,
            underlying_port,
        );
        let log_dir = std::env::var_os("SPIKE_INTEROP_LOG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("spike-interop-logs"));
        std::fs::create_dir_all(&log_dir).unwrap();
        let log_path = log_dir.join(format!(
            "spike-{}-{}.stderr.log",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let child = Command::new(interop::spike_binary())
            .args([
                "run",
                "--file",
                profile.to_str().unwrap(),
                "--no-profile-watch",
                "--listen",
                "127.0.0.1",
                "--http-port",
                &http_port.to_string(),
                "--socks-port",
                &socks_port.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&log_path).unwrap())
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

struct UdpEcho {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl UdpEcho {
    async fn start() -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, interop::host_udp_bind_port()))
            .await
            .unwrap();
        let port = socket.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                if socket.send_to(&buf[..len], peer).await.is_err() {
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
#[ignore = "requires Docker; run only in the dedicated Hysteria2 interop job"]
async fn hysteria2_quic_tcp_udp_and_salamander_interoperate() {
    let network = DockerNetwork::start("hysteria2", false).unwrap();
    let root = interop::manifest_dir();
    let fixture = |name: &str| root.join("testdata/interop").join(name);

    let origin = DockerService::start(
        DockerServiceSpec::new(
            "hysteria2-origin",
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

    let plain = start_hysteria_service(&network, "hysteria2-plain", false, None, &fixture);
    let salamander = start_hysteria_service(&network, "hysteria2-salamander", true, None, &fixture);
    plain
        .wait_for_udp(HYSTERIA_PORT, Duration::from_secs(30))
        .unwrap();
    salamander
        .wait_for_udp(HYSTERIA_PORT, Duration::from_secs(30))
        .unwrap();

    let udp_echo = UdpEcho::start().await;
    for (variant, service) in [(Variant::Plain, &plain), (Variant::Salamander, &salamander)] {
        let server_port = service
            .host_port(PublishedPort::udp(HYSTERIA_PORT))
            .unwrap();
        let spike = SpikeProcess::start(server_port, variant).await;
        assert_tcp_round_trip(spike.http_port, variant.label()).await;
        if matches!(variant, Variant::Plain) {
            assert_tcp_round_trip(spike.http_port, "plain reused session 2").await;
            assert_tcp_round_trip(spike.http_port, "plain reused session 3").await;
        }
        assert_udp_round_trip(spike.socks_port, udp_echo.port, variant.label()).await;
    }

    let datagram_relay = DockerService::start(
        DockerServiceSpec::new(
            "hysteria2-ss-relay",
            interop::reference_image("shadowsocks-libev").unwrap(),
        )
        .network(&network)
        .extra_host(HOST_ECHO_NAME, network.host_gateway().unwrap())
        .publish(PublishedPort::tcp(SS_RELAY_PORT))
        .publish(PublishedPort::udp(SS_RELAY_PORT))
        .command([
            "ss-server".to_string(),
            "-s".to_string(),
            "0.0.0.0".to_string(),
            "-p".to_string(),
            SS_RELAY_PORT.to_string(),
            "-k".to_string(),
            PASSWORD.to_string(),
            "-m".to_string(),
            "chacha20-ietf-poly1305".to_string(),
            "-u".to_string(),
            "-v".to_string(),
        ]),
    )
    .unwrap();
    datagram_relay
        .wait_for_tcp(SS_RELAY_PORT, Duration::from_secs(30))
        .unwrap();
    let relay_port = datagram_relay
        .host_port(PublishedPort::udp(SS_RELAY_PORT))
        .unwrap();
    let server_host = network.host_gateway().unwrap();
    let server_port = plain
        .host_port_at(PublishedPort::udp(HYSTERIA_PORT), &server_host)
        .unwrap();
    let chained = SpikeProcess::start_chained(&server_host, server_port, relay_port).await;
    assert_tcp_round_trip(
        chained.http_port,
        "Hysteria2 TCP through Shadowsocks UDP underlying",
    )
    .await;
    assert_udp_round_trip(
        chained.socks_port,
        udp_echo.port,
        "Hysteria2 UDP through Shadowsocks UDP underlying",
    )
    .await;

    // Keep the client-facing endpoint stable while the Hysteria container
    // restarts. A private UDP relay avoids Docker's published-port conntrack
    // becoming part of the recovery behavior under test.
    let relay = DockerService::start(
        DockerServiceSpec::new(
            "hysteria2-port-hopping",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::udp(HOP_PORT_A))
        .publish(PublishedPort::udp(HOP_PORT_B))
        .command([
            "-D",
            "-L",
            "udp://:10000/hysteria2-plain:8443?keepAlive=true&ttl=30s&readBufferSize=65535",
            "-L",
            "udp://:10001/hysteria2-plain:8443?keepAlive=true&ttl=30s&readBufferSize=65535",
        ]),
    )
    .unwrap();
    for port in [HOP_PORT_A, HOP_PORT_B] {
        relay.wait_for_udp(port, Duration::from_secs(20)).unwrap();
    }
    let hop_a = relay.host_port(PublishedPort::udp(HOP_PORT_A)).unwrap();
    let hop_b = relay.host_port(PublishedPort::udp(HOP_PORT_B)).unwrap();
    let restart_recovery = SpikeProcess::start(hop_a, Variant::Plain).await;
    assert_tcp_round_trip(restart_recovery.http_port, "plain before server restart").await;
    restart_service(&plain);
    plain
        .wait_for_udp(HYSTERIA_PORT, Duration::from_secs(30))
        .unwrap();
    assert_tcp_round_trip(restart_recovery.http_port, "plain after server restart").await;

    let plain_port = hop_a;
    let recovered = SpikeProcess::start(plain_port, Variant::Plain).await;
    assert_tcp_round_trip(recovered.http_port, "plain new session").await;

    let wrong_auth =
        SpikeProcess::start_with_options(plain_port, Variant::Plain, "wrong-password", true, None)
            .await;
    assert_connect_failure(wrong_auth.http_port, "wrong Hysteria2 password").await;

    let untrusted =
        SpikeProcess::start_with_options(plain_port, Variant::Plain, PASSWORD, false, None).await;
    assert_connect_failure(untrusted.http_port, "untrusted Hysteria2 certificate").await;

    let hopping = SpikeProcess::start_with_options(
        hop_a,
        Variant::Plain,
        PASSWORD,
        true,
        Some((hop_a, hop_b)),
    )
    .await;
    let hopping_requests =
        assert_port_hopping_round_trip(hopping.http_port, hopping.socks_port, udp_echo.port).await;
    drop(udp_echo);
    let relay_log = std::fs::read_to_string(relay.stop().unwrap()).unwrap();
    assert!(
        relay_log.contains("gogost/gost:3.2.6@sha256:"),
        "{relay_log}"
    );
    let datagram_relay_log = std::fs::read_to_string(datagram_relay.stop().unwrap()).unwrap();
    assert!(
        datagram_relay_log.contains("shadowsocks/shadowsocks-libev:v3.3.5@sha256:")
            && datagram_relay_log.contains("[udp] server receive a packet"),
        "{datagram_relay_log}"
    );

    let plain_log = std::fs::read_to_string(plain.stop().unwrap()).unwrap();
    assert!(
        plain_log.contains("tobyxdd/hysteria:v2.11.0@sha256:"),
        "{plain_log}"
    );
    assert_eq!(
        plain_log.matches("client connected").count(),
        9,
        "successive TCP flows and port-hopping UDP packets should reuse their authenticated Hysteria2 sessions, and restart should rebuild the cache: {plain_log}"
    );
    let salamander_log = std::fs::read_to_string(salamander.stop().unwrap()).unwrap();
    assert!(
        salamander_log.contains("tobyxdd/hysteria:v2.11.0@sha256:"),
        "{salamander_log}"
    );
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert_eq!(
        origin_log.matches("GET / HTTP/1.1").count(),
        8 + hopping_requests,
        "{origin_log}"
    );
    network.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Docker; run only through the opt-in endurance runner"]
async fn hysteria2_quic_endurance() {
    let network = DockerNetwork::start("hysteria2-endurance", false).unwrap();
    let root = interop::manifest_dir();
    let fixture = |name: &str| root.join("testdata/interop").join(name);
    let origin = DockerService::start(
        DockerServiceSpec::new(
            "hysteria2-endurance-origin",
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
    let udp_echo = DockerService::start(
        DockerServiceSpec::new(
            "hysteria2-endurance-udp",
            interop::reference_image("netshoot").unwrap(),
        )
        .network(&network)
        .network_alias(HOST_ECHO_NAME)
        .mount_read_only(fixture("echo_server.py"), "/fixtures/echo_server.py")
        .command(["python3", "/fixtures/echo_server.py", "7777"]),
    )
    .unwrap();
    let udp_address = udp_echo
        .network_address(&network, interop::IpFamily::Ipv4)
        .unwrap();
    let endpoint_port = interop::reserve_udp_port();
    let mut service = start_hysteria_service(
        &network,
        "hysteria2-endurance-server",
        false,
        Some(endpoint_port),
        &fixture,
    );
    service
        .wait_for_udp(HYSTERIA_PORT, Duration::from_secs(30))
        .unwrap();
    let server_port = service
        .host_port(PublishedPort::udp(HYSTERIA_PORT))
        .unwrap();
    let process = SpikeProcess::start(server_port, Variant::Plain).await;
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
        for operation in 0..concurrency {
            let http_port = process.http_port;
            operations.spawn(async move {
                assert_tcp_round_trip(
                    http_port,
                    &format!("Hysteria2 endurance TCP {iteration}/{operation}"),
                )
                .await;
            });
            let socks_port = process.socks_port;
            operations.spawn(async move {
                assert_udp_round_trip_to(
                    socks_port,
                    udp_address,
                    7777,
                    &format!("Hysteria2 endurance UDP {iteration}/{operation}"),
                )
                .await;
            });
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
            restart_service(&service);
            service.refresh_host_ports().unwrap();
            service
                .wait_for_udp(HYSTERIA_PORT, Duration::from_secs(30))
                .unwrap();
            assert_eq!(
                service
                    .host_port(PublishedPort::udp(HYSTERIA_PORT))
                    .unwrap(),
                server_port,
                "Hysteria2 restart changed the published endpoint"
            );
            assert_tcp_round_trip(process.http_port, "Hysteria2 restart recovery").await;
            assert_udp_round_trip_to(
                process.socks_port,
                udp_address,
                7777,
                "Hysteria2 UDP restart recovery",
            )
            .await;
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
    drop(process);
    let service_log = std::fs::read_to_string(service.stop().unwrap()).unwrap();
    assert!(service_log.contains("tobyxdd/hysteria:v2.11.0@sha256:"));
    let physical_sessions = service_log.matches("client connected").count();
    let max_physical_sessions = (concurrency + 1) * (restarts + 2) + iterations;
    assert!(
        physical_sessions <= max_physical_sessions,
        "Hysteria2 opened {physical_sessions} physical sessions for {} UDP operations and {restarts} reference restarts (limit {max_physical_sessions})",
        iterations * concurrency,
    );
    let udp_log = std::fs::read_to_string(udp_echo.stop().unwrap()).unwrap();
    assert!(udp_log.contains("nicolaka/netshoot:v0.14@sha256:"));
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert!(origin_log.matches("GET / HTTP/1.1").count() >= iterations * concurrency);
    network.stop().unwrap();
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

fn start_hysteria_service(
    network: &DockerNetwork,
    name: &str,
    salamander: bool,
    host_port: Option<u16>,
    fixture: &impl Fn(&str) -> PathBuf,
) -> DockerService {
    let config = if salamander {
        fixture("hysteria2-salamander.yaml")
    } else {
        fixture("hysteria2.yaml")
    };
    let spec = DockerServiceSpec::new(name, interop::reference_image("hysteria").unwrap())
        .network(network)
        .network_alias(name)
        .extra_host(HOST_ECHO_NAME, network.host_gateway().unwrap())
        .mount_read_only(config, "/etc/hysteria/config.yaml")
        .mount_read_only(fixture("hy2-server.crt"), "/etc/hysteria/server.crt")
        .mount_read_only(fixture("hy2-server.key"), "/etc/hysteria/server.key")
        .command(["server", "-c", "/etc/hysteria/config.yaml"]);
    let mut spec = match host_port {
        Some(host_port) => spec.publish_host(
            PublishedPort::udp(HYSTERIA_PORT),
            Ipv4Addr::LOCALHOST.to_string(),
            host_port,
        ),
        None => spec.publish(PublishedPort::udp(HYSTERIA_PORT)),
    };
    if !salamander {
        spec = spec.publish_host(
            PublishedPort::udp(HYSTERIA_PORT),
            network.host_gateway().unwrap(),
            interop::host_udp_forward_port(),
        );
    }
    DockerService::start(spec).unwrap()
}

fn reserve_tcp_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn port_hopping_cycles() -> usize {
    std::env::var("SPIKE_INTEROP_HYSTERIA2_HOP_CYCLES")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|cycles| *cycles >= 2)
        .unwrap_or(2)
}

fn write_profile(
    server_host: &str,
    server_port: u16,
    variant: Variant,
    password: &str,
    skip_cert_verify: bool,
    port_hopping: Option<(u16, u16)>,
    underlying_port: Option<u16>,
) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-interop-hysteria2-{}-{}.conf",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let hopping = port_hopping.map_or_else(String::new, |(first, second)| {
        format!(", port-hopping={first};{second}, port-hopping-interval=1")
    });
    let underlay = underlying_port.map_or_else(String::new, |port| {
        format!(
            "Underlay = ss, 127.0.0.1, {port}, encrypt-method=chacha20-ietf-poly1305, \
             password={PASSWORD}, udp-relay=true\n"
        )
    });
    let underlying = underlying_port.map_or("", |_| ", underlying-proxy=Underlay");
    std::fs::write(
        &path,
        format!(
            "[General]\nloglevel = verbose\n[Proxy]\n\
             {underlay}Reference = hysteria2, {server_host}, {server_port}, password={password}, \
             download-bandwidth=100, sni={HYSTERIA_HOST}, skip-cert-verify={skip_cert_verify}{}{}{}\n\
             [Rule]\n\
             FINAL,Reference\n",
            variant.profile_options(),
            hopping,
            underlying,
        ),
    )
    .unwrap();
    path
}

async fn assert_tcp_round_trip(spike_port: u16, case: &str) {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, spike_port));
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream
        .write_all(
            format!("CONNECT {ORIGIN_HOST}:80 HTTP/1.1\r\nHost: {ORIGIN_HOST}:80\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let head = read_http_head(&mut stream).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "{case}: {}",
        String::from_utf8_lossy(&head)
    );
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

async fn assert_port_hopping_round_trip(spike_port: u16, socks_port: u16, echo_port: u16) -> usize {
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
    let head = read_http_head(&mut stream).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "port hopping: {}",
        String::from_utf8_lossy(&head)
    );

    let cycles = port_hopping_cycles();
    let udp = Socks5UdpAssociation::connect(socks_port, "port hopping UDP").await;
    for cycle in 0..cycles {
        let connection = if cycle + 1 == cycles {
            "close"
        } else {
            "keep-alive"
        };
        stream
            .write_all(
                format!("GET / HTTP/1.1\r\nHost: origin.test\r\nConnection: {connection}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        read_origin_response(&mut stream, &format!("port hopping TCP cycle {cycle}")).await;
        udp.round_trip(echo_port, &format!("port hopping UDP cycle {cycle}"))
            .await;
        if cycle + 1 < cycles {
            tokio::time::sleep(Duration::from_millis(1_100)).await;
        }
    }
    cycles
}

async fn read_origin_response(stream: &mut TcpStream, case: &str) {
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

async fn assert_connect_failure(spike_port: u16, case: &str) {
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
    let head = tokio::time::timeout(Duration::from_secs(10), read_http_head(&mut stream))
        .await
        .unwrap_or_else(|_| panic!("{case}: response timed out"));
    assert!(
        !head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "{case}: unexpected success: {}",
        String::from_utf8_lossy(&head)
    );
}

async fn read_http_head(stream: &mut TcpStream) -> Vec<u8> {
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
    head
}

async fn assert_udp_round_trip(spike_port: u16, echo_port: u16, case: &str) {
    let udp = Socks5UdpAssociation::connect(spike_port, case).await;
    udp.round_trip(echo_port, case).await;
}

async fn assert_udp_round_trip_to(
    spike_port: u16,
    echo_address: std::net::IpAddr,
    echo_port: u16,
    case: &str,
) {
    let udp = Socks5UdpAssociation::connect(spike_port, case).await;
    udp.round_trip_to(echo_address, echo_port, case).await;
}

struct Socks5UdpAssociation {
    _control: TcpStream,
    client: UdpSocket,
    relay_port: u16,
}

impl Socks5UdpAssociation {
    async fn connect(spike_port: u16, case: &str) -> Self {
        let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, spike_port))
            .await
            .unwrap();
        control.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greeting = [0u8; 2];
        control.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [0x05, 0x00], "{case}: SOCKS5 greeting");

        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let client_port = client.local_addr().unwrap().port();
        let mut associate = vec![0x05, 0x03, 0x00, 0x01, 127, 0, 0, 1];
        associate.extend_from_slice(&client_port.to_be_bytes());
        control.write_all(&associate).await.unwrap();
        let relay_port = read_socks5_reply_port(&mut control, case).await;

        Self {
            _control: control,
            client,
            relay_port,
        }
    }

    async fn round_trip(&self, echo_port: u16, case: &str) {
        let payload = format!("spike-udp-{case}").into_bytes();
        let mut packet = vec![0x00, 0x00, 0x00, 0x03, HOST_ECHO_NAME.len() as u8];
        packet.extend_from_slice(HOST_ECHO_NAME.as_bytes());
        packet.extend_from_slice(&echo_port.to_be_bytes());
        packet.extend_from_slice(&payload);
        let response = interop::udp_round_trip_with_loss_retry(
            &self.client,
            SocketAddr::from((Ipv4Addr::LOCALHOST, self.relay_port)),
            &packet,
            case,
        )
        .await;
        assert_eq!(
            socks5_udp_payload(&response),
            payload,
            "{case}: UDP payload"
        );
    }

    async fn round_trip_to(&self, echo_address: std::net::IpAddr, echo_port: u16, case: &str) {
        let payload = format!("spike-udp-{case}").into_bytes();
        let mut packet = vec![0x00, 0x00, 0x00];
        match echo_address {
            std::net::IpAddr::V4(address) => {
                packet.push(0x01);
                packet.extend_from_slice(&address.octets());
            }
            std::net::IpAddr::V6(address) => {
                packet.push(0x04);
                packet.extend_from_slice(&address.octets());
            }
        }
        packet.extend_from_slice(&echo_port.to_be_bytes());
        packet.extend_from_slice(&payload);
        let response = interop::udp_round_trip_with_loss_retry(
            &self.client,
            SocketAddr::from((Ipv4Addr::LOCALHOST, self.relay_port)),
            &packet,
            case,
        )
        .await;
        assert_eq!(
            socks5_udp_payload(&response),
            payload,
            "{case}: UDP payload"
        );
    }
}

async fn read_socks5_reply_port(control: &mut TcpStream, case: &str) -> u16 {
    let mut head = [0u8; 4];
    control.read_exact(&mut head).await.unwrap();
    assert_eq!(head[..3], [0x05, 0x00, 0x00], "{case}: UDP ASSOCIATE");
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
