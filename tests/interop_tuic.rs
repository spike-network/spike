#![cfg(feature = "interop-tuic")]

#[path = "support/interop.rs"]
mod interop;

use interop::{DockerNetwork, DockerService, DockerServiceSpec, PublishedPort};
use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const ORIGIN_HOST: &str = "origin.test";
const TUIC_HOST: &str = "tuic.test";
const HOST_ECHO_NAME: &str = "host.test";
const TUIC_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const PASSWORD: &str = "interop-password";
const TOKEN: &str = "spike-tuic-v4-token";
const TUIC_PORT: u16 = 8443;
const HOP_PORT_A: u16 = 10_000;
const HOP_PORT_B: u16 = 10_001;
const REUSE_RELAY_PORT: u16 = 10_002;
const RESTART_RELAY_PORT: u16 = 10_003;
const SS_RELAY_PORT: u16 = 8488;
const SESSION_RECOVERY_WAIT: Duration = Duration::from_secs(6);

#[derive(Clone, Copy)]
enum TuicVersion {
    V4,
    V5,
}

struct SpikeProcess {
    child: Child,
    profile: PathBuf,
    http_port: u16,
    socks_port: u16,
}

impl SpikeProcess {
    async fn start(server_port: u16, version: TuicVersion) -> Self {
        Self::start_with_options(server_port, version, TOKEN, PASSWORD, true, None).await
    }

    async fn start_chained(
        server_host: &str,
        server_port: u16,
        relay_port: u16,
        version: TuicVersion,
    ) -> Self {
        Self::start_configured(
            server_host,
            server_port,
            version,
            TOKEN,
            PASSWORD,
            true,
            None,
            Some(relay_port),
        )
        .await
    }

    async fn start_with_options(
        server_port: u16,
        version: TuicVersion,
        token: &str,
        password: &str,
        skip_cert_verify: bool,
        port_hopping: Option<(u16, u16)>,
    ) -> Self {
        Self::start_configured(
            "127.0.0.1",
            server_port,
            version,
            token,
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
        version: TuicVersion,
        token: &str,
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
            version,
            token,
            password,
            skip_cert_verify,
            port_hopping,
            underlying_port,
        );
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
#[ignore = "requires Docker; run only in the dedicated TUIC interop job"]
async fn tuic_v5_quic_tcp_and_udp_interoperate() {
    let network = DockerNetwork::start("tuic", false).unwrap();
    let root = interop::manifest_dir();
    let fixture = |name: &str| root.join("testdata/interop").join(name);

    let origin = DockerService::start(
        DockerServiceSpec::new(
            "tuic-origin",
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

    let bridge_gateway = network.host_gateway().unwrap();
    let tuic = DockerService::start(
        DockerServiceSpec::new(
            "tuic-server",
            interop::reference_image("tuic-server").unwrap(),
        )
        .network(&network)
        .network_alias(TUIC_HOST)
        .extra_host(HOST_ECHO_NAME, network.host_gateway().unwrap())
        .publish(PublishedPort::udp(TUIC_PORT))
        .publish_host(
            PublishedPort::udp(TUIC_PORT),
            bridge_gateway.clone(),
            interop::host_udp_forward_port(),
        )
        .mount_read_only(fixture("tuic.toml"), "/etc/tuic/config.toml")
        .mount_read_only(fixture("trojan-server.crt"), "/etc/tuic/server.crt")
        .mount_read_only(fixture("trojan-server.key"), "/etc/tuic/server.key")
        .command(["-c", "/etc/tuic/config.toml"]),
    )
    .unwrap();
    tuic.wait_for_udp(TUIC_PORT, Duration::from_secs(30))
        .unwrap();
    let datagram_relay = start_ss_datagram_relay(&network, "tuic-v5-ss-relay");

    let restart_relay = DockerService::start(
        DockerServiceSpec::new(
            "tuic-v5-restart-relay",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::udp(RESTART_RELAY_PORT))
        .command([
            "-D",
            "-L",
            "udp://:10003/tuic.test:8443?keepAlive=true&ttl=30s&readBufferSize=65535",
        ]),
    )
    .unwrap();
    restart_relay
        .wait_for_udp(RESTART_RELAY_PORT, Duration::from_secs(20))
        .unwrap();
    let udp_echo = UdpEcho::start().await;
    let server_port = restart_relay
        .host_port(PublishedPort::udp(RESTART_RELAY_PORT))
        .unwrap();
    let spike = SpikeProcess::start(server_port, TuicVersion::V5).await;
    tokio::join!(
        assert_tcp_round_trip(spike.http_port, "TUIC v5 concurrent stream 1"),
        assert_tcp_round_trip(spike.http_port, "TUIC v5 concurrent stream 2"),
    );
    assert_udp_round_trip(spike.socks_port, udp_echo.port, "TUIC v5").await;
    assert_tcp_round_trip(spike.http_port, "TUIC v5 reused session after close").await;

    let relay_port = datagram_relay
        .host_port(PublishedPort::udp(SS_RELAY_PORT))
        .unwrap();
    let server_host = bridge_gateway;
    let direct_server_port = tuic
        .host_port_at(PublishedPort::udp(TUIC_PORT), &server_host)
        .unwrap();
    let chained = SpikeProcess::start_chained(
        &server_host,
        direct_server_port,
        relay_port,
        TuicVersion::V5,
    )
    .await;
    assert_tcp_round_trip(
        chained.http_port,
        "TUIC v5 TCP through Shadowsocks UDP underlying",
    )
    .await;
    assert_udp_round_trip(
        chained.socks_port,
        udp_echo.port,
        "TUIC v5 UDP through Shadowsocks UDP underlying",
    )
    .await;

    restart_service(&tuic);
    tuic.wait_for_udp(TUIC_PORT, Duration::from_secs(30))
        .unwrap();
    tokio::time::sleep(SESSION_RECOVERY_WAIT).await;
    assert_tcp_round_trip(spike.http_port, "TUIC v5 after server restart").await;
    drop(udp_echo);

    let wrong_auth = SpikeProcess::start_with_options(
        server_port,
        TuicVersion::V5,
        TOKEN,
        "wrong-password",
        true,
        None,
    )
    .await;
    assert_proxy_failure(wrong_auth.http_port, "TUIC v5 wrong password").await;

    let untrusted = SpikeProcess::start_with_options(
        server_port,
        TuicVersion::V5,
        TOKEN,
        PASSWORD,
        false,
        None,
    )
    .await;
    assert_proxy_failure(untrusted.http_port, "TUIC v5 untrusted certificate").await;

    let hopping_relay = DockerService::start(
        DockerServiceSpec::new(
            "tuic-v5-port-hopping",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::udp(HOP_PORT_A))
        .publish(PublishedPort::udp(HOP_PORT_B))
        .command([
            "-D",
            "-L",
            "udp://:10000/tuic.test:8443?keepAlive=true&ttl=30s&readBufferSize=65535",
            "-L",
            "udp://:10001/tuic.test:8443?keepAlive=true&ttl=30s&readBufferSize=65535",
        ]),
    )
    .unwrap();
    for port in [HOP_PORT_A, HOP_PORT_B] {
        hopping_relay
            .wait_for_udp(port, Duration::from_secs(20))
            .unwrap();
    }
    let hop_a = hopping_relay
        .host_port(PublishedPort::udp(HOP_PORT_A))
        .unwrap();
    let hop_b = hopping_relay
        .host_port(PublishedPort::udp(HOP_PORT_B))
        .unwrap();
    let hopping = SpikeProcess::start_with_options(
        hop_a,
        TuicVersion::V5,
        TOKEN,
        PASSWORD,
        true,
        Some((hop_a, hop_b)),
    )
    .await;
    let hopping_requests = assert_port_hopping_round_trip(hopping.http_port).await;

    let tuic_log = std::fs::read_to_string(tuic.stop().unwrap()).unwrap();
    assert!(
        tuic_log.contains("itsusinn/tuic-server:2.0.0-dev1@sha256:"),
        "{tuic_log}"
    );
    assert_eq!(
        tuic_log.matches(": authenticated ").count(),
        6,
        "concurrent and successive TCP dials should share one authenticated TUIC v5 session; direct UDP, chained TCP/UDP, restart, and hopping use five additional sessions: {tuic_log}"
    );
    let datagram_relay_log = std::fs::read_to_string(datagram_relay.stop().unwrap()).unwrap();
    assert!(
        datagram_relay_log.contains("shadowsocks/shadowsocks-libev:v3.3.5@sha256:")
            && datagram_relay_log.contains("[udp] server receive a packet"),
        "{datagram_relay_log}"
    );
    let restart_relay_log = std::fs::read_to_string(restart_relay.stop().unwrap()).unwrap();
    assert!(
        restart_relay_log.contains("gogost/gost:3.2.6@sha256:"),
        "{restart_relay_log}"
    );
    let hopping_relay_log = std::fs::read_to_string(hopping_relay.stop().unwrap()).unwrap();
    assert!(
        hopping_relay_log.contains("gogost/gost:3.2.6@sha256:"),
        "{hopping_relay_log}"
    );
    for service in ["service-0", "service-1"] {
        assert!(
            hopping_relay_log.lines().any(|line| {
                line.contains("\"client\":") && line.contains(&format!("\"service\":\"{service}\""))
            }),
            "TUIC v5 port hopping did not send traffic through {service}: {hopping_relay_log}"
        );
    }
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert_eq!(
        origin_log.matches("GET / HTTP/1.1").count(),
        5 + hopping_requests,
        "{origin_log}"
    );
    network.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker; run only in the dedicated TUIC interop job"]
async fn tuic_v4_token_tcp_and_udp_interoperate() {
    let network = DockerNetwork::start("tuic-v4", false).unwrap();
    let root = interop::manifest_dir();
    let fixture = |name: &str| root.join("testdata/interop").join(name);

    let origin = DockerService::start(
        DockerServiceSpec::new(
            "tuic-v4-origin",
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

    let tuic = start_tuic_v4_service(&network, "tuic-v4-server", None, &fixture);
    tuic.wait_for_udp(TUIC_PORT, Duration::from_secs(30))
        .unwrap();
    let datagram_relay = start_ss_datagram_relay(&network, "tuic-v4-ss-relay");
    let host_gateway = network.host_gateway().unwrap();

    let reuse_relay = DockerService::start(
        DockerServiceSpec::new(
            "tuic-v4-reuse-relay",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::udp(REUSE_RELAY_PORT))
        .command([
            "-D",
            "-L",
            "udp://:10002/tuic.test:8443?keepAlive=true&ttl=30s&readBufferSize=65535",
        ]),
    )
    .unwrap();
    reuse_relay
        .wait_for_udp(REUSE_RELAY_PORT, Duration::from_secs(20))
        .unwrap();
    let reuse_relay_port = reuse_relay
        .host_port(PublishedPort::udp(REUSE_RELAY_PORT))
        .unwrap();
    let udp_echo = UdpEcho::start().await;
    let spike = SpikeProcess::start(reuse_relay_port, TuicVersion::V4).await;
    tokio::join!(
        assert_tcp_round_trip(spike.http_port, "TUIC v4 concurrent stream 1"),
        assert_tcp_round_trip(spike.http_port, "TUIC v4 concurrent stream 2"),
    );
    assert_udp_round_trip_to(
        spike.socks_port,
        &host_gateway,
        udp_echo.port,
        "TUIC v4 token",
    )
    .await;
    assert_tcp_round_trip(spike.http_port, "TUIC v4 reused session after close").await;
    drop(spike);

    let reuse_relay_log = std::fs::read_to_string(reuse_relay.stop().unwrap()).unwrap();
    assert!(
        reuse_relay_log.contains("gogost/gost:3.2.6@sha256:"),
        "{reuse_relay_log}"
    );
    let reuse_clients = udp_relay_clients(&reuse_relay_log, "service-0");
    assert_eq!(
        reuse_clients.len(),
        2,
        "concurrent and successive TCP dials should share one TUIC v4 QUIC client, while UDP uses a second: {reuse_relay_log}"
    );

    let relay_port = datagram_relay
        .host_port(PublishedPort::udp(SS_RELAY_PORT))
        .unwrap();
    let direct_server_port = tuic
        .host_port_at(PublishedPort::udp(TUIC_PORT), &host_gateway)
        .unwrap();
    let chained = SpikeProcess::start_chained(
        &host_gateway,
        direct_server_port,
        relay_port,
        TuicVersion::V4,
    )
    .await;
    assert_udp_round_trip_to(
        chained.socks_port,
        &host_gateway,
        udp_echo.port,
        "TUIC v4 UDP through Shadowsocks UDP underlying",
    )
    .await;
    assert_tcp_round_trip(
        chained.http_port,
        "TUIC v4 TCP through Shadowsocks UDP underlying",
    )
    .await;

    let restart_relay = DockerService::start(
        DockerServiceSpec::new(
            "tuic-v4-restart-relay",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::udp(RESTART_RELAY_PORT))
        .command([
            "-D",
            "-L",
            "udp://:10003/tuic.test:8443?keepAlive=true&ttl=30s&readBufferSize=65535",
        ]),
    )
    .unwrap();
    restart_relay
        .wait_for_udp(RESTART_RELAY_PORT, Duration::from_secs(20))
        .unwrap();
    let restart_relay_port = restart_relay
        .host_port(PublishedPort::udp(RESTART_RELAY_PORT))
        .unwrap();
    let restart_spike = SpikeProcess::start(restart_relay_port, TuicVersion::V4).await;
    assert_tcp_round_trip(restart_spike.http_port, "TUIC v4 before server restart").await;
    restart_service(&tuic);
    tuic.wait_for_udp(TUIC_PORT, Duration::from_secs(30))
        .unwrap();
    tokio::time::sleep(SESSION_RECOVERY_WAIT).await;
    assert_tcp_round_trip(restart_spike.http_port, "TUIC v4 after server restart").await;

    let wrong_auth = SpikeProcess::start_with_options(
        restart_relay_port,
        TuicVersion::V4,
        "wrong-token",
        PASSWORD,
        true,
        None,
    )
    .await;
    assert_proxy_failure(wrong_auth.http_port, "TUIC v4 wrong token").await;

    let untrusted = SpikeProcess::start_with_options(
        restart_relay_port,
        TuicVersion::V4,
        TOKEN,
        PASSWORD,
        false,
        None,
    )
    .await;
    assert_proxy_failure(untrusted.http_port, "TUIC v4 untrusted certificate").await;

    let relay = DockerService::start(
        DockerServiceSpec::new(
            "tuic-v4-port-hopping",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::udp(HOP_PORT_A))
        .publish(PublishedPort::udp(HOP_PORT_B))
        .command([
            "-D",
            "-L",
            "udp://:10000/tuic.test:8443?keepAlive=true&ttl=30s&readBufferSize=65535",
            "-L",
            "udp://:10001/tuic.test:8443?keepAlive=true&ttl=30s&readBufferSize=65535",
        ]),
    )
    .unwrap();
    for port in [HOP_PORT_A, HOP_PORT_B] {
        relay.wait_for_udp(port, Duration::from_secs(20)).unwrap();
    }
    let hop_a = relay.host_port(PublishedPort::udp(HOP_PORT_A)).unwrap();
    let hop_b = relay.host_port(PublishedPort::udp(HOP_PORT_B)).unwrap();
    let hopping = SpikeProcess::start_with_options(
        hop_a,
        TuicVersion::V4,
        TOKEN,
        PASSWORD,
        true,
        Some((hop_a, hop_b)),
    )
    .await;
    let hopping_requests = assert_port_hopping_round_trip(hopping.http_port).await;

    let tuic_log = std::fs::read_to_string(tuic.stop().unwrap()).unwrap();
    assert!(
        tuic_log.contains("metacubex/mihomo:v1.19.29@sha256:"),
        "{tuic_log}"
    );

    let restart_relay_log = std::fs::read_to_string(restart_relay.stop().unwrap()).unwrap();
    assert!(
        restart_relay_log.contains("gogost/gost:3.2.6@sha256:"),
        "{restart_relay_log}"
    );
    let datagram_relay_log = std::fs::read_to_string(datagram_relay.stop().unwrap()).unwrap();
    assert!(
        datagram_relay_log.contains("shadowsocks/shadowsocks-libev:v3.3.5@sha256:")
            && datagram_relay_log.contains("[udp] server receive a packet"),
        "{datagram_relay_log}"
    );

    let relay_log = std::fs::read_to_string(relay.stop().unwrap()).unwrap();
    assert!(
        relay_log.contains("gogost/gost:3.2.6@sha256:"),
        "{relay_log}"
    );
    for service in ["service-0", "service-1"] {
        assert!(
            relay_log.lines().any(|line| {
                line.contains("\"client\":") && line.contains(&format!("\"service\":\"{service}\""))
            }),
            "port hopping did not send traffic through {service}: {relay_log}"
        );
    }

    drop(udp_echo);
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert_eq!(
        origin_log.matches("GET / HTTP/1.1").count(),
        6 + hopping_requests,
        "{origin_log}"
    );
    network.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Docker; run only through the opt-in endurance runner"]
async fn tuic_v4_endurance() {
    tuic_endurance(TuicVersion::V4).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Docker; run only through the opt-in endurance runner"]
async fn tuic_v5_endurance() {
    tuic_endurance(TuicVersion::V5).await;
}

async fn tuic_endurance(version: TuicVersion) {
    let label = match version {
        TuicVersion::V4 => "v4",
        TuicVersion::V5 => "v5",
    };
    let network = DockerNetwork::start(&format!("tuic-{label}-endurance"), false).unwrap();
    let root = interop::manifest_dir();
    let fixture = |name: &str| root.join("testdata/interop").join(name);
    let origin = DockerService::start(
        DockerServiceSpec::new(
            format!("tuic-{label}-endurance-origin"),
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
            format!("tuic-{label}-endurance-udp"),
            interop::reference_image("netshoot").unwrap(),
        )
        .network(&network)
        .network_alias(HOST_ECHO_NAME)
        .command([
            "socat",
            "UDP4-RECVFROM:7777,fork,reuseaddr",
            "EXEC:/bin/cat",
        ]),
    )
    .unwrap();
    let udp_address = udp_echo
        .network_address(&network, interop::IpFamily::Ipv4)
        .unwrap()
        .to_string();
    let endpoint_port = interop::reserve_udp_port();
    let mut server = match version {
        TuicVersion::V4 => start_tuic_v4_service(
            &network,
            "tuic-v4-endurance-server",
            Some(endpoint_port),
            &fixture,
        ),
        TuicVersion::V5 => start_tuic_v5_service(
            &network,
            "tuic-v5-endurance-server",
            Some(endpoint_port),
            &fixture,
        ),
    };
    server
        .wait_for_udp(TUIC_PORT, Duration::from_secs(30))
        .unwrap();
    let server_port = server.host_port(PublishedPort::udp(TUIC_PORT)).unwrap();
    let process = SpikeProcess::start(server_port, version).await;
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
                    &format!("TUIC {label} endurance TCP {iteration}/{operation}"),
                )
                .await;
            });
            let socks_port = process.socks_port;
            let udp_address = udp_address.clone();
            operations.spawn(async move {
                assert_udp_round_trip_to(
                    socks_port,
                    &udp_address,
                    7777,
                    &format!("TUIC {label} endurance UDP {iteration}/{operation}"),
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
            restart_service(&server);
            server.refresh_host_ports().unwrap();
            server
                .wait_for_udp(TUIC_PORT, Duration::from_secs(30))
                .unwrap();
            assert_eq!(
                server.host_port(PublishedPort::udp(TUIC_PORT)).unwrap(),
                server_port,
                "TUIC {label} restart changed the published endpoint"
            );
            tokio::time::sleep(SESSION_RECOVERY_WAIT).await;
            assert_tcp_round_trip(process.http_port, &format!("TUIC {label} restart recovery"))
                .await;
            assert_udp_round_trip_to(
                process.socks_port,
                &udp_address,
                7777,
                &format!("TUIC {label} UDP restart recovery"),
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
    let server_log = std::fs::read_to_string(server.stop().unwrap()).unwrap();
    let expected_image = match version {
        TuicVersion::V4 => "metacubex/mihomo:v1.19.29@sha256:",
        TuicVersion::V5 => "itsusinn/tuic-server:2.0.0-dev1@sha256:",
    };
    assert!(server_log.contains(expected_image), "{server_log}");
    let udp_log = std::fs::read_to_string(udp_echo.stop().unwrap()).unwrap();
    assert!(udp_log.contains("nicolaka/netshoot:v0.14@sha256:"));
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert!(origin_log.matches("GET / HTTP/1.1").count() >= iterations * concurrency);
    network.stop().unwrap();
}

fn udp_relay_clients(log: &str, service: &str) -> HashSet<String> {
    log.lines()
        .filter_map(|line| {
            let value: serde_json::Value = serde_json::from_str(&line[line.find('{')?..]).ok()?;
            (value.get("service")?.as_str()? == service)
                .then(|| value.get("client")?.as_str().map(str::to_string))?
        })
        .collect()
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

fn start_ss_datagram_relay(network: &DockerNetwork, name: &str) -> DockerService {
    let relay = DockerService::start(
        DockerServiceSpec::new(name, interop::reference_image("shadowsocks-libev").unwrap())
            .network(network)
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
    relay
        .wait_for_tcp(SS_RELAY_PORT, Duration::from_secs(30))
        .unwrap();
    relay
}

fn start_tuic_v4_service(
    network: &DockerNetwork,
    name: &str,
    host_port: Option<u16>,
    fixture: &impl Fn(&str) -> PathBuf,
) -> DockerService {
    let spec = DockerServiceSpec::new(name, interop::reference_image("mihomo").unwrap())
        .network(network)
        .network_alias(TUIC_HOST)
        .mount_read_only(
            fixture("mihomo-tuic-v4.yaml"),
            "/root/.config/mihomo/config.yaml",
        )
        .mount_read_only(
            fixture("trojan-server.crt"),
            "/root/.config/mihomo/server.crt",
        )
        .mount_read_only(
            fixture("trojan-server.key"),
            "/root/.config/mihomo/server.key",
        )
        .command(["-f", "/root/.config/mihomo/config.yaml"]);
    let spec = match host_port {
        Some(host_port) => spec.publish_host(
            PublishedPort::udp(TUIC_PORT),
            Ipv4Addr::LOCALHOST.to_string(),
            host_port,
        ),
        None => spec.publish(PublishedPort::udp(TUIC_PORT)),
    };
    DockerService::start(spec.publish_host(
        PublishedPort::udp(TUIC_PORT),
        network.host_gateway().unwrap(),
        interop::host_udp_forward_port(),
    ))
    .unwrap()
}

fn start_tuic_v5_service(
    network: &DockerNetwork,
    name: &str,
    host_port: Option<u16>,
    fixture: &impl Fn(&str) -> PathBuf,
) -> DockerService {
    let spec = DockerServiceSpec::new(name, interop::reference_image("tuic-server").unwrap())
        .network(network)
        .network_alias(TUIC_HOST)
        .mount_read_only(fixture("tuic.toml"), "/etc/tuic/config.toml")
        .mount_read_only(fixture("trojan-server.crt"), "/etc/tuic/server.crt")
        .mount_read_only(fixture("trojan-server.key"), "/etc/tuic/server.key")
        .command(["-c", "/etc/tuic/config.toml"]);
    let spec = match host_port {
        Some(host_port) => spec.publish_host(
            PublishedPort::udp(TUIC_PORT),
            Ipv4Addr::LOCALHOST.to_string(),
            host_port,
        ),
        None => spec.publish(PublishedPort::udp(TUIC_PORT)),
    };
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
    std::env::var("SPIKE_INTEROP_TUIC_HOP_CYCLES")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|cycles| *cycles >= 2)
        .unwrap_or(2)
}

#[allow(clippy::too_many_arguments)] // arguments map directly to the generated proxy fixture
fn write_profile(
    server_host: &str,
    server_port: u16,
    version: TuicVersion,
    token: &str,
    password: &str,
    skip_cert_verify: bool,
    port_hopping: Option<(u16, u16)>,
    underlying_port: Option<u16>,
) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-interop-tuic-{}-{}.conf",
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
    let proxy = match version {
        TuicVersion::V4 => format!(
            "Reference = tuic, {server_host}, {server_port}, token={token}, \
             sni={TUIC_HOST}, skip-cert-verify={skip_cert_verify}{hopping}{underlying}"
        ),
        TuicVersion::V5 => format!(
            "Reference = tuic-v5, {server_host}, {server_port}, uuid={TUIC_UUID}, password={password}, \
             sni={TUIC_HOST}, skip-cert-verify={skip_cert_verify}{hopping}{underlying}"
        ),
    };
    std::fs::write(
        &path,
        format!(
            "[General]\nloglevel = verbose\n[Proxy]\n{underlay}{proxy}\n[Rule]\nFINAL,Reference\n"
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

async fn assert_port_hopping_round_trip(spike_port: u16) -> usize {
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
        read_origin_response(&mut stream, &format!("TUIC hopping cycle {cycle}")).await;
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

async fn assert_proxy_failure(spike_port: u16, case: &str) {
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
    if !head.starts_with(b"HTTP/1.1 200 Connection Established\r\n") {
        return;
    }

    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        let mut chunk = [0_u8; 4096];
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    response.extend_from_slice(&chunk[..read]);
                    assert!(
                        !response
                            .windows(b"spike-interop\n".len())
                            .any(|window| window == b"spike-interop\n"),
                        "{case}: rejected TUIC policy reached the origin"
                    );
                }
            }
        }
    })
    .await;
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
    assert_udp_round_trip_to(spike_port, HOST_ECHO_NAME, echo_port, case).await;
}

async fn assert_udp_round_trip_to(spike_port: u16, echo_host: &str, echo_port: u16, case: &str) {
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

    let payload = format!("spike-udp-{case}").into_bytes();
    let mut packet = vec![0x00, 0x00, 0x00, 0x03, echo_host.len() as u8];
    packet.extend_from_slice(echo_host.as_bytes());
    packet.extend_from_slice(&echo_port.to_be_bytes());
    packet.extend_from_slice(&payload);
    let response = interop::udp_round_trip_with_loss_retry(
        &client,
        SocketAddr::from((Ipv4Addr::LOCALHOST, relay_port)),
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
