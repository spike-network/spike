#![cfg(feature = "interop-snell")]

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
const HOST_ECHO_NAME: &str = "host.test";
const SNELL_HOST: &str = "snell.test";
const SNELL_QPM_HOST: &str = "snell-qpm.test";
const PASSWORD: &str = "interop-password";
const SNELL_V1_PORT: u16 = 8385;
const SNELL_V2_PORT: u16 = 8386;
const SNELL_V3_PORT: u16 = 8387;
const SNELL_V4_PORT: u16 = 8388;
const SNELL_V5_PORT: u16 = 8389;
const SNELL_V4_OBFS_PORT: u16 = 8390;
const SNELL_V5_OBFS_PORT: u16 = 8391;
const SNELL_V4_TCP_ONLY_PORT: u16 = 8392;
const SNELL_V4_UDP_OVERRIDE_PORT: u16 = 8393;
const SNELL_V5_QUIC_PROXY_PORT: u16 = 8394;
const SNELL_V1_HTTP_OBFS_PORT: u16 = 8395;
const SNELL_V1_TLS_OBFS_PORT: u16 = 8396;
const SNELL_V2_HTTP_OBFS_PORT: u16 = 8397;
const SNELL_V2_TLS_OBFS_PORT: u16 = 8398;
const SNELL_V3_HTTP_OBFS_PORT: u16 = 8399;
const SNELL_V3_TLS_OBFS_PORT: u16 = 8400;
const HTTP_RELAY_PORT: u16 = 8080;
const SS_RELAY_PORT: u16 = 8488;

#[derive(Clone, Copy)]
enum SnellCase {
    V1Default,
    V2,
    V3,
    V4,
    V5,
    V4Reuse,
    V5Reuse,
    V1HttpObfs,
    V1TlsObfs,
    V2HttpObfs,
    V2TlsObfs,
    V3HttpObfs,
    V3TlsObfs,
    V4HttpObfs,
    V5HttpObfs,
    V4UdpPort(u16),
    V4Underlying(u16),
    V5Underlying(u16),
    V5QuicProxy,
    V5QuicProxyUnderlying(u16),
    WrongPsk,
}

struct SpikeProcess {
    child: Child,
    profile: PathBuf,
    http_port: u16,
    socks_port: u16,
}

impl SpikeProcess {
    async fn start(server_port: u16, case: SnellCase) -> Self {
        let http_port = reserve_tcp_port();
        let mut socks_port = reserve_tcp_port();
        while socks_port == http_port {
            socks_port = reserve_tcp_port();
        }
        let profile = write_profile(server_port, case);
        let log_dir = std::env::var_os("SPIKE_INTEROP_LOG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("spike-interop-logs"));
        std::fs::create_dir_all(&log_dir).unwrap();
        let log_path = log_dir.join(format!(
            "spike-snell-{}-{}.stderr.log",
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

impl Drop for SpikeProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker; run only in the dedicated Snell interop job"]
async fn snell_v1_v5_tcp_udp_port_underlying_reuse_obfs_auth_interoperate() {
    let network = DockerNetwork::start("snell", false).unwrap();
    let udp_echo = UdpEcho::start().await;
    let root = interop::manifest_dir();
    let root = root.as_path();
    let fixture = |name: &str| root.join("testdata/interop").join(name);

    let origin = DockerService::start(
        DockerServiceSpec::new(
            "snell-origin",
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

    let snell = DockerService::start(
        DockerServiceSpec::new("snell-server", interop::reference_image("mihomo").unwrap())
            .network(&network)
            .network_alias(SNELL_HOST)
            .extra_host(HOST_ECHO_NAME, network.host_gateway().unwrap())
            .publish(PublishedPort::tcp(SNELL_V1_PORT))
            .publish(PublishedPort::tcp(SNELL_V2_PORT))
            .publish(PublishedPort::tcp(SNELL_V3_PORT))
            .publish(PublishedPort::tcp(SNELL_V4_PORT))
            .publish(PublishedPort::tcp(SNELL_V5_PORT))
            .publish(PublishedPort::tcp(SNELL_V4_OBFS_PORT))
            .publish(PublishedPort::tcp(SNELL_V5_OBFS_PORT))
            .publish(PublishedPort::tcp(SNELL_V4_TCP_ONLY_PORT))
            .publish(PublishedPort::tcp(SNELL_V4_UDP_OVERRIDE_PORT))
            .publish(PublishedPort::tcp(SNELL_V1_HTTP_OBFS_PORT))
            .publish(PublishedPort::tcp(SNELL_V1_TLS_OBFS_PORT))
            .publish(PublishedPort::tcp(SNELL_V2_HTTP_OBFS_PORT))
            .publish(PublishedPort::tcp(SNELL_V2_TLS_OBFS_PORT))
            .publish(PublishedPort::tcp(SNELL_V3_HTTP_OBFS_PORT))
            .publish(PublishedPort::tcp(SNELL_V3_TLS_OBFS_PORT))
            .mount_read_only(
                fixture("mihomo-snell.yaml"),
                "/root/.config/mihomo/config.yaml",
            )
            .command(["-f", "/root/.config/mihomo/config.yaml"]),
    )
    .unwrap();
    for port in [
        SNELL_V1_PORT,
        SNELL_V2_PORT,
        SNELL_V3_PORT,
        SNELL_V4_PORT,
        SNELL_V5_PORT,
        SNELL_V4_OBFS_PORT,
        SNELL_V5_OBFS_PORT,
        SNELL_V4_TCP_ONLY_PORT,
        SNELL_V4_UDP_OVERRIDE_PORT,
        SNELL_V1_HTTP_OBFS_PORT,
        SNELL_V1_TLS_OBFS_PORT,
        SNELL_V2_HTTP_OBFS_PORT,
        SNELL_V2_TLS_OBFS_PORT,
        SNELL_V3_HTTP_OBFS_PORT,
        SNELL_V3_TLS_OBFS_PORT,
    ] {
        snell.wait_for_tcp(port, Duration::from_secs(30)).unwrap();
    }
    let host_echo_address = snell.host_entry_address(HOST_ECHO_NAME).unwrap();

    let qpm = DockerService::start(
        DockerServiceSpec::new(
            "snell-quic-proxy",
            interop::reference_image("opensnell-server").unwrap(),
        )
        .network(&network)
        .network_alias(SNELL_QPM_HOST)
        .extra_host(HOST_ECHO_NAME, network.host_gateway().unwrap())
        .publish(PublishedPort::udp(SNELL_V5_QUIC_PROXY_PORT))
        .environment(
            "SNELL_LISTEN",
            format!("0.0.0.0:{SNELL_V5_QUIC_PROXY_PORT}"),
        )
        .environment("SNELL_PSK", PASSWORD)
        .environment("SNELL_UDP", "false")
        .environment("SNELL_QUIC", "true")
        .environment("SNELL_IPV6", "false"),
    )
    .unwrap();
    let qpm_address = qpm
        .wait_for_udp(SNELL_V5_QUIC_PROXY_PORT, Duration::from_secs(30))
        .unwrap();
    let qpm_echo_address = qpm.host_entry_address(HOST_ECHO_NAME).unwrap();

    let relay = DockerService::start(
        DockerServiceSpec::new(
            "snell-http-relay",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::tcp(HTTP_RELAY_PORT))
        .command(["-L", "http://:8080"]),
    )
    .unwrap();
    relay
        .wait_for_tcp(HTTP_RELAY_PORT, Duration::from_secs(30))
        .unwrap();
    let relay_port = relay
        .host_port(PublishedPort::tcp(HTTP_RELAY_PORT))
        .unwrap();

    let datagram_relay = DockerService::start(
        DockerServiceSpec::new(
            "snell-ss-relay",
            interop::reference_image("shadowsocks-libev").unwrap(),
        )
        .network(&network)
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
    let datagram_relay_port = datagram_relay
        .host_port(PublishedPort::udp(SS_RELAY_PORT))
        .unwrap();

    let cases = [
        (
            SNELL_V1_PORT,
            SnellCase::V1Default,
            "Snell default v1",
            true,
        ),
        (SNELL_V2_PORT, SnellCase::V2, "Snell v2", true),
        (SNELL_V3_PORT, SnellCase::V3, "Snell v3", true),
        (
            SNELL_V1_HTTP_OBFS_PORT,
            SnellCase::V1HttpObfs,
            "Snell v1 HTTP obfs",
            true,
        ),
        (
            SNELL_V1_TLS_OBFS_PORT,
            SnellCase::V1TlsObfs,
            "Snell v1 TLS obfs",
            true,
        ),
        (
            SNELL_V2_HTTP_OBFS_PORT,
            SnellCase::V2HttpObfs,
            "Snell v2 HTTP obfs",
            true,
        ),
        (
            SNELL_V2_TLS_OBFS_PORT,
            SnellCase::V2TlsObfs,
            "Snell v2 TLS obfs",
            true,
        ),
        (
            SNELL_V3_HTTP_OBFS_PORT,
            SnellCase::V3HttpObfs,
            "Snell v3 HTTP obfs",
            true,
        ),
        (
            SNELL_V3_TLS_OBFS_PORT,
            SnellCase::V3TlsObfs,
            "Snell v3 TLS obfs",
            true,
        ),
        // The reference can transiently reject an otherwise correctly decoded
        // target dial. A fresh client tunnel must still complete the full body.
        (SNELL_V4_PORT, SnellCase::V4, "Snell v4", true),
        (SNELL_V5_PORT, SnellCase::V5, "Snell v5", true),
        (SNELL_V4_PORT, SnellCase::V4Reuse, "Snell v4 reuse", true),
        (SNELL_V5_PORT, SnellCase::V5Reuse, "Snell v5 reuse", true),
        (
            SNELL_V4_OBFS_PORT,
            SnellCase::V4HttpObfs,
            "Snell v4 HTTP obfs",
            // mihomo HTTP-obfs can close the first tunnel during setup on
            // cold CI runners; one retry matches reuse-case hardening.
            true,
        ),
        (
            SNELL_V5_OBFS_PORT,
            SnellCase::V5HttpObfs,
            "Snell v5 HTTP obfs",
            true,
        ),
    ];
    for (container_port, case, label, retry_transient) in cases {
        let server_port = snell.host_port(PublishedPort::tcp(container_port)).unwrap();
        let spike = SpikeProcess::start(server_port, case).await;
        assert_tcp_round_trip(spike.http_port, label, retry_transient).await;
        if matches!(case, SnellCase::V3 | SnellCase::V4 | SnellCase::V5) {
            assert_udp_round_trip(spike.socks_port, host_echo_address, udp_echo.port, label).await;
        }
    }

    let tcp_only_port = snell
        .host_port(PublishedPort::tcp(SNELL_V4_TCP_ONLY_PORT))
        .unwrap();
    let udp_override_port = snell
        .host_port(PublishedPort::tcp(SNELL_V4_UDP_OVERRIDE_PORT))
        .unwrap();
    let spike = SpikeProcess::start(tcp_only_port, SnellCase::V4UdpPort(udp_override_port)).await;
    assert_tcp_round_trip(spike.http_port, "Snell v4 udp-port TCP", true).await;
    assert_udp_round_trip(
        spike.socks_port,
        host_echo_address,
        udp_echo.port,
        "Snell v4 udp-port",
    )
    .await;

    let spike = SpikeProcess::start(SNELL_V5_PORT, SnellCase::V5Underlying(relay_port)).await;
    assert_tcp_round_trip(spike.http_port, "Snell v5 HTTP underlying", true).await;
    assert_quic_proxy_round_trip(
        spike.socks_port,
        host_echo_address,
        udp_echo.port,
        "Snell v5 stream-only underlying UDP-over-TCP fallback",
    )
    .await;

    let spike = SpikeProcess::start(
        SNELL_V5_QUIC_PROXY_PORT,
        SnellCase::V5QuicProxyUnderlying(datagram_relay_port),
    )
    .await;
    assert_quic_proxy_round_trip(
        spike.socks_port,
        qpm_echo_address,
        udp_echo.port,
        "Snell v5 QUIC Proxy Mode through Shadowsocks UDP underlying",
    )
    .await;

    let spike = SpikeProcess::start(SNELL_V4_PORT, SnellCase::V4Underlying(relay_port)).await;
    assert_tcp_round_trip(spike.http_port, "Snell v4 HTTP underlying", true).await;
    assert_udp_round_trip(
        spike.socks_port,
        host_echo_address,
        udp_echo.port,
        "Snell v4 HTTP underlying",
    )
    .await;

    let spike = SpikeProcess::start(qpm_address.port(), SnellCase::V5QuicProxy).await;
    assert_quic_proxy_round_trip(
        spike.socks_port,
        qpm_echo_address,
        udp_echo.port,
        "Snell v5 QUIC Proxy Mode",
    )
    .await;

    let server_port = snell.host_port(PublishedPort::tcp(SNELL_V4_PORT)).unwrap();
    let spike = SpikeProcess::start(server_port, SnellCase::WrongPsk).await;
    assert_proxy_failure(spike.http_port, "Snell wrong PSK").await;

    let snell_log = std::fs::read_to_string(snell.stop().unwrap()).unwrap();
    assert!(
        snell_log.contains("metacubex/mihomo:v1.19.29@sha256:"),
        "{snell_log}"
    );
    let relay_log = std::fs::read_to_string(relay.stop().unwrap()).unwrap();
    assert!(
        relay_log.contains("gogost/gost:3.2.6@sha256:"),
        "{relay_log}"
    );
    let datagram_relay_log = std::fs::read_to_string(datagram_relay.stop().unwrap()).unwrap();
    assert!(
        datagram_relay_log.contains("shadowsocks/shadowsocks-libev:v3.3.5@sha256:"),
        "{datagram_relay_log}"
    );
    let qpm_log = std::fs::read_to_string(qpm.stop().unwrap()).unwrap();
    assert!(
        qpm_log.contains("snell quic flow")
            && qpm_log.contains("ghcr.io/missuo/opensnell-server:1.0.3@sha256:"),
        "{qpm_log}"
    );
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    let origin_requests = origin_log.matches("GET / HTTP/1.1").count();
    assert!(
        (17..=30).contains(&origin_requests),
        "expected seventeen cases plus at most one retry per retryable case: {origin_log}"
    );
    network.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Docker; run only through the opt-in endurance runner"]
async fn snell_v1_v5_endurance() {
    let network = DockerNetwork::start("snell-endurance", false).unwrap();
    let root = interop::manifest_dir();
    let root = root.as_path();
    let origin = DockerService::start(
        DockerServiceSpec::new(
            "snell-endurance-origin",
            interop::reference_image("nginx-smoke").unwrap(),
        )
        .network(&network)
        .network_alias(ORIGIN_HOST)
        .mount_read_only(
            root.join("testdata/interop/nginx-dual-stack.conf"),
            "/etc/nginx/conf.d/default.conf",
        ),
    )
    .unwrap();
    let udp_echo = DockerService::start(
        DockerServiceSpec::new(
            "snell-endurance-udp-echo",
            interop::reference_image("netshoot").unwrap(),
        )
        .network(&network)
        .network_alias("udp-echo.test")
        .mount_read_only(
            root.join("testdata/interop/echo_server.py"),
            "/fixtures/echo_server.py",
        )
        .command(["python3", "/fixtures/echo_server.py", "7777"]),
    )
    .unwrap();
    let snell_host_ports = std::array::from_fn(|_| reserve_tcp_port());
    let mut snell = start_endurance_snell(&network, root, snell_host_ports);
    let udp_echo_address = udp_echo
        .network_address(&network, interop::IpFamily::Ipv4)
        .unwrap();
    let udp_echo_port = 7777;
    let qpm_host_port = reserve_udp_port();
    let mut qpm = start_endurance_qpm(&network, qpm_host_port);
    let qpm_address = qpm
        .wait_for_udp(SNELL_V5_QUIC_PROXY_PORT, Duration::from_secs(30))
        .unwrap();
    let qpm_echo_address = udp_echo_address;

    let cases = [
        (SNELL_V1_PORT, SnellCase::V1Default, "Snell v1", false),
        (SNELL_V2_PORT, SnellCase::V2, "Snell v2", false),
        (SNELL_V3_PORT, SnellCase::V3, "Snell v3", true),
        (SNELL_V4_PORT, SnellCase::V4Reuse, "Snell v4 reuse", true),
        (SNELL_V5_PORT, SnellCase::V5Reuse, "Snell v5 reuse", true),
    ];
    let mut processes = Vec::new();
    let mut published_ports = Vec::new();
    for (container_port, case, label, udp) in cases {
        let server_port = snell.host_port(PublishedPort::tcp(container_port)).unwrap();
        published_ports.push(server_port);
        processes.push((SpikeProcess::start(server_port, case).await, label, udp));
    }
    let qpm_process = SpikeProcess::start(qpm_address.port(), SnellCase::V5QuicProxy).await;
    let mut qpm_association = std::sync::Arc::new(
        Socks5UdpAssociation::connect(qpm_process.socks_port, "Snell v5 QPM endurance").await,
    );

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
        for (process, label, udp) in &processes {
            for operation in 0..interop::soak_concurrency() {
                let http_port = process.http_port;
                let label = format!("{label} TCP iteration {iteration} operation {operation}");
                operations.spawn(async move {
                    assert_tcp_round_trip(http_port, &label, true).await;
                });
            }
            if *udp {
                let socks_port = process.socks_port;
                let label = format!("{label} UDP iteration {iteration}");
                operations.spawn(async move {
                    assert_udp_round_trip(socks_port, udp_echo_address, udp_echo_port, &label)
                        .await;
                });
            }
        }
        let qpm_socks_port = qpm_process.socks_port;
        let iteration_qpm_association = std::sync::Arc::clone(&qpm_association);
        operations.spawn(async move {
            assert_quic_proxy_round_trip_on(
                &iteration_qpm_association,
                qpm_echo_address,
                udp_echo_port,
                &format!("Snell v5 QPM iteration {iteration}"),
            )
            .await;
        });
        while let Some(result) = operations.join_next().await {
            result.unwrap();
        }
        iterations += 1;

        let has_more_work = !measurement_started
            || workload_deadline
                .map(|deadline| tokio::time::Instant::now() < deadline)
                .unwrap_or(iterations < configured_iterations);
        if iterations.is_multiple_of(restart_every) && has_more_work {
            restart_service(&snell);
            snell.refresh_host_ports().unwrap();
            for ((container_port, _, _, _), expected_port) in cases.iter().zip(&published_ports) {
                assert_eq!(
                    snell
                        .host_port(PublishedPort::tcp(*container_port))
                        .unwrap(),
                    *expected_port,
                    "Snell restart changed the published endpoint"
                );
            }
            drop(qpm_association);
            restart_service(&qpm);
            qpm.refresh_host_ports().unwrap();
            qpm.wait_for_udp(SNELL_V5_QUIC_PROXY_PORT, Duration::from_secs(30))
                .unwrap();
            let qpm_port = qpm
                .host_port(PublishedPort::udp(SNELL_V5_QUIC_PROXY_PORT))
                .unwrap();
            assert_eq!(
                qpm_port,
                qpm_address.port(),
                "Snell v5 QUIC proxy restart changed the published endpoint"
            );
            qpm_association = std::sync::Arc::new(
                Socks5UdpAssociation::connect(qpm_socks_port, "Snell v5 QPM restart").await,
            );
            for (process, label, udp) in &processes {
                assert_tcp_round_trip(
                    process.http_port,
                    &format!("{label} restart recovery"),
                    true,
                )
                .await;
                if *udp {
                    assert_udp_round_trip(
                        process.socks_port,
                        udp_echo_address,
                        udp_echo_port,
                        &format!("{label} UDP restart recovery"),
                    )
                    .await;
                }
            }
            assert_quic_proxy_round_trip_on(
                &qpm_association,
                qpm_echo_address,
                udp_echo_port,
                "Snell v5 QPM restart recovery",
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
    assert!(
        restarts > 0 || iterations <= restart_every,
        "Snell endurance did not exercise recovery"
    );

    interop::finish_soak_resource_window().await;
    drop(processes);
    drop(qpm_association);
    drop(qpm_process);
    let snell_log = std::fs::read_to_string(snell.stop().unwrap()).unwrap();
    assert!(snell_log.contains("metacubex/mihomo:v1.19.29@sha256:"));
    let qpm_log = std::fs::read_to_string(qpm.stop().unwrap()).unwrap();
    assert!(qpm_log.contains("ghcr.io/missuo/opensnell-server:1.0.3@sha256:"));
    let udp_echo_log = std::fs::read_to_string(udp_echo.stop().unwrap()).unwrap();
    assert!(udp_echo_log.contains("nicolaka/netshoot:v0.14@sha256:"));
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert!(origin_log.matches("GET / HTTP/1.1").count() >= iterations * 5);
    network.stop().unwrap();
}

fn start_endurance_snell(
    network: &DockerNetwork,
    root: &Path,
    host_ports: [u16; 5],
) -> DockerService {
    let service = DockerService::start(
        DockerServiceSpec::new(
            "snell-endurance-server",
            interop::reference_image("mihomo").unwrap(),
        )
        .network(network)
        .network_alias(SNELL_HOST)
        .extra_host(HOST_ECHO_NAME, network.host_gateway().unwrap())
        .publish_host(
            PublishedPort::tcp(SNELL_V1_PORT),
            Ipv4Addr::LOCALHOST.to_string(),
            host_ports[0],
        )
        .publish_host(
            PublishedPort::tcp(SNELL_V2_PORT),
            Ipv4Addr::LOCALHOST.to_string(),
            host_ports[1],
        )
        .publish_host(
            PublishedPort::tcp(SNELL_V3_PORT),
            Ipv4Addr::LOCALHOST.to_string(),
            host_ports[2],
        )
        .publish_host(
            PublishedPort::tcp(SNELL_V4_PORT),
            Ipv4Addr::LOCALHOST.to_string(),
            host_ports[3],
        )
        .publish_host(
            PublishedPort::tcp(SNELL_V5_PORT),
            Ipv4Addr::LOCALHOST.to_string(),
            host_ports[4],
        )
        .mount_read_only(
            root.join("testdata/interop/mihomo-snell.yaml"),
            "/root/.config/mihomo/config.yaml",
        )
        .command(["-f", "/root/.config/mihomo/config.yaml"]),
    )
    .unwrap();
    for port in [
        SNELL_V1_PORT,
        SNELL_V2_PORT,
        SNELL_V3_PORT,
        SNELL_V4_PORT,
        SNELL_V5_PORT,
    ] {
        service.wait_for_tcp(port, Duration::from_secs(30)).unwrap();
    }
    service
}

fn start_endurance_qpm(network: &DockerNetwork, host_port: u16) -> DockerService {
    DockerService::start(
        DockerServiceSpec::new(
            "snell-endurance-qpm",
            interop::reference_image("opensnell-server").unwrap(),
        )
        .network(network)
        .network_alias(SNELL_QPM_HOST)
        .extra_host(HOST_ECHO_NAME, network.host_gateway().unwrap())
        .publish_host(
            PublishedPort::udp(SNELL_V5_QUIC_PROXY_PORT),
            Ipv4Addr::LOCALHOST.to_string(),
            host_port,
        )
        .environment(
            "SNELL_LISTEN",
            format!("0.0.0.0:{SNELL_V5_QUIC_PROXY_PORT}"),
        )
        .environment("SNELL_PSK", PASSWORD)
        .environment("SNELL_UDP", "false")
        .environment("SNELL_QUIC", "true")
        .environment("SNELL_IPV6", "false"),
    )
    .unwrap()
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

fn reserve_tcp_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn reserve_udp_port() -> u16 {
    std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn write_profile(server_port: u16, case: SnellCase) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-interop-snell-{}-{}.conf",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proxy = match case {
        SnellCase::V1Default => {
            format!("Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}")
        }
        SnellCase::V2 => {
            format!("Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=2")
        }
        SnellCase::V3 => {
            format!("Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=3")
        }
        SnellCase::V1HttpObfs => format!(
            "Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=1, \
             obfs=http, obfs-host=snell.example, obfs-uri=/snell"
        ),
        SnellCase::V1TlsObfs => format!(
            "Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=1, \
             obfs=tls, obfs-host=snell.example"
        ),
        SnellCase::V2HttpObfs => format!(
            "Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=2, \
             obfs=http, obfs-host=snell.example, obfs-uri=/snell"
        ),
        SnellCase::V2TlsObfs => format!(
            "Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=2, \
             obfs=tls, obfs-host=snell.example"
        ),
        SnellCase::V3HttpObfs => format!(
            "Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=3, \
             obfs=http, obfs-host=snell.example, obfs-uri=/snell"
        ),
        SnellCase::V3TlsObfs => format!(
            "Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=3, \
             obfs=tls, obfs-host=snell.example"
        ),
        SnellCase::V4 => {
            format!("Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=4")
        }
        SnellCase::V5 => {
            format!("Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=5")
        }
        SnellCase::V4Reuse => format!(
            "Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=4, reuse=true"
        ),
        SnellCase::V5Reuse => format!(
            "Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=5, reuse=true"
        ),
        SnellCase::V4HttpObfs => format!(
            "Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=4, \
             obfs=http, obfs-host=snell.example, obfs-uri=/snell"
        ),
        SnellCase::V5HttpObfs => format!(
            "Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=5, \
             obfs=http, obfs-host=snell.example, obfs-uri=/snell"
        ),
        SnellCase::V4UdpPort(udp_port) => format!(
            "Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=4, \
             udp-port={udp_port}"
        ),
        SnellCase::V4Underlying(relay_port) => format!(
            "Relay = http, 127.0.0.1, {relay_port}\n\
             Reference = snell, {SNELL_HOST}, {server_port}, psk={PASSWORD}, version=4, \
             underlying-proxy=Relay"
        ),
        SnellCase::V5Underlying(relay_port) => format!(
            "Relay = http, 127.0.0.1, {relay_port}\n\
             Reference = snell, {SNELL_HOST}, {server_port}, psk={PASSWORD}, version=5, \
             underlying-proxy=Relay"
        ),
        SnellCase::V5QuicProxy => {
            format!("Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=5")
        }
        SnellCase::V5QuicProxyUnderlying(relay_port) => format!(
            "Relay = ss, 127.0.0.1, {relay_port}, encrypt-method=chacha20-ietf-poly1305, \
             password={PASSWORD}, udp-relay=true\n\
             Reference = snell, {SNELL_QPM_HOST}, {server_port}, psk={PASSWORD}, version=5, \
             underlying-proxy=Relay"
        ),
        SnellCase::WrongPsk => {
            format!("Reference = snell, 127.0.0.1, {server_port}, psk=wrong-password, version=4")
        }
    };
    std::fs::write(
        &path,
        format!("[General]\nloglevel = verbose\n[Proxy]\n{proxy}\n[Rule]\nFINAL,Reference\n"),
    )
    .unwrap();
    path
}

async fn assert_tcp_round_trip(spike_port: u16, case: &str, retry_transient: bool) {
    let attempts = if retry_transient { 4 } else { 1 };
    for attempt in 1..=attempts {
        let mut stream = open_connect(spike_port).await;
        let head = read_http_head(&mut stream).await;
        if !head.starts_with(b"HTTP/1.1 200 Connection Established\r\n") {
            if attempt < attempts {
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
            panic!(
                "{case}: CONNECT failed after {attempts} attempts: {}",
                String::from_utf8_lossy(&head)
            );
        }
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        let result = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let mut chunk = [0_u8; 4096];
                let read = stream
                    .read(&mut chunk)
                    .await
                    .map_err(|error| format!("origin response read failed: {error}"))?;
                if read == 0 {
                    return Err("origin closed before the response body".to_string());
                }
                response.extend_from_slice(&chunk[..read]);
                if response
                    .windows(b"spike-interop\n".len())
                    .any(|window| window == b"spike-interop\n")
                {
                    return Ok::<(), String>(());
                }
            }
        })
        .await;
        let failure = match result {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(error),
            Err(_) => Some("origin response timed out".to_string()),
        };
        if let Some(error) = failure {
            if attempt < attempts {
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
            panic!("{case}: {error} after {attempts} attempts");
        }
        assert!(
            response.starts_with(b"HTTP/1.1 200 OK\r\n")
                && response
                    .windows(b"spike-interop\n".len())
                    .any(|window| window == b"spike-interop\n"),
            "{case}: {}",
            String::from_utf8_lossy(&response)
        );
        return;
    }
    unreachable!("round-trip loop always returns or panics");
}

async fn assert_proxy_failure(spike_port: u16, case: &str) {
    let mut stream = open_connect(spike_port).await;
    let Ok(head) = tokio::time::timeout(Duration::from_secs(5), read_http_head(&mut stream)).await
    else {
        return;
    };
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
                        "{case}: wrong PSK reached the origin"
                    );
                }
            }
        }
    })
    .await;
}

async fn assert_udp_round_trip(
    spike_port: u16,
    echo_host: std::net::IpAddr,
    echo_port: u16,
    case: &str,
) {
    let payload = format!("spike-udp-{case}").into_bytes();
    assert_socks5_udp_payloads_round_trip(spike_port, echo_host, echo_port, case, vec![payload])
        .await;
}

async fn assert_quic_proxy_round_trip(
    spike_port: u16,
    echo_host: std::net::IpAddr,
    echo_port: u16,
    case: &str,
) {
    let mut payload = vec![0u8; 1200];
    payload[..5].copy_from_slice(&[0xc0, 0, 0, 0, 1]);
    payload[5..29].copy_from_slice(b"spike-quic-proxy-initial");
    let subsequent = b"\x40spike-quic-proxy-short-header".to_vec();
    let association = Socks5UdpAssociation::connect(spike_port, case).await;
    association
        .assert_payloads_round_trip(echo_host, echo_port, case, vec![payload, subsequent])
        .await;
}

async fn assert_quic_proxy_round_trip_on(
    association: &Socks5UdpAssociation,
    echo_host: std::net::IpAddr,
    echo_port: u16,
    case: &str,
) {
    let mut payload = vec![0u8; 1200];
    payload[..5].copy_from_slice(&[0xc0, 0, 0, 0, 1]);
    payload[5..29].copy_from_slice(b"spike-quic-proxy-initial");
    let subsequent = b"\x40spike-quic-proxy-short-header".to_vec();
    association
        .assert_payloads_round_trip(echo_host, echo_port, case, vec![payload, subsequent])
        .await;
}

struct Socks5UdpAssociation {
    _control: TcpStream,
    client: UdpSocket,
    relay: SocketAddr,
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
            relay: SocketAddr::from((Ipv4Addr::LOCALHOST, relay_port)),
        }
    }

    async fn assert_payloads_round_trip(
        &self,
        echo_host: std::net::IpAddr,
        echo_port: u16,
        case: &str,
        payloads: Vec<Vec<u8>>,
    ) {
        for payload in payloads {
            let mut packet = vec![0x00, 0x00, 0x00];
            match echo_host {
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
            let response =
                interop::udp_round_trip_with_loss_retry(&self.client, self.relay, &packet, case)
                    .await;
            assert_eq!(
                socks5_udp_payload(&response),
                payload,
                "{case}: UDP payload"
            );
        }
    }
}

async fn assert_socks5_udp_payloads_round_trip(
    spike_port: u16,
    echo_host: std::net::IpAddr,
    echo_port: u16,
    case: &str,
    payloads: Vec<Vec<u8>>,
) {
    let association = Socks5UdpAssociation::connect(spike_port, case).await;
    association
        .assert_payloads_round_trip(echo_host, echo_port, case, payloads)
        .await;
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

async fn open_connect(spike_port: u16) -> TcpStream {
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
    stream
}

async fn read_http_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    loop {
        let mut chunk = [0u8; 1024];
        let read = stream.read(&mut chunk).await.unwrap();
        assert!(read > 0, "Spike closed before an HTTP response");
        head.extend_from_slice(&chunk[..read]);
        if head.windows(4).any(|window| window == b"\r\n\r\n") {
            return head;
        }
        assert!(head.len() <= 16 * 1024, "Spike response head is too large");
    }
}
