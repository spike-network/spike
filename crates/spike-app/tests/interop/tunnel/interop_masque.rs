#![cfg(feature = "interop-masque")]

#[path = "../../support/interop.rs"]
mod interop;
#[path = "../../support/interop_probes.rs"]
mod interop_probes;

use interop::{DockerNetwork, DockerService, DockerServiceSpec, PublishedPort};
use interop_probes::{
    MtlsFixture, Socks5UdpAssociation, Socks5UdpTarget, SpikeProcess, TcpEcho, UdpEcho,
    assert_echo_round_trip, encode_socks5_udp_packet, interop_log_dir, open_connect,
    read_http_head_with_timeout, reserve_udp_port, restart_service as restart_container,
    socks5_udp_payload,
};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const REFERENCE_MODULE: &str = "github.com/quic-go/masque-go";
const REFERENCE_VERSION: &str = "v0.4.0";
const REFERENCE_SUM: &str = "h1:7elD7yLRK2+84IUWtrfxqzJVu3o+6wNQzpOpBjlCGcU=";
const REFERENCE_GO_VERSION: &str = "go1.26.5";
const TLS_SERVER_NAME: &str = "masque-proxy.example.test";
const USERNAME: &str = "mock-user";
const PASSWORD: &str = "mock-pass";
const WRONG_PASSWORD: &str = "wrong-pass";
const PKCS12_PASSWORD: &str = "interop-p12-password";
const SS_RELAY_PORT: u16 = 8488;
const CONTAINER_TCP_ECHO_PORT: u16 = 9_001;
const CONTAINER_UDP_ECHO_PORT: u16 = 9_002;

struct UpstreamReferenceProxy {
    child: Child,
}

impl UpstreamReferenceProxy {
    async fn start(binary: &Path, port: u16) -> Self {
        assert_upstream_reference_binary(binary);
        let root = interop::manifest_dir();
        let log = reference_log("masque-upstream-reference.log");
        let authority = format!("127.0.0.1:{port}");
        let template =
            format!("https://{authority}/.well-known/masque/udp/{{target_host}}/{{target_port}}/");
        let child = Command::new(binary)
            .args([
                "-b",
                &authority,
                "-t",
                &template,
                "-c",
                root.join("testdata/interop/hy2-server.crt")
                    .to_str()
                    .unwrap(),
                "-k",
                root.join("testdata/interop/hy2-server.key")
                    .to_str()
                    .unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let mut proxy = Self { child };
        proxy.wait_until_running().await;
        proxy
    }

    async fn wait_until_running(&mut self) {
        for _ in 0..100 {
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("MASQUE upstream reference proxy exited during startup: {status}");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

impl Drop for UpstreamReferenceProxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct MatrixReferenceProxy {
    child: Child,
    binary: PathBuf,
    log_path: PathBuf,
    port: u16,
    fixture: MtlsFixture,
}

struct ContainerReferenceProxy {
    service: DockerService,
    binary: PathBuf,
    server: String,
    port: u16,
}

impl ContainerReferenceProxy {
    async fn start(network: &DockerNetwork, fixture: &MtlsFixture) -> Self {
        let binary = build_matrix_reference_for("linux", "amd64");
        let service = DockerService::start(
            DockerServiceSpec::new(
                "masque-reference",
                interop::reference_image("debian-snell-runtime").unwrap(),
            )
            .network(network)
            .network_alias("masque.example.test")
            .publish(PublishedPort::udp(8_443))
            .mount_read_only(&binary, "/usr/local/bin/masque-reference")
            .mount_read_only(&fixture.server_certificate, "/etc/masque/server.pem")
            .mount_read_only(&fixture.server_key, "/etc/masque/server-key.pem")
            .mount_read_only(&fixture.ca_certificate, "/etc/masque/ca.pem")
            .command([
                "/usr/local/bin/masque-reference",
                "--bind",
                "0.0.0.0:8443",
                "--cert",
                "/etc/masque/server.pem",
                "--key",
                "/etc/masque/server-key.pem",
                "--client-ca",
                "/etc/masque/ca.pem",
                "--username",
                USERNAME,
                "--password",
                PASSWORD,
                "--tcp-echo",
                "0.0.0.0:9001",
                "--udp-echo",
                "0.0.0.0:9002",
            ]),
        )
        .unwrap();
        service
            .wait_for_udp(8_443, Duration::from_secs(20))
            .unwrap();
        Self {
            service,
            binary,
            server: "masque.example.test".to_string(),
            port: 8_443,
        }
    }
}

impl MatrixReferenceProxy {
    async fn start() -> Self {
        let binary = build_matrix_reference();
        let fixture = generate_mtls_fixture();
        let port = reserve_udp_port();
        let log_path = reference_log_path("masque-matrix-reference.log");
        let child = Self::spawn(&binary, &fixture, port, &log_path, false);
        let mut proxy = Self {
            child,
            binary,
            log_path,
            port,
            fixture,
        };
        proxy.wait_until_running(1).await;
        proxy
    }

    async fn start_without_client_auth() -> Self {
        let binary = build_matrix_reference();
        let fixture = generate_mtls_fixture();
        let port = reserve_udp_port();
        let log_path = reference_log_path("masque-auth-reference.log");
        let child = Self::spawn(&binary, &fixture, port, &log_path, true);
        let mut proxy = Self {
            child,
            binary,
            log_path,
            port,
            fixture,
        };
        proxy.wait_until_running(1).await;
        proxy
    }

    fn spawn(
        binary: &Path,
        fixture: &MtlsFixture,
        port: u16,
        log_path: &Path,
        omit_client_auth: bool,
    ) -> Child {
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)
            .unwrap();
        let mut command = Command::new(binary);
        command
            .args(["--bind", &format!("0.0.0.0:{port}"), "--cert"])
            .arg(&fixture.server_certificate)
            .arg("--key")
            .arg(&fixture.server_key)
            .args(["--username", USERNAME, "--password", PASSWORD]);
        if !omit_client_auth {
            command.arg("--client-ca").arg(&fixture.ca_certificate);
        }
        command
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap()
    }

    async fn wait_until_running(&mut self, minimum_starts: usize) {
        for _ in 0..150 {
            if self.read_log().matches("listening on").count() >= minimum_starts {
                return;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!(
                    "MASQUE matrix reference exited during startup: {status}: {}",
                    self.read_log()
                );
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!(
            "MASQUE matrix reference did not become ready: {}",
            self.read_log()
        );
    }

    async fn restart(&mut self) {
        self.stop_child();
        let minimum_starts = self.read_log().matches("listening on").count() + 1;
        self.child = Self::spawn(
            &self.binary,
            &self.fixture,
            self.port,
            &self.log_path,
            false,
        );
        self.wait_until_running(minimum_starts).await;
    }

    fn read_log(&self) -> String {
        std::fs::read_to_string(&self.log_path).unwrap_or_default()
    }

    fn stop_child(&mut self) {
        if self.child.try_wait().unwrap().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

impl Drop for MatrixReferenceProxy {
    fn drop(&mut self) {
        self.stop_child();
        let _ = std::fs::remove_file(&self.binary);
    }
}

fn generate_mtls_fixture() -> MtlsFixture {
    MtlsFixture::generate(
        "spike-interop-masque-mtls",
        TLS_SERVER_NAME,
        PKCS12_PASSWORD,
    )
}

#[derive(Default)]
struct SpikeOptions<'a> {
    username: Option<&'a str>,
    password: Option<&'a str>,
    client_pkcs12: Option<&'a str>,
    hopping: Option<(u16, u16)>,
    underlying: Option<(&'a str, u16)>,
}

impl SpikeProcess {
    async fn start(server: &str, server_port: u16, options: SpikeOptions<'_>) -> Self {
        let profile = write_profile(server, server_port, &options);
        Self::builder(profile).http().socks().spawn().await
    }
}

struct UdpForwarder {
    port: u16,
    forwarded: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

struct DockerResources {
    network: DockerNetwork,
    services: Vec<DockerService>,
}

impl DockerResources {
    async fn start_datagram_path(
        fixture: &MtlsFixture,
    ) -> (Self, String, u16, u16, ContainerReferenceProxy) {
        let network = DockerNetwork::start("masque-underlying", false).unwrap();
        let reference = ContainerReferenceProxy::start(&network, fixture).await;
        let relay = DockerService::start(
            DockerServiceSpec::new(
                "masque-ss-underlying",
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
                "mock-secret".to_string(),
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
        let relay_port = relay.host_port(PublishedPort::udp(SS_RELAY_PORT)).unwrap();
        (
            Self {
                network,
                services: vec![relay],
            },
            reference.server.clone(),
            reference.port,
            relay_port,
            reference,
        )
    }

    fn finish(mut self) {
        for service in self.services.drain(..) {
            let log = std::fs::read_to_string(service.stop().unwrap()).unwrap();
            assert!(
                log.contains("@sha256:") && !log.contains("Error response from daemon"),
                "{log}"
            );
        }
        self.network.stop().unwrap();
    }
}

impl UdpForwarder {
    async fn start(upstream_port: u16) -> Self {
        let client_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = client_socket.local_addr().unwrap().port();
        let upstream_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let upstream = (Ipv4Addr::LOCALHOST, upstream_port);
        let forwarded = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&forwarded);
        let task = tokio::spawn(async move {
            let mut client_peer = None;
            let mut client_buffer = vec![0_u8; 65_535];
            let mut upstream_buffer = vec![0_u8; 65_535];
            loop {
                tokio::select! {
                    received = client_socket.recv_from(&mut client_buffer) => {
                        let Ok((length, peer)) = received else { return; };
                        client_peer = Some(peer);
                        counter.fetch_add(1, Ordering::Relaxed);
                        if upstream_socket.send_to(&client_buffer[..length], upstream).await.is_err() {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }
                    received = upstream_socket.recv_from(&mut upstream_buffer) => {
                        let Ok((length, source)) = received else {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                            continue;
                        };
                        if source != upstream.into() {
                            continue;
                        }
                        if let Some(peer) = client_peer
                            && client_socket.send_to(&upstream_buffer[..length], peer).await.is_err()
                        {
                            return;
                        }
                    }
                }
            }
        });
        Self {
            port,
            forwarded,
            task,
        }
    }

    fn packet_count(&self) -> usize {
        self.forwarded.load(Ordering::Relaxed)
    }
}

impl Drop for UdpForwarder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the pinned upstream MASQUE reference command"]
async fn masque_connect_udp_interoperates_with_quic_go() {
    let binary = std::env::var_os("SPIKE_INTEROP_MASQUE_PROXY")
        .map(PathBuf::from)
        .expect("SPIKE_INTEROP_MASQUE_PROXY must point to masque-go v0.4.0 cmd/proxy");
    let proxy_port = reserve_udp_port();
    let _proxy = UpstreamReferenceProxy::start(&binary, proxy_port).await;
    let first_echo = UdpEcho::start().await;
    let second_echo = UdpEcho::start().await;
    let spike = SpikeProcess::start("127.0.0.1", proxy_port, SpikeOptions::default()).await;
    let association = Socks5UdpAssociation::connect(spike.socks_port, "upstream reference").await;

    association
        .round_trip(first_echo.port, b"masque-first-destination")
        .await;
    association
        .round_trip(second_echo.port, b"masque-second-destination")
        .await;
    association
        .round_trip(first_echo.port, b"masque-reused-flow")
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Go 1.26.5; run only in the dedicated MASQUE interop job"]
async fn masque_tcp_auth_mtls_hopping_and_recovery_interoperate() {
    let mut reference = MatrixReferenceProxy::start().await;
    let echo = TcpEcho::start_unspecified().await;
    let authenticated = SpikeProcess::start(
        "127.0.0.1",
        reference.port,
        SpikeOptions {
            username: Some(USERNAME),
            password: Some(PASSWORD),
            client_pkcs12: Some(&reference.fixture.client_pkcs12),
            ..SpikeOptions::default()
        },
    )
    .await;

    assert_tcp_round_trip(authenticated.http_port, echo.port, "first ordinary CONNECT").await;
    assert_tcp_round_trip(
        authenticated.http_port,
        echo.port,
        "reused ordinary CONNECT",
    )
    .await;
    let first_log = reference.read_log();
    assert!(
        one_connection_served_at_least(&first_log, "CONNECT accepted", 2),
        "ordinary CONNECT streams did not share an authenticated QUIC session: {first_log}"
    );

    reference.restart().await;
    assert_tcp_round_trip(
        authenticated.http_port,
        echo.port,
        "ordinary CONNECT after restart",
    )
    .await;
    let recovered_log = reference.read_log();
    assert_eq!(
        recovered_log.matches("listening on").count(),
        2,
        "reference process did not restart exactly once: {recovered_log}"
    );

    let wrong_auth = SpikeProcess::start(
        "127.0.0.1",
        reference.port,
        SpikeOptions {
            username: Some(USERNAME),
            password: Some(WRONG_PASSWORD),
            client_pkcs12: Some(&reference.fixture.client_pkcs12),
            ..SpikeOptions::default()
        },
    )
    .await;
    assert_tcp_failure(wrong_auth.http_port, echo.port, "wrong Basic credentials").await;

    let missing_cert = SpikeProcess::start(
        "127.0.0.1",
        reference.port,
        SpikeOptions {
            username: Some(USERNAME),
            password: Some(PASSWORD),
            ..SpikeOptions::default()
        },
    )
    .await;
    assert_tcp_failure(
        missing_cert.http_port,
        echo.port,
        "missing PKCS#12 identity",
    )
    .await;

    let hop_a = UdpForwarder::start(reference.port).await;
    let hop_b = UdpForwarder::start(reference.port).await;
    let hopping = SpikeProcess::start(
        "127.0.0.1",
        hop_a.port,
        SpikeOptions {
            username: Some(USERNAME),
            password: Some(PASSWORD),
            client_pkcs12: Some(&reference.fixture.client_pkcs12),
            hopping: Some((hop_a.port, hop_b.port)),
            ..SpikeOptions::default()
        },
    )
    .await;
    let payload = b"ordinary CONNECT remains live across hopping intervals";
    let mut stream = open_tcp_tunnel(hopping.http_port, echo.port, "port hopping").await;
    for _ in 0..3 {
        stream.write_all(payload).await.unwrap();
        let mut echoed = vec![0_u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut echoed))
            .await
            .expect("port-hopping TCP response timed out")
            .unwrap();
        assert_eq!(echoed, payload);
        tokio::time::sleep(Duration::from_millis(1_100)).await;
    }
    drop(stream);
    assert!(hop_a.packet_count() > 0, "first hopping port was unused");
    assert!(hop_b.packet_count() > 0, "second hopping port was unused");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Go 1.26.5 and Docker; run only in the dedicated MASQUE interop job"]
async fn masque_udp_auth_recovery_and_datagram_underlying_interoperate() {
    let mut reference = MatrixReferenceProxy::start().await;
    let first_echo = UdpEcho::start().await;
    let second_echo = UdpEcho::start().await;
    let authenticated = SpikeProcess::start(
        "127.0.0.1",
        reference.port,
        SpikeOptions {
            username: Some(USERNAME),
            password: Some(PASSWORD),
            client_pkcs12: Some(&reference.fixture.client_pkcs12),
            ..SpikeOptions::default()
        },
    )
    .await;
    let first = Socks5UdpAssociation::connect(authenticated.socks_port, "direct UDP").await;
    first.round_trip(first_echo.port, b"first UDP target").await;
    first
        .round_trip(second_echo.port, b"second UDP target")
        .await;
    let first_log = reference.read_log();
    assert!(
        one_connection_served_at_least(&first_log, "CONNECT-UDP accepted", 2),
        "CONNECT-UDP targets did not share one authenticated QUIC session: {first_log}"
    );

    drop(first);
    reference.restart().await;
    let recovered =
        Socks5UdpAssociation::connect(authenticated.socks_port, "UDP after restart").await;
    recovered
        .round_trip(first_echo.port, b"UDP after server restart")
        .await;

    let wrong_auth_reference = MatrixReferenceProxy::start_without_client_auth().await;
    let wrong_auth = SpikeProcess::start(
        "127.0.0.1",
        wrong_auth_reference.port,
        SpikeOptions {
            username: Some(USERNAME),
            password: Some(WRONG_PASSWORD),
            ..SpikeOptions::default()
        },
    )
    .await;
    assert_udp_failure(
        wrong_auth.socks_port,
        first_echo.port,
        "wrong Basic credentials",
    )
    .await;

    let (resources, masque_host, masque_port, relay_port, container_reference) =
        DockerResources::start_datagram_path(&reference.fixture).await;
    let chained = SpikeProcess::start(
        &masque_host,
        masque_port,
        SpikeOptions {
            username: Some(USERNAME),
            password: Some(PASSWORD),
            client_pkcs12: Some(&reference.fixture.client_pkcs12),
            underlying: Some(("127.0.0.1", relay_port)),
            ..SpikeOptions::default()
        },
    )
    .await;
    assert_tcp_round_trip(chained.http_port, CONTAINER_TCP_ECHO_PORT, "chained TCP").await;
    let chained_udp = Socks5UdpAssociation::connect(chained.socks_port, "chained UDP").await;
    chained_udp
        .round_trip(
            CONTAINER_UDP_ECHO_PORT,
            b"CONNECT-UDP over datagram underlying",
        )
        .await;
    let reference_log =
        std::fs::read_to_string(container_reference.service.stop().unwrap()).unwrap();
    assert!(
        reference_log.contains("CONNECT accepted")
            && reference_log.contains("CONNECT-UDP accepted"),
        "{reference_log}"
    );
    let _ = std::fs::remove_file(container_reference.binary);
    resources.finish();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Go 1.26.5; run only through the opt-in endurance runner"]
async fn masque_h3_endurance() {
    let mut reference = MatrixReferenceProxy::start().await;
    let tcp_echo = TcpEcho::start_unspecified().await;
    let udp_echo = UdpEcho::start().await;
    let hop_a = UdpForwarder::start(reference.port).await;
    let hop_b = UdpForwarder::start(reference.port).await;
    let process = SpikeProcess::start(
        "127.0.0.1",
        hop_a.port,
        SpikeOptions {
            username: Some(USERNAME),
            password: Some(PASSWORD),
            client_pkcs12: Some(&reference.fixture.client_pkcs12),
            hopping: Some((hop_a.port, hop_b.port)),
            ..SpikeOptions::default()
        },
    )
    .await;

    let mut live = open_tcp_tunnel(process.http_port, tcp_echo.port, "endurance hopping").await;
    let hop_cycles = positive_env("SPIKE_INTEROP_MASQUE_HOP_CYCLES", 4);
    for cycle in 0..hop_cycles {
        let payload = format!("MASQUE live hopping cycle {cycle}").into_bytes();
        live.write_all(&payload).await.unwrap();
        let mut echoed = vec![0_u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(10), live.read_exact(&mut echoed))
            .await
            .expect("MASQUE live hopping response timed out")
            .unwrap();
        assert_eq!(echoed, payload);
        if cycle + 1 < hop_cycles {
            tokio::time::sleep(Duration::from_millis(1_100)).await;
        }
    }
    drop(live);
    assert!(hop_a.packet_count() > 0, "first hopping port was unused");
    assert!(hop_b.packet_count() > 0, "second hopping port was unused");

    let concurrency = interop::soak_concurrency();
    let restart_every = interop::soak_restart_every();
    let mut schedule = interop::SoakSchedule::start().await;
    let mut restarts = 0usize;
    while schedule.should_run() {
        let iteration = schedule.iteration();
        let mut tasks = tokio::task::JoinSet::new();
        for operation in 0..concurrency {
            let http_port = process.http_port;
            let socks_port = process.socks_port;
            let tcp_port = tcp_echo.port;
            let udp_port = udp_echo.port;
            tasks.spawn(async move {
                let case = format!("MASQUE H3 endurance {iteration}/{operation}");
                assert_tcp_round_trip(http_port, tcp_port, &case).await;
                let association = Socks5UdpAssociation::connect(socks_port, &case).await;
                association
                    .round_trip_with_retries(
                        udp_port,
                        format!("masque-h3-udp-{iteration}-{operation}").as_bytes(),
                    )
                    .await;
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
        schedule.complete_iteration();

        if schedule.iteration().is_multiple_of(restart_every) && schedule.has_more_work() {
            reference.restart().await;
            assert_tcp_round_trip(
                process.http_port,
                tcp_echo.port,
                "MASQUE H3 restart recovery",
            )
            .await;
            let recovered =
                Socks5UdpAssociation::connect(process.socks_port, "MASQUE UDP restart recovery")
                    .await;
            recovered
                .round_trip_with_retries(udp_echo.port, b"masque-udp-restart-recovery")
                .await;
            restarts += 1;
        }
        schedule.begin_measurement_if_ready().await;
    }
    let iterations = schedule.iteration();
    assert!(restarts > 0 || iterations <= restart_every);

    schedule.finish().await;
    let log = reference.read_log();
    let expected_tcp = 1 + iterations * concurrency + restarts;
    let expected_udp = iterations * concurrency + restarts;
    assert!(
        log.matches("CONNECT accepted").count() >= expected_tcp,
        "ordinary CONNECT workload was incomplete: {log}"
    );
    assert!(
        log.matches("CONNECT-UDP accepted").count() >= expected_udp,
        "CONNECT-UDP workload was incomplete: {log}"
    );
    assert_eq!(
        log.matches("listening on").count(),
        restarts + 1,
        "reference generations did not match restart count: {log}"
    );
    let connection_count = log.matches("connection opened id=").count();
    assert!(
        (restarts + 1..=2 * (restarts + 1)).contains(&connection_count),
        "workload opened an unexpected number of QUIC sessions: {log}"
    );
    assert!(
        one_connection_served_both(log.rsplit("listening on").next().unwrap_or(&log)),
        "final generation did not converge TCP and UDP onto one QUIC session: {log}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Go 1.26.5 and Docker; run only through the opt-in endurance runner"]
async fn masque_chained_datagram_endurance() {
    let fixture = generate_mtls_fixture();
    let (resources, masque_host, masque_port, relay_port, reference) =
        DockerResources::start_datagram_path(&fixture).await;
    let process = SpikeProcess::start(
        &masque_host,
        masque_port,
        SpikeOptions {
            username: Some(USERNAME),
            password: Some(PASSWORD),
            client_pkcs12: Some(&fixture.client_pkcs12),
            underlying: Some(("127.0.0.1", relay_port)),
            ..SpikeOptions::default()
        },
    )
    .await;
    let concurrency = interop::soak_concurrency();
    let restart_every = interop::soak_restart_every();
    let mut schedule = interop::SoakSchedule::start().await;
    let mut restarts = 0usize;

    while schedule.should_run() {
        let iteration = schedule.iteration();
        let mut tasks = tokio::task::JoinSet::new();
        for operation in 0..concurrency {
            let http_port = process.http_port;
            let socks_port = process.socks_port;
            tasks.spawn(async move {
                let case = format!("chained MASQUE endurance {iteration}/{operation}");
                assert_tcp_round_trip(http_port, CONTAINER_TCP_ECHO_PORT, &case).await;
                let association = Socks5UdpAssociation::connect(socks_port, &case).await;
                association
                    .round_trip_with_retries(
                        CONTAINER_UDP_ECHO_PORT,
                        format!("masque-chained-udp-{iteration}-{operation}").as_bytes(),
                    )
                    .await;
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
        schedule.complete_iteration();

        if schedule.iteration().is_multiple_of(restart_every) && schedule.has_more_work() {
            restart_container(&reference.service);
            reference
                .service
                .wait_for_udp(8_443, Duration::from_secs(20))
                .unwrap();
            assert_tcp_round_trip(
                process.http_port,
                CONTAINER_TCP_ECHO_PORT,
                "chained MASQUE restart recovery",
            )
            .await;
            let recovered = Socks5UdpAssociation::connect(
                process.socks_port,
                "chained MASQUE UDP restart recovery",
            )
            .await;
            recovered
                .round_trip_with_retries(CONTAINER_UDP_ECHO_PORT, b"chained-restart-recovery")
                .await;
            restarts += 1;
        }
        schedule.begin_measurement_if_ready().await;
    }
    let iterations = schedule.iteration();
    assert!(restarts > 0 || iterations <= restart_every);

    schedule.finish().await;
    drop(process);
    let reference_log = std::fs::read_to_string(reference.service.stop().unwrap()).unwrap();
    // Docker log drivers may rotate the beginning of a long endurance run.
    // Every operation above is already checked end-to-end, so use the retained
    // final server generation only to prove TCP/UDP session convergence.
    let final_generation = reference_log
        .rsplit("listening on")
        .next()
        .unwrap_or(&reference_log);
    let connection_count = final_generation.matches("connection opened id=").count();
    assert!(
        (1..=2).contains(&connection_count),
        "final chained generation opened an unexpected number of QUIC sessions after {iterations} completed batches and {restarts} restarts: {reference_log}"
    );
    assert!(
        one_connection_served_both(final_generation),
        "final chained generation did not converge TCP and UDP onto one QUIC session: {reference_log}"
    );
    let _ = std::fs::remove_file(reference.binary);
    resources.finish();
}

impl Socks5UdpAssociation {
    async fn round_trip(&self, destination_port: u16, payload: &[u8]) {
        let packet = encode_socks5_udp_packet(
            Socks5UdpTarget::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            destination_port,
            payload,
        );
        self.client
            .send_to(&packet, self.relay_addr())
            .await
            .unwrap();

        let mut response = vec![0_u8; 65_535];
        let length = tokio::time::timeout(Duration::from_secs(25), self.client.recv(&mut response))
            .await
            .expect("MASQUE UDP response timed out")
            .unwrap();
        response.truncate(length);
        assert_eq!(socks5_udp_payload(&response), payload);
    }

    async fn round_trip_with_retries(&self, destination_port: u16, payload: &[u8]) {
        let packet = encode_socks5_udp_packet(
            Socks5UdpTarget::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            destination_port,
            payload,
        );
        let mut response = vec![0_u8; 65_535];
        for _ in 0..5 {
            self.client
                .send_to(&packet, self.relay_addr())
                .await
                .unwrap();
            if let Ok(Ok(length)) =
                tokio::time::timeout(Duration::from_secs(3), self.client.recv(&mut response)).await
                && socks5_udp_payload(&response[..length]) == payload
            {
                return;
            }
        }
        panic!("MASQUE UDP response did not arrive after retries");
    }
}

async fn assert_tcp_round_trip(spike_port: u16, echo_port: u16, case: &str) {
    let payload = format!("MASQUE ordinary CONNECT: {case}").into_bytes();
    let mut stream = open_tcp_tunnel(spike_port, echo_port, case).await;
    assert_echo_round_trip(&mut stream, &payload, case).await;
}

async fn open_tcp_tunnel(spike_port: u16, echo_port: u16, case: &str) -> TcpStream {
    let mut stream = open_connect(spike_port, "127.0.0.1", echo_port).await;
    let head = read_http_head_with_timeout(&mut stream, Duration::from_secs(25), case).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "{case}: {}",
        String::from_utf8_lossy(&head)
    );
    stream
}

async fn assert_tcp_failure(spike_port: u16, echo_port: u16, case: &str) {
    let mut stream = open_connect(spike_port, "127.0.0.1", echo_port).await;
    let head = read_http_head_with_timeout(&mut stream, Duration::from_secs(25), case).await;
    assert!(
        !head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "{case}: unexpected success: {}",
        String::from_utf8_lossy(&head)
    );
}

async fn assert_udp_failure(spike_port: u16, destination_port: u16, case: &str) {
    let association = Socks5UdpAssociation::connect(spike_port, case).await;
    let packet = encode_socks5_udp_packet(
        Socks5UdpTarget::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        destination_port,
        case.as_bytes(),
    );
    association
        .client
        .send_to(&packet, association.relay_addr())
        .await
        .unwrap();
    let mut response = [0_u8; 1024];
    assert!(
        tokio::time::timeout(
            Duration::from_secs(2),
            association.client.recv(&mut response)
        )
        .await
        .is_err(),
        "{case}: UDP unexpectedly received a response"
    );
}

fn one_connection_served_at_least(log: &str, operation: &str, minimum: usize) -> bool {
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for line in log.lines().filter(|line| line.contains(operation)) {
        let Some(connection) = line
            .split("connection=")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
        else {
            continue;
        };
        *counts.entry(connection.to_string()).or_default() += 1;
    }
    counts.values().any(|count| *count >= minimum)
}

fn one_connection_served_both(log: &str) -> bool {
    let connections = |operation: &str| {
        log.lines()
            .filter(|line| line.contains(operation))
            .filter_map(|line| {
                line.split("connection=")
                    .nth(1)
                    .and_then(|rest| rest.split_whitespace().next())
                    .map(str::to_string)
            })
            .collect::<std::collections::BTreeSet<_>>()
    };
    let tcp = connections("CONNECT accepted");
    let udp = connections("CONNECT-UDP accepted");
    tcp.iter().any(|connection| udp.contains(connection))
}

fn positive_env(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .map(|value| {
            value
                .parse::<usize>()
                .ok()
                .filter(|value| *value > 0)
                .unwrap_or_else(|| panic!("{name} must be a positive integer"))
        })
        .unwrap_or(default)
}

fn write_profile(server: &str, server_port: u16, options: &SpikeOptions<'_>) -> PathBuf {
    let path = std::env::temp_dir().join(unique_name("masque.conf"));
    let auth = options.username.map_or_else(String::new, |username| {
        format!(
            ", username={username}, password={}",
            options.password.unwrap_or_default()
        )
    });
    let client_cert = options
        .client_pkcs12
        .map_or("", |_| ", client-cert=Interop Client");
    let hopping = options.hopping.map_or_else(String::new, |(first, second)| {
        format!(", port-hopping={first};{second}, port-hopping-interval=1")
    });
    let underlay = options.underlying.map_or_else(String::new, |(host, port)| {
        format!(
            "Underlay = ss, {host}, {port}, encrypt-method=chacha20-ietf-poly1305, \
             password=mock-secret, udp-relay=true\n"
        )
    });
    let underlying = options
        .underlying
        .map_or("", |_| ", underlying-proxy=Underlay");
    let keystore = options.client_pkcs12.map_or_else(String::new, |encoded| {
        format!(
            "[Keystore]\nInterop Client = type=p12, base64={encoded}, password={PKCS12_PASSWORD}\n"
        )
    });
    std::fs::write(
        &path,
        format!(
            "[General]\nloglevel = error\n[Proxy]\n\
             {underlay}Reference = masque, {server}, {server_port}, sni={TLS_SERVER_NAME}, \
             skip-cert-verify=true{auth}{client_cert}{hopping}{underlying}\n\
             [Rule]\nFINAL,Reference\n{keystore}"
        ),
    )
    .unwrap();
    path
}

fn build_matrix_reference() -> PathBuf {
    build_matrix_reference_with_target(None)
}

fn build_matrix_reference_for(os: &str, architecture: &str) -> PathBuf {
    build_matrix_reference_with_target(Some((os, architecture)))
}

fn build_matrix_reference_with_target(target: Option<(&str, &str)>) -> PathBuf {
    let prebuilt = match target {
        None => std::env::var_os("SPIKE_INTEROP_MASQUE_MATRIX_REFERENCE"),
        Some(("linux", "amd64")) => {
            std::env::var_os("SPIKE_INTEROP_MASQUE_MATRIX_REFERENCE_LINUX_AMD64")
        }
        Some(_) => None,
    };
    if let Some(prebuilt) = prebuilt {
        let prebuilt = PathBuf::from(prebuilt);
        assert!(
            prebuilt.is_file(),
            "prebuilt reference is not a file: {prebuilt:?}"
        );
        let binary = std::env::temp_dir().join(unique_name("masque-reference"));
        std::fs::copy(prebuilt, &binary).unwrap();
        return binary;
    }

    let version = Command::new("go").arg("version").output().unwrap();
    assert!(version.status.success());
    assert!(
        String::from_utf8_lossy(&version.stdout).contains(REFERENCE_GO_VERSION),
        "reference fixture requires {REFERENCE_GO_VERSION}: {}",
        String::from_utf8_lossy(&version.stdout)
    );
    let root = interop::manifest_dir();
    let reference = root.join("testdata/interop/masque-reference");
    let binary = std::env::temp_dir().join(unique_name("masque-reference"));
    let mut command = Command::new("go");
    command
        .current_dir(reference)
        .args(["build", "-trimpath", "-o"])
        .arg(&binary)
        .arg(".");
    if let Some((os, architecture)) = target {
        command
            .env("CGO_ENABLED", "0")
            .env("GOOS", os)
            .env("GOARCH", architecture);
    }
    let build = command.output().unwrap();
    assert!(
        build.status.success(),
        "MASQUE reference build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    assert_upstream_reference_binary(&binary);
    binary
}

fn assert_upstream_reference_binary(binary: &Path) {
    let output = Command::new("go")
        .args(["version", "-m"])
        .arg(binary)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "go version -m failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let build_info = String::from_utf8_lossy(&output.stdout);
    let expected = format!("dep\t{REFERENCE_MODULE}\t{REFERENCE_VERSION}\t{REFERENCE_SUM}");
    let module = format!("mod\t{REFERENCE_MODULE}\t{REFERENCE_VERSION}\t{REFERENCE_SUM}");
    assert!(
        build_info.lines().any(|line| {
            let line = line.trim();
            line == expected || line == module
        }),
        "reference binary does not match {REFERENCE_MODULE} {REFERENCE_VERSION}: {build_info}"
    );
}

fn reference_log(suffix: &str) -> std::fs::File {
    std::fs::File::create(reference_log_path(suffix)).unwrap()
}

fn reference_log_path(suffix: &str) -> PathBuf {
    interop_log_dir(None).join(unique_name(suffix))
}

fn unique_name(suffix: &str) -> String {
    interop_probes::unique_name("spike-interop-masque", suffix)
}
