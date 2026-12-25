#![cfg(feature = "interop-trojan")]

#[path = "../../support/interop.rs"]
mod interop;
#[path = "../../support/interop_probes.rs"]
mod interop_probes;

use interop::{DockerNetwork, DockerService, DockerServiceSpec, PublishedPort};
use interop_probes::{
    SpikeProcess, assert_tcp_keepalive_round_trip, assert_tcp_tunnel_round_trip, http_status_code,
    reserve_tcp_port, restart_service, unique_temp_path,
};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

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
            Self::WebSocket => {
                ", ws=true, ws-path=/ws, ws-headers=Host:trojan.test|X-Mock:one|Cookie:a=1;b=2"
            }
        }
    }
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
        let profile = write_profile(
            server_host,
            server_port,
            password,
            skip_cert_verify,
            transport,
            underlying_port,
        );
        Self::builder(profile)
            .http()
            .socks()
            .tcp_idle_timeout()
            .spawn()
            .await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker; run only in the dedicated Trojan interop job"]
async fn trojan_tls_udp_websocket_auth_and_certificate_interoperate() {
    let network = DockerNetwork::start("trojan", false).unwrap();
    let root = interop::manifest_dir();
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
    let root = interop::manifest_dir();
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

    drop(processes);
    let udp_log = std::fs::read_to_string(udp_echo.stop().unwrap()).unwrap();
    assert!(udp_log.contains("nicolaka/netshoot:v0.14@sha256:"));
    let plain_log = std::fs::read_to_string(plain.stop().unwrap()).unwrap();
    assert!(plain_log.contains("p4gefau1t/trojan-go:v0.10.6@sha256:"));
    let websocket_log = std::fs::read_to_string(websocket.stop().unwrap()).unwrap();
    assert!(websocket_log.contains("p4gefau1t/trojan-go:v0.10.6@sha256:"));
    let underlying_log = std::fs::read_to_string(underlying.stop().unwrap()).unwrap();
    assert!(underlying_log.contains("gogost/gost:3.2.6@sha256:"));
    origin.stop().unwrap();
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

fn long_lived_idle() -> Duration {
    interop_probes::long_lived_idle("SPIKE_INTEROP_TROJAN_IDLE_SECONDS")
}

fn write_profile(
    server_host: &str,
    server_port: u16,
    password: &str,
    skip_cert_verify: bool,
    transport: Transport,
    underlying_port: Option<u16>,
) -> PathBuf {
    let path = unique_temp_path(
        &format!("trojan-{}", transport.label().to_ascii_lowercase()),
        "conf",
    );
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
    interop_probes::assert_tcp_round_trip(spike_port, ORIGIN_HOST, case).await;
}

async fn open_tcp_tunnel(spike_port: u16, case: &str) -> TcpStream {
    interop_probes::open_tcp_tunnel(spike_port, ORIGIN_HOST, 80, case).await
}

async fn assert_wrong_password_rejected(spike_port: u16) {
    let (mut stream, head) = interop_probes::connect_response(spike_port, ORIGIN_HOST, 80).await;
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
    let (_, head) = interop_probes::connect_response(spike_port, ORIGIN_HOST, 80).await;
    assert_status(&head, expected, case);
}

fn assert_status(head: &[u8], expected: u16, case: &str) {
    let status = http_status_code(head);
    assert_eq!(
        status,
        Some(expected),
        "{case}: {}",
        String::from_utf8_lossy(head)
    );
}

async fn assert_udp_round_trip(spike_port: u16, echo_port: u16, case: &str) {
    interop_probes::assert_udp_round_trip(spike_port, HOST_ECHO_NAME, echo_port, case).await;
}
