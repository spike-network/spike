#![cfg(feature = "interop-hysteria2")]

#[path = "../../support/interop.rs"]
mod interop;
#[path = "../../support/interop_probes.rs"]
mod interop_probes;

use interop::{DockerNetwork, DockerService, DockerServiceSpec, PublishedPort};
use interop_probes::{
    Socks5UdpAssociation, SpikeProcess, UdpEcho, assert_udp_round_trip_to, interop_log_dir,
    open_tcp_tunnel, read_origin_response, restart_service, unique_name, unique_temp_path,
};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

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
        let profile = write_profile(
            server_host,
            server_port,
            variant,
            password,
            skip_cert_verify,
            port_hopping,
            underlying_port,
        );
        let log_path =
            interop_log_dir(None).join(format!("{}.stderr.log", unique_name("spike", "")));
        Self::builder(profile)
            .http()
            .socks()
            .stdout_log(log_path)
            .spawn()
            .await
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
    let udp_log = std::fs::read_to_string(udp_echo.stop().unwrap()).unwrap();
    assert!(udp_log.contains("nicolaka/netshoot:v0.14@sha256:"));
    origin.stop().unwrap();
    network.stop().unwrap();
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
    let path = unique_temp_path("hysteria2", "conf");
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
    interop_probes::assert_tcp_round_trip(spike_port, ORIGIN_HOST, case).await;
}

async fn assert_port_hopping_round_trip(spike_port: u16, socks_port: u16, echo_port: u16) -> usize {
    let mut stream = open_tcp_tunnel(spike_port, ORIGIN_HOST, 80, "port hopping").await;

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
        udp.round_trip_host(
            HOST_ECHO_NAME,
            echo_port,
            &format!("port hopping UDP cycle {cycle}"),
        )
        .await;
        if cycle + 1 < cycles {
            tokio::time::sleep(Duration::from_millis(1_100)).await;
        }
    }
    cycles
}

async fn assert_connect_failure(spike_port: u16, case: &str) {
    interop_probes::assert_connect_failure(spike_port, ORIGIN_HOST, 80, case).await;
}

async fn assert_udp_round_trip(spike_port: u16, echo_port: u16, case: &str) {
    interop_probes::assert_udp_round_trip(spike_port, HOST_ECHO_NAME, echo_port, case).await;
}
