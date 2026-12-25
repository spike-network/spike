#![cfg(feature = "interop-vmess")]

#[path = "../../support/interop.rs"]
mod interop;
#[path = "../../support/interop_probes.rs"]
mod interop_probes;

use interop::{DockerNetwork, DockerService, DockerServiceSpec, PublishedPort};
use interop_probes::{
    Socks5UdpAssociation, Socks5UdpTarget, SpikeProcess, UdpEcho, assert_tcp_keepalive_round_trip,
    assert_tcp_tunnel_round_trip, reserve_tcp_port, restart_service, unique_temp_path,
};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::TcpStream;

const ORIGIN_HOST: &str = "origin.test";
const VMESS_HOST: &str = "vmess.test";
const HOST_ECHO_NAME: &str = "host.test";
const VMESS_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const VMESS_TCP_PORT: u16 = 10086;
const VMESS_WS_PORT: u16 = 10087;
const VMESS_TLS_PORT: u16 = 10088;
const CONCURRENT_TCP_STREAMS: usize = 16;
const CONCURRENT_UDP_STREAMS: usize = 8;

#[derive(Clone, Copy, Debug)]
enum Transport {
    Tcp,
    TcpTls,
    TcpTlsVerify,
    WebSocket,
}

impl Transport {
    fn label(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::TcpTls => "TCP over TLS",
            Self::TcpTlsVerify => "TCP over verified TLS",
            Self::WebSocket => "WebSocket",
        }
    }

    fn profile_options(self) -> &'static str {
        match self {
            // No sni: spike treats a vmess with sni as TLS-wrapped.
            Self::Tcp => "",
            Self::TcpTls => ", sni=vmess.test, skip-cert-verify=true",
            Self::TcpTlsVerify => ", sni=vmess.test",
            // The fixture serves WebSocket over TLS, enabled here by sni.
            Self::WebSocket => {
                ", ws=true, ws-path=/ws, ws-headers=Host:vmess.test|X-Mock:one|Cookie:a=1;b=2, sni=vmess.test, skip-cert-verify=true"
            }
        }
    }
}

impl SpikeProcess {
    async fn start(server_port: u16, transport: Transport) -> Self {
        Self::start_with_uuid(server_port, transport, VMESS_UUID).await
    }

    async fn start_legacy(server_port: u16, transport: Transport) -> Self {
        let aead = if matches!(transport, Transport::Tcp) {
            None
        } else {
            Some(false)
        };
        Self::start_configured("127.0.0.1", server_port, transport, VMESS_UUID, aead, None).await
    }

    async fn start_with_uuid(server_port: u16, transport: Transport, uuid: &str) -> Self {
        Self::start_configured("127.0.0.1", server_port, transport, uuid, Some(true), None).await
    }

    async fn start_chained(server_port: u16, transport: Transport, underlying_port: u16) -> Self {
        Self::start_configured(
            VMESS_HOST,
            server_port,
            transport,
            VMESS_UUID,
            Some(true),
            Some(underlying_port),
        )
        .await
    }

    async fn start_configured(
        server_host: &str,
        server_port: u16,
        transport: Transport,
        uuid: &str,
        aead: Option<bool>,
        underlying_port: Option<u16>,
    ) -> Self {
        let profile = write_profile(
            server_host,
            server_port,
            transport,
            uuid,
            aead,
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
#[ignore = "requires Docker; run only in the dedicated VMess interop job"]
async fn vmess_websocket_custom_headers_interoperate() {
    let network = DockerNetwork::start("vmess-ws-headers", false).unwrap();
    let root = interop::manifest_dir();
    let origin = DockerService::start(
        DockerServiceSpec::new(
            "vmess-ws-origin",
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
    let reference = start_v2ray_service(&network, "v2ray-ws-headers", &root, None);
    wait_for_v2ray(&reference);
    let server_port = reference
        .host_port(PublishedPort::tcp(VMESS_WS_PORT))
        .unwrap();
    for legacy in [false, true] {
        let spike = if legacy {
            SpikeProcess::start_legacy(server_port, Transport::WebSocket).await
        } else {
            SpikeProcess::start(server_port, Transport::WebSocket).await
        };
        assert_tcp_round_trip(
            spike.http_port,
            if legacy {
                "legacy WebSocket headers"
            } else {
                "AEAD WebSocket headers"
            },
        )
        .await;
    }
    reference.stop().unwrap();
    origin.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker; run only in the dedicated VMess interop job"]
async fn vmess_tcp_websocket_and_udp_interoperate() {
    let network = DockerNetwork::start("vmess", false).unwrap();
    let root = interop::manifest_dir();
    let root = root.as_path();

    let origin = DockerService::start(
        DockerServiceSpec::new(
            "vmess-origin",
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

    let v2ray = start_v2ray_service(&network, "v2ray-vmess", root, None);
    wait_for_v2ray(&v2ray);

    let underlying = DockerService::start(
        DockerServiceSpec::new(
            "vmess-underlying",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::tcp(8080))
        .command(["-L", "http://:8080"]),
    )
    .unwrap();
    underlying
        .wait_for_tcp(8080, Duration::from_secs(20))
        .unwrap();

    let udp_echo = UdpEcho::start().await;
    for (transport, port) in [
        (Transport::Tcp, VMESS_TCP_PORT),
        (Transport::TcpTls, VMESS_TLS_PORT),
        (Transport::WebSocket, VMESS_WS_PORT),
    ] {
        let server_port = v2ray.host_port(PublishedPort::tcp(port)).unwrap();
        let spike = SpikeProcess::start(server_port, transport).await;
        assert_tcp_round_trip(spike.http_port, transport.label()).await;
        assert_udp_round_trip(spike.socks_port, udp_echo.port, transport.label()).await;
        if matches!(transport, Transport::Tcp) {
            assert_tcp_round_trip(spike.http_port, "TCP new connection").await;
        }
    }
    for (transport, port) in [
        (Transport::Tcp, VMESS_TCP_PORT),
        (Transport::TcpTls, VMESS_TLS_PORT),
        (Transport::WebSocket, VMESS_WS_PORT),
    ] {
        let server_port = v2ray.host_port(PublishedPort::tcp(port)).unwrap();
        let spike = SpikeProcess::start_legacy(server_port, transport).await;
        let case = format!("legacy {}", transport.label());
        assert_tcp_round_trip(spike.http_port, &case).await;
        assert_udp_round_trip(spike.socks_port, udp_echo.port, &case).await;
    }

    let underlying_port = underlying.host_port(PublishedPort::tcp(8080)).unwrap();
    let chained =
        SpikeProcess::start_chained(VMESS_TCP_PORT, Transport::Tcp, underlying_port).await;
    assert_tcp_round_trip(chained.http_port, "VMess over HTTP underlying").await;
    assert_udp_round_trip(
        chained.socks_port,
        udp_echo.port,
        "VMess UDP-over-TCP over HTTP underlying",
    )
    .await;

    let tcp_port = v2ray.host_port(PublishedPort::tcp(VMESS_TCP_PORT)).unwrap();
    let concurrent = SpikeProcess::start(tcp_port, Transport::Tcp).await;
    let mut tcp_tasks = tokio::task::JoinSet::new();
    for index in 0..CONCURRENT_TCP_STREAMS {
        let spike_port = concurrent.http_port;
        tcp_tasks.spawn(async move {
            let tunnel =
                open_tcp_tunnel(spike_port, &format!("concurrent VMess TCP {index}")).await;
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
        let socks_port = concurrent.socks_port;
        let echo_port = udp_echo.port;
        udp_tasks.spawn(async move {
            assert_udp_round_trip(
                socks_port,
                echo_port,
                &format!("concurrent VMess UDP {index}"),
            )
            .await;
        });
    }
    while let Some(result) = udp_tasks.join_next().await {
        result.unwrap();
    }

    let ((_, long_lived), remaining_tunnels) = concurrent_tunnels.split_first_mut().unwrap();
    assert_tcp_keepalive_round_trip(long_lived, "long-lived VMess before idle").await;
    for (index, tunnel) in remaining_tunnels {
        assert_tcp_tunnel_round_trip(tunnel, &format!("concurrent VMess TCP {index}")).await;
    }
    tokio::time::sleep(long_lived_idle()).await;
    assert_tcp_tunnel_round_trip(long_lived, "long-lived VMess after idle").await;
    drop(concurrent);

    let wrong_uuid = SpikeProcess::start_with_uuid(
        tcp_port,
        Transport::Tcp,
        "00000000-0000-0000-0000-000000000001",
    )
    .await;
    assert_proxy_failure(wrong_uuid.http_port, "wrong VMess UUID").await;
    drop(wrong_uuid);

    let tls_port = v2ray.host_port(PublishedPort::tcp(VMESS_TLS_PORT)).unwrap();
    let untrusted = SpikeProcess::start(tls_port, Transport::TcpTlsVerify).await;
    assert_proxy_failure(untrusted.http_port, "untrusted VMess certificate").await;
    drop(untrusted);

    let v2ray_log = std::fs::read_to_string(v2ray.stop().unwrap()).unwrap();
    assert!(
        v2ray_log.contains("v2fly/v2fly-core:v5.41.0@sha256:"),
        "{v2ray_log}"
    );
    let restarted = start_v2ray_service(&network, "v2ray-vmess-restarted", root, None);
    wait_for_v2ray(&restarted);
    assert_tcp_round_trip(chained.http_port, "VMess after server restart").await;
    assert_udp_round_trip(
        chained.socks_port,
        udp_echo.port,
        "VMess UDP after server restart",
    )
    .await;
    drop(chained);
    drop(udp_echo);

    let restarted_log = std::fs::read_to_string(restarted.stop().unwrap()).unwrap();
    assert!(
        restarted_log.contains("v2fly/v2fly-core:v5.41.0@sha256:"),
        "{restarted_log}"
    );
    let underlying_log = std::fs::read_to_string(underlying.stop().unwrap()).unwrap();
    assert!(
        underlying_log.contains("gogost/gost:3.2.6@sha256:"),
        "{underlying_log}"
    );
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert_eq!(
        origin_log.matches("GET / HTTP/1.1").count(),
        26,
        "{origin_log}"
    );
    network.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Docker; run only through the opt-in endurance runner"]
async fn vmess_tcp_udp_endurance() {
    // The pinned reference keeps AEAD authentication IDs in a probabilistic
    // replay filter. Churning a new VMess transport for every payload can make
    // that filter reject a unique request, which tests the reference filter
    // rather than Spike's stream lifetime. Keep the workload sessions alive
    // and restart the reference on a wall-clock cadence in duration mode.
    let network = DockerNetwork::start("vmess-endurance", false).unwrap();
    let root = interop::manifest_dir();
    let root = root.as_path();
    let origin = DockerService::start(
        DockerServiceSpec::new(
            "vmess-endurance-origin",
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
            "vmess-endurance-udp",
            interop::reference_image("netshoot").unwrap(),
        )
        .network(&network)
        .network_alias(HOST_ECHO_NAME)
        .mount_read_only(
            root.join("testdata/interop/echo_server.py"),
            "/fixtures/echo_server.py",
        )
        .command([
            "python3",
            "/fixtures/echo_server.py",
            "7777",
            "7778",
            "7779",
            "7780",
        ]),
    )
    .unwrap();
    let udp_address = udp_echo
        .network_address(&network, interop::IpFamily::Ipv4)
        .unwrap();
    let v2ray_host_ports = [reserve_tcp_port(), reserve_tcp_port(), reserve_tcp_port()];
    let mut v2ray = start_v2ray_service(
        &network,
        "v2ray-vmess-endurance",
        root,
        Some(v2ray_host_ports),
    );
    wait_for_v2ray(&v2ray);
    let modes = [
        (Transport::Tcp, true),
        (Transport::Tcp, false),
        (Transport::TcpTls, true),
        (Transport::WebSocket, true),
    ];
    let processes = start_endurance_processes(&v2ray, &modes).await;
    let published_ports = modes
        .iter()
        .map(|(transport, _)| {
            let port = match transport {
                Transport::Tcp => VMESS_TCP_PORT,
                Transport::TcpTls | Transport::TcpTlsVerify => VMESS_TLS_PORT,
                Transport::WebSocket => VMESS_WS_PORT,
            };
            v2ray.host_port(PublishedPort::tcp(port)).unwrap()
        })
        .collect::<Vec<_>>();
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
    let duration_restart_interval = interop::soak_restart_interval();
    let duration_mode = warmup_deadline.is_some() || measurement_duration.is_some();
    let mut next_duration_restart =
        duration_mode.then(|| tokio::time::Instant::now() + duration_restart_interval);
    let mut tcp_streams = open_endurance_tcp_streams(&processes, concurrency, "initial").await;
    let udp_associations = open_endurance_udp_associations(&processes, udp_address).await;
    let mut restarts = 0usize;
    let mut iterations = 0usize;

    loop {
        let workload_finished = workload_deadline
            .map(|deadline| tokio::time::Instant::now() >= deadline)
            .unwrap_or(measurement_started && iterations >= configured_iterations);
        if iterations > 0 && workload_finished {
            break;
        }
        tcp_streams = exercise_endurance_tcp_streams(tcp_streams, iterations).await;
        for (index, association) in udp_associations.iter().enumerate() {
            association
                .round_trip(
                    format!("spike-udp-mode-{index}-iteration-{iterations}").as_bytes(),
                    &format!("VMess endurance UDP mode {index} {iterations}"),
                )
                .await;
        }
        iterations += 1;

        let has_more_work = !measurement_started
            || workload_deadline
                .map(|deadline| tokio::time::Instant::now() < deadline)
                .unwrap_or(iterations < configured_iterations);
        let restart_due = next_duration_restart
            .is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
            || (!duration_mode && iterations.is_multiple_of(restart_every));
        if restart_due && has_more_work {
            tcp_streams.clear();
            restart_service(&v2ray);
            v2ray.refresh_host_ports().unwrap();
            wait_for_v2ray(&v2ray);
            for ((transport, _), expected_port) in modes.iter().zip(&published_ports) {
                let port = match transport {
                    Transport::Tcp => VMESS_TCP_PORT,
                    Transport::TcpTls | Transport::TcpTlsVerify => VMESS_TLS_PORT,
                    Transport::WebSocket => VMESS_WS_PORT,
                };
                assert_eq!(
                    v2ray.host_port(PublishedPort::tcp(port)).unwrap(),
                    *expected_port,
                    "VMess restart changed the published endpoint"
                );
            }
            tcp_streams =
                open_endurance_tcp_streams(&processes, concurrency, "restart recovery").await;
            tcp_streams = exercise_endurance_tcp_streams(tcp_streams, iterations).await;
            for (index, association) in udp_associations.iter().enumerate() {
                association
                    .round_trip(
                        format!("spike-udp-mode-{index}-restart-{restarts}").as_bytes(),
                        &format!("VMess mode {index} UDP restart recovery"),
                    )
                    .await;
            }
            restarts += 1;
            if let Some(deadline) = &mut next_duration_restart {
                *deadline = tokio::time::Instant::now() + duration_restart_interval;
            }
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
    assert!(restarts > 0 || (!duration_mode && iterations <= restart_every));

    interop::finish_soak_resource_window().await;
    drop(tcp_streams);
    drop(udp_associations);
    drop(processes);
    let v2ray_log = std::fs::read_to_string(v2ray.stop().unwrap()).unwrap();
    assert!(v2ray_log.contains("v2fly/v2fly-core:v5.41.0@sha256:"));
    let udp_log = std::fs::read_to_string(udp_echo.stop().unwrap()).unwrap();
    assert!(udp_log.contains("nicolaka/netshoot:v0.14@sha256:"));
    origin.stop().unwrap();
    network.stop().unwrap();
}

async fn open_endurance_tcp_streams(
    processes: &[SpikeProcess],
    concurrency: usize,
    phase: &str,
) -> Vec<Vec<TcpStream>> {
    let mut operations = tokio::task::JoinSet::new();
    for (index, process) in processes.iter().enumerate() {
        for operation in 0..concurrency {
            let http_port = process.http_port;
            let case = format!("VMess endurance TCP mode {index} {phase}/{operation}");
            operations.spawn(async move {
                let stream = open_tcp_tunnel(http_port, &case).await;
                (index, stream)
            });
        }
    }
    let mut streams = (0..processes.len())
        .map(|_| Vec::with_capacity(concurrency))
        .collect::<Vec<_>>();
    while let Some(result) = operations.join_next().await {
        let (index, stream) = result.unwrap();
        streams[index].push(stream);
    }
    streams
}

async fn exercise_endurance_tcp_streams(
    streams: Vec<Vec<TcpStream>>,
    iteration: usize,
) -> Vec<Vec<TcpStream>> {
    let mode_count = streams.len();
    let mut operations = tokio::task::JoinSet::new();
    for (index, mode_streams) in streams.into_iter().enumerate() {
        for (operation, mut stream) in mode_streams.into_iter().enumerate() {
            operations.spawn(async move {
                let case = format!("VMess endurance TCP mode {index} {iteration}/{operation}");
                assert_tcp_keepalive_round_trip(&mut stream, &case).await;
                (index, stream)
            });
        }
    }
    let mut streams = (0..mode_count).map(|_| Vec::new()).collect::<Vec<_>>();
    while let Some(result) = operations.join_next().await {
        let (index, stream) = result.unwrap();
        streams[index].push(stream);
    }
    streams
}

struct EnduranceUdpAssociation {
    inner: Socks5UdpAssociation,
    echo_address: IpAddr,
    echo_port: u16,
}

impl EnduranceUdpAssociation {
    async fn open(spike_port: u16, echo_address: IpAddr, echo_port: u16, case: &str) -> Self {
        Self {
            inner: Socks5UdpAssociation::connect(spike_port, case).await,
            echo_address,
            echo_port,
        }
    }

    async fn round_trip(&self, payload: &[u8], case: &str) {
        self.inner
            .round_trip_payload(
                Socks5UdpTarget::Ip(self.echo_address),
                self.echo_port,
                payload,
                case,
            )
            .await;
    }
}

async fn open_endurance_udp_associations(
    processes: &[SpikeProcess],
    echo_address: std::net::IpAddr,
) -> Vec<EnduranceUdpAssociation> {
    let mut associations = Vec::with_capacity(processes.len());
    for (index, process) in processes.iter().enumerate() {
        associations.push(
            EnduranceUdpAssociation::open(
                process.socks_port,
                echo_address,
                7777 + u16::try_from(index).unwrap(),
                &format!("VMess endurance UDP mode {index}"),
            )
            .await,
        );
    }
    associations
}

async fn start_endurance_processes(
    v2ray: &DockerService,
    modes: &[(Transport, bool)],
) -> Vec<SpikeProcess> {
    let mut processes = Vec::with_capacity(modes.len());
    for (transport, aead) in modes {
        let port = match transport {
            Transport::Tcp => VMESS_TCP_PORT,
            Transport::TcpTls | Transport::TcpTlsVerify => VMESS_TLS_PORT,
            Transport::WebSocket => VMESS_WS_PORT,
        };
        let server_port = v2ray.host_port(PublishedPort::tcp(port)).unwrap();
        let process = if *aead {
            SpikeProcess::start(server_port, *transport).await
        } else {
            SpikeProcess::start_legacy(server_port, *transport).await
        };
        processes.push(process);
    }
    processes
}

fn start_v2ray_service(
    network: &DockerNetwork,
    name: &str,
    root: &Path,
    host_ports: Option<[u16; 3]>,
) -> DockerService {
    let spec = DockerServiceSpec::new(name, interop::reference_image("v2fly-core").unwrap())
        .network(network)
        .network_alias(VMESS_HOST)
        .extra_host(HOST_ECHO_NAME, network.host_gateway().unwrap());
    let spec = if let Some([tcp, websocket, tls]) = host_ports {
        spec.publish_host(
            PublishedPort::tcp(VMESS_TCP_PORT),
            Ipv4Addr::LOCALHOST.to_string(),
            tcp,
        )
        .publish_host(
            PublishedPort::tcp(VMESS_WS_PORT),
            Ipv4Addr::LOCALHOST.to_string(),
            websocket,
        )
        .publish_host(
            PublishedPort::tcp(VMESS_TLS_PORT),
            Ipv4Addr::LOCALHOST.to_string(),
            tls,
        )
    } else {
        spec.publish(PublishedPort::tcp(VMESS_TCP_PORT))
            .publish(PublishedPort::tcp(VMESS_WS_PORT))
            .publish(PublishedPort::tcp(VMESS_TLS_PORT))
    };
    DockerService::start(
        spec.environment("v2ray.vmess.aead.forced", "false")
            .mount_read_only(
                root.join("testdata/interop/v2ray-vmess.json"),
                "/etc/v2ray/config.json",
            )
            .mount_read_only(
                root.join("testdata/interop/trojan-server.crt"),
                "/etc/v2ray/server.crt",
            )
            .mount_read_only(
                root.join("testdata/interop/trojan-server.key"),
                "/etc/v2ray/server.key",
            )
            .command(["run", "-c", "/etc/v2ray/config.json"]),
    )
    .unwrap()
}

fn wait_for_v2ray(v2ray: &DockerService) {
    v2ray
        .wait_for_tcp(VMESS_TCP_PORT, Duration::from_secs(20))
        .unwrap();
    v2ray
        .wait_for_tcp(VMESS_WS_PORT, Duration::from_secs(20))
        .unwrap();
    v2ray
        .wait_for_tcp(VMESS_TLS_PORT, Duration::from_secs(20))
        .unwrap();
}

fn long_lived_idle() -> Duration {
    interop_probes::long_lived_idle("SPIKE_INTEROP_VMESS_IDLE_SECONDS")
}

fn write_profile(
    server_host: &str,
    server_port: u16,
    transport: Transport,
    uuid: &str,
    aead: Option<bool>,
    underlying_port: Option<u16>,
) -> PathBuf {
    let path = unique_temp_path("vmess", "conf");
    let underlay = underlying_port.map_or_else(String::new, |port| {
        format!("Underlay = http, 127.0.0.1, {port}\n")
    });
    let underlying =
        underlying_port.map_or_else(String::new, |_| ", underlying-proxy=Underlay".to_string());
    std::fs::write(
        &path,
        format!(
            "[Proxy]\n\
             {underlay}\
             Reference = vmess, {server_host}, {server_port}, username={uuid}, \
             encrypt-method=aes-128-gcm{}{}{underlying}\n\
             [Rule]\n\
             FINAL,Reference\n",
            aead.map_or_else(String::new, |value| format!(", vmess-aead={value}")),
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

async fn assert_proxy_failure(spike_port: u16, case: &str) {
    interop_probes::assert_proxy_failure(spike_port, ORIGIN_HOST, case).await;
}

async fn assert_udp_round_trip(spike_port: u16, echo_port: u16, case: &str) {
    interop_probes::assert_udp_round_trip(spike_port, HOST_ECHO_NAME, echo_port, case).await;
}
