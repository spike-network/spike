#![cfg(feature = "interop-h2-connect")]

#[path = "../../support/interop.rs"]
mod interop;
#[path = "../../support/interop_probes.rs"]
mod interop_probes;

use interop::{DockerNetwork, DockerService, DockerServiceSpec, PublishedPort};
use interop_probes::{
    SpikeProcess, assert_origin_keepalive_round_trip, assert_origin_round_trip, read_http_head,
    reserve_tcp_port, restart_service, unique_temp_path, wait_for_service_log,
};
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::TcpStream;

const ORIGIN_HOST: &str = "origin.test";
const H2_HOST: &str = "h2.test";
const PASSWORD: &str = "interop-password";
const H2_PORT: u16 = 8443;
const RESTART_RELAY_PORT: u16 = 8081;
const CONCURRENT_TUNNELS: usize = 8;

impl SpikeProcess {
    async fn start(server_port: u16, password: &str) -> Self {
        Self::start_configured("127.0.0.1", server_port, password, true, None).await
    }

    async fn start_untrusted(server_port: u16) -> Self {
        Self::start_configured("127.0.0.1", server_port, PASSWORD, false, None).await
    }

    async fn start_chained(underlying_port: u16) -> Self {
        Self::start_configured(H2_HOST, H2_PORT, PASSWORD, true, Some(underlying_port)).await
    }

    async fn start_configured(
        server_host: &str,
        server_port: u16,
        password: &str,
        skip_cert_verify: bool,
        underlying_port: Option<u16>,
    ) -> Self {
        let profile = write_profile(
            server_host,
            server_port,
            password,
            skip_cert_verify,
            underlying_port,
        );
        Self::builder(profile)
            .http()
            .tcp_idle_timeout()
            .spawn()
            .await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker; run only in the dedicated HTTP/2 CONNECT interop job"]
async fn h2_connect_tls_auth_headers_pool_and_limits_interoperate() {
    let network = DockerNetwork::start("h2-connect", false).unwrap();
    let root = interop::manifest_dir();

    let origin = DockerService::start(
        DockerServiceSpec::new(
            "h2-connect-origin",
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

    let proxy = DockerService::start(
        DockerServiceSpec::new(
            "h2-connect-server",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .network_alias(H2_HOST)
        .publish(PublishedPort::tcp(H2_PORT))
        .command(["-DD", "-L", "http2://spike:interop-password@:8443"]),
    )
    .unwrap();
    proxy
        .wait_for_tcp(H2_PORT, Duration::from_secs(30))
        .unwrap();

    let restart_relay = DockerService::start(
        DockerServiceSpec::new(
            "h2-connect-restart-relay",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::tcp(RESTART_RELAY_PORT))
        .command(["-L", "tcp://:8081/h2.test:8443"]),
    )
    .unwrap();
    restart_relay
        .wait_for_tcp(RESTART_RELAY_PORT, Duration::from_secs(20))
        .unwrap();

    let underlying = DockerService::start(
        DockerServiceSpec::new(
            "h2-connect-underlying",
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

    let server_port = restart_relay
        .host_port(PublishedPort::tcp(RESTART_RELAY_PORT))
        .unwrap();
    let spike = SpikeProcess::start(server_port, PASSWORD).await;

    let mut tunnels = Vec::new();
    for _ in 0..3 {
        let mut tunnel = open_connect(spike.http_port).await;
        let head = read_http_head(&mut tunnel).await;
        assert!(
            head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
            "{}",
            String::from_utf8_lossy(&head)
        );
        tunnels.push(tunnel);
    }
    for (index, tunnel) in tunnels.iter_mut().enumerate() {
        assert_origin_round_trip(tunnel, &format!("h2 tunnel {index}")).await;
    }
    drop(tunnels);

    restart_service(&proxy);
    wait_for_service_log(
        &proxy,
        "listening on [::]:8443/tcp",
        2,
        Duration::from_secs(30),
    );
    let mut recovered = open_connect(spike.http_port).await;
    let head = read_http_head(&mut recovered).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "h2 after server restart: {}",
        String::from_utf8_lossy(&head)
    );
    assert_origin_round_trip(&mut recovered, "h2 after server restart").await;
    drop(recovered);

    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..CONCURRENT_TUNNELS {
        let spike_port = spike.http_port;
        tasks.spawn(async move {
            let mut tunnel = open_connect(spike_port).await;
            let head = read_http_head(&mut tunnel).await;
            assert!(
                head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
                "concurrent h2 tunnel {index}: {}",
                String::from_utf8_lossy(&head)
            );
            (index, tunnel)
        });
    }
    let mut concurrent_tunnels = Vec::with_capacity(CONCURRENT_TUNNELS);
    while let Some(result) = tasks.join_next().await {
        concurrent_tunnels.push(result.unwrap());
    }
    concurrent_tunnels.sort_by_key(|(index, _)| *index);
    let ((_, long_lived), remaining_tunnels) = concurrent_tunnels.split_first_mut().unwrap();
    assert_origin_keepalive_round_trip(long_lived, "long-lived h2 tunnel before idle").await;
    for (index, tunnel) in remaining_tunnels {
        assert_origin_round_trip(tunnel, &format!("concurrent h2 tunnel {index}")).await;
    }
    tokio::time::sleep(long_lived_idle()).await;
    assert_origin_round_trip(long_lived, "long-lived h2 tunnel after idle").await;

    let wrong_auth = SpikeProcess::start(server_port, "wrong-password").await;
    assert_connect_failure(wrong_auth.http_port, "wrong h2 credentials").await;
    let untrusted = SpikeProcess::start_untrusted(server_port).await;
    assert_connect_failure(untrusted.http_port, "untrusted h2 certificate").await;

    let underlying_port = underlying.host_port(PublishedPort::tcp(8080)).unwrap();
    let chained = SpikeProcess::start_chained(underlying_port).await;
    let mut chained_tunnels = Vec::new();
    for _ in 0..2 {
        let mut tunnel = open_connect(chained.http_port).await;
        let head = read_http_head(&mut tunnel).await;
        assert!(
            head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
            "{}",
            String::from_utf8_lossy(&head)
        );
        chained_tunnels.push(tunnel);
    }
    for (index, tunnel) in chained_tunnels.iter_mut().enumerate() {
        assert_origin_round_trip(tunnel, &format!("chained h2 tunnel {index}")).await;
    }

    let proxy_log = std::fs::read_to_string(proxy.stop().unwrap()).unwrap();
    assert!(
        proxy_log.contains("gogost/gost:3.2.6@sha256:"),
        "{proxy_log}"
    );
    assert!(
        proxy_log
            .to_ascii_lowercase()
            .contains("x-spike-interop: yes"),
        "custom h2 header missing from reference log: {proxy_log}"
    );
    let clients = successful_h2_clients(&proxy_log);
    assert_eq!(
        clients.len(),
        8,
        "direct pool, replacement, or intentionally unpooled chained sessions behaved unexpectedly: {proxy_log}"
    );
    let restart_relay_log = std::fs::read_to_string(restart_relay.stop().unwrap()).unwrap();
    assert!(
        restart_relay_log.contains("gogost/gost:3.2.6@sha256:"),
        "{restart_relay_log}"
    );
    let underlying_log = std::fs::read_to_string(underlying.stop().unwrap()).unwrap();
    assert!(
        underlying_log.contains("gogost/gost:3.2.6@sha256:"),
        "{underlying_log}"
    );
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert_eq!(
        origin_log.matches("GET / HTTP/1.1").count(),
        15,
        "{origin_log}"
    );
    network.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Docker; run only through the opt-in endurance runner"]
async fn h2_connect_mux_endurance() {
    let network = DockerNetwork::start("h2-connect-endurance", false).unwrap();
    let root = interop::manifest_dir();
    let origin = DockerService::start(
        DockerServiceSpec::new(
            "h2-connect-endurance-origin",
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
    let published_port = reserve_tcp_port();
    let mut proxy = DockerService::start(
        DockerServiceSpec::new(
            "h2-connect-endurance-server",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .network_alias(H2_HOST)
        .publish_host(PublishedPort::tcp(H2_PORT), "127.0.0.1", published_port)
        .command(["-DD", "-L", "http2://spike:interop-password@:8443"]),
    )
    .unwrap();
    proxy
        .wait_for_tcp(H2_PORT, Duration::from_secs(30))
        .unwrap();
    let server_port = proxy.host_port(PublishedPort::tcp(H2_PORT)).unwrap();
    assert_eq!(server_port, published_port);
    let process = SpikeProcess::start(server_port, PASSWORD).await;
    let mut schedule = interop::SoakSchedule::start().await;
    let concurrency = interop::soak_concurrency();
    let restart_every = interop::soak_restart_every();
    let mut restarts = 0usize;

    while schedule.should_run() {
        let iteration = schedule.iteration();
        let mut tasks = tokio::task::JoinSet::new();
        for operation in 0..concurrency {
            let http_port = process.http_port;
            tasks.spawn(async move {
                let mut tunnel = open_connect(http_port).await;
                let head = read_http_head(&mut tunnel).await;
                assert!(
                    head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
                    "h2 endurance {iteration}/{operation}: {}",
                    String::from_utf8_lossy(&head)
                );
                assert_origin_round_trip(
                    &mut tunnel,
                    &format!("h2 endurance {iteration}/{operation}"),
                )
                .await;
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
        schedule.complete_iteration();

        if schedule.iteration().is_multiple_of(restart_every) && schedule.has_more_work() {
            restart_service(&proxy);
            proxy.refresh_host_ports().unwrap();
            proxy
                .wait_for_tcp(H2_PORT, Duration::from_secs(30))
                .unwrap();
            assert_eq!(
                proxy.host_port(PublishedPort::tcp(H2_PORT)).unwrap(),
                server_port,
                "h2 CONNECT restart changed the published endpoint"
            );
            let mut tunnel = open_connect(process.http_port).await;
            let head = read_http_head(&mut tunnel).await;
            assert!(head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"));
            assert_origin_round_trip(&mut tunnel, "h2 endurance restart recovery").await;
            restarts += 1;
        }
        schedule.begin_measurement_if_ready().await;
    }
    let iterations = schedule.iteration();
    assert!(restarts > 0 || iterations <= restart_every);

    schedule.finish().await;
    drop(process);
    let proxy_log = std::fs::read_to_string(proxy.stop().unwrap()).unwrap();
    assert!(proxy_log.contains("gogost/gost:3.2.6@sha256:"));
    origin.stop().unwrap();
    network.stop().unwrap();
}

fn long_lived_idle() -> Duration {
    interop_probes::long_lived_idle("SPIKE_INTEROP_H2_IDLE_SECONDS")
}

fn write_profile(
    server_host: &str,
    server_port: u16,
    password: &str,
    skip_cert_verify: bool,
    underlying_port: Option<u16>,
) -> PathBuf {
    let path = unique_temp_path("h2-connect", "conf");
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
             Reference = h2-connect, {server_host}, {server_port}, username=spike, \
             password={password}, sni=h2.test, skip-cert-verify={skip_cert_verify}, \
             headers=X-Spike-Interop:yes, max-streams=2{underlying}\n\
             [Rule]\n\
             FINAL,Reference\n"
        ),
    )
    .unwrap();
    path
}

async fn open_connect(spike_port: u16) -> TcpStream {
    interop_probes::open_connect(spike_port, ORIGIN_HOST, 80).await
}

fn successful_h2_clients(log: &str) -> std::collections::BTreeSet<&str> {
    log.lines()
        .filter(|line| line.contains("<-> origin.test:80"))
        .filter_map(|line| {
            let value = line.split_once("\"remote\":\"")?.1;
            value.split_once('"').map(|(remote, _)| remote)
        })
        .collect()
}

async fn assert_connect_failure(spike_port: u16, case: &str) {
    interop_probes::assert_connect_failure(spike_port, ORIGIN_HOST, 80, case).await;
}
