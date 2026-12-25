#![cfg(feature = "interop-anytls")]

#[path = "../../support/interop.rs"]
mod interop;
#[path = "../../support/interop_probes.rs"]
mod interop_probes;

use interop::{DockerNetwork, DockerService, DockerServiceSpec, PublishedPort};
use interop_probes::{
    SpikeProcess, assert_proxy_failure as assert_proxy_failure_to, assert_tcp_keepalive_round_trip,
    assert_tcp_tunnel_round_trip, assert_udp_round_trip_to, reserve_tcp_port, restart_service,
    unique_temp_path,
};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::TcpStream;

const ORIGIN_HOST: &str = "origin.test";
const BAD_ORIGIN_HOST: &str = "bad-origin.test";
const ANYTLS_HOST: &str = "anytls.test";
const UDP_ECHO_HOST: &str = "udp-echo.test";
const PASSWORD: &str = "interop-password";
const ANYTLS_PORT: u16 = 8443;
const RELAY_PORT: u16 = 9443;
const CONCURRENCY_RELAY_PORT: u16 = 9444;
const UDP_ECHO_PORT: u16 = 7777;
const CONCURRENT_TCP_STREAMS: usize = 32;
const CONCURRENT_UDP_STREAMS: usize = 8;

impl SpikeProcess {
    async fn start_with_reuse(server_port: u16, reuse: &str) -> Self {
        Self::start_with_profile(write_profile(server_port, reuse, PASSWORD, true)).await
    }

    async fn start_with_options(
        server_port: u16,
        reuse: &str,
        password: &str,
        skip_cert_verify: bool,
    ) -> Self {
        Self::start_with_profile(write_profile(
            server_port,
            reuse,
            password,
            skip_cert_verify,
        ))
        .await
    }

    async fn start_pool_isolation(server_port: u16) -> Self {
        Self::start_with_profile(write_pool_isolation_profile(server_port)).await
    }

    async fn start_chained(underlying_port: u16) -> Self {
        Self::start_with_profile(write_chained_profile(underlying_port)).await
    }

    async fn start_with_profile(profile: PathBuf) -> Self {
        Self::builder(profile)
            .http()
            .socks()
            .tcp_idle_timeout()
            .spawn()
            .await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker; run only in the dedicated AnyTLS interop job"]
async fn anytls_tls_reuse_tcp_and_udp_interoperate() {
    let network = DockerNetwork::start("anytls", false).unwrap();
    let root = interop::manifest_dir();
    let udp_echo = DockerService::start(
        DockerServiceSpec::new(
            "anytls-udp-echo",
            interop::reference_image("netshoot").unwrap(),
        )
        .network(&network)
        .network_alias(UDP_ECHO_HOST)
        .command([
            "socat",
            "UDP4-RECVFROM:7777,fork,reuseaddr",
            "EXEC:/bin/cat",
        ]),
    )
    .unwrap();
    let udp_address = udp_echo
        .network_address(&network, interop::IpFamily::Ipv4)
        .unwrap();

    let origin = DockerService::start(
        DockerServiceSpec::new(
            "anytls-origin",
            interop::reference_image("nginx-smoke").unwrap(),
        )
        .network(&network)
        .network_alias(ORIGIN_HOST)
        .network_alias(BAD_ORIGIN_HOST)
        .mount_read_only(
            root.join("testdata/interop/nginx-dual-stack.conf"),
            "/etc/nginx/conf.d/default.conf",
        ),
    )
    .unwrap();

    let anytls = start_anytls_service(&network, "anytls-server", None);
    anytls
        .wait_for_tcp(ANYTLS_PORT, Duration::from_secs(20))
        .unwrap();

    let relay = DockerService::start(
        DockerServiceSpec::new(
            "anytls-relay",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::tcp(RELAY_PORT))
        .command(["-L", "tcp://:9443/anytls.test:8443"]),
    )
    .unwrap();
    relay
        .wait_for_tcp(RELAY_PORT, Duration::from_secs(20))
        .unwrap();
    let server_port = relay.host_port(PublishedPort::tcp(RELAY_PORT)).unwrap();

    let concurrency_relay = DockerService::start(
        DockerServiceSpec::new(
            "anytls-concurrency-relay",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::tcp(CONCURRENCY_RELAY_PORT))
        .command(["-L", "tcp://:9444/anytls.test:8443"]),
    )
    .unwrap();
    concurrency_relay
        .wait_for_tcp(CONCURRENCY_RELAY_PORT, Duration::from_secs(20))
        .unwrap();
    let concurrency_server_port = concurrency_relay
        .host_port(PublishedPort::tcp(CONCURRENCY_RELAY_PORT))
        .unwrap();

    let underlying = DockerService::start(
        DockerServiceSpec::new(
            "anytls-underlying",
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

    let non_reuse = SpikeProcess::start_with_reuse(server_port, "false").await;
    assert_tcp_round_trip(non_reuse.http_port, "reuse=false").await;
    assert_udp_round_trip_to(
        non_reuse.socks_port,
        udp_address,
        UDP_ECHO_PORT,
        "reuse=false",
    )
    .await;

    let reused = SpikeProcess::start_with_reuse(server_port, "true").await;
    assert_tcp_round_trip(reused.http_port, "reuse=true first stream").await;
    assert_tcp_round_trip(reused.http_port, "reuse=true pooled stream").await;
    assert_udp_round_trip_to(reused.socks_port, udp_address, UDP_ECHO_PORT, "reuse=true").await;

    let concurrent = SpikeProcess::start_with_reuse(concurrency_server_port, "true").await;
    let mut tcp_tasks = tokio::task::JoinSet::new();
    for index in 0..CONCURRENT_TCP_STREAMS {
        let spike_port = concurrent.http_port;
        tcp_tasks.spawn(async move {
            let tunnel =
                open_tcp_tunnel(spike_port, &format!("concurrent AnyTLS TCP {index}")).await;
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
        let echo_address = udp_address;
        udp_tasks.spawn(async move {
            assert_udp_round_trip_to(
                socks_port,
                echo_address,
                UDP_ECHO_PORT,
                &format!("concurrent AnyTLS UDP {index}"),
            )
            .await;
        });
    }
    while let Some(result) = udp_tasks.join_next().await {
        result.unwrap();
    }

    let ((_, long_lived), remaining_tunnels) = concurrent_tunnels.split_first_mut().unwrap();
    assert_tcp_keepalive_round_trip(long_lived, "long-lived AnyTLS before idle").await;
    for (index, tunnel) in remaining_tunnels {
        assert_tcp_tunnel_round_trip(tunnel, &format!("concurrent AnyTLS TCP {index}")).await;
    }
    tokio::time::sleep(long_lived_idle()).await;
    assert_tcp_tunnel_round_trip(long_lived, "long-lived AnyTLS after idle").await;

    let isolated = SpikeProcess::start_pool_isolation(server_port).await;
    assert_tcp_round_trip(isolated.http_port, "reuse pool correct password").await;
    assert_proxy_failure_to(
        isolated.http_port,
        BAD_ORIGIN_HOST,
        "reuse pool wrong password",
    )
    .await;

    let untrusted = SpikeProcess::start_with_options(server_port, "true", PASSWORD, false).await;
    assert_proxy_failure_to(
        untrusted.http_port,
        ORIGIN_HOST,
        "untrusted AnyTLS certificate",
    )
    .await;

    let underlying_port = underlying.host_port(PublishedPort::tcp(8080)).unwrap();
    let chained = SpikeProcess::start_chained(underlying_port).await;
    assert_tcp_round_trip(chained.http_port, "AnyTLS over HTTP underlying").await;
    assert_udp_round_trip_to(
        chained.socks_port,
        udp_address,
        UDP_ECHO_PORT,
        "AnyTLS UoT over HTTP underlying",
    )
    .await;
    drop(chained);

    let anytls_log = std::fs::read_to_string(anytls.stop().unwrap()).unwrap();
    assert!(
        anytls_log.contains("domizhang/anytls:0.0.13@sha256:"),
        "{anytls_log}"
    );
    let restarted = start_anytls_service(&network, "anytls-server-restarted", None);
    restarted
        .wait_for_tcp(ANYTLS_PORT, Duration::from_secs(20))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_tcp_round_trip(reused.http_port, "reuse=true rebuilt session").await;

    let restarted_log = std::fs::read_to_string(restarted.stop().unwrap()).unwrap();
    assert!(
        restarted_log.contains("domizhang/anytls:0.0.13@sha256:"),
        "{restarted_log}"
    );
    let relay_log = std::fs::read_to_string(relay.stop().unwrap()).unwrap();
    assert!(
        relay_log.contains("gogost/gost:3.2.6@sha256:"),
        "{relay_log}"
    );
    let concurrency_relay_log = std::fs::read_to_string(concurrency_relay.stop().unwrap()).unwrap();
    assert!(
        concurrency_relay_log.contains("gogost/gost:3.2.6@sha256:"),
        "{concurrency_relay_log}"
    );
    assert_eq!(
        data_relay_connections(&concurrency_relay_log),
        1,
        "concurrent AnyTLS dials did not share one TLS session: {concurrency_relay_log}"
    );
    let underlying_log = std::fs::read_to_string(underlying.stop().unwrap()).unwrap();
    assert!(
        underlying_log.contains("gogost/gost:3.2.6@sha256:"),
        "{underlying_log}"
    );
    let udp_echo_log = std::fs::read_to_string(udp_echo.stop().unwrap()).unwrap();
    assert!(udp_echo_log.contains("nicolaka/netshoot:v0.14@sha256:"));
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert_eq!(
        origin_log.matches("GET / HTTP/1.1").count(),
        39,
        "{origin_log}"
    );
    network.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Docker; run only through the opt-in endurance runner"]
async fn anytls_mux_uot_endurance() {
    let network = DockerNetwork::start("anytls-endurance", false).unwrap();
    let root = interop::manifest_dir();
    let origin = DockerService::start(
        DockerServiceSpec::new(
            "anytls-endurance-origin",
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
            "anytls-endurance-udp-echo",
            interop::reference_image("netshoot").unwrap(),
        )
        .network(&network)
        .network_alias(UDP_ECHO_HOST)
        .command([
            "socat",
            "UDP4-RECVFROM:7777,fork,reuseaddr",
            "EXEC:/bin/cat",
        ]),
    )
    .unwrap();
    let server_port = reserve_tcp_port();
    let anytls = start_anytls_service(&network, "anytls-endurance-server", Some(server_port));
    anytls
        .wait_for_tcp(ANYTLS_PORT, Duration::from_secs(20))
        .unwrap();
    let process = SpikeProcess::start_with_reuse(server_port, "true").await;
    let udp_address = udp_echo
        .network_address(&network, interop::IpFamily::Ipv4)
        .unwrap();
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
    let concurrency = interop::soak_concurrency();
    let mut completed = 0usize;
    let mut iterations = 0usize;

    loop {
        let workload_finished = workload_deadline
            .map(|deadline| tokio::time::Instant::now() >= deadline)
            .unwrap_or(measurement_started && iterations >= configured_iterations);
        if iterations > 0 && workload_finished {
            break;
        }
        let iteration = iterations;
        let slow_tunnel = open_tcp_tunnel(
            process.http_port,
            &format!("slow AnyTLS consumer iteration {iteration}"),
        )
        .await;
        let mut operations = tokio::task::JoinSet::new();
        for operation in 0..concurrency {
            let http_port = process.http_port;
            operations.spawn(async move {
                assert_tcp_round_trip(
                    http_port,
                    &format!("AnyTLS endurance TCP {iteration}/{operation}"),
                )
                .await;
            });
            let socks_port = process.socks_port;
            operations.spawn(async move {
                assert_udp_round_trip_to(
                    socks_port,
                    udp_address,
                    7777,
                    &format!("AnyTLS endurance UoT {iteration}/{operation}"),
                )
                .await;
            });
        }
        while let Some(result) = operations.join_next().await {
            result.unwrap();
        }
        drop(slow_tunnel);
        assert_tcp_round_trip(
            process.http_port,
            &format!("AnyTLS after slow consumer {iteration}"),
        )
        .await;
        completed += concurrency * 2 + 1;
        iterations += 1;

        let has_more_work = !measurement_started
            || workload_deadline
                .map(|deadline| tokio::time::Instant::now() < deadline)
                .unwrap_or(iterations < configured_iterations);
        if iterations.is_multiple_of(restart_every) && has_more_work {
            restart_service(&anytls);
            anytls
                .wait_for_tcp(ANYTLS_PORT, Duration::from_secs(20))
                .unwrap();
            assert_tcp_round_trip(process.http_port, "AnyTLS recovered after restart").await;
            assert_udp_round_trip_to(
                process.socks_port,
                udp_address,
                7777,
                "AnyTLS UoT recovered after restart",
            )
            .await;
            completed += 2;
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

    assert!(completed >= iterations * (concurrency * 2 + 1));
    interop::finish_soak_resource_window().await;
    drop(process);
    let anytls_log = std::fs::read_to_string(anytls.stop().unwrap()).unwrap();
    assert!(anytls_log.contains("domizhang/anytls:0.0.13@sha256:"));
    let udp_log = std::fs::read_to_string(udp_echo.stop().unwrap()).unwrap();
    assert!(udp_log.contains("nicolaka/netshoot:v0.14@sha256:"));
    origin.stop().unwrap();
    network.stop().unwrap();
}

fn start_anytls_service(
    network: &DockerNetwork,
    name: &str,
    host_port: Option<u16>,
) -> DockerService {
    let spec = DockerServiceSpec::new(name, interop::reference_image("anytls").unwrap())
        .network(network)
        .network_alias(ANYTLS_HOST)
        .extra_host(UDP_ECHO_HOST, network.host_gateway().unwrap())
        .environment("PSK", PASSWORD)
        .environment("LISTEN_ADDR", format!("0.0.0.0:{ANYTLS_PORT}"));
    let spec = if let Some(host_port) = host_port {
        spec.publish_host(
            PublishedPort::tcp(ANYTLS_PORT),
            Ipv4Addr::LOCALHOST.to_string(),
            host_port,
        )
    } else {
        spec.publish(PublishedPort::tcp(ANYTLS_PORT))
    };
    DockerService::start(spec).unwrap()
}

fn long_lived_idle() -> Duration {
    interop_probes::long_lived_idle("SPIKE_INTEROP_ANYTLS_IDLE_SECONDS")
}

fn data_relay_connections(log: &str) -> usize {
    let opened = log.matches("<-> anytls.test:8443").count();
    let empty_health_checks = log
        .lines()
        .filter(|line| line.contains("\"inputBytes\":0,"))
        .count();
    opened.saturating_sub(empty_health_checks)
}

fn write_profile(server_port: u16, reuse: &str, password: &str, skip_cert_verify: bool) -> PathBuf {
    let path = unique_temp_path("anytls", "conf");
    std::fs::write(
        &path,
        format!(
            "[Proxy]\n\
             Reference = anytls, 127.0.0.1, {server_port}, password={password}, reuse={reuse}, \
             sni={ANYTLS_HOST}, skip-cert-verify={skip_cert_verify}\n\
             [Rule]\n\
             FINAL,Reference\n"
        ),
    )
    .unwrap();
    path
}

fn write_pool_isolation_profile(server_port: u16) -> PathBuf {
    let path = unique_temp_path("anytls-pool", "conf");
    std::fs::write(
        &path,
        format!(
            "[Proxy]\n\
             Good = anytls, 127.0.0.1, {server_port}, password={PASSWORD}, reuse=true, \
             sni={ANYTLS_HOST}, skip-cert-verify=true\n\
             Bad = anytls, 127.0.0.1, {server_port}, password=wrong-password, reuse=true, \
             sni={ANYTLS_HOST}, skip-cert-verify=true\n\
             [Rule]\n\
             DOMAIN,{BAD_ORIGIN_HOST},Bad\n\
             FINAL,Good\n"
        ),
    )
    .unwrap();
    path
}

fn write_chained_profile(underlying_port: u16) -> PathBuf {
    let path = unique_temp_path("anytls-chained", "conf");
    std::fs::write(
        &path,
        format!(
            "[Proxy]\n\
             Underlay = http, 127.0.0.1, {underlying_port}\n\
             Reference = anytls, {ANYTLS_HOST}, {ANYTLS_PORT}, password={PASSWORD}, reuse=true, \
             sni={ANYTLS_HOST}, skip-cert-verify=true, underlying-proxy=Underlay\n\
             [Rule]\n\
             FINAL,Reference\n"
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
