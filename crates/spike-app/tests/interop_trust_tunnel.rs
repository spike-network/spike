#![cfg(feature = "interop-trust-tunnel")]

#[path = "support/interop.rs"]
mod interop;

use interop::{DockerNetwork, DockerService, DockerServiceSpec, PublishedPort};
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ORIGIN_HOST: &str = "origin.test";
const TRUST_TUNNEL_HOST: &str = "trust-tunnel.test";
const CONTAINER_ECHO_NAME: &str = "echo.test";
const PASSWORD: &str = "interop-password";
const TRUST_TUNNEL_PORT: u16 = 8443;
const RESTART_RELAY_PORT: u16 = 8081;
const SS_RELAY_PORT: u16 = 8488;
const CONCURRENT_TUNNELS: usize = 9;
const OFFICIAL_ENDPOINT_VERSION: &str = "1.0.33";
const CHAINED_H3_TUNNELS: usize = 8;
const CHAINED_H3_PAYLOAD_BYTES: usize = 256 * 1024;
const BOUNDED_ECHO_PORT: u16 = 8;
const RESTART_MIN_INTERVAL: Duration = Duration::from_secs(30);
const QUALIFICATION_LISTENER_TIMEOUT_SECS: u64 = 7_200;

struct SpikeProcess {
    child: Child,
    profile: PathBuf,
    http_port: u16,
}

impl SpikeProcess {
    async fn start(server_port: u16, password: &str) -> Self {
        Self::start_configured("127.0.0.1", server_port, password, true, None).await
    }

    async fn start_untrusted(server_port: u16) -> Self {
        Self::start_configured("127.0.0.1", server_port, PASSWORD, false, None).await
    }

    async fn start_chained(underlying_port: u16) -> Self {
        Self::start_configured(
            TRUST_TUNNEL_HOST,
            TRUST_TUNNEL_PORT,
            PASSWORD,
            true,
            Some(underlying_port),
        )
        .await
    }

    async fn start_h3(server_port: u16, password: &str, skip_cert_verify: bool) -> Self {
        Self::start_h3_configured("127.0.0.1", server_port, password, skip_cert_verify, None).await
    }

    async fn start_chained_h3(server_host: &str, server_port: u16, relay_port: u16) -> Self {
        Self::start_h3_configured(server_host, server_port, PASSWORD, true, Some(relay_port)).await
    }

    async fn start_h3_configured(
        server_host: &str,
        server_port: u16,
        password: &str,
        skip_cert_verify: bool,
        underlying_port: Option<u16>,
    ) -> Self {
        let http_port = reserve_tcp_port();
        let profile = write_h3_profile(
            server_host,
            server_port,
            password,
            skip_cert_verify,
            underlying_port,
        );
        let tcp_idle_timeout = interop::tcp_idle_timeout_seconds();
        let log_dir = std::env::var_os("SPIKE_INTEROP_LOG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("spike-interop-logs"));
        std::fs::create_dir_all(&log_dir).unwrap();
        let log =
            std::fs::File::create(log_dir.join(format!("spike-trust-tunnel-h3-{http_port}.log")))
                .unwrap();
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
                "--tcp-idle-timeout",
                &tcp_idle_timeout,
            ])
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let mut process = Self {
            child,
            profile,
            http_port,
        };
        process.wait_until_ready().await;
        process
    }

    async fn start_configured(
        server_host: &str,
        server_port: u16,
        password: &str,
        skip_cert_verify: bool,
        underlying_port: Option<u16>,
    ) -> Self {
        let http_port = reserve_tcp_port();
        let profile = write_profile(
            server_host,
            server_port,
            password,
            skip_cert_verify,
            underlying_port,
        );
        let tcp_idle_timeout = interop::tcp_idle_timeout_seconds();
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
        };
        process.wait_until_ready().await;
        process
    }

    async fn wait_until_ready(&mut self) {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, self.http_port));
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

struct OfficialEndpoint {
    child: Child,
    config_dir: PathBuf,
    log_path: PathBuf,
}

impl OfficialEndpoint {
    async fn start(binary: &Path, port: u16) -> Self {
        assert_official_endpoint_version(binary);
        let config_dir = std::env::temp_dir().join(format!(
            "spike-interop-trust-tunnel-h3-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&config_dir).unwrap();
        let root = interop::manifest_dir();
        let credentials = config_dir.join("credentials.toml");
        let settings = config_dir.join("vpn.toml");
        let hosts = config_dir.join("hosts.toml");
        std::fs::write(
            &credentials,
            format!("[[client]]\nusername = \"spike\"\npassword = \"{PASSWORD}\"\n"),
        )
        .unwrap();
        std::fs::write(
            &settings,
            format!(
                "listen_address = \"127.0.0.1:{port}\"\n\
                 ipv6_available = false\n\
                 allow_private_network_connections = true\n\
                 client_listener_timeout_secs = {QUALIFICATION_LISTENER_TIMEOUT_SECS}\n\
                 credentials_file = {}\n\
                 [listen_protocols.quic]\n",
                toml_string(&credentials)
            ),
        )
        .unwrap();
        std::fs::write(
            &hosts,
            format!(
                "[[main_hosts]]\n\
                 hostname = \"{TRUST_TUNNEL_HOST}\"\n\
                 cert_chain_path = {}\n\
                 private_key_path = {}\n",
                toml_string(&root.join("testdata/interop/trojan-server.crt")),
                toml_string(&root.join("testdata/interop/trojan-server.key")),
            ),
        )
        .unwrap();

        let log_dir = std::env::var_os("SPIKE_INTEROP_LOG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("spike-interop-logs"));
        std::fs::create_dir_all(&log_dir).unwrap();
        let log_path = log_dir.join(format!(
            "trust-tunnel-official-h3-{}-{}.log",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let log = std::fs::File::create(&log_path).unwrap();
        let child = Command::new(binary)
            .args([
                settings.to_str().unwrap(),
                hosts.to_str().unwrap(),
                "--loglvl",
                "debug",
                "--jobs",
                "2",
            ])
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let mut endpoint = Self {
            child,
            config_dir,
            log_path,
        };
        endpoint.wait_until_running().await;
        endpoint
    }

    async fn wait_until_running(&mut self) {
        for _ in 0..100 {
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("official TrustTunnel endpoint exited during startup: {status}");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn stop_and_read_log(mut self) -> String {
        self.stop_child();
        std::fs::read_to_string(&self.log_path).unwrap()
    }

    fn stop_child(&mut self) {
        if self.child.try_wait().unwrap().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

struct ContainerEndpoint {
    service: Option<DockerService>,
    config_dir: PathBuf,
}

impl ContainerEndpoint {
    async fn start(binary: &Path, network: &DockerNetwork) -> Self {
        let config_dir = std::env::temp_dir().join(unique_name("trust-tunnel-h3-container"));
        std::fs::create_dir(&config_dir).unwrap();
        let root = interop::manifest_dir();
        let credentials = config_dir.join("credentials.toml");
        let settings = config_dir.join("vpn.toml");
        let hosts = config_dir.join("hosts.toml");
        std::fs::write(
            &credentials,
            format!("[[client]]\nusername = \"spike\"\npassword = \"{PASSWORD}\"\n"),
        )
        .unwrap();
        std::fs::write(
            &settings,
            format!(
                "listen_address = \"0.0.0.0:8443\"\n\
                 ipv6_available = false\n\
                 allow_private_network_connections = true\n\
                 client_listener_timeout_secs = {QUALIFICATION_LISTENER_TIMEOUT_SECS}\n\
                 credentials_file = \"/etc/trust-tunnel/credentials.toml\"\n\
                 [listen_protocols.quic]\n"
            ),
        )
        .unwrap();
        std::fs::write(
            &hosts,
            format!(
                "[[main_hosts]]\n\
                 hostname = \"{TRUST_TUNNEL_HOST}\"\n\
                 cert_chain_path = \"/etc/trust-tunnel/server.crt\"\n\
                 private_key_path = \"/etc/trust-tunnel/server.key\"\n",
            ),
        )
        .unwrap();

        let service = DockerService::start(
            DockerServiceSpec::new(
                "trust-tunnel-h3-endpoint",
                interop::reference_image("debian-snell-runtime").unwrap(),
            )
            .network(network)
            .network_alias(TRUST_TUNNEL_HOST)
            .publish(PublishedPort::udp(TRUST_TUNNEL_PORT))
            .mount_read_only(binary, "/usr/local/bin/trusttunnel_endpoint")
            .mount_read_only(&credentials, "/etc/trust-tunnel/credentials.toml")
            .mount_read_only(&settings, "/etc/trust-tunnel/vpn.toml")
            .mount_read_only(&hosts, "/etc/trust-tunnel/hosts.toml")
            .mount_read_only(
                root.join("testdata/interop/trojan-server.crt"),
                "/etc/trust-tunnel/server.crt",
            )
            .mount_read_only(
                root.join("testdata/interop/trojan-server.key"),
                "/etc/trust-tunnel/server.key",
            )
            .command([
                "/usr/local/bin/trusttunnel_endpoint",
                "/etc/trust-tunnel/vpn.toml",
                "/etc/trust-tunnel/hosts.toml",
                "--loglvl",
                "debug",
                "--jobs",
                "2",
            ]),
        )
        .unwrap();
        service
            .wait_for_udp(TRUST_TUNNEL_PORT, Duration::from_secs(20))
            .unwrap();
        assert_container_endpoint_version(&service);
        Self {
            service: Some(service),
            config_dir,
        }
    }

    fn restart(&mut self) {
        let service = self.service.as_mut().unwrap();
        service.restart().unwrap();
        service
            .wait_for_udp(TRUST_TUNNEL_PORT, Duration::from_secs(20))
            .unwrap();
    }

    fn stop(mut self) -> String {
        let service = self.service.take().unwrap();
        std::fs::read_to_string(service.stop().unwrap()).unwrap()
    }
}

impl Drop for ContainerEndpoint {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.config_dir);
    }
}

impl Drop for OfficialEndpoint {
    fn drop(&mut self) {
        self.stop_child();
        let _ = std::fs::remove_dir_all(&self.config_dir);
    }
}

struct TcpEcho {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl TcpEcho {
    async fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buffer = vec![0_u8; 16 * 1024];
                    while let Ok(length) = stream.read(&mut buffer).await {
                        if length == 0 || stream.write_all(&buffer[..length]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        Self { port, task }
    }
}

impl Drop for TcpEcho {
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
#[ignore = "requires Docker; run only in the dedicated Trust Tunnel interop job"]
async fn trust_tunnel_auth_headers_and_session_reuse_interoperate() {
    let network = DockerNetwork::start("trust-tunnel", false).unwrap();
    let root = interop::manifest_dir();
    let fixture = |name: &str| root.join("testdata/interop").join(name);

    let origin = DockerService::start(
        DockerServiceSpec::new(
            "trust-tunnel-origin",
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

    let mut proxy = DockerService::start(
        DockerServiceSpec::new(
            "trust-tunnel-server",
            interop::reference_image("mihomo-trust-tunnel").unwrap(),
        )
        .network(&network)
        .network_alias(TRUST_TUNNEL_HOST)
        .publish(PublishedPort::tcp(TRUST_TUNNEL_PORT))
        .mount_read_only(
            fixture("mihomo-trust-tunnel.yaml"),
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
        .command(["-f", "/root/.config/mihomo/config.yaml"]),
    )
    .unwrap();
    proxy
        .wait_for_tcp(TRUST_TUNNEL_PORT, Duration::from_secs(30))
        .unwrap();

    let restart_relay = DockerService::start(
        DockerServiceSpec::new(
            "trust-tunnel-restart-relay",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::tcp(RESTART_RELAY_PORT))
        .command(["-L", "tcp://:8081/trust-tunnel.test:8443"]),
    )
    .unwrap();
    restart_relay
        .wait_for_tcp(RESTART_RELAY_PORT, Duration::from_secs(20))
        .unwrap();

    let underlying = DockerService::start(
        DockerServiceSpec::new(
            "trust-tunnel-underlying",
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
    for _ in 0..2 {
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
        assert_origin_round_trip(tunnel, &format!("trust tunnel {index}")).await;
    }
    drop(tunnels);

    proxy.restart().unwrap();
    wait_for_service_log(
        &proxy,
        "TrustTunnel[trust-tunnel] proxy listening at: [::]:8443",
        Duration::from_secs(30),
    );
    let mut recovered = open_connect(spike.http_port).await;
    let head = read_http_head(&mut recovered).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "Trust Tunnel after server restart: {}",
        String::from_utf8_lossy(&head)
    );
    assert_origin_round_trip(&mut recovered, "Trust Tunnel after server restart").await;
    drop(recovered);

    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..CONCURRENT_TUNNELS {
        let spike_port = spike.http_port;
        tasks.spawn(async move {
            let mut tunnel = open_connect(spike_port).await;
            let head = read_http_head(&mut tunnel).await;
            assert!(
                head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
                "concurrent Trust Tunnel {index}: {}",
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
    assert_origin_keepalive_round_trip(long_lived, "long-lived Trust Tunnel before idle").await;
    for (index, tunnel) in remaining_tunnels {
        assert_origin_round_trip(tunnel, &format!("concurrent Trust Tunnel {index}")).await;
    }
    tokio::time::sleep(long_lived_idle()).await;
    assert_origin_round_trip(long_lived, "long-lived Trust Tunnel after idle").await;

    let wrong_auth = SpikeProcess::start(server_port, "wrong-password").await;
    assert_connect_failure(wrong_auth.http_port, "wrong Trust Tunnel credentials").await;
    let untrusted = SpikeProcess::start_untrusted(server_port).await;
    assert_connect_failure(untrusted.http_port, "untrusted Trust Tunnel certificate").await;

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
        assert_origin_round_trip(tunnel, &format!("chained Trust Tunnel {index}")).await;
    }

    let proxy_log = std::fs::read_to_string(proxy.stop().unwrap()).unwrap();
    assert!(
        proxy_log.contains("metacubex/mihomo:v1.19.30@sha256:"),
        "{proxy_log}"
    );
    let clients = successful_clients(&proxy_log);
    assert_eq!(
        clients.len(),
        6,
        "direct pool, replacement, or intentionally unpooled chained sessions behaved unexpectedly: {proxy_log}"
    );
    assert!(
        proxy_log.contains("authorization failed"),
        "wrong credentials were not rejected: {proxy_log}"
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the pinned official TrustTunnel endpoint"]
async fn trust_tunnel_http3_interoperates_with_official_endpoint() {
    let binary = std::env::var_os("SPIKE_INTEROP_TRUST_TUNNEL_ENDPOINT")
        .map(PathBuf::from)
        .expect("SPIKE_INTEROP_TRUST_TUNNEL_ENDPOINT must point to endpoint v1.0.33");
    let endpoint_port = reserve_udp_port();
    let endpoint = OfficialEndpoint::start(&binary, endpoint_port).await;
    let echo = TcpEcho::start().await;
    let spike = SpikeProcess::start_h3(endpoint_port, PASSWORD, true).await;

    let mut tunnels = tokio::task::JoinSet::new();
    for index in 0..4 {
        let spike_port = spike.http_port;
        let echo_port = echo.port;
        tunnels.spawn(async move {
            assert_h3_echo_round_trip(spike_port, echo_port, index).await;
        });
    }
    while let Some(result) = tunnels.join_next().await {
        result.unwrap();
    }

    let wrong_auth = SpikeProcess::start_h3(endpoint_port, "wrong-password", true).await;
    assert_target_connect_failure(wrong_auth.http_port, echo.port, "wrong H3 credentials").await;
    let untrusted = SpikeProcess::start_h3(endpoint_port, PASSWORD, false).await;
    assert_target_connect_failure(untrusted.http_port, echo.port, "untrusted H3 certificate").await;

    drop(spike);
    drop(wrong_auth);
    drop(untrusted);
    let endpoint_log = endpoint.stop_and_read_log();
    assert_official_h3_log(&endpoint_log, echo.port);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker and the pinned official TrustTunnel endpoint"]
async fn trust_tunnel_http3_datagram_underlying_interoperates() {
    let binary = std::env::var_os("SPIKE_INTEROP_TRUST_TUNNEL_ENDPOINT")
        .map(PathBuf::from)
        .expect("SPIKE_INTEROP_TRUST_TUNNEL_ENDPOINT must point to endpoint v1.0.33");
    let network = DockerNetwork::start("trust-tunnel-h3-chain", false).unwrap();
    let mut endpoint = ContainerEndpoint::start(&binary, &network).await;
    let echo = start_container_echo(&network);
    let relay = start_ss_datagram_relay(&network);
    let relay_port = relay.host_port(PublishedPort::udp(SS_RELAY_PORT)).unwrap();
    let spike =
        SpikeProcess::start_chained_h3(TRUST_TUNNEL_HOST, TRUST_TUNNEL_PORT, relay_port).await;

    let mut tunnels = tokio::task::JoinSet::new();
    for index in 0..CHAINED_H3_TUNNELS {
        let spike_port = spike.http_port;
        tunnels.spawn(async move {
            assert_h3_large_echo_round_trip(
                spike_port,
                CONTAINER_ECHO_NAME,
                BOUNDED_ECHO_PORT,
                index,
            )
            .await;
        });
    }
    while let Some(result) = tunnels.join_next().await {
        result.unwrap();
    }

    endpoint.restart();
    assert_h3_large_echo_round_trip(
        spike.http_port,
        CONTAINER_ECHO_NAME,
        BOUNDED_ECHO_PORT,
        CHAINED_H3_TUNNELS,
    )
    .await;

    let wrong_auth = SpikeProcess::start_h3_configured(
        TRUST_TUNNEL_HOST,
        TRUST_TUNNEL_PORT,
        "wrong-password",
        true,
        Some(relay_port),
    )
    .await;
    assert_target_connect_failure_to(
        wrong_auth.http_port,
        CONTAINER_ECHO_NAME,
        7,
        "wrong chained H3 credentials",
    )
    .await;

    drop(spike);
    drop(wrong_auth);
    let endpoint_log = endpoint.stop();
    assert_chained_h3_log(&endpoint_log);
    let relay_log = std::fs::read_to_string(relay.stop().unwrap()).unwrap();
    assert!(
        relay_log.contains("shadowsocks/shadowsocks-libev:v3.3.5@sha256:")
            && relay_log.contains("[udp] server receive a packet"),
        "{relay_log}"
    );
    let echo_log = std::fs::read_to_string(echo.stop().unwrap()).unwrap();
    assert!(
        echo_log.contains("library/nginx:1.27.5-alpine@sha256:"),
        "{echo_log}"
    );
    network.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Docker; run only through the opt-in endurance runner"]
async fn trust_tunnel_h2_endurance() {
    let network = DockerNetwork::start("trust-tunnel-h2-endurance", false).unwrap();
    let root = interop::manifest_dir();
    let fixture = |name: &str| root.join("testdata/interop").join(name);
    let origin = DockerService::start(
        DockerServiceSpec::new(
            "trust-tunnel-h2-endurance-origin",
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
    let mut proxy = DockerService::start(
        DockerServiceSpec::new(
            "trust-tunnel-h2-endurance-server",
            interop::reference_image("mihomo-trust-tunnel").unwrap(),
        )
        .network(&network)
        .network_alias(TRUST_TUNNEL_HOST)
        .publish(PublishedPort::tcp(TRUST_TUNNEL_PORT))
        .mount_read_only(
            fixture("mihomo-trust-tunnel.yaml"),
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
        .command(["-f", "/root/.config/mihomo/config.yaml"]),
    )
    .unwrap();
    proxy
        .wait_for_tcp(TRUST_TUNNEL_PORT, Duration::from_secs(30))
        .unwrap();
    let restart_relay = DockerService::start(
        DockerServiceSpec::new(
            "trust-tunnel-h2-endurance-restart-relay",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::tcp(RESTART_RELAY_PORT))
        .command(["-L", "tcp://:8081/trust-tunnel.test:8443"]),
    )
    .unwrap();
    restart_relay
        .wait_for_tcp(RESTART_RELAY_PORT, Duration::from_secs(20))
        .unwrap();
    let underlying = DockerService::start(
        DockerServiceSpec::new(
            "trust-tunnel-h2-endurance-underlying",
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
    let process = SpikeProcess::start(server_port, PASSWORD).await;
    let chained =
        SpikeProcess::start_chained(underlying.host_port(PublishedPort::tcp(8080)).unwrap()).await;
    let mut live = open_connect(process.http_port).await;
    let head = read_http_head(&mut live).await;
    assert!(head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"));
    assert_origin_keepalive_round_trip(&mut live, "h2 endurance live before workload").await;

    let concurrency = interop::soak_concurrency();
    let restart_every = interop::soak_restart_every();
    let wrong_auth = SpikeProcess::start(server_port, "wrong-password").await;
    assert_connect_failure(wrong_auth.http_port, "h2 endurance wrong credentials").await;
    drop(wrong_auth);
    wait_for_service_log(&proxy, "authorization failed", Duration::from_secs(30));
    let mut schedule = interop::SoakSchedule::start().await;
    let mut restarts = 0usize;
    let mut last_restart = Instant::now() - RESTART_MIN_INTERVAL;
    let keepalive_seconds = interop::tcp_idle_timeout_seconds()
        .parse::<u64>()
        .expect("TCP idle timeout must be an integer")
        .saturating_div(3)
        .max(1);
    let mut live_keepalive = tokio::time::interval(Duration::from_secs(keepalive_seconds));
    live_keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    live_keepalive.tick().await;
    let mut live_keepalive_checks = 0usize;
    while schedule.should_run() {
        let iteration = schedule.iteration();
        let mut tasks = tokio::task::JoinSet::new();
        for operation in 0..concurrency {
            let spike_port = if operation % 2 == 0 {
                process.http_port
            } else {
                chained.http_port
            };
            tasks.spawn(async move {
                let case = format!("Trust Tunnel h2 endurance {iteration}/{operation}");
                let mut tunnel = open_connect(spike_port).await;
                let head = read_http_head(&mut tunnel).await;
                assert!(
                    head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
                    "{case}: {}",
                    String::from_utf8_lossy(&head)
                );
                assert_origin_round_trip(&mut tunnel, &case).await;
            });
        }
        loop {
            tokio::select! {
                result = tasks.join_next() => match result {
                    Some(result) => result.unwrap(),
                    None => break,
                },
                _ = live_keepalive.tick() => {
                    let live_case =
                        format!("h2 live during batch {iteration} check {live_keepalive_checks}");
                    assert_origin_keepalive_round_trip(&mut live, &live_case).await;
                    live_keepalive_checks += 1;
                }
            }
        }

        assert_origin_keepalive_round_trip(
            &mut live,
            &format!("h2 endurance live after batch {iteration}"),
        )
        .await;
        schedule.complete_iteration();

        if schedule.iteration().is_multiple_of(restart_every)
            && schedule.has_more_work()
            && last_restart.elapsed() >= RESTART_MIN_INTERVAL
        {
            drop(live);
            proxy.restart().unwrap();
            last_restart = Instant::now();
            wait_for_service_log(
                &proxy,
                "TrustTunnel[trust-tunnel] proxy listening at: [::]:8443",
                Duration::from_secs(30),
            );
            let mut recovered = open_connect(process.http_port).await;
            let head = read_http_head(&mut recovered).await;
            assert!(head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"));
            assert_origin_round_trip(&mut recovered, "h2 endurance restart recovery").await;
            live = open_connect(process.http_port).await;
            let head = read_http_head(&mut live).await;
            assert!(head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"));
            assert_origin_keepalive_round_trip(&mut live, "h2 endurance replacement live tunnel")
                .await;
            restarts += 1;
        }
        if schedule.begin_measurement_if_ready().await {
            drop(live);
            live = open_connect(process.http_port).await;
            let head = read_http_head(&mut live).await;
            assert!(head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"));
            assert_origin_keepalive_round_trip(
                &mut live,
                "h2 endurance live after resource baseline",
            )
            .await;
        }
    }
    let iterations = schedule.iteration();
    assert!(restarts > 0 || iterations <= restart_every);
    assert_origin_round_trip(&mut live, "h2 endurance live after workload").await;

    schedule.finish().await;
    drop(live);
    drop(process);
    drop(chained);
    let proxy_log = std::fs::read_to_string(proxy.stop().unwrap()).unwrap();
    assert!(
        proxy_log.contains("metacubex/mihomo:v1.19.30@sha256:"),
        "{proxy_log}"
    );
    let underlying_log = std::fs::read_to_string(underlying.stop().unwrap()).unwrap();
    assert!(
        underlying_log.contains("gogost/gost:3.2.6@sha256:"),
        "{underlying_log}"
    );
    let restart_relay_log = std::fs::read_to_string(restart_relay.stop().unwrap()).unwrap();
    assert!(
        restart_relay_log.contains("gogost/gost:3.2.6@sha256:"),
        "{restart_relay_log}"
    );
    origin.stop().unwrap();
    network.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Docker and the pinned official TrustTunnel endpoint; run only through the opt-in endurance runner"]
async fn trust_tunnel_h3_endurance() {
    let binary = std::env::var_os("SPIKE_INTEROP_TRUST_TUNNEL_ENDPOINT")
        .map(PathBuf::from)
        .expect("SPIKE_INTEROP_TRUST_TUNNEL_ENDPOINT must point to endpoint v1.0.33");
    let network = DockerNetwork::start("trust-tunnel-h3-endurance", false).unwrap();
    let mut endpoint = ContainerEndpoint::start(&binary, &network).await;
    let echo = start_container_echo(&network);
    let relay = start_ss_datagram_relay(&network);
    let relay_port = relay.host_port(PublishedPort::udp(SS_RELAY_PORT)).unwrap();
    let process =
        SpikeProcess::start_chained_h3(TRUST_TUNNEL_HOST, TRUST_TUNNEL_PORT, relay_port).await;

    let mut live = open_target_connect_to(process.http_port, CONTAINER_ECHO_NAME, 7).await;
    let head = read_http_head(&mut live).await;
    assert!(head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"));
    assert_echo_round_trip(&mut live, b"h3-live-before", "h3 live before workload").await;

    let concurrency = interop::soak_concurrency();
    let restart_every = interop::soak_restart_every();
    let wrong_auth = SpikeProcess::start_h3_configured(
        TRUST_TUNNEL_HOST,
        TRUST_TUNNEL_PORT,
        "wrong-password",
        true,
        Some(relay_port),
    )
    .await;
    assert_target_connect_failure_to(
        wrong_auth.http_port,
        CONTAINER_ECHO_NAME,
        7,
        "h3 endurance wrong credentials",
    )
    .await;
    drop(wrong_auth);
    let mut schedule = interop::SoakSchedule::start().await;
    let mut restarts = 0usize;
    let mut last_restart = Instant::now() - RESTART_MIN_INTERVAL;
    let keepalive_seconds = interop::tcp_idle_timeout_seconds()
        .parse::<u64>()
        .expect("TCP idle timeout must be an integer")
        .saturating_div(3)
        .max(1);
    let mut live_keepalive = tokio::time::interval(Duration::from_secs(keepalive_seconds));
    live_keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    live_keepalive.tick().await;
    let mut live_keepalive_checks = 0usize;
    while schedule.should_run() {
        let iteration = schedule.iteration();
        let mut tasks = tokio::task::JoinSet::new();
        for operation in 0..concurrency {
            let http_port = process.http_port;
            tasks.spawn(async move {
                assert_h3_large_echo_round_trip(
                    http_port,
                    CONTAINER_ECHO_NAME,
                    BOUNDED_ECHO_PORT,
                    iteration * concurrency + operation,
                )
                .await;
            });
        }
        loop {
            tokio::select! {
                biased;
                _ = live_keepalive.tick() => {
                    let live_case =
                        format!("h3 live during batch {iteration} check {live_keepalive_checks}");
                    assert_echo_round_trip(&mut live, live_case.as_bytes(), &live_case).await;
                    live_keepalive_checks += 1;
                }
                result = tasks.join_next() => match result {
                    Some(result) => result.unwrap(),
                    None => break,
                },
            }
        }

        let live_case = format!("h3 live after batch {iteration}");
        assert_echo_round_trip(&mut live, live_case.as_bytes(), &live_case).await;
        schedule.complete_iteration();

        if schedule.iteration().is_multiple_of(restart_every)
            && schedule.has_more_work()
            && last_restart.elapsed() >= RESTART_MIN_INTERVAL
        {
            drop(live);
            endpoint.restart();
            last_restart = Instant::now();
            assert_h3_large_echo_round_trip(
                process.http_port,
                CONTAINER_ECHO_NAME,
                BOUNDED_ECHO_PORT,
                schedule.iteration() * concurrency + restarts,
            )
            .await;
            live = open_target_connect_to(process.http_port, CONTAINER_ECHO_NAME, 7).await;
            let head = read_http_head(&mut live).await;
            assert!(head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"));
            assert_echo_round_trip(
                &mut live,
                b"h3-replacement-live",
                "h3 replacement live tunnel",
            )
            .await;
            restarts += 1;
        }
        if schedule.begin_measurement_if_ready().await {
            drop(live);
            live = open_target_connect_to(process.http_port, CONTAINER_ECHO_NAME, 7).await;
            let head = read_http_head(&mut live).await;
            assert!(head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"));
            assert_echo_round_trip(
                &mut live,
                b"h3-live-after-baseline",
                "h3 live after resource baseline",
            )
            .await;
        }
    }
    let iterations = schedule.iteration();
    assert!(restarts > 0 || iterations <= restart_every);
    assert_echo_round_trip(&mut live, b"h3-live-after", "h3 live after workload").await;

    schedule.finish().await;
    drop(live);
    drop(process);
    drop(endpoint.stop());
    let relay_log = std::fs::read_to_string(relay.stop().unwrap()).unwrap();
    assert!(
        relay_log.contains("shadowsocks/shadowsocks-libev:v3.3.5@sha256:")
            && relay_log.contains("[udp] server receive a packet"),
        "{relay_log}"
    );
    let echo_log = std::fs::read_to_string(echo.stop().unwrap()).unwrap();
    assert!(
        echo_log.contains("library/nginx:1.27.5-alpine@sha256:"),
        "{echo_log}"
    );
    network.stop().unwrap();
}

fn assert_container_endpoint_version(service: &DockerService) {
    let output = Command::new("docker")
        .args([
            "exec",
            service.container_id(),
            "/usr/local/bin/trusttunnel_endpoint",
            "--version",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "container endpoint --version failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        OFFICIAL_ENDPOINT_VERSION
    );
}

fn start_ss_datagram_relay(network: &DockerNetwork) -> DockerService {
    let relay = DockerService::start(
        DockerServiceSpec::new(
            "trust-tunnel-h3-underlying",
            interop::reference_image("shadowsocks-libev").unwrap(),
        )
        .network(network)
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

fn start_container_echo(network: &DockerNetwork) -> DockerService {
    let echo = DockerService::start(
        DockerServiceSpec::new(
            "trust-tunnel-h3-echo",
            interop::reference_image("nginx-smoke").unwrap(),
        )
        .network(network)
        .network_alias(CONTAINER_ECHO_NAME)
        .command([
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!(
                "printf '#!/bin/sh\nexec head -c {CHAINED_H3_PAYLOAD_BYTES}\n' \
                 > /tmp/spike-bounded-echo; chmod +x /tmp/spike-bounded-echo; \
                 busybox nc -lk -p {BOUNDED_ECHO_PORT} -e /tmp/spike-bounded-echo & \
                 exec busybox nc -lk -p 7 -e /bin/cat"
            ),
        ]),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(200));
    echo
}

fn wait_for_service_log(service: &DockerService, needle: &str, timeout: Duration) {
    let started_at = service.started_at().unwrap();
    let deadline = Instant::now() + timeout;
    loop {
        let output = Command::new("docker")
            .args(["logs", "--since", &started_at, service.container_id()])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "docker logs failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let occurrences = String::from_utf8_lossy(&output.stdout)
            .matches(needle)
            .count()
            + String::from_utf8_lossy(&output.stderr)
                .matches(needle)
                .count();
        if occurrences >= 1 {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for `{needle}` in `{}` logs",
            service.container_id()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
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

fn long_lived_idle() -> Duration {
    std::env::var("SPIKE_INTEROP_TRUST_TUNNEL_IDLE_SECONDS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(Duration::from_secs(1))
}

fn write_profile(
    server_host: &str,
    server_port: u16,
    password: &str,
    skip_cert_verify: bool,
    underlying_port: Option<u16>,
) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-interop-trust-tunnel-{}-{}.conf",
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
    let skip_cert_verify = if skip_cert_verify { "true" } else { "false" };
    std::fs::write(
        &path,
        format!(
            "[Proxy]\n\
             {underlay}\
             Reference = trust-tunnel, {server_host}, {server_port}, username=spike, \
             password={password}, sni={TRUST_TUNNEL_HOST}, skip-cert-verify={skip_cert_verify}, \
             headers=X-Spike-Interop:trust-tunnel, max-streams=3{underlying}\n\
             [Rule]\n\
             FINAL,Reference\n"
        ),
    )
    .unwrap();
    path
}

fn write_h3_profile(
    server_host: &str,
    server_port: u16,
    password: &str,
    skip_cert_verify: bool,
    underlying_port: Option<u16>,
) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-interop-trust-tunnel-h3-client-{}-{}.conf",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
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
             {underlay}Reference = trust-tunnel, {server_host}, {server_port}, username=spike, \
             password={password}, sni={TRUST_TUNNEL_HOST}, \
             skip-cert-verify={skip_cert_verify}, h3=true, max-streams=4{underlying}\n\
             [Rule]\nFINAL,Reference\n"
        ),
    )
    .unwrap();
    path
}

fn toml_string(path: &Path) -> String {
    serde_json::to_string(path.to_str().unwrap()).unwrap()
}

fn assert_official_endpoint_version(binary: &Path) {
    let output = Command::new(binary).arg("--version").output().unwrap();
    assert!(
        output.status.success(),
        "official endpoint --version failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        OFFICIAL_ENDPOINT_VERSION
    );
}

fn assert_official_h3_log(log: &str, target_port: u16) {
    let target = format!("destination: Address(127.0.0.1:{target_port})");
    let successful = log
        .lines()
        .filter(|line| line.contains("Successfully connected") && line.contains(&target))
        .collect::<Vec<_>>();
    assert_eq!(
        successful.len(),
        4,
        "unexpected successful H3 tunnels: {log}"
    );

    let sessions = successful
        .iter()
        .map(|line| {
            let marker = "/QSOCK=";
            let start = line.find(marker).unwrap() + marker.len();
            &line[start..line[start..].find('/').unwrap() + start]
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        sessions.len(),
        1,
        "concurrent H3 CONNECT streams did not share one QUIC session: {log}"
    );
    assert!(
        log.contains("version: HTTP/3.0"),
        "HTTP/3 was not observed: {log}"
    );
    assert!(
        log.contains("Authentication error"),
        "wrong H3 credentials were not rejected: {log}"
    );
}

fn assert_chained_h3_log(log: &str) {
    let target = format!("destination: HostName((\"{CONTAINER_ECHO_NAME}\", {BOUNDED_ECHO_PORT}))");
    let mut generations = log.split("Listening to UDP 0.0.0.0:8443");
    generations.next();
    let initial_log = generations
        .next()
        .unwrap_or_else(|| panic!("official endpoint did not start: {log}"));
    let restarted_log = generations
        .next()
        .unwrap_or_else(|| panic!("official endpoint did not restart: {log}"));
    let initial_successful = initial_log
        .lines()
        .filter(|line| line.contains("Successfully connected") && line.contains(&target))
        .collect::<Vec<_>>();
    assert!(
        initial_successful.len() >= CHAINED_H3_TUNNELS,
        "too few successful chained H3 tunnels: {log}"
    );
    let initial_sessions = initial_successful
        .iter()
        .map(|line| {
            let marker = "/QSOCK=";
            let start = line.find(marker).unwrap() + marker.len();
            &line[start..line[start..].find('/').unwrap() + start]
        })
        .collect::<BTreeSet<_>>();
    assert!(
        initial_sessions.len() >= 2,
        "max-streams=4 did not spread eight concurrent streams over multiple sessions: {log}"
    );
    assert!(
        restarted_log
            .lines()
            .any(|line| line.contains("Successfully connected") && line.contains(&target)),
        "no successful chained H3 tunnel after endpoint restart: {log}"
    );
    assert!(
        log.contains("Authentication error"),
        "wrong chained H3 credentials were not rejected: {log}"
    );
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

async fn assert_h3_echo_round_trip(spike_port: u16, echo_port: u16, index: usize) {
    let mut stream = open_target_connect(spike_port, echo_port).await;
    let head = read_http_head(&mut stream).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "H3 tunnel {index}: {}",
        String::from_utf8_lossy(&head)
    );
    let payload = format!("trust-tunnel-h3-{index}").into_bytes();
    stream
        .write_all(&payload)
        .await
        .unwrap_or_else(|error| panic!("chained H3 tunnel {index}: write failed: {error}"));
    let mut echoed = vec![0_u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut echoed))
        .await
        .unwrap_or_else(|_| panic!("H3 tunnel {index}: echo timed out"))
        .unwrap_or_else(|error| panic!("chained H3 tunnel {index}: echo read failed: {error}"));
    assert_eq!(echoed, payload);
}

async fn assert_h3_large_echo_round_trip(
    spike_port: u16,
    echo_host: &str,
    echo_port: u16,
    index: usize,
) {
    let mut stream = open_target_connect_to(spike_port, echo_host, echo_port).await;
    let head = read_http_head(&mut stream).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "chained H3 tunnel {index}: {}",
        String::from_utf8_lossy(&head)
    );
    let payload = (0..CHAINED_H3_PAYLOAD_BYTES)
        .map(|offset| ((offset + index) % 251) as u8)
        .collect::<Vec<_>>();
    stream.write_all(&payload).await.unwrap();
    let mut echoed = vec![0_u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut echoed))
        .await
        .unwrap_or_else(|_| panic!("chained H3 tunnel {index}: large echo timed out"))
        .unwrap();
    assert_eq!(echoed, payload, "chained H3 tunnel {index}");
    let mut trailing = [0_u8; 1];
    let trailing = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut trailing))
        .await
        .unwrap_or_else(|_| panic!("chained H3 tunnel {index}: remote EOF timed out"))
        .unwrap();
    assert_eq!(
        trailing, 0,
        "chained H3 tunnel {index}: unexpected trailing data"
    );
}

async fn assert_echo_round_trip(stream: &mut TcpStream, payload: &[u8], case: &str) {
    stream
        .write_all(payload)
        .await
        .unwrap_or_else(|error| panic!("{case}: write failed: {error}"));
    let mut echoed = vec![0_u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut echoed))
        .await
        .unwrap_or_else(|_| panic!("{case}: echo timed out"))
        .unwrap_or_else(|error| panic!("{case}: echo read failed: {error}"));
    assert_eq!(echoed, payload, "{case}");
}

async fn open_target_connect(spike_port: u16, target_port: u16) -> TcpStream {
    open_target_connect_to(spike_port, "127.0.0.1", target_port).await
}

async fn open_target_connect_to(spike_port: u16, target_host: &str, target_port: u16) -> TcpStream {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, spike_port))
        .await
        .unwrap();
    let authority = format!("{target_host}:{target_port}");
    stream
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    stream
}

async fn assert_target_connect_failure(spike_port: u16, target_port: u16, case: &str) {
    assert_target_connect_failure_to(spike_port, "127.0.0.1", target_port, case).await;
}

async fn assert_target_connect_failure_to(
    spike_port: u16,
    target_host: &str,
    target_port: u16,
    case: &str,
) {
    let mut stream = open_target_connect_to(spike_port, target_host, target_port).await;
    let head = tokio::time::timeout(Duration::from_secs(10), read_http_head(&mut stream))
        .await
        .unwrap_or_else(|_| panic!("{case}: response timed out"));
    assert!(
        !head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "{case}: unexpected success: {}",
        String::from_utf8_lossy(&head)
    );
}

async fn assert_origin_round_trip(stream: &mut TcpStream, case: &str) {
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")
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

async fn assert_origin_keepalive_round_trip(stream: &mut TcpStream, case: &str) {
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

fn successful_clients(log: &str) -> BTreeSet<&str> {
    log.lines()
        .filter(|line| line.contains("request from"))
        .filter_map(|line| {
            let (_, remote) = line.split_once("request from ")?;
            remote.split_once('"').map(|(remote, _)| remote)
        })
        .collect()
}

async fn assert_connect_failure(spike_port: u16, case: &str) {
    let mut stream = open_connect(spike_port).await;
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
    loop {
        let mut chunk = [0_u8; 1024];
        let read = stream.read(&mut chunk).await.unwrap();
        assert!(read > 0, "Spike closed before an HTTP response");
        head.extend_from_slice(&chunk[..read]);
        if head.windows(4).any(|window| window == b"\r\n\r\n") {
            return head;
        }
        assert!(head.len() <= 16 * 1024, "Spike response head is too large");
    }
}

fn unique_name(prefix: &str) -> String {
    format!(
        "{prefix}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}
