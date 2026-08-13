#![cfg(feature = "interop-shadow-tls")]

#[path = "support/interop.rs"]
mod interop;

use interop::{DockerNetwork, DockerService, DockerServiceSpec, PublishedPort};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const ORIGIN_HOST: &str = "origin.test";
const SHADOW_PASSWORD: &str = "interop-shadow-password";
const WRONG_SHADOW_PASSWORD: &str = "wrong-shadow-password";
const SHADOW_SNI: &str = "camouflage.example.test";

#[derive(Clone, Copy, Debug)]
enum ShadowVersion {
    V2,
    V3,
}

impl ShadowVersion {
    fn number(self) -> u8 {
        match self {
            Self::V2 => 2,
            Self::V3 => 3,
        }
    }

    fn container_port(self) -> u16 {
        match self {
            Self::V2 => 9442,
            Self::V3 => 9443,
        }
    }
}

struct SpikeProcess {
    child: Child,
    profile: PathBuf,
    http_port: u16,
}

impl SpikeProcess {
    async fn start(version: ShadowVersion, server_port: u16, password: &str) -> Self {
        Self::start_profile(write_profile(version, server_port, password)).await
    }

    async fn start_profile(profile: PathBuf) -> Self {
        let http_port = reserve_tcp_port();
        let child = Command::new(env!("CARGO_BIN_EXE_spike"))
            .args([
                "run",
                "--file",
                profile.to_str().unwrap(),
                "--listen",
                "127.0.0.1",
                "--http-port",
                &http_port.to_string(),
                "--tcp-idle-timeout",
                &interop::tcp_idle_timeout_seconds(),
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
                return;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("Spike exited before ShadowTLS listener startup: {status}");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("Spike listener on {} did not become ready", self.http_port);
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
#[ignore = "requires Docker; run only in the dedicated ShadowTLS interop job"]
async fn shadow_tls_v2_v3_auth_and_tcp_interoperate() {
    let network = DockerNetwork::start("shadow-tls", false).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let origin = DockerService::start(
        DockerServiceSpec::new(
            "shadow-tls-origin",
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
    let shadowsocks = DockerService::start(
        DockerServiceSpec::new(
            "shadow-tls-data",
            interop::reference_image("shadowsocks-rust").unwrap(),
        )
        .network(&network)
        .network_alias("shadow-data.example.test")
        .publish(PublishedPort::tcp(8388))
        .mount_read_only(
            root.join("testdata/interop/shadowsocks-rust.json"),
            "/etc/shadowsocks-rust/config.json",
        ),
    )
    .unwrap();
    shadowsocks
        .wait_for_tcp(8388, Duration::from_secs(20))
        .unwrap();

    let handshake = DockerService::start(
        DockerServiceSpec::new(
            "shadow-tls-handshake",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .network_alias(SHADOW_SNI)
        .publish(PublishedPort::tcp(443))
        .command(["-L", "http+tls://:443"]),
    )
    .unwrap();
    handshake
        .wait_for_tcp(443, Duration::from_secs(20))
        .unwrap();

    let mut shadow_services = Vec::new();
    for version in [ShadowVersion::V2, ShadowVersion::V3] {
        let mut spec = DockerServiceSpec::new(
            format!("shadow-tls-v{}", version.number()),
            interop::reference_image("shadow-tls").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::tcp(version.container_port()))
        .environment("MODE", "server")
        .environment("LISTEN", format!("0.0.0.0:{}", version.container_port()))
        .environment("SERVER", "shadow-data.example.test:8388")
        .environment("TLS", format!("{SHADOW_SNI}:443"))
        .environment("PASSWORD", SHADOW_PASSWORD);
        if matches!(version, ShadowVersion::V3) {
            spec = spec.environment("V3", "1").environment("STRICT", "1");
        }
        let service = DockerService::start(spec).unwrap();
        service
            .wait_for_tcp(version.container_port(), Duration::from_secs(20))
            .unwrap();
        shadow_services.push((version, service));
    }

    for (version, service) in &shadow_services {
        let server_port = service
            .host_port(PublishedPort::tcp(version.container_port()))
            .unwrap();
        let spike = SpikeProcess::start(*version, server_port, SHADOW_PASSWORD).await;
        assert_tcp_round_trip(spike.http_port, &format!("ShadowTLS v{}", version.number())).await;

        let wrong = SpikeProcess::start(*version, server_port, WRONG_SHADOW_PASSWORD).await;
        assert_proxy_failure(
            wrong.http_port,
            &format!("ShadowTLS v{} wrong password", version.number()),
        )
        .await;
    }

    for (_, service) in shadow_services {
        let log = std::fs::read_to_string(service.stop().unwrap()).unwrap();
        assert!(log.contains("ihciah/shadow-tls:v0.2.25@sha256:"), "{log}");
    }
    let shadowsocks_log = std::fs::read_to_string(shadowsocks.stop().unwrap()).unwrap();
    assert!(
        shadowsocks_log.contains("ssserver-rust:v1.24.0@sha256:"),
        "{shadowsocks_log}"
    );
    let handshake_log = std::fs::read_to_string(handshake.stop().unwrap()).unwrap();
    assert!(
        handshake_log.contains("gogost/gost:3.2.6@sha256:"),
        "{handshake_log}"
    );
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert!(origin_log.contains("GET / HTTP/1.1"), "{origin_log}");
    network.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Linux and Docker; run only through the opt-in endurance runner"]
async fn shadow_tls_chain_endurance() {
    let network = DockerNetwork::start("shadow-tls-endurance", false).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let origin = DockerService::start(
        DockerServiceSpec::new(
            "shadow-tls-endurance-origin",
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
    let shadowsocks = DockerService::start(
        DockerServiceSpec::new(
            "shadow-tls-endurance-data",
            interop::reference_image("shadowsocks-rust").unwrap(),
        )
        .network(&network)
        .network_alias("shadow-data.example.test")
        .mount_read_only(
            root.join("testdata/interop/shadowsocks-rust.json"),
            "/etc/shadowsocks-rust/config.json",
        ),
    )
    .unwrap();
    let handshake = DockerService::start(
        DockerServiceSpec::new(
            "shadow-tls-endurance-handshake",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .network_alias(SHADOW_SNI)
        .command(["-L", "http+tls://:443"]),
    )
    .unwrap();
    let underlay = DockerService::start(
        DockerServiceSpec::new(
            "shadow-tls-endurance-underlay",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::tcp(8080))
        .command(["-L", "http://spike:interop-password@:8080"]),
    )
    .unwrap();
    underlay
        .wait_for_tcp(8080, Duration::from_secs(20))
        .unwrap();
    let mut shadow = DockerService::start(
        DockerServiceSpec::new(
            "shadow-tls-endurance-server",
            interop::reference_image("shadow-tls").unwrap(),
        )
        .network(&network)
        .network_alias("shadow-tls-endurance.example.test")
        .publish(PublishedPort::tcp(ShadowVersion::V3.container_port()))
        .environment("MODE", "server")
        .environment(
            "LISTEN",
            format!("0.0.0.0:{}", ShadowVersion::V3.container_port()),
        )
        .environment("SERVER", "shadow-data.example.test:8388")
        .environment("TLS", format!("{SHADOW_SNI}:443"))
        .environment("PASSWORD", SHADOW_PASSWORD)
        .environment("V3", "1")
        .environment("STRICT", "1"),
    )
    .unwrap();
    shadow
        .wait_for_tcp(ShadowVersion::V3.container_port(), Duration::from_secs(20))
        .unwrap();
    let underlay_port = underlay.host_port(PublishedPort::tcp(8080)).unwrap();
    let mut process = SpikeProcess::start_profile(write_chain_profile(underlay_port)).await;

    let mut live = open_tcp_tunnel(process.http_port, "ShadowTLS chained idle").await;
    tokio::time::sleep(Duration::from_secs(interop::soak_idle_seconds())).await;
    assert_http_response(&mut live, "ShadowTLS chained idle").await;

    let iterations = interop::soak_iterations();
    let concurrency = interop::soak_concurrency();
    let restart_every = interop::soak_restart_every();
    let mut restarts = 0usize;
    for iteration in 0..iterations {
        let mut operations = tokio::task::JoinSet::new();
        for operation in 0..concurrency {
            let port = process.http_port;
            operations.spawn(async move {
                assert_tcp_round_trip(
                    port,
                    &format!("ShadowTLS chained endurance {iteration}/{operation}"),
                )
                .await;
            });
        }
        while let Some(result) = operations.join_next().await {
            result.unwrap();
        }
        if (iteration + 1) % restart_every == 0 && iteration + 1 < iterations {
            shadow.restart().unwrap();
            shadow
                .wait_for_tcp(ShadowVersion::V3.container_port(), Duration::from_secs(20))
                .unwrap();
            process = SpikeProcess::start_profile(write_chain_profile(underlay_port)).await;
            assert_tcp_round_trip_eventually(
                process.http_port,
                "ShadowTLS chained restart recovery",
            )
            .await;
            restarts += 1;
        }
    }
    assert!(restarts > 0 || iterations <= restart_every);

    drop(process);
    let shadow_log = std::fs::read_to_string(shadow.stop().unwrap()).unwrap();
    assert!(
        shadow_log.contains("ihciah/shadow-tls:v0.2.25@sha256:"),
        "{shadow_log}"
    );
    let underlay_log = std::fs::read_to_string(underlay.stop().unwrap()).unwrap();
    assert!(
        underlay_log.contains("gogost/gost:3.2.6@sha256:"),
        "{underlay_log}"
    );
    let shadowsocks_log = std::fs::read_to_string(shadowsocks.stop().unwrap()).unwrap();
    assert!(
        shadowsocks_log.contains("ssserver-rust:v1.24.0@sha256:"),
        "{shadowsocks_log}"
    );
    let handshake_log = std::fs::read_to_string(handshake.stop().unwrap()).unwrap();
    assert!(
        handshake_log.contains("gogost/gost:3.2.6@sha256:"),
        "{handshake_log}"
    );
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert!(
        origin_log.matches("GET / HTTP/1.1").count() >= 1 + iterations * concurrency + restarts,
        "{origin_log}"
    );
    network.stop().unwrap();
}

fn write_profile(version: ShadowVersion, server_port: u16, password: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-interop-shadow-tls-v{}-{}-{}.conf",
        version.number(),
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(
        &path,
        format!(
            "[Proxy]\n\
             Reference = ss, 127.0.0.1, {server_port}, encrypt-method=aes-128-gcm, password=interop-password, shadow-tls-password={password}, shadow-tls-version={}, shadow-tls-sni={SHADOW_SNI}, skip-cert-verify=true\n\
             [Rule]\n\
             FINAL,Reference\n",
            version.number()
        ),
    )
    .unwrap();
    path
}

fn write_chain_profile(underlay_port: u16) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-interop-shadow-tls-chain-{}-{}.conf",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(
        &path,
        format!(
            "[General]\n\
             loglevel = error\n\
             [Proxy]\n\
             Underlay = http, 127.0.0.1, {underlay_port}, spike, interop-password\n\
             Reference = ss, shadow-tls-endurance.example.test, 9443, encrypt-method=aes-128-gcm, password=interop-password, shadow-tls-password={SHADOW_PASSWORD}, shadow-tls-version=3, shadow-tls-sni={SHADOW_SNI}, skip-cert-verify=true, underlying-proxy=Underlay\n\
             [Rule]\n\
             FINAL,Reference\n"
        ),
    )
    .unwrap();
    path
}

fn reserve_tcp_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn assert_tcp_round_trip(spike_port: u16, case: &str) {
    let mut stream = open_tcp_tunnel(spike_port, case).await;
    assert_http_response(&mut stream, case).await;
}

async fn assert_tcp_round_trip_eventually(spike_port: u16, case: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let Some(mut stream) = try_open_tcp_tunnel(spike_port, case).await else {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{case}: chain did not recover"
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
            continue;
        };
        assert_http_response(&mut stream, case).await;
        return;
    }
}

async fn open_tcp_tunnel(spike_port: u16, case: &str) -> TcpStream {
    try_open_tcp_tunnel(spike_port, case)
        .await
        .unwrap_or_else(|| panic!("{case}: Spike rejected the tunnel"))
}

async fn try_open_tcp_tunnel(spike_port: u16, case: &str) -> Option<TcpStream> {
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
    let head = read_http_head(&mut stream, case).await;
    head.starts_with(b"HTTP/1.1 200 Connection Established\r\n")
        .then_some(stream)
}

async fn assert_http_response(stream: &mut TcpStream, case: &str) {
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let mut chunk = [0; 4096];
            let read = stream.read(&mut chunk).await.unwrap();
            assert!(read > 0, "{case}: origin closed before response body");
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
    let head = read_http_head(&mut stream, case).await;
    if !head.starts_with(b"HTTP/1.1 200 Connection Established\r\n") {
        return;
    }

    // ShadowTLS v2 authenticates the client with the first application-data
    // record, after the camouflage TLS handshake. The CONNECT can therefore
    // succeed before the server discovers the wrong password; the invariant
    // is that no inner request reaches the protected origin.
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let mut chunk = [0; 1024];
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(read) => response.extend_from_slice(&chunk[..read]),
            }
        }
    })
    .await;
    assert!(
        !response
            .windows(b"spike-interop\n".len())
            .any(|window| window == b"spike-interop\n"),
        "{case}: wrong password reached the protected origin"
    );
}

async fn read_http_head(stream: &mut TcpStream, case: &str) -> Vec<u8> {
    let mut head = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let mut chunk = [0; 1024];
            let read = stream.read(&mut chunk).await.unwrap();
            assert!(read > 0, "{case}: Spike closed before an HTTP response");
            head.extend_from_slice(&chunk[..read]);
            if head.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
            assert!(
                head.len() <= 16 * 1024,
                "{case}: response head is too large"
            );
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{case}: Spike response timed out"));
    head
}
