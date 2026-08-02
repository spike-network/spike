#![cfg(feature = "interop-anytls")]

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
const BAD_ORIGIN_HOST: &str = "bad-origin.test";
const ANYTLS_HOST: &str = "anytls.test";
const PASSWORD: &str = "interop-password";
const ANYTLS_PORT: u16 = 8443;
const RELAY_PORT: u16 = 9443;

struct SpikeProcess {
    child: Child,
    profile: PathBuf,
    http_port: u16,
}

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

    async fn start_with_profile(profile: PathBuf) -> Self {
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

impl Drop for SpikeProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker; run only in the dedicated AnyTLS interop job"]
async fn anytls_tls_reuse_and_tcp_interoperate() {
    let network = DockerNetwork::start("anytls", false).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));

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

    let anytls = start_anytls_service(&network, "anytls-server");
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

    let non_reuse = SpikeProcess::start_with_reuse(server_port, "false").await;
    assert_tcp_round_trip(non_reuse.http_port, "reuse=false").await;

    let reused = SpikeProcess::start_with_reuse(server_port, "true").await;
    assert_tcp_round_trip(reused.http_port, "reuse=true first stream").await;
    assert_tcp_round_trip(reused.http_port, "reuse=true pooled stream").await;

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

    let anytls_log = std::fs::read_to_string(anytls.stop().unwrap()).unwrap();
    assert!(
        anytls_log.contains("domizhang/anytls:0.0.13@sha256:"),
        "{anytls_log}"
    );
    let restarted = start_anytls_service(&network, "anytls-server-restarted");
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
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert_eq!(
        origin_log.matches("GET / HTTP/1.1").count(),
        5,
        "{origin_log}"
    );
    network.stop().unwrap();
}

fn start_anytls_service(network: &DockerNetwork, name: &str) -> DockerService {
    DockerService::start(
        DockerServiceSpec::new(name, interop::reference_image("anytls").unwrap())
            .network(network)
            .network_alias(ANYTLS_HOST)
            .publish(PublishedPort::tcp(ANYTLS_PORT))
            .environment("PSK", PASSWORD)
            .environment("LISTEN_ADDR", format!("0.0.0.0:{ANYTLS_PORT}")),
    )
    .unwrap()
}

fn reserve_tcp_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn write_profile(server_port: u16, reuse: &str, password: &str, skip_cert_verify: bool) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-interop-anytls-{}-{}.conf",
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
    let path = std::env::temp_dir().join(format!(
        "spike-interop-anytls-pool-{}-{}.conf",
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

async fn assert_proxy_failure_to(spike_port: u16, target: &str, case: &str) {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, spike_port));
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream
        .write_all(format!("CONNECT {target}:80 HTTP/1.1\r\nHost: {target}:80\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let head = read_http_head(&mut stream).await;
    if !head.starts_with(b"HTTP/1.1 200 Connection Established\r\n") {
        return;
    }

    stream
        .write_all(
            format!("GET / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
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
                        "{case}: rejected AnyTLS policy reached the origin"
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
