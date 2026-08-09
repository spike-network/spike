#![cfg(feature = "interop-trust-tunnel")]

#[path = "support/interop.rs"]
mod interop;

use interop::{DockerNetwork, DockerService, DockerServiceSpec, PublishedPort};
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const ORIGIN_HOST: &str = "origin.test";
const PASSWORD: &str = "interop-password";
const TRUST_TUNNEL_PORT: u16 = 8443;

struct SpikeProcess {
    child: Child,
    profile: PathBuf,
    http_port: u16,
}

impl SpikeProcess {
    async fn start(server_port: u16, password: &str) -> Self {
        let http_port = reserve_tcp_port();
        let profile = write_profile(server_port, password);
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
#[ignore = "requires Docker; run only in the dedicated Trust Tunnel interop job"]
async fn trust_tunnel_auth_headers_and_session_reuse_interoperate() {
    let network = DockerNetwork::start("trust-tunnel", false).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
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

    let proxy = DockerService::start(
        DockerServiceSpec::new(
            "trust-tunnel-server",
            interop::reference_image("mihomo").unwrap(),
        )
        .network(&network)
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

    let server_port = proxy
        .host_port(PublishedPort::tcp(TRUST_TUNNEL_PORT))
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

    let wrong_auth = SpikeProcess::start(server_port, "wrong-password").await;
    assert_connect_failure(wrong_auth.http_port, "wrong Trust Tunnel credentials").await;

    let proxy_log = std::fs::read_to_string(proxy.stop().unwrap()).unwrap();
    assert!(
        proxy_log.contains("metacubex/mihomo:v1.19.29@sha256:"),
        "{proxy_log}"
    );
    let clients = successful_clients(&proxy_log);
    assert_eq!(
        clients.len(),
        1,
        "two live Trust Tunnel streams should reuse one h2 session: {proxy_log}"
    );
    assert!(
        proxy_log.contains("authorization failed"),
        "wrong credentials were not rejected: {proxy_log}"
    );
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert_eq!(
        origin_log.matches("GET / HTTP/1.1").count(),
        2,
        "{origin_log}"
    );
    network.stop().unwrap();
}

fn reserve_tcp_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn write_profile(server_port: u16, password: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-interop-trust-tunnel-{}-{}.conf",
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
             Reference = trust-tunnel, 127.0.0.1, {server_port}, username=spike, \
             password={password}, sni=trust-tunnel.test, skip-cert-verify=true, \
             headers=X-Spike-Interop:trust-tunnel, max-streams=3\n\
             [Rule]\n\
             FINAL,Reference\n"
        ),
    )
    .unwrap();
    path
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
