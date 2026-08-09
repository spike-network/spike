#![cfg(feature = "interop-snell")]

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
const PASSWORD: &str = "interop-password";
const SNELL_V1_PORT: u16 = 8385;
const SNELL_V2_PORT: u16 = 8386;
const SNELL_V3_PORT: u16 = 8387;
const SNELL_V4_PORT: u16 = 8388;
const SNELL_V5_PORT: u16 = 8389;
const SNELL_V4_OBFS_PORT: u16 = 8390;
const SNELL_V5_OBFS_PORT: u16 = 8391;

#[derive(Clone, Copy)]
enum SnellCase {
    V1,
    V2,
    V3,
    V4,
    V5,
    V4Reuse,
    V5Reuse,
    V4HttpObfs,
    V5HttpObfs,
    WrongPsk,
}

struct SpikeProcess {
    child: Child,
    profile: PathBuf,
    http_port: u16,
}

impl SpikeProcess {
    async fn start(server_port: u16, case: SnellCase) -> Self {
        let http_port = reserve_tcp_port();
        let profile = write_profile(server_port, case);
        let log_dir = std::env::var_os("SPIKE_INTEROP_LOG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("spike-interop-logs"));
        std::fs::create_dir_all(&log_dir).unwrap();
        let log_path = log_dir.join(format!(
            "spike-snell-{}-{}.stderr.log",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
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
            .stdout(std::fs::File::create(&log_path).unwrap())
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
#[ignore = "requires Docker; run only in the dedicated Snell interop job"]
async fn snell_v1_v5_reuse_http_obfs_and_auth_interoperate() {
    let network = DockerNetwork::start("snell", false).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fixture = |name: &str| root.join("testdata/interop").join(name);

    let origin = DockerService::start(
        DockerServiceSpec::new(
            "snell-origin",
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

    let snell = DockerService::start(
        DockerServiceSpec::new("snell-server", interop::reference_image("mihomo").unwrap())
            .network(&network)
            .publish(PublishedPort::tcp(SNELL_V1_PORT))
            .publish(PublishedPort::tcp(SNELL_V2_PORT))
            .publish(PublishedPort::tcp(SNELL_V3_PORT))
            .publish(PublishedPort::tcp(SNELL_V4_PORT))
            .publish(PublishedPort::tcp(SNELL_V5_PORT))
            .publish(PublishedPort::tcp(SNELL_V4_OBFS_PORT))
            .publish(PublishedPort::tcp(SNELL_V5_OBFS_PORT))
            .mount_read_only(
                fixture("mihomo-snell.yaml"),
                "/root/.config/mihomo/config.yaml",
            )
            .command(["-f", "/root/.config/mihomo/config.yaml"]),
    )
    .unwrap();
    for port in [
        SNELL_V1_PORT,
        SNELL_V2_PORT,
        SNELL_V3_PORT,
        SNELL_V4_PORT,
        SNELL_V5_PORT,
        SNELL_V4_OBFS_PORT,
        SNELL_V5_OBFS_PORT,
    ] {
        snell.wait_for_tcp(port, Duration::from_secs(30)).unwrap();
    }

    let cases = [
        (SNELL_V1_PORT, SnellCase::V1, "Snell v1", true),
        (SNELL_V2_PORT, SnellCase::V2, "Snell v2", true),
        (SNELL_V3_PORT, SnellCase::V3, "Snell v3", true),
        (SNELL_V4_PORT, SnellCase::V4, "Snell v4", false),
        (SNELL_V5_PORT, SnellCase::V5, "Snell v5", false),
        (SNELL_V4_PORT, SnellCase::V4Reuse, "Snell v4 reuse", true),
        (SNELL_V5_PORT, SnellCase::V5Reuse, "Snell v5 reuse", true),
        (
            SNELL_V4_OBFS_PORT,
            SnellCase::V4HttpObfs,
            "Snell v4 HTTP obfs",
            // mihomo HTTP-obfs can close the first tunnel during setup on
            // cold CI runners; one retry matches reuse-case hardening.
            true,
        ),
        (
            SNELL_V5_OBFS_PORT,
            SnellCase::V5HttpObfs,
            "Snell v5 HTTP obfs",
            true,
        ),
    ];
    for (container_port, case, label, retry_transient) in cases {
        let server_port = snell.host_port(PublishedPort::tcp(container_port)).unwrap();
        let spike = SpikeProcess::start(server_port, case).await;
        assert_tcp_round_trip(spike.http_port, label, retry_transient).await;
    }

    let server_port = snell.host_port(PublishedPort::tcp(SNELL_V4_PORT)).unwrap();
    let spike = SpikeProcess::start(server_port, SnellCase::WrongPsk).await;
    assert_proxy_failure(spike.http_port, "Snell wrong PSK").await;

    let snell_log = std::fs::read_to_string(snell.stop().unwrap()).unwrap();
    assert!(
        snell_log.contains("metacubex/mihomo:v1.19.29@sha256:"),
        "{snell_log}"
    );
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    let origin_requests = origin_log.matches("GET / HTTP/1.1").count();
    assert!(
        (9..=16).contains(&origin_requests),
        "expected nine cases plus at most one retry per retryable case: {origin_log}"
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

fn write_profile(server_port: u16, case: SnellCase) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-interop-snell-{}-{}.conf",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proxy = match case {
        SnellCase::V1 => {
            format!("Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=1")
        }
        SnellCase::V2 => {
            format!("Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=2")
        }
        SnellCase::V3 => {
            format!("Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=3")
        }
        SnellCase::V4 => {
            format!("Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=4")
        }
        SnellCase::V5 => {
            format!("Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=5")
        }
        SnellCase::V4Reuse => format!(
            "Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=4, reuse=true"
        ),
        SnellCase::V5Reuse => format!(
            "Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=5, reuse=true"
        ),
        SnellCase::V4HttpObfs => format!(
            "Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=4, \
             obfs=http, obfs-host=snell.example, obfs-uri=/snell"
        ),
        SnellCase::V5HttpObfs => format!(
            "Reference = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=5, \
             obfs=http, obfs-host=snell.example, obfs-uri=/snell"
        ),
        SnellCase::WrongPsk => {
            format!("Reference = snell, 127.0.0.1, {server_port}, psk=wrong-password, version=4")
        }
    };
    std::fs::write(
        &path,
        format!("[General]\nloglevel = verbose\n[Proxy]\n{proxy}\n[Rule]\nFINAL,Reference\n"),
    )
    .unwrap();
    path
}

async fn assert_tcp_round_trip(spike_port: u16, case: &str, retry_transient: bool) {
    let attempts = if retry_transient { 2 } else { 1 };
    for attempt in 1..=attempts {
        let mut stream = open_connect(spike_port).await;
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
        let result = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let mut chunk = [0_u8; 4096];
                let read = stream
                    .read(&mut chunk)
                    .await
                    .map_err(|error| format!("origin response read failed: {error}"))?;
                if read == 0 {
                    return Err("origin closed before the response body".to_string());
                }
                response.extend_from_slice(&chunk[..read]);
                if response
                    .windows(b"spike-interop\n".len())
                    .any(|window| window == b"spike-interop\n")
                {
                    return Ok::<(), String>(());
                }
            }
        })
        .await;
        let failure = match result {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(error),
            Err(_) => Some("origin response timed out".to_string()),
        };
        if let Some(error) = failure {
            if attempt < attempts {
                eprintln!("{case}: first tunnel failed ({error}); retrying once");
                continue;
            }
            panic!("{case}: {error} after {attempts} attempts");
        }
        assert!(
            response.starts_with(b"HTTP/1.1 200 OK\r\n")
                && response
                    .windows(b"spike-interop\n".len())
                    .any(|window| window == b"spike-interop\n"),
            "{case}: {}",
            String::from_utf8_lossy(&response)
        );
        return;
    }
    unreachable!("round-trip loop always returns or panics");
}

async fn assert_proxy_failure(spike_port: u16, case: &str) {
    let mut stream = open_connect(spike_port).await;
    let Ok(head) = tokio::time::timeout(Duration::from_secs(5), read_http_head(&mut stream)).await
    else {
        return;
    };
    if !head.starts_with(b"HTTP/1.1 200 Connection Established\r\n") {
        return;
    }
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")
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
                        "{case}: wrong PSK reached the origin"
                    );
                }
            }
        }
    })
    .await;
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

async fn read_http_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    loop {
        let mut chunk = [0u8; 1024];
        let read = stream.read(&mut chunk).await.unwrap();
        assert!(read > 0, "Spike closed before an HTTP response");
        head.extend_from_slice(&chunk[..read]);
        if head.windows(4).any(|window| window == b"\r\n\r\n") {
            return head;
        }
        assert!(head.len() <= 16 * 1024, "Spike response head is too large");
    }
}
