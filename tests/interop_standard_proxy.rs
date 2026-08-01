#![cfg(feature = "interop-standard-proxy")]

#[path = "support/interop.rs"]
mod interop;

use interop::{DockerNetwork, DockerService, DockerServiceSpec, IpFamily, PublishedPort};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const USERNAME: &str = "spike";
const PASSWORD: &str = "interop-password";
const WRONG_PASSWORD: &str = "wrong-password";

#[derive(Clone, Copy, Debug)]
enum ProxyKind {
    Http,
    Https,
    Socks5,
    Socks5Tls,
}

impl ProxyKind {
    const ALL: [Self; 4] = [Self::Http, Self::Https, Self::Socks5, Self::Socks5Tls];

    fn profile_type(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks5 => "socks5",
            Self::Socks5Tls => "socks5-tls",
        }
    }

    fn container_port(self) -> u16 {
        match self {
            Self::Http => 8080,
            Self::Https => 8443,
            Self::Socks5 => 1080,
            Self::Socks5Tls => 1081,
        }
    }

    fn uses_tls(self) -> bool {
        matches!(self, Self::Https | Self::Socks5Tls)
    }
}

struct SpikeProcess {
    child: Child,
    profile: PathBuf,
    port: u16,
}

impl SpikeProcess {
    async fn start(
        kind: ProxyKind,
        proxy_port: u16,
        password: &str,
        skip_cert_verify: bool,
    ) -> Self {
        let port = reserve_tcp_port();
        let profile = write_profile(kind, proxy_port, password, skip_cert_verify);
        let child = Command::new(env!("CARGO_BIN_EXE_spike"))
            .args([
                "run",
                "--file",
                profile.to_str().unwrap(),
                "--listen",
                "127.0.0.1",
                "--http-port",
                &port.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut process = Self {
            child,
            profile,
            port,
        };
        process.wait_until_ready().await;
        process
    }

    async fn wait_until_ready(&mut self) {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port));
        for _ in 0..200 {
            if TcpStream::connect(address).await.is_ok() {
                return;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("Spike exited before listener startup: {status}");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("Spike listener on {} did not become ready", self.port);
    }
}

impl Drop for SpikeProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Docker; run only in the dedicated standard-proxy interop job"]
async fn http_and_socks5_reference_servers_interoperate() {
    let network = DockerNetwork::start("standard-proxy", true).unwrap();
    let nginx_config =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/interop/nginx-dual-stack.conf");
    let origin = DockerService::start(
        DockerServiceSpec::new(
            "standard-origin",
            interop::reference_image("nginx-smoke").unwrap(),
        )
        .network(&network)
        .network_alias("origin.test")
        .mount_read_only(nginx_config, "/etc/nginx/conf.d/default.conf"),
    )
    .unwrap();
    let origin_ipv4 = origin.network_address(&network, IpFamily::Ipv4).unwrap();
    let origin_ipv6 = origin.network_address(&network, IpFamily::Ipv6).unwrap();

    let proxy = DockerService::start(
        DockerServiceSpec::new(
            "standard-proxy",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::tcp(8080))
        .publish(PublishedPort::tcp(8443))
        .publish(PublishedPort::tcp(1080))
        .publish(PublishedPort::tcp(1081))
        .command([
            "-L",
            "http://spike:interop-password@:8080",
            "-L",
            "http+tls://spike:interop-password@:8443",
            "-L",
            "socks5://spike:interop-password@:1080?notls=true",
            "-L",
            "socks5+tls://spike:interop-password@:1081?notls=true",
        ]),
    )
    .unwrap();
    for kind in ProxyKind::ALL {
        proxy
            .wait_for_tcp(kind.container_port(), Duration::from_secs(20))
            .unwrap();
    }

    let targets = [
        ("domain", "origin.test".to_string()),
        ("IPv4", expect_family(origin_ipv4, IpFamily::Ipv4)),
        ("IPv6", expect_family(origin_ipv6, IpFamily::Ipv6)),
    ];
    for kind in ProxyKind::ALL {
        let proxy_port = proxy
            .host_port(PublishedPort::tcp(kind.container_port()))
            .unwrap();
        let spike = SpikeProcess::start(kind, proxy_port, PASSWORD, true).await;
        for (label, target) in &targets {
            assert_tcp_round_trip(spike.port, target, 80, kind, label).await;
        }
        assert_connect_status(spike.port, "origin.test", 1, 502, kind, "closed target").await;
        drop(spike);

        let wrong_auth = SpikeProcess::start(kind, proxy_port, WRONG_PASSWORD, true).await;
        assert_connect_status(wrong_auth.port, "origin.test", 80, 502, kind, "wrong auth").await;
        drop(wrong_auth);

        if kind.uses_tls() {
            let verified = SpikeProcess::start(kind, proxy_port, PASSWORD, false).await;
            assert_connect_status(
                verified.port,
                "origin.test",
                80,
                502,
                kind,
                "untrusted certificate",
            )
            .await;
        }
    }

    let proxy_log = proxy.stop().unwrap();
    let proxy_log = std::fs::read_to_string(proxy_log).unwrap();
    assert!(
        proxy_log.contains("gogost/gost:3.2.6@sha256:"),
        "{proxy_log}"
    );
    let origin_log = origin.stop().unwrap();
    let origin_log = std::fs::read_to_string(origin_log).unwrap();
    assert!(origin_log.contains("GET / HTTP/1.1"), "{origin_log}");
    network.stop().unwrap();
}

fn expect_family(address: IpAddr, family: IpFamily) -> String {
    assert!(
        matches!(
            (address, family),
            (IpAddr::V4(_), IpFamily::Ipv4) | (IpAddr::V6(_), IpFamily::Ipv6)
        ),
        "unexpected target address {address}"
    );
    address.to_string()
}

fn reserve_tcp_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn write_profile(
    kind: ProxyKind,
    proxy_port: u16,
    password: &str,
    skip_cert_verify: bool,
) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-interop-standard-{}-{}-{}.conf",
        kind.profile_type(),
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let tls_options = if kind.uses_tls() {
        format!(", sni=localhost, skip-cert-verify={skip_cert_verify}")
    } else {
        String::new()
    };
    std::fs::write(
        &path,
        format!(
            "[General]\n\
             loglevel = error\n\
             ipv6 = true\n\
             [Proxy]\n\
             Reference = {}, 127.0.0.1, {proxy_port}, {USERNAME}, {password}{tls_options}\n\
             [Rule]\n\
             FINAL,Reference\n",
            kind.profile_type()
        ),
    )
    .unwrap();
    path
}

async fn assert_tcp_round_trip(
    spike_port: u16,
    target: &str,
    target_port: u16,
    kind: ProxyKind,
    target_label: &str,
) {
    let (mut stream, head) = connect_response(spike_port, target, target_port).await;
    assert_status(&head, 200, kind, target_label);
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .expect("origin response timed out")
        .unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 200 OK\r\n")
            && response
                .windows(b"spike-interop\n".len())
                .any(|window| { window == b"spike-interop\n" }),
        "{kind:?} {target_label} relay failed: {}",
        String::from_utf8_lossy(&response)
    );
}

async fn assert_connect_status(
    spike_port: u16,
    target: &str,
    target_port: u16,
    expected: u16,
    kind: ProxyKind,
    case: &str,
) {
    let (_, head) = connect_response(spike_port, target, target_port).await;
    assert_status(&head, expected, kind, case);
}

async fn connect_response(spike_port: u16, target: &str, target_port: u16) -> (TcpStream, Vec<u8>) {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, spike_port));
    let mut stream = TcpStream::connect(address).await.unwrap();
    let authority = if target.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{target}]:{target_port}")
    } else {
        format!("{target}:{target_port}")
    };
    stream
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();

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
    (stream, head)
}

fn assert_status(head: &[u8], expected: u16, kind: ProxyKind, case: &str) {
    let head = String::from_utf8_lossy(head);
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|status| status.parse::<u16>().ok());
    assert_eq!(status, Some(expected), "{kind:?} {case}: {head}");
}
