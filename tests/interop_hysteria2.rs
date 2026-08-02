#![cfg(feature = "interop-hysteria2")]

#[path = "support/interop.rs"]
mod interop;

use interop::{DockerNetwork, DockerService, DockerServiceSpec, PublishedPort};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const ORIGIN_HOST: &str = "origin.test";
const HYSTERIA_HOST: &str = "hysteria.test";
const HOST_ECHO_NAME: &str = "host.test";
const PASSWORD: &str = "interop-password";
const HYSTERIA_PORT: u16 = 8443;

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

struct SpikeProcess {
    child: Child,
    profile: PathBuf,
    http_port: u16,
    socks_port: u16,
}

impl SpikeProcess {
    async fn start(server_port: u16, variant: Variant) -> Self {
        let http_port = reserve_tcp_port();
        let mut socks_port = reserve_tcp_port();
        while socks_port == http_port {
            socks_port = reserve_tcp_port();
        }
        let profile = write_profile(server_port, variant);
        let child = Command::new(env!("CARGO_BIN_EXE_spike"))
            .args([
                "run",
                "--file",
                profile.to_str().unwrap(),
                "--listen",
                "127.0.0.1",
                "--http-port",
                &http_port.to_string(),
                "--socks-port",
                &socks_port.to_string(),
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
            socks_port,
        };
        process.wait_until_ready().await;
        process
    }

    async fn wait_until_ready(&mut self) {
        for port in [self.http_port, self.socks_port] {
            let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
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
}

impl Drop for SpikeProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

struct UdpEcho {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl UdpEcho {
    async fn start() -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                if socket.send_to(&buf[..len], peer).await.is_err() {
                    break;
                }
            }
        });
        Self { port, task }
    }
}

impl Drop for UdpEcho {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker; run only in the dedicated Hysteria2 interop job"]
async fn hysteria2_quic_tcp_udp_and_salamander_interoperate() {
    let network = DockerNetwork::start("hysteria2", false).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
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

    let plain = start_hysteria_service(&network, "hysteria2-plain", false, &fixture);
    let salamander = start_hysteria_service(&network, "hysteria2-salamander", true, &fixture);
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
        assert_udp_round_trip(spike.socks_port, udp_echo.port, variant.label()).await;
    }
    drop(udp_echo);

    let plain_log = std::fs::read_to_string(plain.stop().unwrap()).unwrap();
    assert!(
        plain_log.contains("tobyxdd/hysteria:v2.11.0@sha256:"),
        "{plain_log}"
    );
    let salamander_log = std::fs::read_to_string(salamander.stop().unwrap()).unwrap();
    assert!(
        salamander_log.contains("tobyxdd/hysteria:v2.11.0@sha256:"),
        "{salamander_log}"
    );
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert!(origin_log.contains("GET / HTTP/1.1"), "{origin_log}");
    network.stop().unwrap();
}

fn start_hysteria_service(
    network: &DockerNetwork,
    name: &str,
    salamander: bool,
    fixture: &impl Fn(&str) -> PathBuf,
) -> DockerService {
    let config = if salamander {
        fixture("hysteria2-salamander.yaml")
    } else {
        fixture("hysteria2.yaml")
    };
    DockerService::start(
        DockerServiceSpec::new(name, interop::reference_image("hysteria").unwrap())
            .network(network)
            .network_alias(HYSTERIA_HOST)
            .extra_host(HOST_ECHO_NAME, "host-gateway")
            .publish(PublishedPort::udp(HYSTERIA_PORT))
            .mount_read_only(config, "/etc/hysteria/config.yaml")
            .mount_read_only(fixture("hy2-server.crt"), "/etc/hysteria/server.crt")
            .mount_read_only(fixture("hy2-server.key"), "/etc/hysteria/server.key")
            .command(["server", "-c", "/etc/hysteria/config.yaml"]),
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

fn write_profile(server_port: u16, variant: Variant) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-interop-hysteria2-{}-{}.conf",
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
             Reference = hysteria2, 127.0.0.1, {server_port}, password={PASSWORD}, \
             download-bandwidth=100, sni={HYSTERIA_HOST}, skip-cert-verify=true{}\n\
             [Rule]\n\
             FINAL,Reference\n",
            variant.profile_options()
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

async fn assert_udp_round_trip(spike_port: u16, echo_port: u16, case: &str) {
    let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, spike_port))
        .await
        .unwrap();
    control.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting = [0u8; 2];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [0x05, 0x00], "{case}: SOCKS5 greeting");

    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client_port = client.local_addr().unwrap().port();
    let mut associate = vec![0x05, 0x03, 0x00, 0x01, 127, 0, 0, 1];
    associate.extend_from_slice(&client_port.to_be_bytes());
    control.write_all(&associate).await.unwrap();
    let relay_port = read_socks5_reply_port(&mut control, case).await;

    let payload = format!("spike-udp-{case}").into_bytes();
    let mut packet = vec![0x00, 0x00, 0x00, 0x03, HOST_ECHO_NAME.len() as u8];
    packet.extend_from_slice(HOST_ECHO_NAME.as_bytes());
    packet.extend_from_slice(&echo_port.to_be_bytes());
    packet.extend_from_slice(&payload);
    client
        .send_to(&packet, (Ipv4Addr::LOCALHOST, relay_port))
        .await
        .unwrap();

    let mut response = vec![0u8; 65_535];
    let len = tokio::time::timeout(Duration::from_secs(10), client.recv(&mut response))
        .await
        .unwrap_or_else(|_| panic!("{case}: UDP response timed out"))
        .unwrap();
    response.truncate(len);
    assert_eq!(
        socks5_udp_payload(&response),
        payload,
        "{case}: UDP payload"
    );
}

async fn read_socks5_reply_port(control: &mut TcpStream, case: &str) -> u16 {
    let mut head = [0u8; 4];
    control.read_exact(&mut head).await.unwrap();
    assert_eq!(head[..3], [0x05, 0x00, 0x00], "{case}: UDP ASSOCIATE");
    match head[3] {
        0x01 => {
            let mut address_and_port = [0u8; 6];
            control.read_exact(&mut address_and_port).await.unwrap();
            u16::from_be_bytes([address_and_port[4], address_and_port[5]])
        }
        0x04 => {
            let mut address_and_port = [0u8; 18];
            control.read_exact(&mut address_and_port).await.unwrap();
            u16::from_be_bytes([address_and_port[16], address_and_port[17]])
        }
        atyp => panic!("{case}: unexpected UDP ASSOCIATE address type {atyp}"),
    }
}

fn socks5_udp_payload(packet: &[u8]) -> Vec<u8> {
    assert!(packet.len() >= 4 && packet[..3] == [0x00, 0x00, 0x00]);
    let address_len = match packet[3] {
        0x01 => 4,
        0x03 => 1 + packet.get(4).copied().unwrap_or_default() as usize,
        0x04 => 16,
        atyp => panic!("unexpected SOCKS5 UDP address type {atyp}"),
    };
    let payload_offset = 4 + address_len + 2;
    assert!(packet.len() >= payload_offset);
    packet[payload_offset..].to_vec()
}
