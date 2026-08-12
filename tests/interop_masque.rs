#![cfg(feature = "interop-masque")]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const REFERENCE_MODULE: &str = "github.com/quic-go/masque-go";
const REFERENCE_VERSION: &str = "v0.4.0";
const REFERENCE_SUM: &str = "h1:7elD7yLRK2+84IUWtrfxqzJVu3o+6wNQzpOpBjlCGcU=";
const TLS_SERVER_NAME: &str = "hysteria.test";

struct ReferenceProxy {
    child: Child,
}

impl ReferenceProxy {
    async fn start(binary: &Path, port: u16) -> Self {
        assert_reference_binary(binary);
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let log_dir = std::env::var_os("SPIKE_INTEROP_LOG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("spike-interop-logs"));
        std::fs::create_dir_all(&log_dir).unwrap();
        let log = std::fs::File::create(log_dir.join(unique_name("masque-reference.log"))).unwrap();
        let authority = format!("127.0.0.1:{port}");
        let template =
            format!("https://{authority}/.well-known/masque/udp/{{target_host}}/{{target_port}}/");
        let child = Command::new(binary)
            .args([
                "-b",
                &authority,
                "-t",
                &template,
                "-c",
                root.join("testdata/interop/hy2-server.crt")
                    .to_str()
                    .unwrap(),
                "-k",
                root.join("testdata/interop/hy2-server.key")
                    .to_str()
                    .unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let mut proxy = Self { child };
        proxy.wait_until_running().await;
        proxy
    }

    async fn wait_until_running(&mut self) {
        for _ in 0..100 {
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("MASQUE reference proxy exited during startup: {status}");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

impl Drop for ReferenceProxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct SpikeProcess {
    child: Child,
    profile: PathBuf,
    socks_port: u16,
}

impl SpikeProcess {
    async fn start(server_port: u16) -> Self {
        let socks_port = reserve_tcp_port();
        let profile = write_profile(server_port);
        let child = Command::new(env!("CARGO_BIN_EXE_spike"))
            .args([
                "run",
                "--file",
                profile.to_str().unwrap(),
                "--listen",
                "127.0.0.1",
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
            socks_port,
        };
        process.wait_until_ready().await;
        process
    }

    async fn wait_until_ready(&mut self) {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, self.socks_port));
        for _ in 0..200 {
            if TcpStream::connect(address).await.is_ok() {
                return;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("Spike exited before listener startup: {status}");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("Spike listener on {address} did not become ready");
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
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let mut buffer = vec![0_u8; 65_535];
            while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
                if socket.send_to(&buffer[..length], peer).await.is_err() {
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
#[ignore = "requires the pinned quic-go MASQUE reference proxy"]
async fn masque_connect_udp_interoperates_with_quic_go() {
    let binary = std::env::var_os("SPIKE_INTEROP_MASQUE_PROXY")
        .map(PathBuf::from)
        .expect("SPIKE_INTEROP_MASQUE_PROXY must point to masque-go v0.4.0 cmd/proxy");
    let proxy_port = reserve_udp_port();
    let _proxy = ReferenceProxy::start(&binary, proxy_port).await;
    let first_echo = UdpEcho::start().await;
    let second_echo = UdpEcho::start().await;
    let spike = SpikeProcess::start(proxy_port).await;
    let association = Socks5UdpAssociation::connect(spike.socks_port).await;

    association
        .round_trip(first_echo.port, b"masque-first-destination")
        .await;
    association
        .round_trip(second_echo.port, b"masque-second-destination")
        .await;
    association
        .round_trip(first_echo.port, b"masque-reused-flow")
        .await;
}

struct Socks5UdpAssociation {
    _control: TcpStream,
    socket: UdpSocket,
    relay_port: u16,
}

impl Socks5UdpAssociation {
    async fn connect(spike_port: u16) -> Self {
        let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, spike_port))
            .await
            .unwrap();
        control.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greeting = [0_u8; 2];
        control.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [0x05, 0x00]);

        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let client_port = socket.local_addr().unwrap().port();
        let mut request = vec![0x05, 0x03, 0x00, 0x01, 127, 0, 0, 1];
        request.extend_from_slice(&client_port.to_be_bytes());
        control.write_all(&request).await.unwrap();
        let relay_port = read_socks5_reply_port(&mut control).await;
        Self {
            _control: control,
            socket,
            relay_port,
        }
    }

    async fn round_trip(&self, destination_port: u16, payload: &[u8]) {
        let mut packet = vec![0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1];
        packet.extend_from_slice(&destination_port.to_be_bytes());
        packet.extend_from_slice(payload);
        self.socket
            .send_to(&packet, (Ipv4Addr::LOCALHOST, self.relay_port))
            .await
            .unwrap();

        let mut response = vec![0_u8; 65_535];
        let length = tokio::time::timeout(Duration::from_secs(10), self.socket.recv(&mut response))
            .await
            .expect("MASQUE UDP response timed out")
            .unwrap();
        response.truncate(length);
        assert_eq!(socks5_udp_payload(&response), payload);
    }
}

async fn read_socks5_reply_port(control: &mut TcpStream) -> u16 {
    let mut head = [0_u8; 4];
    control.read_exact(&mut head).await.unwrap();
    assert_eq!(head[..3], [0x05, 0x00, 0x00]);
    match head[3] {
        0x01 => {
            let mut address_and_port = [0_u8; 6];
            control.read_exact(&mut address_and_port).await.unwrap();
            u16::from_be_bytes([address_and_port[4], address_and_port[5]])
        }
        0x04 => {
            let mut address_and_port = [0_u8; 18];
            control.read_exact(&mut address_and_port).await.unwrap();
            u16::from_be_bytes([address_and_port[16], address_and_port[17]])
        }
        address_type => panic!("unexpected SOCKS5 UDP address type {address_type}"),
    }
}

fn socks5_udp_payload(packet: &[u8]) -> &[u8] {
    assert!(packet.len() >= 4 && packet[..3] == [0x00, 0x00, 0x00]);
    let address_length = match packet[3] {
        0x01 => 4,
        0x03 => 1 + packet.get(4).copied().unwrap_or_default() as usize,
        0x04 => 16,
        address_type => panic!("unexpected SOCKS5 UDP address type {address_type}"),
    };
    let payload_offset = 4 + address_length + 2;
    assert!(packet.len() >= payload_offset);
    &packet[payload_offset..]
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

fn write_profile(server_port: u16) -> PathBuf {
    let path = std::env::temp_dir().join(unique_name("masque.conf"));
    std::fs::write(
        &path,
        format!(
            "[General]\nloglevel = verbose\n[Proxy]\n\
             Reference = masque, 127.0.0.1, {server_port}, sni={TLS_SERVER_NAME}, \
             skip-cert-verify=true\n\
             [Rule]\nFINAL,Reference\n"
        ),
    )
    .unwrap();
    path
}

fn assert_reference_binary(binary: &Path) {
    let output = Command::new("go")
        .args(["version", "-m"])
        .arg(binary)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "go version -m failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let build_info = String::from_utf8_lossy(&output.stdout);
    let expected = format!("mod\t{REFERENCE_MODULE}\t{REFERENCE_VERSION}\t{REFERENCE_SUM}");
    assert!(
        build_info.lines().any(|line| line.trim() == expected),
        "reference binary does not match {REFERENCE_MODULE} {REFERENCE_VERSION}: {build_info}"
    );
}

fn unique_name(suffix: &str) -> String {
    format!(
        "spike-interop-masque-{}-{}-{suffix}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}
