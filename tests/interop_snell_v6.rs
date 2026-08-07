#![cfg(feature = "interop-snell")]

//! Snell v6 interop against the official snell-server v6.0.0rc binary
//! (https://dl.nssurge.com, SHA-256 pinned, running in a Debian container).
//! Covers the three transport modes: default (shaped), unshaped, unsafe-raw.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PASSWORD: &str = "interop-password";
const SERVER_VERSION: &str = "v6.0.0rc";
const SERVER_BIN_SHA256: &str = "02fa15ac1e18cde6a3e072eeb5d15328c7fd759dbefb1e77e33891a71a1202ae";
const SERVER_PORT_BASE: u16 = 8392; // v4/v5 tests use 8388-8391
const DOWNLOAD_URL: &str = "https://dl.nssurge.com/snell/snell-server-v6.0.0rc-linux-amd64.zip";

const ECHO_HOST: &str = "127.0.0.1";

/// Fetch (and cache) the pinned snell-server binary.
fn snell_server_bin() -> PathBuf {
    let cache = std::env::temp_dir().join(format!("spike-snell-{SERVER_VERSION}"));
    let bin = cache.join("snell-server");
    if bin.exists() {
        return bin;
    }
    std::fs::create_dir_all(&cache).unwrap();
    let zip_path = cache.join("snell-server.zip");
    let status = Command::new("curl")
        .args(["-sSL", "-o"])
        .arg(&zip_path)
        .arg(DOWNLOAD_URL)
        .status()
        .expect("curl download snell-server");
    assert!(status.success(), "download failed");
    let extracted = cache.join("extracted");
    std::fs::create_dir_all(&extracted).unwrap();
    let status = Command::new("unzip")
        .args(["-o", "-q"])
        .arg(&zip_path)
        .arg("-d")
        .arg(&extracted)
        .status()
        .expect("unzip snell-server");
    assert!(status.success(), "unzip failed");
    let extracted_bin = extracted.join("snell-server");
    std::fs::rename(&extracted_bin, &bin).unwrap();
    let digest = sha256_of(&bin);
    assert_eq!(
        digest, SERVER_BIN_SHA256,
        "snell-server binary digest mismatch"
    );
    std::fs::remove_file(&zip_path).ok();
    std::fs::remove_dir_all(&extracted).ok();
    bin
}

fn sha256_of(path: &Path) -> String {
    use std::io::Read;
    let mut file = std::fs::File::open(path).unwrap();
    let mut data = Vec::new();
    file.read_to_end(&mut data).unwrap();
    let digest = {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(&data);
        hasher.finalize()
    };
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

struct SnellServer {
    container: String,
    conf: PathBuf,
}

impl SnellServer {
    fn start(mode: &str, port: u16) -> Self {
        let bin = snell_server_bin();
        let conf =
            std::env::temp_dir().join(format!("spike-snell-v6-{}-{mode}.conf", std::process::id()));
        std::fs::write(
            &conf,
            format!("[snell-server]\nlisten = 0.0.0.0:{port}\npsk = {PASSWORD}\nmode = {mode}\n"),
        )
        .unwrap();
        let name = format!(
            "spike-snell-v6-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let bin_host = bin.to_str().unwrap();
        let conf_host = conf.to_str().unwrap();
        let status = Command::new("docker")
            .args([
                "run",
                "--rm",
                "-d",
                "--platform",
                "linux/amd64",
                "--network",
                "host",
                "--name",
                &name,
                "-v",
                &format!("{bin_host}:/snell/snell-server:ro"),
                "-v",
                &format!("{conf_host}:/conf/snell.conf:ro"),
                "docker.io/library/debian:bookworm-slim",
                "/snell/snell-server",
                "-l",
                "info",
                "-c",
                "/conf/snell.conf",
            ])
            .status()
            .expect("docker run snell-server");
        assert!(status.success(), "docker run snell-server failed");
        // Keep the conf file alive: the container reads its bind-mounted
        // config at startup, and deleting the host inode makes it vanish.
        Self {
            container: name,
            conf,
        }
    }

    async fn wait_ready(&self, port: u16) {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let start = std::time::Instant::now();
        loop {
            if TcpStream::connect(address).await.is_ok() {
                return;
            }
            if start.elapsed() > Duration::from_secs(30) {
                panic!(
                    "snell-server on {address} not ready after {:?}",
                    start.elapsed()
                );
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

impl Drop for SnellServer {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.container])
            .status();
        let _ = std::fs::remove_file(&self.conf);
    }
}

struct SpikeProcess {
    child: Child,
    profile: PathBuf,
    http_port: u16,
    socks_port: u16,
}

impl SpikeProcess {
    async fn start(server_port: u16, mode: &str, reuse: bool) -> Self {
        let http_port = reserve_tcp_port();
        let socks_port = reserve_tcp_port();
        let profile =
            std::env::temp_dir().join(format!("spike-snell-v6-{}-{mode}.conf", std::process::id()));
        let reuse_param = if reuse { ", reuse=true" } else { "" };
        std::fs::write(
            &profile,
            format!(
                "[General]\nloglevel = debug\n\
                 [Proxy]\nV6 = snell, 127.0.0.1, {server_port}, psk={PASSWORD}, version=6, mode={mode}{reuse_param}\n\
                 [Rule]\nFINAL,V6\n"
            ),
        )
        .unwrap();
        let tag = "plain";
        let log_path = std::env::temp_dir().join(format!(
            "spike-snell-v6-{}-{mode}-{tag}.stderr.log",
            std::process::id()
        ));
        let child = Command::new(env!("CARGO_BIN_EXE_spike"))
            .args([
                "run",
                "--file",
                profile.to_str().unwrap(),
                "--no-profile-watch",
                "--listen",
                "127.0.0.1",
                "--http-port",
                &http_port.to_string(),
                "--socks-port",
                &socks_port.to_string(),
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
            socks_port,
        };
        process.wait_until_ready().await;
        process
    }

    async fn wait_until_ready(&mut self) {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, self.http_port));
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            if TcpStream::connect(address).await.is_ok() {
                return;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("Spike exited before listener startup: {status}");
            }
            assert!(
                std::time::Instant::now() < deadline,
                "Spike listener on {address} not ready"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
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

fn reserve_tcp_port() -> u16 {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.local_addr().unwrap().port()
}

/// Run one echo round through spike -> snell v6 -> echo server.
async fn echo_round_trip(spike_http_port: u16, echo_port: u16) {
    let mut stream = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, spike_http_port)))
        .await
        .unwrap();
    // HTTP CONNECT through spike's HTTP proxy port.
    tokio::time::timeout(
        Duration::from_secs(5),
        stream.write_all(
            format!(
                "CONNECT {ECHO_HOST}:{echo_port} HTTP/1.1\r\nHost: {ECHO_HOST}:{echo_port}\r\n\r\n"
            )
            .as_bytes(),
        ),
    )
    .await
    .expect("CONNECT write timeout")
    .unwrap();
    let mut response = [0u8; 1024];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut response))
        .await
        .expect("CONNECT read timeout")
        .unwrap();
    assert!(
        response[..n].starts_with(b"HTTP/1.1 200"),
        "CONNECT failed: {:?}",
        &response[..n.min(64)]
    );

    let payload: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
    tokio::time::timeout(Duration::from_secs(5), stream.write_all(&payload))
        .await
        .expect("echo write timeout")
        .unwrap();
    let mut received = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut received))
        .await
        .expect("echo read timeout")
        .unwrap();
    assert_eq!(received, payload, "echo mismatch");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker + network; run only in the dedicated Snell interop job"]
async fn snell_v6_three_modes_interoperate() {
    // Local echo server on the docker network alias used by CONNECT.
    let echo = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        loop {
            let (mut socket, _) = echo.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                loop {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if socket.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    for mode in ["default", "unshaped", "unsafe-raw"] {
        let port = SERVER_PORT_BASE
            + match mode {
                "default" => 0,
                "unshaped" => 1,
                _ => 2,
            };
        let server = SnellServer::start(mode, port);
        server.wait_ready(port).await;
        let spike = SpikeProcess::start(port, mode, false).await;
        echo_round_trip(spike.http_port, echo_port).await;
        udp_round_trip(spike.socks_port).await;
        // reuse=true: two sequential TCP echoes share one session.
        let spike_reuse = SpikeProcess::start(port, mode, true).await;
        echo_round_trip(spike_reuse.http_port, echo_port).await;
        echo_round_trip(spike_reuse.http_port, echo_port).await;
    }

    echo_task.abort();
}

/// UDP datagram echo through spike's SOCKS5 UDP relay into snell v6.
async fn udp_round_trip(socks_port: u16) {
    use tokio::net::UdpSocket;

    // Local datagram echo.
    let echo = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (n, src) = match echo.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => break,
            };
            if echo.send_to(&buf[..n], src).await.is_err() {
                break;
            }
        }
    });

    // SOCKS5 handshake + UDP ASSOCIATE on spike's socks port.
    let mut tcp = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port)))
        .await
        .unwrap();
    tcp.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut auth = [0u8; 2];
    tcp.read_exact(&mut auth).await.unwrap();
    assert_eq!(&auth, &[0x05, 0x00], "socks5 no-auth");
    // ASSOCIATE with 0.0.0.0:0 (let the proxy pick a UDP port).
    tcp.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0u8; 10];
    tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], 0x05, "socks5 reply version");
    assert_eq!(reply[1], 0x00, "socks5 associate granted");
    let udp_port = u16::from_be_bytes([reply[8], reply[9]]);
    assert!(udp_port > 0, "socks5 udp port assigned");

    // Datagram over the UDP relay socket.
    let udp = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    // Relay expects datagrams addressed to the SOCKS5 session peer; we send to
    // the echo target through the relay: 0,0,0, atyp(1), addr, port, payload.
    let mut packet = vec![0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1];
    packet.extend_from_slice(&echo_port.to_be_bytes());
    let payload: Vec<u8> = (0..1200).map(|i| (i % 251) as u8).collect();
    packet.extend_from_slice(&payload);
    udp.send_to(&packet, SocketAddr::from((Ipv4Addr::LOCALHOST, udp_port)))
        .await
        .unwrap();
    let mut buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
        .await
        .expect("udp echo timeout")
        .unwrap();
    // Response envelope: 0,0,0, atyp, addr, port, data (addr family aware).
    assert!(n >= 8, "short udp reply: {n}");
    assert_eq!(&buf[..3], &[0, 0, 0], "socks5 udp reply fragment");
    let atyp = buf[3];
    let addr_len = match atyp {
        0x01 => 4,
        0x04 => 16,
        other => panic!("unexpected atyp {other}"),
    };
    let header = 4 + addr_len + 2;
    assert!(n >= header, "short udp reply after header: {n}");
    let data = &buf[header..n];
    assert_eq!(data, payload.as_slice(), "udp echo mismatch");

    echo_task.abort();
}
