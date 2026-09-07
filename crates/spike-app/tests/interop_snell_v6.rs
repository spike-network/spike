#![cfg(feature = "interop-snell")]

//! Snell v6 interop against the official snell-server v6.0.0rc binary
//! (https://dl.nssurge.com, SHA-256 pinned, running in a Debian container).
//! Covers the three transport modes: default (shaped), unshaped, unsafe-raw.

#[path = "support/interop.rs"]
mod interop;

use interop::{DockerNetwork, DockerService, DockerServiceSpec, PublishedPort};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const PASSWORD: &str = "interop-password";
const SERVER_VERSION: &str = "v6.0.0rc";
const SERVER_BIN_SHA256: &str = "02fa15ac1e18cde6a3e072eeb5d15328c7fd759dbefb1e77e33891a71a1202ae";
const SERVER_PORT: u16 = 8392; // v4/v5 tests use 8388-8391
const SERVER_UDP_PORT: u16 = 8393;
const SERVER_HOST: &str = "snell-v6.test";
const HTTP_RELAY_PORT: u16 = 8080;
const DOWNLOAD_URL: &str = "https://dl.nssurge.com/snell/snell-server-v6.0.0rc-linux-amd64.zip";

const ECHO_HOST: &str = "host.test";
const ECHO_PORT: u16 = 7777;

/// Fetch (and cache) the pinned snell-server binary.
fn snell_server_bin() -> PathBuf {
    let cache = std::env::temp_dir().join(format!("spike-snell-{SERVER_VERSION}"));
    let bin = cache.join("snell-server");
    if bin.exists() {
        assert_eq!(
            sha256_of(&bin),
            SERVER_BIN_SHA256,
            "cached snell-server binary digest mismatch"
        );
        return bin;
    }
    std::fs::create_dir_all(&cache).unwrap();
    let zip_path = cache.join("snell-server.zip");
    let status = Command::new("curl")
        .args(["--fail", "--show-error", "--silent", "--location", "-o"])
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
    let digest = sha256_of(&extracted_bin);
    assert_eq!(
        digest, SERVER_BIN_SHA256,
        "snell-server binary digest mismatch"
    );
    std::fs::rename(&extracted_bin, &bin).unwrap();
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
    service: Option<DockerService>,
    conf: PathBuf,
    listen_port: u16,
}

impl SnellServer {
    fn start(network: &DockerNetwork, mode: &str) -> Self {
        Self::start_on(network, mode, SERVER_PORT, SERVER_HOST)
    }

    fn start_fixed(network: &DockerNetwork, mode: &str, host_port: u16) -> Self {
        Self::start_on_host(network, mode, SERVER_PORT, SERVER_HOST, Some(host_port))
    }

    fn start_on(network: &DockerNetwork, mode: &str, port: u16, alias: &str) -> Self {
        Self::start_on_host(network, mode, port, alias, None)
    }

    fn start_on_host(
        network: &DockerNetwork,
        mode: &str,
        port: u16,
        alias: &str,
        host_port: Option<u16>,
    ) -> Self {
        let bin = snell_server_bin();
        let conf = std::env::temp_dir().join(format!(
            "spike-snell-v6-{}-{mode}-{port}-{}.conf",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(
            &conf,
            format!("[snell-server]\nlisten = 0.0.0.0:{port}\npsk = {PASSWORD}\nmode = {mode}\n"),
        )
        .unwrap();
        let spec = DockerServiceSpec::new(
            format!("snell-v6-{mode}-{port}"),
            interop::reference_image("debian-snell-runtime").unwrap(),
        )
        .network(network)
        .network_alias(alias);
        let spec = if let Some(host_port) = host_port {
            spec.publish_host(
                PublishedPort::tcp(port),
                Ipv4Addr::LOCALHOST.to_string(),
                host_port,
            )
        } else {
            spec.publish(PublishedPort::tcp(port))
        };
        let service = DockerService::start(
            spec.mount_read_only(&bin, "/snell/snell-server")
                .mount_read_only(&conf, "/conf/snell.conf")
                .command([
                    "/snell/snell-server",
                    "-l",
                    "info",
                    "-c",
                    "/conf/snell.conf",
                ]),
        )
        .unwrap();
        service.wait_for_tcp(port, Duration::from_secs(30)).unwrap();
        Self {
            service: Some(service),
            conf,
            listen_port: port,
        }
    }

    fn host_port(&self) -> u16 {
        self.service
            .as_ref()
            .unwrap()
            .host_port(PublishedPort::tcp(self.listen_port))
            .unwrap()
    }

    fn restart(&mut self) {
        let container_id = self.service.as_ref().unwrap().container_id().to_string();
        let output = Command::new("docker")
            .args(["restart", &container_id])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "docker restart failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        self.service.as_mut().unwrap().refresh_host_ports().unwrap();
        self.service
            .as_ref()
            .unwrap()
            .wait_for_tcp(self.listen_port, Duration::from_secs(30))
            .unwrap();
    }
}

impl Drop for SnellServer {
    fn drop(&mut self) {
        drop(self.service.take());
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
        Self::start_with_endpoint("127.0.0.1", server_port, mode, reuse, None, None).await
    }

    async fn start_with_udp_port(server_port: u16, udp_port: u16, mode: &str) -> Self {
        Self::start_with_endpoint("127.0.0.1", server_port, mode, false, None, Some(udp_port)).await
    }

    async fn start_chained(http_relay_port: u16, mode: &str, reuse: bool) -> Self {
        Self::start_with_endpoint(
            SERVER_HOST,
            SERVER_PORT,
            mode,
            reuse,
            Some(http_relay_port),
            None,
        )
        .await
    }

    async fn start_with_endpoint(
        server_host: &str,
        server_port: u16,
        mode: &str,
        reuse: bool,
        http_relay_port: Option<u16>,
        udp_port: Option<u16>,
    ) -> Self {
        let http_port = reserve_tcp_port();
        let mut socks_port = reserve_tcp_port();
        while socks_port == http_port {
            socks_port = reserve_tcp_port();
        }
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let profile = std::env::temp_dir().join(format!(
            "spike-snell-v6-{}-{mode}-{nonce}.conf",
            std::process::id()
        ));
        let reuse_param = if reuse { ", reuse=true" } else { "" };
        let udp_param = udp_port
            .map(|port| format!(", udp-port={port}"))
            .unwrap_or_default();
        let (foundation, underlying_param) = match http_relay_port {
            Some(port) => (
                format!("Foundation = http, 127.0.0.1, {port}\n"),
                ", underlying-proxy=Foundation",
            ),
            None => (String::new(), ""),
        };
        std::fs::write(
            &profile,
            format!(
                "[General]\nloglevel = debug\n\
                 [Proxy]\n{foundation}V6 = snell, {server_host}, {server_port}, psk={PASSWORD}, version=6, mode={mode}{reuse_param}{udp_param}{underlying_param}\n\
                 [Rule]\nFINAL,V6\n"
            ),
        )
        .unwrap();
        let tag = if reuse { "reuse" } else { "plain" };
        let log_dir = std::env::var_os("SPIKE_INTEROP_LOG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        std::fs::create_dir_all(&log_dir).unwrap();
        let log_path = log_dir.join(format!(
            "spike-snell-v6-{}-{mode}-{tag}-{nonce}.stdout.log",
            std::process::id()
        ));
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
    let network = DockerNetwork::start("snell-v6", false).unwrap();
    let echo = start_echo_service(&network);
    let relay = DockerService::start(
        DockerServiceSpec::new(
            "snell-v6-http-relay",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::tcp(HTTP_RELAY_PORT))
        .command(["-L", "http://:8080"]),
    )
    .unwrap();
    relay
        .wait_for_tcp(HTTP_RELAY_PORT, Duration::from_secs(30))
        .unwrap();
    let relay_port = relay
        .host_port(PublishedPort::tcp(HTTP_RELAY_PORT))
        .unwrap();

    for mode in ["default", "unshaped", "unsafe-raw"] {
        let server = SnellServer::start(&network, mode);
        let server_port = server.host_port();
        let spike = SpikeProcess::start(server_port, mode, false).await;
        echo_round_trip(spike.http_port, ECHO_PORT).await;
        udp_round_trip(spike.socks_port).await;
        // reuse=true: two sequential TCP echoes share one session.
        let spike_reuse = SpikeProcess::start(server_port, mode, true).await;
        echo_round_trip(spike_reuse.http_port, ECHO_PORT).await;
        echo_round_trip(spike_reuse.http_port, ECHO_PORT).await;

        let spike_chained = SpikeProcess::start_chained(relay_port, mode, true).await;
        echo_round_trip(spike_chained.http_port, ECHO_PORT).await;
        udp_round_trip(spike_chained.socks_port).await;
    }

    let tcp_server = SnellServer::start_on(&network, "default", SERVER_PORT, "snell-v6-tcp.test");
    let udp_server =
        SnellServer::start_on(&network, "default", SERVER_UDP_PORT, "snell-v6-udp.test");
    let split = SpikeProcess::start_with_udp_port(
        tcp_server.host_port(),
        udp_server.host_port(),
        "default",
    )
    .await;
    echo_round_trip(split.http_port, ECHO_PORT).await;
    udp_round_trip(split.socks_port).await;

    let closed = SpikeProcess::start_with_udp_port(tcp_server.host_port(), 9, "default").await;
    echo_round_trip(closed.http_port, ECHO_PORT).await;
    udp_round_trip_fails(closed.socks_port).await;

    drop(closed);
    drop(split);
    drop(udp_server);
    drop(tcp_server);

    let relay_log = std::fs::read_to_string(relay.stop().unwrap()).unwrap();
    assert!(
        relay_log.contains("gogost/gost:3.2.6@sha256:"),
        "{relay_log}"
    );
    drop(echo);
    network.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Docker + network; run only through the opt-in endurance runner"]
async fn snell_v6_endurance() {
    let network = DockerNetwork::start("snell-v6-endurance", false).unwrap();
    let echo = start_echo_service(&network);

    let modes = ["default", "unshaped", "unsafe-raw"];
    let mut cases = Vec::with_capacity(modes.len());
    for mode in modes {
        let server = SnellServer::start_fixed(&network, mode, reserve_tcp_port());
        let server_port = server.host_port();
        let process = SpikeProcess::start(server_port, mode, true).await;
        cases.push((mode, process, server, server_port));
    }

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
    let mut restarts = 0usize;
    let mut iterations = 0usize;
    loop {
        let workload_finished = workload_deadline
            .map(|deadline| tokio::time::Instant::now() >= deadline)
            .unwrap_or(measurement_started && iterations >= configured_iterations);
        if iterations > 0 && workload_finished {
            break;
        }
        for (_, process, _, _) in &cases {
            let mut operations = tokio::task::JoinSet::new();
            for _ in 0..interop::soak_concurrency() {
                let http_port = process.http_port;
                operations.spawn(async move {
                    echo_round_trip(http_port, ECHO_PORT).await;
                });
            }
            let socks_port = process.socks_port;
            operations.spawn(async move {
                udp_round_trip(socks_port).await;
            });
            while let Some(result) = operations.join_next().await {
                result.unwrap();
            }
        }
        iterations += 1;

        let has_more_work = !measurement_started
            || workload_deadline
                .map(|deadline| tokio::time::Instant::now() < deadline)
                .unwrap_or(iterations < configured_iterations);
        if iterations.is_multiple_of(restart_every) && has_more_work {
            for (mode, process, server, server_port) in &mut cases {
                server.restart();
                assert_eq!(
                    server.host_port(),
                    *server_port,
                    "Snell v6 {mode} restart changed the published endpoint"
                );
                echo_round_trip(process.http_port, ECHO_PORT).await;
                udp_round_trip(process.socks_port).await;
            }
            restarts += 1;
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
    assert_eq!(cases.len(), modes.len(), "Snell v6 skipped a mode");
    assert!(
        restarts > 0 || iterations <= restart_every,
        "Snell v6 endurance did not exercise recovery"
    );

    interop::finish_soak_resource_window().await;
    for (_, process, server, _) in cases {
        drop(process);
        drop(server);
    }
    drop(echo);
    network.stop().unwrap();
}

fn start_echo_service(network: &DockerNetwork) -> DockerService {
    let script = interop::manifest_dir().join("testdata/interop/echo_server.py");
    DockerService::start(
        DockerServiceSpec::new(
            "snell-v6-echo",
            interop::reference_image("netshoot").unwrap(),
        )
        .network(network)
        .network_alias(ECHO_HOST)
        .mount_read_only(script, "/fixtures/echo_server.py")
        .command(["python3", "/fixtures/echo_server.py", "7777"]),
    )
    .unwrap()
}

/// UDP datagram echo through spike's SOCKS5 UDP relay into snell v6.
async fn udp_round_trip(socks_port: u16) {
    use tokio::net::UdpSocket;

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
    // Relay expects datagrams addressed to the SOCKS5 session peer; send the
    // Host-reachable domain through the relay: 0,0,0, atyp(3), name, port, payload.
    let mut packet = vec![0x00, 0x00, 0x00, 0x03, ECHO_HOST.len() as u8];
    packet.extend_from_slice(ECHO_HOST.as_bytes());
    packet.extend_from_slice(&ECHO_PORT.to_be_bytes());
    let payload: Vec<u8> = (0..1200).map(|i| (i % 251) as u8).collect();
    packet.extend_from_slice(&payload);
    let response = interop::udp_round_trip_with_loss_retry(
        &udp,
        SocketAddr::from((Ipv4Addr::LOCALHOST, udp_port)),
        &packet,
        "Snell v6 UDP echo",
    )
    .await;
    let n = response.len();
    // Response envelope: 0,0,0, atyp, addr, port, data (addr family aware).
    assert!(n >= 8, "short udp reply: {n}");
    assert_eq!(&response[..3], &[0, 0, 0], "socks5 udp reply fragment");
    let atyp = response[3];
    let addr_len = match atyp {
        0x01 => 4,
        0x04 => 16,
        other => panic!("unexpected atyp {other}"),
    };
    let header = 4 + addr_len + 2;
    assert!(n >= header, "short udp reply after header: {n}");
    let data = &response[header..n];
    assert_eq!(data, payload.as_slice(), "udp echo mismatch");
}

async fn udp_round_trip_fails(socks_port: u16) {
    use tokio::net::UdpSocket;

    let mut tcp = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port)))
        .await
        .unwrap();
    tcp.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut auth = [0u8; 2];
    tcp.read_exact(&mut auth).await.unwrap();
    assert_eq!(&auth, &[0x05, 0x00], "socks5 no-auth");
    tcp.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0u8; 10];
    tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], 0x05, "socks5 reply version");
    assert_eq!(reply[1], 0x00, "socks5 associate granted");
    let udp_port = u16::from_be_bytes([reply[8], reply[9]]);
    let udp = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let mut packet = vec![0x00, 0x00, 0x00, 0x03, ECHO_HOST.len() as u8];
    packet.extend_from_slice(ECHO_HOST.as_bytes());
    packet.extend_from_slice(&ECHO_PORT.to_be_bytes());
    packet.extend_from_slice(b"closed-udp-port");
    udp.send_to(&packet, SocketAddr::from((Ipv4Addr::LOCALHOST, udp_port)))
        .await
        .unwrap();
    let mut buf = [0u8; 4096];
    let timed_out = tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut buf))
        .await
        .is_err();
    assert!(
        timed_out,
        "UDP through a closed Snell udp-port should fail closed"
    );
}
