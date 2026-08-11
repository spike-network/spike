#![cfg(all(
    feature = "interop-tailscale",
    target_os = "linux",
    target_arch = "x86_64"
))]

#[path = "support/interop.rs"]
mod interop;

use anyhow::{Context, Result, ensure};
use interop::{DockerNetwork, DockerService, DockerServiceSpec, PublishedPort};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const HEADSCALE_PORT: u16 = 8080;
const TCP_ECHO_PORT: u16 = 18_080;
const UDP_ECHO_PORT: u16 = 18_081;
const PEER_NAME: &str = "reference-peer";
const PEER_MAGIC_DNS: &str = "reference-peer.tailnet.example.test";

struct TestFiles {
    root: PathBuf,
    headscale_state: PathBuf,
    peer_state: PathBuf,
    spike_state: PathBuf,
    spike_runtime: PathBuf,
    binaries: PathBuf,
    spike_log: PathBuf,
}

impl TestFiles {
    fn new() -> Self {
        let shared_temp = std::env::var_os("SPIKE_INTEROP_SHARED_TMP")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let root = shared_temp.join(format!(
            "spike-interop-tailscale-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let headscale_state = root.join("headscale");
        let peer_state = root.join("peer");
        let spike_state = root.join("spike-state");
        let spike_runtime = root.join("spike-run");
        let binaries = root.join("bin");
        let log_directory = std::env::var_os("SPIKE_INTEROP_LOG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                Path::new(env!("CARGO_MANIFEST_DIR")).join("target/interop-logs/tailscale")
            });
        for directory in [
            &headscale_state,
            &peer_state,
            &spike_state,
            &spike_runtime,
            &binaries,
        ] {
            std::fs::create_dir_all(directory).unwrap();
        }
        std::fs::create_dir_all(&log_directory).unwrap();
        let spike_log = log_directory.join("spike-runtime.log");
        std::fs::File::create(&spike_log).unwrap();
        Self {
            root,
            headscale_state,
            peer_state,
            spike_state,
            spike_runtime,
            binaries,
            spike_log,
        }
    }

    fn profile(&self, name: &str, auth_key: &str, control_port: u16) -> PathBuf {
        let profile = self.root.join(format!("{name}.conf"));
        std::fs::write(
            &profile,
            format!(
                "[Proxy]\n\
                 Reference = tailscale, section-name=reference\n\
                 \n\
                 [Tailscale reference]\n\
                 auth-key = {auth_key}\n\
                 control-url = http://127.0.0.1:{control_port}\n\
                 hostname = spike-reference\n\
                 auto-add-magic-dns-rule = false\n\
                 mtu = 1280\n\
                 \n\
                 [Rule]\n\
                 FINAL,Reference\n"
            ),
        )
        .unwrap();
        profile
    }
}

impl Drop for TestFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

struct ExtractedBinaries {
    tailscale: PathBuf,
    tailscaled: PathBuf,
}

impl ExtractedBinaries {
    fn extract(image: &interop::ReferenceImage, directory: &Path) -> Result<Self> {
        let name = format!(
            "spike-interop-tailscale-bin-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let create = docker_output([
            "create",
            "--name",
            name.as_str(),
            "--platform",
            image.platform.as_str(),
            image.reference.as_str(),
        ])?;
        ensure_success("docker create Tailscale binary source", &create)?;
        let tailscale = directory.join("tailscale");
        let tailscaled = directory.join("tailscaled");
        let result = (|| -> Result<()> {
            let copy = docker_output([
                "cp",
                &format!("{name}:/usr/local/bin/tailscale"),
                tailscale
                    .to_str()
                    .context("non-UTF-8 Tailscale binary path")?,
            ])?;
            ensure_success("docker cp tailscale", &copy)?;
            let copy = docker_output([
                "cp",
                &format!("{name}:/usr/local/bin/tailscaled"),
                tailscaled
                    .to_str()
                    .context("non-UTF-8 tailscaled binary path")?,
            ])?;
            ensure_success("docker cp tailscaled", &copy)
        })();
        let remove = docker_output(["rm", "--force", name.as_str()]);
        result?;
        ensure_success("docker rm Tailscale binary source", &remove?)?;
        Ok(Self {
            tailscale,
            tailscaled,
        })
    }
}

struct SpikeProcess {
    child: Child,
    http_port: u16,
    socks_port: u16,
}

impl SpikeProcess {
    async fn start(profile: &Path, files: &TestFiles, binaries: &ExtractedBinaries) -> Self {
        let http_port = reserve_tcp_port();
        let mut socks_port = reserve_tcp_port();
        while socks_port == http_port {
            socks_port = reserve_tcp_port();
        }
        let stdout_log = std::fs::OpenOptions::new()
            .append(true)
            .open(&files.spike_log)
            .unwrap();
        let stderr_log = stdout_log.try_clone().unwrap();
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
                "--state-dir",
                files.spike_state.to_str().unwrap(),
                "--runtime-dir",
                files.spike_runtime.to_str().unwrap(),
                "--no-profile-watch",
            ])
            .env("SPIKE_TAILSCALE", &binaries.tailscale)
            .env("SPIKE_TAILSCALED", &binaries.tailscaled)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_log))
            .stderr(Stdio::from(stderr_log))
            .spawn()
            .unwrap();
        let mut process = Self {
            child,
            http_port,
            socks_port,
        };
        process.wait_until_ready().await;
        process
    }

    async fn wait_until_ready(&mut self) {
        for address in [
            SocketAddr::from((Ipv4Addr::LOCALHOST, self.http_port)),
            SocketAddr::from((Ipv4Addr::LOCALHOST, self.socks_port)),
        ] {
            for _ in 0..240 {
                if TcpStream::connect(address).await.is_ok() {
                    break;
                }
                if let Some(status) = self.child.try_wait().unwrap() {
                    panic!("Spike exited before Tailscale interop startup: {status}");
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
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker NET_ADMIN and official Tailscale binaries; run in the dedicated Tailscale interop job"]
async fn tailscale_tcp_udp_magic_dns_auth_and_restart_interoperate() {
    let files = TestFiles::new();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let network = DockerNetwork::start("tailscale", false).unwrap();
    let headscale = DockerService::start(
        DockerServiceSpec::new("headscale", interop::reference_image("headscale").unwrap())
            .network(&network)
            .network_alias("headscale")
            .publish(PublishedPort::tcp(HEADSCALE_PORT))
            .mount_read_only(
                root.join("testdata/interop/headscale-tailscale.yaml"),
                "/etc/headscale/config.yaml",
            )
            .mount_read_only(
                root.join("testdata/interop/derp-tailscale.yaml"),
                "/etc/headscale/derp-tailscale.yaml",
            )
            .mount_read_write(&files.headscale_state, "/var/lib/headscale")
            .command(["serve"]),
    )
    .unwrap();
    let control_port = headscale
        .wait_for_tcp(HEADSCALE_PORT, Duration::from_secs(30))
        .unwrap()
        .port();
    let user_id = create_headscale_user(&headscale).unwrap();
    let peer_key = create_auth_key(&headscale, user_id).unwrap();
    let spike_key = create_auth_key(&headscale, user_id).unwrap();

    let tailscale_image = interop::reference_image("tailscale").unwrap();
    let peer = DockerService::start(
        DockerServiceSpec::new("tailscale-peer", tailscale_image.clone())
            .network(&network)
            .network_alias(PEER_NAME)
            .environment("TS_AUTHKEY", peer_key)
            .environment("TS_STATE_DIR", "/var/lib/tailscale")
            .environment("TS_USERSPACE", "false")
            .environment(
                "TS_EXTRA_ARGS",
                format!(
                    "--login-server=http://headscale:{HEADSCALE_PORT} --hostname={PEER_NAME} --accept-routes=true"
                ),
            )
            .mount_read_write(&files.peer_state, "/var/lib/tailscale")
            .capability("NET_ADMIN")
            .device("/dev/net/tun"),
    )
    .unwrap();
    let peer_ip = wait_for_peer(&peer).unwrap();
    start_echo_servers(&peer).unwrap();
    let binaries = ExtractedBinaries::extract(&tailscale_image, &files.binaries).unwrap();

    let profile = files.profile("reference", &spike_key, control_port);
    let spike = SpikeProcess::start(&profile, &files, &binaries).await;
    assert_tcp_round_trip(spike.http_port, &peer_ip, "tailnet IPv4").await;
    assert_tcp_round_trip(spike.http_port, PEER_MAGIC_DNS, "MagicDNS").await;
    assert_udp_round_trip(spike.socks_port, &peer_ip).await;
    drop(spike);

    let restarted = SpikeProcess::start(&profile, &files, &binaries).await;
    assert_tcp_round_trip(restarted.http_port, &peer_ip, "persistent identity restart").await;
    drop(restarted);

    let invalid_profile = files.profile("invalid", "mock-invalid-auth-key", control_port);
    let invalid = SpikeProcess::start(&invalid_profile, &files, &binaries).await;
    assert_proxy_failure(invalid.http_port, &peer_ip).await;
    drop(invalid);

    let peer_log = std::fs::read_to_string(peer.stop().unwrap()).unwrap();
    assert!(peer_log.contains("tailscale:v1.98.8@sha256:"), "{peer_log}");
    let headscale_log = std::fs::read_to_string(headscale.stop().unwrap()).unwrap();
    assert!(
        headscale_log.contains("headscale:0.28.0@sha256:"),
        "{headscale_log}"
    );
    network.stop().unwrap();
}

fn create_headscale_user(headscale: &DockerService) -> Result<u64> {
    let output = docker_output([
        "exec",
        headscale.container_id(),
        "headscale",
        "--output",
        "json",
        "users",
        "create",
        "mock-user",
    ])?;
    ensure_success("create Headscale user", &output)?;
    let value: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    value
        .get("id")
        .or_else(|| value.get("ID"))
        .and_then(serde_json::Value::as_u64)
        .context("Headscale user response has no numeric id")
}

fn create_auth_key(headscale: &DockerService, user_id: u64) -> Result<String> {
    let user = user_id.to_string();
    let output = docker_output([
        "exec",
        headscale.container_id(),
        "headscale",
        "--output",
        "json",
        "preauthkeys",
        "create",
        "--user",
        user.as_str(),
        "--reusable",
        "--expiration",
        "1h",
    ])?;
    ensure_success("create Headscale preauth key", &output)?;
    let value: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    value
        .get("key")
        .or_else(|| value.get("Key"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
        .context("Headscale preauth response has no key")
}

fn wait_for_peer(peer: &DockerService) -> Result<String> {
    for _ in 0..240 {
        let output = docker_output(["exec", peer.container_id(), "tailscale", "status", "--json"])?;
        if output.status.success()
            && let Ok(value) = serde_json::from_slice::<serde_json::Value>(&output.stdout)
            && value
                .get("BackendState")
                .and_then(serde_json::Value::as_str)
                == Some("Running")
            && let Some(address) = value
                .get("TailscaleIPs")
                .and_then(serde_json::Value::as_array)
                .and_then(|addresses| addresses.first())
                .and_then(serde_json::Value::as_str)
        {
            return Ok(address.to_string());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    anyhow::bail!("official Tailscale peer did not become ready")
}

fn start_echo_servers(peer: &DockerService) -> Result<()> {
    for command in [
        format!("nc -l -k -p {TCP_ECHO_PORT} -e cat"),
        format!("nc -u -l -k -p {UDP_ECHO_PORT} -e cat"),
    ] {
        let output = docker_output([
            "exec",
            "--detach",
            peer.container_id(),
            "/bin/sh",
            "-c",
            command.as_str(),
        ])?;
        ensure_success("start Tailscale peer echo server", &output)?;
    }
    Ok(())
}

async fn assert_tcp_round_trip(spike_port: u16, target: &str, case: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    loop {
        match tcp_round_trip(spike_port, target, case).await {
            Ok(()) => return,
            Err(error) if tokio::time::Instant::now() < deadline => {
                eprintln!("{case} is not ready yet: {error:#}");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            Err(error) => panic!("{case}: {error:#}"),
        }
    }
}

async fn tcp_round_trip(spike_port: u16, target: &str, case: &str) -> Result<()> {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, spike_port))
        .await
        .context("connect Spike HTTP listener")?;
    stream
        .write_all(
            format!(
                "CONNECT {target}:{TCP_ECHO_PORT} HTTP/1.1\r\nHost: {target}:{TCP_ECHO_PORT}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .context("write HTTP CONNECT request")?;
    let head = read_http_head(&mut stream).await;
    ensure!(
        head.starts_with(b"HTTP/1.1 200") || head.starts_with(b"HTTP/1.0 200"),
        "{case}: {}",
        String::from_utf8_lossy(&head)
    );
    let payload = format!("tailscale-{case}-round-trip");
    stream
        .write_all(payload.as_bytes())
        .await
        .context("write TCP echo payload")?;
    let mut response = vec![0_u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut response))
        .await
        .context("TCP echo response timed out")??;
    ensure!(
        response == payload.as_bytes(),
        "{case}: echo payload mismatch"
    );
    Ok(())
}

async fn assert_proxy_failure(spike_port: u16, target: &str) {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, spike_port))
        .await
        .unwrap();
    stream
        .write_all(
            format!(
                "CONNECT {target}:{TCP_ECHO_PORT} HTTP/1.1\r\nHost: {target}:{TCP_ECHO_PORT}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let head = tokio::time::timeout(Duration::from_secs(25), read_http_head(&mut stream))
        .await
        .unwrap();
    assert!(
        head.starts_with(b"HTTP/1.1 502") || head.starts_with(b"HTTP/1.0 502"),
        "{}",
        String::from_utf8_lossy(&head)
    );
}

async fn assert_udp_round_trip(socks_port: u16, target: &str) {
    let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))
        .await
        .unwrap();
    control.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting = [0_u8; 2];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [0x05, 0x00]);
    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let relay_port = read_socks5_reply_port(&mut control).await;
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let payload = b"tailscale-udp-round-trip";
    let mut packet = vec![0, 0, 0, 0x01];
    packet.extend_from_slice(&target.parse::<Ipv4Addr>().unwrap().octets());
    packet.extend_from_slice(&UDP_ECHO_PORT.to_be_bytes());
    packet.extend_from_slice(payload);
    socket
        .send_to(&packet, (Ipv4Addr::LOCALHOST, relay_port))
        .await
        .unwrap();
    let mut response = [0_u8; 512];
    let (length, _) =
        tokio::time::timeout(Duration::from_secs(10), socket.recv_from(&mut response))
            .await
            .unwrap()
            .unwrap();
    assert!(length >= payload.len());
    assert_eq!(&response[length - payload.len()..length], payload);
    drop(control);
}

async fn read_socks5_reply_port(control: &mut TcpStream) -> u16 {
    let mut header = [0_u8; 4];
    control.read_exact(&mut header).await.unwrap();
    assert_eq!(&header[..2], &[0x05, 0x00]);
    match header[3] {
        0x01 => {
            let mut address = [0_u8; 4];
            control.read_exact(&mut address).await.unwrap();
        }
        0x04 => {
            let mut address = [0_u8; 16];
            control.read_exact(&mut address).await.unwrap();
        }
        0x03 => {
            let length = control.read_u8().await.unwrap();
            let mut address = vec![0_u8; usize::from(length)];
            control.read_exact(&mut address).await.unwrap();
        }
        value => panic!("unexpected SOCKS5 address type {value}"),
    }
    control.read_u16().await.unwrap()
}

async fn read_http_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
        assert!(head.len() < 16 * 1024);
    }
    head
}

fn docker_output<I, S>(arguments: I) -> Result<Output>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    Command::new("docker")
        .args(arguments)
        .output()
        .context("execute Docker CLI")
}

fn ensure_success(operation: &str, output: &Output) -> Result<()> {
    ensure!(
        output.status.success(),
        "{operation} failed with {}: {}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

fn reserve_tcp_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
