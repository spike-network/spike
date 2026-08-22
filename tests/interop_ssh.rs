#![cfg(feature = "interop-ssh")]

#[path = "support/interop.rs"]
mod interop;

use base64::Engine as _;
use futures_util::future::join_all;
use interop::{DockerNetwork, DockerService, DockerServiceSpec, PublishedPort};
use russh::keys::ssh_key::LineEnding;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

const ORIGIN_HOST: &str = "origin.test";
const SSH_HOST: &str = "ssh.example.test";
const USERNAME: &str = "mock-user";
const PASSWORD: &str = "mock-password";
const WRONG_PASSWORD: &str = "wrong-password";

struct UserKey {
    private_key_base64: String,
    public_key: String,
}

impl UserKey {
    fn generate() -> Self {
        let key =
            russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
                .unwrap();
        let private_key = key.to_openssh(LineEnding::LF).unwrap();
        Self {
            private_key_base64: base64::engine::general_purpose::STANDARD
                .encode(private_key.as_bytes()),
            public_key: key.public_key().to_openssh().unwrap(),
        }
    }
}

struct TcpBridge {
    address: SocketAddr,
    accepted: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl TcpBridge {
    async fn start(target: SocketAddr) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_for_task = Arc::clone(&accepted);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut inbound, _)) = listener.accept().await else {
                    return;
                };
                accepted_for_task.fetch_add(1, Ordering::AcqRel);
                tokio::spawn(async move {
                    let Ok(mut outbound) = TcpStream::connect(target).await else {
                        return;
                    };
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                });
            }
        });
        Self {
            address,
            accepted,
            task,
        }
    }

    fn port(&self) -> u16 {
        self.address.port()
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::Acquire)
    }
}

impl Drop for TcpBridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct SpikeProcess {
    child: Child,
    profile: PathBuf,
    http_port: u16,
}

impl SpikeProcess {
    async fn start(proxy_lines: &str, keystore: Option<&str>) -> Self {
        let http_port = reserve_tcp_port();
        let profile = write_profile(proxy_lines, keystore);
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
                panic!("Spike exited before SSH interop listener startup: {status}");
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
#[ignore = "requires Docker; run only in the dedicated SSH interop job"]
async fn ssh_password_key_pin_reuse_idle_and_underlying_interoperate() {
    let network = DockerNetwork::start("ssh", false).unwrap();
    let root = interop::manifest_dir();
    let origin = DockerService::start(
        DockerServiceSpec::new(
            "ssh-origin",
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

    let user_key = UserKey::generate();
    let ssh = DockerService::start(
        DockerServiceSpec::new(
            "openssh-server",
            interop::reference_image("openssh-server").unwrap(),
        )
        .network(&network)
        .network_alias(SSH_HOST)
        .publish(PublishedPort::tcp(2222))
        .environment("USER_NAME", USERNAME)
        .environment("PASSWORD_ACCESS", "true")
        .environment("USER_PASSWORD", PASSWORD)
        .environment("PUBLIC_KEY", &user_key.public_key)
        .environment("SUDO_ACCESS", "false")
        .environment("LOG_STDOUT", "true")
        .mount_read_only(
            root.join("testdata/interop/openssh-enable-forwarding.sh"),
            "/custom-cont-init.d/50-enable-forwarding",
        ),
    )
    .unwrap();
    let ssh_address = ssh.wait_for_tcp(2222, Duration::from_secs(20)).unwrap();
    let server_fingerprint = read_server_fingerprint(&ssh);
    let bridge = TcpBridge::start(ssh_address).await;

    let password_line = ssh_line(
        "127.0.0.1",
        bridge.port(),
        &format!("password={PASSWORD}"),
        &server_fingerprint,
        30,
        None,
    );
    let password = SpikeProcess::start(&password_line, None).await;
    let password_port = password.http_port;
    join_all((0..8).map(|index| async move {
        let case = format!("SSH password concurrent channel {index}");
        assert_tcp_round_trip(password_port, &case).await;
    }))
    .await;
    assert_eq!(
        bridge.accepted(),
        1,
        "SSH channels did not reuse one session"
    );
    restart_ssh_daemon(&ssh);
    ssh.wait_for_tcp(2222, Duration::from_secs(20)).unwrap();
    assert_tcp_round_trip(password.http_port, "SSH after reference server restart").await;
    assert_eq!(
        bridge.accepted(),
        2,
        "SSH did not rebuild its session after the reference server restarted"
    );
    drop(password);

    let wrong_password_line = ssh_line(
        "127.0.0.1",
        bridge.port(),
        &format!("password={WRONG_PASSWORD}"),
        &server_fingerprint,
        30,
        None,
    );
    let wrong_password = SpikeProcess::start(&wrong_password_line, None).await;
    assert_proxy_failure(wrong_password.http_port, "SSH wrong password").await;
    drop(wrong_password);

    let wrong_key = UserKey::generate();
    let wrong_fingerprint = wrong_key.public_key;
    let wrong_pin_line = ssh_line(
        "127.0.0.1",
        bridge.port(),
        &format!("password={PASSWORD}"),
        &wrong_fingerprint,
        30,
        None,
    );
    let wrong_pin = SpikeProcess::start(&wrong_pin_line, None).await;
    assert_proxy_failure(wrong_pin.http_port, "SSH wrong server fingerprint").await;
    drop(wrong_pin);

    let key_line = ssh_line(
        "127.0.0.1",
        bridge.port(),
        "private-key=Client Key",
        &server_fingerprint,
        30,
        None,
    );
    let keystore = format!(
        "Client Key = type=openssh-private-key, base64={}",
        user_key.private_key_base64
    );
    let private_key = SpikeProcess::start(&key_line, Some(&keystore)).await;
    assert_tcp_round_trip(private_key.http_port, "SSH OpenSSH private key").await;
    drop(private_key);

    let before_idle = bridge.accepted();
    let idle_line = ssh_line(
        "127.0.0.1",
        bridge.port(),
        &format!("password={PASSWORD}"),
        &server_fingerprint,
        1,
        None,
    );
    let idle = SpikeProcess::start(&idle_line, None).await;
    assert_active_channel_survives_idle_timeout(idle.http_port).await;
    assert_eq!(
        bridge.accepted() - before_idle,
        1,
        "SSH idle timeout closed an active channel"
    );
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    assert_tcp_round_trip(idle.http_port, "SSH after idle timeout").await;
    assert_eq!(
        bridge.accepted() - before_idle,
        2,
        "SSH idle timeout did not establish a fresh session"
    );
    drop(idle);

    let underlying = DockerService::start(
        DockerServiceSpec::new(
            "ssh-underlying",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::tcp(8080))
        .command(["-L", "http://:8080"]),
    )
    .unwrap();
    underlying
        .wait_for_tcp(8080, Duration::from_secs(20))
        .unwrap();
    let underlying_port = underlying.host_port(PublishedPort::tcp(8080)).unwrap();
    let chained_line = ssh_line(
        SSH_HOST,
        2222,
        &format!("password={PASSWORD}"),
        &server_fingerprint,
        30,
        Some(underlying_port),
    );
    let chained = SpikeProcess::start(&chained_line, None).await;
    assert_tcp_round_trip(chained.http_port, "SSH over HTTP underlying").await;
    drop(chained);

    let underlying_log = std::fs::read_to_string(underlying.stop().unwrap()).unwrap();
    assert!(
        underlying_log.contains("gogost/gost:3.2.6@sha256:"),
        "{underlying_log}"
    );
    let ssh_log = std::fs::read_to_string(ssh.stop().unwrap()).unwrap();
    assert!(
        ssh_log.contains("openssh-server:10.3_p1-r0-ls233@sha256:"),
        "{ssh_log}"
    );
    assert!(ssh_log.contains("Accepted password"), "{ssh_log}");
    assert!(ssh_log.contains("Accepted publickey"), "{ssh_log}");
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert!(
        origin_log.matches("GET / HTTP/1.1").count() >= 12,
        "{origin_log}"
    );
    network.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Docker; run only through the opt-in endurance runner"]
async fn ssh_channel_endurance() {
    let network = DockerNetwork::start("ssh-endurance", false).unwrap();
    let root = interop::manifest_dir();
    let origin = DockerService::start(
        DockerServiceSpec::new(
            "ssh-endurance-origin",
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
    let user_key = UserKey::generate();
    let ssh = DockerService::start(
        DockerServiceSpec::new(
            "openssh-endurance-server",
            interop::reference_image("openssh-server").unwrap(),
        )
        .network(&network)
        .network_alias(SSH_HOST)
        .publish(PublishedPort::tcp(2222))
        .environment("USER_NAME", USERNAME)
        .environment("PASSWORD_ACCESS", "true")
        .environment("USER_PASSWORD", PASSWORD)
        .environment("PUBLIC_KEY", &user_key.public_key)
        .environment("SUDO_ACCESS", "false")
        .environment("LOG_STDOUT", "true")
        .mount_read_only(
            root.join("testdata/interop/openssh-enable-forwarding.sh"),
            "/custom-cont-init.d/50-enable-forwarding",
        ),
    )
    .unwrap();
    let ssh_address = ssh.wait_for_tcp(2222, Duration::from_secs(20)).unwrap();
    let server_fingerprint = read_server_fingerprint(&ssh);
    let bridge = TcpBridge::start(ssh_address).await;
    let underlying = DockerService::start(
        DockerServiceSpec::new(
            "ssh-endurance-underlying",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::tcp(8080))
        .command(["-L", "http://:8080"]),
    )
    .unwrap();
    underlying
        .wait_for_tcp(8080, Duration::from_secs(20))
        .unwrap();

    let idle_seconds = ssh_idle_seconds();
    let direct_line = ssh_line(
        "127.0.0.1",
        bridge.port(),
        &format!("password={PASSWORD}"),
        &server_fingerprint,
        idle_seconds,
        None,
    );
    let direct = SpikeProcess::start(&direct_line, None).await;
    let chained_line = ssh_line(
        SSH_HOST,
        2222,
        &format!("password={PASSWORD}"),
        &server_fingerprint,
        idle_seconds,
        Some(underlying.host_port(PublishedPort::tcp(8080)).unwrap()),
    );
    let chained = SpikeProcess::start(&chained_line, None).await;

    let mut live = open_origin_tunnel(direct.http_port, "SSH endurance live channel").await;
    tokio::time::sleep(Duration::from_secs(idle_seconds) + Duration::from_millis(500)).await;
    assert_origin_keepalive_round_trip(&mut live, "SSH live channel after idle timeout").await;
    assert_eq!(bridge.accepted(), 1, "active SSH session was replaced");

    let concurrency = interop::soak_concurrency();
    let restart_every = interop::soak_restart_every();
    let mut restarts = 0usize;
    let mut schedule = interop::SoakSchedule::start().await;
    while schedule.should_run() {
        let iteration = schedule.iteration();
        let mut tasks = tokio::task::JoinSet::new();
        for operation in 0..concurrency {
            let spike_port = if operation % 2 == 0 {
                direct.http_port
            } else {
                chained.http_port
            };
            tasks.spawn(async move {
                assert_tcp_round_trip(
                    spike_port,
                    &format!("SSH endurance {iteration}/{operation}"),
                )
                .await;
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
        assert_origin_keepalive_round_trip(
            &mut live,
            &format!("SSH live channel after batch {iteration}"),
        )
        .await;

        schedule.complete_iteration();
        if schedule.iteration().is_multiple_of(restart_every) && schedule.has_more_work() {
            drop(live);
            restart_ssh_daemon(&ssh);
            ssh.wait_for_tcp(2222, Duration::from_secs(20)).unwrap();
            assert_tcp_round_trip(direct.http_port, "SSH endurance direct restart recovery").await;
            assert_tcp_round_trip(
                chained.http_port,
                "SSH endurance underlying restart recovery",
            )
            .await;
            live = open_origin_tunnel(direct.http_port, "SSH replacement live channel").await;
            assert_origin_keepalive_round_trip(
                &mut live,
                "SSH replacement live channel after restart",
            )
            .await;
            restarts += 1;
        }
        schedule.begin_measurement_if_ready().await;
    }
    let iterations = schedule.iteration();
    assert!(restarts > 0 || iterations <= restart_every);

    drop(live);
    let before_idle_replacement = bridge.accepted();
    tokio::time::sleep(
        Duration::from_secs(idle_seconds.saturating_mul(2)) + Duration::from_millis(500),
    )
    .await;
    assert_tcp_round_trip(direct.http_port, "SSH endurance idle replacement").await;
    assert_eq!(
        bridge.accepted(),
        before_idle_replacement + 1,
        "idle SSH session was not replaced exactly once"
    );

    schedule.finish().await;
    drop(direct);
    drop(chained);
    let underlying_log = std::fs::read_to_string(underlying.stop().unwrap()).unwrap();
    assert!(
        underlying_log.contains("gogost/gost:3.2.6@sha256:"),
        "{underlying_log}"
    );
    let ssh_log = std::fs::read_to_string(ssh.stop().unwrap()).unwrap();
    assert!(
        ssh_log.contains("openssh-server:10.3_p1-r0-ls233@sha256:")
            && ssh_log.contains("Accepted password"),
        "{ssh_log}"
    );
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert!(
        origin_log.matches("GET / HTTP/1.1").count() >= 2 + iterations * concurrency + restarts * 3,
        "{origin_log}"
    );
    network.stop().unwrap();
}

fn ssh_line(
    server: &str,
    port: u16,
    auth: &str,
    fingerprint: &str,
    idle_timeout: u64,
    underlying_port: Option<u16>,
) -> String {
    let underlying =
        underlying_port.map_or_else(String::new, |_| ", underlying-proxy=Underlay".to_string());
    let underlay = underlying_port.map_or_else(String::new, |port| {
        format!("Underlay = http, 127.0.0.1, {port}\n")
    });
    format!(
        "{underlay}Reference = ssh, {server}, {port}, username={USERNAME}, {auth}, idle-timeout={idle_timeout}, server-fingerprint=\"{fingerprint}\"{underlying}"
    )
}

fn write_profile(proxy_lines: &str, keystore: Option<&str>) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-interop-ssh-{}-{}.conf",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let keystore = keystore.map_or_else(String::new, |entry| format!("\n[Keystore]\n{entry}\n"));
    std::fs::write(
        &path,
        format!("[Proxy]\n{proxy_lines}\n[Rule]\nFINAL,Reference\n{keystore}"),
    )
    .unwrap();
    path
}

fn read_server_fingerprint(service: &DockerService) -> String {
    let output = Command::new("docker")
        .args([
            "exec",
            service.container_id(),
            "cat",
            "/config/ssh_host_keys/ssh_host_ed25519_key.pub",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let public_key = String::from_utf8(output.stdout).unwrap();
    public_key
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

fn restart_ssh_daemon(service: &DockerService) {
    let output = Command::new("docker")
        .args(["exec", service.container_id(), "pkill", "sshd"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stopping the reference sshd failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn reserve_tcp_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn assert_tcp_round_trip(spike_port: u16, case: &str) {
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
        .unwrap()
        .unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 200 OK\r\n"),
        "{case}: {}",
        String::from_utf8_lossy(&response)
    );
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
    assert!(
        !head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "{case}: unexpectedly established a tunnel"
    );
}

async fn assert_active_channel_survives_idle_timeout(spike_port: u16) {
    let case = "SSH active channel across idle timeout";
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
    assert!(
        head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "{case}: {}",
        String::from_utf8_lossy(&head)
    );

    tokio::time::sleep(Duration::from_millis(2_500)).await;
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 200 OK\r\n"),
        "{case}: {}",
        String::from_utf8_lossy(&response)
    );
}

async fn open_origin_tunnel(spike_port: u16, case: &str) -> TcpStream {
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
    assert!(
        head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "{case}: {}",
        String::from_utf8_lossy(&head)
    );
    stream
}

async fn assert_origin_keepalive_round_trip(stream: &mut TcpStream, case: &str) {
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: origin.test\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let mut chunk = [0_u8; 4096];
            let read = stream.read(&mut chunk).await.unwrap();
            assert!(read > 0, "{case}: origin closed before response body");
            response.extend_from_slice(&chunk[..read]);
            if response
                .windows(b"spike-interop\n".len())
                .any(|window| window == b"spike-interop\n")
            {
                return;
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

fn ssh_idle_seconds() -> u64 {
    std::env::var("SPIKE_INTEROP_SSH_IDLE_SECONDS")
        .ok()
        .map(|value| {
            value
                .parse::<u64>()
                .ok()
                .filter(|value| *value > 0)
                .unwrap_or_else(|| panic!("SPIKE_INTEROP_SSH_IDLE_SECONDS must be positive"))
        })
        .unwrap_or(1)
}

async fn read_http_head(stream: &mut TcpStream, case: &str) -> Vec<u8> {
    let mut head = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let mut byte = [0_u8; 1];
            let read = stream.read(&mut byte).await.unwrap();
            if read == 0 {
                return;
            }
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                return;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{case}: timed out reading proxy response"));
    head
}
