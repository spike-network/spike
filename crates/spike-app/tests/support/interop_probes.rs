#![allow(dead_code)]

use super::interop::{self, DockerService};
use base64::Engine as _;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

pub fn reserve_tcp_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

pub fn reserve_distinct_tcp_ports() -> (u16, u16) {
    let first = reserve_tcp_port();
    let mut second = reserve_tcp_port();
    while second == first {
        second = reserve_tcp_port();
    }
    (first, second)
}

pub fn reserve_udp_port() -> u16 {
    std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Returns a name no other call in any test process returns: the process id
/// separates concurrent test binaries, a random tag separates reused process
/// ids, and a counter separates calls within one process.
pub fn unique_name(prefix: &str, suffix: &str) -> String {
    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let tag = rand::random::<u32>();
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    if suffix.is_empty() {
        format!("{prefix}-{pid}-{tag:08x}-{id}")
    } else {
        format!("{prefix}-{pid}-{tag:08x}-{id}-{suffix}")
    }
}

pub fn unique_temp_path(label: &str, extension: &str) -> PathBuf {
    let mut path = std::env::temp_dir().join(unique_name(&format!("spike-interop-{label}"), ""));
    if !extension.is_empty() {
        path.set_extension(extension);
    }
    path
}

pub fn interop_log_dir(default_subdir: Option<&str>) -> PathBuf {
    let dir = std::env::var_os("SPIKE_INTEROP_LOG_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| match default_subdir {
            Some(subdir) => interop::manifest_dir()
                .join("target/interop-logs")
                .join(subdir),
            None => std::env::temp_dir().join("spike-interop-logs"),
        });
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub fn long_lived_idle(env_var: &str) -> Duration {
    std::env::var(env_var)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(Duration::from_secs(1))
}

pub fn restart_service(service: &DockerService) {
    let output = Command::new("docker")
        .args(["restart", service.container_id()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "docker restart failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

pub fn wait_for_service_log(
    service: &DockerService,
    needle: &str,
    minimum_occurrences: usize,
    timeout: Duration,
) {
    wait_for_service_log_inner(service, needle, minimum_occurrences, None, timeout);
}

pub fn wait_for_service_log_since_start(service: &DockerService, needle: &str, timeout: Duration) {
    let started_at = service.started_at().unwrap();
    wait_for_service_log_inner(service, needle, 1, Some(&started_at), timeout);
}

fn wait_for_service_log_inner(
    service: &DockerService,
    needle: &str,
    minimum_occurrences: usize,
    since: Option<&str>,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    loop {
        let mut command = Command::new("docker");
        command.arg("logs");
        if let Some(since) = since {
            command.args(["--since", since]);
        }
        let output = command.arg(service.container_id()).output().unwrap();
        assert!(
            output.status.success(),
            "docker logs failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let occurrences = String::from_utf8_lossy(&output.stdout)
            .matches(needle)
            .count()
            + String::from_utf8_lossy(&output.stderr)
                .matches(needle)
                .count();
        if occurrences >= minimum_occurrences {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for `{needle}` in `{}` logs",
            service.container_id()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

enum LogOutput {
    InheritStderr,
    StdoutFile(PathBuf),
    CombinedFile { path: PathBuf, append: bool },
}

pub struct SpikeProcessBuilder {
    profile: PathBuf,
    remove_profile_on_drop: bool,
    enable_http: bool,
    enable_socks: bool,
    enable_mixed: bool,
    no_profile_watch: bool,
    tcp_idle_timeout: bool,
    extra_args: Vec<OsString>,
    envs: Vec<(OsString, OsString)>,
    log_output: LogOutput,
    extra_ready_addrs: Vec<SocketAddr>,
    ready_timeout: Duration,
    startup_label: String,
}

impl SpikeProcessBuilder {
    pub fn new(profile: PathBuf) -> Self {
        Self {
            profile,
            remove_profile_on_drop: true,
            enable_http: false,
            enable_socks: false,
            enable_mixed: false,
            no_profile_watch: true,
            tcp_idle_timeout: false,
            extra_args: Vec::new(),
            envs: Vec::new(),
            log_output: LogOutput::InheritStderr,
            extra_ready_addrs: Vec::new(),
            ready_timeout: Duration::from_secs(5),
            startup_label: "Spike".to_string(),
        }
    }

    pub fn keep_profile(mut self) -> Self {
        self.remove_profile_on_drop = false;
        self
    }

    pub fn http(mut self) -> Self {
        self.enable_http = true;
        self
    }

    pub fn socks(mut self) -> Self {
        self.enable_socks = true;
        self
    }

    pub fn mixed(mut self) -> Self {
        self.enable_mixed = true;
        self
    }

    pub fn tcp_idle_timeout(mut self) -> Self {
        self.tcp_idle_timeout = true;
        self
    }

    pub fn arg(mut self, arg: impl Into<OsString>) -> Self {
        self.extra_args.push(arg.into());
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        self.extra_args.extend(args.into_iter().map(Into::into));
        self
    }

    pub fn env(mut self, key: impl Into<OsString>, value: impl Into<OsString>) -> Self {
        self.envs.push((key.into(), value.into()));
        self
    }

    pub fn stdout_log(mut self, path: PathBuf) -> Self {
        self.log_output = LogOutput::StdoutFile(path);
        self
    }

    pub fn combined_log(mut self, path: PathBuf, append: bool) -> Self {
        self.log_output = LogOutput::CombinedFile { path, append };
        self
    }

    pub fn wait_for_addr(mut self, address: SocketAddr) -> Self {
        self.extra_ready_addrs.push(address);
        self
    }

    pub fn ready_timeout(mut self, timeout: Duration) -> Self {
        self.ready_timeout = timeout;
        self
    }

    pub fn startup_label(mut self, label: impl Into<String>) -> Self {
        self.startup_label = label.into();
        self
    }

    pub async fn spawn(self) -> SpikeProcess {
        let mut used_ports = Vec::new();
        let mut reserve_unique = || {
            let mut port = reserve_tcp_port();
            while used_ports.contains(&port) {
                port = reserve_tcp_port();
            }
            used_ports.push(port);
            port
        };

        let http_port = self.enable_http.then(&mut reserve_unique);
        let socks_port = self.enable_socks.then(&mut reserve_unique);
        let mixed_port = self.enable_mixed.then(&mut reserve_unique);

        let mut command = Command::new(interop::spike_binary());
        command.arg("run").arg("--file").arg(&self.profile);
        if self.no_profile_watch {
            command.arg("--no-profile-watch");
        }
        if http_port.is_some() || socks_port.is_some() || mixed_port.is_some() {
            command.args(["--listen", "127.0.0.1"]);
        }
        if let Some(port) = http_port {
            command.args(["--http-port", &port.to_string()]);
        }
        if let Some(port) = socks_port {
            command.args(["--socks-port", &port.to_string()]);
        }
        if let Some(port) = mixed_port {
            command.args(["--mixed-port", &port.to_string()]);
        }
        if self.tcp_idle_timeout {
            let timeout = interop::tcp_idle_timeout_seconds();
            command.args(["--tcp-idle-timeout", &timeout]);
        }
        for arg in &self.extra_args {
            command.arg(arg);
        }
        for (key, value) in &self.envs {
            command.env(key, value);
        }
        command.stdin(Stdio::null());
        match self.log_output {
            LogOutput::InheritStderr => {
                command.stdout(Stdio::null()).stderr(Stdio::inherit());
            }
            LogOutput::StdoutFile(path) => {
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent).unwrap();
                }
                let file = std::fs::File::create(&path).unwrap();
                command.stdout(Stdio::from(file)).stderr(Stdio::inherit());
            }
            LogOutput::CombinedFile { path, append } => {
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent).unwrap();
                }
                let file = if append {
                    std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&path)
                        .unwrap()
                } else {
                    std::fs::File::create(&path).unwrap()
                };
                let stderr = file.try_clone().unwrap();
                command
                    .stdout(Stdio::from(file))
                    .stderr(Stdio::from(stderr));
            }
        }

        let child = command.spawn().unwrap();
        let mut ready_addrs = Vec::new();
        if let Some(port) = http_port {
            ready_addrs.push(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        }
        if let Some(port) = socks_port {
            ready_addrs.push(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        }
        if let Some(port) = mixed_port {
            ready_addrs.push(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        }
        ready_addrs.extend(self.extra_ready_addrs);

        let mut process = SpikeProcess {
            child,
            profile: self.profile,
            remove_profile_on_drop: self.remove_profile_on_drop,
            http_port: http_port.unwrap_or(0),
            socks_port: socks_port.unwrap_or(0),
            mixed_port: mixed_port.unwrap_or(0),
        };
        process
            .wait_until_ready(&ready_addrs, self.ready_timeout, &self.startup_label)
            .await;
        process
    }
}

pub struct SpikeProcess {
    child: Child,
    profile: PathBuf,
    remove_profile_on_drop: bool,
    pub http_port: u16,
    pub socks_port: u16,
    pub mixed_port: u16,
}

impl SpikeProcess {
    pub fn builder(profile: PathBuf) -> SpikeProcessBuilder {
        SpikeProcessBuilder::new(profile)
    }

    pub fn id(&self) -> u32 {
        self.child.id()
    }

    #[cfg(unix)]
    pub async fn terminate(&mut self) {
        let pid = i32::try_from(self.child.id()).unwrap();
        // SAFETY: the PID was returned by `Child::id`, and SIGTERM is a fixed
        // termination signal. The return value is checked.
        let result = unsafe { libc::kill(pid, libc::SIGTERM) };
        assert_eq!(result, 0, "failed to signal Spike process {pid}");
        for _ in 0..200 {
            if self.child.try_wait().unwrap().is_some() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("Spike did not stop after SIGTERM");
    }

    pub async fn wait_until_ready(
        &mut self,
        addresses: &[SocketAddr],
        timeout: Duration,
        label: &str,
    ) {
        for &address in addresses {
            let deadline = tokio::time::Instant::now() + timeout;
            loop {
                if TcpStream::connect(address).await.is_ok() {
                    break;
                }
                if let Some(status) = self.child.try_wait().unwrap() {
                    panic!("{label} exited before listener startup: {status}");
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "{label} listener on {address} did not become ready"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }
}

impl Drop for SpikeProcess {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        if self.remove_profile_on_drop {
            let _ = std::fs::remove_file(&self.profile);
        }
    }
}

fn format_authority(target_host: &str, target_port: u16) -> String {
    if target_host.parse::<Ipv6Addr>().is_ok() {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    }
}

pub async fn read_http_head(stream: &mut TcpStream) -> Vec<u8> {
    read_http_head_with_timeout(stream, Duration::from_secs(10), "Spike CONNECT").await
}

pub async fn read_http_head_with_timeout(
    stream: &mut TcpStream,
    timeout: Duration,
    case: &str,
) -> Vec<u8> {
    let mut head = Vec::new();
    tokio::time::timeout(timeout, async {
        loop {
            let mut byte = [0_u8; 1];
            let read = stream.read(&mut byte).await.unwrap();
            assert!(read > 0, "{case}: Spike closed before an HTTP response");
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
            assert!(
                head.len() <= 16 * 1024,
                "{case}: response head is too large"
            );
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{case}: response timed out"));
    head
}

pub async fn read_http_head_allow_eof(
    stream: &mut TcpStream,
    timeout: Duration,
    case: &str,
) -> Vec<u8> {
    let mut head = Vec::new();
    tokio::time::timeout(timeout, async {
        loop {
            let mut byte = [0_u8; 1];
            let read = stream.read(&mut byte).await.unwrap();
            if read == 0 {
                break;
            }
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
            assert!(
                head.len() <= 16 * 1024,
                "{case}: response head is too large"
            );
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{case}: timed out reading proxy response"));
    head
}

pub fn http_status_code(head: &[u8]) -> Option<u16> {
    let head = String::from_utf8_lossy(head);
    head.lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|status| status.parse::<u16>().ok())
}

pub async fn open_connect(spike_port: u16, target_host: &str, target_port: u16) -> TcpStream {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, spike_port))
        .await
        .unwrap();
    let authority = format_authority(target_host, target_port);
    stream
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    stream
}

pub async fn connect_response(
    spike_port: u16,
    target_host: &str,
    target_port: u16,
) -> (TcpStream, Vec<u8>) {
    connect_response_with_credentials(spike_port, target_host, target_port, None).await
}

pub async fn connect_response_with_credentials(
    spike_port: u16,
    target_host: &str,
    target_port: u16,
    credentials: Option<(&str, &str)>,
) -> (TcpStream, Vec<u8>) {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, spike_port))
        .await
        .unwrap();
    let authority = format_authority(target_host, target_port);
    let authorization = credentials.map_or_else(String::new, |(username, password)| {
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
        format!("Proxy-Authorization: Basic {encoded}\r\n")
    });
    stream
        .write_all(
            format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{authorization}\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let head = read_http_head(&mut stream).await;
    (stream, head)
}

pub async fn try_open_tcp_tunnel(
    spike_port: u16,
    target_host: &str,
    target_port: u16,
) -> Option<TcpStream> {
    let (stream, head) = connect_response(spike_port, target_host, target_port).await;
    head.starts_with(b"HTTP/1.1 200 Connection Established\r\n")
        .then_some(stream)
}

pub async fn open_tcp_tunnel(
    spike_port: u16,
    target_host: &str,
    target_port: u16,
    case: &str,
) -> TcpStream {
    let (stream, head) = connect_response(spike_port, target_host, target_port).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "{case}: {}",
        String::from_utf8_lossy(&head)
    );
    stream
}

pub async fn assert_tcp_round_trip(spike_port: u16, origin_host: &str, case: &str) {
    let mut stream = open_tcp_tunnel(spike_port, origin_host, 80, case).await;
    assert_tcp_tunnel_round_trip(&mut stream, case).await;
}

pub async fn assert_tcp_round_trip_eventually(spike_port: u16, origin_host: &str, case: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let Some(mut stream) = try_open_tcp_tunnel(spike_port, origin_host, 80).await else {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{case}: chain did not recover"
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
            continue;
        };
        assert_http_response(&mut stream, case).await;
        return;
    }
}

pub async fn assert_tcp_tunnel_round_trip(stream: &mut TcpStream, case: &str) {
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

pub async fn assert_tcp_keepalive_round_trip(stream: &mut TcpStream, case: &str) {
    assert_origin_keepalive_round_trip(stream, case).await;
}

pub async fn assert_origin_round_trip(stream: &mut TcpStream, case: &str) {
    assert_http_response(stream, case).await;
}

pub async fn assert_origin_keepalive_round_trip(stream: &mut TcpStream, case: &str) {
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: origin.test\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    read_origin_response(stream, case).await;
}

pub async fn read_origin_response(stream: &mut TcpStream, case: &str) {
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
        response.starts_with(b"HTTP/1.1 200 OK\r\n")
            && response
                .windows(b"spike-interop\n".len())
                .any(|window| window == b"spike-interop\n"),
        "{case}: {}",
        String::from_utf8_lossy(&response)
    );
}

pub async fn assert_http_response(stream: &mut TcpStream, case: &str) {
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    let read_result = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if response
                .windows(b"spike-interop\n".len())
                .any(|window| window == b"spike-interop\n")
            {
                return Ok::<(), std::io::Error>(());
            }
            if response.len() > 1024 * 1024 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "origin response exceeded 1 MiB",
                ));
            }
            let mut chunk = [0_u8; 4096];
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "origin closed before the expected response body",
                ));
            }
            response.extend_from_slice(&chunk[..read]);
        }
    })
    .await;
    match read_result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => panic!("{case}: {error}: {}", String::from_utf8_lossy(&response)),
        Err(_) => panic!(
            "{case}: origin response timed out: {}",
            String::from_utf8_lossy(&response)
        ),
    }
    assert!(
        response.starts_with(b"HTTP/1.1 200 OK\r\n")
            && response
                .windows(b"spike-interop\n".len())
                .any(|window| window == b"spike-interop\n"),
        "{case}: {}",
        String::from_utf8_lossy(&response)
    );
}

pub async fn assert_echo_round_trip(stream: &mut TcpStream, payload: &[u8], case: &str) {
    stream
        .write_all(payload)
        .await
        .unwrap_or_else(|error| panic!("{case}: write failed: {error}"));
    let mut echoed = vec![0_u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut echoed))
        .await
        .unwrap_or_else(|_| panic!("{case}: echo timed out"))
        .unwrap_or_else(|error| panic!("{case}: echo read failed: {error}"));
    assert_eq!(echoed, payload, "{case}");
}

pub async fn assert_connect_failure(
    spike_port: u16,
    target_host: &str,
    target_port: u16,
    case: &str,
) {
    let mut stream = open_connect(spike_port, target_host, target_port).await;
    let head = read_http_head_with_timeout(&mut stream, Duration::from_secs(10), case).await;
    assert!(
        !head.starts_with(b"HTTP/1.1 200 Connection Established\r\n"),
        "{case}: unexpected success: {}",
        String::from_utf8_lossy(&head)
    );
}

pub async fn assert_proxy_failure(spike_port: u16, target_host: &str, case: &str) {
    let mut stream = open_connect(spike_port, target_host, 80).await;
    let head = read_http_head_with_timeout(&mut stream, Duration::from_secs(15), case).await;
    if !head.starts_with(b"HTTP/1.1 200 Connection Established\r\n") {
        return;
    }

    stream
        .write_all(
            format!("GET / HTTP/1.1\r\nHost: {target_host}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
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
                        "{case}: rejected proxy policy reached the origin"
                    );
                }
            }
        }
    })
    .await;
}

pub async fn authenticate_socks5(
    control: &mut TcpStream,
    credentials: Option<(&str, &str)>,
    case: &str,
) {
    let method = if credentials.is_some() { 0x02 } else { 0x00 };
    control.write_all(&[0x05, 0x01, method]).await.unwrap();
    let mut greeting = [0_u8; 2];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [0x05, method], "{case}: SOCKS5 greeting");
    if let Some((username, password)) = credentials {
        let mut authentication = vec![0x01, username.len() as u8];
        authentication.extend_from_slice(username.as_bytes());
        authentication.push(password.len() as u8);
        authentication.extend_from_slice(password.as_bytes());
        control.write_all(&authentication).await.unwrap();
        let mut response = [0_u8; 2];
        control.read_exact(&mut response).await.unwrap();
        assert_eq!(response, [0x01, 0x00], "{case}: SOCKS5 authentication");
    }
}

pub async fn read_socks5_reply_port(control: &mut TcpStream, case: &str) -> u16 {
    read_socks5_reply_port_inner(control, true, case).await
}

pub async fn read_socks5_reply_port_ip_only(control: &mut TcpStream, case: &str) -> u16 {
    read_socks5_reply_port_inner(control, false, case).await
}

async fn read_socks5_reply_port_inner(
    control: &mut TcpStream,
    allow_domain: bool,
    case: &str,
) -> u16 {
    let mut head = [0_u8; 4];
    control.read_exact(&mut head).await.unwrap();
    assert_eq!(head[..3], [0x05, 0x00, 0x00], "{case}: UDP ASSOCIATE");
    match head[3] {
        0x01 => {
            let mut address_and_port = [0_u8; 6];
            control.read_exact(&mut address_and_port).await.unwrap();
            u16::from_be_bytes([address_and_port[4], address_and_port[5]])
        }
        0x03 if allow_domain => {
            let length = control.read_u8().await.unwrap();
            let mut address_and_port = vec![0_u8; usize::from(length) + 2];
            control.read_exact(&mut address_and_port).await.unwrap();
            u16::from_be_bytes([
                address_and_port[usize::from(length)],
                address_and_port[usize::from(length) + 1],
            ])
        }
        0x04 => {
            let mut address_and_port = [0_u8; 18];
            control.read_exact(&mut address_and_port).await.unwrap();
            u16::from_be_bytes([address_and_port[16], address_and_port[17]])
        }
        atyp => panic!("{case}: unexpected UDP ASSOCIATE address type {atyp}"),
    }
}

pub fn socks5_udp_payload(packet: &[u8]) -> &[u8] {
    socks5_udp_payload_with_atyp(packet, None)
}

pub fn socks5_udp_payload_with_atyp(packet: &[u8], expected_atyp: Option<u8>) -> &[u8] {
    assert!(packet.len() >= 4 && packet[..3] == [0x00, 0x00, 0x00]);
    if let Some(expected) = expected_atyp {
        assert_eq!(
            packet[3], expected,
            "unexpected SOCKS5 UDP response address type"
        );
    }
    let address_len = match packet[3] {
        0x01 => 4,
        0x03 => 1 + packet.get(4).copied().unwrap_or_default() as usize,
        0x04 => 16,
        atyp => panic!("unexpected SOCKS5 UDP address type {atyp}"),
    };
    let payload_offset = 4 + address_len + 2;
    assert!(packet.len() >= payload_offset);
    &packet[payload_offset..]
}

#[derive(Clone, Copy)]
pub enum Socks5UdpTarget<'a> {
    Domain(&'a str),
    Ip(IpAddr),
}

pub fn encode_socks5_udp_packet(target: Socks5UdpTarget<'_>, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x00, 0x00, 0x00];
    match target {
        Socks5UdpTarget::Domain(name) => {
            let length = u8::try_from(name.len()).expect("UDP target domain is too long");
            packet.push(0x03);
            packet.push(length);
            packet.extend_from_slice(name.as_bytes());
        }
        Socks5UdpTarget::Ip(IpAddr::V4(address)) => {
            packet.push(0x01);
            packet.extend_from_slice(&address.octets());
        }
        Socks5UdpTarget::Ip(IpAddr::V6(address)) => {
            packet.push(0x04);
            packet.extend_from_slice(&address.octets());
        }
    }
    packet.extend_from_slice(&port.to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

pub struct Socks5UdpAssociation {
    _control: TcpStream,
    pub client: UdpSocket,
    pub relay_port: u16,
}

impl Socks5UdpAssociation {
    pub async fn connect(spike_port: u16, case: &str) -> Self {
        Self::connect_with_credentials(spike_port, None, case).await
    }

    pub async fn connect_with_credentials(
        spike_port: u16,
        credentials: Option<(&str, &str)>,
        case: &str,
    ) -> Self {
        Self::connect_inner(spike_port, credentials, false, true, case).await
    }

    pub async fn connect_unspecified_ip_reply(spike_port: u16, case: &str) -> Self {
        Self::connect_inner(spike_port, None, true, false, case).await
    }

    async fn connect_inner(
        spike_port: u16,
        credentials: Option<(&str, &str)>,
        unspecified_client: bool,
        allow_domain_reply: bool,
        case: &str,
    ) -> Self {
        let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, spike_port))
            .await
            .unwrap();
        authenticate_socks5(&mut control, credentials, case).await;

        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let associate = if unspecified_client {
            vec![0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
        } else {
            let client_port = client.local_addr().unwrap().port();
            let mut request = vec![0x05, 0x03, 0x00, 0x01, 127, 0, 0, 1];
            request.extend_from_slice(&client_port.to_be_bytes());
            request
        };
        control.write_all(&associate).await.unwrap();
        let relay_port = read_socks5_reply_port_inner(&mut control, allow_domain_reply, case).await;

        Self {
            _control: control,
            client,
            relay_port,
        }
    }

    pub fn relay_addr(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, self.relay_port))
    }

    pub async fn round_trip_payload(
        &self,
        target: Socks5UdpTarget<'_>,
        echo_port: u16,
        payload: &[u8],
        case: &str,
    ) {
        self.round_trip_payload_expect_atyp(target, echo_port, payload, None, case)
            .await;
    }

    pub async fn round_trip_payload_expect_atyp(
        &self,
        target: Socks5UdpTarget<'_>,
        echo_port: u16,
        payload: &[u8],
        expected_atyp: Option<u8>,
        case: &str,
    ) {
        let packet = encode_socks5_udp_packet(target, echo_port, payload);
        let response =
            interop::udp_round_trip_with_loss_retry(&self.client, self.relay_addr(), &packet, case)
                .await;
        assert_eq!(
            socks5_udp_payload_with_atyp(&response, expected_atyp),
            payload,
            "{case}: UDP payload"
        );
    }

    pub async fn round_trip_host(&self, echo_host: &str, echo_port: u16, case: &str) {
        let payload = format!("spike-udp-{case}").into_bytes();
        let target = match echo_host.parse::<IpAddr>() {
            Ok(address) => Socks5UdpTarget::Ip(address),
            Err(_) => Socks5UdpTarget::Domain(echo_host),
        };
        self.round_trip_payload(target, echo_port, &payload, case)
            .await;
    }

    pub async fn round_trip_to(&self, echo_address: IpAddr, echo_port: u16, case: &str) {
        let payload = format!("spike-udp-{case}").into_bytes();
        self.round_trip_payload(Socks5UdpTarget::Ip(echo_address), echo_port, &payload, case)
            .await;
    }

    pub async fn assert_payloads_round_trip(
        &self,
        echo_address: IpAddr,
        echo_port: u16,
        case: &str,
        payloads: Vec<Vec<u8>>,
    ) {
        for payload in payloads {
            self.round_trip_payload(Socks5UdpTarget::Ip(echo_address), echo_port, &payload, case)
                .await;
        }
    }
}

pub async fn assert_udp_round_trip(spike_port: u16, echo_host: &str, echo_port: u16, case: &str) {
    let association = Socks5UdpAssociation::connect(spike_port, case).await;
    association
        .round_trip_host(echo_host, echo_port, case)
        .await;
}

pub async fn assert_udp_round_trip_to(
    spike_port: u16,
    echo_address: IpAddr,
    echo_port: u16,
    case: &str,
) {
    let association = Socks5UdpAssociation::connect(spike_port, case).await;
    association
        .round_trip_to(echo_address, echo_port, case)
        .await;
}

pub struct UdpEcho {
    pub port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl UdpEcho {
    pub async fn start() -> Self {
        Self::start_on(SocketAddr::from((
            Ipv4Addr::UNSPECIFIED,
            interop::host_udp_bind_port(),
        )))
        .await
    }

    pub async fn start_loopback() -> Self {
        Self::start_on(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await
    }

    async fn start_on(bind_addr: SocketAddr) -> Self {
        let socket = UdpSocket::bind(bind_addr).await.unwrap();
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

pub struct TcpEcho {
    pub port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl TcpEcho {
    pub async fn start() -> Self {
        Self::start_on(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await
    }

    pub async fn start_unspecified() -> Self {
        Self::start_on(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).await
    }

    async fn start_on(bind_addr: SocketAddr) -> Self {
        let listener = TcpListener::bind(bind_addr).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buffer = vec![0_u8; 16 * 1024];
                    while let Ok(length) = stream.read(&mut buffer).await {
                        if length == 0 || stream.write_all(&buffer[..length]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        Self { port, task }
    }
}

impl Drop for TcpEcho {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub struct MtlsFixture {
    pub directory: PathBuf,
    pub ca_certificate: PathBuf,
    pub server_certificate: PathBuf,
    pub server_key: PathBuf,
    pub client_pkcs12: String,
}

impl MtlsFixture {
    pub fn generate(prefix: &str, server_name: &str, pkcs12_password: &str) -> Self {
        let directory = std::env::temp_dir().join(unique_name(prefix, ""));
        std::fs::create_dir_all(&directory).unwrap();

        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();

        let server_key_pair = KeyPair::generate().unwrap();
        let mut server_params = CertificateParams::new(vec![server_name.into()]).unwrap();
        server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_certificate = server_params.signed_by(&server_key_pair, &ca).unwrap();

        let client_key_pair = KeyPair::generate().unwrap();
        let mut client_params =
            CertificateParams::new(vec!["spike-client.example.test".into()]).unwrap();
        client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let client_certificate = client_params.signed_by(&client_key_pair, &ca).unwrap();

        let ca_certificate = directory.join("ca.pem");
        let server_certificate_path = directory.join("server.pem");
        let server_key = directory.join("server-key.pem");
        std::fs::write(&ca_certificate, ca.pem()).unwrap();
        std::fs::write(&server_certificate_path, server_certificate.pem()).unwrap();
        std::fs::write(&server_key, server_key_pair.serialize_pem()).unwrap();

        let private_key =
            p12_keystore::PrivateKey::from_der(&client_key_pair.serialize_der()).unwrap();
        let client_certificate =
            p12_keystore::Certificate::from_der(client_certificate.der()).unwrap();
        let ca_der = p12_keystore::Certificate::from_der(ca.der()).unwrap();
        let keychain = p12_keystore::PrivateKeyChain::new(
            "spike-client",
            private_key,
            [client_certificate, ca_der],
        );
        let mut keystore = p12_keystore::KeyStore::new();
        keystore.add_entry(
            "spike-client",
            p12_keystore::KeyStoreEntry::PrivateKeyChain(keychain),
        );
        let client_pkcs12 = base64::engine::general_purpose::STANDARD
            .encode(keystore.writer(pkcs12_password).write().unwrap());

        Self {
            directory,
            ca_certificate,
            server_certificate: server_certificate_path,
            server_key,
            client_pkcs12,
        }
    }
}

impl Drop for MtlsFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}
