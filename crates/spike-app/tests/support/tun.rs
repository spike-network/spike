#![allow(dead_code)]

#[path = "spike_binary.rs"]
pub mod spike_binary;
#[path = "temp.rs"]
pub mod temp;

pub use spike_binary::spike_binary;
pub use temp::TempRoot;

use serde_json::Value;
#[cfg(target_os = "macos")]
use std::collections::BTreeSet;
use std::io::{ErrorKind, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket,
};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub fn reserve_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Spike command with cache and state redirected to a private per-process
/// directory under `CARGO_TARGET_TMPDIR`.
pub fn spike_command() -> Command {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("xdg-{}", std::process::id()));
    let mut command = Command::new(spike_binary());
    command
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("XDG_STATE_HOME", root.join("state"));
    command
}

/// Builds a `spike run` command wired to `root`'s cache/state/runtime dirs and
/// `profile`, with `NO_COLOR=1` and piped stdout/stderr.
pub fn spike_run_command(root: &TempRoot, profile: &Path) -> Command {
    let mut command = Command::new(spike_binary());
    command
        .arg("--cache-dir")
        .arg(root.cache_dir())
        .arg("--state-dir")
        .arg(root.state_dir())
        .arg("--runtime-dir")
        .arg(root.runtime_dir())
        .args(["run", "--file"])
        .arg(profile)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

/// Guard that removes a single file on drop.
pub struct RemoveFile(pub PathBuf);

impl Drop for RemoveFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub fn journal_files_in(dir: &Path) -> Vec<PathBuf> {
    match std::fs::read_dir(dir) {
        Ok(entries) => entries
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "json")
            })
            .collect(),
        Err(error) if error.kind() == ErrorKind::NotFound => Vec::new(),
        Err(error) => panic!("read journals in {}: {error}", dir.display()),
    }
}

pub fn join_server_thread(thread: JoinHandle<()>) {
    match thread.join() {
        Ok(()) => {}
        Err(_) if std::thread::panicking() => {}
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

#[cfg(unix)]
pub struct RuntimeChild {
    child: Option<Child>,
    base_url: Option<String>,
    graceful_drop: bool,
}

#[cfg(unix)]
impl RuntimeChild {
    pub fn spawn(command: &mut Command, api_port: Option<u16>) -> Self {
        let child = command.spawn().unwrap();
        Self {
            child: Some(child),
            base_url: api_port.map(|port| format!("http://127.0.0.1:{port}")),
            graceful_drop: false,
        }
    }

    pub fn with_graceful_drop(mut self) -> Self {
        self.graceful_drop = true;
        self
    }

    pub fn base_url(&self) -> &str {
        self.base_url
            .as_deref()
            .expect("RuntimeChild spawned without api_port")
    }

    pub fn child_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("RuntimeChild already waited")
    }

    pub fn assert_running(&mut self, operation: &str) {
        if let Some(status) = self.child.as_mut().unwrap().try_wait().unwrap() {
            let output = self.child.take().unwrap().wait_with_output().unwrap();
            panic!(
                "Spike exited during {operation}: {status}: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    pub fn wait_for_tcp(&mut self, addr: SocketAddr, operation: &str, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            if TcpStream::connect(addr).is_ok() {
                return;
            }
            self.assert_running(operation);
            assert!(
                Instant::now() < deadline,
                "{operation} on {addr} did not become ready"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn wait_for_api(&mut self, port: u16) {
        self.wait_for_api_timeout(port, Duration::from_secs(10));
    }

    pub fn wait_for_api_timeout(&mut self, port: u16, timeout: Duration) {
        self.wait_for_tcp(
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            "control API startup",
            timeout,
        );
    }

    pub fn wait_for_ready_http(&mut self, port: u16, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            if let Ok(mut stream) = TcpStream::connect((Ipv4Addr::LOCALHOST, port)) {
                stream
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut response = String::new();
                if stream
                    .write_all(
                        b"GET /spike/ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    )
                    .is_ok()
                    && stream.read_to_string(&mut response).is_ok()
                    && response.starts_with("HTTP/1.1 200")
                {
                    return;
                }
            }
            self.assert_running("runtime readiness");
            assert!(
                Instant::now() < deadline,
                "Spike runtime did not become ready"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    pub fn cli_json(&self, arguments: &[&str]) -> Value {
        let output = Command::new(spike_binary())
            .args(arguments)
            .args(["--url", self.base_url(), "--json"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "control command failed ({}): stdout={} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }

    pub fn connections(&self) -> Value {
        self.cli_json(&["connection", "list"])
    }

    pub fn dns_fake_ip(&self, name: &str) -> Ipv4Addr {
        let query = self.cli_json(&["dns", "query", name, "--client"]);
        assert_eq!(query["mode"], "client");
        query["addresses"][0].as_str().unwrap().parse().unwrap()
    }

    pub fn fake_address(&self, name: &str, query_type: &str) -> IpAddr {
        let response = self.cli_json(&["dns", "query", name, "--type", query_type, "--client"]);
        response["addresses"][0].as_str().unwrap().parse().unwrap()
    }

    pub fn reload(&self) -> Output {
        Command::new(spike_binary())
            .args(["reload", "--url", self.base_url()])
            .output()
            .unwrap()
    }

    pub fn signal(&self, signal: libc::c_int) {
        let child = self.child.as_ref().unwrap();
        // SAFETY: the PID belongs to the live child retained by this guard.
        let result = unsafe { libc::kill(child.id() as libc::pid_t, signal) };
        assert_eq!(
            result,
            0,
            "send signal {signal}: {}",
            std::io::Error::last_os_error()
        );
    }

    pub fn wait_with_output(mut self) -> Output {
        self.child.take().unwrap().wait_with_output().unwrap()
    }

    pub fn terminate_and_wait(self) -> Output {
        self.signal(libc::SIGTERM);
        self.wait_with_output()
    }

    pub fn crash(self) -> Output {
        self.signal(libc::SIGKILL);
        self.wait_with_output()
    }
}

#[cfg(unix)]
impl Drop for RuntimeChild {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        if self.graceful_drop {
            // SAFETY: the PID belongs to this child.
            let _ = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    _ => {
                        let _ = child.kill();
                        break;
                    }
                }
            }
        } else {
            let _ = child.kill();
        }
        if std::thread::panicking() {
            if let Ok(output) = child.wait_with_output() {
                eprintln!(
                    "Spike output after test failure: stdout={} stderr={}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        } else {
            let _ = child.wait();
        }
    }
}

/// Local UDP DNS stub server for TUN data-plane tests.
pub struct ResolverServer {
    pub address: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ResolverServer {
    /// Answers `A` queries with `127.0.0.1` and other types with NOERROR/0 answers.
    pub fn start_loopback_a() -> Self {
        Self::start_with_handler(|query| {
            assert!(query.len() >= 16, "short resolver query");
            let qtype = u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]]);
            let answers = u16::from(qtype == 1);
            let mut response = Vec::with_capacity(query.len() + 16);
            response.extend_from_slice(&query[..2]);
            response.extend_from_slice(&[0x81, 0x80, 0, 1]);
            response.extend_from_slice(&answers.to_be_bytes());
            response.extend_from_slice(&[0, 0, 0, 0]);
            response.extend_from_slice(&query[12..]);
            if qtype == 1 {
                response
                    .extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 1]);
            }
            response
        })
    }

    pub fn start_with_handler(handler: impl Fn(&[u8]) -> Vec<u8> + Send + 'static) -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            let mut query = [0_u8; 2048];
            while !thread_stop.load(Ordering::Relaxed) {
                let (read, peer) = match socket.recv_from(&mut query) {
                    Ok(received) => received,
                    Err(error)
                        if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                    {
                        continue;
                    }
                    Err(error) => panic!("resolver receive failed: {error}"),
                };
                let response = handler(&query[..read]);
                socket.send_to(&response, peer).unwrap();
            }
        });
        Self {
            address,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for ResolverServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            join_server_thread(thread);
        }
    }
}

pub fn dns_query(name: &str, id: u16, qtype: u16) -> Vec<u8> {
    let mut query = Vec::new();
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&qtype.to_be_bytes());
    query.extend_from_slice(&1_u16.to_be_bytes());
    query
}

pub fn dns_query_a(name: &str) -> Vec<u8> {
    dns_query(name, 0x5192, 1)
}

pub fn with_edns(mut query: Vec<u8>, payload_size: u16) -> Vec<u8> {
    query[10..12].copy_from_slice(&1u16.to_be_bytes());
    query.push(0);
    query.extend_from_slice(&41u16.to_be_bytes());
    query.extend_from_slice(&payload_size.to_be_bytes());
    query.extend_from_slice(&0u32.to_be_bytes());
    query.extend_from_slice(&0u16.to_be_bytes());
    query
}

pub fn dns_query_name(query: &[u8]) -> String {
    let mut labels = Vec::new();
    let mut offset = 12;
    while query[offset] != 0 {
        let length = query[offset] as usize;
        offset += 1;
        labels.push(std::str::from_utf8(&query[offset..offset + length]).unwrap());
        offset += length;
    }
    labels.join(".")
}

pub fn answer_count(message: &[u8]) -> u16 {
    u16::from_be_bytes([message[6], message[7]])
}

pub fn first_ipv4_answer(message: &[u8]) -> Ipv4Addr {
    assert!(message.len() >= 16);
    Ipv4Addr::new(
        message[message.len() - 4],
        message[message.len() - 3],
        message[message.len() - 2],
        message[message.len() - 1],
    )
}

pub fn first_ip_answer(response: &[u8]) -> IpAddr {
    assert!(response.len() >= 12, "short DNS response");
    assert_eq!(answer_count(response), 1);
    let mut offset = 12;
    while response[offset] != 0 {
        offset += response[offset] as usize + 1;
    }
    offset += 5;
    assert_eq!(&response[offset..offset + 2], &[0xc0, 0x0c]);
    let qtype = u16::from_be_bytes([response[offset + 2], response[offset + 3]]);
    let length = u16::from_be_bytes([response[offset + 10], response[offset + 11]]) as usize;
    let answer = &response[offset + 12..offset + 12 + length];
    match qtype {
        1 => IpAddr::V4(Ipv4Addr::new(answer[0], answer[1], answer[2], answer[3])),
        28 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(answer).unwrap())),
        other => panic!("unexpected DNS answer type {other}"),
    }
}

pub fn dns_udp_exchange(target: SocketAddr, query: &[u8]) -> Vec<u8> {
    let socket = match target {
        SocketAddr::V4(_) => UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)),
    }
    .unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket.send_to(query, target).unwrap();
    let mut response = [0_u8; 4096];
    let (read, _) = socket.recv_from(&mut response).unwrap();
    response[..read].to_vec()
}

pub fn dns_tcp_exchange(target: SocketAddr, query: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect_timeout(&target, Duration::from_secs(5)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(&(query.len() as u16).to_be_bytes())
        .unwrap();
    stream.write_all(query).unwrap();
    let mut length = [0_u8; 2];
    stream.read_exact(&mut length).unwrap();
    let mut response = vec![0_u8; u16::from_be_bytes(length) as usize];
    stream.read_exact(&mut response).unwrap();
    let _ = stream.shutdown(Shutdown::Both);
    response
}

pub fn tcp_exchange(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect_timeout(&target, Duration::from_secs(5)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(payload).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    response
}

pub fn udp_exchange(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let socket = match target {
        SocketAddr::V4(_) => UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)),
    }
    .unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket.send_to(payload, target).unwrap();
    let mut response = [0_u8; 2048];
    let (read, _) = socket.recv_from(&mut response).unwrap();
    response[..read].to_vec()
}

#[cfg(target_os = "linux")]
pub fn ip(arguments: &[&str]) -> Output {
    Command::new("ip")
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("run `ip {}`: {error}", arguments.join(" ")))
}

#[cfg(target_os = "linux")]
pub fn ip_ok(arguments: &[&str]) -> Output {
    let output = ip(arguments);
    assert!(
        output.status.success(),
        "`ip {}` failed ({}): stdout={} stderr={}",
        arguments.join(" "),
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[cfg(target_os = "linux")]
pub fn link_exists(name: &str) -> bool {
    ip(&["link", "show", "dev", name]).status.success()
}

#[cfg(target_os = "linux")]
pub fn linux_route_journals(state: &Path) -> Vec<PathBuf> {
    journal_files_in(&state.join("linux-routes"))
}

#[cfg(target_os = "macos")]
pub fn route(arguments: &[&str]) -> Output {
    Command::new("/sbin/route")
        .env("LC_ALL", "C")
        .arg("-n")
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("run route command: {error}"))
}

#[cfg(target_os = "macos")]
pub fn route_ok(arguments: &[&str]) -> Output {
    let output = route(arguments);
    assert!(
        output.status.success(),
        "route command failed ({}): stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[cfg(target_os = "macos")]
pub fn utun_interfaces() -> BTreeSet<String> {
    let output = Command::new("/sbin/ifconfig")
        .arg("-l")
        .output()
        .expect("run ifconfig -l");
    assert!(output.status.success(), "ifconfig -l failed");
    String::from_utf8(output.stdout)
        .unwrap()
        .split_ascii_whitespace()
        .filter(|name| name.starts_with("utun"))
        .map(str::to_string)
        .collect()
}

#[cfg(target_os = "macos")]
pub fn wait_for_new_utun(before: &BTreeSet<String>) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let added = utun_interfaces()
            .difference(before)
            .cloned()
            .collect::<Vec<_>>();
        if let [interface] = added.as_slice() {
            return interface.clone();
        }
        assert!(
            Instant::now() < deadline,
            "expected exactly one new utun interface, observed {added:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(target_os = "macos")]
pub fn wait_for_interface_removal(interface: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while utun_interfaces().contains(interface) {
        assert!(
            Instant::now() < deadline,
            "utun interface `{interface}` remained after shutdown"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(target_os = "macos")]
pub fn macos_route_journals(state: &Path) -> Vec<PathBuf> {
    journal_files_in(&state.join("macos-routes"))
}
