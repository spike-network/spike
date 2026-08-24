//! Privileged Linux TUN UDP checks, isolated by CI in a network namespace.

#![cfg(target_os = "linux")]

#[path = "support/spike_binary.rs"]
mod test_binary;

use serde_json::Value;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const PRIVILEGED_TEST_ENV: &str = "SPIKE_PRIVILEGED_TESTS";

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(api_port: u16, resolver: SocketAddr) -> Self {
        let path =
            std::env::temp_dir().join(format!("spike-tun-udp-{}-{api_port}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        std::fs::write(
            path.join("Profile.conf"),
            format!(
                "[General]\n\
             loglevel = info\n\
             mixed-port = 0\n\
             hijack-dns = 127.0.0.1:0\n\
             dns-server = {resolver}\n\
             [Rule]\n\
             DOMAIN,fake.example.test,DIRECT\n\
             FINAL,REJECT\n"
            ),
        )
        .unwrap();
        Self(path)
    }
}

struct ResolverServer {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ResolverServer {
    fn start() -> Self {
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
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(error) => panic!("resolver receive failed: {error}"),
                };
                assert!(read >= 16, "short resolver query");
                let qtype = u16::from_be_bytes([query[read - 4], query[read - 3]]);
                let answers = u16::from(qtype == 1);
                let mut response = Vec::with_capacity(read + 16);
                response.extend_from_slice(&query[..2]);
                response.extend_from_slice(&[0x81, 0x80, 0, 1]);
                response.extend_from_slice(&answers.to_be_bytes());
                response.extend_from_slice(&[0, 0, 0, 0]);
                response.extend_from_slice(&query[12..read]);
                if qtype == 1 {
                    response.extend_from_slice(&[
                        0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 1,
                    ]);
                }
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
            thread.join().unwrap();
        }
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct RuntimeChild {
    child: Option<Child>,
    base_url: String,
}

impl RuntimeChild {
    fn spawn(root: &TempRoot, name: &str, api_port: u16) -> Self {
        let child = Command::new(test_binary::spike_binary())
            .arg("--cache-dir")
            .arg(root.0.join("cache"))
            .arg("--state-dir")
            .arg(root.0.join("state"))
            .arg("--runtime-dir")
            .arg(root.0.join("runtime"))
            .args(["run", "--file"])
            .arg(root.0.join("Profile.conf"))
            .args([
                "--api-port",
                &api_port.to_string(),
                "--tun",
                "--tun-name",
                name,
                "--tun-mtu",
                "1500",
                "--tun-address",
                "198.18.0.1/15",
                "--tun-ipv6-address",
                "fd00:6152:6::1/64",
                "--max-connections",
                "1",
                "--udp-session-idle-timeout",
                "1",
                "--shutdown-deadline",
                "5",
            ])
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut runtime = Self {
            child: Some(child),
            base_url: format!("http://127.0.0.1:{api_port}"),
        };
        runtime.wait_for_api(api_port);
        runtime
    }

    fn wait_for_api(&mut self, port: u16) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok() {
                return;
            }
            if let Some(status) = self.child.as_mut().unwrap().try_wait().unwrap() {
                let output = self.child.take().unwrap().wait_with_output().unwrap();
                panic!(
                    "Spike exited before control API startup: {status}: stdout={} stderr={}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            assert!(Instant::now() < deadline, "Spike control API did not start");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn cli_json(&self, arguments: &[&str]) -> Value {
        let output = Command::new(test_binary::spike_binary())
            .args(arguments)
            .args(["--url", &self.base_url, "--json"])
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

    fn dns_fake_ip(&self, name: &str) -> Ipv4Addr {
        let query = self.cli_json(&["dns", "query", name, "--client"]);
        assert_eq!(query["mode"], "client");
        query["addresses"][0].as_str().unwrap().parse().unwrap()
    }

    fn connections(&self) -> Value {
        self.cli_json(&["connection", "list"])
    }

    fn terminate_and_wait(mut self) -> Output {
        let child = self.child.as_ref().unwrap();
        // SAFETY: the child PID belongs to this test and remains alive here.
        let result = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
        assert_eq!(
            result,
            0,
            "send SIGTERM: {}",
            std::io::Error::last_os_error()
        );
        self.child.take().unwrap().wait_with_output().unwrap()
    }
}

impl Drop for RuntimeChild {
    fn drop(&mut self) {
        if std::thread::panicking()
            && let Some(mut child) = self.child.take()
        {
            let _ = child.kill();
            if let Ok(output) = child.wait_with_output() {
                eprintln!(
                    "Spike output after test failure: stdout={} stderr={}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        } else if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct UdpServer {
    address: SocketAddr,
    thread: Option<JoinHandle<()>>,
}

impl UdpServer {
    fn echo() -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let thread = std::thread::spawn(move || {
            let mut buffer = [0u8; 8_192];
            let large_payload = vec![0x5a; 4_000];
            for expected in [
                b"ordinary-one".as_slice(),
                b"ordinary-two".as_slice(),
                large_payload.as_slice(),
            ] {
                let (read, peer) = socket.recv_from(&mut buffer).unwrap();
                assert_eq!(&buffer[..read], expected);
                let mut response = b"echo:".to_vec();
                response.extend_from_slice(expected);
                socket.send_to(&response, peer).unwrap();
            }
        });
        Self {
            address,
            thread: Some(thread),
        }
    }

    fn dns() -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let thread = std::thread::spawn(move || {
            let mut buffer = [0u8; 2048];
            let (read, peer) = socket.recv_from(&mut buffer).unwrap();
            let query = &buffer[..read];
            assert!(query.len() > 12);
            assert_eq!(&query[..2], &[0x4a, 0x71]);
            assert_eq!(&query[4..6], &[0, 1]);

            let mut response = Vec::with_capacity(query.len() + 16);
            response.extend_from_slice(&query[..2]);
            response.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            response.extend_from_slice(&query[12..]);
            response
                .extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 203, 0, 113, 7]);
            socket.send_to(&response, peer).unwrap();
        });
        Self {
            address,
            thread: Some(thread),
        }
    }

    fn finish(mut self) {
        self.thread.take().unwrap().join().unwrap();
    }
}

impl Drop for UdpServer {
    fn drop(&mut self) {
        drop(self.thread.take());
    }
}

fn reserve_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn dns_query() -> Vec<u8> {
    let mut query = vec![0x4a, 0x71, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["example", "test"] {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    query
}

fn connected_client(target: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket.connect(target).unwrap();
    socket
}

fn exchange(socket: &UdpSocket, request: &[u8], phase: &str) -> Vec<u8> {
    socket.send(request).unwrap();
    let mut response = vec![0u8; 8_192];
    let read = socket
        .recv(&mut response)
        .unwrap_or_else(|error| panic!("{phase} response failed: {error}"));
    response.truncate(read);
    response
}

fn wait_for_live_udp(runtime: &RuntimeChild, port: u16, excluded_id: Option<u64>) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let snapshot = runtime.connections();
        if let Some(connection) = snapshot["live"]
            .as_array()
            .unwrap()
            .iter()
            .find(|connection| {
                connection["kind"] == "tun-udp-session"
                    && connection["port"] == port
                    && excluded_id.is_none_or(|id| connection["id"] != id)
            })
        {
            return connection["id"].as_u64().unwrap();
        }
        assert!(Instant::now() < deadline, "TUN UDP flow was not tracked");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_recent(runtime: &RuntimeChild, id: u64) -> Value {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let snapshot = runtime.connections();
        if let Some(record) = snapshot["recent"]
            .as_array()
            .unwrap()
            .iter()
            .find(|record| record["id"] == id)
        {
            return record.clone();
        }
        assert!(Instant::now() < deadline, "UDP session {id} stayed live");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
#[ignore = "requires /dev/net/tun and CAP_NET_ADMIN in an isolated Linux network namespace"]
fn privileged_tun_udp_datagram_dns_and_idle_recovery() {
    assert_eq!(
        std::env::var(PRIVILEGED_TEST_ENV).as_deref(),
        Ok("1"),
        "set {PRIVILEGED_TEST_ENV}=1 only inside a disposable network namespace"
    );
    assert!(std::path::Path::new("/dev/net/tun").exists());

    let api_port = reserve_port();
    let resolver = ResolverServer::start();
    let root = TempRoot::new(api_port, resolver.address);
    let tun_name = format!("spu{:x}", std::process::id());
    assert!(tun_name.len() <= 15);
    let echo_server = UdpServer::echo();
    let dns_server = UdpServer::dns();
    let runtime = RuntimeChild::spawn(&root, &tun_name, api_port);
    let fake_ip = runtime.dns_fake_ip("fake.example.test");

    let echo_client = connected_client(SocketAddr::from((fake_ip, echo_server.address.port())));
    assert_eq!(
        exchange(&echo_client, b"ordinary-one", "initial echo"),
        b"echo:ordinary-one"
    );
    let first_id = wait_for_live_udp(&runtime, echo_server.address.port(), None);
    let dns_client = connected_client(SocketAddr::from((fake_ip, dns_server.address.port())));
    let query = dns_query();
    dns_client
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    dns_client.send(&query).unwrap();
    let mut blocked_response = [0u8; 512];
    let blocked = dns_client.recv(&mut blocked_response).unwrap_err();
    assert!(matches!(
        blocked.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));
    dns_client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let first = wait_for_recent(&runtime, first_id);
    assert_eq!(first["kind"], "tun-udp-session");
    assert_eq!(first["host"], "fake.example.test");
    assert_eq!(first["policy"], "DIRECT");
    assert_eq!(first["ok"], true);

    assert_eq!(
        exchange(&echo_client, b"ordinary-two", "post-idle echo"),
        b"echo:ordinary-two"
    );
    let second_id = wait_for_live_udp(&runtime, echo_server.address.port(), Some(first_id));
    assert_ne!(second_id, first_id);
    let second = wait_for_recent(&runtime, second_id);
    assert_eq!(second["ok"], true);

    let large_payload = vec![0x5a; 4_000];
    let mut expected_large_response = b"echo:".to_vec();
    expected_large_response.extend_from_slice(&large_payload);
    assert_eq!(
        exchange(&echo_client, &large_payload, "fragmented echo"),
        expected_large_response
    );
    let fragmented_id = wait_for_live_udp(&runtime, echo_server.address.port(), Some(second_id));
    let fragmented = wait_for_recent(&runtime, fragmented_id);
    assert_eq!(fragmented["ok"], true);

    let response = exchange(&dns_client, &query, "non-hijacked DNS");
    assert!(response.len() > 12);
    assert_eq!(&response[..4], &[0x4a, 0x71, 0x81, 0x80]);
    assert_eq!(&response[6..8], &[0, 1]);
    assert_eq!(&response[response.len() - 4..], &[203, 0, 113, 7]);
    let dns_id = wait_for_live_udp(&runtime, dns_server.address.port(), None);
    assert_ne!(dns_id, second_id);

    echo_server.finish();
    dns_server.finish();
    let output = runtime.terminate_and_wait();
    assert!(
        output.status.success(),
        "Spike SIGTERM failed ({}): stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let logs = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(logs.contains("Linux TUN forwarding started"));
    assert!(logs.contains("Linux TUN UDP session manager started"));
    assert!(logs.contains("Linux TUN UDP session manager stopped"));
    assert!(logs.contains("Linux TUN forwarding stopped"));
}
