//! Privileged Linux TUN TCP data-plane checks, isolated by CI in a network namespace.

#![cfg(target_os = "linux")]

#[path = "support/spike_binary.rs"]
mod test_binary;

use serde_json::Value;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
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
            std::env::temp_dir().join(format!("spike-tun-tcp-{}-{api_port}", std::process::id()));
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
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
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
                "fd00:6152:5::1/64",
                "--tcp-idle-timeout",
                "20",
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
        let mut command = Command::new(test_binary::spike_binary());
        command
            .args(arguments)
            .args(["--url", &self.base_url, "--json"]);
        let output = command.output().unwrap();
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

    fn kill_connection(&self, id: u64) -> Value {
        self.cli_json(&["connection", "kill", &id.to_string()])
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
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct TestServer {
    address: SocketAddr,
    thread: Option<JoinHandle<()>>,
    second_received: std::sync::mpsc::Receiver<()>,
}

impl TestServer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let (second_received_tx, second_received) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            for connection_index in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(20)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(20)))
                    .unwrap();
                if connection_index == 0 {
                    std::thread::sleep(Duration::from_millis(150));
                    let mut payload = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        match stream.read(&mut chunk) {
                            Ok(0) => break,
                            Ok(read) => {
                                payload.extend_from_slice(&chunk[..read]);
                                std::thread::sleep(Duration::from_millis(1));
                            }
                            Err(error) => panic!("slow echo read failed: {error}"),
                        }
                    }
                    stream.write_all(&payload).unwrap();
                    stream.shutdown(Shutdown::Write).unwrap();
                } else {
                    let mut payload = [0u8; 9];
                    stream.read_exact(&mut payload).unwrap();
                    assert_eq!(&payload, b"cancel-me");
                    second_received_tx.send(()).unwrap();
                    let mut remainder = Vec::new();
                    match stream.read_to_end(&mut remainder) {
                        Ok(_) => assert!(remainder.is_empty()),
                        Err(error)
                            if matches!(
                                error.kind(),
                                ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
                            ) => {}
                        Err(error) => panic!("cancelled server connection failed: {error}"),
                    }
                }
            }
        });
        Self {
            address,
            thread: Some(thread),
            second_received,
        }
    }

    fn wait_for_second_payload(&self) {
        self.second_received
            .recv_timeout(Duration::from_secs(5))
            .expect("second payload did not reach the outbound server");
    }

    fn finish(mut self) {
        self.thread.take().unwrap().join().unwrap();
    }
}

impl Drop for TestServer {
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
        assert!(Instant::now() < deadline, "connection {id} stayed live");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_live_tun(runtime: &RuntimeChild, excluded_id: Option<u64>) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let snapshot = runtime.connections();
        if let Some(connection) = snapshot["live"]
            .as_array()
            .unwrap()
            .iter()
            .find(|connection| {
                connection["kind"] == "tun-tcp"
                    && excluded_id.is_none_or(|id| connection["id"] != id)
            })
        {
            return connection["id"].as_u64().unwrap();
        }
        assert!(
            Instant::now() < deadline,
            "TUN flow was not tracked: {snapshot}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
#[ignore = "requires /dev/net/tun and CAP_NET_ADMIN in an isolated Linux network namespace"]
fn privileged_tun_tcp_roundtrip_half_close_backpressure_and_cancellation() {
    assert_eq!(
        std::env::var(PRIVILEGED_TEST_ENV).as_deref(),
        Ok("1"),
        "set {PRIVILEGED_TEST_ENV}=1 only inside a disposable network namespace"
    );
    assert!(std::path::Path::new("/dev/net/tun").exists());

    let api_port = reserve_port();
    let resolver = ResolverServer::start();
    let root = TempRoot::new(api_port, resolver.address);
    let tun_name = format!("spt{:x}", std::process::id());
    assert!(tun_name.len() <= 15);
    let server = TestServer::start();
    let runtime = RuntimeChild::spawn(&root, &tun_name, api_port);
    let fake_ip = runtime.dns_fake_ip("fake.example.test");
    assert_eq!(
        u32::from(fake_ip) & 0xfffe_0000,
        u32::from(Ipv4Addr::new(198, 18, 0, 0))
    );
    assert_ne!(fake_ip, Ipv4Addr::new(198, 18, 0, 1));

    let target = SocketAddr::from((fake_ip, server.address.port()));
    let mut stream = TcpStream::connect_timeout(&target, Duration::from_secs(5)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let first_connection_id = wait_for_live_tun(&runtime, None);
    let payload = (0..4 * 1024 * 1024)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    stream.write_all(&payload).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).unwrap();
    assert_eq!(echoed, payload);

    let first = wait_for_recent(&runtime, first_connection_id);
    assert_eq!(first["kind"], "tun-tcp");
    assert_eq!(first["protocol"], "TCP");
    assert_eq!(first["host"], "fake.example.test");
    assert_eq!(first["policy"], "DIRECT");
    assert_eq!(first["ok"], true);

    let mut cancelled = TcpStream::connect_timeout(&target, Duration::from_secs(5)).unwrap();
    cancelled
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    cancelled.write_all(b"cancel-me").unwrap();
    server.wait_for_second_payload();
    let connection_id = wait_for_live_tun(&runtime, Some(first_connection_id));
    let killed = runtime.kill_connection(connection_id);
    assert_eq!(killed["already_requested"], false);
    let mut byte = [0u8; 1];
    match cancelled.read(&mut byte) {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
            ) => {}
        result => panic!("killed TUN connection remained readable: {result:?}"),
    }
    let recent = wait_for_recent(&runtime, connection_id);
    assert_eq!(recent["ok"], false);
    assert_eq!(recent["kill_requested"], true);
    assert!(
        recent["error"]
            .as_str()
            .unwrap()
            .contains("killed by control API")
    );

    drop(cancelled);
    server.finish();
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
    assert!(logs.contains("TUN forwarding started"));
    assert!(logs.contains("TUN forwarding stopped"));
    assert!(logs.contains("shutdown connection drain complete"));
}
