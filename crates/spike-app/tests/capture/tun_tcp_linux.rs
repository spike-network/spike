//! Privileged Linux TUN TCP data-plane checks, isolated by CI in a network namespace.

#![cfg(target_os = "linux")]

#[path = "../support/tun.rs"]
mod tun;

use serde_json::Value;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::process::Output;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tun::{
    ResolverServer, RuntimeChild as SharedRuntimeChild, TempRoot as SharedTempRoot, reserve_port,
    spike_run_command,
};

const PRIVILEGED_TEST_ENV: &str = "SPIKE_PRIVILEGED_TESTS";

struct TempRoot(SharedTempRoot);

impl TempRoot {
    fn new(_api_port: u16, resolver: SocketAddr) -> Self {
        let root = SharedTempRoot::new("spike-tun-tcp");
        root.write_file(
            "Profile.conf",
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
        );
        Self(root)
    }
}

struct RuntimeChild(SharedRuntimeChild);

impl RuntimeChild {
    fn spawn(root: &TempRoot, name: &str, api_port: u16) -> Self {
        let mut command = spike_run_command(&root.0, &root.0.join("Profile.conf"));
        command.args([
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
        ]);
        let mut runtime = SharedRuntimeChild::spawn(&mut command, Some(api_port));
        runtime.wait_for_api(api_port);
        Self(runtime)
    }

    fn dns_fake_ip(&self, name: &str) -> Ipv4Addr {
        self.0.dns_fake_ip(name)
    }

    fn connections(&self) -> Value {
        self.0.connections()
    }

    fn kill_connection(&self, id: u64) -> Value {
        self.0.cli_json(&["connection", "kill", &id.to_string()])
    }

    fn terminate_and_wait(self) -> Output {
        self.0.terminate_and_wait()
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
    let resolver = ResolverServer::start_loopback_a();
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
