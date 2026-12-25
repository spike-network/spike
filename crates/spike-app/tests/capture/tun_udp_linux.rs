//! Privileged Linux TUN UDP checks, isolated by CI in a network namespace.

#![cfg(target_os = "linux")]

#[path = "../support/tun.rs"]
mod tun;

use serde_json::Value;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::process::Output;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tun::{
    ResolverServer, RuntimeChild as SharedRuntimeChild, TempRoot as SharedTempRoot,
    dns_query as build_dns_query, reserve_port, spike_run_command,
};

const PRIVILEGED_TEST_ENV: &str = "SPIKE_PRIVILEGED_TESTS";

struct TempRoot(SharedTempRoot);

impl TempRoot {
    fn new(_api_port: u16, resolver: SocketAddr) -> Self {
        let root = SharedTempRoot::new("spike-tun-udp");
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
            "fd00:6152:6::1/64",
            "--max-connections",
            "1",
            "--udp-session-idle-timeout",
            "1",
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

    fn terminate_and_wait(self) -> Output {
        self.0.terminate_and_wait()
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

fn dns_query() -> Vec<u8> {
    build_dns_query("example.test", 0x4a71, 1)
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
    let resolver = ResolverServer::start_loopback_a();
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
    assert!(logs.contains("TUN forwarding started"));
    assert!(logs.contains("TUN UDP session manager started"));
    assert!(logs.contains("TUN UDP session manager stopped"));
    assert!(logs.contains("TUN forwarding stopped"));
}
