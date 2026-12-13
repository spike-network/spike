//! Privileged macOS utun lifecycle and TCP/UDP/DNS data-plane checks.

#![cfg(target_os = "macos")]

#[path = "support/tun.rs"]
mod tun;

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;
use tun::{
    ResolverServer, RuntimeChild as SharedRuntimeChild, TempRoot as SharedTempRoot, dns_query,
    dns_query_name, dns_tcp_exchange, dns_udp_exchange, first_ip_answer as first_answer,
    join_server_thread, reserve_port, route_ok, spike_run_command, tcp_exchange, udp_exchange,
    utun_interfaces, wait_for_interface_removal, wait_for_new_utun,
};

const PRIVILEGED_TEST_ENV: &str = "SPIKE_MACOS_TUN_TESTS";
const CAPTURED_DNS_V4: Ipv4Addr = Ipv4Addr::new(198, 18, 200, 53);
const CAPTURED_DNS_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x6152, 0, 0, 0, 0, 0, 0x53);
const TEST_NAME_V4: &str = "fake-v4.example.test";
const TEST_NAME_V6: &str = "fake-v6.example.test";

struct TempRoot(SharedTempRoot);

impl TempRoot {
    fn new(_api_port: u16, resolver: SocketAddr) -> Self {
        let root = SharedTempRoot::new("spike-tun-macos");
        root.write_file(
            "Profile.conf",
            format!(
                "[General]\n\
                 loglevel = info\n\
                 mixed-port = 0\n\
                 ipv6 = true\n\
                 ipv6-vif = always\n\
                 hijack-dns = *:53\n\
                 dns-server = {resolver}\n\
                 [Rule]\n\
                 DOMAIN,{TEST_NAME_V4},DIRECT\n\
                 DOMAIN,{TEST_NAME_V6},DIRECT\n\
                 FINAL,REJECT\n"
            ),
        );
        Self(root)
    }
}

struct RuntimeChild(SharedRuntimeChild);

impl RuntimeChild {
    fn spawn(root: &TempRoot, api_port: u16) -> Self {
        let mut command = spike_run_command(&root.0, &root.0.join("Profile.conf"));
        command.args([
            "--api-port",
            &api_port.to_string(),
            "--tun",
            "--tun-name",
            "spike0",
            "--tun-mtu",
            "1500",
            "--tun-address",
            "198.18.0.1/15",
            "--tun-ipv6-address",
            "fd00:6152::1/64",
            "--udp-session-idle-timeout",
            "1",
            "--shutdown-deadline",
            "5",
        ]);
        let mut runtime = SharedRuntimeChild::spawn(&mut command, Some(api_port));
        runtime.wait_for_api(api_port);
        Self(runtime)
    }

    fn terminate_and_wait(self) -> Output {
        self.0.terminate_and_wait()
    }

    fn fake_address(&self, name: &str, query_type: &str) -> IpAddr {
        self.0.fake_address(name, query_type)
    }
}

struct RouteGuard {
    interface: String,
    ipv4: bool,
    ipv6: bool,
}

impl RouteGuard {
    fn install(interface: String) -> Self {
        let mut guard = Self {
            interface,
            ipv4: false,
            ipv6: false,
        };
        if !route_uses_interface(["-inet", "198.18.200.53"], &guard.interface) {
            route_ok(&[
                "add",
                "-net",
                "198.18.0.0/15",
                "-interface",
                &guard.interface,
            ]);
            guard.ipv4 = true;
        }
        if !route_uses_interface(["-inet6", "fd00:6152::53"], &guard.interface) {
            route_ok(&[
                "add",
                "-inet6",
                "fd00:6152::/64",
                "-interface",
                &guard.interface,
            ]);
            guard.ipv6 = true;
        }
        guard
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        if self.ipv6 {
            let _ = Command::new("/sbin/route")
                .env("LC_ALL", "C")
                .args([
                    "-n",
                    "delete",
                    "-inet6",
                    "fd00:6152::/64",
                    "-interface",
                    &self.interface,
                ])
                .output();
        }
        if self.ipv4 {
            let _ = Command::new("/sbin/route")
                .env("LC_ALL", "C")
                .args([
                    "-n",
                    "delete",
                    "-net",
                    "198.18.0.0/15",
                    "-interface",
                    &self.interface,
                ])
                .output();
        }
    }
}

struct TcpEchoServer {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl TcpEchoServer {
    fn start(address: SocketAddr) -> Self {
        let listener = TcpListener::bind(address).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                let (mut stream, _) = match listener.accept() {
                    Ok(accepted) => accepted,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(error) => panic!("TCP echo accept failed: {error}"),
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut payload = Vec::new();
                stream.read_to_end(&mut payload).unwrap();
                stream.write_all(&payload).unwrap();
            }
        });
        Self {
            address,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for TcpEchoServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            join_server_thread(thread);
        }
    }
}

struct UdpEchoServer {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl UdpEchoServer {
    fn start(address: SocketAddr) -> Self {
        let socket = UdpSocket::bind(address).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            let mut payload = [0_u8; 2048];
            while !thread_stop.load(Ordering::Relaxed) {
                let (read, peer) = match socket.recv_from(&mut payload) {
                    Ok(received) => received,
                    Err(error)
                        if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                    {
                        continue;
                    }
                    Err(error) => panic!("UDP echo receive failed: {error}"),
                };
                socket.send_to(&payload[..read], peer).unwrap();
            }
        });
        Self {
            address,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for UdpEchoServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            join_server_thread(thread);
        }
    }
}

#[test]
#[ignore = "requires root and temporary host routes on macOS"]
fn privileged_macos_tun_tcp_udp_dns_and_lifecycle() {
    assert_eq!(
        std::env::var(PRIVILEGED_TEST_ENV).as_deref(),
        Ok("1"),
        "set {PRIVILEGED_TEST_ENV}=1 only for an isolated local macOS TUN test"
    );
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "macOS TUN test must run as root"
    );
    assert!(
        !reserved_routes_present(),
        "reserved macOS TUN test routes already exist"
    );

    let interfaces_before = utun_interfaces();
    let api_port = reserve_port();
    let resolver = ResolverServer::start_with_handler(resolver_response);
    let root = TempRoot::new(api_port, resolver.address);
    let tcp_v4 = TcpEchoServer::start(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let tcp_v6 = TcpEchoServer::start(SocketAddr::from((Ipv6Addr::LOCALHOST, 0)));
    let udp_v4 = UdpEchoServer::start(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let udp_v6 = UdpEchoServer::start(SocketAddr::from((Ipv6Addr::LOCALHOST, 0)));
    let runtime = RuntimeChild::spawn(&root, api_port);
    let interface = wait_for_new_utun(&interfaces_before);
    let routes = RouteGuard::install(interface.clone());

    let allocated_v4 = runtime.fake_address(TEST_NAME_V4, "a");
    let allocated_v6 = runtime.fake_address(TEST_NAME_V6, "aaaa");

    let query_a = dns_query(TEST_NAME_V4, 0x4101, 1);
    let udp_a = dns_udp_exchange(SocketAddr::from((CAPTURED_DNS_V4, 53)), &query_a);
    let fake_v4 = match first_answer(&udp_a) {
        IpAddr::V4(address) => address,
        other => panic!("expected fake IPv4 answer, got {other}"),
    };
    assert_eq!(u32::from(fake_v4) & 0xfffe_0000, 0xc612_0000);
    assert_eq!(allocated_v4, IpAddr::V4(fake_v4));
    let tcp_a = dns_tcp_exchange(SocketAddr::from((CAPTURED_DNS_V4, 53)), &query_a);
    assert_eq!(first_answer(&tcp_a), IpAddr::V4(fake_v4));

    let query_aaaa = dns_query(TEST_NAME_V6, 0x6101, 28);
    let udp_aaaa = dns_udp_exchange(SocketAddr::from((CAPTURED_DNS_V6, 53)), &query_aaaa);
    let fake_v6 = match first_answer(&udp_aaaa) {
        IpAddr::V6(address) => address,
        other => panic!("expected fake IPv6 answer, got {other}"),
    };
    assert_eq!(fake_v6.segments()[..2], [0xfd00, 0x6152]);
    assert_eq!(allocated_v6, IpAddr::V6(fake_v6));
    let tcp_aaaa = dns_tcp_exchange(SocketAddr::from((CAPTURED_DNS_V6, 53)), &query_aaaa);
    assert_eq!(first_answer(&tcp_aaaa), IpAddr::V6(fake_v6));

    assert_eq!(
        tcp_exchange(
            SocketAddr::from((fake_v4, tcp_v4.address.port())),
            b"tcp-v4"
        ),
        b"tcp-v4"
    );
    assert_eq!(
        tcp_exchange(
            SocketAddr::from((fake_v6, tcp_v6.address.port())),
            b"tcp-v6"
        ),
        b"tcp-v6"
    );
    assert_eq!(
        udp_exchange(
            SocketAddr::from((fake_v4, udp_v4.address.port())),
            b"udp-v4"
        ),
        b"udp-v4"
    );
    assert_eq!(
        udp_exchange(
            SocketAddr::from((fake_v6, udp_v6.address.port())),
            b"udp-v6"
        ),
        b"udp-v6"
    );

    drop(routes);
    let output = runtime.terminate_and_wait();
    assert!(
        output.status.success(),
        "Spike SIGTERM failed ({}): stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    wait_for_interface_removal(&interface);
    assert_eq!(utun_interfaces(), interfaces_before);
    assert!(
        !reserved_routes_present(),
        "test routes remained after cleanup"
    );
}

fn resolver_response(query: &[u8]) -> Vec<u8> {
    assert!(query.len() >= 16, "short resolver query");
    let qtype = u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]]);
    let name = dns_query_name(query);
    let answer = match (name.as_str(), qtype) {
        (TEST_NAME_V4, 1) => Some(&[127, 0, 0, 1][..]),
        (TEST_NAME_V6, 28) => Some(&Ipv6Addr::LOCALHOST.octets()[..]),
        (_, 1 | 28) => None,
        (_, other) => panic!("unexpected resolver query type {other}"),
    };
    let mut response = Vec::with_capacity(query.len() + answer.map_or(0, <[u8]>::len) + 12);
    response.extend_from_slice(&query[..2]);
    response.extend_from_slice(&[0x81, 0x80, 0, 1, 0, u8::from(answer.is_some()), 0, 0, 0, 0]);
    response.extend_from_slice(&query[12..]);
    if let Some(answer) = answer {
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&qtype.to_be_bytes());
        response.extend_from_slice(&[0, 1, 0, 0, 0, 30]);
        response.extend_from_slice(&(answer.len() as u16).to_be_bytes());
        response.extend_from_slice(answer);
    }
    response
}

fn reserved_routes_present() -> bool {
    ["inet", "inet6"].into_iter().any(|family| {
        let output = Command::new("/usr/sbin/netstat")
            .env("LC_ALL", "C")
            .args(["-rn", "-f", family])
            .output()
            .expect("run netstat route snapshot");
        assert!(output.status.success(), "netstat route snapshot failed");
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .any(|destination| match family {
                "inet" => matches!(destination, "198.18/15" | "198.18.0.0/15"),
                "inet6" => destination == "fd00:6152::/64",
                _ => false,
            })
    })
}

fn route_uses_interface<const N: usize>(target: [&str; N], interface: &str) -> bool {
    let output = Command::new("/sbin/route")
        .env("LC_ALL", "C")
        .args(["-n", "get"])
        .args(target)
        .output()
        .expect("query route");
    output.status.success()
        && String::from_utf8_lossy(&output.stdout).lines().any(|line| {
            line.trim()
                .strip_prefix("interface:")
                .is_some_and(|name| name.trim() == interface)
        })
}
