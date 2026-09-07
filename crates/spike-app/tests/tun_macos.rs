//! Privileged macOS utun lifecycle and TCP/UDP/DNS data-plane checks.

#![cfg(target_os = "macos")]

#[path = "support/spike_binary.rs"]
mod test_binary;

use std::collections::BTreeSet;
use std::io::{ErrorKind, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket,
};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const PRIVILEGED_TEST_ENV: &str = "SPIKE_MACOS_TUN_TESTS";
const CAPTURED_DNS_V4: Ipv4Addr = Ipv4Addr::new(198, 18, 200, 53);
const CAPTURED_DNS_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x6152, 0, 0, 0, 0, 0, 0x53);
const TEST_NAME_V4: &str = "fake-v4.example.test";
const TEST_NAME_V6: &str = "fake-v6.example.test";

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(api_port: u16, resolver: SocketAddr) -> Self {
        let path =
            std::env::temp_dir().join(format!("spike-tun-macos-{}-{api_port}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        std::fs::write(
            path.join("Profile.conf"),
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
        )
        .unwrap();
        Self(path)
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
    fn spawn(root: &TempRoot, api_port: u16) -> Self {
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

    fn terminate_and_wait(mut self) -> Output {
        let child = self.child.as_ref().unwrap();
        let result = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
        assert_eq!(
            result,
            0,
            "send SIGTERM: {}",
            std::io::Error::last_os_error()
        );
        self.child.take().unwrap().wait_with_output().unwrap()
    }

    fn fake_address(&self, name: &str, query_type: &str) -> IpAddr {
        let output = Command::new(test_binary::spike_binary())
            .args([
                "dns",
                "query",
                name,
                "--type",
                query_type,
                "--client",
                "--url",
                &self.base_url,
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "client DNS query failed ({}): stdout={} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        response["addresses"][0].as_str().unwrap().parse().unwrap()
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
            run_route([
                "add",
                "-net",
                "198.18.0.0/15",
                "-interface",
                &guard.interface,
            ]);
            guard.ipv4 = true;
        }
        if !route_uses_interface(["-inet6", "fd00:6152::53"], &guard.interface) {
            run_route([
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
                        if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                    {
                        continue;
                    }
                    Err(error) => panic!("resolver receive failed: {error}"),
                };
                let response = resolver_response(&query[..read]);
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

fn join_server_thread(thread: JoinHandle<()>) {
    match thread.join() {
        Ok(()) => {}
        Err(_) if std::thread::panicking() => {}
        Err(payload) => std::panic::resume_unwind(payload),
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
    let resolver = ResolverServer::start();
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

fn dns_query(name: &str, id: u16, qtype: u16) -> Vec<u8> {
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

fn dns_query_name(query: &[u8]) -> String {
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

fn first_answer(response: &[u8]) -> IpAddr {
    assert!(response.len() >= 12, "short DNS response");
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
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

fn dns_udp_exchange(target: SocketAddr, query: &[u8]) -> Vec<u8> {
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

fn dns_tcp_exchange(target: SocketAddr, query: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect_timeout(&target, Duration::from_secs(5)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(&(query.len() as u16).to_be_bytes())
        .unwrap();
    stream.write_all(query).unwrap();
    let mut length = [0_u8; 2];
    stream.read_exact(&mut length).unwrap();
    let mut response = vec![0_u8; u16::from_be_bytes(length) as usize];
    stream.read_exact(&mut response).unwrap();
    response
}

fn tcp_exchange(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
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

fn udp_exchange(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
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

fn reserve_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn utun_interfaces() -> BTreeSet<String> {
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

fn wait_for_new_utun(before: &BTreeSet<String>) -> String {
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

fn wait_for_interface_removal(interface: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while utun_interfaces().contains(interface) {
        assert!(
            Instant::now() < deadline,
            "utun interface {interface} remained after shutdown"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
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

fn run_route<const N: usize>(arguments: [&str; N]) {
    let output = Command::new("/sbin/route")
        .env("LC_ALL", "C")
        .arg("-n")
        .args(arguments)
        .output()
        .expect("run route command");
    assert!(
        output.status.success(),
        "route command failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(4096)]).trim()
    );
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
