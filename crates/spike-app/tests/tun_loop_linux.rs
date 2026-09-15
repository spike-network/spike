//! Privileged Linux TUN outbound loop-exclusion checks with a peer namespace.

#![cfg(target_os = "linux")]

#[path = "support/spike_binary.rs"]
mod test_binary;

use serde_json::Value;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, TcpStream, UdpSocket};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

const PRIVILEGED_TEST_ENV: &str = "SPIKE_PRIVILEGED_TESTS";
const PEER_ADDRESS_ENV: &str = "SPIKE_LOOP_PEER_ADDRESS";
const PEER_ADDRESS_V6_ENV: &str = "SPIKE_LOOP_PEER_ADDRESS_V6";
const ADVERTISE_ADDRESS_ENV: &str = "SPIKE_LOOP_ADVERTISE_ADDRESS";
const PEER_INTERFACE_ENV: &str = "SPIKE_LOOP_PEER_INTERFACE";
const GATEWAY_INTERFACE_ENV: &str = "SPIKE_LOOP_GATEWAY_INTERFACE";
const GATEWAY_CLIENT_NAMESPACE_ENV: &str = "SPIKE_LOOP_GATEWAY_CLIENT_NAMESPACE";
const READY_FILE_ENV: &str = "SPIKE_LOOP_READY_FILE";
const REFRESH_FILE_ENV: &str = "SPIKE_LOOP_REFRESH_FILE";
const CLIENT_HELPER_ENV: &str = "SPIKE_LOOP_CLIENT_HELPER";
const GATEWAY_CLIENT_HELPER_ENV: &str = "SPIKE_LOOP_GATEWAY_CLIENT_HELPER";
const GATEWAY_CLIENT_PHASE_ENV: &str = "SPIKE_LOOP_GATEWAY_CLIENT_PHASE";
const PROXY_PORT: u16 = 18_080;
const PROVIDER_PORT: u16 = 18_081;
const UDP_PORT: u16 = 18_082;
const DNS_PORT: u16 = 15_353;
const SPIKE_ROUTE_PROTOCOL: &str = "242";
const TUNNEL_PAYLOAD: &[u8] = b"spike-loop-exclusion-round-trip";
const GATEWAY_TCP_TARGET: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 80);
const GATEWAY_DNS_TARGET: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 53);
const GATEWAY_TCP_TARGET_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x202, 0, 0, 0, 0, 0x80);
const GATEWAY_DNS_TARGET_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x202, 0, 0, 0, 0, 0x53);
const REJECT_TARGET_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x201, 0, 0, 0, 0, 0x77);

struct TempRoot(PathBuf);

struct RemoveFile(PathBuf);

impl Drop for RemoveFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

impl TempRoot {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "spike-tun-loop-{}-{}",
            std::process::id(),
            reserve_port()
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn profile(&self) -> PathBuf {
        self.0.join("Profile.conf")
    }

    fn state(&self) -> PathBuf {
        self.0.join("state")
    }

    fn write_profile(&self, peer: Ipv4Addr, icmp_forwarding: bool) {
        std::fs::write(
            self.profile(),
            format!(
                "[General]\n\
                 loglevel = info\n\
                 icmp-forwarding = {icmp_forwarding}\n\
                 ipv6 = true\n\
                 ipv6-vif = always\n\
                 read-etc-hosts = false\n\
                 hijack-dns = *:53\n\
                 dns-server = {peer}:{DNS_PORT}\n\
                 [Proxy Group]\n\
                 Remote = select, policy-path=http://{peer}:{PROVIDER_PORT}/policies, update-interval=1\n\
                 [Rule]\n\
                 IP-CIDR6,2001:db8:201::/64,REJECT\n\
                 DEST-PORT,{UDP_PORT},DIRECT\n\
                 FINAL,Remote\n"
            ),
        )
        .unwrap();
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
    mixed_port: u16,
}

impl RuntimeChild {
    fn spawn(
        root: &TempRoot,
        tun_name: &str,
        table: u32,
        priority: u32,
        gateway_interface: &str,
    ) -> Self {
        let mixed_port = reserve_port();
        let api_port = reserve_port();
        let child = Command::new(test_binary::spike_binary())
            .arg("--cache-dir")
            .arg(root.0.join("cache"))
            .arg("--state-dir")
            .arg(root.state())
            .arg("--runtime-dir")
            .arg(root.0.join("runtime"))
            .args(["run", "--file"])
            .arg(root.profile())
            .args([
                "--listen",
                "127.0.0.1",
                "--mixed-port",
                &mixed_port.to_string(),
                "--api-port",
                &api_port.to_string(),
                "--tun",
                "--tun-name",
                tun_name,
                "--tun-address",
                "198.20.0.1/30",
                "--tun-ipv6-address",
                "fd00:6152:20::1/64",
                "--tun-auto-route",
                "--tun-route-table",
                &table.to_string(),
                "--tun-route-priority",
                &priority.to_string(),
                "--gateway-interface",
                gateway_interface,
                "--gateway-client-cidr",
                "10.201.0.0/30",
                "--gateway-client-cidr",
                "2001:db8:201::/64",
                "--shutdown-deadline",
                "2",
            ])
            .env("NO_COLOR", "1")
            .env("NO_PROXY", "*")
            .env("no_proxy", "*")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut runtime = Self {
            child: Some(child),
            base_url: format!("http://127.0.0.1:{api_port}"),
            mixed_port,
        };
        runtime.wait_for_api(api_port);
        runtime
    }

    fn wait_for_api(&mut self, port: u16) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok() {
                return;
            }
            self.assert_running("control API startup");
            assert!(Instant::now() < deadline, "Spike control API did not start");
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn assert_running(&mut self, operation: &str) {
        if let Some(status) = self.child.as_mut().unwrap().try_wait().unwrap() {
            let output = self.child.take().unwrap().wait_with_output().unwrap();
            panic!(
                "Spike exited during {operation}: {status}: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    fn control_json(&self, command: &[&str]) -> Value {
        let mut arguments = command.to_vec();
        arguments.extend_from_slice(&["--url", &self.base_url, "--json"]);
        let output = Command::new(test_binary::spike_binary())
            .args(arguments)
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

    fn reload(&self) -> Output {
        Command::new(test_binary::spike_binary())
            .args(["reload", "--url", &self.base_url])
            .output()
            .unwrap()
    }

    fn terminate(mut self) -> Output {
        let child = self.child.as_ref().unwrap();
        // SAFETY: the PID belongs to the live child held by this guard.
        assert_eq!(
            unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) },
            0
        );
        self.child.take().unwrap().wait_with_output().unwrap()
    }
}

impl Drop for RuntimeChild {
    fn drop(&mut self) {
        let Some(child) = self.child.as_mut() else {
            return;
        };
        // SAFETY: the PID belongs to this child.
        let _ = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut force_kill = false;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                _ => {
                    force_kill = true;
                    break;
                }
            }
        }
        if force_kill {
            let _ = child.kill();
        }
        let output = self.child.take().unwrap().wait_with_output();
        if std::thread::panicking()
            && let Ok(output) = output
        {
            eprintln!(
                "Spike failure logs: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

fn reserve_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn required_path(variable: &str) -> PathBuf {
    let path =
        PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| panic!("set {variable}")));
    assert!(path.is_absolute(), "{variable} must be absolute");
    path
}

fn required_peer() -> Ipv4Addr {
    std::env::var(PEER_ADDRESS_ENV)
        .unwrap_or_else(|_| panic!("set {PEER_ADDRESS_ENV}"))
        .parse()
        .unwrap()
}

fn required_peer_v6() -> Ipv6Addr {
    std::env::var(PEER_ADDRESS_V6_ENV)
        .unwrap_or_else(|_| panic!("set {PEER_ADDRESS_V6_ENV}"))
        .parse()
        .unwrap()
}

fn advertised_peer(bind: Ipv4Addr) -> Ipv4Addr {
    std::env::var(ADVERTISE_ADDRESS_ENV)
        .map(|value| value.parse().unwrap())
        .unwrap_or(bind)
}

fn assert_privileged_environment() {
    assert_eq!(
        std::env::var(PRIVILEGED_TEST_ENV).as_deref(),
        Ok("1"),
        "set {PRIVILEGED_TEST_ENV}=1 only inside disposable network namespaces"
    );
}

fn read_http_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 1024];
    while !bytes.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = stream.read(&mut buffer).unwrap();
        if read == 0 {
            return bytes;
        }
        bytes.extend_from_slice(&buffer[..read]);
        assert!(bytes.len() <= 16 * 1024, "HTTP request head is too large");
    }
    bytes
}

fn provider_server(
    bind: Ipv4Addr,
    advertised: Ipv4Addr,
    refresh_gate: PathBuf,
    stop: Arc<AtomicBool>,
    refreshed: Arc<AtomicU64>,
) -> std::thread::JoinHandle<()> {
    let listener = TcpListener::bind((bind, PROVIDER_PORT)).unwrap();
    listener.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    let request = read_http_head(&mut stream);
                    if request.is_empty() {
                        continue;
                    }
                    assert!(
                        String::from_utf8_lossy(&request).starts_with("GET /policies "),
                        "unexpected provider request: {}",
                        String::from_utf8_lossy(&request)
                    );
                    let after_route = refresh_gate.exists();
                    let member = if after_route {
                        refreshed.fetch_add(1, Ordering::Relaxed);
                        "Provider-B"
                    } else {
                        "Provider-A"
                    };
                    let body = format!("{member} = http, {advertised}, {PROXY_PORT}\n");
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(response.as_bytes()).unwrap();
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("provider accept failed: {error}"),
            }
        }
    })
}

fn proxy_server(
    peer: Ipv4Addr,
    stop: Arc<AtomicBool>,
    completed: Arc<AtomicU64>,
    provider_proxied: Arc<AtomicU64>,
) -> std::thread::JoinHandle<()> {
    let listener = TcpListener::bind((peer, PROXY_PORT)).unwrap();
    listener.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let request = read_http_head(&mut stream);
                    if request.is_empty() {
                        continue;
                    }
                    let request = String::from_utf8_lossy(&request);
                    if request.starts_with(&format!("CONNECT {peer}:{PROVIDER_PORT} ")) {
                        stream
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .unwrap();
                        let mut upstream = TcpStream::connect((peer, PROVIDER_PORT)).unwrap();
                        upstream
                            .set_read_timeout(Some(Duration::from_secs(5)))
                            .unwrap();
                        upstream
                            .set_write_timeout(Some(Duration::from_secs(5)))
                            .unwrap();
                        let provider_request = read_http_head(&mut stream);
                        upstream.write_all(&provider_request).unwrap();
                        let mut response = Vec::new();
                        upstream.read_to_end(&mut response).unwrap();
                        stream.write_all(&response).unwrap();
                        provider_proxied.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    assert!(
                        request.starts_with("CONNECT loop-target.invalid:443 ")
                            || request.starts_with(&format!("CONNECT {GATEWAY_TCP_TARGET}:443 "))
                            || request
                                .starts_with(&format!("CONNECT [{GATEWAY_TCP_TARGET_V6}]:443 ")),
                        "unexpected proxy request: {}",
                        request
                    );
                    stream
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .unwrap();
                    let mut payload = vec![0_u8; TUNNEL_PAYLOAD.len()];
                    stream.read_exact(&mut payload).unwrap();
                    assert_eq!(payload, TUNNEL_PAYLOAD);
                    stream.write_all(&payload).unwrap();
                    completed.fetch_add(1, Ordering::Relaxed);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("proxy accept failed: {error}"),
            }
        }
    })
}

fn dns_server(
    peer: Ipv4Addr,
    stop: Arc<AtomicBool>,
    completed: Arc<AtomicU64>,
) -> std::thread::JoinHandle<()> {
    let socket = UdpSocket::bind((peer, DNS_PORT)).unwrap();
    socket.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let mut buffer = [0_u8; 2048];
        while !stop.load(Ordering::Relaxed) {
            match socket.recv_from(&mut buffer) {
                Ok((read, source)) => {
                    let query = &buffer[..read];
                    assert!(query.len() > 16, "short DNS query");
                    assert_eq!(&query[4..6], &[0, 1]);
                    let question_end = dns_question_end(query);
                    let qtype = u16::from_be_bytes(
                        query[question_end - 4..question_end - 2]
                            .try_into()
                            .unwrap(),
                    );
                    let mut response = Vec::with_capacity(question_end + 28);
                    response.extend_from_slice(&query[..2]);
                    response.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                    response.extend_from_slice(&query[12..question_end]);
                    response.extend_from_slice(&[0xc0, 0x0c]);
                    response.extend_from_slice(&qtype.to_be_bytes());
                    response.extend_from_slice(&[0, 1, 0, 0, 0, 30]);
                    match qtype {
                        1 => response.extend_from_slice(&[0, 4, 203, 0, 113, 9]),
                        28 => response.extend_from_slice(&[
                            0, 16, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9,
                        ]),
                        other => panic!("unexpected DNS query type {other}"),
                    }
                    socket.send_to(&response, source).unwrap();
                    completed.fetch_add(1, Ordering::Relaxed);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("DNS receive failed: {error}"),
            }
        }
    })
}

fn udp_server(
    bind: SocketAddr,
    stop: Arc<AtomicBool>,
    completed: Arc<AtomicU64>,
) -> std::thread::JoinHandle<()> {
    let socket = UdpSocket::bind(bind).unwrap();
    socket.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let mut buffer = [0_u8; 2048];
        while !stop.load(Ordering::Relaxed) {
            match socket.recv_from(&mut buffer) {
                Ok((read, source)) => {
                    socket.send_to(&buffer[..read], source).unwrap();
                    completed.fetch_add(1, Ordering::Relaxed);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("UDP receive failed: {error}"),
            }
        }
    })
}

fn dns_question_end(query: &[u8]) -> usize {
    let mut cursor = 12;
    loop {
        let length = usize::from(*query.get(cursor).expect("DNS question name ended early"));
        cursor += 1;
        if length == 0 {
            break;
        }
        assert!(length <= 63, "invalid DNS label length");
        cursor = cursor.checked_add(length).unwrap();
        assert!(cursor <= query.len(), "DNS label exceeded query");
    }
    let end = cursor.checked_add(4).unwrap();
    assert!(end <= query.len(), "DNS question type/class ended early");
    end
}

#[test]
#[ignore = "runs as the reference endpoint inside a disposable peer network namespace"]
fn privileged_loop_peer_services() {
    assert_privileged_environment();
    let peer = required_peer();
    let peer_v6 = required_peer_v6();
    let advertised = advertised_peer(peer);
    let ready_file = required_path(READY_FILE_ENV);
    let _ready_cleanup = RemoveFile(ready_file.clone());
    let refresh_gate = required_path(REFRESH_FILE_ENV);
    assert!(!refresh_gate.exists(), "refresh gate must start absent");

    let stop = Arc::new(AtomicBool::new(false));
    let proxy_completed = Arc::new(AtomicU64::new(0));
    let dns_completed = Arc::new(AtomicU64::new(0));
    let udp_completed = Arc::new(AtomicU64::new(0));
    let provider_refreshed = Arc::new(AtomicU64::new(0));
    let provider_proxied = Arc::new(AtomicU64::new(0));
    let provider = provider_server(
        peer,
        advertised,
        refresh_gate,
        Arc::clone(&stop),
        Arc::clone(&provider_refreshed),
    );
    let proxy = proxy_server(
        peer,
        Arc::clone(&stop),
        Arc::clone(&proxy_completed),
        Arc::clone(&provider_proxied),
    );
    let dns = dns_server(peer, Arc::clone(&stop), Arc::clone(&dns_completed));
    let udp_v4 = udp_server(
        SocketAddr::from((peer, UDP_PORT)),
        Arc::clone(&stop),
        Arc::clone(&udp_completed),
    );
    let udp_v6 = udp_server(
        SocketAddr::V6(SocketAddrV6::new(peer_v6, UDP_PORT, 0, 0)),
        Arc::clone(&stop),
        Arc::clone(&udp_completed),
    );
    std::fs::write(&ready_file, b"ready\n").unwrap();

    let deadline = Instant::now() + Duration::from_secs(45);
    while proxy_completed.load(Ordering::Relaxed) < 7
        || dns_completed.load(Ordering::Relaxed) < 4
        || udp_completed.load(Ordering::Relaxed) < 6
        || provider_refreshed.load(Ordering::Relaxed) == 0
        || provider_proxied.load(Ordering::Relaxed) == 0
    {
        assert!(
            Instant::now() < deadline,
            "peer services timed out: proxy={} dns={} udp={} refresh={} provider_proxy={}",
            proxy_completed.load(Ordering::Relaxed),
            dns_completed.load(Ordering::Relaxed),
            udp_completed.load(Ordering::Relaxed),
            provider_refreshed.load(Ordering::Relaxed),
            provider_proxied.load(Ordering::Relaxed)
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    stop.store(true, Ordering::Relaxed);
    provider.join().unwrap();
    proxy.join().unwrap();
    dns.join().unwrap();
    udp_v4.join().unwrap();
    udp_v6.join().unwrap();
}

fn group_members(groups: &Value) -> Vec<String> {
    groups["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["name"] == "Remote")
        .unwrap()["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|member| member.as_str().unwrap().to_string())
        .collect()
}

fn wait_for_group_members(runtime: &mut RuntimeChild, expected: &[&str], operation: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let groups = runtime.control_json(&["group", "list"]);
        let members = group_members(&groups);
        if members.len() == expected.len()
            && members
                .iter()
                .zip(expected)
                .all(|(actual, expected)| actual == expected)
        {
            return;
        }
        runtime.assert_running(operation);
        assert!(Instant::now() < deadline, "{operation} timed out");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn wait_for_provider_refresh(runtime: &mut RuntimeChild) {
    wait_for_group_members(runtime, &["Provider-B"], "provider refresh");
    let status = runtime.control_json(&["status"]);
    assert!(
        status["provider_refresh"]["successes_total"]
            .as_u64()
            .is_some_and(|count| count >= 1)
    );
}

fn assert_uid_bypass_rules(priority: u32) {
    // SAFETY: geteuid has no preconditions and does not mutate process state.
    let uid = unsafe { libc::geteuid() };
    for family in ["-4", "-6"] {
        let rules: Vec<Value> =
            serde_json::from_slice(&ip_ok(&["-json", family, "rule", "show"]).stdout).unwrap();
        assert!(rules.iter().any(|rule| {
            number(rule.get("priority")) == Some(priority)
                && number(rule.get("uid_start")) == Some(uid)
                && number(rule.get("uid_end")) == Some(uid)
                && table(rule.get("table")) == Some(254)
                && rule.get("protocol").and_then(Value::as_str) == Some(SPIKE_ROUTE_PROTOCOL)
        }));
    }
}

fn assert_peer_uses_main_route(peer: Ipv4Addr, interface: &str) {
    let routes: Vec<Value> =
        serde_json::from_slice(&ip_ok(&["-json", "-4", "route", "get", &peer.to_string()]).stdout)
            .unwrap();
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0]["dev"], interface);
}

fn assert_peer_v6_uses_main_route(peer: Ipv6Addr, interface: &str) {
    let routes: Vec<Value> =
        serde_json::from_slice(&ip_ok(&["-json", "-6", "route", "get", &peer.to_string()]).stdout)
            .unwrap();
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0]["dev"], interface);
}

fn query_dns(runtime: &RuntimeChild) {
    let output = Command::new(test_binary::spike_binary())
        .args([
            "dns",
            "query",
            "loop-exclusion.invalid",
            "--type",
            "A",
            "--url",
            &runtime.base_url,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "DNS query failed ({}): stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let response: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["addresses"], serde_json::json!(["203.0.113.9"]));
    assert_eq!(response["source"], "plain");
}

fn proxy_round_trip(runtime: &RuntimeChild) {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, runtime.mixed_port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .write_all(
            b"CONNECT loop-target.invalid:443 HTTP/1.1\r\nHost: loop-target.invalid:443\r\n\r\n",
        )
        .unwrap();
    let response = read_http_head(&mut stream);
    assert!(
        String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200"),
        "unexpected Spike CONNECT response: {}",
        String::from_utf8_lossy(&response)
    );
    stream.write_all(TUNNEL_PAYLOAD).unwrap();
    let mut echoed = vec![0_u8; TUNNEL_PAYLOAD.len()];
    stream.read_exact(&mut echoed).unwrap();
    assert_eq!(echoed, TUNNEL_PAYLOAD);
}

fn run_icmp_client(peer: Ipv4Addr, peer_v6: Ipv6Addr, expect_success: bool) {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "privileged_tun_unprivileged_icmp_client",
            "--nocapture",
        ])
        .env(CLIENT_HELPER_ENV, "1")
        .env(PEER_ADDRESS_ENV, peer.to_string())
        .env(PEER_ADDRESS_V6_ENV, peer_v6.to_string())
        .env(
            "SPIKE_LOOP_ICMP_EXPECT_SUCCESS",
            if expect_success { "1" } else { "0" },
        )
        .uid(65_534)
        .gid(65_534)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "ICMP client failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn ping(address: &str, ipv6: bool) -> Output {
    let mut command = Command::new("ping");
    if ipv6 {
        command.arg("-6");
    } else {
        command.arg("-4");
    }
    command
        .args(["-c", "1", "-W", "1", address])
        .output()
        .unwrap()
}

fn gateway_client_round_trip() {
    assert_eq!(std::env::var(GATEWAY_CLIENT_HELPER_ENV).as_deref(), Ok("1"));
    let peer = required_peer();
    let peer_v6 = required_peer_v6();
    let phase = std::env::var(GATEWAY_CLIENT_PHASE_ENV)
        .unwrap_or_else(|_| panic!("set {GATEWAY_CLIENT_PHASE_ENV}"));

    for target in [
        SocketAddr::from((GATEWAY_TCP_TARGET, 443)),
        SocketAddr::V6(SocketAddrV6::new(GATEWAY_TCP_TARGET_V6, 443, 0, 0)),
    ] {
        gateway_tcp_round_trip(target);
    }

    let udp_v4 = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    gateway_udp_round_trip(&udp_v4, SocketAddr::from((peer, UDP_PORT)));
    gateway_dns_round_trip(
        &udp_v4,
        SocketAddr::from((GATEWAY_DNS_TARGET, 53)),
        &phase,
        "v4",
    );

    let udp_v6 = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).unwrap();
    gateway_udp_round_trip(
        &udp_v6,
        SocketAddr::V6(SocketAddrV6::new(peer_v6, UDP_PORT, 0, 0)),
    );
    gateway_dns_round_trip(
        &udp_v6,
        SocketAddr::V6(SocketAddrV6::new(GATEWAY_DNS_TARGET_V6, 53, 0, 0)),
        &phase,
        "v6",
    );
}

fn gateway_tcp_round_trip(target: SocketAddr) {
    let mut stream = TcpStream::connect(target).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(TUNNEL_PAYLOAD).unwrap();
    let mut echoed = vec![0_u8; TUNNEL_PAYLOAD.len()];
    stream.read_exact(&mut echoed).unwrap();
    assert_eq!(echoed, TUNNEL_PAYLOAD);
}

fn gateway_udp_round_trip(udp: &UdpSocket, target: SocketAddr) {
    udp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    udp.send_to(TUNNEL_PAYLOAD, target).unwrap();
    let mut response = [0_u8; 128];
    let (read, source) = udp.recv_from(&mut response).unwrap();
    assert_eq!(source, target);
    assert_eq!(&response[..read], TUNNEL_PAYLOAD);
}

fn gateway_dns_round_trip(udp: &UdpSocket, target: SocketAddr, phase: &str, family: &str) {
    let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in [phase, family, "gateway", "example", "test"] {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(if family == "v6" {
        &[0, 28, 0, 1]
    } else {
        &[0, 1, 0, 1]
    });
    udp.send_to(&query, target).unwrap();
    let mut response = [0_u8; 128];
    let (read, source) = udp.recv_from(&mut response).unwrap();
    assert_eq!(source, target);
    assert!(read >= 12);
    assert_eq!(&response[..2], &[0x12, 0x34]);
    assert_eq!(
        &response[6..8],
        &[0, 1],
        "{family} gateway DNS returned no answer (rcode={}, response={:?})",
        response[3] & 0x0f,
        &response[..read]
    );
}

#[test]
#[ignore = "runs as a forwarded client in the third privileged namespace"]
fn privileged_tun_gateway_client() {
    assert_privileged_environment();
    gateway_client_round_trip();
}

fn run_gateway_client(phase: &str) {
    let namespace = std::env::var(GATEWAY_CLIENT_NAMESPACE_ENV)
        .unwrap_or_else(|_| panic!("set {GATEWAY_CLIENT_NAMESPACE_ENV}"));
    let output = Command::new("ip")
        .args(["netns", "exec", &namespace, "env"])
        .arg(format!("{PRIVILEGED_TEST_ENV}=1"))
        .arg(format!("{GATEWAY_CLIENT_HELPER_ENV}=1"))
        .arg(format!("{GATEWAY_CLIENT_PHASE_ENV}={phase}"))
        .arg(format!("{PEER_ADDRESS_ENV}={}", required_peer()))
        .arg(format!("{PEER_ADDRESS_V6_ENV}={}", required_peer_v6()))
        .arg(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "privileged_tun_gateway_client",
            "--nocapture",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "gateway client failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "runs as uid 65534 inside the isolated TUN namespace test"]
fn privileged_tun_unprivileged_icmp_client() {
    assert_privileged_environment();
    assert_eq!(std::env::var(CLIENT_HELPER_ENV).as_deref(), Ok("1"));
    // SAFETY: geteuid has no preconditions and does not mutate process state.
    assert_eq!(unsafe { libc::geteuid() }, 65_534);
    let peer = required_peer();
    let peer_v6 = required_peer_v6();
    let expect_success = std::env::var("SPIKE_LOOP_ICMP_EXPECT_SUCCESS").as_deref() == Ok("1");

    for (address, ipv6) in [(peer.to_string(), false), (peer_v6.to_string(), true)] {
        let output = ping(&address, ipv6);
        assert_eq!(
            output.status.success(),
            expect_success,
            "unexpected ping result for {address}: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    if expect_success {
        let target = SocketAddr::V6(SocketAddrV6::new(REJECT_TARGET_V6, 19_099, 0, 0));
        let socket = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket.connect(target).unwrap();
        socket.send(b"reject-me").unwrap();
        let mut response = [0_u8; 32];
        let error = socket.recv(&mut response).unwrap_err();
        assert!(
            matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::PermissionDenied
            ),
            "IPv6 rejected UDP flow did not surface ICMPv6 unreachable: {error}"
        );
    }
}

fn ip(arguments: &[&str]) -> Output {
    Command::new("ip")
        .env("LC_ALL", "C")
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("run `ip {}`: {error}", arguments.join(" ")))
}

fn ip_ok(arguments: &[&str]) -> Output {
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

fn number(value: Option<&Value>) -> Option<u32> {
    value.and_then(|value| match value {
        Value::Number(number) => number.as_u64().and_then(|number| number.try_into().ok()),
        Value::String(value) => value.parse().ok(),
        _ => None,
    })
}

fn table(value: Option<&Value>) -> Option<u32> {
    match value? {
        Value::String(value) if value == "main" => Some(254),
        value => number(Some(value)),
    }
}

fn wait_for_route_cleanup(table_id: u32, priority: u32, state: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let table_empty = ["-4", "-6"].into_iter().all(|family| {
            let output = ip(&[
                "-json",
                family,
                "route",
                "show",
                "table",
                &table_id.to_string(),
            ]);
            output.status.success() && output.stdout == b"[]\n"
                || output.status.code() == Some(2)
                    && String::from_utf8_lossy(&output.stderr).contains("FIB table does not exist")
        });
        let rules_empty = ["-4", "-6"].into_iter().all(|family| {
            let rules: Vec<Value> =
                serde_json::from_slice(&ip_ok(&["-json", family, "rule", "show"]).stdout).unwrap();
            !rules.iter().any(|rule| {
                number(rule.get("priority")).is_some_and(|value| value >= priority)
                    && rule.get("protocol").and_then(Value::as_str) == Some(SPIKE_ROUTE_PROTOCOL)
            })
        });
        let journals_empty = match std::fs::read_dir(state.join("linux-routes")) {
            Ok(entries) => !entries.map(|entry| entry.unwrap().path()).any(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "json")
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
            Err(error) => panic!("read Linux route state: {error}"),
        };
        if table_empty && rules_empty && journals_empty {
            return;
        }
        assert!(Instant::now() < deadline, "route state did not clean up");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn runtime_reload(runtime: &RuntimeChild) {
    let output = runtime.reload();
    assert!(
        output.status.success(),
        "reload failed ({}): stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "requires a TUN-capable namespace connected by veth to privileged_loop_peer_services"]
fn privileged_tun_outbound_loop_exclusion() {
    assert_privileged_environment();
    assert!(Path::new("/dev/net/tun").exists());
    let peer = required_peer();
    let peer_v6 = required_peer_v6();
    let peer_interface =
        std::env::var(PEER_INTERFACE_ENV).unwrap_or_else(|_| panic!("set {PEER_INTERFACE_ENV}"));
    let gateway_interface = std::env::var(GATEWAY_INTERFACE_ENV)
        .unwrap_or_else(|_| panic!("set {GATEWAY_INTERFACE_ENV}"));
    let refresh_gate = required_path(REFRESH_FILE_ENV);
    assert!(!refresh_gate.exists(), "refresh gate must start absent");
    let _refresh_cleanup = RemoveFile(refresh_gate.clone());

    let process = std::process::id();
    let table_id = 23_000 + process % 1000;
    let priority = 18_000 + (process % 400) * 10;
    let tun_name = format!("spl{process:x}");
    assert!(tun_name.len() <= 15);
    let root = TempRoot::new();
    root.write_profile(peer, true);
    let mut runtime = RuntimeChild::spawn(&root, &tun_name, table_id, priority, &gateway_interface);

    wait_for_group_members(&mut runtime, &["Provider-A"], "initial provider load");
    assert_uid_bypass_rules(priority);
    assert_peer_uses_main_route(peer, &peer_interface);
    assert_peer_v6_uses_main_route(peer_v6, &peer_interface);

    std::fs::write(&refresh_gate, b"route-active\n").unwrap();
    wait_for_provider_refresh(&mut runtime);
    query_dns(&runtime);
    proxy_round_trip(&runtime);
    run_gateway_client("initial");
    run_icmp_client(peer, peer_v6, true);
    root.write_profile(peer, false);
    runtime_reload(&runtime);
    run_gateway_client("reload");
    run_icmp_client(peer, peer_v6, false);

    let output = runtime.terminate();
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
    assert!(logs.contains("Linux TUN route plan applied"), "{logs}");
    assert!(logs.contains("Linux TUN route plan rolled back"), "{logs}");
    wait_for_route_cleanup(table_id, priority, &root.state());

    let mut restarted =
        RuntimeChild::spawn(&root, &tun_name, table_id, priority, &gateway_interface);
    wait_for_group_members(
        &mut restarted,
        &["Provider-B"],
        "second startup provider load",
    );
    run_gateway_client("restart");
    let output = restarted.terminate();
    assert!(
        output.status.success(),
        "second Spike SIGTERM failed ({}): stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    wait_for_route_cleanup(table_id, priority, &root.state());
}
