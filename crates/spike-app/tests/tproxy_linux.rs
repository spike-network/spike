//! Privileged Linux TPROXY TCP/UDP, ownership, and recovery checks.

#![cfg(target_os = "linux")]

#[path = "support/spike_binary.rs"]
mod test_binary;

use serde_json::Value;
use std::io::{Read, Write};
use std::net::{
    Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener, TcpStream, UdpSocket,
};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const PRIVILEGED_TEST_ENV: &str = "SPIKE_PRIVILEGED_TESTS";
const PEER_ADDRESS_ENV: &str = "SPIKE_TPROXY_PEER_ADDRESS";
const CLIENT_INTERFACE_ENV: &str = "SPIKE_TPROXY_CLIENT_INTERFACE";
const GATEWAY_INTERFACE_ENV: &str = "SPIKE_TPROXY_GATEWAY_INTERFACE";
const GATEWAY_CLIENT_NAMESPACE_ENV: &str = "SPIKE_TPROXY_GATEWAY_CLIENT_NAMESPACE";
const GATEWAY_CLIENT_MAC_ENV: &str = "SPIKE_TPROXY_GATEWAY_CLIENT_MAC";
const READY_FILE_ENV: &str = "SPIKE_TPROXY_READY_FILE";
const CLIENT_HELPER_ENV: &str = "SPIKE_TPROXY_CLIENT_HELPER";
const GATEWAY_CLIENT_HELPER_ENV: &str = "SPIKE_TPROXY_GATEWAY_CLIENT_HELPER";
const PHASE_ENV: &str = "SPIKE_TPROXY_PHASE";
/// Client phases with these suffixes send only UDP or only TCP DNS queries.
const DNS_UDP_PHASE_SUFFIX: &str = "-dns-udp";
const DNS_TCP_PHASE_SUFFIX: &str = "-dns-tcp";
/// Client phases with this suffix exchange only captured TCP and UDP echoes.
const CAPTURE_PHASE_SUFFIX: &str = "-capture";
const SOCKS_TCP_PORT: u16 = 18_180;
const SOCKS_UDP_PORT: u16 = 18_181;
const TARGET_DNS_PORT: u16 = 53;
const DNS_REDIRECT_PORT: u16 = 5353;
const TARGET_ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 77);
const TARGET_NETWORK: &str = "198.51.100.0/24";
const TARGET_ADDRESS_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x198, 0, 0, 0, 0, 0x77);
const TARGET_NETWORK_V6: &str = "2001:db8:198::/64";
const TARGET_TCP_PORT: u16 = 19_080;
const TARGET_UDP_PORT: u16 = 19_081;

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "spike-tproxy-linux-{}-{}",
            std::process::id(),
            reserve_port()
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn profile(&self) -> PathBuf {
        self.0.join("Profile.conf")
    }

    fn write_profile(&self, peer: Ipv4Addr, reloaded: bool) {
        let gateway_client_mac = std::env::var(GATEWAY_CLIENT_MAC_ENV)
            .unwrap_or_else(|_| panic!("set {GATEWAY_CLIENT_MAC_ENV}"));
        let excluded = if reloaded {
            "tun-excluded-routes = 203.0.113.0/24\n"
        } else {
            ""
        };
        std::fs::write(
            self.profile(),
            format!(
                "[General]\n\
                 loglevel = info\n\
                 mixed-port = 0\n\
                 ipv6 = true\n\
                 ipv6-vif = always\n\
                 hijack-dns = *:53, [::]:53, *:{DNS_REDIRECT_PORT}, [::]:{DNS_REDIRECT_PORT}\n\
                 {excluded}\
                 [Host]\n\
                 gateway.example.test = 192.0.2.1, 2001:db8::1\n\
                 [Proxy]\n\
                 Peer = socks5, {peer}, {SOCKS_TCP_PORT}, udp-relay=true\n\
                 GatewayPeer = socks5, {peer}, {SOCKS_TCP_PORT}, udp-relay=true\n\
                 [Device]\n\
                 Gateway client = {gateway_client_mac}\n\
                 [Rule]\n\
                 AND,((MAC-ADDRESS,{gateway_client_mac}),(DEVICE-NAME,Gateway client)),GatewayPeer\n\
                 FINAL,Peer\n"
            ),
        )
        .unwrap();
    }

    fn cache(&self) -> PathBuf {
        self.0.join("cache")
    }

    fn state(&self) -> PathBuf {
        self.0.join("state")
    }

    fn runtime(&self) -> PathBuf {
        self.0.join("runtime")
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct RemoveFile(PathBuf);

impl Drop for RemoveFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct SyntheticRoute {
    interface: String,
}

impl SyntheticRoute {
    fn install(interface: String) -> Self {
        command_ok(
            "ip",
            &["-4", "route", "add", TARGET_NETWORK, "dev", &interface],
        );
        command_ok(
            "ip",
            &["-6", "route", "add", TARGET_NETWORK_V6, "dev", &interface],
        );
        Self { interface }
    }
}

impl Drop for SyntheticRoute {
    fn drop(&mut self) {
        let _ = command(
            "ip",
            &["-4", "route", "del", TARGET_NETWORK, "dev", &self.interface],
        );
        let _ = command(
            "ip",
            &[
                "-6",
                "route",
                "del",
                TARGET_NETWORK_V6,
                "dev",
                &self.interface,
            ],
        );
    }
}

struct RuntimeChild {
    child: Option<Child>,
    base_url: String,
}

impl RuntimeChild {
    fn spawn(
        root: &TempRoot,
        api_port: u16,
        tproxy_port: u16,
        mode: &str,
        gateway_interface: &str,
    ) -> Self {
        let mut command = Command::new(test_binary::spike_binary());
        command
            .arg("--cache-dir")
            .arg(root.cache())
            .arg("--state-dir")
            .arg(root.state())
            .arg("--runtime-dir")
            .arg(root.runtime())
            .args(["run", "--file"])
            .arg(root.profile())
            .args([
                "--api-port",
                &api_port.to_string(),
                "--tproxy-port",
                &tproxy_port.to_string(),
                "--tproxy-mode",
                mode,
                "--gateway-interface",
                gateway_interface,
                "--gateway-client-cidr",
                "10.201.0.0/30",
                "--gateway-client-cidr",
                "2001:db8:201::/64",
                "--shutdown-deadline",
                "2",
            ]);
        if mode == "managed" {
            command.args(["--tproxy-dns-redirect-port", &DNS_REDIRECT_PORT.to_string()]);
        }
        let child = command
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
        };
        runtime.wait_for_ready(api_port);
        runtime
    }

    fn wait_for_ready(&mut self, port: u16) {
        let deadline = Instant::now() + Duration::from_secs(15);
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

    fn reload(&self) -> Output {
        Command::new(test_binary::spike_binary())
            .args(["reload", "--url", &self.base_url])
            .output()
            .unwrap()
    }

    /// Received and sent bytes Spike counted on one interface.
    fn interface_bytes(&self, interface: &str) -> (u64, u64) {
        let address = self.base_url.trim_start_matches("http://");
        let mut stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .write_all(b"GET /v1/metrics HTTP/1.0\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with("HTTP/1.0 200") || response.starts_with("HTTP/1.1 200"),
            "metrics request failed: {response}"
        );
        let counter = |name: &str| {
            let prefix = format!("{name}{{interface=\"{interface}\"}} ");
            response
                .lines()
                .find_map(|line| line.strip_prefix(&prefix))
                .map_or(0, |value| value.trim().parse().unwrap())
        };
        (
            counter("surge_interface_in_bytes_total"),
            counter("surge_interface_out_bytes_total"),
        )
    }

    fn assert_gateway_mac_metadata(&self, expected_mac: &str) {
        let output = Command::new(test_binary::spike_binary())
            .args(["connections", "--url", &self.base_url])
            .output()
            .unwrap();
        assert_output_ok("fetch gateway connection metadata", &output);
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let matched = ["live", "recent"].into_iter().any(|collection| {
            report[collection].as_array().is_some_and(|connections| {
                connections.iter().any(|connection| {
                    connection["policy"] == "GatewayPeer"
                        && connection["client"]["mac_address"] == expected_mac
                        && connection["client"]["device_name"] == "Gateway client"
                        && connection["client"]["lookup"] == "matched"
                })
            })
        });
        assert!(matched, "missing gateway MAC metadata: {report}");
    }

    fn signal(&self, signal: libc::c_int) {
        let child = self.child.as_ref().unwrap();
        // SAFETY: this PID belongs to the live child retained by this guard.
        assert_eq!(
            unsafe { libc::kill(child.id() as libc::pid_t, signal) },
            0,
            "send signal {signal}: {}",
            std::io::Error::last_os_error()
        );
    }

    fn wait_with_output(mut self) -> Output {
        self.child.take().unwrap().wait_with_output().unwrap()
    }

    fn terminate(self) -> Output {
        self.signal(libc::SIGTERM);
        self.wait_with_output()
    }

    fn crash(self) -> Output {
        self.signal(libc::SIGKILL);
        self.wait_with_output()
    }
}

impl Drop for RuntimeChild {
    fn drop(&mut self) {
        let Some(child) = self.child.as_mut() else {
            return;
        };
        // SAFETY: this PID belongs to the child retained by this guard.
        let _ = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                _ => break,
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[derive(Debug, Clone)]
struct KernelPlan {
    family: String,
    table: String,
    comment: String,
    script: String,
    mark: u32,
    mask: u32,
    route_table: u32,
    rule_priority: u32,
    protocol: u8,
}

impl KernelPlan {
    fn compile(
        root: &TempRoot,
        port: u16,
        dns_redirect_port: Option<u16>,
        gateway_interface: &str,
    ) -> Self {
        let mut command = Command::new(test_binary::spike_binary());
        command
            .arg("--cache-dir")
            .arg(root.cache())
            .arg("--state-dir")
            .arg(root.state())
            .arg("--runtime-dir")
            .arg(root.runtime())
            .args(["tproxy-plan", "--file"])
            .arg(root.profile())
            .args([
                "--port",
                &port.to_string(),
                "--uid",
                "0",
                "--gateway-interface",
                gateway_interface,
                "--gateway-client-cidr",
                "10.201.0.0/30",
                "--gateway-client-cidr",
                "2001:db8:201::/64",
                "--json",
            ]);
        if let Some(port) = dns_redirect_port {
            command.args(["--dns-redirect-port", &port.to_string()]);
        }
        let output = command.output().unwrap();
        assert_output_ok("tproxy-plan", &output);
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["ok"], true, "invalid TPROXY report: {report}");
        let plan = &report["plan"];
        Self {
            family: plan["nftables"]["family"].as_str().unwrap().into(),
            table: plan["nftables"]["table"].as_str().unwrap().into(),
            comment: plan["nftables"]["comment"].as_str().unwrap().into(),
            script: plan["nftables"]["script"].as_str().unwrap().into(),
            mark: value_u32(&plan["policy_routing"]["mark"]).unwrap(),
            mask: value_u32(&plan["policy_routing"]["mask"]).unwrap(),
            route_table: value_u32(&plan["policy_routing"]["table"]).unwrap(),
            rule_priority: value_u32(&plan["policy_routing"]["priority"]).unwrap(),
            protocol: value_u32(&plan["policy_routing"]["protocol"])
                .unwrap()
                .try_into()
                .unwrap(),
        }
    }

    fn assert_present(&self) {
        let table = self.table_text().expect("owned nftables table is absent");
        assert!(table.contains(&format!("comment \"{}\"", self.comment)));
        for family in ["-4", "-6"] {
            assert!(
                self.rule_present(family),
                "owned {family} TPROXY rule is absent"
            );
            assert!(
                self.route_present(family),
                "owned {family} TPROXY route is absent"
            );
        }
    }

    fn assert_absent(&self) {
        assert!(self.table_text().is_none(), "owned nftables table remains");
        for family in ["-4", "-6"] {
            assert!(
                !self.rule_present(family),
                "owned {family} TPROXY rule remains"
            );
            assert!(
                !self.route_present(family),
                "owned {family} TPROXY route remains"
            );
        }
    }

    fn assert_table_contains(&self, expected: &str) {
        let table = self.table_text().expect("owned nftables table is absent");
        assert!(
            table.contains(expected),
            "nftables table omitted {expected:?}: {table}"
        );
    }

    /// nft may print set elements sorted, so callers list each ordering.
    fn assert_table_contains_any(&self, expected: &[&str]) {
        let table = self.table_text().expect("owned nftables table is absent");
        assert!(
            expected.iter().any(|expected| table.contains(expected)),
            "nftables table omitted all of {expected:?}: {table}"
        );
    }

    fn apply_external(&self) {
        for family in ["-4", "-6"] {
            command_ok_owned("ip", &self.route_arguments(family, "add"));
            command_ok_owned("ip", &self.rule_arguments(family, "add"));
        }
        nft_script_ok(&self.script, true);
        nft_script_ok(&self.script, false);
        self.assert_present();
    }

    fn cleanup_external(&self) {
        if let Some(table) = self.table_text() {
            assert!(
                table.contains(&format!("comment \"{}\"", self.comment)),
                "refusing to delete foreign nftables table {}",
                self.table
            );
            command_ok("nft", &["delete", "table", &self.family, &self.table]);
        }
        for family in ["-4", "-6"] {
            while self.rule_present(family) {
                command_ok_owned("ip", &self.rule_arguments(family, "del"));
            }
            while self.route_present(family) {
                command_ok_owned("ip", &self.route_arguments(family, "del"));
            }
        }
        self.assert_absent();
    }

    fn table_text(&self) -> Option<String> {
        let output = command("nft", &["list", "table", &self.family, &self.table]);
        if output.status.success() {
            Some(String::from_utf8(output.stdout).unwrap())
        } else {
            None
        }
    }

    fn rule_present(&self, family: &str) -> bool {
        ip_rules(family).iter().any(|rule| {
            value_u32(&rule["priority"]) == Some(self.rule_priority)
                && value_u32(&rule["fwmark"]) == Some(self.mark)
                && rule.get("fwmask").and_then(value_u32).unwrap_or(u32::MAX) == self.mask
                && table_number(rule.get("table")) == Some(self.route_table)
                && rule.get("protocol").and_then(value_u32) == Some(u32::from(self.protocol))
        })
    }

    fn route_present(&self, family: &str) -> bool {
        ip_routes(family, self.route_table).iter().any(|route| {
            route.get("type").and_then(Value::as_str) == Some("local")
                && matches!(
                    route.get("dst").and_then(Value::as_str),
                    Some("default") | None
                )
                && route.get("dev").and_then(Value::as_str) == Some("lo")
                && route.get("protocol").and_then(value_u32) == Some(u32::from(self.protocol))
        })
    }

    fn route_arguments(&self, family: &str, operation: &str) -> Vec<String> {
        vec![
            family.into(),
            "route".into(),
            operation.into(),
            "local".into(),
            if family == "-6" { "::/0" } else { "0.0.0.0/0" }.into(),
            "dev".into(),
            "lo".into(),
            "table".into(),
            self.route_table.to_string(),
            "proto".into(),
            self.protocol.to_string(),
        ]
    }

    fn rule_arguments(&self, family: &str, operation: &str) -> Vec<String> {
        vec![
            family.into(),
            "rule".into(),
            operation.into(),
            "priority".into(),
            self.rule_priority.to_string(),
            "fwmark".into(),
            format!("{:#010x}/{:#010x}", self.mark, self.mask),
            "lookup".into(),
            self.route_table.to_string(),
            "protocol".into(),
            self.protocol.to_string(),
        ]
    }
}

struct ExternalPlanGuard {
    plan: KernelPlan,
    armed: bool,
}

impl ExternalPlanGuard {
    fn apply(plan: KernelPlan) -> Self {
        let guard = Self { plan, armed: true };
        guard.plan.apply_external();
        guard
    }

    fn cleanup(mut self) {
        self.plan.cleanup_external();
        self.armed = false;
    }
}

impl Drop for ExternalPlanGuard {
    fn drop(&mut self) {
        if self.armed {
            self.plan.cleanup_external();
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

fn required_peer() -> Ipv4Addr {
    std::env::var(PEER_ADDRESS_ENV)
        .unwrap_or_else(|_| panic!("set {PEER_ADDRESS_ENV}"))
        .parse()
        .unwrap()
}

fn required_path(variable: &str) -> PathBuf {
    let path =
        PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| panic!("set {variable}")));
    assert!(path.is_absolute(), "{variable} must be absolute");
    path
}

fn assert_privileged_environment() {
    assert_eq!(
        std::env::var(PRIVILEGED_TEST_ENV).as_deref(),
        Ok("1"),
        "set {PRIVILEGED_TEST_ENV}=1 only in a disposable network namespace"
    );
}

fn command(program: &str, arguments: &[&str]) -> Output {
    Command::new(program)
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("run `{program} {}`: {error}", arguments.join(" ")))
}

fn command_ok(program: &str, arguments: &[&str]) -> Output {
    let output = command(program, arguments);
    assert_output_ok(&format!("{program} {}", arguments.join(" ")), &output);
    output
}

fn command_ok_owned(program: &str, arguments: &[String]) -> Output {
    let output = Command::new(program).args(arguments).output().unwrap();
    assert_output_ok(&format!("{program} {}", arguments.join(" ")), &output);
    output
}

fn assert_output_ok(operation: &str, output: &Output) {
    assert!(
        output.status.success(),
        "{operation} failed ({}): stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn nft_script_ok(script: &str, check: bool) {
    let mut command = Command::new("nft");
    if check {
        command.arg("--check");
    }
    let mut child = command
        .args(["--file", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_output_ok("nft --file -", &output);
}

fn ip_rules(family: &str) -> Vec<Value> {
    serde_json::from_slice(&command_ok("ip", &["-json", family, "rule", "show"]).stdout).unwrap()
}

fn ip_routes(family: &str, table: u32) -> Vec<Value> {
    let output = command(
        "ip",
        &[
            "-json",
            family,
            "route",
            "show",
            "table",
            &table.to_string(),
        ],
    );
    if !output.status.success()
        && String::from_utf8_lossy(&output.stderr).contains("FIB table does not exist")
    {
        return Vec::new();
    }
    assert_output_ok("ip route show", &output);
    serde_json::from_slice(&output.stdout).unwrap()
}

fn value_u32(value: &Value) -> Option<u32> {
    match value {
        Value::Number(number) => number.as_u64().and_then(|number| number.try_into().ok()),
        Value::String(value) => value
            .strip_prefix("0x")
            .or_else(|| value.strip_prefix("0X"))
            .map_or_else(
                || value.parse().ok(),
                |hex| u32::from_str_radix(hex, 16).ok(),
            ),
        _ => None,
    }
}

fn table_number(value: Option<&Value>) -> Option<u32> {
    match value? {
        Value::String(value) if value == "main" => Some(254),
        value => value_u32(value),
    }
}

fn run_unprivileged_client(phase: &str) {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "privileged_tproxy_unprivileged_client",
            "--nocapture",
        ])
        .env(CLIENT_HELPER_ENV, "1")
        .env(PHASE_ENV, phase)
        .uid(65_534)
        .gid(65_534)
        .output()
        .unwrap();
    assert_output_ok(
        &format!("unprivileged TPROXY client phase {phase}"),
        &output,
    );
}

fn run_gateway_client(phase: &str) {
    let namespace = std::env::var(GATEWAY_CLIENT_NAMESPACE_ENV)
        .unwrap_or_else(|_| panic!("set {GATEWAY_CLIENT_NAMESPACE_ENV}"));
    let output = Command::new("ip")
        .args(["netns", "exec", &namespace, "env"])
        .arg(format!("{PRIVILEGED_TEST_ENV}=1"))
        .arg(format!("{GATEWAY_CLIENT_HELPER_ENV}=1"))
        .arg(format!("{PHASE_ENV}={phase}"))
        .arg(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "privileged_tproxy_gateway_client",
            "--nocapture",
        ])
        .output()
        .unwrap();
    assert_output_ok(&format!("gateway TPROXY client phase {phase}"), &output);
}

fn read_socks_address(stream: &mut TcpStream, address_type: u8) -> (String, u16) {
    let host = match address_type {
        1 => {
            let mut address = [0_u8; 4];
            stream.read_exact(&mut address).unwrap();
            Ipv4Addr::from(address).to_string()
        }
        3 => {
            let mut length = [0_u8; 1];
            stream.read_exact(&mut length).unwrap();
            let mut host = vec![0_u8; usize::from(length[0])];
            stream.read_exact(&mut host).unwrap();
            String::from_utf8(host).unwrap()
        }
        4 => {
            let mut address = [0_u8; 16];
            stream.read_exact(&mut address).unwrap();
            Ipv6Addr::from(address).to_string()
        }
        other => panic!("unexpected SOCKS5 address type {other}"),
    };
    let mut port = [0_u8; 2];
    stream.read_exact(&mut port).unwrap();
    (host, u16::from_be_bytes(port))
}

#[derive(Debug, PartialEq, Eq)]
enum SocksEvent {
    Tcp(String),
    UdpControl,
}

fn handle_socks_connection(mut stream: TcpStream, peer: Ipv4Addr) -> SocksEvent {
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut greeting = [0_u8; 2];
    stream.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting[0], 5);
    let mut methods = vec![0_u8; usize::from(greeting[1])];
    stream.read_exact(&mut methods).unwrap();
    assert!(methods.contains(&0));
    stream.write_all(&[5, 0]).unwrap();

    let mut request = [0_u8; 4];
    stream.read_exact(&mut request).unwrap();
    assert_eq!(request[0], 5);
    assert_eq!(request[2], 0);
    let (host, port) = read_socks_address(&mut stream, request[3]);
    match request[1] {
        1 => {
            assert!(
                host == TARGET_ADDRESS.to_string() || host == TARGET_ADDRESS_V6.to_string(),
                "unexpected SOCKS5 TCP target {host}"
            );
            assert_eq!(port, TARGET_TCP_PORT);
            stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            let mut length = [0_u8; 4];
            stream.read_exact(&mut length).unwrap();
            let length = usize::try_from(u32::from_be_bytes(length)).unwrap();
            assert!(length <= 1024);
            let mut payload = vec![0_u8; length];
            stream.read_exact(&mut payload).unwrap();
            let phase = String::from_utf8(payload.clone()).unwrap();
            let mut response = b"echo:".to_vec();
            response.extend_from_slice(&payload);
            stream.write_all(&response).unwrap();
            SocksEvent::Tcp(phase)
        }
        3 => {
            let mut reply = vec![5, 0, 0, 1];
            reply.extend_from_slice(&peer.octets());
            reply.extend_from_slice(&SOCKS_UDP_PORT.to_be_bytes());
            stream.write_all(&reply).unwrap();
            let mut byte = [0_u8; 1];
            match stream.read(&mut byte) {
                Ok(0) => {}
                Ok(_) => panic!("unexpected SOCKS5 UDP control payload"),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                    ) => {}
                Err(error) => panic!("SOCKS5 UDP control failed: {error}"),
            }
            SocksEvent::UdpControl
        }
        command => panic!("unexpected SOCKS5 command {command}"),
    }
}

fn socks_udp_server(socket: UdpSocket, packets: usize) -> Vec<String> {
    let mut phases = Vec::new();
    for _ in 0..packets {
        let mut packet = [0_u8; 2048];
        let (read, source) = socket.recv_from(&mut packet).unwrap();
        let (host, port, payload_offset) = parse_socks_udp_target(&packet[..read]);
        assert!(
            host == TARGET_ADDRESS.to_string() || host == TARGET_ADDRESS_V6.to_string(),
            "unexpected SOCKS5 UDP target {host}"
        );
        assert_eq!(port, TARGET_UDP_PORT);
        let payload = &packet[payload_offset..read];
        phases.push(String::from_utf8(payload.to_vec()).unwrap());
        let mut response = packet[..payload_offset].to_vec();
        response.extend_from_slice(b"echo:");
        response.extend_from_slice(payload);
        socket.send_to(&response, source).unwrap();
    }
    phases
}

fn parse_socks_udp_target(packet: &[u8]) -> (String, u16, usize) {
    assert!(packet.len() >= 4, "short SOCKS5 UDP packet");
    assert_eq!(&packet[..3], &[0, 0, 0]);
    match packet[3] {
        1 => {
            assert!(packet.len() >= 10, "short IPv4 SOCKS5 UDP packet");
            let host = Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]).to_string();
            let port = u16::from_be_bytes([packet[8], packet[9]]);
            (host, port, 10)
        }
        4 => {
            assert!(packet.len() >= 22, "short IPv6 SOCKS5 UDP packet");
            let mut address = [0_u8; 16];
            address.copy_from_slice(&packet[4..20]);
            let port = u16::from_be_bytes([packet[20], packet[21]]);
            (Ipv6Addr::from(address).to_string(), port, 22)
        }
        address_type => panic!("unexpected SOCKS5 UDP address type {address_type}"),
    }
}

#[test]
#[ignore = "peer-side SOCKS5 service for the isolated TPROXY namespace test"]
fn privileged_tproxy_peer_service() {
    assert_privileged_environment();
    let peer = required_peer();
    let ready = required_path(READY_FILE_ENV);
    let _remove_ready = RemoveFile(ready.clone());
    // Each phase opens one SOCKS5 TCP relay, one UDP association, and sends
    // one UDP packet.
    let expected = [
        "managed-gateway-v4",
        "managed-gateway-v6",
        "managed-v4",
        "managed-v6",
        "manual-v4",
        "manual-v6",
        "metered-gateway-capture-v4",
        "metered-gateway-capture-v6",
        "recovered-gateway-v4",
        "recovered-gateway-v6",
        "recovered-v4",
        "recovered-v6",
    ];
    let listener = TcpListener::bind((peer, SOCKS_TCP_PORT)).unwrap();
    let udp = UdpSocket::bind((peer, SOCKS_UDP_PORT)).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    let udp_thread = std::thread::spawn(move || socks_udp_server(udp, expected.len()));
    std::fs::write(&ready, b"ready\n").unwrap();

    let mut handlers = Vec::new();
    for _ in 0..2 * expected.len() {
        let (stream, _) = listener.accept().unwrap();
        handlers.push(std::thread::spawn(move || {
            handle_socks_connection(stream, peer)
        }));
    }
    let mut tcp_phases = Vec::new();
    let mut udp_controls = 0;
    for handler in handlers {
        match handler.join().unwrap() {
            SocksEvent::Tcp(phase) => tcp_phases.push(phase),
            SocksEvent::UdpControl => udp_controls += 1,
        }
    }
    let mut udp_phases = udp_thread.join().unwrap();
    tcp_phases.sort();
    udp_phases.sort();
    assert_eq!(tcp_phases, expected);
    assert_eq!(udp_phases, expected);
    assert_eq!(udp_controls, expected.len());
}

#[test]
#[ignore = "runs as uid 65534 inside the isolated TPROXY namespace test"]
fn privileged_tproxy_unprivileged_client() {
    assert_privileged_environment();
    assert_eq!(std::env::var(CLIENT_HELPER_ENV).as_deref(), Ok("1"));
    // SAFETY: geteuid has no preconditions and does not mutate process state.
    assert_eq!(unsafe { libc::geteuid() }, 65_534);
    let phase = std::env::var(PHASE_ENV).unwrap();
    exercise_tproxy_targets(&phase);
}

#[test]
#[ignore = "runs as a forwarded client in the third privileged namespace"]
fn privileged_tproxy_gateway_client() {
    assert_privileged_environment();
    assert_eq!(std::env::var(GATEWAY_CLIENT_HELPER_ENV).as_deref(), Ok("1"));
    let phase = std::env::var(PHASE_ENV).unwrap();
    exercise_tproxy_targets(&phase);
}

fn exercise_tproxy_targets(phase: &str) {
    let dns_targets = [
        (
            SocketAddr::V4(SocketAddrV4::new(TARGET_ADDRESS, TARGET_DNS_PORT)),
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
        ),
        (
            SocketAddr::V6(SocketAddrV6::new(TARGET_ADDRESS_V6, TARGET_DNS_PORT, 0, 0)),
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
        ),
    ];
    if phase.ends_with(DNS_UDP_PHASE_SUFFIX) {
        for (target, bind) in dns_targets {
            exercise_tproxy_dns_udp(&dns_query(target.is_ipv6()), target, bind);
        }
        return;
    }
    if phase.ends_with(DNS_TCP_PHASE_SUFFIX) {
        for (target, _) in dns_targets {
            exercise_tproxy_dns_tcp(&dns_query(target.is_ipv6()), target);
        }
        return;
    }
    exercise_tproxy_target(
        &format!("{phase}-v4"),
        SocketAddr::V4(SocketAddrV4::new(TARGET_ADDRESS, TARGET_TCP_PORT)),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
    );
    exercise_tproxy_target(
        &format!("{phase}-v6"),
        SocketAddr::V6(SocketAddrV6::new(TARGET_ADDRESS_V6, TARGET_TCP_PORT, 0, 0)),
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
    );
    if phase.ends_with(CAPTURE_PHASE_SUFFIX) {
        return;
    }
    exercise_tproxy_dns(
        SocketAddr::V4(SocketAddrV4::new(TARGET_ADDRESS, TARGET_DNS_PORT)),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
    );
    exercise_tproxy_dns(
        SocketAddr::V6(SocketAddrV6::new(TARGET_ADDRESS_V6, TARGET_DNS_PORT, 0, 0)),
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
    );
}

fn exercise_tproxy_target(phase: &str, tcp_target: SocketAddr, udp_bind: SocketAddr) {
    let mut tcp = TcpStream::connect_timeout(&tcp_target, Duration::from_secs(10)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    tcp.write_all(&(phase.len() as u32).to_be_bytes()).unwrap();
    tcp.write_all(phase.as_bytes()).unwrap();
    let mut tcp_response = vec![0_u8; b"echo:".len() + phase.len()];
    tcp.read_exact(&mut tcp_response).unwrap();
    assert_eq!(
        tcp_response,
        [b"echo:".as_slice(), phase.as_bytes()].concat()
    );

    let udp_target = SocketAddr::new(tcp_target.ip(), TARGET_UDP_PORT);
    let udp = UdpSocket::bind(udp_bind).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    udp.set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    udp.send_to(phase.as_bytes(), udp_target).unwrap();
    let mut udp_response = [0_u8; 1024];
    let (read, source) = udp.recv_from(&mut udp_response).unwrap();
    assert_eq!(
        source, udp_target,
        "TPROXY UDP reply lost its original source"
    );
    assert_eq!(
        &udp_response[..read],
        [b"echo:".as_slice(), phase.as_bytes()].concat()
    );
}

fn dns_query(ipv6: bool) -> Vec<u8> {
    let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["gateway", "example", "test"] {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(if ipv6 { &[0, 28, 0, 1] } else { &[0, 1, 0, 1] });
    query
}

fn exercise_tproxy_dns_udp(query: &[u8], target: SocketAddr, bind: SocketAddr) {
    let udp = UdpSocket::bind(bind).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    udp.send_to(query, target).unwrap();
    let mut response = [0_u8; 512];
    let (read, source) = udp.recv_from(&mut response).unwrap();
    assert_eq!(source, target, "TPROXY DNS reply lost its original source");
    assert_dns_answer(&response[..read]);
}

fn exercise_tproxy_dns(target: SocketAddr, bind: SocketAddr) {
    let query = dns_query(target.is_ipv6());
    exercise_tproxy_dns_udp(&query, target, bind);
    exercise_tproxy_dns_tcp(&query, target);
}

fn exercise_tproxy_dns_tcp(query: &[u8], target: SocketAddr) {
    let mut tcp = TcpStream::connect_timeout(&target, Duration::from_secs(10)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    tcp.write_all(&(query.len() as u16).to_be_bytes()).unwrap();
    tcp.write_all(query).unwrap();
    let mut response_length = [0_u8; 2];
    tcp.read_exact(&mut response_length).unwrap();
    let mut response = vec![0_u8; usize::from(u16::from_be_bytes(response_length))];
    tcp.read_exact(&mut response).unwrap();
    assert_dns_answer(&response);
}

fn assert_dns_answer(response: &[u8]) {
    assert!(response.len() >= 12, "short DNS response: {response:?}");
    assert_eq!(&response[..2], &[0x12, 0x34]);
    assert_eq!(response[3] & 0x0f, 0, "DNS response returned an error");
    assert_eq!(&response[6..8], &[0, 1], "DNS response omitted the answer");
}

/// Hijacked UDP DNS counts each query on its arrival interface and the reply
/// on the same one: local clients arrive on loopback, forwarded ones on the
/// gateway link. A UDP-only DNS exchange through the gateway changes its
/// counters by exactly these bytes.
fn assert_dns_udp_metered(runtime: &RuntimeChild, gateway_interface: &str) {
    let queries = (dns_query(false).len() + dns_query(true).len()) as u64;
    let (gateway_in, gateway_out) = runtime.interface_bytes(gateway_interface);
    run_gateway_client("metered-gateway-dns-udp");
    let (in_after, out_after) = runtime.interface_bytes(gateway_interface);
    assert_eq!(
        in_after - gateway_in,
        queries,
        "gateway DNS UDP receive bytes"
    );
    assert!(
        out_after - gateway_out > queries,
        "gateway DNS UDP replies were not counted: {gateway_out} -> {out_after}"
    );

    let (loopback_in, loopback_out) = runtime.interface_bytes("lo");
    run_unprivileged_client("metered-local-dns-udp");
    let (in_after, out_after) = runtime.interface_bytes("lo");
    assert!(
        in_after - loopback_in >= queries,
        "local DNS UDP receive bytes: {loopback_in} -> {in_after}"
    );
    assert!(
        out_after - loopback_out > queries,
        "local DNS UDP replies were not counted: {loopback_out} -> {out_after}"
    );
}

/// An accepted hijack TCP socket is transparent: its local address is the
/// client's original destination, so it is routed without that source and
/// counts on the gateway link, including both length prefixes.
fn assert_dns_tcp_metered(runtime: &RuntimeChild, gateway_interface: &str) {
    let queries = (dns_query(false).len() + dns_query(true).len() + 4) as u64;
    let (gateway_in, gateway_out) = runtime.interface_bytes(gateway_interface);
    run_gateway_client("metered-gateway-dns-tcp");
    let (in_after, out_after) = runtime.interface_bytes(gateway_interface);
    assert_eq!(
        in_after - gateway_in,
        queries,
        "gateway DNS TCP receive bytes"
    );
    assert!(
        out_after - gateway_out > queries,
        "gateway DNS TCP replies were not counted: {gateway_out} -> {out_after}"
    );
}

/// Captured TCP and UDP count on the gateway link both ways: transparent
/// sockets are routed without their non-local source. The proxy leg uses the
/// other link, so the deltas are exactly the client's echo exchanges.
fn assert_capture_metered(runtime: &RuntimeChild, gateway_interface: &str) {
    let phase = format!("metered-gateway{CAPTURE_PHASE_SUFFIX}");
    let (mut received, mut sent) = (0, 0);
    for family in ["-v4", "-v6"] {
        let payload = (phase.len() + family.len()) as u64;
        // TCP: length prefix and payload in, echo out; UDP: payload in, echo out.
        received += 4 + payload + payload;
        sent += 2 * (b"echo:".len() as u64 + payload);
    }
    let (gateway_in, gateway_out) = runtime.interface_bytes(gateway_interface);
    run_gateway_client(&phase);
    let (in_after, out_after) = runtime.interface_bytes(gateway_interface);
    assert_eq!(
        in_after - gateway_in,
        received,
        "gateway capture receive bytes"
    );
    assert_eq!(out_after - gateway_out, sent, "gateway capture send bytes");
}

#[test]
#[ignore = "requires CAP_NET_ADMIN, CAP_NET_RAW, nftables, and disposable peer namespaces"]
fn privileged_tproxy_tcp_udp_managed_manual_and_recovery() {
    assert_privileged_environment();
    // SAFETY: geteuid has no preconditions and does not mutate process state.
    assert_eq!(unsafe { libc::geteuid() }, 0);
    assert!(Path::new("/proc/self/ns/net").exists());
    command_ok("nft", &["--version"]);
    let peer = required_peer();
    let interface = std::env::var(CLIENT_INTERFACE_ENV)
        .unwrap_or_else(|_| panic!("set {CLIENT_INTERFACE_ENV}"));
    let gateway_interface = std::env::var(GATEWAY_INTERFACE_ENV)
        .unwrap_or_else(|_| panic!("set {GATEWAY_INTERFACE_ENV}"));
    let _synthetic_route = SyntheticRoute::install(interface);
    let root = TempRoot::new();
    root.write_profile(peer, false);
    let api_port = reserve_port();
    let tproxy_port = reserve_port();
    let plan = KernelPlan::compile(
        &root,
        tproxy_port,
        Some(DNS_REDIRECT_PORT),
        &gateway_interface,
    );
    plan.assert_absent();

    let managed = RuntimeChild::spawn(&root, api_port, tproxy_port, "managed", &gateway_interface);
    plan.assert_present();
    plan.assert_table_contains_any(&[
        &format!("iifname != {{ \"lo\", \"{gateway_interface}\" }}"),
        &format!("iifname != {{ \"{gateway_interface}\", \"lo\" }}"),
    ]);
    plan.assert_table_contains("iifname != \"lo\" ip saddr != 10.201.0.0/30");
    plan.assert_table_contains("iifname != \"lo\" ip6 saddr != 2001:db8:201::/64");
    run_unprivileged_client("managed");
    run_gateway_client("managed-gateway");
    assert_dns_udp_metered(&managed, &gateway_interface);
    assert_dns_tcp_metered(&managed, &gateway_interface);
    assert_capture_metered(&managed, &gateway_interface);
    managed.assert_gateway_mac_metadata(
        &std::env::var(GATEWAY_CLIENT_MAC_ENV).expect("gateway client MAC"),
    );
    root.write_profile(peer, true);
    let reload = managed.reload();
    assert_output_ok("reload managed TPROXY profile", &reload);
    plan.assert_table_contains("ip daddr 203.0.113.0/24 return");
    let crashed = managed.crash();
    assert!(!crashed.status.success(), "SIGKILL unexpectedly succeeded");
    plan.assert_present();

    let recovered =
        RuntimeChild::spawn(&root, api_port, tproxy_port, "managed", &gateway_interface);
    plan.assert_present();
    run_unprivileged_client("recovered");
    run_gateway_client("recovered-gateway");
    recovered.assert_gateway_mac_metadata(
        &std::env::var(GATEWAY_CLIENT_MAC_ENV).expect("gateway client MAC"),
    );
    let recovered_output = recovered.terminate();
    assert_output_ok("recovered managed TPROXY SIGTERM", &recovered_output);
    let recovered_logs = format!(
        "{}{}",
        String::from_utf8_lossy(&recovered_output.stdout),
        String::from_utf8_lossy(&recovered_output.stderr)
    );
    assert!(recovered_logs.contains("recovered stale Linux TPROXY plan"));
    assert!(recovered_logs.contains("Linux TPROXY capture plan rolled back"));
    plan.assert_absent();

    let manual = RuntimeChild::spawn(&root, api_port, tproxy_port, "manual", &gateway_interface);
    plan.assert_absent();
    let external = ExternalPlanGuard::apply(KernelPlan::compile(
        &root,
        tproxy_port,
        None,
        &gateway_interface,
    ));
    run_unprivileged_client("manual");
    let manual_output = manual.terminate();
    assert_output_ok("manual TPROXY SIGTERM", &manual_output);
    external.plan.assert_present();
    let manual_logs = format!(
        "{}{}",
        String::from_utf8_lossy(&manual_output.stdout),
        String::from_utf8_lossy(&manual_output.stderr)
    );
    assert!(manual_logs.contains("kernel capture state is operator-managed"));
    assert!(!manual_logs.contains("capture plan rolled back"));
    external.cleanup();
    plan.assert_absent();
}
