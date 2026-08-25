//! Privileged transactional macOS route lifecycle checks.

#![cfg(target_os = "macos")]

#[path = "support/spike_binary.rs"]
mod test_binary;

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const PRIVILEGED_TEST_ENV: &str = "SPIKE_MACOS_TUN_TESTS";
const LOW_HALF: &str = "0.0.0.0/1";
const HIGH_HALF: &str = "128.0.0.0/1";
const INITIAL_INCLUDE: &str = "203.0.113.0/24";
const RELOADED_INCLUDE: &str = "203.0.113.128/25";
const EXCLUDE: &str = "198.51.100.0/24";
const CONFLICT: &str = "192.0.2.0/24";

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "spike-tun-route-macos-{}-{}",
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

    fn write_profile(&self, included: &str, excluded: &str) {
        std::fs::write(
            self.profile(),
            format!(
                "[General]\n\
                 loglevel = info\n\
                 mixed-port = 0\n\
                 ipv6 = false\n\
                 tun-included-routes = {included}\n\
                 tun-excluded-routes = {excluded}\n\
                 [Rule]\n\
                 FINAL,REJECT\n"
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
}

impl RuntimeChild {
    fn spawn(root: &TempRoot, api_port: u16) -> Self {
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
                "--api-port",
                &api_port.to_string(),
                "--tun",
                "--tun-name",
                "spike0",
                "--tun-address",
                "198.19.252.1/30",
                "--tun-auto-route",
                "--shutdown-deadline",
                "2",
            ])
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            child: Some(child),
            base_url: format!("http://127.0.0.1:{api_port}"),
        }
    }

    fn wait_for_api(&mut self, port: u16) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok() {
                return;
            }
            self.assert_running("control API startup");
            assert!(Instant::now() < deadline, "Spike control API did not start");
            std::thread::sleep(Duration::from_millis(20));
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

    fn network_change_events(&self) -> u64 {
        let output = Command::new(test_binary::spike_binary())
            .args(["status", "--url", &self.base_url, "--json"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "status failed ({}): stdout={} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let status: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(status["network_change"]["supported"], true);
        status["network_change"]["events_total"].as_u64().unwrap()
    }

    fn wait_for_network_change_events(&self, minimum: u64) -> u64 {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let events = self.network_change_events();
            if events >= minimum {
                return events;
            }
            assert!(
                Instant::now() < deadline,
                "network-change event count did not reach {minimum}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn signal(&self, signal: libc::c_int) {
        let child = self.child.as_ref().unwrap();
        let result = unsafe { libc::kill(child.id() as libc::pid_t, signal) };
        assert_eq!(
            result,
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
        let Some(mut child) = self.child.take() else {
            return;
        };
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
        if let Ok(output) = child.wait_with_output()
            && std::thread::panicking()
        {
            eprintln!(
                "Spike output during test failure: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

struct ForeignRoute;

impl ForeignRoute {
    fn install() -> Self {
        route_ok(&["add", "-inet", "-net", CONFLICT, "-interface", "lo0"]);
        Self
    }
}

impl Drop for ForeignRoute {
    fn drop(&mut self) {
        let _ = route(&["delete", "-inet", "-net", CONFLICT, "-interface", "lo0"]);
    }
}

struct OwnedRouteCleanup;

impl Drop for OwnedRouteCleanup {
    fn drop(&mut self) {
        for destination in [
            CONFLICT,
            RELOADED_INCLUDE,
            INITIAL_INCLUDE,
            EXCLUDE,
            HIGH_HALF,
            LOW_HALF,
        ] {
            if exact_route(destination).is_some_and(|entry| entry.flags.contains('1')) {
                let _ = route(&["delete", "-inet", "-net", "-proto1", destination]);
            }
        }
    }
}

#[derive(Debug, Clone)]
struct RouteEntry {
    destination: String,
    flags: String,
    interface: String,
}

#[test]
#[ignore = "requires root and temporary host routes on macOS"]
fn privileged_macos_tun_routes_reload_rollback_and_crash_recovery() {
    assert_eq!(
        std::env::var(PRIVILEGED_TEST_ENV).as_deref(),
        Ok("1"),
        "set {PRIVILEGED_TEST_ENV}=1 only for an isolated local macOS TUN route test"
    );
    assert_eq!(unsafe { libc::geteuid() }, 0, "test must run as root");
    for destination in [
        LOW_HALF,
        HIGH_HALF,
        INITIAL_INCLUDE,
        RELOADED_INCLUDE,
        EXCLUDE,
        CONFLICT,
    ] {
        assert!(
            exact_route(destination).is_none(),
            "reserved test route `{destination}` already exists"
        );
    }
    let _owned_cleanup = OwnedRouteCleanup;
    let physical = reachable_physical_interface();
    let interfaces_before = utun_interfaces();
    let api_port = reserve_port();
    let root = TempRoot::new();
    root.write_profile(INITIAL_INCLUDE, EXCLUDE);

    let mut runtime = RuntimeChild::spawn(&root, api_port);
    runtime.wait_for_api(api_port);
    let interface = wait_for_new_utun(&interfaces_before);
    assert_plan(&interface, &physical, INITIAL_INCLUDE);
    assert_eq!(journal_files(&root.state()).len(), 1);

    root.write_profile(RELOADED_INCLUDE, EXCLUDE);
    let reload = runtime.reload();
    assert!(
        reload.status.success(),
        "reload failed ({}): stdout={} stderr={}",
        reload.status,
        String::from_utf8_lossy(&reload.stdout),
        String::from_utf8_lossy(&reload.stderr)
    );
    assert_plan(&interface, &physical, RELOADED_INCLUDE);
    assert!(exact_route(INITIAL_INCLUDE).is_none());
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(
        runtime.network_change_events(),
        0,
        "owned route changes triggered a network-change feedback loop"
    );

    let foreign = ForeignRoute::install();
    assert!(
        runtime.wait_for_network_change_events(1) >= 1,
        "foreign route change did not reach the macOS network listener"
    );
    assert_plan(&interface, &physical, RELOADED_INCLUDE);
    root.write_profile(CONFLICT, EXCLUDE);
    let failed_reload = runtime.reload();
    assert!(
        !failed_reload.status.success(),
        "conflicting reload unexpectedly succeeded"
    );
    assert_plan(&interface, &physical, RELOADED_INCLUDE);
    let conflict = exact_route(CONFLICT).expect("foreign route disappeared");
    assert!(!conflict.flags.contains('1'));
    assert_eq!(conflict.interface, "lo0");
    drop(foreign);

    let crash = runtime.crash();
    assert!(!crash.status.success());
    wait_for_interface_removal(&interface);
    assert_eq!(journal_files(&root.state()).len(), 1);

    let interfaces_before_restart = utun_interfaces();
    let mut restarted = RuntimeChild::spawn(&root, api_port);
    restarted.wait_for_api(api_port);
    let restarted_interface = wait_for_new_utun(&interfaces_before_restart);
    assert_plan(&restarted_interface, &physical, CONFLICT);
    assert_eq!(journal_files(&root.state()).len(), 1);

    let output = restarted.terminate();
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
    assert!(logs.contains("recovered stale macOS TUN route plan"));
    assert!(logs.contains("macOS TUN route plan rolled back"));
    wait_for_interface_removal(&restarted_interface);
    wait_for_clean(&root.state());
}

fn assert_plan(tun: &str, physical: &str, included: &str) {
    for destination in [LOW_HALF, HIGH_HALF, included] {
        let route = exact_route(destination)
            .unwrap_or_else(|| panic!("managed route `{destination}` is missing"));
        assert!(route.flags.contains('1'), "{route:?}");
        assert_eq!(route.interface, tun, "{route:?}");
    }
    let excluded = exact_route(EXCLUDE).expect("excluded route is missing");
    assert!(excluded.flags.contains('1'), "{excluded:?}");
    assert_eq!(excluded.interface, physical, "{excluded:?}");
}

fn wait_for_clean(state: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let routes_clean = [
            LOW_HALF,
            HIGH_HALF,
            INITIAL_INCLUDE,
            RELOADED_INCLUDE,
            EXCLUDE,
            CONFLICT,
        ]
        .into_iter()
        .all(|destination| exact_route(destination).is_none());
        if routes_clean && journal_files(state).is_empty() {
            return;
        }
        assert!(Instant::now() < deadline, "managed route state remained");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn journal_files(state: &Path) -> Vec<PathBuf> {
    match std::fs::read_dir(state.join("macos-routes")) {
        Ok(entries) => entries
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "json")
            })
            .collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => panic!("read route journals: {error}"),
    }
}

fn reachable_physical_interface() -> String {
    let output = Command::new("/usr/sbin/scutil")
        .env("LC_ALL", "C")
        .arg("--nwi")
        .output()
        .expect("query reachable interfaces");
    assert!(output.status.success(), "scutil --nwi failed");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| {
            let (name, detail) = line.trim().split_once(':')?;
            let name = name.trim();
            (detail.trim_start().starts_with("flags")
                && name != "REACH"
                && !name.starts_with("utun"))
            .then(|| name.to_string())
        })
        .expect("no reachable physical interface")
}

fn exact_route(expected: &str) -> Option<RouteEntry> {
    route_entries()
        .into_iter()
        .find(|route| route.destination == expected)
}

fn route_entries() -> Vec<RouteEntry> {
    let output = Command::new("/usr/sbin/netstat")
        .env("LC_ALL", "C")
        .args(["-rn", "-f", "inet"])
        .output()
        .expect("list IPv4 routes");
    assert!(output.status.success(), "netstat failed");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() < 4 || fields[0] == "Destination" {
                return None;
            }
            Some(RouteEntry {
                destination: normalize_ipv4_destination(fields[0])?,
                flags: fields[2].into(),
                interface: fields[3].into(),
            })
        })
        .collect()
}

fn normalize_ipv4_destination(value: &str) -> Option<String> {
    if value == "default" {
        return Some("0.0.0.0/0".into());
    }
    let (address, explicit_prefix) = value
        .split_once('/')
        .map_or((value, None), |(address, prefix)| (address, Some(prefix)));
    let parts = address.split('.').collect::<Vec<_>>();
    if parts.is_empty() || parts.len() > 4 || parts.iter().any(|part| part.parse::<u8>().is_err()) {
        return None;
    }
    let prefix = explicit_prefix
        .map(str::to_string)
        .unwrap_or_else(|| (parts.len() * 8).to_string());
    let mut parts = parts.into_iter().map(str::to_string).collect::<Vec<_>>();
    parts.resize(4, "0".into());
    Some(format!("{}/{prefix}", parts.join(".")))
}

fn route(arguments: &[&str]) -> Output {
    Command::new("/sbin/route")
        .env("LC_ALL", "C")
        .arg("-n")
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("run route command: {error}"))
}

fn route_ok(arguments: &[&str]) -> Output {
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
            "new utun not observed: {added:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_interface_removal(interface: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while utun_interfaces().contains(interface) {
        assert!(
            Instant::now() < deadline,
            "utun interface `{interface}` remained"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}
