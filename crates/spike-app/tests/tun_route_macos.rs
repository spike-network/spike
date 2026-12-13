//! Privileged transactional macOS route lifecycle checks.

#![cfg(target_os = "macos")]

#[path = "support/tun.rs"]
mod tun;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};
use tun::{
    RuntimeChild as SharedRuntimeChild, TempRoot as SharedTempRoot,
    macos_route_journals as journal_files, reserve_port, route, route_ok, spike_run_command,
    utun_interfaces, wait_for_interface_removal, wait_for_new_utun,
};

const PRIVILEGED_TEST_ENV: &str = "SPIKE_MACOS_TUN_TESTS";
const LOW_HALF: &str = "0.0.0.0/1";
const HIGH_HALF: &str = "128.0.0.0/1";
const INITIAL_INCLUDE: &str = "203.0.113.0/24";
const RELOADED_INCLUDE: &str = "203.0.113.128/25";
const EXCLUDE: &str = "198.51.100.0/24";
const CONFLICT: &str = "192.0.2.0/24";

struct TempRoot(SharedTempRoot);

impl TempRoot {
    fn new() -> Self {
        Self(SharedTempRoot::new("spike-tun-route-macos"))
    }

    fn profile(&self) -> PathBuf {
        self.0.join("Profile.conf")
    }

    fn state(&self) -> PathBuf {
        self.0.state_dir()
    }

    fn write_profile(&self, included: &str, excluded: &str) {
        self.0.write_file(
            "Profile.conf",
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
        );
    }
}

struct RuntimeChild(SharedRuntimeChild);

impl RuntimeChild {
    fn spawn(root: &TempRoot, api_port: u16) -> Self {
        let mut command = spike_run_command(&root.0, &root.profile());
        command.args([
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
        ]);
        Self(SharedRuntimeChild::spawn(&mut command, Some(api_port)).with_graceful_drop())
    }

    fn wait_for_api(&mut self, port: u16) {
        self.0.wait_for_api(port);
    }

    fn reload(&self) -> Output {
        self.0.reload()
    }

    fn network_change_events(&self) -> u64 {
        let status = self.0.cli_json(&["status"]);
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

    fn terminate(self) -> Output {
        self.0.terminate_and_wait()
    }

    fn crash(self) -> Output {
        self.0.crash()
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
    let events_before_foreign_route = runtime.network_change_events();

    let foreign = ForeignRoute::install();
    assert!(
        runtime.wait_for_network_change_events(events_before_foreign_route + 1)
            > events_before_foreign_route,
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
