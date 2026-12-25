//! Privileged transactional Linux route lifecycle checks.

#![cfg(target_os = "linux")]

#[path = "../support/tun.rs"]
mod tun;

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, Instant};
use tun::{
    RuntimeChild as SharedRuntimeChild, TempRoot as SharedTempRoot, ip, ip_ok,
    linux_route_journals as journal_files, reserve_port, spike_run_command,
};

const PRIVILEGED_TEST_ENV: &str = "SPIKE_PRIVILEGED_TESTS";
const SPIKE_ROUTE_PROTOCOL: &str = "242";

struct TempRoot(SharedTempRoot);

impl TempRoot {
    fn new() -> Self {
        Self(SharedTempRoot::new("spike-tun-route"))
    }

    fn profile(&self) -> PathBuf {
        self.0.join("Profile.conf")
    }

    fn state(&self) -> PathBuf {
        self.0.state_dir()
    }

    fn write_profile(
        &self,
        ipv4_included: &[&str],
        ipv4_excluded: &[&str],
        ipv6_included: &[&str],
        ipv6_excluded: &[&str],
    ) {
        self.0.write_file(
            "Profile.conf",
            format!(
                "[General]\n\
                 loglevel = info\n\
                 mixed-port = 0\n\
                 ipv6-vif = always\n\
                 tun-included-routes = {}\n\
                 tun-excluded-routes = {}\n\
                 [Rule]\n\
                 FINAL,REJECT\n",
                ipv4_included
                    .iter()
                    .chain(ipv6_included)
                    .copied()
                    .collect::<Vec<_>>()
                    .join(", "),
                ipv4_excluded
                    .iter()
                    .chain(ipv6_excluded)
                    .copied()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    }
}

struct RuntimeChild(SharedRuntimeChild);

impl RuntimeChild {
    fn spawn(root: &TempRoot, name: &str, api_port: u16, table: u32, priority: u32) -> Self {
        let mut command = spike_run_command(&root.0, &root.profile());
        command.args([
            "--api-port",
            &api_port.to_string(),
            "--tun",
            "--tun-name",
            name,
            "--tun-address",
            "198.19.252.1/30",
            "--tun-ipv6-address",
            "fd00:6152:4::1/64",
            "--tun-auto-route",
            "--tun-route-table",
            &table.to_string(),
            "--tun-route-priority",
            &priority.to_string(),
            "--shutdown-deadline",
            "2",
        ]);
        Self(SharedRuntimeChild::spawn(&mut command, Some(api_port)).with_graceful_drop())
    }

    fn wait_for_api(&mut self, port: u16) {
        self.0.wait_for_api(port);
    }

    fn assert_running(&mut self, operation: &str) {
        self.0.assert_running(operation);
    }

    fn revision(&self) -> u64 {
        self.0.cli_json(&["status"])["revision"].as_u64().unwrap()
    }

    fn reload(&self) -> Output {
        self.0.reload()
    }

    fn signal(&self, signal: libc::c_int) {
        self.0.signal(signal);
    }

    fn wait_with_output(self) -> Output {
        self.0.wait_with_output()
    }

    fn terminate(self) -> Output {
        self.0.terminate_and_wait()
    }

    fn crash(self) -> Output {
        self.0.crash()
    }
}

struct ForeignObjects {
    rule_priority: u32,
    route_table: u32,
}

impl ForeignObjects {
    fn install(rule_priority: u32, route_table: u32) -> Self {
        ip_ok(&[
            "-4",
            "rule",
            "add",
            "priority",
            &rule_priority.to_string(),
            "to",
            "192.0.2.0/24",
            "lookup",
            "main",
        ]);
        ip_ok(&[
            "-4",
            "route",
            "add",
            "blackhole",
            "203.0.113.0/24",
            "table",
            &route_table.to_string(),
            "proto",
            "static",
        ]);
        Self {
            rule_priority,
            route_table,
        }
    }

    fn assert_present(&self) {
        assert!(
            rules("-4").iter().any(|rule| {
                numeric(rule.get("priority")) == Some(self.rule_priority)
                    && rule_destination(rule, "-4") == "192.0.2.0/24"
                    && table(rule.get("table")) == Some(254)
                    && rule.get("protocol").is_none()
            }),
            "foreign rule disappeared"
        );
        assert_eq!(route_table("-4", self.route_table).len(), 1);
    }
}

impl Drop for ForeignObjects {
    fn drop(&mut self) {
        let _ = ip(&[
            "-4",
            "rule",
            "del",
            "priority",
            &self.rule_priority.to_string(),
            "to",
            "192.0.2.0/24",
            "lookup",
            "main",
        ]);
        let _ = ip(&[
            "-4",
            "route",
            "del",
            "blackhole",
            "203.0.113.0/24",
            "table",
            &self.route_table.to_string(),
            "proto",
            "static",
        ]);
    }
}

fn rules(family: &str) -> Vec<Value> {
    serde_json::from_slice(&ip_ok(&["-json", family, "rule", "show"]).stdout).unwrap()
}

fn route_table(family: &str, table: u32) -> Vec<Value> {
    serde_json::from_slice(
        &ip_ok(&[
            "-json",
            family,
            "route",
            "show",
            "table",
            &table.to_string(),
        ])
        .stdout,
    )
    .unwrap()
}

fn numeric(value: Option<&Value>) -> Option<u32> {
    value.and_then(|value| match value {
        Value::Number(number) => number.as_u64().and_then(|number| number.try_into().ok()),
        Value::String(value) => value.parse().ok(),
        _ => None,
    })
}

fn table(value: Option<&Value>) -> Option<u32> {
    match value? {
        Value::String(value) if value == "main" => Some(254),
        value => numeric(Some(value)),
    }
}

fn rule_destination(rule: &Value, family: &str) -> String {
    let Some(destination) = rule.get("dst").and_then(Value::as_str) else {
        return if family == "-4" { "0.0.0.0/0" } else { "::/0" }.into();
    };
    if destination.contains('/') {
        destination.into()
    } else {
        format!(
            "{destination}/{}",
            numeric(rule.get("dstlen")).unwrap_or(if family == "-4" { 32 } else { 128 })
        )
    }
}

fn managed_rule_signatures(family: &str, priority: u32) -> Vec<String> {
    let mut signatures = rules(family)
        .into_iter()
        .filter(|rule| {
            rule.get("protocol").and_then(Value::as_str) == Some(SPIKE_ROUTE_PROTOCOL)
                && numeric(rule.get("priority")).is_some_and(|value| value >= priority)
        })
        .map(|rule| {
            let selector = match (numeric(rule.get("uid_start")), numeric(rule.get("uid_end"))) {
                (Some(start), Some(end)) => format!("uid:{start}-{end}"),
                _ => rule_destination(&rule, family),
            };
            format!(
                "{}:{selector}:{}",
                numeric(rule.get("priority")).unwrap(),
                table(rule.get("table")).unwrap()
            )
        })
        .collect::<Vec<_>>();
    signatures.sort_unstable();
    signatures
}

fn expected_signatures(priority: u32, entries: &[(&str, u32)]) -> Vec<String> {
    // SAFETY: geteuid only reads the process credentials.
    let uid = unsafe { libc::geteuid() };
    std::iter::once(format!("{priority}:uid:{uid}-{uid}:254"))
        .chain(
            entries
                .iter()
                .enumerate()
                .map(|(offset, (destination, lookup))| {
                    format!("{}:{destination}:{lookup}", priority + 1 + offset as u32)
                }),
        )
        .collect()
}

fn wait_for_plan(
    runtime: &mut RuntimeChild,
    table_id: u32,
    priority: u32,
    ipv4_expected: &[String],
    ipv6_expected: &[String],
) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let ipv4_routes = route_table("-4", table_id);
        let ipv6_routes = route_table("-6", table_id);
        let ipv4_ready = ipv4_routes.iter().any(|route| {
            route.get("dst").and_then(Value::as_str) == Some("default")
                && route.get("protocol").and_then(Value::as_str) == Some(SPIKE_ROUTE_PROTOCOL)
        });
        let ipv6_ready = ipv6_routes.iter().any(|route| {
            route.get("dst").and_then(Value::as_str) == Some("default")
                && route.get("protocol").and_then(Value::as_str) == Some(SPIKE_ROUTE_PROTOCOL)
        });
        if ipv4_ready
            && ipv6_ready
            && managed_rule_signatures("-4", priority) == ipv4_expected
            && managed_rule_signatures("-6", priority) == ipv6_expected
        {
            return;
        }
        runtime.assert_running("route plan convergence");
        assert!(
            Instant::now() < deadline,
            "Linux route plan did not converge"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_revision(runtime: &RuntimeChild, minimum: u64) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let revision = runtime.revision();
        if revision >= minimum {
            return revision;
        }
        assert!(
            Instant::now() < deadline,
            "runtime revision did not advance"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_stable_revision(runtime: &RuntimeChild, minimum: u64) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut revision = wait_for_revision(runtime, minimum);
    let mut stable_since = Instant::now();
    loop {
        std::thread::sleep(Duration::from_millis(20));
        let current = runtime.revision();
        if current != revision {
            revision = current;
            stable_since = Instant::now();
        } else if stable_since.elapsed() >= Duration::from_secs(1) {
            return revision;
        }
        assert!(
            Instant::now() < deadline,
            "runtime revision did not stabilize"
        );
    }
}

fn wait_for_clean(table_id: u32, priority: u32, state: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if route_table("-4", table_id).is_empty()
            && route_table("-6", table_id).is_empty()
            && managed_rule_signatures("-4", priority).is_empty()
            && managed_rule_signatures("-6", priority).is_empty()
            && journal_files(state).is_empty()
        {
            return;
        }
        assert!(Instant::now() < deadline, "managed route state remained");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_failed_start(mut runtime: RuntimeChild) -> Output {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if runtime.0.child_mut().try_wait().unwrap().is_some() {
            return runtime.wait_with_output();
        }
        assert!(
            Instant::now() < deadline,
            "conflicting route did not reject startup"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
#[ignore = "requires /dev/net/tun, iproute2, CAP_NET_ADMIN, and an isolated Linux network namespace"]
fn privileged_tun_routes_reload_rollback_and_crash_recovery() {
    assert_eq!(
        std::env::var(PRIVILEGED_TEST_ENV).as_deref(),
        Ok("1"),
        "set {PRIVILEGED_TEST_ENV}=1 only inside a disposable network namespace"
    );
    assert!(std::path::Path::new("/dev/net/tun").exists());

    let process = std::process::id();
    let table_id = 22_000 + process % 1000;
    let priority = 12_000 + (process % 500) * 10;
    let foreign_table = 30_000 + process % 1000;
    let foreign_priority = 25_000 + process % 1000;
    let api_port = reserve_port();
    let tun_name = format!("spr{process:x}");
    assert!(tun_name.len() <= 15);
    let root = TempRoot::new();
    root.write_profile(
        &["10.1.0.0/16"],
        &["10.0.0.0/8"],
        &["2001:db8:1::/48"],
        &["2001:db8::/32"],
    );
    let foreign = ForeignObjects::install(foreign_priority, foreign_table);

    let initial = expected_signatures(
        priority,
        &[
            ("10.1.0.0/16", table_id),
            ("10.0.0.0/8", 254),
            ("0.0.0.0/0", table_id),
        ],
    );
    let ipv6_initial = expected_signatures(
        priority,
        &[
            ("2001:db8:1::/48", table_id),
            ("2001:db8::/32", 254),
            ("::/0", table_id),
        ],
    );
    let mut runtime = RuntimeChild::spawn(&root, &tun_name, api_port, table_id, priority);
    runtime.wait_for_api(api_port);
    wait_for_plan(&mut runtime, table_id, priority, &initial, &ipv6_initial);
    foreign.assert_present();
    assert_eq!(journal_files(&root.state()).len(), 1);

    root.write_profile(
        &["172.16.1.0/24"],
        &["172.16.0.0/12"],
        &["2001:db8:2::/48"],
        &["2001:db8::/32"],
    );
    runtime.signal(libc::SIGHUP);
    let reloaded = expected_signatures(
        priority,
        &[
            ("172.16.1.0/24", table_id),
            ("172.16.0.0/12", 254),
            ("0.0.0.0/0", table_id),
        ],
    );
    let ipv6_reloaded = expected_signatures(
        priority,
        &[
            ("2001:db8:2::/48", table_id),
            ("2001:db8::/32", 254),
            ("::/0", table_id),
        ],
    );
    wait_for_plan(&mut runtime, table_id, priority, &reloaded, &ipv6_reloaded);
    // The profile write also wakes the file watcher, so it can enqueue a
    // second successful reload behind SIGHUP. Establish the baseline only
    // after both reload paths have gone quiet.
    let stable_revision = wait_for_stable_revision(&runtime, 2);

    let conflicting_priority = priority + 4;
    ip_ok(&[
        "-4",
        "rule",
        "add",
        "priority",
        &conflicting_priority.to_string(),
        "to",
        "198.51.100.0/24",
        "lookup",
        "main",
    ]);
    root.write_profile(
        &["172.16.1.128/25", "172.16.1.0/24"],
        &["172.16.0.0/12"],
        &["2001:db8:2:1::/64", "2001:db8:2::/48"],
        &["2001:db8::/32"],
    );
    let failed_reload = runtime.reload();
    assert!(
        !failed_reload.status.success(),
        "conflicting reload unexpectedly succeeded: stdout={} stderr={}",
        String::from_utf8_lossy(&failed_reload.stdout),
        String::from_utf8_lossy(&failed_reload.stderr)
    );
    assert_eq!(runtime.revision(), stable_revision);
    assert_eq!(managed_rule_signatures("-4", priority), reloaded);
    assert_eq!(managed_rule_signatures("-6", priority), ipv6_reloaded);
    assert!(
        rules("-4").iter().any(|rule| {
            numeric(rule.get("priority")) == Some(conflicting_priority)
                && rule_destination(rule, "-4") == "198.51.100.0/24"
                && rule.get("protocol").is_none()
        }),
        "failed reload removed a foreign rule"
    );
    ip_ok(&[
        "-4",
        "rule",
        "del",
        "priority",
        &conflicting_priority.to_string(),
        "to",
        "198.51.100.0/24",
        "lookup",
        "main",
    ]);

    let crash = runtime.crash();
    assert!(!crash.status.success());
    assert_eq!(journal_files(&root.state()).len(), 1);
    assert_eq!(managed_rule_signatures("-4", priority), reloaded);
    assert_eq!(managed_rule_signatures("-6", priority), ipv6_reloaded);

    let recovered = expected_signatures(
        priority,
        &[
            ("172.16.1.128/25", table_id),
            ("172.16.1.0/24", table_id),
            ("172.16.0.0/12", 254),
            ("0.0.0.0/0", table_id),
        ],
    );
    let ipv6_recovered = expected_signatures(
        priority,
        &[
            ("2001:db8:2:1::/64", table_id),
            ("2001:db8:2::/48", table_id),
            ("2001:db8::/32", 254),
            ("::/0", table_id),
        ],
    );
    let mut restarted = RuntimeChild::spawn(&root, &tun_name, api_port, table_id, priority);
    restarted.wait_for_api(api_port);
    wait_for_plan(
        &mut restarted,
        table_id,
        priority,
        &recovered,
        &ipv6_recovered,
    );
    assert_eq!(journal_files(&root.state()).len(), 1);
    foreign.assert_present();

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
    assert!(logs.contains("recovered stale Linux route plan"));
    assert!(logs.contains("Linux TUN route plan rolled back"));
    wait_for_clean(table_id, priority, &root.state());
    foreign.assert_present();

    ip_ok(&[
        "-4",
        "route",
        "add",
        "blackhole",
        "198.51.100.0/24",
        "table",
        &table_id.to_string(),
        "proto",
        "static",
    ]);
    let failed = wait_for_failed_start(RuntimeChild::spawn(
        &root, &tun_name, api_port, table_id, priority,
    ));
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("contains a non-Spike route"));
    let collision = route_table("-4", table_id);
    assert_eq!(collision.len(), 1);
    assert_eq!(collision[0]["type"], "blackhole");
    ip_ok(&[
        "-4",
        "route",
        "del",
        "blackhole",
        "198.51.100.0/24",
        "table",
        &table_id.to_string(),
        "proto",
        "static",
    ]);
    foreign.assert_present();
    drop(foreign);
}
