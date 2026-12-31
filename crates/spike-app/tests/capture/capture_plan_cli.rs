//! CLI contracts for read-only Linux capture-plan compilation.

#[path = "../support/temp.rs"]
mod temp;

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;
use temp::TempRoot as SharedTempRoot;

struct TempRoot(SharedTempRoot);

impl TempRoot {
    fn new(label: &str, profile: &str) -> Self {
        let root = SharedTempRoot::new(&format!("spike-capture-plan-{label}"));
        root.write_file("config/Profile.conf", profile);
        Self(root)
    }

    fn profile(&self) -> PathBuf {
        self.0.join("config/Profile.conf")
    }

    fn path(&self) -> &Path {
        self.0.path()
    }
}

fn command(root: &TempRoot, subcommand: &str) -> Command {
    let writable = root.path().join("writable");
    let mut command = Command::new(env!("CARGO_BIN_EXE_spike"));
    command
        .arg(subcommand)
        .arg("--cache-dir")
        .arg(writable.join("cache"))
        .arg("--state-dir")
        .arg(writable.join("state"))
        .arg("--runtime-dir")
        .arg(writable.join("runtime"));
    command
}

#[test]
fn capture_plan_json_is_canonical_and_machine_readable() {
    let root = TempRoot::new(
        "valid",
        "[General]\n\
         bypass-tun = 10.2.3.4/8\n\
         tun-excluded-routes = 192.168.1.20\n\
         tun-included-routes = 192.168.50.9/24, 2001:db8:1::9/64\n\
         ipv6-vif = auto\n\
         include-all-networks = true\n\
         include-local-networks = true\n\
         gateway-restricted-to-lan = true\n\
         [Rule]\nFINAL,DIRECT\n",
    );
    let output = command(&root, "capture-plan")
        .arg("--json")
        .arg("-f")
        .arg(root.profile())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["ok"], true);
    assert_eq!(
        report["plan"]["ipv4"]["excluded_routes"],
        serde_json::json!(["10.0.0.0/8", "192.168.1.20/32"])
    );
    assert_eq!(
        report["plan"]["ipv4"]["included_routes"],
        serde_json::json!(["192.168.50.0/24"])
    );
    assert_eq!(report["plan"]["ipv6"]["mode"], "auto");
    assert_eq!(report["plan"]["ipv6"]["default_route"], "::/0");
    assert_eq!(report["plan"]["gateway"]["restricted_to_lan"], true);
    assert_eq!(report["issues"], serde_json::json!([]));
}

#[test]
fn invalid_capture_plan_is_json_and_exits_one() {
    let root = TempRoot::new(
        "invalid",
        "[General]\n\
         tun-included-routes = not-a-prefix\n\
         include-local-networks = true\n\
         [Rule]\nFINAL,DIRECT\n",
    );
    let output = command(&root, "capture-plan")
        .arg("--json")
        .arg("-f")
        .arg(root.profile())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));

    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["ok"], false);
    assert!(report.get("plan").is_none());
    assert_eq!(report["issues"].as_array().unwrap().len(), 2);
    assert!(
        report["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|issue| issue["key"] == "tun-included-routes")
    );
}

#[test]
fn gateway_doctor_embeds_the_same_dry_run_plan() {
    let root = TempRoot::new(
        "doctor",
        "[General]\n\
         tun-excluded-routes = 10.0.0.0/8\n\
         gateway-restricted-to-lan = true\n\
         [Rule]\nFINAL,DIRECT\n",
    );
    let output = command(&root, "doctor")
        .arg("--gateway")
        .arg("--json")
        .arg("--mixed-port")
        .arg("0")
        .arg("-f")
        .arg(root.profile())
        .output()
        .unwrap();

    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], 2);
    assert_eq!(report["gateway"], true);
    assert_eq!(report["capture_plan"]["ok"], true);
    assert_eq!(
        report["capture_plan"]["plan"]["ipv4"]["excluded_routes"],
        serde_json::json!(["10.0.0.0/8"])
    );
    let check = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == "linux.capture-plan")
        .unwrap();
    assert_eq!(check["status"], "pass");
}

#[test]
fn gateway_doctor_fails_an_invalid_capture_plan() {
    let root = TempRoot::new(
        "doctor-invalid",
        "[General]\n\
         tun-included-routes = 10.0.0.0/8\n\
         tun-excluded-routes = 10.0.0.0/8\n\
         [Rule]\nFINAL,DIRECT\n",
    );
    let output = command(&root, "doctor")
        .arg("--gateway")
        .arg("--json")
        .arg("--mixed-port")
        .arg("0")
        .arg("-f")
        .arg(root.profile())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));

    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(report["capture_plan"]["ok"], false);
    assert!(report["capture_plan"].get("plan").is_none());
    let check = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == "linux.capture-plan")
        .unwrap();
    assert_eq!(check["status"], "fail");
    assert!(!check["remediation"].as_array().unwrap().is_empty());
}

#[test]
fn capture_plan_validates_the_same_device_and_gateway_arguments_as_run() {
    let root = TempRoot::new("gateway-input", "[Rule]\nFINAL,DIRECT\n");
    for (options, expected) in [
        (vec!["--gateway-interface", "mock-lan"], false),
        (vec!["--gateway-client-cidr", "192.0.2.0/24"], false),
        (vec!["--tun-mtu", "0"], false),
        (vec!["--tun-name", "bad/name"], false),
        (
            vec![
                "--tun-auto-route",
                "--gateway-interface",
                "mock-lan",
                "--gateway-client-cidr",
                "192.0.2.0/24",
            ],
            true,
        ),
    ] {
        let output = command(&root, "capture-plan")
            .args(&options)
            .args(["--json", "-f"])
            .arg(root.profile())
            .output()
            .unwrap();
        assert_eq!(output.status.success(), expected, "{options:?}: {output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["ok"], expected);
    }
}
