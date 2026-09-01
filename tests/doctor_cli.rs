//! End-to-end contract for Linux runtime prerequisite diagnostics.

use serde_json::Value;
use std::fs;
use std::net::{TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "spike-doctor-{label}-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(path.join("config")).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn profile(&self) -> PathBuf {
        let profile = self.0.join("config/Profile.conf");
        fs::write(
            &profile,
            "[General]\ndns-server = 127.0.0.1\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&profile, fs::Permissions::from_mode(0o600)).unwrap();
        }
        profile
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn doctor_command(root: &TempRoot) -> Command {
    let writable = root.path().join("writable");
    let mut command = Command::new(env!("CARGO_BIN_EXE_spike"));
    command
        .arg("doctor")
        .arg("--cache-dir")
        .arg(writable.join("cache"))
        .arg("--state-dir")
        .arg(writable.join("state"))
        .arg("--runtime-dir")
        .arg(writable.join("runtime"));
    command
}

#[test]
fn doctor_json_has_stable_checks_and_actionable_concerns() {
    let root = TempRoot::new("json");
    let output = doctor_command(&root)
        .arg("--json")
        .arg("--mixed-port")
        .arg("0")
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
    assert_eq!(report["schema_version"], 2);
    assert_eq!(report["ok"], true);
    assert_eq!(report["gateway"], false);
    let checks = report["checks"].as_array().unwrap();
    let ids: Vec<_> = checks
        .iter()
        .map(|check| check["id"].as_str().unwrap())
        .collect();
    for expected in [
        "filesystem.profile",
        "filesystem.runtime-directories",
        "profile.validation",
        "profile.compatibility",
        "port.data",
        "data.security",
        "port.api",
        "port.dns",
        "dns.configuration",
        "dns.system-resolver",
        "certificate.trust-roots",
        "certificate.verification",
        "api.security",
        "linux.capture-plan",
        "linux.tun",
        "linux.cap-net-bind-service",
        "linux.cap-net-admin",
        "linux.route-table",
        "linux.ip-command",
        "linux.nft-command",
        "linux.ip-forward",
        "linux.rp-filter",
    ] {
        assert!(ids.contains(&expected), "missing doctor check {expected}");
    }
    for check in checks {
        if matches!(check["status"].as_str(), Some("warning" | "fail")) {
            assert!(
                !check["remediation"].as_array().unwrap().is_empty(),
                "concern has no remediation: {}",
                check["id"]
            );
        }
    }
    let counted = report["summary"]["passed"].as_u64().unwrap()
        + report["summary"]["warnings"].as_u64().unwrap()
        + report["summary"]["failures"].as_u64().unwrap()
        + report["summary"]["skipped"].as_u64().unwrap();
    assert_eq!(counted as usize, checks.len());
}

#[test]
fn doctor_enforces_the_same_public_data_listener_guard_as_run() {
    let root = TempRoot::new("public-listener-security");
    let profile = root.profile();
    let output = doctor_command(&root)
        .arg("--json")
        .arg("--listen")
        .arg("0.0.0.0")
        .arg("--mixed-port")
        .arg("0")
        .arg("-f")
        .arg(&profile)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let data_security = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == "data.security")
        .unwrap();
    assert_eq!(data_security["status"], "fail");
    assert!(
        data_security["remediation"][0]
            .as_str()
            .unwrap()
            .contains("--proxy-auth")
    );

    let authenticated = doctor_command(&root)
        .arg("--json")
        .arg("--listen")
        .arg("0.0.0.0")
        .arg("--mixed-port")
        .arg("0")
        .arg("--proxy-auth")
        .arg("alice:secret")
        .arg("-f")
        .arg(profile)
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&authenticated.stdout).unwrap();
    let data_security = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == "data.security")
        .unwrap();
    assert_eq!(data_security["status"], "pass");
}

#[test]
fn doctor_text_fails_for_an_occupied_port_and_prints_a_fix() {
    let root = TempRoot::new("occupied");
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = occupied.local_addr().unwrap().port();
    let output = doctor_command(&root)
        .arg("--mixed-port")
        .arg(port.to_string())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("doctor: FAILED"));
    assert!(stdout.contains("[FAIL] port.data"));
    assert!(stdout.contains(&format!("sport = :{port}")));
    assert!(stdout.contains("  fix:"));
}

#[cfg(target_os = "linux")]
#[test]
fn doctor_accepts_an_exact_listener_owned_by_the_allowed_process() {
    let root = TempRoot::new("allowed-listener-owner");
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = occupied.local_addr().unwrap().port();
    let output = doctor_command(&root)
        .arg("--json")
        .arg("--mixed-port")
        .arg(port.to_string())
        .arg("--allow-listener-owner-pid")
        .arg(std::process::id().to_string())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let data = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == "port.data")
        .unwrap();
    assert_eq!(data["status"], "pass");
    assert!(
        data["details"][0]
            .as_str()
            .unwrap()
            .contains("held by listener owner pid")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn doctor_still_rejects_duplicate_candidate_listeners_from_the_allowed_process() {
    let root = TempRoot::new("allowed-listener-owner-duplicate");
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = occupied.local_addr().unwrap().port();
    let output = doctor_command(&root)
        .arg("--json")
        .arg("--mixed-port")
        .arg(port.to_string())
        .arg("--api-port")
        .arg(port.to_string())
        .arg("--allow-listener-owner-pid")
        .arg(std::process::id().to_string())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let api = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == "port.api")
        .unwrap();
    assert_eq!(api["status"], "fail");
    assert!(
        api["details"][0]
            .as_str()
            .unwrap()
            .contains("duplicates another candidate listener")
    );
}

#[test]
fn doctor_fails_when_the_dns_tcp_half_of_a_pair_is_occupied() {
    let root = TempRoot::new("dns-tcp-occupied");
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = occupied.local_addr().unwrap().port();
    let profile = root.path().join("config/Profile.conf");
    fs::write(
        &profile,
        format!(
            "[General]\n\
             mixed-port = 0\n\
             hijack-dns = 127.0.0.1:{port}\n\
             [Rule]\n\
             FINAL,DIRECT\n"
        ),
    )
    .unwrap();

    let output = doctor_command(&root)
        .arg("--json")
        .arg("-f")
        .arg(profile)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let dns = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == "port.dns")
        .unwrap();
    assert_eq!(dns["status"], "fail");
    assert!(
        dns["details"]
            .as_array()
            .unwrap()
            .iter()
            .any(|detail| detail.as_str().unwrap().contains("dns tcp://"))
    );
}

#[test]
fn doctor_reports_both_dns_protocols_when_the_pair_is_occupied() {
    let root = TempRoot::new("dns-pair-occupied");
    let occupied_tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = occupied_tcp.local_addr().unwrap().port();
    let _occupied_udp = std::net::UdpSocket::bind(("127.0.0.1", port)).unwrap();
    let profile = root.path().join("config/Profile.conf");
    fs::write(
        &profile,
        format!(
            "[General]\n\
             mixed-port = 0\n\
             hijack-dns = 127.0.0.1:{port}\n\
             [Rule]\n\
             FINAL,DIRECT\n"
        ),
    )
    .unwrap();

    let output = doctor_command(&root)
        .arg("--json")
        .arg("-f")
        .arg(profile)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let dns = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == "port.dns")
        .unwrap();
    assert_eq!(dns["status"], "fail");
    let details = dns["details"].as_array().unwrap();
    assert!(
        details
            .iter()
            .any(|detail| detail.as_str().unwrap().contains("dns udp://"))
    );
    assert!(
        details
            .iter()
            .any(|detail| detail.as_str().unwrap().contains("dns tcp://"))
    );
}

#[cfg(unix)]
#[test]
fn doctor_accepts_dual_stack_dns_wildcard_pair() {
    let root = TempRoot::new("dns-dual-stack-wildcard");
    let reserved_tcp = TcpListener::bind("0.0.0.0:0").unwrap();
    let port = reserved_tcp.local_addr().unwrap().port();
    let reserved_udp = UdpSocket::bind(("0.0.0.0", port)).unwrap();
    drop(reserved_udp);
    drop(reserved_tcp);
    let profile = root.path().join("config/Profile.conf");
    fs::write(
        &profile,
        format!(
            "[General]\n\
             mixed-port = 0\n\
             hijack-dns = *:{port},[::]:{port}\n\
             [Rule]\n\
             FINAL,DIRECT\n"
        ),
    )
    .unwrap();

    let output = doctor_command(&root)
        .arg("--json")
        .arg("-f")
        .arg(profile)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let dns = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == "port.dns")
        .unwrap();
    assert_eq!(dns["status"], "pass");
    let details = dns["details"].as_array().unwrap();
    assert!(
        details
            .iter()
            .any(|detail| detail.as_str().unwrap().contains("0.0.0.0"))
    );
    assert!(
        details
            .iter()
            .any(|detail| detail.as_str().unwrap().contains("[::]"))
    );
}

#[test]
fn doctor_json_reports_a_missing_profile_without_aborting_the_report() {
    let root = TempRoot::new("missing");
    let missing = root.path().join("config/missing.conf");
    let output = doctor_command(&root)
        .arg("--json")
        .arg("--mixed-port")
        .arg("0")
        .arg("-f")
        .arg(&missing)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));

    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["ok"], false);
    let profile = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == "filesystem.profile")
        .unwrap();
    assert_eq!(profile["status"], "fail");
    assert!(
        profile["remediation"][0]
            .as_str()
            .unwrap()
            .contains("test -r")
    );
    assert!(report["checks"].as_array().unwrap().len() > 10);
}
