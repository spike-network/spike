//! Non-privileged CLI contracts for TPROXY planning and mode selection.

#[path = "../support/temp.rs"]
mod temp;

use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;
use temp::TempRoot as SharedTempRoot;

struct TempRoot(SharedTempRoot);

impl TempRoot {
    fn new(label: &str, profile: &str) -> Self {
        let root = SharedTempRoot::new(&format!("spike-tproxy-cli-{label}"));
        root.write_file("config/Profile.conf", profile);
        Self(root)
    }

    fn profile(&self) -> PathBuf {
        self.0.join("config/Profile.conf")
    }

    fn command(&self, subcommand: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_spike"));
        command
            .arg("--cache-dir")
            .arg(self.0.cache_dir())
            .arg("--state-dir")
            .arg(self.0.state_dir())
            .arg("--runtime-dir")
            .arg(self.0.runtime_dir())
            .arg(subcommand);
        command
    }
}

fn profile() -> &'static str {
    "[General]\n\
     mixed-port = 0\n\
     tun-excluded-routes = 10.0.0.0/8\n\
     tun-included-routes = 10.1.0.0/16 #!REQUIREMENT SYSTEM==\"macOS\"\n\
     [Rule]\n\
     FINAL,DIRECT\n"
}

#[test]
fn tproxy_plan_json_is_auditable_and_owner_scoped() {
    let root = TempRoot::new("json", profile());
    let output = root
        .command("tproxy-plan")
        .args([
            "--json",
            "--uid",
            "1000",
            "--port",
            "16154",
            "--mark",
            "0x1234",
            "--route-table",
            "22061",
            "--rule-priority",
            "12000",
            "--gateway-interface",
            "eth0",
            "--gateway-client-cidr",
            "192.168.1.99/24",
            "--file",
        ])
        .arg(root.profile())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], 3);
    assert_eq!(report["ok"], true);
    let plan = &report["plan"];
    assert_eq!(plan["effective_uid"], 1000);
    assert_eq!(plan["listener_port"], 16154);
    assert_eq!(plan["ipv6_enabled"], false);
    assert_eq!(plan["policy_routing"]["mark"], 0x1234);
    assert_eq!(plan["policy_routing"]["table"], 22061);
    assert_eq!(plan["policy_routing"]["priority"], 12000);
    assert_eq!(plan["gateway"]["forwarding_enabled"], true);
    assert_eq!(plan["gateway"]["interfaces"], serde_json::json!(["eth0"]));
    assert_eq!(
        plan["gateway"]["client_cidrs"],
        serde_json::json!(["192.168.1.0/24"])
    );
    let owner = plan["owner"].as_str().unwrap();
    assert_eq!(owner.len(), 24);
    assert_eq!(plan["nftables"]["table"], format!("spike_{}", &owner[..16]));
    assert_eq!(plan["nftables"]["comment"], format!("spike:{owner}"));
    let script = plan["nftables"]["script"].as_str().unwrap();
    assert!(script.contains("meta skuid 1000 return"));
    assert!(script.contains("tproxy ip to :16154"));
    assert!(script.contains("meta mark set 0x00001234"));
    assert!(script.contains("iifname != { \"lo\", \"eth0\" } counter return"));
    assert!(script.contains("ip saddr != { 192.168.1.0/24 } counter return"));
    assert!(
        script.find("10.1.0.0/16 meta l4proto tcp").unwrap()
            < script.find("10.0.0.0/8 return").unwrap()
    );
    assert!(!script.contains("REQUIREMENT"));
    assert_eq!(report["issues"], serde_json::json!([]));
}

#[test]
fn tproxy_plan_dns_redirect_is_explicit_and_profile_checked() {
    let root = TempRoot::new(
        "dns-redirect",
        "[General]\nhijack-dns = *:5353\n[Rule]\nFINAL,DIRECT\n",
    );
    let output = root
        .command("tproxy-plan")
        .args(["--json", "--dns-redirect-port", "5353", "--file"])
        .arg(root.profile())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["plan"]["dns_redirect_port"], 5353);
    let script = report["plan"]["nftables"]["script"].as_str().unwrap();
    assert!(script.contains("tcp dport 53 return"));
    assert!(script.contains("udp dport 53 redirect to :5353"));

    let invalid = TempRoot::new("dns-redirect-missing-listener", profile());
    let output = invalid
        .command("tproxy-plan")
        .args(["--json", "--dns-redirect-port", "5353", "--file"])
        .arg(invalid.profile())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(report["issues"][0]["key"], "hijack-dns");
}

#[test]
fn tproxy_plan_text_includes_apply_and_exact_rollback_steps() {
    let root = TempRoot::new("text", profile());
    let output = root
        .command("tproxy-plan")
        .args(["--uid", "1000", "--file"])
        .arg(root.profile())
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    for expected in [
        "tproxy-plan: OK",
        "apply policy routing:",
        "ip -4 route add table",
        "ip -4 rule add priority",
        "apply nftables",
        "table ip spike_",
        "rollback:",
        "nft delete table ip spike_",
        "ip -4 rule del priority",
    ] {
        assert!(
            stdout.contains(expected),
            "missing `{expected}` in:\n{stdout}"
        );
    }
}

#[test]
fn manual_tproxy_plan_reports_ipv6_listener() {
    let root = TempRoot::new(
        "ipv6",
        "[General]\nipv6-vif = always\n[Rule]\nFINAL,DIRECT\n",
    );
    let output = root
        .command("tproxy-plan")
        .args(["--json", "--file"])
        .arg(root.profile())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["plan"]["ipv6_enabled"], true);
    assert!(report["issues"].as_array().unwrap().is_empty());
}

#[test]
fn auto_ipv6_tproxy_plan_follows_kernel_ipv6_capability() {
    let root = TempRoot::new(
        "ipv6-auto",
        "[General]\nipv6-vif = auto\n[Rule]\nFINAL,DIRECT\n",
    );
    let output = root
        .command("tproxy-plan")
        .args(["--json", "--file"])
        .arg(root.profile())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["ok"], true);

    let expected_ipv6 = {
        #[cfg(target_os = "linux")]
        let sysctl_disabled = [
            "/proc/sys/net/ipv6/conf/all/disable_ipv6",
            "/proc/sys/net/ipv6/conf/lo/disable_ipv6",
        ]
        .into_iter()
        .any(|path| {
            std::fs::read_to_string(path)
                .ok()
                .is_some_and(|v| v.trim() == "1")
        });
        #[cfg(not(target_os = "linux"))]
        let sysctl_disabled = false;
        !sysctl_disabled && std::net::UdpSocket::bind("[::]:0").is_ok()
    };

    assert_eq!(report["plan"]["ipv6_enabled"], expected_ipv6);
    if expected_ipv6 {
        assert_eq!(report["plan"]["nftables"]["family"], "inet");
        assert_eq!(
            report["plan"]["policy_routing"]["apply_commands"]
                .as_array()
                .unwrap()
                .len(),
            4
        );
    } else {
        assert_eq!(report["plan"]["nftables"]["family"], "ip");
        assert_eq!(
            report["plan"]["policy_routing"]["apply_commands"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }
}

#[test]
fn auto_ipv6_dns_redirect_allows_ipv4_only_hijack_listener_while_always_errors() {
    let auto_root = TempRoot::new(
        "ipv6-auto-dns-v4-only",
        "[General]\nipv6-vif = auto\nhijack-dns = *:5353\n[Rule]\nFINAL,DIRECT\n",
    );
    let output = auto_root
        .command("tproxy-plan")
        .args(["--json", "--dns-redirect-port", "5353", "--file"])
        .arg(auto_root.profile())
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["plan"]["dns_redirect_port"], 5353);
    let script = report["plan"]["nftables"]["script"].as_str().unwrap();
    assert!(script.contains("dns-capture-udp:0.0.0.0/0"));
    if report["plan"]["ipv6_enabled"] == true {
        assert!(script.contains("capture-udp:::/0"));
        assert!(!script.contains("dns-capture-udp:::/0"));
        assert!(script.contains("dns-output-skip-ipv6"));
    }

    let always_root = TempRoot::new(
        "ipv6-always-dns-v4-only",
        "[General]\nipv6-vif = always\nhijack-dns = *:5353\n[Rule]\nFINAL,DIRECT\n",
    );
    let output = always_root
        .command("tproxy-plan")
        .args(["--json", "--dns-redirect-port", "5353", "--file"])
        .arg(always_root.profile())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(report["issues"][0]["key"], "hijack-dns");
    assert!(
        report["issues"][0]["message"]
            .as_str()
            .unwrap()
            .contains("[::]:5353")
    );
}

#[test]
fn run_tproxy_options_require_a_port_and_conflict_with_tun() {
    let root = TempRoot::new("args", profile());
    let missing_port = root
        .command("run")
        .args(["--file"])
        .arg(root.profile())
        .args(["--tproxy-mode", "managed"])
        .output()
        .unwrap();
    assert_eq!(missing_port.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing_port.stderr).contains("--tproxy-port"));

    let conflict = root
        .command("run")
        .args(["--file"])
        .arg(root.profile())
        .args(["--tun", "--tproxy-port", "16154"])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&conflict.stderr);
    assert!(stderr.contains("--tun"), "{stderr}");
    assert!(stderr.contains("--tproxy-port"), "{stderr}");
}

#[test]
fn invalid_tproxy_config_fails_before_runtime_setup() {
    let root = TempRoot::new("invalid", profile());
    let output = root
        .command("run")
        .args(["--file"])
        .arg(root.profile())
        .args(["--tproxy-port", "0"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("listener port must be non-zero"),
        "{stderr}"
    );
    assert!(!stderr.contains("TPROXY runtime wiring"), "{stderr}");
}

#[test]
fn gateway_flags_require_capture_and_tun_auto_route() {
    let root = TempRoot::new("gateway-args", profile());
    let no_capture = root
        .command("run")
        .args(["--file"])
        .arg(root.profile())
        .args(["--gateway-interface", "eth0"])
        .output()
        .unwrap();
    assert_eq!(no_capture.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&no_capture.stderr)
            .contains("gateway allowlists require --tun or --tproxy-port")
    );

    let unmanaged_tun = root
        .command("run")
        .args(["--file"])
        .arg(root.profile())
        .args(["--tun", "--gateway-interface", "eth0"])
        .output()
        .unwrap();
    assert_eq!(unmanaged_tun.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&unmanaged_tun.stderr)
            .contains("TUN gateway interfaces require --tun-auto-route")
    );
}

#[test]
fn tproxy_plan_rejects_dns_on_a_shared_port_or_external_rules() {
    let root = TempRoot::new(
        "dns-conflict",
        "[General]\nhijack-dns = *:5353\n[Rule]\nFINAL,DIRECT\n",
    );
    for (mode, port) in [("managed", "5353"), ("manual", "6154")] {
        let output = root
            .command("tproxy-plan")
            .args([
                "--mode",
                mode,
                "--port",
                port,
                "--dns-redirect-port",
                "5353",
                "--json",
                "-f",
            ])
            .arg(root.profile())
            .output()
            .unwrap();
        assert!(!output.status.success());
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["issues"][0]["key"], "tproxy");
    }
}
