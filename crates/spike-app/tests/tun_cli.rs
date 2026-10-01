//! Non-privileged CLI contracts for cross-platform TUN device options.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "spike-tun-cli-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(path.join("config")).unwrap();
        fs::write(
            path.join("config/Profile.conf"),
            "[General]\nmixed-port = 0\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        Self(path)
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_spike"));
        command
            .arg("--cache-dir")
            .arg(self.0.join("cache"))
            .arg("--state-dir")
            .arg(self.0.join("state"))
            .arg("--runtime-dir")
            .arg(self.0.join("runtime"));
        command
    }

    fn profile(&self) -> PathBuf {
        self.0.join("config/Profile.conf")
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn tun_device_options_require_tun_mode() {
    let root = TempRoot::new();
    let output = root
        .command()
        .args(["run", "--file"])
        .arg(root.profile())
        .args(["--tun-name", "spike-test"])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--tun-name"), "{stderr}");
    assert!(stderr.contains("--tun"), "{stderr}");
}

#[test]
fn tun_route_options_require_explicit_auto_route_mode() {
    let root = TempRoot::new();
    let output = root
        .command()
        .args(["run", "--file"])
        .arg(root.profile())
        .args(["--tun", "--tun-route-table", "22000"])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--tun-route-table"), "{stderr}");
    assert!(stderr.contains("--tun-auto-route"), "{stderr}");
}

#[test]
fn removed_packet_socket_is_rejected_by_argument_validation() {
    let root = TempRoot::new();
    let output = root
        .command()
        .args(["run", "--file"])
        .arg(root.profile())
        .args(["--packet-tunnel-socket", "/tmp/spike-packet-tunnel.sock"])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--packet-tunnel-socket"), "{stderr}");
    assert!(stderr.contains("has been removed"), "{stderr}");
}

#[test]
fn removed_packet_socket_is_rejected_even_with_tun_and_routes() {
    let root = TempRoot::new();
    let output = root
        .command()
        .args(["run", "--file"])
        .arg(root.profile())
        .args([
            "--tun",
            "--packet-tunnel-socket",
            "/tmp/spike-packet-tunnel.sock",
            "--tun-auto-route",
        ])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--packet-tunnel-socket"), "{stderr}");
    assert!(stderr.contains("has been removed"), "{stderr}");
}

#[test]
fn invalid_tun_config_fails_before_device_access() {
    let root = TempRoot::new();
    let output = root
        .command()
        .args(["run", "--file"])
        .arg(root.profile())
        .args(["--tun", "--tun-name", "not/a/link"])
        .output()
        .unwrap();

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("TUN interface name"), "{stderr}");
    assert!(!stderr.contains("/dev/net/tun"), "{stderr}");
}

#[test]
fn run_help_documents_device_only_tun_options() {
    let output = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args(["run", "--help"])
        .output()
        .unwrap();

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    for expected in [
        "--tun",
        "--tun-name <NAME>",
        "--tun-mtu <BYTES>",
        "--tun-address <CIDR>",
        "--tun-ipv6-address <CIDR>",
        "--tun-auto-route",
        "--packet-tunnel-socket <PATH>",
        "--tun-route-table <TABLE>",
        "--tun-route-priority <PRIORITY>",
        "Transactionally install",
    ] {
        assert!(
            stdout.contains(expected),
            "missing `{expected}` in:\n{stdout}"
        );
    }
}
