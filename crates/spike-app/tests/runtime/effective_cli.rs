//! End-to-end contract for the redacted effective configuration command.

use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn effective_command_outputs_redacted_stable_json() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/fixtures/synthetic/effective-config.conf");
    let writable = std::env::temp_dir().join("spike-effective-directories");
    let cache = writable.join("cache");
    let state = writable.join("state");
    let runtime = writable.join("runtime");
    let output = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args(["effective", "-f"])
        .arg(fixture)
        .args([
            "--mixed-port",
            "6300",
            "--select",
            "Main=Direct",
            "--cache-dir",
        ])
        .arg(&cache)
        .arg("--state-dir")
        .arg(&state)
        .arg("--runtime-dir")
        .arg(&runtime)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["schema_version"], 9);
    assert_eq!(
        json["runtime"]["udp_policy_not_supported_behaviour"],
        "REJECT"
    );
    assert_eq!(json["runtime"]["use_local_host_item_for_proxy"], false);
    assert_eq!(json["directories"]["cache"], cache.display().to_string());
    assert_eq!(json["directories"]["state"], state.display().to_string());
    assert_eq!(
        json["directories"]["runtime"],
        runtime.display().to_string()
    );
    assert_eq!(json["listeners"][0]["address"], "127.0.0.1:6300");
    assert_eq!(json["groups"][0]["selected_member"], "Direct");

    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("<redacted>"));
    for secret in [
        "control-secret",
        "wifi-secret",
        "dns-password",
        "positional-secret",
        "ss-secret",
        "snell-secret",
        "tuic-secret",
        "private-secret",
        "0233d11c-15a4-47d3-ade3-48ffca0ce119",
    ] {
        assert!(!text.contains(secret), "effective JSON leaked `{secret}`");
    }
    for resource in [
        "https://geo.example/db?token=geoip-token",
        "https://provider-user:provider-password@provider.example/list?token=provider-token",
        "https://rules-user:rules-password@rules.example/rules-token",
    ] {
        assert!(
            text.contains(resource),
            "effective JSON omitted resource identity `{resource}`"
        );
    }
}

#[test]
fn effective_command_reports_runtime_limit_overrides() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/fixtures/synthetic/effective-config.conf");
    let output = Command::new(env!("CARGO_BIN_EXE_spike"))
        .arg("effective")
        .arg("-f")
        .arg(fixture)
        .args([
            "--max-connections",
            "7",
            "--max-control-connections",
            "3",
            "--tcp-idle-timeout",
            "11",
            "--udp-session-idle-timeout",
            "13",
            "--shutdown-deadline",
            "17",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["runtime"]["max_connections"], 7);
    assert_eq!(json["runtime"]["max_control_connections"], 3);
    assert_eq!(json["runtime"]["tcp_idle_timeout_ms"], 11_000);
    assert_eq!(json["runtime"]["udp_session_idle_timeout_ms"], 13_000);
    assert_eq!(json["runtime"]["shutdown_deadline_ms"], 17_000);
}

#[test]
fn effective_command_enforces_public_listener_security() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/fixtures/synthetic/effective-config.conf");
    let unsafe_output = Command::new(env!("CARGO_BIN_EXE_spike"))
        .arg("effective")
        .arg("-f")
        .arg(&fixture)
        .args(["--listen", "0.0.0.0"])
        .output()
        .unwrap();
    assert!(!unsafe_output.status.success());
    assert!(
        String::from_utf8_lossy(&unsafe_output.stderr).contains("unsafe listener configuration")
    );

    let authenticated = Command::new(env!("CARGO_BIN_EXE_spike"))
        .arg("effective")
        .arg("-f")
        .arg(fixture)
        .args(["--listen", "0.0.0.0", "--proxy-auth", "alice:secret"])
        .output()
        .unwrap();
    assert!(
        authenticated.status.success(),
        "{}",
        String::from_utf8_lossy(&authenticated.stderr)
    );
}

#[test]
fn effective_command_rejects_runtime_limits_outside_boundaries() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/fixtures/synthetic/effective-config.conf");
    for (flag, value, message) in [
        (
            "--max-connections",
            "0",
            "max connections must be at least 1",
        ),
        (
            "--tcp-idle-timeout",
            "0",
            "TCP idle timeout must be at least 1 second",
        ),
        (
            "--shutdown-deadline",
            "604801",
            "shutdown deadline must not exceed 604800 seconds",
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_spike"))
            .arg("effective")
            .arg("-f")
            .arg(&fixture)
            .args([flag, value])
            .output()
            .unwrap();
        assert!(!output.status.success(), "accepted {flag}={value}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(message),
            "unexpected error for {flag}={value}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn directory_overrides_must_be_absolute() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/fixtures/synthetic/effective-config.conf");
    let output = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args(["effective", "-f"])
        .arg(fixture)
        .args(["--cache-dir", "relative-cache"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("cache directory override must be an absolute path")
    );
}
