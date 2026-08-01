//! End-to-end contract for the redacted effective configuration command.

use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn effective_command_outputs_redacted_stable_json() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/fixtures/synthetic/effective-config.conf");
    let output = Command::new(env!("CARGO_BIN_EXE_spike"))
        .arg("effective")
        .arg("-f")
        .arg(fixture)
        .args(["--mixed-port", "6300", "--select", "Main=Direct"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["schema_version"], 1);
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
        "provider-password",
        "rules-password",
        "0233d11c-15a4-47d3-ade3-48ffca0ce119",
    ] {
        assert!(!text.contains(secret), "effective JSON leaked `{secret}`");
    }
}
