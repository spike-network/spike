//! Linux supervisor recovery command contract.

#![cfg(target_os = "linux")]

#[path = "../support/temp.rs"]
mod temp;

use serde_json::Value;
use std::process::Command;
use temp::TempRoot;

#[test]
fn capture_recover_is_an_idempotent_noop_without_owned_state() {
    let root = TempRoot::new("spike-capture-recover");
    let output = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args([
            "--cache-dir",
            root.cache_dir().to_str().unwrap(),
            "--state-dir",
            root.state_dir().to_str().unwrap(),
            "--runtime-dir",
            root.runtime_dir().to_str().unwrap(),
            "capture-recover",
            "--file",
            root.profile_path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "capture-recover failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["recovered"], false);
    assert_eq!(report["tun_routes"], "not_found");
    assert_eq!(report["tproxy"], "not_found");
}
