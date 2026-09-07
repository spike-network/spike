//! Linux supervisor recovery command contract.

#![cfg(target_os = "linux")]

use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ROOT: AtomicU64 = AtomicU64::new(0);

fn temp_root() -> PathBuf {
    let id = NEXT_ROOT.fetch_add(1, Ordering::Relaxed);
    let root =
        std::env::temp_dir().join(format!("spike-capture-recover-{}-{id}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    root
}

#[test]
fn capture_recover_is_an_idempotent_noop_without_owned_state() {
    let root = temp_root();
    let output = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args([
            "--cache-dir",
            root.join("cache").to_str().unwrap(),
            "--state-dir",
            root.join("state").to_str().unwrap(),
            "--runtime-dir",
            root.join("runtime").to_str().unwrap(),
            "capture-recover",
            "--file",
            root.join("profile.conf").to_str().unwrap(),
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
    std::fs::remove_dir_all(root).unwrap();
}
