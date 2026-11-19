#![cfg(unix)]

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::{Value, json};
use tempfile::TempDir;

struct Fixture {
    root: TempDir,
}

impl Fixture {
    fn new() -> Self {
        Self {
            root: tempfile::tempdir().unwrap(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn command(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_spike-apply"))
            .args(args)
            .env("SPIKE_RUN", self.root.path())
            .env("SPIKE_STATE", self.path("state"))
            .env("SPIKE_CONFIG", self.path("spike.uci"))
            .env_remove("SPIKE_APPLY_LEASE_FD")
            .output()
            .unwrap()
    }

    fn reply(&self, args: &[&str], code: i32) -> Value {
        let output = self.command(args);
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn record(&self, id: &str, result: &str) -> PathBuf {
        let dir = self.path(&format!("operations/{id}"));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        let phase = if result == "running" {
            "reloading"
        } else {
            "committed"
        };
        fs::write(
            &path,
            json!({
                "operation_id":id, "action":"apply", "phase":phase, "result":result,
                "message":"mock-apply", "action_taken":"reload", "started_at":1, "updated_at":2
            })
            .to_string(),
        )
        .unwrap();
        path
    }
}

#[test]
fn status_and_history_use_legacy_records_and_exit_codes() {
    let fixture = Fixture::new();
    assert_eq!(
        fixture.reply(&["status"], 0),
        json!({"ok":true,"phase":"idle","result":"idle"})
    );
    assert_eq!(fixture.reply(&["status", "invalid"], 0)["phase"], "idle");
    assert_eq!(
        fixture.reply(&["status", "99-1"], 4)["error"],
        "operation not found"
    );
    for id in ["100-1", "200-1", "300-1"] {
        fixture.record(id, "succeeded");
    }
    fs::write(fixture.path("current"), "300-1\n").unwrap();
    assert_eq!(fixture.reply(&["status"], 0)["operation_id"], "300-1");
    let history = fixture.reply(&["history", "2"], 0);
    assert_eq!(history["limit"], 2);
    assert_eq!(history["operations"][0]["operation_id"], "300-1");
    assert_eq!(history["operations"][1]["operation_id"], "200-1");
    assert_eq!(history["operations"].as_array().unwrap().len(), 2);
    assert_eq!(fixture.reply(&["history", "0"], 0)["limit"], 1);
    assert_eq!(fixture.reply(&["history", "51"], 0)["limit"], 50);
    assert_eq!(
        fixture.reply(&["history", "9223372036854775808"], 0)["limit"],
        1
    );
    assert_eq!(
        fixture.reply(&["history", "-1"], 2)["error"],
        "invalid history limit"
    );
    fs::write(fixture.path("operations/300-1/state.json"), "{}").unwrap();
    fixture.reply(&["status", "300-1"], 1);
    fixture.reply(&["history"], 1);
}

#[test]
fn dead_or_mismatched_worker_is_projected_without_changing_the_record() {
    let fixture = Fixture::new();
    let path = fixture.record("100-1", "running");
    let bytes = fs::read(&path).unwrap();
    fs::create_dir(fixture.path("lock")).unwrap();
    fs::write(fixture.path("lock/lease"), "1\n").unwrap();
    fs::write(fixture.path("lock/operation_id"), "100-1\n").unwrap();
    let lease = File::create(fixture.path("lifecycle.lock")).unwrap();
    // SAFETY: lease owns the descriptor.
    assert_eq!(unsafe { libc::flock(lease.as_raw_fd(), libc::LOCK_EX) }, 0);
    assert_eq!(fixture.reply(&["status", "100-1"], 0)["result"], "running");

    fs::write(fixture.path("lock/operation_id"), "100-2\n").unwrap();
    assert_eq!(
        fixture.reply(&["status", "100-1"], 0)["phase"],
        "interrupted"
    );
    fs::write(fixture.path("lock/operation_id"), "100-1\n").unwrap();
    drop(lease);
    let status = fixture.reply(&["status", "100-1"], 0);
    assert_eq!(status["phase"], "interrupted");
    assert_eq!(status["action_taken"], "reload");
    assert_eq!(fixture.reply(&["history"], 0)["operations"][0], status);
    assert_eq!(fs::read(path).unwrap(), bytes);
}

#[test]
fn submit_spawns_worker_and_preserves_configuration() {
    let fixture = Fixture::new();
    let config = fixture.path("spike.uci");
    fs::write(&config, b"mock-config").unwrap();
    let queued = fixture.reply(&["submit", "uci-apply"], 0);
    assert_eq!(queued["phase"], "queued");
    let id = queued["operation_id"].as_str().unwrap();
    let directory = fixture.path(&format!("operations/{id}"));
    let lock = fixture.path("lock");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let state = loop {
        let value = fixture.reply(&["status", id], 0);
        if value["phase"] == "failed" && !lock.exists() {
            break value;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "worker did not clean up: {value}"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    assert_eq!(
        state["message"],
        "This action is not implemented by the Rust coordinator yet"
    );
    assert!(directory.join("detail.log").exists());
    assert_eq!(fs::read(&config).unwrap(), b"mock-config");
    use sha2::{Digest, Sha256};
    assert_eq!(
        fs::read_to_string(directory.join("uci.baseline")).unwrap(),
        format!("{}\n", hex::encode(Sha256::digest(b"mock-config")))
    );
    assert!(fixture.path("lifecycle.lock").is_file());
}

#[test]
fn admission_distinguishes_recovery_busy_and_bad_arguments() {
    let fixture = Fixture::new();
    fs::create_dir_all(fixture.path("state/core/recovery")).unwrap();
    fs::create_dir_all(fixture.path("state/configuration-recovery")).unwrap();
    let error = fixture.reply(&["submit", "apply"], 4);
    assert_eq!(error["recovery_required"], true);
    assert!(
        error["error"]
            .as_str()
            .unwrap()
            .starts_with("Core recovery")
    );
    fs::remove_dir(fixture.path("state/core/recovery")).unwrap();
    assert!(
        fixture.reply(&["submit", "apply"], 4)["error"]
            .as_str()
            .unwrap()
            .starts_with("configuration recovery")
    );
    assert_eq!(
        fixture.reply(&["submit", "profile-write", "../mock.conf"], 2)["ok"],
        false
    );
    assert_eq!(
        fixture.reply(&["submit", "subscription", "mock-invalid"], 2)["ok"],
        false
    );
    assert_eq!(
        fixture.reply(&["submit", "core-install", "mock-invalid"], 2)["ok"],
        false
    );
    assert_eq!(fixture.reply(&["submit", "mock-invalid"], 2)["ok"], false);

    fs::create_dir(fixture.path("lock")).unwrap();
    fs::write(fixture.path("lock/operation_id"), "100-1\n").unwrap();
    let lease = File::create(fixture.path("lifecycle.lock")).unwrap();
    // SAFETY: the descriptor remains owned by lease.
    assert_eq!(unsafe { libc::flock(lease.as_raw_fd(), libc::LOCK_EX) }, 0);
    let busy = fixture.reply(&["submit", "apply"], 3);
    assert_eq!(busy["busy"], true);
    assert_eq!(busy["operation_id"], "100-1");
    drop(lease);
    fs::write(
        fixture.path("lock/pid"),
        format!("{}\n", std::process::id()),
    )
    .unwrap();
    assert_eq!(
        fixture.reply(&["submit", "apply"], 3)["operation_id"],
        "100-1"
    );
}

#[test]
fn confirmation_is_scoped_to_the_active_uci_reservation() {
    let fixture = Fixture::new();
    fixture.reply(&["confirm", "invalid"], 2);
    fixture.reply(&["confirm", "100-1"], 4);
    let state = fixture.record("100-1", "running");
    fs::create_dir(fixture.path("lock")).unwrap();
    fs::write(fixture.path("lock/operation_id"), "100-1\n").unwrap();
    fixture.reply(&["confirm", "100-1"], 4);
    let mut value: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    value["action"] = "uci-apply".into();
    fs::write(&state, value.to_string()).unwrap();
    assert_eq!(
        fixture.reply(&["confirm", "100-1"], 0)["operation_id"],
        "100-1"
    );
    assert!(state.parent().unwrap().join("uci.confirmed").is_file());
    assert_eq!(
        fixture
            .command(&["_run", "100-1", "uci-apply"])
            .status
            .code(),
        Some(1)
    );
}
