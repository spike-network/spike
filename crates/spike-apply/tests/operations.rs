#![cfg(unix)]

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::{Value, json};
use tempfile::TempDir;

struct Fixture {
    root: TempDir,
}

impl Fixture {
    fn new() -> Self {
        let fixture = Self {
            root: tempfile::tempdir().unwrap(),
        };
        fixture.script("uci", "exit 1\n");
        fixture.script("pidof", "exit 1\n");
        fixture
    }

    fn script(&self, name: &str, body: &str) {
        let dir = self.path("bin");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\nset -eu\n{body}")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn wait(&self, id: &str, ready: impl Fn(&Value) -> bool) -> Value {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
        loop {
            let state = self.reply(&["status", id], 0);
            if ready(&state) {
                return state;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "worker did not reach requested phase: {state}"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    fn terminal(&self, id: &str) -> Value {
        self.wait(id, |state| {
            state["result"] != "running" && !self.path("lock").exists()
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn command(&self, args: &[&str]) -> Output {
        self.prepare_command(args).output().unwrap()
    }

    fn prepare_command(&self, args: &[&str]) -> Command {
        let path = std::env::join_paths(std::iter::once(self.path("bin")).chain(
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
        ))
        .unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_spike-apply"));
        command
            .env("PATH", path)
            .env("SPIKE_INIT", self.path("bin/mock-init"))
            .env("SPIKE_CTL", self.path("bin/mock-ctl"))
            .env("SPIKE_RUNTIME", self.path("runtime"))
            .env("SPIKE_API", self.path("bin/mock-api"))
            .env("MOCK_ROOT", self.root.path())
            .args(args)
            .env("SPIKE_RUN", self.root.path())
            .env("SPIKE_STATE", self.path("state"))
            .env("SPIKE_CONFIG", self.path("spike.uci"))
            .env("SPIKE_ETC", self.path("etc"))
            .env("SPIKE_STATE_ROOT", self.path("state-root"))
            .env("SPIKE_PROC", self.path("proc"))
            .env("SPIKE_BINARY", self.path("bin/mock-binary"))
            .env(
                "SPIKE_CORE_RECOVERY_START",
                if self.path("boot-recovery").exists() {
                    "1"
                } else {
                    "0"
                },
            )
            .env_remove("SPIKE_APPLY_LEASE_FD");
        command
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
fn coordinator_activation_requires_a_free_lease_and_no_pending_recovery() {
    use std::io::Read;

    let fixture = Fixture::new();
    let destination = fixture.path("spike-apply");
    fs::write(&destination, "mock-installed-coordinator").unwrap();
    let args = ["activate-coordinator", destination.to_str().unwrap()];
    let lock_path = fixture.path("lifecycle.lock");
    fs::write(&lock_path, "").unwrap();
    let guard = File::open(&lock_path).unwrap();
    // SAFETY: the guard owns the descriptor across both lock calls.
    assert_eq!(unsafe { libc::flock(guard.as_raw_fd(), libc::LOCK_EX) }, 0);
    assert_eq!(fixture.reply(&args, 3)["busy"], true);
    // SAFETY: release this fixture's lock even if another test is between fork and exec.
    assert_eq!(unsafe { libc::flock(guard.as_raw_fd(), libc::LOCK_UN) }, 0);

    for recovery in [
        "state/core/recovery",
        "state/configuration-recovery",
        "state/profile-recovery",
        "state-root/control/core/recovery",
    ] {
        let journal = fixture.path(recovery);
        fs::create_dir_all(&journal).unwrap();
        assert_eq!(fixture.reply(&args, 4)["recovery_required"], true);
        assert_eq!(
            fs::read_to_string(&destination).unwrap(),
            "mock-installed-coordinator"
        );
        fs::remove_dir(journal).unwrap();
    }
    let mut original = File::open(&destination).unwrap();
    assert_eq!(fixture.reply(&args, 0), json!({"ok":true}));
    let mut retained = String::new();
    original.read_to_string(&mut retained).unwrap();
    assert_eq!(retained, "mock-installed-coordinator");
    assert_eq!(
        fs::read(&destination).unwrap(),
        fs::read(env!("CARGO_BIN_EXE_spike-apply")).unwrap()
    );
    assert_eq!(fs::metadata(&destination).unwrap().mode() & 0o777, 0o755);
    assert!(!fixture.path("lock").exists());
}

#[test]
fn capture_recovery_keeps_the_stopped_runtime_guard_and_persistent_cache_path() {
    let fixture = Fixture::new();
    fs::create_dir_all(fixture.path("etc")).unwrap();
    fs::write(fixture.path("etc/effective.conf"), "[Rule]\nFINAL,DIRECT\n").unwrap();
    fixture.script(
        "mock-binary",
        r#"printf '%s\n' "$@" > "$MOCK_ROOT/capture-args"
printf '{"ok":true}\n'
"#,
    );
    let submit = || {
        let reply = fixture.reply(&["submit", "capture-recover"], 0);
        reply["operation_id"].as_str().unwrap().to_owned()
    };
    fixture.script("pidof", "echo 101\n");
    let rejected = fixture.terminal(&submit());
    assert_eq!(rejected["phase"], "rollback_failed");
    assert_eq!(rejected["action_taken"], "none");
    assert!(
        rejected["message"]
            .as_str()
            .unwrap()
            .starts_with("Spike must be stopped")
    );
    assert!(!fixture.path("capture-args").exists());

    fs::create_dir_all(fixture.path("proc/101")).unwrap();
    // The reported executable is enough to exclude BusyBox, even when
    // the test host has no OpenWrt /bin/busybox installation.
    std::os::unix::fs::symlink("/bin/busybox", fixture.path("proc/101/exe")).unwrap();
    let id = submit();
    let accepted = fixture.terminal(&id);
    assert_eq!(accepted["phase"], "committed");
    assert_eq!(accepted["action_taken"], "recover");
    assert_eq!(
        fs::read_to_string(fixture.path("capture-args")).unwrap(),
        format!(
            "--cache-dir\n{}\n--state-dir\n{}\n--runtime-dir\n{}\ncapture-recover\n--file\n{}\n--json\n",
            fixture.path("etc/cache").display(),
            fixture.path("state-root").display(),
            fixture.path("runtime").display(),
            fixture.path("etc/effective.conf").display(),
        )
    );
    let report = fixture.path(&format!("operations/{id}/capture-recovery.json"));
    assert_eq!(fs::read_to_string(report).unwrap(), "{\"ok\":true}\n");
}

#[test]
fn default_control_cache_and_capture_state_keep_the_openwrt_storage_layout() {
    let fixture = Fixture::new();
    let etc = fixture.path("etc");
    fs::create_dir(&etc).unwrap();
    fs::write(etc.join("effective.conf"), "[Rule]\nFINAL,DIRECT\n").unwrap();
    fixture.script(
        "mock-binary",
        r#"printf '%s\n' "$@" > "$MOCK_ROOT/capture-args""#,
    );
    let output = fixture
        .prepare_command(&["submit", "capture-recover"])
        .env_remove("SPIKE_STATE")
        .env_remove("SPIKE_STATE_ROOT")
        .env_remove("SPIKE_CACHE")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    let id = reply["operation_id"].as_str().unwrap();
    assert_eq!(fixture.terminal(id)["phase"], "committed");
    assert!(etc.join("control/core").is_dir());
    assert!(!fixture.path("state").exists());
    let args = fs::read_to_string(fixture.path("capture-args")).unwrap();
    assert!(args.starts_with(&format!(
        "--cache-dir\n{}\n--state-dir\n/var/lib/spike\n",
        etc.join("cache").display()
    )));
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
    // SAFETY: the fixture owns this lock; explicitly release it before projecting.
    assert_eq!(unsafe { libc::flock(lease.as_raw_fd(), libc::LOCK_UN) }, 0);
    let status = fixture.reply(&["status", "100-1"], 0);
    assert_eq!(status["phase"], "interrupted");
    assert_eq!(status["action_taken"], "reload");
    assert_eq!(fixture.reply(&["history"], 0)["operations"][0], status);
    assert_eq!(fs::read(path).unwrap(), bytes);
}

#[test]
fn killed_uci_worker_leaves_a_read_only_interrupted_projection() {
    let fixture = Fixture::new();
    fs::write(fixture.path("spike.uci"), b"mock-config").unwrap();
    let reply = fixture.reply(&["submit", "uci-apply"], 0);
    let id = reply["operation_id"].as_str().unwrap();
    fixture.wait(id, |state| state["phase"] == "awaiting_uci");
    let pid = fs::read_to_string(fixture.path("lock/pid"))
        .unwrap()
        .trim()
        .parse::<libc::pid_t>()
        .unwrap();
    assert!(pid > 0 && pid as u32 != std::process::id());
    let path = fixture.path(&format!("operations/{id}/state.json"));
    let original = fs::read(&path).unwrap();

    // SAFETY: the fixture started this worker and verified the operation lease.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
    let status = fixture.wait(id, |state| state["phase"] == "interrupted");
    assert_eq!(status["result"], "failed");
    assert_eq!(
        fixture.reply(&["history"], 0)["operations"],
        json!([status])
    );
    assert_eq!(fs::read(path).unwrap(), original);
    assert!(fixture.path("lock").is_dir());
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
    fixture.wait(id, |state| state["phase"] == "awaiting_uci");
    fixture.reply(&["confirm", id], 0);
    let state = fixture.terminal(id);
    assert_eq!(state["message"], "The UCI configuration is already active");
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
    // SAFETY: the fixture owns the lifecycle lock and explicitly ends this reservation.
    assert_eq!(unsafe { libc::flock(lease.as_raw_fd(), libc::LOCK_UN) }, 0);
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
fn admission_respects_the_kernel_lock_before_owner_metadata_is_published() {
    let fixture = Fixture::new();
    let lease = File::create(fixture.path("lifecycle.lock")).unwrap();
    // SAFETY: the fixture exclusively owns this descriptor.
    assert_eq!(unsafe { libc::flock(lease.as_raw_fd(), libc::LOCK_EX) }, 0);
    assert_eq!(fixture.reply(&["submit", "apply"], 3)["busy"], true);
    assert!(!fixture.path("lock").exists());
    // SAFETY: release this fixture's open file description, even if it was forked.
    assert_eq!(unsafe { libc::flock(lease.as_raw_fd(), libc::LOCK_UN) }, 0);

    let foreign = fixture.path("mock-foreign");
    fs::write(&foreign, "mock-unchanged").unwrap();
    fs::remove_file(fixture.path("lifecycle.lock")).unwrap();
    std::os::unix::fs::symlink(&foreign, fixture.path("lifecycle.lock")).unwrap();
    assert_eq!(fixture.reply(&["submit", "apply"], 2)["ok"], false);
    assert_eq!(fs::read_to_string(&foreign).unwrap(), "mock-unchanged");
    fs::remove_file(fixture.path("lifecycle.lock")).unwrap();

    fs::write(fixture.path("lock"), "mock-invalid-owner").unwrap();
    assert_eq!(fixture.reply(&["submit", "apply"], 2)["ok"], false);
    assert_eq!(bytes(&fixture, "lock"), b"mock-invalid-owner");
    fs::remove_file(fixture.path("lock")).unwrap();
    let id = submit(&fixture, "profile-delete", Some("mock.conf"));
    let failure = fixture.terminal(&id);
    assert_eq!(failure["phase"], "failed");
    assert_eq!(failure["action_taken"], "none");
    assert_eq!(
        failure["message"],
        "Freezing the candidate configuration failed"
    );
    assert!(
        !fixture
            .path(&format!("operations/{id}/candidate-config"))
            .exists()
    );
}

#[test]
fn an_internal_worker_cannot_borrow_or_recreate_an_existing_lease() {
    let fixture = Fixture::new();
    let id = "100-1";
    let state = fixture.record(id, "running");
    fs::write(
        &state,
        state_with(&state, json!({"phase":"queued"})).to_string(),
    )
    .unwrap();
    fs::create_dir(fixture.path("lock")).unwrap();
    fs::write(fixture.path("lock/operation_id"), id).unwrap();
    fs::write(fixture.path("lock/lease"), "1").unwrap();
    let lease = File::create(fixture.path("lifecycle.lock")).unwrap();
    // SAFETY: the fixture exclusively owns this descriptor.
    assert_eq!(unsafe { libc::flock(lease.as_raw_fd(), libc::LOCK_EX) }, 0);
    let worker = ["_run", id, "apply"];
    assert_eq!(fixture.command(&worker).status.code(), Some(1));
    // SAFETY: release this fixture's open file description before testing stale ownership.
    assert_eq!(unsafe { libc::flock(lease.as_raw_fd(), libc::LOCK_UN) }, 0);
    assert_eq!(fixture.command(&worker).status.code(), Some(1));
    fs::remove_file(fixture.path("lock/lease")).unwrap();
    fs::write(fixture.path("lock/operation_id"), "100-2").unwrap();
    assert_eq!(fixture.command(&worker).status.code(), Some(1));
    assert_eq!(bytes(&fixture, "lock/operation_id"), b"100-2");
    assert_eq!(fixture.reply(&["status", id], 0)["phase"], "interrupted");
}

#[test]
fn worker_signals_settle_and_release_the_lease_with_the_signal_exit_code() {
    for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        let fixture = Fixture::new();
        let id = "100-1";
        let state = fixture.record(id, "running");
        fs::write(
            &state,
            state_with(&state, json!({"phase":"queued","action":"uci-apply"})).to_string(),
        )
        .unwrap();
        fs::write(fixture.path("spike.uci"), "mock-config").unwrap();
        fs::write(state.with_file_name("uci.baseline"), "mock-baseline").unwrap();
        fs::create_dir(fixture.path("state")).unwrap();
        fs::create_dir(fixture.path("lock")).unwrap();
        fs::write(fixture.path("lock/operation_id"), id).unwrap();
        let mut child = fixture
            .prepare_command(&["_run", id, "uci-apply"])
            .spawn()
            .unwrap();
        // This fixture enters through legacy claim rather than submit's inherited
        // lease. Do not contend for the kernel lock by querying status before claim.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
        loop {
            let current: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
            if current["phase"] == "awaiting_uci" {
                break;
            }
            assert!(
                child.try_wait().unwrap().is_none(),
                "worker exited: {current}"
            );
            assert!(std::time::Instant::now() < deadline, "{current}");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // SAFETY: child is the dedicated worker started by this fixture.
        assert_eq!(unsafe { libc::kill(child.id() as libc::pid_t, signal) }, 0);
        assert_eq!(child.wait().unwrap().code(), Some(128 + signal));
        assert_eq!(fixture.terminal(id)["result"], "failed");
        assert_eq!(bytes(&fixture, "spike.uci"), b"mock-config");
    }
}

#[test]
fn core_release_channels_validate_the_version_before_admission() {
    let fixture = Fixture::new();
    // Accepted inputs reach the held lease without spawning a download.
    let lease = File::create(fixture.path("lifecycle.lock")).unwrap();
    // SAFETY: lease owns this open file description.
    assert_eq!(unsafe { libc::flock(lease.as_raw_fd(), libc::LOCK_EX) }, 0);
    assert_eq!(
        fixture.reply(&["submit", "core-install", "1.2.3-beta.1"], 2)["error"],
        "stable channel requires a stable Core version"
    );
    for (channel, version, error) in [
        ("stable", "1.2.3", None),
        (
            "stable",
            "1.2.3+mock",
            Some("stable channel requires a stable Core version"),
        ),
        ("beta", "1.2.3-beta.1", None),
        (
            "beta",
            "1.2.3-beta.1+mock",
            Some("beta channel does not accept build metadata"),
        ),
        ("manual", "1.2.3-beta.1+mock", None),
        (
            "mock-invalid",
            "1.2.3",
            Some("invalid Core release channel"),
        ),
    ] {
        fixture.script("uci", &format!("printf '%s\\n' '{channel}'\n"));
        let args = ["submit", "core-install", version];
        if let Some(error) = error {
            assert_eq!(fixture.reply(&args, 2)["error"], error);
        } else {
            assert_eq!(fixture.reply(&args, 3)["busy"], true);
        }
    }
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

fn state_with(path: &std::path::Path, changes: Value) -> Value {
    let mut record: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    for (field, value) in changes.as_object().unwrap() {
        record[field] = value.clone();
    }
    record
}

#[test]
fn configuration_settlement_takes_precedence_only_with_matching_baseline() {
    use sha2::{Digest, Sha256};

    let fixture = Fixture::new();
    let state = fixture.record("100-1", "failed");
    let journal = fixture.path("state/configuration-recovery");
    let baseline = journal.join("baseline");
    fs::create_dir_all(&baseline).unwrap();
    fs::write(baseline.join("active.uci"), b"mock-config").unwrap();
    let uci = hex::encode(Sha256::digest(b"mock-config"));
    let baseline_identity = hex::encode(Sha256::digest(format!("{uci}  active.uci\n")));
    for (field, value) in [
        ("version", "2".into()),
        ("operation-id", "100-1".into()),
        ("action", "apply".into()),
        ("started-at", "1".into()),
        ("was-running", "1".into()),
        ("profile-root", fixture.path("etc").display().to_string()),
        (
            "config-path",
            fixture.path("spike.uci").display().to_string(),
        ),
        ("active-identity", "mock-active".into()),
        ("baseline-identity", baseline_identity),
        ("mutation-intent", "100-1".into()),
    ] {
        fs::write(journal.join(field), format!("{value}\n")).unwrap();
    }
    let settled = state_with(
        &state,
        json!({"phase":"rolled_back","action_taken":"recover"}),
    );
    fs::write(journal.join("settled.json"), settled.to_string()).unwrap();
    assert_eq!(fixture.reply(&["status", "100-1"], 0), settled);
    fs::remove_file(journal.join("version")).unwrap();
    assert_eq!(fixture.reply(&["status", "100-1"], 0), settled);
    fs::write(baseline.join("active.uci"), b"mock-tampered").unwrap();
    assert_eq!(fixture.reply(&["status", "100-1"], 0)["phase"], "committed");
}

#[test]
fn subscription_update_and_rollback_commit_the_profile_and_cache_together() {
    let fixture = transaction_fixture();
    fixture.script("sync", "exit 0\n");
    let profile = fixture.path("etc/profiles/mock_subscription.conf");
    let original = "[Rule]\nFINAL,DIRECT\n";
    fs::write(&profile, original).unwrap();
    stage_subscription_download(&fixture);
    let state = fixture.path("state-root/subscriptions/mock_subscription");
    let marker = state.join("update_operation_id");
    fs::create_dir_all(&marker).unwrap();
    let reply = fixture.reply(&["submit", "subscription", "mock_subscription"], 0);
    let source_id = reply["operation_id"].as_str().unwrap();
    let deferred = fixture.terminal(source_id);
    assert_eq!(deferred["phase"], "finalize_failed");
    let source_state = fixture.path(&format!("operations/{source_id}/state.json"));
    let original_record = fs::read(&source_state).unwrap();
    assert!(!source_state.with_file_name("profile-outcome.json").exists());
    assert!(!fixture.path("state/profile-recovery").exists());
    fs::remove_dir(&marker).unwrap();
    fs::remove_file(fixture.path("etc/scripts/update-subscription.sh")).unwrap();
    let run = |action| {
        let receipt = fixture.reply(&["submit", action, "mock_subscription"], 0);
        let id = receipt["operation_id"].as_str().unwrap();
        let outcome = fixture.terminal(id);
        assert_eq!(outcome["phase"], "committed", "{outcome}");
        assert_eq!(outcome["action_taken"], "none");
        id.to_owned()
    };
    let retry = run("subscription");
    assert!(
        fixture
            .path(&format!("operations/{retry}/profile-outcome.json"))
            .is_file()
    );
    let updated = fs::read_to_string(&profile).unwrap();
    assert!(updated.contains("DOMAIN,example.test,DIRECT"));
    assert_eq!(
        fs::read_to_string(state.join("previous.conf")).unwrap(),
        original
    );
    assert_eq!(
        fs::read_to_string(state.join("etag")).unwrap(),
        "mock-etag\n"
    );
    assert_eq!(fs::read_to_string(marker).unwrap().trim(), source_id);
    let finalized = fixture.reply(&["status", source_id], 0);
    assert_eq!(finalized["phase"], "committed");
    assert_eq!(finalized["result"], "succeeded");
    assert_eq!(fs::read(&source_state).unwrap(), original_record);
    assert!(
        source_state
            .with_file_name("profile-outcome.json")
            .is_file()
    );

    let id = run("subscription-rollback");
    assert_eq!(fs::read_to_string(&profile).unwrap(), original);
    assert_eq!(
        fs::read_to_string(state.join("previous.conf")).unwrap(),
        updated
    );
    assert_eq!(
        fs::read_to_string(state.join("rollback_operation_id"))
            .unwrap()
            .trim(),
        id
    );
    assert!(!state.join("etag").exists());
    assert!(!fixture.path("state/profile-recovery").exists());
    assert_eq!(fixture.reply(&["status", source_id], 0), finalized);
}

fn stage_subscription_download(fixture: &Fixture) {
    fixture.script(
        "mock-subscription",
        r#"
        [ "$SPIKE_APPLY_MANAGED" = 1 ]
        [ "$1" = mock_subscription ]
        [ -f "$SPIKE_CANDIDATE_UCI" ]
        mkdir "$SPIKE_SUBSCRIPTION_STAGE/state"
        printf '[Rule]\nDOMAIN,example.test,DIRECT\nFINAL,DIRECT\n' > "$SPIKE_SUBSCRIPTION_STAGE/profile.conf"
        printf 'updated\n' > "$SPIKE_SUBSCRIPTION_STAGE/state/last_result"
        for key in etag last_modified upload download total expire; do
            printf '\n' > "$SPIKE_SUBSCRIPTION_STAGE/state/$key"
        done
        printf 'mock-etag\n' > "$SPIKE_SUBSCRIPTION_STAGE/state/etag"
        "#,
    );
    fs::create_dir(fixture.path("etc/scripts")).unwrap();
    fs::rename(
        fixture.path("bin/mock-subscription"),
        fixture.path("etc/scripts/update-subscription.sh"),
    )
    .unwrap();
}

#[test]
fn subscription_worker_stays_finishing_until_the_cache_commit_is_durable() {
    let fixture = transaction_fixture();
    stage_subscription_download(&fixture);
    fixture.script(
        "sync",
        r#"
        if [ -f "$MOCK_ROOT/snapshot-synced" ]; then
            : > "$MOCK_ROOT/cache-commit-entered"
            while [ -d "$MOCK_ROOT" ] && [ ! -f "$MOCK_ROOT/release-cache-commit" ]; do
                sleep 0.02
            done
        else
            : > "$MOCK_ROOT/snapshot-synced"
        fi
        "#,
    );
    let id = submit(&fixture, "subscription", Some("mock_subscription"));
    let status = fixture.wait(&id, |_| fixture.path("cache-commit-entered").exists());
    assert_eq!(status["phase"], "finishing");
    assert_eq!(status["result"], "running");
    let state = fixture.path("state-root/subscriptions/mock_subscription");
    assert!(!state.join("update_operation_id").exists());
    fs::write(fixture.path("release-cache-commit"), "").unwrap();
    let status = fixture.terminal(&id);
    assert_eq!(status["result"], "succeeded");
    assert_eq!(
        fs::read_to_string(state.join("update_operation_id"))
            .unwrap()
            .trim(),
        id
    );
    assert!(!state.join("previous.conf").exists());
}

fn rollback_intent() -> Value {
    json!({
        "operation_id": "100-1", "section": "mock_subscription", "timestamp": 41,
        "size_bytes": 17, "sha256": "a".repeat(64),
    })
}

fn stage_subscription_rollback(fixture: &Fixture, intent: &Value, payload: Option<&str>) {
    fixture.script("sync", "exit 0\n");
    let state = fixture.record("100-1", "running");
    let changes = json!({"action":"subscription-rollback","action_taken":"reload"});
    fs::write(&state, state_with(&state, changes).to_string()).unwrap();
    let commit = state_with(&state, json!({"phase":"committed","result":"succeeded"}));
    fs::create_dir_all(fixture.path("state/core")).unwrap();
    let mut tar = tar::Builder::new(File::create(fixture.path("state/active.snapshot")).unwrap());
    let commit = commit.to_string();
    let intent = intent.to_string();
    for (name, payload) in [
        ("active.uci", "mock-uci"),
        ("active.fingerprint", "mock-startup"),
        ("active.source.fingerprint", "mock-sources"),
        ("active.operation.json", &commit),
        ("active.subscription.json", &intent),
    ]
    .into_iter()
    .chain(payload.map(|payload| ("active.subscription.previous.conf", payload)))
    {
        let mut header = tar::Header::new_ustar();
        header.set_mode(0o600);
        header.set_size(payload.len() as u64);
        header.set_cksum();
        tar.append_data(&mut header, name, payload.as_bytes())
            .unwrap();
    }
    tar.finish().unwrap();
}

#[test]
fn subscription_retry_finishes_a_legacy_snapshot_without_running_a_transition() {
    for blocked in [
        "previous.conf",
        "last_success",
        "size_bytes",
        "sha256",
        "last_error",
        "etag",
        "last_modified",
        "last_result",
        "rollback_operation_id",
    ] {
        let fixture = Fixture::new();
        stage_subscription_rollback(&fixture, &rollback_intent(), Some("mock-before-rollback"));
        let archive = fixture.path("state/active.snapshot");
        let archived = fs::read(&archive).unwrap();
        let section = fixture.path("state-root/subscriptions/mock_subscription");
        fs::create_dir_all(section.join(blocked)).unwrap();
        for key in ["etag", "last_modified"] {
            if blocked != key {
                fs::write(section.join(key), "mock-validator\n").unwrap();
            }
        }
        let run = || submit(&fixture, "subscription-rollback", Some("mock_subscription"));
        let attempt = run();
        let failed = fixture.terminal(&attempt);
        assert_eq!(failed["result"], "failed", "{blocked}");
        assert_ne!(
            fs::read_to_string(section.join("rollback_operation_id"))
                .ok()
                .as_deref(),
            Some("100-1\n")
        );
        assert_eq!(
            fixture.reply(&["status", "100-1"], 0)["phase"],
            "interrupted"
        );
        assert!(
            !fixture
                .path(&format!("operations/{attempt}/active-baseline"))
                .exists()
        );
        assert_eq!(fs::read(&archive).unwrap(), archived);

        fs::remove_dir(section.join(blocked)).unwrap();
        let recovered = fixture.terminal(&run());
        assert_eq!(recovered["result"], "succeeded");
        assert_eq!(recovered["action_taken"], "none");
        for (key, value) in [
            ("rollback_operation_id", "100-1\n"),
            ("previous.conf", "mock-before-rollback"),
            ("last_success", "41\n"),
            ("size_bytes", "17\n"),
            ("last_error", "\n"),
            ("last_result", "rolled_back\n"),
        ] {
            let path = section.join(key);
            assert_eq!(fs::read_to_string(&path).unwrap(), value);
            assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
        }
        assert_eq!(
            fs::read_to_string(section.join("sha256")).unwrap(),
            format!("{}\n", "a".repeat(64))
        );
        assert!(!section.join("etag").exists());
        assert!(!section.join("last_modified").exists());
        let original = fixture.reply(&["status", "100-1"], 0);
        assert_eq!(original["result"], "succeeded");
        assert_eq!(original["action_taken"], "reload");
        assert_eq!(fs::read(&archive).unwrap(), archived);
    }
}

#[test]
fn invalid_subscription_intent_never_publishes_cache_metadata() {
    for field in ["operation_id", "section", "sha256", "missing-payload"] {
        let fixture = Fixture::new();
        let mut intent = rollback_intent();
        match field {
            "operation_id" => intent[field] = json!("100-2"),
            "section" => intent[field] = json!("../mock-outside"),
            "sha256" => intent[field] = json!("invalid"),
            _ => {}
        }
        let payload = (field != "missing-payload").then_some("mock-before-rollback");
        stage_subscription_rollback(&fixture, &intent, payload);
        let cache = fixture.path("state-root/subscriptions/mock_subscription");
        fs::create_dir_all(&cache).unwrap();
        let previous = cache.join("previous.conf");
        fs::write(&previous, "mock-original").unwrap();
        let retry = submit(&fixture, "subscription-rollback", Some("mock_subscription"));
        assert_eq!(fixture.terminal(&retry)["result"], "failed", "{field}");
        assert_eq!(fs::read_to_string(&previous).unwrap(), "mock-original");
        assert_eq!(fs::read_dir(&cache).unwrap().count(), 1);
        assert!(!fixture.path("state-root/mock-outside").exists());
        assert_ne!(
            fixture.reply(&["status", "100-1"], 0)["result"],
            "succeeded"
        );
    }
}

#[test]
fn subscription_replay_requires_a_receipt_before_writing_the_cache() {
    let fixture = Fixture::new();
    stage_subscription_rollback(&fixture, &rollback_intent(), Some("mock-before-rollback"));
    let retry = "100-2";
    let record = fixture.record(retry, "running");
    fs::write(
        &record,
        state_with(
            &record,
            json!({"phase":"queued","action":"subscription-rollback","action_taken":"none"}),
        )
        .to_string(),
    )
    .unwrap();
    let receipt = record.with_file_name("subscription-finalization.json");
    fs::create_dir(&receipt).unwrap();
    fs::create_dir(fixture.path("lock")).unwrap();
    fs::write(fixture.path("lock/operation_id"), retry).unwrap();
    let args = ["_run", retry, "subscription-rollback", "mock_subscription"];
    assert_eq!(fixture.command(&args).status.code(), Some(1));
    assert_eq!(fixture.terminal(retry)["result"], "failed");
    assert!(!fixture.path("state-root/subscriptions").exists());
    assert_eq!(
        fixture.reply(&["status", "100-1"], 0)["phase"],
        "interrupted"
    );
}

#[test]
fn subscription_retry_can_project_success_after_terminal_write_failure() {
    let fixture = Fixture::new();
    stage_subscription_rollback(&fixture, &rollback_intent(), Some("mock-before-rollback"));
    fixture.script(
        "sync",
        r#"
        id="$(cat "$SPIKE_RUN/lock/operation_id")"
        pid="$(cat "$SPIKE_RUN/lock/pid")"
        touch "$SPIKE_RUN/operations/$id/state.json.tmp.$pid"
        "#,
    );
    let id = submit(&fixture, "subscription-rollback", Some("mock_subscription"));
    let result = fixture.terminal(&id);
    assert_eq!(result["result"], "succeeded");
    assert_eq!(result["action_taken"], "none");
    let record = fixture.path(&format!("operations/{id}/state.json"));
    let original = fs::read_to_string(&record).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&original).unwrap()["result"],
        "running"
    );
    assert!(
        record
            .with_file_name("subscription-finalization.json")
            .is_file()
    );
    assert_eq!(fixture.reply(&["status", &id], 0), result);
    assert_eq!(fs::read_to_string(&record).unwrap(), original);
    assert_eq!(
        fixture.reply(&["status", "100-1"], 0)["result"],
        "succeeded"
    );
}

#[test]
fn subscription_snapshot_needs_matching_finalization_marker() {
    let fixture = Fixture::new();
    let state = fixture.record("100-1", "running");
    let record = state_with(&state, json!({"action":"subscription"}));
    fs::write(&state, record.to_string()).unwrap();
    let committed = state_with(&state, json!({"phase":"committed","result":"succeeded"}));
    let intent = json!({"operation_id":"100-1","section":"mock_subscription"});
    fs::create_dir(fixture.path("state")).unwrap();
    let mut tar = tar::Builder::new(File::create(fixture.path("state/active.snapshot")).unwrap());
    for (name, payload) in [
        ("active.operation.json", committed.to_string()),
        ("active.subscription.json", intent.to_string()),
    ] {
        let mut header = tar::Header::new_ustar();
        header.set_mode(0o600);
        header.set_size(payload.len() as u64);
        header.set_cksum();
        tar.append_data(&mut header, name, payload.as_bytes())
            .unwrap();
    }
    tar.finish().unwrap();
    let section = fixture.path("state-root/subscriptions/mock_subscription");
    fs::create_dir_all(&section).unwrap();
    let marker = section.join("update_operation_id");
    for id in ["100-2", "100-1"] {
        fs::write(&marker, id).unwrap();
        let status = fixture.reply(&["status", "100-1"], 0);
        assert_eq!(
            status["phase"],
            if id == "100-1" {
                "committed"
            } else {
                "interrupted"
            }
        );
    }

    let retry = fixture.record("100-2", "running");
    fs::write(
        &retry,
        state_with(&retry, json!({"action":"subscription"})).to_string(),
    )
    .unwrap();
    let receipt_path = retry.with_file_name("subscription-finalization.json");
    let receipt = json!({
        "operation_id":"100-2", "source_operation_id":"100-1", "source_action":"subscription", "section":"mock_subscription"
    });
    for (field, bad) in [
        ("operation_id", "100-3"),
        ("source_operation_id", "100-3"),
        ("section", "../mock-outside"),
        ("source_action", "subscription-rollback"),
    ] {
        let mut invalid = receipt.clone();
        invalid[field] = json!(bad);
        fs::write(&receipt_path, invalid.to_string()).unwrap();
        assert_eq!(
            fixture.reply(&["status", "100-2"], 0)["phase"],
            "interrupted"
        );
    }
    fs::write(receipt_path, receipt.to_string()).unwrap();
    assert_eq!(
        fixture.reply(&["status", "100-2"], 0)["action_taken"],
        "none"
    );
    assert_eq!(
        fixture.reply(&["status", "100-2"], 0)["result"],
        "succeeded"
    );
}

#[test]
fn core_proof_rejects_missing_intent_and_checks_operation_owner() {
    let fixture = Fixture::new();
    let state = fixture.record("100-1", "running");
    fs::write(
        &state,
        state_with(
            &state,
            json!({"action":"core-install","action_taken":"restart"}),
        )
        .to_string(),
    )
    .unwrap();
    let journal = fixture.path("state/core/recovery");
    fs::create_dir_all(&journal).unwrap();
    for (name, value) in [
        ("operation-id", "100-1"),
        ("worker-pid", "42"),
        ("had-binary", "1"),
        ("was-running", "1"),
        ("committed", "100-1"),
    ] {
        fs::write(journal.join(name), value).unwrap();
    }
    assert_eq!(
        fixture.reply(&["status", "100-1"], 0)["phase"],
        "interrupted"
    );
    fs::write(journal.join("mutation-intent"), "100-2").unwrap();
    assert_eq!(
        fixture.reply(&["status", "100-1"], 0)["phase"],
        "interrupted"
    );
    fs::write(journal.join("mutation-intent"), "100-1").unwrap();
    let before = fs::read(&state).unwrap();
    let foreign = fixture.path("foreign-marker");
    fs::write(&foreign, "100-1").unwrap();
    for (marker, id) in [("committed", "100-1"), ("restored", "100-2")] {
        let path = journal.join(marker);
        for invalid in ["", "not-an-operation"] {
            fs::write(&path, invalid).unwrap();
            assert_eq!(
                fixture.reply(&["status", "100-1"], 0)["phase"],
                "interrupted"
            );
        }
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&foreign, &path).unwrap();
        assert_eq!(
            fixture.reply(&["status", "100-1"], 0)["phase"],
            "interrupted"
        );
        fs::remove_file(&path).unwrap();
        fs::write(&path, id).unwrap();
        assert_eq!(
            fixture.reply(&["status", "100-1"], 0)["phase"],
            if marker == "committed" {
                "committed"
            } else {
                "rolled_back"
            }
        );
        assert_eq!(fs::read(&state).unwrap(), before);
        assert_eq!(fs::read_to_string(&path).unwrap(), id);
        fs::remove_file(&path).unwrap();
    }

    fs::write(journal.join("restored"), "100-2").unwrap();
    let rollback = fixture.record("100-2", "running");
    fs::write(
        &rollback,
        state_with(&rollback, json!({"action":"core-rollback"})).to_string(),
    )
    .unwrap();
    assert_eq!(
        fixture.reply(&["status", "100-1"], 0)["phase"],
        "rolled_back"
    );
    assert_eq!(
        fixture.reply(&["status", "100-2"], 0)["result"],
        "succeeded"
    );
}

#[test]
fn snapshot_reader_rejects_corrupt_archives_without_legacy_fallback() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.path("state")).unwrap();
    let target = fixture.path("target");
    fs::create_dir(&target).unwrap();
    fs::write(fixture.path("state/active.uci"), "mock-legacy").unwrap();
    let args = ["snapshot-read", target.to_str().unwrap()];
    assert!(fixture.command(&args).status.success());
    assert_eq!(fs::read(target.join("active.uci")).unwrap(), b"mock-legacy");
    fs::remove_file(target.join("active.uci")).unwrap();
    fs::write(fixture.path("state/active.snapshot"), "mock-corrupt").unwrap();
    assert_eq!(fixture.command(&args).status.code(), Some(1));
    assert!(fs::read_dir(&target).unwrap().next().is_none());

    let mut tar = tar::Builder::new(File::create(fixture.path("state/active.snapshot")).unwrap());
    for name in [
        "active.uci",
        "active.fingerprint",
        "active.source.fingerprint",
    ] {
        let mut header = tar::Header::new_ustar();
        header.set_mode(0o600);
        header.set_size(11);
        header.set_cksum();
        tar.append_data(&mut header, name, b"mock-active".as_slice())
            .unwrap();
    }
    tar.finish().unwrap();
    assert!(fixture.command(&args).status.success());
    assert_eq!(fs::read(target.join("active.uci")).unwrap(), b"mock-active");
    assert_eq!(fixture.command(&args).status.code(), Some(1));
}

#[test]
fn profile_source_fingerprint_tracks_local_includes_and_installed_modules() {
    let fixture = Fixture::new();
    fs::create_dir_all(fixture.path("etc/profiles/includes")).unwrap();
    fs::create_dir_all(fixture.path("state-root/modules")).unwrap();
    fs::write(
        fixture.path("etc/profiles/example.conf"),
        "#!include includes/mock.list\n[Module]\nMock = https://example.test/mock.sgmodule\n",
    )
    .unwrap();
    let include = fixture.path("etc/profiles/includes/mock.list");
    fs::write(&include, "DOMAIN,example.test,DIRECT\n").unwrap();
    let module = fixture.path("state-root/modules/Mock.sgmodule");
    fs::write(&module, "# mock-module\n").unwrap();
    let fingerprint = || {
        let output = fixture.command(&["source-fingerprint"]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout.len(), 65);
        output.stdout
    };
    let initial = fingerprint();
    fs::write(
        fixture.path("etc/profiles/inactive.conf"),
        "# mock-inactive\n",
    )
    .unwrap();
    assert_eq!(fingerprint(), initial);
    fs::remove_file(&include).unwrap();
    let without_include = fingerprint();
    assert_ne!(without_include, initial);
    fs::write(module, "# mock-changed\n").unwrap();
    assert_ne!(fingerprint(), without_include);
}

#[test]
fn client_policy_publication_checks_digest_before_switching_effective_profile() {
    use sha2::{Digest, Sha256};

    let fixture = Fixture::new();
    fs::create_dir(fixture.path("etc")).unwrap();
    let module = fixture.path("mock.sgmodule");
    let profile = fixture.path("mock.conf");
    let digest = hex::encode(Sha256::digest(b"# mock-module\n"));
    fs::write(&module, "# mock-module\n").unwrap();
    fs::write(&profile, format!("# spike-client-policy-store-version: 1\n# spike-client-policy-sha256: {digest}\n[Module]\nSpike-LAN-Client-Policies-{digest} = .spike-client-policies-v1/{digest}.sgmodule\n")).unwrap();
    let args = [
        "client-policy-activate",
        profile.to_str().unwrap(),
        module.to_str().unwrap(),
    ];
    assert!(fixture.command(&args).status.success());
    let effective = fs::read(fixture.path("etc/effective.conf")).unwrap();
    assert_eq!(effective, fs::read(&profile).unwrap());
    assert_eq!(
        fs::read(fixture.path(&format!("etc/.spike-client-policies-v1/{digest}.sgmodule")))
            .unwrap(),
        b"# mock-module\n"
    );
    fs::write(&module, "# mock-other\n").unwrap();
    assert_eq!(fixture.command(&args).status.code(), Some(1));
    assert_eq!(
        fs::read(fixture.path("etc/effective.conf")).unwrap(),
        effective
    );
}

#[test]
fn concurrent_client_policy_publishers_share_legacy_capacity_and_reuse() {
    use sha2::{Digest, Sha256};

    let fixture = Fixture::new();
    let etc = fixture.path("etc");
    fs::create_dir(&etc).unwrap();
    let first = fixture.path("first.sgmodule");
    let second = fixture.path("second.sgmodule");
    fs::write(&first, "# mock-first\n[Rule]\n").unwrap();
    fs::write(&second, "# mock-second\n[Rule]\n").unwrap();
    let seed = fixture.path("seed.sgmodule");
    fs::write(&seed, "# mock-seed\n[Rule]\n").unwrap();
    let publish = |module: &std::path::Path| {
        fixture.prepare_command(&[
            "client-policy-publish",
            module.to_str().unwrap(),
            etc.to_str().unwrap(),
        ])
    };
    let initial = publish(&seed).output().unwrap();
    assert!(initial.status.success());
    let cache = etc.join(".spike-client-policies");
    let retained = cache.join(format!(
        "{}.sgmodule",
        String::from_utf8(initial.stdout).unwrap().trim()
    ));
    let metadata = retained.metadata().unwrap();
    for n in 0..62 {
        let text = format!("# mock-retained-{n}\n[Rule]\n");
        let digest = hex::encode(Sha256::digest(&text));
        fs::write(cache.join(format!("{digest}.sgmodule")), text).unwrap();
    }
    let launch = |module: &std::path::Path| {
        publish(module)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    };
    let one = launch(&first);
    let two = launch(&second);
    let outputs = [
        one.wait_with_output().unwrap(),
        two.wait_with_output().unwrap(),
    ];
    assert_eq!(
        outputs
            .iter()
            .filter(|output| output.status.success())
            .count(),
        1
    );
    let refused = outputs
        .iter()
        .find(|output| !output.status.success())
        .unwrap();
    assert!(String::from_utf8_lossy(&refused.stderr).contains("capacity reached"));
    assert!(publish(&seed).output().unwrap().status.success());
    assert_eq!(retained.metadata().unwrap().ino(), metadata.ino());
    assert_eq!(
        retained.metadata().unwrap().modified().unwrap(),
        metadata.modified().unwrap()
    );
    let names: Vec<_> = fs::read_dir(cache)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(
        names
            .iter()
            .filter(|name| name.to_string_lossy().ends_with(".sgmodule"))
            .count(),
        64
    );
    assert!(
        !names
            .iter()
            .any(|name| name.to_string_lossy().starts_with(".publish."))
    );
}

#[test]
fn client_policy_publishers_retry_fixed_stages_without_replacing_lock_inodes() {
    let fixture = Fixture::new();
    let etc = fixture.path("etc");
    let publication = etc.join(".spike-publication");
    let store = etc.join(".spike-client-policies");
    for (directory, lock, stage) in [
        (&publication, "writer.lock", ".pending-initialization"),
        (&store, ".publisher.lock", ".pending-initialization"),
    ] {
        fs::create_dir_all(directory).unwrap();
        fs::write(directory.join(lock), "").unwrap();
        fs::write(directory.join(stage), "mock-partial").unwrap();
    }
    fs::write(store.join(".publish.pending"), "mock-abandoned").unwrap();
    fs::write(publication.join(".pending-module"), "mock-abandoned").unwrap();
    fs::write(publication.join(".pending-main"), "mock-abandoned").unwrap();
    let module = fixture.path("policy.sgmodule");
    fs::write(&module, "[Rule]\nSRC-IP,192.0.2.8/32,DIRECT\n").unwrap();
    let profile = fixture.path("candidate.conf");
    fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let publisher = store.join(".publisher.lock").metadata().unwrap().ino();
    let writer = publication.join("writer.lock").metadata().unwrap().ino();
    assert!(
        fixture
            .command(&[
                "client-policy-publish",
                module.to_str().unwrap(),
                etc.to_str().unwrap(),
            ])
            .status
            .success()
    );
    let activate = [
        "client-policy-activate",
        profile.to_str().unwrap(),
        module.to_str().unwrap(),
    ];
    let effective = etc.join("effective.conf");
    fs::create_dir(&effective).unwrap();
    assert!(!fixture.command(&activate).status.success());
    assert!(effective.is_dir());
    assert!(!publication.join(".pending-main").exists());
    fs::remove_dir(&effective).unwrap();
    assert!(fixture.command(&activate).status.success());

    assert_eq!(fs::read(&effective).unwrap(), fs::read(&profile).unwrap());
    assert_eq!(
        fs::read(etc.join(".client-policy.current.sgmodule")).unwrap(),
        fs::read(&module).unwrap()
    );
    assert_eq!(
        store.join(".publisher.lock").metadata().unwrap().ino(),
        publisher
    );
    assert_eq!(
        publication.join("writer.lock").metadata().unwrap().ino(),
        writer
    );
    for (directory, expected_count) in [(&store, 3), (&publication, 2)] {
        assert_eq!(fs::read_dir(directory).unwrap().count(), expected_count);
    }
}

fn transaction_fixture() -> Fixture {
    let fixture = Fixture::new();
    fs::create_dir_all(fixture.path("etc/profiles")).unwrap();
    fs::write(
        fixture.path("etc/profiles/example.conf"),
        "[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    fs::write(fixture.path("spike.uci"), "0\n# mock-saved\n").unwrap();
    fs::create_dir(fixture.path("runtime")).unwrap();
    let context = json!({"version":1,"generation":"mock-generation","enabled":"1",
        "gateway_enabled":"0","capture":"none","tun_name":"mock-tun","gateway_interface":"mock-iface"});
    fs::write(
        fixture.path("runtime/service-context.json"),
        context.to_string(),
    )
    .unwrap();
    let client = fixture.path("runtime/control.sock.client.json");
    fs::write(
        &client,
        json!({"format":"spike-local-control-client","schema_version":1,
        "socket":fixture.path("runtime/control.sock"),"startup_generation":"mock-generation",
        "event_namespace":"mock.namespace","bearer":"mock-secret"})
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(&client, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(fixture.path("runtime/service-context.lock"), "").unwrap();
    fixture.script("uci", r#"
        case "$2:$3" in
            get:*.main.enabled) file="${3%.main.enabled}"; [ "$file" != spike ] || file="$MOCK_ROOT/spike.uci"; head -n 1 "$file" ;;
            get:*.main.profile) printf '%s\n' example.conf ;;
            set:spike.main.enabled=*) printf '%s\n' "${3##*=}" > "$MOCK_ROOT/uci-next" ;;
            commit:spike) mv "$MOCK_ROOT/uci-next" "$MOCK_ROOT/spike.uci" ;;
            revert:spike.main.enabled|changes:spike) : ;;
            *) exit 1 ;;
        esac
    "#);
    fixture.script(
        "pidof",
        r#"
        if [ -f "$MOCK_ROOT/running" ]; then printf '%s\n' 42424; else exit 1; fi
    "#,
    );
    fixture.script(
        "mock-init",
        r#"
        printf '%s\n' "$*" >> "$MOCK_ROOT/init.log"
        case "$1" in
            render_candidate) cp "$MOCK_ROOT/etc/profiles/example.conf" "$2"; echo mock-render ;;
            sync_subscriptions)
                if [ -f "$MOCK_ROOT/fail-sync" ]; then
                    rm "$MOCK_ROOT/fail-sync"
                    exit 1
                fi ;;
            start|restart) : > "$MOCK_ROOT/running" ;;
            stop) rm -f "$MOCK_ROOT/running" ;;
            *) exit 1 ;;
        esac
    "#,
    );
    fixture.script(
        "mock-ctl",
        r#"
        if [ -f "$MOCK_ROOT/fail-check" ]; then exit 1; fi
        printf '%s\n' '{"ok":true}'
    "#,
    );
    fixture.script(
        "mock-api",
        r#"
        test "$SPIKE_RUNTIME_GENERATION" = mock-generation
        test "$SPIKE_RUNTIME_NAMESPACE" = mock.namespace
        printf '%s\n' "$*" >> "$MOCK_ROOT/api.log"
        case "$2" in
            /spike/ready) printf '%s\n' '{"ok":true,"status":"ready"}' ;;
            /spike/reload/preview)
                if [ -f "$MOCK_ROOT/replace-runtime" ]; then
                    mv "$MOCK_ROOT/runtime/new-context" "$MOCK_ROOT/runtime/service-context.json"
                    mv "$MOCK_ROOT/runtime/new-client" "$MOCK_ROOT/runtime/control.sock.client.json"
                fi
                printf '%s\n' '{"ok":true,"restart_required":[]}' ;;
            /spike/reload) printf '%s\n' '{"ok":true}' ;;
            *) exit 1 ;;
        esac
    "#,
    );
    fixture.script("sync", "exit 0\n");
    fixture
}

fn submit(fixture: &Fixture, action: &str, argument: Option<&str>) -> String {
    let mut args = vec!["submit", action];
    args.extend(argument);
    fixture.reply(&args, 0)["operation_id"]
        .as_str()
        .unwrap()
        .into()
}

#[test]
fn configuration_transitions_publish_verified_snapshots_and_restart_applied_only() {
    let fixture = transaction_fixture();
    let preflight = fixture.reply(&["preflight"], 0);
    assert_eq!(preflight["ok"], true);
    assert_eq!(preflight["capture"], json!({"mode":"none"}));

    for (action, taken) in [
        ("apply", "none"),
        ("start", "start"),
        ("reload", "reload"),
        ("restart", "restart"),
        ("stop", "stop"),
    ] {
        let id = submit(&fixture, action, None);
        let state = fixture.terminal(&id);
        assert_eq!(state["result"], "succeeded", "{state}");
        assert_eq!(state["action_taken"], taken);
        assert!(!fixture.path("state/configuration-recovery").exists());
        if action == "restart" {
            let log = fs::read_to_string(fixture.path("init.log")).unwrap();
            assert!(log.lines().any(|line| line == "restart"), "{log}");
        }
    }
    let target = fixture.path("target");
    fs::create_dir(&target).unwrap();
    assert!(
        fixture
            .command(&["snapshot-read", target.to_str().unwrap()])
            .status
            .success()
    );
    assert_eq!(
        fs::read(target.join("active.uci")).unwrap(),
        fs::read(fixture.path("spike.uci")).unwrap()
    );
    assert!(!fixture.path("running").exists());
}

#[test]
fn apply_uses_one_frozen_uci_for_render_preflight_start_and_snapshot() {
    let fixture = transaction_fixture();
    let original = b"mock-enabled=1\nmock-capture=tproxy\n";
    let newer = b"mock-enabled=0\nmock-capture=none\n";
    fs::write(fixture.path("spike.uci"), original).unwrap();
    fs::write(fixture.path("expected-uci"), original).unwrap();
    fs::write(fixture.path("newer-uci"), newer).unwrap();
    fixture.script(
        "uci",
        r#"
        [ "$2" = get ]
        case "$3" in
            *.main.enabled) key=mock-enabled ;;
            *.main.capture) key=mock-capture ;;
            *.main.compat_strict) key=compat-strict ;;
            *.main.gateway_enabled) key=gateway ;;
            *.main.tproxy_port) key=tproxy-port ;;
            *.main.gateway_interface) key=gateway-interface ;;
            *.main.gateway_client_cidr) key=gateway-cidr ;;
            *) exit 1 ;;
        esac
        case "$3" in
            /dev/fd/*|/proc/self/fd/*) input="${3%.main.*}" ;;
            *) input="$SPIKE_CONFIG" ;;
        esac
        case "$key" in
            mock-enabled|mock-capture) sed -n "s/^$key=//p" "$input" ;;
            *)
                grep -q '^mock-capture=tproxy$' "$input"
                case "$key" in
                    compat-strict|gateway) echo 1 ;;
                    tproxy-port) echo 7432 ;;
                    gateway-interface) echo mock-lan ;;
                    gateway-cidr) echo 192.0.2.0/24 ;;
                esac ;;
        esac
        "#,
    );
    fixture.script(
        "mock-init",
        r#"
        printf '%s\n' "$1" >> "$MOCK_ROOT/frozen-actions"
        cmp "$SPIKE_CANDIDATE_UCI" "$MOCK_ROOT/expected-uci"
        case "$1" in
            render_candidate)
                cp "$MOCK_ROOT/newer-uci" "$SPIKE_CONFIG"
                cp "$SPIKE_ETC/profiles/example.conf" "$2" ;;
            sync_subscriptions) : ;;
            start)
                [ "$SPIKE_STARTUP_CONFIG" = candidate ]
                cmp "$SPIKE_CANDIDATE_PROFILE" "$SPIKE_ETC/effective.conf"
                : > "$MOCK_ROOT/running" ;;
            *) exit 1 ;;
        esac
        "#,
    );
    fixture.script(
        "mock-ctl",
        r#"
        printf '%s\n' "$*" >> "$MOCK_ROOT/frozen-preflight"
        printf '%s\n' '{"ok":true}'
        "#,
    );
    let operation = submit(&fixture, "apply", None);
    let result = fixture.terminal(&operation);
    assert_eq!(result["result"], "succeeded", "{result}");
    assert_eq!(bytes(&fixture, "spike.uci"), newer);
    assert_eq!(
        bytes(&fixture, "frozen-actions"),
        b"render_candidate\nsync_subscriptions\nstart\n"
    );
    let trace = fs::read_to_string(fixture.path("frozen-preflight")).unwrap();
    assert!(
        trace
            .lines()
            .any(|line| line.ends_with("--compat-strict --compat-partial warn"))
    );
    assert!(trace.lines().any(|line| {
        line.starts_with("tproxy-plan ")
            && line.ends_with(
                "--port 7432 --gateway-interface mock-lan --gateway-client-cidr 192.0.2.0/24",
            )
    }));
    assert!(
        trace
            .lines()
            .any(|line| line.starts_with("doctor ") && line.ends_with("--gateway"))
    );
    let readback = fixture.path("snapshot-readback");
    fs::create_dir(&readback).unwrap();
    assert!(
        fixture
            .command(&["snapshot-read", readback.to_str().unwrap()])
            .status
            .success()
    );
    assert_eq!(fs::read(readback.join("active.uci")).unwrap(), original);
    assert_ne!(
        fs::read_to_string(readback.join("active.source.fingerprint"))
            .unwrap()
            .trim(),
        ""
    );
}

#[test]
fn snapshot_failure_reports_failed_stop_even_after_the_service_exits() {
    let fixture = transaction_fixture();
    let baseline = submit(&fixture, "apply", None);
    assert_eq!(fixture.terminal(&baseline)["result"], "succeeded");
    let snapshot = bytes(&fixture, "state/active.snapshot");
    fixture.script(
        "mock-init",
        r#"
        case "$1" in
            render_candidate) cp "$SPIKE_ETC/profiles/example.conf" "$2" ;;
            sync_subscriptions) : ;;
            start)
                : > "$MOCK_ROOT/running"
                rm "$SPIKE_CANDIDATE_UCI" ;;
            stop)
                rm "$MOCK_ROOT/running"
                : > "$MOCK_ROOT/stop-failed"
                exit 1 ;;
            *) exit 1 ;;
        esac
        "#,
    );
    let id = submit(&fixture, "start", None);
    let result = fixture.terminal(&id);
    assert_eq!(result["phase"], "rollback_failed", "{result}");
    assert_eq!(result["result"], "failed");
    assert!(fixture.path("stop-failed").is_file());
    assert!(!fixture.path("running").exists());
    assert_eq!(bytes(&fixture, "state/active.snapshot"), snapshot);
    assert!(fixture.path("state/configuration-recovery").is_dir());
}

#[test]
fn snapshot_input_failures_keep_the_previous_archive_and_restore_the_effective_profile() {
    for previous_effective in [Some(b"[Rule]\nFINAL,DIRECT\n".as_slice()), None] {
        let fixture = transaction_fixture();
        let effective = fixture.path("etc/effective.conf");
        if let Some(profile) = previous_effective {
            fs::write(&effective, profile).unwrap();
        }
        let id = submit(&fixture, "apply", None);
        assert_eq!(fixture.terminal(&id)["result"], "succeeded");
        let path = fixture.path("state/active.snapshot");
        let archive = fs::read(&path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);

        let saved = b"0\n# mock-new-saved\n";
        fs::write(fixture.path("spike.uci"), saved).unwrap();
        if previous_effective.is_some() {
            fs::write(fixture.path("fault"), "missing-input\n").unwrap();
        } else {
            fs::write(fixture.path("fault"), "symlink-module\n").unwrap();
        }
        fixture.script(
            "mock-init",
            r#"
            [ "$1" = sync_subscriptions ]
            case "$SPIKE_CANDIDATE_UCI" in
                */candidate-config/spike)
                    printf 'mock-uncommitted\n' > "$MOCK_ROOT/etc/effective.conf"
                    case "$(cat "$MOCK_ROOT/fault")" in
                        missing-input) rm "$SPIKE_CANDIDATE_UCI" ;;
                        symlink-module)
                            ln -s "$MOCK_ROOT/fault" "$MOCK_ROOT/etc/.client-policy.current.sgmodule" ;;
                    esac
                    : > "$MOCK_ROOT/injected"
                    ;;
            esac
            "#,
        );

        let id = submit(&fixture, "apply", None);
        let status = fixture.terminal(&id);
        assert!(fixture.path("injected").is_file());
        assert_eq!(status["phase"], "rolled_back", "{status}");
        assert_eq!(status["action_taken"], "none");
        assert_eq!(fs::read(&path).unwrap(), archive);
        assert_eq!(fs::read(fixture.path("spike.uci")).unwrap(), saved);
        if let Some(profile) = previous_effective {
            assert_eq!(fs::read(&effective).unwrap(), profile);
        } else {
            assert!(!effective.exists());
        }
        assert!(!fixture.path("etc/.client-policy.current.sgmodule").exists());
        assert!(!fixture.path("state/configuration-recovery").exists());
        assert!(
            !fixture
                .path(&format!("operations/{id}/active-baseline"))
                .exists()
        );
    }
}

#[test]
fn malformed_publication_lease_keeps_the_previous_effective_profile() {
    for initialized in [false, true] {
        let fixture = Fixture::new();
        let publisher = fixture.path("etc/.spike-publication");
        fs::create_dir_all(publisher.join("writer.lock")).unwrap();
        if initialized {
            fs::write(publisher.join(".initialized"), "1\n").unwrap();
        }
        let original = b"[Rule]\nFINAL,DIRECT\n";
        let target = fixture.path("etc/effective.conf");
        let candidate = fixture.path("candidate.conf");
        let module = fixture.path("mock-missing.sgmodule");
        fs::write(&target, original).unwrap();
        fs::write(&candidate, "[Rule]\nFINAL,REJECT\n").unwrap();
        let output = fixture.command(&[
            "client-policy-activate",
            candidate.to_str().unwrap(),
            module.to_str().unwrap(),
        ]);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(fs::read(&target).unwrap(), original);
        assert_eq!(
            fs::read_dir(publisher).unwrap().count(),
            1 + usize::from(initialized)
        );
    }
}

#[test]
fn enabled_write_failures_leave_the_applied_snapshot_and_runtime_intact() {
    for action in ["start", "stop"] {
        for fault in ["set", "commit", "revert", "noop", "changes"] {
            let fixture = transaction_fixture();
            let running = action == "stop";
            let baseline = submit(&fixture, if running { "start" } else { "apply" }, None);
            assert_eq!(fixture.terminal(&baseline)["result"], "succeeded");
            let saved = bytes(&fixture, "spike.uci");
            let snapshot = bytes(&fixture, "state/active.snapshot");
            let actions = fs::read(fixture.path("init.log")).ok();
            fs::write(fixture.path("mock-fault"), fault).unwrap();
            fixture.script(
                "uci",
                r#"
                fault="$(cat "$MOCK_ROOT/mock-fault")"
                delta="$MOCK_ROOT/mock-delta"
                case "$2" in
                    set) [ "$fault" != set ]; printf '%s\n' "$3" > "$delta" ;;
                    commit) exit 1 ;;
                    revert)
                        [ "$fault" != revert ]
                        if [ "$fault" != noop ]; then rm -f "$delta"; fi ;;
                    changes)
                        [ "$fault" != changes ]
                        if [ -f "$delta" ]; then cat "$delta"; fi ;;
                    *) exit 1 ;;
                esac
                "#,
            );
            let id = submit(&fixture, action, None);
            let result = fixture.terminal(&id);
            assert_eq!(result["result"], "failed", "{action}/{fault}: {result}");
            assert_eq!(
                result["phase"],
                if matches!(fault, "revert" | "noop" | "changes") {
                    "rollback_failed"
                } else {
                    "rolled_back"
                },
                "{action}/{fault}: {result}"
            );
            assert_eq!(bytes(&fixture, "spike.uci"), saved);
            assert_eq!(bytes(&fixture, "state/active.snapshot"), snapshot);
            assert_eq!(fixture.path("running").exists(), running);
            assert_eq!(
                fixture.path("mock-delta").exists(),
                matches!(fault, "revert" | "noop")
            );
            if !matches!(fault, "revert" | "noop" | "changes") {
                let after = fs::read(fixture.path("init.log")).unwrap_or_default();
                assert!(after.starts_with(&actions.clone().unwrap_or_default()));
            }
        }
    }
}

#[test]
fn configuration_rollback_retains_saved_uci_and_previous_snapshot() {
    let fixture = transaction_fixture();
    let id = submit(&fixture, "apply", None);
    assert_eq!(fixture.terminal(&id)["result"], "succeeded");
    let previous = fs::read(fixture.path("state/active.snapshot")).unwrap();
    fs::write(fixture.path("spike.uci"), "0\n# mock-new-saved\n").unwrap();
    fs::write(fixture.path("fail-sync"), "").unwrap();

    let id = submit(&fixture, "apply", None);
    let status = fixture.terminal(&id);
    assert_eq!(status["phase"], "rolled_back", "{status}");
    assert_eq!(
        fs::read(fixture.path("state/active.snapshot")).unwrap(),
        previous
    );
    assert_eq!(
        fs::read(fixture.path("spike.uci")).unwrap(),
        b"0\n# mock-new-saved\n"
    );
    assert!(!fixture.path("state/configuration-recovery").exists());
}

#[test]
fn reload_does_not_follow_a_replaced_runtime_generation() {
    let fixture = transaction_fixture();
    let id = submit(&fixture, "start", None);
    assert_eq!(fixture.terminal(&id)["result"], "succeeded");
    for (source, target) in [
        ("service-context.json", "new-context"),
        ("control.sock.client.json", "new-client"),
    ] {
        let data = fs::read_to_string(fixture.path(&format!("runtime/{source}"))).unwrap();
        let path = fixture.path(&format!("runtime/{target}"));
        fs::write(&path, data.replace("mock-generation", "mock-replacement")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fs::write(fixture.path("replace-runtime"), "").unwrap();
    let id = submit(&fixture, "reload", None);
    let state = fixture.terminal(&id);
    assert_eq!(state["phase"], "rollback_failed", "{state}");
    assert!(fixture.path("state/configuration-recovery").is_dir());
    let log = fs::read_to_string(fixture.path("api.log")).unwrap();
    assert!(
        !log.lines().any(|line| line == "POST /spike/reload"),
        "{log}"
    );
}

#[test]
fn startup_readiness_rejects_stale_gateway_and_process_evidence() {
    std::thread::scope(|scope| {
        for (capture, evidence, succeeds) in [
            ("tproxy", "ready", false),
            ("tproxy", "older mock.namespace", false),
            ("tproxy", "mock-generation", false),
            ("tproxy", "mock-generation mock.other", false),
            ("tproxy", "mock-generation mock.namespace", true),
            ("tproxy", "stopping", false),
            ("none", "stopping", false),
            ("tproxy", "process-changed", false),
            ("none", "process-changed", false),
        ] {
            scope.spawn(move || {
                let fixture = transaction_fixture();
                let context_path = fixture.path("runtime/service-context.json");
                let mut context: Value =
                    serde_json::from_slice(&fs::read(&context_path).unwrap()).unwrap();
                context["capture"] = json!(capture);
                context["gateway_enabled"] = json!("1");
                fs::write(context_path, context.to_string()).unwrap();
                let marker = fixture.path("runtime/gateway-guard.ready");
                let stopping = evidence == "stopping";
                let process_changed = evidence == "process-changed";
                let marker_value = if stopping || process_changed {
                    "mock-generation mock.namespace"
                } else {
                    evidence
                };
                fs::write(&marker, format!("{marker_value}\n")).unwrap();
                if stopping {
                    fs::write(fixture.path("runtime/service-stopping"), "").unwrap();
                }
                if process_changed {
                    let client_path = fixture.path("runtime/control.sock.client.json");
                    let mut client: Value =
                        serde_json::from_slice(&fs::read(client_path).unwrap()).unwrap();
                    client["event_namespace"] = json!("mock.respawn");
                    let next = fixture.path("runtime/next-client.json");
                    fs::write(&next, client.to_string()).unwrap();
                    fs::set_permissions(next, fs::Permissions::from_mode(0o600)).unwrap();
                }
                fixture.script("mock-api", r#"
                    test "$2" = /spike/ready
                    printf '%s\n' "$SPIKE_RUNTIME_NAMESPACE" >> "$MOCK_ROOT/ready-calls"
                    if [ -f "$MOCK_ROOT/runtime/next-client.json" ]; then
                        mv "$MOCK_ROOT/runtime/next-client.json" "$MOCK_ROOT/runtime/control.sock.client.json"
                        printf '%s\n' 'mock-generation mock.respawn' > "$SPIKE_GATEWAY_GUARD_READY"
                    elif [ "$SPIKE_RUNTIME_NAMESPACE" = mock.respawn ]; then
                        exit 1
                    fi
                    printf '%s\n' '{"ok":true,"status":"ready"}'
                "#);
                fixture.script(
                    "ubus",
                    r#"printf '%s\n' '{"spike":{"instances":{"spike":{"running":false,"exit_code":1}}}}'"#,
                );
                let submission = fixture
                    .prepare_command(&["submit", "start"])
                    .env("SPIKE_GATEWAY_GUARD_READY", marker)
                    .output()
                    .unwrap();
                assert!(submission.status.success(), "{submission:?}");
                let submission: Value = serde_json::from_slice(&submission.stdout).unwrap();
                let id = submission["operation_id"].as_str().unwrap();
                let outcome = fixture.terminal(id);
                assert_eq!(
                    outcome["result"],
                    if succeeds { "succeeded" } else { "failed" },
                    "{capture} {evidence}: {outcome}"
                );
                assert_eq!(fixture.path(&format!("operations/{id}/ready.json")).is_file(), succeeds);
                let calls = fixture.path("ready-calls");
                assert_eq!(calls.exists(), !stopping);
                if process_changed {
                    let calls = fs::read_to_string(calls).unwrap();
                    assert!(calls.starts_with("mock.namespace\n"));
                    assert!(calls.contains("mock.respawn\n"));
                }
            });
        }
    });
}

#[test]
fn profile_write_and_delete_leave_the_active_profile_untouched() {
    let fixture = transaction_fixture();
    let id = submit(&fixture, "profile-write", Some("mock.conf"));
    fixture.wait(&id, |state| state["phase"] == "awaiting_input");
    let directory = fixture.path(&format!("operations/{id}"));
    fs::write(directory.join("input.conf"), "# mock-new\n").unwrap();
    fs::write(directory.join("input.ready"), "").unwrap();
    let state = fixture.terminal(&id);
    assert_eq!(state["result"], "succeeded", "{state}");
    let target = fixture.path("etc/profiles/mock.conf");
    assert_eq!(fs::read(&target).unwrap(), b"# mock-new\n");
    assert_eq!(
        fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o640
    );

    let id = submit(&fixture, "profile-delete", Some("example.conf"));
    let state = fixture.terminal(&id);
    assert_eq!(state["message"], "The active Profile cannot be deleted");
    let id = submit(&fixture, "profile-delete", Some("mock.conf"));
    assert_eq!(fixture.terminal(&id)["result"], "succeeded");
    assert!(!target.exists());
    assert!(fixture.path("etc/profiles/example.conf").is_file());
    assert!(!fixture.path("state/profile-recovery").exists());
}

#[test]
fn signal_during_service_mutation_restores_the_precommit_configuration() {
    for (action, running) in [("start", false), ("stop", true), ("reload", true)] {
        let fixture = transaction_fixture();
        let baseline = submit(&fixture, if running { "start" } else { "apply" }, None);
        assert_eq!(fixture.terminal(&baseline)["result"], "succeeded");
        let snapshot = bytes(&fixture, "state/active.snapshot");
        let effective = fs::read(fixture.path("etc/effective.conf")).ok();
        fs::write(fixture.path("fault-command"), action).unwrap();
        let interruption = r#"
            if [ ! -e "$MOCK_ROOT/signal-injected" ]; then
                : > "$MOCK_ROOT/signal-injected"
                kill -TERM "$(cat "$SPIKE_RUN/lock/pid")"
            fi
        "#;
        let init = fs::read_to_string(fixture.path("bin/mock-init")).unwrap();
        fs::write(
            fixture.path("bin/mock-init"),
            init + &format!(
                "\nif [ \"$1\" = \"$(cat \"$MOCK_ROOT/fault-command\")\" ]; then\n{interruption}\nfi\n"
            ),
        ).unwrap();
        let api = fs::read_to_string(fixture.path("bin/mock-api")).unwrap();
        fs::write(
            fixture.path("bin/mock-api"),
            api + &format!(
                "\nif [ \"$2\" = /spike/reload ] && [ \"$(cat \"$MOCK_ROOT/fault-command\")\" = reload ]; then\n{interruption}\nfi\n"
            ),
        ).unwrap();
        let id = submit(&fixture, action, None);
        let status = fixture.terminal(&id);
        assert!(fixture.path("signal-injected").is_file());
        assert_eq!(status["phase"], "rolled_back", "{action}: {status}");
        assert_eq!(status["result"], "failed");
        assert_eq!(fixture.path("running").exists(), running);
        assert_eq!(bytes(&fixture, "state/active.snapshot"), snapshot);
        assert_eq!(fs::read(fixture.path("etc/effective.conf")).ok(), effective);
        assert!(!fixture.path("state/configuration-recovery").exists());
    }
}

#[test]
fn signal_after_snapshot_publication_keeps_the_committed_configuration() {
    for (action, initially_running, taken) in [
        ("apply", false, "none"),
        ("start", false, "start"),
        ("stop", true, "stop"),
        ("reload", true, "reload"),
    ] {
        let fixture = transaction_fixture();
        let baseline = submit(
            &fixture,
            if initially_running { "start" } else { "apply" },
            None,
        );
        assert_eq!(fixture.terminal(&baseline)["result"], "succeeded");
        let previous = bytes(&fixture, "state/active.snapshot");
        fixture.script(
            "sync",
            r#"
            : > "$MOCK_ROOT/snapshot-published"
            kill -TERM "$(cat "$SPIKE_RUN/lock/pid")"
            "#,
        );
        let operation = submit(&fixture, action, None);
        let result = fixture.terminal(&operation);
        assert!(fixture.path("snapshot-published").is_file());
        assert_eq!(result["phase"], "committed", "{action}: {result}");
        assert_eq!(result["result"], "succeeded");
        assert_eq!(result["action_taken"], taken);
        assert_eq!(
            fixture.path("running").exists(),
            matches!(action, "start" | "reload")
        );
        assert_ne!(bytes(&fixture, "state/active.snapshot"), previous);
        assert!(!fixture.path("state/configuration-recovery").exists());
        assert!(
            !fixture
                .path(&format!("operations/{operation}/active-baseline"))
                .exists()
        );
        let readback = fixture.path("readback");
        fs::create_dir(&readback).unwrap();
        assert!(
            fixture
                .command(&["snapshot-read", readback.to_str().unwrap()])
                .status
                .success()
        );
        assert_eq!(
            fs::read(readback.join("active.uci")).unwrap(),
            bytes(&fixture, "spike.uci")
        );
        let proof: Value =
            serde_json::from_slice(&fs::read(readback.join("active.operation.json")).unwrap())
                .unwrap();
        assert_eq!(proof["operation_id"], operation);
        assert_eq!(proof["result"], "succeeded");
    }
}

#[test]
fn published_snapshot_is_reconciled_without_replaying_the_transition() {
    let fixture = transaction_fixture();
    fixture.script("sync", "exit 1\n");
    let id = submit(&fixture, "start", None);
    let state = fixture.terminal(&id);
    assert_eq!(state["phase"], "finalize_failed", "{state}");
    assert!(fixture.path("running").is_file());
    let active = fs::read(fixture.path("state/active.snapshot")).unwrap();
    let init_log = fs::read(fixture.path("init.log")).unwrap();

    let recovery = submit(&fixture, "config-recover", None);
    assert_eq!(fixture.terminal(&recovery)["phase"], "recovery_failed");
    assert!(fixture.path("state/configuration-recovery").is_dir());
    fixture.script("sync", "exit 0\n");
    let recovery = submit(&fixture, "config-recover", None);
    assert_eq!(fixture.terminal(&recovery)["result"], "succeeded");
    assert_eq!(fixture.reply(&["status", &id], 0)["result"], "succeeded");
    assert_eq!(
        fs::read(fixture.path("state/active.snapshot")).unwrap(),
        active
    );
    assert_eq!(fs::read(fixture.path("init.log")).unwrap(), init_log);
    assert!(!fixture.path("state/configuration-recovery").exists());
}

#[test]
fn killed_worker_recovers_from_durable_intent_after_volatile_state_is_lost() {
    let fixture = transaction_fixture();
    let init = fixture.path("bin/mock-init");
    let body = fs::read_to_string(&init).unwrap();
    let old = "start|restart) : > \"$MOCK_ROOT/running\" ;;";
    let replacement = r#"
            start)
                [ -z "${SPIKE_APPLY_LEASE_FD:-}" ]
                sleep 15 </dev/null >/dev/null 2>&1 &
                echo "$!" > "$MOCK_ROOT/background-pid"
                : > "$MOCK_ROOT/running"
                : > "$MOCK_ROOT/start-entered"
                read -r _ < "$MOCK_ROOT/release-init" ;;
            restart) : > "$MOCK_ROOT/running" ;;
    "#;
    assert!(body.contains(old));
    fs::write(&init, body.replace(old, replacement)).unwrap();

    let fifo = fixture.path("release-init");
    let fifo_path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: the fixture provides a NUL-terminated path in its private directory.
    assert_eq!(unsafe { libc::mkfifo(fifo_path.as_ptr(), 0o600) }, 0);
    let id = submit(&fixture, "start", None);
    fixture.wait(&id, |status| {
        status["phase"] == "restarting" && fixture.path("start-entered").is_file()
    });
    let pid = fs::read_to_string(fixture.path("lock/pid"))
        .unwrap()
        .trim()
        .parse::<libc::pid_t>()
        .unwrap();
    // SAFETY: this is the dedicated worker from the fixture's private owner record.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
    // The supervisor retains the lease until the orphaned init exits.
    assert_eq!(
        fixture.reply(&["submit", "config-recover"], 3)["operation_id"],
        id
    );
    fs::write(&fifo, b"release\n").unwrap();
    fixture.wait(&id, |state| state["phase"] == "interrupted");
    let background = fs::read_to_string(fixture.path("background-pid"))
        .unwrap()
        .trim()
        .parse::<libc::pid_t>()
        .unwrap();
    assert!(background > 0);
    // SAFETY: this PID belongs to the dedicated background fixture process.
    assert_eq!(unsafe { libc::kill(background, 0) }, 0);
    // SAFETY: terminate only the background process spawned by this fixture.
    assert_eq!(unsafe { libc::kill(background, libc::SIGKILL) }, 0);
    assert!(
        fixture
            .path("state/configuration-recovery/runtime-intent")
            .is_file()
    );

    for name in ["operations", "lock"] {
        fs::remove_dir_all(fixture.path(name)).unwrap();
    }
    for name in ["current", "lifecycle.lock"] {
        fs::remove_file(fixture.path(name)).unwrap();
    }
    fs::write(
        fixture.path("spike.uci"),
        "1\n# mock-saved-after-interruption\n",
    )
    .unwrap();
    let abandoned = fixture.path("state/.spike-apply-stage-mock");
    fs::create_dir(&abandoned).unwrap();

    let recovery = submit(&fixture, "config-recover", None);
    let status = fixture.terminal(&recovery);
    assert_eq!(status["result"], "succeeded", "{status}");
    assert_eq!(status["action_taken"], "recover");
    assert_eq!(fixture.reply(&["status", &id], 0)["phase"], "rolled_back");
    assert!(!fixture.path("running").exists());
    assert_eq!(
        fs::read(fixture.path("spike.uci")).unwrap(),
        b"1\n# mock-saved-after-interruption\n"
    );
    assert!(!fixture.path("state/configuration-recovery").exists());
    assert!(!abandoned.exists());
}

#[test]
fn configuration_recovery_rejects_invalid_evidence_without_mutation() {
    let fixture = transaction_fixture();
    let baseline = submit(&fixture, "apply", None);
    assert_eq!(fixture.terminal(&baseline)["result"], "succeeded");
    let init = fixture.path("bin/mock-init");
    let script = fs::read_to_string(&init).unwrap();
    let original_start = "start|restart) : > \"$MOCK_ROOT/running\" ;;";
    assert!(script.contains(original_start));
    fs::write(
        &init,
        script.replace(
            original_start,
            r#"
            start)
                : > "$MOCK_ROOT/running"
                kill -KILL "$(cat "$SPIKE_RUN/lock/pid")" ;;
            restart) : > "$MOCK_ROOT/running" ;;
            "#,
        ),
    )
    .unwrap();
    let interrupted = submit(&fixture, "start", None);
    fixture.wait(&interrupted, |state| state["phase"] == "interrupted");
    let journal = fixture.path("state/configuration-recovery");
    assert!(journal.join("runtime-intent").is_file());
    let service_actions = bytes(&fixture, "init.log");
    let effective = bytes(&fixture, "etc/effective.conf");
    let saved = bytes(&fixture, "spike.uci");
    let snapshot = fixture.path("state/active.snapshot");
    let original_snapshot = fs::read(&snapshot).unwrap();
    let assert_unchanged = || {
        assert_eq!(bytes(&fixture, "init.log"), service_actions);
        assert_eq!(bytes(&fixture, "etc/effective.conf"), effective);
        assert_eq!(bytes(&fixture, "spike.uci"), saved);
        assert!(fixture.path("running").is_file());
        assert!(journal.is_dir());
    };

    let operations_before = fs::read_dir(fixture.path("operations")).unwrap().count();
    for action in ["apply", "start", "stop", "restart", "profile-delete"] {
        assert_eq!(
            fixture.reply(&["submit", action, "mock.conf"], 4)["recovery_required"],
            true
        );
    }
    assert_eq!(
        fs::read_dir(fixture.path("operations")).unwrap().count(),
        operations_before
    );
    let core_conflict = fixture.path("state/core/recovery");
    fs::create_dir_all(&core_conflict).unwrap();
    for action in [
        "apply",
        "reload",
        "restart",
        "config-recover",
        "capture-recover",
        "profile-recover",
    ] {
        let rejection = fixture.reply(&["submit", action], 4);
        assert_eq!(rejection["recovery_required"], true);
        assert!(
            rejection["error"]
                .as_str()
                .unwrap()
                .contains("core-rollback")
        );
    }
    assert_eq!(
        fs::read_dir(fixture.path("operations")).unwrap().count(),
        operations_before
    );
    assert_unchanged();
    fs::remove_dir(core_conflict).unwrap();

    let settled = journal.join("settled.json");
    let fifo = fixture.path("mock-completion-pipe");
    let raw = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: raw points into the test's private temporary directory.
    assert_eq!(unsafe { libc::mkfifo(raw.as_ptr(), 0o600) }, 0);
    for kind in ["fifo", "symlink", "directory"] {
        match kind {
            "fifo" => fs::rename(&fifo, &settled).unwrap(),
            "symlink" => std::os::unix::fs::symlink(&fifo, &settled).unwrap(),
            _ => fs::create_dir(&settled).unwrap(),
        }
        let mut status = fixture
            .prepare_command(&["status", &interrupted])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while status.try_wait().unwrap().is_none() {
            if std::time::Instant::now() >= deadline {
                status.kill().unwrap();
                status.wait().unwrap();
                panic!("status blocked on {kind} completion evidence");
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let output = status.wait_with_output().unwrap();
        assert!(output.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap()["phase"],
            "interrupted"
        );
        assert_unchanged();
        match kind {
            "fifo" => fs::rename(&settled, &fifo).unwrap(),
            "symlink" => fs::remove_file(&settled).unwrap(),
            _ => fs::remove_dir(&settled).unwrap(),
        }
    }

    for (field, invalid) in [
        ("baseline/active.uci", "mock-corrupt"),
        ("action", "core-install"),
        ("started-at", "1:2"),
        ("operation-id", "../mock-outside"),
        ("profile-root", "/mock-invalid"),
        ("mutation-intent", "100-2"),
        ("version", "99"),
    ] {
        let path = journal.join(field);
        let original = fs::read(&path).unwrap();
        fs::write(&path, invalid).unwrap();
        let recovery = submit(&fixture, "config-recover", None);
        assert_eq!(
            fixture.terminal(&recovery)["phase"],
            "recovery_failed",
            "{field}"
        );
        assert_unchanged();
        fs::write(&path, original).unwrap();
    }

    let mut replaced_snapshot = original_snapshot.clone();
    replaced_snapshot.extend_from_slice(b"mock-new-generation");
    fs::write(&snapshot, &replaced_snapshot).unwrap();
    let recovery = submit(&fixture, "config-recover", None);
    let status = fixture.terminal(&recovery);
    assert_eq!(status["phase"], "recovery_failed", "{status}");
    assert_eq!(fs::read(&snapshot).unwrap(), replaced_snapshot);
    assert_unchanged();
    fs::write(&snapshot, original_snapshot).unwrap();

    let conflict = fixture.path("state/profile-recovery");
    fs::create_dir(&conflict).unwrap();
    let recovery = submit(&fixture, "config-recover", None);
    assert_eq!(fixture.terminal(&recovery)["phase"], "recovery_failed");
    assert_unchanged();
    fs::remove_dir(&conflict).unwrap();
    let intent = journal.join("mutation-intent");
    let original_intent = fs::read(&intent).unwrap();
    fs::remove_file(&intent).unwrap();
    std::os::unix::fs::symlink(journal.join("operation-id"), &intent).unwrap();
    let recovery = submit(&fixture, "config-recover", None);
    assert_eq!(fixture.terminal(&recovery)["phase"], "recovery_failed");
    assert_unchanged();
    fs::remove_file(&intent).unwrap();
    fs::write(intent, original_intent).unwrap();
    let recovery = submit(&fixture, "config-recover", None);
    assert_eq!(fixture.terminal(&recovery)["result"], "succeeded");
    assert!(!fixture.path("running").exists());
    assert!(!journal.exists());
}

#[test]
fn profile_recovery_reads_the_legacy_journal_and_keeps_the_source_outcome() {
    let fixture = transaction_fixture();
    let state = fixture.record("100-1", "running");
    let old = state_with(
        &state,
        json!({"action":"profile-write","action_taken":"none"}),
    );
    fs::write(&state, old.to_string()).unwrap();
    let target = fixture.path("etc/profiles/mock.conf");
    fs::write(&target, "# mock-replacement\n").unwrap();
    let recovery = fixture.path("state/profile-recovery");
    fs::create_dir_all(&recovery).unwrap();
    for (key, value) in [
        ("operation-id", "100-1"),
        ("profile-name", "mock.conf"),
        (
            "profile-root",
            fixture.path("etc/profiles").to_str().unwrap(),
        ),
        ("had-profile", "1"),
        ("runtime", "0"),
        ("was-running", "0"),
        ("mutation-intent", "100-1"),
        ("previous.conf", "# mock-previous\n"),
    ] {
        fs::write(recovery.join(key), value).unwrap();
    }

    fs::write(fixture.path("state/active.snapshot"), "mock-corrupt").unwrap();
    for (field, invalid) in [
        ("profile-name", "../mock-outside.conf"),
        ("mutation-intent", "symlink"),
        ("committed", "100-2"),
        ("restored", "mock-invalid"),
        ("restored", "directory"),
    ] {
        let path = recovery.join(field);
        let before = fs::read(&path).ok();
        if before.is_some() {
            fs::remove_file(&path).unwrap();
        }
        match invalid {
            "symlink" => std::os::unix::fs::symlink(recovery.join("mock-absent"), &path).unwrap(),
            "directory" => fs::create_dir(&path).unwrap(),
            _ => fs::write(&path, invalid).unwrap(),
        }
        let id = submit(&fixture, "profile-recover", None);
        assert_eq!(
            fixture.terminal(&id)["result"],
            "failed",
            "{field}/{invalid}"
        );
        assert_eq!(fs::read(&target).unwrap(), b"# mock-replacement\n");
        assert_eq!(
            fs::read(recovery.join("previous.conf")).unwrap(),
            b"# mock-previous\n"
        );
        assert!(!fixture.path("init.log").exists());
        if invalid == "directory" {
            fs::remove_dir(&path).unwrap();
        } else {
            fs::remove_file(&path).unwrap();
        }
        if let Some(before) = before {
            fs::write(path, before).unwrap();
        }
    }
    let intent = recovery.join("mutation-intent");
    fs::remove_file(&intent).unwrap();
    fs::write(recovery.join("committed"), "100-1").unwrap();
    let id = submit(&fixture, "profile-recover", None);
    assert_eq!(fixture.terminal(&id)["result"], "failed");
    assert_eq!(fs::read(&target).unwrap(), b"# mock-replacement\n");
    fs::remove_file(recovery.join("committed")).unwrap();
    fs::write(intent, "100-1").unwrap();

    let id = submit(&fixture, "profile-recover", None);
    let status = fixture.terminal(&id);
    assert_eq!(status["result"], "succeeded", "{status}");
    assert_eq!(status["action_taken"], "recover");
    assert_eq!(
        fixture.reply(&["status", "100-1"], 0)["phase"],
        "rolled_back"
    );
    assert_eq!(fs::read(target).unwrap(), b"# mock-previous\n");
    assert!(!recovery.exists());
    let receipt = state.with_file_name("profile-outcome.json");
    assert_eq!(receipt.metadata().unwrap().mode() & 0o777, 0o600);
    let original: Value = serde_json::from_slice(&fs::read(&receipt).unwrap()).unwrap();
    for (field, invalid) in [
        ("operation_id", "100-2"),
        ("action", "profile-delete"),
        ("result", "running"),
    ] {
        let mut corrupted = original.clone();
        corrupted[field] = json!(invalid);
        fs::write(&receipt, corrupted.to_string()).unwrap();
        assert_eq!(
            fixture.reply(&["status", "100-1"], 0)["phase"],
            "interrupted"
        );
    }
    fs::write(&receipt, original.to_string()).unwrap();
    assert_eq!(
        fixture.reply(&["status", "100-1"], 0)["phase"],
        "rolled_back"
    );
}

#[test]
fn active_profile_write_rolls_back_the_profile_without_overwriting_saved_uci() {
    let fixture = transaction_fixture();
    let id = submit(&fixture, "start", None);
    assert_eq!(fixture.terminal(&id)["result"], "succeeded");
    let profile = fixture.path("etc/profiles/example.conf");
    let applied = fs::read(&profile).unwrap();
    let snapshot = fs::read(fixture.path("state/active.snapshot")).unwrap();
    let saved = b"1\n# mock-new-saved\n";
    fs::write(fixture.path("spike.uci"), saved).unwrap();
    fs::write(fixture.path("fail-sync"), "").unwrap();

    let id = submit(&fixture, "profile-write", Some("example.conf"));
    fixture.wait(&id, |state| state["phase"] == "awaiting_input");
    let dir = fixture.path(&format!("operations/{id}"));
    fs::write(
        dir.join("input.conf"),
        "[Rule]\nDOMAIN,example.test,DIRECT\nFINAL,DIRECT\n",
    )
    .unwrap();
    fs::write(dir.join("input.ready"), "").unwrap();

    let status = fixture.terminal(&id);
    assert_eq!(status["phase"], "rolled_back", "{status}");
    assert_eq!(fs::read(&profile).unwrap(), applied);
    assert_eq!(
        fs::read(fixture.path("etc/effective.conf")).unwrap(),
        applied
    );
    assert_eq!(
        fs::read(fixture.path("state/active.snapshot")).unwrap(),
        snapshot
    );
    assert_eq!(fs::read(fixture.path("spike.uci")).unwrap(), saved);
    assert!(!fixture.path("state/profile-recovery").exists());
}

#[test]
fn v1_configuration_recovery_restores_saved_uci_from_the_legacy_baseline() {
    use sha2::{Digest, Sha256};

    let fixture = transaction_fixture();
    let journal = fixture.path("state/configuration-recovery");
    let baseline = journal.join("baseline");
    fs::create_dir_all(&baseline).unwrap();
    let saved = b"0\n# mock-original-saved\n";
    fs::write(baseline.join("active.uci"), saved).unwrap();
    let hash = hex::encode(Sha256::digest(saved));
    let baseline_hash = hex::encode(Sha256::digest(format!("{hash}  active.uci\n")));
    let empty_hash = hex::encode(Sha256::digest(b"\n"));
    for (field, value) in [
        ("operation-id", "100-1".into()),
        ("action", "apply".into()),
        ("started-at", "1".into()),
        ("was-running", "0".into()),
        ("profile-root", fixture.path("etc").display().to_string()),
        (
            "config-path",
            fixture.path("spike.uci").display().to_string(),
        ),
        ("active-identity", format!("legacy:{empty_hash}")),
        ("baseline-identity", baseline_hash),
        ("mutation-intent", "100-1".into()),
    ] {
        fs::write(journal.join(field), value).unwrap();
    }

    let id = submit(&fixture, "config-recover", None);
    let status = fixture.terminal(&id);
    assert_eq!(status["result"], "succeeded", "{status}");
    assert_eq!(fs::read(fixture.path("spike.uci")).unwrap(), saved);
    assert_eq!(
        fixture.reply(&["status", "100-1"], 0)["phase"],
        "rolled_back"
    );
    assert!(!journal.exists());
}

#[test]
fn client_policy_collection_keeps_versions_while_readers_hold_the_store() {
    use sha2::{Digest, Sha256};

    let fixture = Fixture::new();
    fixture.script(
        "mock-binary",
        r#"printf '%s\n' '{"ok":true,"features":{"client_policy_read_lease":1}}'"#,
    );
    assert_eq!(fixture.command(&["client-policy-version"]).stdout, b"1\n");
    let root = fixture.path("etc");
    let module = fixture.path("mock.sgmodule");
    fs::create_dir(&root).unwrap();
    fs::write(&module, "# mock-unused\n").unwrap();
    let published = fixture.command(&[
        "client-policy-publish",
        module.to_str().unwrap(),
        root.to_str().unwrap(),
        "1",
    ]);
    assert!(published.status.success(), "{published:?}");
    let old_digest = String::from_utf8(published.stdout).unwrap();
    let store = root.join(".spike-client-policies-v1");
    let old = store.join(format!("{}.sgmodule", old_digest.trim()));
    let readers = File::open(store.join("readers.lock")).unwrap();
    // SAFETY: readers owns this open file description through the assertions.
    assert_eq!(
        unsafe { libc::flock(readers.as_raw_fd(), libc::LOCK_SH) },
        0
    );

    let digest = hex::encode(Sha256::digest(b"# mock-current\n"));
    let profile = fixture.path("mock.conf");
    fs::write(&module, "# mock-current\n").unwrap();
    fs::write(&profile, format!("# spike-client-policy-store-version: 1\n# spike-client-policy-sha256: {digest}\n[Module]\nSpike-LAN-Client-Policies-{digest} = .spike-client-policies-v1/{digest}.sgmodule\n")).unwrap();
    let activate = [
        "client-policy-activate",
        profile.to_str().unwrap(),
        module.to_str().unwrap(),
    ];
    assert!(fixture.command(&activate).status.success());
    assert!(old.exists());

    // A concurrent fork can retain the open file description until exec,
    // even though the original descriptor is close-on-exec.
    let inherited = readers.try_clone().unwrap();
    drop(readers);
    assert!(fixture.command(&activate).status.success());
    assert!(old.exists());

    // SAFETY: inherited still owns the fixture's shared lock description.
    assert_eq!(
        unsafe { libc::flock(inherited.as_raw_fd(), libc::LOCK_UN) },
        0
    );
    assert!(fixture.command(&activate).status.success());
    assert!(!old.exists());
    assert!(store.join(format!("{digest}.sgmodule")).exists());
}

fn write_legacy_engine(fixture: &Fixture) {
    fixture.script("mock-binary", r#"
        case "${1:-}" in
            --version) printf '%s\n' 'spike 9.8.6 (mock-old)' ;;
            api-info) printf '%s\n' '{"features":{"local_client_config":1,"runtime_precondition":1}}' ;;
            *) exit 2 ;;
        esac
    "#);
}

fn make_core_release(fixture: &Fixture, trusted: bool) {
    make_core_release_with_control(
        fixture,
        trusted,
        r#"{"features":{"local_client_config":1,"runtime_precondition":1}}"#,
    );
}

fn make_core_release_with_control(fixture: &Fixture, trusted: bool, features: &str) {
    use sha2::{Digest, Sha256};

    let target = format!("{}-unknown-linux-musl", std::env::consts::ARCH);
    let package = format!("spike-v9.8.7-{target}");
    let filename = format!("{package}.tar.gz");
    let release = fixture.path("mock-release");
    fs::create_dir_all(&release).unwrap();
    let payload = format!(
        r#"#!/bin/sh
case "${{1:-}}" in
    --version) printf '%s\n' 'spike 9.8.7 (mock-new)' ;;
    api-info) printf '%s\n' '{features}' ;;
    *) exit 2 ;;
esac
"#
    );
    let compressed = flate2::write::GzEncoder::new(
        File::create(release.join("archive")).unwrap(),
        flate2::Compression::fast(),
    );
    let mut tar = tar::Builder::new(compressed);
    for (path, bytes) in [
        (format!("{package}/spike"), payload.as_bytes()),
        (
            format!("{package}/spike-apply"),
            b"mock-ignore-coordinator".as_slice(),
        ),
    ] {
        let mut header = tar::Header::new_ustar();
        header.set_mode(0o755);
        header.set_size(bytes.len() as u64);
        header.set_cksum();
        tar.append_data(&mut header, path, bytes).unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap();
    let digest = hex::encode(Sha256::digest(fs::read(release.join("archive")).unwrap()));
    fs::write(
        release.join("manifest"),
        json!({
            "version":"9.8.7","tag":"v9.8.7","artifacts":[{
                "target":target,"filename":filename,
                "sha256":if trusted { digest } else { "0".repeat(64) }
            }]
        })
        .to_string(),
    )
    .unwrap();
    fs::write(release.join("filename"), filename).unwrap();
    fixture.script("curl", r#"
        while [ "$1" != --output ]; do shift; done
        shift
        output="$1"
        url="$2"
        case "$url" in
            */tags/v9.8.7)
                base="${url%/tags/*}/assets"
                archive=$(cat "$MOCK_ROOT/mock-release/filename")
                printf '{"tag_name":"v9.8.7","assets":[{"name":"RELEASE-MANIFEST.json","url":"%s/1"},{"name":"%s","url":"%s/2"}]}\n' "$base" "$archive" "$base" > "$output" ;;
            */assets/1) cp "$MOCK_ROOT/mock-release/manifest" "$output" ;;
            */assets/2) cp "$MOCK_ROOT/mock-release/archive" "$output" ;;
            *) exit 1 ;;
        esac
    "#);
}

fn bytes(fixture: &Fixture, name: &str) -> Vec<u8> {
    fs::read(fixture.path(name)).unwrap()
}

#[test]
fn core_install_and_rollback_swap_only_the_engine_and_preserve_a_stopped_service() {
    let fixture = transaction_fixture();
    write_legacy_engine(&fixture);
    make_core_release(&fixture, true);
    let old = bytes(&fixture, "bin/mock-binary");
    let coordinator = fs::read(env!("CARGO_BIN_EXE_spike-apply")).unwrap();
    let install = submit(&fixture, "core-install", Some("9.8.7"));
    let state = fixture.terminal(&install);
    assert_eq!(state["result"], "succeeded", "{state}");
    assert_eq!(state["action_taken"], "none");
    let installed = bytes(&fixture, "bin/mock-binary");
    assert_ne!(old, installed);
    assert_eq!(bytes(&fixture, "state/core/spike.rollback"), old);
    assert_eq!(
        fixture
            .path("state/core/spike.rollback")
            .metadata()
            .unwrap()
            .mode()
            & 0o777,
        0o700
    );
    let rollback = submit(&fixture, "core-rollback", None);
    let state = fixture.terminal(&rollback);
    assert_eq!(state["result"], "succeeded", "{state}");
    assert_eq!(state["action_taken"], "none");
    assert_eq!(bytes(&fixture, "bin/mock-binary"), old);
    assert_eq!(bytes(&fixture, "state/core/spike.rollback"), installed);
    assert!(!fixture.path("running").exists());
    assert!(!fixture.path("state/core/recovery").exists());
    assert!(fixture.path("lifecycle.lock").is_file());
    assert_eq!(
        fs::read(env!("CARGO_BIN_EXE_spike-apply")).unwrap(),
        coordinator
    );
    assert_eq!(
        Command::new(fixture.path("bin/mock-binary"))
            .arg("apply")
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
}

#[test]
fn first_core_install_prepares_one_candidate_and_does_not_start_service() {
    let fixture = transaction_fixture();
    make_core_release(&fixture, true);
    fixture.script("sync", "exit 0\n");
    let original = b"0\n# mock-original\n";
    fs::write(fixture.path("spike.uci"), original).unwrap();
    fs::write(fixture.path("mock-original"), original).unwrap();
    fixture.script(
        "mock-init",
        r#"
        printf '%s\n' "$1" >> "$MOCK_ROOT/init.log"
        [ "$1" = render_candidate ]
        cmp "$SPIKE_CANDIDATE_UCI" "$MOCK_ROOT/mock-original"
        printf '# mock-candidate\n' > "$2"
        printf '1\n# mock-newer\n' > "$SPIKE_CONFIG"
        "#,
    );
    fixture.script(
        "mock-ctl",
        r#"
        [ "$2" = -f ]
        [ "$(cat "$3")" = '# mock-candidate' ]
        printf '%s\n' "$1" >> "$MOCK_ROOT/core-preflight"
        printf '%s\n' '{"ok":true}'
        "#,
    );
    let install = submit(&fixture, "core-install", Some("9.8.7"));
    let result = fixture.terminal(&install);
    assert_eq!(result["result"], "succeeded", "{result}");
    assert_eq!(result["action_taken"], "none");
    assert_eq!(bytes(&fixture, "init.log"), b"render_candidate\n");
    assert_eq!(bytes(&fixture, "core-preflight"), b"check\ndoctor\n");
    assert_eq!(bytes(&fixture, "spike.uci"), b"1\n# mock-newer\n");
    assert!(fixture.path("bin/mock-binary").is_file());
    assert!(!fixture.path("state/core/spike.rollback").exists());
    assert!(!fixture.path("running").exists());
}

#[test]
fn core_upgrade_preflights_the_applied_profile_without_consuming_saved_changes() {
    let fixture = transaction_fixture();
    write_legacy_engine(&fixture);
    make_core_release(&fixture, true);
    fixture.script("sync", "exit 0\n");
    fs::write(fixture.path("spike.uci"), "1\n# mock-strict\n").unwrap();
    let start = submit(&fixture, "apply", None);
    assert_eq!(fixture.terminal(&start)["result"], "succeeded");
    let applied = bytes(&fixture, "etc/effective.conf");
    fs::write(fixture.path("expected-profile"), &applied).unwrap();
    let saved = b"0\n# mock-unapplied\n";
    fs::write(fixture.path("spike.uci"), saved).unwrap();
    fs::write(
        fixture.path("etc/profiles/example.conf"),
        "[Rule]\nFINAL,REJECT\n",
    )
    .unwrap();
    fixture.script(
        "uci",
        r#"
        [ "$2" = get ]
        case "$3" in
            /dev/fd/*.main.compat_strict|/proc/self/fd/*.main.compat_strict)
                grep -q '^# mock-strict$' "${3%.main.compat_strict}"
                echo 1 ;;
            *) exit 1 ;;
        esac
        "#,
    );
    fixture.script(
        "mock-ctl",
        r#"
        [ "$2" = -f ] && [ "$3" = "$SPIKE_ETC/effective.conf" ]
        cmp "$3" "$MOCK_ROOT/expected-profile"
        if [ "$1" = check ]; then
            [ "$4 $5 $6" = '--compat-strict --compat-partial warn' ]
        fi
        printf '%s\n' "$1" >> "$MOCK_ROOT/core-preflight"
        printf '%s\n' '{"ok":true}'
        "#,
    );
    let install = submit(&fixture, "core-install", Some("9.8.7"));
    let result = fixture.terminal(&install);
    assert_eq!(result["result"], "succeeded", "{result}");
    assert_eq!(bytes(&fixture, "core-preflight"), b"check\ndoctor\n");
    assert_eq!(bytes(&fixture, "spike.uci"), saved);
    assert_eq!(bytes(&fixture, "etc/effective.conf"), applied);
    assert!(fixture.path("running").is_file());
}

#[test]
fn core_upgrade_rejects_applied_profile_drift_before_preflight() {
    for mutation in ["different", "missing", "symlink"] {
        let fixture = transaction_fixture();
        write_legacy_engine(&fixture);
        make_core_release(&fixture, true);
        let start = submit(&fixture, "start", None);
        assert_eq!(fixture.terminal(&start)["result"], "succeeded");
        let initial_actions = bytes(&fixture, "init.log");
        let previous_engine = bytes(&fixture, "bin/mock-binary");
        let effective = fixture.path("etc/effective.conf");
        match mutation {
            "different" => fs::write(&effective, "mock-drift").unwrap(),
            "missing" => fs::remove_file(&effective).unwrap(),
            _ => {
                let external = fixture.path("mock-alternate.conf");
                fs::rename(&effective, &external).unwrap();
                std::os::unix::fs::symlink(external, &effective).unwrap();
            }
        }
        fixture.script(
            "mock-ctl",
            "touch \"$MOCK_ROOT/unexpected-check\"\nexit 1\n",
        );
        let install = submit(&fixture, "core-install", Some("9.8.7"));
        let result = fixture.terminal(&install);
        assert_eq!(result["result"], "failed");
        assert_eq!(result["action_taken"], "none");
        assert!(
            result["message"]
                .as_str()
                .unwrap()
                .contains("does not match the applied snapshot")
        );
        assert!(!fixture.path("unexpected-check").exists());
        assert!(!fixture.path("state/core/recovery").exists());
        assert_eq!(bytes(&fixture, "init.log"), initial_actions);
        assert_eq!(bytes(&fixture, "bin/mock-binary"), previous_engine);
    }
}

#[test]
fn running_core_upgrade_requires_applied_uci_and_effective_profile() {
    for member in [None, Some("active.uci"), Some("active.effective.conf")] {
        let fixture = transaction_fixture();
        write_legacy_engine(&fixture);
        make_core_release(&fixture, true);
        fs::write(fixture.path("running"), "").unwrap();
        fs::create_dir(fixture.path("state")).unwrap();
        if let Some(member) = member {
            fs::write(fixture.path(&format!("state/{member}")), "mock-incomplete").unwrap();
        }
        fixture.script(
            "mock-ctl",
            "touch \"$MOCK_ROOT/unexpected-check\"\nexit 1\n",
        );
        let install = submit(&fixture, "core-install", Some("9.8.7"));
        let result = fixture.terminal(&install);
        assert_eq!(result["result"], "failed");
        assert_eq!(result["action_taken"], "none");
        assert!(
            result["message"]
                .as_str()
                .unwrap()
                .contains("no complete applied snapshot")
        );
        assert!(!fixture.path("init.log").exists());
        assert!(!fixture.path("unexpected-check").exists());
        assert!(!fixture.path("state/core/recovery").exists());
    }
}

#[test]
fn bad_core_release_digest_does_not_stop_or_replace_the_engine() {
    let fixture = transaction_fixture();
    write_legacy_engine(&fixture);
    make_core_release(&fixture, false);
    let previous = bytes(&fixture, "bin/mock-binary");
    let start = submit(&fixture, "start", None);
    assert_eq!(fixture.terminal(&start)["result"], "succeeded");
    let before = bytes(&fixture, "init.log");
    let install = submit(&fixture, "core-install", Some("9.8.7"));
    let state = fixture.terminal(&install);
    assert_eq!(
        state["message"],
        "Core download or release verification failed"
    );
    assert_eq!(state["action_taken"], "none");
    assert_eq!(bytes(&fixture, "bin/mock-binary"), previous);
    assert_eq!(bytes(&fixture, "init.log"), before);
    assert!(!fixture.path("state/core/recovery").exists());
    assert!(!fixture.path(&format!("operations/{install}/core")).exists());
}

fn stage_legacy_core_journal(fixture: &Fixture, fields: &[(&str, &str)]) -> PathBuf {
    let dir = fixture.path("state/core/recovery");
    fs::create_dir_all(&dir).unwrap();
    for (name, value) in fields {
        fs::write(dir.join(name), value).unwrap();
    }
    dir
}

#[test]
fn core_recovery_retries_terminal_publication_without_replaying_restore() {
    let fixture = transaction_fixture();
    write_legacy_engine(&fixture);
    let previous = bytes(&fixture, "bin/mock-binary");
    let dir = stage_legacy_core_journal(
        &fixture,
        &[
            ("operation-id", "100-1"),
            ("worker-pid", "42"),
            ("had-binary", "1"),
            ("was-running", "0"),
            ("mutation-intent", "100-1"),
        ],
    );
    fs::write(dir.join("previous"), &previous).unwrap();
    fs::write(fixture.path("bin/mock-binary"), "mock-uncommitted").unwrap();
    let state = fixture.record("100-1", "running");
    let correctly_recorded = state_with(
        &state,
        json!({"action":"core-install","action_taken":"restart"}),
    );
    fs::write(&state, b"mock-bad-status").unwrap();
    fs::write(fixture.path("state/active.snapshot"), "mock-bad-snapshot").unwrap();

    let first = submit(&fixture, "core-rollback", None);
    assert_eq!(fixture.terminal(&first)["result"], "failed");
    assert_eq!(bytes(&fixture, "bin/mock-binary"), previous);
    assert!(dir.join("restored").exists());
    let service_actions = bytes(&fixture, "init.log");

    fs::write(state, correctly_recorded.to_string()).unwrap();
    let second = submit(&fixture, "core-rollback", None);
    assert_eq!(fixture.terminal(&second)["result"], "succeeded");
    assert_eq!(
        fixture.reply(&["status", "100-1"], 0)["phase"],
        "rolled_back"
    );
    assert_eq!(bytes(&fixture, "init.log"), service_actions);
    assert!(!dir.exists());
    assert_eq!(
        bytes(&fixture, "state/active.snapshot"),
        b"mock-bad-snapshot"
    );
}

#[test]
fn killed_core_install_can_restore_the_old_engine_after_boot() {
    let fixture = transaction_fixture();
    write_legacy_engine(&fixture);
    make_core_release(&fixture, true);
    let old = bytes(&fixture, "bin/mock-binary");
    let old_inode = fixture.path("bin/mock-binary").metadata().unwrap().ino();
    let initial = submit(&fixture, "start", None);
    assert_eq!(fixture.terminal(&initial)["result"], "succeeded");
    let init = fixture.path("bin/mock-init");
    let text = fs::read_to_string(&init).unwrap();
    let old_arm = "start|restart) : > \"$MOCK_ROOT/running\" ;;";
    let guarded = r#"
        start|restart)
            : > "$MOCK_ROOT/running"
            if [ "$("$MOCK_ROOT/bin/mock-binary" --version)" = "spike 9.8.7 (mock-new)" ]; then
                : > "$MOCK_ROOT/core-entered"
                read -r _ < "$MOCK_ROOT/release-core"
            fi ;;
    "#;
    assert!(text.contains(old_arm));
    fs::write(&init, text.replace(old_arm, guarded)).unwrap();

    let fifo = fixture.path("release-core");
    let raw = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: the path points into the fixture's private root.
    assert_eq!(unsafe { libc::mkfifo(raw.as_ptr(), 0o600) }, 0);
    let install = submit(&fixture, "core-install", Some("9.8.7"));
    fixture.wait(&install, |value| {
        value["phase"] == "restarting" && fixture.path("core-entered").is_file()
    });
    let pid = fs::read_to_string(fixture.path("lock/pid"))
        .unwrap()
        .trim()
        .parse::<libc::pid_t>()
        .unwrap();
    // SAFETY: the fixture's live owner identifies the dedicated child worker.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
    assert_eq!(
        fixture.reply(&["submit", "core-rollback"], 3)["operation_id"],
        install
    );
    let record = format!("operations/{install}/state.json");
    let before = bytes(&fixture, &record);
    fs::write(&fifo, "release\n").unwrap();
    let interrupted = fixture.wait(&install, |value| value["phase"] == "interrupted");
    assert_eq!(fixture.reply(&["history"], 0)["operations"][0], interrupted);
    assert_eq!(bytes(&fixture, &record), before);
    assert!(fixture.path("lock").is_dir());
    assert_ne!(bytes(&fixture, "bin/mock-binary"), old);
    assert_eq!(bytes(&fixture, "state/core/recovery/previous"), old);
    assert_eq!(
        fixture
            .path("state/core/recovery/previous")
            .metadata()
            .unwrap()
            .ino(),
        old_inode
    );

    for name in ["operations", "lock"] {
        fs::remove_dir_all(fixture.path(name)).unwrap();
    }
    for name in ["lifecycle.lock", "current", "running"] {
        fs::remove_file(fixture.path(name)).unwrap();
    }
    fs::write(fixture.path("boot-recovery"), "").unwrap();
    let recovery = submit(&fixture, "core-rollback", None);
    let state = fixture.terminal(&recovery);
    assert_eq!(state["result"], "succeeded", "{state}");
    assert_eq!(bytes(&fixture, "bin/mock-binary"), old);
    assert!(fixture.path("running").is_file());
    assert!(!fixture.path("state/core/recovery").exists());
}

#[test]
fn core_recovery_validates_preimages_and_restores_an_uncommitted_rollback_slot() {
    use sha2::{Digest, Sha256};
    let fixture = transaction_fixture();
    write_legacy_engine(&fixture);
    let previous = bytes(&fixture, "bin/mock-binary");
    let old_slot = b"mock-previous-rollback";
    let digest = hex::encode(Sha256::digest(&previous));
    let rollback_digest = hex::encode(Sha256::digest(old_slot));
    let dir = stage_legacy_core_journal(
        &fixture,
        &[
            ("operation-id", "100-1"),
            ("worker-pid", "42"),
            ("had-binary", "1"),
            ("was-running", "0"),
            ("mutation-intent", "100-1"),
            ("rollback-intent", "100-1"),
            ("had-rollback", "1"),
            ("previous-sha256", &digest),
            ("rollback-previous-sha256", &rollback_digest),
        ],
    );
    fs::write(dir.join("previous"), "mock-damaged").unwrap();
    fs::write(dir.join("rollback-previous"), old_slot).unwrap();
    fs::write(fixture.path("state/core/spike.rollback"), &previous).unwrap();
    fs::write(fixture.path("bin/mock-binary"), "mock-uncommitted").unwrap();
    let first = submit(&fixture, "core-rollback", None);
    assert_eq!(fixture.terminal(&first)["phase"], "rollback_failed");
    assert!(!fixture.path("init.log").exists());
    assert_eq!(bytes(&fixture, "bin/mock-binary"), b"mock-uncommitted");
    assert!(dir.exists());

    fs::write(dir.join("previous"), &previous).unwrap();
    let retry = submit(&fixture, "core-rollback", None);
    assert_eq!(fixture.terminal(&retry)["result"], "succeeded");
    assert_eq!(bytes(&fixture, "bin/mock-binary"), previous);
    assert_eq!(bytes(&fixture, "state/core/spike.rollback"), old_slot);
    assert!(!dir.exists());
}

#[test]
fn core_recovery_rejects_invalid_journals_before_touching_the_service() {
    for (field, invalid) in [
        ("previous", None),
        ("previous", Some("symlink")),
        ("was-running", Some("invalid")),
        ("worker-pid", Some("invalid")),
        ("mutation-intent", Some("100-2")),
        ("committed", Some("100-2")),
    ]
    .into_iter()
    .chain(
        ["mutation-intent", "committed", "restored"]
            .into_iter()
            .flat_map(|field| {
                ["", "not-an-operation", "symlink", "directory"]
                    .into_iter()
                    .map(move |invalid| (field, Some(invalid)))
            }),
    ) {
        let fixture = transaction_fixture();
        write_legacy_engine(&fixture);
        let dir = stage_legacy_core_journal(
            &fixture,
            &[
                ("operation-id", "100-1"),
                ("worker-pid", "42"),
                ("had-binary", "1"),
                ("was-running", "1"),
                ("mutation-intent", "100-1"),
                ("previous", "mock-previous"),
            ],
        );
        let path = dir.join(field);
        if path.exists() {
            fs::remove_file(&path).unwrap();
        }
        match invalid {
            None => {}
            Some("directory") => fs::create_dir(&path).unwrap(),
            Some("symlink") => {
                let foreign = fixture.path("mock-foreign");
                fs::write(&foreign, "100-1").unwrap();
                std::os::unix::fs::symlink(foreign, &path).unwrap();
            }
            Some(contents) => fs::write(&path, contents).unwrap(),
        }
        let engine = bytes(&fixture, "bin/mock-binary");
        let recovery = submit(&fixture, "core-rollback", None);
        let result = fixture.terminal(&recovery);
        assert_eq!(result["phase"], "rollback_failed", "{field}: {invalid:?}");
        assert_eq!(bytes(&fixture, "bin/mock-binary"), engine);
        assert!(!fixture.path("init.log").exists());
        assert!(dir.is_dir());
    }
}

#[test]
fn core_recovery_cleans_owned_staging_and_removes_uncommitted_first_install() {
    for marker in ["prepared", "committed", "mutation-intent"] {
        let fixture = transaction_fixture();
        write_legacy_engine(&fixture);
        let journal = stage_legacy_core_journal(
            &fixture,
            &[
                ("operation-id", "100-1"),
                ("worker-pid", "42"),
                ("had-binary", "0"),
                ("was-running", "0"),
            ],
        );
        if marker != "prepared" {
            fs::write(journal.join("mutation-intent"), "100-1").unwrap();
        }
        if marker == "committed" {
            fs::write(journal.join("committed"), "100-1").unwrap();
        }
        let owned = [
            "bin/mock-binary.new.42",
            "bin/mock-binary.restore.42",
            "state/core/spike.rollback.tmp.42",
        ];
        let unrelated = "bin/mock-binary.new.43";
        for staged in owned.into_iter().chain([unrelated]) {
            fs::write(fixture.path(staged), "mock-stage").unwrap();
        }
        let engine = bytes(&fixture, "bin/mock-binary");
        let recovery = submit(&fixture, "core-rollback", None);
        assert_eq!(fixture.terminal(&recovery)["result"], "succeeded");
        if marker == "mutation-intent" {
            assert!(!fixture.path("bin/mock-binary").exists());
        } else {
            assert_eq!(bytes(&fixture, "bin/mock-binary"), engine);
            assert!(!fixture.path("init.log").exists());
        }
        assert!(!fixture.path("running").exists());
        assert!(!journal.exists());
        assert!(owned.iter().all(|name| !fixture.path(name).exists()));
        assert!(fixture.path(unrelated).is_file());
    }
}

#[test]
fn core_recovery_keeps_its_backup_on_stop_failure_and_settles_after_restore() {
    let fixture = transaction_fixture();
    write_legacy_engine(&fixture);
    let old = bytes(&fixture, "bin/mock-binary");
    let journal = stage_legacy_core_journal(
        &fixture,
        &[
            ("operation-id", "100-1"),
            ("worker-pid", "42"),
            ("had-binary", "1"),
            ("was-running", "1"),
            ("mutation-intent", "100-1"),
        ],
    );
    fs::write(journal.join("previous"), &old).unwrap();
    let candidate = b"mock-uncommitted";
    fs::write(fixture.path("bin/mock-binary"), candidate).unwrap();
    fs::write(fixture.path("running"), "").unwrap();
    fs::write(fixture.path("state/active.snapshot"), "mock-damaged").unwrap();
    fixture.script(
        "mock-init",
        r#"
        printf '%s\n' "$1" >> "$MOCK_ROOT/init.log"
        case "$1" in
            stop) test -f "$MOCK_ROOT/allow-stop" && rm "$MOCK_ROOT/running" ;;
            *) exit 1 ;;
        esac
        "#,
    );

    let first = submit(&fixture, "core-rollback", None);
    assert_eq!(fixture.terminal(&first)["phase"], "rollback_failed");
    assert_eq!(fs::read(journal.join("previous")).unwrap(), old);
    assert_eq!(bytes(&fixture, "bin/mock-binary"), candidate);
    assert!(fixture.path("running").is_file());

    fs::write(fixture.path("allow-stop"), "").unwrap();
    let retry = submit(&fixture, "core-rollback", None);
    let result = fixture.terminal(&retry);
    assert_eq!(result["phase"], "failed");
    assert_eq!(
        result["message"],
        "The previous Core was restored, but Spike did not become ready"
    );
    assert_eq!(bytes(&fixture, "bin/mock-binary"), old);
    assert_eq!(bytes(&fixture, "state/active.snapshot"), b"mock-damaged");
    assert_eq!(bytes(&fixture, "init.log"), b"stop\nstop\nstart\n");
    assert!(!fixture.path("running").exists());
    assert!(!journal.exists());
}

#[test]
fn incompatible_core_candidate_is_rejected_before_preflight_or_service_changes() {
    let fixture = transaction_fixture();
    write_legacy_engine(&fixture);
    make_core_release_with_control(&fixture, true, r#"{"features":{"local_client_config":1}}"#);
    let baseline = submit(&fixture, "start", None);
    assert_eq!(fixture.terminal(&baseline)["result"], "succeeded");
    let snapshot = bytes(&fixture, "state/active.snapshot");
    let binary = bytes(&fixture, "bin/mock-binary");
    let actions = bytes(&fixture, "init.log");
    fixture.script(
        "mock-ctl",
        r#"touch "$MOCK_ROOT/unexpected-preflight"; exit 1"#,
    );
    let operation = submit(&fixture, "core-install", Some("9.8.7"));
    assert_eq!(fixture.terminal(&operation)["result"], "failed");
    assert!(fixture.path("running").is_file());
    assert!(!fixture.path("state/core/recovery").exists());
    assert!(!fixture.path("unexpected-preflight").exists());
    assert_eq!(bytes(&fixture, "init.log"), actions);
    assert_eq!(bytes(&fixture, "state/active.snapshot"), snapshot);
    assert_eq!(bytes(&fixture, "bin/mock-binary"), binary);
}

#[test]
fn core_install_preflight_and_candidate_failures_restore_the_running_engine() {
    for boundary in ["doctor", "archive-sync", "candidate-start"] {
        let fixture = transaction_fixture();
        write_legacy_engine(&fixture);
        make_core_release(&fixture, true);
        let previous = bytes(&fixture, "bin/mock-binary");
        let id = submit(&fixture, "start", None);
        assert_eq!(fixture.terminal(&id)["result"], "succeeded");
        let snapshot = bytes(&fixture, "state/active.snapshot");
        fs::write(fixture.path("core-failure"), boundary).unwrap();
        fixture.script(
            "mock-ctl",
            r#"
            if [ "$1" = doctor ] && [ "$(cat "$MOCK_ROOT/core-failure")" = doctor ]; then exit 1; fi
            printf '%s\n' '{"ok":true}'
            "#,
        );
        fixture.script(
            "sync",
            r#"
            if [ "$(cat "$MOCK_ROOT/core-failure")" = archive-sync ] &&
                [ ! -e "$MOCK_ROOT/core-sync-failed" ]; then
                : > "$MOCK_ROOT/core-sync-failed"
                exit 1
            fi
            "#,
        );
        fixture.script(
            "mock-init",
            r#"
            printf '%s\n' "$1" >> "$MOCK_ROOT/core-actions"
            case "$1" in
                stop) rm -f "$MOCK_ROOT/running" ;;
                start)
                    if [ "$(cat "$MOCK_ROOT/core-failure")" = candidate-start ] &&
                        [ "$("$SPIKE_BINARY" --version)" = "spike 9.8.7 (mock-new)" ]; then
                        exit 1
                    fi
                    : > "$MOCK_ROOT/running" ;;
                *) exit 1 ;;
            esac
            "#,
        );
        let install = submit(&fixture, "core-install", Some("9.8.7"));
        let result = fixture.terminal(&install);
        assert_eq!(result["phase"], "rolled_back", "{boundary}: {result}");
        assert_eq!(bytes(&fixture, "bin/mock-binary"), previous);
        assert!(fixture.path("running").is_file());
        assert!(!fixture.path("state/core/recovery").exists());
        assert!(!fixture.path("state/core/spike.rollback").exists());
        assert_eq!(bytes(&fixture, "state/active.snapshot"), snapshot);
        let actions = bytes(&fixture, "core-actions");
        assert!(actions.starts_with(b"stop\n") && actions.ends_with(b"start\n"));
    }
}

#[test]
fn core_install_retries_a_blocked_rollback_slot_without_losing_either_preimage() {
    let fixture = transaction_fixture();
    write_legacy_engine(&fixture);
    make_core_release(&fixture, true);
    let previous = bytes(&fixture, "bin/mock-binary");
    let previous_slot = b"mock-previous-rollback-slot";
    let slot = fixture.path("state/core/spike.rollback");
    fs::create_dir_all(slot.parent().unwrap()).unwrap();
    fs::write(&slot, previous_slot).unwrap();
    fixture.script(
        "sync",
        r#"
        slot="$SPIKE_STATE/core/spike.rollback"
        if [ ! -d "$slot" ]; then
            rm "$slot"
            mkdir "$slot"
        fi
        "#,
    );

    let id = submit(&fixture, "core-install", Some("9.8.7"));
    let result = fixture.terminal(&id);
    assert_eq!(result["phase"], "rollback_failed", "{result}");
    let journal = fixture.path("state/core/recovery");
    assert_eq!(fs::read(journal.join("previous")).unwrap(), previous);
    assert_eq!(
        fs::read(journal.join("rollback-previous")).unwrap(),
        previous_slot
    );
    assert_eq!(
        fixture.reply(&["submit", "core-install", "9.8.7"], 4)["recovery_required"],
        true
    );
    assert_eq!(bytes(&fixture, "bin/mock-binary"), previous);

    fs::remove_dir(&slot).unwrap();
    fixture.script("sync", "exit 0\n");
    let recovery = submit(&fixture, "core-rollback", None);
    assert_eq!(fixture.terminal(&recovery)["result"], "succeeded");
    assert_eq!(fs::read(&slot).unwrap(), previous_slot);
    assert_eq!(bytes(&fixture, "bin/mock-binary"), previous);
    assert!(!journal.exists());
    assert!(!fixture.path("running").exists());
}

#[test]
fn core_install_rejects_a_nonregular_preimage_before_service_mutation() {
    let fixture = transaction_fixture();
    write_legacy_engine(&fixture);
    make_core_release(&fixture, true);
    let previous = bytes(&fixture, "bin/mock-binary");
    let started = submit(&fixture, "start", None);
    assert_eq!(fixture.terminal(&started)["result"], "succeeded");
    let actions = bytes(&fixture, "init.log");
    let slot = fixture.path("state/core/spike.rollback");
    fs::create_dir(&slot).unwrap();

    let id = submit(&fixture, "core-install", Some("9.8.7"));
    assert_eq!(fixture.terminal(&id)["result"], "failed");
    assert_eq!(bytes(&fixture, "bin/mock-binary"), previous);
    assert_eq!(bytes(&fixture, "init.log"), actions);
    assert!(fixture.path("running").is_file());
    assert_eq!(fs::read_dir(slot.parent().unwrap()).unwrap().count(), 1);
    assert!(slot.is_dir());
}

#[test]
fn committed_core_install_leaves_cleanup_retryable_without_replaying_activation() {
    let fixture = transaction_fixture();
    write_legacy_engine(&fixture);
    make_core_release(&fixture, true);
    let previous = bytes(&fixture, "bin/mock-binary");
    fixture.script(
        "sync",
        r#"
        if [ -e "$SPIKE_STATE/core/recovery/committed" ]; then
            pid="$(cat "$SPIKE_RUN/lock/pid")"
            mkdir "$SPIKE_BINARY.restore.$pid"
        fi
        "#,
    );
    let id = submit(&fixture, "core-install", Some("9.8.7"));
    assert_eq!(fixture.terminal(&id)["result"], "succeeded");
    let candidate = bytes(&fixture, "bin/mock-binary");
    assert_ne!(candidate, previous);
    let owner = fs::read_to_string(fixture.path("state/core/recovery/worker-pid")).unwrap();
    let blocked = fixture.path(&format!("bin/mock-binary.restore.{}", owner.trim()));
    fs::remove_dir(blocked).unwrap();
    fixture.script("sync", "exit 0\n");
    let actions = bytes(&fixture, "init.log");
    let recovery = submit(&fixture, "core-rollback", None);
    assert_eq!(fixture.terminal(&recovery)["result"], "succeeded");
    assert_eq!(bytes(&fixture, "bin/mock-binary"), candidate);
    assert_eq!(bytes(&fixture, "state/core/spike.rollback"), previous);
    assert_eq!(bytes(&fixture, "init.log"), actions);
    assert!(!fixture.path("state/core/recovery").exists());
}

#[test]
fn history_pruning_keeps_a_legacy_core_recovery_copy() {
    let fixture = transaction_fixture();
    let old = fixture.record("100-1", "failed");
    let recovery_copy = old.with_file_name("core-previous");
    fs::write(&recovery_copy, "mock-last-recovery-copy").unwrap();
    for time in 101..=130 {
        fixture.record(&format!("{time}-1"), "failed");
    }
    let id = submit(&fixture, "apply", None);
    assert_eq!(fixture.terminal(&id)["result"], "succeeded");
    assert_eq!(
        fs::read_to_string(recovery_copy).unwrap(),
        "mock-last-recovery-copy"
    );
    assert!(!fixture.path("operations/101-1").exists());
    assert!(fixture.path("operations/130-1").is_dir());
}

#[test]
fn core_boot_recovery_does_not_revert_an_already_committed_engine() {
    let fixture = transaction_fixture();
    write_legacy_engine(&fixture);
    let installed = bytes(&fixture, "bin/mock-binary");
    let journal = stage_legacy_core_journal(
        &fixture,
        &[
            ("operation-id", "100-1"),
            ("worker-pid", "42"),
            ("had-binary", "1"),
            ("was-running", "0"),
            ("mutation-intent", "100-1"),
            ("committed", "100-1"),
        ],
    );
    fs::write(fixture.path("boot-recovery"), "").unwrap();
    fs::write(fixture.path("state/active.snapshot"), "mock-bad-snapshot").unwrap();
    let recovery = submit(&fixture, "core-rollback", None);
    assert_eq!(fixture.terminal(&recovery)["result"], "succeeded");
    assert_eq!(bytes(&fixture, "bin/mock-binary"), installed);
    assert_eq!(bytes(&fixture, "init.log"), b"start\n");
    assert!(fixture.path("running").is_file());
    assert!(!journal.exists());
    assert_eq!(
        bytes(&fixture, "state/active.snapshot"),
        b"mock-bad-snapshot"
    );
}

#[test]
fn core_boot_recovery_reports_readiness_failure_after_restoring_the_engine() {
    let fixture = transaction_fixture();
    write_legacy_engine(&fixture);
    let previous = bytes(&fixture, "bin/mock-binary");
    let journal = stage_legacy_core_journal(
        &fixture,
        &[
            ("operation-id", "100-1"),
            ("worker-pid", "42"),
            ("had-binary", "1"),
            ("was-running", "0"),
            ("mutation-intent", "100-1"),
        ],
    );
    fs::write(journal.join("previous"), &previous).unwrap();
    fs::write(fixture.path("bin/mock-binary"), "mock-uncommitted").unwrap();
    fs::write(fixture.path("boot-recovery"), "").unwrap();
    fixture.script("mock-api", "exit 1\n");
    fixture.script(
        "ubus",
        "printf '%s\\n' '{\"spike\":{\"instances\":{\"spike\":{\"running\":false,\"exit_code\":17}}}}'\n",
    );
    let recovery = submit(&fixture, "core-rollback", None);
    let result = fixture.terminal(&recovery);
    assert_eq!(result["phase"], "failed", "{result}");
    assert_eq!(result["result"], "failed");
    assert_eq!(bytes(&fixture, "bin/mock-binary"), previous);
    assert_eq!(bytes(&fixture, "init.log"), b"stop\nstart\n");
    assert!(!journal.exists());
}

#[test]
fn core_worker_retains_commit_proof_when_terminal_status_cannot_be_published() {
    for after_commit in [false, true] {
        let fixture = transaction_fixture();
        write_legacy_engine(&fixture);
        make_core_release(&fixture, true);
        let previous = bytes(&fixture, "bin/mock-binary");
        let block_status = r#"
            id="$(cat "$SPIKE_RUN/lock/operation_id")"
            pid="$(cat "$SPIKE_RUN/lock/pid")"
            touch "$SPIKE_RUN/operations/$id/state.json.tmp.$pid"
        "#;
        if after_commit {
            fixture.script(
                "sync",
                &format!(
                    r#"
                    if [ -f "$SPIKE_STATE/core/recovery/committed" ]; then
                        {block_status}
                    fi
                    "#
                ),
            );
        } else {
            use std::io::Write;
            fs::OpenOptions::new()
                .append(true)
                .open(fixture.path("bin/curl"))
                .unwrap()
                .write_all(block_status.as_bytes())
                .unwrap();
        }
        let id = "100-1";
        let record = fixture.record(id, "running");
        fs::write(
            &record,
            state_with(&record, json!({"phase":"queued","action":"core-install"})).to_string(),
        )
        .unwrap();
        fs::create_dir_all(fixture.path("state/core")).unwrap();
        fs::create_dir(fixture.path("lock")).unwrap();
        fs::write(fixture.path("lock/operation_id"), id).unwrap();

        let output = fixture.command(&["_run", id, "core-install", "9.8.7"]);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let stored = fs::read_to_string(&record).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&stored).unwrap()["result"],
            "running"
        );
        assert!(!record.with_file_name("core").exists());
        assert!(!record.with_file_name("active-baseline").exists());
        let installed = bytes(&fixture, "bin/mock-binary");
        let journal = fixture.path("state/core/recovery");
        if after_commit {
            assert_ne!(installed, previous);
            assert!(journal.join("committed").is_file());
            assert_eq!(fixture.terminal(id)["result"], "succeeded");
            assert_eq!(fs::read_to_string(&record).unwrap(), stored);

            fixture.script("sync", "exit 0\n");
            let replay = submit(&fixture, "core-rollback", None);
            assert_eq!(fixture.terminal(&replay)["result"], "succeeded");
            assert_eq!(fixture.reply(&["status", id], 0)["result"], "succeeded");
            assert_eq!(bytes(&fixture, "bin/mock-binary"), installed);
            assert!(!journal.exists());
        } else {
            assert_eq!(installed, previous);
            assert_eq!(fixture.terminal(id)["phase"], "interrupted");
            assert!(!fixture.path("init.log").exists());
            assert!(!journal.exists());
        }
    }
}

#[test]
fn core_worker_signals_respect_the_commit_boundary() {
    for committed in [false, true] {
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            let fixture = transaction_fixture();
            write_legacy_engine(&fixture);
            make_core_release(&fixture, true);
            let previous = bytes(&fixture, "bin/mock-binary");
            fixture.script(
                "sync",
                r#"
                if [ ! -e "$MOCK_ROOT/signaled" ]; then
                    journal="$SPIKE_STATE/core/recovery"
                    if [ -e "$journal/committed" ]; then boundary=after; else boundary=before; fi
                    if [ "$boundary" = "$(cat "$MOCK_ROOT/signal-boundary")" ]; then
                        : > "$MOCK_ROOT/signaled"
                        kill -s "$(cat "$MOCK_ROOT/signal-name")" "$(cat "$SPIKE_RUN/lock/pid")"
                    fi
                fi
                "#,
            );
            let expected_boundary = if committed { "after" } else { "before" };
            fs::write(fixture.path("signal-boundary"), expected_boundary).unwrap();
            fs::write(
                fixture.path("signal-name"),
                match signal {
                    libc::SIGTERM => "TERM",
                    libc::SIGINT => "INT",
                    _ => "HUP",
                },
            )
            .unwrap();
            let id = "100-1";
            let state = fixture.record(id, "running");
            fs::write(
                &state,
                state_with(&state, json!({"phase":"queued","action":"core-install"})).to_string(),
            )
            .unwrap();
            fs::create_dir_all(fixture.path("state/core")).unwrap();
            fs::create_dir(fixture.path("lock")).unwrap();
            fs::write(fixture.path("lock/operation_id"), id).unwrap();
            let output = fixture.command(&["_run", id, "core-install", "9.8.7"]);
            assert_eq!(output.status.code(), Some(128 + signal), "{output:?}");
            assert!(fixture.path("signaled").is_file());
            let result = fixture.terminal(id);
            let installed = bytes(&fixture, "bin/mock-binary");
            if committed {
                assert_eq!(result["phase"], "committed");
                assert_eq!(result["result"], "succeeded");
                assert_ne!(installed, previous);
            } else {
                assert_eq!(result["phase"], "rolled_back");
                assert_eq!(result["result"], "failed");
                assert_eq!(installed, previous);
            }
            assert_eq!(state.metadata().unwrap().mode() & 0o777, 0o600);
            assert!(!state.with_file_name("active-baseline").exists());
            assert!(!state.with_file_name("core").exists());
            assert!(!fixture.path("state/core/recovery").exists());
        }
    }
}

#[test]
fn committed_core_install_recovers_a_failed_final_sync_without_rollback() {
    let fixture = transaction_fixture();
    write_legacy_engine(&fixture);
    make_core_release(&fixture, true);
    let previous = bytes(&fixture, "bin/mock-binary");
    fixture.script(
        "sync",
        r#"
        if [ -f "$MOCK_ROOT/synced-once" ]; then exit 1; fi
        : > "$MOCK_ROOT/synced-once"
    "#,
    );
    let install = submit(&fixture, "core-install", Some("9.8.7"));
    assert_eq!(fixture.terminal(&install)["result"], "failed");
    assert!(fixture.path("state/core/recovery/committed").is_file());
    let candidate = bytes(&fixture, "bin/mock-binary");
    assert_ne!(candidate, previous);
    let actions = bytes(&fixture, "init.log");

    fixture.script("sync", "exit 0\n");
    let recovery = submit(&fixture, "core-rollback", None);
    assert_eq!(fixture.terminal(&recovery)["result"], "succeeded");
    assert_eq!(
        fixture.reply(&["status", &install], 0)["result"],
        "succeeded"
    );
    assert_eq!(bytes(&fixture, "bin/mock-binary"), candidate);
    assert_eq!(bytes(&fixture, "state/core/spike.rollback"), previous);
    assert_eq!(bytes(&fixture, "init.log"), actions);
    assert!(!fixture.path("state/core/recovery").exists());
}
