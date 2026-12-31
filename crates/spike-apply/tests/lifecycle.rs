//! Admission, leases, signals, confirmation and status projection.
#![cfg(unix)]

mod common;

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

use serde_json::{Value, json};

use common::*;

#[test]
fn activation_migrates_only_a_missing_rollback_slot_after_recovery_admission() {
    let fixture = Fixture::new();
    let destination = fixture.path("spike-apply");
    let args = ["activate-coordinator", destination.to_str().unwrap()];
    let core = fixture.path("state-root/control/core");
    let previous = core.join("spike.rollback");
    let target = fixture.path("state/core/spike.rollback");
    fs::create_dir_all(core.join("recovery")).unwrap();
    fs::write(&previous, "mock-legacy").unwrap();
    assert_eq!(fixture.reply(&args, 4)["recovery_required"], true);
    assert!(!target.exists());
    assert!(previous.exists());
    fs::remove_dir(core.join("recovery")).unwrap();
    assert_eq!(fixture.reply(&args, 0)["ok"], true);
    assert_eq!(fs::read(&target).unwrap(), b"mock-legacy");
    assert!(!previous.exists());
    fs::write(&previous, "mock-older").unwrap();
    assert_eq!(fixture.reply(&args, 0)["ok"], true);
    assert_eq!(fs::read(&target).unwrap(), b"mock-legacy");
    assert_eq!(fs::read(&previous).unwrap(), b"mock-older");
}

#[test]
fn failed_activation_retains_the_live_slot_and_retries_only_its_own_import() {
    for replaced in [false, true] {
        let fixture = Fixture::new();
        let destination = fixture.path("spike-apply");
        let args = ["activate-coordinator", destination.to_str().unwrap()];
        let previous = fixture.path("state-root/control/core/spike.rollback");
        let target = fixture.path("state/core/spike.rollback");
        let pending = fixture.path("state/core/rollback-import.sha256");
        fs::create_dir_all(previous.parent().unwrap()).unwrap();
        fs::write(&previous, "mock-legacy").unwrap();
        fs::create_dir(&destination).unwrap();
        assert_eq!(fixture.reply(&args, 1)["ok"], false);
        assert_eq!(fs::read(&previous).unwrap(), b"mock-legacy");
        assert_eq!(fs::read(&target).unwrap(), b"mock-legacy");
        assert!(pending.is_file());

        fs::write(&previous, "mock-rotated").unwrap();
        if replaced {
            fs::write(&target, "mock-independent").unwrap();
        }
        fs::remove_dir(&destination).unwrap();
        assert_eq!(fixture.reply(&args, 0)["ok"], true);
        assert!(!pending.exists());
        if replaced {
            assert_eq!(fs::read(&target).unwrap(), b"mock-independent");
            assert_eq!(fs::read(&previous).unwrap(), b"mock-rotated");
        } else {
            assert_eq!(fs::read(&target).unwrap(), b"mock-rotated");
            assert!(!previous.exists());
        }
    }
}

#[test]
fn activation_prefers_the_persistent_core_slot_over_an_older_volatile_copy() {
    let fixture = Fixture::new();
    let destination = fixture.path("spike-apply");
    let args = ["activate-coordinator", destination.to_str().unwrap()];
    let persistent = fixture.path("etc/core/spike.rollback");
    let volatile = fixture.path("state-root/control/core/spike.rollback");
    let target = fixture.path("state/core/spike.rollback");
    for path in [&persistent, &volatile] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
    }
    fs::write(&persistent, "mock-persistent").unwrap();
    fs::write(&volatile, "mock-older").unwrap();
    let recovery = fixture.path("etc/core/recovery");
    std::os::unix::fs::symlink("mock-missing", &recovery).unwrap();
    assert_eq!(fixture.reply(&args, 4)["recovery_required"], true);
    assert!(recovery.is_symlink());
    assert!(persistent.is_file());
    assert!(!target.exists());
    fs::remove_file(recovery).unwrap();
    assert_eq!(fixture.reply(&args, 0)["ok"], true);
    assert_eq!(fs::read(target).unwrap(), b"mock-persistent");
    assert!(!persistent.exists());
    assert_eq!(fs::read(volatile).unwrap(), b"mock-older");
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
        "state-root/control/configuration-recovery",
        "state-root/control/profile-recovery",
        "etc/core/recovery",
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
fn failed_capture_cleanup_never_restores_files_or_reschedules_subscriptions() {
    let fixture = transaction_fixture();
    assert_eq!(
        fixture.terminal(&submit(&fixture, "apply", None))["result"],
        "succeeded"
    );
    let snapshot = bytes(&fixture, "state/active.snapshot");
    let init = bytes(&fixture, "init.log");
    let saved = b"0\n# newer saved settings\n";
    let effective = fixture.path("etc/profiles/.spike-effective");
    fs::write(fixture.path("spike.uci"), saved).unwrap();
    fixture.script("mock-binary", "touch \"$MOCK_ROOT/cleanup\"\nexit 1\n");
    for reason in ["missing", "running", "command"] {
        if reason == "running" {
            fs::write(&effective, b"mock-effective").unwrap();
            fs::write(fixture.path("running"), "").unwrap();
        } else if reason == "command" {
            fs::remove_file(fixture.path("running")).unwrap();
        }
        let state = fixture.terminal(&submit(&fixture, "capture-recover", None));
        assert_eq!(state["phase"], "failed", "{state}");
        assert_eq!(
            state["action_taken"],
            if reason == "command" {
                "recover"
            } else {
                "none"
            }
        );
        assert_eq!(fixture.path("cleanup").is_file(), reason == "command");
        assert_eq!(bytes(&fixture, "state/active.snapshot"), snapshot);
        assert_eq!(bytes(&fixture, "init.log"), init);
        assert_eq!(bytes(&fixture, "spike.uci"), saved);
        if reason == "missing" {
            assert!(!effective.exists());
        } else {
            assert_eq!(fs::read(&effective).unwrap(), b"mock-effective");
        }
    }
}

#[test]
fn capture_recovery_keeps_the_stopped_runtime_guard_and_persistent_cache_path() {
    let fixture = Fixture::new();
    fs::create_dir_all(fixture.path("etc/profiles")).unwrap();
    fs::write(
        fixture.path("etc/profiles/.spike-effective"),
        "[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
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
    assert_eq!(rejected["phase"], "failed");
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
            fixture.path("etc/profiles/.spike-effective").display(),
        )
    );
    let report = fixture.path(&format!("operations/{id}/capture-recovery.json"));
    assert_eq!(fs::read_to_string(report).unwrap(), "{\"ok\":true}\n");
}

#[test]
fn default_control_cache_and_capture_state_keep_the_openwrt_storage_layout() {
    let fixture = Fixture::new();
    let etc = fixture.path("etc");
    fs::create_dir_all(etc.join("profiles")).unwrap();
    fs::write(
        etc.join("profiles/.spike-effective"),
        "[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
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
        common::settle("awaiting_uci phase", || {
            let current: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
            if current["phase"] == "awaiting_uci" {
                return Some(());
            }
            assert!(
                child.try_wait().unwrap().is_none(),
                "worker exited: {current}"
            );
            None
        });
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
    fs::write(fixture.path("lock/lease"), "1\n").unwrap();
    fs::write(fixture.path("lifecycle.lock"), "").unwrap();
    let guard = File::open(fixture.path("lifecycle.lock")).unwrap();
    // SAFETY: guard owns the descriptor across the confirm checks below.
    assert_eq!(unsafe { libc::flock(guard.as_raw_fd(), libc::LOCK_EX) }, 0);
    fixture.reply(&["confirm", "100-1"], 4);
    let mut value: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    value["action"] = "uci-apply".into();
    fs::write(&state, value.to_string()).unwrap();
    assert_eq!(
        fixture.reply(&["confirm", "100-1"], 0)["operation_id"],
        "100-1"
    );
    assert!(state.parent().unwrap().join("uci.confirmed").is_file());
    // SAFETY: release the test lease before invoking `_run`.
    assert_eq!(unsafe { libc::flock(guard.as_raw_fd(), libc::LOCK_UN) }, 0);
    drop(guard);
    assert_eq!(
        fixture
            .command(&["_run", "100-1", "uci-apply"])
            .status
            .code(),
        Some(1)
    );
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

#[test]
fn confirm_rejects_dead_worker_and_non_running_uci_apply_operations() {
    let fixture = Fixture::new();
    let id = "100-99";
    let dir = fixture.path(&format!("operations/{id}"));
    fs::create_dir_all(&dir).unwrap();
    fs::create_dir_all(fixture.path("lock")).unwrap();
    fs::write(fixture.path("lock/operation_id"), format!("{id}\n")).unwrap();
    fs::write(fixture.path("lock/lease"), "1\n").unwrap();
    fs::write(fixture.path("lifecycle.lock"), "").unwrap();
    let state_path = dir.join("state.json");
    fs::write(
        &state_path,
        json!({
            "operation_id": id,
            "action": "uci-apply",
            "phase": "awaiting_uci",
            "result": "running",
            "message": "waiting",
            "action_taken": "none",
            "started_at": 1,
            "updated_at": 1
        })
        .to_string(),
    )
    .unwrap();

    // Without a live flock on lifecycle.lock, confirm must reject the dead worker.
    let dead = fixture.reply(&["confirm", id], 4);
    assert_eq!(dead["error"], "operation is not active");
    assert!(!dir.join("uci.confirmed").exists());

    // Even with a live lock held, confirm must reject a non-running record.
    let guard = File::open(fixture.path("lifecycle.lock")).unwrap();
    // SAFETY: guard owns the descriptor for the duration of this test.
    assert_eq!(unsafe { libc::flock(guard.as_raw_fd(), libc::LOCK_EX) }, 0);
    fs::write(
        &state_path,
        json!({
            "operation_id": id,
            "action": "uci-apply",
            "phase": "committed",
            "result": "succeeded",
            "message": "done",
            "action_taken": "none",
            "started_at": 1,
            "updated_at": 2
        })
        .to_string(),
    )
    .unwrap();
    let finished = fixture.reply(&["confirm", id], 4);
    assert_eq!(finished["error"], "operation is not active");
    assert!(!dir.join("uci.confirmed").exists());
    // SAFETY: release lock before fixture drop.
    assert_eq!(unsafe { libc::flock(guard.as_raw_fd(), libc::LOCK_UN) }, 0);
}

#[test]
fn capture_cleanup_visits_both_layouts_even_if_one_owner_fails() {
    let fixture = transaction_fixture();
    let legacy = fixture.path("etc/effective.conf");
    let current = fixture.path("etc/profiles/.spike-effective");
    fs::write(&legacy, "[Rule]\nFINAL,DIRECT\n").unwrap();
    fixture.script(
        "mock-binary",
        r#"
        printf '%s\n' "$9" >> "$MOCK_ROOT/owners"
        [ ! -e "$MOCK_ROOT/fail-legacy" ] || [ "$9" != "$SPIKE_ETC/effective.conf" ]
    "#,
    );
    let cleanup = || fixture.terminal(&submit(&fixture, "capture-recover", None));
    assert_eq!(cleanup()["result"], "succeeded");
    fs::write(&current, "[Rule]\nFINAL,DIRECT\n").unwrap();
    fs::write(fixture.path("fail-legacy"), "").unwrap();
    assert_eq!(cleanup()["result"], "failed");
    let owners = fs::read_to_string(fixture.path("owners")).unwrap();
    assert_eq!(
        owners.lines().map(std::path::Path::new).collect::<Vec<_>>(),
        [&legacy, &legacy, &current]
    );
}
