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
            .env("SPIKE_ETC", self.path("etc"))
            .env("SPIKE_STATE_ROOT", self.path("state-root"))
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
    fs::write(retry.with_file_name("subscription-finalization.json"), json!({
        "operation_id":"100-2", "source_operation_id":"100-1", "source_action":"subscription", "section":"mock_subscription"
    }).to_string()).unwrap();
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
    assert_eq!(
        fixture.reply(&["status", "100-1"], 0)["result"],
        "succeeded"
    );

    fs::remove_file(journal.join("committed")).unwrap();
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
