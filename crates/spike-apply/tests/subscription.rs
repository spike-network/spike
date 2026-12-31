//! Subscription update, rollback and replay.
#![cfg(unix)]

mod common;

use std::fs::{self, File};
use std::os::unix::fs::MetadataExt;

use serde_json::{Value, json};

use common::*;

#[test]
fn unchanged_requires_the_previous_digest_or_a_matching_fresh_body() {
    let fixture = transaction_fixture();
    stage_subscription_download(&fixture);
    let run = || fixture.terminal(&submit(&fixture, "subscription", Some("mock_subscription")));
    assert_eq!(run()["result"], "succeeded");
    let state = fixture.path("state-root/subscriptions/mock_subscription");
    let target = fixture.path("etc/profiles/mock_subscription.conf");
    let hash = fs::read(state.join("sha256")).unwrap();
    let key = fs::read_to_string(state.join("validator_key")).unwrap();
    assert_eq!(key.trim().len(), 64);
    assert!(!key.contains("https"));
    fs::write(
        fixture.path("etc/scripts/update-subscription.sh"),
        r#"#!/bin/sh
set -eu
mkdir "$SPIKE_SUBSCRIPTION_STAGE/state"
echo "$SPIKE_SUBSCRIPTION_SHA256" > "$MOCK_ROOT/conditional"
echo unchanged > "$SPIKE_SUBSCRIPTION_STAGE/state/last_result"
for key in etag last_modified upload download total expire; do
    echo > "$SPIKE_SUBSCRIPTION_STAGE/state/$key"
done
if [ -e "$MOCK_ROOT/fresh" ]; then
    cp "$PROFILE_DIR/mock_subscription.conf" "$SPIKE_SUBSCRIPTION_STAGE/identical.conf"
fi
"#,
    )
    .unwrap();
    fs::write(&target, "[Rule]\nFINAL,REJECT\n").unwrap();
    assert_eq!(run()["result"], "failed");
    assert_eq!(fs::read(state.join("sha256")).unwrap(), hash);
    fs::write(state.join("validator_key"), "a".repeat(64)).unwrap();
    assert_eq!(run()["result"], "failed");
    assert_eq!(bytes(&fixture, "conditional"), b"\n");
    fs::write(fixture.path("fresh"), "").unwrap();
    assert_eq!(run()["subscription_result"], "unchanged");
    assert_ne!(fs::read(state.join("sha256")).unwrap(), hash);
    assert_eq!(
        fs::read_to_string(state.join("validator_key")).unwrap(),
        key
    );
}

#[test]
fn subscription_and_rollback_reject_colliding_frozen_names_before_mutation() {
    let fixture = transaction_fixture();
    fixture.script(
        "uci",
        r#"
        case "$2:$3" in
            -X:show)
                cmp "$4" "$SPIKE_CONFIG"
                printf '%s\n' 'spike.mock_a=subscription' 'spike.mock_b=subscription' ;;
            get:*.mock_a.name) echo "mock A" ;;
            get:*.mock_b.name) echo "mock_A" ;;
            *) exit 1 ;;
        esac
    "#,
    );
    let target = fixture.path("etc/profiles/mock_A.conf");
    fs::write(&target, "mock-saved").unwrap();
    for action in ["subscription", "subscription-rollback"] {
        let status = fixture.terminal(&submit(&fixture, action, Some("mock_a")));
        assert_eq!(status["result"], "failed");
        assert_eq!(
            status["message"],
            "Multiple subscriptions use the same Profile file"
        );
        assert_eq!(fs::read(&target).unwrap(), b"mock-saved");
        assert!(!fixture.path("state-root/subscriptions").exists());
        assert!(!fixture.path("state/profile-recovery").exists());
    }
}

#[test]
fn disabled_subscription_has_a_distinct_result_without_a_service_transition() {
    let fixture = transaction_fixture();
    stage_subscription_download(&fixture);
    fs::write(fixture.path("etc/scripts/update-subscription.sh"),
        "#!/bin/sh\nmkdir \"$SPIKE_SUBSCRIPTION_STAGE/state\"\necho disabled > \"$SPIKE_SUBSCRIPTION_STAGE/state/last_result\"\n").unwrap();
    let id = submit(&fixture, "subscription", Some("mock_subscription"));
    let status = fixture.terminal(&id);
    assert_eq!(status["result"], "succeeded");
    assert_eq!(status["subscription_result"], "disabled");
    assert_eq!(status["action_taken"], "none");
    assert!(!fixture.path("init.log").exists());
    assert_eq!(fixture.reply(&["history"], 0)["operations"][0], status);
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
    assert!(status.get("subscription_result").is_none());
    assert_eq!(status["result"], "running");
    let state = fixture.path("state-root/subscriptions/mock_subscription");
    assert!(!state.join("update_operation_id").exists());
    fs::write(fixture.path("release-cache-commit"), "").unwrap();
    let status = fixture.terminal(&id);
    assert_eq!(status["result"], "succeeded");
    assert_eq!(status["subscription_result"], "updated");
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
        assert_eq!(recovered["subscription_result"], "replayed");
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
    assert_eq!(result["subscription_result"], "replayed");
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
