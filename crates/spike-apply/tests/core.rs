//! Core engine install, rollback and recovery.
#![cfg(unix)]

mod common;

use std::fs::{self, File};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::process::Command;

use serde_json::{Value, json};

use common::*;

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
        r#"{"ok":true,"minimum_supported_api_version":1,"api_version":1,"features":{"local_client_config":1,"runtime_precondition":1}}"#,
    );
}

fn make_core_release_with_control(fixture: &Fixture, trusted: bool, features: &str) {
    make_core_release_for("", fixture, trusted, features);
}

fn make_core_release_for(variant: &str, fixture: &Fixture, trusted: bool, features: &str) {
    use sha2::{Digest, Sha256};

    let target = format!("{}-unknown-linux-musl{variant}", std::env::consts::ARCH);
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
    let (coordinator, compression) = if fixture.path("ranges").exists() {
        (vec![b'x'; 4 << 20], flate2::Compression::none())
    } else {
        (
            b"mock-ignore-coordinator".to_vec(),
            flate2::Compression::fast(),
        )
    };
    let compressed =
        flate2::write::GzEncoder::new(File::create(release.join("archive")).unwrap(), compression);
    let mut tar = tar::Builder::new(compressed);
    for (path, bytes) in [
        (format!("{package}/spike"), payload.as_bytes()),
        (format!("{package}/spike-apply"), coordinator.as_slice()),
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
        offset=0
        speed=
        range=
        while [ "$1" != --output ]; do
            case "$1" in
                --continue-at) offset="$2" ;;
                --speed-limit) speed="$2" ;;
                --range) range="$2" ;;
                --max-filesize) limit="$2" ;;
                --max-time) seconds="$2" ;;
            esac
            shift
        done
        shift
        output="$1"
        url="$2"
        case "$url" in
            */tags/v9.8.7)
                base="${url%/tags/*}/assets"
                archive=$(cat "$MOCK_ROOT/mock-release/filename")
                size=null
                if [ -f "$MOCK_ROOT/ranges" ]; then size=$(wc -c < "$MOCK_ROOT/mock-release/archive"); fi
                printf '{"tag_name":"v9.8.7","assets":[{"name":"RELEASE-MANIFEST.json","url":"%s/1"},{"name":"%s","url":"%s/2","size":%s}]}\n' "$base" "$archive" "$base" "$size" > "$output" ;;
            */assets/1) cp "$MOCK_ROOT/mock-release/manifest" "$output" ;;
            */assets/2)
                archive="$MOCK_ROOT/mock-release/archive"
                test "$seconds" -gt 0 && test "$seconds" -le 600 || exit 1
                if [ -f "$MOCK_ROOT/ranges" ]; then
                    if [ -z "$range" ]; then
                        head -c 10 "$archive" > "$output"
                        exit 28
                    fi
                    echo "$range" >> "$MOCK_ROOT/requests"
                    start=${range%-*}
                    count=$((${range#*-} - start + 1))
                    test "$limit" -eq "$count"
                    status=206
                    rc=0
                    case "$(cat "$MOCK_ROOT/ranges")" in
                        resume) if [ "$start" = 10 ]; then count=17; rc=28; fi ;;
                        slow) if [ "$speed" -gt 7168 ]; then count=215040; rc=28; fi ;;
                        ignored) status=200 ;;
                        short) count=$((count-1)) ;;
                        oversized) count=$((count+1)) ;;
                        stalled) count=0; rc=28 ;;
                        partial) count=7; rc=18 ;;
                    esac
                    tail -c "+$((start+1))" "$archive" | head -c "$count" > "$output"
                    printf '%s' "$status"
                    exit "$rc"
                fi
                if [ -f "$MOCK_ROOT/interrupt" ]; then
                    echo "$offset" >> "$MOCK_ROOT/offsets"
                    test "$speed" -gt 0 || exit 1
                    mode=$(cat "$MOCK_ROOT/interrupt")
                    if [ "$offset" = 0 ] || [ "$mode" = repeated ] ||
                        { [ "$mode" = slow ] && [ "$speed" -gt 512 ]; }; then
                        dd if="$archive" bs=1 skip="$offset" count=10 2>/dev/null >> "$output"
                        case "$mode" in
                            certificate) exit 60 ;;
                            http) exit 22 ;;
                            stopped) exit 56 ;;
                            *) exit 28 ;;
                        esac
                    fi
                    test "$(wc -c < "$output")" -eq "$offset" || exit 1
                    if [ "$mode" = stopped ]; then exit 28; fi
                    dd if="$archive" bs=1 skip="$offset" 2>/dev/null >> "$output"
                else
                    cp "$archive" "$output"
                fi ;;

            *) exit 1 ;;
        esac
    "#);
}

#[test]
fn stalled_large_direct_archives_use_bounded_ranges_and_verify_reassembled_bytes() {
    for (mode, trusted, prepared) in [
        ("resume", true, true),
        ("slow", true, true),
        ("resume", false, false),
        ("ignored", true, false),
        ("short", true, false),
        ("oversized", true, false),
        ("stalled", true, false),
        ("partial", true, false),
    ] {
        let fixture = transaction_fixture();
        write_legacy_engine(&fixture);
        fs::write(fixture.path("ranges"), mode).unwrap();
        make_core_release(&fixture, trusted);
        let state = fixture.terminal(&submit(&fixture, "core-prepare", Some("9.8.7")));
        assert_eq!(state["phase"] == "prepared", prepared, "{mode}: {state}");
        let requests = fs::read_to_string(fixture.path("requests")).unwrap();
        assert!((1..=16).contains(&requests.lines().count()));
        if mode == "resume" {
            assert_eq!(requests.lines().count(), 5);
            assert!(requests.lines().any(|line| line.starts_with("27-")));
        }
        if mode == "slow" {
            assert_eq!(requests.lines().count(), 16);
        }
        assert_eq!(
            fixture.reply(&["update-status"], 0)["core"]["prepared"],
            if prepared { "9.8.7" } else { "" }
        );
    }
}

#[test]
fn interrupted_archives_resume_only_with_progress_and_still_require_the_full_digest() {
    for (mode, trusted, offsets, prepared) in [
        ("resume", true, "0\n10\n", true),
        ("slow", true, "0\n10\n20\n30\n40\n", true),
        ("resume", false, "0\n10\n", false),
        ("certificate", true, "0\n", false),
        ("http", true, "0\n", false),
        ("stopped", true, "0\n10\n", false),
        ("repeated", true, "0\n10\n20\n30\n40\n", false),
    ] {
        let fixture = transaction_fixture();
        write_legacy_engine(&fixture);
        make_core_release(&fixture, trusted);
        fs::write(fixture.path("interrupt"), mode).unwrap();
        let state = fixture.terminal(&submit(&fixture, "core-prepare", Some("9.8.7")));
        assert_eq!(bytes(&fixture, "offsets"), offsets.as_bytes(), "{mode}");
        assert_eq!(state["phase"] == "prepared", prepared, "{state}");
        assert_eq!(
            fixture.reply(&["update-status"], 0)["core"]["prepared"],
            if prepared { "9.8.7" } else { "" }
        );
    }
}

#[test]
fn preparation_is_non_disruptive_and_install_does_not_redownload() {
    let fixture = transaction_fixture();
    write_legacy_engine(&fixture);
    make_core_release(&fixture, true);
    let old = bytes(&fixture, "bin/mock-binary");
    let state = fixture.terminal(&submit(&fixture, "core-prepare", Some("9.8.7")));
    assert_eq!(state["phase"], "prepared", "{state}");
    assert_eq!(bytes(&fixture, "bin/mock-binary"), old);
    assert!(!fixture.path("state/core/recovery").exists());
    assert!(!fixture.path("state/core/spike.rollback").exists());
    assert_eq!(
        fixture.reply(&["update-status"], 0)["core"]["prepared"],
        "9.8.7"
    );
    fixture.script("curl", "touch \"$MOCK_ROOT/retried\"; exit 1");
    let install = |v| fixture.terminal(&submit(&fixture, "core-install", Some(v)));
    assert_eq!(install("prepared:9.8.8")["result"], "failed");
    assert_eq!(install("prepared:9.8.7")["result"], "succeeded");
    assert!(!fixture.path("retried").exists());
    assert_ne!(bytes(&fixture, "bin/mock-binary"), old);
    assert_eq!(bytes(&fixture, "state/core/spike.rollback"), old);
    assert_eq!(fixture.reply(&["update-status"], 0)["core"]["prepared"], "");
}

#[test]
fn core_updates_keep_the_installed_allocator() {
    for (installed, variant, result) in [
        ("mimalloc", "-mimalloc", "succeeded"),
        ("mimalloc", "", "failed"),
        ("system", "-mimalloc", "failed"),
    ] {
        let info = format!(
            r#"{{"ok":true,"minimum_supported_api_version":1,"api_version":1,"allocator":"{installed}","features":{{"local_client_config":1,"runtime_precondition":1}}}}"#
        );
        let f = transaction_fixture();
        f.script(
            "mock-binary",
            &format!(
                r#"
                case "${{1:-}}" in
                    --version) echo 'spike 9.8.6 (mock-old)' ;;
                    api-info) echo '{info}' ;;
                    *) exit 2 ;;
                esac
            "#
            ),
        );
        make_core_release_for(variant, &f, true, &info);
        let state = f.terminal(&submit(&f, "core-prepare", Some("9.8.7")));
        assert_eq!(state["result"], result, "{installed}{variant}: {state}");
    }
}

#[test]
fn install_rechecks_the_binary_when_only_the_receipt_version_changed() {
    let f = transaction_fixture();
    write_legacy_engine(&f);
    make_core_release(&f, true);
    let old = bytes(&f, "bin/mock-binary");
    let op = f.terminal(&submit(&f, "core-prepare", Some("9.8.7")));
    assert_eq!(op["phase"], "prepared");
    let receipt = f.path("core-prepared/verified.json");
    let mut data: Value = serde_json::from_slice(&fs::read(&receipt).unwrap()).unwrap();
    data["version"] = json!("9.8.8");
    fs::write(receipt, data.to_string()).unwrap();
    let state = f.terminal(&submit(&f, "core-install", Some("prepared:9.8.8")));
    assert_eq!(state["result"], "failed", "{state}");
    assert_eq!(bytes(&f, "bin/mock-binary"), old);
    assert!(!f.path("state/core/recovery").exists());
}

#[test]
fn install_rejects_a_modified_prepared_binary_before_executing_it() {
    let fixture = transaction_fixture();
    write_legacy_engine(&fixture);
    make_core_release(&fixture, true);
    let old = bytes(&fixture, "bin/mock-binary");
    let prepare = submit(&fixture, "core-prepare", Some("9.8.7"));
    assert_eq!(fixture.terminal(&prepare)["phase"], "prepared");
    fs::write(
        fixture.path("core-prepared/payload"),
        "#!/bin/sh\ntouch \"$MOCK_ROOT/executed\"\n",
    )
    .unwrap();
    let install = submit(&fixture, "core-install", Some("prepared:9.8.7"));
    assert_eq!(fixture.terminal(&install)["result"], "failed");
    assert!(!fixture.path("executed").exists());
    assert_eq!(bytes(&fixture, "bin/mock-binary"), old);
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
    let applied = bytes(&fixture, "etc/profiles/.spike-effective");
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
        [ "$2" = -f ] && [ "$3" = "$SPIKE_ETC/profiles/.spike-effective" ]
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
    assert_eq!(bytes(&fixture, "etc/profiles/.spike-effective"), applied);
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
        let effective = fixture.path("etc/profiles/.spike-effective");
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
    make_core_release_with_control(
        &fixture,
        true,
        r#"{"ok":true,"minimum_supported_api_version":1,"api_version":1,"features":{"local_client_config":1}}"#,
    );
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
    make_core_release_with_control(
        &fixture,
        true,
        r#"{"ok":true,"minimum_supported_api_version":2,"api_version":2,"features":{"local_client_config":1,"runtime_precondition":1}}"#,
    );
    let incompatible = submit(&fixture, "core-prepare", Some("9.8.7"));
    assert_eq!(fixture.terminal(&incompatible)["result"], "failed");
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
