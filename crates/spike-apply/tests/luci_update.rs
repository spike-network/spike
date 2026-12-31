//! Exercise the coordinator with a synthetic LuCI release and local services.
#![cfg(unix)]
mod common;
use common::*;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::os::unix::fs::{PermissionsExt, symlink};

const RPC: &str = "luci-root/usr/share/rpcd/ucode/luci.spike";
const VERSION: &str = "luci-root/usr/share/spike/luci-version";

fn luci(extra: &str) -> Fixture {
    let f = transaction_fixture();
    for dir in [
        "tmp",
        "etc/init.d",
        "usr/share/rpcd/ucode",
        "usr/share/spike",
    ] {
        fs::create_dir_all(f.path("luci-root").join(dir)).unwrap();
    }
    fs::write(f.path(RPC), "mock-old").unwrap();
    fs::write(f.path(VERSION), "0.1.0\n").unwrap();
    f.script(
        "ucode",
        r#"
        [ "$1" = -c ] && [ "$2" = -o ] && [ "$3" = /dev/null ]
        grep -qx mock-new "$4"
        [ ! -e "$MOCK_ROOT/bad-code" ]
    "#,
    );
    f.script(
        "ubus",
        r#"
        case "$3:$4" in wait_for:luci.spike|call:luci.spike) : ;; *) exit 1 ;; esac
        if [ -e "$MOCK_ROOT/not-ready" ]; then
            rm "$MOCK_ROOT/not-ready"; exit 1
        fi
        if [ "$3" = call ] && [ -e "$MOCK_ROOT/mock-block-terminal" ]; then
            rm "$MOCK_ROOT/mock-block-terminal"
            # Keep each state.json readable, but deny this worker's atomic write.
            pid=$(cat "$SPIKE_RUN/lock/pid")
            for marker in "$SPIKE_RUN/lock/operation_id" "$SPIKE_STATE/luci/recovery/operation-id"; do
                : > "$SPIKE_RUN/operations/$(cat "$marker")/state.json.tmp.$pid"
            done
        fi
    "#,
    );
    let rpcd = f.path("luci-root/etc/init.d/rpcd");
    fs::write(
        &rpcd,
        r#"#!/bin/sh
        set -eu
        [ "$1" = restart ]
        cat "$MOCK_ROOT/luci-root/usr/share/spike/luci-version" >> "$MOCK_ROOT/reloads"
        if [ -e "$MOCK_ROOT/mock-hold-rpcd" ]; then
            [ -z "${SPIKE_APPLY_LEASE_FD:-}" ]
            rm "$MOCK_ROOT/mock-hold-rpcd"
            kill -KILL "$(cat "$SPIKE_RUN/lock/pid")"
            : > "$MOCK_ROOT/mock-worker-killed"
            read -r _ < "$MOCK_ROOT/mock-release-rpcd"
        fi
        [ ! -e "$MOCK_ROOT/broken" ]
    "#,
    )
    .unwrap();
    fs::set_permissions(&rpcd, fs::Permissions::from_mode(0o755)).unwrap();
    let archive = f.path("mock-archive");
    let writer =
        flate2::write::GzEncoder::new(File::create(&archive).unwrap(), flate2::Compression::fast());
    let mut tar = tar::Builder::new(writer);
    let files = [
        ("usr/share/spike/luci-version", "0.1.1\n"),
        ("usr/share/rpcd/ucode/luci.spike", "mock-new"),
        ("usr/lib/lua/luci/i18n/spike.zh-cn.lmo", "mock-catalog"),
        ("usr/share/rpcd/acl.d/luci-app-spike.json", "{}"),
        ("usr/share/luci/menu.d/luci-app-spike.json", "{}"),
        ("usr/share/ucitrack/luci-app-spike.json", "{}"),
        ("www/luci-static/resources/tools/spike.js", "mock-tools"),
        ("www/luci-static/resources/view/spike/core.js", "mock-view"),
        ("www/luci-static/resources/spike.css", "mock-style"),
        ("www/luci-static/resources/design-tokens.css", "mock-style"),
        (extra, "mock-extra"),
    ];
    for (name, data) in files {
        if name.is_empty() {
            continue;
        }
        let mut header = tar::Header::new_ustar();
        header.set_mode(0o644);
        header.set_size(data.len() as u64);
        header.set_cksum();
        tar.append_data(
            &mut header,
            format!("luci-app-spike-v0.1.1-all/{name}"),
            data.as_bytes(),
        )
        .unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap();
    let sha = hex::encode(Sha256::digest(fs::read(archive).unwrap()));
    fs::write(f.path("mock-manifest"),json!({"schema_version":1,"tag":"v0.1.1","version":"0.1.1",
        "artifacts":[{"target":"luci-all","filename":"luci-app-spike-v0.1.1-all.tar.gz","sha256":sha}]}).to_string()).unwrap();
    f.script("curl",r#"
        cat >/dev/null
        while [ "$1" != --output ]; do shift; done
        case "$3" in
            */luci-app-spike/releases/tags/v0.1.1)
              base=https://api.github.com/repos/spike-network/luci-app-spike/releases/assets
              printf '{"tag_name":"v0.1.1","prerelease":false,"assets":[{"name":"RELEASE-MANIFEST.json","url":"%s/1"},{"name":"luci-app-spike-v0.1.1-all.tar.gz","url":"%s/2"}]}' "$base" "$base" > "$2" ;;
            */luci-app-spike/releases/assets/1) cp "$MOCK_ROOT/mock-manifest" "$2" ;;
            */luci-app-spike/releases/assets/2) cp "$MOCK_ROOT/mock-archive" "$2" ;;
            *) exit 1 ;;
        esac
    "#);
    f
}

fn prepare(f: &Fixture) {
    let op = f.terminal(&submit(f, "luci-prepare", Some("0.1.1")));
    assert_eq!(op["phase"], "prepared", "{op}");
    assert_eq!(bytes(f, RPC), b"mock-old");
    assert!(!f.path("reloads").exists());
    assert_eq!(f.reply(&["update-status"], 0)["luci"]["prepared"], "0.1.1");
    f.script("curl", "exit 1");
}

fn install(f: &Fixture) -> serde_json::Value {
    f.terminal(&submit(f, "luci-install", Some("prepared:0.1.1")))
}

fn raw_status(f: &Fixture, id: &str) -> serde_json::Value {
    serde_json::from_slice(&bytes(f, &format!("operations/{id}/state.json"))).unwrap()
}

#[test]
fn luci_update_rolls_back_overwritten_and_new_files_without_touching_the_engine() {
    let f = luci("www/luci-static/resources/tools/spike_extra.js");
    let extra = f.path("luci-root/www/luci-static/resources/tools/spike_extra.js");
    f.reply(&["submit", "luci-install", "0.1.1"], 2);
    prepare(&f);
    let op = install(&f);
    assert_eq!(op["result"], "succeeded", "{op}");
    assert_eq!(bytes(&f, RPC), b"mock-new");
    assert!(extra.is_file());
    let info = f.reply(&["update-status"], 0);
    assert_eq!(info["luci"]["installed"], "0.1.1");
    assert_eq!(info["luci"]["rollback_available"], true);
    assert_eq!(info["luci"]["prepared"], "");
    let rollback = f.terminal(&submit(&f, "luci-rollback", None));
    assert_eq!(rollback["result"], "succeeded", "{rollback}");
    assert_eq!(bytes(&f, RPC), b"mock-old");
    assert_eq!(bytes(&f, "reloads"), b"0.1.1\n0.1.0\n");
    assert!(!extra.exists());
    assert!(!f.path("init.log").exists());
}

#[test]
fn luci_preflight_rejects_unrelated_files_duplicates_bad_code_and_linked_parents() {
    for case in [
        "etc/config/spike",
        "usr/share/spike/luci-version",
        "bad-code",
        "link",
        "checksum",
    ] {
        let f = luci(if case.contains('/') { case } else { "" });
        match case {
            "bad-code" => fs::write(f.path("bad-code"), "").unwrap(),
            "link" => symlink(f.path("etc"), f.path("luci-root/www")).unwrap(),
            "checksum" => fs::write(f.path("mock-archive"), "mock-modified").unwrap(),
            _ => (),
        }
        let state = f.terminal(&submit(&f, "luci-prepare", Some("0.1.1")));
        assert_eq!(state["result"], "failed", "{case} {state}");
        assert!(!f.path("reloads").exists());
        assert!(!f.path("luci-prepared").exists());
        assert_eq!(bytes(&f, RPC), b"mock-old");
    }
}

#[test]
fn rpcd_readiness_failure_restores_the_previous_interface() {
    let f = luci("");
    prepare(&f);
    fs::write(f.path("not-ready"), "").unwrap();
    assert_eq!(
        install(&f)["message"],
        "LuCI installation failed; previous files restored"
    );
    assert_eq!(bytes(&f, RPC), b"mock-old");
    assert_eq!(bytes(&f, "reloads"), b"0.1.1\n0.1.0\n");
    assert!(!f.path("state/luci/recovery").exists());
}

#[test]
fn failed_restore_keeps_a_validated_recovery_slot_across_worker_restarts() {
    let f = luci("");
    prepare(&f);
    fs::write(f.path("broken"), "").unwrap();
    assert_eq!(install(&f)["message"], "LuCI recovery is required");
    let dir = f.path("state/luci/recovery");
    f.reply(&["submit", "luci-prepare", "0.1.1"], 4);
    assert_eq!(
        f.reply(&["update-status"], 0)["luci"]["recovery_pending"],
        true
    );
    fs::remove_file(f.path("broken")).unwrap();
    let index = dir.join("files.json");
    let contents = fs::read(&index).unwrap();
    fs::write(&index, "{}").unwrap();
    assert_eq!(
        f.terminal(&submit(&f, "luci-rollback", None))["result"],
        "failed"
    );
    assert!(dir.is_dir());
    fs::write(&index, contents).unwrap();
    assert_eq!(
        f.terminal(&submit(&f, "luci-rollback", None))["result"],
        "succeeded"
    );
    assert!(!dir.exists());
    assert_eq!(bytes(&f, RPC), b"mock-old");
}

#[test]
fn committed_rollback_survives_missing_terminal_state_and_interrupted_rotation() {
    let f = luci("");
    prepare(&f);
    assert_eq!(install(&f)["result"], "succeeded");
    let old_index = bytes(&f, "state/luci/rollback/files.json");
    fs::write(f.path("mock-block-terminal"), "").unwrap();
    let id = submit(&f, "luci-rollback", None);
    let result = f.terminal(&id);
    assert_eq!(result["phase"], "committed", "{result}");
    assert_eq!(result["result"], "succeeded");
    assert_eq!(raw_status(&f, &id)["result"], "running");
    assert_eq!(bytes(&f, RPC), b"mock-old");
    assert_eq!(bytes(&f, "state/luci/rollback/files.json"), old_index);
    let marker = f.path("state/luci/recovery/committed");
    fs::write(&marker, "100-2").unwrap();
    assert_eq!(f.reply(&["status", &id], 0)["phase"], "interrupted");
    fs::write(&marker, &id).unwrap();
    assert!(
        f.reply(&["history"], 0)["operations"]
            .as_array()
            .unwrap()
            .contains(&result)
    );
    assert_eq!(raw_status(&f, &id)["result"], "running");

    // Resume at the boundary between parking the old slot and promoting the new.
    let rollback = f.path("state/luci/rollback");
    let previous = f.path("state/luci/previous");
    fs::rename(&rollback, &previous).unwrap();
    f.reply(&["submit", "luci-install", "prepared:0.1.1"], 4);
    let index = f.path("state/luci/recovery/files.json");
    let saved = fs::read(&index).unwrap();
    fs::write(&index, "{}").unwrap();
    assert_eq!(
        f.terminal(&submit(&f, "luci-rollback", None))["result"],
        "failed"
    );
    assert_eq!(bytes(&f, "state/luci/previous/files.json"), old_index);
    fs::write(index, saved).unwrap();
    let retry = f.terminal(&submit(&f, "luci-rollback", None));
    assert_eq!(retry["result"], "succeeded", "{retry}");
    assert_eq!(bytes(&f, "reloads"), b"0.1.1\n0.1.0\n");
    assert_eq!(bytes(&f, RPC), b"mock-old");
    assert_eq!(raw_status(&f, &id), result);
    assert!(rollback.is_dir());
    assert!(!previous.exists());
    assert!(!f.path("state/luci/recovery").exists());
    assert_eq!(
        f.terminal(&submit(&f, "luci-rollback", None))["result"],
        "succeeded"
    );
    assert_eq!(bytes(&f, RPC), b"mock-new");
}

#[test]
fn failed_rollback_preserves_the_slot_when_automatic_restore_loses_its_status() {
    let f = luci("");
    prepare(&f);
    assert_eq!(install(&f)["result"], "succeeded");
    let index = bytes(&f, "state/luci/rollback/files.json");
    fs::write(f.path("not-ready"), "").unwrap();
    fs::write(f.path("mock-block-terminal"), "").unwrap();
    let id = submit(&f, "luci-rollback", None);
    let result = f.terminal(&id);
    assert_eq!(result["phase"], "rolled_back", "{result}");
    assert_eq!(result["result"], "failed");
    assert_eq!(raw_status(&f, &id)["result"], "running");
    assert_eq!(bytes(&f, RPC), b"mock-new");
    let retry = f.terminal(&submit(&f, "luci-rollback", None));
    assert_eq!(retry["result"], "succeeded", "{retry}");
    assert_eq!(raw_status(&f, &id), result);
    assert_eq!(bytes(&f, "state/luci/rollback/files.json"), index);
    assert_eq!(bytes(&f, "reloads"), b"0.1.1\n0.1.0\n0.1.1\n");
    assert!(!f.path("state/luci/recovery").exists());
    assert_eq!(
        f.terminal(&submit(&f, "luci-rollback", None))["result"],
        "succeeded"
    );
    assert_eq!(bytes(&f, RPC), b"mock-old");
}

#[test]
fn supervised_rpcd_holds_the_lease_and_interrupted_recovery_is_not_repeated() {
    let f = luci("");
    prepare(&f);
    let fifo = f.path("mock-release-rpcd");
    let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: this NUL-terminated path belongs to the private test fixture.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    fs::write(f.path("mock-hold-rpcd"), "").unwrap();
    let id = submit(&f, "luci-install", Some("prepared:0.1.1"));
    settle("mock rpcd restart", || {
        f.path("mock-worker-killed").is_file().then_some(())
    });
    let busy = f.command(&["submit", "luci-rollback"]);
    fs::write(fifo, "mock-release\n").unwrap();
    assert_eq!(busy.status.code(), Some(3), "{busy:?}");
    let response: serde_json::Value = serde_json::from_slice(&busy.stdout).unwrap();
    assert_eq!(response["operation_id"], id);
    f.wait(&id, |state| state["phase"] == "interrupted");

    fs::write(f.path("mock-block-terminal"), "").unwrap();
    let recovery = submit(&f, "luci-rollback", None);
    let restored = f.terminal(&recovery);
    assert_eq!(restored["result"], "succeeded", "{restored}");
    let failed = f.reply(&["status", &id], 0);
    assert_eq!(failed["phase"], "rolled_back");
    assert_eq!(failed["result"], "failed");
    assert!(f.path("state/luci/recovery/restored").is_file());
    for op in [&id, &recovery] {
        assert_eq!(raw_status(&f, op)["result"], "running");
    }
    let retry = f.terminal(&submit(&f, "luci-rollback", None));
    assert_eq!(retry["result"], "succeeded", "{retry}");
    assert_eq!(f.reply(&["status", &id], 0), failed);
    assert_eq!(f.reply(&["status", &recovery], 0), restored);
    assert_eq!(bytes(&f, RPC), b"mock-old");
    assert_eq!(bytes(&f, "reloads"), b"0.1.1\n0.1.0\n");
    assert!(!f.path("state/luci/recovery").exists());
    assert!(!f.path("state/luci/rollback").exists());
}
