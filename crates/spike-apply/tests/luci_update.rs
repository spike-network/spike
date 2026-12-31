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
    "#,
    );
    let rpcd = f.path("luci-root/etc/init.d/rpcd");
    fs::write(
        &rpcd,
        r#"#!/bin/sh
        set -eu
        [ "$1" = restart ]
        cat "$MOCK_ROOT/luci-root/usr/share/spike/luci-version" >> "$MOCK_ROOT/reloads"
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
