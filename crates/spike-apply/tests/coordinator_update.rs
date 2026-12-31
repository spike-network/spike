//! Isolated OpenWrt launcher and fake release transport. No network or system files.
#![cfg(unix)]

mod common;
use common::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::os::unix::fs::symlink;
use std::process::Command;

const ACTIVE: &str = "luci-root/usr/libexec/spike-apply.active";
const VERSION: &str = "9.8.7";

fn fixture(broken: &str) -> Fixture {
    let f = transaction_fixture();
    fs::create_dir_all(f.path("luci-root/usr/libexec")).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_spike-apply"), f.path(ACTIVE)).unwrap();
    f.script("uci", "exit 1");
    let target = format!("{}-unknown-linux-musl", std::env::consts::ARCH);
    let package = format!("spike-v{VERSION}-{target}");
    let mock = format!(
        r#"#!/bin/sh
case "$1" in
--version) echo 'spike-apply {VERSION} (mock-build)' ;;
coordinator-info) echo '{{"ok":true,"coordinator_api":1,"target":"{target}","version":"{VERSION}"}}' ;;
update-status) echo '{{"ok":true,"apply":{{"installed":"{VERSION}","prepared":""}},"core":{{"prepared":""}},"luci":{{"prepared":""}}}}' ;;
*) exec '{}' "$@" ;;
esac
"#,
        env!("CARGO_BIN_EXE_spike-apply")
    );
    let mock = match broken {
        "cancel" => mock.replace(
            "update-status) echo",
            "update-status) kill -TERM \"$PPID\"; exec sleep 30; echo",
        ),
        "oversize" => mock.replace(
            "coordinator-info) echo",
            "coordinator-info) printf '%70000s' ''; echo",
        ),
        "wrong-version" => mock.replace(VERSION, "9.8.8"),
        "wrong-target" => mock.replace(&target, "mock-other"),
        "old" => mock.replace("\"coordinator_api\":1", "\"coordinator_api\":0"),
        "incompatible" => mock.replace("\"apply\":", "\"other\":"),
        _ => mock,
    };
    let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
        File::create(f.path("archive")).unwrap(),
        flate2::Compression::fast(),
    ));
    for (name, data) in [("spike", "mock-do-not-install"), ("spike-apply", &mock)] {
        let mut h = tar::Header::new_ustar();
        h.set_size(data.len() as u64);
        h.set_mode(0o755);
        h.set_cksum();
        tar.append_data(&mut h, format!("{package}/{name}"), data.as_bytes())
            .unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap();
    let filename = format!("{package}.tar.gz");
    let base = "https://api.github.com/repos/spike-network/spike/releases/assets";
    fs::write(
        f.path("release"),
        json!({"tag_name":"v9.8.7","prerelease":false,"assets":[
        {"name":"RELEASE-MANIFEST.json","url":format!("{base}/1")},
        {"name":filename,"url":format!("{base}/2")}]})
        .to_string(),
    )
    .unwrap();
    let sha = hex::encode(Sha256::digest(bytes(&f, "archive")));
    fs::write(
        f.path("manifest"),
        json!({"version":VERSION,"tag":"v9.8.7","artifacts":[
        {"target":target,"filename":filename,"sha256":sha}]})
        .to_string(),
    )
    .unwrap();
    f.script(
        "curl",
        r#"
        cat >/dev/null
        while [ "$1" != --output ]; do shift; done
        case "$3" in
        */tags/v9.8.7) cp "$MOCK_ROOT/release" "$2" ;;
        */assets/1) cp "$MOCK_ROOT/manifest" "$2" ;;
        */assets/2) cp "$MOCK_ROOT/archive" "$2" ;;
        *) exit 1 ;;
        esac
    "#,
    );
    f
}

fn launch(f: &Fixture, args: &[&str]) -> Value {
    let env = f.prepare_command(args);
    let output = Command::new(f.path(ACTIVE))
        .args(args)
        .envs(
            env.get_envs()
                .filter_map(|(key, val)| val.map(|v| (key, v))),
        )
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

fn prepare(f: &Fixture) {
    let op = submit(f, "apply-prepare", Some(VERSION));
    assert_eq!(f.terminal(&op)["phase"], "prepared");
    assert_eq!(f.reply(&["update-status"], 0)["apply"]["prepared"], VERSION);
    f.script("curl", "touch \"$MOCK_ROOT/retried\"; exit 1");
}

fn lose_terminal_write(f: &Fixture, id: &str) {
    let path = f.path(&format!("operations/{id}/state.json"));
    let interrupted = state_with(
        &path,
        json!({"result":"running", "phase":"installing_coordinator"}),
    );
    fs::write(&path, interrupted.to_string()).unwrap();
    assert_eq!(f.reply(&["status", id], 0)["result"], "succeeded");
    assert_eq!(fs::read_to_string(path).unwrap(), interrupted.to_string());
}

#[test]
fn launcher_switches_without_touching_other_components_and_can_reverse_it() {
    let f = fixture("");
    let old = bytes(&f, ACTIVE);
    fs::write(f.path("bin/mock-binary"), b"mock-engine").unwrap();
    fs::write(
        f.path("luci-root/usr/libexec/spike-apply.pkg"),
        "mock-package",
    )
    .unwrap();
    prepare(&f);
    assert_eq!(bytes(&f, ACTIVE), old);
    f.reply(&["submit", "apply-install", VERSION], 2);
    let result = launch(&f, &["submit", "apply-install", "prepared:9.8.7"]);
    let id = result["operation_id"].as_str().unwrap();
    let state = f.terminal(id);
    assert_eq!(state["result"], "succeeded", "{state}");
    assert_ne!(bytes(&f, ACTIVE), old);
    assert_eq!(
        launch(&f, &["update-status"])["apply"]["installed"],
        VERSION
    );
    let view = f.reply(&["update-status"], 0);
    assert_eq!(view["apply"]["rollback_available"], true);
    assert_eq!(view["apply"]["prepared"], "");
    lose_terminal_write(&f, id);
    let back = launch(&f, &["submit", "apply-rollback"]);
    let state = f.terminal(back["operation_id"].as_str().unwrap());
    assert_eq!(state["result"], "succeeded", "{state}");
    assert_eq!(bytes(&f, ACTIVE), old);
    assert_eq!(f.reply(&["status", id], 0)["result"], "succeeded");
    assert_eq!(bytes(&f, "bin/mock-binary"), b"mock-engine");
    assert_eq!(
        bytes(&f, "luci-root/usr/libexec/spike-apply.pkg"),
        b"mock-package"
    );
    assert!(!f.path("init.log").exists() && !f.path("retried").exists());
}

#[test]
fn package_activation_preserves_the_previous_online_install_outcome() {
    let f = fixture("");
    let packaged = bytes(&f, ACTIVE);
    prepare(&f);
    let id = submit(&f, "apply-install", Some("prepared:9.8.7"));
    assert_eq!(f.terminal(&id)["result"], "succeeded");
    assert_ne!(bytes(&f, ACTIVE), packaged);
    lose_terminal_write(&f, &id);

    let target = f.path(ACTIVE);
    let activated = f.reply(&["activate-coordinator", target.to_str().unwrap()], 0);
    assert_eq!(activated["ok"], true);
    assert_eq!(bytes(&f, ACTIVE), packaged);
    let status = f.reply(&["status", &id], 0);
    assert_eq!(status["phase"], "committed");
    assert_eq!(status["result"], "succeeded");
    assert!(
        f.reply(&["history"], 0)["operations"]
            .as_array()
            .unwrap()
            .contains(&status)
    );
}

#[test]
fn coordinator_reclaims_only_its_abandoned_regular_sibling_files() {
    let f = fixture("");
    let dir = f.path("luci-root/usr/libexec");
    let stale = dir.join(".spike-apply-stage-mock-crash");
    let unrelated = dir.join(".tmp-mock-other");
    let link = dir.join(".spike-apply-stage-mock-link");
    let nested = dir.join(".spike-apply-stage-mock-directory");
    fs::write(&stale, b"mock-coordinator").unwrap();
    fs::write(&unrelated, b"mock-neighbor").unwrap();
    symlink(&unrelated, &link).unwrap();
    fs::create_dir(&nested).unwrap();
    let child = nested.join(".spike-apply-stage-mock-nested");
    fs::write(&child, b"mock-nested").unwrap();

    prepare(&f);
    assert!(!stale.exists());
    assert_eq!(fs::read_link(link).unwrap(), unrelated);
    assert_eq!(fs::read(unrelated).unwrap(), b"mock-neighbor");
    assert_eq!(fs::read(child).unwrap(), b"mock-nested");
}

#[test]
fn coordinator_schema_probe_does_not_spawn_the_installed_engine() {
    let f = fixture("");
    f.script("mock-binary", "touch \"$MOCK_ROOT/engine-probed\"; exit 1");
    let id = submit(&f, "apply-prepare", Some(VERSION));
    assert_eq!(f.terminal(&id)["phase"], "prepared");
    assert!(!f.path("engine-probed").exists());
    // A normal status query still checks the actual installed version.
    f.reply(&["update-status"], 0);
    assert!(f.path("engine-probed").exists());
}

#[test]
fn incompatible_coordinators_never_become_installable() {
    for case in [
        "wrong-version",
        "wrong-target",
        "old",
        "incompatible",
        "oversize",
        "cancel",
    ] {
        let f = fixture(case);
        let old = bytes(&f, ACTIVE);
        let op = submit(&f, "apply-prepare", Some(VERSION));
        assert_eq!(f.terminal(&op)["result"], "failed", "{case}");
        assert!(!f.path("apply-prepared").exists());
        assert_eq!(bytes(&f, ACTIVE), old);
    }
}

#[test]
fn pending_recovery_corruption_and_links_block_replacement() {
    let f = fixture("");
    prepare(&f);
    let old = bytes(&f, ACTIVE);
    let pending = f.path("state/luci/recovery");
    fs::create_dir_all(&pending).unwrap();
    f.reply(&["submit", "apply-install", "prepared:9.8.7"], 4);
    fs::remove_dir(&pending).unwrap();
    fs::write(f.path("apply-prepared/payload"), "mock-invalid").unwrap();
    let op = submit(&f, "apply-install", Some("prepared:9.8.7"));
    assert_eq!(f.terminal(&op)["result"], "failed");
    fs::rename(f.path(ACTIVE), f.path("original")).unwrap();
    symlink(f.path("original"), f.path(ACTIVE)).unwrap();
    let op = submit(&f, "apply-rollback", None);
    assert_eq!(f.terminal(&op)["result"], "failed");
    assert_eq!(bytes(&f, ACTIVE), old);
    assert!(f.path(ACTIVE).is_symlink());
}
