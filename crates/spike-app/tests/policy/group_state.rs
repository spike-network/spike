//! End-to-end contract for persistent manual group selections.

#[path = "../support/runtime.rs"]
mod runtime;

use runtime::{DirMode, RunningSpike as SharedRunningSpike, StderrMode, TempRoot, stderr};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Output;

const CONTROL_PASSWORD: &str = "control-secret";

struct Fixture {
    root: TempRoot,
    profile: PathBuf,
    state_root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = TempRoot::new("spike-group-state");
        let fixture = Self {
            profile: root.profile_path(),
            state_root: root.state_dir(),
            root,
        };
        fixture.write_profile(true);
        fixture
    }

    fn write_profile(&self, include_reject: bool) {
        let members = if include_reject {
            "DIRECT, REJECT"
        } else {
            "DIRECT"
        };
        self.root.write_profile(format!(
            "[General]\nloglevel = warning\nhttp-api = {CONTROL_PASSWORD}@127.0.0.1:1\n\
             [Proxy Group]\nOps = select, {members}\n\
             [Rule]\nFINAL,DIRECT\n"
        ));
    }

    fn state_file(&self) -> PathBuf {
        let directory = self.state_root.join("spike").join("selections");
        let files: Vec<_> = std::fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "json")
            })
            .collect();
        assert_eq!(files.len(), 1, "unexpected state files in {directory:?}");
        files[0].clone()
    }
}

struct RunningSpike {
    inner: SharedRunningSpike,
}

impl RunningSpike {
    fn start(profile: &Path, state_root: &Path) -> Self {
        Self::start_with_selects(profile, state_root, &[])
    }

    fn start_with_selects(profile: &Path, state_root: &Path, selects: &[&str]) -> Self {
        let mut builder = SharedRunningSpike::builder("spike-group-state-run")
            .profile_path(profile)
            .dir_mode(DirMode::XdgEnv)
            .state_dir(state_root)
            .cache_dir(state_root.join("cache-home"))
            .env("NO_COLOR", "1")
            .env_remove("RUST_LOG")
            .stdout_piped()
            .stderr_mode(StderrMode::Piped)
            .bearer(CONTROL_PASSWORD);
        for select in selects {
            builder = builder.args(["--select", select]);
        }
        Self {
            inner: builder.start(),
        }
    }

    fn group(&self, args: &[&str]) -> Output {
        let mut command_args = vec!["group"];
        command_args.extend_from_slice(args);
        self.inner.cli(&command_args)
    }

    fn reload(&self) -> Value {
        let output = self.inner.cli(&["reload", "--json"]);
        assert!(output.status.success(), "{}", stderr(&output));
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn selected(&self) -> String {
        let output = self.group(&["list", "--json"]);
        assert!(output.status.success(), "{}", stderr(&output));
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        value["groups"][0]["selected"].as_str().unwrap().to_string()
    }

    fn stop(self) -> String {
        self.inner.stop_with_logs()
    }
}

#[test]
fn manual_selection_survives_reload_restart_and_stale_member_falls_back() {
    let fixture = Fixture::new();

    let first = RunningSpike::start(&fixture.profile, &fixture.state_root);
    assert_eq!(first.selected(), "DIRECT");
    let selected = first.group(&["select", "Ops", "REJECT", "--json"]);
    assert!(selected.status.success(), "{}", stderr(&selected));
    let selected: Value = serde_json::from_slice(&selected.stdout).unwrap();
    assert!(selected["active_retest"].is_object());
    assert_eq!(first.selected(), "REJECT");
    first.stop();

    let state_file = fixture.state_file();
    let persisted: Value = serde_json::from_slice(&std::fs::read(&state_file).unwrap()).unwrap();
    assert_eq!(persisted["schema_version"], 1);
    assert_eq!(persisted["selections"]["Ops"], "REJECT");
    assert!(
        !String::from_utf8_lossy(&std::fs::read(&state_file).unwrap())
            .contains(&fixture.profile.display().to_string())
    );

    let second = RunningSpike::start(&fixture.profile, &fixture.state_root);
    assert_eq!(second.selected(), "REJECT");
    assert_eq!(second.reload()["revision"], 2);
    assert_eq!(second.selected(), "REJECT");
    second.stop();

    let overridden =
        RunningSpike::start_with_selects(&fixture.profile, &fixture.state_root, &["Ops=DIRECT"]);
    assert_eq!(overridden.selected(), "DIRECT");
    let persisted: Value = serde_json::from_slice(&std::fs::read(&state_file).unwrap()).unwrap();
    assert_eq!(persisted["selections"]["Ops"], "DIRECT");
    let selected = overridden.group(&["select", "Ops", "REJECT", "--keep-active", "--json"]);
    assert!(selected.status.success(), "{}", stderr(&selected));
    let selected: Value = serde_json::from_slice(&selected.stdout).unwrap();
    assert!(selected.get("active_retest").is_none());
    overridden.stop();

    fixture.write_profile(false);
    let third = RunningSpike::start(&fixture.profile, &fixture.state_root);
    assert_eq!(third.selected(), "DIRECT");
    let logs = third.stop();
    assert!(
        logs.contains("group selection state ignored; using profile fallback"),
        "{logs}"
    );
    assert!(logs.contains("group=\"Ops\""), "{logs}");
    assert!(logs.contains("member=\"REJECT\""), "{logs}");

    let cleaned: Value = serde_json::from_slice(&std::fs::read(&state_file).unwrap()).unwrap();
    assert!(cleaned["selections"].as_object().unwrap().is_empty());
    let leftovers: Vec<_> = std::fs::read_dir(state_file.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().contains(".tmp-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "temporary files remain: {leftovers:?}"
    );
}

#[test]
fn clearing_selection_removes_persisted_state_and_restores_default() {
    let fixture = Fixture::new();
    let runtime = RunningSpike::start(&fixture.profile, &fixture.state_root);
    let selected = runtime.group(&["select", "Ops", "REJECT"]);
    assert!(selected.status.success(), "{}", stderr(&selected));
    assert_eq!(runtime.selected(), "REJECT");

    let cleared = runtime.group(&["auto", "Ops", "--json"]);
    assert!(cleared.status.success(), "{}", stderr(&cleared));
    let cleared: Value = serde_json::from_slice(&cleared.stdout).unwrap();
    assert_eq!(cleared["member"], "DIRECT");
    assert_eq!(cleared["override_active"], false);
    assert!(cleared["active_retest"].is_object());
    assert_eq!(cleared["active_retest"]["kill_requested"], 0);
    assert_eq!(runtime.selected(), "DIRECT");
    runtime.stop();

    let persisted: Value =
        serde_json::from_slice(&std::fs::read(fixture.state_file()).unwrap()).unwrap();
    assert!(persisted["selections"].as_object().unwrap().is_empty());

    let restarted = RunningSpike::start(&fixture.profile, &fixture.state_root);
    assert_eq!(restarted.selected(), "DIRECT");
    restarted.stop();
}
