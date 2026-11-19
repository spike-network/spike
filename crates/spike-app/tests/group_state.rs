//! End-to-end contract for persistent manual group selections.

use serde_json::Value;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CONTROL_PASSWORD: &str = "control-secret";
static NEXT_FIXTURE_ID: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    profile: PathBuf,
    state_root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "spike-group-state-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_FIXTURE_ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&root).unwrap();
        let fixture = Self {
            profile: root.join("profile.conf"),
            state_root: root.join("state"),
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
        std::fs::write(
            &self.profile,
            format!(
                "[General]\nloglevel = warning\nhttp-api = {CONTROL_PASSWORD}@127.0.0.1:1\n\
                 [Proxy Group]\nOps = select, {members}\n\
                 [Rule]\nFINAL,DIRECT\n"
            ),
        )
        .unwrap();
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

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

struct RunningSpike {
    child: Option<Child>,
    base_url: String,
}

impl RunningSpike {
    fn start(profile: &Path, state_root: &Path) -> Self {
        Self::start_with_selects(profile, state_root, &[])
    }

    fn start_with_selects(profile: &Path, state_root: &Path, selects: &[&str]) -> Self {
        let listeners: Vec<_> = (0..2)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
            .collect();
        let ports: Vec<_> = listeners
            .iter()
            .map(|listener| listener.local_addr().unwrap().port())
            .collect();
        drop(listeners);

        let api_address = SocketAddr::from((Ipv4Addr::LOCALHOST, ports[1]));
        let mut command = Command::new(env!("CARGO_BIN_EXE_spike"));
        command.args([
            "run",
            "--file",
            profile.to_str().unwrap(),
            "--listen",
            "127.0.0.1",
            "--mixed-port",
            &ports[0].to_string(),
            "--api-port",
            &ports[1].to_string(),
        ]);
        for select in selects {
            command.args(["--select", select]);
        }
        let child = command
            .env("XDG_STATE_HOME", state_root)
            .env(
                "XDG_CACHE_HOME",
                std::path::Path::new(state_root).join("cache-home"),
            )
            .env("NO_COLOR", "1")
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut runtime = Self {
            child: Some(child),
            base_url: format!("http://{api_address}"),
        };
        for _ in 0..200 {
            if TcpStream::connect(api_address).is_ok() {
                return runtime;
            }
            if let Some(status) = runtime.child.as_mut().unwrap().try_wait().unwrap() {
                panic!("Spike exited before control API startup: {status}");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("Spike control API on {api_address} did not become ready");
    }

    fn group(&self, args: &[&str]) -> Output {
        let mut command_args = vec!["group"];
        command_args.extend_from_slice(args);
        command_args.extend_from_slice(&[
            "--url",
            self.base_url.as_str(),
            "--bearer",
            CONTROL_PASSWORD,
        ]);
        Command::new(env!("CARGO_BIN_EXE_spike"))
            .args(command_args)
            .output()
            .unwrap()
    }

    fn reload(&self) -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_spike"))
            .args([
                "reload",
                "--url",
                self.base_url.as_str(),
                "--bearer",
                CONTROL_PASSWORD,
                "--json",
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn selected(&self) -> String {
        let output = self.group(&["list", "--json"]);
        assert!(output.status.success(), "{}", stderr(&output));
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        value["groups"][0]["selected"].as_str().unwrap().to_string()
    }

    fn stop(mut self) -> String {
        let mut child = self.child.take().unwrap();
        child.kill().unwrap();
        let output = child.wait_with_output().unwrap();
        let mut logs = String::from_utf8(output.stdout).unwrap();
        logs.push_str(&String::from_utf8(output.stderr).unwrap());
        logs
    }
}

impl Drop for RunningSpike {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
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
