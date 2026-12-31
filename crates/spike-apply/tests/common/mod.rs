//! Fixture and helpers shared by the spike-apply integration tests.
#![allow(dead_code)]

use std::fs::{self};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::{Value, json};
use tempfile::TempDir;

pub struct Fixture {
    pub root: TempDir,
}

/// Repeats `probe` until it yields a value. Progress never waits on the
/// clock; the watchdog only turns a state that never arrives into a failure.
pub fn settle<T>(what: &str, mut probe: impl FnMut() -> Option<T>) -> T {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::RecvTimeoutError;
    let expired = AtomicBool::new(false);
    let (settled, watched) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|scope| {
        let expired = &expired;
        scope.spawn(move || {
            if let Err(RecvTimeoutError::Timeout) =
                watched.recv_timeout(std::time::Duration::from_secs(8))
            {
                expired.store(true, Ordering::Relaxed);
            }
        });
        loop {
            if let Some(value) = probe() {
                drop(settled);
                return value;
            }
            assert!(!expired.load(Ordering::Relaxed), "{what} did not settle");
            std::thread::yield_now();
        }
    })
}

impl Fixture {
    pub fn new() -> Self {
        let fixture = Self {
            root: tempfile::tempdir().unwrap(),
        };
        fixture.script("uci", "exit 1\n");
        fixture.script("pidof", "exit 1\n");
        fixture
    }

    pub fn script(&self, name: &str, body: &str) {
        let dir = self.path("bin");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\nset -eu\n{body}")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    pub fn wait(&self, id: &str, ready: impl Fn(&Value) -> bool) -> Value {
        settle("worker phase", || {
            let state = self.reply(&["status", id], 0);
            ready(&state).then_some(state)
        })
    }

    pub fn terminal(&self, id: &str) -> Value {
        self.wait(id, |state| {
            state["result"] != "running" && !self.path("lock").exists()
        })
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    pub fn command(&self, args: &[&str]) -> Output {
        self.prepare_command(args).output().unwrap()
    }

    pub fn prepare_command(&self, args: &[&str]) -> Command {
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
            .env("SPIKE_LUCI_ROOT", self.path("luci-root"))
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

    pub fn reply(&self, args: &[&str], code: i32) -> Value {
        let output = self.command(args);
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    pub fn record(&self, id: &str, result: &str) -> PathBuf {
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

pub fn state_with(path: &std::path::Path, changes: Value) -> Value {
    let mut record: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    for (field, value) in changes.as_object().unwrap() {
        record[field] = value.clone();
    }
    record
}

pub fn stage_subscription_download(fixture: &Fixture) {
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

pub fn transaction_fixture() -> Fixture {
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
            -X:show) echo "spike.mock_subscription=subscription" ;;
            get:*.mock_subscription.url) echo "https://subscription.example.test/mock" ;;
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

pub fn submit(fixture: &Fixture, action: &str, argument: Option<&str>) -> String {
    let mut args = vec!["submit", action];
    args.extend(argument);
    fixture.reply(&args, 0)["operation_id"]
        .as_str()
        .unwrap()
        .into()
}

pub fn bytes(fixture: &Fixture, name: &str) -> Vec<u8> {
    fs::read(fixture.path(name)).unwrap()
}
