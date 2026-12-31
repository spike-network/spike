//! End-to-end contract for revisioned, transactional runtime reloads.

#[path = "../support/runtime.rs"]
mod runtime;

#[cfg(unix)]
use runtime::spike_binary;
use runtime::{RunningSpike as SharedRunningSpike, TempRoot, reserve_port, stderr};
use serde_json::Value;
use std::net::{Ipv4Addr, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

const CONTROL_PASSWORD: &str = "control-secret";
static RUNTIME_LOCK: Mutex<()> = Mutex::new(());

struct RunningSpike {
    _runtime_lock: MutexGuard<'static, ()>,
    inner: SharedRunningSpike,
    profile: PathBuf,
    base_url: String,
    candidate_wifi_port: u16,
    #[cfg(unix)]
    socket: PathBuf,
}

impl RunningSpike {
    fn start() -> Self {
        // Both tests reserve several ephemeral ports before spawning a child.
        // Keep one runtime active at a time so parallel test threads cannot
        // release and then claim the same port during that handoff window.
        let runtime_lock = RUNTIME_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let candidate_wifi_port = reserve_port();
        let root = TempRoot::new("srl");
        #[cfg(unix)]
        let socket = root.profile_path().with_extension("sock");
        let builder = SharedRunningSpike::builder("srl")
            .root(root)
            .profile(format!(
                "[General]\nloglevel = error\nhttp-api = {CONTROL_PASSWORD}@127.0.0.1:1\n\
                 encrypted-dns-server = http://127.0.0.1:9/dns-query\n\
                 encrypted-dns-follow-outbound-mode = false\n\
                 [Proxy]\nUnused = http, 127.0.0.1, 9, username=user, password=outbound-secret\n\
                 [Rule]\nDOMAIN,keep.test,REJECT\nFINAL,DIRECT\n"
            ))
            .no_profile_watch()
            .bearer(CONTROL_PASSWORD);
        #[cfg(unix)]
        let builder = builder.api_socket(&socket);
        let inner = builder.start();
        let profile = inner.profile_path().to_path_buf();
        let base_url = inner.base_url().to_string();
        Self {
            _runtime_lock: runtime_lock,
            inner,
            profile,
            base_url,
            candidate_wifi_port,
            #[cfg(unix)]
            socket,
        }
    }

    fn cli(&self, command: &str, extra: &[&str]) -> Output {
        let mut args = vec![command];
        args.extend_from_slice(extra);
        self.inner.cli(&args)
    }

    #[cfg(unix)]
    fn cli_socket(&self, command: &str, extra: &[&str]) -> Output {
        let mut args = vec![
            command,
            "--socket",
            self.socket.to_str().unwrap(),
            "--bearer",
            CONTROL_PASSWORD,
        ];
        args.extend_from_slice(extra);
        Command::new(spike_binary()).args(args).output().unwrap()
    }

    fn status(&self) -> Value {
        let output = self.cli("status", &["--json"]);
        assert!(output.status.success(), "{}", stderr(&output));
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn matched_policy(&self, host: &str) -> String {
        let response = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(2))
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("{}/spike/rules/match", self.base_url))
            .query(&[("host", host), ("port", "443")])
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .unwrap();
        let response: Value = serde_json::from_str(&response).unwrap();
        response["policy"].as_str().unwrap().to_string()
    }

    fn authorized_with(&self, password: &str) -> bool {
        reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(2))
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("{}/spike/status", self.base_url))
            .bearer_auth(password)
            .send()
            .is_ok_and(|response| response.status().is_success())
    }

    fn outbound(&self, args: &[&str]) -> Output {
        let mut command_args = vec!["outbound"];
        command_args.extend_from_slice(args);
        command_args.push("--json");
        self.inner.cli(&command_args)
    }
}

#[test]
fn reload_reports_revisions_and_keeps_the_previous_snapshot_on_failure() {
    let runtime = RunningSpike::start();
    let initial = runtime.status();
    assert_eq!(initial["revision"], 1);
    assert_eq!(initial["rules"], 2);
    assert_eq!(runtime.matched_policy("keep.test"), "REJECT");

    let preview = runtime.cli("reload", &["--preview", "--json"]);
    assert!(preview.status.success(), "{}", stderr(&preview));
    let preview: Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(preview["schema_version"], 1);
    assert_eq!(preview["classification"], "no_change");
    assert_eq!(preview["current_revision"], 1);
    assert_eq!(preview["candidate_revision"], 2);
    assert_eq!(runtime.status()["revision"], 1);

    #[cfg(unix)]
    {
        let socket_preview = runtime.cli_socket("reload", &["--preview"]);
        assert!(
            socket_preview.status.success(),
            "{}",
            stderr(&socket_preview)
        );
        let text = String::from_utf8_lossy(&socket_preview.stdout);
        assert!(text.contains("classification: no_change"), "{text}");
        assert_eq!(runtime.status()["revision"], 1);
    }

    std::fs::write(
        &runtime.profile,
        format!(
            "[General]\nloglevel = error\nhttp-api = next-secret@0.0.0.0:1\n\
             encrypted-dns-server = http://127.0.0.1:9/dns-query\n\
             encrypted-dns-follow-outbound-mode = false\n\
             allow-wifi-access = true\nwifi-access-http-port = {}\n\
             [Proxy]\nUnused = http, 127.0.0.1, 9, username=user, password=outbound-secret\n\
             [Port Forwarding]\n127.0.0.1:{} service.example.test:443 policy=DIRECT\n\
             [Rule]\nDOMAIN,keep.test,REJECT\nFINAL,DIRECT\n",
            runtime.candidate_wifi_port, runtime.candidate_wifi_port
        ),
    )
    .unwrap();
    let listener_preview = runtime.cli("reload", &["--preview", "--json"]);
    assert!(
        listener_preview.status.success(),
        "{}",
        stderr(&listener_preview)
    );
    let listener_preview: Value = serde_json::from_slice(&listener_preview.stdout).unwrap();
    assert_eq!(listener_preview["classification"], "mixed");
    assert!(
        listener_preview["hot_applied"]
            .as_array()
            .unwrap()
            .iter()
            .any(|change| change["field"] == "listeners.port_forwarding")
    );
    assert!(
        listener_preview["hot_applied"]
            .as_array()
            .unwrap()
            .iter()
            .any(|change| change["field"] == "listeners.data")
    );
    assert!(
        listener_preview["restart_required"]
            .as_array()
            .unwrap()
            .iter()
            .any(|change| change["field"] == "control.authentication")
    );
    assert_eq!(runtime.status()["revision"], 1);

    std::fs::write(
        &runtime.profile,
        format!(
            "[General]\nloglevel = error\nhttp-api = next-secret@0.0.0.0:1\n\
             encrypted-dns-server = http://127.0.0.1:9/dns-query\n\
             encrypted-dns-follow-outbound-mode = true\n\
             allow-wifi-access = true\nwifi-access-http-port = {}\n\
             [Proxy]\nUnused = http, 127.0.0.1, 9, username=user, password=outbound-next-secret\n\
             [Rule]\nDOMAIN,keep.test,REJECT\nDOMAIN,new.test,REJECT\nFINAL,DIRECT\n",
            runtime.candidate_wifi_port
        ),
    )
    .unwrap();
    let mixed_preview = runtime.cli("reload", &["--preview", "--json"]);
    assert!(mixed_preview.status.success(), "{}", stderr(&mixed_preview));
    let preview_text = String::from_utf8_lossy(&mixed_preview.stdout);
    assert!(!preview_text.contains(CONTROL_PASSWORD));
    assert!(!preview_text.contains("next-secret"));
    assert!(!preview_text.contains("outbound-secret"));
    let mixed_preview: Value = serde_json::from_slice(&mixed_preview.stdout).unwrap();
    assert_eq!(mixed_preview["classification"], "mixed");
    assert!(
        mixed_preview["hot_applied"]
            .as_array()
            .unwrap()
            .iter()
            .any(|change| change["field"] == "snapshot.rules")
    );
    assert!(
        mixed_preview["hot_applied"]
            .as_array()
            .unwrap()
            .iter()
            .any(|change| change["field"] == "snapshot.outbounds")
    );
    assert!(
        mixed_preview["hot_applied"]
            .as_array()
            .unwrap()
            .iter()
            .any(|change| change["field"] == "snapshot.dns")
    );
    assert!(
        mixed_preview["hot_applied"]
            .as_array()
            .unwrap()
            .iter()
            .any(|change| change["field"] == "listeners.data")
    );
    assert!(
        mixed_preview["restart_required"]
            .as_array()
            .unwrap()
            .iter()
            .any(|change| change["field"] == "control.authentication")
    );
    assert!(
        !mixed_preview["restart_required"]
            .as_array()
            .unwrap()
            .iter()
            .any(|change| change["field"] == "listeners.data")
    );
    assert_eq!(runtime.status()["revision"], 1);
    assert_eq!(runtime.matched_policy("new.test"), "DIRECT");

    let json_reload = runtime.cli("reload", &["--json"]);
    assert!(json_reload.status.success(), "{}", stderr(&json_reload));
    let json: Value = serde_json::from_slice(&json_reload.stdout).unwrap();
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["revision"], 2);
    assert_eq!(json["rules"], 3);
    assert_eq!(json["classification"], "mixed");
    assert!(!json["restart_required"].as_array().unwrap().is_empty());
    assert!(json["message"].as_str().unwrap().starts_with("reloaded "));
    assert_eq!(runtime.matched_policy("new.test"), "REJECT");
    assert!(runtime.authorized_with(CONTROL_PASSWORD));
    assert!(!runtime.authorized_with("next-secret"));
    assert!(
        TcpStream::connect((Ipv4Addr::LOCALHOST, runtime.candidate_wifi_port)).is_ok(),
        "wifi data listener should be hot-applied"
    );

    let text_reload = runtime.cli("reload", &[]);
    assert!(text_reload.status.success(), "{}", stderr(&text_reload));
    let text = String::from_utf8_lossy(&text_reload.stdout);
    assert!(text.contains("reload: ok\n"), "{text}");
    assert!(text.contains("revision: 3\n"), "{text}");
    assert!(text.contains("restart_required:"), "{text}");

    std::fs::write(
        &runtime.profile,
        "#!include spike-reload-intentionally-missing.conf\n",
    )
    .unwrap();
    let invalid_preview = runtime.cli("reload", &["--preview", "--json"]);
    assert_eq!(
        invalid_preview.status.code(),
        Some(5),
        "{}",
        stderr(&invalid_preview)
    );
    let invalid: Value = serde_json::from_slice(&invalid_preview.stdout).unwrap();
    assert_eq!(invalid["classification"], "invalid");
    assert_eq!(invalid["current_revision"], 3);
    assert_eq!(
        invalid["errors"][0]["code"],
        "profile.include_outside_section"
    );
    assert_eq!(invalid["errors"][0]["args"]["line"], "1");
    assert!(
        !String::from_utf8_lossy(&invalid_preview.stdout)
            .contains("spike-reload-intentionally-missing")
    );
    assert_eq!(runtime.status()["revision"], 3);

    let failed_reload = runtime.cli("reload", &[]);
    assert_eq!(
        failed_reload.status.code(),
        Some(5),
        "{}",
        stderr(&failed_reload)
    );
    assert!(stderr(&failed_reload).contains("reload"));

    let after_failure = runtime.status();
    assert_eq!(after_failure["revision"], 3);
    assert_eq!(after_failure["rules"], 3);
    assert_eq!(runtime.matched_policy("keep.test"), "REJECT");
}

#[test]
fn outbound_mode_bypasses_rules_and_survives_compatible_reload() {
    let runtime = RunningSpike::start();

    let initial = runtime.outbound(&["get"]);
    assert!(initial.status.success(), "{}", stderr(&initial));
    let initial: Value = serde_json::from_slice(&initial.stdout).unwrap();
    assert_eq!(initial["mode"], "rule");
    assert_eq!(runtime.matched_policy("keep.test"), "REJECT");

    let direct = runtime.outbound(&["set", "direct"]);
    assert!(direct.status.success(), "{}", stderr(&direct));
    assert_eq!(runtime.matched_policy("keep.test"), "DIRECT");

    let preset = runtime.outbound(&["set", "direct", "--policy", "Unused"]);
    assert!(preset.status.success(), "{}", stderr(&preset));
    let preset: Value = serde_json::from_slice(&preset.stdout).unwrap();
    assert_eq!(preset["mode"], "direct");
    assert_eq!(preset["global_policy"], "Unused");
    assert_eq!(runtime.matched_policy("keep.test"), "DIRECT");

    let policy = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args([
            "global-policy",
            "set",
            "Unused",
            "--url",
            runtime.base_url.as_str(),
            "--bearer",
            CONTROL_PASSWORD,
            "--raw",
        ])
        .output()
        .unwrap();
    assert!(policy.status.success(), "{}", stderr(&policy));
    let policy: Value = serde_json::from_slice(&policy.stdout).unwrap();
    assert_eq!(policy["mode"], "direct");
    assert_eq!(policy["policy"], "Unused");
    assert_eq!(runtime.matched_policy("keep.test"), "DIRECT");

    let invalid = runtime.outbound(&["set", "global", "--policy", "Missing"]);
    assert_eq!(invalid.status.code(), Some(5), "{}", stderr(&invalid));
    let folded = runtime.outbound(&["set", "global", "--policy", "unused"]);
    assert_eq!(folded.status.code(), Some(5), "{}", stderr(&folded));

    let global = runtime.outbound(&["set", "global", "--policy", "Unused"]);
    assert!(global.status.success(), "{}", stderr(&global));
    let global: Value = serde_json::from_slice(&global.stdout).unwrap();
    assert_eq!(global["global_policy"], "Unused");
    assert_eq!(runtime.matched_policy("keep.test"), "Unused");

    let reload = runtime.cli("reload", &["--json"]);
    assert!(reload.status.success(), "{}", stderr(&reload));
    let retained = runtime.outbound(&["get"]);
    let retained: Value = serde_json::from_slice(&retained.stdout).unwrap();
    assert_eq!(retained["mode"], "global");
    assert_eq!(retained["global_policy"], "Unused");

    std::fs::write(
        &runtime.profile,
        format!(
            "[General]\nloglevel = error\nhttp-api = {CONTROL_PASSWORD}@127.0.0.1:1\n\
             encrypted-dns-server = http://127.0.0.1:9/dns-query\n\
             encrypted-dns-follow-outbound-mode = false\n\
             [Rule]\nDOMAIN,keep.test,REJECT\nFINAL,DIRECT\n"
        ),
    )
    .unwrap();
    let reload = runtime.cli("reload", &["--json"]);
    assert!(reload.status.success(), "{}", stderr(&reload));
    let fallback = runtime.outbound(&["get"]);
    let fallback: Value = serde_json::from_slice(&fallback.stdout).unwrap();
    assert_eq!(fallback["mode"], "rule");
    assert!(fallback.get("global_policy").is_none());
    assert_eq!(runtime.matched_policy("keep.test"), "REJECT");
}

#[test]
fn local_control_clients_are_not_banned_after_bad_passwords() {
    let runtime = RunningSpike::start();
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(2))
        .no_proxy()
        .build()
        .unwrap();
    for _ in 0..6 {
        let response = client
            .get(format!("{}/spike/status", runtime.base_url))
            .bearer_auth("wrong-password")
            .send()
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
    }
    let security = |action: &str| {
        Command::new(env!("CARGO_BIN_EXE_spike"))
            .args([
                "security",
                "ban",
                action,
                "--url",
                runtime.base_url.as_str(),
                "--bearer",
                CONTROL_PASSWORD,
                "--raw",
            ])
            .output()
            .unwrap()
    };
    let list = security("list");
    assert!(list.status.success(), "{}", stderr(&list));
    let bans: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert!(bans["bans"].as_array().unwrap().is_empty());
    let clear = security("clear");
    assert!(clear.status.success(), "{}", stderr(&clear));
    let cleared: Value = serde_json::from_slice(&clear.stdout).unwrap();
    assert_eq!(cleared["cleared"], 0);
}
