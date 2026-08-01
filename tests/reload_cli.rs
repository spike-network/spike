//! End-to-end contract for revisioned, transactional runtime reloads.

use serde_json::Value;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CONTROL_PASSWORD: &str = "control-secret";

struct RunningSpike {
    child: Child,
    profile: PathBuf,
    base_url: String,
}

impl RunningSpike {
    fn start() -> Self {
        let listeners: Vec<_> = (0..2)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
            .collect();
        let ports: Vec<_> = listeners
            .iter()
            .map(|listener| listener.local_addr().unwrap().port())
            .collect();
        drop(listeners);

        let profile = std::env::temp_dir().join(format!(
            "spike-reload-cli-{}-{}.conf",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(
            &profile,
            format!(
                "[General]\nloglevel = error\nhttp-api = {CONTROL_PASSWORD}@127.0.0.1:1\n\
                 [Rule]\nDOMAIN,keep.test,REJECT\nFINAL,DIRECT\n"
            ),
        )
        .unwrap();

        let mixed_port = ports[0];
        let api_port = ports[1];
        let child = Command::new(env!("CARGO_BIN_EXE_spike"))
            .args([
                "run",
                "--file",
                profile.to_str().unwrap(),
                "--listen",
                "127.0.0.1",
                "--mixed-port",
                &mixed_port.to_string(),
                "--api-port",
                &api_port.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, api_port));
        let mut runtime = Self {
            child,
            profile,
            base_url: format!("http://{address}"),
        };
        for _ in 0..200 {
            if TcpStream::connect(address).is_ok() {
                return runtime;
            }
            if let Some(status) = runtime.child.try_wait().unwrap() {
                panic!("Spike exited before control API startup: {status}");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("Spike control API on {address} did not become ready");
    }

    fn cli(&self, command: &str, extra: &[&str]) -> Output {
        let mut args = vec![
            command,
            "--url",
            self.base_url.as_str(),
            "--bearer",
            CONTROL_PASSWORD,
        ];
        args.extend_from_slice(extra);
        Command::new(env!("CARGO_BIN_EXE_spike"))
            .args(args)
            .output()
            .unwrap()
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
            .get(format!("{}/rules/match", self.base_url))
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
}

impl Drop for RunningSpike {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn reload_reports_revisions_and_keeps_the_previous_snapshot_on_failure() {
    let runtime = RunningSpike::start();
    let initial = runtime.status();
    assert_eq!(initial["revision"], 1);
    assert_eq!(initial["rules"], 2);
    assert_eq!(runtime.matched_policy("keep.test"), "REJECT");

    let json_reload = runtime.cli("reload", &["--json"]);
    assert!(json_reload.status.success(), "{}", stderr(&json_reload));
    let json: Value = serde_json::from_slice(&json_reload.stdout).unwrap();
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["revision"], 2);
    assert_eq!(json["rules"], 2);
    assert!(json["message"].as_str().unwrap().starts_with("reloaded "));

    let text_reload = runtime.cli("reload", &[]);
    assert!(text_reload.status.success(), "{}", stderr(&text_reload));
    let text = String::from_utf8_lossy(&text_reload.stdout);
    assert!(text.contains("reload: ok\n"), "{text}");
    assert!(text.contains("revision: 3\n"), "{text}");

    std::fs::write(
        &runtime.profile,
        "#!include spike-reload-intentionally-missing.conf\n",
    )
    .unwrap();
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
    assert_eq!(after_failure["rules"], 2);
    assert_eq!(runtime.matched_policy("keep.test"), "REJECT");
}
