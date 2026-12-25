//! Real daemon coverage for Fake-IP generation, persistence and activation failures.

#[path = "../support/runtime.rs"]
mod runtime;

use reqwest::blocking::Client;
use runtime::{ReadyMode, RunningSpike as SharedRunningSpike};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

struct RunningSpike {
    inner: SharedRunningSpike,
    client: Client,
    mixed_port: u16,
}

impl RunningSpike {
    fn start() -> Self {
        let profile = "[General]\nhttp-api = mock-secret@127.0.0.1:1\nloglevel = error\n\
             ipv6 = true\nhijack-dns = 127.0.0.1:0\nread-etc-hosts = false\n\
             dns-server = 127.0.0.1:9\n[Rule]\nFINAL,DIRECT\n";
        let inner = SharedRunningSpike::builder("fake-ip-http")
            .profile_name("a.conf")
            .profile(profile)
            .file("b.conf", profile)
            .no_profile_watch()
            .ready_mode(ReadyMode::StatusHttp {
                bearer: Some("mock-secret".to_string()),
                check_profile: false,
            })
            .start();
        let mixed_port = inner.mixed_addr().unwrap().port();
        Self {
            inner,
            client: Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
            mixed_port,
        }
    }

    fn post(&self, path: &str, body: Value) -> Value {
        let response = self
            .client
            .post(format!("{}{path}", self.inner.base_url()))
            .bearer_auth("mock-secret")
            .header("Content-Type", "application/json")
            .body(serde_json::to_vec(&body).unwrap())
            .send()
            .unwrap();
        serde_json::from_slice(&response.bytes().unwrap()).unwrap()
    }

    fn status(&self) -> Value {
        let response = self
            .client
            .get(format!("{}/spike/status", self.inner.base_url()))
            .bearer_auth("mock-secret")
            .send()
            .unwrap();
        serde_json::from_slice(&response.bytes().unwrap()).unwrap()
    }

    fn addresses(&self, name: &str) -> [String; 2] {
        ["A", "AAAA"].map(|qtype| {
            let result = self.post(
                "/spike/dns/query",
                json!({"name": name, "qtype": qtype, "client": true}),
            );
            assert_eq!(result["ok"], true, "{result}");
            assert_eq!(result["source"], "fake-ip");
            result["addresses"][0].as_str().unwrap().to_string()
        })
    }

    fn switch(&self, name: &str) -> Value {
        self.post("/spike/profiles/switch", json!({"name": name}))
    }

    fn restart(&mut self) {
        self.inner.restart();
    }

    fn state_files(&self) -> BTreeSet<PathBuf> {
        std::fs::read_dir(self.inner.root_path().join("state/fake-ip"))
            .into_iter()
            .flatten()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "json")
                    && path.is_file()
            })
            .collect()
    }
}

#[test]
fn fake_ip_http_reload_switch_and_flush_restart_preserve_address_identity() {
    let mut runtime = RunningSpike::start();
    let first = runtime.addresses("first.example.test");
    assert_eq!(runtime.post("/spike/reload", json!({}))["ok"], true);
    assert_eq!(runtime.addresses("first.example.test"), first);
    assert_eq!(runtime.switch("b")["ok"], true);
    assert_eq!(runtime.addresses("first.example.test"), first);
    let second = runtime.addresses("second.example.test");
    assert_ne!(first[0], second[0]);
    assert_ne!(first[1], second[1]);
    assert_eq!(runtime.switch("a")["ok"], true);
    assert_eq!(runtime.addresses("first.example.test"), first);
    assert_eq!(runtime.addresses("second.example.test"), second);
    let flush = runtime.post("/spike/dns/flush", json!({}));
    assert_eq!(flush["ok"], true, "{flush}");
    assert_eq!(flush["fake_ip_entries_removed"], 4);
    // Explicit flush must durably quarantine addresses even before a graceful stop.
    runtime.restart();
    let after = runtime.addresses("after.example.test");
    for family in 0..2 {
        assert_ne!(after[family], first[family]);
        assert_ne!(after[family], second[family]);
    }
}

#[test]
fn fake_ip_failed_persistence_handoff_keeps_the_previous_runtime_usable() {
    let runtime = RunningSpike::start();
    let staged = runtime
        .inner
        .root_path()
        .join("state/fake-ip/.pending.json.tmp-test");
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    std::fs::write(&staged, b"{}").unwrap();
    assert!(
        !runtime.state_files().contains(&staged),
        "staged writes are not committed state"
    );
    std::fs::remove_file(staged).unwrap();
    let first = runtime.addresses("first.example.test");
    // Retiring a store settles its deferred writer, and activating a store
    // writes its state before the switch returns. After the directory is
    // cleared, the next switch therefore leaves only profile b's file.
    assert_eq!(runtime.switch("b")["ok"], true);
    assert_eq!(runtime.switch("a")["ok"], true);
    for file in runtime.state_files() {
        std::fs::remove_file(file).unwrap();
    }
    assert_eq!(runtime.switch("b")["ok"], true);
    let files: Vec<_> = runtime.state_files().into_iter().collect();
    let [b_file] = files.as_slice() else {
        panic!("activating profile b must write one state file: {files:?}");
    };
    let b_file = b_file.clone();
    assert_eq!(runtime.switch("a")["ok"], true);
    let revision = runtime.status()["revision"].clone();
    std::fs::remove_file(&b_file).unwrap();
    std::fs::create_dir(&b_file).unwrap();
    let failed = runtime.switch("b");
    assert_ne!(failed["ok"], true, "{failed}");
    assert!(failed.to_string().contains("fake-IP state"), "{failed}");
    let status = runtime.status();
    assert_eq!(status["revision"], revision);
    assert!(status["profile"].as_str().unwrap().ends_with("a.conf"));
    assert_eq!(runtime.addresses("first.example.test"), first);
    let after = runtime.addresses("after.example.test");
    assert_ne!(after[0], first[0]);
    assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, runtime.mixed_port)).is_ok());
    std::fs::remove_dir(&b_file).unwrap();
    assert_eq!(runtime.switch("b")["ok"], true);
    assert_eq!(runtime.addresses("after.example.test"), after);
}
