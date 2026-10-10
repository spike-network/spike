//! Real daemon coverage for Fake-IP generation, persistence and activation failures.

use reqwest::blocking::Client;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static NEXT_ROOT_ID: AtomicU64 = AtomicU64::new(0);

struct RunningSpike {
    root: PathBuf,
    child: Child,
    command: Command,
    client: Client,
    url: String,
    mixed_port: u16,
}

impl RunningSpike {
    fn start() -> Self {
        spike_core::runtime::ensure_rustls_provider();
        let api = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mixed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let api_port = api.local_addr().unwrap().port();
        let mixed_port = mixed.local_addr().unwrap().port();
        let root = std::env::temp_dir().join(format!(
            "fake-ip-http-{}-{:x}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_ROOT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&root).unwrap();
        for name in ["a", "b"] {
            std::fs::write(
                root.join(format!("{name}.conf")),
                "[General]\nhttp-api = mock-secret@127.0.0.1:1\nloglevel = error\n\
                 ipv6 = true\nhijack-dns = 127.0.0.1:0\nread-etc-hosts = false\n\
                 dns-server = 127.0.0.1:9\n[Rule]\nFINAL,DIRECT\n",
            )
            .unwrap();
        }
        let mut command = Command::new(env!("CARGO_BIN_EXE_spike"));
        command
            .args(["run", "--file"])
            .arg(root.join("a.conf"))
            .args([
                "--no-profile-watch",
                "--listen",
                "127.0.0.1",
                "--mixed-port",
                &mixed_port.to_string(),
                "--api-port",
                &api_port.to_string(),
            ])
            .arg("--state-dir")
            .arg(root.join("state"))
            .arg("--cache-dir")
            .arg(root.join("cache"))
            .arg("--runtime-dir")
            .arg(root.join("run"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        drop(api);
        drop(mixed);
        let child = command.spawn().unwrap();
        let mut runtime = Self {
            root,
            child,
            command,
            client: Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
            url: format!("http://127.0.0.1:{api_port}"),
            mixed_port,
        };
        runtime.wait_ready();
        runtime
    }

    fn wait_ready(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if self
                .client
                .get(format!("{}/spike/status", self.url))
                .bearer_auth("mock-secret")
                .send()
                .is_ok()
            {
                return;
            }
            assert!(
                self.child.try_wait().unwrap().is_none(),
                "daemon exited before startup"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("daemon did not start");
    }

    fn post(&self, path: &str, body: Value) -> Value {
        let response = self
            .client
            .post(format!("{}{path}", self.url))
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
            .get(format!("{}/spike/status", self.url))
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
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        self.child = self.command.spawn().unwrap();
        self.wait_ready();
    }

    fn state_files(&self) -> BTreeSet<PathBuf> {
        std::fs::read_dir(self.root.join("state/fake-ip"))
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

impl Drop for RunningSpike {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        std::fs::remove_dir_all(&self.root).unwrap();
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
    let staged = runtime.root.join("state/fake-ip/.pending.json.tmp-test");
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    std::fs::write(&staged, b"{}").unwrap();
    assert!(
        !runtime.state_files().contains(&staged),
        "staged writes are not committed state"
    );
    std::fs::remove_file(staged).unwrap();
    let first = runtime.addresses("first.example.test");
    let deadline = Instant::now() + Duration::from_secs(5);
    while runtime.state_files().is_empty() {
        assert!(Instant::now() < deadline, "first state was not persisted");
        std::thread::sleep(Duration::from_millis(20));
    }
    let original_files = runtime.state_files();
    assert_eq!(runtime.switch("b")["ok"], true);
    let b_file = runtime
        .state_files()
        .difference(&original_files)
        .next()
        .unwrap()
        .clone();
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
