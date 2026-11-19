//! End-to-end contract for runtime group list, selection, and probes.

use serde_json::Value;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CONTROL_PASSWORD: &str = "control-secret";

struct ProbeServer {
    url: String,
    expected_requests: usize,
    thread: Option<JoinHandle<usize>>,
}

impl ProbeServer {
    fn start(expected_requests: usize) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let thread = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut served = 0;
            while served < expected_requests && Instant::now() < deadline {
                let (mut stream, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(error) => panic!("probe accept failed: {error}"),
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = Vec::new();
                loop {
                    let mut chunk = [0u8; 1024];
                    let read = stream.read(&mut chunk).unwrap();
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&chunk[..read]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                assert!(request.starts_with(b"HEAD /generate_204 HTTP/1.1\r\n"));
                stream
                    .write_all(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .unwrap();
                served += 1;
            }
            served
        });
        Self {
            url: format!("http://{address}/generate_204"),
            expected_requests,
            thread: Some(thread),
        }
    }

    fn finish(mut self) {
        let served = self.thread.take().unwrap().join().unwrap();
        assert_eq!(served, self.expected_requests);
    }
}

impl Drop for ProbeServer {
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct RunningSpike {
    child: Child,
    profile: PathBuf,
    state_root: PathBuf,
    base_url: String,
}

impl RunningSpike {
    fn start(probe_url: &str) -> Self {
        let listeners: Vec<_> = (0..2)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
            .collect();
        let ports: Vec<_> = listeners
            .iter()
            .map(|listener| listener.local_addr().unwrap().port())
            .collect();
        drop(listeners);

        let profile = std::env::temp_dir().join(format!(
            "spike-group-cli-{}-{}.conf",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let state_root = profile.with_extension("state");
        std::fs::write(
            &profile,
            format!(
                "[General]\nloglevel = error\nhttp-api = {CONTROL_PASSWORD}@127.0.0.1:1\n\
                 proxy-test-url = {probe_url}\n\
                 [Proxy]\nA = http, 127.0.0.1, 8001\nB = http, 127.0.0.1, 8002\n\
                 [Proxy Group]\nZulu = select, DIRECT\n\
                 Ops = select, DIRECT, REJECT\n\
                 Fast = url-test, A, B\n\
                 Home = fallback, A, B\n\
                 Adaptive = smart, A, B\n\
                 Balance = load-balance, A, B\n\
                 Alpha = select, DIRECT, hidden=true\n\
                 [Rule]\nFINAL,DIRECT\n"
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
            .env("XDG_STATE_HOME", &state_root)
            .env(
                "XDG_CACHE_HOME",
                std::path::Path::new(&state_root).join("cache-home"),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, api_port));
        let mut runtime = Self {
            child,
            profile,
            state_root,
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
}

impl Drop for RunningSpike {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
        let _ = std::fs::remove_dir_all(&self.state_root);
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn runtime_group_commands_list_select_and_probe_members() {
    let probe = ProbeServer::start(2);
    let runtime = RunningSpike::start(&probe.url);

    let list = runtime.group(&["list", "--json"]);
    assert!(list.status.success(), "{}", stderr(&list));
    let list: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list["schema_version"], 1);
    assert_eq!(list["revision"], 1);
    let groups = list["groups"].as_array().unwrap();
    let names: Vec<_> = groups
        .iter()
        .map(|group| group["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "Zulu", "Ops", "Fast", "Home", "Adaptive", "Balance", "Alpha"
        ]
    );
    assert_eq!(groups[0]["hidden"], false);
    assert_eq!(groups[1]["kind"], "select");
    assert_eq!(groups[1]["selected"], "DIRECT");
    assert_eq!(groups[6]["hidden"], true);

    let selection = runtime.group(&["select", "Ops", "REJECT", "--json"]);
    assert!(selection.status.success(), "{}", stderr(&selection));
    let selection: Value = serde_json::from_slice(&selection.stdout).unwrap();
    assert_eq!(selection["revision"], 1);
    assert_eq!(selection["group"], "Ops");
    assert_eq!(selection["member"], "REJECT");
    assert_eq!(selection["override_active"], false);

    for group in ["Fast", "Home", "Adaptive", "Balance"] {
        let selection = runtime.group(&["select", group, "B", "--json"]);
        assert!(selection.status.success(), "{}", stderr(&selection));
        let selection: Value = serde_json::from_slice(&selection.stdout).unwrap();
        assert_eq!(selection["group"], group);
        assert_eq!(selection["member"], "B");
        assert_eq!(selection["override_active"], true);

        let list = runtime.group(&["list", "--json"]);
        let list: Value = serde_json::from_slice(&list.stdout).unwrap();
        let listed = list["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|candidate| candidate["name"] == group)
            .unwrap();
        assert_eq!(listed["selected"], "B");
        assert_eq!(listed["override_member"], "B");

        let cleared = runtime.group(&["auto", group, "--json"]);
        assert!(cleared.status.success(), "{}", stderr(&cleared));
        let cleared: Value = serde_json::from_slice(&cleared.stdout).unwrap();
        assert_eq!(cleared["group"], group);
        assert_eq!(cleared["member"], "A");
        assert_eq!(cleared["override_active"], false);
    }

    let list = runtime.group(&["list"]);
    assert!(list.status.success(), "{}", stderr(&list));
    let list = String::from_utf8_lossy(&list.stdout);
    assert!(list.contains("Ops  type=select  selected=REJECT"), "{list}");

    let group_test = runtime.group(&["test", "Ops", "--json"]);
    assert_eq!(group_test.status.code(), Some(1), "{}", stderr(&group_test));
    let group_test: Value = serde_json::from_slice(&group_test.stdout).unwrap();
    assert_eq!(group_test["ok"], false);
    assert_eq!(group_test["results"][0]["member"], "DIRECT");
    assert_eq!(group_test["results"][0]["ok"], true);
    assert!(group_test["results"][0]["latency_ms"].is_number());
    assert_eq!(group_test["results"][1]["member"], "REJECT");
    assert_eq!(group_test["results"][1]["ok"], false);
    assert!(group_test["results"][1]["latency_ms"].is_number());
    assert!(
        group_test["results"][1]["error"]
            .as_str()
            .unwrap()
            .contains("reject")
    );

    let member_test = runtime.group(&["test", "Ops", "DIRECT"]);
    assert!(member_test.status.success(), "{}", stderr(&member_test));
    let member_test = String::from_utf8_lossy(&member_test.stdout);
    assert!(
        member_test.contains("DIRECT  status=ok  latency_ms="),
        "{member_test}"
    );

    let missing = runtime.group(&["test", "Ops", "Missing"]);
    assert_eq!(missing.status.code(), Some(5), "{}", stderr(&missing));
    assert!(stderr(&missing).contains("is not a member"));

    probe.finish();
}
