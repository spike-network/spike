//! End-to-end contract for the reusable control API client and `spike status`.

use serde_json::Value;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

const STATUS_BODY: &str = r#"{
  "schema_version": 1,
  "ok": true,
  "profile": "/etc/spike/profile.conf",
  "loaded_at_unix": 1775030400,
  "groups": 2,
  "leaves": 4,
  "rules": 6,
  "geoip_loaded": false,
  "dns_servers": ["1.1.1.1:53"],
  "features": [
    {"name":"mitm","label":"MitM","enabled":true,"mutable":true,"available":true}
  ]
}"#;

const STATUS_WITH_REFRESH_BODY: &str = r#"{
  "schema_version": 1,
  "ok": true,
  "profile": "/etc/spike/profile.conf",
  "loaded_at_unix": 1775030400,
  "groups": 2,
  "leaves": 4,
  "rules": 6,
  "geoip_loaded": false,
  "dns_servers": ["1.1.1.1:53"],
  "features": [
    {"name":"mitm","label":"MitM","enabled":true,"mutable":true,"available":true},
    {"name":"scripting","label":"Scripting","enabled":false,"mutable":true,"available":false}
  ],
  "gateway": {
    "forwarding_enabled": true,
    "interfaces": ["eth0"],
    "restricted_to_lan": true,
    "client_restriction": "explicit",
    "client_cidrs": ["192.168.50.0/24"]
  },
  "provider_refresh": {
    "enabled": true,
    "policy_providers": 2,
    "ruleset_providers": 1,
    "interval_seconds": 3600,
    "next_attempt_unix": 1775034000,
    "refreshing": false,
    "backoff_seconds": 30,
    "last_attempt_unix": 1775030400,
    "last_success_unix": 1775030300,
    "last_result": "error",
    "attempts_total": 5,
    "successes_total": 4,
    "failures_total": 1,
    "consecutive_failures": 1
  }
}"#;

struct MockApi {
    base_url: String,
    request: Receiver<String>,
    thread: Option<JoinHandle<()>>,
}

impl MockApi {
    fn start(status: &str, body: &str) -> Self {
        Self::start_delayed(status, body, Duration::ZERO)
    }

    fn start_delayed(status: &str, body: &str, delay: Duration) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let status = status.to_string();
        let body = body.to_string();
        let (sender, request) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request_bytes = Vec::new();
            loop {
                let mut chunk = [0u8; 1024];
                let read = stream.read(&mut chunk).unwrap();
                if read == 0 {
                    break;
                }
                request_bytes.extend_from_slice(&chunk[..read]);
                if request_bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            sender
                .send(String::from_utf8(request_bytes).unwrap())
                .unwrap();
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
        });
        Self {
            base_url: format!("http://{address}"),
            request,
            thread: Some(thread),
        }
    }

    fn finish(mut self) -> String {
        let request = self.request.recv_timeout(Duration::from_secs(5)).unwrap();
        self.thread.take().unwrap().join().unwrap();
        request
    }
}

impl Drop for MockApi {
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct RunningSpike {
    child: Child,
    profile: PathBuf,
    base_url: String,
    mixed_port: u16,
}

impl RunningSpike {
    fn start() -> Self {
        spike_core::runtime::ensure_rustls_provider();
        let listeners: Vec<_> = (0..2)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
            .collect();
        let ports: Vec<_> = listeners
            .iter()
            .map(|listener| listener.local_addr().unwrap().port())
            .collect();
        drop(listeners);
        let mixed_port = ports[0];
        let api_port = ports[1];
        let profile = std::env::temp_dir().join(format!(
            "spike-status-cli-{}-{}-{}.conf",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(
            &profile,
            "[General]\nloglevel = error\nhttp-api = control-secret@127.0.0.1:1\n\
             [Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let child = spike_command()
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
            mixed_port,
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
}

impl Drop for RunningSpike {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

fn spike(args: &[&str]) -> Output {
    spike_command().args(args).output().unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn status_supports_bearer_auth_and_json_output() {
    let server = MockApi::start("200 OK", STATUS_BODY);
    let output = spike(&[
        "status",
        "--url",
        &server.base_url,
        "--bearer",
        "bearer-secret",
        "--timeout",
        "2",
        "--json",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["profile"], "/etc/spike/profile.conf");
    assert_eq!(json["rules"], 6);
    assert_eq!(json["features"][0]["name"], "mitm");
    assert_eq!(json["features"][0]["enabled"], true);

    let request = server.finish();
    assert!(
        request.starts_with("GET /spike/status HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(
        request
            .to_ascii_lowercase()
            .contains("authorization: bearer bearer-secret\r\n"),
        "{request}"
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("bearer-secret"));
    assert!(!stderr(&output).contains("bearer-secret"));
}

#[test]
fn status_queries_the_real_authenticated_runtime_endpoint() {
    let runtime = RunningSpike::start();
    let output = spike(&[
        "status",
        "--url",
        &runtime.base_url,
        "--bearer",
        "control-secret",
        "--json",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let status: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status["schema_version"], 1);
    assert_eq!(status["ok"], true);
    assert_eq!(status["profile"], runtime.profile.display().to_string());
    assert!(
        status["features"]
            .as_array()
            .is_some_and(|features| { features.iter().any(|feature| feature["name"] == "mitm") })
    );
    let listeners = status["listeners"]
        .as_array()
        .expect("status.listeners should be present");
    assert!(
        listeners.iter().any(|listener| {
            listener["kind"] == "mixed"
                && listener["address"]
                    .as_str()
                    .is_some_and(|address| address.ends_with(&format!(":{}", runtime.mixed_port)))
        }),
        "expected mixed listener on :{} in {listeners:?}",
        runtime.mixed_port
    );
}

#[test]
fn readiness_is_authenticated_and_keeps_health_as_liveness() {
    let runtime = RunningSpike::start();
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();

    let unauthenticated = client
        .get(format!("{}/spike/ready", runtime.base_url))
        .send()
        .unwrap();
    assert_eq!(unauthenticated.status(), reqwest::StatusCode::UNAUTHORIZED);

    let health_response = client
        .get(format!("{}/health", runtime.base_url))
        .bearer_auth("control-secret")
        .send()
        .unwrap();
    let health: Value = serde_json::from_reader(health_response).unwrap();
    assert_eq!(health, serde_json::json!({ "ok": true }));

    let readiness = (0..100)
        .find_map(|_| {
            let response = client
                .get(format!("{}/spike/ready", runtime.base_url))
                .bearer_auth("control-secret")
                .send()
                .unwrap();
            if response.status() == reqwest::StatusCode::OK {
                Some(serde_json::from_reader::<_, Value>(response).unwrap())
            } else {
                assert_eq!(response.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
                std::thread::sleep(Duration::from_millis(10));
                None
            }
        })
        .expect("runtime never became ready");
    assert_eq!(readiness["schema_version"], 1);
    assert_eq!(readiness["ok"], true);
    assert_eq!(readiness["status"], "ready");
    assert_eq!(readiness["revision"], 1);
    assert_eq!(readiness["checks"][0]["name"], "snapshot");
    assert_eq!(readiness["checks"][1]["name"], "runtime");
    assert_eq!(readiness["checks"][2]["name"], "listeners");
    assert_eq!(readiness["checks"][2]["expected"], 1);
    assert_eq!(readiness["checks"][2]["active"], 1);
    assert_eq!(readiness["checks"][3]["name"], "capture");
    assert_eq!(readiness["checks"][3]["expected"], 0);
}

#[test]
fn status_supports_basic_auth_and_text_output() {
    let server = MockApi::start("200 OK", STATUS_WITH_REFRESH_BODY);
    let output = spike(&[
        "status",
        "--api-url",
        &server.base_url,
        "--basic",
        "admin:basic-secret",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(text.contains("status: running\n"), "{text}");
    assert!(
        text.contains("profile: /etc/spike/profile.conf\n"),
        "{text}"
    );
    assert!(text.contains("dns_servers: 1.1.1.1:53\n"), "{text}");
    assert!(text.contains("feature mitm: on\n"), "{text}");
    assert!(
        text.contains("feature scripting: off (unavailable)\n"),
        "{text}"
    );
    assert!(text.contains("gateway_forwarding: true\n"), "{text}");
    assert!(text.contains("gateway_interfaces: eth0\n"), "{text}");
    assert!(
        text.contains("gateway_clients: 192.168.50.0/24 (explicit)\n"),
        "{text}"
    );
    assert!(
        text.contains("provider_refresh: enabled policy=2 ruleset=1 refreshing=false\n"),
        "{text}"
    );
    assert!(
        text.contains(
            "provider_refresh_metrics: attempts=5 successes=4 failures=1 consecutive_failures=1\n"
        ),
        "{text}"
    );
    assert!(
        text.contains("provider_refresh_backoff_seconds: 30\n"),
        "{text}"
    );
    assert!(
        text.contains("provider_refresh_last_result: error\n"),
        "{text}"
    );
    assert!(
        text.contains("provider_refresh_last_attempt_unix: 1775030400\n"),
        "{text}"
    );
    assert!(
        text.contains("provider_refresh_last_success_unix: 1775030300\n"),
        "{text}"
    );

    let request = server.finish();
    assert!(
        request.to_ascii_lowercase().contains(
            "authorization: basic ywrtaW46YmFzaWMtc2VjcmV0"
                .to_ascii_lowercase()
                .as_str()
        ),
        "{request}"
    );
    assert!(!text.contains("basic-secret"));
    assert!(!stderr(&output).contains("basic-secret"));
}

#[test]
fn status_exit_codes_distinguish_auth_unavailable_and_api_errors() {
    for (http_status, body, expected_exit, expected_error) in [
        ("401 Unauthorized", "", 4, "authentication failed"),
        ("503 Service Unavailable", "", 3, "unavailable"),
        (
            "500 Internal Server Error",
            r#"{"error":"mock failure"}"#,
            5,
            "mock failure",
        ),
    ] {
        let server = MockApi::start(http_status, body);
        let output = spike(&["status", "--url", &server.base_url]);
        assert_eq!(
            output.status.code(),
            Some(expected_exit),
            "{}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains(expected_error),
            "{}",
            stderr(&output)
        );
        server.finish();
    }
}

#[test]
fn status_timeout_is_reported_as_unavailable() {
    let server = MockApi::start_delayed("200 OK", STATUS_BODY, Duration::from_millis(1_250));
    let output = spike(&["status", "--url", &server.base_url, "--timeout", "1"]);
    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("request timed out"),
        "{}",
        stderr(&output)
    );
    server.finish();
}

#[test]
fn connections_reuses_auth_timeout_and_legacy_endpoint_url() {
    let body = r#"{"live":[],"recent":[]}"#;
    let server = MockApi::start("200 OK", body);
    let endpoint = format!("{}/connections", server.base_url);
    let output = spike(&[
        "connections",
        "--url",
        &endpoint,
        "--bearer",
        "connection-secret",
        "--timeout",
        "2",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["live"], serde_json::json!([]));

    let request = server.finish();
    assert!(
        request.starts_with("GET /spike/connections HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(
        request
            .to_ascii_lowercase()
            .contains("authorization: bearer connection-secret\r\n"),
        "{request}"
    );
}

/// Spike command with cache and state redirected to a private per-process
/// directory, so tests never read or write the developer's real directories.
fn spike_command() -> std::process::Command {
    let root = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("xdg-{}", std::process::id()));
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_spike"));
    command
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("XDG_STATE_HOME", root.join("state"));
    command
}
