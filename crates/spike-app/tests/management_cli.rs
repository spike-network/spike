use serde_json::Value;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

type DynamicResponse = Box<dyn Fn(&str) -> String + Send>;

struct MockApi {
    url: String,
    requests: Receiver<String>,
    worker: JoinHandle<()>,
    count: usize,
}

impl MockApi {
    fn start(responses: Vec<String>) -> Self {
        Self::start_dynamic(
            responses
                .into_iter()
                .map(|response| Box::new(move |_: &str| response.clone()) as DynamicResponse)
                .collect(),
        )
    }

    fn start_dynamic(responses: Vec<DynamicResponse>) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let count = responses.len();
        let (sender, requests) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            for response_for_request in responses {
                let deadline = Instant::now() + Duration::from_secs(15);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(Instant::now() < deadline, "CLI did not make a request");
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("accept failed: {error}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(15)))
                    .unwrap();
                let mut bytes = Vec::new();
                let mut header_end = None;
                loop {
                    let mut chunk = [0u8; 2048];
                    let size = stream.read(&mut chunk).unwrap();
                    assert!(size > 0, "client closed before sending the request");
                    bytes.extend_from_slice(&chunk[..size]);
                    if header_end.is_none() {
                        header_end = bytes
                            .windows(4)
                            .position(|part| part == b"\r\n\r\n")
                            .map(|index| index + 4);
                    }
                    if let Some(end) = header_end {
                        let headers = String::from_utf8_lossy(&bytes[..end]);
                        let length = headers
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|value| value.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if bytes.len() >= end + length {
                            break;
                        }
                    }
                }
                let request = String::from_utf8(bytes).unwrap();
                let response_body = response_for_request(&request);
                sender.send(request).unwrap();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                    response_body.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
            }
        });
        Self {
            url,
            requests,
            worker,
            count,
        }
    }

    fn finish(self) -> Vec<String> {
        let requests = (0..self.count)
            .map(|_| self.requests.recv_timeout(Duration::from_secs(15)).unwrap())
            .collect();
        self.worker.join().unwrap();
        requests
    }
}

#[test]
fn module_enable_uses_a_namespaced_task_and_boolean_changes() {
    let api = MockApi::start_dynamic(vec![
        Box::new(|_| r#"{"schema_version":1,"task_namespace":"runtime-one","tasks":[]}"#.into()),
        Box::new(|request| {
            let body: Value =
                serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(body["task_namespace"], "runtime-one");
            assert_eq!(body["changes"]["Ads"], true);
            serde_json::json!({
                "schema_version": 1,
                "id": body["id"],
                "task_namespace": "runtime-one",
                "status": "running",
                "started_at_unix_ms": 1
            })
            .to_string()
        }),
    ]);
    let output = run(&[
        "module",
        "enable",
        "Ads",
        "--no-follow",
        "--url",
        &api.url,
        "--json",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let task: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(task["status"], "running");
    let requests = api.finish();
    assert!(requests[0].starts_with("GET /spike/module-updates HTTP/1.1"));
    assert!(requests[1].starts_with("POST /spike/module-updates HTTP/1.1"));
}

#[test]
fn module_show_encodes_the_name_and_prints_loaded_sections_and_source() {
    let api = MockApi::start(vec![
        serde_json::json!({
            "ok": true,
            "module": {
                "name": "Mock Ads",
                "type": "local",
                "effective_enabled": true,
                "headers": [{"key": "name", "value": "Mock Ads"}],
                "argument_names": ["host"],
                "modified_unix": 1,
                "sections": [{"name": "Rule", "lines": ["DOMAIN,mock.example.test,REJECT"]}],
                "text": "#!name=Mock Ads\n[Rule]\nDOMAIN,{{{host}}},REJECT\n"
            }
        })
        .to_string(),
    ]);
    let output = run(&[
        "module", "show", "Mock Ads", "--source", "local", "--url", &api.url,
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.starts_with("Mock Ads (local, on)\n#!name=Mock Ads\narguments: host\n"));
    assert!(stdout.contains("[Rule]\n  DOMAIN,mock.example.test,REJECT\n--- source ---\n"));
    assert!(stdout.contains("DOMAIN,{{{host}}},REJECT"));
    let request = api.finish().remove(0);
    assert!(request.starts_with("GET /spike/modules/detail?name=Mock%20Ads&source=local HTTP/1.1"));
}

#[test]
fn module_list_prints_source_type_state_and_description() {
    let api = MockApi::start(vec![
        serde_json::json!({
            "ok": true,
            "enabled": ["Mock Ads"],
            "available": ["Mock Ads", "Mock Remote"],
            "modules": [
                {"name": "Mock Ads", "source": "local", "type": "local",
                 "effective_enabled": true, "description": "Blocks mock ads",
                 "headers": [{"key": "version", "value": "2"}], "modified_unix": 7,
                 "sections": [{"name": "Rule", "lines": ["a", "b"]}, {"name": "Host", "lines": ["c"]}]},
                {"name": "Mock Remote", "source": "installed", "type": "remote",
                 "effective_enabled": false, "shadowed": true, "load_error": "mock"}
            ]
        })
        .to_string(),
    ]);
    let output = run(&["module", "list", "--url", &api.url]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "[on]  Mock Ads (local, local) version=2 modified=7 sections=Rule:2,Host:1 - Blocks mock ads\n\
         [off] Mock Remote (installed, remote) [shadowed] error=mock\n"
    );
    assert!(api.finish()[0].starts_with("GET /spike/modules HTTP/1.1"));
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_spike"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn top_level_check_alias_uses_the_same_validator_as_check_command() {
    let profile = format!(
        "{}/../../testdata/fixtures/synthetic/run-mvp.conf",
        env!("CARGO_MANIFEST_DIR")
    );
    let existing = run(&["check", "-f", &profile]);
    assert!(existing.status.success());
    for flag in ["--check", "-c"] {
        let alias = run(&[flag, &profile]);
        assert_eq!(alias.status.code(), existing.status.code());
        assert_eq!(alias.stdout, existing.stdout);
        assert_eq!(alias.stderr, existing.stderr);
    }
    let help = run(&[]);
    assert!(!help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("Usage:"));
}

#[test]
fn remote_endpoint_reads_password_from_stdin_without_exposing_it_in_arguments() {
    let api = MockApi::start(vec![
        r#"{"ok":true,"interfaces":["en0"],"routers":[],"dns_servers":[],"warnings":[]}"#.into(),
    ]);
    let authority = api.url.strip_prefix("http://").unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args(["summary", "--remote", authority, "--password-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"secret\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("interfaces: en0"));
    let request = api.finish().remove(0);
    assert!(request.starts_with("GET /spike/summary HTTP/1.1"));
    assert!(
        request.contains("authorization: Bearer secret")
            || request.contains("Authorization: Bearer secret")
    );

    let output = run(&["summary", "--remote", "localhost:6158/extra"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("remote endpoint must be HOST:PORT"));
}

#[test]
fn global_remote_and_password_stdin_work_before_the_command() {
    let api = MockApi::start(vec![
        r#"{"ok":true,"interfaces":["en0"],"routers":[],"dns_servers":[],"warnings":[]}"#.into(),
    ]);
    let authority = api.url.strip_prefix("http://").unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args([
            "--remote",
            authority,
            "--password-stdin",
            "summary",
            "--raw",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"secret\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["interfaces"], serde_json::json!(["en0"]));
    let request = api.finish().remove(0);
    assert!(request.starts_with("GET /spike/summary HTTP/1.1"));
    assert!(request.contains("Bearer secret"));
}

#[test]
fn global_remote_rejects_conflicting_connection_options() {
    let output = run(&[
        "--remote",
        "127.0.0.1:6153",
        "summary",
        "--url",
        "http://127.0.0.1:6153",
    ]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--remote cannot be combined"));

    let output = run(&["--password-stdin", "summary", "--bearer", "another-secret"]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--password-stdin cannot be combined")
    );
}

#[test]
fn dump_summary_is_an_alias_for_top_level_summary() {
    let body = r#"{"ok":true,"interfaces":["en0"],"routers":[],"dns_servers":[],"warnings":[]}"#;
    let api = MockApi::start(vec![body.into(), body.into()]);
    let direct = run(&["summary", "--url", &api.url, "--json"]);
    let legacy = run(&["dump", "summary", "--url", &api.url, "--json"]);
    assert!(
        direct.status.success(),
        "{}",
        String::from_utf8_lossy(&direct.stderr)
    );
    assert!(
        legacy.status.success(),
        "{}",
        String::from_utf8_lossy(&legacy.stderr)
    );
    assert_eq!(legacy.stdout, direct.stdout);
    for request in api.finish() {
        assert!(request.starts_with("GET /spike/summary HTTP/1.1"));
    }
}

#[test]
fn global_raw_works_before_and_after_nested_commands() {
    let body = r#"{"ok":true,"interfaces":["en0"],"routers":[],"dns_servers":[],"warnings":[]}"#;
    let api = MockApi::start(vec![body.into(), body.into(), body.into(), body.into()]);
    for args in [
        vec!["--raw", "summary", "--url", &api.url],
        vec!["summary", "--raw", "--url", &api.url],
        vec!["--raw", "dump", "summary", "--url", &api.url],
        vec!["dump", "summary", "--raw", "--url", &api.url],
    ] {
        let output = run(&args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["interfaces"], serde_json::json!(["en0"]));
    }
    for request in api.finish() {
        assert!(request.starts_with("GET /spike/summary HTTP/1.1"));
    }
}

#[test]
fn remote_endpoint_uses_password_environment_fallback() {
    let api = MockApi::start(vec![
        r#"{"ok":true,"interfaces":[],"routers":[],"dns_servers":[],"warnings":[]}"#.into(),
    ]);
    let authority = api.url.strip_prefix("http://").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args(["summary", "-r", authority, "--json"])
        .env("SPIKE_CLI_PASSWORD", "env-secret")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let request = api.finish().remove(0);
    assert!(request.contains("Bearer env-secret"));
}

#[test]
fn remote_endpoint_without_password_fails_in_noninteractive_session() {
    let output = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args(["summary", "--remote", "127.0.0.1:1"])
        .env_remove("SPIKE_CLI_PASSWORD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--password-stdin or SPIKE_CLI_PASSWORD"),
        "{stderr}"
    );
}

#[test]
fn environment_aggregates_live_routing_groups_and_features() {
    let responses = [
        r#"{"schema_version":1,"ok":true,"revision":7,"profile":"Default.conf","loaded_at_unix":1,"groups":1,"leaves":1,"rules":1,"geoip_loaded":false,"dns_servers":[]}"#,
        r#"{"schema_version":1,"ok":true,"mode":"rule","global_policy":"Proxy"}"#,
        r#"{"schema_version":1,"ok":true,"revision":7,"groups":[{"name":"Proxy","kind":"select","members":["Node"],"selected":"Node"}]}"#,
        r#"{"schema_version":1,"ok":true,"features":[{"name":"rewrite","label":"Rewrite","enabled":true,"mutable":true,"available":true}]}"#,
    ];
    let api = MockApi::start(responses.iter().map(ToString::to_string).collect());
    let output = run(&["environment", "--url", &api.url, "--raw"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let environment: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(environment["profile"], "Default.conf");
    assert_eq!(environment["profile_revision"], 7);
    assert_eq!(environment["outbound"]["mode"], "rule");
    assert_eq!(environment["group_revision"], 7);
    assert_eq!(environment["group_selection"]["Proxy"], "Node");
    assert_eq!(environment["features"]["rewrite"], true);
    let requests = api.finish();
    for (request, path) in requests.iter().zip([
        "/spike/status",
        "/spike/outbound",
        "/spike/groups",
        "/spike/features",
    ]) {
        assert!(request.starts_with(&format!("GET {path} HTTP/1.1")));
    }

    let api = MockApi::start(responses.iter().map(ToString::to_string).collect());
    let output = run(&["environment", "--url", &api.url]);
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("mode: rule"), "{text}");
    assert!(text.contains("group Proxy: Node"), "{text}");
    assert!(text.contains("feature rewrite: on"), "{text}");
    api.finish();
}

#[test]
fn set_applies_validated_environment_changes_through_native_routes() {
    let api = MockApi::start(vec![
        r#"{"schema_version":1,"ok":true,"revision":7,"groups":[{"name":"Proxy","kind":"select","members":["Node"],"selected":"Node"}]}"#.into(),
        r#"{"schema_version":1,"ok":true,"features":[{"name":"rewrite","label":"Rewrite","enabled":false,"mutable":true,"available":true}]}"#.into(),
        r#"{"schema_version":1,"ok":true,"mode":"global","global_policy":"Proxy"}"#.into(),
        r#"{"schema_version":1,"ok":true,"revision":3,"group":"Proxy","member":"Node","override_active":true}"#.into(),
        r#"{"ok":true,"name":"rewrite","enabled":true}"#.into(),
    ]);
    let output = run(&[
        "set",
        "ProxyMode=1",
        "AllProxyModePolicyNameKey=Proxy",
        "group_selection.Proxy=Node",
        "features.rewrite=on",
        "--url",
        &api.url,
        "--raw",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["applied"].as_array().unwrap().len(), 4);
    assert_eq!(result["applied"][0]["key"], "outbound.mode");
    assert_eq!(result["applied"][1]["value"], "Proxy");
    let requests = api.finish();
    assert!(requests[0].starts_with("GET /spike/groups HTTP/1.1"));
    assert!(requests[1].starts_with("GET /spike/features HTTP/1.1"));
    assert!(requests[2].starts_with("PUT /spike/outbound HTTP/1.1"));
    let outbound_body: Value =
        serde_json::from_str(requests[2].split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(outbound_body["mode"], "global");
    assert_eq!(outbound_body["policy"], "Proxy");
    assert!(requests[3].starts_with("POST /spike/select HTTP/1.1"));
    let selection_body: Value =
        serde_json::from_str(requests[3].split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(selection_body["retest_active"], false);
    assert!(requests[4].starts_with("POST /spike/features HTTP/1.1"));

    let invalid = run(&[
        "set",
        "features.rewrite=on",
        "unsupported=value",
        "--url",
        "http://127.0.0.1:1",
    ]);
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("unsupported environment setting"));
}

#[test]
fn set_reports_partial_application_when_a_later_change_fails() {
    let api = MockApi::start(vec![
        r#"{"schema_version":1,"ok":true,"revision":7,"groups":[{"name":"Proxy","kind":"select","members":["Node"],"selected":"Node"}]}"#.into(),
        r#"{"schema_version":1,"ok":true,"features":[{"name":"rewrite","label":"Rewrite","enabled":false,"mutable":true,"available":true}]}"#.into(),
        r#"{"schema_version":1,"ok":true,"revision":3,"group":"Proxy","member":"Node","override_active":true}"#.into(),
        r#"{"ok":false,"name":"rewrite","enabled":false}"#.into(),
    ]);
    let output = run(&[
        "set",
        "group_selection.Proxy=Node",
        "features.rewrite=on",
        "--url",
        &api.url,
        "--raw",
    ]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("1 setting(s) were applied"), "{stderr}");
    assert!(stderr.contains("not atomic"), "{stderr}");
    assert_eq!(api.finish().len(), 4);

    let duplicate = run(&[
        "set",
        "ProxyMode=2",
        "outbound.mode=rule",
        "--url",
        "http://127.0.0.1:1",
    ]);
    assert!(!duplicate.status.success());
    assert!(String::from_utf8_lossy(&duplicate.stderr).contains("specified more than once"));
}

#[test]
fn set_rejects_unassignable_key_paths_before_applying_anything() {
    let api = MockApi::start(vec![
        r#"{"schema_version":1,"ok":true,"revision":7,"groups":[{"name":"Proxy","kind":"select","members":["Node"],"selected":"Node"}]}"#.into(),
        r#"{"schema_version":1,"ok":true,"features":[{"name":"rewrite","label":"Rewrite","enabled":true,"mutable":true,"available":true},{"name":"enhanced_mode","label":"Enhanced Mode","enabled":false,"mutable":false,"available":true}]}"#.into(),
    ]);
    let output = run(&[
        "set",
        "outbound.mode=rule",
        "group_selection.Proxy=Node",
        "group_selection.proxy=Node",
        "group_selection.Missing=Node",
        "features.rewrite=off",
        "features.enhanced-mode=on",
        "features.mock_feature=on",
        "--url",
        &api.url,
    ]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("no settings were applied"), "{stderr}");
    assert!(
        stderr.contains("group_selection.Missing (unknown policy group)"),
        "{stderr}"
    );
    assert!(stderr.contains("(not changeable)"), "{stderr}");
    assert!(
        stderr.contains("features.mock_feature (unknown feature)"),
        "{stderr}"
    );
    assert!(
        stderr.contains("group_selection.proxy (unknown policy group)"),
        "policy group names are case sensitive: {stderr}"
    );
    assert!(!stderr.contains("group_selection.Proxy "), "{stderr}");
    assert!(!stderr.contains("features.rewrite "), "{stderr}");
    let requests = api.finish();
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|request| request.starts_with("GET ")));
}

#[test]
fn security_ban_commands_use_authenticated_control_routes() {
    let api = MockApi::start(vec![
        r#"{"schema_version":1,"ok":true,"bans":[{"address":"192.0.2.10","expires_at_unix_ms":12345}]}"#.into(),
    ]);
    let output = run(&[
        "security", "ban", "list", "--url", &api.url, "--bearer", "secret", "--raw",
    ]);
    assert!(output.status.success());
    let bans: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(bans["bans"][0]["address"], "192.0.2.10");
    let request = api.finish().remove(0);
    assert!(request.starts_with("GET /spike/security/bans HTTP/1.1"));
    assert!(request.contains("Bearer secret"));

    let api = MockApi::start(vec![r#"{"schema_version":1,"ok":true,"cleared":2}"#.into()]);
    let output = run(&[
        "security", "ban", "clear", "--url", &api.url, "--bearer", "secret",
    ]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("cleared 2"));
    let request = api.finish().remove(0);
    assert!(request.starts_with("DELETE /spike/security/bans HTTP/1.1"));
    assert!(request.contains("Bearer secret"));
}

#[test]
fn profile_switch_and_script_run_use_authenticated_control_requests() {
    let profile = MockApi::start(vec![r#"{"ok":true,"name":"Work","revision":3}"#.into()]);
    let output = run(&[
        "profile",
        "switch",
        "Work",
        "--url",
        &profile.url,
        "--bearer",
        "secret",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("active profile: Work"));
    let request = profile.finish().remove(0);
    assert!(request.starts_with("POST /spike/profiles/switch HTTP/1.1"));
    assert!(
        request.contains("authorization: Bearer secret")
            || request.contains("Authorization: Bearer secret")
    );
    assert!(request.contains(r#""name":"Work""#));

    let alias = MockApi::start(vec![r#"{"ok":true,"name":"Work","revision":4}"#.into()]);
    let output = run(&[
        "switch-profile",
        "Work",
        "--url",
        &alias.url,
        "--bearer",
        "secret",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("active profile: Work"));
    let request = alias.finish().remove(0);
    assert!(request.starts_with("POST /spike/profiles/switch HTTP/1.1"));
    assert!(request.contains(r#""name":"Work""#));

    let script = MockApi::start(vec![r#"{"ok":true,"result":"done"}"#.into()]);
    let output = run(&["script", "run", "Refresh", "--url", &script.url, "--json"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let response: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["result"], "done");
    let request = script.finish().remove(0);
    assert!(request.starts_with("POST /spike/scripts/cron/evaluate HTTP/1.1"));
    assert!(request.contains(r#""script_name":"Refresh""#));
}

#[test]
fn stop_requests_graceful_shutdown_over_the_control_api() {
    let api = MockApi::start(vec![r#"{"ok":true,"stopping":true}"#.into()]);
    let output = run(&["stop", "--url", &api.url, "--bearer", "secret"]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("shutdown requested"));
    let request = api.finish().remove(0);
    assert!(request.starts_with("POST /spike/stop HTTP/1.1"));
    assert!(
        request.contains("authorization: Bearer secret")
            || request.contains("Authorization: Bearer secret")
    );

    let rejected = MockApi::start(vec![r#"{"ok":false,"error":"unsupported"}"#.into()]);
    let output = run(&["stop", "--url", &rejected.url]);
    assert!(!output.status.success());
    rejected.finish();
}

#[test]
fn nested_and_legacy_profile_diff_print_unified_output() {
    let diff = "--- original\n+++ effective\n@@ -1 +1 @@\n-[Rule] DOMAIN,a.test,DIRECT\n+[Rule] DOMAIN,a.test,Proxy\n";
    let reply = serde_json::json!({"ok":true,"changed":true,"diff":diff,"changes":[]}).to_string();
    let api = MockApi::start(vec![reply.clone(), reply]);
    let nested = run(&["profile", "diff", "--url", &api.url]);
    let legacy = run(&["profile-diff", "--url", &api.url]);
    assert!(nested.status.success());
    assert!(legacy.status.success());
    assert_eq!(nested.stdout, legacy.stdout);
    assert_eq!(
        String::from_utf8(nested.stdout).unwrap().trim_end(),
        diff.trim_end()
    );
    for request in api.finish() {
        assert!(request.starts_with("GET /spike/profiles/diff HTTP/1.1"));
    }
}

#[test]
fn profile_diff_falls_back_to_older_control_response() {
    let api = MockApi::start(vec![
        r#"{"ok":true,"changed":true,"changes":[{"op":"add","text":"[Rule] DOMAIN,a.test,Proxy"}]}"#
            .into(),
    ]);
    let output = run(&["profile", "diff", "--url", &api.url]);
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim_end(),
        "add [Rule] DOMAIN,a.test,Proxy"
    );
    api.finish();
}

#[test]
fn managed_profile_update_uses_authenticated_control_request() {
    let api = MockApi::start(vec![r#"{"updated":true,"revision":4}"#.into()]);
    let output = run(&[
        "managed-profile",
        "update",
        "--url",
        &api.url,
        "--bearer",
        "secret",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "managed profile updated (revision 4)"
    );
    let request = api.finish().remove(0);
    assert!(request.starts_with("POST /spike/managed-profile/update HTTP/1.1"));
    assert!(
        request.contains("authorization: Bearer secret")
            || request.contains("Authorization: Bearer secret")
    );
}

#[test]
fn feature_summary_and_script_log_use_native_control_routes() {
    let features = MockApi::start(vec![
        r#"{"ok":true,"features":[{"name":"mitm","enabled":true,"mutable":true,"available":true}]}"#.into(),
    ]);
    let output = run(&["feature", "list", "--url", &features.url]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("mitm\ton"));
    assert!(
        features
            .finish()
            .remove(0)
            .starts_with("GET /spike/features HTTP/1.1")
    );

    let feature = MockApi::start(vec![
        r#"{"ok":true,"features":[{"name":"system_proxy","enabled":false,"mutable":false,"available":false}]}"#.into(),
    ]);
    let output = run(&["feature", "get", "system-proxy", "--url", &feature.url]);
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("system_proxy: off (fixed, unavailable)")
    );
    feature.finish();

    let unknown = MockApi::start(vec![r#"{"ok":true,"features":[]}"#.into()]);
    let output = run(&["feature", "get", "missing", "--url", &unknown.url]);
    assert!(!output.status.success());
    unknown.finish();

    let update = MockApi::start(vec![
        r#"{"ok":true,"name":"rewrite","enabled":false}"#.into(),
    ]);
    let output = run(&["feature", "set", "rewrite", "off", "--url", &update.url]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let request = update.finish().remove(0);
    assert!(request.starts_with("POST /spike/features HTTP/1.1"));
    assert!(request.contains(r#""name":"rewrite""#));
    assert!(request.contains(r#""enabled":false"#));

    let capture = MockApi::start(vec![
        r#"{"ok":true,"name":"http_capture","enabled":true}"#.into(),
    ]);
    let output = run(&[
        "feature",
        "set",
        "http-capture",
        "on",
        "--url",
        &capture.url,
    ]);
    assert!(output.status.success());
    let request = capture.finish().remove(0);
    assert!(request.contains(r#""name":"http_capture""#));

    let summary = MockApi::start(vec![
        r#"{"ok":true,"interfaces":["en0"],"addresses":["192.0.2.2"],"network_type":"wifi","ssid":"Office","routers":["192.0.2.1"],"dns_servers":["1.1.1.1:53"],"warnings":[]}"#.into(),
    ]);
    let output = run(&["summary", "--url", &summary.url]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("interfaces: en0"));
    assert!(String::from_utf8_lossy(&output.stdout).contains("addresses: 192.0.2.2"));
    assert!(String::from_utf8_lossy(&output.stdout).contains("network_type: wifi"));
    assert!(String::from_utf8_lossy(&output.stdout).contains("ssid: Office"));
    assert!(
        summary
            .finish()
            .remove(0)
            .starts_with("GET /spike/summary HTTP/1.1")
    );

    let records = MockApi::start(vec![
        r#"{"ok":true,"events":[{"kind":"script.log","data":{"script":"Refresh","content":"done"}}]}"#
            .into(),
    ]);
    let output = run(&["script-log", "--script", "Refresh", "--url", &records.url]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("script.log\tRefresh\tdone"));
    assert!(
        records
            .finish()
            .remove(0)
            .starts_with("GET /spike/script-log?limit=100&script=Refresh HTTP/1.1")
    );
}

#[test]
fn logbook_filters_by_script_and_uses_native_control_route() {
    let records = MockApi::start(vec![
        r#"{"ok":true,"events":[{"kind":"script.logbook","data":{"script":"Daily","content":"complete"}}]}"#
            .into(),
    ]);
    let output = run(&[
        "logbook",
        "--script",
        "Daily",
        "--limit",
        "3",
        "--url",
        &records.url,
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("script.logbook\tDaily\tcomplete"));
    assert!(
        records
            .finish()
            .remove(0)
            .starts_with("GET /spike/logbook?limit=3&script=Daily HTTP/1.1")
    );
}

#[test]
fn proxy_runtime_status_reports_protocol_state_and_rejects_plain_policies() {
    let response = r#"{"schema_version":1,"ok":true,"revision":7,"policies":[{"name":"DIRECT","type":"direct","udp":true},{"name":"Tunnel","type":"wireguard","udp":true,"wireguard":{"state":"ready","transport":"direct","active_tcp":2,"active_udp":1,"peers":[{"endpoint":"example.test:51820","transport":"direct","allowed_ip_routes":1,"handshake_state":"ready"}]}}]}"#;
    let api = MockApi::start(vec![response.into()]);
    let output = run(&["proxy-runtime-status", "Tunnel", "--url", &api.url]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Tunnel\twireguard\tready\t2 active TCP\t1 active UDP"));
    assert!(stdout.contains("example.test:51820\tready"));
    assert!(api.finish()[0].starts_with("GET /spike/policies HTTP/1.1"));

    let api = MockApi::start(vec![response.into()]);
    let output = run(&["proxy-runtime-status", "DIRECT", "--url", &api.url]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("policy has no protocol runtime status: DIRECT")
    );
    api.finish();

    let api = MockApi::start(vec![response.into()]);
    let output = run(&["proxy-runtime-status", "--raw", "--url", &api.url]);
    assert!(output.status.success());
    let inventory: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(inventory["revision"], 7);
    assert_eq!(inventory["policies"].as_array().unwrap().len(), 1);
    assert_eq!(inventory["policies"][0]["name"], "Tunnel");
    api.finish();

    let api = MockApi::start(vec![response.into()]);
    let output = run(&["policy", "list", "--raw", "--url", &api.url]);
    assert!(output.status.success());
    let inventory: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(inventory["policies"].as_array().unwrap().len(), 2);
    api.finish();
}

#[test]
fn policy_avoid_commands_use_the_avoidance_route() {
    let response = r#"{"schema_version":1,"ok":true,"revision":3,"policies":["A"]}"#;
    let api = MockApi::start(vec![response.into()]);
    let output = run(&["policy", "avoid", "add", "A", "--url", &api.url]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "A\n");
    let request = &api.finish()[0];
    assert!(request.starts_with("POST /spike/policies/avoided HTTP/1.1"));
    let body: Value = serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(
        body,
        serde_json::json!({"action": "add", "policies": ["A"]})
    );

    let api = MockApi::start(vec![response.into()]);
    let output = run(&["policy", "avoid", "--raw", "--url", &api.url]);
    assert!(output.status.success());
    let avoidance: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(avoidance["policies"], serde_json::json!(["A"]));
    assert!(api.finish()[0].starts_with("GET /spike/policies/avoided HTTP/1.1"));

    for args in [
        &["policy", "avoid", "add"][..],
        &["policy", "avoid", "clear", "A"][..],
    ] {
        let output = run(&[args, &["--url", "http://127.0.0.1:9"]].concat());
        assert_eq!(output.status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn profile_section_reads_and_replaces_the_file_holding_the_section() {
    let root = std::env::temp_dir().join(format!("mock-profile-section-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let main = root.join("main.conf");
    let proxies = root.join("proxies.conf");
    let main_text = "[Proxy]\n#!include proxies.conf\n\n[Rule]\nFINAL,DIRECT\n";
    std::fs::write(&main, main_text).unwrap();
    std::fs::write(&proxies, "[Proxy]\nA = direct\n").unwrap();
    let main_arg = main.to_str().unwrap();

    let output = run(&["profile", "section", "-f", main_arg, "proxy"]);
    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout), "A = direct\n");

    let body = root.join("body.txt");
    std::fs::write(&body, "B = direct\n").unwrap();
    let output = run(&[
        "profile",
        "section",
        "-f",
        main_arg,
        "Proxy",
        "--replace",
        body.to_str().unwrap(),
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&proxies).unwrap(),
        "[Proxy]\nB = direct\n"
    );
    assert_eq!(std::fs::read_to_string(&main).unwrap(), main_text);

    std::fs::write(&body, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let output = run(&[
        "profile",
        "section",
        "-f",
        main_arg,
        "Proxy",
        "--replace",
        body.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        std::fs::read_to_string(&proxies).unwrap(),
        "[Proxy]\nB = direct\n"
    );
    let output = run(&["profile", "section", "-f", main_arg, "Host"]);
    assert_eq!(output.status.code(), Some(1));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn capture_filter_command_merges_flags_into_the_current_filter() {
    let status = |mode: &str, keywords: &str| {
        format!(
            r#"{{"schema_version":1,"ok":true,"captured_requests":0,"captured_bytes":0,"settings":{{"enabled":true,"capture_bodies":true,"auto_mitm":true,"time_limit_seconds":600,"size_limit_bytes":1024,"request_limit":10,"memory_summary_limit":5,"capture_filter":{{"hide_crash_reporters":true,"hide_udp":true,"only_http":false,"hide_apple":false,"mode":"{mode}","keywords":[{keywords}]}}}}}}"#
        )
    };
    let api = MockApi::start(vec![
        status("none", ""),
        status("include", r#""example.test""#),
    ]);
    let output = run(&[
        "capture",
        "filter",
        "--mode",
        "include",
        "--keyword",
        "example.test",
        "--url",
        &api.url,
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("mode: include\nkeywords: example.test\n"),
        "{stdout}"
    );
    let requests = api.finish();
    assert!(requests[0].starts_with("GET /spike/http-capture HTTP/1.1"));
    assert!(requests[1].starts_with("POST /spike/http-capture/edit HTTP/1.1"));
    let body: Value = serde_json::from_str(requests[1].split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(body["setting"], "capture_filter");
    assert_eq!(body["filter"]["mode"], "include");
    assert_eq!(
        body["filter"]["keywords"],
        serde_json::json!(["example.test"])
    );
    assert_eq!(
        body["filter"]["hide_udp"], true,
        "unchanged fields are kept"
    );

    let api = MockApi::start(vec![status("none", ""), status("none", "")]);
    let output = run(&["capture", "stop", "--url", &api.url]);
    assert!(output.status.success());
    let requests = api.finish();
    assert!(requests[1].starts_with("PUT /spike/http-capture HTTP/1.1"));
    let body: Value = serde_json::from_str(requests[1].split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(body["enabled"], false);
    assert_eq!(body["capture_filter"]["hide_udp"], true);

    let api = MockApi::start(vec![status("none", "")]);
    let output = run(&["capture", "filter", "--url", &api.url]);
    assert!(output.status.success());
    assert_eq!(api.finish().len(), 1, "no flags only reads the filter");
}

#[test]
fn device_commands_use_validated_inventory_and_override_routes() {
    let response = r#"{"schema_version":1,"ok":true,"revision":4,"devices":[{"mac_address":"AA:BB:CC:DD:EE:FF","name":"Laptop","source":"override"}]}"#;
    let api = MockApi::start(vec![response.into()]);
    let output = run(&["device", "list", "--url", &api.url]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("AA:BB:CC:DD:EE:FF\tLaptop\toverride")
    );
    assert!(api.finish()[0].starts_with("GET /spike/devices HTTP/1.1"));

    let api = MockApi::start(vec![response.into()]);
    let output = run(&[
        "device",
        "show",
        "aa:bb:cc:dd:ee:ff",
        "--raw",
        "--url",
        &api.url,
    ]);
    assert!(output.status.success());
    let device: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(device["name"], "Laptop");
    api.finish();

    let api = MockApi::start(vec![response.into()]);
    let output = run(&[
        "device",
        "set",
        "aa:bb:cc:dd:ee:ff",
        "Laptop",
        "--url",
        &api.url,
    ]);
    assert!(output.status.success());
    let request = api.finish().remove(0);
    assert!(request.starts_with("PUT /spike/devices/AA:BB:CC:DD:EE:FF HTTP/1.1"));
    assert!(request.contains(r#""name":"Laptop""#));

    let api = MockApi::start(vec![response.into()]);
    let output = run(&["device", "clear", "aa:bb:cc:dd:ee:ff", "--url", &api.url]);
    assert!(output.status.success());
    assert!(api.finish()[0].starts_with("DELETE /spike/devices/AA:BB:CC:DD:EE:FF HTTP/1.1"));
}

#[test]
fn policy_bandwidth_command_waits_and_emits_one_final_json_result() {
    let queued = serde_json::json!({
        "schema_version": 1,
        "id": 9,
        "revision": 2,
        "direction": "download",
        "policy": "Proxy",
        "url": "https://example.test/file",
        "concurrency": 1,
        "duration_ms": 1000,
        "byte_limit": 1000,
        "status": "queued",
        "cancel_requested": false,
        "created_at_unix_ms": 1,
        "bytes": 0,
        "bytes_per_second": 0
    });
    let mut completed = queued.clone();
    completed["status"] = "completed".into();
    completed["started_at_unix_ms"] = 2.into();
    completed["completed_at_unix_ms"] = 3.into();
    completed["bytes"] = 1000.into();
    completed["bytes_per_second"] = 500.into();
    let api = MockApi::start(vec![queued.to_string(), completed.to_string()]);
    let output = run(&[
        "test-policy-bandwidth",
        "download",
        "Proxy",
        "--interval",
        "100",
        "--raw",
        "--url",
        &api.url,
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["status"], "completed");
    assert_eq!(result["bytes_per_second"], 500);
    let requests = api.finish();
    assert!(requests[0].starts_with("POST /spike/throughput-tests HTTP/1.1"));
    let body: Value = serde_json::from_str(requests[0].split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["direction"], "download");
    assert_eq!(body["policy"], "Proxy");
    assert!(requests[1].starts_with("GET /spike/throughput-tests/9 HTTP/1.1"));

    let mut failed = completed;
    failed["direction"] = "upload".into();
    failed["status"] = "failed".into();
    failed["bytes"] = 0.into();
    failed["bytes_per_second"] = 0.into();
    failed["error"] = "upstream timeout".into();
    let api = MockApi::start(vec![failed.to_string()]);
    let output = run(&[
        "test-policy-bandwidth",
        "upload",
        "Proxy",
        "--raw",
        "--url",
        &api.url,
    ]);
    assert!(!output.status.success());
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["status"], "failed");
    assert_eq!(result["error"], "upstream timeout");
    let request = api.finish().remove(0);
    let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["direction"], "upload");
}

#[test]
fn rule_matching_benchmark_sends_bounded_request() {
    let api = MockApi::start(vec![
        r#"{"schema_version":1,"ok":true,"revision":3,"host":"example.test","port":443,"requested_iterations":20,"iterations":20,"elapsed_ns":2000,"average_ns":100,"minimum_ns":50,"maximum_ns":150,"truncated":false}"#.into(),
    ]);
    let output = run(&[
        "benchmark",
        "rule-matching",
        "--host",
        "example.test",
        "--iterations",
        "20",
        "--url",
        &api.url,
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("20/20 samples"));
    let request = api.finish().remove(0);
    assert!(request.starts_with("POST /spike/benchmarks/rule-matching HTTP/1.1"));
    let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["host"], "example.test");
    assert_eq!(body["port"], 443);
    assert_eq!(body["iterations"], 20);
}

#[test]
fn rule_matching_benchmark_defaults_to_random_hosts() {
    let api = MockApi::start(vec![
        r#"{"schema_version":1,"ok":true,"revision":3,"port":443,"requested_iterations":1000,"iterations":1000,"elapsed_ns":100000,"average_ns":100,"minimum_ns":50,"maximum_ns":150,"truncated":false}"#.into(),
    ]);
    let output = run(&["benchmark", "rule-matching", "--url", &api.url]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("random hosts"));
    let request = api.finish().remove(0);
    let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert!(body.get("host").is_none());
    assert_eq!(body["iterations"], 1000);
}

#[test]
fn encryption_benchmark_requests_data_size_and_reports_cipher_throughput() {
    let api = MockApi::start(vec![
        serde_json::json!({
            "ok": true,
            "data_size_mib": 8,
            "algorithms": [{
                "algorithm": "aes-128-gcm",
                "encrypt_mib_per_s": 123.4,
                "decrypt_mib_per_s": 234.5,
                "verified": true,
            }],
        })
        .to_string(),
    ]);
    let output = run(&["benchmark", "encryption", "8", "--url", &api.url]);
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("8 MiB per algorithm"));
    assert!(text.contains("aes-128-gcm: encrypt 123.4 MiB/s, decrypt 234.5 MiB/s"));
    let request = api.finish().remove(0);
    assert!(request.starts_with("POST /spike/benchmarks/encryption HTTP/1.1"));
    let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["data_size_mib"], 8);
    assert!(body.get("iterations").is_none());
}

#[test]
fn set_log_level_uses_native_control_route() {
    let api = MockApi::start(vec![r#"{"ok":true,"level":"debug"}"#.into()]);
    let output = run(&[
        "set-log-level",
        "verbose",
        "--url",
        &api.url,
        "--bearer",
        "secret",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "log level: debug"
    );
    let request = api.finish().remove(0);
    assert!(request.starts_with("POST /spike/logs/level HTTP/1.1"));
    assert!(
        request.contains("authorization: Bearer secret")
            || request.contains("Authorization: Bearer secret")
    );
    let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["level"], "verbose");
}

#[test]
fn resource_update_can_return_a_valid_running_task_without_waiting() {
    let api = MockApi::start(vec![
        r#"{"schema_version":3,"id":7,"task_namespace":"runtime-one","status":"running","provider_id":"source-a","started_at_unix_ms":1}"#.into(),
    ]);
    let output = run(&[
        "resource",
        "update",
        "source-a",
        "--no-follow",
        "--url",
        &api.url,
        "--json",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let task: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(task["id"], 7);
    let request = api.finish().remove(0);
    assert!(request.starts_with("POST /spike/provider-refreshes HTTP/1.1"));
    assert!(request.contains(r#""id":"source-a""#));
}

#[test]
fn surge_style_group_and_resource_commands_use_existing_control_operations() {
    let api = MockApi::start(vec![
        r#"{"schema_version":1,"ok":true,"revision":4,"groups":[{"name":"Proxy","kind":"select","members":["Node"],"selected":"Node","override_member":"Node"}]}"#.into(),
    ]);
    let output = run(&["policy-group", "get", "Proxy", "--url", &api.url, "--raw"]);
    assert!(output.status.success());
    let group: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(group["selected"], "Node");
    assert!(api.finish()[0].starts_with("GET /spike/groups HTTP/1.1"));

    let api = MockApi::start(vec![
        r#"{"schema_version":1,"ok":true,"revision":4,"group":"Proxy","member":"Node","override_active":false,"active_retest":{"examined":0,"pending":0,"unaffected":0,"unchanged":0,"kill_requested":0,"indeterminate":false}}"#.into(),
    ]);
    let output = run(&["policy-group", "set", "Proxy", "auto", "--url", &api.url]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(api.finish()[0].starts_with("DELETE /spike/select HTTP/1.1"));

    let api = MockApi::start(vec![
        r#"{"schema_version":1,"ok":true,"revision":4,"group":"Proxy","member":"Node","override_active":true,"active_retest":{"examined":0,"pending":0,"unaffected":0,"unchanged":0,"kill_requested":0,"indeterminate":false}}"#.into(),
    ]);
    let output = run(&["policy-group", "set", "Proxy", "Node", "--url", &api.url]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let request = api.finish().remove(0);
    assert!(request.starts_with("POST /spike/select HTTP/1.1"));
    let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["member"], "Node");
    assert!(body["retest_active"].is_null());

    let api = MockApi::start(vec![
        r#"{"schema_version":3,"id":8,"task_namespace":"runtime-one","status":"running","started_at_unix_ms":1}"#.into(),
    ]);
    let output = run(&[
        "external-resource",
        "update",
        "all",
        "--no-follow",
        "--url",
        &api.url,
        "--raw",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let request = api.finish().remove(0);
    assert!(request.starts_with("POST /spike/provider-refreshes HTTP/1.1"));
    let body = request.split_once("\r\n\r\n").unwrap().1;
    if !body.is_empty() {
        let body: Value = serde_json::from_str(body).unwrap();
        assert!(body["id"].is_null());
    }
}

#[test]
fn surge_style_mode_and_global_policy_preserve_outbound_semantics() {
    let api = MockApi::start(vec![
        r#"{"schema_version":1,"ok":true,"mode":"global","global_policy":"Proxy"}"#.into(),
    ]);
    let output = run(&["mode", "set", "proxy", "--url", &api.url, "--raw"]);
    assert!(output.status.success());
    let outbound: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(outbound["mode"], "global");
    let request = api.finish().remove(0);
    assert!(request.starts_with("PUT /spike/outbound HTTP/1.1"));
    let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["mode"], "global");

    let api = MockApi::start(vec![
        r#"{"schema_version":1,"ok":true,"mode":"rule","global_policy":"New"}"#.into(),
    ]);
    let output = run(&["global-policy", "set", "New", "--url", &api.url, "--raw"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["mode"], "rule");
    assert_eq!(result["policy"], "New");
    let request = api.finish().remove(0);
    assert!(request.starts_with("PUT /spike/outbound/global HTTP/1.1"));
    let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["policy"], "New");
    assert!(body["mode"].is_null());
}

#[test]
fn surge_style_kill_and_flush_dns_use_native_control_routes() {
    let api = MockApi::start(vec![
        r#"{"schema_version":1,"ok":true,"id":42,"already_requested":false}"#.into(),
    ]);
    let output = run(&["kill", "42", "--url", &api.url, "--raw"]);
    assert!(output.status.success());
    let killed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(killed["id"], 42);
    assert!(api.finish()[0].starts_with("DELETE /spike/connections/42 HTTP/1.1"));

    let api = MockApi::start(vec![
        r#"{"schema_version":1,"ok":true,"revision":3,"cache_entries_removed":2,"fake_ip_entries_removed":1}"#.into(),
    ]);
    let output = run(&["flush", "dns", "--url", &api.url, "--raw"]);
    assert!(output.status.success());
    let flushed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(flushed["cache_entries_removed"], 2);
    assert!(api.finish()[0].starts_with("POST /spike/dns/flush HTTP/1.1"));
}

#[test]
fn surge_style_policy_test_uses_configured_url_and_reports_probe_failure() {
    let api = MockApi::start(vec![
        r#"{"ok":true,"results":[{"policy":"Proxy","ok":true,"latency_ms":42,"error":null}]}"#
            .into(),
    ]);
    let output = run(&["test-policy", "Proxy", "--url", &api.url]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("Proxy: 42 ms"));
    let request = api.finish().remove(0);
    assert!(request.starts_with("POST /spike/policies/test HTTP/1.1"));
    let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["policy_names"], serde_json::json!(["Proxy"]));
    assert!(body["url"].is_null());

    let api = MockApi::start(vec![
        r#"{"ok":false,"results":[{"policy":"Proxy","ok":false,"latency_ms":null,"error":"timeout"}]}"#.into(),
    ]);
    let output = run(&[
        "test-policy",
        "Proxy",
        "--target",
        "http://127.0.0.1:9/",
        "--url",
        &api.url,
        "--raw",
    ]);
    assert_eq!(output.status.code(), Some(1));
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["results"][0]["error"], "timeout");
    let request = api.finish().remove(0);
    let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["url"], "http://127.0.0.1:9/");
}

#[test]
fn udp_policy_test_uses_dedicated_control_endpoint() {
    let api = MockApi::start(vec![
        r#"{"ok":true,"revision":3,"policy":"Proxy","underlying":"Node","latency_ms":41,"error":null}"#
            .into(),
    ]);
    let output = run(&["test-policy-udp", "Proxy", "--url", &api.url, "--raw"]);
    assert!(output.status.success());
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["underlying"], "Node");
    assert_eq!(result["latency_ms"], 41);
    let request = api.finish().remove(0);
    assert!(request.starts_with("POST /spike/policies/test-udp HTTP/1.1"));
    let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["policy"], "Proxy");

    let api = MockApi::start(vec![
        r#"{"ok":false,"revision":3,"policy":"Proxy","underlying":"Node","latency_ms":2000,"error":"UDP probe timeout"}"#
            .into(),
    ]);
    let output = run(&["test-policy-udp", "Proxy", "--url", &api.url]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stdout).contains("UDP probe timeout"));
    api.finish();
}

#[test]
fn nat_type_policy_test_uses_dedicated_control_endpoint() {
    let api = MockApi::start(vec![
        r#"{"ok":true,"revision":3,"policy":"Proxy","underlying":"Node","server":"stun.example:3478","mapped_address":"203.0.113.2:53000","nat_type":"unknown","mapping_behavior":null,"filtering_behavior":null,"rfc5780_supported":false,"latency_ms":41,"error":null}"#
            .into(),
    ]);
    let output = run(&[
        "test-policy-nat-type",
        "Proxy",
        "--server",
        "stun.example:3478",
        "--url",
        &api.url,
        "--raw",
    ]);
    assert!(output.status.success());
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["mapped_address"], "203.0.113.2:53000");
    assert_eq!(result["nat_type"], "unknown");
    let request = api.finish().remove(0);
    assert!(request.starts_with("POST /spike/policies/test-nat-type HTTP/1.1"));
    let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["policy"], "Proxy");
    assert_eq!(body["server"], "stun.example:3478");
}

#[test]
fn routed_nat_type_test_uses_current_rule_selection_endpoint() {
    let api = MockApi::start(vec![
        r#"{"ok":true,"revision":3,"policy":"Proxy","matched_rule":"PROTOCOL#2","underlying":"Node","server":"stun.cloudflare.com:3478","mapped_address":"203.0.113.2:53000","nat_type":"unknown","mapping_behavior":null,"filtering_behavior":null,"rfc5780_supported":false,"latency_ms":41,"error":null}"#
            .into(),
    ]);
    let output = run(&["test", "nat-type", "--url", &api.url]);
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("matched_rule: PROTOCOL#2"));
    assert!(text.contains("mapped_address: 203.0.113.2:53000"));
    let request = api.finish().remove(0);
    assert!(request.starts_with("POST /spike/network/test-nat-type HTTP/1.1"));
    let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert!(body["server"].is_null());
}

#[test]
fn dns_test_reports_each_upstream_and_uses_dedicated_endpoint() {
    let api = MockApi::start(vec![
        r#"{"ok":true,"revision":3,"delay":{"127.0.0.1:53":12500,"dns.example:853":3200},"errors":{}}"#
            .into(),
    ]);
    let output = run(&["test", "dns", "--url", &api.url]);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("127.0.0.1:53: 12.50 ms"));
    assert!(text.contains("dns.example:853: 3.20 ms"));
    let request = api.finish().remove(0);
    assert!(request.starts_with("POST /spike/network/test-dns HTTP/1.1"));
}

#[test]
fn dns_test_reports_partial_failure_and_exits_nonzero() {
    let api = MockApi::start(vec![
        r#"{"ok":false,"revision":3,"delay":{"127.0.0.1:53":12500},"errors":{"192.0.2.53:53":"timed out"}}"#
            .into(),
    ]);
    let output = run(&["test", "dns", "--url", &api.url, "--raw"]);
    assert_eq!(output.status.code(), Some(1));
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["delay"]["127.0.0.1:53"], 12500);
    assert_eq!(result["errors"]["192.0.2.53:53"], "timed out");
    api.finish();
}

#[test]
fn encrypted_dns_test_uses_dedicated_endpoint() {
    let api = MockApi::start(vec![
        r#"{"ok":true,"revision":3,"delay":{"https://dns.example/dns-query":14749},"errors":{}}"#
            .into(),
    ]);
    let output = run(&["test", "encrypted-dns", "--url", &api.url]);
    assert!(output.status.success());
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("https://dns.example/dns-query: 14.75 ms")
    );
    let request = api.finish().remove(0);
    assert!(request.starts_with("POST /spike/network/test-encrypted-dns HTTP/1.1"));
}

#[test]
fn v4_router_test_reports_ping_and_failure() {
    let api = MockApi::start(vec![
        r#"{"ok":true,"revision":3,"router":"192.0.2.1","ping":6}"#.into(),
        r#"{"ok":false,"revision":3,"error":"no IPv4 default router was detected"}"#.into(),
    ]);
    let success = run(&["test", "v4-router", "--url", &api.url]);
    assert!(success.status.success());
    assert!(
        String::from_utf8(success.stdout)
            .unwrap()
            .contains("ping: 6 ms")
    );
    let failure = run(&["test", "v4-router", "--url", &api.url, "--raw"]);
    assert_eq!(failure.status.code(), Some(1));
    let result: Value = serde_json::from_slice(&failure.stdout).unwrap();
    assert_eq!(result["error"], "no IPv4 default router was detected");
    for request in api.finish() {
        assert!(request.starts_with("POST /spike/network/test-v4-router HTTP/1.1"));
    }
}

#[test]
fn diagnostics_streams_stages_and_continues_after_probe_failures() {
    let api = MockApi::start(vec![
        r#"{"ok":true,"profile":"/tmp/Default.conf"}"#.into(),
        r#"{"error":null}"#.into(),
        r#"{"interfaces":["en0"],"routers":["192.0.2.1"],"dns_servers":["192.0.2.53"],"warnings":[]}"#.into(),
        r#"{"ok":true,"router":"192.0.2.1","ping":3}"#.into(),
        r#"{"ok":false,"delay":{"192.0.2.53:53":12000},"errors":{"192.0.2.54:53":"timed out"}}"#.into(),
        r#"{"ok":true,"delay":{},"errors":{}}"#.into(),
        r#"{"ok":true,"policies":[{"name":"DIRECT","type":"direct"},{"name":"Node","type":"snell"}]}"#.into(),
        r#"{"ok":true,"results":[{"policy":"DIRECT","ok":true,"latency_ms":20}]}"#.into(),
        r#"{"ok":false,"results":[{"policy":"Node","ok":false,"error":"UDP unavailable"}]}"#.into(),
    ]);
    let output = run(&["diagnostics", "--url", &api.url, "--raw"]);
    assert_eq!(output.status.code(), Some(1));
    let events = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert!(events.iter().any(|event| event["start"] == "Configuration"));
    assert!(events.iter().any(|event| event["start"] == "Direct policy"));
    assert!(
        events
            .iter()
            .any(|event| event["start"] == "Proxy policies")
    );
    assert!(events.iter().any(|event| event["start"] == "UDP relay"));
    assert!(
        events
            .iter()
            .any(|event| event["output"] == "192.0.2.54:53: timed out")
    );
    assert!(
        events
            .iter()
            .any(|event| event["output"] == "Node: UDP unavailable")
    );
    assert_eq!(events.last().unwrap()["result"], "complete");
    assert_eq!(events.last().unwrap()["failures"], 2);
    let requests = api.finish();
    assert_eq!(requests.len(), 9);
    assert!(requests[8].starts_with("POST /spike/policies/test-all-udp HTTP/1.1"));
}

#[test]
fn diagnostics_stops_after_initial_control_connection_failure() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let output = run(&["diagnostics", "--url", &url, "--timeout", "1", "--raw"]);
    assert_eq!(output.status.code(), Some(1));
    let events = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0]["start"], "Configuration");
    assert_eq!(events[1]["icon"], "error");
    assert_eq!(events[2]["result"], "complete");
}

#[test]
fn external_ip_policy_test_uses_dedicated_control_endpoint() {
    let api = MockApi::start(vec![
        r#"{"ok":true,"revision":3,"policy":"Proxy","target":"https://api64.ipify.org","ip":"203.0.113.42","latency_ms":51,"error":null}"#
            .into(),
    ]);
    let output = run(&[
        "test-policy-external-ip",
        "Proxy",
        "--url",
        &api.url,
        "--raw",
    ]);
    assert!(output.status.success());
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["ip"], "203.0.113.42");
    let request = api.finish().remove(0);
    assert!(request.starts_with("POST /spike/policies/test-external-ip HTTP/1.1"));
    let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["policy"], "Proxy");
    assert!(body["url"].is_null());

    let api = MockApi::start(vec![
        r#"{"ok":false,"revision":3,"policy":"Proxy","target":"http://127.0.0.1/ip","ip":null,"latency_ms":20,"error":"invalid IP"}"#
            .into(),
    ]);
    let output = run(&[
        "test-policy-external-ip",
        "Proxy",
        "--target",
        "http://127.0.0.1/ip",
        "--url",
        &api.url,
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stdout).contains("invalid IP"));
    let request = api.finish().remove(0);
    let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["url"], "http://127.0.0.1/ip");
}

#[test]
fn routed_external_ip_test_uses_current_rule_selection_endpoint() {
    let api = MockApi::start(vec![
        r#"{"ok":true,"revision":3,"policy":"Proxy","matched_rule":"DOMAIN#2","target":"https://api64.ipify.org","ip":"203.0.113.42","latency_ms":57,"error":null}"#
            .into(),
    ]);
    let output = run(&["test", "external-ip", "--url", &api.url]);
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("policy: Proxy"));
    assert!(text.contains("matched_rule: DOMAIN#2"));
    assert!(text.contains("ip: 203.0.113.42"));
    let request = api.finish().remove(0);
    assert!(request.starts_with("POST /spike/network/test-external-ip HTTP/1.1"));
    let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert!(body["url"].is_null());
}

#[test]
fn surge_style_test_group_uses_existing_group_probe() {
    let api = MockApi::start(vec![
        r#"{"schema_version":1,"ok":true,"revision":3,"group":"Proxy","results":[{"member":"Node","ok":true,"latency_ms":42,"error":null}]}"#.into(),
    ]);
    let output = run(&["test-group", "Proxy", "--url", &api.url, "--raw"]);
    assert!(output.status.success());
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["results"][0]["latency_ms"], 42);
    let request = api.finish().remove(0);
    assert!(request.starts_with("POST /spike/groups/test HTTP/1.1"));
    let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["group"], "Proxy");
    assert!(body["member"].is_null());
}

#[test]
fn test_all_policies_uses_one_snapshot_and_preserves_failures() {
    let results = (0..17)
        .map(|index| format!("P{index}"))
        .map(|name| {
            let ok = name != "P16";
            serde_json::json!({
                "policy": name,
                "ok": ok,
                "latency_ms": if ok { Some(42) } else { None },
                "error": if ok { None } else { Some("timeout") },
            })
        })
        .collect::<Vec<_>>();
    let api = MockApi::start(vec![
        serde_json::json!({ "ok": false, "revision": 7, "results": results }).to_string(),
    ]);
    let output = run(&["test-all-policies", "--url", &api.url, "--raw"]);
    assert_eq!(output.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["revision"], 7);
    assert_eq!(report["results"].as_array().unwrap().len(), 17);
    assert_eq!(report["results"][16]["error"], "timeout");
    let request = api.finish().remove(0);
    assert!(request.starts_with("POST /spike/policies/test-all HTTP/1.1"));
    let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert!(body["url"].is_null());
}

#[test]
fn task_queries_check_runtime_namespace_and_report_failures() {
    let module = MockApi::start(vec![
        r#"{"schema_version":1,"id":"task-1","task_namespace":"runtime-one","status":"succeeded","started_at_unix_ms":1}"#.into(),
    ]);
    let output = run(&[
        "module",
        "task",
        "task-1",
        "--namespace",
        "runtime-one",
        "--url",
        &module.url,
    ]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("Succeeded"));
    let request = module.finish().remove(0);
    assert!(request.starts_with("GET /spike/module-updates/task-1 HTTP/1.1"));

    let resource = MockApi::start(vec![
        r#"{"schema_version":3,"id":7,"task_namespace":"runtime-one","status":"failed","started_at_unix_ms":1,"completed_at_unix_ms":2,"error":"download failed"}"#.into(),
    ]);
    let output = run(&[
        "resource",
        "task",
        "7",
        "--namespace",
        "runtime-one",
        "--url",
        &resource.url,
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("download failed"));
    let request = resource.finish().remove(0);
    assert!(request.starts_with("GET /spike/provider-refreshes/7 HTTP/1.1"));

    let restarted = MockApi::start(vec![
        r#"{"schema_version":3,"id":7,"task_namespace":"runtime-two","status":"succeeded","started_at_unix_ms":1,"completed_at_unix_ms":2,"revision":3}"#.into(),
    ]);
    let output = run(&[
        "resource",
        "task",
        "7",
        "--namespace",
        "runtime-one",
        "--url",
        &restarted.url,
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("different runtime namespace"));
    restarted.finish();
}

#[test]
fn log_watch_uses_the_server_cursor_and_namespace() {
    let api = MockApi::start(vec![
        r#"{"schema_version":1,"ok":true,"event_namespace":"runtime-one","sequence":42,"next_sequence":42,"entries":[]}"#.into(),
        r#"{"schema_version":1,"ok":true,"event_namespace":"runtime-one","sequence":43,"next_sequence":43,"entries":[{"event_namespace":"runtime-one","sequence":43,"occurred_at_unix_ms":1,"level":"INFO","target":"test","message":"next","fields":{}}]}"#.into(),
    ]);
    let output = run(&[
        "log",
        "watch",
        "--count",
        "2",
        "--interval",
        "100",
        "--url",
        &api.url,
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("INFO\ttest\tnext"));
    let requests = api.finish();
    assert!(requests[0].starts_with("GET /spike/logs?after=0&limit=500 HTTP/1.1"));
    assert!(
        requests[1]
            .starts_with("GET /spike/logs?after=42&namespace=runtime-one&limit=500 HTTP/1.1")
    );
}

#[test]
fn speed_watch_computes_rates_from_session_counter_deltas() {
    let response = |timestamp, upload, download| {
        serde_json::json!({
            "schema_version": 1, "ok": true, "sampled_at_unix_ms": timestamp,
            "session": {"upload_bytes": upload, "download_bytes": download},
            "today": {"started_at_unix": 1, "totals": {"upload_bytes": 0, "download_bytes": 0}},
            "month": {"started_at_unix": 1, "totals": {"upload_bytes": 0, "download_bytes": 0}},
            "direct": {"upload_bytes": 0, "download_bytes": 0},
            "proxied": {"upload_bytes": 0, "download_bytes": 0},
            "history": [],
            "rankings": {"processes": [], "devices": [], "domains": [], "policies": []}
        })
        .to_string()
    };
    let api = MockApi::start(vec![response(1000, 100, 200), response(2000, 1100, 2200)]);
    let output = run(&[
        "watch",
        "speed",
        "--count",
        "1",
        "--interval",
        "100",
        "--json",
        "--url",
        &api.url,
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let sample: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(sample["upload_bytes_per_second"], 1000);
    assert_eq!(sample["download_bytes_per_second"], 2000);
    let requests = api.finish();
    assert!(
        requests
            .iter()
            .all(|request| request.starts_with("GET /spike/traffic-overview HTTP/1.1"))
    );
}

#[test]
fn geoip_command_queries_the_active_runtime_database() {
    let api = MockApi::start(vec![
        r#"{"schema_version":1,"ok":true,"ip":"203.0.113.7","database_loaded":false,"country_code":null,"asn":null,"organization":null}"#.into(),
    ]);
    let output = run(&["geoip", "203.0.113.7", "--json", "--url", &api.url]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lookup: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(lookup["ip"], "203.0.113.7");
    assert_eq!(lookup["database_loaded"], false);
    let request = api.finish().remove(0);
    assert!(request.starts_with("POST /spike/geoip/lookup HTTP/1.1"));
    assert!(request.contains(r#""ip":"203.0.113.7""#));
}

#[test]
fn version_command_uses_running_core_and_controller_versions() {
    let api = MockApi::start(vec![
        r#"{"schema_version":1,"ok":true,"profile":"Default.conf","loaded_at_unix":1,"groups":0,"leaves":0,"rules":1,"geoip_loaded":false,"dns_servers":[],"core_version":"0.1.0-beta.3","core_commit":"abc123","app_version":"0.1.0","platform_os":"macos","platform_os_version":"26.0 (25A1)","platform_arch":"aarch64","device_model":"MacBookPro18,3"}"#.into(),
        r#"{"schema_version":1,"ok":true,"api_version":1,"minimum_supported_api_version":1,"features":{}}"#.into(),
    ]);
    let output = run(&["version", "--json", "--url", &api.url]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let version: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(version["app_version"], "0.1.0");
    assert_eq!(version["core_commit"], "abc123");
    assert_eq!(version["controller_api_version"], 1);
    assert_eq!(version["platform_os_version"], "26.0 (25A1)");
    assert_eq!(version["device_model"], "MacBookPro18,3");
    let requests = api.finish();
    assert!(requests[0].starts_with("GET /spike/status HTTP/1.1"));
    assert!(requests[1].starts_with("GET /spike/api HTTP/1.1"));
}

#[test]
fn dump_performance_reports_runtime_counters_without_guessing_missing_memory() {
    let api = MockApi::start(vec![
        r#"{"schema_version":1,"ok":true,"revision":3,"uptime_seconds":10,"active_connections":2,"dns_cache_entries":4,"virtual_ip_entries":5,"temporary_rule_entries":1}"#.into(),
    ]);
    let output = run(&["dump", "performance", "--json", "--url", &api.url]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let performance: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(performance["active_connections"], 2);
    assert_eq!(performance["temporary_rule_entries"], 1);
    assert!(performance.get("resident_bytes").is_none());
    assert!(performance.get("physical_footprint_bytes").is_none());
    let request = api.finish().remove(0);
    assert!(request.starts_with("GET /spike/performance HTTP/1.1"));
}

#[test]
fn dump_traffic_stat_records_requests_one_period_and_rejects_mismatched_answers() {
    let api = MockApi::start(vec![
        r#"{"schema_version":1,"ok":true,"period":"this-month","started_at_unix":1706745600,"records":[{"host":"a.example.test","policy":"DIRECT","upload_bytes":10,"download_bytes":20}]}"#.into(),
        r#"{"schema_version":1,"ok":true,"period":"today","started_at_unix":1706745600,"records":[]}"#.into(),
    ]);
    let output = run(&[
        "dump",
        "traffic-stat-records",
        "this-month",
        "--url",
        &api.url,
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("period: this-month"), "{stdout}");
    assert!(
        stdout.contains("10\t20\tDIRECT\ta.example.test"),
        "{stdout}"
    );

    let mismatched = run(&[
        "dump",
        "traffic-stat-records",
        "last-month",
        "--url",
        &api.url,
    ]);
    assert!(!mismatched.status.success());
    let requests = api.finish();
    assert!(requests[0].starts_with("GET /spike/traffic-stat-records/this-month HTTP/1.1"));
    assert!(requests[1].starts_with("GET /spike/traffic-stat-records/last-month HTTP/1.1"));

    let invalid = run(&["dump", "traffic-stat-records", "yesterday"]);
    assert!(!invalid.status.success());
}
