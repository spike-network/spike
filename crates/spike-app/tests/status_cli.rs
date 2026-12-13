//! End-to-end contract for the reusable control API client and `spike status`.

#[path = "support/mock_api.rs"]
mod mock_api;
#[path = "support/runtime.rs"]
mod runtime;

use mock_api::MockApi;
use runtime::{DirMode, RunningSpike, spike_command, stderr};
use serde_json::Value;
use std::process::Output;
use std::time::Duration;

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

fn start_spike() -> RunningSpike {
    RunningSpike::builder("spike-status-cli")
        .profile(
            "[General]\nloglevel = error\nhttp-api = control-secret@127.0.0.1:1\n\
             [Rule]\nFINAL,DIRECT\n",
        )
        .dir_mode(DirMode::None)
        .start()
}

fn spike(args: &[&str]) -> Output {
    spike_command().args(args).output().unwrap()
}

#[test]
fn status_supports_bearer_auth_and_json_output() {
    let server = MockApi::start_single("200 OK", STATUS_BODY);
    let output = spike(&[
        "status",
        "--url",
        &server.url,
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

    let request = server.finish_one();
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
    let runtime = start_spike();
    let mixed_port = runtime.mixed_addr().unwrap().port();
    let output = spike(&[
        "status",
        "--url",
        runtime.base_url(),
        "--bearer",
        "control-secret",
        "--json",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let status: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status["schema_version"], 1);
    assert_eq!(status["ok"], true);
    assert_eq!(
        status["profile"],
        runtime.profile_path().display().to_string()
    );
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
                    .is_some_and(|address| address.ends_with(&format!(":{mixed_port}")))
        }),
        "expected mixed listener on :{mixed_port} in {listeners:?}",
    );
}

#[test]
fn readiness_is_authenticated_and_keeps_health_as_liveness() {
    let runtime = start_spike();
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();

    let unauthenticated = client
        .get(format!("{}/spike/ready", runtime.base_url()))
        .send()
        .unwrap();
    assert_eq!(unauthenticated.status(), reqwest::StatusCode::UNAUTHORIZED);

    let health_response = client
        .get(format!("{}/health", runtime.base_url()))
        .bearer_auth("control-secret")
        .send()
        .unwrap();
    let health: Value = serde_json::from_reader(health_response).unwrap();
    assert_eq!(health, serde_json::json!({ "ok": true }));

    let readiness = (0..100)
        .find_map(|_| {
            let response = client
                .get(format!("{}/spike/ready", runtime.base_url()))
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
    let server = MockApi::start_single("200 OK", STATUS_WITH_REFRESH_BODY);
    let output = spike(&[
        "status",
        "--api-url",
        &server.url,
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

    let request = server.finish_one();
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
        let server = MockApi::start_single(http_status, body);
        let output = spike(&["status", "--url", &server.url]);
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
        server.finish_one();
    }
}

#[test]
fn status_timeout_is_reported_as_unavailable() {
    let server = MockApi::start_single_delayed("200 OK", STATUS_BODY, Duration::from_millis(1_250));
    let output = spike(&["status", "--url", &server.url, "--timeout", "1"]);
    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("request timed out"),
        "{}",
        stderr(&output)
    );
    server.finish_one();
}

#[test]
fn connections_reuses_auth_timeout_and_legacy_endpoint_url() {
    let body = r#"{"live":[],"recent":[]}"#;
    let server = MockApi::start_single("200 OK", body);
    let endpoint = format!("{}/connections", server.url);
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

    let request = server.finish_one();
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
