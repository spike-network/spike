//! End-to-end contract for the `/spike/*` HTTP API compatibility surface.

#[path = "support/runtime.rs"]
mod runtime;

use reqwest::blocking::Client;
use runtime::{TempRoot, reserve_ports, spawn_child, spike_binary, wait_for_status_http};
use serde_json::Value;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Barrier, Mutex, MutexGuard};
use std::time::Duration;

const CONTROL_PASSWORD: &str = "control-secret";
static RUNTIME_LOCK: Mutex<()> = Mutex::new(());

#[cfg(unix)]
#[path = "spike_api/group_history.rs"]
mod group_history;
#[path = "spike_api/modules.rs"]
mod modules;

struct RunningSpike {
    _runtime_lock: MutexGuard<'static, ()>,
    child: Child,
    command: Command,
    _root: TempRoot,
    dir: PathBuf,
    base_url: String,
}

impl RunningSpike {
    fn start() -> Self {
        // Reserved ports must be released before spawning the daemon. Keep
        // other fixtures from claiming them during that handoff or a restart.
        let runtime_lock = RUNTIME_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        spike_core::runtime::ensure_rustls_provider();
        let ports = reserve_ports(2);
        let mixed_port = ports[0];
        let api_port = ports[1];
        let root = TempRoot::new("spike-api");
        let dir = root.path().to_path_buf();
        let script = root.write_file(
            "httpapi.js",
            "var result = {};\n\
             $httpAPI('GET', '/v1/outbound', {}, function(outbound) {\n\
               result.initial = outbound.mode;\n\
               $httpAPI('POST', '/v1/outbound/global', {policy:'A'}, function(global) {\n\
                 result.global = global.policy;\n\
                 $httpAPI('GET', '/v1/policy_groups/select', {group_name:'Select'}, function(selected) {\n\
                   result.selected = selected.policy;\n\
                   $httpAPI('POST', '/v1/policy_groups/select', {group_name:'Select', policy:'B'}, function(next) {\n\
                     result.next = next.policy;\n\
                     $httpAPI('GET', '/v1/policies/detail', {policy_name:'A'}, function(detail) {\n\
                       result.detail = detail.policy.name;\n\
                       $httpAPI('GET', '/v1/requests/active', {}, function(active) {\n\
                         result.activeRequests = active.requests.length;\n\
                         $httpAPI('GET', '/v1/rules', {}, function(rules) {\n\
                           result.ruleCount = rules.rule_count;\n\
                           $httpAPI('GET', '/v1/modules', {}, function(modules) {\n\
                             result.modulesOk = modules.ok;\n\
                             result.moduleCount = (modules.available || []).length;\n\
                             $httpAPI('POST', '/v1/features/system_proxy', {enabled:true}, function(rejected) {\n\
                               result.rejected = rejected.error;\n\
                               $done(result);\n\
                             });\n\
                           });\n\
                         });\n\
                       });\n\
                     });\n\
                   });\n\
                 });\n\
               });\n\
             });\n",
        );
        let bad_script = root.write_file(
            "bad-httpapi.js",
            "$httpAPI('GET', '/v1/not-mapped', {}, function(result) { $done(result); });\n",
        );
        let cron_script =
            root.write_file("cron.js", "$done({trigger: $trigger, cron: $cronexp});\n");
        let profile = root.write_profile(format!(
            "[General]\nloglevel = error\nhttp-api = {CONTROL_PASSWORD}@127.0.0.1:1\n\
             skip-proxy = 127.0.0.1, localhost\n\
             [Proxy]\nA = http, 127.0.0.1, 8001\nB = http, 127.0.0.1, 8002\n\
             [Proxy Group]\nSelect = select, A, B, DIRECT\n\
             [Script]\napi = type=generic,script-path={}\nbad = type=generic,script-path={}\n\
             nightly = type=cron,cronexp=\"0 2 * * *\",script-path={}\n\
             [Rule]\nFINAL,Select\n",
            script.display(),
            bad_script.display(),
            cron_script.display()
        ));
        let mut command = Command::new(spike_binary());
        command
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
                "--state-dir",
                root.state_dir().to_str().unwrap(),
                "--cache-dir",
                root.cache_dir().to_str().unwrap(),
                "--runtime-dir",
                root.runtime_dir().to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let child = spawn_child(&mut command);
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, api_port));
        let mut runtime = Self {
            _runtime_lock: runtime_lock,
            child,
            command,
            _root: root,
            dir,
            base_url: format!("http://{address}"),
        };
        runtime.wait_ready();
        runtime
    }

    fn restart(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.child = spawn_child(&mut self.command);
        self.wait_ready();
    }

    fn wait_ready(&mut self) {
        let profile = self.dir.join("profile.conf");
        wait_for_status_http(
            &mut self.child,
            &self.base_url,
            Some(CONTROL_PASSWORD),
            Some(&profile),
            Duration::from_secs(10),
        );
    }
}

impl Drop for RunningSpike {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn response_json(response: reqwest::blocking::Response) -> Value {
    serde_json::from_reader(response).unwrap()
}

#[test]
fn environment_reports_core_routing_and_feature_state() {
    let runtime = RunningSpike::start();
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let environment = response_json(
        client
            .get(format!("{}/spike/environment", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap(),
    );
    assert_eq!(environment["ok"], true);
    assert_eq!(environment["schema_version"], 1);
    assert_eq!(environment["outbound"]["mode"], "rule");
    assert_eq!(environment["group_selection"]["Select"], "A");
    assert!(environment["features"].is_object());
    assert_eq!(
        environment["profile_revision"],
        environment["group_revision"]
    );
}

#[test]
fn policy_test_uses_profile_url_when_omitted() {
    let runtime = RunningSpike::start();
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let response = response_json(
        post_json(
            &client,
            format!("{}/spike/policies/test", runtime.base_url),
            serde_json::json!({ "policy_names": ["Missing"] }),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert!(
        response["error"]
            .as_str()
            .unwrap()
            .contains("unknown policy")
    );

    let all = response_json(
        post_json(
            &client,
            format!("{}/spike/policies/test-all", runtime.base_url),
            serde_json::json!({ "url": "http://127.0.0.1:9/" }),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert!(all["revision"].as_u64().is_some());
    let tested = all["results"].as_array().unwrap();
    assert!(tested.iter().any(|result| result["policy"] == "A"));
    assert!(tested.iter().any(|result| result["policy"] == "B"));
    assert!(tested.iter().all(|result| result["ok"] == false));
}

#[test]
fn encryption_benchmark_measures_real_aead_round_trips() {
    let runtime = RunningSpike::start();
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();
    let response = post_json(
        &client,
        format!("{}/spike/benchmarks/encryption", runtime.base_url),
        serde_json::json!({ "data_size_mib": 1 }),
    )
    .header("X-Key", CONTROL_PASSWORD)
    .send()
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let report = response_json(response);
    assert_eq!(report["ok"], true);
    assert_eq!(report["data_size_mib"], 1);
    assert_eq!(report["algorithms"].as_array().unwrap().len(), 3);
    assert!(
        report["algorithms"]
            .as_array()
            .unwrap()
            .iter()
            .all(|algorithm| algorithm["verified"] == true)
    );

    let invalid = post_json(
        &client,
        format!("{}/spike/benchmarks/encryption", runtime.base_url),
        serde_json::json!({ "data_size_mib": 0 }),
    )
    .header("X-Key", CONTROL_PASSWORD)
    .send()
    .unwrap();
    assert_eq!(invalid.status(), reqwest::StatusCode::BAD_REQUEST);
}

#[test]
fn automatic_group_history_is_isolated_when_switching_profiles() {
    let runtime = RunningSpike::start();
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let profile = "[General]\nloglevel=error\n\
                   [Proxy Group]\nAuto=url-test,REJECT,interval=3600\n\
                   Chosen=select,DIRECT,REJECT\n[Rule]\nFINAL,DIRECT\n";
    for name in ["history-a", "history-b"] {
        std::fs::write(runtime.dir.join(format!("{name}.conf")), profile).unwrap();
    }
    let post = |path: &str, body: Value| {
        response_json(
            post_json(&client, format!("{}{path}", runtime.base_url), body)
                .bearer_auth(CONTROL_PASSWORD)
                .send()
                .unwrap()
                .error_for_status()
                .unwrap(),
        )
    };
    let groups = || {
        response_json(
            client
                .get(format!("{}/spike/groups", runtime.base_url))
                .bearer_auth(CONTROL_PASSWORD)
                .send()
                .unwrap()
                .error_for_status()
                .unwrap(),
        )
    };
    let group = |groups: Value, name: &str| {
        groups["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|group| group["name"] == name)
            .unwrap()
            .clone()
    };
    assert_eq!(
        post(
            "/spike/profiles/switch",
            serde_json::json!({"name":"history-a"})
        )["ok"],
        true
    );
    let tested = post("/spike/groups/test", serde_json::json!({"group":"Auto"}));
    assert_eq!(tested["results"][0]["ok"], false);
    let observed = group(groups(), "Auto")["member_info"][0].clone();
    assert_eq!(observed["last_test_ok"], false);
    assert!(observed["last_test_at_unix_ms"].is_number());
    assert_eq!(
        post(
            "/spike/select",
            serde_json::json!({"group":"Chosen", "member":"REJECT"})
        )["ok"],
        true
    );
    assert_eq!(post("/spike/reload", serde_json::json!({}))["ok"], true);
    assert_eq!(group(groups(), "Auto")["member_info"][0], observed);
    assert_eq!(group(groups(), "Chosen")["selected"], "REJECT");

    assert_eq!(
        post(
            "/spike/profiles/switch",
            serde_json::json!({"name":"history-b"})
        )["ok"],
        true
    );
    assert!(group(groups(), "Auto")["member_info"][0]["last_test_ok"].is_null());
    assert_eq!(group(groups(), "Chosen")["selected"], "DIRECT");

    #[cfg(unix)]
    {
        assert_eq!(
            post(
                "/spike/profiles/switch",
                serde_json::json!({"name":"history-a"})
            )["ok"],
            true
        );
        assert_eq!(group(groups(), "Chosen")["selected"], "REJECT");
        post("/spike/groups/test", serde_json::json!({"group":"Auto"}));
        let observed = group(groups(), "Auto")["member_info"][0].clone();
        std::os::unix::fs::symlink(
            runtime.dir.join("history-a.conf"),
            runtime.dir.join("history-alias.conf"),
        )
        .unwrap();
        assert_eq!(
            post(
                "/spike/profiles/switch",
                serde_json::json!({"name":"history-alias"})
            )["ok"],
            true
        );
        assert_eq!(group(groups(), "Auto")["member_info"][0], observed);
        assert_eq!(group(groups(), "Chosen")["selected"], "REJECT");
        std::fs::remove_file(runtime.dir.join("history-alias.conf")).unwrap();
        std::os::unix::fs::symlink(
            runtime.dir.join("history-b.conf"),
            runtime.dir.join("history-alias.conf"),
        )
        .unwrap();
        assert_eq!(post("/spike/reload", serde_json::json!({}))["ok"], true);
        assert!(group(groups(), "Auto")["member_info"][0]["last_test_ok"].is_null());
        assert_eq!(group(groups(), "Chosen")["selected"], "DIRECT");
    }

    assert_eq!(
        post(
            "/spike/profiles/switch",
            serde_json::json!({"name":"history-b"})
        )["ok"],
        true
    );
    assert!(group(groups(), "Auto")["member_info"][0]["last_test_ok"].is_null());
    assert_eq!(group(groups(), "Chosen")["selected"], "DIRECT");
}

fn post_json(client: &Client, url: String, body: Value) -> reqwest::blocking::RequestBuilder {
    client
        .post(url)
        .header("content-type", "application/json")
        .body(body.to_string())
}

fn serve_loopback_text(body: &str, name: &str) -> String {
    use std::io::{Read, Write};
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let body = body.to_string();
    std::thread::spawn(move || {
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        for _ in 0..8 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(response.as_bytes());
            }
        }
    });
    format!("http://127.0.0.1:{}/{name}", addr.port())
}

fn read_native(client: &Client, runtime: &RunningSpike, path: &str) -> Value {
    let response = client
        .get(format!("{}/spike/{path}", runtime.base_url))
        .bearer_auth(CONTROL_PASSWORD)
        .send()
        .unwrap();
    assert!(
        response.status().is_success(),
        "{path}: {}",
        response.status()
    );
    response_json(response)
}

#[test]
fn network_diagnostic_routes_return_structured_results() {
    let runtime = RunningSpike::start();
    let client = Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();
    let response = response_json(
        post_json(
            &client,
            format!("{}/spike/network/test-v4-router", runtime.base_url),
            serde_json::json!({}),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert!(response["revision"].as_u64().is_some());
    assert!(response["ok"].as_bool().is_some());
    if response["ok"] == true {
        assert!(response["ping"].as_u64().is_some());
        assert!(response["router"].as_str().is_some());
    } else {
        assert!(response["error"].as_str().is_some());
    }
    let udp = response_json(
        post_json(
            &client,
            format!("{}/spike/policies/test-all-udp", runtime.base_url),
            serde_json::json!({}),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert!(udp["revision"].as_u64().is_some());
    assert!(udp["ok"].as_bool().is_some());
    assert!(udp["results"].as_array().is_some());
}

#[test]
fn http_capture_edit_route_changes_one_filter_and_rejects_invalid_edits() {
    let runtime = RunningSpike::start();
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let edit = |body: Value| {
        post_json(
            &client,
            format!("{}/spike/http-capture/edit", runtime.base_url),
            body,
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap()
    };
    let filter = serde_json::json!({
        "hide_crash_reporters": false,
        "hide_udp": true,
        "only_http": true,
        "hide_apple": false,
        "mode": "include",
        "keywords": ["example.test"],
    });
    let edited = response_json(edit(
        serde_json::json!({"setting": "capture_filter", "filter": filter}),
    ));
    assert_eq!(edited["settings"]["capture_filter"], filter);
    assert_eq!(edited["settings"]["enabled"], false);
    assert_eq!(
        edited["settings"]["memory_filter"]["mode"], "none",
        "the other filter is untouched"
    );
    assert_eq!(
        edit(serde_json::json!({"setting": "unknown"})).status(),
        reqwest::StatusCode::BAD_REQUEST
    );
    assert_eq!(
        read_native(&client, &runtime, "http-capture")["settings"]["capture_filter"],
        filter
    );
}

#[test]
fn policy_avoidance_route_validates_and_reports_the_runtime_set() {
    let runtime = RunningSpike::start();
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let update = |body: Value| {
        post_json(
            &client,
            format!("{}/spike/policies/avoided", runtime.base_url),
            body,
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap()
    };

    assert_eq!(
        read_native(&client, &runtime, "policies/avoided")["policies"],
        serde_json::json!([])
    );
    let added = response_json(update(
        serde_json::json!({"action": "add", "policies": ["A"]}),
    ));
    assert_eq!(added["policies"], serde_json::json!(["A"]));
    for body in [
        serde_json::json!({"action": "add", "policies": ["B", "Missing"]}),
        serde_json::json!({"action": "add", "policies": ["b"]}),
        serde_json::json!({"action": "add", "policies": []}),
        serde_json::json!({"action": "toggle", "policies": ["B"]}),
    ] {
        assert_eq!(
            update(body.clone()).status(),
            reqwest::StatusCode::BAD_REQUEST,
            "{body}"
        );
    }
    assert_eq!(
        read_native(&client, &runtime, "policies/avoided")["policies"],
        serde_json::json!(["A"]),
        "a rejected request changes nothing"
    );
    let cleared = response_json(update(serde_json::json!({"action": "clear"})));
    assert_eq!(cleared["policies"], serde_json::json!([]));
}

#[test]
fn http_api_separates_spike_native_and_surge_compat_routes() {
    let runtime = RunningSpike::start();
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    let unauthenticated = client
        .get(format!("{}/outbound", runtime.base_url))
        .send()
        .unwrap();
    assert_eq!(unauthenticated.status(), reqwest::StatusCode::UNAUTHORIZED);

    for path in ["/v1/geoip?ip=203.0.113.7", "/geoip?ip=2001%3Adb8%3A%3A7"] {
        let unauthorized = client
            .get(format!("{}{path}", runtime.base_url))
            .send()
            .unwrap();
        assert_eq!(unauthorized.status(), reqwest::StatusCode::UNAUTHORIZED);
        let lookup = response_json(
            client
                .get(format!("{}{path}", runtime.base_url))
                .header("X-Key", CONTROL_PASSWORD)
                .send()
                .unwrap(),
        );
        assert_eq!(lookup.as_object().unwrap().len(), 6);
        for field in [
            "address",
            "country",
            "asn",
            "organization",
            "geoip-db-date",
            "asn-db-date",
        ] {
            assert!(lookup.get(field).is_some(), "{field}");
        }
    }

    let outbound = response_json(
        client
            .get(format!("{}/outbound", runtime.base_url))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert_eq!(outbound, serde_json::json!({ "mode": "rule" }));

    let matched = response_json(
        client
            .get(format!(
                "{}/spike/rules/match?host=final.example.test",
                runtime.base_url
            ))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert_eq!(matched["source"]["kind"], "profile");
    assert_eq!(matched["source"]["line"], 15);
    assert!(matched["source"].get("sets").is_none());

    let global = response_json(
        post_json(
            &client,
            format!("{}/v1/outbound/global", runtime.base_url),
            serde_json::json!({ "policy": "A" }),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert_eq!(global, serde_json::json!({ "policy": "A" }));

    let outbound = response_json(
        client
            .get(format!("{}/v1/outbound", runtime.base_url))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert_eq!(outbound, serde_json::json!({ "mode": "proxy" }));

    let outbound = response_json(
        post_json(
            &client,
            format!("{}/outbound", runtime.base_url),
            serde_json::json!({ "mode": "rule" }),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert_eq!(outbound, serde_json::json!({ "mode": "rule" }));

    let selected = response_json(
        client
            .get(format!(
                "{}/v1/policy_groups/select?group_name=Select",
                runtime.base_url
            ))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert_eq!(selected, serde_json::json!({ "policy": "A" }));

    let selected = response_json(
        post_json(
            &client,
            format!("{}/policy_groups/select", runtime.base_url),
            serde_json::json!({ "group_name": "Select", "policy": "B" }),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert_eq!(selected, serde_json::json!({ "policy": "B" }));

    let feature = response_json(
        client
            .get(format!("{}/v1/features/scripting", runtime.base_url))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert_eq!(feature, serde_json::json!({ "enabled": true }));

    let rejected = post_json(
        &client,
        format!("{}/features/system_proxy", runtime.base_url),
        serde_json::json!({ "enabled": true }),
    )
    .header("X-Key", CONTROL_PASSWORD)
    .send()
    .unwrap();
    assert_eq!(rejected.status(), reqwest::StatusCode::BAD_REQUEST);

    let detail = response_json(
        client
            .get(format!(
                "{}/v1/policies/detail?policy_name=A",
                runtime.base_url
            ))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert_eq!(detail["policy"]["name"], "A");
    assert_eq!(detail["policy"]["type"], "http");

    let requests = response_json(
        client
            .get(format!("{}/v1/requests/active", runtime.base_url))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert_eq!(requests["requests"].as_array().unwrap().len(), 0);

    let kill_missing = post_json(
        &client,
        format!("{}/requests/kill", runtime.base_url),
        serde_json::json!({ "id": 999999 }),
    )
    .header("X-Key", CONTROL_PASSWORD)
    .send()
    .unwrap();
    assert_eq!(kill_missing.status(), reqwest::StatusCode::NOT_FOUND);
    assert_eq!(response_json(kill_missing)["ok"], false);

    let rules = response_json(
        client
            .get(format!("{}/v1/rules", runtime.base_url))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert_eq!(rules["rule_count"], 1);
    assert_eq!(rules["rules"][0]["rule"], "FINAL,Select");

    let traffic = response_json(
        client
            .get(format!("{}/traffic", runtime.base_url))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert!(traffic["upload"].is_number());
    assert!(traffic["download"].is_number());

    let speed = response_json(
        client
            .get(format!("{}/v1/traffic/speed", runtime.base_url))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert!(speed["in"].is_u64());
    assert!(speed["out"].is_u64());
    for key in ["downloadSpeedHistory", "uploadSpeedHistory"] {
        let history = speed[key].as_array().unwrap();
        assert_eq!(history.len(), 60, "{key} holds one minute of samples");
        assert!(history.iter().all(serde_json::Value::is_u64));
    }

    let test_results = response_json(
        client
            .get(format!(
                "{}/v1/policy_groups/test_results",
                runtime.base_url
            ))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert!(test_results["results"]["Select"].is_object());

    let modules = response_json(
        client
            .get(format!("{}/v1/modules", runtime.base_url))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert_eq!(modules["ok"], true);
    assert!(modules["available"].as_array().unwrap().is_empty());
    assert!(modules["enabled"].as_array().unwrap().is_empty());

    let module_url = serve_loopback_text(
        "#!name=Ads\n[Rule]\nDOMAIN,ads.example.test,REJECT\n",
        "ads.sgmodule",
    );
    let installed = response_json(
        post_json(
            &client,
            format!("{}/v1/modules", runtime.base_url),
            serde_json::json!({
                "name": "Ads",
                "url": module_url
            }),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert_eq!(installed["ok"], true, "{installed}");
    assert_eq!(installed["enabled"][0], "Ads");
    assert_eq!(installed["modules"][0]["source"], "installed");
    assert!(
        !installed["modules"][0]["url"]
            .as_str()
            .unwrap()
            .contains("?")
    );

    let rules = response_json(
        client
            .get(format!("{}/v1/rules", runtime.base_url))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert!(
        rules["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule["rule"] == "DOMAIN,ads.example.test,REJECT"),
        "{rules}"
    );

    let invalid_module_url = serve_loopback_text(
        "[Rule]\nDOMAIN,invalid.example.test,MissingPolicy\n",
        "invalid.sgmodule",
    );
    let rejected = post_json(
        &client,
        format!("{}/v1/modules", runtime.base_url),
        serde_json::json!({
            "name": "Ads",
            "url": invalid_module_url
        }),
    )
    .header("X-Key", CONTROL_PASSWORD)
    .send()
    .unwrap();
    assert_eq!(rejected.status(), reqwest::StatusCode::BAD_REQUEST);

    let partial_uninstall = post_json(
        &client,
        format!("{}/v1/modules", runtime.base_url),
        serde_json::json!({ "uninstall": ["Ads", "Missing"] }),
    )
    .header("X-Key", CONTROL_PASSWORD)
    .send()
    .unwrap();
    assert_eq!(partial_uninstall.status(), reqwest::StatusCode::BAD_REQUEST);
    let modules = response_json(
        client
            .get(format!("{}/v1/modules", runtime.base_url))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert_eq!(modules["modules"][0]["name"], "Ads", "{modules}");
    let rules = response_json(
        client
            .get(format!("{}/v1/rules", runtime.base_url))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert!(
        rules["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule["rule"] == "DOMAIN,ads.example.test,REJECT"),
        "{rules}"
    );
    assert!(
        rules["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| rule["rule"] != "DOMAIN,invalid.example.test,MissingPolicy"),
        "{rules}"
    );

    let disabled = response_json(
        post_json(
            &client,
            format!("{}/v1/modules", runtime.base_url),
            serde_json::json!({ "Ads": false }),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert!(
        disabled["enabled"]
            .as_array()
            .unwrap()
            .iter()
            .all(|name| name != "Ads"),
        "{disabled}"
    );
    let rules = response_json(
        client
            .get(format!("{}/v1/rules", runtime.base_url))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert!(
        rules["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| rule["rule"] != "DOMAIN,ads.example.test,REJECT"),
        "{rules}"
    );

    let removed = response_json(
        post_json(
            &client,
            format!("{}/v1/modules", runtime.base_url),
            serde_json::json!({ "uninstall": "Ads" }),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert!(
        removed["available"].as_array().unwrap().is_empty(),
        "{removed}"
    );

    let log_level = response_json(
        post_json(
            &client,
            format!("{}/v1/log/level", runtime.base_url),
            serde_json::json!({ "level": "warning" }),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert_eq!(log_level["ok"], true);

    let not_found = client
        .get(format!("{}/v1/not-mapped", runtime.base_url))
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap();
    assert_eq!(not_found.status(), reqwest::StatusCode::NOT_FOUND);

    let native = response_json(
        client
            .get(format!("{}/spike/outbound", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert_eq!(native["schema_version"], 1);
    assert_eq!(native["mode"], "rule");

    let script = response_json(
        post_json(
            &client,
            format!("{}/spike/scripts/evaluate", runtime.base_url),
            serde_json::json!({ "name": "api" }),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    let result = &script["result"];
    assert_eq!(result["initial"], "rule");
    assert_eq!(result["global"], "A");
    assert_eq!(result["selected"], "B");
    assert_eq!(result["next"], "B");
    assert_eq!(result["detail"], "A");
    assert_eq!(result["activeRequests"], 0);
    assert_eq!(result["ruleCount"], 1);
    assert_eq!(result["modulesOk"], true);
    assert_eq!(result["moduleCount"], 0);
    assert!(
        result["rejected"]
            .as_str()
            .unwrap()
            .contains("macOS helper is unavailable")
    );

    let bad = post_json(
        &client,
        format!("{}/spike/scripts/evaluate", runtime.base_url),
        serde_json::json!({ "name": "bad" }),
    )
    .header("X-Key", CONTROL_PASSWORD)
    .send()
    .unwrap();
    assert_eq!(bad.status(), reqwest::StatusCode::BAD_REQUEST);
    let bad = response_json(bad);
    assert!(
        bad["error"]
            .as_str()
            .unwrap()
            .contains("unsupported $httpAPI route")
    );

    let script_text = response_json(
        post_json(
            &client,
            format!("{}/v1/scripting/evaluate", runtime.base_url),
            serde_json::json!({
                "script_text": "$done({trigger: $trigger, cron: $cronexp});",
                "mock_type": "cron"
            }),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert_eq!(script_text["ok"], true);
    assert_eq!(script_text["result"]["trigger"], "http-api");
    assert_eq!(script_text["result"]["cron"], "* * * * *");

    let cron = response_json(
        post_json(
            &client,
            format!("{}/v1/scripting/cron/evaluate", runtime.base_url),
            serde_json::json!({ "script_name": "nightly" }),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert_eq!(cron["ok"], true);
    assert_eq!(cron["name"], "nightly");
    assert_eq!(cron["result"]["trigger"], "http-api");
    assert_eq!(cron["result"]["cron"], "0 2 * * *");

    let not_cron = response_json(
        post_json(
            &client,
            format!("{}/v1/scripting/cron/evaluate", runtime.base_url),
            serde_json::json!({ "script_name": "api" }),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert!(
        not_cron["error"]
            .as_str()
            .unwrap()
            .contains("not a cron script")
    );

    let unknown = response_json(
        post_json(
            &client,
            format!("{}/v1/policies/test", runtime.base_url),
            serde_json::json!({
                "policy_names": ["Missing"],
                "url": "http://example.test/"
            }),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert!(
        unknown["error"]
            .as_str()
            .unwrap()
            .contains("unknown policy")
    );

    let probed = response_json(
        post_json(
            &client,
            format!("{}/v1/policies/test", runtime.base_url),
            serde_json::json!({
                "policy_names": ["DIRECT"],
                "url": "http://127.0.0.1:9/"
            }),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert_eq!(probed["results"][0]["policy"], "DIRECT");
    assert_eq!(probed["results"][0]["ok"], false);
    assert!(probed["results"][0]["error"].as_str().is_some());

    let dns_cache = response_json(
        client
            .get(format!("{}/v1/dns", runtime.base_url))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert!(dns_cache["dnsCache"].is_array());

    let delay = post_json(
        &client,
        format!("{}/v1/test/dns_delay", runtime.base_url),
        serde_json::json!({}),
    )
    .header("X-Key", CONTROL_PASSWORD)
    .send()
    .unwrap();
    let delay_json = response_json(delay);
    assert!(
        delay_json.get("delay").and_then(Value::as_u64).is_some()
            || delay_json.get("error").and_then(Value::as_str).is_some(),
        "{delay_json}"
    );

    std::fs::write(
        runtime.dir.join("alt.conf"),
        "[General]\nloglevel = error\n\
         [Proxy]\nA = http, 127.0.0.1, 8001\nB = http, 127.0.0.1, 8002\n\
         [Proxy Group]\nSelect = select, A, B, DIRECT\n\
         [Rule]\nFINAL,Select\n",
    )
    .unwrap();
    let profiles = response_json(
        client
            .get(format!("{}/v1/profiles", runtime.base_url))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    let names = profiles["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str())
        .collect::<Vec<_>>();
    assert!(names.contains(&"profile"));
    assert!(names.contains(&"alt"));

    let checked = response_json(
        post_json(
            &client,
            format!("{}/v1/profiles/check", runtime.base_url),
            serde_json::json!({ "name": "alt" }),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert!(checked.get("error").unwrap().is_null());

    let current = response_json(
        client
            .get(format!(
                "{}/v1/profiles/current?sensitive=0",
                runtime.base_url
            ))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    let text = current["profile"].as_str().unwrap();
    assert!(text.contains("[Proxy]"));
    assert!(!text.contains(CONTROL_PASSWORD), "{text}");
    assert!(text.contains("http-api = <redacted>@127.0.0.1:"), "{text}");

    let switched = response_json(
        post_json(
            &client,
            format!("{}/v1/profiles/switch", runtime.base_url),
            serde_json::json!({ "name": "alt" }),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert_eq!(switched["ok"], true);
    let alt_selected = response_json(
        client
            .get(format!(
                "{}/v1/policy_groups/select?group_name=Select",
                runtime.base_url
            ))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert_eq!(alt_selected, serde_json::json!({ "policy": "A" }));

    let switched_back = response_json(
        post_json(
            &client,
            format!("{}/v1/profiles/switch", runtime.base_url),
            serde_json::json!({ "name": "profile" }),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert_eq!(switched_back["ok"], true);
    let original_selected = response_json(
        client
            .get(format!(
                "{}/v1/policy_groups/select?group_name=Select",
                runtime.base_url
            ))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert_eq!(original_selected, serde_json::json!({ "policy": "B" }));

    for (name, marker) in [
        ("race-a", "profile-race-a-marker"),
        ("race-b", "profile-race-b-marker"),
    ] {
        std::fs::write(
            runtime.dir.join(format!("{name}.conf")),
            format!("[General]\nloglevel = error\n# {marker}\n[Rule]\nFINAL,DIRECT\n"),
        )
        .unwrap();
    }
    for _ in 0..12 {
        let barrier = Arc::new(Barrier::new(3));
        let handles = ["race-a", "race-b"].map(|name| {
            let barrier = Arc::clone(&barrier);
            let url = format!("{}/v1/profiles/switch", runtime.base_url);
            std::thread::spawn(move || {
                let client = Client::new();
                barrier.wait();
                response_json(
                    post_json(&client, url, serde_json::json!({ "name": name }))
                        .header("X-Key", CONTROL_PASSWORD)
                        .send()
                        .unwrap(),
                )
            })
        });
        barrier.wait();
        let responses = handles.map(|handle| handle.join().unwrap());
        assert!(responses.iter().all(|response| response["ok"] == true));
        let latest = responses
            .iter()
            .max_by_key(|response| response["revision"].as_u64().unwrap())
            .unwrap();
        let current = response_json(
            client
                .get(format!(
                    "{}/v1/profiles/current?sensitive=0",
                    runtime.base_url
                ))
                .header("X-Key", CONTROL_PASSWORD)
                .send()
                .unwrap(),
        );
        let expected_marker = match latest["name"].as_str().unwrap() {
            "race-a" => "profile-race-a-marker",
            "race-b" => "profile-race-b-marker",
            name => panic!("unexpected switched profile {name}"),
        };
        assert!(
            current["profile"]
                .as_str()
                .unwrap()
                .contains(expected_marker),
            "latest response {latest} does not match active profile {current}"
        );
    }
}

#[test]
fn traffic_stat_records_route_reports_each_period_and_rejects_unknown_ones() {
    let runtime = RunningSpike::start();
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    for period in ["today", "this-month", "last-month"] {
        let records = read_native(&client, &runtime, &format!("traffic-stat-records/{period}"));
        assert_eq!(records["schema_version"], 1);
        assert_eq!(records["ok"], true);
        assert_eq!(records["period"], period);
        assert!(records["records"].is_array());
    }
    let unknown = client
        .get(format!(
            "{}/spike/traffic-stat-records/yesterday",
            runtime.base_url
        ))
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap();
    assert_eq!(unknown.status(), reqwest::StatusCode::BAD_REQUEST);
}
