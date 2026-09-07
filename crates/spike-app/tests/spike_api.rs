//! End-to-end contract for the `/spike/*` HTTP API compatibility surface.

use reqwest::blocking::Client;
use serde_json::Value;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Barrier};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CONTROL_PASSWORD: &str = "control-secret";

struct RunningSpike {
    child: Child,
    dir: PathBuf,
    base_url: String,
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
        let dir = std::env::temp_dir().join(format!(
            "spike-api-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("httpapi.js");
        std::fs::write(
            &script,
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
        )
        .unwrap();
        let bad_script = dir.join("bad-httpapi.js");
        std::fs::write(
            &bad_script,
            "$httpAPI('GET', '/v1/not-mapped', {}, function(result) { $done(result); });\n",
        )
        .unwrap();
        let cron_script = dir.join("cron.js");
        std::fs::write(
            &cron_script,
            "$done({trigger: $trigger, cron: $cronexp});\n",
        )
        .unwrap();
        let profile = dir.join("profile.conf");
        std::fs::write(
            &profile,
            format!(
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
            ),
        )
        .unwrap();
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
                "--state-dir",
                dir.join("state").to_str().unwrap(),
                "--cache-dir",
                dir.join("cache").to_str().unwrap(),
                "--runtime-dir",
                dir.join("runtime").to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, api_port));
        let mut runtime = Self {
            child,
            dir,
            base_url: format!("http://{address}"),
        };
        for _ in 0..200 {
            if TcpStream::connect(address).is_ok() {
                return runtime;
            }
            if let Some(status) = runtime.child.try_wait().unwrap() {
                panic!("Spike exited before /spike API startup: {status}");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("Spike /spike API did not start on {address}");
    }
}

impl Drop for RunningSpike {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn response_json(response: reqwest::blocking::Response) -> Value {
    serde_json::from_reader(response).unwrap()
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

    let outbound = response_json(
        client
            .get(format!("{}/outbound", runtime.base_url))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert_eq!(outbound, serde_json::json!({ "mode": "rule" }));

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
            .contains("cannot be toggled")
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
    assert!(!text.contains(CONTROL_PASSWORD) || text.contains("<redacted>"));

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
