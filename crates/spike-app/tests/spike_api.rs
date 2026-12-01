//! End-to-end contract for the `/spike/*` HTTP API compatibility surface.

use reqwest::blocking::Client;
use serde_json::Value;
use std::io::Read as _;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

const CONTROL_PASSWORD: &str = "control-secret";
static RUNTIME_LOCK: Mutex<()> = Mutex::new(());

#[cfg(unix)]
#[path = "spike_api/group_history.rs"]
mod group_history;

struct RunningSpike {
    _runtime_lock: MutexGuard<'static, ()>,
    child: Child,
    command: Command,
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
            "spike-api-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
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
        let mut command = Command::new(env!("CARGO_BIN_EXE_spike"));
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
                dir.join("state").to_str().unwrap(),
                "--cache-dir",
                dir.join("cache").to_str().unwrap(),
                "--runtime-dir",
                dir.join("runtime").to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let child = command.spawn().unwrap();
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, api_port));
        let mut runtime = Self {
            _runtime_lock: runtime_lock,
            child,
            command,
            dir,
            base_url: format!("http://{address}"),
        };
        runtime.wait_ready();
        runtime
    }

    fn restart(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        self.child = self.command.spawn().unwrap();
        self.wait_ready();
    }

    fn wait_ready(&mut self) {
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(1))
            .build()
            .unwrap();
        let profile = std::fs::canonicalize(self.dir.join("profile.conf")).unwrap();
        for _ in 0..200 {
            if let Some(status) = self.child.try_wait().unwrap() {
                let mut detail = String::new();
                if let Some(mut stderr) = self.child.stderr.take() {
                    let _ = stderr.read_to_string(&mut detail);
                }
                panic!("Spike exited before its API was ready: {status}\n{detail}");
            }
            if let Ok(response) = client
                .get(format!("{}/spike/status", self.base_url))
                .bearer_auth(CONTROL_PASSWORD)
                .send()
                .and_then(|response| response.error_for_status())
                && let Ok(bytes) = response.bytes()
                && let Ok(status) = serde_json::from_slice::<Value>(&bytes)
                && status["profile"].as_str().is_some_and(|path| {
                    std::fs::canonicalize(path).is_ok_and(|actual| actual == profile)
                })
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let last_response = match client
            .get(format!("{}/spike/status", self.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
        {
            Ok(response) => format!(
                "status={} body={}",
                response.status(),
                response.text().unwrap_or_default()
            ),
            Err(error) => format!("request failed: {error}"),
        };
        let _ = self.child.kill();
        let _ = self.child.wait();
        let mut detail = String::new();
        if let Some(mut stderr) = self.child.stderr.take() {
            let _ = stderr.read_to_string(&mut detail);
        }
        panic!("Spike's own API did not become ready\n{last_response}\n{detail}");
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

struct HeldModule {
    address: SocketAddr,
    entered: std::sync::mpsc::Receiver<()>,
    release: std::sync::mpsc::Sender<()>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl HeldModule {
    fn new(body: &'static str) -> Self {
        use std::io::{Read, Write};
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let (started, entered) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let _ = stream.read(&mut [0u8; 4096]);
            let _ = started.send(());
            let _ = released.recv_timeout(Duration::from_secs(10));
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        });
        Self {
            address,
            entered,
            release,
            thread: Some(thread),
        }
    }

    fn url(&self) -> String {
        format!("http://{}/module.sgmodule?token=mock-token", self.address)
    }
}

impl Drop for HeldModule {
    fn drop(&mut self) {
        let _ = self.release.send(());
        // Wake accept if a failed assertion prevented the expected request.
        let _ = TcpStream::connect_timeout(&self.address, Duration::from_millis(100));
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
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

fn wait_module_task(client: &Client, runtime: &RunningSpike, id: &str) -> Value {
    for _ in 0..200 {
        let task = read_native(client, runtime, &format!("module-updates/{id}"));
        if task["status"] != "running" {
            return task;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("module task did not settle");
}

#[test]
fn server_modules_replace_and_restore_the_mtproto_listener_transactionally() {
    let runtime = RunningSpike::start();
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let reservations: Vec<_> = (0..3)
        .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
        .collect();
    let ports: Vec<_> = reservations
        .iter()
        .map(|socket| socket.local_addr().unwrap().port())
        .collect();
    let profile = runtime.dir.join("profile.conf");
    let original = std::fs::read_to_string(&profile).unwrap();
    let section = |port: u16| {
        format!(
            "[MTProto]\ninterface = 127.0.0.1\nport = {port}\nsecret = 0123456789abcdef0123456789abcdef\ndc-config-url = http://127.0.0.1:1/dc.json\n"
        )
    };
    let base = format!(
        "{}{}",
        original.replace("[Rule]\n", "[Rule]\nDOMAIN,127.0.0.1,REJECT\n"),
        section(ports[0])
    );
    std::fs::write(&profile, &base).unwrap();
    drop(reservations);
    let response = post_json(
        &client,
        format!("{}/spike/reload", runtime.base_url),
        serde_json::json!({}),
    )
    .bearer_auth(CONTROL_PASSWORD)
    .send()
    .unwrap();
    assert_eq!(response_json(response)["ok"], true);
    let assert_listener = |port: u16| {
        let status = read_native(&client, &runtime, "status");
        let listeners: Vec<_> = status["listeners"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|listener| listener["kind"] == "mtproto")
            .collect();
        assert_eq!(listeners.len(), 1, "{status}");
        assert_eq!(listeners[0]["address"], format!("127.0.0.1:{port}"));
        assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok());
        assert!(
            status["listeners"]
                .as_array()
                .unwrap()
                .iter()
                .all(|listener| listener["kind"] != "snell")
        );
    };
    assert_listener(ports[0]);
    let module = runtime.dir.join("Server.sgmodule");
    std::fs::write(
        &module,
        format!(
            "{}[Snell Server]\nport = 6160\npsk = mock-psk\nversion = 6\n",
            section(ports[1])
        ),
    )
    .unwrap();
    let namespace = read_native(&client, &runtime, "module-updates")["task_namespace"].clone();
    let submit = |id: &str, enabled: bool| {
        let response = post_json(&client, format!("{}/spike/module-updates", runtime.base_url),
            serde_json::json!({"id":id,"task_namespace":namespace,"changes":{"source":"local","file":"Server.sgmodule","enabled":enabled}}))
            .bearer_auth(CONTROL_PASSWORD).send().unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::ACCEPTED);
        wait_module_task(&client, &runtime, id)
    };
    assert_eq!(submit("enable-server", true)["status"], "succeeded");
    assert_listener(ports[1]);
    assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, ports[0])).is_err());
    assert_eq!(std::fs::read_to_string(&profile).unwrap(), base);

    // A missing secret must not inherit the base secret or replace a live socket.
    std::fs::write(
        &module,
        format!("[MTProto]\ninterface = 127.0.0.1\nport = {}\n", ports[2]),
    )
    .unwrap();
    let response = post_json(
        &client,
        format!("{}/spike/reload", runtime.base_url),
        serde_json::json!({}),
    )
    .bearer_auth(CONTROL_PASSWORD)
    .send()
    .unwrap();
    assert!(!response.status().is_success());
    assert_listener(ports[1]);

    let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, ports[2])).unwrap();
    std::fs::write(&module, section(ports[2])).unwrap();
    let response = post_json(
        &client,
        format!("{}/spike/reload", runtime.base_url),
        serde_json::json!({}),
    )
    .bearer_auth(CONTROL_PASSWORD)
    .send()
    .unwrap();
    assert!(!response.status().is_success());
    assert_listener(ports[1]);
    drop(occupied);
    assert_eq!(submit("disable-server", false)["status"], "succeeded");
    assert_listener(ports[0]);
    assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, ports[1])).is_err());
    assert_eq!(std::fs::read_to_string(&profile).unwrap(), base);
}

#[test]
fn module_update_tasks_survive_client_disconnect_and_reject_conflicts() {
    let mut runtime = RunningSpike::start();
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let namespace = read_native(&client, &runtime, "module-updates")["task_namespace"].clone();
    assert!(!namespace.as_str().unwrap().is_empty());
    assert_eq!(
        client
            .get(format!("{}/spike/module-updates", runtime.base_url))
            .send()
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    let source = HeldModule::new("[Rule]\nDOMAIN,blocked.example.test,REJECT\n");
    let request = serde_json::json!({
        "id": "install-one", "task_namespace": namespace,
        "changes": { "name": "Example", "url": source.url() }
    });
    let post = |body| {
        post_json(
            &client,
            format!("{}/spike/module-updates", runtime.base_url),
            body,
        )
        .bearer_auth(CONTROL_PASSWORD)
        .send()
        .unwrap()
    };
    let response = post(request.clone());
    assert_eq!(response.status(), reqwest::StatusCode::ACCEPTED);
    let accepted = response_json(response);
    source.entered.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(
        read_native(&Client::new(), &runtime, "module-updates/install-one")["status"],
        "running"
    );
    assert_eq!(response_json(post(request.clone())), accepted);
    let mut conflict = request.clone();
    conflict["id"] = "install-two".into();
    assert_eq!(post(conflict).status(), reqwest::StatusCode::CONFLICT);
    let mut conflict = request.clone();
    conflict["changes"]["enabled"] = false.into();
    assert_eq!(post(conflict).status(), reqwest::StatusCode::CONFLICT);
    let mut conflict = request.clone();
    conflict["task_namespace"] = "old-runtime".into();
    assert_eq!(post(conflict).status(), reqwest::StatusCode::CONFLICT);
    source.release.send(()).unwrap();
    assert_eq!(
        wait_module_task(&client, &runtime, "install-one")["status"],
        "succeeded"
    );
    assert_eq!(
        read_native(&client, &runtime, "modules")["modules"][0]["name"],
        "Example"
    );
    assert_eq!(response_json(post(request.clone()))["status"], "succeeded");

    let invalid = HeldModule::new("[Rule]\nDOMAIN,invalid.example.test,MissingPolicy\n");
    let failed = serde_json::json!({
        "id": "install-invalid", "task_namespace": namespace,
        "changes": { "name": "Example", "url": invalid.url() }
    });
    assert_eq!(post(failed).status(), reqwest::StatusCode::ACCEPTED);
    invalid
        .entered
        .recv_timeout(Duration::from_secs(5))
        .unwrap();
    invalid.release.send(()).unwrap();
    let task = wait_module_task(&client, &runtime, "install-invalid");
    assert_eq!(task["status"], "failed");
    assert!(!task.to_string().contains("mock-token"));
    assert!(task.get("changes").is_none());
    let rules = response_json(
        client
            .get(format!("{}/v1/rules", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap(),
    )
    .to_string();
    assert!(rules.contains("blocked.example.test"), "{rules}");
    assert!(!rules.contains("invalid.example.test"), "{rules}");

    runtime.restart();
    assert_ne!(
        read_native(&client, &runtime, "module-updates")["task_namespace"],
        namespace
    );
    assert_eq!(
        post_json(
            &client,
            format!("{}/spike/module-updates", runtime.base_url),
            request
        )
        .bearer_auth(CONTROL_PASSWORD)
        .send()
        .unwrap()
        .status(),
        reqwest::StatusCode::CONFLICT
    );
    assert!(
        read_native(&client, &runtime, "module-updates")["tasks"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        client
            .get(format!(
                "{}/spike/module-updates/install-one",
                runtime.base_url
            ))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .status(),
        reqwest::StatusCode::NOT_FOUND
    );
    assert_eq!(
        read_native(&client, &runtime, "modules")["modules"][0]["name"],
        "Example"
    );
}

#[test]
fn module_platform_metadata_survives_runtime_restart() {
    let mut runtime = RunningSpike::start();
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let namespace = read_native(&client, &runtime, "module-updates")["task_namespace"].clone();
    let source = HeldModule::new(
        "#!name=Mock Platform Module\n#!system=ios\n[Rule]\nDOMAIN,platform.example.test,REJECT\n",
    );
    let response = post_json(
        &client,
        format!("{}/spike/module-updates", runtime.base_url),
        serde_json::json!({
            "id": "install-platform-metadata", "task_namespace": namespace,
            "changes": { "name": "mock-platform", "url": source.url() }
        }),
    )
    .bearer_auth(CONTROL_PASSWORD)
    .send()
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::ACCEPTED);
    source.entered.recv_timeout(Duration::from_secs(5)).unwrap();
    source.release.send(()).unwrap();
    let task = wait_module_task(&client, &runtime, "install-platform-metadata");
    assert_eq!(task["status"], "succeeded", "{task}");
    let installed = read_native(&client, &runtime, "modules")["modules"][0].clone();
    assert_eq!(installed["system"], "ios");
    runtime.restart();
    let restored = read_native(&client, &runtime, "modules")["modules"][0].clone();
    assert_eq!(restored["system"], installed["system"]);
    assert_eq!(restored["display_name"], installed["display_name"]);
}

#[test]
fn module_arguments_apply_transactionally_and_survive_runtime_restart() {
    let mut runtime = RunningSpike::start();
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let namespace = read_native(&client, &runtime, "module-updates")["task_namespace"].clone();
    // Keep rules active on every host; platform metadata is tested separately.
    let source = HeldModule::new(
        "#!name=Example Module\n#!desc=Mock module parameters\n#!requirement=CORE_VERSION>=99999\n#!arguments=host=default.example.test&policy=REJECT\n[Rule]\nDOMAIN,%host%,%policy%\n",
    );
    let post = |id: &str, changes: Value| {
        let response = post_json(
            &client,
            format!("{}/spike/module-updates", runtime.base_url),
            serde_json::json!({"id":id,"task_namespace":namespace,"changes":changes}),
        )
        .bearer_auth(CONTROL_PASSWORD)
        .send()
        .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::ACCEPTED);
        response_json(response)
    };
    post(
        "install-arguments",
        serde_json::json!({"name":"Example","url":source.url(),"arguments":{"host":"initial.example.test"}}),
    );
    source.entered.recv_timeout(Duration::from_secs(5)).unwrap();
    source.release.send(()).unwrap();
    assert_eq!(
        wait_module_task(&client, &runtime, "install-arguments")["status"],
        "succeeded"
    );
    let initial = read_native(&client, &runtime, "modules")["modules"][0].clone();
    assert_eq!(initial["display_name"], "Example Module");
    assert_eq!(initial["description"], "Mock module parameters");
    assert_eq!(initial["requirement"], "CORE_VERSION>=99999");
    assert_eq!(initial["argument_defaults"]["host"], "default.example.test");
    assert_eq!(initial["arguments"]["host"], "initial.example.test");
    post(
        "disable-named-module",
        serde_json::json!({"name":"Example","enabled":false}),
    );
    assert_eq!(
        wait_module_task(&client, &runtime, "disable-named-module")["status"],
        "succeeded"
    );
    let disabled = read_native(&client, &runtime, "modules")["modules"][0].clone();
    assert_eq!(disabled["enabled"], false);
    assert_eq!(disabled["arguments"], initial["arguments"]);
    post(
        "enable-named-module",
        serde_json::json!({"name":"Example","enabled":true}),
    );
    assert_eq!(
        wait_module_task(&client, &runtime, "enable-named-module")["status"],
        "succeeded"
    );
    post(
        "change-arguments",
        serde_json::json!({"name":"Example","arguments":{"host":"updated.example.test"}}),
    );
    assert_eq!(
        wait_module_task(&client, &runtime, "change-arguments")["status"],
        "succeeded"
    );
    let updated = read_native(&client, &runtime, "modules")["modules"][0].clone();
    assert_eq!(updated["arguments"]["host"], "updated.example.test");
    post(
        "invalid-arguments",
        serde_json::json!({"name":"Example","arguments":{"host":"broken.example.test","policy":"MissingPolicy"}}),
    );
    let task = wait_module_task(&client, &runtime, "invalid-arguments");
    assert_eq!(task["status"], "failed");
    assert!(!task.to_string().contains("MissingPolicy"));
    assert_eq!(
        read_native(&client, &runtime, "modules")["modules"][0],
        updated
    );
    let rules = || {
        response_json(
            client
                .get(format!("{}/v1/rules", runtime.base_url))
                .bearer_auth(CONTROL_PASSWORD)
                .send()
                .unwrap(),
        )
        .to_string()
    };
    assert!(rules().contains("updated.example.test"));
    assert!(!rules().contains("broken.example.test"));
    runtime.restart();
    assert_eq!(
        read_native(&client, &runtime, "modules")["modules"][0]["arguments"]["host"],
        "updated.example.test"
    );
    let namespace = read_native(&client, &runtime, "module-updates")["task_namespace"].clone();
    let response = post_json(&client,format!("{}/spike/module-updates",runtime.base_url),serde_json::json!({"id":"reset-arguments","task_namespace":namespace,"changes":{"name":"Example","arguments":{}}})).bearer_auth(CONTROL_PASSWORD).send().unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::ACCEPTED);
    assert_eq!(
        wait_module_task(&client, &runtime, "reset-arguments")["status"],
        "succeeded"
    );
    assert_eq!(
        read_native(&client, &runtime, "modules")["modules"][0]["arguments"],
        serde_json::json!({})
    );
    let rules = response_json(
        client
            .get(format!("{}/v1/rules", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap(),
    )
    .to_string();
    assert!(rules.contains("default.example.test"));
}

#[test]
fn module_update_tasks_do_not_apply_to_a_replaced_profile() {
    let runtime = RunningSpike::start();
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let namespace = read_native(&client, &runtime, "module-updates")["task_namespace"].clone();
    let source = HeldModule::new("[Rule]\nDOMAIN,blocked.example.test,REJECT\n");
    let response = post_json(
        &client,
        format!("{}/spike/module-updates", runtime.base_url),
        serde_json::json!({
            "id": "old-profile", "task_namespace": namespace,
            "changes": { "name": "Example", "url": source.url() }
        }),
    )
    .bearer_auth(CONTROL_PASSWORD)
    .send()
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::ACCEPTED);
    source.entered.recv_timeout(Duration::from_secs(5)).unwrap();
    std::fs::write(
        runtime.dir.join("next.conf"),
        "[General]\nloglevel = error\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let switched = post_json(
        &client,
        format!("{}/spike/profiles/switch", runtime.base_url),
        serde_json::json!({ "name": "next" }),
    )
    .bearer_auth(CONTROL_PASSWORD)
    .send()
    .unwrap();
    assert!(
        switched.status().is_success(),
        "{}",
        response_json(switched)
    );
    source.release.send(()).unwrap();
    assert_eq!(
        wait_module_task(&client, &runtime, "old-profile")["status"],
        "failed"
    );
    assert!(
        read_native(&client, &runtime, "modules")["modules"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn local_module_instances_are_transactional_and_persist_without_profile_edits() {
    let mut runtime = RunningSpike::start();
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let profile = runtime.dir.join("profile.conf");
    let original = std::fs::read(&profile).unwrap();
    let module = runtime.dir.join("Local.sgmodule");
    std::fs::write(&module, "#!name=Local Module\n#!arguments=host=default.example.test&policy=REJECT\n[Rule]\nDOMAIN,%host%,%policy%\n").unwrap();
    let inventory = read_native(&client, &runtime, "modules");
    let entry = inventory["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["file"] == "Local.sgmodule")
        .unwrap();
    assert_eq!(entry["source"], "local");
    assert_eq!(entry["effective_enabled"], false);
    let submit = |runtime: &RunningSpike, id: &str, changes: Value| {
        let namespace = read_native(&client, runtime, "module-updates")["task_namespace"].clone();
        let response = post_json(
            &client,
            format!("{}/spike/module-updates", runtime.base_url),
            serde_json::json!({"id":id,"task_namespace":namespace,"changes":changes}),
        )
        .bearer_auth(CONTROL_PASSWORD)
        .send()
        .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::ACCEPTED);
        wait_module_task(&client, runtime, id)
    };
    assert_eq!(
        submit(
            &runtime,
            "enable-local",
            serde_json::json!({"source":"local","file":"Local.sgmodule","enabled":true,"arguments":{"host":"updated.example.test"}})
        )["status"],
        "succeeded"
    );
    let updated = read_native(&client, &runtime, "modules");
    let entry = updated["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["file"] == "Local.sgmodule")
        .unwrap()
        .clone();
    assert_eq!(entry["enabled"], true);
    assert_eq!(entry["arguments"]["host"], "updated.example.test");
    let response = post_json(
        &client,
        format!("{}/spike/modules/source", runtime.base_url),
        serde_json::json!({"file":"Local.sgmodule","profile_path":profile}),
    )
    .bearer_auth(CONTROL_PASSWORD)
    .send()
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let source = response_json(response);
    std::fs::write(
        runtime.dir.join("extra.dconf"),
        "[Rule]\nDOMAIN,second.example.test,REJECT\n",
    )
    .unwrap();
    let edited = "#!name=Local Module\n#!arguments=host=default.example.test&policy=REJECT\n[Rule]\nDOMAIN,%host%,%policy%\n#!include extra.dconf\n";
    assert_eq!(
        submit(
            &runtime,
            "edit-local-source",
            serde_json::json!({"source":"local","file":"Local.sgmodule","profile_path":profile,"expected_sha256":source["sha256"],"content":edited})
        )["status"],
        "succeeded"
    );
    assert_eq!(std::fs::read_to_string(&module).unwrap(), edited);
    let entry = read_native(&client, &runtime, "modules")["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["file"] == "Local.sgmodule")
        .unwrap()
        .clone();
    assert_eq!(
        entry["sections"],
        serde_json::json!([{"name": "Rule", "lines": [
            "DOMAIN,updated.example.test,REJECT",
            "DOMAIN,second.example.test,REJECT",
        ]}])
    );
    assert_eq!(
        submit(
            &runtime,
            "reject-stale-source",
            serde_json::json!({"source":"local","file":"Local.sgmodule","profile_path":profile,"expected_sha256":source["sha256"],"content":"[Rule]\nFINAL,REJECT\n"})
        )["status"],
        "failed"
    );
    let current = response_json(
        post_json(
            &client,
            format!("{}/spike/modules/source", runtime.base_url),
            serde_json::json!({"file":"Local.sgmodule","profile_path":profile}),
        )
        .bearer_auth(CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert_eq!(
        submit(
            &runtime,
            "reject-invalid-source",
            serde_json::json!({"source":"local","file":"Local.sgmodule","profile_path":profile,"expected_sha256":current["sha256"],"content":"[Proxy]\nMock = direct\n"})
        )["status"],
        "failed"
    );
    assert_eq!(std::fs::read_to_string(&module).unwrap(), edited);
    assert_eq!(
        submit(
            &runtime,
            "import-local-source",
            serde_json::json!({"source":"local","file":"Imported.sgmodule","profile_path":profile,"create":true,"content":"[Rule]\nDOMAIN,imported.example.test,REJECT\n"})
        )["status"],
        "succeeded"
    );
    assert!(runtime.dir.join("Imported.sgmodule").is_file());
    assert_eq!(
        submit(
            &runtime,
            "reject-overwrite-import",
            serde_json::json!({"source":"local","file":"Imported.sgmodule","profile_path":profile,"create":true,"content":"[Rule]\nFINAL,REJECT\n"})
        )["status"],
        "failed"
    );
    assert_eq!(
        submit(
            &runtime,
            "reject-stale-local-profile",
            serde_json::json!({"source":"local","file":"Local.sgmodule","profile_path":runtime.dir.join("other.conf"),"enabled":false})
        )["status"],
        "failed"
    );
    assert_eq!(
        submit(
            &runtime,
            "reject-local-arguments",
            serde_json::json!({"source":"local","file":"Local.sgmodule","arguments":{"policy":"UnknownPolicy"}})
        )["status"],
        "failed"
    );
    let retained = read_native(&client, &runtime, "modules");
    assert_eq!(
        retained["modules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["file"] == "Local.sgmodule")
            .unwrap(),
        &entry
    );
    assert_eq!(std::fs::read(&profile).unwrap(), original);
    runtime.restart();
    let retained = read_native(&client, &runtime, "modules");
    assert_eq!(
        retained["modules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["file"] == "Local.sgmodule")
            .unwrap(),
        &entry
    );
    assert_eq!(
        submit(
            &runtime,
            "reset-local",
            serde_json::json!({"source":"local","file":"Local.sgmodule","arguments":{}})
        )["status"],
        "succeeded"
    );
    assert_eq!(
        submit(
            &runtime,
            "traverse-local",
            serde_json::json!({"source":"local","file":"../Local.sgmodule","enabled":true})
        )["status"],
        "failed"
    );
    std::fs::remove_file(module).unwrap();
    assert_eq!(
        submit(
            &runtime,
            "disable-missing-local",
            serde_json::json!({"source":"local","file":"Local.sgmodule","enabled":false})
        )["status"],
        "succeeded"
    );
    assert_eq!(std::fs::read(profile).unwrap(), original);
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
