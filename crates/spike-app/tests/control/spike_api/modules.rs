use super::*;
use runtime::events::EventStream;
use std::net::TcpStream;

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

/// The terminal snapshot of module task `id`. Completion is announced on the
/// event journal after the task records its outcome.
fn wait_module_task(client: &Client, runtime: &RunningSpike, id: &str) -> Value {
    let mut events = EventStream::open(
        &runtime.base_url,
        Some(CONTROL_PASSWORD),
        Duration::from_secs(5),
    );
    events.until(&format!("module task {id}"), || {
        let task = read_native(client, runtime, &format!("module-updates/{id}"));
        (task["status"] != "running").then_some(task)
    })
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
