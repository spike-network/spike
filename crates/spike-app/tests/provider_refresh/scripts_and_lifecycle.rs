use super::*;

#[cfg(feature = "scripting")]
#[test]
fn module_script_resources_keep_ownership_without_extra_downloads() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let url = server.url("/script.js");
    let profile = format!(
        "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n\
         [Module]\nAlpha=feature.sgmodule,alias=Alpha,interval=3600\nBeta=feature.sgmodule,alias=Beta,interval=7200\n\
         [Script]\nMain=type=generic,script-path={url},script-update-interval=14400\nMainLocal=type=generic,script-path=shared.js\n\
         [Rule]\nFINAL,DIRECT\n"
    );
    let module = format!(
        "#!name=Display title\n#!arguments=alias:Feature,interval:3600\n\
         [Script]\n{{{{{{alias}}}}}}Remote=type=generic,script-path={url},script-update-interval={{{{{{interval}}}}}}\n\
         {{{{{{alias}}}}}}Local=type=generic,script-path=shared.js\n#!include scripts.inc\n"
    );
    let mut runtime = RunningSpike::start_with_profile_and_files(
        profile.clone(),
        &[
            ("feature.sgmodule", &module),
            (
                "scripts.inc",
                "[Script]\nIncluded=type=generic,script-path=included.js\n",
            ),
            ("shared.js", "true\n"),
            ("included.js", "true\n"),
        ],
    );
    let expected = serde_json::json!([
        {"type": "script", "from_module": null},
        {"type": "script", "from_module": "Alpha"},
        {"type": "script", "from_module": "Beta"},
    ]);
    let included = serde_json::json!([
        {"type": "script", "from_module": "Alpha"},
        {"type": "script", "from_module": "Beta"},
    ]);
    let assert_origins = |providers: &[Value], expected: &Value, included: &Value| {
        assert_eq!(providers.len(), 3);
        for row in providers {
            assert_eq!(row["type"], "script");
            assert_eq!(
                &row["references"],
                if row["source"] == "included.js" {
                    included
                } else {
                    expected
                }
            );
        }
    };
    let providers = runtime.providers();
    assert_origins(&providers, &expected, &included);
    let row = providers
        .iter()
        .find(|p| p["source_kind"] == "remote")
        .unwrap();
    let id = row["id"].as_str().unwrap().to_owned();
    assert_eq!(row["source"], url);
    assert_eq!(row["update_interval_seconds"], 3600);
    assert_eq!(runtime.status()["provider_refresh"]["script_providers"], 1);
    let requests = server.script_requests.load(Ordering::Relaxed);
    assert_eq!(requests, 1);
    assert!(
        runtime
            .force_refresh_target(Some(&id))
            .status()
            .is_success()
    );
    assert_eq!(server.script_requests.load(Ordering::Relaxed), requests + 1);
    std::fs::write(
        runtime.root.join("profile.conf"),
        profile.replace("Alpha=feature.sgmodule,alias=Alpha,interval=3600\n", ""),
    )
    .unwrap();
    assert_eq!(runtime.reload()["ok"], true);
    let expected = serde_json::json!([
        {"type": "script", "from_module": null},
        {"type": "script", "from_module": "Beta"},
    ]);
    let included = serde_json::json!([{ "type": "script", "from_module": "Beta" }]);
    assert_origins(&runtime.providers(), &expected, &included);
    assert_eq!(runtime.provider("script")["id"], id);
    assert_eq!(runtime.provider("script")["update_interval_seconds"], 7200);
    assert_eq!(server.script_requests.load(Ordering::Relaxed), requests + 1);
    runtime.restart();
    assert_origins(&runtime.providers(), &expected, &included);
    assert_eq!(server.script_requests.load(Ordering::Relaxed), requests + 1);
}

#[test]
fn remote_map_local_files_are_refreshable_providers() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let url = server.url("/map.bin");
    let mut runtime = RunningSpike::start_with_profile(format!(
        "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n\
         [Map Local]\n\
         ^http://map\\.example\\.test/a data-type=file data=\"{url}\" update-interval=3600\n\
         ^http://map\\.example\\.test/b data-type=file data=\"{url}\" update-interval=600\n\
         [Rule]\nFINAL,DIRECT\n"
    ));
    assert_eq!(server.map_local_requests.load(Ordering::Relaxed), 1);
    let row = runtime.provider("map-local");
    assert_eq!(row["source"], url);
    assert_eq!(row["source_kind"], "remote");
    assert_eq!(row["status"], "ready");
    assert_eq!(row["update_interval_seconds"], 600);
    assert_eq!(
        row["references"],
        serde_json::json!([{ "type": "data", "from_module": null }])
    );
    assert_eq!(
        runtime.status()["provider_refresh"]["map_local_providers"],
        1
    );
    assert_eq!(
        runtime.cached_resource("map-local"),
        [0, 0xff, b'm', b'a', b'p']
    );
    let id = row["id"].as_str().unwrap().to_owned();

    server.response.lock().unwrap().map_local_body = vec![0xfe, b'n', b'e', b'w'];
    let refreshed = runtime.force_refresh_target(Some(&id));
    assert!(
        refreshed.status().is_success(),
        "{}",
        refreshed.text().unwrap()
    );
    assert_eq!(server.map_local_requests.load(Ordering::Relaxed), 2);
    assert_eq!(
        runtime.cached_resource("map-local"),
        [0xfe, b'n', b'e', b'w']
    );
    assert_eq!(runtime.provider_id("map-local"), id);

    let revision = runtime.status()["revision"].clone();
    server.response.lock().unwrap().map_local_body = Vec::new();
    let failed = runtime.force_refresh_target(Some(&id));
    assert_eq!(failed.status(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(runtime.status()["revision"], revision);
    assert!(runtime.provider("map-local")["last_refresh_error"].is_string());
    assert_eq!(
        runtime.cached_resource("map-local"),
        [0xfe, b'n', b'e', b'w']
    );
    drop(server);
    runtime.restart();
    assert_eq!(
        runtime.cached_resource("map-local"),
        [0xfe, b'n', b'e', b'w']
    );
    assert_eq!(runtime.provider("map-local")["status"], "ready");
}

#[cfg(feature = "scripting")]
#[test]
fn script_refresh_is_targeted_and_preserves_last_good_cache() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let mut runtime = RunningSpike::start_with_profile(format!(
        "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n\
         [Proxy Group]\nRemote = select,policy-path={},update-interval=3600\n\
         [Script]\nGate = type=rule,script-path={},script-update-interval=3600\n\
         [Rule]\nDOMAIN,127.0.0.1,DIRECT\nRULE-SET,{},REJECT\nSCRIPT,Gate,REJECT\nFINAL,DIRECT\n",
        server.url("/policies"),
        server.url("/script.js"),
        server.url("/rules"),
    ));
    wait_for_member(&mut runtime, &server, "Node-A");
    assert_eq!(runtime.status()["provider_refresh"]["script_providers"], 1);
    assert_eq!(runtime.matched_policy("gate.example.test"), "REJECT");
    let id = runtime.provider_id("script");
    let policy_requests = server.policy_requests.load(Ordering::Relaxed);
    let rules_requests = server.rules_requests.load(Ordering::Relaxed);
    let script_requests = server.script_requests.load(Ordering::Relaxed);
    server.response.lock().unwrap().script_body = b"false\n".to_vec();
    let refreshed = runtime.force_refresh_target(Some(&id));
    assert!(
        refreshed.status().is_success(),
        "{}",
        refreshed.text().unwrap()
    );
    assert_eq!(
        server.script_requests.load(Ordering::Relaxed),
        script_requests + 1
    );
    assert_eq!(
        server.policy_requests.load(Ordering::Relaxed),
        policy_requests
    );
    assert_eq!(
        server.rules_requests.load(Ordering::Relaxed),
        rules_requests
    );
    assert_eq!(runtime.provider_id("script"), id);
    assert_eq!(runtime.cached_resource("scripts"), b"false\n");
    assert_eq!(runtime.matched_policy("gate.example.test"), "DIRECT");

    let revision = runtime.status()["revision"].clone();
    server.response.lock().unwrap().script_body = vec![0xff, 0xfe];
    let failed = runtime.force_refresh_target(Some(&id));
    assert_eq!(failed.status(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(runtime.status()["revision"], revision);
    assert!(runtime.provider("script")["last_refresh_error"].is_string());
    assert_eq!(runtime.cached_resource("scripts"), b"false\n");
    assert_eq!(runtime.reload()["ok"], true);
    assert_eq!(runtime.matched_policy("gate.example.test"), "DIRECT");

    server.response.lock().unwrap().script_body = b"true\n".to_vec();
    let recovered = runtime.force_refresh_target(Some(&id));
    assert!(
        recovered.status().is_success(),
        "{}",
        recovered.text().unwrap()
    );
    assert!(
        runtime
            .provider("script")
            .get("last_refresh_error")
            .is_none()
    );
    assert_eq!(runtime.matched_policy("gate.example.test"), "REJECT");
    drop(server);
    runtime.restart();
    assert_eq!(runtime.matched_policy("gate.example.test"), "REJECT");
    assert_eq!(runtime.cached_resource("scripts"), b"true\n");
}

#[cfg(feature = "scripting")]
#[test]
fn full_refresh_keeps_failed_scripts_and_activates_successful_resources() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let mut runtime = RunningSpike::start_with_profile(format!(
        "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n\
         [Proxy Group]\nRemote = select,policy-path={},update-interval=3600\n\
         [Script]\nGate = type=rule,script-path={},script-update-interval=3600\n\
         [Rule]\nDOMAIN,127.0.0.1,DIRECT\nSCRIPT,Gate,REJECT\nFINAL,DIRECT\n",
        server.url("/policies"),
        server.url("/script.js"),
    ));
    wait_for_member(&mut runtime, &server, "Node-A");
    server.serve_policy("Node-B");
    server.response.lock().unwrap().script_body = vec![0xff, 0xfe];
    let revision = runtime.status()["revision"].as_u64().unwrap();
    let failed = runtime.force_refresh();
    assert_eq!(failed.status(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    assert!(runtime.status()["revision"].as_u64().unwrap() > revision);
    assert_eq!(selected_members(&runtime.groups()), ["Node-B"]);
    assert_eq!(runtime.matched_policy("gate.example.test"), "REJECT");
    assert_eq!(runtime.cached_resource("scripts"), b"true\n");
    assert!(runtime.provider("script")["last_refresh_error"].is_string());

    server.serve_invalid_policy();
    server.response.lock().unwrap().script_body = b"false\n".to_vec();
    let script_requests = server.script_requests.load(Ordering::Relaxed);
    let failed = runtime.force_refresh();
    assert_eq!(failed.status(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        server.script_requests.load(Ordering::Relaxed),
        script_requests + 1
    );
    assert_eq!(selected_members(&runtime.groups()), ["Node-B"]);
    assert_eq!(runtime.matched_policy("gate.example.test"), "DIRECT");
    assert_eq!(runtime.cached_resource("scripts"), b"false\n");
    assert!(
        runtime
            .provider("script")
            .get("last_refresh_error")
            .is_none()
    );
}

#[cfg(feature = "scripting")]
#[test]
fn script_only_profile_refreshes_on_its_declared_interval() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let runtime = RunningSpike::start_with_profile(format!(
        "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n\
         [Script]\nGate = type=rule,script-path={},script-update-interval=1\n\
         [Rule]\nDOMAIN,127.0.0.1,DIRECT\nSCRIPT,Gate,REJECT\nFINAL,DIRECT\n",
        server.url("/script.js"),
    ));
    assert_eq!(runtime.matched_policy("gate.example.test"), "REJECT");
    assert_eq!(runtime.status()["provider_refresh"]["script_providers"], 1);
    server.response.lock().unwrap().script_body = b"false\n".to_vec();
    for _ in 0..240 {
        if runtime.matched_policy("gate.example.test") == "DIRECT" {
            assert!(server.script_requests.load(Ordering::Relaxed) >= 2);
            assert!(runtime.status()["revision"].as_u64().unwrap() > 1);
            assert_eq!(runtime.cached_resource("scripts"), b"false\n");
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("script-only profile did not refresh: {}", runtime.status());
}

#[test]
fn full_refresh_publishes_valid_downloads_and_keeps_failed_resources() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let mut runtime = RunningSpike::start_with_interval(&server, 3600);
    wait_for_member(&mut runtime, &server, "Node-A");
    let revision = runtime.status()["revision"].as_u64().unwrap();
    let rules = runtime.cached_resource("ruleset");
    server.serve_policy("Node-B");
    server.response.lock().unwrap().rules_body = vec![0xff, 0xfe];
    let failed = runtime.force_refresh();
    assert_eq!(failed.status(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    let failed: Value = serde_json::from_str(&failed.text().unwrap()).unwrap();
    assert!(
        failed["error"]
            .as_str()
            .unwrap()
            .contains("1 external resource"),
        "{failed}"
    );
    let status = runtime.status();
    assert!(status["revision"].as_u64().unwrap() > revision);
    assert_eq!(status["provider_refresh"]["last_result"], "error");
    let policy = runtime.provider("policy-group");
    assert!(policy["last_refresh_attempt_unix"].as_u64().is_some());
    assert!(policy.get("last_refresh_error").is_none());
    assert!(runtime.provider("ruleset")["last_refresh_error"].is_string());
    assert_eq!(selected_members(&runtime.groups()), ["Node-B"]);
    assert_eq!(
        runtime.cached_resource("policy-path"),
        policy_body("Node-B").as_bytes()
    );
    assert_eq!(runtime.cached_resource("ruleset"), rules);
    assert_eq!(runtime.reload()["ok"], true);
    assert_eq!(selected_members(&runtime.groups()), ["Node-B"]);
    assert_eq!(runtime.matched_policy("blocked.example"), "REJECT");
    drop(server);
    runtime.restart();
    assert_eq!(selected_members(&runtime.groups()), ["Node-B"]);
    assert_eq!(runtime.matched_policy("blocked.example"), "REJECT");
}

#[test]
fn listener_activation_failure_keeps_the_published_provider_cache() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let mut runtime = RunningSpike::start_with_interval(&server, 3600);
    wait_for_member(&mut runtime, &server, "Node-A");
    let before = runtime.cached_resource("policy-path");
    let revision = runtime.status()["revision"].clone();
    let requests = server.policy_requests.load(Ordering::Relaxed);
    let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let profile_path = runtime.root.join("profile.conf");
    let profile = std::fs::read_to_string(&profile_path).unwrap();
    std::fs::write(
        &profile_path,
        format!(
            "{profile}\n[Port Forwarding]\n127.0.0.1:{} service.example.test:443 policy=DIRECT\n",
            occupied.local_addr().unwrap().port(),
        ),
    )
    .unwrap();
    server.serve_policy("Node-B");
    let failed = runtime.force_refresh();
    assert_eq!(failed.status(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    let error = failed.text().unwrap();
    assert!(error.contains("listener"), "{error}");
    assert!(server.policy_requests.load(Ordering::Relaxed) > requests);
    assert_eq!(runtime.status()["revision"], revision);
    assert_eq!(runtime.cached_resource("policy-path"), before);
    assert_eq!(selected_members(&runtime.groups()), ["Node-A"]);
    std::fs::write(&profile_path, profile).unwrap();
    assert_eq!(runtime.reload()["ok"], true);
    assert_eq!(selected_members(&runtime.groups()), ["Node-A"]);
    drop(server);
    runtime.restart();
    assert_eq!(selected_members(&runtime.groups()), ["Node-A"]);
}

#[test]
fn valid_empty_provider_can_replace_cached_members() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let mut runtime = RunningSpike::start_with_interval(&server, 3600);
    wait_for_member(&mut runtime, &server, "Node-A");
    server.response.lock().unwrap().policy_body = b"# Intentionally empty\n".to_vec();
    let refreshed = runtime.force_refresh();
    assert!(
        refreshed.status().is_success(),
        "{}",
        refreshed.text().unwrap()
    );
    assert!(selected_members(&runtime.groups()).is_empty());
    assert_eq!(
        selected_group_member(&runtime.groups(), "Remote"),
        Some("SUBSTITUTE")
    );
    assert_eq!(
        runtime.cached_resource("policy-path"),
        b"# Intentionally empty\n"
    );
    assert_eq!(runtime.reload()["ok"], true);
    assert!(selected_members(&runtime.groups()).is_empty());
    drop(server);
    runtime.restart();
    assert!(selected_members(&runtime.groups()).is_empty());
    assert_eq!(
        selected_group_member(&runtime.groups(), "Remote"),
        Some("SUBSTITUTE")
    );
}

#[test]
fn asynchronous_operator_refresh_is_owned_by_the_runtime() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let mut runtime = RunningSpike::start_with_interval(&server, 60);
    wait_for_member(&mut runtime, &server, "Node-A");
    let initial_revision = runtime.status()["revision"].as_u64().unwrap();

    server.serve_policy("Node-B");
    let started = runtime.start_refresh_task();
    assert_eq!(started.status(), reqwest::StatusCode::ACCEPTED);
    let started: Value = serde_json::from_str(&started.text().unwrap()).unwrap();
    assert_eq!(started["schema_version"], 3);
    assert_eq!(started["status"], "running");
    let task_namespace = started["task_namespace"].as_str().unwrap().to_owned();
    assert!(!task_namespace.is_empty());
    assert_eq!(started["provider_results"].as_array().unwrap().len(), 2);
    assert!(
        started["provider_results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|result| result["status"] == "pending")
    );
    let task_id = started["id"].as_u64().unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    let completed = loop {
        let task = runtime.refresh_task(task_id);
        if task["status"] == "succeeded" {
            break task;
        }
        assert_eq!(task["status"], "running", "{task}");
        assert!(Instant::now() < deadline, "provider refresh task timed out");
        std::thread::sleep(Duration::from_millis(25));
    };
    assert!(completed["completed_at_unix_ms"].as_u64().unwrap() > 0);
    assert_eq!(completed["task_namespace"], task_namespace);
    assert!(completed["revision"].as_u64().unwrap() > initial_revision);
    let refreshed_revision = completed["revision"].as_u64().unwrap();
    assert!(
        completed["provider_results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|result| result["status"] == "succeeded")
    );
    assert_eq!(selected_members(&runtime.groups()), ["Node-B"]);

    server.serve_invalid_policy();
    let failed: Value = serde_json::from_str(
        &runtime
            .start_refresh_task()
            .error_for_status()
            .unwrap()
            .text()
            .unwrap(),
    )
    .unwrap();
    let failed_task_id = failed["id"].as_u64().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let failed = loop {
        let task = runtime.refresh_task(failed_task_id);
        if task["status"] == "failed" {
            break task;
        }
        assert_eq!(task["status"], "running", "{task}");
        assert!(Instant::now() < deadline, "provider refresh task timed out");
        std::thread::sleep(Duration::from_millis(25));
    };
    let results = failed["provider_results"].as_array().unwrap();
    assert_eq!(failed["task_namespace"], task_namespace);
    assert!(results.iter().any(|result| {
        result["provider_id"]
            .as_str()
            .is_some_and(|id| id.starts_with("policy-group-"))
            && result["status"] == "failed"
            && result["error"]
                .as_str()
                .is_some_and(|error| !error.is_empty())
    }));
    assert!(results.iter().any(|result| {
        result["provider_id"]
            .as_str()
            .is_some_and(|id| id.starts_with("ruleset-"))
            && result["status"] == "succeeded"
    }));
    assert!(runtime.status()["revision"].as_u64().unwrap() > refreshed_revision);
    assert_eq!(selected_members(&runtime.groups()), ["Node-B"]);

    runtime.restart();
    server.serve_policy("Node-C");
    let restarted: Value = serde_json::from_str(
        &runtime
            .start_refresh_task()
            .error_for_status()
            .unwrap()
            .text()
            .unwrap(),
    )
    .unwrap();
    assert!(restarted["id"].as_u64().is_some_and(|id| id > 0));
    assert_ne!(restarted["task_namespace"], task_namespace);
}

#[test]
fn provider_refresh_swaps_atomically_backs_off_and_recovers() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let mut runtime = RunningSpike::start(&server);
    wait_for_member(&mut runtime, &server, "Node-A");
    assert_eq!(selected_members(&runtime.groups()), ["Node-A"]);
    let initial = runtime.status();
    assert_eq!(initial["provider_refresh"]["enabled"], true);
    assert_eq!(initial["provider_refresh"]["policy_providers"], 1);
    assert_eq!(initial["provider_refresh"]["ruleset_providers"], 1);
    assert_eq!(initial["provider_refresh"]["interval_seconds"], 1);
    assert_eq!(runtime.matched_policy("blocked.example"), "REJECT");
    assert_eq!(runtime.dns_addresses("blocked.example"), ["192.0.2.44"]);
    assert_eq!(runtime.matched_policy("refreshed.example"), "Remote");

    runtime.expire_ruleset_cache();
    server.serve_rules("refreshed.example");
    server.serve_policy("Node-B");
    wait_for_member(&mut runtime, &server, "Node-B");
    let refreshed = wait_for_status(
        &runtime,
        |status| {
            status["provider_refresh"]["successes_total"].as_u64() >= Some(1)
                && status["provider_refresh"]["refreshing"] != true
                && runtime.matched_policy("blocked.example") == "Remote"
                && runtime.matched_policy("refreshed.example") == "REJECT"
        },
        "successful independent policy and ruleset refreshes",
    );
    assert!(refreshed["revision"].as_u64().unwrap() >= 2);
    assert!(server.policy_requests.load(Ordering::Relaxed) >= 2);
    assert_eq!(runtime.matched_policy("blocked.example"), "Remote");
    assert_eq!(runtime.matched_policy("refreshed.example"), "REJECT");
    assert_eq!(runtime.dns_addresses("refreshed.example"), ["192.0.2.44"]);

    server.serve_invalid_policy();
    let failed = wait_for_status(
        &runtime,
        |status| {
            status["provider_refresh"]["failures_total"].as_u64() >= Some(1)
                && status["provider_refresh"]["backoff_seconds"]
                    .as_u64()
                    .is_some_and(|seconds| seconds >= 2)
        },
        "failed provider refresh with backoff",
    );
    let failed_revision = failed["revision"].as_u64().unwrap();
    let failures_total = failed["provider_refresh"]["failures_total"]
        .as_u64()
        .unwrap();
    assert_eq!(failed["provider_refresh"]["last_result"], "error");
    assert_eq!(failed["provider_refresh"]["consecutive_failures"], 1);
    server.serve_policy("Node-C");
    assert_eq!(selected_members(&runtime.groups()), ["Node-B"]);
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(runtime.status()["revision"], failed_revision);

    wait_for_member(&mut runtime, &server, "Node-C");
    let recovered = wait_for_status(
        &runtime,
        |status| {
            status["provider_refresh"]["successes_total"].as_u64() >= Some(2)
                && status["provider_refresh"]["consecutive_failures"] == 0
        },
        "provider refresh recovery",
    );
    assert!(recovered["revision"].as_u64().unwrap() > failed_revision);
    assert_eq!(recovered["provider_refresh"]["last_result"], "success");
    assert_eq!(
        recovered["provider_refresh"]["failures_total"],
        failures_total
    );

    let logs = runtime.stop();
    assert!(
        logs.contains("provider refresh failed; keeping previous resources"),
        "{logs}"
    );
}

#[test]
fn operator_refresh_downloads_at_most_ten_resources_concurrently() {
    let _test_guard = lock_provider_refresh_test();
    let server = ConcurrentProviderServer::start();
    let mut profile = format!(
        "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n\
         geoip-maxmind-url=http://{}/country.mmdb\nasn-maxmind-url=http://{}/asn.mmdb\n\
         disable-geoip-db-auto-update=true\n[Rule]\n",
        server.address, server.address,
    );
    for index in 0..9 {
        profile.push_str(&format!(
            "RULE-SET,{},DIRECT,update-interval=60\n",
            server.url(index)
        ));
    }
    profile.push_str("FINAL,DIRECT\n");
    let runtime = RunningSpike::start_with_profile(profile);
    assert_eq!(runtime.providers().len(), 11);

    server.begin_measurement();
    let started = runtime.start_refresh_task();
    assert_eq!(started.status(), reqwest::StatusCode::ACCEPTED);
    let started: Value = serde_json::from_str(&started.text().unwrap()).unwrap();
    let task_id = started["id"].as_u64().unwrap();

    server.wait_for_requests(10);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(server.requests.load(Ordering::Relaxed), 10);
    assert_eq!(server.peak.load(Ordering::Relaxed), 10);

    let rows = runtime.compatible_resources();
    assert!(rows.iter().all(|row| row["updating"] == true));
    assert!(
        rows.iter()
            .filter(|row| row["type"] == "ruleset")
            .all(|row| row["ready"] == true)
    );
    let joined = runtime.start_refresh_task();
    assert_eq!(joined.status(), reqwest::StatusCode::ACCEPTED);
    let joined: Value = serde_json::from_str(&joined.text().unwrap()).unwrap();
    assert_eq!(joined["provider_results"].as_array().unwrap().len(), 11);
    assert!(
        joined["provider_results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["joined"] == true)
    );
    server.release();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let task = runtime.refresh_task(task_id);
        if task["status"] == "succeeded" {
            break;
        }
        assert_eq!(task["status"], "running", "{task}");
        assert!(Instant::now() < deadline, "provider refresh task timed out");
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(server.requests.load(Ordering::Relaxed), 11);
    assert_eq!(server.peak.load(Ordering::Relaxed), 10);
    assert_eq!(runtime.provider("geoip")["status"], "ready");
    assert_eq!(runtime.provider("asn")["status"], "ready");
    let deadline = Instant::now() + Duration::from_secs(10);
    while runtime.refresh_task(joined["id"].as_u64().unwrap())["status"] == "running" {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        server.requests.load(Ordering::Relaxed),
        11,
        "joined request must not fetch again"
    );

    server.begin_measurement();
    let base_url = runtime.base_url.clone();
    let update = std::thread::spawn(move || {
        let response = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap()
            .post(format!("{base_url}/v1/external_resources/update"))
            .header("X-Key", CONTROL_PASSWORD)
            .header("content-type", "application/json")
            .body("{\"key\":\"all\"}")
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .unwrap();
        serde_json::from_str::<Value>(&response).unwrap()
    });
    server.wait_for_requests(10);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(server.requests.load(Ordering::Relaxed), 10);
    assert_eq!(server.peak.load(Ordering::Relaxed), 10);
    server.release();
    let updated = update.join().unwrap();
    assert_eq!(updated.as_object().unwrap().len(), 11);
    assert!(
        updated
            .as_object()
            .unwrap()
            .values()
            .all(|value| value == "success")
    );
    assert_eq!(server.requests.load(Ordering::Relaxed), 11);
    assert_eq!(server.peak.load(Ordering::Relaxed), 10);
}

#[test]
fn provider_refresh_does_not_block_or_overwrite_group_selection() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    server.set_policy_fetch_blocked(true);
    let mut runtime = RunningSpike::start_with_interval(&server, 60);
    server.wait_for_policy_request();
    let refreshing = wait_for_status(
        &runtime,
        |status| status["provider_refresh"]["refreshing"] == true,
        "blocked provider refresh",
    );
    assert_eq!(refreshing["revision"], 1);

    let started = Instant::now();
    let selected = runtime.control_json(&["group", "select", "Ops", "REJECT"]);
    let elapsed = started.elapsed();
    assert_eq!(selected["member"], "REJECT");
    assert!(
        elapsed < Duration::from_secs(1),
        "selection waited for provider I/O: {elapsed:?}"
    );

    server.set_policy_fetch_blocked(false);
    wait_for_member(&mut runtime, &server, "Node-A");
    let groups = runtime.groups();
    assert_eq!(selected_group_member(&groups, "Ops"), Some("REJECT"));
}

#[test]
fn ordinary_reload_activates_stale_rules_before_background_refresh() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let mut runtime = RunningSpike::start_with_interval(&server, 3600);
    wait_for_member(&mut runtime, &server, "Node-A");
    assert_eq!(runtime.matched_policy("blocked.example"), "REJECT");

    runtime.expire_ruleset_cache();
    let previous_requests = server.rules_requests.load(Ordering::Relaxed);
    server.set_rules_fetch_blocked(true);
    let started = Instant::now();
    let reloaded = runtime.reload();
    let elapsed = started.elapsed();
    assert_eq!(reloaded["ok"], true);
    assert!(
        elapsed < Duration::from_secs(1),
        "ordinary reload waited for stale ruleset revalidation: {elapsed:?}"
    );
    assert_eq!(runtime.matched_policy("blocked.example"), "REJECT");

    server.wait_for_rules_request_after(previous_requests);
    let refreshing = wait_for_status(
        &runtime,
        |status| status["provider_refresh"]["refreshing"] == true,
        "background ruleset refresh",
    );
    assert!(refreshing["revision"].as_u64().unwrap() >= 2);
    server.set_rules_fetch_blocked(false);
    wait_for_status(
        &runtime,
        |status| status["provider_refresh"]["successes_total"].as_u64() >= Some(1),
        "background ruleset refresh completion",
    );
}

#[test]
fn reinstalling_a_module_by_url_redownloads_its_remote_resources() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    server.response.lock().unwrap().module_body = format!(
        "#!name=Mock module\n[Rule]\nRULE-SET,{},REJECT,update-interval=86400\n\
         [Script]\nmock-script = type=cron,cronexp=\"0 3 * * *\",script-path={}\n",
        server.url("/rules"),
        server.url("/script.js")
    )
    .into_bytes();
    let runtime = RunningSpike::start_with_profile(format!(
        "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n[Rule]\nFINAL,DIRECT\n"
    ));
    let install = || {
        let installed = runtime.compatible_json(
            reqwest::Method::POST,
            "/v1/modules",
            serde_json::json!({"name": "Mock", "url": server.url("/module.sgmodule")}),
        );
        assert_eq!(installed["ok"], true, "{installed}");
    };
    let wait = |counter: &AtomicU64, at_least: u64, what: &str| {
        for _ in 0..240 {
            if counter.load(Ordering::Relaxed) >= at_least {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("timed out waiting for {what}");
    };

    install();
    wait(&server.rules_requests, 1, "the first rule set download");
    wait(&server.script_requests, 1, "the script download");
    // A first install downloads while it activates and adds no refresh.
    std::thread::sleep(Duration::from_millis(300));
    let rules = server.rules_requests.load(Ordering::Relaxed);
    let scripts = server.script_requests.load(Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(server.rules_requests.load(Ordering::Relaxed), rules);
    assert_eq!(server.script_requests.load(Ordering::Relaxed), scripts);

    // Cache timestamps have one-second resolution.
    std::thread::sleep(Duration::from_millis(1100));
    install();
    wait(
        &server.rules_requests,
        rules + 1,
        "the rule set download after reinstall",
    );
    wait(
        &server.script_requests,
        scripts + 1,
        "the script download after reinstall",
    );
}
