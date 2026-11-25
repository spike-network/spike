use super::*;

#[tokio::test]
async fn provider_readiness_uses_item_outcomes_without_scheduled_refresh() {
    use crate::runtime::ControlReadinessStatus::{Degraded, Ready};
    let fixture = Fixture::new();
    std::fs::write(&fixture.active, "[General]\nmixed-port=0\n[Rule]\nRULE-SET,Mock-A.rules,DIRECT\nRULE-SET,Mock-B.rules,DIRECT\nFINAL,DIRECT\n").unwrap();
    for name in ["Mock-A.rules", "Mock-B.rules"] {
        std::fs::write(fixture.root.join(name), "DOMAIN,example.test\n").unwrap();
    }
    let plane = fixture.plane().await;
    assert!(!plane.provider_refresh_status().enabled);
    let rows = plane.list_providers().providers;
    let id = &rows[0].id;
    let provider_check = || {
        plane
            .readiness()
            .checks
            .into_iter()
            .find(|check| check.name == "providers")
            .unwrap()
    };
    plane.provider_items.finish(id, Some("Mock failure".into()));
    plane.provider_refresh_state.record_failure();
    assert_eq!(provider_check().status, Degraded);
    assert_eq!(
        (provider_check().active, provider_check().expected),
        (Some(1), Some(2))
    );
    plane
        .force_refresh_providers_request_with_progress(Some(id), None, false)
        .await
        .unwrap();
    assert!(plane.provider_items.get(id).last_error.is_none());
    // Scheduler history is independent of the resources' current health.
    plane.provider_refresh_state.record_failure();
    assert!(plane.provider_refresh_status().consecutive_failures > 0);
    assert_eq!(provider_check().status, Ready);
    plane.provider_items.finish(id, Some("Mock failure".into()));
    plane.reload().await.unwrap();
    assert_eq!(
        provider_check().status,
        Ready,
        "a successful local reload clears its item error"
    );
    assert!(plane.provider_refresh_status().consecutive_failures > 0);
    let missing = &rows[1];
    std::fs::remove_file(&missing.source).unwrap();
    assert_eq!(provider_check().reason, "provider_resources_missing");
    let error = plane.reload().await.unwrap_err();
    assert_eq!(
        provider_check().reason,
        "provider_refresh_failed",
        "{error:#}"
    );
    assert_eq!(provider_check().active, Some(1));
    assert!(plane.provider_items.get(id).last_error.is_none());
    plane.provider_items.phase(
        &missing.id,
        crate::runtime::ControlProviderRefreshState::Downloading,
    );
    assert_eq!(provider_check().status, Ready);
    plane.provider_items.phase(
        &missing.id,
        crate::runtime::ControlProviderRefreshState::Idle,
    );
    assert_eq!(provider_check().status, Degraded);
}

#[tokio::test]
async fn reload_clears_a_fixed_policy_group_warning() {
    let fixture = Fixture::new();
    std::fs::write(
        &fixture.active,
        "[General]\nmixed-port=0\n[Proxy Group]\nLocal = select, policy-path=Local.list\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let list = fixture.root.join("Local.list");
    std::fs::write(&list, "LocalNode = http, local.example.test, 8080\n").unwrap();
    let plane = fixture.plane().await;
    std::fs::write(&list, "not a policy line\n").unwrap();
    plane.reload().await.unwrap();
    let error = |plane: &Arc<ControlPlane>| {
        plane
            .list_providers()
            .providers
            .into_iter()
            .find(|row| row.type_name == "policy-group")
            .unwrap()
            .last_refresh_error
    };
    assert_eq!(
        error(&plane).as_deref(),
        Some("Provider returned a malformed policy list.")
    );
    std::fs::write(&list, "LocalNode = http, local.example.test, 8080\n").unwrap();
    plane.reload().await.unwrap();
    assert_eq!(error(&plane), None);
}

#[tokio::test]
async fn unpublished_resource_loads_do_not_clear_active_errors() {
    use crate::runtime::provider::{
        cache_generation::CacheGeneration, refresh::ProviderLoadOutcome,
    };
    let fixture = Fixture::new();
    std::fs::write(
        &fixture.active,
        "[General]\nmixed-port=0\n[Rule]\nRULE-SET,Mock.rules,DIRECT\nFINAL,DIRECT\n",
    )
    .unwrap();
    std::fs::write(fixture.root.join("Mock.rules"), "DOMAIN,example.test\n").unwrap();
    let plane = fixture.plane().await;
    let provider = plane.list_providers().providers.remove(0);
    plane
        .provider_items
        .finish(&provider.id, Some("Mock earlier failure".into()));
    let generation = CacheGeneration::begin(&fixture.directories.cache_dir)
        .await
        .unwrap();
    generation.record_provider_load("ruleset", &provider.source, None);
    plane.record_provider_load_outcomes(&plane.current(), generation.take_provider_loads(), true);
    assert_eq!(
        plane.provider_items.get(&provider.id).last_error.as_deref(),
        Some("Mock earlier failure")
    );
    plane.record_provider_load_outcomes(
        &plane.current(),
        vec![ProviderLoadOutcome {
            kind: "ruleset".into(),
            source: provider.source.clone(),
            error: None,
        }],
        false,
    );
    assert!(plane.provider_items.get(&provider.id).last_error.is_none());
    plane
        .provider_items
        .finish(&provider.id, Some("Mock later failure".into()));
    plane.record_provider_load_outcomes(&plane.current(), generation.take_provider_loads(), false);
    assert_eq!(
        plane.provider_items.get(&provider.id).last_error.as_deref(),
        Some("Mock later failure")
    );
}

#[tokio::test]
async fn provider_refresh_tasks_keep_the_requested_scope_from_pending_to_completion() {
    use crate::runtime::{
        ControlProviderRefreshItemStatus as Item, ControlProviderRefreshTaskStatus as Status,
    };
    for single in [true, false] {
        let fixture = Fixture::new();
        std::fs::write(&fixture.active, "[General]\nmixed-port=0\n[Rule]\nRULE-SET,Mock-A.rules,DIRECT\nRULE-SET,Mock-B.rules,DIRECT\nFINAL,DIRECT\n").unwrap();
        for name in ["Mock-A.rules", "Mock-B.rules"] {
            std::fs::write(fixture.root.join(name), "DOMAIN,example.test\n").unwrap();
        }
        let plane = fixture.plane().await;
        let rows = plane.list_providers().providers;
        assert_eq!(rows.len(), 2);
        let selected = &rows[0].id;
        let task = plane
            .start_embedded_provider_refresh_task(single.then(|| selected.clone()))
            .unwrap();
        let expected = if single { 1 } else { 2 };
        assert_eq!(task.provider_results.len(), expected);
        assert!(
            task.provider_results
                .iter()
                .all(|item| item.status == Item::Pending)
        );
        if single {
            assert_eq!(task.provider_results[0].provider_id, *selected);
        }
        let task = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                let task = plane.provider_refresh_task(task.id).unwrap();
                assert_eq!(task.provider_results.len(), expected);
                if task.status != Status::Running {
                    break task;
                }
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(task.status, Status::Succeeded, "{:?}", task.error);
        assert!(
            task.provider_results
                .iter()
                .all(|item| item.status == Item::Succeeded)
        );
    }
}

#[tokio::test]
async fn embedded_provider_refresh_keeps_typed_request_errors() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let disabled = plane
        .start_embedded_provider_refresh_task(None)
        .unwrap_err();
    assert_eq!(
        disabled
            .downcast_ref::<ProviderRefreshRequestError>()
            .unwrap()
            .code(),
        Some("provider_refresh_disabled")
    );
}

#[tokio::test]
async fn geodata_only_manual_task_reaches_refresh_and_preserves_runtime_on_failure() {
    for (key, expected) in [("geoip-maxmind-url", "geoip"), ("asn-maxmind-url", "asn")] {
        for disabled in [false, true] {
            let fixture = Fixture::new();
            let source = format!(
                "[General]\nmixed-port=0\n{key}=file:///mock.mmdb\ndisable-geoip-db-auto-update={disabled}\n[Rule]\nFINAL,DIRECT\n"
            );
            std::fs::write(&fixture.active, &source).unwrap();
            let plane = fixture.plane().await;
            let baseline = plane.current();
            let stores = plane.current_stores();
            let providers = plane.list_providers().providers;
            assert_eq!(providers.len(), 1);
            assert_eq!(providers[0].type_name, expected);
            assert_eq!(providers[0].source_kind, "remote");
            assert_eq!(providers[0].status, "missing");
            if disabled {
                assert_eq!(providers[0].update_interval_seconds, 0);
            }
            let started = plane.start_embedded_provider_refresh_task(None).unwrap();
            let task = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                loop {
                    let task = plane.provider_refresh_task(started.id).unwrap();
                    if task.status != crate::runtime::ControlProviderRefreshTaskStatus::Running {
                        break task;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(
                task.status,
                crate::runtime::ControlProviderRefreshTaskStatus::Failed
            );
            assert!(task.error.unwrap().contains("1 external resource(s)"));
            assert!(task.provider_results[0].error.is_some());
            assert!(Arc::ptr_eq(&plane.current(), &baseline));
            assert!(Arc::ptr_eq(&plane.current_stores(), &stores));
            assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), source);
        }
    }
}

#[tokio::test]
async fn refresh_rejects_unknown_rule_target_without_replacing_runtime() {
    let fixture = Fixture::new();
    let text = "[General]\nmixed-port=0\n[Rule]\n#!include Rules.conf\n";
    let rules = fixture.root.join("Rules.conf");
    std::fs::write(&fixture.active, text).unwrap();
    std::fs::write(&rules, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let plane = fixture.plane().await;
    let baseline = plane.state.load_full();
    let stores = plane.current_stores();
    std::fs::write(&rules, "[Rule]\nFINAL,Missing\n").unwrap();
    for force in [false, true] {
        let error = plane.refresh_providers(force, None).await.unwrap_err();
        assert!(format!("{error:#}").contains("validate routing policy references"));
        assert!(!format!("{error:#}").contains("Missing"));
        assert!(Arc::ptr_eq(&plane.state.load_full(), &baseline));
        assert!(Arc::ptr_eq(&plane.current_stores(), &stores));
        assert_eq!(plane.active_profile_path(), fixture.active);
    }
    std::fs::write(&rules, "[Rule]\nFINAL,REJECT\n").unwrap();
    plane.refresh_providers(true, None).await.unwrap();
    assert_eq!(plane.state.load_full().revision, baseline.revision + 1);
    assert!(!Arc::ptr_eq(&plane.state.load_full(), &baseline));
    assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), text);
}

#[tokio::test]
async fn tun_stopped_report_publishes_the_driver_error_and_recovery() {
    let fixture = Fixture::new();
    std::fs::write(&fixture.active, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let plane = fixture.plane().await;
    let cause = anyhow::anyhow!("No buffer space available").context("write macOS TUN packet");
    plane.report_tun_stopped(Some(&cause));
    plane.report_tun_stopped(None);
    let events = plane
        .events
        .snapshot(0, 10, Some("capture.tun-stopped"))
        .events;
    assert_eq!(events.len(), 2);
    assert_eq!(
        events[0].data["error"],
        "write macOS TUN packet: No buffer space available"
    );
    assert!(events[1].data["error"].is_null());
    for event in &events {
        assert_eq!(
            event.data["recovery"],
            crate::runtime::engine::TUN_STOPPED_RECOVERY
        );
    }
}

#[tokio::test]
async fn independent_refresh_joins_manual_all_and_scheduler_and_coalesces_after_downloads() {
    use crate::runtime::{
        ControlProviderRefreshRequest as Request, ControlProviderRefreshTaskStatus as Status,
    };
    let (address, requests, gates, server) = serve_independent_rules(
        (0..3)
            .map(|i| format!("DOMAIN,new-{i}.example.test\n"))
            .collect(),
    )
    .await;
    let fixture = Fixture::new();
    let plane = independent_plane(&fixture, address, 3).await;
    let inventory = plane.list_providers().providers;
    let id = |index: usize| {
        inventory
            .iter()
            .find(|p| p.source.ends_with(&format!("/{index}")))
            .unwrap()
            .id
            .clone()
    };
    let baseline = plane.current().revision;
    let reload = plane.reload_lock.lock().await;
    let mut events = plane.events.subscribe();
    let a = plane
        .start_embedded_provider_refresh_task(Some(id(0)))
        .unwrap();
    wait_independent(|| requests.lock().unwrap().contains(&0)).await;
    let b = plane
        .start_embedded_provider_refresh_task(Some(id(1)))
        .unwrap();
    wait_independent(|| requests.lock().unwrap().contains(&1)).await;
    let all = plane
        .start_embedded_provider_refresh_request(Request::default())
        .unwrap();
    assert_eq!(all.provider_results.len(), 3);
    assert_eq!(all.provider_results.iter().filter(|p| p.joined).count(), 2);
    let scheduled = tokio::spawn({
        let plane = Arc::clone(&plane);
        async move { plane.refresh_due_providers().await.unwrap() }
    });
    wait_independent(|| requests.lock().unwrap().len() == 3).await;
    for gate in &gates {
        gate.add_permits(1);
    }
    wait_independent(|| {
        plane
            .list_providers()
            .providers
            .iter()
            .all(|p| p.refresh_state == crate::runtime::ControlProviderRefreshState::Activating)
    })
    .await;
    for task in [&a, &b, &all] {
        let task = plane.provider_refresh_task(task.id).unwrap();
        assert_eq!(task.status, Status::Running);
        assert!(
            task.provider_results
                .iter()
                .all(|p| p.status == crate::runtime::ControlProviderRefreshItemStatus::Running)
        );
    }
    assert_eq!(
        plane.current().revision,
        baseline,
        "downloads are not an activation"
    );
    drop(reload);
    wait_independent(|| plane.provider_refresh_task(all.id).unwrap().status != Status::Running)
        .await;
    for task in [&a, &b, &all] {
        assert_eq!(
            plane.provider_refresh_task(task.id).unwrap().status,
            Status::Succeeded
        );
    }
    assert!(scheduled.await.unwrap().failures.is_empty());
    assert_eq!(
        plane.current().revision,
        baseline + 1,
        "one coalesced rebuild"
    );
    let mut counts = requests.lock().unwrap().clone();
    counts.sort();
    assert_eq!(counts, [0, 1, 2]);
    wait_independent(|| {
        !plane
            .events
            .snapshot(0, 100, Some("provider.refresh-succeeded"))
            .events
            .is_empty()
    })
    .await;
    let mut successes = Vec::new();
    while let Ok(event) = events.try_recv() {
        if event.kind == "provider.refresh-succeeded" {
            successes.push(event);
        }
    }
    assert_eq!(
        successes.len(),
        1,
        "one success event per coalesced activation"
    );
    let mut ids: Vec<String> = serde_json::from_value(successes[0].data["ids"].clone()).unwrap();
    ids.sort();
    let mut expected = vec![id(0), id(1), id(2)];
    expected.sort();
    assert_eq!(ids, expected);
    assert_eq!(successes[0].data["revision"], baseline + 1);
    for row in plane.list_providers().providers {
        assert!(!row.refreshing);
        assert!(row.last_successful_activation_unix_ms.is_some());
    }
    server.abort();
}

#[tokio::test]
async fn independent_refresh_failed_batch_retries_individually_and_keeps_good_results_live() {
    use crate::runtime::{
        ControlProviderRefreshItemStatus as Item, ControlProviderRefreshTaskStatus as Status,
    };
    let (address, requests, gates, server) = serve_independent_rules(vec![
        "DOMAIN,new.example.test\n".into(),
        "RULE-SET,https://example.test/mock-not-in-cache\n".into(),
    ])
    .await;
    let fixture = Fixture::new();
    let plane = independent_plane(&fixture, address, 2).await;
    let baseline = plane.current().revision;
    let reload = plane.reload_lock.lock().await;
    let task = plane.start_embedded_provider_refresh_task(None).unwrap();
    wait_independent(|| requests.lock().unwrap().len() == 2).await;
    for gate in &gates {
        gate.add_permits(1);
    }
    wait_independent(|| {
        plane
            .list_providers()
            .providers
            .iter()
            .all(|p| p.refresh_state == crate::runtime::ControlProviderRefreshState::Activating)
    })
    .await;
    drop(reload);
    wait_independent(|| plane.provider_refresh_task(task.id).unwrap().status != Status::Running)
        .await;
    let task = plane.provider_refresh_task(task.id).unwrap();
    assert_eq!(task.status, Status::Failed);
    assert_eq!(
        task.provider_results
            .iter()
            .filter(|p| p.status == Item::Succeeded)
            .count(),
        1
    );
    assert_eq!(
        task.provider_results
            .iter()
            .filter(|p| p.status == Item::Failed)
            .count(),
        1
    );
    assert_eq!(plane.current().revision, baseline + 1);
    assert_eq!(
        plane
            .current()
            .router
            .match_policy(&crate::runtime::router::RequestMeta {
                host: "new.example.test".into(),
                port: 443,
                ..Default::default()
            }),
        "REJECT"
    );
    assert_eq!(
        requests.lock().unwrap().len(),
        2,
        "fallback activates downloaded contents without refetching"
    );
    let rows = plane.list_providers().providers;
    assert_eq!(
        rows.iter()
            .filter(|p| p.last_refresh_error.is_some())
            .count(),
        1
    );
    assert!(!task.error.unwrap().contains("http"));
    server.abort();
}

#[tokio::test]
async fn independent_refresh_drops_removed_profile_resources_without_activation() {
    use crate::runtime::{
        ControlProviderRefreshItemStatus as Item, ControlProviderRefreshTaskStatus as Status,
    };
    let (address, requests, gates, server) =
        serve_independent_rules(vec!["DOMAIN,new.example.test\n".into()]).await;
    let fixture = Fixture::new();
    let plane = independent_plane(&fixture, address, 1).await;
    let task = plane.start_embedded_provider_refresh_task(None).unwrap();
    wait_independent(|| requests.lock().unwrap().len() == 1).await;
    std::fs::write(
        &fixture.edited,
        "[General]\ndns-server=192.0.2.53\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    plane.switch_named_profile("Edited").await.unwrap();
    let revision = plane.current().revision;
    gates[0].add_permits(1);
    wait_independent(|| plane.provider_refresh_task(task.id).unwrap().status != Status::Running)
        .await;
    assert_eq!(
        plane
            .provider_refresh_task(task.id)
            .unwrap()
            .provider_results[0]
            .status,
        Item::Skipped
    );
    assert_eq!(plane.current().revision, revision);
    assert!(plane.list_providers().providers.is_empty());
    server.abort();
}

#[tokio::test]
async fn independent_refresh_bounds_downloads_and_keeps_excess_resources_queued() {
    use crate::runtime::{
        ControlProviderRefreshState as Phase, ControlProviderRefreshTaskStatus as Status,
    };
    let count = crate::runtime::control::PROVIDER_REFRESH_CONCURRENCY + 1;
    let (address, requests, gates, server) =
        serve_independent_rules(vec!["DOMAIN,new.example.test\n".into(); count]).await;
    let fixture = Fixture::new();
    let plane = independent_plane(&fixture, address, count).await;
    let task = plane.start_embedded_provider_refresh_task(None).unwrap();
    wait_independent(|| requests.lock().unwrap().len() == count - 1).await;
    let rows = plane.list_providers();
    assert!(rows.refreshing);
    assert_eq!(
        rows.providers
            .iter()
            .filter(|p| p.refresh_state == Phase::Downloading)
            .count(),
        count - 1
    );
    assert_eq!(
        rows.providers
            .iter()
            .filter(|p| p.refresh_state == Phase::Queued)
            .count(),
        1
    );
    assert!(rows.providers.iter().all(|p| p.refreshing));
    for gate in gates {
        gate.add_permits(1);
    }
    wait_independent(|| plane.provider_refresh_task(task.id).unwrap().status != Status::Running)
        .await;
    assert_eq!(
        plane.provider_refresh_task(task.id).unwrap().status,
        Status::Succeeded
    );
    assert_eq!(requests.lock().unwrap().len(), count);
    server.abort();
}

#[tokio::test]
async fn independent_refresh_id_lists_validate_before_queueing_and_deduplicate() {
    use crate::runtime::{
        ControlProviderRefreshRequest as Request, ControlProviderRefreshTaskStatus as Status,
    };
    let fixture = Fixture::new();
    std::fs::write(
        &fixture.active,
        "[Rule]\nRULE-SET,mock.rules,DIRECT\nFINAL,DIRECT\n",
    )
    .unwrap();
    std::fs::write(fixture.root.join("mock.rules"), "DOMAIN,example.test\n").unwrap();
    let plane = fixture.plane_with_default_listener(false).await;
    let id = plane.list_providers().providers[0].id.clone();
    for request in [
        Request {
            id: Some(id.clone()),
            ids: Some(vec![id.clone()]),
        },
        Request {
            id: None,
            ids: Some(vec![]),
        },
        Request {
            id: None,
            ids: Some(vec![id.clone(), "mock-unknown".into()]),
        },
    ] {
        assert!(
            plane
                .start_embedded_provider_refresh_request(request)
                .is_err()
        );
        assert!(!plane.list_providers().refreshing);
    }
    let task = plane
        .start_embedded_provider_refresh_request(Request {
            id: None,
            ids: Some(vec![id.clone(), id]),
        })
        .unwrap();
    assert_eq!(task.provider_results.len(), 1);
    wait_independent(|| plane.provider_refresh_task(task.id).unwrap().status != Status::Running)
        .await;
    assert_eq!(
        plane.provider_refresh_task(task.id).unwrap().status,
        Status::Succeeded
    );
}

#[tokio::test]
async fn named_remote_refresh_publishes_one_generation_and_failed_conflict_keeps_views() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let key = "01".repeat(32);
    let document = |host: &str, mtu: u16| {
        format!(
            "[Ruleset Remote]\nDOMAIN,{host}\n[WireGuard Remote]\n\
         private-key={key}\nself-ip=192.0.2.2\nmtu={mtu}\n\
         peer=(public-key={key},endpoint=wg.example.test:51820,allowed-ips=192.0.2.0/24)\n\
         [Tailscale Remote]\ninteractive-login=true\nmtu={mtu}\n"
        )
    };
    let old = document("old.example.test", 1280);
    let new = document("new.example.test", 1420);
    let response = Arc::new(std::sync::Mutex::new(new.clone()));
    let server = tokio::spawn({
        let response = Arc::clone(&response);
        async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.windows(4).any(|part| part == b"\r\n\r\n") {
                    let mut buffer = [0; 1024];
                    let length = socket.read(&mut buffer).await.unwrap();
                    assert!(length > 0 && request.len() + length <= 8192);
                    request.extend_from_slice(&buffer[..length]);
                }
                assert!(request.starts_with(b"GET /shared.conf HTTP/1.1\r\n"));
                let body = response.lock().unwrap().clone();
                socket.write_all(format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()
                ).as_bytes()).await.unwrap();
            }
        }
    });
    let fixture = Fixture::new();
    let url = format!("http://{address}/shared.conf");
    let cache = crate::runtime::provider::remote_cache::cache_file(
        &fixture.directories.cache_dir,
        "include",
        &url,
    );
    crate::runtime::directories::ensure_private_directory(cache.parent().unwrap()).unwrap();
    crate::runtime::provider::remote_cache::write_cache_atomic(&cache, old.as_bytes()).unwrap();
    let source = format!(
        "[General]\ndns-server=192.0.2.53\n[Ruleset Local]\nDOMAIN,local.example.test\n\
         [Ruleset *]\n#!include {url}\n[WireGuard *]\n#!include {url}\n\
         [Tailscale *]\n#!include {url}\n[Rule]\nRULE-SET,Remote,REJECT\nFINAL,DIRECT\n"
    );
    std::fs::write(&fixture.active, &source).unwrap();
    let plane = fixture.plane_with_default_listener(false).await;
    let previous = plane.current();
    let route = |snapshot: &RuntimeSnapshot, host: &str| {
        snapshot
            .router
            .match_policy(&crate::runtime::router::RequestMeta {
                host: host.to_owned(),
                port: 443,
                ..Default::default()
            })
    };
    assert_eq!(route(&previous, "old.example.test"), "REJECT");
    assert_eq!(route(&previous, "new.example.test"), "DIRECT");
    let old_cached = EditorControl::new(&plane)
        .read_cached_profile_section_view(&fixture.active, "Ruleset", Some("Remote"), None)
        .await
        .unwrap();
    let old_binding = old_cached["binding"].as_str().unwrap();
    plane
        .force_refresh_providers_request_with_progress(None, None, false)
        .await
        .unwrap();
    let published = plane.current();
    assert_eq!(published.revision, previous.revision + 1);
    assert_eq!(route(&published, "old.example.test"), "DIRECT");
    assert_eq!(route(&published, "new.example.test"), "REJECT");
    let mut views = Vec::new();
    for section in ["Ruleset", "WireGuard", "Tailscale"] {
        let view = EditorControl::new(&plane)
            .read_profile_section_view(
                &fixture.active,
                Some(published.revision),
                section,
                Some("Remote"),
            )
            .await
            .unwrap();
        let cached = EditorControl::new(&plane)
            .read_cached_profile_section_view(&fixture.active, section, Some("Remote"), None)
            .await
            .unwrap();
        assert_eq!(view["source"], cached["source"]);
        assert_eq!(view["revision"], published.revision);
        assert_eq!(view["remote_sources"][0]["read_only"], true);
        assert_eq!(view["remote_sources"][0]["source"], view["source"]);
        let text = view["source"].as_str().unwrap();
        if section == "Ruleset" {
            assert_eq!(text, "[Ruleset Remote]\nDOMAIN,new.example.test\n");
        } else {
            assert!(text.contains("mtu=1420"));
            assert!(!text.contains("mtu=1280"));
        }
        assert!(
            EditorControl::new(&plane)
                .read_profile_section_view(
                    &fixture.active,
                    Some(previous.revision),
                    section,
                    Some("Remote"),
                )
                .await
                .is_err()
        );
        views.push((section, view, cached));
    }
    assert!(
        EditorControl::new(&plane)
            .read_cached_profile_section_view(
                &fixture.active,
                "Ruleset",
                Some("Remote"),
                Some(old_binding),
            )
            .await
            .is_err()
    );
    *response.lock().unwrap() = format!("{new}[Ruleset Local]\nDOMAIN,conflict.example.test\n");
    assert!(
        plane
            .force_refresh_providers_request_with_progress(None, None, false)
            .await
            .is_err()
    );
    assert!(Arc::ptr_eq(&plane.current(), &published));
    for (section, view, cached) in views {
        assert_eq!(
            EditorControl::new(&plane)
                .read_profile_section_view(
                    &fixture.active,
                    Some(published.revision),
                    section,
                    Some("Remote"),
                )
                .await
                .unwrap(),
            view
        );
        assert_eq!(
            EditorControl::new(&plane)
                .read_cached_profile_section_view(
                    &fixture.active,
                    section,
                    Some("Remote"),
                    cached["binding"].as_str(),
                )
                .await
                .unwrap(),
            cached
        );
    }
    assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), source);
    server.abort();
}

#[tokio::test]
async fn named_profile_switch_resolves_cold_remote_ruleset_before_expansion_validation() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.windows(4).any(|part| part == b"\r\n\r\n") {
                let mut buffer = [0; 1024];
                let length = socket.read(&mut buffer).await.unwrap();
                assert!(length > 0 && request.len() + length <= 8192);
                request.extend_from_slice(&buffer[..length]);
            }
            assert!(request.starts_with(b"GET /shared.conf HTTP/1.1\r\n"));
            let key = "01".repeat(32);
            let body = format!(
                "[Ruleset Remote]\nDOMAIN,remote.example.test\n[WireGuard Remote]\nprivate-key={key}\nself-ip=192.0.2.2\nmtu=1280\npeer=(public-key={key},endpoint=wg.example.test:51820,allowed-ips=192.0.2.0/24)\n[Tailscale Remote]\ninteractive-login=true\nmtu=1280\n"
            );
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        }
    });
    let fixture = Fixture::new();
    let source = format!(
        "[Ruleset *]\n#!include http://{address}/shared.conf\n[WireGuard *]\n#!include http://{address}/shared.conf\n[Tailscale *]\n#!include http://{address}/shared.conf\n[Rule]\nRULE-SET,Remote,REJECT\nFINAL,DIRECT\n"
    );
    std::fs::write(&fixture.edited, &source).unwrap();
    let plane = fixture.plane_with_default_listener(false).await;
    let previous = plane.current();
    let result = plane.switch_named_profile("Edited").await.unwrap();
    let published = plane.current();
    assert_eq!(published.revision, previous.revision + 1);
    assert_eq!(result["revision"], published.revision);
    assert_eq!(plane.active_profile_path(), fixture.edited);
    assert_eq!(
        published
            .router
            .match_policy(&crate::runtime::router::RequestMeta {
                host: "remote.example.test".to_owned(),
                port: 443,
                ..Default::default()
            }),
        "REJECT"
    );
    let view = EditorControl::new(&plane)
        .read_profile_section_view(
            &fixture.edited,
            Some(published.revision),
            "Ruleset",
            Some("Remote"),
        )
        .await
        .unwrap();
    assert_eq!(
        view["source"],
        "[Ruleset Remote]\nDOMAIN,remote.example.test\n"
    );
    assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), source);
    for section in ["WireGuard", "Tailscale"] {
        let view = EditorControl::new(&plane)
            .read_profile_section_view(
                &fixture.edited,
                Some(published.revision),
                section,
                Some("Remote"),
            )
            .await
            .unwrap();
        assert!(view["source"].as_str().unwrap().contains("mtu=1280"));
    }
    std::fs::write(
        fixture.root.join("Broken.conf"),
        "[Rule]\nRULE-SET,missing.list,REJECT\nFINAL,DIRECT\n",
    )
    .unwrap();
    assert!(plane.switch_named_profile("Broken").await.is_err());
    assert!(Arc::ptr_eq(&plane.current(), &published));
    assert_eq!(plane.active_profile_path(), fixture.edited);
    std::fs::write(
        fixture.root.join("Duplicate.conf"),
        "[Proxy]\nLeaf=direct\nLeaf=reject\n[Rule]\nFINAL,Leaf\n",
    )
    .unwrap();
    assert!(plane.switch_named_profile("Duplicate").await.is_err());
    assert!(Arc::ptr_eq(&plane.current(), &published));
    assert_eq!(plane.active_profile_path(), fixture.edited);
    server.abort();
}

#[tokio::test]
async fn refreshed_snapshot_plans_from_the_published_cache() {
    let (address, requests, server) = serve_rule_sets().await;
    let fixture = Fixture::new();
    let url = format!("http://{address}/good");
    let interval = std::time::Duration::from_secs(3_600);
    seed_rule_set_cache(&fixture, &url, "DOMAIN,old.example.test\n", 2 * interval);
    std::fs::write(
        &fixture.active,
        format!(
            "[General]\ndns-server = 192.0.2.53\n[Rule]\n\
             RULE-SET,{url},REJECT,update-interval=3600\nFINAL,DIRECT\n"
        ),
    )
    .unwrap();
    let plane = fixture.plane_with_default_listener(false).await;
    assert_eq!(
        plane.current().provider_refresh.next_refresh_after,
        Some(std::time::Duration::ZERO)
    );

    let outcome = plane.refresh_due_providers().await.unwrap();
    assert!(outcome.reload.is_some());
    assert!(outcome.failures.is_empty());
    assert_eq!(requests.lock().unwrap().as_slice(), ["/good"]);
    let plan = plane.current().provider_refresh;
    let remaining = plan.next_refresh_after.unwrap();
    assert!(remaining > interval - std::time::Duration::from_secs(60));
    assert!(
        crate::runtime::provider::refresh::scheduled_delay_after_success(plan).unwrap()
            >= remaining
    );
    server.abort();
}

#[tokio::test]
async fn due_refresh_activates_successes_and_retries_only_stale_failures() {
    use crate::runtime::router::RequestMeta;

    let (address, requests, server) = serve_rule_sets().await;
    let fixture = Fixture::new();
    let url = |name: &str| format!("http://{address}/{name}");
    let stale = std::time::Duration::from_secs(2 * 60 * 60);
    for (name, cached, age) in [
        ("good", "DOMAIN,old.example.test\n", stale),
        ("bad", "DOMAIN,kept.example.test\n", stale),
        (
            "fresh",
            "DOMAIN,fresh.example.test\n",
            std::time::Duration::ZERO,
        ),
        ("manual", "DOMAIN,manual.example.test\n", stale),
    ] {
        seed_rule_set_cache(&fixture, &url(name), cached, age);
    }
    std::fs::write(
        &fixture.active,
        format!(
            "[General]\ndns-server = 192.0.2.53\n[Rule]\n\
             RULE-SET,{},REJECT,update-interval=3600\n\
             RULE-SET,{},REJECT,update-interval=3600\n\
             RULE-SET,{},REJECT,update-interval=3600\n\
             RULE-SET,{},REJECT,update-interval=-1\n\
             FINAL,DIRECT\n",
            url("good"),
            url("bad"),
            url("fresh"),
            url("manual"),
        ),
    )
    .unwrap();
    let plane = fixture.plane_with_default_listener(false).await;
    let policy = |host: &str| {
        plane.current().router.match_policy(&RequestMeta {
            host: host.to_owned(),
            port: 443,
            ..Default::default()
        })
    };
    let requested = |path: &str| {
        requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| *request == path)
            .count()
    };

    let outcome = plane.refresh_due_providers().await.unwrap();
    let reload = outcome.reload.expect("successful resources are activated");
    assert_eq!(reload.revision, 8);
    assert_eq!(outcome.failures.len(), 1);
    assert!(
        outcome.failures[0].starts_with(&crate::runtime::provider::refresh::provider_id(
            "ruleset",
            "",
            &url("bad"),
        ))
    );
    assert_eq!(policy("new.example.test"), "REJECT");
    assert_eq!(policy("old.example.test"), "DIRECT");
    assert_eq!(policy("kept.example.test"), "REJECT");
    assert_eq!(policy("fresh.example.test"), "REJECT");
    assert_eq!(policy("manual.example.test"), "REJECT");
    assert_eq!(requested("/good"), 1);
    assert!(requested("/bad") >= 1);
    assert_eq!(requested("/fresh"), 0);
    assert_eq!(requested("/manual"), 0);
    let providers = plane.list_providers().providers;
    let row = |name: &str| {
        providers
            .iter()
            .find(|provider| provider.source == url(name))
            .unwrap()
    };
    assert!(providers.iter().all(|provider| !provider.refreshing));
    assert!(row("good").last_refresh_attempt_unix.is_some());
    assert_eq!(row("good").last_refresh_error, None);
    assert!(row("bad").last_refresh_attempt_unix.is_some());
    assert!(row("bad").last_refresh_error.is_some());
    assert_eq!(row("fresh").last_refresh_attempt_unix, None);
    assert_eq!(row("manual").last_refresh_attempt_unix, None);

    let failed_attempts = requested("/bad");
    let error = match plane.refresh_due_providers().await {
        Ok(_) => panic!("the only due resource keeps failing"),
        Err(error) => format!("{error:#}"),
    };
    assert!(error.contains("failed to refresh 1 external resource(s)"));
    assert_eq!(plane.current().revision, 8);
    assert_eq!(policy("kept.example.test"), "REJECT");
    assert_eq!(requested("/good"), 1);
    assert!(requested("/bad") > failed_attempts);
    assert_eq!(requested("/fresh"), 0);
    assert_eq!(requested("/manual"), 0);
    server.abort();
}

#[tokio::test]
async fn reload_does_not_wait_for_an_in_flight_due_refresh() {
    use crate::runtime::router::RequestMeta;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // The server answers only after the reload below has finished.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let received = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let server = tokio::spawn({
        let received = Arc::clone(&received);
        let release = Arc::clone(&release);
        async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let _ = socket.read(&mut request).await.unwrap();
            received.notify_one();
            release.notified().await;
            let body = "DOMAIN,new.example.test\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    });
    let fixture = Fixture::new();
    let url = format!("http://{address}/slow");
    let interval = std::time::Duration::from_secs(3_600);
    seed_rule_set_cache(&fixture, &url, "DOMAIN,old.example.test\n", 2 * interval);
    std::fs::write(
        &fixture.active,
        format!(
            "[General]\ndns-server = 192.0.2.53\n[Rule]\n\
             RULE-SET,{url},REJECT,update-interval=3600\nFINAL,DIRECT\n"
        ),
    )
    .unwrap();
    let plane = fixture.plane_with_default_listener(false).await;
    let policy = |host: &str| {
        plane.current().router.match_policy(&RequestMeta {
            host: host.to_owned(),
            port: 443,
            ..Default::default()
        })
    };

    let (outcome, reloaded) = tokio::join!(plane.refresh_due_providers(), async {
        received.notified().await;
        let reloaded =
            tokio::time::timeout(std::time::Duration::from_secs(5), plane.reload()).await;
        release.notify_one();
        reloaded
    });
    let reloaded = reloaded
        .expect("reload must not wait for the download")
        .unwrap();
    let outcome = outcome.unwrap();
    let activated = outcome.reload.expect("the download is activated");
    assert!(activated.revision > reloaded.revision);
    assert!(outcome.failures.is_empty());
    assert_eq!(policy("new.example.test"), "REJECT");
    assert_eq!(policy("old.example.test"), "DIRECT");
    server.abort();
}

#[tokio::test]
async fn synchronous_full_refresh_activates_successes_and_reports_failures() {
    use crate::runtime::router::RequestMeta;

    let (address, requests, server) = serve_rule_sets().await;
    let fixture = Fixture::new();
    let url = |name: &str| format!("http://{address}/{name}");
    for name in ["good", "bad"] {
        seed_rule_set_cache(
            &fixture,
            &url(name),
            "DOMAIN,old.example.test\n",
            std::time::Duration::ZERO,
        );
    }
    std::fs::write(
        &fixture.active,
        format!(
            "[General]\ndns-server = 192.0.2.53\ngeoip-maxmind-url = {}\n[Rule]\n\
             RULE-SET,{},REJECT,update-interval=3600\n\
             RULE-SET,{},REJECT,update-interval=3600\n\
             FINAL,DIRECT\n",
            url("geoip"),
            url("good"),
            url("bad"),
        ),
    )
    .unwrap();
    let plane = fixture.plane_with_default_listener(false).await;
    let revision = plane.current().revision;
    let geoip_id = plane
        .list_providers()
        .providers
        .into_iter()
        .find(|provider| provider.type_name == "geoip")
        .unwrap()
        .id;
    let requested = |path: &str| {
        requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| *request == path)
            .count()
    };
    let geoip_requests = requested("/geoip");

    let error = match plane
        .force_refresh_providers_request_with_progress(None, None, false)
        .await
    {
        Err(crate::runtime::control::ProviderRefreshRequestError::Failed(error)) => {
            format!("{error:#}")
        }
        Err(error) => panic!("unexpected refresh error: {error}"),
        Ok(_) => panic!("failed resources are reported"),
    };
    assert!(error.contains("failed to refresh 2 external resource(s)"));
    assert!(error.contains(&format!("{geoip_id}: ")));
    assert!(plane.current().revision > revision);
    let policy = plane.current().router.match_policy(&RequestMeta {
        host: "new.example.test".to_owned(),
        port: 443,
        ..Default::default()
    });
    assert_eq!(policy, "REJECT");
    assert_eq!(requested("/good"), 1);
    assert!(requested("/bad") >= 1);
    assert!(requested("/geoip") > geoip_requests);
    server.abort();
}

#[tokio::test]
async fn cancelled_profile_switch_retains_the_active_selection_and_runtime() {
    let fixture = Fixture::new();
    std::fs::write(
        &fixture.active,
        "[General]\nmixed-port=0\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let plane = fixture.plane().await;
    let original = plane.state.load_full();
    let original_stores = plane.current_stores();
    let writer = crate::runtime::provider::cache_generation::CacheGeneration::begin(
        &fixture.directories.cache_dir,
    )
    .await
    .unwrap();
    let worker = Arc::clone(&plane);
    let mut switching = tokio::spawn(async move { worker.switch_named_profile("Edited").await });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(250), &mut switching)
            .await
            .is_err(),
        "profile switching must wait for the owned cache writer"
    );
    assert_eq!(plane.active_profile_path(), fixture.active);
    switching.abort();
    assert!(switching.await.err().unwrap().is_cancelled());
    assert_eq!(plane.active_profile_path(), fixture.active);
    assert!(Arc::ptr_eq(&plane.state.load_full(), &original));
    assert!(Arc::ptr_eq(&plane.current_stores(), &original_stores));
    assert!(plane.reload_lock.try_lock().is_ok());
    drop(writer);
}

#[tokio::test]
async fn profile_switch_publishes_selection_only_after_successful_activation() {
    let fixture = Fixture::new();
    std::fs::write(
        &fixture.active,
        "[General]\nmixed-port=0\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let plane = fixture.plane().await;
    let original = plane.state.load_full();
    let original_stores = plane.current_stores();
    std::fs::write(
        &fixture.edited,
        "[Rule]\nRULE-SET,missing.example.test.list,DIRECT\nFINAL,DIRECT\n",
    )
    .unwrap();
    assert!(plane.switch_named_profile("Edited").await.is_err());
    assert_eq!(plane.active_profile_path(), fixture.active);
    assert!(Arc::ptr_eq(&plane.state.load_full(), &original));
    assert!(Arc::ptr_eq(&plane.current_stores(), &original_stores));
    std::fs::write(
        &fixture.edited,
        "[General]\nhttp-listen=127.0.0.1:0\n[Rule]\nFINAL,REJECT\n",
    )
    .unwrap();
    assert!(
        plane
            .switch_named_profile_if_matches("Edited", Some(&fixture.edited))
            .await
            .is_err()
    );
    let writer = crate::runtime::provider::cache_generation::CacheGeneration::begin(
        &fixture.directories.cache_dir,
    )
    .await
    .unwrap();
    let worker = Arc::clone(&plane);
    let expected = fixture.active.clone();
    let mut switching = tokio::spawn(async move {
        worker
            .switch_named_profile_if_matches("Edited", Some(&expected))
            .await
    });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(250), &mut switching)
            .await
            .is_err()
    );
    assert_eq!(plane.active_profile_path(), fixture.active);
    assert!(Arc::ptr_eq(&plane.state.load_full(), &original));
    assert!(Arc::ptr_eq(&plane.current_stores(), &original_stores));
    drop(writer);
    let switched = tokio::time::timeout(std::time::Duration::from_secs(2), switching)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(switched["revision"], 8);
    assert_eq!(plane.active_profile_path(), fixture.edited);
    assert_eq!(plane.state.load().profile_path, fixture.edited);
    assert!(plane.current_stores().is_profile(&fixture.edited).await);
    let switched_stores = plane.current_stores();
    assert!(
        plane
            .reload_if_profile_matches(Some(&fixture.active))
            .await
            .is_err()
    );
    let reloaded = plane
        .reload_if_profile_matches(Some(&fixture.edited))
        .await
        .unwrap();
    assert_eq!(reloaded.revision, 9);
    assert_eq!(plane.active_profile_path(), fixture.edited);
    assert_eq!(plane.state.load().profile_path, fixture.edited);
    assert!(Arc::ptr_eq(&plane.current_stores(), &switched_stores));
    plane.listeners.lock().await.stop_accepting().await;
}

#[tokio::test]
#[cfg(feature = "scripting")]
async fn mtproto_refresh_waits_for_snapshot_activation() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let fixture = Fixture::new();
    std::fs::write(
        &fixture.active,
        "[General]\nmixed-port=0\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let plane = fixture.plane().await;
    let current = plane.state.load_full();
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = reserved.local_addr().unwrap().port();
    drop(reserved);
    let source = format!(
        "[General]\nmixed-port=0\n[MTProto]\ninterface=127.0.0.1\nport={port}\nsecret=000102030405060708090a0b0c0d0e0f\ndc-config-url=http://{address}/dc\n[Script]\nBad = type=generic,timeout=never,script-path=Bad.js\n[Rule]\nFINAL,DIRECT\n"
    );
    std::fs::write(&fixture.active, &source).unwrap();
    let error = plane.reload().await.unwrap_err();
    assert!(format!("{error:#}").contains("[Script]"));
    assert!(Arc::ptr_eq(&current, &plane.state.load_full()));
    let premature =
        tokio::time::timeout(std::time::Duration::from_millis(500), server.accept()).await;
    assert!(premature.is_err(), "failed candidate started a DC refresh");
    assert!(
        !fixture
            .directories
            .cache_dir
            .join("mtproto/dc-config.json")
            .exists()
    );
    std::fs::write(&fixture.active, source.replace("timeout=never,", "")).unwrap();
    let result = plane.reload().await.unwrap();
    assert_eq!(result.revision, current.revision + 1);
    let (mut stream, _) = tokio::time::timeout(std::time::Duration::from_secs(2), server.accept())
        .await
        .unwrap()
        .unwrap();
    let mut request = vec![0; 4096];
    let count = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut request))
        .await
        .unwrap()
        .unwrap();
    assert!(
        std::str::from_utf8(&request[..count])
            .unwrap()
            .starts_with("GET /dc ")
    );
    let body = r#"{"version":1,"options":[{"id":1,"ip":"192.0.2.10","port":443,"flags":0}]}"#;
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await.unwrap();
    stream.shutdown().await.unwrap();
    let mtproto = plane.state.load_full().mtproto.clone().unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            if mtproto
                .select_endpoint(1)
                .is_some_and(|endpoint| endpoint.addr == "192.0.2.10:443".parse().unwrap())
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        fixture
            .directories
            .cache_dir
            .join("mtproto/dc-config.json")
            .exists()
    );
    plane.listeners.lock().await.stop_accepting().await;
}

#[tokio::test]
#[cfg(feature = "scripting")]
async fn retired_snapshot_releases_script_runtime_dependencies() {
    let fixture = Fixture::new();
    let snapshot = fixture.snapshot(7).await;
    let router = Arc::downgrade(&snapshot.router);
    let engine = Arc::downgrade(&snapshot.engine);
    let dns = Arc::downgrade(&snapshot.dns);
    let scripts = Arc::clone(&snapshot.scripts);
    drop(snapshot);
    assert!(
        router.upgrade().is_none(),
        "script runtime retains retired router"
    );
    assert!(
        engine.upgrade().is_none(),
        "script runtime retains retired engine"
    );
    assert!(
        dns.upgrade().is_none(),
        "script runtime retains retired DNS"
    );
    let error = scripts
        .evaluate_text("$done({});", "", None)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("Script router is retired"));
}

#[cfg(unix)]
#[tokio::test]
async fn production_save_plan_distinguishes_reload_from_inactive_save() {
    use authorization::ProductionSavePlan;
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let current = plane.state.load_full();
    let original_stores = plane.current_stores();
    let config = &plane.transparent.reload_config;
    let mut candidate = fixture.snapshot(8).await;
    let active = ProductionSavePlan::new(&current, &candidate, config).unwrap();
    assert!(matches!(active, ProductionSavePlan::ReloadCurrent(_)));
    active.verify(&current, &candidate, config).unwrap();
    Arc::get_mut(&mut candidate).unwrap().profile_path = fixture.edited.clone();
    assert!(active.verify(&current, &candidate, config).is_err());
    let inactive = ProductionSavePlan::new(&current, &candidate, config).unwrap();
    assert!(matches!(inactive, ProductionSavePlan::SaveOnly { .. }));
    inactive.verify(&current, &candidate, config).unwrap();
    Arc::get_mut(&mut candidate).unwrap().profile_path = fixture.active.clone();
    assert!(inactive.verify(&current, &candidate, config).is_err());
    assert!(Arc::ptr_eq(&current, &plane.state.load_full()));
    assert!(Arc::ptr_eq(&original_stores, &plane.current_stores()));
    assert_eq!(plane.active_profile_path(), fixture.active);
}

#[cfg(unix)]
#[tokio::test]
async fn production_save_plan_rejects_changed_baseline_target_and_revision() {
    use authorization::ProductionSavePlan;
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let current = plane.state.load_full();
    let config = &plane.transparent.reload_config;
    let mut candidate = fixture.snapshot(8).await;
    Arc::get_mut(&mut candidate).unwrap().profile_path = fixture.edited.clone();
    let plan = ProductionSavePlan::new(&current, &candidate, config).unwrap();
    let mut changed_current = fixture.snapshot(7).await;
    Arc::get_mut(&mut changed_current).unwrap().profile_path = fixture.edited.clone();
    assert!(plan.verify(&changed_current, &candidate, config).is_err());
    let changed_current = fixture.snapshot(8).await;
    assert!(plan.verify(&changed_current, &candidate, config).is_err());
    Arc::get_mut(&mut candidate).unwrap().profile_path = fixture.root.join("Other.conf");
    assert!(plan.verify(&current, &candidate, config).is_err());
    Arc::get_mut(&mut candidate).unwrap().profile_path = fixture.edited.clone();
    Arc::get_mut(&mut candidate).unwrap().revision = 9;
    assert!(plan.verify(&current, &candidate, config).is_err());
    assert!(ProductionSavePlan::new(&current, &candidate, config).is_err());
    Arc::get_mut(&mut candidate).unwrap().revision = 8;
    plan.verify(&current, &candidate, config).unwrap();
}

#[tokio::test]
async fn prepared_activation_rejects_stale_runtime_before_side_effects() {
    for invalid in 0..5 {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let current = plane.state.load_full();
        let stores = plane.current_stores();
        std::fs::write(
            &fixture.active,
            "[General]\nhttp-listen=127.0.0.1:0\n[Rule]\nFINAL,REJECT\n",
        )
        .unwrap();
        let candidate = fixture.snapshot(if invalid == 2 { 9 } else { 8 }).await;
        let retained_candidate = (invalid == 3).then(|| Arc::clone(&candidate));
        let _weak_candidate = (invalid == 4).then(|| Arc::downgrade(&candidate));
        let baseline = if invalid == 0 {
            // The same revision and path are insufficient to prove graph ownership.
            fixture.snapshot(7).await
        } else {
            Arc::clone(&current)
        };
        if invalid == 1 {
            *plane.active_profile.lock().unwrap() = fixture.edited.clone();
        }
        let selected = plane.active_profile_path();
        let startup = plane
            .transparent
            .reload_config
            .startup
            .lock()
            .unwrap()
            .clone();
        let _reload_guard = plane.reload_lock.lock().await;
        let _device_guard = plane.device_lock.lock().await;
        assert!(
            plane
                .activate_prepared_snapshot_locked(
                    baseline,
                    candidate,
                    Arc::clone(&stores),
                    true,
                    false,
                )
                .await
                .is_err()
        );
        assert!(Arc::ptr_eq(&plane.state.load_full(), &current));
        assert!(Arc::ptr_eq(&plane.current_stores(), &stores));
        assert_eq!(plane.active_profile_path(), selected);
        assert_eq!(plane.readiness.snapshot().listeners.active, 0);
        assert_eq!(
            *plane.transparent.reload_config.startup.lock().unwrap(),
            startup
        );
        if let Some(candidate) = retained_candidate {
            let reload = plane
                .activate_prepared_snapshot_locked(
                    Arc::clone(&current),
                    candidate,
                    Arc::clone(&stores),
                    true,
                    false,
                )
                .await
                .unwrap();
            assert_eq!(reload.revision, 8);
            assert_eq!(plane.state.load_full().revision, 8);
            plane.listeners.lock().await.stop_accepting().await;
        }
    }
}

#[tokio::test]
async fn snapshot_activation_plan_matches_reload_and_retains_inactive_candidates() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let current = plane.state.load_full();
    let original_stores = plane.current_stores();
    let startup = plane
        .transparent
        .reload_config
        .startup
        .lock()
        .unwrap()
        .clone();
    std::fs::write(
        &fixture.active,
        "[General]\ndns-server=192.0.2.54\nhttp-listen=127.0.0.1:0\nhttp-api=mock-secret@127.0.0.1:0\n[Rule]\nFINAL,REJECT\n",
    )
    .unwrap();
    let candidate = fixture.snapshot(8).await;
    let enabled = candidate.scripts.enabled();
    let plan = crate::runtime::control::reload::SnapshotActivationPlan::new(
        &current,
        &candidate,
        &plane.transparent.reload_config,
    )
    .unwrap();
    plan.verify(&current, &candidate, &plane.transparent.reload_config)
        .unwrap();
    let expected = crate::runtime::control::reload::reload_changes(
        &current,
        &candidate,
        &plane.transparent.reload_config,
    )
    .unwrap();
    assert_eq!(plan.reload.classification, expected.classification());
    assert_eq!(
        serde_json::to_value(&plan.reload.hot_applied).unwrap(),
        serde_json::to_value(&expected.hot_applied).unwrap()
    );
    assert_eq!(
        serde_json::to_value(&plan.reload.restart_required).unwrap(),
        serde_json::to_value(&expected.restart_required).unwrap()
    );
    assert!(
        plan.reload
            .hot_applied
            .iter()
            .any(|change| change.field == "listeners.data")
    );
    assert!(
        plan.reload
            .restart_required
            .iter()
            .any(|change| change.field == "listeners.control_tcp")
    );
    assert!(
        plan.reload
            .restart_required
            .iter()
            .any(|change| change.field == "control.authentication")
    );
    assert_eq!(plan.candidate_plan.data_addrs().len(), 1);
    assert_eq!(
        plan.candidate_plan.data_addrs()[0].0,
        "127.0.0.1:0".parse().unwrap()
    );
    assert!(
        !serde_json::to_string(&plan.reload)
            .unwrap()
            .contains("mock-secret")
    );
    assert!(Arc::ptr_eq(&plane.state.load_full(), &current));
    assert!(Arc::ptr_eq(&plane.current_stores(), &original_stores));
    assert_eq!(
        *plane.transparent.reload_config.startup.lock().unwrap(),
        startup
    );
    assert_eq!(candidate.scripts.enabled(), enabled);
}

#[tokio::test]
async fn snapshot_activation_plan_rejects_revision_and_startup_baseline_changes() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let current = plane.state.load_full();
    let candidate = fixture.snapshot(8).await;
    let config = &plane.transparent.reload_config;
    let plan =
        crate::runtime::control::reload::SnapshotActivationPlan::new(&current, &candidate, config)
            .unwrap();
    let wrong_revision = fixture.snapshot(9).await;
    assert!(
        crate::runtime::control::reload::SnapshotActivationPlan::new(
            &current,
            &wrong_revision,
            config
        )
        .is_err()
    );
    assert!(plan.verify(&current, &wrong_revision, config).is_err());
    let startup = config.startup.lock().unwrap().clone();
    config
        .startup
        .lock()
        .unwrap()
        .data_listeners
        .push("http://127.0.0.1:1".into());
    assert!(plan.verify(&current, &candidate, config).is_err());
    *config.startup.lock().unwrap() = startup;
    plan.verify(&current, &candidate, config).unwrap();
    assert!(Arc::ptr_eq(&plane.state.load_full(), &current));
}
