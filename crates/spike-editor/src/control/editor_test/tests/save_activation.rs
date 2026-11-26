use super::*;

#[tokio::test]
async fn snapshot_activation_plan_rejects_changes_hidden_by_redacted_summaries() {
    let fixture = Fixture::new();
    std::fs::write(
        &fixture.active,
        "[General]\nhttp-api=mock-original@127.0.0.1:0\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let plane = fixture.plane().await;
    let current = plane.state.load_full();
    std::fs::write(
        &fixture.active,
        "[General]\nhttp-api=mock-candidate@127.0.0.1:0\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let candidate = fixture.snapshot(8).await;
    let config = &plane.transparent.reload_config;
    let plan =
        crate::runtime::control::reload::SnapshotActivationPlan::new(&current, &candidate, config)
            .unwrap();
    let startup = config.startup.lock().unwrap().clone();
    assert!(startup.control_auth.is_some());
    config.startup.lock().unwrap().control_auth = Some(blake3::hash(b"mock-other"));
    let observed =
        crate::runtime::control::reload::SnapshotActivationPlan::new(&current, &candidate, config)
            .unwrap();
    assert_eq!(
        serde_json::to_value(&plan.reload.restart_required).unwrap(),
        serde_json::to_value(&observed.reload.restart_required).unwrap(),
        "display summaries alone cannot prove an unchanged authentication baseline"
    );
    assert!(plan.verify(&current, &candidate, config).is_err());
    *config.startup.lock().unwrap() = startup;
    plan.verify(&current, &candidate, config).unwrap();
}

#[tokio::test]
async fn http_listener_credentials_are_hot_applied_and_guard_activation_plans() {
    let fixture = Fixture::new();
    std::fs::write(
        &fixture.active,
        "[General]\nhttp-listen=mock-original@127.0.0.1:0\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let plane = fixture.plane().await;
    let current = plane.state.load_full();
    std::fs::write(
        &fixture.active,
        "[General]\nhttp-listen=mock-candidate@127.0.0.1:0\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let candidate = fixture.snapshot(8).await;
    let config = &plane.transparent.reload_config;
    let plan =
        crate::runtime::control::reload::SnapshotActivationPlan::new(&current, &candidate, config)
            .unwrap();
    assert!(
        plan.reload
            .hot_applied
            .iter()
            .any(|change| change.field == "listeners.http_authentication")
    );
    assert!(plan.reload.restart_required.is_empty());
    let changes = serde_json::to_string(&plan.reload.hot_applied).unwrap();
    assert!(!changes.contains("mock-original"));
    assert!(!changes.contains("mock-candidate"));
    let startup = config.startup.lock().unwrap().clone();
    config.startup.lock().unwrap().http_listener_auth[0].1 = blake3::hash(b"mock-other");
    let observed =
        crate::runtime::control::reload::SnapshotActivationPlan::new(&current, &candidate, config)
            .unwrap();
    assert_eq!(
        changes,
        serde_json::to_string(&observed.reload.hot_applied).unwrap()
    );
    assert!(plan.verify(&current, &candidate, config).is_err());
    *config.startup.lock().unwrap() = startup;
    plan.verify(&current, &candidate, config).unwrap();
}

#[tokio::test]
async fn reload_rejects_changed_activation_plan_and_restores_candidate_listeners() {
    let fixture = Fixture::new();
    std::fs::write(
        &fixture.active,
        "[General]\nmixed-port=0\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let plane = fixture.plane().await;
    let current = plane.state.load_full();
    let stores = plane.current_stores();
    let startup = plane
        .transparent
        .reload_config
        .startup
        .lock()
        .unwrap()
        .clone();
    let original_plan = plane
        .transparent
        .reload_config
        .candidate_listener_security
        .plan(&current.profile);
    plane
        .listeners
        .lock()
        .await
        .reconcile(original_plan.data_addrs(), None, Vec::new())
        .await
        .unwrap();
    assert_eq!(plane.readiness.snapshot().listeners.active, 1);
    let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let candidate_port = reserved.local_addr().unwrap().port();
    let reserved_http = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let candidate_http_port = reserved_http.local_addr().unwrap().port();
    drop(reserved);
    drop(reserved_http);
    std::fs::write(&fixture.active, format!(
        "[General]\nhttp-listen=127.0.0.1:0,127.0.0.1:{candidate_http_port}\nsocks5-listen=127.0.0.1:{candidate_port}\n[Rule]\nFINAL,DIRECT\n"
    )).unwrap();
    let selection = plane.selection_lock.lock().await;
    let worker = Arc::clone(&plane);
    let reload = tokio::spawn(async move { worker.reload().await });
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while plane.readiness.snapshot().listeners.active != 3 {
            assert!(
                !reload.is_finished(),
                "candidate listener was never prepared"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    plane
        .transparent
        .reload_config
        .startup
        .lock()
        .unwrap()
        .control_auth = Some(blake3::hash(b"mock-concurrent"));
    drop(selection);
    let error = tokio::time::timeout(std::time::Duration::from_secs(2), reload)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(format!("{error:#}").contains("Snapshot activation plan changed"));
    assert!(Arc::ptr_eq(&plane.state.load_full(), &current));
    assert!(Arc::ptr_eq(&plane.current_stores(), &stores));
    assert_eq!(plane.active_profile_path(), fixture.active);
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while plane.readiness.snapshot().listeners.active != 1 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(plane.readiness.snapshot().listeners.expected, 1);
    drop(std::net::TcpListener::bind(("127.0.0.1", candidate_http_port)).unwrap());
    drop(std::net::TcpListener::bind(("127.0.0.1", candidate_port)).unwrap());
    *plane.transparent.reload_config.startup.lock().unwrap() = startup;
    assert_eq!(plane.reload().await.unwrap().revision, 8);
    assert_eq!(plane.readiness.snapshot().listeners.active, 3);
    plane.listeners.lock().await.stop_accepting().await;
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while plane.readiness.snapshot().listeners.active != 0 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn staging_identity_task_rejects_unowned_or_closed_requests_without_creating_storage() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let owner = EditorControl::new(&plane)
        .create_editor_tailscale_authorization_owner()
        .unwrap();
    let other = EditorControl::new(&plane)
        .create_editor_tailscale_authorization_owner()
        .unwrap();
    for candidate in [&owner, &other, "mock-unknown-owner"] {
        assert!(
            EditorControl::new(&plane)
                .stage_editor_tailscale_identity(candidate, "mock-unknown-task")
                .await
                .is_err()
        );
    }
    EditorControl::new(&plane).close_editor_tailscale_authorization_owner(&owner);
    assert!(
        EditorControl::new(&plane)
            .stage_editor_tailscale_identity(&owner, "mock-unknown-task")
            .await
            .is_err()
    );
    assert!(
        !fixture
            .directories
            .state_dir
            .join("tailscale/pending-v1")
            .exists()
    );
    assert!(
        !fixture
            .directories
            .state_dir
            .join("tailscale/registry-v1")
            .exists()
    );
    EditorControl::new(&plane).close_editor_tailscale_authorization_owner(&other);
}

#[cfg(unix)]
#[tokio::test]
async fn save_preview_rejects_unowned_or_closed_requests_without_creating_storage() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let owner = EditorControl::new(&plane)
        .create_editor_tailscale_authorization_owner()
        .unwrap();
    let draft = || crate::section::preview::EditorProxySaveDraft::Proxy {
        proxy_path: fixture.edited.clone(),
        mutation: crate::named_tunnel::editor::ProxyDraftMutation::Add {
            name: "Mock".into(),
            definition: crate::profile::parse_proxy_definition("reject").unwrap(),
        },
    };
    for candidate in [&owner, "mock-unknown-owner"] {
        assert!(
            EditorControl::new(&plane)
                .prepare_editor_tailscale_save_preview(
                    candidate,
                    "mock-unknown-task",
                    draft(),
                    None,
                    false,
                )
                .await
                .is_err()
        );
    }
    EditorControl::new(&plane).close_editor_tailscale_authorization_owner(&owner);
    assert!(
        EditorControl::new(&plane)
            .prepare_editor_tailscale_save_preview(
                &owner,
                "mock-unknown-task",
                draft(),
                None,
                false,
            )
            .await
            .is_err()
    );
    for directory in ["tailscale/pending-v1", "tailscale/registry-v1"] {
        assert!(!fixture.directories.state_dir.join(directory).exists());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn prepared_publication_rejects_unowned_or_closed_requests_without_creating_storage() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let owner = EditorControl::new(&plane)
        .create_editor_tailscale_authorization_owner()
        .unwrap();
    for candidate in [&owner, "mock-unknown-owner"] {
        assert!(
            EditorControl::new(&plane)
                .prepare_editor_tailscale_publication(
                    candidate,
                    "mock-unknown-task",
                    &"1".repeat(32),
                )
                .await
                .is_err()
        );
    }
    EditorControl::new(&plane).close_editor_tailscale_authorization_owner(&owner);
    assert!(
        EditorControl::new(&plane)
            .prepare_editor_tailscale_publication(&owner, "mock-unknown-task", &"1".repeat(32),)
            .await
            .is_err()
    );
    for directory in [
        "tailscale/pending-v1",
        "tailscale/transactions-v1",
        "tailscale/registry-v1",
    ] {
        assert!(!fixture.directories.state_dir.join(directory).exists());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn current_activation_decision_and_commit_reject_unowned_or_closed_requests_without_writes() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let owner = EditorControl::new(&plane)
        .create_editor_tailscale_authorization_owner()
        .unwrap();
    for request_owner in [&owner, "mock-unknown-owner"] {
        assert!(
            EditorControl::new(&plane)
                .commit_editor_tailscale_current_save(
                    request_owner,
                    "mock-unknown-task",
                    &"1".repeat(32),
                    &"2".repeat(32),
                    &"3".repeat(32),
                    &"4".repeat(32),
                )
                .await
                .is_err()
        );
        assert!(
            EditorControl::new(&plane)
                .decide_editor_tailscale_current_activation(
                    request_owner,
                    "mock-unknown-task",
                    &"1".repeat(32),
                    &"2".repeat(32),
                    &"3".repeat(32),
                    &"4".repeat(32),
                )
                .await
                .is_err()
        );
    }
    EditorControl::new(&plane).close_editor_tailscale_authorization_owner(&owner);
    assert!(
        EditorControl::new(&plane)
            .commit_editor_tailscale_current_save(
                &owner,
                "mock-unknown-task",
                &"1".repeat(32),
                &"2".repeat(32),
                &"3".repeat(32),
                &"4".repeat(32),
            )
            .await
            .is_err()
    );
    assert!(
        EditorControl::new(&plane)
            .decide_editor_tailscale_current_activation(
                &owner,
                "mock-unknown-task",
                &"1".repeat(32),
                &"2".repeat(32),
                &"3".repeat(32),
                &"4".repeat(32),
            )
            .await
            .is_err()
    );
    for directory in [
        "tailscale/pending-v1",
        "tailscale/transactions-v1",
        "tailscale/registry-v1",
    ] {
        assert!(!fixture.directories.state_dir.join(directory).exists());
    }
    assert_eq!(plane.state.load().revision, 7);
    assert_eq!(plane.active_profile_path(), fixture.active);
}

#[cfg(unix)]
#[tokio::test]
async fn current_profile_copy_save_publishes_new_sources_and_activates_owned_snapshot() {
    exercise_current_profile_copy_save("normal").await;
}

#[cfg(unix)]
#[tokio::test]
async fn current_profile_copy_save_keeps_activation_owner_after_caller_cancel_or_drop() {
    for interrupted in ["cancel", "drop"] {
        exercise_current_profile_copy_save(interrupted).await;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn current_profile_save_activates_the_owned_graph_after_caller_cancel_or_drop() {
    for interrupted in ["normal", "cancel", "drop"] {
        exercise_current_profile_save(interrupted).await;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn current_profile_save_retains_uncertain_commit_after_external_changes() {
    for interrupted in [
        "source-before-swap",
        "source-after-swap",
        "journal-after-swap",
        "listener-before-swap",
    ] {
        exercise_current_profile_save(interrupted).await;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn current_profile_save_reports_unsafe_target_listeners() {
    exercise_current_profile_save("unsafe-listener").await;
}

#[cfg(unix)]
async fn exercise_current_profile_save(interrupted: &str) {
    use crate::tailscale::publication::tests::stage_contents;
    use EditorTailscaleAuthorizationTaskStatus as Status;
    struct ReleaseGates(Vec<Arc<tokio::sync::Semaphore>>);
    impl Drop for ReleaseGates {
        fn drop(&mut self) {
            for gate in &self.0 {
                gate.add_permits(1);
            }
        }
    }
    {
        let mut fixture = Fixture::new();
        let seed = fixture.plane().await;
        let _seed_request =
            authorization_request(&fixture, &seed, "mock-seed-owner", "touch \"$0.approved\"")
                .await;
        let occupied = (interrupted == "listener-before-swap")
            .then(|| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let initial_source = format!(
            "[General]\nmixed-port=0\ndns-server=127.0.0.1:9\n{}",
            std::fs::read_to_string(&fixture.edited).unwrap().replace(
                "exit-node=auto\n",
                "exit-node=auto\nauto-add-magic-dns-rule=false\n"
            )
        );
        let production_source = if let Some(occupied) = &occupied {
            initial_source.replacen(
                "mixed-port=0",
                &format!(
                    "http-listen=127.0.0.1:0\nsocks5-listen=127.0.0.1:{}",
                    occupied.local_addr().unwrap().port()
                ),
                1,
            )
        } else {
            initial_source.clone()
        };
        std::fs::write(&fixture.active, &initial_source).unwrap();
        let plane = if interrupted == "unsafe-listener" {
            // Saved profiles inherit a public listener without a LAN guard.
            let effective = crate::runtime::EffectiveConfigOptions {
                listen: Some("0.0.0.0".into()),
                ..Default::default()
            };
            fixture
                .plane_with_effective(&Default::default(), effective)
                .await
        } else {
            fixture.plane().await
        };
        plane
            .extensions()
            .install(Arc::new(
                authorization_tasks::EditorTailscaleAuthorizationTasks::new(
                    1,
                    4,
                    std::time::Duration::from_secs(30),
                ),
            ))
            .unwrap();
        if occupied.is_some() {
            let plan = plane
                .transparent
                .reload_config
                .candidate_listener_security
                .plan(&plane.state.load().profile);
            plane
                .listeners
                .lock()
                .await
                .reconcile(plan.data_addrs(), None, Vec::new())
                .await
                .unwrap();
            assert_eq!(plane.readiness.snapshot().listeners.active, 1);
        }
        std::mem::swap(&mut fixture.active, &mut fixture.edited);
        let tasks = plane
            .extensions()
            .get_or_init::<authorization_tasks::EditorTailscaleAuthorizationTasks>();
        let owner = tasks.create_owner().unwrap();
        let request =
            authorization_request(&fixture, &plane, &owner, "touch \"$0.approved\"").await;
        std::fs::write(&fixture.edited, &production_source).unwrap();
        let original = plane.state.load_full();
        let original_stores = plane.current_stores();
        let task = tasks.start(EditorControl::new(&plane), request).unwrap();
        wait_authorization_task(&tasks, &owner, &task.id, Status::Authorized).await;
        let storage_root = tasks.storage_root(&task.id);
        tasks
            .stage_identity(EditorControl::new(&plane), &owner, &task.id)
            .await
            .unwrap();
        let (node, keystore) = authorization_save_drafts(&fixture, &plane, false).await;
        let preview = tasks
            .prepare_save_preview(
                EditorControl::new(&plane),
                &owner,
                &task.id,
                node,
                keystore,
                false,
            )
            .await
            .unwrap();
        let journal = tasks
            .prepare_publication(EditorControl::new(&plane), &owner, &task.id, &preview.id)
            .await
            .unwrap();
        let candidates = stage_contents(preview.plan(), false);
        let restores = stage_contents(preview.plan(), true);
        let sealed = tasks
            .seal_candidate_files(
                EditorControl::new(&plane),
                &owner,
                &task.id,
                &preview.id,
                &journal.id,
                candidates.clone(),
            )
            .await
            .unwrap();
        let restored = tasks
            .seal_restore_files(
                EditorControl::new(&plane),
                &owner,
                &task.id,
                &preview.id,
                &journal.id,
                restores.clone(),
            )
            .await
            .unwrap();
        let ids = (
            &preview.id[..],
            &journal.id[..],
            &sealed.id[..],
            &restored.id[..],
        );
        tasks
            .checkpoint_files(EditorControl::new(&plane), &owner, &task.id, ids)
            .await
            .unwrap();
        let token = tasks
            .begin_file_publication(EditorControl::new(&plane), &owner, &task.id, ids)
            .await
            .unwrap();
        for file in &candidates {
            std::fs::rename(&file.path, &file.target).unwrap();
        }
        let ids = (&preview.id[..], &journal.id[..], &token[..]);
        tasks
            .publish_registration(EditorControl::new(&plane), &owner, &task.id, ids)
            .await
            .unwrap();
        tasks
            .prepare_candidate_runtime(EditorControl::new(&plane), &owner, &task.id, ids)
            .await
            .unwrap();
        let intent = tasks
            .prepare_runtime_commit(EditorControl::new(&plane), &owner, &task.id, ids)
            .await
            .unwrap();
        let production = tasks
            .prepare_production_runtime(EditorControl::new(&plane), &owner, &task.id, ids, &intent)
            .await;
        if interrupted == "unsafe-listener" {
            let error = production.err().unwrap();
            assert_eq!(
                error.to_string(),
                "Profile proxy listeners are reachable from other devices without access control"
            );
            assert!(
                error
                    .downcast_ref::<EditorTailscaleSaveRejection>()
                    .is_some()
            );
            assert!(Arc::ptr_eq(&plane.state.load_full(), &original));
            tasks.cancel(&owner, &task.id).unwrap();
            wait_authorization_task(&tasks, &owner, &task.id, Status::CleanupRequired).await;
            for file in &restores {
                std::fs::rename(&file.path, &file.target).unwrap();
            }
            assert_eq!(
                tasks.retry_cleanup(&owner, &task.id).await.unwrap().status,
                Status::Failed
            );
            assert_eq!(
                std::fs::read_to_string(&fixture.edited).unwrap(),
                production_source
            );
            assert!(Arc::ptr_eq(&plane.state.load_full(), &original));
            tasks
                .shutdown(std::time::Duration::from_secs(2))
                .await
                .unwrap();
            return;
        }
        production.unwrap();
        tasks
            .exchange_registration_selection(
                EditorControl::new(&plane),
                &owner,
                &task.id,
                ids,
                &intent,
            )
            .await
            .unwrap();
        assert!(
            tasks
                .commit_save_only(EditorControl::new(&plane), &owner, &task.id, ids, &intent)
                .await
                .is_err()
        );
        let session = tasks.session_owner(&owner, &task.id);
        let decided = Arc::new(tokio::sync::Notify::new());
        let decision_gate = Arc::new(tokio::sync::Semaphore::new(0));
        let completed = Arc::new(tokio::sync::Notify::new());
        let completion_gate = Arc::new(tokio::sync::Semaphore::new(0));
        let activated = Arc::new(tokio::sync::Notify::new());
        let receipt_gate = Arc::new(tokio::sync::Semaphore::new(0));
        let _release = ReleaseGates(vec![
            Arc::clone(&decision_gate),
            Arc::clone(&completion_gate),
            Arc::clone(&receipt_gate),
        ]);
        {
            let mut session = session.lock().await;
            session.pause_current_activation(Arc::clone(&decided), Arc::clone(&decision_gate));
            session.pause_current_completion(Arc::clone(&completed), Arc::clone(&completion_gate));
            if interrupted.ends_with("after-swap") {
                session.pause_current_receipt(Arc::clone(&activated), Arc::clone(&receipt_gate));
            }
        }
        let worker_plane = Arc::clone(&plane);
        let worker_owner = owner.clone();
        let worker_task = task.id.clone();
        let worker_ids = [
            preview.id.clone(),
            journal.id.clone(),
            token.clone(),
            intent.clone(),
        ];
        let mut worker = tokio::spawn(async move {
            EditorControl::new(&worker_plane)
                .commit_editor_tailscale_current_save(
                    &worker_owner,
                    &worker_task,
                    &worker_ids[0],
                    &worker_ids[1],
                    &worker_ids[2],
                    &worker_ids[3],
                )
                .await
        });
        tokio::select! {
            _ = decided.notified() => {},
            outcome = &mut worker => panic!("current save did not decide: {outcome:?}"),
            _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => panic!("current save did not reach decision"),
        }
        assert_eq!(plane.state.load().revision, 7);
        assert_eq!(tasks.available_permits(), 0);
        let journal_path = fixture
            .directories
            .state_dir
            .join("tailscale/transactions-v1")
            .join(format!("{}.json", journal.id));
        if interrupted == "cancel" {
            tasks.cancel(&owner, &task.id).unwrap();
        }
        if interrupted == "drop" {
            worker.abort();
        }
        let fault = interrupted.contains("swap");
        let published = std::fs::read(&fixture.edited).unwrap();
        let decided_bytes = std::fs::read(&journal_path).unwrap();
        let foreign_source = [published.as_slice(), b"\n# mock-external-edit\n"].concat();
        if interrupted == "source-before-swap" {
            std::fs::write(&fixture.edited, &foreign_source).unwrap();
        }
        decision_gate.add_permits(1);
        if interrupted.ends_with("after-swap") {
            tokio::select! {
                _ = activated.notified() => {},
                outcome = &mut worker => panic!("current save did not activate: {outcome:?}"),
                _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => panic!("current save did not reach activation"),
            }
            assert_eq!(plane.state.load().revision, 8);
            assert_eq!(std::fs::read(&journal_path).unwrap(), decided_bytes);
            if interrupted == "source-after-swap" {
                std::fs::write(&fixture.edited, &foreign_source).unwrap();
            } else {
                let mut altered = decided_bytes.clone();
                altered[0] = b'!';
                std::fs::write(&journal_path, altered).unwrap();
            }
            receipt_gate.add_permits(1);
        }
        if fault {
            let error = worker.await.unwrap().unwrap_err();
            if occupied.is_some() {
                assert!(format!("{error:#}").contains("migrate reusable listeners"));
            }
            wait_authorization_task(&tasks, &owner, &task.id, Status::CleanupRequired).await;
            assert_eq!(tasks.available_permits(), 0);
            assert!(storage_root.exists());
            assert!(journal_path.exists());
            let active = plane.state.load_full();
            if interrupted.ends_with("before-swap") {
                assert!(Arc::ptr_eq(&active, &original));
                assert!(Arc::ptr_eq(&plane.current_stores(), &original_stores));
                assert_eq!(active.revision, 7);
                assert_eq!(
                    plane.readiness.snapshot().listeners.active,
                    usize::from(occupied.is_some())
                );
            } else {
                assert!(!Arc::ptr_eq(&active, &original));
                assert!(Arc::ptr_eq(&plane.current_stores(), &original_stores));
                assert_eq!(active.revision, 8);
                assert!(active.scripts.enabled());
                assert_eq!(plane.readiness.snapshot().listeners.active, 1);
            }
            assert!(!session.lock().await.is_saved());
            // Neither cancellation nor cleanup retry grants rollback after a decision.
            tasks.cancel(&owner, &task.id).unwrap();
            assert_eq!(
                tasks.retry_cleanup(&owner, &task.id).await.unwrap().status,
                Status::CleanupRequired
            );
            assert_eq!(tasks.available_permits(), 0);
            assert!(storage_root.exists());
            for restore in &restores {
                assert!(restore.path.exists());
            }
            if interrupted.starts_with("source") {
                assert_eq!(std::fs::read(&fixture.edited).unwrap(), foreign_source);
                assert_eq!(std::fs::read(&journal_path).unwrap(), decided_bytes);
            } else if interrupted == "journal-after-swap" {
                assert_eq!(std::fs::read(&fixture.edited).unwrap(), published);
                assert_eq!(std::fs::read(&journal_path).unwrap()[0], b'!');
            } else {
                assert_eq!(std::fs::read(&fixture.edited).unwrap(), published);
                assert_eq!(std::fs::read(&journal_path).unwrap(), decided_bytes);
            }
            assert!(Arc::ptr_eq(&plane.state.load_full(), &active));
            plane.listeners.lock().await.stop_accepting().await;
            assert!(
                tasks
                    .shutdown(std::time::Duration::from_secs(2))
                    .await
                    .is_err()
            );
            assert!(storage_root.exists());
            assert!(journal_path.exists());
            drop(session);
            drop(tasks);
            drop(plane);
            use crate::tailscale::publication::recovery::{
                EditorTailscaleJournalState, inspect_all,
            };
            // A child forked by a concurrent test shares the journal lock
            // until it execs, so only a lasting lock means a leaked owner.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let inspection = loop {
                let inspection = inspect_all(
                    &fixture.directories.state_dir,
                    &tokio_util::sync::CancellationToken::new(),
                )
                .unwrap();
                if inspection.first().map(|journal| journal.state)
                    != Some(EditorTailscaleJournalState::InUse)
                    || std::time::Instant::now() >= deadline
                {
                    break inspection;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            };
            assert_eq!(inspection.len(), 1);
            assert_eq!(
                inspection[0].state,
                if interrupted.starts_with("source") {
                    EditorTailscaleJournalState::SourceChanged
                } else if occupied.is_some() {
                    EditorTailscaleJournalState::RuntimeActivationUnconfirmed
                } else {
                    EditorTailscaleJournalState::InvalidJournal
                }
            );
            assert!(storage_root.exists());
            assert!(journal_path.exists());
            for restore in &restores {
                assert!(restore.path.exists());
            }
            return;
        }
        tokio::time::timeout(std::time::Duration::from_secs(5), completed.notified())
            .await
            .unwrap();
        let active = plane.state.load_full();
        assert_eq!(active.revision, 8);
        assert!(!Arc::ptr_eq(&active, &original));
        assert_eq!(plane.active_profile_path(), fixture.edited);
        assert!(active.engine.editor_storage_lease().is_none());
        assert!(active.scripts.enabled());
        assert_eq!(plane.readiness.snapshot().listeners.active, 1);
        let records = serde_json::Deserializer::from_slice(&std::fs::read(&journal_path).unwrap())
            .into_iter::<serde_json::Value>()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(records.len(), 8);
        assert_eq!(records[6]["phase"], "runtime_activation_decided");
        assert_eq!(records[7]["phase"], "runtime_activated");
        assert_eq!(records[7]["active_revision"], 8);
        if interrupted == "normal" {
            use crate::tailscale::publication::recovery::{
                EditorTailscaleJournalState, inspect_all, validate_activated_journal_for_test,
            };
            let bytes = std::fs::read(&journal_path).unwrap();
            let inspect = || {
                inspect_all(
                    &fixture.directories.state_dir,
                    &tokio_util::sync::CancellationToken::new(),
                )
                .unwrap()[0]
                    .state
            };
            assert_eq!(inspect(), EditorTailscaleJournalState::InUse);
            validate_activated_journal_for_test(&bytes, &journal.id).unwrap();
            for (key, value) in [
                ("active_revision", serde_json::json!(7)),
                ("active_profile", serde_json::json!(fixture.active)),
                ("decision_sha256", serde_json::json!("0".repeat(64))),
                (
                    "candidate_profile_sha256",
                    serde_json::json!("0".repeat(64)),
                ),
                ("intent", serde_json::json!("0".repeat(32))),
                ("unexpected", serde_json::json!(true)),
            ] {
                let mut altered = records.clone();
                altered[7][key] = value;
                let altered = altered
                    .iter()
                    .map(serde_json::to_string)
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap()
                    .join("\n");
                assert!(
                    validate_activated_journal_for_test(altered.as_bytes(), &journal.id).is_err()
                );
            }
            let receipt = serde_json::to_string(&records[7]).unwrap();
            let duplicate = receipt.replacen("{", "{\"active_revision\":8,", 1);
            let prefix = records[..7]
                .iter()
                .map(serde_json::to_string)
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
                .join("\n");
            assert!(
                validate_activated_journal_for_test(
                    format!("{prefix}\n{duplicate}").as_bytes(),
                    &journal.id
                )
                .is_err()
            );
            validate_activated_journal_for_test(&bytes, &journal.id).unwrap();
        }
        completion_gate.add_permits(1);
        let outcome = worker.await;
        match interrupted {
            "normal" => assert_eq!(outcome.unwrap().unwrap(), intent),
            "cancel" => assert!(outcome.unwrap().is_err()),
            "drop" => assert!(outcome.unwrap_err().is_cancelled()),
            _ => unreachable!(),
        }
        wait_authorization_task(&tasks, &owner, &task.id, Status::Saved).await;
        assert_eq!(tasks.available_permits(), 1);
        assert!(!storage_root.exists());
        assert!(!journal_path.exists());
        assert_eq!(plane.state.load().revision, 8);
        plane.listeners.lock().await.stop_accepting().await;
        tasks
            .shutdown(std::time::Duration::from_secs(2))
            .await
            .unwrap();
    }
}

/// Each scenario owns its fixture, plane and task registry, so they run
/// as separate tests instead of one long serial loop.
#[cfg(unix)]
macro_rules! prepared_publication_scenarios {
    ($($name:ident => ($retirement:literal, $with_keystore:literal),)*) => {
        mod prepared_publication_task_binds_final_preview_and_retains_joint_cleanup_ownership {
            $(
                #[tokio::test]
                async fn $name() {
                    super::super::publication_scenarios::run_prepared_publication_scenario(
                        $retirement,
                        $with_keystore,
                    )
                    .await;
                }
            )*
        }
    };
}

#[cfg(unix)]
prepared_publication_scenarios! {
    cancel => ("cancel", false),
    source => ("source", true),
    expire => ("expire", true),
    stop => ("stop", true),
    candidate => ("candidate", true),
    restore => ("restore", true),
    publish_cancel => ("publish-cancel", true),
    publish_stop => ("publish-stop", true),
    publish_expire => ("publish-expire", true),
    publish_foreign => ("publish-foreign", true),
    publish_network => ("publish-network", true),
    publish_concurrent => ("publish-concurrent", true),
    publish_runtime => ("publish-runtime", true),
    publish_registration => ("publish-registration", true),
    publish_candidate => ("publish-candidate", true),
    publish_candidate_commit => ("publish-candidate-commit", true),
    publish_candidate_production => ("publish-candidate-production", true),
    publish_candidate_production_exchange => ("publish-candidate-production-exchange", true),
    publish_candidate_production_exchange_network => ("publish-candidate-production-exchange-network", true),
    publish_candidate_production_exchange_save => ("publish-candidate-production-exchange-save", true),
    publish_candidate_production_exchange_save_cleanup => ("publish-candidate-production-exchange-save-cleanup", true),
    publish_candidate_network => ("publish-candidate-network", true),
    publish_candidate_drop => ("publish-candidate-drop", true),
    publish_candidate_inflight_cancel => ("publish-candidate-inflight-cancel", true),
    publish_candidate_inflight_stop => ("publish-candidate-inflight-stop", true),
    publish_candidate_inflight_expire => ("publish-candidate-inflight-expire", true),
}
