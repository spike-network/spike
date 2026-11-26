#[cfg(unix)]
use super::*;

#[cfg(unix)]
pub(super) async fn run_prepared_publication_scenario(
    retirement: &'static str,
    with_keystore: bool,
) {
    use crate::tailscale::publication::recovery::{EditorTailscaleJournalState, inspect_all};
    use EditorTailscaleAuthorizationTaskStatus as Status;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt as _;
    let fixture = Fixture::new();
    if retirement.starts_with("publish-candidate-production") {
        std::fs::write(
            &fixture.active,
            "[General]\ndns-server=192.0.2.53\n[MTProto]\ninterface=127.0.0.1\nport=43124\nsecret=000102030405060708090a0b0c0d0e0f\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
    }
    let mut plane = fixture.plane().await;
    if retirement.starts_with("publish-candidate-production") {
        Arc::get_mut(&mut plane)
            .unwrap()
            .transparent
            .reload_config
            .effective
            .mtproto_port = Some(43125);
    }
    // Expiring scenarios advance the clock past this lifetime once
    // they reach the step under test, so it only needs to outlast
    // every step of a loaded test run.
    let lifetime = std::time::Duration::from_secs(60);
    let tasks = Arc::new(authorization_tasks::EditorTailscaleAuthorizationTasks::new(
        1, 4, lifetime,
    ));
    let owner = tasks.create_owner().unwrap();
    let other = tasks.create_owner().unwrap();
    let request = authorization_request(&fixture, &plane, &owner, "touch \"$0.approved\"").await;
    let keys = fixture.root.join("DraftKeys.conf");
    let key_original = "# mock independent source\n[Keystore]\n";
    if with_keystore {
        std::fs::write(&keys, key_original).unwrap();
        let text = std::fs::read_to_string(&fixture.edited).unwrap();
        std::fs::write(
            &fixture.edited,
            format!("{text}[Keystore]\n#!include DraftKeys.conf\n"),
        )
        .unwrap();
    }
    let target_mtproto = retirement == "publish-candidate-production-exchange";
    if target_mtproto {
        let text = std::fs::read_to_string(&fixture.edited).unwrap();
        std::fs::write(
            &fixture.edited,
            format!("{text}[MTProto]\ninterface=127.0.0.1\nport=43126\nsecret=000102030405060708090a0b0c0d0e0f\n"),
        )
        .unwrap();
    }
    let original = std::fs::read(&fixture.edited).unwrap();
    let original_revision = plane.state.load().revision;
    let task = tasks.start(EditorControl::new(&plane), request).unwrap();
    wait_authorization_task(&tasks, &owner, &task.id, Status::Authorized).await;
    let root = tasks.storage_root(&task.id);
    let staged = tasks
        .stage_identity(EditorControl::new(&plane), &owner, &task.id)
        .await
        .unwrap();
    let (node, keystore) = authorization_save_drafts(&fixture, &plane, with_keystore).await;
    let serialized_node = serde_json::to_vec(&node).unwrap();
    for (key, expected_value, value) in [
        ("auth-key", "", "mock-secret"),
        (
            "control-url",
            "https://control.example.test",
            "https://other.example.test",
        ),
        ("interactive-login", "true", "false"),
    ] {
        let mut invalid: crate::section::preview::EditorProxySaveDraft =
            serde_json::from_slice(&serialized_node).unwrap();
        if let crate::section::preview::EditorProxySaveDraft::NamedTunnel { draft, .. } =
            &mut invalid
        {
            draft.tunnel_sources[0]
                .changes
                .push(crate::profile::ProfileValueChange {
                    key: key.into(),
                    expected_value: expected_value.into(),
                    value: Some(value.into()),
                });
        }
        assert!(
            tasks
                .prepare_save_preview(
                    EditorControl::new(&plane),
                    &owner,
                    &task.id,
                    invalid,
                    None,
                    false,
                )
                .await
                .is_err()
        );
        assert_eq!(
            tasks.get(&owner, &task.id).unwrap().task.status,
            Status::Authorized
        );
        assert_eq!(std::fs::read(&fixture.edited).unwrap(), original);
    }
    assert!(
        tasks
            .prepare_save_preview(
                EditorControl::new(&plane),
                &other,
                &task.id,
                serde_json::from_slice(&serialized_node).unwrap(),
                None,
                false,
            )
            .await
            .is_err()
    );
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
    let edited_document = preview
        .plan()
        .documents
        .iter()
        .find(|document| document.path == fixture.edited.canonicalize().unwrap())
        .unwrap();
    assert!(edited_document.source.contains("mock-editor-device"));
    assert_eq!(
        preview
            .plan()
            .documents
            .iter()
            .any(|document| document.source.contains("DraftKey = ")),
        with_keystore
    );
    assert_eq!(
        preview.plan().documents.len(),
        if with_keystore { 2 } else { 1 }
    );
    for (candidate_owner, preview_id) in [(&other, &preview.id), (&owner, &"0".repeat(32))] {
        assert!(
            tasks
                .prepare_publication(
                    EditorControl::new(&plane),
                    candidate_owner,
                    &task.id,
                    preview_id
                )
                .await
                .is_err()
        );
    }
    assert!(
        inspect_all(&fixture.directories.state_dir, &plane.stop_token)
            .unwrap()
            .is_empty()
    );
    let journal = tasks
        .prepare_publication(EditorControl::new(&plane), &owner, &task.id, &preview.id)
        .await
        .unwrap();
    assert_eq!(
        tasks
            .prepare_publication(EditorControl::new(&plane), &owner, &task.id, &preview.id)
            .await
            .unwrap()
            .id,
        journal.id
    );
    assert!(
        tasks
            .prepare_save_preview(
                EditorControl::new(&plane),
                &owner,
                &task.id,
                serde_json::from_slice(&serialized_node).unwrap(),
                None,
                false,
            )
            .await
            .is_err()
    );
    let inspections = inspect_all(&fixture.directories.state_dir, &plane.stop_token).unwrap();
    assert_eq!(inspections.len(), 1);
    assert_eq!(inspections[0].id, journal.id);
    assert_eq!(inspections[0].state, EditorTailscaleJournalState::InUse);
    let candidate_files: Vec<_> = preview
        .plan()
        .documents
        .iter()
        .filter(|document| document.original != document.source)
        .map(|document| {
            let path = document.path.with_file_name(format!(
                ".mock-native-candidate-{:032x}",
                rand::random::<u128>()
            ));
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)
                .unwrap();
            file.write_all(document.source.as_bytes()).unwrap();
            file.sync_all().unwrap();
            EditorTailscaleCandidateFile {
                target: document.path.clone(),
                path,
            }
        })
        .collect();
    for (candidate_owner, preview_id, publication_id) in [
        (&other, &preview.id, &journal.id),
        (&owner, &"0".repeat(32), &journal.id),
        (&owner, &preview.id, &"0".repeat(32)),
    ] {
        assert!(
            tasks
                .seal_candidate_files(
                    EditorControl::new(&plane),
                    candidate_owner,
                    &task.id,
                    preview_id,
                    publication_id,
                    candidate_files.clone(),
                )
                .await
                .is_err()
        );
    }
    let file_receipt = tasks
        .seal_candidate_files(
            EditorControl::new(&plane),
            &owner,
            &task.id,
            &preview.id,
            &journal.id,
            candidate_files.clone(),
        )
        .await
        .unwrap();
    file_receipt.verify_staged().await.unwrap();
    assert!(file_receipt.verify_published(false).await.is_err());
    let mut restore_files = Vec::new();
    let restore_receipt = if retirement.starts_with("publish-")
        || matches!(
            retirement,
            "restore" | "cancel" | "expire" | "stop" | "candidate"
        ) {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        for doc in preview
            .plan()
            .documents
            .iter()
            .filter(|doc| doc.original != doc.source)
        {
            let path = doc.path.with_extension("mock-restore");
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)
                .unwrap();
            file.write_all(doc.original.as_bytes()).unwrap();
            file.sync_all().unwrap();
            restore_files.push(EditorTailscaleCandidateFile {
                target: doc.path.clone(),
                path,
            });
        }
        for (request_owner, request_preview, request_journal) in [
            (other.as_str(), preview.id.as_str(), journal.id.as_str()),
            (owner.as_str(), "invalid", journal.id.as_str()),
            (owner.as_str(), preview.id.as_str(), "invalid"),
        ] {
            assert!(
                tasks
                    .seal_restore_files(
                        EditorControl::new(&plane),
                        request_owner,
                        &task.id,
                        request_preview,
                        request_journal,
                        restore_files.clone()
                    )
                    .await
                    .is_err()
            );
        }
        let receipt = tasks
            .seal_restore_files(
                EditorControl::new(&plane),
                &owner,
                &task.id,
                &preview.id,
                &journal.id,
                restore_files.clone(),
            )
            .await
            .unwrap();
        assert_eq!(
            receipt.id,
            tasks
                .seal_restore_files(
                    EditorControl::new(&plane),
                    &owner,
                    &task.id,
                    &preview.id,
                    &journal.id,
                    restore_files.clone()
                )
                .await
                .unwrap()
                .id
        );
        receipt.verify_staged().await.unwrap();
        // Permissions are set only on synthetic files owned by this fixture.
        for file in &restore_files {
            assert_eq!(
                std::fs::metadata(&file.path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        Some(receipt)
    } else {
        None
    };
    if let Some(restore) = &restore_receipt {
        let ids = (
            preview.id.as_str(),
            journal.id.as_str(),
            file_receipt.id.as_str(),
            restore.id.as_str(),
        );
        assert!(
            tasks
                .begin_file_publication(EditorControl::new(&plane), &owner, &task.id, ids)
                .await
                .is_err()
        );
        assert!(
            tasks
                .checkpoint_files(EditorControl::new(&plane), &other, &task.id, ids)
                .await
                .is_err()
        );
        for invalid in [
            (
                "2".repeat(32),
                journal.id.clone(),
                file_receipt.id.clone(),
                restore.id.clone(),
            ),
            (
                preview.id.clone(),
                "2".repeat(32),
                file_receipt.id.clone(),
                restore.id.clone(),
            ),
            (
                preview.id.clone(),
                journal.id.clone(),
                "2".repeat(32),
                restore.id.clone(),
            ),
            (
                preview.id.clone(),
                journal.id.clone(),
                file_receipt.id.clone(),
                "2".repeat(32),
            ),
        ] {
            assert!(
                tasks
                    .begin_file_publication(
                        EditorControl::new(&plane),
                        &owner,
                        &task.id,
                        (&invalid.0, &invalid.1, &invalid.2, &invalid.3)
                    )
                    .await
                    .is_err()
            );
            assert!(
                tasks
                    .checkpoint_files(
                        EditorControl::new(&plane),
                        &owner,
                        &task.id,
                        (&invalid.0, &invalid.1, &invalid.2, &invalid.3)
                    )
                    .await
                    .is_err()
            );
        }
        assert_eq!(
            tasks
                .checkpoint_files(EditorControl::new(&plane), &owner, &task.id, ids)
                .await
                .unwrap()
                .id,
            journal.id
        );
        assert_eq!(
            tasks
                .checkpoint_files(EditorControl::new(&plane), &owner, &task.id, ids)
                .await
                .unwrap()
                .id,
            journal.id
        );
    }
    assert_eq!(
        tasks
            .seal_candidate_files(
                EditorControl::new(&plane),
                &owner,
                &task.id,
                &preview.id,
                &journal.id,
                candidate_files.clone(),
            )
            .await
            .unwrap()
            .id,
        file_receipt.id
    );
    let mut changed_files = candidate_files.clone();
    changed_files[0].path = changed_files[0].path.with_extension("different");
    assert!(
        tasks
            .seal_candidate_files(
                EditorControl::new(&plane),
                &owner,
                &task.id,
                &preview.id,
                &journal.id,
                changed_files,
            )
            .await
            .is_err()
    );
    let journal_path = fixture
        .directories
        .state_dir
        .join("tailscale/transactions-v1")
        .join(format!("{}.json", journal.id));
    let stage_path = fixture
        .directories
        .state_dir
        .join("tailscale/pending-v1")
        .join(format!("{}.state", staged.id));
    let journal_bytes = std::fs::read(&journal_path).unwrap();
    assert!(
        !String::from_utf8(journal_bytes.clone())
            .unwrap()
            .contains("bW9jay1rZXk=")
    );
    assert_eq!(std::fs::read(&fixture.edited).unwrap(), original);
    assert_eq!(plane.state.load().revision, original_revision);
    assert!(
        !fixture
            .directories
            .state_dir
            .join("tailscale/registry-v1")
            .exists()
    );
    match retirement {
        mode if mode.starts_with("publish-") => {
            let restore = restore_receipt.as_ref().unwrap();
            let ids = (
                preview.id.as_str(),
                journal.id.as_str(),
                file_receipt.id.as_str(),
                restore.id.as_str(),
            );
            assert!(
                tasks
                    .begin_file_publication(EditorControl::new(&plane), &other, &task.id, ids)
                    .await
                    .is_err()
            );
            let token = tasks
                .begin_file_publication(EditorControl::new(&plane), &owner, &task.id, ids)
                .await
                .unwrap();
            assert_eq!(token.len(), 32);
            assert_eq!(
                tasks
                    .begin_file_publication(EditorControl::new(&plane), &owner, &task.id, ids)
                    .await
                    .unwrap(),
                token
            );
            assert!(
                tasks
                    .checkpoint_files(EditorControl::new(&plane), &owner, &task.id, ids)
                    .await
                    .is_err()
            );
            if mode == "publish-concurrent" {
                let writer = async {
                    for file in &candidate_files {
                        std::fs::rename(&file.path, &file.target).unwrap();
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                };
                let verifier = async {
                    for _ in 0..4 {
                        assert_eq!(
                            tasks
                                .begin_file_publication(
                                    EditorControl::new(&plane),
                                    &owner,
                                    &task.id,
                                    ids
                                )
                                .await
                                .unwrap(),
                            token
                        );
                    }
                };
                tokio::join!(writer, verifier);
            } else {
                std::fs::rename(&candidate_files[0].path, &candidate_files[0].target).unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                assert_eq!(
                    tasks.get(&owner, &task.id).unwrap().task.status,
                    Status::Authorized
                );
                assert_eq!(
                    tasks
                        .begin_file_publication(EditorControl::new(&plane), &owner, &task.id, ids)
                        .await
                        .unwrap(),
                    token
                );
                for file in candidate_files.iter().skip(1) {
                    std::fs::rename(&file.path, &file.target).unwrap();
                }
            }
            file_receipt.verify_published(false).await.unwrap();
            assert_eq!(
                tasks
                    .begin_file_publication(EditorControl::new(&plane), &owner, &task.id, ids)
                    .await
                    .unwrap(),
                token
            );
            assert_eq!(plane.state.load().revision, original_revision);
            assert!(
                !fixture
                    .directories
                    .state_dir
                    .join("tailscale/registry-v1")
                    .exists()
            );
            if mode == "publish-registration" || mode.starts_with("publish-candidate") {
                let registration_ids = (preview.id.as_str(), journal.id.as_str(), token.as_str());
                assert!(
                    tasks
                        .prepare_candidate_runtime(
                            EditorControl::new(&plane),
                            &owner,
                            &task.id,
                            registration_ids
                        )
                        .await
                        .is_err()
                );
                assert!(
                    tasks
                        .publish_registration(
                            EditorControl::new(&plane),
                            &other,
                            &task.id,
                            registration_ids
                        )
                        .await
                        .is_err()
                );
                for _ in 0..2 {
                    assert_eq!(
                        tasks
                            .publish_registration(
                                EditorControl::new(&plane),
                                &owner,
                                &task.id,
                                registration_ids
                            )
                            .await
                            .unwrap()
                            .id,
                        journal.id
                    );
                }
                if mode.starts_with("publish-candidate") {
                    assert!(
                        tasks
                            .prepare_runtime_commit(
                                EditorControl::new(&plane),
                                &owner,
                                &task.id,
                                registration_ids
                            )
                            .await
                            .is_err()
                    );
                    assert!(
                        tasks
                            .prepare_candidate_runtime(
                                EditorControl::new(&plane),
                                &other,
                                &task.id,
                                registration_ids
                            )
                            .await
                            .is_err()
                    );
                    assert!(
                        tasks
                            .prepare_candidate_runtime(
                                EditorControl::new(&plane),
                                &owner,
                                &task.id,
                                (&preview.id, &journal.id, &"2".repeat(32))
                            )
                            .await
                            .is_err()
                    );
                    let session = tasks.session_owner(&owner, &task.id);
                    if mode == "publish-candidate-drop"
                        || mode.starts_with("publish-candidate-inflight-")
                    {
                        let started = Arc::new(tokio::sync::Notify::new());
                        let gate = Arc::new(tokio::sync::Semaphore::new(0));
                        session
                            .lock()
                            .await
                            .pause_candidate_build(Arc::clone(&started), Arc::clone(&gate));
                        let worker_tasks = Arc::clone(&tasks);
                        let worker_plane = Arc::clone(&plane);
                        let worker_owner = owner.clone();
                        let worker_task = task.id.clone();
                        let ids = (preview.id.clone(), journal.id.clone(), token.clone());
                        let caller = tokio::spawn(async move {
                            worker_tasks
                                .prepare_candidate_runtime(
                                    EditorControl::new(&worker_plane),
                                    &worker_owner,
                                    &worker_task,
                                    (&ids.0, &ids.1, &ids.2),
                                )
                                .await
                        });
                        tokio::time::timeout(std::time::Duration::from_secs(2), started.notified())
                            .await
                            .unwrap();
                        assert!(
                            tasks
                                .prepare_candidate_runtime(
                                    EditorControl::new(&plane),
                                    &owner,
                                    &task.id,
                                    registration_ids,
                                )
                                .await
                                .is_err()
                        );
                        if mode.starts_with("publish-candidate-inflight-") {
                            match mode {
                                "publish-candidate-inflight-cancel" => {
                                    tasks.close_owner(&owner);
                                }
                                "publish-candidate-inflight-stop" => plane.stop_token.cancel(),
                                "publish-candidate-inflight-expire" => {
                                    tokio::time::pause();
                                    tokio::time::advance(lifetime).await;
                                    tokio::time::resume();
                                }
                                _ => unreachable!(),
                            }
                            assert!(
                                tokio::time::timeout(std::time::Duration::from_secs(5), caller,)
                                    .await
                                    .unwrap()
                                    .unwrap()
                                    .is_err()
                            );
                        } else {
                            caller.abort();
                            assert!(caller.await.err().unwrap().is_cancelled());
                        }
                        assert!(session.try_lock().is_err());
                        assert_eq!(tasks.available_permits(), 0);
                        assert!(root.exists() && journal_path.exists() && stage_path.exists());
                        assert_eq!(plane.state.load().revision, original_revision);
                        gate.add_permits(1);
                        let session =
                            tokio::time::timeout(std::time::Duration::from_secs(2), session.lock())
                                .await
                                .unwrap();
                        assert!(session.candidate_runtime_snapshot().is_some());
                    }
                    let mut retained = None;
                    for _ in 0..if mode.starts_with("publish-candidate-inflight-") {
                        0
                    } else {
                        2
                    } {
                        assert_eq!(
                            tasks
                                .prepare_candidate_runtime(
                                    EditorControl::new(&plane),
                                    &owner,
                                    &task.id,
                                    registration_ids
                                )
                                .await
                                .unwrap()
                                .id,
                            journal.id
                        );
                        let session = session.lock().await;
                        let candidate = session.candidate_runtime_snapshot().unwrap();
                        let text = serde_json::to_string(candidate.profile.as_ref()).unwrap();
                        assert!(text.contains("mock-editor-device") && text.contains("DraftKey"));
                        let crate::runtime::outbound::Outbound::Tailscale(config) = &candidate
                            .engine
                            .table()
                            .find_leaf("Draft")
                            .unwrap()
                            .outbound
                        else {
                            panic!("expected final Tailscale leaf")
                        };
                        let unbound = crate::runtime::outbound::tailscale::config_from_profile(
                            &candidate.profile,
                            "mock-tailnet",
                        )
                        .unwrap();
                        assert_ne!(config.history_fingerprint(), unbound.history_fingerprint());
                        candidate
                            .engine
                            .editor_storage_lease()
                            .unwrap()
                            .directories()
                            .validate_editor_isolation(&fixture.directories)
                            .unwrap();
                        if let Some(previous) = &retained {
                            assert!(Arc::ptr_eq(previous, candidate));
                        }
                        retained = Some(Arc::clone(candidate));
                    }
                    drop(retained);
                    if mode == "publish-candidate-commit"
                        || mode.starts_with("publish-candidate-production")
                    {
                        assert!(
                            tasks
                                .prepare_production_runtime(
                                    EditorControl::new(&plane),
                                    &owner,
                                    &task.id,
                                    registration_ids,
                                    &"1".repeat(32),
                                )
                                .await
                                .is_err()
                        );
                        assert!(
                            tasks
                                .prepare_runtime_commit(
                                    EditorControl::new(&plane),
                                    &other,
                                    &task.id,
                                    registration_ids
                                )
                                .await
                                .is_err()
                        );
                        assert!(
                            tasks
                                .prepare_runtime_commit(
                                    EditorControl::new(&plane),
                                    &owner,
                                    &task.id,
                                    (&preview.id, &journal.id, &"2".repeat(32))
                                )
                                .await
                                .is_err()
                        );
                        let intent = tasks
                            .prepare_runtime_commit(
                                EditorControl::new(&plane),
                                &owner,
                                &task.id,
                                registration_ids,
                            )
                            .await
                            .unwrap();
                        assert_eq!(intent.len(), 32);
                        assert_eq!(
                            tasks
                                .prepare_runtime_commit(
                                    EditorControl::new(&plane),
                                    &owner,
                                    &task.id,
                                    registration_ids
                                )
                                .await
                                .unwrap(),
                            intent
                        );
                        let records = serde_json::Deserializer::from_slice(
                            &std::fs::read(&journal_path).unwrap(),
                        )
                        .into_iter::<serde_json::Value>()
                        .collect::<Result<Vec<_>, _>>()
                        .unwrap();
                        assert_eq!(records.len(), 5);
                        assert_eq!(records[4]["phase"], "runtime_commit_prepared");
                        assert_eq!(records[4]["intent"], intent);
                        assert_eq!(records[4]["runtime_revision"], original_revision);
                        assert_eq!(records[4]["target_revision"], original_revision + 1);
                        assert!(
                            tasks
                                .exchange_registration_selection(
                                    EditorControl::new(&plane),
                                    &owner,
                                    &task.id,
                                    registration_ids,
                                    &intent
                                )
                                .await
                                .is_err()
                        );
                        if mode.starts_with("publish-candidate-production") {
                            fn persisted_files(
                                root: &std::path::Path,
                            ) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>
                            {
                                fn collect(
                                    root: &std::path::Path,
                                    files: &mut std::collections::BTreeMap<
                                        std::path::PathBuf,
                                        Vec<u8>,
                                    >,
                                ) {
                                    for entry in std::fs::read_dir(root).unwrap() {
                                        let entry = entry.unwrap();
                                        if entry.file_type().unwrap().is_dir() {
                                            collect(&entry.path(), files);
                                        } else {
                                            files.insert(
                                                entry.path(),
                                                std::fs::read(entry.path()).unwrap(),
                                            );
                                        }
                                    }
                                }
                                let mut files = Default::default();
                                collect(root, &mut files);
                                files
                            }
                            let persisted_before = persisted_files(&fixture.directories.state_dir);
                            assert!(
                                tasks
                                    .prepare_production_runtime(
                                        EditorControl::new(&plane),
                                        &other,
                                        &task.id,
                                        registration_ids,
                                        &intent,
                                    )
                                    .await
                                    .is_err()
                            );
                            assert!(
                                tasks
                                    .prepare_production_runtime(
                                        EditorControl::new(&plane),
                                        &owner,
                                        &task.id,
                                        registration_ids,
                                        &"2".repeat(32),
                                    )
                                    .await
                                    .is_err()
                            );
                            let original_stores = plane.current_stores();
                            let started = Arc::new(tokio::sync::Notify::new());
                            let gate = Arc::new(tokio::sync::Semaphore::new(0));
                            session
                                .lock()
                                .await
                                .pause_candidate_build(Arc::clone(&started), Arc::clone(&gate));
                            let worker_tasks = Arc::clone(&tasks);
                            let worker_plane = Arc::clone(&plane);
                            let worker_owner = owner.clone();
                            let worker_task = task.id.clone();
                            let ids = (
                                preview.id.clone(),
                                journal.id.clone(),
                                token.clone(),
                                intent.clone(),
                            );
                            let caller = tokio::spawn(async move {
                                worker_tasks
                                    .prepare_production_runtime(
                                        EditorControl::new(&worker_plane),
                                        &worker_owner,
                                        &worker_task,
                                        (&ids.0, &ids.1, &ids.2),
                                        &ids.3,
                                    )
                                    .await
                            });
                            tokio::time::timeout(
                                std::time::Duration::from_secs(2),
                                started.notified(),
                            )
                            .await
                            .unwrap();
                            assert!(
                                tasks
                                    .prepare_candidate_runtime(
                                        EditorControl::new(&plane),
                                        &owner,
                                        &task.id,
                                        registration_ids
                                    )
                                    .await
                                    .is_err()
                            );
                            caller.abort();
                            assert!(caller.await.err().unwrap().is_cancelled());
                            assert!(session.try_lock().is_err());
                            assert_eq!(tasks.available_permits(), 0);
                            gate.add_permits(1);
                            let completed = tokio::time::timeout(
                                std::time::Duration::from_secs(2),
                                session.lock(),
                            )
                            .await
                            .unwrap();
                            assert!(completed.production_runtime_snapshot().is_some());
                            drop(completed);
                            let mut retained = None;
                            for _ in 0..2 {
                                assert_eq!(
                                    tasks
                                        .prepare_production_runtime(
                                            EditorControl::new(&plane),
                                            &owner,
                                            &task.id,
                                            registration_ids,
                                            &intent,
                                        )
                                        .await
                                        .unwrap()
                                        .id,
                                    intent
                                );
                                let session = session.lock().await;
                                let candidate = session.production_runtime_snapshot().unwrap();
                                let save_plan = session.production_save_plan().unwrap();
                                assert!(matches!(
                                    save_plan,
                                    authorization::ProductionSavePlan::SaveOnly { .. }
                                ));
                                save_plan
                                    .verify(
                                        &plane.state.load_full(),
                                        candidate,
                                        &plane.transparent.reload_config,
                                    )
                                    .unwrap();
                                assert_eq!(candidate.revision, original_revision + 1);
                                assert_eq!(candidate.profile_path, preview.plan().profile_path);
                                assert_eq!(
                                    candidate.engine.runtime_directories(),
                                    &fixture.directories
                                );
                                assert!(candidate.engine.editor_storage_lease().is_none());
                                assert!(!candidate.scripts.enabled());
                                assert_eq!(plane.state.load().revision, original_revision);
                                assert_eq!(
                                    candidate
                                        .mtproto
                                        .as_ref()
                                        .map(|runtime| runtime.config.port),
                                    target_mtproto.then_some(43126)
                                );
                                assert_eq!(
                                    plane.transparent.reload_config.effective.mtproto_port,
                                    Some(43125)
                                );
                                assert!(plane.state.load().mtproto.is_some());
                                assert!(Arc::ptr_eq(&original_stores, &plane.current_stores()));
                                if let Some(previous) = &retained {
                                    assert!(Arc::ptr_eq(previous, candidate));
                                }
                                retained = Some(Arc::clone(candidate));
                            }
                            assert_eq!(
                                persisted_files(&fixture.directories.state_dir),
                                persisted_before
                            );
                            if mode.starts_with("publish-candidate-production-exchange") {
                                for (request_owner, request_intent) in [
                                    (&other, intent.as_str()),
                                    (&owner, "22222222222222222222222222222222"),
                                ] {
                                    assert!(
                                        tasks
                                            .exchange_registration_selection(
                                                EditorControl::new(&plane),
                                                request_owner,
                                                &task.id,
                                                registration_ids,
                                                request_intent
                                            )
                                            .await
                                            .is_err()
                                    );
                                }
                                for _ in 0..2 {
                                    assert_eq!(
                                        tasks
                                            .exchange_registration_selection(
                                                EditorControl::new(&plane),
                                                &owner,
                                                &task.id,
                                                registration_ids,
                                                &intent
                                            )
                                            .await
                                            .unwrap(),
                                        intent
                                    );
                                }
                                let records = serde_json::Deserializer::from_slice(
                                    &std::fs::read(&journal_path).unwrap(),
                                )
                                .into_iter::<serde_json::Value>()
                                .collect::<Result<Vec<_>, _>>()
                                .unwrap();
                                assert_eq!(records.len(), 6);
                                assert_eq!(records[5]["phase"], "selection_exchange_prepared");
                                assert_eq!(records[5]["intent"], intent);
                                let selection_before = plane.active_profile_path();
                                let error = plane.switch_named_profile("Edited").await.unwrap_err();
                                assert!(
                                    format!("{error:#}").contains(
                                        "Registered identity publication is not committed"
                                    ),
                                    "ordinary profile switching bypassed provisional identity admission"
                                );
                                assert_eq!(plane.active_profile_path(), selection_before);
                                assert_eq!(plane.state.load().revision, original_revision);
                                assert!(Arc::ptr_eq(&original_stores, &plane.current_stores()));
                                assert!(
                                    !session
                                        .lock()
                                        .await
                                        .production_runtime_snapshot()
                                        .unwrap()
                                        .scripts
                                        .enabled()
                                );
                                if mode.starts_with("publish-candidate-production-exchange-save") {
                                    assert!(
                                        tasks
                                            .decide_current_activation(
                                                EditorControl::new(&plane),
                                                &owner,
                                                &task.id,
                                                registration_ids,
                                                &intent,
                                            )
                                            .await
                                            .is_err()
                                    );
                                    for (request_owner, request_intent) in [
                                        (&other, intent.as_str()),
                                        (&owner, "22222222222222222222222222222222"),
                                    ] {
                                        assert!(
                                            tasks
                                                .commit_save_only(
                                                    EditorControl::new(&plane),
                                                    request_owner,
                                                    &task.id,
                                                    registration_ids,
                                                    request_intent,
                                                )
                                                .await
                                                .is_err()
                                        );
                                    }
                                    let cleanup_lease = if mode.ends_with("cleanup") {
                                        Some(session.lock().await.retained_storage_lease())
                                    } else {
                                        None
                                    };
                                    assert_eq!(
                                        tasks
                                            .commit_save_only(
                                                EditorControl::new(&plane),
                                                &owner,
                                                &task.id,
                                                registration_ids,
                                                &intent,
                                            )
                                            .await
                                            .unwrap(),
                                        intent
                                    );
                                    if cleanup_lease.is_some() {
                                        wait_authorization_task(
                                            &tasks,
                                            &owner,
                                            &task.id,
                                            Status::SavedCleanupRequired,
                                        )
                                        .await;
                                        assert_eq!(tasks.available_permits(), 0);
                                        assert_eq!(
                                            tasks.cancel(&owner, &task.id).unwrap().status,
                                            Status::SavedCleanupRequired
                                        );
                                        drop(cleanup_lease);
                                        assert_eq!(
                                            tasks
                                                .retry_cleanup(&owner, &task.id)
                                                .await
                                                .unwrap()
                                                .status,
                                            Status::Saved
                                        );
                                    }
                                    wait_authorization_task(
                                        &tasks,
                                        &owner,
                                        &task.id,
                                        Status::Saved,
                                    )
                                    .await;
                                    assert_eq!(tasks.available_permits(), 1);
                                    assert_eq!(
                                        tasks.cancel(&owner, &task.id).unwrap().status,
                                        Status::Saved
                                    );
                                    assert!(
                                        !root.exists()
                                            && !journal_path.exists()
                                            && !stage_path.exists()
                                    );
                                    assert_eq!(plane.active_profile_path(), fixture.active);
                                    assert_eq!(plane.state.load().revision, original_revision);
                                    assert!(Arc::ptr_eq(&original_stores, &plane.current_stores()));
                                    for document in &preview.plan().documents {
                                        assert_eq!(
                                            std::fs::read_to_string(&document.path).unwrap(),
                                            document.source
                                        );
                                    }
                                    let registered = fixture
                                        .directories
                                        .state_dir
                                        .join("tailscale/registered-v1");
                                    let entries = registered
                                        .read_dir()
                                        .unwrap()
                                        .collect::<std::io::Result<Vec<_>>>()
                                        .unwrap();
                                    assert_eq!(entries.len(), 1);
                                    assert!(entries[0].path().join("tailscaled.state").exists());
                                    assert!(
                                        !entries[0]
                                            .path()
                                            .join("spike-pending-publication")
                                            .exists()
                                    );
                                    assert!(!entries[0].path().join("spike-writer.lock").exists());
                                    assert!(
                                        inspect_all(
                                            &fixture.directories.state_dir,
                                            &plane.stop_token
                                        )
                                        .unwrap()
                                        .is_empty()
                                    );
                                    return;
                                }
                            }
                        }
                    }
                    let registered = fixture
                        .directories
                        .state_dir
                        .join("tailscale/registered-v1");
                    for entry in registered.read_dir().unwrap() {
                        assert!(!entry.unwrap().path().join("spike-writer.lock").exists());
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                if !mode.starts_with("publish-candidate-inflight-") {
                    assert_eq!(
                        tasks.get(&owner, &task.id).unwrap().task.status,
                        Status::Authorized
                    );
                }
                assert_eq!(plane.state.load().revision, original_revision);
                assert!(
                    fixture
                        .directories
                        .state_dir
                        .join("tailscale/registry-v1")
                        .read_dir()
                        .unwrap()
                        .any(
                            |entry| entry.unwrap().path().extension().is_some_and(|extension| {
                                extension == "pending"
                                    || (mode.starts_with("publish-candidate-production-exchange")
                                        && extension == "json")
                            })
                        )
                );
            }
            match mode {
                "publish-cancel"
                | "publish-concurrent"
                | "publish-registration"
                | "publish-candidate"
                | "publish-candidate-commit"
                | "publish-candidate-production"
                | "publish-candidate-production-exchange"
                | "publish-candidate-drop"
                | "publish-candidate-inflight-cancel" => {
                    tasks.close_owner(&owner);
                }
                "publish-stop" | "publish-candidate-inflight-stop" => plane.stop_token.cancel(),
                "publish-expire" | "publish-candidate-inflight-expire" => {
                    tokio::time::pause();
                    tokio::time::advance(lifetime).await;
                    tokio::time::resume();
                }
                "publish-network"
                | "publish-candidate-network"
                | "publish-candidate-production-exchange-network" => {
                    drop(plane.editor_network.begin_change());
                }
                "publish-runtime" => {
                    plane.state.store(fixture.snapshot(original_revision).await);
                }
                "publish-foreign" => {
                    let doc = preview
                        .plan()
                        .documents
                        .iter()
                        .find(|doc| doc.path == candidate_files[0].target)
                        .unwrap();
                    let path = doc.path.with_extension("mock-foreign");
                    std::fs::write(&path, &doc.source).unwrap();
                    std::fs::rename(path, &doc.path).unwrap();
                }
                _ => unreachable!(),
            }
            wait_authorization_task(&tasks, &owner, &task.id, Status::CleanupRequired).await;
            assert_eq!(tasks.available_permits(), 0);
            assert!(journal_path.exists() && stage_path.exists());
            for file in &restore_files {
                std::fs::rename(&file.path, &file.target).unwrap();
            }
            restore.verify_restored(false).await.unwrap();
            assert_eq!(
                tasks.retry_cleanup(&owner, &task.id).await.unwrap().status,
                Status::Failed
            );
        }
        "restore" => {
            for doc in preview
                .plan()
                .documents
                .iter()
                .filter(|doc| doc.original != doc.source)
            {
                std::fs::write(&doc.path, &doc.source).unwrap();
            }
            wait_authorization_task(&tasks, &owner, &task.id, Status::CleanupRequired).await;
            for doc in preview
                .plan()
                .documents
                .iter()
                .filter(|doc| doc.original != doc.source)
            {
                let path = doc.path.with_extension("mock-foreign-restore");
                std::fs::write(&path, &doc.original).unwrap();
                std::fs::rename(path, &doc.path).unwrap();
            }
            assert_eq!(
                tasks.retry_cleanup(&owner, &task.id).await.unwrap().status,
                Status::CleanupRequired
            );
            std::fs::rename(&restore_files[0].path, &restore_files[0].target).unwrap();
            assert_eq!(
                tasks.retry_cleanup(&owner, &task.id).await.unwrap().status,
                Status::CleanupRequired
            );
            for file in restore_files.iter().skip(1) {
                std::fs::rename(&file.path, &file.target).unwrap();
            }
            restore_receipt
                .as_ref()
                .unwrap()
                .verify_restored(false)
                .await
                .unwrap();
            assert_eq!(
                tasks.retry_cleanup(&owner, &task.id).await.unwrap().status,
                Status::Failed
            );
        }
        "cancel" => {
            tasks.close_owner(&owner);
            wait_authorization_task(&tasks, &owner, &task.id, Status::Cancelled).await;
        }
        "expire" => {
            tokio::time::pause();
            tokio::time::advance(lifetime).await;
            tokio::time::resume();
            wait_authorization_task(&tasks, &owner, &task.id, Status::Expired).await;
        }
        "stop" => {
            plane.stop_token.cancel();
            wait_authorization_task(&tasks, &owner, &task.id, Status::Cancelled).await;
            assert!(
                EditorControl::new(&plane)
                    .inspect_editor_tailscale_publications()
                    .await
                    .is_err()
            );
        }
        "candidate" => {
            std::fs::write(&candidate_files[0].path, b"mock-external-candidate").unwrap();
            wait_authorization_task(&tasks, &owner, &task.id, Status::Failed).await;
            assert!(file_receipt.verify_staged().await.is_err());
        }
        "source" => {
            // Candidate bytes without a publication handoff remain foreign.
            let candidate = &edited_document.source;
            std::fs::write(&fixture.edited, candidate).unwrap();
            assert!(file_receipt.verify_published(false).await.is_err());
            wait_authorization_task(&tasks, &owner, &task.id, Status::CleanupRequired).await;
            assert_eq!(tasks.available_permits(), 0);
            assert!(root.exists());
            assert_eq!(std::fs::read(&journal_path).unwrap(), journal_bytes);
            assert_eq!(std::fs::read(&stage_path).unwrap(), b"mock-draft-identity");
            assert_eq!(
                std::fs::read_to_string(&fixture.edited).unwrap(),
                *candidate
            );
            assert_eq!(
                tasks.retry_cleanup(&owner, &task.id).await.unwrap().status,
                Status::CleanupRequired
            );
            assert_eq!(tasks.available_permits(), 0);
            assert_eq!(std::fs::read(&journal_path).unwrap(), journal_bytes);
            assert_eq!(std::fs::read(&stage_path).unwrap(), b"mock-draft-identity");
            assert_eq!(
                std::fs::read_to_string(&fixture.edited).unwrap(),
                *candidate
            );
            std::fs::write(&fixture.edited, &original).unwrap();
            assert_eq!(
                tasks.retry_cleanup(&owner, &task.id).await.unwrap().status,
                Status::Failed
            );
        }
        _ => unreachable!(),
    }
    assert!(!root.exists() && !journal_path.exists() && !stage_path.exists());
    if retirement == "publish-registration" || retirement.starts_with("publish-candidate") {
        assert!(
            !fixture
                .directories
                .state_dir
                .join("tailscale/registry-v1")
                .read_dir()
                .unwrap()
                .any(|entry| {
                    entry
                        .unwrap()
                        .path()
                        .extension()
                        .is_some_and(|extension| extension == "json" || extension == "pending")
                })
        );
        assert_eq!(
            fixture
                .directories
                .state_dir
                .join("tailscale/registered-v1")
                .read_dir()
                .unwrap()
                .count(),
            0
        );
    }
    assert_eq!(tasks.available_permits(), 1);
    assert_eq!(std::fs::read(&fixture.edited).unwrap(), original);
    if with_keystore {
        assert_eq!(std::fs::read_to_string(&keys).unwrap(), key_original);
    }
    assert_eq!(plane.state.load().revision, original_revision);
    if retirement == "candidate" || retirement == "restore" || retirement.starts_with("publish-") {
        assert!(file_receipt.verify_staged().await.is_err());
    } else {
        file_receipt.verify_staged().await.unwrap();
    }
    if let Some(restore) = &restore_receipt {
        assert!(
            tasks
                .checkpoint_files(
                    EditorControl::new(&plane),
                    &owner,
                    &task.id,
                    (&preview.id, &journal.id, &file_receipt.id, &restore.id)
                )
                .await
                .is_err()
        );
    }
    for file in &restore_files {
        if file.path.exists() {
            let doc = preview
                .plan()
                .documents
                .iter()
                .find(|doc| doc.path == file.target)
                .unwrap();
            assert_eq!(std::fs::read_to_string(&file.path).unwrap(), doc.original);
            std::fs::remove_file(&file.path).unwrap();
        }
    }
    assert!(
        tasks
            .seal_candidate_files(
                EditorControl::new(&plane),
                &owner,
                &task.id,
                &preview.id,
                &journal.id,
                candidate_files.clone(),
            )
            .await
            .is_err()
    );
    for candidate in &candidate_files {
        if retirement.starts_with("publish-") {
            assert!(!candidate.path.exists());
            continue;
        }
        let document = preview
            .plan()
            .documents
            .iter()
            .find(|document| document.path == candidate.target)
            .unwrap();
        let expected = if retirement == "candidate" && candidate.path == candidate_files[0].path {
            "mock-external-candidate"
        } else {
            &document.source
        };
        assert_eq!(std::fs::read_to_string(&candidate.path).unwrap(), expected);
        std::fs::remove_file(&candidate.path).unwrap();
    }
    assert!(
        inspect_all(&fixture.directories.state_dir, &CancellationToken::new())
            .unwrap()
            .is_empty()
    );
    tasks
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn staging_identity_task_keeps_owner_binding_and_acknowledged_cleanup() {
    use EditorTailscaleAuthorizationTaskStatus as Status;
    // This fixture starts the official-daemon policy bridge on loopback.
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .expect("Authorization staging integration requires loopback TCP binding");
    drop(listener);
    for retirement in ["cancel", "replaced"] {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let tasks = authorization_tasks::EditorTailscaleAuthorizationTasks::new(
            1,
            4,
            std::time::Duration::from_secs(10),
        );
        let owner = tasks.create_owner().unwrap();
        let other = tasks.create_owner().unwrap();
        let task = tasks
            .start(
                EditorControl::new(&plane),
                authorization_request(&fixture, &plane, &owner, "touch \"$0.approved\"").await,
            )
            .unwrap();
        wait_authorization_task(&tasks, &owner, &task.id, Status::Authorized).await;
        let root = tasks.storage_root(&task.id);
        let staged = tasks
            .stage_identity(EditorControl::new(&plane), &owner, &task.id)
            .await
            .unwrap();
        assert_eq!(
            tasks
                .stage_identity(EditorControl::new(&plane), &owner, &task.id)
                .await
                .unwrap()
                .id,
            staged.id
        );
        assert!(
            tasks
                .stage_identity(EditorControl::new(&plane), &other, &task.id)
                .await
                .is_err()
        );
        let directory = fixture.directories.state_dir.join("tailscale/pending-v1");
        let path = directory.join(format!("{}.state", staged.id));
        assert_eq!(std::fs::read(&path).unwrap(), b"mock-draft-identity");
        assert_eq!(
            serde_json::to_value(&staged).unwrap(),
            serde_json::json!({"id": staged.id})
        );
        assert!(
            !fixture
                .directories
                .state_dir
                .join("tailscale/registry-v1")
                .exists()
        );
        let held = directory.join("held.state");
        if retirement == "replaced" {
            use std::os::unix::fs::PermissionsExt;
            std::fs::rename(&path, &held).unwrap();
            std::fs::write(&path, b"mock-external-state").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        tasks.close_owner(&owner);
        if retirement == "replaced" {
            wait_authorization_task(&tasks, &owner, &task.id, Status::CleanupRequired).await;
            assert_eq!(std::fs::read(&path).unwrap(), b"mock-external-state");
            assert!(root.exists());
            assert_eq!(tasks.available_permits(), 0);
            std::fs::remove_file(&path).unwrap();
            std::fs::rename(&held, &path).unwrap();
            tasks.retry_cleanup(&owner, &task.id).await.unwrap();
        } else {
            wait_authorization_task(&tasks, &owner, &task.id, Status::Cancelled).await;
        }
        assert!(!path.exists());
        assert!(!root.exists());
        assert_eq!(tasks.available_permits(), 1);
        tasks
            .shutdown(std::time::Duration::from_secs(5))
            .await
            .unwrap();
    }
}
