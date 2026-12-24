#[cfg(unix)]
use super::*;

#[cfg(unix)]
#[tokio::test]
async fn editor_tailscale_authorization_keeps_identity_only_after_daemon_exit() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let sentinel = fixture.directories.state_dir.join("mock-active-identity");
    std::fs::write(&sentinel, "mock-existing-identity").unwrap();
    let up = "printf '%s' '{\"BackendState\":\"Running\",\"AuthURL\":\"https://login.example.test/mock-secret\"}'\nwhile ! test -f \"$0.approved\"; do sleep 0.02; done";
    let (mut session, root, daemon, cli) = authorization_session(&fixture, &plane, up).await;
    let original = std::fs::read(&fixture.edited).unwrap();
    let mut observed = false;
    let editor_control = EditorControl::new(&plane);
    let cancellation = CancellationToken::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        session.authorize(&editor_control, &cancellation, |progress| {
            if progress.stage == EditorTailscaleAuthorizationStage::WaitingForUser {
                assert!(progress.auth_url.is_some());
                assert!(daemon.with_file_name("mock-daemon.started").exists());
                assert!(!cli.with_file_name("mock-cli.approved").exists());
                observed = true;
                std::fs::write(cli.with_file_name("mock-cli.approved"), "mock-approved").unwrap();
            }
            Ok(())
        }),
    )
    .await
    .expect("authorization did not finish")
    .unwrap();
    assert!(observed && session.is_authorized());
    assert!(root.exists());
    let identity = std::fs::read_dir(root.join("state/tailscale"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(
        std::fs::read_to_string(identity.join("tailscaled.state")).unwrap(),
        "mock-draft-identity"
    );
    let args = std::fs::read_to_string(cli.with_file_name("mock-cli.up")).unwrap();
    for expected in [
        "--accept-dns=false",
        "--accept-routes=false",
        "--shields-up=true",
        "--exit-node=\n",
    ] {
        assert!(args.contains(expected));
    }
    assert!(!cli.with_file_name("mock-cli.unexpected").exists());
    assert_eq!(std::fs::read(&fixture.edited).unwrap(), original);
    assert_eq!(
        std::fs::read_to_string(&sentinel).unwrap(),
        "mock-existing-identity"
    );
    let held = root.with_extension("held");
    std::fs::rename(&root, &held).unwrap();
    crate::runtime::directories::ensure_private_directory(&root).unwrap();
    let foreign = root.join("mock-foreign-state");
    std::fs::write(&foreign, "mock-preserve").unwrap();
    assert!(session.discard().await.is_err());
    assert_eq!(std::fs::read_to_string(&foreign).unwrap(), "mock-preserve");
    std::fs::remove_dir_all(&root).unwrap();
    std::fs::rename(&held, &root).unwrap();
    session.discard().await.unwrap();
    session.discard().await.unwrap();
    assert!(!root.exists() && !session.is_authorized());
}

#[cfg(unix)]
#[tokio::test]
async fn editor_tailscale_authorization_waits_for_actual_machine_approval_without_inventing_url() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let up = "printf '%s' '{\"BackendState\":\"NeedsMachineAuth\"}'";
    let (mut session, root, _, cli) = authorization_session(&fixture, &plane, up).await;
    let mut waiting = 0;
    let editor_control = EditorControl::new(&plane);
    let cancellation = CancellationToken::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        session.authorize(&editor_control, &cancellation, |progress| {
            assert!(progress.auth_url.is_none());
            if progress.stage == EditorTailscaleAuthorizationStage::WaitingForUser {
                waiting += 1;
                if waiting == 2 {
                    std::fs::write(cli.with_file_name("mock-cli.approved"), "mock-approved")
                        .unwrap();
                }
            }
            Ok(())
        }),
    )
    .await
    .expect("authorization did not finish")
    .unwrap();
    assert!(waiting >= 2 && session.is_authorized());
    assert!(root.exists());
    session.discard().await.unwrap();
    assert!(!root.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn editor_tailscale_authorization_retires_on_cancel_timeout_source_change_and_callback_failure()
 {
    for reason in ["cancel", "timeout", "source", "callback", "stop"] {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let up = "printf '%s' '{\"BackendState\":\"NeedsLogin\",\"AuthURL\":\"https://login.example.test/mock-secret\"}'\nexec sleep 30";
        let (mut session, root, _, _) = authorization_session(&fixture, &plane, up).await;
        let cancellation = CancellationToken::new();
        let mut observed = false;
        let error = session
            .authorize_until(
                &EditorControl::new(&plane),
                &cancellation,
                tokio::time::Instant::now() + std::time::Duration::from_secs(60),
                |progress| {
                    if progress.stage == EditorTailscaleAuthorizationStage::WaitingForUser {
                        // A loaded run may take seconds to get here, so the
                        // timeout case jumps the clock past the deadline
                        // instead of racing a short one.
                        if reason == "timeout" && !observed {
                            tokio::time::pause();
                            tokio::spawn(async {
                                tokio::time::advance(std::time::Duration::from_secs(60)).await;
                                tokio::time::resume();
                            });
                        }
                        observed = true;
                        match reason {
                            "cancel" => cancellation.cancel(),
                            "source" => std::fs::write(
                                &fixture.edited,
                                "# mock external change\n[Rule]\nFINAL,DIRECT\n",
                            )
                            .unwrap(),
                            "callback" => return Err(anyhow::anyhow!("mock-secret")),
                            "stop" => plane.stop_token.cancel(),
                            _ => {}
                        }
                    }
                    Ok(())
                },
            )
            .await
            .unwrap_err();
        assert!(observed);
        assert!(!format!("{error:#}").contains("mock-secret"));
        assert!(
            !session.is_authorized() && !root.exists(),
            "{reason}: {error:#}"
        );
        session.discard().await.unwrap();
        if reason == "source" {
            assert!(
                std::fs::read_to_string(&fixture.edited)
                    .unwrap()
                    .starts_with("# mock external change")
            );
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn editor_tailscale_authorization_dropped_root_retains_cleanup_owner() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let up = "printf '%s' '{\"BackendState\":\"NeedsLogin\",\"AuthURL\":\"https://login.example.test/mock-secret\"}'\nexec sleep 30";
    let (mut session, root, _, _) = authorization_session(&fixture, &plane, up).await;
    let (sent, received) = tokio::sync::oneshot::channel();
    let mut sent = Some(sent);
    let cancellation = CancellationToken::new();
    {
        let editor_control = EditorControl::new(&plane);
        let operation = session.authorize(&editor_control, &cancellation, |progress| {
            if progress.auth_url.is_some() {
                sent.take().unwrap().send(()).unwrap();
            }
            Ok(())
        });
        tokio::pin!(operation);
        tokio::select! {
            result = &mut operation => panic!("unexpected authorization result: {result:?}"),
            result = received => result.unwrap(),
        }
    }
    assert!(root.exists() && !session.is_authorized());
    session.discard().await.unwrap();
    assert!(!root.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn editor_authorization_tasks_bind_owners_and_retain_admission_until_cleanup() {
    use EditorTailscaleAuthorizationTaskStatus as Status;
    let fixture = Fixture::new();
    let second = Fixture::new();
    let third = Fixture::new();
    let plane = fixture.plane().await;
    let tasks = authorization_tasks::EditorTailscaleAuthorizationTasks::new(
        2,
        3,
        std::time::Duration::from_secs(10),
    );
    let up = "printf '%s' '{\"BackendState\":\"NeedsLogin\",\"AuthURL\":\"https://login.example.test/mock-secret\"}'\nexec sleep 30";
    let owner = tasks.create_owner().unwrap();
    let wrong = tasks.create_owner().unwrap();
    let third_owner = tasks.create_owner().unwrap();
    let first = tasks
        .start(
            EditorControl::new(&plane),
            authorization_request(&fixture, &plane, &owner, up).await,
        )
        .unwrap();
    let view = wait_authorization_task(&tasks, &owner, &first.id, Status::WaitingForUser).await;
    assert!(view.auth_url.is_some());
    assert!(
        !serde_json::to_string(&view.task)
            .unwrap()
            .contains("mock-secret")
    );
    assert!(tasks.get(&wrong, &first.id).is_none() && tasks.cancel(&wrong, &first.id).is_none());
    // Build a second request without overwriting files used by a running daemon.
    let mut duplicate = authorization_request(&second, &plane, &wrong, up).await;
    duplicate.path = fixture.edited.clone();
    duplicate.source_path = fixture.edited.clone();
    assert!(tasks.start(EditorControl::new(&plane), duplicate).is_err());
    let second_task = tasks
        .start(
            EditorControl::new(&plane),
            authorization_request(&second, &plane, &wrong, up).await,
        )
        .unwrap();
    wait_authorization_task(&tasks, &wrong, &second_task.id, Status::WaitingForUser).await;
    assert!(
        tasks
            .start(
                EditorControl::new(&plane),
                authorization_request(&third, &plane, &third_owner, up).await
            )
            .is_err()
    );
    let root = tasks.storage_root(&first.id);
    tasks.abort_worker(&first.id);
    let view = wait_authorization_task(&tasks, &owner, &first.id, Status::CleanupRequired).await;
    assert!(view.auth_url.is_none() && root.exists());
    assert!(tasks.retry_cleanup(&wrong, &first.id).await.is_err());
    let view = tasks.retry_cleanup(&owner, &first.id).await.unwrap();
    assert_eq!(view.status, Status::Failed);
    assert!(!root.exists());
    tasks.cancel(&wrong, &second_task.id).unwrap();
    assert!(
        tasks
            .get(&wrong, &second_task.id)
            .unwrap()
            .auth_url
            .is_none()
    );
    wait_authorization_task(&tasks, &wrong, &second_task.id, Status::Cancelled).await;
    tasks
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn editor_authorization_tasks_release_idle_identity_lock_and_retain_cleanup_ownership() {
    use EditorTailscaleAuthorizationTaskStatus as Status;
    // Expiry advances the clock past this lifetime once the session is
    // borrowed, so it only needs to outlast authorization in a loaded run.
    let lifetime = std::time::Duration::from_secs(60);
    for retirement in ["cancel", "expire", "abort"] {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let tasks = authorization_tasks::EditorTailscaleAuthorizationTasks::new(1, 2, lifetime);
        let owner = tasks.create_owner().unwrap();
        let task = tasks
            .start(
                EditorControl::new(&plane),
                authorization_request(&fixture, &plane, &owner, "touch \"$0.approved\"").await,
            )
            .unwrap();
        wait_authorization_task(&tasks, &owner, &task.id, Status::Authorized).await;
        let session = tasks.session_owner(&owner, &task.id);
        let locked = tokio::time::timeout(std::time::Duration::from_secs(1), session.lock())
            .await
            .expect("authorized identity must be accessible between checks");
        assert!(locked.is_authorized());
        let root = tasks.storage_root(&task.id);
        match retirement {
            "cancel" => {
                tasks.cancel(&owner, &task.id).unwrap();
            }
            "abort" => tasks.abort_worker(&task.id),
            _ => {
                tokio::time::pause();
                tokio::time::advance(lifetime).await;
                tokio::time::resume();
            }
        }
        let pending = if retirement == "abort" {
            Status::CleanupRequired
        } else {
            Status::Retiring
        };
        wait_authorization_task(&tasks, &owner, &task.id, pending).await;
        assert!(
            root.exists(),
            "identity cannot be deleted while the session is borrowed"
        );
        assert!(tasks.get(&owner, &task.id).unwrap().auth_url.is_none());
        assert_eq!(tasks.available_permits(), 0);
        drop(locked);
        if retirement == "abort" {
            tasks.retry_cleanup(&owner, &task.id).await.unwrap();
        } else {
            wait_authorization_task(
                &tasks,
                &owner,
                &task.id,
                if retirement == "expire" {
                    Status::Expired
                } else {
                    Status::Cancelled
                },
            )
            .await;
        }
        assert!(!root.exists());
        tasks
            .shutdown(std::time::Duration::from_secs(5))
            .await
            .unwrap();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn editor_authorization_tasks_expire_unpublished_identity_and_bound_terminal_records() {
    use EditorTailscaleAuthorizationTaskStatus as Status;
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let lifetime = std::time::Duration::from_secs(60);
    let tasks = authorization_tasks::EditorTailscaleAuthorizationTasks::new(1, 2, lifetime);
    let up = "touch \"$0.approved\"";
    let owner = tasks.create_owner().unwrap();
    let mut oldest = None;
    for _ in 0..3 {
        let task = tasks
            .start(
                EditorControl::new(&plane),
                authorization_request(&fixture, &plane, &owner, up).await,
            )
            .unwrap();
        wait_authorization_task(&tasks, &owner, &task.id, Status::Authorized).await;
        assert!(tasks.get(&owner, &task.id).unwrap().auth_url.is_none());
        let root = tasks.storage_root(&task.id);
        assert!(root.exists());
        tokio::time::pause();
        tokio::time::advance(lifetime).await;
        tokio::time::resume();
        wait_authorization_task(&tasks, &owner, &task.id, Status::Expired).await;
        assert!(!root.exists());
        oldest.get_or_insert(task.id);
    }
    assert!(tasks.get(&owner, oldest.as_ref().unwrap()).is_none());
    tasks
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn editor_authorization_tasks_reject_readonly_or_unrelated_sources_before_login() {
    use EditorTailscaleAuthorizationTaskStatus as Status;
    for kind in ["managed", "unrelated", "tunnel-managed", "stale"] {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let tasks = authorization_tasks::EditorTailscaleAuthorizationTasks::default();
        let owner = tasks.create_owner().unwrap();
        let mut request = authorization_request(&fixture, &plane, &owner, "exit 0").await;
        match kind {
            "managed" => {
                let text = std::fs::read_to_string(&fixture.edited).unwrap();
                std::fs::write(
                    &fixture.edited,
                    format!("#!MANAGED-CONFIG https://config.example.test/profile\n{text}"),
                )
                .unwrap();
            }
            "unrelated" => {
                request.source_path = fixture.root.join("Unrelated.conf");
                std::fs::write(&request.source_path, "[Proxy]\nOther=direct\n").unwrap();
            }
            "tunnel-managed" => {
                std::fs::write(&fixture.edited, "[Proxy]\nDraft=tailscale,section-name=mock-tailnet\n[Tailscale mock-tailnet]\n#!include Tunnel.dconf\n[Rule]\nFINAL,DIRECT\n").unwrap();
                std::fs::write(fixture.root.join("Tunnel.dconf"), "#!MANAGED-CONFIG https://config.example.test/profile\n[Tailscale mock-tailnet]\ninteractive-login=true\ncontrol-url=https://control.example.test\n").unwrap();
            }
            "stale" => request.expected_binding = Some("mock-stale".into()),
            _ => unreachable!(),
        }
        let task = tasks.start(EditorControl::new(&plane), request).unwrap();
        let view = wait_authorization_task(&tasks, &owner, &task.id, Status::Failed).await;
        assert!(view.auth_url.is_none());
        assert!(!fixture.root.join("mock-daemon.started").exists());
        assert!(!tasks.storage_root(&task.id).exists());
        tasks
            .shutdown(std::time::Duration::from_secs(5))
            .await
            .unwrap();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn editor_authorization_tasks_close_owners_and_reject_late_requests() {
    use EditorTailscaleAuthorizationTaskStatus as Status;
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let tasks = authorization_tasks::EditorTailscaleAuthorizationTasks::default();
    let owners: Vec<_> = (0..32).map(|_| tasks.create_owner().unwrap()).collect();
    assert!(tasks.create_owner().is_err());
    let owner = &owners[0];
    let request = authorization_request(&fixture, &plane, owner,
        "printf '%s' '{\"BackendState\":\"NeedsLogin\",\"AuthURL\":\"https://login.example.test/mock-secret\"}'\nexec sleep 30").await;
    let task = tasks.start(EditorControl::new(&plane), request).unwrap();
    wait_authorization_task(&tasks, owner, &task.id, Status::WaitingForUser).await;
    tasks.close_owner(owner);
    assert!(tasks.get(owner, &task.id).unwrap().auth_url.is_none());
    assert!(tasks.create_owner().is_ok());
    wait_authorization_task(&tasks, owner, &task.id, Status::Cancelled).await;
    let late = authorization_request(&fixture, &plane, owner, "exit 0").await;
    assert!(tasks.start(EditorControl::new(&plane), late).is_err());
    assert!(!fixture.root.join("mock-daemon.started").exists());
    tasks
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn editor_authorization_tasks_invalidate_unpublished_identity_on_source_change() {
    use EditorTailscaleAuthorizationTaskStatus as Status;
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let tasks = authorization_tasks::EditorTailscaleAuthorizationTasks::default();
    let owner = tasks.create_owner().unwrap();
    let request = authorization_request(&fixture, &plane, &owner, "touch \"$0.approved\"").await;
    let task = tasks.start(EditorControl::new(&plane), request).unwrap();
    wait_authorization_task(&tasks, &owner, &task.id, Status::Authorized).await;
    let root = tasks.storage_root(&task.id);
    let text = std::fs::read_to_string(&fixture.edited).unwrap();
    std::fs::write(&fixture.edited, format!("{text}\n# external change\n")).unwrap();
    let view = wait_authorization_task(&tasks, &owner, &task.id, Status::Failed).await;
    assert!(view.auth_url.is_none() && !root.exists());
    tasks
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn editor_authorization_tasks_invalidate_unpublished_identity_on_state_replacement() {
    use EditorTailscaleAuthorizationTaskStatus as Status;
    for replace in [false, true] {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let tasks = authorization_tasks::EditorTailscaleAuthorizationTasks::default();
        let owner = tasks.create_owner().unwrap();
        let request =
            authorization_request(&fixture, &plane, &owner, "touch \"$0.approved\"").await;
        let task = tasks.start(EditorControl::new(&plane), request).unwrap();
        wait_authorization_task(&tasks, &owner, &task.id, Status::Authorized).await;
        let root = tasks.storage_root(&task.id);
        let directory = std::fs::read_dir(root.join("state/tailscale"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let state = directory.join("tailscaled.state");
        if replace {
            let held = directory.join("held.state");
            std::fs::rename(&state, &held).unwrap();
            std::fs::copy(&held, &state).unwrap();
        } else {
            std::fs::write(&state, "mock-modified-identity").unwrap();
        }
        let view = wait_authorization_task(&tasks, &owner, &task.id, Status::Failed).await;
        assert!(view.auth_url.is_none() && !root.exists());
        tasks
            .shutdown(std::time::Duration::from_secs(5))
            .await
            .unwrap();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn editor_tailscale_authorization_rejects_success_without_private_state_and_cleans() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let (mut session, root, _, _) = authorization_session(
        &fixture,
        &plane,
        "touch \"$0.approved\"\nfind \"$(dirname \"$0\")/drafts\" -name tailscaled.state -delete",
    )
    .await;
    let result = session
        .authorize(
            &EditorControl::new(&plane),
            &CancellationToken::new(),
            |_| Ok(()),
        )
        .await;
    assert!(result.is_err() && !session.is_authorized());
    assert!(!root.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn editor_authorization_tasks_shutdown_cancels_active_and_authorized_owners() {
    use EditorTailscaleAuthorizationTaskStatus as Status;
    let fixture = Fixture::new();
    let second = Fixture::new();
    let plane = fixture.plane().await;
    let owner = EditorControl::new(&plane)
        .create_editor_tailscale_authorization_owner()
        .unwrap();
    let other = EditorControl::new(&plane)
        .create_editor_tailscale_authorization_owner()
        .unwrap();
    let pending = EditorControl::new(&plane).start_editor_tailscale_authorization(authorization_request(&fixture, &plane, &owner,
        "printf '%s' '{\"BackendState\":\"NeedsLogin\",\"AuthURL\":\"https://login.example.test/mock-secret\"}'\nexec sleep 30").await).unwrap();
    let approved = EditorControl::new(&plane)
        .start_editor_tailscale_authorization(
            authorization_request(&second, &plane, &other, "touch \"$0.approved\"").await,
        )
        .unwrap();
    wait_authorization_task(
        &plane
            .extensions()
            .get_or_init::<authorization_tasks::EditorTailscaleAuthorizationTasks>(),
        &owner,
        &pending.id,
        Status::WaitingForUser,
    )
    .await;
    wait_authorization_task(
        &plane
            .extensions()
            .get_or_init::<authorization_tasks::EditorTailscaleAuthorizationTasks>(),
        &other,
        &approved.id,
        Status::Authorized,
    )
    .await;
    let first_root = plane
        .extensions()
        .get_or_init::<authorization_tasks::EditorTailscaleAuthorizationTasks>()
        .storage_root(&pending.id);
    let second_root = plane
        .extensions()
        .get_or_init::<authorization_tasks::EditorTailscaleAuthorizationTasks>()
        .storage_root(&approved.id);
    plane
        .extensions()
        .shutdown_all(std::time::Duration::from_secs(5))
        .await
        .unwrap();
    assert!(!first_root.exists() && !second_root.exists());
    for (owner, id) in [(&owner, &pending.id), (&other, &approved.id)] {
        let view = EditorControl::new(&plane)
            .editor_tailscale_authorization(owner, id)
            .unwrap();
        assert_eq!(view.task.status, Status::Cancelled);
        assert!(view.auth_url.is_none());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn editor_build_graph_failure_and_dropped_validation_close_admission() {
    for dropped in [false, true] {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let mut storage = draft_storage(&fixture);
        let lease = storage.lease().unwrap();
        let root = lease
            .directories()
            .state_dir
            .parent()
            .unwrap()
            .to_path_buf();
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        let draft = EditorControl::new(&plane)
            .build_editor_draft_configuration(
                inputs,
                &crate::profile::parse_proxy_definition("direct").unwrap(),
                lease,
            )
            .await
            .unwrap();
        let dns = Arc::clone(&draft.snapshot.dns);
        let graph = Arc::downgrade(&draft.snapshot);
        let guard = EditorDraftBuildGraph(Some(Arc::clone(&draft.snapshot)));
        drop(draft);
        let mut workers = tokio::task::JoinSet::new();
        dns.scope_proxy_editor_connectors(async {
            crate::runtime::dns::spawn_connector_task_in(
                &mut workers,
                std::future::pending::<()>(),
            );
        })
        .await
        .unwrap();
        let validation = async move {
            let _guard = guard;
            if dropped {
                std::future::pending::<()>().await;
            }
            Err::<(), anyhow::Error>(anyhow::anyhow!("Editor source validation failed"))
        };
        if dropped {
            tokio::pin!(validation);
            assert!(futures_util::poll!(&mut validation).is_pending());
        } else {
            assert!(validation.await.is_err());
        }
        assert!(graph.upgrade().is_none());
        assert!(dns.scope_proxy_editor_connectors(async {}).await.is_err());
        assert!(root.is_dir());
        assert!(
            workers
                .join_next()
                .await
                .unwrap()
                .unwrap_err()
                .is_cancelled()
        );
        dns.retire_proxy_editor_context(std::time::Duration::from_secs(2))
            .await
            .unwrap();
        drop(dns);
        storage.cleanup().unwrap();
        assert!(!root.exists());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn editor_keystore_dependency_task_authenticates_with_unsaved_client_certificate() {
    use base64::Engine as _;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::AsyncWriteExt;
    let fixture = Fixture::new();
    let client = rcgen::generate_simple_self_signed(vec!["client.example.test".into()]).unwrap();
    let client_der = client.cert.der().clone();
    let chain = p12_keystore::PrivateKeyChain::new(
        "mock-client",
        p12_keystore::PrivateKey::from_der(&client.signing_key.serialize_der()).unwrap(),
        [p12_keystore::Certificate::from_der(client.cert.der()).unwrap()],
    );
    let mut store = p12_keystore::KeyStore::new();
    store.add_entry(
        "mock-client",
        p12_keystore::KeyStoreEntry::PrivateKeyChain(chain),
    );
    let encoded = base64::engine::general_purpose::STANDARD
        .encode(store.writer("mock-pass").write().unwrap());
    let saved = crate::runtime::policy::test_client_pkcs12("mock-pass");
    let key_path = fixture.root.join("Keys.conf");
    let key_source =
        format!("[Keystore]\r\nClient Identity = type=p12,base64={saved},password=mock-pass\r\n");
    let source = "[Proxy]\nDraft = direct\n[Keystore]\n#!include Keys.conf\n[Rule]\nFINAL,DIRECT\n";
    std::fs::write(&fixture.edited, source).unwrap();
    std::fs::write(&key_path, &key_source).unwrap();
    let mut trust = rustls::RootCertStore::empty();
    trust.add(client_der.clone()).unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(trust))
        .build()
        .unwrap();
    let server_cert =
        rcgen::generate_simple_self_signed(vec!["proxy.example.test".into()]).unwrap();
    let config = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![server_cert.cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                server_cert.signing_key.serialize_der(),
            )),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        assert!(
            acceptor.accept(stream).await.is_err(),
            "saved certificate must not authenticate"
        );
        let (stream, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(stream).await.unwrap();
        assert_eq!(tls.get_ref().1.peer_certificates().unwrap(), &[client_der]);
        for _ in 0..2 {
            assert!(session_request_text(&mut tls).await.starts_with("HEAD "));
            tls.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
            )
            .await
            .unwrap();
        }
    });
    let plane = fixture.plane().await;
    let definition = format!(
        "https,127.0.0.1,{port},skip-cert-verify=true,client-cert=Client Identity,test-url=http://probe.example.test/"
    );
    let baseline = EditorControl::new(&plane)
        .start_editor_protocol_test_in_temporary_storage(task_request(&fixture, &definition))
        .unwrap();
    let baseline = wait_editor_task(
        &plane
            .extensions()
            .get_or_init::<tasks::EditorDraftTestTasks>(),
        &baseline.id,
        EditorDraftTestTaskStatus::Succeeded,
    )
    .await;
    assert!(!baseline.result.unwrap().ok);
    let mut request = task_request(&fixture, &definition);
    let inputs = EditorControl::new(&plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    request.expected_binding = Some(inputs.source_binding().into());
    request.keystore_draft = Some(crate::section::preview::EditorKeystoreDraft {
        steps: Vec::new(),
        expected_binding: inputs.source_binding().into(),
        sources: vec![crate::section::preview::EditorKeystoreDraftSource {
            path: key_path.clone(),
            original: key_source.clone(),
            mutations: vec![crate::profile::KeystoreProfileMutation::Update {
                line: 2,
                expected_raw_line: key_source.split_inclusive('\n').nth(1).unwrap().into(),
                definition: crate::profile::parse_keystore_definition(&format!(
                    "type=p12,base64={encoded},password=mock-pass"
                ))
                .unwrap(),
            }],
        }],
    });
    let tested = EditorControl::new(&plane)
        .start_editor_protocol_test_in_temporary_storage(request)
        .unwrap();
    let tested = wait_editor_task(
        &plane
            .extensions()
            .get_or_init::<tasks::EditorDraftTestTasks>(),
        &tested.id,
        EditorDraftTestTaskStatus::Succeeded,
    )
    .await;
    assert!(tested.result.unwrap().ok);
    tokio::time::timeout(std::time::Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), source);
    assert_eq!(std::fs::read_to_string(&key_path).unwrap(), key_source);
    assert_eq!(plane.state.load().revision, 7);
    let temporary = plane
        .extensions()
        .get_or_init::<tasks::EditorDraftTestTasks>()
        .temporary_storage_root()
        .unwrap();
    plane
        .extensions()
        .shutdown_all(std::time::Duration::from_secs(5))
        .await
        .unwrap();
    assert!(!temporary.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn editor_named_tunnel_dependencies_compile_unsaved_fields_without_source_writes() {
    for (protocol, section, fields) in [
        (
            "wireguard",
            "WireGuard",
            "private-key=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nself-ip=192.0.2.2\npeer=(public-key=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=,allowed-ips=192.0.2.0/24,endpoint=203.0.113.2:51820)\n",
        ),
        ("tailscale", "Tailscale", "auth-key=mock-secret\n"),
    ] {
        let fixture = Fixture::new();
        let definition = format!("{protocol},section-name=mock-tunnel");
        let original = format!(
            "[Proxy]\nDraft = {definition}\nShared = {definition}\n[Keystore]\nMockKey = type=openssh-private-key,base64=bW9jaw==\n[{section} mock-tunnel]\n#!include Tunnel.conf\n[Rule]\nFINAL,DIRECT\n"
        );
        std::fs::write(&fixture.edited, &original).unwrap();
        let tunnel_path = fixture.root.join("Tunnel.conf");
        let tunnel_source = format!("[{section} mock-tunnel]\n{fields}mtu=1280 # preserved\n");
        std::fs::write(&tunnel_path, &tunnel_source).unwrap();
        let plane = fixture.plane().await;
        let request = named_tunnel_request(
            &fixture,
            &definition,
            vec![crate::profile::ProfileValueChange {
                key: "mtu".into(),
                expected_value: "1280".into(),
                value: Some("1400".into()),
            }],
        )
        .await;
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&request.path, request.expected_binding.as_deref(), 7)
            .await
            .unwrap();
        let base = crate::runtime::policy::PolicyTable::from_profile(inputs.profile()).unwrap();
        let base_fingerprint = base
            .find_leaf("Draft")
            .unwrap()
            .outbound
            .history_fingerprint()
            .unwrap();
        let storage = draft_storage(&fixture);
        let keystore = crate::section::preview::EditorKeystoreDraft {
            steps: Vec::new(),
            expected_binding: inputs.source_binding().into(),
            sources: vec![crate::section::preview::EditorKeystoreDraftSource {
                path: fixture.edited.clone(),
                original: original.clone(),
                mutations: vec![crate::profile::KeystoreProfileMutation::Update {
                    line: 5,
                    expected_raw_line: "MockKey = type=openssh-private-key,base64=bW9jaw==\n"
                        .into(),
                    definition: crate::profile::parse_keystore_definition(
                        "type=openssh-private-key,base64=bW9jay1uZXc=",
                    )
                    .unwrap(),
                }],
            }],
        };
        let root = storage
            .lease()
            .unwrap()
            .directories()
            .state_dir
            .parent()
            .unwrap()
            .to_path_buf();
        let draft = EditorControl::new(&plane)
            .build_editor_draft_configuration_with_dependency_drafts(
                inputs,
                &request.definition,
                storage.lease().unwrap(),
                EditorDraftDependencies {
                    named_tunnel: request.named_tunnel_draft,
                    keystore: Some(keystore),
                },
            )
            .await
            .unwrap();
        assert_ne!(
            draft
                .snapshot
                .engine
                .table()
                .find_leaf(draft.target_policy())
                .unwrap()
                .outbound
                .history_fingerprint()
                .unwrap(),
            base_fingerprint
        );
        assert!(
            draft
                .snapshot
                .profile
                .sections_named("Keystore")
                .flat_map(|section| &section.entries)
                .any(
                    |entry| matches!(entry, crate::profile::Entry::Named {name, body, ..}
                    if name == "MockKey" && body.contains("bW9jay1uZXc="))
                )
        );
        assert_eq!(
            base.find_leaf("Shared")
                .unwrap()
                .outbound
                .history_fingerprint()
                .unwrap(),
            base_fingerprint
        );
        assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), original);
        assert_eq!(
            std::fs::read_to_string(&tunnel_path).unwrap(),
            tunnel_source
        );
        assert_eq!(plane.state.load().revision, 7);
        let mut session = draft.into_test_session(storage).unwrap();
        session
            .retire(std::time::Duration::from_secs(3))
            .await
            .unwrap();
        assert!(!root.exists());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn editor_named_tunnel_dependencies_reject_stale_mismatched_or_foreign_drafts() {
    for mode in 0..4 {
        let fixture = Fixture::new();
        let original = "[Proxy]\nDraft = tailscale,section-name=mock-tunnel\n[Tailscale mock-tunnel]\nauth-key=mock-secret\nmtu=1280\n[Rule]\nFINAL,DIRECT\n";
        std::fs::write(&fixture.edited, original).unwrap();
        let plane = fixture.plane().await;
        let mut request = named_tunnel_request(
            &fixture,
            "tailscale,section-name=mock-tunnel",
            vec![crate::profile::ProfileValueChange {
                key: "mtu".into(),
                expected_value: "1280".into(),
                value: Some("1400".into()),
            }],
        )
        .await;
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&request.path, request.expected_binding.as_deref(), 7)
            .await
            .unwrap();
        match mode {
            0 => {
                request
                    .named_tunnel_draft
                    .as_mut()
                    .unwrap()
                    .draft
                    .expected_binding = "mock-stale".into()
            }
            1 => request.definition = crate::profile::parse_proxy_definition("direct").unwrap(),
            2 => {
                request
                    .named_tunnel_draft
                    .as_mut()
                    .unwrap()
                    .draft
                    .profile_path = fixture.active.clone()
            }
            _ => std::fs::write(&fixture.edited, original.replace("1280", "1300")).unwrap(),
        }
        let before = std::fs::read(&fixture.edited).unwrap();
        let mut storage = draft_storage(&fixture);
        let error = EditorControl::new(&plane)
            .build_editor_draft_configuration_with_dependencies(
                inputs,
                &request.definition,
                storage.lease().unwrap(),
                request.named_tunnel_draft,
            )
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(!error.contains("mock-secret"));
        assert_eq!(std::fs::read(&fixture.edited).unwrap(), before);
        storage.cleanup().unwrap();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn editor_keystore_dependency_limits_precede_storage_creation() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    for oversized in [false, true] {
        let mut request = task_request(&fixture, "direct");
        request.keystore_draft = Some(crate::section::preview::EditorKeystoreDraft {
            steps: Vec::new(),
            expected_binding: "mock-binding".into(),
            sources: vec![crate::section::preview::EditorKeystoreDraftSource {
                path: fixture.edited.clone(),
                original: if oversized {
                    "x".repeat(4 * 1024 * 1024)
                } else {
                    "[Keystore]\n".into()
                },
                mutations: (0..if oversized { 1 } else { 257 })
                    .map(|_| crate::profile::KeystoreProfileMutation::Delete {
                        line: 2,
                        expected_raw_line: "MockKey = mock-secret\n".into(),
                    })
                    .collect(),
            }],
        });
        assert!(
            EditorControl::new(&plane)
                .start_editor_protocol_test_in_temporary_storage(request)
                .is_err()
        );
        assert!(
            plane
                .extensions()
                .get_or_init::<tasks::EditorDraftTestTasks>()
                .temporary_storage_root()
                .is_none()
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn editor_named_tunnel_dependency_size_limit_precedes_storage_creation() {
    let fixture = Fixture::new();
    let original = "[Proxy]\nDraft = tailscale,section-name=mock-tunnel\n[Tailscale mock-tunnel]\nauth-key=mock-secret\n[Rule]\nFINAL,DIRECT\n";
    std::fs::write(&fixture.edited, original).unwrap();
    let plane = fixture.plane().await;
    let request = named_tunnel_request(
        &fixture,
        "tailscale,section-name=mock-tunnel",
        vec![crate::profile::ProfileValueChange {
            key: "auth-key".into(),
            expected_value: "mock-secret".into(),
            value: Some("x".repeat(4 * 1024 * 1024)),
        }],
    )
    .await;
    let error = EditorControl::new(&plane)
        .start_editor_protocol_test_in_temporary_storage(request)
        .unwrap_err();
    assert!(error.to_string().contains("4 MiB"));
    assert!(
        plane
            .extensions()
            .get_or_init::<tasks::EditorDraftTestTasks>()
            .temporary_storage_root()
            .is_none()
    );
    assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), original);
}

#[cfg(unix)]
#[tokio::test]
async fn editor_named_tunnel_dependency_task_probes_only_the_unsaved_wireguard_peer() {
    let fixture = Fixture::new();
    let saved = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let edited = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = |address| {
        format!(
            "(public-key=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=,allowed-ips=192.0.2.0/24,endpoint={address})"
        )
    };
    let saved_peer = peer(saved.local_addr().unwrap());
    let original = format!(
        "[Proxy]\nDraft = wireguard,section-name=mock-tunnel\n[WireGuard mock-tunnel]\nprivate-key=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nself-ip=192.0.2.2\npeer={saved_peer}\n[Rule]\nFINAL,DIRECT\n"
    );
    std::fs::write(&fixture.edited, &original).unwrap();
    let plane = fixture.plane().await;
    let request = named_tunnel_request(
        &fixture,
        "wireguard,section-name=mock-tunnel",
        vec![crate::profile::ProfileValueChange {
            key: "peer".into(),
            expected_value: saved_peer,
            value: Some(peer(edited.local_addr().unwrap())),
        }],
    )
    .await;
    let task = EditorControl::new(&plane)
        .start_editor_protocol_test_in_temporary_storage(request)
        .unwrap();
    let mut packet = [0; 2048];
    let mut saved_packet = [0; 2048];
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::select! {
            received = edited.recv_from(&mut packet) => {
                assert!(received.unwrap().0 >= 148);
                assert_eq!(&packet[..4], &[1, 0, 0, 0]);
            },
            received = saved.recv_from(&mut saved_packet) => panic!("saved peer received a probe: {received:?}"),
        }
    }).await.unwrap();
    EditorControl::new(&plane)
        .cancel_editor_protocol_test(&task.id)
        .unwrap();
    let cancelled = wait_editor_task(
        &plane
            .extensions()
            .get_or_init::<tasks::EditorDraftTestTasks>(),
        &task.id,
        EditorDraftTestTaskStatus::Cancelled,
    )
    .await;
    assert!(!serde_json::to_string(&cancelled).unwrap().contains("AQEBA"));
    assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), original);
    plane
        .extensions()
        .shutdown_all(std::time::Duration::from_secs(3))
        .await
        .unwrap();
    assert!(
        plane
            .extensions()
            .get_or_init::<tasks::EditorDraftTestTasks>()
            .temporary_storage_root()
            .is_none()
    );
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn editor_named_tunnel_dependency_task_returns_unsaved_wireguard_handshake_rtt() {
    use base64::Engine;
    use boringtun::noise::{Tunn, TunnResult};
    use boringtun::x25519;

    // The probe stamps the handshake on the runtime clock; holding it makes
    // the peer's reply delay the only time that passes.
    let _clock = spike_transport::test_clock::hold_paused_clock();

    let fixture = Fixture::new();
    let saved = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let edited = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let http = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_private = x25519::StaticSecret::from([3_u8; 32]);
    let client_public = x25519::PublicKey::from(&client_private);
    let server_private = x25519::StaticSecret::from([2_u8; 32]);
    let server_public = x25519::PublicKey::from(&server_private);
    let encoded_client =
        base64::engine::general_purpose::STANDARD.encode(client_private.to_bytes());
    let encoded_server = base64::engine::general_purpose::STANDARD.encode(server_public.as_bytes());
    let saved_key = base64::engine::general_purpose::STANDARD.encode([1_u8; 32]);
    let peer = |address| {
        format!("(public-key={encoded_server},allowed-ips=192.0.2.0/24,endpoint={address})")
    };
    let saved_peer = peer(saved.local_addr().unwrap());
    let tunnel_path = fixture.root.join("Tunnel.conf");
    let tunnel_source = format!(
        "[WireGuard mock-tunnel]\nprivate-key={saved_key}\nself-ip=192.0.2.2\npeer={saved_peer}\n"
    );
    let original = format!(
        "[General]\nproxy-test-url=http://{}/check\n[Proxy]\nDraft = wireguard,section-name=mock-tunnel\n[WireGuard mock-tunnel]\n#!include Tunnel.conf\n[Rule]\nFINAL,DIRECT\n",
        http.local_addr().unwrap()
    );
    std::fs::write(&fixture.edited, &original).unwrap();
    std::fs::write(&tunnel_path, &tunnel_source).unwrap();
    let plane = fixture.plane().await;
    let active = plane.state.load_full();
    let active_groups = active.engine.group_runtime_state().await;
    let request = named_tunnel_request(
        &fixture,
        "wireguard,section-name=mock-tunnel",
        vec![
            crate::profile::ProfileValueChange {
                key: "private-key".into(),
                expected_value: saved_key.clone(),
                value: Some(encoded_client.clone()),
            },
            crate::profile::ProfileValueChange {
                key: "peer".into(),
                expected_value: saved_peer,
                value: Some(peer(edited.local_addr().unwrap())),
            },
        ],
    )
    .await;
    let task = EditorControl::new(&plane)
        .start_editor_protocol_test_in_temporary_storage(request)
        .unwrap();
    let root = plane
        .extensions()
        .get_or_init::<tasks::EditorDraftTestTasks>()
        .temporary_storage_root()
        .unwrap();
    let respond = async {
        let mut tunnel = Tunn::new(server_private, client_public, None, None, 77, None);
        let mut received = [0; 2048];
        let (length, address) = edited.recv_from(&mut received).await.unwrap();
        assert_eq!(&received[..4], &[1, 0, 0, 0]);
        let mut output = [0; 2048];
        let TunnResult::WriteToNetwork(response) =
            tunnel.decapsulate(Some(address.ip()), &received[..length], &mut output)
        else {
            panic!("draft WireGuard key did not produce a handshake response");
        };
        tokio::time::advance(std::time::Duration::from_millis(50)).await;
        edited.send_to(response, address).await.unwrap();
    };
    let mut saved_packet = [0; 2048];
    let registry = plane
        .extensions()
        .get_or_init::<tasks::EditorDraftTestTasks>();
    let (completed, ()) = tokio::select! {
        completed = async {
            tokio::join!(
                wait_editor_task(&registry, &task.id, EditorDraftTestTaskStatus::Succeeded),
                respond,
            )
        } => completed,
        received = saved.recv_from(&mut saved_packet) => panic!("saved peer received a probe: {received:?}"),
        accepted = http.accept() => panic!("WireGuard probe used HTTP: {accepted:?}"),
    };
    let summary = serde_json::to_string(&completed).unwrap();
    for secret in [&saved_key, &encoded_client, &encoded_server] {
        assert!(!summary.contains(secret));
    }
    let result = completed.result.unwrap();
    assert!(result.ok, "{result:?}");
    assert!(result.latency_ms.unwrap() >= 50);
    assert!(result.error.is_none() && result.udp.is_none());
    assert_eq!(std::fs::read_dir(root.join("runtime")).unwrap().count(), 0);
    assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), original);
    assert_eq!(
        std::fs::read_to_string(&tunnel_path).unwrap(),
        tunnel_source
    );
    assert!(Arc::ptr_eq(&plane.state.load_full(), &active));
    assert_eq!(active.engine.group_runtime_state().await, active_groups);
    plane
        .extensions()
        .shutdown_all(std::time::Duration::from_secs(3))
        .await
        .unwrap();
    assert!(
        plane
            .extensions()
            .get_or_init::<tasks::EditorDraftTestTasks>()
            .temporary_storage_root()
            .is_none()
    );
    assert!(!root.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn editor_tasks_manage_one_temporary_namespace_and_clean_it_on_shutdown() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    assert!(
        plane
            .extensions()
            .get_or_init::<tasks::EditorDraftTestTasks>()
            .temporary_storage_root()
            .is_none()
    );
    let first = EditorControl::new(&plane)
        .start_editor_protocol_test_in_temporary_storage(task_request(&fixture, "reject"))
        .unwrap();
    let root = plane
        .extensions()
        .get_or_init::<tasks::EditorDraftTestTasks>()
        .temporary_storage_root()
        .unwrap();
    wait_editor_task(
        &plane
            .extensions()
            .get_or_init::<tasks::EditorDraftTestTasks>(),
        &first.id,
        EditorDraftTestTaskStatus::Succeeded,
    )
    .await;
    assert!(root.is_dir());
    assert_eq!(std::fs::read_dir(root.join("runtime")).unwrap().count(), 0);
    let second = EditorControl::new(&plane)
        .start_editor_protocol_test_in_temporary_storage(task_request(&fixture, "reject"))
        .unwrap();
    assert_eq!(
        plane
            .extensions()
            .get_or_init::<tasks::EditorDraftTestTasks>()
            .temporary_storage_root()
            .unwrap(),
        root
    );
    EditorControl::new(&plane)
        .cancel_editor_protocol_test(&second.id)
        .unwrap();
    wait_editor_task(
        &plane
            .extensions()
            .get_or_init::<tasks::EditorDraftTestTasks>(),
        &second.id,
        EditorDraftTestTaskStatus::Cancelled,
    )
    .await;
    plane
        .extensions()
        .shutdown_all(std::time::Duration::from_secs(5))
        .await
        .unwrap();
    assert!(!root.exists());
    assert!(
        plane
            .extensions()
            .get_or_init::<tasks::EditorDraftTestTasks>()
            .temporary_storage_root()
            .is_none()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn editor_tasks_bound_admission_and_shutdown_actual_connections() {
    use tokio::io::AsyncReadExt;
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let parent = fixture.root.join("task-storage");
    crate::runtime::directories::ensure_private_directory(&parent).unwrap();
    let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let definition = format!(
        "http,127.0.0.1,{},test-url=http://probe.example.test/check,test-timeout=10",
        endpoint.local_addr().unwrap().port()
    );
    let (requested, mut receiving) = tokio::sync::mpsc::channel(2);
    let server = tokio::spawn(async move {
        let mut workers = tokio::task::JoinSet::new();
        for _ in 0..2 {
            let (mut stream, _) = endpoint.accept().await.unwrap();
            let requested = requested.clone();
            workers.spawn(async move {
                session_request(&mut stream).await;
                requested.send(()).await.unwrap();
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            });
        }
        while let Some(worker) = workers.join_next().await {
            worker.unwrap();
        }
    });
    let first = EditorControl::new(&plane)
        .start_editor_protocol_test(&parent, task_request(&fixture, &definition))
        .unwrap();
    let second = EditorControl::new(&plane)
        .start_editor_protocol_test(&parent, task_request(&fixture, &definition))
        .unwrap();
    let error = EditorControl::new(&plane)
        .start_editor_protocol_test(&parent, task_request(&fixture, &definition))
        .unwrap_err();
    assert!(error.to_string().contains("concurrency limit"));
    assert_eq!(std::fs::read_dir(&parent).unwrap().count(), 2);
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        receiving.recv().await.unwrap();
        receiving.recv().await.unwrap();
    })
    .await
    .unwrap();
    assert_eq!(
        EditorControl::new(&plane)
            .cancel_editor_protocol_test(&first.id)
            .unwrap()
            .status,
        EditorDraftTestTaskStatus::Cancelling
    );
    let cancelled = wait_editor_task(
        &plane
            .extensions()
            .get_or_init::<tasks::EditorDraftTestTasks>(),
        &first.id,
        EditorDraftTestTaskStatus::Cancelled,
    )
    .await;
    assert!(cancelled.result.is_none());
    plane
        .extensions()
        .shutdown_all(std::time::Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(
        EditorControl::new(&plane)
            .editor_protocol_test(&second.id)
            .unwrap()
            .status,
        EditorDraftTestTaskStatus::Cancelled
    );
    assert!(
        EditorControl::new(&plane)
            .start_editor_protocol_test(&parent, task_request(&fixture, "reject"))
            .unwrap_err()
            .to_string()
            .contains("stopping")
    );
    assert!(
        EditorControl::new(&plane)
            .cancel_editor_protocol_test("unknown")
            .is_none()
    );
    assert_eq!(std::fs::read_dir(&parent).unwrap().count(), 0);
    server.await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn editor_tasks_retain_cleanup_authority_and_admission_until_retry() {
    use tokio::io::AsyncWriteExt;
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let parent = fixture.root.join("task-storage");
    crate::runtime::directories::ensure_private_directory(&parent).unwrap();
    let manager = tasks::EditorDraftTestTasks::new(1, 2);
    let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let definition = format!(
        "http,127.0.0.1,{},username=mock-user,password=mock-secret,test-url=http://probe.example.test/check",
        endpoint.local_addr().unwrap().port()
    );
    let server = tokio::spawn(async move {
        let (mut stream, _) = endpoint.accept().await.unwrap();
        for _ in 0..2 {
            session_request(&mut stream).await;
            stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n").await.unwrap();
        }
    });
    let task = manager
        .start(
            EditorControl::new(&plane),
            &parent,
            task_request(&fixture, &definition),
        )
        .unwrap();
    let lease = manager.storage_lease(&task.id).await;
    let root = lease
        .directories()
        .state_dir
        .parent()
        .unwrap()
        .to_path_buf();
    let failed = wait_editor_task(
        &manager,
        &task.id,
        EditorDraftTestTaskStatus::CleanupRequired,
    )
    .await;
    assert!(failed.result.is_none());
    let view = serde_json::to_string(&failed).unwrap();
    assert!(!view.contains("mock-secret") && !view.contains("probe.example.test"));
    assert!(
        manager
            .start(
                EditorControl::new(&plane),
                &parent,
                task_request(&fixture, "reject")
            )
            .is_err()
    );
    assert_eq!(
        manager.retry_cleanup(&task.id).await.unwrap().status,
        EditorDraftTestTaskStatus::CleanupRequired
    );
    assert!(root.exists());
    drop(lease);
    let retired = manager.retry_cleanup(&task.id).await.unwrap();
    assert_eq!(retired.status, EditorDraftTestTaskStatus::Failed);
    assert!(retired.result.is_none());
    assert!(!root.exists());
    let next = manager
        .start(
            EditorControl::new(&plane),
            &parent,
            task_request(&fixture, "reject"),
        )
        .unwrap();
    wait_editor_task(&manager, &next.id, EditorDraftTestTaskStatus::Succeeded).await;
    manager
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
    server.await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn editor_tasks_retire_interrupted_workers_and_bound_completed_records() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let parent = fixture.root.join("task-storage");
    crate::runtime::directories::ensure_private_directory(&parent).unwrap();
    let manager = tasks::EditorDraftTestTasks::new(1, 2);
    let interrupted = manager
        .start(
            EditorControl::new(&plane),
            &parent,
            task_request(&fixture, "reject"),
        )
        .unwrap();
    manager.abort_worker(&interrupted.id);
    wait_editor_task(
        &manager,
        &interrupted.id,
        EditorDraftTestTaskStatus::CleanupRequired,
    )
    .await;
    assert!(
        manager
            .start(
                EditorControl::new(&plane),
                &parent,
                task_request(&fixture, "reject")
            )
            .is_err()
    );
    assert!(
        manager
            .shutdown(std::time::Duration::from_secs(5))
            .await
            .is_err()
    );
    manager.retry_cleanup(&interrupted.id).await.unwrap();
    manager
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(std::fs::read_dir(&parent).unwrap().count(), 0);

    let manager = tasks::EditorDraftTestTasks::new(1, 2);
    let mut ids = Vec::new();
    for _ in 0..3 {
        let task = manager
            .start(
                EditorControl::new(&plane),
                &parent,
                task_request(&fixture, "reject"),
            )
            .unwrap();
        let completed =
            wait_editor_task(&manager, &task.id, EditorDraftTestTaskStatus::Succeeded).await;
        assert!(!completed.result.unwrap().ok);
        ids.push(task.id);
    }
    assert!(manager.get(&ids[0]).is_none());
    assert!(manager.get(&ids[1]).is_some() && manager.get(&ids[2]).is_some());
    assert!(manager.retry_cleanup("unknown").await.is_err());
    tokio::time::pause();
    let mut request = task_request(&fixture, "reject");
    request.timeout = std::time::Duration::from_secs(1);
    let expired = manager
        .start(EditorControl::new(&plane), &parent, request)
        .unwrap();
    // A current-thread worker cannot run before this explicit clock advance.
    tokio::time::advance(std::time::Duration::from_secs(2)).await;
    tokio::time::resume();
    wait_editor_task(&manager, &expired.id, EditorDraftTestTaskStatus::Failed).await;
    manager
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(std::fs::read_dir(&parent).unwrap().count(), 0);
}

#[cfg(unix)]
#[tokio::test]
async fn editor_tasks_restore_interrupted_shutdown_handles_and_retire_active_graphs() {
    use tokio::io::AsyncReadExt;
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let parent = fixture.root.join("task-storage");
    crate::runtime::directories::ensure_private_directory(&parent).unwrap();
    let manager = tasks::EditorDraftTestTasks::new(1, 2);
    let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let definition = format!(
        "http,127.0.0.1,{},test-url=http://probe.example.test/check,test-timeout=10",
        endpoint.local_addr().unwrap().port()
    );
    let (requested, receiving) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = endpoint.accept().await.unwrap();
        session_request(&mut stream).await;
        requested.send(()).unwrap();
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    });
    let task = manager
        .start(
            EditorControl::new(&plane),
            &parent,
            task_request(&fixture, &definition),
        )
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), receiving)
        .await
        .unwrap()
        .unwrap();
    let root = std::fs::read_dir(&parent)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut shutdown = Box::pin(manager.shutdown(std::time::Duration::from_secs(5)));
    assert!(futures_util::poll!(shutdown.as_mut()).is_pending());
    drop(shutdown);
    // The same handle must still be registered after abandoning the join.
    manager.abort_worker(&task.id);
    let interrupted = wait_editor_task(
        &manager,
        &task.id,
        EditorDraftTestTaskStatus::CleanupRequired,
    )
    .await;
    assert!(interrupted.result.is_none());
    assert!(root.exists());
    assert_eq!(
        manager.retry_cleanup(&task.id).await.unwrap().status,
        EditorDraftTestTaskStatus::Failed
    );
    assert!(!root.exists());
    manager.shutdown(std::time::Duration::ZERO).await.unwrap();
    server.await.unwrap();
}
