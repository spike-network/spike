use super::*;

#[tokio::test]
async fn editor_inputs_control_plane_checks_sources_snapshot_and_shutdown() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let inputs = EditorControl::new(&plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    EditorControl::new(&plane)
        .verify_editor_test_inputs(&inputs)
        .await
        .unwrap();
    assert!(Arc::ptr_eq(
        &EditorControl::new(&plane)
            .read_editor_test_runtime_snapshot(&inputs)
            .unwrap(),
        &plane.current()
    ));
    std::fs::write(&fixture.edited, "[Rule]\nFINAL,DIRECT\n").unwrap();
    assert!(
        EditorControl::new(&plane)
            .verify_editor_test_inputs(&inputs)
            .await
            .is_err()
    );
    let current = EditorControl::new(&plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    plane.state.store(fixture.snapshot(7).await);
    assert!(
        EditorControl::new(&plane)
            .verify_editor_test_inputs(&current)
            .await
            .is_err()
    );
    assert!(
        EditorControl::new(&plane)
            .read_editor_test_runtime_snapshot(&current)
            .is_err()
    );
    let after_reload = EditorControl::new(&plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    plane.stop_token.cancel();
    assert!(
        EditorControl::new(&plane)
            .verify_editor_test_inputs(&after_reload)
            .await
            .is_err()
    );
    assert!(
        EditorControl::new(&plane)
            .read_editor_test_runtime_snapshot(&after_reload)
            .is_err()
    );
    assert!(
        EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn editor_inputs_bind_inactive_sources_without_retaining_active_graph() {
    let fixture = Fixture::new();
    let snapshot = fixture.snapshot(7).await;
    let weak = Arc::downgrade(&snapshot);
    let state = ArcSwap::from(snapshot);
    let network = EditorNetworkTracker::default();
    let inputs = EditorTestInputs::load_from(
        &state,
        &network,
        &fixture.directories,
        &fixture.edited,
        None,
        7,
    )
    .await
    .unwrap();
    assert_eq!(inputs.runtime_revision(), 7);
    assert_eq!(weak.strong_count(), 1);
    assert_ne!(
        serde_json::to_value(inputs.profile()).unwrap(),
        serde_json::to_value(state.load().profile.as_ref()).unwrap()
    );
    inputs.verify_from(&state, &network).await.unwrap();
    std::fs::write(
        &fixture.edited,
        "[Proxy]\nDraft = direct\n[Rule]\nFINAL,Draft\n",
    )
    .unwrap();
    assert!(inputs.verify_from(&state, &network).await.is_err());
    drop(state);
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn editor_inputs_reject_same_revision_replacement_and_foreign_runtime() {
    let fixture = Fixture::new();
    let state = ArcSwap::from(fixture.snapshot(7).await);
    let network = EditorNetworkTracker::default();
    assert!(
        EditorTestInputs::load_from(
            &state,
            &network,
            &fixture.directories,
            &fixture.edited,
            None,
            6
        )
        .await
        .is_err()
    );
    let inputs = EditorTestInputs::load_from(
        &state,
        &network,
        &fixture.directories,
        &fixture.edited,
        None,
        7,
    )
    .await
    .unwrap();
    let foreign_network = EditorNetworkTracker::default();
    assert!(inputs.verify_from(&state, &foreign_network).await.is_err());
    let retired = inputs.runtime.clone();
    state.store(fixture.snapshot(7).await);
    assert!(retired.upgrade().is_none());
    assert!(inputs.verify_from(&state, &network).await.is_err());
}

#[tokio::test]
async fn editor_inputs_reject_network_changes_and_capture_during_refresh() {
    let fixture = Fixture::new();
    let state = ArcSwap::from(fixture.snapshot(7).await);
    let network = EditorNetworkTracker::default();
    let inputs = EditorTestInputs::load_from(
        &state,
        &network,
        &fixture.directories,
        &fixture.edited,
        None,
        7,
    )
    .await
    .unwrap();
    let change = network.begin_change();
    assert!(inputs.verify_from(&state, &network).await.is_err());
    assert!(
        EditorTestInputs::load_from(
            &state,
            &network,
            &fixture.directories,
            &fixture.edited,
            None,
            7
        )
        .await
        .is_err()
    );
    drop(change);
    assert!(inputs.verify_from(&state, &network).await.is_err());
    let current = EditorTestInputs::load_from(
        &state,
        &network,
        &fixture.directories,
        &fixture.edited,
        None,
        7,
    )
    .await
    .unwrap();
    current.verify_from(&state, &network).await.unwrap();
}

#[test]
fn editor_inputs_detect_changes_while_loading_sources() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let fixture = Fixture::new();
        for change_network in [false, true] {
            let state = ArcSwap::from(fixture.snapshot(7).await);
            let replacement = fixture.snapshot(7).await;
            let network = EditorNetworkTracker::default();
            let (started, ready) = tokio::sync::oneshot::channel();
            let (release, resume) = std::sync::mpsc::channel();
            // Occupy the sole blocking worker. CacheRead cannot finish
            // acquisition until after the controlled runtime/network change.
            let blocker = tokio::task::spawn_blocking(move || {
                let _ = started.send(());
                let _ = resume.recv();
            });
            ready.await.unwrap();
            let mut loading = Box::pin(EditorTestInputs::load_from(
                &state,
                &network,
                &fixture.directories,
                &fixture.edited,
                None,
                7,
            ));
            assert!(futures_util::poll!(loading.as_mut()).is_pending());
            if change_network {
                drop(network.begin_change());
            } else {
                state.store(replacement);
            }
            release.send(()).unwrap();
            blocker.await.unwrap();
            let error = loading.await.err().unwrap().to_string();
            assert!(error.contains(if change_network {
                "Network changed"
            } else {
                "runtime changed"
            }));
        }
    });
}
