use super::*;
#[cfg(unix)]
use crate::unlink::transaction::{
    load_prepared_managed_graph_checkpoint, load_published_managed_graph_checkpoint,
    save_prepared_managed_graph_checkpoint,
};

#[cfg(unix)]
#[tokio::test]
async fn single_file_managed_graph_preserves_root_and_roundtrips_checkpoint() {
    for synchronized in [false, true] {
        let fixture = Fixture::new();
        let original = "#!MANAGED-CONFIG https://profiles.example.test/managed\r\n[General]\r\nloglevel = info\r\n[Proxy]\r\nOne = direct\r\n[Rule]\r\nFINAL,One\r\n";
        std::fs::write(&fixture.original, original).unwrap();
        let plan = fixture.plan(synchronized).await;
        assert!(plan.creations().is_empty());
        assert!(plan.seed_documents().is_empty());
        assert_eq!(plan.seed.graph.root.original, original);
        assert_eq!(plan.seed.graph.root.source, original);
        let checkpoint = checkpoint_directory(&fixture).join("prepared.json");
        save_prepared_managed_graph_checkpoint(&checkpoint, &plan)
            .await
            .unwrap();
        let restored = load_prepared_managed_graph_checkpoint(&checkpoint)
            .await
            .unwrap();
        let files = fixture.create(&restored);
        let receipt = commit_cached_managed_profile_graph(&restored, &files)
            .await
            .unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(
            std::fs::read_to_string(&fixture.original).unwrap(),
            original
        );
        for file in files {
            std::fs::remove_file(file.path).unwrap();
        }
        verify_cached_managed_profile_graph_cache_handoff(
            &restored,
            &receipt,
            crate::profile_source_edit::ProfileSourceEditPhase::Restored(&[]),
        )
        .await
        .unwrap();
        assert!(
            prepare_cached_profile_sections_graph_kind(
                &fixture.original,
                &fixture.cache,
                None,
                &[],
                None,
                false
            )
            .await
            .is_err()
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn rollback_checkpoint_reloads_after_each_removal_before_and_after_cache_commit() {
    use crate::profile_source_edit::ProfileSourceEditPhase;
    use crate::unlink::transaction::{
        load_managed_graph_rollback_checkpoint, save_managed_graph_rollback_checkpoint,
    };
    for synchronized in [false, true] {
        for committed in [false, true] {
            let fixture = Fixture::new();
            fixture.add_independent_general();
            let path = checkpoint_directory(&fixture).join("restoring.json");
            let plan = fixture.plan(synchronized).await;
            let files = fixture.create(&plan);
            let receipt = if committed {
                Some(
                    commit_cached_managed_profile_graph(&plan, &files)
                        .await
                        .unwrap(),
                )
            } else {
                None
            };
            save_managed_graph_rollback_checkpoint(&path, &plan, &files, receipt.as_ref())
                .await
                .unwrap();
            let cache = CacheRead::open(&fixture.cache).await.unwrap().root.clone();
            drop(receipt);
            drop(plan);
            for count in 0..=files.len() {
                let (restored, recorded, receipt) = load_managed_graph_rollback_checkpoint(&path)
                    .await
                    .unwrap()
                    .into_parts();
                assert_eq!(recorded.len(), files.len());
                assert_eq!(receipt.is_some(), committed);
                if count == files.len() {
                    if let Some(receipt) = &receipt {
                        verify_cached_managed_profile_graph_cache_handoff(
                            &restored,
                            receipt,
                            ProfileSourceEditPhase::Restored(&[]),
                        )
                        .await
                        .unwrap();
                    } else {
                        verify_cached_managed_profile_graph_phase(
                            &restored,
                            ProfileSourceEditPhase::Restored(&[]),
                        )
                        .await
                        .unwrap();
                    }
                } else {
                    std::fs::remove_file(&files[count].path).unwrap();
                }
                assert_eq!(CacheRead::open(&fixture.cache).await.unwrap().root, cache);
            }
            std::fs::write(&fixture.original, "[Rule]\nFINAL,REJECT\n").unwrap();
            assert!(load_managed_graph_rollback_checkpoint(&path).await.is_err());
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn rollback_checkpoint_rejects_replacements_and_unknown_missing_destinations() {
    use crate::profile_source_edit::PublishedProfileSource;
    use crate::unlink::transaction::{
        load_managed_graph_rollback_checkpoint, save_managed_graph_rollback_checkpoint,
    };
    let fixture = Fixture::new();
    fixture.add_independent_general();
    let path = checkpoint_directory(&fixture).join("restoring.json");
    let plan = fixture.plan(false).await;
    let files = fixture.create(&plan);
    let unknown = [PublishedProfileSource {
        path: fixture.root.join("unknown.conf"),
        identity: [0, 0],
    }];
    assert!(
        save_managed_graph_rollback_checkpoint(&path, &plan, &unknown, None)
            .await
            .is_err()
    );
    assert!(!path.exists());
    let duplicated = [
        PublishedProfileSource {
            path: files[0].path.clone(),
            identity: files[0].identity,
        },
        PublishedProfileSource {
            path: files[0].path.clone(),
            identity: files[0].identity,
        },
    ];
    assert!(
        save_managed_graph_rollback_checkpoint(&path, &plan, &duplicated, None)
            .await
            .is_err()
    );
    assert!(!path.exists());
    save_managed_graph_rollback_checkpoint(&path, &plan, &files, None)
        .await
        .unwrap();
    assert!(
        load_published_managed_graph_checkpoint(&path)
            .await
            .is_err()
    );
    let replacement = fixture.root.join("replacement.tmp");
    std::fs::write(&replacement, std::fs::read(&files[0].path).unwrap()).unwrap();
    std::fs::rename(&replacement, &files[0].path).unwrap();
    assert!(load_managed_graph_rollback_checkpoint(&path).await.is_err());
    assert!(files.iter().all(|file| file.path.exists()));
}

#[cfg(unix)]
#[tokio::test]
async fn rollback_checkpoint_does_not_adopt_unrecorded_files() {
    use crate::unlink::transaction::{
        load_managed_graph_rollback_checkpoint, save_managed_graph_rollback_checkpoint,
    };
    let fixture = Fixture::new();
    fixture.add_independent_general();
    let path = checkpoint_directory(&fixture).join("restoring.json");
    let plan = fixture.plan(false).await;
    let files = fixture.create_count(&plan, 1);
    save_managed_graph_rollback_checkpoint(&path, &plan, &files, None)
        .await
        .unwrap();
    assert!(!plan.target().exists());
    std::fs::write(plan.target(), plan.source()).unwrap();
    assert!(load_managed_graph_rollback_checkpoint(&path).await.is_err());
    assert_eq!(
        std::fs::read_to_string(plan.target()).unwrap(),
        plan.source()
    );
    assert!(files[0].path.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn checkpoint_cleanup_preserves_changed_inputs_without_granting_cache_receipts() {
    use crate::unlink::transaction::*;
    for kind in [
        "prepared",
        "creating",
        "publishing",
        "published",
        "cache_commit",
    ] {
        let fixture = Fixture::new();
        fixture.add_independent_general();
        let plan = fixture.plan(true).await;
        let directory = checkpoint_directory(&fixture);
        let checkpoint = directory.join("snapshot.json");
        let restoring = directory.join("restoring.json");
        let files = if kind == "prepared" {
            Vec::new()
        } else {
            fixture.create(&plan)
        };
        match kind {
            "prepared" => save_prepared_managed_graph_checkpoint(&checkpoint, &plan)
                .await
                .unwrap(),
            "creating" => save_managed_graph_creation_checkpoint(&checkpoint, &plan, &files)
                .await
                .unwrap(),
            "publishing" => save_managed_graph_publication_checkpoint(&checkpoint, &plan, &files)
                .await
                .unwrap(),
            "published" => {
                save_published_managed_graph_checkpoint(&checkpoint, &plan, &files, None)
                    .await
                    .unwrap()
            }
            "cache_commit" => {
                commit_cached_managed_profile_graph_with_checkpoint(&plan, &files, &checkpoint)
                    .await
                    .unwrap();
            }
            _ => unreachable!(),
        }
        let cache_pointer = fixture.cache.join("remote-cache.json");
        if cache_pointer.exists() {
            std::fs::write(&cache_pointer, b"mock-changed-cache").unwrap();
        }
        let cache_before = std::fs::read(&cache_pointer).ok();
        std::fs::write(&fixture.original, "# changed original\n").unwrap();
        let original_before = std::fs::read(&fixture.original).unwrap();
        let begin = || {
            begin_managed_graph_checkpoint_rollback(
                &checkpoint,
                serde_json::from_value(serde_json::json!(kind)).unwrap(),
                &restoring,
            )
        };
        if let Some(file) = files.first() {
            let parked = directory.join("parked");
            std::fs::rename(&file.path, &parked).unwrap();
            std::fs::write(&file.path, b"# foreign\n").unwrap();
            assert!(begin().is_err());
            assert!(!restoring.exists());
            std::fs::remove_file(&file.path).unwrap();
            std::fs::rename(&parked, &file.path).unwrap();
        }
        begin().unwrap();
        assert!(begin().is_err());
        let (restored, recorded, receipt) =
            load_managed_graph_rollback_cleanup_checkpoint(&restoring)
                .unwrap()
                .into_parts();
        assert!(receipt.is_none());
        assert_eq!(recorded.len(), files.len());
        assert!(
            verify_cached_managed_profile_graph(&restored)
                .await
                .is_err()
        );
        for file in files {
            std::fs::remove_file(file.path).unwrap();
        }
        verify_cached_managed_profile_graph_rollback_complete(&restored).unwrap();
        assert_eq!(std::fs::read(&fixture.original).unwrap(), original_before);
        assert_eq!(std::fs::read(&cache_pointer).ok(), cache_before);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn recorded_cleanup_does_not_certify_changed_original_bindings() {
    use crate::unlink::transaction::{
        load_managed_graph_rollback_checkpoint, load_managed_graph_rollback_cleanup_checkpoint,
        save_managed_graph_rollback_checkpoint,
    };
    for committed in [false, true] {
        let fixture = Fixture::new();
        fixture.add_independent_general();
        let plan = fixture.plan(true).await;
        let files = fixture.create(&plan);
        let receipt = if committed {
            Some(
                commit_cached_managed_profile_graph(&plan, &files)
                    .await
                    .unwrap(),
            )
        } else {
            None
        };
        let changed = "[Rule]\nFINAL,REJECT\n";
        std::fs::write(&fixture.original, changed).unwrap();
        let path = checkpoint_directory(&fixture).join("restoring.json");
        save_managed_graph_rollback_checkpoint(&path, &plan, &files, receipt.as_ref())
            .await
            .unwrap();
        assert!(load_managed_graph_rollback_checkpoint(&path).await.is_err());
        let (restored, _, _) = load_managed_graph_rollback_cleanup_checkpoint(&path)
            .unwrap()
            .into_parts();
        assert!(verify_cached_managed_profile_graph_rollback_complete(&restored).is_err());
        // Prevent immediate inode reuse when recreating the target with identical bytes.
        let _target = std::fs::File::open(restored.target()).unwrap();
        for file in files {
            std::fs::remove_file(file.path).unwrap();
        }
        verify_cached_managed_profile_graph_rollback_complete(&restored).unwrap();
        assert_eq!(std::fs::read_to_string(&fixture.original).unwrap(), changed);
        assert!(
            verify_cached_managed_profile_graph(&restored)
                .await
                .is_err()
        );
        std::fs::write(restored.target(), restored.source()).unwrap();
        assert!(load_managed_graph_rollback_cleanup_checkpoint(&path).is_err());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn creation_checkpoint_revalidates_every_subset_without_accepting_unrecorded_files() {
    use crate::unlink::transaction::{
        load_managed_graph_creation_checkpoint, save_managed_graph_creation_checkpoint,
    };
    for synchronized in [false, true] {
        let fixture = Fixture::new();
        fixture.add_independent_general();
        let directory = checkpoint_directory(&fixture);
        let plan = fixture.plan(synchronized).await;
        let documents: Vec<_> = plan
            .creations()
            .iter()
            .map(|document| (document.path.as_path(), document.source.as_str()))
            .chain(std::iter::once((plan.target(), plan.source())))
            .collect();
        for count in 0..=documents.len() {
            let created = fixture.create_count(&plan, count);
            let path = directory.join(format!("creating-{count}.json"));
            save_managed_graph_creation_checkpoint(&path, &plan, &created)
                .await
                .unwrap();
            let (restored, recorded) = load_managed_graph_creation_checkpoint(&path)
                .await
                .unwrap()
                .into_parts();
            assert_eq!(recorded.len(), count);
            verify_cached_managed_profile_graph_creation(&restored, &recorded)
                .await
                .unwrap();
            if count < documents.len() {
                assert!(
                    commit_cached_managed_profile_graph(&restored, &recorded)
                        .await
                        .is_err()
                );
                let (unrecorded, source) = documents[count];
                std::fs::write(unrecorded, source).unwrap();
                assert!(load_managed_graph_creation_checkpoint(&path).await.is_err());
                std::fs::remove_file(unrecorded).unwrap();
            }
            if let Some(first) = created.first() {
                let bytes = std::fs::read(&first.path).unwrap();
                std::fs::write(&first.path, "# changed mock creation\n").unwrap();
                assert!(load_managed_graph_creation_checkpoint(&path).await.is_err());
                std::fs::write(&first.path, &bytes).unwrap();
                let retained = first.path.with_extension("retained");
                std::fs::rename(&first.path, &retained).unwrap();
                std::fs::write(&first.path, &bytes).unwrap();
                assert!(load_managed_graph_creation_checkpoint(&path).await.is_err());
                std::fs::remove_file(&first.path).unwrap();
                std::fs::rename(&retained, &first.path).unwrap();
                let duplicated = [
                    crate::profile_source_edit::PublishedProfileSource {
                        path: first.path.clone(),
                        identity: first.identity,
                    },
                    crate::profile_source_edit::PublishedProfileSource {
                        path: first.path.clone(),
                        identity: first.identity,
                    },
                ];
                assert!(
                    verify_cached_managed_profile_graph_creation(&restored, &duplicated)
                        .await
                        .is_err()
                );
            }
            let unknown = [crate::profile_source_edit::PublishedProfileSource {
                path: fixture.root.join("Unknown.conf"),
                identity: [0, 0],
            }];
            assert!(
                verify_cached_managed_profile_graph_creation(&restored, &unknown)
                    .await
                    .is_err()
            );
            verify_cached_managed_profile_graph_creation(&restored, &recorded)
                .await
                .unwrap();
            for file in created {
                std::fs::remove_file(file.path).unwrap();
            }
        }
        assert!(!fixture.cache.join("remote-cache.json").exists());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn publication_checkpoint_retains_staged_identities_before_and_after_linking() {
    use crate::profile_source_edit::PublishedProfileSource;
    use crate::unlink::transaction::{
        load_managed_graph_creation_checkpoint, load_managed_graph_publication_checkpoint,
        save_managed_graph_publication_checkpoint,
    };
    for synchronized in [false, true] {
        let fixture = Fixture::new();
        fixture.add_independent_general();
        let directory = checkpoint_directory(&fixture);
        let plan = fixture.plan(synchronized).await;
        let documents: Vec<_> = plan
            .creations()
            .iter()
            .map(|document| (document.path.as_path(), document.source.as_str()))
            .chain(std::iter::once((plan.target(), plan.source())))
            .collect();
        let mut files = Vec::new();
        for (index, (target, source)) in documents.iter().enumerate() {
            let stage = directory.join(format!("staged-{index}"));
            std::fs::write(&stage, source).unwrap();
            files.push(PublishedProfileSource {
                path: target.to_path_buf(),
                identity: spike_fs::identity::path_identity(&stage).unwrap().unwrap(),
            });
            let checkpoint = directory.join(format!("publishing-{index}.json"));
            save_managed_graph_publication_checkpoint(&checkpoint, &plan, &files)
                .await
                .unwrap();
            assert!(
                save_managed_graph_publication_checkpoint(&checkpoint, &plan, &files)
                    .await
                    .is_err()
            );
            assert!(
                load_managed_graph_creation_checkpoint(&checkpoint)
                    .await
                    .is_err()
            );
            let (restored, recorded) = load_managed_graph_publication_checkpoint(&checkpoint)
                .await
                .unwrap()
                .into_parts();
            assert_eq!(recorded.len(), index + 1);
            assert_eq!(recorded[index].identity, files[index].identity);
            assert!(!target.exists());
            assert!(
                commit_cached_managed_profile_graph(&restored, &recorded)
                    .await
                    .is_err()
            );
            std::fs::write(target, source).unwrap();
            assert!(
                load_managed_graph_publication_checkpoint(&checkpoint)
                    .await
                    .is_err()
            );
            std::fs::remove_file(target).unwrap();
            std::fs::hard_link(&stage, target).unwrap();
            std::fs::remove_file(&stage).unwrap();
            load_managed_graph_publication_checkpoint(&checkpoint)
                .await
                .unwrap();
            std::fs::write(target, "# changed mock publication\n").unwrap();
            assert!(
                load_managed_graph_publication_checkpoint(&checkpoint)
                    .await
                    .is_err()
            );
            std::fs::write(target, source).unwrap();
            if let Some((unrecorded, body)) = documents.get(index + 1) {
                std::fs::write(unrecorded, body).unwrap();
                assert!(
                    load_managed_graph_publication_checkpoint(&checkpoint)
                        .await
                        .is_err()
                );
                std::fs::remove_file(unrecorded).unwrap();
            }
            let original = std::fs::read(&fixture.original).unwrap();
            std::fs::write(&fixture.original, "[Rule]\nFINAL,REJECT\n").unwrap();
            assert!(
                load_managed_graph_publication_checkpoint(&checkpoint)
                    .await
                    .is_err()
            );
            std::fs::write(&fixture.original, original).unwrap();
        }
        verify_cached_managed_profile_graph_creation(&plan, &files)
            .await
            .unwrap();
        assert!(!fixture.cache.join("remote-cache.json").exists());
    }
}

#[cfg(unix)]
fn checkpoint_directory(fixture: &Fixture) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let directory = fixture.root.join("recovery");
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    directory
}

#[cfg(unix)]
#[tokio::test]
async fn cache_commit_checkpoint_survives_process_exit_at_commit_boundary() {
    use crate::unlink::transaction::{
        ManagedGraphCacheCommitOutcome, load_managed_graph_cache_commit_checkpoint,
    };
    for (boundary, code, outcome) in [
        ("before", 73, ManagedGraphCacheCommitOutcome::Pending),
        ("after", 74, ManagedGraphCacheCommitOutcome::Committed),
    ] {
        let fixture = Fixture::new();
        fixture.add_independent_general();
        let path = checkpoint_directory(&fixture).join("cache-intent.json");
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                format!(
                    "{}::cache_commit_checkpoint_process_fixture",
                    module_path!().trim_start_matches("spike_editor::")
                )
                .as_str(),
                "--ignored",
            ])
            .env("SPIKE_TEST_GRAPH_COMMIT_ROOT", &fixture.root)
            .env("SPIKE_TEST_GRAPH_COMMIT_BOUNDARY", boundary)
            .output()
            .unwrap();
        assert_eq!(
            child.status.code(),
            Some(code),
            "child did not reach {boundary} commit boundary: {}",
            String::from_utf8_lossy(&child.stderr)
        );
        let checkpoint = load_managed_graph_cache_commit_checkpoint(&path)
            .await
            .unwrap();
        assert_eq!(checkpoint.outcome(), outcome);
        assert_eq!(
            checkpoint.committed_receipt().is_some(),
            boundary == "after"
        );
        assert!(checkpoint.plan().target().exists());
        assert!(checkpoint.files().iter().all(|file| file.path.exists()));
    }
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "subprocess fixture invoked by the commit-boundary test"]
async fn cache_commit_checkpoint_process_fixture() {
    let root = PathBuf::from(std::env::var_os("SPIKE_TEST_GRAPH_COMMIT_ROOT").unwrap());
    let fixture = Fixture {
        original: root.join("Original.conf"),
        cache: root.join("cache"),
        root,
    };
    let path = fixture.root.join("recovery/cache-intent.json");
    let plan = fixture.plan(true).await;
    let files = fixture.create(&plan);
    match std::env::var("SPIKE_TEST_GRAPH_COMMIT_BOUNDARY")
        .unwrap()
        .as_str()
    {
        "before" => {
            let stage = prepare_graph_seed_for_phase(
                &plan,
                crate::profile_source_edit::ProfileSourceEditPhase::Published(&files),
            )
            .await
            .unwrap()
            .unwrap();
            stage
                .commit_inner(&files, |receipt, generation| {
                    write_cache_commit_intent(&path, &plan, &files, generation, receipt)?;
                    // Exit skips destructors, leaving the durable intent and private generation.
                    std::process::exit(73);
                })
                .await
                .unwrap();
        }
        "after" => {
            commit_cached_managed_profile_graph_with_checkpoint(&plan, &files, &path)
                .await
                .unwrap();
            std::process::exit(74);
        }
        _ => panic!("unknown mock commit boundary"),
    }
}

#[cfg(unix)]
#[tokio::test]
async fn recorded_cache_commit_resolves_live_outcome_in_both_branches() {
    use crate::unlink::transaction::{
        ManagedGraphCacheCommitOutcome, load_managed_graph_cache_commit_checkpoint,
    };
    for synchronized in [false, true] {
        let fixture = Fixture::new();
        fixture.add_independent_general();
        let path = checkpoint_directory(&fixture).join("cache-intent.json");
        let plan = fixture.plan(synchronized).await;
        let files = fixture.create(&plan);
        let receipt = commit_cached_managed_profile_graph_with_checkpoint(&plan, &files, &path)
            .await
            .unwrap();
        assert_eq!(receipt.cache_changed(), synchronized);
        drop(receipt);
        drop(files);
        drop(plan);
        let checkpoint = load_managed_graph_cache_commit_checkpoint(&path)
            .await
            .unwrap();
        assert_eq!(
            checkpoint.outcome(),
            ManagedGraphCacheCommitOutcome::Committed
        );
        assert!(checkpoint.committed_receipt().is_some());
        assert_eq!(
            checkpoint.files().len(),
            checkpoint.plan().creations().len() + 1
        );
        let other = CacheGeneration::begin(&fixture.cache).await.unwrap();
        other.prepare_commit().unwrap();
        other.commit().unwrap();
        drop(other);
        assert!(
            load_managed_graph_cache_commit_checkpoint(&path)
                .await
                .is_err()
        );
        assert!(checkpoint.plan().target().exists());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn recorded_cache_commit_interruption_before_pointer_switch_remains_pending() {
    use crate::unlink::transaction::{
        ManagedGraphCacheCommitOutcome, load_managed_graph_cache_commit_checkpoint,
    };
    let fixture = Fixture::new();
    fixture.add_independent_general();
    let path = checkpoint_directory(&fixture).join("cache-intent.json");
    let plan = fixture.plan(true).await;
    let files = fixture.create(&plan);
    let stage = prepare_graph_seed_for_phase(
        &plan,
        crate::profile_source_edit::ProfileSourceEditPhase::Published(&files),
    )
    .await
    .unwrap()
    .unwrap();
    let expected_generation = stage.generation.directory().to_path_buf();
    let result = stage
        .commit_inner(&files, |receipt, generation| {
            write_cache_commit_intent(&path, &plan, &files, generation, receipt)?;
            Err(anyhow!("mock interruption before cache publication"))
        })
        .await;
    assert!(result.is_err());
    assert!(!fixture.cache.join("remote-cache.json").exists());
    assert!(!expected_generation.exists());
    drop(files);
    drop(plan);
    let checkpoint = load_managed_graph_cache_commit_checkpoint(&path)
        .await
        .unwrap();
    assert_eq!(
        checkpoint.outcome(),
        ManagedGraphCacheCommitOutcome::Pending
    );
    assert!(checkpoint.committed_receipt().is_none());
    assert!(checkpoint.plan().target().exists());
    std::fs::write(&fixture.original, "[Rule]\nFINAL,REJECT\n").unwrap();
    assert!(
        load_managed_graph_cache_commit_checkpoint(&path)
            .await
            .is_err()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn cache_intent_write_failure_prevents_cache_publication() {
    let fixture = Fixture::new();
    let path = checkpoint_directory(&fixture).join("cache-intent.json");
    let original = b"mock-existing-record";
    std::fs::write(&path, original).unwrap();
    let plan = fixture.plan(true).await;
    let files = fixture.create(&plan);
    assert!(
        commit_cached_managed_profile_graph_with_checkpoint(&plan, &files, &path)
            .await
            .is_err()
    );
    assert!(!fixture.cache.join("remote-cache.json").exists());
    assert_eq!(std::fs::read(&path).unwrap(), original);
    assert!(plan.target().exists());
    assert!(
        plan.creations()
            .iter()
            .all(|document| document.path.exists())
    );
}

#[cfg(unix)]
#[tokio::test]
async fn published_checkpoints_revalidate_file_and_cache_handoff_in_both_branches() {
    use crate::unlink::transaction::{
        load_prepared_managed_graph_checkpoint, load_published_managed_graph_checkpoint,
        save_prepared_managed_graph_checkpoint, save_published_managed_graph_checkpoint,
    };
    use std::os::unix::fs::PermissionsExt;
    for synchronized in [false, true] {
        let fixture = Fixture::new();
        fixture.add_independent_general();
        let directory = fixture.root.join("recovery");
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let prepared_path = directory.join("prepared.json");
        let published_path = directory.join("published.json");
        let committed_path = directory.join("committed.json");
        let plan = fixture.plan(synchronized).await;
        save_prepared_managed_graph_checkpoint(&prepared_path, &plan)
            .await
            .unwrap();
        let files = fixture.create(&plan);
        assert!(
            load_prepared_managed_graph_checkpoint(&prepared_path)
                .await
                .is_err()
        );
        assert!(
            save_published_managed_graph_checkpoint(&published_path, &plan, &[], None)
                .await
                .is_err()
        );
        assert!(!published_path.exists());
        save_published_managed_graph_checkpoint(&published_path, &plan, &files, None)
            .await
            .unwrap();
        assert_eq!(
            std::fs::metadata(&published_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        drop(plan);
        drop(files);
        let checkpoint = load_published_managed_graph_checkpoint(&published_path)
            .await
            .unwrap();
        assert!(checkpoint.cache_receipt().is_none());
        let receipt = commit_cached_managed_profile_graph(checkpoint.plan(), checkpoint.files())
            .await
            .unwrap();
        save_published_managed_graph_checkpoint(
            &committed_path,
            checkpoint.plan(),
            checkpoint.files(),
            Some(&receipt),
        )
        .await
        .unwrap();
        if receipt.cache_changed() {
            // A stale pre-commit record cannot guess the cache commit from current files.
            assert!(
                load_published_managed_graph_checkpoint(&published_path)
                    .await
                    .is_err()
            );
        }
        drop(receipt);
        drop(checkpoint);
        let checkpoint = load_published_managed_graph_checkpoint(&committed_path)
            .await
            .unwrap();
        assert!(checkpoint.cache_receipt().is_some());
        assert_eq!(checkpoint.plan().target(), fixture.root.join("Copy.conf"));
        assert_eq!(
            checkpoint.files().len(),
            checkpoint.plan().creations().len() + 1
        );
        assert!(
            load_prepared_managed_graph_checkpoint(&committed_path)
                .await
                .is_err()
        );
        assert!(
            load_published_managed_graph_checkpoint(&prepared_path)
                .await
                .is_err()
        );
        let original_record = std::fs::read(&committed_path).unwrap();
        assert!(
            save_published_managed_graph_checkpoint(
                &committed_path,
                checkpoint.plan(),
                checkpoint.files(),
                checkpoint.cache_receipt()
            )
            .await
            .is_err()
        );
        assert_eq!(std::fs::read(&committed_path).unwrap(), original_record);
        let file = &checkpoint.files()[0].path;
        let original = std::fs::read(file).unwrap();
        let retained = file.with_extension("retained");
        std::fs::rename(file, &retained).unwrap();
        std::fs::write(file, &original).unwrap();
        // Identical bytes in a different inode do not inherit this transaction's identity.
        assert!(
            load_published_managed_graph_checkpoint(&committed_path)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(file).unwrap(), original);
        assert!(retained.exists());
        assert_eq!(std::fs::read(&committed_path).unwrap(), original_record);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn prepared_checkpoint_is_private_durable_and_rechecks_original_sources() {
    use crate::unlink::transaction::{
        load_prepared_managed_graph_checkpoint, save_prepared_managed_graph_checkpoint,
    };
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new();
    fixture.add_independent_general();
    let directory = fixture.root.join("recovery");
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = directory.join("prepared.json");
    let plan = fixture.plan(true).await;
    save_prepared_managed_graph_checkpoint(&path, &plan)
        .await
        .unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!plan.target().exists());
    assert!(!fixture.cache.join("remote-cache.json").exists());
    let original_record = std::fs::read(&path).unwrap();
    assert!(
        save_prepared_managed_graph_checkpoint(&path, &plan)
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&path).unwrap(), original_record);
    drop(plan);
    let restored = load_prepared_managed_graph_checkpoint(&path).await.unwrap();
    assert_eq!(restored.target(), fixture.root.join("Copy.conf"));
    std::fs::write(fixture.root.join("Child.conf"), "[Proxy]\nOne = reject\n").unwrap();
    assert!(load_prepared_managed_graph_checkpoint(&path).await.is_err());
    assert_eq!(std::fs::read(&path).unwrap(), original_record);
}

#[cfg(unix)]
#[tokio::test]
async fn prepared_checkpoint_rejects_nonprivate_storage_and_invalid_records() {
    use crate::unlink::transaction::{
        load_prepared_managed_graph_checkpoint, save_prepared_managed_graph_checkpoint,
    };
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new();
    let directory = fixture.root.join("recovery");
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = directory.join("prepared.json");
    let plan = fixture.plan(true).await;
    assert!(
        save_prepared_managed_graph_checkpoint(&path, &plan)
            .await
            .is_err()
    );
    assert!(!path.exists());
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    save_prepared_managed_graph_checkpoint(&path, &plan)
        .await
        .unwrap();
    let original_record = std::fs::read(&path).unwrap();
    let alias = directory.join("alias.json");
    std::os::unix::fs::symlink("prepared.json", &alias).unwrap();
    assert!(
        load_prepared_managed_graph_checkpoint(&alias)
            .await
            .is_err()
    );
    let mut record: serde_json::Value = serde_json::from_slice(&original_record).unwrap();
    record["version"] = serde_json::json!(2);
    std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
    let error = load_prepared_managed_graph_checkpoint(&path)
        .await
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "Checkpoint version is unsupported");
    std::fs::write(&path, "{\"mock-secret\":").unwrap();
    let error = load_prepared_managed_graph_checkpoint(&path)
        .await
        .err()
        .unwrap();
    assert!(!error.to_string().contains("mock-secret"));
    std::fs::write(&path, original_record).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let error = load_prepared_managed_graph_checkpoint(&path)
        .await
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "Checkpoint file must be private");
}

#[tokio::test]
async fn serialized_graph_and_receipt_preserve_publication_and_restore_checks() {
    use crate::profile_source_edit::ProfileSourceEditPhase;
    for synchronized in [false, true] {
        let fixture = Fixture::new();
        fixture.add_independent_general();
        let plan = fixture.plan(synchronized).await;
        let encoded = serde_json::to_vec(&plan).unwrap();
        drop(plan);
        let plan: CachedManagedProfileGraphPreparation = serde_json::from_slice(&encoded).unwrap();
        verify_cached_managed_profile_graph(&plan).await.unwrap();
        let files = fixture.create(&plan);
        let receipt = commit_cached_managed_profile_graph(&plan, &files)
            .await
            .unwrap();
        let encoded_receipt = serde_json::to_vec(&receipt).unwrap();
        drop(receipt);
        drop(plan);
        let plan: CachedManagedProfileGraphPreparation = serde_json::from_slice(&encoded).unwrap();
        let receipt: ManagedLinkedCacheReceipt = serde_json::from_slice(&encoded_receipt).unwrap();
        verify_cached_managed_profile_graph_cache_handoff(
            &plan,
            &receipt,
            ProfileSourceEditPhase::Published(&files),
        )
        .await
        .unwrap();
        assert!(
            verify_cached_managed_profile_graph_cache_handoff(
                &plan,
                &receipt,
                ProfileSourceEditPhase::Restored(&[]),
            )
            .await
            .is_err()
        );
        let original = std::fs::read(&files[0].path).unwrap();
        std::fs::write(&files[0].path, "[General]\nloglevel = debug\n").unwrap();
        assert!(
            verify_cached_managed_profile_graph_cache_handoff(
                &plan,
                &receipt,
                ProfileSourceEditPhase::Published(&files),
            )
            .await
            .is_err()
        );
        std::fs::write(&files[0].path, original).unwrap();
        for file in &files {
            std::fs::remove_file(&file.path).unwrap();
        }
        verify_cached_managed_profile_graph_cache_handoff(
            &plan,
            &receipt,
            ProfileSourceEditPhase::Restored(&[]),
        )
        .await
        .unwrap();
        std::fs::write(&fixture.original, "[Rule]\nFINAL,REJECT\n").unwrap();
        assert!(
            verify_cached_managed_profile_graph_cache_handoff(
                &plan,
                &receipt,
                ProfileSourceEditPhase::Restored(&[]),
            )
            .await
            .is_err()
        );
    }
}

struct Fixture {
    root: PathBuf,
    original: PathBuf,
    cache: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root =
            std::env::temp_dir().join(format!("spike-graph-seed-{:x}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let original = root.join("Original.conf");
        let cache = root.join("cache");
        std::fs::create_dir(&cache).unwrap();
        std::fs::write(&original, "#!MANAGED-CONFIG https://profiles.example.test/managed\n[General]\nloglevel = info\n[Proxy]\n#!include Child.conf #!IOS-ONLY\n[Rule]\nFINAL,One\n").unwrap();
        std::fs::write(root.join("Child.conf"), "[Proxy]\nOne = direct\n").unwrap();
        Self {
            root,
            original,
            cache,
        }
    }

    async fn plan(&self, synchronized: bool) -> CachedManagedProfileGraphPreparation {
        let checked = preview::validate_cached_document(&self.original, &self.cache, None, None)
            .await
            .unwrap();
        prepare_cached_managed_profile_graph(
            &CachedManagedLinkedCopyRequest {
                path: self.original.clone(),
                cache_dir: self.cache.clone(),
                installed_dir: None,
                sections: if synchronized {
                    vec![LinkedProfileSection {
                        name: "Proxy".into(),
                        arg: None,
                    }]
                } else {
                    vec![]
                },
                editable_sections: vec![LinkedProfileSection {
                    name: "General".into(),
                    arg: None,
                }],
                expected_binding: checked["binding"].as_str().unwrap().into(),
            },
            &self.root.join("Copy.conf"),
        )
        .await
        .unwrap()
    }

    fn add_independent_general(&self) {
        std::fs::write(&self.original, "#!MANAGED-CONFIG https://profiles.example.test/managed\n[General]\n#!include Child.conf #!MACOS-ONLY\n[Proxy]\n#!include Child.conf #!IOS-ONLY\n[Rule]\nFINAL,One\n").unwrap();
        std::fs::write(
            self.root.join("Child.conf"),
            "[General]\nloglevel = info\n[Proxy]\nOne = direct\n",
        )
        .unwrap();
    }

    fn create(
        &self,
        plan: &CachedManagedProfileGraphPreparation,
    ) -> Vec<crate::profile_source_edit::PublishedProfileSource> {
        self.create_count(plan, usize::MAX)
    }

    fn create_count(
        &self,
        plan: &CachedManagedProfileGraphPreparation,
        count: usize,
    ) -> Vec<crate::profile_source_edit::PublishedProfileSource> {
        use std::io::Write;
        plan.creations()
            .iter()
            .map(|document| (document.path.as_path(), document.source.as_str()))
            .chain(std::iter::once((plan.target(), plan.source())))
            .take(count)
            .map(|(path, source)| {
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path)
                    .unwrap();
                file.write_all(source.as_bytes()).unwrap();
                crate::profile_source_edit::PublishedProfileSource {
                    path: path.into(),
                    identity: spike_fs::identity::file_identity(&file).unwrap().unwrap(),
                }
            })
            .collect()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).unwrap();
    }
}

#[tokio::test]
async fn graph_finalization_after_file_creation_handles_all_cache_branches() {
    use crate::profile_source_edit::ProfileSourceEditPhase;
    for branch in ["missing", "existing", "independent"] {
        let fixture = Fixture::new();
        fixture.add_independent_general();
        let original = std::fs::read(&fixture.original).unwrap();
        let upstream = remote_cache::cache_file(
            &fixture.cache,
            "include",
            "https://profiles.example.test/managed",
        );
        if branch == "existing" {
            std::fs::create_dir_all(upstream.parent().unwrap()).unwrap();
            std::fs::write(&upstream, "[Proxy]\nOne = reject\n").unwrap();
        }
        let plan = fixture.plan(branch != "independent").await;
        let receipts = fixture.create(&plan);
        let receipt = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            commit_cached_managed_profile_graph(&plan, &receipts),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(receipt.cache_changed(), branch == "missing");
        verify_cached_managed_profile_graph_cache_handoff(
            &plan,
            &receipt,
            ProfileSourceEditPhase::Published(&receipts),
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&fixture.original).unwrap(), original);
        if branch == "existing" {
            assert_eq!(
                std::fs::read_to_string(&upstream).unwrap(),
                "[Proxy]\nOne = reject\n"
            );
        }
        for file in receipts {
            std::fs::remove_file(file.path).unwrap();
        }
        verify_cached_managed_profile_graph_cache_handoff(
            &plan,
            &receipt,
            ProfileSourceEditPhase::Restored(&[]),
        )
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn graph_finalization_rejects_incomplete_or_changed_files_without_publishing_cache() {
    for change in ["receipts", "candidate", "original"] {
        let fixture = Fixture::new();
        fixture.add_independent_general();
        let plan = fixture.plan(true).await;
        let mut receipts = fixture.create(&plan);
        match change {
            "receipts" => {
                receipts.pop();
            }
            "candidate" => {
                std::fs::write(plan.target(), "# changed candidate\n").unwrap();
            }
            "original" => {
                std::fs::write(&fixture.original, "# changed original\n").unwrap();
            }
            _ => unreachable!(),
        }
        assert!(
            commit_cached_managed_profile_graph(&plan, &receipts)
                .await
                .is_err(),
            "{change}"
        );
        assert!(!fixture.cache.join("remote-cache.json").exists());
        assert!(plan.target().exists());
        assert!(
            plan.creations()
                .iter()
                .all(|document| document.path.exists())
        );
    }
}

#[tokio::test]
async fn graph_cache_handoff_checks_published_and_cleaned_files_in_both_cache_branches() {
    use crate::profile_source_edit::ProfileSourceEditPhase;
    for synchronized in [false, true] {
        let fixture = Fixture::new();
        fixture.add_independent_general();
        let original = std::fs::read(&fixture.original).unwrap();
        let plan = fixture.plan(synchronized).await;
        let stage = prepare_cached_managed_profile_graph_seed(&plan)
            .await
            .unwrap();
        let receipts = fixture.create(&plan);
        let receipt = if let Some(stage) = stage {
            stage.commit(&receipts).await.unwrap()
        } else {
            verify_cached_managed_profile_graph_existing_cache(&plan, &receipts)
                .await
                .unwrap()
        };
        verify_cached_managed_profile_graph_cache_handoff(
            &plan,
            &receipt,
            ProfileSourceEditPhase::Published(&receipts),
        )
        .await
        .unwrap();
        assert!(
            verify_cached_managed_profile_graph_cache_handoff(
                &plan,
                &receipt,
                ProfileSourceEditPhase::Restored(&[])
            )
            .await
            .is_err()
        );
        assert!(
            verify_cached_managed_profile_graph_cache_handoff(
                &plan,
                &receipt,
                ProfileSourceEditPhase::Published(&[])
            )
            .await
            .is_err()
        );
        for file in &receipts {
            std::fs::remove_file(&file.path).unwrap();
        }
        verify_cached_managed_profile_graph_cache_handoff(
            &plan,
            &receipt,
            ProfileSourceEditPhase::Restored(&[]),
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&fixture.original).unwrap(), original);
        assert_eq!(
            fixture.cache.join("remote-cache.json").exists(),
            synchronized
        );
    }
}

#[tokio::test]
async fn graph_cache_handoff_rejects_changed_cache_and_foreign_original_identity() {
    use crate::profile_source_edit::ProfileSourceEditPhase;
    for change in ["cache", "original"] {
        let fixture = Fixture::new();
        let plan = fixture.plan(true).await;
        let stage = prepare_cached_managed_profile_graph_seed(&plan)
            .await
            .unwrap()
            .unwrap();
        let receipts = fixture.create(&plan);
        let receipt = stage.commit(&receipts).await.unwrap();
        match change {
            "cache" => {
                let cache = CacheRead::open(&fixture.cache).await.unwrap();
                let target = remote_cache::cache_file(
                    &cache.root,
                    "include",
                    "https://profiles.example.test/managed",
                );
                std::fs::write(target, "[Proxy]\nOne = reject\n").unwrap();
            }
            "original" => {
                let replacement = fixture.root.join("Replacement.tmp");
                std::fs::write(&replacement, std::fs::read(&fixture.original).unwrap()).unwrap();
                std::fs::rename(replacement, &fixture.original).unwrap();
            }
            _ => unreachable!(),
        }
        assert!(
            verify_cached_managed_profile_graph_cache_handoff(
                &plan,
                &receipt,
                ProfileSourceEditPhase::Published(&receipts)
            )
            .await
            .is_err(),
            "{change}"
        );
        assert!(plan.target().exists());
    }
}

#[tokio::test]
async fn existing_cache_binding_uses_latest_upstream_without_overwriting_it() {
    use crate::profile_source_edit::ProfileSourceEditPhase;
    let fixture = Fixture::new();
    fixture.add_independent_general();
    let upstream = remote_cache::cache_file(
        &fixture.cache,
        "include",
        "https://profiles.example.test/managed",
    );
    std::fs::create_dir_all(upstream.parent().unwrap()).unwrap();
    let latest = "[Proxy]\nOne = reject\n";
    std::fs::write(&upstream, latest).unwrap();
    let plan = fixture.plan(true).await;
    let receipts = fixture.create(&plan);
    let receipt = verify_cached_managed_profile_graph_existing_cache(&plan, &receipts)
        .await
        .unwrap();
    assert!(!receipt.cache_changed());
    verify_cached_managed_profile_graph_cache_handoff(
        &plan,
        &receipt,
        ProfileSourceEditPhase::Published(&receipts),
    )
    .await
    .unwrap();
    let loaded = preview::load_cached_sources(
        plan.target(),
        &fixture.cache,
        None,
        Some(receipt.candidate_binding()),
    )
    .await
    .unwrap();
    assert_ne!(
        profile_digest(&loaded.loaded.profile).unwrap(),
        plan.candidate_digest
    );
    assert_eq!(std::fs::read_to_string(&upstream).unwrap(), latest);
    assert!(!fixture.cache.join("remote-cache.json").exists());
}

#[tokio::test]
async fn independent_cache_binding_requires_all_exact_created_files() {
    let fixture = Fixture::new();
    fixture.add_independent_general();
    let plan = fixture.plan(false).await;
    let receipts = fixture.create(&plan);
    let receipt = verify_cached_managed_profile_graph_existing_cache(&plan, &receipts)
        .await
        .unwrap();
    assert!(!receipt.cache_changed());
    assert_eq!(receipt.original_binding(), plan.seed.binding);
    assert!(
        verify_cached_managed_profile_graph_existing_cache(&plan, &receipts[..receipts.len() - 1])
            .await
            .is_err()
    );
    std::fs::write(
        &plan.creations()[0].path,
        "# changed independent document\n",
    )
    .unwrap();
    assert!(
        verify_cached_managed_profile_graph_existing_cache(&plan, &receipts)
            .await
            .is_err()
    );
    assert!(plan.target().exists());
}

#[tokio::test]
async fn existing_cache_binding_rejects_missing_and_invalid_upstream() {
    for invalid in [false, true] {
        let fixture = Fixture::new();
        let plan = fixture.plan(true).await;
        let receipts = fixture.create(&plan);
        if invalid {
            let upstream = remote_cache::cache_file(
                &fixture.cache,
                "include",
                "https://profiles.example.test/managed",
            );
            std::fs::create_dir_all(upstream.parent().unwrap()).unwrap();
            std::fs::write(upstream, "[Proxy]\nOther = direct\n").unwrap();
        }
        assert!(
            verify_cached_managed_profile_graph_existing_cache(&plan, &receipts)
                .await
                .is_err()
        );
        assert!(plan.target().exists());
        assert!(!fixture.cache.join("remote-cache.json").exists());
    }
}

#[tokio::test]
async fn graph_cache_commit_checks_actual_namespace_and_returns_live_bindings() {
    let fixture = Fixture::new();
    fixture.add_independent_general();
    let original = std::fs::read(&fixture.original).unwrap();
    let plan = fixture.plan(true).await;
    assert!(!plan.creations().is_empty());
    let prepared = prepare_cached_managed_profile_graph_seed(&plan)
        .await
        .unwrap()
        .unwrap();
    let directory = prepared.generation.directory().to_owned();
    let receipts = fixture.create(&plan);
    let receipt = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        prepared.commit(&receipts),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(receipt.cache_changed());
    assert_eq!(
        CacheRead::open(&fixture.cache).await.unwrap().root,
        directory
    );
    preview::validate_cached_document(
        &fixture.original,
        &fixture.cache,
        None,
        Some(receipt.original_binding()),
    )
    .await
    .unwrap();
    preview::validate_cached_document(
        plan.target(),
        &fixture.cache,
        None,
        Some(receipt.candidate_binding()),
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read(&fixture.original).unwrap(), original);
    assert_eq!(
        std::fs::read_to_string(plan.target()).unwrap(),
        plan.source()
    );
    for document in plan.seed_documents() {
        let target =
            remote_cache::cache_file(&directory, "include", document.path.to_str().unwrap());
        assert_eq!(std::fs::read_to_string(target).unwrap(), document.source);
    }
}

#[tokio::test]
async fn failed_graph_cache_commit_discards_stage_but_keeps_caller_files() {
    for change in ["receipts", "candidate", "local", "seed", "original"] {
        let fixture = Fixture::new();
        fixture.add_independent_general();
        let plan = fixture.plan(true).await;
        let prepared = prepare_cached_managed_profile_graph_seed(&plan)
            .await
            .unwrap()
            .unwrap();
        let directory = prepared.generation.directory().to_owned();
        let mut receipts = fixture.create(&plan);
        match change {
            "receipts" => {
                receipts.pop();
            }
            "candidate" => {
                std::fs::write(plan.target(), "# changed candidate\n").unwrap();
            }
            "local" => {
                let target = &plan.creations()[0].path;
                let replacement = fixture.root.join("Replacement.tmp");
                std::fs::write(&replacement, std::fs::read(target).unwrap()).unwrap();
                std::fs::rename(replacement, target).unwrap();
            }
            "seed" => {
                let target = remote_cache::cache_file(&directory, "include", &prepared.upstream);
                std::fs::write(target, "# changed seed\n").unwrap();
            }
            "original" => {
                std::fs::write(&fixture.original, "# changed original\n").unwrap();
            }
            _ => unreachable!(),
        }
        assert!(prepared.commit(&receipts).await.is_err(), "{change}");
        assert!(!directory.exists(), "{change}");
        assert!(
            !fixture.cache.join("remote-cache.json").exists(),
            "{change}"
        );
        assert!(plan.target().exists(), "{change}");
        assert!(
            plan.creations()
                .iter()
                .all(|document| document.path.exists()),
            "{change}"
        );
    }
}

#[tokio::test]
async fn seed_stage_contains_conditional_graph_and_drop_does_not_publish() {
    let fixture = Fixture::new();
    let plan = fixture.plan(true).await;
    let prepared = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        prepare_cached_managed_profile_graph_seed(&plan),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    prepared.verify().unwrap();
    let directory = prepared.generation.directory().to_path_buf();
    let root_cache = remote_cache::cache_file(&directory, "include", &prepared.upstream);
    assert_eq!(
        std::fs::read_to_string(&root_cache).unwrap(),
        plan.upstream_seed()
    );
    for document in plan.seed_documents() {
        let target =
            remote_cache::cache_file(&directory, "include", document.path.to_str().unwrap());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), document.source);
    }
    assert!(!plan.target().exists());
    for document in plan.creations() {
        std::fs::write(&document.path, &document.source).unwrap();
    }
    std::fs::write(plan.target(), plan.source()).unwrap();
    let checked = preview::validate_cached_document(plan.target(), &directory, None, None)
        .await
        .unwrap();
    assert_eq!(checked["valid"], true);
    std::fs::remove_file(plan.target()).unwrap();
    for document in plan.creations() {
        std::fs::remove_file(&document.path).unwrap();
    }
    std::fs::write(&root_cache, "# changed private seed\n").unwrap();
    assert!(prepared.verify().is_err());
    drop(prepared);
    assert!(!directory.exists());
    assert!(!fixture.cache.join("remote-cache.json").exists());
    assert!(!plan.target().exists());
    assert!(
        plan.creations()
            .iter()
            .all(|document| !document.path.exists())
    );
}

#[tokio::test]
async fn independent_graph_and_existing_upstream_do_not_stage_seeds() {
    let fixture = Fixture::new();
    let plan = fixture.plan(false).await;
    assert!(
        prepare_cached_managed_profile_graph_seed(&plan)
            .await
            .unwrap()
            .is_none()
    );
    let target = remote_cache::cache_file(
        &fixture.cache,
        "include",
        "https://profiles.example.test/managed",
    );
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    let existing = "[Proxy]\nOne = reject\n";
    std::fs::write(&target, existing).unwrap();
    let plan = fixture.plan(true).await;
    assert!(
        prepare_cached_managed_profile_graph_seed(&plan)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(std::fs::read_to_string(&target).unwrap(), existing);
    assert!(!fixture.cache.join("remote-cache.json").exists());
}

#[tokio::test]
async fn changed_source_invalidates_private_seed_without_removing_source() {
    let fixture = Fixture::new();
    let plan = fixture.plan(true).await;
    let prepared = prepare_cached_managed_profile_graph_seed(&plan)
        .await
        .unwrap()
        .unwrap();
    let directory = prepared.generation.directory().to_path_buf();
    let child = fixture.root.join("Child.conf");
    let changed = "[Proxy]\nOne = reject\n";
    std::fs::write(&child, changed).unwrap();
    assert!(prepared.verify().is_err());
    drop(prepared);
    assert!(!directory.exists());
    assert_eq!(std::fs::read_to_string(child).unwrap(), changed);
}
