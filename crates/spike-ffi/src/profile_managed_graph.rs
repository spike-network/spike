use anyhow::{Result, anyhow, ensure};
use serde_json::{Value, json};
use spike_core::runtime::editor::profile_source_edit::ProfileSourceEditPhase;
use spike_core::runtime::editor::profile_unlink_transaction::{
    self as graph, CachedManagedProfileGraphPreparation, ManagedLinkedCacheReceipt,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};

static PREPARATIONS: LazyLock<Mutex<Preparations>> = LazyLock::new(Mutex::default);

#[derive(Default)]
struct Preparations {
    next: u64,
    entries: BTreeMap<u64, Arc<tokio::sync::Mutex<Preparation>>>,
}

pub(super) struct Preparation {
    plan: CachedManagedProfileGraphPreparation,
    receipt: Option<ManagedLinkedCacheReceipt>,
    checkpoint: Option<PathBuf>,
    rollback_checkpoint: Option<PathBuf>,
}

pub(super) fn retain(plan: CachedManagedProfileGraphPreparation) -> Result<Value> {
    retain_preparation(Preparation {
        plan,
        receipt: None,
        checkpoint: None,
        rollback_checkpoint: None,
    })
}

fn retain_preparation(preparation: Preparation) -> Result<Value> {
    let mut store = PREPARATIONS
        .lock()
        .map_err(|_| anyhow!("Managed graph store unavailable"))?;
    ensure!(store.entries.len() < 8, "Too many retained managed graphs");
    let id = store
        .next
        .checked_add(1)
        .ok_or_else(|| anyhow!("Managed graph ID exhausted"))?;
    let plan = &preparation.plan;
    let result = json!({
        "id": id,
        "document": {"path": plan.target(), "source": plan.source()},
        "creations": plan.creations().iter().map(|document| json!({"path": document.path, "source": document.source})).collect::<Vec<_>>(),
    });
    store.next = id;
    store
        .entries
        .insert(id, Arc::new(tokio::sync::Mutex::new(preparation)));
    Ok(result)
}

#[cfg(any(unix, windows))]
pub(super) use graph::ManagedGraphCheckpointKind as CheckpointKind;

#[cfg(any(unix, windows))]
pub(super) async fn restore(path: &Path, kind: CheckpointKind) -> Result<Value> {
    let (plan, files, receipt, outcome, checkpoint) = match kind {
        CheckpointKind::Publishing => {
            let (plan, files) = Box::pin(graph::load_managed_graph_publication_checkpoint(path))
                .await?
                .into_parts();
            (plan, files, None, "publishing", None)
        }
        CheckpointKind::Restoring => {
            let (plan, files, receipt) =
                graph::load_managed_graph_rollback_cleanup_checkpoint(path)?.into_parts();
            (plan, files, receipt, "restoring", None)
        }
        CheckpointKind::Creating => {
            let (plan, files) = Box::pin(graph::load_managed_graph_creation_checkpoint(path))
                .await?
                .into_parts();
            (plan, files, None, "creating", None)
        }
        CheckpointKind::Prepared => (
            Box::pin(graph::load_prepared_managed_graph_checkpoint(path)).await?,
            Vec::new(),
            None,
            "prepared",
            None,
        ),
        CheckpointKind::Published => {
            let (plan, files, receipt) =
                Box::pin(graph::load_published_managed_graph_checkpoint(path))
                    .await?
                    .into_parts();
            (plan, files, receipt, "published", None)
        }
        CheckpointKind::CacheCommit => {
            let (plan, files, receipt, outcome) =
                Box::pin(graph::load_managed_graph_cache_commit_checkpoint(path))
                    .await?
                    .into_parts();
            let committed = outcome == graph::ManagedGraphCacheCommitOutcome::Committed;
            (
                plan,
                files,
                receipt,
                if committed { "committed" } else { "pending" },
                committed.then(|| path.to_path_buf()),
            )
        }
    };
    let mut result = retain_preparation(Preparation {
        plan,
        receipt,
        checkpoint,
        rollback_checkpoint: (outcome == "restoring").then(|| path.to_path_buf()),
    })?;
    result["published"] = serde_json::to_value(files)?;
    result["checkpoint_phase"] = json!(outcome);
    Ok(result)
}

pub(super) fn get(id: u64) -> Result<Arc<tokio::sync::Mutex<Preparation>>> {
    PREPARATIONS
        .lock()
        .map_err(|_| anyhow!("Managed graph store unavailable"))?
        .entries
        .get(&id)
        .cloned()
        .ok_or_else(|| anyhow!("Managed graph preparation was released"))
}

pub(super) fn release(id: u64) -> Result<Value> {
    PREPARATIONS
        .lock()
        .map_err(|_| anyhow!("Managed graph store unavailable"))?
        .entries
        .remove(&id);
    Ok(json!({"released": true}))
}

impl Preparation {
    pub(super) async fn commit(
        &mut self,
        published: &[spike_core::runtime::editor::profile_source_edit::PublishedProfileSource],
        checkpoint: Option<&Path>,
    ) -> Result<Value> {
        ensure!(
            self.rollback_checkpoint.is_none(),
            "Restoring graph cannot be committed"
        );
        if self.receipt.is_some()
            && let Some(path) = checkpoint
        {
            ensure!(
                self.checkpoint.as_deref() == Some(path),
                "Managed graph was not committed with this checkpoint"
            );
        }
        if self.receipt.is_none() {
            // Retain the receipt before any further await: committed cache
            // state must remain available for later cleanup verification.
            let receipt = if let Some(path) = checkpoint {
                #[cfg(any(unix, windows))]
                {
                    Box::pin(graph::commit_cached_managed_profile_graph_with_checkpoint(
                        &self.plan, published, path,
                    ))
                    .await?
                }
                #[cfg(not(any(unix, windows)))]
                {
                    let _ = path;
                    return Err(anyhow!("Managed graph checkpoints are unsupported"));
                }
            } else {
                Box::pin(graph::commit_cached_managed_profile_graph(
                    &self.plan, published,
                ))
                .await?
            };
            self.receipt = Some(receipt);
            self.checkpoint = checkpoint.map(Path::to_path_buf);
        }
        let receipt = self
            .receipt
            .as_ref()
            .ok_or_else(|| anyhow!("Managed cache receipt is missing"))?;
        graph::verify_cached_managed_profile_graph_cache_handoff(
            &self.plan,
            receipt,
            ProfileSourceEditPhase::Published(published),
        )
        .await?;
        Ok(
            json!({"binding": receipt.candidate_binding(), "original_binding": receipt.original_binding(), "cache_changed": receipt.cache_changed()}),
        )
    }

    #[cfg(any(unix, windows))]
    pub(super) async fn save_checkpoint(
        &mut self,
        path: &Path,
        published: Option<
            &[spike_core::runtime::editor::profile_source_edit::PublishedProfileSource],
        >,
        creating: bool,
        publishing: bool,
        restoring: bool,
    ) -> Result<Value> {
        ensure!(
            usize::from(creating) + usize::from(publishing) + usize::from(restoring) <= 1,
            "Checkpoint phase is ambiguous"
        );
        ensure!(
            restoring || self.rollback_checkpoint.is_none(),
            "Restoring graph cannot change phase"
        );
        if restoring {
            if let Some(existing) = &self.rollback_checkpoint {
                ensure!(existing == path, "Rollback checkpoint path changed");
                graph::load_managed_graph_rollback_cleanup_checkpoint(path)?;
            } else {
                let files =
                    published.ok_or_else(|| anyhow!("Rollback requires recorded identities"))?;
                Box::pin(graph::save_managed_graph_rollback_checkpoint(
                    path,
                    &self.plan,
                    files,
                    self.receipt.as_ref(),
                ))
                .await?;
                self.rollback_checkpoint = Some(path.to_path_buf());
            }
        } else if publishing {
            ensure!(
                self.receipt.is_none(),
                "Committed graph cannot enter publication phase"
            );
            let files = published
                .ok_or_else(|| anyhow!("Publication checkpoint requires staged identities"))?;
            Box::pin(graph::save_managed_graph_publication_checkpoint(
                path, &self.plan, files,
            ))
            .await?;
        } else if creating {
            ensure!(
                self.receipt.is_none(),
                "Committed graph cannot enter creation phase"
            );
            let files = published
                .ok_or_else(|| anyhow!("Creation checkpoint requires recorded identities"))?;
            Box::pin(graph::save_managed_graph_creation_checkpoint(
                path, &self.plan, files,
            ))
            .await?;
        } else if let Some(files) = published {
            Box::pin(graph::save_published_managed_graph_checkpoint(
                path,
                &self.plan,
                files,
                self.receipt.as_ref(),
            ))
            .await?;
        } else {
            ensure!(
                self.receipt.is_none(),
                "Committed graph requires published identities"
            );
            Box::pin(graph::save_prepared_managed_graph_checkpoint(
                path, &self.plan,
            ))
            .await?;
        }
        Ok(json!({"saved": true}))
    }

    pub(super) async fn verify(&self, phase: ProfileSourceEditPhase<'_>) -> Result<Value> {
        if let Some(receipt) = &self.receipt {
            let published = matches!(phase, ProfileSourceEditPhase::Published(_));
            graph::verify_cached_managed_profile_graph_cache_handoff(&self.plan, receipt, phase)
                .await?;
            let binding = if published {
                receipt.candidate_binding()
            } else {
                receipt.original_binding()
            };
            Ok(json!({"valid": true, "binding": binding}))
        } else {
            graph::verify_cached_managed_profile_graph_phase(&self.plan, phase).await?;
            Ok(json!({"valid": true}))
        }
    }

    #[cfg(any(unix, windows))]
    pub(super) fn verify_rollback_complete(&self) -> Result<Value> {
        ensure!(
            self.rollback_checkpoint.is_some(),
            "Graph has no recorded rollback intent"
        );
        graph::verify_cached_managed_profile_graph_rollback_complete(&self.plan)?;
        Ok(json!({"valid": true}))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;

    struct Fixture(std::path::PathBuf, Option<u64>);

    impl Drop for Fixture {
        fn drop(&mut self) {
            if let Some(id) = self.1 {
                let _ = release(id);
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn request(input: Value) -> Result<Value> {
        super::super::request(&input.to_string())
    }

    #[test]
    fn managed_graph_cleanup_import_is_rollback_only_after_source_changes() {
        use std::os::unix::fs::PermissionsExt;
        let directory = std::env::temp_dir().join(format!(
            "spike-cleanup-ffi-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let mut fixture = Fixture(directory.canonicalize().unwrap(), None);
        let path = fixture.0.join("Original.conf");
        let cache = fixture.0.join("cache");
        std::fs::create_dir(&cache).unwrap();
        let recovery = fixture.0.join("recovery");
        std::fs::create_dir(&recovery).unwrap();
        std::fs::set_permissions(&recovery, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(&path, "#!MANAGED-CONFIG https://profiles.example.test/managed\n[General]\n#!include Child.conf #!MACOS-ONLY\n[Proxy]\n#!include Child.conf #!IOS-ONLY\n[Rule]\nFINAL,One\n").unwrap();
        std::fs::write(
            fixture.0.join("Child.conf"),
            "[General]\nloglevel = info\n[Proxy]\nOne = direct\n",
        )
        .unwrap();
        let checked =
            request(json!({"command":"validate_cached_document","path":path,"cache_dir":cache}))
                .unwrap();
        let plan = request(json!({"command":"prepare_cached_managed_profile_graph","target":fixture.0.join("Copy.conf"),"request":{"path":path,"cache_dir":cache,"sections":[],"editable_sections":[{"name":"General"}],"expected_binding":checked["binding"]}})).unwrap();
        let id = plan["id"].as_u64().unwrap();
        fixture.1 = Some(id);
        let snapshot = recovery.join("creating.json");
        request(json!({"command":"save_cached_managed_profile_graph_checkpoint","id":id,"path":snapshot,"published":[],"creating":true})).unwrap();
        std::fs::write(&path, "# changed original\n").unwrap();
        assert!(request(json!({"command":"restore_cached_managed_profile_graph_checkpoint","path":snapshot,"kind":"creating"})).is_err());
        request(json!({"command":"release_cached_managed_profile_graph","id":id})).unwrap();
        fixture.1 = None;
        let restoring = recovery.join("restoring.json");
        let restored = request(json!({"command":"begin_cached_managed_profile_graph_checkpoint_rollback","path":snapshot,"kind":"creating","restoring":restoring})).unwrap();
        let id = restored["id"].as_u64().unwrap();
        fixture.1 = Some(id);
        assert_eq!(restored["checkpoint_phase"], "restoring");
        assert!(
            request(
                json!({"command":"commit_cached_managed_profile_graph","id":id,"published":[]})
            )
            .is_err()
        );
        assert!(request(json!({"command":"save_cached_managed_profile_graph_checkpoint","id":id,"path":recovery.join("prepared.json")})).is_err());
        assert!(request(json!({"command":"verify_cached_managed_profile_graph","id":id})).is_err());
        request(json!({"command":"verify_cached_managed_profile_graph_rollback","id":id})).unwrap();
        request(json!({"command":"save_cached_managed_profile_graph_checkpoint","id":id,"path":restoring,"restoring":true,"published":[]})).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "# changed original\n"
        );
    }

    #[test]
    fn managed_graph_requests_commit_missing_and_existing_cache_and_verify_cleanup() {
        verify_requests(true);
    }

    #[test]
    fn managed_graph_requests_keep_independent_copy_without_seed_cache() {
        verify_requests(false);
    }

    fn verify_requests(synchronized: bool) {
        verify_checkpoint_requests(synchronized, false, false);
    }

    #[test]
    fn managed_graph_checkpoint_requests_restore_synchronized_cache_handoff() {
        verify_checkpoint_requests(true, true, false);
    }

    #[test]
    fn managed_graph_checkpoint_requests_restore_independent_cache_handoff() {
        verify_checkpoint_requests(false, true, false);
    }

    #[test]
    fn managed_graph_publication_requests_restore_synchronized_staged_identities() {
        verify_checkpoint_requests(true, true, true);
    }

    #[test]
    fn managed_graph_publication_requests_restore_independent_staged_identities() {
        verify_checkpoint_requests(false, true, true);
    }

    fn verify_checkpoint_requests(synchronized: bool, checkpointed: bool, publishing: bool) {
        let directory = std::env::temp_dir().join(format!(
            "spike-managed-graph-ffi-{}-{}-{synchronized}-{checkpointed}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            crate::tests::NEXT_TEST_ROOT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        let mut fixture = Fixture(directory.canonicalize().unwrap(), None);
        let path = fixture.0.join("Original.conf");
        let cache = fixture.0.join("cache");
        let target = directory.join("Copy.conf");
        std::fs::create_dir(&cache).unwrap();
        let recovery = fixture.0.join("recovery");
        std::fs::create_dir(&recovery).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&recovery, std::fs::Permissions::from_mode(0o700)).unwrap();
        let source = "#!MANAGED-CONFIG https://profiles.example.test/managed\n[General]\n#!include Child.conf #!MACOS-ONLY\n[Proxy]\n#!include Child.conf #!IOS-ONLY\n[Rule]\nFINAL,One\n";
        std::fs::write(&path, source).unwrap();
        std::fs::write(
            fixture.0.join("Child.conf"),
            "[General]\nloglevel = info\n[Proxy]\nOne = direct\n",
        )
        .unwrap();
        for round in 0..if synchronized { 2 } else { 1 } {
            let checked = request(
                json!({"command":"validate_cached_document", "path":path, "cache_dir":cache}),
            )
            .unwrap();
            let input = json!({"command":"prepare_cached_managed_profile_graph", "target":target,
                "request":{"path":path,"cache_dir":cache,"sections":if synchronized { json!([{"name":"Proxy"}]) } else { json!([]) },
                "editable_sections":[{"name":"General"}],"expected_binding":checked["binding"]}});
            let mut stale = input.clone();
            stale["request"]["expected_binding"] = json!("stale");
            assert!(request(stale).is_err());
            let mut plan = request(input).unwrap();
            let mut id = plan["id"].as_u64().unwrap();
            fixture.1 = Some(id);
            let prepared_path = recovery.join(format!("prepared-{round}.json"));
            let published_path = recovery.join(format!("published-{round}.json"));
            let commit_path = recovery.join(format!("commit-{round}.json"));
            if checkpointed {
                assert_eq!(request(json!({"command":"save_cached_managed_profile_graph_checkpoint", "id":id, "path":prepared_path})).unwrap(), json!({"saved":true}));
                request(json!({"command":"release_cached_managed_profile_graph", "id":id}))
                    .unwrap();
                let restored = request(json!({"command":"restore_cached_managed_profile_graph_checkpoint", "path":prepared_path, "kind":"prepared"})).unwrap();
                assert_ne!(restored["id"], plan["id"]);
                assert_eq!(restored["document"], plan["document"]);
                assert_eq!(restored["creations"], plan["creations"]);
                assert_eq!(restored["checkpoint_phase"], "prepared");
                assert!(!target.exists());
                plan = restored;
                id = plan["id"].as_u64().unwrap();
                fixture.1 = Some(id);
            }
            request(json!({"command":"verify_cached_managed_profile_graph", "id":id})).unwrap();
            assert!(
                request(
                    json!({"command":"commit_cached_managed_profile_graph", "id":id,"published":[]})
                )
                .is_err()
            );
            let files = plan["creations"]
                .as_array()
                .unwrap()
                .iter()
                .chain(std::iter::once(&plan["document"]));
            let mut published = Vec::new();
            for document in files {
                let destination = std::path::PathBuf::from(document["path"].as_str().unwrap());
                let output = if publishing {
                    recovery.join(format!("staged-{round}-{}", published.len()))
                } else {
                    destination.clone()
                };
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&output)
                    .unwrap();
                file.write_all(document["source"].as_str().unwrap().as_bytes())
                    .unwrap();
                file.sync_all().unwrap();
                let metadata = file.metadata().unwrap();
                published
                    .push(json!({"path":destination,"identity":[metadata.dev(),metadata.ino()]}));
                if publishing {
                    let step =
                        recovery.join(format!("publishing-{round}-{}.json", published.len()));
                    let save = json!({"command":"save_cached_managed_profile_graph_checkpoint", "id":id, "path":step, "published":published, "publishing":true});
                    for phase in ["creating", "restoring"] {
                        let mut ambiguous = save.clone();
                        ambiguous[phase] = json!(true);
                        assert!(request(ambiguous).is_err());
                        assert!(!step.exists());
                    }
                    request(save).unwrap();
                    let restore = json!({"command":"restore_cached_managed_profile_graph_checkpoint", "path":step, "kind":"publishing"});
                    assert!(request(json!({"command":"restore_cached_managed_profile_graph_checkpoint", "path":step, "kind":"creating"})).is_err());
                    request(json!({"command":"release_cached_managed_profile_graph", "id":id}))
                        .unwrap();
                    let restored = request(restore.clone()).unwrap();
                    assert_ne!(restored["id"], id);
                    assert_eq!(restored["checkpoint_phase"], "publishing");
                    assert_eq!(restored["published"], json!(published));
                    id = restored["id"].as_u64().unwrap();
                    fixture.1 = Some(id);
                    assert!(!destination.exists());
                    assert!(request(json!({"command":"commit_cached_managed_profile_graph", "id":id,"published":published})).is_err());
                    std::fs::write(&destination, document["source"].as_str().unwrap()).unwrap();
                    assert!(request(restore.clone()).is_err());
                    std::fs::remove_file(&destination).unwrap();
                    std::fs::hard_link(&output, &destination).unwrap();
                    std::fs::remove_file(&output).unwrap();
                    request(json!({"command":"release_cached_managed_profile_graph", "id":id}))
                        .unwrap();
                    let restored = request(restore).unwrap();
                    assert_eq!(restored["published"], json!(published));
                    id = restored["id"].as_u64().unwrap();
                    fixture.1 = Some(id);
                }
                if checkpointed {
                    let step = recovery.join(format!("creating-{round}-{}.json", published.len()));
                    request(json!({"command":"save_cached_managed_profile_graph_checkpoint", "id":id, "path":step, "published":published, "creating":true})).unwrap();
                    request(json!({"command":"release_cached_managed_profile_graph", "id":id}))
                        .unwrap();
                    let restored = request(json!({"command":"restore_cached_managed_profile_graph_checkpoint", "path":step, "kind":"creating"})).unwrap();
                    assert_eq!(restored["checkpoint_phase"], "creating");
                    assert_eq!(restored["published"], json!(published));
                    id = restored["id"].as_u64().unwrap();
                    fixture.1 = Some(id);
                }
            }
            request(json!({"command":"verify_cached_managed_profile_graph","id":id,"published":published})).unwrap();
            if checkpointed {
                request(json!({"command":"save_cached_managed_profile_graph_checkpoint", "id":id, "path":published_path, "published":published})).unwrap();
                request(json!({"command":"release_cached_managed_profile_graph", "id":id}))
                    .unwrap();
                let restored = request(json!({"command":"restore_cached_managed_profile_graph_checkpoint", "path":published_path, "kind":"published"})).unwrap();
                assert_eq!(restored["published"], json!(published));
                assert_eq!(restored["checkpoint_phase"], "published");
                id = restored["id"].as_u64().unwrap();
                fixture.1 = Some(id);
            }
            let commit_input = |id| json!({"command":"commit_cached_managed_profile_graph","id":id,"published":published,"checkpoint": if checkpointed {json!(commit_path)} else {Value::Null}});
            let committed = request(commit_input(id)).unwrap();
            assert_eq!(committed["cache_changed"], synchronized && round == 0);
            assert_eq!(request(commit_input(id)).unwrap(), committed);
            if checkpointed {
                assert!(request(json!({"command":"save_cached_managed_profile_graph_checkpoint","id":id,"path":recovery.join("invalid-prepared.json")})).is_err());
                assert!(request(json!({"command":"save_cached_managed_profile_graph_checkpoint","id":id,"path":recovery.join("invalid-publishing.json"),"published":published,"publishing":true})).is_err());
                if synchronized && round == 0 {
                    // Restore the fixture's original pointer state to exercise Pending import.
                    let current = cache.join("remote-cache.json");
                    let parked = cache.join("parked-remote-cache.json");
                    std::fs::rename(&current, &parked).unwrap();
                    let pending = request(json!({"command":"restore_cached_managed_profile_graph_checkpoint", "path":commit_path, "kind":"cache_commit"})).unwrap();
                    assert_eq!(pending["checkpoint_phase"], "pending");
                    assert_eq!(pending["published"], json!(published));
                    let pending_id = pending["id"].as_u64().unwrap();
                    let verified = request(json!({"command":"verify_cached_managed_profile_graph", "id":pending_id, "published":published})).unwrap();
                    assert_eq!(verified, json!({"valid":true}));
                    request(
                        json!({"command":"release_cached_managed_profile_graph", "id":pending_id}),
                    )
                    .unwrap();
                    std::fs::rename(&parked, &current).unwrap();
                }
                request(json!({"command":"release_cached_managed_profile_graph", "id":id}))
                    .unwrap();
                let restored = request(json!({"command":"restore_cached_managed_profile_graph_checkpoint", "path":commit_path, "kind":"cache_commit"})).unwrap();
                assert_eq!(restored["checkpoint_phase"], "committed");
                assert_eq!(restored["published"], json!(published));
                id = restored["id"].as_u64().unwrap();
                fixture.1 = Some(id);
                assert_eq!(request(commit_input(id)).unwrap(), committed);
                assert!(request(json!({"command":"restore_cached_managed_profile_graph_checkpoint", "path":commit_path, "kind":"prepared"})).is_err());
                assert!(request(json!({"command":"commit_cached_managed_profile_graph", "id":id, "published":published, "checkpoint":published_path})).is_err());
            }
            assert_eq!(request(json!({"command":"verify_cached_managed_profile_graph","id":id,"published":published})).unwrap()["binding"], committed["binding"]);
            assert!(
                request(
                    json!({"command":"verify_cached_managed_profile_graph","id":id,"restored":[]})
                )
                .is_err()
            );
            assert!(request(json!({"command":"verify_cached_managed_profile_graph","id":id,"published":published,"restored":[]})).is_err());
            let rollback_path = recovery.join(format!("restoring-{round}.json"));
            if checkpointed {
                let save = json!({"command":"save_cached_managed_profile_graph_checkpoint","id":id,"path":rollback_path,"published":published,"restoring":true});
                let mut ambiguous = save.clone();
                ambiguous["creating"] = json!(true);
                assert!(request(ambiguous).is_err());
                assert!(!rollback_path.exists());
                request(save.clone()).unwrap();
                request(save).unwrap();
                assert!(
                    request(
                        json!({"command":"verify_cached_managed_profile_graph_rollback","id":id})
                    )
                    .is_err()
                );
                assert!(request(commit_input(id)).is_err());
                assert!(request(json!({"command":"save_cached_managed_profile_graph_checkpoint","id":id,"path":recovery.join("other-restoring.json"),"published":published,"restoring":true})).is_err());
            }
            for file in &published {
                std::fs::remove_file(file["path"].as_str().unwrap()).unwrap();
                if checkpointed {
                    request(json!({"command":"release_cached_managed_profile_graph","id":id}))
                        .unwrap();
                    let restored = request(json!({"command":"restore_cached_managed_profile_graph_checkpoint","path":rollback_path,"kind":"restoring"})).unwrap();
                    assert_eq!(restored["checkpoint_phase"], "restoring");
                    assert_eq!(restored["published"], json!(published));
                    id = restored["id"].as_u64().unwrap();
                    fixture.1 = Some(id);
                    assert!(request(commit_input(id)).is_err());
                    request(json!({"command":"save_cached_managed_profile_graph_checkpoint","id":id,"path":rollback_path,"published":[],"restoring":true})).unwrap();
                }
            }
            if checkpointed {
                assert_eq!(
                    request(
                        json!({"command":"verify_cached_managed_profile_graph_rollback","id":id})
                    )
                    .unwrap(),
                    json!({"valid":true})
                );
            }
            assert_eq!(
                request(
                    json!({"command":"verify_cached_managed_profile_graph","id":id,"restored":[]})
                )
                .unwrap()["binding"],
                committed["original_binding"]
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
            request(json!({"command":"release_cached_managed_profile_graph","id":id})).unwrap();
            assert!(
                request(json!({"command":"verify_cached_managed_profile_graph","id":id})).is_err()
            );
            request(json!({"command":"release_cached_managed_profile_graph","id":id})).unwrap();
            fixture.1 = None;
        }
    }
}
