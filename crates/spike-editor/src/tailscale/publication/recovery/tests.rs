use super::*;
use crate::runtime::editor_storage::fixtures::Fixture;
use crate::tailscale::publication::{
    PreparedPublication, RuntimeActivatedRecord, RuntimeActivationDecisionRecord, creations, files,
    tests::{
        self, PublicationHarness, discarded, journal_path, prepared_fixture, read_journal_records,
        released,
    },
};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt, PermissionsExt, symlink};

#[tokio::test]
async fn restart_inspection_classifies_prepared_copy_creations_without_adoption() {
    copy_lifecycle(CopyOutcome::Rollback).await;
}

#[tokio::test]
async fn inactive_copy_save_is_durable_and_cannot_be_rolled_back() {
    copy_lifecycle(CopyOutcome::Save).await;
}

#[tokio::test]
async fn current_copy_decision_precedes_identity_admission() {
    copy_lifecycle(CopyOutcome::Activate).await;
}

#[tokio::test]
async fn unpublished_copy_cleanup_removes_only_recorded_materials() {
    copy_lifecycle(CopyOutcome::Discard(CopyDiscard::Prepared)).await;
}

#[tokio::test]
async fn unpublished_copy_cleanup_resumes_a_durable_partial_discard() {
    copy_lifecycle(CopyOutcome::Discard(CopyDiscard::Interrupted)).await;
}

#[tokio::test]
async fn unpublished_sealed_copy_cleanup_removes_all_recorded_staging() {
    copy_lifecycle(CopyOutcome::Discard(CopyDiscard::Sealed)).await;
}

#[tokio::test]
async fn unpublished_sealed_copy_cleanup_resumes_partial_staging_or_identity_removal() {
    for case in [
        CopyDiscard::SealedInterrupted,
        CopyDiscard::SealedIdentityRemoved,
    ] {
        copy_lifecycle(CopyOutcome::Discard(case)).await;
    }
}

#[tokio::test]
async fn unpublished_sealed_copy_cleanup_rejects_foreign_backup_and_unbound_decision() {
    for case in [
        CopyDiscard::SealedForeign,
        CopyDiscard::SealedInvalidDecision,
    ] {
        copy_lifecycle(CopyOutcome::Discard(case)).await;
    }
}

#[tokio::test]
async fn unpublished_sealed_copy_cleanup_rejects_missing_or_shared_staging() {
    for case in [CopyDiscard::SealedMissing, CopyDiscard::SealedShared] {
        copy_lifecycle(CopyOutcome::Discard(case)).await;
    }
}

#[tokio::test]
async fn unpublished_copy_cleanup_rejects_changed_or_published_materials() {
    for case in [
        CopyDiscard::Missing,
        CopyDiscard::Foreign,
        CopyDiscard::Published,
        CopyDiscard::SourceChanged,
        CopyDiscard::Shared,
    ] {
        copy_lifecycle(CopyOutcome::Discard(case)).await;
    }
}

enum CopyOutcome {
    Rollback,
    Save,
    Activate,
    Discard(CopyDiscard),
}

enum CopyDiscard {
    Prepared,
    Interrupted,
    Missing,
    Foreign,
    Published,
    SourceChanged,
    Shared,
    Sealed,
    SealedInterrupted,
    SealedIdentityRemoved,
    SealedForeign,
    SealedInvalidDecision,
    SealedMissing,
    SealedShared,
}

async fn copy_lifecycle(outcome: CopyOutcome) {
    use crate::named_tunnel::editor::ProxyDraftMutation;
    use crate::named_tunnel::sources::BoundNamedTunnelProxyDraft;
    use EditorTailscaleJournalState::*;
    let fixture = Fixture::new();
    let (mut storage, old_identity, mut old_stage, _, owner, _) = prepared_fixture(&fixture).await;
    let original = "[Proxy]\nOriginal = tailscale,section-name=Original\n[Tailscale Original]\n#!include Tunnel.conf #!MACOS-ONLY\n[Rule]\nFINAL,DIRECT\n";
    std::fs::write(&owner, original).unwrap();
    std::fs::write(
        owner.parent().unwrap().join("Tunnel.conf"),
        "[Tailscale Original]\ninteractive-login=true\ncontrol-url=https://control.example.test\n",
    )
    .unwrap();
    if matches!(outcome, CopyOutcome::Discard(_)) {
        std::fs::write(
            owner.parent().unwrap().join("Tunnel.conf"),
            "[Tailscale Original]\n#!include Realm.conf\ninteractive-login=true\n",
        )
        .unwrap();
        std::fs::write(
            owner.parent().unwrap().join("Realm.conf"),
            "[Tailscale Original]\ncontrol-url=https://control.example.test\n",
        )
        .unwrap();
    }
    let entry = crate::profile::proxy_profile_entries(original)
        .unwrap()
        .remove(0);
    let prepared = crate::unlink::transaction::prepare_copied_named_tunnel_proxy_graph(
        &owner,
        &owner,
        &fixture.parent.join("copy-cache"),
        None,
        entry.definition.unwrap(),
    )
    .await
    .unwrap();
    let save = std::sync::Arc::new(prepared.graph)
        .prepare_node_save(BoundNamedTunnelProxyDraft {
            profile_path: owner.clone(),
            proxy_path: owner.clone(),
            installed_dir: None,
            expected_binding: prepared.sources.sources.binding,
            mutation: ProxyDraftMutation::Duplicate {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                name: "Copy".into(),
                definition: prepared.definition,
            },
            tunnel_sources: Vec::new(),
            acknowledge_shared_references: false,
        })
        .await
        .unwrap();
    old_stage.discard().unwrap();
    drop(old_identity);
    let (identity, mut staged) = tests::stage_identity(
        &storage,
        &fixture.active.state_dir,
        &owner,
        save.candidate_profile(),
        &save.plan().edit.name,
    );
    let document = &save.plan().new_documents[0];
    let candidate = document.path.with_extension("candidate");
    let private = |path: &std::path::Path, source: &str| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        std::io::Write::write_all(&mut file, source.as_bytes()).unwrap();
    };
    let creation_inputs = save
        .plan()
        .new_documents
        .iter()
        .map(|doc| {
            let path = doc.path.with_extension("candidate");
            private(&path, &doc.source);
            files::EditorTailscaleCandidateFile {
                target: doc.path.clone(),
                path,
            }
        })
        .collect::<Vec<_>>();
    let files = creations::SealedCreations::seal(&save, &creation_inputs).unwrap();
    let guards = files.checkpoint_guards().unwrap();
    let replacement_plan = save.replacement_file_plan();
    let stage_replacements = |restore: bool| {
        save.plan()
            .edit
            .documents
            .iter()
            .filter(|doc| doc.original != doc.source)
            .map(|doc| {
                let path = doc
                    .path
                    .with_extension(if restore { "restore" } else { "replacement" });
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                    .unwrap();
                std::io::Write::write_all(
                    &mut file,
                    if restore {
                        doc.original.as_bytes()
                    } else {
                        doc.source.as_bytes()
                    },
                )
                .unwrap();
                files::EditorTailscaleCandidateFile {
                    target: doc.path.clone(),
                    path,
                }
            })
            .collect::<Vec<_>>()
    };
    let candidate_inputs = stage_replacements(false);
    let restore_inputs = stage_replacements(true);
    let replacements = files::SealedFiles::seal(&replacement_plan, &candidate_inputs).unwrap();
    let restores = files::SealedFiles::seal_restore(&replacement_plan, &restore_inputs).unwrap();
    let mut journal = PreparedPublication::create_copy(
        &fixture.active.state_dir,
        &staged,
        identity.scope_digest(),
        &"1".repeat(32),
        &save,
        &guards,
    )
    .unwrap();
    journal.populate().unwrap();
    if let CopyOutcome::Discard(case) = outcome {
        let sealed = matches!(
            case,
            CopyDiscard::Sealed
                | CopyDiscard::SealedInterrupted
                | CopyDiscard::SealedIdentityRemoved
                | CopyDiscard::SealedForeign
                | CopyDiscard::SealedInvalidDecision
                | CopyDiscard::SealedMissing
                | CopyDiscard::SealedShared
        );
        if sealed {
            journal
                .checkpoint_copy_files(&"1".repeat(32), &save, &guards, &replacements, &restores)
                .unwrap();
        }
        assert_eq!(creation_inputs.len(), 2);
        let id = journal.id.clone();
        let journal_path = journal_path(&fixture, &id);
        let pending_path = fixture
            .active
            .state_dir
            .join("tailscale/pending-v1")
            .join(format!("{}.state", staged.id().unwrap()));
        assert_eq!(held(&fixture), InUse);
        drop(journal);
        assert!(released(&fixture)[0].can_discard_unpublished);
        let accepted = matches!(
            case,
            CopyDiscard::Prepared
                | CopyDiscard::Interrupted
                | CopyDiscard::Sealed
                | CopyDiscard::SealedInterrupted
                | CopyDiscard::SealedIdentityRemoved
        );
        match case {
            CopyDiscard::Prepared | CopyDiscard::Sealed => {}
            CopyDiscard::Interrupted
            | CopyDiscard::SealedInterrupted
            | CopyDiscard::SealedIdentityRemoved
            | CopyDiscard::SealedInvalidDecision => {
                let bytes = std::fs::read(&journal_path).unwrap();
                let decoded = decode(&bytes, &id).unwrap();
                let record = &decoded.record;
                let decision = DiscardUnpublishedRecord {
                    phase: "discard_unpublished".into(),
                    id: id.clone(),
                    prepared_sha256: hex::encode(Sha256::digest(
                        serde_json::to_vec(record).unwrap(),
                    )),
                    checkpoint_sha256: decoded.checkpoint.as_ref().map(|checkpoint| {
                        if matches!(case, CopyDiscard::SealedInvalidDecision) {
                            "0".repeat(64)
                        } else {
                            hex::encode(Sha256::digest(serde_json::to_vec(checkpoint).unwrap()))
                        }
                    }),
                };
                let mut writer = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&journal_path)
                    .unwrap();
                std::io::Write::write_all(&mut writer, b"\n").unwrap();
                std::io::Write::write_all(&mut writer, &serde_json::to_vec(&decision).unwrap())
                    .unwrap();
                writer.sync_all().unwrap();
                if matches!(case, CopyDiscard::SealedInvalidDecision) {
                    assert_eq!(state(&fixture), InvalidJournal);
                } else {
                    std::fs::remove_file(&candidate).unwrap();
                    if sealed {
                        std::fs::remove_file(&candidate_inputs[0].path).unwrap();
                        std::fs::remove_file(&restore_inputs[0].path).unwrap();
                    }
                    if matches!(case, CopyDiscard::SealedIdentityRemoved) {
                        std::fs::remove_file(&pending_path).unwrap();
                    }
                    assert_eq!(state(&fixture), OriginalSources);
                }
            }
            CopyDiscard::SealedForeign => {
                let path = &restore_inputs[0].path;
                let contents = std::fs::read_to_string(path).unwrap();
                std::fs::rename(path, path.with_extension("foreign-backup")).unwrap();
                private(path, &contents);
            }
            CopyDiscard::SealedMissing => std::fs::remove_file(&restore_inputs[0].path).unwrap(),
            CopyDiscard::Missing => std::fs::remove_file(&candidate).unwrap(),
            CopyDiscard::Foreign => {
                std::fs::rename(&candidate, candidate.with_extension("foreign-old")).unwrap();
                private(&candidate, &document.source);
            }
            CopyDiscard::Published => {
                std::fs::rename(&candidate, &document.path).unwrap();
            }
            CopyDiscard::SourceChanged => std::fs::write(&owner, "changed").unwrap(),
            CopyDiscard::Shared | CopyDiscard::SealedShared => {
                let bytes = std::fs::read(&journal_path).unwrap();
                let mut decoded = decode(&bytes, &id).unwrap();
                decoded.record.id = "2".repeat(32);
                decoded.record.staged.id = "3".repeat(32);
                if sealed {
                    decoded.record.creations.clear();
                    decoded.checkpoint.as_mut().unwrap().id = decoded.record.id.clone();
                }
                let other = journal_path.with_file_name(format!("{}.json", decoded.record.id));
                let mut bytes = serde_json::to_vec(&decoded.record).unwrap();
                if let Some(checkpoint) = decoded.checkpoint {
                    bytes.push(b'\n');
                    bytes.extend(serde_json::to_vec(&checkpoint).unwrap());
                }
                assert!(decode(&bytes, &decoded.record.id).is_ok());
                std::fs::write(&other, bytes).unwrap();
                std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        let before_journal = std::fs::read(&journal_path).unwrap();
        let before_pending = std::fs::read(&pending_path).ok();
        let before_owner = std::fs::read(&owner).unwrap();
        let before_creation = std::fs::read(&candidate).ok();
        let before_target = std::fs::read(&document.path).ok();
        let before_staging = candidate_inputs
            .iter()
            .chain(&restore_inputs)
            .map(|input| (input.path.clone(), std::fs::read(&input.path).ok()))
            .collect::<Vec<_>>();
        let eligible = inspect_all(&fixture.active.state_dir, &CancellationToken::new())
            .unwrap()
            .into_iter()
            .find(|inspection| inspection.id == id)
            .unwrap()
            .can_discard_unpublished;
        assert_eq!(eligible, accepted);
        let result = discard_unpublished(&fixture.active.state_dir, &id, &CancellationToken::new());
        if accepted {
            assert!(result.unwrap());
            assert!(!journal_path.exists());
            assert!(!pending_path.exists());
            assert!(!candidate.exists());
            assert!(!document.path.exists());
            for input in &creation_inputs {
                assert!(!input.path.exists());
                assert!(!input.target.exists());
            }
            assert!(!discarded(&fixture, &id));
        } else {
            assert!(result.is_err());
            assert_eq!(std::fs::read(&journal_path).unwrap(), before_journal);
            assert_eq!(std::fs::read(&pending_path).ok(), before_pending);
            assert_eq!(std::fs::read(&candidate).ok(), before_creation);
            assert_eq!(std::fs::read(&document.path).ok(), before_target);
            for (path, contents) in &before_staging {
                assert_eq!(&std::fs::read(path).ok(), contents);
            }
        }
        assert_eq!(std::fs::read(&owner).unwrap(), before_owner);
        for input in candidate_inputs.iter().chain(&restore_inputs) {
            if accepted && sealed {
                assert!(!input.path.exists(), "Recorded staging must be removed");
            } else if !sealed {
                assert!(input.path.exists(), "Unrecorded staging must be retained");
            }
        }
        return;
    }
    journal
        .checkpoint_copy_files(&"1".repeat(32), &save, &guards, &replacements, &restores)
        .unwrap();
    journal
        .checkpoint_copy_files(&"1".repeat(32), &save, &guards, &replacements, &restores)
        .unwrap();
    let token = journal.begin_file_publication(&"1".repeat(32)).unwrap();
    assert_eq!(
        journal.begin_file_publication(&"1".repeat(32)).unwrap(),
        token
    );
    assert_eq!(held(&fixture), InUse);
    let path = journal_path(&fixture, journal.id().unwrap());
    let (bytes, records) = read_journal_records(&path);
    assert_eq!(records.len(), 3);
    let header = &records[0];
    assert_eq!(header["version"], 2);
    assert_eq!(records[1]["phase"], "files_sealed");
    assert_eq!(records[2]["phase"], "publishing");
    assert!(decode(&bytes, header["id"].as_str().unwrap()).is_ok());
    let mut unsupported = bytes.clone();
    unsupported.extend_from_slice(b"\n{}");
    assert!(decode(&unsupported, header["id"].as_str().unwrap()).is_err());
    assert!(header["creations"][0].get("original_mode").is_none());
    assert!(
        !String::from_utf8(bytes.clone())
            .unwrap()
            .contains("interactive-login")
    );
    drop(journal);
    assert_eq!(state(&fixture), OriginalSources);
    assert!(
        !inspect_all(&fixture.active.state_dir, &CancellationToken::new()).unwrap()[0]
            .can_discard_unpublished
    );
    assert!(
        discard_unpublished(
            &fixture.active.state_dir,
            header["id"].as_str().unwrap(),
            &CancellationToken::new()
        )
        .is_err()
    );
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert!(candidate.exists());
    let root = save
        .plan()
        .edit
        .documents
        .iter()
        .find(|document| document.original != document.source)
        .unwrap();
    std::fs::write(&root.path, &root.source).unwrap();
    assert_eq!(state(&fixture), SourceChanged);
    std::fs::write(&root.path, &root.original).unwrap();
    assert_eq!(state(&fixture), OriginalSources);
    let root_original = root.path.with_extension("inspection-original");
    std::fs::rename(&root.path, &root_original).unwrap();
    std::fs::rename(&candidate_inputs[0].path, &root.path).unwrap();
    assert_eq!(state(&fixture), MixedSources);
    std::fs::rename(&candidate, &document.path).unwrap();
    assert_eq!(state(&fixture), CandidateSourcesUnconfirmed);
    let owned = document.path.with_extension("owned");
    std::fs::rename(&document.path, &owned).unwrap();
    private(&document.path, &document.source);
    assert_eq!(state(&fixture), SourceChanged);
    std::fs::remove_file(&document.path).unwrap();
    std::fs::rename(&owned, &document.path).unwrap();
    assert_eq!(state(&fixture), CandidateSourcesUnconfirmed);
    std::fs::rename(&root.path, &candidate_inputs[0].path).unwrap();
    std::fs::rename(&root_original, &root.path).unwrap();
    assert_eq!(state(&fixture), MixedSources);
    std::fs::rename(&document.path, &candidate).unwrap();
    assert_eq!(state(&fixture), OriginalSources);
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(std::fs::read_to_string(&owner).unwrap(), original);
    let held_candidate = candidate.with_extension("held");
    std::fs::rename(&candidate, &held_candidate).unwrap();
    assert_eq!(state(&fixture), SourceChanged);
    std::fs::rename(&held_candidate, &candidate).unwrap();
    assert_eq!(state(&fixture), OriginalSources);
    std::fs::remove_file(path).unwrap();
    let mut registered_journal = PreparedPublication::create_copy(
        &fixture.active.state_dir,
        &staged,
        identity.scope_digest(),
        &"1".repeat(32),
        &save,
        &guards,
    )
    .unwrap();
    registered_journal.populate().unwrap();
    registered_journal
        .checkpoint_copy_files(&"1".repeat(32), &save, &guards, &replacements, &restores)
        .unwrap();
    registered_journal
        .begin_file_publication(&"1".repeat(32))
        .unwrap();
    let held_original = owner.with_extension("held-original");
    std::fs::rename(&owner, &held_original).unwrap();
    std::fs::rename(&candidate_inputs[0].path, &owner).unwrap();
    std::fs::rename(&candidate, &document.path).unwrap();
    let mut registration =
        crate::runtime::outbound::tailscale::publication::registration::Registration::create(
            &fixture.active.state_dir,
            &hex::encode(identity.scope_digest()),
            registered_journal.id().unwrap(),
        )
        .unwrap();
    registration.populate(&staged).unwrap();
    registered_journal
        .publish_copy_registration(&mut registration, &save, &files, &replacements)
        .unwrap();
    let registered_path = journal_path(&fixture, registered_journal.id().unwrap());
    let (registered_bytes, registered_records) = read_journal_records(&registered_path);
    assert_eq!(registered_records.len(), 4);
    assert_eq!(registered_records[3]["phase"], "identity_prepared");
    let mut unsupported = registered_bytes.clone();
    unsupported.extend_from_slice(b"\n{}");
    assert!(decode(&unsupported, registered_journal.id().unwrap()).is_err());
    let candidate_digest = hex::encode(Sha256::digest(
        serde_json::to_vec(save.candidate_profile()).unwrap(),
    ));
    std::fs::rename(&document.path, &candidate).unwrap();
    assert!(
        registered_journal
            .prepare_copy_runtime_commit(
                &registration,
                &save,
                &files,
                &replacements,
                1,
                &candidate_digest,
            )
            .is_err()
    );
    assert_eq!(std::fs::read(&registered_path).unwrap(), registered_bytes);
    std::fs::rename(&candidate, &document.path).unwrap();
    let intent = registered_journal
        .prepare_copy_runtime_commit(
            &registration,
            &save,
            &files,
            &replacements,
            1,
            &candidate_digest,
        )
        .unwrap();
    assert_eq!(
        registered_journal
            .prepare_copy_runtime_commit(
                &registration,
                &save,
                &files,
                &replacements,
                1,
                &candidate_digest,
            )
            .unwrap(),
        intent
    );
    assert!(
        registered_journal
            .prepare_copy_runtime_commit(
                &registration,
                &save,
                &files,
                &replacements,
                2,
                &candidate_digest,
            )
            .is_err()
    );
    let (committed_bytes, committed_records) = read_journal_records(&registered_path);
    assert_eq!(committed_records.len(), 5);
    assert_eq!(committed_records[4]["phase"], "runtime_commit_prepared");
    assert_eq!(committed_records[4]["intent"], intent);
    let mut unsupported = committed_bytes.clone();
    unsupported.extend_from_slice(b"\n{}");
    assert!(decode(&unsupported, registered_journal.id().unwrap()).is_err());
    let handoff = registration.prepare_previous_runtime_handoff().unwrap();
    let replacement_plan = save.replacement_file_plan();
    let check = || {
        files.published_sources()?;
        replacements.published_sources(&replacement_plan)?;
        restores.verify_staging_only(&replacement_plan)?;
        Ok(())
    };
    std::fs::rename(&document.path, &candidate).unwrap();
    assert!(
        registered_journal
            .exchange_registration_selection(
                &mut registration,
                &handoff,
                &replacement_plan,
                &replacements,
                &check,
            )
            .is_err()
    );
    assert_eq!(std::fs::read(&registered_path).unwrap(), committed_bytes);
    std::fs::rename(&candidate, &document.path).unwrap();
    assert_eq!(
        registered_journal
            .exchange_registration_selection(
                &mut registration,
                &handoff,
                &replacement_plan,
                &replacements,
                &check,
            )
            .unwrap(),
        intent
    );
    assert_eq!(
        registered_journal
            .exchange_registration_selection(
                &mut registration,
                &handoff,
                &replacement_plan,
                &replacements,
                &check,
            )
            .unwrap(),
        intent
    );
    let (exchanged_bytes, exchanged_records) = read_journal_records(&registered_path);
    assert_eq!(exchanged_records.len(), 6);
    assert_eq!(exchanged_records[5]["phase"], "selection_exchange_prepared");
    let mut unsupported = exchanged_bytes.clone();
    unsupported.extend_from_slice(b"\n{}");
    assert!(decode(&unsupported, registered_journal.id().unwrap()).is_err());
    if matches!(outcome, CopyOutcome::Activate) {
        let config = crate::runtime::outbound::tailscale::config_from_profile(
            save.candidate_profile(),
            &save.plan().edit.name,
        )
        .unwrap();
        assert!(
            config
                .with_registered_identity(&owner, &fixture.active.state_dir)
                .is_err()
        );
        std::fs::rename(&document.path, &candidate).unwrap();
        assert!(
            registered_journal
                .decide_copy_runtime_activation(
                    &mut registration,
                    &handoff,
                    &save,
                    (&files, &replacements),
                    (&owner, 1),
                    &check,
                )
                .is_err()
        );
        assert!(!registered_journal.has_save_decision());
        assert_eq!(std::fs::read(&registered_path).unwrap(), exchanged_bytes);
        std::fs::rename(&candidate, &document.path).unwrap();
        assert_eq!(
            registered_journal
                .decide_copy_runtime_activation(
                    &mut registration,
                    &handoff,
                    &save,
                    (&files, &replacements),
                    (&owner, 1),
                    &check,
                )
                .unwrap(),
            intent
        );
        assert_eq!(
            registered_journal
                .decide_copy_runtime_activation(
                    &mut registration,
                    &handoff,
                    &save,
                    (&files, &replacements),
                    (&owner, 1),
                    &check,
                )
                .unwrap(),
            intent
        );
        assert!(registered_journal.has_save_decision());
        assert!(
            config
                .with_registered_identity(&owner, &fixture.active.state_dir)
                .is_err()
        );
        registered_journal
            .finalize_copy_runtime_identity(
                &mut registration,
                &handoff,
                &save,
                (&files, &replacements),
            )
            .unwrap();
        assert!(
            config
                .with_registered_identity(&owner, &fixture.active.state_dir)
                .is_ok()
        );
        assert!(registration.rollback().is_err());
        let (decided_bytes, records) = read_journal_records(&registered_path);
        assert_eq!(records.len(), 7);
        assert_eq!(records[6]["phase"], "runtime_activation_decided");
        let decision: RuntimeActivationDecisionRecord =
            serde_json::from_value(records[6].clone()).unwrap();
        let receipt = RuntimeActivatedRecord {
            phase: "runtime_activated".into(),
            id: decision.id.clone(),
            preview: decision.preview.clone(),
            intent: decision.intent.clone(),
            decision_sha256: hex::encode(Sha256::digest(serde_json::to_vec(&decision).unwrap())),
            active_profile: owner.clone(),
            active_revision: decision.target_revision,
            candidate_profile_sha256: decision.candidate_profile_sha256.clone(),
        };
        let mut receipt_bytes = decided_bytes.clone();
        receipt_bytes.push(b'\n');
        receipt_bytes.extend(serde_json::to_vec(&receipt).unwrap());
        let decoded = decode(&receipt_bytes, registered_journal.id().unwrap()).unwrap();
        assert!(decoded.runtime_activated.is_some());
        drop(registered_journal);
        assert_eq!(state(&fixture), RuntimeActivationUnconfirmed);
        assert_eq!(std::fs::read(&registered_path).unwrap(), decided_bytes);
        // Simulated receipt validates restart metadata, not a runtime swap.
        std::fs::write(&registered_path, &receipt_bytes).unwrap();
        assert_eq!(state(&fixture), RuntimeActivatedUnconfirmed);
        assert_eq!(std::fs::read(&registered_path).unwrap(), receipt_bytes);
        std::fs::remove_file(registered_path).unwrap();
        drop(registration);
        drop(handoff);
        staged.discard().unwrap();
        drop(identity);
        storage.cleanup().unwrap();
        return;
    }
    if matches!(outcome, CopyOutcome::Save) {
        let active = fixture.parent.join("Active.conf");
        let active_text = "[Rule]\nFINAL,DIRECT\n";
        std::fs::write(&active, active_text).unwrap();
        let config = crate::runtime::outbound::tailscale::config_from_profile(
            save.candidate_profile(),
            &save.plan().edit.name,
        )
        .unwrap();
        assert!(
            config
                .with_registered_identity(&owner, &fixture.active.state_dir)
                .is_err()
        );
        std::fs::rename(&document.path, &candidate).unwrap();
        assert!(
            registered_journal
                .commit_copy_save_only(
                    &mut registration,
                    &handoff,
                    &save,
                    (&files, &replacements),
                    (&active, 1),
                    &check,
                )
                .is_err()
        );
        assert!(!registered_journal.has_save_decision());
        assert_eq!(std::fs::read(&registered_path).unwrap(), exchanged_bytes);
        std::fs::rename(&candidate, &document.path).unwrap();
        assert_eq!(
            registered_journal
                .commit_copy_save_only(
                    &mut registration,
                    &handoff,
                    &save,
                    (&files, &replacements),
                    (&active, 1),
                    &check,
                )
                .unwrap(),
            intent
        );
        assert!(registered_journal.has_save_decision());
        assert!(registration.rollback().is_err());
        let (saved_bytes, records) = read_journal_records(&registered_path);
        assert_eq!(records.len(), 7);
        assert_eq!(records[6]["phase"], "save_only_committed");
        assert!(
            config
                .with_registered_identity(&owner, &fixture.active.state_dir)
                .is_ok()
        );
        assert_eq!(std::fs::read_to_string(&active).unwrap(), active_text);
        drop(registered_journal);
        assert_eq!(state(&fixture), SaveCommitUnconfirmed);
        assert_eq!(std::fs::read(&registered_path).unwrap(), saved_bytes);
        std::fs::remove_file(registered_path).unwrap();
        drop(registration);
        drop(handoff);
        staged.discard().unwrap();
        drop(identity);
        storage.cleanup().unwrap();
        return;
    }
    drop(registered_journal);
    assert_eq!(state(&fixture), SelectionExchangeUnconfirmed);
    assert_eq!(std::fs::read(&registered_path).unwrap(), exchanged_bytes);
    std::fs::rename(&held_original, &owner).unwrap();
    std::fs::rename(&document.path, &candidate).unwrap();
    assert_eq!(state(&fixture), SelectionExchangeUnconfirmed);
    std::fs::remove_file(&candidate).unwrap();
    assert_eq!(state(&fixture), SourceChanged);
    std::fs::remove_file(registered_path).unwrap();
    registration.rollback().unwrap();
    registration.discard().unwrap();
    staged.discard().unwrap();
    drop(identity);
    storage.cleanup().unwrap();
}

#[tokio::test]
async fn restart_inspection_validates_file_checkpoint_schema_without_adopting_files() {
    use EditorTailscaleJournalState::*;
    let mut h = PublicationHarness::new().await;
    h.seal_files();
    let preview = "1".repeat(32);
    h.open_journal(&preview);
    let base_length = h.journal.as_ref().unwrap().bytes.len();
    h.checkpoint_files(&preview);
    let path = h.journal_path();
    let full = std::fs::read(&path).unwrap();
    let token = h.begin_file_publication(&preview);
    let transitioned = std::fs::read(&path).unwrap();
    h.journal = None;
    assert_eq!(state(&h.fixture), OriginalSources);
    let checkpoint: serde_json::Value = serde_json::from_slice(&full[base_length..]).unwrap();
    for mutation in [
        "phase",
        "id",
        "preview",
        "plan",
        "extra",
        "missing",
        "duplicate",
        "role",
        "path",
        "permissions",
        "alias",
        "original-inode",
        "directory",
        "truncated",
        "trailing",
    ] {
        let mut value = checkpoint.clone();
        match mutation {
            "phase" => value["phase"] = "published".into(),
            "id" => value["id"] = "2".repeat(32).into(),
            "preview" => value["preview"] = "2".repeat(32).into(),
            "plan" => value["plan_sha256"] = "2".repeat(64).into(),
            "extra" => value["extra"] = true.into(),
            "missing" => value["restores"] = serde_json::json!([]),
            "duplicate" => {
                let item = value["candidates"][0].clone();
                value["candidates"].as_array_mut().unwrap().push(item);
            }
            "role" => value["restores"][0]["sha256"] = value["candidates"][0]["sha256"].clone(),
            "path" => value["candidates"][0]["path"] = "relative.conf".into(),
            "permissions" => value["restores"][0]["mode"] = (libc::S_IFREG | 0o644).into(),
            "alias" => value["restores"][0]["path"] = value["candidates"][0]["path"].clone(),
            "original-inode" => {
                let record: PreparedRecord = serde_json::from_slice(&full[..base_length]).unwrap();
                value["restores"][0]["inode"] =
                    serde_json::to_value(record.sources[0].original_identity).unwrap();
            }
            "directory" => value["restores"][0]["directory_inode"] = serde_json::json!([0, 0]),
            "truncated" | "trailing" => {}
            _ => unreachable!(),
        }
        let mut bytes = full[..base_length].to_vec();
        bytes.push(b'\n');
        bytes.extend(serde_json::to_vec(&value).unwrap());
        if mutation == "truncated" {
            bytes.pop();
        }
        if mutation == "trailing" {
            bytes.extend(b"\n{}");
        }
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(state(&h.fixture), InvalidJournal, "accepted {mutation}");
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
    std::fs::write(&path, &full).unwrap();
    let transition: serde_json::Value =
        serde_json::from_slice(&transitioned[full.len()..]).unwrap();
    assert_eq!(transition["token"].as_str(), Some(token.as_str()));
    for mutation in [
        "phase",
        "id",
        "preview",
        "plan",
        "token",
        "extra",
        "truncated",
        "trailing",
    ] {
        let mut value = transition.clone();
        match mutation {
            "phase" => value["phase"] = "committed".into(),
            "id" => value["id"] = "2".repeat(32).into(),
            "preview" => value["preview"] = "2".repeat(32).into(),
            "plan" => value["plan_sha256"] = "2".repeat(64).into(),
            "token" => value["token"] = "not-a-token".into(),
            "extra" => value["extra"] = true.into(),
            "truncated" | "trailing" => {}
            _ => unreachable!(),
        }
        let mut bytes = full.clone();
        bytes.push(b'\n');
        bytes.extend(serde_json::to_vec(&value).unwrap());
        if mutation == "truncated" {
            bytes.pop();
        }
        if mutation == "trailing" {
            bytes.extend(b"\n{}");
        }
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(
            state(&h.fixture),
            InvalidJournal,
            "accepted publication {mutation}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
    std::fs::write(&path, &transitioned).unwrap();
    assert_eq!(state(&h.fixture), OriginalSources);
    std::fs::write(&h.owner, &h.plan.documents[0].source).unwrap();
    assert_eq!(state(&h.fixture), SourceChanged);
    // Persisted metadata is not a retained descriptor or publication permission.
    assert!(
        h.candidates
            .iter()
            .chain(&h.restores)
            .all(|file| file.path.exists())
    );
    // Keep the original inode allocated until the equal-byte foreign file is created.
    let _original = std::fs::File::open(&h.owner).unwrap();
    std::fs::rename(&h.candidates[0].path, &h.owner).unwrap();
    assert_eq!(state(&h.fixture), CandidateSourcesUnconfirmed);
    let held_candidate = h.owner.with_extension("held-candidate");
    std::fs::rename(&h.owner, &held_candidate).unwrap();
    std::fs::write(&h.owner, &h.plan.documents[0].source).unwrap();
    assert_eq!(state(&h.fixture), SourceChanged);
    std::fs::rename(&held_candidate, &h.owner).unwrap();
    assert_eq!(state(&h.fixture), CandidateSourcesUnconfirmed);
    std::fs::rename(&h.restores[0].path, &h.owner).unwrap();
    assert_eq!(state(&h.fixture), OriginalSources);
    let observed_journal = std::fs::read(&path).unwrap();
    let restored_bytes = std::fs::read(&h.owner).unwrap();
    assert_eq!(restored_bytes, h.plan.documents[0].original.as_bytes());
    assert_eq!(observed_journal, transitioned);
    // Equal original bytes from an unrecorded file remain an external change.
    let foreign = h.owner.with_extension("foreign");
    std::fs::write(&foreign, &restored_bytes).unwrap();
    std::fs::rename(&foreign, &h.owner).unwrap();
    assert_eq!(state(&h.fixture), SourceChanged);
    assert_eq!(std::fs::read(&path).unwrap(), observed_journal);
    h.cleanup(true);
}

fn state(fixture: &Fixture) -> EditorTailscaleJournalState {
    let inspections = released(fixture);
    assert_eq!(inspections.len(), 1);
    inspections[0].state
}

fn held(fixture: &Fixture) -> EditorTailscaleJournalState {
    let inspections = inspect_all(&fixture.active.state_dir, &CancellationToken::new()).unwrap();
    assert_eq!(inspections.len(), 1);
    inspections[0].state
}

#[tokio::test]
async fn abrupt_exit_at_each_durable_boundary_of_a_save_leaves_a_recoverable_journal() {
    use EditorTailscaleJournalState::{InUse, InvalidJournal};
    let reference = Fixture::new();
    let original = prepared_fixture(&reference).await.5;
    // A child runs the whole save and exits at the boundary `at` names (`all`
    // passes every one): each step the save takes, each journal write and
    // each cancellation check inside an identity step.
    let run = |at: &str| {
        let fixture = Fixture::new();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                format!(
                    "{}::restart_inspection_after_process_exit_preserves_unconfirmed_publication",
                    module_path!().trim_start_matches("spike_editor::")
                )
                .as_str(),
                "--exact",
            ])
            .env("SPIKE_PUBLICATION_EXIT_TEST_ROOT", &fixture.parent)
            .env("SPIKE_PUBLICATION_EXIT_TEST_PHASE", "sweep")
            .env("SPIKE_PUBLICATION_EXIT_TEST_AT", at)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(73), "{at}");
        fixture
    };
    let boundaries: usize = {
        let fixture = run("all");
        std::fs::read_to_string(fixture.parent.join("sweep-boundaries"))
            .unwrap()
            .parse()
            .unwrap()
    };
    let mut states = std::collections::BTreeSet::new();
    for at in 0..boundaries {
        let fixture = run(&at.to_string());
        let inspections = released(&fixture);
        assert!(inspections.len() <= 1, "{at}");
        let Some(inspection) = inspections.into_iter().next() else {
            states.insert("none".to_owned());
            continue;
        };
        assert!(!matches!(inspection.state, InUse | InvalidJournal), "{at}");
        assert_eq!(state(&fixture), inspection.state, "{at}");
        let journal = journal_path(&fixture, &inspection.id);
        if std::fs::metadata(journal).unwrap().len() == 0 {
            // Exit between creating and populating the journal.
            assert!(inspection.can_discard_unpublished, "{at}");
            states.insert("empty".to_owned());
        } else {
            states.insert(format!("{:?}", inspection.state));
        }
        if inspection.can_discard_unpublished {
            assert!(discarded(&fixture, &inspection.id), "{at}");
            assert_eq!(
                std::fs::read_to_string(fixture.parent.join("Owner.conf")).unwrap(),
                original,
                "{at}"
            );
        }
    }
    // Every state a save passes through is reached, and each recovers.
    assert_eq!(
        states,
        std::collections::BTreeSet::from(
            [
                "none",
                "empty",
                "OriginalSources",
                "SourceChanged",
                "CandidateSourcesUnconfirmed",
                "RegistrationUnconfirmed",
                "RuntimeCommitUnconfirmed",
                "SelectionExchangeUnconfirmed",
                "SaveCommitUnconfirmed",
            ]
            .map(str::to_owned)
        )
    );
}

#[tokio::test]
async fn restart_inspection_after_process_exit_preserves_unconfirmed_publication() {
    const CHILD_ROOT: &str = "SPIKE_PUBLICATION_EXIT_TEST_ROOT";
    const CHILD_PHASE: &str = "SPIKE_PUBLICATION_EXIT_TEST_PHASE";
    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        let parent = std::path::PathBuf::from(root);
        let fixture = Fixture {
            active: crate::runtime::directories::RuntimeDirectories {
                cache_dir: parent.join("active-cache"),
                state_dir: parent.join("active-state"),
                runtime_dir: parent.join("active-runtime"),
            },
            parent,
        };
        let mut h_guard =
            std::mem::ManuallyDrop::new(PublicationHarness::with_fixture(fixture).await);
        let h = &mut *h_guard;
        let phase = std::env::var(CHILD_PHASE).unwrap();
        let exit_boundary = crate::tailscale::publication::exit_boundary;
        exit_boundary();
        let preview = "1".repeat(32);
        h.open_journal(&preview);
        match phase.as_str() {
            "candidate" => std::fs::write(&h.owner, &h.plan.documents[0].source).unwrap(),
            "saved" | "sweep" => {
                h.checkpoint_and_begin(&preview);
                h.publish_candidates(true);
                h.register_and_publish();
                h.prepare_commit(7, b"mock-profile");
                let config = tests::tailscale_config!(&h.text);
                let binding = h
                    .registration
                    .as_ref()
                    .unwrap()
                    .prepare_runtime_binding(&h.owner, &config, &h.fixture.active.state_dir)
                    .unwrap();
                exit_boundary();
                let candidate = binding
                    .bind(&h.owner, &config, &h.fixture.active.state_dir)
                    .unwrap();
                exit_boundary();
                h.exchange_selection();
                let active = h.fixture.parent.join("Active.conf");
                std::fs::write(&active, b"[Rule]\nFINAL,DIRECT\n").unwrap();
                exit_boundary();
                let files = h.candidate_files.as_ref().unwrap();
                let registration = h.registration.as_mut().unwrap();
                h.journal
                    .as_mut()
                    .unwrap()
                    .commit_save_only(
                        registration,
                        h.handoff.as_ref().unwrap(),
                        &h.plan,
                        files,
                        (&active, 7),
                        &|| {
                            exit_boundary();
                            Ok(())
                        },
                    )
                    .unwrap();
                exit_boundary();
                assert!(registration.rollback().is_err());
                assert!(registration.discard().is_err());
                candidate.state_directory(&h.fixture.active).unwrap();
                assert_eq!(held(&h.fixture), EditorTailscaleJournalState::InUse);
                if phase == "sweep" {
                    let passed = exit_boundary();
                    std::fs::write(
                        h.fixture.parent.join("sweep-boundaries"),
                        passed.to_string(),
                    )
                    .unwrap();
                }
                // Keep the committed registration and its leases alive at abrupt exit.
                unsafe { libc::_exit(73) }
            }
            "prepared" => {}
            phase => panic!("Unexpected publication exit phase: {phase}"),
        }
        assert_eq!(held(&h.fixture), EditorTailscaleJournalState::InUse);
        // Leave the real journal and staged identity behind without running Drop.
        unsafe { libc::_exit(73) }
    }

    for (phase, expected) in [
        ("prepared", EditorTailscaleJournalState::OriginalSources),
        (
            "candidate",
            EditorTailscaleJournalState::CandidateSourcesUnconfirmed,
        ),
        ("saved", EditorTailscaleJournalState::SaveCommitUnconfirmed),
    ] {
        let fixture = Fixture::new();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                format!(
                    "{}::restart_inspection_after_process_exit_preserves_unconfirmed_publication",
                    module_path!().trim_start_matches("spike_editor::")
                )
                .as_str(),
                "--exact",
            ])
            .env(CHILD_ROOT, &fixture.parent)
            .env(CHILD_PHASE, phase)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(73), "{phase}: {output:?}");
        let transactions = fixture.active.state_dir.join("tailscale/transactions-v1");
        let pending = fixture.active.state_dir.join("tailscale/pending-v1");
        let mut paths = vec![fixture.parent.join("Owner.conf")];
        for directory in [&transactions, &pending] {
            let entries = std::fs::read_dir(directory)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect::<Vec<_>>();
            assert_eq!(entries.len(), 1);
            paths.extend(entries);
        }
        let registry = fixture.active.state_dir.join("tailscale/registry-v1");
        if phase == "saved" {
            fn collect_files(directory: &Path, paths: &mut Vec<std::path::PathBuf>) {
                for entry in std::fs::read_dir(directory).unwrap() {
                    let entry = entry.unwrap();
                    if entry.file_type().unwrap().is_dir() {
                        collect_files(&entry.path(), paths);
                    } else {
                        paths.push(entry.path());
                    }
                }
            }
            collect_files(&fixture.active.state_dir.join("tailscale"), &mut paths);
            paths.sort();
            paths.dedup();
            assert!(paths.len() > 3);
        }
        let snapshot = || {
            paths
                .iter()
                .map(|path| {
                    let metadata = std::fs::symlink_metadata(path).unwrap();
                    (metadata.dev(), metadata.ino(), std::fs::read(path).unwrap())
                })
                .collect::<Vec<_>>()
        };
        let before = snapshot();
        assert_eq!(state(&fixture), expected);
        assert_eq!(state(&fixture), expected);
        assert_eq!(snapshot(), before);
        assert_eq!(registry.exists(), phase == "saved");
        let inspection = inspect_all(&fixture.active.state_dir, &CancellationToken::new())
            .unwrap()
            .remove(0);
        assert_eq!(inspection.can_discard_unpublished, phase == "prepared");
        assert_eq!(snapshot(), before);
        let id = inspection.id;
        if phase == "prepared" {
            assert!(discarded(&fixture, &id));
            assert!(!discarded(&fixture, &id));
            assert_eq!(std::fs::read(&paths[0]).unwrap(), before[0].2);
            assert_eq!(std::fs::read_dir(&transactions).unwrap().count(), 0);
            assert_eq!(std::fs::read_dir(&pending).unwrap().count(), 0);
        } else {
            assert!(
                discard_unpublished(&fixture.active.state_dir, &id, &CancellationToken::new())
                    .is_err()
            );
            assert_eq!(snapshot(), before);
        }
    }
}

#[tokio::test]
async fn unpublished_discard_resumes_a_durable_decision_before_or_after_identity_removal() {
    for removed in [false, true] {
        let mut h = PublicationHarness::new().await;
        let id = h.open_journal(&"1".repeat(32));
        let path = h.journal_path();
        let journal = h.journal.take().unwrap();
        let record = decode(&journal.bytes, &id).unwrap().record;
        let decision = DiscardUnpublishedRecord {
            phase: "discard_unpublished".into(),
            id: id.clone(),
            prepared_sha256: hex::encode(Sha256::digest(serde_json::to_vec(&record).unwrap())),
            checkpoint_sha256: None,
        };
        let mut bytes = journal.bytes.clone();
        bytes.push(b'\n');
        bytes.extend(serde_json::to_vec(&decision).unwrap());
        drop(journal);
        std::fs::write(&path, &bytes).unwrap();
        if removed {
            std::fs::remove_file(h.pending_path()).unwrap();
        }
        assert_eq!(
            state(&h.fixture),
            EditorTailscaleJournalState::OriginalSources
        );
        assert!(
            inspect_all(&h.fixture.active.state_dir, &CancellationToken::new()).unwrap()[0]
                .can_discard_unpublished
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert!(discarded(&h.fixture, &id));
        assert!(!path.exists());
        assert_eq!(std::fs::read_to_string(&h.owner).unwrap(), h.text);
        h.cleanup(false);
    }
}

#[tokio::test]
async fn unpublished_sealed_node_cleanup_removes_candidate_and_restore_files() {
    let mut h = PublicationHarness::new().await;
    let preview = "1".repeat(32);
    let id = h.open_journal(&preview);
    h.checkpoint_files(&preview);
    h.journal = None;
    assert!(released(&h.fixture)[0].can_discard_unpublished);
    assert!(discarded(&h.fixture, &id));
    for input in h.candidates.iter().chain(&h.restores) {
        assert!(!input.path.exists());
    }
    assert!(
        inspect_all(&h.fixture.active.state_dir, &CancellationToken::new())
            .unwrap()
            .is_empty()
    );
    assert_eq!(std::fs::read_to_string(&h.owner).unwrap(), h.text);
    h.cleanup(false);
}

#[tokio::test]
async fn abandoned_empty_journal_is_discardable_and_references_nothing() {
    use EditorTailscaleJournalState::{InUse, OriginalSources};
    let mut h = PublicationHarness::new().await;
    let id = h.open_journal(&"1".repeat(32));
    h.journal = None;
    let empty = "0".repeat(32);
    let path = journal_path(&h.fixture, &empty);
    std::fs::write(&path, b"").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let inspections = released(&h.fixture);
    assert_eq!(inspections.len(), 2);
    for inspection in &inspections {
        assert_eq!(inspection.state, OriginalSources, "{}", inspection.id);
        assert!(inspection.can_discard_unpublished, "{}", inspection.id);
    }
    let held = std::fs::File::open(&path).unwrap();
    assert_eq!(
        unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let inspections = inspect_all(&h.fixture.active.state_dir, &CancellationToken::new()).unwrap();
    assert!(
        inspections
            .iter()
            .any(|inspection| inspection.id == empty && inspection.state == InUse)
    );
    drop(held);
    for id in [&empty, &id] {
        assert!(discarded(&h.fixture, id));
    }
    assert!(released(&h.fixture).is_empty());
    assert_eq!(std::fs::read_to_string(&h.owner).unwrap(), h.text);
    h.cleanup(false);
}

#[tokio::test]
async fn unpublished_discard_preserves_live_shared_changed_and_publishing_materials() {
    let mut h = PublicationHarness::new().await;
    let preview = "1".repeat(32);
    let id = h.open_journal(&preview);
    assert!(
        !inspect_all(&h.fixture.active.state_dir, &CancellationToken::new()).unwrap()[0]
            .can_discard_unpublished
    );
    assert!(
        discard_unpublished(&h.fixture.active.state_dir, &id, &CancellationToken::new()).is_err()
    );
    h.checkpoint_and_begin(&preview);
    let path = h.journal_path();
    let checkpointed = std::fs::read(&path).unwrap();
    h.journal = None;
    let inspection = released(&h.fixture).remove(0);
    assert_eq!(
        inspection.state,
        EditorTailscaleJournalState::OriginalSources
    );
    assert!(!inspection.can_discard_unpublished);
    assert!(
        discard_unpublished(&h.fixture.active.state_dir, &id, &CancellationToken::new()).is_err()
    );
    assert_eq!(std::fs::read(&path).unwrap(), checkpointed);
    std::fs::remove_file(&path).unwrap();
    let id = h.open_journal(&preview);
    let path = h.journal_path();
    let bytes = h.journal.take().unwrap().bytes.clone();
    let mut other = PreparedPublication::create(
        &h.fixture.active.state_dir,
        &h.staged,
        h.identity.scope_digest(),
        &"2".repeat(32),
        &h.plan,
    )
    .unwrap();
    other.populate().unwrap();
    assert!(
        inspect_all(&h.fixture.active.state_dir, &CancellationToken::new())
            .unwrap()
            .iter()
            .all(|inspection| !inspection.can_discard_unpublished)
    );
    assert!(
        discard_unpublished(&h.fixture.active.state_dir, &id, &CancellationToken::new()).is_err()
    );
    other.discard().unwrap();
    assert!(
        inspect_all(&h.fixture.active.state_dir, &CancellationToken::new()).unwrap()[0]
            .can_discard_unpublished
    );
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(discard_unpublished(&h.fixture.active.state_dir, &id, &cancelled).is_err());
    std::fs::write(&h.owner, "# mock-external\n").unwrap();
    assert!(
        !inspect_all(&h.fixture.active.state_dir, &CancellationToken::new()).unwrap()[0]
            .can_discard_unpublished
    );
    assert!(
        discard_unpublished(&h.fixture.active.state_dir, &id, &CancellationToken::new()).is_err()
    );
    std::fs::write(&h.owner, &h.text).unwrap();
    let pending = h.pending_path();
    std::fs::write(&pending, b"mock-changed-state").unwrap();
    assert!(
        !inspect_all(&h.fixture.active.state_dir, &CancellationToken::new()).unwrap()[0]
            .can_discard_unpublished
    );
    assert!(
        discard_unpublished(&h.fixture.active.state_dir, &id, &CancellationToken::new()).is_err()
    );
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(std::fs::read(&pending).unwrap(), b"mock-changed-state");
    h.cleanup(false);
}

#[tokio::test]
async fn restart_inspection_distinguishes_live_original_candidate_mixed_and_external_sources() {
    use EditorTailscaleJournalState::*;
    let fixture = Fixture::new();
    let (mut storage, identity, mut staged, mut plan, owner, original) =
        prepared_fixture(&fixture).await;
    let dependency = fixture.parent.join("Dependency.conf");
    std::fs::write(&dependency, "# mock-original\n").unwrap();
    plan.documents.push(crate::profile::PolicyFileEdit {
        path: dependency.clone(),
        original: "# mock-original\n".into(),
        source: "# mock-candidate\n".into(),
    });
    plan.fingerprints
        .push(crate::file::management::fingerprint(&dependency, None).unwrap());
    plan.source_targets
        .push(crate::profile_source_edit::ProfileSourceTarget {
            path: dependency.clone(),
            target: dependency.clone(),
        });
    let alias = fixture.parent.join("Alias.conf");
    symlink(&owner, &alias).unwrap();
    plan.fingerprints
        .push(crate::file::management::fingerprint(&alias, None).unwrap());
    plan.source_targets
        .push(crate::profile_source_edit::ProfileSourceTarget {
            path: alias,
            target: owner.clone(),
        });
    let mut journal = PreparedPublication::create(
        &fixture.active.state_dir,
        &staged,
        identity.scope_digest(),
        &"1".repeat(32),
        &plan,
    )
    .unwrap();
    journal.populate().unwrap();
    assert_eq!(held(&fixture), InUse);
    let id = journal.id().unwrap().to_owned();
    drop(journal);
    assert_eq!(state(&fixture), OriginalSources);
    std::fs::write(&owner, &plan.documents[0].source).unwrap();
    assert_eq!(state(&fixture), MixedSources);
    std::fs::write(&dependency, "# mock-candidate\n").unwrap();
    assert_eq!(state(&fixture), CandidateSourcesUnconfirmed);
    std::fs::write(&dependency, "# mock-foreign\n").unwrap();
    assert_eq!(state(&fixture), SourceChanged);
    std::fs::write(&owner, &original).unwrap();
    std::fs::write(&dependency, "# mock-original\n").unwrap();
    assert_eq!(state(&fixture), OriginalSources);
    let replacement = fixture.parent.join("Replacement.conf");
    std::fs::write(&replacement, &original).unwrap();
    std::fs::rename(replacement, &owner).unwrap();
    assert_eq!(state(&fixture), SourceChanged);
    let inspections = inspect_all(&fixture.active.state_dir, &CancellationToken::new()).unwrap();
    let summary = serde_json::to_string(&inspections).unwrap();
    for private in [
        "mock-private-state",
        "mock-tailnet",
        "Owner.conf",
        "control.example.test",
    ] {
        assert!(!summary.contains(private));
    }
    assert_eq!(inspections[0].id, id);
    assert!(
        !fixture
            .active
            .state_dir
            .join("tailscale/registry-v1")
            .exists()
    );
    staged.discard().unwrap();
    drop(identity);
    storage.cleanup().unwrap();
}

#[tokio::test]
async fn restart_inspection_rejects_invalid_schema_and_preserves_all_journals() {
    use EditorTailscaleJournalState::*;
    let mut h = PublicationHarness::new().await;
    h.open_journal(&"1".repeat(32));
    let path = h.journal_path();
    let original = std::fs::read(&path).unwrap();
    h.journal = None;
    let base: serde_json::Value = serde_json::from_slice(&original).unwrap();
    for mutation in [
        "version",
        "phase",
        "id",
        "extra",
        "stage-id",
        "alias",
        "alias-conflict",
        "root",
    ] {
        let mut record = base.clone();
        match mutation {
            "version" => record["version"] = 2.into(),
            "phase" => record["phase"] = "published".into(),
            "id" => record["id"] = "2".repeat(32).into(),
            "extra" => record["extra"] = true.into(),
            "stage-id" => record["staged"]["id"] = "../mock".into(),
            "alias" => {
                let duplicate = record["sources"][0].clone();
                record["sources"].as_array_mut().unwrap().push(duplicate);
            }
            "root" => record["profile_path"] = "relative.conf".into(),
            "alias-conflict" => {
                let mut alias = record["sources"][0].clone();
                alias["path"] = h
                    .fixture
                    .parent
                    .join("Alias.conf")
                    .to_string_lossy()
                    .to_string()
                    .into();
                alias["candidate_sha256"] = "0".repeat(64).into();
                record["sources"].as_array_mut().unwrap().push(alias);
            }
            _ => unreachable!(),
        }
        let bytes = serde_json::to_vec(&record).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(state(&h.fixture), InvalidJournal, "accepted {mutation}");
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        h.staged.id().unwrap();
    }
    std::fs::write(&path, b"{mock-truncated").unwrap();
    assert_eq!(state(&h.fixture), InvalidJournal);
    std::fs::write(&path, &original).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(state(&h.fixture), InvalidJournal);
    h.cleanup(true);
}

#[tokio::test]
async fn restart_inspection_rejects_identity_changes_and_unsafe_storage_without_mutation() {
    use EditorTailscaleJournalState::*;
    let mut h = PublicationHarness::new().await;
    h.open_journal(&"1".repeat(32));
    let stage_path = h.pending_path();
    h.journal = None;
    std::fs::write(&stage_path, b"mock-foreign-state").unwrap();
    assert_eq!(state(&h.fixture), IdentityChanged);
    assert_eq!(std::fs::read(&stage_path).unwrap(), b"mock-foreign-state");
    std::fs::write(&stage_path, b"mock-private-state").unwrap();
    assert_eq!(state(&h.fixture), OriginalSources);
    let directory = h.fixture.active.state_dir.join("tailscale/transactions-v1");
    let held = h.fixture.parent.join("held-journals");
    std::fs::rename(&directory, &held).unwrap();
    symlink(&held, &directory).unwrap();
    assert!(inspect_all(&h.fixture.active.state_dir, &CancellationToken::new()).is_err());
    assert!(
        std::fs::symlink_metadata(&directory)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(inspect_all(&h.fixture.parent.join("missing"), &cancelled).is_err());
    h.cleanup(true);
}

#[test]
fn restart_inspection_rejects_excess_or_unexpected_journal_entries() {
    let fixture = Fixture::new();
    let directory = fixture.active.state_dir.join("tailscale/transactions-v1");
    crate::runtime::directories::ensure_private_directory(&directory).unwrap();
    let unexpected = directory.join("mock-unexpected-entry");
    std::fs::write(&unexpected, b"mock").unwrap();
    assert!(inspect_all(&fixture.active.state_dir, &CancellationToken::new()).is_err());
    assert!(unexpected.exists());
    std::fs::remove_file(unexpected).unwrap();
    for id in 0..33u128 {
        std::fs::write(directory.join(format!("{id:032x}.json")), b"mock").unwrap();
    }
    assert!(inspect_all(&fixture.active.state_dir, &CancellationToken::new()).is_err());
    assert_eq!(std::fs::read_dir(directory).unwrap().count(), 33);
}

#[tokio::test]
async fn restart_inspection_keeps_new_and_failed_writes_in_use_until_owner_release() {
    let mut h = PublicationHarness::new().await;
    h.create_unpopulated_journal(&"1".repeat(32));
    assert_eq!(held(&h.fixture), EditorTailscaleJournalState::InUse);
    {
        let journal = h.journal.as_mut().unwrap();
        assert_eq!(journal.file.metadata().unwrap().len(), 0);
        assert!(journal.id().is_err());
        journal.file = journal
            .anchors
            .last()
            .unwrap()
            .dir
            .open(&journal.name)
            .unwrap();
    }
    released(&h.fixture);
    assert!(h.journal.as_mut().unwrap().populate().is_err());
    assert_eq!(held(&h.fixture), EditorTailscaleJournalState::InUse);
    h.journal = None;
    // Released before its first write, the journal recorded nothing.
    assert_eq!(
        state(&h.fixture),
        EditorTailscaleJournalState::OriginalSources
    );
    assert!(released(&h.fixture)[0].can_discard_unpublished);
    h.cleanup(true);
}

#[test]
fn restart_inspection_budget_exhaustion_is_explicit() {
    let cancel = CancellationToken::new();
    let mut budget = Budget {
        remaining: 1,
        cancel: &cancel,
    };
    assert!(budget.consume(2).is_err());
    assert_eq!(budget.remaining, 0);
}
