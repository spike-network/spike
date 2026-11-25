use super::*;
use crate::control::editor_test::EditorTailscaleCandidateFile;
use crate::runtime::editor_storage::fixtures::Fixture;
use crate::tailscale::publication::{PreparedPublication, tests::prepared_fixture};

#[tokio::test]
async fn copy_save_preview_retains_graph_and_cannot_use_replacement_publication() {
    copy_save_preview_files(false).await;
}

#[tokio::test]
async fn copy_file_transport_retains_complete_publication_receipts() {
    copy_save_preview_files(true).await;
}

async fn copy_save_preview_files(combined: bool) {
    use crate::named_tunnel::editor::ProxyDraftMutation;
    use crate::named_tunnel::sources::BoundNamedTunnelProxyDraft;
    use crate::profile_source_edit::PublishedProfileSource;
    use std::os::unix::fs::OpenOptionsExt;
    let fixture = Fixture::new();
    let owner = fixture.parent.join("Owner.conf");
    let text = "[Proxy]\nOriginal = tailscale,section-name=Original\n[Tailscale Original]\n#!include Tunnel.conf #!MACOS-ONLY\n[Rule]\nFINAL,DIRECT\n";
    std::fs::write(&owner, text).unwrap();
    std::fs::write(
        fixture.parent.join("Tunnel.conf"),
        "[Tailscale Original]\ninteractive-login=true\ncontrol-url=https://control.example.test\n",
    )
    .unwrap();
    let entry = crate::profile::proxy_profile_entries(text)
        .unwrap()
        .remove(0);
    let prepared = crate::unlink::transaction::prepare_copied_named_tunnel_proxy_graph(
        &owner,
        &owner,
        &fixture.parent.join("cache"),
        None,
        entry.definition.unwrap(),
    )
    .await
    .unwrap();
    let plan = Arc::new(prepared.graph)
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
    let preview = EditorTailscaleCopySavePreview::for_test("1".repeat(32), plan);
    preview.verify_sources().await.unwrap();
    let storage = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
    let mut session = EditorTailscaleAuthorizationSession::unprepared(storage);
    session.phase = Phase::Authorized;
    session.copy_save_preview = Some(preview.clone());
    assert_eq!(
        session.candidate_profile_path().unwrap(),
        owner.canonicalize().unwrap()
    );
    assert!(
        session
            .matches_candidate_profile(preview.plan().candidate_profile())
            .unwrap()
    );
    assert!(session.verify_candidate_files().is_err());
    let error = session
        .prepare_publication(&fixture.active.state_dir, &preview.id)
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Copy creation checkpoint is not prepared")
    );
    assert!(session.publication.is_none());
    assert!(session.save_preview.is_none());
    assert_eq!(
        preview
            .plan()
            .candidate_profile()
            .sections_named("Tailscale")
            .count(),
        2
    );
    assert_eq!(std::fs::read_to_string(&owner).unwrap(), text);
    session.copy_save_preview.take();
    preview.verify_sources().await.unwrap();
    let document = &preview.plan().plan().new_documents[0];
    let staged = document.path.with_extension("candidate");
    let write_private = |path: &std::path::Path, text: &str| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        std::io::Write::write_all(&mut file, text.as_bytes()).unwrap();
    };
    let inputs = [crate::EditorTailscaleCandidateFile {
        target: document.path.clone(),
        path: staged.clone(),
    }];
    write_private(&staged, "wrong candidate");
    assert!(preview.seal_creation_files(&inputs).await.is_err());
    std::fs::remove_file(&staged).unwrap();
    write_private(&staged, &document.source);
    assert!(preview.seal_creation_files(&[]).await.is_err());
    let duplicates = [
        crate::EditorTailscaleCandidateFile {
            target: document.path.clone(),
            path: staged.clone(),
        },
        crate::EditorTailscaleCandidateFile {
            target: document.path.clone(),
            path: staged.clone(),
        },
    ];
    assert!(preview.seal_creation_files(&duplicates).await.is_err());
    let receipt = preview.seal_creation_files(&inputs).await.unwrap();
    receipt.verify_staged().await.unwrap();
    let checkpoint = receipt.prepare_checkpoint().await.unwrap();
    checkpoint.verify_staged().await.unwrap();
    session.copy_save_preview = Some(preview.clone());
    session
        .bind_copy_creation_checkpoint(checkpoint.clone())
        .await
        .unwrap();
    session
        .bind_copy_creation_checkpoint(checkpoint.clone())
        .await
        .unwrap();
    session.verify_save_preview(&preview.id).await.unwrap();
    assert!(
        session
            .prepare_publication(&fixture.active.state_dir, &preview.id)
            .unwrap_err()
            .to_string()
            .contains("Identity is not staged")
    );
    assert!(session.publication.is_none());
    let serialized = serde_json::to_value(checkpoint.guards()).unwrap();
    let guard = &serialized.as_array().unwrap()[0];
    assert!(guard.get("original_mode").is_none());
    assert!(guard.get("original_identity").is_none());
    assert!(guard.get("source").is_none());
    assert!(!serialized.to_string().contains("control-url"));
    let retained = staged.with_extension("retained");
    std::fs::rename(&staged, &retained).unwrap();
    write_private(&staged, &document.source);
    assert!(checkpoint.verify_staged().await.is_err());
    std::fs::remove_file(&staged).unwrap();
    std::fs::rename(&retained, &staged).unwrap();
    checkpoint.verify_staged().await.unwrap();
    let original_handle = std::fs::File::open(&owner).unwrap();
    let root_document = preview
        .plan()
        .plan()
        .edit
        .documents
        .iter()
        .find(|document| document.original != document.source)
        .unwrap();
    let replacement = root_document.path.with_extension("replacement");
    let backup = root_document.path.with_extension("restore");
    write_private(&replacement, &root_document.source);
    write_private(&backup, &root_document.source);
    let candidates = [crate::EditorTailscaleCandidateFile {
        target: root_document.path.clone(),
        path: replacement.clone(),
    }];
    let restores = [crate::EditorTailscaleCandidateFile {
        target: root_document.path.clone(),
        path: backup.clone(),
    }];
    assert!(preview.seal_files(&inputs, &[], &restores).await.is_err());
    assert!(preview.seal_files(&inputs, &candidates, &[]).await.is_err());
    assert!(
        preview
            .seal_files(&inputs, &candidates, &restores)
            .await
            .is_err()
    );
    std::fs::remove_file(&backup).unwrap();
    write_private(&backup, &root_document.original);
    let batch = preview
        .seal_files(&inputs, &candidates, &restores)
        .await
        .unwrap();
    batch.verify_staged().await.unwrap();
    assert!(
        session
            .checkpoint_copy_files(&"2".repeat(32), batch.clone())
            .unwrap_err()
            .to_string()
            .contains("Identity publication is not prepared")
    );
    assert!(session.copy_file_receipt.is_none());
    let foreign = batch.with_preview_id_for_test("3".repeat(32));
    assert!(
        session
            .checkpoint_copy_files(&"2".repeat(32), foreign)
            .unwrap_err()
            .to_string()
            .contains("another preview")
    );
    assert!(session.copy_file_receipt.is_none());
    let (identity, identity_stage) = crate::tailscale::publication::tests::stage_identity(
        &session.storage,
        &fixture.active.state_dir,
        &owner,
        preview.plan().candidate_profile(),
        &preview.plan().plan().edit.name,
    );
    session.identity = Some(identity);
    session.staged = Some(identity_stage);
    let (publication_id, batch) = if combined {
        assert!(
            session
                .prepare_copy_files(
                    &fixture.active.state_dir,
                    &"2".repeat(32),
                    (&inputs, &candidates, &restores)
                )
                .await
                .is_err()
        );
        assert!(session.publication.is_none());
        let (publication, receipt) = session
            .prepare_copy_files(
                &fixture.active.state_dir,
                &preview.id,
                (&inputs, &candidates, &restores),
            )
            .await
            .unwrap();
        let batch = session.copy_file_receipt.as_ref().unwrap().clone();
        assert_eq!(batch.id, receipt);
        assert!(
            session
                .prepare_copy_files(
                    &fixture.active.state_dir,
                    &preview.id,
                    (&inputs, &candidates, &restores)
                )
                .await
                .is_err()
        );
        (publication, batch)
    } else {
        let publication = session
            .prepare_publication(&fixture.active.state_dir, &preview.id)
            .unwrap();
        assert!(
            session
                .begin_copy_file_publication(&preview.id, &publication, &batch.id)
                .is_err()
        );
        (publication, batch)
    };
    session
        .checkpoint_copy_files(&publication_id, batch.clone())
        .unwrap();
    assert!(session.verify_candidate_files().is_err());
    session
        .checkpoint_copy_files(&publication_id, batch.clone())
        .unwrap();
    assert!(
        session
            .begin_copy_file_publication(&preview.id, &"2".repeat(32), &batch.id)
            .is_err()
    );
    assert!(
        session
            .begin_copy_file_publication(&preview.id, &publication_id, &"2".repeat(32))
            .is_err()
    );
    let token = session
        .begin_copy_file_publication(&preview.id, &publication_id, &batch.id)
        .unwrap();
    assert_eq!(
        session
            .begin_copy_file_publication(&preview.id, &publication_id, &batch.id)
            .unwrap(),
        token
    );
    session.verify_save_preview(&preview.id).await.unwrap();
    let dependency = fixture.parent.join("Tunnel.conf");
    let original_dependency = std::fs::read_to_string(&dependency).unwrap();
    std::fs::write(
        &dependency,
        format!("{original_dependency}# changed dependency\n"),
    )
    .unwrap();
    assert!(session.verify_save_preview(&preview.id).await.is_err());
    std::fs::write(&dependency, original_dependency).unwrap();
    session.verify_save_preview(&preview.id).await.unwrap();
    assert!(batch.verify_published(false).await.is_err());
    assert!(batch.verify_restored(false).await.is_err());
    std::fs::rename(&replacement, &root_document.path).unwrap();
    let observed = |path: &std::path::Path| PublishedProfileSource {
        path: path.into(),
        identity: crate::file::management::fingerprint(path, None)
            .unwrap()
            .identity
            .unwrap(),
    };
    let published = [observed(&root_document.path)];
    assert!(receipt.verify_published(&published, false).await.is_err());
    assert!(batch.verify_published(false).await.is_err());
    session.verify_save_preview(&preview.id).await.unwrap();
    assert!(session.verify_candidate_files().is_err());
    assert!(
        session
            .publish_registration(
                &fixture.active.state_dir,
                &preview.id,
                &publication_id,
                &token
            )
            .is_err()
    );
    assert!(session.registration.is_none());
    std::fs::rename(&staged, &document.path).unwrap();
    receipt.verify_published(&published, false).await.unwrap();
    batch.verify_published(false).await.unwrap();
    session.verify_save_preview(&preview.id).await.unwrap();
    session.verify_candidate_files().unwrap();
    let retained_receipt = session.copy_file_receipt.take().unwrap();
    assert!(session.verify_candidate_files().is_err());
    session.copy_file_receipt = Some(retained_receipt);
    session.verify_candidate_files().unwrap();
    assert!(
        session
            .publish_registration(
                &fixture.active.state_dir,
                &preview.id,
                &publication_id,
                &"2".repeat(32)
            )
            .is_err()
    );
    assert_eq!(
        session
            .publish_registration(
                &fixture.active.state_dir,
                &preview.id,
                &publication_id,
                &token
            )
            .unwrap(),
        publication_id
    );
    assert_eq!(
        session
            .publish_registration(
                &fixture.active.state_dir,
                &preview.id,
                &publication_id,
                &token
            )
            .unwrap(),
        publication_id
    );
    let config = crate::runtime::outbound::tailscale::config_from_profile(
        preview.plan().candidate_profile(),
        &preview.plan().plan().edit.name,
    )
    .unwrap();
    assert!(
        config
            .with_registered_identity(&owner, &fixture.active.state_dir)
            .is_err()
    );
    let binding = session
        .registration
        .as_ref()
        .unwrap()
        .prepare_runtime_binding(&owner, &config, &fixture.active.state_dir)
        .unwrap();
    let registered_candidate = binding
        .bind(&owner, &config, &fixture.active.state_dir)
        .unwrap();
    crate::runtime::outbound::tailscale::publication::registration::fixtures::assert_unadmitted(
        &registered_candidate,
        &fixture.active,
    );
    let scope = hex::encode(session.identity.as_ref().unwrap().scope_digest());
    let marker = fixture
        .active
        .state_dir
        .join("tailscale/registry-v1")
        .join(format!(".{scope}.pending"));
    let marker_before = std::fs::read(&marker).unwrap();
    assert!(batch.verify_staged().await.is_err());
    assert!(checkpoint.verify_staged().await.is_err());
    assert!(receipt.verify_staged().await.is_err());
    assert!(receipt.verify_published(&[], false).await.is_err());
    let owned = document.path.with_extension("owned");
    std::fs::rename(&document.path, &owned).unwrap();
    write_private(&document.path, &document.source);
    assert!(receipt.verify_published(&published, false).await.is_err());
    assert!(batch.verify_published(false).await.is_err());
    assert!(session.verify_save_preview(&preview.id).await.is_err());
    std::fs::remove_file(&document.path).unwrap();
    std::fs::rename(&owned, &document.path).unwrap();
    receipt.verify_published(&published, false).await.unwrap();
    std::fs::write(&replacement, &root_document.original).unwrap();
    std::fs::rename(&replacement, &root_document.path).unwrap();
    let restored = [observed(&root_document.path)];
    assert!(receipt.verify_restored(&restored, false).await.is_err());
    assert!(batch.verify_restored(false).await.is_err());
    std::fs::remove_file(&document.path).unwrap();
    receipt.verify_restored(&restored, false).await.unwrap();
    assert!(batch.verify_restored(false).await.is_err());
    assert!(session.discard().await.is_err());
    assert!(session.publication.is_some());
    assert!(session.staged.is_some());
    assert!(session.registration.is_some());
    assert_eq!(std::fs::read(&marker).unwrap(), marker_before);
    std::fs::rename(&backup, &root_document.path).unwrap();
    batch.verify_restored(false).await.unwrap();
    assert!(batch.verify_published(false).await.is_err());
    assert_eq!(std::fs::read_to_string(&owner).unwrap(), text);
    drop(original_handle);
    session.discard().await.unwrap();
    assert!(session.publication.is_none());
    assert!(session.staged.is_none());
    assert!(session.registration.is_none());
    assert!(session.verify_candidate_files().is_err());
    assert!(session.candidate_profile_path().is_err());
    assert!(!marker.exists());
    crate::runtime::outbound::tailscale::publication::registration::fixtures::assert_unadmitted(
        &registered_candidate,
        &fixture.active,
    );
}

#[tokio::test]
async fn registration_publication_requires_the_complete_candidate_and_joint_restore() {
    use crate::tailscale::publication::tests::stage_contents;
    let fixture = Fixture::new();
    let (storage, identity, staged, plan, _, _) = prepared_fixture(&fixture).await;
    let scope = hex::encode(identity.scope_digest());
    let preview = EditorTailscaleSavePreview::without_namespace_for_test("1".repeat(32), plan);
    let mut session = EditorTailscaleAuthorizationSession::unprepared(storage);
    session.identity = Some(identity);
    session.staged = Some(staged);
    session.save_preview = Some(preview.clone());
    session.phase = Phase::Authorized;
    let id = session
        .prepare_publication(&fixture.active.state_dir, &preview.id)
        .unwrap();
    let candidates = stage_contents(preview.plan(), false);
    let backups = stage_contents(preview.plan(), true);
    let candidate = session
        .seal_candidate_files(&preview.id, &id, &candidates)
        .unwrap();
    let restore = session
        .seal_restore_files(&preview.id, &id, &backups)
        .unwrap();
    session
        .checkpoint_files(&preview.id, &id, &candidate.id, &restore.id)
        .unwrap();
    let token = session
        .begin_file_publication(&preview.id, &id, &candidate.id, &restore.id)
        .unwrap();
    assert!(
        session
            .publish_registration(&fixture.active.state_dir, &preview.id, &id, &token)
            .is_err()
    );
    assert!(session.registration.is_none());
    for file in &candidates {
        std::fs::rename(&file.path, &file.target).unwrap();
    }
    assert!(
        session
            .publish_registration(&fixture.active.state_dir, &preview.id, &id, &"2".repeat(32))
            .is_err()
    );
    assert_eq!(
        session
            .publish_registration(&fixture.active.state_dir, &preview.id, &id, &token)
            .unwrap(),
        id
    );
    assert_eq!(
        session
            .publish_registration(&fixture.active.state_dir, &preview.id, &id, &token)
            .unwrap(),
        id
    );
    let record = fixture
        .active
        .state_dir
        .join("tailscale/registry-v1")
        .join(format!(".{scope}.pending"));
    let registry_before = std::fs::read(&record).unwrap();
    assert!(session.discard().await.is_err());
    assert_eq!(std::fs::read(&record).unwrap(), registry_before);
    assert!(session.registration.is_some());
    for file in &backups {
        std::fs::rename(&file.path, &file.target).unwrap();
    }
    session.discard().await.unwrap();
    assert!(!record.exists());
    assert!(session.is_cleaned());
    assert!(session.registration.is_none());
    for doc in &preview.plan().documents {
        assert_eq!(std::fs::read_to_string(&doc.path).unwrap(), doc.original);
    }
}

#[tokio::test]
async fn prepared_publication_cleanup_accepts_only_owned_restore_files() {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let fixture = Fixture::new();
    let (storage, identity, staged, plan, _, _) = prepared_fixture(&fixture).await;
    let preview = EditorTailscaleSavePreview::without_namespace_for_test("1".repeat(32), plan);
    let mut session = EditorTailscaleAuthorizationSession::unprepared(storage);
    session.identity = Some(identity);
    session.staged = Some(staged);
    session.save_preview = Some(preview.clone());
    session.phase = Phase::Authorized;
    let id = session
        .prepare_publication(&fixture.active.state_dir, &preview.id)
        .unwrap();
    let files: Vec<_> = preview
        .plan()
        .documents
        .iter()
        .filter(|doc| doc.original != doc.source)
        .map(|doc| {
            let path = doc.path.with_extension("mock-backup");
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)
                .unwrap();
            file.write_all(doc.original.as_bytes()).unwrap();
            file.sync_all().unwrap();
            EditorTailscaleCandidateFile {
                target: doc.path.clone(),
                path,
            }
        })
        .collect();
    assert!(
        session
            .seal_restore_files(&"2".repeat(32), &id, &files)
            .is_err()
    );
    assert!(
        session
            .seal_restore_files(&preview.id, &"2".repeat(32), &files)
            .is_err()
    );
    let receipt = session
        .seal_restore_files(&preview.id, &id, &files)
        .unwrap();
    assert_eq!(
        receipt.id,
        session
            .seal_restore_files(&preview.id, &id, &files)
            .unwrap()
            .id
    );
    receipt.verify_staged().await.unwrap();
    for doc in &preview.plan().documents {
        if doc.original == doc.source {
            continue;
        }
        std::fs::write(&doc.path, &doc.source).unwrap();
    }
    assert!(session.discard().await.is_err());
    for doc in &preview.plan().documents {
        if doc.original == doc.source {
            continue;
        }
        let foreign = doc.path.with_extension("mock-foreign");
        std::fs::write(&foreign, &doc.original).unwrap();
        std::fs::set_permissions(&foreign, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::rename(foreign, &doc.path).unwrap();
    }
    assert!(session.discard().await.is_err());
    assert!(session.publication.is_some() && session.identity.is_some());
    for file in &files {
        std::fs::rename(&file.path, &file.target).unwrap();
    }
    receipt.verify_restored(false).await.unwrap();
    session.discard().await.unwrap();
    assert!(session.is_cleaned());
    assert!(session.publication.is_none() && session.staged.is_none());
    for doc in &preview.plan().documents {
        assert_eq!(std::fs::read_to_string(&doc.path).unwrap(), doc.original);
    }
}

#[tokio::test]
async fn prepared_publication_retirement_preserves_identity_when_sources_or_journal_change() {
    for changed in ["sources", "journal"] {
        let fixture = Fixture::new();
        let (storage, identity, staged, plan, owner, original) = prepared_fixture(&fixture).await;
        let preview = EditorTailscaleSavePreview::without_namespace_for_test("1".repeat(32), plan);
        let mut journal = PreparedPublication::create(
            &fixture.active.state_dir,
            &staged,
            identity.scope_digest(),
            &preview.id,
            preview.plan(),
        )
        .unwrap();
        journal.populate().unwrap();
        let id = journal.id().unwrap().to_owned();
        let journal_path = fixture
            .active
            .state_dir
            .join("tailscale/transactions-v1")
            .join(format!("{id}.json"));
        let original_journal = std::fs::read(&journal_path).unwrap();
        let stage_id = staged.id().unwrap().to_owned();
        let stage_path = fixture
            .active
            .state_dir
            .join("tailscale/pending-v1")
            .join(format!("{stage_id}.state"));
        let mut session = EditorTailscaleAuthorizationSession::unprepared(storage);
        session.identity = Some(identity);
        session.staged = Some(staged);
        session.save_preview = Some(preview);
        session.publication = Some(journal);
        session.phase = Phase::Authorized;
        assert_eq!(
            session
                .prepare_publication(&fixture.active.state_dir, &"1".repeat(32))
                .unwrap(),
            id
        );
        assert!(
            session
                .prepare_publication(&fixture.active.state_dir, &"2".repeat(32))
                .is_err()
        );
        let target = if changed == "sources" {
            &owner
        } else {
            &journal_path
        };
        std::fs::write(target, b"mock-external-modification").unwrap();
        assert!(session.discard().await.is_err());
        assert!(!session.is_cleaned());
        assert!(
            session.publication.is_some() && session.staged.is_some() && session.identity.is_some()
        );
        assert!(session.storage.cleanup().is_err());
        assert_eq!(std::fs::read(&stage_path).unwrap(), b"mock-private-state");
        assert_eq!(
            std::fs::read(target).unwrap(),
            b"mock-external-modification"
        );
        if changed == "sources" {
            std::fs::write(target, original).unwrap();
        } else {
            std::fs::write(target, original_journal).unwrap();
        }
        session.discard().await.unwrap();
        assert!(session.is_cleaned());
        assert!(!journal_path.exists() && !stage_path.exists());
    }
}
