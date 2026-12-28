pub(crate) use super::files::tests::stage_contents;
use super::*;
use crate::named_tunnel::editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
use crate::runtime::outbound::tailscale::identity::AuthorizedIdentity;
use crate::runtime::outbound::tailscale::staging::fixtures::PUBLICATION_PROFILE;
pub(crate) use crate::runtime::outbound::tailscale::staging::fixtures::stage_identity;
use crate::runtime::{ProxyEditorStorage, editor_storage::fixtures::Fixture};
use crate::section::preview::{
    EditorProxySaveDraft, EditorTestSources, read_cached_named_tunnel_proxy_sources,
};
use std::os::unix::fs::{PermissionsExt, symlink};

fn private_write(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

pub(crate) fn journal_path(fixture: &Fixture, id: &str) -> PathBuf {
    fixture
        .active
        .state_dir
        .join("tailscale/transactions-v1")
        .join(format!("{id}.json"))
}

pub(crate) fn read_journal_records(path: &Path) -> (Vec<u8>, Vec<serde_json::Value>) {
    let bytes = std::fs::read(path).unwrap();
    let records = serde_json::Deserializer::from_slice(&bytes)
        .into_iter::<serde_json::Value>()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    (bytes, records)
}

pub(crate) fn encode_journal_records(records: &[serde_json::Value]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for record in records {
        bytes.extend(serde_json::to_vec(record).unwrap());
        bytes.push(b'\n');
    }
    bytes
}

macro_rules! tailscale_config {
    ($text:expr) => {{
        let profile =
            crate::profile::parse_str($text, &crate::profile::ParseOptions::default()).unwrap();
        crate::runtime::outbound::tailscale::config_from_profile(&profile, "mock-tailnet").unwrap()
    }};
}
pub(crate) use tailscale_config;

pub(crate) struct PublicationHarness {
    pub(crate) fixture: Fixture,
    pub(crate) storage: ProxyEditorStorage,
    pub(crate) identity: AuthorizedIdentity,
    pub(crate) staged: StagedIdentity,
    pub(crate) plan: EditorProxyKeystoreEditPlan,
    pub(crate) owner: PathBuf,
    pub(crate) text: String,
    pub(crate) scope: String,
    pub(crate) journal: Option<PreparedPublication>,
    pub(crate) transaction: String,
    pub(crate) candidates: Vec<files::EditorTailscaleCandidateFile>,
    pub(crate) restores: Vec<files::EditorTailscaleCandidateFile>,
    pub(crate) candidate_files: Option<files::SealedFiles>,
    pub(crate) restore_files: Option<files::SealedFiles>,
    pub(crate) held_original: Option<PathBuf>,
    pub(crate) registration: Option<registration::Registration>,
    pub(crate) handoff: Option<registration::PreviousSelectionHandoff>,
}

impl PublicationHarness {
    pub(crate) async fn new() -> Self {
        Self::with_fixture(Fixture::new()).await
    }

    pub(crate) async fn with_fixture(fixture: Fixture) -> Self {
        let (storage, identity, staged, plan, owner, text) = prepared_fixture(&fixture).await;
        let scope = hex::encode(identity.scope_digest());
        Self {
            fixture,
            storage,
            identity,
            staged,
            plan,
            owner,
            text,
            scope,
            journal: None,
            transaction: String::new(),
            candidates: Vec::new(),
            restores: Vec::new(),
            candidate_files: None,
            restore_files: None,
            held_original: None,
            registration: None,
            handoff: None,
        }
    }

    pub(crate) fn install_previous_registry(&self, mode: Option<u32>) {
        let config = tailscale_config!(&self.text);
        crate::runtime::outbound::tailscale::registry::fixtures::install_fixture(
            &self.owner,
            &config,
            &self.fixture.active.state_dir,
            &"2".repeat(32),
        );
        if let Some(mode) = mode {
            std::fs::set_permissions(
                self.fixture
                    .active
                    .state_dir
                    .join("tailscale/registry-v1")
                    .join(format!("{}.json", self.scope)),
                std::fs::Permissions::from_mode(mode),
            )
            .unwrap();
        }
    }

    pub(crate) fn create_unpopulated_journal(&mut self, preview: &str) {
        let journal = PreparedPublication::create(
            &self.fixture.active.state_dir,
            &self.staged,
            self.identity.scope_digest(),
            preview,
            &self.plan,
        )
        .unwrap();
        self.journal = Some(journal);
    }

    pub(crate) fn open_journal(&mut self, preview: &str) -> String {
        self.create_unpopulated_journal(preview);
        super::exit_boundary();
        let journal = self.journal.as_mut().unwrap();
        journal.populate().unwrap();
        let id = journal.id().unwrap().to_owned();
        self.transaction = id.clone();
        id
    }

    pub(crate) fn seal_files(&mut self) {
        self.candidates = stage_contents(&self.plan, false);
        self.restores = stage_contents(&self.plan, true);
        self.candidate_files =
            Some(files::SealedFiles::seal(&self.plan, &self.candidates).unwrap());
        self.restore_files =
            Some(files::SealedFiles::seal_restore(&self.plan, &self.restores).unwrap());
    }

    pub(crate) fn checkpoint_files(&mut self, preview: &str) {
        if self.candidate_files.is_none() {
            self.seal_files();
        }
        self.journal
            .as_mut()
            .unwrap()
            .checkpoint_files(
                preview,
                &self.plan,
                self.candidate_files.as_ref().unwrap(),
                self.restore_files.as_ref().unwrap(),
            )
            .unwrap();
    }

    pub(crate) fn begin_file_publication(&mut self, preview: &str) -> String {
        self.journal
            .as_mut()
            .unwrap()
            .begin_file_publication(preview)
            .unwrap()
    }

    pub(crate) fn checkpoint_and_begin(&mut self, preview: &str) {
        self.checkpoint_files(preview);
        self.begin_file_publication(preview);
    }

    pub(crate) fn publish_candidates(&mut self, hold_original: bool) {
        if hold_original {
            let held = self.fixture.parent.join("held-original.conf");
            assert_eq!(self.candidates.len(), 1);
            std::fs::rename(&self.owner, &held).unwrap();
            self.held_original = Some(held);
            super::exit_boundary();
        }
        for file in &self.candidates {
            std::fs::rename(&file.path, &file.target).unwrap();
            super::exit_boundary();
        }
    }

    pub(crate) fn register_and_publish(&mut self) {
        let mut registration = registration::Registration::create(
            &self.fixture.active.state_dir,
            &self.scope,
            &self.transaction,
        )
        .unwrap();
        super::exit_boundary();
        registration.populate(&self.staged).unwrap();
        super::exit_boundary();
        self.journal
            .as_mut()
            .unwrap()
            .publish_registration(
                &mut registration,
                &self.plan,
                self.candidate_files.as_ref().unwrap(),
            )
            .unwrap();
        self.registration = Some(registration);
    }

    pub(crate) fn prepare_commit(&mut self, revision: u64, digest_input: &[u8]) -> String {
        self.journal
            .as_mut()
            .unwrap()
            .prepare_runtime_commit(
                self.registration.as_ref().unwrap(),
                &self.plan,
                self.candidate_files.as_ref().unwrap(),
                revision,
                &hex::encode(Sha256::digest(digest_input)),
            )
            .unwrap()
    }

    pub(crate) fn exchange_selection(&mut self) {
        let registration = self.registration.as_mut().unwrap();
        let handoff = registration.prepare_previous_runtime_handoff().unwrap();
        super::exit_boundary();
        self.journal
            .as_mut()
            .unwrap()
            .exchange_registration_selection(
                registration,
                &handoff,
                &self.plan,
                self.candidate_files.as_ref().unwrap(),
                &|| {
                    super::exit_boundary();
                    Ok(())
                },
            )
            .unwrap();
        self.handoff = Some(handoff);
    }

    pub(crate) fn journal_path(&self) -> PathBuf {
        journal_path(&self.fixture, &self.transaction)
    }

    pub(crate) fn pending_path(&self) -> PathBuf {
        self.fixture
            .active
            .state_dir
            .join("tailscale/pending-v1")
            .join(format!("{}.state", self.staged.id().unwrap()))
    }

    pub(crate) fn cleanup(mut self, discard_staged: bool) {
        drop(self.journal.take());
        drop(self.registration.take());
        drop(self.handoff.take());
        if discard_staged {
            self.staged.discard().unwrap();
        } else {
            drop(self.staged);
        }
        drop(self.identity);
        self.storage.cleanup().unwrap();
    }
}

/// Waits until no descriptor holds the journal lock on `path`. A child
/// forked by a concurrent test shares every descriptor until it execs, so
/// an owner's dropped lock can outlive it briefly. A lock that outlasts the
/// bound is left for the caller's inspection to report.
fn await_journal_unlocked(path: &Path) {
    let Ok(file) = std::fs::File::open(path) else {
        return;
    };
    let (unlocked, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        // A shared lock waits out every exclusive holder. It is ended before
        // the file closes: another test's fork may share this descriptor too,
        // and would hold the lock against the caller's inspection.
        let _ = file.lock_shared();
        let _ = file.unlock();
        drop(file);
        let _ = unlocked.send(());
    });
    let _ = wait.recv_timeout(std::time::Duration::from_secs(5));
}

/// Inspects once every journal lock its owner just dropped is free; only a
/// lasting lock means the owner leaked it.
pub(crate) fn released(fixture: &Fixture) -> Vec<recovery::EditorTailscaleJournalInspection> {
    released_in(&fixture.active.state_dir)
}

pub(crate) fn released_in(state_dir: &Path) -> Vec<recovery::EditorTailscaleJournalInspection> {
    let journals = state_dir.join("tailscale/transactions-v1");
    if let Ok(entries) = std::fs::read_dir(&journals) {
        for entry in entries {
            let path = entry.unwrap().path();
            if path
                .extension()
                .is_some_and(|extension| extension == "json")
            {
                await_journal_unlocked(&path);
            }
        }
    }
    recovery::inspect_all(state_dir, &tokio_util::sync::CancellationToken::new()).unwrap()
}

/// Discards an inspected preparation once such a briefly shared lock is
/// free; a lasting failure is still reported.
pub(crate) fn discarded(fixture: &Fixture, id: &str) -> bool {
    await_journal_unlocked(&journal_path(fixture, id));
    recovery::discard_unpublished(
        &fixture.active.state_dir,
        id,
        &tokio_util::sync::CancellationToken::new(),
    )
    .unwrap()
}

#[tokio::test]
async fn current_activation_decision_is_durable_but_keeps_candidate_admission_closed() {
    use recovery::EditorTailscaleJournalState;
    let mut h = PublicationHarness::new().await;
    let preview = "4".repeat(32);
    h.open_journal(&preview);
    h.checkpoint_and_begin(&preview);
    h.publish_candidates(true);
    h.register_and_publish();
    let intent = h.prepare_commit(7, b"mock-profile");
    let config = tailscale_config!(&h.text);
    let candidate = h
        .registration
        .as_ref()
        .unwrap()
        .prepare_runtime_binding(&h.owner, &config, &h.fixture.active.state_dir)
        .unwrap()
        .bind(&h.owner, &config, &h.fixture.active.state_dir)
        .unwrap();
    h.exchange_selection();
    let files = h.candidate_files.as_ref().unwrap();
    let journal = h.journal.as_mut().unwrap();
    let registration = h.registration.as_mut().unwrap();
    let handoff = h.handoff.as_ref().unwrap();
    for invalid in [
        (h.fixture.parent.join("Other.conf"), 7),
        (h.plan.profile_path.clone(), 8),
    ] {
        assert!(
            journal
                .decide_runtime_activation(
                    registration,
                    handoff,
                    &h.plan,
                    files,
                    (&invalid.0, invalid.1),
                    &|| Ok(())
                )
                .is_err()
        );
        assert!(!journal.has_save_decision());
    }
    assert!(
        journal
            .decide_runtime_activation(
                registration,
                handoff,
                &h.plan,
                files,
                (&h.plan.profile_path, 7),
                &|| Err(anyhow!("mock-expired"))
            )
            .is_err()
    );
    assert!(!journal.has_save_decision());
    for _ in 0..2 {
        assert_eq!(
            journal
                .decide_runtime_activation(
                    registration,
                    handoff,
                    &h.plan,
                    files,
                    (&h.plan.profile_path, 7),
                    &|| Ok(())
                )
                .unwrap(),
            intent
        );
    }
    assert!(journal.has_save_decision());
    assert!(registration.rollback().is_err());
    assert!(registration.discard().is_err());
    assert!(journal.finish_saved().is_err());
    assert!(journal.discard().is_err());
    assert!(candidate.state_directory(&h.fixture.active).is_err());
    assert!(
        candidate
            .registered_identity
            .as_ref()
            .unwrap()
            .acquire_writer()
            .is_err()
    );
    assert!(
        journal
            .commit_save_only(
                registration,
                handoff,
                &h.plan,
                files,
                (&h.fixture.parent.join("Other.conf"), 7),
                &|| Ok(())
            )
            .is_err()
    );
    let path = h.journal_path();
    let (bytes, records) = read_journal_records(&path);
    assert_eq!(records.len(), 7);
    assert_eq!(records[6]["phase"], "runtime_activation_decided");
    assert_eq!(records[6]["active_revision"], 7);
    assert_eq!(records[6]["target_revision"], 8);
    h.journal = None;
    h.registration = None;
    h.handoff = None;
    let held_original = h.held_original.clone().unwrap();
    let inspect = || released(&h.fixture)[0].state;
    assert_eq!(
        inspect(),
        EditorTailscaleJournalState::RuntimeActivationUnconfirmed
    );
    let held_candidate = h.fixture.parent.join("held-candidate.conf");
    std::fs::rename(&h.owner, &held_candidate).unwrap();
    std::fs::rename(&held_original, &h.owner).unwrap();
    assert_eq!(inspect(), EditorTailscaleJournalState::SourceChanged);
    assert_eq!(std::fs::read_to_string(&h.owner).unwrap(), h.text);
    std::fs::rename(&h.owner, &held_original).unwrap();
    std::fs::rename(&held_candidate, &h.owner).unwrap();
    assert_eq!(
        inspect(),
        EditorTailscaleJournalState::RuntimeActivationUnconfirmed
    );
    for (key, value) in [
        (
            "active_profile",
            serde_json::json!(h.fixture.parent.join("Other.conf")),
        ),
        ("active_revision", serde_json::json!(8)),
        ("target_revision", serde_json::json!(9)),
        ("runtime_commit_sha256", serde_json::json!("0".repeat(64))),
        (
            "candidate_profile_sha256",
            serde_json::json!("0".repeat(64)),
        ),
        ("unexpected", serde_json::json!(true)),
    ] {
        let mut altered = records.clone();
        altered[6][key] = value;
        private_write(&path, &encode_journal_records(&altered));
        assert_eq!(inspect(), EditorTailscaleJournalState::InvalidJournal);
    }
    private_write(&path, &bytes);
    assert_eq!(
        inspect(),
        EditorTailscaleJournalState::RuntimeActivationUnconfirmed
    );
    assert!(candidate.state_directory(&h.fixture.active).is_err());
    let decision: RuntimeActivationDecisionRecord =
        serde_json::from_value(records[6].clone()).unwrap();
    let activated = RuntimeActivatedRecord {
        phase: "runtime_activated".into(),
        id: decision.id.clone(),
        preview: decision.preview.clone(),
        intent: decision.intent.clone(),
        decision_sha256: hex::encode(Sha256::digest(serde_json::to_vec(&decision).unwrap())),
        active_profile: decision.active_profile.clone(),
        active_revision: decision.target_revision,
        candidate_profile_sha256: decision.candidate_profile_sha256.clone(),
    };
    let mut completed = bytes.clone();
    completed.push(b'\n');
    completed.extend(serde_json::to_vec(&activated).unwrap());
    private_write(&path, &completed);
    assert_eq!(
        inspect(),
        EditorTailscaleJournalState::RuntimeActivatedUnconfirmed
    );
    // A syntactically valid completion is not activation authority.
    assert!(candidate.state_directory(&h.fixture.active).is_err());
    h.cleanup(true);
}

#[tokio::test]
async fn inactive_save_commit_admits_prepared_bindings_and_retains_old_connections() {
    use recovery::EditorTailscaleJournalState;
    use std::sync::Arc;
    for previous in [false, true] {
        let mut h = PublicationHarness::new().await;
        if previous {
            h.install_previous_registry(None);
        }
        let config = tailscale_config!(&h.text);
        let old = config
            .with_registered_identity(&h.owner, &h.fixture.active.state_dir)
            .unwrap();
        let old_directory = old.state_directory(&h.fixture.active).unwrap();
        let old_binding = old.registered_identity.as_ref().map(Arc::downgrade);
        let preview = "4".repeat(32);
        h.open_journal(&preview);
        h.checkpoint_and_begin(&preview);
        h.publish_candidates(true);
        h.register_and_publish();
        let intent = h.prepare_commit(7, b"mock-profile");
        let candidate = h
            .registration
            .as_ref()
            .unwrap()
            .prepare_runtime_binding(&h.owner, &config, &h.fixture.active.state_dir)
            .unwrap()
            .bind(&h.owner, &config, &h.fixture.active.state_dir)
            .unwrap();
        let repeated = h
            .registration
            .as_ref()
            .unwrap()
            .prepare_runtime_binding(&h.owner, &config, &h.fixture.active.state_dir)
            .unwrap()
            .bind(&h.owner, &config, &h.fixture.active.state_dir)
            .unwrap();
        assert!(Arc::ptr_eq(
            candidate.registered_identity.as_ref().unwrap(),
            repeated.registered_identity.as_ref().unwrap(),
        ));
        assert!(candidate.state_directory(&h.fixture.active).is_err());
        assert!(
            candidate
                .registered_identity
                .as_ref()
                .unwrap()
                .acquire_writer()
                .is_err()
        );
        h.exchange_selection();
        let active = h.fixture.parent.join("Active.conf");
        private_write(&active, b"[Rule]\nFINAL,DIRECT\n");
        let files = h.candidate_files.as_ref().unwrap();
        let journal = h.journal.as_mut().unwrap();
        let registration = h.registration.as_mut().unwrap();
        let handoff = h.handoff.as_ref().unwrap();
        for invalid in [(h.plan.profile_path.as_path(), 7), (active.as_path(), 8)] {
            assert!(
                journal
                    .commit_save_only(registration, handoff, &h.plan, files, invalid, &|| Ok(()))
                    .is_err()
            );
            assert!(candidate.state_directory(&h.fixture.active).is_err());
            assert!(journal.save_only.is_none());
        }
        assert!(
            journal
                .commit_save_only(
                    registration,
                    handoff,
                    &h.plan,
                    files,
                    (&active, 7),
                    &|| Err(anyhow!("mock-expired"))
                )
                .is_err()
        );
        assert!(journal.save_only.is_none());
        assert!(candidate.state_directory(&h.fixture.active).is_err());
        assert_eq!(
            journal
                .commit_save_only(registration, handoff, &h.plan, files, (&active, 7), &|| Ok(
                    ()
                ))
                .unwrap(),
            intent
        );
        assert!(registration.rollback().is_err());
        assert!(registration.discard().is_err());
        let saved = config
            .with_registered_identity(&h.owner, &h.fixture.active.state_dir)
            .unwrap();
        let saved_directory = saved.state_directory(&h.fixture.active).unwrap();
        assert_ne!(saved_directory, old_directory);
        assert_eq!(
            candidate.state_directory(&h.fixture.active).unwrap(),
            saved_directory
        );
        let writer = candidate
            .registered_identity
            .as_ref()
            .unwrap()
            .acquire_writer()
            .unwrap();
        assert!(
            saved
                .registered_identity
                .as_ref()
                .unwrap()
                .acquire_writer()
                .is_err()
        );
        drop(writer);
        drop(
            crate::runtime::outbound::tailscale::registry::fixtures::released_writer(
                saved.registered_identity.as_ref().unwrap(),
            ),
        );
        private_write(
            &saved_directory.join("tailscaled.state"),
            b"mock-updated-official-state",
        );
        saved.state_directory(&h.fixture.active).unwrap();
        candidate.state_directory(&h.fixture.active).unwrap();
        assert_eq!(
            old.state_directory(&h.fixture.active).unwrap(),
            old_directory
        );
        h.registration = None;
        h.handoff = None;
        assert_eq!(
            old.state_directory(&h.fixture.active).unwrap(),
            old_directory
        );
        let path = h.journal_path();
        let (journal_bytes, records) = read_journal_records(&path);
        assert_eq!(records.len(), 7);
        assert_eq!(records[6]["phase"], "save_only_committed");
        assert_eq!(records[6]["active_revision"], 7);
        private_write(&path, b"mock-foreign-journal");
        assert!(h.journal.as_mut().unwrap().finish_saved().is_err());
        assert!(saved_directory.join("tailscaled.state").exists());
        private_write(&path, &journal_bytes);
        h.journal = None;
        assert_eq!(
            candidate.state_directory(&h.fixture.active).unwrap(),
            saved_directory
        );
        drop(
            crate::runtime::outbound::tailscale::registry::fixtures::released_writer(
                candidate.registered_identity.as_ref().unwrap(),
            ),
        );
        // A later replacement must include the admitted precompiled binding.
        let next_transaction = "5".repeat(32);
        let mut next = registration::Registration::create(
            &h.fixture.active.state_dir,
            &h.scope,
            &next_transaction,
        )
        .unwrap();
        next.populate(&h.staged).unwrap();
        next.publish().unwrap();
        let next_handoff = next.prepare_previous_runtime_handoff().unwrap();
        assert_eq!(next_handoff.binding_count(), 2);
        let registry_root = h.fixture.active.state_dir.join("tailscale/registry-v1");
        let public = registry_root.join(format!("{}.json", h.scope));
        let pending = registry_root.join(format!(".{}.pending", h.scope));
        let retired = registry_root.join(format!(".{}.{next_transaction}.retired", h.scope));
        std::fs::rename(&public, &retired).unwrap();
        std::fs::rename(&pending, &public).unwrap();
        assert_eq!(
            candidate.state_directory(&h.fixture.active).unwrap(),
            saved_directory
        );
        let held = retired.with_extension("held");
        std::fs::rename(&retired, &held).unwrap();
        private_write(&retired, &std::fs::read(&held).unwrap());
        assert!(candidate.state_directory(&h.fixture.active).is_err());
        std::fs::remove_file(&retired).unwrap();
        std::fs::rename(&held, &retired).unwrap();
        std::fs::rename(&public, &pending).unwrap();
        std::fs::rename(&retired, &public).unwrap();
        next.rollback().unwrap();
        next.discard().unwrap();
        drop(next_handoff);
        assert_eq!(
            candidate.state_directory(&h.fixture.active).unwrap(),
            saved_directory
        );
        let inspections = released(&h.fixture);
        assert_eq!(inspections.len(), 1);
        assert_eq!(
            inspections[0].state,
            EditorTailscaleJournalState::SaveCommitUnconfirmed
        );
        let held_original = h.held_original.clone().unwrap();
        let held_candidate = h.fixture.parent.join("held-candidate.conf");
        std::fs::rename(&h.owner, &held_candidate).unwrap();
        std::fs::rename(&held_original, &h.owner).unwrap();
        assert_eq!(
            released(&h.fixture)[0].state,
            EditorTailscaleJournalState::SourceChanged
        );
        assert_eq!(std::fs::read_to_string(&h.owner).unwrap(), h.text);
        assert!(saved_directory.join("tailscaled.state").exists());
        std::fs::rename(&h.owner, &held_original).unwrap();
        std::fs::rename(&held_candidate, &h.owner).unwrap();
        assert_eq!(
            released(&h.fixture)[0].state,
            EditorTailscaleJournalState::SaveCommitUnconfirmed
        );
        for (key, value) in [
            ("active_profile", serde_json::json!(h.plan.profile_path)),
            ("active_revision", serde_json::json!(8)),
            (
                "selection_exchange_sha256",
                serde_json::json!("0".repeat(64)),
            ),
            ("unexpected", serde_json::json!(true)),
        ] {
            let mut altered = records.clone();
            altered[6][key] = value;
            private_write(&path, &encode_journal_records(&altered));
            assert_eq!(
                released(&h.fixture)[0].state,
                EditorTailscaleJournalState::InvalidJournal
            );
            assert!(saved_directory.join("tailscaled.state").exists());
        }
        private_write(&path, &journal_bytes);
        if previous {
            let retired = registry_root.join(format!(".{}.{}.retired", h.scope, h.transaction));
            let held = retired.with_extension("held");
            std::fs::rename(&retired, &held).unwrap();
            private_write(&retired, &std::fs::read(&held).unwrap());
            assert!(old.state_directory(&h.fixture.active).is_err());
            std::fs::remove_file(&retired).unwrap();
            std::fs::rename(&held, &retired).unwrap();
            // Later public selection changes must not strand old connections.
            std::fs::remove_file(&public).unwrap();
            assert_eq!(
                old.state_directory(&h.fixture.active).unwrap(),
                old_directory
            );
        }
        drop(old);
        assert!(old_binding.is_none_or(|binding| binding.upgrade().is_none()));
        h.cleanup(true);
    }
}

#[tokio::test]
async fn selection_exchange_is_durable_reversible_and_keeps_candidate_admission_closed() {
    use std::io::{Seek as _, SeekFrom};
    for previous_mode in [None, Some(0o600), Some(0o400)] {
        let previous = previous_mode.is_some();
        let mut h = PublicationHarness::new().await;
        if previous {
            h.install_previous_registry(previous_mode);
        }
        let config = tailscale_config!(&h.text);
        let old = config
            .with_registered_identity(&h.owner, &h.fixture.active.state_dir)
            .unwrap();
        let old_directory = old.state_directory(&h.fixture.active).unwrap();
        let preview = "4".repeat(32);
        h.open_journal(&preview);
        h.checkpoint_and_begin(&preview);
        h.publish_candidates(false);
        h.register_and_publish();
        assert!(
            h.journal
                .as_mut()
                .unwrap()
                .prepare_selection_exchange(
                    h.registration.as_ref().unwrap(),
                    &h.plan,
                    h.candidate_files.as_ref().unwrap(),
                )
                .is_err()
        );
        h.prepare_commit(1, b"mock-candidate-profile");
        let binding = h
            .registration
            .as_ref()
            .unwrap()
            .prepare_runtime_binding(&h.owner, &config, &h.fixture.active.state_dir)
            .unwrap();
        let candidate = binding
            .bind(&h.owner, &config, &h.fixture.active.state_dir)
            .unwrap();
        let handoff = h
            .registration
            .as_ref()
            .unwrap()
            .prepare_previous_runtime_handoff()
            .unwrap();
        let permit = h
            .journal
            .as_mut()
            .unwrap()
            .prepare_selection_exchange(
                h.registration.as_ref().unwrap(),
                &h.plan,
                h.candidate_files.as_ref().unwrap(),
            )
            .unwrap();
        let path = h.journal_path();
        let (bytes, records) = read_journal_records(&path);
        assert_eq!(records.len(), 6);
        assert_eq!(records[5]["phase"], "selection_exchange_prepared");
        {
            let journal = h.journal.as_mut().unwrap();
            journal.selection_exchange_ready = false;
            journal.written -= 3;
            journal.file.set_len(journal.written as u64).unwrap();
            journal
                .file
                .seek(SeekFrom::Start(journal.written as u64))
                .unwrap();
        }
        assert!(
            h.registration
                .as_mut()
                .unwrap()
                .exchange_selection(&permit, &handoff, &|| Ok(()))
                .is_err()
        );
        h.journal
            .as_mut()
            .unwrap()
            .prepare_selection_exchange(
                h.registration.as_ref().unwrap(),
                &h.plan,
                h.candidate_files.as_ref().unwrap(),
            )
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        let registry = h.fixture.active.state_dir.join("tailscale/registry-v1");
        let public = registry.join(format!("{}.json", h.scope));
        let pending = registry.join(format!(".{}.pending", h.scope));
        let old_record = previous.then(|| std::fs::read(&public).unwrap());
        let candidate_record = std::fs::read(&pending).unwrap();
        let original_inode = if previous {
            Some(std::os::unix::fs::MetadataExt::ino(
                &std::fs::metadata(&public).unwrap(),
            ))
        } else {
            None
        };
        let registration = h.registration.as_mut().unwrap();
        assert!(
            registration
                .exchange_selection(&permit, &handoff, &|| Err(anyhow!("mock-expired")))
                .is_err()
        );
        assert_eq!(public.exists(), previous);
        assert_eq!(std::fs::read(&pending).unwrap(), candidate_record);
        std::fs::write(&path, b"mock-foreign-journal").unwrap();
        assert!(
            registration
                .exchange_selection(&permit, &handoff, &|| Ok(()))
                .is_err()
        );
        assert_eq!(public.exists(), previous);
        assert_eq!(std::fs::read(&pending).unwrap(), candidate_record);
        std::fs::write(&path, &bytes).unwrap();
        for _ in 0..2 {
            registration
                .exchange_selection(&permit, &handoff, &|| Ok(()))
                .unwrap();
            binding.verify(&h.fixture.active.state_dir).unwrap();
            assert_eq!(
                old.state_directory(&h.fixture.active).unwrap(),
                old_directory
            );
            assert!(candidate.state_directory(&h.fixture.active).is_err());
            assert!(
                candidate
                    .registered_identity
                    .as_ref()
                    .unwrap()
                    .acquire_writer()
                    .is_err()
            );
            if let Some(old_identity) = &old.registered_identity {
                drop(
                    crate::runtime::outbound::tailscale::registry::fixtures::released_writer(
                        old_identity,
                    ),
                );
            }
            assert!(
                config
                    .with_registered_identity(&h.owner, &h.fixture.active.state_dir)
                    .is_err()
            );
        }
        assert_eq!(std::fs::read(&public).unwrap(), candidate_record);
        assert_eq!(pending.exists(), previous);
        if let Some(old_record) = &old_record {
            assert_eq!(&std::fs::read(&pending).unwrap(), old_record);
            assert_eq!(
                std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&pending).unwrap()),
                original_inode.unwrap()
            );
            assert_eq!(
                std::fs::metadata(&pending).unwrap().permissions().mode() & 0o7777,
                previous_mode.unwrap()
            );
        }
        let held = registry.join("mock-held-selection");
        std::fs::rename(&public, &held).unwrap();
        private_write(&public, &candidate_record);
        assert!(registration.rollback().is_err());
        assert!(binding.verify(&h.fixture.active.state_dir).is_err());
        assert_eq!(std::fs::read(&public).unwrap(), candidate_record);
        std::fs::remove_file(&public).unwrap();
        std::fs::rename(&held, &public).unwrap();
        binding.verify(&h.fixture.active.state_dir).unwrap();
        h.journal = None;
        let registration = h.registration.as_mut().unwrap();
        assert!(
            registration
                .exchange_selection(&permit, &handoff, &|| Ok(()))
                .is_err()
        );
        assert_eq!(
            released(&h.fixture)[0].state,
            recovery::EditorTailscaleJournalState::SelectionExchangeUnconfirmed
        );
        for mutation in 0..5 {
            let mut changed = records.clone();
            match mutation {
                0 => changed[5]["intent"] = serde_json::json!("5".repeat(32)),
                1 => changed[5]["runtime_commit_sha256"] = serde_json::json!("6".repeat(64)),
                2 => changed[5]["phase"] = serde_json::json!("committed"),
                3 => changed[5]["unknown"] = serde_json::json!(true),
                4 => changed.push(changed[5].clone()),
                _ => unreachable!(),
            }
            std::fs::write(&path, encode_journal_records(&changed)).unwrap();
            assert_eq!(
                released(&h.fixture)[0].state,
                recovery::EditorTailscaleJournalState::InvalidJournal
            );
        }
        std::fs::write(&path, &bytes).unwrap();
        registration.rollback().unwrap();
        assert_eq!(public.exists(), previous);
        if let Some(old_record) = &old_record {
            assert_eq!(&std::fs::read(&public).unwrap(), old_record);
            assert_eq!(
                std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&public).unwrap()),
                original_inode.unwrap()
            );
            assert_eq!(
                std::fs::metadata(&public).unwrap().permissions().mode() & 0o7777,
                previous_mode.unwrap()
            );
        }
        assert_eq!(std::fs::read(&pending).unwrap(), candidate_record);
        assert!(binding.verify(&h.fixture.active.state_dir).is_err());
        assert_eq!(
            old.state_directory(&h.fixture.active).unwrap(),
            old_directory
        );
        assert_eq!(
            released(&h.fixture)[0].state,
            recovery::EditorTailscaleJournalState::SelectionExchangeUnconfirmed
        );
        h.registration.take().unwrap().discard().unwrap();
        h.cleanup(true);
    }
}

#[tokio::test]
async fn registration_intent_is_durable_bound_private_and_unconfirmed_after_owner_drop() {
    use std::io::{Seek, SeekFrom};
    for previous in [false, true] {
        let mut h = PublicationHarness::new().await;
        if previous {
            h.install_previous_registry(None);
        }
        let preview = "1".repeat(32);
        let id = h.open_journal(&preview);
        h.checkpoint_and_begin(&preview);
        let mut registration =
            registration::Registration::create(&h.fixture.active.state_dir, &h.scope, &id).unwrap();
        registration.populate(&h.staged).unwrap();
        let candidate = h.candidate_files.as_ref().unwrap();
        let journal = h.journal.as_mut().unwrap();
        assert!(
            journal
                .publish_registration(&mut registration, &h.plan, candidate)
                .is_err()
        );
        assert!(journal.registration.is_none());
        for file in &h.candidates {
            std::fs::rename(&file.path, &file.target).unwrap();
        }
        journal
            .publish_registration(&mut registration, &h.plan, candidate)
            .unwrap();
        let profile_digest = hex::encode(Sha256::digest(b"mock-candidate-profile"));
        for revision in [0, u64::MAX] {
            assert!(
                journal
                    .prepare_runtime_commit(
                        &registration,
                        &h.plan,
                        candidate,
                        revision,
                        &profile_digest
                    )
                    .is_err()
            );
        }
        let intent = journal
            .prepare_runtime_commit(&registration, &h.plan, candidate, 1, &profile_digest)
            .unwrap();
        // Model a failed append with only this owner's exact prefix retained.
        journal.runtime_commit_ready = false;
        journal.written -= 3;
        journal.file.set_len(journal.written as u64).unwrap();
        journal
            .file
            .seek(SeekFrom::Start(journal.written as u64))
            .unwrap();
        journal.verify().unwrap();
        assert!(journal.runtime_commit_intent().is_err());
        assert_eq!(
            journal
                .prepare_runtime_commit(&registration, &h.plan, candidate, 1, &profile_digest)
                .unwrap(),
            intent
        );
        assert!(
            journal
                .prepare_runtime_commit(&registration, &h.plan, candidate, 2, &profile_digest)
                .is_err()
        );
        assert!(
            journal
                .prepare_runtime_commit(&registration, &h.plan, candidate, 1, &"2".repeat(64))
                .is_err()
        );
        let path = h.journal_path();
        let (bytes, records) = read_journal_records(&path);
        assert_eq!(records.len(), 5);
        assert_eq!(records[3]["phase"], "identity_prepared");
        assert_eq!(records[4]["phase"], "runtime_commit_prepared");
        assert_eq!(records[4]["intent"], intent);
        for marker in [
            "mock-private-state",
            "control.example.test",
            "bW9jaw==",
            "mock-before",
        ] {
            assert!(!String::from_utf8(bytes.clone()).unwrap().contains(marker));
        }
        let cancel = tokio_util::sync::CancellationToken::new();
        assert_eq!(
            recovery::inspect_all(&h.fixture.active.state_dir, &cancel).unwrap()[0].state,
            recovery::EditorTailscaleJournalState::InUse
        );
        h.journal = None;
        assert_eq!(
            released(&h.fixture)[0].state,
            recovery::EditorTailscaleJournalState::RuntimeCommitUnconfirmed
        );
        let registered = records[3]["registration"]["identity"].as_str().unwrap();
        std::fs::write(&path, encode_journal_records(&records[..4])).unwrap();
        assert_eq!(
            released(&h.fixture)[0].state,
            recovery::EditorTailscaleJournalState::RegistrationUnconfirmed
        );
        std::fs::write(&path, &bytes).unwrap();
        let tail = h.fixture.active.state_dir.join("tailscale");
        let directory = tail.join("registered-v1").join(registered);
        let registry = tail.join("registry-v1");
        for (target, contents) in [
            (
                directory.join("tailscaled.state"),
                b"mock-changed-state".as_slice(),
            ),
            (
                directory.join("spike-pending-publication"),
                b"mock-changed-marker".as_slice(),
            ),
        ] {
            let original = std::fs::read(&target).unwrap();
            std::fs::write(&target, contents).unwrap();
            assert_eq!(
                released(&h.fixture)[0].state,
                recovery::EditorTailscaleJournalState::RegistrationChanged
            );
            assert_eq!(std::fs::read(&target).unwrap(), contents);
            std::fs::write(&target, original).unwrap();
        }
        for target in [
            directory.join("tailscaled.state"),
            directory.join("spike-pending-publication"),
            registry.join(format!(".{}.pending", h.scope)),
        ] {
            let held = target.with_extension("mock-held");
            std::fs::rename(&target, &held).unwrap();
            let original = std::fs::read(&held).unwrap();
            private_write(&target, &original);
            assert_eq!(
                released(&h.fixture)[0].state,
                recovery::EditorTailscaleJournalState::RegistrationChanged
            );
            assert_eq!(std::fs::read(&target).unwrap(), original);
            std::fs::remove_file(&target).unwrap();
            std::fs::rename(held, target).unwrap();
        }
        let public = registry.join(format!("{}.json", h.scope));
        let extra = directory.join("mock-foreign-entry");
        private_write(&extra, b"mock-extra");
        assert_eq!(
            released(&h.fixture)[0].state,
            recovery::EditorTailscaleJournalState::RegistrationChanged
        );
        assert_eq!(std::fs::read(&extra).unwrap(), b"mock-extra");
        std::fs::remove_file(extra).unwrap();
        let held_directory = directory.with_extension("mock-held");
        std::fs::rename(&directory, &held_directory).unwrap();
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            released(&h.fixture)[0].state,
            recovery::EditorTailscaleJournalState::RegistrationChanged
        );
        std::fs::remove_dir(&directory).unwrap();
        std::fs::rename(held_directory, &directory).unwrap();
        let old_public = public.with_extension("mock-held");
        if previous {
            std::fs::rename(&public, &old_public).unwrap();
        }
        private_write(&public, b"mock-foreign-record");
        assert_eq!(
            released(&h.fixture)[0].state,
            recovery::EditorTailscaleJournalState::RegistrationChanged
        );
        assert_eq!(std::fs::read(&public).unwrap(), b"mock-foreign-record");
        std::fs::remove_file(&public).unwrap();
        if previous {
            std::fs::rename(&old_public, &public).unwrap();
        }
        let source = &h.plan.documents[0];
        std::fs::write(&source.path, "mock-foreign-source").unwrap();
        assert_eq!(
            released(&h.fixture)[0].state,
            recovery::EditorTailscaleJournalState::SourceChanged
        );
        assert_eq!(
            std::fs::read_to_string(&source.path).unwrap(),
            "mock-foreign-source"
        );
        std::fs::write(&source.path, &source.source).unwrap();
        assert_eq!(
            released(&h.fixture)[0].state,
            recovery::EditorTailscaleJournalState::RuntimeCommitUnconfirmed
        );
        // Older version-1 transactions prepared directly in the public slot.
        let pending = registry.join(format!(".{}.pending", h.scope));
        let displaced = registry.join(format!(".{registered}.new"));
        if previous {
            std::fs::rename(&public, &displaced).unwrap();
        }
        std::fs::rename(&pending, &public).unwrap();
        assert_eq!(
            released(&h.fixture)[0].state,
            recovery::EditorTailscaleJournalState::RuntimeCommitUnconfirmed
        );
        std::fs::rename(&public, pending).unwrap();
        if previous {
            std::fs::rename(displaced, &public).unwrap();
        }
        for kind in [
            "token",
            "scope",
            "state",
            "transaction",
            "unknown",
            "trailing",
            "commit-intent",
            "commit-revision",
            "commit-profile",
            "commit-registration",
            "commit-unknown",
        ] {
            let mut changed = records.clone();
            match kind {
                "token" => changed[3]["token"] = serde_json::json!("2".repeat(32)),
                "scope" => changed[3]["registration"]["scope"] = serde_json::json!("2".repeat(64)),
                "state" => {
                    changed[3]["registration"]["state"]["sha256"] =
                        serde_json::json!("2".repeat(64))
                }
                "transaction" => {
                    changed[3]["registration"]["transaction"] = serde_json::json!("2".repeat(32))
                }
                "unknown" => changed[3]["unexpected"] = serde_json::json!(true),
                "trailing" => changed.push(serde_json::json!({})),
                "commit-intent" => changed[4]["intent"] = serde_json::json!("mock-invalid"),
                "commit-revision" => changed[4]["target_revision"] = serde_json::json!(3),
                "commit-profile" => {
                    changed[4]["candidate_profile_sha256"] = serde_json::json!("mock-invalid")
                }
                "commit-registration" => {
                    changed[4]["registration_sha256"] = serde_json::json!("2".repeat(64))
                }
                "commit-unknown" => changed[4]["unexpected"] = serde_json::json!(true),
                _ => unreachable!(),
            }
            std::fs::write(&path, encode_journal_records(&changed)).unwrap();
            assert_eq!(
                released(&h.fixture)[0].state,
                recovery::EditorTailscaleJournalState::InvalidJournal,
                "accepted {kind}"
            );
        }
        std::fs::write(&path, &bytes).unwrap();
        // Matching persisted metadata remains diagnostic, never permission to adopt.
        registration.rollback().unwrap();
        registration.discard().unwrap();
        drop(registration);
        for file in &h.restores {
            std::fs::rename(&file.path, &file.target).unwrap();
        }
        h.cleanup(true);
    }
}

#[tokio::test]
async fn file_checkpoint_is_metadata_only_idempotent_and_retains_partial_append_ownership() {
    use std::io::{Seek, SeekFrom};
    let mut h = PublicationHarness::new().await;
    h.seal_files();
    let preview = "1".repeat(32);
    let id = h.open_journal(&preview);
    let candidate = h.candidate_files.as_ref().unwrap();
    let restore = h.restore_files.as_ref().unwrap();
    let journal = h.journal.as_mut().unwrap();
    let original_length = journal.bytes.len();
    assert!(journal.checkpoint_id().is_err());
    assert!(
        journal
            .checkpoint_files(&"2".repeat(32), &h.plan, candidate, restore)
            .is_err()
    );
    assert!(
        journal
            .checkpoint_files(&preview, &h.plan, restore, candidate)
            .is_err()
    );
    assert_eq!(journal.bytes.len(), original_length);
    assert_eq!(
        journal
            .checkpoint_files(&preview, &h.plan, candidate, restore)
            .unwrap(),
        id
    );
    assert_eq!(journal.checkpoint_id().unwrap(), id);
    let full = journal.bytes.clone();
    assert_eq!(
        journal
            .checkpoint_files(&preview, &h.plan, candidate, restore)
            .unwrap(),
        id
    );
    assert_eq!(journal.bytes, full);
    let checkpoint: FileCheckpoint = serde_json::from_slice(&full[original_length..]).unwrap();
    assert_eq!(checkpoint.candidates.len(), h.candidates.len());
    assert_eq!(checkpoint.restores.len(), h.restores.len());
    for marker in [
        "mock-private-state",
        "control.example.test",
        "bW9jaw==",
        "hostname=mock-before",
    ] {
        assert!(!String::from_utf8(full.clone()).unwrap().contains(marker));
    }
    // Model a short append before acknowledgement, retaining the exact
    // prefix and writer cursor that a failed system write would leave.
    journal.checkpoint_ready = false;
    journal.written = original_length + 5;
    journal.file.set_len(journal.written as u64).unwrap();
    journal.file.seek(SeekFrom::End(0)).unwrap();
    journal.verify().unwrap();
    assert!(journal.checkpoint_id().is_err());
    journal
        .checkpoint_files(&preview, &h.plan, candidate, restore)
        .unwrap();
    assert_eq!(journal.bytes, full);
    journal.verify().unwrap();
    assert_eq!(
        recovery::inspect_all(
            &h.fixture.active.state_dir,
            &tokio_util::sync::CancellationToken::new()
        )
        .unwrap()[0]
            .state,
        recovery::EditorTailscaleJournalState::InUse
    );
    let token = journal.begin_file_publication(&preview).unwrap();
    assert_eq!(token.len(), 32);
    assert_eq!(journal.begin_file_publication(&preview).unwrap(), token);
    assert!(journal.begin_file_publication(&"2".repeat(32)).is_err());
    assert!(
        journal
            .checkpoint_files(&preview, &h.plan, candidate, restore)
            .is_err()
    );
    let full_transition = journal.bytes.clone();
    journal.publishing_ready = false;
    journal.written = full.len() + 5;
    journal.file.set_len(journal.written as u64).unwrap();
    journal.file.seek(SeekFrom::End(0)).unwrap();
    assert!(journal.file_publication_token().is_err());
    assert_eq!(journal.begin_file_publication(&preview).unwrap(), token);
    assert_eq!(journal.bytes, full_transition);
    // Caller-owned files survive guarded journal retirement.
    journal.discard().unwrap();
    assert!(
        h.candidates
            .iter()
            .chain(&h.restores)
            .all(|file| file.path.exists())
    );
    h.cleanup(true);
}

pub(crate) async fn prepared_fixture(
    fixture: &Fixture,
) -> (
    ProxyEditorStorage,
    AuthorizedIdentity,
    StagedIdentity,
    EditorProxyKeystoreEditPlan,
    PathBuf,
    String,
) {
    let owner = fixture.parent.join("Owner.conf");
    let cache = fixture.parent.join("cache");
    let text = PUBLICATION_PROFILE;
    std::fs::write(&owner, text).unwrap();
    let sources = EditorTestSources::load(&owner, &cache, None, None)
        .await
        .unwrap();
    let entry = crate::profile::proxy_profile_entries(text)
        .unwrap()
        .remove(0);
    let definition = entry.definition.unwrap();
    let context = read_cached_named_tunnel_proxy_sources(
        &owner,
        &owner,
        &cache,
        None,
        &definition,
        Some(sources.binding()),
    )
    .await
    .unwrap();
    let node = EditorProxySaveDraft::NamedTunnel {
        original_name: None,
        draft: crate::named_tunnel::sources::BoundNamedTunnelProxyDraft {
            profile_path: owner.clone(),
            proxy_path: owner.clone(),
            installed_dir: None,
            expected_binding: context.sources.binding,
            mutation: ProxyDraftMutation::Update {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                definition,
            },
            tunnel_sources: vec![NamedTunnelSourceDraft {
                path: owner.clone(),
                section: "Tailscale".into(),
                name: "mock-tailnet".into(),
                changes: vec![crate::profile::ProfileValueChange {
                    key: "hostname".into(),
                    expected_value: "mock-before".into(),
                    value: Some("mock-after".into()),
                }],
                declarations: vec![],
                blocks: vec![],
            }],
            acknowledge_shared_references: false,
        },
    };
    let (plan, _) = sources
        .plan_tailscale_identity_save(node, None, false)
        .await
        .unwrap();
    let storage = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
    let (identity, staged) = stage_identity(
        &storage,
        &fixture.active.state_dir,
        &owner,
        sources.profile(),
        "mock-tailnet",
    );
    (storage, identity, staged, plan, owner, text.into())
}

#[tokio::test]
async fn tailscale_identity_matches_frozen_copy_candidate_not_original_section() {
    use crate::named_tunnel::sources::BoundNamedTunnelProxyDraft;
    use crate::runtime::outbound::tailscale::{
        authorization::DraftAuthorization, config_from_profile, hex_prefix,
    };
    use std::os::unix::fs::OpenOptionsExt;
    let fixture = Fixture::new();
    let owner = fixture.parent.join("Owner.conf");
    let leaf = fixture.parent.join("Tunnel.conf");
    let cache = fixture.parent.join("cache");
    let text = "[Proxy]\nOriginal = tailscale,section-name=Original\n[Tailscale Original]\n#!include Tunnel.conf #!MACOS-ONLY\n[Rule]\nFINAL,DIRECT\n";
    std::fs::write(&owner, text).unwrap();
    std::fs::write(&leaf, "[Tailscale Original]\ninteractive-login=true\ncontrol-url=https://control.example.test/service\n").unwrap();
    let entry = crate::profile::proxy_profile_entries(text)
        .unwrap()
        .remove(0);
    let prepared = crate::unlink::transaction::prepare_copied_named_tunnel_proxy_graph(
        &owner,
        &owner,
        &cache,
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
    let section = &save.plan().edit.name;
    let config = config_from_profile(save.candidate_profile(), section).unwrap();
    let mut storage = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
    let lease = storage.lease().unwrap();
    let directory = lease
        .directories()
        .state_dir
        .join("tailscale")
        .join(hex_prefix(&config.identity_digest, 32));
    crate::runtime::directories::ensure_private_directory(&directory).unwrap();
    let path = directory.join("tailscaled.state");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    std::io::Write::write_all(&mut file, b"mock-copy-identity").unwrap();
    drop(file);
    let identity = AuthorizedIdentity::capture(&owner, &config, lease).unwrap();
    let login = DraftAuthorization::mock(config, fixture.active.clone());
    login
        .verify_save_identity(&owner, save.candidate_profile(), section, &identity)
        .unwrap();
    assert!(
        login
            .verify_save_identity(&owner, save.candidate_profile(), "Original", &identity)
            .is_err()
    );
    let mut foreign = save.candidate_profile().clone();
    for block in &mut foreign.sections {
        if block.name == "Tailscale" && block.arg.as_deref() == Some(section) {
            for entry in &mut block.entries {
                if let crate::profile::Entry::KeyValue { key, value, .. } = entry
                    && key == "control-url"
                {
                    *value = "https://other.example.test/service".into();
                }
            }
        }
    }
    assert!(
        login
            .verify_save_identity(&owner, &foreign, section, &identity)
            .is_err()
    );
    assert!(
        save.plan()
            .new_documents
            .iter()
            .all(|document| !document.path.exists())
    );
    assert_eq!(std::fs::read_to_string(&owner).unwrap(), text);
    drop(identity);
    storage.cleanup().unwrap();
}

#[tokio::test]
async fn prepared_publication_journal_is_private_durable_and_metadata_only() {
    let fixture = Fixture::new();
    let (mut storage, identity, mut staged, mut plan, owner, original) =
        prepared_fixture(&fixture).await;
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
    assert!(journal.id().is_err());
    journal.populate().unwrap();
    let id = journal.id().unwrap().to_owned();
    assert_eq!(journal.id().unwrap(), id);
    let path = journal_path(&fixture, &id);
    let bytes = std::fs::read(&path).unwrap();
    let text = String::from_utf8(bytes.clone()).unwrap();
    for secret in [
        "mock-private-state",
        "bW9jaw==",
        "control.example.test",
        "mock-before",
        "mock-after",
    ] {
        assert!(!text.contains(secret));
    }
    let record: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(record["version"], 1);
    assert_eq!(record["phase"], "prepared");
    assert_eq!(record["staged"]["id"], staged.id().unwrap());
    assert_eq!(
        record["sources"][0]["original_sha256"],
        hex::encode(Sha256::digest(original.as_bytes()))
    );
    assert_ne!(
        record["sources"][0]["original_sha256"],
        record["sources"][0]["candidate_sha256"]
    );
    assert_eq!(
        record["sources"][0]["candidate_sha256"],
        record["sources"][1]["candidate_sha256"]
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(std::fs::read_to_string(&owner).unwrap(), original);
    assert!(
        !fixture
            .active
            .state_dir
            .join("tailscale/registry-v1")
            .exists()
    );
    assert!(
        !fixture
            .active
            .state_dir
            .join("tailscale/registered-v1")
            .exists()
    );
    journal.discard().unwrap();
    journal.discard().unwrap();
    assert!(!path.exists());
    staged.id().unwrap();
    staged.discard().unwrap();
    drop(identity);
    storage.cleanup().unwrap();
}

#[tokio::test]
async fn prepared_publication_preserves_foreign_journals_and_restores_cleanup() {
    for kind in [
        "contents", "inode", "symlink", "hardlink", "public", "parent",
    ] {
        let mut h = PublicationHarness::new().await;
        h.open_journal(&"1".repeat(32));
        let directory = h.fixture.active.state_dir.join("tailscale/transactions-v1");
        let path = h.journal_path();
        let held = h.fixture.parent.join("held-journal");
        let original = std::fs::read(&path).unwrap();
        match kind {
            "contents" => std::fs::write(&path, b"mock-external-journal").unwrap(),
            "public" => {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap()
            }
            "hardlink" => std::fs::hard_link(&path, &held).unwrap(),
            "parent" => {
                std::fs::rename(&directory, &held).unwrap();
                crate::runtime::directories::ensure_private_directory(&directory).unwrap();
            }
            _ => {
                std::fs::rename(&path, &held).unwrap();
                if kind == "symlink" {
                    symlink(&held, &path).unwrap();
                } else {
                    private_write(&path, &original);
                }
            }
        }
        let journal = h.journal.as_mut().unwrap();
        assert!(journal.id().is_err(), "accepted {kind}");
        assert!(journal.discard().is_err(), "deleted {kind}");
        assert!(std::fs::symlink_metadata(&directory).is_ok());
        h.staged.id().unwrap();
        match kind {
            "contents" => std::fs::write(&path, &original).unwrap(),
            "public" => {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap()
            }
            "hardlink" => std::fs::remove_file(&held).unwrap(),
            "parent" => {
                std::fs::remove_dir(&directory).unwrap();
                std::fs::rename(&held, &directory).unwrap();
            }
            _ => {
                std::fs::remove_file(&path).unwrap();
                std::fs::rename(&held, &path).unwrap();
            }
        }
        journal.discard().unwrap();
        h.cleanup(true);
    }
}

#[tokio::test]
async fn prepared_publication_rejects_changed_sources_wrong_storage_and_unsafe_directory() {
    for changed in [
        "sources",
        "storage",
        "directory",
        "state",
        "relative-cache",
        "preview",
    ] {
        let fixture = Fixture::new();
        let (mut storage, identity, mut staged, mut plan, owner, _) =
            prepared_fixture(&fixture).await;
        let other = fixture.parent.join("other-state");
        crate::runtime::directories::ensure_private_directory(&other).unwrap();
        let directory = fixture.active.state_dir.join("tailscale/transactions-v1");
        match changed {
            "sources" => std::fs::write(&owner, b"mock-external-profile").unwrap(),
            "storage" => {}
            "relative-cache" => plan.cache_dir = "relative-cache".into(),
            "preview" => {}
            "directory" => symlink(&other, &directory).unwrap(),
            "state" => {
                let path = fixture
                    .active
                    .state_dir
                    .join("tailscale/pending-v1")
                    .join(format!("{}.state", staged.id().unwrap()));
                std::fs::write(path, b"mock-external-state").unwrap();
            }
            _ => unreachable!(),
        }
        let root = if changed == "storage" {
            &other
        } else {
            &fixture.active.state_dir
        };
        assert!(
            PreparedPublication::create(
                root,
                &staged,
                identity.scope_digest(),
                &if changed == "preview" {
                    "A".repeat(32)
                } else {
                    "1".repeat(32)
                },
                &plan
            )
            .is_err()
        );
        assert!(!other.join("tailscale/transactions-v1").exists());
        if changed == "directory" {
            assert!(
                std::fs::symlink_metadata(&directory)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
        } else {
            assert!(!directory.exists());
        }
        if changed == "state" {
            let path = std::fs::read_dir(fixture.active.state_dir.join("tailscale/pending-v1"))
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            assert_eq!(std::fs::read(&path).unwrap(), b"mock-external-state");
            assert!(staged.discard().is_err());
            std::fs::write(path, b"mock-private-state").unwrap();
        }
        staged.discard().unwrap();
        drop(identity);
        storage.cleanup().unwrap();
    }
}

#[tokio::test]
async fn prepared_publication_keeps_failed_write_prefix_for_guarded_cleanup() {
    for partial in [false, true] {
        let mut h = PublicationHarness::new().await;
        h.create_unpopulated_journal(&"1".repeat(32));
        let journal = h.journal.as_mut().unwrap();
        if partial {
            journal.file.write_all(&journal.bytes[..5]).unwrap();
            journal.written = 5;
        } else {
            journal.file = journal
                .anchors
                .last()
                .unwrap()
                .dir
                .open(&journal.name)
                .unwrap();
        }
        assert!(journal.populate().is_err());
        assert!(journal.id().is_err());
        journal.verify().unwrap();
        journal.discard().unwrap();
        h.cleanup(true);
    }
}
