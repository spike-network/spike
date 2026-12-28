//! Owner-bound publication journal for Tailscale proxy saves. Runtime
//! activation remains a separate handoff through the identity registry.

use crate::runtime::outbound::tailscale::publication::{
    CommittedIdentityPermit, MAX_JOURNAL_BYTES, SelectionExchangePermit, registration,
    verify_journal_snapshot,
};
use crate::runtime::outbound::tailscale::{registry::Anchor, staging::StagedIdentity};
use crate::section::preview::EditorProxyKeystoreEditPlan;
use anyhow::{Result, anyhow, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};
use spike_fs::private::{self as private_fs, Inspect as _, PrivateOpen as _};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

mod activation;
pub(crate) mod creations;
pub(crate) mod files;
pub(crate) mod recovery;
mod save;

#[derive(Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistrationCheckpoint {
    phase: String,
    id: String,
    preview: String,
    token: String,
    registration: registration::RegistrationGuard,
}

#[derive(Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeCommitRecord {
    phase: String,
    id: String,
    preview: String,
    token: String,
    intent: String,
    registration_sha256: String,
    namespace_binding: String,
    candidate_profile_sha256: String,
    runtime_revision: u64,
    target_revision: u64,
}

#[derive(Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectionExchangeRecord {
    phase: String,
    id: String,
    preview: String,
    intent: String,
    runtime_commit_sha256: String,
}

#[derive(Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SaveOnlyRecord {
    phase: String,
    id: String,
    preview: String,
    intent: String,
    selection_exchange_sha256: String,
    active_profile: PathBuf,
    active_revision: u64,
}

#[derive(Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeActivationDecisionRecord {
    phase: String,
    id: String,
    preview: String,
    intent: String,
    selection_exchange_sha256: String,
    runtime_commit_sha256: String,
    active_profile: PathBuf,
    active_revision: u64,
    target_revision: u64,
    candidate_profile_sha256: String,
}

#[derive(Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeActivatedRecord {
    phase: String,
    id: String,
    preview: String,
    intent: String,
    decision_sha256: String,
    active_profile: PathBuf,
    active_revision: u64,
    candidate_profile_sha256: String,
}

#[derive(Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceGuard {
    path: PathBuf,
    target: PathBuf,
    original_identity: [u64; 2],
    original_sha256: String,
    candidate_sha256: String,
}

#[derive(Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedRecord {
    version: u32,
    phase: String,
    id: String,
    preview: String,
    scope: String,
    profile_path: PathBuf,
    section: String,
    cache_dir: PathBuf,
    installed_dir: Option<PathBuf>,
    namespace_binding: String,
    generation_guard: String,
    publication_guard: String,
    plan_sha256: String,
    staged: crate::runtime::outbound::tailscale::staging::StagedIdentityGuard,
    sources: Vec<SourceGuard>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    creations: Vec<SealedCreationGuard>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    absent_dependencies: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    copy_candidate_sha256: Option<String>,
}

#[derive(Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SealedFileGuard {
    target: PathBuf,
    path: PathBuf,
    directory_inode: [u64; 2],
    directory_mode: u32,
    inode: [u64; 2],
    length: u64,
    modified: std::time::SystemTime,
    mode: u32,
    original_mode: u32,
    sha256: String,
}

#[derive(Clone, Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SealedCreationGuard {
    target: PathBuf,
    path: PathBuf,
    directory_inode: [u64; 2],
    directory_mode: u32,
    inode: [u64; 2],
    length: u64,
    modified: std::time::SystemTime,
    mode: u32,
    sha256: String,
}

#[derive(Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FileCheckpoint {
    phase: String,
    id: String,
    preview: String,
    plan_sha256: String,
    candidates: Vec<SealedFileGuard>,
    restores: Vec<SealedFileGuard>,
}

#[derive(Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishingRecord {
    phase: String,
    id: String,
    preview: String,
    plan_sha256: String,
    token: String,
}

/// No Debug, Serialize or exported paths: callers receive only an opaque ID.
pub(crate) struct PreparedPublication {
    lifetime: std::sync::Arc<()>,
    anchors: Vec<Anchor>,
    id: String,
    name: String,
    bytes: Vec<u8>,
    file: cap_std::fs::File,
    inode: (u64, u64),
    written: usize,
    ready: bool,
    removed: bool,
    cleaned: bool,
    checkpoint: Option<Vec<u8>>,
    checkpoint_ready: bool,
    publishing: Option<Vec<u8>>,
    publishing_ready: bool,
    registration: Option<Vec<u8>>,
    runtime_commit: Option<Vec<u8>>,
    runtime_commit_ready: bool,
    selection_exchange: Option<Vec<u8>>,
    selection_exchange_ready: bool,
    save_only: Option<Vec<u8>>,
    save_only_complete: bool,
    runtime_activation: Option<Vec<u8>>,
    runtime_identity_ready: bool,
    runtime_activated: Option<Vec<u8>>,
    runtime_activated_ready: bool,
}

#[derive(Clone, Copy)]
enum JournalSlot {
    Checkpoint,
    Publishing,
    Registration,
    RuntimeCommit,
    SelectionExchange,
    SaveOnly,
    RuntimeActivation,
    RuntimeActivated,
}

fn build_source_guards(
    fingerprints: &[spike_profile_files::fingerprint::ProfileFileFingerprint],
    source_targets: &[crate::profile_source_edit::ProfileSourceTarget],
    validate_absolute: bool,
    missing_target: &str,
    missing_identity: &str,
    candidate_sha256: impl Fn(&Path, &str) -> String,
) -> Result<Vec<SourceGuard>> {
    let targets: BTreeMap<_, _> = source_targets
        .iter()
        .map(|source| (&source.path, &source.target))
        .collect();
    fingerprints
        .iter()
        .map(|original| {
            let target = targets
                .get(&original.path)
                .ok_or_else(|| anyhow!("{missing_target}"))?;
            if validate_absolute {
                ensure!(
                    original.path.is_absolute() && target.is_absolute(),
                    "Identity publication source is invalid"
                );
            }
            Ok(SourceGuard {
                path: original.path.clone(),
                target: (*target).clone(),
                original_identity: original
                    .identity
                    .ok_or_else(|| anyhow!("{missing_identity}"))?,
                original_sha256: original.sha256.clone(),
                candidate_sha256: candidate_sha256(target, &original.sha256),
            })
        })
        .collect()
}

/// A child another thread forks shares the journal descriptor until it
/// execs, so closing it alone would leave the journal locked, and its
/// publication in use, that long.
#[cfg(unix)]
impl Drop for PreparedPublication {
    fn drop(&mut self) {
        private_fs::unlock(&self.file);
    }
}

impl PreparedPublication {
    fn prepared_record(&self, missing: &str) -> Result<PreparedRecord> {
        serde_json::Deserializer::from_slice(&self.bytes)
            .into_iter::<PreparedRecord>()
            .next()
            .ok_or_else(|| anyhow!("{missing}"))?
            .map_err(Into::into)
    }

    fn slot_mut(&mut self, slot: JournalSlot) -> &mut Option<Vec<u8>> {
        match slot {
            JournalSlot::Checkpoint => &mut self.checkpoint,
            JournalSlot::Publishing => &mut self.publishing,
            JournalSlot::Registration => &mut self.registration,
            JournalSlot::RuntimeCommit => &mut self.runtime_commit,
            JournalSlot::SelectionExchange => &mut self.selection_exchange,
            JournalSlot::SaveOnly => &mut self.save_only,
            JournalSlot::RuntimeActivation => &mut self.runtime_activation,
            JournalSlot::RuntimeActivated => &mut self.runtime_activated,
        }
    }

    fn append_journal_slot(
        &mut self,
        slot: JournalSlot,
        record: &impl Serialize,
        bound_error: &str,
        limit_error: &str,
        before_append: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let mut bytes = vec![b'\n'];
        bytes.extend(serde_json::to_vec(record)?);
        let existing = match slot {
            JournalSlot::Checkpoint => &self.checkpoint,
            JournalSlot::Publishing => &self.publishing,
            JournalSlot::Registration => &self.registration,
            JournalSlot::RuntimeCommit => &self.runtime_commit,
            JournalSlot::SelectionExchange => &self.selection_exchange,
            JournalSlot::SaveOnly => &self.save_only,
            JournalSlot::RuntimeActivation => &self.runtime_activation,
            JournalSlot::RuntimeActivated => &self.runtime_activated,
        };
        if let Some(expected) = existing {
            ensure!(expected == &bytes, "{bound_error}");
        } else {
            ensure!(
                self.bytes.len() + bytes.len() <= MAX_JOURNAL_BYTES,
                "{limit_error}"
            );
            before_append()?;
            self.bytes.extend_from_slice(&bytes);
            *self.slot_mut(slot) = Some(bytes);
        }
        Ok(())
    }

    fn selection_exchange_permit(
        &self,
        registration: registration::RegistrationGuard,
    ) -> Result<SelectionExchangePermit> {
        Ok(SelectionExchangePermit {
            owner: std::sync::Arc::downgrade(&self.lifetime),
            anchors: self
                .anchors
                .iter()
                .map(Anchor::try_clone)
                .collect::<Result<_>>()?,
            name: self.name.clone(),
            inode: self.inode,
            bytes: self.bytes.clone(),
            registration,
        })
    }

    fn finalize_identity_handoff(
        &self,
        registration: &mut registration::Registration,
        handoff: &registration::PreviousSelectionHandoff,
        plan: &impl files::FilePlan,
        candidates: &files::SealedFiles,
        guard: registration::RegistrationGuard,
    ) -> Result<()> {
        let permit = CommittedIdentityPermit {
            journal: self.selection_exchange_permit(guard)?,
        };
        registration.finalize_committed_identity(&permit, handoff)?;
        candidates.published_sources(plan)?;
        permit.verify_journal()
    }

    fn with_copy_creations_synced<T>(
        &mut self,
        creations: &creations::SealedCreations,
        check: &dyn Fn() -> Result<()>,
        op: impl FnOnce(&mut Self, &dyn Fn() -> Result<()>) -> Result<T>,
    ) -> Result<T> {
        check()?;
        creations.sync_published_sources()?;
        let guarded_check = || {
            check()?;
            creations.published_sources()?;
            Ok(())
        };
        let result = op(self, &guarded_check)?;
        creations.published_sources()?;
        Ok(result)
    }

    pub(crate) fn create(
        state_root: &Path,
        staged: &StagedIdentity,
        scope: [u8; 32],
        preview: &str,
        plan: &EditorProxyKeystoreEditPlan,
    ) -> Result<Self> {
        crate::profile_source_edit::verify_profile_source_edit(
            &plan.documents,
            &plan.fingerprints,
            &plan.source_targets,
            crate::profile_source_edit::ProfileSourceEditPhase::Original,
        )?;
        ensure!(
            preview.len() == 32
                && preview
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "Identity publication preview is invalid"
        );
        ensure!(
            plan.cache_dir.is_absolute()
                && plan
                    .installed_dir
                    .as_ref()
                    .is_none_or(|path| path.is_absolute()),
            "Identity publication cache storage must be absolute"
        );
        let section = plan
            .sections
            .first()
            .filter(|section| plan.sections.len() == 1 && section.name == "Tailscale")
            .and_then(|section| section.arg.clone())
            .ok_or_else(|| anyhow!("Identity publication tunnel is invalid"))?;
        let documents: BTreeMap<_, _> = plan
            .documents
            .iter()
            .map(|doc| (doc.path.as_path(), doc))
            .collect();
        let target_count = plan
            .source_targets
            .iter()
            .map(|source| &source.path)
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        ensure!(
            !plan.fingerprints.is_empty()
                && plan.fingerprints.len() <= 1024
                && documents.len() == plan.documents.len()
                && target_count == plan.source_targets.len(),
            "Identity publication sources are invalid"
        );
        let sources = build_source_guards(
            &plan.fingerprints,
            &plan.source_targets,
            true,
            "Identity publication target is missing",
            "Identity publication source identity is missing",
            |target, original| {
                documents.get(target).map_or_else(
                    || original.to_owned(),
                    |doc| hex::encode(Sha256::digest(doc.source.as_bytes())),
                )
            },
        )?;
        let id = format!("{:032x}", rand::random::<u128>());
        // Serialize the existing secret-bearing plan only in memory, then persist
        // its digest. Neither official state nor configuration text enters JSON.
        let record = PreparedRecord {
            version: 1,
            phase: "prepared".into(),
            id: id.clone(),
            preview: preview.into(),
            scope: hex::encode(scope),
            profile_path: plan
                .profile_path
                .canonicalize()
                .map_err(|_| anyhow!("Identity publication profile unavailable"))?,
            section,
            cache_dir: plan.cache_dir.clone(),
            installed_dir: plan.installed_dir.clone(),
            namespace_binding: plan.namespace_binding.clone(),
            generation_guard: plan.validation.guard_binding.clone(),
            publication_guard: plan.validation.publication_guard_binding.clone(),
            plan_sha256: hex::encode(Sha256::digest(serde_json::to_vec(plan)?)),
            staged: staged.publication_guard(state_root)?,
            sources,
            creations: Vec::new(),
            absent_dependencies: Vec::new(),
            copy_candidate_sha256: None,
        };
        Self::create_record(state_root, record)
    }

    pub(crate) fn create_copy(
        state_root: &Path,
        staged: &StagedIdentity,
        scope: [u8; 32],
        preview: &str,
        plan: &crate::unlink::transaction::PreparedNamedTunnelCopySave,
        creations: &[SealedCreationGuard],
    ) -> Result<Self> {
        let binding = plan.journal_binding()?;
        plan.verify_original_sources(&binding.fingerprints, &binding.targets)?;
        let section =
            plan.tailscale_section_name("Copy publication requires a Tailscale tunnel")?;
        let sources = build_source_guards(
            &binding.fingerprints,
            &binding.targets,
            false,
            "Copy publication source target is missing",
            "Copy publication source identity is missing",
            |target, original| {
                plan.candidate_source_sha256(target)
                    .unwrap_or_else(|| original.to_owned())
            },
        )?;
        plan.verify_creation_guards(
            creations
                .iter()
                .map(|guard| (guard.target.as_path(), guard.sha256.as_str())),
        )?;
        let record = PreparedRecord {
            version: 2,
            phase: "prepared".into(),
            id: format!("{:032x}", rand::random::<u128>()),
            preview: preview.into(),
            scope: hex::encode(scope),
            profile_path: binding.profile_path,
            section: section.to_owned(),
            cache_dir: binding.cache_dir,
            installed_dir: binding.installed_dir,
            namespace_binding: binding.namespace_binding,
            generation_guard: binding.generation_guard,
            publication_guard: binding.publication_guard,
            plan_sha256: binding.plan_sha256,
            staged: staged.publication_guard(state_root)?,
            sources,
            creations: creations.to_vec(),
            absent_dependencies: binding.absent_dependencies,
            copy_candidate_sha256: Some(binding.candidate_profile_sha256),
        };
        recovery::validate(&record, &record.id)?;
        Self::create_record(state_root, record)
    }

    fn create_record(state_root: &Path, record: PreparedRecord) -> Result<Self> {
        let id = record.id.clone();
        let bytes = serde_json::to_vec(&record)?;
        ensure!(
            bytes.len() <= MAX_JOURNAL_BYTES,
            "Identity publication journal exceeds the limit"
        );
        let root_file = std::fs::OpenOptions::new()
            .read(true)
            .directory()
            .open(state_root)
            .map_err(|_| anyhow!("Identity publication storage unavailable"))?;
        let root = Anchor::from_file(
            state_root
                .canonicalize()
                .map_err(|_| anyhow!("Identity publication storage unavailable"))?,
            cap_std::fs::File::from_std(root_file),
        )?;
        root.verify()?;
        let mut anchors = vec![root];
        for name in ["tailscale", "transactions-v1"] {
            let parent = anchors.last().expect("journal parent");
            match parent.create_private_child(name) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(anyhow!("Identity publication directory unavailable")),
            }
            let child = parent
                .child(name)?
                .ok_or_else(|| anyhow!("Identity publication directory disappeared"))?;
            child.verify()?;
            anchors.push(child);
        }
        let name = format!("{id}.json");
        let mut options = cap_std::fs::OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create_new(true)
            .owner_only()
            .no_follow();
        let file = anchors
            .last()
            .expect("journal directory")
            .open_with(&name, &options)
            .map_err(|_| anyhow!("Create identity publication journal failed"))?;
        let metadata = file
            .stat()
            .map_err(|_| anyhow!("Inspect identity publication journal failed"))?;
        let mut journal = Self {
            anchors,
            id,
            name,
            bytes,
            file,
            inode: (metadata.dev(), metadata.ino()),
            written: 0,
            ready: false,
            removed: false,
            cleaned: false,
            checkpoint: None,
            checkpoint_ready: false,
            publishing: None,
            publishing_ready: false,
            registration: None,
            runtime_commit: None,
            runtime_commit_ready: false,
            selection_exchange: None,
            selection_exchange_ready: false,
            save_only: None,
            save_only_complete: false,
            runtime_activation: None,
            runtime_identity_ready: false,
            runtime_activated: None,
            runtime_activated_ready: false,
            lifetime: std::sync::Arc::new(()),
        };
        if !private_fs::try_lock(&journal.file) {
            journal.discard()?;
            return Err(anyhow!("Identity publication journal cannot be locked"));
        }
        Ok(journal)
    }

    pub(crate) fn populate(&mut self) -> Result<()> {
        ensure!(
            !self.ready && !self.removed && self.written == 0,
            "Identity publication journal already used"
        );
        ensure!(
            private_fs::try_lock(&self.file),
            "Identity publication journal is already in use"
        );
        self.verify()?;
        while self.written < self.bytes.len() {
            let count = self
                .file
                .write(&self.bytes[self.written..])
                .map_err(|_| anyhow!("Write identity publication journal failed"))?;
            ensure!(count > 0, "Identity publication journal made no progress");
            self.written += count;
        }
        self.file
            .sync_all()
            .map_err(|_| anyhow!("Sync identity publication journal failed"))?;
        self.sync_directories()?;
        self.verify()?;
        self.ready = true;
        Ok(())
    }

    pub(crate) fn id(&self) -> Result<&str> {
        ensure!(
            self.ready && !self.removed,
            "Identity publication is not prepared"
        );
        self.verify()?;
        Ok(&self.id)
    }

    pub(crate) fn checkpoint_files(
        &mut self,
        preview: &str,
        plan: &EditorProxyKeystoreEditPlan,
        candidates: &files::SealedFiles,
        restores: &files::SealedFiles,
    ) -> Result<&str> {
        let digest = hex::encode(Sha256::digest(serde_json::to_vec(plan)?));
        self.checkpoint_file_plan(preview, 1, &digest, plan, candidates, restores)
    }

    pub(crate) fn checkpoint_copy_files(
        &mut self,
        preview: &str,
        plan: &crate::unlink::transaction::PreparedNamedTunnelCopySave,
        creations: &[SealedCreationGuard],
        candidates: &files::SealedFiles,
        restores: &files::SealedFiles,
    ) -> Result<&str> {
        let record = self.prepared_record("Prepared copy journal is unavailable")?;
        ensure!(
            record.creations == creations,
            "Copy creation checkpoint changed"
        );
        let binding = plan.journal_binding()?;
        self.checkpoint_file_plan(
            preview,
            2,
            &binding.plan_sha256,
            &plan.replacement_file_plan(),
            candidates,
            restores,
        )
    }

    fn checkpoint_file_plan(
        &mut self,
        preview: &str,
        version: u32,
        plan_sha256: &str,
        plan: &impl files::FilePlan,
        candidates: &files::SealedFiles,
        restores: &files::SealedFiles,
    ) -> Result<&str> {
        ensure!(
            self.publishing.is_none(),
            "File publication has already begun"
        );
        self.id()?;
        let record = self.prepared_record("Prepared journal is unavailable")?;
        ensure!(
            record.version == version
                && record.preview == preview
                && record.plan_sha256 == plan_sha256,
            "File checkpoint plan changed"
        );
        let checkpoint = FileCheckpoint {
            phase: "files_sealed".into(),
            id: self.id.clone(),
            preview: preview.into(),
            plan_sha256: plan_sha256.into(),
            candidates: candidates.checkpoint_guards(plan, false)?,
            restores: restores.checkpoint_guards(plan, true)?,
        };
        recovery::validate_checkpoint(&record, &checkpoint)?;
        // Retain exact expected bytes before writing so partial appends can
        // be retried or guardedly retired by this same journal owner.
        self.append_journal_slot(
            JournalSlot::Checkpoint,
            &checkpoint,
            "File checkpoint is already bound",
            "File checkpoint exceeds the journal limit",
            || Ok(()),
        )?;
        self.write_pending_metadata()?;
        candidates.verify_staged(plan)?;
        restores.verify_staged(plan)?;
        self.checkpoint_ready = true;
        self.checkpoint_id()
    }

    pub(crate) fn checkpoint_id(&self) -> Result<&str> {
        ensure!(self.checkpoint_ready, "File checkpoint is not durable");
        self.id()
    }

    pub(crate) fn begin_file_publication(&mut self, preview: &str) -> Result<String> {
        self.checkpoint_id()?;
        let prepared = self.prepared_record("Prepared journal missing")?;
        ensure!(prepared.preview == preview, "Publication preview changed");
        if self.publishing.is_none() {
            let record = PublishingRecord {
                phase: "publishing".into(),
                id: self.id.clone(),
                preview: preview.into(),
                plan_sha256: prepared.plan_sha256,
                token: format!("{:032x}", rand::random::<u128>()),
            };
            self.append_journal_slot(
                JournalSlot::Publishing,
                &record,
                "",
                "Publication transition exceeds the journal limit",
                || Ok(()),
            )?;
        }
        self.write_pending_metadata()?;
        self.publishing_ready = true;
        self.file_publication_token()
    }

    pub(crate) fn file_publication_token(&self) -> Result<String> {
        ensure!(
            self.publishing_ready,
            "Publication transition is not durable"
        );
        self.verify()?;
        let record: PublishingRecord = serde_json::from_slice(
            self.publishing
                .as_ref()
                .ok_or_else(|| anyhow!("Publication transition missing"))?,
        )?;
        Ok(record.token)
    }

    pub(crate) fn publish_registration(
        &mut self,
        registration: &mut registration::Registration,
        plan: &EditorProxyKeystoreEditPlan,
        candidates: &files::SealedFiles,
    ) -> Result<()> {
        let digest = hex::encode(Sha256::digest(serde_json::to_vec(plan)?));
        self.publish_registration_for_plan(registration, 1, &digest, plan, candidates)
    }

    pub(crate) fn publish_copy_registration(
        &mut self,
        registration: &mut registration::Registration,
        plan: &crate::unlink::transaction::PreparedNamedTunnelCopySave,
        creations: &creations::SealedCreations,
        candidates: &files::SealedFiles,
    ) -> Result<()> {
        creations.published_sources()?;
        let binding = plan.journal_binding()?;
        self.publish_registration_for_plan(
            registration,
            2,
            &binding.plan_sha256,
            &plan.replacement_file_plan(),
            candidates,
        )?;
        creations.published_sources()?;
        Ok(())
    }

    fn publish_registration_for_plan(
        &mut self,
        registration: &mut registration::Registration,
        version: u32,
        plan_sha256: &str,
        plan: &impl files::FilePlan,
        candidates: &files::SealedFiles,
    ) -> Result<()> {
        let token = self.file_publication_token()?;
        candidates.published_sources(plan)?;
        if self.registration.is_none() {
            let prepared = self.prepared_record("Prepared journal missing")?;
            let guard = registration.checkpoint()?;
            let root = self.anchors[0].stat()?;
            ensure!(
                prepared.version == version
                    && prepared.plan_sha256 == plan_sha256
                    && guard.transaction == self.id
                    && guard.storage_inode == [root.dev(), root.ino()]
                    && guard.scope == prepared.scope
                    && guard.state.length == prepared.staged.length
                    && guard.state.sha256 == prepared.staged.sha256,
                "Registration identity binding changed"
            );
            let record = RegistrationCheckpoint {
                phase: "identity_prepared".into(),
                id: self.id.clone(),
                preview: prepared.preview,
                token,
                registration: guard,
            };
            recovery::validate_registration(&prepared.scope, &record)?;
            self.append_journal_slot(
                JournalSlot::Registration,
                &record,
                "",
                "Registration checkpoint exceeds the limit",
                || Ok(()),
            )?;
        }
        self.write_pending_metadata()?;
        let checkpoint: RegistrationCheckpoint =
            serde_json::from_slice(self.registration.as_ref().expect("registration intent"))?;
        registration.verify_checkpoint(&checkpoint.registration)?;
        candidates.published_sources(plan)?;
        registration.publish()?;
        candidates.published_sources(plan)?;
        Ok(())
    }

    pub(crate) fn prepare_runtime_commit(
        &mut self,
        registration: &registration::Registration,
        plan: &EditorProxyKeystoreEditPlan,
        candidates: &files::SealedFiles,
        runtime_revision: u64,
        candidate_profile_sha256: &str,
    ) -> Result<String> {
        let digest = hex::encode(Sha256::digest(serde_json::to_vec(plan)?));
        self.prepare_runtime_commit_for_plan(
            registration,
            (1, &digest),
            plan,
            candidates,
            runtime_revision,
            candidate_profile_sha256,
        )
    }

    pub(crate) fn prepare_copy_runtime_commit(
        &mut self,
        registration: &registration::Registration,
        plan: &crate::unlink::transaction::PreparedNamedTunnelCopySave,
        creations: &creations::SealedCreations,
        candidates: &files::SealedFiles,
        runtime_revision: u64,
        candidate_profile_sha256: &str,
    ) -> Result<String> {
        creations.published_sources()?;
        let binding = plan.journal_binding()?;
        let intent = self.prepare_runtime_commit_for_plan(
            registration,
            (2, &binding.plan_sha256),
            &plan.replacement_file_plan(),
            candidates,
            runtime_revision,
            candidate_profile_sha256,
        )?;
        creations.published_sources()?;
        Ok(intent)
    }

    fn prepare_runtime_commit_for_plan(
        &mut self,
        registration: &registration::Registration,
        binding: (u32, &str),
        plan: &impl files::FilePlan,
        candidates: &files::SealedFiles,
        runtime_revision: u64,
        candidate_profile_sha256: &str,
    ) -> Result<String> {
        self.file_publication_token()?;
        candidates.published_sources(plan)?;
        registration.verify()?;
        let prepared = self.prepared_record("Prepared journal missing")?;
        let checkpoint: RegistrationCheckpoint = serde_json::from_slice(
            self.registration
                .as_ref()
                .ok_or_else(|| anyhow!("Prepared registration missing"))?,
        )?;
        registration.verify_checkpoint(&checkpoint.registration)?;
        ensure!(
            prepared.version == binding.0 && prepared.plan_sha256 == binding.1,
            "Runtime commit plan changed"
        );
        let intent = if let Some(bytes) = &self.runtime_commit {
            serde_json::from_slice::<RuntimeCommitRecord>(bytes)?.intent
        } else {
            format!("{:032x}", rand::random::<u128>())
        };
        let record = RuntimeCommitRecord {
            phase: "runtime_commit_prepared".into(),
            id: self.id.clone(),
            preview: checkpoint.preview.clone(),
            token: checkpoint.token.clone(),
            intent: intent.clone(),
            registration_sha256: hex::encode(Sha256::digest(serde_json::to_vec(&checkpoint)?)),
            namespace_binding: prepared.namespace_binding.clone(),
            candidate_profile_sha256: candidate_profile_sha256.into(),
            runtime_revision,
            target_revision: runtime_revision
                .checked_add(1)
                .ok_or_else(|| anyhow!("Runtime revision exhausted"))?,
        };
        recovery::validate_runtime_commit(&prepared, &checkpoint, &record)?;
        self.append_journal_slot(
            JournalSlot::RuntimeCommit,
            &record,
            "Runtime commit is already bound",
            "Runtime commit exceeds the journal limit",
            || Ok(()),
        )?;
        self.write_pending_metadata()?;
        registration.verify_checkpoint(&checkpoint.registration)?;
        candidates.published_sources(plan)?;
        self.runtime_commit_ready = true;
        self.runtime_commit_intent()
    }

    pub(crate) fn runtime_commit_intent(&self) -> Result<String> {
        ensure!(
            self.runtime_commit_ready,
            "Runtime commit preparation is not durable"
        );
        self.verify()?;
        Ok(serde_json::from_slice::<RuntimeCommitRecord>(
            self.runtime_commit
                .as_ref()
                .ok_or_else(|| anyhow!("Runtime commit preparation missing"))?,
        )?
        .intent)
    }

    fn prepare_selection_exchange(
        &mut self,
        registration: &registration::Registration,
        plan: &impl files::FilePlan,
        candidates: &files::SealedFiles,
    ) -> Result<SelectionExchangePermit> {
        let intent = self.runtime_commit_intent()?;
        candidates.published_sources(plan)?;
        let checkpoint: RegistrationCheckpoint = serde_json::from_slice(
            self.registration
                .as_ref()
                .ok_or_else(|| anyhow!("Selection registration missing"))?,
        )?;
        registration.verify_checkpoint(&checkpoint.registration)?;
        let commit: RuntimeCommitRecord =
            serde_json::from_slice(self.runtime_commit.as_ref().expect("verified commit"))?;
        let record = SelectionExchangeRecord {
            phase: "selection_exchange_prepared".into(),
            id: self.id.clone(),
            preview: checkpoint.preview.clone(),
            intent,
            runtime_commit_sha256: hex::encode(Sha256::digest(serde_json::to_vec(&commit)?)),
        };
        recovery::validate_selection_exchange(&commit, &record)?;
        self.append_journal_slot(
            JournalSlot::SelectionExchange,
            &record,
            "Selection exchange is already bound",
            "Selection exchange exceeds the journal limit",
            || Ok(()),
        )?;
        self.write_pending_metadata()?;
        registration.verify_checkpoint(&checkpoint.registration)?;
        candidates.published_sources(plan)?;
        self.selection_exchange_ready = true;
        self.selection_exchange_permit(checkpoint.registration)
    }

    pub(crate) fn exchange_registration_selection(
        &mut self,
        registration: &mut registration::Registration,
        handoff: &registration::PreviousSelectionHandoff,
        plan: &impl files::FilePlan,
        candidates: &files::SealedFiles,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<String> {
        check()?;
        let permit = self.prepare_selection_exchange(registration, plan, candidates)?;
        ensure!(
            self.selection_exchange_ready,
            "Selection exchange preparation is not durable"
        );
        registration.exchange_selection(&permit, handoff, check)?;
        candidates.published_sources(plan)?;
        self.runtime_commit_intent()
    }

    fn write_pending_metadata(&mut self) -> Result<()> {
        self.verify()?;
        while self.written < self.bytes.len() {
            let count = self
                .file
                .write(&self.bytes[self.written..])
                .map_err(|_| anyhow!("Write publication metadata failed"))?;
            ensure!(count > 0, "Publication metadata made no progress");
            self.written += count;
        }
        self.file
            .sync_all()
            .map_err(|_| anyhow!("Sync publication metadata failed"))?;
        self.sync_directories()?;
        #[cfg(all(test, unix))]
        exit_boundary();
        self.verify()
    }

    pub(crate) fn verify(&self) -> Result<()> {
        ensure!(
            !self.removed && !self.cleaned,
            "Identity publication journal was retired"
        );
        verify_journal_snapshot(
            &self.anchors,
            &self.name,
            self.inode,
            &self.bytes,
            self.written,
        )
    }

    fn sync_directories(&self) -> Result<()> {
        for anchor in self.anchors.iter().rev() {
            anchor.sync()?;
        }
        Ok(())
    }

    /// Caller must confirm Original sources or its own complete restore first.
    /// A failed sync retains deletion ownership without deleting a replacement.
    pub(crate) fn discard(&mut self) -> Result<()> {
        ensure!(
            !self.has_save_decision() || self.save_only_complete || self.runtime_activated_ready,
            "Durable identity decision requires a completed handoff"
        );
        if self.cleaned {
            return Ok(());
        }
        if !self.removed {
            self.verify()?;
            self.anchors
                .last()
                .expect("journal directory")
                .remove_file(&self.name)
                .map_err(|_| anyhow!("Retire identity publication journal failed"))?;
            self.removed = true;
        }
        self.sync_directories()?;
        self.cleaned = true;
        Ok(())
    }
}

/// A durable boundary of a save for the abrupt-exit sweep. With
/// `SPIKE_PUBLICATION_EXIT_TEST_AT` set the process counts the boundaries it
/// passes and returns how many; set to a number it exits at that boundary
/// without running destructors, leaving what the save made durable so far.
#[cfg(all(test, unix))]
pub(crate) fn exit_boundary() -> usize {
    static PASSED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let Some(at) = std::env::var_os("SPIKE_PUBLICATION_EXIT_TEST_AT") else {
        return 0;
    };
    let passed = PASSED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    if at.to_str().and_then(|at| at.parse().ok()) == Some(passed) {
        unsafe { libc::_exit(73) }
    }
    passed + 1
}

#[cfg(all(test, unix))]
pub(crate) mod tests;
