//! Owner-bound publication journal for Tailscale proxy saves. Runtime
//! activation remains a separate handoff through the identity registry.

use crate::runtime::editor::profile_section_preview::EditorProxyKeystoreEditPlan;
use crate::runtime::outbound::tailscale::publication::{
    CommittedIdentityPermit, MAX_JOURNAL_BYTES, SelectionExchangePermit, registration,
    verify_journal_snapshot,
};
use crate::runtime::outbound::tailscale::{registry::Anchor, staging::StagedIdentity};
use crate::runtime::private_fs::{self, Inspect as _, PrivateOpen as _};
use anyhow::{Result, anyhow, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};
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
pub(super) struct SealedFileGuard {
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

impl PreparedPublication {
    pub(crate) fn create(
        state_root: &Path,
        staged: &StagedIdentity,
        scope: [u8; 32],
        preview: &str,
        plan: &EditorProxyKeystoreEditPlan,
    ) -> Result<Self> {
        crate::runtime::editor::profile_source_edit::verify_profile_source_edit(
            &plan.documents,
            &plan.fingerprints,
            &plan.source_targets,
            crate::runtime::editor::profile_source_edit::ProfileSourceEditPhase::Original,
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
        let documents: BTreeMap<_, _> = plan.documents.iter().map(|doc| (&doc.path, doc)).collect();
        let targets: BTreeMap<_, _> = plan
            .source_targets
            .iter()
            .map(|source| (&source.path, &source.target))
            .collect();
        ensure!(
            !plan.fingerprints.is_empty()
                && plan.fingerprints.len() <= 1024
                && documents.len() == plan.documents.len()
                && targets.len() == plan.source_targets.len(),
            "Identity publication sources are invalid"
        );
        let sources = plan
            .fingerprints
            .iter()
            .map(|original| {
                let target = targets
                    .get(&original.path)
                    .ok_or_else(|| anyhow!("Identity publication target is missing"))?;
                ensure!(
                    original.path.is_absolute() && target.is_absolute(),
                    "Identity publication source is invalid"
                );
                let candidate = documents.get(*target).map_or_else(
                    || original.sha256.clone(),
                    |doc| hex::encode(Sha256::digest(doc.source.as_bytes())),
                );
                Ok(SourceGuard {
                    path: original.path.clone(),
                    target: (*target).clone(),
                    original_identity: original.identity.ok_or_else(|| {
                        anyhow!("Identity publication source identity is missing")
                    })?,
                    original_sha256: original.sha256.clone(),
                    candidate_sha256: candidate,
                })
            })
            .collect::<Result<Vec<_>>>()?;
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
        plan: &crate::runtime::editor::profile_unlink_transaction::PreparedNamedTunnelCopySave,
        creations: &[SealedCreationGuard],
    ) -> Result<Self> {
        let binding = plan.journal_binding()?;
        crate::runtime::editor::profile_source_edit::verify_profile_source_edit(
            &plan.plan().edit.documents,
            &binding.fingerprints,
            &binding.targets,
            crate::runtime::editor::profile_source_edit::ProfileSourceEditPhase::Original,
        )?;
        ensure!(
            plan.plan().edit.section == "Tailscale",
            "Copy publication requires a Tailscale tunnel"
        );
        let targets: BTreeMap<_, _> = binding
            .targets
            .iter()
            .map(|source| (&source.path, &source.target))
            .collect();
        let documents: BTreeMap<_, _> = plan
            .plan()
            .edit
            .documents
            .iter()
            .map(|document| (&document.path, document))
            .collect();
        let sources = binding
            .fingerprints
            .iter()
            .map(|original| {
                let target = targets
                    .get(&original.path)
                    .ok_or_else(|| anyhow!("Copy publication source target is missing"))?;
                Ok(SourceGuard {
                    path: original.path.clone(),
                    target: (*target).clone(),
                    original_identity: original
                        .identity
                        .ok_or_else(|| anyhow!("Copy publication source identity is missing"))?,
                    original_sha256: original.sha256.clone(),
                    candidate_sha256: documents.get(*target).map_or_else(
                        || original.sha256.clone(),
                        |document| hex::encode(Sha256::digest(document.source.as_bytes())),
                    ),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let expected: BTreeMap<_, _> = plan
            .plan()
            .new_documents
            .iter()
            .map(|document| {
                (
                    &document.path,
                    hex::encode(Sha256::digest(document.source.as_bytes())),
                )
            })
            .collect();
        ensure!(
            expected.len() == creations.len()
                && creations
                    .iter()
                    .all(|guard| expected.get(&guard.target) == Some(&guard.sha256)),
            "Copy creation checkpoint does not match the plan"
        );
        let record = PreparedRecord {
            version: 2,
            phase: "prepared".into(),
            id: format!("{:032x}", rand::random::<u128>()),
            preview: preview.into(),
            scope: hex::encode(scope),
            profile_path: binding.profile_path,
            section: plan.plan().edit.name.clone(),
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
            match private_fs::create_private_dir(&parent.dir, name) {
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
            .dir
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
        plan: &crate::runtime::editor::profile_unlink_transaction::PreparedNamedTunnelCopySave,
        creations: &[SealedCreationGuard],
        candidates: &files::SealedFiles,
        restores: &files::SealedFiles,
    ) -> Result<&str> {
        let record = serde_json::Deserializer::from_slice(&self.bytes)
            .into_iter::<PreparedRecord>()
            .next()
            .ok_or_else(|| anyhow!("Prepared copy journal is unavailable"))??;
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
        let record: PreparedRecord = serde_json::Deserializer::from_slice(&self.bytes)
            .into_iter::<PreparedRecord>()
            .next()
            .ok_or_else(|| anyhow!("Prepared journal is unavailable"))??;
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
        let mut bytes = vec![b'\n'];
        bytes.extend(serde_json::to_vec(&checkpoint)?);
        if let Some(expected) = &self.checkpoint {
            ensure!(expected == &bytes, "File checkpoint is already bound");
        } else {
            ensure!(
                self.bytes.len() + bytes.len() <= MAX_JOURNAL_BYTES,
                "File checkpoint exceeds the journal limit"
            );
            // Retain exact expected bytes before writing so partial appends can
            // be retried or guardedly retired by this same journal owner.
            self.bytes.extend_from_slice(&bytes);
            self.checkpoint = Some(bytes);
        }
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
        let prepared = serde_json::Deserializer::from_slice(&self.bytes)
            .into_iter::<PreparedRecord>()
            .next()
            .ok_or_else(|| anyhow!("Prepared journal missing"))??;
        ensure!(prepared.preview == preview, "Publication preview changed");
        if self.publishing.is_none() {
            let record = PublishingRecord {
                phase: "publishing".into(),
                id: self.id.clone(),
                preview: preview.into(),
                plan_sha256: prepared.plan_sha256,
                token: format!("{:032x}", rand::random::<u128>()),
            };
            let mut bytes = vec![b'\n'];
            bytes.extend(serde_json::to_vec(&record)?);
            ensure!(
                self.bytes.len() + bytes.len() <= MAX_JOURNAL_BYTES,
                "Publication transition exceeds the journal limit"
            );
            self.bytes.extend_from_slice(&bytes);
            self.publishing = Some(bytes);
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
        plan: &crate::runtime::editor::profile_unlink_transaction::PreparedNamedTunnelCopySave,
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
            let prepared = serde_json::Deserializer::from_slice(&self.bytes)
                .into_iter::<PreparedRecord>()
                .next()
                .ok_or_else(|| anyhow!("Prepared journal missing"))??;
            let guard = registration.checkpoint()?;
            let root = self.anchors[0].dir.stat()?;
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
            let mut bytes = vec![b'\n'];
            bytes.extend(serde_json::to_vec(&record)?);
            ensure!(
                self.bytes.len() + bytes.len() <= MAX_JOURNAL_BYTES,
                "Registration checkpoint exceeds the limit"
            );
            self.bytes.extend_from_slice(&bytes);
            self.registration = Some(bytes);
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
        plan: &crate::runtime::editor::profile_unlink_transaction::PreparedNamedTunnelCopySave,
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
        let prepared = serde_json::Deserializer::from_slice(&self.bytes)
            .into_iter::<PreparedRecord>()
            .next()
            .ok_or_else(|| anyhow!("Prepared journal missing"))??;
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
        let mut bytes = vec![b'\n'];
        bytes.extend(serde_json::to_vec(&record)?);
        if let Some(expected) = &self.runtime_commit {
            ensure!(expected == &bytes, "Runtime commit is already bound");
        } else {
            ensure!(
                self.bytes.len() + bytes.len() <= MAX_JOURNAL_BYTES,
                "Runtime commit exceeds the journal limit"
            );
            self.bytes.extend_from_slice(&bytes);
            self.runtime_commit = Some(bytes);
        }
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
        let mut bytes = vec![b'\n'];
        bytes.extend(serde_json::to_vec(&record)?);
        if let Some(expected) = &self.selection_exchange {
            ensure!(expected == &bytes, "Selection exchange is already bound");
        } else {
            ensure!(
                self.bytes.len() + bytes.len() <= MAX_JOURNAL_BYTES,
                "Selection exchange exceeds the journal limit"
            );
            self.bytes.extend_from_slice(&bytes);
            self.selection_exchange = Some(bytes);
        }
        self.write_pending_metadata()?;
        registration.verify_checkpoint(&checkpoint.registration)?;
        candidates.published_sources(plan)?;
        self.selection_exchange_ready = true;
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
            registration: checkpoint.registration,
        })
    }

    pub(in crate::runtime) fn exchange_registration_selection(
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
                .dir
                .remove_file(&self.name)
                .map_err(|_| anyhow!("Retire identity publication journal failed"))?;
            self.removed = true;
        }
        self.sync_directories()?;
        self.cleaned = true;
        Ok(())
    }
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    pub(crate) use super::files::tests::stage_contents;
    use super::*;
    use crate::runtime::editor::named_tunnel_proxy_editor::{
        NamedTunnelSourceDraft, ProxyDraftMutation,
    };
    use crate::runtime::editor::profile_section_preview::{
        EditorProxySaveDraft, EditorTestSources, read_cached_named_tunnel_proxy_sources,
    };
    use crate::runtime::outbound::tailscale::identity::AuthorizedIdentity;
    use crate::runtime::outbound::tailscale::staging::tests::PUBLICATION_PROFILE;
    pub(crate) use crate::runtime::outbound::tailscale::staging::tests::stage_identity;
    use crate::runtime::{ProxyEditorStorage, editor_storage::tests::Fixture};
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn private_write(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// Inspects once a journal lock its owner just dropped is free. A child
    /// forked by a concurrent test shares every descriptor until it execs,
    /// so only a lasting lock means the owner leaked it.
    pub(crate) fn released(fixture: &Fixture) -> Vec<recovery::EditorTailscaleJournalInspection> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let inspections = recovery::inspect_all(
                &fixture.active.state_dir,
                &tokio_util::sync::CancellationToken::new(),
            )
            .unwrap();
            if inspections
                .iter()
                .all(|inspection| inspection.state != recovery::EditorTailscaleJournalState::InUse)
                || std::time::Instant::now() >= deadline
            {
                return inspections;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// Discards an inspected preparation once such a briefly shared lock is
    /// free; a lasting failure is still reported.
    pub(crate) fn discarded(fixture: &Fixture, id: &str) -> bool {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let result = recovery::discard_unpublished(
                &fixture.active.state_dir,
                id,
                &tokio_util::sync::CancellationToken::new(),
            );
            if result.is_ok() || std::time::Instant::now() >= deadline {
                return result.unwrap();
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    #[tokio::test]
    async fn current_activation_decision_is_durable_but_keeps_candidate_admission_closed() {
        use recovery::EditorTailscaleJournalState;
        let fixture = Fixture::new();
        let (mut storage, identity, mut staged, plan, owner, text) =
            prepared_fixture(&fixture).await;
        let profile =
            crate::profile::parse_str(&text, &crate::profile::ParseOptions::default()).unwrap();
        let config =
            crate::runtime::outbound::tailscale::config_from_profile(&profile, "mock-tailnet")
                .unwrap();
        let mut journal = PreparedPublication::create(
            &fixture.active.state_dir,
            &staged,
            identity.scope_digest(),
            &"4".repeat(32),
            &plan,
        )
        .unwrap();
        journal.populate().unwrap();
        let transaction = journal.id().unwrap().to_owned();
        let candidates = stage_contents(&plan, false);
        let restores = stage_contents(&plan, true);
        let files = files::SealedFiles::seal(&plan, &candidates).unwrap();
        let restore_files = files::SealedFiles::seal_restore(&plan, &restores).unwrap();
        journal
            .checkpoint_files(&"4".repeat(32), &plan, &files, &restore_files)
            .unwrap();
        journal.begin_file_publication(&"4".repeat(32)).unwrap();
        let held_original = fixture.parent.join("held-original.conf");
        assert_eq!(candidates.len(), 1);
        std::fs::rename(&owner, &held_original).unwrap();
        for file in &candidates {
            std::fs::rename(&file.path, &file.target).unwrap();
        }
        let scope = hex::encode(identity.scope_digest());
        let mut registration =
            registration::Registration::create(&fixture.active.state_dir, &scope, &transaction)
                .unwrap();
        registration.populate(&staged).unwrap();
        journal
            .publish_registration(&mut registration, &plan, &files)
            .unwrap();
        let intent = journal
            .prepare_runtime_commit(
                &registration,
                &plan,
                &files,
                7,
                &hex::encode(Sha256::digest(b"mock-profile")),
            )
            .unwrap();
        let candidate = registration
            .prepare_runtime_binding(&owner, &config, &fixture.active.state_dir)
            .unwrap()
            .bind(&owner, &config, &fixture.active.state_dir)
            .unwrap();
        let handoff = registration.prepare_previous_runtime_handoff().unwrap();
        journal
            .exchange_registration_selection(&mut registration, &handoff, &plan, &files, &|| Ok(()))
            .unwrap();
        for invalid in [
            (fixture.parent.join("Other.conf"), 7),
            (plan.profile_path.clone(), 8),
        ] {
            assert!(
                journal
                    .decide_runtime_activation(
                        &mut registration,
                        &handoff,
                        &plan,
                        &files,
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
                    &mut registration,
                    &handoff,
                    &plan,
                    &files,
                    (&plan.profile_path, 7),
                    &|| Err(anyhow!("mock-expired"))
                )
                .is_err()
        );
        assert!(!journal.has_save_decision());
        for _ in 0..2 {
            assert_eq!(
                journal
                    .decide_runtime_activation(
                        &mut registration,
                        &handoff,
                        &plan,
                        &files,
                        (&plan.profile_path, 7),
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
        assert!(candidate.state_directory(&fixture.active).is_err());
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
                    &mut registration,
                    &handoff,
                    &plan,
                    &files,
                    (&fixture.parent.join("Other.conf"), 7),
                    &|| Ok(())
                )
                .is_err()
        );
        let path = fixture
            .active
            .state_dir
            .join("tailscale/transactions-v1")
            .join(format!("{transaction}.json"));
        let bytes = std::fs::read(&path).unwrap();
        let records = serde_json::Deserializer::from_slice(&bytes)
            .into_iter::<serde_json::Value>()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(records.len(), 7);
        assert_eq!(records[6]["phase"], "runtime_activation_decided");
        assert_eq!(records[6]["active_revision"], 7);
        assert_eq!(records[6]["target_revision"], 8);
        drop(journal);
        drop(registration);
        drop(handoff);
        let inspect = || released(&fixture)[0].state;
        assert_eq!(
            inspect(),
            EditorTailscaleJournalState::RuntimeActivationUnconfirmed
        );
        let held_candidate = fixture.parent.join("held-candidate.conf");
        std::fs::rename(&owner, &held_candidate).unwrap();
        std::fs::rename(&held_original, &owner).unwrap();
        assert_eq!(inspect(), EditorTailscaleJournalState::SourceChanged);
        assert_eq!(std::fs::read_to_string(&owner).unwrap(), text);
        std::fs::rename(&owner, &held_original).unwrap();
        std::fs::rename(&held_candidate, &owner).unwrap();
        assert_eq!(
            inspect(),
            EditorTailscaleJournalState::RuntimeActivationUnconfirmed
        );
        for (key, value) in [
            (
                "active_profile",
                serde_json::json!(fixture.parent.join("Other.conf")),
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
            let altered = altered
                .iter()
                .map(serde_json::to_string)
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
                .join("\n");
            private_write(&path, altered.as_bytes());
            assert_eq!(inspect(), EditorTailscaleJournalState::InvalidJournal);
        }
        private_write(&path, &bytes);
        assert_eq!(
            inspect(),
            EditorTailscaleJournalState::RuntimeActivationUnconfirmed
        );
        assert!(candidate.state_directory(&fixture.active).is_err());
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
        assert!(candidate.state_directory(&fixture.active).is_err());
        staged.discard().unwrap();
        drop(identity);
        storage.cleanup().unwrap();
    }

    #[tokio::test]
    async fn inactive_save_commit_admits_prepared_bindings_and_retains_old_connections() {
        use crate::runtime::outbound::tailscale::registry;
        use recovery::EditorTailscaleJournalState;
        use std::sync::Arc;
        for previous in [false, true] {
            let fixture = Fixture::new();
            let (mut storage, identity, mut staged, plan, owner, text) =
                prepared_fixture(&fixture).await;
            let config = crate::runtime::outbound::tailscale::config_from_profile(
                &crate::profile::parse_str(&text, &crate::profile::ParseOptions::default())
                    .unwrap(),
                "mock-tailnet",
            )
            .unwrap();
            if previous {
                registry::tests::install_fixture(
                    &owner,
                    &config,
                    &fixture.active.state_dir,
                    &"2".repeat(32),
                );
            }
            let old = config
                .with_registered_identity(&owner, &fixture.active.state_dir)
                .unwrap();
            let old_directory = old.state_directory(&fixture.active).unwrap();
            let old_binding = old.registered_identity.as_ref().map(Arc::downgrade);
            let mut journal = PreparedPublication::create(
                &fixture.active.state_dir,
                &staged,
                identity.scope_digest(),
                &"4".repeat(32),
                &plan,
            )
            .unwrap();
            journal.populate().unwrap();
            let transaction = journal.id().unwrap().to_owned();
            let candidates = stage_contents(&plan, false);
            let restores = stage_contents(&plan, true);
            let files = files::SealedFiles::seal(&plan, &candidates).unwrap();
            let restore_files = files::SealedFiles::seal_restore(&plan, &restores).unwrap();
            journal
                .checkpoint_files(&"4".repeat(32), &plan, &files, &restore_files)
                .unwrap();
            journal.begin_file_publication(&"4".repeat(32)).unwrap();
            let held_original = fixture.parent.join("held-original.conf");
            assert_eq!(candidates.len(), 1);
            std::fs::rename(&owner, &held_original).unwrap();
            for file in &candidates {
                std::fs::rename(&file.path, &file.target).unwrap();
            }
            let scope = hex::encode(identity.scope_digest());
            let mut registration =
                registration::Registration::create(&fixture.active.state_dir, &scope, &transaction)
                    .unwrap();
            registration.populate(&staged).unwrap();
            journal
                .publish_registration(&mut registration, &plan, &files)
                .unwrap();
            let intent = journal
                .prepare_runtime_commit(
                    &registration,
                    &plan,
                    &files,
                    7,
                    &hex::encode(Sha256::digest(b"mock-profile")),
                )
                .unwrap();
            let prepared = registration
                .prepare_runtime_binding(&owner, &config, &fixture.active.state_dir)
                .unwrap();
            let candidate = prepared
                .bind(&owner, &config, &fixture.active.state_dir)
                .unwrap();
            let repeated = registration
                .prepare_runtime_binding(&owner, &config, &fixture.active.state_dir)
                .unwrap()
                .bind(&owner, &config, &fixture.active.state_dir)
                .unwrap();
            assert!(Arc::ptr_eq(
                candidate.registered_identity.as_ref().unwrap(),
                repeated.registered_identity.as_ref().unwrap(),
            ));
            assert!(candidate.state_directory(&fixture.active).is_err());
            assert!(
                candidate
                    .registered_identity
                    .as_ref()
                    .unwrap()
                    .acquire_writer()
                    .is_err()
            );
            let handoff = registration.prepare_previous_runtime_handoff().unwrap();
            journal
                .exchange_registration_selection(
                    &mut registration,
                    &handoff,
                    &plan,
                    &files,
                    &|| Ok(()),
                )
                .unwrap();
            let active = fixture.parent.join("Active.conf");
            private_write(&active, b"[Rule]\nFINAL,DIRECT\n");
            for invalid in [(plan.profile_path.as_path(), 7), (active.as_path(), 8)] {
                assert!(
                    journal
                        .commit_save_only(
                            &mut registration,
                            &handoff,
                            &plan,
                            &files,
                            invalid,
                            &|| Ok(())
                        )
                        .is_err()
                );
                assert!(candidate.state_directory(&fixture.active).is_err());
                assert!(journal.save_only.is_none());
            }
            assert!(
                journal
                    .commit_save_only(
                        &mut registration,
                        &handoff,
                        &plan,
                        &files,
                        (&active, 7),
                        &|| Err(anyhow!("mock-expired"))
                    )
                    .is_err()
            );
            assert!(journal.save_only.is_none());
            assert!(candidate.state_directory(&fixture.active).is_err());
            assert_eq!(
                journal
                    .commit_save_only(
                        &mut registration,
                        &handoff,
                        &plan,
                        &files,
                        (&active, 7),
                        &|| Ok(())
                    )
                    .unwrap(),
                intent
            );
            assert!(registration.rollback().is_err());
            assert!(registration.discard().is_err());
            let saved = config
                .with_registered_identity(&owner, &fixture.active.state_dir)
                .unwrap();
            let saved_directory = saved.state_directory(&fixture.active).unwrap();
            assert_ne!(saved_directory, old_directory);
            assert_eq!(
                candidate.state_directory(&fixture.active).unwrap(),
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
                crate::runtime::outbound::tailscale::registry::tests::released_writer(
                    saved.registered_identity.as_ref().unwrap(),
                ),
            );
            private_write(
                &saved_directory.join("tailscaled.state"),
                b"mock-updated-official-state",
            );
            saved.state_directory(&fixture.active).unwrap();
            candidate.state_directory(&fixture.active).unwrap();
            assert_eq!(old.state_directory(&fixture.active).unwrap(), old_directory);
            drop(registration);
            drop(handoff);
            assert_eq!(old.state_directory(&fixture.active).unwrap(), old_directory);
            let journal_path = fixture
                .active
                .state_dir
                .join("tailscale/transactions-v1")
                .join(format!("{transaction}.json"));
            let journal_bytes = std::fs::read(&journal_path).unwrap();
            let records = serde_json::Deserializer::from_slice(&journal_bytes)
                .into_iter::<serde_json::Value>()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert_eq!(records.len(), 7);
            assert_eq!(records[6]["phase"], "save_only_committed");
            assert_eq!(records[6]["active_revision"], 7);
            private_write(&journal_path, b"mock-foreign-journal");
            assert!(journal.finish_saved().is_err());
            assert!(saved_directory.join("tailscaled.state").exists());
            private_write(&journal_path, &journal_bytes);
            drop(journal);
            assert_eq!(
                candidate.state_directory(&fixture.active).unwrap(),
                saved_directory
            );
            drop(
                crate::runtime::outbound::tailscale::registry::tests::released_writer(
                    candidate.registered_identity.as_ref().unwrap(),
                ),
            );
            // A later replacement must include the admitted precompiled binding.
            let next_transaction = "5".repeat(32);
            let mut next = registration::Registration::create(
                &fixture.active.state_dir,
                &scope,
                &next_transaction,
            )
            .unwrap();
            next.populate(&staged).unwrap();
            next.publish().unwrap();
            let next_handoff = next.prepare_previous_runtime_handoff().unwrap();
            assert_eq!(next_handoff.binding_count(), 2);
            let registry_root = fixture.active.state_dir.join("tailscale/registry-v1");
            let public = registry_root.join(format!("{scope}.json"));
            let pending = registry_root.join(format!(".{scope}.pending"));
            let retired = registry_root.join(format!(".{scope}.{next_transaction}.retired"));
            std::fs::rename(&public, &retired).unwrap();
            std::fs::rename(&pending, &public).unwrap();
            assert_eq!(
                candidate.state_directory(&fixture.active).unwrap(),
                saved_directory
            );
            let held = retired.with_extension("held");
            std::fs::rename(&retired, &held).unwrap();
            private_write(&retired, &std::fs::read(&held).unwrap());
            assert!(candidate.state_directory(&fixture.active).is_err());
            std::fs::remove_file(&retired).unwrap();
            std::fs::rename(&held, &retired).unwrap();
            std::fs::rename(&public, &pending).unwrap();
            std::fs::rename(&retired, &public).unwrap();
            next.rollback().unwrap();
            next.discard().unwrap();
            drop(next_handoff);
            assert_eq!(
                candidate.state_directory(&fixture.active).unwrap(),
                saved_directory
            );
            let inspections = released(&fixture);
            assert_eq!(inspections.len(), 1);
            assert_eq!(
                inspections[0].state,
                EditorTailscaleJournalState::SaveCommitUnconfirmed
            );
            let held_candidate = fixture.parent.join("held-candidate.conf");
            std::fs::rename(&owner, &held_candidate).unwrap();
            std::fs::rename(&held_original, &owner).unwrap();
            assert_eq!(
                released(&fixture)[0].state,
                EditorTailscaleJournalState::SourceChanged
            );
            assert_eq!(std::fs::read_to_string(&owner).unwrap(), text);
            assert!(saved_directory.join("tailscaled.state").exists());
            std::fs::rename(&owner, &held_original).unwrap();
            std::fs::rename(&held_candidate, &owner).unwrap();
            assert_eq!(
                released(&fixture)[0].state,
                EditorTailscaleJournalState::SaveCommitUnconfirmed
            );
            for (key, value) in [
                ("active_profile", serde_json::json!(plan.profile_path)),
                ("active_revision", serde_json::json!(8)),
                (
                    "selection_exchange_sha256",
                    serde_json::json!("0".repeat(64)),
                ),
                ("unexpected", serde_json::json!(true)),
            ] {
                let mut altered = records.clone();
                altered[6][key] = value;
                let bytes = altered
                    .iter()
                    .map(serde_json::to_string)
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap()
                    .join("\n");
                private_write(&journal_path, bytes.as_bytes());
                assert_eq!(
                    released(&fixture)[0].state,
                    EditorTailscaleJournalState::InvalidJournal
                );
                assert!(saved_directory.join("tailscaled.state").exists());
            }
            private_write(&journal_path, &journal_bytes);
            let registry_directory = fixture.active.state_dir.join("tailscale/registry-v1");
            if previous {
                let retired = registry_directory.join(format!(".{scope}.{transaction}.retired"));
                let held = retired.with_extension("held");
                std::fs::rename(&retired, &held).unwrap();
                private_write(&retired, &std::fs::read(&held).unwrap());
                assert!(old.state_directory(&fixture.active).is_err());
                std::fs::remove_file(&retired).unwrap();
                std::fs::rename(&held, &retired).unwrap();
                // Later public selection changes must not strand old connections.
                std::fs::remove_file(registry_directory.join(format!("{scope}.json"))).unwrap();
                assert_eq!(old.state_directory(&fixture.active).unwrap(), old_directory);
            }
            drop(old);
            assert!(old_binding.is_none_or(|binding| binding.upgrade().is_none()));
            staged.discard().unwrap();
            drop(identity);
            storage.cleanup().unwrap();
        }
    }

    #[tokio::test]
    async fn selection_exchange_is_durable_reversible_and_keeps_candidate_admission_closed() {
        use std::io::{Seek as _, SeekFrom};
        for previous_mode in [None, Some(0o600), Some(0o400)] {
            let previous = previous_mode.is_some();
            let fixture = Fixture::new();
            let (mut storage, identity, mut staged, plan, owner, text) =
                prepared_fixture(&fixture).await;
            let scope = hex::encode(identity.scope_digest());
            let config = crate::runtime::outbound::tailscale::config_from_profile(
                &crate::profile::parse_str(&text, &crate::profile::ParseOptions::default())
                    .unwrap(),
                "mock-tailnet",
            )
            .unwrap();
            if previous {
                crate::runtime::outbound::tailscale::registry::tests::install_fixture(
                    &owner,
                    &config,
                    &fixture.active.state_dir,
                    &"2".repeat(32),
                );
                std::fs::set_permissions(
                    fixture
                        .active
                        .state_dir
                        .join("tailscale/registry-v1")
                        .join(format!("{scope}.json")),
                    std::fs::Permissions::from_mode(previous_mode.unwrap()),
                )
                .unwrap();
            }
            let old = config
                .with_registered_identity(&owner, &fixture.active.state_dir)
                .unwrap();
            let old_directory = old.state_directory(&fixture.active).unwrap();
            let preview = "4".repeat(32);
            let mut journal = PreparedPublication::create(
                &fixture.active.state_dir,
                &staged,
                identity.scope_digest(),
                &preview,
                &plan,
            )
            .unwrap();
            journal.populate().unwrap();
            let id = journal.id().unwrap().to_owned();
            let candidates = stage_contents(&plan, false);
            let restores = stage_contents(&plan, true);
            let candidate_files = files::SealedFiles::seal(&plan, &candidates).unwrap();
            let restore_files = files::SealedFiles::seal_restore(&plan, &restores).unwrap();
            journal
                .checkpoint_files(&preview, &plan, &candidate_files, &restore_files)
                .unwrap();
            journal.begin_file_publication(&preview).unwrap();
            for file in &candidates {
                std::fs::rename(&file.path, &file.target).unwrap();
            }
            let mut registration =
                registration::Registration::create(&fixture.active.state_dir, &scope, &id).unwrap();
            registration.populate(&staged).unwrap();
            journal
                .publish_registration(&mut registration, &plan, &candidate_files)
                .unwrap();
            assert!(
                journal
                    .prepare_selection_exchange(&registration, &plan, &candidate_files)
                    .is_err()
            );
            let profile_digest = hex::encode(Sha256::digest(b"mock-candidate-profile"));
            journal
                .prepare_runtime_commit(&registration, &plan, &candidate_files, 1, &profile_digest)
                .unwrap();
            let binding = registration
                .prepare_runtime_binding(&owner, &config, &fixture.active.state_dir)
                .unwrap();
            let candidate = binding
                .bind(&owner, &config, &fixture.active.state_dir)
                .unwrap();
            let handoff = registration.prepare_previous_runtime_handoff().unwrap();
            let permit = journal
                .prepare_selection_exchange(&registration, &plan, &candidate_files)
                .unwrap();
            let journal_path = fixture
                .active
                .state_dir
                .join("tailscale/transactions-v1")
                .join(format!("{id}.json"));
            let bytes = std::fs::read(&journal_path).unwrap();
            let records = serde_json::Deserializer::from_slice(&bytes)
                .into_iter::<serde_json::Value>()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert_eq!(records.len(), 6);
            assert_eq!(records[5]["phase"], "selection_exchange_prepared");
            journal.selection_exchange_ready = false;
            journal.written -= 3;
            journal.file.set_len(journal.written as u64).unwrap();
            journal
                .file
                .seek(SeekFrom::Start(journal.written as u64))
                .unwrap();
            assert!(
                registration
                    .exchange_selection(&permit, &handoff, &|| Ok(()))
                    .is_err()
            );
            journal
                .prepare_selection_exchange(&registration, &plan, &candidate_files)
                .unwrap();
            assert_eq!(std::fs::read(&journal_path).unwrap(), bytes);
            let registry = fixture.active.state_dir.join("tailscale/registry-v1");
            let public = registry.join(format!("{scope}.json"));
            let pending = registry.join(format!(".{scope}.pending"));
            let old_record = previous.then(|| std::fs::read(&public).unwrap());
            let candidate_record = std::fs::read(&pending).unwrap();
            let original_inode = if previous {
                Some(std::os::unix::fs::MetadataExt::ino(
                    &std::fs::metadata(&public).unwrap(),
                ))
            } else {
                None
            };
            assert!(
                registration
                    .exchange_selection(&permit, &handoff, &|| Err(anyhow!("mock-expired")))
                    .is_err()
            );
            assert_eq!(public.exists(), previous);
            assert_eq!(std::fs::read(&pending).unwrap(), candidate_record);
            std::fs::write(&journal_path, b"mock-foreign-journal").unwrap();
            assert!(
                registration
                    .exchange_selection(&permit, &handoff, &|| Ok(()))
                    .is_err()
            );
            assert_eq!(public.exists(), previous);
            assert_eq!(std::fs::read(&pending).unwrap(), candidate_record);
            std::fs::write(&journal_path, &bytes).unwrap();
            for _ in 0..2 {
                registration
                    .exchange_selection(&permit, &handoff, &|| Ok(()))
                    .unwrap();
                binding.verify(&fixture.active.state_dir).unwrap();
                assert_eq!(old.state_directory(&fixture.active).unwrap(), old_directory);
                assert!(candidate.state_directory(&fixture.active).is_err());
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
                        crate::runtime::outbound::tailscale::registry::tests::released_writer(
                            old_identity,
                        ),
                    );
                }
                assert!(
                    config
                        .with_registered_identity(&owner, &fixture.active.state_dir)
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
            assert!(binding.verify(&fixture.active.state_dir).is_err());
            assert_eq!(std::fs::read(&public).unwrap(), candidate_record);
            std::fs::remove_file(&public).unwrap();
            std::fs::rename(&held, &public).unwrap();
            binding.verify(&fixture.active.state_dir).unwrap();
            drop(journal);
            assert!(
                registration
                    .exchange_selection(&permit, &handoff, &|| Ok(()))
                    .is_err()
            );
            assert_eq!(
                released(&fixture)[0].state,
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
                let mut changed_bytes = Vec::new();
                for record in changed {
                    changed_bytes.extend(serde_json::to_vec(&record).unwrap());
                    changed_bytes.push(b'\n');
                }
                std::fs::write(&journal_path, changed_bytes).unwrap();
                assert_eq!(
                    released(&fixture)[0].state,
                    recovery::EditorTailscaleJournalState::InvalidJournal
                );
            }
            std::fs::write(&journal_path, &bytes).unwrap();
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
            assert!(binding.verify(&fixture.active.state_dir).is_err());
            assert_eq!(old.state_directory(&fixture.active).unwrap(), old_directory);
            assert_eq!(
                released(&fixture)[0].state,
                recovery::EditorTailscaleJournalState::SelectionExchangeUnconfirmed
            );
            registration.discard().unwrap();
            staged.discard().unwrap();
            drop(identity);
            storage.cleanup().unwrap();
        }
    }

    #[tokio::test]
    async fn registration_intent_is_durable_bound_private_and_unconfirmed_after_owner_drop() {
        use std::io::{Seek, SeekFrom};
        for previous in [false, true] {
            let fixture = Fixture::new();
            let (mut storage, identity, mut staged, plan, owner, text) =
                prepared_fixture(&fixture).await;
            if previous {
                let profile =
                    crate::profile::parse_str(&text, &crate::profile::ParseOptions::default())
                        .unwrap();
                let config = crate::runtime::outbound::tailscale::config_from_profile(
                    &profile,
                    "mock-tailnet",
                )
                .unwrap();
                crate::runtime::outbound::tailscale::registry::tests::install_fixture(
                    &owner,
                    &config,
                    &fixture.active.state_dir,
                    &"2".repeat(32),
                );
            }
            let preview = "1".repeat(32);
            let scope = hex::encode(identity.scope_digest());
            let mut journal = PreparedPublication::create(
                &fixture.active.state_dir,
                &staged,
                identity.scope_digest(),
                &preview,
                &plan,
            )
            .unwrap();
            journal.populate().unwrap();
            let id = journal.id().unwrap().to_owned();
            let candidates = stage_contents(&plan, false);
            let restores = stage_contents(&plan, true);
            let candidate = files::SealedFiles::seal(&plan, &candidates).unwrap();
            let restore = files::SealedFiles::seal_restore(&plan, &restores).unwrap();
            journal
                .checkpoint_files(&preview, &plan, &candidate, &restore)
                .unwrap();
            journal.begin_file_publication(&preview).unwrap();
            let mut registration =
                registration::Registration::create(&fixture.active.state_dir, &scope, &id).unwrap();
            registration.populate(&staged).unwrap();
            assert!(
                journal
                    .publish_registration(&mut registration, &plan, &candidate)
                    .is_err()
            );
            assert!(journal.registration.is_none());
            for file in &candidates {
                std::fs::rename(&file.path, &file.target).unwrap();
            }
            journal
                .publish_registration(&mut registration, &plan, &candidate)
                .unwrap();
            let profile_digest = hex::encode(Sha256::digest(b"mock-candidate-profile"));
            for revision in [0, u64::MAX] {
                assert!(
                    journal
                        .prepare_runtime_commit(
                            &registration,
                            &plan,
                            &candidate,
                            revision,
                            &profile_digest
                        )
                        .is_err()
                );
            }
            let intent = journal
                .prepare_runtime_commit(&registration, &plan, &candidate, 1, &profile_digest)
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
                    .prepare_runtime_commit(&registration, &plan, &candidate, 1, &profile_digest)
                    .unwrap(),
                intent
            );
            assert!(
                journal
                    .prepare_runtime_commit(&registration, &plan, &candidate, 2, &profile_digest)
                    .is_err()
            );
            assert!(
                journal
                    .prepare_runtime_commit(&registration, &plan, &candidate, 1, &"2".repeat(64))
                    .is_err()
            );
            let bytes = std::fs::read(
                fixture
                    .active
                    .state_dir
                    .join("tailscale/transactions-v1")
                    .join(format!("{id}.json")),
            )
            .unwrap();
            let records = serde_json::Deserializer::from_slice(&bytes)
                .into_iter::<serde_json::Value>()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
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
                recovery::inspect_all(&fixture.active.state_dir, &cancel).unwrap()[0].state,
                recovery::EditorTailscaleJournalState::InUse
            );
            drop(journal);
            assert_eq!(
                released(&fixture)[0].state,
                recovery::EditorTailscaleJournalState::RuntimeCommitUnconfirmed
            );
            let registered = records[3]["registration"]["identity"].as_str().unwrap();
            let journal_path = fixture
                .active
                .state_dir
                .join("tailscale/transactions-v1")
                .join(format!("{id}.json"));
            let mut legacy_bytes = Vec::new();
            for record in &records[..4] {
                legacy_bytes.extend(serde_json::to_vec(record).unwrap());
                legacy_bytes.push(b'\n');
            }
            std::fs::write(&journal_path, legacy_bytes).unwrap();
            assert_eq!(
                released(&fixture)[0].state,
                recovery::EditorTailscaleJournalState::RegistrationUnconfirmed
            );
            std::fs::write(&journal_path, &bytes).unwrap();
            let tail = fixture.active.state_dir.join("tailscale");
            let directory = tail.join("registered-v1").join(registered);
            let registry = tail.join("registry-v1");
            for (path, contents) in [
                (
                    directory.join("tailscaled.state"),
                    b"mock-changed-state".as_slice(),
                ),
                (
                    directory.join("spike-pending-publication"),
                    b"mock-changed-marker".as_slice(),
                ),
            ] {
                let original = std::fs::read(&path).unwrap();
                std::fs::write(&path, contents).unwrap();
                assert_eq!(
                    released(&fixture)[0].state,
                    recovery::EditorTailscaleJournalState::RegistrationChanged
                );
                assert_eq!(std::fs::read(&path).unwrap(), contents);
                std::fs::write(&path, original).unwrap();
            }
            for path in [
                directory.join("tailscaled.state"),
                directory.join("spike-pending-publication"),
                registry.join(format!(".{scope}.pending")),
            ] {
                let held = path.with_extension("mock-held");
                std::fs::rename(&path, &held).unwrap();
                let original = std::fs::read(&held).unwrap();
                private_write(&path, &original);
                assert_eq!(
                    released(&fixture)[0].state,
                    recovery::EditorTailscaleJournalState::RegistrationChanged
                );
                assert_eq!(std::fs::read(&path).unwrap(), original);
                std::fs::remove_file(&path).unwrap();
                std::fs::rename(held, path).unwrap();
            }
            let public = registry.join(format!("{scope}.json"));
            let extra = directory.join("mock-foreign-entry");
            private_write(&extra, b"mock-extra");
            assert_eq!(
                released(&fixture)[0].state,
                recovery::EditorTailscaleJournalState::RegistrationChanged
            );
            assert_eq!(std::fs::read(&extra).unwrap(), b"mock-extra");
            std::fs::remove_file(extra).unwrap();
            let held_directory = directory.with_extension("mock-held");
            std::fs::rename(&directory, &held_directory).unwrap();
            std::fs::create_dir(&directory).unwrap();
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(
                released(&fixture)[0].state,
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
                released(&fixture)[0].state,
                recovery::EditorTailscaleJournalState::RegistrationChanged
            );
            assert_eq!(std::fs::read(&public).unwrap(), b"mock-foreign-record");
            std::fs::remove_file(&public).unwrap();
            if previous {
                std::fs::rename(&old_public, &public).unwrap();
            }
            let source = &plan.documents[0];
            std::fs::write(&source.path, "mock-foreign-source").unwrap();
            assert_eq!(
                released(&fixture)[0].state,
                recovery::EditorTailscaleJournalState::SourceChanged
            );
            assert_eq!(
                std::fs::read_to_string(&source.path).unwrap(),
                "mock-foreign-source"
            );
            std::fs::write(&source.path, &source.source).unwrap();
            assert_eq!(
                released(&fixture)[0].state,
                recovery::EditorTailscaleJournalState::RuntimeCommitUnconfirmed
            );
            // Older version-1 transactions prepared directly in the public slot.
            let pending = registry.join(format!(".{scope}.pending"));
            let displaced = registry.join(format!(".{registered}.new"));
            if previous {
                std::fs::rename(&public, &displaced).unwrap();
            }
            std::fs::rename(&pending, &public).unwrap();
            assert_eq!(
                released(&fixture)[0].state,
                recovery::EditorTailscaleJournalState::RuntimeCommitUnconfirmed
            );
            std::fs::rename(&public, pending).unwrap();
            if previous {
                std::fs::rename(displaced, &public).unwrap();
            }
            let journal_path = fixture
                .active
                .state_dir
                .join("tailscale/transactions-v1")
                .join(format!("{id}.json"));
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
                    "scope" => {
                        changed[3]["registration"]["scope"] = serde_json::json!("2".repeat(64))
                    }
                    "state" => {
                        changed[3]["registration"]["state"]["sha256"] =
                            serde_json::json!("2".repeat(64))
                    }
                    "transaction" => {
                        changed[3]["registration"]["transaction"] =
                            serde_json::json!("2".repeat(32))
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
                let mut malformed = Vec::new();
                for record in changed {
                    malformed.extend(serde_json::to_vec(&record).unwrap());
                    malformed.push(b'\n');
                }
                std::fs::write(&journal_path, malformed).unwrap();
                assert_eq!(
                    released(&fixture)[0].state,
                    recovery::EditorTailscaleJournalState::InvalidJournal,
                    "accepted {kind}"
                );
            }
            std::fs::write(&journal_path, &bytes).unwrap();
            // Matching persisted metadata remains diagnostic, never permission to adopt.
            registration.rollback().unwrap();
            registration.discard().unwrap();
            drop(registration);
            for file in &restores {
                std::fs::rename(&file.path, &file.target).unwrap();
            }
            staged.discard().unwrap();
            drop(identity);
            storage.cleanup().unwrap();
        }
    }

    #[tokio::test]
    async fn file_checkpoint_is_metadata_only_idempotent_and_retains_partial_append_ownership() {
        use std::io::{Seek, SeekFrom};
        let fixture = Fixture::new();
        let (mut storage, identity, mut staged, plan, _, _) = prepared_fixture(&fixture).await;
        let candidates = files::tests::stage_contents(&plan, false);
        let restores = files::tests::stage_contents(&plan, true);
        let candidate = files::SealedFiles::seal(&plan, &candidates).unwrap();
        let restore = files::SealedFiles::seal_restore(&plan, &restores).unwrap();
        let preview = "1".repeat(32);
        let mut journal = PreparedPublication::create(
            &fixture.active.state_dir,
            &staged,
            identity.scope_digest(),
            &preview,
            &plan,
        )
        .unwrap();
        journal.populate().unwrap();
        let original_length = journal.bytes.len();
        let id = journal.id().unwrap().to_owned();
        assert!(journal.checkpoint_id().is_err());
        assert!(
            journal
                .checkpoint_files(&"2".repeat(32), &plan, &candidate, &restore)
                .is_err()
        );
        assert!(
            journal
                .checkpoint_files(&preview, &plan, &restore, &candidate)
                .is_err()
        );
        assert_eq!(journal.bytes.len(), original_length);
        assert_eq!(
            journal
                .checkpoint_files(&preview, &plan, &candidate, &restore)
                .unwrap(),
            id
        );
        assert_eq!(journal.checkpoint_id().unwrap(), id);
        let full = journal.bytes.clone();
        assert_eq!(
            journal
                .checkpoint_files(&preview, &plan, &candidate, &restore)
                .unwrap(),
            id
        );
        assert_eq!(journal.bytes, full);
        let checkpoint: FileCheckpoint = serde_json::from_slice(&full[original_length..]).unwrap();
        assert_eq!(checkpoint.candidates.len(), candidates.len());
        assert_eq!(checkpoint.restores.len(), restores.len());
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
            .checkpoint_files(&preview, &plan, &candidate, &restore)
            .unwrap();
        assert_eq!(journal.bytes, full);
        journal.verify().unwrap();
        assert_eq!(
            recovery::inspect_all(
                &fixture.active.state_dir,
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
                .checkpoint_files(&preview, &plan, &candidate, &restore)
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
            candidates
                .iter()
                .chain(&restores)
                .all(|file| file.path.exists())
        );
        staged.discard().unwrap();
        drop(identity);
        storage.cleanup().unwrap();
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
            draft: crate::runtime::editor::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft {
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
        use crate::runtime::editor::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft;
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
        let prepared =
            crate::runtime::editor::profile_unlink_transaction::prepare_copied_named_tunnel_proxy_graph(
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
        plan.fingerprints.push(
            crate::runtime::editor::profile_file_management::fingerprint(&alias, None).unwrap(),
        );
        plan.source_targets.push(
            crate::runtime::editor::profile_source_edit::ProfileSourceTarget {
                path: alias,
                target: owner.clone(),
            },
        );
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
        let path = fixture
            .active
            .state_dir
            .join("tailscale/transactions-v1")
            .join(format!("{id}.json"));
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
            let fixture = Fixture::new();
            let (mut storage, identity, mut staged, plan, _, _) = prepared_fixture(&fixture).await;
            let mut journal = PreparedPublication::create(
                &fixture.active.state_dir,
                &staged,
                identity.scope_digest(),
                &"1".repeat(32),
                &plan,
            )
            .unwrap();
            journal.populate().unwrap();
            let directory = fixture.active.state_dir.join("tailscale/transactions-v1");
            let path = directory.join(&journal.name);
            let held = fixture.parent.join("held-journal");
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
                        std::fs::write(&path, &original).unwrap();
                        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                            .unwrap();
                    }
                }
            }
            assert!(journal.id().is_err(), "accepted {kind}");
            assert!(journal.discard().is_err(), "deleted {kind}");
            assert!(std::fs::symlink_metadata(&directory).is_ok());
            staged.id().unwrap();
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
            staged.discard().unwrap();
            drop(identity);
            storage.cleanup().unwrap();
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
            let fixture = Fixture::new();
            let (mut storage, identity, mut staged, plan, _, _) = prepared_fixture(&fixture).await;
            let mut journal = PreparedPublication::create(
                &fixture.active.state_dir,
                &staged,
                identity.scope_digest(),
                &"1".repeat(32),
                &plan,
            )
            .unwrap();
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
            staged.discard().unwrap();
            drop(identity);
            storage.cleanup().unwrap();
        }
    }
}
