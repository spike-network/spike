use anyhow::{Result, anyhow, ensure};
use std::sync::Arc;

/// A save failure whose fixed reason may be shown in the editor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EditorTailscaleSaveRejection(&'static str);

impl EditorTailscaleSaveRejection {
    pub(super) const UNSAFE_LISTENERS: Self =
        Self(crate::runtime::listen::UnsafeListenerConfiguration::SUMMARY);

    /// Keeps the listener reason and masks every other production build error.
    pub(super) fn from_production_build(error: &anyhow::Error) -> anyhow::Error {
        if error
            .downcast_ref::<crate::runtime::listen::UnsafeListenerConfiguration>()
            .is_some()
        {
            Self::UNSAFE_LISTENERS.into()
        } else {
            anyhow!("Production candidate dependencies are unavailable or invalid")
        }
    }
}

impl std::fmt::Display for EditorTailscaleSaveRejection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for EditorTailscaleSaveRejection {}

/// Frozen copy candidate bound to an authorized identity, not publication authority.
#[doc(hidden)]
#[derive(Clone)]
pub struct EditorTailscaleCopySavePreview {
    pub id: String,
    plan: Arc<crate::unlink::transaction::PreparedNamedTunnelCopySave>,
}

impl EditorTailscaleCopySavePreview {
    pub fn plan(&self) -> &crate::unlink::transaction::PreparedNamedTunnelCopySave {
        &self.plan
    }

    pub async fn verify_sources(&self) -> Result<()> {
        self.plan
            .verify(crate::profile_source_edit::ProfileSourceEditPhase::Original)
            .await
    }

    /// Pin every creation, replacement and original-content restore candidate.
    /// This is physical evidence only, not permission to publish or activate.
    pub async fn seal_files(
        &self,
        creations: &[super::EditorTailscaleCandidateFile],
        candidates: &[super::EditorTailscaleCandidateFile],
        restores: &[super::EditorTailscaleCandidateFile],
    ) -> Result<EditorTailscaleCopyFileReceipt> {
        use crate::tailscale::publication::files::SealedFiles;
        let creations = self.seal_creation_files(creations).await?;
        let plan = self.plan.replacement_file_plan();
        let candidates = SealedFiles::seal(&plan, candidates)?;
        let restores = SealedFiles::seal_restore(&plan, restores)?;
        let receipt = EditorTailscaleCopyFileReceipt {
            id: format!("{:032x}", rand::random::<u128>()),
            creations,
            candidates: Arc::new(candidates),
            restores: Arc::new(restores),
        };
        receipt.verify_staged().await?;
        Ok(receipt)
    }

    /// Physical sealing only, including after owner retirement. This cannot
    /// create a publication journal or authorize identity/runtime changes.
    pub async fn seal_creation_files(
        &self,
        inputs: &[super::EditorTailscaleCandidateFile],
    ) -> Result<EditorTailscaleCopyCreationReceipt> {
        self.verify_sources().await?;
        let files =
            crate::tailscale::publication::creations::SealedCreations::seal(&self.plan, inputs)?;
        self.verify_sources().await?;
        files.verify_staged()?;
        Ok(EditorTailscaleCopyCreationReceipt {
            id: format!("{:032x}", rand::random::<u128>()),
            preview: self.clone(),
            files: Arc::new(files),
        })
    }
}

/// Physical proof of the whole copy batch, including pinned restoration files.
#[doc(hidden)]
#[derive(Clone)]
pub struct EditorTailscaleCopyFileReceipt {
    pub id: String,
    creations: EditorTailscaleCopyCreationReceipt,
    candidates: Arc<crate::tailscale::publication::files::SealedFiles>,
    restores: Arc<crate::tailscale::publication::files::SealedFiles>,
}

impl EditorTailscaleCopyFileReceipt {
    pub(super) fn preview_id(&self) -> &str {
        self.creations.preview_id()
    }

    pub async fn verify_staged(&self) -> Result<()> {
        let plan = self.creations.replacement_file_plan();
        self.candidates.verify_staged(&plan)?;
        self.restores.verify_staged(&plan)?;
        self.creations.verify_staged().await?;
        self.candidates.verify_staged(&plan)?;
        self.restores.verify_staged(&plan)
    }

    pub async fn verify_published(&self, cache_handoff: bool) -> Result<()> {
        let plan = self.creations.replacement_file_plan();
        let replacements = self.candidates.published_sources(&plan)?;
        self.restores.verify_staging_only(&plan)?;
        self.creations
            .verify_published(&replacements, cache_handoff)
            .await?;
        self.candidates.published_sources(&plan)?;
        self.restores.verify_staging_only(&plan)
    }

    pub async fn verify_restored(&self, cache_handoff: bool) -> Result<()> {
        let plan = self.creations.replacement_file_plan();
        let replacements = self.restores.restored_sources(&plan)?;
        self.creations
            .verify_restored(&replacements, cache_handoff)
            .await?;
        self.restores.restored_sources(&plan)?;
        Ok(())
    }

    pub(super) async fn verify_progress(&self) -> Result<()> {
        let plan = self.creations.replacement_file_plan();
        let count = || -> Result<(usize, usize)> {
            Ok((
                self.candidates.progress_count(&plan)?,
                self.creations.progress_count()?,
            ))
        };
        for _ in 0..=self.creations.total_document_count() {
            let before = count()?;
            let verified = async {
                self.restores.verify_staging_only(&plan)?;
                let replacements = self.candidates.verify_progress(&plan)?;
                let creations = self.creations.verify_progress()?;
                self.creations.verify_publication_dependencies().await?;
                if replacements && creations {
                    self.verify_published(false).await?;
                }
                self.restores.verify_staging_only(&plan)?;
                ensure!(
                    self.candidates.verify_progress(&plan)? == replacements
                        && self.creations.verify_progress()? == creations,
                    "Copy publication changed during verification"
                );
                Ok(())
            }
            .await;
            let after = count()?;
            ensure!(
                after.0 >= before.0 && after.1 >= before.1,
                "Copy publication moved backwards"
            );
            if after == before {
                return verified;
            }
            tokio::task::yield_now().await;
        }
        Err(anyhow!("Copy publication did not settle"))
    }
}

/// Process-local physical proof for created copy files, not identity authority.
#[doc(hidden)]
#[derive(Clone)]
pub struct EditorTailscaleCopyCreationReceipt {
    pub id: String,
    preview: EditorTailscaleCopySavePreview,
    files: Arc<crate::tailscale::publication::creations::SealedCreations>,
}

impl EditorTailscaleCopyCreationReceipt {
    pub(super) fn preview_id(&self) -> &str {
        &self.preview.id
    }

    pub(super) fn matches_preview(&self, preview: &EditorTailscaleCopySavePreview) -> bool {
        self.preview.id == preview.id && Arc::ptr_eq(&self.preview.plan, &preview.plan)
    }

    pub(super) fn replacement_file_plan(
        &self,
    ) -> crate::unlink::transaction::CopyReplacementFilePlan<'_> {
        self.preview.plan.replacement_file_plan()
    }

    pub(super) fn total_document_count(&self) -> usize {
        self.preview.plan.total_document_count()
    }

    pub(super) async fn verify_publication_dependencies(&self) -> Result<()> {
        self.preview.plan.verify_publication_dependencies().await
    }

    pub(super) fn progress_count(&self) -> Result<usize> {
        self.files.progress_count()
    }

    pub(super) fn verify_progress(&self) -> Result<bool> {
        self.files.verify_progress()
    }

    pub(super) fn verify_published_sources(&self) -> Result<()> {
        self.files.published_sources().map(|_| ())
    }

    pub(super) fn verify_checkpoint_guards(
        &self,
        guards: &[crate::tailscale::publication::SealedCreationGuard],
    ) -> Result<()> {
        self.files.verify_checkpoint(guards)
    }

    pub(super) fn finalize_runtime_identity(
        &self,
        publication: &mut crate::tailscale::publication::PreparedPublication,
        registration: &mut crate::runtime::outbound::tailscale::publication::registration::Registration,
        handoff: &crate::runtime::outbound::tailscale::publication::registration::PreviousSelectionHandoff,
        candidates: &crate::tailscale::publication::files::SealedFiles,
    ) -> Result<()> {
        publication.finalize_copy_runtime_identity(
            registration,
            handoff,
            &self.preview.plan,
            (&self.files, candidates),
        )
    }

    pub(super) fn decide_runtime_activation(
        &self,
        publication: &mut crate::tailscale::publication::PreparedPublication,
        registration: &mut crate::runtime::outbound::tailscale::publication::registration::Registration,
        handoff: &crate::runtime::outbound::tailscale::publication::registration::PreviousSelectionHandoff,
        candidates: &crate::tailscale::publication::files::SealedFiles,
        runtime: (&std::path::Path, u64),
        check: &dyn Fn() -> Result<()>,
    ) -> Result<String> {
        publication.decide_copy_runtime_activation(
            registration,
            handoff,
            &self.preview.plan,
            (&self.files, candidates),
            runtime,
            check,
        )
    }

    pub(super) fn commit_save_only(
        &self,
        publication: &mut crate::tailscale::publication::PreparedPublication,
        registration: &mut crate::runtime::outbound::tailscale::publication::registration::Registration,
        handoff: &crate::runtime::outbound::tailscale::publication::registration::PreviousSelectionHandoff,
        candidates: &crate::tailscale::publication::files::SealedFiles,
        original: (&std::path::Path, u64),
        check: &dyn Fn() -> Result<()>,
    ) -> Result<String> {
        publication.commit_copy_save_only(
            registration,
            handoff,
            &self.preview.plan,
            (&self.files, candidates),
            original,
            check,
        )
    }

    pub(super) fn publish_registration(
        &self,
        publication: &mut crate::tailscale::publication::PreparedPublication,
        registration: &mut crate::runtime::outbound::tailscale::publication::registration::Registration,
        candidates: &crate::tailscale::publication::files::SealedFiles,
    ) -> Result<()> {
        publication.publish_copy_registration(
            registration,
            &self.preview.plan,
            &self.files,
            candidates,
        )
    }

    pub(super) fn prepare_runtime_commit(
        &self,
        publication: &mut crate::tailscale::publication::PreparedPublication,
        registration: &crate::runtime::outbound::tailscale::publication::registration::Registration,
        candidates: &crate::tailscale::publication::files::SealedFiles,
        revision: u64,
        digest: &str,
    ) -> Result<String> {
        publication.prepare_copy_runtime_commit(
            registration,
            &self.preview.plan,
            &self.files,
            candidates,
            revision,
            digest,
        )
    }

    /// Sync candidates and parent entries before preparing journal material.
    /// This does not write a journal or grant permission to publish.
    pub async fn prepare_checkpoint(&self) -> Result<EditorTailscaleCopyCreationCheckpoint> {
        self.verify_staged().await?;
        let guards = self.files.checkpoint_guards()?;
        self.verify_staged().await?;
        self.files.verify_checkpoint(&guards)?;
        Ok(EditorTailscaleCopyCreationCheckpoint {
            id: format!("{:032x}", rand::random::<u128>()),
            receipt: self.clone(),
            guards: Arc::new(guards),
        })
    }

    pub async fn verify_staged(&self) -> Result<()> {
        self.files.verify_staged()?;
        self.preview.verify_sources().await?;
        self.files.verify_staged()
    }

    pub async fn verify_published(
        &self,
        replacements: &[crate::profile_source_edit::PublishedProfileSource],
        cache_handoff: bool,
    ) -> Result<()> {
        let mut published = self.files.published_sources()?;
        published.extend(replacements.iter().map(|source| {
            crate::profile_source_edit::PublishedProfileSource {
                path: source.path.clone(),
                identity: source.identity,
            }
        }));
        self.preview
            .plan
            .verify_loaded(
                crate::profile_source_edit::ProfileSourceEditPhase::Published(&published),
                cache_handoff,
            )
            .await?;
        self.files.published_sources()?;
        Ok(())
    }

    pub async fn verify_restored(
        &self,
        replacements: &[crate::profile_source_edit::PublishedProfileSource],
        cache_handoff: bool,
    ) -> Result<()> {
        self.files.verify_removed()?;
        self.preview
            .plan
            .verify_loaded(
                crate::profile_source_edit::ProfileSourceEditPhase::Restored(replacements),
                cache_handoff,
            )
            .await?;
        self.files.verify_removed()
    }
}

/// Synchronized creation metadata for a future journal, not a durable decision.
#[doc(hidden)]
#[derive(Clone)]
pub struct EditorTailscaleCopyCreationCheckpoint {
    pub id: String,
    receipt: EditorTailscaleCopyCreationReceipt,
    guards: Arc<Vec<crate::tailscale::publication::SealedCreationGuard>>,
}

impl EditorTailscaleCopyCreationCheckpoint {
    pub(super) fn preview_id(&self) -> &str {
        self.receipt.preview_id()
    }

    pub(super) fn matches_preview(&self, preview: &EditorTailscaleCopySavePreview) -> bool {
        self.receipt.matches_preview(preview)
    }

    pub(super) fn has_same_guards(&self, other: &Self) -> bool {
        self.guards == other.guards
    }

    pub(super) fn verify_receipt(
        &self,
        receipt: &EditorTailscaleCopyCreationReceipt,
    ) -> Result<()> {
        receipt.verify_checkpoint_guards(&self.guards)
    }

    pub(super) fn verify_own_receipt(&self) -> Result<()> {
        self.receipt.verify_checkpoint_guards(&self.guards)
    }

    pub(super) fn create_publication(
        &self,
        state_root: &std::path::Path,
        staged: &crate::runtime::outbound::tailscale::staging::StagedIdentity,
        scope: [u8; 32],
        preview_id: &str,
        plan: &crate::unlink::transaction::PreparedNamedTunnelCopySave,
    ) -> Result<crate::tailscale::publication::PreparedPublication> {
        crate::tailscale::publication::PreparedPublication::create_copy(
            state_root,
            staged,
            scope,
            preview_id,
            plan,
            &self.guards,
        )
    }

    pub(super) fn checkpoint_copy_files<'a>(
        &self,
        publication: &'a mut crate::tailscale::publication::PreparedPublication,
        preview_id: &str,
        plan: &crate::unlink::transaction::PreparedNamedTunnelCopySave,
        candidates: &crate::tailscale::publication::files::SealedFiles,
        restores: &crate::tailscale::publication::files::SealedFiles,
    ) -> Result<&'a str> {
        publication.checkpoint_copy_files(preview_id, plan, &self.guards, candidates, restores)
    }

    pub async fn verify_staged(&self) -> Result<()> {
        self.receipt.verify_checkpoint_guards(&self.guards)?;
        self.receipt.verify_staged().await?;
        self.receipt.verify_checkpoint_guards(&self.guards)
    }
}

/// Immutable Core-generated physical plan, not permission to publish identity state.
#[doc(hidden)]
#[derive(Clone)]
pub struct EditorTailscaleSavePreview {
    pub id: String,
    plan: Arc<crate::section::preview::EditorProxyKeystoreEditPlan>,
    namespace: Option<Arc<crate::runtime::provider::remote_include::ProfileWithDocuments>>,
}

impl EditorTailscaleSavePreview {
    pub fn plan(&self) -> &crate::section::preview::EditorProxyKeystoreEditPlan {
        &self.plan
    }

    /// Physical/namespace validation only; identity publication still requires
    /// a live authorization owner and a future guarded publication transaction.
    pub async fn verify_sources(
        &self,
        phase: crate::profile_source_edit::ProfileSourceEditPhase<'_>,
        after_runtime_reload: bool,
    ) -> Result<()> {
        crate::section::preview::verify_editor_proxy_keystore_edit(
            &self.plan,
            phase,
            after_runtime_reload,
        )
        .await?;
        Ok(())
    }
}

/// Process-local physical-file proof, not identity publication authority.
#[doc(hidden)]
#[derive(Clone)]
pub struct EditorTailscaleFileReceipt {
    pub id: String,
    publication_id: String,
    preview: EditorTailscaleSavePreview,
    files: Arc<crate::tailscale::publication::files::SealedFiles>,
}

impl EditorTailscaleFileReceipt {
    pub async fn verify_staged(&self) -> Result<()> {
        self.files.verify_staged(self.preview.plan())?;
        self.preview
            .verify_sources(
                crate::profile_source_edit::ProfileSourceEditPhase::Original,
                false,
            )
            .await?;
        self.files.verify_staged(self.preview.plan())
    }

    /// Physical diagnosis remains possible after retirement, not activation.
    pub async fn verify_published(&self, after_runtime_reload: bool) -> Result<()> {
        let identities = self.files.published_sources(self.preview.plan())?;
        self.preview
            .verify_sources(
                crate::profile_source_edit::ProfileSourceEditPhase::Published(&identities),
                after_runtime_reload,
            )
            .await?;
        self.files.published_sources(self.preview.plan())?;
        Ok(())
    }
}

/// Process-local proof of caller-owned original-content backup files.
#[doc(hidden)]
#[derive(Clone)]
pub struct EditorTailscaleRestoreReceipt {
    pub id: String,
    publication_id: String,
    preview: EditorTailscaleSavePreview,
    files: Arc<crate::tailscale::publication::files::SealedFiles>,
}

impl EditorTailscaleRestoreReceipt {
    pub async fn verify_staged(&self) -> Result<()> {
        self.files.verify_staged(self.preview.plan())?;
        self.preview
            .verify_sources(
                crate::profile_source_edit::ProfileSourceEditPhase::Original,
                false,
            )
            .await?;
        self.files.verify_staged(self.preview.plan())
    }

    pub async fn verify_restored(&self, after_runtime_reload: bool) -> Result<()> {
        let identities = self.files.restored_sources(self.preview.plan())?;
        self.preview
            .verify_sources(
                crate::profile_source_edit::ProfileSourceEditPhase::Restored(&identities),
                after_runtime_reload,
            )
            .await?;
        self.files.restored_sources(self.preview.plan())?;
        Ok(())
    }
}

pub(super) enum ProductionSavePlan {
    SaveOnly {
        original_profile: std::path::PathBuf,
        original_revision: u64,
        target_profile: std::path::PathBuf,
    },
    ReloadCurrent(Box<crate::runtime::control::reload::SnapshotActivationPlan>),
}

impl ProductionSavePlan {
    pub(super) fn new(
        current: &crate::runtime::snapshot::RuntimeSnapshot,
        candidate: &crate::runtime::snapshot::RuntimeSnapshot,
        config: &crate::runtime::control::ReloadRuntimeConfig,
    ) -> Result<Self> {
        ensure!(
            current.revision.checked_add(1) == Some(candidate.revision),
            "Editor save revision changed"
        );
        if current.profile_path == candidate.profile_path {
            Ok(Self::ReloadCurrent(Box::new(
                crate::runtime::control::reload::SnapshotActivationPlan::new(
                    current, candidate, config,
                )?,
            )))
        } else {
            Ok(Self::SaveOnly {
                original_profile: current.profile_path.clone(),
                original_revision: current.revision,
                target_profile: candidate.profile_path.clone(),
            })
        }
    }

    pub(super) fn verify(
        &self,
        current: &crate::runtime::snapshot::RuntimeSnapshot,
        candidate: &crate::runtime::snapshot::RuntimeSnapshot,
        config: &crate::runtime::control::ReloadRuntimeConfig,
    ) -> Result<()> {
        match self {
            Self::SaveOnly {
                original_profile,
                original_revision,
                target_profile,
            } => ensure!(
                current.profile_path == *original_profile
                    && current.revision == *original_revision
                    && candidate.profile_path == *target_profile
                    && current.profile_path != candidate.profile_path
                    && current.revision.checked_add(1) == Some(candidate.revision),
                "Editor save-only plan changed"
            ),
            Self::ReloadCurrent(activation) => {
                ensure!(
                    current.profile_path == candidate.profile_path,
                    "Editor save cannot select another profile"
                );
                activation.verify(current, candidate, config)?;
            }
        }
        Ok(())
    }
}

impl EditorTailscaleCopySavePreview {
    pub(super) fn new(plan: crate::unlink::transaction::PreparedNamedTunnelCopySave) -> Self {
        Self {
            id: format!("{:032x}", rand::random::<u128>()),
            plan: Arc::new(plan),
        }
    }
}

impl EditorTailscaleCopyFileReceipt {
    pub(super) fn creations(&self) -> &EditorTailscaleCopyCreationReceipt {
        &self.creations
    }

    pub(super) fn candidates(&self) -> &crate::tailscale::publication::files::SealedFiles {
        &self.candidates
    }

    pub(super) fn restores(&self) -> &crate::tailscale::publication::files::SealedFiles {
        &self.restores
    }

    pub(super) fn matches_receipt(&self, other: &Self) -> bool {
        self.id == other.id
            && Arc::ptr_eq(&self.candidates, &other.candidates)
            && Arc::ptr_eq(&self.restores, &other.restores)
    }

    pub(super) fn verify_published_batch(&self) -> Result<()> {
        let plan = self.creations.replacement_file_plan();
        self.creations.verify_published_sources()?;
        self.candidates.published_sources(&plan)?;
        self.restores.verify_staging_only(&plan)?;
        Ok(())
    }
}

impl EditorTailscaleSavePreview {
    pub(super) fn new(
        plan: crate::section::preview::EditorProxyKeystoreEditPlan,
        namespace: crate::runtime::provider::remote_include::ProfileWithDocuments,
    ) -> Self {
        Self {
            id: format!("{:032x}", rand::random::<u128>()),
            plan: Arc::new(plan),
            namespace: Some(Arc::new(namespace)),
        }
    }

    pub(super) fn namespace(
        &self,
    ) -> Option<&crate::runtime::provider::remote_include::ProfileWithDocuments> {
        self.namespace.as_deref()
    }
}

impl EditorTailscaleFileReceipt {
    pub(super) fn new(
        publication_id: String,
        preview: EditorTailscaleSavePreview,
        files: crate::tailscale::publication::files::SealedFiles,
    ) -> Self {
        Self {
            id: format!("{:032x}", rand::random::<u128>()),
            publication_id,
            preview,
            files: Arc::new(files),
        }
    }

    pub(super) fn publication_id(&self) -> &str {
        &self.publication_id
    }

    pub(super) fn preview(&self) -> &EditorTailscaleSavePreview {
        &self.preview
    }

    pub(super) fn files(&self) -> &crate::tailscale::publication::files::SealedFiles {
        &self.files
    }
}

impl EditorTailscaleRestoreReceipt {
    pub(super) fn new(
        publication_id: String,
        preview: EditorTailscaleSavePreview,
        files: crate::tailscale::publication::files::SealedFiles,
    ) -> Self {
        Self {
            id: format!("{:032x}", rand::random::<u128>()),
            publication_id,
            preview,
            files: Arc::new(files),
        }
    }

    pub(super) fn publication_id(&self) -> &str {
        &self.publication_id
    }

    pub(super) fn preview(&self) -> &EditorTailscaleSavePreview {
        &self.preview
    }

    pub(super) fn files(&self) -> &crate::tailscale::publication::files::SealedFiles {
        &self.files
    }
}

#[cfg(all(test, unix))]
impl EditorTailscaleCopyCreationCheckpoint {
    pub(super) fn guards(&self) -> &[crate::tailscale::publication::SealedCreationGuard] {
        self.guards.as_ref()
    }
}

#[cfg(all(test, unix))]
impl EditorTailscaleCopyFileReceipt {
    pub(super) fn with_preview_id_for_test(&self, id: String) -> Self {
        let mut cloned = self.clone();
        cloned.creations.preview.id = id;
        cloned
    }
}

#[cfg(all(test, unix))]
impl EditorTailscaleSavePreview {
    pub(super) fn without_namespace_for_test(
        id: String,
        plan: crate::section::preview::EditorProxyKeystoreEditPlan,
    ) -> Self {
        Self {
            id,
            plan: Arc::new(plan),
            namespace: None,
        }
    }
}

#[cfg(all(test, unix))]
impl EditorTailscaleCopySavePreview {
    pub(super) fn for_test(
        id: String,
        plan: crate::unlink::transaction::PreparedNamedTunnelCopySave,
    ) -> Self {
        Self {
            id,
            plan: Arc::new(plan),
        }
    }
}
