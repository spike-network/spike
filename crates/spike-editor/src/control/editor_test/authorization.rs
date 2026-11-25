//! Single-use draft authorization with retained identity and cleanup ownership.

use super::{DraftControl, EditorDraftConfiguration, EditorTailscaleAuthorizationProgress};
use crate::runtime::{
    ControlPlane, ProxyEditorStorage, outbound::tailscale::authorization::DraftAuthorization,
};
use anyhow::{Result, anyhow, ensure};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const AUTHORIZATION_TIMEOUT: Duration = Duration::from_secs(300);
const RETIREMENT_TIMEOUT: Duration = Duration::from_secs(5);

/// A save failure whose fixed reason may be shown in the editor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EditorTailscaleSaveRejection(&'static str);

impl EditorTailscaleSaveRejection {
    const UNSAFE_LISTENERS: Self =
        Self(crate::runtime::listen::UnsafeListenerConfiguration::SUMMARY);

    /// Keeps the listener reason and masks every other production build error.
    fn from_production_build(error: &anyhow::Error) -> anyhow::Error {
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

    async fn verify_progress(&self) -> Result<()> {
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
    fn preview_id(&self) -> &str {
        &self.preview.id
    }

    fn matches_preview(&self, preview: &EditorTailscaleCopySavePreview) -> bool {
        self.preview.id == preview.id && Arc::ptr_eq(&self.preview.plan, &preview.plan)
    }

    fn replacement_file_plan(&self) -> crate::unlink::transaction::CopyReplacementFilePlan<'_> {
        self.preview.plan.replacement_file_plan()
    }

    fn total_document_count(&self) -> usize {
        self.preview.plan.total_document_count()
    }

    async fn verify_publication_dependencies(&self) -> Result<()> {
        self.preview.plan.verify_publication_dependencies().await
    }

    fn progress_count(&self) -> Result<usize> {
        self.files.progress_count()
    }

    fn verify_progress(&self) -> Result<bool> {
        self.files.verify_progress()
    }

    fn verify_published_sources(&self) -> Result<()> {
        self.files.published_sources().map(|_| ())
    }

    fn verify_checkpoint_guards(
        &self,
        guards: &[crate::tailscale::publication::SealedCreationGuard],
    ) -> Result<()> {
        self.files.verify_checkpoint(guards)
    }

    fn finalize_runtime_identity(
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

    fn decide_runtime_activation(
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

    fn commit_save_only(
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

    fn publish_registration(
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

    fn prepare_runtime_commit(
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

    fn matches_preview(&self, preview: &EditorTailscaleCopySavePreview) -> bool {
        self.receipt.matches_preview(preview)
    }

    fn has_same_guards(&self, other: &Self) -> bool {
        self.guards == other.guards
    }

    fn verify_receipt(&self, receipt: &EditorTailscaleCopyCreationReceipt) -> Result<()> {
        receipt.verify_checkpoint_guards(&self.guards)
    }

    fn verify_own_receipt(&self) -> Result<()> {
        self.receipt.verify_checkpoint_guards(&self.guards)
    }

    fn create_publication(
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

    fn checkpoint_copy_files<'a>(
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

#[doc(hidden)]
pub struct EditorTailscaleAuthorizationRequest {
    pub owner: String,
    pub path: std::path::PathBuf,
    pub source_path: std::path::PathBuf,
    pub expected_binding: Option<String>,
    pub expected_revision: u64,
    pub definition: crate::profile::ProxyDefinition,
    pub named_tunnel_draft: Option<crate::named_tunnel::sources::EditorNamedTunnelDraft>,
    pub keystore_draft: Option<crate::section::preview::EditorKeystoreDraft>,
    #[cfg(test)]
    pub(super) mock_binaries: Option<(std::path::PathBuf, std::path::PathBuf)>,
}

#[derive(PartialEq, Eq)]
enum Phase {
    Unprepared,
    Building,
    Ready,
    Running,
    Retiring,
    Drained,
    Authorized,
    Publishing,
    CommitDecided,
    Saved,
    Cleaned,
}

/// No address, key, state path or graph is exposed by this owner. Authorized
/// identity stays private until a future Core publication transaction consumes it.
#[doc(hidden)]
pub struct EditorTailscaleAuthorizationSession {
    draft: Option<EditorDraftConfiguration>,
    storage: ProxyEditorStorage,
    login: Option<DraftAuthorization>,
    identity: Option<crate::runtime::outbound::tailscale::identity::AuthorizedIdentity>,
    staged: Option<crate::runtime::outbound::tailscale::staging::StagedIdentity>,
    save_preview: Option<EditorTailscaleSavePreview>,
    copy_save_preview: Option<EditorTailscaleCopySavePreview>,
    copy_creation_checkpoint: Option<EditorTailscaleCopyCreationCheckpoint>,
    copy_file_receipt: Option<EditorTailscaleCopyFileReceipt>,
    publication: Option<crate::tailscale::publication::PreparedPublication>,
    file_receipt: Option<EditorTailscaleFileReceipt>,
    restore_receipt: Option<EditorTailscaleRestoreReceipt>,
    publication_token: Option<String>,
    registration:
        Option<crate::runtime::outbound::tailscale::publication::registration::Registration>,
    prepared_identity: Option<
        crate::runtime::outbound::tailscale::publication::registration::PreparedIdentityBinding,
    >,
    candidate_runtime: Option<super::EditorDraftBuildGraph>,
    production_candidate: Option<ProductionCandidate>,
    saved_intent: Option<String>,
    #[cfg(test)]
    candidate_build_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Semaphore>)>,
    #[cfg(test)]
    activation_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Semaphore>)>,
    #[cfg(test)]
    activation_receipt_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Semaphore>)>,
    #[cfg(test)]
    activation_complete_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Semaphore>)>,
    phase: Phase,
}

struct ProductionCandidate {
    graph: super::EditorDraftBuildGraph,
    save_plan: ProductionSavePlan,
    stores: Arc<crate::runtime::snapshot::RuntimeStores>,
    original_stores: Arc<crate::runtime::snapshot::RuntimeStores>,
    intent: String,
    previous_selection:
        crate::runtime::outbound::tailscale::publication::registration::PreviousSelectionHandoff,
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

impl EditorTailscaleAuthorizationSession {
    pub(super) fn new(
        draft: EditorDraftConfiguration,
        storage: ProxyEditorStorage,
    ) -> Result<Self> {
        storage.verify_lease(&draft.storage)?;
        let login = draft
            .snapshot
            .engine
            .prepare_editor_tailscale_authorization(
                &draft.target,
                Arc::clone(&draft.snapshot.dns),
            )?;
        Ok(Self {
            draft: Some(draft),
            storage,
            login: Some(login),
            identity: None,
            staged: None,
            save_preview: None,
            copy_save_preview: None,
            copy_creation_checkpoint: None,
            copy_file_receipt: None,
            publication: None,
            file_receipt: None,
            restore_receipt: None,
            publication_token: None,
            registration: None,
            prepared_identity: None,
            candidate_runtime: None,
            production_candidate: None,
            saved_intent: None,
            #[cfg(test)]
            candidate_build_gate: None,
            #[cfg(test)]
            activation_gate: None,
            #[cfg(test)]
            activation_receipt_gate: None,
            #[cfg(test)]
            activation_complete_gate: None,
            phase: Phase::Ready,
        })
    }

    pub fn is_authorized(&self) -> bool {
        matches!(self.phase, Phase::Authorized | Phase::Publishing)
    }

    pub(super) fn is_saved(&self) -> bool {
        self.saved_intent.is_some()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn commit_current(
        &mut self,
        control: DraftControl<'_>,
        guard: &crate::runtime::control::EditorActivationGuard<'_>,
        preview_id: &str,
        publication_id: &str,
        token: &str,
        intent: &str,
        timed_check: &dyn Fn() -> Result<()>,
    ) -> Result<String> {
        self.verify_production_candidate(control)?;
        let current = control.read_editor_test_runtime_snapshot(
            &self.draft.as_ref().expect("verified draft").inputs,
        )?;
        self.production_candidate
            .as_ref()
            .expect("verified candidate")
            .graph
            .prepare_remote_cache()
            .await?;
        self.decide_current_activation(
            control,
            preview_id,
            publication_id,
            token,
            intent,
            timed_check,
        )?;
        #[cfg(test)]
        if let Some((started, gate)) = self.activation_gate.take() {
            started.notify_one();
            gate.acquire_owned().await?.forget();
        }
        let copy_files = self.copy_file_receipt.as_ref();
        let ordinary_files = self.file_receipt.as_ref();
        let verify_files = || -> Result<()> {
            if let Some(receipt) = copy_files {
                let plan = receipt.creations.replacement_file_plan();
                receipt.creations.verify_published_sources()?;
                receipt.candidates.published_sources(&plan)?;
                receipt.restores.verify_staging_only(&plan)?;
            } else {
                let receipt = ordinary_files.expect("verified files");
                receipt.files.published_sources(receipt.preview.plan())?;
            }
            Ok(())
        };
        verify_files()?;
        let publication = self.publication.as_mut().expect("decided journal");
        let registration = self.registration.as_mut().expect("verified registration");
        let handoff = &self
            .production_candidate
            .as_ref()
            .expect("verified candidate")
            .previous_selection;
        if let Some(receipt) = copy_files {
            receipt.creations.finalize_runtime_identity(
                publication,
                registration,
                handoff,
                &receipt.candidates,
            )?;
        } else {
            let receipt = ordinary_files.expect("verified files");
            publication.finalize_runtime_identity(
                registration,
                handoff,
                receipt.preview.plan(),
                &receipt.files,
            )?;
        }
        // The owning blocking worker completes this handoff even when its caller
        // stops waiting. A durable decision no longer grants cancellation rollback.
        let candidate = self
            .production_candidate
            .as_mut()
            .expect("decided candidate");
        candidate.save_plan.verify(
            &current,
            &candidate.graph,
            control.plane().editor_reload_config(),
        )?;
        candidate
            .graph
            .engine
            .warm_dynamic_policy_routes(Arc::clone(&candidate.graph.dns))
            .await;
        control
            .read_editor_test_runtime_snapshot(&self.draft.as_ref().expect("owned draft").inputs)?;
        verify_files()?;
        let expected_address =
            Arc::as_ptr(candidate.graph.0.as_ref().expect("owned graph")) as usize;
        let snapshot = Arc::get_mut(candidate.graph.0.as_mut().expect("owned graph"))
            .ok_or_else(|| anyhow!("Activation candidate is no longer exclusively owned"))?;
        snapshot.hijack = crate::runtime::dns::spawn_hijack_servers(
            Arc::clone(&snapshot.dns),
            control
                .plane()
                .editor_reload_config()
                .transparent_hijack_port(),
        );
        snapshot
            .scripts
            .set_feature(spike_core::runtime::ScriptFeature::Execution, true);
        let mut candidate = self.production_candidate.take().expect("owned candidate");
        let snapshot = candidate.graph.0.take().expect("unique graph transfer");
        let stores = Arc::clone(&candidate.stores);
        let reload = control
            .plane()
            .editor_activate_prepared_snapshot(guard, current, snapshot, Arc::clone(&stores))
            .await?;
        let active = control.plane().editor_loaded_snapshot();
        ensure!(
            Arc::as_ptr(&active) as usize == expected_address
                && Arc::ptr_eq(&control.plane().current_stores(), &stores),
            "Activated runtime ownership changed"
        );
        control.plane().editor_publish_activation(&reload);
        #[cfg(test)]
        if let Some((started, gate)) = self.activation_receipt_gate.take() {
            started.notify_one();
            gate.acquire_owned().await?.forget();
        }
        verify_files()?;
        let saved = publication.record_runtime_activation(&active)?;
        #[cfg(test)]
        if let Some((started, gate)) = self.activation_complete_gate.take() {
            started.notify_one();
            gate.acquire_owned().await?.forget();
        }
        self.saved_intent = Some(saved.clone());
        self.phase = Phase::Saved;
        Ok(saved)
    }

    pub(super) fn decide_current_activation(
        &mut self,
        control: DraftControl<'_>,
        preview_id: &str,
        publication_id: &str,
        token: &str,
        intent: &str,
        timed_check: &dyn Fn() -> Result<()>,
    ) -> Result<String> {
        ensure!(
            self.phase == Phase::Publishing && self.publication_token.as_deref() == Some(token),
            "Current activation is not authorized"
        );
        self.verify_production_candidate(control)?;
        let candidate = self
            .production_candidate
            .as_ref()
            .expect("verified candidate");
        let ProductionSavePlan::ReloadCurrent(_) = &candidate.save_plan else {
            return Err(anyhow!(
                "Inactive profile cannot activate the current runtime"
            ));
        };
        let graph = candidate.graph.0.as_ref().expect("prepared graph");
        ensure!(
            Arc::strong_count(graph) == 1 && Arc::weak_count(graph) == 0,
            "Activation candidate is not exclusively owned"
        );
        ensure!(
            self.copy_save_preview
                .as_ref()
                .map(|preview| preview.id.as_str())
                .or_else(|| self
                    .save_preview
                    .as_ref()
                    .map(|preview| preview.id.as_str()))
                == Some(preview_id),
            "Current activation preview changed"
        );
        let publication = self.publication.as_mut().expect("verified journal");
        ensure!(
            publication.id()? == publication_id && publication.runtime_commit_intent()? == intent,
            "Current activation intent changed"
        );
        let inputs = &self.draft.as_ref().expect("verified draft").inputs;
        let current = control.read_editor_test_runtime_snapshot(inputs)?;
        let runtime_check = || -> Result<()> {
            timed_check()?;
            control.read_editor_test_runtime_snapshot(inputs)?;
            Ok(())
        };
        runtime_check()?;
        self.phase = Phase::CommitDecided;
        let registration = self.registration.as_mut().expect("verified registration");
        let result = if let Some(preview) = &self.copy_save_preview {
            let receipt = self
                .copy_file_receipt
                .as_ref()
                .expect("verified copy files");
            let plan = preview.plan.replacement_file_plan();
            let check = || {
                runtime_check()?;
                receipt.creations.verify_published_sources()?;
                receipt.candidates.published_sources(&plan)?;
                receipt.restores.verify_staging_only(&plan)?;
                Ok(())
            };
            receipt.creations.decide_runtime_activation(
                publication,
                registration,
                &candidate.previous_selection,
                &receipt.candidates,
                (&current.profile_path, current.revision),
                &check,
            )
        } else {
            let preview = self.save_preview.as_ref().expect("verified preview");
            let files = &self.file_receipt.as_ref().expect("verified files").files;
            let check = || {
                runtime_check()?;
                files.published_sources(preview.plan())?;
                Ok(())
            };
            publication.decide_runtime_activation(
                registration,
                &candidate.previous_selection,
                preview.plan(),
                files,
                (&current.profile_path, current.revision),
                &check,
            )
        };
        if result.is_err() && !publication.has_save_decision() {
            self.phase = Phase::Publishing;
        }
        result
    }

    pub(super) fn commit_save_only(
        &mut self,
        control: DraftControl<'_>,
        preview_id: &str,
        publication_id: &str,
        token: &str,
        intent: &str,
        timed_check: &dyn Fn() -> Result<()>,
    ) -> Result<String> {
        ensure!(
            self.phase == Phase::Publishing && self.publication_token.as_deref() == Some(token),
            "Inactive save is not authorized"
        );
        self.verify_production_candidate(control)?;
        let candidate = self
            .production_candidate
            .as_ref()
            .expect("verified production candidate");
        let ProductionSavePlan::SaveOnly {
            original_profile,
            original_revision,
            ..
        } = &candidate.save_plan
        else {
            return Err(anyhow!("Current profile requires a runtime commit"));
        };
        ensure!(
            self.copy_save_preview
                .as_ref()
                .map(|preview| preview.id.as_str())
                .or_else(|| self
                    .save_preview
                    .as_ref()
                    .map(|preview| preview.id.as_str()))
                == Some(preview_id),
            "Inactive save preview changed"
        );
        let publication = self.publication.as_mut().expect("verified journal");
        ensure!(
            publication.id()? == publication_id && publication.runtime_commit_intent()? == intent,
            "Inactive save intent changed"
        );
        let inputs = &self.draft.as_ref().expect("verified draft").inputs;
        let runtime_check = || -> Result<()> {
            timed_check()?;
            control.read_editor_test_runtime_snapshot(inputs)?;
            Ok(())
        };
        runtime_check()?;
        // Any uncertain append is retained for recovery, never interpreted as
        // cancellation authority to restore files or delete registered state.
        self.phase = Phase::CommitDecided;
        let registration = self.registration.as_mut().expect("verified registration");
        let result = if let Some(preview) = &self.copy_save_preview {
            let receipt = self
                .copy_file_receipt
                .as_ref()
                .expect("verified copy files");
            let plan = preview.plan.replacement_file_plan();
            let check = || {
                runtime_check()?;
                receipt.creations.verify_published_sources()?;
                receipt.candidates.published_sources(&plan)?;
                receipt.restores.verify_staging_only(&plan)?;
                Ok(())
            };
            receipt.creations.commit_save_only(
                publication,
                registration,
                &candidate.previous_selection,
                &receipt.candidates,
                (original_profile, *original_revision),
                &check,
            )
        } else {
            let preview = self.save_preview.as_ref().expect("verified preview");
            let files = &self.file_receipt.as_ref().expect("verified files").files;
            let check = || {
                runtime_check()?;
                files.published_sources(preview.plan())?;
                Ok(())
            };
            publication.commit_save_only(
                registration,
                &candidate.previous_selection,
                preview.plan(),
                files,
                (original_profile, *original_revision),
                &check,
            )
        };
        let saved = match result {
            Ok(saved) => saved,
            Err(error) => {
                if !publication.has_save_decision() {
                    self.phase = Phase::Publishing;
                }
                return Err(error);
            }
        };
        self.saved_intent = Some(saved.clone());
        self.phase = Phase::Saved;
        Ok(saved)
    }

    pub(super) async fn verify_authorized_until(
        &self,
        control: DraftControl<'_>,
        cancellation: &CancellationToken,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        ensure!(self.is_authorized(), "Draft identity is not authorized");
        let draft = self.draft.as_ref().expect("authorized draft");
        if self.phase == Phase::Publishing {
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => return Err(anyhow!("File publication cancelled")),
                _ = control.plane().editor_stop_token().cancelled() => return Err(anyhow!("Publication runtime is stopping")),
                _ = tokio::time::sleep_until(deadline) => return Err(anyhow!("File publication expired")),
                result = control.verify_editor_draft_configuration_with_source_guard(draft, || async {
                    control.read_editor_test_runtime_snapshot(&draft.inputs)?;
                    self.verify_publishing_sources().await?;
                    control.read_editor_test_runtime_snapshot(&draft.inputs)?;
                    Ok(())
                }) => result.map_err(|_| anyhow!("File publication sources, resources or network changed"))?,
            }
        } else {
            verify_until(control, draft, cancellation, deadline).await?;
        }
        self.login
            .as_ref()
            .expect("authorized login")
            .verify_identity(
                self.draft
                    .as_ref()
                    .expect("authorized draft")
                    .inputs
                    .source_path(),
                self.identity.as_ref().expect("captured identity"),
            )?;
        if let Some(staged) = &self.staged {
            staged.verify_file()?;
        }
        if let Some(publication) = &self.publication {
            publication.verify()?;
        }
        if let Some(registration) = &self.registration {
            registration.verify()?;
        }
        if let Some(binding) = &self.prepared_identity {
            binding.verify(&control.plane().editor_directories().state_dir)?;
        }
        if self.candidate_runtime.is_some() {
            self.verify_candidate_runtime(&control.plane().editor_directories().state_dir)?;
        }
        if self.production_candidate.is_some() {
            self.verify_production_candidate(control)?;
        }
        if let Some(receipt) = &self.file_receipt {
            ensure!(
                self.publication.as_ref().expect("receipt journal").id()? == receipt.publication_id,
                "Candidate publication changed"
            );
            if self.phase == Phase::Authorized {
                receipt.files.verify_staged(receipt.preview.plan())?;
            }
        }
        if let Some(receipt) = &self.restore_receipt {
            ensure!(
                self.publication.as_ref().expect("restore journal").id()? == receipt.publication_id,
                "Restore publication changed"
            );
            if self.phase == Phase::Authorized {
                receipt.files.verify_staged(receipt.preview.plan())?;
            }
        }
        Ok(())
    }

    async fn verify_publishing_sources(&self) -> Result<()> {
        ensure!(
            self.phase == Phase::Publishing,
            "File publication is not active"
        );
        let publication = self
            .publication
            .as_ref()
            .ok_or_else(|| anyhow!("Publication journal missing"))?;
        ensure!(
            self.publication_token.as_ref() == Some(&publication.file_publication_token()?),
            "File publication token changed"
        );
        if let Some(receipt) = &self.copy_file_receipt {
            let preview = self
                .copy_save_preview
                .as_ref()
                .ok_or_else(|| anyhow!("Copy publication preview missing"))?;
            ensure!(
                receipt.creations.matches_preview(preview),
                "Copy publication receipt changed"
            );
            return receipt.verify_progress().await;
        }
        let candidate = self
            .file_receipt
            .as_ref()
            .ok_or_else(|| anyhow!("Candidate receipt missing"))?;
        let restore = self
            .restore_receipt
            .as_ref()
            .ok_or_else(|| anyhow!("Restore receipt missing"))?;
        ensure!(
            candidate.publication_id == publication.id()?
                && restore.publication_id == candidate.publication_id
                && candidate.preview.id == restore.preview.id,
            "File publication receipts changed"
        );
        for _ in 0..=candidate.preview.plan().documents.len() {
            let before = candidate.files.progress_count(candidate.preview.plan())?;
            let verified = async {
                restore
                    .files
                    .verify_staging_only(candidate.preview.plan())?;
                let complete = candidate.files.verify_progress(candidate.preview.plan())?;
                crate::section::preview::verify_editor_proxy_keystore_publication_dependencies(
                    candidate.preview.plan(),
                )
                .await
                .map_err(|_| anyhow!("File publication dependencies are unavailable or changed"))?;
                if complete {
                    candidate
                        .verify_published(false)
                        .await
                        .map_err(|_| anyhow!("Published candidate is unavailable or invalid"))?;
                }
                restore
                    .files
                    .verify_staging_only(candidate.preview.plan())?;
                ensure!(
                    candidate.files.verify_progress(candidate.preview.plan())? == complete,
                    "File publication changed during verification"
                );
                Ok(())
            }
            .await;
            let after = candidate.files.progress_count(candidate.preview.plan())?;
            ensure!(after >= before, "File publication moved backwards");
            if after == before {
                return verified;
            }
            // Only forward moves to pinned candidates may retry a raced
            // boundary observation; deadline/cancel still govern this future.
            tokio::task::yield_now().await;
        }
        Err(anyhow!("File publication did not settle"))
    }

    pub(super) fn begin_file_publication(
        &mut self,
        preview_id: &str,
        publication_id: &str,
        candidate_id: &str,
        restore_id: &str,
    ) -> Result<String> {
        ensure!(self.is_authorized(), "Draft identity is not authorized");
        let candidate = self
            .file_receipt
            .as_ref()
            .filter(|receipt| {
                receipt.id == candidate_id
                    && receipt.preview.id == preview_id
                    && receipt.publication_id == publication_id
            })
            .ok_or_else(|| anyhow!("Candidate receipt changed"))?;
        let restore = self
            .restore_receipt
            .as_ref()
            .filter(|receipt| {
                receipt.id == restore_id
                    && receipt.preview.id == preview_id
                    && receipt.publication_id == publication_id
            })
            .ok_or_else(|| anyhow!("Restore receipt changed"))?;
        let publication = self
            .publication
            .as_mut()
            .ok_or_else(|| anyhow!("Publication journal missing"))?;
        ensure!(
            publication.id()? == publication_id,
            "File publication changed"
        );
        if let Some(token) = &self.publication_token {
            ensure!(
                publication.file_publication_token()? == *token,
                "File publication token changed"
            );
            return Ok(token.clone());
        }
        candidate.files.verify_staged(candidate.preview.plan())?;
        restore.files.verify_staged(candidate.preview.plan())?;
        let token = publication.begin_file_publication(preview_id)?;
        candidate.files.verify_staged(candidate.preview.plan())?;
        restore.files.verify_staged(candidate.preview.plan())?;
        self.publication_token = Some(token.clone());
        self.phase = Phase::Publishing;
        Ok(token)
    }

    pub(super) fn begin_copy_file_publication(
        &mut self,
        preview_id: &str,
        publication_id: &str,
        receipt_id: &str,
    ) -> Result<String> {
        ensure!(self.is_authorized(), "Draft identity is not authorized");
        let receipt = self
            .copy_file_receipt
            .as_ref()
            .filter(|receipt| receipt.id == receipt_id && receipt.preview_id() == preview_id)
            .ok_or_else(|| anyhow!("Copy publication receipt changed"))?;
        let checkpoint = self
            .copy_creation_checkpoint
            .as_ref()
            .ok_or_else(|| anyhow!("Copy creation checkpoint missing"))?;
        let publication = self
            .publication
            .as_mut()
            .ok_or_else(|| anyhow!("Copy publication journal missing"))?;
        ensure!(
            publication.id()? == publication_id,
            "Copy publication journal changed"
        );
        if let Some(token) = &self.publication_token {
            ensure!(
                publication.file_publication_token()? == *token,
                "Copy publication token changed"
            );
            return Ok(token.clone());
        }
        let plan = receipt.creations.replacement_file_plan();
        checkpoint.verify_receipt(&receipt.creations)?;
        receipt.candidates.verify_staged(&plan)?;
        receipt.restores.verify_staged(&plan)?;
        let token = publication.begin_file_publication(preview_id)?;
        checkpoint.verify_receipt(&receipt.creations)?;
        receipt.candidates.verify_staged(&plan)?;
        receipt.restores.verify_staged(&plan)?;
        self.publication_token = Some(token.clone());
        self.phase = Phase::Publishing;
        Ok(token)
    }

    pub(super) fn publish_registration(
        &mut self,
        state_root: &std::path::Path,
        preview_id: &str,
        publication_id: &str,
        token: &str,
    ) -> Result<String> {
        ensure!(
            self.phase == Phase::Publishing && self.publication_token.as_deref() == Some(token),
            "Registration publication is not authorized"
        );
        let publication = self
            .publication
            .as_ref()
            .ok_or_else(|| anyhow!("Registration journal missing"))?;
        ensure!(
            publication.id()? == publication_id && publication.file_publication_token()? == token,
            "Registration journal binding changed"
        );
        if let Some(receipt) = self.copy_file_receipt.clone() {
            ensure!(
                receipt.preview_id() == preview_id,
                "Registration copy binding changed"
            );
            let plan = receipt.creations.replacement_file_plan();
            receipt.creations.verify_published_sources()?;
            receipt.candidates.published_sources(&plan)?;
            receipt.restores.verify_staging_only(&plan)?;
            self.prepare_registration(state_root, publication_id)?;
            receipt.creations.publish_registration(
                self.publication
                    .as_mut()
                    .expect("owned registration journal"),
                self.registration.as_mut().expect("owned registration"),
                &receipt.candidates,
            )?;
            receipt.restores.verify_staging_only(&plan)?;
            self.prepare_registered_identity_binding(state_root)?;
            return Ok(publication_id.into());
        }
        let candidate = self
            .file_receipt
            .as_ref()
            .filter(|receipt| {
                receipt.preview.id == preview_id && receipt.publication_id == publication_id
            })
            .cloned()
            .ok_or_else(|| anyhow!("Registration candidate binding changed"))?;
        candidate
            .files
            .published_sources(candidate.preview.plan())?;
        self.prepare_registration(state_root, publication_id)?;
        self.publication
            .as_mut()
            .expect("owned registration journal")
            .publish_registration(
                self.registration.as_mut().expect("owned registration"),
                candidate.preview.plan(),
                &candidate.files,
            )?;
        self.prepare_registered_identity_binding(state_root)?;
        Ok(publication_id.into())
    }

    fn prepare_registration(
        &mut self,
        state_root: &std::path::Path,
        publication_id: &str,
    ) -> Result<()> {
        let staged = self
            .staged
            .as_ref()
            .ok_or_else(|| anyhow!("Registration identity missing"))?;
        staged.id()?;
        if let Some(registration) = &mut self.registration
            && !registration.is_ready()
        {
            registration.discard()?;
            self.registration.take();
        }
        if self.registration.is_none() {
            let scope = hex::encode(
                self.identity
                    .as_ref()
                    .ok_or_else(|| anyhow!("Authorized identity missing"))?
                    .scope_digest(),
            );
            self.registration = Some(crate::runtime::outbound::tailscale::publication::registration::Registration::create(
                state_root, &scope, publication_id)?);
            self.registration
                .as_mut()
                .expect("owned registration")
                .populate(staged)?;
        }
        Ok(())
    }

    fn prepare_registered_identity_binding(&mut self, state_root: &std::path::Path) -> Result<()> {
        if let Some(login) = &self.login {
            self.prepared_identity = Some(
                login.prepare_runtime_binding(
                    self.registration.as_ref().expect("owned registration"),
                    self.draft
                        .as_ref()
                        .expect("authorized draft")
                        .inputs
                        .source_path(),
                    state_root,
                )?,
            );
        }
        Ok(())
    }

    fn verify_candidate_runtime(&self, state_root: &std::path::Path) -> Result<()> {
        let candidate = self
            .candidate_runtime
            .as_ref()
            .ok_or_else(|| anyhow!("Candidate runtime missing"))?;
        self.storage.lease()?.verify()?;
        self.verify_candidate_snapshot(state_root, candidate)
    }

    fn verify_candidate_snapshot(
        &self,
        state_root: &std::path::Path,
        candidate: &crate::runtime::snapshot::RuntimeSnapshot,
    ) -> Result<()> {
        let draft = self
            .draft
            .as_ref()
            .ok_or_else(|| anyhow!("Candidate authorization missing"))?;
        self.prepared_identity
            .as_ref()
            .ok_or_else(|| anyhow!("Candidate identity missing"))?
            .verify(state_root)?;
        ensure!(
            self.matches_candidate_profile(candidate.profile.as_ref())?
                && candidate.scripts.source_content_binding() == draft.script_binding
                && candidate.engine.policy_path_content_binding() == draft.policy_path_binding
                && candidate.ruleset_content_binding == draft.ruleset_binding
                && candidate.geoip.editor_source_binding() == Some(draft.geoip_binding)
                && candidate.http_inspect.map_local.editor_content_binding()?
                    == draft.map_local_binding,
            "Candidate runtime namespace or dependencies changed"
        );
        self.verify_candidate_files()?;
        Ok(())
    }

    fn candidate_profile_path(&self) -> Result<&std::path::Path> {
        if let Some(preview) = &self.copy_save_preview {
            return Ok(preview.plan.profile_path());
        }
        let preview = self
            .save_preview
            .as_ref()
            .ok_or_else(|| anyhow!("Candidate preview missing"))?;
        Ok(&preview.plan.profile_path)
    }

    fn matches_candidate_profile(&self, profile: &crate::profile::Profile) -> Result<bool> {
        if let Some(preview) = &self.copy_save_preview {
            return preview.plan.matches_candidate_profile(profile);
        }
        let preview = self
            .save_preview
            .as_ref()
            .ok_or_else(|| anyhow!("Candidate preview missing"))?;
        let namespace = preview
            .namespace
            .as_ref()
            .ok_or_else(|| anyhow!("Candidate namespace missing"))?;
        Ok(serde_json::to_value(profile)? == serde_json::to_value(&namespace.profile)?)
    }

    async fn load_candidate_production_snapshot(
        &self,
        revision: u64,
        stores: &crate::runtime::snapshot::RuntimeStores,
        directories: &crate::runtime::RuntimeDirectories,
        options: crate::runtime::snapshot::SnapshotLoadOptions<'_>,
        identity: &crate::runtime::outbound::tailscale::publication::registration::PreparedIdentityBinding,
    ) -> Result<Arc<crate::runtime::snapshot::RuntimeSnapshot>> {
        if let Some(preview) = &self.copy_save_preview {
            return preview
                .plan
                .load_production_publication_snapshot(
                    revision,
                    stores,
                    directories,
                    options,
                    identity,
                )
                .await;
        }
        let preview = self
            .save_preview
            .as_ref()
            .ok_or_else(|| anyhow!("Candidate preview missing"))?;
        let namespace = preview
            .namespace
            .as_ref()
            .ok_or_else(|| anyhow!("Candidate namespace missing"))?;
        crate::runtime::snapshot::load_publication_runtime_snapshot(
            &preview.plan.profile_path,
            revision,
            stores,
            directories,
            options,
            namespace,
            identity,
        )
        .await
    }

    async fn load_candidate_editor_snapshot(
        &self,
        revision: u64,
        stores: &crate::runtime::snapshot::RuntimeStores,
        directories: &crate::runtime::RuntimeDirectories,
        options: crate::runtime::snapshot::SnapshotLoadOptions<'_>,
        physical: &crate::runtime::dns::EditorPhysicalNetwork,
        identity: &crate::runtime::outbound::tailscale::publication::registration::PreparedIdentityBinding,
    ) -> Result<Arc<crate::runtime::snapshot::RuntimeSnapshot>> {
        if let Some(preview) = &self.copy_save_preview {
            return preview
                .plan
                .load_editor_publication_snapshot(
                    revision,
                    stores,
                    directories,
                    options,
                    physical,
                    identity,
                )
                .await;
        }
        let preview = self
            .save_preview
            .as_ref()
            .ok_or_else(|| anyhow!("Candidate preview missing"))?;
        let namespace = preview
            .namespace
            .as_ref()
            .ok_or_else(|| anyhow!("Candidate namespace missing"))?;
        crate::runtime::snapshot::load_editor_publication_snapshot(
            &preview.plan.profile_path,
            revision,
            stores,
            directories,
            options,
            crate::runtime::snapshot::EditorPreview {
                physical,
                namespace,
            },
            identity,
        )
        .await
    }

    fn verify_candidate_files(&self) -> Result<()> {
        if let Some(preview) = &self.copy_save_preview {
            let receipt = self
                .copy_file_receipt
                .as_ref()
                .filter(|receipt| receipt.preview_id() == preview.id)
                .ok_or_else(|| anyhow!("Candidate copy file receipt missing"))?;
            let plan = preview.plan.replacement_file_plan();
            receipt.creations.verify_published_sources()?;
            receipt.candidates.published_sources(&plan)?;
            receipt.restores.verify_staging_only(&plan)?;
            return Ok(());
        }
        let preview = self
            .save_preview
            .as_ref()
            .ok_or_else(|| anyhow!("Candidate preview missing"))?;
        self.file_receipt
            .as_ref()
            .filter(|receipt| receipt.preview.id == preview.id)
            .ok_or_else(|| anyhow!("Candidate file receipt missing"))?
            .files
            .published_sources(preview.plan())?;
        Ok(())
    }

    pub(super) fn prepare_runtime_commit(
        &mut self,
        state_root: &std::path::Path,
        preview_id: &str,
        publication_id: &str,
        token: &str,
    ) -> Result<String> {
        use sha2::Digest as _;
        ensure!(
            self.phase == Phase::Publishing && self.publication_token.as_deref() == Some(token),
            "Runtime commit preparation is not authorized"
        );
        self.verify_candidate_runtime(state_root)?;
        ensure!(
            self.copy_save_preview
                .as_ref()
                .map(|preview| preview.id.as_str())
                .or_else(|| self
                    .save_preview
                    .as_ref()
                    .map(|preview| preview.id.as_str()))
                == Some(preview_id),
            "Runtime commit preview changed"
        );
        let revision = self
            .draft
            .as_ref()
            .ok_or_else(|| anyhow!("Runtime commit authorization missing"))?
            .inputs
            .runtime_revision();
        let digest = hex::encode(sha2::Sha256::digest(serde_json::to_vec(
            self.candidate_runtime
                .as_ref()
                .expect("verified candidate")
                .profile
                .as_ref(),
        )?));
        let publication = self
            .publication
            .as_mut()
            .ok_or_else(|| anyhow!("Runtime commit journal missing"))?;
        ensure!(
            publication.id()? == publication_id,
            "Runtime commit journal changed"
        );
        let registration = self
            .registration
            .as_ref()
            .ok_or_else(|| anyhow!("Runtime commit registration missing"))?;
        let intent = if self.copy_save_preview.is_some() {
            let receipt = self
                .copy_file_receipt
                .as_ref()
                .ok_or_else(|| anyhow!("Runtime commit copy files missing"))?;
            receipt.creations.prepare_runtime_commit(
                publication,
                registration,
                &receipt.candidates,
                revision,
                &digest,
            )?
        } else {
            let preview = self.save_preview.as_ref().expect("verified preview");
            publication.prepare_runtime_commit(
                registration,
                preview.plan(),
                &self
                    .file_receipt
                    .as_ref()
                    .ok_or_else(|| anyhow!("Runtime commit files missing"))?
                    .files,
                revision,
                &digest,
            )?
        };
        self.verify_candidate_runtime(state_root)?;
        Ok(intent)
    }

    fn verify_production_candidate(&self, control: DraftControl<'_>) -> Result<()> {
        let candidate = self
            .production_candidate
            .as_ref()
            .ok_or_else(|| anyhow!("Production candidate missing"))?;
        self.verify_candidate_snapshot(
            &control.plane().editor_directories().state_dir,
            &candidate.graph,
        )?;
        candidate.previous_selection.verify()?;
        let current = control.read_editor_test_runtime_snapshot(
            &self.draft.as_ref().expect("verified draft").inputs,
        )?;
        candidate.save_plan.verify(
            &current,
            &candidate.graph,
            control.plane().editor_reload_config(),
        )?;
        let profile_path = self.candidate_profile_path()?;
        let revision = self
            .draft
            .as_ref()
            .expect("verified draft")
            .inputs
            .runtime_revision()
            .checked_add(1)
            .ok_or_else(|| anyhow!("Runtime revision exhausted"))?;
        ensure!(
            candidate.graph.revision == revision
                && candidate.graph.profile_path == profile_path
                && candidate.stores.profile == std::fs::canonicalize(profile_path)?
                && candidate
                    .graph
                    .engine
                    .uses_runtime_directories(control.plane().editor_directories())
                && candidate.graph.engine.editor_storage_lease().is_none()
                && !candidate.graph.scripts.enabled()
                && Arc::ptr_eq(
                    &candidate.original_stores,
                    &control.plane().current_stores()
                )
                && self
                    .publication
                    .as_ref()
                    .expect("verified journal")
                    .runtime_commit_intent()?
                    == candidate.intent,
            "Production candidate runtime or storage changed"
        );
        Ok(())
    }

    pub(super) fn exchange_registration_selection(
        &mut self,
        control: DraftControl<'_>,
        preview_id: &str,
        publication_id: &str,
        token: &str,
        intent: &str,
        timed_check: &dyn Fn() -> Result<()>,
    ) -> Result<String> {
        ensure!(
            self.phase == Phase::Publishing && self.publication_token.as_deref() == Some(token),
            "Selection exchange is not authorized"
        );
        self.verify_candidate_runtime(&control.plane().editor_directories().state_dir)?;
        self.verify_production_candidate(control)?;
        ensure!(
            self.copy_save_preview
                .as_ref()
                .map(|preview| preview.id.as_str())
                .or_else(|| self
                    .save_preview
                    .as_ref()
                    .map(|preview| preview.id.as_str()))
                == Some(preview_id),
            "Selection preview changed"
        );
        let publication = self
            .publication
            .as_mut()
            .ok_or_else(|| anyhow!("Selection journal missing"))?;
        ensure!(
            publication.id()? == publication_id && publication.runtime_commit_intent()? == intent,
            "Selection intent changed"
        );
        let inputs = &self.draft.as_ref().expect("verified draft").inputs;
        let runtime_check = || -> Result<()> {
            timed_check()?;
            control.read_editor_test_runtime_snapshot(inputs)?;
            Ok(())
        };
        let registration = self
            .registration
            .as_mut()
            .ok_or_else(|| anyhow!("Selection registration missing"))?;
        let handoff = &self
            .production_candidate
            .as_ref()
            .expect("verified production candidate")
            .previous_selection;
        let receipt = if let Some(preview) = &self.copy_save_preview {
            let receipt = self
                .copy_file_receipt
                .as_ref()
                .expect("verified copy files");
            let plan = preview.plan.replacement_file_plan();
            let check = || {
                runtime_check()?;
                receipt.creations.verify_published_sources()?;
                receipt.candidates.published_sources(&plan)?;
                receipt.restores.verify_staging_only(&plan)?;
                Ok(())
            };
            let exchanged = publication.exchange_registration_selection(
                registration,
                handoff,
                &plan,
                &receipt.candidates,
                &check,
            )?;
            check()?;
            exchanged
        } else {
            let preview = self.save_preview.as_ref().expect("verified preview");
            let files = &self
                .file_receipt
                .as_ref()
                .expect("verified candidate files")
                .files;
            let check = || {
                runtime_check()?;
                files.published_sources(preview.plan())?;
                Ok(())
            };
            publication.exchange_registration_selection(
                registration,
                handoff,
                preview.plan(),
                files,
                &check,
            )?
        };
        self.verify_candidate_runtime(&control.plane().editor_directories().state_dir)?;
        self.verify_production_candidate(control)?;
        Ok(receipt)
    }

    pub(super) async fn prepare_production_runtime(
        &mut self,
        control: DraftControl<'_>,
        preview_id: &str,
        publication_id: &str,
        token: &str,
        intent: &str,
    ) -> Result<String> {
        ensure!(
            self.phase == Phase::Publishing && self.publication_token.as_deref() == Some(token),
            "Production candidate is not authorized"
        );
        self.verify_candidate_runtime(&control.plane().editor_directories().state_dir)?;
        ensure!(
            self.copy_save_preview
                .as_ref()
                .map(|preview| preview.id.as_str())
                .or_else(|| self
                    .save_preview
                    .as_ref()
                    .map(|preview| preview.id.as_str()))
                == Some(preview_id),
            "Production candidate preview changed"
        );
        let publication = self
            .publication
            .as_ref()
            .ok_or_else(|| anyhow!("Production candidate journal missing"))?;
        ensure!(
            publication.id()? == publication_id && publication.runtime_commit_intent()? == intent,
            "Production candidate intent changed"
        );
        if self.production_candidate.is_none() {
            let previous_selection = self
                .registration
                .as_ref()
                .expect("verified registration")
                .prepare_previous_runtime_handoff()?;
            #[cfg(test)]
            if let Some((started, gate)) = self.candidate_build_gate.take() {
                started.notify_one();
                gate.acquire_owned().await?.forget();
            }
            let profile_path = self.candidate_profile_path()?;
            let draft = self.draft.as_ref().expect("verified draft");
            let current = control.read_editor_test_runtime_snapshot(&draft.inputs)?;
            let original_stores = control.plane().current_stores();
            let stores = if original_stores.is_profile(profile_path).await {
                Arc::clone(&original_stores)
            } else {
                Arc::new(
                    crate::runtime::snapshot::RuntimeStores::open_for_reload(
                        profile_path,
                        &control.plane().editor_directories().state_dir,
                    )
                    .await,
                )
            };
            let gateway = control.plane().editor_gateway_config();
            let metrics = control.plane().editor_runtime_metrics();
            let mut options = crate::runtime::snapshot::SnapshotLoadOptions::for_editor(
                control.plane().editor_directories(),
                control
                    .plane()
                    .editor_reload_config()
                    .active_listener_security(),
                &metrics,
            );
            options.editor_source_directories = None;
            options.bundled_geodata = Some(control.plane().editor_bundled_geodata());
            options.gateway_config = gateway.as_deref();
            options.candidate_listener_security = Some(
                control
                    .plane()
                    .editor_reload_config()
                    .candidate_listener_security(),
            );
            // An inactive save validates the target profile, not the running
            // process's listener overrides. Only reload inherits its port.
            options.mtproto_port = if current.profile_path == profile_path {
                control
                    .plane()
                    .editor_reload_config()
                    .effective()
                    .mtproto_port
            } else {
                None
            };
            options.disable_skip_proxy =
                control.plane().editor_reload_config().disable_skip_proxy();
            options.remote_policy = Some(&current);
            let revision = draft
                .inputs
                .runtime_revision()
                .checked_add(1)
                .ok_or_else(|| anyhow!("Runtime revision exhausted"))?;
            let graph = self
                .load_candidate_production_snapshot(
                    revision,
                    &stores,
                    control.plane().editor_directories(),
                    options,
                    self.prepared_identity.as_ref().expect("verified identity"),
                )
                .await
                .map_err(|error| EditorTailscaleSaveRejection::from_production_build(&error))?;
            let save_plan =
                ProductionSavePlan::new(&current, &graph, control.plane().editor_reload_config())?;
            self.production_candidate = Some(ProductionCandidate {
                graph: super::EditorDraftBuildGraph(Some(graph)),
                save_plan,
                stores,
                original_stores,
                intent: intent.into(),
                previous_selection,
            });
        }
        self.verify_production_candidate(control)?;
        Ok(intent.into())
    }

    pub(super) async fn prepare_candidate_runtime(
        &mut self,
        control: DraftControl<'_>,
        preview_id: &str,
        publication_id: &str,
        token: &str,
    ) -> Result<String> {
        ensure!(
            self.phase == Phase::Publishing && self.publication_token.as_deref() == Some(token),
            "Candidate runtime is not authorized"
        );
        ensure!(
            self.copy_save_preview
                .as_ref()
                .map(|preview| preview.id.as_str())
                .or_else(|| self
                    .save_preview
                    .as_ref()
                    .map(|preview| preview.id.as_str()))
                == Some(preview_id),
            "Candidate preview changed"
        );
        ensure!(
            self.publication
                .as_ref()
                .ok_or_else(|| anyhow!("Candidate journal missing"))?
                .id()?
                == publication_id,
            "Candidate journal changed"
        );
        let binding = self
            .prepared_identity
            .as_ref()
            .ok_or_else(|| anyhow!("Candidate identity is not published"))?;
        binding.verify(&control.plane().editor_directories().state_dir)?;
        self.verify_candidate_files()?;
        if self.candidate_runtime.is_none() {
            #[cfg(test)]
            if let Some((started, gate)) = self.candidate_build_gate.take() {
                started.notify_one();
                gate.acquire_owned().await?.forget();
            }
            let profile_path = self.candidate_profile_path()?;
            let draft = self
                .draft
                .as_ref()
                .ok_or_else(|| anyhow!("Candidate authorization missing"))?;
            let storage = self.storage.lease()?;
            storage.verify()?;
            let stores = crate::runtime::snapshot::RuntimeStores::open_for_editor(
                profile_path,
                &storage.directories().state_dir,
            )
            .await;
            let security =
                crate::runtime::listen::ListenerSecurityConfig::new(Default::default(), false);
            let metrics = crate::runtime::stats::RuntimeMetrics::new();
            let snapshot = self
                .load_candidate_editor_snapshot(
                    draft.inputs.runtime_revision(),
                    &stores,
                    storage.directories(),
                    crate::runtime::snapshot::SnapshotLoadOptions {
                        bundled_geodata: Some(control.plane().editor_bundled_geodata()),
                        ..crate::runtime::snapshot::SnapshotLoadOptions::for_editor(
                            control.plane().editor_directories(),
                            &security,
                            &metrics,
                        )
                    },
                    &draft.physical,
                    binding,
                )
                .await
                .map_err(|_| {
                    anyhow!("Candidate runtime dependencies are unavailable or invalid")
                })?;
            let candidate = super::EditorDraftBuildGraph(Some(snapshot));
            candidate.engine.bind_editor_storage(storage)?;
            candidate.dns.configure_source_editor_connectors()?;
            candidate.dns.close_proxy_editor_admission()?;
            self.candidate_runtime = Some(candidate);
        }
        self.verify_candidate_runtime(&control.plane().editor_directories().state_dir)?;
        Ok(publication_id.into())
    }

    pub(super) fn seal_restore_files(
        &mut self,
        preview_id: &str,
        publication_id: &str,
        files: &[super::EditorTailscaleCandidateFile],
    ) -> Result<EditorTailscaleRestoreReceipt> {
        ensure!(
            self.phase == Phase::Authorized,
            "File publication has already begun"
        );
        let preview = self
            .save_preview
            .as_ref()
            .filter(|preview| preview.id == preview_id)
            .ok_or_else(|| anyhow!("Identity save preview changed"))?;
        ensure!(
            self.publication
                .as_ref()
                .ok_or_else(|| anyhow!("Identity publication is not prepared"))?
                .id()?
                == publication_id,
            "Restore publication changed"
        );
        if let Some(receipt) = &self.restore_receipt {
            ensure!(
                receipt.files.matches_inputs(files),
                "Restore files are already sealed"
            );
            receipt.files.verify_staged(preview.plan())?;
            return Ok(receipt.clone());
        }
        let receipt = EditorTailscaleRestoreReceipt {
            id: format!("{:032x}", rand::random::<u128>()),
            publication_id: publication_id.into(),
            preview: preview.clone(),
            files: Arc::new(
                crate::tailscale::publication::files::SealedFiles::seal_restore(
                    preview.plan(),
                    files,
                )
                .map_err(|_| anyhow!("Restore files are unavailable, unsafe or changed"))?,
            ),
        };
        self.restore_receipt = Some(receipt.clone());
        Ok(receipt)
    }

    pub(super) fn checkpoint_files(
        &mut self,
        preview_id: &str,
        publication_id: &str,
        candidate_id: &str,
        restore_id: &str,
    ) -> Result<String> {
        ensure!(
            self.phase == Phase::Authorized,
            "File publication has already begun"
        );
        let preview = self
            .save_preview
            .as_ref()
            .filter(|preview| preview.id == preview_id)
            .ok_or_else(|| anyhow!("Identity save preview changed"))?;
        let candidate = self
            .file_receipt
            .as_ref()
            .filter(|receipt| {
                receipt.id == candidate_id
                    && receipt.publication_id == publication_id
                    && receipt.preview.id == preview_id
            })
            .ok_or_else(|| anyhow!("Candidate receipt changed"))?;
        let restore = self
            .restore_receipt
            .as_ref()
            .filter(|receipt| {
                receipt.id == restore_id
                    && receipt.publication_id == publication_id
                    && receipt.preview.id == preview_id
            })
            .ok_or_else(|| anyhow!("Restore receipt changed"))?;
        let publication = self
            .publication
            .as_mut()
            .ok_or_else(|| anyhow!("Identity publication is not prepared"))?;
        ensure!(
            publication.id()? == publication_id,
            "File publication changed"
        );
        publication
            .checkpoint_files(preview_id, preview.plan(), &candidate.files, &restore.files)
            .map(str::to_owned)
    }

    pub(super) fn seal_candidate_files(
        &mut self,
        preview_id: &str,
        publication_id: &str,
        files: &[super::EditorTailscaleCandidateFile],
    ) -> Result<EditorTailscaleFileReceipt> {
        ensure!(
            self.phase == Phase::Authorized,
            "File publication has already begun"
        );
        let preview = self
            .save_preview
            .as_ref()
            .filter(|preview| preview.id == preview_id)
            .ok_or_else(|| anyhow!("Identity save preview changed"))?;
        ensure!(
            self.publication
                .as_ref()
                .ok_or_else(|| anyhow!("Identity publication is not prepared"))?
                .id()?
                == publication_id,
            "Candidate publication changed"
        );
        if let Some(receipt) = &self.file_receipt {
            ensure!(
                receipt.files.matches_inputs(files),
                "Candidate files are already sealed"
            );
            receipt.files.verify_staged(preview.plan())?;
            return Ok(receipt.clone());
        }
        let receipt = EditorTailscaleFileReceipt {
            id: format!("{:032x}", rand::random::<u128>()),
            publication_id: publication_id.into(),
            preview: preview.clone(),
            files: Arc::new(
                crate::tailscale::publication::files::SealedFiles::seal(preview.plan(), files)
                    .map_err(|_| anyhow!("Candidate files are unavailable, unsafe or changed"))?,
            ),
        };
        self.file_receipt = Some(receipt.clone());
        Ok(receipt)
    }

    pub(super) fn prepare_publication(
        &mut self,
        state_root: &std::path::Path,
        preview_id: &str,
    ) -> Result<String> {
        ensure!(
            self.phase == Phase::Authorized,
            "File publication has already begun"
        );
        if let Some(preview) = self
            .copy_save_preview
            .as_ref()
            .filter(|preview| preview.id == preview_id)
        {
            let checkpoint = self
                .copy_creation_checkpoint
                .as_ref()
                .ok_or_else(|| anyhow!("Copy creation checkpoint is not prepared"))?;
            ensure!(
                checkpoint.preview_id() == preview_id,
                "Copy creation checkpoint changed"
            );
            checkpoint.verify_own_receipt()?;
            if let Some(publication) = self.publication.as_mut() {
                if let Ok(id) = publication.id() {
                    return Ok(id.to_owned());
                }
                publication.discard()?;
                self.publication.take();
            }
            let publication = checkpoint.create_publication(
                state_root,
                self.staged
                    .as_ref()
                    .ok_or_else(|| anyhow!("Identity is not staged"))?,
                self.identity
                    .as_ref()
                    .ok_or_else(|| anyhow!("Identity is not authorized"))?
                    .scope_digest(),
                preview_id,
                preview.plan(),
            )?;
            self.publication = Some(publication);
            let publication = self.publication.as_mut().expect("owned copy journal");
            publication.populate()?;
            return Ok(publication.id()?.to_owned());
        }
        let preview = self
            .save_preview
            .as_ref()
            .filter(|preview| preview.id == preview_id)
            .ok_or_else(|| anyhow!("Identity save preview changed"))?;
        if let Some(publication) = self.publication.as_mut() {
            if let Ok(id) = publication.id() {
                return Ok(id.to_owned());
            }
            publication.discard()?;
            self.publication.take();
        }
        let publication = crate::tailscale::publication::PreparedPublication::create(
            state_root,
            self.staged
                .as_ref()
                .ok_or_else(|| anyhow!("Identity is not staged"))?,
            self.identity
                .as_ref()
                .expect("authorized identity")
                .scope_digest(),
            preview_id,
            &preview.plan,
        )?;
        // Own the file before its first write: a failed or interrupted write
        // remains attached to this session and its acknowledged cleanup path.
        self.publication = Some(publication);
        let publication = self.publication.as_mut().expect("owned publication");
        publication.populate()?;
        Ok(publication.id()?.to_owned())
    }

    pub(super) fn stage_identity(&mut self, state_root: &std::path::Path) -> Result<String> {
        ensure!(
            self.phase == Phase::Authorized,
            "File publication has already begun"
        );
        if self
            .staged
            .as_ref()
            .is_some_and(|staged| !staged.is_ready())
        {
            self.staged
                .as_mut()
                .expect("owned staging file")
                .discard()?;
            self.staged.take();
        }
        if self.staged.is_none() {
            self.staged = Some(
                crate::runtime::outbound::tailscale::staging::StagedIdentity::create(state_root)?,
            );
            self.staged
                .as_mut()
                .expect("owned staging file")
                .populate(self.identity.as_ref().expect("authorized identity"))?;
        }
        Ok(self
            .staged
            .as_ref()
            .expect("owned staging file")
            .id()?
            .to_string())
    }

    pub(super) async fn bind_copy_creation_checkpoint(
        &mut self,
        checkpoint: EditorTailscaleCopyCreationCheckpoint,
    ) -> Result<()> {
        ensure!(
            self.phase == Phase::Authorized,
            "File publication has already begun"
        );
        let preview = self
            .copy_save_preview
            .as_ref()
            .ok_or_else(|| anyhow!("Copy save preview is unavailable"))?;
        ensure!(
            checkpoint.matches_preview(preview),
            "Copy creation checkpoint belongs to another preview"
        );
        checkpoint.verify_staged().await?;
        if let Some(current) = &self.copy_creation_checkpoint {
            ensure!(
                current.has_same_guards(&checkpoint),
                "Copy creation checkpoint is already bound"
            );
        } else {
            ensure!(
                self.publication.is_none(),
                "Identity publication is already prepared"
            );
            self.copy_creation_checkpoint = Some(checkpoint);
        }
        Ok(())
    }

    pub(super) async fn prepare_copy_files(
        &mut self,
        state_root: &std::path::Path,
        preview_id: &str,
        files: (
            &[super::EditorTailscaleCandidateFile],
            &[super::EditorTailscaleCandidateFile],
            &[super::EditorTailscaleCandidateFile],
        ),
    ) -> Result<(String, String)> {
        ensure!(
            self.phase == Phase::Authorized,
            "File publication has already begun"
        );
        ensure!(
            self.publication.is_none() && self.copy_file_receipt.is_none(),
            "Copy files are already prepared"
        );
        let preview = self
            .copy_save_preview
            .as_ref()
            .filter(|preview| preview.id == preview_id)
            .ok_or_else(|| anyhow!("Copy save preview changed"))?
            .clone();
        let receipt = preview.seal_files(files.0, files.1, files.2).await?;
        let checkpoint = receipt.creations.prepare_checkpoint().await?;
        self.bind_copy_creation_checkpoint(checkpoint).await?;
        // Keep all pinned files in the original session before writing a journal.
        self.copy_file_receipt = Some(receipt.clone());
        let publication = self.prepare_publication(state_root, preview_id)?;
        self.checkpoint_copy_files(&publication, receipt.clone())?;
        Ok((publication, receipt.id))
    }

    pub(super) fn checkpoint_copy_files(
        &mut self,
        publication_id: &str,
        receipt: EditorTailscaleCopyFileReceipt,
    ) -> Result<String> {
        ensure!(
            self.phase == Phase::Authorized,
            "File publication has already begun"
        );
        let preview = self
            .copy_save_preview
            .as_ref()
            .ok_or_else(|| anyhow!("Copy save preview is unavailable"))?;
        ensure!(
            receipt.creations.matches_preview(preview),
            "Copy files belong to another preview"
        );
        let checkpoint = self
            .copy_creation_checkpoint
            .as_ref()
            .ok_or_else(|| anyhow!("Copy creation checkpoint is not prepared"))?;
        checkpoint.verify_receipt(&receipt.creations)?;
        let plan = preview.plan.replacement_file_plan();
        receipt.candidates.verify_staged(&plan)?;
        receipt.restores.verify_staged(&plan)?;
        let publication = self
            .publication
            .as_mut()
            .ok_or_else(|| anyhow!("Identity publication is not prepared"))?;
        ensure!(
            publication.id()? == publication_id,
            "Identity publication changed"
        );
        if let Some(current) = &self.copy_file_receipt {
            ensure!(
                current.id == receipt.id
                    && Arc::ptr_eq(&current.candidates, &receipt.candidates)
                    && Arc::ptr_eq(&current.restores, &receipt.restores),
                "Copy file receipt is already bound"
            );
        } else {
            self.copy_file_receipt = Some(receipt);
        }
        let receipt = self.copy_file_receipt.as_ref().expect("owned copy files");
        let id = checkpoint
            .checkpoint_copy_files(
                publication,
                &preview.id,
                &preview.plan,
                &receipt.candidates,
                &receipt.restores,
            )?
            .to_owned();
        checkpoint.verify_receipt(&receipt.creations)?;
        Ok(id)
    }

    pub(super) async fn prepare_copy_save_preview(
        &mut self,
        node: crate::named_tunnel::sources::BoundNamedTunnelProxyDraft,
        keystore: Option<&crate::section::preview::EditorKeystoreDraft>,
        acknowledge_shared_references: bool,
    ) -> Result<EditorTailscaleCopySavePreview> {
        ensure!(
            self.phase == Phase::Authorized,
            "File publication has already begun"
        );
        ensure!(
            self.publication.is_none(),
            "Identity publication is already prepared"
        );
        self.staged
            .as_ref()
            .ok_or_else(|| anyhow!("Identity is not staged"))?
            .id()?;
        let draft = self.draft.as_ref().expect("authorized draft");
        let graph = draft
            .copy_graph
            .as_ref()
            .ok_or_else(|| anyhow!("Authorized copy graph is unavailable"))?;
        let candidate = if let Some(keystore) = keystore {
            Arc::clone(graph)
                .prepare_node_keystore_save(node, keystore, acknowledge_shared_references)
                .await?
        } else {
            Arc::clone(graph).prepare_node_save(node).await?
        };
        let section_name =
            candidate.tailscale_section_name("Identity save requires a Tailscale copy")?;
        self.login
            .as_ref()
            .expect("authorized login")
            .verify_save_identity(
                draft.inputs.source_path(),
                candidate.candidate_profile(),
                section_name,
                self.identity.as_ref().expect("authorized identity"),
            )
            .map_err(|_| anyhow!("Identity save does not match the authorized scope"))?;
        let preview = EditorTailscaleCopySavePreview {
            id: format!("{:032x}", rand::random::<u128>()),
            plan: Arc::new(candidate),
        };
        self.save_preview.take();
        self.copy_save_preview = Some(preview.clone());
        self.copy_creation_checkpoint.take();
        self.copy_file_receipt.take();
        Ok(preview)
    }

    pub(super) async fn prepare_save_preview(
        &mut self,
        node: crate::section::preview::EditorProxySaveDraft,
        keystore: Option<&crate::section::preview::EditorKeystoreDraft>,
        acknowledge_shared_references: bool,
    ) -> Result<EditorTailscaleSavePreview> {
        ensure!(
            self.phase == Phase::Authorized,
            "File publication has already begun"
        );
        ensure!(
            self.publication.is_none(),
            "Identity publication is already prepared"
        );
        self.staged
            .as_ref()
            .ok_or_else(|| anyhow!("Identity is not staged"))?
            .id()?;
        let draft = self.draft.as_ref().expect("authorized draft");
        let (plan, candidate) = draft
            .inputs
            .plan_tailscale_identity_save(node, keystore, acknowledge_shared_references)
            .await
            .map_err(|_| anyhow!("Identity save draft is unavailable, read-only or invalid"))?;
        let section = plan
            .sections
            .first()
            .filter(|section| plan.sections.len() == 1 && section.name == "Tailscale")
            .and_then(|section| section.arg.as_deref())
            .ok_or_else(|| anyhow!("Identity save tunnel is unavailable"))?;
        self.login
            .as_ref()
            .expect("authorized login")
            .verify_save_identity(
                draft.inputs.source_path(),
                &candidate.profile,
                section,
                self.identity.as_ref().expect("authorized identity"),
            )
            .map_err(|_| anyhow!("Identity save does not match the authorized scope"))?;
        let preview = EditorTailscaleSavePreview {
            id: format!("{:032x}", rand::random::<u128>()),
            plan: Arc::new(plan),
            namespace: Some(Arc::new(candidate)),
        };
        self.save_preview = Some(preview.clone());
        self.copy_save_preview.take();
        self.copy_creation_checkpoint.take();
        self.copy_file_receipt.take();
        Ok(preview)
    }

    pub(super) async fn verify_save_preview(&self, preview_id: &str) -> Result<()> {
        if let Some(preview) = self
            .copy_save_preview
            .as_ref()
            .filter(|preview| preview.id == preview_id)
        {
            if self.phase == Phase::Publishing {
                return self.verify_publishing_sources().await;
            }
            ensure!(
                self.phase == Phase::Authorized,
                "Copy publication is not active"
            );
            preview.verify_sources().await?;
            if let Some(checkpoint) = &self.copy_creation_checkpoint {
                checkpoint.verify_staged().await?;
            }
            if let Some(receipt) = &self.copy_file_receipt {
                receipt.verify_staged().await?;
            }
            return Ok(());
        }
        if self.phase == Phase::Publishing {
            ensure!(
                self.save_preview
                    .as_ref()
                    .is_some_and(|preview| preview.id == preview_id),
                "Identity save preview changed"
            );
            return self.verify_publishing_sources().await;
        }
        self.save_preview
            .as_ref()
            .filter(|preview| preview.id == preview_id)
            .ok_or_else(|| anyhow!("Identity save preview changed"))?
            .verify_sources(
                crate::profile_source_edit::ProfileSourceEditPhase::Original,
                false,
            )
            .await
    }

    pub fn unprepared(storage: ProxyEditorStorage) -> Self {
        Self {
            draft: None,
            storage,
            login: None,
            identity: None,
            staged: None,
            save_preview: None,
            copy_save_preview: None,
            copy_creation_checkpoint: None,
            copy_file_receipt: None,
            publication: None,
            file_receipt: None,
            restore_receipt: None,
            publication_token: None,
            registration: None,
            prepared_identity: None,
            candidate_runtime: None,
            production_candidate: None,
            saved_intent: None,
            #[cfg(test)]
            candidate_build_gate: None,
            #[cfg(test)]
            activation_gate: None,
            #[cfg(test)]
            activation_receipt_gate: None,
            #[cfg(test)]
            activation_complete_gate: None,
            phase: Phase::Unprepared,
        }
    }

    pub(super) fn is_cleaned(&self) -> bool {
        self.phase == Phase::Cleaned
    }

    pub(super) fn close_admission(&self) {
        if let Some(draft) = &self.draft {
            let _ = draft.snapshot.dns.close_proxy_editor_admission();
        }
    }

    pub(super) async fn prepare_from_source_until(
        &mut self,
        control: DraftControl<'_>,
        request: EditorTailscaleAuthorizationRequest,
        cancellation: &CancellationToken,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        ensure!(
            self.phase == Phase::Unprepared,
            "Draft authorization session already prepared"
        );
        self.phase = Phase::Building;
        let operation = async {
            let inputs = control
                .read_editor_test_inputs(
                    &request.path,
                    request.expected_binding.as_deref(),
                    request.expected_revision,
                )
                .await?;
            let draft = control
                .build_editor_draft_configuration_with_dependency_drafts(
                    inputs,
                    &request.definition,
                    self.storage.lease()?,
                    super::EditorDraftDependencies {
                        named_tunnel: request.named_tunnel_draft,
                        keystore: request.keystore_draft,
                    },
                )
                .await?;
            // Hold the completed graph before any asynchronous admission check
            // can fail or be cancelled. This owner always remains discardable.
            self.draft = Some(draft);
            let draft = self.draft.as_ref().expect("owned prepared draft");
            draft
                .inputs
                .validate_tailscale_authorization_source(
                    &request.source_path,
                    &request.definition,
                    &draft.snapshot.profile,
                    draft.copy_graph.as_deref(),
                )
                .await?;
            self.login = Some(
                draft
                    .snapshot
                    .engine
                    .prepare_editor_tailscale_authorization(
                        &draft.target,
                        Arc::clone(&draft.snapshot.dns),
                    )?,
            );
            #[cfg(test)]
            if let Some((daemon, cli)) = &request.mock_binaries {
                self.login
                    .as_mut()
                    .expect("prepared login")
                    .set_test_binaries(daemon, cli);
            }
            control.verify_editor_draft_configuration(draft).await
        };
        let result = tokio::select! {
            biased;
            _ = cancellation.cancelled() => Err(anyhow!("Draft authorization cancelled")),
            _ = control.plane().editor_stop_token().cancelled() => Err(anyhow!("Configuration runtime is stopping")),
            _ = tokio::time::sleep_until(deadline) => Err(anyhow!("Draft authorization timed out")),
            result = operation => result.map_err(|_| anyhow!("Draft authorization source is unavailable, read-only or invalid")),
        };
        if result.is_ok() {
            self.phase = Phase::Ready;
        }
        result
    }

    /// Opening a session does not start a daemon. This explicit operation has
    /// one absolute deadline; observing progress cannot extend it.
    pub async fn authorize(
        &mut self,
        control: &(impl AsRef<ControlPlane> + Sync),
        cancellation: &CancellationToken,
        observe: impl FnMut(EditorTailscaleAuthorizationProgress) -> Result<()>,
    ) -> Result<()> {
        self.authorize_until(
            control,
            cancellation,
            tokio::time::Instant::now() + AUTHORIZATION_TIMEOUT,
            observe,
        )
        .await
    }

    pub(super) async fn authorize_until(
        &mut self,
        control: &(impl AsRef<ControlPlane> + Sync),
        cancellation: &CancellationToken,
        deadline: tokio::time::Instant,
        mut observe: impl FnMut(EditorTailscaleAuthorizationProgress) -> Result<()>,
    ) -> Result<()> {
        let control = DraftControl::new(control.as_ref());
        ensure!(
            self.phase == Phase::Ready,
            "Draft authorization session already used"
        );
        self.phase = Phase::Running;
        let draft = self.draft.as_ref().expect("owned authorization draft");
        let operation = async {
            control.verify_editor_draft_configuration(draft).await?;
            draft
                .snapshot
                .dns
                .scope_proxy_editor_connectors(
                    self.login
                        .as_mut()
                        .expect("prepared login")
                        .authorize(deadline, &mut observe),
                )
                .await?
        };
        let outcome = {
            tokio::pin!(operation);
            loop {
                tokio::select! {
                    biased;
                    _ = cancellation.cancelled() => break Err(anyhow!("Draft authorization cancelled")),
                    _ = control.plane().editor_stop_token().cancelled() => break Err(anyhow!("Configuration runtime is stopping")),
                    _ = tokio::time::sleep_until(deadline) => break Err(anyhow!("Draft authorization timed out")),
                    result = &mut operation => break result.map_err(|_| anyhow!("Draft authorization failed")),
                    _ = tokio::time::sleep(Duration::from_millis(250)) => {
                        if let Err(error) = verify_until(control, draft, cancellation, deadline).await {
                            break Err(error);
                        }
                    }
                }
            }
        };
        // Drop the complete root before closing children or touching storage.
        let _ = observe(EditorTailscaleAuthorizationProgress {
            stage: super::EditorTailscaleAuthorizationStage::Retiring,
            auth_url: None,
        });
        self.retire_workers(RETIREMENT_TIMEOUT).await?;
        let outcome = outcome.and_then(|()| {
            ensure!(
                !cancellation.is_cancelled() && !control.plane().editor_stop_token().is_cancelled(),
                "Draft authorization cancelled"
            );
            ensure!(
                tokio::time::Instant::now() < deadline,
                "Draft authorization timed out"
            );
            Ok(())
        });
        let outcome = match outcome {
            Ok(()) => {
                async {
                    verify_until(
                        control,
                        self.draft.as_ref().expect("drained draft"),
                        cancellation,
                        deadline,
                    )
                    .await?;
                    let draft = self.draft.as_ref().expect("drained draft");
                    let identity = self
                        .login
                        .as_ref()
                        .expect("retired login")
                        .capture_identity(draft.inputs.source_path(), self.storage.lease()?)?;
                    verify_until(control, draft, cancellation, deadline).await?;
                    self.login
                        .as_ref()
                        .expect("retired login")
                        .verify_identity(draft.inputs.source_path(), &identity)?;
                    ensure!(
                        !cancellation.is_cancelled()
                            && !control.plane().editor_stop_token().is_cancelled()
                            && tokio::time::Instant::now() < deadline,
                        "Draft authorization expired or cancelled"
                    );
                    Ok(identity)
                }
                .await
            }
            Err(error) => Err(error),
        };
        match outcome {
            Ok(identity) => {
                self.identity = Some(identity);
                self.phase = Phase::Authorized;
                Ok(())
            }
            Err(error) => {
                self.discard().await?;
                Err(error)
            }
        }
    }

    async fn retire_workers(&mut self, timeout: Duration) -> Result<()> {
        ensure!(
            !timeout.is_zero() && timeout <= Duration::from_secs(30),
            "Draft retirement timeout must be in (0, 30s]"
        );
        if matches!(
            self.phase,
            Phase::Drained | Phase::Authorized | Phase::Cleaned
        ) {
            return Ok(());
        }
        self.phase = Phase::Retiring;
        let deadline = tokio::time::Instant::now() + timeout;
        if let Some(login) = self.login.as_mut() {
            login.retire(timeout).await?;
        }
        if let Some(draft) = &self.draft {
            draft.snapshot.dns.close_proxy_editor_admission()?;
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            ensure!(
                !remaining.is_zero(),
                "Draft retirement was not acknowledged"
            );
            draft
                .snapshot
                .dns
                .retire_proxy_editor_context(remaining)
                .await?;
        }
        if let Some(candidate) = &self.candidate_runtime {
            candidate.dns.close_proxy_editor_admission()?;
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            ensure!(
                !remaining.is_zero(),
                "Candidate retirement was not acknowledged"
            );
            candidate.dns.retire_proxy_editor_context(remaining).await?;
        }
        self.phase = Phase::Drained;
        Ok(())
    }

    /// Cancellation and interrupted operations use the same acknowledged
    /// retirement path. Failure retains the owner for a later cleanup retry.
    pub async fn discard(&mut self) -> Result<()> {
        if self.is_saved() {
            return self.finish_saved_cleanup().await;
        }
        ensure!(
            self.phase != Phase::CommitDecided,
            "Save decision requires recovery, not rollback"
        );
        self.retire_workers(RETIREMENT_TIMEOUT).await?;
        self.phase = Phase::Drained;
        if let Some(publication) = self.publication.as_mut() {
            let original = if let Some(preview) = &self.copy_save_preview {
                preview.verify_sources().await
            } else {
                self.save_preview
                    .as_ref()
                    .expect("owned publication preview")
                    .verify_sources(
                        crate::profile_source_edit::ProfileSourceEditPhase::Original,
                        false,
                    )
                    .await
            };
            if original.is_err() {
                if let Some(receipt) = &self.copy_file_receipt {
                    receipt.verify_restored(false).await?;
                } else {
                    let restore = self.restore_receipt.as_ref().ok_or_else(|| {
                        anyhow!("Original sources changed without an owned restore")
                    })?;
                    ensure!(
                        restore.publication_id == publication.id()?,
                        "Restore publication changed"
                    );
                    restore.verify_restored(false).await?;
                }
            }
            if let Some(registration) = &mut self.registration {
                registration.rollback()?;
                registration.discard()?;
            }
            self.registration.take();
            self.prepared_identity.take();
            publication.discard()?;
        }
        self.publication.take();
        self.file_receipt.take();
        self.restore_receipt.take();
        self.publication_token.take();
        self.candidate_runtime.take();
        self.production_candidate.take();
        if let Some(staged) = self.staged.as_mut() {
            staged.discard()?;
        }
        self.save_preview.take();
        self.copy_save_preview.take();
        self.copy_creation_checkpoint.take();
        self.copy_file_receipt.take();
        self.staged.take();
        self.draft.take();
        self.identity.take();
        self.storage.cleanup()?;
        self.phase = Phase::Cleaned;
        Ok(())
    }

    async fn finish_saved_cleanup(&mut self) -> Result<()> {
        if self.is_cleaned() {
            return Ok(());
        }
        self.retire_workers(RETIREMENT_TIMEOUT).await?;
        self.candidate_runtime.take();
        self.production_candidate.take();
        self.prepared_identity.take();
        // Registration is now durable. Dropping its locks is not rollback.
        self.registration.take();
        if let Some(publication) = &mut self.publication {
            publication.finish_saved()?;
        }
        self.publication.take();
        self.file_receipt.take();
        self.restore_receipt.take();
        self.publication_token.take();
        if let Some(staged) = &mut self.staged {
            staged.discard()?;
        }
        self.staged.take();
        self.save_preview.take();
        self.copy_save_preview.take();
        self.copy_creation_checkpoint.take();
        self.copy_file_receipt.take();
        self.draft.take();
        self.identity.take();
        self.storage.cleanup()?;
        self.phase = Phase::Cleaned;
        Ok(())
    }

    #[cfg(all(test, unix))]
    pub(super) fn retained_storage_lease(
        &self,
    ) -> crate::runtime::editor_storage::ProxyEditorStorageLease {
        self.storage.lease().expect("owned test storage")
    }

    #[cfg(all(test, unix))]
    pub(super) fn pause_candidate_build(
        &mut self,
        started: Arc<tokio::sync::Notify>,
        gate: Arc<tokio::sync::Semaphore>,
    ) {
        self.candidate_build_gate = Some((started, gate));
    }

    #[cfg(all(test, unix))]
    pub(super) fn pause_current_activation(
        &mut self,
        started: Arc<tokio::sync::Notify>,
        gate: Arc<tokio::sync::Semaphore>,
    ) {
        self.activation_gate = Some((started, gate));
    }

    #[cfg(all(test, unix))]
    pub(super) fn pause_current_receipt(
        &mut self,
        started: Arc<tokio::sync::Notify>,
        gate: Arc<tokio::sync::Semaphore>,
    ) {
        self.activation_receipt_gate = Some((started, gate));
    }

    #[cfg(all(test, unix))]
    pub(super) fn pause_current_completion(
        &mut self,
        started: Arc<tokio::sync::Notify>,
        gate: Arc<tokio::sync::Semaphore>,
    ) {
        self.activation_complete_gate = Some((started, gate));
    }

    #[cfg(all(test, unix))]
    pub(super) fn production_runtime_snapshot(
        &self,
    ) -> Option<&Arc<crate::runtime::snapshot::RuntimeSnapshot>> {
        self.production_candidate
            .as_ref()
            .and_then(|candidate| candidate.graph.0.as_ref())
    }

    #[cfg(all(test, unix))]
    pub(super) fn production_save_plan(&self) -> Option<&ProductionSavePlan> {
        self.production_candidate
            .as_ref()
            .map(|candidate| &candidate.save_plan)
    }

    #[cfg(all(test, unix))]
    pub(super) fn candidate_runtime_snapshot(
        &self,
    ) -> Option<&Arc<crate::runtime::snapshot::RuntimeSnapshot>> {
        self.candidate_runtime
            .as_ref()
            .and_then(|candidate| candidate.0.as_ref())
    }

    #[cfg(all(test, unix))]
    pub(super) fn set_test_binaries(&mut self, daemon: &std::path::Path, cli: &std::path::Path) {
        self.login
            .as_mut()
            .expect("prepared login")
            .set_test_binaries(daemon, cli);
    }
}

async fn verify_until(
    control: DraftControl<'_>,
    draft: &EditorDraftConfiguration,
    cancellation: &CancellationToken,
    deadline: tokio::time::Instant,
) -> Result<()> {
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => Err(anyhow!("Draft authorization cancelled")),
        _ = control.plane().editor_stop_token().cancelled() => Err(anyhow!("Configuration runtime is stopping")),
        _ = tokio::time::sleep_until(deadline) => Err(anyhow!("Draft authorization timed out")),
        result = control.verify_editor_draft_configuration(draft) => result.map_err(|_| anyhow!("Draft authorization sources or network changed")),
    }
}

impl Drop for EditorTailscaleAuthorizationSession {
    fn drop(&mut self) {
        if let Some(draft) = &self.draft {
            let _ = draft.snapshot.dns.close_proxy_editor_admission();
            if matches!(
                self.phase,
                Phase::Building | Phase::Running | Phase::Retiring
            ) {
                draft.storage.mark_failed();
            }
        }
        // Unacknowledged drops preserve storage, as with other editor owners.
    }
}

#[cfg(test)]
mod rejection_tests {
    use super::*;
    use anyhow::Context;

    #[test]
    fn production_build_reports_only_unsafe_listener_rejections() {
        let profile = crate::profile::parse_str(
            "[General]\nmixed-port = 6152\n[Rule]\nFINAL,DIRECT\n",
            &crate::profile::ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let plan = crate::runtime::listen::ListenPlan::from_profile_and_cli(
            &profile, "0.0.0.0", None, None, None, None,
        );
        let unsafe_listeners = plan
            .validate_security(false, false)
            .context("validate listener security")
            .context("load mock-private-profile.conf")
            .unwrap_err();
        let rejection = EditorTailscaleSaveRejection::from_production_build(&unsafe_listeners);
        assert_eq!(
            rejection.downcast_ref::<EditorTailscaleSaveRejection>(),
            Some(&EditorTailscaleSaveRejection::UNSAFE_LISTENERS)
        );
        assert!(!format!("{rejection:#}").contains("0.0.0.0"));

        let other = anyhow!("mock-private-dependency").context("load mock-private-profile.conf");
        let masked = EditorTailscaleSaveRejection::from_production_build(&other);
        assert!(
            masked
                .downcast_ref::<EditorTailscaleSaveRejection>()
                .is_none()
        );
        assert_eq!(
            format!("{masked:#}"),
            "Production candidate dependencies are unavailable or invalid"
        );
    }
}

#[cfg(all(test, unix))]
mod publication_tests {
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
        std::fs::write(fixture.parent.join("Tunnel.conf"), "[Tailscale Original]\ninteractive-login=true\ncontrol-url=https://control.example.test\n").unwrap();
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
        let preview = EditorTailscaleCopySavePreview {
            id: "1".repeat(32),
            plan: Arc::new(plan),
        };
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
        let serialized = serde_json::to_value(checkpoint.guards.as_ref()).unwrap();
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
        let mut foreign = batch.clone();
        foreign.creations.preview.id = "3".repeat(32);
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
        let preview = EditorTailscaleSavePreview {
            id: "1".repeat(32),
            plan: Arc::new(plan),
            namespace: None,
        };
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
        let preview = EditorTailscaleSavePreview {
            id: "1".repeat(32),
            plan: Arc::new(plan),
            namespace: None,
        };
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
            let (storage, identity, staged, plan, owner, original) =
                prepared_fixture(&fixture).await;
            let preview = EditorTailscaleSavePreview {
                id: "1".repeat(32),
                plan: Arc::new(plan),
                namespace: None,
            };
            let mut journal = PreparedPublication::create(
                &fixture.active.state_dir,
                &staged,
                identity.scope_digest(),
                &preview.id,
                &preview.plan,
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
                session.publication.is_some()
                    && session.staged.is_some()
                    && session.identity.is_some()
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
}
