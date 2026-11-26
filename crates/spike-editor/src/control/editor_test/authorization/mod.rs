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

pub(super) use super::authorization_receipts::ProductionSavePlan;
pub use super::authorization_receipts::{
    EditorTailscaleCopyCreationCheckpoint, EditorTailscaleCopyCreationReceipt,
    EditorTailscaleCopyFileReceipt, EditorTailscaleCopySavePreview, EditorTailscaleFileReceipt,
    EditorTailscaleRestoreReceipt, EditorTailscaleSavePreview, EditorTailscaleSaveRejection,
};
use super::authorization_runtime::{self, ProductionCandidate, verify_until};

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
            .graph()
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
        let candidate = self.production_candidate.take().expect("owned candidate");
        let saved = authorization_runtime::finalize_and_activate_production_candidate(
            control,
            guard,
            current,
            self.publication.as_mut().expect("decided journal"),
            self.registration.as_mut().expect("verified registration"),
            candidate,
            &self.draft.as_ref().expect("owned draft").inputs,
            self.copy_file_receipt.as_ref(),
            self.file_receipt.as_ref(),
            #[cfg(test)]
            self.activation_receipt_gate.take(),
        )
        .await?;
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
        let ProductionSavePlan::ReloadCurrent(_) = &candidate.save_plan() else {
            return Err(anyhow!(
                "Inactive profile cannot activate the current runtime"
            ));
        };
        let graph = candidate.graph().0.as_ref().expect("prepared graph");
        ensure!(
            Arc::strong_count(graph) == 1 && Arc::weak_count(graph) == 0,
            "Activation candidate is not exclusively owned"
        );
        ensure!(
            self.active_preview_id() == Some(preview_id),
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
        let result = authorization_runtime::decide_runtime_activation_files(
            publication,
            registration,
            candidate.previous_selection(),
            (&current.profile_path, current.revision),
            self.copy_save_preview.as_ref(),
            self.save_preview.as_ref(),
            self.copy_file_receipt.as_ref(),
            self.file_receipt.as_ref(),
            &runtime_check,
        );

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
        } = &candidate.save_plan()
        else {
            return Err(anyhow!("Current profile requires a runtime commit"));
        };
        ensure!(
            self.active_preview_id() == Some(preview_id),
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
        let result = authorization_runtime::commit_save_only_files(
            publication,
            registration,
            candidate.previous_selection(),
            (original_profile, *original_revision),
            self.copy_save_preview.as_ref(),
            self.save_preview.as_ref(),
            self.copy_file_receipt.as_ref(),
            self.file_receipt.as_ref(),
            &runtime_check,
        );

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
                self.publication.as_ref().expect("receipt journal").id()?
                    == receipt.publication_id(),
                "Candidate publication changed"
            );
            if self.phase == Phase::Authorized {
                receipt.files().verify_staged(receipt.preview().plan())?;
            }
        }
        if let Some(receipt) = &self.restore_receipt {
            ensure!(
                self.publication.as_ref().expect("restore journal").id()?
                    == receipt.publication_id(),
                "Restore publication changed"
            );
            if self.phase == Phase::Authorized {
                receipt.files().verify_staged(receipt.preview().plan())?;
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
                receipt.creations().matches_preview(preview),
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
        authorization_runtime::verify_ordinary_publishing_sources(
            publication.id()?,
            candidate,
            restore,
        )
        .await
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
                    && receipt.preview().id == preview_id
                    && receipt.publication_id() == publication_id
            })
            .ok_or_else(|| anyhow!("Candidate receipt changed"))?;
        let restore = self
            .restore_receipt
            .as_ref()
            .filter(|receipt| {
                receipt.id == restore_id
                    && receipt.preview().id == preview_id
                    && receipt.publication_id() == publication_id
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
        candidate
            .files()
            .verify_staged(candidate.preview().plan())?;
        restore.files().verify_staged(candidate.preview().plan())?;
        let token = publication.begin_file_publication(preview_id)?;
        candidate
            .files()
            .verify_staged(candidate.preview().plan())?;
        restore.files().verify_staged(candidate.preview().plan())?;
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
        let plan = receipt.creations().replacement_file_plan();
        checkpoint.verify_receipt(receipt.creations())?;
        receipt.candidates().verify_staged(&plan)?;
        receipt.restores().verify_staged(&plan)?;
        let token = publication.begin_file_publication(preview_id)?;
        checkpoint.verify_receipt(receipt.creations())?;
        receipt.candidates().verify_staged(&plan)?;
        receipt.restores().verify_staged(&plan)?;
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
            let plan = receipt.creations().replacement_file_plan();
            receipt.creations().verify_published_sources()?;
            receipt.candidates().published_sources(&plan)?;
            receipt.restores().verify_staging_only(&plan)?;
            self.prepare_registration(state_root, publication_id)?;
            receipt.creations().publish_registration(
                self.publication
                    .as_mut()
                    .expect("owned registration journal"),
                self.registration.as_mut().expect("owned registration"),
                receipt.candidates(),
            )?;
            receipt.restores().verify_staging_only(&plan)?;
            self.prepare_registered_identity_binding(state_root)?;
            return Ok(publication_id.into());
        }
        let candidate = self
            .file_receipt
            .as_ref()
            .filter(|receipt| {
                receipt.preview().id == preview_id && receipt.publication_id() == publication_id
            })
            .cloned()
            .ok_or_else(|| anyhow!("Registration candidate binding changed"))?;
        candidate
            .files()
            .published_sources(candidate.preview().plan())?;
        self.prepare_registration(state_root, publication_id)?;
        self.publication
            .as_mut()
            .expect("owned registration journal")
            .publish_registration(
                self.registration.as_mut().expect("owned registration"),
                candidate.preview().plan(),
                candidate.files(),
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

    fn active_preview_id(&self) -> Option<&str> {
        self.copy_save_preview
            .as_ref()
            .map(|preview| preview.id.as_str())
            .or_else(|| {
                self.save_preview
                    .as_ref()
                    .map(|preview| preview.id.as_str())
            })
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
        authorization_runtime::verify_candidate_snapshot(
            self.draft.as_ref(),
            self.prepared_identity.as_ref(),
            state_root,
            candidate,
            self.copy_save_preview.as_ref(),
            self.save_preview.as_ref(),
            self.copy_file_receipt.as_ref(),
            self.file_receipt.as_ref(),
        )
    }

    fn verify_candidate_files(&self) -> Result<()> {
        authorization_runtime::verify_candidate_files(
            self.copy_save_preview.as_ref(),
            self.save_preview.as_ref(),
            self.copy_file_receipt.as_ref(),
            self.file_receipt.as_ref(),
        )
    }

    pub(super) fn prepare_runtime_commit(
        &mut self,
        state_root: &std::path::Path,
        preview_id: &str,
        publication_id: &str,
        token: &str,
    ) -> Result<String> {
        ensure!(
            self.phase == Phase::Publishing && self.publication_token.as_deref() == Some(token),
            "Runtime commit preparation is not authorized"
        );
        self.verify_candidate_runtime(state_root)?;
        ensure!(
            self.active_preview_id() == Some(preview_id),
            "Runtime commit preview changed"
        );
        let revision = self
            .draft
            .as_ref()
            .ok_or_else(|| anyhow!("Runtime commit authorization missing"))?
            .inputs
            .runtime_revision();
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
        let candidate_profile = self
            .candidate_runtime
            .as_ref()
            .expect("verified candidate")
            .profile
            .as_ref();
        let intent = authorization_runtime::prepare_runtime_commit_intent(
            publication,
            registration,
            candidate_profile,
            revision,
            self.copy_save_preview.as_ref(),
            self.save_preview.as_ref(),
            self.copy_file_receipt.as_ref(),
            self.file_receipt.as_ref(),
        )?;
        self.verify_candidate_runtime(state_root)?;
        Ok(intent)
    }

    fn verify_production_candidate(&self, control: DraftControl<'_>) -> Result<()> {
        authorization_runtime::verify_production_candidate(
            control,
            self.draft.as_ref(),
            self.prepared_identity.as_ref(),
            self.publication.as_ref(),
            self.production_candidate.as_ref(),
            self.copy_save_preview.as_ref(),
            self.save_preview.as_ref(),
            self.copy_file_receipt.as_ref(),
            self.file_receipt.as_ref(),
        )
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
            self.active_preview_id() == Some(preview_id),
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
            .previous_selection();
        let receipt = authorization_runtime::exchange_registration_selection_files(
            publication,
            registration,
            handoff,
            self.copy_save_preview.as_ref(),
            self.save_preview.as_ref(),
            self.copy_file_receipt.as_ref(),
            self.file_receipt.as_ref(),
            &runtime_check,
        )?;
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
            self.active_preview_id() == Some(preview_id),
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
            let draft = self.draft.as_ref().expect("verified draft");
            let candidate = authorization_runtime::build_production_candidate(
                control,
                draft,
                self.prepared_identity.as_ref().expect("verified identity"),
                previous_selection,
                self.copy_save_preview.as_ref(),
                self.save_preview.as_ref(),
                intent,
            )
            .await?;
            self.production_candidate = Some(candidate);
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
            self.active_preview_id() == Some(preview_id),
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
            let draft = self
                .draft
                .as_ref()
                .ok_or_else(|| anyhow!("Candidate authorization missing"))?;
            let candidate = authorization_runtime::build_candidate_editor_graph(
                control,
                draft,
                &self.storage,
                binding,
                self.copy_save_preview.as_ref(),
                self.save_preview.as_ref(),
            )
            .await?;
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
                receipt.files().matches_inputs(files),
                "Restore files are already sealed"
            );
            receipt.files().verify_staged(preview.plan())?;
            return Ok(receipt.clone());
        }
        let receipt = EditorTailscaleRestoreReceipt::new(
            publication_id.into(),
            preview.clone(),
            crate::tailscale::publication::files::SealedFiles::seal_restore(preview.plan(), files)
                .map_err(|_| anyhow!("Restore files are unavailable, unsafe or changed"))?,
        );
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
                    && receipt.publication_id() == publication_id
                    && receipt.preview().id == preview_id
            })
            .ok_or_else(|| anyhow!("Candidate receipt changed"))?;
        let restore = self
            .restore_receipt
            .as_ref()
            .filter(|receipt| {
                receipt.id == restore_id
                    && receipt.publication_id() == publication_id
                    && receipt.preview().id == preview_id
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
            .checkpoint_files(
                preview_id,
                preview.plan(),
                candidate.files(),
                restore.files(),
            )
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
                receipt.files().matches_inputs(files),
                "Candidate files are already sealed"
            );
            receipt.files().verify_staged(preview.plan())?;
            return Ok(receipt.clone());
        }
        let receipt = EditorTailscaleFileReceipt::new(
            publication_id.into(),
            preview.clone(),
            crate::tailscale::publication::files::SealedFiles::seal(preview.plan(), files)
                .map_err(|_| anyhow!("Candidate files are unavailable, unsafe or changed"))?,
        );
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
            preview.plan(),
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
        let checkpoint = receipt.creations().prepare_checkpoint().await?;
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
            receipt.creations().matches_preview(preview),
            "Copy files belong to another preview"
        );
        let checkpoint = self
            .copy_creation_checkpoint
            .as_ref()
            .ok_or_else(|| anyhow!("Copy creation checkpoint is not prepared"))?;
        checkpoint.verify_receipt(receipt.creations())?;
        let plan = preview.plan().replacement_file_plan();
        receipt.candidates().verify_staged(&plan)?;
        receipt.restores().verify_staged(&plan)?;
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
                current.matches_receipt(&receipt),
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
                preview.plan(),
                receipt.candidates(),
                receipt.restores(),
            )?
            .to_owned();
        checkpoint.verify_receipt(receipt.creations())?;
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
        let preview = authorization_runtime::prepare_copy_save_preview_plan(
            draft,
            self.login.as_ref().expect("authorized login"),
            self.identity.as_ref().expect("authorized identity"),
            node,
            keystore,
            acknowledge_shared_references,
        )
        .await?;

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
        let preview = authorization_runtime::prepare_save_preview_plan(
            draft,
            self.login.as_ref().expect("authorized login"),
            self.identity.as_ref().expect("authorized identity"),
            node,
            keystore,
            acknowledge_shared_references,
        )
        .await?;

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
                        restore.publication_id() == publication.id()?,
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
            .and_then(|candidate| candidate.graph().0.as_ref())
    }

    #[cfg(all(test, unix))]
    pub(super) fn production_save_plan(&self) -> Option<&ProductionSavePlan> {
        self.production_candidate
            .as_ref()
            .map(|candidate| candidate.save_plan())
    }

    #[cfg(all(test, unix))]
    fn candidate_profile_path(&self) -> Result<&std::path::Path> {
        authorization_runtime::candidate_profile_path(
            self.copy_save_preview.as_ref(),
            self.save_preview.as_ref(),
        )
    }

    #[cfg(all(test, unix))]
    fn matches_candidate_profile(&self, profile: &crate::profile::Profile) -> Result<bool> {
        authorization_runtime::matches_candidate_profile(
            self.copy_save_preview.as_ref(),
            self.save_preview.as_ref(),
            profile,
        )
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

#[cfg(all(test, unix))]
mod publication_tests;
#[cfg(test)]
mod rejection_tests;
