//! Single-use draft authorization with retained identity and cleanup ownership.

use super::{ControlPlane, EditorDraftConfiguration, EditorTailscaleAuthorizationProgress};
use crate::runtime::{ProxyEditorStorage, outbound::tailscale::authorization::DraftAuthorization};
use anyhow::{Result, anyhow, ensure};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const AUTHORIZATION_TIMEOUT: Duration = Duration::from_secs(300);
const RETIREMENT_TIMEOUT: Duration = Duration::from_secs(5);

/// Immutable Core-generated physical plan, not permission to publish identity state.
#[doc(hidden)]
#[derive(Clone)]
pub struct EditorTailscaleSavePreview {
    pub id: String,
    plan: Arc<crate::runtime::profile_section_preview::EditorProxyKeystoreEditPlan>,
}

impl EditorTailscaleSavePreview {
    pub fn plan(&self) -> &crate::runtime::profile_section_preview::EditorProxyKeystoreEditPlan {
        &self.plan
    }

    /// Physical/namespace validation only; identity publication still requires
    /// a live authorization owner and a future guarded publication transaction.
    pub async fn verify_sources(
        &self,
        phase: crate::runtime::profile_source_edit::ProfileSourceEditPhase<'_>,
        after_runtime_reload: bool,
    ) -> Result<()> {
        crate::runtime::profile_section_preview::verify_editor_proxy_keystore_edit(
            &self.plan,
            phase,
            after_runtime_reload,
        )
        .await?;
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
    pub named_tunnel_draft:
        Option<crate::runtime::named_tunnel_proxy_sources::EditorNamedTunnelDraft>,
    pub keystore_draft: Option<crate::runtime::profile_section_preview::EditorKeystoreDraft>,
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
            phase: Phase::Ready,
        })
    }

    pub fn is_authorized(&self) -> bool {
        self.phase == Phase::Authorized
    }

    pub(super) async fn verify_authorized_until(
        &self,
        control: &ControlPlane,
        cancellation: &CancellationToken,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        ensure!(self.is_authorized(), "Draft identity is not authorized");
        verify_until(
            control,
            self.draft.as_ref().expect("authorized draft"),
            cancellation,
            deadline,
        )
        .await?;
        self.login
            .as_ref()
            .expect("authorized login")
            .verify_identity(
                self.draft
                    .as_ref()
                    .expect("authorized draft")
                    .inputs
                    .sources
                    .path(),
                self.identity.as_ref().expect("captured identity"),
            )?;
        if let Some(staged) = &self.staged {
            staged.verify_file()?;
        }
        Ok(())
    }

    pub(super) fn stage_identity(&mut self, state_root: &std::path::Path) -> Result<String> {
        ensure!(self.is_authorized(), "Draft identity is not authorized");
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

    pub(super) async fn prepare_save_preview(
        &mut self,
        node: crate::runtime::profile_section_preview::EditorProxySaveDraft,
        keystore: Option<&crate::runtime::profile_section_preview::EditorKeystoreDraft>,
        acknowledge_shared_references: bool,
    ) -> Result<EditorTailscaleSavePreview> {
        ensure!(self.is_authorized(), "Draft identity is not authorized");
        self.staged
            .as_ref()
            .ok_or_else(|| anyhow!("Identity is not staged"))?
            .id()?;
        let draft = self.draft.as_ref().expect("authorized draft");
        let (plan, candidate) = draft
            .inputs
            .sources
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
                draft.inputs.sources.path(),
                &candidate,
                section,
                self.identity.as_ref().expect("authorized identity"),
            )
            .map_err(|_| anyhow!("Identity save does not match the authorized scope"))?;
        let preview = EditorTailscaleSavePreview {
            id: format!("{:032x}", rand::random::<u128>()),
            plan: Arc::new(plan),
        };
        self.save_preview = Some(preview.clone());
        Ok(preview)
    }

    pub fn unprepared(storage: ProxyEditorStorage) -> Self {
        Self {
            draft: None,
            storage,
            login: None,
            identity: None,
            staged: None,
            save_preview: None,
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
        control: &ControlPlane,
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
                .sources
                .validate_tailscale_authorization_source(
                    &request.source_path,
                    &request.definition,
                    &draft.snapshot.profile,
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
            _ = control.stop_token.cancelled() => Err(anyhow!("Configuration runtime is stopping")),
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
        control: &ControlPlane,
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
        control: &ControlPlane,
        cancellation: &CancellationToken,
        deadline: tokio::time::Instant,
        mut observe: impl FnMut(EditorTailscaleAuthorizationProgress) -> Result<()>,
    ) -> Result<()> {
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
                    _ = control.stop_token.cancelled() => break Err(anyhow!("Configuration runtime is stopping")),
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
                !cancellation.is_cancelled() && !control.stop_token.is_cancelled(),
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
                        .capture_identity(draft.inputs.sources.path(), self.storage.lease()?)?;
                    verify_until(control, draft, cancellation, deadline).await?;
                    self.login
                        .as_ref()
                        .expect("retired login")
                        .verify_identity(draft.inputs.sources.path(), &identity)?;
                    ensure!(
                        !cancellation.is_cancelled()
                            && !control.stop_token.is_cancelled()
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
        self.phase = Phase::Drained;
        Ok(())
    }

    /// Cancellation and interrupted operations use the same acknowledged
    /// retirement path. Failure retains the owner for a later cleanup retry.
    pub async fn discard(&mut self) -> Result<()> {
        self.retire_workers(RETIREMENT_TIMEOUT).await?;
        self.phase = Phase::Drained;
        if let Some(staged) = self.staged.as_mut() {
            staged.discard()?;
        }
        self.save_preview.take();
        self.staged.take();
        self.draft.take();
        self.identity.take();
        self.storage.cleanup()?;
        self.phase = Phase::Cleaned;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn set_test_binaries(&mut self, daemon: &std::path::Path, cli: &std::path::Path) {
        self.login
            .as_mut()
            .expect("prepared login")
            .set_test_binaries(daemon, cli);
    }
}

async fn verify_until(
    control: &ControlPlane,
    draft: &EditorDraftConfiguration,
    cancellation: &CancellationToken,
    deadline: tokio::time::Instant,
) -> Result<()> {
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => Err(anyhow!("Draft authorization cancelled")),
        _ = control.stop_token.cancelled() => Err(anyhow!("Configuration runtime is stopping")),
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
