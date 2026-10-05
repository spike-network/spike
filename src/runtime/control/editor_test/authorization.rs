//! Single-use draft authorization with retained identity and cleanup ownership.

use super::{ControlPlane, EditorDraftConfiguration, EditorTailscaleAuthorizationProgress};
use crate::runtime::{ProxyEditorStorage, outbound::tailscale::authorization::DraftAuthorization};
use anyhow::{Result, anyhow, ensure};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const AUTHORIZATION_TIMEOUT: Duration = Duration::from_secs(300);
const RETIREMENT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(PartialEq, Eq)]
enum Phase {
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
    login: DraftAuthorization,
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
            login,
            phase: Phase::Ready,
        })
    }

    pub fn is_authorized(&self) -> bool {
        self.phase == Phase::Authorized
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
        observe: impl FnMut(EditorTailscaleAuthorizationProgress) -> Result<()>,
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
                .scope_proxy_editor_connectors(self.login.authorize(deadline, observe))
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
                verify_until(
                    control,
                    self.draft.as_ref().expect("drained draft"),
                    cancellation,
                    deadline,
                )
                .await
            }
            Err(error) => Err(error),
        };
        match outcome {
            Ok(()) => {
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
        self.login.retire(timeout).await?;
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
        self.draft.take();
        self.storage.cleanup()?;
        self.phase = Phase::Cleaned;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn set_test_binaries(&mut self, daemon: &std::path::Path, cli: &std::path::Path) {
        self.login.set_test_binaries(daemon, cli);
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
            if matches!(self.phase, Phase::Running | Phase::Retiring) {
                draft.storage.mark_failed();
            }
        }
        // Unacknowledged drops preserve storage, as with other editor owners.
    }
}
