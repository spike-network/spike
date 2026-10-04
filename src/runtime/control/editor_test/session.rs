//! Single-use ownership and retirement for a completed private draft graph.

use super::{ControlPlane, EditorDraftConfiguration};
use crate::runtime::ProxyEditorStorage;
use anyhow::{Result, ensure};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const RETIREMENT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Ready,
    Running,
    Finished,
    Retiring,
    Drained,
    Cleaned,
}

/// Only response status and timing leave the graph; headers and runtime
/// references are never returned. This measures one HTTP exchange.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EditorHttpProbeResult {
    pub status: u16,
    pub latency_ms: u64,
}

/// Owns a completed draft and its storage. Does not build sources or implement
/// the native editor's full protocol test semantics. Each session runs once.
/// Dropping an operation stops its root future synchronously; dropping the
/// owner closes admission and preserves storage without claiming retirement.
#[doc(hidden)]
pub struct EditorDraftTestSession {
    draft: Option<EditorDraftConfiguration>,
    storage: ProxyEditorStorage,
    phase: Phase,
}

impl EditorDraftTestSession {
    pub(super) fn new(
        draft: EditorDraftConfiguration,
        storage: ProxyEditorStorage,
    ) -> Result<Self> {
        storage.verify_lease(&draft.storage)?;
        Ok(Self {
            draft: Some(draft),
            storage,
            phase: Phase::Ready,
        })
    }

    /// Bound source verification and the root exchange by one deadline.
    /// A cancelled/dropped call cannot be run again; explicit retirement may
    /// be retried. Results are withheld until worker retirement, final binding
    /// verification and directory cleanup all succeed.
    pub async fn run_http(
        &mut self,
        control: &ControlPlane,
        url: &str,
        timeout: Duration,
        cancellation: &CancellationToken,
    ) -> Result<EditorHttpProbeResult> {
        ensure!(
            self.phase == Phase::Ready,
            "Editor test session already used"
        );
        ensure!(
            !timeout.is_zero() && timeout <= Duration::from_secs(60),
            "Editor test timeout must be in (0, 60s]"
        );
        self.phase = Phase::Running;
        let deadline = tokio::time::Instant::now() + timeout;
        let outcome = {
            let draft = self.draft.as_ref().expect("ready editor draft");
            let operation = async {
                control.verify_editor_draft_configuration(draft).await?;
                let (status, latency_ms, _) = draft
                    .snapshot
                    .dns
                    .scope_proxy_editor_connectors(crate::runtime::group::http_probe_once(
                        &draft.snapshot.engine,
                        &draft.target,
                        url,
                        Arc::clone(&draft.snapshot.dns),
                    ))
                    .await?
                    .map_err(|_| anyhow::anyhow!("Editor HTTP probe failed"))?;
                Ok(EditorHttpProbeResult { status, latency_ms })
            };
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => Err(anyhow::anyhow!("Editor test cancelled")),
                _ = control.stop_token.cancelled() => Err(anyhow::anyhow!("Configuration runtime is stopping")),
                _ = tokio::time::sleep_until(deadline) => Err(anyhow::anyhow!("Editor test timed out")),
                result = operation => result,
            }
        };
        // The root future has been dropped before closing workers or touching
        // storage. Its mutable borrow also prevents concurrent retirement.
        self.phase = Phase::Finished;
        self.retire_workers(RETIREMENT_TIMEOUT).await?;
        let outcome = match outcome {
            Ok(result) => {
                let draft = self.draft.as_ref().expect("drained editor draft");
                let verification = tokio::select! {
                    biased;
                    _ = cancellation.cancelled() => Err(anyhow::anyhow!("Editor test cancelled")),
                    _ = control.stop_token.cancelled() => Err(anyhow::anyhow!("Configuration runtime is stopping")),
                    _ = tokio::time::sleep_until(deadline) => Err(anyhow::anyhow!("Editor test timed out")),
                    result = control.verify_editor_draft_configuration(draft) => result,
                };
                verification.map(|()| result)
            }
            Err(error) => Err(error),
        };
        self.cleanup()?;
        outcome
    }

    /// Stop root admission and await tracked workers/children. An interrupted
    /// or timed-out retirement keeps the graph and owner for a later retry.
    pub async fn retire(&mut self, timeout: Duration) -> Result<()> {
        self.retire_workers(timeout).await?;
        self.cleanup()
    }

    async fn retire_workers(&mut self, timeout: Duration) -> Result<()> {
        ensure!(
            !timeout.is_zero() && timeout <= Duration::from_secs(30),
            "Editor retirement timeout must be in (0, 30s]"
        );
        if matches!(self.phase, Phase::Drained | Phase::Cleaned) {
            return Ok(());
        }
        self.phase = Phase::Retiring;
        let draft = self.draft.as_ref().expect("unretired editor draft");
        draft.snapshot.dns.close_proxy_editor_admission()?;
        draft
            .snapshot
            .dns
            .retire_proxy_editor_context(timeout)
            .await?;
        self.phase = Phase::Drained;
        Ok(())
    }

    fn cleanup(&mut self) -> Result<()> {
        ensure!(
            matches!(self.phase, Phase::Drained | Phase::Cleaned),
            "Editor workers have not acknowledged retirement"
        );
        self.draft.take();
        self.storage.cleanup()?;
        self.phase = Phase::Cleaned;
        Ok(())
    }
}

impl Drop for EditorDraftTestSession {
    fn drop(&mut self) {
        if let Some(draft) = &self.draft {
            let _ = draft.snapshot.dns.close_proxy_editor_admission();
            draft.storage.mark_failed();
        }
        // Storage drop deliberately preserves the tree. Cleanup is only
        // performed by the explicit acknowledged path above.
    }
}
