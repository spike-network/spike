//! Single-use construction, ownership and retirement for a private draft graph.

use super::{DraftControl, EditorDraftConfiguration};
use crate::runtime::{ControlPlane, ProxyEditorStorage};
use anyhow::{Result, ensure};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const RETIREMENT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Unprepared,
    Building,
    Ready,
    Running,
    Finished,
    Retiring,
    Drained,
    Cleaned,
}

/// Physical editor source and its expected immutable binding. No secret
/// definition or runtime graph is exposed by source discovery.
#[doc(hidden)]
pub struct EditorDraftTestSource<'a> {
    pub path: &'a Path,
    pub expected_binding: Option<&'a str>,
    pub expected_revision: u64,
}

/// Only response status and timing leave the graph; headers and runtime
/// references are never returned. This measures one HTTP exchange.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EditorHttpProbeResult {
    pub status: u16,
    pub latency_ms: u64,
}

#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EditorProtocolProbeResult {
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
    pub udp: Option<EditorUdpProbeResult>,
}

#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EditorUdpProbeResult {
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
}

/// Owns private storage before construction and the completed draft afterward.
/// Provides isolated HTTP and protocol probes, not a complete native test panel.
/// Each session prepares and runs once.
/// Dropping an operation stops its root future synchronously; dropping the
/// owner closes admission and preserves storage without claiming retirement.
#[doc(hidden)]
pub struct EditorDraftTestSession {
    draft: Option<EditorDraftConfiguration>,
    storage: ProxyEditorStorage,
    phase: Phase,
}

impl EditorDraftTestSession {
    pub(super) fn is_cleaned(&self) -> bool {
        self.phase == Phase::Cleaned
    }

    pub(super) fn close_admission(&self) {
        if let Some(draft) = &self.draft {
            let _ = draft.snapshot.dns.close_proxy_editor_admission();
        }
    }

    #[cfg(all(test, unix))]
    pub(super) fn storage_lease(&self) -> Result<crate::runtime::ProxyEditorStorageLease> {
        self.storage.lease()
    }

    pub fn unprepared(storage: ProxyEditorStorage) -> Self {
        Self {
            draft: None,
            storage,
            phase: Phase::Unprepared,
        }
    }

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

    /// One deadline includes initial source discovery and complete cache-only
    /// construction. Construction starts no data-plane roots or private writers;
    /// pending filesystem reads may finish after cancellation but cannot write.
    /// Dropping this call preserves the owner for explicit retirement. Cleanup
    /// failure also retains the owner and can be retried with `retire`.
    pub async fn prepare_from_source(
        &mut self,
        control: &(impl AsRef<ControlPlane> + Sync),
        source: EditorDraftTestSource<'_>,
        definition: &crate::profile::ProxyDefinition,
        timeout: Duration,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        ensure!(
            !timeout.is_zero() && timeout <= Duration::from_secs(60),
            "Editor preparation timeout must be in (0, 60s]"
        );
        self.prepare_until(
            DraftControl::new(control.as_ref()),
            source,
            definition,
            super::EditorDraftDependencies::default(),
            tokio::time::Instant::now() + timeout,
            cancellation,
        )
        .await
    }

    /// Read, build and probe one unsaved target under a shared deadline.
    /// Retirement uses its own bounded grace period after root cancellation;
    /// callers retain this owner when cleanup fails or the future is dropped.
    pub async fn test_protocol_from_source(
        &mut self,
        control: &(impl AsRef<ControlPlane> + Sync),
        source: EditorDraftTestSource<'_>,
        definition: &crate::profile::ProxyDefinition,
        timeout: Duration,
        cancellation: &CancellationToken,
    ) -> Result<EditorProtocolProbeResult> {
        ensure!(
            !timeout.is_zero() && timeout <= Duration::from_secs(60),
            "Editor test timeout must be in (0, 60s]"
        );
        let deadline = tokio::time::Instant::now() + timeout;
        self.test_protocol_from_source_until(
            control,
            source,
            definition,
            super::EditorDraftDependencies::default(),
            deadline,
            cancellation,
        )
        .await
    }

    pub(super) async fn test_protocol_from_source_until(
        &mut self,
        control: &(impl AsRef<ControlPlane> + Sync),
        source: EditorDraftTestSource<'_>,
        definition: &crate::profile::ProxyDefinition,
        dependencies: super::EditorDraftDependencies,
        deadline: tokio::time::Instant,
        cancellation: &CancellationToken,
    ) -> Result<EditorProtocolProbeResult> {
        let control = DraftControl::new(control.as_ref());
        self.prepare_until(
            control,
            source,
            definition,
            dependencies,
            deadline,
            cancellation,
        )
        .await?;
        self.run_protocol_until(control, deadline, cancellation)
            .await
    }

    async fn prepare_until(
        &mut self,
        control: DraftControl<'_>,
        source: EditorDraftTestSource<'_>,
        definition: &crate::profile::ProxyDefinition,
        dependencies: super::EditorDraftDependencies,
        deadline: tokio::time::Instant,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        ensure!(
            self.phase == Phase::Unprepared,
            "Editor test session already prepared"
        );
        let storage = self.storage.lease()?;
        self.phase = Phase::Building;
        let outcome = {
            let operation = async {
                let inputs = control
                    .read_editor_test_inputs(
                        source.path,
                        source.expected_binding,
                        source.expected_revision,
                    )
                    .await?;
                control
                    .build_editor_draft_configuration_with_dependency_drafts(
                        inputs,
                        definition,
                        storage,
                        dependencies,
                    )
                    .await
            };
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => Err(anyhow::anyhow!("Editor preparation cancelled")),
                _ = control.plane().editor_stop_token().cancelled() => Err(anyhow::anyhow!("Configuration runtime is stopping")),
                _ = tokio::time::sleep_until(deadline) => Err(anyhow::anyhow!("Editor preparation timed out")),
                result = operation => result,
            }
        };
        // Release the root before attempting cleanup, including on error.
        match outcome {
            Ok(draft) => {
                self.draft = Some(draft);
                self.phase = Phase::Ready;
                Ok(())
            }
            Err(error) => {
                self.retire(RETIREMENT_TIMEOUT).await?;
                Err(error)
            }
        }
    }

    /// Bound source verification and the root exchange by one deadline.
    /// A cancelled/dropped call cannot be run again; explicit retirement may
    /// be retried. Results are withheld until worker retirement, final binding
    /// verification and directory cleanup all succeed.
    pub async fn run_http(
        &mut self,
        control: &(impl AsRef<ControlPlane> + Sync),
        url: &str,
        timeout: Duration,
        cancellation: &CancellationToken,
    ) -> Result<EditorHttpProbeResult> {
        ensure!(
            !timeout.is_zero() && timeout <= Duration::from_secs(60),
            "Editor test timeout must be in (0, 60s]"
        );
        self.run_probe(
            DraftControl::new(control.as_ref()),
            tokio::time::Instant::now() + timeout,
            cancellation,
            async |draft| {
                let (status, latency_ms, _) = crate::runtime::group::http_probe_once(
                    &draft.snapshot.engine,
                    &draft.target,
                    url,
                    Arc::clone(&draft.snapshot.dns),
                )
                .await
                .map_err(|_| anyhow::anyhow!("Editor HTTP probe failed"))?;
                Ok(EditorHttpProbeResult { status, latency_ms })
            },
        )
        .await
    }

    /// Use the ordinary leaf protocol probe, including keep-alive RTT rounds,
    /// per-leaf settings, native tunnels and optional UDP. Only status/timing
    /// leave the private graph; raw errors may contain draft credentials.
    pub async fn run_protocol(
        &mut self,
        control: &(impl AsRef<ControlPlane> + Sync),
        timeout: Duration,
        cancellation: &CancellationToken,
    ) -> Result<EditorProtocolProbeResult> {
        ensure!(
            !timeout.is_zero() && timeout <= Duration::from_secs(60),
            "Editor test timeout must be in (0, 60s]"
        );
        self.run_protocol_until(
            DraftControl::new(control.as_ref()),
            tokio::time::Instant::now() + timeout,
            cancellation,
        )
        .await
    }

    async fn run_protocol_until(
        &mut self,
        control: DraftControl<'_>,
        deadline: tokio::time::Instant,
        cancellation: &CancellationToken,
    ) -> Result<EditorProtocolProbeResult> {
        self.run_probe(control, deadline, cancellation, async |draft| {
            let result = draft
                .snapshot
                .engine
                .test_editor_leaf(&draft.target, Arc::clone(&draft.snapshot.dns))
                .await
                .map_err(|_| anyhow::anyhow!("Editor protocol probe failed"))?;
            Ok(EditorProtocolProbeResult {
                ok: result.ok,
                latency_ms: result.latency_ms,
                error: result
                    .error
                    .map(|_| "Editor policy probe failed".to_string()),
                udp: result.udp.map(|udp| EditorUdpProbeResult {
                    ok: udp.ok,
                    latency_ms: udp.latency_ms,
                    error: udp.error.map(|_| "Editor UDP probe failed".to_string()),
                }),
            })
        })
        .await
    }

    async fn run_probe<T>(
        &mut self,
        control: DraftControl<'_>,
        deadline: tokio::time::Instant,
        cancellation: &CancellationToken,
        probe: impl AsyncFnOnce(&EditorDraftConfiguration) -> Result<T>,
    ) -> Result<T> {
        ensure!(
            self.phase == Phase::Ready,
            "Editor test session already used"
        );
        self.phase = Phase::Running;
        let outcome = {
            let draft = self.draft.as_ref().expect("ready editor draft");
            let operation = async {
                control.verify_editor_draft_configuration(draft).await?;
                draft
                    .snapshot
                    .dns
                    .scope_proxy_editor_connectors(probe(draft))
                    .await?
            };
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => Err(anyhow::anyhow!("Editor test cancelled")),
                _ = control.plane().editor_stop_token().cancelled() => Err(anyhow::anyhow!("Configuration runtime is stopping")),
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
                    _ = control.plane().editor_stop_token().cancelled() => Err(anyhow::anyhow!("Configuration runtime is stopping")),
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
        if matches!(self.phase, Phase::Unprepared | Phase::Building) {
            // The mutable borrow prevents retirement while construction runs.
            // An abandoned build has no data-plane work to acknowledge.
            self.phase = Phase::Drained;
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
