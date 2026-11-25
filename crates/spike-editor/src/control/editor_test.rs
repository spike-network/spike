//! Source and runtime bindings for unsaved editor tests.

use super::EditorControl;
use crate::profile::Profile;
use crate::runtime::ControlPlane;
use crate::runtime::snapshot::RuntimeSnapshot;
use crate::runtime::{EditorNetworkRevision, RuntimeDirectories};
use crate::section::preview::EditorTestSources;
use anyhow::{Result, ensure};
use std::path::Path;
use std::sync::{Arc, Weak};

mod authorization;
mod authorization_receipts;
mod authorization_runtime;
mod session;
pub use crate::runtime::outbound::tailscale::authorization::{
    EditorTailscaleAuthorizationProgress, EditorTailscaleAuthorizationStage,
};
pub use crate::tailscale::publication::files::EditorTailscaleCandidateFile;
pub use crate::tailscale::publication::recovery::{
    EditorTailscaleJournalInspection, EditorTailscaleJournalState,
};
pub use authorization::EditorTailscaleAuthorizationRequest;
pub use authorization::EditorTailscaleAuthorizationSession;
pub use authorization::EditorTailscaleCopyCreationCheckpoint;
pub use authorization::EditorTailscaleCopyCreationReceipt;
pub use authorization::EditorTailscaleCopyFileReceipt;
pub use authorization::EditorTailscaleCopySavePreview;
pub use authorization::EditorTailscaleFileReceipt;
pub use authorization::EditorTailscaleRestoreReceipt;
pub use authorization::EditorTailscaleSavePreview;
pub use authorization::EditorTailscaleSaveRejection;
pub(super) mod authorization_tasks;
use authorization_tasks::EditorTailscaleAuthorizationTasks;
pub use authorization_tasks::{
    EditorPreparedTailscalePublication, EditorStagedTailscaleIdentity,
    EditorTailscaleAuthorizationTask, EditorTailscaleAuthorizationTaskStatus,
    EditorTailscaleAuthorizationTaskView,
};
pub(super) mod tasks;
pub use session::{
    EditorDraftTestSession, EditorDraftTestSource, EditorHttpProbeResult,
    EditorProtocolProbeResult, EditorUdpProbeResult,
};
pub use tasks::{EditorDraftTestRequest, EditorDraftTestTask, EditorDraftTestTaskStatus};

#[derive(Default)]
pub struct EditorDraftDependencies {
    pub named_tunnel: Option<crate::named_tunnel::sources::EditorNamedTunnelDraft>,
    pub keystore: Option<crate::section::preview::EditorKeystoreDraft>,
}

/// Process-local inputs, not a running test session or permission to publish.
/// The profile may be an inactive configuration being edited. Runtime and
/// network inputs always belong to the control plane that captured this object.
/// Referenced resource bodies still need separate immutable loading and binding.
#[doc(hidden)]
pub struct EditorTestInputs {
    sources: EditorTestSources,
    runtime: Weak<RuntimeSnapshot>,
    revision: u64,
    network: EditorNetworkRevision,
}

/// Owned, unactivated draft configuration. This cannot start a probe or expose
/// runtime graph references. A test session must still own root cancellation,
/// retirement, result publication and release of the complete dependency graph.
#[doc(hidden)]
pub struct EditorDraftConfiguration {
    inputs: EditorTestInputs,
    copy_graph: Option<Arc<crate::unlink::transaction::CachedNamedTunnelCopyGraphSources>>,
    snapshot: Arc<RuntimeSnapshot>,
    target: String,
    storage: crate::runtime::ProxyEditorStorageLease,
    physical: crate::runtime::dns::EditorPhysicalNetwork,
    script_binding: blake3::Hash,
    policy_path_binding: blake3::Hash,
    ruleset_binding: blake3::Hash,
    geoip_binding: blake3::Hash,
    map_local_binding: blake3::Hash,
}

struct EditorDraftBuildGraph(Option<Arc<RuntimeSnapshot>>);

impl std::ops::Deref for EditorDraftBuildGraph {
    type Target = RuntimeSnapshot;

    fn deref(&self) -> &Self::Target {
        self.0.as_deref().expect("editor graph under construction")
    }
}

impl Drop for EditorDraftBuildGraph {
    fn drop(&mut self) {
        if let Some(snapshot) = &self.0 {
            let _ = snapshot.dns.close_proxy_editor_admission();
        }
    }
}

impl EditorDraftConfiguration {
    pub fn into_tailscale_authorization_session(
        self,
        storage: crate::runtime::ProxyEditorStorage,
    ) -> Result<EditorTailscaleAuthorizationSession> {
        EditorTailscaleAuthorizationSession::new(self, storage)
    }
    /// Transfer the complete graph and its sole cleanup authority together.
    /// This is a low-level session, not the native editor's test API.
    pub fn into_test_session(
        self,
        storage: crate::runtime::ProxyEditorStorage,
    ) -> Result<EditorDraftTestSession> {
        EditorDraftTestSession::new(self, storage)
    }

    pub fn target_policy(&self) -> &str {
        &self.target
    }

    /// Source declarations remain unchanged; only the private policy table
    /// contains the additional test target.
    pub fn profile(&self) -> &Profile {
        &self.snapshot.profile
    }
}

/// Runtime state an editor test binds to: the loaded snapshot, the network
/// version and the directories. Production uses the control plane.
trait EditorRuntimeView {
    fn capture_network(&self) -> Result<EditorNetworkRevision>;
    fn verify_network(&self, expected: &EditorNetworkRevision) -> Result<()>;
    fn loaded_snapshot(&self) -> Arc<RuntimeSnapshot>;
    fn directories(&self) -> &RuntimeDirectories;
}

impl EditorRuntimeView for ControlPlane {
    fn capture_network(&self) -> Result<EditorNetworkRevision> {
        self.read_editor_network_revision()
    }

    fn verify_network(&self, expected: &EditorNetworkRevision) -> Result<()> {
        self.verify_editor_network_revision(expected)
    }

    fn loaded_snapshot(&self) -> Arc<RuntimeSnapshot> {
        self.editor_loaded_snapshot()
    }

    fn directories(&self) -> &RuntimeDirectories {
        self.editor_directories()
    }
}

impl EditorTestInputs {
    async fn load(
        view: &(impl EditorRuntimeView + ?Sized),
        path: &Path,
        expected_binding: Option<&str>,
        expected_revision: u64,
    ) -> Result<Self> {
        // Capture before reading any network-dependent runtime inputs. Keep no
        // strong reference across source loading, so reload can retire its graph.
        let network_revision = view.capture_network()?;
        let snapshot = view.loaded_snapshot();
        ensure!(
            snapshot.revision == expected_revision,
            "Configuration runtime changed; reload the editor"
        );
        let runtime = Arc::downgrade(&snapshot);
        drop(snapshot);
        let directories = view.directories();
        let sources = EditorTestSources::load(
            path,
            &directories.cache_dir,
            Some(&directories.state_dir.join("modules")),
            expected_binding,
        )
        .await?;
        let inputs = Self {
            sources,
            runtime,
            revision: expected_revision,
            network: network_revision,
        };
        inputs.verify_runtime(view)?;
        Ok(inputs)
    }

    fn verify_runtime(
        &self,
        view: &(impl EditorRuntimeView + ?Sized),
    ) -> Result<Arc<RuntimeSnapshot>> {
        view.verify_network(&self.network)?;
        let snapshot = view.loaded_snapshot();
        ensure!(
            Weak::ptr_eq(&self.runtime, &Arc::downgrade(&snapshot))
                && self.revision == snapshot.revision,
            "Configuration runtime changed; retry the test"
        );
        view.verify_network(&self.network)?;
        Ok(snapshot)
    }

    async fn verify(&self, view: &(impl EditorRuntimeView + ?Sized)) -> Result<()> {
        self.verify_runtime(view)?;
        self.sources.verify().await?;
        self.verify_runtime(view)?;
        Ok(())
    }

    pub fn profile(&self) -> &Profile {
        self.sources.profile()
    }

    pub fn source_binding(&self) -> &str {
        self.sources.binding()
    }

    pub fn runtime_revision(&self) -> u64 {
        self.revision
    }

    pub(super) fn source_path(&self) -> &Path {
        self.sources.path()
    }

    pub(super) async fn build_dependency_namespace(
        &self,
        definition: &crate::profile::ProxyDefinition,
        dependencies: EditorDraftDependencies,
    ) -> Result<Option<crate::runtime::provider::remote_include::ProfileWithDocuments>> {
        if let Some(draft) = dependencies.named_tunnel {
            Ok(Some(
                crate::named_tunnel::sources::named_tunnel_draft_namespace(
                    &self.sources,
                    definition,
                    draft,
                    dependencies.keystore.as_ref(),
                )
                .await
                .map_err(|_| {
                    anyhow::anyhow!(
                        "Editor dependency draft is unavailable or invalid; reopen the editor"
                    )
                })?,
            ))
        } else if let Some(draft) = dependencies.keystore {
            Ok(Some(
                self.sources
                    .keystore_draft_namespace(&draft)
                    .await
                    .map_err(|_| {
                        anyhow::anyhow!(
                            "Editor dependency draft is unavailable or invalid; reopen the editor"
                        )
                    })?,
            ))
        } else {
            Ok(None)
        }
    }

    pub(super) fn preview<'a>(
        &'a self,
        physical: &'a crate::runtime::dns::EditorPhysicalNetwork,
        override_namespace: Option<
            &'a crate::runtime::provider::remote_include::ProfileWithDocuments,
        >,
    ) -> crate::runtime::snapshot::EditorPreview<'a> {
        self.sources.preview(physical, override_namespace)
    }

    pub(super) fn matches_profile_snapshot(
        &self,
        snapshot_profile: &Profile,
        override_namespace: Option<&crate::runtime::provider::remote_include::ProfileWithDocuments>,
    ) -> Result<bool> {
        self.sources
            .matches_profile_snapshot(snapshot_profile, override_namespace)
    }

    pub(super) async fn validate_tailscale_authorization_source(
        &self,
        source_path: &Path,
        definition: &crate::profile::ProxyDefinition,
        profile: &Profile,
        copy_graph: Option<&crate::unlink::transaction::CachedNamedTunnelCopyGraphSources>,
    ) -> Result<()> {
        crate::named_tunnel::sources::validate_tailscale_authorization_source(
            &self.sources,
            source_path,
            definition,
            profile,
            copy_graph,
        )
        .await
    }

    pub(super) async fn plan_tailscale_identity_save(
        &self,
        node: crate::section::preview::EditorProxySaveDraft,
        keystore: Option<&crate::section::preview::EditorKeystoreDraft>,
        acknowledge_shared_references: bool,
    ) -> Result<(
        crate::section::preview::EditorProxyKeystoreEditPlan,
        crate::runtime::provider::remote_include::ProfileWithDocuments,
    )> {
        self.sources
            .plan_tailscale_identity_save(node, keystore, acknowledge_shared_references)
            .await
    }
}

#[derive(Clone, Copy)]
pub(super) struct DraftControl<'a> {
    plane: &'a ControlPlane,
}

impl<'a> DraftControl<'a> {
    pub(super) fn new(plane: &'a ControlPlane) -> Self {
        Self { plane }
    }

    pub(super) fn plane(self) -> &'a ControlPlane {
        self.plane
    }
}

impl EditorControl {
    #[doc(hidden)]
    pub async fn discard_unpublished_editor_tailscale_publication(
        &self,
        id: String,
    ) -> Result<bool> {
        let admission = self
            .plane
            .extensions()
            .get_or_init::<authorization_tasks::EditorTailscaleAuthorizationTasks>()
            .reserve_recovery()?;
        let root = self.plane.editor_directories().state_dir.clone();
        let cancel = self.plane.editor_stop_token().clone();
        tokio::task::spawn_blocking(move || {
            let _admission = admission;
            crate::tailscale::publication::recovery::discard_unpublished(&root, &id, &cancel)
        })
        .await
        .map_err(|_| anyhow::anyhow!("Publication recovery worker interrupted"))?
    }

    #[doc(hidden)]
    pub async fn inspect_editor_tailscale_pending_count(&self) -> Result<usize> {
        let root = self.plane.editor_directories().state_dir.clone();
        let cancel = self.plane.editor_stop_token().clone();
        tokio::task::spawn_blocking(move || {
            crate::runtime::outbound::tailscale::staging::inspect_pending_count(&root, &cancel)
        })
        .await
        .map_err(|_| anyhow::anyhow!("Identity staging inspection worker interrupted"))?
    }

    #[doc(hidden)]
    pub async fn inspect_editor_tailscale_publications(
        &self,
    ) -> Result<Vec<EditorTailscaleJournalInspection>> {
        let root = self.plane.editor_directories().state_dir.clone();
        let cancel = self.plane.editor_stop_token().clone();
        tokio::task::spawn_blocking(move || {
            crate::tailscale::publication::recovery::inspect_all(&root, &cancel)
        })
        .await
        .map_err(|_| anyhow::anyhow!("Publication inspection worker interrupted"))?
    }

    #[doc(hidden)]
    pub async fn build_editor_draft_configuration(
        &self,
        inputs: EditorTestInputs,
        definition: &crate::profile::ProxyDefinition,
        storage: crate::runtime::ProxyEditorStorageLease,
    ) -> Result<EditorDraftConfiguration> {
        self.build_editor_draft_configuration_with_dependencies(inputs, definition, storage, None)
            .await
    }

    #[doc(hidden)]
    pub async fn build_editor_draft_configuration_with_dependencies(
        &self,
        inputs: EditorTestInputs,
        definition: &crate::profile::ProxyDefinition,
        storage: crate::runtime::ProxyEditorStorageLease,
        named_tunnel_draft: Option<crate::named_tunnel::sources::EditorNamedTunnelDraft>,
    ) -> Result<EditorDraftConfiguration> {
        self.build_editor_draft_configuration_with_dependency_drafts(
            inputs,
            definition,
            storage,
            EditorDraftDependencies {
                named_tunnel: named_tunnel_draft,
                keystore: None,
            },
        )
        .await
    }

    #[doc(hidden)]
    pub async fn build_editor_draft_configuration_with_dependency_drafts(
        &self,
        inputs: EditorTestInputs,
        definition: &crate::profile::ProxyDefinition,
        storage: crate::runtime::ProxyEditorStorageLease,
        dependencies: EditorDraftDependencies,
    ) -> Result<EditorDraftConfiguration> {
        DraftControl::new(&self.plane)
            .build_editor_draft_configuration_with_dependency_drafts(
                inputs,
                definition,
                storage,
                dependencies,
            )
            .await
    }

    #[doc(hidden)]
    pub async fn verify_editor_draft_configuration(
        &self,
        draft: &EditorDraftConfiguration,
    ) -> Result<()> {
        DraftControl::new(&self.plane)
            .verify_editor_draft_configuration(draft)
            .await
    }

    /// Capture the editor source namespace together with the observed runtime
    /// and network version. This neither saves the draft nor starts connectors.
    #[doc(hidden)]
    pub async fn read_editor_test_inputs(
        &self,
        path: &Path,
        expected_binding: Option<&str>,
        expected_revision: u64,
    ) -> Result<EditorTestInputs> {
        DraftControl::new(&self.plane)
            .read_editor_test_inputs(path, expected_binding, expected_revision)
            .await
    }

    /// Verify before construction and before returning results. A successful
    /// check is a boundary observation, not a lock across subsequent execution.
    #[doc(hidden)]
    pub async fn verify_editor_test_inputs(&self, inputs: &EditorTestInputs) -> Result<()> {
        DraftControl::new(&self.plane)
            .verify_editor_test_inputs(inputs)
            .await
    }

    /// Read network-dependent inputs only from this verified snapshot. Any
    /// returned strong reference must be released by the session owner; the
    /// binding itself does not keep the active graph alive after reload.
    #[doc(hidden)]
    pub fn read_editor_test_runtime_snapshot(
        &self,
        inputs: &EditorTestInputs,
    ) -> Result<Arc<RuntimeSnapshot>> {
        DraftControl::new(&self.plane).read_editor_test_runtime_snapshot(inputs)
    }
}

impl DraftControl<'_> {
    pub(super) async fn build_editor_draft_configuration_with_dependency_drafts(
        self,
        inputs: EditorTestInputs,
        definition: &crate::profile::ProxyDefinition,
        storage: crate::runtime::ProxyEditorStorageLease,
        dependencies: EditorDraftDependencies,
    ) -> Result<EditorDraftConfiguration> {
        use crate::runtime::snapshot::{
            RuntimeStores, SnapshotLoadOptions, load_editor_snapshot_with_draft,
        };
        self.verify_editor_test_inputs(&inputs).await?;
        let copy_graph = dependencies
            .named_tunnel
            .as_ref()
            .and_then(|draft| draft.copy_graph.clone());
        let dependency_namespace = inputs
            .build_dependency_namespace(definition, dependencies)
            .await?;
        self.verify_editor_test_inputs(&inputs).await?;
        storage.verify()?;
        storage
            .directories()
            .validate_editor_isolation(self.plane.editor_directories())?;
        let path = inputs.source_path().canonicalize().map_err(|_| {
            anyhow::anyhow!("Editor configuration is unavailable; reload the sources")
        })?;
        let stores = RuntimeStores::open_for_editor(&path, &storage.directories().state_dir).await;
        let script_binding = crate::runtime::script::read_editor_script_binding(
            inputs.profile(),
            path.parent().unwrap_or_else(|| Path::new(".")),
            &self.plane.editor_directories().cache_dir,
        )
        .await?;
        self.verify_editor_test_inputs(&inputs).await?;
        let policy_path_binding =
            crate::runtime::provider::policy_path::read_editor_policy_path_binding(
                inputs.profile(),
                path.parent().unwrap_or_else(|| Path::new(".")),
                &self.plane.editor_directories().cache_dir,
            )
            .await?;
        self.verify_editor_test_inputs(&inputs).await?;
        let ruleset_binding = crate::runtime::router::read_editor_ruleset_binding(
            inputs.profile(),
            path.parent().unwrap_or_else(|| Path::new(".")),
            &self.plane.editor_directories().cache_dir,
        )
        .await?;
        self.verify_editor_test_inputs(&inputs).await?;
        let geoip_binding = crate::runtime::geoip::read_editor_geoip_binding(
            &self.plane.editor_directories().cache_dir,
            self.plane.editor_bundled_geodata(),
        )
        .await?;
        self.verify_editor_test_inputs(&inputs).await?;
        let map_local_binding = crate::runtime::http_inspect::read_editor_map_local_binding(
            inputs.profile(),
            path.parent().unwrap_or_else(|| Path::new(".")),
            &self.plane.editor_directories().cache_dir,
        )
        .await?;
        self.verify_editor_test_inputs(&inputs).await?;
        let security =
            crate::runtime::listen::ListenerSecurityConfig::new(Default::default(), false);
        let metrics = crate::runtime::stats::RuntimeMetrics::new();
        let runtime = self.read_editor_test_runtime_snapshot(&inputs)?;
        let physical = runtime
            .dns
            .capture_editor_physical_network(&runtime.engine)?;
        drop(runtime);
        let (snapshot, target) = load_editor_snapshot_with_draft(
            &path,
            inputs.runtime_revision(),
            &stores,
            storage.directories(),
            SnapshotLoadOptions {
                bundled_geodata: Some(self.plane.editor_bundled_geodata()),
                ..SnapshotLoadOptions::for_editor(
                    self.plane.editor_directories(),
                    &security,
                    &metrics,
                )
            },
            definition,
            inputs.preview(&physical, dependency_namespace.as_ref()),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "Editor draft dependencies are unavailable or invalid; reload the sources"
            )
        })?;
        // Keep admission owned while asynchronous source checks can fail or
        // be dropped. Only a fully verified draft receives the graph.
        let mut snapshot = EditorDraftBuildGraph(Some(snapshot));
        snapshot.engine.bind_editor_storage(storage.clone())?;
        snapshot.dns.configure_source_editor_connectors()?;
        self.copy_editor_source_decisions(&inputs, &path, &snapshot.engine)
            .await?;
        ensure!(
            inputs.matches_profile_snapshot(
                snapshot.profile.as_ref(),
                dependency_namespace.as_ref()
            )?,
            "Editor configuration sources changed; reload the sources"
        );
        ensure!(
            snapshot.scripts.source_content_binding() == script_binding,
            "Editor script sources changed; reload the sources"
        );
        ensure!(
            snapshot.engine.policy_path_content_binding() == policy_path_binding,
            "Editor policy sources changed; reload the sources"
        );
        ensure!(
            snapshot.ruleset_content_binding == ruleset_binding,
            "Editor rule sources changed; reload the sources"
        );
        ensure!(
            snapshot.geoip.editor_source_binding() == Some(geoip_binding),
            "Editor geodata sources changed; reload the sources"
        );
        ensure!(
            snapshot.http_inspect.map_local.editor_content_binding()? == map_local_binding,
            "Editor mapping sources changed; reload the sources"
        );
        self.verify_editor_test_inputs(&inputs).await?;
        ensure!(
            crate::runtime::script::read_editor_script_binding(
                inputs.profile(),
                path.parent().unwrap_or_else(|| Path::new(".")),
                &self.plane.editor_directories().cache_dir,
            )
            .await?
                == script_binding,
            "Editor script sources changed; reload the sources"
        );
        self.verify_editor_test_inputs(&inputs).await?;
        ensure!(
            crate::runtime::provider::policy_path::read_editor_policy_path_binding(
                inputs.profile(),
                path.parent().unwrap_or_else(|| Path::new(".")),
                &self.plane.editor_directories().cache_dir,
            )
            .await?
                == policy_path_binding,
            "Editor policy sources changed; reload the sources"
        );
        self.verify_editor_test_inputs(&inputs).await?;
        ensure!(
            crate::runtime::router::read_editor_ruleset_binding(
                inputs.profile(),
                path.parent().unwrap_or_else(|| Path::new(".")),
                &self.plane.editor_directories().cache_dir,
            )
            .await?
                == ruleset_binding,
            "Editor rule sources changed; reload the sources"
        );
        self.verify_editor_test_inputs(&inputs).await?;
        ensure!(
            crate::runtime::geoip::read_editor_geoip_binding(
                &self.plane.editor_directories().cache_dir,
                self.plane.editor_bundled_geodata()
            )
            .await?
                == geoip_binding,
            "Editor geodata sources changed; reload the sources"
        );
        self.verify_editor_test_inputs(&inputs).await?;
        ensure!(
            crate::runtime::http_inspect::read_editor_map_local_binding(
                inputs.profile(),
                path.parent().unwrap_or_else(|| Path::new(".")),
                &self.plane.editor_directories().cache_dir,
            )
            .await?
                == map_local_binding,
            "Editor mapping sources changed; reload the sources"
        );
        self.verify_editor_test_inputs(&inputs).await?;
        if let Some(graph) = &copy_graph {
            graph.verify_sources().await?;
        }
        storage.verify()?;
        let runtime = self.read_editor_test_runtime_snapshot(&inputs)?;
        physical.verify_source(&runtime.dns, &runtime.engine)?;
        Ok(EditorDraftConfiguration {
            inputs,
            copy_graph,
            snapshot: snapshot.0.take().expect("verified editor graph"),
            target,
            storage,
            physical,
            script_binding,
            policy_path_binding,
            ruleset_binding,
            geoip_binding,
            map_local_binding,
        })
    }

    async fn copy_editor_source_decisions(
        &self,
        inputs: &EditorTestInputs,
        path: &Path,
        engine: &crate::runtime::group::PolicyEngine,
    ) -> Result<()> {
        let stores = self.plane.current_stores();
        let runtime = self.read_editor_test_runtime_snapshot(inputs)?;
        ensure!(
            stores.is_profile(&runtime.profile_path).await,
            "Editor decision source changed; retry after reload"
        );
        if stores.profile == path {
            engine
                .inherit_compatible_editor_state(&runtime.engine)
                .await;
        } else {
            drop(runtime);
            let (selection, health) = tokio::join!(
                crate::runtime::state::SelectionStore::open(
                    path,
                    &self.plane.editor_directories().state_dir
                ),
                crate::runtime::state::GroupRuntimeStore::open(
                    path,
                    &self.plane.editor_directories().state_dir
                )
            );
            ensure!(
                selection.take_load_warning().is_none() && health.take_load_warning().is_none(),
                "Editor saved decisions are unavailable; repair the source state"
            );
            for (group, member) in selection.snapshot().await {
                let _ = engine.select_member(&group, &member).await;
            }
            engine
                .restore_group_runtime_state(&health.snapshot().await)
                .await;
        }
        self.verify_editor_test_inputs(inputs).await?;
        ensure!(
            Arc::ptr_eq(&stores, &self.plane.current_stores()),
            "Editor decision source changed; retry after reload"
        );
        Ok(())
    }

    pub(super) async fn verify_editor_draft_configuration(
        self,
        draft: &EditorDraftConfiguration,
    ) -> Result<()> {
        self.verify_editor_draft_configuration_with_source_guard(draft, || async {
            self.verify_editor_test_inputs(&draft.inputs).await?;
            if let Some(graph) = &draft.copy_graph {
                graph.verify_sources().await?;
            }
            Ok(())
        })
        .await
    }

    pub(super) async fn verify_editor_draft_configuration_with_source_guard<F, Fut>(
        self,
        draft: &EditorDraftConfiguration,
        verify_sources: F,
    ) -> Result<()>
    where
        F: Fn() -> Fut + Send + Sync,
        Fut: std::future::Future<Output = Result<()>> + Send,
    {
        draft.storage.verify()?;
        verify_sources().await?;
        let runtime = self.read_editor_test_runtime_snapshot(&draft.inputs)?;
        draft
            .physical
            .verify_source(&runtime.dns, &runtime.engine)?;
        drop(runtime);
        ensure!(
            crate::runtime::script::read_editor_script_binding(
                draft.inputs.profile(),
                draft
                    .snapshot
                    .profile_path
                    .parent()
                    .unwrap_or_else(|| Path::new(".")),
                &self.plane.editor_directories().cache_dir,
            )
            .await?
                == draft.script_binding,
            "Editor script sources changed; reload the sources"
        );
        verify_sources().await?;
        draft.storage.verify()?;
        ensure!(
            crate::runtime::provider::policy_path::read_editor_policy_path_binding(
                draft.inputs.profile(),
                draft
                    .snapshot
                    .profile_path
                    .parent()
                    .unwrap_or_else(|| Path::new(".")),
                &self.plane.editor_directories().cache_dir,
            )
            .await?
                == draft.policy_path_binding,
            "Editor policy sources changed; reload the sources"
        );
        verify_sources().await?;
        ensure!(
            crate::runtime::router::read_editor_ruleset_binding(
                draft.inputs.profile(),
                draft
                    .snapshot
                    .profile_path
                    .parent()
                    .unwrap_or_else(|| Path::new(".")),
                &self.plane.editor_directories().cache_dir,
            )
            .await?
                == draft.ruleset_binding,
            "Editor rule sources changed; reload the sources"
        );
        verify_sources().await?;
        ensure!(
            crate::runtime::geoip::read_editor_geoip_binding(
                &self.plane.editor_directories().cache_dir,
                self.plane.editor_bundled_geodata()
            )
            .await?
                == draft.geoip_binding,
            "Editor geodata sources changed; reload the sources"
        );
        verify_sources().await?;
        ensure!(
            crate::runtime::http_inspect::read_editor_map_local_binding(
                draft.inputs.profile(),
                draft
                    .snapshot
                    .profile_path
                    .parent()
                    .unwrap_or_else(|| Path::new(".")),
                &self.plane.editor_directories().cache_dir,
            )
            .await?
                == draft.map_local_binding,
            "Editor mapping sources changed; reload the sources"
        );
        verify_sources().await?;
        draft.storage.verify()?;
        let runtime = self.read_editor_test_runtime_snapshot(&draft.inputs)?;
        draft
            .physical
            .verify_source(&runtime.dns, &runtime.engine)?;
        Ok(())
    }

    pub(super) async fn read_editor_test_inputs(
        self,
        path: &Path,
        expected_binding: Option<&str>,
        expected_revision: u64,
    ) -> Result<EditorTestInputs> {
        self.ensure_editor_test_runtime_open()?;
        let inputs =
            EditorTestInputs::load(self.plane, path, expected_binding, expected_revision).await?;
        self.ensure_editor_test_runtime_open()?;
        Ok(inputs)
    }

    pub(super) async fn verify_editor_test_inputs(self, inputs: &EditorTestInputs) -> Result<()> {
        self.ensure_editor_test_runtime_open()?;
        inputs.verify(self.plane).await?;
        self.ensure_editor_test_runtime_open()?;
        Ok(())
    }

    pub(super) fn read_editor_test_runtime_snapshot(
        self,
        inputs: &EditorTestInputs,
    ) -> Result<Arc<RuntimeSnapshot>> {
        self.ensure_editor_test_runtime_open()?;
        let snapshot = inputs.verify_runtime(self.plane)?;
        self.ensure_editor_test_runtime_open()?;
        Ok(snapshot)
    }

    fn ensure_editor_test_runtime_open(self) -> Result<()> {
        ensure!(
            !self.plane.editor_runtime_stopping(),
            "Configuration runtime is stopping; retry after restart"
        );
        ensure!(
            cfg!(any(target_os = "linux", target_os = "macos", windows)),
            "Editor network revisions are unsupported on this platform"
        );
        Ok(())
    }
}

impl EditorControl {
    /// Commits the current profile's identity and uniquely owned runtime graph.
    /// Once decided, the original worker retains ownership if the caller leaves.
    #[doc(hidden)]
    pub async fn commit_editor_tailscale_current_save(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        token: &str,
        intent: &str,
    ) -> Result<String> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .commit_current(
                Arc::clone(&self.plane),
                owner,
                id,
                (preview_id, publication_id, token),
                intent,
            )
            .await
    }

    /// Records a current-profile decision only. Retains candidate admission and
    /// artifacts for the final activation/recovery handoff; does not report saved.
    #[doc(hidden)]
    pub async fn decide_editor_tailscale_current_activation(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        token: &str,
        intent: &str,
    ) -> Result<String> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .decide_current_activation(
                Arc::clone(&self.plane),
                owner,
                id,
                (preview_id, publication_id, token),
                intent,
            )
            .await
    }
    /// Commits only an inactive profile's saved identity, never selecting it.
    #[doc(hidden)]
    pub async fn commit_editor_tailscale_inactive_save(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        token: &str,
        intent: &str,
    ) -> Result<String> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .commit_save_only(
                Arc::clone(&self.plane),
                owner,
                id,
                (preview_id, publication_id, token),
                intent,
            )
            .await
    }
    /// Reversible record exchange only; the new identity remains non-runnable.
    #[doc(hidden)]
    pub async fn exchange_editor_tailscale_registration_selection(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        token: &str,
        intent: &str,
    ) -> Result<String> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .exchange_registration_selection(
                Arc::clone(&self.plane),
                owner,
                id,
                (preview_id, publication_id, token),
                intent,
            )
            .await
    }

    /// Constructs a retained production-backed graph without activating it.
    #[doc(hidden)]
    pub async fn prepare_editor_tailscale_production_runtime(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        token: &str,
        intent: &str,
    ) -> Result<EditorPreparedTailscalePublication> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .prepare_production_runtime(
                Arc::clone(&self.plane),
                owner,
                id,
                (preview_id, publication_id, token),
                intent,
            )
            .await
    }

    /// Durable preparation only, not permission to switch registry or runtime.
    #[doc(hidden)]
    pub async fn prepare_editor_tailscale_runtime_commit(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        token: &str,
    ) -> Result<String> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .prepare_runtime_commit(
                Arc::clone(&self.plane),
                owner,
                id,
                (preview_id, publication_id, token),
            )
            .await
    }

    #[doc(hidden)]
    pub async fn prepare_editor_tailscale_candidate_runtime(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        token: &str,
    ) -> Result<EditorPreparedTailscalePublication> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .prepare_candidate_runtime(
                Arc::clone(&self.plane),
                owner,
                id,
                (preview_id, publication_id, token),
            )
            .await
    }

    #[doc(hidden)]
    pub async fn publish_editor_tailscale_registration(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        token: &str,
    ) -> Result<EditorPreparedTailscalePublication> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .publish_registration(
                Arc::clone(&self.plane),
                owner,
                id,
                (preview_id, publication_id, token),
            )
            .await
    }
    #[doc(hidden)]
    pub async fn begin_editor_tailscale_file_publication(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        candidate_id: &str,
        restore_id: &str,
    ) -> Result<String> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .begin_file_publication(
                Arc::clone(&self.plane),
                owner,
                id,
                (preview_id, publication_id, candidate_id, restore_id),
            )
            .await
    }

    #[doc(hidden)]
    pub async fn checkpoint_editor_tailscale_publication_files(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        candidate_id: &str,
        restore_id: &str,
    ) -> Result<EditorPreparedTailscalePublication> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .checkpoint_files(
                Arc::clone(&self.plane),
                owner,
                id,
                (preview_id, publication_id, candidate_id, restore_id),
            )
            .await
    }

    #[doc(hidden)]
    pub async fn seal_editor_tailscale_restore_files(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        files: Vec<super::EditorTailscaleCandidateFile>,
    ) -> Result<super::EditorTailscaleRestoreReceipt> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .seal_restore_files(
                Arc::clone(&self.plane),
                owner,
                id,
                preview_id,
                publication_id,
                files,
            )
            .await
    }

    #[doc(hidden)]
    pub async fn seal_editor_tailscale_candidate_files(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
        publication_id: &str,
        files: Vec<super::EditorTailscaleCandidateFile>,
    ) -> Result<super::EditorTailscaleFileReceipt> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .seal_candidate_files(
                Arc::clone(&self.plane),
                owner,
                id,
                preview_id,
                publication_id,
                files,
            )
            .await
    }

    #[doc(hidden)]
    pub async fn prepare_editor_tailscale_publication(
        &self,
        owner: &str,
        id: &str,
        preview_id: &str,
    ) -> Result<EditorPreparedTailscalePublication> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .prepare_publication(Arc::clone(&self.plane), owner, id, preview_id)
            .await
    }

    #[doc(hidden)]
    pub async fn prepare_editor_tailscale_copy_publication(
        &self,
        owner: &str,
        id: &str,
        checkpoint: super::EditorTailscaleCopyCreationCheckpoint,
    ) -> Result<EditorPreparedTailscalePublication> {
        let preview = checkpoint.preview_id().to_owned();
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .prepare_publication_with_copy_checkpoint(
                Arc::clone(&self.plane),
                owner,
                id,
                &preview,
                Some(checkpoint),
            )
            .await
    }

    #[doc(hidden)]
    pub async fn checkpoint_editor_tailscale_copy_publication_files(
        &self,
        owner: &str,
        id: &str,
        publication: &str,
        receipt: super::EditorTailscaleCopyFileReceipt,
    ) -> Result<EditorPreparedTailscalePublication> {
        ensure!(publication.len() == 32, "File checkpoint ID is invalid");
        let preview = receipt.preview_id().to_owned();
        let publication = publication.to_owned();
        let id = self
            .plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .with_prepared_session(
                Arc::clone(&self.plane),
                owner,
                id,
                &preview,
                move |session| session.checkpoint_copy_files(&publication, receipt),
            )
            .await?;
        Ok(EditorPreparedTailscalePublication { id })
    }

    #[doc(hidden)]
    pub async fn begin_editor_tailscale_copy_file_publication(
        &self,
        owner: &str,
        id: &str,
        preview: &str,
        publication: &str,
        receipt: &str,
    ) -> Result<String> {
        ensure!(
            [preview, publication, receipt]
                .iter()
                .all(|id| id.len() == 32),
            "Copy publication ID is invalid"
        );
        let ids = [
            preview.to_owned(),
            publication.to_owned(),
            receipt.to_owned(),
        ];
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .with_prepared_session(
                Arc::clone(&self.plane),
                owner,
                id,
                preview,
                move |session| session.begin_copy_file_publication(&ids[0], &ids[1], &ids[2]),
            )
            .await
    }

    #[doc(hidden)]
    pub async fn prepare_editor_tailscale_copy_save_preview(
        &self,
        owner: &str,
        id: &str,
        node: crate::named_tunnel::sources::BoundNamedTunnelProxyDraft,
        keystore: Option<crate::section::preview::EditorKeystoreDraft>,
        acknowledge_shared_references: bool,
    ) -> Result<super::EditorTailscaleCopySavePreview> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .prepare_copy_save_preview(
                Arc::clone(&self.plane),
                owner,
                id,
                node,
                keystore,
                acknowledge_shared_references,
            )
            .await
    }

    #[doc(hidden)]
    pub async fn prepare_editor_tailscale_copy_files(
        &self,
        owner: &str,
        id: &str,
        preview: &str,
        files: (
            Vec<super::EditorTailscaleCandidateFile>,
            Vec<super::EditorTailscaleCandidateFile>,
            Vec<super::EditorTailscaleCandidateFile>,
        ),
    ) -> Result<(String, String)> {
        ensure!(preview.len() == 32, "Copy preview ID is invalid");
        ensure!(
            files.0.len() <= 256
                && files.1.len() <= 256
                && files.2.len() <= 256
                && files
                    .0
                    .iter()
                    .chain(&files.1)
                    .chain(&files.2)
                    .all(
                        |file| file.path.as_os_str().as_encoded_bytes().len() <= 4096
                            && file.target.as_os_str().as_encoded_bytes().len() <= 4096
                    )
                && serde_json::to_vec(&files.0)?.len() <= 1024 * 1024
                && serde_json::to_vec(&files.1)?.len() <= 1024 * 1024
                && serde_json::to_vec(&files.2)?.len() <= 1024 * 1024,
            "File request exceeds the input limit"
        );
        let state_root = self.plane.editor_directories().state_dir.clone();
        let owned_preview = preview.to_owned();
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .with_prepared_session(
                Arc::clone(&self.plane),
                owner,
                id,
                preview,
                move |session| {
                    tokio::runtime::Handle::current().block_on(session.prepare_copy_files(
                        &state_root,
                        &owned_preview,
                        (&files.0, &files.1, &files.2),
                    ))
                },
            )
            .await
    }

    #[doc(hidden)]
    pub async fn prepare_editor_tailscale_save_preview(
        &self,
        owner: &str,
        id: &str,
        node: crate::section::preview::EditorProxySaveDraft,
        keystore: Option<crate::section::preview::EditorKeystoreDraft>,
        acknowledge_shared_references: bool,
    ) -> Result<super::EditorTailscaleSavePreview> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .prepare_save_preview(
                Arc::clone(&self.plane),
                owner,
                id,
                node,
                keystore,
                acknowledge_shared_references,
            )
            .await
    }

    #[doc(hidden)]
    pub async fn stage_editor_tailscale_identity(
        &self,
        owner: &str,
        id: &str,
    ) -> Result<EditorStagedTailscaleIdentity> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .stage_identity(Arc::clone(&self.plane), owner, id)
            .await
    }

    #[doc(hidden)]
    pub fn create_editor_tailscale_authorization_owner(&self) -> Result<String> {
        ensure!(
            !self.plane.editor_stop_token().is_cancelled(),
            "Editor authorization is stopping"
        );
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .create_owner()
    }
    #[doc(hidden)]
    pub fn close_editor_tailscale_authorization_owner(
        &self,
        owner: &str,
    ) -> Vec<EditorTailscaleAuthorizationTask> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .close_owner(owner)
    }
    #[doc(hidden)]
    pub fn start_editor_tailscale_authorization(
        &self,
        request: EditorTailscaleAuthorizationRequest,
    ) -> Result<EditorTailscaleAuthorizationTask> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .start(Arc::clone(&self.plane), request)
    }
    #[doc(hidden)]
    pub fn editor_tailscale_authorization(
        &self,
        owner: &str,
        id: &str,
    ) -> Option<EditorTailscaleAuthorizationTaskView> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .get(owner, id)
    }
    #[doc(hidden)]
    pub fn cancel_editor_tailscale_authorization(
        &self,
        owner: &str,
        id: &str,
    ) -> Option<EditorTailscaleAuthorizationTask> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .cancel(owner, id)
    }
    #[doc(hidden)]
    pub async fn retry_editor_tailscale_authorization_cleanup(
        &self,
        owner: &str,
        id: &str,
    ) -> Result<EditorTailscaleAuthorizationTask> {
        self.plane
            .extensions()
            .get_or_init::<EditorTailscaleAuthorizationTasks>()
            .retry_cleanup(owner, id)
            .await
    }
}

#[cfg(test)]
mod tests;
