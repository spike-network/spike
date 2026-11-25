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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::control::editor_network::EditorNetworkTracker;
    use arc_swap::ArcSwap;

    struct StateView<'a> {
        state: &'a ArcSwap<RuntimeSnapshot>,
        network: &'a EditorNetworkTracker,
        directories: &'a RuntimeDirectories,
    }

    impl EditorRuntimeView for StateView<'_> {
        fn capture_network(&self) -> Result<EditorNetworkRevision> {
            self.network.capture()
        }

        fn verify_network(&self, expected: &EditorNetworkRevision) -> Result<()> {
            self.network.verify(expected)
        }

        fn loaded_snapshot(&self) -> Arc<RuntimeSnapshot> {
            self.state.load_full()
        }

        fn directories(&self) -> &RuntimeDirectories {
            self.directories
        }
    }

    impl EditorTestInputs {
        async fn load_from(
            state: &ArcSwap<RuntimeSnapshot>,
            network: &EditorNetworkTracker,
            directories: &RuntimeDirectories,
            path: &Path,
            expected_binding: Option<&str>,
            expected_revision: u64,
        ) -> Result<Self> {
            let view = StateView {
                state,
                network,
                directories,
            };
            Self::load(&view, path, expected_binding, expected_revision).await
        }

        async fn verify_from(
            &self,
            state: &ArcSwap<RuntimeSnapshot>,
            network: &EditorNetworkTracker,
        ) -> Result<()> {
            let dirs = RuntimeDirectories {
                cache_dir: PathBuf::new(),
                state_dir: PathBuf::new(),
                runtime_dir: PathBuf::new(),
            };
            let view = StateView {
                state,
                network,
                directories: &dirs,
            };
            self.verify(&view).await
        }
    }
    use crate::control::EditorControl;
    use crate::runtime::ProviderRefreshRequestError;
    use crate::runtime::snapshot::{RuntimeStores, SnapshotLoadOptions, load_snapshot_at_revision};
    use std::path::PathBuf;
    use std::sync::atomic::Ordering;
    #[cfg(unix)]
    use tokio_util::sync::CancellationToken;

    struct Fixture {
        root: PathBuf,
        directories: RuntimeDirectories,
        active: PathBuf,
        edited: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "spike-editor-test-inputs-{:032x}",
                rand::random::<u128>()
            ));
            crate::runtime::directories::ensure_private_directory(&root).unwrap();
            let directories = RuntimeDirectories {
                cache_dir: root.join("cache"),
                state_dir: root.join("state"),
                runtime_dir: root.join("run"),
            };
            directories.prepare().unwrap();
            let active = root.join("Active.conf");
            let edited = root.join("Edited.conf");
            std::fs::write(
                &active,
                "[General]\ndns-server = 192.0.2.53\n[Rule]\nFINAL,DIRECT\n",
            )
            .unwrap();
            std::fs::write(&edited, "[Proxy]\nDraft = reject\n[Rule]\nFINAL,Draft\n").unwrap();
            Self {
                root,
                directories,
                active,
                edited,
            }
        }

        async fn snapshot(&self, revision: u64) -> Arc<RuntimeSnapshot> {
            self.snapshot_with_bundled(revision, &Default::default())
                .await
        }

        async fn snapshot_with_bundled(
            &self,
            revision: u64,
            bundled: &crate::runtime::BundledGeodata,
        ) -> Arc<RuntimeSnapshot> {
            self.snapshot_with_metrics(
                revision,
                bundled,
                &crate::runtime::stats::RuntimeMetrics::new(),
            )
            .await
        }

        async fn snapshot_with_metrics(
            &self,
            revision: u64,
            bundled: &crate::runtime::BundledGeodata,
            metrics: &Arc<crate::runtime::stats::RuntimeMetrics>,
        ) -> Arc<RuntimeSnapshot> {
            let stores =
                RuntimeStores::open_for_reload(&self.active, &self.directories.state_dir).await;
            let security =
                crate::runtime::listen::ListenerSecurityConfig::new(Default::default(), false);
            load_snapshot_at_revision(
                &self.active,
                Vec::new(),
                revision,
                &stores,
                &self.directories,
                SnapshotLoadOptions {
                    gateway_config: None,
                    listener_security: Some(&security),
                    candidate_listener_security: None,
                    mtproto_port: None,
                    disable_skip_proxy: false,
                    transparent_hijack_port: None,
                    allow_stale_on_error: false,
                    force_provider_refresh: false,
                    policy_path_cache_only: true,
                    remote_cache_only: true,
                    remote_cache_writes: false,
                    editor_source_directories: None,
                    retain_profile_documents: true,
                    refresh_geoip: false,
                    cache_generation: None,
                    provider_refresh_progress: None,
                    require_complete_policy_paths: true,
                    activate_runtime_state: false,
                    activate_selection_state: false,
                    remote_policy: None,
                    reuse_geoip: None,
                    reuse_script_store: None,
                    bundled_geodata: Some(bundled),
                    installed_modules_dir: None,
                    module_source_overrides: None,
                    network: None,
                    runtime_metrics: metrics,
                },
            )
            .await
            .unwrap()
        }

        async fn plane(&self) -> Arc<ControlPlane> {
            self.plane_with_default_listener(true).await
        }

        async fn plane_with_default_listener(&self, enabled: bool) -> Arc<ControlPlane> {
            self.plane_with_bundled(&Default::default(), enabled).await
        }

        async fn plane_with_bundled(
            &self,
            bundled: &crate::runtime::BundledGeodata,
            enabled: bool,
        ) -> Arc<ControlPlane> {
            let effective = crate::runtime::EffectiveConfigOptions {
                disable_default_mixed_listener: !enabled,
                ..Default::default()
            };
            self.plane_with_effective(bundled, effective).await
        }

        /// The active listeners stay on loopback; `effective` sets the
        /// overrides applied to saved and reloaded profiles.
        async fn plane_with_effective(
            &self,
            bundled: &crate::runtime::BundledGeodata,
            effective: crate::runtime::EffectiveConfigOptions,
        ) -> Arc<ControlPlane> {
            let metrics = crate::runtime::stats::RuntimeMetrics::new();
            let snapshot = self.snapshot_with_metrics(7, bundled, &metrics).await;
            let stores =
                RuntimeStores::open_for_reload(&self.active, &self.directories.state_dir).await;
            let plan = crate::runtime::listen::ListenPlan::from_profile_and_startup(
                &snapshot.profile,
                &crate::runtime::listen::ListenerOverrides {
                    disable_default_mixed_listener: effective.disable_default_mixed_listener,
                    ..Default::default()
                },
            );
            let reload = crate::runtime::control::ReloadRuntimeConfig::new(
                &plan,
                &snapshot.profile,
                effective,
                false,
                None,
            )
            .unwrap();
            let readiness = crate::runtime::observability::readiness::RuntimeReadiness::new(0, 0);
            let (listeners, _, _) = crate::runtime::live_listeners::LiveListenerSet::new(
                Arc::new(tokio::sync::Semaphore::new(1)),
                Arc::clone(&readiness),
            );
            let (_, log_filter) = tracing_subscriber::reload::Layer::<
                tracing_subscriber::EnvFilter,
                tracing_subscriber::Registry,
            >::new(tracing_subscriber::EnvFilter::new("off"));
            Arc::new(ControlPlane::new(
                crate::runtime::control::ControlPlaneParts {
                    state: Arc::new(ArcSwap::from(snapshot)),
                    conn_log: crate::runtime::stats::ConnectionLog::new_inner(16, None, metrics),
                    directories: self.directories.clone(),
                    stores,
                    events: crate::runtime::observability::events::RuntimeEventLog::new(16),
                    transparent: crate::runtime::control::TransparentControl::new(
                        None, None, None, reload,
                    ),
                    readiness,
                    listeners,
                    log_filter,
                    profile_log_reload: false,
                    stop_token: tokio_util::sync::CancellationToken::new(),
                    embedded_host: true,
                },
            ))
        }
    }

    #[cfg(any(target_os = "macos", windows))]
    #[tokio::test]
    async fn managed_gateway_errors_remain_observable_and_disable_does_not_read_dirty_profile() {
        let fixture = Fixture::new();
        let plane = fixture.plane_with_default_listener(false).await;
        let revision = plane.status().revision;
        assert!(
            plane
                .set_gateway(true)
                .await
                .unwrap_err()
                .to_string()
                .contains("attached managed TUN")
        );
        let status = plane.status().gateway.unwrap();
        assert!(!status.forwarding_enabled);
        assert!(status.last_error.unwrap().contains("attached managed TUN"));
        assert_eq!(plane.status().revision, revision);
        let snapshot = plane.current();
        let config =
            crate::runtime::capture::gateway::GatewayRuntimeConfig::new(Default::default(), [])
                .with_helper_tun_plan(Some(crate::runtime::EmbeddedTunPlan {
                    schema_version: 1,
                    mtu: 1500,
                    ipv4_address: "198.18.0.1/15".into(),
                    ipv6_address: None,
                    physical_interface: "mock-lan".into(),
                    dns_server: "198.18.0.2".into(),
                    capture_plan: serde_json::to_value(
                        crate::runtime::CapturePlanReport::compile(&snapshot.profile).plan,
                    )
                    .unwrap(),
                }));
        config.enable_managed_gateway();
        plane
            .transparent
            .gateway_config
            .store(Some(Arc::new(config.clone())));
        std::fs::write(&fixture.active, "[Rule]\nMOCK-INVALID-RULE\n").unwrap();
        assert!(plane.set_gateway(true).await.is_err());
        assert!(!config.managed_gateway_enabled());
        let status = plane.status().gateway.unwrap();
        assert!(!status.forwarding_enabled && !status.ipv6_forwarding_enabled);
        assert!(status.last_error.is_some());
        let status = plane.set_gateway(false).await.unwrap();
        assert!(!status.forwarding_enabled);
        assert!(status.last_error.is_none());
        assert!(status.interfaces.is_empty() && status.client_cidrs.is_empty());
        config.enable_managed_gateway();
        assert!(plane.set_embedded_tun_gateway(None).await.is_err());
        assert!(!config.managed_gateway_enabled());
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.root).unwrap();
        }
    }

    const MANAGED_URL: &str = "https://profiles.example.test/managed";

    #[tokio::test]
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "android"))]
    async fn network_tfo_changes_only_new_dials_and_rejects_failed_candidates() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let fixture = Fixture::new();
        let source = "[General]\nread-etc-hosts=false\ndns-server=192.0.2.53\n[Proxy]\nEnabled=direct,tfo=true\nDisabled=direct,tfo=false\n[Proxy Group]\nChoice=select,Enabled,Disabled\n[SSID Setting]\nSSID:Mock-On tfo-behaviour=force-enabled\nSSID:Mock-Off tfo-behaviour=force-disabled\nSSID:Mock-Auto tfo-behaviour=auto\nSSID:Invalid tfo-behaviour=force-disabled,encrypted-dns-server=tls://dns.example.test/private?key=mock-secret\n[Rule]\nFINAL,Choice\n";
        std::fs::write(&fixture.active, source).unwrap();
        let plane = fixture.plane_with_default_listener(false).await;
        plane
            .select_group_with_options("Choice", "Disabled", false)
            .await
            .unwrap();
        let network = |ssid: &str| {
            Some(crate::profile::SubnetNetwork {
                ssid: Some(ssid.into()),
                ..Default::default()
            })
        };
        plane.set_network_context(network("Mock-On")).await.unwrap();
        let original = plane.state.load_full();
        assert_eq!(original.engine.dial_options().tfo_override, Some(true));
        assert_eq!(original.dns.config().tfo_override, Some(true));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                for _ in 0..2 {
                    let mut request = [0; 4];
                    stream.read_exact(&mut request).await.unwrap();
                    stream.write_all(&request).await.unwrap();
                }
            });
            let mut stream = original
                .engine
                .dial("Disabled", "127.0.0.1", address.port())
                .await
                .unwrap();
            stream.write_all(b"one!").await.unwrap();
            let mut reply = [0; 4];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"one!");
            std::fs::write(&fixture.active, "not a valid profile").unwrap();
            plane
                .set_network_context(network("Mock-Off"))
                .await
                .unwrap();
            let next = plane.state.load_full();
            assert_eq!(next.engine.dial_options().tfo_override, Some(false));
            assert_eq!(next.dns.config().tfo_override, Some(false));
            assert_eq!(original.engine.dial_options().tfo_override, Some(true));
            assert_eq!(original.dns.config().tfo_override, Some(true));
            assert_eq!(
                next.engine.current_selection("Choice").await.as_deref(),
                Some("Disabled")
            );
            assert!(plane.set_network_context(network("Invalid")).await.is_err());
            assert!(Arc::ptr_eq(&next, &plane.state.load_full()));
            plane
                .set_network_context(network("Mock-Auto"))
                .await
                .unwrap();
            let automatic = plane.state.load_full();
            assert_eq!(automatic.engine.dial_options().tfo_override, None);
            assert_eq!(automatic.dns.config().tfo_override, None);
            assert!(automatic.engine.table().find_leaf("Enabled").unwrap().tfo);
            assert!(!automatic.engine.table().find_leaf("Disabled").unwrap().tfo);
            stream.write_all(b"two!").await.unwrap();
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"two!");
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn network_context_activation_uses_loaded_sources_and_retains_host_authority() {
        let fixture = Fixture::new();
        std::fs::write(fixture.root.join("event.js"), "$done({});").unwrap();
        std::fs::write(&fixture.active, "[General]\nread-etc-hosts=false\ndns-server=192.0.2.53\n[Script]\nNetwork=type=event,event-name=network-changed,script-path=event.js\nReload=type=event,event-name=profile-reloaded,script-path=event.js\n[SSID Setting]\nSSID:Mock dns-server=192.0.2.54\n[Rule]\nSUBNET,SSID:Mock,REJECT\nFINAL,DIRECT\n").unwrap();
        let plane = fixture.plane_with_default_listener(false).await;
        let original = plane.state.load_full();
        let original_ssid = original.router.network_ssid();
        original.scripts.set_enabled(false);
        std::fs::write(&fixture.active, "not a valid profile").unwrap();
        let context = crate::profile::SubnetNetwork {
            ssid: Some("Mock".into()),
            ..Default::default()
        };
        let mut script_events = plane.script_event_receiver.lock().unwrap().take().unwrap();
        let result = plane
            .set_network_context(Some(context.clone()))
            .await
            .unwrap();
        assert_eq!(result.revision, Some(8));
        let next = plane.state.load_full();
        assert!(Arc::ptr_eq(&next.profile, &original.profile));
        assert!(Arc::ptr_eq(&next.general, &original.general));
        assert!(!Arc::ptr_eq(&next.router, &original.router));
        assert!(!Arc::ptr_eq(&next.scripts, &original.scripts));
        assert!(!next.scripts.enabled());
        next.scripts.set_enabled(true);
        assert!(original.scripts.enabled());
        assert_eq!(next.loaded_at_unix, original.loaded_at_unix);
        assert_eq!(
            next.dns.config().servers,
            vec!["192.0.2.54:53".parse::<std::net::SocketAddr>().unwrap()]
        );
        assert_eq!(next.router.network_ssid().as_deref(), Some("Mock"));
        assert_eq!(original.router.network_ssid(), original_ssid);
        assert_eq!(script_events.try_recv().unwrap().name, "network-changed");
        assert!(script_events.try_recv().is_err());
        assert_eq!(
            plane
                .set_network_context(Some(context))
                .await
                .unwrap()
                .revision,
            Some(8)
        );
        assert_eq!(plane.network_change_status().events_total, 1);
        plane.handle_network_change("test-native-observer").await;
        assert_eq!(
            plane
                .state
                .load()
                .network_context
                .as_ref()
                .unwrap()
                .ssid
                .as_deref(),
            Some("Mock")
        );
        assert_eq!(plane.status().revision, Some(8));
        let reset = plane.set_network_context(None).await.unwrap();
        assert!(reset.revision.unwrap() >= 8);
        assert!(!plane.host_network_provided.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn invalid_selected_network_keeps_snapshot_authority_and_editor_revision() {
        let fixture = Fixture::new();
        std::fs::write(&fixture.active, "[General]\ndns-server=192.0.2.53\n[SSID Setting]\nSSID:Invalid encrypted-dns-server=tls://dns.example.test/private?key=mock-secret\n[Rule]\nFINAL,DIRECT\n").unwrap();
        let plane = fixture.plane_with_default_listener(false).await;
        let original = plane.state.load_full();
        let revision = plane.read_editor_network_revision().unwrap();
        assert!(
            plane
                .set_network_context(Some(crate::profile::SubnetNetwork {
                    ssid: Some("Invalid".into()),
                    ..Default::default()
                }))
                .await
                .is_err()
        );
        assert!(Arc::ptr_eq(&original, &plane.state.load_full()));
        plane.verify_editor_network_revision(&revision).unwrap();
        assert!(!plane.host_network_provided.load(Ordering::Acquire));
        assert_eq!(plane.network_change_status().events_total, 0);
    }

    #[tokio::test]
    async fn add_temporary_rule_returns_its_id_and_routes_ahead_of_profile_rules() {
        let fixture = Fixture::new();
        std::fs::write(
            &fixture.active,
            "[Rule]\nDOMAIN-SUFFIX,example.test,REJECT\nFINAL,DIRECT\n",
        )
        .unwrap();
        let plane = fixture.plane_with_default_listener(false).await;
        let id = plane
            .add_temporary_rule("DOMAIN-SUFFIX,example.test,DIRECT,extended-matching".into())
            .await
            .unwrap();
        assert_eq!(
            plane.temporary_rules().last().map(|entry| entry.id),
            Some(id)
        );
        let request = crate::runtime::router::RequestMeta {
            host: "www.example.test".into(),
            ..Default::default()
        };
        assert_eq!(
            plane.state.load_full().router.match_policy(&request),
            "DIRECT"
        );
        assert!(
            plane
                .add_temporary_rule("DOMAIN,example.test,Missing".into())
                .await
                .is_err()
        );
        assert_eq!(plane.temporary_rules().len(), 1);
    }

    #[tokio::test]
    async fn network_context_switch_rebinds_rules_groups_and_temporary_rules_together() {
        let fixture = Fixture::new();
        let source = "[General]\ndns-server=192.0.2.53\n[Proxy Group]\nNetwork=subnet,default=REJECT,SSID:Mock-A=DIRECT\nChoice=select,DIRECT,REJECT\n[SSID Setting]\nSSID:Mock-A dns-server=192.0.2.54\nSSID:Mock-B dns-server=192.0.2.55\n[Rule]\nSUBNET,SSID:Mock-A,DIRECT\nFINAL,Network\n";
        std::fs::write(&fixture.active, source).unwrap();
        let plane = fixture.plane_with_default_listener(false).await;
        plane
            .select_group_with_options("Choice", "REJECT", false)
            .await
            .unwrap();
        plane
            .change_temporary_rules(crate::runtime::control::TemporaryRuleChange::Add(
                "SUBNET,SSID:Mock-B,REJECT".into(),
            ))
            .await
            .unwrap();
        for name in ["Mock-A", "Mock-B"] {
            plane
                .set_network_context(Some(crate::profile::SubnetNetwork {
                    ssid: Some(name.into()),
                    ..Default::default()
                }))
                .await
                .unwrap();
            let snap = plane.state.load_full();
            let expected = if name == "Mock-A" { "DIRECT" } else { "REJECT" };
            let request = crate::runtime::router::RequestMeta {
                host: "target.example.test".into(),
                ..Default::default()
            };
            assert_eq!(snap.router.match_policy(&request), expected);
            assert_eq!(
                snap.engine.current_selection("Network").await.as_deref(),
                Some(expected)
            );
            assert_eq!(
                snap.engine.current_selection("Choice").await.as_deref(),
                Some("REJECT")
            );
            assert_eq!(snap.router.temporary_rule_count(), 1);
            let next_name = if name == "Mock-A" { "Mock-B" } else { "Mock-A" };
            plane
                .set_network_context(Some(crate::profile::SubnetNetwork {
                    ssid: Some(next_name.into()),
                    ..Default::default()
                }))
                .await
                .unwrap();
            assert_eq!(snap.router.match_policy(&request), expected);
            assert_eq!(
                snap.engine.current_selection("Network").await.as_deref(),
                Some(expected)
            );
        }
        plane.reload().await.unwrap();
        assert_eq!(
            plane.state.load().router.network_ssid().as_deref(),
            Some("Mock-A")
        );
        assert_eq!(
            plane.state.load().dns.config().servers,
            vec!["192.0.2.54:53".parse().unwrap()]
        );
    }

    fn managed_text(policy: &str) -> String {
        format!(
            "#!MANAGED-CONFIG {MANAGED_URL}\n[General]\ndns-server = 192.0.2.53\n[Rule]\nFINAL,{policy}\n"
        )
    }

    fn seed_managed_cache(fixture: &Fixture, text: &str) {
        let path = crate::runtime::provider::remote_cache::cache_file(
            &fixture.directories.cache_dir,
            "managed-profile",
            MANAGED_URL,
        );
        crate::runtime::directories::ensure_private_directory(path.parent().unwrap()).unwrap();
        crate::runtime::provider::remote_cache::write_cache_atomic(&path, text.as_bytes()).unwrap();
    }

    async fn managed_cache(fixture: &Fixture) -> Vec<u8> {
        let reader = crate::runtime::provider::cache_generation::CacheRead::open(
            &fixture.directories.cache_dir,
        )
        .await
        .unwrap();
        std::fs::read(crate::runtime::provider::remote_cache::cache_file(
            &reader.root,
            "managed-profile",
            MANAGED_URL,
        ))
        .unwrap()
    }

    #[tokio::test]
    #[cfg(feature = "scripting")]
    async fn panels_fetch_loopback_urls_with_valid_ipv6_authority() {
        use crate::runtime::panel::PanelTrigger::Button;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for (bind, route_option) in [
            ("127.0.0.1:0", ""),
            ("[::1]:0", ""),
            ("[::1]:0", ",policy:'DIRECT'"),
            ("[::1]:0", ", 'policy-descriptor':'direct'"),
        ] {
            let fixture = Fixture::new();
            let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
            let address = listener.local_addr().unwrap();
            // Even a failed literal-host parse must not query an external resolver.
            let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let source = format!(
                "[General]\nipv6=true\ndns-server={}\n[Rule]\nFINAL,DIRECT\n\
                 [Panel]\nStatus=title=Waiting,script-name=report\n\
                 [Script]\nreport=type=generic,script-path=panel.js\n",
                dns.local_addr().unwrap(),
            );
            std::fs::write(&fixture.active, source).unwrap();
            let url = serde_json::to_string(&format!("http://{address}/probe?fixture=1")).unwrap();
            std::fs::write(
                fixture.root.join("panel.js"),
                format!(
                "$httpClient.get({{url:{url},timeout:1{route_option}}},function(error,response,data){{\
                 $done({{title:'Result',content:error||data,style:error?'error':'good'}});}});"
                ),
            )
            .unwrap();
            let plane = fixture.plane_with_default_listener(false).await;
            plane.attach_current_runtime();
            let exchange = async {
                let (mut stream, _) =
                    tokio::time::timeout(std::time::Duration::from_secs(3), listener.accept())
                        .await
                        .unwrap()
                        .unwrap();
                let mut request = Vec::new();
                while !request.windows(4).any(|part| part == b"\r\n\r\n") {
                    let mut buffer = [0; 1024];
                    let read = stream.read(&mut buffer).await.unwrap();
                    assert!(read > 0 && request.len() + read <= 16384);
                    request.extend_from_slice(&buffer[..read]);
                }
                let request = String::from_utf8(request).unwrap();
                assert!(request.starts_with("GET /probe?fixture=1 HTTP/1.1\r\n"));
                assert!(
                    request
                        .to_ascii_lowercase()
                        .contains(&format!("\r\nhost: {address}\r\n"))
                );
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nmock-body").await.unwrap();
            };
            let (result, ()) = tokio::join!(plane.refresh_panel("Status", Button), exchange);
            let result = result.unwrap();
            assert_eq!(result["panel"]["style"], "good", "{result}");
            assert_eq!(result["panel"]["content"], "mock-body");
            assert_eq!(result["panel"]["refreshing"], false);
            assert_eq!(plane.panels()["panels"][0]["content"], "mock-body");
        }
    }

    #[tokio::test]
    #[cfg(feature = "scripting")]
    async fn panels_use_generic_context_and_keep_successful_content_on_failure_and_reload() {
        use crate::runtime::panel::PanelTrigger::{AutoInterval, Button};
        let fixture = Fixture::new();
        let source = "[General]\ndns-server = 192.0.2.53\n[Rule]\nFINAL,DIRECT\n\
            [Panel]\nStatic = title=Static,content=Text\n\
            Dynamic = title=Initial,content=Fallback,script-name=report,update-interval=60\n\
            Manual = script-name=report\n\
            [Script]\nreport = type=generic,script-path=panel.js,argument=original\n";
        std::fs::write(&fixture.active, source).unwrap();
        std::fs::write(fixture.root.join("panel.js"), r#"
            if ($persistentStore.read('fail') === 'invalid') { $done({content:'missing title'}); }
            else if ($persistentStore.read('fail') === 'throw') { throw new Error('fixture failed'); }
            else {
                var count = Number($persistentStore.read('count') || '0') + 1;
                $persistentStore.write(String(count), 'count');
                $done({title:'Result',content:JSON.stringify({input:$input,trigger:$trigger,count,argument:$argument}),style:'good',icon:'bolt.fill','icon-color':'00AA11'});
            }
        "#).unwrap();
        let plane = fixture.plane_with_default_listener(false).await;
        plane.attach_current_runtime();
        let initial = plane.panels();
        assert_eq!(initial["panels"][0]["name"], "Static");
        assert_eq!(initial["panels"][1]["title"], "Initial");
        assert_eq!(initial["panels"][1]["refresh_due"], true);
        assert_eq!(initial["panels"][2]["refresh_due"], false);
        assert_eq!(
            plane.refresh_panel("Static", Button).await.unwrap()["panel"]["content"],
            "Text"
        );
        assert_eq!(
            plane.refresh_panel("Manual", AutoInterval).await.unwrap()["panel"]["title"],
            "Manual"
        );
        let first = plane.refresh_panel("Dynamic", AutoInterval).await.unwrap();
        assert_eq!(first["ok"], true);
        assert_eq!(first["panel"]["style"], "good");
        assert_eq!(first["panel"]["icon_color"], "00AA11");
        assert_eq!(first["panel"]["refresh_due"], false);
        assert_eq!(first["panel"]["refreshing"], false);
        assert!(first["panel"]["last_updated_at_unix"].as_u64().unwrap() > 0);
        let context: serde_json::Value =
            serde_json::from_str(first["panel"]["content"].as_str().unwrap()).unwrap();
        assert_eq!(
            context,
            serde_json::json!({"input":{"purpose":"panel","position":"policy-selection","panelName":"Dynamic"},"trigger":"auto-interval","count":1,"argument":"original"})
        );
        assert_eq!(
            plane.refresh_panel("Dynamic", AutoInterval).await.unwrap(),
            first
        );
        let second = plane.refresh_panel("Dynamic", Button).await.unwrap();
        let context: serde_json::Value =
            serde_json::from_str(second["panel"]["content"].as_str().unwrap()).unwrap();
        assert_eq!(context["count"], 2);
        assert_eq!(context["trigger"], "button");
        for failure in ["invalid", "throw"] {
            plane
                .current()
                .scripts
                .persistent_store()
                .write("fail", Some(failure))
                .unwrap();
            let failed = plane.refresh_panel("Dynamic", Button).await.unwrap();
            assert_eq!(failed["ok"], false);
            assert_eq!(failed["panel"]["content"], second["panel"]["content"]);
            assert_eq!(
                failed["panel"]["last_updated_at_unix"],
                second["panel"]["last_updated_at_unix"]
            );
            assert!(failed["panel"]["error"].as_str().is_some());
        }
        plane
            .current()
            .scripts
            .persistent_store()
            .write("fail", None)
            .unwrap();
        let recovered = plane.refresh_panel("Dynamic", Button).await.unwrap();
        assert_eq!(recovered["ok"], true);
        assert!(recovered["panel"]["error"].is_null());
        let retained = plane.current();
        plane.reload().await.unwrap();
        assert_eq!(
            plane.panels()["panels"][1]["content"],
            recovered["panel"]["content"]
        );
        assert_eq!(plane.panels()["panels"][1]["refresh_due"], false);
        std::fs::write(
            &fixture.active,
            source.replace("argument=original", "argument=changed"),
        )
        .unwrap();
        plane.reload().await.unwrap();
        assert_eq!(plane.panels()["panels"][1]["title"], "Initial");
        assert_eq!(plane.panels()["panels"][1]["refresh_due"], true);
        assert_eq!(retained.panels.views().len(), 3);
        let updated = plane.refresh_panel("Dynamic", Button).await.unwrap();
        let context: serde_json::Value =
            serde_json::from_str(updated["panel"]["content"].as_str().unwrap()).unwrap();
        assert_eq!(context["argument"], "changed");
        assert!(plane.refresh_panel("Missing", Button).await.is_err());
        let restarted = fixture.plane_with_default_listener(false).await;
        assert_eq!(restarted.panels()["panels"][1]["title"], "Initial");
        assert_eq!(restarted.panels()["panels"][1]["refresh_due"], true);
    }

    #[tokio::test]
    async fn reload_reads_edited_local_sets_and_retries_failed_local_resources() {
        let fixture = Fixture::new();
        let write = |name: &str, body: &str| std::fs::write(fixture.root.join(name), body).unwrap();
        write("local.list", "DOMAIN,a.example.test\n");
        write("hosts.txt", ".b.example.test\n");
        write("members.list", "A = http, 192.0.2.1, 80\n");
        std::fs::write(
            &fixture.active,
            "[Proxy Group]\nPP = select, policy-path=members.list\n\
            [Rule]\nRULE-SET,local.list,REJECT\nDOMAIN-SET,hosts.txt,REJECT\nFINAL,DIRECT\n",
        )
        .unwrap();
        let plane = fixture.plane().await;
        let kind = |host: &str| {
            let request = serde_json::from_value(serde_json::json!({
                "host": host, "port": 443, "protocol": "TCP"
            }))
            .unwrap();
            let plane = plane.clone();
            async move {
                plane
                    .explain_route(request)
                    .await
                    .unwrap()
                    .matched_rule
                    .kind
            }
        };
        let members = || plane.current().engine.table().groups["PP"].members.clone();
        assert_eq!(kind("a.example.test").await, "DOMAIN");
        assert_eq!(kind("x.b.example.test").await, "DOMAIN-SUFFIX");
        assert_eq!(members(), ["A"]);

        write("local.list", "DOMAIN,c.example.test\n");
        write("hosts.txt", ".d.example.test\n");
        write("members.list", "B = http, 192.0.2.2, 80\n");
        let reload = plane.reload().await.unwrap();
        assert_eq!(
            reload.classification,
            crate::runtime::ControlReloadClassification::HotApply
        );
        let mut fields: Vec<_> = reload
            .hot_applied
            .iter()
            .map(|c| c.field.as_str())
            .collect();
        fields.sort_unstable();
        assert_eq!(fields, ["snapshot.groups", "snapshot.rules"]);
        assert_eq!(
            plane.reload().await.unwrap().classification,
            crate::runtime::ControlReloadClassification::NoChange
        );
        // A comment in a set file changes line numbers but no rule.
        write("local.list", "# note\nDOMAIN,c.example.test\n");
        assert_eq!(
            plane.reload().await.unwrap().classification,
            crate::runtime::ControlReloadClassification::NoChange
        );
        assert_eq!(kind("a.example.test").await, "FINAL");
        assert_eq!(kind("c.example.test").await, "DOMAIN");
        assert_eq!(kind("x.b.example.test").await, "FINAL");
        assert_eq!(kind("x.d.example.test").await, "DOMAIN-SUFFIX");
        assert_eq!(members(), ["B"]);

        // A missing local set fails the reload; the next reload reads it again.
        let revision = plane.current().revision;
        std::fs::remove_file(fixture.root.join("local.list")).unwrap();
        assert!(plane.reload().await.is_err());
        assert_eq!(plane.current().revision, revision);
        write("local.list", "DOMAIN,e.example.test\n");
        plane.reload().await.unwrap();
        assert_eq!(kind("e.example.test").await, "DOMAIN");

        // A missing policy-path file empties the group until it is back.
        std::fs::remove_file(fixture.root.join("members.list")).unwrap();
        plane.reload().await.unwrap();
        assert!(members().is_empty());
        write("members.list", "C = http, 192.0.2.3, 80\n");
        plane.reload().await.unwrap();
        assert_eq!(members(), ["C"]);
    }

    #[tokio::test]
    #[cfg(feature = "scripting")]
    async fn invalid_panel_reference_rejects_reload_without_replacing_cached_content() {
        use crate::runtime::panel::PanelTrigger::Button;
        let fixture = Fixture::new();
        let source = "[Rule]\nFINAL,DIRECT\n[Panel]\nStatus = title=Initial,script-name=report\n[Script]\nreport = type=generic,script-path=panel.js\n";
        std::fs::write(fixture.root.join("panel.js"), "$done({title:'Result'});").unwrap();
        std::fs::write(&fixture.active, source).unwrap();
        let plane = fixture.plane_with_default_listener(false).await;
        plane.attach_current_runtime();
        plane.refresh_panel("Status", Button).await.unwrap();
        let revision = plane.current().revision;
        for invalid in [
            source.replace("script-name=report", "script-name=missing"),
            source.replace("type=generic", "type=event,event-name=notification"),
        ] {
            std::fs::write(&fixture.active, invalid).unwrap();
            assert!(plane.reload().await.is_err());
            assert_eq!(plane.current().revision, revision);
            assert_eq!(plane.panels()["panels"][0]["title"], "Result");
        }
        std::fs::write(
            &fixture.active,
            source.replace("title=Initial", "title=Changed"),
        )
        .unwrap();
        let preview = plane.preview_reload().await;
        assert!(preview.ok);
        assert_eq!(
            preview.classification,
            crate::runtime::ControlReloadClassification::HotApply
        );
        assert!(
            preview
                .hot_applied
                .iter()
                .any(|change| change.field == "snapshot.panels")
        );
        let reload = plane.reload().await.unwrap();
        assert_eq!(
            reload.classification,
            crate::runtime::ControlReloadClassification::HotApply
        );
        assert_eq!(plane.panels()["panels"][0]["title"], "Changed");
    }

    #[tokio::test]
    async fn rule_notifications_only_follow_used_rules_and_share_set_throttling() {
        let fixture = Fixture::new();
        std::fs::write(fixture.root.join("notify.js"), "$done();").unwrap();
        std::fs::write(
            &fixture.active,
            "[General]\nskip-proxy = skipped.example.test\n\
             [Script]\nNotify = type=event,event-name=notification,script-path=notify.js\n\
             [Ruleset Pair]\nDOMAIN,a.example.test\nDOMAIN,b.example.test\n\
             [Rule]\n\
             DOMAIN,pre.example.test,REJECT,pre-matching,notification-text=Pre\n\
             RULE-SET,Pair,REJECT,notification-text=Set matched\n\
             DOMAIN,c.example.test,REJECT,notification-text=Other\n\
             FINAL,REJECT,notification-text=Final\n",
        )
        .unwrap();
        let plane = fixture.plane_with_default_listener(false).await;
        plane.attach_current_runtime();
        let mut script_events = plane.take_script_events();
        let snapshot = plane.current();
        let meta = |host: &str| crate::runtime::router::RequestMeta {
            host: host.into(),
            port: 443,
            ..Default::default()
        };
        let explained = snapshot.router.match_detail(&meta("a.example.test"), None);
        assert_eq!(explained.policy, "REJECT");
        assert!(
            plane
                .events
                .snapshot(0, 100, Some("rule.notification"))
                .events
                .is_empty()
        );
        let fork = snapshot.router.fork_proxy_editor_context();
        fork.record_rule_use(&fork.match_detail(&meta("a.example.test"), None));
        assert!(
            plane
                .events
                .snapshot(0, 100, Some("rule.notification"))
                .events
                .is_empty()
        );
        for host in [
            "a.example.test",
            "b.example.test",
            "a.example.test",
            "c.example.test",
            "other.example.test",
            "pre.example.test",
        ] {
            let route = crate::runtime::inbound::resolve_policy_meta(
                &snapshot.general,
                &snapshot.router,
                &snapshot.dns,
                &snapshot.geoip,
                meta(host),
            )
            .await;
            assert_eq!(route.policy, "REJECT");
        }
        let notifications = plane.events.snapshot(0, 100, Some("rule.notification"));
        assert_eq!(notifications.events.len(), 4);
        for (event, body) in
            notifications
                .events
                .iter()
                .zip(["Set matched", "Other", "Final", "Pre"])
        {
            assert_eq!(event.category, "rule");
            assert_eq!(event.data["body"], body);
            assert_eq!(event.data["title"], "Rule matched");
            assert_eq!(event.data["subtitle"], "");
            assert!(
                event.data["identifier"]
                    .as_str()
                    .unwrap()
                    .starts_with("spike-rule-")
            );
            let queued = script_events.try_recv().unwrap();
            assert_eq!(queued.name, "notification");
            assert_eq!(queued.data, event.data);
        }
        assert!(script_events.try_recv().is_err());
        let parent_rule = notifications.events[0].data["rule"].as_str().unwrap();
        assert!(parent_rule.starts_with("RULE-SET,Pair,REJECT"));
        assert_eq!(
            snapshot
                .router
                .rule_declaration_usage()
                .map(|(_, hits)| hits)
                .sum::<u64>(),
            6
        );
        let skipped = crate::runtime::inbound::resolve_policy_meta(
            &snapshot.general,
            &snapshot.router,
            &snapshot.dns,
            &snapshot.geoip,
            meta("skipped.example.test"),
        )
        .await;
        assert_eq!(skipped.rule, "SKIP-PROXY");
        assert_eq!(
            plane
                .events
                .snapshot(0, 100, Some("rule.notification"))
                .events
                .len(),
            4
        );

        snapshot
            .router
            .set_outbound_mode(crate::runtime::OutboundMode::Direct, None);
        let direct = snapshot.router.match_detail(&meta("c.example.test"), None);
        snapshot.router.record_rule_use(&direct);
        assert_eq!(direct.policy, "DIRECT");
        assert_eq!(
            plane
                .events
                .snapshot(0, 100, Some("rule.notification"))
                .events
                .len(),
            4
        );
        snapshot
            .router
            .set_outbound_mode(crate::runtime::OutboundMode::Rule, None);
        snapshot.router.replace_temporary_rules(
            vec![crate::runtime::router::TemporaryRuleEntry {
                id: 1,
                rule: "DOMAIN,temp.example.test,REJECT,notification-text=Temporary,notification-interval=0".into(),
            }], 2, &snapshot.profile,
        ).unwrap();
        for _ in 0..2 {
            let detail = snapshot
                .router
                .match_detail(&meta("temp.example.test"), None);
            snapshot.router.record_rule_use(&detail);
        }
        assert_eq!(
            plane
                .events
                .snapshot(0, 100, Some("rule.notification"))
                .events
                .len(),
            6
        );
        drop(snapshot);
        drop(script_events);
        drop(plane);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bundled_geodata_survives_reload_and_guards_draft_source_changes() {
        let fixture = Fixture::new();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/fixtures");
        let country = fixture.root.join("Bundled-Country.mmdb");
        let asn = fixture.root.join("Bundled-ASN.mmdb");
        let country_bytes = std::fs::read(fixtures.join("GeoLite2-Country-Test.mmdb")).unwrap();
        let asn_bytes = std::fs::read(fixtures.join("GeoLite2-ASN-Test.mmdb")).unwrap();
        std::fs::write(&country, &country_bytes).unwrap();
        std::fs::write(&asn, &asn_bytes).unwrap();
        let bundled = crate::runtime::BundledGeodata {
            country: Some(country.clone()),
            asn: Some(asn.clone()),
        };
        let plane = fixture.plane_with_bundled(&bundled, false).await;
        assert_eq!(plane.bundled_geodata, bundled);
        let retained = plane.current();
        assert!(retained.geoip.loaded());
        assert!(retained.geoip.asn_database_info().is_some());
        plane.reload().await.unwrap();
        assert_eq!(plane.current().geoip.bundled(), &bundled);
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, plane.current().revision)
            .await
            .unwrap();
        let mut storage = draft_storage(&fixture);
        let definition = crate::profile::parse_proxy_definition("direct").unwrap();
        let draft = EditorControl::new(&plane)
            .build_editor_draft_configuration(inputs, &definition, storage.lease().unwrap())
            .await
            .unwrap();
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .unwrap();
        std::fs::write(&country, &asn_bytes).unwrap();
        assert!(
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&draft)
                .await
                .is_err()
        );
        assert_eq!(
            draft.snapshot.geoip.database_info().unwrap().0,
            "GeoLite2-Country"
        );
        assert_eq!(
            retained.geoip.database_info().unwrap().0,
            "GeoLite2-Country"
        );
        std::fs::write(&country, &country_bytes).unwrap();
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .unwrap();
        std::fs::write(
            crate::runtime::geoip::db_path(&fixture.directories.cache_dir),
            &country_bytes,
        )
        .unwrap();
        assert!(
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&draft)
                .await
                .is_err()
        );
        drop(draft);
        storage.cleanup().unwrap();
        assert_eq!(std::fs::read(&country).unwrap(), country_bytes);
        assert_eq!(std::fs::read(&asn).unwrap(), asn_bytes);
    }

    #[tokio::test]
    async fn compatible_metrics_read_shared_counters_and_only_active_bans() {
        use std::time::{Duration, Instant};

        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let connection = plane
            .conn_log
            .start(
                "127.0.0.1:10000".into(),
                "example.test".into(),
                443,
                "Mock \\\"Policy\nNext".into(),
                "connect",
            )
            .await;
        connection.activity_marker().add_upload_bytes(12);
        connection.activity_marker().add_download_bytes(34);
        {
            let mut tracker = plane.security_bans.lock().unwrap();
            let expired = Instant::now() - Duration::from_secs(601);
            for _ in 0..5 {
                tracker.record_failure("192.0.2.4".parse().unwrap(), expired);
                tracker.record_failure("192.0.2.5".parse().unwrap(), Instant::now());
            }
        }
        let native = plane.metrics().await;
        let text = plane.surge_metrics().await;
        for name in [
            "surge_build_info",
            "surge_uptime_seconds",
            "surge_memory_bytes",
            "surge_active_requests",
            "surge_dns_cache_entries",
            "surge_active_bans",
        ] {
            assert!(text.contains(&format!("# TYPE {name} gauge\n")), "{text}");
        }
        assert!(text.contains("spike_build_info{"));
        assert!(text.contains("surge_active_requests 1\n"));
        assert!(text.contains("surge_active_bans 1\n"));
        assert!(text.contains(&format!(
            "surge_dns_cache_entries {}\n",
            native.dns.cache_entries
        )));
        assert!(
            text.contains(
                "surge_policy_out_bytes_total{policy=\"Mock \\\\\\\"Policy\\nNext\"} 12\n"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "surge_policy_in_bytes_total{policy=\"Mock \\\\\\\"Policy\\nNext\"} 34\n"
            ),
            "{text}"
        );
        assert!(!text.contains("192.0.2."));
        plane.security_bans.lock().unwrap().clear_all();
        let script = plane
            .call_surge_http_api("GET", "/v1/metrics", serde_json::json!({}))
            .await
            .unwrap();
        assert!(script.as_str().unwrap().contains("surge_active_bans 0\n"));
        let without_memory = crate::runtime::control::api::compatible_prometheus_metrics(
            &native,
            None,
            0,
            &Default::default(),
        );
        assert!(
            !without_memory
                .lines()
                .any(|line| line.starts_with("surge_memory_bytes "))
        );
    }

    #[tokio::test]
    #[cfg(target_os = "macos")]
    async fn physical_tcp_interface_totals_survive_reload_and_profile_switch_not_restart() {
        use spike_transport::PhysicalTrafficSnapshot;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let fixture = Fixture::new();
        let plane = fixture.plane_with_default_listener(false).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let retained = plane.current();
        let mut stream = retained
            .engine
            .dial("DIRECT", "127.0.0.1", port)
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        stream.write_all(b"first").await.unwrap();
        let mut payload = [0; 5];
        peer.read_exact(&mut payload).await.unwrap();
        peer.write_all(&payload).await.unwrap();
        stream.read_exact(&mut payload).await.unwrap();
        let first = plane
            .conn_log
            .runtime_metrics()
            .interface_traffic_snapshot();
        assert_eq!(
            first.interfaces,
            vec![(
                "lo0".into(),
                PhysicalTrafficSnapshot {
                    received_bytes: 5,
                    sent_bytes: 5
                }
            )]
        );
        assert_eq!(first.unattributed, PhysicalTrafficSnapshot::default());
        let text = plane.surge_metrics().await;
        assert!(text.contains("surge_interface_in_bytes_total{interface=\"lo0\"} 5\n"));
        assert!(text.contains("surge_interface_out_bytes_total{interface=\"lo0\"} 5\n"));
        let script = plane
            .call_surge_http_api("GET", "/v1/metrics", serde_json::json!({}))
            .await
            .unwrap();
        assert!(
            script
                .as_str()
                .unwrap()
                .contains("surge_interface_out_bytes_total{interface=\"lo0\"} 5\n")
        );

        plane.reload().await.unwrap();
        assert!(!Arc::ptr_eq(&retained, &plane.current()));
        stream.write_all(b"second").await.unwrap();
        let mut payload = [0; 6];
        peer.read_exact(&mut payload).await.unwrap();
        peer.write_all(&payload).await.unwrap();
        stream.read_exact(&mut payload).await.unwrap();
        let expected = plane
            .conn_log
            .runtime_metrics()
            .interface_traffic_snapshot();
        assert_eq!(
            expected.interfaces[0].1,
            PhysicalTrafficSnapshot {
                received_bytes: 11,
                sent_bytes: 11
            }
        );
        drop(stream);
        assert_eq!(peer.read(&mut payload).await.unwrap(), 0);
        plane.switch_named_profile("Edited").await.unwrap();
        assert_eq!(
            plane
                .conn_log
                .runtime_metrics()
                .interface_traffic_snapshot(),
            expected
        );
        let restarted = fixture.plane_with_default_listener(false).await;
        assert!(
            restarted
                .conn_log
                .runtime_metrics()
                .interface_traffic_snapshot()
                .interfaces
                .is_empty()
        );
        assert!(
            !restarted
                .surge_metrics()
                .await
                .lines()
                .any(|line| line.starts_with("surge_interface_in_bytes_total{"))
        );
    }

    #[tokio::test]
    async fn process_policy_totals_survive_reload_and_profile_switch_but_not_a_new_engine() {
        let fixture = Fixture::new();
        let plane = fixture.plane_with_default_listener(false).await;
        let connection = plane
            .conn_log
            .start(
                "127.0.0.1:10000".into(),
                "example.test".into(),
                443,
                "DIRECT".into(),
                "connect",
            )
            .await;
        connection.activity_marker().add_upload_bytes(10);
        connection.activity_marker().add_download_bytes(20);
        let expected = vec![crate::runtime::ControlTrafficRank {
            label: "DIRECT".into(),
            upload_bytes: 10,
            download_bytes: 20,
        }];
        assert_eq!(plane.metrics().await.policy_traffic_totals, expected);
        let retained = plane.current();
        plane.reload().await.unwrap();
        assert!(!Arc::ptr_eq(&retained, &plane.current()));
        assert_eq!(plane.metrics().await.policy_traffic_totals, expected);
        plane.conn_log.finish(connection.id(), true, None).await;
        assert_eq!(plane.metrics().await.policy_traffic_totals, expected);
        plane.switch_named_profile("Edited").await.unwrap();
        assert!(plane.current_stores().is_profile(&fixture.edited).await);
        assert_eq!(plane.metrics().await.policy_traffic_totals, expected);
        let mut legacy = serde_json::to_value(plane.metrics().await).unwrap();
        legacy
            .as_object_mut()
            .unwrap()
            .remove("policy_traffic_totals");
        assert!(
            serde_json::from_value::<crate::runtime::ControlMetrics>(legacy)
                .unwrap()
                .policy_traffic_totals
                .is_empty()
        );
        let restarted = fixture.plane_with_default_listener(false).await;
        assert!(restarted.metrics().await.policy_traffic_totals.is_empty());
    }

    #[tokio::test]
    async fn reload_releases_transports_pooled_by_a_retained_snapshot() {
        use crate::runtime::outbound::snell::v6::{Mode, reuse};
        use crate::runtime::stream::AnyStream;
        use spike_snell::v6::SnellV6Client;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        const PSK: &[u8] = b"retained-snapshot-psk";
        let fixture = Fixture::new();
        let plane = fixture.plane_with_default_listener(false).await;
        // A live client connection holds its accept-time snapshot.
        let retained = plane.current();
        let scope = format!("{:p}:Proxy", &*retained.engine);
        let client = SnellV6Client::new(PSK.to_vec(), Vec::new(), Mode::Default);
        let (local, remote) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            spike_snell::test_support::serve_reuse_session(
                AnyStream::new(remote),
                PSK,
                Mode::Default,
                1,
            )
            .await
            .unwrap()
        });
        let mut stream = reuse::dial_reused(
            client.clone(),
            &scope,
            "snell.example.test",
            4400,
            reuse::V6Target {
                host: "target.example.test",
                port: 443,
                deadline: std::time::Duration::from_secs(5),
            },
            |_| None,
            || async move { Ok(AnyStream::new(local)) },
        )
        .await
        .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut echo = [0; 4];
        stream.read_exact(&mut echo).await.unwrap();
        stream.shutdown().await.unwrap();
        let _ = stream.read_to_end(&mut Vec::new()).await;
        drop(stream);
        assert_eq!(
            reuse::ready_session_count(&client, &scope, "snell.example.test", 4400),
            1
        );

        plane.reload().await.unwrap();

        assert_eq!(
            reuse::ready_session_count(&client, &scope, "snell.example.test", 4400),
            0
        );
        assert_eq!(server.await.unwrap(), 1);
        drop(retained);
    }

    #[tokio::test]
    async fn managed_update_publishes_cache_only_with_valid_snapshot() {
        let fixture = Fixture::new();
        let original = managed_text("DIRECT");
        std::fs::write(&fixture.active, &original).unwrap();
        seed_managed_cache(&fixture, &original);
        let plane = fixture.plane_with_default_listener(false).await;
        let retained = plane.current();
        let _lock = plane.reload_lock.lock().await;
        let invalid = managed_text("Missing");
        assert!(
            plane
                .apply_managed_profile_download_locked(&fixture.active, MANAGED_URL, &invalid,)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), original);
        assert_eq!(managed_cache(&fixture).await, original.as_bytes());
        assert_eq!(plane.current().revision, 7);

        let updated = managed_text("REJECT");
        assert!(
            plane
                .apply_managed_profile_download_locked(&fixture.active, MANAGED_URL, &updated,)
                .await
                .unwrap()
        );
        assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), updated);
        assert_eq!(managed_cache(&fixture).await, updated.as_bytes());
        assert_eq!(plane.current().revision, 8);
        assert_eq!(retained.revision, 7);
        assert!(plane.current().profile.sections.iter().any(|section| {
            section.name == "Rule" && section.entries.iter().any(|entry| {
                matches!(entry, crate::profile::Entry::List { value, .. } if value == "FINAL,REJECT")
            })
        }));
        plane
            .reload_snapshot_locked(false, false, false)
            .await
            .unwrap();
        assert_eq!(managed_cache(&fixture).await, updated.as_bytes());
    }

    #[tokio::test]
    async fn managed_cache_staging_is_abandoned_when_snapshot_load_fails() {
        let fixture = Fixture::new();
        let original = managed_text("DIRECT");
        std::fs::write(&fixture.active, &original).unwrap();
        seed_managed_cache(&fixture, &original);
        let plane = fixture.plane_with_default_listener(false).await;
        let _lock = plane.reload_lock.lock().await;
        plane
            .reload_snapshot_locked(false, false, false)
            .await
            .unwrap();
        let pointer = fixture.directories.cache_dir.join("remote-cache.json");
        let previous_pointer = std::fs::read(&pointer).unwrap();
        let invalid = managed_text("Missing");
        std::fs::write(&fixture.active, &invalid).unwrap();
        assert!(
            plane
                .reload_managed_profile_locked(&fixture.active, MANAGED_URL, &invalid,)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(&pointer).unwrap(), previous_pointer);
        assert_eq!(managed_cache(&fixture).await, original.as_bytes());
        assert_eq!(plane.current().revision, 8);
    }

    #[tokio::test]
    async fn managed_update_restores_root_when_cache_preparation_fails_and_can_retry() {
        let fixture = Fixture::new();
        let original = managed_text("DIRECT");
        let updated = managed_text("REJECT");
        std::fs::write(&fixture.active, &original).unwrap();
        std::fs::write(&fixture.edited, &updated).unwrap();
        seed_managed_cache(&fixture, &original);
        let plane = fixture.plane_with_default_listener(false).await;
        let _lock = plane.reload_lock.lock().await;
        plane
            .validate_profile_candidate_locked(&fixture.edited, None)
            .await
            .unwrap();

        let obstacle = fixture.directories.cache_dir.join("remote-generations");
        std::fs::write(&obstacle, b"mock cache obstacle").unwrap();
        let error = plane
            .apply_managed_profile_download_locked(&fixture.active, MANAGED_URL, &updated)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("remote-generations"));
        assert_eq!(std::fs::read(&obstacle).unwrap(), b"mock cache obstacle");
        assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), original);
        assert_eq!(managed_cache(&fixture).await, original.as_bytes());
        assert_eq!(plane.current().revision, 7);
        assert!(
            !fixture
                .directories
                .cache_dir
                .join("remote-cache.json")
                .exists()
        );

        std::fs::remove_file(&obstacle).unwrap();
        assert!(
            plane
                .apply_managed_profile_download_locked(&fixture.active, MANAGED_URL, &updated,)
                .await
                .unwrap()
        );
        assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), updated);
        assert_eq!(managed_cache(&fixture).await, updated.as_bytes());
        assert_eq!(plane.current().revision, 8);
    }

    #[tokio::test]
    async fn managed_refresh_uses_the_instance_cache() {
        let fixture = Fixture::new();
        std::fs::write(&fixture.active, managed_text("DIRECT")).unwrap();
        let updated = managed_text("REJECT");
        seed_managed_cache(&fixture, &updated);
        let plane = fixture.plane_with_default_listener(false).await;
        assert!(plane.refresh_managed_profile(false).await.unwrap());
        assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), updated);
        assert_eq!(managed_cache(&fixture).await, updated.as_bytes());
        assert_eq!(plane.current().revision, 8);
    }

    #[tokio::test]
    async fn managed_update_preserves_nested_resources_and_parameterized_modules() {
        use crate::runtime::provider::{cache_generation::CacheRead, remote_cache};
        use crate::runtime::router::RequestMeta;

        let fixture = Fixture::new();
        let include = "https://profiles.example.test/nodes";
        let nested = "https://profiles.example.test/nested";
        let rules = "https://resources.example.test/rules";
        let resources = [
            ("include", include, format!("[Proxy]\n#!include {nested}\n")),
            ("include", nested, "[Proxy]\nCached = direct\n".to_owned()),
            (
                "ruleset",
                rules,
                "DOMAIN,resource.example.test\n".to_owned(),
            ),
        ];
        for (namespace, url, text) in &resources {
            let path = remote_cache::cache_file(&fixture.directories.cache_dir, namespace, url);
            crate::runtime::directories::ensure_private_directory(path.parent().unwrap()).unwrap();
            remote_cache::write_cache_atomic(&path, text.as_bytes()).unwrap();
        }
        let module = fixture.root.join("Overrides.sgmodule");
        let module_text = "#!arguments=host=default.example.test\n[Rule]\nDOMAIN,%host%,REJECT\n";
        std::fs::write(&module, module_text).unwrap();
        let text = |policy: &str| {
            format!(
                "#!MANAGED-CONFIG {MANAGED_URL}\n[General]\ndns-server = 192.0.2.53\n\
            [Proxy]\n#!include {include}\n[Module]\n\
            Overrides = Overrides.sgmodule,host=module.example.test\n[Rule]\n\
            RULE-SET,{rules},REJECT\nDOMAIN,root.example.test,{policy}\nFINAL,Cached\n"
            )
        };
        let original = text("DIRECT");
        std::fs::write(&fixture.active, &original).unwrap();
        seed_managed_cache(&fixture, &original);
        let plane = fixture.plane_with_default_listener(false).await;
        let retained = plane.current();
        let policy = |snapshot: &RuntimeSnapshot, host: &str| {
            snapshot.router.match_policy(&RequestMeta {
                host: host.to_owned(),
                port: 443,
                ..Default::default()
            })
        };
        let _lock = plane.reload_lock.lock().await;
        assert!(
            plane
                .apply_managed_profile_download_locked(
                    &fixture.active,
                    MANAGED_URL,
                    &text("Missing"),
                )
                .await
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), original);
        assert_eq!(managed_cache(&fixture).await, original.as_bytes());
        assert_eq!(plane.current().revision, 7);
        assert_eq!(policy(&plane.current(), "root.example.test"), "DIRECT");

        let updated = text("REJECT");
        assert!(
            plane
                .apply_managed_profile_download_locked(&fixture.active, MANAGED_URL, &updated,)
                .await
                .unwrap()
        );
        assert_eq!(plane.current().revision, 8);
        assert_eq!(policy(&retained, "root.example.test"), "DIRECT");
        for snapshot in [Arc::clone(&plane.current()), fixture.snapshot(9).await] {
            assert_eq!(policy(&snapshot, "root.example.test"), "REJECT");
            assert_eq!(policy(&snapshot, "module.example.test"), "REJECT");
            assert_eq!(policy(&snapshot, "resource.example.test"), "REJECT");
            assert_eq!(policy(&snapshot, "default.example.test"), "Cached");
            assert_eq!(policy(&snapshot, "unmatched.example.test"), "Cached");
            assert!(snapshot.engine.table().has_policy("Cached"));
        }
        assert_eq!(std::fs::read_to_string(&module).unwrap(), module_text);
        assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), updated);
        assert_eq!(managed_cache(&fixture).await, updated.as_bytes());
        let reader = CacheRead::open(&fixture.directories.cache_dir)
            .await
            .unwrap();
        for (namespace, url, text) in &resources {
            assert_eq!(
                std::fs::read(remote_cache::cache_file(&reader.root, namespace, url)).unwrap(),
                text.as_bytes()
            );
        }
    }

    #[tokio::test]
    async fn module_inventory_reports_lines_loaded_with_declaration_arguments() {
        let fixture = Fixture::new();
        let module = fixture.root.join("Overrides.sgmodule");
        let module_text = "#!name=Overrides\n#!arguments=host:default.example.test\n[Rule]\nDOMAIN,{{{host}}},REJECT\n";
        std::fs::write(&module, module_text).unwrap();
        std::fs::write(
            &fixture.active,
            "[General]\ndns-server = 192.0.2.53\n[Module]\n\
            Overrides = Overrides.sgmodule,host=module.example.test\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let plane = fixture.plane_with_default_listener(false).await;
        let listing = plane.list_modules().unwrap();
        let entry = listing["modules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|module| module["name"] == "Overrides")
            .unwrap();
        assert_eq!(entry["type"], "local");
        assert_eq!(entry["argument_names"], serde_json::json!(["host"]));
        assert_eq!(
            entry["sections"],
            serde_json::json!([{"name": "Rule", "lines": ["DOMAIN,module.example.test,REJECT"]}])
        );
        assert!(entry.get("text").is_none());
        let detail = plane.module_detail("Overrides", Some("local")).unwrap();
        assert_eq!(detail["module"]["text"], module_text);
        assert!(plane.module_detail("Overrides", Some("installed")).is_err());
        assert!(plane.module_detail("Missing", None).is_err());
    }

    #[tokio::test]
    async fn route_explanation_reports_rule_source_and_set_entries_innermost_first() {
        let fixture = Fixture::new();
        std::fs::write(
            fixture.root.join("Blocks.sgmodule"),
            "#!name=Blocks\n[Rule]\nDOMAIN,module.example.test,REJECT\n",
        )
        .unwrap();
        std::fs::write(
            fixture.root.join("outer.list"),
            "# outer\nRULE-SET,inner.list\nDOMAIN,outer.example.test\n",
        )
        .unwrap();
        std::fs::write(
            fixture.root.join("inner.list"),
            "# inner\nDOMAIN-SET,hosts.txt\n",
        )
        .unwrap();
        std::fs::write(
            fixture.root.join("hosts.txt"),
            "# hosts\n\n.deep.example.test\n",
        )
        .unwrap();
        std::fs::write(
            &fixture.active,
            "[General]\ndns-server = 192.0.2.53\n[Module]\nBlocks = Blocks.sgmodule\n\
            [Rule]\nDOMAIN,profile.example.test,DIRECT\nRULE-SET,outer.list,REJECT\n\
            RULE-SET,Inline,DIRECT\nFINAL,DIRECT\n[Ruleset Inline]\nDOMAIN,inline.example.test\n",
        )
        .unwrap();
        let plane = fixture.plane().await;
        let explain = |host: &str| {
            let request = serde_json::from_value(serde_json::json!({
                "host": host, "port": 443, "protocol": "TCP"
            }))
            .unwrap();
            let plane = plane.clone();
            async move { plane.explain_route(request).await.unwrap().matched_rule }
        };
        let active = fixture.active.display().to_string();

        let source = explain("profile.example.test").await.source.unwrap();
        assert_eq!(source.kind, "profile");
        assert_eq!(source.file.as_deref(), Some(active.as_str()));
        assert_eq!(source.line, 6);
        assert!(source.sets.is_empty());

        let source = explain("module.example.test").await.source.unwrap();
        assert_eq!(source.kind, "module");
        assert_eq!(source.module.as_deref(), Some("Blocks"));
        assert_eq!(source.file, None);
        assert_eq!(source.line, 3);

        let source = explain("a.deep.example.test").await.source.unwrap();
        assert_eq!((source.kind.as_str(), source.line), ("profile", 7));
        let sets = source
            .sets
            .iter()
            .map(|set| {
                (
                    set.set_type.as_str(),
                    set.source.as_str(),
                    set.line,
                    set.entry.as_str(),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            sets,
            [
                ("DOMAIN-SET", "hosts.txt", Some(3), ".deep.example.test"),
                ("RULE-SET", "inner.list", Some(2), "DOMAIN-SET,hosts.txt"),
                ("RULE-SET", "outer.list", Some(2), "RULE-SET,inner.list"),
            ]
        );

        let source = explain("outer.example.test").await.source.unwrap();
        assert_eq!(source.sets.len(), 1);
        assert_eq!(source.sets[0].line, Some(3));
        assert_eq!(source.sets[0].entry, "DOMAIN,outer.example.test");

        let source = explain("inline.example.test").await.source.unwrap();
        assert_eq!(source.line, 8);
        assert_eq!(source.sets[0].source, "Inline");
        assert_eq!(source.sets[0].entry, "DOMAIN,inline.example.test");

        assert!(
            explain("final.example.test")
                .await
                .source
                .is_some_and(|source| source.sets.is_empty())
        );
    }

    #[tokio::test]
    async fn geodata_status_reads_active_metadata_without_refreshing() {
        let fixture = Fixture::new();
        std::fs::write(&fixture.active, "[General]\ndns-server = 192.0.2.53\ngeoip-maxmind-url = https://country.example.test/database.mmdb\ndisable-geoip-db-auto-update = true\n[Rule]\nFINAL,DIRECT\n").unwrap();
        let cache = crate::runtime::geoip::db_path(&fixture.directories.cache_dir);
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/fixtures/GeoLite2-Country-Test.mmdb");
        std::fs::copy(source, &cache).unwrap();
        let before = std::fs::read(&cache).unwrap();
        let profile = std::fs::read(&fixture.active).unwrap();
        let modified = std::fs::metadata(&cache).unwrap().modified().unwrap();
        let plane = fixture.plane().await;
        let status = plane.status();
        assert_eq!(status.revision, Some(7));
        assert!(status.geoip_loaded);
        let geodata = status.geodata.unwrap();
        assert!(!geodata.automatic_updates);
        assert!(geodata.country.loaded);
        assert!(geodata.country.update_source_configured);
        assert_eq!(
            geodata.country.database_type.as_deref(),
            Some("GeoLite2-Country")
        );
        assert_eq!(
            geodata.country.cache_modified_unix,
            Some(
                modified
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
            )
        );
        assert!(!geodata.asn.loaded);
        assert!(!geodata.asn.update_source_configured);
        assert_eq!(std::fs::read(&cache).unwrap(), before);
        assert_eq!(std::fs::read(&fixture.active).unwrap(), profile);
        assert_eq!(
            std::fs::metadata(&cache).unwrap().modified().unwrap(),
            modified
        );
        assert_eq!(plane.current().revision, 7);
    }

    #[tokio::test]
    async fn geodata_manual_update_does_not_require_automatic_updates() {
        for (database, key) in [
            (
                crate::runtime::ControlGeodataDatabase::Country,
                "geoip-maxmind-url",
            ),
            (
                crate::runtime::ControlGeodataDatabase::Asn,
                "asn-maxmind-url",
            ),
        ] {
            for disabled in [false, true] {
                let fixture = Fixture::new();
                let source = format!(
                    "[General]\nmixed-port=0\n{key}=file:///mock.mmdb\ndisable-geoip-db-auto-update={disabled}\n[Rule]\nFINAL,DIRECT\n"
                );
                std::fs::write(&fixture.active, &source).unwrap();
                let plane = fixture.plane().await;
                let baseline = plane.current();
                let stores = plane.current_stores();
                let refresh = plane.provider_refresh_status();
                let error = plane.update_geodata(database).await.unwrap_err();
                assert!(format!("{error:#}").contains("update selected geodata database"));
                assert!(Arc::ptr_eq(&plane.current(), &baseline));
                assert!(Arc::ptr_eq(&plane.current_stores(), &stores));
                assert_eq!(plane.provider_refresh_status(), refresh);
                assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), source);
                assert!(!crate::runtime::geoip::db_path(&fixture.directories.cache_dir).exists());
                assert!(
                    !crate::runtime::geoip::asn_db_path(&fixture.directories.cache_dir).exists()
                );
            }
        }
    }

    #[tokio::test]
    async fn geodata_manual_update_rejects_a_stale_profile_before_download() {
        let fixture = Fixture::new();
        std::fs::write(
            &fixture.active,
            "[General]\nmixed-port=0\ngeoip-maxmind-url=file:///mock.mmdb\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let plane = fixture.plane().await;
        let baseline = plane.current();
        let stale = fixture.root.join("Other.conf");
        for database in [
            crate::runtime::ControlGeodataDatabase::Country,
            crate::runtime::ControlGeodataDatabase::Asn,
        ] {
            let error = plane
                .update_geodata_if_profile_matches(database, Some(&stale))
                .await
                .unwrap_err();
            assert!(error.to_string().contains("Active configuration changed"));
            assert!(!format!("{error:#}").contains("update selected geodata database"));
            assert!(Arc::ptr_eq(&plane.current(), &baseline));
        }
        let error = plane
            .update_geodata_if_profile_matches(
                crate::runtime::ControlGeodataDatabase::Country,
                Some(&fixture.active),
            )
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("update selected geodata database"));
        assert!(Arc::ptr_eq(&plane.current(), &baseline));
    }

    #[tokio::test]
    async fn geodata_manual_update_rejects_missing_source() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let baseline = plane.current();
        for database in [
            crate::runtime::ControlGeodataDatabase::Country,
            crate::runtime::ControlGeodataDatabase::Asn,
        ] {
            let error = plane.update_geodata(database).await.unwrap_err();
            assert!(error.to_string().contains("source is not configured"));
        }
        assert!(Arc::ptr_eq(&plane.current(), &baseline));
    }

    #[tokio::test]
    async fn provider_readiness_uses_item_outcomes_without_scheduled_refresh() {
        use crate::runtime::ControlReadinessStatus::{Degraded, Ready};
        let fixture = Fixture::new();
        std::fs::write(&fixture.active, "[General]\nmixed-port=0\n[Rule]\nRULE-SET,Mock-A.rules,DIRECT\nRULE-SET,Mock-B.rules,DIRECT\nFINAL,DIRECT\n").unwrap();
        for name in ["Mock-A.rules", "Mock-B.rules"] {
            std::fs::write(fixture.root.join(name), "DOMAIN,example.test\n").unwrap();
        }
        let plane = fixture.plane().await;
        assert!(!plane.provider_refresh_status().enabled);
        let rows = plane.list_providers().providers;
        let id = &rows[0].id;
        let provider_check = || {
            plane
                .readiness()
                .checks
                .into_iter()
                .find(|check| check.name == "providers")
                .unwrap()
        };
        plane.provider_items.finish(id, Some("Mock failure".into()));
        plane.provider_refresh_state.record_failure();
        assert_eq!(provider_check().status, Degraded);
        assert_eq!(
            (provider_check().active, provider_check().expected),
            (Some(1), Some(2))
        );
        plane
            .force_refresh_providers_request_with_progress(Some(id), None, false)
            .await
            .unwrap();
        assert!(plane.provider_items.get(id).last_error.is_none());
        // Scheduler history is independent of the resources' current health.
        plane.provider_refresh_state.record_failure();
        assert!(plane.provider_refresh_status().consecutive_failures > 0);
        assert_eq!(provider_check().status, Ready);
        plane.provider_items.finish(id, Some("Mock failure".into()));
        plane.reload().await.unwrap();
        assert_eq!(
            provider_check().status,
            Ready,
            "a successful local reload clears its item error"
        );
        assert!(plane.provider_refresh_status().consecutive_failures > 0);
        let missing = &rows[1];
        std::fs::remove_file(&missing.source).unwrap();
        assert_eq!(provider_check().reason, "provider_resources_missing");
        let error = plane.reload().await.unwrap_err();
        assert_eq!(
            provider_check().reason,
            "provider_refresh_failed",
            "{error:#}"
        );
        assert_eq!(provider_check().active, Some(1));
        assert!(plane.provider_items.get(id).last_error.is_none());
        plane.provider_items.phase(
            &missing.id,
            crate::runtime::ControlProviderRefreshState::Downloading,
        );
        assert_eq!(provider_check().status, Ready);
        plane.provider_items.phase(
            &missing.id,
            crate::runtime::ControlProviderRefreshState::Idle,
        );
        assert_eq!(provider_check().status, Degraded);
    }

    #[tokio::test]
    async fn reload_clears_a_fixed_policy_group_warning() {
        let fixture = Fixture::new();
        std::fs::write(
            &fixture.active,
            "[General]\nmixed-port=0\n[Proxy Group]\nLocal = select, policy-path=Local.list\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let list = fixture.root.join("Local.list");
        std::fs::write(&list, "LocalNode = http, local.example.test, 8080\n").unwrap();
        let plane = fixture.plane().await;
        std::fs::write(&list, "not a policy line\n").unwrap();
        plane.reload().await.unwrap();
        let error = |plane: &Arc<ControlPlane>| {
            plane
                .list_providers()
                .providers
                .into_iter()
                .find(|row| row.type_name == "policy-group")
                .unwrap()
                .last_refresh_error
        };
        assert_eq!(
            error(&plane).as_deref(),
            Some("Provider returned a malformed policy list.")
        );
        std::fs::write(&list, "LocalNode = http, local.example.test, 8080\n").unwrap();
        plane.reload().await.unwrap();
        assert_eq!(error(&plane), None);
    }

    #[tokio::test]
    async fn unpublished_resource_loads_do_not_clear_active_errors() {
        use crate::runtime::provider::{
            cache_generation::CacheGeneration, refresh::ProviderLoadOutcome,
        };
        let fixture = Fixture::new();
        std::fs::write(
            &fixture.active,
            "[General]\nmixed-port=0\n[Rule]\nRULE-SET,Mock.rules,DIRECT\nFINAL,DIRECT\n",
        )
        .unwrap();
        std::fs::write(fixture.root.join("Mock.rules"), "DOMAIN,example.test\n").unwrap();
        let plane = fixture.plane().await;
        let provider = plane.list_providers().providers.remove(0);
        plane
            .provider_items
            .finish(&provider.id, Some("Mock earlier failure".into()));
        let generation = CacheGeneration::begin(&fixture.directories.cache_dir)
            .await
            .unwrap();
        generation.record_provider_load("ruleset", &provider.source, None);
        plane.record_provider_load_outcomes(
            &plane.current(),
            generation.take_provider_loads(),
            true,
        );
        assert_eq!(
            plane.provider_items.get(&provider.id).last_error.as_deref(),
            Some("Mock earlier failure")
        );
        plane.record_provider_load_outcomes(
            &plane.current(),
            vec![ProviderLoadOutcome {
                kind: "ruleset".into(),
                source: provider.source.clone(),
                error: None,
            }],
            false,
        );
        assert!(plane.provider_items.get(&provider.id).last_error.is_none());
        plane
            .provider_items
            .finish(&provider.id, Some("Mock later failure".into()));
        plane.record_provider_load_outcomes(
            &plane.current(),
            generation.take_provider_loads(),
            false,
        );
        assert_eq!(
            plane.provider_items.get(&provider.id).last_error.as_deref(),
            Some("Mock later failure")
        );
    }

    #[tokio::test]
    async fn provider_refresh_tasks_keep_the_requested_scope_from_pending_to_completion() {
        use crate::runtime::{
            ControlProviderRefreshItemStatus as Item, ControlProviderRefreshTaskStatus as Status,
        };
        for single in [true, false] {
            let fixture = Fixture::new();
            std::fs::write(&fixture.active, "[General]\nmixed-port=0\n[Rule]\nRULE-SET,Mock-A.rules,DIRECT\nRULE-SET,Mock-B.rules,DIRECT\nFINAL,DIRECT\n").unwrap();
            for name in ["Mock-A.rules", "Mock-B.rules"] {
                std::fs::write(fixture.root.join(name), "DOMAIN,example.test\n").unwrap();
            }
            let plane = fixture.plane().await;
            let rows = plane.list_providers().providers;
            assert_eq!(rows.len(), 2);
            let selected = &rows[0].id;
            let task = plane
                .start_embedded_provider_refresh_task(single.then(|| selected.clone()))
                .unwrap();
            let expected = if single { 1 } else { 2 };
            assert_eq!(task.provider_results.len(), expected);
            assert!(
                task.provider_results
                    .iter()
                    .all(|item| item.status == Item::Pending)
            );
            if single {
                assert_eq!(task.provider_results[0].provider_id, *selected);
            }
            let task = tokio::time::timeout(std::time::Duration::from_secs(3), async {
                loop {
                    let task = plane.provider_refresh_task(task.id).unwrap();
                    assert_eq!(task.provider_results.len(), expected);
                    if task.status != Status::Running {
                        break task;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(task.status, Status::Succeeded, "{:?}", task.error);
            assert!(
                task.provider_results
                    .iter()
                    .all(|item| item.status == Item::Succeeded)
            );
        }
    }

    #[tokio::test]
    async fn embedded_provider_refresh_keeps_typed_request_errors() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let disabled = plane
            .start_embedded_provider_refresh_task(None)
            .unwrap_err();
        assert_eq!(
            disabled
                .downcast_ref::<ProviderRefreshRequestError>()
                .unwrap()
                .code(),
            Some("provider_refresh_disabled")
        );
    }

    #[tokio::test]
    async fn geodata_only_manual_task_reaches_refresh_and_preserves_runtime_on_failure() {
        for (key, expected) in [("geoip-maxmind-url", "geoip"), ("asn-maxmind-url", "asn")] {
            for disabled in [false, true] {
                let fixture = Fixture::new();
                let source = format!(
                    "[General]\nmixed-port=0\n{key}=file:///mock.mmdb\ndisable-geoip-db-auto-update={disabled}\n[Rule]\nFINAL,DIRECT\n"
                );
                std::fs::write(&fixture.active, &source).unwrap();
                let plane = fixture.plane().await;
                let baseline = plane.current();
                let stores = plane.current_stores();
                let providers = plane.list_providers().providers;
                assert_eq!(providers.len(), 1);
                assert_eq!(providers[0].type_name, expected);
                assert_eq!(providers[0].source_kind, "remote");
                assert_eq!(providers[0].status, "missing");
                if disabled {
                    assert_eq!(providers[0].update_interval_seconds, 0);
                }
                let started = plane.start_embedded_provider_refresh_task(None).unwrap();
                let task = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    loop {
                        let task = plane.provider_refresh_task(started.id).unwrap();
                        if task.status != crate::runtime::ControlProviderRefreshTaskStatus::Running
                        {
                            break task;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                })
                .await
                .unwrap();
                assert_eq!(
                    task.status,
                    crate::runtime::ControlProviderRefreshTaskStatus::Failed
                );
                assert!(task.error.unwrap().contains("1 external resource(s)"));
                assert!(task.provider_results[0].error.is_some());
                assert!(Arc::ptr_eq(&plane.current(), &baseline));
                assert!(Arc::ptr_eq(&plane.current_stores(), &stores));
                assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), source);
            }
        }
    }

    #[tokio::test]
    async fn refresh_rejects_unknown_rule_target_without_replacing_runtime() {
        let fixture = Fixture::new();
        let text = "[General]\nmixed-port=0\n[Rule]\n#!include Rules.conf\n";
        let rules = fixture.root.join("Rules.conf");
        std::fs::write(&fixture.active, text).unwrap();
        std::fs::write(&rules, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let plane = fixture.plane().await;
        let baseline = plane.state.load_full();
        let stores = plane.current_stores();
        std::fs::write(&rules, "[Rule]\nFINAL,Missing\n").unwrap();
        for force in [false, true] {
            let error = plane.refresh_providers(force, None).await.unwrap_err();
            assert!(format!("{error:#}").contains("validate routing policy references"));
            assert!(!format!("{error:#}").contains("Missing"));
            assert!(Arc::ptr_eq(&plane.state.load_full(), &baseline));
            assert!(Arc::ptr_eq(&plane.current_stores(), &stores));
            assert_eq!(plane.active_profile_path(), fixture.active);
        }
        std::fs::write(&rules, "[Rule]\nFINAL,REJECT\n").unwrap();
        plane.refresh_providers(true, None).await.unwrap();
        assert_eq!(plane.state.load_full().revision, baseline.revision + 1);
        assert!(!Arc::ptr_eq(&plane.state.load_full(), &baseline));
        assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), text);
    }

    /// Serves `DOMAIN,new.example.test` at `/good` and HTTP 500 elsewhere,
    /// recording each requested path.
    async fn serve_rule_sets() -> (
        std::net::SocketAddr,
        Arc<std::sync::Mutex<Vec<String>>>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let server = tokio::spawn({
            let requests = Arc::clone(&requests);
            async move {
                loop {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let mut request = [0_u8; 1024];
                    let read = socket.read(&mut request).await.unwrap();
                    let path = String::from_utf8_lossy(&request[..read])
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or_default()
                        .to_owned();
                    let response = if path == "/good" {
                        let body = "DOMAIN,new.example.test\n";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    } else {
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned()
                    };
                    requests.lock().unwrap().push(path);
                    let _ = socket.write_all(response.as_bytes()).await;
                }
            }
        });
        (address, requests, server)
    }

    fn seed_rule_set_cache(fixture: &Fixture, url: &str, text: &str, age: std::time::Duration) {
        let path = crate::runtime::provider::remote_cache::cache_file(
            &fixture.directories.cache_dir,
            "ruleset",
            url,
        );
        crate::runtime::directories::ensure_private_directory(path.parent().unwrap()).unwrap();
        crate::runtime::provider::remote_cache::write_cache_atomic(&path, text.as_bytes()).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - age)
            .unwrap();
    }

    async fn serve_independent_rules(
        bodies: Vec<String>,
    ) -> (
        std::net::SocketAddr,
        Arc<std::sync::Mutex<Vec<usize>>>,
        Vec<Arc<tokio::sync::Semaphore>>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let gates: Vec<_> = bodies
            .iter()
            .map(|_| Arc::new(tokio::sync::Semaphore::new(0)))
            .collect();
        let server = tokio::spawn({
            let gates = gates.clone();
            let requests = Arc::clone(&requests);
            async move {
                let mut connections = tokio::task::JoinSet::new();
                loop {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let gates = gates.clone();
                    let bodies = bodies.clone();
                    let requests = Arc::clone(&requests);
                    connections.spawn(async move {
                        let mut bytes = [0;4096];
                        let count = socket.read(&mut bytes).await.unwrap();
                        let request = String::from_utf8_lossy(&bytes[..count]);
                        let index: usize = request.split_whitespace().nth(1).unwrap().trim_start_matches('/').parse().unwrap();
                        requests.lock().unwrap().push(index);
                        let _permit = gates[index].acquire().await.unwrap();
                        let body = &bodies[index];
                        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
                    });
                    while connections.try_join_next().is_some() {}
                }
            }
        });
        (address, requests, gates, server)
    }

    async fn wait_independent(predicate: impl Fn() -> bool) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !predicate() {
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn tun_stopped_report_publishes_the_driver_error_and_recovery() {
        let fixture = Fixture::new();
        std::fs::write(&fixture.active, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let plane = fixture.plane().await;
        let cause = anyhow::anyhow!("No buffer space available").context("write macOS TUN packet");
        plane.report_tun_stopped(Some(&cause));
        plane.report_tun_stopped(None);
        let events = plane
            .events
            .snapshot(0, 10, Some("capture.tun-stopped"))
            .events;
        assert_eq!(events.len(), 2);
        assert_eq!(
            events[0].data["error"],
            "write macOS TUN packet: No buffer space available"
        );
        assert!(events[1].data["error"].is_null());
        for event in &events {
            assert_eq!(
                event.data["recovery"],
                crate::runtime::engine::TUN_STOPPED_RECOVERY
            );
        }
    }

    async fn independent_plane(
        fixture: &Fixture,
        address: std::net::SocketAddr,
        count: usize,
    ) -> Arc<ControlPlane> {
        let mut rules = String::new();
        for index in 0..count {
            let url = format!("http://{address}/{index}");
            seed_rule_set_cache(
                fixture,
                &url,
                &format!("DOMAIN,old-{index}.example.test\n"),
                std::time::Duration::from_secs(7200),
            );
            rules.push_str(&format!("RULE-SET,{url},REJECT,update-interval=3600\n"));
        }
        std::fs::write(
            &fixture.active,
            format!("[General]\ndns-server=192.0.2.53\n[Rule]\n{rules}FINAL,DIRECT\n"),
        )
        .unwrap();
        fixture.plane_with_default_listener(false).await
    }

    #[tokio::test]
    async fn independent_refresh_joins_manual_all_and_scheduler_and_coalesces_after_downloads() {
        use crate::runtime::{
            ControlProviderRefreshRequest as Request, ControlProviderRefreshTaskStatus as Status,
        };
        let (address, requests, gates, server) = serve_independent_rules(
            (0..3)
                .map(|i| format!("DOMAIN,new-{i}.example.test\n"))
                .collect(),
        )
        .await;
        let fixture = Fixture::new();
        let plane = independent_plane(&fixture, address, 3).await;
        let inventory = plane.list_providers().providers;
        let id = |index: usize| {
            inventory
                .iter()
                .find(|p| p.source.ends_with(&format!("/{index}")))
                .unwrap()
                .id
                .clone()
        };
        let baseline = plane.current().revision;
        let reload = plane.reload_lock.lock().await;
        let mut events = plane.events.subscribe();
        let a = plane
            .start_embedded_provider_refresh_task(Some(id(0)))
            .unwrap();
        wait_independent(|| requests.lock().unwrap().contains(&0)).await;
        let b = plane
            .start_embedded_provider_refresh_task(Some(id(1)))
            .unwrap();
        wait_independent(|| requests.lock().unwrap().contains(&1)).await;
        let all = plane
            .start_embedded_provider_refresh_request(Request::default())
            .unwrap();
        assert_eq!(all.provider_results.len(), 3);
        assert_eq!(all.provider_results.iter().filter(|p| p.joined).count(), 2);
        let scheduled = tokio::spawn({
            let plane = Arc::clone(&plane);
            async move { plane.refresh_due_providers().await.unwrap() }
        });
        wait_independent(|| requests.lock().unwrap().len() == 3).await;
        for gate in &gates {
            gate.add_permits(1);
        }
        wait_independent(|| {
            plane
                .list_providers()
                .providers
                .iter()
                .all(|p| p.refresh_state == crate::runtime::ControlProviderRefreshState::Activating)
        })
        .await;
        for task in [&a, &b, &all] {
            let task = plane.provider_refresh_task(task.id).unwrap();
            assert_eq!(task.status, Status::Running);
            assert!(
                task.provider_results
                    .iter()
                    .all(|p| p.status == crate::runtime::ControlProviderRefreshItemStatus::Running)
            );
        }
        assert_eq!(
            plane.current().revision,
            baseline,
            "downloads are not an activation"
        );
        drop(reload);
        wait_independent(|| plane.provider_refresh_task(all.id).unwrap().status != Status::Running)
            .await;
        for task in [&a, &b, &all] {
            assert_eq!(
                plane.provider_refresh_task(task.id).unwrap().status,
                Status::Succeeded
            );
        }
        assert!(scheduled.await.unwrap().failures.is_empty());
        assert_eq!(
            plane.current().revision,
            baseline + 1,
            "one coalesced rebuild"
        );
        let mut counts = requests.lock().unwrap().clone();
        counts.sort();
        assert_eq!(counts, [0, 1, 2]);
        wait_independent(|| {
            !plane
                .events
                .snapshot(0, 100, Some("provider.refresh-succeeded"))
                .events
                .is_empty()
        })
        .await;
        let mut successes = Vec::new();
        while let Ok(event) = events.try_recv() {
            if event.kind == "provider.refresh-succeeded" {
                successes.push(event);
            }
        }
        assert_eq!(
            successes.len(),
            1,
            "one success event per coalesced activation"
        );
        let mut ids: Vec<String> =
            serde_json::from_value(successes[0].data["ids"].clone()).unwrap();
        ids.sort();
        let mut expected = vec![id(0), id(1), id(2)];
        expected.sort();
        assert_eq!(ids, expected);
        assert_eq!(successes[0].data["revision"], baseline + 1);
        for row in plane.list_providers().providers {
            assert!(!row.refreshing);
            assert!(row.last_successful_activation_unix_ms.is_some());
        }
        server.abort();
    }

    #[tokio::test]
    async fn independent_refresh_failed_batch_retries_individually_and_keeps_good_results_live() {
        use crate::runtime::{
            ControlProviderRefreshItemStatus as Item, ControlProviderRefreshTaskStatus as Status,
        };
        let (address, requests, gates, server) = serve_independent_rules(vec![
            "DOMAIN,new.example.test\n".into(),
            "RULE-SET,https://example.test/mock-not-in-cache\n".into(),
        ])
        .await;
        let fixture = Fixture::new();
        let plane = independent_plane(&fixture, address, 2).await;
        let baseline = plane.current().revision;
        let reload = plane.reload_lock.lock().await;
        let task = plane.start_embedded_provider_refresh_task(None).unwrap();
        wait_independent(|| requests.lock().unwrap().len() == 2).await;
        for gate in &gates {
            gate.add_permits(1);
        }
        wait_independent(|| {
            plane
                .list_providers()
                .providers
                .iter()
                .all(|p| p.refresh_state == crate::runtime::ControlProviderRefreshState::Activating)
        })
        .await;
        drop(reload);
        wait_independent(|| {
            plane.provider_refresh_task(task.id).unwrap().status != Status::Running
        })
        .await;
        let task = plane.provider_refresh_task(task.id).unwrap();
        assert_eq!(task.status, Status::Failed);
        assert_eq!(
            task.provider_results
                .iter()
                .filter(|p| p.status == Item::Succeeded)
                .count(),
            1
        );
        assert_eq!(
            task.provider_results
                .iter()
                .filter(|p| p.status == Item::Failed)
                .count(),
            1
        );
        assert_eq!(plane.current().revision, baseline + 1);
        assert_eq!(
            plane
                .current()
                .router
                .match_policy(&crate::runtime::router::RequestMeta {
                    host: "new.example.test".into(),
                    port: 443,
                    ..Default::default()
                }),
            "REJECT"
        );
        assert_eq!(
            requests.lock().unwrap().len(),
            2,
            "fallback activates downloaded contents without refetching"
        );
        let rows = plane.list_providers().providers;
        assert_eq!(
            rows.iter()
                .filter(|p| p.last_refresh_error.is_some())
                .count(),
            1
        );
        assert!(!task.error.unwrap().contains("http"));
        server.abort();
    }

    #[tokio::test]
    async fn independent_refresh_drops_removed_profile_resources_without_activation() {
        use crate::runtime::{
            ControlProviderRefreshItemStatus as Item, ControlProviderRefreshTaskStatus as Status,
        };
        let (address, requests, gates, server) =
            serve_independent_rules(vec!["DOMAIN,new.example.test\n".into()]).await;
        let fixture = Fixture::new();
        let plane = independent_plane(&fixture, address, 1).await;
        let task = plane.start_embedded_provider_refresh_task(None).unwrap();
        wait_independent(|| requests.lock().unwrap().len() == 1).await;
        std::fs::write(
            &fixture.edited,
            "[General]\ndns-server=192.0.2.53\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        plane.switch_named_profile("Edited").await.unwrap();
        let revision = plane.current().revision;
        gates[0].add_permits(1);
        wait_independent(|| {
            plane.provider_refresh_task(task.id).unwrap().status != Status::Running
        })
        .await;
        assert_eq!(
            plane
                .provider_refresh_task(task.id)
                .unwrap()
                .provider_results[0]
                .status,
            Item::Skipped
        );
        assert_eq!(plane.current().revision, revision);
        assert!(plane.list_providers().providers.is_empty());
        server.abort();
    }

    #[tokio::test]
    async fn independent_refresh_bounds_downloads_and_keeps_excess_resources_queued() {
        use crate::runtime::{
            ControlProviderRefreshState as Phase, ControlProviderRefreshTaskStatus as Status,
        };
        let count = crate::runtime::control::PROVIDER_REFRESH_CONCURRENCY + 1;
        let (address, requests, gates, server) =
            serve_independent_rules(vec!["DOMAIN,new.example.test\n".into(); count]).await;
        let fixture = Fixture::new();
        let plane = independent_plane(&fixture, address, count).await;
        let task = plane.start_embedded_provider_refresh_task(None).unwrap();
        wait_independent(|| requests.lock().unwrap().len() == count - 1).await;
        let rows = plane.list_providers();
        assert!(rows.refreshing);
        assert_eq!(
            rows.providers
                .iter()
                .filter(|p| p.refresh_state == Phase::Downloading)
                .count(),
            count - 1
        );
        assert_eq!(
            rows.providers
                .iter()
                .filter(|p| p.refresh_state == Phase::Queued)
                .count(),
            1
        );
        assert!(rows.providers.iter().all(|p| p.refreshing));
        for gate in gates {
            gate.add_permits(1);
        }
        wait_independent(|| {
            plane.provider_refresh_task(task.id).unwrap().status != Status::Running
        })
        .await;
        assert_eq!(
            plane.provider_refresh_task(task.id).unwrap().status,
            Status::Succeeded
        );
        assert_eq!(requests.lock().unwrap().len(), count);
        server.abort();
    }

    #[tokio::test]
    async fn independent_refresh_id_lists_validate_before_queueing_and_deduplicate() {
        use crate::runtime::{
            ControlProviderRefreshRequest as Request, ControlProviderRefreshTaskStatus as Status,
        };
        let fixture = Fixture::new();
        std::fs::write(
            &fixture.active,
            "[Rule]\nRULE-SET,mock.rules,DIRECT\nFINAL,DIRECT\n",
        )
        .unwrap();
        std::fs::write(fixture.root.join("mock.rules"), "DOMAIN,example.test\n").unwrap();
        let plane = fixture.plane_with_default_listener(false).await;
        let id = plane.list_providers().providers[0].id.clone();
        for request in [
            Request {
                id: Some(id.clone()),
                ids: Some(vec![id.clone()]),
            },
            Request {
                id: None,
                ids: Some(vec![]),
            },
            Request {
                id: None,
                ids: Some(vec![id.clone(), "mock-unknown".into()]),
            },
        ] {
            assert!(
                plane
                    .start_embedded_provider_refresh_request(request)
                    .is_err()
            );
            assert!(!plane.list_providers().refreshing);
        }
        let task = plane
            .start_embedded_provider_refresh_request(Request {
                id: None,
                ids: Some(vec![id.clone(), id]),
            })
            .unwrap();
        assert_eq!(task.provider_results.len(), 1);
        wait_independent(|| {
            plane.provider_refresh_task(task.id).unwrap().status != Status::Running
        })
        .await;
        assert_eq!(
            plane.provider_refresh_task(task.id).unwrap().status,
            Status::Succeeded
        );
    }

    #[tokio::test]
    async fn named_remote_refresh_publishes_one_generation_and_failed_conflict_keeps_views() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let key = "01".repeat(32);
        let document = |host: &str, mtu: u16| {
            format!(
                "[Ruleset Remote]\nDOMAIN,{host}\n[WireGuard Remote]\n\
             private-key={key}\nself-ip=192.0.2.2\nmtu={mtu}\n\
             peer=(public-key={key},endpoint=wg.example.test:51820,allowed-ips=192.0.2.0/24)\n\
             [Tailscale Remote]\ninteractive-login=true\nmtu={mtu}\n"
            )
        };
        let old = document("old.example.test", 1280);
        let new = document("new.example.test", 1420);
        let response = Arc::new(std::sync::Mutex::new(new.clone()));
        let server = tokio::spawn({
            let response = Arc::clone(&response);
            async move {
                loop {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let mut request = Vec::new();
                    while !request.windows(4).any(|part| part == b"\r\n\r\n") {
                        let mut buffer = [0; 1024];
                        let length = socket.read(&mut buffer).await.unwrap();
                        assert!(length > 0 && request.len() + length <= 8192);
                        request.extend_from_slice(&buffer[..length]);
                    }
                    assert!(request.starts_with(b"GET /shared.conf HTTP/1.1\r\n"));
                    let body = response.lock().unwrap().clone();
                    socket.write_all(format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()
                    ).as_bytes()).await.unwrap();
                }
            }
        });
        let fixture = Fixture::new();
        let url = format!("http://{address}/shared.conf");
        let cache = crate::runtime::provider::remote_cache::cache_file(
            &fixture.directories.cache_dir,
            "include",
            &url,
        );
        crate::runtime::directories::ensure_private_directory(cache.parent().unwrap()).unwrap();
        crate::runtime::provider::remote_cache::write_cache_atomic(&cache, old.as_bytes()).unwrap();
        let source = format!(
            "[General]\ndns-server=192.0.2.53\n[Ruleset Local]\nDOMAIN,local.example.test\n\
             [Ruleset *]\n#!include {url}\n[WireGuard *]\n#!include {url}\n\
             [Tailscale *]\n#!include {url}\n[Rule]\nRULE-SET,Remote,REJECT\nFINAL,DIRECT\n"
        );
        std::fs::write(&fixture.active, &source).unwrap();
        let plane = fixture.plane_with_default_listener(false).await;
        let previous = plane.current();
        let route = |snapshot: &RuntimeSnapshot, host: &str| {
            snapshot
                .router
                .match_policy(&crate::runtime::router::RequestMeta {
                    host: host.to_owned(),
                    port: 443,
                    ..Default::default()
                })
        };
        assert_eq!(route(&previous, "old.example.test"), "REJECT");
        assert_eq!(route(&previous, "new.example.test"), "DIRECT");
        let old_cached = EditorControl::new(&plane)
            .read_cached_profile_section_view(&fixture.active, "Ruleset", Some("Remote"), None)
            .await
            .unwrap();
        let old_binding = old_cached["binding"].as_str().unwrap();
        plane
            .force_refresh_providers_request_with_progress(None, None, false)
            .await
            .unwrap();
        let published = plane.current();
        assert_eq!(published.revision, previous.revision + 1);
        assert_eq!(route(&published, "old.example.test"), "DIRECT");
        assert_eq!(route(&published, "new.example.test"), "REJECT");
        let mut views = Vec::new();
        for section in ["Ruleset", "WireGuard", "Tailscale"] {
            let view = EditorControl::new(&plane)
                .read_profile_section_view(
                    &fixture.active,
                    Some(published.revision),
                    section,
                    Some("Remote"),
                )
                .await
                .unwrap();
            let cached = EditorControl::new(&plane)
                .read_cached_profile_section_view(&fixture.active, section, Some("Remote"), None)
                .await
                .unwrap();
            assert_eq!(view["source"], cached["source"]);
            assert_eq!(view["revision"], published.revision);
            assert_eq!(view["remote_sources"][0]["read_only"], true);
            assert_eq!(view["remote_sources"][0]["source"], view["source"]);
            let text = view["source"].as_str().unwrap();
            if section == "Ruleset" {
                assert_eq!(text, "[Ruleset Remote]\nDOMAIN,new.example.test\n");
            } else {
                assert!(text.contains("mtu=1420"));
                assert!(!text.contains("mtu=1280"));
            }
            assert!(
                EditorControl::new(&plane)
                    .read_profile_section_view(
                        &fixture.active,
                        Some(previous.revision),
                        section,
                        Some("Remote"),
                    )
                    .await
                    .is_err()
            );
            views.push((section, view, cached));
        }
        assert!(
            EditorControl::new(&plane)
                .read_cached_profile_section_view(
                    &fixture.active,
                    "Ruleset",
                    Some("Remote"),
                    Some(old_binding),
                )
                .await
                .is_err()
        );
        *response.lock().unwrap() = format!("{new}[Ruleset Local]\nDOMAIN,conflict.example.test\n");
        assert!(
            plane
                .force_refresh_providers_request_with_progress(None, None, false)
                .await
                .is_err()
        );
        assert!(Arc::ptr_eq(&plane.current(), &published));
        for (section, view, cached) in views {
            assert_eq!(
                EditorControl::new(&plane)
                    .read_profile_section_view(
                        &fixture.active,
                        Some(published.revision),
                        section,
                        Some("Remote"),
                    )
                    .await
                    .unwrap(),
                view
            );
            assert_eq!(
                EditorControl::new(&plane)
                    .read_cached_profile_section_view(
                        &fixture.active,
                        section,
                        Some("Remote"),
                        cached["binding"].as_str(),
                    )
                    .await
                    .unwrap(),
                cached
            );
        }
        assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), source);
        server.abort();
    }

    #[tokio::test]
    async fn named_profile_switch_resolves_cold_remote_ruleset_before_expansion_validation() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.windows(4).any(|part| part == b"\r\n\r\n") {
                    let mut buffer = [0; 1024];
                    let length = socket.read(&mut buffer).await.unwrap();
                    assert!(length > 0 && request.len() + length <= 8192);
                    request.extend_from_slice(&buffer[..length]);
                }
                assert!(request.starts_with(b"GET /shared.conf HTTP/1.1\r\n"));
                let key = "01".repeat(32);
                let body = format!(
                    "[Ruleset Remote]\nDOMAIN,remote.example.test\n[WireGuard Remote]\nprivate-key={key}\nself-ip=192.0.2.2\nmtu=1280\npeer=(public-key={key},endpoint=wg.example.test:51820,allowed-ips=192.0.2.0/24)\n[Tailscale Remote]\ninteractive-login=true\nmtu=1280\n"
                );
                socket.write_all(format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()
                ).as_bytes()).await.unwrap();
            }
        });
        let fixture = Fixture::new();
        let source = format!(
            "[Ruleset *]\n#!include http://{address}/shared.conf\n[WireGuard *]\n#!include http://{address}/shared.conf\n[Tailscale *]\n#!include http://{address}/shared.conf\n[Rule]\nRULE-SET,Remote,REJECT\nFINAL,DIRECT\n"
        );
        std::fs::write(&fixture.edited, &source).unwrap();
        let plane = fixture.plane_with_default_listener(false).await;
        let previous = plane.current();
        let result = plane.switch_named_profile("Edited").await.unwrap();
        let published = plane.current();
        assert_eq!(published.revision, previous.revision + 1);
        assert_eq!(result["revision"], published.revision);
        assert_eq!(plane.active_profile_path(), fixture.edited);
        assert_eq!(
            published
                .router
                .match_policy(&crate::runtime::router::RequestMeta {
                    host: "remote.example.test".to_owned(),
                    port: 443,
                    ..Default::default()
                }),
            "REJECT"
        );
        let view = EditorControl::new(&plane)
            .read_profile_section_view(
                &fixture.edited,
                Some(published.revision),
                "Ruleset",
                Some("Remote"),
            )
            .await
            .unwrap();
        assert_eq!(
            view["source"],
            "[Ruleset Remote]\nDOMAIN,remote.example.test\n"
        );
        assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), source);
        for section in ["WireGuard", "Tailscale"] {
            let view = EditorControl::new(&plane)
                .read_profile_section_view(
                    &fixture.edited,
                    Some(published.revision),
                    section,
                    Some("Remote"),
                )
                .await
                .unwrap();
            assert!(view["source"].as_str().unwrap().contains("mtu=1280"));
        }
        std::fs::write(
            fixture.root.join("Broken.conf"),
            "[Rule]\nRULE-SET,missing.list,REJECT\nFINAL,DIRECT\n",
        )
        .unwrap();
        assert!(plane.switch_named_profile("Broken").await.is_err());
        assert!(Arc::ptr_eq(&plane.current(), &published));
        assert_eq!(plane.active_profile_path(), fixture.edited);
        std::fs::write(
            fixture.root.join("Duplicate.conf"),
            "[Proxy]\nLeaf=direct\nLeaf=reject\n[Rule]\nFINAL,Leaf\n",
        )
        .unwrap();
        assert!(plane.switch_named_profile("Duplicate").await.is_err());
        assert!(Arc::ptr_eq(&plane.current(), &published));
        assert_eq!(plane.active_profile_path(), fixture.edited);
        server.abort();
    }

    #[tokio::test]
    async fn refreshed_snapshot_plans_from_the_published_cache() {
        let (address, requests, server) = serve_rule_sets().await;
        let fixture = Fixture::new();
        let url = format!("http://{address}/good");
        let interval = std::time::Duration::from_secs(3_600);
        seed_rule_set_cache(&fixture, &url, "DOMAIN,old.example.test\n", 2 * interval);
        std::fs::write(
            &fixture.active,
            format!(
                "[General]\ndns-server = 192.0.2.53\n[Rule]\n\
                 RULE-SET,{url},REJECT,update-interval=3600\nFINAL,DIRECT\n"
            ),
        )
        .unwrap();
        let plane = fixture.plane_with_default_listener(false).await;
        assert_eq!(
            plane.current().provider_refresh.next_refresh_after,
            Some(std::time::Duration::ZERO)
        );

        let outcome = plane.refresh_due_providers().await.unwrap();
        assert!(outcome.reload.is_some());
        assert!(outcome.failures.is_empty());
        assert_eq!(requests.lock().unwrap().as_slice(), ["/good"]);
        let plan = plane.current().provider_refresh;
        let remaining = plan.next_refresh_after.unwrap();
        assert!(remaining > interval - std::time::Duration::from_secs(60));
        assert!(
            crate::runtime::provider::refresh::scheduled_delay_after_success(plan).unwrap()
                >= remaining
        );
        server.abort();
    }

    #[tokio::test]
    async fn due_refresh_activates_successes_and_retries_only_stale_failures() {
        use crate::runtime::router::RequestMeta;

        let (address, requests, server) = serve_rule_sets().await;
        let fixture = Fixture::new();
        let url = |name: &str| format!("http://{address}/{name}");
        let stale = std::time::Duration::from_secs(2 * 60 * 60);
        for (name, cached, age) in [
            ("good", "DOMAIN,old.example.test\n", stale),
            ("bad", "DOMAIN,kept.example.test\n", stale),
            (
                "fresh",
                "DOMAIN,fresh.example.test\n",
                std::time::Duration::ZERO,
            ),
            ("manual", "DOMAIN,manual.example.test\n", stale),
        ] {
            seed_rule_set_cache(&fixture, &url(name), cached, age);
        }
        std::fs::write(
            &fixture.active,
            format!(
                "[General]\ndns-server = 192.0.2.53\n[Rule]\n\
                 RULE-SET,{},REJECT,update-interval=3600\n\
                 RULE-SET,{},REJECT,update-interval=3600\n\
                 RULE-SET,{},REJECT,update-interval=3600\n\
                 RULE-SET,{},REJECT,update-interval=-1\n\
                 FINAL,DIRECT\n",
                url("good"),
                url("bad"),
                url("fresh"),
                url("manual"),
            ),
        )
        .unwrap();
        let plane = fixture.plane_with_default_listener(false).await;
        let policy = |host: &str| {
            plane.current().router.match_policy(&RequestMeta {
                host: host.to_owned(),
                port: 443,
                ..Default::default()
            })
        };
        let requested = |path: &str| {
            requests
                .lock()
                .unwrap()
                .iter()
                .filter(|request| *request == path)
                .count()
        };

        let outcome = plane.refresh_due_providers().await.unwrap();
        let reload = outcome.reload.expect("successful resources are activated");
        assert_eq!(reload.revision, 8);
        assert_eq!(outcome.failures.len(), 1);
        assert!(
            outcome.failures[0].starts_with(&crate::runtime::provider::refresh::provider_id(
                "ruleset",
                "",
                &url("bad"),
            ))
        );
        assert_eq!(policy("new.example.test"), "REJECT");
        assert_eq!(policy("old.example.test"), "DIRECT");
        assert_eq!(policy("kept.example.test"), "REJECT");
        assert_eq!(policy("fresh.example.test"), "REJECT");
        assert_eq!(policy("manual.example.test"), "REJECT");
        assert_eq!(requested("/good"), 1);
        assert!(requested("/bad") >= 1);
        assert_eq!(requested("/fresh"), 0);
        assert_eq!(requested("/manual"), 0);
        let providers = plane.list_providers().providers;
        let row = |name: &str| {
            providers
                .iter()
                .find(|provider| provider.source == url(name))
                .unwrap()
        };
        assert!(providers.iter().all(|provider| !provider.refreshing));
        assert!(row("good").last_refresh_attempt_unix.is_some());
        assert_eq!(row("good").last_refresh_error, None);
        assert!(row("bad").last_refresh_attempt_unix.is_some());
        assert!(row("bad").last_refresh_error.is_some());
        assert_eq!(row("fresh").last_refresh_attempt_unix, None);
        assert_eq!(row("manual").last_refresh_attempt_unix, None);

        let failed_attempts = requested("/bad");
        let error = match plane.refresh_due_providers().await {
            Ok(_) => panic!("the only due resource keeps failing"),
            Err(error) => format!("{error:#}"),
        };
        assert!(error.contains("failed to refresh 1 external resource(s)"));
        assert_eq!(plane.current().revision, 8);
        assert_eq!(policy("kept.example.test"), "REJECT");
        assert_eq!(requested("/good"), 1);
        assert!(requested("/bad") > failed_attempts);
        assert_eq!(requested("/fresh"), 0);
        assert_eq!(requested("/manual"), 0);
        server.abort();
    }

    #[tokio::test]
    async fn reload_does_not_wait_for_an_in_flight_due_refresh() {
        use crate::runtime::router::RequestMeta;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // The server answers only after the reload below has finished.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let received = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let server = tokio::spawn({
            let received = Arc::clone(&received);
            let release = Arc::clone(&release);
            async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0_u8; 1024];
                let _ = socket.read(&mut request).await.unwrap();
                received.notify_one();
                release.notified().await;
                let body = "DOMAIN,new.example.test\n";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });
        let fixture = Fixture::new();
        let url = format!("http://{address}/slow");
        let interval = std::time::Duration::from_secs(3_600);
        seed_rule_set_cache(&fixture, &url, "DOMAIN,old.example.test\n", 2 * interval);
        std::fs::write(
            &fixture.active,
            format!(
                "[General]\ndns-server = 192.0.2.53\n[Rule]\n\
                 RULE-SET,{url},REJECT,update-interval=3600\nFINAL,DIRECT\n"
            ),
        )
        .unwrap();
        let plane = fixture.plane_with_default_listener(false).await;
        let policy = |host: &str| {
            plane.current().router.match_policy(&RequestMeta {
                host: host.to_owned(),
                port: 443,
                ..Default::default()
            })
        };

        let (outcome, reloaded) = tokio::join!(plane.refresh_due_providers(), async {
            received.notified().await;
            let reloaded =
                tokio::time::timeout(std::time::Duration::from_secs(5), plane.reload()).await;
            release.notify_one();
            reloaded
        });
        let reloaded = reloaded
            .expect("reload must not wait for the download")
            .unwrap();
        let outcome = outcome.unwrap();
        let activated = outcome.reload.expect("the download is activated");
        assert!(activated.revision > reloaded.revision);
        assert!(outcome.failures.is_empty());
        assert_eq!(policy("new.example.test"), "REJECT");
        assert_eq!(policy("old.example.test"), "DIRECT");
        server.abort();
    }

    #[tokio::test]
    async fn synchronous_full_refresh_activates_successes_and_reports_failures() {
        use crate::runtime::router::RequestMeta;

        let (address, requests, server) = serve_rule_sets().await;
        let fixture = Fixture::new();
        let url = |name: &str| format!("http://{address}/{name}");
        for name in ["good", "bad"] {
            seed_rule_set_cache(
                &fixture,
                &url(name),
                "DOMAIN,old.example.test\n",
                std::time::Duration::ZERO,
            );
        }
        std::fs::write(
            &fixture.active,
            format!(
                "[General]\ndns-server = 192.0.2.53\ngeoip-maxmind-url = {}\n[Rule]\n\
                 RULE-SET,{},REJECT,update-interval=3600\n\
                 RULE-SET,{},REJECT,update-interval=3600\n\
                 FINAL,DIRECT\n",
                url("geoip"),
                url("good"),
                url("bad"),
            ),
        )
        .unwrap();
        let plane = fixture.plane_with_default_listener(false).await;
        let revision = plane.current().revision;
        let geoip_id = plane
            .list_providers()
            .providers
            .into_iter()
            .find(|provider| provider.type_name == "geoip")
            .unwrap()
            .id;
        let requested = |path: &str| {
            requests
                .lock()
                .unwrap()
                .iter()
                .filter(|request| *request == path)
                .count()
        };
        let geoip_requests = requested("/geoip");

        let error = match plane
            .force_refresh_providers_request_with_progress(None, None, false)
            .await
        {
            Err(crate::runtime::control::ProviderRefreshRequestError::Failed(error)) => {
                format!("{error:#}")
            }
            Err(error) => panic!("unexpected refresh error: {error}"),
            Ok(_) => panic!("failed resources are reported"),
        };
        assert!(error.contains("failed to refresh 2 external resource(s)"));
        assert!(error.contains(&format!("{geoip_id}: ")));
        assert!(plane.current().revision > revision);
        let policy = plane.current().router.match_policy(&RequestMeta {
            host: "new.example.test".to_owned(),
            port: 443,
            ..Default::default()
        });
        assert_eq!(policy, "REJECT");
        assert_eq!(requested("/good"), 1);
        assert!(requested("/bad") >= 1);
        assert!(requested("/geoip") > geoip_requests);
        server.abort();
    }

    #[tokio::test]
    async fn cancelled_profile_switch_retains_the_active_selection_and_runtime() {
        let fixture = Fixture::new();
        std::fs::write(
            &fixture.active,
            "[General]\nmixed-port=0\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let plane = fixture.plane().await;
        let original = plane.state.load_full();
        let original_stores = plane.current_stores();
        let writer = crate::runtime::provider::cache_generation::CacheGeneration::begin(
            &fixture.directories.cache_dir,
        )
        .await
        .unwrap();
        let worker = Arc::clone(&plane);
        let mut switching =
            tokio::spawn(async move { worker.switch_named_profile("Edited").await });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(250), &mut switching)
                .await
                .is_err(),
            "profile switching must wait for the owned cache writer"
        );
        assert_eq!(plane.active_profile_path(), fixture.active);
        switching.abort();
        assert!(switching.await.err().unwrap().is_cancelled());
        assert_eq!(plane.active_profile_path(), fixture.active);
        assert!(Arc::ptr_eq(&plane.state.load_full(), &original));
        assert!(Arc::ptr_eq(&plane.current_stores(), &original_stores));
        assert!(plane.reload_lock.try_lock().is_ok());
        drop(writer);
    }

    #[tokio::test]
    async fn profile_switch_publishes_selection_only_after_successful_activation() {
        let fixture = Fixture::new();
        std::fs::write(
            &fixture.active,
            "[General]\nmixed-port=0\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let plane = fixture.plane().await;
        let original = plane.state.load_full();
        let original_stores = plane.current_stores();
        std::fs::write(
            &fixture.edited,
            "[Rule]\nRULE-SET,missing.example.test.list,DIRECT\nFINAL,DIRECT\n",
        )
        .unwrap();
        assert!(plane.switch_named_profile("Edited").await.is_err());
        assert_eq!(plane.active_profile_path(), fixture.active);
        assert!(Arc::ptr_eq(&plane.state.load_full(), &original));
        assert!(Arc::ptr_eq(&plane.current_stores(), &original_stores));
        std::fs::write(
            &fixture.edited,
            "[General]\nhttp-listen=127.0.0.1:0\n[Rule]\nFINAL,REJECT\n",
        )
        .unwrap();
        assert!(
            plane
                .switch_named_profile_if_matches("Edited", Some(&fixture.edited))
                .await
                .is_err()
        );
        let writer = crate::runtime::provider::cache_generation::CacheGeneration::begin(
            &fixture.directories.cache_dir,
        )
        .await
        .unwrap();
        let worker = Arc::clone(&plane);
        let expected = fixture.active.clone();
        let mut switching = tokio::spawn(async move {
            worker
                .switch_named_profile_if_matches("Edited", Some(&expected))
                .await
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(250), &mut switching)
                .await
                .is_err()
        );
        assert_eq!(plane.active_profile_path(), fixture.active);
        assert!(Arc::ptr_eq(&plane.state.load_full(), &original));
        assert!(Arc::ptr_eq(&plane.current_stores(), &original_stores));
        drop(writer);
        let switched = tokio::time::timeout(std::time::Duration::from_secs(2), switching)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(switched["revision"], 8);
        assert_eq!(plane.active_profile_path(), fixture.edited);
        assert_eq!(plane.state.load().profile_path, fixture.edited);
        assert!(plane.current_stores().is_profile(&fixture.edited).await);
        let switched_stores = plane.current_stores();
        assert!(
            plane
                .reload_if_profile_matches(Some(&fixture.active))
                .await
                .is_err()
        );
        let reloaded = plane
            .reload_if_profile_matches(Some(&fixture.edited))
            .await
            .unwrap();
        assert_eq!(reloaded.revision, 9);
        assert_eq!(plane.active_profile_path(), fixture.edited);
        assert_eq!(plane.state.load().profile_path, fixture.edited);
        assert!(Arc::ptr_eq(&plane.current_stores(), &switched_stores));
        plane.listeners.lock().await.stop_accepting().await;
    }

    #[cfg(unix)]
    fn draft_storage(fixture: &Fixture) -> crate::runtime::ProxyEditorStorage {
        let parent = fixture.root.join("drafts");
        crate::runtime::directories::ensure_private_directory(&parent).unwrap();
        crate::runtime::ProxyEditorStorage::create(&parent, &fixture.directories).unwrap()
    }

    #[tokio::test]
    #[cfg(feature = "scripting")]
    async fn mtproto_refresh_waits_for_snapshot_activation() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let fixture = Fixture::new();
        std::fs::write(
            &fixture.active,
            "[General]\nmixed-port=0\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let plane = fixture.plane().await;
        let current = plane.state.load_full();
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = reserved.local_addr().unwrap().port();
        drop(reserved);
        let source = format!(
            "[General]\nmixed-port=0\n[MTProto]\ninterface=127.0.0.1\nport={port}\nsecret=000102030405060708090a0b0c0d0e0f\ndc-config-url=http://{address}/dc\n[Script]\nBad = type=generic,timeout=never,script-path=Bad.js\n[Rule]\nFINAL,DIRECT\n"
        );
        std::fs::write(&fixture.active, &source).unwrap();
        let error = plane.reload().await.unwrap_err();
        assert!(format!("{error:#}").contains("[Script]"));
        assert!(Arc::ptr_eq(&current, &plane.state.load_full()));
        let premature =
            tokio::time::timeout(std::time::Duration::from_millis(500), server.accept()).await;
        assert!(premature.is_err(), "failed candidate started a DC refresh");
        assert!(
            !fixture
                .directories
                .cache_dir
                .join("mtproto/dc-config.json")
                .exists()
        );
        std::fs::write(&fixture.active, source.replace("timeout=never,", "")).unwrap();
        let result = plane.reload().await.unwrap();
        assert_eq!(result.revision, current.revision + 1);
        let (mut stream, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), server.accept())
                .await
                .unwrap()
                .unwrap();
        let mut request = vec![0; 4096];
        let count =
            tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut request))
                .await
                .unwrap()
                .unwrap();
        assert!(
            std::str::from_utf8(&request[..count])
                .unwrap()
                .starts_with("GET /dc ")
        );
        let body = r#"{"version":1,"options":[{"id":1,"ip":"192.0.2.10","port":443,"flags":0}]}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        let mtproto = plane.state.load_full().mtproto.clone().unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if mtproto
                    .select_endpoint(1)
                    .is_some_and(|endpoint| endpoint.addr == "192.0.2.10:443".parse().unwrap())
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert!(
            fixture
                .directories
                .cache_dir
                .join("mtproto/dc-config.json")
                .exists()
        );
        plane.listeners.lock().await.stop_accepting().await;
    }

    #[tokio::test]
    #[cfg(feature = "scripting")]
    async fn retired_snapshot_releases_script_runtime_dependencies() {
        let fixture = Fixture::new();
        let snapshot = fixture.snapshot(7).await;
        let router = Arc::downgrade(&snapshot.router);
        let engine = Arc::downgrade(&snapshot.engine);
        let dns = Arc::downgrade(&snapshot.dns);
        let scripts = Arc::clone(&snapshot.scripts);
        drop(snapshot);
        assert!(
            router.upgrade().is_none(),
            "script runtime retains retired router"
        );
        assert!(
            engine.upgrade().is_none(),
            "script runtime retains retired engine"
        );
        assert!(
            dns.upgrade().is_none(),
            "script runtime retains retired DNS"
        );
        let error = scripts
            .evaluate_text("$done({});", "", None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Script router is retired"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn production_save_plan_distinguishes_reload_from_inactive_save() {
        use authorization::ProductionSavePlan;
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let current = plane.state.load_full();
        let original_stores = plane.current_stores();
        let config = &plane.transparent.reload_config;
        let mut candidate = fixture.snapshot(8).await;
        let active = ProductionSavePlan::new(&current, &candidate, config).unwrap();
        assert!(matches!(active, ProductionSavePlan::ReloadCurrent(_)));
        active.verify(&current, &candidate, config).unwrap();
        Arc::get_mut(&mut candidate).unwrap().profile_path = fixture.edited.clone();
        assert!(active.verify(&current, &candidate, config).is_err());
        let inactive = ProductionSavePlan::new(&current, &candidate, config).unwrap();
        assert!(matches!(inactive, ProductionSavePlan::SaveOnly { .. }));
        inactive.verify(&current, &candidate, config).unwrap();
        Arc::get_mut(&mut candidate).unwrap().profile_path = fixture.active.clone();
        assert!(inactive.verify(&current, &candidate, config).is_err());
        assert!(Arc::ptr_eq(&current, &plane.state.load_full()));
        assert!(Arc::ptr_eq(&original_stores, &plane.current_stores()));
        assert_eq!(plane.active_profile_path(), fixture.active);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn production_save_plan_rejects_changed_baseline_target_and_revision() {
        use authorization::ProductionSavePlan;
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let current = plane.state.load_full();
        let config = &plane.transparent.reload_config;
        let mut candidate = fixture.snapshot(8).await;
        Arc::get_mut(&mut candidate).unwrap().profile_path = fixture.edited.clone();
        let plan = ProductionSavePlan::new(&current, &candidate, config).unwrap();
        let mut changed_current = fixture.snapshot(7).await;
        Arc::get_mut(&mut changed_current).unwrap().profile_path = fixture.edited.clone();
        assert!(plan.verify(&changed_current, &candidate, config).is_err());
        let changed_current = fixture.snapshot(8).await;
        assert!(plan.verify(&changed_current, &candidate, config).is_err());
        Arc::get_mut(&mut candidate).unwrap().profile_path = fixture.root.join("Other.conf");
        assert!(plan.verify(&current, &candidate, config).is_err());
        Arc::get_mut(&mut candidate).unwrap().profile_path = fixture.edited.clone();
        Arc::get_mut(&mut candidate).unwrap().revision = 9;
        assert!(plan.verify(&current, &candidate, config).is_err());
        assert!(ProductionSavePlan::new(&current, &candidate, config).is_err());
        Arc::get_mut(&mut candidate).unwrap().revision = 8;
        plan.verify(&current, &candidate, config).unwrap();
    }

    #[tokio::test]
    async fn prepared_activation_rejects_stale_runtime_before_side_effects() {
        for invalid in 0..5 {
            let fixture = Fixture::new();
            let plane = fixture.plane().await;
            let current = plane.state.load_full();
            let stores = plane.current_stores();
            std::fs::write(
                &fixture.active,
                "[General]\nhttp-listen=127.0.0.1:0\n[Rule]\nFINAL,REJECT\n",
            )
            .unwrap();
            let candidate = fixture.snapshot(if invalid == 2 { 9 } else { 8 }).await;
            let retained_candidate = (invalid == 3).then(|| Arc::clone(&candidate));
            let _weak_candidate = (invalid == 4).then(|| Arc::downgrade(&candidate));
            let baseline = if invalid == 0 {
                // The same revision and path are insufficient to prove graph ownership.
                fixture.snapshot(7).await
            } else {
                Arc::clone(&current)
            };
            if invalid == 1 {
                *plane.active_profile.lock().unwrap() = fixture.edited.clone();
            }
            let selected = plane.active_profile_path();
            let startup = plane
                .transparent
                .reload_config
                .startup
                .lock()
                .unwrap()
                .clone();
            let _reload_guard = plane.reload_lock.lock().await;
            let _device_guard = plane.device_lock.lock().await;
            assert!(
                plane
                    .activate_prepared_snapshot_locked(
                        baseline,
                        candidate,
                        Arc::clone(&stores),
                        true,
                        false,
                    )
                    .await
                    .is_err()
            );
            assert!(Arc::ptr_eq(&plane.state.load_full(), &current));
            assert!(Arc::ptr_eq(&plane.current_stores(), &stores));
            assert_eq!(plane.active_profile_path(), selected);
            assert_eq!(plane.readiness.snapshot().listeners.active, 0);
            assert_eq!(
                *plane.transparent.reload_config.startup.lock().unwrap(),
                startup
            );
            if let Some(candidate) = retained_candidate {
                let reload = plane
                    .activate_prepared_snapshot_locked(
                        Arc::clone(&current),
                        candidate,
                        Arc::clone(&stores),
                        true,
                        false,
                    )
                    .await
                    .unwrap();
                assert_eq!(reload.revision, 8);
                assert_eq!(plane.state.load_full().revision, 8);
                plane.listeners.lock().await.stop_accepting().await;
            }
        }
    }

    #[tokio::test]
    async fn snapshot_activation_plan_matches_reload_and_retains_inactive_candidates() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let current = plane.state.load_full();
        let original_stores = plane.current_stores();
        let startup = plane
            .transparent
            .reload_config
            .startup
            .lock()
            .unwrap()
            .clone();
        std::fs::write(
            &fixture.active,
            "[General]\ndns-server=192.0.2.54\nhttp-listen=127.0.0.1:0\nhttp-api=mock-secret@127.0.0.1:0\n[Rule]\nFINAL,REJECT\n",
        )
        .unwrap();
        let candidate = fixture.snapshot(8).await;
        let enabled = candidate.scripts.enabled();
        let plan = crate::runtime::control::reload::SnapshotActivationPlan::new(
            &current,
            &candidate,
            &plane.transparent.reload_config,
        )
        .unwrap();
        plan.verify(&current, &candidate, &plane.transparent.reload_config)
            .unwrap();
        let expected = crate::runtime::control::reload::reload_changes(
            &current,
            &candidate,
            &plane.transparent.reload_config,
        )
        .unwrap();
        assert_eq!(plan.reload.classification, expected.classification());
        assert_eq!(
            serde_json::to_value(&plan.reload.hot_applied).unwrap(),
            serde_json::to_value(&expected.hot_applied).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&plan.reload.restart_required).unwrap(),
            serde_json::to_value(&expected.restart_required).unwrap()
        );
        assert!(
            plan.reload
                .hot_applied
                .iter()
                .any(|change| change.field == "listeners.data")
        );
        assert!(
            plan.reload
                .restart_required
                .iter()
                .any(|change| change.field == "listeners.control_tcp")
        );
        assert!(
            plan.reload
                .restart_required
                .iter()
                .any(|change| change.field == "control.authentication")
        );
        assert_eq!(plan.candidate_plan.data_addrs().len(), 1);
        assert_eq!(
            plan.candidate_plan.data_addrs()[0].0,
            "127.0.0.1:0".parse().unwrap()
        );
        assert!(
            !serde_json::to_string(&plan.reload)
                .unwrap()
                .contains("mock-secret")
        );
        assert!(Arc::ptr_eq(&plane.state.load_full(), &current));
        assert!(Arc::ptr_eq(&plane.current_stores(), &original_stores));
        assert_eq!(
            *plane.transparent.reload_config.startup.lock().unwrap(),
            startup
        );
        assert_eq!(candidate.scripts.enabled(), enabled);
    }

    #[tokio::test]
    async fn snapshot_activation_plan_rejects_revision_and_startup_baseline_changes() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let current = plane.state.load_full();
        let candidate = fixture.snapshot(8).await;
        let config = &plane.transparent.reload_config;
        let plan = crate::runtime::control::reload::SnapshotActivationPlan::new(
            &current, &candidate, config,
        )
        .unwrap();
        let wrong_revision = fixture.snapshot(9).await;
        assert!(
            crate::runtime::control::reload::SnapshotActivationPlan::new(
                &current,
                &wrong_revision,
                config
            )
            .is_err()
        );
        assert!(plan.verify(&current, &wrong_revision, config).is_err());
        let startup = config.startup.lock().unwrap().clone();
        config
            .startup
            .lock()
            .unwrap()
            .data_listeners
            .push("http://127.0.0.1:1".into());
        assert!(plan.verify(&current, &candidate, config).is_err());
        *config.startup.lock().unwrap() = startup;
        plan.verify(&current, &candidate, config).unwrap();
        assert!(Arc::ptr_eq(&plane.state.load_full(), &current));
    }

    #[tokio::test]
    async fn snapshot_activation_plan_rejects_changes_hidden_by_redacted_summaries() {
        let fixture = Fixture::new();
        std::fs::write(
            &fixture.active,
            "[General]\nhttp-api=mock-original@127.0.0.1:0\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let plane = fixture.plane().await;
        let current = plane.state.load_full();
        std::fs::write(
            &fixture.active,
            "[General]\nhttp-api=mock-candidate@127.0.0.1:0\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let candidate = fixture.snapshot(8).await;
        let config = &plane.transparent.reload_config;
        let plan = crate::runtime::control::reload::SnapshotActivationPlan::new(
            &current, &candidate, config,
        )
        .unwrap();
        let startup = config.startup.lock().unwrap().clone();
        assert!(startup.control_auth.is_some());
        config.startup.lock().unwrap().control_auth = Some(blake3::hash(b"mock-other"));
        let observed = crate::runtime::control::reload::SnapshotActivationPlan::new(
            &current, &candidate, config,
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(&plan.reload.restart_required).unwrap(),
            serde_json::to_value(&observed.reload.restart_required).unwrap(),
            "display summaries alone cannot prove an unchanged authentication baseline"
        );
        assert!(plan.verify(&current, &candidate, config).is_err());
        *config.startup.lock().unwrap() = startup;
        plan.verify(&current, &candidate, config).unwrap();
    }

    #[tokio::test]
    async fn http_listener_credentials_are_hot_applied_and_guard_activation_plans() {
        let fixture = Fixture::new();
        std::fs::write(
            &fixture.active,
            "[General]\nhttp-listen=mock-original@127.0.0.1:0\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let plane = fixture.plane().await;
        let current = plane.state.load_full();
        std::fs::write(
            &fixture.active,
            "[General]\nhttp-listen=mock-candidate@127.0.0.1:0\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let candidate = fixture.snapshot(8).await;
        let config = &plane.transparent.reload_config;
        let plan = crate::runtime::control::reload::SnapshotActivationPlan::new(
            &current, &candidate, config,
        )
        .unwrap();
        assert!(
            plan.reload
                .hot_applied
                .iter()
                .any(|change| change.field == "listeners.http_authentication")
        );
        assert!(plan.reload.restart_required.is_empty());
        let changes = serde_json::to_string(&plan.reload.hot_applied).unwrap();
        assert!(!changes.contains("mock-original"));
        assert!(!changes.contains("mock-candidate"));
        let startup = config.startup.lock().unwrap().clone();
        config.startup.lock().unwrap().http_listener_auth[0].1 = blake3::hash(b"mock-other");
        let observed = crate::runtime::control::reload::SnapshotActivationPlan::new(
            &current, &candidate, config,
        )
        .unwrap();
        assert_eq!(
            changes,
            serde_json::to_string(&observed.reload.hot_applied).unwrap()
        );
        assert!(plan.verify(&current, &candidate, config).is_err());
        *config.startup.lock().unwrap() = startup;
        plan.verify(&current, &candidate, config).unwrap();
    }

    #[tokio::test]
    async fn reload_rejects_changed_activation_plan_and_restores_candidate_listeners() {
        let fixture = Fixture::new();
        std::fs::write(
            &fixture.active,
            "[General]\nmixed-port=0\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let plane = fixture.plane().await;
        let current = plane.state.load_full();
        let stores = plane.current_stores();
        let startup = plane
            .transparent
            .reload_config
            .startup
            .lock()
            .unwrap()
            .clone();
        let original_plan = plane
            .transparent
            .reload_config
            .candidate_listener_security
            .plan(&current.profile);
        plane
            .listeners
            .lock()
            .await
            .reconcile(original_plan.data_addrs(), None, Vec::new())
            .await
            .unwrap();
        assert_eq!(plane.readiness.snapshot().listeners.active, 1);
        let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let candidate_port = reserved.local_addr().unwrap().port();
        let reserved_http = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let candidate_http_port = reserved_http.local_addr().unwrap().port();
        drop(reserved);
        drop(reserved_http);
        std::fs::write(&fixture.active, format!(
            "[General]\nhttp-listen=127.0.0.1:0,127.0.0.1:{candidate_http_port}\nsocks5-listen=127.0.0.1:{candidate_port}\n[Rule]\nFINAL,DIRECT\n"
        )).unwrap();
        let selection = plane.selection_lock.lock().await;
        let worker = Arc::clone(&plane);
        let reload = tokio::spawn(async move { worker.reload().await });
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while plane.readiness.snapshot().listeners.active != 3 {
                assert!(
                    !reload.is_finished(),
                    "candidate listener was never prepared"
                );
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        plane
            .transparent
            .reload_config
            .startup
            .lock()
            .unwrap()
            .control_auth = Some(blake3::hash(b"mock-concurrent"));
        drop(selection);
        let error = tokio::time::timeout(std::time::Duration::from_secs(2), reload)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(format!("{error:#}").contains("Snapshot activation plan changed"));
        assert!(Arc::ptr_eq(&plane.state.load_full(), &current));
        assert!(Arc::ptr_eq(&plane.current_stores(), &stores));
        assert_eq!(plane.active_profile_path(), fixture.active);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while plane.readiness.snapshot().listeners.active != 1 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(plane.readiness.snapshot().listeners.expected, 1);
        drop(std::net::TcpListener::bind(("127.0.0.1", candidate_http_port)).unwrap());
        drop(std::net::TcpListener::bind(("127.0.0.1", candidate_port)).unwrap());
        *plane.transparent.reload_config.startup.lock().unwrap() = startup;
        assert_eq!(plane.reload().await.unwrap().revision, 8);
        assert_eq!(plane.readiness.snapshot().listeners.active, 3);
        plane.listeners.lock().await.stop_accepting().await;
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while plane.readiness.snapshot().listeners.active != 0 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }

    #[cfg(unix)]
    async fn owned_session(
        fixture: &Fixture,
        plane: &Arc<ControlPlane>,
    ) -> (EditorDraftTestSession, PathBuf, Weak<RuntimeSnapshot>) {
        let storage = draft_storage(fixture);
        let lease = storage.lease().unwrap();
        let root = lease
            .directories()
            .cache_dir
            .parent()
            .unwrap()
            .to_path_buf();
        let inputs = EditorControl::new(plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        let draft = EditorControl::new(plane)
            .build_editor_draft_configuration(
                inputs,
                &crate::profile::parse_proxy_definition("direct").unwrap(),
                lease,
            )
            .await
            .unwrap();
        let graph = Arc::downgrade(&draft.snapshot);
        (draft.into_test_session(storage).unwrap(), root, graph)
    }

    #[cfg(unix)]
    async fn authorization_session(
        fixture: &Fixture,
        plane: &Arc<ControlPlane>,
        up: &str,
    ) -> (
        EditorTailscaleAuthorizationSession,
        PathBuf,
        PathBuf,
        PathBuf,
    ) {
        use std::os::unix::fs::PermissionsExt;
        let original = "[Proxy]\nDraft=tailscale,section-name=mock-tailnet\n[Tailscale mock-tailnet]\ninteractive-login=true\ncontrol-url=https://control.example.test\nexit-node=auto\n[Rule]\nFINAL,DIRECT\n";
        std::fs::write(&fixture.edited, original).unwrap();
        let daemon = fixture.root.join("mock-daemon");
        let cli = fixture.root.join("mock-cli");
        std::fs::write(&daemon, "#!/bin/sh\nset -eu\numask 077\ntouch \"$0.started\"\nfor arg in \"$@\"; do case \"$arg\" in --state=*) printf '%s' 'mock-draft-identity' > \"${arg#--state=}\" ;; esac; done\nprintf '%s\\n' 'SOCKS5 listening on 127.0.0.1:43123' >&2\nexec sleep 30\n").unwrap();
        std::fs::write(&cli, format!("#!/bin/sh\nset -eu\ncase \"$2\" in\nup) printf '%s\\n' \"$@\" > \"$0.up\"\n{up}\n;;\nstatus) if test -f \"$0.approved\"; then printf '%s' '{{\"BackendState\":\"Running\"}}'; else printf '%s' '{{\"BackendState\":\"NeedsMachineAuth\"}}'; fi ;;\n*) touch \"$0.unexpected\"; exit 19 ;;\nesac\n")).unwrap();
        for path in [&daemon, &cli] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        for marker in [
            "mock-daemon.started",
            "mock-cli.approved",
            "mock-cli.unexpected",
            "mock-cli.up",
        ] {
            let path = fixture.root.join(marker);
            if path.exists() {
                std::fs::remove_file(path).unwrap();
            }
        }
        let storage = draft_storage(fixture);
        let lease = storage.lease().unwrap();
        let root = lease
            .directories()
            .state_dir
            .parent()
            .unwrap()
            .to_path_buf();
        let inputs = EditorControl::new(plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        let draft = EditorControl::new(plane)
            .build_editor_draft_configuration(
                inputs,
                &crate::profile::parse_proxy_definition("tailscale,section-name=mock-tailnet")
                    .unwrap(),
                lease,
            )
            .await
            .unwrap();
        let mut session = draft.into_tailscale_authorization_session(storage).unwrap();
        session.set_test_binaries(&daemon, &cli);
        assert!(!daemon.with_extension("started").exists());
        (session, root, daemon, cli)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn staging_identity_task_rejects_unowned_or_closed_requests_without_creating_storage() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let owner = EditorControl::new(&plane)
            .create_editor_tailscale_authorization_owner()
            .unwrap();
        let other = EditorControl::new(&plane)
            .create_editor_tailscale_authorization_owner()
            .unwrap();
        for candidate in [&owner, &other, "mock-unknown-owner"] {
            assert!(
                EditorControl::new(&plane)
                    .stage_editor_tailscale_identity(candidate, "mock-unknown-task")
                    .await
                    .is_err()
            );
        }
        EditorControl::new(&plane).close_editor_tailscale_authorization_owner(&owner);
        assert!(
            EditorControl::new(&plane)
                .stage_editor_tailscale_identity(&owner, "mock-unknown-task")
                .await
                .is_err()
        );
        assert!(
            !fixture
                .directories
                .state_dir
                .join("tailscale/pending-v1")
                .exists()
        );
        assert!(
            !fixture
                .directories
                .state_dir
                .join("tailscale/registry-v1")
                .exists()
        );
        EditorControl::new(&plane).close_editor_tailscale_authorization_owner(&other);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn save_preview_rejects_unowned_or_closed_requests_without_creating_storage() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let owner = EditorControl::new(&plane)
            .create_editor_tailscale_authorization_owner()
            .unwrap();
        let draft = || crate::section::preview::EditorProxySaveDraft::Proxy {
            proxy_path: fixture.edited.clone(),
            mutation: crate::named_tunnel::editor::ProxyDraftMutation::Add {
                name: "Mock".into(),
                definition: crate::profile::parse_proxy_definition("reject").unwrap(),
            },
        };
        for candidate in [&owner, "mock-unknown-owner"] {
            assert!(
                EditorControl::new(&plane)
                    .prepare_editor_tailscale_save_preview(
                        candidate,
                        "mock-unknown-task",
                        draft(),
                        None,
                        false,
                    )
                    .await
                    .is_err()
            );
        }
        EditorControl::new(&plane).close_editor_tailscale_authorization_owner(&owner);
        assert!(
            EditorControl::new(&plane)
                .prepare_editor_tailscale_save_preview(
                    &owner,
                    "mock-unknown-task",
                    draft(),
                    None,
                    false,
                )
                .await
                .is_err()
        );
        for directory in ["tailscale/pending-v1", "tailscale/registry-v1"] {
            assert!(!fixture.directories.state_dir.join(directory).exists());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn prepared_publication_rejects_unowned_or_closed_requests_without_creating_storage() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let owner = EditorControl::new(&plane)
            .create_editor_tailscale_authorization_owner()
            .unwrap();
        for candidate in [&owner, "mock-unknown-owner"] {
            assert!(
                EditorControl::new(&plane)
                    .prepare_editor_tailscale_publication(
                        candidate,
                        "mock-unknown-task",
                        &"1".repeat(32),
                    )
                    .await
                    .is_err()
            );
        }
        EditorControl::new(&plane).close_editor_tailscale_authorization_owner(&owner);
        assert!(
            EditorControl::new(&plane)
                .prepare_editor_tailscale_publication(&owner, "mock-unknown-task", &"1".repeat(32),)
                .await
                .is_err()
        );
        for directory in [
            "tailscale/pending-v1",
            "tailscale/transactions-v1",
            "tailscale/registry-v1",
        ] {
            assert!(!fixture.directories.state_dir.join(directory).exists());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn current_activation_decision_and_commit_reject_unowned_or_closed_requests_without_writes()
     {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let owner = EditorControl::new(&plane)
            .create_editor_tailscale_authorization_owner()
            .unwrap();
        for request_owner in [&owner, "mock-unknown-owner"] {
            assert!(
                EditorControl::new(&plane)
                    .commit_editor_tailscale_current_save(
                        request_owner,
                        "mock-unknown-task",
                        &"1".repeat(32),
                        &"2".repeat(32),
                        &"3".repeat(32),
                        &"4".repeat(32),
                    )
                    .await
                    .is_err()
            );
            assert!(
                EditorControl::new(&plane)
                    .decide_editor_tailscale_current_activation(
                        request_owner,
                        "mock-unknown-task",
                        &"1".repeat(32),
                        &"2".repeat(32),
                        &"3".repeat(32),
                        &"4".repeat(32),
                    )
                    .await
                    .is_err()
            );
        }
        EditorControl::new(&plane).close_editor_tailscale_authorization_owner(&owner);
        assert!(
            EditorControl::new(&plane)
                .commit_editor_tailscale_current_save(
                    &owner,
                    "mock-unknown-task",
                    &"1".repeat(32),
                    &"2".repeat(32),
                    &"3".repeat(32),
                    &"4".repeat(32),
                )
                .await
                .is_err()
        );
        assert!(
            EditorControl::new(&plane)
                .decide_editor_tailscale_current_activation(
                    &owner,
                    "mock-unknown-task",
                    &"1".repeat(32),
                    &"2".repeat(32),
                    &"3".repeat(32),
                    &"4".repeat(32),
                )
                .await
                .is_err()
        );
        for directory in [
            "tailscale/pending-v1",
            "tailscale/transactions-v1",
            "tailscale/registry-v1",
        ] {
            assert!(!fixture.directories.state_dir.join(directory).exists());
        }
        assert_eq!(plane.state.load().revision, 7);
        assert_eq!(plane.active_profile_path(), fixture.active);
    }

    #[cfg(unix)]
    async fn authorization_save_drafts(
        fixture: &Fixture,
        plane: &Arc<ControlPlane>,
        with_keystore: bool,
    ) -> (
        crate::section::preview::EditorProxySaveDraft,
        Option<crate::section::preview::EditorKeystoreDraft>,
    ) {
        use crate::named_tunnel::editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
        use crate::section::preview::{
            EditorKeystoreDraft, EditorKeystoreDraftSource, EditorProxySaveDraft,
            read_cached_named_tunnel_proxy_sources,
        };
        let original = std::fs::read_to_string(&fixture.edited).unwrap();
        let entry = crate::profile::proxy_profile_entries(&original)
            .unwrap()
            .remove(0);
        let definition = entry.definition.unwrap();
        let inputs = EditorControl::new(plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        let context = read_cached_named_tunnel_proxy_sources(
            &fixture.edited,
            &fixture.edited,
            &fixture.directories.cache_dir,
            None,
            &definition,
            Some(inputs.sources.binding()),
        )
        .await
        .unwrap();
        let node = EditorProxySaveDraft::NamedTunnel {
            original_name: None,
            draft: crate::named_tunnel::sources::BoundNamedTunnelProxyDraft {
                profile_path: fixture.edited.clone(),
                proxy_path: fixture.edited.clone(),
                installed_dir: None,
                expected_binding: context.sources.binding,
                mutation: ProxyDraftMutation::Update {
                    line: entry.line,
                    expected_raw_line: entry.raw_line,
                    definition,
                },
                tunnel_sources: vec![NamedTunnelSourceDraft {
                    path: context.sources.tunnel_sources[0].path.clone(),
                    section: "Tailscale".into(),
                    name: "mock-tailnet".into(),
                    changes: vec![crate::profile::ProfileValueChange {
                        key: "hostname".into(),
                        expected_value: String::new(),
                        value: Some("mock-editor-device".into()),
                    }],
                    declarations: vec![],
                    blocks: vec![],
                }],
                acknowledge_shared_references: false,
            },
        };
        let keystore = with_keystore.then(|| EditorKeystoreDraft {
            expected_binding: inputs.sources.binding().into(),
            sources: vec![EditorKeystoreDraftSource {
                path: fixture.root.join("DraftKeys.conf").canonicalize().unwrap(),
                original: std::fs::read_to_string(fixture.root.join("DraftKeys.conf")).unwrap(),
                mutations: vec![crate::profile::KeystoreProfileMutation::Add {
                    name: "DraftKey".into(),
                    definition: crate::profile::parse_keystore_definition(
                        "type=openssh-private-key,base64=bW9jay1rZXk=",
                    )
                    .unwrap(),
                }],
            }],
            steps: vec![],
        });
        (node, keystore)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn current_profile_copy_save_publishes_new_sources_and_activates_owned_snapshot() {
        exercise_current_profile_copy_save("normal").await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn current_profile_copy_save_keeps_activation_owner_after_caller_cancel_or_drop() {
        for interrupted in ["cancel", "drop"] {
            exercise_current_profile_copy_save(interrupted).await;
        }
    }

    #[cfg(unix)]
    async fn exercise_current_profile_copy_save(interrupted: &str) {
        use crate::named_tunnel::editor::ProxyDraftMutation;
        use crate::named_tunnel::sources::{BoundNamedTunnelProxyDraft, EditorNamedTunnelDraft};
        use EditorTailscaleAuthorizationTaskStatus as Status;
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .expect("Copy activation integration requires loopback TCP binding");
        drop(listener);
        let mut fixture = Fixture::new();
        let seed = fixture.plane().await;
        let mut request =
            authorization_request(&fixture, &seed, "mock-seed-owner", "touch \"$0.approved\"")
                .await;
        let source = "[General]\nmixed-port=0\ndns-server=127.0.0.1:9\n[Proxy]\nOriginal=tailscale,section-name=mock-tailnet\n[Tailscale mock-tailnet]\n#!include Tunnel.conf\n[Rule]\nFINAL,DIRECT\n";
        let tunnel = fixture.root.join("Tunnel.conf");
        let tunnel_source = "[Tailscale mock-tailnet]\ninteractive-login=true\ncontrol-url=https://control.example.test\nexit-node=auto\nauto-add-magic-dns-rule=false\n";
        std::fs::write(&fixture.edited, source).unwrap();
        std::fs::write(&tunnel, tunnel_source).unwrap();
        // Copy graphs address their root canonically; temp directories may be symlinks.
        fixture.active = fixture.edited.canonicalize().unwrap();
        let plane = fixture.plane().await;
        let tasks = plane
            .extensions()
            .get_or_init::<authorization_tasks::EditorTailscaleAuthorizationTasks>();
        let owner = tasks.create_owner().unwrap();
        let original = plane.state.load_full();
        let entry = crate::profile::proxy_profile_entries(source)
            .unwrap()
            .remove(0);
        // The control plane binds drafts to its installed module directory.
        let installed_dir = fixture.directories.state_dir.join("modules");
        let prepared = crate::unlink::transaction::prepare_copied_named_tunnel_proxy_graph(
            &fixture.edited,
            &fixture.edited,
            &fixture.directories.cache_dir,
            Some(&installed_dir),
            entry.definition.unwrap(),
        )
        .await
        .unwrap();
        let graph = Arc::new(prepared.graph);
        assert!(!graph.graph().new_documents.is_empty());
        let copied_section = prepared.sources.sources.name.clone();
        let draft = BoundNamedTunnelProxyDraft {
            profile_path: fixture.edited.clone(),
            proxy_path: fixture.edited.clone(),
            installed_dir: Some(installed_dir),
            expected_binding: prepared.sources.sources.binding,
            mutation: ProxyDraftMutation::Duplicate {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                name: "Copy".into(),
                definition: prepared.definition.clone(),
            },
            tunnel_sources: Vec::new(),
            acknowledge_shared_references: false,
        };
        request.owner = owner.clone();
        request.definition = prepared.definition;
        request.expected_binding = Some(prepared.sources.namespace_binding);
        request.named_tunnel_draft = Some(EditorNamedTunnelDraft {
            draft: serde_json::from_slice(&serde_json::to_vec(&draft).unwrap()).unwrap(),
            original_name: None,
            copy_graph: Some(graph),
        });
        let available_permits = tasks.available_permits();
        let task = tasks.start(EditorControl::new(&plane), request).unwrap();
        wait_authorization_task(&tasks, &owner, &task.id, Status::Authorized).await;
        tasks
            .stage_identity(EditorControl::new(&plane), &owner, &task.id)
            .await
            .unwrap();
        let preview = EditorControl::new(&plane)
            .prepare_editor_tailscale_copy_save_preview(&owner, &task.id, draft, None, false)
            .await
            .unwrap();
        let plan = preview.plan().plan();
        let stage = |target: &Path, body: &str, extension: &str| {
            let path = target.with_extension(extension);
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .unwrap();
            file.write_all(body.as_bytes()).unwrap();
            EditorTailscaleCandidateFile {
                target: target.to_path_buf(),
                path,
            }
        };
        let creations = plan
            .new_documents
            .iter()
            .map(|document| stage(&document.path, &document.source, "candidate"))
            .collect::<Vec<_>>();
        let candidates = plan
            .edit
            .documents
            .iter()
            .filter(|document| document.original != document.source)
            .map(|document| stage(&document.path, &document.source, "candidate"))
            .collect::<Vec<_>>();
        let restores = plan
            .edit
            .documents
            .iter()
            .filter(|document| document.original != document.source)
            .map(|document| stage(&document.path, &document.original, "restore"))
            .collect::<Vec<_>>();
        let (publication, receipt) = EditorControl::new(&plane)
            .prepare_editor_tailscale_copy_files(
                &owner,
                &task.id,
                &preview.id,
                (creations.clone(), candidates.clone(), restores.clone()),
            )
            .await
            .unwrap();
        let token = EditorControl::new(&plane)
            .begin_editor_tailscale_copy_file_publication(
                &owner,
                &task.id,
                &preview.id,
                &publication,
                &receipt,
            )
            .await
            .unwrap();
        for file in creations.iter().chain(&candidates) {
            std::fs::rename(&file.path, &file.target).unwrap();
        }
        let ids = (&preview.id[..], &publication[..], &token[..]);
        tasks
            .publish_registration(EditorControl::new(&plane), &owner, &task.id, ids)
            .await
            .unwrap();
        tasks
            .prepare_candidate_runtime(EditorControl::new(&plane), &owner, &task.id, ids)
            .await
            .unwrap();
        let intent = tasks
            .prepare_runtime_commit(EditorControl::new(&plane), &owner, &task.id, ids)
            .await
            .unwrap();
        tasks
            .prepare_production_runtime(EditorControl::new(&plane), &owner, &task.id, ids, &intent)
            .await
            .unwrap();
        tasks
            .exchange_registration_selection(
                EditorControl::new(&plane),
                &owner,
                &task.id,
                ids,
                &intent,
            )
            .await
            .unwrap();
        let completed = Arc::new(tokio::sync::Notify::new());
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let decided = Arc::new(tokio::sync::Notify::new());
        let decision_gate = Arc::new(tokio::sync::Semaphore::new(0));
        struct ReleaseGate(Arc<tokio::sync::Semaphore>);
        impl Drop for ReleaseGate {
            fn drop(&mut self) {
                self.0.add_permits(1);
            }
        }
        let _release = ReleaseGate(Arc::clone(&gate));
        let _release_decision = ReleaseGate(Arc::clone(&decision_gate));
        {
            let session = tasks.session_owner(&owner, &task.id);
            let mut session = session.lock().await;
            session.pause_current_activation(Arc::clone(&decided), Arc::clone(&decision_gate));
            session.pause_current_completion(Arc::clone(&completed), Arc::clone(&gate));
        }
        let worker_plane = Arc::clone(&plane);
        let worker_owner = owner.clone();
        let worker_task = task.id.clone();
        let worker_ids = [
            preview.id.clone(),
            publication.clone(),
            token.clone(),
            intent.clone(),
        ];
        let mut worker = tokio::spawn(async move {
            EditorControl::new(&worker_plane)
                .commit_editor_tailscale_current_save(
                    &worker_owner,
                    &worker_task,
                    &worker_ids[0],
                    &worker_ids[1],
                    &worker_ids[2],
                    &worker_ids[3],
                )
                .await
        });
        tokio::select! {
            _ = decided.notified() => {},
            outcome = &mut worker => panic!("copy save did not decide activation: {outcome:?}"),
            _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => panic!("copy save did not reach decision"),
        }
        assert!(Arc::ptr_eq(&plane.state.load_full(), &original));
        assert_eq!(tasks.available_permits(), available_permits - 1);
        match interrupted {
            "normal" => {}
            "cancel" => {
                tasks.cancel(&owner, &task.id).unwrap();
            }
            "drop" => worker.abort(),
            _ => unreachable!(),
        }
        decision_gate.add_permits(1);
        tokio::time::timeout(std::time::Duration::from_secs(5), completed.notified())
            .await
            .unwrap();
        let active = plane.state.load_full();
        assert!(!Arc::ptr_eq(&active, &original));
        assert_eq!(active.revision, original.revision + 1);
        assert!(
            active
                .profile
                .sections_named("Tailscale")
                .any(|section| section.arg.as_deref() == Some(&copied_section))
        );
        assert_eq!(std::fs::read_to_string(&tunnel).unwrap(), tunnel_source);
        for document in &plan.new_documents {
            assert_eq!(
                std::fs::read_to_string(&document.path).unwrap(),
                document.source
            );
        }
        let journal_path = fixture
            .directories
            .state_dir
            .join("tailscale/transactions-v1")
            .join(format!("{publication}.json"));
        let records = serde_json::Deserializer::from_slice(&std::fs::read(&journal_path).unwrap())
            .into_iter::<serde_json::Value>()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(records.len(), 8);
        assert_eq!(records[6]["phase"], "runtime_activation_decided");
        assert_eq!(records[7]["phase"], "runtime_activated");
        assert_eq!(records[7]["active_revision"], active.revision);
        gate.add_permits(1);
        let outcome = worker.await;
        match interrupted {
            "normal" => assert_eq!(outcome.unwrap().unwrap(), intent),
            "cancel" => assert!(outcome.unwrap().is_err()),
            "drop" => assert!(outcome.unwrap_err().is_cancelled()),
            _ => unreachable!(),
        }
        wait_authorization_task(&tasks, &owner, &task.id, Status::Saved).await;
        assert_eq!(tasks.available_permits(), available_permits);
        assert!(!journal_path.exists());
        // Restore staging remains owned by the caller that created it.
        for file in &restores {
            std::fs::remove_file(&file.path).unwrap();
        }
        assert!(!tasks.storage_root(&task.id).exists());
        plane.listeners.lock().await.stop_accepting().await;
        tasks
            .shutdown(std::time::Duration::from_secs(2))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn current_profile_save_activates_the_owned_graph_after_caller_cancel_or_drop() {
        for interrupted in ["normal", "cancel", "drop"] {
            exercise_current_profile_save(interrupted).await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn current_profile_save_retains_uncertain_commit_after_external_changes() {
        for interrupted in [
            "source-before-swap",
            "source-after-swap",
            "journal-after-swap",
            "listener-before-swap",
        ] {
            exercise_current_profile_save(interrupted).await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn current_profile_save_reports_unsafe_target_listeners() {
        exercise_current_profile_save("unsafe-listener").await;
    }

    #[cfg(unix)]
    async fn exercise_current_profile_save(interrupted: &str) {
        use crate::tailscale::publication::tests::stage_contents;
        use EditorTailscaleAuthorizationTaskStatus as Status;
        struct ReleaseGates(Vec<Arc<tokio::sync::Semaphore>>);
        impl Drop for ReleaseGates {
            fn drop(&mut self) {
                for gate in &self.0 {
                    gate.add_permits(1);
                }
            }
        }
        {
            let mut fixture = Fixture::new();
            let seed = fixture.plane().await;
            let _seed_request =
                authorization_request(&fixture, &seed, "mock-seed-owner", "touch \"$0.approved\"")
                    .await;
            let occupied = (interrupted == "listener-before-swap")
                .then(|| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
            let initial_source = format!(
                "[General]\nmixed-port=0\ndns-server=127.0.0.1:9\n{}",
                std::fs::read_to_string(&fixture.edited).unwrap().replace(
                    "exit-node=auto\n",
                    "exit-node=auto\nauto-add-magic-dns-rule=false\n"
                )
            );
            let production_source = if let Some(occupied) = &occupied {
                initial_source.replacen(
                    "mixed-port=0",
                    &format!(
                        "http-listen=127.0.0.1:0\nsocks5-listen=127.0.0.1:{}",
                        occupied.local_addr().unwrap().port()
                    ),
                    1,
                )
            } else {
                initial_source.clone()
            };
            std::fs::write(&fixture.active, &initial_source).unwrap();
            let plane = if interrupted == "unsafe-listener" {
                // Saved profiles inherit a public listener without a LAN guard.
                let effective = crate::runtime::EffectiveConfigOptions {
                    listen: Some("0.0.0.0".into()),
                    ..Default::default()
                };
                fixture
                    .plane_with_effective(&Default::default(), effective)
                    .await
            } else {
                fixture.plane().await
            };
            plane
                .extensions()
                .install(Arc::new(
                    authorization_tasks::EditorTailscaleAuthorizationTasks::new(
                        1,
                        4,
                        std::time::Duration::from_secs(30),
                    ),
                ))
                .unwrap();
            if occupied.is_some() {
                let plan = plane
                    .transparent
                    .reload_config
                    .candidate_listener_security
                    .plan(&plane.state.load().profile);
                plane
                    .listeners
                    .lock()
                    .await
                    .reconcile(plan.data_addrs(), None, Vec::new())
                    .await
                    .unwrap();
                assert_eq!(plane.readiness.snapshot().listeners.active, 1);
            }
            std::mem::swap(&mut fixture.active, &mut fixture.edited);
            let tasks = plane
                .extensions()
                .get_or_init::<authorization_tasks::EditorTailscaleAuthorizationTasks>();
            let owner = tasks.create_owner().unwrap();
            let request =
                authorization_request(&fixture, &plane, &owner, "touch \"$0.approved\"").await;
            std::fs::write(&fixture.edited, &production_source).unwrap();
            let original = plane.state.load_full();
            let original_stores = plane.current_stores();
            let task = tasks.start(EditorControl::new(&plane), request).unwrap();
            wait_authorization_task(&tasks, &owner, &task.id, Status::Authorized).await;
            let storage_root = tasks.storage_root(&task.id);
            tasks
                .stage_identity(EditorControl::new(&plane), &owner, &task.id)
                .await
                .unwrap();
            let (node, keystore) = authorization_save_drafts(&fixture, &plane, false).await;
            let preview = tasks
                .prepare_save_preview(
                    EditorControl::new(&plane),
                    &owner,
                    &task.id,
                    node,
                    keystore,
                    false,
                )
                .await
                .unwrap();
            let journal = tasks
                .prepare_publication(EditorControl::new(&plane), &owner, &task.id, &preview.id)
                .await
                .unwrap();
            let candidates = stage_contents(preview.plan(), false);
            let restores = stage_contents(preview.plan(), true);
            let sealed = tasks
                .seal_candidate_files(
                    EditorControl::new(&plane),
                    &owner,
                    &task.id,
                    &preview.id,
                    &journal.id,
                    candidates.clone(),
                )
                .await
                .unwrap();
            let restored = tasks
                .seal_restore_files(
                    EditorControl::new(&plane),
                    &owner,
                    &task.id,
                    &preview.id,
                    &journal.id,
                    restores.clone(),
                )
                .await
                .unwrap();
            let ids = (
                &preview.id[..],
                &journal.id[..],
                &sealed.id[..],
                &restored.id[..],
            );
            tasks
                .checkpoint_files(EditorControl::new(&plane), &owner, &task.id, ids)
                .await
                .unwrap();
            let token = tasks
                .begin_file_publication(EditorControl::new(&plane), &owner, &task.id, ids)
                .await
                .unwrap();
            for file in &candidates {
                std::fs::rename(&file.path, &file.target).unwrap();
            }
            let ids = (&preview.id[..], &journal.id[..], &token[..]);
            tasks
                .publish_registration(EditorControl::new(&plane), &owner, &task.id, ids)
                .await
                .unwrap();
            tasks
                .prepare_candidate_runtime(EditorControl::new(&plane), &owner, &task.id, ids)
                .await
                .unwrap();
            let intent = tasks
                .prepare_runtime_commit(EditorControl::new(&plane), &owner, &task.id, ids)
                .await
                .unwrap();
            let production = tasks
                .prepare_production_runtime(
                    EditorControl::new(&plane),
                    &owner,
                    &task.id,
                    ids,
                    &intent,
                )
                .await;
            if interrupted == "unsafe-listener" {
                let error = production.err().unwrap();
                assert_eq!(
                    error.to_string(),
                    "Profile proxy listeners are reachable from other devices without access control"
                );
                assert!(
                    error
                        .downcast_ref::<EditorTailscaleSaveRejection>()
                        .is_some()
                );
                assert!(Arc::ptr_eq(&plane.state.load_full(), &original));
                tasks.cancel(&owner, &task.id).unwrap();
                wait_authorization_task(&tasks, &owner, &task.id, Status::CleanupRequired).await;
                for file in &restores {
                    std::fs::rename(&file.path, &file.target).unwrap();
                }
                assert_eq!(
                    tasks.retry_cleanup(&owner, &task.id).await.unwrap().status,
                    Status::Failed
                );
                assert_eq!(
                    std::fs::read_to_string(&fixture.edited).unwrap(),
                    production_source
                );
                assert!(Arc::ptr_eq(&plane.state.load_full(), &original));
                tasks
                    .shutdown(std::time::Duration::from_secs(2))
                    .await
                    .unwrap();
                return;
            }
            production.unwrap();
            tasks
                .exchange_registration_selection(
                    EditorControl::new(&plane),
                    &owner,
                    &task.id,
                    ids,
                    &intent,
                )
                .await
                .unwrap();
            assert!(
                tasks
                    .commit_save_only(EditorControl::new(&plane), &owner, &task.id, ids, &intent)
                    .await
                    .is_err()
            );
            let session = tasks.session_owner(&owner, &task.id);
            let decided = Arc::new(tokio::sync::Notify::new());
            let decision_gate = Arc::new(tokio::sync::Semaphore::new(0));
            let completed = Arc::new(tokio::sync::Notify::new());
            let completion_gate = Arc::new(tokio::sync::Semaphore::new(0));
            let activated = Arc::new(tokio::sync::Notify::new());
            let receipt_gate = Arc::new(tokio::sync::Semaphore::new(0));
            let _release = ReleaseGates(vec![
                Arc::clone(&decision_gate),
                Arc::clone(&completion_gate),
                Arc::clone(&receipt_gate),
            ]);
            {
                let mut session = session.lock().await;
                session.pause_current_activation(Arc::clone(&decided), Arc::clone(&decision_gate));
                session
                    .pause_current_completion(Arc::clone(&completed), Arc::clone(&completion_gate));
                if interrupted.ends_with("after-swap") {
                    session
                        .pause_current_receipt(Arc::clone(&activated), Arc::clone(&receipt_gate));
                }
            }
            let worker_plane = Arc::clone(&plane);
            let worker_owner = owner.clone();
            let worker_task = task.id.clone();
            let worker_ids = [
                preview.id.clone(),
                journal.id.clone(),
                token.clone(),
                intent.clone(),
            ];
            let mut worker = tokio::spawn(async move {
                EditorControl::new(&worker_plane)
                    .commit_editor_tailscale_current_save(
                        &worker_owner,
                        &worker_task,
                        &worker_ids[0],
                        &worker_ids[1],
                        &worker_ids[2],
                        &worker_ids[3],
                    )
                    .await
            });
            tokio::select! {
                _ = decided.notified() => {},
                outcome = &mut worker => panic!("current save did not decide: {outcome:?}"),
                _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => panic!("current save did not reach decision"),
            }
            assert_eq!(plane.state.load().revision, 7);
            assert_eq!(tasks.available_permits(), 0);
            let journal_path = fixture
                .directories
                .state_dir
                .join("tailscale/transactions-v1")
                .join(format!("{}.json", journal.id));
            if interrupted == "cancel" {
                tasks.cancel(&owner, &task.id).unwrap();
            }
            if interrupted == "drop" {
                worker.abort();
            }
            let fault = interrupted.contains("swap");
            let published = std::fs::read(&fixture.edited).unwrap();
            let decided_bytes = std::fs::read(&journal_path).unwrap();
            let foreign_source = [published.as_slice(), b"\n# mock-external-edit\n"].concat();
            if interrupted == "source-before-swap" {
                std::fs::write(&fixture.edited, &foreign_source).unwrap();
            }
            decision_gate.add_permits(1);
            if interrupted.ends_with("after-swap") {
                tokio::select! {
                    _ = activated.notified() => {},
                    outcome = &mut worker => panic!("current save did not activate: {outcome:?}"),
                    _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => panic!("current save did not reach activation"),
                }
                assert_eq!(plane.state.load().revision, 8);
                assert_eq!(std::fs::read(&journal_path).unwrap(), decided_bytes);
                if interrupted == "source-after-swap" {
                    std::fs::write(&fixture.edited, &foreign_source).unwrap();
                } else {
                    let mut altered = decided_bytes.clone();
                    altered[0] = b'!';
                    std::fs::write(&journal_path, altered).unwrap();
                }
                receipt_gate.add_permits(1);
            }
            if fault {
                let error = worker.await.unwrap().unwrap_err();
                if occupied.is_some() {
                    assert!(format!("{error:#}").contains("migrate reusable listeners"));
                }
                wait_authorization_task(&tasks, &owner, &task.id, Status::CleanupRequired).await;
                assert_eq!(tasks.available_permits(), 0);
                assert!(storage_root.exists());
                assert!(journal_path.exists());
                let active = plane.state.load_full();
                if interrupted.ends_with("before-swap") {
                    assert!(Arc::ptr_eq(&active, &original));
                    assert!(Arc::ptr_eq(&plane.current_stores(), &original_stores));
                    assert_eq!(active.revision, 7);
                    assert_eq!(
                        plane.readiness.snapshot().listeners.active,
                        usize::from(occupied.is_some())
                    );
                } else {
                    assert!(!Arc::ptr_eq(&active, &original));
                    assert!(Arc::ptr_eq(&plane.current_stores(), &original_stores));
                    assert_eq!(active.revision, 8);
                    assert!(active.scripts.enabled());
                    assert_eq!(plane.readiness.snapshot().listeners.active, 1);
                }
                assert!(!session.lock().await.is_saved());
                // Neither cancellation nor cleanup retry grants rollback after a decision.
                tasks.cancel(&owner, &task.id).unwrap();
                assert_eq!(
                    tasks.retry_cleanup(&owner, &task.id).await.unwrap().status,
                    Status::CleanupRequired
                );
                assert_eq!(tasks.available_permits(), 0);
                assert!(storage_root.exists());
                for restore in &restores {
                    assert!(restore.path.exists());
                }
                if interrupted.starts_with("source") {
                    assert_eq!(std::fs::read(&fixture.edited).unwrap(), foreign_source);
                    assert_eq!(std::fs::read(&journal_path).unwrap(), decided_bytes);
                } else if interrupted == "journal-after-swap" {
                    assert_eq!(std::fs::read(&fixture.edited).unwrap(), published);
                    assert_eq!(std::fs::read(&journal_path).unwrap()[0], b'!');
                } else {
                    assert_eq!(std::fs::read(&fixture.edited).unwrap(), published);
                    assert_eq!(std::fs::read(&journal_path).unwrap(), decided_bytes);
                }
                assert!(Arc::ptr_eq(&plane.state.load_full(), &active));
                plane.listeners.lock().await.stop_accepting().await;
                assert!(
                    tasks
                        .shutdown(std::time::Duration::from_secs(2))
                        .await
                        .is_err()
                );
                assert!(storage_root.exists());
                assert!(journal_path.exists());
                drop(session);
                drop(tasks);
                drop(plane);
                use crate::tailscale::publication::recovery::{
                    EditorTailscaleJournalState, inspect_all,
                };
                // A child forked by a concurrent test shares the journal lock
                // until it execs, so only a lasting lock means a leaked owner.
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                let inspection = loop {
                    let inspection = inspect_all(
                        &fixture.directories.state_dir,
                        &tokio_util::sync::CancellationToken::new(),
                    )
                    .unwrap();
                    if inspection.first().map(|journal| journal.state)
                        != Some(EditorTailscaleJournalState::InUse)
                        || std::time::Instant::now() >= deadline
                    {
                        break inspection;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                };
                assert_eq!(inspection.len(), 1);
                assert_eq!(
                    inspection[0].state,
                    if interrupted.starts_with("source") {
                        EditorTailscaleJournalState::SourceChanged
                    } else if occupied.is_some() {
                        EditorTailscaleJournalState::RuntimeActivationUnconfirmed
                    } else {
                        EditorTailscaleJournalState::InvalidJournal
                    }
                );
                assert!(storage_root.exists());
                assert!(journal_path.exists());
                for restore in &restores {
                    assert!(restore.path.exists());
                }
                return;
            }
            tokio::time::timeout(std::time::Duration::from_secs(5), completed.notified())
                .await
                .unwrap();
            let active = plane.state.load_full();
            assert_eq!(active.revision, 8);
            assert!(!Arc::ptr_eq(&active, &original));
            assert_eq!(plane.active_profile_path(), fixture.edited);
            assert!(active.engine.editor_storage_lease().is_none());
            assert!(active.scripts.enabled());
            assert_eq!(plane.readiness.snapshot().listeners.active, 1);
            let records =
                serde_json::Deserializer::from_slice(&std::fs::read(&journal_path).unwrap())
                    .into_iter::<serde_json::Value>()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
            assert_eq!(records.len(), 8);
            assert_eq!(records[6]["phase"], "runtime_activation_decided");
            assert_eq!(records[7]["phase"], "runtime_activated");
            assert_eq!(records[7]["active_revision"], 8);
            if interrupted == "normal" {
                use crate::tailscale::publication::recovery::{
                    EditorTailscaleJournalState, inspect_all, validate_activated_journal_for_test,
                };
                let bytes = std::fs::read(&journal_path).unwrap();
                let inspect = || {
                    inspect_all(
                        &fixture.directories.state_dir,
                        &tokio_util::sync::CancellationToken::new(),
                    )
                    .unwrap()[0]
                        .state
                };
                assert_eq!(inspect(), EditorTailscaleJournalState::InUse);
                validate_activated_journal_for_test(&bytes, &journal.id).unwrap();
                for (key, value) in [
                    ("active_revision", serde_json::json!(7)),
                    ("active_profile", serde_json::json!(fixture.active)),
                    ("decision_sha256", serde_json::json!("0".repeat(64))),
                    (
                        "candidate_profile_sha256",
                        serde_json::json!("0".repeat(64)),
                    ),
                    ("intent", serde_json::json!("0".repeat(32))),
                    ("unexpected", serde_json::json!(true)),
                ] {
                    let mut altered = records.clone();
                    altered[7][key] = value;
                    let altered = altered
                        .iter()
                        .map(serde_json::to_string)
                        .collect::<Result<Vec<_>, _>>()
                        .unwrap()
                        .join("\n");
                    assert!(
                        validate_activated_journal_for_test(altered.as_bytes(), &journal.id)
                            .is_err()
                    );
                }
                let receipt = serde_json::to_string(&records[7]).unwrap();
                let duplicate = receipt.replacen("{", "{\"active_revision\":8,", 1);
                let prefix = records[..7]
                    .iter()
                    .map(serde_json::to_string)
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap()
                    .join("\n");
                assert!(
                    validate_activated_journal_for_test(
                        format!("{prefix}\n{duplicate}").as_bytes(),
                        &journal.id
                    )
                    .is_err()
                );
                validate_activated_journal_for_test(&bytes, &journal.id).unwrap();
            }
            completion_gate.add_permits(1);
            let outcome = worker.await;
            match interrupted {
                "normal" => assert_eq!(outcome.unwrap().unwrap(), intent),
                "cancel" => assert!(outcome.unwrap().is_err()),
                "drop" => assert!(outcome.unwrap_err().is_cancelled()),
                _ => unreachable!(),
            }
            wait_authorization_task(&tasks, &owner, &task.id, Status::Saved).await;
            assert_eq!(tasks.available_permits(), 1);
            assert!(!storage_root.exists());
            assert!(!journal_path.exists());
            assert_eq!(plane.state.load().revision, 8);
            plane.listeners.lock().await.stop_accepting().await;
            tasks
                .shutdown(std::time::Duration::from_secs(2))
                .await
                .unwrap();
        }
    }

    /// Each scenario owns its fixture, plane and task registry, so they run
    /// as separate tests instead of one long serial loop.
    #[cfg(unix)]
    macro_rules! prepared_publication_scenarios {
        ($($name:ident => ($retirement:literal, $with_keystore:literal),)*) => {
            mod prepared_publication_task_binds_final_preview_and_retains_joint_cleanup_ownership {
                $(
                    #[tokio::test]
                    async fn $name() {
                        super::run_prepared_publication_scenario($retirement, $with_keystore).await;
                    }
                )*
            }
        };
    }

    #[cfg(unix)]
    prepared_publication_scenarios! {
        cancel => ("cancel", false),
        source => ("source", true),
        expire => ("expire", true),
        stop => ("stop", true),
        candidate => ("candidate", true),
        restore => ("restore", true),
        publish_cancel => ("publish-cancel", true),
        publish_stop => ("publish-stop", true),
        publish_expire => ("publish-expire", true),
        publish_foreign => ("publish-foreign", true),
        publish_network => ("publish-network", true),
        publish_concurrent => ("publish-concurrent", true),
        publish_runtime => ("publish-runtime", true),
        publish_registration => ("publish-registration", true),
        publish_candidate => ("publish-candidate", true),
        publish_candidate_commit => ("publish-candidate-commit", true),
        publish_candidate_production => ("publish-candidate-production", true),
        publish_candidate_production_exchange => ("publish-candidate-production-exchange", true),
        publish_candidate_production_exchange_network => ("publish-candidate-production-exchange-network", true),
        publish_candidate_production_exchange_save => ("publish-candidate-production-exchange-save", true),
        publish_candidate_production_exchange_save_cleanup => ("publish-candidate-production-exchange-save-cleanup", true),
        publish_candidate_network => ("publish-candidate-network", true),
        publish_candidate_drop => ("publish-candidate-drop", true),
        publish_candidate_inflight_cancel => ("publish-candidate-inflight-cancel", true),
        publish_candidate_inflight_stop => ("publish-candidate-inflight-stop", true),
        publish_candidate_inflight_expire => ("publish-candidate-inflight-expire", true),
    }

    #[cfg(unix)]
    async fn run_prepared_publication_scenario(retirement: &'static str, with_keystore: bool) {
        use crate::tailscale::publication::recovery::{EditorTailscaleJournalState, inspect_all};
        use EditorTailscaleAuthorizationTaskStatus as Status;
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt as _;
        let fixture = Fixture::new();
        if retirement.starts_with("publish-candidate-production") {
            std::fs::write(
                &fixture.active,
                "[General]\ndns-server=192.0.2.53\n[MTProto]\ninterface=127.0.0.1\nport=43124\nsecret=000102030405060708090a0b0c0d0e0f\n[Rule]\nFINAL,DIRECT\n",
            )
            .unwrap();
        }
        let mut plane = fixture.plane().await;
        if retirement.starts_with("publish-candidate-production") {
            Arc::get_mut(&mut plane)
                .unwrap()
                .transparent
                .reload_config
                .effective
                .mtproto_port = Some(43125);
        }
        // Expiring scenarios advance the clock past this lifetime once
        // they reach the step under test, so it only needs to outlast
        // every step of a loaded test run.
        let lifetime = std::time::Duration::from_secs(60);
        let tasks = Arc::new(authorization_tasks::EditorTailscaleAuthorizationTasks::new(
            1, 4, lifetime,
        ));
        let owner = tasks.create_owner().unwrap();
        let other = tasks.create_owner().unwrap();
        let request =
            authorization_request(&fixture, &plane, &owner, "touch \"$0.approved\"").await;
        let keys = fixture.root.join("DraftKeys.conf");
        let key_original = "# mock independent source\n[Keystore]\n";
        if with_keystore {
            std::fs::write(&keys, key_original).unwrap();
            let text = std::fs::read_to_string(&fixture.edited).unwrap();
            std::fs::write(
                &fixture.edited,
                format!("{text}[Keystore]\n#!include DraftKeys.conf\n"),
            )
            .unwrap();
        }
        let target_mtproto = retirement == "publish-candidate-production-exchange";
        if target_mtproto {
            let text = std::fs::read_to_string(&fixture.edited).unwrap();
            std::fs::write(
                &fixture.edited,
                format!("{text}[MTProto]\ninterface=127.0.0.1\nport=43126\nsecret=000102030405060708090a0b0c0d0e0f\n"),
            )
            .unwrap();
        }
        let original = std::fs::read(&fixture.edited).unwrap();
        let original_revision = plane.state.load().revision;
        let task = tasks.start(EditorControl::new(&plane), request).unwrap();
        wait_authorization_task(&tasks, &owner, &task.id, Status::Authorized).await;
        let root = tasks.storage_root(&task.id);
        let staged = tasks
            .stage_identity(EditorControl::new(&plane), &owner, &task.id)
            .await
            .unwrap();
        let (node, keystore) = authorization_save_drafts(&fixture, &plane, with_keystore).await;
        let serialized_node = serde_json::to_vec(&node).unwrap();
        for (key, expected_value, value) in [
            ("auth-key", "", "mock-secret"),
            (
                "control-url",
                "https://control.example.test",
                "https://other.example.test",
            ),
            ("interactive-login", "true", "false"),
        ] {
            let mut invalid: crate::section::preview::EditorProxySaveDraft =
                serde_json::from_slice(&serialized_node).unwrap();
            if let crate::section::preview::EditorProxySaveDraft::NamedTunnel { draft, .. } =
                &mut invalid
            {
                draft.tunnel_sources[0]
                    .changes
                    .push(crate::profile::ProfileValueChange {
                        key: key.into(),
                        expected_value: expected_value.into(),
                        value: Some(value.into()),
                    });
            }
            assert!(
                tasks
                    .prepare_save_preview(
                        EditorControl::new(&plane),
                        &owner,
                        &task.id,
                        invalid,
                        None,
                        false,
                    )
                    .await
                    .is_err()
            );
            assert_eq!(
                tasks.get(&owner, &task.id).unwrap().task.status,
                Status::Authorized
            );
            assert_eq!(std::fs::read(&fixture.edited).unwrap(), original);
        }
        assert!(
            tasks
                .prepare_save_preview(
                    EditorControl::new(&plane),
                    &other,
                    &task.id,
                    serde_json::from_slice(&serialized_node).unwrap(),
                    None,
                    false,
                )
                .await
                .is_err()
        );
        let preview = tasks
            .prepare_save_preview(
                EditorControl::new(&plane),
                &owner,
                &task.id,
                node,
                keystore,
                false,
            )
            .await
            .unwrap();
        let edited_document = preview
            .plan()
            .documents
            .iter()
            .find(|document| document.path == fixture.edited.canonicalize().unwrap())
            .unwrap();
        assert!(edited_document.source.contains("mock-editor-device"));
        assert_eq!(
            preview
                .plan()
                .documents
                .iter()
                .any(|document| document.source.contains("DraftKey = ")),
            with_keystore
        );
        assert_eq!(
            preview.plan().documents.len(),
            if with_keystore { 2 } else { 1 }
        );
        for (candidate_owner, preview_id) in [(&other, &preview.id), (&owner, &"0".repeat(32))] {
            assert!(
                tasks
                    .prepare_publication(
                        EditorControl::new(&plane),
                        candidate_owner,
                        &task.id,
                        preview_id
                    )
                    .await
                    .is_err()
            );
        }
        assert!(
            inspect_all(&fixture.directories.state_dir, &plane.stop_token)
                .unwrap()
                .is_empty()
        );
        let journal = tasks
            .prepare_publication(EditorControl::new(&plane), &owner, &task.id, &preview.id)
            .await
            .unwrap();
        assert_eq!(
            tasks
                .prepare_publication(EditorControl::new(&plane), &owner, &task.id, &preview.id)
                .await
                .unwrap()
                .id,
            journal.id
        );
        assert!(
            tasks
                .prepare_save_preview(
                    EditorControl::new(&plane),
                    &owner,
                    &task.id,
                    serde_json::from_slice(&serialized_node).unwrap(),
                    None,
                    false,
                )
                .await
                .is_err()
        );
        let inspections = inspect_all(&fixture.directories.state_dir, &plane.stop_token).unwrap();
        assert_eq!(inspections.len(), 1);
        assert_eq!(inspections[0].id, journal.id);
        assert_eq!(inspections[0].state, EditorTailscaleJournalState::InUse);
        let candidate_files: Vec<_> = preview
            .plan()
            .documents
            .iter()
            .filter(|document| document.original != document.source)
            .map(|document| {
                let path = document.path.with_file_name(format!(
                    ".mock-native-candidate-{:032x}",
                    rand::random::<u128>()
                ));
                let mut file = std::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&path)
                    .unwrap();
                file.write_all(document.source.as_bytes()).unwrap();
                file.sync_all().unwrap();
                EditorTailscaleCandidateFile {
                    target: document.path.clone(),
                    path,
                }
            })
            .collect();
        for (candidate_owner, preview_id, publication_id) in [
            (&other, &preview.id, &journal.id),
            (&owner, &"0".repeat(32), &journal.id),
            (&owner, &preview.id, &"0".repeat(32)),
        ] {
            assert!(
                tasks
                    .seal_candidate_files(
                        EditorControl::new(&plane),
                        candidate_owner,
                        &task.id,
                        preview_id,
                        publication_id,
                        candidate_files.clone(),
                    )
                    .await
                    .is_err()
            );
        }
        let file_receipt = tasks
            .seal_candidate_files(
                EditorControl::new(&plane),
                &owner,
                &task.id,
                &preview.id,
                &journal.id,
                candidate_files.clone(),
            )
            .await
            .unwrap();
        file_receipt.verify_staged().await.unwrap();
        assert!(file_receipt.verify_published(false).await.is_err());
        let mut restore_files = Vec::new();
        let restore_receipt = if retirement.starts_with("publish-")
            || matches!(
                retirement,
                "restore" | "cancel" | "expire" | "stop" | "candidate"
            ) {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            for doc in preview
                .plan()
                .documents
                .iter()
                .filter(|doc| doc.original != doc.source)
            {
                let path = doc.path.with_extension("mock-restore");
                let mut file = std::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&path)
                    .unwrap();
                file.write_all(doc.original.as_bytes()).unwrap();
                file.sync_all().unwrap();
                restore_files.push(EditorTailscaleCandidateFile {
                    target: doc.path.clone(),
                    path,
                });
            }
            for (request_owner, request_preview, request_journal) in [
                (other.as_str(), preview.id.as_str(), journal.id.as_str()),
                (owner.as_str(), "invalid", journal.id.as_str()),
                (owner.as_str(), preview.id.as_str(), "invalid"),
            ] {
                assert!(
                    tasks
                        .seal_restore_files(
                            EditorControl::new(&plane),
                            request_owner,
                            &task.id,
                            request_preview,
                            request_journal,
                            restore_files.clone()
                        )
                        .await
                        .is_err()
                );
            }
            let receipt = tasks
                .seal_restore_files(
                    EditorControl::new(&plane),
                    &owner,
                    &task.id,
                    &preview.id,
                    &journal.id,
                    restore_files.clone(),
                )
                .await
                .unwrap();
            assert_eq!(
                receipt.id,
                tasks
                    .seal_restore_files(
                        EditorControl::new(&plane),
                        &owner,
                        &task.id,
                        &preview.id,
                        &journal.id,
                        restore_files.clone()
                    )
                    .await
                    .unwrap()
                    .id
            );
            receipt.verify_staged().await.unwrap();
            // Permissions are set only on synthetic files owned by this fixture.
            for file in &restore_files {
                assert_eq!(
                    std::fs::metadata(&file.path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
            Some(receipt)
        } else {
            None
        };
        if let Some(restore) = &restore_receipt {
            let ids = (
                preview.id.as_str(),
                journal.id.as_str(),
                file_receipt.id.as_str(),
                restore.id.as_str(),
            );
            assert!(
                tasks
                    .begin_file_publication(EditorControl::new(&plane), &owner, &task.id, ids)
                    .await
                    .is_err()
            );
            assert!(
                tasks
                    .checkpoint_files(EditorControl::new(&plane), &other, &task.id, ids)
                    .await
                    .is_err()
            );
            for invalid in [
                (
                    "2".repeat(32),
                    journal.id.clone(),
                    file_receipt.id.clone(),
                    restore.id.clone(),
                ),
                (
                    preview.id.clone(),
                    "2".repeat(32),
                    file_receipt.id.clone(),
                    restore.id.clone(),
                ),
                (
                    preview.id.clone(),
                    journal.id.clone(),
                    "2".repeat(32),
                    restore.id.clone(),
                ),
                (
                    preview.id.clone(),
                    journal.id.clone(),
                    file_receipt.id.clone(),
                    "2".repeat(32),
                ),
            ] {
                assert!(
                    tasks
                        .begin_file_publication(
                            EditorControl::new(&plane),
                            &owner,
                            &task.id,
                            (&invalid.0, &invalid.1, &invalid.2, &invalid.3)
                        )
                        .await
                        .is_err()
                );
                assert!(
                    tasks
                        .checkpoint_files(
                            EditorControl::new(&plane),
                            &owner,
                            &task.id,
                            (&invalid.0, &invalid.1, &invalid.2, &invalid.3)
                        )
                        .await
                        .is_err()
                );
            }
            assert_eq!(
                tasks
                    .checkpoint_files(EditorControl::new(&plane), &owner, &task.id, ids)
                    .await
                    .unwrap()
                    .id,
                journal.id
            );
            assert_eq!(
                tasks
                    .checkpoint_files(EditorControl::new(&plane), &owner, &task.id, ids)
                    .await
                    .unwrap()
                    .id,
                journal.id
            );
        }
        assert_eq!(
            tasks
                .seal_candidate_files(
                    EditorControl::new(&plane),
                    &owner,
                    &task.id,
                    &preview.id,
                    &journal.id,
                    candidate_files.clone(),
                )
                .await
                .unwrap()
                .id,
            file_receipt.id
        );
        let mut changed_files = candidate_files.clone();
        changed_files[0].path = changed_files[0].path.with_extension("different");
        assert!(
            tasks
                .seal_candidate_files(
                    EditorControl::new(&plane),
                    &owner,
                    &task.id,
                    &preview.id,
                    &journal.id,
                    changed_files,
                )
                .await
                .is_err()
        );
        let journal_path = fixture
            .directories
            .state_dir
            .join("tailscale/transactions-v1")
            .join(format!("{}.json", journal.id));
        let stage_path = fixture
            .directories
            .state_dir
            .join("tailscale/pending-v1")
            .join(format!("{}.state", staged.id));
        let journal_bytes = std::fs::read(&journal_path).unwrap();
        assert!(
            !String::from_utf8(journal_bytes.clone())
                .unwrap()
                .contains("bW9jay1rZXk=")
        );
        assert_eq!(std::fs::read(&fixture.edited).unwrap(), original);
        assert_eq!(plane.state.load().revision, original_revision);
        assert!(
            !fixture
                .directories
                .state_dir
                .join("tailscale/registry-v1")
                .exists()
        );
        match retirement {
            mode if mode.starts_with("publish-") => {
                let restore = restore_receipt.as_ref().unwrap();
                let ids = (
                    preview.id.as_str(),
                    journal.id.as_str(),
                    file_receipt.id.as_str(),
                    restore.id.as_str(),
                );
                assert!(
                    tasks
                        .begin_file_publication(EditorControl::new(&plane), &other, &task.id, ids)
                        .await
                        .is_err()
                );
                let token = tasks
                    .begin_file_publication(EditorControl::new(&plane), &owner, &task.id, ids)
                    .await
                    .unwrap();
                assert_eq!(token.len(), 32);
                assert_eq!(
                    tasks
                        .begin_file_publication(EditorControl::new(&plane), &owner, &task.id, ids)
                        .await
                        .unwrap(),
                    token
                );
                assert!(
                    tasks
                        .checkpoint_files(EditorControl::new(&plane), &owner, &task.id, ids)
                        .await
                        .is_err()
                );
                if mode == "publish-concurrent" {
                    let writer = async {
                        for file in &candidate_files {
                            std::fs::rename(&file.path, &file.target).unwrap();
                            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                        }
                    };
                    let verifier = async {
                        for _ in 0..4 {
                            assert_eq!(
                                tasks
                                    .begin_file_publication(
                                        EditorControl::new(&plane),
                                        &owner,
                                        &task.id,
                                        ids
                                    )
                                    .await
                                    .unwrap(),
                                token
                            );
                        }
                    };
                    tokio::join!(writer, verifier);
                } else {
                    std::fs::rename(&candidate_files[0].path, &candidate_files[0].target).unwrap();
                    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                    assert_eq!(
                        tasks.get(&owner, &task.id).unwrap().task.status,
                        Status::Authorized
                    );
                    assert_eq!(
                        tasks
                            .begin_file_publication(
                                EditorControl::new(&plane),
                                &owner,
                                &task.id,
                                ids
                            )
                            .await
                            .unwrap(),
                        token
                    );
                    for file in candidate_files.iter().skip(1) {
                        std::fs::rename(&file.path, &file.target).unwrap();
                    }
                }
                file_receipt.verify_published(false).await.unwrap();
                assert_eq!(
                    tasks
                        .begin_file_publication(EditorControl::new(&plane), &owner, &task.id, ids)
                        .await
                        .unwrap(),
                    token
                );
                assert_eq!(plane.state.load().revision, original_revision);
                assert!(
                    !fixture
                        .directories
                        .state_dir
                        .join("tailscale/registry-v1")
                        .exists()
                );
                if mode == "publish-registration" || mode.starts_with("publish-candidate") {
                    let registration_ids =
                        (preview.id.as_str(), journal.id.as_str(), token.as_str());
                    assert!(
                        tasks
                            .prepare_candidate_runtime(
                                EditorControl::new(&plane),
                                &owner,
                                &task.id,
                                registration_ids
                            )
                            .await
                            .is_err()
                    );
                    assert!(
                        tasks
                            .publish_registration(
                                EditorControl::new(&plane),
                                &other,
                                &task.id,
                                registration_ids
                            )
                            .await
                            .is_err()
                    );
                    for _ in 0..2 {
                        assert_eq!(
                            tasks
                                .publish_registration(
                                    EditorControl::new(&plane),
                                    &owner,
                                    &task.id,
                                    registration_ids
                                )
                                .await
                                .unwrap()
                                .id,
                            journal.id
                        );
                    }
                    if mode.starts_with("publish-candidate") {
                        assert!(
                            tasks
                                .prepare_runtime_commit(
                                    EditorControl::new(&plane),
                                    &owner,
                                    &task.id,
                                    registration_ids
                                )
                                .await
                                .is_err()
                        );
                        assert!(
                            tasks
                                .prepare_candidate_runtime(
                                    EditorControl::new(&plane),
                                    &other,
                                    &task.id,
                                    registration_ids
                                )
                                .await
                                .is_err()
                        );
                        assert!(
                            tasks
                                .prepare_candidate_runtime(
                                    EditorControl::new(&plane),
                                    &owner,
                                    &task.id,
                                    (&preview.id, &journal.id, &"2".repeat(32))
                                )
                                .await
                                .is_err()
                        );
                        let session = tasks.session_owner(&owner, &task.id);
                        if mode == "publish-candidate-drop"
                            || mode.starts_with("publish-candidate-inflight-")
                        {
                            let started = Arc::new(tokio::sync::Notify::new());
                            let gate = Arc::new(tokio::sync::Semaphore::new(0));
                            session
                                .lock()
                                .await
                                .pause_candidate_build(Arc::clone(&started), Arc::clone(&gate));
                            let worker_tasks = Arc::clone(&tasks);
                            let worker_plane = Arc::clone(&plane);
                            let worker_owner = owner.clone();
                            let worker_task = task.id.clone();
                            let ids = (preview.id.clone(), journal.id.clone(), token.clone());
                            let caller = tokio::spawn(async move {
                                worker_tasks
                                    .prepare_candidate_runtime(
                                        EditorControl::new(&worker_plane),
                                        &worker_owner,
                                        &worker_task,
                                        (&ids.0, &ids.1, &ids.2),
                                    )
                                    .await
                            });
                            tokio::time::timeout(
                                std::time::Duration::from_secs(2),
                                started.notified(),
                            )
                            .await
                            .unwrap();
                            assert!(
                                tasks
                                    .prepare_candidate_runtime(
                                        EditorControl::new(&plane),
                                        &owner,
                                        &task.id,
                                        registration_ids,
                                    )
                                    .await
                                    .is_err()
                            );
                            if mode.starts_with("publish-candidate-inflight-") {
                                match mode {
                                    "publish-candidate-inflight-cancel" => {
                                        tasks.close_owner(&owner);
                                    }
                                    "publish-candidate-inflight-stop" => plane.stop_token.cancel(),
                                    "publish-candidate-inflight-expire" => {
                                        tokio::time::pause();
                                        tokio::time::advance(lifetime).await;
                                        tokio::time::resume();
                                    }
                                    _ => unreachable!(),
                                }
                                assert!(
                                    tokio::time::timeout(
                                        std::time::Duration::from_secs(5),
                                        caller,
                                    )
                                    .await
                                    .unwrap()
                                    .unwrap()
                                    .is_err()
                                );
                            } else {
                                caller.abort();
                                assert!(caller.await.err().unwrap().is_cancelled());
                            }
                            assert!(session.try_lock().is_err());
                            assert_eq!(tasks.available_permits(), 0);
                            assert!(root.exists() && journal_path.exists() && stage_path.exists());
                            assert_eq!(plane.state.load().revision, original_revision);
                            gate.add_permits(1);
                            let session = tokio::time::timeout(
                                std::time::Duration::from_secs(2),
                                session.lock(),
                            )
                            .await
                            .unwrap();
                            assert!(session.candidate_runtime_snapshot().is_some());
                        }
                        let mut retained = None;
                        for _ in 0..if mode.starts_with("publish-candidate-inflight-") {
                            0
                        } else {
                            2
                        } {
                            assert_eq!(
                                tasks
                                    .prepare_candidate_runtime(
                                        EditorControl::new(&plane),
                                        &owner,
                                        &task.id,
                                        registration_ids
                                    )
                                    .await
                                    .unwrap()
                                    .id,
                                journal.id
                            );
                            let session = session.lock().await;
                            let candidate = session.candidate_runtime_snapshot().unwrap();
                            let text = serde_json::to_string(candidate.profile.as_ref()).unwrap();
                            assert!(
                                text.contains("mock-editor-device") && text.contains("DraftKey")
                            );
                            let crate::runtime::outbound::Outbound::Tailscale(config) = &candidate
                                .engine
                                .table()
                                .find_leaf("Draft")
                                .unwrap()
                                .outbound
                            else {
                                panic!("expected final Tailscale leaf")
                            };
                            let unbound = crate::runtime::outbound::tailscale::config_from_profile(
                                &candidate.profile,
                                "mock-tailnet",
                            )
                            .unwrap();
                            assert_ne!(config.history_fingerprint(), unbound.history_fingerprint());
                            candidate
                                .engine
                                .editor_storage_lease()
                                .unwrap()
                                .directories()
                                .validate_editor_isolation(&fixture.directories)
                                .unwrap();
                            if let Some(previous) = &retained {
                                assert!(Arc::ptr_eq(previous, candidate));
                            }
                            retained = Some(Arc::clone(candidate));
                        }
                        drop(retained);
                        if mode == "publish-candidate-commit"
                            || mode.starts_with("publish-candidate-production")
                        {
                            assert!(
                                tasks
                                    .prepare_production_runtime(
                                        EditorControl::new(&plane),
                                        &owner,
                                        &task.id,
                                        registration_ids,
                                        &"1".repeat(32),
                                    )
                                    .await
                                    .is_err()
                            );
                            assert!(
                                tasks
                                    .prepare_runtime_commit(
                                        EditorControl::new(&plane),
                                        &other,
                                        &task.id,
                                        registration_ids
                                    )
                                    .await
                                    .is_err()
                            );
                            assert!(
                                tasks
                                    .prepare_runtime_commit(
                                        EditorControl::new(&plane),
                                        &owner,
                                        &task.id,
                                        (&preview.id, &journal.id, &"2".repeat(32))
                                    )
                                    .await
                                    .is_err()
                            );
                            let intent = tasks
                                .prepare_runtime_commit(
                                    EditorControl::new(&plane),
                                    &owner,
                                    &task.id,
                                    registration_ids,
                                )
                                .await
                                .unwrap();
                            assert_eq!(intent.len(), 32);
                            assert_eq!(
                                tasks
                                    .prepare_runtime_commit(
                                        EditorControl::new(&plane),
                                        &owner,
                                        &task.id,
                                        registration_ids
                                    )
                                    .await
                                    .unwrap(),
                                intent
                            );
                            let records = serde_json::Deserializer::from_slice(
                                &std::fs::read(&journal_path).unwrap(),
                            )
                            .into_iter::<serde_json::Value>()
                            .collect::<Result<Vec<_>, _>>()
                            .unwrap();
                            assert_eq!(records.len(), 5);
                            assert_eq!(records[4]["phase"], "runtime_commit_prepared");
                            assert_eq!(records[4]["intent"], intent);
                            assert_eq!(records[4]["runtime_revision"], original_revision);
                            assert_eq!(records[4]["target_revision"], original_revision + 1);
                            assert!(
                                tasks
                                    .exchange_registration_selection(
                                        EditorControl::new(&plane),
                                        &owner,
                                        &task.id,
                                        registration_ids,
                                        &intent
                                    )
                                    .await
                                    .is_err()
                            );
                            if mode.starts_with("publish-candidate-production") {
                                fn persisted_files(
                                    root: &std::path::Path,
                                ) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>
                                {
                                    fn collect(
                                        root: &std::path::Path,
                                        files: &mut std::collections::BTreeMap<
                                            std::path::PathBuf,
                                            Vec<u8>,
                                        >,
                                    ) {
                                        for entry in std::fs::read_dir(root).unwrap() {
                                            let entry = entry.unwrap();
                                            if entry.file_type().unwrap().is_dir() {
                                                collect(&entry.path(), files);
                                            } else {
                                                files.insert(
                                                    entry.path(),
                                                    std::fs::read(entry.path()).unwrap(),
                                                );
                                            }
                                        }
                                    }
                                    let mut files = Default::default();
                                    collect(root, &mut files);
                                    files
                                }
                                let persisted_before =
                                    persisted_files(&fixture.directories.state_dir);
                                assert!(
                                    tasks
                                        .prepare_production_runtime(
                                            EditorControl::new(&plane),
                                            &other,
                                            &task.id,
                                            registration_ids,
                                            &intent,
                                        )
                                        .await
                                        .is_err()
                                );
                                assert!(
                                    tasks
                                        .prepare_production_runtime(
                                            EditorControl::new(&plane),
                                            &owner,
                                            &task.id,
                                            registration_ids,
                                            &"2".repeat(32),
                                        )
                                        .await
                                        .is_err()
                                );
                                let original_stores = plane.current_stores();
                                let started = Arc::new(tokio::sync::Notify::new());
                                let gate = Arc::new(tokio::sync::Semaphore::new(0));
                                session
                                    .lock()
                                    .await
                                    .pause_candidate_build(Arc::clone(&started), Arc::clone(&gate));
                                let worker_tasks = Arc::clone(&tasks);
                                let worker_plane = Arc::clone(&plane);
                                let worker_owner = owner.clone();
                                let worker_task = task.id.clone();
                                let ids = (
                                    preview.id.clone(),
                                    journal.id.clone(),
                                    token.clone(),
                                    intent.clone(),
                                );
                                let caller = tokio::spawn(async move {
                                    worker_tasks
                                        .prepare_production_runtime(
                                            EditorControl::new(&worker_plane),
                                            &worker_owner,
                                            &worker_task,
                                            (&ids.0, &ids.1, &ids.2),
                                            &ids.3,
                                        )
                                        .await
                                });
                                tokio::time::timeout(
                                    std::time::Duration::from_secs(2),
                                    started.notified(),
                                )
                                .await
                                .unwrap();
                                assert!(
                                    tasks
                                        .prepare_candidate_runtime(
                                            EditorControl::new(&plane),
                                            &owner,
                                            &task.id,
                                            registration_ids
                                        )
                                        .await
                                        .is_err()
                                );
                                caller.abort();
                                assert!(caller.await.err().unwrap().is_cancelled());
                                assert!(session.try_lock().is_err());
                                assert_eq!(tasks.available_permits(), 0);
                                gate.add_permits(1);
                                let completed = tokio::time::timeout(
                                    std::time::Duration::from_secs(2),
                                    session.lock(),
                                )
                                .await
                                .unwrap();
                                assert!(completed.production_runtime_snapshot().is_some());
                                drop(completed);
                                let mut retained = None;
                                for _ in 0..2 {
                                    assert_eq!(
                                        tasks
                                            .prepare_production_runtime(
                                                EditorControl::new(&plane),
                                                &owner,
                                                &task.id,
                                                registration_ids,
                                                &intent,
                                            )
                                            .await
                                            .unwrap()
                                            .id,
                                        intent
                                    );
                                    let session = session.lock().await;
                                    let candidate = session.production_runtime_snapshot().unwrap();
                                    let save_plan = session.production_save_plan().unwrap();
                                    assert!(matches!(
                                        save_plan,
                                        authorization::ProductionSavePlan::SaveOnly { .. }
                                    ));
                                    save_plan
                                        .verify(
                                            &plane.state.load_full(),
                                            candidate,
                                            &plane.transparent.reload_config,
                                        )
                                        .unwrap();
                                    assert_eq!(candidate.revision, original_revision + 1);
                                    assert_eq!(candidate.profile_path, preview.plan().profile_path);
                                    assert_eq!(
                                        candidate.engine.runtime_directories(),
                                        &fixture.directories
                                    );
                                    assert!(candidate.engine.editor_storage_lease().is_none());
                                    assert!(!candidate.scripts.enabled());
                                    assert_eq!(plane.state.load().revision, original_revision);
                                    assert_eq!(
                                        candidate
                                            .mtproto
                                            .as_ref()
                                            .map(|runtime| runtime.config.port),
                                        target_mtproto.then_some(43126)
                                    );
                                    assert_eq!(
                                        plane.transparent.reload_config.effective.mtproto_port,
                                        Some(43125)
                                    );
                                    assert!(plane.state.load().mtproto.is_some());
                                    assert!(Arc::ptr_eq(&original_stores, &plane.current_stores()));
                                    if let Some(previous) = &retained {
                                        assert!(Arc::ptr_eq(previous, candidate));
                                    }
                                    retained = Some(Arc::clone(candidate));
                                }
                                assert_eq!(
                                    persisted_files(&fixture.directories.state_dir),
                                    persisted_before
                                );
                                if mode.starts_with("publish-candidate-production-exchange") {
                                    for (request_owner, request_intent) in [
                                        (&other, intent.as_str()),
                                        (&owner, "22222222222222222222222222222222"),
                                    ] {
                                        assert!(
                                            tasks
                                                .exchange_registration_selection(
                                                    EditorControl::new(&plane),
                                                    request_owner,
                                                    &task.id,
                                                    registration_ids,
                                                    request_intent
                                                )
                                                .await
                                                .is_err()
                                        );
                                    }
                                    for _ in 0..2 {
                                        assert_eq!(
                                            tasks
                                                .exchange_registration_selection(
                                                    EditorControl::new(&plane),
                                                    &owner,
                                                    &task.id,
                                                    registration_ids,
                                                    &intent
                                                )
                                                .await
                                                .unwrap(),
                                            intent
                                        );
                                    }
                                    let records = serde_json::Deserializer::from_slice(
                                        &std::fs::read(&journal_path).unwrap(),
                                    )
                                    .into_iter::<serde_json::Value>()
                                    .collect::<Result<Vec<_>, _>>()
                                    .unwrap();
                                    assert_eq!(records.len(), 6);
                                    assert_eq!(records[5]["phase"], "selection_exchange_prepared");
                                    assert_eq!(records[5]["intent"], intent);
                                    let selection_before = plane.active_profile_path();
                                    let error =
                                        plane.switch_named_profile("Edited").await.unwrap_err();
                                    assert!(
                                        format!("{error:#}").contains(
                                            "Registered identity publication is not committed"
                                        ),
                                        "ordinary profile switching bypassed provisional identity admission"
                                    );
                                    assert_eq!(plane.active_profile_path(), selection_before);
                                    assert_eq!(plane.state.load().revision, original_revision);
                                    assert!(Arc::ptr_eq(&original_stores, &plane.current_stores()));
                                    assert!(
                                        !session
                                            .lock()
                                            .await
                                            .production_runtime_snapshot()
                                            .unwrap()
                                            .scripts
                                            .enabled()
                                    );
                                    if mode
                                        .starts_with("publish-candidate-production-exchange-save")
                                    {
                                        assert!(
                                            tasks
                                                .decide_current_activation(
                                                    EditorControl::new(&plane),
                                                    &owner,
                                                    &task.id,
                                                    registration_ids,
                                                    &intent,
                                                )
                                                .await
                                                .is_err()
                                        );
                                        for (request_owner, request_intent) in [
                                            (&other, intent.as_str()),
                                            (&owner, "22222222222222222222222222222222"),
                                        ] {
                                            assert!(
                                                tasks
                                                    .commit_save_only(
                                                        EditorControl::new(&plane),
                                                        request_owner,
                                                        &task.id,
                                                        registration_ids,
                                                        request_intent,
                                                    )
                                                    .await
                                                    .is_err()
                                            );
                                        }
                                        let cleanup_lease = if mode.ends_with("cleanup") {
                                            Some(session.lock().await.retained_storage_lease())
                                        } else {
                                            None
                                        };
                                        assert_eq!(
                                            tasks
                                                .commit_save_only(
                                                    EditorControl::new(&plane),
                                                    &owner,
                                                    &task.id,
                                                    registration_ids,
                                                    &intent,
                                                )
                                                .await
                                                .unwrap(),
                                            intent
                                        );
                                        if cleanup_lease.is_some() {
                                            wait_authorization_task(
                                                &tasks,
                                                &owner,
                                                &task.id,
                                                Status::SavedCleanupRequired,
                                            )
                                            .await;
                                            assert_eq!(tasks.available_permits(), 0);
                                            assert_eq!(
                                                tasks.cancel(&owner, &task.id).unwrap().status,
                                                Status::SavedCleanupRequired
                                            );
                                            drop(cleanup_lease);
                                            assert_eq!(
                                                tasks
                                                    .retry_cleanup(&owner, &task.id)
                                                    .await
                                                    .unwrap()
                                                    .status,
                                                Status::Saved
                                            );
                                        }
                                        wait_authorization_task(
                                            &tasks,
                                            &owner,
                                            &task.id,
                                            Status::Saved,
                                        )
                                        .await;
                                        assert_eq!(tasks.available_permits(), 1);
                                        assert_eq!(
                                            tasks.cancel(&owner, &task.id).unwrap().status,
                                            Status::Saved
                                        );
                                        assert!(
                                            !root.exists()
                                                && !journal_path.exists()
                                                && !stage_path.exists()
                                        );
                                        assert_eq!(plane.active_profile_path(), fixture.active);
                                        assert_eq!(plane.state.load().revision, original_revision);
                                        assert!(Arc::ptr_eq(
                                            &original_stores,
                                            &plane.current_stores()
                                        ));
                                        for document in &preview.plan().documents {
                                            assert_eq!(
                                                std::fs::read_to_string(&document.path).unwrap(),
                                                document.source
                                            );
                                        }
                                        let registered = fixture
                                            .directories
                                            .state_dir
                                            .join("tailscale/registered-v1");
                                        let entries = registered
                                            .read_dir()
                                            .unwrap()
                                            .collect::<std::io::Result<Vec<_>>>()
                                            .unwrap();
                                        assert_eq!(entries.len(), 1);
                                        assert!(
                                            entries[0].path().join("tailscaled.state").exists()
                                        );
                                        assert!(
                                            !entries[0]
                                                .path()
                                                .join("spike-pending-publication")
                                                .exists()
                                        );
                                        assert!(
                                            !entries[0].path().join("spike-writer.lock").exists()
                                        );
                                        assert!(
                                            inspect_all(
                                                &fixture.directories.state_dir,
                                                &plane.stop_token
                                            )
                                            .unwrap()
                                            .is_empty()
                                        );
                                        return;
                                    }
                                }
                            }
                        }
                        let registered = fixture
                            .directories
                            .state_dir
                            .join("tailscale/registered-v1");
                        for entry in registered.read_dir().unwrap() {
                            assert!(!entry.unwrap().path().join("spike-writer.lock").exists());
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                    if !mode.starts_with("publish-candidate-inflight-") {
                        assert_eq!(
                            tasks.get(&owner, &task.id).unwrap().task.status,
                            Status::Authorized
                        );
                    }
                    assert_eq!(plane.state.load().revision, original_revision);
                    assert!(
                        fixture
                            .directories
                            .state_dir
                            .join("tailscale/registry-v1")
                            .read_dir()
                            .unwrap()
                            .any(|entry| entry.unwrap().path().extension().is_some_and(
                                |extension| extension == "pending"
                                    || (mode.starts_with("publish-candidate-production-exchange")
                                        && extension == "json")
                            ))
                    );
                }
                match mode {
                    "publish-cancel"
                    | "publish-concurrent"
                    | "publish-registration"
                    | "publish-candidate"
                    | "publish-candidate-commit"
                    | "publish-candidate-production"
                    | "publish-candidate-production-exchange"
                    | "publish-candidate-drop"
                    | "publish-candidate-inflight-cancel" => {
                        tasks.close_owner(&owner);
                    }
                    "publish-stop" | "publish-candidate-inflight-stop" => plane.stop_token.cancel(),
                    "publish-expire" | "publish-candidate-inflight-expire" => {
                        tokio::time::pause();
                        tokio::time::advance(lifetime).await;
                        tokio::time::resume();
                    }
                    "publish-network"
                    | "publish-candidate-network"
                    | "publish-candidate-production-exchange-network" => {
                        drop(plane.editor_network.begin_change());
                    }
                    "publish-runtime" => {
                        plane.state.store(fixture.snapshot(original_revision).await);
                    }
                    "publish-foreign" => {
                        let doc = preview
                            .plan()
                            .documents
                            .iter()
                            .find(|doc| doc.path == candidate_files[0].target)
                            .unwrap();
                        let path = doc.path.with_extension("mock-foreign");
                        std::fs::write(&path, &doc.source).unwrap();
                        std::fs::rename(path, &doc.path).unwrap();
                    }
                    _ => unreachable!(),
                }
                wait_authorization_task(&tasks, &owner, &task.id, Status::CleanupRequired).await;
                assert_eq!(tasks.available_permits(), 0);
                assert!(journal_path.exists() && stage_path.exists());
                for file in &restore_files {
                    std::fs::rename(&file.path, &file.target).unwrap();
                }
                restore.verify_restored(false).await.unwrap();
                assert_eq!(
                    tasks.retry_cleanup(&owner, &task.id).await.unwrap().status,
                    Status::Failed
                );
            }
            "restore" => {
                for doc in preview
                    .plan()
                    .documents
                    .iter()
                    .filter(|doc| doc.original != doc.source)
                {
                    std::fs::write(&doc.path, &doc.source).unwrap();
                }
                wait_authorization_task(&tasks, &owner, &task.id, Status::CleanupRequired).await;
                for doc in preview
                    .plan()
                    .documents
                    .iter()
                    .filter(|doc| doc.original != doc.source)
                {
                    let path = doc.path.with_extension("mock-foreign-restore");
                    std::fs::write(&path, &doc.original).unwrap();
                    std::fs::rename(path, &doc.path).unwrap();
                }
                assert_eq!(
                    tasks.retry_cleanup(&owner, &task.id).await.unwrap().status,
                    Status::CleanupRequired
                );
                std::fs::rename(&restore_files[0].path, &restore_files[0].target).unwrap();
                assert_eq!(
                    tasks.retry_cleanup(&owner, &task.id).await.unwrap().status,
                    Status::CleanupRequired
                );
                for file in restore_files.iter().skip(1) {
                    std::fs::rename(&file.path, &file.target).unwrap();
                }
                restore_receipt
                    .as_ref()
                    .unwrap()
                    .verify_restored(false)
                    .await
                    .unwrap();
                assert_eq!(
                    tasks.retry_cleanup(&owner, &task.id).await.unwrap().status,
                    Status::Failed
                );
            }
            "cancel" => {
                tasks.close_owner(&owner);
                wait_authorization_task(&tasks, &owner, &task.id, Status::Cancelled).await;
            }
            "expire" => {
                tokio::time::pause();
                tokio::time::advance(lifetime).await;
                tokio::time::resume();
                wait_authorization_task(&tasks, &owner, &task.id, Status::Expired).await;
            }
            "stop" => {
                plane.stop_token.cancel();
                wait_authorization_task(&tasks, &owner, &task.id, Status::Cancelled).await;
                assert!(
                    EditorControl::new(&plane)
                        .inspect_editor_tailscale_publications()
                        .await
                        .is_err()
                );
            }
            "candidate" => {
                std::fs::write(&candidate_files[0].path, b"mock-external-candidate").unwrap();
                wait_authorization_task(&tasks, &owner, &task.id, Status::Failed).await;
                assert!(file_receipt.verify_staged().await.is_err());
            }
            "source" => {
                // Candidate bytes without a publication handoff remain foreign.
                let candidate = &edited_document.source;
                std::fs::write(&fixture.edited, candidate).unwrap();
                assert!(file_receipt.verify_published(false).await.is_err());
                wait_authorization_task(&tasks, &owner, &task.id, Status::CleanupRequired).await;
                assert_eq!(tasks.available_permits(), 0);
                assert!(root.exists());
                assert_eq!(std::fs::read(&journal_path).unwrap(), journal_bytes);
                assert_eq!(std::fs::read(&stage_path).unwrap(), b"mock-draft-identity");
                assert_eq!(
                    std::fs::read_to_string(&fixture.edited).unwrap(),
                    *candidate
                );
                assert_eq!(
                    tasks.retry_cleanup(&owner, &task.id).await.unwrap().status,
                    Status::CleanupRequired
                );
                assert_eq!(tasks.available_permits(), 0);
                assert_eq!(std::fs::read(&journal_path).unwrap(), journal_bytes);
                assert_eq!(std::fs::read(&stage_path).unwrap(), b"mock-draft-identity");
                assert_eq!(
                    std::fs::read_to_string(&fixture.edited).unwrap(),
                    *candidate
                );
                std::fs::write(&fixture.edited, &original).unwrap();
                assert_eq!(
                    tasks.retry_cleanup(&owner, &task.id).await.unwrap().status,
                    Status::Failed
                );
            }
            _ => unreachable!(),
        }
        assert!(!root.exists() && !journal_path.exists() && !stage_path.exists());
        if retirement == "publish-registration" || retirement.starts_with("publish-candidate") {
            assert!(
                !fixture
                    .directories
                    .state_dir
                    .join("tailscale/registry-v1")
                    .read_dir()
                    .unwrap()
                    .any(|entry| {
                        entry
                            .unwrap()
                            .path()
                            .extension()
                            .is_some_and(|extension| extension == "json" || extension == "pending")
                    })
            );
            assert_eq!(
                fixture
                    .directories
                    .state_dir
                    .join("tailscale/registered-v1")
                    .read_dir()
                    .unwrap()
                    .count(),
                0
            );
        }
        assert_eq!(tasks.available_permits(), 1);
        assert_eq!(std::fs::read(&fixture.edited).unwrap(), original);
        if with_keystore {
            assert_eq!(std::fs::read_to_string(&keys).unwrap(), key_original);
        }
        assert_eq!(plane.state.load().revision, original_revision);
        if retirement == "candidate"
            || retirement == "restore"
            || retirement.starts_with("publish-")
        {
            assert!(file_receipt.verify_staged().await.is_err());
        } else {
            file_receipt.verify_staged().await.unwrap();
        }
        if let Some(restore) = &restore_receipt {
            assert!(
                tasks
                    .checkpoint_files(
                        EditorControl::new(&plane),
                        &owner,
                        &task.id,
                        (&preview.id, &journal.id, &file_receipt.id, &restore.id)
                    )
                    .await
                    .is_err()
            );
        }
        for file in &restore_files {
            if file.path.exists() {
                let doc = preview
                    .plan()
                    .documents
                    .iter()
                    .find(|doc| doc.path == file.target)
                    .unwrap();
                assert_eq!(std::fs::read_to_string(&file.path).unwrap(), doc.original);
                std::fs::remove_file(&file.path).unwrap();
            }
        }
        assert!(
            tasks
                .seal_candidate_files(
                    EditorControl::new(&plane),
                    &owner,
                    &task.id,
                    &preview.id,
                    &journal.id,
                    candidate_files.clone(),
                )
                .await
                .is_err()
        );
        for candidate in &candidate_files {
            if retirement.starts_with("publish-") {
                assert!(!candidate.path.exists());
                continue;
            }
            let document = preview
                .plan()
                .documents
                .iter()
                .find(|document| document.path == candidate.target)
                .unwrap();
            let expected = if retirement == "candidate" && candidate.path == candidate_files[0].path
            {
                "mock-external-candidate"
            } else {
                &document.source
            };
            assert_eq!(std::fs::read_to_string(&candidate.path).unwrap(), expected);
            std::fs::remove_file(&candidate.path).unwrap();
        }
        assert!(
            inspect_all(&fixture.directories.state_dir, &CancellationToken::new())
                .unwrap()
                .is_empty()
        );
        tasks
            .shutdown(std::time::Duration::from_secs(5))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn staging_identity_task_keeps_owner_binding_and_acknowledged_cleanup() {
        use EditorTailscaleAuthorizationTaskStatus as Status;
        // This fixture starts the official-daemon policy bridge on loopback.
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .expect("Authorization staging integration requires loopback TCP binding");
        drop(listener);
        for retirement in ["cancel", "replaced"] {
            let fixture = Fixture::new();
            let plane = fixture.plane().await;
            let tasks = authorization_tasks::EditorTailscaleAuthorizationTasks::new(
                1,
                4,
                std::time::Duration::from_secs(10),
            );
            let owner = tasks.create_owner().unwrap();
            let other = tasks.create_owner().unwrap();
            let task = tasks
                .start(
                    EditorControl::new(&plane),
                    authorization_request(&fixture, &plane, &owner, "touch \"$0.approved\"").await,
                )
                .unwrap();
            wait_authorization_task(&tasks, &owner, &task.id, Status::Authorized).await;
            let root = tasks.storage_root(&task.id);
            let staged = tasks
                .stage_identity(EditorControl::new(&plane), &owner, &task.id)
                .await
                .unwrap();
            assert_eq!(
                tasks
                    .stage_identity(EditorControl::new(&plane), &owner, &task.id)
                    .await
                    .unwrap()
                    .id,
                staged.id
            );
            assert!(
                tasks
                    .stage_identity(EditorControl::new(&plane), &other, &task.id)
                    .await
                    .is_err()
            );
            let directory = fixture.directories.state_dir.join("tailscale/pending-v1");
            let path = directory.join(format!("{}.state", staged.id));
            assert_eq!(std::fs::read(&path).unwrap(), b"mock-draft-identity");
            assert_eq!(
                serde_json::to_value(&staged).unwrap(),
                serde_json::json!({"id": staged.id})
            );
            assert!(
                !fixture
                    .directories
                    .state_dir
                    .join("tailscale/registry-v1")
                    .exists()
            );
            let held = directory.join("held.state");
            if retirement == "replaced" {
                use std::os::unix::fs::PermissionsExt;
                std::fs::rename(&path, &held).unwrap();
                std::fs::write(&path, b"mock-external-state").unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            tasks.close_owner(&owner);
            if retirement == "replaced" {
                wait_authorization_task(&tasks, &owner, &task.id, Status::CleanupRequired).await;
                assert_eq!(std::fs::read(&path).unwrap(), b"mock-external-state");
                assert!(root.exists());
                assert_eq!(tasks.available_permits(), 0);
                std::fs::remove_file(&path).unwrap();
                std::fs::rename(&held, &path).unwrap();
                tasks.retry_cleanup(&owner, &task.id).await.unwrap();
            } else {
                wait_authorization_task(&tasks, &owner, &task.id, Status::Cancelled).await;
            }
            assert!(!path.exists());
            assert!(!root.exists());
            assert_eq!(tasks.available_permits(), 1);
            tasks
                .shutdown(std::time::Duration::from_secs(5))
                .await
                .unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_tailscale_authorization_keeps_identity_only_after_daemon_exit() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let sentinel = fixture.directories.state_dir.join("mock-active-identity");
        std::fs::write(&sentinel, "mock-existing-identity").unwrap();
        let up = "printf '%s' '{\"BackendState\":\"Running\",\"AuthURL\":\"https://login.example.test/mock-secret\"}'\nwhile ! test -f \"$0.approved\"; do sleep 0.02; done";
        let (mut session, root, daemon, cli) = authorization_session(&fixture, &plane, up).await;
        let original = std::fs::read(&fixture.edited).unwrap();
        let mut observed = false;
        session
            .authorize_until(
                &EditorControl::new(&plane),
                &CancellationToken::new(),
                tokio::time::Instant::now() + std::time::Duration::from_secs(60),
                |progress| {
                    if progress.stage == EditorTailscaleAuthorizationStage::WaitingForUser {
                        assert!(progress.auth_url.is_some());
                        assert!(daemon.with_file_name("mock-daemon.started").exists());
                        assert!(!cli.with_file_name("mock-cli.approved").exists());
                        observed = true;
                        std::fs::write(cli.with_file_name("mock-cli.approved"), "mock-approved")
                            .unwrap();
                    }
                    Ok(())
                },
            )
            .await
            .unwrap();
        assert!(observed && session.is_authorized());
        assert!(root.exists());
        let identity = std::fs::read_dir(root.join("state/tailscale"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert_eq!(
            std::fs::read_to_string(identity.join("tailscaled.state")).unwrap(),
            "mock-draft-identity"
        );
        let args = std::fs::read_to_string(cli.with_file_name("mock-cli.up")).unwrap();
        for expected in [
            "--accept-dns=false",
            "--accept-routes=false",
            "--shields-up=true",
            "--exit-node=\n",
        ] {
            assert!(args.contains(expected));
        }
        assert!(!cli.with_file_name("mock-cli.unexpected").exists());
        assert_eq!(std::fs::read(&fixture.edited).unwrap(), original);
        assert_eq!(
            std::fs::read_to_string(&sentinel).unwrap(),
            "mock-existing-identity"
        );
        let held = root.with_extension("held");
        std::fs::rename(&root, &held).unwrap();
        crate::runtime::directories::ensure_private_directory(&root).unwrap();
        let foreign = root.join("mock-foreign-state");
        std::fs::write(&foreign, "mock-preserve").unwrap();
        assert!(session.discard().await.is_err());
        assert_eq!(std::fs::read_to_string(&foreign).unwrap(), "mock-preserve");
        std::fs::remove_dir_all(&root).unwrap();
        std::fs::rename(&held, &root).unwrap();
        session.discard().await.unwrap();
        session.discard().await.unwrap();
        assert!(!root.exists() && !session.is_authorized());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_tailscale_authorization_waits_for_actual_machine_approval_without_inventing_url()
     {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let up = "printf '%s' '{\"BackendState\":\"NeedsMachineAuth\"}'";
        let (mut session, root, _, cli) = authorization_session(&fixture, &plane, up).await;
        let mut waiting = 0;
        session
            .authorize_until(
                &EditorControl::new(&plane),
                &CancellationToken::new(),
                tokio::time::Instant::now() + std::time::Duration::from_secs(60),
                |progress| {
                    assert!(progress.auth_url.is_none());
                    if progress.stage == EditorTailscaleAuthorizationStage::WaitingForUser {
                        waiting += 1;
                        if waiting == 2 {
                            std::fs::write(
                                cli.with_file_name("mock-cli.approved"),
                                "mock-approved",
                            )
                            .unwrap();
                        }
                    }
                    Ok(())
                },
            )
            .await
            .unwrap();
        assert!(waiting >= 2 && session.is_authorized());
        assert!(root.exists());
        session.discard().await.unwrap();
        assert!(!root.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_tailscale_authorization_retires_on_cancel_timeout_source_change_and_callback_failure()
     {
        for reason in ["cancel", "timeout", "source", "callback", "stop"] {
            let fixture = Fixture::new();
            let plane = fixture.plane().await;
            let up = "printf '%s' '{\"BackendState\":\"NeedsLogin\",\"AuthURL\":\"https://login.example.test/mock-secret\"}'\nexec sleep 30";
            let (mut session, root, _, _) = authorization_session(&fixture, &plane, up).await;
            let cancellation = CancellationToken::new();
            let mut observed = false;
            let error = session
                .authorize_until(
                    &EditorControl::new(&plane),
                    &cancellation,
                    tokio::time::Instant::now() + std::time::Duration::from_secs(60),
                    |progress| {
                        if progress.stage == EditorTailscaleAuthorizationStage::WaitingForUser {
                            // A loaded run may take seconds to get here, so the
                            // timeout case jumps the clock past the deadline
                            // instead of racing a short one.
                            if reason == "timeout" && !observed {
                                tokio::time::pause();
                                tokio::spawn(async {
                                    tokio::time::advance(std::time::Duration::from_secs(60)).await;
                                    tokio::time::resume();
                                });
                            }
                            observed = true;
                            match reason {
                                "cancel" => cancellation.cancel(),
                                "source" => std::fs::write(
                                    &fixture.edited,
                                    "# mock external change\n[Rule]\nFINAL,DIRECT\n",
                                )
                                .unwrap(),
                                "callback" => return Err(anyhow::anyhow!("mock-secret")),
                                "stop" => plane.stop_token.cancel(),
                                _ => {}
                            }
                        }
                        Ok(())
                    },
                )
                .await
                .unwrap_err();
            assert!(observed);
            assert!(!format!("{error:#}").contains("mock-secret"));
            assert!(
                !session.is_authorized() && !root.exists(),
                "{reason}: {error:#}"
            );
            session.discard().await.unwrap();
            if reason == "source" {
                assert!(
                    std::fs::read_to_string(&fixture.edited)
                        .unwrap()
                        .starts_with("# mock external change")
                );
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_tailscale_authorization_dropped_root_retains_cleanup_owner() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let up = "printf '%s' '{\"BackendState\":\"NeedsLogin\",\"AuthURL\":\"https://login.example.test/mock-secret\"}'\nexec sleep 30";
        let (mut session, root, _, _) = authorization_session(&fixture, &plane, up).await;
        let (sent, received) = tokio::sync::oneshot::channel();
        let mut sent = Some(sent);
        let cancellation = CancellationToken::new();
        {
            let editor_control = EditorControl::new(&plane);
            let operation = session.authorize(&editor_control, &cancellation, |progress| {
                if progress.auth_url.is_some() {
                    sent.take().unwrap().send(()).unwrap();
                }
                Ok(())
            });
            tokio::pin!(operation);
            tokio::select! {
                result = &mut operation => panic!("unexpected authorization result: {result:?}"),
                result = received => result.unwrap(),
            }
        }
        assert!(root.exists() && !session.is_authorized());
        session.discard().await.unwrap();
        assert!(!root.exists());
    }

    #[cfg(unix)]
    async fn authorization_request(
        fixture: &Fixture,
        plane: &Arc<ControlPlane>,
        owner: &str,
        up: &str,
    ) -> EditorTailscaleAuthorizationRequest {
        let (mut session, _, daemon, cli) = authorization_session(fixture, plane, up).await;
        session.discard().await.unwrap();
        EditorTailscaleAuthorizationRequest {
            owner: owner.to_string(),
            path: fixture.edited.clone(),
            source_path: fixture.edited.clone(),
            expected_binding: None,
            expected_revision: 7,
            definition: crate::profile::parse_proxy_definition(
                "tailscale,section-name=mock-tailnet",
            )
            .unwrap(),
            named_tunnel_draft: None,
            keystore_draft: None,
            mock_binaries: Some((daemon, cli)),
        }
    }

    #[cfg(unix)]
    async fn wait_authorization_task(
        tasks: &authorization_tasks::EditorTailscaleAuthorizationTasks,
        owner: &str,
        id: &str,
        expected: EditorTailscaleAuthorizationTaskStatus,
    ) -> EditorTailscaleAuthorizationTaskView {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let view = tasks.get(owner, id).expect("owned task");
                if view.task.status == expected {
                    return view;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "task did not reach {expected:?}: {:?}",
                tasks.get(owner, id).map(|view| view.task.status)
            )
        })
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_authorization_tasks_bind_owners_and_retain_admission_until_cleanup() {
        use EditorTailscaleAuthorizationTaskStatus as Status;
        let fixture = Fixture::new();
        let second = Fixture::new();
        let third = Fixture::new();
        let plane = fixture.plane().await;
        let tasks = authorization_tasks::EditorTailscaleAuthorizationTasks::new(
            2,
            3,
            std::time::Duration::from_secs(10),
        );
        let up = "printf '%s' '{\"BackendState\":\"NeedsLogin\",\"AuthURL\":\"https://login.example.test/mock-secret\"}'\nexec sleep 30";
        let owner = tasks.create_owner().unwrap();
        let wrong = tasks.create_owner().unwrap();
        let third_owner = tasks.create_owner().unwrap();
        let first = tasks
            .start(
                EditorControl::new(&plane),
                authorization_request(&fixture, &plane, &owner, up).await,
            )
            .unwrap();
        let view = wait_authorization_task(&tasks, &owner, &first.id, Status::WaitingForUser).await;
        assert!(view.auth_url.is_some());
        assert!(
            !serde_json::to_string(&view.task)
                .unwrap()
                .contains("mock-secret")
        );
        assert!(
            tasks.get(&wrong, &first.id).is_none() && tasks.cancel(&wrong, &first.id).is_none()
        );
        // Build a second request without overwriting files used by a running daemon.
        let mut duplicate = authorization_request(&second, &plane, &wrong, up).await;
        duplicate.path = fixture.edited.clone();
        duplicate.source_path = fixture.edited.clone();
        assert!(tasks.start(EditorControl::new(&plane), duplicate).is_err());
        let second_task = tasks
            .start(
                EditorControl::new(&plane),
                authorization_request(&second, &plane, &wrong, up).await,
            )
            .unwrap();
        wait_authorization_task(&tasks, &wrong, &second_task.id, Status::WaitingForUser).await;
        assert!(
            tasks
                .start(
                    EditorControl::new(&plane),
                    authorization_request(&third, &plane, &third_owner, up).await
                )
                .is_err()
        );
        let root = tasks.storage_root(&first.id);
        tasks.abort_worker(&first.id);
        let view =
            wait_authorization_task(&tasks, &owner, &first.id, Status::CleanupRequired).await;
        assert!(view.auth_url.is_none() && root.exists());
        assert!(tasks.retry_cleanup(&wrong, &first.id).await.is_err());
        let view = tasks.retry_cleanup(&owner, &first.id).await.unwrap();
        assert_eq!(view.status, Status::Failed);
        assert!(!root.exists());
        tasks.cancel(&wrong, &second_task.id).unwrap();
        assert!(
            tasks
                .get(&wrong, &second_task.id)
                .unwrap()
                .auth_url
                .is_none()
        );
        wait_authorization_task(&tasks, &wrong, &second_task.id, Status::Cancelled).await;
        tasks
            .shutdown(std::time::Duration::from_secs(5))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_authorization_tasks_release_idle_identity_lock_and_retain_cleanup_ownership() {
        use EditorTailscaleAuthorizationTaskStatus as Status;
        // Expiry advances the clock past this lifetime once the session is
        // borrowed, so it only needs to outlast authorization in a loaded run.
        let lifetime = std::time::Duration::from_secs(60);
        for retirement in ["cancel", "expire", "abort"] {
            let fixture = Fixture::new();
            let plane = fixture.plane().await;
            let tasks = authorization_tasks::EditorTailscaleAuthorizationTasks::new(1, 2, lifetime);
            let owner = tasks.create_owner().unwrap();
            let task = tasks
                .start(
                    EditorControl::new(&plane),
                    authorization_request(&fixture, &plane, &owner, "touch \"$0.approved\"").await,
                )
                .unwrap();
            wait_authorization_task(&tasks, &owner, &task.id, Status::Authorized).await;
            let session = tasks.session_owner(&owner, &task.id);
            let locked = tokio::time::timeout(std::time::Duration::from_secs(1), session.lock())
                .await
                .expect("authorized identity must be accessible between checks");
            assert!(locked.is_authorized());
            let root = tasks.storage_root(&task.id);
            match retirement {
                "cancel" => {
                    tasks.cancel(&owner, &task.id).unwrap();
                }
                "abort" => tasks.abort_worker(&task.id),
                _ => {
                    tokio::time::pause();
                    tokio::time::advance(lifetime).await;
                    tokio::time::resume();
                }
            }
            let pending = if retirement == "abort" {
                Status::CleanupRequired
            } else {
                Status::Retiring
            };
            wait_authorization_task(&tasks, &owner, &task.id, pending).await;
            assert!(
                root.exists(),
                "identity cannot be deleted while the session is borrowed"
            );
            assert!(tasks.get(&owner, &task.id).unwrap().auth_url.is_none());
            assert_eq!(tasks.available_permits(), 0);
            drop(locked);
            if retirement == "abort" {
                tasks.retry_cleanup(&owner, &task.id).await.unwrap();
            } else {
                wait_authorization_task(
                    &tasks,
                    &owner,
                    &task.id,
                    if retirement == "expire" {
                        Status::Expired
                    } else {
                        Status::Cancelled
                    },
                )
                .await;
            }
            assert!(!root.exists());
            tasks
                .shutdown(std::time::Duration::from_secs(5))
                .await
                .unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_authorization_tasks_expire_unpublished_identity_and_bound_terminal_records() {
        use EditorTailscaleAuthorizationTaskStatus as Status;
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let lifetime = std::time::Duration::from_secs(60);
        let tasks = authorization_tasks::EditorTailscaleAuthorizationTasks::new(1, 2, lifetime);
        let up = "touch \"$0.approved\"";
        let owner = tasks.create_owner().unwrap();
        let mut oldest = None;
        for _ in 0..3 {
            let task = tasks
                .start(
                    EditorControl::new(&plane),
                    authorization_request(&fixture, &plane, &owner, up).await,
                )
                .unwrap();
            wait_authorization_task(&tasks, &owner, &task.id, Status::Authorized).await;
            assert!(tasks.get(&owner, &task.id).unwrap().auth_url.is_none());
            let root = tasks.storage_root(&task.id);
            assert!(root.exists());
            tokio::time::pause();
            tokio::time::advance(lifetime).await;
            tokio::time::resume();
            wait_authorization_task(&tasks, &owner, &task.id, Status::Expired).await;
            assert!(!root.exists());
            oldest.get_or_insert(task.id);
        }
        assert!(tasks.get(&owner, oldest.as_ref().unwrap()).is_none());
        tasks
            .shutdown(std::time::Duration::from_secs(5))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_authorization_tasks_reject_readonly_or_unrelated_sources_before_login() {
        use EditorTailscaleAuthorizationTaskStatus as Status;
        for kind in ["managed", "unrelated", "tunnel-managed", "stale"] {
            let fixture = Fixture::new();
            let plane = fixture.plane().await;
            let tasks = authorization_tasks::EditorTailscaleAuthorizationTasks::default();
            let owner = tasks.create_owner().unwrap();
            let mut request = authorization_request(&fixture, &plane, &owner, "exit 0").await;
            match kind {
                "managed" => {
                    let text = std::fs::read_to_string(&fixture.edited).unwrap();
                    std::fs::write(
                        &fixture.edited,
                        format!("#!MANAGED-CONFIG https://config.example.test/profile\n{text}"),
                    )
                    .unwrap();
                }
                "unrelated" => {
                    request.source_path = fixture.root.join("Unrelated.conf");
                    std::fs::write(&request.source_path, "[Proxy]\nOther=direct\n").unwrap();
                }
                "tunnel-managed" => {
                    std::fs::write(&fixture.edited, "[Proxy]\nDraft=tailscale,section-name=mock-tailnet\n[Tailscale mock-tailnet]\n#!include Tunnel.dconf\n[Rule]\nFINAL,DIRECT\n").unwrap();
                    std::fs::write(fixture.root.join("Tunnel.dconf"), "#!MANAGED-CONFIG https://config.example.test/profile\n[Tailscale mock-tailnet]\ninteractive-login=true\ncontrol-url=https://control.example.test\n").unwrap();
                }
                "stale" => request.expected_binding = Some("mock-stale".into()),
                _ => unreachable!(),
            }
            let task = tasks.start(EditorControl::new(&plane), request).unwrap();
            let view = wait_authorization_task(&tasks, &owner, &task.id, Status::Failed).await;
            assert!(view.auth_url.is_none());
            assert!(!fixture.root.join("mock-daemon.started").exists());
            assert!(!tasks.storage_root(&task.id).exists());
            tasks
                .shutdown(std::time::Duration::from_secs(5))
                .await
                .unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_authorization_tasks_close_owners_and_reject_late_requests() {
        use EditorTailscaleAuthorizationTaskStatus as Status;
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let tasks = authorization_tasks::EditorTailscaleAuthorizationTasks::default();
        let owners: Vec<_> = (0..32).map(|_| tasks.create_owner().unwrap()).collect();
        assert!(tasks.create_owner().is_err());
        let owner = &owners[0];
        let request = authorization_request(&fixture, &plane, owner,
            "printf '%s' '{\"BackendState\":\"NeedsLogin\",\"AuthURL\":\"https://login.example.test/mock-secret\"}'\nexec sleep 30").await;
        let task = tasks.start(EditorControl::new(&plane), request).unwrap();
        wait_authorization_task(&tasks, owner, &task.id, Status::WaitingForUser).await;
        tasks.close_owner(owner);
        assert!(tasks.get(owner, &task.id).unwrap().auth_url.is_none());
        assert!(tasks.create_owner().is_ok());
        wait_authorization_task(&tasks, owner, &task.id, Status::Cancelled).await;
        let late = authorization_request(&fixture, &plane, owner, "exit 0").await;
        assert!(tasks.start(EditorControl::new(&plane), late).is_err());
        assert!(!fixture.root.join("mock-daemon.started").exists());
        tasks
            .shutdown(std::time::Duration::from_secs(5))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_authorization_tasks_invalidate_unpublished_identity_on_source_change() {
        use EditorTailscaleAuthorizationTaskStatus as Status;
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let tasks = authorization_tasks::EditorTailscaleAuthorizationTasks::default();
        let owner = tasks.create_owner().unwrap();
        let request =
            authorization_request(&fixture, &plane, &owner, "touch \"$0.approved\"").await;
        let task = tasks.start(EditorControl::new(&plane), request).unwrap();
        wait_authorization_task(&tasks, &owner, &task.id, Status::Authorized).await;
        let root = tasks.storage_root(&task.id);
        let text = std::fs::read_to_string(&fixture.edited).unwrap();
        std::fs::write(&fixture.edited, format!("{text}\n# external change\n")).unwrap();
        let view = wait_authorization_task(&tasks, &owner, &task.id, Status::Failed).await;
        assert!(view.auth_url.is_none() && !root.exists());
        tasks
            .shutdown(std::time::Duration::from_secs(5))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_authorization_tasks_invalidate_unpublished_identity_on_state_replacement() {
        use EditorTailscaleAuthorizationTaskStatus as Status;
        for replace in [false, true] {
            let fixture = Fixture::new();
            let plane = fixture.plane().await;
            let tasks = authorization_tasks::EditorTailscaleAuthorizationTasks::default();
            let owner = tasks.create_owner().unwrap();
            let request =
                authorization_request(&fixture, &plane, &owner, "touch \"$0.approved\"").await;
            let task = tasks.start(EditorControl::new(&plane), request).unwrap();
            wait_authorization_task(&tasks, &owner, &task.id, Status::Authorized).await;
            let root = tasks.storage_root(&task.id);
            let directory = std::fs::read_dir(root.join("state/tailscale"))
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            let state = directory.join("tailscaled.state");
            if replace {
                let held = directory.join("held.state");
                std::fs::rename(&state, &held).unwrap();
                std::fs::copy(&held, &state).unwrap();
            } else {
                std::fs::write(&state, "mock-modified-identity").unwrap();
            }
            let view = wait_authorization_task(&tasks, &owner, &task.id, Status::Failed).await;
            assert!(view.auth_url.is_none() && !root.exists());
            tasks
                .shutdown(std::time::Duration::from_secs(5))
                .await
                .unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_tailscale_authorization_rejects_success_without_private_state_and_cleans() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let (mut session, root, _, _) = authorization_session(&fixture, &plane,
            "touch \"$0.approved\"\nfind \"$(dirname \"$0\")/drafts\" -name tailscaled.state -delete").await;
        let result = session
            .authorize(
                &EditorControl::new(&plane),
                &CancellationToken::new(),
                |_| Ok(()),
            )
            .await;
        assert!(result.is_err() && !session.is_authorized());
        assert!(!root.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_authorization_tasks_shutdown_cancels_active_and_authorized_owners() {
        use EditorTailscaleAuthorizationTaskStatus as Status;
        let fixture = Fixture::new();
        let second = Fixture::new();
        let plane = fixture.plane().await;
        let owner = EditorControl::new(&plane)
            .create_editor_tailscale_authorization_owner()
            .unwrap();
        let other = EditorControl::new(&plane)
            .create_editor_tailscale_authorization_owner()
            .unwrap();
        let pending = EditorControl::new(&plane).start_editor_tailscale_authorization(authorization_request(&fixture, &plane, &owner,
            "printf '%s' '{\"BackendState\":\"NeedsLogin\",\"AuthURL\":\"https://login.example.test/mock-secret\"}'\nexec sleep 30").await).unwrap();
        let approved = EditorControl::new(&plane)
            .start_editor_tailscale_authorization(
                authorization_request(&second, &plane, &other, "touch \"$0.approved\"").await,
            )
            .unwrap();
        wait_authorization_task(
            &plane
                .extensions()
                .get_or_init::<authorization_tasks::EditorTailscaleAuthorizationTasks>(),
            &owner,
            &pending.id,
            Status::WaitingForUser,
        )
        .await;
        wait_authorization_task(
            &plane
                .extensions()
                .get_or_init::<authorization_tasks::EditorTailscaleAuthorizationTasks>(),
            &other,
            &approved.id,
            Status::Authorized,
        )
        .await;
        let first_root = plane
            .extensions()
            .get_or_init::<authorization_tasks::EditorTailscaleAuthorizationTasks>()
            .storage_root(&pending.id);
        let second_root = plane
            .extensions()
            .get_or_init::<authorization_tasks::EditorTailscaleAuthorizationTasks>()
            .storage_root(&approved.id);
        plane
            .extensions()
            .shutdown_all(std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert!(!first_root.exists() && !second_root.exists());
        for (owner, id) in [(&owner, &pending.id), (&other, &approved.id)] {
            let view = EditorControl::new(&plane)
                .editor_tailscale_authorization(owner, id)
                .unwrap();
            assert_eq!(view.task.status, Status::Cancelled);
            assert!(view.auth_url.is_none());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_build_graph_failure_and_dropped_validation_close_admission() {
        for dropped in [false, true] {
            let fixture = Fixture::new();
            let plane = fixture.plane().await;
            let mut storage = draft_storage(&fixture);
            let lease = storage.lease().unwrap();
            let root = lease
                .directories()
                .state_dir
                .parent()
                .unwrap()
                .to_path_buf();
            let inputs = EditorControl::new(&plane)
                .read_editor_test_inputs(&fixture.edited, None, 7)
                .await
                .unwrap();
            let draft = EditorControl::new(&plane)
                .build_editor_draft_configuration(
                    inputs,
                    &crate::profile::parse_proxy_definition("direct").unwrap(),
                    lease,
                )
                .await
                .unwrap();
            let dns = Arc::clone(&draft.snapshot.dns);
            let graph = Arc::downgrade(&draft.snapshot);
            let guard = EditorDraftBuildGraph(Some(Arc::clone(&draft.snapshot)));
            drop(draft);
            let mut workers = tokio::task::JoinSet::new();
            dns.scope_proxy_editor_connectors(async {
                crate::runtime::dns::spawn_connector_task_in(
                    &mut workers,
                    std::future::pending::<()>(),
                );
            })
            .await
            .unwrap();
            let validation = async move {
                let _guard = guard;
                if dropped {
                    std::future::pending::<()>().await;
                }
                Err::<(), anyhow::Error>(anyhow::anyhow!("Editor source validation failed"))
            };
            if dropped {
                tokio::pin!(validation);
                assert!(futures_util::poll!(&mut validation).is_pending());
            } else {
                assert!(validation.await.is_err());
            }
            assert!(graph.upgrade().is_none());
            assert!(dns.scope_proxy_editor_connectors(async {}).await.is_err());
            assert!(root.is_dir());
            assert!(
                workers
                    .join_next()
                    .await
                    .unwrap()
                    .unwrap_err()
                    .is_cancelled()
            );
            dns.retire_proxy_editor_context(std::time::Duration::from_secs(2))
                .await
                .unwrap();
            drop(dns);
            storage.cleanup().unwrap();
            assert!(!root.exists());
        }
    }

    #[cfg(unix)]
    async fn session_request(stream: &mut tokio::net::TcpStream) {
        let _ = session_request_text(stream).await;
    }

    #[cfg(unix)]
    async fn session_request_text<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> String {
        use tokio::io::AsyncReadExt;
        let mut request = Vec::new();
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let mut bytes = [0; 1024];
            let count = stream.read(&mut bytes).await.unwrap();
            assert!(count > 0 && request.len() + count <= 8192);
            request.extend_from_slice(&bytes[..count]);
        }
        String::from_utf8(request).unwrap()
    }

    #[cfg(unix)]
    fn task_request(fixture: &Fixture, definition: &str) -> EditorDraftTestRequest {
        EditorDraftTestRequest {
            path: fixture.edited.clone(),
            expected_binding: None,
            expected_revision: 7,
            definition: crate::profile::parse_proxy_definition(definition).unwrap(),
            named_tunnel_draft: None,
            keystore_draft: None,
            timeout: std::time::Duration::from_secs(5),
        }
    }

    #[cfg(unix)]
    async fn named_tunnel_request(
        fixture: &Fixture,
        definition: &str,
        changes: Vec<crate::profile::ProfileValueChange>,
    ) -> EditorDraftTestRequest {
        use crate::named_tunnel::editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
        use crate::named_tunnel::sources::BoundNamedTunnelProxyDraft;
        let mut request = task_request(fixture, definition);
        let installed_dir = fixture.directories.state_dir.join("modules");
        let sources = crate::section::preview::read_cached_named_tunnel_proxy_sources(
            &fixture.edited,
            &fixture.edited,
            &fixture.directories.cache_dir,
            Some(&installed_dir),
            &request.definition,
            None,
        )
        .await
        .unwrap();
        let original = std::fs::read_to_string(&fixture.edited).unwrap();
        let entry = crate::profile::proxy_profile_entries(&original)
            .unwrap()
            .into_iter()
            .find(|entry| entry.name == "Draft")
            .unwrap();
        let tunnel = sources.sources.tunnel_sources.last().unwrap();
        request.named_tunnel_draft = Some(crate::named_tunnel::sources::EditorNamedTunnelDraft {
            original_name: None,
            copy_graph: None,
            draft: BoundNamedTunnelProxyDraft {
                profile_path: sources.sources.profile_path,
                proxy_path: sources.sources.proxy_path,
                installed_dir: Some(installed_dir),
                expected_binding: sources.sources.binding,
                mutation: ProxyDraftMutation::Update {
                    line: entry.line,
                    expected_raw_line: entry.raw_line,
                    definition: request.definition.clone(),
                },
                tunnel_sources: vec![NamedTunnelSourceDraft {
                    path: tunnel.path.clone(),
                    section: sources.sources.section,
                    name: sources.sources.name,
                    changes,
                    declarations: Vec::new(),
                    blocks: Vec::new(),
                }],
                acknowledge_shared_references: false,
            },
        });
        request.expected_binding = Some(sources.namespace_binding);
        request
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_keystore_dependency_task_authenticates_with_unsaved_client_certificate() {
        use base64::Engine as _;
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio::io::AsyncWriteExt;
        let fixture = Fixture::new();
        let client =
            rcgen::generate_simple_self_signed(vec!["client.example.test".into()]).unwrap();
        let client_der = client.cert.der().clone();
        let chain = p12_keystore::PrivateKeyChain::new(
            "mock-client",
            p12_keystore::PrivateKey::from_der(&client.signing_key.serialize_der()).unwrap(),
            [p12_keystore::Certificate::from_der(client.cert.der()).unwrap()],
        );
        let mut store = p12_keystore::KeyStore::new();
        store.add_entry(
            "mock-client",
            p12_keystore::KeyStoreEntry::PrivateKeyChain(chain),
        );
        let encoded = base64::engine::general_purpose::STANDARD
            .encode(store.writer("mock-pass").write().unwrap());
        let saved = crate::runtime::policy::test_client_pkcs12("mock-pass");
        let key_path = fixture.root.join("Keys.conf");
        let key_source = format!(
            "[Keystore]\r\nClient Identity = type=p12,base64={saved},password=mock-pass\r\n"
        );
        let source =
            "[Proxy]\nDraft = direct\n[Keystore]\n#!include Keys.conf\n[Rule]\nFINAL,DIRECT\n";
        std::fs::write(&fixture.edited, source).unwrap();
        std::fs::write(&key_path, &key_source).unwrap();
        let mut trust = rustls::RootCertStore::empty();
        trust.add(client_der.clone()).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(trust))
            .build()
            .unwrap();
        let server_cert =
            rcgen::generate_simple_self_signed(vec!["proxy.example.test".into()]).unwrap();
        let config = rustls::ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![server_cert.cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    server_cert.signing_key.serialize_der(),
                )),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            assert!(
                acceptor.accept(stream).await.is_err(),
                "saved certificate must not authenticate"
            );
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(stream).await.unwrap();
            assert_eq!(tls.get_ref().1.peer_certificates().unwrap(), &[client_der]);
            for _ in 0..2 {
                assert!(session_request_text(&mut tls).await.starts_with("HEAD "));
                tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                )
                .await
                .unwrap();
            }
        });
        let plane = fixture.plane().await;
        let definition = format!(
            "https,127.0.0.1,{port},skip-cert-verify=true,client-cert=Client Identity,test-url=http://probe.example.test/"
        );
        let baseline = EditorControl::new(&plane)
            .start_editor_protocol_test_in_temporary_storage(task_request(&fixture, &definition))
            .unwrap();
        let baseline = wait_editor_task(
            &plane
                .extensions()
                .get_or_init::<tasks::EditorDraftTestTasks>(),
            &baseline.id,
            EditorDraftTestTaskStatus::Succeeded,
        )
        .await;
        assert!(!baseline.result.unwrap().ok);
        let mut request = task_request(&fixture, &definition);
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        request.expected_binding = Some(inputs.source_binding().into());
        request.keystore_draft = Some(crate::section::preview::EditorKeystoreDraft {
            steps: Vec::new(),
            expected_binding: inputs.source_binding().into(),
            sources: vec![crate::section::preview::EditorKeystoreDraftSource {
                path: key_path.clone(),
                original: key_source.clone(),
                mutations: vec![crate::profile::KeystoreProfileMutation::Update {
                    line: 2,
                    expected_raw_line: key_source.split_inclusive('\n').nth(1).unwrap().into(),
                    definition: crate::profile::parse_keystore_definition(&format!(
                        "type=p12,base64={encoded},password=mock-pass"
                    ))
                    .unwrap(),
                }],
            }],
        });
        let tested = EditorControl::new(&plane)
            .start_editor_protocol_test_in_temporary_storage(request)
            .unwrap();
        let tested = wait_editor_task(
            &plane
                .extensions()
                .get_or_init::<tasks::EditorDraftTestTasks>(),
            &tested.id,
            EditorDraftTestTaskStatus::Succeeded,
        )
        .await;
        assert!(tested.result.unwrap().ok);
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), source);
        assert_eq!(std::fs::read_to_string(&key_path).unwrap(), key_source);
        assert_eq!(plane.state.load().revision, 7);
        let temporary = plane
            .extensions()
            .get_or_init::<tasks::EditorDraftTestTasks>()
            .temporary_storage_root()
            .unwrap();
        plane
            .extensions()
            .shutdown_all(std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert!(!temporary.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_named_tunnel_dependencies_compile_unsaved_fields_without_source_writes() {
        for (protocol, section, fields) in [
            (
                "wireguard",
                "WireGuard",
                "private-key=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nself-ip=192.0.2.2\npeer=(public-key=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=,allowed-ips=192.0.2.0/24,endpoint=203.0.113.2:51820)\n",
            ),
            ("tailscale", "Tailscale", "auth-key=mock-secret\n"),
        ] {
            let fixture = Fixture::new();
            let definition = format!("{protocol},section-name=mock-tunnel");
            let original = format!(
                "[Proxy]\nDraft = {definition}\nShared = {definition}\n[Keystore]\nMockKey = type=openssh-private-key,base64=bW9jaw==\n[{section} mock-tunnel]\n#!include Tunnel.conf\n[Rule]\nFINAL,DIRECT\n"
            );
            std::fs::write(&fixture.edited, &original).unwrap();
            let tunnel_path = fixture.root.join("Tunnel.conf");
            let tunnel_source = format!("[{section} mock-tunnel]\n{fields}mtu=1280 # preserved\n");
            std::fs::write(&tunnel_path, &tunnel_source).unwrap();
            let plane = fixture.plane().await;
            let request = named_tunnel_request(
                &fixture,
                &definition,
                vec![crate::profile::ProfileValueChange {
                    key: "mtu".into(),
                    expected_value: "1280".into(),
                    value: Some("1400".into()),
                }],
            )
            .await;
            let inputs = EditorControl::new(&plane)
                .read_editor_test_inputs(&request.path, request.expected_binding.as_deref(), 7)
                .await
                .unwrap();
            let base = crate::runtime::policy::PolicyTable::from_profile(inputs.profile()).unwrap();
            let base_fingerprint = base
                .find_leaf("Draft")
                .unwrap()
                .outbound
                .history_fingerprint()
                .unwrap();
            let storage = draft_storage(&fixture);
            let keystore = crate::section::preview::EditorKeystoreDraft {
                steps: Vec::new(),
                expected_binding: inputs.source_binding().into(),
                sources: vec![crate::section::preview::EditorKeystoreDraftSource {
                    path: fixture.edited.clone(),
                    original: original.clone(),
                    mutations: vec![crate::profile::KeystoreProfileMutation::Update {
                        line: 5,
                        expected_raw_line: "MockKey = type=openssh-private-key,base64=bW9jaw==\n"
                            .into(),
                        definition: crate::profile::parse_keystore_definition(
                            "type=openssh-private-key,base64=bW9jay1uZXc=",
                        )
                        .unwrap(),
                    }],
                }],
            };
            let root = storage
                .lease()
                .unwrap()
                .directories()
                .state_dir
                .parent()
                .unwrap()
                .to_path_buf();
            let draft = EditorControl::new(&plane)
                .build_editor_draft_configuration_with_dependency_drafts(
                    inputs,
                    &request.definition,
                    storage.lease().unwrap(),
                    EditorDraftDependencies {
                        named_tunnel: request.named_tunnel_draft,
                        keystore: Some(keystore),
                    },
                )
                .await
                .unwrap();
            assert_ne!(
                draft
                    .snapshot
                    .engine
                    .table()
                    .find_leaf(draft.target_policy())
                    .unwrap()
                    .outbound
                    .history_fingerprint()
                    .unwrap(),
                base_fingerprint
            );
            assert!(
                draft
                    .snapshot
                    .profile
                    .sections_named("Keystore")
                    .flat_map(|section| &section.entries)
                    .any(
                        |entry| matches!(entry, crate::profile::Entry::Named {name, body, ..}
                        if name == "MockKey" && body.contains("bW9jay1uZXc="))
                    )
            );
            assert_eq!(
                base.find_leaf("Shared")
                    .unwrap()
                    .outbound
                    .history_fingerprint()
                    .unwrap(),
                base_fingerprint
            );
            assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), original);
            assert_eq!(
                std::fs::read_to_string(&tunnel_path).unwrap(),
                tunnel_source
            );
            assert_eq!(plane.state.load().revision, 7);
            let mut session = draft.into_test_session(storage).unwrap();
            session
                .retire(std::time::Duration::from_secs(3))
                .await
                .unwrap();
            assert!(!root.exists());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_named_tunnel_dependencies_reject_stale_mismatched_or_foreign_drafts() {
        for mode in 0..4 {
            let fixture = Fixture::new();
            let original = "[Proxy]\nDraft = tailscale,section-name=mock-tunnel\n[Tailscale mock-tunnel]\nauth-key=mock-secret\nmtu=1280\n[Rule]\nFINAL,DIRECT\n";
            std::fs::write(&fixture.edited, original).unwrap();
            let plane = fixture.plane().await;
            let mut request = named_tunnel_request(
                &fixture,
                "tailscale,section-name=mock-tunnel",
                vec![crate::profile::ProfileValueChange {
                    key: "mtu".into(),
                    expected_value: "1280".into(),
                    value: Some("1400".into()),
                }],
            )
            .await;
            let inputs = EditorControl::new(&plane)
                .read_editor_test_inputs(&request.path, request.expected_binding.as_deref(), 7)
                .await
                .unwrap();
            match mode {
                0 => {
                    request
                        .named_tunnel_draft
                        .as_mut()
                        .unwrap()
                        .draft
                        .expected_binding = "mock-stale".into()
                }
                1 => request.definition = crate::profile::parse_proxy_definition("direct").unwrap(),
                2 => {
                    request
                        .named_tunnel_draft
                        .as_mut()
                        .unwrap()
                        .draft
                        .profile_path = fixture.active.clone()
                }
                _ => std::fs::write(&fixture.edited, original.replace("1280", "1300")).unwrap(),
            }
            let before = std::fs::read(&fixture.edited).unwrap();
            let mut storage = draft_storage(&fixture);
            let error = EditorControl::new(&plane)
                .build_editor_draft_configuration_with_dependencies(
                    inputs,
                    &request.definition,
                    storage.lease().unwrap(),
                    request.named_tunnel_draft,
                )
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(!error.contains("mock-secret"));
            assert_eq!(std::fs::read(&fixture.edited).unwrap(), before);
            storage.cleanup().unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_keystore_dependency_limits_precede_storage_creation() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        for oversized in [false, true] {
            let mut request = task_request(&fixture, "direct");
            request.keystore_draft = Some(crate::section::preview::EditorKeystoreDraft {
                steps: Vec::new(),
                expected_binding: "mock-binding".into(),
                sources: vec![crate::section::preview::EditorKeystoreDraftSource {
                    path: fixture.edited.clone(),
                    original: if oversized {
                        "x".repeat(4 * 1024 * 1024)
                    } else {
                        "[Keystore]\n".into()
                    },
                    mutations: (0..if oversized { 1 } else { 257 })
                        .map(|_| crate::profile::KeystoreProfileMutation::Delete {
                            line: 2,
                            expected_raw_line: "MockKey = mock-secret\n".into(),
                        })
                        .collect(),
                }],
            });
            assert!(
                EditorControl::new(&plane)
                    .start_editor_protocol_test_in_temporary_storage(request)
                    .is_err()
            );
            assert!(
                plane
                    .extensions()
                    .get_or_init::<tasks::EditorDraftTestTasks>()
                    .temporary_storage_root()
                    .is_none()
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_named_tunnel_dependency_size_limit_precedes_storage_creation() {
        let fixture = Fixture::new();
        let original = "[Proxy]\nDraft = tailscale,section-name=mock-tunnel\n[Tailscale mock-tunnel]\nauth-key=mock-secret\n[Rule]\nFINAL,DIRECT\n";
        std::fs::write(&fixture.edited, original).unwrap();
        let plane = fixture.plane().await;
        let request = named_tunnel_request(
            &fixture,
            "tailscale,section-name=mock-tunnel",
            vec![crate::profile::ProfileValueChange {
                key: "auth-key".into(),
                expected_value: "mock-secret".into(),
                value: Some("x".repeat(4 * 1024 * 1024)),
            }],
        )
        .await;
        let error = EditorControl::new(&plane)
            .start_editor_protocol_test_in_temporary_storage(request)
            .unwrap_err();
        assert!(error.to_string().contains("4 MiB"));
        assert!(
            plane
                .extensions()
                .get_or_init::<tasks::EditorDraftTestTasks>()
                .temporary_storage_root()
                .is_none()
        );
        assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), original);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_named_tunnel_dependency_task_probes_only_the_unsaved_wireguard_peer() {
        let fixture = Fixture::new();
        let saved = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let edited = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = |address| {
            format!(
                "(public-key=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=,allowed-ips=192.0.2.0/24,endpoint={address})"
            )
        };
        let saved_peer = peer(saved.local_addr().unwrap());
        let original = format!(
            "[Proxy]\nDraft = wireguard,section-name=mock-tunnel\n[WireGuard mock-tunnel]\nprivate-key=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nself-ip=192.0.2.2\npeer={saved_peer}\n[Rule]\nFINAL,DIRECT\n"
        );
        std::fs::write(&fixture.edited, &original).unwrap();
        let plane = fixture.plane().await;
        let request = named_tunnel_request(
            &fixture,
            "wireguard,section-name=mock-tunnel",
            vec![crate::profile::ProfileValueChange {
                key: "peer".into(),
                expected_value: saved_peer,
                value: Some(peer(edited.local_addr().unwrap())),
            }],
        )
        .await;
        let task = EditorControl::new(&plane)
            .start_editor_protocol_test_in_temporary_storage(request)
            .unwrap();
        let mut packet = [0; 2048];
        let mut saved_packet = [0; 2048];
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::select! {
                received = edited.recv_from(&mut packet) => {
                    assert!(received.unwrap().0 >= 148);
                    assert_eq!(&packet[..4], &[1, 0, 0, 0]);
                },
                received = saved.recv_from(&mut saved_packet) => panic!("saved peer received a probe: {received:?}"),
            }
        }).await.unwrap();
        EditorControl::new(&plane)
            .cancel_editor_protocol_test(&task.id)
            .unwrap();
        let cancelled = wait_editor_task(
            &plane
                .extensions()
                .get_or_init::<tasks::EditorDraftTestTasks>(),
            &task.id,
            EditorDraftTestTaskStatus::Cancelled,
        )
        .await;
        assert!(!serde_json::to_string(&cancelled).unwrap().contains("AQEBA"));
        assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), original);
        plane
            .extensions()
            .shutdown_all(std::time::Duration::from_secs(3))
            .await
            .unwrap();
        assert!(
            plane
                .extensions()
                .get_or_init::<tasks::EditorDraftTestTasks>()
                .temporary_storage_root()
                .is_none()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_named_tunnel_dependency_task_returns_unsaved_wireguard_handshake_rtt() {
        use base64::Engine;
        use boringtun::noise::{Tunn, TunnResult};
        use boringtun::x25519;

        let fixture = Fixture::new();
        let saved = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let edited = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let http = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_private = x25519::StaticSecret::from([3_u8; 32]);
        let client_public = x25519::PublicKey::from(&client_private);
        let server_private = x25519::StaticSecret::from([2_u8; 32]);
        let server_public = x25519::PublicKey::from(&server_private);
        let encoded_client =
            base64::engine::general_purpose::STANDARD.encode(client_private.to_bytes());
        let encoded_server =
            base64::engine::general_purpose::STANDARD.encode(server_public.as_bytes());
        let saved_key = base64::engine::general_purpose::STANDARD.encode([1_u8; 32]);
        let peer = |address| {
            format!("(public-key={encoded_server},allowed-ips=192.0.2.0/24,endpoint={address})")
        };
        let saved_peer = peer(saved.local_addr().unwrap());
        let tunnel_path = fixture.root.join("Tunnel.conf");
        let tunnel_source = format!(
            "[WireGuard mock-tunnel]\nprivate-key={saved_key}\nself-ip=192.0.2.2\npeer={saved_peer}\n"
        );
        let original = format!(
            "[General]\nproxy-test-url=http://{}/check\n[Proxy]\nDraft = wireguard,section-name=mock-tunnel\n[WireGuard mock-tunnel]\n#!include Tunnel.conf\n[Rule]\nFINAL,DIRECT\n",
            http.local_addr().unwrap()
        );
        std::fs::write(&fixture.edited, &original).unwrap();
        std::fs::write(&tunnel_path, &tunnel_source).unwrap();
        let plane = fixture.plane().await;
        let active = plane.state.load_full();
        let active_groups = active.engine.group_runtime_state().await;
        let request = named_tunnel_request(
            &fixture,
            "wireguard,section-name=mock-tunnel",
            vec![
                crate::profile::ProfileValueChange {
                    key: "private-key".into(),
                    expected_value: saved_key.clone(),
                    value: Some(encoded_client.clone()),
                },
                crate::profile::ProfileValueChange {
                    key: "peer".into(),
                    expected_value: saved_peer,
                    value: Some(peer(edited.local_addr().unwrap())),
                },
            ],
        )
        .await;
        let task = EditorControl::new(&plane)
            .start_editor_protocol_test_in_temporary_storage(request)
            .unwrap();
        let root = plane
            .extensions()
            .get_or_init::<tasks::EditorDraftTestTasks>()
            .temporary_storage_root()
            .unwrap();
        let respond = async {
            let mut tunnel = Tunn::new(server_private, client_public, None, None, 77, None);
            let mut received = [0; 2048];
            let (length, address) = edited.recv_from(&mut received).await.unwrap();
            assert_eq!(&received[..4], &[1, 0, 0, 0]);
            let mut output = [0; 2048];
            let TunnResult::WriteToNetwork(response) =
                tunnel.decapsulate(Some(address.ip()), &received[..length], &mut output)
            else {
                panic!("draft WireGuard key did not produce a handshake response");
            };
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            edited.send_to(response, address).await.unwrap();
        };
        let mut saved_packet = [0; 2048];
        let registry = plane
            .extensions()
            .get_or_init::<tasks::EditorDraftTestTasks>();
        let (completed, ()) = tokio::select! {
            completed = async {
                tokio::join!(
                    wait_editor_task(&registry, &task.id, EditorDraftTestTaskStatus::Succeeded),
                    respond,
                )
            } => completed,
            received = saved.recv_from(&mut saved_packet) => panic!("saved peer received a probe: {received:?}"),
            accepted = http.accept() => panic!("WireGuard probe used HTTP: {accepted:?}"),
        };
        let summary = serde_json::to_string(&completed).unwrap();
        for secret in [&saved_key, &encoded_client, &encoded_server] {
            assert!(!summary.contains(secret));
        }
        let result = completed.result.unwrap();
        assert!(result.ok, "{result:?}");
        assert!(result.latency_ms.unwrap() >= 50);
        assert!(result.error.is_none() && result.udp.is_none());
        assert_eq!(std::fs::read_dir(root.join("runtime")).unwrap().count(), 0);
        assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), original);
        assert_eq!(
            std::fs::read_to_string(&tunnel_path).unwrap(),
            tunnel_source
        );
        assert!(Arc::ptr_eq(&plane.state.load_full(), &active));
        assert_eq!(active.engine.group_runtime_state().await, active_groups);
        plane
            .extensions()
            .shutdown_all(std::time::Duration::from_secs(3))
            .await
            .unwrap();
        assert!(
            plane
                .extensions()
                .get_or_init::<tasks::EditorDraftTestTasks>()
                .temporary_storage_root()
                .is_none()
        );
        assert!(!root.exists());
    }

    #[cfg(unix)]
    async fn wait_editor_task(
        manager: &tasks::EditorDraftTestTasks,
        id: &str,
        status: EditorDraftTestTaskStatus,
    ) -> EditorDraftTestTask {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let task = manager.get(id).unwrap();
                if task.status == status {
                    return task;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_tasks_manage_one_temporary_namespace_and_clean_it_on_shutdown() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        assert!(
            plane
                .extensions()
                .get_or_init::<tasks::EditorDraftTestTasks>()
                .temporary_storage_root()
                .is_none()
        );
        let first = EditorControl::new(&plane)
            .start_editor_protocol_test_in_temporary_storage(task_request(&fixture, "reject"))
            .unwrap();
        let root = plane
            .extensions()
            .get_or_init::<tasks::EditorDraftTestTasks>()
            .temporary_storage_root()
            .unwrap();
        wait_editor_task(
            &plane
                .extensions()
                .get_or_init::<tasks::EditorDraftTestTasks>(),
            &first.id,
            EditorDraftTestTaskStatus::Succeeded,
        )
        .await;
        assert!(root.is_dir());
        assert_eq!(std::fs::read_dir(root.join("runtime")).unwrap().count(), 0);
        let second = EditorControl::new(&plane)
            .start_editor_protocol_test_in_temporary_storage(task_request(&fixture, "reject"))
            .unwrap();
        assert_eq!(
            plane
                .extensions()
                .get_or_init::<tasks::EditorDraftTestTasks>()
                .temporary_storage_root()
                .unwrap(),
            root
        );
        EditorControl::new(&plane)
            .cancel_editor_protocol_test(&second.id)
            .unwrap();
        wait_editor_task(
            &plane
                .extensions()
                .get_or_init::<tasks::EditorDraftTestTasks>(),
            &second.id,
            EditorDraftTestTaskStatus::Cancelled,
        )
        .await;
        plane
            .extensions()
            .shutdown_all(std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert!(!root.exists());
        assert!(
            plane
                .extensions()
                .get_or_init::<tasks::EditorDraftTestTasks>()
                .temporary_storage_root()
                .is_none()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_tasks_bound_admission_and_shutdown_actual_connections() {
        use tokio::io::AsyncReadExt;
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let parent = fixture.root.join("task-storage");
        crate::runtime::directories::ensure_private_directory(&parent).unwrap();
        let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let definition = format!(
            "http,127.0.0.1,{},test-url=http://probe.example.test/check,test-timeout=10",
            endpoint.local_addr().unwrap().port()
        );
        let (requested, mut receiving) = tokio::sync::mpsc::channel(2);
        let server = tokio::spawn(async move {
            let mut workers = tokio::task::JoinSet::new();
            for _ in 0..2 {
                let (mut stream, _) = endpoint.accept().await.unwrap();
                let requested = requested.clone();
                workers.spawn(async move {
                    session_request(&mut stream).await;
                    requested.send(()).await.unwrap();
                    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
                });
            }
            while let Some(worker) = workers.join_next().await {
                worker.unwrap();
            }
        });
        let first = EditorControl::new(&plane)
            .start_editor_protocol_test(&parent, task_request(&fixture, &definition))
            .unwrap();
        let second = EditorControl::new(&plane)
            .start_editor_protocol_test(&parent, task_request(&fixture, &definition))
            .unwrap();
        let error = EditorControl::new(&plane)
            .start_editor_protocol_test(&parent, task_request(&fixture, &definition))
            .unwrap_err();
        assert!(error.to_string().contains("concurrency limit"));
        assert_eq!(std::fs::read_dir(&parent).unwrap().count(), 2);
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            receiving.recv().await.unwrap();
            receiving.recv().await.unwrap();
        })
        .await
        .unwrap();
        assert_eq!(
            EditorControl::new(&plane)
                .cancel_editor_protocol_test(&first.id)
                .unwrap()
                .status,
            EditorDraftTestTaskStatus::Cancelling
        );
        let cancelled = wait_editor_task(
            &plane
                .extensions()
                .get_or_init::<tasks::EditorDraftTestTasks>(),
            &first.id,
            EditorDraftTestTaskStatus::Cancelled,
        )
        .await;
        assert!(cancelled.result.is_none());
        plane
            .extensions()
            .shutdown_all(std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(
            EditorControl::new(&plane)
                .editor_protocol_test(&second.id)
                .unwrap()
                .status,
            EditorDraftTestTaskStatus::Cancelled
        );
        assert!(
            EditorControl::new(&plane)
                .start_editor_protocol_test(&parent, task_request(&fixture, "reject"))
                .unwrap_err()
                .to_string()
                .contains("stopping")
        );
        assert!(
            EditorControl::new(&plane)
                .cancel_editor_protocol_test("unknown")
                .is_none()
        );
        assert_eq!(std::fs::read_dir(&parent).unwrap().count(), 0);
        server.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_tasks_retain_cleanup_authority_and_admission_until_retry() {
        use tokio::io::AsyncWriteExt;
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let parent = fixture.root.join("task-storage");
        crate::runtime::directories::ensure_private_directory(&parent).unwrap();
        let manager = tasks::EditorDraftTestTasks::new(1, 2);
        let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let definition = format!(
            "http,127.0.0.1,{},username=mock-user,password=mock-secret,test-url=http://probe.example.test/check",
            endpoint.local_addr().unwrap().port()
        );
        let server = tokio::spawn(async move {
            let (mut stream, _) = endpoint.accept().await.unwrap();
            for _ in 0..2 {
                session_request(&mut stream).await;
                stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n").await.unwrap();
            }
        });
        let task = manager
            .start(
                EditorControl::new(&plane),
                &parent,
                task_request(&fixture, &definition),
            )
            .unwrap();
        let lease = manager.storage_lease(&task.id).await;
        let root = lease
            .directories()
            .state_dir
            .parent()
            .unwrap()
            .to_path_buf();
        let failed = wait_editor_task(
            &manager,
            &task.id,
            EditorDraftTestTaskStatus::CleanupRequired,
        )
        .await;
        assert!(failed.result.is_none());
        let view = serde_json::to_string(&failed).unwrap();
        assert!(!view.contains("mock-secret") && !view.contains("probe.example.test"));
        assert!(
            manager
                .start(
                    EditorControl::new(&plane),
                    &parent,
                    task_request(&fixture, "reject")
                )
                .is_err()
        );
        assert_eq!(
            manager.retry_cleanup(&task.id).await.unwrap().status,
            EditorDraftTestTaskStatus::CleanupRequired
        );
        assert!(root.exists());
        drop(lease);
        let retired = manager.retry_cleanup(&task.id).await.unwrap();
        assert_eq!(retired.status, EditorDraftTestTaskStatus::Failed);
        assert!(retired.result.is_none());
        assert!(!root.exists());
        let next = manager
            .start(
                EditorControl::new(&plane),
                &parent,
                task_request(&fixture, "reject"),
            )
            .unwrap();
        wait_editor_task(&manager, &next.id, EditorDraftTestTaskStatus::Succeeded).await;
        manager
            .shutdown(std::time::Duration::from_secs(5))
            .await
            .unwrap();
        server.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_tasks_retire_interrupted_workers_and_bound_completed_records() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let parent = fixture.root.join("task-storage");
        crate::runtime::directories::ensure_private_directory(&parent).unwrap();
        let manager = tasks::EditorDraftTestTasks::new(1, 2);
        let interrupted = manager
            .start(
                EditorControl::new(&plane),
                &parent,
                task_request(&fixture, "reject"),
            )
            .unwrap();
        manager.abort_worker(&interrupted.id);
        wait_editor_task(
            &manager,
            &interrupted.id,
            EditorDraftTestTaskStatus::CleanupRequired,
        )
        .await;
        assert!(
            manager
                .start(
                    EditorControl::new(&plane),
                    &parent,
                    task_request(&fixture, "reject")
                )
                .is_err()
        );
        assert!(
            manager
                .shutdown(std::time::Duration::from_secs(5))
                .await
                .is_err()
        );
        manager.retry_cleanup(&interrupted.id).await.unwrap();
        manager
            .shutdown(std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(std::fs::read_dir(&parent).unwrap().count(), 0);

        let manager = tasks::EditorDraftTestTasks::new(1, 2);
        let mut ids = Vec::new();
        for _ in 0..3 {
            let task = manager
                .start(
                    EditorControl::new(&plane),
                    &parent,
                    task_request(&fixture, "reject"),
                )
                .unwrap();
            let completed =
                wait_editor_task(&manager, &task.id, EditorDraftTestTaskStatus::Succeeded).await;
            assert!(!completed.result.unwrap().ok);
            ids.push(task.id);
        }
        assert!(manager.get(&ids[0]).is_none());
        assert!(manager.get(&ids[1]).is_some() && manager.get(&ids[2]).is_some());
        assert!(manager.retry_cleanup("unknown").await.is_err());
        tokio::time::pause();
        let mut request = task_request(&fixture, "reject");
        request.timeout = std::time::Duration::from_secs(1);
        let expired = manager
            .start(EditorControl::new(&plane), &parent, request)
            .unwrap();
        // A current-thread worker cannot run before this explicit clock advance.
        tokio::time::advance(std::time::Duration::from_secs(2)).await;
        tokio::time::resume();
        wait_editor_task(&manager, &expired.id, EditorDraftTestTaskStatus::Failed).await;
        manager
            .shutdown(std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(std::fs::read_dir(&parent).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_tasks_restore_interrupted_shutdown_handles_and_retire_active_graphs() {
        use tokio::io::AsyncReadExt;
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let parent = fixture.root.join("task-storage");
        crate::runtime::directories::ensure_private_directory(&parent).unwrap();
        let manager = tasks::EditorDraftTestTasks::new(1, 2);
        let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let definition = format!(
            "http,127.0.0.1,{},test-url=http://probe.example.test/check,test-timeout=10",
            endpoint.local_addr().unwrap().port()
        );
        let (requested, receiving) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = endpoint.accept().await.unwrap();
            session_request(&mut stream).await;
            requested.send(()).unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        });
        let task = manager
            .start(
                EditorControl::new(&plane),
                &parent,
                task_request(&fixture, &definition),
            )
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), receiving)
            .await
            .unwrap()
            .unwrap();
        let root = std::fs::read_dir(&parent)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let mut shutdown = Box::pin(manager.shutdown(std::time::Duration::from_secs(5)));
        assert!(futures_util::poll!(shutdown.as_mut()).is_pending());
        drop(shutdown);
        // The same handle must still be registered after abandoning the join.
        manager.abort_worker(&task.id);
        let interrupted = wait_editor_task(
            &manager,
            &task.id,
            EditorDraftTestTaskStatus::CleanupRequired,
        )
        .await;
        assert!(interrupted.result.is_none());
        assert!(root.exists());
        assert_eq!(
            manager.retry_cleanup(&task.id).await.unwrap().status,
            EditorDraftTestTaskStatus::Failed
        );
        assert!(!root.exists());
        manager.shutdown(std::time::Duration::ZERO).await.unwrap();
        server.await.unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn editor_protocol_total_deadline_includes_source_loading() {
        use tokio::io::AsyncReadExt;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let fixture = Fixture::new();
            let plane = fixture.plane().await;
            let before = std::fs::read(&fixture.edited).unwrap();
            let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let definition = crate::profile::parse_proxy_definition(&format!(
                "http,127.0.0.1,{},test-url=http://probe.example.test/check,test-timeout=10",
                endpoint.local_addr().unwrap().port()
            ))
            .unwrap();
            let storage = draft_storage(&fixture);
            let lease = storage.lease().unwrap();
            let root = lease
                .directories()
                .state_dir
                .parent()
                .unwrap()
                .to_path_buf();
            drop(lease);
            let mut session = EditorDraftTestSession::unprepared(storage);
            let cancellation = tokio_util::sync::CancellationToken::new();
            let (started, ready) = tokio::sync::oneshot::channel();
            let (release, resume) = std::sync::mpsc::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                resume.recv().unwrap();
            });
            ready.await.unwrap();
            let (requested, mut observed) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut stream, _) = endpoint.accept().await.unwrap();
                session_request(&mut stream).await;
                requested.send(()).unwrap();
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            });
            tokio::time::pause();
            let editor_control = EditorControl::new(&plane);
            let mut running = Box::pin(session.test_protocol_from_source(
                &editor_control,
                EditorDraftTestSource {
                    path: &fixture.edited,
                    expected_binding: None,
                    expected_revision: 7,
                },
                &definition,
                std::time::Duration::from_secs(5),
                &cancellation,
            ));
            assert!(futures_util::poll!(running.as_mut()).is_pending());
            tokio::time::advance(std::time::Duration::from_secs(3)).await;
            release.send(()).unwrap();
            // Keep the paused clock fixed while real filesystem work finishes.
            // Otherwise Tokio's idle auto-advance could expire the whole test.
            let wall_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                assert!(futures_util::poll!(running.as_mut()).is_pending());
                if observed.try_recv().is_ok() {
                    break;
                }
                assert!(std::time::Instant::now() < wall_deadline);
                tokio::task::yield_now().await;
            }
            tokio::time::advance(std::time::Duration::from_secs(2)).await;
            tokio::time::resume();
            let error = running.await.unwrap_err();
            assert!(error.to_string().contains("Editor test timed out"));
            assert!(!root.exists());
            assert_eq!(std::fs::read(&fixture.edited).unwrap(), before);
            blocker.await.unwrap();
            server.await.unwrap();
        });
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_protocol_from_source_rejects_invalid_budgets_without_consuming_session() {
        use tokio::io::AsyncWriteExt;
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let definition = crate::profile::parse_proxy_definition(&format!(
            "http,127.0.0.1,{},test-url=http://probe.example.test/check",
            endpoint.local_addr().unwrap().port()
        ))
        .unwrap();
        let storage = draft_storage(&fixture);
        let lease = storage.lease().unwrap();
        let root = lease
            .directories()
            .state_dir
            .parent()
            .unwrap()
            .to_path_buf();
        drop(lease);
        let mut session = EditorDraftTestSession::unprepared(storage);
        let cancellation = tokio_util::sync::CancellationToken::new();
        for timeout in [
            std::time::Duration::ZERO,
            std::time::Duration::from_secs(61),
        ] {
            let error = session
                .test_protocol_from_source(
                    &EditorControl::new(&plane),
                    EditorDraftTestSource {
                        path: &fixture.edited,
                        expected_binding: None,
                        expected_revision: 7,
                    },
                    &definition,
                    timeout,
                    &cancellation,
                )
                .await
                .unwrap_err();
            assert!(error.to_string().contains("timeout must be"));
            assert!(root.exists());
        }
        let server = tokio::spawn(async move {
            let (mut stream, _) = endpoint.accept().await.unwrap();
            for _ in 0..2 {
                session_request(&mut stream).await;
                stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n").await.unwrap();
            }
        });
        let result = session
            .test_protocol_from_source(
                &EditorControl::new(&plane),
                EditorDraftTestSource {
                    path: &fixture.edited,
                    expected_binding: None,
                    expected_revision: 7,
                },
                &definition,
                std::time::Duration::from_secs(5),
                &cancellation,
            )
            .await
            .unwrap();
        assert!(result.ok);
        assert!(!root.exists());
        server.await.unwrap();
    }

    #[cfg(unix)]
    async fn prepared_protocol_session(
        fixture: &Fixture,
        plane: &Arc<ControlPlane>,
        definition: &str,
    ) -> (EditorDraftTestSession, PathBuf) {
        let storage = draft_storage(fixture);
        let lease = storage.lease().unwrap();
        let root = lease
            .directories()
            .state_dir
            .parent()
            .unwrap()
            .to_path_buf();
        drop(lease);
        let mut session = EditorDraftTestSession::unprepared(storage);
        session
            .prepare_from_source(
                &EditorControl::new(plane),
                EditorDraftTestSource {
                    path: &fixture.edited,
                    expected_binding: None,
                    expected_revision: 7,
                },
                &crate::profile::parse_proxy_definition(definition).unwrap(),
                std::time::Duration::from_secs(3),
                &tokio_util::sync::CancellationToken::new(),
            )
            .await
            .unwrap();
        (session, root)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_protocol_probe_reuses_two_head_rounds_and_isolates_udp_failure() {
        use tokio::io::AsyncWriteExt;
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let definition = format!(
            "http,127.0.0.1,{},username=mock-user,password=mock-secret,test-url=http://probe.example.test/check,test-udp=udp.example.test@127.0.0.1",
            endpoint.local_addr().unwrap().port()
        );
        let (mut session, root) = prepared_protocol_session(&fixture, &plane, &definition).await;
        let before = std::fs::read(&fixture.edited).unwrap();
        let active = plane.state.load_full();
        let active_before = active.engine.group_runtime_state().await;
        let mut workers = tokio::task::JoinSet::new();
        workers.spawn(async move {
            let (mut stream, _) = endpoint.accept().await.unwrap();
            for _ in 0..2 {
                let request = session_request_text(&mut stream).await;
                assert!(request.starts_with("HEAD http://probe.example.test/check HTTP/1.1\r\n"));
                assert!(request.contains("Proxy-Authorization: Basic bW9jay11c2VyOm1vY2stc2VjcmV0\r\n"));
                stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nSet-Cookie: mock-secret\r\nConnection: keep-alive\r\n\r\n").await.unwrap();
            }
        });
        let cancellation = tokio_util::sync::CancellationToken::new();
        let editor_control = EditorControl::new(&plane);
        let running = session.run_protocol(
            &editor_control,
            std::time::Duration::from_secs(3),
            &cancellation,
        );
        fn assert_send<T: Send>(_: &T) {}
        assert_send(&running);
        let result = running.await.unwrap();
        assert!(result.ok);
        assert!(result.latency_ms.is_some());
        assert!(result.error.is_none());
        assert!(!result.udp.as_ref().unwrap().ok);
        assert_eq!(
            result.udp.as_ref().unwrap().error.as_deref(),
            Some("Editor UDP probe failed")
        );
        assert!(!format!("{result:?}").contains("mock-secret"));
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("probe.example.test")
        );
        assert!(!root.exists());
        assert_eq!(std::fs::read(&fixture.edited).unwrap(), before);
        assert_eq!(active.engine.group_runtime_state().await, active_before);
        workers.join_next().await.unwrap().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_protocol_probe_retires_stalled_rounds_on_cancel_timeout_stop_or_fallback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for mode in 0..4 {
            let fixture = Fixture::new();
            let plane = fixture.plane().await;
            let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let definition = format!(
                "http,127.0.0.1,{},test-url=http://probe.example.test/check",
                endpoint.local_addr().unwrap().port()
            );
            let (mut session, root) =
                prepared_protocol_session(&fixture, &plane, &definition).await;
            let (started, receiving) = tokio::sync::oneshot::channel();
            let mut workers = tokio::task::JoinSet::new();
            workers.spawn(async move {
                let (mut stream, _) = endpoint.accept().await.unwrap();
                session_request(&mut stream).await;
                if mode != 1 {
                stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n").await.unwrap();
                session_request(&mut stream).await;
                }
                started.send(()).unwrap();
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            });
            let cancellation = tokio_util::sync::CancellationToken::new();
            let cancelling = async {
                receiving.await.unwrap();
                match mode {
                    0 => cancellation.cancel(),
                    2 => plane.stop_token.cancel(),
                    _ => {}
                }
            };
            let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
                let editor_control = EditorControl::new(&plane);
                tokio::join!(
                    session.run_protocol(
                        &editor_control,
                        std::time::Duration::from_secs(if mode == 3 { 10 } else { 1 }),
                        &cancellation
                    ),
                    cancelling
                )
            })
            .await
            .unwrap();
            if mode == 3 {
                assert!(result.unwrap().ok);
            } else {
                assert!(result.unwrap_err().to_string().contains(match mode {
                    0 => "cancelled",
                    2 => "stopping",
                    _ => "timed out",
                }));
            }
            assert!(!root.exists());
            workers.join_next().await.unwrap().unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_protocol_probe_returns_safe_failure_after_cleanup() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let (mut session, root) = prepared_protocol_session(&fixture, &plane, "reject").await;
        let result = session
            .run_protocol(
                &EditorControl::new(&plane),
                std::time::Duration::from_secs(3),
                &tokio_util::sync::CancellationToken::new(),
            )
            .await
            .unwrap();
        assert!(!result.ok);
        assert_eq!(result.error.as_deref(), Some("Editor policy probe failed"));
        assert!(result.udp.is_none());
        assert!(!root.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_protocol_probe_authenticates_unsaved_ssh_and_retires_the_connection() {
        use base64::Engine;
        use russh::keys::{PrivateKey, PublicKeyBase64};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Server {
            channels: Vec<russh::Channel<russh::server::Msg>>,
            requests: std::collections::HashMap<russh::ChannelId, Vec<u8>>,
            authentications: Arc<AtomicUsize>,
            heads: Arc<AtomicUsize>,
            client_key: Option<russh::keys::PublicKey>,
        }

        impl russh::server::Handler for Server {
            type Error = russh::Error;

            async fn auth_password(
                &mut self,
                user: &str,
                password: &str,
            ) -> std::result::Result<russh::server::Auth, Self::Error> {
                self.authentications.fetch_add(1, Ordering::SeqCst);
                assert_eq!(user, "mock-user");
                assert!(self.client_key.is_none());
                Ok(if password == "mock-draft-pass" {
                    russh::server::Auth::Accept
                } else {
                    russh::server::Auth::reject()
                })
            }

            async fn auth_publickey(
                &mut self,
                user: &str,
                key: russh::server::VerifiedPublicKey<'_>,
            ) -> std::result::Result<russh::server::Auth, Self::Error> {
                self.authentications.fetch_add(1, Ordering::SeqCst);
                assert_eq!(user, "mock-user");
                Ok(if self.client_key.as_ref() == Some(key.public_key) {
                    russh::server::Auth::Accept
                } else {
                    russh::server::Auth::reject()
                })
            }

            async fn channel_open_direct_tcpip(
                &mut self,
                channel: russh::Channel<russh::server::Msg>,
                host: &str,
                port: u32,
                _originator_address: &str,
                _originator_port: u32,
                reply: russh::server::ChannelOpenHandle,
                _session: &mut russh::server::Session,
            ) -> std::result::Result<(), Self::Error> {
                assert_eq!((host, port), ("probe.example.test", 80));
                self.channels.push(channel);
                reply.accept().await;
                Ok(())
            }

            async fn data(
                &mut self,
                channel: russh::ChannelId,
                data: &[u8],
                session: &mut russh::server::Session,
            ) -> std::result::Result<(), Self::Error> {
                let request = self.requests.entry(channel).or_default();
                request.extend_from_slice(data);
                assert!(request.len() <= 8192);
                while let Some(end) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                    assert!(request.starts_with(b"HEAD /check HTTP/1.1\r\n"));
                    request.drain(..end + 4);
                    self.heads.fetch_add(1, Ordering::SeqCst);
                    session.data(channel, b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n".to_vec())?;
                }
                Ok(())
            }
        }

        for (private_key, accepted, encrypted) in [
            (false, true, false),
            (false, false, false),
            (true, false, false),
            (true, true, false),
            (true, true, true),
        ] {
            let fixture = Fixture::new();
            let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let saved_endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let key =
                PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
            let fingerprint = format!(
                "{} {}",
                key.algorithm().as_str(),
                key.public_key().public_key_base64()
            );
            let saved_key =
                PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
            let draft_key =
                PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
            let encode_key = |key: &PrivateKey| {
                base64::engine::general_purpose::STANDARD.encode(
                    key.to_openssh(russh::keys::ssh_key::LineEnding::LF)
                        .unwrap()
                        .as_bytes(),
                )
            };
            let draft_encoded = if encrypted {
                encode_key(
                    &draft_key
                        .encrypt(&mut rand::rng(), "mock-key-pass")
                        .unwrap(),
                )
            } else {
                encode_key(&draft_key)
            };
            let key_path = fixture.root.join("Keys.conf");
            let key_source = format!(
                "[Keystore]\nMockKey = type=openssh-private-key,base64={}\n",
                encode_key(&saved_key)
            );
            std::fs::write(&key_path, &key_source).unwrap();
            let saved_auth = if private_key {
                "private-key=MockKey"
            } else {
                "password=mock-saved-pass"
            };
            let source = format!(
                "[Proxy]\nDraft = ssh,127.0.0.1,{},username=mock-user,{saved_auth},server-fingerprint={fingerprint}\n[Keystore]\n#!include Keys.conf\n[Rule]\nFINAL,Draft\n",
                saved_endpoint.local_addr().unwrap().port()
            );
            std::fs::write(&fixture.edited, &source).unwrap();
            let plane = fixture.plane().await;
            let active = plane.state.load_full();
            let active_groups = active.engine.group_runtime_state().await;
            let auth = if private_key {
                "private-key=MockKey"
            } else if accepted {
                "password=mock-draft-pass"
            } else {
                "password=mock-wrong-pass"
            };
            let definition = format!(
                "ssh,127.0.0.1,{},username=mock-user,{auth},server-fingerprint={fingerprint},test-url=http://probe.example.test/check",
                endpoint.local_addr().unwrap().port()
            );
            let inputs = EditorControl::new(&plane)
                .read_editor_test_inputs(&fixture.edited, None, 7)
                .await
                .unwrap();
            let dependencies = EditorDraftDependencies {
                named_tunnel: None,
                keystore: (private_key && accepted).then(|| {
                    crate::section::preview::EditorKeystoreDraft {
                        steps: Vec::new(),
                        expected_binding: inputs.source_binding().into(),
                        sources: vec![crate::section::preview::EditorKeystoreDraftSource {
                            path: key_path.clone(),
                            original: key_source.clone(),
                            mutations: vec![crate::profile::KeystoreProfileMutation::Update {
                                line: 2,
                                expected_raw_line: key_source
                                    .split_inclusive('\n')
                                    .nth(1)
                                    .unwrap()
                                    .into(),
                                definition: crate::profile::parse_keystore_definition(&format!(
                                    "type=openssh-private-key,base64={draft_encoded}{}",
                                    if encrypted {
                                        ",password=mock-key-pass"
                                    } else {
                                        ""
                                    }
                                ))
                                .unwrap(),
                            }],
                        }],
                    }
                }),
            };
            let storage = draft_storage(&fixture);
            let root = storage
                .lease()
                .unwrap()
                .directories()
                .state_dir
                .parent()
                .unwrap()
                .to_path_buf();
            let mut draft = EditorDraftTestSession::unprepared(storage);
            let authentications = Arc::new(AtomicUsize::new(0));
            let heads = Arc::new(AtomicUsize::new(0));
            let handler = Server {
                channels: Vec::new(),
                requests: Default::default(),
                authentications: Arc::clone(&authentications),
                heads: Arc::clone(&heads),
                client_key: private_key.then(|| draft_key.public_key().clone()),
            };
            let config = Arc::new(russh::server::Config {
                keys: vec![key],
                preferred: russh::Preferred {
                    cipher: std::borrow::Cow::Borrowed(&[russh::cipher::AES_128_GCM]),
                    ..Default::default()
                },
                auth_rejection_time: std::time::Duration::ZERO,
                ..Default::default()
            });
            let mut server = tokio::spawn(async move {
                let (stream, _) = endpoint.accept().await.unwrap();
                russh::server::run_stream(config, stream, handler)
                    .await
                    .unwrap()
                    .await
            });
            let cancellation = tokio_util::sync::CancellationToken::new();
            let definition = crate::profile::parse_proxy_definition(&definition).unwrap();
            let editor_control = EditorControl::new(&plane);
            let result = tokio::select! {
                result = draft.test_protocol_from_source_until(
                    &editor_control,
                    EditorDraftTestSource {
                        path: &fixture.edited,
                        expected_binding: Some(inputs.source_binding()),
                        expected_revision: 7,
                    },
                    &definition,
                    dependencies,
                    tokio::time::Instant::now() + std::time::Duration::from_secs(5),
                    &cancellation,
                ) => result.unwrap(),
                connection = saved_endpoint.accept() => panic!("saved SSH endpoint was used: {connection:?}"),
            };
            assert_eq!(
                result.ok,
                accepted,
                "{result:?}; authentication attempts={}, HTTP rounds={}",
                authentications.load(Ordering::SeqCst),
                heads.load(Ordering::SeqCst)
            );
            assert!(result.latency_ms.is_some());
            assert_eq!(heads.load(Ordering::SeqCst), if accepted { 2 } else { 0 });
            assert!(authentications.load(Ordering::SeqCst) > 0);
            if !accepted {
                assert_eq!(result.error.as_deref(), Some("Editor policy probe failed"));
            }
            let summary = serde_json::to_string(&result).unwrap();
            assert!(!summary.contains("mock-") && !summary.contains("probe.example.test"));
            assert!(!summary.contains(&encode_key(&saved_key)));
            assert!(!summary.contains(&encode_key(&draft_key)));
            assert!(!summary.contains(&draft_encoded));
            assert!(!root.exists());
            assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), source);
            assert_eq!(std::fs::read_to_string(&key_path).unwrap(), key_source);
            assert!(Arc::ptr_eq(&plane.state.load_full(), &active));
            assert_eq!(active.engine.group_runtime_state().await, active_groups);
            match tokio::time::timeout(std::time::Duration::from_secs(3), &mut server).await {
                Ok(joined) => {
                    let _ = joined.unwrap();
                }
                Err(_) => {
                    server.abort();
                    let _ = server.await;
                    panic!("editor SSH connection did not retire");
                }
            }
        }
    }

    #[cfg(all(unix, feature = "interop-ssh"))]
    #[tokio::test]
    #[ignore = "requires an explicitly configured local OpenSSH 10.3p1 server binary and account"]
    async fn editor_ssh_encrypted_draft_interoperates_with_local_openssh() {
        use base64::Engine;
        use russh::keys::{PrivateKey, PublicKeyBase64};
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let binary = std::env::var("SPIKE_EDITOR_SSHD").expect("set SPIKE_EDITOR_SSHD");
        let user = std::env::var("SPIKE_EDITOR_SSH_USER").expect("set SPIKE_EDITOR_SSH_USER");
        let version = std::process::Command::new(&binary)
            .arg("-V")
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&version.stderr).contains("OpenSSH_10.3p1"));
        for algorithm in [
            russh::keys::Algorithm::Ed25519,
            russh::keys::Algorithm::Ecdsa {
                curve: russh::keys::ssh_key::EcdsaCurve::NistP256,
            },
            russh::keys::Algorithm::Ecdsa {
                curve: russh::keys::ssh_key::EcdsaCurve::NistP384,
            },
            russh::keys::Algorithm::Ecdsa {
                curve: russh::keys::ssh_key::EcdsaCurve::NistP521,
            },
            russh::keys::Algorithm::Rsa { hash: None },
        ] {
            let fixture = Fixture::new();
            let host =
                PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
            let client = PrivateKey::random(&mut rand::rng(), algorithm.clone()).unwrap();
            let host_path = fixture.root.join("host-key");
            let authorized = fixture.root.join("authorized_keys");
            std::fs::write(
                &host_path,
                host.to_openssh(russh::keys::ssh_key::LineEnding::LF)
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap();
            std::fs::set_permissions(&host_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::write(&authorized, client.public_key().to_openssh().unwrap()).unwrap();
            let pin = format!(
                "{} {}",
                host.algorithm().as_str(),
                host.public_key().public_key_base64()
            );
            let encrypted = client.encrypt(&mut rand::rng(), "mock-key-pass").unwrap();
            let encoded = base64::engine::general_purpose::STANDARD.encode(
                encrypted
                    .to_openssh(russh::keys::ssh_key::LineEnding::LF)
                    .unwrap()
                    .as_bytes(),
            );
            let reservation = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ssh_port = reservation.local_addr().unwrap().port();
            drop(reservation);
            let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin_address = origin.local_addr().unwrap();
            let saved = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut daemon = tokio::process::Command::new(&binary)
                .args(["-D", "-e", "-f", "/dev/null", "-h"])
                .arg(&host_path)
                .args([
                    "-p",
                    &ssh_port.to_string(),
                    "-o",
                    "ListenAddress=127.0.0.1",
                    "-o",
                    "UsePAM=no",
                    "-o",
                    "PasswordAuthentication=no",
                    "-o",
                    "KbdInteractiveAuthentication=no",
                    "-o",
                    "StrictModes=no",
                    "-o",
                    "AllowTcpForwarding=local",
                    "-o",
                    "PermitTTY=no",
                    "-o",
                    "MaxSessions=0",
                ])
                .arg("-o")
                .arg(format!("AllowUsers={user}"))
                .arg("-o")
                .arg(format!("AuthorizedKeysFile={}", authorized.display()))
                .arg("-o")
                .arg(format!("PermitOpen={origin_address}"))
                .arg("-o")
                .arg(format!(
                    "PidFile={}",
                    fixture.root.join("sshd.pid").display()
                ))
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                loop {
                    assert!(
                        daemon.try_wait().unwrap().is_none(),
                        "reference sshd exited before readiness"
                    );
                    if let Ok(mut stream) =
                        tokio::net::TcpStream::connect(("127.0.0.1", ssh_port)).await
                    {
                        let mut banner = [0; 128];
                        let count = stream.read(&mut banner).await.unwrap();
                        assert!(banner[..count].starts_with(b"SSH-2.0-OpenSSH_10.3"));
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            let key_path = fixture.root.join("Keys.conf");
            let saved_key =
                PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
            let saved_encoded = base64::engine::general_purpose::STANDARD.encode(
                saved_key
                    .to_openssh(russh::keys::ssh_key::LineEnding::LF)
                    .unwrap()
                    .as_bytes(),
            );
            let key_source =
                format!("[Keystore]\nMockKey = type=openssh-private-key,base64={saved_encoded}\n");
            std::fs::write(&key_path, &key_source).unwrap();
            let source = format!(
                "[Proxy]\nDraft = ssh,127.0.0.1,{},username={user},private-key=MockKey,server-fingerprint={pin}\n[Keystore]\n#!include Keys.conf\n[Rule]\nFINAL,DIRECT\n",
                saved.local_addr().unwrap().port()
            );
            std::fs::write(&fixture.edited, &source).unwrap();
            let plane = fixture.plane().await;
            let active = plane.state.load_full();
            let groups = active.engine.group_runtime_state().await;
            let inputs = EditorControl::new(&plane)
                .read_editor_test_inputs(&fixture.edited, None, 7)
                .await
                .unwrap();
            let dependencies = EditorDraftDependencies {
                named_tunnel: None,
                keystore: Some(crate::section::preview::EditorKeystoreDraft {
                    steps: Vec::new(),
                    expected_binding: inputs.source_binding().into(),
                    sources: vec![crate::section::preview::EditorKeystoreDraftSource {
                        path: key_path.clone(),
                        original: key_source.clone(),
                        mutations: vec![crate::profile::KeystoreProfileMutation::Update {
                            line: 2,
                            expected_raw_line: key_source
                                .split_inclusive('\n')
                                .nth(1)
                                .unwrap()
                                .into(),
                            definition: crate::profile::parse_keystore_definition(&format!(
                                "type=openssh-private-key,base64={encoded},password=mock-key-pass"
                            ))
                            .unwrap(),
                        }],
                    }],
                }),
            };
            let storage = draft_storage(&fixture);
            let root = storage
                .lease()
                .unwrap()
                .directories()
                .state_dir
                .parent()
                .unwrap()
                .to_path_buf();
            let mut session = EditorDraftTestSession::unprepared(storage);
            let definition = crate::profile::parse_proxy_definition(&format!("ssh,127.0.0.1,{ssh_port},username={user},private-key=MockKey,server-fingerprint={pin},test-url=http://{origin_address}/check")).unwrap();
            let mut origin_worker = tokio::task::JoinSet::new();
            origin_worker.spawn(async move {
            let (mut stream, _) = origin.accept().await.unwrap();
            for _ in 0..2 {
                assert!(
                    session_request_text(&mut stream)
                        .await
                        .starts_with("HEAD /check ")
                );
                stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n").await.unwrap();
            }
            assert_eq!(
                stream.read(&mut [0]).await.unwrap(),
                0,
                "draft channel did not retire"
            );
        });
            let cancellation = tokio_util::sync::CancellationToken::new();
            let result = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::select! {
                result = async {
                    session.test_protocol_from_source_until(
                        &EditorControl::new(&plane), EditorDraftTestSource { path: &fixture.edited, expected_binding: Some(inputs.source_binding()), expected_revision: 7 },
                        &definition, dependencies, tokio::time::Instant::now() + std::time::Duration::from_secs(5), &cancellation,
                    ).await
                } => result,
                connection = saved.accept() => panic!("saved SSH endpoint was used: {connection:?}"),
            }
        }).await.unwrap();
            let result = result.unwrap();
            assert!(
                result.ok && result.latency_ms.is_some(),
                "{algorithm:?}: {result:?}"
            );
            tokio::time::timeout(std::time::Duration::from_secs(3), origin_worker.join_next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let summary = serde_json::to_string(&result).unwrap();
            assert!(!summary.contains(&encoded) && !summary.contains("mock-key-pass"));
            assert!(!root.exists());
            assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), source);
            assert_eq!(std::fs::read_to_string(&key_path).unwrap(), key_source);
            assert!(Arc::ptr_eq(&plane.state.load_full(), &active));
            assert_eq!(active.engine.group_runtime_state().await, groups);
            daemon.kill().await.unwrap();
            daemon.wait().await.unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_protocol_probe_uses_native_wireguard_without_an_http_fallback() {
        let fixture = Fixture::new();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let http = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = format!(
            "[General]\nproxy-test-url=http://{}/check\n[WireGuard mock-tunnel]\nprivate-key=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nself-ip=192.0.2.2\npeer=(public-key=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, allowed-ips=192.0.2.0/24, endpoint={})\n[Rule]\nFINAL,DIRECT\n",
            http.local_addr().unwrap(),
            peer.local_addr().unwrap()
        );
        std::fs::write(&fixture.edited, &source).unwrap();
        let plane = fixture.plane().await;
        let (mut session, root) =
            prepared_protocol_session(&fixture, &plane, "wireguard,section-name=mock-tunnel").await;
        let cancellation = tokio_util::sync::CancellationToken::new();
        let observing = async {
            let mut packet = [0; 2048];
            tokio::select! {
                datagram = peer.recv_from(&mut packet) => {
                    let (length, _) = datagram.unwrap();
                    assert!(length >= 148);
                    assert_eq!(&packet[..4], &[1, 0, 0, 0]);
                    cancellation.cancel();
                },
                accepted = http.accept() => panic!("native WireGuard unexpectedly used HTTP: {accepted:?}"),
            }
        };
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(8), async {
            let editor_control = EditorControl::new(&plane);
            tokio::join!(
                session.run_protocol(
                    &editor_control,
                    std::time::Duration::from_secs(5),
                    &cancellation
                ),
                observing
            )
        })
        .await
        .unwrap();
        assert!(result.unwrap_err().to_string().contains("cancelled"));
        assert!(!root.exists());
        assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), source);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_draft_uses_live_or_source_saved_decisions_without_display_samples_or_writes() {
        use tokio::io::AsyncWriteExt;
        for active in [false, true] {
            let fixture = Fixture::new();
            let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/check", endpoint.local_addr().unwrap());
            let source = format!(
                "[Proxy]\nA = direct\nB = reject\n[Proxy Group]\nManual = select,A,B\nAuto = url-test,A,B,url={url},interval=600\n[Rule]\nFINAL,DIRECT\n"
            );
            std::fs::write(&fixture.active, &source).unwrap();
            std::fs::write(&fixture.edited, &source).unwrap();
            let path = if active {
                &fixture.active
            } else {
                &fixture.edited
            };
            let stop = tokio_util::sync::CancellationToken::new();
            let server_stop = stop.clone();
            let mut servers = tokio::task::JoinSet::new();
            servers.spawn(async move {
                let mut connections = tokio::task::JoinSet::new();
                loop {
                    let stream = tokio::select! {
                        _ = server_stop.cancelled() => break,
                        accepted = endpoint.accept() => accepted.unwrap().0,
                    };
                    connections.spawn(async move {
                        let mut stream = stream;
                        session_request(&mut stream).await;
                        stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                    });
                }
                while let Some(result) = connections.join_next().await { result.unwrap(); }
            });
            let plane = fixture.plane().await;
            let runtime = plane.state.load_full();
            runtime
                .engine
                .select_member("Manual", if active { "B" } else { "A" })
                .await
                .unwrap();
            runtime
                .engine
                .test_group("Auto", None, Some(Arc::clone(&runtime.dns)))
                .await
                .unwrap();
            let auto = runtime.engine.table().find_group("Auto").unwrap();
            assert!(!runtime.engine.group_probe_snapshots(auto).await.is_empty());
            let selection =
                crate::runtime::state::SelectionStore::open(path, &fixture.directories.state_dir)
                    .await;
            selection
                .replace(std::collections::BTreeMap::from([(
                    "Manual".into(),
                    if active { "A".into() } else { "B".into() },
                )]))
                .await
                .unwrap();
            let health = crate::runtime::state::GroupRuntimeStore::open(
                path,
                &fixture.directories.state_dir,
            )
            .await;
            let mut saved = runtime.engine.group_runtime_state().await;
            if !active {
                let member = saved
                    .groups
                    .iter_mut()
                    .find(|group| group.name == "Auto")
                    .unwrap()
                    .members
                    .iter_mut()
                    .find(|member| member.name == "A")
                    .unwrap();
                member.rtt_ms = Some(137);
                member.last_probe_latency_ms = Some(137);
            }
            health.replace(saved).await.unwrap();
            let saved_before = crate::runtime::state::GroupRuntimeStore::open(
                path,
                &fixture.directories.state_dir,
            )
            .await
            .snapshot()
            .await;
            let selection_path =
                std::fs::read_dir(fixture.directories.state_dir.join("selections"))
                    .unwrap()
                    .next()
                    .unwrap()
                    .unwrap()
                    .path();
            let health_path =
                std::fs::read_dir(fixture.directories.state_dir.join("group-runtime"))
                    .unwrap()
                    .next()
                    .unwrap()
                    .unwrap()
                    .path();
            let selection_bytes = std::fs::read(&selection_path).unwrap();
            let health_bytes = std::fs::read(&health_path).unwrap();
            let active_before = runtime.engine.group_runtime_state().await;
            let mut storage = draft_storage(&fixture);
            let inputs = EditorControl::new(&plane)
                .read_editor_test_inputs(path, None, 7)
                .await
                .unwrap();
            let draft = EditorControl::new(&plane)
                .build_editor_draft_configuration(
                    inputs,
                    &crate::profile::parse_proxy_definition(
                        "http,mock.example.test,8080,underlying-proxy=Manual",
                    )
                    .unwrap(),
                    storage.lease().unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                draft
                    .snapshot
                    .engine
                    .current_selection("Manual")
                    .await
                    .as_deref(),
                Some("B")
            );
            let copied = draft.snapshot.engine.group_runtime_state().await;
            let expected = if active {
                &active_before
            } else {
                &saved_before
            };
            let rtt = |state: &crate::runtime::state::PersistedGroupRuntimeState| {
                state
                    .groups
                    .iter()
                    .find(|group| group.name == "Auto")
                    .unwrap()
                    .members
                    .iter()
                    .find(|member| member.name == "A")
                    .unwrap()
                    .rtt_ms
            };
            assert_eq!(rtt(&copied), rtt(expected));
            assert!(
                draft
                    .snapshot
                    .engine
                    .group_probe_snapshots(
                        draft.snapshot.engine.table().find_group("Auto").unwrap()
                    )
                    .await
                    .is_empty()
            );
            draft
                .snapshot
                .engine
                .select_member("Manual", "A")
                .await
                .unwrap();
            assert_eq!(
                runtime.engine.current_selection("Manual").await.as_deref(),
                Some(if active { "B" } else { "A" })
            );
            assert_eq!(
                rtt(&runtime.engine.group_runtime_state().await),
                rtt(&active_before)
            );
            assert_eq!(
                crate::runtime::state::SelectionStore::open(path, &fixture.directories.state_dir)
                    .await
                    .snapshot()
                    .await,
                selection.snapshot().await
            );
            assert_eq!(
                crate::runtime::state::GroupRuntimeStore::open(
                    path,
                    &fixture.directories.state_dir
                )
                .await
                .snapshot()
                .await,
                saved_before
            );
            assert_eq!(std::fs::read_to_string(path).unwrap(), source);
            assert_eq!(std::fs::read(&selection_path).unwrap(), selection_bytes);
            assert_eq!(std::fs::read(&health_path).unwrap(), health_bytes);
            draft
                .snapshot
                .dns
                .retire_proxy_editor_context(std::time::Duration::from_secs(2))
                .await
                .unwrap();
            drop(draft);
            storage.cleanup().unwrap();
            stop.cancel();
            servers.join_next().await.unwrap().unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_draft_rejects_corrupt_saved_decisions_without_rewriting_them() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let selection = crate::runtime::state::SelectionStore::open(
            &fixture.edited,
            &fixture.directories.state_dir,
        )
        .await;
        selection
            .replace(std::collections::BTreeMap::from([(
                "Missing".into(),
                "DIRECT".into(),
            )]))
            .await
            .unwrap();
        let path = std::fs::read_dir(fixture.directories.state_dir.join("selections"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        std::fs::write(&path, "{mock-secret}").unwrap();
        let mut storage = draft_storage(&fixture);
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        let error = EditorControl::new(&plane)
            .build_editor_draft_configuration(
                inputs,
                &crate::profile::parse_proxy_definition("direct").unwrap(),
                storage.lease().unwrap(),
            )
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("saved decisions are unavailable"));
        assert!(!error.contains("mock-secret"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{mock-secret}");
        storage.cleanup().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_preparation_builds_an_unsaved_target_and_runs_the_owned_session() {
        use tokio::io::AsyncWriteExt;
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let storage = draft_storage(&fixture);
        let lease = storage.lease().unwrap();
        let root = lease
            .directories()
            .state_dir
            .parent()
            .unwrap()
            .to_path_buf();
        drop(lease);
        let before = std::fs::read(&fixture.edited).unwrap();
        let mut session = EditorDraftTestSession::unprepared(storage);
        let definition = crate::profile::parse_proxy_definition("direct").unwrap();
        let cancellation = tokio_util::sync::CancellationToken::new();
        for invalid in [
            std::time::Duration::ZERO,
            std::time::Duration::from_secs(61),
        ] {
            assert!(
                session
                    .prepare_from_source(
                        &EditorControl::new(&plane),
                        EditorDraftTestSource {
                            path: &fixture.edited,
                            expected_binding: None,
                            expected_revision: 7
                        },
                        &definition,
                        invalid,
                        &cancellation,
                    )
                    .await
                    .is_err()
            );
        }
        session
            .prepare_from_source(
                &EditorControl::new(&plane),
                EditorDraftTestSource {
                    path: &fixture.edited,
                    expected_binding: None,
                    expected_revision: 7,
                },
                &definition,
                std::time::Duration::from_secs(3),
                &cancellation,
            )
            .await
            .unwrap();
        let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/check", endpoint.local_addr().unwrap());
        let mut workers = tokio::task::JoinSet::new();
        workers.spawn(async move {
            let (mut stream, _) = endpoint.accept().await.unwrap();
            session_request(&mut stream).await;
            stream
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
        });
        assert_eq!(
            session
                .run_http(
                    &EditorControl::new(&plane),
                    &url,
                    std::time::Duration::from_secs(3),
                    &cancellation
                )
                .await
                .unwrap()
                .status,
            204
        );
        assert!(!root.exists());
        assert_eq!(std::fs::read(&fixture.edited).unwrap(), before);
        workers.join_next().await.unwrap().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn editor_preparation_bounds_cancelled_or_dropped_source_loading_and_retains_cleanup() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            for mode in 0..5 {
                let fixture = Fixture::new();
                let plane = fixture.plane().await;
                let storage = draft_storage(&fixture);
                let lease = storage.lease().unwrap();
                let root = lease
                    .directories()
                    .state_dir
                    .parent()
                    .unwrap()
                    .to_path_buf();
                let held = if mode == 4 {
                    Some(lease)
                } else {
                    drop(lease);
                    None
                };
                let mut session = EditorDraftTestSession::unprepared(storage);
                let definition = crate::profile::parse_proxy_definition("direct").unwrap();
                let cancellation = tokio_util::sync::CancellationToken::new();
                let (started, ready) = tokio::sync::oneshot::channel();
                let (release, resume) = std::sync::mpsc::channel();
                // Hold the only blocking worker so initial CacheRead cannot
                // finish. Cancellation must not wait for that source reader.
                let blocker = tokio::task::spawn_blocking(move || {
                    let _ = started.send(());
                    let _ = resume.recv();
                });
                ready.await.unwrap();
                let editor_control = EditorControl::new(&plane);
                let mut preparing = Box::pin(session.prepare_from_source(
                    &editor_control,
                    EditorDraftTestSource {
                        path: &fixture.edited,
                        expected_binding: None,
                        expected_revision: 7,
                    },
                    &definition,
                    std::time::Duration::from_millis(30),
                    &cancellation,
                ));
                assert!(futures_util::poll!(preparing.as_mut()).is_pending());
                match mode {
                    0 | 4 => cancellation.cancel(),
                    2 => plane.stop_token.cancel(),
                    _ => {}
                }
                if mode == 3 {
                    drop(preparing);
                    assert!(root.is_dir());
                } else {
                    let error =
                        tokio::time::timeout(std::time::Duration::from_secs(1), preparing.as_mut())
                            .await
                            .unwrap()
                            .unwrap_err()
                            .to_string();
                    drop(preparing);
                    assert!(error.contains(match mode {
                        0 => "cancelled",
                        1 => "timed out",
                        2 => "stopping",
                        _ => "still leased",
                    }));
                    assert_eq!(root.exists(), mode == 4);
                }
                drop(held);
                session
                    .retire(std::time::Duration::from_secs(1))
                    .await
                    .unwrap();
                assert!(!root.exists());
                release.send(()).unwrap();
                blocker.await.unwrap();
            }
        });
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_preparation_failure_cleans_private_storage_without_changing_sources() {
        for stale in [false, true] {
            let fixture = Fixture::new();
            let plane = fixture.plane().await;
            let storage = draft_storage(&fixture);
            let lease = storage.lease().unwrap();
            let root = lease
                .directories()
                .state_dir
                .parent()
                .unwrap()
                .to_path_buf();
            drop(lease);
            let before = std::fs::read(&fixture.edited).unwrap();
            let mut session = EditorDraftTestSession::unprepared(storage);
            let definition = crate::profile::parse_proxy_definition(
                "http,mock.example.test,8080,username=mock-user,password=mock-secret,underlying-proxy=Missing"
            ).unwrap();
            let error = session
                .prepare_from_source(
                    &EditorControl::new(&plane),
                    EditorDraftTestSource {
                        path: &fixture.edited,
                        expected_binding: None,
                        expected_revision: if stale { 6 } else { 7 },
                    },
                    &definition,
                    std::time::Duration::from_secs(3),
                    &tokio_util::sync::CancellationToken::new(),
                )
                .await
                .unwrap_err()
                .to_string();
            assert!(!error.contains("mock-secret"));
            assert!(!error.contains("mock.example.test"));
            assert!(!root.exists());
            assert_eq!(std::fs::read(&fixture.edited).unwrap(), before);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_session_returns_http_result_only_after_graph_and_storage_cleanup() {
        use tokio::io::AsyncWriteExt;
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let (mut session, root, graph) = owned_session(&fixture, &plane).await;
        let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/check", endpoint.local_addr().unwrap());
        let mut workers = tokio::task::JoinSet::new();
        workers.spawn(async move {
            let (mut stream, _) = endpoint.accept().await.unwrap();
            session_request(&mut stream).await;
            stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nSet-Cookie: mock-secret\r\nConnection: close\r\n\r\n").await.unwrap();
        });
        let cancellation = tokio_util::sync::CancellationToken::new();
        for invalid in [
            std::time::Duration::ZERO,
            std::time::Duration::from_secs(61),
        ] {
            assert!(
                session
                    .run_http(&EditorControl::new(&plane), &url, invalid, &cancellation)
                    .await
                    .is_err()
            );
            assert!(root.is_dir());
        }
        let result = session
            .run_http(
                &EditorControl::new(&plane),
                &url,
                std::time::Duration::from_secs(3),
                &cancellation,
            )
            .await
            .unwrap();
        assert_eq!(result.status, 204);
        assert!(result.latency_ms > 0);
        assert!(!format!("{result:?}").contains("mock-secret"));
        assert!(!root.exists());
        assert!(graph.upgrade().is_none());
        assert!(
            session
                .run_http(
                    &EditorControl::new(&plane),
                    &url,
                    std::time::Duration::from_secs(3),
                    &cancellation
                )
                .await
                .is_err()
        );
        session
            .retire(std::time::Duration::from_secs(1))
            .await
            .unwrap();
        workers.join_next().await.unwrap().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_session_cancellation_and_deadline_close_the_root_connection_before_cleanup() {
        use tokio::io::AsyncReadExt;
        for mode in 0..3 {
            let fixture = Fixture::new();
            let plane = fixture.plane().await;
            let (mut session, root, graph) = owned_session(&fixture, &plane).await;
            let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!(
                "http://{}/check?token=mock-secret",
                endpoint.local_addr().unwrap()
            );
            let (started, receiving) = tokio::sync::oneshot::channel();
            let mut workers = tokio::task::JoinSet::new();
            workers.spawn(async move {
                let (mut stream, _) = endpoint.accept().await.unwrap();
                session_request(&mut stream).await;
                started.send(()).unwrap();
                let mut byte = [0];
                assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
            });
            let cancellation = tokio_util::sync::CancellationToken::new();
            let cancelling = async {
                receiving.await.unwrap();
                match mode {
                    0 => cancellation.cancel(),
                    2 => plane.stop_token.cancel(),
                    _ => {}
                }
            };
            let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(4), async {
                let editor_control = EditorControl::new(&plane);
                tokio::join!(
                    session.run_http(
                        &editor_control,
                        &url,
                        std::time::Duration::from_secs(1),
                        &cancellation
                    ),
                    cancelling
                )
            })
            .await
            .unwrap();
            let error = result.unwrap_err().to_string();
            assert!(error.contains(match mode {
                0 => "cancelled",
                2 => "stopping",
                _ => "timed out",
            }));
            assert!(!error.contains("mock-secret"));
            assert!(!error.contains(&url));
            assert!(!root.exists());
            assert!(graph.upgrade().is_none());
            tokio::time::timeout(std::time::Duration::from_secs(2), workers.join_next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_session_dropped_root_future_can_be_explicitly_retired() {
        use tokio::io::AsyncReadExt;
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let (mut session, root, graph) = owned_session(&fixture, &plane).await;
        let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/check", endpoint.local_addr().unwrap());
        let (started, receiving) = tokio::sync::oneshot::channel();
        let mut workers = tokio::task::JoinSet::new();
        workers.spawn(async move {
            let (mut stream, _) = endpoint.accept().await.unwrap();
            session_request(&mut stream).await;
            started.send(()).unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        });
        let cancellation = tokio_util::sync::CancellationToken::new();
        {
            let editor_control = EditorControl::new(&plane);
            let operation = session.run_http(
                &editor_control,
                &url,
                std::time::Duration::from_secs(3),
                &cancellation,
            );
            tokio::pin!(operation);
            tokio::select! {
                _ = receiving => {},
                result = &mut operation => panic!("root finished before cancellation: {result:?}"),
                _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => panic!("root did not start"),
            }
        }
        assert!(root.is_dir());
        assert!(graph.upgrade().is_some());
        assert!(
            session
                .run_http(
                    &EditorControl::new(&plane),
                    &url,
                    std::time::Duration::from_secs(3),
                    &cancellation
                )
                .await
                .is_err()
        );
        session
            .retire(std::time::Duration::from_secs(2))
            .await
            .unwrap();
        assert!(!root.exists());
        assert!(graph.upgrade().is_none());
        tokio::time::timeout(std::time::Duration::from_secs(2), workers.join_next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_session_rejects_results_after_sources_change_during_the_exchange() {
        use tokio::io::AsyncWriteExt;
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let (mut session, root, graph) = owned_session(&fixture, &plane).await;
        let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/check", endpoint.local_addr().unwrap());
        let (started, receiving) = tokio::sync::oneshot::channel();
        let (release, response) = tokio::sync::oneshot::channel();
        let mut workers = tokio::task::JoinSet::new();
        workers.spawn(async move {
            let (mut stream, _) = endpoint.accept().await.unwrap();
            session_request(&mut stream).await;
            started.send(()).unwrap();
            response.await.unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
        });
        let changing = async {
            receiving.await.unwrap();
            std::fs::write(&fixture.edited, "[Rule]\nFINAL,DIRECT\n").unwrap();
            release.send(()).unwrap();
        };
        let cancellation = tokio_util::sync::CancellationToken::new();
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(4), async {
            let editor_control = EditorControl::new(&plane);
            tokio::join!(
                session.run_http(
                    &editor_control,
                    &url,
                    std::time::Duration::from_secs(3),
                    &cancellation
                ),
                changing
            )
        })
        .await
        .unwrap();
        assert!(result.is_err());
        assert!(graph.upgrade().is_none());
        assert!(!root.exists());
        workers.join_next().await.unwrap().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_session_withholds_results_while_an_output_reference_still_leases_storage() {
        use tokio::io::AsyncWriteExt;
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let storage = draft_storage(&fixture);
        let lease = storage.lease().unwrap();
        let root = lease
            .directories()
            .cache_dir
            .parent()
            .unwrap()
            .to_path_buf();
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        let draft = EditorControl::new(&plane)
            .build_editor_draft_configuration(
                inputs,
                &crate::profile::parse_proxy_definition("direct").unwrap(),
                lease,
            )
            .await
            .unwrap();
        let held = Arc::clone(&draft.snapshot);
        let graph = Arc::downgrade(&held);
        let mut session = draft.into_test_session(storage).unwrap();
        let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/check", endpoint.local_addr().unwrap());
        let mut workers = tokio::task::JoinSet::new();
        workers.spawn(async move {
            let (mut stream, _) = endpoint.accept().await.unwrap();
            session_request(&mut stream).await;
            stream
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
        });
        let error = session
            .run_http(
                &EditorControl::new(&plane),
                &url,
                std::time::Duration::from_secs(3),
                &tokio_util::sync::CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("still leased"));
        assert!(root.is_dir());
        assert!(graph.upgrade().is_some());
        drop(held);
        session
            .retire(std::time::Duration::from_secs(2))
            .await
            .unwrap();
        assert!(!root.exists());
        assert!(graph.upgrade().is_none());
        workers.join_next().await.unwrap().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_session_retirement_timeout_retains_the_graph_and_allows_acknowledged_retry() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let storage = draft_storage(&fixture);
        let lease = storage.lease().unwrap();
        let root = lease
            .directories()
            .cache_dir
            .parent()
            .unwrap()
            .to_path_buf();
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        let draft = EditorControl::new(&plane)
            .build_editor_draft_configuration(
                inputs,
                &crate::profile::parse_proxy_definition("direct").unwrap(),
                lease,
            )
            .await
            .unwrap();
        let graph = Arc::downgrade(&draft.snapshot);
        let (started, receiving) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let worker = draft
            .snapshot
            .dns
            .scope_proxy_editor_connectors(async {
                crate::runtime::dns::spawn_connector_blocking(move || {
                    started.send(()).unwrap();
                    blocked.recv().unwrap();
                })
            })
            .await
            .unwrap()
            .unwrap();
        receiving.await.unwrap();
        let mut session = draft.into_test_session(storage).unwrap();
        assert!(
            session
                .retire(std::time::Duration::from_millis(1))
                .await
                .is_err()
        );
        assert!(graph.upgrade().is_some());
        assert!(root.is_dir());
        release.send(()).unwrap();
        worker.await.unwrap();
        session
            .retire(std::time::Duration::from_secs(2))
            .await
            .unwrap();
        assert!(graph.upgrade().is_none());
        assert!(!root.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_session_abandonment_closes_workers_but_preserves_storage() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let storage = draft_storage(&fixture);
        let lease = storage.lease().unwrap();
        let root = lease
            .directories()
            .cache_dir
            .parent()
            .unwrap()
            .to_path_buf();
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        let draft = EditorControl::new(&plane)
            .build_editor_draft_configuration(
                inputs,
                &crate::profile::parse_proxy_definition("direct").unwrap(),
                lease,
            )
            .await
            .unwrap();
        let dns = Arc::clone(&draft.snapshot.dns);
        let mut workers = tokio::task::JoinSet::new();
        dns.scope_proxy_editor_connectors(async {
            crate::runtime::dns::spawn_connector_task_in(
                &mut workers,
                std::future::pending::<()>(),
            );
        })
        .await
        .unwrap();
        let session = draft.into_test_session(storage).unwrap();
        drop(session);
        assert!(
            workers
                .join_next()
                .await
                .unwrap()
                .unwrap_err()
                .is_cancelled()
        );
        assert!(dns.scope_proxy_editor_connectors(async {}).await.is_err());
        assert!(root.is_dir());
        drop(dns);
        assert!(root.is_dir());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_copy_graph_configuration_keeps_virtual_modules_and_keystore_bound() {
        use crate::named_tunnel::editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
        use crate::named_tunnel::sources::{BoundNamedTunnelProxyDraft, EditorNamedTunnelDraft};
        use crate::section::preview::{EditorKeystoreDraft, EditorKeystoreDraftSource};
        for with_keys in [false, true] {
            let fixture = Fixture::new();
            let plane = fixture.plane().await;
            let key = "01".repeat(32);
            let original = "[Proxy]\nOriginal = wireguard,section-name=Original\n[WireGuard Original]\n#!include Tunnel.conf #!MACOS-ONLY\n[Module]\nOverrides = Overrides.sgmodule\n[Keystore]\n#!include Keys.conf\n[Rule]\nFINAL,DIRECT\n";
            let tunnel = fixture.root.join("Tunnel.conf");
            let module = fixture.root.join("Overrides.sgmodule");
            let module_leaf = fixture.root.join("ModuleLeaf.conf");
            let keys = fixture.root.join("Keys.conf");
            let tunnel_source = format!(
                "[WireGuard Original]\nprivate-key = {key}\nself-ip = 192.0.2.2\nmtu = 1280\npeer = (public-key={key},endpoint=wg.example.test:51820,allowed-ips=192.0.2.0/24)\n"
            );
            let module_source = "[WireGuard Original]\n#!include ModuleLeaf.conf #!IOS-ONLY\n";
            let module_leaf_source = "[WireGuard Original]\nmtu = 1340\n";
            let key_source = "[Keystore]\nCA = type=p12,base64=bW9jaw==,password=mock-pass\n";
            for (path, text) in [
                (&fixture.edited, original),
                (&tunnel, &tunnel_source),
                (&module, module_source),
                (&module_leaf, module_leaf_source),
                (&keys, key_source),
            ] {
                std::fs::write(path, text).unwrap();
            }
            let entry = crate::profile::proxy_profile_entries(original)
                .unwrap()
                .remove(0);
            let installed = fixture.directories.state_dir.join("modules");
            let prepared = crate::unlink::transaction::prepare_copied_named_tunnel_proxy_graph(
                &fixture.edited,
                &fixture.edited,
                &fixture.directories.cache_dir,
                Some(&installed),
                entry.definition.clone().unwrap(),
            )
            .await
            .unwrap();
            let graph = Arc::new(prepared.graph);
            let copied_leaf = graph
                .graph()
                .new_documents
                .iter()
                .find(|document| document.origin == tunnel.canonicalize().unwrap())
                .unwrap()
                .path
                .clone();
            let copied_module = graph
                .graph()
                .new_documents
                .iter()
                .find(|document| document.origin == module_leaf.canonicalize().unwrap())
                .unwrap()
                .path
                .clone();
            let draft = BoundNamedTunnelProxyDraft {
                profile_path: fixture.edited.clone(),
                proxy_path: fixture.edited.clone(),
                installed_dir: Some(installed),
                expected_binding: prepared.sources.sources.binding.clone(),
                mutation: ProxyDraftMutation::Duplicate {
                    line: entry.line,
                    expected_raw_line: entry.raw_line,
                    name: "Copy".into(),
                    definition: prepared.definition.clone(),
                },
                tunnel_sources: vec![
                    NamedTunnelSourceDraft {
                        path: copied_leaf.clone(),
                        section: "WireGuard".into(),
                        name: prepared.sources.sources.name.clone(),
                        changes: vec![crate::profile::ProfileValueChange {
                            key: "self-ip".into(),
                            expected_value: "192.0.2.2".into(),
                            value: Some("192.0.2.3".into()),
                        }],
                        declarations: Vec::new(),
                        blocks: Vec::new(),
                    },
                    NamedTunnelSourceDraft {
                        path: copied_module,
                        section: "WireGuard".into(),
                        name: prepared.sources.sources.name.clone(),
                        changes: vec![crate::profile::ProfileValueChange {
                            key: "mtu".into(),
                            expected_value: "1340".into(),
                            value: Some("1360".into()),
                        }],
                        declarations: Vec::new(),
                        blocks: Vec::new(),
                    },
                ],
                acknowledge_shared_references: false,
            };
            let key_entry = crate::profile::keystore_profile_entries(key_source)
                .unwrap()
                .remove(0);
            let keystore = with_keys.then(|| EditorKeystoreDraft {
                expected_binding: prepared.sources.namespace_binding.clone(),
                sources: vec![EditorKeystoreDraftSource {
                    path: keys.clone(),
                    original: key_source.into(),
                    mutations: vec![crate::profile::KeystoreProfileMutation::Update {
                        line: key_entry.line,
                        expected_raw_line: key_entry.raw_line,
                        definition: crate::profile::KeystoreDefinition {
                            parameters: vec![
                                ("type".into(), "p12".into()),
                                ("base64".into(), "bW9jaw==".into()),
                                ("password".into(), "mock-next".into()),
                            ],
                        },
                    }],
                }],
                steps: Vec::new(),
            });
            let inputs = EditorControl::new(&plane)
                .read_editor_test_inputs(
                    &fixture.edited,
                    Some(&prepared.sources.namespace_binding),
                    7,
                )
                .await
                .unwrap();
            let storage = draft_storage(&fixture);
            crate::named_tunnel::sources::named_tunnel_draft_namespace(
                &inputs.sources,
                &prepared.definition,
                EditorNamedTunnelDraft {
                    draft: serde_json::from_slice(&serde_json::to_vec(&draft).unwrap()).unwrap(),
                    original_name: None,
                    copy_graph: Some(graph.clone()),
                },
                keystore.as_ref(),
            )
            .await
            .unwrap();
            let configuration = EditorControl::new(&plane)
                .build_editor_draft_configuration_with_dependency_drafts(
                    inputs,
                    &prepared.definition,
                    storage.lease().unwrap(),
                    EditorDraftDependencies {
                        named_tunnel: Some(EditorNamedTunnelDraft {
                            draft,
                            original_name: None,
                            copy_graph: Some(graph.clone()),
                        }),
                        keystore,
                    },
                )
                .await
                .unwrap();
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&configuration)
                .await
                .unwrap();
            let value = |name: &str, key: &str| {
                configuration
                    .profile()
                    .sections_named("WireGuard")
                    .find(|section| section.arg.as_deref() == Some(name))
                    .unwrap()
                    .entries
                    .iter()
                    .find_map(|entry| match entry {
                        crate::profile::Entry::KeyValue {
                            key: item, value, ..
                        } if item == key => Some(value.as_str()),
                        _ => None,
                    })
                    .unwrap()
            };
            assert_eq!(value("Original", "self-ip"), "192.0.2.2");
            assert_eq!(value("Original", "mtu"), "1340");
            assert_eq!(
                value(&prepared.sources.sources.name, "self-ip"),
                "192.0.2.3"
            );
            assert_eq!(value(&prepared.sources.sources.name, "mtu"), "1360");
            let material = configuration
                .profile()
                .sections_named("Keystore")
                .flat_map(|section| &section.entries)
                .find_map(|entry| match entry {
                    crate::profile::Entry::Named { name, body, .. } if name == "CA" => {
                        Some(crate::profile::resolve_keystore_definition(body).unwrap())
                    }
                    _ => None,
                })
                .unwrap();
            assert_eq!(
                material.password.as_deref(),
                Some(if with_keys { "mock-next" } else { "mock-pass" })
            );
            assert!(matches!(
                &configuration
                    .snapshot
                    .engine
                    .table()
                    .find_leaf(configuration.target_policy())
                    .unwrap()
                    .outbound,
                crate::runtime::outbound::Outbound::WireGuard(_)
            ));
            assert_eq!(plane.state.load().revision, 7);
            assert!(
                graph
                    .graph()
                    .new_documents
                    .iter()
                    .all(|document| !document.path.exists())
            );
            std::fs::write(&copied_leaf, "# foreign\n").unwrap();
            assert!(
                EditorControl::new(&plane)
                    .verify_editor_draft_configuration(&configuration)
                    .await
                    .is_err()
            );
            std::fs::remove_file(&copied_leaf).unwrap();
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&configuration)
                .await
                .unwrap();
            std::fs::write(&keys, format!("{key_source}# foreign\n")).unwrap();
            assert!(
                EditorControl::new(&plane)
                    .verify_editor_draft_configuration(&configuration)
                    .await
                    .is_err()
            );
            std::fs::write(&keys, key_source).unwrap();
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&configuration)
                .await
                .unwrap();
            let mut session = configuration.into_test_session(storage).unwrap();
            session
                .retire(std::time::Duration::from_secs(2))
                .await
                .unwrap();
            for (path, text) in [
                (&fixture.edited, original),
                (&tunnel, &tunnel_source),
                (&module, module_source),
                (&module_leaf, module_leaf_source),
                (&keys, key_source),
            ] {
                assert_eq!(std::fs::read_to_string(path).unwrap(), text);
            }
            assert!(
                graph
                    .graph()
                    .new_documents
                    .iter()
                    .all(|document| !document.path.exists())
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_draft_configuration_compiles_unsaved_parameters_and_owns_storage() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let original = "[Proxy]\nOriginal = http, saved.example.test, 8000\n__spike_editor_draft_0 = direct\n[Proxy Group]\nDependency = select, __spike_editor_draft_0\n[Rule]\nFINAL,Original\n";
        std::fs::write(&fixture.edited, original).unwrap();
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        let definition = crate::profile::parse_proxy_definition(
            "http, draft.example.test, 8080, username=mock-user, password=mock-pass, underlying-proxy=Dependency",
        ).unwrap();
        let mut storage = draft_storage(&fixture);
        let draft = EditorControl::new(&plane)
            .build_editor_draft_configuration(inputs, &definition, storage.lease().unwrap())
            .await
            .unwrap();
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .unwrap();
        assert_eq!(draft.target_policy(), "__spike_editor_draft_1");
        let leaf = draft
            .snapshot
            .engine
            .table()
            .find_leaf(draft.target_policy())
            .unwrap();
        assert_eq!(leaf.underlying.as_deref(), Some("Dependency"));
        match &leaf.outbound {
            crate::runtime::outbound::Outbound::Http {
                server,
                port,
                username,
                password,
                ..
            } => {
                assert_eq!(server, "draft.example.test");
                assert_eq!(*port, 8080);
                assert_eq!(username.as_deref(), Some("mock-user"));
                assert_eq!(password.as_deref(), Some("mock-pass"));
            }
            _ => panic!("draft did not compile an HTTP outbound"),
        }
        assert!(matches!(
            draft
                .snapshot
                .engine
                .table()
                .find_leaf("Original")
                .unwrap()
                .outbound,
            crate::runtime::outbound::Outbound::Http { port: 8000, .. }
        ));
        assert_eq!(
            serde_json::to_value(draft.profile()).unwrap(),
            serde_json::to_value(draft.inputs.profile()).unwrap()
        );
        assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), original);
        assert!(
            !plane
                .current()
                .engine
                .table()
                .has_policy(draft.target_policy())
        );
        assert!(!plane.current().engine.table().has_policy("Dependency"));
        assert!(storage.cleanup().is_err());
        let engine = Arc::downgrade(&draft.snapshot.engine);
        let dns = Arc::downgrade(&draft.snapshot.dns);
        std::fs::write(&fixture.edited, "[Rule]\nFINAL,DIRECT\n").unwrap();
        assert!(
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&draft)
                .await
                .is_err()
        );
        drop(draft);
        assert!(engine.upgrade().is_none());
        assert!(dns.upgrade().is_none());
        storage.cleanup().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_draft_graph_retains_its_own_storage_until_last_dependency_release() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        let definition = crate::profile::parse_proxy_definition("direct").unwrap();
        let mut storage = draft_storage(&fixture);
        let mut foreign = draft_storage(&fixture);
        let draft = EditorControl::new(&plane)
            .build_editor_draft_configuration(inputs, &definition, storage.lease().unwrap())
            .await
            .unwrap();
        let engine = Arc::clone(&draft.snapshot.engine);
        let dns = Arc::clone(&draft.snapshot.dns);
        assert!(
            engine
                .bind_editor_storage(foreign.lease().unwrap())
                .is_err()
        );
        foreign.cleanup().unwrap();
        assert!(
            engine
                .bind_editor_storage(storage.lease().unwrap())
                .is_err()
        );
        assert!(plane.current().engine.editor_storage_lease().is_none());
        assert!(
            plane
                .current()
                .engine
                .bind_editor_storage(storage.lease().unwrap())
                .is_err()
        );
        let root = storage.lease().unwrap().directories().runtime_dir.clone();
        drop(draft);
        assert!(storage.cleanup().is_err());
        engine.editor_storage_lease().unwrap().verify().unwrap();
        drop(engine);
        // The resolver owns its outbound engine even after the root draft and
        // direct engine references have been released.
        assert!(storage.cleanup().is_err());
        assert!(root.is_dir());
        drop(dns);
        storage.cleanup().unwrap();
        assert!(!root.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn source_editor_connectors_probe_unsaved_endpoint_and_retire_private_workers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let source = plane.current();
        source
            .router
            .set_outbound_mode(crate::runtime::router::OutboundMode::Direct, None);
        let edited = "[General]\nipv6 = true\nread-etc-hosts = false\ndns-server = 203.0.113.53\n[Host]\ndraft.example.test = 192.0.2.20\n[Rule]\nFINAL,REJECT\n";
        std::fs::write(&fixture.edited, edited).unwrap();
        let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let definition = crate::profile::parse_proxy_definition(&format!(
            "http, 127.0.0.1, {}, username=mock-user, password=mock-pass",
            endpoint.local_addr().unwrap().port()
        ))
        .unwrap();
        let mut storage = draft_storage(&fixture);
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        let draft = EditorControl::new(&plane)
            .build_editor_draft_configuration(inputs, &definition, storage.lease().unwrap())
            .await
            .unwrap();
        assert_eq!(
            draft.snapshot.router.outbound_mode().0,
            crate::runtime::router::OutboundMode::Rule
        );
        assert_eq!(
            draft.snapshot.dns.config().servers,
            ["203.0.113.53:53".parse::<std::net::SocketAddr>().unwrap()]
        );
        assert!(draft.snapshot.engine.dial_options().ipv6);
        assert!(!draft.snapshot.engine.dial_options().read_etc_hosts);
        assert_eq!(
            draft.snapshot.dns.resolve("draft.example.test").await,
            ["192.0.2.20".parse::<std::net::IpAddr>().unwrap()]
        );
        assert!(source.dns.config().static_hosts.is_empty());
        assert!(source.dns.configure_source_editor_connectors().is_err());
        assert!(
            draft
                .snapshot
                .dns
                .configure_source_editor_connectors()
                .is_err()
        );
        let mut workers = tokio::task::JoinSet::new();
        workers.spawn(async move {
            let (mut stream, _) = endpoint.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let mut bytes = [0; 1024];
                let count = stream.read(&mut bytes).await.unwrap();
                assert!(count > 0 && request.len() + count <= 8192);
                request.extend_from_slice(&bytes[..count]);
            }
            let request = String::from_utf8(request).unwrap();
            assert!(request.starts_with("HEAD http://probe.example.test/check HTTP/1.1\r\n"));
            let expected = base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                "mock-user:mock-pass",
            );
            assert!(request.lines().any(|line| line.split_once(':').is_some_and(
                |(name, value)| name.eq_ignore_ascii_case("Proxy-Authorization")
                    && value.trim() == format!("Basic {expected}")
            )));
            stream
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
        });
        let probe = draft.snapshot.dns.scope_proxy_editor_connectors(
            crate::runtime::group::http_probe_once(
                &draft.snapshot.engine,
                draft.target_policy(),
                "http://probe.example.test/check",
                Arc::clone(&draft.snapshot.dns),
            ),
        );
        let (status, _, _) = tokio::time::timeout(std::time::Duration::from_secs(3), probe)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(status, 204);
        tokio::time::timeout(std::time::Duration::from_secs(3), workers.join_next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        draft
            .snapshot
            .dns
            .scope_proxy_editor_connectors(async {
                crate::runtime::dns::spawn_connector_task_in(
                    &mut workers,
                    std::future::pending::<()>(),
                );
            })
            .await
            .unwrap();
        draft
            .snapshot
            .dns
            .retire_proxy_editor_context(std::time::Duration::from_secs(2))
            .await
            .unwrap();
        assert!(
            workers
                .join_next()
                .await
                .unwrap()
                .unwrap_err()
                .is_cancelled()
        );
        let mut entered = false;
        assert!(
            draft
                .snapshot
                .dns
                .scope_proxy_editor_connectors(async { entered = true })
                .await
                .is_err()
        );
        assert!(!entered);
        assert!(
            source
                .dns
                .retire_proxy_editor_context(std::time::Duration::from_secs(1))
                .await
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), edited);
        assert_eq!(
            source.router.outbound_mode().0,
            crate::runtime::router::OutboundMode::Direct
        );
        assert!(storage.cleanup().is_err());
        drop(draft);
        storage.cleanup().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn source_editor_draft_binds_interface_without_inheriting_active_general_settings() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let source = plane.current();
        let first = crate::runtime::outbound::InterfaceBinding::new("mock0", false, true).unwrap();
        let next = crate::runtime::outbound::InterfaceBinding::new("mock1", false, true).unwrap();
        source.engine.update_capture_interface(Some(first));
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        let mut storage = draft_storage(&fixture);
        let draft = EditorControl::new(&plane)
            .build_editor_draft_configuration(
                inputs,
                &crate::profile::parse_proxy_definition("direct").unwrap(),
                storage.lease().unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(draft.snapshot.engine.dial_options().interface, Some(first));
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .unwrap();
        // Deliberately bypass the event tracker: the physical binding itself
        // must detect an observed runtime mutation with the same revision.
        source.engine.update_capture_interface(Some(next));
        assert!(
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&draft)
                .await
                .is_err()
        );
        assert_eq!(draft.snapshot.engine.dial_options().interface, Some(first));
        source.engine.update_capture_interface(Some(first));
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .unwrap();
        drop(draft);
        storage.cleanup().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_draft_configuration_rejects_invalid_dependencies_and_retired_inputs() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let mut storage = draft_storage(&fixture);
        let invalid = crate::profile::parse_proxy_definition(
            "http, draft.example.test, 8080, password=mock-secret, underlying-proxy=Missing",
        )
        .unwrap();
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        let error = EditorControl::new(&plane)
            .build_editor_draft_configuration(inputs, &invalid, storage.lease().unwrap())
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(!error.contains("mock-secret"));
        assert!(!error.contains("draft.example.test"));
        let valid = crate::profile::parse_proxy_definition("direct").unwrap();
        let old = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        plane.state.store(fixture.snapshot(7).await);
        assert!(
            EditorControl::new(&plane)
                .build_editor_draft_configuration(old, &valid, storage.lease().unwrap())
                .await
                .is_err()
        );
        let current = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        let draft = EditorControl::new(&plane)
            .build_editor_draft_configuration(current, &valid, storage.lease().unwrap())
            .await
            .unwrap();
        plane.stop_token.cancel();
        assert!(
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&draft)
                .await
                .is_err()
        );
        drop(draft);
        storage.cleanup().unwrap();
    }

    #[cfg(all(unix, feature = "scripting"))]
    #[tokio::test]
    async fn editor_draft_configuration_rejects_changed_local_and_cached_script_contents() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/script?token=mock-secret",
            listener.local_addr().unwrap()
        );
        let local = fixture.root.join("Local.js");
        std::fs::write(&local, "true\n").unwrap();
        std::fs::create_dir_all(fixture.directories.cache_dir.join("scripts")).unwrap();
        let remote = crate::runtime::provider::remote_cache::cache_file(
            &fixture.directories.cache_dir,
            "scripts",
            &url,
        );
        std::fs::write(&remote, "$done({});\n").unwrap();
        let original = format!(
            "[Proxy]\nDraft = reject\n[Script]\nLocal = type=generic,script-path=Local.js\nRemote = type=generic,script-path={url}\n[Rule]\nFINAL,Draft\n"
        );
        std::fs::write(&fixture.edited, &original).unwrap();
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        let mut storage = draft_storage(&fixture);
        let definition = crate::profile::parse_proxy_definition("direct").unwrap();
        let draft = EditorControl::new(&plane)
            .build_editor_draft_configuration(inputs, &definition, storage.lease().unwrap())
            .await
            .unwrap();
        let captured = draft.snapshot.scripts.source_content_binding();
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .unwrap();
        std::fs::write(&local, " true \n").unwrap();
        assert!(
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&draft)
                .await
                .is_err()
        );
        std::fs::write(&local, "true\n").unwrap();
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .unwrap();
        std::fs::write(&remote, "$done({changed: true});\n").unwrap();
        assert!(
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&draft)
                .await
                .is_err()
        );
        assert_eq!(draft.snapshot.scripts.source_content_binding(), captured);
        assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), original);
        std::fs::remove_file(&remote).unwrap();
        let error = EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(!error.contains("mock-secret"));
        assert!(!error.contains("http://"));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        drop(draft);
        storage.cleanup().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_draft_configuration_binds_loaded_local_and_cached_policy_lists() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/policies?token=mock-secret",
            listener.local_addr().unwrap()
        );
        let local = fixture.root.join("Local.list");
        let local_text = "LocalNode = http, local.example.test, 8080\n";
        let remote_text = "RemoteNode = http, remote.example.test, 8081\n";
        std::fs::write(&local, local_text).unwrap();
        std::fs::create_dir_all(fixture.directories.cache_dir.join("policy-path")).unwrap();
        let remote = crate::runtime::provider::remote_cache::cache_file(
            &fixture.directories.cache_dir.join("policy-path"),
            "",
            &url,
        );
        std::fs::write(&remote, remote_text).unwrap();
        let original = format!(
            "[Proxy Group]\nLocal = select, policy-path=Local.list\nRemote = select, policy-path={url}\n[Rule]\nFINAL,Local\n"
        );
        std::fs::write(&fixture.edited, &original).unwrap();
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        let mut storage = draft_storage(&fixture);
        let definition = crate::profile::parse_proxy_definition(
            "http, draft.example.test, 8082, underlying-proxy=Remote",
        )
        .unwrap();
        let draft = EditorControl::new(&plane)
            .build_editor_draft_configuration(inputs, &definition, storage.lease().unwrap())
            .await
            .unwrap();
        let captured = draft.snapshot.engine.table().policy_path_content_binding();
        for _ in 0..3 {
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&draft)
                .await
                .unwrap();
        }
        assert!(draft.snapshot.engine.table().has_policy("LocalNode"));
        assert!(draft.snapshot.engine.table().has_policy("RemoteNode"));
        assert!(!plane.current().engine.table().has_policy("RemoteNode"));
        // A raw text change counts even when it leaves parsed endpoints unchanged.
        std::fs::write(&local, format!("{local_text}\n")).unwrap();
        assert!(
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&draft)
                .await
                .is_err()
        );
        std::fs::write(&local, local_text).unwrap();
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .unwrap();
        std::fs::write(&remote, "RemoteNode = http, changed.example.test, 8083\n").unwrap();
        assert!(
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&draft)
                .await
                .is_err()
        );
        assert_eq!(
            draft.snapshot.engine.table().policy_path_content_binding(),
            captured
        );
        assert!(matches!(
            draft
                .snapshot
                .engine
                .table()
                .find_leaf("RemoteNode")
                .unwrap()
                .outbound,
            crate::runtime::outbound::Outbound::Http { port: 8081, .. }
        ));
        std::fs::remove_file(&remote).unwrap();
        let error = EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(!error.contains("mock-secret"));
        assert!(!error.contains("http://"));
        assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), original);
        assert_eq!(std::fs::read_to_string(&local).unwrap(), local_text);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        drop(draft);
        storage.cleanup().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_draft_binds_nested_rule_sources_and_host_only_sets() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/rules?token=mock-secret",
            listener.local_addr().unwrap()
        );
        let root = fixture.root.join("Root.list");
        let child = fixture.root.join("Child.list");
        let host = fixture.root.join("Host.list");
        std::fs::write(&root, "RULE-SET,Child.list\n").unwrap();
        let child_text = "DOMAIN,nested.example.test\n";
        std::fs::write(&child, child_text).unwrap();
        let host_text = "host.example.test\n";
        std::fs::write(&host, host_text).unwrap();
        std::fs::create_dir_all(fixture.directories.cache_dir.join("ruleset")).unwrap();
        let remote = crate::runtime::provider::remote_cache::cache_file(
            &fixture.directories.cache_dir,
            "ruleset",
            &url,
        );
        let remote_text = "DOMAIN,remote.example.test\n";
        std::fs::write(&remote, remote_text).unwrap();
        let original = format!(
            "[Host]\nDOMAIN-SET:Host.list = 192.0.2.5\n[Rule]\nRULE-SET,Root.list,REJECT\nRULE-SET,{url},REJECT\nFINAL,DIRECT\n"
        );
        std::fs::write(&fixture.edited, &original).unwrap();
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        let mut storage = draft_storage(&fixture);
        let definition = crate::profile::parse_proxy_definition("direct").unwrap();
        let draft = EditorControl::new(&plane)
            .build_editor_draft_configuration(inputs, &definition, storage.lease().unwrap())
            .await
            .unwrap();
        let captured = draft.snapshot.ruleset_content_binding;
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .unwrap();
        for (path, original_text) in [
            (&child, child_text),
            (&host, host_text),
            (&remote, remote_text),
        ] {
            std::fs::write(path, format!("{original_text}\n")).unwrap();
            assert!(
                EditorControl::new(&plane)
                    .verify_editor_draft_configuration(&draft)
                    .await
                    .is_err()
            );
            assert_eq!(draft.snapshot.ruleset_content_binding, captured);
            std::fs::write(path, original_text).unwrap();
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&draft)
                .await
                .unwrap();
        }
        std::fs::remove_file(&remote).unwrap();
        let error = EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(!error.contains("mock-secret"));
        assert!(!error.contains("http://"));
        assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), original);
        assert_eq!(std::fs::read_to_string(&child).unwrap(), child_text);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        drop(draft);
        storage.cleanup().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_draft_geodata_tracks_process_overrides_without_mutating_active_readers() {
        const CHILD: &str = "SPIKE_TEST_EDITOR_GEODATA_CHILD";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            let fixture = Fixture::new();
            let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/fixtures");
            let country = fixture.root.join("Country.mmdb");
            let asn = fixture.root.join("ASN.mmdb");
            std::fs::copy(fixtures.join("GeoLite2-Country-Test.mmdb"), &country).unwrap();
            std::fs::copy(fixtures.join("GeoLite2-ASN-Test.mmdb"), &asn).unwrap();
            // Environment overrides belong only to this owned child, never to
            // the parallel test runner or the user's process environment.
            tokio::task::spawn_blocking(move || {
                struct Child(std::process::Child);
                impl Drop for Child {
                    fn drop(&mut self) {
                        if self.0.try_wait().ok().flatten().is_none() { let _ = self.0.kill(); }
                        let _ = self.0.wait();
                    }
                }
                let _fixture = fixture;
                let mut child = Child(std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "runtime::control::editor_test::tests::editor_draft_geodata_tracks_process_overrides_without_mutating_active_readers", "--nocapture"])
                    .env(CHILD, "1").env("SPIKE_GEOIP_DB", country).env("SPIKE_ASN_DB", asn)
                    .spawn().unwrap());
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
                loop {
                    if let Some(status) = child.0.try_wait().unwrap() {
                        assert!(status.success(), "geodata override child failed: {status}");
                        break;
                    }
                    assert!(std::time::Instant::now() < deadline, "geodata override child timed out");
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
            }).await.unwrap();
            return;
        }
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let country = crate::runtime::geoip::db_path(&fixture.directories.cache_dir);
        let asn = crate::runtime::geoip::asn_db_path(&fixture.directories.cache_dir);
        assert!(!country.starts_with(&fixture.root));
        assert!(!asn.starts_with(&fixture.root));
        let country_bytes = std::fs::read(&country).unwrap();
        let asn_bytes = std::fs::read(&asn).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/database?token=mock-secret",
            listener.local_addr().unwrap()
        );
        let original = format!(
            "[General]\ngeoip-maxmind-url = {url}\nasn-maxmind-url = {url}\n[Rule]\nFINAL,DIRECT\n"
        );
        std::fs::write(&fixture.edited, &original).unwrap();
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        let mut storage = draft_storage(&fixture);
        let definition = crate::profile::parse_proxy_definition("direct").unwrap();
        let draft = EditorControl::new(&plane)
            .build_editor_draft_configuration(inputs, &definition, storage.lease().unwrap())
            .await
            .unwrap();
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .unwrap();
        let captured = draft.snapshot.geoip.editor_source_binding();
        assert!(!Arc::ptr_eq(&draft.snapshot.geoip, &plane.current().geoip));
        std::fs::write(&country, &asn_bytes).unwrap();
        assert!(
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&draft)
                .await
                .is_err()
        );
        assert_eq!(
            draft.snapshot.geoip.database_info().unwrap().0,
            "GeoLite2-Country"
        );
        assert_eq!(
            plane.current().geoip.database_info().unwrap().0,
            "GeoLite2-Country"
        );
        std::fs::write(&country, &country_bytes).unwrap();
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .unwrap();
        std::fs::write(&asn, &country_bytes).unwrap();
        assert!(
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&draft)
                .await
                .is_err()
        );
        assert_eq!(
            draft.snapshot.geoip.asn_database_info().unwrap().0,
            "GeoLite2-ASN"
        );
        assert_eq!(
            plane.current().geoip.asn_database_info().unwrap().0,
            "GeoLite2-ASN"
        );
        std::fs::write(&asn, b"invalid MMDB mock-secret").unwrap();
        let error = EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(!error.contains("mock-secret"));
        assert!(!error.contains(&asn.display().to_string()));
        std::fs::remove_file(&asn).unwrap();
        assert!(
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&draft)
                .await
                .is_err()
        );
        std::fs::write(&asn, &asn_bytes).unwrap();
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .unwrap();
        assert_eq!(draft.snapshot.geoip.editor_source_binding(), captured);
        assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), original);
        assert_eq!(std::fs::read(&country).unwrap(), country_bytes);
        assert_eq!(std::fs::read(&asn).unwrap(), asn_bytes);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        drop(draft);
        storage.cleanup().unwrap();
    }

    #[tokio::test]
    async fn saved_rewrite_edits_replace_execution_and_failed_reload_keeps_prior_snapshot() {
        use crate::runtime::http_inspect::{BodyDirection, UrlRewriteOutcome};

        async fn verify(snapshot: &RuntimeSnapshot, version: &str) {
            let inspect = &snapshot.http_inspect;
            assert_eq!(
                inspect
                    .rewrite
                    .apply_url_rewrite("http://probe.example.test/old", None, None,),
                UrlRewriteOutcome::Redirect {
                    status: 307,
                    location: format!("http://probe.example.test/{version}"),
                }
            );
            let mut request = vec![("X-Mock".into(), "original".into())];
            inspect
                .rewrite
                .apply_request_headers("http://probe.example.test/", &mut request)
                .unwrap();
            assert_eq!(request, vec![("X-Mock".into(), version.into())]);
            let mut response = vec![("Server".into(), "original".into())];
            inspect
                .rewrite
                .apply_response_headers("http://probe.example.test/", &mut response)
                .unwrap();
            assert_eq!(response, vec![("Server".into(), version.into())]);
            for direction in [BodyDirection::Request, BodyDirection::Response] {
                let mut body = b"original".to_vec();
                assert!(
                    inspect
                        .body
                        .apply(direction, "http://probe.example.test/", &mut body)
                );
                assert_eq!(body, version.as_bytes());
            }
            let mapped = inspect
                .map_local
                .resolve("http://probe.example.test/local")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(mapped.status, 203);
            assert_eq!(mapped.body, version.as_bytes());
        }

        for included in [false, true] {
            let fixture = Fixture::new();
            let rules = "[URL Rewrite]\r\n^http://probe.example.test/old http://probe.example.test/first 307\r\n\
                [Header Rewrite]\r\nhttp-request ^http://probe.example.test/ header-replace X-Mock first\r\n\
                http-response ^http://probe.example.test/ header-replace Server first\r\n\
                [Body Rewrite]\r\nhttp-request ^http://probe.example.test/ original first\r\n\
                http-response ^http://probe.example.test/ original first\r\n\
                [Map Local]\r\n^http://probe.example.test/local data-type=text data=first status-code=203\r\n";
            let child = fixture.root.join("Rewrites.conf");
            let source = format!(
                "[General]\r\ndns-server=192.0.2.53\r\n{}[Rule]\r\nFINAL,DIRECT\r\n",
                if included {
                    "[URL Rewrite]\r\n#!include Rewrites.conf\r\n\
                    [Header Rewrite]\r\n#!include Rewrites.conf\r\n\
                    [Body Rewrite]\r\n#!include Rewrites.conf\r\n\
                    [Map Local]\r\n#!include Rewrites.conf\r\n"
                } else {
                    rules
                }
            );
            std::fs::write(&fixture.active, &source).unwrap();
            if included {
                std::fs::write(&child, rules).unwrap();
            }
            let plane = fixture.plane_with_default_listener(false).await;
            let old = plane.current();
            verify(&old, "first").await;
            let path = if included { &child } else { &fixture.active };
            let mut edited = std::fs::read_to_string(path).unwrap();
            for section in ["URL Rewrite", "Header Rewrite", "Body Rewrite", "Map Local"] {
                let entries =
                    crate::runtime::http_inspect::editor::rewrite_editor_entries(&edited, section)
                        .unwrap();
                for entry in entries.into_iter().rev() {
                    edited = crate::runtime::http_inspect::editor::edit_rewrite_editor_entry(
                        &edited,
                        section,
                        &crate::profile::RewriteProfileMutation::Update {
                            line: entry.entry.line,
                            expected_raw_line: entry.entry.raw_line,
                            body: entry.entry.body.replace("first", "second"),
                            comment: None,
                        },
                    )
                    .unwrap();
                }
            }
            std::fs::write(path, &edited).unwrap();
            plane.reload().await.unwrap();
            let saved = plane.current();
            assert_eq!(saved.revision, old.revision + 1);
            assert!(!Arc::ptr_eq(&old, &saved));
            verify(&saved, "second").await;
            verify(&old, "first").await;
            std::fs::write(path, edited.replace("^http://probe.example.test/old", "[")).unwrap();
            assert!(plane.reload().await.is_err());
            assert!(Arc::ptr_eq(&saved, &plane.current()));
            verify(&plane.current(), "second").await;
            std::fs::write(path, &edited).unwrap();
            if included {
                assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), source);
            }
        }
    }

    #[tokio::test]
    async fn general_ipv6_edits_change_dns_answers_without_mutating_retained_snapshots() {
        async fn answers(snapshot: &RuntimeSnapshot, ipv6: bool) {
            let v4 = snapshot
                .dns
                .query_diagnostic("mapped.example.test", 1, false)
                .await
                .unwrap();
            assert_eq!(
                v4.addresses,
                ["192.0.2.20".parse::<std::net::IpAddr>().unwrap()]
            );
            let v6 = snapshot
                .dns
                .query_diagnostic("mapped.example.test", 28, false)
                .await
                .unwrap();
            assert_eq!(
                v6.addresses,
                if ipv6 {
                    vec!["2001:db8::20".parse::<std::net::IpAddr>().unwrap()]
                } else {
                    Vec::new()
                }
            );
            assert!(v4.cached || v4.source == "static-host");
            assert_eq!(snapshot.dns.config().ipv6, ipv6);
        }

        for included in [false, true] {
            let fixture = Fixture::new();
            let general = "[General]\nipv6=false\nread-etc-hosts=false\ndns-server=192.0.2.53\n";
            let source = format!(
                "{}[Host]\nmapped.example.test=192.0.2.20,2001:db8::20\n[Rule]\nFINAL,DIRECT\n",
                if included {
                    "[General]\n#!include General.conf\n"
                } else {
                    general
                }
            );
            std::fs::write(&fixture.active, &source).unwrap();
            let child = fixture.root.join("General.conf");
            if included {
                std::fs::write(&child, general).unwrap();
            }
            let plane = fixture.plane_with_default_listener(false).await;
            let old = plane.current();
            answers(&old, false).await;
            answers(&old, false).await;
            let path = if included { &child } else { &fixture.active };
            let original = std::fs::read_to_string(path).unwrap();
            let updated = crate::profile::update_general_profile_values(
                &original,
                &[crate::profile::GeneralValueChange {
                    key: "ipv6".into(),
                    expected_value: "false".into(),
                    value: Some("true".into()),
                }],
            )
            .unwrap();
            std::fs::write(path, &updated).unwrap();
            plane.reload().await.unwrap();
            let enabled = plane.current();
            assert_eq!(enabled.revision, old.revision + 1);
            let first = plane
                .query_dns("mapped.example.test", 28, false, None)
                .await
                .unwrap();
            assert_eq!(first.revision, enabled.revision);
            assert_eq!(first.addresses, ["2001:db8::20"]);
            assert!(!first.cached);
            let cached = plane
                .query_dns("mapped.example.test", 28, false, None)
                .await
                .unwrap();
            assert!(cached.cached);
            answers(&enabled, true).await;
            answers(&old, false).await;

            std::fs::write(
                &fixture.active,
                source.replace("FINAL,DIRECT", "FINAL,Missing"),
            )
            .unwrap();
            assert!(plane.reload().await.is_err());
            assert_eq!(plane.current().revision, enabled.revision);
            answers(&plane.current(), true).await;
            std::fs::write(&fixture.active, &source).unwrap();
            std::fs::write(path, &original).unwrap();
            plane.reload().await.unwrap();
            let disabled = plane.current();
            assert_eq!(disabled.revision, enabled.revision + 1);
            answers(&disabled, false).await;
            answers(&enabled, true).await;
            answers(&old, false).await;
            assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), source);
        }
    }

    #[tokio::test]
    async fn active_rewrite_reload_changes_http_responses_and_captured_requests() {
        use crate::runtime::inbound::{ConnectionActivity, InboundCtx};
        use base64::Engine as _;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn exchange(snapshot: &RuntimeSnapshot, redirect: bool, version: &str, method: &str) {
            let capture = Arc::new(crate::runtime::http_capture::HttpCaptureStore::new(
                snapshot
                    .profile_path
                    .parent()
                    .unwrap()
                    .join(format!("capture-{:032x}", rand::random::<u128>())),
            ));
            capture
                .configure(crate::runtime::ControlHttpCaptureSettings {
                    enabled: true,
                    capture_bodies: true,
                    ..Default::default()
                })
                .await
                .unwrap();
            let ctx = InboundCtx {
                router: Arc::clone(&snapshot.router),
                general: Arc::clone(&snapshot.general),
                dns: Arc::clone(&snapshot.dns),
                geoip: Arc::clone(&snapshot.geoip),
                proxy_auth: None,
                in_port: 18080,
                activity: ConnectionActivity::channel().0,
                udp_session_idle_timeout: std::time::Duration::from_secs(60),
                http_inspect: Arc::clone(&snapshot.http_inspect),
                http_capture: Arc::clone(&capture),
                process: Default::default(),
            };
            let (mut client, server) = tokio::io::duplex(16 * 1024);
            let path = if redirect { "redirect" } else { "old" };
            let request = format!(
                "{method} http://probe.example.test/{path} HTTP/1.1\r\nHost: probe.example.test\r\nX-Mock: original\r\nContent-Length: 8\r\nConnection: close\r\n\r\noriginal"
            );
            let (server_result, response) =
                tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    tokio::join!(
                        crate::runtime::inbound::run_inspect_session(
                            &ctx,
                            &snapshot.engine,
                            server,
                            &[],
                            "127.0.0.1:18081".parse().unwrap(),
                            crate::runtime::http_inspect::InspectAction::InspectHttp {
                                host: "probe.example.test".into(),
                            },
                            80,
                        ),
                        async {
                            client.write_all(request.as_bytes()).await.unwrap();
                            let mut response = Vec::new();
                            client.read_to_end(&mut response).await.unwrap();
                            response
                        },
                    )
                })
                .await
                .expect("HTTP exchange exceeded the test deadline");
            server_result.unwrap();
            let response = String::from_utf8(response).unwrap();
            let records = capture.records().await;
            assert_eq!(records.records.len(), 1);
            let record = capture.record(records.records[0].id).await.unwrap();
            assert!(record.error.is_none());
            assert!(record.request_headers.iter().any(|header| {
                header.name.eq_ignore_ascii_case("X-Mock") && header.value == version
            }));
            if redirect {
                assert!(response.starts_with("HTTP/1.1 307 "));
                assert!(response.contains(&format!(
                    "Location: http://probe.example.test/{version}\r\n"
                )));
                assert_eq!(record.status_code, Some(307));
            } else {
                assert!(response.starts_with("HTTP/1.1 203 "));
                let expected_body = if method == "HEAD" { "" } else { version };
                assert!(response.ends_with(&format!("\r\n\r\n{expected_body}")));
                assert!(response.contains(&format!("Content-Length: {}\r\n", version.len())));
                assert_eq!(record.url, format!("http://probe.example.test/{version}"));
                assert_eq!(record.status_code, Some(203));
                let base64 = base64::engine::general_purpose::STANDARD;
                assert_eq!(
                    base64.decode(record.request_body_base64.unwrap()).unwrap(),
                    version.as_bytes()
                );
                assert_eq!(
                    base64
                        .decode(record.response_body_base64.unwrap_or_default())
                        .unwrap(),
                    expected_body.as_bytes()
                );
                assert_eq!(record.request_body_bytes, version.len() as u64);
                assert_eq!(record.response_body_bytes, expected_body.len() as u64);
                assert!(!record.request_body_truncated);
                assert!(!record.response_body_truncated);
            }
        }

        for included in [false, true] {
            let fixture = Fixture::new();
            let rules = "[URL Rewrite]\n^http://probe.example.test/redirect http://probe.example.test/first 307\n^http://probe.example.test/old http://probe.example.test/first header\n[Header Rewrite]\nhttp-request ^http://probe.example.test/ header-replace X-Mock first\n[Body Rewrite]\nhttp-request ^http://probe.example.test/ original first\n[Map Local]\n^http://probe.example.test/first data-type=text data=first status-code=203\n";
            let includes = ["URL Rewrite", "Header Rewrite", "Body Rewrite", "Map Local"]
                .map(|section| format!("[{section}]\n#!include Rewrites.conf\n"))
                .join("");
            let source = format!(
                "[General]\ndns-server=192.0.2.53\n{}[Rule]\nFINAL,DIRECT\n",
                if included { &includes } else { rules }
            );
            std::fs::write(&fixture.active, &source).unwrap();
            let child = fixture.root.join("Rewrites.conf");
            if included {
                std::fs::write(&child, rules).unwrap();
            }
            let plane = fixture.plane_with_default_listener(false).await;
            let old = plane.current();
            for redirect in [false, true] {
                for method in ["POST", "HEAD"] {
                    exchange(&old, redirect, "first", method).await;
                }
            }
            let path = if included { &child } else { &fixture.active };
            let updated = std::fs::read_to_string(path)
                .unwrap()
                .replace("first", "second");
            std::fs::write(path, &updated).unwrap();
            plane.reload().await.unwrap();
            let saved = plane.current();
            assert_eq!(saved.revision, old.revision + 1);
            for redirect in [false, true] {
                for method in ["POST", "HEAD"] {
                    exchange(&saved, redirect, "second", method).await;
                    exchange(&old, redirect, "first", method).await;
                }
            }
            if included {
                assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), source);
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_draft_binds_local_and_cached_mapping_contents_and_keeps_responses_frozen() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let local = fixture.root.join("Local.bin");
        let local_body = b"\0\xffmock-local";
        let remote_body = b"\0\xffmock-remote";
        std::fs::write(&local, local_body).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/body.bin?token=mock-secret",
            listener.local_addr().unwrap()
        );
        std::fs::create_dir_all(fixture.directories.cache_dir.join("map-local")).unwrap();
        let remote = crate::runtime::provider::remote_cache::cache_file(
            &fixture.directories.cache_dir,
            "map-local",
            &url,
        );
        std::fs::write(&remote, remote_body).unwrap();
        let original = format!(
            "[Map Local]\n^http://mock.example.test/local data=Local.bin\n^http://mock.example.test/remote data={url}\n[Rule]\nFINAL,DIRECT\n"
        );
        std::fs::write(&fixture.edited, &original).unwrap();
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        let mut storage = draft_storage(&fixture);
        let definition = crate::profile::parse_proxy_definition("direct").unwrap();
        let draft = EditorControl::new(&plane)
            .build_editor_draft_configuration(inputs, &definition, storage.lease().unwrap())
            .await
            .unwrap();
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .unwrap();
        assert!(plane.current().http_inspect.map_local.is_empty());
        let captured = draft
            .snapshot
            .http_inspect
            .map_local
            .editor_content_binding()
            .unwrap();
        for (path, body, target) in [
            (&local, local_body.as_slice(), "local"),
            (&remote, remote_body.as_slice(), "remote"),
        ] {
            std::fs::write(path, b"changed").unwrap();
            assert!(
                EditorControl::new(&plane)
                    .verify_editor_draft_configuration(&draft)
                    .await
                    .is_err()
            );
            let response = draft
                .snapshot
                .http_inspect
                .map_local
                .resolve(&format!("http://mock.example.test/{target}"))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(response.body, body);
            assert_eq!(
                draft
                    .snapshot
                    .http_inspect
                    .map_local
                    .editor_content_binding()
                    .unwrap(),
                captured
            );
            std::fs::write(path, body).unwrap();
            EditorControl::new(&plane)
                .verify_editor_draft_configuration(&draft)
                .await
                .unwrap();
        }
        std::fs::remove_file(&remote).unwrap();
        let error = EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(!error.contains("mock-secret"));
        assert!(!error.contains("http://"));
        assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), original);
        assert_eq!(std::fs::read(&local).unwrap(), local_body);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        drop(draft);
        storage.cleanup().unwrap();
    }

    #[tokio::test]
    async fn editor_inputs_control_plane_checks_sources_snapshot_and_shutdown() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        EditorControl::new(&plane)
            .verify_editor_test_inputs(&inputs)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(
            &EditorControl::new(&plane)
                .read_editor_test_runtime_snapshot(&inputs)
                .unwrap(),
            &plane.current()
        ));
        std::fs::write(&fixture.edited, "[Rule]\nFINAL,DIRECT\n").unwrap();
        assert!(
            EditorControl::new(&plane)
                .verify_editor_test_inputs(&inputs)
                .await
                .is_err()
        );
        let current = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        plane.state.store(fixture.snapshot(7).await);
        assert!(
            EditorControl::new(&plane)
                .verify_editor_test_inputs(&current)
                .await
                .is_err()
        );
        assert!(
            EditorControl::new(&plane)
                .read_editor_test_runtime_snapshot(&current)
                .is_err()
        );
        let after_reload = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        plane.stop_token.cancel();
        assert!(
            EditorControl::new(&plane)
                .verify_editor_test_inputs(&after_reload)
                .await
                .is_err()
        );
        assert!(
            EditorControl::new(&plane)
                .read_editor_test_runtime_snapshot(&after_reload)
                .is_err()
        );
        assert!(
            EditorControl::new(&plane)
                .read_editor_test_inputs(&fixture.edited, None, 7)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn editor_inputs_bind_inactive_sources_without_retaining_active_graph() {
        let fixture = Fixture::new();
        let snapshot = fixture.snapshot(7).await;
        let weak = Arc::downgrade(&snapshot);
        let state = ArcSwap::from(snapshot);
        let network = EditorNetworkTracker::default();
        let inputs = EditorTestInputs::load_from(
            &state,
            &network,
            &fixture.directories,
            &fixture.edited,
            None,
            7,
        )
        .await
        .unwrap();
        assert_eq!(inputs.runtime_revision(), 7);
        assert_eq!(weak.strong_count(), 1);
        assert_ne!(
            serde_json::to_value(inputs.profile()).unwrap(),
            serde_json::to_value(state.load().profile.as_ref()).unwrap()
        );
        inputs.verify_from(&state, &network).await.unwrap();
        std::fs::write(
            &fixture.edited,
            "[Proxy]\nDraft = direct\n[Rule]\nFINAL,Draft\n",
        )
        .unwrap();
        assert!(inputs.verify_from(&state, &network).await.is_err());
        drop(state);
        assert!(weak.upgrade().is_none());
    }

    #[tokio::test]
    async fn editor_inputs_reject_same_revision_replacement_and_foreign_runtime() {
        let fixture = Fixture::new();
        let state = ArcSwap::from(fixture.snapshot(7).await);
        let network = EditorNetworkTracker::default();
        assert!(
            EditorTestInputs::load_from(
                &state,
                &network,
                &fixture.directories,
                &fixture.edited,
                None,
                6
            )
            .await
            .is_err()
        );
        let inputs = EditorTestInputs::load_from(
            &state,
            &network,
            &fixture.directories,
            &fixture.edited,
            None,
            7,
        )
        .await
        .unwrap();
        let foreign_network = EditorNetworkTracker::default();
        assert!(inputs.verify_from(&state, &foreign_network).await.is_err());
        let retired = inputs.runtime.clone();
        state.store(fixture.snapshot(7).await);
        assert!(retired.upgrade().is_none());
        assert!(inputs.verify_from(&state, &network).await.is_err());
    }

    #[tokio::test]
    async fn editor_inputs_reject_network_changes_and_capture_during_refresh() {
        let fixture = Fixture::new();
        let state = ArcSwap::from(fixture.snapshot(7).await);
        let network = EditorNetworkTracker::default();
        let inputs = EditorTestInputs::load_from(
            &state,
            &network,
            &fixture.directories,
            &fixture.edited,
            None,
            7,
        )
        .await
        .unwrap();
        let change = network.begin_change();
        assert!(inputs.verify_from(&state, &network).await.is_err());
        assert!(
            EditorTestInputs::load_from(
                &state,
                &network,
                &fixture.directories,
                &fixture.edited,
                None,
                7
            )
            .await
            .is_err()
        );
        drop(change);
        assert!(inputs.verify_from(&state, &network).await.is_err());
        let current = EditorTestInputs::load_from(
            &state,
            &network,
            &fixture.directories,
            &fixture.edited,
            None,
            7,
        )
        .await
        .unwrap();
        current.verify_from(&state, &network).await.unwrap();
    }

    #[test]
    fn editor_inputs_detect_changes_while_loading_sources() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let fixture = Fixture::new();
            for change_network in [false, true] {
                let state = ArcSwap::from(fixture.snapshot(7).await);
                let replacement = fixture.snapshot(7).await;
                let network = EditorNetworkTracker::default();
                let (started, ready) = tokio::sync::oneshot::channel();
                let (release, resume) = std::sync::mpsc::channel();
                // Occupy the sole blocking worker. CacheRead cannot finish
                // acquisition until after the controlled runtime/network change.
                let blocker = tokio::task::spawn_blocking(move || {
                    let _ = started.send(());
                    let _ = resume.recv();
                });
                ready.await.unwrap();
                let mut loading = Box::pin(EditorTestInputs::load_from(
                    &state,
                    &network,
                    &fixture.directories,
                    &fixture.edited,
                    None,
                    7,
                ));
                assert!(futures_util::poll!(loading.as_mut()).is_pending());
                if change_network {
                    drop(network.begin_change());
                } else {
                    state.store(replacement);
                }
                release.send(()).unwrap();
                blocker.await.unwrap();
                let error = loading.await.err().unwrap().to_string();
                assert!(error.contains(if change_network {
                    "Network changed"
                } else {
                    "runtime changed"
                }));
            }
        });
    }
}
