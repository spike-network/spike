//! Source and runtime bindings for unsaved editor tests.

use super::{ControlPlane, RuntimeSnapshot};
use crate::profile::Profile;
use crate::runtime::editor_network::EditorNetworkTracker;
use crate::runtime::profile_section_preview::EditorTestSources;
use crate::runtime::{EditorNetworkRevision, RuntimeDirectories};
use anyhow::{Result, ensure};
use arc_swap::ArcSwap;
use std::path::Path;
use std::sync::{Arc, Weak};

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

impl EditorTestInputs {
    async fn load(
        state: &ArcSwap<RuntimeSnapshot>,
        network: &EditorNetworkTracker,
        directories: &RuntimeDirectories,
        path: &Path,
        expected_binding: Option<&str>,
        expected_revision: u64,
    ) -> Result<Self> {
        // Capture before reading any network-dependent runtime inputs. Keep no
        // strong reference across source loading, so reload can retire its graph.
        let network_revision = network.capture()?;
        let snapshot = state.load_full();
        ensure!(
            snapshot.revision == expected_revision,
            "Configuration runtime changed; reload the editor"
        );
        let runtime = Arc::downgrade(&snapshot);
        drop(snapshot);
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
        inputs.verify_runtime(state, network)?;
        Ok(inputs)
    }

    fn verify_runtime(
        &self,
        state: &ArcSwap<RuntimeSnapshot>,
        network: &EditorNetworkTracker,
    ) -> Result<Arc<RuntimeSnapshot>> {
        network.verify(&self.network)?;
        let snapshot = state.load_full();
        ensure!(
            Weak::ptr_eq(&self.runtime, &Arc::downgrade(&snapshot))
                && self.revision == snapshot.revision,
            "Configuration runtime changed; retry the test"
        );
        network.verify(&self.network)?;
        Ok(snapshot)
    }

    async fn verify(
        &self,
        state: &ArcSwap<RuntimeSnapshot>,
        network: &EditorNetworkTracker,
    ) -> Result<()> {
        self.verify_runtime(state, network)?;
        self.sources.verify().await?;
        self.verify_runtime(state, network)?;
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
}

impl ControlPlane {
    /// Capture the editor source namespace together with the observed runtime
    /// and network version. This neither saves the draft nor starts connectors.
    #[doc(hidden)]
    pub async fn read_editor_test_inputs(
        &self,
        path: &Path,
        expected_binding: Option<&str>,
        expected_revision: u64,
    ) -> Result<EditorTestInputs> {
        self.ensure_editor_test_runtime_open()?;
        let inputs = EditorTestInputs::load(
            &self.state,
            &self.editor_network,
            &self.directories,
            path,
            expected_binding,
            expected_revision,
        )
        .await?;
        self.ensure_editor_test_runtime_open()?;
        Ok(inputs)
    }

    /// Verify before construction and before returning results. A successful
    /// check is a boundary observation, not a lock across subsequent execution.
    #[doc(hidden)]
    pub async fn verify_editor_test_inputs(&self, inputs: &EditorTestInputs) -> Result<()> {
        self.ensure_editor_test_runtime_open()?;
        inputs.verify(&self.state, &self.editor_network).await?;
        self.ensure_editor_test_runtime_open()?;
        Ok(())
    }

    /// Read network-dependent inputs only from this verified snapshot. Any
    /// returned strong reference must be released by the session owner; the
    /// binding itself does not keep the active graph alive after reload.
    #[doc(hidden)]
    pub fn read_editor_test_runtime_snapshot(
        &self,
        inputs: &EditorTestInputs,
    ) -> Result<Arc<RuntimeSnapshot>> {
        self.ensure_editor_test_runtime_open()?;
        let snapshot = inputs.verify_runtime(&self.state, &self.editor_network)?;
        self.ensure_editor_test_runtime_open()?;
        Ok(snapshot)
    }

    fn ensure_editor_test_runtime_open(&self) -> Result<()> {
        ensure!(
            !self.stop_token.is_cancelled()
                && !self
                    .stop_requested
                    .load(std::sync::atomic::Ordering::Acquire),
            "Configuration runtime is stopping; retry after restart"
        );
        ensure!(
            cfg!(any(target_os = "linux", target_os = "macos")),
            "Editor network revisions are unsupported on this platform"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::snapshot::{RuntimeStores, SnapshotLoadOptions, load_snapshot_at_revision};
    use std::path::PathBuf;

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
            let stores =
                RuntimeStores::open_for_reload(&self.active, &self.directories.state_dir).await;
            let metrics = crate::runtime::stats::RuntimeMetrics::new();
            let security =
                crate::runtime::listen::ListenerSecurityConfig::new(Default::default(), false);
            load_snapshot_at_revision(
                &self.active,
                Vec::new(),
                revision,
                &stores.selection,
                &stores.group_runtime,
                &stores.fake_ip,
                &stores.device,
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
                    installed_modules_dir: None,
                    module_source_overrides: None,
                    runtime_metrics: &metrics,
                },
            )
            .await
            .unwrap()
        }

        async fn plane(&self) -> ControlPlane {
            let snapshot = self.snapshot(7).await;
            let stores =
                RuntimeStores::open_for_reload(&self.active, &self.directories.state_dir).await;
            let plan = crate::runtime::listen::ListenPlan::from_profile_and_overrides(
                &snapshot.profile,
                None,
                None,
                None,
                None,
                None,
            );
            let reload = super::super::ReloadRuntimeConfig::new(
                &plan,
                &snapshot.profile,
                Default::default(),
                false,
                None,
            )
            .unwrap();
            let readiness = super::super::readiness::RuntimeReadiness::new(0, 0);
            let (listeners, _, _) = crate::runtime::live_listeners::LiveListenerSet::new(
                Arc::new(tokio::sync::Semaphore::new(1)),
                Arc::clone(&readiness),
            );
            let (_, log_filter) = tracing_subscriber::reload::Layer::<
                tracing_subscriber::EnvFilter,
                tracing_subscriber::Registry,
            >::new(tracing_subscriber::EnvFilter::new("off"));
            ControlPlane::new(
                Arc::new(ArcSwap::from(snapshot)),
                crate::runtime::stats::ConnectionLog::new(16),
                self.directories.clone(),
                stores,
                super::super::events::RuntimeEventLog::new(16),
                super::super::TransparentControl::new(None, None, None, reload),
                readiness,
                listeners,
                log_filter,
                false,
                tokio_util::sync::CancellationToken::new(),
                true,
            )
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.root).unwrap();
        }
    }

    #[tokio::test]
    async fn editor_inputs_control_plane_checks_sources_snapshot_and_shutdown() {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let inputs = plane
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        plane.verify_editor_test_inputs(&inputs).await.unwrap();
        assert!(Arc::ptr_eq(
            &plane.read_editor_test_runtime_snapshot(&inputs).unwrap(),
            &plane.current()
        ));
        std::fs::write(&fixture.edited, "[Rule]\nFINAL,DIRECT\n").unwrap();
        assert!(plane.verify_editor_test_inputs(&inputs).await.is_err());
        let current = plane
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        plane.state.store(fixture.snapshot(7).await);
        assert!(plane.verify_editor_test_inputs(&current).await.is_err());
        assert!(plane.read_editor_test_runtime_snapshot(&current).is_err());
        let after_reload = plane
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        plane.stop_token.cancel();
        assert!(
            plane
                .verify_editor_test_inputs(&after_reload)
                .await
                .is_err()
        );
        assert!(
            plane
                .read_editor_test_runtime_snapshot(&after_reload)
                .is_err()
        );
        assert!(
            plane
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
        let inputs = EditorTestInputs::load(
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
        inputs.verify(&state, &network).await.unwrap();
        std::fs::write(
            &fixture.edited,
            "[Proxy]\nDraft = direct\n[Rule]\nFINAL,Draft\n",
        )
        .unwrap();
        assert!(inputs.verify(&state, &network).await.is_err());
        drop(state);
        assert!(weak.upgrade().is_none());
    }

    #[tokio::test]
    async fn editor_inputs_reject_same_revision_replacement_and_foreign_runtime() {
        let fixture = Fixture::new();
        let state = ArcSwap::from(fixture.snapshot(7).await);
        let network = EditorNetworkTracker::default();
        assert!(
            EditorTestInputs::load(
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
        let inputs = EditorTestInputs::load(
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
        assert!(inputs.verify(&state, &foreign_network).await.is_err());
        let retired = inputs.runtime.clone();
        state.store(fixture.snapshot(7).await);
        assert!(retired.upgrade().is_none());
        assert!(inputs.verify(&state, &network).await.is_err());
    }

    #[tokio::test]
    async fn editor_inputs_reject_network_changes_and_capture_during_refresh() {
        let fixture = Fixture::new();
        let state = ArcSwap::from(fixture.snapshot(7).await);
        let network = EditorNetworkTracker::default();
        let inputs = EditorTestInputs::load(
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
        assert!(inputs.verify(&state, &network).await.is_err());
        assert!(
            EditorTestInputs::load(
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
        assert!(inputs.verify(&state, &network).await.is_err());
        let current = EditorTestInputs::load(
            &state,
            &network,
            &fixture.directories,
            &fixture.edited,
            None,
            7,
        )
        .await
        .unwrap();
        current.verify(&state, &network).await.unwrap();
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
                let mut loading = Box::pin(EditorTestInputs::load(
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
